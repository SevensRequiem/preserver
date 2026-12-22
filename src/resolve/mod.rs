//! Turns a catalog source into the files to fetch: names, URLs, versions and whatever hashes
//! the upstream index publishes. Everything read here is untrusted until `verify` has run.

mod href;
mod json;
pub(crate) mod listing;
mod scrape;

use crate::catalog::{Kind, Resolve, SigOver, Source};
use crate::net::download::{Downloader, HttpStatus};
use crate::queue::{Stop, Stopped};
use anyhow::{Context, Result, bail};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::HashSet;

const DOC_LIMIT: u64 = 32 << 20;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Item {
    pub name: String,
    pub url: String,
    pub version: String,
    /// Hex as published, empty when the index has none.
    pub sha256: String,
    pub sha512: String,
    pub size: Option<u64>,
    pub sig_url: Option<String>,
    pub sums_url: Option<String>,
    pub sums_sig_url: Option<String>,
    /// A page that changes upstream as a matter of course (a crawled HTML page, versioned by
    /// its content): with nothing else vouching for it, `verify` records it as served instead
    /// of holding it to the hash first seen at its URL, which every edit would break.
    pub as_served: bool,
}

pub(crate) struct Resolver<'a> {
    pub dl: &'a Downloader,
    /// `https://api.github.com/repos/`
    pub gh_api: &'a str,
    /// `https://huggingface.co/`
    pub hf_base: &'a str,
    /// Tests only: the loopback server speaks plain http.
    pub plain_http: bool,
    /// Asked before every request: a resolve can send hundreds (a crawl HEADs each file), and
    /// the job's pause, cancel or a job that outranks it must not wait for all of them.
    pub stop: &'a Stop<'a>,
}

/// The `stop` of a resolve that nothing interrupts: the dry run and tests.
pub(crate) fn never() -> bool {
    false
}

pub(crate) const GH_API: &str = "https://api.github.com/repos/";
pub(crate) const HF_BASE: &str = "https://huggingface.co/";

/// `releases/latest` answered 404: the repo has no release yet, or is deleted or private.
/// GitHub does not say which, so only the caller's prior-version rule makes it safe to skip.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NoRelease;

impl std::fmt::Display for NoRelease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("no release")
    }
}

/// A file name that is safe inside the staging directory, on every filesystem a drive may
/// have. exFAT (Linux mounts it without `keep_last_dots`), vfat and Win32 NTFS strip a
/// trailing dot, so `notes.` would be stored as `notes`: a stray `publish` deletes, or one
/// file that `x.pdf` and `x.pdf.` both write. A trailing space is never a `name_byte`. An
/// 8.3 alias shape (`PROGRA~1.TXT`) is refused too: on vfat, and NTFS with short names on,
/// it opens whichever long name the filesystem gave that alias.
pub(crate) fn valid_file_name(s: &str) -> bool {
    s.starts_with(|c: char| c.is_ascii_alphanumeric())
        && !s.ends_with('.')
        && !short_alias(s)
        && s.bytes().all(name_byte)
}

/// `STEM~N[.EXT]` with a stem of at most 8 and an extension of at most 3 bytes: the shape of
/// a generated FAT short name.
pub(crate) fn short_alias(s: &str) -> bool {
    let (stem, ext) = s.split_once('.').unwrap_or((s, ""));
    let Some((_, n)) = stem.rsplit_once('~') else {
        return false;
    };
    stem.len() <= 8
        && ext.len() <= 3
        && !ext.contains('.')
        && !n.is_empty()
        && n.bytes().all(|b| b.is_ascii_digit())
}

pub(super) fn name_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"._+@~=,-".contains(&b)
}

fn size(n: u64) -> Option<u64> {
    (n > 0).then_some(n)
}

/// Whether a HEAD was refused with a status the server gives the same way on every run: any
/// that `Downloader` does not retry (405, a CDN's 403, a dynamic endpoint's 404 or 400), and
/// 501. The file then keeps the label "static" from run to run and the GET reports what is
/// wrong with it. A stop, no answer, 408, 429 and the other 5xx may pass by the next run, whose
/// HEAD then labels the file by its validator; a label that changes makes the file a new set
/// version, downloaded again, so those fail the resolve instead.
fn no_head(e: &anyhow::Error) -> bool {
    matches!(e.downcast_ref::<HttpStatus>(),
        Some(HttpStatus(s)) if *s == 501 || !matches!(s, 408 | 429 | 500..=599))
}

/// A URL as an error names it, cut to 200 bytes: errors reach logs, job files and the dry
/// run, and an untrusted page chooses how long its links are.
fn shown(u: &str) -> String {
    match u.get(..u.floor_char_boundary(200)) {
        Some(head) if head.len() < u.len() => format!("{head}..."),
        _ => u.to_string(),
    }
}

/// The URL up to and including its last slash.
fn dir_url(u: &str) -> &str {
    &u[..u.rfind('/').map_or(0, |i| i + 1)]
}

/// The last path segment, without query or trailing slash.
pub(crate) fn url_base(u: &str) -> &str {
    let u = u.split(['?', '#']).next().unwrap_or_default();
    let u = u.trim_end_matches('/');
    &u[u.rfind('/').map_or(0, |i| i + 1)..]
}

/// `*` and `?` within one path segment: all the catalog's globs use.
fn glob(pat: &str, name: &str) -> bool {
    let (p, n) = (pat.as_bytes(), name.as_bytes());
    let (mut i, mut j) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while j < n.len() {
        if i < p.len() && p[i] == b'*' {
            star = Some((i, j));
            i += 1;
        } else if i < p.len() && (p[i] == n[j] || p[i] == b'?' && n[j] != b'/') {
            i += 1;
            j += 1;
        } else if let Some((si, sj)) = star.filter(|(_, sj)| n[*sj] != b'/') {
            star = Some((si, sj + 1));
            i = si + 1;
            j = sj + 1;
        } else {
            return false;
        }
    }
    p[i..].iter().all(|b| *b == b'*')
}

#[derive(Deserialize)]
struct GhAsset {
    name: String,
    browser_download_url: String,
    digest: Option<String>,
    #[serde(default)]
    size: u64,
}

#[derive(Deserialize, Default)]
struct GhRelease {
    tag_name: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    assets: Vec<GhAsset>,
}

#[derive(Deserialize)]
struct HfLfs {
    oid: String,
    size: u64,
}

#[derive(Deserialize)]
struct HfEntry {
    #[serde(rename = "type")]
    kind: String,
    path: String,
    #[serde(default)]
    size: u64,
    lfs: Option<HfLfs>,
}

impl Resolver<'_> {
    pub(crate) fn check_url(&self, u: &str) -> Result<()> {
        let rest = u
            .strip_prefix("https://")
            .or_else(|| u.strip_prefix("http://").filter(|_| self.plain_http));
        let host = rest.map(|r| r.split(['/', '?', '#']).next().unwrap_or_default());
        if host.is_none_or(str::is_empty) || u.bytes().any(|b| b <= b' ' || b == 0x7f) {
            bail!("refusing non-https url {:?}", shown(u));
        }
        Ok(())
    }

    fn get(&self, url: &str, limit: u64) -> Result<Vec<u8>> {
        self.check_url(url)?;
        if (self.stop)() {
            return Err(Stopped.into());
        }
        self.dl.get(url, limit)
    }

    fn head(&self, url: &str) -> Result<ureq::http::HeaderMap> {
        if (self.stop)() {
            return Err(Stopped.into());
        }
        self.dl.head(url)
    }

    /// The content length of `url`, for the dry run; `None` when the server won't say.
    pub(crate) fn head_size(&self, url: &str) -> Option<u64> {
        let h = self.head(url).ok()?;
        size(h.get("content-length")?.to_str().ok()?.parse().ok()?)
    }

    pub(crate) fn resolve(&self, s: &Source) -> Result<Vec<Item>> {
        let mut items = match (s.kind(), s.resolve) {
            (Kind::Hf, _) => self.hf_tree(s)?,
            (_, Some(Resolve::Static)) => self.fixed(s)?,
            (_, Some(Resolve::Listing)) => self.listing(s)?,
            (_, Some(Resolve::GhLatest)) => self.github(s, false)?,
            (_, Some(Resolve::GhTags)) => self.github(s, true)?,
            (_, Some(Resolve::Json)) => self.json_index(s)?,
            (_, Some(Resolve::YamlLite)) => self.yaml_lite(s)?,
            (_, Some(Resolve::Scrape)) => self.scrape(s)?,
            (_, Some(Resolve::Crawl)) => self.crawl(s)?,
            (_, None) => bail!("no resolver"),
        };
        if items.is_empty() {
            bail!("resolved to nothing");
        }
        // Folded: the stage is often on exFAT or NTFS, where `a.pdf` and `A.pdf` are one file
        // that two downloads would write at once and one verified hash would stand in for.
        // `valid_file_name` allows ASCII only, so ASCII folding covers case, and its refusal
        // of a trailing dot and of 8.3 alias shapes covers the other names such a filesystem
        // stores as one file.
        let names: HashSet<String> = items
            .iter()
            .map(|it| it.name.to_ascii_lowercase())
            .collect();
        let mut seen = HashSet::new();
        for it in &mut items {
            if !valid_file_name(&it.name) || !seen.insert(it.name.to_ascii_lowercase()) {
                bail!("bad or duplicate file name {:?}", it.name);
            }
            self.check_url(&it.url)?;
            if !s.sig.is_empty() && it.sig_url.is_none() {
                // kernel.org signs the uncompressed tar: X.tar.xz is verified with X.tar.sign.
                let base = match s.sig_over {
                    Some(SigOver::Xz) => it.url.strip_suffix(".xz").unwrap_or(&it.url),
                    None => &it.url,
                };
                it.sig_url = Some(format!("{base}{}", s.sig));
            }
            if !s.sums.is_empty() && it.sums_url.is_none() {
                let name = s.sums.replace("{file}", &it.name);
                it.sums_url = Some(format!("{}{name}", dir_url(&it.url)));
            }
            if let Some(sums) = &it.sums_url
                && it.sums_sig_url.is_none()
                && let Some(suffix) = s.sums_sig_suffix()
            {
                it.sums_sig_url = Some(format!("{sums}{suffix}"));
            }
            for side in [&it.sig_url, &it.sums_url, &it.sums_sig_url]
                .into_iter()
                .flatten()
            {
                self.check_url(side)?;
                let base = url_base(side);
                if !valid_file_name(base) || names.contains(&base.to_ascii_lowercase()) {
                    bail!(
                        "signature or sums file name {base:?} is unsafe or collides with a download"
                    );
                }
            }
        }
        Ok(items)
    }

    fn fixed(&self, s: &Source) -> Result<Vec<Item>> {
        let one = [s.url.clone()];
        let urls = if s.urls.is_empty() { &one[..] } else { &s.urls };
        let mut items = Vec::new();
        for (i, u) in urls.iter().enumerate() {
            let name = if s.assets.len() == urls.len() {
                s.assets[i].clone()
            } else {
                url_base(u).to_string()
            };
            let mut it = Item {
                name,
                url: u.clone(),
                version: "static".into(),
                ..Item::default()
            };
            self.check_url(u)?;
            if s.stored.is_empty() {
                match self.head_version(&mut it) {
                    Ok(()) => {}
                    Err(e) if no_head(&e) => {}
                    Err(e) => return Err(e),
                }
            } else {
                // A key file's version is its content, so a changed key makes a new set version.
                let sum = Sha256::digest(self.get(u, 8 << 20)?);
                it.version = hex(&sum[..8]);
            }
            items.push(it);
        }
        Ok(items)
    }

    /// Size, and a version from the `ETag` or `Last-Modified`, of a file with no other
    /// version: an unchanged label carries the file into the next set version.
    fn head_version(&self, it: &mut Item) -> Result<()> {
        let h = self.head(&it.url)?;
        let get = |k: &str| h.get(k).and_then(|v| v.to_str().ok()).unwrap_or_default();
        it.size = get("content-length").parse().ok().and_then(size);
        let etag = get("etag");
        let etag = etag.strip_prefix("W/").unwrap_or(etag).trim_matches('"');
        if !etag.is_empty() {
            it.version = etag.to_string();
        } else if !get("last-modified").is_empty() {
            it.version = get("last-modified").to_string();
        }
        Ok(())
    }

    /// The latest release, or with `tags` the newest release whose tag matches the pattern:
    /// `/releases/latest` is a trap for repos whose latest points at a non-build tag.
    fn github(&self, s: &Source, tags: bool) -> Result<Vec<Item>> {
        let rel: GhRelease = if tags {
            let url = format!("{}{}/releases?per_page=30", self.gh_api, s.repo);
            let all: Vec<GhRelease> = serde_json::from_slice(&self.get(&url, DOC_LIMIT)?)?;
            let re = regex::Regex::new(&s.pattern)?;
            all.into_iter()
                .filter(|c| !c.draft && re.is_match(&c.tag_name))
                .reduce(|best, c| {
                    if listing::ver_cmp(&best.tag_name, &c.tag_name).is_lt() {
                        c
                    } else {
                        best
                    }
                })
                .with_context(|| format!("{}: no release tag matches {}", s.repo, s.pattern))?
        } else {
            let url = format!("{}{}/releases/latest", self.gh_api, s.repo);
            let body = self.get(&url, DOC_LIMIT).map_err(|e| {
                if e.downcast_ref::<HttpStatus>() == Some(&HttpStatus(404)) {
                    e.context(NoRelease)
                } else {
                    e
                }
            })?;
            serde_json::from_slice(&body)?
        };
        let mut items: Vec<Item> = Vec::new();
        for g in &s.assets {
            let mut hit = false;
            for a in &rel.assets {
                if !glob(g, &a.name) || items.iter().any(|i| i.name == a.name) {
                    continue;
                }
                hit = true;
                items.push(Item {
                    name: a.name.clone(),
                    url: a.browser_download_url.clone(),
                    version: rel.tag_name.clone(),
                    sha256: a
                        .digest
                        .as_deref()
                        .and_then(|d| d.strip_prefix("sha256:"))
                        .unwrap_or_default()
                        .to_string(),
                    size: size(a.size),
                    ..Item::default()
                });
            }
            if !hit {
                bail!("{} {}: no asset matches {g}", s.repo, rel.tag_name);
            }
        }
        if !s.sums.is_empty() {
            let sums = rel
                .assets
                .iter()
                .find(|a| glob(&s.sums, &a.name))
                .with_context(|| {
                    format!("{} {}: no asset matches {}", s.repo, rel.tag_name, s.sums)
                })?;
            for it in &mut items {
                it.sums_url = Some(sums.browser_download_url.clone());
            }
        }
        Ok(items)
    }

    fn hf_tree(&self, s: &Source) -> Result<Vec<Item>> {
        let url = format!(
            "{}api/models/{}/tree/main?recursive=true",
            self.hf_base, s.repo
        );
        let tree: Vec<HfEntry> = serde_json::from_slice(&self.get(&url, DOC_LIMIT)?)?;
        let mut items: Vec<Item> = Vec::new();
        for g in &s.assets {
            let mut hit = false;
            for f in &tree {
                let base = url_base(&f.path);
                if f.kind != "file"
                    || !(glob(g, &f.path) || glob(g, base))
                    || items.iter().any(|i| i.name == base)
                {
                    continue;
                }
                hit = true;
                let mut it = Item {
                    name: base.to_string(),
                    url: format!("{}{}/resolve/main/{}", self.hf_base, s.repo, f.path),
                    version: "main".into(),
                    size: size(f.size),
                    ..Item::default()
                };
                // An LFS object id is the file's sha256.
                if let Some(lfs) = &f.lfs {
                    it.sha256.clone_from(&lfs.oid);
                    it.size = size(lfs.size);
                    it.version = lfs.oid.chars().take(12).collect();
                }
                items.push(it);
            }
            if !hit {
                bail!("{}: no file matches {g}", s.repo);
            }
        }
        Ok(items)
    }

    /// Alpine's latest-releases.yaml: a list of flat `key: value` entries, no nesting.
    fn yaml_lite(&self, s: &Source) -> Result<Vec<Item>> {
        let body = self.get(&s.url, DOC_LIMIT)?;
        let text = String::from_utf8_lossy(&body);
        let mut entries: Vec<Vec<(&str, &str)>> = Vec::new();
        for line in text.lines().map(str::trim) {
            if line == "-" {
                entries.push(Vec::new());
            } else if let (Some(e), Some((k, v))) = (entries.last_mut(), line.split_once(':'))
                && !line.starts_with('#')
            {
                e.push((k.trim(), v.trim()));
            }
        }
        let mut items = Vec::new();
        for e in &entries {
            let get = |k: &str| {
                e.iter()
                    .rev()
                    .find(|(n, _)| *n == k)
                    .map_or("", |(_, v)| *v)
            };
            if !s.assets.iter().any(|a| a == get("flavor")) || get("iso").is_empty() {
                continue;
            }
            items.push(Item {
                name: get("iso").to_string(),
                url: format!("{}{}", dir_url(&s.url), get("iso")),
                version: get("version").to_string(),
                sha256: get("sha256").to_string(),
                sha512: get("sha512").to_string(),
                size: get("size").parse().ok().and_then(size),
                ..Item::default()
            });
        }
        Ok(items)
    }
}

pub(crate) fn hex(b: &[u8]) -> String {
    use std::fmt::Write;
    b.iter().fold(String::new(), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

/// A hash as published, in either case, of exactly `N` bytes.
pub(crate) fn unhex<const N: usize>(text: &str) -> Result<[u8; N]> {
    let b = text.trim().as_bytes();
    if b.len() != N * 2 {
        bail!("hash of {} characters, wanted {}", b.len(), N * 2);
    }
    let nib = |c: u8| match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        b'A'..=b'F' => Ok(c - b'A' + 10),
        _ => bail!("not hex"),
    };
    let mut out = [0u8; N];
    for (o, pair) in out.iter_mut().zip(b.as_chunks::<2>().0) {
        *o = (nib(pair[0])? << 4) | nib(pair[1])?;
    }
    Ok(out)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::net::client::loopback_agent;
    use crate::net::testserver::{Behaviour, Server};
    use crate::net::throttle::Throttle;
    use std::sync::Arc;
    use ureq::tls::RootCerts;

    pub(crate) fn downloader() -> Downloader {
        Downloader::new(
            loopback_agent(RootCerts::new_with_certs(&[])),
            Arc::new(Throttle::new(0)),
            1 << 20,
        )
    }

    pub(crate) fn serve(routes: &[(&str, &[u8])]) -> Server {
        let mut b = Behaviour::new(Vec::new());
        b.routes = Some(
            routes
                .iter()
                .map(|(p, d)| ((*p).to_string(), d.to_vec()))
                .collect(),
        );
        Server::start("127.0.0.1", b)
    }

    pub(crate) fn resolver<'a>(dl: &'a Downloader, base: &'a str) -> Resolver<'a> {
        Resolver {
            dl,
            gh_api: base,
            hf_base: base,
            plain_http: true,
            stop: &never,
        }
    }

    /// Holds a version comparator to what `sort_by` needs, a total order: antisymmetric,
    /// transitive, and equal only for equal strings. The names differ only in leading zeros
    /// and separators, which once made `02_11` equal to both `2.11` and `2_11` while those two
    /// differed; a sort may panic on such a comparator past 20 elements.
    pub(crate) fn total_order(cmp: fn(&str, &str) -> std::cmp::Ordering) {
        let mut v: Vec<String> = Vec::new();
        for major in ["2", "02"] {
            for sep in [".", "_", "%20"] {
                for minor in ["11", "011", "9"] {
                    for tail in ["", "a", "_A", "_ErrataA"] {
                        v.push(format!("{major}{sep}{minor}{tail}"));
                    }
                }
            }
        }
        v.extend(["", "a", "2", "02", "x9", "9x", "99999999999999999999999"].map(String::from));
        for a in &v {
            for b in &v {
                let ab = cmp(a, b);
                assert_eq!(ab, cmp(b, a).reverse(), "{a} vs {b}");
                assert_eq!(ab.is_eq(), a == b, "{a} vs {b}");
                if ab.is_gt() {
                    continue;
                }
                for c in &v {
                    if cmp(b, c).is_le() {
                        assert!(cmp(a, c).is_le(), "{a} <= {b} <= {c}");
                    }
                }
            }
        }
        let mut sorted = v.clone();
        sorted.sort_by(|a, b| cmp(a, b));
        assert!(sorted.windows(2).all(|w| cmp(&w[0], &w[1]).is_lt()));
    }

    fn http(resolve: Resolve) -> Source {
        Source {
            name: "s".into(),
            kind: Some(Kind::Http),
            resolve: Some(resolve),
            ..Source::default()
        }
    }

    #[test]
    fn globs() {
        let cases = [
            ("*.tar.xz", "a.tar.xz", true),
            ("*.tar.xz", "a.tar.gz", false),
            (
                "llama-*-bin-ubuntu-x64.zip",
                "llama-b1-bin-ubuntu-x64.zip",
                true,
            ),
            (
                "go-pmtiles_*_Linux_x86_64.tar.gz",
                "go-pmtiles_1.2_Linux_arm64.tar.gz",
                false,
            ),
            ("*", "dir/file", false),
            ("dir/*", "dir/file", true),
            ("a?c", "abc", true),
            ("a?c", "ac", false),
            ("*-CHECKSUM", "Fedora-45-CHECKSUM", true),
            ("exact", "exact", true),
            ("exact", "exact1", false),
            ("*a*b", "xxaxxb", true),
        ];
        for (pat, name, want) in cases {
            assert_eq!(glob(pat, name), want, "{pat} on {name}");
        }
    }

    #[test]
    fn url_checks() {
        let dl = downloader();
        let mut r = resolver(&dl, "");
        r.plain_http = false;
        for bad in [
            "http://example.org/x",
            "ftp://example.org/x",
            "https:///x",
            "https://exa mple.org/x",
            "example.org/x",
            "",
        ] {
            assert!(r.check_url(bad).is_err(), "{bad}");
        }
        r.check_url("https://example.org/x?y=1").unwrap();
        assert_eq!(url_base("https://h/a/b.txt?x=1"), "b.txt");
        assert_eq!(url_base("https://h/a/dir/"), "dir");
        assert_eq!(dir_url("https://h/a/b.txt"), "https://h/a/");
    }

    #[test]
    fn github_tags_skip_non_build_releases() {
        let api = br#"[
            {"tag_name":"gguf-v0.9","draft":false,"assets":[]},
            {"tag_name":"b4100","draft":false,"assets":[
                {"name":"llama-b4100-bin-ubuntu-x64.zip","browser_download_url":"https://github.com/o/r/releases/download/b4100/llama-b4100-bin-ubuntu-x64.zip","digest":"sha256:ab","size":7},
                {"name":"sums.txt","browser_download_url":"https://github.com/o/r/releases/download/b4100/sums.txt","digest":null,"size":1}]},
            {"tag_name":"b4200","draft":true,"assets":[]},
            {"tag_name":"b999","draft":false,"assets":[]}
        ]"#;
        let srv = serve(&[("o/r/releases?per_page=30", api)]);
        let dl = downloader();
        let base = srv.url("");
        let r = resolver(&dl, &base);
        let mut s = http(Resolve::GhTags);
        s.repo = "o/r".into();
        s.pattern = r"^b\d+$".into();
        s.assets = vec!["llama-*-bin-ubuntu-x64.zip".into()];
        s.sums = "sums.txt".into();
        let items = r.resolve(&s).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].version, "b4100");
        assert_eq!(items[0].sha256, "ab");
        assert_eq!(items[0].size, Some(7));
        assert!(items[0].sums_url.as_deref().unwrap().ends_with("/sums.txt"));

        s.assets = vec!["nothing-*".into()];
        assert!(r.resolve(&s).is_err());
    }

    #[test]
    fn a_missing_latest_release_is_no_release_and_other_statuses_are_not() {
        let srv = serve(&[]);
        let dl = downloader();
        let base = srv.url("");
        let r = resolver(&dl, &base);
        let mut s = http(Resolve::GhLatest);
        s.repo = "o/r".into();
        s.assets = vec!["*".into()];
        let e = r.resolve(&s).unwrap_err();
        assert!(e.downcast_ref::<NoRelease>().is_some(), "{e:#}");
        assert_eq!(e.downcast_ref::<HttpStatus>(), Some(&HttpStatus(404)));
        let text = format!("{e:#}");
        assert!(
            text.contains(&format!("{base}o/r/releases/latest")) && text.contains("HTTP 404"),
            "{text}"
        );

        srv.set(|b| b.status = Some(403));
        let e = r.resolve(&s).unwrap_err();
        assert!(e.downcast_ref::<NoRelease>().is_none(), "{e:#}");
        assert_eq!(e.downcast_ref::<HttpStatus>(), Some(&HttpStatus(403)));
    }

    #[test]
    fn hf_tree_uses_the_lfs_oid() {
        let oid = "aa".repeat(32);
        let tree = format!(
            r#"[{{"type":"directory","path":"sub","size":0}},
                {{"type":"file","path":"sub/model.gguf","size":134,"lfs":{{"oid":"{oid}","size":5000}}}},
                {{"type":"file","path":"README.md","size":10}}]"#
        );
        let srv = serve(&[("api/models/o/m/tree/main?recursive=true", tree.as_bytes())]);
        let dl = downloader();
        let base = srv.url("");
        let r = resolver(&dl, &base);
        let s = Source {
            name: "m".into(),
            kind: Some(Kind::Hf),
            repo: "o/m".into(),
            assets: vec!["*.gguf".into(), "README.md".into()],
            ..Source::default()
        };
        let items = r.resolve(&s).unwrap();
        assert_eq!(items[0].name, "model.gguf");
        assert_eq!(items[0].sha256, oid);
        assert_eq!(items[0].size, Some(5000));
        assert_eq!(items[0].version, &oid[..12]);
        assert!(items[0].url.ends_with("o/m/resolve/main/sub/model.gguf"));
        assert_eq!(items[1].version, "main");
        assert_eq!(items[1].sha256, "");
    }

    #[test]
    fn yaml_lite_reads_flat_entries() {
        let yaml = b"---\n-\n  flavor: alpine-standard\n  iso: alpine-standard-3.24.0-x86_64.iso\n  version: 3.24.0\n  sha256: abc\n  sha512: def\n  size: 12345\n-\n  flavor: alpine-virt\n  iso: alpine-virt-3.24.0-x86_64.iso\n  version: 3.24.0\n";
        let srv = serve(&[("rel/latest-releases.yaml", yaml)]);
        let dl = downloader();
        let r = resolver(&dl, "");
        let mut s = http(Resolve::YamlLite);
        s.url = srv.url("rel/latest-releases.yaml");
        s.assets = vec!["alpine-standard".into()];
        s.sig = ".asc".into();
        let items = r.resolve(&s).unwrap();
        assert_eq!(items.len(), 1);
        let it = &items[0];
        assert_eq!(it.url, srv.url("rel/alpine-standard-3.24.0-x86_64.iso"));
        assert_eq!((it.sha256.as_str(), it.sha512.as_str()), ("abc", "def"));
        assert_eq!(it.size, Some(12345));
        assert_eq!(
            it.sig_url.as_deref(),
            Some(
                srv.url("rel/alpine-standard-3.24.0-x86_64.iso.asc")
                    .as_str()
            )
        );
    }

    #[test]
    fn a_signature_over_the_tar_drops_the_compression_suffix() {
        let srv = serve(&[("fw/linux-firmware-20261019.tar.xz", b"x")]);
        let dl = downloader();
        let r = resolver(&dl, "");
        let mut s = http(Resolve::Static);
        s.urls = vec![srv.url("fw/linux-firmware-20261019.tar.xz")];
        s.sig = ".sign".into();
        s.sig_over = Some(SigOver::Xz);
        let it = r.resolve(&s).unwrap().remove(0);
        assert_eq!(
            it.sig_url.as_deref(),
            Some(srv.url("fw/linux-firmware-20261019.tar.sign").as_str())
        );
    }

    #[test]
    fn file_names_one_filesystem_would_merge_are_refused() {
        for ok in [
            "notes",
            "x.pdf",
            "a~1.tar.gz",
            "a~b.txt",
            "toolong~1.txt",
            "PROGRA~1.TEXT",
            "devdocs_en_c~1_2026-01.zim",
            "v1.0~rc1",
        ] {
            assert!(valid_file_name(ok), "{ok}");
        }
        for bad in [
            "notes.",
            "x.pdf.",
            "x..",
            "x ",
            "PROGRA~1",
            "progra~1.txt",
            "A~12.C",
            "LONGNA~9.",
            ".x",
        ] {
            assert!(!valid_file_name(bad), "{bad}");
        }
    }

    #[test]
    fn static_names_versions_and_side_files() {
        let srv = serve(&[
            ("a/file.bin", b"x"),
            ("a/SUMS", b"s"),
            ("pks/lookup?op=get", b"key"),
        ]);
        let dl = downloader();
        let r = resolver(&dl, "");
        let mut s = http(Resolve::Static);
        s.urls = vec![srv.url("a/file.bin")];
        s.sums = "{file}.sha256".into();
        s.sums_sig = ".sig".into();
        let it = r.resolve(&s).unwrap().remove(0);
        assert_eq!(it.name, "file.bin");
        assert!(
            it.version.len() == 16 && it.version.bytes().all(|b| b.is_ascii_hexdigit()),
            "the ETag without its quotes: {}",
            it.version
        );
        assert_eq!(it.size, Some(1));
        assert_eq!(
            it.sums_url.as_deref(),
            Some(srv.url("a/file.bin.sha256").as_str())
        );
        assert_eq!(
            it.sums_sig_url.as_deref(),
            Some(srv.url("a/file.bin.sha256.sig").as_str())
        );

        // A key file is named by `assets` and versioned by its content.
        let mut keyfile = http(Resolve::Static);
        keyfile.urls = vec![srv.url("pks/lookup?op=get")];
        keyfile.assets = vec!["key.asc".into()];
        keyfile.stored = "musl".into();
        let it = r.resolve(&keyfile).unwrap().remove(0);
        assert_eq!(it.name, "key.asc");
        assert_eq!(it.version, hex(&Sha256::digest(b"key")[..8]));

        // A sums file may not take the name of a download.
        let mut clash = http(Resolve::Static);
        clash.urls = vec![srv.url("a/file.bin"), srv.url("a/SUMS")];
        clash.sums = "SUMS".into();
        let err = r.resolve(&clash).unwrap_err();
        assert!(format!("{err:#}").contains("collides"), "{err:#}");
        // Also when only the case differs: on exFAT or NTFS they are one file.
        clash.sums = "sums".into();
        let err = r.resolve(&clash).unwrap_err();
        assert!(format!("{err:#}").contains("collides"), "{err:#}");

        // Two downloads whose names differ only in case are one file there too.
        let mut cased = http(Resolve::Static);
        cased.urls = vec![srv.url("a/file.bin"), srv.url("a/SUMS")];
        cased.assets = vec!["ch01.pdf".into(), "CH01.pdf".into()];
        let err = r.resolve(&cased).unwrap_err();
        assert!(
            format!("{err:#}").contains("bad or duplicate file name \"CH01.pdf\""),
            "{err:#}"
        );

        // exFAT, vfat and Win32 store `x.pdf.` as `x.pdf`: one file for two downloads.
        cased.assets = vec!["x.pdf".into(), "x.pdf.".into()];
        let err = r.resolve(&cased).unwrap_err();
        assert!(
            format!("{err:#}").contains("bad or duplicate file name \"x.pdf.\""),
            "{err:#}"
        );
        // A sums file named so would be renamed under the stage and deleted as a stray.
        let mut dotted = http(Resolve::Static);
        dotted.urls = vec![srv.url("a/file.bin")];
        dotted.sums = "SUMS.".into();
        let err = r.resolve(&dotted).unwrap_err();
        assert!(
            format!("{err:#}").contains("\"SUMS.\" is unsafe"),
            "{err:#}"
        );

        // Names that would leave the staging directory are refused.
        let mut t = http(Resolve::Static);
        t.urls = vec![srv.url("a/file.bin")];
        t.assets = vec!["../evil".into()];
        assert!(r.resolve(&t).is_err());
    }

    #[test]
    fn a_static_source_stops_between_heads_when_asked() {
        let srv = serve(&[("a/1.pdf", b"1"), ("a/2.pdf", b"2"), ("a/3.pdf", b"3")]);
        let dl = downloader();
        let asked = std::sync::atomic::AtomicUsize::new(0);
        let stop = || asked.fetch_add(1, std::sync::atomic::Ordering::Relaxed) >= 1;
        let r = Resolver {
            stop: &stop,
            ..resolver(&dl, "")
        };
        let mut s = http(Resolve::Static);
        s.urls = ["a/1.pdf", "a/2.pdf", "a/3.pdf"]
            .map(|p| srv.url(p))
            .to_vec();
        let err = r.resolve(&s).unwrap_err();
        assert!(err.is::<Stopped>(), "{err:#}");
        assert_eq!(srv.hits().len(), 1);

        // A server that never answers HEAD keeps the label from run to run.
        srv.set(|b| {
            b.replies.insert("a/2.pdf".into(), (405, String::new()));
        });
        let items = resolver(&dl, "").resolve(&s).unwrap();
        assert_eq!(items[1].version, "static");
        assert_ne!(items[0].version, "static");

        // So does one that refuses HEAD with a status it gives every time (a WAF's 403, a
        // dynamic endpoint's 404): the GET may well work, and the set must not fail for it.
        for status in [403, 404, 400] {
            srv.set(|b| {
                b.replies.insert("a/2.pdf".into(), (status, String::new()));
            });
            let items = resolver(&dl, "").resolve(&s).unwrap();
            assert_eq!(items[1].version, "static", "{status}");
        }
    }

    #[test]
    fn only_a_head_failure_that_may_pass_fails_the_resolve() {
        let status = |s| anyhow::Error::new(HttpStatus(s)).context("https://h/f via https://h/f");
        for s in [400, 401, 403, 404, 405, 410, 451, 501] {
            assert!(no_head(&status(s)), "{s}");
        }
        for s in [408, 429, 500, 502, 503, 504] {
            assert!(!no_head(&status(s)), "{s}");
        }
        assert!(!no_head(&anyhow::Error::new(Stopped)));
        assert!(!no_head(&anyhow::anyhow!(
            "https://h/f: io: Connection refused"
        )));
    }
}
