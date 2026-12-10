//! Resolvers over ordinary HTML pages: `scrape` picks the newest linked file, `crawl` takes a
//! small flat tree of pages. Pages are hostile input: size and link caps, https only, results
//! confined to an allowlist (scrape) or the start page's directory (crawl).

use super::href::{self, Link};
use super::listing::{join, percent_bytes, percent_decode, ver_cmp};
use super::{Item, Resolver, dir_url, hex, name_byte, short_alias, url_base, valid_file_name};
use crate::catalog::Source;
use crate::net::download::HttpStatus;
use anyhow::{Context, Result, bail};
use regex::Regex;
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt::Write as _;

/// One page, in bytes. The largest index used (the WG14 document log) is about 1 MiB.
const PAGE_LIMIT: u64 = 8 << 20;
const MAX_LINKS: usize = 50_000;
/// `dirs` pages tried, newest first, before a scrape gives up: a new year's page may not
/// list a draft yet.
const DIR_TRIES: usize = 3;

/// The numbers in a version, left to right, then the letters it ends in, then the whole
/// string: `2_10` and `2.11` compare by 2,10 against 2,11 whatever the separators, and an
/// errata letter outranks none and an earlier one (`6_5` < `6.5a`, `2_8_A` < `2.8B`,
/// `6_0_Errata_A` < `6_0_ErrataB` < `6_0_C`) without the separators' bytes deciding. A
/// percent escape is a separator: the 20 of `2_6%20Errata%20A` is no number.
fn newer(a: &str, b: &str) -> Ordering {
    fn plain(s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        let mut rest = s;
        while let Some(c) = rest.chars().next() {
            let escape = rest.as_bytes().get(..3).is_some_and(|e| {
                e[0] == b'%' && e[1].is_ascii_hexdigit() && e[2].is_ascii_hexdigit()
            });
            let n = if escape { 3 } else { c.len_utf8() };
            out.push(if escape { '_' } else { c });
            rest = &rest[n..];
        }
        out
    }
    fn nums(s: &str) -> Vec<u64> {
        s.split(|c: char| !c.is_ascii_digit())
            .filter(|d| !d.is_empty())
            .map(|d| d.parse().unwrap_or(u64::MAX))
            .collect()
    }
    fn letters(s: &str) -> String {
        let run = s
            .rsplit(|c: char| !c.is_ascii_alphabetic())
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
        // `ErrataA`, written with no separator, is the letter A: the run "errataa" would
        // otherwise rank by its 'e', above a later `Errata_B` or `C`.
        match run.strip_prefix("errata") {
            Some(letter) if !letter.is_empty() => letter.to_string(),
            _ => run,
        }
    }
    let (pa, pb) = (plain(a), plain(b));
    nums(&pb)
        .cmp(&nums(&pa))
        .then_with(|| letters(&pb).cmp(&letters(&pa)))
        .then_with(|| ver_cmp(b, a))
}

/// A linked file's name: `url_base` decoded, with a space (`%20`), a byte sequence that is
/// not UTF-8 or any other character a file name may not hold turned into one `_`, so the
/// file is still taken rather than refused by `resolve`, which fails the whole set, or left
/// out. A trailing dot, which FAT, exFAT and Win32 strip, is a `_` too, and so is the `~` of
/// an 8.3 alias shape. A name still invalid (not starting with a letter or digit) is left for
/// `resolve` to refuse.
fn held_name(base: &str) -> String {
    let mut name: String = String::from_utf8_lossy(&percent_bytes(base))
        .chars()
        .map(|c| match u8::try_from(c) {
            Ok(b) if name_byte(b) => c,
            _ => '_',
        })
        .collect();
    let dots = name.len() - name.trim_end_matches('.').len();
    name.truncate(name.len() - dots);
    name.extend(std::iter::repeat_n('_', dots));
    if short_alias(&name) {
        name = name.replace('~', "_");
    }
    name
}

/// `join`, with every byte a URL may not hold raw (space, DEL, non-ASCII; `href` already
/// refuses other controls) percent-encoded as a browser sends it: a hand-written
/// `href="Lecture 1.pdf"` is `Lecture%201.pdf` on the wire, and the raw form would fail the
/// request or `check_url`, and with it the whole set, on every run.
fn link(base: &str, href: &str) -> Option<String> {
    let u = join(base, href)?;
    let mut out = String::with_capacity(u.len());
    for b in u.bytes() {
        if b <= b' ' || b >= 0x7f {
            let _ = write!(out, "%{b:02X}");
        } else {
            out.push(char::from(b));
        }
    }
    Some(out)
}

/// `scheme://authority`'s authority, lower-cased; `None` with userinfo, which would put the
/// real host after an `@` that a naive reader takes for part of the name.
fn authority(url: &str) -> Option<String> {
    let rest = url.split_once("://")?.1;
    let auth = rest.split(['/', '?', '#']).next()?;
    (!auth.is_empty() && !auth.contains('@')).then(|| auth.to_ascii_lowercase())
}

impl Resolver<'_> {
    /// An absolute https URL (http only on the test loopback), so `javascript:`, `data:`,
    /// `mailto:` and scheme-relative tricks never become a fetch.
    fn web(&self, url: &str) -> bool {
        (url.starts_with("https://") || (self.plain_http && url.starts_with("http://")))
            && authority(url).is_some()
    }

    fn page_links(&self, url: &str) -> Result<(Vec<Link>, Vec<u8>)> {
        let body = self.get(url, PAGE_LIMIT)?;
        let links = href::links(&String::from_utf8_lossy(&body), MAX_LINKS)
            .with_context(|| super::shown(url))?;
        Ok((links, body))
    }

    /// The newest files a page links to. `pattern` runs on each anchor's absolute URL: the
    /// group named `v` (else the first) is the version, an optional group `f` the family, and
    /// each family keeps its newest `top` versions. `text` must match the link's text and the
    /// rest of its table row. With `dirs`, the newest link matching it is the page searched,
    /// and an older one only when that page has no matching link at all.
    pub(super) fn scrape(&self, s: &Source) -> Result<Vec<Item>> {
        let re = Regex::new(&s.pattern)?;
        let text = (!s.text.is_empty())
            .then(|| Regex::new(&s.text))
            .transpose()?;
        let pages = if s.dirs.is_empty() {
            vec![s.url.clone()]
        } else {
            let (links, _) = self.page_links(&s.url)?;
            let dirs = Regex::new(&s.dirs)?;
            let mut found: Vec<(String, String)> = Vec::new();
            let mut seen = HashSet::new();
            for l in links.iter().filter(|l| l.anchor) {
                let Some(u) = link(&s.url, &l.href).filter(|u| self.allowed(s, u)) else {
                    continue;
                };
                if let Some(g) = dirs.captures(&u)
                    && seen.insert(u.clone())
                {
                    let v = g.name("v").or_else(|| g.get(1)).map_or("", |m| m.as_str());
                    found.push((u.clone(), v.to_string()));
                }
            }
            found.sort_by(|a, b| newer(&a.1, &b.1));
            found.into_iter().take(DIR_TRIES).map(|(u, _)| u).collect()
        };
        if pages.is_empty() {
            bail!("{}: no link matches {}", s.url, s.dirs);
        }
        for page in &pages {
            let (links, body) = self.page_links(page)?;
            let links = if s.product_data {
                product_links(&String::from_utf8_lossy(&body))?
            } else {
                links
            };
            let items = self.pick(s, &re, text.as_ref(), page, &links)?;
            if !items.is_empty() {
                return Ok(items);
            }
        }
        let pages: Vec<String> = pages.iter().map(|p| super::shown(p)).collect();
        bail!("{}: no link matches {}", pages.join(", "), s.pattern)
    }

    /// The newest of one page's links that match, none when nothing does.
    fn pick(
        &self,
        s: &Source,
        re: &Regex,
        text: Option<&Regex>,
        page: &str,
        links: &[Link],
    ) -> Result<Vec<Item>> {
        let mut cands: Vec<(String, String, Item)> = Vec::new();
        let mut seen = HashSet::new();
        let mut refused = Vec::new();
        for l in links.iter().filter(|l| l.anchor) {
            let Some(u) = link(page, &l.href).filter(|u| self.web(u)) else {
                continue;
            };
            let Some(g) = re.captures(&u) else { continue };
            if text.is_some_and(|t| !t.is_match(&l.text)) || !seen.insert(u.clone()) {
                continue;
            }
            if !self.allowed(s, &u) {
                refused.push(u);
                continue;
            }
            let group = |n: &str| g.name(n).map_or("", |m| m.as_str()).to_string();
            let ver = g
                .name("v")
                .or_else(|| g.get(1))
                .map_or("", |m| m.as_str())
                .to_string();
            let name = held_name(url_base(&u));
            cands.push((
                group("f"),
                ver.clone(),
                Item {
                    name,
                    url: u,
                    version: ver,
                    ..Item::default()
                },
            ));
        }
        // A page whose only matches are off `hosts` is upstream moving the files: falling
        // back to an older `dirs` page would leave the result quietly stale.
        // A few name the move; the page chooses how many there are.
        if cands.is_empty() && !refused.is_empty() {
            let more = match refused.len() {
                n @ 4.. => format!(" (and {} more)", n - 3),
                _ => String::new(),
            };
            let named: Vec<String> = refused.iter().take(3).map(|u| super::shown(u)).collect();
            bail!(
                "{}: the links matching {} point outside hosts {:?}: {}{more}",
                super::shown(page),
                s.pattern,
                s.hosts,
                named.join(" ")
            );
        }
        if cands.is_empty() {
            return Ok(Vec::new());
        }
        let mut items = keep_newest(cands, s.top.max(1));
        if let [only] = s.assets.as_slice() {
            if items.len() != 1 {
                bail!(
                    "{}: {} links match, but assets names a single file",
                    super::shown(page),
                    items.len()
                );
            }
            items[0].name.clone_from(only);
        }
        Ok(items)
    }

    fn allowed(&self, s: &Source, url: &str) -> bool {
        self.web(url) && authority(url).is_some_and(|a| s.hosts.contains(&a))
    }

    /// The pages under the start page's directory, breadth first: HTML pages (`.html`, `.htm`)
    /// up to `depth` hops from `url` are read for links (anchors, images, stylesheets), and
    /// every other file there is taken as it is. Links with a query, into a subdirectory or out
    /// of the directory are not followed. Passing `max_pages` files or `max_bytes` of HTML
    /// fails the resolve: a cut-off tree must not become a version. A linked file that answers
    /// 404 or 410 is a dead link, left out with a warning: the catalog has no way to exclude
    /// it, so failing would stop the source until upstream fixes the page. `publish` names it
    /// among the files the tree lost. A HEAD refused with a status the server gives every time
    /// (405, 403, ...) keeps the label "static"; any other failed HEAD fails the resolve
    /// (`no_head`).
    pub(super) fn crawl(&self, s: &Source) -> Result<Vec<Item>> {
        let prefix = dir_url(&s.url).to_string();
        let mut seen: HashSet<String> = HashSet::from([s.url.clone()]);
        let mut queue = VecDeque::from([(s.url.clone(), 0usize)]);
        let mut read: u64 = 0;
        let mut items = Vec::new();
        while let Some((url, hops)) = queue.pop_front() {
            // Mapped as `scrape` maps it, never left out: a dropped file is a cut-off tree. A
            // name still invalid fails the resolve in `resolve`.
            let name = held_name(url_base(&url));
            // Refused before it is fetched, not only in `resolve`: a name that does not start
            // with a letter or digit may be one a server reads as a parent directory (`..;x`,
            // `.. `, `...`), which `flat` cannot list in full.
            if !valid_file_name(&name) {
                bail!("bad or duplicate file name {name:?}");
            }
            if percent_decode(url_base(&url)).as_deref() != Some(name.as_str()) {
                tracing::warn!(
                    "{}: {} saved as {name}; the pages' links to it miss it offline",
                    s.name,
                    super::shown(&url)
                );
            }
            let page = std::path::Path::new(&name)
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("html") || e.eq_ignore_ascii_case("htm"));
            let dead = |e: &anyhow::Error| {
                let gone = hops > 0
                    && matches!(e.downcast_ref::<HttpStatus>(), Some(HttpStatus(404 | 410)));
                if gone {
                    tracing::warn!("{}: dead link left out: {e:#}", s.name);
                }
                gone
            };
            if !page {
                let mut it = Item {
                    name,
                    url,
                    version: "static".into(),
                    ..Item::default()
                };
                match self.head_version(&mut it) {
                    Ok(()) => {}
                    Err(e) if dead(&e) => continue,
                    Err(e) if super::no_head(&e) => {}
                    // No answer at all, or a stop: up to `max_pages` more HEADs, each with its
                    // full timeout and retries, would hold the download lane for hours. A 408,
                    // 429 or 5xx may pass by the next run and change the label (`no_head`).
                    Err(e) => return Err(e),
                }
                items.push(it);
                continue;
            }
            let (links, body) = match self.page_links(&url) {
                Err(e) if dead(&e) => continue,
                r => r?,
            };
            read = read.saturating_add(u64::try_from(body.len()).unwrap_or(u64::MAX));
            if read > s.max_bytes {
                bail!("{}: crawl read more than {} bytes", s.url, s.max_bytes);
            }
            // A page's version is its content: the resolver read it anyway, and an HTML page
            // often has no validator. Not a hash for `verify`, which would vouch for itself;
            // and since a page changes whenever upstream edits it, it is taken as served
            // rather than held to the first hash seen at its URL.
            items.push(Item {
                name,
                version: hex(&Sha256::digest(&body)[..8]),
                url: url.clone(),
                as_served: true,
                ..Item::default()
            });
            if hops >= s.depth {
                continue;
            }
            for l in &links {
                let Some(u) = link(&url, &l.href) else {
                    continue;
                };
                // Decoded too: `%2e%2e`, `..%2Fx` or `..%5Cx` is no file in this directory,
                // and a server may resolve it outside.
                let flat = u.strip_prefix(&prefix).is_some_and(|rest| {
                    let name = percent_bytes(rest);
                    !rest.contains(['/', '?'])
                        && !name.is_empty()
                        && !name.contains(&b'/')
                        && !name.contains(&b'\\')
                        && name != b"."
                        && name != b".."
                });
                if !flat || !self.web(&u) || !seen.insert(u.clone()) {
                    continue;
                }
                if seen.len() > s.max_pages {
                    bail!("{}: crawl found more than {} files", s.url, s.max_pages);
                }
                queue.push_back((u, hops + 1));
            }
        }
        Ok(items)
    }
}

/// Each family's newest `top` versions, in page order.
fn keep_newest(cands: Vec<(String, String, Item)>, top: usize) -> Vec<Item> {
    let mut families: HashMap<&str, Vec<&str>> = HashMap::new();
    for c in &cands {
        families.entry(&c.0).or_default().push(&c.1);
    }
    let mut keep: HashSet<(String, String)> = HashSet::new();
    for (fam, mut vers) in families {
        vers.sort_by(|a, b| newer(a, b));
        vers.dedup();
        for v in vers.into_iter().take(top) {
            keep.insert((fam.to_string(), v.to_string()));
        }
    }
    cands
        .into_iter()
        .filter(|c| keep.contains(&(c.0.clone(), c.1.clone())))
        .map(|c| c.2)
        .collect()
}

/// The files of SQLite's download page, whose anchors are filled in by JavaScript: the
/// `PRODUCT,VERSION,RELATIVE-URL,SIZE,SHA3` lines of the comment it keeps for scripts, each as
/// an anchor whose text is the whole line. The SHA3 column is the same server vouching for
/// itself, so it is left to TOFU like every scraped file. Hrefs follow `href::links`' rules.
fn product_links(page: &str) -> Result<Vec<Link>> {
    let Some((_, rest)) = page.split_once("<!-- Download product data for scripts to read") else {
        return Ok(Vec::new());
    };
    let comment = rest.split_once("-->").map_or(rest, |(c, _)| c);
    let mut links = Vec::new();
    for line in comment.lines().map(str::trim) {
        let mut cols = line.split(',');
        let (Some("PRODUCT"), Some(_), Some(href)) = (cols.next(), cols.next(), cols.next()) else {
            continue;
        };
        let href = href.split('#').next().unwrap_or_default();
        if href.is_empty()
            || href.len() > 4096
            || href.bytes().any(|b| b == b'\\' || b < b' ' || b == 0x7f)
        {
            continue;
        }
        if links.len() == MAX_LINKS {
            bail!("more than {MAX_LINKS} product lines");
        }
        links.push(Link {
            href: href.to_string(),
            anchor: true,
            text: line.to_string(),
        });
    }
    Ok(links)
}

#[cfg(test)]
mod tests {
    use super::super::tests::{downloader, resolver, serve, total_order};
    use super::*;
    use crate::catalog::{Catalog, Kind, Resolve};

    #[test]
    fn ranks_by_the_numbers_in_a_version() {
        let mut v = ["2_9", "2.11", "2_10_A_Aug8", "2_10", "10.0", "6_5a", "6_5"];
        v.sort_by(|a, b| newer(a, b));
        assert_eq!(
            v,
            ["10.0", "6_5a", "6_5", "2.11", "2_10_A_Aug8", "2_10", "2_9"]
        );
        assert_eq!(newer("5008", "4950"), Ordering::Less);
        assert_eq!(newer("99999999999999999999999", "1"), Ordering::Less);
        // Equal numbers: the errata letter decides, never the separator's byte ('.' < '_').
        for (later, earlier) in [
            ("6.5a", "6_5"),
            ("2.8B", "2_8_A"),
            ("2.8B", "2_8"),
            ("6.6_Errata_A", "6.6"),
            ("2_6_Errata_B", "2_6%20Errata%20A"),
            ("6_5A", "6.5"),
            // An errata letter with no separator before it ranks by that letter alone.
            ("2_12_Errata_B", "2_12_ErrataA"),
            ("2_12_C", "2_12_ErrataA"),
            ("2_11_B", "2_11_ErrataA"),
            ("6_0_Errata_B", "6_0_ErrataA"),
            ("6_0_ErrataB", "6_0_Errata_A"),
            ("2_12_ErrataA", "2_12"),
        ] {
            assert_eq!(newer(later, earlier), Ordering::Less, "{later} > {earlier}");
            assert_eq!(
                newer(earlier, later),
                Ordering::Greater,
                "{later} > {earlier}"
            );
        }
        total_order(newer);
    }

    #[test]
    fn a_link_name_a_file_cannot_hold_is_mapped_not_refused() {
        let page = br#"<a href="/res/UEFI_Spec_2_11.pdf">a</a>
            <a href="/res/UEFI%20Spec%202_12%20Jan%202027.pdf">b</a>"#;
        let srv = serve(&[("specifications", page)]);
        let dl = downloader();
        let r = resolver(&dl, "");
        let pattern = r"/res/UEFI(?:_|%20)Spec(?:_|%20)(?P<v>\d+_\d+)[^/]*\.pdf$";
        let s = scrape(srv.url("specifications"), &host(&srv), pattern);
        let items = r.resolve(&s).unwrap();
        let got: Vec<_> = items
            .iter()
            .map(|i| (i.name.as_str(), i.version.as_str()))
            .collect();
        assert_eq!(got, [("UEFI_Spec_2_12_Jan_2027.pdf", "2_12")]);
        assert_eq!(
            items[0].url,
            srv.url("res/UEFI%20Spec%202_12%20Jan%202027.pdf")
        );

        // A non-ASCII character is one `_`; a name still invalid, or two links that map to
        // one name, fail the resolve.
        for (page, want) in [
            (
                br#"<a href="/res/UEFI_Spec_2_13%E2%80%93x.pdf">a</a>"#.as_slice(),
                Ok("UEFI_Spec_2_13_x.pdf"),
            ),
            // A raw space is sent as `%20`, never refused by `check_url`.
            (
                br#"<a href="/res/UEFI Spec 2_13 x.pdf">a</a>"#.as_slice(),
                Ok("UEFI_Spec_2_13_x.pdf"),
            ),
            // Escapes that are not UTF-8 (a Latin-1 é) are no reason to skip the newest file.
            (
                br#"<a href="/res/UEFI_Spec_2_12.pdf">a</a> <a href="/res/UEFI_Spec_2_13%E9.pdf">b</a>"#,
                Ok("UEFI_Spec_2_13_.pdf"),
            ),
            (
                br#"<a href="/res/UEFI_Spec_2_13_x.pdf">a</a> <a href="/res/UEFI%20Spec%202_13%20x.pdf">b</a>"#,
                Err("duplicate file name"),
            ),
        ] {
            let srv = serve(&[("specifications", page)]);
            let s = scrape(srv.url("specifications"), &host(&srv), pattern);
            match (r.resolve(&s), want) {
                (Ok(items), Ok(name)) => assert_eq!(items[0].name, name),
                (Err(e), Err(want)) => assert!(format!("{e:#}").contains(want), "{e:#}"),
                (got, _) => panic!("{:?}", got.map(|i| i[0].name.clone())),
            }
        }
        let srv = serve(&[("p", br#"<a href="/res/%20x.pdf">a</a>"#.as_slice())]);
        let s = scrape(srv.url("p"), &host(&srv), r"/res/(?P<v>.*x)\.pdf$");
        let err = format!("{:#}", r.resolve(&s).unwrap_err());
        assert!(
            err.contains("bad or duplicate file name \"_x.pdf\""),
            "{err}"
        );
    }

    #[test]
    fn authorities() {
        assert_eq!(authority("https://UEFI.org/x").as_deref(), Some("uefi.org"));
        assert_eq!(authority("https://h:8443?q").as_deref(), Some("h:8443"));
        assert_eq!(authority("https://uefi.org@evil.example/x"), None);
        assert_eq!(authority("https:///x"), None);
        assert_eq!(authority("javascript:alert(1)"), None);
    }

    fn scrape(url: String, host: &str, pattern: &str) -> Source {
        Source {
            name: "s".into(),
            kind: Some(Kind::Http),
            resolve: Some(Resolve::Scrape),
            url,
            pattern: pattern.into(),
            hosts: vec![host.into()],
            ..Source::default()
        }
    }

    fn host(srv: &crate::net::testserver::Server) -> String {
        authority(&srv.url("")).unwrap()
    }

    /// The shape of the WG21 papers index: a table row per paper, the title in a later cell.
    const PAPERS: &[u8] = br#"<table>
        <tr><th>WG21 Number</th><th>Title</th></tr>
        <tr><td><a href="n4950.pdf">N4950</a></td><td>Working Draft, Standard for Programming Language C++</td></tr>
        <tr><td><a href="n5008.pdf">N5008</a></td><td>Working Draft, Programming Languages &mdash; C++</td></tr>
        <tr><td><a href="n5009.pdf">N5009</a></td><td>Editors' Report, Programming Languages &mdash; C++</td></tr>
        <tr><td><a href="p9999r0.pdf">P9999R0</a></td><td>Comments on the Working Draft</td></tr>
        <tr><td><a href="javascript:void('n9000.pdf')">N9000</a></td><td>Working Draft, Programming Languages C++</td></tr>
        <tr><td><a href="data:application/pdf,n9001.pdf">N9001</a></td><td>Working Draft, Programming Languages C++</td></tr>
        <tr><td><a href="https://evil.example/papers/n9002.pdf">N9002</a></td><td>Working Draft, Programming Languages C++</td></tr>
        </table>"#;

    #[test]
    fn picks_the_newest_working_draft_by_row_text() {
        let srv = serve(&[("papers/2026/", PAPERS)]);
        let dl = downloader();
        let r = resolver(&dl, "");
        let mut s = scrape(
            srv.url("papers/2026/"),
            &host(&srv),
            r"/papers/\d{4}/n(\d+)\.pdf$",
        );
        s.text = r"(?i)^N\d+ Working Draft,? (?:Standard for )?Programming Languages?\b".into();
        let items = r.resolve(&s).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].url, srv.url("papers/2026/n5008.pdf"));
        assert!(
            items[0].sha256.is_empty() && items[0].sums_url.is_none(),
            "left to TOFU"
        );
        assert_eq!(
            (items[0].name.as_str(), items[0].version.as_str()),
            ("n5008.pdf", "5008")
        );

        s.top = 2;
        let names: Vec<_> = r.resolve(&s).unwrap().into_iter().map(|i| i.name).collect();
        assert_eq!(names, ["n4950.pdf", "n5008.pdf"]);

        // Off-allowlist links are refused, and the error says so.
        s.pattern = r"n(9\d+)\.pdf".into();
        let err = format!("{:#}", r.resolve(&s).unwrap_err());
        assert!(
            err.contains("outside hosts") && err.contains("evil.example"),
            "{err}"
        );
        assert!(
            !err.contains("javascript") && !err.contains("data:"),
            "{err}"
        );
    }

    #[test]
    fn dirs_walks_back_to_a_page_that_lists_one() {
        let index = br#"<a href="2024/">2024</a> <a href="2025/">2025</a> <a href="2026/">2026</a>
            <a href="https://evil.example/papers/2099/">2099</a> <a href="../">up</a>"#;
        let srv = serve(&[
            ("papers/", index),
            (
                "papers/2026/",
                br#"<tr><td><a href="p1.pdf">P1</a><td>Not a draft</tr>"#,
            ),
            ("papers/2025/", PAPERS),
        ]);
        let dl = downloader();
        let r = resolver(&dl, "");
        let mut s = scrape(srv.url("papers/"), &host(&srv), r"/n(\d+)\.pdf$");
        s.dirs = r"/papers/(\d{4})/$".into();
        s.text = "Working Draft, Programming".into();
        let items = r.resolve(&s).unwrap();
        assert_eq!(items[0].url, srv.url("papers/2025/n5008.pdf"));
        let paths: Vec<_> = srv.hits().into_iter().map(|h| h.path).collect();
        assert_eq!(paths, ["papers/", "papers/2026/", "papers/2025/"]);
    }

    #[test]
    fn a_newest_draft_on_another_host_is_an_error_not_a_fallback() {
        let index = br#"<a href="2025/">2025</a> <a href="2026/">2026</a>"#;
        let moved = br#"<tr><td><a href="https://elsewhere.example/papers/2026/n5100.pdf">N5100</a>
            <td>Working Draft, Programming Languages C++</tr>"#;
        let srv = serve(&[
            ("papers/", index),
            ("papers/2026/", moved),
            ("papers/2025/", PAPERS),
        ]);
        let dl = downloader();
        let r = resolver(&dl, "");
        let mut s = scrape(
            srv.url("papers/"),
            &host(&srv),
            r"/papers/\d{4}/n(\d+)\.pdf$",
        );
        s.dirs = r"/papers/(\d{4})/$".into();
        s.text = "Working Draft, Programming".into();
        let err = format!("{:#}", r.resolve(&s).unwrap_err());
        assert!(
            err.contains("outside hosts") && err.contains("elsewhere.example"),
            "{err}"
        );
        let paths: Vec<_> = srv.hits().into_iter().map(|h| h.path).collect();
        assert_eq!(paths, ["papers/", "papers/2026/"]);
    }

    #[test]
    fn the_off_host_error_names_a_few_links_and_counts_the_rest() {
        let page = (0..1000).fold(String::new(), |mut s, i| {
            let _ = write!(s, "<a href=https://elsewhere.example/n{i}.pdf>{i}</a>");
            s
        });
        let srv = serve(&[("papers/", page.as_bytes())]);
        let dl = downloader();
        let r = resolver(&dl, "");
        let s = scrape(srv.url("papers/"), &host(&srv), r"/n(\d+)\.pdf$");
        let err = format!("{:#}", r.resolve(&s).unwrap_err());
        assert!(
            err.contains("elsewhere.example/n0.pdf") && err.contains("(and 997 more)"),
            "{err}"
        );
        assert!(err.len() < 400, "{err}");

        // A long link is cut in the error, and one past the href cap never becomes a link.
        let long = |c: &str, n: usize| format!("https://elsewhere.example/{}.pdf", c.repeat(n));
        let page = format!(
            "<a href={}>a</a><a href={}>b</a>",
            long("x", 3000),
            long("y", 5000)
        );
        let srv = serve(&[("papers/", page.as_bytes())]);
        let s = scrape(srv.url("papers/"), &host(&srv), r"/(x+|y+)\.pdf$");
        let err = format!("{:#}", r.resolve(&s).unwrap_err());
        assert!(err.contains("elsewhere.example/xxx"), "{err}");
        assert!(!err.contains("yyy") && !err.contains("more)"), "{err}");
        assert!(err.len() < 600, "{err}");
    }

    #[test]
    fn families_and_a_named_single_result() {
        let page =
            br#"<a href="/res/UEFI_Spec_2_9.pdf">a</a> <a href="/res/UEFI_Spec_2.11.pdf">b</a>
            <a href="/res/UEFI_Spec_2_10_Aug29.pdf">c</a> <a href="/res/UEFI_PI_Spec_1_9.pdf">pi</a>
            <a href="/res/ACPI_Spec_6_5a_Final.pdf">d</a> <a href="/res/ACPI_Spec_6_5.pdf">e</a>"#;
        let srv = serve(&[("specifications", page)]);
        let dl = downloader();
        let r = resolver(&dl, "");
        let mut s = scrape(
            srv.url("specifications"),
            &host(&srv),
            r"/res/(?P<f>UEFI|ACPI)_Spec_(?P<v>\d+[._]\d+[A-Za-z0-9._]*)\.pdf$",
        );
        let names: Vec<_> = r.resolve(&s).unwrap().into_iter().map(|i| i.name).collect();
        assert_eq!(names, ["UEFI_Spec_2.11.pdf", "ACPI_Spec_6_5a_Final.pdf"]);

        s.pattern = r"/res/UEFI_Spec_(?P<v>[\d._]+[A-Za-z0-9_]*)\.pdf$".into();
        s.assets = vec!["uefi-spec.pdf".into()];
        let it = r.resolve(&s).unwrap().remove(0);
        assert_eq!(
            (it.name.as_str(), it.version.as_str()),
            ("uefi-spec.pdf", "2.11")
        );
        s.top = 2;
        assert!(r.resolve(&s).is_err(), "two results under one name");
    }

    /// The catalog's own scrape sources against their pages as fetched on 2026-12-10, at
    /// their real URLs: what the resolver would pick from each.
    #[test]
    fn catalog_scrapes_pick_from_the_saved_pages() {
        let cat = Catalog::embedded().unwrap();
        let dl = downloader();
        let r = Resolver {
            plain_http: false,
            ..resolver(&dl, "")
        };
        let ldd3: Vec<String> = (0..=18)
            .map(|n| format!("ch{n:02}.pdf"))
            .chain(
                [
                    "COPYRIGHT.pdf",
                    "TITLE.pdf",
                    "ldr3IX.fm.pdf",
                    "ldr3TOC.fm.pdf",
                ]
                .map(String::from),
            )
            .collect();
        let cases: [(&str, &str, Vec<&str>, Vec<&str>); 3] = [
            (
                "uefi-acpi",
                include_str!("testdata/uefi-specifications.html"),
                vec!["ACPI_Spec_6.6.pdf", "UEFI_Spec_Final_2.11.pdf"],
                vec!["6.6", "2.11"],
            ),
            (
                "ldd3",
                include_str!("testdata/lwn-ldd3.html"),
                ldd3.iter().map(String::as_str).collect(),
                Vec::new(),
            ),
            (
                "sqlite-docs",
                include_str!("testdata/sqlite-download.html"),
                vec!["sqlite-doc-3550000.zip"],
                vec!["3550000"],
            ),
        ];
        let find = |name: &str| {
            cat.sets
                .iter()
                .flat_map(|s| &s.sources)
                .find(|s| s.name == name)
                .unwrap()
        };
        for (name, page, mut want, vers) in cases {
            let s = find(name);
            assert!(s.on() && s.todo.is_empty(), "{name}");
            let links = if s.product_data {
                product_links(page).unwrap()
            } else {
                href::links(page, MAX_LINKS).unwrap()
            };
            let text = (!s.text.is_empty()).then(|| Regex::new(&s.text).unwrap());
            let items = r
                .pick(
                    s,
                    &Regex::new(&s.pattern).unwrap(),
                    text.as_ref(),
                    &s.url,
                    &links,
                )
                .unwrap();
            let mut names: Vec<&str> = items.iter().map(|i| i.name.as_str()).collect();
            if vers.is_empty() {
                names.sort_unstable();
                want.sort_unstable();
            } else {
                let got: Vec<&str> = items.iter().map(|i| i.version.as_str()).collect();
                assert_eq!(got, vers, "{name}");
            }
            assert_eq!(names, want, "{name}");
            for it in &items {
                assert!(
                    super::super::valid_file_name(&it.name),
                    "{name}: {}",
                    it.name
                );
                assert!(
                    it.url.starts_with("https://") && it.sha256.is_empty(),
                    "{}",
                    it.url
                );
            }
        }
    }

    /// uefi.org's naming as its page has it: the errata wins over its base whatever the
    /// separators, each errata letter counts, and a `%20` name is a file name.
    #[test]
    fn catalog_uefi_acpi_ranks_errata_and_maps_spaces() {
        let cat = Catalog::embedded().unwrap();
        let dl = downloader();
        let r = Resolver {
            plain_http: false,
            ..resolver(&dl, "")
        };
        let uefi = cat
            .sets
            .iter()
            .flat_map(|s| &s.sources)
            .find(|s| s.name == "uefi-acpi")
            .unwrap();
        let re = Regex::new(&uefi.pattern).unwrap();
        let newest = |files: &[&str], extra: &str| {
            let page = files.iter().fold(extra.to_string(), |mut p, f| {
                let _ = write!(
                    p,
                    r#"<a href="https://uefi.org/sites/default/files/resources/{f}">x</a>"#
                );
                p
            });
            let links = href::links(&page, MAX_LINKS).unwrap();
            let items = r.pick(uefi, &re, None, &uefi.url, &links).unwrap();
            items
                .into_iter()
                .map(|i| {
                    assert!(super::super::valid_file_name(&i.name), "{}", i.name);
                    (i.name, i.version)
                })
                .collect::<Vec<_>>()
        };
        for (files, want) in [
            (
                &["ACPI_Spec_6_5_Aug29.pdf", "ACPI_Spec_6.5a_Final.pdf"][..],
                ("ACPI_Spec_6.5a_Final.pdf", "6.5a"),
            ),
            (
                &[
                    "UEFI_Spec_2_8_final.pdf",
                    "UEFI_Spec_2_8_A_Feb14.pdf",
                    "UEFI%20Spec%202.8B%20May%202020.pdf",
                ],
                ("UEFI_Spec_2.8B_May_2020.pdf", "2.8B"),
            ),
            (
                &["ACPI_Spec_6.6.pdf", "ACPI_Spec_6.6_Errata_A.pdf"],
                ("ACPI_Spec_6.6_Errata_A.pdf", "6.6_Errata_A"),
            ),
            (
                &[
                    "UEFI%20Spec%202_6.pdf",
                    "UEFI%20Spec%202_6%20Errata%20A%20final.pdf",
                    "UEFI_Spec_2_6_Errata_B.pdf",
                ],
                ("UEFI_Spec_2_6_Errata_B.pdf", "2_6_Errata_B"),
            ),
        ] {
            let got = newest(files, "");
            assert_eq!(got, [(want.0.to_string(), want.1.to_string())], "{files:?}");
        }
        // The next release named the way 2.5 to 2.8B were, on the saved page.
        let got = newest(
            &["UEFI%20Spec%202_12%20Jan%202027.pdf"],
            include_str!("testdata/uefi-specifications.html"),
        );
        let want = [
            ("ACPI_Spec_6.6.pdf", "6.6"),
            ("UEFI_Spec_2_12_Jan_2027.pdf", "2_12"),
        ];
        assert_eq!(got, want.map(|(n, v)| (n.to_string(), v.to_string())));
    }

    #[test]
    fn product_lines_follow_the_href_rules() {
        // The product-data comment's base is the page: an absolute line elsewhere is refused.
        let cat = Catalog::embedded().unwrap();
        let s = cat
            .sets
            .iter()
            .flat_map(|s| &s.sources)
            .find(|s| s.name == "sqlite-docs")
            .unwrap();
        let page = "<!-- Download product data for scripts to read\n\
            PRODUCT,3.55.0,https://evil.example/2026/sqlite-doc-3550000.zip,1,ab\n\
            PRODUCT,3.55.0,2026/sqlite-doc-3540000.zip#x,1,ab\nPRODUCT,3.55.0\nPRODUCT,1,a\\b,1\n-->\n\
            PRODUCT,3.56.0,2026/sqlite-doc-3560000.zip,1,ab";
        let links = product_links(page).unwrap();
        let hrefs: Vec<&str> = links.iter().map(|l| l.href.as_str()).collect();
        assert_eq!(
            hrefs,
            [
                "https://evil.example/2026/sqlite-doc-3550000.zip",
                "2026/sqlite-doc-3540000.zip"
            ]
        );
        let dl = downloader();
        let items = resolver(&dl, "")
            .pick(s, &Regex::new(&s.pattern).unwrap(), None, &s.url, &links)
            .unwrap();
        let urls: Vec<&str> = items.iter().map(|i| i.url.as_str()).collect();
        assert_eq!(urls, ["https://www.sqlite.org/2026/sqlite-doc-3540000.zip"]);
        assert_eq!(product_links("no comment").unwrap().len(), 0);
    }

    #[test]
    fn product_data_replaces_the_anchors() {
        let page = br#"<a href="hp1.html">sqlite-doc-3550000.zip</a>
            <!-- Download product data for scripts to read
            PRODUCT,VERSION,RELATIVE-URL,SIZE-IN-BYTES,SHA3-HASH
            PRODUCT,3.55.0,2026/sqlite-src-3550000.zip,1,ab
            PRODUCT,3.55.0,2026/sqlite-doc-3550000.zip,1,ab
            -->"#;
        let srv = serve(&[("download.html", page)]);
        let dl = downloader();
        let r = resolver(&dl, "");
        let mut s = scrape(
            srv.url("download.html"),
            &host(&srv),
            r"/\d{4}/sqlite-doc-(\d+)\.zip$",
        );
        s.product_data = true;
        let items = r.resolve(&s).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].url, srv.url("2026/sqlite-doc-3550000.zip"));
        s.product_data = false;
        let err = format!("{:#}", r.resolve(&s).unwrap_err());
        assert!(err.contains("no link matches"), "{err}");
    }

    #[test]
    fn a_page_over_the_link_cap_or_the_size_cap_fails() {
        let many = "<a href=x.pdf>x</a>".repeat(MAX_LINKS + 1);
        // A link that would match, so only the size cap can fail the page.
        let mut big = b"<a href=x.pdf>x</a>".to_vec();
        big.resize(usize::try_from(PAGE_LIMIT).unwrap() + 1, b' ');
        let fits = &big[..usize::try_from(PAGE_LIMIT).unwrap()];
        let srv = serve(&[("many", many.as_bytes()), ("big", &big), ("fits", fits)]);
        let dl = downloader();
        let r = resolver(&dl, "");
        for (page, want) in [("many", "more than 50000 links"), ("big", "larger than")] {
            let s = scrape(srv.url(page), &host(&srv), r"(x)\.pdf");
            let err = format!("{:#}", r.resolve(&s).unwrap_err());
            assert!(err.contains(want), "{page}: {err}");
        }
        let s = scrape(srv.url("fits"), &host(&srv), r"(x)\.pdf");
        assert_eq!(r.resolve(&s).unwrap()[0].name, "x.pdf");
    }

    fn crawl(url: String) -> Source {
        Source {
            name: "gabi".into(),
            kind: Some(Kind::Http),
            resolve: Some(Resolve::Crawl),
            url,
            depth: 3,
            max_pages: 50,
            max_bytes: 1 << 20,
            ..Source::default()
        }
    }

    #[test]
    fn crawls_a_flat_tree_and_nothing_else() {
        let contents = br#"<a href="ch4.intro.html">4</a> <a href="ch4.symtab.html#binding">sym</a>
            <a href="ch5.intro.html">5</a> <a href="../">up</a> <a href="../../index.html">home</a>
            <a href="sub/page.html">sub</a> <a href="search.html?q=elf">q</a>
            <a href="https://evil.example/latest/x.html">off</a> <a href="mailto:a@b">m</a>
            <a href="javascript:go()">js</a> <a href="%2e%2e">dots</a> <a href="..%2Fx.html">enc</a>
            <img src="fig.gif"> <link rel=stylesheet href="style.css">
            <a href="gone.html">dead page</a> <a href="gone.pdf">dead file</a>"#;
        let srv = serve(&[
            ("gabi/latest/contents.html", contents),
            (
                "gabi/latest/ch4.intro.html",
                br#"<a href="contents.html">toc</a> <a href="ch4.eheader.html">eh</a>"#,
            ),
            ("gabi/latest/ch4.symtab.html", b"symbols"),
            ("gabi/latest/ch5.intro.html", b"five"),
            (
                "gabi/latest/ch4.eheader.html",
                br#"<a href="deep.html">deeper than depth</a>"#,
            ),
            ("gabi/latest/deep.html", b"d"),
            ("gabi/latest/fig.gif", b"GIF89a"),
            ("gabi/latest/style.css", b"a{}"),
        ]);
        let dl = downloader();
        let r = resolver(&dl, "");
        let mut s = crawl(srv.url("gabi/latest/contents.html"));
        s.depth = 2;
        let items = r.resolve(&s).unwrap();
        let names: Vec<_> = items.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "contents.html",
                "ch4.intro.html",
                "ch4.symtab.html",
                "ch5.intro.html",
                "fig.gif",
                "style.css",
                "ch4.eheader.html",
            ]
        );
        assert_eq!(items[3].version, hex(&Sha256::digest(b"five")[..8]));
        assert!(
            items.iter().all(|i| i.sha256.is_empty()),
            "never self-vouched"
        );
        // Pages change whenever upstream edits them; the other files stay trust on first use.
        for it in &items {
            let file = ["fig.gif", "style.css"].contains(&it.name.as_str());
            assert_eq!(it.as_served, !file, "{}", it.name);
        }
        let paths: Vec<_> = srv.hits().into_iter().map(|h| h.path).collect();
        assert!(
            paths
                .iter()
                .all(|p| p.starts_with("gabi/latest/") && !p.contains("deep")),
            "{paths:?}"
        );

        s.max_pages = 5;
        let err = format!("{:#}", r.resolve(&s).unwrap_err());
        assert!(err.contains("more than 5 files"), "{err}");
        s.max_pages = 50;
        s.max_bytes = 100;
        let err = format!("{:#}", r.resolve(&s).unwrap_err());
        assert!(err.contains("more than 100 bytes"), "{err}");

        // Only a dead link is left out; a missing start page is no tree at all.
        s.max_bytes = 1 << 20;
        s.url = srv.url("gabi/latest/gone.html");
        let err = format!("{:#}", r.resolve(&s).unwrap_err());
        assert!(err.contains("404"), "{err}");
    }

    #[test]
    fn a_crawl_maps_names_a_file_cannot_hold() {
        let index = r#"<a href="Lecture%201.pdf">1</a> <a href="Notes%E9.txt">n</a>
            <a href="%2e%2e">dots</a> <a href="..%2Fx.html">slash</a> <a href="..%5Cx.html">bs</a>
            <a href="%2E">dot</a> <a href="Lecture 1.pdf">raw</a> <a href="Part 2.html">p</a>
            <a href="Café.pdf">c</a>"#
            .as_bytes();
        let srv = serve(&[
            ("t/index.html", index),
            ("t/Lecture%201.pdf", b"pdf"),
            ("t/Notes%E9.txt", b"txt"),
            ("t/Part%202.html", b"part"),
            ("t/Caf%C3%A9.pdf", b"cafe"),
        ]);
        let dl = downloader();
        let r = resolver(&dl, "");
        let items = r.resolve(&crawl(srv.url("t/index.html"))).unwrap();
        let got: Vec<_> = items
            .iter()
            .map(|i| (i.name.as_str(), i.url.as_str()))
            .collect();
        assert_eq!(
            got,
            [
                ("index.html", srv.url("t/index.html").as_str()),
                ("Lecture_1.pdf", srv.url("t/Lecture%201.pdf").as_str()),
                ("Notes_.txt", srv.url("t/Notes%E9.txt").as_str()),
                // A raw space or non-ASCII href is sent encoded, as a browser sends it, and
                // the raw `Lecture 1.pdf` is the same file as `Lecture%201.pdf`.
                ("Part_2.html", srv.url("t/Part%202.html").as_str()),
                ("Caf_.pdf", srv.url("t/Caf%C3%A9.pdf").as_str()),
            ]
        );
        let paths: Vec<_> = srv.hits().into_iter().map(|h| h.path).collect();
        let tree = [
            "t/index.html",
            "t/Lecture%201.pdf",
            "t/Notes%E9.txt",
            "t/Part%202.html",
            "t/Caf%C3%A9.pdf",
        ];
        assert!(
            paths.iter().all(|p| tree.contains(&p.as_str())),
            "{paths:?}"
        );

        // A trailing dot, which exFAT and vfat strip, and the `~` of an 8.3 alias shape are
        // mapped too: `x.pdf.` would otherwise be one file with `x.pdf` there.
        let srv = serve(&[
            (
                "t/index.html",
                br#"<a href="x.pdf">a</a> <a href="x.pdf.">b</a> <a href="notes..">n</a>
                    <a href="PROGRA~1.TXT">p</a>"#,
            ),
            ("t/x.pdf", b"a"),
            ("t/x.pdf.", b"b"),
            ("t/notes..", b"n"),
            ("t/PROGRA~1.TXT", b"p"),
        ]);
        let items = r.resolve(&crawl(srv.url("t/index.html"))).unwrap();
        let got: Vec<_> = items.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(
            got,
            ["index.html", "x.pdf", "x.pdf_", "notes__", "PROGRA_1.TXT"]
        );

        // A mapped name that is still no file name fails the crawl, never shrinks it.
        let srv = serve(&[
            ("t/index.html", br#"<a href="%20x.pdf">x</a>"#),
            ("t/%20x.pdf", b"x"),
        ]);
        let err = format!(
            "{:#}",
            r.resolve(&crawl(srv.url("t/index.html"))).unwrap_err()
        );
        assert!(
            err.contains("bad or duplicate file name \"_x.pdf\""),
            "{err}"
        );

        // ... and is never requested: a server may read `..;x` or `.. ` as the parent.
        for (href, name) in [("..;x", ".._x"), ("..%20", ".._"), ("...", "___")] {
            let page = format!(r#"<a href="{href}">x</a>"#);
            let srv = serve(&[("t/index.html", page.as_bytes())]);
            let err = format!(
                "{:#}",
                r.resolve(&crawl(srv.url("t/index.html"))).unwrap_err()
            );
            assert!(
                err.contains(&format!("bad or duplicate file name {name:?}")),
                "{err}"
            );
            let paths: Vec<_> = srv.hits().into_iter().map(|h| h.path).collect();
            assert_eq!(paths, ["t/index.html"], "{href}");
        }
    }

    /// A start page linking `n` files, all of them served.
    fn flat_tree(n: usize) -> crate::net::testserver::Server {
        let index = (0..n).fold(String::new(), |mut s, i| {
            let _ = write!(s, "<a href=f{i}.pdf>{i}</a>");
            s
        });
        let mut b = crate::net::testserver::Behaviour::new(Vec::new());
        let mut routes = HashMap::from([("t/index.html".to_string(), index.into_bytes())]);
        routes.extend((0..n).map(|i| (format!("t/f{i}.pdf"), b"pdf".to_vec())));
        b.routes = Some(routes);
        crate::net::testserver::Server::start("127.0.0.1", b)
    }

    #[test]
    fn a_crawl_stops_between_requests_when_asked() {
        let srv = flat_tree(20);
        let dl = downloader();
        let asked = std::sync::atomic::AtomicUsize::new(0);
        let stop = || asked.fetch_add(1, std::sync::atomic::Ordering::Relaxed) >= 4;
        let r = Resolver {
            stop: &stop,
            ..resolver(&dl, "")
        };
        let err = r.resolve(&crawl(srv.url("t/index.html"))).unwrap_err();
        assert!(err.is::<crate::queue::Stopped>(), "{err:#}");
        // The page and three HEADs; nothing after the stop.
        assert_eq!(srv.hits().len(), 4);
    }

    #[test]
    fn a_crawl_head_without_an_answer_fails_the_resolve() {
        let srv = flat_tree(5);
        // A redirect loop gets no usable answer, like a host that never replies, but at once.
        srv.set(|b| {
            b.redirects.insert("t/f1.pdf".into(), "f1.pdf".into());
        });
        let dl = downloader();
        let r = resolver(&dl, "");
        let err = format!(
            "{:#}",
            r.resolve(&crawl(srv.url("t/index.html"))).unwrap_err()
        );
        assert!(err.contains("redirects"), "{err}");
        let paths: Vec<_> = srv.hits().into_iter().map(|h| h.path).collect();
        assert!(!paths.iter().any(|p| p == "t/f2.pdf"), "{paths:?}");

        // A refusal with a status the server gives every time (HEAD not allowed, a WAF's 403)
        // leaves the label for the download.
        let srv = flat_tree(2);
        for status in [405, 403] {
            srv.set(|b| {
                b.replies.insert("t/f0.pdf".into(), (status, String::new()));
            });
            let items = r.resolve(&crawl(srv.url("t/index.html"))).unwrap();
            let names: Vec<_> = items.iter().map(|i| i.name.as_str()).collect();
            assert_eq!(names, ["index.html", "f0.pdf", "f1.pdf"], "{status}");
            assert_eq!(items[1].version, "static", "{status}");
        }
    }

    #[test]
    fn a_crawl_link_loop_ends() {
        let srv = serve(&[
            (
                "t/a.html",
                br#"<a href="b.html">b</a> <a href="a.html">self</a>"#,
            ),
            (
                "t/b.html",
                br#"<a href="./a.html">a</a> <a href="b.html">b</a>"#,
            ),
        ]);
        let dl = downloader();
        let r = resolver(&dl, "");
        let mut s = crawl(srv.url("t/a.html"));
        s.depth = 10;
        let items = r.resolve(&s).unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(srv.hits().len(), 2);
    }
}
