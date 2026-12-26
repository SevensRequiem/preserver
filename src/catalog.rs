use crate::keys;
use crate::verify::sigsum;
use anyhow::{Context, Result, bail};
use regex::Regex;
use serde::Deserialize;
use std::collections::HashSet;

const EMBEDDED: &str = include_str!("../catalog.toml");

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Catalog {
    #[serde(rename = "set")]
    pub sets: Vec<Set>,
    /// The recovery kit's inputs: fetched like a set into `.state/kit/`, never listed with the
    /// sets, so `select`, `enqueue_all`, INDEX and `public --list` do not see it.
    #[serde(default)]
    pub kit: Option<Set>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Set {
    pub name: String,
    pub title: String,
    #[serde(default, rename = "use")]
    pub usage: String,
    pub priority: u32,
    /// GB, checked against the drive's free space before the set runs.
    pub estimate: f64,
    /// Visible versions; absent means 2.
    #[serde(default)]
    pub keep: usize,
    #[serde(default, rename = "source")]
    pub sources: Vec<Source>,
    /// Subsets `preserver copy` falls back to on a small target; see `Set::variants`.
    #[serde(default, rename = "variant")]
    pub variants: Vec<Variant>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Variant {
    pub name: String,
    pub sources: Vec<String>,
}

/// `preserver copy --sets` takes these besides the catalog sets.
pub(crate) const RESERVED: [&str; 2] = ["personal", "kit"];

impl Set {
    /// The enabled git mirrors and repo trees, which no copy carries, and whether the set has
    /// nothing else.
    pub(crate) fn primary_only(&self) -> (Vec<&str>, bool) {
        let (in_place, versioned): (Vec<_>, Vec<_>) = self
            .sources
            .iter()
            .filter(|s| s.on())
            .partition(|s| s.kind().in_place());
        let whole = versioned.is_empty() && !in_place.is_empty();
        (in_place.iter().map(|s| s.name.as_str()).collect(), whole)
    }

    /// The listed variants plus an implicit "full" with every source, unless one is named so.
    pub(crate) fn variants(&self) -> Vec<Variant> {
        let mut v = self.variants.clone();
        if !v.iter().any(|x| x.name == "full") {
            v.push(Variant {
                name: "full".into(),
                sources: self.sources.iter().map(|s| s.name.clone()).collect(),
            });
        }
        v
    }

    /// GB: the sources' estimates, or the set's own for a variant with every source.
    pub(crate) fn estimate_of(&self, v: &Variant) -> f64 {
        if v.sources.len() == self.sources.len() {
            return self.estimate;
        }
        self.sources
            .iter()
            .filter(|s| v.sources.contains(&s.name))
            .map(|s| s.est)
            .sum()
    }

    /// Defaults `keep`, then checks every source and the variants.
    fn validate(&mut self) -> Result<()> {
        if self.keep == 0 {
            self.keep = 2;
        }
        let mut names = HashSet::new();
        for src in &self.sources {
            src.validate()
                .with_context(|| format!("catalog: {}/{}", self.name, src.name))?;
            if !names.insert(&src.name) {
                bail!("catalog: duplicate source {}/{}", self.name, src.name);
            }
        }
        self.validate_variants()
            .with_context(|| format!("catalog: {}", self.name))
    }

    fn validate_variants(&self) -> Result<()> {
        let mut names = HashSet::new();
        for v in &self.variants {
            if !valid_name(&v.name) || !names.insert(&v.name) {
                bail!("bad or duplicate variant {:?}", v.name);
            }
            if v.sources.is_empty() {
                bail!("variant {} names no sources", v.name);
            }
            if let Some(s) = v
                .sources
                .iter()
                .find(|s| !self.sources.iter().any(|x| x.name == **s))
            {
                bail!(
                    "variant {} names {s:?}, which is no source of the set",
                    v.name
                );
            }
        }
        Ok(())
    }
}

/// `Http` and `Hf` produce versioned files. `Git` and `Repo` update a mirror in place.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Kind {
    Http,
    Hf,
    Git,
    Repo,
}

impl Kind {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Hf => "hf",
            Self::Git => "git",
            Self::Repo => "repo",
        }
    }

    pub(crate) fn in_place(self) -> bool {
        matches!(self, Self::Git | Self::Repo)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Resolve {
    Static,
    Listing,
    GhLatest,
    GhTags,
    Json,
    YamlLite,
    Scrape,
    Crawl,
}

/// Ceilings on a crawl's own caps, so a catalog typo cannot ask for an unbounded walk.
pub(crate) const CRAWL_MAX_DEPTH: usize = 10;
pub(crate) const CRAWL_MAX_PAGES: usize = 5000;
pub(crate) const CRAWL_MAX_BYTES: u64 = 256 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Extract {
    Kernel,
    Go,
    Rust,
    Node,
    Zig,
}

/// The layout of a `repo` source, which picks its walker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum RepoFormat {
    Fedora,
    Debian,
    Alpine,
}

/// One tree of a Fedora source: its path under the mirror and the metalink that names it.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Tree {
    pub path: String,
    pub metalink: String,
}

/// `sums_sig` of a source whose sums file is signed with preserver's release key.
pub(crate) const MLDSA65: &str = "mldsa65";

/// What a detached signature covers when it isn't the file as downloaded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum SigOver {
    Xz,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Source {
    pub name: String,
    pub kind: Option<Kind>,
    pub url: String,
    pub enabled: Option<bool>,
    pub todo: String,
    pub license: String,
    pub est: f64,

    pub resolve: Option<Resolve>,
    pub urls: Vec<String>,
    pub repo: String,
    pub pattern: String,
    pub assets: Vec<String>,
    pub extract: Option<Extract>,
    pub filter: String,
    pub top: usize,

    /// Suffix of the detached signature next to each file.
    pub sig: String,
    pub sig_over: Option<SigOver>,
    /// The sums file: a name with `{file}`, a glob for listings and releases, or a plain name.
    pub sums: String,
    /// `clear` for a clearsigned sums file, `mldsa65` for preserver's own release signature
    /// (`<sums>.mldsa65` under the compiled-in key), else the suffix of its detached signature.
    pub sums_sig: String,
    pub keyring: String,
    pub signers: Vec<String>,
    pub minisign: String,
    /// The compiled-in Sigsum policy (`keys/sigsum/`) under which `sig` names each file's proof.
    pub sigsum_policy: String,
    /// The submitters' keys, `ssh-ed25519 <base64>` lines without a comment.
    pub sigsum_keys: Vec<String>,
    /// The embedded keyring a downloaded key file must still match.
    pub stored: String,
    /// `[kit]` with `gh-latest` only: a 404 from `releases/latest` is no failure while the
    /// newest kit version has nothing from this source either.
    pub unreleased_ok: bool,

    /// Repo sources only.
    pub format: Option<RepoFormat>,
    pub suites: Vec<String>,
    pub components: Vec<String>,
    pub arches: Vec<String>,
    pub trees: Vec<Tree>,
    /// Listing sources: a regex (`^…/$`) over the directories to descend into, how many of
    /// the newest to take, and a regex for the ones to leave out.
    pub dirs: String,
    pub dir_top: usize,
    pub exclude: String,

    /// Scrape sources: a regex over a link's visible text and the rest of its table row.
    pub text: String,
    /// Scrape sources: the authorities (`host` or `host:port`) a result may point at.
    pub hosts: Vec<String>,
    /// Scrape sources: take the links from the product-data comment of SQLite's download
    /// page, whose anchors JavaScript fills in, instead of from its anchors.
    pub product_data: bool,
    /// Crawl sources: link hops from `url`, files found, and HTML bytes read.
    pub depth: usize,
    pub max_pages: usize,
    pub max_bytes: u64,
}

impl Source {
    pub(crate) fn on(&self) -> bool {
        self.enabled != Some(false)
    }

    /// Set for every source: `validate` refuses a catalog without it.
    pub(crate) fn kind(&self) -> Kind {
        self.kind.unwrap_or(Kind::Http)
    }

    fn validate(&self) -> Result<()> {
        if !valid_name(&self.name) {
            bail!("bad name");
        }
        let Some(kind) = self.kind else {
            bail!("no kind");
        };
        if !self.on() {
            if self.todo.is_empty() {
                bail!("disabled without a todo");
            }
            return Ok(());
        }
        if !self.todo.is_empty() {
            bail!("enabled with a todo: disable it or finish it");
        }
        if let Some(u) = std::iter::once(&self.url)
            .chain(&self.urls)
            .find(|u| !u.is_empty() && !u.starts_with("https://"))
        {
            bail!("{u:?} is not an https url");
        }
        match kind {
            Kind::Git | Kind::Repo if self.url.is_empty() => bail!("needs url"),
            Kind::Hf if self.repo.is_empty() || self.assets.is_empty() => {
                bail!("hf needs repo and assets")
            }
            Kind::Http => match self.resolve {
                None => bail!("needs resolve"),
                Some(Resolve::Json) if self.extract.is_none() => bail!("json needs extract"),
                Some(_) => {}
            },
            _ => {}
        }
        if kind.in_place() {
            let version_dir = Regex::new(r"^\d{4}-\d{2}-\d{2}(-\d+)?$")?;
            if self.name == "git" || version_dir.is_match(&self.name) {
                bail!("reserved name for an in-place source");
            }
        }
        if self.unreleased_ok && self.resolve != Some(Resolve::GhLatest) {
            bail!("unreleased_ok needs resolve = \"gh-latest\"");
        }
        self.validate_format(kind)?;
        self.validate_listing()?;
        self.validate_scrape()?;
        if !self.pattern.is_empty() {
            Regex::new(&self.pattern.replace("{dir}", "x"))?;
        }
        if self.pattern.contains("{dir}") && self.dirs.is_empty() {
            bail!("{{dir}} in pattern needs dirs");
        }
        if let Some(f) = self.signers.iter().find(|f| !valid_fingerprint(f)) {
            bail!("bad signer fingerprint {f:?}");
        }
        if !self.minisign.is_empty() && !valid_minisign_key(&self.minisign) {
            bail!("bad minisign key");
        }
        self.validate_sigsum()?;
        if !self.sums_sig.is_empty() && self.sums.is_empty() {
            bail!("sums_sig needs sums");
        }
        let release = self.sums_sig == MLDSA65;
        if release
            && !(self.keyring.is_empty() && self.signers.is_empty() && self.minisign.is_empty())
        {
            bail!("sums_sig = \"mldsa65\" takes no keyring, signers or minisign");
        }
        // Fail closed here as well as at verification: a signature nothing can check is a bug.
        let signed = !self.sig.is_empty()
            || (!self.sums_sig.is_empty() && !release)
            || self.sig_over.is_some();
        if signed
            && self.minisign.is_empty()
            && self.keyring.is_empty()
            && self.sigsum_policy.is_empty()
        {
            bail!("has a signature but no keyring");
        }
        for ring in [&self.keyring, &self.stored] {
            if !ring.is_empty() && keys::embedded(ring).is_none() {
                bail!("keyring {ring:?} is not in keys/ (fetch and pin it, see keys/fetch.sh)");
            }
        }
        Ok(())
    }
}

impl Source {
    /// The suffix of the sums file's detached signature, if it has one.
    pub(crate) fn sums_sig_suffix(&self) -> Option<&str> {
        match self.sums_sig.as_str() {
            "" | "clear" => None,
            MLDSA65 => Some(".mldsa65"),
            suffix => Some(suffix),
        }
    }

    /// A Sigsum proof is the file's only signature: it covers the file's hash, not a sums file,
    /// and no keyring or minisign key takes part.
    fn validate_sigsum(&self) -> Result<()> {
        if self.sigsum_policy.is_empty() != self.sigsum_keys.is_empty() {
            bail!("sigsum_policy and sigsum_keys go together");
        }
        if self.sigsum_policy.is_empty() {
            return Ok(());
        }
        if keys::policy(&self.sigsum_policy).is_none() {
            bail!(
                "sigsum policy {:?} is not compiled in (keys/sigsum/)",
                self.sigsum_policy
            );
        }
        if let Some(k) = self
            .sigsum_keys
            .iter()
            .find(|k| sigsum::ssh_ed25519(k).is_err())
        {
            bail!("bad sigsum key {k:?}");
        }
        if self.sig.is_empty() {
            bail!("sigsum needs sig, the suffix of each file's proof");
        }
        if !self.keyring.is_empty()
            || !self.minisign.is_empty()
            || !self.signers.is_empty()
            || !self.sums_sig.is_empty()
            || self.sig_over.is_some()
        {
            bail!("sigsum takes no keyring, minisign, signers, sums_sig or sig_over");
        }
        Ok(())
    }

    fn validate_format(&self, kind: Kind) -> Result<()> {
        let Some(format) = self.format else {
            if kind == Kind::Repo {
                bail!("repo needs format");
            }
            if !(self.suites.is_empty()
                && self.components.is_empty()
                && self.arches.is_empty()
                && self.trees.is_empty())
            {
                bail!("suites, components, arches and trees are for repo sources");
            }
            return Ok(());
        };
        if kind != Kind::Repo {
            bail!("format is for repo sources");
        }
        let names = |what: &str, v: &[String]| {
            if v.is_empty() || v.iter().any(|n| !valid_name(n)) {
                bail!("{format:?} needs {what}, each a plain name");
            }
            Ok(())
        };
        match format {
            RepoFormat::Fedora => {
                if !(self.suites.is_empty() && self.components.is_empty() && self.arches.is_empty())
                {
                    bail!("fedora takes trees only");
                }
                if self.trees.is_empty() {
                    bail!("fedora needs trees");
                }
                for t in &self.trees {
                    if t.path.is_empty() || t.path.split('/').any(|seg| !valid_name(seg)) {
                        bail!("bad tree path {:?}", t.path);
                    }
                    if t.metalink.is_empty()
                        || !t
                            .metalink
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"=&_.-".contains(&b))
                    {
                        bail!("bad metalink {:?}", t.metalink);
                    }
                }
            }
            RepoFormat::Debian | RepoFormat::Alpine => {
                if !self.trees.is_empty() {
                    bail!("trees are for fedora");
                }
                names("suites", &self.suites)?;
                names("components", &self.components)?;
                names("arches", &self.arches)?;
                if format == RepoFormat::Debian {
                    if self.keyring.is_empty() || self.signers.is_empty() {
                        bail!("debian needs keyring and signers");
                    }
                    if let Some(f) = self
                        .signers
                        .iter()
                        .find(|f| !keys::listed(&self.keyring, f))
                    {
                        bail!(
                            "signer {f} is not in keys/FINGERPRINTS under {}",
                            self.keyring
                        );
                    }
                } else {
                    key_coverage(&self.arches, keys::ALPINE)?;
                }
            }
        }
        Ok(())
    }

    fn validate_listing(&self) -> Result<()> {
        if self.dirs.is_empty() && self.dir_top == 0 && self.exclude.is_empty() {
            return Ok(());
        }
        if self.resolve == Some(Resolve::Scrape) && self.dir_top == 0 && self.exclude.is_empty() {
            return Ok(());
        }
        if self.resolve != Some(Resolve::Listing) {
            bail!("dirs, dir_top and exclude need resolve = \"listing\" (scrape takes dirs only)");
        }
        if !self.dirs.is_empty() {
            if !(self.dirs.starts_with('^') && self.dirs.ends_with("/$")) {
                bail!("dirs must look like ^...../$");
            }
            Regex::new(&self.dirs)?;
        }
        if !self.exclude.is_empty() {
            Regex::new(&self.exclude)?;
        }
        Ok(())
    }

    fn validate_scrape(&self) -> Result<()> {
        let scrape = self.resolve == Some(Resolve::Scrape);
        let crawl = self.resolve == Some(Resolve::Crawl);
        if !scrape && (!self.text.is_empty() || !self.hosts.is_empty() || self.product_data) {
            bail!("text, hosts and product_data need resolve = \"scrape\"");
        }
        if !crawl && (self.depth > 0 || self.max_pages > 0 || self.max_bytes > 0) {
            bail!("depth, max_pages and max_bytes need resolve = \"crawl\"");
        }
        let grouped = |re: &str| -> Result<bool> { Ok(Regex::new(re)?.captures_len() > 1) };
        if scrape {
            if self.url.is_empty() || self.pattern.is_empty() || self.hosts.is_empty() {
                bail!("scrape needs url, pattern and hosts");
            }
            if !grouped(&self.pattern)? {
                bail!("scrape pattern needs a capture group, the version");
            }
            if !self.dirs.is_empty() && !grouped(&self.dirs)? {
                bail!("scrape dirs needs a capture group, the version");
            }
            if !self.text.is_empty() {
                Regex::new(&self.text)?;
            }
            if let Some(h) = self.hosts.iter().find(|h| !valid_authority(h)) {
                bail!("bad host {h:?}: a lower-case host name, optionally with :port");
            }
            if self.assets.len() > 1 {
                bail!("scrape takes at most one asset, the name of its single result");
            }
        }
        if crawl {
            if self.url.is_empty() || self.url.ends_with('/') || self.url.contains(['?', '#']) {
                bail!("crawl needs a url naming a page, without a query or fragment");
            }
            if !(self.pattern.is_empty()
                && self.assets.is_empty()
                && self.sig.is_empty()
                && self.sums.is_empty())
            {
                bail!("crawl takes no pattern, assets, sig or sums");
            }
            if !(1..=CRAWL_MAX_DEPTH).contains(&self.depth)
                || !(1..=CRAWL_MAX_PAGES).contains(&self.max_pages)
                || !(1..=CRAWL_MAX_BYTES).contains(&self.max_bytes)
            {
                bail!(
                    "crawl needs depth 1..={CRAWL_MAX_DEPTH}, max_pages 1..={CRAWL_MAX_PAGES} and max_bytes 1..={CRAWL_MAX_BYTES}"
                );
            }
        }
        Ok(())
    }
}

fn valid_authority(s: &str) -> bool {
    let (host, port) = s.split_once(':').unwrap_or((s, "1"));
    !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
        && !port.is_empty()
        && port.len() <= 5
        && port.bytes().all(|b| b.is_ascii_digit())
}

/// Every arch of an Alpine source needs a pinned key, or its index could not be verified.
fn key_coverage(arches: &[String], pinned: &[keys::RsaKey<'_>]) -> Result<()> {
    match arches
        .iter()
        .find(|a| !pinned.iter().any(|k| k.arches.contains(&a.as_str())))
    {
        Some(a) => bail!("no pinned alpine key for {a} (keys::ALPINE)"),
        None => Ok(()),
    }
}

/// Safe as one path component: and no leading dot.
pub(crate) fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('.')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn valid_fingerprint(s: &str) -> bool {
    s.len() == 40
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
}

fn valid_minisign_key(s: &str) -> bool {
    let body = s.trim_end_matches('=');
    s.len() - body.len() <= 2
        && (40..=80).contains(&body.len())
        && body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'))
}

impl Catalog {
    pub(crate) fn embedded() -> Result<Self> {
        Self::parse(EMBEDDED)
    }

    pub(crate) fn parse(text: &str) -> Result<Self> {
        let mut c: Self = toml::from_str(text).context("catalog")?;
        let mut seen = HashSet::new();
        for set in &mut c.sets {
            if !valid_name(&set.name)
                || RESERVED.contains(&set.name.as_str())
                || !seen.insert(set.name.clone())
            {
                bail!("catalog: bad, reserved or duplicate set {:?}", set.name);
            }
            if let Some(src) = set.sources.iter().find(|s| s.unreleased_ok) {
                bail!(
                    "catalog: {}/{}: unreleased_ok is for [kit] only",
                    set.name,
                    src.name
                );
            }
            set.validate()?;
        }
        if let Some(kit) = &mut c.kit {
            if kit.name != "kit" {
                bail!("catalog: [kit] must be named \"kit\", not {:?}", kit.name);
            }
            // The kit job fetches versioned files only; an in-place source would be ignored.
            if let Some(src) = kit.sources.iter().find(|s| s.kind().in_place()) {
                bail!(
                    "catalog: kit/{}: the kit takes http and hf sources only",
                    src.name
                );
            }
            kit.validate()?;
        }
        Ok(c)
    }

    /// The named sets in the order given, or all of them. Catalog order is the first-pass order;
    /// otherwise sets run by priority, catalog order within one.
    pub(crate) fn select(&self, names: &[String], first_pass: bool) -> Result<Vec<&Set>> {
        let mut sets: Vec<&Set> = if names.is_empty() {
            self.sets.iter().collect()
        } else {
            names
                .iter()
                .map(|n| {
                    self.sets
                        .iter()
                        .find(|s| s.name == *n)
                        .with_context(|| format!("no set {n:?} in the catalog"))
                })
                .collect::<Result<_>>()?
        };
        if !first_pass {
            sets.sort_by_key(|s| s.priority);
        }
        Ok(sets)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_catalog_loads() {
        let c = Catalog::embedded().unwrap();
        assert!(c.sets.len() > 20, "{} sets", c.sets.len());
        assert_eq!(c.sets[0].name, "keys");
        for src in c.sets.iter().flat_map(|s| &s.sources) {
            for u in std::iter::once(&src.url).chain(&src.urls) {
                assert!(
                    !u.contains("rsync") && !u.contains("::"),
                    "{}: {u}",
                    src.name
                );
            }
        }
        let est = |set: &str, src: &str| {
            let s = c.sets.iter().find(|s| s.name == set).unwrap();
            s.sources.iter().find(|x| x.name == src).unwrap().est
        };
        assert!((est("repo-fedora", "fedora") - 311.0).abs() < f64::EPSILON);
        assert!((est("repo-alpine", "alpine") - 133.0).abs() < f64::EPSILON);
        assert!((est("repo-debian", "debian") - 240.0).abs() < f64::EPSILON);
        let find = |src: &str| {
            c.sets
                .iter()
                .flat_map(|s| &s.sources)
                .find(|s| s.name == src)
                .unwrap()
        };
        for src in [
            "fedora",
            "unicode",
            "rfcs",
            "gcc",
            "musl",
            "gnu-latest",
            "geofabrik-na",
            "stage0-posix",
            "builder-hex0",
            "live-bootstrap",
        ] {
            assert!(find(src).on(), "{src}");
        }
        for src in ["alpine", "debian", "debian-security", "python"] {
            assert!(!find(src).on(), "{src}");
        }
        for src in c
            .sets
            .iter()
            .flat_map(|s| &s.sources)
            .filter(|s| s.kind() == Kind::Repo)
        {
            assert!(src.url.starts_with("https://"), "{}", src.name);
        }
    }

    #[test]
    fn catalog_patterns_match_real_names() {
        let c = Catalog::embedded().unwrap();
        let find = |src: &str| {
            c.sets
                .iter()
                .flat_map(|s| &s.sources)
                .find(|s| s.name == src)
                .unwrap()
        };
        let pat =
            |src: &str, dir: &str| Regex::new(&find(src).pattern.replace("{dir}", dir)).unwrap();
        let dirs = |src: &str| Regex::new(&find(src).dirs).unwrap();

        assert!(pat("musl", "").is_match("releases/musl-1.2.5.tar.gz"));
        assert!(!pat("musl", "").is_match("musl-1.2.5.tar.gz.asc"));

        let geofabrik = pat("geofabrik-na", "");
        for base in [
            "",
            "north-america/",
            "https://download.geofabrik.de/north-america/",
        ] {
            assert!(geofabrik.is_match(&format!("{base}north-america-261201.osm.pbf")));
            assert!(!geofabrik.is_match(&format!("{base}north-america-latest.osm.pbf")));
        }

        let rfc = pat("rfcs", "");
        for (name, want) in [
            ("rfc9000.txt", true),
            ("rfc9000.xml", true),
            ("rfc9000.pdf", false),
            ("rfc-index.txt", false),
        ] {
            assert_eq!(rfc.is_match(name), want, "{name}");
        }

        let uni = pat("unicode", "");
        assert!(uni.is_match("UCD.zip") && uni.is_match("Unihan.zip"));
        assert!(!uni.is_match("UCD.zip.sig"));
        assert!(dirs("unicode").is_match("16.0.0/") && !dirs("unicode").is_match("UNIDATA/"));

        let gcc = pat("gcc", &regex::escape("gcc-15.2.0"));
        assert!(gcc.is_match("gcc-15.2.0.tar.xz") && !gcc.is_match("gcc-15.2.0.tar.gz"));
        assert!(dirs("gcc").is_match("gcc-15.2.0/"));
        assert!(!dirs("gcc").is_match("gcc-15.2.0-RC-20250728/"));

        let gnu = pat("gnu-latest", "");
        for (name, family, ver) in [
            ("coreutils-9.5.tar.xz", "coreutils", "9.5"),
            ("gnutls-3.8.4.tar.xz", "gnutls", "3.8.4"),
        ] {
            let g = gnu.captures(name).unwrap();
            assert_eq!((&g[1], &g[2]), (family, ver), "{name}");
        }
        assert!(!gnu.is_match("emacs-30.1.tar.xz.sig"));
        let gnu_dirs = dirs("gnu-latest");
        let gnu_exclude = Regex::new(&find("gnu-latest").exclude).unwrap();
        assert!(gnu_dirs.is_match("coreutils/") && !gnu_exclude.is_match("coreutils/"));
        assert!(gnu_dirs.is_match("gcc/") && gnu_exclude.is_match("gcc/"));
        // The mirror serves glibc's directory under both names.
        assert!(gnu_exclude.is_match("libc/") && !gnu_exclude.is_match("glibc/"));
        assert!(!gnu_dirs.is_match("gnu-keyring.gpg"));
    }

    #[test]
    fn fedora_isos_are_pinned_to_the_current_release() {
        let c = Catalog::embedded().unwrap();
        let isos: Vec<&Source> = c
            .sets
            .iter()
            .flat_map(|s| &s.sources)
            .filter(|s| s.keyring == "fedora")
            .collect();
        assert_eq!(isos.len(), 4);
        for src in isos {
            assert_eq!(
                src.signers,
                ["4F50A6114CD5C6976A7F1179655A4B02F577861E"],
                "{}",
                src.name
            );
            let re = Regex::new(&src.pattern).unwrap();
            let base = src.name.strip_prefix("fedora-").unwrap();
            let (kind, tail) = match base {
                "workstation" => ("Workstation-Live", ""),
                "kde" => ("KDE-Desktop-Live", ""),
                "server-dvd" => ("Server-dvd", "x86_64-"),
                _ => ("Everything-netinst", "x86_64-"),
            };
            assert!(re.is_match(&format!("Fedora-{kind}-{tail}45-1.1.iso")));
            assert!(!re.is_match(&format!("Fedora-{kind}-{tail}43-1.6.iso")));
        }
    }

    fn one(source: &str) -> String {
        format!(
            "[[set]]\nname = \"s\"\ntitle = \"t\"\npriority = 0\nestimate = 1\n[[set.source]]\n{source}\n"
        )
    }

    #[test]
    fn validation() {
        let cases = [
            ("no kind", "name = \"a\"", "no kind"),
            ("unknown kind", "name = \"a\"\nkind = \"ftp\"", "catalog"),
            (
                "bad name",
                "name = \"../a\"\nkind = \"git\"\nurl = \"https://x\"",
                "bad name",
            ),
            (
                "hidden name",
                "name = \".a\"\nkind = \"git\"\nurl = \"https://x\"",
                "bad name",
            ),
            (
                "disabled without todo",
                "name = \"a\"\nkind = \"git\"\nenabled = false",
                "disabled without a todo",
            ),
            (
                "git without url",
                "name = \"a\"\nkind = \"git\"",
                "needs url",
            ),
            (
                "hf without assets",
                "name = \"a\"\nkind = \"hf\"\nrepo = \"o/r\"",
                "hf needs",
            ),
            (
                "http without resolve",
                "name = \"a\"\nkind = \"http\"",
                "needs resolve",
            ),
            (
                "unknown resolve",
                "name = \"a\"\nkind = \"http\"\nresolve = \"magic\"",
                "catalog",
            ),
            (
                "bad pattern",
                "name = \"a\"\nkind = \"http\"\nresolve = \"listing\"\npattern = \"(\"",
                "s/a",
            ),
            (
                "lower-case signer",
                "name = \"a\"\nkind = \"http\"\nresolve = \"static\"\nsigners = [\"abaf11c65a2970b130abe3c479be3e4300411886\"]",
                "bad signer",
            ),
            (
                "signature without keyring",
                "name = \"a\"\nkind = \"http\"\nresolve = \"static\"\nsig = \".asc\"",
                "no keyring",
            ),
            (
                "unknown keyring",
                "name = \"a\"\nkind = \"http\"\nresolve = \"static\"\nsig = \".asc\"\nkeyring = \"nope\"",
                "not in keys/",
            ),
            (
                "bad minisign key",
                "name = \"a\"\nkind = \"http\"\nresolve = \"static\"\nsig = \".minisig\"\nminisign = \"short\"",
                "bad minisign key",
            ),
            (
                "unknown field",
                "name = \"a\"\nkind = \"git\"\nurl = \"https://x\"\nurll = \"x\"",
                "catalog",
            ),
        ];
        for (name, source, want) in cases {
            let err = format!("{:#}", Catalog::parse(&one(source)).unwrap_err());
            assert!(err.contains(want), "{name}: {err}");
        }
        let ok = Catalog::parse(&one(
            "name = \"a\"\nkind = \"git\"\nenabled = false\ntodo = \"later\"",
        ))
        .unwrap();
        assert_eq!(ok.sets[0].keep, 2);
        let dup = format!(
            "{}{}",
            one("name = \"a\"\nkind = \"git\"\nurl = \"https://x\""),
            one("")
        );
        assert!(Catalog::parse(&dup).is_err(), "duplicate set");
    }

    #[test]
    fn sigsum_validation() {
        const BASE: &str = "name = \"a\"\nkind = \"http\"\nresolve = \"static\"";
        const POLICY: &str = "sigsum_policy = \"sigsum-generic-2025-1\"";
        const KEYS: &str = "sigsum_keys = [\"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAz2WM5CyPLqiNjk7CLl4roDXwKhQ0QExXLebukZEZFS\"]";
        let good = format!("{BASE}\nsig = \".proof\"\n{POLICY}\n{KEYS}");
        let cat = Catalog::parse(&one(&good)).unwrap();
        assert_eq!(cat.sets[0].sources[0].sigsum_keys.len(), 1);
        let cases = [
            (
                "policy without keys",
                format!("{BASE}\nsig = \".proof\"\n{POLICY}"),
                "go together",
            ),
            (
                "keys without policy",
                format!("{BASE}\nsig = \".proof\"\n{KEYS}"),
                "go together",
            ),
            (
                "unknown policy",
                format!(
                    "{BASE}\nsig = \".proof\"\nsigsum_policy = \"sigsum-generic-2024-1\"\n{KEYS}"
                ),
                "not compiled in",
            ),
            (
                "rsa key",
                format!(
                    "{BASE}\nsig = \".proof\"\n{POLICY}\nsigsum_keys = [\"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQC7\"]"
                ),
                "bad sigsum key",
            ),
            (
                "key with a comment",
                good.replace("\"]", " age\"]"),
                "bad sigsum key",
            ),
            (
                "without sig",
                format!("{BASE}\n{POLICY}\n{KEYS}"),
                "sigsum needs sig",
            ),
            (
                "with a keyring",
                format!("{good}\nkeyring = \"rust\""),
                "sigsum takes no keyring",
            ),
            (
                "with minisign",
                format!(
                    "{good}\nminisign = \"RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3\""
                ),
                "sigsum takes no keyring",
            ),
            (
                "with sums_sig",
                format!("{good}\nsums = \"SHA256SUMS\"\nsums_sig = \".asc\""),
                "sigsum takes no keyring",
            ),
            (
                "with sig_over",
                format!("{good}\nsig_over = \"xz\""),
                "sigsum takes no keyring",
            ),
        ];
        for (name, source, want) in cases {
            let err = format!("{:#}", Catalog::parse(&one(&source)).unwrap_err());
            assert!(err.contains(want), "{name}: {err}");
        }
    }

    #[test]
    fn kit_validation() {
        const GH: &str = "name = \"a\"\nkind = \"http\"\nresolve = \"gh-latest\"\nrepo = \"o/r\"\nassets = [\"*\"]\nlicense = \"MIT\"";
        let c = Catalog::embedded().unwrap();
        let kit = c.kit.as_ref().unwrap();
        assert_eq!(kit.name, "kit");
        assert!(c.sets.iter().all(|s| s.name != "kit"));
        let names: Vec<&str> = kit.sources.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, ["age", "preserver"]);
        assert!(!kit.sources[0].unreleased_ok && !kit.sources[0].sigsum_keys.is_empty());
        assert!(kit.sources[1].unreleased_ok);

        let kit = |name: &str, source: &str| {
            format!(
                "{}[kit]\nname = \"{name}\"\ntitle = \"t\"\npriority = 0\nestimate = 1\n[[kit.source]]\n{source}\n",
                one("name = \"g\"\nkind = \"git\"\nurl = \"https://x\"")
            )
        };
        let ok = Catalog::parse(&kit("kit", &format!("{GH}\nunreleased_ok = true"))).unwrap();
        assert!(ok.kit.unwrap().sources[0].unreleased_ok);
        let cases = [
            ("misnamed", kit("tools", GH), "must be named \"kit\""),
            (
                "unreleased_ok in a set",
                one(&format!("{GH}\nunreleased_ok = true")),
                "unreleased_ok is for [kit] only",
            ),
            (
                "unreleased_ok without gh-latest",
                kit(
                    "kit",
                    "name = \"a\"\nkind = \"http\"\nresolve = \"static\"\nurls = [\"https://x/a\"]\nunreleased_ok = true",
                ),
                "unreleased_ok needs resolve",
            ),
            (
                "in-place source",
                kit("kit", "name = \"a\"\nkind = \"git\"\nurl = \"https://x\""),
                "http and hf sources only",
            ),
            (
                "duplicate source",
                format!("{}[[kit.source]]\n{GH}\n", kit("kit", GH)),
                "duplicate source kit/a",
            ),
        ];
        for (name, text, want) in cases {
            let err = format!("{:#}", Catalog::parse(&text).unwrap_err());
            assert!(err.contains(want), "{name}: {err}");
        }
    }

    #[test]
    fn release_signature_validation() {
        const GH: &str = "name = \"a\"\nkind = \"http\"\nresolve = \"gh-latest\"\nrepo = \"o/r\"\nassets = [\"*\"]\nlicense = \"MIT\"";
        let c = Catalog::embedded().unwrap();
        let preserver = &c.kit.as_ref().unwrap().sources[1];
        assert_eq!(
            (preserver.name.as_str(), preserver.sums_sig.as_str()),
            ("preserver", MLDSA65)
        );
        assert_eq!(preserver.sums_sig_suffix(), Some(".mldsa65"));

        let src = one(&format!(
            "{GH}\nsums = \"SHA256SUMS\"\nsums_sig = \"mldsa65\""
        ));
        let ok = Catalog::parse(&src).unwrap();
        assert_eq!(ok.sets[0].sources[0].sums_sig, MLDSA65);
        let signed = format!("{GH}\nsums = \"SHA256SUMS\"\nsums_sig = \"mldsa65\"");
        let cases = [
            (
                "without sums",
                format!("{GH}\nsums_sig = \"mldsa65\""),
                "sums_sig needs sums",
            ),
            (
                "with a keyring",
                format!("{signed}\nkeyring = \"fedora\""),
                "takes no keyring",
            ),
            (
                "with signers",
                format!("{signed}\nsigners = [\"{}\"]", "A".repeat(40)),
                "takes no keyring",
            ),
            (
                "with minisign",
                format!(
                    "{signed}\nminisign = \"RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3\""
                ),
                "takes no keyring",
            ),
            (
                "with sigsum",
                format!(
                    "{signed}\nsig = \".proof\"\nsigsum_policy = \"sigsum-generic-2025-1\"\nsigsum_keys = [\"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIM1WpnEswJLPzvXJDiswowy48U+G+G1kmgwUE2eaRHZG\"]"
                ),
                "sigsum takes no keyring",
            ),
            (
                "with a per-file signature",
                format!("{signed}\nsig = \".sig\""),
                "has a signature but no keyring",
            ),
        ];
        for (name, text, want) in cases {
            let err = format!("{:#}", Catalog::parse(&one(&text)).unwrap_err());
            assert!(err.contains(want), "{name}: {err}");
        }
    }

    #[test]
    fn mirror_source_validation() {
        let cases = [
            (
                "git over http",
                "name = \"a\"\nkind = \"git\"\nurl = \"http://x\"",
                "not an https url",
            ),
            (
                "static url over ftp",
                "name = \"a\"\nkind = \"http\"\nresolve = \"static\"\nurls = [\"https://x\", \"ftp://y\"]",
                "not an https url",
            ),
            (
                "enabled with a todo",
                "name = \"a\"\nkind = \"git\"\nurl = \"https://x\"\ntodo = \"later\"",
                "enabled with a todo",
            ),
            (
                "reserved name git",
                "name = \"git\"\nkind = \"git\"\nurl = \"https://x\"",
                "reserved name",
            ),
            (
                "version-like name",
                "name = \"2026-11-18-2\"\nkind = \"git\"\nurl = \"https://x\"",
                "reserved name",
            ),
            (
                "repo without format",
                "name = \"a\"\nkind = \"repo\"\nurl = \"https://x\"",
                "needs format",
            ),
            (
                "format on a git source",
                "name = \"a\"\nkind = \"git\"\nurl = \"https://x\"\nformat = \"alpine\"",
                "format is for repo",
            ),
            (
                "fedora without trees",
                "name = \"a\"\nkind = \"repo\"\nurl = \"https://x\"\nformat = \"fedora\"",
                "fedora needs trees",
            ),
            (
                "fedora tree path escapes",
                "name = \"a\"\nkind = \"repo\"\nurl = \"https://x\"\nformat = \"fedora\"\ntrees = [{ path = \"../x\", metalink = \"repo=f45\" }]",
                "bad tree path",
            ),
            (
                "fedora metalink with a slash",
                "name = \"a\"\nkind = \"repo\"\nurl = \"https://x\"\nformat = \"fedora\"\ntrees = [{ path = \"a/b\", metalink = \"x/y\" }]",
                "bad metalink",
            ),
            (
                "debian without signers",
                "name = \"a\"\nkind = \"repo\"\nurl = \"https://x\"\nformat = \"debian\"\nsuites = [\"trixie\"]\ncomponents = [\"main\"]\narches = [\"amd64\"]\nkeyring = \"fedora\"",
                "keyring and signers",
            ),
            (
                "alpine without arches",
                "name = \"a\"\nkind = \"repo\"\nurl = \"https://x\"\nformat = \"alpine\"\nsuites = [\"v3.24\"]\ncomponents = [\"main\"]",
                "needs arches",
            ),
            (
                "dirs without listing",
                "name = \"a\"\nkind = \"http\"\nresolve = \"static\"\ndirs = \"^a/$\"",
                "need resolve",
            ),
            (
                "bad dirs shape",
                "name = \"a\"\nkind = \"http\"\nresolve = \"listing\"\ndirs = \"a\"",
                "dirs must look like",
            ),
            (
                "dir in pattern without dirs",
                "name = \"a\"\nkind = \"http\"\nresolve = \"listing\"\npattern = \"{dir}x\"",
                "needs dirs",
            ),
        ];
        for (name, source, want) in cases {
            let err = format!("{:#}", Catalog::parse(&one(source)).unwrap_err());
            assert!(err.contains(want), "{name}: {err}");
        }
        for good in [
            "name = \"a\"\nkind = \"repo\"\nurl = \"https://x\"\nformat = \"fedora\"\ntrees = [{ path = \"releases/45/Everything\", metalink = \"repo=fedora-45&arch=x86_64\" }]",
            "name = \"a\"\nkind = \"repo\"\nurl = \"https://x\"\nformat = \"debian\"\nsuites = [\"trixie\"]\ncomponents = [\"main\"]\narches = [\"amd64\"]\nkeyring = \"debian-cd\"\nsigners = [\"DF9B9C49EAA9298432589D76DA87E80D6294BE9B\"]",
            "name = \"a\"\nkind = \"http\"\nresolve = \"listing\"\ndirs = \"^gcc-\\\\d+/$\"\npattern = \"{dir}x\"",
        ] {
            Catalog::parse(&one(good)).unwrap_or_else(|e| panic!("{good}: {e:#}"));
        }
    }

    #[test]
    fn key_validation() {
        let cases = [
            (
                "alpine with no pinned key",
                "name = \"a\"\nkind = \"repo\"\nurl = \"https://x\"\nformat = \"alpine\"\nsuites = [\"v3.24\"]\ncomponents = [\"main\"]\narches = [\"x86_64\"]",
                "no pinned alpine key",
            ),
            (
                "debian signer not in FINGERPRINTS",
                "name = \"a\"\nkind = \"repo\"\nurl = \"https://x\"\nformat = \"debian\"\nsuites = [\"trixie\"]\ncomponents = [\"main\"]\narches = [\"amd64\"]\nkeyring = \"debian-cd\"\nsigners = [\"0000000000000000000000000000000000000000\"]",
                "not in keys/FINGERPRINTS",
            ),
            (
                "debian signer under another keyring",
                "name = \"a\"\nkind = \"repo\"\nurl = \"https://x\"\nformat = \"debian\"\nsuites = [\"trixie\"]\ncomponents = [\"main\"]\narches = [\"amd64\"]\nkeyring = \"fedora\"\nsigners = [\"DF9B9C49EAA9298432589D76DA87E80D6294BE9B\"]",
                "not in keys/FINGERPRINTS",
            ),
        ];
        for (name, source, want) in cases {
            let err = format!("{:#}", Catalog::parse(&one(source)).unwrap_err());
            assert!(err.contains(want), "{name}: {err}");
        }
    }

    #[test]
    fn alpine_key_coverage() {
        let key = |arches: &'static [&'static str]| keys::RsaKey {
            name: "k.rsa.pub",
            arches,
            pem: "",
        };
        let arches = |v: &[&str]| v.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
        let pinned = [key(&["x86_64"]), key(&["aarch64", "armv7"])];
        assert!(key_coverage(&arches(&["x86_64", "aarch64"]), &pinned).is_ok());
        let err = key_coverage(&arches(&["x86_64", "riscv64"]), &pinned).unwrap_err();
        assert!(err.to_string().contains("riscv64"), "{err}");
        assert!(key_coverage(&arches(&["x86_64"]), &[]).is_err());
    }

    #[test]
    fn scrape_validation() {
        const SCRAPE: &str = "name = \"a\"\nkind = \"http\"\nresolve = \"scrape\"\nurl = \"https://h/p\"\npattern = 'n(\\d+)\\.pdf$'\nhosts = [\"h\"]";
        for good in [
            SCRAPE.to_string(),
            format!("{SCRAPE}\ntext = 'Working Draft'\ndirs = '/(\\d{{4}})/$'"),
            format!("{SCRAPE}\nassets = [\"one.pdf\"]"),
            SCRAPE.replace("[\"h\"]", "[\"h.example:8443\"]"),
        ] {
            Catalog::parse(&one(&good)).unwrap_or_else(|e| panic!("{good}: {e:#}"));
        }
        let cases = [
            (
                "scrape without hosts",
                SCRAPE.replace("hosts = [\"h\"]", ""),
                "needs url, pattern and hosts",
            ),
            (
                "scrape without a group",
                SCRAPE.replace("n(\\d+)", "n\\d+"),
                "capture group",
            ),
            (
                "dirs without a group",
                format!("{SCRAPE}\ndirs = '/x/$'"),
                "dirs needs a capture group",
            ),
            (
                "upper-case host",
                SCRAPE.replace("[\"h\"]", "[\"H\"]"),
                "bad host",
            ),
            (
                "host with a path",
                SCRAPE.replace("[\"h\"]", "[\"h/x\"]"),
                "bad host",
            ),
            (
                "host with userinfo",
                SCRAPE.replace("[\"h\"]", "[\"u@h\"]"),
                "bad host",
            ),
            (
                "bad port",
                SCRAPE.replace("[\"h\"]", "[\"h:\"]"),
                "bad host",
            ),
            (
                "two assets",
                format!("{SCRAPE}\nassets = [\"a\", \"b\"]"),
                "at most one asset",
            ),
            ("bad text", format!("{SCRAPE}\ntext = '('"), "s/a"),
            (
                "scrape with dir_top",
                format!("{SCRAPE}\ndirs = '/(x)/$'\ndir_top = 1"),
                "scrape takes dirs only",
            ),
            (
                "scrape with depth",
                format!("{SCRAPE}\ndepth = 1"),
                "need resolve = \"crawl\"",
            ),
            (
                "hosts on a listing",
                "name = \"a\"\nkind = \"http\"\nresolve = \"listing\"\nhosts = [\"h\"]".into(),
                "need resolve = \"scrape\"",
            ),
            (
                "product_data on a static source",
                "name = \"a\"\nkind = \"http\"\nresolve = \"static\"\nurls = [\"https://h/x\"]\nproduct_data = true".into(),
                "need resolve = \"scrape\"",
            ),
        ];
        for (name, source, want) in cases {
            let err = format!("{:#}", Catalog::parse(&one(&source)).unwrap_err());
            assert!(err.contains(want), "{name}: {err}");
        }
    }

    #[test]
    fn crawl_validation() {
        const CRAWL: &str = "name = \"a\"\nkind = \"http\"\nresolve = \"crawl\"\nurl = \"https://h/d/index.html\"\ndepth = 2\nmax_pages = 10\nmax_bytes = 1000";
        Catalog::parse(&one(CRAWL)).unwrap();
        let cases = [
            (
                "crawl of a directory",
                CRAWL.replace("index.html", ""),
                "naming a page",
            ),
            (
                "crawl with a query",
                CRAWL.replace("index.html", "i.html?x"),
                "naming a page",
            ),
            (
                "crawl with a pattern",
                format!("{CRAWL}\npattern = 'x'"),
                "takes no pattern",
            ),
            (
                "crawl depth 0",
                CRAWL.replace("depth = 2", "depth = 0"),
                "crawl needs depth",
            ),
            (
                "crawl too deep",
                CRAWL.replace("depth = 2", "depth = 11"),
                "crawl needs depth",
            ),
            (
                "crawl without max_pages",
                CRAWL.replace("max_pages = 10", ""),
                "crawl needs depth",
            ),
            (
                "crawl over the byte ceiling",
                CRAWL.replace("1000", "268435457"),
                "crawl needs depth",
            ),
            (
                "crawl over http",
                CRAWL.replace("https", "http"),
                "not an https url",
            ),
        ];
        for (name, source, want) in cases {
            let err = format!("{:#}", Catalog::parse(&one(&source)).unwrap_err());
            assert!(err.contains(want), "{name}: {err}");
        }
    }

    /// A static URL with a query is an endpoint that picks a file per request (Pressbooks'
    /// `open/download?type=pdf` names the current export). TOFU is keyed on the URL, so the
    /// next file it serves is refused, and the refusal holds back the whole set.
    #[test]
    fn no_enabled_static_url_has_a_query() {
        let c = Catalog::embedded().unwrap();
        for src in c.sets.iter().flat_map(|s| &s.sources) {
            if src.on() && src.resolve == Some(Resolve::Static) {
                for u in &src.urls {
                    assert!(!u.contains('?'), "{}: {u}", src.name);
                }
            }
        }
    }

    /// Most scrape and crawl sources wait for a live check, so `validate` skips them; their
    /// configuration must still be one that loads once the todo is gone.
    #[test]
    fn scrape_and_crawl_sources_would_load() {
        let c = Catalog::embedded().unwrap();
        let mut n = 0;
        for src in c.sets.iter().flat_map(|s| &s.sources) {
            if !matches!(src.resolve, Some(Resolve::Scrape | Resolve::Crawl)) {
                continue;
            }
            let mut on = src.clone();
            on.enabled = None;
            on.todo.clear();
            on.validate()
                .unwrap_or_else(|e| panic!("{}: {e:#}", src.name));
            n += 1;
        }
        assert!(n >= 7, "{n} scrape and crawl sources");
        let find = |name: &str| {
            c.sets
                .iter()
                .flat_map(|s| &s.sources)
                .find(|s| s.name == name)
                .unwrap()
        };
        let pat = |name: &str| Regex::new(&find(name).pattern).unwrap();
        let wg14 = pat("c-drafts");
        assert!(wg14.is_match("https://www.open-std.org/jtc1/sc22/wg14/www/docs/n3550.pdf"));
        assert!(!wg14.is_match("https://www.open-std.org/jtc1/sc22/wg14/www/docs/n3550.htm"));
        let text = Regex::new(&find("c-drafts").text).unwrap();
        assert!(text.is_match("N3550 2025/05/04 Meneide, ISO/IEC 9899:202y Working Draft"));
        let wg21 = find("cpp-drafts");
        assert!(
            Regex::new(&wg21.dirs)
                .unwrap()
                .is_match("https://www.open-std.org/jtc1/sc22/wg21/docs/papers/2026/")
        );
        assert!(
            pat("cpp-drafts")
                .is_match("https://www.open-std.org/jtc1/sc22/wg21/docs/papers/2026/n5032.pdf")
        );
        assert!(
            !pat("cpp-drafts")
                .is_match("https://www.open-std.org/jtc1/sc22/wg21/docs/papers/2026/p3000r1.pdf")
        );
        let uefi = pat("uefi-acpi");
        for (url, fam, ver) in [
            ("UEFI_Spec_2_11.pdf", "UEFI", "2_11"),
            ("UEFI_Spec_Final_2.11.pdf", "UEFI", "2.11"),
            ("UEFI_Spec_2_10_A_Aug8.pdf", "UEFI", "2_10_A"),
            ("UEFI_Spec_2_10_Aug29.pdf", "UEFI", "2_10"),
            ("UEFI_Spec_2_9_2021_03_18.pdf", "UEFI", "2_9"),
            ("UEFI%20Spec%202.8B%20May%202020.pdf", "UEFI", "2.8B"),
            ("ACPI_Spec_6_5_Aug29.pdf", "ACPI", "6_5"),
            ("ACPI_Spec_6.5a_Final.pdf", "ACPI", "6.5a"),
            ("ACPI_6_2_B_final_Jan30.pdf", "ACPI", "6_2_B"),
            ("ACPI_6_0_Errata_A.PDF", "ACPI", "6_0_Errata_A"),
            ("ACPI_Spec_6_1_Errata_A.pdf", "ACPI", "6_1_Errata_A"),
            ("UEFI_Spec_2_6_Errata_B.pdf", "UEFI", "2_6_Errata_B"),
            (
                "UEFI%20Spec%202_6%20Errata%20A%20final.pdf",
                "UEFI",
                "2_6%20Errata%20A",
            ),
            ("UEFI%202_4_Errata_C.PDF", "UEFI", "2_4_Errata_C"),
            ("UEFI_Spec_2_8_final.pdf", "UEFI", "2_8"),
        ] {
            let full = format!("https://uefi.org/sites/default/files/resources/{url}");
            let g = uefi.captures(&full).unwrap();
            assert_eq!((&g["f"], &g["v"]), (fam, ver), "{url}");
        }
        assert!(
            !uefi.is_match("https://uefi.org/sites/default/files/resources/UEFI_PI_Spec_1_9.pdf")
        );
        // The URL keys carrying and TOFU, so a per-load token must not become part of it.
        let arm = pat("arm-arm");
        let pdf = "https://documentation-service.arm.com/static/0123456789abcdef01234567";
        assert_eq!(&arm.captures(pdf).unwrap()["v"], "0123456789abcdef01234567");
        assert!(!arm.is_match(&format!("{pdf}?token=a1B2")));
    }

    fn one_set(name: &str, prio: u32) -> String {
        format!("[[set]]\nname = \"{name}\"\ntitle = \"t\"\npriority = {prio}\nestimate = 1\n")
    }

    #[test]
    fn select_order() {
        let mut text = String::new();
        for (name, prio) in [("c", 2), ("a", 0), ("b", 0)] {
            text.push_str(&one_set(name, prio));
        }
        let c = Catalog::parse(&text).unwrap();
        let names = |sets: Vec<&Set>| sets.iter().map(|s| s.name.clone()).collect::<Vec<_>>();
        assert_eq!(names(c.select(&[], true).unwrap()), ["c", "a", "b"]);
        assert_eq!(names(c.select(&[], false).unwrap()), ["a", "b", "c"]);
        let pick = ["c".to_string(), "b".to_string()];
        assert_eq!(names(c.select(&pick, true).unwrap()), ["c", "b"]);
        assert_eq!(names(c.select(&pick, false).unwrap()), ["b", "c"]);
        assert!(c.select(&["nope".to_string()], false).is_err());
    }

    #[test]
    fn variants() {
        let base = "[[set]]\nname = \"s\"\ntitle = \"t\"\npriority = 0\nestimate = 9\n\
            [[set.source]]\nname = \"a\"\nkind = \"git\"\nurl = \"https://x\"\nest = 1\n\
            [[set.source]]\nname = \"b\"\nkind = \"git\"\nurl = \"https://x\"\nest = 2\n";
        let with = |v: &str| format!("{base}{v}");
        let c = Catalog::parse(&with(
            "[[set.variant]]\nname = \"small\"\nsources = [\"a\"]\n",
        ))
        .unwrap();
        let v = c.sets[0].variants();
        let names: Vec<_> = v.iter().map(|v| v.name.as_str()).collect();
        assert_eq!(names, ["small", "full"]);
        assert_eq!(v[1].sources, ["a", "b"]);
        assert!((c.sets[0].estimate_of(&v[0]) - 1.0).abs() < f64::EPSILON);
        assert!((c.sets[0].estimate_of(&v[1]) - 9.0).abs() < f64::EPSILON);

        let explicit = Catalog::parse(&with(
            "[[set.variant]]\nname = \"full\"\nsources = [\"b\"]\n",
        ))
        .unwrap();
        let v = explicit.sets[0].variants();
        assert_eq!(v.len(), 1, "an explicit full replaces the implicit one");
        assert_eq!(v[0].sources, ["b"]);

        let cases = [
            (
                "unknown field",
                "[[set.variant]]\nname = \"x\"\nsources = [\"a\"]\nsize = 1\n",
                "catalog",
            ),
            (
                "unknown source",
                "[[set.variant]]\nname = \"x\"\nsources = [\"zz\"]\n",
                "no source of the set",
            ),
            (
                "no sources",
                "[[set.variant]]\nname = \"x\"\nsources = []\n",
                "names no sources",
            ),
            (
                "duplicate",
                "[[set.variant]]\nname = \"x\"\nsources = [\"a\"]\n[[set.variant]]\nname = \"x\"\nsources = [\"b\"]\n",
                "duplicate variant",
            ),
            (
                "bad name",
                "[[set.variant]]\nname = \"../x\"\nsources = [\"a\"]\n",
                "bad or duplicate variant",
            ),
        ];
        for (name, v, want) in cases {
            let err = format!("{:#}", Catalog::parse(&with(v)).unwrap_err());
            assert!(err.contains(want), "{name}: {err}");
        }
        for reserved in RESERVED {
            let err = Catalog::parse(&one_set(reserved, 0)).unwrap_err();
            assert!(err.to_string().contains("reserved"), "{reserved}: {err}");
        }
    }

    #[test]
    fn embedded_priorities_are_a_total_order_and_variants_resolve() {
        let c = Catalog::embedded().unwrap();
        let mut prios: Vec<u32> = c.sets.iter().map(|s| s.priority).collect();
        prios.sort_unstable();
        prios.dedup();
        assert_eq!(prios.len(), c.sets.len(), "every set has its own priority");
        let order: Vec<&str> = c
            .select(&[], false)
            .unwrap()
            .iter()
            .map(|s| s.name.as_str())
            .collect();
        assert_eq!(&order[..4], ["keys", "specs", "kernel", "toolchains"]);
        assert_eq!(order.last(), Some(&"extras"));
        let kiwix = c.sets.iter().find(|s| s.name == "kiwix").unwrap();
        let names: Vec<String> = kiwix.variants().into_iter().map(|v| v.name).collect();
        assert_eq!(names, ["mini", "no-se", "full"]);
        let large = c.sets.iter().find(|s| s.name == "kiwix-large").unwrap();
        let full = large
            .variants()
            .into_iter()
            .find(|v| v.name == "full")
            .unwrap();
        assert_eq!(
            full.sources,
            ["wikipedia-maxi", "stackoverflow"],
            "no maxi and nopic together"
        );
    }
}
