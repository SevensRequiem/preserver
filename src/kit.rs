//! The recovery kit, `<archive>/kit/`, wholly generated: a person's own files belong in the
//! sibling `kit-extra/`, which assembly never reads or deletes from. Each assembly builds
//! `.state/kit-new/` from the newest verified `.state/kit/<version>/` (copies, each checked
//! against that version's `SHA256SUMS`), the embedded scripts and README, and the running binary.
//! The build's `SHA256SUMS` goes in first and `KIT.toml` last, so a build holds only names its
//! sums list and a tree with `KIT.toml` is complete. Under the kit lock, which the copy lane
//! takes too, the old tree is renamed to `.state/kit-old/` and the new one into place. The old
//! tree is deleted name by name only while it holds nothing but what its own sums list (and OS
//! litter such as `.DS_Store`); otherwise what an assembly cannot write again is renamed to
//! `kit-extra/kit-kept-<time>/`, the one thing assembly adds there, so every copy carries it
//! before it replaces a target's `kit/`.

use crate::catalog::Set;
use crate::copy::exec::{ensure_dir, plain_file};
use crate::keys;
use crate::mirror::generation::valid_path;
use crate::platform;
use crate::public::versioned::{SetFile, plain_dirs, read_meta, version_dirs};
use crate::resolve::hex;
use crate::verify::pgp;
use anyhow::{Context, Result, anyhow, bail};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

/// Bumped when the layout changes, so every kit is rebuilt once.
const FORMAT: u32 = 4;

/// Embedded text, by its path under `kit/`.
const EMBEDDED: &[(&str, &str)] = &[
    ("README.txt", include_str!("../dist/kit/README.txt")),
    ("scripts/common.sh", include_str!("../dist/kit/common.sh")),
    ("scripts/restore.sh", include_str!("../dist/kit/restore.sh")),
    (
        "scripts/restore-github.sh",
        include_str!("../dist/kit/restore-github.sh"),
    ),
    (
        "scripts/install-preserver.sh",
        include_str!("../dist/kit/install-preserver.sh"),
    ),
    (
        "scripts/restore.bat",
        include_str!("../dist/kit/restore.bat"),
    ),
    (
        "scripts/offline-dnf.sh",
        include_str!("../dist/kit/offline-dnf.sh"),
    ),
    ("scripts/make-ks.sh", include_str!("../dist/kit/make-ks.sh")),
    (
        "scripts/ventoy-stick.sh",
        include_str!("../dist/kit/ventoy-stick.sh"),
    ),
    (
        "scripts/build-live.sh",
        include_str!("../dist/kit/build-live.sh"),
    ),
    (
        "scripts/rebuild-srpm.sh",
        include_str!("../dist/kit/rebuild-srpm.sh"),
    ),
    (
        "scripts/recipes/lib.sh",
        include_str!("../dist/kit/recipes/lib.sh"),
    ),
    (
        "scripts/recipes/go.sh",
        include_str!("../dist/kit/recipes/go.sh"),
    ),
    (
        "scripts/recipes/zig.sh",
        include_str!("../dist/kit/recipes/zig.sh"),
    ),
    (
        "scripts/recipes/node.sh",
        include_str!("../dist/kit/recipes/node.sh"),
    ),
    (
        "scripts/recipes/rust.sh",
        include_str!("../dist/kit/recipes/rust.sh"),
    ),
    (
        "scripts/recipes/gcc.sh",
        include_str!("../dist/kit/recipes/gcc.sh"),
    ),
    (
        "scripts/recipes/musl.sh",
        include_str!("../dist/kit/recipes/musl.sh"),
    ),
];

/// The `gpgkey` of the offline dnf repo: the Fedora keyring compiled into this binary, never
/// the drive's mutable copy under `public/`.
const FEDORA_KEY: &str = "offline/keys/fedora.gpg";

/// Names under `kit/` that only the assembler writes; no source may map onto them.
const RESERVED: &[&str] = &[
    "README.txt",
    "KIT.toml",
    "SHA256SUMS",
    "scripts",
    "offline",
    "preserver/host",
];

const HOST_VERIFY: &str = "built on this host, not a release";

/// A binary of this host to carry in `preserver/host/`.
pub(crate) struct Bin {
    /// Its name in the kit.
    pub name: String,
    /// Where it is read from.
    pub path: PathBuf,
}

/// This build's target, spelled like the release asset names.
fn host_triple() -> String {
    let arch = std::env::consts::ARCH;
    let env = if cfg!(target_env = "musl") {
        "musl"
    } else if cfg!(target_env = "msvc") {
        "msvc"
    } else {
        "gnu"
    };
    if cfg!(windows) {
        format!("{arch}-pc-windows-{env}")
    } else {
        format!("{arch}-unknown-{}-{env}", std::env::consts::OS)
    }
}

/// The running preserver and the `preserver-gui` installed next to it.
pub(crate) fn running() -> io::Result<Vec<Bin>> {
    let exe = std::env::current_exe()?;
    let (triple, sfx) = (host_triple(), std::env::consts::EXE_SUFFIX);
    // After an upgrade renamed a new binary over this one, the path holds the new file and
    // current_exe() names "<path> (deleted)"; /proc/self/exe still opens the binary running.
    let me = if cfg!(target_os = "linux") {
        PathBuf::from("/proc/self/exe")
    } else {
        exe.clone()
    };
    let mut out = vec![Bin {
        name: format!("preserver-{triple}{sfx}"),
        path: me,
    }];
    let gui = exe.with_file_name(format!("preserver-gui{sfx}"));
    if gui.is_file() {
        // The GUI is a glibc build next to the static musl CLI: musl cannot dlopen the display
        // libraries.
        let triple = triple.replace("-musl", "-gnu");
        out.push(Bin {
            name: format!("preserver-gui-{triple}{sfx}"),
            path: gui,
        });
    }
    Ok(out)
}

/// Where a fetched source's files go under `kit/`: preserver's own releases sit next to the
/// host binary, every other source in a directory of its name.
fn dest(source: &str) -> Result<String> {
    let d = if source == "preserver" {
        "preserver/release".to_string()
    } else {
        source.to_string()
    };
    let clash =
        |r: &&str| d == *r || d.starts_with(&format!("{r}/")) || r.starts_with(&format!("{d}/"));
    if !valid_path(&d) || RESERVED.iter().any(clash) {
        bail!("kit source {source:?} would land on a name the kit reserves");
    }
    Ok(d)
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct KitFile {
    format: u32,
    created: String,
    preserver: String,
    /// SHA-256 over everything the kit is made from; an equal value means nothing to do.
    inputs: String,
    /// `sums_digest` of what the build listed: a person's line added to `SHA256SUMS` later does
    /// not make their file the assembler's (format 3 on).
    listed: String,
    /// The `.state/kit/` version the fetched files came from, empty when there was none.
    fetched: String,
    missing: Vec<String>,
    #[serde(rename = "part")]
    parts: Vec<Part>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct Part {
    name: String,
    path: String,
    version: String,
    verify: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    url: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    license: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    sha256: String,
}

/// A verified version of the kit's inputs, as its `SHA256SUMS` lists it.
struct Version {
    name: String,
    dir: PathBuf,
    sums: Vec<u8>,
    /// Every listed file but `SET.toml`, with its hash.
    files: Vec<(String, String)>,
    set: SetFile,
}

fn sha256_hex(b: &[u8]) -> String {
    hex(&Sha256::digest(b))
}

fn is_sha256(h: &str) -> bool {
    h.len() == 64
        && h.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Hashes a file on the drive: never through a link, never waiting on a FIFO.
fn sha256_regular(path: &Path) -> Result<String> {
    hash_into(
        platform::open_regular(path).with_context(|| path.display().to_string())?,
        io::sink(),
    )
}

/// Streams `r` into `w` and returns the hex SHA-256 of the bytes.
fn hash_into(mut r: impl Read, mut w: impl Write) -> Result<String> {
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = r.read(&mut buf)?;
        if n == 0 {
            return Ok(hex(&h.finalize()));
        }
        h.update(&buf[..n]);
        w.write_all(&buf[..n])?;
    }
}

/// The newest version under `.state/kit/`, its `SHA256SUMS` parsed and its `SET.toml` checked
/// against it. A malformed sums file refuses the version rather than skipping lines of it.
fn newest(dir: &Path) -> Result<Option<Version>> {
    let Some(name) = version_dirs(dir).into_iter().next() else {
        return Ok(None);
    };
    let vdir = dir.join(&name);
    plain_dirs(&[&vdir])?;
    let sums_path = vdir.join("SHA256SUMS");
    let sums = read_meta(&sums_path).with_context(|| sums_path.display().to_string())?;
    let text = std::str::from_utf8(&sums).context("SHA256SUMS is not UTF-8")?;
    let mut files = Vec::new();
    let mut set_hash = None;
    for (i, line) in text.lines().enumerate() {
        let Some((h, rel)) = line.split_once("  ") else {
            bail!("{}:{}: malformed line", sums_path.display(), i + 1);
        };
        if !is_sha256(h) || !valid_path(rel) {
            bail!("{}:{}: malformed line", sums_path.display(), i + 1);
        }
        if rel == "SET.toml" {
            set_hash = Some(h.to_string());
        } else {
            files.push((rel.to_string(), h.to_string()));
        }
    }
    let set_path = vdir.join("SET.toml");
    let set_bytes = read_meta(&set_path).with_context(|| set_path.display().to_string())?;
    if set_hash.as_deref() != Some(sha256_hex(&set_bytes).as_str()) {
        bail!("{} does not match its SHA256SUMS", set_path.display());
    }
    let set = toml::from_str(std::str::from_utf8(&set_bytes)?)
        .with_context(|| set_path.display().to_string())?;
    Ok(Some(Version {
        name,
        dir: vdir,
        sums,
        files,
        set,
    }))
}

/// The text files the assembler writes for a kit holding the sources `has` accepts: the
/// embedded files, and each sigsum source's trust policy and submitter keys next to its files.
/// `missing` gets a line for a policy this binary does not carry.
fn generated(
    set: &Set,
    has: &dyn Fn(&str) -> bool,
    missing: &mut Vec<String>,
) -> Result<Vec<(String, Vec<u8>)>> {
    let mut out: Vec<(String, Vec<u8>)> = EMBEDDED
        .iter()
        .map(|(rel, text)| {
            // The checkout decides the embedded line ends (.gitattributes gives *.bat CRLF,
            // autocrlf may give any file CRLF), so the kit's bytes, and its inputs hash, are
            // fixed here: LF, except CRLF for a batch file, whose labels cmd.exe misreads
            // with bare LF.
            let text = text.replace("\r\n", "\n");
            let bat = Path::new(rel)
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("bat"));
            let bytes = if bat {
                text.replace('\n', "\r\n").into_bytes()
            } else {
                text.into_bytes()
            };
            ((*rel).to_string(), bytes)
        })
        .collect();
    let fedora = keys::embedded("fedora").context("the fedora keyring is not compiled in")?;
    out.push((FEDORA_KEY.into(), pgp::armored(fedora)?));
    for src in set
        .sources
        .iter()
        .filter(|s| !s.sigsum_policy.is_empty() && has(&s.name))
    {
        let d = dest(&src.name)?;
        match keys::SIGSUM_POLICIES
            .iter()
            .find(|(n, _)| *n == src.sigsum_policy)
        {
            Some((_, text)) => {
                out.push((format!("{d}/sigsum/trust-policy"), text.as_bytes().to_vec()));
            }
            None => missing.push(format!(
                "{}: sigsum policy {} is not compiled in, no trust-policy",
                src.name, src.sigsum_policy
            )),
        }
        let mut keys = String::new();
        for k in &src.sigsum_keys {
            let _ = writeln!(keys, "{k}");
        }
        out.push((
            format!("{d}/sigsum/{}-sigsum-key.pub", src.name),
            keys.into_bytes(),
        ));
    }
    Ok(out)
}

/// SHA-256 over everything the kit is made from: the format, this binary's version, the
/// fetched version's name and `SHA256SUMS`, every generated file and every host binary's hash.
fn inputs_hash(
    version: Option<&Version>,
    texts: &[(String, Vec<u8>)],
    bins: &[(String, String)],
) -> String {
    let mut h = Sha256::new();
    h.update(format!(
        "format {FORMAT}\npreserver {}\n",
        env!("CARGO_PKG_VERSION")
    ));
    if let Some(v) = version {
        h.update(format!("version {} {}\n", v.name, v.sums.len()));
        h.update(&v.sums);
    }
    for (rel, bytes) in texts {
        h.update(format!("file {rel} {}\n", bytes.len()));
        h.update(bytes);
    }
    for (name, sum) in bins {
        h.update(format!("bin {name} {sum}\n"));
    }
    hex(&h.finalize())
}

/// What a kit tree's own `SHA256SUMS` lists, read by `listed`.
struct Listed {
    /// The inputs hash of a `KIT.toml` the assembler wrote for these sums (`own_kit`); empty
    /// when there is none, and then a listed name may be a person's file.
    inputs: String,
    files: BTreeMap<String, String>,
    /// The directories on the disk that lead to listed names.
    dirs: Vec<String>,
    /// OS litter found in the tree (`litter`), to be deleted with it.
    litter: Vec<String>,
}

/// Names a desktop writes into any folder it shows: Finder's `.DS_Store` and `._*` (`AppleDouble`)
/// files, Spotlight and Trash folders, Explorer's thumbnails and folder settings. They are no
/// one's files, and no listed name can be one of them: `valid_path` refuses a leading dot, and
/// a listed name wins over this check.
pub(crate) fn litter(name: &str) -> bool {
    name.starts_with("._")
        || litter_dir(name)
        || [".DS_Store", "Thumbs.db", "desktop.ini"]
            .iter()
            .any(|n| n.eq_ignore_ascii_case(name))
}

/// The ones of them that are directories.
pub(crate) fn litter_dir(name: &str) -> bool {
    [
        ".Spotlight-V100",
        ".Trashes",
        ".fseventsd",
        ".TemporaryItems",
        "System Volume Information",
    ]
    .iter()
    .any(|n| n.eq_ignore_ascii_case(name))
}

/// Parses `<sha256>  <path>` lines; any malformed line refuses the whole file. Every line the
/// assembler writes ends in '\n'. A crash while a build wrote its sums leaves the last one
/// torn, and no file it could name, since the sums go in first; read as a person's line it
/// would keep the whole build in `kit-extra/`, so it is left out.
pub(crate) fn parse_sums(sums: &str) -> Option<BTreeMap<String, String>> {
    let whole = sums.rfind('\n').map_or("", |i| &sums[..=i]);
    let mut files = BTreeMap::new();
    for line in whole.lines() {
        let (h, rel) = line.split_once("  ")?;
        // valid_path caps a name's length and depth, so nothing below grows with the square of
        // a line.
        if !is_sha256(h) || !valid_path(rel) || rel == "SHA256SUMS" {
            return None;
        }
        files.insert(rel.to_string(), h.to_string());
    }
    Some(files)
}

/// The `KIT.toml` in `tree` if the assembler wrote it for exactly the sums `files`: its `listed`
/// digest covers every other line. Kits before format 3 predate `listed`, so nothing proves
/// that a line in their sums is not one a person added, and they are never the assembler's.
fn own_kit(tree: &Path, files: &BTreeMap<String, String>) -> Option<KitFile> {
    let built = sums_digest(files.iter().filter(|(r, _)| *r != "KIT.toml"));
    read_meta(&tree.join("KIT.toml"))
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .and_then(|t| toml::from_str::<KitFile>(&t).ok())
        .filter(|k| k.format >= 3 && !k.inputs.is_empty() && k.listed == built)
}

/// The lines of `tree`'s `SHA256SUMS`, `sums`, or None when some the assembler wrote are gone or
/// changed. `KIT.toml`'s must be there; the `KIT.toml` it vouches for has the digest of the
/// others (format 3 on). A person's lines come after those, so the digest is that of the lines up
/// to some point; no such point means one of the assembler's is not what it was.
pub(crate) fn whole_sums(tree: &Path, sums: &str) -> Option<BTreeMap<String, String>> {
    let files = parse_sums(sums)?;
    let own = files.get("KIT.toml")?;
    let kit = read_meta(&tree.join("KIT.toml"))
        .ok()
        .filter(|b| sha256_hex(b) == *own)
        .and_then(|b| String::from_utf8(b).ok())
        .and_then(|t| toml::from_str::<KitFile>(&t).ok())
        .filter(|k| k.format >= 3 && !k.listed.is_empty());
    let Some(kit) = kit else {
        // An older format, or a damaged KIT.toml, which fails its own line.
        return Some(files);
    };
    // The assembler writes its lines in the order `sums_digest` takes them.
    let mut h = Sha256::new();
    sums.lines()
        .filter_map(|l| l.split_once("  "))
        .filter(|(_, rel)| *rel != "KIT.toml")
        .any(|(sum, rel)| {
            h.update(format!("{sum}  {rel}\n"));
            hex(&h.clone().finalize()) == kit.listed
        })
        .then_some(files)
}

/// Reads `tree` as the assembler leaves it: a `SHA256SUMS` of `<sha256>  <path>` lines and,
/// besides it, only regular files it lists (`KIT.toml` among them), the directories leading
/// to them and OS litter. Anything else (an unlisted file, another directory, a link, a FIFO,
/// a name that is not UTF-8, an unreadable entry) is None: the tree holds something a person
/// put there.
fn listed(tree: &Path) -> Option<Listed> {
    if !std::fs::symlink_metadata(tree).ok()?.is_dir() {
        return None;
    }
    let sums = match read_meta(&tree.join("SHA256SUMS")) {
        Ok(b) => String::from_utf8(b).ok()?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
        Err(_) => return None,
    };
    let files = parse_sums(&sums)?;
    let mut l = Listed {
        inputs: own_kit(tree, &files).map(|k| k.inputs).unwrap_or_default(),
        files,
        dirs: Vec::new(),
        litter: Vec::new(),
    };
    only_listed(tree, "", &mut l)?;
    Some(l)
}

/// Whether `dir` leads to a listed name. Keys with the prefix `dir/` sort together, and any
/// key at or past `dir/` without it sorts after all of them, so the first such key decides.
fn holds(files: &BTreeMap<String, String>, dir: &str) -> bool {
    let p = format!("{dir}/");
    files
        .range(p.clone()..)
        .next()
        .is_some_and(|(k, _)| k.starts_with(&p))
}

/// Gives back the lines of a `kit/` whose `SHA256SUMS` parses and lists every file in it, for a
/// copy to hold each hash to. Holding bytes to the tree's own sums is an integrity check that
/// needs no proof of who wrote a line, so unlike `pristine` it does not ask for the assembler's
/// `KIT.toml`: a format 2 kit or one with a person's appended line is checked too.
pub(crate) fn sums(kit: &Path) -> Option<BTreeMap<String, String>> {
    listed(kit).map(|l| l.files)
}

/// Whether `kit` holds only what an assembly wrote, or is not there. A copy deletes a target's
/// kit only while this holds for the primary's: a person's file a copy carried into that kit
/// is elsewhere on the target only once an assembly has kept it in `kit-extra/`.
pub(crate) fn pristine(kit: &Path) -> bool {
    std::fs::symlink_metadata(kit).is_err() || listed(kit).is_some_and(|l| !l.inputs.is_empty())
}

/// SHA-256 over `<sha256>  <path>` lines in path order.
fn sums_digest<'a>(files: impl Iterator<Item = (&'a String, &'a String)>) -> String {
    let mut h = Sha256::new();
    for (rel, sum) in files {
        h.update(format!("{sum}  {rel}\n"));
    }
    hex(&h.finalize())
}

fn join(rel: &str, name: &str) -> String {
    if rel.is_empty() {
        name.to_string()
    } else {
        format!("{rel}/{name}")
    }
}

/// Walks only directories that lead to listed names, so its depth is `valid_path`'s cap.
fn only_listed(tree: &Path, rel: &str, l: &mut Listed) -> Option<()> {
    for e in std::fs::read_dir(tree.join(rel)).ok()? {
        let e = e.ok()?;
        let name = e.file_name().into_string().ok()?;
        let r = join(rel, &name);
        let t = e.file_type().ok()?;
        if t.is_file() && (l.files.contains_key(&r) || r == "SHA256SUMS" || r == "KIT.toml") {
            continue;
        }
        if t.is_dir() && holds(&l.files, &r) {
            only_listed(tree, &r, l)?;
            l.dirs.push(r);
        } else if litter(&name) {
            l.litter.push(r);
        } else {
            return None;
        }
    }
    Some(())
}

/// Deletes `rel` under `tree` and, for a directory, everything in it, one name at a time
/// through `remove_beneath`, which never follows a link on the way.
fn remove_all_beneath(tree: &Path, rel: &str) -> io::Result<()> {
    if !std::fs::symlink_metadata(tree.join(rel))?.is_dir() {
        return platform::remove_beneath(tree, rel, false);
    }
    for e in std::fs::read_dir(tree.join(rel))? {
        let name = e?
            .file_name()
            .into_string()
            .map_err(|_| io::Error::other(format!("{rel}: a name that is not UTF-8")))?;
        remove_all_beneath(tree, &join(rel, &name))?;
    }
    platform::remove_beneath(tree, rel, true)
}

/// Deletes a tree `listed` accepted: its OS litter, each listed file, the directories they
/// leave empty (deepest first), then `SHA256SUMS`, `KIT.toml` and the tree itself, never
/// through a link. Only names the tree lists are unlinked, so anything put there since
/// `listed` read it keeps its directory, and the error leaves what is left to `dispose`.
fn remove_listed(tree: &Path, l: &Listed) -> io::Result<()> {
    let gone = |r: io::Result<()>| match r {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        r => r,
    };
    for rel in &l.litter {
        gone(remove_all_beneath(tree, rel))?;
    }
    for rel in l.files.keys().filter(|r| *r != "KIT.toml") {
        gone(platform::remove_beneath(tree, rel, false))?;
    }
    // `only_listed` pushes a directory after everything in it.
    for d in &l.dirs {
        gone(platform::remove_beneath(tree, d, true))?;
    }
    gone(platform::remove_beneath(tree, "SHA256SUMS", false))?;
    gone(platform::remove_beneath(tree, "KIT.toml", false))?;
    std::fs::remove_dir(tree)
}

/// Thins a tree `dispose` keeps down to what no assembly can write again. OS litter goes.
/// Listed files go only while the sums are provably the assembler's (its `KIT.toml` matches
/// its line and records the digest of the rest, which only format 3 on does), since a line a
/// person added names their own file: then each listed file whose bytes match its line goes,
/// and so do the directories leading to listed names that this leaves empty. `SHA256SUMS`
/// and `KIT.toml` stay as the record of which kit this was, unless nothing else is left. Only
/// ever deletes beneath `tree`, through `remove_beneath`, reading through `open_beneath`; a
/// failure only keeps more. True when nothing is left and `tree` is gone.
fn prune(tree: &Path) -> bool {
    let files = read_meta(&tree.join("SHA256SUMS"))
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .and_then(|s| parse_sums(&s))
        .unwrap_or_default();
    let proven = files.get("KIT.toml").is_some_and(|h| {
        read_meta(&tree.join("KIT.toml")).is_ok_and(|b| sha256_hex(&b) == *h)
            && own_kit(tree, &files).is_some()
    });
    let files = if proven { files } else { BTreeMap::new() };
    prune_dir(tree, "", &files);
    let Ok(rest) = std::fs::read_dir(tree).and_then(|d| {
        d.map(|e| e.map(|e| e.file_name()))
            .collect::<io::Result<Vec<_>>>()
    }) else {
        return false;
    };
    let record = |n: &std::ffi::OsString| n == "SHA256SUMS" || n == "KIT.toml";
    let nothing_else = rest.is_empty() || (proven && rest.iter().all(record));
    if !nothing_else {
        return false;
    }
    for n in &rest {
        if let Some(n) = n.to_str()
            && platform::remove_beneath(tree, n, false).is_err()
        {
            return false;
        }
    }
    std::fs::remove_dir(tree).is_ok()
}

fn prune_dir(tree: &Path, rel: &str, files: &BTreeMap<String, String>) {
    let Ok(entries) = std::fs::read_dir(tree.join(rel)) else {
        return;
    };
    for e in entries.flatten() {
        let (Ok(name), Ok(t)) = (e.file_name().into_string(), e.file_type()) else {
            continue;
        };
        let r = join(rel, &name);
        if let Some(h) = files.get(&r) {
            let same = t.is_file()
                && r != "KIT.toml"
                && platform::open_beneath(tree, &r)
                    .map_err(anyhow::Error::from)
                    .and_then(|f| hash_into(f, io::sink()))
                    .is_ok_and(|got| got == *h);
            if same {
                let _ = platform::remove_beneath(tree, &r, false);
            }
        } else if t.is_dir() && holds(files, &r) {
            prune_dir(tree, &r, files);
            let _ = platform::remove_beneath(tree, &r, true);
        } else if litter(&name) {
            let _ = remove_all_beneath(tree, &r);
        }
    }
}

/// Removes a tree that holds only what the assembler wrote, and for a tree that was `kit/`
/// (`ours`) a `KIT.toml` it wrote too; an empty one too, which is what `remove_listed` cut
/// short before its `remove_dir` leaves. Anything else is first thinned by `prune` where it
/// lies, in `.state/` where no copy reads, then what is left is renamed, one rename, to
/// `kit-extra/kit-kept-<UTC time>`, and that path comes back. In `kit-extra/` the copy lane
/// carries it under the personal rules before it replaces a target's `kit/`, so a person's
/// file that a copy put in a target's old `kit/` is never left on the primary alone.
fn dispose(archive: &Path, tree: &Path, ours: bool) -> Result<Option<PathBuf>> {
    if std::fs::symlink_metadata(tree).is_err() || std::fs::remove_dir(tree).is_ok() {
        return Ok(None);
    }
    if let Some(l) = listed(tree).filter(|l| !ours || !l.inputs.is_empty()) {
        match remove_listed(tree, &l) {
            Ok(()) => return Ok(None),
            Err(e) => tracing::warn!("kit: deleting {}: {e}; keeping the rest", tree.display()),
        }
    }
    if prune(tree) {
        return Ok(None);
    }
    let extra = ensure_dir(archive, "kit-extra")?;
    let stamp = Timestamp::now().strftime("%Y%m%d-%H%M%S").to_string();
    let mut to = extra.join(format!("kit-kept-{stamp}"));
    let mut n = 1;
    while std::fs::symlink_metadata(&to).is_ok() {
        n += 1;
        to = extra.join(format!("kit-kept-{stamp}-{n}"));
    }
    std::fs::rename(tree, &to)
        .with_context(|| format!("keeping {} as {}", tree.display(), to.display()))?;
    platform::sync_dir(&extra)?;
    platform::sync_dir(archive)?;
    if let Some(from) = tree.parent() {
        platform::sync_dir(from)?;
    }
    tracing::warn!(
        "kit: {} held files the assembler did not write; kept them as {}",
        tree.display(),
        to.display()
    );
    Ok(Some(to))
}

/// The note a job gives when an assembly kept trees.
pub(crate) fn kept_note(kept: &[PathBuf]) -> String {
    let names: Vec<String> = kept.iter().map(|p| p.display().to_string()).collect();
    format!(
        "kept what assembly did not write in {}: kit/ is generated, keep your own files in kit-extra/",
        names.join(", ")
    )
}

/// Finishes or undoes a swap a crash interrupted, then disposes of what is left of a build and
/// of an old tree. Only the swap leaves `kit/` missing, and only once `kit-new` was complete.
fn recover(archive: &Path, kit: &Path, new: &Path, old: &Path) -> Result<Vec<PathBuf>> {
    let there = |p: &Path| std::fs::symlink_metadata(p).is_ok();
    if !there(kit) && there(old) {
        let back = if plain_file(new, "KIT.toml") {
            new
        } else {
            old
        };
        std::fs::rename(back, kit).with_context(|| kit.display().to_string())?;
        platform::sync_dir(archive)?;
        tracing::info!("kit: finished an interrupted swap from {}", back.display());
    }
    // kit-new only ever holds a build, which writes its sums before any file they list.
    let built = dispose(archive, new, false)?;
    let former = dispose(archive, old, true)?;
    Ok(built.into_iter().chain(former).collect())
}

/// What an assembly did.
pub(crate) struct Done {
    /// A new tree went in.
    pub changed: bool,
    /// Trees that held a person's files, moved to `kit-extra/` without what assembly writes.
    pub kept: Vec<PathBuf>,
}

type Tick<'a> = &'a mut dyn FnMut() -> io::Result<()>;

/// Takes the kit lock the copy lane holds while it reads `kit/`, or fails when the job is
/// stopped while it waits.
pub(crate) type Lock<'a> = &'a dyn Fn() -> Result<File>;

/// Brings `<archive>/kit/` up to date with the newest verified inputs, this binary and `bins`.
pub(crate) fn assemble(
    archive: &Path,
    set: &Set,
    bins: &[Bin],
    lock: Lock,
    now: Timestamp,
) -> Result<Done> {
    assemble_with(archive, set, bins, lock, now, &mut || Ok(()))
}

fn assemble_with(
    archive: &Path,
    set: &Set,
    bins: &[Bin],
    lock: Lock,
    now: Timestamp,
    tick: Tick,
) -> Result<Done> {
    let mut kept = Vec::new();
    match run(archive, set, bins, lock, now, tick, &mut kept) {
        Ok(changed) => Ok(Done { changed, kept }),
        Err(e) if kept.is_empty() => Err(e),
        Err(e) => Err(e.context(kept_note(&kept))),
    }
}

fn run(
    archive: &Path,
    set: &Set,
    bins: &[Bin],
    lock: Lock,
    now: Timestamp,
    tick: Tick,
    kept: &mut Vec<PathBuf>,
) -> Result<bool> {
    let state = archive.join(".state");
    let (kit, new, old) = (
        archive.join("kit"),
        state.join("kit-new"),
        state.join("kit-old"),
    );
    plain_dirs(&[archive, &state, &state.join("kit"), &kit, &new, &old])?;
    {
        let _lock = lock()?;
        kept.extend(recover(archive, &kit, &new, &old)?);
    }
    let version = newest(&state.join("kit"))?;
    let has = |src: &str| {
        version.as_ref().is_some_and(|v| {
            v.files
                .iter()
                .any(|(rel, _)| rel.split('/').next() == Some(src))
        })
    };
    let mut missing = Vec::new();
    let texts = generated(set, &has, &mut missing)?;
    let mut bin_sums = Vec::new();
    for b in bins {
        let f = File::open(&b.path).with_context(|| b.path.display().to_string())?;
        bin_sums.push((b.name.clone(), hash_into(f, io::sink())?));
    }
    let inputs = inputs_hash(version.as_ref(), &texts, &bin_sums);
    // Equal inputs say nothing of the bytes on the drive: an edited README or a rotted binary
    // keeps the same inputs hash, and the build copies it again from the verified input.
    if let Some(l) = listed(&kit).filter(|l| l.inputs == inputs) {
        let bad = l
            .files
            .iter()
            .find(|(rel, h)| sha256_regular(&kit.join(rel)).ok().as_ref() != Some(*h));
        let Some((rel, _)) = bad else {
            return Ok(false);
        };
        tracing::warn!("kit: kit/{rel} does not match its SHA256SUMS, assembling the kit again");
    }
    let plan = Plan::new(set, version.as_ref(), &texts, bins, &bin_sums, missing)?;
    std::fs::create_dir_all(&state).with_context(|| state.display().to_string())?;
    std::fs::create_dir(&new).with_context(|| new.display().to_string())?;
    let built = plan
        .write(&new, version.as_ref(), &inputs, now)
        .and_then(|()| platform::sync_fs(&new).with_context(|| new.display().to_string()))
        .and_then(|()| Ok(tick()?));
    if let Err(e) = built {
        return Err(discard(archive, &new, kept, e));
    }
    let _lock = match lock() {
        Ok(l) => l,
        Err(e) => return Err(discard(archive, &new, kept, e)),
    };
    match swap(archive, &kit, &new, &old, tick, kept) {
        // With `kit/` renamed aside and not put back, `recover` needs the new tree.
        Err(e) if std::fs::symlink_metadata(&kit).is_ok() => Err(discard(archive, &new, kept, e)),
        r => r.map(|()| true),
    }
}

/// Disposes of a build that will not go in and gives back the error that stopped it, not one
/// of the cleanup's.
fn discard(archive: &Path, new: &Path, kept: &mut Vec<PathBuf>, e: anyhow::Error) -> anyhow::Error {
    match dispose(archive, new, false) {
        Ok(k) => kept.extend(k),
        Err(d) => tracing::warn!("kit: cleaning up {}: {d:#}", new.display()),
    }
    e
}

/// Where a file of the new tree comes from.
enum Origin<'a> {
    /// A verified input, by its path in the version directory.
    Input(&'a str),
    Text(&'a [u8]),
    Bin(&'a Path),
}

/// Every file of a new tree with the hash it must have, so `SHA256SUMS` can be written first.
struct Plan<'a> {
    files: BTreeMap<String, (Origin<'a>, String)>,
    parts: Vec<Part>,
    missing: Vec<String>,
}

impl<'a> Plan<'a> {
    fn new(
        set: &Set,
        version: Option<&'a Version>,
        texts: &'a [(String, Vec<u8>)],
        bins: &'a [Bin],
        bin_sums: &[(String, String)],
        mut missing: Vec<String>,
    ) -> Result<Self> {
        let mut files = BTreeMap::new();
        let mut add = |krel: String, origin: Origin<'a>, sum: String| {
            if files.contains_key(&krel) {
                bail!("kit/{krel} is both a fetched file and one the assembler writes");
            }
            files.insert(krel, (origin, sum));
            Ok(())
        };
        let mut parts = Vec::new();
        if let Some(v) = version {
            let mut brought = BTreeSet::new();
            for (rel, want) in &v.files {
                let (src, rest) = rel.split_once('/').unwrap_or(("", rel));
                if !set.sources.iter().any(|s| s.name == src) {
                    tracing::warn!("kit: {rel} is from no current kit source, left out");
                    continue;
                }
                add(
                    format!("{}/{rest}", dest(src)?),
                    Origin::Input(rel),
                    want.clone(),
                )?;
                brought.insert(src);
            }
            for s in v
                .set
                .sources
                .iter()
                .filter(|s| brought.contains(s.name.as_str()))
            {
                parts.push(Part {
                    name: s.name.clone(),
                    path: dest(&s.name)?,
                    version: s.version.clone(),
                    verify: s.verify.clone(),
                    url: s.url.clone(),
                    license: s.license.clone(),
                    sha256: String::new(),
                });
            }
        } else {
            missing.push("no verified inputs yet: only the host binary and scripts".into());
        }
        for s in set.sources.iter().filter(|s| s.on()) {
            if version.is_some() && !parts.iter().any(|p| p.name == s.name) {
                missing.push(format!("{}: not fetched yet", s.name));
            }
        }
        for (rel, bytes) in texts {
            add(rel.clone(), Origin::Text(bytes), sha256_hex(bytes))?;
        }
        for (b, (name, sum)) in bins.iter().zip(bin_sums) {
            let krel = format!("preserver/host/{name}");
            parts.push(Part {
                name: (if name.starts_with("preserver-gui") {
                    "host-gui"
                } else {
                    "host"
                })
                .into(),
                path: krel.clone(),
                version: env!("CARGO_PKG_VERSION").into(),
                verify: HOST_VERIFY.into(),
                sha256: sum.clone(),
                ..Part::default()
            });
            add(krel, Origin::Bin(&b.path), sum.clone())?;
        }
        Ok(Self {
            files,
            parts,
            missing,
        })
    }

    /// Fills the empty `new`: `SHA256SUMS` first, then every file it lists, `KIT.toml` last.
    /// Every file is created exclusively in directories the build made, so nothing planted is
    /// followed, and each one's bytes are hashed as they are written.
    fn write(
        self,
        new: &Path,
        version: Option<&Version>,
        inputs: &str,
        now: Timestamp,
    ) -> Result<()> {
        let kf = KitFile {
            format: FORMAT,
            created: now.strftime("%Y-%m-%dT%H:%M:%SZ").to_string(),
            preserver: env!("CARGO_PKG_VERSION").into(),
            inputs: inputs.into(),
            listed: sums_digest(self.files.iter().map(|(rel, (_, h))| (rel, h))),
            fetched: version.map(|v| v.name.clone()).unwrap_or_default(),
            missing: self.missing,
            parts: self.parts,
        };
        let kit_toml = toml::to_string(&kf)?;
        let mut sums: BTreeMap<&str, &str> = self
            .files
            .iter()
            .map(|(rel, (_, h))| (rel.as_str(), h.as_str()))
            .collect();
        let kit_hash = sha256_hex(kit_toml.as_bytes());
        sums.insert("KIT.toml", &kit_hash);
        let mut lines = String::new();
        for (rel, h) in &sums {
            let _ = writeln!(lines, "{h}  {rel}");
        }
        write_new(&new.join("SHA256SUMS"), lines.as_bytes())?;
        for (krel, (origin, want)) in &self.files {
            let (parent, leaf) = krel.rsplit_once('/').unwrap_or(("", krel));
            let to = ensure_dir(new, parent)?.join(leaf);
            let mut dst = create_new(&to)?;
            let got = match origin {
                Origin::Text(bytes) => {
                    dst.write_all(bytes)?;
                    sha256_hex(bytes)
                }
                Origin::Bin(path) => {
                    let src = File::open(path).with_context(|| path.display().to_string())?;
                    hash_into(src, &mut dst)?
                }
                Origin::Input(rel) => {
                    let v = version.ok_or_else(|| anyhow!("an input without a version"))?;
                    copy_input(v, rel, &mut dst, want)?
                }
            };
            dst.sync_all()?;
            if got != *want {
                bail!("{} changed while the kit was built", to.display());
            }
        }
        write_new(&new.join("KIT.toml"), kit_toml.as_bytes())
    }
}

/// Copies a verified input into the new tree. One whose bytes no longer match its version's
/// `SHA256SUMS` rotted or was edited in place: it is deleted, so the next fetch sees it missing
/// and downloads it again, and this assembly fails with the old kit left in place.
fn copy_input(v: &Version, rel: &str, dst: &mut File, want: &str) -> Result<String> {
    let path = v.dir.join(rel);
    if !plain_file(&v.dir, rel) {
        bail!("{} is not a plain file", path.display());
    }
    let src = platform::open_regular(&path).with_context(|| path.display().to_string())?;
    let got = hash_into(src, dst).with_context(|| path.display().to_string())?;
    if got == want {
        return Ok(got);
    }
    let removed = match platform::remove_beneath(&v.dir, rel, false) {
        Ok(()) => "deleted it, so the next fetch downloads it again".to_string(),
        Err(e) => format!("deleting it failed too: {e}"),
    };
    bail!(
        "{} does not match its SHA256SUMS ({removed}); the kit keeps its old tree",
        path.display()
    )
}

/// A file the build adds to the new tree; never an existing name, so never through a link.
fn create_new(path: &Path) -> Result<File> {
    File::options()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| path.display().to_string())
}

fn write_new(path: &Path, data: &[u8]) -> Result<()> {
    let mut f = create_new(path)?;
    f.write_all(data)?;
    f.sync_all()?;
    Ok(())
}

/// Puts the complete `new` tree at `kit`, under the kit lock. A `kit/` there now, whether the
/// one the build began with or one that appeared since, is renamed to `old` first and disposed
/// of only once the new tree is on the disk.
fn swap(
    archive: &Path,
    kit: &Path,
    new: &Path,
    old: &Path,
    tick: Tick,
    kept: &mut Vec<PathBuf>,
) -> Result<()> {
    match std::fs::symlink_metadata(kit) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            std::fs::rename(new, kit).with_context(|| kit.display().to_string())?;
            platform::sync_dir(archive)?;
            return Ok(());
        }
        Err(e) => return Err(e).with_context(|| kit.display().to_string()),
        Ok(_) => {}
    }
    std::fs::rename(kit, old).with_context(|| kit.display().to_string())?;
    tick()?;
    if let Err(e) = std::fs::rename(new, kit) {
        // Put the old tree back rather than leave no kit until the next assembly's `recover`,
        // which would retry this same rename (Windows refuses a directory rename while
        // anything, a virus scanner say, holds a file in it open).
        let back = std::fs::rename(old, kit).and_then(|()| platform::sync_dir(archive));
        let e = anyhow::Error::new(e).context(kit.display().to_string());
        return Err(match back {
            Ok(()) => e,
            Err(b) => anyhow!(
                "{e:#}; putting the old kit back from {} failed too: {b}",
                old.display()
            ),
        });
    }
    platform::sync_dir(archive)?;
    platform::sync_dir(&archive.join(".state"))?;
    platform::sync_fs(kit).with_context(|| kit.display().to_string())?;
    tick()?;
    kept.extend(dispose(archive, old, true)?);
    Ok(())
}

/// The files an assembly from `fetched` (source and file name) would hold, for `kit --dry-run`.
pub(crate) fn layout(set: &Set, fetched: &[(String, String)], bins: &[Bin]) -> Result<Vec<String>> {
    let has = |src: &str| fetched.iter().any(|(s, _)| s == src);
    let mut missing = Vec::new();
    let mut out: Vec<String> = generated(set, &has, &mut missing)?
        .into_iter()
        .map(|(rel, _)| rel)
        .collect();
    for (src, name) in fetched {
        out.push(format!("{}/{name}", dest(src)?));
    }
    out.extend(bins.iter().map(|b| format!("preserver/host/{}", b.name)));
    out.extend(["SHA256SUMS".to_string(), "KIT.toml".to_string()]);
    out.sort();
    out.dedup();
    out.extend(missing);
    Ok(out)
}

#[cfg(test)]
mod tests;
