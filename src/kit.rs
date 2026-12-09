//! The recovery kit, `<archive>/kit/`. Each assembly builds `.state/kit-new/` from the newest
//! verified `.state/kit/<version>/` (links, each file checked against that version's
//! `SHA256SUMS`), the embedded scripts and README, and the running binary, then swaps it in
//! whole. `KIT.toml` is written last, so a tree with it is complete; a `kit/` without it was made
//! by hand and its contents move to `extra/`, which every new kit carries over. So does any file
//! a person adds to a generated tree outside `extra/`: whatever its `SHA256SUMS` does not list.

use crate::catalog::Set;
use crate::copy::exec::{plain_file, safe_rel};
use crate::keys;
use crate::mirror::generation::valid_path;
use crate::platform;
use crate::public::versioned::{SetFile, link_or_copy, plain_dirs, read_meta, version_dirs};
use crate::resolve::hex;
use anyhow::{Context, Result, anyhow, bail};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

/// Bumped when the layout changes, so every kit is rebuilt once.
const FORMAT: u32 = 1;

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
];

/// Names under `kit/` that only the assembler writes; no source may map onto them.
const RESERVED: &[&str] = &[
    "README.txt",
    "KIT.toml",
    "SHA256SUMS",
    "scripts",
    "extra",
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

/// Hashes a file in the kit tree, never through a link.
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
        let hex_ok = h.len() == 64
            && h.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if !hex_ok || !valid_path(rel) {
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

/// What `kit/` holds now.
enum Live {
    Absent,
    /// No `KIT.toml` the assembler wrote: a person's tree, which becomes `extra/`.
    HandMade,
    /// The inputs hash its `KIT.toml` records, and every file its `SHA256SUMS` lists with its
    /// hash: anything else in the tree outside `extra/` was put there by a person.
    Complete {
        inputs: String,
        listed: BTreeMap<String, String>,
    },
}

/// Only a `KIT.toml` that reads as the assembler's, next to a `SHA256SUMS` that reads, marks
/// the tree as generated. Anything else (missing, a link, unreadable, not ours) counts as
/// hand-made: the whole tree is then carried into `extra/`, which costs links, where taking it
/// for generated would delete a person's files.
fn live(kit: &Path) -> Live {
    if std::fs::symlink_metadata(kit).is_err() {
        return Live::Absent;
    }
    let text = |name: &str| {
        read_meta(&kit.join(name))
            .ok()
            .and_then(|b| String::from_utf8(b).ok())
    };
    let kf = text("KIT.toml").and_then(|t| toml::from_str::<KitFile>(&t).ok());
    let listed = text("SHA256SUMS").and_then(|t| {
        t.lines()
            .map(|l| {
                l.split_once("  ")
                    .map(|(h, rel)| (rel.to_string(), h.to_string()))
            })
            .collect::<Option<BTreeMap<_, _>>>()
    });
    match (kf, listed) {
        (Some(kf), Some(listed)) if kf.format > 0 && !kf.inputs.is_empty() => Live::Complete {
            inputs: kf.inputs,
            listed,
        },
        _ => Live::HandMade,
    }
}

/// Finishes or undoes a swap a crash interrupted, then removes what is left of a build. Only
/// the rename path leaves `kit/` missing, and only once `kit-new` was complete.
fn recover(archive: &Path, kit: &Path, new: &Path, old: &Path) -> Result<()> {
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
    for d in [new, old] {
        if there(d) {
            std::fs::remove_dir_all(d).with_context(|| d.display().to_string())?;
        }
    }
    Ok(())
}

/// Carries a person's tree into the new kit: hard links (or copies), directories recreated,
/// links copied as links. Anything else is refused, since the old tree is deleted after the
/// swap and nothing hand-placed may go with it.
fn carry(from: &Path, to: &Path) -> Result<()> {
    std::fs::create_dir_all(to).with_context(|| to.display().to_string())?;
    for e in std::fs::read_dir(from).with_context(|| from.display().to_string())? {
        let e = e?;
        carry_entry(&e.path(), &to.join(e.file_name()), e.file_type()?)?;
    }
    Ok(())
}

fn carry_entry(src: &Path, dst: &Path, t: std::fs::FileType) -> Result<()> {
    if t.is_dir() {
        carry(src, dst)
    } else if t.is_file() {
        if !link_or_copy(src, dst) {
            bail!("could not carry {} into the new kit", src.display());
        }
        Ok(())
    } else if t.is_symlink() {
        copy_link(src, dst)
    } else {
        bail!(
            "{} is not a file, directory or link; move it out of the kit",
            src.display()
        )
    }
}

/// Carries what a person added to a generated tree into the new kit's `extra/`, under the same
/// path: every file or link outside `extra/` that the tree's `SHA256SUMS` does not list.
fn carry_strays(kit: &Path, listed: &BTreeMap<String, String>, extra: &Path) -> Result<()> {
    strays(kit, Path::new(""), listed, &mut |src, r, t| {
        let dst = extra.join(r);
        if std::fs::symlink_metadata(&dst).is_ok() {
            bail!(
                "kit/{0} and kit/extra/{0} both exist; move one of them out of the kit",
                r.display()
            );
        }
        if let Some(d) = dst.parent() {
            std::fs::create_dir_all(d).with_context(|| d.display().to_string())?;
        }
        tracing::info!(
            "kit: {} is not the assembler's, moved to extra/",
            r.display()
        );
        carry_entry(src, &dst, t)
    })
}

/// Calls `each` with the path, kit-relative path and type of every file or link of a generated
/// tree outside `extra/` that its `SHA256SUMS` does not list.
fn strays(
    kit: &Path,
    rel: &Path,
    listed: &BTreeMap<String, String>,
    each: &mut dyn FnMut(&Path, &Path, std::fs::FileType) -> Result<()>,
) -> Result<()> {
    let dir = kit.join(rel);
    for e in std::fs::read_dir(&dir).with_context(|| dir.display().to_string())? {
        let e = e?;
        let (r, t) = (rel.join(e.file_name()), e.file_type()?);
        let top = rel.as_os_str().is_empty();
        if top && ((t.is_dir() && r == Path::new("extra")) || r == Path::new("SHA256SUMS")) {
            continue;
        }
        if t.is_dir() {
            strays(kit, &r, listed, each)?;
            continue;
        }
        if r.to_str()
            .is_some_and(|s| listed.contains_key(&s.replace('\\', "/")))
        {
            continue;
        }
        each(&e.path(), &r, t)?;
    }
    Ok(())
}

/// Moves into the new kit's `extra/` (`to`) what a person put in the old tree after `carry` read
/// it, which deleting the old tree would take with it: a new name moves as is, a name the new
/// tree holds with other bytes or another link target lands beside it as `<name>.kept`.
fn rescue(from: &Path, to: &Path, t: std::fs::FileType) -> Result<()> {
    let have = match std::fs::symlink_metadata(to) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if let Some(d) = to.parent() {
                std::fs::create_dir_all(d).with_context(|| d.display().to_string())?;
            }
            std::fs::rename(from, to).with_context(|| to.display().to_string())?;
            tracing::info!(
                "kit: kept {}, added while the kit was assembled",
                to.display()
            );
            return Ok(());
        }
        r => r.with_context(|| to.display().to_string())?,
    };
    if t.is_dir() && have.is_dir() {
        return rescue_all(from, to);
    }
    if same(from, to, t, &have)? {
        return Ok(());
    }
    let mut kept = to.as_os_str().to_owned();
    kept.push(".kept");
    let mut kept = PathBuf::from(kept);
    for n in 2.. {
        if std::fs::symlink_metadata(&kept).is_err() {
            break;
        }
        kept.set_extension(format!("kept{n}"));
    }
    std::fs::rename(from, &kept).with_context(|| kept.display().to_string())?;
    tracing::warn!(
        "kit: {} changed while the kit was assembled; the other copy is {}",
        to.display(),
        kept.display()
    );
    Ok(())
}

fn rescue_all(from: &Path, to: &Path) -> Result<()> {
    for e in std::fs::read_dir(from).with_context(|| from.display().to_string())? {
        let e = e?;
        rescue(&e.path(), &to.join(e.file_name()), e.file_type()?)?;
    }
    Ok(())
}

/// Whether the old tree's entry is what `carry` already put in the new tree: the same file (a
/// hard link), equal bytes (a copy), or a link with the same target.
fn same(from: &Path, to: &Path, t: std::fs::FileType, have: &std::fs::Metadata) -> Result<bool> {
    if t.is_symlink() && have.file_type().is_symlink() {
        return Ok(std::fs::read_link(from)? == std::fs::read_link(to)?);
    }
    if !(t.is_file() && have.is_file()) {
        return Ok(false);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let m = std::fs::symlink_metadata(from)?;
        if (m.dev(), m.ino()) == (have.dev(), have.ino()) {
            return Ok(true);
        }
    }
    Ok(sha256_regular(from)? == sha256_regular(to)?)
}

#[cfg(unix)]
fn copy_link(from: &Path, to: &Path) -> Result<()> {
    let target = std::fs::read_link(from)?;
    std::os::unix::fs::symlink(target, to).with_context(|| to.display().to_string())
}

#[cfg(windows)]
fn copy_link(from: &Path, _to: &Path) -> Result<()> {
    bail!(
        "{} is a link, which the kit cannot carry here; move it out of the kit",
        from.display()
    )
}

pub(crate) enum Outcome {
    Unchanged,
    Assembled,
}

type Tick<'a> = &'a mut dyn FnMut() -> io::Result<()>;

/// Brings `<archive>/kit/` up to date with the newest verified inputs, this binary and `bins`.
pub(crate) fn assemble(archive: &Path, set: &Set, bins: &[Bin], now: Timestamp) -> Result<Outcome> {
    assemble_with(archive, set, bins, now, true, &mut || Ok(()))
}

fn assemble_with(
    archive: &Path,
    set: &Set,
    bins: &[Bin],
    now: Timestamp,
    exch: bool,
    tick: Tick,
) -> Result<Outcome> {
    let state = archive.join(".state");
    let (kit, new, old) = (
        archive.join("kit"),
        state.join("kit-new"),
        state.join("kit-old"),
    );
    let extra = kit.join("extra");
    plain_dirs(&[
        archive,
        &state,
        &state.join("kit"),
        &kit,
        &extra,
        &new,
        &old,
    ])?;
    recover(archive, &kit, &new, &old)?;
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
    let live = live(&kit);
    // Equal inputs say nothing of the bytes on the drive: an edited README or a rotted binary
    // keeps the same inputs hash, and copies would refuse that kit until it is assembled again.
    if let Live::Complete { inputs: i, listed } = &live
        && *i == inputs
    {
        let bad = listed.iter().find(|(rel, h)| {
            !safe_rel(rel) || sha256_regular(&kit.join(rel)).ok().as_ref() != Some(*h)
        });
        let Some((rel, _)) = bad else {
            return Ok(Outcome::Unchanged);
        };
        tracing::warn!("kit: kit/{rel} does not match its SHA256SUMS, assembling the kit again");
    }
    std::fs::create_dir_all(&state).with_context(|| state.display().to_string())?;
    std::fs::create_dir(&new).with_context(|| new.display().to_string())?;
    let built = (|| {
        match &live {
            Live::HandMade => carry(&kit, &new.join("extra"))?,
            Live::Complete { listed, .. } => {
                if extra.is_dir() {
                    carry(&extra, &new.join("extra"))?;
                }
                carry_strays(&kit, listed, &new.join("extra"))?;
            }
            Live::Absent => {}
        }
        tick()?;
        let ctx = Build {
            new: &new,
            set,
            version: version.as_ref(),
            texts: &texts,
            bins,
            bin_sums: &bin_sums,
        };
        ctx.fill(&inputs, missing, now)?;
        platform::sync_fs(&new).with_context(|| new.display().to_string())?;
        tick()?;
        swap(archive, &kit, &new, &old, exch, &live, tick)
    })();
    // With `kit/` renamed aside mid-swap, `recover` needs the new tree; otherwise it is a
    // partial build or, after an exchange, the old tree.
    let mid_swap =
        std::fs::symlink_metadata(&kit).is_err() && std::fs::symlink_metadata(&old).is_ok();
    if built.is_err() && !mid_swap {
        let _ = std::fs::remove_dir_all(&new);
    }
    built.map(|()| Outcome::Assembled)
}

struct Build<'a> {
    new: &'a Path,
    set: &'a Set,
    version: Option<&'a Version>,
    texts: &'a [(String, Vec<u8>)],
    bins: &'a [Bin],
    bin_sums: &'a [(String, String)],
}

impl Build<'_> {
    fn path(&self, rel: &str) -> Result<PathBuf> {
        let p = self.new.join(rel);
        if let Some(d) = p.parent() {
            std::fs::create_dir_all(d).with_context(|| d.display().to_string())?;
        }
        Ok(p)
    }

    /// Fills the new tree; `KIT.toml` last, once `SHA256SUMS` (which lists it) is down.
    fn fill(&self, inputs: &str, mut missing: Vec<String>, now: Timestamp) -> Result<()> {
        let mut sums = BTreeMap::new();
        let mut parts = Vec::new();
        if let Some(v) = self.version {
            let mut brought = std::collections::BTreeSet::new();
            for (rel, want) in &v.files {
                let (src, rest) = rel.split_once('/').unwrap_or(("", rel));
                if !self.set.sources.iter().any(|s| s.name == src) {
                    tracing::warn!("kit: {rel} is from no current kit source, left out");
                    continue;
                }
                if !plain_file(&v.dir, rel) {
                    bail!("{} is not a plain file", v.dir.join(rel).display());
                }
                let krel = format!("{}/{rest}", dest(src)?);
                let to = self.path(&krel)?;
                if !link_or_copy(&v.dir.join(rel), &to) {
                    bail!("could not link {} into the kit", v.dir.join(rel).display());
                }
                let got = sha256_regular(&to)?;
                if got != *want {
                    bail!(
                        "{} does not match its SHA256SUMS; the kit keeps its old tree",
                        v.dir.join(rel).display()
                    );
                }
                sums.insert(krel, got);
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
            missing.push("no verified inputs yet: only the host binary, scripts and extra/".into());
        }
        for s in self.set.sources.iter().filter(|s| s.on()) {
            if self.version.is_some() && !parts.iter().any(|p| p.name == s.name) {
                missing.push(format!("{}: not fetched yet", s.name));
            }
        }
        for (rel, bytes) in self.texts {
            write_new(&self.path(rel)?, bytes)?;
            sums.insert(rel.clone(), sha256_hex(bytes));
        }
        for (b, (name, want)) in self.bins.iter().zip(self.bin_sums) {
            let krel = format!("preserver/host/{name}");
            let src = File::open(&b.path).with_context(|| b.path.display().to_string())?;
            let mut dst = create_new(&self.path(&krel)?)?;
            let got = hash_into(src, &mut dst)?;
            dst.sync_all()?;
            if got != *want {
                bail!("{} changed while the kit was built", b.path.display());
            }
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
                sha256: got.clone(),
                ..Part::default()
            });
            sums.insert(krel, got);
        }
        let kf = KitFile {
            format: FORMAT,
            created: now.strftime("%Y-%m-%dT%H:%M:%SZ").to_string(),
            preserver: env!("CARGO_PKG_VERSION").into(),
            inputs: inputs.into(),
            fetched: self.version.map(|v| v.name.clone()).unwrap_or_default(),
            missing,
            parts,
        };
        let kit_toml = toml::to_string(&kf)?;
        sums.insert("KIT.toml".into(), sha256_hex(kit_toml.as_bytes()));
        let mut lines = String::new();
        for (rel, h) in &sums {
            let _ = writeln!(lines, "{h}  {rel}");
        }
        write_new(&self.new.join("SHA256SUMS"), lines.as_bytes())?;
        write_new(&self.new.join("KIT.toml"), kit_toml.as_bytes())
    }
}

/// A file the build adds to the new tree. Never an existing name: that would be a fetched file,
/// a hard link to the verified input, which truncating would destroy.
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

/// Puts the complete `new` tree at `kit`: one exchange where the filesystem has it, else the
/// old tree renamed aside first. The old tree is deleted only once the swap is on the disk, and
/// only after what a person put in it since `carry` read it is moved into the new tree.
fn swap(
    archive: &Path,
    kit: &Path,
    new: &Path,
    old: &Path,
    exch: bool,
    live: &Live,
    tick: Tick,
) -> Result<()> {
    let state = new.parent().unwrap_or(archive);
    if std::fs::symlink_metadata(kit).is_err() {
        std::fs::rename(new, kit).with_context(|| kit.display().to_string())?;
        platform::sync_dir(archive)?;
        return Ok(());
    }
    let aside =
        if exch && platform::exchange(new, kit).with_context(|| kit.display().to_string())? {
            new
        } else {
            std::fs::rename(kit, old).with_context(|| kit.display().to_string())?;
            tick()?;
            if let Err(e) = std::fs::rename(new, kit) {
                // Put the old tree back rather than leave no kit until the next assembly's
                // `recover`, which would retry this same rename (Windows refuses a directory
                // rename while anything, a virus scanner say, holds a file in it open).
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
            old
        };
    platform::sync_dir(archive)?;
    platform::sync_dir(state)?;
    platform::sync_fs(kit).with_context(|| kit.display().to_string())?;
    tick()?;
    let extra = kit.join("extra");
    let rescued = match live {
        Live::Absent => Ok(()),
        Live::HandMade => rescue_all(aside, &extra),
        Live::Complete { listed, .. } => {
            let old_extra = aside.join("extra");
            match std::fs::symlink_metadata(&old_extra) {
                Ok(m) if m.is_dir() => rescue_all(&old_extra, &extra),
                _ => Ok(()),
            }
            .and_then(|()| {
                strays(aside, Path::new(""), listed, &mut |src, r, t| {
                    rescue(src, &extra.join(r), t)
                })
            })
        }
    };
    if let Err(e) = rescued {
        // `recover` deletes whatever is left at kit-new and kit-old, so the old tree goes
        // where nothing deletes it.
        let kept = state.join(format!("kit-kept-{}", Timestamp::now().as_second()));
        return Err(match std::fs::rename(aside, &kept) {
            Ok(()) => e.context(format!(
                "the old kit is kept at {}; move your files out of it",
                kept.display()
            )),
            Err(r) => e.context(format!(
                "keeping the old kit at {} failed too ({r}); move your files out of {} before the next assembly",
                kept.display(),
                aside.display()
            )),
        });
    }
    std::fs::remove_dir_all(aside).with_context(|| aside.display().to_string())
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
    out.push("extra/ (carried over from the current kit)".into());
    out.extend(missing);
    Ok(out)
}

#[cfg(test)]
mod tests;
