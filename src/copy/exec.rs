//! Writing a plan to the target. Both drives are untrusted: sources open without following
//! links, every directory written into is checked to be a plain one, files are created
//! exclusively as `<name>.copying` (personal files as `PERSONAL_TMP`) and renamed only once
//! whole, synced and hashed, and nothing
//! is visible on the target before it read back right.

use super::plan::{Action, FileEnt, Have, SetStep};
use crate::gate::Gate;
use crate::platform;
use crate::public::versioned::{clear_other_stages, plain_dirs, read_set_file, version_dirs};
use crate::resolve::hex;
use crate::scrub::personal::{Book, Records};
use anyhow::{Context, Result, anyhow, bail};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

const CHUNK: usize = 1 << 20;

/// The stop flag tripped (pause or cancel).
#[derive(Debug)]
pub(crate) struct Halted;

impl std::fmt::Display for Halted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("stopped")
    }
}

impl std::error::Error for Halted {}

/// A source file went away mid-run: a public sync pruned the version being copied.
#[derive(Debug)]
pub(crate) struct Vanished(pub String);

impl std::fmt::Display for Vanished {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} vanished from the primary", self.0)
    }
}

impl std::error::Error for Vanished {}

/// A source file whose bytes are not the recorded ones.
#[derive(Debug)]
struct Rotted(String);

impl std::fmt::Display for Rotted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} does not match its SHA256SUMS on the primary: the primary's copy is damaged, run 'preserver verify'",
            self.0
        )
    }
}

impl std::error::Error for Rotted {}

/// A source file the primary cannot read, as with a bad sector. Never a failed write to the target.
#[derive(Debug)]
struct Unread(String, io::Error);

impl std::fmt::Display for Unread {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.0, self.1)
    }
}

impl std::error::Error for Unread {}

/// Counters the lane shows as progress, and the stop flag it sets. Relaxed throughout: these
/// carry no data, and the lane joins the copy thread before it reads them for the record.
#[derive(Default)]
pub(crate) struct Prog {
    pub stop: AtomicBool,
    pub bytes: AtomicU64,
    pub files: AtomicU64,
    pub bytes_total: AtomicU64,
    pub files_total: AtomicU64,
    /// `Plan::left_out` of the run, set before it writes, so a run that fails has it too.
    pub left_out: Mutex<Vec<(String, String)>>,
}

pub(crate) struct Ctx<'a> {
    pub stop: &'a (dyn Fn() -> bool + Sync),
    pub prog: &'a Prog,
    pub free: &'a (dyn Fn(&Path) -> io::Result<(u64, u64)> + Sync),
    /// Free bytes never to go below.
    pub floor: u64,
    pub root: &'a Path,
    pub gate: &'a Gate,
}

/// A path relative to an archive, as SHA256SUMS lists it: plain names only.
pub(crate) fn safe_rel(rel: &str) -> bool {
    rel_ok(rel, cfg!(windows))
}

/// On Windows a name must also join as one name: `D:x` is drive-relative and `PathBuf::push`
/// drops the base for it, `f:s` names a stream, and a trailing dot or space is stripped, so
/// `.. ` would climb.
fn rel_ok(rel: &str, windows: bool) -> bool {
    !rel.contains('\0')
        && !rel.contains('\\')
        && rel.split('/').all(|c| {
            !c.is_empty()
                && c != "."
                && c != ".."
                && !(windows && (c.contains(':') || c.ends_with(['.', ' '])))
        })
}

/// Creates `base/rel` one directory at a time, refusing anything on the way that is not a
/// plain directory. `base` has been checked by the caller.
pub(crate) fn ensure_dir(base: &Path, rel: &str) -> Result<PathBuf> {
    let mut p = base.to_path_buf();
    for c in rel.split('/').filter(|c| !c.is_empty()) {
        p.push(c);
        match std::fs::symlink_metadata(&p) {
            Ok(m) if m.is_dir() => {}
            Ok(_) => bail!(
                "{} is not a plain directory, refusing to write there",
                p.display()
            ),
            Err(e) if e.kind() == io::ErrorKind::NotFound => match std::fs::create_dir(&p) {
                Err(e) if e.kind() != io::ErrorKind::AlreadyExists => {
                    return Err(e).with_context(|| p.display().to_string());
                }
                _ => plain_dirs(&[&p])?,
            },
            Err(e) => return Err(e).with_context(|| p.display().to_string()),
        }
    }
    Ok(p)
}

fn copying(dst: &Path) -> PathBuf {
    let mut s = dst.as_os_str().to_owned();
    s.push(".copying");
    PathBuf::from(s)
}

fn remove_if_there(p: &Path) -> io::Result<()> {
    match std::fs::remove_file(p) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Copies one file and returns its SHA-256. With `expect`, a source that hashes otherwise is
/// refused: the primary's copy rotted. The bytes land in `<dst>.copying`, which is synced,
/// stamped with the source's mtime and renamed; on any failure it is deleted.
pub(crate) fn copy_file(ctx: &Ctx, src: &Path, dst: &Path, expect: &str) -> Result<String> {
    let good = |got: &str| expect.is_empty() || got == expect;
    copy_file_via(ctx, src, dst, &copying(dst), &good)
}

/// `copy_file` staging in `tmp`, which is deleted first: a name only the copy writes. Bytes whose
/// SHA-256 is not `good` are `Rotted`, a source that cannot be read is `Unread`, and `dst` stays
/// as it is.
fn copy_file_via(
    ctx: &Ctx,
    src: &Path,
    dst: &Path,
    tmp: &Path,
    good: &dyn Fn(&str) -> bool,
) -> Result<String> {
    let mut from = match platform::open_regular(src) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(anyhow!(Vanished(src.display().to_string())));
        }
        r => r.map_err(|e| Unread(src.display().to_string(), e))?,
    };
    let meta = from.metadata()?;
    let (free, _) = (ctx.free)(ctx.root).with_context(|| ctx.root.display().to_string())?;
    if free < meta.len().saturating_add(ctx.floor) {
        bail!(
            "the target ran out of room ({} free, {} needed for {})",
            free,
            meta.len(),
            src.display()
        );
    }
    remove_if_there(tmp).with_context(|| tmp.display().to_string())?;
    let mut to = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(tmp)
        .with_context(|| tmp.display().to_string())?;
    let written = (|| -> Result<String> {
        let mut h = Sha256::new();
        let mut buf = vec![0u8; CHUNK];
        loop {
            if (ctx.stop)() {
                return Err(anyhow!(Halted));
            }
            let n = from
                .read(&mut buf)
                .map_err(|e| Unread(src.display().to_string(), e))?;
            if n == 0 {
                break;
            }
            h.update(&buf[..n]);
            to.write_all(&buf[..n])
                .with_context(|| tmp.display().to_string())?;
            ctx.prog.bytes.fetch_add(n as u64, Ordering::Relaxed);
        }
        let got = hex(&h.finalize());
        if !good(&got) {
            return Err(anyhow!(Rotted(src.display().to_string())));
        }
        to.set_modified(meta.modified()?)?;
        to.sync_all()?;
        Ok(got)
    })();
    drop(to);
    match written {
        Ok(h) => {
            std::fs::rename(tmp, dst).with_context(|| dst.display().to_string())?;
            ctx.prog.files.fetch_add(1, Ordering::Relaxed);
            Ok(h)
        }
        Err(e) => {
            let _ = std::fs::remove_file(tmp);
            Err(e)
        }
    }
}

fn hash_file(path: &Path) -> Result<String> {
    let mut f = platform::open_regular(path).with_context(|| path.display().to_string())?;
    platform::drop_cache(&f).with_context(|| path.display().to_string())?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; CHUNK];
    loop {
        let n = f
            .read(&mut buf)
            .with_context(|| path.display().to_string())?;
        if n == 0 {
            return Ok(hex(&h.finalize()));
        }
        h.update(&buf[..n]);
    }
}

/// Reads each file back from the device, its cached pages dropped first, so a stick that
/// lies about its size or loses writes shows up now and not on the day of the restore. A file
/// that does not match is deleted. Call after `sync_fs`: only clean pages can be dropped.
pub(crate) fn verify(files: &[(PathBuf, String)]) -> Result<()> {
    for (path, want) in files {
        if hash_file(path)? != *want {
            let _ = std::fs::remove_file(path);
            bail!(
                "read-back of {} does not match what was written: failing or fake-capacity media",
                path.display()
            );
        }
    }
    Ok(())
}

/// Where a personal file is written before its rename: in `kit-extra/` a person's file may have
/// any name, `<name>.copying` too, so nothing is staged beside them.
pub(crate) const PERSONAL_TMP: &str = ".state/personal.copying";

/// Why a file that rotted is not copied.
pub(crate) const NOT_RECORDED: &str = "not the bytes its backup recorded";

/// Writes `data` to `rel` on the target, owner-only. It is flushed and read back before the
/// rename: what it replaces may be the only key its archives open with.
pub(crate) fn put_private(dst: &Path, rel: &str, data: &[u8]) -> Result<PathBuf> {
    ensure_dir(dst, ".state")?;
    let parent = rel.rsplit_once('/').map_or("", |(p, _)| p);
    let to = ensure_dir(dst, parent)?.join(rel.rsplit('/').next().unwrap_or(rel));
    let tmp = dst.join(PERSONAL_TMP);
    let staged = (|| -> Result<()> {
        remove_if_there(&tmp)?;
        let mut f = platform::private_file_new(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        drop(f);
        verify(&[(tmp.clone(), hex(&Sha256::digest(data)))])?;
        Ok(std::fs::rename(&tmp, &to)?)
    })();
    if staged.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    staged.with_context(|| to.display().to_string())?;
    Ok(to)
}

/// Personal files are only added and replaced, never deleted: the target may be the last
/// copy of something the primary has lost. So a file that rotted on the primary replaces nothing
/// either: one nothing wrote since it was recorded in `book` has to hold what the record says, or
/// it goes into `damaged` with what is wrong and the rest goes on. So does one that cannot be read,
/// while `here` says the primary is still mounted. Returns `(rel, sha256)` per file written.
pub(crate) fn copy_personal(
    ctx: &Ctx,
    src: &Path,
    dst: &Path,
    files: &[FileEnt],
    book: Option<&Book>,
    here: &dyn Fn() -> bool,
    damaged: &mut Vec<(String, String)>,
) -> Result<Vec<(String, String)>> {
    let mut written = Vec::new();
    let mut check = Vec::new();
    let known = match book {
        Some(b) if !files.is_empty() => b.load()?,
        _ => Records::new(),
    };
    let tmp = dst.join(PERSONAL_TMP);
    if !files.is_empty() {
        ensure_dir(dst, ".state")?;
    }
    for f in files {
        let parent = f.rel.rsplit_once('/').map_or("", |(p, _)| p);
        let to = ensure_dir(dst, parent)?.join(f.rel.rsplit('/').next().unwrap_or(&f.rel));
        let from = src.join(&f.rel);
        let mut want = match (book, known.get(&f.rel)) {
            (Some(b), Some(known)) => b.sums(&f.rel, known),
            _ => Vec::new(),
        };
        let h = loop {
            let good = |got: &str| want.is_empty() || want.iter().any(|w| w == got);
            match copy_file_via(ctx, &from, &to, &tmp, &good) {
                Err(e) if e.is::<Rotted>() => {}
                Err(e) if e.is::<Unread>() && here() => {
                    tracing::warn!("copy: {e:#}");
                    let why = e.downcast_ref().map(|Unread(_, io)| io.to_string());
                    break Err(why.unwrap_or_default());
                }
                r => break Ok(r?),
            }
            // A backup may have replaced it, or be about to, since the records were read.
            let now = match book {
                Some(b) => b.sums(&f.rel, &b.now(&f.rel)?.0),
                None => want.clone(),
            };
            if now == want {
                break Err(NOT_RECORDED.to_string());
            }
            want = now;
        };
        match h {
            Ok(h) => {
                check.push((to, h.clone()));
                written.push((f.rel.clone(), h));
            }
            Err(why) => damaged.push((f.rel.clone(), why)),
        }
    }
    if !check.is_empty() {
        let changed = platform::with_parents(dst, check.iter().map(|(p, _)| p.as_path()));
        platform::sync_paths(dst, &changed).with_context(|| dst.display().to_string())?;
        verify(&check)?;
    }
    Ok(written)
}

/// Moves a directory out of sight in one rename, then deletes it. std's `remove_dir_all`
/// does not follow links. With a `ctx` it waits at the gate for a repair that reads it, until the
/// job is stopped; nothing reads a target's kit.
fn retire(dir: &Path, to: &Path, ctx: Option<&Ctx>) -> Result<()> {
    if std::fs::symlink_metadata(dir).is_err() {
        return Ok(());
    }
    if std::fs::symlink_metadata(to).is_ok() {
        std::fs::remove_dir_all(to).with_context(|| to.display().to_string())?;
    }
    move_aside(dir, to, ctx)?;
    std::fs::remove_dir_all(to).with_context(|| to.display().to_string())
}

fn retire_version(ctx: &Ctx, set_dir: &Path, v: &str) -> Result<()> {
    let to = set_dir.join(".staging").join(format!(".old~{v}"));
    retire(&set_dir.join(v), &to, Some(ctx))
}

/// Removes every version but `keep`.
fn retire_others(ctx: &Ctx, set_dir: &Path, keep: &str) -> Result<()> {
    for v in version_dirs(set_dir) {
        if v != keep {
            ensure_dir(set_dir, ".staging")?;
            retire_version(ctx, set_dir, &v)?;
        }
    }
    Ok(())
}

fn move_aside(dir: &Path, to: &Path, ctx: Option<&Ctx>) -> Result<()> {
    let _moving = match ctx {
        Some(ctx) => Some(ctx.gate.moving(ctx.stop)?.ok_or(Halted)?),
        None => None,
    };
    std::fs::rename(dir, to).with_context(|| dir.display().to_string())
}

/// Removes a set the plan dropped, in one rename first so no half-deleted version is seen.
pub(crate) fn delete_set(ctx: &Ctx, archive: &Path, name: &str) -> Result<()> {
    let dir = archive.join("public").join(name);
    plain_dirs(&[&dir])?;
    retire(
        &dir,
        &archive.join("public").join(format!(".removing~{name}")),
        Some(ctx),
    )
}

pub(crate) fn delete_kit(archive: &Path) -> Result<()> {
    remove_if_there(&archive.join("kit.tar"))?;
    plain_dirs(&[&archive.join("kit")])?;
    retire(&archive.join("kit"), &archive.join(".kit-old"), None)
}

/// A regular file at `base/rel`, with plain directories all the way: the old version lives on
/// the untrusted target, so a link swapped in for one of its directories must not pull a file
/// from elsewhere into the set.
pub(crate) fn plain_file(base: &Path, rel: &str) -> bool {
    let mut p = base.to_path_buf();
    let mut parts = rel.split('/').peekable();
    while let Some(c) = parts.next() {
        p.push(c);
        let Ok(m) = std::fs::symlink_metadata(&p) else {
            return false;
        };
        if parts.peek().is_none() {
            return m.is_file();
        }
        if !m.is_dir() {
            return false;
        }
    }
    false
}

/// Deletes the files of a retired version the new one will not reuse, so a replacement in
/// place peaks at the larger of the two versions and not at their sum.
fn prune_retired(dir: &Path, rel: &str, keep: &HashSet<&str>) -> Result<()> {
    for e in std::fs::read_dir(dir).with_context(|| dir.display().to_string())? {
        let e = e?;
        let name = e.file_name().to_string_lossy().into_owned();
        let rel = if rel.is_empty() {
            name
        } else {
            format!("{rel}/{name}")
        };
        if e.file_type()?.is_dir() {
            prune_retired(&e.path(), &rel, keep)?;
        } else if !keep.contains(rel.as_str()) {
            remove_if_there(&e.path()).with_context(|| e.path().display().to_string())?;
        }
    }
    Ok(())
}

/// Moves (in place) or links the old version's file into the stage. The old SHA256SUMS is the
/// target's own word, so the file is read back before the new one vouches for it; false when
/// it could not be had or did not match, and the file is copied from the primary instead.
fn reuse(from: &Path, rel: &str, dst: &Path, in_place: bool, want: &str) -> Result<bool> {
    let src = from.join(rel);
    let moved = plain_file(from, rel)
        && if in_place {
            std::fs::rename(&src, dst).is_ok()
        } else {
            std::fs::hard_link(&src, dst).is_ok()
        };
    if moved && hash_file(dst).is_ok_and(|h| h == want) {
        return Ok(true);
    }
    if moved {
        std::fs::remove_file(dst).with_context(|| dst.display().to_string())?;
    }
    Ok(false)
}

/// Copies one set version: staged under `.staging/<version>~<variant>`, read back, given its
/// own SET.toml and SHA256SUMS for the files it holds, and renamed into place. Files the
/// target already has are hard linked from the old version, or, for a replacement in place,
/// moved out of it once it is out of sight. A stage left by an interrupted run is resumed:
/// its whole files are read back instead of copied again.
pub(crate) fn copy_set(
    ctx: &Ctx,
    src: &Path,
    set_dir: &Path,
    step: &SetStep,
    have: Option<&Have>,
    links: bool,
) -> Result<()> {
    let stage_root = set_dir.join(".staging");
    plain_dirs(&[set_dir, &stage_root])?;
    if step.action == Action::Unchanged {
        clear_other_stages(&stage_root, "");
        // A run stopped once the new version was in place left the old one.
        return retire_others(ctx, set_dir, &step.version);
    }
    let stage_name = format!("{}~{}", step.version, step.variant);
    let stage = stage_root.join(&stage_name);
    let retired = stage_root.join(".retired");
    plain_dirs(&[&stage])?;
    clear_other_stages(&stage_root, &stage_name);
    ensure_dir(set_dir, &format!(".staging/{stage_name}"))?;

    let old = have.map(|h| set_dir.join(&h.version));
    let in_place = matches!(step.action, Action::Replace { in_place: true });
    let reuse_from = match &old {
        Some(o) if in_place => {
            plain_dirs(&[o])?;
            move_aside(o, &retired, Some(ctx))?;
            Some(retired.clone())
        }
        Some(o) if links => Some(o.clone()),
        _ => None,
    };
    let sums = have.map(|h| &h.sums);
    if in_place && let Some(sums) = sums {
        let keep: HashSet<&str> = step
            .files
            .iter()
            .filter(|f| sums.get(&f.rel) == Some(&f.sha256))
            .map(|f| f.rel.as_str())
            .collect();
        prune_retired(&retired, "", &keep)?;
    }

    let mut check = Vec::new();
    for f in &step.files {
        let parent = f.rel.rsplit_once('/').map_or("", |(p, _)| p);
        let dst = ensure_dir(&stage, parent)?.join(f.rel.rsplit('/').next().unwrap_or(&f.rel));
        match std::fs::symlink_metadata(&dst) {
            Ok(m) if m.is_file() => {
                check.push((dst, f.sha256.clone()));
                continue;
            }
            Ok(_) => bail!("{} is not a regular file", dst.display()),
            Err(_) => {}
        }
        let reusable = sums.is_some_and(|s| s.get(&f.rel) == Some(&f.sha256));
        if let (Some(from), true) = (&reuse_from, reusable)
            && reuse(from, &f.rel, &dst, in_place, &f.sha256)?
        {
            continue;
        }
        let h = copy_file(ctx, &src.join(&f.rel), &dst, &f.sha256)?;
        check.push((dst, h));
    }
    if in_place {
        std::fs::remove_dir_all(&retired).with_context(|| retired.display().to_string())?;
    }
    platform::sync_fs(&stage).with_context(|| stage.display().to_string())?;
    verify(&check)?;

    // The primary's SET.toml cut down to the variant's sources.
    let srcs: HashSet<&str> = step
        .files
        .iter()
        .filter_map(|f| f.rel.split('/').next())
        .collect();
    let mut sf = read_set_file(&src.join("SET.toml"));
    sf.entries.retain(|e| srcs.contains(e.source.as_str()));
    sf.sources.retain(|s| srcs.contains(s.name.as_str()));
    sf.variant.clone_from(&step.variant);
    sf.bytes = step.files.iter().map(|f| f.len).sum();
    let toml = toml::to_string(&sf)?;
    let mut files: Vec<&FileEnt> = step.files.iter().collect();
    files.sort_by(|a, b| a.rel.cmp(&b.rel));
    let mut sums = String::new();
    for f in files {
        let _ = writeln!(sums, "{}  {}", f.sha256, f.rel);
    }
    let _ = writeln!(sums, "{}  SET.toml", hex(&Sha256::digest(toml.as_bytes())));
    write_new(&stage.join("SET.toml"), toml.as_bytes())?;
    write_new(&stage.join("SHA256SUMS"), sums.as_bytes())?;
    platform::sync_fs(&stage).with_context(|| stage.display().to_string())?;
    verify(&[
        (
            stage.join("SET.toml"),
            hex(&Sha256::digest(toml.as_bytes())),
        ),
        (
            stage.join("SHA256SUMS"),
            hex(&Sha256::digest(sums.as_bytes())),
        ),
    ])?;

    let dest = set_dir.join(&step.version);
    retire_version(ctx, set_dir, &step.version)?;
    std::fs::rename(&stage, &dest).with_context(|| dest.display().to_string())?;
    platform::sync_dir(set_dir)?;
    retire_others(ctx, set_dir, &step.version)
}

/// Replaces a small file the copy owns: created exclusively, so a planted link is never
/// followed.
pub(crate) fn write_new(path: &Path, data: &[u8]) -> Result<()> {
    remove_if_there(path).with_context(|| path.display().to_string())?;
    let mut f = File::create_new(path).with_context(|| path.display().to_string())?;
    f.write_all(data)?;
    f.sync_all()?;
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum KitKind {
    Dir,
    File(u64),
}

/// The hash of every file of the primary's kit. An in-place copy has no room for both kits, so
/// it deletes the target's working one only once the source has been read whole; each file is
/// then copied and held to what this read.
fn read_whole(ctx: &Ctx, src: &Path, entries: &[(String, KitKind)]) -> Result<Sums> {
    let mut out = HashMap::new();
    for (rel, kind) in entries {
        if (ctx.stop)() {
            return Err(anyhow!(Halted));
        }
        if let KitKind::File(_) = kind {
            out.insert(rel.clone(), hash_file(&src.join(rel))?);
        }
    }
    Ok(out)
}

type Sums = HashMap<String, String>;

fn as_read(read: Option<&Sums>, src: &Path, rel: &str, got: &str) -> Result<()> {
    match read.and_then(|r| r.get(rel)) {
        Some(h) if h != got => bail!("{} changed while it was copied", src.join(rel).display()),
        _ => Ok(()),
    }
}

/// The primary kit's own `SHA256SUMS`, when `kit::sums` accepted it.
pub(crate) type Listed = BTreeMap<String, String>;

const DAMAGED: &str = "the primary's kit is damaged; run 'preserver kit'";

/// Holds a hash the copy computed to the primary kit's own line for the file: a truncated,
/// rotted or edited file still changes the scan's mark, and must not replace the target's
/// good kit with a broken one.
fn as_listed(listed: Option<&Listed>, rel: &str, got: &str) -> Result<()> {
    match listed.and_then(|l| l.get(rel)) {
        Some(h) if h != got => bail!("kit/{rel} does not match its SHA256SUMS: {DAMAGED}"),
        _ => Ok(()),
    }
}

/// Refuses before anything is written when a file the primary's sums list is not in the scan.
fn all_listed(listed: Option<&Listed>, entries: &[(String, KitKind)]) -> Result<()> {
    let files: HashSet<&str> = entries
        .iter()
        .filter(|(_, k)| matches!(k, KitKind::File(_)))
        .map(|(r, _)| r.as_str())
        .collect();
    match listed
        .into_iter()
        .flat_map(BTreeMap::keys)
        .find(|r| !files.contains(r.as_str()))
    {
        Some(rel) => bail!("kit/{rel} is listed in its SHA256SUMS but missing: {DAMAGED}"),
        None => Ok(()),
    }
}

/// `read_whole`, each hash held to the primary's sums before an in-place copy deletes the
/// target's kit.
fn read_listed(
    ctx: &Ctx,
    src: &Path,
    entries: &[(String, KitKind)],
    listed: Option<&Listed>,
) -> Result<Sums> {
    let r = read_whole(ctx, src, entries)?;
    for (rel, got) in &r {
        as_listed(listed, rel, got)?;
    }
    Ok(r)
}

/// The kit lock keeps assembly out while the lane copies the kit, so a file that went missing
/// is no torn copy to plan again but an error.
fn kit_error(e: anyhow::Error) -> anyhow::Error {
    match e.downcast::<Vanished>() {
        Ok(v) => anyhow!("{} went missing from the primary's kit", v.0),
        Err(e) => e,
    }
}

/// Hashes and counts what a reader passes on.
pub(crate) struct HashRead<R> {
    pub r: R,
    pub h: Sha256,
    pub n: u64,
}

impl<R: Read> Read for HashRead<R> {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        let n = self.r.read(b)?;
        self.h.update(&b[..n]);
        self.n += n as u64;
        Ok(n)
    }
}

/// Appends exactly the size `hd` holds, the file's at open. tar copies to EOF and pads on what
/// it read, so a file that grew or shrank since would leave data its header does not cover and
/// every later entry misparsed; false then, and the archive is thrown away.
fn append_exact<W: Write, R: Read>(
    tar: &mut tar::Builder<W>,
    hd: &mut tar::Header,
    name: &str,
    r: &mut HashRead<R>,
) -> io::Result<bool> {
    let size = hd.size()?;
    tar.append_data(hd, name, (&mut *r).take(size))?;
    Ok(r.n == size && r.r.read(&mut [0u8; 1])? == 0)
}

/// The kit as one `kit.tar`, hashed while it is written and read back against that hash.
/// With `listed` every file is held to the primary's own sums before the target's kit goes.
pub(crate) fn copy_kit_tar(
    ctx: &Ctx,
    src: &Path,
    archive: &Path,
    entries: &[(String, KitKind)],
    in_place: bool,
    listed: Option<&Listed>,
) -> Result<()> {
    struct Hashing<'a> {
        f: File,
        h: Sha256,
        prog: &'a Prog,
    }
    impl Write for Hashing<'_> {
        fn write(&mut self, b: &[u8]) -> io::Result<usize> {
            let n = self.f.write(b)?;
            self.h.update(&b[..n]);
            self.prog.bytes.fetch_add(n as u64, Ordering::Relaxed);
            Ok(n)
        }
        fn flush(&mut self) -> io::Result<()> {
            self.f.flush()
        }
    }
    let dst = archive.join("kit.tar");
    all_listed(listed, entries)?;
    let read = if in_place {
        let r = read_listed(ctx, src, entries, listed)?;
        remove_if_there(&dst)?;
        Some(r)
    } else {
        None
    };
    let tmp = copying(&dst);
    remove_if_there(&tmp)?;
    let f = File::create_new(&tmp).with_context(|| tmp.display().to_string())?;
    let built = (|| -> Result<String> {
        let mut tar = tar::Builder::new(Hashing {
            f,
            h: Sha256::new(),
            prog: ctx.prog,
        });
        tar.follow_symlinks(false);
        for (rel, kind) in entries {
            if (ctx.stop)() {
                return Err(anyhow!(Halted));
            }
            let name = format!("kit/{rel}");
            let path = src.join(rel);
            match kind {
                // What append_dir writes, from a directory that is still a plain one.
                KitKind::Dir => {
                    let m = std::fs::symlink_metadata(&path)
                        .with_context(|| path.display().to_string())?;
                    if !m.is_dir() {
                        bail!("{} is not a plain directory", path.display());
                    }
                    let mut hd = tar::Header::new_gnu();
                    hd.set_metadata(&m);
                    tar.append_data(&mut hd, &name, io::empty())
                        .with_context(|| path.display().to_string())?;
                }
                KitKind::File(_) => {
                    let f = platform::open_regular(&path)
                        .with_context(|| path.display().to_string())?;
                    // What append_file writes, with the bytes hashed on the way.
                    let mut hd = tar::Header::new_gnu();
                    hd.set_metadata(&f.metadata()?);
                    let mut r = HashRead {
                        r: f,
                        h: Sha256::new(),
                        n: 0,
                    };
                    if !append_exact(&mut tar, &mut hd, &name, &mut r)
                        .with_context(|| path.display().to_string())?
                    {
                        bail!("{} changed size while it was copied", path.display());
                    }
                    let got = hex(&r.h.finalize());
                    as_read(read.as_ref(), src, rel, &got)?;
                    as_listed(listed, rel, &got)?;
                }
            }
            ctx.prog.files.fetch_add(1, Ordering::Relaxed);
        }
        let w = tar.into_inner()?;
        w.f.sync_all()?;
        Ok(hex(&w.h.finalize()))
    })();
    let h = match built {
        Ok(h) => h,
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
    };
    std::fs::rename(&tmp, &dst).with_context(|| dst.display().to_string())?;
    platform::sync_paths(archive, &[dst.clone(), archive.to_path_buf()])?;
    verify(&[(dst, h)])?;
    plain_dirs(&[&archive.join("kit")])?;
    retire(&archive.join("kit"), &archive.join(".kit-old"), None)
}

/// The kit as a tree, for filesystems that keep links and names: staged, read back, swapped in.
/// With `listed` every file is held to the primary's own sums before the target's kit goes.
pub(crate) fn copy_kit_tree(
    ctx: &Ctx,
    src: &Path,
    archive: &Path,
    entries: &[(String, KitKind)],
    in_place: bool,
    listed: Option<&Listed>,
) -> Result<()> {
    let stage = archive.join(".kit-staging");
    let live = archive.join("kit");
    plain_dirs(&[&stage, &live])?;
    all_listed(listed, entries)?;
    let read = if in_place {
        let r = read_listed(ctx, src, entries, listed)?;
        retire(&live, &archive.join(".kit-old"), None)?;
        Some(r)
    } else {
        None
    };
    if std::fs::symlink_metadata(&stage).is_ok() {
        std::fs::remove_dir_all(&stage)?;
    }
    ensure_dir(archive, ".kit-staging")?;
    let mut check = Vec::new();
    for (rel, kind) in entries {
        match kind {
            KitKind::Dir => {
                ensure_dir(&stage, rel)?;
            }
            KitKind::File(_) => {
                let (parent, leaf) = rel.rsplit_once('/').unwrap_or(("", rel));
                let dst = ensure_dir(&stage, parent)?.join(leaf);
                let h = copy_file(ctx, &src.join(rel), &dst, "").map_err(kit_error)?;
                as_read(read.as_ref(), src, rel, &h)?;
                as_listed(listed, rel, &h)?;
                check.push((dst, h));
            }
        }
    }
    platform::sync_fs(&stage)?;
    verify(&check)?;
    retire(&live, &archive.join(".kit-old"), None)?;
    std::fs::rename(&stage, &live).with_context(|| live.display().to_string())?;
    remove_if_there(&archive.join("kit.tar"))?;
    platform::sync_dir(archive)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TempDir;

    /// No set is copied here, so nothing takes it.
    static GATE: std::sync::LazyLock<Gate> = std::sync::LazyLock::new(Gate::default);

    fn ctx<'a>(prog: &'a Prog, stop: &'a (dyn Fn() -> bool + Sync), root: &'a Path) -> Ctx<'a> {
        Ctx {
            gate: &GATE,
            stop,
            prog,
            free: &|_| Ok((u64::MAX / 2, u64::MAX / 2)),
            floor: 0,
            root,
        }
    }

    #[test]
    fn read_back_catches_a_corrupted_byte() {
        let tmp = TempDir::new();
        let prog = Prog::default();
        let c = ctx(&prog, &|| false, tmp.path());
        let src = tmp.path().join("src");
        std::fs::write(&src, b"some bytes worth keeping").unwrap();
        let dst = tmp.path().join("dst");
        let h = copy_file(&c, &src, &dst, "").unwrap();
        assert!(!copying(&dst).exists());
        verify(&[(dst.clone(), h.clone())]).unwrap();

        let mut bytes = std::fs::read(&dst).unwrap();
        bytes[5] ^= 0x01;
        std::fs::write(&dst, bytes).unwrap();
        let err = verify(&[(dst.clone(), h)]).unwrap_err().to_string();
        assert!(err.contains("failing or fake-capacity media"), "{err}");
        assert!(!dst.exists(), "a bad copy is never left behind");
    }

    #[test]
    fn copy_refuses_rot_links_and_cleans_up() {
        let tmp = TempDir::new();
        let prog = Prog::default();
        let c = ctx(&prog, &|| false, tmp.path());
        let src = tmp.path().join("src");
        std::fs::write(&src, b"abc").unwrap();
        let dst = tmp.path().join("dst");
        let err = copy_file(&c, &src, &dst, &"0".repeat(64))
            .unwrap_err()
            .to_string();
        assert!(err.contains("does not match its SHA256SUMS"), "{err}");
        assert!(!dst.exists() && !copying(&dst).exists());

        #[cfg(unix)]
        {
            let link = tmp.path().join("link");
            std::os::unix::fs::symlink(&src, &link).unwrap();
            assert!(
                copy_file(&c, &link, &dst, "").is_err(),
                "a source link is not followed"
            );
        }

        let stopped = ctx(&prog, &|| true, tmp.path());
        let err = copy_file(&stopped, &src, &dst, "").unwrap_err();
        assert!(err.is::<Halted>());
        assert!(!dst.exists() && !copying(&dst).exists());

        let gone = copy_file(&c, &tmp.path().join("nope"), &dst, "").unwrap_err();
        assert!(gone.is::<Vanished>());

        let full = Ctx {
            free: &|_| Ok((2, 100)),
            ..ctx(&prog, &|| false, tmp.path())
        };
        let err = copy_file(&full, &src, &dst, "").unwrap_err().to_string();
        assert!(err.contains("ran out of room"), "{err}");
    }

    /// Copies `entries` of `src` into `archive` as a tar or a tree.
    fn copy_kit(
        tmp: &Path,
        tar: bool,
        src: &Path,
        archive: &Path,
        entries: &[(String, KitKind)],
        in_place: bool,
    ) -> Result<()> {
        copy_listed(tmp, tar, src, archive, entries, in_place, None)
    }

    fn copy_listed(
        tmp: &Path,
        tar: bool,
        src: &Path,
        archive: &Path,
        entries: &[(String, KitKind)],
        in_place: bool,
        listed: Option<&Listed>,
    ) -> Result<()> {
        let prog = Prog::default();
        let c = ctx(&prog, &|| false, tmp);
        if tar {
            copy_kit_tar(&c, src, archive, entries, in_place, listed)
        } else {
            copy_kit_tree(&c, src, archive, entries, in_place, listed)
        }
    }

    #[test]
    fn a_primary_kit_that_disagrees_with_its_sums_never_replaces_the_targets() {
        let good: &[(&str, &[u8])] = &[("README.txt", b"read me"), ("bin/tool", b"tool")];
        let entries = [
            ("README.txt".to_string(), KitKind::File(0)),
            ("bin".to_string(), KitKind::Dir),
            ("bin/tool".to_string(), KitKind::File(0)),
        ];
        let listed: Listed = good
            .iter()
            .map(|(r, d)| ((*r).to_string(), hex(&Sha256::digest(d))))
            .collect();
        for (tar, in_place) in [(false, false), (true, false), (false, true), (true, true)] {
            let case = format!("tar {tar} in place {in_place}");
            let tmp = TempDir::new();
            let (src, archive) = (tmp.path().join("kit"), tmp.path().join("target"));
            std::fs::create_dir_all(src.join("bin")).unwrap();
            std::fs::create_dir_all(&archive).unwrap();
            for (r, d) in good {
                std::fs::write(src.join(r), d).unwrap();
            }
            copy_listed(
                tmp.path(),
                tar,
                &src,
                &archive,
                &entries,
                false,
                Some(&listed),
            )
            .unwrap();
            let kept = archive.join(if tar { "kit.tar" } else { "kit/bin/tool" });
            let before = std::fs::read(&kept).unwrap();

            // Truncated on the primary: the last file copied, so a check only at the end is
            // too late for an in-place copy.
            std::fs::write(src.join("bin/tool"), b"to").unwrap();
            let e = copy_listed(
                tmp.path(),
                tar,
                &src,
                &archive,
                &entries,
                in_place,
                Some(&listed),
            )
            .unwrap_err();
            assert!(
                format!("{e:#}").contains("the primary's kit is damaged"),
                "{case}: {e:#}"
            );
            assert_eq!(std::fs::read(&kept).unwrap(), before, "{case}");
            assert!(!archive.join("kit.tar.copying").exists(), "{case}");

            // A listed file gone from the primary is refused before anything is touched.
            std::fs::remove_file(src.join("bin/tool")).unwrap();
            let short = &entries[..2];
            let e = copy_listed(
                tmp.path(),
                tar,
                &src,
                &archive,
                short,
                in_place,
                Some(&listed),
            )
            .unwrap_err();
            assert!(format!("{e:#}").contains("missing"), "{case}: {e:#}");
            assert_eq!(std::fs::read(&kept).unwrap(), before, "{case}");

            // Without sums (a kit holding a person's file) nothing is held to them.
            std::fs::write(src.join("bin/tool"), b"to").unwrap();
            copy_listed(tmp.path(), tar, &src, &archive, &entries, in_place, None).unwrap();
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_kit_source_that_cannot_be_read_keeps_the_target_kit_and_never_hangs() {
        for (tar, in_place) in [(false, false), (true, false), (false, true), (true, true)] {
            let tmp = TempDir::new();
            let (src, archive) = (tmp.path().join("kit"), tmp.path().join("target"));
            std::fs::create_dir_all(src.join("bin")).unwrap();
            std::fs::create_dir_all(&archive).unwrap();
            std::fs::write(src.join("a"), b"good a").unwrap();
            std::fs::write(src.join("bin/z"), b"good z").unwrap();
            let entries = [
                ("a".to_string(), KitKind::File(0)),
                ("bin".to_string(), KitKind::Dir),
                ("bin/z".to_string(), KitKind::File(0)),
            ];
            copy_kit(tmp.path(), tar, &src, &archive, &entries, false).unwrap();
            let kept = archive.join(if tar { "kit.tar" } else { "kit/a" });
            let before = std::fs::read(&kept).unwrap();

            // The last file read is a FIFO now: a blocking open would wait for a writer forever.
            std::fs::remove_file(src.join("bin/z")).unwrap();
            crate::testutil::fifo(&src.join("bin/z"));
            let e = copy_kit(tmp.path(), tar, &src, &archive, &entries, in_place).unwrap_err();
            assert!(!e.is::<Vanished>(), "tar {tar} in place {in_place}: {e:#}");
            assert!(format!("{e:#}").contains("bin/z"), "{e:#}");
            assert_eq!(std::fs::read(&kept).unwrap(), before, "in place {in_place}");
            assert!(!archive.join("kit.tar.copying").exists());

            // A file gone is an error too, not a reason to plan again.
            std::fs::remove_file(src.join("bin/z")).unwrap();
            let e = copy_kit(tmp.path(), tar, &src, &archive, &entries, in_place).unwrap_err();
            assert!(!e.is::<Vanished>(), "tar {tar} in place {in_place}: {e:#}");
            assert_eq!(std::fs::read(&kept).unwrap(), before, "in place {in_place}");
        }
    }

    #[test]
    fn a_kit_directory_gone_since_the_scan_fails_the_copy() {
        for tar in [false, true] {
            let tmp = TempDir::new();
            let (src, archive) = (tmp.path().join("kit"), tmp.path().join("target"));
            std::fs::create_dir_all(&src).unwrap();
            std::fs::create_dir_all(&archive).unwrap();
            let entries = [
                ("release".to_string(), KitKind::Dir),
                ("release/x".to_string(), KitKind::File(0)),
            ];
            let e = copy_kit(tmp.path(), tar, &src, &archive, &entries, false).unwrap_err();
            assert!(!e.is::<Vanished>(), "{e:#}");
            assert!(!archive.join("kit.tar.copying").exists());
            std::fs::create_dir(src.join("release")).unwrap();
            std::fs::write(src.join("release/x"), b"x").unwrap();
            copy_kit(tmp.path(), tar, &src, &archive, &entries, false).unwrap();
        }
    }

    #[test]
    fn a_tar_entry_takes_exactly_the_size_its_header_holds() {
        for (data, size, ok) in [
            (&b"abcdef"[..], 6, true),
            (b"abcdef", 4, false),
            (b"abcd", 6, false),
        ] {
            let mut tar = tar::Builder::new(Vec::new());
            let mut hd = tar::Header::new_gnu();
            hd.set_size(size);
            hd.set_mode(0o644);
            let mut r = HashRead {
                r: data,
                h: Sha256::new(),
                n: 0,
            };
            assert_eq!(
                append_exact(&mut tar, &mut hd, "f", &mut r).unwrap(),
                ok,
                "{size} of {}",
                data.len()
            );
            if ok {
                let bytes = tar.into_inner().unwrap();
                let mut a = tar::Archive::new(&bytes[..]);
                let mut e = a.entries().unwrap().next().unwrap().unwrap();
                let mut got = Vec::new();
                e.read_to_end(&mut got).unwrap();
                assert_eq!(got, data);
            }
        }
    }

    #[test]
    fn rels_and_dirs() {
        for (rel, ok) in [
            ("a/b", true),
            ("a", true),
            ("", false),
            ("/a", false),
            ("a//b", false),
            ("a/../b", false),
            ("./a", false),
            ("a\\b", false),
        ] {
            assert_eq!(safe_rel(rel), ok, "{rel:?}");
        }
        for (rel, unix, windows) in [
            ("a/b.txt", true, true),
            ("D:Users/me/thesis.docx", true, false),
            ("a/C:x", true, false),
            ("a/f.txt:stream", true, false),
            ("a/.. /b", true, false),
            ("a/b.", true, false),
            ("a/b ", true, false),
        ] {
            assert_eq!(rel_ok(rel, false), unix, "{rel:?}");
            assert_eq!(rel_ok(rel, true), windows, "{rel:?}");
        }
        let tmp = TempDir::new();
        let d = ensure_dir(tmp.path(), "x/y/z").unwrap();
        assert!(d.is_dir());
        std::fs::write(tmp.path().join("file"), b"").unwrap();
        assert!(ensure_dir(tmp.path(), "file/sub").is_err());
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(tmp.path().join("x"), tmp.path().join("ln")).unwrap();
            assert!(
                ensure_dir(tmp.path(), "ln/sub").is_err(),
                "a planted link is refused"
            );
        }
    }
}
