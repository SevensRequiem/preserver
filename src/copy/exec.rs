//! Writing a plan to the target. Both drives are untrusted: sources open without following
//! links, every directory written into is checked to be a plain one, files are created
//! exclusively as `<name>.copying` and renamed only once whole, synced and hashed, and nothing
//! is visible on the target before it read back right.

use super::plan::{Action, FileEnt, Have, SetStep};
use crate::platform;
use crate::public::versioned::{
    clear_other_stages, plain_dirs, read_meta, read_set_file, version_dirs,
};
use crate::resolve::hex;
use anyhow::{Context, Result, anyhow, bail};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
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

/// Counters the lane shows as progress, and the stop flag it sets. Relaxed throughout: they
/// carry no data, and the lane joins the copy thread before it reads them for the record.
#[derive(Default)]
pub(crate) struct Prog {
    pub stop: AtomicBool,
    pub bytes: AtomicU64,
    pub files: AtomicU64,
    pub bytes_total: AtomicU64,
    pub files_total: AtomicU64,
}

pub(crate) struct Ctx<'a> {
    pub stop: &'a (dyn Fn() -> bool + Sync),
    pub prog: &'a Prog,
    pub free: &'a (dyn Fn(&Path) -> io::Result<(u64, u64)> + Sync),
    /// Free bytes never to go below.
    pub floor: u64,
    pub root: &'a Path,
}

/// A path relative to an archive, as SHA256SUMS lists it: plain names only.
pub(crate) fn safe_rel(rel: &str) -> bool {
    !rel.contains('\0')
        && !rel.contains('\\')
        && rel
            .split('/')
            .all(|c| !c.is_empty() && c != "." && c != "..")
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
    let mut from = match platform::open_nofollow(src) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(anyhow!(Vanished(src.display().to_string())));
        }
        r => r.with_context(|| src.display().to_string())?,
    };
    let meta = from.metadata()?;
    if !meta.is_file() {
        bail!("{} is not a regular file", src.display());
    }
    let (free, _) = (ctx.free)(ctx.root).with_context(|| ctx.root.display().to_string())?;
    if free < meta.len().saturating_add(ctx.floor) {
        bail!(
            "the target ran out of room ({} free, {} needed for {})",
            free,
            meta.len(),
            src.display()
        );
    }
    let tmp = copying(dst);
    remove_if_there(&tmp).with_context(|| tmp.display().to_string())?;
    let mut to = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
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
                .with_context(|| src.display().to_string())?;
            if n == 0 {
                break;
            }
            h.update(&buf[..n]);
            to.write_all(&buf[..n])
                .with_context(|| tmp.display().to_string())?;
            ctx.prog.bytes.fetch_add(n as u64, Ordering::Relaxed);
        }
        let got = hex(&h.finalize());
        if !expect.is_empty() && got != expect {
            bail!(
                "{} does not match its SHA256SUMS on the primary: the primary's copy is damaged, run 'preserver verify'",
                src.display()
            );
        }
        to.set_modified(meta.modified()?)?;
        to.sync_all()?;
        Ok(got)
    })();
    drop(to);
    match written {
        Ok(h) => {
            std::fs::rename(&tmp, dst).with_context(|| dst.display().to_string())?;
            ctx.prog.files.fetch_add(1, Ordering::Relaxed);
            Ok(h)
        }
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            Err(e)
        }
    }
}

fn hash_file(path: &Path) -> Result<String> {
    let mut f = platform::open_nofollow(path).with_context(|| path.display().to_string())?;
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

/// Personal files are only added and replaced, never deleted: the target may be the last
/// copy of something the primary has lost. Returns `(rel, sha256)` per file written.
pub(crate) fn copy_personal(
    ctx: &Ctx,
    src: &Path,
    dst: &Path,
    files: &[FileEnt],
) -> Result<Vec<(String, String)>> {
    let mut written = Vec::new();
    let mut check = Vec::new();
    for f in files {
        let parent = f.rel.rsplit_once('/').map_or("", |(p, _)| p);
        let to = ensure_dir(dst, parent)?.join(f.rel.rsplit('/').next().unwrap_or(&f.rel));
        let h = copy_file(ctx, &src.join(&f.rel), &to, "")?;
        check.push((to, h.clone()));
        written.push((f.rel.clone(), h));
    }
    if !check.is_empty() {
        platform::sync_fs(dst).with_context(|| dst.display().to_string())?;
        verify(&check)?;
    }
    Ok(written)
}

/// Moves a directory out of sight in one rename, then deletes it. std's `remove_dir_all`
/// does not follow links.
fn retire(dir: &Path, to: &Path) -> Result<()> {
    if std::fs::symlink_metadata(dir).is_err() {
        return Ok(());
    }
    if std::fs::symlink_metadata(to).is_ok() {
        std::fs::remove_dir_all(to).with_context(|| to.display().to_string())?;
    }
    std::fs::rename(dir, to).with_context(|| dir.display().to_string())?;
    std::fs::remove_dir_all(to).with_context(|| to.display().to_string())
}

/// Removes a set the plan dropped, in one rename first so no half-deleted version is seen.
pub(crate) fn delete_set(archive: &Path, name: &str) -> Result<()> {
    let dir = archive.join("public").join(name);
    plain_dirs(&[&dir])?;
    retire(
        &dir,
        &archive.join("public").join(format!(".removing~{name}")),
    )
}

pub(crate) fn delete_kit(archive: &Path) -> Result<()> {
    remove_if_there(&archive.join("kit.tar"))?;
    plain_dirs(&[&archive.join("kit")])?;
    retire(&archive.join("kit"), &archive.join(".kit-old"))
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
        return Ok(());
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
            std::fs::rename(o, &retired).with_context(|| o.display().to_string())?;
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
    retire(&dest, &stage_root.join(format!(".old~{}", step.version)))?;
    std::fs::rename(&stage, &dest).with_context(|| dest.display().to_string())?;
    platform::sync_dir(set_dir)?;
    for v in version_dirs(set_dir) {
        if v != step.version {
            retire(&set_dir.join(&v), &stage_root.join(format!(".old~{v}")))?;
        }
    }
    Ok(())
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
    Link(PathBuf),
}

/// Refuses a kit copy that is not one generation of the primary's kit: every file its
/// `SHA256SUMS` lists must have been copied with that hash. Assembly swaps the primary's `kit/`
/// with no lock this lane shares, and a name both generations hold reopens into the new tree,
/// so a copy across a swap could pair the old `SHA256SUMS` with new binaries, which the kit's
/// scripts then refuse. `Vanished` makes the job plan again. A kit without `SHA256SUMS` (made by
/// hand) has nothing to agree with.
///
/// A copied file that disagrees is a torn copy only if the primary agrees with itself now; a
/// primary whose file still disagrees with an unchanged `SHA256SUMS` was edited or rotted, and
/// planning again would only fail the same way. With `copied` None nothing was copied yet: the
/// primary is checked alone, before an in-place copy deletes the target's working kit.
fn one_generation(src: &Path, copied: Option<&HashMap<&str, String>>) -> Result<()> {
    let path = src.join("SHA256SUMS");
    let again = |what: &str| anyhow!(Vanished(format!("kit/{what} as kit/SHA256SUMS lists it")));
    let read = || read_meta(&path).map(|b| (hex(&Sha256::digest(&b)), b));
    let (want, sums) = match copied {
        Some(c) => {
            let Some(want) = c.get("SHA256SUMS") else {
                return Ok(());
            };
            let (now, sums) = read().map_err(|_| again("SHA256SUMS"))?;
            if now != *want {
                return Err(again("SHA256SUMS"));
            }
            (now, sums)
        }
        None => match read() {
            Ok(r) => r,
            Err(_) => return Ok(()),
        },
    };
    let damaged = |why: &str| {
        anyhow!(
            "the primary's {why}: its kit is damaged or was edited by hand; run 'preserver kit' to assemble it again"
        )
    };
    let text = std::str::from_utf8(&sums).map_err(|_| damaged("kit/SHA256SUMS is not text"))?;
    for line in text.lines() {
        let Some((h, rel)) = line.split_once("  ").filter(|(_, rel)| safe_rel(rel)) else {
            return Err(damaged(
                "kit/SHA256SUMS has a line that is not '<sha256>  <path>'",
            ));
        };
        if copied.and_then(|c| c.get(rel)).is_some_and(|got| got == h) {
            continue;
        }
        if hash_file(&src.join(rel)).is_ok_and(|now| now == h) {
            if copied.is_some() {
                return Err(again(rel));
            }
            continue;
        }
        if read().map(|(now, _)| now).ok().as_ref() != Some(&want) {
            return Err(again("SHA256SUMS"));
        }
        return Err(damaged(&format!(
            "kit/{rel} does not match its line in kit/SHA256SUMS"
        )));
    }
    Ok(())
}

/// Hashes and counts what a reader passes on.
struct HashRead<R> {
    r: R,
    h: Sha256,
    n: u64,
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
pub(crate) fn copy_kit_tar(
    ctx: &Ctx,
    src: &Path,
    archive: &Path,
    entries: &[(String, KitKind)],
    in_place: bool,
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
    if in_place {
        one_generation(src, None)?;
        remove_if_there(&dst)?;
    }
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
        let mut copied = HashMap::new();
        for (rel, kind) in entries {
            if (ctx.stop)() {
                return Err(anyhow!(Halted));
            }
            let name = format!("kit/{rel}");
            let path = src.join(rel);
            match kind {
                // What append_dir writes, but a directory an assembly swap took away since the
                // scan makes the job plan again.
                KitKind::Dir => {
                    let m = match std::fs::symlink_metadata(&path) {
                        Ok(m) if m.is_dir() => m,
                        Err(e) if e.kind() != io::ErrorKind::NotFound => {
                            return Err(e).with_context(|| path.display().to_string());
                        }
                        _ => return Err(anyhow!(Vanished(path.display().to_string()))),
                    };
                    let mut hd = tar::Header::new_gnu();
                    hd.set_metadata(&m);
                    tar.append_data(&mut hd, &name, io::empty())
                        .with_context(|| path.display().to_string())?;
                }
                KitKind::File(_) => {
                    let f = platform::open_nofollow(&path)
                        .map_err(|_| anyhow!(Vanished(path.display().to_string())))?;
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
                        return Err(anyhow!(Vanished(format!(
                            "{} at the size it had when the copy opened it",
                            path.display()
                        ))));
                    }
                    copied.insert(rel.as_str(), hex(&r.h.finalize()));
                }
                KitKind::Link(target) => {
                    let mut h = tar::Header::new_gnu();
                    h.set_entry_type(tar::EntryType::Symlink);
                    h.set_size(0);
                    h.set_mode(0o777);
                    tar.append_link(&mut h, &name, target)?;
                }
            }
            ctx.prog.files.fetch_add(1, Ordering::Relaxed);
        }
        one_generation(src, Some(&copied))?;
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
    platform::sync_fs(archive)?;
    verify(&[(dst, h)])?;
    plain_dirs(&[&archive.join("kit")])?;
    retire(&archive.join("kit"), &archive.join(".kit-old"))
}

/// The kit as a tree, for filesystems that keep links and names: staged, read back, swapped in.
pub(crate) fn copy_kit_tree(
    ctx: &Ctx,
    src: &Path,
    archive: &Path,
    entries: &[(String, KitKind)],
    in_place: bool,
) -> Result<()> {
    let stage = archive.join(".kit-staging");
    let live = archive.join("kit");
    plain_dirs(&[&stage, &live])?;
    if in_place {
        one_generation(src, None)?;
        retire(&live, &archive.join(".kit-old"))?;
    }
    if std::fs::symlink_metadata(&stage).is_ok() {
        std::fs::remove_dir_all(&stage)?;
    }
    ensure_dir(archive, ".kit-staging")?;
    let mut check = Vec::new();
    let mut copied = HashMap::new();
    for (rel, kind) in entries {
        let parent = rel.rsplit_once('/').map_or("", |(p, _)| p);
        let leaf = rel.rsplit('/').next().unwrap_or(rel);
        match kind {
            KitKind::Dir => {
                ensure_dir(&stage, rel)?;
            }
            KitKind::File(_) => {
                let dst = ensure_dir(&stage, parent)?.join(leaf);
                let h = copy_file(ctx, &src.join(rel), &dst, "")?;
                copied.insert(rel.as_str(), h.clone());
                check.push((dst, h));
            }
            KitKind::Link(target) => {
                platform::symlink(target, &ensure_dir(&stage, parent)?.join(leaf))?;
            }
        }
    }
    one_generation(src, Some(&copied))?;
    platform::sync_fs(&stage)?;
    verify(&check)?;
    retire(&live, &archive.join(".kit-old"))?;
    std::fs::rename(&stage, &live).with_context(|| live.display().to_string())?;
    remove_if_there(&archive.join("kit.tar"))?;
    platform::sync_dir(archive)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TempDir;

    fn ctx<'a>(prog: &'a Prog, stop: &'a (dyn Fn() -> bool + Sync), root: &'a Path) -> Ctx<'a> {
        Ctx {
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

    /// A kit/ on the primary: `a` and the `SHA256SUMS` that lists it.
    fn kit_generation(src: &Path, a: &[u8]) {
        std::fs::write(src.join("a"), a).unwrap();
        let sums = format!("{}  a\n", hex(&Sha256::digest(a)));
        std::fs::write(src.join("SHA256SUMS"), sums).unwrap();
    }

    #[test]
    fn a_kit_copied_across_an_assembly_swap_is_planned_again() {
        // Either half of the copy may be the old generation: names sort on both sides of
        // SHA256SUMS (KIT.toml and README.txt before it, the binaries after).
        for (tar, sums_first) in [(false, true), (true, true), (false, false), (true, false)] {
            let tmp = TempDir::new();
            let (src, archive) = (tmp.path().join("kit"), tmp.path().join("target"));
            std::fs::create_dir_all(&src).unwrap();
            std::fs::create_dir_all(&archive).unwrap();
            kit_generation(&src, b"old a");
            let mut entries = vec![
                ("SHA256SUMS".to_string(), KitKind::File(0)),
                ("a".to_string(), KitKind::File(0)),
            ];
            if !sums_first {
                entries.reverse();
            }
            let first = entries[0].0.clone();
            let copy = |stop: &(dyn Fn() -> bool + Sync)| {
                let prog = Prog::default();
                let c = ctx(&prog, stop, tmp.path());
                if tar {
                    copy_kit_tar(&c, &src, &archive, &entries, false)
                } else {
                    copy_kit_tree(&c, &src, &archive, &entries, false)
                }
            };
            // The assembly lands once the first entry is copied and before the second is: the
            // stop flag is read per tar entry, and per chunk of a tree copy.
            let (calls, swapped) = (AtomicU64::new(0), AtomicBool::new(false));
            let swap = || {
                let n = calls.fetch_add(1, Ordering::Relaxed) + 1;
                let after_first = if tar {
                    n == 2
                } else {
                    archive.join(".kit-staging").join(&first).exists()
                };
                if after_first && !swapped.swap(true, Ordering::Relaxed) {
                    kit_generation(&src, b"new a");
                }
                false
            };
            let e = copy(&swap).unwrap_err();
            assert!(swapped.load(Ordering::Relaxed), "tar {tar} {first}");
            assert!(e.is::<Vanished>(), "tar {tar} {first}: {e:#}");
            assert!(!archive.join("kit").exists() && !archive.join("kit.tar").exists());
            assert!(!archive.join("kit.tar.copying").exists());

            // Planned again, the copy is one generation.
            copy(&|| false).unwrap();
            if !tar {
                assert_eq!(std::fs::read(archive.join("kit/a")).unwrap(), b"new a");
            }
        }
    }

    #[test]
    fn a_primary_kit_that_disagrees_with_its_sums_fails_plainly_and_keeps_the_target_kit() {
        for (tar, in_place) in [(false, false), (true, false), (false, true), (true, true)] {
            let tmp = TempDir::new();
            let (src, archive) = (tmp.path().join("kit"), tmp.path().join("target"));
            std::fs::create_dir_all(&src).unwrap();
            std::fs::create_dir_all(&archive).unwrap();
            kit_generation(&src, b"good a");
            let entries = [
                ("SHA256SUMS".to_string(), KitKind::File(0)),
                ("a".to_string(), KitKind::File(0)),
            ];
            let copy = |in_place| {
                let prog = Prog::default();
                let c = ctx(&prog, &|| false, tmp.path());
                if tar {
                    copy_kit_tar(&c, &src, &archive, &entries, in_place)
                } else {
                    copy_kit_tree(&c, &src, &archive, &entries, in_place)
                }
            };
            copy(false).unwrap();
            let kept = archive.join(if tar { "kit.tar" } else { "kit/a" });
            let before = std::fs::read(&kept).unwrap();

            // Edited by hand or rotted: SHA256SUMS still the one copied, `a` not what it lists.
            std::fs::write(src.join("a"), b"edited a").unwrap();
            let e = copy(in_place).unwrap_err();
            assert!(!e.is::<Vanished>(), "tar {tar} in place {in_place}: {e:#}");
            let msg = format!("{e:#}");
            assert!(
                msg.contains("kit/a does not match its line in kit/SHA256SUMS")
                    && msg.contains("preserver kit"),
                "{msg}"
            );
            assert_eq!(std::fs::read(&kept).unwrap(), before, "in place {in_place}");
        }
    }

    #[test]
    fn a_kit_directory_gone_since_the_scan_plans_a_tar_copy_again() {
        let tmp = TempDir::new();
        let (src, archive) = (tmp.path().join("kit"), tmp.path().join("target"));
        std::fs::create_dir_all(&src).unwrap();
        std::fs::create_dir_all(&archive).unwrap();
        let prog = Prog::default();
        let c = ctx(&prog, &|| false, tmp.path());
        let entries = [("release".to_string(), KitKind::Dir)];
        let e = copy_kit_tar(&c, &src, &archive, &entries, false).unwrap_err();
        assert!(e.is::<Vanished>(), "{e:#}");
        assert!(!archive.join("kit.tar.copying").exists());
        std::fs::create_dir(src.join("release")).unwrap();
        copy_kit_tar(&c, &src, &archive, &entries, false).unwrap();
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
