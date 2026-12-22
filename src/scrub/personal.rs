//! `verify/<drive key>/personal.json`: the sha256 of every GitHub bundle and local archive,
//! taken while it was written. Nothing on the drive says what an encrypted file should hold, so
//! this is the only record of it.
//!
//! A writer saves the new record before it renames the archive into place and drops the older
//! ones after. A crash in between leaves both, and whichever file is there matches one of them.
//! An older record only ever silences an alarm; only the newest is what a file should be.
//! Everything that changes the file holds the `verify-personal` lock, which is a leaf.

use super::state::{self, Finding, Kind, StateFile};
use crate::config::DriveId;
use crate::copy::exec::HashRead;
use crate::kit;
use crate::paths::Paths;
use crate::public::versioned::plain_dirs;
use crate::resolve::hex;
use crate::{platform, status};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, Metadata};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const FORMAT: u32 = 1;
pub(super) const GITHUB: &str = "github-repos-personal";
pub(super) const LOCAL: &str = "local-personal";
pub(super) const UNITS: [&str; 2] = [GITHUB, LOCAL];

/// Length and mtime (ns): whether a file was written since, not what is in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Stat {
    pub(super) size: u64,
    mtime_ns: i64,
}

impl Stat {
    pub(super) fn of(m: &Metadata) -> Self {
        let ns = m.modified().ok().and_then(|t| {
            match t.duration_since(UNIX_EPOCH) {
                Ok(d) => i64::try_from(d.as_nanos()),
                Err(e) => i64::try_from(e.duration().as_nanos()).map(|n| -n),
            }
            .ok()
        });
        Self {
            size: m.len(),
            mtime_ns: ns.unwrap_or_default(),
        }
    }

    pub(super) fn mtime(self) -> SystemTime {
        let d = Duration::from_nanos(self.mtime_ns.unsigned_abs());
        if self.mtime_ns < 0 {
            UNIX_EPOCH - d
        } else {
            UNIX_EPOCH + d
        }
    }

    /// Whether nothing wrote the file since. FAT keeps mtimes to 2 s and in local time, so
    /// there a mount under another time zone shifts them by whole quarters of an hour.
    pub(super) fn same(self, now: Self, fat: bool) -> bool {
        const S: u64 = 1_000_000_000;
        const QUARTER: u64 = 15 * 60 * S;
        // From UTC-12 to UTC+14.
        const ZONES: u64 = 26 * 3600 * S;
        let d = self.mtime_ns.abs_diff(now.mtime_ns);
        let off = d % QUARTER;
        self.size == now.size
            && (d <= 2 * S || fat && d <= ZONES + 2 * S && off.min(QUARTER - off) <= 2 * S)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Record {
    pub(crate) sha256: String,
    #[serde(flatten)]
    pub(super) stat: Stat,
    /// Saved before the rename and not settled since: this file may never have had its name.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(super) pending: bool,
}

impl Record {
    pub(super) fn new(sha256: String, stat: Stat) -> Self {
        Self {
            sha256,
            stat,
            pending: false,
        }
    }
}

/// Archive-relative path to its records, newest last.
pub(crate) type Records = BTreeMap<String, Vec<Record>>;

#[derive(Default, Serialize, Deserialize)]
struct Saved {
    v: u32,
    files: Records,
}

pub(super) enum Verdict {
    Good,
    /// Good, and this is all the record it needs: a first sight, what a crash left, or the
    /// recorded bytes written again. `None` for a file that never got its name.
    Keep(Option<Record>),
    Bad(Kind),
}

/// Holds one file, as just read, to its records.
pub(super) fn judge(known: &[Record], now: &io::Result<Record>, fat: bool) -> Verdict {
    let now = match now {
        Ok(now) => now,
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Verdict::Bad(Kind::Unreadable),
        Err(_) if known.is_empty() => return Verdict::Good,
        Err(_) if known.iter().all(|r| r.pending) => return Verdict::Keep(None),
        Err(_) => return Verdict::Bad(Kind::Missing),
    };
    match known {
        [r] if r.sha256 == now.sha256 && !r.pending && r.stat.same(now.stat, fat) => Verdict::Good,
        [] => Verdict::Keep(Some(now.clone())),
        _ if known.iter().any(|r| r.sha256 == now.sha256) => Verdict::Keep(Some(now.clone())),
        // Also the older file, still in place after a crash before the rename.
        _ if known.iter().any(|r| r.stat.same(now.stat, fat)) => Verdict::Bad(Kind::Mismatch),
        _ => Verdict::Bad(Kind::Changed),
    }
}

/// A record to write, if nothing wrote the file or its records since it was read.
pub(super) struct Settle {
    pub rel: String,
    pub was: Vec<Record>,
    pub stat: Option<Stat>,
    pub keep: Option<Record>,
}

/// Writes an archive and hashes what it is given on the way.
pub(crate) struct Tee {
    f: BufWriter<File>,
    h: Sha256,
}

impl Tee {
    /// `tmp` must not exist yet.
    pub(crate) fn create(tmp: &Path) -> io::Result<Self> {
        Ok(Self {
            f: BufWriter::new(platform::private_file_new(tmp)?),
            h: Sha256::new(),
        })
    }

    /// Syncs the file. The record is for `Book::publish`.
    pub(crate) fn finish(self) -> io::Result<Record> {
        let f = self
            .f
            .into_inner()
            .map_err(io::IntoInnerError::into_error)?;
        f.sync_all()?;
        Ok(Record::new(
            hex(&self.h.finalize()),
            Stat::of(&f.metadata()?),
        ))
    }
}

impl Write for Tee {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.f.write(buf)?;
        self.h.update(&buf[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.f.flush()
    }
}

/// Whether `path` is below the directory `dir`, both relative to the archive.
pub(super) fn below(path: &str, dir: &str) -> bool {
    path.strip_prefix(dir).is_some_and(|r| r.starts_with('/'))
}

/// One drive's records of its personal archives, and their lock.
pub(crate) struct Book {
    path: PathBuf,
    lock: PathBuf,
    archive: PathBuf,
    /// The archive is on FAT, where mtimes shift with the time zone.
    pub(crate) fat: bool,
}

impl Book {
    /// `paths.mnt` is where `drive` is mounted.
    pub(crate) fn new(paths: &Paths, drive: &DriveId) -> Self {
        let archive = paths.archive();
        Self {
            path: paths.verify.join(drive.key()).join("personal.json"),
            lock: paths.lock_file("verify-personal"),
            // Unknown is not FAT: a shifted mtime then reads as a change, which nothing repairs.
            fat: platform::fs_type(&archive).is_ok_and(|t| t == "vfat"),
            archive,
        }
    }

    /// Without the lock it is some writer's last whole save.
    pub(crate) fn load(&self) -> Result<Records> {
        let ctx = || {
            format!(
                "{}: the record of the personal archives; without it verify would take them as \
                 they are now",
                self.path.display()
            )
        };
        let data = match std::fs::read(&self.path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Records::new()),
            r => r.with_context(ctx)?,
        };
        let saved: Saved = serde_json::from_slice(&data).with_context(ctx)?;
        ensure!(
            saved.v == FORMAT,
            "{}: written by another version of preserver (format {})",
            self.path.display(),
            saved.v
        );
        Ok(saved.files)
    }

    fn save(&self, files: Records) -> Result<()> {
        let saved = Saved { v: FORMAT, files };
        state::save(&self.path, &serde_json::to_vec(&saved)?)
            .with_context(|| self.path.display().to_string())
    }

    /// Changes the records on disk; nothing is written when `f` fails.
    pub(super) fn edit<R>(&self, f: impl FnOnce(&mut Records) -> Result<R>) -> Result<R> {
        let _lock = status::lock(&self.lock)?;
        let mut files = self.load()?;
        let out = f(&mut files)?;
        self.save(files)?;
        Ok(out)
    }

    /// `None` for a file that is not there. Any other error does not say that.
    fn stat(&self, rel: &str) -> io::Result<Option<Stat>> {
        match std::fs::symlink_metadata(self.archive.join(rel)) {
            Ok(m) => Ok(Some(Stat::of(&m))),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn rel(&self, dest: &Path) -> Result<String> {
        Ok(dest
            .strip_prefix(&self.archive)?
            .iter()
            .map(|c| c.to_str())
            .collect::<Option<Vec<_>>>()
            .with_context(|| format!("{} is not UTF-8", dest.display()))?
            .join("/"))
    }

    /// The sha256 of an archive's newest record, and whether the file is still as recorded.
    pub(crate) fn newest(&self, dest: &Path) -> Result<Option<(String, bool)>> {
        let rel = self.rel(dest)?;
        let newest = self.load()?.remove(&rel).and_then(|mut r| r.pop());
        Ok(newest.map(|r| {
            let as_was = self.untouched(&rel, &r, false);
            (r.sha256, as_was)
        }))
    }

    /// Renames a finished archive into place, its record first: a file under its name always
    /// has one.
    pub(crate) fn publish(&self, tmp: &Path, dest: &Path, new: Record) -> Result<()> {
        let rel = self.rel(dest)?;
        let _lock = status::lock(&self.lock)?;
        let mut files = self.load()?;
        files.entry(rel.clone()).or_default().push(Record {
            pending: true,
            ..new.clone()
        });
        self.save(files.clone())?;
        std::fs::rename(tmp, dest)?;
        if let Some(dir) = dest.parent() {
            platform::sync_dir(dir)?;
        }
        files.insert(rel, vec![new]);
        // The archive is in place and recorded; the next verify run drops the older records.
        if let Err(e) = self.save(files) {
            tracing::warn!("{e:#}");
        }
        Ok(())
    }

    /// Whether the path is as the check left it: `lost`, or a file nobody wrote since `r`.
    pub(super) fn untouched(&self, rel: &str, r: &Record, lost: bool) -> bool {
        match self.stat(rel) {
            Ok(None) => lost,
            Ok(Some(now)) => !lost && r.stat.same(now, self.fat),
            Err(_) => false,
        }
    }

    /// Renames `tmp`, which holds the bytes of the newest record `r`, over the damaged or `lost`
    /// file. `false`, and nothing is touched, when a backup or a person wrote the file or its
    /// record since: no writer that takes the lock is halfway through it here.
    pub(super) fn put_back(&self, tmp: &Path, rel: &str, r: &Record, lost: bool) -> Result<bool> {
        let _lock = status::lock(&self.lock)?;
        let mut files = self.load()?;
        if files.get(rel).and_then(|known| known.last()) != Some(r) || !self.untouched(rel, r, lost)
        {
            return Ok(false);
        }
        let dest = self.archive.join(rel);
        let dirs: Vec<&Path> = dest
            .ancestors()
            .skip(1)
            .take_while(|d| d.starts_with(&self.archive))
            .collect();
        plain_dirs(&dirs)?;
        platform::private_dir_all(dirs[0])?;
        std::fs::rename(tmp, &dest)?;
        // A directory that went with the file is new in the one above it.
        for d in dirs {
            platform::sync_dir(d)?;
        }
        let stat = self.stat(rel)?.context("it is gone again")?;
        files.insert(rel.into(), vec![Record::new(r.sha256.clone(), stat)]);
        self.save(files)?;
        Ok(true)
    }

    /// The hashes a file may have if nothing wrote it since it was recorded, by the rule `judge`
    /// goes by. Empty when nothing says what it should hold.
    pub(crate) fn sums(&self, rel: &str, known: &[Record]) -> Vec<String> {
        let now = self.stat(rel).ok().flatten();
        if !now.is_some_and(|now| known.iter().any(|r| r.stat.same(now, self.fat))) {
            return Vec::new();
        }
        known.iter().map(|r| r.sha256.clone()).collect()
    }

    /// The records and the stat of one file with no writer halfway through it.
    pub(crate) fn now(&self, rel: &str) -> Result<(Vec<Record>, io::Result<Option<Stat>>)> {
        let _lock = status::lock(&self.lock)?;
        let known = self.load()?.remove(rel).unwrap_or_default();
        Ok((known, self.stat(rel)))
    }

    /// Writes what a run settled and returns how many files got their first record. One written
    /// since it was read is left as it is: its writer recorded it, or the next run looks again.
    /// On a drive that went away every file looks gone, so a record is only dropped when `here`,
    /// asked after the files, still says it is mounted.
    pub(super) fn settle(&self, all: Vec<Settle>, here: &dyn Fn() -> bool) -> Result<u64> {
        self.edit(|files| {
            let mut first = 0;
            let mut gone = Vec::new();
            for s in all {
                let have = files.get(&s.rel).map_or(&[][..], Vec::as_slice);
                if have != s.was || !self.stat(&s.rel).is_ok_and(|now| now == s.stat) {
                    continue;
                }
                match s.keep {
                    Some(r) => {
                        first += u64::from(s.was.is_empty());
                        files.insert(s.rel, vec![r]);
                    }
                    None => gone.push(s.rel),
                }
            }
            if !gone.is_empty() && here() {
                for rel in &gone {
                    files.remove(rel);
                }
            }
            Ok(first)
        })
    }

    /// The sha256 of a file as it is on the drive now, with the stat it had before.
    fn read(&self, rel: &str) -> io::Result<Record> {
        let f = platform::open_beneath(&self.archive, rel)?;
        // Without it the bytes may come from memory; the read itself still stands.
        let _ = platform::drop_cache(&f);
        let stat = Stat::of(&f.metadata()?);
        let mut r = HashRead {
            r: f,
            h: Sha256::new(),
            n: 0,
        };
        io::copy(&mut r, &mut io::sink())?;
        Ok(Record::new(hex(&r.h.finalize()), stat))
    }
}

/// The files of a unit, relative to it, and what could not be listed. Links are left out, and
/// files a writer is busy with (`.tmp`, `.copying`) or a desktop leaves behind.
pub(super) fn walk(dir: &Path) -> (BTreeSet<String>, Vec<String>) {
    let (mut files, mut errs) = (BTreeSet::new(), Vec::new());
    let mut dirs = vec![String::new()];
    while let Some(rel) = dirs.pop() {
        let mut list = || -> io::Result<()> {
            for e in std::fs::read_dir(dir.join(&rel))? {
                let e = e?;
                let Ok(name) = e.file_name().into_string() else {
                    errs.push(format!("{rel}: a name that is not UTF-8"));
                    continue;
                };
                let t = e.file_type()?;
                // A repo or a folder may be called `site.tmp` or `desktop.ini`.
                let skip = if t.is_dir() {
                    kit::litter_dir(&name)
                } else {
                    let ext = Path::new(&name).extension();
                    ext.is_some_and(|x| x == "tmp" || x == "copying") || kit::litter(&name)
                };
                if skip {
                    continue;
                }
                let path = if rel.is_empty() {
                    name
                } else {
                    format!("{rel}/{name}")
                };
                if t.is_dir() {
                    dirs.push(path);
                } else if t.is_file() {
                    files.insert(path);
                }
            }
            Ok(())
        };
        match list() {
            Err(e) if e.kind() != io::ErrorKind::NotFound => errs.push(format!("{rel}: {e}")),
            _ => {}
        }
    }
    (files, errs)
}

/// Takes what the last run reported at or below `path` as right: a file as it is now, or that
/// it is gone. A damaged file has to be named itself, so that settling a directory never hides
/// one. All of it or none.
pub(super) fn accept(book: &Book, file: &StateFile, path: &str) -> Result<String> {
    let bad = file.load()?.bad;
    let (take, left): (Vec<Finding>, Vec<Finding>) = bad
        .into_iter()
        .filter(|f| f.at.path() == path || below(&f.at.path(), path))
        .partition(|f| f.at.path() == path || matches!(f.kind, Kind::Missing | Kind::Changed));
    let damaged = match left.len() {
        0 => String::new(),
        n => {
            format!("{n} damaged files below {path} are not accepted; each has to be named itself")
        }
    };
    if take.is_empty() {
        ensure!(left.is_empty(), damaged);
        bail!("no finding is about {path}; see `preserver verify --list`");
    }
    let mut now = Vec::new();
    for f in &take {
        let rel = f.at.path();
        let again =
            || format!("{rel} changed again since it was reported; run `preserver verify` first");
        now.push(match f.kind {
            Kind::Missing => {
                let stat = book.stat(&rel).with_context(|| rel.clone())?;
                ensure!(stat.is_none(), again());
                None
            }
            Kind::Unreadable | Kind::Record => bail!(
                "{rel} cannot be read ({}); there is nothing to accept",
                f.found
            ),
            Kind::Mismatch | Kind::Changed => {
                // The run read it twice; this is held to what it got.
                let r = book.read(&rel).with_context(|| rel.clone())?;
                ensure!(r.sha256 == f.found, again());
                Some(r)
            }
        });
    }
    book.edit(|files| {
        for (f, now) in take.iter().zip(now) {
            let rel = f.at.path();
            ensure!(
                book.stat(&rel).with_context(|| rel.clone())? == now.as_ref().map(|r| r.stat),
                "{rel} was written just now; run `preserver verify` first"
            );
            match now {
                Some(r) => {
                    files.insert(rel, vec![r]);
                }
                // The whole unit, when it is about that.
                None => files.retain(|have, _| *have != rel && !below(have, &rel)),
            }
        }
        Ok(())
    })?;
    // Should this not get done, the next run finds nothing wrong and drops the findings.
    file.edit(|st| {
        for f in &take {
            if f.at.rel.is_empty() {
                st.forget(&f.at.unit);
            }
        }
        st.bad.retain(|f| !take.contains(f));
        Ok(())
    })?;
    let mut out = match take.len() {
        1 => format!("{} accepted as it is now", take[0].at.path()),
        n => format!("{n} files below {path} accepted as they are now"),
    };
    if !damaged.is_empty() {
        out = format!("{out}. {damaged}");
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mtimes_shift_with_the_time_zone_on_fat_only() {
        const S: i64 = 1_000_000_000;
        let base = Stat {
            size: 7,
            mtime_ns: 1_790_000_000 * S,
        };
        let after = |ns: i64| Stat {
            mtime_ns: base.mtime_ns + ns,
            ..base
        };
        for (what, ns, fat, other) in [
            ("the same", 0, true, true),
            ("FAT's granularity", 2 * S, true, true),
            ("and before", -2 * S, true, true),
            ("past it", 2 * S + 1, false, false),
            ("an hour", 3600 * S, true, false),
            ("an hour back, rounded", -3601 * S, true, false),
            ("Nepal", (5 * 3600 + 45 * 60) * S, true, false),
            ("ten minutes", 600 * S, false, false),
            ("the widest shift", 26 * 3600 * S, true, false),
            ("two days are no time zone", 48 * 3600 * S, false, false),
        ] {
            assert_eq!(base.same(after(ns), true), fat, "{what}, FAT");
            assert_eq!(base.same(after(ns), false), other, "{what}, elsewhere");
        }
        assert!(!base.same(Stat { size: 8, ..base }, true));
    }
}
