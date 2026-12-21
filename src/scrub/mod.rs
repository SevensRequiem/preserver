//! `preserver verify`: reads the archive back and holds every file to its recorded hash. It
//! writes nothing on the drive; what it knows and finds is in the host's state directory
//! (`state.rs`). The files form one ring ordered by unit, path and version with one persistent
//! cursor, so a stopped run goes on where it was and no unit can starve another. A unit is a
//! set with all its versions, the kit's inputs, or the kit.

mod state;

use crate::catalog::Catalog;
use crate::config::{Config, DriveId, USER_MODELS};
use crate::kit;
use crate::paths::Paths;
use crate::platform::{self, DriveAt};
use crate::public::gb;
use crate::public::versioned::{SetFile, read_meta, regular_files};
use crate::resolve::hex;
use crate::status;
use anyhow::{Context, Result, anyhow, bail};
use jiff::Timestamp;
use sha2::{Digest, Sha256};
use state::{Change, Finding, Kind, Listing, MAX_FINDINGS, Pos, Record, Round, State, StateFile};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const KIT: &str = "kit";
const KIT_INPUTS: &str = ".state/kit";
const SUMS: &str = "SHA256SUMS";
/// The key of a run by hand among `State::runs`.
const BY_HAND: &str = "cli";
const CHUNK: usize = 1 << 20;
const SAVE_EVERY: Duration = Duration::from_secs(10);
const SAY_EVERY: Duration = Duration::from_secs(5);

/// Why a run ended before it came round. What it had is saved and the next one goes on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Halt {
    Stopped,
    NoDrive,
}

impl std::fmt::Display for Halt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Stopped => "stopped; the next run goes on from here",
            Self::NoDrive => "the drive went away; the next run goes on from here",
        })
    }
}

impl std::error::Error for Halt {}

struct Env<'a> {
    paths: &'a Paths,
    drive: &'a DriveId,
    /// Whether the catalog or the config still wants this unit on the drive.
    wanted: &'a dyn Fn(&str) -> bool,
    /// Whether the drive is still mounted where it was.
    here: &'a dyn Fn() -> bool,
    /// Asked before every file and every chunk.
    stop: &'a dyn Fn() -> bool,
    say: &'a dyn Fn(&str),
}

#[derive(Debug, Default)]
struct Summary {
    files: u64,
    read: u64,
    /// Files in `kit/` its SHA256SUMS does not list.
    unlisted: u64,
    bad: Vec<Finding>,
}

struct Entry {
    at: Pos,
    expect: String,
}

/// A hash already read under one path, for the other versions that link the same file.
struct Seen {
    id: (u64, u64),
    len: u64,
    sum: String,
    /// Read twice, the second time with the cache dropped.
    confirmed: bool,
}

struct Run<'a> {
    env: &'a Env<'a>,
    archive: PathBuf,
    file: StateFile,
    cursor: Option<Pos>,
    round: Round,
    /// Listed findings were read at the start of the run, not again in the ring.
    rechecked: BTreeSet<Pos>,
    seen: Vec<Seen>,
    /// The unit and path `seen` is about.
    seen_at: (String, String),
    pending: Vec<Change>,
    /// Set while the kit lock is held: locks are never nested, so nothing is saved until then.
    hold: bool,
    saved: Instant,
    said: Instant,
    buf: Vec<u8>,
    sum: Summary,
}

fn at(unit: &str, version: &str, rel: &str) -> Pos {
    Pos {
        unit: unit.into(),
        rel: rel.into(),
        version: version.into(),
    }
}

/// `YYYY-MM-DD` or `YYYY-MM-DD-N`, the names `publish` gives.
fn is_version(name: &str) -> bool {
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let parts: Vec<&str> = name.split('-').collect();
    matches!(parts.len(), 3 | 4)
        && parts.iter().all(|p| digits(p))
        && (parts[0].len(), parts[1].len(), parts[2].len()) == (4, 2, 2)
}

/// Whether `dir` exists. Anything but a plain directory there, a link most of all, is an error.
fn plain_dir(dir: &Path) -> io::Result<bool> {
    match std::fs::symlink_metadata(dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
        Ok(m) if m.is_dir() => Ok(true),
        Ok(_) => Err(io::Error::other(format!(
            "{} is not a plain directory",
            dir.display()
        ))),
    }
}

/// The versions of a unit, or `None` when it is gone: its directory, or every version in it
/// (a prune always leaves one). A version is known by its name alone: one that lost its
/// SET.toml, or is no directory any more, is damaged, not absent. The kit is its own one
/// version, without a name.
fn versions(archive: &Path, unit: &str) -> io::Result<Option<Vec<String>>> {
    let dir = archive.join(unit);
    // `public` or `.state` first: looking at the unit would follow a link there.
    if let Some((parent, _)) = unit.rsplit_once('/')
        && !plain_dir(&archive.join(parent))?
    {
        return Ok(None);
    }
    if !plain_dir(&dir)? {
        return Ok(None);
    }
    if unit == KIT {
        return Ok(Some(vec![String::new()]));
    }
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir)? {
        if let Ok(name) = e?.file_name().into_string()
            && is_version(&name)
        {
            out.push(name);
        }
    }
    Ok((!out.is_empty()).then_some(out))
}

/// The units on the drive. A set without versions (repo trees and git mirrors only) is none.
/// The error is `public/` not being listable to the end.
fn present(archive: &Path) -> (BTreeSet<String>, Option<io::Error>) {
    let there = |unit: &str| !matches!(versions(archive, unit), Ok(None));
    let mut out: BTreeSet<String> = [KIT, KIT_INPUTS]
        .into_iter()
        .filter(|u| there(u))
        .map(String::from)
        .collect();
    let mut sets = || -> io::Result<()> {
        let public = archive.join("public");
        if !plain_dir(&public)? {
            return Ok(());
        }
        for e in std::fs::read_dir(public)? {
            let e = e?;
            if let Ok(name) = e.file_name().into_string()
                && !name.starts_with('.')
                && e.file_type()?.is_dir()
            {
                let unit = format!("public/{name}");
                if there(&unit) {
                    out.insert(unit);
                }
            }
        }
        Ok(())
    };
    let err = sets().err().filter(|e| e.kind() != io::ErrorKind::NotFound);
    (out, err)
}

impl Run<'_> {
    fn halt_if_gone(&self) -> Result<()> {
        if (self.env.here)() {
            Ok(())
        } else {
            Err(anyhow!(Halt::NoDrive))
        }
    }

    /// Saves what is pending with the cursor; without anything pending only when `now`, or
    /// once the last save is `SAVE_EVERY` ago.
    fn flush(&mut self, now: bool) -> Result<()> {
        if self.hold || (self.pending.is_empty() && !now && self.saved.elapsed() < SAVE_EVERY) {
            return Ok(());
        }
        let pending = std::mem::take(&mut self.pending);
        let failing = self.file.edit(|st| {
            for c in pending {
                st.apply(c);
            }
            let failing = st.bad.len() > MAX_FINDINGS;
            st.bad.truncate(MAX_FINDINGS);
            if !failing {
                st.cursor.clone_from(&self.cursor);
                st.runs.insert(BY_HAND.into(), self.round.clone());
            }
            Ok(failing)
        })?;
        if failing {
            bail!("the drive is failing: more than {MAX_FINDINGS} files are damaged");
        }
        self.saved = Instant::now();
        Ok(())
    }

    fn tick(&mut self, at: &Pos) {
        if self.said.elapsed() >= SAY_EVERY {
            self.said = Instant::now();
            (self.env.say)(&format!(
                "{} files, {} read; at {}",
                self.sum.files,
                gb(self.round.read),
                at.path()
            ));
        }
    }

    /// The lines of a version's SHA256SUMS and its record, or what is wrong with it.
    fn sums(
        &self,
        st: &State,
        unit: &str,
        version: &str,
    ) -> Result<(BTreeMap<String, String>, Record), Box<Finding>> {
        let at = at(unit, version, SUMS);
        let rel = at.path();
        let mut bad = Box::new(Finding {
            at,
            kind: Kind::Record,
            expect: String::new(),
            size: None,
            found: String::new(),
        });
        if let Ok(f) = platform::open_beneath(&self.archive, &rel) {
            let _ = platform::drop_cache(&f);
        }
        let data = match read_meta(&self.archive.join(&rel)) {
            Ok(d) => d,
            Err(e) => {
                bad.found = e.to_string();
                return Err(bad);
            }
        };
        bad.size = Some(data.len() as u64);
        let sha256 = hex(&Sha256::digest(&data));
        // `parse_sums` leaves out a line cut short; published sums end in a newline. A
        // version's end in SET.toml's line, so a list without it lost its tail.
        let lines = String::from_utf8(data)
            .ok()
            .filter(|t| t.ends_with('\n'))
            .and_then(|t| kit::parse_sums(&t))
            .filter(|l| unit == KIT || l.contains_key("SET.toml"));
        // Only a SET.toml these very sums vouch for can say they are from another publish.
        let key = lines
            .as_ref()
            .filter(|_| unit != KIT)
            .and_then(|l| l.get("SET.toml"))
            .and_then(|sum| {
                let set = read_meta(&self.archive.join(unit).join(version).join("SET.toml"));
                set.ok().filter(|d| hex(&Sha256::digest(d)) == *sum)
            })
            .and_then(|d| toml::from_slice::<SetFile>(&d).ok())
            .map_or_else(String::new, |s| s.fetched);
        let record = Record { key, sha256 };
        if let Some(r) = st.records.get(&format!("{unit}/{version}"))
            && !r.allows(&record)
        {
            bad.expect.clone_from(&r.sha256);
            bad.found = record.sha256;
            return Err(bad);
        }
        lines.map(|l| (l, record)).ok_or_else(|| {
            bad.found = "not a whole list of checksums".into();
            bad
        })
    }

    /// Lists a unit: its files in ring order, and what is wrong before any is read. `None`
    /// when it is gone and nothing wants it back.
    fn list(&self, st: &State, unit: &str) -> Result<Option<(Listing, Vec<Entry>)>> {
        let whole = |kind, found: String| Listing {
            found: vec![Finding {
                at: at(unit, "", ""),
                kind,
                expect: String::new(),
                size: None,
                found,
            }],
            ..Listing::default()
        };
        let versions = match versions(&self.archive, unit) {
            Ok(Some(v)) => v,
            Ok(None) => {
                self.halt_if_gone()?;
                return Ok((self.env.wanted)(unit).then(|| {
                    (
                        whole(Kind::Missing, "gone from the drive".into()),
                        Vec::new(),
                    )
                }));
            }
            Err(e) => {
                self.halt_if_gone()?;
                return Ok(Some((whole(Kind::Unreadable, e.to_string()), Vec::new())));
            }
        };
        let mut l = Listing::default();
        let (mut kept, mut entries) = (Vec::new(), Vec::new());
        for v in versions {
            // Before anything in it is read: opening SHA256SUMS would follow a link here.
            let dir = std::fs::symlink_metadata(self.archive.join(unit).join(&v));
            if dir.is_ok_and(|m| !m.is_dir()) {
                l.found.push(Finding {
                    at: at(unit, &v, ""),
                    kind: Kind::Unreadable,
                    expect: String::new(),
                    size: None,
                    found: "not a plain directory".into(),
                });
                kept.push(v);
                continue;
            }
            let read = self.sums(st, unit, &v).or_else(|_| self.sums(st, unit, &v));
            let lines = match read {
                Ok((lines, record)) => {
                    if unit != KIT {
                        l.records.push((format!("{unit}/{v}"), record));
                    }
                    lines
                }
                Err(bad) => {
                    self.halt_if_gone()?;
                    if self.pruned(&bad.at) {
                        continue;
                    }
                    l.found.push(*bad);
                    kept.push(v);
                    continue;
                }
            };
            entries.extend(lines.into_iter().map(|(rel, expect)| Entry {
                at: at(unit, &v, &rel),
                expect,
            }));
            kept.push(v);
        }
        entries.sort_by(|a, b| a.at.cmp(&b.at));
        l.versions = Some(kept);
        Ok(Some((l, entries)))
    }

    /// Whether the version `at` is in was pruned since it was listed.
    fn pruned(&self, at: &Pos) -> bool {
        let dir = self.archive.join(&at.unit).join(&at.version);
        std::fs::symlink_metadata(dir).is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
    }

    /// Reads one file from the drive and compares it. `again` is the second look at a bad one,
    /// which another name's hash answers only if that was a second look too.
    fn look(&mut self, e: &Entry, again: bool) -> Result<Option<Finding>> {
        let bad = |kind, size, found| {
            Ok(Some(Finding {
                at: e.at.clone(),
                kind: if e.at.rel == "SET.toml" && e.at.unit != KIT {
                    Kind::Record
                } else {
                    kind
                },
                expect: e.expect.clone(),
                size,
                found,
            }))
        };
        let opened = platform::open_beneath(&self.archive, &e.at.path())
            .and_then(|f| Ok((f.metadata()?.len(), platform::link_id(&f)?, f)));
        let (len, id, mut f) = match opened {
            Ok(o) => o,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return bad(Kind::Missing, None, "no such file".into());
            }
            Err(err) => return bad(Kind::Unreadable, None, err.to_string()),
        };
        let here = (e.at.unit.clone(), e.at.rel.clone());
        if self.seen_at != here {
            self.seen.clear();
            self.seen_at = here;
        }
        let known = self
            .seen
            .iter()
            .find(|s| Some(s.id) == id && s.len == len && (s.confirmed || !again));
        let sum = if let Some(s) = known {
            s.sum.clone()
        } else {
            // Without it the hash may come from memory; the read itself still stands.
            if let Err(err) = platform::drop_cache(&f) {
                tracing::debug!("drop cache of {}: {err}", e.at.path());
            }
            let mut h = Sha256::new();
            loop {
                if (self.env.stop)() {
                    return Err(anyhow!(Halt::Stopped));
                }
                let n = match f.read(&mut self.buf) {
                    Ok(0) => break,
                    Ok(n) => n,
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(err) => return bad(Kind::Unreadable, Some(len), err.to_string()),
                };
                h.update(&self.buf[..n]);
                self.sum.read += n as u64;
                self.round.read += n as u64;
                self.tick(&e.at);
            }
            let sum = hex(&h.finalize());
            if let Some(id) = id {
                self.seen.retain(|s| s.id != id);
                self.seen.push(Seen {
                    id,
                    len,
                    sum: sum.clone(),
                    confirmed: again,
                });
            }
            sum
        };
        if sum == e.expect {
            return Ok(None);
        }
        bad(Kind::Mismatch, Some(len), sum)
    }

    /// The verdict on one file. A bad one is read a second time from the drive, and only then
    /// is it asked whether the drive and the version are still there: a version pruned or a
    /// drive pulled during either read is no finding.
    fn check(&mut self, e: &Entry) -> Result<Option<Finding>> {
        if (self.env.stop)() {
            return Err(anyhow!(Halt::Stopped));
        }
        self.tick(&e.at);
        self.sum.files += 1;
        let Some(first) = self.look(e, false)? else {
            return Ok(None);
        };
        let Some(second) = self.look(e, true)? else {
            tracing::warn!(
                "{} read differently twice (first: {}): suspect the cable, the port or the RAM",
                e.at.path(),
                first.found
            );
            return Ok(None);
        };
        self.halt_if_gone()?;
        Ok((!self.pruned(&e.at)).then_some(second))
    }

    /// Goes through one unit: the findings in `listed`, or the part of the ring that is due.
    fn unit(&mut self, unit: &str, listed: Option<&BTreeSet<Pos>>) -> Result<()> {
        // An assembly swaps `kit/` and a copy reads it under the same lock.
        let lock = if unit == KIT {
            let file = self.env.paths.lock_file("kit");
            let got = status::lock_or_stop(&file, self.env.stop)?;
            Some(got.ok_or(Halt::Stopped)?)
        } else {
            None
        };
        self.hold = lock.is_some();
        let done = self.unit_inner(unit, listed);
        drop(lock);
        self.hold = false;
        done?;
        self.flush(false)
    }

    fn unit_inner(&mut self, unit: &str, listed: Option<&BTreeSet<Pos>>) -> Result<()> {
        let st = self.file.load()?;
        let Some((listing, entries)) = self.list(&st, unit)? else {
            self.pending.push(Change::Forget(unit.into()));
            return Ok(());
        };
        let unread: Vec<String> = listing.found.iter().map(|f| f.at.version.clone()).collect();
        let whole = listing.versions.is_some();
        self.pending.push(Change::Listed(unit.into(), listing));

        if let Some(listed) = listed {
            for p in listed.iter().filter(|p| p.unit == unit) {
                match entries.binary_search_by(|e| e.at.cmp(p)) {
                    Ok(i) => {
                        let found = self.check(&entries[i])?;
                        self.pending.push(Change::File(p.clone(), found));
                    }
                    // The version's list, still good, names no such file any more.
                    Err(_) if whole && !unread.contains(&p.version) => {
                        self.pending.push(Change::File(p.clone(), None));
                    }
                    Err(_) => {}
                }
            }
            return Ok(());
        }

        if unit == KIT && whole {
            let mut files = Vec::new();
            if let Err(e) = regular_files(&self.archive.join(KIT), "", &mut files) {
                tracing::warn!("list kit: {e:#}");
            }
            let extra = files.iter().filter(|(rel, _)| {
                rel != SUMS
                    && entries
                        .binary_search_by(|e| e.at.cmp(&at(KIT, "", rel)))
                        .is_err()
            });
            self.sum.unlisted = extra.count() as u64;
        }
        for e in &entries {
            let due = self.cursor.as_ref().is_none_or(|c| e.at > *c)
                && !(self.round.wrapped && self.round.start.as_ref().is_some_and(|s| e.at > *s));
            if !due {
                continue;
            }
            if !self.rechecked.contains(&e.at)
                && let Some(bad) = self.check(e)?
            {
                self.pending.push(Change::File(e.at.clone(), Some(bad)));
                self.flush(true)?;
            }
            self.cursor = Some(e.at.clone());
            self.flush(false)?;
        }
        // The unit the round started in is only whole once the round comes back to it.
        let rest_later =
            !self.round.wrapped && self.round.start.as_ref().is_some_and(|s| s.unit == unit);
        if whole && !rest_later {
            self.pending
                .push(Change::Checked(unit.into(), Timestamp::now()));
        }
        Ok(())
    }

    /// Reads the listed findings again, then the ring once round from where it started.
    fn go(&mut self) -> Result<()> {
        let (mut units, err) = present(&self.archive);
        if err.is_some() {
            self.halt_if_gone()?;
        }
        let public = at("public", "", "");
        let found = err.map(|e| Finding {
            at: public.clone(),
            kind: Kind::Unreadable,
            expect: String::new(),
            size: None,
            found: e.to_string(),
        });
        self.pending.push(Change::File(public, found));
        self.flush(true)?;

        let st = self.file.load()?;
        units.extend(st.units.into_keys());
        let listed: BTreeSet<Pos> = st.bad.into_iter().map(|f| f.at).collect();
        for unit in units
            .iter()
            .filter(|u| listed.iter().any(|p| p.unit == **u))
        {
            self.unit(unit, Some(&listed))?;
        }
        self.rechecked = listed;

        loop {
            for unit in &units {
                let before = self.cursor.as_ref().is_some_and(|c| *unit < c.unit);
                let past =
                    self.round.wrapped && self.round.start.as_ref().is_some_and(|s| *unit > s.unit);
                if !before && !past {
                    self.unit(unit, None)?;
                }
            }
            if self.round.wrapped || self.round.start.is_none() {
                return Ok(());
            }
            self.round.wrapped = true;
            self.cursor = None;
            self.flush(true)?;
        }
    }
}

fn run(env: &Env) -> Result<Summary> {
    let archive = env.paths.archive();
    if !archive.is_dir() {
        if !(env.here)() {
            return Err(anyhow!(Halt::NoDrive));
        }
        bail!("there is no {}: nothing to verify", archive.display());
    }
    // Only this one ends the run: a bad directory below it is a finding (`versions`, `present`).
    plain_dir(&archive)?;
    let file = StateFile::new(env.paths, env.drive);
    let mut st = file.load()?;
    let round = st.runs.remove(BY_HAND);
    if let Some(r) = &round {
        (env.say)(&format!(
            "going on with the last run, {} read so far",
            gb(r.read)
        ));
    }
    let mut run = Run {
        env,
        archive,
        file,
        round: round.unwrap_or_else(|| Round {
            start: st.cursor.clone(),
            ..Round::default()
        }),
        cursor: st.cursor,
        rechecked: BTreeSet::new(),
        seen: Vec::new(),
        seen_at: (String::new(), String::new()),
        pending: Vec::new(),
        hold: false,
        saved: Instant::now(),
        said: Instant::now(),
        buf: vec![0; CHUNK],
        sum: Summary::default(),
    };
    if let Err(e) = run.go() {
        if e.is::<Halt>() {
            run.flush(true)?;
        }
        return Err(e);
    }
    run.flush(true)?;
    run.sum.bad = run.file.edit(|st| {
        st.runs.remove(BY_HAND);
        Ok(st.bad.clone())
    })?;
    Ok(run.sum)
}

/// Takes what a person says is right: a SHA256SUMS that changed since it was first seen, or a
/// unit that is gone for good. A file that fails its version's sums is refused.
fn accept(file: &StateFile, archive: &Path, path: &str) -> Result<String> {
    let path = path.trim_end_matches('/');
    let f = file
        .load()?
        .bad
        .into_iter()
        .find(|f| f.at.path() == path)
        .with_context(|| format!("no finding is about {path}; see `preserver verify --list`"))?;
    let unit = &f.at.unit;
    let gone = f.at.rel.is_empty() && f.kind == Kind::Missing;
    if !gone {
        if f.at.rel.is_empty() {
            bail!(
                "{path} cannot be read ({}); there is nothing to accept",
                f.found
            );
        }
        if f.at.rel != SUMS {
            bail!(
                "{path} fails its version's SHA256SUMS ({}): accepting it would only hide the \
                 damage. Delete the file and mirror its set again, or delete the version",
                f.found
            );
        }
        if f.expect.is_empty() {
            bail!(
                "{path}: {}, so nothing says what its version should hold. Delete the version, \
                 or put the file back",
                f.found
            );
        }
        let now = read_meta(&archive.join(path)).with_context(|| path.to_string())?;
        if hex(&Sha256::digest(&now)) != f.found {
            bail!("{path} changed again since it was reported; run `preserver verify` first");
        }
    }
    file.edit(|st| {
        if !st.bad.contains(&f) {
            bail!("a run changed what is known about {path}; try again");
        }
        if gone {
            st.forget(unit);
        } else {
            st.bad.retain(|b| b.at != f.at);
            st.records.insert(
                format!("{unit}/{}", f.at.version),
                // The next run adds the key.
                Record {
                    key: String::new(),
                    sha256: f.found.clone(),
                },
            );
        }
        Ok(())
    })?;
    Ok(if gone {
        format!("{path} is no longer expected on the drive")
    } else {
        format!("{path} accepted; the next run holds the version's files to it")
    })
}

/// `accept` under the lock a run holds. A run goes on from what it knew when it read the state,
/// and would put back what is settled meanwhile.
fn accept_between_runs(paths: &Paths, file: &StateFile, path: &str) -> Result<String> {
    let Some(_lock) = status::try_lock(&paths.lock_file("verify"))? else {
        bail!("a verify run is in progress and would undo this; try again when it has ended");
    };
    accept(file, &paths.archive(), path)
}

const NOT_CHECKED: &str = "not checked: kit-extra/, and for now the repo trees, git mirrors and \
                           personal archives\n";

fn findings(bad: &[Finding]) -> String {
    let mut bad: Vec<&Finding> = bad.iter().collect();
    bad.sort_by(|a, b| a.at.cmp(&b.at));
    let mut out = String::new();
    for f in &bad {
        let _ = match f.kind {
            Kind::Missing => writeln!(out, "missing     {}", f.at.path()),
            Kind::Unreadable => writeln!(out, "unreadable  {}: {}", f.at.path(), f.found),
            Kind::Mismatch | Kind::Record if f.expect.is_empty() => {
                writeln!(out, "damaged     {}: {}", f.at.path(), f.found)
            }
            Kind::Mismatch | Kind::Record => writeln!(
                out,
                "damaged     {}\n            sha256 {}, was {}",
                f.at.path(),
                f.found,
                f.expect
            ),
        };
    }
    if !bad.is_empty() {
        out.push_str(
            "To replace a file of a set's newest version, delete it and run `preserver public \
             SET`; for the kit run `preserver kit`. A version whose SET.toml or SHA256SUMS is \
             damaged cannot be mended: delete it once a newer one is there. A SHA256SUMS you \
             changed yourself, or a set you removed, is settled with `preserver verify --accept \
             PATH`.\n",
        );
    }
    out
}

fn listing(st: &State) -> String {
    let mut out = String::new();
    if st.units.is_empty() {
        out.push_str("nothing checked yet; run `preserver verify`\n");
    }
    for (unit, when) in &st.units {
        let when = when.map_or_else(
            || "not finished yet".to_string(),
            |t| format!("checked {}", t.strftime("%Y-%m-%d")),
        );
        let _ = writeln!(out, "{unit:<32} {when}");
    }
    out + &findings(&st.bad) + NOT_CHECKED
}

fn fail_on(bad: &[Finding]) -> Result<()> {
    match bad.len() {
        0 => Ok(()),
        1 => bail!("1 finding"),
        n => bail!("{n} findings"),
    }
}

/// `preserver verify`: runs here, `--list` prints what earlier runs found, `--accept` settles
/// one finding. Fails while there are findings.
pub(crate) fn cli(paths: &mut Paths, cfg: &Config, list: bool, path: Option<&str>) -> Result<()> {
    let file = StateFile::new(paths, &cfg.primary_uuid);
    if list {
        let st = file.load()?;
        print!("{}", listing(&st));
        return fail_on(&st.bad);
    }
    if let Some(path) = path {
        paths.mount(&cfg.primary_uuid)?;
        println!("{}", accept_between_runs(paths, &file, path)?);
        return Ok(());
    }
    let cat = Catalog::embedded()?;
    let wanted = |unit: &str| match unit.strip_prefix("public/") {
        None => cat.kit.is_some(),
        Some(USER_MODELS) => !cfg.models.is_empty(),
        Some(set) => cat
            .sets
            .iter()
            .any(|s| s.name == set && s.sources.iter().any(|s| s.on() && !s.kind().in_place())),
    };
    let stop = Arc::new(AtomicBool::new(false));
    #[cfg(target_os = "linux")]
    {
        let stop = Arc::clone(&stop);
        platform::on_stop(move |_| stop.store(true, Ordering::Relaxed))
            .context("waiting for Ctrl-C")?;
    }
    let mut sum = Summary::default();
    status::job(paths, "verify", |paths| {
        paths.mount(&cfg.primary_uuid)?;
        let here = || platform::locate(&cfg.primary_uuid) == DriveAt::Mounted(paths.mnt.clone());
        sum = run(&Env {
            paths,
            drive: &cfg.primary_uuid,
            wanted: &wanted,
            here: &here,
            // Relaxed: the flag carries no other data.
            stop: &|| stop.load(Ordering::Relaxed),
            say: &|line| eprintln!("{line}"),
        })?;
        Ok(())
    })?;
    println!("{} files, {} read", sum.files, gb(sum.read));
    if sum.unlisted > 0 {
        println!(
            "kit: {} files its SHA256SUMS does not list were not checked",
            sum.unlisted
        );
    }
    print!("{}{NOT_CHECKED}", findings(&sum.bad));
    fail_on(&sum.bad)
}

#[cfg(test)]
mod tests;
