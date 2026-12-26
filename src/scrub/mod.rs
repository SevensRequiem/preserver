//! `preserver verify`: reads the archive back and holds every file to its recorded hash. It
//! writes nothing on the drive; what it knows and finds is in the host's state directory
//! (`state.rs`). The files form one ring ordered by unit, path and version with one persistent
//! cursor, so a stopped run goes on where it was and no unit can starve another. A unit is a
//! set with all its versions, the kit's inputs, the kit, a repo tree, a git mirror or a
//! personal tree, whose hashes are on the host only (`personal.rs`). A run is a queue job
//! (`lane.rs`): a full one goes once round, a rotating one reads a quarter of the archive.
//!
//! A mirror run may change a tree or a git mirror at any time: a commit is recognised (`Stamp`),
//! and only damage in a tree that stood still counts. A repair may put a good file in the place of
//! a bad one: a verdict counts only while the file it is about is still there (`Sight`). Whoever
//! renames or deletes a directory waits until nothing here has a file in it open, which is until
//! the next chunk (`gate`).

pub(crate) mod lane;
pub(crate) mod personal;
pub(crate) mod repair;
mod state;

use crate::actions;
use crate::catalog::{self, Catalog};
use crate::config::{Config, DriveId, USER_MODELS};
use crate::copy::exec::HashRead;
use crate::gate::{self, Gate};
use crate::git::mirror::{Published, check_index, check_pack, nothing_fetched, published};
use crate::kit;
use crate::mirror::alpine::apk_holds;
use crate::mirror::generation::{Tsv, journal_path, live_path, parse_tsv, path_cmp, read_header};
use crate::mirror::{self, Check};
use crate::paths::Paths;
use crate::platform;
use crate::public::gb;
use crate::public::versioned::{SetFile, read_meta, read_set_file, regular_files};
use crate::queue::{Job, JobKind, JobState, Store};
use crate::resolve::hex;
use crate::status;
use anyhow::{Context, Result, anyhow, bail};
use gix::ObjectId;
use jiff::Timestamp;
use personal::{Book, Records, Settle, Stat, Verdict, below};
use sha2::{Digest, Sha256};
use state::{Change, Finding, Kind, Listing, MAX_FINDINGS, Pos, Record, Round, State, StateFile};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{Duration, Instant};

const KIT: &str = "kit";
const KIT_INPUTS: &str = ".state/kit";
const SUMS: &str = "SHA256SUMS";
const LIVE: &str = ".preserver/live.tsv";
/// How often a tree a mirror run changed is listed again before it is left for the next run.
const RELISTS: u32 = 3;
/// A rotating run reads one part in so many: at one a week every file is read once a month.
const PARTS: u64 = 4;
const CHUNK: usize = 1 << 20;
const SAVE_EVERY: Duration = Duration::from_secs(10);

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
    /// The job, the run's key among `State::runs`.
    id: &'a str,
    /// Once round the ring, not one part in `PARTS`.
    full: bool,
    /// Whether the catalog or the config still wants this unit on the drive.
    wanted: &'a dyn Fn(&str) -> bool,
    /// Whether the drive is still mounted where it was.
    here: &'a dyn Fn() -> bool,
    /// Asked before every file and every chunk.
    stop: &'a dyn Fn() -> bool,
    say: &'a dyn Fn(&str),
    /// Called before every file and after every chunk.
    progress: &'a dyn Fn(&Passed),
}

/// How far a run is.
struct Passed<'a> {
    files: u64,
    /// Of `total`, what the run set out to read. A little past it at the end of a rotating run,
    /// which finishes its last file.
    bytes: u64,
    total: u64,
    at: &'a Pos,
}

#[derive(Debug, Default)]
struct Summary {
    files: u64,
    read: u64,
    /// Files in `kit/` its SHA256SUMS does not list.
    unlisted: u64,
    /// Personal files that had no record and got one: nothing is known of what they were.
    baseline: u64,
    /// Personal files without a record that read differently twice, and got none.
    unsettled: u64,
    bad: Vec<Finding>,
}

/// What makes a file good.
enum Want {
    Sha256(String),
    /// An Alpine package: the `Q1` its index gave, and its length.
    Apk([u8; 20], u64),
    /// Its own checksum, and an index made for it.
    Pack(gix::hash::Kind),
    /// Its own checksum.
    Index(gix::hash::Kind),
    /// Every branch and tag is in the index of a listed pack.
    Tips(Rc<Published>),
    /// What the host recorded when it was written.
    Personal,
}

struct Entry {
    at: Pos,
    want: Want,
}

/// The shape of a unit, by its id.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Shape {
    /// `kit`, `.state/kit` and `public/<set>`.
    Versioned,
    /// `public/<set>/<source>`
    Repo,
    /// `public/<set>/git/<source>.git`
    Git,
    /// `github-repos-personal` and `local-personal`
    Personal,
}

fn shape(unit: &str) -> Shape {
    if personal::UNITS.contains(&unit) {
        return Shape::Personal;
    }
    match unit.strip_prefix("public/").map(|u| u.matches('/').count()) {
        Some(1) => Shape::Repo,
        Some(2) => Shape::Git,
        _ => Shape::Versioned,
    }
}

/// What an in-place tree held when it was listed: live.tsv's header line, or the refs and the
/// list of packs.
enum Stamp {
    Repo(String),
    Git(Rc<Published>),
}

enum Listed {
    /// Gone, and nothing wants it back.
    Gone,
    /// Not to be judged now, and why: nothing known about it changes.
    Left(&'static str),
    /// Its files in ring order, and what is wrong before any is read.
    Here(Listing, Vec<Entry>, Option<Stamp>),
}

/// One file being read: counts the bytes, asks `stop` before every read and looks for a mover
/// before every `CHUNK`.
struct Reading<'r, 'e> {
    run: &'r mut Run<'e>,
    at: &'r Pos,
    f: File,
    stopped: bool,
    /// Where the next look for a mover is due.
    ask: u64,
    /// One waits: the file has to be closed, and read again behind it.
    aside: bool,
}

impl Read for Reading<'_, '_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if (self.run.env.stop)() {
            self.stopped = true;
            return Err(io::Error::other("stopped"));
        }
        if self.run.into_file >= self.ask {
            self.ask = self.run.into_file + CHUNK as u64;
            self.aside = self.run.gate.wanted();
        }
        if self.aside {
            return Err(io::Error::other("making way"));
        }
        let n = loop {
            match self.f.read(buf) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                r => break r?,
            }
        };
        self.run.sum.read += n as u64;
        self.run.round.read += n as u64;
        self.run.into_file += n as u64;
        self.run.tick(self.at);
        Ok(n)
    }
}

impl Seek for Reading<'_, '_> {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        self.f.seek(to)
    }
}

/// A hash already read under one path, for the other versions that link the same file.
struct Seen {
    id: (u64, u64),
    len: u64,
    sum: String,
    /// Read twice, the second time with the cache dropped.
    confirmed: bool,
}

/// What stood at a path before it was read. A repair or a backup may put a good file there at any
/// time, and the verdict on the old one is worth nothing then.
struct Sight {
    at: Pos,
    /// `None` when it could not be opened. Kept open, or its inode number could pass to another.
    file: Option<(File, Stat)>,
}

impl Sight {
    fn of(archive: &Path, at: Pos) -> Self {
        let file = platform::open_beneath(archive, &at.path())
            .and_then(|f| Ok((Stat::of(&f.metadata()?), f)))
            .map(|(stat, f)| (f, stat));
        Self {
            at,
            file: file.ok(),
        }
    }

    fn holds(&self, archive: &Path) -> bool {
        let now = Self::of(archive, self.at.clone()).file;
        match (&self.file, now) {
            (None, None) => true,
            // A personal file written in place is still there: `overtaken` says what that means.
            (Some((then, was)), Some((f, stat))) => {
                (*was == stat || shape(&self.at.unit) == Shape::Personal)
                    && platform::same_file(then, &f).is_ok_and(|same| same)
            }
            _ => false,
        }
    }
}

struct Run<'a> {
    env: &'a Env<'a>,
    archive: PathBuf,
    file: StateFile,
    cursor: Option<Pos>,
    round: Round,
    /// What the round is to read, as far as listing sizes tells.
    total: u64,
    /// Read of the file that is open.
    into_file: u64,
    /// Listed findings read again: at the start of a run, so not once more in the ring.
    rechecked: BTreeSet<Pos>,
    /// Files that read bad once in this run. A stop may come before the second look.
    doubted: BTreeSet<Pos>,
    seen: Vec<Seen>,
    /// The unit and path `seen` is about.
    seen_at: (String, String),
    pending: Vec<Change>,
    gate: Gate,
    /// Held while anything on the drive may be open.
    reading: Option<gate::Reading>,
    /// How often this run made way for a mover.
    asides: u64,
    /// What the pending bad verdict is about.
    sight: Option<Sight>,
    book: Book,
    /// The records as they were when a personal tree was listed; `check` brings one up to date
    /// before it calls a file bad.
    known: Records,
    /// The stat of the personal file read last, taken before its bytes.
    stat: Option<Stat>,
    settle: Vec<Settle>,
    /// A run around the ring, the only thing that may move the cursor. A look at the findings of
    /// a few units (`recheck`) runs beside one and leaves the cursor and the rounds alone.
    ring: bool,
    saved: Instant,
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
/// SET.toml, or is no directory any more, is damaged, not absent. The kit and every in-place
/// or personal tree is its own one version, without a name.
fn versions(archive: &Path, unit: &str) -> io::Result<Option<Vec<String>>> {
    let mut dir = archive.to_path_buf();
    // From the top: looking at the unit would follow a link above it.
    for part in unit.split('/') {
        dir.push(part);
        if !plain_dir(&dir)? {
            return Ok(None);
        }
    }
    if unit == KIT || shape(unit) != Shape::Versioned {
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

/// The names of the plain directories in `dir`, hidden ones left out. None when it is gone.
fn dirs_in(dir: &Path) -> io::Result<Vec<String>> {
    let list = || -> io::Result<Vec<String>> {
        let mut out = Vec::new();
        if plain_dir(dir)? {
            for e in std::fs::read_dir(dir)? {
                let e = e?;
                if let Ok(name) = e.file_name().into_string()
                    && !name.starts_with('.')
                    && e.file_type()?.is_dir()
                {
                    out.push(name);
                }
            }
        }
        Ok(out)
    };
    match list() {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        r => r,
    }
}

/// The units on the drive. A set without versions (repo trees and git mirrors only) is none
/// itself. With it, what could not be listed of `public/` and the `git` directories.
fn present(archive: &Path) -> (BTreeSet<String>, Option<String>) {
    let there = |unit: &str| !matches!(versions(archive, unit), Ok(None));
    let mut out: BTreeSet<String> = [KIT, KIT_INPUTS]
        .into_iter()
        .chain(personal::UNITS)
        .filter(|u| there(u))
        .map(String::from)
        .collect();
    let mut errs: Vec<String> = Vec::new();
    let sets = dirs_in(&archive.join("public")).unwrap_or_else(|e| {
        errs.push(e.to_string());
        Vec::new()
    });
    for set in sets {
        let unit = format!("public/{set}");
        let dir = archive.join(&unit);
        if there(&unit) {
            out.insert(unit.clone());
        }
        // A set that cannot be listed is a finding of its own (`list`).
        let Ok(sources) = dirs_in(&dir) else {
            continue;
        };
        for source in sources {
            if source != "git"
                && !is_version(&source)
                && std::fs::symlink_metadata(dir.join(&source).join(".preserver")).is_ok()
            {
                out.insert(format!("{unit}/{source}"));
            }
        }
        match dirs_in(&dir.join("git")) {
            Ok(repos) => out.extend(
                repos
                    .into_iter()
                    .filter(|r| r.as_bytes().ends_with(b".git"))
                    .map(|r| format!("{unit}/git/{r}")),
            ),
            Err(e) => errs.push(format!("{unit}/git: {e}")),
        }
    }
    (out, (!errs.is_empty()).then(|| errs.join("; ")))
}

fn swapping(tree: &Path) -> bool {
    std::fs::symlink_metadata(journal_path(tree)).is_ok()
}

/// A repo tree's live.tsv, read once for its record and its lines. The error is the read; the
/// lines are one when they are not the whole list the header announces.
fn read_live(archive: &Path, rel: &str) -> io::Result<(u64, Record, Result<Vec<mirror::Entry>>)> {
    let f = platform::open_beneath(archive, rel)?;
    // Without it the bytes may come from memory; the read itself still stands.
    let _ = platform::drop_cache(&f);
    let size = f.metadata()?.len();
    let mut r = BufReader::new(HashRead {
        r: f,
        h: Sha256::new(),
        n: 0,
    });
    let whole = |t: Tsv| -> Result<(String, Vec<mirror::Entry>)> {
        let h = t.header.context("no header line")?;
        let bytes = t
            .entries
            .iter()
            .try_fold(0u64, |n, e| n.checked_add(e.size));
        let sorted = t
            .entries
            .is_sorted_by(|a, b| path_cmp(&a.path, &b.path).is_lt());
        if t.torn || h.files != t.entries.len() as u64 || Some(h.bytes) != bytes || !sorted {
            bail!("not a whole list of files");
        }
        Ok((h.to_string(), t.entries))
    };
    let parsed = parse_tsv(&mut r).and_then(whole);
    io::copy(&mut r, &mut io::sink())?;
    let (key, entries) = match parsed {
        Ok((key, entries)) => (key, Ok(entries)),
        Err(e) => (String::new(), Err(e)),
    };
    let sha256 = hex(&r.into_inner().h.finalize());
    Ok((size, Record { key, sha256 }, entries))
}

/// `objects/pack/<name>` with the extension of the pack or of its index.
fn pack_rel(pack: &str, ext: &str) -> String {
    let stem = pack.strip_suffix("pack").unwrap_or(pack);
    format!("objects/pack/{stem}{ext}")
}

fn hash_all(r: &mut impl Read, buf: &mut [u8]) -> io::Result<String> {
    let mut h = Sha256::new();
    loop {
        let n = r.read(buf)?;
        if n == 0 {
            return Ok(hex(&h.finalize()));
        }
        h.update(&buf[..n]);
    }
}

/// The lines of a version's SHA256SUMS and its record, or what is wrong with it.
fn sums(
    archive: &Path,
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
        tried: String::new(),
    });
    if let Ok(f) = platform::open_beneath(archive, &rel) {
        let _ = platform::drop_cache(&f);
    }
    let data = match read_meta(&archive.join(&rel)) {
        Ok(d) => d,
        Err(e) => {
            bad.found = e.to_string();
            return Err(bad);
        }
    };
    bad.size = Some(data.len() as u64);
    let sha256 = hex(&Sha256::digest(&data));
    // `parse_sums` leaves out a line cut short; published sums end in a newline. A version's
    // end in SET.toml's line, so a list without it lost its tail. A kit's are held to its
    // KIT.toml.
    let lines = String::from_utf8(data)
        .ok()
        .filter(|t| t.ends_with('\n'))
        .and_then(|t| {
            if unit == KIT {
                kit::whole_sums(&archive.join(KIT), &t)
            } else {
                kit::parse_sums(&t).filter(|l| l.contains_key("SET.toml"))
            }
        });
    let key = lines
        .as_ref()
        .filter(|_| unit != KIT)
        .and_then(|l| set_file(archive, unit, version, l))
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

/// A version's SET.toml, if its SHA256SUMS `lines` vouch for it: only then is it known what
/// published the version, and from where.
fn set_file(
    archive: &Path,
    unit: &str,
    version: &str,
    lines: &BTreeMap<String, String>,
) -> Option<SetFile> {
    let sum = lines.get("SET.toml")?;
    read_meta(&archive.join(unit).join(version).join("SET.toml"))
        .ok()
        .filter(|d| hex(&Sha256::digest(d)) == *sum)
        .and_then(|d| toml::from_slice(&d).ok())
}

impl<'a> Run<'a> {
    /// Without a `round` it is no run around the ring.
    fn new(env: &'a Env<'a>, file: StateFile, cursor: Option<Pos>, round: Option<Round>) -> Self {
        let archive = env.paths.archive();
        Self {
            env,
            book: Book::new(env.paths, env.drive),
            known: Records::new(),
            stat: None,
            settle: Vec::new(),
            archive,
            file,
            ring: round.is_some(),
            round: round.unwrap_or_default(),
            cursor,
            total: 0,
            into_file: 0,
            rechecked: BTreeSet::new(),
            doubted: BTreeSet::new(),
            seen: Vec::new(),
            seen_at: (String::new(), String::new()),
            pending: Vec::new(),
            gate: Gate::new(env.paths),
            reading: None,
            asides: 0,
            sight: None,
            saved: Instant::now(),
            buf: vec![0; CHUNK],
            sum: Summary::default(),
        }
    }

    fn halt_if_gone(&self) -> Result<()> {
        if (self.env.here)() {
            Ok(())
        } else {
            Err(anyhow!(Halt::NoDrive))
        }
    }

    /// Before anything on the drive is opened, and again once a mover is through.
    fn enter(&mut self) -> Result<()> {
        // First, or the mover this waits for would wait for this.
        self.reading = None;
        self.reading = Some(self.gate.enter(self.env.stop)?.ok_or(Halt::Stopped)?);
        Ok(())
    }

    /// Lets a waiting mover through. Nothing but `sight` may be open.
    fn give_way(&mut self) -> Result<()> {
        if !self.gate.wanted() {
            return Ok(());
        }
        self.sight = None;
        // A deleted file's inode number is free for another.
        self.seen.clear();
        self.asides += 1;
        self.enter()
    }

    /// The lock an assembly swaps `kit/` under and a copy reads it under. Waited for outside the
    /// gate: whoever has it may be a mover.
    fn lock_kit(&mut self) -> Result<File> {
        self.reading = None;
        let file = self.env.paths.lock_file("kit");
        let lock = status::lock_or_stop(&file, self.env.stop)?.ok_or(Halt::Stopped)?;
        self.enter()?;
        Ok(lock)
    }

    /// Saves what is pending with the cursor; without anything pending only when `now`, or
    /// once the last save is `SAVE_EVERY` ago. The personal records go first: the cursor must
    /// not pass a file that got none. On a drive that went away none may have been written, so
    /// the run goes back to the cursor saved last and ends.
    ///
    /// `false` when what the bad verdict was about has been replaced and the verdict dropped. That
    /// is looked at under the lock: whoever replaces a file takes its finding off the list
    /// afterwards, under the same lock, so either this sees the new file or that sees the finding.
    fn flush(&mut self, now: bool) -> Result<bool> {
        if self.pending.is_empty() && !now && self.saved.elapsed() < SAVE_EVERY {
            return Ok(true);
        }
        let mut gone = false;
        if !self.settle.is_empty() {
            let settle = std::mem::take(&mut self.settle);
            self.sum.baseline += self.book.settle(settle, self.env.here)?;
            gone = !(self.env.here)();
        }
        let mut pending = std::mem::take(&mut self.pending);
        if gone {
            pending.retain(|c| !matches!(c, Change::Checked(..)));
        }
        let sight = self.sight.take();
        let mut holds = true;
        let failing = self.file.edit(|st| {
            if let Some(s) = sight.filter(|s| !s.holds(&self.archive)) {
                holds = false;
                pending.retain(|c| !matches!(c, Change::File(at, Some(_)) if *at == s.at));
            }
            if !self.ring {
                // One a person accepted as gone meanwhile: `--accept` waits for a run only.
                pending.retain(|c| st.units.contains_key(c.unit()));
            }
            for c in pending {
                st.apply(c);
            }
            let failing = st.bad.len() > MAX_FINDINGS;
            st.bad.truncate(MAX_FINDINGS);
            if !self.ring {
                return Ok(failing);
            }
            if gone {
                self.cursor.clone_from(&st.cursor);
                if let Some(round) = st.runs.get(self.env.id) {
                    self.round.clone_from(round);
                }
            } else if !failing {
                st.cursor.clone_from(&self.cursor);
                st.runs.insert(self.env.id.into(), self.round.clone());
            }
            Ok(failing)
        })?;
        if failing {
            bail!("the drive is failing: more than {MAX_FINDINGS} files are damaged");
        }
        self.saved = Instant::now();
        if gone {
            return Err(anyhow!(Halt::NoDrive));
        }
        Ok(holds)
    }

    fn tick(&self, at: &Pos) {
        (self.env.progress)(&Passed {
            files: self.sum.files,
            bytes: self.round.done + self.into_file,
            total: self.total,
            at,
        });
    }

    /// Whether a rotating run has read its part. Asked before each file, so it ends with a whole
    /// one, and the budget is at least a byte, so it reads at least one.
    fn spent(&self) -> bool {
        self.round.budget.is_some_and(|b| self.round.done >= b)
    }

    /// About how many bytes a round reads of a unit. A hard-linked file counts under each of
    /// its names, as it does in `Round::done`. What cannot be listed counts as nothing: it is a
    /// finding of its own.
    fn size(&self, unit: &str) -> u64 {
        let dir = self.archive.join(unit);
        let walk = |dir: &Path| {
            let mut files = Vec::new();
            // Never through a link, which may lead anywhere.
            if plain_dir(dir).is_ok_and(|there| there)
                && let Err(e) = regular_files(dir, "", &mut files)
            {
                tracing::debug!("size of {unit}: {e:#}");
            }
            files.iter().map(|(_, len)| len).sum::<u64>()
        };
        match shape(unit) {
            Shape::Versioned if unit != KIT => {
                let versions = versions(&self.archive, unit).ok().flatten();
                let size = |v: String| match read_set_file(&dir.join(&v).join("SET.toml")).bytes {
                    0 => walk(&dir.join(v)),
                    n => n,
                };
                let sizes = versions.into_iter().flatten().map(size);
                sizes.fold(0, u64::saturating_add)
            }
            Shape::Repo => read_header(&live_path(&dir))
                .ok()
                .flatten()
                .map_or(0, |h| h.bytes),
            Shape::Git => walk(&dir.join("objects/pack")),
            Shape::Versioned | Shape::Personal => walk(&dir),
        }
    }

    /// The files of a repo tree by its live.tsv and the record of that, or what is wrong with
    /// it.
    fn live(&self, st: &State, unit: &str) -> Result<(Vec<Entry>, Record), Box<Finding>> {
        let mut bad = Box::new(Finding {
            at: at(unit, "", LIVE),
            kind: Kind::Record,
            expect: String::new(),
            size: None,
            tried: String::new(),
            found: String::new(),
        });
        let (size, record, files) = match read_live(&self.archive, &bad.at.path()) {
            Ok(r) => r,
            Err(e) => {
                bad.found = e.to_string();
                return Err(bad);
            }
        };
        bad.size = Some(size);
        if let Some(r) = st.records.get(&format!("{unit}/"))
            && !r.allows(&record)
        {
            bad.expect.clone_from(&r.sha256);
            bad.found = record.sha256;
            return Err(bad);
        }
        match files {
            Ok(files) => {
                let entries = files.into_iter().map(|e| Entry {
                    at: at(unit, "", &e.path),
                    want: match e.check {
                        Check::Sha256(h) => Want::Sha256(hex(&h)),
                        Check::ApkQ1(q) => Want::Apk(q, e.size),
                    },
                });
                Ok((entries.collect(), record))
            }
            Err(e) => {
                bad.found = format!("{e:#}");
                Err(bad)
            }
        }
    }

    /// Lists a tree that is there. The journal is looked at first: once it is gone, live.tsv is
    /// the new generation's.
    fn list_repo(&self, st: &State, unit: &str) -> Result<Listed> {
        let tree = self.archive.join(unit);
        if swapping(&tree) {
            return Ok(Listed::Left("a mirror run is swapping a new generation in"));
        }
        if !st.units.contains_key(unit)
            && std::fs::symlink_metadata(live_path(&tree))
                .is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
        {
            return Ok(Listed::Left("its first mirror run has not finished"));
        }
        match self.live(st, unit).or_else(|_| self.live(st, unit)) {
            Ok((entries, record)) => {
                let stamp = Stamp::Repo(record.key.clone());
                let listing = Listing {
                    versions: Some(vec![String::new()]),
                    records: vec![(format!("{unit}/"), record)],
                    found: Vec::new(),
                };
                Ok(Listed::Here(listing, entries, Some(stamp)))
            }
            Err(bad) => self.no_list(*bad),
        }
    }

    /// Whether a mirror run is at work on this git mirror. Until its first pack is through,
    /// nothing in the directory says so. A crash leaves the job running, but not the lock held.
    fn fetching(&self, unit: &str) -> bool {
        let this = |j: &Job| {
            matches!(j.state, JobState::Running { .. })
                && matches!(&j.kind, JobKind::Mirror { set, source }
                    if format!("public/{set}/git/{source}.git") == unit)
        };
        Store::new(self.env.paths.queue.clone())
            .jobs()
            .is_ok_and(|jobs| jobs.iter().any(this))
            && status::lock_held(&self.env.paths.lock_file("queue"))
    }

    fn list_git(&mut self, st: &State, unit: &str) -> Result<Listed> {
        let dir = self.archive.join(unit);
        let bad = match published(&dir).or_else(|_| published(&dir)) {
            Ok(Some(p)) => {
                let p = Rc::new(p);
                let mut entries: Vec<Entry> = p
                    .packs
                    .iter()
                    .flat_map(|n| {
                        [
                            (n, "idx", Want::Index(p.hash)),
                            (n, "pack", Want::Pack(p.hash)),
                        ]
                    })
                    .map(|(n, ext, want)| Entry {
                        at: at(unit, "", &pack_rel(n, ext)),
                        want,
                    })
                    .collect();
                if !p.tips.is_empty() {
                    entries.push(Entry {
                        at: at(unit, "", "packed-refs"),
                        want: Want::Tips(Rc::clone(&p)),
                    });
                }
                entries.sort_by(|a, b| a.at.cmp(&b.at));
                let listing = Listing {
                    versions: Some(vec![String::new()]),
                    ..Listing::default()
                };
                return Ok(Listed::Here(listing, entries, Some(Stamp::Git(p))));
            }
            // A known one too: it was moved aside and is being fetched again.
            Ok(None) => {
                // The run first: one that ends in between has filled the directory.
                let fetching = self.fetching(unit);
                let lost = st.units.contains_key(unit)
                    && !fetching
                    && nothing_fetched(&dir).is_ok_and(|nothing| nothing);
                // A drive pulled or a mirror removed meanwhile reads the same, and settles
                // nothing.
                self.halt_if_gone()?;
                if self.pruned(&at(unit, "", "")) {
                    return Ok(Listed::Left("it was removed while it was read"));
                }
                // What was found in the one moved aside is settled except that the mirror is
                // not back yet. Its remedy, to move it aside, would now undo the fetch.
                let old = st.bad.iter().filter(|f| f.at.unit == unit);
                let settled: Vec<Change> = old.map(|f| Change::File(f.at.clone(), None)).collect();
                if lost || !settled.is_empty() {
                    self.pending.extend(settled);
                    let whole = at(unit, "", "");
                    let missing = Finding {
                        at: whole.clone(),
                        kind: Kind::Missing,
                        expect: String::new(),
                        size: None,
                        tried: String::new(),
                        found: "not fetched again yet".into(),
                    };
                    self.pending.push(Change::File(whole, Some(missing)));
                    return Ok(Listed::Left("it has not been fetched again yet"));
                }
                return Ok(Listed::Left("its first mirror run has not finished"));
            }
            Err(d) => d,
        };
        self.no_list(Finding {
            at: at(unit, "", &bad.rel),
            kind: Kind::Record,
            expect: String::new(),
            size: None,
            tried: String::new(),
            found: bad.what,
        })
    }

    /// An in-place tree whose own list is damaged: its files cannot be judged, so what is known
    /// of them stays.
    fn no_list(&self, bad: Finding) -> Result<Listed> {
        self.halt_if_gone()?;
        if self.pruned(&bad.at) {
            return Ok(Listed::Left("it was removed while it was read"));
        }
        let listing = Listing {
            found: vec![bad],
            ..Listing::default()
        };
        Ok(Listed::Here(listing, Vec::new(), None))
    }

    /// Whether the unit is gone since it was listed, or a mirror run has committed, or is
    /// committing. The journal first: one that is gone again left a new header.
    fn moved(&self, unit: &str, stamp: Option<&Stamp>) -> bool {
        if self.pruned(&at(unit, "", "")) {
            return true;
        }
        let Some(stamp) = stamp else {
            return false;
        };
        let dir = self.archive.join(unit);
        match stamp {
            Stamp::Repo(header) => {
                swapping(&dir)
                    || !read_header(&live_path(&dir))
                        .is_ok_and(|h| h.is_some_and(|h| h.to_string() == *header))
            }
            Stamp::Git(p) => !published(&dir).is_ok_and(|now| now.as_ref() == Some(&**p)),
        }
    }

    /// Lists a personal tree: the files in it and the recorded ones.
    fn list_personal(&mut self, unit: &str) -> Result<Listed> {
        let (mut rels, errs) = personal::walk(&self.archive.join(unit));
        let mut found = Vec::new();
        if !errs.is_empty() {
            self.halt_if_gone()?;
            found.push(Finding {
                at: at(unit, "", ""),
                kind: Kind::Unreadable,
                expect: String::new(),
                size: None,
                tried: String::new(),
                found: errs.join("; "),
            });
        }
        let known = self.known.keys();
        rels.extend(known.filter_map(|k| Some(k.strip_prefix(unit)?.strip_prefix('/')?.into())));
        let mut entries: Vec<Entry> = rels
            .iter()
            .map(|rel| Entry {
                at: at(unit, "", rel),
                want: Want::Personal,
            })
            .collect();
        entries.sort_by(|a, b| a.at.cmp(&b.at));
        let listing = Listing {
            versions: Some(vec![String::new()]),
            records: Vec::new(),
            found,
        };
        Ok(Listed::Here(listing, entries, None))
    }

    fn list(&mut self, st: &State, unit: &str) -> Result<Listed> {
        let personal = shape(unit) == Shape::Personal;
        if personal {
            self.known = self.book.load()?;
        }
        let whole = |kind, found: String| {
            let listing = Listing {
                found: vec![Finding {
                    at: at(unit, "", ""),
                    kind,
                    expect: String::new(),
                    size: None,
                    tried: String::new(),
                    found,
                }],
                ..Listing::default()
            };
            Ok(Listed::Here(listing, Vec::new(), None))
        };
        let versions = match versions(&self.archive, unit) {
            Ok(Some(v)) => v,
            Ok(None) => {
                self.halt_if_gone()?;
                if personal {
                    if !self.known.keys().any(|k| below(k, unit)) {
                        return Ok(Listed::Gone);
                    }
                    // One finding for the tree, none for the files that went with it.
                    let old = st.bad.iter().filter(|f| f.at.unit == unit);
                    let old = old.map(|f| Change::File(f.at.clone(), None));
                    self.pending.extend(old);
                } else if !(self.env.wanted)(unit) {
                    return Ok(Listed::Gone);
                }
                return whole(Kind::Missing, "gone from the drive".into());
            }
            Err(e) => {
                self.halt_if_gone()?;
                return whole(Kind::Unreadable, e.to_string());
            }
        };
        match shape(unit) {
            Shape::Repo => return self.list_repo(st, unit),
            Shape::Git => return self.list_git(st, unit),
            Shape::Personal => return self.list_personal(unit),
            Shape::Versioned => {}
        }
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
                    tried: String::new(),
                    found: "not a plain directory".into(),
                });
                kept.push(v);
                continue;
            }
            let read = || sums(&self.archive, st, unit, &v);
            let read = read().or_else(|_| read());
            let lines = match read {
                Ok((lines, record)) => {
                    if unit != KIT {
                        l.records.push((format!("{unit}/{v}"), record));
                    }
                    lines
                }
                Err(bad) => {
                    // Looked at first: a drive that goes takes the version along.
                    let pruned = self.pruned(&bad.at);
                    self.halt_if_gone()?;
                    if pruned {
                        continue;
                    }
                    l.found.push(*bad);
                    kept.push(v);
                    continue;
                }
            };
            entries.extend(lines.into_iter().map(|(rel, sum)| Entry {
                at: at(unit, &v, &rel),
                want: Want::Sha256(sum),
            }));
            kept.push(v);
        }
        entries.sort_by(|a, b| a.at.cmp(&b.at));
        l.versions = Some(kept);
        Ok(Listed::Here(l, entries, None))
    }

    /// Whether the version `at` is in was pruned since it was listed, or, without a version,
    /// the unit was removed.
    fn pruned(&self, at: &Pos) -> bool {
        let dir = self.archive.join(&at.unit).join(&at.version);
        std::fs::symlink_metadata(dir).is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
    }

    /// Opens one file without following a link and gives it to `go` with its length, from the
    /// start again when it had to make way for a mover. The outer error is a stop.
    fn read<R>(
        &mut self,
        at: &Pos,
        mut go: impl FnMut(&mut Reading<'_, '_>, u64) -> io::Result<R>,
    ) -> Result<io::Result<R>> {
        loop {
            let opened = platform::open_beneath(&self.archive, &at.path())
                .and_then(|f| Ok((f.metadata()?.len(), f)));
            let (len, f) = match opened {
                Ok(o) => o,
                Err(e) => return Ok(Err(e)),
            };
            // Without it the bytes may come from memory; the read itself still stands.
            if let Err(e) = platform::drop_cache(&f) {
                tracing::debug!("drop cache of {}: {e}", at.path());
            }
            self.into_file = 0;
            let mut r = Reading {
                run: self,
                at,
                f,
                stopped: false,
                ask: 0,
                aside: false,
            };
            let out = go(&mut r, len);
            let Reading {
                f, stopped, aside, ..
            } = r;
            drop(f);
            self.into_file = 0;
            if stopped {
                return Err(anyhow!(Halt::Stopped));
            }
            if !aside {
                return Ok(out);
            }
            self.give_way()?;
        }
    }

    /// The sha256 of a file. `again` is the second look at a bad one, which another name's hash
    /// answers only if that was a second look too.
    fn sha256(&mut self, at: &Pos, again: bool) -> Result<io::Result<String>> {
        let here = (at.unit.clone(), at.rel.clone());
        if self.seen_at != here {
            self.seen.clear();
            self.seen_at = here;
        }
        let mut buf = std::mem::take(&mut self.buf);
        let sum = self.read(at, |r, len| {
            let id = platform::link_id(&r.f)?;
            let known = r
                .run
                .seen
                .iter()
                .find(|s| Some(s.id) == id && s.len == len && (s.confirmed || !again));
            if let Some(s) = known {
                return Ok(s.sum.clone());
            }
            let sum = hash_all(r, &mut buf)?;
            if let Some(id) = id {
                r.run.seen.retain(|s| s.id != id);
                r.run.seen.push(Seen {
                    id,
                    len,
                    sum: sum.clone(),
                    confirmed: again,
                });
            }
            Ok(sum)
        });
        self.buf = buf;
        sum
    }

    /// Whether the index next to a good pack is whole and was made for another one. A damaged
    /// index is a finding of its own.
    fn other_index(&mut self, pack: &Pos, sum: ObjectId) -> Result<bool> {
        let idx = Pos {
            rel: pack.rel.replace(".pack", ".idx"),
            ..pack.clone()
        };
        let read = self.read(&idx, |r, len| {
            check_index(r, len, sum.kind(), &BTreeMap::new())
        })?;
        Ok(read.is_ok_and(|i| i.pack != sum))
    }

    /// What is wrong with the refs: tips no listed pack holds. Nothing can be said while an
    /// index cannot be read, which is a finding of its own.
    fn tips(&mut self, at: &Pos, p: &Published) -> Result<Option<String>> {
        let mut left = p.tips.clone();
        for name in &p.packs {
            let idx = Pos {
                rel: pack_rel(name, "idx"),
                ..at.clone()
            };
            let Ok(index) = self.read(&idx, |r, len| check_index(r, len, p.hash, &p.tips))? else {
                return Ok(None);
            };
            for id in index.held {
                left.remove(&id);
            }
        }
        Ok(left.values().next().map(|name| {
            let n = left.len();
            format!("{n} objects its refs name are in no listed pack, {name} for one")
        }))
    }

    fn read_personal(&mut self, at: &Pos) -> Result<io::Result<personal::Record>> {
        let mut buf = std::mem::take(&mut self.buf);
        self.stat = None;
        let now = self.read(at, |r, _| {
            let stat = Stat::of(&r.f.metadata()?);
            r.run.stat = Some(stat);
            Ok(personal::Record::new(hash_all(r, &mut buf)?, stat))
        });
        self.buf = buf;
        now
    }

    /// Reads one personal file and holds it to its records. One without a record is read twice:
    /// a wrong baseline would make a good file look damaged from then on.
    fn look_personal(&mut self, at: &Pos) -> Result<Option<Finding>> {
        let rel = at.path();
        let mut now = self.read_personal(at)?;
        if self.known.get(&rel).is_none_or(Vec::is_empty) {
            if let Ok(first) = &now {
                let again = self.read_personal(at)?;
                if let Ok(second) = &again
                    && second != first
                {
                    tracing::warn!(
                        "{rel} read differently twice (first: {}, then: {}): being written, or \
                         suspect the cable, the port or the RAM; its baseline is left for a later \
                         run",
                        first.sha256,
                        second.sha256
                    );
                    self.sum.unsettled += 1;
                    return Ok(None);
                }
                now = again;
            }
            // Without a record a file that is gone is no finding, unless the drive went.
            if now.is_err() {
                self.halt_if_gone()?;
            }
        }
        let known = self.known.get(&rel).map_or(&[][..], Vec::as_slice);
        let fat = self.book.fat;
        let kind = match personal::judge(known, &now, fat) {
            Verdict::Good => return Ok(None),
            Verdict::Keep(keep) => {
                if keep.is_none() {
                    self.halt_if_gone()?;
                }
                self.settle.push(Settle {
                    was: known.to_vec(),
                    stat: self.stat,
                    keep,
                    rel,
                });
                return Ok(None);
            }
            Verdict::Bad(kind) => kind,
        };
        // Rot in the file the newest one was to replace: its hash is not what this one was, and
        // an older one is never what a file should be.
        let newest = known.last().filter(|r| {
            kind != Kind::Mismatch || self.stat.is_some_and(|now| r.stat.same(now, fat))
        });
        Ok(Some(Finding {
            at: at.clone(),
            kind,
            expect: newest.map_or_else(String::new, |r| r.sha256.clone()),
            size: self.stat.map(|s| s.size),
            tried: String::new(),
            found: match now {
                Ok(r) => r.sha256,
                Err(_) if kind == Kind::Missing => "no such file".into(),
                Err(e) => e.to_string(),
            },
        }))
    }

    /// Whether a bad personal file has to be read again: a backup recorded it anew, or
    /// something is writing it. No backup is halfway through it when this looks.
    fn overtaken(&mut self, bad: &mut Finding, turn: u32) -> Result<bool> {
        let rel = bad.at.path();
        let (records, stat) = self.book.now(&rel)?;
        let known = self.known.entry(rel).or_default();
        if *known != records {
            *known = records;
            return Ok(true);
        }
        // One whose stat fails now was still found bad twice.
        if bad.kind == Kind::Unreadable || stat.map_or(true, |now| now == self.stat) {
            return Ok(false);
        }
        // Still being written: whatever is in it is not rot.
        bad.kind = Kind::Changed;
        Ok(turn < RELISTS)
    }

    /// Reads one file from the drive and holds it to what makes it good.
    fn look(&mut self, e: &Entry, again: bool) -> Result<Option<Finding>> {
        // What is wrong with it, or why it could not be read.
        let res: io::Result<Option<String>> = match &e.want {
            Want::Sha256(want) => self
                .sha256(&e.at, again)?
                .map(|sum| (sum != *want).then_some(sum)),
            Want::Apk(q1, size) => self.read(&e.at, |r, len| {
                if len != *size {
                    return Ok(Some(format!("{len} bytes, not {size}")));
                }
                Ok((!apk_holds(r, q1)?)
                    .then(|| "does not match the checksum its index gave".into()))
            })?,
            Want::Index(kind) => self.read(&e.at, |r, len| {
                check_index(r, len, *kind, &BTreeMap::new()).map(|_| None)
            })?,
            Want::Pack(kind) => match self.read(&e.at, |r, len| check_pack(r, len, *kind))? {
                Ok(sum) => Ok(self
                    .other_index(&e.at, sum)?
                    .then(|| "its index is for another pack".into())),
                Err(err) => Err(err),
            },
            Want::Tips(p) => Ok(self.tips(&e.at, p)?),
            Want::Personal => return self.look_personal(&e.at),
        };
        let (kind, found) = match res {
            Ok(None) => return Ok(None),
            Ok(Some(found)) => (Kind::Mismatch, found),
            Err(err) => match err.kind() {
                io::ErrorKind::NotFound => (Kind::Missing, "no such file".into()),
                io::ErrorKind::InvalidData => (Kind::Mismatch, err.to_string()),
                _ => (Kind::Unreadable, err.to_string()),
            },
        };
        let path = self.archive.join(e.at.path());
        Ok(Some(Finding {
            at: e.at.clone(),
            kind: if e.at.rel == "SET.toml" && e.at.unit != KIT {
                Kind::Record
            } else {
                kind
            },
            expect: match &e.want {
                Want::Sha256(sum) => sum.clone(),
                _ => String::new(),
            },
            size: std::fs::symlink_metadata(path).ok().map(|m| m.len()),
            tried: String::new(),
            found,
        }))
    }

    /// The verdict on one file. A bad one is read a second time from the drive, and only then
    /// is it asked whether the version and then the drive are still there: a version pruned or
    /// a drive pulled during either read is no finding, and a drive that goes does not look like
    /// a prune. Nothing prunes a unit without versions: `moved` tells `pass` that one is gone.
    fn check(&mut self, e: &Entry) -> Result<Option<Finding>> {
        if (self.env.stop)() {
            return Err(anyhow!(Halt::Stopped));
        }
        self.give_way()?;
        self.tick(&e.at);
        self.sum.files += 1;
        let mut turn = 0;
        loop {
            let Some(first) = self.look(e, false)? else {
                return Ok(None);
            };
            self.doubted.insert(e.at.clone());
            // What is replaced in place.
            let replaced = matches!(e.want, Want::Sha256(_) | Want::Apk(..) | Want::Personal);
            self.sight = replaced.then(|| Sight::of(&self.archive, e.at.clone()));
            let asides = self.asides;
            let Some(mut second) = self.look(e, true)? else {
                self.sight = None;
                tracing::warn!(
                    "{} read differently twice (first: {}): suspect the cable, the port or the RAM",
                    e.at.path(),
                    first.found
                );
                return Ok(None);
            };
            let pruned = !e.at.version.is_empty() && self.pruned(&e.at);
            self.halt_if_gone()?;
            if matches!(e.want, Want::Personal) && self.overtaken(&mut second, turn)? {
                turn += 1;
                continue;
            }
            if pruned {
                self.sight = None;
                return Ok(None);
            }
            // Making way closed `sight`, and the file may be another one since.
            if replaced && self.asides != asides {
                continue;
            }
            return Ok(Some(second));
        }
    }

    /// Checks one file and saves the verdict at once; that on a good one only if it is `listed`.
    /// `false` when it looked bad and `moved` says why.
    fn judge(
        &mut self,
        unit: &str,
        listed: bool,
        e: &Entry,
        stamp: Option<&Stamp>,
    ) -> Result<bool> {
        for _ in 0..=RELISTS {
            let found = self.check(e)?;
            if found.is_none() && !listed {
                return Ok(true);
            }
            if found.is_some() && self.moved(unit, stamp) {
                self.sight = None;
                return Ok(false);
            }
            self.pending.push(Change::File(e.at.clone(), found));
            if self.flush(true)? {
                return Ok(true);
            }
            // The replaced file's inode number is free for another now.
            self.seen.clear();
        }
        (self.env.say)(&format!(
            "{}: it keeps being replaced; left for the next run",
            e.at.path()
        ));
        Ok(true)
    }

    /// Goes through one unit: the findings in `listed`, or the part of the ring that is due.
    fn unit(&mut self, unit: &str, listed: Option<&BTreeSet<Pos>>) -> Result<()> {
        // Held until what was seen is saved, also what a stop left of it: the assembly waiting for
        // it looks at the kit's findings again afterwards. `verify-state` is a leaf below it.
        let _kit = if unit == KIT {
            Some(self.lock_kit()?)
        } else {
            None
        };
        let done = self.unit_inner(unit, listed);
        let saved = self.flush(false);
        done?;
        saved.map(drop)
    }

    fn unit_inner(&mut self, unit: &str, listed: Option<&BTreeSet<Pos>>) -> Result<()> {
        for _ in 0..=RELISTS {
            let st = self.file.load()?;
            match self.list(&st, unit)? {
                Listed::Gone => {
                    self.pending.push(Change::Forget(unit.into()));
                    return Ok(());
                }
                Listed::Left(why) => {
                    (self.env.say)(&format!("{unit}: {why}; left for the next run"));
                    return Ok(());
                }
                Listed::Here(listing, entries, stamp) => {
                    if self.pass(unit, listed, listing, &entries, stamp.as_ref())? {
                        return Ok(());
                    }
                }
            }
        }
        (self.env.say)(&format!(
            "{unit}: a mirror run keeps changing it; left for the next run"
        ));
        Ok(())
    }

    /// Reads what is due of a listed unit. `false` when something in it looked bad and a mirror
    /// run has changed the tree meanwhile, or when the unit is gone: it has to be listed again,
    /// and goes on at the cursor.
    fn pass(
        &mut self,
        unit: &str,
        listed: Option<&BTreeSet<Pos>>,
        listing: Listing,
        entries: &[Entry],
        stamp: Option<&Stamp>,
    ) -> Result<bool> {
        let unread: Vec<String> = listing.found.iter().map(|f| f.at.version.clone()).collect();
        let whole = listing.versions.is_some();
        self.pending.push(Change::Listed(unit.into(), listing));

        if let Some(listed) = listed {
            for p in listed.iter().filter(|p| p.unit == unit) {
                match entries.binary_search_by(|e| e.at.cmp(p)) {
                    Ok(i) => {
                        if !self.judge(unit, true, &entries[i], stamp)? {
                            return Ok(false);
                        }
                        self.rechecked.insert(p.clone());
                    }
                    // The version's list, still good, names no such file any more.
                    Err(_) if whole && !unread.contains(&p.version) => {
                        self.pending.push(Change::File(p.clone(), None));
                    }
                    Err(_) => {}
                }
            }
            return Ok(true);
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
        let mut went = entries.is_empty();
        for e in entries {
            let due = self.cursor.as_ref().is_none_or(|c| e.at > *c)
                && !(self.round.wrapped && self.round.start.as_ref().is_some_and(|s| e.at > *s));
            if !due {
                continue;
            }
            if self.spent() {
                return Ok(true);
            }
            if !self.rechecked.contains(&e.at) && !self.judge(unit, false, e, stamp)? {
                return Ok(false);
            }
            // By its length and not by what was read: a second look is no headway.
            let len = std::fs::symlink_metadata(self.archive.join(e.at.path())).map(|m| m.len());
            self.round.done = self.round.done.saturating_add(len.unwrap_or(0));
            self.cursor = Some(e.at.clone());
            went = true;
            self.flush(false)?;
        }
        // Gone while its last file was read, or with every version of a set. One listed as gone
        // already has its finding.
        if whole && self.pruned(&at(unit, "", "")) {
            return Ok(false);
        }
        // The unit a full round started in is only whole once the round comes back to it. A
        // rotating run may never do that, and the runs before it read what is above its start.
        let to_the_end = if self.round.budget.is_some() {
            went
        } else {
            self.round.wrapped || self.round.start.as_ref().is_none_or(|s| s.unit != unit)
        };
        if whole && to_the_end {
            self.pending
                .push(Change::Checked(unit.into(), Timestamp::now()));
        }
        Ok(true)
    }

    /// Reads the listed findings again, then the ring from the cursor: once round from where the
    /// round started, or until its budget is spent.
    fn go(&mut self) -> Result<()> {
        self.enter()?;
        let (mut units, err) = present(&self.archive);
        if err.is_some() {
            self.halt_if_gone()?;
        }
        let public = at("public", "", "");
        let partly = err.is_some();
        let found = err.map(|found| Finding {
            at: public.clone(),
            kind: Kind::Unreadable,
            expect: String::new(),
            size: None,
            tried: String::new(),
            found,
        });
        self.pending.push(Change::File(public, found));

        let mut total = 0u64;
        for unit in &units {
            // An assembly may be swapping it.
            let _kit = if unit == KIT {
                Some(self.lock_kit()?)
            } else {
                self.give_way()?;
                None
            };
            total = total.saturating_add(self.size(unit));
        }
        if !self.env.full && self.round.budget.is_none() {
            // Without the drive there is no telling how much there is.
            self.halt_if_gone()?;
            self.round.budget = Some(total.div_ceil(PARTS).max(1));
        }
        self.total = self.round.budget.unwrap_or(total);
        self.flush(true)?;

        // A tree lost before the first run that would have seen it.
        let recorded = self.book.load()?;
        let lost = |u: &&str| recorded.keys().any(|k| below(k, u));
        units.extend(personal::UNITS.into_iter().filter(lost).map(String::from));
        // On a drive that went away since it began nothing is there, which drops no mark.
        let marked = self.file.load()?.unread;
        if !partly && !marked.is_subset(&units) {
            self.halt_if_gone()?;
        }
        // Before the run reads anything: one that ends early must not leave out what it did not
        // get to.
        let st = self.file.edit(|st| {
            // What could not be listed now may still be there.
            if !partly {
                st.unread.clear();
            }
            let new = units.iter().filter(|u| !st.units.contains_key(*u));
            st.unread.extend(new.cloned());
            Ok(st.clone())
        })?;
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
                if self.spent() {
                    return Ok(());
                }
                let before = self.cursor.as_ref().is_some_and(|c| *unit < c.unit);
                let past =
                    self.round.wrapped && self.round.start.as_ref().is_some_and(|s| *unit > s.unit);
                if !before && !past {
                    self.unit(unit, None)?;
                }
            }
            if self.round.wrapped || self.round.start.is_none() || self.spent() {
                return Ok(());
            }
            self.round.wrapped = true;
            self.cursor = None;
            self.flush(true)?;
        }
    }
}

/// What a run says of the personal files it had no record of.
fn baselines(sum: &Summary) -> Vec<String> {
    let mut out = Vec::new();
    if sum.baseline > 0 {
        out.push(format!(
            "personal archives: baseline recorded for {} files; what was wrong with them before \
             this run is not known",
            sum.baseline
        ));
    }
    if sum.unsettled > 0 {
        out.push(format!(
            "personal archives: no baseline yet for {} files, which read differently twice; the \
             next run tries again",
            sum.unsettled
        ));
    }
    out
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
    let mut round = st.runs.remove(env.id);
    if let Some(r) = &mut round {
        (env.say)(&format!(
            "going on with the last run, {} read so far",
            gb(r.read)
        ));
        // Another run took the cursor over the end meanwhile. It read what this one had left
        // before that, so only the part from the top to the start remains.
        r.wrapped |= st.cursor < r.start;
    }
    let round = round.unwrap_or_else(|| Round {
        start: st.cursor.clone(),
        ..Round::default()
    });
    let mut run = Run::new(env, file, st.cursor, Some(round));
    if let Err(e) = run.go() {
        if e.is::<Halt>() {
            let saved = run.flush(true);
            for line in baselines(&run.sum) {
                (env.say)(&line);
            }
            saved?;
        }
        return Err(e);
    }
    run.flush(true)?;
    run.sum.bad = run.file.edit(|st| {
        st.runs.remove(env.id);
        Ok(st.bad.clone())
    })?;
    Ok(run.sum)
}

/// Reads the findings of `units` again after a job that may have mended them: those that are good
/// now leave the list, and those of versions that were pruned. Runs beside a verify run, whose
/// cursor it leaves alone. The caller's job keeps the drive's files as they are meanwhile. When
/// `stop` ends it the error is `Stopped`.
pub(crate) fn recheck(
    paths: &Paths,
    drive: &DriveId,
    units: &[String],
    here: &dyn Fn() -> bool,
    stop: &dyn Fn() -> bool,
) -> Result<()> {
    recheck_placed(paths, drive, units, &BTreeSet::new(), here, stop)
}

/// `recheck` after files were `placed`, each read back against its recorded hash before that. A
/// stop takes those it did not get to off the list too, or the next repair would fetch them again.
/// One that just read bad stays on it, though the stop kept its second look back.
fn recheck_placed(
    paths: &Paths,
    drive: &DriveId,
    units: &[String],
    placed: &BTreeSet<Pos>,
    here: &dyn Fn() -> bool,
    stop: &dyn Fn() -> bool,
) -> Result<()> {
    let file = StateFile::new(paths, drive);
    let listed: BTreeSet<Pos> = file
        .load()?
        .bad
        .into_iter()
        .map(|f| f.at)
        .filter(|p| units.contains(&p.unit))
        .collect();
    let env = Env {
        paths,
        drive,
        id: "",
        full: false,
        // Whether a unit that is gone may be forgotten is for the next run to say.
        wanted: &|_| true,
        here,
        stop,
        say: &|s| tracing::info!("verify: {s}"),
        progress: &|_| {},
    };
    let mut run = Run::new(&env, file, None, None);
    let mut looked = run.enter();
    for unit in units {
        if looked.is_ok() && listed.iter().any(|p| p.unit == *unit) {
            looked = run.unit(unit, Some(&listed));
        }
    }
    if matches!(&looked, Err(e) if matches!(e.downcast_ref(), Some(Halt::Stopped))) {
        let unread = placed
            .iter()
            .filter(|at| !run.rechecked.contains(at) && !run.doubted.contains(at));
        run.pending
            .extend(unread.map(|at| Change::File(at.clone(), None)));
    }
    if !run.pending.is_empty() {
        run.flush(true)?;
    }
    looked.map_err(|e| match e.downcast_ref() {
        Some(Halt::Stopped) => crate::queue::Stopped.into(),
        _ => e,
    })
}

/// The files of the repo tree `unit` that have a finding, for its mirror job to look at.
pub(crate) fn suspects(paths: &Paths, drive: &DriveId, unit: &str) -> Result<HashSet<String>> {
    let bad = StateFile::new(paths, drive).load()?.bad;
    let of_unit = bad.into_iter().filter(|f| f.payload() && f.at.unit == unit);
    Ok(of_unit.map(|f| f.at.rel).collect())
}

/// What the words about a finding depend on.
struct Help<'a> {
    /// As in `Env`.
    wanted: &'a dyn Fn(&str) -> bool,
    paths: &'a Paths,
}

/// What a person can do about a personal file no copy has a good one of. None of it is done here:
/// each gives something up.
fn last_resort(paths: &Paths, f: &Finding) -> Option<String> {
    let (dir, name) = f.at.rel.rsplit_once('/').unwrap_or(("", &f.at.rel));
    Some(match (f.at.unit.as_str(), name) {
        (personal::GITHUB, "identity.age" | "recipient.txt") if dir.is_empty() => {
            format!("copy {} there", paths.personal.join(name).display())
        }
        (personal::GITHUB, n) if n.ends_with(".bundle.age") => {
            let refs = paths.github.join(format!("{dir}.refs"));
            format!(
                "delete {}, and the next `preserver personal` writes a new bundle",
                refs.display()
            )
        }
        (personal::LOCAL, "L0.tar.zst.age") => format!(
            "no differential of its month can be restored: move {}/{dir} aside, run `preserver \
             personal --local-only`, then settle the old month with `preserver verify --accept`",
            f.at.unit
        ),
        (personal::LOCAL, n) if n.ends_with(".tar.zst.age") => {
            "only that day's state is lost: the next `preserver personal` writes a newer one".into()
        }
        _ => return None,
    })
}

fn personal_remedy(paths: &Paths, f: &Finding) -> Option<String> {
    // A month moved aside is one line, not one for each archive.
    let dir = f.at.rel.rsplit_once('/').map(|(d, _)| d);
    let what = dir.map_or_else(|| f.at.path(), |d| format!("{}/{d}", f.at.unit));
    let settle = format!("if that was you, settle it with `preserver verify --accept {what}`");
    let last = last_resort(paths, f);
    match f.kind {
        Kind::Changed => Some(settle),
        Kind::Missing if f.at.rel.is_empty() => Some(format!(
            "{settle}; if not, copy it back whole from a drive `preserver copy` wrote"
        )),
        Kind::Missing => Some(match last {
            Some(last) => format!("{settle}; if not, and no copy has it, {last}"),
            None => settle,
        }),
        Kind::Mismatch if f.expect.is_empty() => Some(
            "the backup that was to replace it did not finish; put the file back from a drive \
             `preserver copy` wrote"
                .into(),
        ),
        Kind::Mismatch | Kind::Unreadable => last.map(|last| format!("if no copy has it, {last}")),
        Kind::Record => None,
    }
}

/// How a damaged part of an in-place tree is replaced or a personal finding settled, `None` for
/// the other units and for what no run of the mirror can mend.
fn remedy(help: &Help, f: &Finding) -> Option<String> {
    if shape(&f.at.unit) == Shape::Personal {
        return personal_remedy(help.paths, f);
    }
    let lost = f.kind == Kind::Missing && f.at.version.is_empty() && f.at.rel.is_empty();
    if f.at.unit == KIT_INPUTS && lost {
        return Some("run `preserver kit` to fetch it again".into());
    }
    let set = f.at.unit.strip_prefix("public/")?.split('/').next()?;
    if matches!(shape(&f.at.unit), Shape::Repo | Shape::Git) && !(help.wanted)(&f.at.unit) {
        return Some(format!(
            "its source is off or not in the catalog, so nothing fetches it again; delete {} if \
             you no longer want it",
            f.at.unit
        ));
    }
    let run = if set == USER_MODELS {
        // No catalog set: it comes along with the others.
        "run `preserver public`".to_string()
    } else {
        format!("run `preserver public {set}`")
    };
    Some(match shape(&f.at.unit) {
        _ if lost || f.payload() => format!("{run} to fetch it again"),
        Shape::Repo if f.at.rel == LIVE => format!(
            "the next new generation rewrites it; for one now, or when the mirror job fails over \
             it, delete it and {run}, which checks the whole tree"
        ),
        Shape::Versioned | Shape::Personal | Shape::Repo => return None,
        Shape::Git => format!("move {} aside and {run}, which fetches it again", f.at.unit),
    })
}

/// Takes what a person says is right: a SHA256SUMS or live.tsv that changed since it was first
/// seen, or a unit that is gone for good. A file that fails its recorded checksum is refused.
fn accept(file: &StateFile, help: &Help, path: &str) -> Result<String> {
    let archive = &help.paths.archive();
    let path = path.trim_end_matches('/');
    let f = file
        .load()?
        .bad
        .into_iter()
        .find(|f| f.at.path() == path)
        .with_context(|| format!("no finding is about {path}; see `preserver verify --list`"))?;
    let unit = &f.at.unit;
    let gone = f.at.rel.is_empty() && f.kind == Kind::Missing;
    // The next run adds the key to a version's.
    let mut record = Record {
        key: String::new(),
        sha256: f.found.clone(),
    };
    if !gone {
        if f.at.rel.is_empty() {
            bail!(
                "{path} cannot be read ({}); there is nothing to accept",
                f.found
            );
        }
        // A changed live.tsv is the one record of a tree that has something to compare with.
        if let Some(how) = remedy(help, &f)
            && (f.at.rel != LIVE || f.expect.is_empty())
        {
            bail!(
                "{path} is damaged ({}): accepting it would only hide that; {how}",
                f.found
            );
        }
        if f.at.rel != SUMS && f.at.rel != LIVE {
            bail!(
                "{path} fails its version's SHA256SUMS ({}): accepting it would only hide the \
                 damage. Mend it with `preserver verify --repair`, or delete the version",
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
        let now = if f.at.rel == LIVE {
            let (_, now, files) = read_live(archive, path).with_context(|| path.to_string())?;
            files.with_context(|| path.to_string())?;
            record.key = now.key;
            now.sha256
        } else {
            let now = read_meta(&archive.join(path)).with_context(|| path.to_string())?;
            hex(&Sha256::digest(&now))
        };
        if now != f.found {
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
            st.records
                .insert(format!("{unit}/{}", f.at.version), record);
        }
        Ok(())
    })?;
    Ok(if gone {
        format!("{path} is no longer expected on the drive")
    } else {
        format!("{path} accepted; the next run holds the files it lists to it")
    })
}

/// `accept` under the lock a run holds. A run goes on from what it knew when it read the state,
/// and would put back what is settled meanwhile.
fn accept_between_runs(paths: &Paths, drive: &DriveId, path: &str) -> Result<String> {
    let Some(_lock) = status::try_lock(&paths.lock_file("verify"))? else {
        bail!("a verify run is in progress and would undo this; try again when it has ended");
    };
    let file = StateFile::new(paths, drive);
    let path = path.trim_end_matches('/');
    if personal::UNITS.iter().any(|u| path == *u || below(path, u)) {
        // Nobody renames or deletes a directory of these.
        return personal::accept(&Book::new(paths, drive), &file, path);
    }
    let _kit = below(path, KIT)
        .then(|| status::lock(&paths.lock_file("kit")))
        .transpose()?;
    let _reading = Gate::new(paths).enter(&|| false)?;
    let cat = Catalog::embedded()?;
    let help = Help {
        wanted: &|unit| wanted(&cat, true, unit),
        paths,
    };
    accept(&file, &help, path)
}

const NOT_CHECKED: &str = "not checked: kit-extra/. The indexes of a repo tree (repodata, dists, \
                           APKINDEX) are checked by every mirror run, not here\n";
/// What a person can do that `--repair` does not.
pub(crate) const SETTLE: &str = "A version whose SET.toml or SHA256SUMS is damaged cannot be \
                                 mended: delete it once a newer one is there. A SHA256SUMS you \
                                 changed yourself, or a set or mirror you removed, is settled \
                                 with `preserver verify --accept PATH`.";

fn findings(help: &Help, bad: &[Finding]) -> String {
    let mut bad: Vec<&Finding> = bad.iter().collect();
    bad.sort_by(|a, b| a.at.cmp(&b.at));
    let mut out = String::new();
    for (i, f) in bad.iter().enumerate() {
        let _ = match f.kind {
            Kind::Missing => writeln!(out, "missing     {}", f.at.path()),
            Kind::Unreadable => writeln!(out, "unreadable  {}: {}", f.at.path(), f.found),
            Kind::Changed => writeln!(
                out,
                "changed     {}: changed by something that did not record it\n            \
                 sha256 {}, was {}",
                f.at.path(),
                f.found,
                f.expect
            ),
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
        // Once for a run of findings it mends.
        let next = bad.get(i + 1).and_then(|n| remedy(help, n));
        let how = remedy(help, f).filter(|how| next.as_ref() != Some(how));
        if let Some(how) = how {
            let _ = writeln!(out, "            {how}");
        }
        if !f.tried.is_empty() {
            let _ = writeln!(out, "            not repaired: {}", f.tried);
        }
    }
    if bad.iter().any(|f| repairable(help, f)) {
        out.push_str(
            "`preserver verify --repair` mends the files of the public sets' versions and the \
             kit, from another version, a mounted copy or upstream, puts a personal archive back \
             from a mounted copy, and has the mirror job of a repo tree fetch its damaged files \
             again.\n",
        );
    }
    if !bad.is_empty() {
        let _ = writeln!(out, "{SETTLE}");
    }
    out
}

/// Whether `--repair` has a job for it, as `repair::jobs` sorts them.
fn repairable(help: &Help, f: &Finding) -> bool {
    f.mendable() || f.restorable() || f.payload() && (help.wanted)(&f.at.unit) || f.at.unit == KIT
}

/// How much of the archive has been read back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Covered {
    Never,
    /// Some unit was never read to its end.
    Part,
    /// Every unit the last run saw was read to its end since then. What was written after that
    /// run looked is not in it.
    Since(Timestamp),
}

/// A finding in words.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    not(any(test, feature = "gui")),
    allow(dead_code, reason = "the tray has room for the paths only")
)]
pub(crate) struct Shown {
    pub path: String,
    pub what: &'static str,
    /// Why the last repair did not mend it and what a person can do. Empty when neither is known.
    pub help: String,
}

/// What `--list` says, for the tray and the GUI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Overview {
    pub covered: Covered,
    pub findings: Vec<Shown>,
    pub repairable: bool,
}

/// What earlier runs found on the primary. A state file that cannot be read is an error: it says
/// nothing about the archive.
pub(crate) fn overview(paths: &Paths, cfg: &Config) -> Result<Overview> {
    let mut st = StateFile::new(paths, &cfg.primary_uuid).load()?;
    let oldest = st.units.values().min().copied();
    let mut out = Overview {
        covered: match oldest {
            None => Covered::Never,
            // An unfinished unit sorts first.
            Some(None) => Covered::Part,
            Some(Some(_)) if !st.unread.is_empty() => Covered::Part,
            Some(Some(t)) => Covered::Since(t),
        },
        findings: Vec::new(),
        repairable: false,
    };
    // Read every second while a job runs: the catalog is only for the words.
    if st.bad.is_empty() {
        return Ok(out);
    }
    let cat = Catalog::embedded()?;
    let help = Help {
        wanted: &|unit| wanted(&cat, !cfg.models.is_empty(), unit),
        paths,
    };
    st.bad.sort_by(|a, b| a.at.cmp(&b.at));
    out.repairable = st.bad.iter().any(|f| repairable(&help, f));
    out.findings = st
        .bad
        .iter()
        .map(|f| {
            let tried = (!f.tried.is_empty()).then(|| format!("not repaired: {}", f.tried));
            let words: Vec<String> = tried.into_iter().chain(remedy(&help, f)).collect();
            Shown {
                path: f.at.path(),
                what: match f.kind {
                    Kind::Missing => "missing",
                    Kind::Unreadable => "unreadable",
                    Kind::Changed => "changed",
                    Kind::Mismatch | Kind::Record => "damaged",
                },
                help: words.join(". "),
            }
        })
        .collect();
    Ok(out)
}

fn listing(help: &Help, st: &State) -> String {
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
    for unit in &st.unread {
        let _ = writeln!(out, "{unit:<32} not read yet");
    }
    out + &findings(help, &st.bad) + NOT_CHECKED
}

fn fail_on(bad: &[Finding]) -> Result<()> {
    match bad.len() {
        0 => Ok(()),
        1 => bail!("1 finding"),
        n => bail!("{n} findings"),
    }
}

/// Whether the catalog, or for the models the config, has an enabled source for this unit.
fn wanted(cat: &Catalog, models: bool, unit: &str) -> bool {
    let Some(rest) = unit.strip_prefix("public/") else {
        return cat.kit.is_some();
    };
    if rest == USER_MODELS {
        return models;
    }
    let (set, source) = rest.split_once('/').unwrap_or((rest, ""));
    let source = source.strip_prefix("git/").unwrap_or(source);
    let source = source.strip_suffix(".git").unwrap_or(source);
    let fits = |s: &&catalog::Source| match shape(unit) {
        Shape::Versioned => !s.kind().in_place(),
        Shape::Repo => s.kind() == catalog::Kind::Repo && s.name == source,
        Shape::Git => s.kind() == catalog::Kind::Git && s.name == source,
        // Never asked: its records say what is wanted.
        Shape::Personal => false,
    };
    cat.sets
        .iter()
        .filter(|s| s.name == set)
        .flat_map(|s| &s.sources)
        .filter(|s| s.on())
        .any(|s| fits(&s))
}

/// How a command ends whose job another process runs. Queueing is success, but `--foreground`
/// promises a verdict, and exit status 0 would pass for a clean one.
fn handed_over(foreground: bool) -> Result<()> {
    if foreground {
        bail!(
            "another run holds the lane, so nothing was done here: the job is queued behind it, \
             and 'preserver verify --list' shows what it finds"
        );
    }
    println!("'preserver verify --list' shows what it finds");
    Ok(())
}

/// `preserver verify`: queues a full run for the daemon or runs it here, `--list` prints what
/// earlier runs found, `--accept` settles one finding. A run here and `--list` fail while there
/// are findings.
pub(crate) fn cli(
    paths: &mut Paths,
    cfg: &Config,
    foreground: bool,
    list: bool,
    path: Option<&str>,
) -> Result<()> {
    let file = StateFile::new(paths, &cfg.primary_uuid);
    let cat = Catalog::embedded()?;
    let wanted = &|unit: &str| wanted(&cat, !cfg.models.is_empty(), unit);
    if list {
        let st = file.load()?;
        print!("{}", listing(&Help { wanted, paths }, &st));
        return fail_on(&st.bad);
    }
    if let Some(path) = path {
        paths.mount(&cfg.primary_uuid)?;
        println!("{}", accept_between_runs(paths, &cfg.primary_uuid, path)?);
        return Ok(());
    }
    let queued = actions::handoff(paths, "verify-queue", foreground, |tidy| {
        Ok(vec![actions::enqueue_verify(paths, cfg, tidy)?])
    })?;
    let Some((_lock, ids)) = queued else {
        return handed_over(foreground);
    };
    for id in &ids {
        lane::foreground(paths, id)?;
    }
    let bad = file.load()?.bad;
    print!("{}{NOT_CHECKED}", findings(&Help { wanted, paths }, &bad));
    fail_on(&bad)
}

#[cfg(test)]
pub(crate) mod tests;
