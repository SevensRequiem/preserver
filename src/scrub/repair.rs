//! `preserver verify --repair`: puts back the files of the public sets and of the kit's inputs and
//! the personal archives that verify found bad, and has `kit/` built again. The files of a repo
//! tree are not its business: every run of the tree's mirror job looks at its findings
//! (`Gen::suspects`), and `--repair` only queues one.
//!
//! Invariant: nothing under `public/` or `.state/kit/` is replaced, and nothing at all deleted
//! there, before a file with the recorded hash stands complete in `.state/repair/`, read back
//! from the drive and flushed. Then one rename puts it in place, so a crash leaves the old file
//! or the new one. The recorded hash is a line of a SHA256SUMS that is still what it was when it
//! was first seen; SHA256SUMS and SET.toml are never written.
//!
//! A personal archive comes back from a mounted copy only, as the bytes of its newest record: an
//! older one is another day's backup. The backups run beside a repair, so its rename is made
//! under the lock they write with, and only while the record and the file are what they were
//! (`Book::put_back`). A copy target is never written.
//!
//! It is a job of the download lane (`Public::plan` and `settle`), whose `queue` lock keeps a
//! publish, a prune and a kit assembly away. Verify runs beside it and closes what it reads for
//! each rename (`gate`), at which this has nothing open itself. Both change the findings
//! only through `StateFile::edit`, in which verify looks whether the bad file it read is still
//! the one in place. So the findings are read again after the renames, never before.

use super::personal::{self, Book, Tee};
use super::state::{Change, Finding, Kind, Pos, State, StateFile};
use super::{
    CHUNK, Help, KIT, KIT_INPUTS, fail_on, findings, handed_over, plain_dir, recheck_placed, wanted,
};
use crate::catalog::Catalog;
use crate::config::{Config, DriveId};
use crate::copy::exec::{ensure_dir, plain_file};
use crate::gate::{Gate, Moving};
use crate::mirror::generation::remove_any;
use crate::net::download::{Expect, Fetch};
use crate::paths::Paths;
use crate::platform::{self, DriveAt};
use crate::public::gb;
use crate::public::versioned::{SetFile, holders, link_or_copy, plain_dirs, set_dirs};
use crate::queue::{JobKind, Stopped, Store};
use crate::resolve::{hex, unhex};
use crate::{actions, copy, public};
use anyhow::Result;
use sha2::{Digest, Sha256};
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// One file per hash, named after it, and one per personal archive (`own_name`). Private: nobody
/// else swaps one between its last look and the rename.
const DIR: &str = ".state/repair";
const ASK: Duration = Duration::from_secs(1);
const WRITTEN: &str = "it is not as the check left it; run `preserver verify` again";
const FAILING: &str = "what was fetched for it did not read back right: the drive may be failing";

pub(crate) struct Env<'a> {
    /// `mnt` is where the job's drive is mounted.
    pub paths: &'a Paths,
    pub drive: &'a DriveId,
    /// Where a drive is; it is never mounted here.
    pub locate: &'a dyn Fn(&DriveId) -> DriveAt,
    pub stop: &'a dyn Fn() -> bool,
}

/// What is asked of the network side when no mounted drive has a file.
pub(crate) struct Upstream<'a> {
    /// Whether a URL that stands on the drive may be fetched.
    pub allowed: &'a dyn Fn(&str) -> bool,
    /// Where upstream has the side file (unit, path in the version) now. An error is a stop.
    pub side: &'a dyn Fn(&str, &str) -> Result<Option<String>>,
}

/// One recorded hash and the damaged files that should have it.
struct Mend {
    sum: String,
    /// In the staging directory.
    name: String,
    to: Vec<Pos>,
    /// Set for a personal archive, which is the only one in `to`.
    was: Option<Was>,
    /// The position of its download, `None` when an earlier run left the file complete.
    fetch: Option<usize>,
    /// Empty when nothing says where upstream has it.
    url: String,
}

/// What a personal archive was when its repair was planned.
struct Was {
    /// The newest one.
    record: personal::Record,
    lost: bool,
}

/// What a repair job set out to do, from `plan` to `settle`.
#[derive(Default)]
pub(crate) struct Repair {
    files: Vec<Mend>,
    /// The listed files that turned out good: an earlier run replaced them and was killed before
    /// it could take them off the list.
    good: BTreeSet<Pos>,
    /// The damaged files nothing can be planned for, and why.
    left: BTreeMap<Pos, String>,
    /// Copy targets that are not at hand.
    away: Vec<String>,
}

pub(crate) struct Outcome {
    /// The files still damaged, each with the reason.
    pub left: Vec<String>,
    /// `kit/` is damaged and its inputs are good, so it can be built again.
    pub kit: bool,
}

/// The records of one version, while they are good.
struct Version {
    lines: BTreeMap<String, String>,
    set: Option<SetFile>,
}

/// The sha256 of a file as the drive holds it, its bytes given to `out`. The outer error is a
/// stop.
fn read_back(
    path: &Path,
    out: &mut dyn Write,
    stop: &dyn Fn() -> bool,
) -> Result<io::Result<String>> {
    let mut f = match platform::open_regular(path) {
        Ok(f) => f,
        Err(e) => return Ok(Err(e)),
    };
    // Without it the bytes may come from memory; the read itself still stands.
    if let Err(e) = platform::drop_cache(&f) {
        tracing::debug!("drop cache of {}: {e}", path.display());
    }
    let mut h = Sha256::new();
    let mut buf = vec![0; CHUNK];
    let mut asked = None::<Instant>;
    loop {
        // Asking reads the queue, so not for every chunk.
        if asked.is_none_or(|t| t.elapsed() >= ASK) {
            if stop() {
                return Err(Stopped.into());
            }
            asked = Some(Instant::now());
        }
        match f.read(&mut buf) {
            Ok(0) => return Ok(Ok(hex(&h.finalize()))),
            Ok(n) => {
                h.update(&buf[..n]);
                if let Err(e) = out.write_all(&buf[..n]) {
                    return Ok(Err(e));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Ok(Err(e)),
        }
    }
}

fn holds(path: &Path, sum: &str, stop: &dyn Fn() -> bool) -> Result<bool> {
    Ok(read_back(path, &mut io::sink(), stop)?.is_ok_and(|got| got == sum))
}

/// `holds` for a file another lane may move the directory of, as a copy does on its target: read
/// again from the start behind it.
fn holds_shared(path: &Path, sum: &str, gate: &Gate, stop: &dyn Fn() -> bool) -> Result<bool> {
    loop {
        let _reading = gate.enter(stop)?.ok_or(Stopped)?;
        let aside = Cell::new(false);
        let halt = || {
            aside.set(gate.wanted());
            aside.get() || stop()
        };
        match holds(path, sum, &halt) {
            Err(e) if e.is::<Stopped>() && aside.get() => {}
            r => return r,
        }
    }
}

/// Keeps the readers out while one file is renamed: a verify run has a damaged one open for its
/// second look, and Windows renames nothing over an open file on FAT and exFAT.
fn moving(env: &Env) -> Result<Moving> {
    Ok(Gate::new(env.paths).moving(env.stop)?.ok_or(Stopped)?)
}

/// The staged name for the archive at `rel`. Not the hash alone: it gets the mode and mtime of
/// this one path, which a file for two places could not have.
fn own_name(sum: &str, rel: &str) -> String {
    format!("{sum}-{}", &hex(&Sha256::digest(rel))[..16])
}

/// Makes the staging directory and leaves in it only what belongs to one of `mends`.
fn staging(archive: &Path, mends: &[Mend]) -> Result<PathBuf> {
    let names: HashSet<&str> = mends.iter().map(|m| m.name.as_str()).collect();
    let dir = archive.join(DIR);
    plain_dirs(&[&archive.join(".state"), &dir])?;
    if !plain_dir(&dir)? {
        ensure_dir(archive, ".state")?;
        platform::private_dir_new(&dir)?;
    }
    for e in std::fs::read_dir(&dir)? {
        let e = e?;
        let name = e.file_name();
        let of = name
            .to_str()
            .map(|n| n.strip_suffix(".json").unwrap_or(n))
            .map(|n| n.strip_suffix(".part").unwrap_or(n));
        if !of.is_some_and(|n| names.contains(n)) {
            remove_any(&e.path())?;
        }
    }
    Ok(dir)
}

/// Drops what an earlier job had fetched.
pub(crate) fn discard(archive: &Path) -> Result<()> {
    let dir = archive.join(DIR);
    plain_dirs(&[&archive.join(".state"), &dir])?;
    remove_any(&dir)
}

/// The downloads that bring a file with the recorded hash of every damaged one, one per hash,
/// into the staging directory. Each tries the other versions on the primary, then the mounted
/// copies, then upstream. `free` is what the drive can take now: the reserve is for new sets,
/// and a repair that replaces a file gives its room back.
pub(crate) fn plan(env: &Env, free: u64, up: &Upstream) -> Result<(Repair, Vec<Fetch>)> {
    let archive = env.paths.archive();
    let st = StateFile::new(env.paths, env.drive).load()?;
    let damaged: BTreeSet<(&str, &str)> = st
        .bad
        .iter()
        .filter(|f| f.kind == Kind::Record)
        .map(|f| (f.at.unit.as_str(), f.at.version.as_str()))
        .collect();

    let mut rep = Repair::default();
    let mut versions: BTreeMap<(&str, &str), Option<Version>> = BTreeMap::new();
    let mut sums: BTreeMap<String, Vec<Pos>> = BTreeMap::new();
    for f in st.bad.iter().filter(|f| f.mendable()) {
        let key = (f.at.unit.as_str(), f.at.version.as_str());
        let version = versions.entry(key).or_insert_with(|| {
            let good = !damaged.contains(&key);
            let (lines, _) = good
                .then(|| super::sums(&archive, &st, key.0, key.1).ok())
                .flatten()?;
            let set = super::set_file(&archive, key.0, key.1, &lines);
            Some(Version { lines, set })
        });
        let why = match version.as_ref().map(|v| v.lines.get(&f.at.rel)) {
            Some(Some(sum)) => {
                if holds(&archive.join(f.at.path()), sum, env.stop)? {
                    rep.good.insert(f.at.clone());
                    continue;
                }
                sums.entry(sum.clone()).or_default().push(f.at.clone());
                continue;
            }
            Some(None) => "its version's SHA256SUMS does not list it",
            None => {
                "its version's SHA256SUMS or SET.toml is damaged, so nothing says for sure what \
                 it should hold"
            }
        };
        rep.left.insert(f.at.clone(), why.into());
    }
    rep.files = sums
        .into_iter()
        .map(|(sum, to)| Mend {
            name: sum.clone(),
            sum,
            to,
            was: None,
            fetch: None,
            url: String::new(),
        })
        .collect();
    plan_personal(env, &archive, &st, free, &mut rep)?;
    if rep.files.is_empty() {
        // Nothing left to go on with what an earlier, failed job had.
        discard(&archive)?;
        return Ok((rep, Vec::new()));
    }

    let dir = staging(&archive, &rep.files)?;
    let mut want = HashSet::new();
    for m in &rep.files {
        let dest = dir.join(&m.name);
        if !holds(&dest, &m.sum, env.stop)? {
            remove_any(&dest)?;
            want.insert(m.name.clone());
        }
    }

    // A copy.toml that does not load is no reason to leave the primary damaged.
    let copies = copy::archives(env.paths, env.locate).unwrap_or_else(|e| {
        tracing::warn!("repair: the copies are not looked at: {e:#}");
        copy::Copies::default()
    });
    let bad = st.bad.iter().filter(|f| !rep.good.contains(&f.at));
    let bad: Vec<String> = bad.map(|f| f.at.path()).collect();
    let gate = Gate::new(env.paths);
    let mut held = {
        let _reading = gate.enter(env.stop)?.ok_or(Stopped)?;
        candidates(&archive, &copies.here, &bad, &want)
    };
    rep.away = copies.away;

    let mut fetches = Vec::new();
    for m in rep.files.iter_mut().filter(|m| want.contains(&m.name)) {
        let reuse = if m.was.is_some() {
            let rel = m.to[0].path();
            let has = copies.here.iter().filter(|a| plain_file(a, &rel));
            has.map(|a| a.join(&rel)).collect()
        } else {
            held.remove(&m.sum).unwrap_or_default()
        };
        m.url = upstream(env, up, &versions, m, &reuse, &gate)?;
        let mut f = Fetch {
            url: m.url.clone(),
            dest: dir.join(&m.name),
            size: None,
            limit: free,
            expect: Expect::Sha256(unhex(&m.sum)?),
            reuse,
        };
        keep_part(&mut f, &m.sum, &gate, env.stop)?;
        m.fetch = Some(fetches.len());
        fetches.push(f);
    }
    Ok((rep, fetches))
}

/// A part goes on from the network alone, without a look at the copies at hand. So they are read
/// here, and the part goes only once one of them is good: a large file whose copies are all bad
/// has to get on from run to run.
fn keep_part(f: &mut Fetch, sum: &str, gate: &Gate, stop: &dyn Fn() -> bool) -> Result<()> {
    if !f.url.is_empty() && f.part().exists() {
        let mut good = None;
        for p in &f.reuse {
            if holds_shared(p, sum, gate, stop)? {
                good = Some(p.clone());
                break;
            }
        }
        f.reuse = good.into_iter().collect();
    }
    if f.url.is_empty() || !f.reuse.is_empty() {
        remove_any(&f.sidecar())?;
        remove_any(&f.part())?;
    }
    Ok(())
}

/// Adds the personal archives that rotted or were lost to `rep`, each with its newest record. One
/// that was written since the check, or whose record was, is left for the next.
fn plan_personal(env: &Env, archive: &Path, st: &State, free: u64, rep: &mut Repair) -> Result<()> {
    let bad: Vec<&Finding> = st.bad.iter().filter(|f| f.restorable()).collect();
    if bad.is_empty() {
        return Ok(());
    }
    let book = Book::new(env.paths, env.drive);
    let mut known = book.load()?;
    for f in bad {
        let rel = f.at.path();
        let Some(record) = known.remove(&rel).and_then(|mut r| r.pop()) else {
            rep.left
                .insert(f.at.clone(), "nothing says what it was".into());
            continue;
        };
        if holds(&archive.join(&rel), &record.sha256, env.stop)? {
            rep.good.insert(f.at.clone());
            continue;
        }
        let lost = f.kind == Kind::Missing;
        if !book.untouched(&rel, &record, lost) {
            rep.left.insert(f.at.clone(), WRITTEN.into());
            continue;
        }
        let name = own_name(&record.sha256, &rel);
        // It stands beside the damaged one until the rename.
        if record.stat.size > free && !archive.join(DIR).join(&name).exists() {
            let why = format!(
                "a copy of it needs {}, and {} is free",
                gb(record.stat.size),
                gb(free)
            );
            rep.left.insert(f.at.clone(), why);
            continue;
        }
        rep.files.push(Mend {
            sum: record.sha256.clone(),
            name,
            to: vec![f.at.clone()],
            was: Some(Was { record, lost }),
            fetch: None,
            url: String::new(),
        });
    }
    Ok(())
}

/// The files on the primary and the mounted `copies` that are listed with one of the hashes in
/// `want`, but for the `bad` ones.
fn candidates(
    archive: &Path,
    copies: &[PathBuf],
    bad: &[String],
    want: &HashSet<String>,
) -> HashMap<String, Vec<PathBuf>> {
    let mut sets = set_dirs(&archive.join("public"));
    sets.push(archive.join(KIT_INPUTS));
    for a in copies {
        sets.extend(set_dirs(&a.join("public")));
    }
    // A version that links a damaged file has the same damage, whether it was read yet or not.
    let inode = |f: &std::fs::File| platform::link_id(f).ok().flatten();
    let inodes: HashSet<(u64, u64)> = bad
        .iter()
        .filter_map(|p| inode(&platform::open_beneath(archive, p).ok()?))
        .collect();
    let paths: HashSet<PathBuf> = bad.iter().map(|p| archive.join(p)).collect();
    let mut held: HashMap<String, Vec<PathBuf>> = HashMap::new();
    for (sum, path) in holders(&sets, want) {
        let bad = paths.contains(&path)
            || platform::open_regular(&path)
                .is_ok_and(|f| inode(&f).is_some_and(|id| inodes.contains(&id)));
        if !bad {
            held.entry(sum).or_default().push(path);
        }
    }
    held
}

/// Where upstream may have the file, or empty: for a file of a set what its SET.toml says, for a
/// side file (a signature, a sums file) what the source resolves to now. That takes requests, so
/// not while a copy at hand is good; side files are small enough to read one twice.
fn upstream(
    env: &Env,
    up: &Upstream,
    versions: &BTreeMap<(&str, &str), Option<Version>>,
    m: &Mend,
    reuse: &[PathBuf],
    gate: &Gate,
) -> Result<String> {
    for at in &m.to {
        let version = versions.get(&(at.unit.as_str(), at.version.as_str()));
        let Some(set) = version.and_then(|v| v.as_ref()?.set.as_ref()) else {
            continue;
        };
        let entry = set
            .entries
            .iter()
            .find(|e| at.rel.split_once('/') == Some((e.source.as_str(), e.name.as_str())));
        let url = if let Some(e) = entry {
            Some(e.url.clone())
        } else {
            for p in reuse {
                if holds_shared(p, &m.sum, gate, env.stop)? {
                    return Ok(String::new());
                }
            }
            (up.side)(&at.unit, &at.rel)?
        };
        if let Some(url) = url.filter(|u| (up.allowed)(u)) {
            return Ok(url);
        }
    }
    Ok(String::new())
}

impl Mend {
    fn not_had(&self, job: &str, away: &[String]) -> String {
        let mut why = String::from("no good copy on a mounted drive");
        if !self.url.is_empty() {
            let _ = write!(
                why,
                ", and {} did not give the recorded bytes (preserver queue log {job})",
                self.url
            );
        }
        if !away.is_empty() {
            let _ = write!(why, "; copies not at hand: {}", away.join(", "));
        }
        why
    }

    /// Renames the staged file over every damaged one it is for. A place it could not take is
    /// added to `left`, the others to `placed`. The error is a stop.
    fn place(
        &self,
        env: &Env,
        dir: &Path,
        book: &Book,
        placed: &mut BTreeSet<Pos>,
        left: &mut BTreeMap<Pos, String>,
    ) -> Result<()> {
        let (archive, stop) = (&env.paths.archive(), env.stop);
        let dest = dir.join(&self.name);
        if let Some(was) = &self.was {
            let at = &self.to[0];
            match self.put_back(env, was, at, dir, book) {
                Ok(true) => {
                    placed.insert(at.clone());
                }
                Ok(false) => {
                    left.insert(at.clone(), WRITTEN.into());
                }
                Err(e) if e.is::<Stopped>() => return Err(e),
                Err(e) => {
                    left.insert(at.clone(), format!("it could not be put back: {e:#}"));
                }
            }
            let _ = remove_any(&dest);
            return Ok(());
        }
        if !holds(&dest, &self.sum, stop)? {
            let _ = remove_any(&dest);
            left.extend(self.to.iter().map(|at| (at.clone(), FAILING.into())));
            return Ok(());
        }
        for (i, at) in self.to.iter().enumerate() {
            let last = i + 1 == self.to.len();
            let from = if last {
                dest.clone()
            } else {
                dir.join(format!("{}.{i}", self.sum))
            };
            let put = || -> Result<()> {
                if !last {
                    remove_any(&from)?;
                    // A link is the file just read; a copy has to prove itself.
                    if std::fs::hard_link(&dest, &from).is_err() {
                        anyhow::ensure!(link_or_copy(&dest, &from), "it could not be copied");
                        platform::sync_paths(archive, std::slice::from_ref(&from))?;
                        anyhow::ensure!(
                            holds(&from, &self.sum, stop)?,
                            "its copy did not read back right"
                        );
                    }
                }
                platform::sync_paths(archive, &[from.clone(), dir.to_path_buf()])?;
                let _moving = moving(env)?;
                anyhow::ensure!(
                    plain_dir(&archive.join(&at.unit).join(&at.version))?,
                    "its version is gone"
                );
                let path = at.path();
                let (parent, name) = path.rsplit_once('/').unwrap_or(("", &path));
                std::fs::rename(&from, ensure_dir(archive, parent)?.join(name))?;
                Ok(())
            };
            match put() {
                Ok(()) => {
                    placed.insert(at.clone());
                }
                Err(e) if e.is::<Stopped>() => return Err(e),
                Err(e) => {
                    left.insert(at.clone(), format!("it could not be replaced: {e:#}"));
                }
            }
            // A rename between two links of one file does nothing and leaves both.
            let _ = remove_any(&from);
        }
        Ok(())
    }

    /// Puts the staged personal archive in its place, with the mode a backup gives it and the
    /// recorded mtime, which keeps `preserver copy` from taking it for a new one. `false` when
    /// it was written meanwhile.
    fn put_back(&self, env: &Env, was: &Was, at: &Pos, dir: &Path, book: &Book) -> Result<bool> {
        let dest = dir.join(&self.name);
        // From a copy on the same filesystem it is a link: rot in the one would be in the other.
        if platform::link_id(&platform::open_regular(&dest)?)?.is_some() {
            let own = dir.join(format!("{}.own", self.name));
            remove_any(&own)?;
            let mut tee = Tee::create(&own)?;
            read_back(&dest, &mut tee, env.stop)??;
            tee.finish()?;
            std::fs::rename(&own, &dest)?;
        }
        anyhow::ensure!(holds(&dest, &self.sum, env.stop)?, FAILING);
        // FAT and exFAT have no modes and refuse most.
        if let Err(e) = platform::set_mode(&dest, 0o600) {
            tracing::debug!("mode of {}: {e}", dest.display());
        }
        let f = File::options().write(true).open(&dest)?;
        f.set_modified(was.record.stat.mtime())?;
        f.sync_all()?;
        drop(f);
        // Before the lock the backups publish under: none of them waits for a reader.
        let _moving = moving(env)?;
        book.put_back(&dest, &at.path(), &was.record, was.lost)
    }
}

/// Puts the files the downloads `ok` brought in their places, reads every finding of their units
/// again and notes on those that are left why. The other files' failures do not keep these back.
pub(crate) fn settle(env: &Env, rep: Repair, ok: &[usize], job: &str) -> Result<Outcome> {
    let archive = env.paths.archive();
    let dir = archive.join(DIR);
    let file = StateFile::new(env.paths, env.drive);
    let book = Book::new(env.paths, env.drive);
    let mut left = rep.left;
    let mut placed = rep.good;
    let mut stopped = Ok(());
    for m in &rep.files {
        if m.fetch.is_none_or(|i| ok.contains(&i)) {
            stopped = m.place(env, &dir, &book, &mut placed, &mut left);
            if stopped.is_err() {
                break;
            }
        } else {
            let why = m.not_had(job, &rep.away);
            left.extend(m.to.iter().map(|at| (at.clone(), why.clone())));
        }
    }
    if !(rep.files.is_empty() && placed.is_empty()) {
        // What a killed run replaced may not be on the disk yet either.
        let new: Vec<PathBuf> = placed.iter().map(|at| archive.join(at.path())).collect();
        let mut changed = platform::with_parents(&archive, new.iter().map(PathBuf::as_path));
        if !rep.files.is_empty() {
            changed.push(dir.clone());
        }
        platform::sync_paths(&archive, &changed)?;
        // Not when it still holds the start of a download.
        let _ = std::fs::remove_dir(&dir);
    }
    if stopped.is_err() {
        // Read back before the rename. Left on the list, the next run would fetch them again.
        file.edit(|st| {
            for at in &placed {
                st.apply(Change::File(at.clone(), None));
            }
            Ok(())
        })?;
        stopped?;
    }

    let units: BTreeSet<String> = placed
        .iter()
        .chain(left.keys())
        .map(|at| at.unit.clone())
        .collect();
    let units: Vec<String> = units.into_iter().collect();
    let here = || matches!((env.locate)(env.drive), DriveAt::Mounted(p) if p == env.paths.mnt);
    recheck_placed(env.paths, env.drive, &units, &placed, &here, env.stop)?;

    file.edit(|st| {
        let inputs = st.bad.iter().any(|f| f.at.unit == KIT_INPUTS);
        let kit = st.bad.iter().any(|f| f.at.unit == KIT);
        let mut out = Vec::new();
        for f in &mut st.bad {
            f.tried = if let Some(why) = left.remove(&f.at) {
                why
            } else if placed.contains(&f.at) {
                "it was replaced and is bad again: the drive may be failing".into()
            } else if f.at.unit == KIT && inputs {
                "the kit's inputs in .state/kit have to be good first".into()
            } else {
                // Nothing a repair can do, or found while this one ran.
                continue;
            };
            out.push(format!("{}: {}", f.at.path(), f.tried));
        }
        Ok(Outcome {
            left: out,
            kit: kit && !inputs,
        })
    })
}

/// The jobs that mend the findings, and the findings none of them does: one repair for the public
/// sets' versions, the kit and the personal archives, and the mirror job of each repo tree whose source is enabled.
pub(super) fn jobs(cat: &Catalog, bad: &[Finding]) -> (Vec<JobKind>, Vec<Finding>) {
    let mut repair = false;
    let mut trees = BTreeSet::new();
    let mut rest = Vec::new();
    for f in bad {
        let tree = f.at.unit.strip_prefix("public/");
        let tree = tree.and_then(|t| t.split_once('/'));
        if f.mendable() || f.restorable() || f.at.unit == KIT {
            repair = true;
        } else if let (true, Some(t)) = (f.payload() && wanted(cat, false, &f.at.unit), tree) {
            trees.insert(t);
        } else {
            rest.push(f.clone());
        }
    }
    let mirrors = trees.into_iter().map(|(set, source)| JobKind::Mirror {
        set: set.into(),
        source: source.into(),
    });
    let jobs = repair.then_some(JobKind::Repair);
    (jobs.into_iter().chain(mirrors).collect(), rest)
}

/// Mounts the primary and the copies and queues the jobs that mend what is found now.
pub(crate) fn enqueue(paths: &Paths, cfg: &Config, tidy: bool) -> Result<Vec<String>> {
    let bad = StateFile::new(paths, &cfg.primary_uuid).load()?.bad;
    let (jobs, _) = jobs(&Catalog::embedded()?, &bad);
    if jobs.is_empty() {
        return Ok(Vec::new());
    }
    actions::mount(&cfg.primary_uuid);
    actions::mount_copies(paths);
    let store = Store::new(paths.queue.clone());
    jobs.iter()
        .map(|kind| store.enqueue(kind, &cfg.primary_uuid, 0, tidy))
        .collect()
}

/// `preserver verify --repair`: queues the jobs that mend what is found for the daemon or runs
/// them here. What they cannot mend is printed with what a person can do.
pub(crate) fn cli(paths: &mut Paths, cfg: &Config, foreground: bool) -> Result<()> {
    let file = StateFile::new(paths, &cfg.primary_uuid);
    let bad = file.load()?.bad;
    if bad.is_empty() {
        println!("no findings to repair; 'preserver verify' looks for damage");
        return Ok(());
    }
    let cat = Catalog::embedded()?;
    let wanted = &|unit: &str| wanted(&cat, !cfg.models.is_empty(), unit);
    let (jobs, rest) = jobs(&cat, &bad);
    if !rest.is_empty() {
        let help = Help { wanted, paths };
        print!("Not for --repair:\n{}", findings(&help, &rest));
    }
    if jobs.is_empty() {
        return fail_on(&bad);
    }
    let store = Store::new(paths.queue.clone());
    let queued = actions::handoff(paths, "queue", foreground, |tidy| enqueue(paths, cfg, tidy))?;
    let Some((_lock, ids)) = queued else {
        return handed_over(foreground);
    };
    let ran = public::run_here(paths, cfg, &store, &ids);
    let bad = file.load()?.bad;
    print!("{}", findings(&Help { wanted, paths }, &bad));
    ran?;
    fail_on(&bad)
}
