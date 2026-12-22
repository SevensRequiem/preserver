//! `verify/<drive key>/state.json`: where the ring stands, what each unit's records looked
//! like, and every finding. The findings live only here. Each change is a read-modify-write
//! under the `verify-state` lock, which is a leaf: nothing else is locked while it is held.

use super::{KIT, Shape, shape};
use crate::config::DriveId;
use crate::mirror::generation::path_cmp;
use crate::paths::Paths;
use crate::{platform, status};
use anyhow::{Context, Result, ensure};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

const FORMAT: u32 = 1;
/// Past this many a drive is failing, and the list is no longer something to work through.
pub(super) const MAX_FINDINGS: usize = 1000;

/// A place in the ring: a file of one version of a unit. An ordered position, not a file that
/// has to exist, so pruned versions and new ones do not move the cursor. `version` is empty in
/// a unit without versions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Pos {
    pub unit: String,
    pub rel: String,
    pub version: String,
}

impl Pos {
    /// Relative to the archive, as it is shown and as `--accept` takes it.
    pub(super) fn path(&self) -> String {
        [&self.unit, &self.version, &self.rel]
            .into_iter()
            .filter(|p| !p.is_empty())
            .cloned()
            .collect::<Vec<_>>()
            .join("/")
    }
}

impl Ord for Pos {
    fn cmp(&self, o: &Self) -> Ordering {
        self.unit
            .cmp(&o.unit)
            .then_with(|| path_cmp(&self.rel, &o.rel))
            .then_with(|| self.version.cmp(&o.version))
    }
}

impl PartialOrd for Pos {
    fn partial_cmp(&self, o: &Self) -> Option<Ordering> {
        Some(self.cmp(o))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Kind {
    /// The bytes are not the ones recorded.
    Mismatch,
    Missing,
    Unreadable,
    /// A personal archive written since by something that did not record it.
    Changed,
    /// SHA256SUMS or SET.toml, a repo tree's live.tsv or a git mirror's list of packs or refs
    /// is gone or not what it was.
    Record,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Finding {
    /// An empty `rel` is about the unit itself.
    #[serde(flatten)]
    pub at: Pos,
    pub kind: Kind,
    /// The recorded sha256, where there is one.
    pub expect: String,
    /// How long the file is now.
    pub size: Option<u64>,
    /// The sha256 it has now, or what went wrong.
    pub found: String,
    /// Why the last repair could not mend it. Empty before one tried.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tried: String,
}

impl Finding {
    /// A file of a public set's version or of the kit's inputs that fails its version's
    /// SHA256SUMS: any file with the recorded hash mends it. `kit/` is built again instead.
    pub(super) fn mendable(&self) -> bool {
        self.of_one_file() && shape(&self.at.unit) == Shape::Versioned && self.at.unit != KIT
    }

    /// A file of a repo tree that is not what the repository's metadata says: the source's mirror
    /// job fetches it again.
    pub(super) fn payload(&self) -> bool {
        self.of_one_file() && shape(&self.at.unit) == Shape::Repo
    }

    /// A personal archive that rotted or was lost: the bytes of its newest record mend it, if a
    /// copy has them. A rotted one without a hash is the file a backup did not get to replace,
    /// and the newest record was never its.
    pub(super) fn restorable(&self) -> bool {
        self.of_one_file()
            && shape(&self.at.unit) == Shape::Personal
            && (self.kind != Kind::Mismatch || !self.expect.is_empty())
    }

    fn of_one_file(&self) -> bool {
        !self.at.rel.is_empty()
            && matches!(self.kind, Kind::Mismatch | Kind::Missing | Kind::Unreadable)
    }

    /// Found while listing the unit, before any of its files is read.
    fn of_listing(&self) -> bool {
        self.at.rel.is_empty() || self.kind == Kind::Record && self.at.rel != "SET.toml"
    }
}

/// A run that has not come round yet: from `start` to the end, then from the top to `start`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Round {
    pub start: Option<Pos>,
    pub wrapped: bool,
    /// Every byte read, listed findings and second looks too.
    pub read: u64,
    /// The length of the files the cursor passed, each counted once. A stop inside a file adds
    /// nothing, so a run stopped over and over still gets through its budget.
    #[serde(default)]
    pub done: u64,
    /// Where a rotating run ends, `None` for one that goes all the way round.
    #[serde(default)]
    pub budget: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Record {
    /// Which publish the list is from (`fetched` of SET.toml): a version deleted by hand and
    /// published again on the same day gets the same name. Empty when SET.toml did not match
    /// the list. For a repo tree it is live.tsv's header line, which names the generation.
    #[serde(default)]
    pub key: String,
    pub sha256: String,
}

impl Record {
    /// Whether `new`, just read, is this list unchanged or the list of another publish.
    pub(super) fn allows(&self, new: &Record) -> bool {
        self.sha256 == new.sha256
            || !(self.key.is_empty() || new.key.is_empty() || self.key == new.key)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct State {
    v: u32,
    /// The last file checked, by any run: each goes on where the one before ended, so nothing
    /// between two places it stood at was passed over.
    pub cursor: Option<Pos>,
    /// The unfinished runs, by job id.
    pub runs: BTreeMap<String, Round>,
    /// The units seen on the drive, with the last time a run got to the end of each.
    pub units: BTreeMap<String, Option<Timestamp>>,
    /// The units the last run saw that no run has listed. Not in `units`: a tree or mirror known
    /// there is damaged when its list is gone, and one of these may be in its first mirror run.
    #[serde(default)]
    pub unread: BTreeSet<String>,
    /// The SHA256SUMS of each version (`<unit>/<version>`) and the live.tsv of each repo tree
    /// (`<unit>/`) as first seen or accepted.
    pub records: BTreeMap<String, Record>,
    pub bad: Vec<Finding>,
    /// The places in `bad` a notification was raised for. Saved apart from the findings, which
    /// every run makes anew, so that a run killed before it could say so leaves it to the next.
    #[serde(default)]
    pub told: BTreeSet<Pos>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            v: FORMAT,
            cursor: None,
            runs: BTreeMap::new(),
            units: BTreeMap::new(),
            unread: BTreeSet::new(),
            records: BTreeMap::new(),
            bad: Vec::new(),
            told: BTreeSet::new(),
        }
    }
}

/// What listing a unit showed.
#[derive(Debug, Default)]
pub(super) struct Listing {
    /// `None` when the versions could not be listed: nothing known about them is dropped.
    pub versions: Option<Vec<String>>,
    pub records: Vec<(String, Record)>,
    pub found: Vec<Finding>,
}

#[derive(Debug)]
pub(super) enum Change {
    Listed(String, Listing),
    /// A unit that is gone and no longer wanted.
    Forget(String),
    /// The verdict on one file, `None` for a good one.
    File(Pos, Option<Finding>),
    /// A run got to the end of this unit.
    Checked(String, Timestamp),
}

impl Change {
    pub(super) fn unit(&self) -> &str {
        match self {
            Self::Listed(unit, _) | Self::Forget(unit) | Self::Checked(unit, _) => unit,
            Self::File(at, _) => &at.unit,
        }
    }
}

fn version_of<'a>(record: &'a str, unit: &str) -> Option<&'a str> {
    record
        .rsplit_once('/')
        .and_then(|(u, v)| (u == unit).then_some(v))
}

impl State {
    pub(super) fn forget(&mut self, unit: &str) {
        self.units.remove(unit);
        self.unread.remove(unit);
        self.records.retain(|id, _| version_of(id, unit).is_none());
        self.bad.retain(|f| f.at.unit != unit);
    }

    pub(super) fn apply(&mut self, change: Change) {
        match change {
            Change::Listed(unit, mut l) => {
                // A list accepted since it was read (`--accept` beside a `recheck`) is the
                // record now.
                l.found.retain(|f| {
                    let id = format!("{}/{}", f.at.unit, f.at.version);
                    let now = self.records.get(&id);
                    f.kind != Kind::Record || now.is_none_or(|r| r.sha256 != f.found)
                });
                let gone = |v: &str| {
                    l.versions
                        .as_ref()
                        .is_some_and(|vs| !vs.iter().any(|have| have == v))
                };
                self.records
                    .retain(|id, _| version_of(id, &unit).is_none_or(|v| !gone(v)));
                self.bad
                    .retain(|f| f.at.unit != unit || !(f.of_listing() || gone(&f.at.version)));
                // One finding for a path: what a file was before its list went bad is settled.
                self.bad.retain(|f| !l.found.iter().any(|n| n.at == f.at));
                self.bad.extend(l.found);
                for (id, r) in l.records {
                    match self.records.get(&id) {
                        // One another process wrote meanwhile (`--accept`) stays, and a key is
                        // not lost to a SET.toml damaged since.
                        Some(have) if r.key.is_empty() || !have.allows(&r) => {}
                        _ => {
                            self.records.insert(id, r);
                        }
                    }
                }
                self.unread.remove(&unit);
                self.units.entry(unit).or_insert(None);
            }
            Change::Forget(unit) => self.forget(&unit),
            Change::File(at, mut found) => {
                // The same damage seen again: what a repair said of it still holds.
                if let Some(new) = &mut found
                    && let Some(old) = self.bad.iter_mut().find(|f| f.at == at)
                    && (old.kind, &old.expect) == (new.kind, &new.expect)
                {
                    new.tried = std::mem::take(&mut old.tried);
                }
                self.bad.retain(|f| f.at != at);
                self.bad.extend(found);
            }
            Change::Checked(unit, when) => {
                self.units.insert(unit, Some(when));
            }
        }
    }
}

/// One drive's state file and its lock.
pub(super) struct StateFile {
    path: PathBuf,
    lock: PathBuf,
}

impl StateFile {
    pub(super) fn new(paths: &Paths, drive: &DriveId) -> Self {
        Self {
            path: paths.verify.join(drive.key()).join("state.json"),
            lock: paths.lock_file("verify-state"),
        }
    }

    /// An absent file is a drive never checked. One that cannot be read is an error, never a
    /// fresh start: that would silence every finding and take rotted records as the baseline.
    pub(super) fn load(&self) -> Result<State> {
        let ctx = || self.path.display().to_string();
        let data = match std::fs::read(&self.path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(State::default()),
            r => r.with_context(ctx)?,
        };
        let st: State = serde_json::from_slice(&data).with_context(ctx)?;
        ensure!(
            st.v == FORMAT,
            "{}: written by another version of preserver (format {})",
            ctx(),
            st.v
        );
        Ok(st)
    }

    /// Changes the state on disk; nothing is written when `f` fails.
    pub(super) fn edit<R>(&self, f: impl FnOnce(&mut State) -> Result<R>) -> Result<R> {
        let _lock = status::lock(&self.lock)?;
        let mut st = self.load()?;
        let out = f(&mut st)?;
        // One that healed is news when it goes bad again.
        if !st.told.is_empty() {
            let bad: BTreeSet<&Pos> = st.bad.iter().map(|f| &f.at).collect();
            st.told.retain(|p| bad.contains(p));
        }
        save(&self.path, &serde_json::to_vec(&st)?)
            .with_context(|| self.path.display().to_string())?;
        Ok(out)
    }
}

/// Unlike `platform::write_private`, durable: a crash leaves the old file or the new one.
pub(super) fn save(path: &Path, data: &[u8]) -> io::Result<()> {
    let dir = path.parent().unwrap_or(Path::new("."));
    platform::private_dir_all(dir)?;
    let tmp = path.with_extension("json.tmp");
    let mut f = platform::private_file(&tmp)?;
    f.write_all(data)?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)?;
    platform::sync_dir(dir)
}
