//! Verioned sets: `<set>/.staging/<plan16>/` fills up, and becomes `<set>/<date>/` in one
//! rename once every file in it has verified. Files a new version shares with the previous
//! one are hard links, so keeping several versions costs only what changed. A file whose
//! published sha256 matches a file of any visible version on the drive (this set first, then
//! the others) is linked from there and read back before it counts, and a partial download in
//! an older stage moves into the new one when it was fetched against the same hash.

use crate::catalog::{Kind, Resolve, Set, Source};
use crate::copy::exec::plain_file;
use crate::gate::Gate;
use crate::mirror::generation::{put, valid_path};
use crate::net::download::{Expect, Fetch, part_expect};
use crate::platform;
use crate::queue::{Stopped, bad};
use crate::resolve::{HF_BASE, Item, hex, url_base};
use crate::verify::{SIDE_LIMIT, Verifier, side};
use anyhow::{Context, Result, bail};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

/// One file of a set version. The layout of a version's `SET.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct PlanEntry {
    pub source: String,
    pub name: String,
    pub url: String,
    pub version: String,
    pub sha256: String,
    pub verify: String,
}

impl PlanEntry {
    fn new(source: &str, it: &Item) -> Self {
        Self {
            source: source.to_string(),
            name: it.name.clone(),
            url: it.url.clone(),
            version: it.version.clone(),
            sha256: it.sha256.clone(),
            verify: String::new(),
        }
    }

    fn same_file(&self, o: &Self) -> bool {
        (
            &self.source,
            &self.name,
            &self.url,
            &self.version,
            &self.sha256,
        ) == (&o.source, &o.name, &o.url, &o.version, &o.sha256)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct SetSource {
    pub name: String,
    pub kind: String,
    pub url: String,
    pub version: String,
    pub license: String,
    pub verify: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct SetFile {
    pub set: String,
    pub title: String,
    pub version: String,
    pub fetched: String,
    pub plan: String,
    /// Set on a copy that holds only some of the sources (`preserver copy`).
    #[serde(skip_serializing_if = "String::is_empty")]
    pub variant: String,
    pub bytes: u64,
    #[serde(rename = "source")]
    pub sources: Vec<SetSource>,
    #[serde(rename = "entry")]
    pub entries: Vec<PlanEntry>,
}

/// The identity of a resolved set: what would be fetched, sorted by source and name. A set
/// whose newest version has this hash is unchanged.
pub(crate) fn plan_hash(by: &[(&Source, Vec<Item>)]) -> String {
    let mut plan: Vec<PlanEntry> = by
        .iter()
        .flat_map(|(s, items)| items.iter().map(|it| PlanEntry::new(&s.name, it)))
        .collect();
    plan.sort_by_cached_key(|e| format!("{}/{}", e.source, e.name));
    let mut h = Sha256::new();
    for e in &plan {
        h.update(format!(
            "{}\t{}\t{}\t{}\t{}\n",
            e.source, e.name, e.url, e.version, e.sha256
        ));
    }
    hex(&h.finalize())
}

/// Refuses a path that exists and is not a plain directory, a symlink most of all: the drive
/// is writable by anyone who holds it, and a link must never carry a read, a write or a
/// recursive delete out of the archive. A path that does not exist yet passes.
pub(crate) fn plain_dirs(paths: &[&Path]) -> Result<()> {
    for p in paths {
        match std::fs::symlink_metadata(p) {
            Ok(m) if m.is_dir() => {}
            Ok(_) => bail!("{} is not a plain directory, refusing the set", p.display()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e).with_context(|| p.display().to_string()),
        }
    }
    Ok(())
}

/// The visible versions of a set, newest first.
pub(crate) fn version_dirs(dir: &Path) -> Vec<String> {
    let mut out: Vec<String> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .filter(|e| e.path().join("SET.toml").is_file())
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| !n.starts_with('.'))
        .collect();
    out.sort_by(|a, b| version_key(b).cmp(&version_key(a)));
    out
}

/// A version name as (day, publish of that day): `D` is the first, `D-N` the Nth. As plain
/// strings `D` sorts below `D-2` and `D-10` below `D-9`.
fn version_key(name: &str) -> (&str, u64) {
    match name.rsplit_once('-') {
        Some((day, n))
            if day.len() == 10 && !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) =>
        {
            (day, n.parse().unwrap_or(u64::MAX))
        }
        _ => (name, 1),
    }
}

/// The name for a version published on `day`: one past the highest of that day still on the
/// drive. Never a freed name: one below a surviving `D-N` would sort as the oldest and be
/// pruned as soon as it is published.
fn next_version(dir: &Path, day: &str) -> Result<String> {
    let mut last = 0;
    for e in std::fs::read_dir(dir).with_context(|| dir.display().to_string())? {
        let name = e?.file_name();
        if let Some((d, n)) = name.to_str().map(version_key)
            && d == day
        {
            last = last.max(n);
        }
    }
    Ok(match last {
        0 => day.to_string(),
        n => format!(
            "{day}-{}",
            n.checked_add(1)
                .with_context(|| format!("no version name left for {day} in {}", dir.display()))?
        ),
    })
}

/// The most a metadata file read from a drive may hold; the drive is not trusted.
const META_CAP: u64 = 32 << 20;

/// Reads a metadata file from a drive anyone may have written to: never through a link, never
/// waiting on a FIFO, and never more than `META_CAP` bytes.
pub(crate) fn read_meta(path: &Path) -> std::io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    platform::open_regular(path)?
        .take(META_CAP + 1)
        .read_to_end(&mut buf)?;
    if buf.len() as u64 > META_CAP {
        return Err(std::io::Error::other("file too large"));
    }
    Ok(buf)
}

pub(crate) fn read_set_file(path: &Path) -> SetFile {
    read_meta(path)
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .and_then(|t| toml::from_str(&t).ok())
        .unwrap_or_default()
}

/// `SHA256SUMS` as a map from relative path to hash.
pub(crate) fn read_sums(path: &Path) -> HashMap<String, String> {
    String::from_utf8(read_meta(path).unwrap_or_default())
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.split_once("  "))
        .map(|(h, name)| (name.to_string(), h.to_string()))
        .collect()
}

fn expect(it: &Item) -> Result<Expect> {
    fn bytes<const N: usize>(h: &str) -> Result<[u8; N]> {
        let mut out = [0u8; N];
        if h.len() != 2 * N || !h.is_ascii() {
            bail!("published hash {h:?} is malformed");
        }
        for (i, b) in out.iter_mut().enumerate() {
            *b = u8::from_str_radix(&h[2 * i..2 * i + 2], 16)
                .with_context(|| format!("published hash {h:?} is malformed"))?;
        }
        Ok(out)
    }
    Ok(match (it.sha256.is_empty(), it.sha512.is_empty()) {
        (true, true) => Expect::None,
        (false, true) => Expect::Sha256(bytes(&it.sha256)?),
        (true, false) => Expect::Sha512(bytes(&it.sha512)?),
        (false, false) => Expect::Both(bytes(&it.sha256)?, bytes(&it.sha512)?),
    })
}

/// A hard link, or a copy where the filesystem has none (FAT, exFAT). The copy is renamed
/// into place, so a file under its final name is always whole.
pub(crate) fn link_or_copy(from: &Path, to: &Path) -> bool {
    if std::fs::hard_link(from, to).is_ok() {
        return true;
    }
    let mut tmp = to.as_os_str().to_owned();
    tmp.push(".copying");
    let tmp = PathBuf::from(tmp);
    let ok = std::fs::copy(from, &tmp).is_ok() && std::fs::rename(&tmp, to).is_ok();
    if !ok {
        let _ = std::fs::remove_file(&tmp);
    }
    ok
}

struct Slot {
    source: usize,
    item: Item,
    rel: String,
    /// The verdict and sha256 carried over with a file linked from the previous version.
    linked: Option<(String, String)>,
}

/// A set version being built.
pub(crate) struct Staged {
    pub(super) set: Set,
    /// The sources that resolved, in catalog order; `Slot::source` indexes it.
    sources: Vec<Source>,
    dir: PathBuf,
    stage: PathBuf,
    plan: String,
    slots: Vec<Slot>,
    /// The previous version's sha256 of each side file whose bytes came from it.
    side_sums: HashMap<String, String>,
}

pub(crate) enum Prepared {
    /// The newest version already is this plan.
    Unchanged(String),
    Staged(Box<Staged>, Vec<Fetch>),
}

/// Deletes the stages of older plans and pruned versions a crash left; `stage_root` has been
/// checked to be a plain directory.
pub(crate) fn clear_other_stages(stage_root: &Path, keep: &str) {
    for e in std::fs::read_dir(stage_root)
        .into_iter()
        .flatten()
        .flatten()
    {
        if e.file_name().to_str() != Some(keep) {
            let _ = std::fs::remove_dir_all(e.path());
        }
    }
}

/// The directories of the sets under `public`, by name.
pub(crate) fn set_dirs(public: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = std::fs::read_dir(public)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .filter(|e| !e.file_name().to_string_lossy().starts_with('.'))
        .map(|e| e.path())
        .collect();
    out.sort();
    out
}

/// The files of the visible versions of `sets` whose `SHA256SUMS` hash is in `want`, with that
/// hash: set by set, newest version first. The sums file is drive data, so a hit is only a
/// candidate that `Downloader` reads back before using it. In-place mirror trees have no
/// `SET.toml` and are never scanned.
pub(crate) fn holders<'a>(
    sets: &'a [PathBuf],
    want: &'a HashSet<String>,
) -> impl Iterator<Item = (String, PathBuf)> + 'a {
    let versions = sets
        .iter()
        .flat_map(|s| version_dirs(s).into_iter().map(move |v| s.join(v)));
    versions.flat_map(move |vd| {
        let mut sums: Vec<(String, String)> =
            read_sums(&vd.join("SHA256SUMS")).into_iter().collect();
        sums.sort();
        sums.into_iter().filter_map(move |(rel, h)| {
            let h = h.to_ascii_lowercase();
            (want.contains(&h) && valid_path(&rel) && plain_file(&vd, &rel))
                .then(|| (h, vd.join(&rel)))
        })
    })
}

/// One holder of each hash in `want`: this set's versions first, then the other sets'.
fn reuse_index(dir: &Path, want: &HashSet<String>) -> HashMap<String, PathBuf> {
    let mut sets = vec![dir.to_path_buf()];
    if let Some(public) = dir.parent() {
        sets.extend(set_dirs(public).into_iter().filter(|p| p != dir));
    }
    let mut out = HashMap::new();
    for (h, path) in holders(&sets, want) {
        out.entry(h).or_insert(path);
        if out.len() == want.len() {
            break;
        }
    }
    out
}

/// Partial downloads in the stages of older plans whose sidecar records an expected hash, by
/// that hash: `(part, sidecar, offset)`, the one with the most bytes checkpointed when several
/// stages hold the same file.
fn old_partials(stage_root: &Path, keep: &str) -> HashMap<String, (PathBuf, PathBuf, u64)> {
    let mut out = HashMap::new();
    for e in std::fs::read_dir(stage_root)
        .into_iter()
        .flatten()
        .flatten()
    {
        if e.file_name().to_str() == Some(keep) || !e.file_type().is_ok_and(|t| t.is_dir()) {
            continue;
        }
        let stage = e.path();
        let mut files = Vec::new();
        let _ = regular_files(&stage, "", &mut files);
        files.sort();
        for (rel, _) in files {
            let Some(base) = rel.strip_suffix(".part.json") else {
                continue;
            };
            let (side, part) = (stage.join(&rel), stage.join(format!("{base}.part")));
            if let Some((tag, offset)) = part_expect(&side)
                && std::fs::symlink_metadata(&part).is_ok_and(|m| m.is_file())
                && out.get(&tag).is_none_or(|(_, _, o)| *o < offset)
            {
                out.insert(tag, (part, side, offset));
            }
        }
    }
    out
}

/// `verify::side` for a path relative to a version.
pub(super) fn side_rel(rel: &str, url: &str) -> String {
    let dir = rel.rsplit_once('/').map_or("", |(dir, _)| dir);
    format!("{dir}/{}", url_base(url))
}

/// Sets up the staging directory for the resolved set: links what the previous version
/// already has and lists the downloads for the rest, signatures and sums files included.
/// A file another visible version holds under the same published sha256 becomes the fetch's
/// `reuse` candidate, and a partial from an older plan moves along when its expected hash
/// matches; the older stages are deleted only after that.
/// `room` is what the set may still take: the size limit of a body nobody announced.
#[expect(
    clippy::too_many_lines,
    reason = "one pass over the plan: carry, reuse or fetch"
)]
pub(crate) fn prepare(
    set: &Set,
    dir: &Path,
    by: &[(&Source, Vec<Item>)],
    room: u64,
) -> Result<Prepared> {
    let plan = plan_hash(by);
    let have = version_dirs(dir);
    let mut prior = SetFile::default();
    let mut prior_dir = PathBuf::new();
    let mut prior_sums = HashMap::new();
    if let Some(newest) = have.first() {
        prior_dir = dir.join(newest);
        prior = read_set_file(&prior_dir.join("SET.toml"));
        prior_sums = read_sums(&prior_dir.join("SHA256SUMS"));
        // A file deleted from the version (the kit drops an input that no longer matches its
        // SHA256SUMS) makes the same plan fetch it again, a side file (a `.proof`, a sums
        // file) as much as an entry: the version's SHA256SUMS lists both.
        let whole = || {
            prior
                .entries
                .iter()
                .map(|e| format!("{}/{}", e.source, e.name))
                .chain(prior_sums.keys().cloned())
                .all(|rel| plain_file(&prior_dir, &rel))
        };
        if prior.plan == plan && whole() {
            return Ok(Prepared::Unchanged(newest.clone()));
        }
    }
    let stage_root = dir.join(".staging");
    let stage = stage_root.join(&plan[..16]);
    plain_dirs(&[dir, &stage_root, &stage])?;
    std::fs::create_dir_all(&stage).with_context(|| stage.display().to_string())?;

    let want: HashSet<String> = by
        .iter()
        .flat_map(|(_, items)| items)
        .filter(|it| !it.sha256.is_empty())
        .map(|it| it.sha256.to_ascii_lowercase())
        .collect();
    let mut index = None;
    let mut partials = old_partials(&stage_root, &plan[..16]);
    let mut slots = Vec::new();
    let mut fetches: Vec<Fetch> = Vec::new();
    let mut side_links = Vec::new();
    for (si, (src, items)) in by.iter().enumerate() {
        plain_dirs(&[&stage.join(&src.name)])?;
        if !have.is_empty() {
            plain_dirs(&[&prior_dir.join(&src.name)])?;
        }
        std::fs::create_dir_all(stage.join(&src.name))?;
        for it in items {
            let rel = format!("{}/{}", src.name, it.name);
            let dst = stage.join(&src.name).join(&it.name);
            let sides: Vec<&String> = [&it.sig_url, &it.sums_url, &it.sums_sig_url]
                .into_iter()
                .flatten()
                .collect();
            let entry = PlanEntry::new(&src.name, it);
            let prior_main = prior_dir.join(&src.name).join(&it.name);
            // A file whose side file is gone from the version is not carried: fetched again
            // (or adopted from the version by its hash), it is verified with fresh side files.
            let sides_there = sides.iter().all(|url| {
                std::fs::symlink_metadata(side(&prior_main, url)).is_ok_and(|m| m.is_file())
            });
            let carried = prior
                .entries
                .iter()
                .find(|p| p.same_file(&entry))
                .zip(prior_sums.get(&rel))
                .filter(|_| sides_there)
                .filter(|_| {
                    if dst.exists() {
                        // Linked by an earlier attempt. Any bytes pass for a page taken as
                        // served, so rot in the previous version's would get a fresh line in
                        // SHA256SUMS. Every other file is verified, and rot is refused.
                        it.as_served && same_bytes(&prior_main, &dst)
                    } else {
                        link_or_copy(&prior_main, &dst)
                    }
                })
                .map(|(p, sum)| (p.verify.clone(), sum.clone()));
            if carried.is_some() {
                side_links.extend(sides.iter().map(|url| side_rel(&rel, url)));
            } else {
                let fetch_main = !dst.exists();
                if fetch_main {
                    let reuse = (!it.sha256.is_empty())
                        .then(|| {
                            index
                                .get_or_insert_with(|| reuse_index(dir, &want))
                                .get(&it.sha256.to_ascii_lowercase())
                                .cloned()
                        })
                        .flatten()
                        .into_iter()
                        .collect::<Vec<_>>();
                    let f = Fetch {
                        url: it.url.clone(),
                        dest: dst.clone(),
                        size: it.size,
                        limit: room,
                        expect: expect(it).with_context(|| rel.clone())?,
                        reuse,
                    };
                    // The part goes first: a crash between the two leaves a part with no
                    // sidecar, which restarts from zero, never a sidecar over other bytes.
                    let tag = f.expect.tag();
                    if f.reuse.is_empty()
                        && !tag.is_empty()
                        && !f.part().exists()
                        && let Some((part, side, _)) = partials.remove(&tag)
                        && std::fs::rename(&part, f.part()).is_ok()
                    {
                        let _ = std::fs::rename(&side, f.sidecar());
                    }
                    fetches.push(f);
                }
                // A file fetched again brings fresh side files: a re-signed .sig is what ends
                // a hold in `queue/bad.rs`, and it must not be checked against the stale one.
                for url in sides {
                    let beside = side(&dst, url);
                    if fetches.iter().any(|f| f.dest == beside) {
                        continue;
                    }
                    if fetch_main {
                        match std::fs::remove_file(&beside) {
                            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                                return Err(e).with_context(|| beside.display().to_string());
                            }
                            _ => {}
                        }
                    } else if beside.exists() {
                        side_links.push(side_rel(&rel, url));
                        continue;
                    }
                    fetches.push(Fetch {
                        url: url.clone(),
                        dest: beside,
                        size: None,
                        limit: SIDE_LIMIT,
                        expect: Expect::None,
                        reuse: Vec::new(),
                    });
                }
            }
            slots.push(Slot {
                source: si,
                item: it.clone(),
                rel,
                linked: carried,
            });
        }
    }
    // A carried file's signature and sums files come along, unless a changed file shares
    // the path: that one needs the current sums file, not the previous version's.
    // Its line in SHA256SUMS comes along too: hashed again, a side file that rotted in the
    // previous version would get a matching line in the new one. One an earlier attempt left
    // in the stage may be a fresh download, so only the previous version's bytes keep its line.
    side_links.sort();
    side_links.dedup();
    let mut side_sums = HashMap::new();
    for rel in side_links {
        let (from, to) = (prior_dir.join(&rel), stage.join(&rel));
        if have.is_empty() || !from.is_file() || fetches.iter().any(|f| f.dest == to) {
            continue;
        }
        let same = if to.exists() {
            same_bytes(&from, &to)
        } else {
            link_or_copy(&from, &to)
        };
        if same && let Some(sum) = prior_sums.get(&rel) {
            side_sums.insert(rel, sum.clone());
        }
    }
    clear_other_stages(&stage_root, &plan[..16]);
    let staged = Staged {
        set: set.clone(),
        sources: by.iter().map(|(s, _)| (*s).clone()).collect(),
        dir: dir.to_path_buf(),
        stage,
        plan,
        slots,
        side_sums,
    };
    Ok(Prepared::Staged(Box::new(staged), fetches))
}

pub(crate) fn regular_files(dir: &Path, rel: &str, out: &mut Vec<(String, u64)>) -> Result<()> {
    for e in std::fs::read_dir(dir).with_context(|| dir.display().to_string())? {
        let e = e?;
        let name = e.file_name().to_string_lossy().into_owned();
        let rel = if rel.is_empty() {
            name
        } else {
            format!("{rel}/{name}")
        };
        let t = e.file_type()?;
        if t.is_dir() {
            regular_files(&e.path(), &rel, out)?;
        } else if t.is_file() {
            out.push((rel, e.metadata()?.len()));
        }
    }
    Ok(())
}

pub(crate) fn sha256_file(path: &Path) -> Result<String> {
    let mut f = File::open(path).with_context(|| path.display().to_string())?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            return Ok(hex(&h.finalize()));
        }
        h.update(&buf[..n]);
    }
}

fn same_bytes(a: &Path, b: &Path) -> bool {
    matches!((sha256_file(a), sha256_file(b)), (Ok(a), Ok(b)) if a == b)
}

pub(crate) fn write_synced(path: &Path, data: &[u8]) -> Result<()> {
    let mut f = File::create(path).with_context(|| path.display().to_string())?;
    f.write_all(data)?;
    f.sync_all()?;
    Ok(())
}

/// Writes SET.toml and SHA256SUMS over everything in the stage; `known` saves re-hashing.
fn fill_sums(stage: &Path, known: &HashMap<String, String>, sf: &mut SetFile) -> Result<()> {
    let mut files = Vec::new();
    regular_files(stage, "", &mut files)?;
    files.sort();
    let mut lines = String::new();
    for (rel, len) in &files {
        sf.bytes += len;
        let h = match known.get(rel) {
            Some(h) => h.clone(),
            None => sha256_file(&stage.join(rel))?,
        };
        let _ = writeln!(lines, "{h}  {rel}");
    }
    let toml = toml::to_string(sf)?;
    write_synced(&stage.join("SET.toml"), toml.as_bytes())?;
    let _ = writeln!(lines, "{}  SET.toml", hex(&Sha256::digest(toml.as_bytes())));
    write_synced(&stage.join("SHA256SUMS"), lines.as_bytes())
}

impl Staged {
    /// What each crawled source's tree did since the newest version: files it gained or lost,
    /// pages whose bytes changed. Pages are taken as served and new files on first use, so
    /// this is the only sign of an upstream that edits a page to link a new file in place of
    /// an old one. A source the newest version lacks is new, not changed.
    fn crawl_changes(
        &self,
        version: &str,
        now: &[PlanEntry],
        sums: &HashMap<String, String>,
    ) -> Option<String> {
        let prior = self.dir.join(version_dirs(&self.dir).first()?);
        let (was, was_sums) = (
            read_set_file(&prior.join("SET.toml")).entries,
            read_sums(&prior.join("SHA256SUMS")),
        );
        let mut out = Vec::new();
        for src in self
            .sources
            .iter()
            .filter(|s| s.resolve == Some(Resolve::Crawl))
        {
            let names = |es: &[PlanEntry]| -> BTreeSet<String> {
                es.iter()
                    .filter(|e| e.source == src.name)
                    .map(|e| e.name.clone())
                    .collect()
            };
            let (old, new) = (names(&was), names(now));
            if old.is_empty() {
                continue;
            }
            let rel = |n: &String| format!("{}/{n}", src.name);
            let edited = old
                .intersection(&new)
                .filter(|n| was_sums.get(&rel(n)) != sums.get(&rel(n)));
            let parts: Vec<String> = [
                ("added", new.difference(&old).cloned().collect::<Vec<_>>()),
                ("removed", old.difference(&new).cloned().collect()),
                ("edited", edited.cloned().collect()),
            ]
            .into_iter()
            .filter(|(_, names)| !names.is_empty())
            .map(|(what, names)| format!("{what} {}", names.join(", ")))
            .collect();
            if !parts.is_empty() {
                out.push(format!("{}: {}", src.name, parts.join("; ")));
            }
        }
        (!out.is_empty()).then(|| {
            format!(
                "{} {version}: {}. Pages are taken as served and new files on first use; the \
                 older versions keep the previous tree until they are pruned.",
                self.set.name,
                out.join("; ")
            )
        })
    }

    /// Only the plan's files and their side files go public: a crash can leave download
    /// bookkeeping, or an earlier attempt's SET.toml and SHA256SUMS, in the stage.
    fn drop_strays(&self) -> Result<()> {
        let mut wanted = HashSet::new();
        for slot in &self.slots {
            let dst = self.stage.join(&slot.rel);
            let it = &slot.item;
            for url in [&it.sig_url, &it.sums_url, &it.sums_sig_url]
                .into_iter()
                .flatten()
            {
                wanted.insert(side(&dst, url));
            }
            wanted.insert(dst);
        }
        let mut present = Vec::new();
        regular_files(&self.stage, "", &mut present)?;
        for (rel, _) in present {
            let path = self.stage.join(&rel);
            if !wanted.contains(&path) {
                std::fs::remove_file(&path).with_context(|| path.display().to_string())?;
            }
        }
        Ok(())
    }

    /// Verifies every downloaded file and, only if all pass, makes the stage the newest
    /// version; `prune` is the caller's next step. A file that fails is deleted with its
    /// signature and sums files, so the next run fetches them again; the rest of the stage is
    /// kept. Each such file is added to `refused` for the bad-file ledger, unless it was already
    /// gone (a vanished drive is no verdict on the file).
    pub(crate) fn publish(
        self,
        verifier: &Verifier,
        now: Timestamp,
        refused: &mut Vec<bad::Entry>,
    ) -> Result<String> {
        let mut known = self.side_sums.clone();
        let mut entries = Vec::new();
        let mut errs = Vec::new();
        for slot in &self.slots {
            let src = &self.sources[slot.source];
            let mut entry = PlanEntry::new(&src.name, &slot.item);
            let (how, sum) = if let Some(l) = &slot.linked {
                l.clone()
            } else {
                let dst = self.stage.join(&slot.rel);
                match verifier.item(src, &slot.item, &dst) {
                    Ok(v) => v,
                    Err(e) => {
                        let it = &slot.item;
                        let sides = [&it.sig_url, &it.sums_url, &it.sums_sig_url];
                        if std::fs::symlink_metadata(&dst).is_ok() {
                            let mut urls = vec![it.url.clone()];
                            urls.extend(sides.into_iter().flatten().cloned());
                            let tag = expect(it).map(|e| e.tag()).unwrap_or_default();
                            let reason = format!("{e:#}");
                            refused.push(bad::Entry::new(urls, tag, it.size, &reason));
                        }
                        let _ = std::fs::remove_file(&dst);
                        for url in sides.into_iter().flatten() {
                            let _ = std::fs::remove_file(side(&dst, url));
                        }
                        errs.push(format!("{}: {e:#}", slot.rel));
                        continue;
                    }
                }
            };
            entry.verify = how;
            known.insert(slot.rel.clone(), sum);
            entries.push(entry);
        }
        if !errs.is_empty() {
            bail!(errs.join("; "));
        }

        let version = next_version(&self.dir, &now.strftime("%Y-%m-%d").to_string())?;
        let mut sf = SetFile {
            set: self.set.name.clone(),
            title: self.set.title.clone(),
            version: version.clone(),
            fetched: now.strftime("%Y-%m-%dT%H:%M:%SZ").to_string(),
            plan: self.plan.clone(),
            ..SetFile::default()
        };
        let mut seen = Vec::new();
        for slot in &self.slots {
            if seen.contains(&slot.source) {
                continue;
            }
            seen.push(slot.source);
            let src = &self.sources[slot.source];
            let url = match src.kind() {
                Kind::Hf => format!("{HF_BASE}{}", src.repo),
                _ if !src.repo.is_empty() => format!("https://github.com/{}", src.repo),
                _ => src.url.clone(),
            };
            sf.sources.push(SetSource {
                name: src.name.clone(),
                kind: src.kind().as_str().to_string(),
                url,
                version: slot.item.version.clone(),
                license: src.license.clone(),
                verify: entries
                    .iter()
                    .find(|e| e.source == src.name)
                    .map(|e| e.verify.clone())
                    .unwrap_or_default(),
            });
        }
        let changed = self.crawl_changes(&version, &entries, &known);
        sf.entries = entries;
        self.drop_strays()?;
        fill_sums(&self.stage, &known, &mut sf)?;
        // Copies (FAT, exFAT) and directory entries must be on the disk before the previous
        // version, which may hold the only durable copy of a carried file, is pruned.
        platform::sync_fs(&self.stage).with_context(|| self.stage.display().to_string())?;
        let dest = self.dir.join(&version);
        std::fs::rename(&self.stage, &dest).with_context(|| dest.display().to_string())?;
        platform::sync_dir(&self.dir)?;
        if let Some(msg) = changed {
            tracing::warn!("{msg}");
            (verifier.note)(
                false,
                "Crawled pages changed upstream",
                &crate::queue::trunc(&msg, 600),
            );
        }
        Ok(version)
    }
}

/// What a version on its way out is called in `.staging/`; a stage has a hex name.
pub(crate) const PRUNED: &str = "pruned-";

/// The file in `.staging/` that names the version a prune under way must keep.
const PRUNE_NOTE: &str = "prune";

/// Deletes the versions of the set in `dir` that are more than `keep`, but never `newest`, the one
/// just published, even when a clock set back makes it sort below the others. Each is renamed into
/// `.staging/` first, so a half-deleted version is never visible, and behind the `gate`, or a
/// verify run could have a file of it open. What goes wrong here is no failure of the new version;
/// the error is a stop while it waited, with nothing renamed.
pub(super) fn prune(
    dir: &Path,
    keep: usize,
    newest: &str,
    gate: &Gate,
    stop: &dyn Fn() -> bool,
) -> Result<(), Stopped> {
    let staging = dir.join(".staging");
    let others = version_dirs(dir).into_iter().filter(|v| v != newest);
    let old: Vec<String> = others.skip(keep.saturating_sub(1)).collect();
    let note = staging.join(PRUNE_NOTE);
    if !old.is_empty() {
        if let Err(e) = put(&note, |w| w.write_all(newest.as_bytes())) {
            tracing::warn!("prune {}: {e:#}", dir.display());
        }
        let moving = gate.moving(stop);
        match &moving {
            Ok(Some(_)) => {}
            Ok(None) => return Err(Stopped),
            Err(e) => tracing::warn!("prune {}: {e:#}", dir.display()),
        }
        for v in &old {
            if let Err(e) = std::fs::rename(dir.join(v), staging.join(format!("{PRUNED}{v}"))) {
                tracing::warn!("prune {}: {e}", dir.join(v).display());
            }
        }
    }
    clear_pruned(dir);
    // Also when a rename failed: a note left here would outlive the next version published.
    if let Err(e) = std::fs::remove_file(&note)
        && e.kind() != io::ErrorKind::NotFound
    {
        tracing::warn!("prune {}: {e}", note.display());
    }
    Ok(())
}

/// Does what is left of a prune that was stopped or killed. Without its note nothing says
/// which version is the last one published, since a clock set back makes that one sort below the
/// others, so then only what is already renamed goes.
pub(super) fn finish_prune(
    dir: &Path,
    keep: usize,
    gate: &Gate,
    stop: &dyn Fn() -> bool,
) -> Result<(), Stopped> {
    let note = read_meta(&dir.join(".staging").join(PRUNE_NOTE)).unwrap_or_default();
    if let Some(newest) = version_dirs(dir).iter().find(|v| v.as_bytes() == note) {
        return prune(dir, keep, newest, gate, stop);
    }
    clear_pruned(dir);
    Ok(())
}

/// Deletes the pruned versions in `.staging/`, those an earlier run left there too, once the
/// renames that took them out of sight are flushed. `.staging` has been checked to be a plain
/// directory.
fn clear_pruned(dir: &Path) {
    let staging = dir.join(".staging");
    let gone: Vec<PathBuf> = std::fs::read_dir(&staging)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with(PRUNED))
        .map(|e| e.path())
        .collect();
    if gone.is_empty() {
        return;
    }
    let failed = |p: &Path, e: io::Error| tracing::warn!("prune {}: {e}", p.display());
    if let Err(e) = platform::sync_paths(dir, &[dir.to_path_buf(), staging]) {
        return failed(dir, e);
    }
    for p in gone {
        if let Err(e) = std::fs::remove_dir_all(&p) {
            failed(&p, e);
        }
    }
}
