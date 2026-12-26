//! `preserver copy`: the primary's `preserver/` tree onto another drive or a directory, fitted
//! to the room there (`plan.rs`), written so nothing is visible before it read back right
//! (`exec.rs`), once or on a schedule (`rules.rs`). Copy jobs run in their own daemon lane, so
//! a long copy never holds up downloads.

pub(crate) mod exec;
pub(crate) mod parts;
pub(crate) mod plan;
pub(crate) mod rules;

use crate::actions;
use crate::catalog::Catalog;
use crate::config::{Config, DriveId, USER_MODELS, user_models};
use crate::crypt::{Lock, is_age_file, lock_of, names_clear_keys};
use crate::gate::Gate;
use crate::paths::Paths;
use crate::platform::{self, DriveAt, FsInfo};
use crate::public::versioned::{plain_dirs, read_meta, read_set_file, read_sums, version_dirs};
use crate::public::{gb, index};
use crate::queue::{
    BlockReason, Halt, Job, JobKind, JobState, Lane, Pass, Store, Target, apply_control,
    halt_requested, reset, runnable,
};
use crate::scrub::personal::{Book, Record, Records};
use crate::status::{self, Status};
use anyhow::{Context, Result, anyhow, bail};
use exec::{Ctx, Halted, KitKind, Prog, Vanished};
use jiff::{Timestamp, Zoned};
use plan::{FileEnt, Have, Inputs, KitIn, Limits, Plan, SetIn};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::PoisonError;
use std::sync::atomic::Ordering;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::{Duration, UNIX_EPOCH};

const STATE: &str = ".state/copy.json";
/// Trees that are only added to and replaced on the target, never deleted from it: the personal
/// backups, which `parts::takes` selects from, and `kit-extra/`, a person's own files beside
/// the generated kit and what assembly kept of old kits for them, which goes with `kit`. A
/// target's `kit/` is replaced or deleted only once what was kept of it is there too
/// (`kept_on_target`).
const PERSONAL: [&str; 3] = ["github-repos-personal", parts::LOCAL_TREE, KIT_EXTRA];
const KIT_EXTRA: &str = "kit-extra";
/// One-off copies go before the ones a rule makes.
const ONE_OFF_PRIORITY: u32 = 10;
pub(crate) const RULE_PRIORITY: u32 = 20;

/// `<target>/preserver/.state/copy.json`: marks the tree as a copy's, and remembers what the
/// personal files and the kit were when they were copied.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct State {
    personal: BTreeMap<String, Copied>,
    kit: String,
    last: Option<Timestamp>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Copied {
    size: u64,
    mtime_ns: u64,
    sha256: String,
}

/// Everything the lane needs from the OS, so tests can stand in for drives.
pub(crate) struct Env<'a> {
    /// Where a filesystem is; the lane never mounts one.
    pub drive: &'a (dyn Fn(&DriveId) -> DriveAt + Sync),
    pub fstype: &'a (dyn Fn(&Target, &Path) -> String + Sync),
    pub free: &'a (dyn Fn(&Path) -> io::Result<(u64, u64)> + Sync),
    pub cluster: &'a (dyn Fn(&Path) -> u64 + Sync),
    pub say: &'a (dyn Fn(&str) + Sync),
    /// The kit lock, held while the primary's `kit/` is read (scanned, then copied), so
    /// assembly never swaps it mid-read.
    pub kit_lock: &'a Path,
    /// Passed before a directory a repair may read is renamed on the target.
    pub gate: &'a Gate,
    /// The records of the personal archives on a drive, mounted at the path.
    pub book: &'a (dyn Fn(&DriveId, &Path) -> Book + Sync),
    /// The job a rule makes as it is now.
    pub rule: &'a (dyn Fn(&str) -> Result<JobKind> + Sync),
    /// Where the host keeps its own copy of the locked key.
    pub home: &'a Path,
}

fn real_fstype(target: &Target, root: &Path) -> String {
    if let Target::Drive { id, .. } = target {
        let listed = platform::list_filesystems()
            .ok()
            .and_then(|fs| fs.into_iter().find(|f| platform::id_matches(id, &f.id)))
            .map(|f| f.fstype)
            .filter(|t| !t.is_empty());
        if let Some(t) = listed {
            return t;
        }
    }
    platform::fs_type(root).unwrap_or_else(|_| "other".into())
}

fn with_real_env<T>(paths: &Paths, say: &(dyn Fn(&str) + Sync), f: impl FnOnce(&Env) -> T) -> T {
    f(&Env {
        drive: &platform::locate,
        fstype: &real_fstype,
        free: &platform::disk_free,
        cluster: &|p| platform::block_size(p).unwrap_or(4096),
        say,
        kit_lock: &paths.lock_file("kit"),
        gate: &Gate::new(paths),
        book: &|id, mnt| {
            let mut paths = paths.clone();
            paths.mnt = mnt.to_path_buf();
            Book::new(&paths, id)
        },
        rule: &|id| rule_kind(paths, id),
        home: &paths.personal,
    })
}

/// A drive's mount point, or why a job has to wait for it.
fn mounted(env: &Env, id: &DriveId) -> Result<PathBuf, BlockReason> {
    match (env.drive)(id) {
        DriveAt::Mounted(p) => Ok(p),
        DriveAt::Unmounted => Err(BlockReason::Unmounted),
        DriveAt::Absent => Err(BlockReason::DriveAbsent),
    }
}

/// Where the target's files go, or why it is not there. A drive's subdirectory is created on
/// first use; a plain directory must exist already.
fn target_root(env: &Env, target: &Target, create: bool) -> Result<Result<PathBuf, BlockReason>> {
    match target {
        Target::Drive { id, subdir, .. } => {
            let mnt = match mounted(env, id) {
                Ok(m) => m,
                Err(r) => return Ok(Err(r)),
            };
            if create {
                return exec::ensure_dir(&mnt, subdir).map(Ok);
            }
            Ok(Ok(mnt.join(subdir)))
        }
        Target::Dir { path } if path.is_dir() => Ok(Ok(path.clone())),
        Target::Dir { .. } => Ok(Err(BlockReason::DriveAbsent)),
    }
}

/// Refuses to write into a `preserver/` tree no copy made: the primary itself under another
/// name, or someone's other archive.
pub(crate) fn check_owned(archive: &Path) -> Result<()> {
    let has_entries = std::fs::read_dir(archive).is_ok_and(|mut d| d.next().is_some());
    if has_entries && std::fs::symlink_metadata(archive.join(STATE)).is_err() {
        bail!(
            "{} holds a preserver archive that 'preserver copy' did not make (the primary, or another backup?); refusing to write into it",
            archive.display()
        );
    }
    Ok(())
}

fn mtime_ns(m: &std::fs::Metadata) -> u64 {
    m.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .and_then(|d| u64::try_from(d.as_nanos()).ok())
        .unwrap_or_default()
}

/// Regular files under `dir`, without following links: `(rel, len, mtime_ns)`. With `busy`,
/// files a writer is still busy with (`.tmp`, `.copying`) are left for the next run. No writer
/// of ours stages a file in `kit-extra/` (the copy stages in `exec::PERSONAL_TMP`), so there
/// such a name is a person's file like any other.
pub(crate) fn walk(
    dir: &Path,
    rel: &str,
    busy: bool,
    out: &mut Vec<(String, u64, u64)>,
) -> Result<()> {
    walk_taken(dir, rel, busy, &|_| true, out)
}

/// `walk`, but nothing `take` refuses is looked at.
fn walk_taken(
    dir: &Path,
    rel: &str,
    busy: bool,
    take: &dyn Fn(&str) -> bool,
    out: &mut Vec<(String, u64, u64)>,
) -> Result<()> {
    let entries = match std::fs::read_dir(dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        r => r.with_context(|| dir.display().to_string())?,
    };
    for e in entries {
        let e = e?;
        let Some(name) = e.file_name().to_str().map(str::to_string) else {
            tracing::warn!("{}: skipping a name that is not UTF-8", dir.display());
            continue;
        };
        let rel = if rel.is_empty() {
            name.clone()
        } else {
            format!("{rel}/{name}")
        };
        if !take(&rel) {
            continue;
        }
        let t = e.file_type()?;
        if t.is_dir() {
            walk_taken(&e.path(), &rel, busy, take, out)?;
        } else if t.is_file()
            && !(busy
                && Path::new(&name)
                    .extension()
                    .is_some_and(|x| x == "tmp" || x == "copying"))
        {
            let m = e.metadata()?;
            out.push((rel, m.len(), mtime_ns(&m)));
        }
    }
    Ok(())
}

fn tree_bytes(dir: &Path, lim: &Limits) -> Result<u64> {
    let mut files = Vec::new();
    walk(dir, "", true, &mut files)?;
    Ok(files.iter().map(|(_, len, _)| lim.fp(*len)).sum())
}

/// The kit on the primary, in order. Assembly writes no links, FIFOs or devices, so any there
/// were put by hand and are left out.
fn scan_kit(dir: &Path, rel: &str, out: &mut Vec<(String, KitKind)>) -> Result<()> {
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .with_context(|| dir.display().to_string())?
        .collect::<io::Result<_>>()?;
    entries.sort_by_key(std::fs::DirEntry::file_name);
    for e in entries {
        let Some(name) = e.file_name().to_str().map(str::to_string) else {
            continue;
        };
        let rel = if rel.is_empty() {
            name
        } else {
            format!("{rel}/{name}")
        };
        let t = e.file_type()?;
        if t.is_dir() {
            out.push((rel.clone(), KitKind::Dir));
            scan_kit(&e.path(), &rel, out)?;
        } else if t.is_file() {
            out.push((rel, KitKind::File(e.metadata()?.len())));
        } else {
            tracing::warn!("kit: leaving out {rel}, not a file or a directory");
        }
    }
    Ok(())
}

type KitEntries = Vec<(String, KitKind)>;

/// The primary's kit as the copy takes it: its entries, the mark `State.kit` keeps of them,
/// and what they take on the target.
fn kit_scan(dir: &Path, limits: &Limits) -> Result<(KitEntries, String, u64)> {
    let mut entries = Vec::new();
    scan_kit(dir, "", &mut entries)?;
    let mut h = Sha256::new();
    let mut bytes = 1024;
    for (rel, kind) in &entries {
        let (len, mtime) = match kind {
            KitKind::File(len) => (
                *len,
                std::fs::symlink_metadata(dir.join(rel)).map_or(0, |m| mtime_ns(&m)),
            ),
            KitKind::Dir => (0, 0),
        };
        h.update(format!("{rel}\t{kind:?}\t{len}\t{mtime}\n"));
        bytes += if limits.kit_tar() {
            512 + len.div_ceil(512) * 512
        } else {
            limits.fp(len)
        };
    }
    let mode = if limits.kit_tar() { "tar" } else { "tree" };
    let mark = format!("{}:{mode}", crate::resolve::hex(&h.finalize()));
    Ok((entries, mark, bytes))
}

/// What a run needs beyond the planner's inputs.
struct Scan {
    kit_files: usize,
    personal_meta: HashMap<String, (u64, u64)>,
    haves: HashMap<String, Have>,
    /// Personal files the target cannot hold, with the reason.
    skipped: Vec<(String, String)>,
    /// Named parts of the personal backups the primary has nothing of, with the reason.
    missing: Vec<(String, String)>,
    /// Personal archives are selected and the primary has no key to go with them.
    no_key: bool,
    /// The bytes of each `identity.age` to copy, as they were found locked: these are written, and
    /// the primary's file is not read again.
    keys: HashMap<String, Vec<u8>>,
    /// What is wrong with an `identity.age` on the primary or the target. One on the primary that
    /// no passphrase locks, or that may not replace the target's, is not among the files to copy.
    bad_keys: Vec<String>,
}

/// Reads the primary and the target (`None`: an empty, absent target) into planner inputs.
/// Read-only, so `--dry-run` can call it. The kit lock is held only while the primary's
/// `kit/` is read, and only when the kit is asked for: the rest of the scan may be long (a
/// cold target with big mirrors) or hang (a dead network mount), and assembly waits on it.
/// Without `wait_kit` (a dry run) a held lock leaves the kit out of the plan rather than wait for
/// a copy writing the kit to its target, which may be slow or hung.
#[expect(
    clippy::too_many_lines,
    reason = "one pass over both trees, in plan order"
)]
#[expect(
    clippy::too_many_arguments,
    reason = "the planner's inputs, each from a different place"
)]
fn scan(
    cat: &Catalog,
    src: &Path,
    dst: Option<&Path>,
    sets: &[String],
    free: u64,
    cap: Option<u64>,
    limits: Limits,
    kit_lock: &Path,
    wait_kit: bool,
) -> Result<(Inputs, Scan)> {
    let state: State = dst
        .and_then(|d| read_meta(&d.join(STATE)).ok())
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    let mut skipped = Vec::new();
    let mut other_kept = 0;
    if let Some(d) = dst {
        plain_dirs(&[d, &d.join("public"), &d.join(".state")])?;
    }

    let mut personal = Vec::new();
    let mut personal_kept = 0;
    let mut personal_meta = HashMap::new();
    let some_personal = sets.iter().any(|s| s == parts::ALL || parts::is_part(s));
    if some_personal {
        plain_dirs(&[&src.join(parts::LOCAL_TREE)])?;
    }
    let (spelled, missing) = parts::on_primary(src, sets);
    let missing = missing
        .into_iter()
        .map(|t| (t, "no backups of it on the primary yet".to_string()))
        .collect();
    let (mut archives, mut key) = (false, false);
    let mut bad_keys = Vec::new();
    let mut keys = HashMap::new();
    for tree in PERSONAL {
        let busy = tree != KIT_EXTRA;
        let want = if busy {
            some_personal
        } else {
            sets.iter().any(|s| s == "kit")
        };
        let mut files = Vec::new();
        if want {
            plain_dirs(&[&src.join(tree)])?;
            let take = |rel: &str| !busy || parts::takes(&spelled, rel);
            walk_taken(&src.join(tree), tree, busy, &take, &mut files)?;
        }
        archives |= busy && files.iter().any(|(rel, ..)| parts::is_archive(rel));
        key |= files.iter().any(|(rel, ..)| rel == parts::KEY);
        check_keys(src, dst, &mut files, &mut keys, &mut bad_keys);
        let mut on_target = HashMap::new();
        if let Some(d) = dst {
            plain_dirs(&[&d.join(tree)])?;
            let mut t = Vec::new();
            walk(&d.join(tree), tree, busy, &mut t)?;
            on_target = t.into_iter().map(|(r, len, _)| (r, len)).collect();
        }
        let ents: Vec<FileEnt> = files
            .iter()
            .map(|(rel, len, _)| FileEnt {
                rel: rel.clone(),
                len: *len,
                sha256: String::new(),
            })
            .collect();
        let admitted = limits.admit(&ents, "", &mut skipped);
        for (rel, len, mtime) in &files {
            personal_meta.insert(rel.clone(), (*len, *mtime));
        }
        for f in admitted {
            let (len, mtime) = personal_meta[&f.rel];
            let is_key = parts::is_key(&f.rel);
            let same = if is_key {
                // Compared by its bytes.
                !keys.contains_key(&f.rel)
            } else {
                state
                    .personal
                    .get(&f.rel)
                    .is_some_and(|c| c.size == len && c.mtime_ns == mtime)
                    && on_target.get(&f.rel) == Some(&len)
            };
            if !same {
                let opens = is_key && dst.is_some_and(|d| d.join(&f.rel).exists());
                replaced(&mut on_target, &f.rel, opens);
                personal.push(f);
            }
        }
        // The keys that stay: an earlier copy may have put one in clear there.
        if let Some(d) = dst.filter(|_| want) {
            let mut there: Vec<_> = on_target.keys().filter(|r| parts::is_key(r)).collect();
            there.sort();
            for there in there.into_iter().map(|r| d.join(r)) {
                let open = format!("{} is {UNLOCKED}", there.display());
                // `key_goes` says so of one it keeps.
                if !bad_keys.iter().any(|b| b.starts_with(&open))
                    && let Ok(key) = read_meta(&there)
                    && lock_of(&key) == Lock::Open
                {
                    let (means, which) = match unlocked_means(&key) {
                        Some(means) => (means, "the same key"),
                        None => ("no age X25519 key was found in it", "your key"),
                    };
                    bad_keys.push(format!(
                        "{open}: {means}; replace it with {which} locked by 'age -p', without -a"
                    ));
                }
            }
        }
        personal_kept += on_target.values().map(|l| limits.fp(*l)).sum::<u64>();
    }

    let kit_dir = src.join("kit");
    plain_dirs(&[&kit_dir])?;
    let mut kit_files = 0;
    let kit_have = match dst {
        Some(d) => {
            plain_dirs(&[&d.join("kit")])?;
            let tar = std::fs::symlink_metadata(d.join("kit.tar"))
                .ok()
                .filter(std::fs::Metadata::is_file)
                .map_or(0, |m| limits.fp(m.len()));
            tar + tree_bytes(&d.join("kit"), &limits)?
        }
        None => 0,
    };
    let primary_kit = || -> Result<Result<_, &str>> {
        // Mid-swap `kit/` is missing for a moment: under the lock it never is. Asked to stop
        // at once, `lock_or_stop` tries the lock once.
        let held = if wait_kit {
            Some(status::lock(kit_lock)?)
        } else {
            status::lock_or_stop(kit_lock, &|| true)?
        };
        let Some(_kit) = held else {
            return Ok(Err(
                "being assembled or copied right now; plan again in a moment",
            ));
        };
        Ok(kit_dir
            .is_dir()
            .then(|| kit_scan(&kit_dir, &limits))
            .transpose()?
            .ok_or("not on the primary yet"))
    };
    let kit = if sets.iter().any(|s| s == "kit") {
        Some(primary_kit()?.map_err(str::to_string))
    } else {
        other_kept += kit_have;
        None
    };
    let kit = kit.map(|read| {
        let (entries, kit_mark, bytes) = read?;
        kit_files = entries.len();
        let present = dst.is_some_and(|d| {
            if limits.kit_tar() {
                d.join("kit.tar").is_file()
            } else {
                d.join("kit").is_dir()
            }
        });
        if limits.kit_tar() && limits.max_file.is_some_and(|m| bytes > m) {
            return Err(
                "kit.tar would exceed the FAT32 4 GiB limit; format the target as exFAT".into(),
            );
        }
        Ok(KitIn {
            bytes,
            unchanged: present && state.kit == kit_mark,
            have_bytes: kit_have,
        })
    });

    // The version on the primary says which models it holds, not today's config.toml.
    let models = user_models(Vec::new());
    let mut selected: Vec<_> = cat
        .sets
        .iter()
        .chain([&models])
        .filter(|s| sets.contains(&s.name))
        .collect();
    selected.sort_by_key(|s| s.priority);
    let mut set_ins = Vec::new();
    let mut haves = HashMap::new();
    for set in selected {
        let dir = src.join("public").join(&set.name);
        plain_dirs(&[&dir])?;
        let have = match dst {
            Some(d) => {
                let tdir = d.join("public").join(&set.name);
                plain_dirs(&[&tdir])?;
                version_dirs(&tdir).first().map(|v| {
                    plain_dirs(&[&tdir.join(v)])?;
                    let sf = read_set_file(&tdir.join(v).join("SET.toml"));
                    Ok::<_, anyhow::Error>(Have {
                        version: v.clone(),
                        variant: if sf.variant.is_empty() {
                            "full".into()
                        } else {
                            sf.variant
                        },
                        bytes: tree_bytes(&tdir, &limits)?,
                        sums: read_sums(&tdir.join(v).join("SHA256SUMS")),
                    })
                })
            }
            None => None,
        }
        .transpose()?;
        if let Some(h) = &have {
            haves.insert(set.name.clone(), h.clone());
        }
        let leftover = match (dst, &have) {
            (Some(d), None) => tree_bytes(&d.join("public").join(&set.name), &limits)?,
            _ => 0,
        };
        let Some(version) = version_dirs(&dir).into_iter().next() else {
            set_ins.push(SetIn {
                name: set.name.clone(),
                version: String::new(),
                variants: Vec::new(),
                have,
                stale: leftover,
            });
            continue;
        };
        let vdir = dir.join(&version);
        plain_dirs(&[&vdir])?;
        if !exec::safe_rel(&version) || version.contains('/') {
            bail!("bad version name {version:?} in {}", dir.display());
        }
        let mut files = Vec::new();
        for (rel, sha) in read_sums(&vdir.join("SHA256SUMS")) {
            if rel == "SET.toml" {
                continue;
            }
            let hex_ok = sha.len() == 64 && sha.bytes().all(|b| b.is_ascii_hexdigit());
            if !exec::safe_rel(&rel) || !rel.contains('/') || !hex_ok {
                bail!("{}: bad SHA256SUMS line for {rel:?}", vdir.display());
            }
            let len = match std::fs::symlink_metadata(vdir.join(&rel)) {
                Ok(m) if m.is_file() => m.len(),
                Ok(_) => bail!("{}/{rel} is not a regular file", vdir.display()),
                Err(_) => return Err(anyhow!(Vanished(format!("{}/{version}/{rel}", set.name)))),
            };
            files.push(FileEnt {
                rel,
                len,
                sha256: sha,
            });
        }
        files.sort_by(|a, b| a.rel.cmp(&b.rel));
        let variants = if set.name == USER_MODELS {
            vec![("full".to_string(), files)]
        } else {
            set.variants()
                .into_iter()
                .map(|v| {
                    let picked = files
                        .iter()
                        .filter(|f| {
                            f.rel
                                .split('/')
                                .next()
                                .is_some_and(|s| v.sources.contains(&s.to_string()))
                        })
                        .cloned()
                        .collect();
                    (v.name, picked)
                })
                .collect()
        };
        set_ins.push(SetIn {
            name: set.name.clone(),
            version,
            variants,
            have,
            stale: leftover,
        });
    }
    // Sets on the target the copy does not select stay, and take their room.
    if let Some(d) = dst {
        for e in std::fs::read_dir(d.join("public"))
            .into_iter()
            .flatten()
            .flatten()
        {
            let name = e.file_name().to_string_lossy().into_owned();
            if e.file_type().is_ok_and(|t| t.is_dir()) && !sets.contains(&name) {
                other_kept += tree_bytes(&e.path(), &limits)?;
            }
        }
        if !some_personal {
            other_kept += personal_kept;
            personal_kept = 0;
        }
    }
    Ok((
        Inputs {
            personal,
            personal_kept,
            kit,
            sets: set_ins,
            other_kept,
            free,
            cap,
            limits,
        },
        Scan {
            kit_files,
            personal_meta,
            haves,
            skipped,
            missing,
            no_key: archives && !key,
            keys,
            bad_keys,
        },
    ))
}

/// Takes the file a copy replaces with `rel` out of what stays `on_target`. One listed under
/// another spelling only is it when `rel` `opens` there: that target ignores case.
fn replaced(on_target: &mut HashMap<String, u64>, rel: &str, opens: bool) {
    if on_target.remove(rel).is_none() && opens {
        on_target.retain(|r, _| !r.eq_ignore_ascii_case(rel));
    }
}

/// How an `identity.age` that anyone who finds it can use reads in an error.
const UNLOCKED: &str = "not an age file locked with a passphrase";

/// What a key file that is `UNLOCKED` gives whoever finds it, `None` when no age X25519
/// key is found in it.
fn unlocked_means(key: &[u8]) -> Option<&'static str> {
    if is_age_file(key) {
        Some("it is encrypted to another key, which preserver cannot open")
    } else if names_clear_keys(&[], key) {
        // No recipient names a key, so this holds only of a file without one.
        None
    } else {
        Some("anyone with this copy can open its archives")
    }
}

/// Why a copy leaves `key` out, `None` for one it takes.
fn unfit(key: &[u8]) -> Option<&'static str> {
    match lock_of(key) {
        Lock::Passphrase => None,
        Lock::Armored => {
            Some("locked, but ASCII-armored ('age -p -a'), which preserver cannot open")
        }
        Lock::Open => Some(UNLOCKED),
    }
}

/// Takes every `identity.age` and `recipient.txt` out of the primary's `files` that must not go to
/// the target, with the reason in `bad`, and puts the bytes of each key to write into `keys`. A key
/// the target has already stays in `files` alone.
fn check_keys(
    src: &Path,
    dst: Option<&Path>,
    files: &mut Vec<(String, u64, u64)>,
    keys: &mut HashMap<String, Vec<u8>>,
    bad: &mut Vec<String>,
) {
    files.retain_mut(|(rel, len, _)| {
        if parts::is_recipient(rel) {
            let goes = dst.map_or(Ok(()), |d| recipient_goes(src, d, rel));
            return goes.map_err(|why| bad.push(why)).is_ok();
        }
        if !parts::is_key(rel) {
            return true;
        }
        let read = match read_meta(&src.join(&*rel)) {
            Ok(key) => match unfit(&key) {
                Some(why) => Err(format!("is {why}")),
                None => Ok(key),
            },
            Err(e) => Err(format!("cannot be read ({e})")),
        };
        let key = match read {
            Ok(key) => key,
            Err(why) => {
                bad.push(format!(
                    "{rel} on the primary {why}, so it was not copied; put one there that 'age -p' locked, without -a"
                ));
                return false;
            }
        };
        match dst.map_or(Ok(true), |d| key_goes(src, d, rel, &key)) {
            Ok(goes) => {
                *len = key.len() as u64;
                if goes {
                    keys.insert(rel.clone(), key);
                }
                true
            }
            Err(why) => {
                bad.push(why);
                false
            }
        }
    });
}

/// Whether `got`, the hash of the primary's `rel`, is one its records allow: `had`, read earlier,
/// or for a file backed up since, the ones there now.
fn recorded(book: &Book, rel: &str, had: &[Record], got: &str) -> Result<bool> {
    let good = |want: Vec<String>| want.is_empty() || want.iter().any(|w| w == got);
    Ok(good(book.sums(rel, had)) || good(book.sums(rel, &book.now(rel)?.0)))
}

/// The file `name` in the directory `rel` is in.
fn beside(rel: &str, name: &str) -> String {
    rel.rsplit_once('/')
        .map_or_else(|| name.to_string(), |(dir, _)| format!("{dir}/{name}"))
}

/// The bytes of a key on the target, `None` when there is none. An error is why it stays: what
/// cannot be read may be the only key its archives open with.
fn key_there(dst: &Path, rel: &str) -> Result<Option<Vec<u8>>, String> {
    let path = dst.join(rel);
    match read_meta(&path) {
        Ok(b) => Ok(Some(b)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!(
            "{} cannot be read ({e}), so it was not replaced: it may be the only key older archives there open with",
            path.display()
        )),
    }
}

/// Whether `there`, the target's key at `rel`, is no loss once the key that `recipient`, the text of
/// a `recipient.txt`, belongs to replaces it: it is the same key pair, or no key at all. One in
/// clear says itself which pair it is; what an age file holds shows only in the `recipient.txt`
/// beside it.
fn gives_way(recipient: &[u8], dst: &Path, rel: &str, there: &[u8]) -> bool {
    if is_age_file(there) {
        return read_meta(&dst.join(beside(rel, parts::RECIPIENT_NAME)))
            .is_ok_and(|r| crate::crypt::same_recipients(recipient, &r));
    }
    names_clear_keys(recipient, there)
}

/// Whether the primary's `key` has to be written to `rel` on the target: not when it is there. An
/// error is why the target keeps its own: it may be the only one the older archives there open
/// with, locked or not, so only the same key pair replaces it. The filesystem finds the target's
/// under any spelling it takes for `rel`.
fn key_goes(src: &Path, dst: &Path, rel: &str, key: &[u8]) -> Result<bool, String> {
    let Some(there) = key_there(dst, rel)? else {
        return Ok(true);
    };
    if there == key {
        return Ok(false);
    }
    let recipient = read_meta(&src.join(beside(rel, parts::RECIPIENT_NAME))).unwrap_or_default();
    if gives_way(&recipient, dst, rel, &there) {
        return Ok(true);
    }
    // One without a key gave way above.
    let open = match unlocked_means(&there) {
        Some(means) if lock_of(&there) == Lock::Open => {
            format!("is {UNLOCKED}: {means}, and it ")
        }
        _ => String::new(),
    };
    Err(format!(
        "{} {open}is another key than the one on the primary, and may be the only one older archives there open with, so it was kept and the new archives may not restore there; copy to another target, or, if it is the same key pair, put its recipient.txt beside it on both",
        dst.join(rel).display()
    ))
}

/// Every `identity.age` in the directory `rel` is in, under any spelling: where case tells them
/// apart there can be several, and a `recipient.txt` vouches for each.
fn keys_beside(root: &Path, rel: &str) -> io::Result<Vec<String>> {
    let entries = match std::fs::read_dir(root.join(beside(rel, ""))) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        r => r?,
    };
    let mut keys = Vec::new();
    for e in entries {
        if let Some(name) = e?.file_name().to_str()
            && name.eq_ignore_ascii_case(parts::KEY_NAME)
        {
            keys.push(beside(rel, name));
        }
    }
    keys.sort();
    Ok(keys)
}

/// Whether `recipient`, the bytes of the `recipient.txt` called `what`, may go to `rel` on the
/// target, or why not: each key there has to be one of `ours`, the keys it lies beside here, or
/// of the same pair. Beside a key it does not belong to, it would vouch for ours the next time.
fn recipient_fits(
    dst: &Path,
    rel: &str,
    what: &str,
    recipient: &[u8],
    ours: &[Vec<u8>],
) -> Result<(), String> {
    let keys = keys_beside(dst, rel).map_err(|e| {
        format!("{what} was not copied: the directory it goes to cannot be read ({e})")
    })?;
    for key in keys {
        let Some(there) = key_there(dst, &key)? else {
            continue;
        };
        if !ours.contains(&there) && !gives_way(recipient, dst, &key, &there) {
            return Err(format!(
                "{what} was not copied: nothing shows that it belongs to {key} on the target"
            ));
        }
    }
    Ok(())
}

/// Whether the primary's `recipient.txt` at `rel` may go to the target, or why not.
fn recipient_goes(src: &Path, dst: &Path, rel: &str) -> Result<(), String> {
    let what = format!("{rel} on the primary");
    let recipient =
        read_meta(&src.join(rel)).map_err(|e| format!("{what} cannot be read ({e})"))?;
    // A key that cannot be read vouches for nothing.
    let ours: Vec<_> = keys_beside(src, rel)
        .unwrap_or_default()
        .iter()
        .filter_map(|k| read_meta(&src.join(k)).ok())
        .collect();
    recipient_fits(dst, rel, &what, &recipient, &ours)
}

/// What `home_key` found to put on the target.
#[derive(Default)]
struct HomeKey {
    files: Vec<(&'static str, Vec<u8>)>,
    /// Why its `recipient.txt` is not among them.
    left_out: Option<String>,
}

/// The key files a copy of a primary without the key takes from home instead: `init` puts them on
/// the primary of that day only, and backups go on without them on one chosen later. None when the
/// target has the key already. An error is why the archives would not restore from the target. A
/// key no passphrase locks never goes beside the archives it opens.
fn home_key(home: &Path, dst: Option<&Path>) -> Result<HomeKey> {
    let found = |read: io::Result<Vec<u8>>, path: &Path| match read {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        r => r.map(Some).with_context(|| path.display().to_string()),
    };
    let at_home = |name: &str| {
        let path = home.join(name);
        found(std::fs::read(&path), &path)
    };
    let there = match dst.map(|d| d.join(parts::KEY)) {
        Some(p) => found(read_meta(&p), &p)?,
        None => None,
    };
    match (at_home("identity.age")?, there) {
        (None, None) => bail!(
            "neither the primary nor {} has identity.age, so the archives restore only where their key is; put it into preserver/github-repos-personal/ on the primary",
            home.display()
        ),
        (Some(ours), Some(there)) if ours != there => bail!(
            "the primary has no identity.age, and the one on the target is not the one in {}, so the new archives may not restore there; put the right one into preserver/github-repos-personal/ on the primary",
            home.display()
        ),
        (_, Some(_)) => Ok(HomeKey::default()),
        (Some(key), None) => {
            if let Some(why) = unfit(&key) {
                bail!(
                    "the primary has no identity.age, and the one in {} is {why}, so it was not put beside the archives it opens; lock it ('age -p', without -a) and put it into preserver/github-repos-personal/ on the primary",
                    home.display()
                );
            }
            let ours = [key];
            let mut home_key = HomeKey::default();
            if let Some(recipient) = at_home("recipient.txt")? {
                let what = home.join("recipient.txt").display().to_string();
                let fits = dst.map_or(Ok(()), |d| {
                    recipient_fits(d, parts::RECIPIENT, &what, &recipient, &ours)
                });
                match fits {
                    Ok(()) => home_key.files.push((parts::RECIPIENT, recipient)),
                    Err(why) => home_key.left_out = Some(why),
                }
            }
            home_key.files.extend(ours.map(|key| (parts::KEY, key)));
            Ok(home_key)
        }
    }
}

/// Puts `files` on the target, each whole on the device before it takes its name.
fn put_key(dst: &Path, files: &[(&str, &[u8])]) -> Result<()> {
    let mut put = Vec::new();
    for (rel, data) in files {
        put.push(exec::put_private(dst, rel, data)?);
    }
    let changed = platform::with_parents(dst, put.iter().map(PathBuf::as_path));
    platform::sync_paths(dst, &changed).with_context(|| dst.display().to_string())
}

/// Plans a copy and runs it. `Ok(Some(_))`: a drive is not there, and why.
#[expect(clippy::too_many_lines, reason = "the run in plan order")]
fn execute(
    job: &Job,
    env: &Env,
    stop: &(dyn Fn() -> bool + Sync),
    prog: &Prog,
) -> Result<Option<BlockReason>> {
    let JobKind::Copy {
        target, sets, size, ..
    } = &job.kind
    else {
        bail!("not a copy job");
    };
    target.validate()?;
    let primary = match mounted(env, &job.drive) {
        Ok(p) => p,
        Err(r) => return Ok(Some(r)),
    };
    let root = match target_root(env, target, true)? {
        Ok(r) => r,
        Err(r) => return Ok(Some(r)),
    };
    let (Ok(p), Ok(r)) = (primary.canonicalize(), root.canonicalize()) else {
        return Ok(Some(BlockReason::DriveAbsent));
    };
    if p.starts_with(&r) || r.starts_with(&p) {
        bail!("{} overlaps the primary drive", r.display());
    }
    let src = primary.join("preserver");
    let dst = root.join("preserver");
    plain_dirs(&[&src, &dst])?;
    check_owned(&dst)?;
    exec::ensure_dir(&root, "preserver/.state")?;
    let state_file = dst.join(STATE);
    let mut state: State = read_meta(&state_file)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    if std::fs::symlink_metadata(&state_file).is_err() {
        // Marked as a copy's before anything else lands, so an interrupted first run resumes.
        platform::write_private(&state_file, &serde_json::to_vec_pretty(&state)?)?;
    }
    let limits = Limits::of(&(env.fstype)(target, &root), (env.cluster)(&root));
    let cat = Catalog::embedded()?;
    let free = (env.free)(&root)?.0;
    let (inputs, mut scanned) = scan(
        &cat,
        &src,
        Some(&dst),
        sets,
        free,
        *size,
        limits.clone(),
        env.kit_lock,
        true,
    )?;
    let mut plan: Plan = plan::plan(&inputs)?;
    plan.dropped.splice(0..0, scanned.missing.iter().cloned());
    // Before the personal files that cannot go: those fail the job, which names them.
    *prog.left_out.lock().unwrap_or_else(PoisonError::into_inner) = plan.left_out();
    plan.skipped.splice(0..0, scanned.skipped.iter().cloned());
    let mut skipped = scanned.skipped.clone();
    (env.say)(&plan::render(&plan, &target.name(), &limits));
    prog.bytes_total.store(plan.write, Ordering::Relaxed);
    let files_total = plan.personal.len()
        + plan
            .sets
            .iter()
            .filter(|s| s.action != plan::Action::Unchanged)
            .map(|s| s.files.len())
            .sum::<usize>()
        + plan
            .kit
            .as_ref()
            .filter(|k| k.action != plan::Action::Unchanged)
            .map_or(0, |_| scanned.kit_files);
    prog.files_total
        .store(files_total as u64, Ordering::Relaxed);
    let ctx = Ctx {
        stop,
        prog,
        free: env.free,
        floor: plan.reserve_floor,
        root: &root,
        gate: env.gate,
    };

    // Why the target's kit was left as it was, when it had to be. Said at once: a later
    // failure for room may follow from it.
    let mut held = plan.held.clone();
    let say_kept = |why: &str| (env.say)(&format!("kit: left as it was on the target: {why}\n"));
    if let Some(why) = &held {
        say_kept(why);
    }
    for d in plan.deletes.iter().filter(|d| *d != "kit") {
        exec::delete_set(&ctx, &dst, d)?;
    }
    // The kit goes before the rest of personal, whose room the plan may have counted on it.
    let mut early = Vec::new();
    if plan.deletes.iter().any(|d| d == "kit") {
        let _kit = status::lock(env.kit_lock)?;
        // A file in the primary's kit/ that no assembly has kept yet may be in the target's too
        // (the kit copies whole), and nowhere else on it.
        let kept = kept_on_target(&ctx, &src, &dst, &limits, &plan, &mut state, &mut skipped)?
            .and_then(|copied| {
                early = copied;
                if crate::kit::pristine(&src.join("kit")) {
                    Ok(())
                } else {
                    Err("the primary's kit/ holds files assembly did not write, which a copy may have put in the target's; run 'preserver kit' to keep them in kit-extra/".into())
                }
            });
        if let Err(why) = kept {
            say_kept(&why);
            held = Some(why);
        } else {
            exec::delete_kit(&dst)?;
            state.kit.clear();
        }
        write_state(&state_file, &state)?;
    }
    let mut todo: Vec<FileEnt> = plan
        .personal
        .iter()
        .filter(|f| !early.contains(&f.rel) && !scanned.keys.contains_key(&f.rel))
        .cloned()
        .collect();
    let book = (env.book)(&job.drive, &primary);
    let mut damaged = Vec::new();
    let known = if scanned.keys.is_empty() {
        Records::new()
    } else {
        book.load()?
    };
    // Before the archives, so an interrupted run leaves none on the target that cannot be opened.
    // Looked at again, since an earlier key may have landed on the same name. A key goes before
    // its recipient.txt, which `key_goes` compares with the primary's.
    for f in &plan.personal {
        let Some(key) = scanned.keys.get(&f.rel) else {
            continue;
        };
        // `lock_of` reads the header only. As in `copy_personal`, one that rotted since it was
        // recorded replaces nothing, and the records may have changed since they were read.
        let sha256 = crate::resolve::hex(&Sha256::digest(key));
        let had = known.get(&f.rel).map_or(&[][..], Vec::as_slice);
        if !recorded(&book, &f.rel, had, &sha256)? {
            damaged.push((f.rel.clone(), exec::NOT_RECORDED.to_string()));
            continue;
        }
        match key_goes(&src, &dst, &f.rel, key) {
            Ok(goes) => {
                if goes {
                    put_key(&dst, &[(&f.rel, key)])?;
                }
                prog.bytes.fetch_add(f.len, Ordering::Relaxed);
                prog.files.fetch_add(1, Ordering::Relaxed);
                let (size, mtime_ns) = scanned.personal_meta[&f.rel];
                let copied = Copied {
                    size,
                    mtime_ns,
                    sha256,
                };
                state.personal.insert(f.rel.clone(), copied);
            }
            Err(why) => scanned.bad_keys.push(why),
        }
    }
    let mut keyless = None;
    if scanned.no_key {
        match home_key(env.home, Some(&dst)) {
            Ok(found) => {
                scanned.bad_keys.extend(found.left_out);
                if !found.files.is_empty() {
                    let files: Vec<_> = found.files.iter().map(|(r, d)| (*r, &d[..])).collect();
                    put_key(&dst, &files)?;
                }
            }
            Err(e) => keyless = Some(e),
        }
    }
    // Which key is there is known only now.
    todo.retain(|f| {
        if !parts::is_recipient(&f.rel) {
            return true;
        }
        let key = beside(&f.rel, parts::KEY_NAME);
        let goes = if damaged.iter().any(|(r, _)| r.eq_ignore_ascii_case(&key)) {
            Err(format!(
                "{} on the primary was not copied: the key beside it is damaged",
                f.rel
            ))
        } else {
            recipient_goes(&src, &dst, &f.rel)
        };
        goes.map_err(|why| scanned.bad_keys.push(why)).is_ok()
    });
    let here = || mounted(env, &job.drive).is_ok_and(|p| p == primary);
    let written = exec::copy_personal(&ctx, &src, &dst, &todo, Some(&book), &here, &mut damaged)?;
    for (rel, sha256) in written {
        let (size, mtime_ns) = scanned.personal_meta[&rel];
        state.personal.insert(
            rel,
            Copied {
                size,
                mtime_ns,
                sha256,
            },
        );
    }
    write_state(&state_file, &state)?;
    if let Some(k) = &plan.kit
        && k.action != plan::Action::Unchanged
    {
        let in_place = matches!(k.action, plan::Action::Replace { in_place: true });
        let kit_src = src.join("kit");
        // An assembly may have swapped the kit since the scan; under the lock it cannot, so
        // what is copied and marked is one kit.
        let _kit = status::lock(env.kit_lock)?;
        match kept_on_target(&ctx, &src, &dst, &limits, &plan, &mut state, &mut skipped)? {
            Ok(_) => {
                let (entries, mark, _) = kit_scan(&kit_src, &limits)?;
                let listed = crate::kit::sums(&kit_src);
                let listed = listed.as_ref();
                if k.tar {
                    exec::copy_kit_tar(&ctx, &kit_src, &dst, &entries, in_place, listed)?;
                } else {
                    exec::copy_kit_tree(&ctx, &kit_src, &dst, &entries, in_place, listed)?;
                }
                state.kit = mark;
            }
            Err(why) => {
                say_kept(&why);
                held = Some(why);
            }
        }
        write_state(&state_file, &state)?;
    }
    for step in &plan.sets {
        let set_dir = exec::ensure_dir(&dst, &format!("public/{}", step.name))?;
        exec::copy_set(
            &ctx,
            &src.join("public").join(&step.name).join(&step.version),
            &set_dir,
            step,
            scanned.haves.get(&step.name),
            limits.links,
        )?;
    }
    state.last = Some(Timestamp::now());
    write_state(&state_file, &state)?;
    let _ = std::fs::remove_file(dst.join(".INDEX.html.tmp"));
    index::write(&cat, &dst)?;
    // Personal files, sets and the kit were flushed as each was written; what is left is the
    // state file, the index and the entries deletes and swaps changed in these directories, up
    // to the target's root, which gained `preserver/` on a first run.
    let mut listed = vec![
        state_file.clone(),
        dst.join("INDEX.html"),
        dst.join("public"),
    ];
    listed.extend(plan.sets.iter().map(|s| dst.join("public").join(&s.name)));
    let changed = platform::with_parents(&root, listed.iter().map(PathBuf::as_path));
    platform::sync_paths(&root, &changed)?;
    let mut failed = Vec::new();
    if let Some(e) = keyless {
        failed.push(format!("this copy cannot be restored by itself: {e:#}"));
    }
    failed.extend(scanned.bad_keys);
    // Verify reads the archives only: nothing says what a person's file should hold.
    let (archives, own): (Vec<_>, Vec<_>) = damaged.iter().partition(|(rel, _)| {
        crate::scrub::personal::UNITS
            .iter()
            .any(|u| crate::scrub::personal::below(rel, u))
    });
    for (files, fix) in [
        (
            archives,
            "run 'preserver verify', then 'preserver verify --repair'",
        ),
        (
            own,
            "preserver does not know what they held: fix or replace them on the primary by hand",
        ),
    ] {
        if files.is_empty() {
            continue;
        }
        let names: Vec<String> = files
            .iter()
            .take(5)
            .map(|(rel, why)| format!("{rel} ({why})"))
            .collect();
        failed.push(format!(
            "{} personal files are damaged or unreadable on the primary and were not copied, so the target keeps what it had of them: {}; {fix}",
            files.len(),
            names.join(", ")
        ));
    }
    if !skipped.is_empty() {
        let names: Vec<&str> = skipped.iter().take(5).map(|(n, _)| n.as_str()).collect();
        let fix = if skipped.iter().any(|(_, r)| r == plan::FAT_REASON) {
            "format it as exFAT or use another target"
        } else {
            "rename them or use another target"
        };
        failed.push(format!(
            "{} personal files cannot go on this target ({}), so it is not a complete backup: {}; {fix}",
            skipped.len(),
            skipped[0].1,
            names.join(", ")
        ));
    }
    if let Some(why) = held {
        failed.push(format!("the kit on the target was left as it was: {why}"));
    }
    if !failed.is_empty() {
        bail!(failed.join("; "));
    }
    Ok(None)
}

/// Puts on the target every file of the primary's `kit-extra/kit-kept-*` trees it lacks, the
/// names copied, or, inside, why the target's kit must stay as it is. Assembly moves a former
/// `kit/` that holds a person's file there whole (until it manages to, the tree waits in
/// `.state/kit-old/`), and a copy may have put that file in the target's `kit/`: replacing or
/// deleting that kit first would leave the file on the primary alone. Called under the kit
/// lock, so no tree is kept meanwhile; the scan listed `kit-extra/` without it, and a long
/// personal copy gives an assembly time to keep one after that. They are written beside the
/// target's kit, so a shortfall of room (or of what `plan` left of its budget, for files it did
/// not count) keeps that kit rather than fail the job before the rest is copied.
fn kept_on_target(
    ctx: &Ctx,
    src: &Path,
    dst: &Path,
    limits: &Limits,
    plan: &Plan,
    state: &mut State,
    skipped: &mut Vec<(String, String)>,
) -> Result<Result<Vec<String>, String>> {
    if std::fs::symlink_metadata(src.join(".state/kit-old")).is_ok() {
        return Ok(Err(
            "the primary's last kit assembly has not put its old kit aside yet; the next one does"
                .into(),
        ));
    }
    let (extra, there) = (src.join("kit-extra"), dst.join("kit-extra"));
    plain_dirs(&[&extra, &there])?;
    let (mut ours, mut theirs) = (Vec::new(), Vec::new());
    walk(&extra, "kit-extra", false, &mut ours)?;
    walk(&there, "kit-extra", false, &mut theirs)?;
    let theirs: HashMap<String, u64> = theirs.into_iter().map(|(r, len, _)| (r, len)).collect();
    let mut meta = HashMap::new();
    let late: Vec<FileEnt> = ours
        .into_iter()
        .filter(|(rel, len, _)| plan::kept_rel(rel) && theirs.get(rel) != Some(len))
        .map(|(rel, len, mtime)| {
            meta.insert(rel.clone(), (len, mtime));
            FileEnt {
                rel,
                len,
                sha256: String::new(),
            }
        })
        .collect();
    let mut refused = Vec::new();
    let admitted = limits.admit(&late, "", &mut refused);
    if let Some((name, _)) = refused.first() {
        let why = format!("{name} cannot go on this target");
        for r in refused {
            if !skipped.contains(&r) {
                skipped.push(r);
            }
        }
        return Ok(Err(why));
    }
    let planned: HashSet<&str> = plan.personal.iter().map(|f| f.rel.as_str()).collect();
    let unplanned: Vec<&FileEnt> = admitted
        .iter()
        .filter(|f| !planned.contains(f.rel.as_str()))
        .collect();
    let need: u64 = admitted.iter().map(|f| limits.fp(f.len)).sum();
    let extra: u64 = unplanned.iter().map(|f| limits.fp(f.len)).sum();
    let free = (ctx.free)(ctx.root)
        .with_context(|| ctx.root.display().to_string())?
        .0;
    let spare = plan.budget.saturating_sub(plan.used);
    if !admitted.is_empty() && (need.saturating_add(ctx.floor) > free || extra > spare) {
        return Ok(Err(format!(
            "the kept kits in kit-extra/ need {} beside it, {} free and {} left of the plan's budget; free space on the target",
            gb(need),
            gb(free.saturating_sub(ctx.floor)),
            gb(spare)
        )));
    }
    ctx.prog
        .bytes_total
        .fetch_add(unplanned.iter().map(|f| f.len).sum(), Ordering::Relaxed);
    ctx.prog
        .files_total
        .fetch_add(unplanned.len() as u64, Ordering::Relaxed);
    let mut copied = Vec::new();
    // Nothing in kit-extra/ has a record, and the target's kit may only go once every one of
    // these is there: one that cannot be read is an error.
    let written = exec::copy_personal(ctx, src, dst, &admitted, None, &|| false, &mut Vec::new())?;
    for (rel, sha256) in written {
        let (size, mtime_ns) = meta[&rel];
        state.personal.insert(
            rel.clone(),
            Copied {
                size,
                mtime_ns,
                sha256,
            },
        );
        copied.push(rel);
    }
    Ok(Ok(copied))
}

fn write_state(file: &Path, state: &State) -> Result<()> {
    platform::write_private(file, &serde_json::to_vec_pretty(state)?)
        .with_context(|| file.display().to_string())
}

/// Removes what a canceled job left on the target: stages and half-written files.
fn clean_up(env: &Env, job: &Job) {
    let JobKind::Copy { target, sets, .. } = &job.kind else {
        return;
    };
    let Ok(Ok(root)) = target_root(env, target, false) else {
        return;
    };
    let dst = root.join("preserver");
    // A part of the personal backups is no directory in public/.
    for s in sets.iter().filter(|s| !s.contains('/')) {
        let stage = dst.join("public").join(s).join(".staging");
        if plain_dirs(&[&dst.join("public").join(s), &stage]).is_ok() && stage.exists() {
            let _ = std::fs::remove_dir_all(&stage);
        }
    }
    let _ = std::fs::remove_file(dst.join("kit.tar.copying"));
    if plain_dirs(&[&dst.join(".state")]).is_ok() {
        let _ = std::fs::remove_file(dst.join(exec::PERSONAL_TMP));
    }
    if plain_dirs(&[&dst.join(".kit-staging")]).is_ok() {
        let _ = std::fs::remove_dir_all(dst.join(".kit-staging"));
    }
}

/// Runs one job on a thread while this one applies pause and cancel within a second and saves
/// progress. A missing drive blocks the job without counting an attempt; a run that found the
/// primary pruned under it re-plans once. A rule's job takes the rule as it is now: it may have
/// waited for its drive since before the rule was edited.
fn run_job(store: &Store, env: &Env, mut job: Job) -> Result<()> {
    if let JobKind::Copy { rule: Some(id), .. } = &job.kind {
        match (env.rule)(id) {
            Ok(kind) => job.kind = kind,
            Err(e) => tracing::info!("copy: job {} runs as it was queued: {e:#}", job.id),
        }
    }
    job.state = JobState::Running {
        pid: std::process::id(),
    };
    job.attempts += 1;
    job.error = None;
    job.progress = crate::queue::Progress::default();
    job.left_out.clear();
    store.save(&mut job)?;

    let prog = Prog::default();
    let mut halt = None;
    let stop = || prog.stop.load(Ordering::Relaxed);
    let result = std::thread::scope(|s| {
        let (tx, rx) = mpsc::channel::<()>();
        let worker = s.spawn(|| {
            let r = match execute(&job, env, &stop, &prog) {
                Err(e) if e.is::<Vanished>() => {
                    tracing::info!("copy: {e:#}; planning again");
                    execute(&job, env, &stop, &prog)
                }
                r => r,
            };
            drop(tx);
            r
        });
        while let Err(RecvTimeoutError::Timeout) = rx.recv_timeout(Duration::from_secs(1)) {
            if let Some(h) = halt_requested(store, &job.id) {
                halt = Some(h);
                prog.stop.store(true, Ordering::Relaxed);
            }
            let mut j = job.clone();
            j.progress.bytes_done = prog.bytes.load(Ordering::Relaxed);
            j.progress.bytes_total = prog.bytes_total.load(Ordering::Relaxed);
            j.progress.files_done = prog.files.load(Ordering::Relaxed);
            j.progress.files_total = prog.files_total.load(Ordering::Relaxed);
            if let Err(e) = store.save(&mut j) {
                tracing::warn!("progress: {e:#}");
            }
        }
        worker.join()
    });
    let result = result.unwrap_or_else(|_| Err(anyhow!("the copy thread panicked")));
    job.progress.bytes_done = prog.bytes.load(Ordering::Relaxed);
    job.progress.bytes_total = prog.bytes_total.load(Ordering::Relaxed);
    job.progress.files_done = prog.files.load(Ordering::Relaxed);
    job.progress.files_total = prog.files_total.load(Ordering::Relaxed);
    let left_out = prog.left_out.lock();
    job.left_out = std::mem::take(&mut *left_out.unwrap_or_else(PoisonError::into_inner));
    let gone = |job: &Job| {
        let JobKind::Copy { target, .. } = &job.kind else {
            return None;
        };
        match mounted(env, &job.drive) {
            Err(r) => return Some(r),
            Ok(p) if !p.exists() => return Some(BlockReason::DriveAbsent),
            Ok(_) => {}
        }
        match target_root(env, target, false) {
            Ok(Err(r)) => Some(r),
            Ok(Ok(r)) if r.exists() => None,
            _ => Some(BlockReason::DriveAbsent),
        }
    };
    job.state = match result {
        Ok(None) => JobState::Done,
        Err(e) if e.is::<Halted>() => {
            if halt == Some(Halt::Cancel) {
                clean_up(env, &job);
                JobState::Canceled
            } else {
                JobState::Paused
            }
        }
        // Unplugging is not the job's fault.
        Ok(Some(r)) => {
            job.attempts -= 1;
            JobState::Blocked(r)
        }
        Err(e) => {
            if let Some(r) = gone(&job) {
                job.attempts -= 1;
                JobState::Blocked(r)
            } else {
                job.error = Some(format!("{e:#}"));
                JobState::Failed
            }
        }
    };
    store.save(&mut job)
}

/// The copy lane's worker: runs queued copy jobs until none is runnable. The caller holds
/// the `copy-queue` lock, so a job left Running is a crashed worker's.
pub(crate) fn work(store: &Store, env: &Env, pass: Pass) -> Result<()> {
    reset(store, Lane::Copy, pass)?;
    loop {
        let paused = store.control(None).pause;
        let mut jobs: Vec<Job> = store
            .jobs()?
            .into_iter()
            .filter(|j| j.kind.lane() == Lane::Copy)
            .collect();
        for job in &mut jobs {
            if apply_control(store, job) {
                store.save(job)?;
            }
        }
        jobs.sort_by(|a, b| (a.priority, a.created, &a.id).cmp(&(b.priority, b.created, &b.id)));
        match jobs.into_iter().find(|j| j.state == JobState::Queued) {
            Some(job) if !paused => run_job(store, env, job)?,
            _ => return Ok(()),
        }
    }
}

/// Writes the outcome of every copy job that stopped since `start` into `status/copy.json`,
/// one line per rule (or one-off job), then forgets the finished ones. The status goes first:
/// the scheduler reads the jobs and then the status, so it never sees a rule with neither.
fn record(store: &Store, file: &Path, start: Timestamp) -> Result<Vec<String>> {
    let mut st = Status::read(file);
    let mut errs = Vec::new();
    let mut finished = Vec::new();
    for j in store.jobs()? {
        let JobKind::Copy { target, rule, .. } = &j.kind else {
            continue;
        };
        let state = match j.state {
            JobState::Done => "ok",
            JobState::Failed => "failed",
            JobState::Blocked(_) => "blocked",
            JobState::Canceled => "canceled",
            _ => continue,
        };
        if matches!(j.state, JobState::Done | JobState::Canceled) {
            finished.push(j.id.clone());
        }
        if j.updated < start {
            continue;
        }
        let name = rule
            .clone()
            .unwrap_or_else(|| format!("once-{}", rules::rule_id(target)));
        // A run that waits for its drive did nothing: the one before it stays known.
        let old = st.sets.iter().find(|v| v["name"] == name.as_str());
        let ran = old.filter(|_| state == "blocked").and_then(|v| {
            if v["state"] == "blocked" {
                return v.get("ran").cloned();
            }
            Some(serde_json::json!({
                "state": v["state"], "time": v["time"], "error": v["error"],
                "left_out": v["left_out"],
            }))
        });
        st.sets.retain(|v| v["name"] != name.as_str());
        // write-iso refuses a drive a copy wrote (`write_iso::Guard`); `target` may be a label.
        let drive = match target {
            Target::Drive { id, .. } => id.to_string(),
            Target::Dir { .. } => String::new(),
        };
        let mut line = serde_json::json!({
            "name": name,
            "target": target.name(),
            "drive": drive,
            "state": state,
            "time": Timestamp::now().to_string(),
            "error": j.error.clone().unwrap_or_default(),
            "left_out": j.left_out,
        });
        if let Some(ran) = ran {
            line["ran"] = ran;
        }
        st.sets.push(line);
        if j.state == JobState::Failed {
            errs.push(format!(
                "copy to {}: {}",
                target.name(),
                j.error.as_deref().unwrap_or_default()
            ));
        }
    }
    st.write(file)?;
    for id in finished {
        store.remove(&id)?;
    }
    Ok(errs)
}

/// Where copies went: the targets of the rules, and those of the one-off copies
/// `status/copy.json` remembers.
pub(crate) fn targets(paths: &Paths) -> Result<Vec<Target>> {
    let mut out: Vec<Target> = rules::load(&paths.copy_rules)?
        .into_iter()
        .map(|r| r.target)
        .collect();
    let once = Status::read(&paths.status_file("copy")).sets;
    let once = once
        .iter()
        .filter(|v| v["name"].as_str().is_some_and(|n| n.starts_with("once-")));
    for v in once {
        let name = v["target"].as_str().unwrap_or_default();
        let drive = v["drive"].as_str().unwrap_or_default();
        let target = if drive.is_empty() {
            Target::Dir { path: name.into() }
        } else {
            let Ok(id) = drive.parse() else { continue };
            // As `Target::name` writes it.
            let (label, subdir) = name.split_once('/').unwrap_or((name, ""));
            Target::Drive {
                id,
                subdir: subdir.into(),
                label: label.into(),
            }
        };
        if target.validate().is_ok() && !out.iter().any(|t| t.key() == target.key()) {
            out.push(target);
        }
    }
    Ok(out)
}

/// The archives copies made, for a repair to read from.
#[derive(Default)]
pub(crate) struct Copies {
    pub here: Vec<PathBuf>,
    /// The names of the targets that are not mounted, or hold no copy now.
    pub away: Vec<String>,
}

/// Looks for the archives on `targets`. Mounts nothing.
pub(crate) fn archives(paths: &Paths, locate: &dyn Fn(&DriveId) -> DriveAt) -> Result<Copies> {
    let mut out = Copies::default();
    for t in targets(paths)? {
        let root = match &t {
            Target::Drive { id, subdir, .. } => match locate(id) {
                DriveAt::Mounted(mnt) => Some(mnt.join(subdir)),
                DriveAt::Unmounted | DriveAt::Absent => None,
            },
            Target::Dir { path } => Some(path.clone()),
        };
        let archive = root
            .map(|r| r.join("preserver"))
            .filter(|a| std::fs::symlink_metadata(a.join(STATE)).is_ok_and(|m| m.is_file()));
        match archive {
            Some(a) => out.here.push(a),
            None => out.away.push(t.name()),
        }
    }
    Ok(out)
}

/// When each rule last ran, from `status/copy.json`.
pub(crate) fn last_runs(file: &Path) -> HashMap<String, Timestamp> {
    Status::read(file)
        .sets
        .iter()
        .filter(|v| v["state"] != "blocked")
        .filter_map(|v| {
            Some((
                v["name"].as_str()?.to_string(),
                v["time"].as_str()?.parse().ok()?,
            ))
        })
        .collect()
}

/// How a rule's last run ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Last {
    pub time: Timestamp,
    pub state: String,
    pub error: String,
    /// What it did not put on the drive although the rule asks for it, and why.
    pub left_out: Vec<(String, String)>,
}

impl Last {
    fn text(last: Option<&Self>, now: &Zoned) -> String {
        let Some(l) = last else {
            return "never".into();
        };
        let at = rules::local_time(l.time, now);
        if !l.error.is_empty() {
            return format!("{at}, {}: {}", l.state, l.error);
        }
        if l.state == "ok" && !l.left_out.is_empty() {
            return format!("{at}, ok, but not with everything");
        }
        format!("{at}, {}", l.state)
    }
}

/// What a rule asks for and what came of it, as `copy --list` and the Drives page show it. File
/// names from a drive are in here, so no control character gets out: one could drive the terminal.
pub(crate) fn rows(
    cat: &Catalog,
    r: &rules::Rule,
    jobs: &[Job],
    last: Option<&Last>,
    now: &Zoned,
) -> Vec<(&'static str, String)> {
    let left_out = last.filter(|l| !l.left_out.is_empty()).map(|l| {
        let each = l
            .left_out
            .iter()
            .map(|(name, why)| format!("{name} ({why})"));
        each.collect::<Vec<_>>().join("; ")
    });
    let next = rules::next_or_why_not(cat, r, jobs, last.map(|l| l.time), now);
    [
        ("Set to store", Some(rules::describe(&r.sets))),
        ("Never copied", rules::never_copied(cat, &r.sets)),
        ("Last run", Some(Last::text(last, now))),
        ("Left out then", left_out),
        ("Next run", Some(next)),
    ]
    .into_iter()
    .filter_map(|(name, value)| Some((name, value?.replace(char::is_control, " "))))
    .collect()
}

/// The last run of each rule that got to its drive, from `status/copy.json`.
pub(crate) fn last_results(file: &Path) -> HashMap<String, Last> {
    let lines = Status::read(file).sets;
    let of = |v: &serde_json::Value| {
        let ran = if v["state"] == "blocked" {
            &v["ran"]
        } else {
            v
        };
        let last = Last {
            time: ran["time"].as_str()?.parse().ok()?,
            state: ran["state"].as_str()?.to_string(),
            error: ran["error"].as_str().unwrap_or_default().to_string(),
            // Not in a line an older version wrote.
            left_out: serde_json::from_value(ran["left_out"].clone()).unwrap_or_default(),
        };
        Some((v["name"].as_str()?.to_string(), last))
    };
    lines.iter().filter_map(of).collect()
}

/// One pass of the daemon's copy lane; like the download lane it skips without a word when
/// a CLI run holds the queue or nothing is runnable. Lock order: `copy-queue`, then `copy`.
pub(crate) fn daemon_pass(paths: &Paths, pass: Pass) -> Result<()> {
    let Some(_lock) = status::try_lock(&paths.lock_file("copy-queue"))? else {
        return Ok(());
    };
    let store = Store::new(paths.queue.clone());
    if !runnable(&store, Lane::Copy, pass)? {
        return Ok(());
    }
    let start = Timestamp::now();
    status::job(&mut paths.clone(), "copy", |paths| {
        with_real_env(paths, &|s| tracing::info!("{s}"), |env| {
            work(&store, env, pass)
        })?;
        let errs = record(&store, &paths.status_file("copy"), start)?;
        if errs.is_empty() {
            return Ok(());
        }
        let msg = errs.join("; ");
        platform::notify(true, "Copy failed", &msg);
        bail!(msg)
    })
}

/// Turns due rules into jobs; the daemon calls it before every pass.
pub(crate) fn schedule(paths: &Paths, now: Timestamp) -> Result<()> {
    let cat = Catalog::embedded()?;
    let rules: Vec<rules::Rule> = rules::load(&paths.copy_rules)?
        .into_iter()
        .filter(|r| {
            let ok = rules::rule_sets(&cat, r);
            if let Err(e) = &ok {
                tracing::warn!("copy rule {} skipped: {e:#}", r.id);
            }
            ok.is_ok()
        })
        .collect();
    if rules.is_empty() {
        return Ok(());
    }
    let store = Store::new(paths.queue.clone());
    let jobs = store.jobs()?;
    let last = last_runs(&paths.status_file("copy"));
    let acts = rules::due(&rules, &jobs, &last, now);
    if acts.is_empty() {
        return Ok(());
    }
    let primary = Config::load(&paths.cfg)?.primary_uuid;
    for act in acts {
        match act {
            rules::Act::Create(r) => {
                let kind = JobKind::Copy {
                    sets: rules::rule_sets(&cat, &r)?,
                    target: r.target,
                    size: r.size,
                    rule: Some(r.id),
                };
                store.create(&kind, &primary, RULE_PRIORITY)?;
            }
            rules::Act::Retry(id) => {
                if let Some(j) = jobs.iter().find(|j| j.id == id) {
                    store.retry(j, false)?;
                }
            }
        }
    }
    Ok(())
}

/// Turns the command-line target into a `Target`: an existing directory (a drive's when it
/// sits on a removable mount), a filesystem id, or a label; an id nothing lists is a drive
/// that is not plugged in. The primary is never a target.
fn resolve_target(
    arg: &str,
    fss: &[FsInfo],
    primary: &DriveId,
    primary_mount: Option<&Path>,
) -> Result<Target> {
    let path = Path::new(arg);
    if path.is_dir() {
        let path = path
            .canonicalize()
            .with_context(|| path.display().to_string())?;
        let on = fss
            .iter()
            .filter_map(|f| Some((f, f.mount.as_ref()?.canonicalize().ok()?)))
            .filter(|(_, m)| path.starts_with(m))
            .max_by_key(|(_, m)| m.components().count());
        if let Some((f, _)) = on
            .as_ref()
            .filter(|(f, _)| platform::id_matches(primary, &f.id))
        {
            bail!("{} is on the primary drive ({})", path.display(), f.id);
        }
        if let Some(pm) = primary_mount.and_then(|p| p.canonicalize().ok())
            && (path.starts_with(&pm) || pm.starts_with(&path))
        {
            bail!("{} overlaps the primary drive", path.display());
        }
        let removable = |f: &FsInfo, m: &Path| {
            f.removable || m.starts_with("/run/media") || m.starts_with("/media")
        };
        if let Some((f, m)) = on.filter(|(f, m)| removable(f, m))
            && let Ok(id) = f.id.parse::<DriveId>()
        {
            let subdir = path
                .strip_prefix(&m)
                .unwrap_or(Path::new(""))
                .components()
                .map(|c| c.as_os_str().to_string_lossy())
                .collect::<Vec<_>>()
                .join("/");
            let t = Target::Drive {
                id,
                subdir,
                label: f.label.clone(),
            };
            t.validate()?;
            return Ok(t);
        }
        return Ok(Target::Dir { path });
    }
    let drive = |f: &FsInfo| -> Result<Target> {
        if platform::id_matches(primary, &f.id) {
            bail!("{arg} is the primary drive; copy to another one");
        }
        Ok(Target::Drive {
            id: f.id.parse()?,
            subdir: String::new(),
            label: f.label.clone(),
        })
    };
    if let Some(f) = fss
        .iter()
        .find(|f| !f.id.is_empty() && f.id.parse::<DriveId>().is_ok_and(|id| id.matches(arg)))
    {
        return drive(f);
    }
    let labeled: Vec<&FsInfo> = fss
        .iter()
        .filter(|f| !f.label.is_empty() && f.label == arg)
        .collect();
    match labeled.as_slice() {
        [f] => return drive(f),
        [] => {}
        _ => bail!("more than one filesystem is labeled {arg:?}; give its id ('preserver drives')"),
    }
    match arg.parse::<DriveId>() {
        Ok(id) if primary.matches(arg) => bail!("{id} is the primary drive; copy to another one"),
        Ok(id) => Ok(Target::Drive {
            id,
            subdir: String::new(),
            label: String::new(),
        }),
        Err(_) => bail!("no such directory or drive: {arg}"),
    }
}

/// `--dry-run`: the plan against the target as it is, or, for a drive that is not plugged in,
/// against an empty one of `--size` (assumed exFAT, as sticks and cards ship).
fn dry_run(
    env: &Env,
    primary: &DriveId,
    target: &Target,
    sets: &[String],
    size: Option<u64>,
) -> Result<String> {
    let Ok(pm) = mounted(env, primary) else {
        bail!("the primary drive ({primary}) is not mounted; the plan needs its sizes");
    };
    let src = pm.join("preserver");
    let cat = Catalog::embedded()?;
    let missing = |s: &Scan, dst: Option<&Path>| {
        let no_key = s.no_key.then(|| match home_key(env.home, dst) {
            Ok(found) => found.left_out,
            Err(e) => Some(format!("{e:#}")),
        });
        let keys = no_key
            .flatten()
            .into_iter()
            .chain(s.bad_keys.iter().cloned());
        let keys = keys.map(|why| ("the key for a restore".to_string(), why));
        s.missing.iter().cloned().chain(keys).collect::<Vec<_>>()
    };
    let (inputs, skipped, missing, limits, note) = match target_root(env, target, false)? {
        Ok(root) if root.exists() => {
            let dst = root.join("preserver");
            check_owned(&dst)?;
            let limits = Limits::of(&(env.fstype)(target, &root), (env.cluster)(&root));
            let free = (env.free)(&root)?.0;
            let dst = dst.is_dir().then_some(dst);
            let (i, s) = scan(
                &cat,
                &src,
                dst.as_deref(),
                sets,
                free,
                size,
                limits.clone(),
                env.kit_lock,
                false,
            )?;
            let missing = missing(&s, dst.as_deref());
            (i, s.skipped, missing, limits, String::new())
        }
        _ => {
            let Some(size) = size else {
                bail!(
                    "{} is not connected: give --size to plan for it",
                    target.name()
                );
            };
            let limits = Limits::of("exfat", 128 << 10);
            let (i, s) = scan(
                &cat,
                &src,
                None,
                sets,
                size,
                Some(size),
                limits.clone(),
                env.kit_lock,
                false,
            )?;
            let note = format!(
                "note: {} is not connected; planned for an empty {} exFAT target\n",
                target.name(),
                crate::public::gb(size)
            );
            let missing = missing(&s, None);
            (i, s.skipped, missing, limits, note)
        }
    };
    let mut p = plan::plan(&inputs)?;
    p.skipped.splice(0..0, skipped);
    p.dropped.splice(0..0, missing);
    Ok(format!(
        "{note}{}",
        plan::render(&p, &target.name(), &limits)
    ))
}

/// `copy --list`: per drive what it is set to store, in the names `--sets` takes, and how that went.
fn list_text(
    cat: &Catalog,
    rules: &[rules::Rule],
    jobs: &[Job],
    last: &HashMap<String, Last>,
) -> String {
    use std::fmt::Write as _;
    let now = Zoned::now();
    let mut o = String::new();
    if rules.is_empty() {
        o.push_str("no copy rules; 'preserver copy TARGET -t 24:00:00' adds one\n");
    }
    for r in rules {
        let _ = writeln!(
            o,
            "{}  {}  every {}{}",
            r.id,
            r.target.name(),
            rules::show_interval(r.interval),
            r.size
                .map(|s| format!(", at most {}", gb(s)))
                .unwrap_or_default(),
        );
        for (name, value) in rows(cat, r, jobs, last.get(&r.id), &now) {
            let _ = writeln!(o, "    {:<13}  {value}", name.to_ascii_lowercase());
        }
    }
    for j in jobs {
        if let JobKind::Copy { target, .. } = &j.kind {
            let _ = writeln!(o, "job {}  {}  to {}", j.id, j.state, target.name());
        }
    }
    o
}

pub(crate) struct Args {
    pub target: Option<String>,
    pub every: Option<String>,
    pub sets: Vec<String>,
    pub size: Option<String>,
    pub dry_run: bool,
    pub list: bool,
    pub remove: Option<String>,
    pub rule: Option<String>,
    pub edit: Option<String>,
    pub foreground: bool,
}

/// `copy --remove`: a rule id removes the rule and cancels its jobs; a job id cancels the job.
pub(crate) fn remove(paths: &Paths, store: &Store, id: &str) -> Result<String> {
    if rules::is_rule_id(id) {
        let _rules = rules_lock(paths)?;
        if !rules::remove(&paths.copy_rules, id)? {
            bail!("no rule {id}; 'preserver copy --list' shows them");
        }
        for j in store.jobs()? {
            if matches!(&j.kind, JobKind::Copy { rule: Some(r), .. } if r == id) {
                store.edit_control(Some(&j.id), |c| c.cancel = true)?;
            }
        }
        return Ok(format!("removed rule {id}"));
    }
    let job = store
        .job(id)
        .map_err(|_| anyhow!("no rule or copy job {id}"))?;
    if job.kind.lane() != Lane::Copy {
        bail!("{id} is not a copy job");
    }
    store.edit_control(Some(id), |c| c.cancel = true)?;
    Ok(format!("canceling copy job {id}"))
}

/// The target a person names (directory, filesystem id or label), as the CLI and GUI take it.
pub(crate) fn resolve(paths: &Paths, cfg: &Config, arg: &str) -> Result<Target> {
    let fss = platform::list_filesystems().unwrap_or_else(|e| {
        println!("note: udisks2: {e:#}; only directories and ids work");
        Vec::new()
    });
    let primary_mount = fss
        .iter()
        .find(|f| platform::id_matches(&cfg.primary_uuid, &f.id))
        .and_then(|f| f.mount.clone())
        .or_else(|| platform::is_mounted(&paths.mnt).then(|| paths.mnt.clone()));
    resolve_target(arg, &fss, &cfg.primary_uuid, primary_mount.as_deref())
}

/// `copy --dry-run`: the plan, with sizes, as text.
pub(crate) fn plan_text(
    cfg: &Config,
    target: &Target,
    sets: &[String],
    size: Option<u64>,
) -> Result<String> {
    with_real_env(&Paths::from_env()?, &|s| print!("{s}"), |e| {
        dry_run(e, &cfg.primary_uuid, target, sets, size)
    })
}

/// Held while copy.toml is read, changed and written, so the window and a command line do not
/// undo each other's rules.
fn rules_lock(paths: &Paths) -> Result<std::fs::File> {
    status::lock(&paths.lock_file("copy-rules"))
}

/// The rule a person saw when they asked for the change.
pub(crate) enum Was<'a> {
    /// Whatever there is, as `copy TARGET -t` replaces it.
    Any,
    /// None for this target.
    #[cfg_attr(
        not(any(feature = "gui", test)),
        expect(dead_code, reason = "only the window adds without replacing")
    )]
    New,
    Rule(&'a rules::Rule),
}

/// Adds a rule every `every` (`H:MM:SS`) to `target`, or replaces the one for that target, if
/// that still is what `was` says. `sets` are the tokens as given (resolved again at each run).
/// The rule keeps its id, and so its last run. Returns the rule and a line saying what changed.
pub(crate) fn save_rule(
    paths: &Paths,
    primary: &DriveId,
    target: &Target,
    every: &str,
    sets: &[String],
    size: Option<u64>,
    was: &Was,
) -> Result<(rules::Rule, String)> {
    rules::resolve_sets(&Catalog::embedded()?, sets)?;
    let interval = rules::parse_interval(every)?;
    // The primary may have changed since a rule was made.
    if let Target::Drive { id, .. } = target
        && platform::id_matches(primary, id.as_str())
    {
        bail!(
            "{} is the primary drive; copy to another one",
            target.name()
        );
    }
    let rule = rules::Rule {
        id: rules::rule_id(target),
        interval,
        sets: parts::stored(sets),
        size,
        target: target.clone(),
    };
    let _rules = rules_lock(paths)?;
    let now = rules::load(&paths.copy_rules)?
        .into_iter()
        .find(|r| r.id == rule.id);
    match (was, &now) {
        (Was::New, Some(_)) => bail!("{} already has a rule; edit that one", target.name()),
        (Was::Rule(w), now) if now.as_ref() != Some(*w) => {
            bail!("the rule changed meanwhile; look at it again")
        }
        _ => {}
    }
    let replaced = rules::upsert(&paths.copy_rules, rule.clone())?;
    let msg = format!(
        "{} rule {}: every {} to {}",
        if replaced { "replaced" } else { "added" },
        rule.id,
        rules::show_interval(interval),
        target.name()
    );
    Ok((rule, msg))
}

/// The job a saved rule makes: its target, resolved sets and size.
pub(crate) fn rule_kind(paths: &Paths, id: &str) -> Result<JobKind> {
    let rule = rules::load(&paths.copy_rules)?
        .into_iter()
        .find(|r| r.id == id)
        .with_context(|| format!("no copy rule {id}"))?;
    Ok(JobKind::Copy {
        sets: rules::rule_sets(&Catalog::embedded()?, &rule)?,
        target: rule.target,
        size: rule.size,
        rule: Some(rule.id),
    })
}

/// Refuses a folder nobody has heard of: a misspelled one would only be missing from every copy.
/// `kept` are the tokens the rule has already.
fn check_folders(
    cfg: &Config,
    sets: &[String],
    kept: &[String],
    locate: &dyn Fn(&DriveId) -> DriveAt,
) -> Result<()> {
    let name = |t: &String| parts::left_out(t).unwrap_or(t).to_string();
    for t in sets.iter().map(name) {
        let Some(f) = parts::folder(&t) else { continue };
        if cfg.local.iter().any(|l| l.name == f) || kept.iter().any(|k| name(k) == t) {
            continue;
        }
        let DriveAt::Mounted(mnt) = locate(&cfg.primary_uuid) else {
            bail!(
                "no local folder {f:?} in config.toml, and the primary, which may still hold archives of it, is not mounted"
            );
        };
        if parts::spelling(&mnt.join("preserver"), f).is_none() {
            bail!("no local folder {f:?} in config.toml or on the primary");
        }
    }
    Ok(())
}

/// `copy --edit`: changes what is given and keeps the rest.
fn edit(paths: &Paths, cfg: &Config, id: &str, a: &Args) -> Result<String> {
    if a.every.is_none() && a.sets.is_empty() && a.size.is_none() {
        bail!("--edit needs what to change: --sets, -t or --size");
    }
    let rule = rules::load(&paths.copy_rules)?
        .into_iter()
        .find(|r| r.id == id)
        .with_context(|| format!("no rule {id}; 'preserver copy --list' shows them"))?;
    let every = a.every.clone();
    let every = every.unwrap_or_else(|| rules::show_interval(rule.interval));
    let kept = rules::without_lost(&Catalog::embedded()?, &rule.sets);
    let sets = if a.sets.is_empty() {
        &kept
    } else {
        check_folders(cfg, &a.sets, &rule.sets, &platform::locate)?;
        &a.sets
    };
    let size = match a.size.as_deref() {
        None => rule.size,
        Some("off") => None,
        Some(s) => Some(rules::parse_size(s)?),
    };
    let was = Was::Rule(&rule);
    let (rule, msg) = save_rule(
        paths,
        &cfg.primary_uuid,
        &rule.target,
        &every,
        sets,
        size,
        &was,
    )?;
    Ok(format!(
        "{msg}\nset to store {}",
        rules::describe(&rule.sets)
    ))
}

/// `preserver copy`.
pub(crate) fn cli(paths: &mut Paths, cfg: &Config, a: Args) -> Result<()> {
    let store = Store::new(paths.queue.clone());
    if a.list {
        let rules = rules::load(&paths.copy_rules)?;
        print!(
            "{}",
            list_text(
                &Catalog::embedded()?,
                &rules,
                &store.jobs()?,
                &last_results(&paths.status_file("copy"))
            )
        );
        return Ok(());
    }
    if let Some(id) = &a.edit {
        println!("{}", edit(paths, cfg, id, &a)?);
        return Ok(());
    }
    if let Some(id) = a.remove {
        println!("{}", remove(paths, &store, &id)?);
        return Ok(());
    }
    if let Some(id) = a.rule {
        let Some((_lock, ids)) = actions::handoff(paths, "copy-queue", a.foreground, |tidy| {
            Ok(vec![actions::enqueue_copy_rule(paths, cfg, &id, tidy)?])
        })?
        else {
            return Ok(());
        };
        return run_here(paths, &store, &ids[0]);
    }
    let Some(arg) = a.target else {
        bail!("give a target drive or directory, or --list");
    };
    let sets = rules::resolve_sets(&Catalog::embedded()?, &a.sets)?;
    let size = a.size.as_deref().map(rules::parse_size).transpose()?;
    check_folders(cfg, &a.sets, &[], &platform::locate)?;
    let target = resolve(paths, cfg, &arg)?;
    if a.dry_run {
        print!("{}", plan_text(cfg, &target, &sets, size)?);
        return Ok(());
    }
    let rule = match &a.every {
        Some(every) => {
            let primary = &cfg.primary_uuid;
            let (r, msg) = save_rule(paths, primary, &target, every, &a.sets, size, &Was::Any)?;
            println!("{msg}");
            Some(r.id)
        }
        None => None,
    };
    actions::mount(&cfg.primary_uuid);
    if let Target::Drive { id, .. } = &target {
        actions::mount(id);
    }
    let pri = if rule.is_some() {
        RULE_PRIORITY
    } else {
        ONE_OFF_PRIORITY
    };
    let kind = JobKind::Copy {
        target,
        sets,
        size,
        rule,
    };
    let Some((_lock, ids)) = actions::handoff(paths, "copy-queue", a.foreground, |tidy| {
        Ok(vec![store.enqueue(&kind, &cfg.primary_uuid, pri, tidy)?])
    })?
    else {
        return Ok(());
    };
    run_here(paths, &store, &ids[0])
}

/// Runs the copy lane here, under the `copy-queue` lock the caller holds, and reports the job.
fn run_here(paths: &mut Paths, store: &Store, id: &str) -> Result<()> {
    let start = Timestamp::now();
    status::job(paths, "copy", |paths| {
        with_real_env(paths, &|s| print!("{s}"), |e| work(store, e, Pass::FRESH))?;
        let job = store.job(id).ok();
        record(store, &paths.status_file("copy"), start)?;
        match job.map(|j| (j.state, j.error)) {
            Some((JobState::Done, _)) | None => {
                println!("copy done");
                Ok(())
            }
            Some((s @ JobState::Blocked(_), _)) => {
                println!("copy {s}; it runs once the drive is mounted (job {id})");
                Ok(())
            }
            Some((JobState::Failed, e)) => bail!(e.unwrap_or_default()),
            Some((s, _)) => {
                println!("copy {s} (job {id})");
                Ok(())
            }
        }
    })
}

#[cfg(test)]
mod tests;
