//! `preserver write-iso`: a verified ISO from a public set onto a whole disk (a USB stick or a
//! card) through udisks: `Block.OpenForRestore` (polkit), write, fsync, then read back through
//! `OpenForBackup` and compared. The ISO is hashed against its set's `SHA256SUMS` before the
//! disk is opened, the bytes written are hashed as they go, and the read-back is hashed again:
//! all three must equal the published hash. The refusals and the confirmation are pure
//! functions over what udisks and the kernel report, and `Env` is the seam: tests stand in for
//! the bus and the device with plain files. Linux only.

use crate::config::{Config, DriveId, load_drives};
use crate::copy::rules;
use crate::paths::Paths;
use crate::platform::{self, Disk, DiskIdent, HostDisks};
use crate::public::gb;
use crate::public::versioned::{read_sums, version_dirs};
use crate::queue::{JobKind, JobState, Store, Target};
use crate::resolve::hex;
use crate::status::Status;
use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// `O_SYNC` makes every write wait for the device: big chunks keep that from dominating.
const CHUNK: usize = 4 << 20;

/// A file a published version of a public set lists in its `SHA256SUMS`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Iso {
    pub path: PathBuf,
    pub set: String,
    pub version: String,
    pub rel: String,
    pub sha256: String,
    pub len: u64,
}

impl Iso {
    pub(crate) fn name(&self) -> String {
        format!("{}/{}/{}", self.set, self.version, self.rel)
    }
}

/// Finds the set, version and file from the ISO's real path: the part after the last
/// `preserver/public/` is `<set>/<version>/<rel>`, and the version's `SHA256SUMS` must list
/// `rel`. Anything else (a download elsewhere, a stage, an in-place tree) is refused.
pub(crate) fn locate_iso(path: &Path) -> Result<Iso> {
    locate(path, &mut HashMap::new())
}

/// Each version's sums parsed once, by version directory: a listing of many ISOs reads the
/// drive's `SHA256SUMS` (up to the `read_meta` cap) once per version, not once per ISO.
type SumsCache = HashMap<PathBuf, HashMap<String, String>>;

fn locate(path: &Path, sums: &mut SumsCache) -> Result<Iso> {
    let file = std::fs::canonicalize(path).with_context(|| path.display().to_string())?;
    let parts: Vec<&std::ffi::OsStr> = file.iter().collect();
    let not_ours = || {
        format!(
            "{} is not a file of a public set (<drive>/preserver/public/<set>/<version>/...): only a verified file of a set is written",
            file.display()
        )
    };
    let at = (1..parts.len())
        .rev()
        .find(|&i| parts[i] == "public" && parts[i - 1] == "preserver")
        .with_context(not_ours)?;
    let tail: Vec<&str> = parts[at + 1..]
        .iter()
        .map(|p| p.to_str())
        .collect::<Option<_>>()
        .with_context(|| format!("{} is not UTF-8", file.display()))?;
    let [set, version, inner @ ..] = tail.as_slice() else {
        bail!(not_ours());
    };
    if inner.is_empty() || set.starts_with('.') || version.starts_with('.') {
        bail!(not_ours());
    }
    let rel = inner.join("/");
    let vdir = parts[..=at]
        .iter()
        .collect::<PathBuf>()
        .join(set)
        .join(version);
    if !vdir.join("SET.toml").is_file() {
        bail!("{set}/{version} is not a published version of a set (no SET.toml)");
    }
    let sha256 = sums
        .entry(vdir.clone())
        .or_insert_with(|| read_sums(&vdir.join("SHA256SUMS")))
        .get(&rel)
        .filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
        .filter(|_| rel != "SET.toml")
        .with_context(|| format!("{rel} is not listed in {set}/{version}/SHA256SUMS"))?
        .to_ascii_lowercase();
    let len = platform::open_regular(&file)
        .and_then(|f| f.metadata())
        .with_context(|| file.display().to_string())?
        .len();
    Ok(Iso {
        set: (*set).to_string(),
        version: (*version).to_string(),
        rel,
        sha256,
        len,
        path: file,
    })
}

/// The ISOs of every visible version under `archive/public`, newest version first per set.
#[cfg_attr(
    not(any(feature = "gui", test)),
    expect(dead_code, reason = "the GUI's ISO picker")
)]
pub(crate) fn isos(archive: &Path) -> Vec<Iso> {
    let public = archive.join("public");
    let mut sets: Vec<String> = std::fs::read_dir(&public)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| !n.starts_with('.'))
        .collect();
    sets.sort();
    let mut out = Vec::new();
    let mut sums = SumsCache::new();
    for set in sets {
        for version in version_dirs(&public.join(&set)) {
            let vdir = public.join(&set).join(&version);
            let mut rels: Vec<String> = sums
                .entry(vdir.clone())
                .or_insert_with(|| read_sums(&vdir.join("SHA256SUMS")))
                .keys()
                .filter(|r| r.to_ascii_lowercase().ends_with(".iso"))
                .cloned()
                .collect();
            rels.sort();
            out.extend(
                rels.iter()
                    .filter_map(|r| locate(&vdir.join(r), &mut sums).ok()),
            );
        }
    }
    out
}

/// Why a disk is not written to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Refusal {
    Primary,
    /// A copy rule's target or a registered drive, with which.
    Protected(String),
    /// It holds `/`, `/boot` or the running binary.
    System(String),
    /// A mount point or swap device on it.
    Mounted(String),
    ReadOnly,
    TooSmall {
        size: u64,
        need: u64,
    },
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Primary => write!(f, "it holds the primary drive"),
            Self::Protected(what) => write!(f, "it holds {what}"),
            Self::System(what) => write!(f, "it is the system disk (it holds {what})"),
            Self::Mounted(at) => write!(f, "it is in use ({at})"),
            Self::ReadOnly => write!(f, "it is read-only"),
            Self::TooSmall { size, need } => {
                write!(f, "it holds {}, the ISO needs {}", gb(*size), gb(*need))
            }
        }
    }
}

/// What no ISO may be written over: the primary, copy targets (of rules and of one-off
/// copies), registered drives, and the disks the running system uses.
#[derive(Debug, Clone)]
pub(crate) struct Guard {
    primary: DriveId,
    protected: Vec<(DriveId, String)>,
    host: HostDisks,
}

impl Guard {
    pub(crate) fn load(paths: &Paths, cfg: &Config, host: HostDisks) -> Result<Self> {
        let mut protected: Vec<(DriveId, String)> = rules::load(&paths.copy_rules)?
            .into_iter()
            .filter_map(|r| match r.target {
                Target::Drive { id, .. } => Some((id, format!("the target of copy rule {}", r.id))),
                Target::Dir { .. } => None,
            })
            .collect();
        protected.extend(load_drives(&paths.drives_d)?.into_iter().filter_map(|d| {
            let id = d.id.parse().ok()?;
            Some((id, format!("registered drive {}", d.id)))
        }));
        // One-off copies (`copy <id>` without -t) have no rule: the daemon still wants the
        // target of an unfinished one (`mount_added`), and `status/copy.json` remembers the
        // drives finished ones wrote. Entries from before the `drive` field fall back to the
        // target's name, which is the id unless the drive had a label.
        let jobs = Store::new(paths.queue.clone()).jobs()?;
        let unfinished = jobs.into_iter().filter_map(|j| match j.kind {
            JobKind::Copy {
                target: Target::Drive { id, .. },
                ..
            } if !matches!(j.state, JobState::Done | JobState::Canceled) => Some(id),
            _ => None,
        });
        let written = Status::read(&paths.status_file("copy"))
            .sets
            .into_iter()
            .filter(|v| v["name"].as_str().is_some_and(|n| n.starts_with("once-")))
            .filter_map(|v| {
                let drive = v["drive"].as_str().filter(|s| !s.is_empty());
                let name = v["target"].as_str().and_then(|t| t.split('/').next());
                drive.or(name)?.parse().ok()
            });
        for id in unfinished.chain(written).collect::<Vec<DriveId>>() {
            if !protected.iter().any(|(p, _)| p.key() == id.key()) {
                let what = format!("the target of a one-off copy to {id}");
                protected.push((id, what));
            }
        }
        Ok(Self {
            primary: cfg.primary_uuid.clone(),
            protected,
            host,
        })
    }

    /// Every reason not to write an ISO of `need` bytes to `d`; empty when it may be.
    pub(crate) fn refusals(&self, d: &Disk, need: u64) -> Vec<Refusal> {
        let name = Path::new(&d.device)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();
        let holds = |id: &DriveId| d.ids.iter().any(|x| id.matches(x));
        let mut out = Vec::new();
        if holds(&self.primary) {
            out.push(Refusal::Primary);
        }
        for (id, what) in &self.protected {
            if holds(id) {
                out.push(Refusal::Protected(what.clone()));
            }
        }
        for (disk, what) in &self.host.system {
            if disk == name {
                out.push(Refusal::System(what.clone()));
            }
        }
        let busy = self.host.busy.iter().filter(|(disk, _)| disk == name);
        let at = d.mounts.iter().map(|m| m.display().to_string());
        for place in busy.map(|(_, at)| at.clone()).chain(at) {
            let r = Refusal::Mounted(place);
            if !out.contains(&r) {
                out.push(r);
            }
        }
        if d.read_only {
            out.push(Refusal::ReadOnly);
        }
        if d.size < need {
            out.push(Refusal::TooSmall { size: d.size, need });
        }
        out
    }
}

/// What a person types (CLI) or ticks against (GUI) before the disk is erased.
pub(crate) fn phrase(d: &Disk) -> String {
    let name = if d.model.is_empty() {
        &d.device
    } else {
        &d.model
    };
    format!("{name} {}", gb(d.size))
}

/// Only the spaces around the typed text are forgiven, never its case or digits.
pub(crate) fn confirmed(d: &Disk, typed: &str) -> bool {
    typed.trim() == phrase(d)
}

/// The id `pick` finds this disk by again: udisks' drive id when it has one.
pub(crate) fn key(d: &Disk) -> &str {
    if d.drive_id.is_empty() {
        &d.device
    } else {
        &d.drive_id
    }
}

/// The disk `arg` names: its udisks drive id, its device (`/dev/sdb`), or the id of a
/// filesystem on it. Two disks matching (sticks written from the same ISO share its id, and
/// sticks with no serial share a drive id) is an error, not a choice; the device always tells
/// them apart, and `write` checks that it is still the disk that was confirmed.
pub(crate) fn pick<'a>(disks: &'a [Disk], arg: &str) -> Result<&'a Disk> {
    let id: Option<DriveId> = arg.parse().ok();
    let hits: Vec<&Disk> = disks
        .iter()
        .filter(|d| {
            d.drive_id == arg
                || d.device == arg
                || id
                    .as_ref()
                    .is_some_and(|i| d.ids.iter().any(|x| i.matches(x)))
        })
        .collect();
    match hits.as_slice() {
        [d] => Ok(d),
        [] => bail!("no disk matches {arg:?}; 'preserver write-iso <iso>' lists them"),
        _ => bail!(
            "{arg:?} matches more than one disk ({}): name one by its device",
            hits.iter()
                .map(|d| d.device.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

/// The disks with what keeps each from being written, as the CLI lists them.
pub(crate) fn listing(disks: &[Disk], guard: &Guard, need: u64) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    for d in disks {
        let why = guard.refusals(d, need);
        let verdict = if why.is_empty() {
            "can be written".to_string()
        } else {
            format!("refused: {}", join(&why))
        };
        let _ = writeln!(
            out,
            "  {}  {}  id {}\n    {verdict}",
            d.device,
            phrase(d),
            key(d)
        );
    }
    if out.is_empty() {
        out.push_str("  (udisks reports no disks)\n");
    }
    out
}

fn join(why: &[Refusal]) -> String {
    why.iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("; ")
}

/// Everything write-iso needs from the OS.
pub(crate) struct Env<'a> {
    pub disks: &'a (dyn Fn() -> Result<Vec<Disk>> + Sync),
    pub host: &'a (dyn Fn() -> io::Result<HostDisks> + Sync),
    /// The whole disk, for writing (`true`) or reading. udisks opens it by object path, which
    /// is named after the kernel name a newly attached disk inherits.
    pub open: &'a (dyn Fn(&Disk, bool) -> Result<File> + Sync),
    /// What an open descriptor is on: its device numbers and `diskseq` (`Disk::{dev, seq}`).
    pub ident: &'a (dyn Fn(&File) -> io::Result<DiskIdent> + Sync),
}

fn open_real(d: &Disk, write: bool) -> Result<File> {
    platform::open_disk(&d.object, write)
}

pub(crate) const REAL: Env<'static> = Env {
    disks: &platform::list_disks,
    host: &platform::host_disks,
    open: &open_real,
    ident: &platform::disk_ident,
};

/// The same attach of the same disk: what tells two disks at one device name apart. Not the
/// filesystem ids or mounts, which the write itself changes.
fn same(a: &Disk, b: &Disk) -> bool {
    (
        &a.object,
        &a.device,
        a.dev,
        a.seq,
        &a.drive_id,
        &a.model,
        a.size,
    ) == (
        &b.object,
        &b.device,
        b.dev,
        b.seq,
        &b.drive_id,
        &b.model,
        b.size,
    )
}

fn refuse(guard: &Guard, d: &Disk, need: u64) -> Result<()> {
    let why = guard.refusals(d, need);
    if !why.is_empty() {
        bail!(
            "refusing to write to {} ({}): {}",
            d.device,
            phrase(d),
            join(&why)
        );
    }
    Ok(())
}

/// The ISO and the disk, once nothing refuses them; what the CLI shows before it asks.
pub(crate) fn prepare(
    paths: &Paths,
    cfg: &Config,
    env: &Env,
    iso: &Path,
    target: &str,
) -> Result<(Iso, Disk)> {
    let iso = locate_iso(iso)?;
    let host = (env.host)().context("which disks the system uses")?;
    let guard = Guard::load(paths, cfg, host)?;
    let disks = (env.disks)().context("list disks (udisks2)")?;
    let disk = pick(&disks, target)?.clone();
    refuse(&guard, &disk, iso.len)?;
    Ok((iso, disk))
}

/// `want` as udisks lists it now, if it is still that disk.
fn relist(env: &Env, want: &Disk) -> Result<Disk> {
    (env.disks)()
        .context("list disks (udisks2)")?
        .into_iter()
        .find(|d| d.object == want.object && same(d, want))
        .with_context(|| {
            format!(
                "{} ({}) is gone or was replaced since it was confirmed",
                want.device,
                phrase(want)
            )
        })
}

/// Everything `prepare` and the confirmation checked, checked again on the disk as it is now.
fn cleared(
    paths: &Paths,
    cfg: &Config,
    env: &Env,
    want: &Disk,
    typed: &str,
    need: u64,
) -> Result<()> {
    let now = relist(env, want)?;
    let host = (env.host)().context("which disks the system uses")?;
    refuse(&Guard::load(paths, cfg, host)?, &now, need)?;
    if !confirmed(&now, typed) {
        bail!(
            "the confirmation {:?} does not match {:?}",
            typed.trim(),
            phrase(&now)
        );
    }
    Ok(())
}

/// The descriptor udisks handed back is on the confirmed attach of the confirmed disk. Without
/// a `diskseq` on either side (a kernel before 5.15) the device numbers and the relisting
/// are all there is.
fn held(env: &Env, f: &File, want: &Disk) -> Result<()> {
    let (dev, seq) = (env.ident)(f).context("which disk udisks opened")?;
    if (dev, seq) != (want.dev, want.seq) {
        bail!(
            "udisks opened another disk than the {} ({}) that was confirmed: it was unplugged or replaced",
            want.device,
            phrase(want)
        );
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stage {
    Starting,
    Checking,
    Writing,
    Reading,
}

/// What a run has done, for the CLI's lines and the GUI's bar, and the flag that stops it.
/// Relaxed throughout: they carry no data, and the result comes back through the join.
#[derive(Debug, Default)]
pub(crate) struct Progress {
    pub stop: AtomicBool,
    stage: AtomicU8,
    pub done: AtomicU64,
    pub total: AtomicU64,
}

impl Progress {
    pub(crate) fn stage(&self) -> Stage {
        match self.stage.load(Ordering::Relaxed) {
            1 => Stage::Checking,
            2 => Stage::Writing,
            3 => Stage::Reading,
            _ => Stage::Starting,
        }
    }

    fn enter(&self, s: Stage, total: u64) {
        self.done.store(0, Ordering::Relaxed);
        self.total.store(total, Ordering::Relaxed);
        self.stage.store(s as u8, Ordering::Relaxed);
    }

    pub(crate) fn fraction(&self) -> f32 {
        let (done, total) = (
            self.done.load(Ordering::Relaxed),
            self.total.load(Ordering::Relaxed),
        );
        if total == 0 {
            return 0.0;
        }
        #[expect(
            clippy::cast_precision_loss,
            clippy::cast_possible_truncation,
            reason = "a progress bar's fraction"
        )]
        let f = (done.min(total) as f64 / total as f64) as f32;
        f
    }

    pub(crate) fn line(&self) -> String {
        let what = match self.stage() {
            Stage::Starting => return "starting".into(),
            Stage::Checking => "checking the ISO",
            Stage::Writing => "writing",
            Stage::Reading => "reading back",
        };
        let pct = (self.fraction() * 100.0).floor();
        format!(
            "{what}: {pct:.0}% ({} of {})",
            gb(self.done.load(Ordering::Relaxed)),
            gb(self.total.load(Ordering::Relaxed))
        )
    }
}

#[derive(Debug)]
struct Stopped;

impl std::fmt::Display for Stopped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("stopped")
    }
}

impl std::error::Error for Stopped {}

/// Reads exactly `len` bytes of `src`, copying them to `dst` when there is one, and returns
/// their SHA-256. Checks the stop flag between chunks.
fn pump(
    src: &mut dyn Read,
    mut dst: Option<&mut dyn Write>,
    len: u64,
    prog: &Progress,
) -> Result<String> {
    let mut h = Sha256::new();
    let mut buf = vec![0u8; CHUNK];
    let mut left = len;
    while left > 0 {
        if prog.stop.load(Ordering::Relaxed) {
            return Err(Stopped.into());
        }
        let n = usize::try_from(left).map_or(CHUNK, |l| l.min(CHUNK));
        src.read_exact(&mut buf[..n])
            .with_context(|| format!("read at byte {}", len - left))?;
        if let Some(d) = dst.as_mut() {
            d.write_all(&buf[..n])
                .with_context(|| format!("write at byte {}", len - left))?;
        }
        h.update(&buf[..n]);
        left -= n as u64;
        prog.done.fetch_add(n as u64, Ordering::Relaxed);
    }
    Ok(hex(&h.finalize()))
}

/// Writes the ISO over the whole disk `disk` (as `prepare` or the GUI's listing found it) and
/// reads it back. The ISO is hashed first, then everything `prepare` checks is checked again
/// on the disk as udisks lists it now, `typed` must still match it, and it must still be the
/// same attach of the same disk: a stick swapped while the ISO was hashed would otherwise
/// inherit its device name. The descriptor udisks opens after the polkit prompt is checked
/// the same way before a byte is written, and again for the read-back.
pub(crate) fn write(
    paths: &Paths,
    cfg: &Config,
    env: &Env,
    iso: &Path,
    disk: &Disk,
    typed: &str,
    prog: &Progress,
) -> Result<String> {
    let iso = locate_iso(iso)?;
    let mut src =
        platform::open_regular(&iso.path).with_context(|| iso.path.display().to_string())?;
    prog.enter(Stage::Checking, iso.len);
    let got = pump(&mut src, None, iso.len, prog).context("nothing written")?;
    if got != iso.sha256 {
        bail!(
            "{} does not match its set's SHA256SUMS (sha256 {got}); nothing written",
            iso.name()
        );
    }
    src.seek(SeekFrom::Start(0))?;
    cleared(paths, cfg, env, disk, typed, iso.len).context("nothing written")?;
    prog.enter(Stage::Writing, iso.len);
    let partial = || {
        format!(
            "{} now holds a partial image that will not boot",
            disk.device
        )
    };
    let mut dst =
        (env.open)(disk, true).context("open the disk for writing (udisks OpenForRestore)")?;
    held(env, &dst, disk)
        .and_then(|()| cleared(paths, cfg, env, disk, typed, iso.len))
        .context("nothing written")?;
    // Stop is checked before each chunk is written, so one pressed during the polkit prompt
    // ends the run here with the disk untouched.
    let wrote = pump(&mut src, Some(&mut dst), iso.len, prog).map_err(|e| {
        if e.is::<Stopped>() && prog.done.load(Ordering::Relaxed) == 0 {
            e.context("nothing written")
        } else {
            e.context(partial())
        }
    })?;
    dst.sync_all().with_context(partial)?;
    // The written pages stay cached: without this the read-back would read memory.
    platform::drop_cache(&dst).context("drop the written pages from the cache")?;
    drop(dst);
    if wrote != iso.sha256 {
        bail!(
            "{} changed while it was being written; {}",
            iso.name(),
            partial()
        );
    }
    prog.enter(Stage::Reading, iso.len);
    let unchecked = || format!("{} was written but not read back", disk.device);
    let mut back = (env.open)(disk, false)
        .context("open the disk to read it back (udisks OpenForBackup)")
        .with_context(unchecked)?;
    // A read-back of another disk could pass if it holds the same image.
    held(env, &back, disk)
        .and_then(|()| relist(env, disk).map(drop))
        .with_context(unchecked)?;
    platform::drop_cache(&back).with_context(unchecked)?;
    let read = pump(&mut back, None, iso.len, prog).with_context(unchecked)?;
    if read != iso.sha256 {
        bail!(
            "reading {} back gave sha256 {read}, not the ISO's: the stick is bad or failing",
            disk.device
        );
    }
    Ok(format!(
        "{} written to {} ({}) and read back",
        iso.name(),
        disk.device,
        phrase(disk)
    ))
}

/// The GUI's pickers: the primary's ISOs, the disks, and what refuses each.
#[cfg(feature = "gui")]
pub(crate) struct Choices {
    pub isos: Vec<Iso>,
    pub disks: Vec<Disk>,
    pub guard: Guard,
}

/// Mounts the primary to look for ISOs, as `public --list` does.
#[cfg(feature = "gui")]
pub(crate) fn choices(paths: &mut Paths, cfg: &Config, env: &Env) -> Result<Choices> {
    let host = (env.host)().context("which disks the system uses")?;
    let guard = Guard::load(paths, cfg, host)?;
    let disks = (env.disks)().context("list disks (udisks2)")?;
    paths.mount(&cfg.primary_uuid)?;
    Ok(Choices {
        isos: isos(&paths.archive()),
        disks,
        guard,
    })
}

#[cfg(target_os = "linux")]
fn stop_on_signal(prog: &Arc<Progress>) -> Result<()> {
    let p = Arc::clone(prog);
    platform::on_stop(move |_| p.stop.store(true, Ordering::Relaxed)).context("waiting for Ctrl-C")
}

#[cfg(windows)]
#[expect(clippy::unnecessary_wraps, reason = "same signature as the linux fn")]
fn stop_on_signal(_prog: &Arc<Progress>) -> Result<()> {
    Ok(())
}

/// `preserver write-iso <iso> [<drive id>]`: without a disk it lists them and what refuses
/// each; with one it asks for the model and size typed back, then writes.
pub(crate) fn cli(paths: &Paths, cfg: &Config, iso: &Path, target: Option<&str>) -> Result<()> {
    if cfg!(windows) {
        bail!("write-iso runs on Linux only");
    }
    let env = REAL;
    let Some(target) = target else {
        let iso = locate_iso(iso)?;
        let guard = Guard::load(paths, cfg, (env.host)()?)?;
        let disks = (env.disks)().context("list disks (udisks2)")?;
        print!(
            "disks for {} ({}):\n{}",
            iso.name(),
            gb(iso.len),
            listing(&disks, &guard, iso.len)
        );
        return Ok(());
    };
    let (found, disk) = prepare(paths, cfg, &env, iso, target)?;
    println!(
        "ISO:    {} ({}), sha256 from its set's SHA256SUMS\ntarget: {}  {}  id {}",
        found.name(),
        gb(found.len),
        disk.device,
        phrase(&disk),
        key(&disk)
    );
    println!(
        "Everything on {} will be erased. To go on, type its model and size exactly as shown:\n  {}",
        disk.device,
        phrase(&disk)
    );
    print!("> ");
    io::stdout().flush()?;
    let mut typed = String::new();
    io::stdin().read_line(&mut typed)?;
    if !confirmed(&disk, &typed) {
        bail!("not confirmed; nothing written");
    }
    let prog = Arc::new(Progress::default());
    stop_on_signal(&prog)?;
    let msg = std::thread::scope(|s| {
        let run = s.spawn(|| write(paths, cfg, &env, iso, &disk, &typed, &prog));
        let (mut shown, mut at) = (Stage::Starting, Instant::now());
        while !run.is_finished() {
            std::thread::sleep(Duration::from_millis(250));
            let stage = prog.stage();
            if stage != shown || at.elapsed() >= Duration::from_secs(5) {
                eprintln!("{}", prog.line());
                (shown, at) = (stage, Instant::now());
            }
        }
        run.join()
            .unwrap_or_else(|_| Err(anyhow::anyhow!("the write thread panicked")))
    })?;
    println!("{msg}");
    Ok(())
}

#[cfg(test)]
mod tests;
