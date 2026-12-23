//! What a person asks for, from the CLI or the tray, on its way to the queue. People's actions
//! mount the drives a job needs (the daemon's lanes never do), then hand the job to the daemon
//! when it runs, or to this process.

use crate::catalog::Catalog;
use crate::config::{Config, DriveId, Transport};
use crate::copy::{self, rules};
use crate::paths::Paths;
use crate::queue::{JobKind, JobState, Store, Target};
use crate::status::{self, Status};
use crate::tray_model::{Command, Inputs, Job};
use crate::{platform, public, scrub};
use anyhow::{Context, Result, ensure};
use jiff::Timestamp;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};

/// The daemon holds its lock for life, so the lock, not `status/daemon.json`, says it runs.
pub(crate) fn daemon_live(paths: &Paths) -> bool {
    status::lock_held(&paths.lock_file("daemon"))
}

/// The daemon watches the queue directory for this file, so a new job runs at once.
pub(crate) fn wake(paths: &Paths) -> Result<()> {
    Ok(platform::write_private(&paths.queue.join("wake"), b"")?)
}

/// Best effort: a drive that will not mount leaves its job Blocked, where the queue shows it.
pub(crate) fn mount(id: &DriveId) {
    if let Err(e) = platform::mount(id) {
        tracing::info!("{id} is not mounted ({e:#}); its jobs wait for it");
    }
}

/// Mounts the drives copies went to, for a repair to read from.
pub(crate) fn mount_copies(paths: &Paths) {
    match copy::targets(paths) {
        Ok(targets) => {
            for t in &targets {
                if let Target::Drive { id, .. } = t {
                    mount(id);
                }
            }
        }
        Err(e) => tracing::warn!("copy targets: {e:#}"),
    }
}

/// Queues the local-folder job (when config.toml lists any) and, unless `local_only`, the
/// GitHub one. A GitHub job already waiting over another transport than `transport` is refused
/// rather than run over the one it was queued with.
pub(crate) fn enqueue_personal(
    paths: &Paths,
    cfg: &Config,
    local_only: bool,
    transport: Option<Transport>,
    tidy: bool,
) -> Result<Vec<String>> {
    let store = Store::new(paths.queue.clone());
    if let Some(t) = transport.filter(|_| !local_only) {
        same_transport(&store, cfg, t)?;
    }
    mount(&cfg.primary_uuid);
    let mut ids = Vec::new();
    if !cfg.local.is_empty() {
        ids.push(store.enqueue(&JobKind::Local, &cfg.primary_uuid, 0, tidy)?);
    }
    if !local_only {
        ids.push(store.enqueue(&JobKind::Github { transport }, &cfg.primary_uuid, 1, tidy)?);
    }
    Ok(ids)
}

fn same_transport(store: &Store, cfg: &Config, want: Transport) -> Result<()> {
    for j in store.jobs()? {
        let JobKind::Github { transport } = j.kind else {
            continue;
        };
        let was = transport.unwrap_or(cfg.transport);
        ensure!(
            matches!(j.state, JobState::Done | JobState::Canceled) || was == want,
            "GitHub job {} is already queued over {}; cancel it (preserver queue cancel {}) \
             or leave out --transport",
            j.id,
            was.as_str(),
            j.id
        );
    }
    Ok(())
}

/// Queues a job per catalog set (or the named ones).
#[cfg_attr(
    windows,
    allow(dead_code, reason = "the Windows tray arrives in phase 5")
)]
pub(crate) fn enqueue_public(
    paths: &Paths,
    cfg: &Config,
    sets: &[String],
    tidy: bool,
) -> Result<Vec<String>> {
    mount(&cfg.primary_uuid);
    let all = sets.is_empty();
    let cat = Catalog::embedded()?;
    let sets = cat.select(sets, false)?;
    let store = Store::new(paths.queue.clone());
    let mut jobs: Vec<String> =
        public::enqueue_all(&store, &sets, &cfg.primary_uuid, tidy, &|_| false)?
            .into_iter()
            .map(|(_, id)| id)
            .collect();
    if all && let Some(id) = public::enqueue_user_models(&store, cfg, tidy)? {
        jobs.push(id);
    }
    Ok(jobs)
}

/// Queues one run of a saved copy rule, ahead of its schedule.
pub(crate) fn enqueue_copy_rule(
    paths: &Paths,
    cfg: &Config,
    rule_id: &str,
    tidy: bool,
) -> Result<String> {
    let kind = copy::rule_kind(paths, rule_id)?;
    mount(&cfg.primary_uuid);
    if let JobKind::Copy {
        target: Target::Drive { id, .. },
        ..
    } = &kind
    {
        mount(id);
    }
    Store::new(paths.queue.clone()).enqueue(&kind, &cfg.primary_uuid, copy::RULE_PRIORITY, tidy)
}

/// Queues a check of the whole archive, ahead of the weekly quarter.
pub(crate) fn enqueue_verify(paths: &Paths, cfg: &Config, tidy: bool) -> Result<String> {
    mount(&cfg.primary_uuid);
    let kind = JobKind::Verify { full: true };
    Store::new(paths.queue.clone()).enqueue(&kind, &cfg.primary_uuid, 0, tidy)
}

#[cfg_attr(
    windows,
    allow(dead_code, reason = "the Windows tray arrives in phase 5")
)]
pub(crate) fn cancel(paths: &Paths, id: &str) -> Result<()> {
    Store::new(paths.queue.clone()).edit_control(Some(id), |c| c.cancel = true)
}

/// Pauses or resumes the whole queue through `all.ctl`.
#[cfg_attr(
    windows,
    allow(dead_code, reason = "the Windows tray arrives in phase 5")
)]
pub(crate) fn pause_all(paths: &Paths, pause: bool) -> Result<()> {
    Store::new(paths.queue.clone()).edit_control(None, |c| c.pause = pause)
}

/// The `preserver` binary: this one, or the one next to preserver-gui.
fn preserver_exe() -> std::io::Result<PathBuf> {
    preserver_for(&std::env::current_exe()?)
}

fn preserver_for(exe: &Path) -> std::io::Result<PathBuf> {
    let name = exe.file_name().and_then(|n| n.to_str()).unwrap_or_default();
    // An upgrade renames a new binary over the running one, and Linux then reports this
    // process's exe as "<path> (deleted)", which no longer names a file.
    if !name.starts_with("preserver-gui") && exe.exists() {
        return Ok(exe.to_path_buf());
    }
    let sibling = exe.with_file_name(format!("preserver{}", std::env::consts::EXE_SUFFIX));
    if sibling.exists() {
        return Ok(sibling);
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::NotFound,
        format!("{} not found", sibling.display()),
    ))
}

/// Runs `preserver <args>`, with no shell and no stdin.
#[cfg_attr(
    windows,
    allow(dead_code, reason = "the Windows tray arrives in phase 5")
)]
pub(crate) fn spawn_foreground(args: &[String]) -> std::io::Result<Child> {
    let mut cmd = std::process::Command::new(preserver_exe()?);
    cmd.args(args).stdin(Stdio::null());
    // preserver.exe is a console program: started from the GUI, which has no console, Windows
    // would open a console window for every run. CREATE_NO_WINDOW.
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut cmd, 0x0800_0000);
    cmd.spawn()
}

/// `preserver open`: mounts the primary and opens its archive folder.
#[cfg_attr(
    windows,
    allow(dead_code, reason = "the Windows tray arrives in phase 5")
)]
pub(crate) fn open_archive() -> Result<()> {
    let status = spawn_foreground(&["open".to_string()])
        .context("start preserver open")?
        .wait()?;
    ensure!(status.success(), "preserver open exited with {status}");
    Ok(())
}

/// What the tray and the GUI do for a command: queue it for the daemon when one runs, else run
/// it here as a `--foreground` child and wait for its exit status.
#[cfg_attr(
    windows,
    allow(dead_code, reason = "the Windows tray arrives in phase 5")
)]
pub(crate) fn run(paths: &Paths, cmd: &Command) -> Result<()> {
    if !daemon_live(paths) {
        let since = Timestamp::now();
        let status = spawn_foreground(&cmd.args())
            .context("start preserver")?
            .wait()?;
        ensure!(
            status.success() || status.code() == Some(1) && did_its_work(paths, cmd, since),
            "preserver exited with {status}"
        );
        return Ok(());
    }
    let cfg = Config::load(&paths.cfg)?;
    match cmd {
        Command::Personal => enqueue_personal(paths, &cfg, false, None, false).map(drop)?,
        Command::Local => enqueue_personal(paths, &cfg, true, None, false).map(drop)?,
        Command::Public => enqueue_public(paths, &cfg, &[], false).map(drop)?,
        Command::CopyRule(id) => enqueue_copy_rule(paths, &cfg, id, false).map(drop)?,
        Command::Verify => enqueue_verify(paths, &cfg, false).map(drop)?,
        Command::Repair => scrub::repair::enqueue(paths, &cfg, false).map(drop)?,
    }
    wake(paths)
}

/// Whether a check or a repair that exited with 1 got to work since then, or left its job to the
/// worker that holds the lane. 1 is also its answer while there are findings, and those, a
/// failed check and a failed job all show by themselves.
#[cfg_attr(
    windows,
    allow(dead_code, reason = "the Windows tray arrives in phase 5")
)]
fn did_its_work(paths: &Paths, cmd: &Command, since: Timestamp) -> bool {
    let (status, mine): (_, fn(&JobKind) -> bool) = match cmd {
        Command::Verify => ("verify", |k| matches!(k, JobKind::Verify { full: true })),
        // A repair is a job of the download lane.
        Command::Repair => ("public", |k| {
            matches!(k, JobKind::Repair | JobKind::Mirror { .. })
        }),
        _ => return false,
    };
    let ran = Status::read(&paths.status_file(status)).last_run;
    ran.is_some_and(|t| t >= since)
        || Store::new(paths.queue.clone()).jobs().is_ok_and(|jobs| {
            jobs.iter().any(|j| {
                mine(&j.kind) && matches!(j.state, JobState::Queued | JobState::Running { .. })
            })
        })
}

/// Everything the tray model needs, read from the status files, locks and queue.
#[cfg_attr(
    windows,
    allow(dead_code, reason = "the Windows tray arrives in phase 5")
)]
pub(crate) fn snapshot(
    paths: &Paths,
    starting: Vec<Command>,
    start_failure: Option<String>,
) -> Inputs {
    let job = |name| {
        let status = Status::read(&paths.status_file(name));
        // The lock is only probed for a job that claims to run: probing takes it for an instant.
        let locked = status.running && status::lock_held(&paths.lock_file(name));
        Job { status, locked }
    };
    let store = Store::new(paths.queue.clone());
    let cfg = Config::load(&paths.cfg).ok();
    let now = jiff::Zoned::now();
    Inputs {
        github: job("github"),
        local: job("local"),
        public: job("public"),
        daemon: job("daemon"),
        verify: job("verify"),
        archive: cfg
            .as_ref()
            .map(|c| scrub::overview(paths, c).map_err(|e| format!("{e:#}"))),
        jobs: store.jobs().unwrap_or_default(),
        queue_paused: store.control(None).pause,
        starting,
        start_failure,
        today: now.date(),
        tz: now.time_zone().clone(),
        transport: cfg.as_ref().map(|c| c.transport),
        github_schedule: cfg.as_ref().and_then(|c| c.schedule.personal),
        has_local: cfg.as_ref().is_some_and(|c| !c.local.is_empty()),
        rules: rules::load(&paths.copy_rules)
            .unwrap_or_default()
            .into_iter()
            .map(|r| (r.id, r.target.name()))
            .collect(),
    }
}

/// Mounts the job's drives, then asks its worker to run it again (a paused one too), this time
/// downloading files the bad-file ledger would skip. The control file wakes the daemon by itself.
pub(crate) fn retry(paths: &Paths, id: &str) -> Result<()> {
    let store = Store::new(paths.queue.clone());
    let job = store.job(id)?;
    mount(&job.drive);
    match &job.kind {
        JobKind::Copy {
            target: Target::Drive { id, .. },
            ..
        } => mount(id),
        JobKind::Repair => mount_copies(paths),
        _ => {}
    }
    store.edit_control(Some(id), |c| {
        c.retry += 1;
        c.recheck += 1;
        c.pause = false;
    })
}

/// Steps the CLI's `personal`, `public` and `copy` share. With a daemon running (and no
/// `--foreground`) or another worker on the lane, the jobs are queued for it and `None` comes
/// back. Otherwise this process takes the lane's lock before it queues, so the daemon cannot
/// pick the jobs up, and gets the lock and the job ids to run them itself.
pub(crate) fn handoff(
    paths: &Paths,
    lane_lock: &str,
    foreground: bool,
    enqueue: impl Fn(bool) -> Result<Vec<String>>,
) -> Result<Option<(File, Vec<String>)>> {
    if !foreground && daemon_live(paths) {
        let ids = enqueue(false)?;
        wake(paths)?;
        println!(
            "queued as {}; the daemon runs it ('preserver queue list --watch')",
            ids.join(", ")
        );
        return Ok(None);
    }
    let Some(lock) = status::try_lock(&paths.lock_file(lane_lock))? else {
        enqueue(false)?;
        wake(paths)?;
        println!("queued; a worker is running");
        return Ok(None);
    };
    if !foreground {
        println!("no daemon running; running here");
    }
    Ok(Some((lock, enqueue(true)?)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{TempDir, paths};

    #[test]
    fn snapshot_of_an_empty_home() {
        let tmp = TempDir::new();
        let i = snapshot(&paths(tmp.path()), Vec::new(), None);
        assert!(i.jobs.is_empty() && i.rules.is_empty() && !i.has_local);
        assert!(i.archive.is_none(), "no config, so no primary");
        assert!(i.verify.status.last_run.is_none());
    }

    #[test]
    fn an_archive_never_checked_and_a_state_file_that_cannot_be_read() {
        let tmp = TempDir::new();
        let paths = paths(tmp.path());
        std::fs::create_dir_all(&paths.cfg).unwrap();
        std::fs::write(
            paths.cfg.join("config.toml"),
            "owners = [\"a\"]\nprimary_uuid = \"0123-ABCD\"\n",
        )
        .unwrap();
        let archive = || snapshot(&paths, Vec::new(), None).archive.unwrap();
        let never = archive().unwrap();
        assert_eq!(never.covered, scrub::Covered::Never);
        assert!(never.findings.is_empty() && !never.repairable);

        let id: DriveId = "0123-ABCD".parse().unwrap();
        let dir = paths.verify.join(id.key());
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("state.json"), "{").unwrap();
        let e = archive().unwrap_err();
        assert!(e.contains("state.json"), "{e}");
    }

    #[test]
    fn a_check_that_found_damage_did_its_work() {
        let tmp = TempDir::new();
        let paths = paths(tmp.path());
        let since = Timestamp::now();
        let done = |c: &Command| did_its_work(&paths, c, since);
        assert!(!done(&Command::Verify) && !done(&Command::Repair));

        let ran = |name: &str, last_run| {
            Status {
                last_run: Some(last_run),
                ..Status::default()
            }
            .write(&paths.status_file(name))
            .unwrap();
        };
        std::fs::create_dir_all(paths.status_file("verify").parent().unwrap()).unwrap();
        ran("verify", since - jiff::SignedDuration::from_secs(1));
        assert!(!done(&Command::Verify), "an earlier run");
        ran("verify", Timestamp::now());
        assert!(done(&Command::Verify) && !done(&Command::Repair));
        ran("public", Timestamp::now());
        assert!(done(&Command::Repair));
        assert!(!done(&Command::Public), "its exit status counts");
    }

    #[test]
    fn a_check_queued_behind_another_run_did_not_fail_to_start() {
        let tmp = TempDir::new();
        let paths = paths(tmp.path());
        let store = Store::new(paths.queue.clone());
        let drive = "0123-ABCD".parse().unwrap();
        let mut j = store
            .create(&JobKind::Verify { full: true }, &drive, 0)
            .unwrap();
        let since = Timestamp::now();
        assert!(did_its_work(&paths, &Command::Verify, since));
        assert!(!did_its_work(&paths, &Command::Repair, since));
        j.state = JobState::Failed;
        store.save(&mut j).unwrap();
        assert!(!did_its_work(&paths, &Command::Verify, since));
    }

    #[test]
    fn the_gui_and_a_replaced_binary_run_the_preserver_next_to_them() {
        let tmp = TempDir::new();
        let file = |name: &str| {
            tmp.path()
                .join(format!("{name}{}", std::env::consts::EXE_SUFFIX))
        };
        let (cli, gui) = (file("preserver"), file("preserver-gui"));
        std::fs::write(&gui, "").unwrap();
        assert_eq!(
            preserver_for(&gui).unwrap_err().kind(),
            std::io::ErrorKind::NotFound
        );
        std::fs::write(&cli, "").unwrap();
        assert_eq!(preserver_for(&gui).unwrap(), cli);
        assert_eq!(preserver_for(&cli).unwrap(), cli);
        let gone = |p: &Path| PathBuf::from(format!("{} (deleted)", p.display()));
        assert_eq!(preserver_for(&gone(&gui)).unwrap(), cli);
        assert_eq!(preserver_for(&gone(&cli)).unwrap(), cli);
    }

    #[test]
    fn a_waiting_github_job_keeps_its_transport_or_refuses() {
        let tmp = TempDir::new();
        let store = Store::new(tmp.path().join("queue"));
        let cfg = Config::parse("owners = [\"a\"]\nprimary_uuid = \"0123abcd-2d54\"\n").unwrap();
        assert_eq!(cfg.transport, Transport::Ssh);
        let mut j = store
            .create(&JobKind::Github { transport: None }, &cfg.primary_uuid, 1)
            .unwrap();
        same_transport(&store, &cfg, Transport::Ssh).unwrap();
        let e = same_transport(&store, &cfg, Transport::Https).unwrap_err();
        assert!(e.to_string().contains("already queued over ssh"), "{e}");
        j.state = JobState::Canceled;
        store.save(&mut j).unwrap();
        same_transport(&store, &cfg, Transport::Https).unwrap();
    }

    #[test]
    fn the_daemon_lock_says_whether_it_runs() {
        let tmp = TempDir::new();
        let paths = paths(tmp.path());
        assert!(!daemon_live(&paths));
        let lock = status::try_lock(&paths.lock_file("daemon"))
            .unwrap()
            .unwrap();
        assert!(daemon_live(&paths));
        drop(lock);
    }
}
