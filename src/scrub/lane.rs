//! The verify lane: one job at a time under `preserver-verify-queue.lock`, then `verify`
//! (`status::job`). It reads the drive and writes nothing on it, so it runs beside the other
//! lanes and takes none of their locks.
//!
//! A job that found damage is Done: the findings are in the host's state, and only a run that
//! could not do its work is Failed.

use super::state::{Pos, State, StateFile};
use super::{Halt, Help, Passed, Summary, baselines, findings, wanted};
use crate::catalog::Catalog;
use crate::config::{Config, DriveId};
use crate::paths::Paths;
use crate::personal::lane::blocked;
use crate::platform::{self, DriveAt};
use crate::public::gb;
use crate::queue::{
    self, BlockReason, Job, JobKind, JobState, Lane, Pass, Progress, Store, apply_control,
    halt_requested, reset, runnable,
};
use crate::status::{self, Status};
use anyhow::{Result, bail};
use jiff::Timestamp;
use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// How often a run looks at its controls and saves how far it is.
const POLL: Duration = Duration::from_secs(1);
const SAY_EVERY: Duration = Duration::from_secs(5);

/// Everything the lane needs from outside, so tests can stand in for the drive and the person.
pub(super) struct Env<'a> {
    pub drive: &'a dyn Fn(&DriveId) -> DriveAt,
    /// Ctrl-C on a foreground run.
    pub stop: &'a dyn Fn() -> bool,
    pub say: &'a dyn Fn(&str),
    pub progress: &'a dyn Fn(&Passed),
    /// Title and body of an urgent notification.
    pub notify: &'a dyn Fn(&str, &str),
}

fn notify(title: &str, body: &str) {
    platform::notify(true, title, body);
}

/// One pass of the daemon's verify lane; quiet when a CLI run holds the lane or nothing is
/// runnable.
pub(crate) fn daemon_pass(paths: &Paths, pass: Pass) -> Result<()> {
    let Some(_lock) = status::try_lock(&paths.lock_file("verify-queue"))? else {
        return Ok(());
    };
    let store = Store::new(paths.queue.clone());
    if !runnable(&store, Lane::Verify, pass)? {
        return Ok(());
    }
    let start = Timestamp::now();
    let env = Env {
        drive: &platform::locate,
        stop: &|| false,
        say: &|s| tracing::info!("verify: {s}"),
        progress: &|_| {},
        notify: &notify,
    };
    work(paths, &store, &env, pass, None)?;
    record(paths, &store, &env, start)
}

/// Runs job `id` in this process, under the lane lock the caller holds. Anything but a run that
/// got to its end is an error.
pub(super) fn foreground(paths: &Paths, id: &str) -> Result<()> {
    let stop = Arc::new(AtomicBool::new(false));
    #[cfg(target_os = "linux")]
    {
        use anyhow::Context;
        let stop = Arc::clone(&stop);
        platform::on_stop(move |_| stop.store(true, Ordering::Relaxed))
            .context("waiting for Ctrl-C")?;
    }
    let store = Store::new(paths.queue.clone());
    let start = Timestamp::now();
    let said = Cell::new(Instant::now());
    // Relaxed: the flag carries no other data.
    let stopped = || stop.load(Ordering::Relaxed);
    let env = Env {
        drive: &platform::locate,
        stop: &stopped,
        say: &|s| println!("{s}"),
        progress: &|p| {
            if said.get().elapsed() >= SAY_EVERY {
                said.set(Instant::now());
                eprintln!(
                    "{} files, {} of {}; at {}",
                    p.files,
                    gb(p.bytes),
                    gb(p.total),
                    p.at.path()
                );
            }
        },
        notify: &notify,
    };
    work(paths, &store, &env, Pass::FRESH, Some(id))?;
    let job = store.job(id)?;
    record(paths, &store, &env, start)?;
    match job.state {
        JobState::Done => Ok(()),
        JobState::Failed => bail!(job.error.unwrap_or_else(|| job.state.to_string())),
        // The job stays, as it does when another lane's foreground run is killed.
        JobState::Queued if stopped() => bail!(
            "stopped; the daemon or the next `preserver verify` goes on from here, `preserver \
             queue cancel {id}` drops the run"
        ),
        s => bail!("{s} (job {id}); see `preserver queue list`"),
    }
}

/// Runs queued verify jobs, or only `id`, until none is runnable. The caller holds the
/// `verify-queue` lock, so a job left Running is a crashed worker's.
pub(super) fn work(
    paths: &Paths,
    store: &Store,
    env: &Env,
    pass: Pass,
    id: Option<&str>,
) -> Result<()> {
    reset(store, Lane::Verify, pass)?;
    loop {
        let paused = store.control(None).pause;
        let mut jobs: Vec<Job> = store
            .jobs()?
            .into_iter()
            .filter(|j| j.kind.lane() == Lane::Verify)
            .collect();
        for job in &mut jobs {
            if apply_control(store, job) {
                store.save(job)?;
            }
        }
        jobs.sort_by(|a, b| (a.priority, a.created, &a.id).cmp(&(b.priority, b.created, &b.id)));
        let next = jobs
            .into_iter()
            .find(|j| j.state == JobState::Queued && id.is_none_or(|id| j.id == id));
        match next {
            Some(job) if !paused && !(env.stop)() => run_job(paths, store, env, job)?,
            _ => return Ok(()),
        }
    }
}

/// Runs one job. Its controls are read and its progress saved from inside the run, which asks
/// at least once per chunk: a thread of its own could not end a read that hangs either.
fn run_job(paths: &Paths, store: &Store, env: &Env, mut job: Job) -> Result<()> {
    let log = RefCell::new(store.run_log(&job.id));
    log.borrow_mut().line("start");
    let say = |s: &str| {
        log.borrow_mut().line(s);
        (env.say)(s);
    };
    let at = (env.drive)(&job.drive);
    let mut paths = paths.clone();
    match (blocked(&at), at) {
        (None, DriveAt::Mounted(root)) => paths.mnt = root,
        (reason, _) => {
            job.state = JobState::Blocked(reason.unwrap_or(BlockReason::DriveAbsent));
            log.borrow_mut().line(&format!("end {}", job.state));
            return store.save(&mut job);
        }
    }

    job.state = JobState::Running {
        pid: std::process::id(),
    };
    job.attempts += 1;
    job.error = None;
    store.save(&mut job)?;

    let halt = Cell::new(None);
    let asked = Cell::new(Instant::now());
    let stop = || {
        if halt.get().is_none() && asked.get().elapsed() >= POLL {
            asked.set(Instant::now());
            halt.set(halt_requested(store, &job.id));
        }
        halt.get().is_some() || (env.stop)()
    };
    let bytes = Cell::new((job.progress.bytes_done, job.progress.bytes_total));
    let saved = Cell::new(Instant::now());
    let progress = |p: &Passed| {
        bytes.set((p.bytes.min(p.total), p.total));
        if saved.get().elapsed() >= POLL {
            saved.set(Instant::now());
            let mut j = job.clone();
            j.progress = Progress {
                bytes_done: bytes.get().0,
                bytes_total: p.total,
                current: vec![p.at.path()],
                ..Progress::default()
            };
            if let Err(e) = store.save(&mut j) {
                tracing::warn!("progress: {e:#}");
            }
        }
        (env.progress)(p);
    };
    let result = attempt(&mut paths, store, env, &job, &stop, &say, &progress);

    job.progress = Progress {
        bytes_done: bytes.get().0,
        bytes_total: bytes.get().1,
        ..Progress::default()
    };
    if let Err(e) = tell(&StateFile::new(&paths, &job.drive), env) {
        tracing::warn!("verify findings: {e:#}");
    }
    job.state = match result {
        Ok((sum, found)) => {
            job.progress.bytes_done = job.progress.bytes_total;
            say(&format!("{} files, {} read", sum.files, gb(sum.read)));
            if sum.unlisted > 0 {
                say(&format!(
                    "kit: {} files its SHA256SUMS does not list were not checked",
                    sum.unlisted
                ));
            }
            for line in baselines(&sum) {
                say(&line);
            }
            for line in found.lines() {
                log.borrow_mut().line(line);
            }
            JobState::Done
        }
        Err(e) => match (e.downcast_ref(), halt.get()) {
            (Some(Halt::Stopped), Some(queue::Halt::Cancel)) => JobState::Canceled,
            (Some(Halt::Stopped), Some(_)) => JobState::Paused,
            (Some(Halt::Stopped), None) => JobState::Queued,
            (why, _) => {
                log.borrow_mut().line(&format!("{e:#}"));
                let gone = blocked(&(env.drive)(&job.drive));
                if gone.is_some() || why == Some(&Halt::NoDrive) {
                    // Unplugging is not the job's fault. One plugged in again already waits for
                    // its drive event, or the hourly sweep.
                    job.attempts -= 1;
                    JobState::Blocked(gone.unwrap_or(BlockReason::DriveAbsent))
                } else {
                    job.error = Some(format!("{e:#}"));
                    JobState::Failed
                }
            }
        },
    };
    log.borrow_mut().line(&format!("end {}", job.state));
    store.save(&mut job)
}

/// The run itself, under the `verify` lock, and its findings in words.
fn attempt(
    paths: &mut Paths,
    store: &Store,
    env: &Env,
    job: &Job,
    stop: &dyn Fn() -> bool,
    say: &dyn Fn(&str),
    progress: &dyn Fn(&Passed),
) -> Result<(Summary, String)> {
    let JobKind::Verify { full } = job.kind else {
        bail!("not a verify job");
    };
    let cfg = Config::load(&paths.cfg)?;
    let cat = Catalog::embedded()?;
    let wanted = |unit: &str| wanted(&cat, !cfg.models.is_empty(), unit);
    let ids: BTreeSet<String> = store.jobs()?.into_iter().map(|j| j.id).collect();
    // `--accept` holds it for as long as it reads a file. Waited for here, since `status::job`
    // would fail the run, and kept: a child another thread is starting shares a lock let go here
    // until it runs its program, and taking it again would fail.
    let lock = status::lock_or_stop(&paths.lock_file("verify"), stop)?.ok_or(Halt::Stopped)?;

    let mut sum = Summary::default();
    let result = status::job_held(&lock, paths, "verify", |paths| {
        let file = StateFile::new(paths, &job.drive);
        if file.load()?.runs.keys().any(|id| !ids.contains(id)) {
            file.edit(|st| {
                st.runs.retain(|id, _| ids.contains(id));
                Ok(())
            })?;
        }
        let mounted = DriveAt::Mounted(paths.mnt.clone());
        sum = super::run(&super::Env {
            paths,
            drive: &job.drive,
            id: &job.id,
            full,
            wanted: &wanted,
            here: &|| (env.drive)(&job.drive) == mounted,
            stop,
            say,
            progress,
        })?;
        Ok(())
    });
    if let Err(e) = &result
        && e.is::<Halt>()
    {
        // Paused or unplugged is no failure, and the status file is for failures.
        let file = paths.status_file("verify");
        let mut st = Status::read(&file);
        st.error.clear();
        st.write(&file)?;
    }
    result.map(|()| {
        let help = Help {
            wanted: &wanted,
            paths,
        };
        let found = findings(&help, &sum.bad);
        (sum, found)
    })
}

/// One notification for the findings no notification was raised for yet, whichever way the run
/// that made them ended.
fn tell(file: &StateFile, env: &Env) -> Result<()> {
    let st = file.load()?;
    let new: Vec<&Pos> = untold(&st);
    if new.is_empty() {
        return Ok(());
    }
    let mut names: Vec<String> = new.iter().take(3).map(|p| p.path()).collect();
    if new.len() > names.len() {
        names.push(format!("{} more", new.len() - names.len()));
    }
    (env.notify)(
        "The archive has damaged or missing files",
        &format!(
            "{} new: {}. See: preserver verify --list",
            new.len(),
            names.join(", ")
        ),
    );
    file.edit(|st| {
        st.told = st.bad.iter().map(|f| f.at.clone()).collect();
        Ok(())
    })
}

fn untold(st: &State) -> Vec<&Pos> {
    let all = st.bad.iter().map(|f| &f.at);
    all.filter(|at| !st.told.contains(at)).collect()
}

/// After a pass: notifies about the runs that failed since `start` and forgets finished jobs.
/// A canceled one counts as a run, so the schedule does not queue it again at once.
pub(super) fn record(paths: &Paths, store: &Store, env: &Env, start: Timestamp) -> Result<()> {
    let mut errs = Vec::new();
    for j in store.jobs()? {
        if j.kind.lane() != Lane::Verify {
            continue;
        }
        match j.state {
            JobState::Done => store.remove(&j.id)?,
            JobState::Canceled => {
                let file = paths.status_file("verify");
                let mut st = Status::read(&file);
                st.last_run = Some(Timestamp::now());
                st.write(&file)?;
                store.remove(&j.id)?;
            }
            JobState::Failed if j.updated >= start => errs.push(j.error.unwrap_or_default()),
            _ => {}
        }
    }
    if !errs.is_empty() {
        (env.notify)("Verifying the archive failed", &errs.join("; "));
    }
    Ok(())
}
