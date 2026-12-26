use super::job::{Control, Job, JobKind, JobState, Progress, valid_id};
use super::log::RunLog;
use crate::config::DriveId;
use crate::platform;
use anyhow::{Context, Result, bail};
use jiff::Timestamp;
use std::io::{self, Write};
use std::path::PathBuf;

/// Logs kept of jobs that are gone: about a week of a busy daemon, at most 1 MiB each.
const KEEP_LOGS: usize = 200;

/// The queue directory: `<id>.json` per job, `<id>.ctl` per control, `all.ctl` for all jobs.
pub(crate) struct Store {
    dir: PathBuf,
}

impl Store {
    pub(crate) fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    /// `logs/` beside the queue directory: one `<id>.log` per job, replaced each run and pruned by
    /// `run_log`.
    pub(crate) fn log_dir(&self) -> PathBuf {
        match self.dir.parent() {
            Some(p) if !p.as_os_str().is_empty() => p.join("logs"),
            _ => self.dir.join("logs"),
        }
    }

    /// Starts the log of a run of job `id` and drops the oldest logs of jobs that are gone. A
    /// finished job is removed right after its pass, so its log has to outlive it to be read.
    pub(crate) fn run_log(&self, id: &str) -> RunLog {
        let log = RunLog::start(&self.log_dir(), id);
        if let Err(e) = self.prune_logs() {
            tracing::warn!("old job logs: {e:#}");
        }
        log
    }

    /// Keeps the `KEEP_LOGS` newest logs of jobs that are gone. One whose job is still queued
    /// stays, since either lane may be writing it; there is one unfinished job per kind, so
    /// those are bounded too.
    fn prune_logs(&self) -> Result<()> {
        let dir = self.log_dir();
        let mut gone = Vec::new();
        for e in std::fs::read_dir(&dir).with_context(|| dir.display().to_string())? {
            let path = e?.path();
            let Some(id) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            if path.extension().is_none_or(|x| x != "log")
                || !valid_id(id)
                || self.file(id, "json")?.exists()
            {
                continue;
            }
            // The other lane may have pruned it since the listing.
            if let Ok(m) = std::fs::symlink_metadata(&path) {
                gone.push((m.modified()?, path));
            }
        }
        gone.sort_unstable_by(|a, b| b.cmp(a));
        for (_, path) in gone.iter().skip(KEEP_LOGS) {
            match std::fs::remove_file(path) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => {
                    return Err(e).with_context(|| path.display().to_string());
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn file(&self, id: &str, ext: &str) -> Result<PathBuf> {
        if !valid_id(id) {
            bail!("bad job id {id:?}");
        }
        Ok(self.dir.join(format!("{id}.{ext}")))
    }

    /// Every readable job, in run order: priority, then age. A file another process is still
    /// creating (empty or partial) is skipped until the next scan.
    pub(crate) fn jobs(&self) -> Result<Vec<Job>> {
        let entries = match std::fs::read_dir(&self.dir) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            r => r.with_context(|| self.dir.display().to_string())?,
        };
        let mut jobs = Vec::new();
        for e in entries {
            let path = e?.path();
            let id_ok = path
                .file_stem()
                .and_then(|s| s.to_str())
                .is_some_and(valid_id);
            if !id_ok || path.extension().is_none_or(|x| x != "json") {
                continue;
            }
            match std::fs::read(&path).map(|b| serde_json::from_slice::<Job>(&b)) {
                Ok(Ok(j)) => jobs.push(j),
                Ok(Err(e)) => tracing::debug!("{}: {e}", path.display()),
                Err(e) => tracing::debug!("{}: {e}", path.display()),
            }
        }
        jobs.sort_by(|a, b| (a.priority, a.created, &a.id).cmp(&(b.priority, b.created, &b.id)));
        Ok(jobs)
    }

    pub(crate) fn job(&self, id: &str) -> Result<Job> {
        let file = self.file(id, "json")?;
        let b = std::fs::read(&file).with_context(|| format!("no job {id}"))?;
        serde_json::from_slice(&b).with_context(|| file.display().to_string())
    }

    /// Worker only.
    pub(crate) fn save(&self, job: &mut Job) -> Result<()> {
        job.updated = Timestamp::now();
        // Errors can carry what a server chose to send; every reader of the queue parses each
        // job file, the scheduler before each resolver request.
        if let Some(e) = &mut job.error {
            *e = super::trunc(e, 600);
        }
        let file = self.file(&job.id, "json")?;
        platform::write_private(&file, &serde_json::to_vec_pretty(job)?)
            .with_context(|| file.display().to_string())
    }

    /// Adds a queued job. Anyone may: the file is created exclusively, under a fresh id.
    pub(crate) fn create(&self, kind: &JobKind, drive: &DriveId, priority: u32) -> Result<Job> {
        platform::private_dir_all(&self.dir)?;
        let now = Timestamp::now();
        let nanos = u128::try_from(now.as_nanosecond()).unwrap_or_default();
        for n in 0u32.. {
            let mut job = Job {
                id: format!("{nanos:x}-{:x}-{n:x}", std::process::id()),
                kind: kind.clone(),
                priority,
                state: JobState::Queued,
                attempts: 0,
                drive: drive.clone(),
                created: now,
                updated: now,
                progress: Progress::default(),
                error: None,
                retry_seen: 0,
                recheck_seen: 0,
                known_bad: false,
                reported: Vec::new(),
                left_out: Vec::new(),
            };
            let file = self.file(&job.id, "json")?;
            match platform::private_file_new(&file) {
                Ok(mut f) => {
                    job.updated = Timestamp::now();
                    f.write_all(&serde_json::to_vec_pretty(&job)?)?;
                    return Ok(job);
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e).with_context(|| file.display().to_string()),
            }
        }
        unreachable!("ids are unbounded")
    }

    /// The one way to ask for a job: an unfinished job of the same kind is reused (and, when it
    /// stopped, retried and unpaused through its ctl), else a new one is created. With `tidy`
    /// the caller holds the lane lock, so finished jobs of that kind can go. A verify, repair or
    /// mirror job is reused only for its own drive: what it does says nothing about another one,
    /// so a former primary's job must not answer for the new primary. A mirror job mends the
    /// damaged files of its tree, and those are of one drive. A rule's copy job takes the rule as
    /// it is when it starts, so one already running does not answer for an edit made since.
    pub(crate) fn enqueue(
        &self,
        kind: &JobKind,
        drive: &DriveId,
        priority: u32,
        tidy: bool,
    ) -> Result<String> {
        let mut waiting = None;
        let of_drive = matches!(
            kind,
            JobKind::Verify { .. } | JobKind::Repair | JobKind::Mirror { .. }
        );
        let stale = |j: &Job| {
            let copy = matches!(kind, JobKind::Copy { .. });
            copy && matches!(j.state, JobState::Running { .. }) && j.kind != *kind
        };
        let same = |j: &Job| {
            j.kind.same(kind) && !stale(j) && (!of_drive || j.drive.matches(drive.as_str()))
        };
        for j in self.jobs()?.into_iter().filter(same) {
            if !matches!(j.state, JobState::Done | JobState::Canceled) {
                waiting.get_or_insert(j);
            } else if tidy {
                self.remove(&j.id)?;
            }
        }
        let Some(j) = waiting else {
            return Ok(self.create(kind, drive, priority)?.id);
        };
        if matches!(
            j.state,
            JobState::Failed | JobState::Blocked(_) | JobState::Paused
        ) {
            self.retry(&j, true)?;
        }
        Ok(j.id)
    }

    /// Asks the worker to run a stopped job again (and, with `unpause`, to unpause it), unless
    /// it has not acted on an earlier ask yet. Rewriting the ctl wakes the daemon, whose
    /// scheduler would ask again on every wake-up until the lane gets to the job.
    pub(crate) fn retry(&self, job: &Job, unpause: bool) -> Result<bool> {
        let c = self.control(Some(&job.id));
        let pending = c.retry > job.retry_seen;
        if pending && !(unpause && c.pause) {
            return Ok(false);
        }
        self.edit_control(Some(&job.id), |c| {
            if !pending {
                c.retry += 1;
            }
            if unpause {
                c.pause = false;
            }
        })?;
        Ok(true)
    }

    /// Forgets a finished job, but not its log. Worker only, like `save`.
    pub(crate) fn remove(&self, id: &str) -> Result<()> {
        for ext in ["json", "ctl"] {
            match std::fs::remove_file(self.file(id, ext)?) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => {
                    return Err(e).with_context(|| format!("remove job {id}"));
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn control_file(&self, id: Option<&str>) -> Result<PathBuf> {
        match id {
            Some(id) => self.file(id, "ctl"),
            None => Ok(self.dir.join("all.ctl")),
        }
    }

    /// The job's control, or the global one for `None`; absent or unreadable means defaults.
    pub(crate) fn control(&self, id: Option<&str>) -> Control {
        self.control_file(id)
            .ok()
            .and_then(|f| std::fs::read(f).ok())
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    /// CLI and tray only.
    pub(crate) fn edit_control(
        &self,
        id: Option<&str>,
        f: impl FnOnce(&mut Control),
    ) -> Result<()> {
        let file = self.control_file(id)?;
        let mut c = self.control(id);
        f(&mut c);
        platform::write_private(&file, &serde_json::to_vec(&c)?)
            .with_context(|| file.display().to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TempDir;

    #[test]
    fn old_logs_of_finished_jobs_go_and_recent_ones_stay() {
        use std::time::{Duration, SystemTime};
        let tmp = TempDir::new();
        let store = Store::new(tmp.path().join("queue"));
        let drive: DriveId = "0123-ABCD".parse().unwrap();
        let live = store.create(&JobKind::Kit, &drive, 1).unwrap();
        let logs = store.log_dir();
        std::fs::create_dir_all(&logs).unwrap();
        let log = |id: &str, age: u64| {
            let f = std::fs::File::create(logs.join(format!("{id}.log"))).unwrap();
            f.set_modified(SystemTime::now() - Duration::from_secs(age))
                .unwrap();
        };
        // The oldest of all, but its job is still there.
        log(&live.id, 1_000_000);
        for n in 0..KEEP_LOGS + 5 {
            log(&format!("a{n}"), 60 * (n as u64 + 1));
        }
        std::fs::write(logs.join("notes.txt"), "not ours").unwrap();

        let done = store.create(&JobKind::Kit, &drive, 1).unwrap();
        store.run_log(&done.id).line("why it failed");
        store.remove(&done.id).unwrap();
        let text = super::super::log::read(&logs, &done.id).unwrap();
        assert_eq!(text, "why it failed\n", "the log outlives the job");

        store.run_log(&live.id);
        let has = |id: &str| logs.join(format!("{id}.log")).exists();
        assert!(has(&live.id) && has(&done.id) && has("a0"));
        assert!(has(&format!("a{}", KEEP_LOGS - 2)));
        assert!(!has(&format!("a{}", KEEP_LOGS - 1)));
        // The kept ones, the live job's and the foreign file.
        assert_eq!(std::fs::read_dir(&logs).unwrap().count(), KEEP_LOGS + 2);
    }

    #[test]
    fn create_list_save_and_controls() {
        let tmp = TempDir::new();
        let s = Store::new(tmp.path().join("queue"));
        assert!(s.jobs().unwrap().is_empty());
        let drive: DriveId = "0123-ABCD".parse().unwrap();
        let a = s
            .create(&JobKind::Set { set: "a".into() }, &drive, 5)
            .unwrap();
        let b = s
            .create(&JobKind::Set { set: "b".into() }, &drive, 1)
            .unwrap();
        assert_ne!(a.id, b.id);
        let ids: Vec<_> = s.jobs().unwrap().into_iter().map(|j| j.id).collect();
        assert_eq!(ids, [b.id.clone(), a.id.clone()], "priority order");

        let mut j = s.job(&a.id).unwrap();
        j.state = JobState::Paused;
        j.error = Some("é".repeat(5000));
        s.save(&mut j).unwrap();
        let saved = s.job(&a.id).unwrap();
        assert_eq!(saved.state, JobState::Paused);
        assert_eq!(saved.error, Some(format!("{}...", "é".repeat(600))));

        s.edit_control(Some(&a.id), |c| c.pause = true).unwrap();
        s.edit_control(Some(&a.id), |c| c.retry += 1).unwrap();
        assert_eq!(
            s.control(Some(&a.id)),
            Control {
                pause: true,
                retry: 1,
                ..Control::default()
            }
        );
        s.edit_control(None, |c| c.pause = true).unwrap();
        assert!(s.control(None).pause);
        assert!(!s.control(Some(&b.id)).pause);

        // A half-written job file and stray names are skipped, bad ids refused.
        std::fs::write(tmp.path().join("queue/abc.json"), b"{").unwrap();
        std::fs::write(tmp.path().join("queue/notes.txt"), b"x").unwrap();
        assert_eq!(s.jobs().unwrap().len(), 2);
        assert!(s.job("../x").is_err());
        assert!(s.edit_control(Some("all"), |c| c.cancel = true).is_err());
    }

    #[test]
    fn enqueue_reuses_retries_and_tidies() {
        let tmp = TempDir::new();
        let store = Store::new(tmp.path().join("queue"));
        let drive: DriveId = "0123-ABCD".parse().unwrap();
        let gh = |t| JobKind::Github { transport: t };
        let first = store.enqueue(&gh(None), &drive, 1, false).unwrap();
        assert_eq!(
            store
                .enqueue(&gh(Some(crate::config::Transport::Https)), &drive, 1, false)
                .unwrap(),
            first,
            "one GitHub job whatever the transport"
        );
        assert_eq!(
            store.control(Some(&first)),
            Control::default(),
            "queued: no retry"
        );
        let local = store.enqueue(&JobKind::Local, &drive, 0, false).unwrap();
        assert_ne!(local, first);

        for (n, state) in [
            JobState::Failed,
            JobState::Blocked(crate::queue::BlockReason::NeedsTouch),
            JobState::Paused,
        ]
        .into_iter()
        .enumerate()
        {
            let mut j = store.job(&first).unwrap();
            j.state = state;
            j.retry_seen = store.control(Some(&first)).retry;
            store.save(&mut j).unwrap();
            store
                .edit_control(Some(&first), |c| c.pause = true)
                .unwrap();
            assert_eq!(store.enqueue(&gh(None), &drive, 1, false).unwrap(), first);
            let ctl = store.control(Some(&first));
            assert_eq!(
                (ctl.retry, ctl.pause),
                (u32::try_from(n).unwrap() + 1, false)
            );
        }

        // A retry the worker has not seen yet is not asked again; a pause after it is undone.
        assert_eq!(store.enqueue(&gh(None), &drive, 1, false).unwrap(), first);
        assert_eq!(store.control(Some(&first)).retry, 3);
        let mut j = store.job(&first).unwrap();
        assert!(!store.retry(&j, false).unwrap());
        store
            .edit_control(Some(&first), |c| c.pause = true)
            .unwrap();
        assert!(store.retry(&j, true).unwrap());
        let ctl = store.control(Some(&first));
        assert_eq!((ctl.retry, ctl.pause), (3, false));
        j.retry_seen = 3;
        store.save(&mut j).unwrap();
        assert!(store.retry(&j, false).unwrap());
        assert_eq!(store.control(Some(&first)).retry, 4);

        let mut j = store.job(&first).unwrap();
        j.state = JobState::Done;
        store.save(&mut j).unwrap();
        let second = store.enqueue(&gh(None), &drive, 1, false).unwrap();
        assert_ne!(second, first);
        assert!(store.job(&first).is_ok(), "no tidy without the lane lock");
        let mut j = store.job(&second).unwrap();
        j.state = JobState::Canceled;
        store.save(&mut j).unwrap();
        let third = store.enqueue(&gh(None), &drive, 1, true).unwrap();
        assert!(store.job(&first).is_err() && store.job(&second).is_err());
        assert_eq!(store.jobs().unwrap().len(), 2, "{third} and the local job");
    }
}
