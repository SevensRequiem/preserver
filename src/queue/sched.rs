//! The worker: one job at a time, its files over `STREAMS` threads with at most `PER_HOST` per
//! host, per-file retries with backoff, and the controls applied while it runs.
//!
//! File order is not a single FIFO. Each host's queue is plan order, a file waiting on backoff
//! or a 503's `Retry-After` is not in that queue, and the earliest ready file across hosts
//! starts next. A 429 is about this client, not the file: it pauses the whole host (`Pace`).
//! One transfer's bytes stay in order. A batch whose failures are about single files does not
//! cancel the next batch of files that have not already failed in this run; a dead host, a
//! dropped link or a full disk ends the run.

use super::bad::{self, Bad, Held};
use super::job::{BlockReason, Job, JobState, Lane, Progress};
use super::log::RunLog;
use super::store::Store;
use crate::config::DriveId;
use crate::net::download::{Downloader, Fail, Fetch, STREAMS, Seen};
use crate::platform::DriveAt;
use anyhow::{Result, anyhow};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::hash::BuildHasher;
use std::io::ErrorKind;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{RecvTimeoutError, channel};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

pub(crate) const PER_HOST: usize = 2;
/// Tries in a row without progress per file per run; after that the job is Failed and the
/// next run retries it. A checksum mismatch of a body fetched whole gets one try: it is what
/// upstream serves (`Fail::Mismatch`).
pub(crate) const TRIES: u32 = 6;

/// How long a host may answer 429 and deliver nothing before the run ends without it: an hour,
/// the longest window servers commonly count requests in, plus one longest pause.
pub(crate) const PATIENCE: Duration = Duration::from_mins(60 + 10);

/// The wait after the `n`th failure (from 0): 5 s·2ⁿ capped at 10 min, less up to a quarter
/// for `jitter` in [0, 1], so retries from many files don't land together.
pub(crate) fn backoff(n: u32, jitter: f64) -> Duration {
    let base = 5u64.saturating_mul(1 << n.min(20)).min(600);
    Duration::from_secs(base).mul_f64(1.0 - jitter.clamp(0.0, 1.0) / 4.0)
}

fn jitter() -> f64 {
    // Not security relevant: std's per-process random hash keys are plenty.
    let h = std::hash::RandomState::new().hash_one(Instant::now());
    #[expect(clippy::cast_precision_loss, reason = "a fraction")]
    let j = h as f64 / u64::MAX as f64;
    j
}

/// A host that answered 429. It leaves the map once it is back at its normal cap, so the map
/// never holds more than the batch's hosts.
struct Pace {
    /// The last 429 that counted. A request sent before it says nothing about the time after.
    hit: Instant,
    /// Nothing starts on the host before this.
    until: Instant,
    /// The first 429 since the host last delivered something.
    since: Instant,
    /// 429s in a row; several answers to requests sent before the pause are one.
    strikes: u32,
    /// Requests at a time once the pause is over.
    cap: usize,
}

impl Pace {
    fn new(now: Instant) -> Self {
        Self {
            hit: now,
            until: now,
            since: now,
            strikes: 0,
            cap: 1,
        }
    }

    /// A 429 to a request sent at `sent`. The first one waits what the host asked for (at
    /// least a second, so `Retry-After: 0` is no busy loop); a host that asked for too little,
    /// or for nothing, waits the growing backoff. Both are capped at ten minutes.
    fn limited(&mut self, now: Instant, sent: Instant, after: Option<Duration>, jitter: f64) {
        if self.strikes == 0 || sent > self.hit {
            self.strikes += 1;
            self.hit = now;
        }
        let own = match after {
            Some(_) if self.strikes == 1 => Duration::from_secs(1),
            _ => backoff(self.strikes - 1, jitter),
        };
        self.until = self.until.max(now + after.unwrap_or_default().max(own));
        self.cap = 1;
    }

    /// A file the host was asked for at `sent` arrived. Only one asked for since the last 429
    /// shows that the host lets go.
    fn delivered(&mut self, now: Instant, sent: Instant) {
        self.since = now;
        if sent > self.hit {
            self.strikes = 0;
            self.cap += 1;
        }
    }
}

#[derive(Default)]
struct State {
    /// Waiting files per host, by how often a 429 answered them and then plan position: a file
    /// that alone gets 429s must not be the one a host is tried with every time.
    queues: HashMap<String, BTreeSet<(u32, usize)>>,
    delayed: Vec<(Instant, usize)>,
    active: HashMap<String, usize>,
    tries: Vec<u32>,
    running: usize,
    current: BTreeSet<usize>,
    files_done: u64,
    /// Plan positions that finished verified.
    ok: Vec<usize>,
    failed: Vec<String>,
    /// Plan positions skipped by the bad-file ledger; each also has its line in `failed`.
    held: Vec<usize>,
    /// Plan positions whose whole download did not match, with what the server said.
    mismatched: Vec<(usize, Seen)>,
    drive_gone: bool,
    /// When each file's current run of tries without progress began.
    since: Vec<Option<Instant>>,
    /// The host and `since` of each file that ran out of tries on it.
    spent: Vec<(String, Instant)>,
    /// When each host last delivered a file that verified.
    served: HashMap<String, Instant>,
    /// A write failed for good: out of tries, or the disk is full.
    disk: bool,
    /// Hosts that limit the rate.
    pace: HashMap<String, Pace>,
    /// When each file's last request went out, and how many 429s it got.
    sent: Vec<Instant>,
    refused: Vec<u32>,
    /// A host was given up on for its 429s.
    limited: bool,
}

impl State {
    /// Whether a failure says more than that one file is bad: a write failed, a host kept
    /// limiting the rate, or a file ran out of tries on a host that delivered nothing else
    /// since that file began to fail.
    fn outage(&self) -> bool {
        self.disk
            || self.limited
            || self
                .spent
                .iter()
                .any(|(h, since)| self.served.get(h).is_none_or(|t| t <= since))
    }

    fn idle(&self) -> bool {
        self.queues.values().all(BTreeSet::is_empty) && self.delayed.is_empty()
    }

    /// Whether another request may go to host `h`.
    fn open(&self, h: &str, now: Instant) -> bool {
        let p = self.pace.get(h);
        p.is_none_or(|p| p.until <= now)
            && self.active.get(h).copied().unwrap_or(0) < p.map_or(PER_HOST, |p| p.cap)
    }

    /// The paused host that is tried next, for the job's progress.
    fn waiting(&self, now: Instant) -> Option<String> {
        let (h, p) = self
            .pace
            .iter()
            .filter(|(h, p)| p.until > now && self.queues.get(*h).is_some_and(|q| !q.is_empty()))
            .min_by_key(|(_, p)| p.until)?;
        let secs = (p.until - now).as_secs() + 1;
        let left = if secs < 100 {
            format!("{secs} s")
        } else {
            format!("{} min", secs.div_ceil(60))
        };
        Some(format!("{h} limits the rate, next try in {left}"))
    }

    /// Drops every file still to come from host `h`; how many there were.
    fn drop_host(&mut self, h: &str, hosts: &[String]) -> usize {
        let queued = self.queues.remove(h).map_or(0, |q| q.len());
        let before = self.delayed.len();
        self.delayed.retain(|(_, i)| hosts[*i] != h);
        queued + before - self.delayed.len()
    }
}

struct Pool<'a> {
    fetches: &'a [Fetch],
    hosts: Vec<String>,
    st: Mutex<State>,
    cv: Condvar,
    stop: AtomicBool,
    /// `adopt_only[i]`: fetch `i` is held unless a reuse candidate proves good; why if not.
    adopt_only: Vec<Option<String>>,
    /// `PATIENCE` outside tests.
    patience: Duration,
}

impl<'a> Pool<'a> {
    /// `held[i]`, when given, is why fetch `i` is not downloaded.
    fn new(fetches: &'a [Fetch], held: &[Option<Held>]) -> Self {
        let hosts: Vec<String> = fetches.iter().map(Fetch::host).collect();
        let mut st = State {
            tries: vec![0; fetches.len()],
            since: vec![None; fetches.len()],
            sent: vec![Instant::now(); fetches.len()],
            refused: vec![0; fetches.len()],
            ..State::default()
        };
        let mut adopt_only = vec![None; fetches.len()];
        for (i, h) in hosts.iter().enumerate() {
            match held.get(i) {
                Some(Some(Held { why, adopt: true })) => adopt_only[i] = Some(why.clone()),
                Some(Some(Held { why, adopt: false })) => {
                    st.failed.push(why.clone());
                    st.held.push(i);
                    continue;
                }
                _ => {}
            }
            st.queues.entry(h.clone()).or_default().insert((0, i));
        }
        Self {
            fetches,
            hosts,
            st: Mutex::new(st),
            cv: Condvar::new(),
            stop: AtomicBool::new(false),
            adopt_only,
            patience: PATIENCE,
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.st.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn halt(&self) {
        // Relaxed: the downloads only need to see it soon; the state is under the mutex.
        self.stop.store(true, Ordering::Relaxed);
        self.cv.notify_all();
    }

    /// The next file a free host slot can take. Plan order within a host. A file waiting on
    /// backoff or `Retry-After` is in `delayed`, not the queue, so a later file bypasses it.
    /// A host paused by a 429 starts nothing, then one file at a time (`Pace`). Across hosts the earliest ready index wins, which is not a global FIFO. One transfer's
    /// bytes stay in order; this only chooses which transfer starts.
    /// `None` once stopped, or when nothing waits and nothing runs that could come back.
    fn next(&self) -> Option<usize> {
        let mut st = self.lock();
        loop {
            if self.stop.load(Ordering::Relaxed) {
                return None;
            }
            let now = Instant::now();
            let (ready, later): (Vec<_>, Vec<_>) =
                st.delayed.drain(..).partition(|(t, _)| *t <= now);
            st.delayed = later;
            for (_, i) in ready {
                let key = (st.refused[i], i);
                st.queues
                    .entry(self.hosts[i].clone())
                    .or_default()
                    .insert(key);
            }
            let pick = st
                .queues
                .iter()
                .filter(|(h, _)| st.open(h, now))
                .filter_map(|(_, q)| q.first().copied())
                .min_by_key(|(_, i)| *i);
            if let Some((n, i)) = pick {
                let h = &self.hosts[i];
                st.queues.entry(h.clone()).or_default().remove(&(n, i));
                st.sent[i] = now;
                *st.active.entry(h.clone()).or_default() += 1;
                st.running += 1;
                st.current.insert(i);
                return Some(i);
            }
            if st.idle() && st.running == 0 {
                self.cv.notify_all();
                return None;
            }
            let wake = st
                .delayed
                .iter()
                .map(|(t, _)| *t)
                .chain(st.pace.values().map(|p| p.until).filter(|t| *t > now))
                .min()
                .map_or(Duration::from_secs(1), |t| t - now);
            st = self
                .cv
                .wait_timeout(st, wake.min(Duration::from_secs(1)))
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    /// A 429 answered file `i`: pauses its host and keeps the file, or gives up on the host.
    fn limited(
        &self,
        st: &mut State,
        i: usize,
        msg: &str,
        after: Option<Duration>,
        progressed: bool,
    ) {
        let (h, now, sent) = (&self.hosts[i], Instant::now(), st.sent[i]);
        let pace = st.pace.entry(h.clone()).or_insert_with(|| Pace::new(now));
        if progressed {
            pace.since = now;
        }
        pace.limited(now, sent, after, jitter());
        let (until, barren) = (pace.until, now - pace.since);
        // A transfer still running may yet deliver, and nothing starts until it ends.
        let running = st.active.get(h).is_some_and(|n| *n > 0);
        if barren >= self.patience && !running {
            let n = 1 + st.drop_host(h, &self.hosts);
            st.limited = true;
            st.failed.push(format!(
                "{h} limits the rate (HTTP 429) and delivered nothing for {} min: {n} files left \
                 for the next run",
                barren.as_secs() / 60
            ));
        } else {
            tracing::info!("{msg}; {h} is paused for {} s", (until - now).as_secs());
            st.refused[i] += 1;
            let key = (st.refused[i], i);
            st.queues.entry(h.clone()).or_default().insert(key);
        }
    }

    fn finish(&self, i: usize, r: Result<(), Fail>, drive_ok: &dyn Fn() -> bool) {
        let gone = matches!(r, Err(Fail::Disk(_))) && !drive_ok();
        let mut st = self.lock();
        let h = &self.hosts[i];
        *st.active.entry(h.clone()).or_default() -= 1;
        st.running -= 1;
        st.current.remove(&i);
        match r {
            Ok(()) => {
                let (now, sent) = (Instant::now(), st.sent[i]);
                st.files_done += 1;
                st.ok.push(i);
                st.served.insert(h.clone(), now);
                if let Some(pace) = st.pace.get_mut(h) {
                    pace.delivered(now, sent);
                    if pace.cap >= PER_HOST {
                        st.pace.remove(h);
                    }
                }
            }
            Err(Fail::Limited {
                msg,
                after,
                progressed,
            }) => self.limited(&mut st, i, &msg, after, progressed),
            Err(Fail::Stopped) => {}
            Err(_) if gone => {
                st.drive_gone = true;
                self.halt();
            }
            Err(Fail::Mismatch { msg, seen }) => {
                st.failed.push(msg);
                st.mismatched.push((i, seen));
            }
            Err(Fail::Permanent(msg)) => {
                if self.adopt_only[i].is_some() {
                    st.held.push(i);
                }
                st.failed.push(msg);
            }
            // Waiting frees no space, and every other file would spend its tries on it too.
            Err(Fail::Disk(e))
                if matches!(e.kind(), ErrorKind::StorageFull | ErrorKind::QuotaExceeded) =>
            {
                st.failed.push(format!("{}: {e}", self.fetches[i].url));
                st.disk = true;
                self.halt();
            }
            Err(e @ (Fail::Retry { .. } | Fail::Disk(_))) => {
                // Only tries that got nowhere count: a large file over a flaky route may need
                // many attempts, and each one that saved a checkpoint brought it closer.
                let now = Instant::now();
                if let Fail::Retry {
                    progressed: true, ..
                } = e
                {
                    st.tries[i] = 0;
                    st.since[i] = Some(now);
                    if let Some(pace) = st.pace.get_mut(h) {
                        pace.since = now;
                    }
                } else {
                    st.tries[i] += 1;
                }
                let since = *st.since[i].get_or_insert(now);
                if st.tries[i] >= TRIES {
                    st.failed.push(format!("{e} ({TRIES} tries)"));
                    if matches!(e, Fail::Disk(_)) {
                        st.disk = true;
                    } else {
                        st.spent.push((h.clone(), since));
                    }
                } else {
                    tracing::info!("{e}; retrying");
                    // The host asked this file to wait (a 503; `Limited` is the 429). Other files
                    // on the host are not held; the per-host cap still limits how many run.
                    let mut at = now + backoff(st.tries[i].saturating_sub(1), jitter());
                    if let Fail::Retry { after: Some(a), .. } = &e {
                        at = at.max(now + *a);
                    }
                    st.delayed.push((at, i));
                }
            }
        }
        drop(st);
        self.cv.notify_all();
    }

    fn work(&self, dl: &Downloader, done: &AtomicU64, drive_ok: &dyn Fn() -> bool) {
        while let Some(i) = self.next() {
            let f = &self.fetches[i];
            let r = match &self.adopt_only[i] {
                Some(why) => match dl.adopt_any(f, &self.stop, done) {
                    Ok(true) => Ok(()),
                    Ok(false) => Err(Fail::Permanent(why.clone())),
                    Err(e) => Err(e),
                },
                None => dl.fetch(f, &self.stop, done),
            };
            self.finish(i, r, drive_ok);
        }
    }

    /// Waits up to `d`; true once every download thread is about to exit.
    fn wait(&self, d: Duration) -> bool {
        let finished =
            |st: &State| st.running == 0 && (st.idle() || self.stop.load(Ordering::Relaxed));
        let st = self.lock();
        if finished(&st) {
            return true;
        }
        let st = self
            .cv
            .wait_timeout(st, d)
            .unwrap_or_else(PoisonError::into_inner)
            .0;
        finished(&st)
    }
}

/// Which stopped jobs a worker pass puts back in the queue. A CLI run is `FRESH`: a person
/// asked, so Failed and Blocked jobs get another try. The daemon passes every 30 s with `TICK`,
/// or else a failed set would be retried every 30 s; it sets `retry_blocked` on a drive event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Pass {
    pub retry_failed: bool,
    pub retry_blocked: bool,
}

impl Pass {
    pub(crate) const FRESH: Self = Self {
        retry_failed: true,
        retry_blocked: true,
    };
    pub(crate) const TICK: Self = Self {
        retry_failed: false,
        retry_blocked: false,
    };
}

/// Whether a pass of `lane` under `pass` would do anything, so an idle daemon tick touches
/// no status file. Mirrors the reset in `Worker::run` and the rules of `apply`.
pub(crate) fn runnable(store: &Store, lane: Lane, pass: Pass) -> Result<bool> {
    let paused = store.control(None).pause;
    Ok(store
        .jobs()?
        .iter()
        .filter(|j| j.kind.lane() == lane)
        .any(|j| {
            let c = store.control(Some(&j.id));
            let retry = c.retry > j.retry_seen;
            match j.state {
                JobState::Done | JobState::Canceled => false,
                _ if c.cancel => true,
                _ if paused => false,
                JobState::Running { .. } | JobState::Queued => true,
                JobState::Blocked(r) => {
                    (pass.retry_blocked && r != BlockReason::NeedsTouch) || retry
                }
                JobState::Failed => pass.retry_failed || retry,
                JobState::Paused => !c.pause || retry,
            }
        }))
}

/// Applies the job's control to an idle job; true when something changed. Shared by both lanes.
pub(crate) fn apply_control(store: &Store, job: &mut Job) -> bool {
    if matches!(job.state, JobState::Done | JobState::Canceled) {
        return false;
    }
    let c = store.control(Some(&job.id));
    let before = (job.state, job.priority, job.retry_seen);
    if let Some(p) = c.priority {
        job.priority = p;
    }
    if c.retry > job.retry_seen {
        job.retry_seen = c.retry;
        job.attempts = 0;
        if matches!(job.state, JobState::Failed | JobState::Blocked(_)) {
            job.state = JobState::Queued;
        }
    }
    job.state = match job.state {
        _ if c.cancel => JobState::Canceled,
        JobState::Queued | JobState::Blocked(_) if c.pause => JobState::Paused,
        JobState::Paused if !c.pause => JobState::Queued,
        s => s,
    };
    before != (job.state, job.priority, job.retry_seen)
}

/// Puts a lane's stopped jobs back in the queue as `pass` says. The caller holds the lane lock,
/// so a job left Running is a crashed worker's.
pub(crate) fn reset(store: &Store, lane: Lane, pass: Pass) -> Result<()> {
    for mut job in store.jobs()?.into_iter().filter(|j| j.kind.lane() == lane) {
        let requeue = match job.state {
            JobState::Running { .. } => true,
            // An unanswered touch prompt is asked again only on a retry or the next scheduled
            // occurrence, never on a drive event.
            JobState::Blocked(r) => pass.retry_blocked && r != BlockReason::NeedsTouch,
            JobState::Failed => pass.retry_failed,
            _ => false,
        };
        if requeue {
            job.state = JobState::Queued;
            // A run that was killed left it, and the queue would show it for a job at rest.
            job.progress.waiting = None;
            store.save(&mut job)?;
        }
    }
    Ok(())
}

/// What the controls ask of a running job.
pub(crate) fn halt_requested(store: &Store, id: &str) -> Option<Halt> {
    let c = store.control(Some(id));
    if c.cancel {
        Some(Halt::Cancel)
    } else if c.pause || store.control(None).pause {
        Some(Halt::Pause)
    } else {
        None
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Halt {
    Pause,
    Cancel,
    /// A job that sorts first was queued: this one goes back in the queue, partials kept.
    Yield,
}

/// Whether a queued download job sorts before `job`. Without this a long set (a 100 GB zim)
/// holds the lane for days and every set queued after it waits, whatever its priority.
fn outranked(store: &Store, job: &Job) -> bool {
    let key = (job.priority, job.created, &job.id);
    store.jobs().is_ok_and(|jobs| {
        jobs.iter().any(|j| {
            let c = store.control(Some(&j.id));
            j.kind.lane() == Lane::Download
                && j.state == JobState::Queued
                && !c.pause
                && !c.cancel
                && (c.priority.unwrap_or(j.priority), j.created, &j.id) < key
        })
    })
}

/// A job's size as the planner knows it, when it is more than the current batch.
pub(crate) struct Whole {
    pub files: u64,
    pub bytes: u64,
    pub files_done: u64,
    pub bytes_done: u64,
}

/// One batch of downloads; `more` asks the worker to plan again once they verified.
#[derive(Default)]
pub(crate) struct Planned {
    pub fetches: Vec<Fetch>,
    pub more: bool,
    /// With `more`: plan again although files of this batch failed. False when the next step
    /// needs every one of them (a mirror's metadata); the run then ends at this batch.
    pub past_failures: bool,
    pub whole: Option<Whole>,
    /// The ledger of files that never verify: consulted before the batch, updated after it.
    pub bad: Option<Bad>,
}

pub(crate) enum Work<'a> {
    Fetch(Planned),
    /// Work that is not a download (a git transfer): it gets the stop flag and a byte counter.
    /// It is never yielded, since it cannot resume; pause and cancel still stop it.
    Run(Run<'a>),
}

pub(crate) type Run<'a> = Box<dyn FnOnce(&AtomicBool, &Arc<AtomicU64>) -> Result<()> + Send + 'a>;
/// Whether the running job should stop: paused, canceled, or outranked by a queued job.
pub(crate) type Stop<'s> = dyn Fn() -> bool + Sync + 's;
/// A planner that does slow work (resolving a crawl sends a request per file) asks `Stop`
/// before each step and returns `Stopped` when it says so.
pub(crate) type Planner<'a> =
    dyn Fn(&Job, &Path, &[usize], &Stop<'_>) -> Result<Work<'a>> + Sync + 'a;

/// A planner gave up because `Stop` asked it to; the worker turns that into the halt's state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Stopped;

impl std::fmt::Display for Stopped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("stopped while planning")
    }
}

impl std::error::Error for Stopped {}

impl From<Vec<Fetch>> for Work<'_> {
    fn from(fetches: Vec<Fetch>) -> Self {
        Self::Fetch(Planned {
            fetches,
            ..Planned::default()
        })
    }
}

pub(crate) struct Worker<'a> {
    pub store: &'a Store,
    pub dl: &'a Downloader,
    /// The job's next work, given the root of its mounted drive and the positions in the
    /// previous batch that finished verified (empty for the first call).
    pub plan: &'a Planner<'a>,
    /// Called with the job's outcome before it is saved, whenever a job stops, and with the
    /// verified positions of the batch the planner last returned: none once the planner has
    /// taken them and returned another. It finishes what the downloads were for, and may turn
    /// a Done job into a Failed one.
    pub settle: &'a (dyn Fn(&mut Job, &Path, &[usize]) + Sync),
    /// Where the drive is; the worker never mounts it.
    pub drive: &'a (dyn Fn(&DriveId) -> DriveAt + Sync),
    /// Brings the shared bandwidth bucket up to date; called before each job and every second
    /// while one runs.
    pub limit: &'a (dyn Fn() + Sync),
    /// How long a host may answer 429 and deliver nothing: `PATIENCE` outside tests.
    pub patience: Duration,
}

impl<'a> Worker<'a> {
    /// The download lane's jobs: the worker never resets or saves another lane's.
    fn jobs(&self) -> Result<Vec<Job>> {
        let mut jobs = self.store.jobs()?;
        jobs.retain(|j| j.kind.lane() == Lane::Download);
        Ok(jobs)
    }

    /// Runs queued jobs until none is runnable. The caller holds the queue lock, so a job left
    /// Running is a crashed worker's; `pass` says whether Blocked and Failed get another try.
    pub(crate) fn run(&self, pass: Pass) -> Result<()> {
        reset(self.store, Lane::Download, pass)?;
        loop {
            (self.limit)();
            let paused = self.store.control(None).pause;
            let mut jobs = self.jobs()?;
            for job in &mut jobs {
                if apply_control(self.store, job) {
                    self.store.save(job)?;
                }
            }
            jobs.sort_by(|a, b| {
                (a.priority, a.created, &a.id).cmp(&(b.priority, b.created, &b.id))
            });
            let next = jobs.into_iter().find(|j| j.state == JobState::Queued);
            match next {
                Some(job) if !paused => self.run_job(job)?,
                _ => return Ok(()),
            }
        }
    }

    fn drive_ok(&self, job: &Job) -> bool {
        matches!((self.drive)(&job.drive), DriveAt::Mounted(r) if r.exists())
    }

    fn should_stop(&self, job: &Job) -> bool {
        halt_requested(self.store, &job.id).is_some() || outranked(self.store, job)
    }

    /// The state of a job whose planner returned `Stopped`: what the controls ask, else back
    /// in the queue behind the job that outranked it.
    fn halted(&self, job: &Job) -> JobState {
        match halt_requested(self.store, &job.id) {
            Some(Halt::Cancel) => JobState::Canceled,
            Some(Halt::Pause) => JobState::Paused,
            Some(Halt::Yield) | None => JobState::Queued,
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one job's life: plan, batches, outcome, settle"
    )]
    fn run_job(&self, mut job: Job) -> Result<()> {
        // Set again by this run only; an early failure must not inherit the last run's mark.
        job.known_bad = false;
        let mut log = self.store.run_log(&job.id);
        log.line("start");
        let root = match (self.drive)(&job.drive) {
            DriveAt::Mounted(root) => root,
            DriveAt::Unmounted => {
                log.line("blocked: drive not mounted");
                job.state = JobState::Blocked(BlockReason::Unmounted);
                log.line(&format!("end {}", job.state));
                return self.store.save(&mut job);
            }
            DriveAt::Absent => {
                log.line("blocked: drive absent");
                job.state = JobState::Blocked(BlockReason::DriveAbsent);
                log.line(&format!("end {}", job.state));
                return self.store.save(&mut job);
            }
        };
        let mut work = match (self.plan)(&job, &root, &[], &|| self.should_stop(&job)) {
            Ok(w) => w,
            Err(e) if e.is::<Stopped>() => {
                log.line("stopped while planning");
                job.state = self.halted(&job);
                return self.end(job, &root, &[], &mut log);
            }
            Err(_) if !self.drive_ok(&job) => {
                log.line("blocked: drive absent");
                job.state = JobState::Blocked(BlockReason::DriveAbsent);
                log.line(&format!("end {}", job.state));
                return self.store.save(&mut job);
            }
            Err(e) => {
                let msg = format!("{e:#}");
                log.line(&msg);
                job.state = JobState::Failed;
                job.error = Some(msg);
                return self.end(job, &root, &[], &mut log);
            }
        };
        job.state = JobState::Running {
            pid: std::process::id(),
        };
        job.attempts += 1;
        job.error = None;
        let c = self.store.control(Some(&job.id));
        let recheck = c.recheck > job.recheck_seen;
        // False when the run ended before its batches did, so a recheck stays pending.
        let mut reached_end = true;
        // Files and bytes finished in earlier batches, when the planner gives no total.
        let mut seen = (0, 0);
        let mut ok = Vec::new();
        // Short errors from batches that failed and were passed over, so a later batch still runs.
        let mut earlier = Vec::new();
        let mut failed_urls = HashSet::new();
        let mut tally = Tally::default();
        // The run ended at a failed batch, so files after it (or in it, on a full disk) had no
        // try.
        let mut cut = false;
        let mut state = loop {
            let planned = match work {
                Work::Run(f) => {
                    job.progress = Progress::default();
                    self.store.save(&mut job)?;
                    let state = self.run_closure(&mut job, f, &mut log);
                    tally.news |= state == JobState::Failed;
                    break state;
                }
                Work::Fetch(p) => p,
            };
            let Planned {
                fetches,
                more,
                past_failures,
                whole,
                bad,
            } = planned;
            if more && fetches.is_empty() {
                log.line("planner returned an empty batch");
                job.error = Some("planner returned an empty batch".into());
                tally.news = true;
                reached_end = false;
                break JobState::Failed;
            }
            // A planner that puts the same failures back (a mirror's missing-file pass) would
            // spin. One pass of each URL is enough; the job stays Failed.
            if !fetches.is_empty() && fetches.iter().all(|f| failed_urls.contains(&f.url)) {
                log.line("stopping: the next batch is files that already failed this run");
                break JobState::Failed;
            }
            let base = whole
                .as_ref()
                .map_or(seen, |w| (w.files_done, w.bytes_done));
            job.progress = Progress {
                files_total: whole
                    .as_ref()
                    .map_or(seen.0 + fetches.len() as u64, |w| w.files),
                bytes_total: whole.as_ref().map_or_else(
                    || seen.1 + fetches.iter().filter_map(|f| f.size).sum::<u64>(),
                    |w| w.bytes,
                ),
                files_done: base.0,
                bytes_done: base.1,
                ..Progress::default()
            };
            self.store.save(&mut job)?;

            let hold = bad.as_ref().filter(|_| !recheck);
            let (st, halt, bytes) = self.batch(&job, &fetches, base, hold, bad.as_ref());
            job.progress.bytes_done = base.1 + bytes;
            job.progress.files_done = base.0 + st.files_done;
            job.progress.rate_bps = 0;
            job.progress.current.clear();
            seen = (seen.0 + st.files_done, seen.1 + bytes);
            ok.clone_from(&st.ok);
            ok.sort_unstable();
            let outage = st.outage();
            cut = outage;
            if st.disk {
                // A full disk stops the batch, so what a recheck asked for may not have run.
                reached_end = false;
            }
            let state = stopped(&mut job, st, halt, &fetches, &mut tally, &mut log);
            // A fast batch returns before the one-second poll, so a pause or a job that
            // outranks this one is visible only here. Yielding keeps the files still to come;
            // Failed would wait for the next retry.
            if state == JobState::Failed && more && halt.is_none() && self.should_stop(&job) {
                if let Some(e) = job.error.take() {
                    earlier.push(e);
                }
                let halted_state = self.halted(&job);
                if halted_state == JobState::Queued {
                    job.attempts -= 1;
                }
                break halted_state;
            }
            if state == JobState::Failed && more {
                // Every later batch would meet the same dead host, dropped link or full disk.
                if outage {
                    log.line("stopping: the host, the link or the disk failed, not single files");
                    break JobState::Failed;
                }
                // The planner could only trip over what is missing, and its error would hide
                // that these files are known bad.
                if !past_failures {
                    log.line("stopping: the next step needs every file of this batch");
                    cut = true;
                    break JobState::Failed;
                }
                for (i, f) in fetches.iter().enumerate() {
                    if !ok.contains(&i) {
                        failed_urls.insert(f.url.clone());
                    }
                }
                if let Some(e) = job.error.take() {
                    earlier.push(e);
                }
            } else if state != JobState::Done || !more {
                break state;
            }
            match halt_requested(self.store, &job.id) {
                Some(Halt::Cancel) => break JobState::Canceled,
                Some(_) => break JobState::Paused,
                None => {}
            }
            match (self.plan)(&job, &root, &ok, &|| self.should_stop(&job)) {
                Ok(w) => {
                    work = w;
                    // They described the batch before this one: `settle` would take them for
                    // positions in the new one.
                    ok.clear();
                }
                Err(e) if e.is::<Stopped>() => {
                    let state = self.halted(&job);
                    if state == JobState::Queued {
                        job.attempts -= 1;
                    }
                    break state;
                }
                Err(_) if !self.drive_ok(&job) => {
                    job.attempts -= 1;
                    break JobState::Blocked(BlockReason::DriveAbsent);
                }
                Err(e) => {
                    let msg = format!("{e:#}");
                    log.line(&msg);
                    job.error = Some(msg);
                    tally.news = true;
                    reached_end = false;
                    break JobState::Failed;
                }
            }
        };
        // A later batch can succeed after an earlier one failed. Done or Failed becomes
        // Failed: what verified stays on disk, and a versioned set is not published. A pause,
        // cancel or yield keeps its own state and still shows the failures so far.
        if !earlier.is_empty() {
            if let Some(e) = job.error.take() {
                earlier.push(e);
            }
            let msg = super::log::join_brief(&job.id, &earlier);
            if earlier.len() > 1 {
                log.line(&msg);
            }
            job.error = Some(msg);
            if matches!(state, JobState::Done | JobState::Failed) {
                state = JobState::Failed;
            }
        }
        // A yielded, paused or blocked run has not downloaded everything yet: a recheck asked
        // for stays pending until a run gets to the end.
        if reached_end
            && !matches!(
                state,
                JobState::Queued | JobState::Paused | JobState::Blocked(_)
            )
        {
            job.recheck_seen = c.recheck;
        }
        // Only a Failed run is reported, so only it changes what counts as reported.
        if state == JobState::Failed {
            job.known_bad = tally.quiet && !tally.news;
            if cut || !reached_end {
                // Files this run never got to are still ones the person was told about.
                for u in &job.reported {
                    if tally.urls.len() < bad::CAP && !tally.urls.contains(u) {
                        tally.urls.push(u.clone());
                    }
                }
            }
            job.reported = tally.urls;
        }
        job.state = state;
        self.end(job, &root, &ok, &mut log)
    }

    /// Settles a job that stopped, logs what the settle added to its error, and saves it.
    fn end(&self, mut job: Job, root: &Path, ok: &[usize], log: &mut RunLog) -> Result<()> {
        let before = job.error.clone().unwrap_or_default();
        (self.settle)(&mut job, root, ok);
        let after = job.error.as_deref().unwrap_or_default();
        let added = after.strip_prefix(before.as_str()).unwrap_or(after);
        for line in added.trim_start_matches("; ").lines() {
            log.line(line);
        }
        log.line(&format!("end {}", job.state));
        self.store.save(&mut job)
    }

    /// Downloads one batch over the pool, saving progress every second until it ends. Fetches
    /// the `hold` ledger knows as bad are skipped; the `record` ledger learns the outcome.
    /// Returns the pool's state, what halted it and the bytes fetched.
    fn batch(
        &self,
        job: &Job,
        fetches: &[Fetch],
        base: (u64, u64),
        hold: Option<&Bad>,
        record: Option<&Bad>,
    ) -> (State, Option<Halt>, u64) {
        let stop = || self.should_stop(job);
        let skip = hold.map_or_else(Vec::new, |b| bad::held(b, fetches, self.dl, &stop));
        let pool = Pool {
            patience: self.patience,
            ..Pool::new(fetches, &skip)
        };
        let done = AtomicU64::new(0);
        let drive_ok = || self.drive_ok(job);
        let mut halt = None;
        std::thread::scope(|s| {
            for _ in 0..STREAMS {
                s.spawn(|| pool.work(self.dl, &done, &drive_ok));
            }
            let mut last = (Instant::now(), base.1);
            while !pool.wait(Duration::from_secs(1)) {
                (self.limit)();
                if let Some(h) = halt_requested(self.store, &job.id)
                    .or_else(|| outranked(self.store, job).then_some(Halt::Yield))
                {
                    halt = Some(h);
                    pool.halt();
                }
                let st = pool.lock();
                let now = Progress {
                    files_done: base.0 + st.files_done,
                    bytes_done: base.1 + done.load(Ordering::Relaxed),
                    current: st.current.iter().map(|i| fetches[*i].url.clone()).collect(),
                    waiting: st.waiting(Instant::now()),
                    ..job.progress.clone()
                };
                drop(st);
                self.progress(job, &mut last, now);
            }
        });
        let st = pool.st.into_inner().unwrap_or_else(PoisonError::into_inner);
        if let Some(b) = record {
            bad::update(b, fetches, &st.ok, &st.mismatched);
        }
        (st, halt, done.load(Ordering::Relaxed))
    }

    /// Runs a `Work::Run` job on a scoped thread, saving progress and applying the controls
    /// every second.
    fn run_closure(&self, job: &mut Job, f: Run<'a>, log: &mut RunLog) -> JobState {
        let stop = AtomicBool::new(false);
        let done = Arc::new(AtomicU64::new(0));
        let (tx, rx) = channel();
        let mut halt = None;
        let mut last = (Instant::now(), 0);
        let r = std::thread::scope(|s| {
            s.spawn(|| {
                let _ = tx.send(f(&stop, &done));
            });
            loop {
                match rx.recv_timeout(Duration::from_secs(1)) {
                    Ok(r) => return r,
                    Err(RecvTimeoutError::Disconnected) => return Err(anyhow!("job thread died")),
                    Err(RecvTimeoutError::Timeout) => {}
                }
                (self.limit)();
                if halt.is_none()
                    && let Some(h) = halt_requested(self.store, &job.id)
                {
                    halt = Some(h);
                    // Relaxed: the job only needs to see it soon.
                    stop.store(true, Ordering::Relaxed);
                }
                let now = Progress {
                    bytes_done: done.load(Ordering::Relaxed),
                    ..job.progress.clone()
                };
                self.progress(job, &mut last, now);
            }
        });
        job.progress.bytes_done = done.load(Ordering::Relaxed);
        job.progress.rate_bps = 0;
        job.progress.current.clear();
        match r {
            Ok(()) => JobState::Done,
            Err(_) if !self.drive_ok(job) => {
                job.attempts -= 1;
                JobState::Blocked(BlockReason::DriveAbsent)
            }
            Err(_) if halt == Some(Halt::Cancel) => JobState::Canceled,
            Err(_) if halt == Some(Halt::Pause) => JobState::Paused,
            Err(e) => {
                let msg = format!("{e:#}");
                log.line(&msg);
                job.error = Some(msg);
                JobState::Failed
            }
        }
    }

    /// Saves `now` with the rate since `last`.
    fn progress(&self, job: &Job, last: &mut (Instant, u64), now: Progress) {
        let bytes = now.bytes_done;
        let secs = last.0.elapsed().as_secs_f64();
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            clippy::cast_precision_loss,
            reason = "a displayed rate"
        )]
        let rate = (bytes.saturating_sub(last.1) as f64 / secs) as u64;
        *last = (Instant::now(), bytes);
        let mut j = job.clone();
        j.progress = Progress {
            rate_bps: rate,
            ..now
        };
        if let Err(e) = self.store.save(&mut j) {
            tracing::warn!("progress: {e:#}");
        }
    }
}

/// What the failed batches of one run mean for `Job::known_bad` and `Job::reported`.
#[derive(Default)]
struct Tally {
    /// Skipped and mismatched files, from every batch.
    urls: Vec<String>,
    /// A batch failed only by files this job had reported before the run.
    quiet: bool,
    /// Something else failed.
    news: bool,
}

/// The state a job's run ends in, from what its downloads did and what stopped them.
fn stopped(
    job: &mut Job,
    st: State,
    halt: Option<Halt>,
    fetches: &[Fetch],
    tally: &mut Tally,
    log: &mut RunLog,
) -> JobState {
    for line in &st.failed {
        log.line(line);
    }
    if st.drive_gone {
        // Unplugging is not the job's fault.
        job.attempts -= 1;
        JobState::Blocked(BlockReason::DriveAbsent)
    } else if st.files_done == fetches.len() as u64 {
        JobState::Done
    } else if halt == Some(Halt::Cancel) {
        for f in fetches {
            for p in [f.part(), f.sidecar()] {
                let _ = std::fs::remove_file(p);
            }
        }
        JobState::Canceled
    } else if halt == Some(Halt::Pause) {
        JobState::Paused
    } else if halt == Some(Halt::Yield) {
        job.attempts -= 1;
        JobState::Queued
    } else {
        let n = st.failed.len();
        let held = st.held.len();
        let url = |i: &usize| fetches[*i].url.clone();
        // Quiet only for files this job already reported: the ledger is on the drive, and a
        // forged entry must not hide a failure nobody was told about.
        if held > 0 && held == n && st.held.iter().all(|i| job.reported.contains(&url(i))) {
            tally.quiet = true;
        } else {
            tally.news = true;
        }
        // The ledger holds no more than this, and the job file is rewritten every second.
        let room = bad::CAP.saturating_sub(tally.urls.len());
        let known = st.held.iter().chain(st.mismatched.iter().map(|(i, _)| i));
        tally.urls.extend(known.map(url).take(room));
        let mut msg = st.failed.into_iter().take(3).collect::<Vec<_>>().join("; ");
        if n > 3 {
            msg = format!("{msg} (and {} more; preserver queue log {})", n - 3, job.id);
        }
        if held > 0 {
            msg.push_str(" (Retry or 'preserver public --recheck' downloads it again)");
        }
        job.error = Some(msg);
        JobState::Failed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::client::loopback_agent;
    use crate::net::download::Expect;
    use crate::net::testserver::{Behaviour, Quota, Server, body};
    use crate::net::throttle::Throttle;
    use crate::queue::job::JobKind;
    use crate::testutil::TempDir;
    use sha2::Digest;
    use std::path::PathBuf;
    use std::sync::Arc;
    use ureq::tls::RootCerts;

    const CP: u64 = 1 << 20;

    fn dl(rate: u64) -> Downloader {
        Downloader::new(
            loopback_agent(RootCerts::new_with_certs(&[])),
            Arc::new(Throttle::new(rate)),
            CP,
        )
    }

    #[test]
    fn only_tries_without_progress_count() {
        let fetches = [Fetch {
            url: "https://example.org/big.zim".into(),
            dest: PathBuf::new(),
            size: None,
            limit: u64::MAX,
            expect: Expect::None,
            reuse: Vec::new(),
        }];
        let p = Pool::new(&fetches, &[]);
        let fail = |progressed| {
            {
                let mut st = p.lock();
                st.running += 1;
                *st.active.entry(p.hosts[0].clone()).or_default() += 1;
            }
            let e = Fail::Retry {
                msg: "timeout: connect".into(),
                after: None,
                progressed,
            };
            p.finish(0, Err(e), &|| true);
        };
        for _ in 0..2 * TRIES {
            fail(true);
        }
        for _ in 1..TRIES {
            fail(false);
        }
        assert_eq!(p.lock().failed, Vec::<String>::new());
        fail(false);
        assert_eq!(p.lock().failed.len(), 1);
    }

    #[test]
    fn a_retry_after_lets_the_next_file_past() {
        let fetches = [
            Fetch {
                url: "https://example.org/a".into(),
                dest: PathBuf::new(),
                size: None,
                limit: u64::MAX,
                expect: Expect::None,
                reuse: Vec::new(),
            },
            Fetch {
                url: "https://example.org/b".into(),
                dest: PathBuf::new(),
                size: None,
                limit: u64::MAX,
                expect: Expect::None,
                reuse: Vec::new(),
            },
        ];
        let p = Pool::new(&fetches, &[]);
        assert_eq!(p.next(), Some(0));
        p.finish(
            0,
            Err(Fail::Retry {
                msg: "HTTP 503".into(),
                after: Some(Duration::from_secs(7)),
                progressed: false,
            }),
            &|| true,
        );
        let started = Instant::now();
        assert_eq!(p.next(), Some(1));
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "the next file waited on the host"
        );
    }

    fn limited(after: Option<u64>) -> Result<(), Fail> {
        Err(Fail::Limited {
            msg: "HTTP 429".into(),
            after: after.map(Duration::from_secs),
            progressed: false,
        })
    }

    #[test]
    fn a_429_pauses_its_host_and_no_other() {
        let fetches: Vec<Fetch> = ["https://a.org/0", "https://a.org/1", "https://b.org/2"]
            .into_iter()
            .map(|url| Fetch {
                url: url.into(),
                dest: PathBuf::new(),
                size: None,
                limit: u64::MAX,
                expect: Expect::None,
                reuse: Vec::new(),
            })
            .collect();
        let p = Pool::new(&fetches, &[]);
        assert_eq!(p.next(), Some(0));
        p.finish(0, limited(Some(600)), &|| true);
        assert_eq!(p.next(), Some(2), "file 1 is on the paused host");
        let mut st = p.lock();
        assert_eq!((st.tries[0], st.failed.len()), (0, 0));
        let w = st.waiting(Instant::now()).unwrap();
        assert_eq!(w, "a.org limits the rate, next try in 10 min");
        // The pause is over: one request at a time, first the file no 429 answered.
        let now = Instant::now();
        st.pace.get_mut("a.org").unwrap().until = now;
        assert_eq!(st.waiting(now), None);
        drop(st);
        assert_eq!(p.next(), Some(1));
        assert!(!p.lock().open("a.org", Instant::now()));
        p.finish(1, Ok(()), &|| true);
        assert_eq!(p.next(), Some(0));
        assert!(p.lock().open("a.org", Instant::now()), "back at its cap");
        assert!(p.lock().pace.is_empty());
    }

    #[test]
    fn pauses_grow_and_are_bounded() {
        let t0 = Instant::now();
        let ms = Duration::from_millis(1);
        // The waits in seconds after nine 429s in a row, each to a request sent once the pause
        // before it was over.
        let waits = |after: Option<u64>| {
            let mut p = Pace::new(t0);
            let mut now = t0;
            let waits: Vec<u64> = (0..9)
                .map(|_| {
                    p.limited(now + ms, now, after.map(Duration::from_secs), 0.0);
                    let w = p.until - (now + ms);
                    now = p.until;
                    w.as_secs()
                })
                .collect();
            assert_eq!(p.since, t0);
            waits
        };
        assert_eq!(waits(None), [5, 10, 20, 40, 80, 160, 320, 600, 600]);
        assert_eq!(waits(Some(0)), [1, 10, 20, 40, 80, 160, 320, 600, 600]);
        assert_eq!(waits(Some(60)), [60, 60, 60, 60, 80, 160, 320, 600, 600]);

        // Two requests sent before the pause are one strike, and a file sent for before it
        // shows only that the host delivered.
        let mut p = Pace::new(t0);
        p.limited(t0 + ms, t0, None, 0.0);
        p.limited(t0 + 2 * ms, t0, None, 0.0);
        assert_eq!((p.strikes, p.cap), (1, 1));
        p.delivered(t0 + 3 * ms, t0);
        assert_eq!((p.strikes, p.cap, p.since), (1, 1, t0 + 3 * ms));
        p.delivered(p.until + ms, p.until);
        assert_eq!((p.strikes, p.cap), (0, 2));
    }

    /// `n` files of the rig's body on `srv`, named after `tag`.
    fn many(r: &Rig, srv: &Server, root: &Path, tag: &str, n: usize) -> Vec<Fetch> {
        (0..n)
            .map(|i| Fetch {
                url: srv.url(&format!("{tag}{i}")),
                dest: root.join(format!("staging/{tag}{i}")),
                ..r.fetch(root)
            })
            .collect()
    }

    fn refusals(srv: &Server) -> usize {
        srv.hits().iter().filter(|h| h.status == 429).count()
    }

    #[test]
    fn a_host_that_limits_the_rate_delivers_every_file_in_one_run() {
        let r = Rig::new(1000, 0);
        let job = r.job();
        let window = Duration::from_millis(900);
        r.srv.set(|b| b.quota = Some(Quota::new(5, window, 1)));
        run_plan(&r, &|_, root, _, _| {
            Ok(many(&r, &r.srv, root, "f", 12).into())
        });
        let j = r.store.job(&job.id).unwrap();
        assert_eq!(j.state, JobState::Done, "{:?}", j.error);
        assert_eq!((j.progress.files_done, j.progress.waiting), (12, None));
        // Two limits hit, each by at most the two requests under way.
        let n = refusals(&r.srv);
        assert!((2..=4).contains(&n), "{n} refusals");
        let log = super::super::log::read(&r.store.log_dir(), &job.id).unwrap();
        assert!(!log.contains("429"), "{log}");
    }

    #[test]
    fn a_host_that_never_lets_go_ends_the_run() {
        let mut r = Rig::new(1000, 0);
        r.patience = Duration::from_millis(500);
        let job = r.job();
        let day = Duration::from_hours(24);
        r.srv.set(|b| b.quota = Some(Quota::new(3, day, 0)));
        let other = Server::start("127.0.0.2", Behaviour::new(r.data.clone()));
        let calls = Mutex::new(0);
        let plan = |_: &Job, root: &Path, _: &[usize], _: &Stop<'_>| {
            *calls.lock().unwrap() += 1;
            let mut fetches = many(&r, &r.srv, root, "a", 40);
            fetches.extend(many(&r, &other, root, "b", 6));
            Ok(Work::Fetch(Planned {
                fetches,
                more: true,
                past_failures: true,
                ..Planned::default()
            }))
        };
        run_plan(&r, &plan);
        let j = r.store.job(&job.id).unwrap();
        assert_eq!((j.state, j.known_bad), (JobState::Failed, false));
        assert_eq!(*calls.lock().unwrap(), 1, "no second batch");
        assert_eq!(
            j.error.as_deref(),
            Some(
                "127.0.0.1 limits the rate (HTTP 429) and delivered nothing for 0 min: 37 files \
                 left for the next run"
            )
        );
        let n = refusals(&r.srv);
        assert!((2..=3).contains(&n), "{n} refusals");
        // What arrived stays, and the other host was not held up.
        let there = |tag: &str| {
            std::fs::read_dir(r.mnt().join("staging"))
                .unwrap()
                .filter(|e| {
                    let name = e.as_ref().unwrap().file_name().into_string().unwrap();
                    name.starts_with(tag) && !name.contains(".part")
                })
                .count()
        };
        assert_eq!((there("a"), there("b")), (3, 6));
    }

    #[test]
    fn pause_cancel_and_yield_end_the_wait_for_a_host() {
        for halt in [Halt::Pause, Halt::Cancel, Halt::Yield] {
            let r = Rig::new(1000, 0);
            let job = r.job();
            let day = Duration::from_hours(24);
            r.srv.set(|b| b.quota = Some(Quota::new(1, day, 600)));
            let plan = |j: &Job, root: &Path, _: &[usize], _: &Stop<'_>| {
                if j.id != job.id {
                    // The urgent job ran; let the other one finish after it.
                    r.srv.set(|b| b.quota = None);
                    return Ok(Vec::new().into());
                }
                Ok(many(&r, &r.srv, root, "f", 4).into())
            };
            let started = Instant::now();
            std::thread::scope(|s| {
                let w = s.spawn(|| run_plan(&r, &plan));
                while r.store.job(&job.id).unwrap().progress.waiting.is_none() {
                    assert!(!w.is_finished(), "the run ended without a wait");
                    std::thread::sleep(Duration::from_millis(20));
                }
                match halt {
                    Halt::Yield => {
                        let drive = "ABCD-0123".parse().unwrap();
                        let kind = JobKind::Set { set: "u".into() };
                        r.store.create(&kind, &drive, 0).unwrap();
                    }
                    _ => r
                        .store
                        .edit_control(Some(&job.id), |c| {
                            c.pause = halt == Halt::Pause;
                            c.cancel = halt == Halt::Cancel;
                        })
                        .unwrap(),
                }
                w.join().unwrap();
            });
            assert!(
                started.elapsed() < Duration::from_secs(300),
                "waited it out"
            );
            let want = match halt {
                Halt::Pause => JobState::Paused,
                Halt::Cancel => JobState::Canceled,
                Halt::Yield => JobState::Done,
            };
            let j = r.store.job(&job.id).unwrap();
            assert_eq!((j.state, j.error), (want, None));
        }
    }

    #[test]
    fn backoff_schedule() {
        let secs: Vec<u64> = (0..9).map(|n| backoff(n, 0.0).as_secs()).collect();
        assert_eq!(secs, [5, 10, 20, 40, 80, 160, 320, 600, 600]);
        assert_eq!(backoff(u32::MAX, 0.0), Duration::from_secs(600));
        assert_eq!(backoff(0, 1.0), Duration::from_millis(3750));
        for _ in 0..100 {
            let d = backoff(3, jitter());
            assert!(
                d <= Duration::from_secs(40) && d >= Duration::from_secs(30),
                "{d:?}"
            );
        }
    }

    #[test]
    fn per_host_limit_holds_with_four_streams() {
        let tmp = TempDir::new();
        let data = body(256 << 10, 1);
        let pace = Duration::from_millis(5);
        let a = Server::start(
            "127.0.0.1",
            Behaviour {
                pace,
                ..Behaviour::new(data.clone())
            },
        );
        let b = Server::start(
            "127.0.0.2",
            Behaviour {
                pace,
                ..Behaviour::new(data.clone())
            },
        );
        let fetches: Vec<Fetch> = (0..12)
            .map(|i| Fetch {
                url: if i % 2 == 0 {
                    a.url(&format!("f{i}"))
                } else {
                    b.url(&format!("f{i}"))
                },
                dest: tmp.path().join(format!("f{i}")),
                size: Some(data.len() as u64),
                limit: u64::MAX,
                expect: Expect::None,
                reuse: Vec::new(),
            })
            .collect();
        let pool = Pool::new(&fetches, &[]);
        let d = dl(0);
        let done = AtomicU64::new(0);
        std::thread::scope(|s| {
            for _ in 0..STREAMS {
                s.spawn(|| pool.work(&d, &done, &|| true));
            }
        });
        assert_eq!(pool.lock().files_done, 12);
        assert_eq!((a.max_active(), b.max_active()), (PER_HOST, PER_HOST));
    }

    struct Rig {
        tmp: TempDir,
        srv: Server,
        data: Vec<u8>,
        store: Store,
        dl: Downloader,
        drive: Box<dyn Fn(&DriveId) -> DriveAt + Sync>,
        patience: Duration,
    }

    impl Rig {
        fn new(len: u64, rate: u64) -> Self {
            let tmp = TempDir::new();
            std::fs::create_dir_all(tmp.path().join("mnt/staging")).unwrap();
            let data = body(len, 42);
            let srv = Server::start("127.0.0.1", Behaviour::new(data.clone()));
            let store = Store::new(tmp.path().join("queue"));
            let mnt = tmp.path().join("mnt");
            let pulled = tmp.path().join("pulled");
            Self {
                tmp,
                srv,
                data,
                store,
                dl: dl(rate),
                drive: Box::new(move |_| {
                    if mnt.exists() && !pulled.exists() {
                        DriveAt::Mounted(mnt.clone())
                    } else {
                        DriveAt::Absent
                    }
                }),
                patience: PATIENCE,
            }
        }

        fn mnt(&self) -> PathBuf {
            self.tmp.path().join("mnt")
        }

        fn job(&self) -> Job {
            self.store
                .create(
                    &JobKind::Set { set: "s".into() },
                    &"ABCD-0123".parse().unwrap(),
                    1,
                )
                .unwrap()
        }

        fn fetch(&self, root: &Path) -> Fetch {
            Fetch {
                url: self.srv.url("big.iso"),
                dest: root.join("staging/big.iso"),
                size: Some(self.data.len() as u64),
                limit: u64::MAX,
                expect: Expect::Sha256(sha2::Sha256::digest(&self.data).into()),
                reuse: Vec::new(),
            }
        }

        fn run(&self) {
            self.run_with(Pass::FRESH);
        }

        fn run_with(&self, pass: Pass) {
            self.run_on(pass, &*self.drive);
        }

        /// Pulls the drive out from under a running download: the drive reads as absent and
        /// the next sidecar write fails, as an unplugged drive's writes do. Not a rename of
        /// the mount: Windows refuses to rename a directory with open files in it.
        fn unplug(&self) {
            std::fs::write(self.tmp.path().join("pulled"), "").unwrap();
            let block = self.block();
            std::fs::create_dir(&block).unwrap();
            std::fs::write(block.join("x"), "").unwrap();
        }

        fn replug(&self) {
            std::fs::remove_dir_all(self.block()).unwrap();
            std::fs::remove_file(self.tmp.path().join("pulled")).unwrap();
        }

        /// A non-empty directory at the sidecar's tmp name, which no removal of a file gets
        /// past.
        fn block(&self) -> PathBuf {
            let mut p = self.fetch(&self.mnt()).sidecar().into_os_string();
            p.push(".tmp");
            p.into()
        }

        fn run_on(&self, pass: Pass, drive: &(dyn Fn(&DriveId) -> DriveAt + Sync)) {
            let plan =
                |_: &Job, root: &Path, _: &[usize], _: &Stop<'_>| Ok(vec![self.fetch(root)].into());
            Worker {
                store: &self.store,
                dl: &self.dl,
                plan: &plan,
                settle: &|_, _, _| {},
                drive,
                limit: &|| {},
                patience: self.patience,
            }
            .run(pass)
            .unwrap();
        }

        /// Runs the worker on a thread and calls `during` once `at` bytes were served.
        fn run_until(&self, at: u64, during: impl FnOnce()) {
            std::thread::scope(|s| {
                let w = s.spawn(|| self.run());
                while self.srv.served() < at {
                    assert!(!w.is_finished(), "worker ended before {at} bytes");
                    std::thread::sleep(Duration::from_millis(20));
                }
                during();
                w.join().unwrap();
            });
        }

        fn dest(&self) -> PathBuf {
            self.mnt().join("staging/big.iso")
        }
    }

    #[test]
    fn crashed_worker_job_resumes_from_its_checkpoint() {
        let r = Rig::new(4 * CP, 0);
        let mut job = r.job();
        // A worker died mid-transfer: Running in the file, a checkpointed part on the drive.
        r.srv.set(|b| b.die_at = Some(5 * CP / 2));
        let f = r.fetch(&r.mnt());
        assert!(
            r.dl.fetch(&f, &AtomicBool::new(false), &AtomicU64::new(0))
                .is_err()
        );
        job.state = JobState::Running { pid: u32::MAX };
        r.store.save(&mut job).unwrap();
        r.srv.clear_log();

        r.run();
        let job = r.store.job(&job.id).unwrap();
        assert_eq!(job.state, JobState::Done, "{:?}", job.error);
        assert_eq!(job.attempts, 1);
        assert_eq!(std::fs::read(r.dest()).unwrap(), r.data);
        assert_eq!(r.srv.served(), 2 * CP);
    }

    #[test]
    fn pause_then_resume_across_worker_runs() {
        let r = Rig::new(6 * CP, 2 << 20);
        let job = r.job();
        r.run_until(3 * CP / 2, || {
            r.store
                .edit_control(Some(&job.id), |c| c.pause = true)
                .unwrap();
        });
        let j = r.store.job(&job.id).unwrap();
        assert_eq!(j.state, JobState::Paused);
        let side = std::fs::read(r.dest().with_extension("iso.part.json")).unwrap();
        let saved = serde_json::from_slice::<serde_json::Value>(&side).unwrap()["offset"]
            .as_u64()
            .unwrap();
        assert!(saved >= CP && saved < r.data.len() as u64, "{saved}");

        // Paused jobs don't run until resumed.
        r.run();
        assert_eq!(r.store.job(&job.id).unwrap().state, JobState::Paused);

        r.store
            .edit_control(Some(&job.id), |c| c.pause = false)
            .unwrap();
        r.run();
        let j = r.store.job(&job.id).unwrap();
        assert_eq!(j.state, JobState::Done, "{:?}", j.error);
        assert_eq!(j.progress.files_done, 1);
        assert_eq!(std::fs::read(r.dest()).unwrap(), r.data);
        // The resume asked only for what the last checkpoint did not hold.
        let hits = r.srv.hits();
        let want = format!("bytes={saved}-");
        assert_eq!(hits.last().unwrap().range.as_deref(), Some(want.as_str()));
    }

    #[test]
    fn a_job_queued_with_higher_priority_runs_first() {
        let r = Rig::new(6 * CP, 2 << 20);
        let drive: DriveId = "ABCD-0123".parse().unwrap();
        let big = r
            .store
            .create(&JobKind::Set { set: "big".into() }, &drive, 20)
            .unwrap();
        let order = Mutex::new(Vec::new());
        let mnt = r.mnt();
        let plan = |j: &Job, root: &Path, _: &[usize], _: &Stop<'_>| {
            let JobKind::Set { set } = &j.kind else {
                unreachable!()
            };
            order.lock().unwrap().push(set.clone());
            Ok(vec![Fetch {
                dest: root.join(format!("staging/{set}.iso")),
                ..r.fetch(root)
            }]
            .into())
        };
        let worker = Worker {
            store: &r.store,
            dl: &r.dl,
            plan: &plan,
            settle: &|_, _, _| {},
            drive: &|_| DriveAt::Mounted(mnt.clone()),
            limit: &|| {},
            patience: PATIENCE,
        };
        let mut small = None;
        std::thread::scope(|s| {
            let w = s.spawn(|| worker.run(Pass::TICK).unwrap());
            while r.srv.served() < 3 * CP / 2 {
                assert!(!w.is_finished());
                std::thread::sleep(Duration::from_millis(20));
            }
            small = Some(
                r.store
                    .create(
                        &JobKind::Set {
                            set: "small".into(),
                        },
                        &drive,
                        3,
                    )
                    .unwrap(),
            );
            w.join().unwrap();
        });
        assert_eq!(*order.lock().unwrap(), ["big", "small", "big"]);
        for id in [&big.id, &small.unwrap().id] {
            let j = r.store.job(id).unwrap();
            assert_eq!(j.state, JobState::Done, "{:?}", j.error);
            assert_eq!(j.attempts, 1, "a yield is not an attempt");
        }
        // The yielded job resumed from its checkpoint instead of starting over.
        let resumed = r.srv.hits().iter().filter(|h| h.range.is_some()).count();
        assert!(resumed >= 1, "{:?}", r.srv.hits());
    }

    #[test]
    fn unplugged_drive_blocks_without_counting_an_attempt() {
        let r = Rig::new(6 * CP, 2 << 20);
        let job = r.job();
        r.run_until(3 * CP / 2, || r.unplug());
        let j = r.store.job(&job.id).unwrap();
        assert_eq!(j.state, JobState::Blocked(BlockReason::DriveAbsent));
        assert_eq!(j.attempts, 0);

        // Replugged: the next run picks the job up and resumes from the drive's sidecar.
        r.replug();
        r.srv.clear_log();
        r.run();
        let j = r.store.job(&job.id).unwrap();
        assert_eq!(j.state, JobState::Done, "{:?}", j.error);
        assert_eq!(std::fs::read(r.dest()).unwrap(), r.data);
        let hits = r.srv.hits();
        assert!(hits.iter().all(|h| h.range.is_some()), "{hits:?}");
    }

    #[test]
    fn an_unmounted_drive_blocks_without_an_attempt() {
        let r = Rig::new(1000, 0);
        let job = r.job();
        r.run_on(Pass::FRESH, &|_| DriveAt::Unmounted);
        let j = r.store.job(&job.id).unwrap();
        assert_eq!(
            (j.state, j.attempts),
            (JobState::Blocked(BlockReason::Unmounted), 0)
        );
        r.run();
        assert_eq!(r.store.job(&job.id).unwrap().state, JobState::Done);
    }

    #[test]
    fn a_run_killed_during_a_pause_leaves_no_countdown() {
        let r = Rig::new(1000, 0);
        let mut j = r.job();
        j.state = JobState::Running { pid: 1 };
        j.progress.files_done = 3;
        j.progress.waiting = Some("a.org limits the rate, next try in 10 min".into());
        r.store.save(&mut j).unwrap();
        reset(&r.store, Lane::Download, Pass::TICK).unwrap();
        let j = r.store.job(&j.id).unwrap();
        assert_eq!(j.state, JobState::Queued);
        assert_eq!((j.progress.files_done, j.progress.waiting), (3, None));
    }

    #[test]
    fn drive_events_skip_a_job_waiting_for_a_touch() {
        let r = Rig::new(1000, 0);
        let set = |state| {
            let mut j = r.job();
            j.state = state;
            r.store.save(&mut j).unwrap();
            j.id
        };
        let touch = set(JobState::Blocked(BlockReason::NeedsTouch));
        let state = |id: &str| r.store.job(id).unwrap().state;
        let can = |pass| runnable(&r.store, Lane::Download, pass).unwrap();
        let drive_event = Pass {
            retry_blocked: true,
            ..Pass::TICK
        };
        assert!(!can(drive_event) && !can(Pass::FRESH));
        reset(&r.store, Lane::Download, Pass::FRESH).unwrap();
        assert_eq!(state(&touch), JobState::Blocked(BlockReason::NeedsTouch));

        let unmounted = set(JobState::Blocked(BlockReason::Unmounted));
        assert!(can(drive_event));
        r.run_with(drive_event);
        assert_eq!(state(&unmounted), JobState::Done);
        assert_eq!(state(&touch), JobState::Blocked(BlockReason::NeedsTouch));

        r.store
            .edit_control(Some(&touch), |c| c.retry += 1)
            .unwrap();
        assert!(can(Pass::TICK));
        r.run_with(Pass::TICK);
        assert_eq!(state(&touch), JobState::Done);
    }

    #[test]
    fn cancel_removes_the_partials() {
        let r = Rig::new(6 * CP, 2 << 20);
        let job = r.job();
        r.run_until(3 * CP / 2, || {
            r.store
                .edit_control(Some(&job.id), |c| c.cancel = true)
                .unwrap();
        });
        assert_eq!(r.store.job(&job.id).unwrap().state, JobState::Canceled);
        let f = r.fetch(&r.mnt());
        assert!(!f.part().exists() && !f.sidecar().exists() && !f.dest.exists());
    }

    #[test]
    fn a_tick_retries_only_crashed_jobs_and_a_drive_event_only_blocked_ones() {
        let r = Rig::new(1000, 0);
        let set = |state| {
            let mut j = r.job();
            j.state = state;
            r.store.save(&mut j).unwrap();
            j.id
        };
        let failed = set(JobState::Failed);
        let blocked = set(JobState::Blocked(BlockReason::DriveAbsent));
        let crashed = set(JobState::Running { pid: u32::MAX });
        let state = |id: &str| r.store.job(id).unwrap().state;
        let drive_event = Pass {
            retry_blocked: true,
            ..Pass::TICK
        };
        let can = |pass| runnable(&r.store, Lane::Download, pass).unwrap();

        assert!(can(Pass::TICK), "a crashed job wants a pass");
        r.run_with(Pass::TICK);
        assert_eq!(state(&crashed), JobState::Done);
        assert_eq!(state(&failed), JobState::Failed);
        assert_eq!(state(&blocked), JobState::Blocked(BlockReason::DriveAbsent));
        assert!(!can(Pass::TICK), "an idle tick does nothing");

        assert!(can(drive_event));
        r.run_with(drive_event);
        assert_eq!(state(&blocked), JobState::Done);
        assert_eq!(state(&failed), JobState::Failed);
        assert!(!can(drive_event));

        // An explicit retry needs no special pass.
        r.store
            .edit_control(Some(&failed), |c| c.retry += 1)
            .unwrap();
        assert!(can(Pass::TICK));
        r.run_with(Pass::TICK);
        assert_eq!(state(&failed), JobState::Done);
        assert!(!can(Pass::FRESH), "only finished jobs are left");
    }

    #[test]
    fn controls_decide_whether_a_pass_is_needed() {
        let r = Rig::new(1000, 0);
        let can = || runnable(&r.store, Lane::Download, Pass::TICK).unwrap();
        assert!(!can(), "empty queue");
        let job = r.job();
        assert!(can(), "queued");
        r.store.edit_control(None, |c| c.pause = true).unwrap();
        assert!(!can(), "queue paused");
        r.store
            .edit_control(Some(&job.id), |c| c.cancel = true)
            .unwrap();
        assert!(can(), "a cancel is applied even while paused");
        r.run();
        assert_eq!(r.store.job(&job.id).unwrap().state, JobState::Canceled);
        assert!(!can(), "canceled");

        r.store.edit_control(None, |c| c.pause = false).unwrap();
        let mut job = r.job();
        job.state = JobState::Paused;
        r.store.save(&mut job).unwrap();
        r.store
            .edit_control(Some(&job.id), |c| c.pause = true)
            .unwrap();
        assert!(!can(), "paused job");
        r.store
            .edit_control(Some(&job.id), |c| c.pause = false)
            .unwrap();
        assert!(can(), "resumed job");
    }

    #[test]
    fn permanent_error_fails_the_job_and_retry_requeues_it() {
        let r = Rig::new(1000, 0);
        let job = r.job();
        r.srv.set(|b| b.status = Some(404));
        r.run();
        let j = r.store.job(&job.id).unwrap();
        assert_eq!(j.state, JobState::Failed);
        assert!(
            j.error.as_deref().unwrap_or_default().contains("HTTP 404"),
            "{:?}",
            j.error
        );

        r.srv.set(|b| b.status = None);
        r.store
            .edit_control(Some(&job.id), |c| c.retry += 1)
            .unwrap();
        r.run();
        let j = r.store.job(&job.id).unwrap();
        assert_eq!((j.state, j.attempts), (JobState::Done, 1));
    }
    #[test]
    fn a_mismatch_fails_at_once_and_is_held_next_run() {
        let r = Rig::new(1000, 0);
        let job = r.job();
        let set_dir = r.mnt().join("set");
        std::fs::create_dir_all(&set_dir).unwrap();
        let wrong = Mutex::new(true);
        let plan = |_: &Job, root: &Path, _: &[usize], _: &Stop<'_>| {
            let mut f = r.fetch(root);
            if *wrong.lock().unwrap() {
                f.expect = Expect::Sha256([0; 32]);
            }
            Ok(Work::Fetch(Planned {
                fetches: vec![f],
                bad: Some(Bad {
                    set_dir: set_dir.clone(),
                    known: std::collections::HashSet::new(),
                }),
                ..Planned::default()
            }))
        };
        let ledger = || std::fs::read_to_string(set_dir.join(".preserver/bad.json")).ok();
        // Full downloads and probes since the last call.
        let gets = || {
            let hits = r.srv.hits();
            r.srv.clear_log();
            let probes = hits
                .iter()
                .filter(|h| h.range.as_deref() == Some("bytes=0-0"))
                .count();
            (hits.len() - probes, probes)
        };

        run_plan(&r, &plan);
        let j = r.store.job(&job.id).unwrap();
        assert_eq!((j.state, j.known_bad), (JobState::Failed, false));
        assert_eq!(gets(), (1, 0), "a whole mismatch gets one try");
        assert!(ledger().unwrap().contains(&r.srv.url("big.iso")));

        run_plan(&r, &plan);
        let j = r.store.job(&job.id).unwrap();
        assert_eq!((j.state, j.known_bad), (JobState::Failed, true));
        let err = j.error.unwrap_or_default();
        assert!(
            err.starts_with("skipped ") && err.contains("since"),
            "{err}"
        );
        assert!(err.contains("--recheck"), "{err}");
        assert_eq!(gets(), (0, 1));

        run_plan(&r, &|_, _, _, _| Err(anyhow!("resolver down")));
        let j = r.store.job(&job.id).unwrap();
        assert_eq!(
            (j.state, j.known_bad),
            (JobState::Failed, false),
            "a new failure is news"
        );

        r.srv.set(|b| b.etag = Some("\"v2\"".into()));
        run_plan(&r, &plan);
        let j = r.store.job(&job.id).unwrap();
        assert_eq!((j.state, j.known_bad), (JobState::Failed, false));
        assert_eq!(gets(), (1, 1), "a changed upstream is downloaded");

        r.store
            .edit_control(Some(&job.id), |c| c.recheck += 1)
            .unwrap();
        run_plan(&r, &plan);
        let j = r.store.job(&job.id).unwrap();
        assert_eq!((j.state, j.recheck_seen), (JobState::Failed, 1));
        assert_eq!(gets(), (1, 0), "a recheck downloads without probing");

        *wrong.lock().unwrap() = false;
        run_plan(&r, &plan);
        let j = r.store.job(&job.id).unwrap();
        assert_eq!(j.state, JobState::Done, "{:?}", j.error);
        assert!(!ledger().unwrap().contains("big.iso"));
    }

    /// Requests since the last call that were not probes.
    fn full_gets(r: &Rig) -> usize {
        let n = r
            .srv
            .hits()
            .iter()
            .filter(|h| h.range.as_deref() != Some("bytes=0-0"))
            .count();
        r.srv.clear_log();
        n
    }

    #[test]
    fn a_held_mismatch_still_takes_a_good_local_copy() {
        let r = Rig::new(1000, 0);
        let job = r.job();
        let set_dir = r.mnt().join("set");
        std::fs::create_dir_all(&set_dir).unwrap();
        let cand = r.mnt().join("cand.iso");
        let reuse = Mutex::new(Vec::<PathBuf>::new());
        let plan = |_: &Job, root: &Path, _: &[usize], _: &Stop<'_>| {
            let mut f = r.fetch(root);
            f.reuse.clone_from(&reuse.lock().unwrap());
            Ok(Work::Fetch(Planned {
                fetches: vec![f],
                bad: Some(Bad {
                    set_dir: set_dir.clone(),
                    known: std::collections::HashSet::new(),
                }),
                ..Planned::default()
            }))
        };
        r.srv.set(|b| b.body = body(1000, 7));
        run_plan(&r, &plan);
        assert_eq!(r.store.job(&job.id).unwrap().state, JobState::Failed);
        assert_eq!(full_gets(&r), 1);

        // A bad local copy is tried, then the file is held: no download.
        std::fs::write(&cand, b"not it").unwrap();
        reuse.lock().unwrap().push(cand.clone());
        run_plan(&r, &plan);
        let j = r.store.job(&job.id).unwrap();
        assert_eq!((j.state, j.known_bad), (JobState::Failed, true));
        assert!(j.error.unwrap_or_default().starts_with("skipped "));
        assert_eq!(full_gets(&r), 0);

        // A good one is taken, and its success clears the entry.
        std::fs::write(&cand, &r.data).unwrap();
        run_plan(&r, &plan);
        let j = r.store.job(&job.id).unwrap();
        assert_eq!(j.state, JobState::Done, "{:?}", j.error);
        assert_eq!(full_gets(&r), 0);
        let ledger = std::fs::read_to_string(set_dir.join(".preserver/bad.json")).unwrap();
        assert!(!ledger.contains("big.iso"), "{ledger}");
    }

    #[test]
    fn a_skip_this_job_never_reported_is_news() {
        let r = Rig::new(1000, 0);
        let job = r.job();
        let set_dir = r.mnt().join("set");
        std::fs::create_dir_all(&set_dir).unwrap();
        let plan = |_: &Job, root: &Path, _: &[usize], _: &Stop<'_>| {
            Ok(Work::Fetch(Planned {
                fetches: vec![r.fetch(root)],
                bad: Some(Bad {
                    set_dir: set_dir.clone(),
                    known: std::collections::HashSet::new(),
                }),
                ..Planned::default()
            }))
        };
        // An entry this host never wrote, matching what upstream answers today.
        let f = r.fetch(&r.mnt());
        let mut e = bad::Entry::new(vec![f.url.clone()], f.expect.tag(), f.size, "forged");
        e.seen = vec![r.dl.probe(&f.url).unwrap()];
        bad::record(&set_dir, vec![e]);
        r.srv.clear_log();

        run_plan(&r, &plan);
        let j = r.store.job(&job.id).unwrap();
        assert_eq!((j.state, j.known_bad), (JobState::Failed, false));
        assert_eq!(full_gets(&r), 0);
        run_plan(&r, &plan);
        let j = r.store.job(&job.id).unwrap();
        assert_eq!((j.state, j.known_bad), (JobState::Failed, true));
    }

    #[test]
    fn a_pause_keeps_a_pending_recheck() {
        let r = Rig::new(6 * CP, 2 << 20);
        let job = r.job();
        r.store
            .edit_control(Some(&job.id), |c| c.recheck = 1)
            .unwrap();
        r.run_until(3 * CP / 2, || {
            r.store
                .edit_control(Some(&job.id), |c| c.pause = true)
                .unwrap();
        });
        let j = r.store.job(&job.id).unwrap();
        assert_eq!((j.state, j.recheck_seen), (JobState::Paused, 0));
        r.store
            .edit_control(Some(&job.id), |c| c.pause = false)
            .unwrap();
        r.run();
        let j = r.store.job(&job.id).unwrap();
        assert_eq!((j.state, j.recheck_seen), (JobState::Done, 1));
    }

    #[test]
    fn a_full_disk_keeps_a_pending_recheck() {
        let r = Rig::new(1000, 0);
        let mut job = r.job();
        job.reported = vec!["https://a.org/later".into()];
        r.store.save(&mut job).unwrap();
        r.store
            .edit_control(Some(&job.id), |c| c.recheck = 1)
            .unwrap();
        r.dl.disk_full.store(true, Ordering::Relaxed);
        r.run();
        let j = r.store.job(&job.id).unwrap();
        assert_eq!((j.state, j.recheck_seen), (JobState::Failed, 0));
        assert_eq!(j.reported, ["https://a.org/later"]);

        r.dl.disk_full.store(false, Ordering::Relaxed);
        r.run();
        let j = r.store.job(&job.id).unwrap();
        assert_eq!((j.state, j.recheck_seen), (JobState::Done, 1));
    }

    #[test]
    fn a_plan_error_after_a_batch_keeps_a_pending_recheck() {
        let r = Rig::new(1000, 0);
        let job = r.job();
        r.store
            .edit_control(Some(&job.id), |c| c.recheck = 1)
            .unwrap();
        let plan = |_: &Job, root: &Path, ok: &[usize], _: &Stop<'_>| {
            if ok.is_empty() {
                Ok(Work::Fetch(Planned {
                    fetches: vec![r.fetch(root)],
                    more: true,
                    ..Planned::default()
                }))
            } else {
                Err(anyhow!("listing gone"))
            }
        };
        run_plan(&r, &plan);
        let j = r.store.job(&job.id).unwrap();
        assert_eq!((j.state, j.recheck_seen), (JobState::Failed, 0));
    }

    fn run_plan<'a>(r: &'a Rig, plan: &'a Planner<'a>) {
        run_settle(r, plan, &|_, _, _| {});
    }

    fn run_settle<'a>(
        r: &'a Rig,
        plan: &'a Planner<'a>,
        settle: &'a (dyn Fn(&mut Job, &Path, &[usize]) + Sync),
    ) {
        Worker {
            store: &r.store,
            dl: &r.dl,
            plan,
            settle,
            drive: &*r.drive,
            limit: &|| {},
            patience: r.patience,
        }
        .run(Pass::FRESH)
        .unwrap();
    }

    #[test]
    fn batches_run_until_the_planner_stops_asking() {
        let r = Rig::new(1000, 0);
        let job = r.job();
        let calls = Mutex::new(Vec::new());
        let plan = |_: &Job, root: &Path, ok: &[usize], _: &Stop<'_>| {
            let mut c = calls.lock().unwrap();
            c.push(ok.to_vec());
            let n = c.len();
            let fetches = (0..n)
                .map(|i| Fetch {
                    dest: root.join(format!("staging/f{n}-{i}")),
                    ..r.fetch(root)
                })
                .collect();
            Ok(Work::Fetch(Planned {
                fetches,
                more: n < 3,
                whole: Some(Whole {
                    files: 6,
                    bytes: 6000,
                    files_done: (n * (n - 1) / 2) as u64,
                    bytes_done: 1000 * (n * (n - 1) / 2) as u64,
                }),
                ..Planned::default()
            }))
        };
        let settled = Mutex::new(Vec::new());
        run_settle(&r, &plan, &|_, _, ok| {
            settled.lock().unwrap().push(ok.to_vec());
        });
        let j = r.store.job(&job.id).unwrap();
        assert_eq!(j.state, JobState::Done, "{:?}", j.error);
        assert_eq!(*calls.lock().unwrap(), [vec![], vec![0], vec![0, 1]]);
        assert_eq!(*settled.lock().unwrap(), [vec![0, 1, 2]]);
        assert_eq!((j.progress.files_done, j.progress.files_total), (6, 6));
        assert_eq!(j.attempts, 1);
    }

    #[test]
    fn an_empty_batch_that_wants_more_fails_the_job() {
        let r = Rig::new(1000, 0);
        let job = r.job();
        run_plan(&r, &|_, _, _, _| {
            Ok(Work::Fetch(Planned {
                more: true,
                ..Planned::default()
            }))
        });
        let j = r.store.job(&job.id).unwrap();
        assert_eq!(j.state, JobState::Failed);
        assert_eq!(j.error.as_deref(), Some("planner returned an empty batch"));
    }

    #[test]
    fn a_failed_batch_does_not_fetch_the_same_file_again() {
        let r = Rig::new(1000, 0);
        let job = r.job();
        r.srv.set(|b| b.status = Some(404));
        let calls = Mutex::new(0);
        run_plan(&r, &|_, root, _, _| {
            *calls.lock().unwrap() += 1;
            Ok(Work::Fetch(Planned {
                fetches: vec![r.fetch(root)],
                more: true,
                past_failures: true,
                ..Planned::default()
            }))
        });
        let j = r.store.job(&job.id).unwrap();
        assert_eq!(j.state, JobState::Failed);
        // Once to fetch it, once to see the planner hand the same URL back.
        assert_eq!(*calls.lock().unwrap(), 2);
        let text =
            std::fs::read_to_string(r.store.log_dir().join(format!("{}.log", job.id))).unwrap();
        assert!(text.contains("end failed"), "{text}");
    }

    #[test]
    fn a_failed_file_does_not_stop_the_next_batch() {
        let r = Rig::new(1000, 0);
        let job = r.job();
        r.srv.set(|b| {
            b.replies.insert("bad".into(), (404, String::new()));
        });
        let calls = Mutex::new(0u32);
        run_plan(&r, &|_, root, _, _| {
            let n = {
                let mut c = calls.lock().unwrap();
                *c += 1;
                *c
            };
            let fetch = if n == 1 {
                Fetch {
                    url: r.srv.url("bad"),
                    dest: root.join("staging/bad"),
                    expect: Expect::None,
                    ..r.fetch(root)
                }
            } else {
                Fetch {
                    dest: root.join("staging/ok"),
                    ..r.fetch(root)
                }
            };
            Ok(Work::Fetch(Planned {
                fetches: vec![fetch],
                more: n == 1,
                past_failures: true,
                ..Planned::default()
            }))
        });
        let j = r.store.job(&job.id).unwrap();
        assert_eq!(j.state, JobState::Failed, "{:?}", j.error);
        assert_eq!(*calls.lock().unwrap(), 2);
        assert!(r.mnt().join("staging/ok").is_file());
    }

    fn named(r: &Rig, root: &Path, name: &str) -> Fetch {
        Fetch {
            url: r.srv.url(name),
            dest: root.join("staging").join(name),
            ..r.fetch(root)
        }
    }

    #[test]
    fn settle_gets_positions_of_the_last_planned_batch_only() {
        let r = Rig::new(1000, 0);
        let job = r.job();
        r.srv.set(|b| {
            b.replies.insert("bad".into(), (404, String::new()));
        });
        // The planner's second answer after a batch where `good` verified and `bad` did not.
        for second in ["same", "empty", "closure", "error"] {
            let calls = Mutex::new(Vec::new());
            let settled = Mutex::new(Vec::new());
            let plan = |_: &Job, root: &Path, ok: &[usize], _: &Stop<'_>| {
                let mut calls = calls.lock().unwrap();
                calls.push(ok.to_vec());
                let fetches = match (calls.len(), second) {
                    (1, _) => vec![named(&r, root, "good"), named(&r, root, "bad")],
                    (_, "same") => vec![named(&r, root, "bad")],
                    (_, "empty") => Vec::new(),
                    (_, "closure") => return Ok(Work::Run(Box::new(|_, _| Ok(())))),
                    _ => return Err(anyhow!("listing gone")),
                };
                Ok(Work::Fetch(Planned {
                    fetches,
                    more: true,
                    past_failures: true,
                    ..Planned::default()
                }))
            };
            run_settle(&r, &plan, &|_, _, ok| {
                settled.lock().unwrap().push(ok.to_vec());
            });
            assert_eq!(*calls.lock().unwrap(), [vec![], vec![0]], "{second}");
            // A planner that fails returned no new batch, so the old positions still hold.
            let want = if second == "error" { vec![0] } else { vec![] };
            assert_eq!(*settled.lock().unwrap(), [want], "{second}");
            let j = r.store.job(&job.id).unwrap();
            assert_eq!(j.state, JobState::Failed, "{second}: {:?}", j.error);
        }
    }

    #[test]
    fn known_bad_counts_every_batch_of_a_run() {
        let r = Rig::new(1000, 0);
        let job = r.job();
        let set_dir = r.mnt().join("set");
        std::fs::create_dir_all(&set_dir).unwrap();
        r.srv.set(|b| {
            b.replies.insert("gone".into(), (404, String::new()));
        });
        let run = |batches: &[&str]| {
            let n = Mutex::new(0);
            let plan = |_: &Job, root: &Path, _: &[usize], _: &Stop<'_>| {
                let mut n = n.lock().unwrap();
                let name = batches[*n];
                *n += 1;
                let mut f = named(&r, root, name);
                if name.starts_with("wrong") {
                    f.expect = Expect::Sha256([0; 32]);
                }
                Ok(Work::Fetch(Planned {
                    fetches: vec![f],
                    more: *n < batches.len(),
                    past_failures: true,
                    bad: Some(Bad {
                        set_dir: set_dir.clone(),
                        known: HashSet::new(),
                    }),
                    ..Planned::default()
                }))
            };
            run_plan(&r, &plan);
            let j = r.store.job(&job.id).unwrap();
            assert_eq!(j.state, JobState::Failed, "{batches:?}: {:?}", j.error);
            let mut names: Vec<String> = j
                .reported
                .iter()
                .map(|u| u.rsplit('/').next().unwrap().to_string())
                .collect();
            names.sort();
            (j.known_bad, names.join(" "))
        };
        let both = "wrong1 wrong2".to_string();
        assert_eq!(run(&["wrong1", "wrong2"]), (false, both.clone()));
        assert_eq!(run(&["wrong1", "wrong2"]), (true, both.clone()));
        assert_eq!(run(&["wrong1", "wrong2", "good"]), (true, both.clone()));
        // The new failure is news wherever it comes in the run.
        assert_eq!(run(&["gone", "wrong1", "wrong2"]), (false, both.clone()));
        assert_eq!(run(&["wrong1", "wrong2", "gone"]), (false, both));
    }

    #[test]
    fn only_failures_of_single_files_are_no_outage() {
        let fetches: Vec<Fetch> = ["https://a.org/1", "https://a.org/2", "https://b.org/3"]
            .into_iter()
            .map(|url| Fetch {
                url: url.into(),
                dest: PathBuf::new(),
                size: None,
                limit: u64::MAX,
                expect: Expect::None,
                reuse: Vec::new(),
            })
            .collect();
        let end = |p: &Pool, i: usize, r: Result<(), Fail>| {
            {
                let mut st = p.lock();
                st.running += 1;
                *st.active.entry(p.hosts[i].clone()).or_default() += 1;
            }
            p.finish(i, r, &|| true);
            // Instants of one test step must not tie.
            std::thread::sleep(Duration::from_millis(2));
        };
        let retry = || {
            Err(Fail::Retry {
                msg: "HTTP 500".into(),
                after: None,
                progressed: false,
            })
        };
        let disk = |k: ErrorKind| Err(Fail::Disk(k.into()));
        let outage = |steps: &dyn Fn(&Pool)| {
            let p = Pool::new(&fetches, &[]);
            steps(&p);
            p.lock().outage()
        };

        assert!(!outage(&|p| end(
            p,
            0,
            Err(Fail::Permanent("HTTP 404".into()))
        )));
        assert!(!outage(&|p| end(p, 0, retry())), "tries are left");
        assert!(outage(&|p| (0..TRIES).for_each(|_| end(p, 0, retry()))));
        assert!(
            outage(&|p| {
                end(p, 1, Ok(()));
                (0..TRIES).for_each(|_| end(p, 0, retry()));
                end(p, 2, Ok(()));
            }),
            "a host that died later, and another that did not"
        );
        assert!(
            !outage(&|p| {
                end(p, 0, retry());
                end(p, 1, Ok(()));
                (1..TRIES).for_each(|_| end(p, 0, retry()));
            }),
            "the host served another file meanwhile"
        );
        assert!(outage(&|p| {
            end(p, 0, disk(ErrorKind::PermissionDenied));
            end(p, 1, Ok(()));
            (1..TRIES).for_each(|_| end(p, 0, disk(ErrorKind::PermissionDenied)));
        }));
        assert!(outage(&|p| {
            end(p, 0, disk(ErrorKind::StorageFull));
            assert!(p.next().is_none(), "a full disk stops the batch at once");
            assert_eq!(p.lock().failed.len(), 1);
        }));
    }

    #[test]
    #[ignore = "waits out the real backoff of six tries, about two and a half minutes"]
    fn a_dead_host_ends_the_run_and_keeps_what_was_reported() {
        let r = Rig::new(1000, 0);
        let mut job = r.job();
        job.reported = vec!["https://a.org/later".into()];
        r.store.save(&mut job).unwrap();
        let calls = Mutex::new(0);
        run_plan(&r, &|_, root, _, _| {
            *calls.lock().unwrap() += 1;
            Ok(Work::Fetch(Planned {
                fetches: vec![Fetch {
                    // Nothing listens there: refused at once, every time.
                    url: "http://127.0.0.1:1/f".into(),
                    ..r.fetch(root)
                }],
                more: true,
                past_failures: true,
                ..Planned::default()
            }))
        });
        let j = r.store.job(&job.id).unwrap();
        assert_eq!((j.state, j.known_bad), (JobState::Failed, false));
        assert_eq!(*calls.lock().unwrap(), 1, "no second batch");
        assert_eq!(j.reported, ["https://a.org/later"]);
        let log = super::super::log::read(&r.store.log_dir(), &job.id).unwrap();
        assert!(log.contains("stopping: the host"), "{log}");
    }

    #[test]
    fn what_settle_refused_is_in_the_job_log() {
        let r = Rig::new(1000, 0);
        r.srv.set(|b| {
            b.replies.insert("bad".into(), (404, String::new()));
        });
        for name in ["good", "bad"] {
            let job = r.job();
            run_settle(
                &r,
                &|_, root, _, _| Ok(vec![named(&r, root, name)].into()),
                &|job, _, _| {
                    let was = job.error.take().map_or_else(String::new, |e| e + "; ");
                    job.state = JobState::Failed;
                    job.error = Some(format!("{was}bad signature\nTOFU mismatch"));
                },
            );
            let log = super::super::log::read(&r.store.log_dir(), &job.id).unwrap();
            let lines: Vec<&str> = log.lines().collect();
            assert_eq!(lines[0], "start");
            let tail = ["bad signature", "TOFU mismatch", "end failed"];
            assert_eq!(lines[lines.len() - 3..], tail, "{log}");
            assert_eq!(log.matches("HTTP 404").count(), usize::from(name == "bad"));
            r.store.remove(&job.id).unwrap();
        }
    }

    #[test]
    fn a_closure_job_ends_done_or_failed() {
        let r = Rig::new(1000, 0);
        let job = r.job();
        run_plan(&r, &|_, _, _, _| {
            Ok(Work::Run(Box::new(|_, done| {
                done.store(77, Ordering::Relaxed);
                Ok(())
            })))
        });
        let j = r.store.job(&job.id).unwrap();
        assert_eq!((j.state, j.progress.bytes_done), (JobState::Done, 77));

        let job = r.job();
        run_plan(&r, &|_, _, _, _| {
            Ok(Work::Run(Box::new(|_, _| Err(anyhow!("git said no")))))
        });
        let j = r.store.job(&job.id).unwrap();
        assert_eq!(j.state, JobState::Failed);
        assert_eq!(j.error.as_deref(), Some("git said no"));
    }

    #[test]
    fn a_closure_job_stops_on_cancel_and_pause() {
        for cancel in [true, false] {
            let r = Rig::new(1000, 0);
            let job = r.job();
            let plan = |_: &Job, _: &Path, _: &[usize], _: &Stop<'_>| {
                Ok(Work::Run(Box::new(
                    |stop: &AtomicBool, _: &Arc<AtomicU64>| {
                        while !stop.load(Ordering::Relaxed) {
                            std::thread::sleep(Duration::from_millis(20));
                        }
                        Err(anyhow!("stopped"))
                    },
                )))
            };
            std::thread::scope(|s| {
                s.spawn(|| {
                    std::thread::sleep(Duration::from_millis(300));
                    r.store
                        .edit_control(Some(&job.id), |c| {
                            c.cancel = cancel;
                            c.pause = !cancel;
                        })
                        .unwrap();
                });
                run_plan(&r, &plan);
            });
            let want = if cancel {
                JobState::Canceled
            } else {
                JobState::Paused
            };
            assert_eq!(r.store.job(&job.id).unwrap().state, want, "cancel={cancel}");
        }
    }

    #[test]
    fn the_limit_hook_runs_every_second_of_a_job() {
        use std::sync::atomic::AtomicUsize;
        for closure in [false, true] {
            let r = Rig::new(3 * CP, CP);
            let job = r.job();
            let calls = AtomicUsize::new(0);
            let plan = |_: &Job, root: &Path, _: &[usize], _: &Stop<'_>| {
                if closure {
                    Ok(Work::Run(Box::new(|_, _| {
                        std::thread::sleep(Duration::from_millis(3200));
                        Ok(())
                    })))
                } else {
                    Ok(vec![r.fetch(root)].into())
                }
            };
            Worker {
                store: &r.store,
                dl: &r.dl,
                plan: &plan,
                settle: &|_, _, _| {},
                drive: &*r.drive,
                limit: &|| {
                    if matches!(
                        r.store.job(&job.id).unwrap().state,
                        JobState::Running { .. }
                    ) {
                        calls.fetch_add(1, Ordering::Relaxed);
                    }
                },
                patience: PATIENCE,
            }
            .run(Pass::FRESH)
            .unwrap();
            assert_eq!(r.store.job(&job.id).unwrap().state, JobState::Done);
            assert!(calls.load(Ordering::Relaxed) >= 2, "closure {closure}");
        }
    }

    #[test]
    fn a_closure_job_with_the_drive_gone_blocks_without_an_attempt() {
        let r = Rig::new(1000, 0);
        let job = r.job();
        let gone = r.tmp.path().join("gone");
        run_plan(&r, &|_, _, _, _| {
            Ok(Work::Run(Box::new(|_, _| {
                std::fs::rename(r.mnt(), &gone).unwrap();
                Err(anyhow!("write failed"))
            })))
        });
        let j = r.store.job(&job.id).unwrap();
        assert_eq!(
            (j.state, j.attempts),
            (JobState::Blocked(BlockReason::DriveAbsent), 0)
        );
    }

    #[test]
    fn a_halt_between_batches_stops_without_planning_again() {
        for cancel in [true, false] {
            let r = Rig::new(1000, 0);
            let job = r.job();
            let calls = Mutex::new(0);
            let plan = |_: &Job, root: &Path, _: &[usize], _: &Stop<'_>| {
                *calls.lock().unwrap() += 1;
                r.store
                    .edit_control(Some(&job.id), |c| {
                        c.cancel = cancel;
                        c.pause = !cancel;
                    })
                    .unwrap();
                Ok(Work::Fetch(Planned {
                    fetches: vec![r.fetch(root)],
                    more: true,
                    ..Planned::default()
                }))
            };
            run_plan(&r, &plan);
            let want = if cancel {
                JobState::Canceled
            } else {
                JobState::Paused
            };
            assert_eq!(r.store.job(&job.id).unwrap().state, want, "cancel={cancel}");
            assert_eq!(*calls.lock().unwrap(), 1, "cancel={cancel}");
        }
    }

    #[test]
    fn a_drive_gone_between_batches_blocks_without_an_attempt() {
        let r = Rig::new(1000, 0);
        let job = r.job();
        let gone = r.tmp.path().join("gone");
        let calls = Mutex::new(0);
        run_plan(&r, &|_, root, _, _| {
            let mut n = calls.lock().unwrap();
            *n += 1;
            if *n == 2 {
                std::fs::rename(r.mnt(), &gone).unwrap();
                return Err(anyhow!("read failed"));
            }
            Ok(Work::Fetch(Planned {
                fetches: vec![r.fetch(root)],
                more: true,
                ..Planned::default()
            }))
        });
        let j = r.store.job(&job.id).unwrap();
        assert_eq!(
            (j.state, j.attempts),
            (JobState::Blocked(BlockReason::DriveAbsent), 0)
        );
    }

    #[test]
    fn a_running_closure_job_is_not_outranked() {
        let r = Rig::new(1000, 0);
        let job = r.job();
        let mut urgent = r.job();
        urgent.priority = 0;
        urgent.state = JobState::Paused;
        r.store.save(&mut urgent).unwrap();
        let plan = |j: &Job, _: &Path, _: &[usize], _: &Stop<'_>| {
            let first = j.id == job.id;
            let (store, urgent_id) = (&r.store, urgent.id.clone());
            Ok(Work::Run(Box::new(
                move |_: &AtomicBool, _: &Arc<AtomicU64>| {
                    if first {
                        store
                            .edit_control(Some(&urgent_id), |c| c.pause = false)
                            .unwrap();
                        std::thread::sleep(Duration::from_millis(2500));
                    }
                    Ok(())
                },
            )))
        };
        run_plan(&r, &plan);
        let j = r.store.job(&job.id).unwrap();
        assert_eq!((j.state, j.attempts), (JobState::Done, 1));
        assert_eq!(r.store.job(&urgent.id).unwrap().state, JobState::Done);
    }

    #[test]
    fn a_planner_stopped_mid_plan_ends_as_the_controls_say() {
        // Outranked while planning: back in the queue without an attempt, behind the job that
        // outranked it, which runs first. Once on the first plan, once on a re-plan.
        for replan in [false, true] {
            let r = Rig::new(1000, 0);
            let job = r.job();
            let calls = Mutex::new(Vec::new());
            let plan = |j: &Job, root: &Path, _: &[usize], stop: &Stop<'_>| {
                let n = {
                    let mut c = calls.lock().unwrap();
                    c.push(j.id.clone());
                    c.len()
                };
                if replan && n == 1 {
                    return Ok(Work::Fetch(Planned {
                        fetches: vec![r.fetch(root)],
                        more: true,
                        ..Planned::default()
                    }));
                }
                if n == 1 + usize::from(replan) {
                    assert!(!stop());
                    let mut urgent = r.job();
                    urgent.priority = 0;
                    r.store.save(&mut urgent).unwrap();
                    assert!(stop());
                    return Err(Stopped.into());
                }
                Ok(Vec::new().into())
            };
            run_plan(&r, &plan);
            let calls = calls.into_inner().unwrap();
            assert_eq!(calls.len(), 3 + usize::from(replan), "{calls:?}");
            assert_ne!(calls[calls.len() - 2], job.id, "the urgent job went first");
            let j = r.store.job(&job.id).unwrap();
            assert_eq!(
                (j.state, j.attempts),
                (JobState::Done, 1),
                "replan {replan}"
            );
        }

        // Paused or canceled while planning.
        for (halt, want) in [
            (Halt::Pause, JobState::Paused),
            (Halt::Cancel, JobState::Canceled),
        ] {
            let r = Rig::new(1000, 0);
            let job = r.job();
            let plan = |j: &Job, _: &Path, _: &[usize], stop: &Stop<'_>| {
                r.store
                    .edit_control(Some(&j.id), |c| match halt {
                        Halt::Pause => c.pause = true,
                        Halt::Cancel | Halt::Yield => c.cancel = true,
                    })
                    .unwrap();
                if stop() {
                    Err(Stopped.into())
                } else {
                    Ok(Vec::new().into())
                }
            };
            run_plan(&r, &plan);
            let j = r.store.job(&job.id).unwrap();
            assert_eq!((j.state, j.attempts, j.error), (want, 0, None));
        }
    }

    #[test]
    fn a_paused_closure_job_runs_to_done_once_resumed() {
        let r = Rig::new(1000, 0);
        let job = r.job();
        let runs = Mutex::new(0);
        let plan = |_: &Job, _: &Path, _: &[usize], _: &Stop<'_>| {
            let first = {
                let mut n = runs.lock().unwrap();
                *n += 1;
                *n == 1
            };
            Ok(Work::Run(Box::new(
                move |stop: &AtomicBool, _: &Arc<AtomicU64>| {
                    if !first {
                        return Ok(());
                    }
                    while !stop.load(Ordering::Relaxed) {
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    Err(anyhow!("stopped"))
                },
            )))
        };
        std::thread::scope(|s| {
            s.spawn(|| {
                std::thread::sleep(Duration::from_millis(300));
                r.store
                    .edit_control(Some(&job.id), |c| c.pause = true)
                    .unwrap();
            });
            run_plan(&r, &plan);
        });
        assert_eq!(r.store.job(&job.id).unwrap().state, JobState::Paused);
        r.store
            .edit_control(Some(&job.id), |c| c.pause = false)
            .unwrap();
        run_plan(&r, &plan);
        let j = r.store.job(&job.id).unwrap();
        assert_eq!(j.state, JobState::Done, "{:?}", j.error);
        assert_eq!(*runs.lock().unwrap(), 2);
    }
}
