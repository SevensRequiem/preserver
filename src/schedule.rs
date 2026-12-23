//! `[schedule]` in config.toml: when the daemon queues the GitHub, local-folder and public jobs,
//! and `[verify]`, when it reads the next quarter of the archive back.
//! A missed occurrence (machine off) fires once when the daemon next looks, like systemd's
//! `Persistent=true`, from the `last_run` the status files already keep.

use crate::catalog::Catalog;
use crate::config::{Config, DAYS};
use crate::paths::Paths;
use crate::queue::{BlockReason, Job, JobKind, JobState, Lane, Store};
use crate::status::Status;
use crate::{platform, public};
use anyhow::{Context, Result, bail};
use jiff::civil::{Date, Time, Weekday};
use jiff::{SignedDuration, Span, Timestamp, Zoned};
use serde::Deserialize;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub(crate) enum Schedule {
    /// Seconds since the last run.
    Every(u64),
    /// Daily at this local time.
    Daily(Time),
    /// Once a week, on this day at this local time.
    Weekly(Weekday, Time),
}

impl Schedule {
    /// The time between two runs in whole days, rounded down.
    pub(crate) fn period_days(self) -> i32 {
        match self {
            Self::Every(secs) => i32::try_from(secs / 86_400).unwrap_or(i32::MAX),
            Self::Daily(_) => 1,
            Self::Weekly(..) => 7,
        }
    }
}

/// `H:MM:SS`, at least one second; hours are unbounded.
pub(crate) fn parse_interval(s: &str) -> Result<u64> {
    let parts: Vec<&str> = s.split(':').collect();
    let parsed = match parts.as_slice() {
        [h, m, sec] if m.len() == 2 && sec.len() == 2 => num(h).zip(num(m)).zip(num(sec)),
        _ => None,
    };
    let Some(((h, m), sec)) = parsed.filter(|((_, m), sec)| *m < 60 && *sec < 60) else {
        bail!("bad interval {s:?}: give hh:mm:ss, like 24:00:00");
    };
    let total = h
        .checked_mul(3600)
        .and_then(|t| t.checked_add(m * 60 + sec))
        .filter(|t| *t > 0);
    total.with_context(|| format!("bad interval {s:?}: give hh:mm:ss, like 24:00:00"))
}

fn num(p: &str) -> Option<u64> {
    (!p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        .then(|| p.parse().ok())
        .flatten()
}

pub(crate) fn show_interval(secs: u64) -> String {
    format!("{}:{:02}:{:02}", secs / 3600, secs / 60 % 60, secs % 60)
}

/// `H:MM` or `HH:MM`, 00:00 to 23:59.
pub(crate) fn parse_clock(s: &str) -> Option<Time> {
    s.split_once(':')
        .filter(|(h, m)| (1..=2).contains(&h.len()) && m.len() == 2)
        .and_then(|(h, m)| num(h).zip(num(m)))
        .filter(|(h, m)| *h < 24 && *m < 60)
        .and_then(|(h, m)| Time::new(i8::try_from(h).ok()?, i8::try_from(m).ok()?, 0, 0).ok())
}

impl std::str::FromStr for Schedule {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        if s.matches(':').count() == 2 {
            return parse_interval(s).map(Self::Every);
        }
        let parsed = match s.split_once(' ') {
            Some((day, at)) => parse_day(day)
                .zip(parse_clock(at.trim_start()))
                .map(|(day, at)| Self::Weekly(day, at)),
            None => parse_clock(s).map(Self::Daily),
        };
        parsed.with_context(|| {
            format!(
                "bad schedule {s:?}: give H:MM:SS for an interval since the last run (24:00:00), \
                 HH:MM for a time of day (01:30) or a day and HH:MM for once a week (sun 12:30; \
                 mon tue wed thu fri sat sun)"
            )
        })
    }
}

/// `mon` to `sun`, in any case.
fn parse_day(s: &str) -> Option<Weekday> {
    let i = DAYS.iter().position(|d| d.eq_ignore_ascii_case(s))?;
    Weekday::from_monday_zero_offset(i8::try_from(i).ok()?).ok()
}

/// 0 for Monday to 6 for Sunday, as `DAYS` is ordered.
fn day_index(d: Weekday) -> usize {
    usize::from(d.to_monday_zero_offset().unsigned_abs())
}

/// The day as config.toml spells it.
#[cfg_attr(
    not(feature = "gui"),
    expect(dead_code, reason = "only the Settings page writes a day")
)]
pub(crate) fn day_name(d: Weekday) -> &'static str {
    DAYS[day_index(d)]
}

/// The day as a person reads it: `Sundays`.
pub(crate) fn day_plural(d: Weekday) -> &'static str {
    [
        "Mondays",
        "Tuesdays",
        "Wednesdays",
        "Thursdays",
        "Fridays",
        "Saturdays",
        "Sundays",
    ][day_index(d)]
}

impl TryFrom<String> for Schedule {
    type Error = anyhow::Error;

    fn try_from(s: String) -> Result<Self> {
        s.parse()
    }
}

impl std::fmt::Display for Schedule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Every(secs) => write!(f, "every {}", show_interval(*secs)),
            Self::Daily(t) => write!(f, "daily at {}", t.strftime("%H:%M")),
            Self::Weekly(d, t) => write!(f, "{} at {}", day_plural(*d), t.strftime("%H:%M")),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Act {
    Create,
    Retry(String),
}

/// The latest time `at` came round on `first` or `step` days before it. `first` may still be to
/// come: later today, or on a date the zone skipped, which resolves to the day after.
fn latest(now: &Zoned, at: Time, first: Option<Date>, step: i64) -> Timestamp {
    let earlier = first.and_then(|d| d.checked_sub(Span::new().days(step)).ok());
    [first, earlier]
        .into_iter()
        .flatten()
        .filter_map(|d| d.to_datetime(at).to_zoned(now.time_zone().clone()).ok())
        .map(|z| z.timestamp())
        .find(|t| *t <= now.timestamp())
        .unwrap_or(Timestamp::MIN)
}

/// What a schedule owes at `now`. `pending` is the kind's unfinished job, `last_run` when a
/// run of it last started (manual runs included, so a run after 01:30 covers the 01:30
/// occurrence). A waiting job gets nothing: drive events or the person handle those. A failed
/// or untouched one gets one retry per occurrence, so a key prompt is never repeated in a loop.
pub(crate) fn due(
    s: &Schedule,
    pending: Option<&Job>,
    last_run: Option<Timestamp>,
    now: &Zoned,
) -> Option<Act> {
    // True when `t` is before the latest occurrence.
    let before = |t: Timestamp| match *s {
        // A `t` in the future (the clock went back) has not elapsed.
        Schedule::Every(interval) => {
            u64::try_from(now.timestamp().as_second() - t.as_second()).is_ok_and(|d| d >= interval)
        }
        Schedule::Daily(at) => t < latest(now, at, Some(now.date()), 1),
        Schedule::Weekly(day, at) => {
            // `nth_weekday(-1)` leaves the date itself out, so today counts from tomorrow.
            let first = now.date().tomorrow().and_then(|d| d.nth_weekday(-1, day));
            t < latest(now, at, first.ok(), 7)
        }
    };
    match pending {
        None => last_run.is_none_or(before).then_some(Act::Create),
        Some(j)
            if matches!(
                j.state,
                JobState::Failed | JobState::Blocked(BlockReason::NeedsTouch)
            ) && before(j.updated) =>
        {
            Some(Act::Retry(j.id.clone()))
        }
        Some(_) => None,
    }
}

/// `status/schedule.json`: per schedule, a run whose time is `far` in the future, and when this
/// clock first saw it. The clock was set back since that run, so its own time would
/// hold the schedule until the calendar catches up, a year for a year. It counts as made when it
/// was first seen instead. That is kept beside the status files, not written over them: a
/// machine that starts in the past and sets its clock a minute later has its real times back.
type Ahead = BTreeMap<String, (Timestamp, Timestamp)>;

/// Up to a day ahead, a week for a weekly schedule, a run keeps its time: one just after 12:30 on
/// a clock then set to 12:29 covers the 12:30 to come, and nothing runs twice. An interval counts
/// from the run, so a time ahead is waited out on top of it, and a day of that is enough.
fn far(s: &Schedule, t: Timestamp, now: Timestamp) -> bool {
    let days = match s {
        Schedule::Weekly(..) => 7,
        Schedule::Daily(_) | Schedule::Every(_) => 1,
    };
    t.duration_since(now) > SignedDuration::from_hours(24 * days)
}

/// The time `t` counts for.
fn seen(
    ahead: &mut Ahead,
    name: &str,
    s: &Schedule,
    t: Option<Timestamp>,
    now: Timestamp,
) -> Option<Timestamp> {
    let Some(far) = t.filter(|t| far(s, *t, now)) else {
        ahead.remove(name);
        return t;
    };
    match ahead.get(name) {
        Some(&(run, first)) if run == far && first <= now => Some(first),
        _ => {
            ahead.insert(name.to_string(), (far, now));
            Some(now)
        }
    }
}

/// The daemon's scheduler, run before every pass next to the copy rules'. `public_queued` is
/// when it last queued the public sets: `status/public.json` only moves once the download lane
/// gets to run, which a paused queue or a long pass can delay past many wake-ups.
pub(crate) fn tick(paths: &Paths, now: &Zoned, public_queued: &mut Option<Timestamp>) {
    if let Err(e) = try_tick(paths, now, public_queued) {
        tracing::warn!("schedule: {e:#}");
    }
}

fn try_tick(paths: &Paths, now: &Zoned, public_queued: &mut Option<Timestamp>) -> Result<()> {
    let file = paths.status_file("schedule");
    let known: Ahead = std::fs::read(&file)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    let mut ahead = known.clone();
    let queued = queue_due(paths, now, public_queued, &mut ahead);
    if ahead != known {
        platform::write_private(&file, &serde_json::to_vec(&ahead)?)
            .with_context(|| file.display().to_string())?;
    }
    queued
}

fn queue_due(
    paths: &Paths,
    now: &Zoned,
    public_queued: &mut Option<Timestamp>,
    ahead: &mut Ahead,
) -> Result<()> {
    let cfg = Config::load(&paths.cfg)?;
    let store = Store::new(paths.queue.clone());
    let jobs = store.jobs()?;
    let unfinished = |j: &&Job| !matches!(j.state, JobState::Done | JobState::Canceled);
    let last = |name: &str| Status::read(&paths.status_file(name)).last_run;

    let timed = [
        (
            cfg.schedule.personal,
            JobKind::Github { transport: None },
            1,
            "github",
        ),
        (
            cfg.schedule.local.filter(|_| !cfg.local.is_empty()),
            JobKind::Local,
            0,
            "local",
        ),
        // After a full run a person asked for, which has priority 0.
        (
            cfg.verify.every,
            JobKind::Verify { full: false },
            1,
            "verify",
        ),
    ];
    for (s, kind, priority, name) in timed {
        let Some(s) = s else { continue };
        // An unfinished full verify covers the weekly quarter, but only on the drive it reads: a
        // former primary's job may wait for that drive for good.
        let same = |j: &&Job| match kind.lane() {
            Lane::Verify => {
                j.kind.lane() == Lane::Verify && j.drive.matches(cfg.primary_uuid.as_str())
            }
            _ => j.kind.same(&kind),
        };
        let pending = jobs.iter().filter(unfinished).find(same);
        let since = pending.map_or_else(|| last(name), |j| Some(j.updated));
        let since = seen(ahead, name, &s, since, now.timestamp());
        let dated = pending.map(|j| Job {
            updated: since.unwrap_or(j.updated),
            ..j.clone()
        });
        match (due(&s, dated.as_ref(), since, now), pending) {
            (Some(Act::Create), _) => {
                let id = store.create(&kind, &cfg.primary_uuid, priority)?.id;
                tracing::info!("schedule: queued {name} as {id}");
            }
            (Some(Act::Retry(_)), Some(j)) if store.retry(j, false)? => {
                tracing::info!("schedule: retrying {name} job {}", j.id);
            }
            _ => {}
        }
    }

    let Some(s) = cfg.schedule.public else {
        return Ok(());
    };
    let ran = seen(ahead, "public", &s, last("public"), now.timestamp());
    // Held in memory only, so what a clock set back left in it goes at once.
    if public_queued.is_some_and(|t| far(&s, t, now.timestamp())) {
        *public_queued = Some(now.timestamp());
    }
    if due(&s, None, ran.max(*public_queued), now) != Some(Act::Create) {
        return Ok(());
    }
    // Every set, also when some have not finished: `enqueue` reuses a set's waiting job and
    // retries a stopped one. A set a person paused stays paused. A former primary's mirror job is
    // not reused, so a paused one says nothing about this drive.
    let paused: Vec<&JobKind> = jobs
        .iter()
        .filter(|j| {
            j.state == JobState::Paused
                && (!matches!(j.kind, JobKind::Mirror { .. })
                    || j.drive.matches(cfg.primary_uuid.as_str()))
        })
        .map(|j| &j.kind)
        .collect();
    let cat = Catalog::embedded()?;
    let sets: Vec<_> = cat.select(&[], false)?.into_iter().collect();
    let ids = public::enqueue_all(&store, &sets, &cfg.primary_uuid, false, &|k| {
        paused.contains(&k)
    })?;
    if !paused.contains(&&JobKind::Kit) {
        public::enqueue_kit(&store, &cfg.primary_uuid, false)?;
    }
    public::enqueue_user_models(&store, &cfg, false)?;
    *public_queued = Some(now.timestamp());
    tracing::info!("schedule: queued {} public sets and the kit", ids.len());
    Ok(())
}

/// The daemon queues the kit once at start: an upgrade restarts it, so a new binary refreshes
/// the kit the same day. A kit job a person paused stays paused.
pub(crate) fn queue_kit(paths: &Paths) -> Result<()> {
    let cfg = Config::load(&paths.cfg)?;
    let store = Store::new(paths.queue.clone());
    let paused = store
        .jobs()?
        .iter()
        .any(|j| j.kind == JobKind::Kit && j.state == JobState::Paused);
    if !paused {
        let id = public::enqueue_kit(&store, &cfg.primary_uuid, false)?;
        tracing::info!("queued the kit as {id}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use jiff::tz::TimeZone;

    #[test]
    fn parse_both_forms() {
        let t = |h, m| Some(Schedule::Daily(Time::new(h, m, 0, 0).unwrap()));
        for (s, want) in [
            ("24:00:00", Some(Schedule::Every(86_400))),
            ("0:00:01", Some(Schedule::Every(1))),
            ("01:30", t(1, 30)),
            ("1:30", t(1, 30)),
            ("23:59", t(23, 59)),
            ("24:00", None),
            ("01:60", None),
            ("0:00:00", None),
            ("1:3", None),
            ("001:30", None),
            ("abc", None),
            ("", None),
        ] {
            assert_eq!(s.parse::<Schedule>().ok(), want, "{s:?}");
        }
        let e = "abc".parse::<Schedule>().unwrap_err().to_string();
        assert!(e.contains("H:MM:SS") && e.contains("HH:MM"), "{e}");
        assert_eq!(Schedule::Every(90).to_string(), "every 0:01:30");
        assert_eq!(t(1, 30).unwrap().to_string(), "daily at 01:30");
    }

    fn at(s: &str) -> Zoned {
        format!("{s}[UTC]").parse().unwrap()
    }

    fn job(state: JobState, updated: &str) -> Job {
        let mut j: Job = serde_json::from_str(
            r#"{"id":"1-2-3","kind":"local","priority":0,"state":"queued","attempts":0,"drive":"0123-ABCD","created":"2026-11-01T00:00:00Z","updated":"2026-11-01T00:00:00Z"}"#,
        )
        .unwrap();
        j.state = state;
        j.updated = updated.parse().unwrap();
        j
    }

    #[test]
    fn when_schedules_come_due() {
        let daily: Schedule = "01:30".parse().unwrap();
        let day: Schedule = "24:00:00".parse().unwrap();
        let ts = |s: &str| Some(s.parse::<Timestamp>().unwrap());
        let now = at("2026-11-14T12:00:00");

        assert_eq!(
            due(&daily, None, None, &now),
            Some(Act::Create),
            "never ran"
        );
        assert_eq!(due(&day, None, None, &now), Some(Act::Create));
        assert_eq!(
            due(&day, None, ts("2026-11-13T12:00:00Z"), &now),
            Some(Act::Create)
        );
        assert_eq!(due(&day, None, ts("2026-11-13T12:00:01Z"), &now), None);
        assert_eq!(
            due(&day, None, ts("2026-11-15T00:00:00Z"), &now),
            None,
            "clock went back"
        );

        let before = at("2026-11-14T01:00:00");
        assert_eq!(
            due(&daily, None, ts("2026-11-13T01:30:00Z"), &before),
            None,
            "yesterday's occurrence ran"
        );
        assert_eq!(
            due(&daily, None, ts("2026-11-13T01:30:00Z"), &now),
            Some(Act::Create),
            "today's is past"
        );
        assert_eq!(
            due(&daily, None, ts("2026-11-10T01:30:00Z"), &now),
            Some(Act::Create),
            "machine was off for days: once"
        );
        assert_eq!(
            due(&daily, None, ts("2026-11-14T09:00:00Z"), &now),
            None,
            "a manual run after 01:30 covers it"
        );

        for (state, why) in [
            (JobState::Queued, "queued"),
            (JobState::Blocked(BlockReason::Unmounted), "unmounted"),
            (JobState::Blocked(BlockReason::DriveAbsent), "absent"),
            (JobState::Paused, "paused"),
        ] {
            let j = job(state, "2026-11-01T00:00:00Z");
            assert_eq!(due(&daily, Some(&j), None, &now), None, "{why}");
        }
        for state in [JobState::Failed, JobState::Blocked(BlockReason::NeedsTouch)] {
            let old = job(state, "2026-11-13T23:00:00Z");
            assert_eq!(
                due(&daily, Some(&old), None, &now),
                Some(Act::Retry("1-2-3".into()))
            );
            let new = job(state, "2026-11-14T02:00:00Z");
            assert_eq!(due(&daily, Some(&new), None, &now), None, "{state}");
            assert_eq!(due(&day, Some(&new), None, &now), None);
        }
    }

    /// A stopped job is asked to retry once per occurrence however often the daemon wakes, and
    /// one stopped public set does not keep the others from being queued.
    #[test]
    fn tick_asks_once_and_queues_every_set() {
        let tmp = crate::testutil::TempDir::new();
        let paths = crate::testutil::paths(tmp.path());
        std::fs::create_dir_all(&paths.cfg).unwrap();
        std::fs::write(
            paths.cfg.join("config.toml"),
            "owners = [\"a\"]\nprimary_uuid = \"0123-ABCD\"\n[schedule]\npersonal = \"01:30\"\npublic = \"03:00\"\n",
        )
        .unwrap();
        let store = Store::new(paths.queue.clone());
        let cat = Catalog::embedded().unwrap();
        let names: Vec<String> = cat
            .select(&[], false)
            .unwrap()
            .iter()
            .map(|s| s.name.clone())
            .collect();
        assert!(names.len() >= 3);
        let drive: crate::config::DriveId = "0123-ABCD".parse().unwrap();
        let mut stopped = Vec::new();
        for (kind, state) in [
            (
                JobKind::Github { transport: None },
                JobState::Blocked(BlockReason::NeedsTouch),
            ),
            (
                JobKind::Set {
                    set: names[0].clone(),
                },
                JobState::Failed,
            ),
            (
                JobKind::Set {
                    set: names[1].clone(),
                },
                JobState::Paused,
            ),
        ] {
            let mut j = store.create(&kind, &drive, 0).unwrap();
            j.state = state;
            j.updated = "2026-11-13T23:00:00Z".parse().unwrap();
            let file = paths.queue.join(format!("{}.json", j.id));
            std::fs::write(file, serde_json::to_vec(&j).unwrap()).unwrap();
            stopped.push(j.id);
        }

        let now = at("2026-11-14T12:00:00");
        let mut queued = None;
        for _ in 0..3 {
            try_tick(&paths, &now, &mut queued).unwrap();
        }
        let ctl = |id: &str| store.control(Some(id));
        assert_eq!(ctl(&stopped[0]).retry, 1, "the key is asked for once");
        assert_eq!(ctl(&stopped[1]).retry, 1, "the failed set is retried once");
        assert_eq!(
            ctl(&stopped[1]).recheck,
            0,
            "only a person asks for files known bad"
        );
        assert_eq!(ctl(&stopped[2]).retry, 0, "paused stays paused");
        assert_eq!(queued, Some(now.timestamp()));
        let jobs = store.jobs().unwrap();
        for set in cat.select(&[], false).unwrap() {
            let on = |s: &&crate::catalog::Source| s.on();
            let mirrors = set
                .sources
                .iter()
                .filter(on)
                .filter(|s| s.kind().in_place())
                .count();
            let versioned = set.sources.iter().filter(on).any(|s| !s.kind().in_place());
            let want = mirrors + usize::from(versioned || mirrors == 0);
            let n = jobs
                .iter()
                .filter(|j| {
                    matches!(&j.kind, JobKind::Set { set: n } | JobKind::Mirror { set: n, .. } if *n == set.name)
                })
                .count();
            assert_eq!(n, want, "{}", set.name);
        }
        let kits: Vec<_> = jobs.iter().filter(|j| j.kind == JobKind::Kit).collect();
        assert_eq!(kits.len(), 1, "the occurrence queues one kit job");
        assert_eq!(kits[0].state, JobState::Queued);

        // A kit job someone paused stays paused, at the next occurrence and at daemon start.
        let mut kit = kits[0].clone();
        kit.state = JobState::Paused;
        let file = paths.queue.join(format!("{}.json", kit.id));
        std::fs::write(file, serde_json::to_vec(&kit).unwrap()).unwrap();
        try_tick(&paths, &at("2026-11-15T12:00:00"), &mut queued).unwrap();
        queue_kit(&paths).unwrap();
        assert_eq!(ctl(&kit.id).retry, 0);
        assert_eq!(store.job(&kit.id).unwrap().state, JobState::Paused);
        let kits = store.jobs().unwrap();
        assert_eq!(kits.iter().filter(|j| j.kind == JobKind::Kit).count(), 1);
    }

    #[test]
    fn verify_is_queued_without_a_schedule_table_unless_it_is_off() {
        let tmp = crate::testutil::TempDir::new();
        let paths = crate::testutil::paths(tmp.path());
        let store = Store::new(paths.queue.clone());
        std::fs::create_dir_all(&paths.cfg).unwrap();
        let config = |more: &str| {
            let text = format!("owners = [\"a\"]\nprimary_uuid = \"0123-ABCD\"\n{more}");
            std::fs::write(paths.cfg.join("config.toml"), text).unwrap();
        };
        let tick = |now: &str| {
            try_tick(&paths, &at(now), &mut None).unwrap();
            store.jobs().unwrap()
        };
        config("[verify]\nevery = \"off\"\n");
        assert_eq!(tick("2026-11-14T12:00:00").len(), 0);
        config("");
        tick("2026-11-14T12:00:00");
        let jobs = tick("2026-11-14T12:00:30");
        assert_eq!(jobs.len(), 1, "one job, nothing else");
        assert_eq!(jobs[0].kind, JobKind::Verify { full: false });

        // Paused stays paused, and nothing is queued beside it.
        let mut j = jobs[0].clone();
        j.state = JobState::Paused;
        store.save(&mut j).unwrap();
        let jobs = tick("2027-11-14T12:00:00");
        assert_eq!((jobs.len(), jobs[0].state), (1, JobState::Paused));
        assert_eq!(store.control(Some(&j.id)).retry, 0);
        store.remove(&j.id).unwrap();

        // An unfinished full run covers the occurrence; any run counts as the last.
        let full = JobKind::Verify { full: true };
        let j = store
            .create(&full, &"0123-ABCD".parse().unwrap(), 0)
            .unwrap();
        assert_eq!(tick("2026-11-14T12:00:00").len(), 1);
        store.remove(&j.id).unwrap();
        let ran = Status {
            last_run: Some("2026-11-14T12:00:00Z".parse().unwrap()),
            ..Status::default()
        };
        ran.write(&paths.status_file("verify")).unwrap();
        assert_eq!(tick("2026-11-21T11:59:59").len(), 0);
        assert_eq!(tick("2026-11-21T12:00:00").len(), 1, "a week later");
    }

    #[test]
    fn a_verify_job_of_a_former_primary_does_not_hold_up_the_new_one() {
        let absent = JobState::Blocked(BlockReason::DriveAbsent);
        for (full, state) in [
            (false, absent),
            (false, JobState::Queued),
            (true, JobState::Queued),
            (true, JobState::Failed),
        ] {
            let tmp = crate::testutil::TempDir::new();
            let paths = crate::testutil::paths(tmp.path());
            let store = Store::new(paths.queue.clone());
            std::fs::create_dir_all(&paths.cfg).unwrap();
            let primary = |id: &str| {
                let text = format!("owners = [\"a\"]\nprimary_uuid = \"{id}\"\n");
                std::fs::write(paths.cfg.join("config.toml"), text).unwrap();
            };
            let tick = || {
                try_tick(&paths, &at("2027-11-14T12:00:00"), &mut None).unwrap();
                store.jobs().unwrap()
            };
            let old = "0123-ABCD".parse().unwrap();
            let mut j = store.create(&JobKind::Verify { full }, &old, 0).unwrap();
            j.state = state;
            store.save(&mut j).unwrap();
            primary("0123abcd");
            assert_eq!(tick().len(), 1, "the same drive, spelled another way");

            primary("4567-CDEF");
            let retries = store.control(Some(&j.id)).retry;
            tick();
            let jobs = tick();
            assert_eq!(
                jobs.len(),
                2,
                "full {full}, {state}: one for the new primary"
            );
            let new = jobs.iter().find(|n| n.id != j.id).unwrap();
            assert_eq!(new.kind, JobKind::Verify { full: false });
            assert_eq!(new.drive.as_str(), "4567-CDEF");
            assert_eq!(store.control(Some(&j.id)).retry, retries);
        }
    }

    #[test]
    fn daemon_start_queues_one_kit_job() {
        let tmp = crate::testutil::TempDir::new();
        let paths = crate::testutil::paths(tmp.path());
        std::fs::create_dir_all(&paths.cfg).unwrap();
        std::fs::write(
            paths.cfg.join("config.toml"),
            "owners = [\"a\"]\nprimary_uuid = \"0123-ABCD\"\n",
        )
        .unwrap();
        queue_kit(&paths).unwrap();
        queue_kit(&paths).unwrap();
        let jobs = Store::new(paths.queue.clone()).jobs().unwrap();
        assert_eq!(jobs.len(), 1);
        assert_eq!(
            (&jobs[0].kind, jobs[0].state),
            (&JobKind::Kit, JobState::Queued)
        );
    }

    #[test]
    fn parse_the_weekday_form() {
        let t = |d, h, m| Some(Schedule::Weekly(d, Time::new(h, m, 0, 0).unwrap()));
        for (s, want) in [
            ("sun 12:30", t(Weekday::Sunday, 12, 30)),
            ("Mon 9:05", t(Weekday::Monday, 9, 5)),
            ("SAT  00:00", t(Weekday::Saturday, 0, 0)),
            ("sunday 12:30", None),
            ("so 12:30", None),
            ("sun", None),
            ("sun ", None),
            ("sun 24:00", None),
            ("sun 12:30:00", None),
            ("sun 12:30 x", None),
            ("sun12:30", None),
            ("12:30 sun", None),
            (" 12:30", None),
            ("sun mon 12:30", None),
        ] {
            assert_eq!(s.parse::<Schedule>().ok(), want, "{s:?}");
        }
        for (i, name) in DAYS.iter().enumerate() {
            let Ok(Schedule::Weekly(d, _)) = format!("{name} 12:30").parse() else {
                panic!("{name}");
            };
            assert_eq!(day_index(d), i);
            assert!(day_plural(d).to_lowercase().starts_with(name));
        }
        let s = t(Weekday::Sunday, 12, 30).unwrap();
        assert_eq!(s.to_string(), "Sundays at 12:30");
    }

    /// 2026-11-15 is a Sunday.
    #[test]
    fn a_weekly_schedule_keeps_the_daily_rules() {
        let s: Schedule = "sun 12:30".parse().unwrap();
        let ran = |last: &str, now: &str| {
            due(&s, None, Some(last.parse().unwrap()), &at(now)) == Some(Act::Create)
        };
        assert_eq!(
            due(&s, None, None, &at("2026-11-18T12:00:00")),
            Some(Act::Create),
            "never ran"
        );
        for (last, now, want, why) in [
            (
                "2026-11-08T12:30:05Z",
                "2026-11-15T12:29:59",
                false,
                "not yet",
            ),
            ("2026-11-08T12:30:05Z", "2026-11-15T12:30:00", true, "due"),
            (
                "2026-11-15T12:30:00Z",
                "2026-11-15T12:30:01",
                false,
                "just ran",
            ),
            (
                "2026-11-15T12:30:00Z",
                "2026-11-21T23:59:59",
                false,
                "all week",
            ),
            (
                "2026-11-08T12:30:05Z",
                "2026-11-18T09:00:00",
                true,
                "missed, caught up on Wednesday",
            ),
            (
                "2026-10-01T00:00:00Z",
                "2026-11-18T09:00:00",
                true,
                "missed for weeks",
            ),
            (
                "2026-11-18T09:00:05Z",
                "2026-11-22T12:29:00",
                false,
                "once for those weeks",
            ),
            (
                "2026-11-18T09:00:05Z",
                "2026-11-22T12:30:00",
                true,
                "and Sunday as ever",
            ),
            (
                "2026-11-15T12:00:00Z",
                "2026-11-15T12:30:00",
                true,
                "by hand, before the time",
            ),
            (
                "2026-11-15T12:30:05Z",
                "2026-11-15T12:29:55",
                false,
                "the clock went back a little",
            ),
        ] {
            assert_eq!(ran(last, now), want, "{why}");
        }
        for state in [JobState::Failed, JobState::Blocked(BlockReason::NeedsTouch)] {
            let j = job(state, "2026-11-15T12:32:00Z");
            for now in ["2026-11-15T12:33:00", "2026-11-22T12:29:59"] {
                assert_eq!(due(&s, Some(&j), None, &at(now)), None, "{state} {now}");
            }
            assert_eq!(
                due(&s, Some(&j), None, &at("2026-11-22T12:30:00")),
                Some(Act::Retry("1-2-3".into()))
            );
        }
    }

    /// Every ten minutes over both changes of the clock: one run per week, on the day.
    #[test]
    fn clock_changes_neither_skip_nor_double_a_week() {
        let civil = |s: &str, tz: &TimeZone| {
            let t: jiff::civil::DateTime = s.parse().unwrap();
            t.to_zoned(tz.clone()).unwrap()
        };
        for zone in [
            "EST5EDT,M3.2.0,M11.1.0",
            // The clock goes back over midnight, into the day before.
            "EST5EDT,M3.2.0/0,M11.1.0/0:01",
        ] {
            let tz = TimeZone::posix(zone).unwrap();
            for text in [
                "sun 00:00",
                "sun 01:30",
                "sun 02:30",
                "sun 12:30",
                "sat 23:30",
            ] {
                let s: Schedule = text.parse().unwrap();
                for start in ["2026-02-18T12:00", "2026-10-14T12:00"] {
                    let mut now = civil(start, &tz);
                    let mut last = Some(now.timestamp());
                    let mut fired = Vec::new();
                    for _ in 0..(6 * 24 * 7 * 5) {
                        now = now.checked_add(SignedDuration::from_mins(10)).unwrap();
                        if due(&s, None, last, &now) == Some(Act::Create) {
                            fired.push(now.date());
                            last = Some(now.timestamp());
                        }
                    }
                    let Schedule::Weekly(day, _) = s else {
                        panic!("{text}");
                    };
                    assert_eq!(fired.len(), 5, "{zone} {text}: {fired:?}");
                    assert!(fired.iter().all(|d| d.weekday() == day), "{fired:?}");
                    let weeks = fired.windows(2).all(|w| (w[1] - w[0]).get_days() == 7);
                    assert!(weeks, "{zone} {text}: {fired:?}");
                }
            }
        }
    }

    /// A run made on a clock that was then set back by months neither holds the schedule until
    /// the calendar catches up nor is made again at once.
    #[test]
    fn a_clock_set_back_does_not_hold_a_weekly_schedule() {
        let tmp = crate::testutil::TempDir::new();
        let paths = crate::testutil::paths(tmp.path());
        std::fs::create_dir_all(&paths.cfg).unwrap();
        std::fs::write(
            paths.cfg.join("config.toml"),
            "owners = [\"a\"]\nprimary_uuid = \"0123-ABCD\"\n[schedule]\npersonal = \"sun 12:30\"\n[verify]\nevery = \"off\"\n",
        )
        .unwrap();
        let store = Store::new(paths.queue.clone());
        let ran = |t: &str| {
            Status {
                last_run: Some(t.parse().unwrap()),
                ..Status::default()
            }
            .write(&paths.status_file("github"))
            .unwrap();
        };
        let tick = |now: &str| {
            try_tick(&paths, &at(now), &mut None).unwrap();
            store.jobs().unwrap()
        };
        let noted = || std::fs::read_to_string(paths.status_file("schedule")).unwrap();

        ran("2027-06-06T12:30:05Z");
        for now in [
            "2026-11-12T09:00:00",
            "2026-11-12T09:00:30",
            "2026-11-15T12:29:59",
        ] {
            assert_eq!(tick(now).len(), 0, "{now}: that run still counts");
        }
        // Started in the past, before the clock was set: nothing is due, and nothing after.
        assert_eq!(tick("2000-01-01T00:00:00").len(), 0);
        assert_eq!(tick("2027-06-07T00:00:00").len(), 0, "its own time again");
        assert_eq!(noted(), "{}");

        tick("2026-11-12T09:00:00");
        let mut j = tick("2026-11-15T12:30:00").remove(0);
        assert_eq!(j.kind, JobKind::Github { transport: None });

        // The same for a stopped job, whose time comes from the clock as well.
        j.state = JobState::Blocked(BlockReason::NeedsTouch);
        j.updated = "2027-06-06T12:32:00Z".parse().unwrap();
        let file = paths.queue.join(format!("{}.json", j.id));
        std::fs::write(file, serde_json::to_vec(&j).unwrap()).unwrap();
        let retries = || store.control(Some(&j.id)).retry;
        for (now, want) in [
            ("2026-11-15T12:33:00", 0),
            ("2026-11-22T12:29:59", 0),
            ("2026-11-22T12:30:00", 1),
            ("2026-11-22T12:30:30", 1),
        ] {
            tick(now);
            assert_eq!(retries(), want, "{now}");
        }
    }

    /// The clock was some days fast on what it took for a Sunday: the run covers the real one.
    #[test]
    fn a_clock_set_back_by_days_does_not_double_a_week() {
        let s: Schedule = "sun 12:30".parse().unwrap();
        let ran: Timestamp = "2026-11-15T12:30:05Z".parse().unwrap();
        for back in ["2026-11-13T12:31:00", "2026-11-08T12:31:00"] {
            let mut ahead = Ahead::new();
            let mut asked = |now: &str| {
                let now = at(now);
                let last = seen(&mut ahead, "github", &s, Some(ran), now.timestamp());
                due(&s, None, last, &now)
            };
            assert_eq!(asked(back), None, "{back}");
            assert_eq!(asked("2026-11-15T12:30:00"), None, "{back}: that Sunday");
            assert_eq!(asked("2026-11-22T12:29:59"), None, "{back}");
            assert_eq!(asked("2026-11-22T12:30:00"), Some(Act::Create), "{back}");
        }
    }

    #[test]
    fn a_spring_forward_day_fires_once() {
        let tz = TimeZone::posix("EST5EDT,M3.2.0,M11.1.0").unwrap();
        // 02:30 does not exist on 2026-03-08: it runs at 03:30 EDT.
        let s: Schedule = "02:30".parse().unwrap();
        let mut last = Some(
            "2026-03-07T02:30"
                .parse::<jiff::civil::DateTime>()
                .unwrap()
                .to_zoned(tz.clone())
                .unwrap()
                .timestamp(),
        );
        let mut now = "2026-03-07T12:00"
            .parse::<jiff::civil::DateTime>()
            .unwrap()
            .to_zoned(tz)
            .unwrap();
        let mut fired = Vec::new();
        for _ in 0..(36 * 6) {
            if due(&s, None, last, &now) == Some(Act::Create) {
                fired.push(now.clone());
                last = Some(now.timestamp());
            }
            now = now
                .checked_add(jiff::SignedDuration::from_mins(10))
                .unwrap();
        }
        assert_eq!(fired.len(), 1, "{fired:?}");
        assert_eq!(
            fired[0].strftime("%F %H:%M").to_string(),
            "2026-03-08 03:30"
        );
    }
}
