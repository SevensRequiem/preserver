//! Runs as queue jobs: the lane, the rotation and what is told of it.

use super::*;
use crate::platform::DriveAt;
use crate::queue::{BlockReason, Pass};
use crate::scrub::lane::{Env, record, work};
use crate::status::Status;

const TICK: Pass = Pass::TICK;
const PLUGGED: Pass = Pass {
    retry_failed: false,
    retry_blocked: true,
};

struct Rig {
    fx: Fx,
    store: Store,
    at: RefCell<DriveAt>,
    notes: RefCell<Vec<(String, String)>>,
    /// Every place a run stood at, in order.
    seen: RefCell<Vec<Pos>>,
}

impl Rig {
    fn new() -> Self {
        let fx = Fx::new();
        std::fs::create_dir_all(&fx.paths.cfg).unwrap();
        std::fs::write(
            fx.paths.cfg.join("config.toml"),
            "owners = [\"a\"]\nprimary_uuid = \"0123-ABCD\"\n",
        )
        .unwrap();
        Self {
            store: Store::new(fx.paths.queue.clone()),
            at: RefCell::new(DriveAt::Mounted(fx.paths.mnt.clone())),
            notes: RefCell::new(Vec::new()),
            seen: RefCell::new(Vec::new()),
            fx,
        }
    }

    /// One set of 17 files, a thousand bytes each but for SET.toml.
    fn with_set() -> Self {
        let r = Self::new();
        let names: Vec<String> = (0..16).map(|i| format!("s/{i:02}")).collect();
        let data = [7; 1000];
        let files: Vec<(&str, &[u8])> = names.iter().map(|n| (n.as_str(), &data[..])).collect();
        r.fx.version("public/demo", V1, &files);
        r
    }

    fn job(&self, full: bool) -> String {
        let kind = JobKind::Verify { full };
        let prio = u32::from(!full);
        self.store
            .enqueue(&kind, &self.fx.drive, prio, false)
            .unwrap()
    }

    /// One pass of the lane, as the daemon makes it. `at` is called at every place.
    fn pass_with(&self, pass: Pass, at: &dyn Fn(&Pos)) {
        let start = Timestamp::now();
        let env = Env {
            drive: &|_| self.at.borrow().clone(),
            stop: &|| false,
            say: &|_| {},
            progress: &|p| {
                assert!(p.total > 0);
                let new = self.seen.borrow().last() != Some(p.at);
                if new {
                    self.seen.borrow_mut().push(p.at.clone());
                    at(p.at);
                }
            },
            notify: &|title, body| self.notes.borrow_mut().push((title.into(), body.into())),
        };
        work(&self.fx.paths, &self.store, &env, pass, None).unwrap();
        record(&self.fx.paths, &self.store, &env, start).unwrap();
    }

    fn pass(&self, pass: Pass) {
        self.pass_with(pass, &|_| {});
    }

    /// A pass that stops job `id` at the `n`th place, before it is read.
    fn stopped_at(&self, id: &str, n: usize, cancel: bool) {
        let places = Cell::new(0);
        self.pass_with(TICK, &|_| {
            places.set(places.get() + 1);
            if places.get() == n {
                self.store
                    .edit_control(Some(id), |c| (c.pause, c.cancel) = (!cancel, cancel))
                    .unwrap();
                // The lane looks at its controls once a second.
                std::thread::sleep(Duration::from_millis(1100));
            }
        });
    }

    fn state(&self, id: &str) -> JobState {
        self.store.job(id).unwrap().state
    }

    fn resume(&self, id: &str) {
        self.store
            .edit_control(Some(id), |c| c.pause = false)
            .unwrap();
    }

    fn status(&self) -> Status {
        Status::read(&self.fx.paths.status_file("verify"))
    }

    fn cursor(&self) -> Option<Pos> {
        self.fx.file().load().unwrap().cursor
    }

    fn seen(&self) -> Vec<Pos> {
        self.seen.take()
    }
}

#[test]
fn five_rotating_runs_read_everything_that_stays_whatever_changes_meanwhile() {
    let r = Rig::new();
    let fx = &r.fx;
    let block = |i: u8| vec![i; 10_000];
    for i in 0..4 {
        fx.publish(
            &format!("github-repos-personal/o/r{i}/2026-12-01.bundle.age"),
            &block(i),
        );
        fx.publish(
            &format!("local-personal/docs/2026-12/D{i}.tar.zst.age"),
            &block(i),
        );
    }
    fx.git_mirror();
    let publish = |day: u8| {
        let (big, new) = (block(9), [day; 500]);
        let files: [(&str, &[u8]); 2] = [("s/a.bin", &big), ("s/b.bin", &new)];
        fx.version("public/demo", &format!("2026-12-{day:02}"), &files);
    };
    // More than a quarter of the whole, with a new generation before every run.
    let commit = |g: char| {
        let blocks: Vec<(String, Vec<u8>)> = (0..10)
            .map(|i| (format!("Packages/{i}.rpm"), block(i)))
            .chain([(format!("Packages/new-{g}.rpm"), vec![7; 500])])
            .collect();
        let mut entries = Vec::new();
        for (rel, data) in &blocks {
            fx.put(&format!("{TREE}/{rel}"), data);
            entries.push(payload(rel, data));
        }
        entries.sort_by(|a, b| path_cmp(&a.path, &b.path));
        write_live(&live_path(&fx.path(TREE)), g, &entries);
    };
    publish(1);
    commit('0');
    // What a full round reads now is what has to be read. It leaves the cursor at the end.
    r.job(true);
    r.pass(TICK);
    let stays: BTreeSet<Pos> = r
        .seen()
        .into_iter()
        .filter(|p| p.rel != "Packages/new-0.rpm")
        .collect();
    // Eight personal archives, a pack, its index and the refs, a version of three, ten packages.
    assert_eq!(stays.len(), 24);
    let middle = at(TREE, "", "Packages/3.rpm");
    let moved = |st: &mut State| {
        st.cursor = Some(middle.clone());
        Ok(())
    };
    fx.file().edit(moved).unwrap();

    let mut read = BTreeSet::new();
    for (day, g) in (2..).zip(['1', '2', '3', '4', '5']) {
        publish(day);
        commit(g);
        let before = r.cursor();
        let id = r.job(false);
        r.pass(TICK);
        assert!(r.store.job(&id).is_err(), "done and forgotten");
        assert_ne!(r.cursor(), before, "run {g} got on");
        let seen = r.seen();
        // Of the files of 10 000 bytes, 20 at first and one more with each version, a quarter
        // and what the small ones leave of the next.
        let len = |p: &&Pos| std::fs::metadata(fx.path(&p.path())).unwrap().len();
        let big = seen.iter().filter(|p| len(p) == 10_000).count();
        assert!((5..=7).contains(&big), "run {g}: {big}");
        read.extend(seen);
    }
    let missed: Vec<&Pos> = stays.difference(&read).collect();
    assert_eq!(missed, [&middle; 0]);
    let st = fx.file().load().unwrap();
    assert_eq!((st.bad, st.runs.len()), (vec![], 0));
    assert!(st.units.values().all(Option::is_some), "{:?}", st.units);
    assert_eq!(r.notes.take(), []);
}

#[test]
fn a_paused_or_crashed_run_goes_on_within_its_budget() {
    let whole = Rig::with_set();
    whole.job(false);
    whole.pass(TICK);
    let (end, all) = (whole.cursor(), whole.seen());
    assert!((4..8).contains(&all.len()), "{}", all.len());

    for crash in [false, true] {
        let r = Rig::with_set();
        let id = r.job(false);
        r.stopped_at(&id, 3, false);
        assert_eq!(r.state(&id), JobState::Paused);
        assert_eq!(r.status().error, "", "a pause is no failure");
        let st = r.fx.file().load().unwrap();
        assert_eq!(st.cursor.as_ref(), Some(&all[1]), "the third was not read");
        assert_eq!(st.runs[&id].done, 1010);
        r.pass(TICK);
        assert_eq!(r.state(&id), JobState::Paused, "until a person resumes it");
        if crash {
            let mut job = r.store.job(&id).unwrap();
            job.state = JobState::Running { pid: 1 };
            r.store.save(&mut job).unwrap();
        }
        r.seen();
        r.resume(&id);
        r.pass(TICK);
        assert!(r.store.job(&id).is_err());
        assert_eq!(r.seen(), all[2..], "crash {crash}");
        assert_eq!(r.cursor(), end);
        assert_eq!(r.fx.file().load().unwrap().runs.len(), 0);
    }
}

#[test]
fn a_full_run_beside_a_paused_one_goes_once_round() {
    let whole = Rig::with_set();
    whole.job(false);
    whole.pass(TICK);

    let r = Rig::with_set();
    let quarter = r.job(false);
    r.stopped_at(&quarter, 3, false);
    let paused_at = r.cursor();
    r.seen();
    let full = r.job(true);
    assert_ne!(full, quarter);
    r.pass(TICK);
    assert!(r.store.job(&full).is_err());
    let seen = r.seen();
    let each: BTreeSet<&Pos> = seen.iter().collect();
    assert_eq!((seen.len(), each.len()), (17, 17), "every file once");
    assert_eq!(r.cursor(), paused_at);

    assert_eq!(r.state(&quarter), JobState::Paused);
    r.resume(&quarter);
    r.pass(TICK);
    assert_eq!(r.seen(), whole.seen()[2..], "its own budget");
    assert_eq!(r.cursor(), whole.cursor());
}

/// The verdict comes from the new drive's state, so a run of the old drive must not stand for it.
#[test]
fn a_job_of_a_former_primary_is_not_reused_for_the_new_one() {
    let r = Rig::with_set();
    let old: DriveId = "4567-CDEF".parse().unwrap();
    let kind = JobKind::Verify { full: true };
    let mut waits = r.store.create(&kind, &old, 0).unwrap();
    waits.state = JobState::Blocked(BlockReason::DriveAbsent);
    r.store.save(&mut waits).unwrap();
    let again = r
        .store
        .enqueue(&kind, &"4567cdef".parse().unwrap(), 0, false);
    assert_eq!(again.unwrap(), waits.id, "the same drive");
    // As it was, without the retry that asked for.
    r.store.remove(&waits.id).unwrap();
    r.store.save(&mut waits).unwrap();

    r.fx.put(&format!("public/demo/{V1}/s/03"), &[8; 1000]);
    let new = r.job(true);
    assert_ne!(new, waits.id);
    assert_eq!(r.store.job(&new).unwrap().drive, r.fx.drive);
    assert_eq!(r.store.control(Some(&waits.id)).retry, 0, "left alone");
    r.pass(TICK);
    assert!(r.store.job(&new).is_err(), "done and forgotten");
    assert_eq!(r.state(&waits.id), waits.state);
    let bad = r.fx.file().load().unwrap().bad;
    assert_eq!(bad.len(), 1, "{bad:?}");
    let of_old = StateFile::new(&r.fx.paths, &old).load().unwrap();
    assert_eq!(of_old.units.len(), 0);
}

/// Another run took the cursor over the end while this one was stopped.
#[test]
fn what_another_run_read_meanwhile_is_not_read_again() {
    let r = Rig::with_set();
    let id = r.job(true);
    let place = |i: u8| at("public/demo", V1, &format!("s/{i:02}"));
    let round = Round {
        start: Some(place(8)),
        ..Round::default()
    };
    let stopped = |st: &mut State| {
        st.cursor = Some(place(2));
        st.runs.insert(id.clone(), round);
        st.runs.insert("0-0-gone".into(), Round::default());
        Ok(())
    };
    r.fx.file().edit(stopped).unwrap();
    r.pass(TICK);
    let want: Vec<Pos> = (3..=8).map(place).collect();
    assert_eq!(r.seen(), want);
    let st = r.fx.file().load().unwrap();
    assert_eq!(st.runs.len(), 0, "a run whose job is gone is dropped");
}

#[test]
fn an_unplugged_drive_blocks_the_run_without_an_attempt() {
    let r = Rig::with_set();
    let id = r.job(false);
    for (at, why) in [
        (DriveAt::Absent, BlockReason::DriveAbsent),
        (DriveAt::Unmounted, BlockReason::Unmounted),
    ] {
        r.at.replace(at);
        r.pass(PLUGGED);
        let j = r.store.job(&id).unwrap();
        assert_eq!((j.state, j.attempts), (JobState::Blocked(why), 0));
    }
    assert!(r.status().last_run.is_none(), "nothing ran");

    // Pulled in the middle of a run.
    let there = DriveAt::Mounted(r.fx.paths.mnt.clone());
    let aside = r.fx.paths.mnt.with_file_name("pulled");
    r.at.replace(there.clone());
    let places = Cell::new(0);
    r.pass_with(PLUGGED, &|_| {
        places.set(places.get() + 1);
        if places.get() == 3 {
            std::fs::rename(&r.fx.paths.mnt, &aside).unwrap();
            r.at.replace(DriveAt::Absent);
        }
    });
    let j = r.store.job(&id).unwrap();
    let blocked = JobState::Blocked(BlockReason::DriveAbsent);
    assert_eq!((j.state, j.attempts), (blocked, 0));
    assert_eq!((j.error, r.status().error), (None, String::new()));
    assert_eq!(r.fx.file().load().unwrap().bad, []);

    std::fs::rename(&aside, &r.fx.paths.mnt).unwrap();
    r.at.replace(there);
    r.pass(TICK);
    assert_eq!(r.state(&id), blocked, "a tick does not try again");
    r.pass(PLUGGED);
    assert!(r.store.job(&id).is_err(), "done");
    assert_eq!(r.notes.take(), []);
}

#[test]
fn damage_is_a_done_job_and_told_once() {
    let r = Rig::with_set();
    r.fx.rot("public/demo/2026-12-01/s/03");
    let run = || {
        let id = r.job(true);
        r.pass(TICK);
        assert!(r.store.job(&id).is_err(), "done");
        let st = r.status();
        assert!(st.last_ok.is_some() && !st.running);
        assert_eq!(st.error, "");
        r.notes.take()
    };
    let notes = run();
    let [(_, body)] = &notes[..] else {
        panic!("{notes:?}");
    };
    assert!(
        body.contains("1 new: public/demo/2026-12-01/s/03."),
        "{body}"
    );
    assert!(body.contains("preserver verify --list"), "{body}");
    assert_eq!(run(), [], "known");
    assert_eq!(r.fx.file().load().unwrap().bad.len(), 1);

    // Found by a run that was killed before it could say so.
    let killed = |st: &mut State| {
        st.told.clear();
        Ok(())
    };
    r.fx.file().edit(killed).unwrap();
    assert_eq!(run(), notes);

    // Healed, then rotted again: news. So is a run that is stopped after it found something.
    r.fx.rot("public/demo/2026-12-01/s/03");
    assert_eq!(run(), []);
    r.fx.rot("public/demo/2026-12-01/s/03");
    let id = r.job(true);
    // The cursor is at the end: SET.toml is first, s/03 fifth and read twice.
    r.stopped_at(&id, 7, false);
    assert_eq!(r.state(&id), JobState::Paused);
    assert_eq!(r.notes.take(), notes);
    r.resume(&id);
    r.pass(TICK);
    assert_eq!(r.notes.take(), []);
}

#[test]
fn a_run_that_cannot_work_fails_and_a_canceled_one_counts() {
    let r = Rig::with_set();
    let id = r.job(true);
    r.stopped_at(&id, 3, true);
    assert!(r.store.job(&id).is_err(), "canceled jobs are removed");
    let before = Timestamp::now();
    assert!(r.status().last_run.is_some_and(|t| t <= before));
    let queued = r.job(true);
    r.store
        .edit_control(Some(&queued), |c| c.cancel = true)
        .unwrap();
    r.pass(TICK);
    let st = r.status();
    assert!(st.last_run.is_some_and(|t| t >= before), "{st:?}");
    assert!(st.last_ok.is_none());

    std::fs::remove_dir_all(r.fx.paths.archive()).unwrap();
    let id = r.job(false);
    r.pass(TICK);
    let j = r.store.job(&id).unwrap();
    assert_eq!(j.state, JobState::Failed);
    assert!(j.error.unwrap().contains("nothing to verify"));
    assert!(r.status().error.contains("nothing to verify"));
    let notes = r.notes.take();
    assert_eq!(notes.len(), 1);
    assert!(notes[0].1.contains("nothing to verify"), "{notes:?}");
    r.pass(TICK);
    assert_eq!(r.notes.take(), [], "a tick does not try again");
}
