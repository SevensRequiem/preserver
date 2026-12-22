//! `preserver verify --repair`: damage found by a real verify run, mended by the job.

use super::*;
use crate::scrub::tests::{listed, verify};

#[cfg(unix)]
mod archives;

const REPAIR: &str = "preserver/.state/repair";

struct Fx {
    env: Env,
    cat: Catalog,
    drive: DriveId,
}

impl Fx {
    /// The set `demo` with the signed `src/a.bin` and `other/b.bin`.
    fn new() -> Self {
        let env = Env::new();
        let sources = vec![env.signed("src", "d/a.bin"), env.signed("other", "d/b.bin")];
        let fx = Self {
            cat: catalog(3, sources),
            drive: "0123-ABCD".parse().unwrap(),
            env,
        };
        fx.serve(A, b"b one");
        fx
    }

    fn serve(&self, a: &[u8], b: &[u8]) {
        let (a_sig, b_sig) = (self.env.key.sign(a), self.env.key.sign(b));
        self.env.routes(&[
            ("d/a.bin", a),
            ("d/a.bin.sig", &a_sig),
            ("d/b.bin", b),
            ("d/b.bin.sig", &b_sig),
        ]);
    }

    /// Publishes a version and returns its directory.
    fn sync(&self) -> PathBuf {
        let job = self.env.sync(&self.cat);
        assert_eq!(job.state, JobState::Done, "{:?}", job.error);
        self.env
            .set_dir()
            .join(&version_dirs(&self.env.set_dir())[0])
    }

    /// Two versions whose `src/a.bin` and `src/a.bin.sig` are the same, the newer one first.
    fn two(&self) -> (PathBuf, PathBuf) {
        let old = self.sync();
        self.serve(A, b"b two, longer");
        (self.sync(), old)
    }

    fn verify(&self) -> Vec<String> {
        verify(&self.env.paths, &self.drive);
        self.left().into_iter().map(|(path, _)| path).collect()
    }

    fn left(&self) -> Vec<(String, String)> {
        listed(&self.env.paths, &self.drive)
    }

    fn repair_with(&self, free: (u64, u64)) -> Job {
        let id = self
            .env
            .store
            .enqueue(&JobKind::Repair, &self.drive, 0, true)
            .unwrap();
        self.env.srv.clear_log();
        self.env.work_with(&self.cat, free);
        self.env.store.job(&id).unwrap()
    }

    fn repair(&self) -> Job {
        self.repair_with((900 * GB, 1000 * GB))
    }

    fn healed(&self, job: &Job) {
        assert_eq!(job.state, JobState::Done, "{:?}", job.error);
        assert_eq!(self.left(), []);
        assert!(!self.env.paths.mnt.join(REPAIR).exists());
    }

    /// A copy target that is a directory, holding what the archive's `public/` holds now.
    fn copy_target(&self) -> PathBuf {
        let target = self.env.paths.mnt.parent().unwrap().join("target");
        let public = self.env.paths.archive().join("public");
        for rel in files(&public) {
            let data = std::fs::read(public.join(&rel)).unwrap();
            write(&target.join("preserver/public").join(rel), &data);
        }
        write(&target.join("preserver/.state/copy.json"), b"{}");
        self.targets(&[
            ("once-dir", target.to_str().unwrap(), ""),
            ("once-usb", "stick/sub", "4567-EF01"),
        ]);
        target
    }

    fn targets(&self, once: &[(&str, &str, &str)]) {
        let mut st = status::Status::default();
        for (name, target, drive) in once {
            st.sets
                .push(serde_json::json!({ "name": name, "target": target, "drive": drive }));
        }
        st.write(&self.env.paths.status_file("copy")).unwrap();
    }
}

const A: &[u8] = b"the bytes of a.bin";
const NONE: [String; 0] = [];

fn write(path: &Path, data: &[u8]) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, data).unwrap();
}

/// Changes a file in place, so every name linked to it changes too.
fn rot(path: &Path) -> Vec<u8> {
    let mut data = std::fs::read(path).unwrap();
    data[0] ^= 1;
    std::fs::write(path, &data).unwrap();
    data
}

/// Gives a file an inode of its own.
fn unlink(path: &Path) {
    let data = std::fs::read(path).unwrap();
    std::fs::remove_file(path).unwrap();
    std::fs::write(path, data).unwrap();
}

#[test]
fn a_sibling_version_mends_a_file_without_a_request_even_below_the_reserve() {
    let fx = Fx::new();
    let (new, old) = fx.two();
    unlink(&new.join("src/a.bin"));
    rot(&new.join("src/a.bin"));
    assert_eq!(fx.verify().len(), 1);
    let sums = std::fs::read(new.join("SHA256SUMS")).unwrap();
    let set = std::fs::read(new.join("SET.toml")).unwrap();

    // 50 GB free where 100 GB are reserved.
    let job = fx.repair_with((50 * GB, 1000 * GB));
    fx.healed(&job);
    assert!(fx.env.srv.hits().is_empty());
    assert_eq!(std::fs::read(new.join("src/a.bin")).unwrap(), A);
    assert_eq!(std::fs::read(old.join("src/a.bin")).unwrap(), A);
    assert_eq!(std::fs::read(new.join("SHA256SUMS")).unwrap(), sums);
    assert_eq!(std::fs::read(new.join("SET.toml")).unwrap(), set);
    assert_eq!(fx.verify(), NONE);
}

/// Windows renames nothing over an open file on FAT and exFAT, and a verify run may be at its
/// second look at the damaged one.
#[test]
fn a_file_is_replaced_only_once_nobody_reads_it() {
    let fx = Fx::new();
    let (new, _) = fx.two();
    let a = new.join("src/a.bin");
    unlink(&a);
    let rotten = rot(&a);
    assert_eq!(fx.verify().len(), 1);
    let there = || std::fs::read(&a).unwrap() == rotten;

    // One reader gets out, the other hangs.
    let stuck = Gate::new(&fx.env.paths).enter(&|| false).unwrap();
    let ask = || halt(&fx.env.store, true) && there();
    let (job, asked) = crate::gate::beside_a_reader(&fx.env.paths, ask, || fx.repair());
    assert_eq!(
        (job.state, job.error, asked),
        (JobState::Paused, None, true)
    );
    assert!(there());
    assert_eq!(fx.left().len(), 1);
    assert!(fx.env.paths.mnt.join(REPAIR).join(sha_hex(A)).is_file());

    drop(stuck);
    let (job, asked) = crate::gate::beside_a_reader(&fx.env.paths, there, || fx.repair());
    assert!(asked);
    fx.healed(&job);
    assert_eq!(std::fs::read(&a).unwrap(), A);
}

#[test]
fn two_versions_with_one_damaged_file_are_mended_from_one_download() {
    let fx = Fx::new();
    let (new, old) = fx.two();
    // The versions share the inode, so neither can vouch for the other. One is gone altogether.
    rot(&new.join("src/a.bin"));
    std::fs::remove_file(old.join("src/a.bin.sig")).unwrap();
    std::fs::remove_dir_all(new.join("other")).unwrap();
    // Both versions' a.bin, the old one's signature, and the two files of `other`.
    assert_eq!(fx.verify().len(), 5);
    let job = fx.repair();
    fx.healed(&job);
    for v in [&new, &old] {
        assert_eq!(std::fs::read(v.join("src/a.bin")).unwrap(), A);
        assert!(v.join("src/a.bin.sig").is_file());
    }
    assert_eq!(
        std::fs::read(new.join("other/b.bin")).unwrap(),
        b"b two, longer"
    );
    let bodies = |path: &str| {
        let hits = fx.env.srv.hits();
        hits.iter().filter(|h| h.path.ends_with(path)).count()
    };
    assert_eq!(bodies("a.bin"), 1, "{:?}", fx.env.srv.hits());
    assert_eq!(fx.verify(), NONE);
}

#[test]
fn a_mounted_copy_mends_what_the_sibling_cannot() {
    let fx = Fx::new();
    let (new, old) = fx.two();
    fx.copy_target();
    unlink(&new.join("src/a.bin"));
    rot(&new.join("src/a.bin"));
    assert_eq!(fx.verify().len(), 1);
    // Rot no verify run has seen yet: the first candidate is tried and refused.
    let rotten = rot(&old.join("src/a.bin"));
    let job = fx.repair();
    fx.healed(&job);
    assert!(fx.env.srv.hits().is_empty());
    assert_eq!(std::fs::read(new.join("src/a.bin")).unwrap(), A);
    assert_eq!(std::fs::read(old.join("src/a.bin")).unwrap(), rotten);
}

#[test]
fn other_bytes_from_upstream_replace_nothing() {
    let fx = Fx::new();
    let new = fx.sync();
    fx.targets(&[("once-usb", "stick/sub", "4567-EF01")]);
    let a = rot(&new.join("src/a.bin"));
    let sig = rot(&new.join("src/a.bin.sig"));
    let b = rot(&new.join("other/b.bin"));
    assert_eq!(fx.verify().len(), 3);
    // Upstream moved on in `src`; `other` is still what it was.
    fx.serve(b"another release of a.bin", b"b one");
    let job = fx.repair();
    assert_eq!(job.state, JobState::Failed);
    let error = job.error.unwrap();
    assert!(error.starts_with("2 files not repaired: "), "{error}");
    assert!(!job.known_bad);

    assert_eq!(std::fs::read(new.join("src/a.bin")).unwrap(), a);
    assert_eq!(std::fs::read(new.join("src/a.bin.sig")).unwrap(), sig);
    assert_ne!(std::fs::read(new.join("other/b.bin")).unwrap(), b);
    let left = fx.left();
    assert_eq!(left.len(), 2, "{left:?}");
    for (path, tried) in &left {
        assert!(path.contains("/src/a.bin"), "{path}");
        assert!(tried.contains("did not give the recorded bytes"), "{tried}");
        assert!(tried.contains("copies not at hand: stick/sub"), "{tried}");
    }
    // The next check finds the same and does not forget what was tried.
    fx.verify();
    assert_eq!(fx.left(), left);

    // Reported by a daemon pass under a title of its own, and queued again by the next --repair.
    let failed = reap(&fx.env.store, Timestamp::UNIX_EPOCH).unwrap();
    assert_eq!(failed.len(), 1);
    assert_eq!((failed[0].0.as_str(), failed[0].2), ("repair", true));
    fx.serve(A, b"b one");
    let job = fx.repair();
    fx.healed(&job);
    reap(&fx.env.store, Timestamp::UNIX_EPOCH).unwrap();
    assert!(fx.env.store.jobs().unwrap().iter().all(|j| j.id != job.id));
}

#[test]
fn a_crash_before_the_rename_leaves_the_old_file_and_no_second_download() {
    let fx = Fx::new();
    let new = fx.sync();
    let rotten = rot(&new.join("src/a.bin"));
    assert_eq!(fx.verify().len(), 1);
    // What the crashed run had, one that belongs to nothing, and the start of another.
    let dir = fx.env.paths.mnt.join(REPAIR);
    write(&dir.join(sha_hex(A)), A);
    write(&dir.join(sha_hex(b"x")), b"x");
    write(&dir.join(format!("{}.part", sha_hex(b"y"))), b"y");
    assert_eq!(std::fs::read(new.join("src/a.bin")).unwrap(), rotten);
    let job = fx.repair();
    fx.healed(&job);
    assert!(fx.env.srv.hits().is_empty());
    assert_eq!(std::fs::read(new.join("src/a.bin")).unwrap(), A);

    // One that is not what its name says is fetched again.
    rot(&new.join("src/a.bin"));
    assert_eq!(fx.verify().len(), 1);
    write(&dir.join(sha_hex(A)), b"torn");
    let job = fx.repair();
    fx.healed(&job);
    assert!(!fx.env.srv.hits().is_empty());
    assert_eq!(std::fs::read(new.join("src/a.bin")).unwrap(), A);
}

/// Killed or stopped after a rename and before the finding went, a repair is not done over.
#[test]
fn a_file_an_earlier_run_mended_is_not_fetched_again() {
    let fx = Fx::new();
    let new = fx.sync();
    let a = new.join("src/a.bin");
    let b = new.join("other/b.bin");
    rot(&a);
    assert_eq!(fx.verify().len(), 1);
    std::fs::write(&a, A).unwrap();
    let job = fx.repair();
    fx.healed(&job);
    assert!(fx.env.srv.hits().is_empty());

    // The same beside one that is still damaged, which alone is fetched.
    rot(&a);
    rot(&b);
    assert_eq!(fx.verify().len(), 2);
    std::fs::write(&a, A).unwrap();
    let job = fx.repair();
    fx.healed(&job);
    let hits = fx.env.srv.hits();
    assert!(hits.iter().all(|h| h.path == "d/b.bin"), "{hits:?}");

    rot(&a);
    assert_eq!(fx.verify().len(), 1);
    write(&fx.env.paths.mnt.join(REPAIR).join(sha_hex(A)), A);
    // Stopped as soon as the good file is in place, so while it is read once more.
    let env = crate::scrub::repair::Env {
        paths: &fx.env.paths,
        drive: &fx.drive,
        locate: &|_| DriveAt::Mounted(fx.env.paths.mnt.clone()),
        stop: &|| std::fs::read(&a).unwrap() == A,
    };
    let up = crate::scrub::repair::Upstream {
        allowed: &|_| true,
        side: &|_, _| Ok(None),
    };
    let (rep, fetches) = crate::scrub::repair::plan(&env, GB, &up).unwrap();
    assert!(fetches.is_empty());
    let stopped = crate::scrub::repair::settle(&env, rep, &[], "job").err();
    assert!(stopped.unwrap().is::<Stopped>());
    assert_eq!(fx.left(), []);
    assert_eq!(fx.verify(), NONE);
}

/// A part goes only for a candidate that is good, else a large file starts over each night.
#[test]
fn a_started_download_is_kept_until_a_copy_proves_good() {
    let fx = Fx::new();
    let (new, old) = fx.two();
    unlink(&new.join("src/a.bin"));
    rot(&new.join("src/a.bin"));
    assert_eq!(fx.verify().len(), 1);
    let candidate = old.join("src/a.bin");
    rot(&candidate);
    let id = fx
        .env
        .store
        .enqueue(&JobKind::Repair, &fx.drive, 0, true)
        .unwrap();
    let job = fx.env.store.job(&id).unwrap();
    let name = sha_hex(A);
    let part = fx.env.paths.mnt.join(REPAIR).join(format!("{name}.part"));
    let side = part.with_file_name(format!("{name}.part.json"));
    write(&part, b"the by");
    write(&side, b"{}");
    let planned = || {
        fx.env.with(&fx.cat, (900 * GB, 1000 * GB), |p| {
            match p.plan(&job, &fx.env.paths.mnt, &[], &never).unwrap() {
                Work::Fetch(p) => p.fetches,
                Work::Run(_) => panic!("a repair is a batch of downloads"),
            }
        })
    };
    let fetches = planned();
    assert_eq!(fetches[0].sidecar(), side);
    assert_ne!(fetches[0].url, "");
    assert_eq!(fetches[0].reuse, Vec::<PathBuf>::new());
    assert!(part.is_file() && side.is_file());

    rot(&candidate);
    assert_eq!(planned()[0].reuse, [candidate]);
    assert!(!part.exists() && !side.exists());
}

#[test]
fn a_version_with_damaged_records_is_left_alone() {
    let fx = Fx::new();
    let new = fx.sync();
    assert_eq!(fx.verify(), NONE);
    let a = rot(&new.join("src/a.bin"));
    assert_eq!(fx.verify().len(), 1);
    // A list changed since it was recorded may name any hash.
    let sums = std::fs::read_to_string(new.join("SHA256SUMS")).unwrap();
    let forged = sums.replace(&sha_hex(A), &sha_hex(b"b one"));
    std::fs::write(new.join("SHA256SUMS"), &forged).unwrap();
    let job = fx.repair();
    assert_eq!(job.state, JobState::Failed);
    let left = fx.left();
    let a_bin = left.iter().find(|(p, _)| p.ends_with("a.bin")).unwrap();
    assert!(
        a_bin.1.contains("SHA256SUMS or SET.toml is damaged"),
        "{left:?}"
    );
    assert_eq!(std::fs::read(new.join("src/a.bin")).unwrap(), a);
    assert_eq!(
        std::fs::read_to_string(new.join("SHA256SUMS")).unwrap(),
        forged
    );
}

#[cfg(unix)]
#[test]
fn a_link_in_the_way_sends_no_write_out_of_the_archive() {
    let fx = Fx::new();
    let new = fx.sync();
    rot(&new.join("src/a.bin"));
    assert_eq!(fx.verify().len(), 1);
    let out = fx.env.paths.mnt.parent().unwrap().join("outside");
    write(&out.join("keep"), b"mine");
    std::fs::create_dir_all(fx.env.paths.archive().join(".state")).unwrap();
    std::os::unix::fs::symlink(&out, fx.env.paths.mnt.join(REPAIR)).unwrap();
    let job = fx.repair();
    assert_eq!(job.state, JobState::Failed);
    assert_eq!(files(&out), ["keep"]);
}

#[test]
fn a_new_version_clears_the_findings_of_the_one_it_prunes() {
    let mut fx = Fx::new();
    fx.cat.sets[0].keep = 1;
    let old = fx.sync();
    rot(&old.join("other/b.bin"));
    assert_eq!(fx.verify().len(), 1);
    fx.serve(A, b"b two, longer");
    fx.sync();
    assert!(!old.exists());
    assert_eq!(fx.left(), []);
}

#[test]
fn a_damaged_kit_is_built_again_once_its_inputs_are_good() {
    let (env, log) = kit_env();
    let cat = kit_catalog(&env, &log);
    serve_kit(&env, &log, true, true);
    let job = sync_kit(&env, &cat);
    assert_eq!(job.state, JobState::Done, "{:?}", job.error);
    let fx = Fx {
        env,
        cat,
        drive: "0123-ABCD".parse().unwrap(),
    };
    let readme = fx.env.paths.archive().join("kit/README.txt");
    let good = std::fs::read(&readme).unwrap();
    let (inputs, _) = newest_kit(&fx.env);
    let kits = || {
        let jobs = fx.env.store.jobs().unwrap();
        jobs.iter().filter(|j| j.kind == JobKind::Kit).count()
    };

    // The inputs cannot be mended: the kit has to wait for them.
    let tool = inputs.join("tool/tool-1.tar.gz");
    rot(&readme);
    rot(&tool);
    assert_eq!(fx.verify().len(), 2);
    fx.env.store.remove(&job.id).unwrap();
    fx.env.routes(&[]);
    let job = fx.repair();
    assert_eq!(job.state, JobState::Failed);
    assert_eq!(kits(), 0);
    let left = fx.left();
    assert!(left[1].1.contains("inputs in .state/kit"), "{left:?}");

    // One worker run mends the input and then does the kit job that queues.
    serve_kit(&fx.env, &log, true, true);
    let job = fx.repair();
    fx.healed(&job);
    assert_eq!(kits(), 1);
    assert_eq!(std::fs::read(&tool).unwrap(), TOOL);
    assert_eq!(std::fs::read(&readme).unwrap(), good);
}

#[test]
fn pausing_and_canceling_a_repair() {
    let fx = Fx::new();
    let new = fx.sync();
    let rotten = rot(&new.join("src/a.bin"));
    assert_eq!(fx.verify().len(), 1);
    let id = fx
        .env
        .store
        .enqueue(&JobKind::Repair, &fx.drive, 0, true)
        .unwrap();
    let dir = fx.env.paths.mnt.join(REPAIR);
    write(&dir.join(sha_hex(A)), A);
    fx.env
        .store
        .edit_control(Some(&id), |c| c.pause = true)
        .unwrap();
    // As the worker ends a job whose files all arrived just before the pause was seen.
    let mut job = fx.env.store.job(&id).unwrap();
    let settle = |job: &mut Job, state: JobState| {
        fx.env.with(&fx.cat, (900 * GB, 1000 * GB), |p| {
            job.state = JobState::Running { pid: 1 };
            p.plan(job, &fx.env.paths.mnt, &[], &never).unwrap();
            job.state = state;
            p.settle(job, &fx.env.paths.mnt, &[]);
        });
    };
    settle(&mut job, JobState::Done);
    assert_eq!(job.state, JobState::Paused);
    assert!(dir.join(sha_hex(A)).is_file());
    fx.env
        .store
        .edit_control(Some(&id), |c| c.cancel = true)
        .unwrap();
    settle(&mut job, JobState::Canceled);
    assert_eq!(job.state, JobState::Canceled);
    assert!(!dir.exists());
    assert_eq!(std::fs::read(new.join("src/a.bin")).unwrap(), rotten);
    assert_eq!(fx.left().len(), 1);
}

#[test]
fn canceling_a_repair_that_stands_still_drops_what_it_had() {
    let fx = Fx::new();
    let new = fx.sync();
    rot(&new.join("src/a.bin"));
    assert_eq!(fx.verify().len(), 1);
    let store = &fx.env.store;
    let id = store.enqueue(&JobKind::Repair, &fx.drive, 0, true).unwrap();
    let part = fx
        .env
        .paths
        .mnt
        .join(REPAIR)
        .join(format!("{}.part", sha_hex(A)));
    write(&part, b"the by");
    store.edit_control(Some(&id), |c| c.pause = true).unwrap();
    fx.env.work_queue(&fx.cat);
    assert_eq!(store.job(&id).unwrap().state, JobState::Paused);
    assert!(part.is_file(), "a paused one goes on with it");

    store.edit_control(Some(&id), |c| c.cancel = true).unwrap();
    fx.env.work_queue(&fx.cat);
    assert_eq!(store.job(&id).unwrap().state, JobState::Canceled);
    assert!(!fx.env.paths.mnt.join(REPAIR).exists());
    assert_eq!(fx.left().len(), 1);
}
