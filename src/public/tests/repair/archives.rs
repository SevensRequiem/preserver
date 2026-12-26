//! The personal archives: written by a backup's own writer, copied by a real copy run.

use super::*;
use crate::copy;
use crate::queue::Target;
use crate::scrub::personal::{Book, Record, Tee};
use crate::scrub::repair as job;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::time::SystemTime;

const BUNDLE: &str = "github-repos-personal/o/r/2026-12-01.bundle.age";
const OTHER: &str = "local-personal/docs/2026-12/L0.tar.zst.age";
const GONE: &str = "no good copy on a mounted drive";

/// Flips a byte below the filesystem: length and mtime stay.
fn flip(path: &Path) -> Vec<u8> {
    let mtime = std::fs::metadata(path).unwrap().modified().unwrap();
    let data = rot(path);
    let f = std::fs::File::options().write(true).open(path).unwrap();
    f.set_modified(mtime).unwrap();
    data
}

struct Arch {
    fx: Fx,
}

impl Arch {
    fn new() -> Self {
        let fx = Fx::new();
        let key = crate::testutil::locked("home key");
        write(&fx.env.paths.personal.join("identity.age"), &key);
        Self { fx }
    }

    fn paths(&self) -> &Paths {
        &self.fx.env.paths
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.paths().archive().join(rel)
    }

    fn read(&self, rel: &str) -> Vec<u8> {
        std::fs::read(self.path(rel)).unwrap()
    }

    fn book(&self) -> Book {
        Book::new(self.paths(), &self.fx.drive)
    }

    fn records(&self, rel: &str) -> Vec<Record> {
        self.book().load().unwrap().remove(rel).unwrap_or_default()
    }

    fn back_up(&self, rel: &str, data: &[u8]) {
        let dest = self.path(rel);
        std::fs::create_dir_all(dest.parent().unwrap()).unwrap();
        let tmp = dest.with_extension("age.tmp");
        let mut tee = Tee::create(&tmp).unwrap();
        std::io::Write::write_all(&mut tee, data).unwrap();
        self.book()
            .publish(&tmp, &dest, tee.finish().unwrap())
            .unwrap();
    }

    fn target(&self, name: &str) -> PathBuf {
        self.paths().mnt.parent().unwrap().join(name)
    }

    /// One `preserver copy --sets personal` to the directory.
    fn copy(&self, name: &str) -> Job {
        let path = self.target(name);
        std::fs::create_dir_all(&path).unwrap();
        let kind = JobKind::Copy {
            target: Target::Dir { path },
            sets: vec!["personal".into()],
            size: None,
            rule: None,
        };
        let store = &self.fx.env.store;
        let id = store.create(&kind, &self.fx.drive, 0).unwrap().id;
        let env = copy::Env {
            drive: &|_| DriveAt::Mounted(self.paths().mnt.clone()),
            fstype: &|_, _| "ext4".into(),
            free: &|_| Ok((900 * GB, 1000 * GB)),
            cluster: &|_| 4096,
            say: &|_| {},
            kit_lock: &self.paths().lock_file("kit"),
            gate: &crate::gate::Gate::new(self.paths()),
            book: &|_, _| self.book(),
            rule: &|id| copy::rule_kind(self.paths(), id),
            home: &self.paths().personal,
        };
        copy::work(store, &env, Pass::FRESH).unwrap();
        store.job(&id).unwrap()
    }

    /// Copies to each directory, and remembers them and a drive that is not there.
    fn copies(&self, names: &[&str]) {
        let mut once: Vec<(String, String, &str)> = Vec::new();
        for name in names {
            let done = self.copy(name);
            assert_eq!(done.state, JobState::Done, "{:?}", done.error);
            let target = self.target(name).to_str().unwrap().to_string();
            once.push((format!("once-{name}"), target, ""));
        }
        once.push(("once-usb".into(), "stick/sub".into(), "4567-EF01"));
        let once: Vec<(&str, &str, &str)> = once
            .iter()
            .map(|(n, t, d)| (n.as_str(), t.as_str(), *d))
            .collect();
        self.fx.targets(&once);
    }

    fn mtime(&self, rel: &str) -> SystemTime {
        std::fs::metadata(self.path(rel))
            .unwrap()
            .modified()
            .unwrap()
    }

    /// Plans a repair of `BUNDLE` and stages the good bytes, up to the rename.
    fn staged(&self, good: &[u8]) -> (job::Repair, PathBuf) {
        let (rep, fetches) = self.with_env(|env| {
            let up = job::Upstream {
                allowed: &|_| true,
                side: &|_, _| Ok(None),
            };
            job::plan(env, GB, &up).unwrap()
        });
        assert_eq!(fetches.len(), 1);
        assert_eq!(fetches[0].url, "", "never from the network");
        write(&fetches[0].dest, good);
        (rep, fetches[0].dest.clone())
    }

    fn with_env<T>(&self, f: impl FnOnce(&job::Env) -> T) -> T {
        f(&job::Env {
            paths: self.paths(),
            drive: &self.fx.drive,
            locate: &|_| DriveAt::Mounted(self.paths().mnt.clone()),
            stop: &|| false,
        })
    }
}

#[test]
fn a_rotted_archive_comes_back_from_a_copy_as_it_was() {
    let a = Arch::new();
    a.back_up(BUNDLE, b"a bundle");
    a.back_up(OTHER, b"level 0");
    a.copies(&["one"]);
    assert_eq!(a.fx.verify(), NONE);
    let (was, mtime) = (a.records(BUNDLE), a.mtime(BUNDLE));
    flip(&a.path(BUNDLE));
    std::fs::set_permissions(a.path(BUNDLE), std::fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(a.fx.verify(), [BUNDLE]);

    let done = a.fx.repair();
    a.fx.healed(&done);
    assert!(a.fx.env.srv.hits().is_empty());
    assert_eq!(a.read(BUNDLE), b"a bundle");
    assert_eq!((a.records(BUNDLE), a.mtime(BUNDLE)), (was, mtime));
    let here = std::fs::metadata(a.path(BUNDLE)).unwrap();
    let there = std::fs::metadata(a.target("one").join("preserver").join(BUNDLE)).unwrap();
    assert_eq!(here.permissions().mode() & 0o777, 0o600);
    assert_ne!(here.ino(), there.ino(), "two files, not one with two names");
    assert_eq!((here.nlink(), there.nlink()), (1, 1));
    assert_eq!(a.fx.verify(), NONE);
    let again = a.copy("one");
    assert_eq!(again.state, JobState::Done, "{:?}", again.error);
    assert_eq!(again.progress.bytes_done, 0, "nothing looks new");
}

/// Nor does a backup wait for that reader: the lock it publishes under is free meanwhile.
#[test]
fn an_archive_is_put_back_only_once_nobody_reads_it() {
    let a = Arch::new();
    a.back_up(BUNDLE, b"a bundle");
    a.back_up(OTHER, b"level 0");
    a.copies(&["one"]);
    assert_eq!(a.fx.verify(), NONE);
    let rotten = flip(&a.path(BUNDLE));
    assert_eq!(a.fx.verify(), [BUNDLE]);
    let (bundle, lock) = (a.path(BUNDLE), a.paths().lock_file("verify-personal"));
    let there = || {
        // A child another test spawns may have the lock for a moment.
        let end = std::time::Instant::now() + Duration::from_secs(5);
        let free = status::lock_or_stop(&lock, &|| std::time::Instant::now() > end);
        free.unwrap().is_some() && std::fs::read(&bundle).unwrap() == rotten
    };
    let (done, asked) = crate::gate::beside_a_reader(a.paths(), there, || a.fx.repair());
    assert!(asked);
    a.fx.healed(&done);
    assert_eq!(a.read(BUNDLE), b"a bundle");
}

#[test]
fn a_lost_archive_comes_back_with_its_directory() {
    let a = Arch::new();
    a.back_up(BUNDLE, b"a bundle");
    a.back_up(OTHER, b"level 0");
    a.copies(&["one"]);
    assert_eq!(a.fx.verify(), NONE);
    std::fs::remove_dir_all(a.path("github-repos-personal/o")).unwrap();
    std::fs::remove_file(a.path(OTHER)).unwrap();
    assert_eq!(a.fx.verify(), [BUNDLE, OTHER]);
    let done = a.fx.repair();
    a.fx.healed(&done);
    assert_eq!(a.read(BUNDLE), b"a bundle");
    assert_eq!(a.read(OTHER), b"level 0");
    let dir = std::fs::metadata(a.path("github-repos-personal/o")).unwrap();
    assert_eq!(dir.permissions().mode() & 0o777, 0o700);
    assert_eq!(a.fx.verify(), NONE);
}

#[test]
fn an_older_backup_on_a_copy_never_replaces_the_newest() {
    let a = Arch::new();
    a.back_up(BUNDLE, b"morning");
    a.copies(&["one"]);
    a.back_up(BUNDLE, b"evening");
    assert_eq!(a.fx.verify(), NONE);
    let rotten = flip(&a.path(BUNDLE));
    assert_eq!(a.fx.verify(), [BUNDLE]);
    let done = a.fx.repair();
    assert_eq!(done.state, JobState::Failed);
    let left = a.fx.left();
    assert!(left.len() == 1 && left[0].1.contains(GONE), "{left:?}");
    assert_eq!(a.read(BUNDLE), rotten);

    // Written by a version of preserver that records nothing.
    std::fs::write(a.path(BUNDLE), b"the next day").unwrap();
    assert_eq!(a.fx.verify(), [BUNDLE]);
    let done = a.fx.repair();
    assert_eq!(done.state, JobState::Done, "{:?}", done.error);
    assert_eq!(a.fx.left(), [(BUNDLE.to_string(), String::new())]);
    assert_eq!(a.read(BUNDLE), b"the next day");
}

#[test]
fn every_mounted_copy_is_read_before_an_archive_is_given_up() {
    let a = Arch::new();
    a.back_up(BUNDLE, b"a bundle");
    a.copies(&["one", "two"]);
    let there = |name: &str| a.target(name).join("preserver").join(BUNDLE);
    let rotten = flip(&a.path(BUNDLE));
    let first = flip(&there("one"));
    let second = flip(&there("two"));
    assert_eq!(a.fx.verify(), [BUNDLE]);
    let done = a.fx.repair();
    assert_eq!(done.state, JobState::Failed);
    let left = a.fx.left();
    assert!(left[0].1.contains(GONE), "{left:?}");
    assert!(
        left[0].1.contains("copies not at hand: stick/sub"),
        "{left:?}"
    );
    assert_eq!(a.read(BUNDLE), rotten);

    flip(&there("two"));
    let done = a.fx.repair();
    a.fx.healed(&done);
    assert_eq!(a.read(BUNDLE), b"a bundle");
    // A copy is read, never written.
    assert_eq!(std::fs::read(there("one")).unwrap(), first);
    assert_ne!(std::fs::read(there("two")).unwrap(), second);
}

/// A backup runs beside a repair and may write at any moment before the rename.
#[test]
fn what_is_written_during_a_repair_stays() {
    type Meanwhile = (&'static str, bool, fn(&Arch));
    let cases: [Meanwhile; 5] = [
        ("a new bundle", false, |a| a.back_up(BUNDLE, b"evening")),
        ("the first one again", true, |a| {
            a.back_up(BUNDLE, b"evening");
        }),
        ("a file nobody recorded", true, |a| {
            write(&a.path(BUNDLE), b"by hand");
        }),
        ("another file in its place", false, |a| {
            write(&a.path(BUNDLE), b"by hand");
        }),
        ("a rotted one removed", false, |a| {
            std::fs::remove_file(a.path(BUNDLE)).unwrap();
        }),
    ];
    for (what, lost, meanwhile) in cases {
        let a = Arch::new();
        a.back_up(BUNDLE, b"a bundle");
        a.back_up(OTHER, b"level 0");
        assert_eq!(a.fx.verify(), NONE);
        flip(&a.path(BUNDLE));
        if lost {
            std::fs::remove_file(a.path(BUNDLE)).unwrap();
        }
        assert_eq!(a.fx.verify(), [BUNDLE], "{what}");
        let (rep, dest) = a.staged(b"a bundle");
        meanwhile(&a);
        let there = std::fs::read(a.path(BUNDLE)).ok();
        let records = a.records(BUNDLE);
        let out = a
            .with_env(|env| job::settle(env, rep, &[0], "job"))
            .unwrap();
        assert_eq!(std::fs::read(a.path(BUNDLE)).ok(), there, "{what}");
        assert_eq!(a.records(BUNDLE), records, "{what}");
        assert!(!dest.exists(), "{what}");
        // A recorded one is good, and so no finding any more.
        let left = usize::from(there != Some(b"evening".to_vec()));
        assert_eq!((out.left.len(), a.fx.left().len()), (left, left), "{what}");
    }
}

#[test]
fn a_repair_killed_before_the_rename_is_finished_by_the_next() {
    let a = Arch::new();
    a.back_up(BUNDLE, b"a bundle");
    assert_eq!(a.fx.verify(), NONE);
    let rotten = flip(&a.path(BUNDLE));
    assert_eq!(a.fx.verify(), [BUNDLE]);
    let (rep, dest) = a.staged(b"a bundle");
    drop(rep);
    assert_eq!(a.read(BUNDLE), rotten);
    assert!(dest.is_file());
    // No copy is at hand any more.
    let done = a.fx.repair();
    a.fx.healed(&done);
    assert_eq!(a.read(BUNDLE), b"a bundle");
    assert_eq!(a.fx.verify(), NONE);

    // One the drive did not keep is not put anywhere.
    let rotten = flip(&a.path(BUNDLE));
    assert_eq!(a.fx.verify(), [BUNDLE]);
    let (rep, _) = a.staged(b"torn");
    let out = a
        .with_env(|env| job::settle(env, rep, &[0], "job"))
        .unwrap();
    assert!(out.left[0].contains("did not read back right"));
    assert_eq!(a.read(BUNDLE), rotten);
}
