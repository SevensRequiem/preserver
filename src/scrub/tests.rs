use super::*;
use crate::git::mirror::{Trust, Via, update};
use crate::mirror::{alpine, generation};
use crate::public::Public;
use crate::queue::{JobKind, JobState, Store};
use crate::testutil::{TempDir, git, paths};
use std::cell::{Cell, RefCell};
use std::sync::atomic::{AtomicBool, Ordering};

#[cfg(unix)]
mod jobs;

/// The key of a run no job stands behind.
const BY_HAND: &str = "cli";
const V1: &str = "2026-12-01";
const V2: &str = "2026-12-08-2";

fn sha(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

struct Fx {
    _tmp: TempDir,
    paths: Paths,
    drive: DriveId,
    unwanted: RefCell<Vec<String>>,
    said: RefCell<Vec<String>>,
}

impl Fx {
    fn new() -> Self {
        let tmp = TempDir::new();
        let paths = paths(tmp.path());
        std::fs::create_dir_all(paths.archive()).unwrap();
        Self {
            _tmp: tmp,
            paths,
            drive: "0123-ABCD".parse().unwrap(),
            unwanted: RefCell::new(Vec::new()),
            said: RefCell::new(Vec::new()),
        }
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.paths.archive().join(rel)
    }

    /// Writes `files` under `dir` and a SHA256SUMS over them, as publish and the kit do.
    fn tree(&self, dir: &str, files: &[(&str, &[u8])]) {
        let mut sums = String::new();
        for (rel, data) in files {
            let p = self.path(dir).join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, data).unwrap();
            let _ = writeln!(sums, "{}  {rel}", sha(data));
        }
        std::fs::write(self.path(dir).join(SUMS), sums).unwrap();
    }

    fn version(&self, unit: &str, version: &str, files: &[(&str, &[u8])]) {
        let mut files = files.to_vec();
        files.push(("SET.toml", b"set = \"x\"\n"));
        self.tree(&format!("{unit}/{version}"), &files);
    }

    fn file(&self) -> StateFile {
        StateFile::new(&self.paths, &self.drive)
    }

    fn run_with(&self, here: &dyn Fn() -> bool, stop: &dyn Fn() -> bool) -> Result<Summary> {
        run(&Env {
            paths: &self.paths,
            drive: &self.drive,
            id: BY_HAND,
            full: true,
            wanted: &|u| !self.unwanted.borrow().iter().any(|x| x == u),
            here,
            stop,
            say: &|line| self.said.borrow_mut().push(line.into()),
            progress: &|_| {},
        })
    }

    fn run(&self) -> Summary {
        self.run_with(&|| true, &|| false).unwrap()
    }

    /// Runs and gives back the findings as `(path, kind)`.
    fn found(&self) -> Vec<(String, Kind)> {
        kinds(&self.run().bad)
    }

    /// Flips a byte and keeps length and mtime: rot, not an edit.
    fn rot(&self, rel: &str) {
        let p = self.path(rel);
        let mtime = std::fs::metadata(&p).unwrap().modified().unwrap();
        let mut data = std::fs::read(&p).unwrap();
        data[0] ^= 1;
        let mut f = std::fs::OpenOptions::new().write(true).open(&p).unwrap();
        io::Write::write_all(&mut f, &data).unwrap();
        f.set_modified(mtime).unwrap();
    }
}

/// Reads the whole archive as `preserver verify` does.
pub(crate) fn verify(paths: &Paths, drive: &DriveId) {
    run(&Env {
        paths,
        drive,
        id: BY_HAND,
        full: true,
        wanted: &|_| true,
        here: &|| true,
        stop: &|| false,
        say: &|_| {},
        progress: &|_| {},
    })
    .unwrap();
}

/// The findings on record as `(path, tried)`.
pub(crate) fn listed(paths: &Paths, drive: &DriveId) -> Vec<(String, String)> {
    let bad = StateFile::new(paths, drive).load().unwrap().bad;
    let mut out: Vec<_> = bad.into_iter().map(|f| (f.at.path(), f.tried)).collect();
    out.sort();
    out
}

/// The words with every source enabled, or with none.
fn words(on: bool, bad: &[Finding]) -> String {
    let tmp = TempDir::new();
    let help = Help {
        wanted: &|_| on,
        paths: &paths(tmp.path()),
    };
    super::findings(&help, bad)
}

fn findings(bad: &[Finding]) -> String {
    words(true, bad)
}

fn accept_with(on: bool, file: &StateFile, archive: &Path, path: &str) -> Result<String> {
    let tmp = TempDir::new();
    let mut paths = paths(tmp.path());
    paths.mnt = archive.parent().unwrap().to_path_buf();
    let help = Help {
        wanted: &|_| on,
        paths: &paths,
    };
    super::accept(file, &help, path)
}

fn accept(file: &StateFile, archive: &Path, path: &str) -> Result<String> {
    accept_with(true, file, archive, path)
}

fn kinds(bad: &[Finding]) -> Vec<(String, Kind)> {
    let mut out: Vec<_> = bad.iter().map(|f| (f.at.path(), f.kind)).collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn one(path: &str, kind: Kind) -> Vec<(String, Kind)> {
    vec![(path.to_string(), kind)]
}

#[test]
fn rot_is_found_in_every_kind_of_file_and_a_healed_one_leaves_the_list() {
    let fx = Fx::new();
    // Where the jobs publish, not where verify thinks they do.
    let publish = |kind: &JobKind, files: &[(&str, &[u8])]| {
        let (name, base) = Public::versioned_dir(kind, &fx.paths.mnt).unwrap();
        let unit = base.join(name);
        let unit = unit.strip_prefix(fx.paths.archive()).unwrap();
        fx.version(unit.to_str().unwrap(), V1, files);
    };
    publish(
        &JobKind::Set { set: "demo".into() },
        &[("s/a.bin", b"payload"), ("s/a.bin.sig", b"signature")],
    );
    publish(&JobKind::Kit, &[("age/age.tar.gz", b"age")]);
    fx.tree(
        KIT,
        &[("README.txt", b"read me"), ("KIT.toml", b"format = 3\n")],
    );
    std::fs::write(fx.path("kit/mine.txt"), b"a person's").unwrap();
    let sum = fx.run();
    assert_eq!(kinds(&sum.bad), []);
    assert_eq!((sum.files, sum.unlisted), (7, 1));

    for rel in [
        "public/demo/2026-12-01/s/a.bin",
        "public/demo/2026-12-01/s/a.bin.sig",
        ".state/kit/2026-12-01/age/age.tar.gz",
        "kit/README.txt",
    ] {
        fx.rot(rel);
        assert_eq!(fx.found(), one(rel, Kind::Mismatch));
        // A second flip restores it.
        fx.rot(rel);
        assert_eq!(fx.found(), [], "{rel}");
    }
}

#[test]
fn a_missing_file_a_missing_record_and_a_pruned_version() {
    let fx = Fx::new();
    for v in [V1, V2] {
        fx.version("public/demo", v, &[("s/a.bin", b"a"), ("s/b.bin", b"b")]);
    }
    assert_eq!(fx.found(), []);

    std::fs::remove_file(fx.path("public/demo/2026-12-01/s/a.bin")).unwrap();
    assert_eq!(
        fx.found(),
        one("public/demo/2026-12-01/s/a.bin", Kind::Missing)
    );
    std::fs::remove_dir_all(fx.path("public/demo/2026-12-01")).unwrap();
    assert_eq!(fx.found(), [], "a pruned version takes its findings along");
    assert_eq!(fx.file().load().unwrap().records.len(), 1);

    std::fs::remove_file(fx.path("public/demo/2026-12-08-2/SET.toml")).unwrap();
    let set_toml = one("public/demo/2026-12-08-2/SET.toml", Kind::Record);
    assert_eq!(fx.found(), set_toml);
    fx.version("public/other", V1, &[("s/a.bin", b"a")]);
    std::fs::remove_file(fx.path("public/other/2026-12-01/SET.toml")).unwrap();
    let mut both = set_toml;
    both.push(("public/other/2026-12-01/SET.toml".into(), Kind::Record));
    assert_eq!(fx.found(), both);

    std::fs::remove_file(fx.path("public/other/2026-12-01/SHA256SUMS")).unwrap();
    // The version's files can no longer be judged, so what was known of them stays listed.
    both.push(("public/other/2026-12-01/SHA256SUMS".into(), Kind::Record));
    assert_eq!(fx.found(), both);
}

#[test]
fn a_changed_sums_file_is_one_finding_until_it_is_accepted() {
    let fx = Fx::new();
    fx.version("public/demo", V1, &[("s/a.bin", b"a"), ("s/b.bin", b"b")]);
    assert_eq!(fx.found(), []);
    let sums = "public/demo/2026-12-01/SHA256SUMS";
    let text = std::fs::read_to_string(fx.path(sums)).unwrap();
    let digit = if text.starts_with('0') { "1" } else { "0" };
    std::fs::write(fx.path(sums), format!("{digit}{}", &text[1..])).unwrap();
    assert_eq!(fx.found(), one(sums, Kind::Record));

    let accept = |p: &str| accept(&fx.file(), &fx.paths.archive(), p);
    assert!(
        accept("public/demo/2026-12-01/s/a.bin").is_err(),
        "no such finding"
    );
    accept(sums).unwrap();
    assert_eq!(fx.file().load().unwrap().bad, []);

    // Its files are held to the accepted sums, and a file that fails them stays a finding.
    let a = "public/demo/2026-12-01/s/a.bin";
    assert_eq!(fx.found(), one(a, Kind::Mismatch));
    let e = accept(a).unwrap_err().to_string();
    assert!(e.contains("hide the damage"), "{e}");
    assert_eq!(fx.file().load().unwrap().bad.len(), 1);

    // Changed again since it was reported: not what the person looked at.
    std::fs::write(fx.path(sums), &text).unwrap();
    fx.run();
    std::fs::write(fx.path(sums), format!("{text}{}  s/c.bin\n", sha(b"c"))).unwrap();
    let e = accept(sums).unwrap_err().to_string();
    assert!(e.contains("changed again"), "{e}");
}

#[test]
fn a_version_published_again_under_its_name_is_a_new_baseline() {
    let fx = Fx::new();
    let dir = "public/demo/2026-12-01";
    let publish = |fetched: &str, a: &[u8]| {
        let set = format!("set = \"demo\"\nfetched = \"{fetched}\"\n");
        fx.tree(dir, &[("s/a.bin", a), ("SET.toml", set.as_bytes())]);
    };
    publish("2026-12-01T08:00:00Z", b"a");
    assert_eq!(fx.found(), []);
    std::fs::remove_dir_all(fx.path(dir)).unwrap();
    assert_eq!(fx.found(), one("public/demo", Kind::Missing));
    publish("2026-12-01T09:00:00Z", b"b");
    assert_eq!(fx.found(), []);

    // The new one is held to its own sums from then on.
    let sums = "public/demo/2026-12-01/SHA256SUMS";
    fx.rot("public/demo/2026-12-01/s/a.bin");
    assert_eq!(
        fx.found(),
        one("public/demo/2026-12-01/s/a.bin", Kind::Mismatch)
    );
    // The same publish with other sums, as a person's `sha256sum` over the rot makes them.
    publish("2026-12-01T09:00:00Z", b"c");
    let changed = fx.found();
    assert!(
        changed.contains(&(sums.to_string(), Kind::Record)),
        "{changed:?}"
    );
    // Another date in SET.toml means nothing while the sums do not vouch for it.
    let set = "set = \"demo\"\nfetched = \"2026-12-01T10:00:00Z\"\n";
    std::fs::write(fx.path(dir).join("SET.toml"), set).unwrap();
    assert_eq!(fx.found(), changed);

    // Accepted sums learn their publish on the next run, so the next one is told apart too.
    publish("2026-12-01T09:00:00Z", b"c");
    accept(&fx.file(), &fx.paths.archive(), sums).unwrap();
    assert_eq!(fx.found(), []);
    publish("2026-12-01T11:00:00Z", b"d");
    assert_eq!(fx.found(), []);
}

#[test]
fn a_sums_file_cut_short_is_a_finding_at_first_sight() {
    let fx = Fx::new();
    fx.version("public/demo", V1, &[("s/a.bin", b"a")]);
    let sums = "public/demo/2026-12-01/SHA256SUMS";
    let text = std::fs::read(fx.path(sums)).unwrap();
    // The second loses SET.toml's line whole, which leaves a list that parses.
    let line = text.iter().position(|b| *b == b'\n').unwrap() + 1;
    for bad in [
        &text[..text.len() - 4],
        &text[..line],
        b"",
        b"zz  s/a.bin\n",
    ] {
        std::fs::write(fx.path(sums), bad).unwrap();
        assert_eq!(fx.found(), one(sums, Kind::Record));
        assert!(accept(&fx.file(), &fx.paths.archive(), sums).is_err());
        assert!(fx.file().load().unwrap().records.is_empty());
    }
}

#[test]
fn a_set_that_is_gone_is_missing_until_accepted_or_unwanted() {
    let fx = Fx::new();
    for s in ["public/demo", "public/old", "public/other"] {
        fx.version(s, V1, &[("s/a.bin", b"a")]);
    }
    assert_eq!(fx.found(), []);
    fx.unwanted.borrow_mut().push("public/old".into());
    for s in ["public/demo", "public/old"] {
        std::fs::remove_dir_all(fx.path(s)).unwrap();
    }
    assert_eq!(fx.found(), one("public/demo", Kind::Missing));
    accept(&fx.file(), &fx.paths.archive(), "public/demo").unwrap();
    assert_eq!(fx.found(), []);
    let st = fx.file().load().unwrap();
    assert_eq!(st.units.into_keys().collect::<Vec<_>>(), ["public/other"]);

    std::fs::remove_dir_all(fx.paths.archive()).unwrap();
    let e = fx.run_with(&|| true, &|| false).unwrap_err();
    assert!(!e.is::<Halt>(), "{e:#}");
    let e = fx.run_with(&|| false, &|| false).unwrap_err();
    assert_eq!(e.downcast_ref(), Some(&Halt::NoDrive));
}

#[test]
fn nothing_is_accepted_while_a_run_would_put_it_back() {
    let fx = Fx::new();
    for s in ["public/demo", "public/other"] {
        fx.version(s, V1, &[("s/a.bin", b"a")]);
    }
    assert_eq!(fx.found(), []);
    std::fs::remove_dir_all(fx.path("public/demo")).unwrap();
    assert_eq!(fx.found(), one("public/demo", Kind::Missing));

    // `stop` is first asked in public/other, after the gone set was looked at again.
    let accepted = RefCell::new(Vec::new());
    let mut paths = fx.paths.clone();
    status::job(&mut paths, "verify", |_| {
        fx.run_with(&|| true, &|| {
            let res = accept_between_runs(&fx.paths, &fx.drive, "public/demo");
            accepted.borrow_mut().push(res.map_err(|e| e.to_string()));
            false
        })
        .map(drop)
    })
    .unwrap();
    let accepted = accepted.into_inner();
    assert_ne!(accepted, [], "it was tried");
    for res in accepted {
        let e = res.unwrap_err();
        assert!(e.contains("in progress"), "{e}");
    }
    assert_eq!(
        kinds(&fx.file().load().unwrap().bad),
        one("public/demo", Kind::Missing)
    );
}

/// `recheck` holds no lock `--accept` waits for: what was accepted while it read must stay so.
#[test]
fn a_recheck_does_not_put_back_what_was_accepted_meanwhile() {
    let set = "public/demo";
    let units = [set.to_string()];
    let sums = "public/demo/2026-12-01/SHA256SUMS";
    let b = "public/demo/2026-12-08-2/s/b.bin";
    let new = || {
        let fx = Fx::new();
        for v in [V1, V2] {
            fx.version(set, v, &[("s/a.bin", b"a"), ("s/b.bin", b"b")]);
        }
        assert_eq!(fx.found(), []);
        fx.rot(b);
        fx
    };

    // A changed list, accepted while the damaged file is read.
    let fx = new();
    let text = std::fs::read_to_string(fx.path(sums)).unwrap();
    std::fs::write(fx.path(sums), format!("{text}{}  s/c.bin\n", sha(b"c"))).unwrap();
    let mut both = one(sums, Kind::Record);
    both.push((b.into(), Kind::Mismatch));
    assert_eq!(fx.found(), both);
    let asked = Cell::new(false);
    let stop = || {
        if !asked.replace(true) {
            accept_between_runs(&fx.paths, &fx.drive, sums).unwrap();
        }
        false
    };
    recheck(&fx.paths, &fx.drive, &units, &|| true, &stop).unwrap();
    assert!(asked.get());
    assert_eq!(
        kinds(&fx.file().load().unwrap().bad),
        one(b, Kind::Mismatch)
    );

    // The whole set, accepted as gone once the recheck has seen that it is.
    let fx = new();
    fx.run();
    std::fs::remove_dir_all(fx.path(set)).unwrap();
    fx.run();
    let here = || {
        let _ = accept_between_runs(&fx.paths, &fx.drive, set);
        true
    };
    recheck(&fx.paths, &fx.drive, &units, &here, &|| false).unwrap();
    let st = fx.file().load().unwrap();
    assert_eq!(st.bad, []);
    assert!(st.units.is_empty());
}

/// A drive that is failing: what a repair put there read back right once and is bad now.
#[test]
fn a_stop_between_two_looks_keeps_the_finding_of_a_replaced_file() {
    // Asked before the file, before its bytes and before its end, then again for the second look.
    for n in 1..=5 {
        let fx = Fx::new();
        fx.version("public/demo", V1, &[("s/a.bin", b"a")]);
        let path = format!("public/demo/{V1}/s/a.bin");
        fx.rot(&path);
        assert_eq!(fx.found(), one(&path, Kind::Mismatch));
        let placed = BTreeSet::from([at("public/demo", V1, "s/a.bin")]);
        let units = ["public/demo".to_string()];
        let asked = Cell::new(0);
        let stop = || {
            asked.set(asked.get() + 1);
            asked.get() >= n
        };
        let e = recheck_placed(&fx.paths, &fx.drive, &units, &placed, &|| true, &stop).unwrap_err();
        assert!(e.is::<crate::queue::Stopped>());
        let left = kinds(&fx.file().load().unwrap().bad);
        let want = if n > 3 {
            one(&path, Kind::Mismatch)
        } else {
            vec![]
        };
        assert_eq!(left, want, "stopped at {n}");
    }
}

/// A repair renames good files into place and takes their findings off the list while a run is
/// between reading the old ones and saving what it saw.
#[test]
fn a_file_mended_while_a_run_holds_the_old_verdict_is_no_finding() {
    let set = "public/demo";
    let (a, b) = (
        "public/demo/2026-12-01/s/a.bin",
        "public/demo/2026-12-01/s/b.bin",
    );
    for listed in [false, true] {
        for gone in [false, true] {
            // `here` is asked once for each file that was bad twice.
            for during in [1, 2] {
                let fx = Fx::new();
                fx.version(set, V1, &[("s/a.bin", b"a"), ("s/b.bin", b"b")]);
                assert_eq!(fx.found(), []);
                if gone {
                    std::fs::remove_file(fx.path(a)).unwrap();
                } else {
                    fx.rot(a);
                }
                fx.rot(b);
                if listed {
                    assert_eq!(fx.run().bad.len(), 2);
                }
                let asked = Cell::new(0);
                let here = || {
                    asked.set(asked.get() + 1);
                    if asked.get() == during {
                        std::fs::write(fx.path("good"), b"a").unwrap();
                        std::fs::rename(fx.path("good"), fx.path(a)).unwrap();
                        let units = [set.to_string()];
                        recheck(&fx.paths, &fx.drive, &units, &|| true, &|| false).unwrap();
                    }
                    true
                };
                let sum = fx.run_with(&here, &|| false).unwrap();
                assert_eq!(
                    kinds(&sum.bad),
                    one(b, Kind::Mismatch),
                    "listed {listed}, gone {gone}, during {during}"
                );
            }
        }
    }
}

/// An assembly that waits for the kit's lock finds the verdicts saved and nothing of the kit open,
/// swaps it and looks at the findings again, as the kit job does.
#[test]
fn a_kit_built_again_before_its_verdicts_are_saved_has_no_findings() {
    let fx = Fx::new();
    let files: [(&str, &[u8]); 2] = [("README.txt", b"read me"), ("KIT.toml", b"format = 3\n")];
    fx.tree(KIT, &files);
    fx.tree("kit-new", &files);
    fx.version("public/demo", V1, &[("s/a.bin", b"a")]);
    assert_eq!(fx.found(), []);
    fx.rot("kit/README.txt");
    let assembly = RefCell::new(None);
    let here = || {
        assembly.borrow_mut().get_or_insert_with(|| {
            // Holds the run back before the save.
            let state = status::lock(&fx.paths.lock_file("verify-state")).unwrap();
            let (paths, drive) = (fx.paths.clone(), fx.drive.clone());
            std::thread::spawn(move || {
                let lock = paths.lock_file("kit");
                // A run that lets go of the kit before it saves would do so within this.
                for _ in 0..50 {
                    assert!(status::try_lock(&lock).unwrap().is_none(), "not saved yet");
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                drop(state);
                let held = status::lock(&lock).unwrap();
                assert_eq!(
                    listed(&paths, &drive),
                    [("kit/README.txt".into(), String::new())]
                );
                let kit = paths.archive().join(KIT);
                assert_eq!(open_below(&kit), [""; 0]);
                std::fs::rename(&kit, kit.with_file_name("kit-old")).unwrap();
                std::fs::rename(kit.with_file_name("kit-new"), &kit).unwrap();
                drop(held);
                recheck(&paths, &drive, &[KIT.to_string()], &|| true, &|| false).unwrap();
            })
        });
        true
    };
    // The run is still going, at a file of the next unit, when the assembly is through.
    let progress = |p: &Passed| {
        if p.at.unit != KIT
            && let Some(done) = assembly.borrow_mut().take()
        {
            done.join().unwrap();
        }
    };
    let sum = run(&Env {
        paths: &fx.paths,
        drive: &fx.drive,
        id: BY_HAND,
        full: true,
        wanted: &|_| true,
        here: &here,
        stop: &|| false,
        say: &|_| {},
        progress: &progress,
    })
    .unwrap();
    assert!(fx.path("kit-old").exists());
    assert_eq!(sum.bad, []);
    assert_eq!(fx.found(), []);
}

/// What this process has open below `dir`. Windows has no such list, but there the rename of a
/// directory fails for it.
fn open_below(dir: &Path) -> Vec<String> {
    let Ok(fds) = std::fs::read_dir("/proc/self/fd") else {
        return Vec::new();
    };
    fds.filter_map(|fd| std::fs::read_link(fd.ok()?.path()).ok())
        .filter(|p| p.starts_with(dir))
        .map(|p| p.display().to_string())
        .collect()
}

/// Whoever is about to rename a directory waits for one chunk, not for the file, and the file is
/// read again behind it.
#[test]
fn a_run_lets_a_mover_through_between_two_chunks() {
    for rotted in [false, true] {
        let fx = Fx::new();
        let data = vec![7; 4 * CHUNK];
        fx.version("public/demo", V1, &[("s/a.bin", &data)]);
        let path = format!("public/demo/{V1}/s/a.bin");
        if rotted {
            fx.rot(&path);
        }
        // Once in the first look at the file and once in the second.
        for at_ask in [4, 9] {
            let asked = Cell::new(0);
            let mover = RefCell::new(None);
            let stop = || {
                asked.set(asked.get() + 1);
                if asked.get() == at_ask {
                    let gate = Gate::new(&fx.paths);
                    let (inner, dir) = (gate.clone(), fx.path("public/demo"));
                    let thread = std::thread::spawn(move || {
                        let _moving = inner.moving(&|| false).unwrap().unwrap();
                        assert_eq!(open_below(&dir), [""; 0]);
                        let aside = dir.with_file_name("aside");
                        std::fs::rename(&dir, &aside).unwrap();
                        std::fs::rename(&aside, &dir).unwrap();
                    });
                    while !gate.wanted() && !thread.is_finished() {
                        std::thread::yield_now();
                    }
                    mover.replace(Some(thread));
                }
                // The mover is through before the run is.
                assert!(asked.get() < at_ask + 3 || mover.borrow().as_ref().unwrap().is_finished());
                false
            };
            let sum = fx.run_with(&|| true, &stop).unwrap();
            mover.into_inner().unwrap().join().unwrap();
            let want = if rotted {
                one(&path, Kind::Mismatch)
            } else {
                vec![]
            };
            assert_eq!(kinds(&sum.bad), want, "at {at_ask}");
        }
    }
}

#[test]
fn a_version_pruned_or_a_drive_pulled_while_reading_is_no_finding() {
    let fx = Fx::new();
    fx.version("public/demo", V1, &[("s/a.bin", b"a"), ("s/b.bin", b"b")]);
    fx.version("public/demo", V2, &[("s/a.bin", b"a"), ("s/b.bin", b"b")]);
    // `stop` is first asked once the unit is listed.
    let sum = fx
        .run_with(&|| true, &|| {
            let _ = std::fs::remove_dir_all(fx.path("public/demo/2026-12-01"));
            false
        })
        .unwrap();
    assert_eq!(sum.bad, []);

    let here = Cell::new(true);
    let e = fx
        .run_with(&|| here.get(), &|| {
            let _ = std::fs::remove_dir_all(fx.paths.archive());
            here.set(false);
            false
        })
        .unwrap_err();
    assert_eq!(e.downcast_ref(), Some(&Halt::NoDrive));
    assert_eq!(fx.file().load().unwrap().bad, []);
}

#[cfg(unix)]
fn link_dir(to: &Path, at: &Path) {
    std::os::unix::fs::symlink(to, at).unwrap();
}

#[cfg(unix)]
fn unlink_dir(at: &Path) {
    std::fs::remove_file(at).unwrap();
}

/// A junction: a symlink needs a privilege there.
#[cfg(windows)]
fn link_dir(to: &Path, at: &Path) {
    let out = std::process::Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .args([at, to])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
}

#[cfg(windows)]
fn unlink_dir(at: &Path) {
    std::fs::remove_dir(at).unwrap();
}

/// A full run that finds nothing on a drive that went away: what it does not see is still unread.
#[test]
fn a_drive_that_goes_at_the_start_of_a_run_keeps_what_is_still_unread() {
    let fx = Fx::new();
    for unit in ["public/a", "public/b", "public/c"] {
        fx.version(unit, V1, &[("s/a.bin", b"a")]);
    }
    let asked = Cell::new(0);
    let stop = || {
        asked.set(asked.get() + 1);
        asked.get() > 3
    };
    let e = fx.run_with(&|| true, &stop).unwrap_err();
    assert_eq!(e.downcast_ref(), Some(&Halt::Stopped));
    let unread = || fx.file().load().unwrap().unread;
    let before = unread();
    assert!(before.contains("public/c"), "{before:?}");

    // Told that it goes on with the last run, before it looks at the drive.
    let archive = fx.paths.archive();
    let e = run(&Env {
        paths: &fx.paths,
        drive: &fx.drive,
        id: BY_HAND,
        full: true,
        wanted: &|_| true,
        here: &|| archive.exists(),
        stop: &|| false,
        say: &|_| {
            let _ = std::fs::rename(&archive, archive.with_extension("away"));
        },
        progress: &|_| {},
    })
    .unwrap_err();
    assert_eq!(e.downcast_ref(), Some(&Halt::NoDrive));
    assert_eq!(unread(), before);
}

/// The answer that the drive is there may be out of date a moment later.
#[test]
fn a_drive_that_goes_after_it_was_asked_for_is_no_prune() {
    let dir = "public/demo/2026-12-01";
    for (rel, kind) in [("s/a.bin", Kind::Mismatch), (SUMS, Kind::Record)] {
        let fx = Fx::new();
        for v in [V1, V2] {
            fx.version("public/demo", v, &[("s/a.bin", b"a")]);
        }
        assert_eq!(fx.found(), []);
        let rel = format!("{dir}/{rel}");
        fx.rot(&rel);
        assert_eq!(fx.found(), one(&rel, kind));

        // The run has a file open here. A real unplug does not ask, but Windows renames no
        // directory above an open file, so the drive is a link that goes.
        let mnt = &fx.paths.mnt;
        let disk = mnt.with_file_name("disk");
        std::fs::rename(mnt, &disk).unwrap();
        link_dir(&disk, mnt);
        let archive = fx.paths.archive();
        let here = || {
            let there = archive.exists();
            if there {
                unlink_dir(mnt);
            }
            there
        };
        let e = fx.run_with(&here, &|| false).unwrap_err();
        assert_eq!(e.downcast_ref(), Some(&Halt::NoDrive));
        let st = fx.file().load().unwrap();
        assert_eq!(kinds(&st.bad), one(&rel, kind));
        assert_eq!(st.records.len(), 2, "{rel}");
    }
}

#[test]
fn a_kit_list_that_lost_lines_is_a_finding_and_one_with_more_is_not() {
    let fx = Fx::new();
    let files: [(&str, &[u8]); 3] = [
        ("README.txt", b"read me"),
        ("age/age.tar.gz", b"age"),
        ("scripts/restore.sh", b"restore"),
    ];
    let mut lines = String::new();
    for (rel, data) in files {
        let _ = writeln!(lines, "{}  {rel}", sha(data));
    }
    let toml = format!("format = 3\nlisted = \"{}\"\n", sha(lines.as_bytes()));
    let mut all = vec![("KIT.toml", toml.as_bytes())];
    all.extend(files);
    fx.tree(KIT, &all);
    assert_eq!(fx.found(), []);

    let sums = "kit/SHA256SUMS";
    let good = std::fs::read_to_string(fx.path(sums)).unwrap();
    let lines: Vec<&str> = good.split_inclusive('\n').collect();
    fx.put("kit/mine.txt", b"a person's");
    let mine = format!("{}  mine.txt\n", sha(b"a person's"));
    for (case, text) in [
        ("cut after the first line", lines[..1].concat()),
        ("cut before the last line", lines[..3].concat()),
        ("without KIT.toml's line", lines[1..].concat()),
        ("a line lost and one added", lines[..3].concat() + &mine),
    ] {
        std::fs::write(fx.path(sums), text).unwrap();
        assert_eq!(fx.found(), one(sums, Kind::Record), "{case}");
    }

    std::fs::write(fx.path(sums), good + &mine).unwrap();
    assert_eq!(fx.found(), []);
    fx.rot("kit/mine.txt");
    assert_eq!(fx.found(), one("kit/mine.txt", Kind::Mismatch));
}

#[cfg(unix)]
#[test]
fn a_file_linked_into_two_versions_is_read_once() {
    let fx = Fx::new();
    let big = vec![7u8; 3 * CHUNK + 5];
    fx.version("public/demo", V1, &[("s/a.bin", &big)]);
    fx.version("public/demo", V2, &[("s/a.bin", &big)]);
    let (a, b) = (
        fx.path("public/demo/2026-12-01/s/a.bin"),
        fx.path("public/demo/2026-12-08-2/s/a.bin"),
    );
    std::fs::remove_file(&b).unwrap();
    std::fs::hard_link(&a, &b).unwrap();
    let small = 2 * b"set = \"x\"\n".len() as u64;
    let sum = fx.run();
    assert_eq!(sum.bad, []);
    assert_eq!((sum.files, sum.read), (4, big.len() as u64 + small));

    // Rot shows in both, for one read and one confirming read.
    fx.rot("public/demo/2026-12-01/s/a.bin");
    let sum = fx.run();
    assert_eq!(sum.bad.len(), 2);
    assert_eq!(sum.read, 2 * big.len() as u64 + small);
}

#[test]
fn a_stopped_run_goes_on_and_comes_round_once() {
    let fx = Fx::new();
    for u in ["public/a", "public/b", "public/c"] {
        fx.version(u, V1, &[("s/1", b"1"), ("s/2", b"2")]);
    }
    // A full round leaves the cursor at the end; move it into the middle.
    fx.run();
    let middle = at("public/b", V1, "s/1");
    fx.file()
        .edit(|st| {
            st.cursor = Some(middle.clone());
            Ok(())
        })
        .unwrap();

    let mut files = 0;
    let mut stops = 0;
    loop {
        // Each run gets through two files: `stop` is asked before a file and per chunk.
        let asked = Cell::new(0);
        let before = fx.file().load().unwrap().cursor;
        let res = fx.run_with(&|| true, &|| {
            asked.set(asked.get() + 1);
            asked.get() > 6
        });
        match res {
            Ok(sum) => {
                files += sum.files;
                break;
            }
            Err(e) => {
                assert_eq!(e.downcast_ref(), Some(&Halt::Stopped));
                let st = fx.file().load().unwrap();
                assert_ne!(st.cursor, before, "it got on");
                assert_eq!(st.runs[BY_HAND].start, Some(middle.clone()));
                files += 2;
                stops += 1;
                assert!(stops < 9, "it comes round");
            }
        }
    }
    assert!(stops >= 3, "{stops}");
    assert_eq!(files, 9, "every file once");
    let st = fx.file().load().unwrap();
    assert_eq!((st.cursor, st.runs.len()), (Some(middle), 0));
    assert!(st.units.values().all(Option::is_some));
}

#[cfg(unix)]
#[test]
fn a_unit_that_cannot_be_listed_does_not_block_the_later_ones() {
    use std::os::unix::fs::PermissionsExt;
    let fx = Fx::new();
    for u in ["public/a", "public/b"] {
        fx.version(u, V1, &[("s/1", b"1")]);
    }
    let mode = |m| {
        std::fs::set_permissions(fx.path("public/a"), std::fs::Permissions::from_mode(m)).unwrap();
    };
    mode(0o000);
    fx.rot("public/b/2026-12-01/s/1");
    let found = fx.found();
    mode(0o700);
    assert_eq!(
        found,
        [
            ("public/a".to_string(), Kind::Unreadable),
            ("public/b/2026-12-01/s/1".to_string(), Kind::Mismatch)
        ]
    );
    assert_eq!(fx.found(), one("public/b/2026-12-01/s/1", Kind::Mismatch));
}

#[cfg(unix)]
#[test]
fn a_damaged_directory_is_a_finding_and_the_rest_is_still_read() {
    let set_rot = "public/demo/2026-12-01/s/a.bin";
    for dir in [".state/kit", ".state", "public"] {
        for link in [false, true] {
            // A drive already known, and one seen for the first time.
            for known in [false, true] {
                let fx = Fx::new();
                fx.version("public/demo", V1, &[("s/a.bin", b"a")]);
                fx.version(KIT_INPUTS, V1, &[("age/age.tar.gz", b"age")]);
                let kit: [(&str, &[u8]); 2] =
                    [("README.txt", b"read me"), ("KIT.toml", b"format = 3\n")];
                fx.tree(KIT, &kit);
                if known {
                    assert_eq!(fx.found(), []);
                }
                fx.rot(set_rot);
                fx.rot("kit/README.txt");
                let aside = fx.paths.mnt.join("aside");
                std::fs::rename(fx.path(dir), &aside).unwrap();
                if link {
                    std::os::unix::fs::symlink(&aside, fx.path(dir)).unwrap();
                } else {
                    std::fs::write(fx.path(dir), b"").unwrap();
                }

                let mut want = vec![("kit/README.txt".to_string(), Kind::Mismatch)];
                if dir == "public" {
                    want.push((dir.into(), Kind::Unreadable));
                    if known {
                        want.push(("public/demo".into(), Kind::Unreadable));
                    }
                } else {
                    want.insert(0, (KIT_INPUTS.into(), Kind::Unreadable));
                    want.push((set_rot.into(), Kind::Mismatch));
                }
                let case = format!("{dir}, link {link}, known {known}");
                assert_eq!(fx.found(), want, "{case}");
                assert_eq!(fx.found(), want, "again: {case}");

                std::fs::remove_file(fx.path(dir)).unwrap();
                std::fs::rename(&aside, fx.path(dir)).unwrap();
                fx.rot(set_rot);
                fx.rot("kit/README.txt");
                assert_eq!(fx.found(), [], "healed: {case}");
            }
        }
    }

    // The archive itself is another matter: nothing under it can be believed.
    let fx = Fx::new();
    let aside = fx.paths.mnt.join("aside");
    std::fs::rename(fx.paths.archive(), &aside).unwrap();
    std::os::unix::fs::symlink(&aside, fx.paths.archive()).unwrap();
    assert!(fx.run_with(&|| true, &|| false).is_err());
}

#[cfg(unix)]
#[test]
fn a_link_is_never_followed() {
    let fx = Fx::new();
    fx.version("public/demo", V1, &[("s/a.bin", b"a")]);
    let outside = fx.paths.mnt.join("elsewhere");
    std::fs::write(&outside, b"a").unwrap();
    let a = fx.path("public/demo/2026-12-01/s/a.bin");
    std::fs::remove_file(&a).unwrap();
    std::os::unix::fs::symlink(&outside, &a).unwrap();
    assert_eq!(
        fx.found(),
        one("public/demo/2026-12-01/s/a.bin", Kind::Unreadable)
    );
}

#[cfg(unix)]
#[test]
fn a_version_that_is_no_directory_any_more_is_a_finding_not_a_prune() {
    let fx = Fx::new();
    let (v1, v2) = ("public/demo/2026-12-01", "public/demo/2026-12-08-2");
    for v in [V1, V2] {
        fx.version("public/demo", v, &[("s/a.bin", b"a")]);
    }
    assert_eq!(fx.found(), []);
    // Rot known from before stays listed too: nothing says it healed.
    fx.rot("public/demo/2026-12-01/s/a.bin");
    let rotted = ("public/demo/2026-12-01/s/a.bin".to_string(), Kind::Mismatch);
    assert_eq!(fx.found(), std::slice::from_ref(&rotted));

    let aside = fx.paths.mnt.join("aside");
    std::fs::rename(fx.path(v1), &aside).unwrap();
    std::fs::write(fx.path(v1), b"").unwrap();
    let both = [(v1.to_string(), Kind::Unreadable), rotted];
    assert_eq!(fx.found(), both);
    assert_eq!(fx.file().load().unwrap().records.len(), 2);
    std::fs::remove_file(fx.path(v1)).unwrap();
    std::os::unix::fs::symlink(&aside, fx.path(v1)).unwrap();
    assert_eq!(fx.found(), both, "not read through the link");
    assert!(accept(&fx.file(), &fx.paths.archive(), v1).is_err());

    // The only version left is no reason to call the set gone.
    std::fs::remove_dir_all(fx.path(v2)).unwrap();
    assert_eq!(fx.found(), both);

    std::fs::remove_file(fx.path(v1)).unwrap();
    std::fs::rename(&aside, fx.path(v1)).unwrap();
    fx.rot("public/demo/2026-12-01/s/a.bin");
    assert_eq!(fx.found(), []);
}

#[test]
fn too_many_findings_fail_the_run_and_keep_the_cursor() {
    let fx = Fx::new();
    let names: Vec<String> = (0..=MAX_FINDINGS).map(|i| format!("s/{i:04}")).collect();
    let files: Vec<(&str, &[u8])> = names.iter().map(|n| (n.as_str(), &b"x"[..])).collect();
    fx.version("public/demo", V1, &files);
    std::fs::remove_dir_all(fx.path("public/demo/2026-12-01/s")).unwrap();
    // As many as the list holds are known already; the ring finds one more.
    fx.file()
        .edit(|st| {
            st.bad = names[..MAX_FINDINGS]
                .iter()
                .map(|n| Finding {
                    at: at("public/demo", V1, n),
                    kind: Kind::Missing,
                    expect: sha(b"x"),
                    size: None,
                    tried: String::new(),
                    found: String::new(),
                })
                .collect();
            Ok(())
        })
        .unwrap();
    let e = fx.run_with(&|| true, &|| false).unwrap_err().to_string();
    assert!(e.contains("the drive is failing"), "{e}");
    let st = fx.file().load().unwrap();
    assert_eq!(st.bad.len(), MAX_FINDINGS);
    assert!(
        st.cursor
            .is_none_or(|c| c < at("public/demo", V1, &names[MAX_FINDINGS]))
    );
}

#[test]
fn a_damaged_state_file_is_an_error_and_stays() {
    let fx = Fx::new();
    fx.version("public/demo", V1, &[("s/a.bin", b"a")]);
    fx.run();
    let path = fx.paths.verify.join("0123ABCD/state.json");
    assert!(path.is_file());
    for junk in [
        "{",
        r#"{"v":2,"cursor":null,"runs":{},"units":{},"records":{},"bad":[]}"#,
    ] {
        std::fs::write(&path, junk).unwrap();
        let e = format!("{:#}", fx.run_with(&|| true, &|| false).unwrap_err());
        assert!(e.contains("state.json"), "{e}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), junk);
    }
}

const TREE: &str = "public/demo/fedora";
const OLD: char = 'a';
const NEW: char = 'b';

fn payload(path: &str, data: &[u8]) -> mirror::Entry {
    mirror::Entry {
        path: path.into(),
        size: data.len() as u64,
        check: Check::Sha256(Sha256::digest(data).into()),
    }
}

/// live.tsv of generation `g`, at the tree or staged.
fn write_live(path: &Path, g: char, entries: &[mirror::Entry]) {
    let header = generation::Header {
        generation: g.to_string().repeat(64),
        files: entries.len() as u64,
        bytes: entries.iter().map(|e| e.size).sum(),
        at: Timestamp::UNIX_EPOCH,
        anchor_ts: vec![("repodata/repomd.xml".into(), 7)],
    };
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    generation::write_tsv(path, Some(&header), entries).unwrap();
}

impl Fx {
    fn put(&self, rel: &str, data: &[u8]) {
        let p = self.path(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, data).unwrap();
    }

    /// A repo tree with these files, as a mirror run's commit leaves it.
    fn repo(&self, files: &[(&str, &[u8])]) {
        for (rel, data) in files {
            self.put(&format!("{TREE}/{rel}"), data);
        }
        let entries: Vec<_> = files.iter().map(|(p, d)| payload(p, d)).collect();
        write_live(&live_path(&self.path(TREE)), OLD, &entries);
    }

    /// Commits a new generation of the tree: files whose bytes change are swapped in, new ones
    /// land before, the others go.
    fn next_generation(&self, files: &[(&str, &[u8])]) -> Result<()> {
        let tree = self.path(TREE);
        let id = NEW.to_string().repeat(64);
        let stage = generation::stage_dir(&tree, &id);
        let mut steps = Vec::new();
        let mut step = |path: &str, data: &[u8]| {
            let to = stage.join("meta").join(path);
            std::fs::create_dir_all(to.parent().unwrap()).unwrap();
            std::fs::write(to, data).unwrap();
            steps.push(generation::Step {
                path: path.into(),
                key: path.into(),
                files: vec![(path.into(), payload(path, data).check)],
                replace: Vec::new(),
            });
        };
        step("repodata/repomd.xml", b"new");
        for (p, d) in files {
            match std::fs::read(tree.join(p)) {
                Ok(have) if have == *d => {}
                Ok(_) => step(p, d),
                Err(_) => self.put(&format!("{TREE}/{p}"), d),
            }
        }
        let entries: Vec<_> = files.iter().map(|(p, d)| payload(p, d)).collect();
        write_live(&stage.join("live.tsv"), NEW, &entries);
        generation::commit_swap(
            &tree,
            generation::Journal {
                generation: id,
                steps,
            },
            || Ok(()),
        )
    }
}

#[test]
fn rot_in_a_repo_tree_is_found_by_either_checksum() {
    let fx = Fx::new();
    let (rpm, apk) = ("Packages/a.rpm", "x86_64/b-1-r0.apk");
    let b = alpine::tests::apk(&[], b"payload", None);
    fx.put(&format!("{TREE}/{rpm}"), b"rpm");
    fx.put(&format!("{TREE}/{apk}"), &b.bytes);
    let entries = [
        payload(rpm, b"rpm"),
        mirror::Entry {
            path: apk.into(),
            size: b.bytes.len() as u64,
            check: Check::ApkQ1(b.q1),
        },
    ];
    write_live(&live_path(&fx.path(TREE)), OLD, &entries);
    // Under no list, so not of the tree.
    fx.put(&format!("{TREE}/repodata/repomd.xml"), b"index");
    let sum = fx.run();
    assert_eq!((kinds(&sum.bad), sum.files), (vec![], 2));
    let st = fx.file().load().unwrap();
    assert_eq!(st.units.keys().collect::<Vec<_>>(), [TREE]);
    assert!(st.units[TREE].is_some());

    for rel in [rpm, apk] {
        let path = format!("{TREE}/{rel}");
        // The data member of the package, not its gzip header.
        let at = std::fs::read(fx.path(&path)).unwrap().len() - 1;
        fx.flip(&path, at);
        assert_eq!(fx.found(), one(&path, Kind::Mismatch));
        let e = accept(&fx.file(), &fx.paths.archive(), &path).unwrap_err();
        assert!(e.to_string().contains("run `preserver public demo`"), "{e}");
        fx.flip(&path, at);
        assert_eq!(fx.found(), [], "{rel}");
    }
    std::fs::remove_file(fx.path(TREE).join(rpm)).unwrap();
    assert_eq!(fx.found(), one(&format!("{TREE}/{rpm}"), Kind::Missing));
    fx.put(&format!("{TREE}/{rpm}"), b"rpm");
    assert_eq!(fx.found(), []);

    std::fs::remove_dir_all(fx.path(TREE)).unwrap();
    assert_eq!(fx.found(), one(TREE, Kind::Missing));
    fx.unwanted.borrow_mut().push(TREE.into());
    assert_eq!(fx.found(), []);
    assert!(fx.file().load().unwrap().units.is_empty());
}

#[test]
fn a_damaged_file_whose_source_is_off_is_not_offered_a_fetch() {
    let fx = Fx::new();
    fx.repo(&[("p/a", b"a")]);
    assert_eq!(fx.found(), []);
    let path = format!("{TREE}/p/a");
    fx.rot(&path);
    let bad = fx.run().bad;
    assert_eq!(kinds(&bad), one(&path, Kind::Mismatch));
    let on = findings(&bad);
    assert!(on.contains("run `preserver public demo`"), "{on}");
    assert!(on.contains("verify --repair`"), "{on}");
    let off = words(false, &bad);
    assert!(off.contains("its source is off"), "{off}");
    assert!(!off.contains("preserver public"), "{off}");
    assert!(!off.contains("--repair"), "{off}");
    let e = accept_with(false, &fx.file(), &fx.paths.archive(), &path).unwrap_err();
    let e = e.to_string();
    assert!(
        e.contains("its source is off") && !e.contains("preserver public"),
        "{e}"
    );
}

#[test]
fn a_damaged_live_tsv_is_one_finding_and_judges_no_file() {
    let fx = Fx::new();
    let live = format!("{TREE}/{LIVE}");
    let accept = || accept(&fx.file(), &fx.paths.archive(), &live);

    // A first mirror run, and at first sight lists that are not whole.
    std::fs::create_dir_all(fx.path(TREE).join(".preserver/staging")).unwrap();
    assert_eq!(fx.found(), []);
    assert!(fx.file().load().unwrap().units.is_empty());
    fx.repo(&[("p/a", b"a"), ("p/b", b"b")]);
    let good = std::fs::read(fx.path(&live)).unwrap();
    let last = good[..good.len() - 1].iter().rposition(|b| *b == b'\n');
    for bad in [
        &good[..good.len() - 3],
        &good[..=last.unwrap()],
        b"",
        b"x\n",
    ] {
        std::fs::write(fx.path(&live), bad).unwrap();
        assert_eq!(fx.found(), one(&live, Kind::Record));
        accept().unwrap_err();
    }
    std::fs::write(fx.path(&live), &good).unwrap();
    assert_eq!(fx.found(), []);

    // Rot found before stays known: a list that cannot be trusted does not heal it.
    fx.rot(&format!("{TREE}/p/b"));
    assert_eq!(fx.found(), one(&format!("{TREE}/p/b"), Kind::Mismatch));
    let mut text = good.clone();
    let digit = last.unwrap() - 10;
    let hash = good.iter().position(|b| *b == b'\n').unwrap() + 1 + "sha256:".len();
    assert!(digit > hash, "{}", String::from_utf8_lossy(&good));
    text[hash] = if text[hash] == b'0' { b'1' } else { b'0' };
    std::fs::write(fx.path(&live), &text).unwrap();
    let both = vec![
        (live.clone(), Kind::Record),
        (format!("{TREE}/p/b"), Kind::Mismatch),
    ];
    assert_eq!(fx.found(), both);
    std::fs::remove_file(fx.path(&live)).unwrap();
    assert_eq!(fx.found(), both, "a known tree that lost it");
    std::fs::write(fx.path(&live), &text).unwrap();
    fx.rot(&format!("{TREE}/p/b"));
    assert_eq!(fx.found(), both, "nothing is read while the list is bad");

    accept().unwrap();
    let a = one(&format!("{TREE}/p/a"), Kind::Mismatch);
    assert_eq!(fx.found(), a);
    // The accepted list is known by its generation: another one is a new baseline.
    fx.next_generation(&[("p/a", b"new"), ("p/b", b"b")])
        .unwrap();
    assert_eq!(fx.found(), []);
}

#[test]
fn a_generation_committed_while_a_tree_is_read_is_no_finding() {
    let fx = Fx::new();
    fx.repo(&[("p/a", b"a"), ("p/b", b"b"), ("p/c", b"c"), ("p/e", b"e")]);
    let asked = Cell::new(0);
    let sum = fx
        .run_with(&|| true, &|| {
            // Three times for `a`; then `b` is dropped and `c` changes under it.
            asked.set(asked.get() + 1);
            if asked.get() == 4 {
                let next: [(&str, &[u8]); 4] =
                    [("p/a", b"A"), ("p/c", b"C"), ("p/d", b"d"), ("p/e", b"e")];
                fx.next_generation(&next).unwrap();
            }
            false
        })
        .unwrap();
    assert_eq!(kinds(&sum.bad), []);
    // a, b, then c, d and e of the new one: the cursor stayed.
    assert_eq!(sum.files, 5);
    let st = fx.file().load().unwrap();
    assert_eq!(st.cursor, Some(at(TREE, "", "p/e")));
    assert!(
        st.records[&format!("{TREE}/")]
            .key
            .contains(&"b".repeat(64))
    );
    assert_eq!(fx.found(), []);
}

#[test]
fn a_tree_whose_swap_is_not_finished_is_left_alone() {
    for known in [false, true] {
        for steps in 1..6 {
            let fx = Fx::new();
            fx.repo(&[("p/a", b"a"), ("p/b", b"b")]);
            if known {
                assert_eq!(fx.found(), []);
            }
            let tree = fx.path(TREE);
            let crash = || {
                generation::crash::arm(&tree, steps);
                fx.next_generation(&[("p/a", b"A"), ("p/c", b"c")])
                    .unwrap_err();
                assert!(journal_path(&tree).is_file());
            };
            // Before the run, or after the tree was listed.
            let armed = Cell::new(!known);
            if armed.get() {
                crash();
            }
            let sum = fx
                .run_with(&|| true, &|| {
                    if !armed.replace(true) {
                        crash();
                    }
                    false
                })
                .unwrap();
            assert_eq!(kinds(&sum.bad), [], "{known} {steps}");
            assert_eq!(fx.found(), [], "{known} {steps}");
            generation::recover(&tree, || Ok(())).unwrap();
            assert_eq!(fx.found(), [], "{known} {steps}");
            assert!(fx.file().load().unwrap().units[TREE].is_some());
        }
    }
}

const GIT: &str = "public/demo/git/src.git";

impl Fx {
    /// Changes one byte and nothing else; again, and it is back.
    fn flip(&self, rel: &str, at: usize) {
        let p = self.path(rel);
        let mut data = std::fs::read(&p).unwrap();
        data[at] ^= 0x40;
        // Packs are read-only, so a new file.
        std::fs::remove_file(&p).unwrap();
        std::fs::write(p, data).unwrap();
    }

    fn src(&self) -> PathBuf {
        self.paths.mnt.join("src")
    }

    fn commit(&self, file: &str, data: &[u8]) {
        std::fs::write(self.src().join(file), data).unwrap();
        git(&self.src(), &["add", file]);
        git(&self.src(), &["commit", "-q", "-m", file]);
    }

    fn mirror(&self) {
        update(
            &self.path(GIT),
            &self.src().display().to_string(),
            Via::File,
            Trust::Drive,
            &AtomicBool::new(false),
            &|_| {},
        )
        .unwrap();
    }

    /// The queue's job for the mirror.
    fn mirror_job(&self, state: JobState) {
        let store = Store::new(self.paths.queue.clone());
        let kind = JobKind::Mirror {
            set: "demo".into(),
            source: "src".into(),
        };
        let mut job = store.create(&kind, &self.drive, 1).unwrap();
        job.state = state;
        store.save(&mut job).unwrap();
    }

    /// A mirror of one commit, and the path of its pack.
    fn git_mirror(&self) -> String {
        self.git_mirror_of("sha1")
    }

    fn git_mirror_of(&self, format: &str) -> String {
        std::fs::create_dir(self.src()).unwrap();
        let format = format!("--object-format={format}");
        git(&self.src(), &["init", "-q", "-b", "main", &format]);
        self.commit("a", b"one");
        git(&self.src(), &["tag", "v1"]);
        self.mirror();
        self.packs().remove(0)
    }

    fn packs(&self) -> Vec<String> {
        let p = published(&self.path(GIT)).unwrap().unwrap();
        let rel = |n: &String| format!("{GIT}/{}", pack_rel(n, "pack"));
        p.packs.iter().map(rel).collect()
    }
}

#[test]
fn damage_in_a_git_mirror_is_found() {
    damage_is_found_in("sha1");
}

#[test]
fn damage_in_a_sha256_git_mirror_is_found() {
    damage_is_found_in("sha256");
}

fn damage_is_found_in(format: &str) {
    let fx = Fx::new();
    let pack = fx.git_mirror_of(format);
    let idx = pack.replace(".pack", ".idx");
    let sum = fx.run();
    assert_eq!((kinds(&sum.bad), sum.files), (vec![], 3));
    let st = fx.file().load().unwrap();
    assert_eq!(st.units.keys().collect::<Vec<_>>(), [GIT]);

    for rel in [&pack, &idx] {
        // The first and the last byte included.
        let len = std::fs::read(fx.path(rel)).unwrap().len();
        for at in [0, len / 2, len - 30, len - 1] {
            fx.flip(rel, at);
            assert_eq!(fx.found(), one(rel, Kind::Mismatch), "{rel} {at}");
            fx.flip(rel, at);
        }
        let aside = fx.paths.mnt.join("aside");
        std::fs::rename(fx.path(rel), &aside).unwrap();
        assert_eq!(fx.found(), one(rel, Kind::Missing));
        std::fs::rename(&aside, fx.path(rel)).unwrap();
        assert_eq!(fx.found(), []);
    }

    // A pack the list does not name is the next mirror run's to check.
    fx.put(&format!("{GIT}/objects/pack/pack-1.pack"), b"junk");
    fx.put(&format!("{GIT}/objects/pack/pack-1.idx"), b"junk");
    assert_eq!(fx.found(), []);

    // A tip in no index, packed or loose.
    let refs = format!("{GIT}/packed-refs");
    let text = std::fs::read_to_string(fx.path(&refs)).unwrap();
    let tip = git(&fx.src(), &["rev-parse", "main"]);
    let other = "5".repeat(tip.len());
    std::fs::write(fx.path(&refs), text.replace(&tip, &other)).unwrap();
    assert_eq!(fx.found(), one(&refs, Kind::Mismatch));
    std::fs::write(fx.path(&refs), &text).unwrap();
    assert_eq!(fx.found(), []);
    let loose = format!("{GIT}/refs/heads/x/y");
    fx.put(&loose, format!("{other}\n").as_bytes());
    assert_eq!(fx.found(), one(&refs, Kind::Mismatch));
    std::fs::remove_file(fx.path(&loose)).unwrap();
    assert_eq!(fx.found(), []);
    fx.put(&loose, &[0; 41]);
    assert_eq!(fx.found(), one(&loose, Kind::Record));
    std::fs::remove_file(fx.path(&loose)).unwrap();

    let checked = format!("{GIT}/preserver-checked");
    let list = std::fs::read(fx.path(&checked)).unwrap();
    for bad in [&list[..list.len() - 1], b"../x.pack\n"] {
        std::fs::write(fx.path(&checked), bad).unwrap();
        assert_eq!(fx.found(), one(&checked, Kind::Record));
    }
    let shown = findings(&fx.run().bad);
    let how = format!("move {GIT} aside and run `preserver public demo`");
    assert_eq!(shown.matches(&how).count(), 1, "{shown}");
    std::fs::write(fx.path(&checked), list).unwrap();
    assert_eq!(fx.found(), []);
}

#[test]
fn a_whole_index_for_another_pack_is_a_finding() {
    let fx = Fx::new();
    let first = fx.git_mirror();
    fx.commit("b", b"two");
    fx.mirror();
    let other = fx.packs().into_iter().find(|p| *p != first).unwrap();
    assert_eq!(fx.found(), []);
    let idx = |p: &str| fx.path(&p.replace(".pack", ".idx"));
    std::fs::remove_file(idx(&other)).unwrap();
    std::fs::copy(idx(&first), idx(&other)).unwrap();
    let refs = format!("{GIT}/packed-refs");
    assert_eq!(
        fx.found(),
        [(other, Kind::Mismatch), (refs, Kind::Mismatch)]
    );
}

#[test]
fn a_git_mirror_run_meanwhile_is_no_finding() {
    let fx = Fx::new();
    let pack = fx.git_mirror();
    // Moved aside and fetched again from a source that has more, after the unit was listed.
    let asked = Cell::new(0);
    let sum = fx
        .run_with(&|| true, &|| {
            asked.set(asked.get() + 1);
            if asked.get() == 1 {
                std::fs::remove_dir_all(fx.path(GIT)).unwrap();
                fx.commit("b", b"two");
                fx.mirror();
            }
            false
        })
        .unwrap();
    assert_eq!(kinds(&sum.bad), []);
    assert!(!fx.path(&pack).exists(), "what was listed is gone");

    // Refs that change at every look: left, not reported and not taken as good.
    let pack = fx.packs().remove(0);
    std::fs::remove_file(fx.path(&pack)).unwrap();
    let refs = format!("{GIT}/packed-refs");
    let sum = fx
        .run_with(&|| true, &|| {
            let mut text = std::fs::read_to_string(fx.path(&refs)).unwrap();
            asked.set(asked.get() + 1);
            let _ = writeln!(text, "{:040x} refs/tags/w{}", asked.get(), asked.get());
            std::fs::write(fx.path(&refs), text).unwrap();
            false
        })
        .unwrap();
    assert_eq!(kinds(&sum.bad), []);
    assert!(fx.found().contains(&(pack, Kind::Missing)));
}

#[test]
fn a_git_mirror_that_lost_all_its_refs_is_a_finding() {
    let fx = Fx::new();
    fx.git_mirror();
    let refs = format!("{GIT}/packed-refs");
    let header = {
        let text = std::fs::read_to_string(fx.path(&refs)).unwrap();
        assert!(text.starts_with('#'), "{text}");
        text.lines().next().unwrap().to_owned() + "\n"
    };
    // Known or not, with the list of packs or without it.
    for known in [false, true] {
        for listed in [true, false] {
            let fx = Fx::new();
            fx.git_mirror();
            if known {
                assert_eq!(fx.found(), []);
            }
            if !listed {
                std::fs::remove_file(fx.path(GIT).join("preserver-checked")).unwrap();
            }
            for left in ["", &header] {
                std::fs::write(fx.path(&refs), left).unwrap();
                assert_eq!(fx.found(), one(&refs, Kind::Record), "{known} {listed}");
            }
            std::fs::remove_file(fx.path(&refs)).unwrap();
            assert_eq!(fx.found(), one(&refs, Kind::Record), "{known} {listed}");
            // The next mirror run mends it.
            fx.mirror();
            assert_eq!(fx.found(), [], "{known} {listed}");
        }
    }
}

#[test]
fn a_damaged_ref_list_that_is_then_emptied_is_one_finding() {
    let fx = Fx::new();
    fx.git_mirror();
    let refs = format!("{GIT}/packed-refs");
    let text = std::fs::read_to_string(fx.path(&refs)).unwrap();
    let tip = git(&fx.src(), &["rev-parse", "main"]);
    std::fs::write(fx.path(&refs), text.replace(&tip, &"5".repeat(40))).unwrap();
    assert_eq!(fx.found(), one(&refs, Kind::Mismatch));
    std::fs::write(fx.path(&refs), "").unwrap();
    assert_eq!(fx.found(), one(&refs, Kind::Record));
}

#[test]
fn a_git_mirror_that_lost_everything_is_missing_unless_a_run_is_fetching_it() {
    let running = JobState::Running { pid: 1 };
    // What the job says and whether a worker is there: a crash leaves it running.
    for (state, worker) in [
        (None, false),
        (Some(running), false),
        (Some(JobState::Queued), true),
        (Some(running), true),
    ] {
        let fx = Fx::new();
        fx.git_mirror();
        assert_eq!(fx.found(), []);
        let dir = fx.path(GIT);
        for f in ["packed-refs", "preserver-checked"] {
            std::fs::remove_file(dir.join(f)).unwrap();
        }
        std::fs::remove_dir_all(dir.join("objects/pack")).unwrap();
        std::fs::create_dir(dir.join("objects/pack")).unwrap();

        if let Some(state) = state {
            fx.mirror_job(state);
        }
        let lock = worker.then(|| status::lock(&fx.paths.lock_file("queue")).unwrap());
        let bad = fx.run().bad;
        drop(lock);
        if state == Some(running) && worker {
            assert_eq!(bad, []);
        } else {
            assert_eq!(kinds(&bad), one(GIT, Kind::Missing), "{state:?} {worker}");
            let shown = findings(&bad);
            assert!(shown.contains("to fetch it again"), "{shown}");
        }
        fx.mirror();
        assert_eq!(fx.found(), []);
    }
}

#[test]
fn a_git_mirror_being_fetched_again_is_no_finding() {
    let fx = Fx::new();
    let pack = fx.git_mirror();
    assert_eq!(fx.found(), []);
    let dir = fx.path(GIT);
    let checked = |fx: &Fx| fx.file().load().unwrap().units[GIT];
    let before = checked(&fx);
    // A mirror run that ends when it reports `at`.
    let until = |at: &str| {
        let stop = AtomicBool::new(false);
        let url = fx.src().display().to_string();
        let phase = |p: &str| {
            if p.starts_with(at) {
                stop.store(true, Ordering::Relaxed);
            }
        };
        update(&dir, &url, Via::File, Trust::Drive, &stop, &phase).unwrap_err();
    };

    std::fs::remove_dir_all(&dir).unwrap();
    std::fs::create_dir(&dir).unwrap();
    // Nothing in the directory tells these two from a mirror that lost all it had.
    fx.mirror_job(JobState::Running { pid: 1 });
    let worker = status::lock(&fx.paths.lock_file("queue")).unwrap();
    assert_eq!(fx.found(), [], "the first directory made");
    until("fetching");
    assert!(dir.join("config").is_file());
    assert_eq!(fx.found(), [], "nothing fetched");
    drop(worker);
    until("checking pack");
    let refs = std::fs::read_to_string(dir.join("packed-refs")).unwrap();
    assert!(refs.contains("refs/staged/heads/main"), "{refs}");
    assert_eq!(fx.found(), [], "fetched");

    // Between the pack and the staged refs, where gix holds a .keep.
    std::fs::remove_file(dir.join("packed-refs")).unwrap();
    let keep = fx.path(&pack).with_extension("keep");
    std::fs::write(&keep, "").unwrap();
    assert_eq!(fx.found(), [], "no staged refs yet");
    std::fs::remove_file(&keep).unwrap();
    assert_eq!(checked(&fx), before, "none of these is a check");

    // Checked, and about to be published.
    std::fs::write(dir.join("packed-refs"), &refs).unwrap();
    let name = pack.rsplit('/').next().unwrap();
    std::fs::write(dir.join("preserver-checked"), format!("{name}\n")).unwrap();
    assert_eq!(fx.found(), [], "listed, not published");
    fx.mirror();
    assert_eq!(fx.found(), []);
}

#[test]
fn a_damaged_git_mirror_being_fetched_again_is_only_missing() {
    let fx = Fx::new();
    let pack = fx.git_mirror();
    fx.flip(&pack, 20);
    assert_eq!(fx.found(), one(&pack, Kind::Mismatch));
    std::fs::remove_dir_all(fx.path(GIT)).unwrap();
    std::fs::create_dir(fx.path(GIT)).unwrap();
    let bad = fx.run().bad;
    assert_eq!(kinds(&bad), one(GIT, Kind::Missing));
    let shown = findings(&bad);
    assert!(!shown.contains("aside"), "{shown}");
    fx.mirror();
    assert_eq!(fx.found(), []);
}

#[test]
fn a_git_mirror_that_vanishes_while_it_is_listed_keeps_its_findings() {
    let fx = Fx::new();
    let pack = fx.git_mirror();
    fx.flip(&pack, 20);
    assert_eq!(fx.found(), one(&pack, Kind::Mismatch));
    let bad = || kinds(&fx.file().load().unwrap().bad);
    // What a listing sees of a drive pulled after it found the directory.
    std::fs::remove_dir_all(fx.path(GIT)).unwrap();
    std::fs::create_dir(fx.path(GIT)).unwrap();
    let e = fx.run_with(&|| false, &|| false).unwrap_err();
    assert_eq!(e.downcast_ref(), Some(&Halt::NoDrive));
    assert_eq!(bad(), one(&pack, Kind::Mismatch));

    // The drive is there and the mirror goes: `here` is first asked inside the listing. The
    // ring then finds it gone.
    let here = || {
        let _ = std::fs::remove_dir(fx.path(GIT));
        true
    };
    fx.run_with(&here, &|| false).unwrap();
    assert_eq!(bad(), [(GIT.into(), Kind::Missing), (pack, Kind::Mismatch)]);
    let left = format!("{GIT}: it was removed while it was read; left for the next run");
    assert!(fx.said.borrow().contains(&left));
}

#[test]
fn a_unit_removed_while_it_is_read_is_listed_again() {
    let set = "public/demo";
    for unit in [TREE, GIT, set] {
        for wanted in [true, false] {
            // At every point the run can be stopped, the last read of the last file included.
            for n in 1.. {
                let fx = Fx::new();
                match unit {
                    TREE => fx.repo(&[("p/a", b"a"), ("p/b", b"b")]),
                    GIT => drop(fx.git_mirror()),
                    _ => fx.version(set, V1, &[("s/a.bin", b"a")]),
                }
                if !wanted {
                    fx.unwanted.borrow_mut().push(unit.into());
                }
                let asked = Cell::new(0);
                let sum = fx
                    .run_with(&|| true, &|| {
                        asked.set(asked.get() + 1);
                        if asked.get() == n {
                            std::fs::remove_dir_all(fx.path(unit)).unwrap();
                        }
                        false
                    })
                    .unwrap();
                if asked.get() < n {
                    assert!(n > 3, "{unit}: {n}");
                    break;
                }
                let want = if wanted {
                    one(unit, Kind::Missing)
                } else {
                    vec![]
                };
                assert_eq!(kinds(&sum.bad), want, "{unit} {n}");
                let st = fx.file().load().unwrap();
                assert_eq!(st.units.get(unit), wanted.then_some(&None), "{unit} {n}");
                assert_eq!(*fx.said.borrow(), [""; 0], "{unit} {n}");
            }
        }
    }
}

/// Verify runs against mirror runs that fetch, list and publish the whole time.
#[test]
fn verify_beside_git_mirror_runs_never_reports_them() {
    let fx = Fx::new();
    fx.git_mirror();
    let done = AtomicBool::new(false);
    let (src, dir) = (fx.src(), fx.path(GIT));
    std::thread::scope(|s| {
        s.spawn(|| {
            for i in 0..12 {
                std::fs::write(src.join("n"), format!("{i}")).unwrap();
                git(&src, &["add", "n"]);
                git(&src, &["commit", "-q", "-m", "n"]);
                git(&src, &["tag", &format!("n{i}")]);
                let url = src.display().to_string();
                let stop = AtomicBool::new(false);
                update(&dir, &url, Via::File, Trust::Drive, &stop, &|_| {}).unwrap();
            }
            done.store(true, Ordering::Relaxed);
        });
        while !done.load(Ordering::Relaxed) {
            assert_eq!(fx.found(), []);
        }
    });
    assert_eq!(fx.found(), []);
}

#[test]
fn a_stop_inside_a_large_pack_ends_within_a_chunk() {
    let fx = Fx::new();
    // Bytes zlib cannot shrink.
    let mut big = Vec::new();
    let mut block: [u8; 32] = Sha256::digest(b"seed").into();
    while big.len() < 6 * CHUNK {
        big.extend_from_slice(&block);
        block = Sha256::digest(block).into();
    }
    std::fs::create_dir(fx.src()).unwrap();
    git(&fx.src(), &["init", "-q", "-b", "main"]);
    fx.commit("big", &big);
    fx.mirror();
    // Stopped at every question in turn: each is at most one chunk after the one before.
    let (mut last, mut inside) = (0, 0);
    for n in 1.. {
        let asked = Cell::new(0);
        let res = fx.run_with(&|| true, &|| {
            asked.set(asked.get() + 1);
            asked.get() >= n
        });
        let Err(e) = res else {
            break;
        };
        assert_eq!(e.downcast_ref(), Some(&Halt::Stopped));
        let st = fx.file().load().unwrap();
        assert_eq!(st.bad, []);
        let read = st.runs[BY_HAND].read;
        assert!(read - last <= CHUNK as u64, "{last} {read}");
        inside += u32::from(read > CHUNK as u64 && read < big.len() as u64);
        last = read;
        // Each from the start again.
        fx.file()
            .edit(|st| {
                *st = State::default();
                Ok(())
            })
            .unwrap();
    }
    assert!(inside >= 4, "{inside}");
    assert!(last > big.len() as u64);
}

#[test]
fn only_enabled_sources_are_wanted_back() {
    let cat = Catalog::embedded().unwrap();
    let mut seen = [false; 2];
    for set in &cat.sets {
        for s in &set.sources {
            let (repo, git) = (
                format!("public/{}/{}", set.name, s.name),
                format!("public/{}/git/{}.git", set.name, s.name),
            );
            let is = |k| s.kind() == k && s.on();
            assert_eq!(
                wanted(&cat, false, &repo),
                is(catalog::Kind::Repo),
                "{repo}"
            );
            assert_eq!(wanted(&cat, false, &git), is(catalog::Kind::Git), "{git}");
            seen[0] |= is(catalog::Kind::Repo);
            seen[1] |= is(catalog::Kind::Git);
        }
    }
    assert_eq!(seen, [true; 2]);
    assert!(!wanted(&cat, false, "public/none/git/x.git"));
    assert!(!wanted(&cat, false, "public/user-models"));
    assert!(wanted(&cat, true, "public/user-models"));
}

#[test]
fn a_repair_queues_the_mirror_jobs_of_damaged_trees() {
    let cat = Catalog::embedded().unwrap();
    let (set, src) = cat
        .sets
        .iter()
        .flat_map(|set| set.sources.iter().map(move |s| (set, s)))
        .find(|(_, s)| s.kind() == catalog::Kind::Repo && s.on())
        .unwrap();
    let tree = format!("public/{}/{}", set.name, src.name);
    let bad = |unit: &str, rel: &str, kind: Kind| Finding {
        at: at(unit, "", rel),
        kind,
        expect: String::new(),
        size: None,
        found: String::new(),
        tried: String::new(),
    };
    // Not a list that is damaged, a whole tree that is gone, or a source nothing fetches.
    let left = [
        bad(&tree, LIVE, Kind::Record),
        bad(&tree, "", Kind::Missing),
        bad("public/none/x", "p/a", Kind::Mismatch),
        bad("public/none/git/x.git", "packed-refs", Kind::Mismatch),
    ];
    let mut all = left.to_vec();
    assert_eq!(repair::jobs(&cat, &all), (vec![], left.to_vec()));
    all.extend([
        bad(&tree, "p/a", Kind::Mismatch),
        bad(&tree, "p/b", Kind::Missing),
        bad(&tree, "p/c", Kind::Unreadable),
    ]);
    let mirror = JobKind::Mirror {
        set: set.name.clone(),
        source: src.name.clone(),
    };
    assert_eq!(
        repair::jobs(&cat, &all),
        (vec![mirror.clone()], left.to_vec())
    );
    all.push(bad(KIT, "README.txt", Kind::Mismatch));
    let both = vec![JobKind::Repair, mirror];
    assert_eq!(repair::jobs(&cat, &all), (both, left.to_vec()));

    // The tray and the GUI offer a repair for exactly what has a job.
    let fx = Fx::new();
    let cfg = Config::parse("owners = [\"a\"]\nprimary_uuid = \"0123-ABCD\"\n").unwrap();
    all.push(bad("public/s", "x/a", Kind::Mismatch));
    all.push(bad(personal::GITHUB, "o/r.bundle.age", Kind::Changed));
    for f in &all {
        let alone = std::slice::from_ref(f);
        fx.file()
            .edit(|st| {
                st.bad = alone.to_vec();
                Ok(())
            })
            .unwrap();
        let o = overview(&fx.paths, &cfg).unwrap();
        assert_eq!(o.repairable, !repair::jobs(&cat, alone).0.is_empty());
        assert_eq!(o.findings.len(), 1);
        assert_eq!(o.findings[0].path, f.at.path());
    }
}

#[test]
fn the_overview_says_what_was_read_and_what_to_do() {
    let fx = Fx::new();
    let cfg = Config::parse("owners = [\"a\"]\nprimary_uuid = \"0123-ABCD\"\n").unwrap();
    let look = |change: &dyn Fn(&mut State)| {
        fx.file()
            .edit(|st| {
                change(st);
                Ok(())
            })
            .unwrap();
        overview(&fx.paths, &cfg).unwrap()
    };
    let (old, new): (Timestamp, Timestamp) = (
        "2026-11-01T00:00:00Z".parse().unwrap(),
        "2026-12-01T00:00:00Z".parse().unwrap(),
    );
    assert_eq!(look(&|_| {}).covered, Covered::Never);
    let part = look(&|st| {
        st.units.insert("kit".into(), Some(new));
        st.units.insert("public/s".into(), None);
    });
    assert_eq!(part.covered, Covered::Part);
    let all = look(&|st| {
        st.units.insert("public/s".into(), Some(old));
        st.bad.push(Finding {
            at: at(personal::GITHUB, "", "o/r.bundle.age"),
            kind: Kind::Changed,
            expect: "aa".into(),
            size: None,
            found: "bb".into(),
            tried: "no copy".into(),
        });
    });
    assert_eq!(all.covered, Covered::Since(old));
    let f = &all.findings[0];
    assert_eq!(f.what, "changed");
    assert!(f.help.starts_with("not repaired: no copy. "), "{}", f.help);
    assert!(f.help.contains("preserver verify --accept"), "{}", f.help);
}

#[test]
fn a_unit_no_run_got_to_is_not_counted_as_read() {
    let fx = Fx::new();
    let cfg = Config::parse("owners = [\"a\"]\nprimary_uuid = \"0123-ABCD\"\n").unwrap();
    let covered = || overview(&fx.paths, &cfg).unwrap().covered;
    let quarter = || {
        let sum = run(&Env {
            paths: &fx.paths,
            drive: &fx.drive,
            id: BY_HAND,
            full: false,
            wanted: &|_| true,
            here: &|| true,
            stop: &|| false,
            say: &|_| {},
            progress: &|_| {},
        });
        assert_eq!(sum.unwrap().bad, []);
    };
    let known = || {
        let st = fx.file().load().unwrap();
        let read = st.units.into_iter().map(|(u, t)| (u, t.is_some()));
        (read.collect::<Vec<_>>(), Vec::from_iter(st.unread))
    };
    let read = |u: &str| (u.to_string(), true);
    // The last file of each spends the budget, so a run ends with a unit read to its end.
    let set = |unit: &str| fx.version(unit, V1, &[("s/a.bin", &[7; 10_000])]);
    set("public/b");
    set("public/c");
    quarter();
    assert_eq!(known(), (vec![read("public/b")], vec!["public/c".into()]));
    assert_eq!(covered(), Covered::Part);
    let help = Help {
        wanted: &|_| true,
        paths: &fx.paths,
    };
    let list = listing(&help, &fx.file().load().unwrap());
    assert!(list.contains("not read yet"), "{list}");
    quarter();
    assert!(matches!(covered(), Covered::Since(_)));

    // One that came behind the cursor: seen by the next run, which reads public/c.
    let after_b = || {
        let back = |st: &mut State| {
            st.cursor = Some(at("public/b", V1, "s/a.bin"));
            Ok(())
        };
        fx.file().edit(back).unwrap();
        quarter();
    };
    set("public/a");
    after_b();
    assert_eq!(known().1, ["public/a"]);
    assert_eq!(covered(), Covered::Part);

    // One that is gone again is no longer waited for.
    std::fs::remove_dir_all(fx.path("public/a")).unwrap();
    set("public/a2");
    after_b();
    assert_eq!(known().1, ["public/a2"]);
    quarter();
    assert_eq!(known().1, [""; 0]);
    assert!(matches!(covered(), Covered::Since(_)));
}

/// Noted as unread, a tree without its live.tsv is still no known one that lost it.
#[test]
fn a_tree_in_its_first_mirror_run_is_unread_and_no_finding() {
    let fx = Fx::new();
    let cfg = Config::parse("owners = [\"a\"]\nprimary_uuid = \"0123-ABCD\"\n").unwrap();
    fx.version("public/b", V1, &[("s/a.bin", b"a")]);
    std::fs::create_dir_all(fx.path(TREE).join(".preserver")).unwrap();
    std::fs::create_dir_all(fx.path(GIT)).unwrap();
    for _ in 0..3 {
        assert_eq!(fx.found(), []);
        let st = fx.file().load().unwrap();
        assert_eq!(st.unread, BTreeSet::from([TREE.into(), GIT.into()]));
        assert_eq!(overview(&fx.paths, &cfg).unwrap().covered, Covered::Part);
    }
}

const BUNDLE: &str = "github-repos-personal/o/r/2026-12-01.bundle.age";

impl Fx {
    fn book(&self) -> Book {
        Book::new(&self.paths, &self.drive)
    }

    fn records(&self, rel: &str) -> Vec<personal::Record> {
        self.book().load().unwrap().remove(rel).unwrap_or_default()
    }

    /// Writes an archive to its temporary name.
    fn staged(&self, rel: &str, data: &[u8]) -> (PathBuf, personal::Record) {
        let dest = self.path(rel);
        std::fs::create_dir_all(dest.parent().unwrap()).unwrap();
        let tmp = dest.with_extension("age.tmp");
        let mut tee = personal::Tee::create(&tmp).unwrap();
        io::Write::write_all(&mut tee, data).unwrap();
        (tmp, tee.finish().unwrap())
    }

    fn publish(&self, rel: &str, data: &[u8]) {
        let (tmp, record) = self.staged(rel, data);
        self.book().publish(&tmp, &self.path(rel), record).unwrap();
    }

    /// What `publish` saves before the rename, which a crash then ends.
    fn crash(&self, rel: &str, data: &[u8]) -> PathBuf {
        let (tmp, record) = self.staged(rel, data);
        let pending = personal::Record {
            pending: true,
            ..record
        };
        let add = |files: &mut Records| {
            files.entry(rel.into()).or_default().push(pending);
            Ok(())
        };
        self.book().edit(add).unwrap();
        tmp
    }

    fn shift(&self, rel: &str, secs: u64) {
        let f = File::options().write(true).open(self.path(rel)).unwrap();
        let mtime = f.metadata().unwrap().modified().unwrap();
        f.set_modified(mtime + Duration::from_secs(secs)).unwrap();
    }

    fn accept(&self, path: &str) -> Result<String> {
        accept_between_runs(&self.paths, &self.drive, path)
    }

    fn back_up(&self, day: i8) {
        let repo = crate::personal::github::Repo {
            name: "o/r".into(),
            url: format!("file://{}", self.src().display()),
        };
        let wrote = crate::personal::github::backup_all(
            &self.paths,
            &self.drive,
            &crate::personal::github::Link::File,
            &[age::x25519::Identity::generate().to_public()],
            &[repo],
            jiff::civil::date(2026, 12, day),
            &crate::personal::Hooks::NONE,
        );
        assert_eq!(wrote.unwrap(), 1);
    }
}

/// Through the jobs' own writers.
#[test]
fn rot_in_every_personal_archive_is_found_by_the_hash_taken_when_it_was_written() {
    let fx = Fx::new();
    std::fs::create_dir(fx.src()).unwrap();
    git(&fx.src(), &["init", "-q", "-b", "main"]);
    fx.commit("a", b"a");
    fx.back_up(1);

    let quoted = |p: PathBuf| toml::Value::String(p.display().to_string());
    let cfg = format!(
        "owners = [\"o\"]\nprimary_uuid = \"0123-ABCD\"\n[[local]]\nname = \"docs\"\npath = {}\n",
        quoted(fx.src())
    );
    let recipient = age::x25519::Identity::generate().to_public().to_string();
    let key = fx.paths.personal.join("recipient.txt");
    platform::write_private(&key, recipient.as_bytes()).unwrap();
    let cfg_file = fx.paths.cfg.join("config.toml");
    platform::write_private(&cfg_file, cfg.as_bytes()).unwrap();
    let cfg = Config::load(&fx.paths.cfg).unwrap();
    for _ in 0..2 {
        crate::personal::local::run(&fx.paths, &fx.drive, &cfg, &crate::personal::Hooks::NONE)
            .unwrap();
    }

    let (files, errs) = personal::walk(&fx.paths.archive());
    assert_eq!(errs, Vec::<String>::new());
    let names: Vec<&str> = files
        .iter()
        .map(|f| f.rsplit('/').next().unwrap())
        .collect();
    assert_eq!(
        names,
        ["2026-12-01.bundle.age", "D01.tar.zst.age", "L0.tar.zst.age"]
    );
    let sum = fx.run();
    assert_eq!(kinds(&sum.bad), []);
    assert_eq!((sum.files, sum.baseline), (3, 0), "all were recorded");
    for rel in &files {
        let was = sha(&std::fs::read(fx.path(rel)).unwrap());
        fx.rot(rel);
        for _ in 0..2 {
            let bad = fx.run().bad;
            assert_eq!(kinds(&bad), one(rel, Kind::Mismatch));
            assert_eq!(bad[0].expect, was);
        }
        fx.rot(rel);
        assert_eq!(fx.found(), [], "{rel}");
    }

    // A second bundle the same day replaces the first, and so does its record.
    let morning = fx.records(BUNDLE);
    fx.commit("b", b"b");
    fx.back_up(1);
    let evening = fx.records(BUNDLE);
    assert_eq!((morning.len(), evening.len()), (1, 1));
    assert_ne!(morning, evening);
    assert_eq!(
        evening[0].sha256,
        sha(&std::fs::read(fx.path(BUNDLE)).unwrap())
    );
    assert_eq!(fx.found(), []);
}

#[test]
fn a_crash_while_an_archive_is_published_is_no_finding() {
    let fx = Fx::new();
    fx.publish(BUNDLE, b"morning");
    let settled = fx.records(BUNDLE);

    // Before the rename: the old file is in place.
    fx.crash(BUNDLE, b"evening");
    assert_eq!(fx.records(BUNDLE).len(), 2);
    assert_eq!(fx.found(), []);
    assert_eq!(fx.records(BUNDLE), settled);

    // After it, before the older record was dropped.
    std::fs::remove_file(fx.path(BUNDLE).with_extension("age.tmp")).unwrap();
    let tmp = fx.crash(BUNDLE, b"evening");
    std::fs::rename(tmp, fx.path(BUNDLE)).unwrap();
    fx.rot(BUNDLE);
    let bad = fx.run().bad;
    assert_eq!(kinds(&bad), one(BUNDLE, Kind::Mismatch));
    assert_eq!(bad[0].expect, sha(b"evening"), "never the older one");
    assert_eq!(fx.records(BUNDLE).len(), 2, "a mismatch settles nothing");
    fx.rot(BUNDLE);
    assert_eq!(fx.found(), []);
    let [r] = &fx.records(BUNDLE)[..] else {
        panic!("one record");
    };
    assert_eq!((r.sha256.as_str(), r.pending), (&*sha(b"evening"), false));

    // The first archive of its name: it never was on the drive.
    let first = "github-repos-personal/o/r/2026-12-02.bundle.age";
    fx.crash(first, b"next");
    assert_eq!(fx.found(), []);
    assert_eq!(fx.records(first), []);
}

#[test]
fn rot_in_a_file_that_was_not_replaced_is_damage() {
    let fx = Fx::new();
    fx.publish(BUNDLE, b"morning");
    fx.crash(BUNDLE, b"the evening's");
    fx.rot(BUNDLE);
    let bad = fx.run().bad;
    assert_eq!(kinds(&bad), one(BUNDLE, Kind::Mismatch));
    assert_eq!(bad[0].expect, "", "neither hash is one to repair it with");
    let text = findings(&bad);
    assert!(text.contains("did not finish"), "{text}");
    let e = fx.accept("github-repos-personal/o/r").unwrap_err();
    assert!(e.to_string().contains("1 damaged"), "{e}");
    assert_eq!(fx.records(BUNDLE).len(), 2);
    fx.rot(BUNDLE);
    assert_eq!(fx.found(), []);
}

/// The process died between the rename and the last save, so the only record is a pending one.
#[test]
fn a_drive_pulled_during_a_run_drops_no_record() {
    // How often the drive still counts as mounted after its files are gone.
    for lag in 0..2 {
        let fx = Fx::new();
        let tmp = fx.crash(BUNDLE, b"a bundle");
        std::fs::rename(tmp, fx.path(BUNDLE)).unwrap();
        let pending = fx.records(BUNDLE);
        assert!(pending[0].pending);

        let archive = fx.paths.archive();
        let away = archive.with_extension("away");
        let asked = Cell::new(0);
        let here = || {
            asked.set(asked.get() + 1);
            asked.get() <= lag
        };
        let e = fx.run_with(&here, &|| {
            if archive.exists() {
                std::fs::rename(&archive, &away).unwrap();
            }
            false
        });
        assert_eq!(e.unwrap_err().downcast_ref(), Some(&Halt::NoDrive));
        assert_eq!(fx.records(BUNDLE), pending, "{lag}");

        std::fs::rename(&away, &archive).unwrap();
        fx.rot(BUNDLE);
        // The rest of that round, which may be past the file already.
        fx.run();
        assert_eq!(fx.found(), one(BUNDLE, Kind::Mismatch), "{lag}");
    }
}

/// Pulled at every point `stop` is asked, the end of a file's second read included. Windows
/// does not rename a directory with an open file in it.
#[cfg(unix)]
#[test]
fn a_drive_pulled_before_a_first_record_is_written_skips_no_file() {
    let files = [BUNDLE, "github-repos-personal/o/r/2026-12-02.bundle.age"];
    for n in 1..=10 {
        let fx = Fx::new();
        for rel in files {
            fx.put(rel, rel.as_bytes());
        }
        let archive = fx.paths.archive();
        let away = archive.with_extension("away");
        let asked = Cell::new(0);
        let e = fx.run_with(&|| asked.get() < n, &|| {
            asked.set(asked.get() + 1);
            if asked.get() == n {
                std::fs::rename(&archive, &away).unwrap();
            }
            false
        });
        assert_eq!(e.unwrap_err().downcast_ref(), Some(&Halt::NoDrive), "{n}");
        std::fs::rename(&away, &archive).unwrap();
        // The rest of that round.
        assert_eq!(fx.found(), [], "{n}");
        for rel in files {
            assert_eq!(fx.records(rel).len(), 1, "{n} {rel}");
        }
    }
}

/// Windows says of a path below a file that it is not there.
#[cfg(unix)]
#[test]
fn a_file_that_cannot_be_looked_at_is_not_gone() {
    let fx = Fx::new();
    fx.crash(BUNDLE, b"a bundle");
    let was = fx.records(BUNDLE);
    let dir = fx.path("github-repos-personal/o/r");
    std::fs::remove_dir_all(&dir).unwrap();
    std::fs::write(&dir, b"").unwrap();
    let settle = Settle {
        rel: BUNDLE.into(),
        was: was.clone(),
        stat: None,
        keep: None,
    };
    fx.book().settle(vec![settle], &|| true).unwrap();
    assert_eq!(fx.records(BUNDLE), was);
}

#[test]
fn a_file_written_without_a_record_is_changed_not_damaged() {
    let fx = Fx::new();
    let other = "github-repos-personal/o/r/2026-12-02.bundle.age";
    fx.publish(BUNDLE, b"a bundle");
    fx.publish(other, b"another");
    // As an older binary does after a rollback.
    std::fs::write(fx.path(BUNDLE), b"a bundle written since").unwrap();
    for _ in 0..2 {
        let bad = fx.run().bad;
        assert_eq!(kinds(&bad), one(BUNDLE, Kind::Changed));
        assert_eq!(bad[0].expect, sha(b"a bundle"));
        assert!(findings(&bad).contains("--accept github-repos-personal/o/r`"));
    }
    fx.accept(BUNDLE).unwrap();
    assert_eq!(fx.file().load().unwrap().bad, []);
    fx.rot(BUNDLE);
    assert_eq!(fx.found(), one(BUNDLE, Kind::Mismatch));
    fx.rot(BUNDLE);

    // The same length an hour later is another writer; within 2 s it is rot.
    fx.rot(other);
    fx.shift(other, 1);
    assert_eq!(fx.found(), one(other, Kind::Mismatch));
    fx.shift(other, 3600);
    assert_eq!(fx.found(), one(other, Kind::Changed));

    // The recorded bytes put back by hand get their new mtime recorded: rot is rot again.
    std::fs::write(fx.path(other), b"another").unwrap();
    fx.shift(other, 7200);
    assert_eq!(fx.found(), []);
    fx.rot(other);
    assert_eq!(fx.found(), one(other, Kind::Mismatch));
}

#[test]
fn a_file_something_keeps_writing_ends_as_changed() {
    let fx = Fx::new();
    fx.publish(BUNDLE, b"a bundle");
    fx.rot(BUNDLE);
    let sum = fx.run_with(&|| true, &|| {
        fx.shift(BUNDLE, 3);
        false
    });
    assert_eq!(kinds(&sum.unwrap().bad), one(BUNDLE, Kind::Changed));
}

#[test]
fn a_personal_file_without_a_record_is_a_baseline() {
    let fx = Fx::new();
    let key = "github-repos-personal/identity.age";
    fx.put(key, b"locked key");
    fx.put("local-personal/docs/2026-11/L0.tar.zst.age.tmp", b"cut off");
    fx.put("local-personal/docs/.DS_Store", b"finder");
    let sum = fx.run();
    assert_eq!((sum.files, sum.baseline), (1, 1));
    assert_eq!(kinds(&sum.bad), []);
    assert_eq!(fx.run().baseline, 0);
    fx.rot(key);
    assert_eq!(fx.found(), one(key, Kind::Mismatch));

    // Without its records nothing is judged, and nothing is taken as it is now either.
    let book = fx.paths.verify.join("0123ABCD/personal.json");
    std::fs::write(&book, "{\"v\":1,").unwrap();
    assert!(fx.run_with(&|| true, &|| false).is_err());
    assert_eq!(std::fs::read(&book).unwrap(), b"{\"v\":1,");
    let (tmp, record) = fx.staged(BUNDLE, b"new");
    assert!(fx.book().publish(&tmp, &fx.path(BUNDLE), record).is_err());
    assert!(!fx.path(BUNDLE).exists());
}

#[test]
fn a_baseline_is_not_taken_from_one_bad_read() {
    let fx = Fx::new();
    fx.put(BUNDLE, b"a bundle");
    let bad = Cell::new(false);
    let flip = |to: bool| {
        if bad.replace(to) != to {
            fx.rot(BUNDLE);
        }
    };
    // Asked before the file, before its bytes and before its end; what follows is another read.
    let asked = Cell::new(0);
    let sum = fx.run_with(&|| true, &|| {
        asked.set(asked.get() + 1);
        flip(asked.get() <= 3);
        false
    });
    flip(false);
    let sum = sum.unwrap();
    assert_eq!((kinds(&sum.bad), sum.baseline), (vec![], 0));
    assert_eq!(fx.records(BUNDLE), []);
    let said = baselines(&sum);
    assert!(
        said.len() == 1 && said[0].contains("no baseline yet for 1 files"),
        "{said:?}"
    );

    let sum = fx.run();
    assert_eq!((sum.baseline, sum.unsettled), (1, 0));
    assert_eq!(fx.records(BUNDLE)[0].sha256, sha(b"a bundle"));
    assert_eq!(fx.found(), []);
}

/// The file turns into a link, which is not opened, once its first read is through.
#[cfg(unix)]
#[test]
fn a_first_sight_whose_second_read_fails_is_unreadable_unless_that_passes() {
    for passes in [true, false] {
        let fx = Fx::new();
        fx.put(BUNDLE, b"a bundle");
        let (file, aside) = (fx.path(BUNDLE), fx.paths.mnt.join("aside"));
        let restore = || {
            if aside.exists() {
                std::fs::rename(&aside, &file).unwrap();
            }
        };
        let here = || {
            if passes {
                restore();
            }
            true
        };
        let asked = Cell::new(0);
        let sum = fx
            .run_with(&here, &|| {
                asked.set(asked.get() + 1);
                if asked.get() == 3 {
                    std::fs::rename(&file, &aside).unwrap();
                    std::os::unix::fs::symlink(&aside, &file).unwrap();
                }
                false
            })
            .unwrap();
        if passes {
            assert_eq!((kinds(&sum.bad), sum.baseline), (vec![], 1));
        } else {
            assert_eq!(kinds(&sum.bad), one(BUNDLE, Kind::Unreadable));
            assert_eq!((sum.baseline, fx.records(BUNDLE)), (0, vec![]));
            restore();
            assert_eq!(fx.found(), []);
        }
        assert_eq!(fx.records(BUNDLE)[0].sha256, sha(b"a bundle"));
    }
}

#[test]
fn a_repo_may_be_named_like_a_file_that_is_left_out() {
    let fx = Fx::new();
    let names = [
        "a.copying",
        "a.tmp",
        "desktop.ini",
        "Thumbs.db",
        "._x",
        ".github",
    ];
    for name in names {
        fx.put(
            &format!("github-repos-personal/o/{name}/2026-12-01.bundle.age"),
            b"sealed",
        );
    }
    fx.put("github-repos-personal/.Trashes/501/old.age", b"thrown away");
    let sum = fx.run();
    assert_eq!((sum.files, sum.baseline), (6, 6));
}

#[test]
fn a_month_moved_aside_is_missing_until_it_is_accepted() {
    let fx = Fx::new();
    let month = "local-personal/docs/2026-12";
    let [l0, d1, d2] = ["L0", "D01", "D02"].map(|n| format!("{month}/{n}.tar.zst.age"));
    for rel in [&l0, &d1, &d2] {
        fx.publish(rel, rel.as_bytes());
    }
    assert_eq!(fx.found(), []);
    std::fs::remove_file(fx.path(&d1)).unwrap();
    std::fs::remove_file(fx.path(&d2)).unwrap();
    fx.rot(&l0);
    let all = vec![
        (d1.clone(), Kind::Missing),
        (d2.clone(), Kind::Missing),
        (l0.clone(), Kind::Mismatch),
    ];
    for _ in 0..2 {
        let bad = fx.run().bad;
        assert_eq!(kinds(&bad), all);
        let text = findings(&bad);
        assert_eq!(
            text.matches(&format!("--accept {month}`")).count(),
            1,
            "{text}"
        );
    }

    // The damaged one is only taken by its own name.
    let said = fx.accept(&format!("{month}/")).unwrap();
    assert!(said.contains("1 damaged"), "{said}");
    assert_eq!(
        kinds(&fx.file().load().unwrap().bad),
        one(&l0, Kind::Mismatch)
    );
    assert_eq!(fx.found(), one(&l0, Kind::Mismatch));
    assert!(fx.accept(month).is_err());
    assert!(
        fx.accept("local-personal/doc").is_err(),
        "no part of a name"
    );

    // Not what was reported any more.
    fx.shift(&l0, 60);
    std::fs::write(fx.path(&l0), b"else").unwrap();
    let e = fx.accept(&l0).unwrap_err().to_string();
    assert!(e.contains("changed again"), "{e}");
    assert_eq!(fx.found(), one(&l0, Kind::Changed));
    fx.accept(&l0).unwrap();
    assert_eq!(fx.found(), []);

    std::fs::remove_file(fx.path(&l0)).unwrap();
    assert_eq!(fx.found(), one(&l0, Kind::Missing));
    fx.publish(&l0, b"back");
    let e = fx.accept(&l0).unwrap_err().to_string();
    assert!(e.contains("changed again"), "{e}");
    assert_eq!(fx.found(), []);
}

#[test]
fn a_personal_tree_that_is_gone_is_one_finding() {
    let fx = Fx::new();
    fx.publish(BUNDLE, b"a");
    fx.publish("local-personal/docs/2026-12/L0.tar.zst.age", b"b");
    let gone = one("github-repos-personal", Kind::Missing);
    std::fs::remove_dir_all(fx.path("github-repos-personal")).unwrap();
    assert_eq!(fx.found(), gone, "though no run ever saw it");
    std::fs::create_dir(fx.path("github-repos-personal")).unwrap();
    assert_eq!(fx.found(), one(BUNDLE, Kind::Missing));
    std::fs::remove_dir(fx.path("github-repos-personal")).unwrap();
    assert_eq!(fx.found(), gone);
    let e = fx.run_with(&|| false, &|| false).unwrap_err();
    assert_eq!(e.downcast_ref(), Some(&Halt::NoDrive));

    fx.accept("github-repos-personal").unwrap();
    assert_eq!(fx.found(), []);
    let left: Vec<String> = fx.book().load().unwrap().into_keys().collect();
    assert_eq!(left, ["local-personal/docs/2026-12/L0.tar.zst.age"]);
}

#[test]
fn a_bundle_written_while_verify_hashes_the_old_one_is_no_finding() {
    let big = vec![1; 3 * CHUNK];
    // At every point `stop` is asked: before the file, between its chunks and in a later one.
    for (n, first_sight) in (1..12).flat_map(|n| [(n, false), (n, true)]) {
        let fx = Fx::new();
        if first_sight {
            fx.put(BUNDLE, &big);
        } else {
            fx.publish(BUNDLE, &big);
        }
        let asked = Cell::new(0);
        let sum = fx
            .run_with(&|| true, &|| {
                asked.set(asked.get() + 1);
                if asked.get() == n {
                    fx.publish(BUNDLE, b"evening");
                }
                false
            })
            .unwrap();
        if asked.get() < n {
            fx.publish(BUNDLE, b"evening");
        }
        assert_eq!(kinds(&sum.bad), [], "{n}");
        let [r] = &fx.records(BUNDLE)[..] else {
            panic!("one record");
        };
        assert_eq!(r.sha256, sha(b"evening"), "{n}");
        assert_eq!(fx.found(), [], "{n}");
    }
}

/// The record and the mtime are the same before and after a repair, so only the file tells.
#[test]
fn an_archive_put_back_while_verify_reads_the_rotted_one_is_no_finding() {
    for (n, lost) in (1..=8).flat_map(|n| [(n, false), (n, true)]) {
        let fx = Fx::new();
        fx.publish(BUNDLE, b"a bundle");
        let record = fx.records(BUNDLE).remove(0);
        let good = fx.path("good");
        std::fs::copy(fx.path(BUNDLE), &good).unwrap();
        let f = File::options().write(true).open(&good).unwrap();
        f.set_modified(record.stat.mtime()).unwrap();
        if lost {
            std::fs::remove_file(fx.path(BUNDLE)).unwrap();
        } else {
            fx.rot(BUNDLE);
        }
        let mend = || {
            let book = fx.book();
            assert!(book.put_back(&good, BUNDLE, &record, lost).unwrap());
        };
        let asked = Cell::new(0);
        let sum = fx.run_with(&|| true, &|| {
            asked.set(asked.get() + 1);
            if asked.get() == n {
                mend();
            }
            false
        });
        if asked.get() < n {
            assert_eq!(sum.unwrap().bad.len(), 1, "{n} {lost}");
            continue;
        }
        assert_eq!(kinds(&sum.unwrap().bad), [], "{n} {lost}");
        assert_eq!(fx.records(BUNDLE), [record]);
        assert_eq!(fx.found(), [], "{n} {lost}");
    }
}

#[test]
fn personal_findings_name_what_is_left_to_do() {
    let bad = |path: &str, kind: Kind, expect: &str| {
        let (unit, rel) = path.split_once('/').unwrap();
        Finding {
            at: at(unit, "", rel),
            kind,
            expect: expect.into(),
            size: None,
            found: "x".into(),
            tried: String::new(),
        }
    };
    let month = "local-personal/docs/2026-12";
    for (path, kind, expect, mends, words) in [
        (BUNDLE, Kind::Mismatch, "a", true, "/github/o/r.refs, and"),
        (BUNDLE, Kind::Unreadable, "a", true, "/github/o/r.refs, and"),
        (
            BUNDLE,
            Kind::Missing,
            "a",
            true,
            "if not, and no copy has it",
        ),
        (BUNDLE, Kind::Mismatch, "", false, "did not finish"),
        (
            BUNDLE,
            Kind::Changed,
            "a",
            false,
            "--accept github-repos-personal/o/r`",
        ),
        (
            "github-repos-personal/identity.age",
            Kind::Mismatch,
            "a",
            true,
            "/personal/identity.age there",
        ),
        (
            &format!("{month}/L0.tar.zst.age"),
            Kind::Mismatch,
            "a",
            true,
            "--local-only",
        ),
        (
            &format!("{month}/D03.tar.zst.age"),
            Kind::Mismatch,
            "a",
            true,
            "that day's state",
        ),
    ] {
        let f = [bad(path, kind, expect)];
        // Windows prints the host paths with both separators.
        let text = findings(&f).replace('\\', "/");
        assert!(text.contains(words), "{path} {kind:?}: {text}");
        assert_eq!(text.contains("verify --repair`"), mends, "{text}");
        let (jobs, rest) = repair::jobs(&Catalog::embedded().unwrap(), &f);
        if mends {
            assert_eq!((jobs, rest.len()), (vec![JobKind::Repair], 0));
        } else {
            assert_eq!((jobs, rest.len()), (vec![], 1), "{path} {kind:?}");
        }
    }
}

#[cfg(unix)]
#[test]
fn a_personal_directory_that_cannot_be_read_does_not_hide_the_rest() {
    use std::os::unix::fs::PermissionsExt;
    let fx = Fx::new();
    let l0 = "local-personal/docs/2026-12/L0.tar.zst.age";
    fx.publish(l0, b"a");
    fx.publish("local-personal/music/2026-12/L0.tar.zst.age", b"b");
    fx.rot(l0);
    let mode = |m| {
        let dir = fx.path("local-personal/music");
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(m)).unwrap();
    };
    mode(0o000);
    if std::fs::read_dir(fx.path("local-personal/music")).is_ok() {
        mode(0o755);
        return; // root reads anything
    }
    let found = fx.found();
    mode(0o755);
    assert_eq!(
        found,
        [
            ("local-personal".to_string(), Kind::Unreadable),
            (l0.to_string(), Kind::Mismatch),
            (
                "local-personal/music/2026-12/L0.tar.zst.age".to_string(),
                Kind::Unreadable
            ),
        ]
    );
    assert_eq!(fx.found(), one(l0, Kind::Mismatch));
}

#[test]
fn versions_are_known_by_name() {
    for (name, ok) in [
        ("2026-12-01", true),
        ("2026-12-01-10", true),
        ("2026-12-1", false),
        ("2026-12-01-", false),
        ("2026-12-01-1-1", false),
        ("fedora-44", false),
        (".staging", false),
    ] {
        assert_eq!(is_version(name), ok, "{name}");
    }
}
