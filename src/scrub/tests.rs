use super::*;
use crate::public::Public;
use crate::queue::JobKind;
use crate::testutil::{TempDir, paths};
use std::cell::{Cell, RefCell};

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
            wanted: &|u| !self.unwanted.borrow().iter().any(|x| x == u),
            here,
            stop,
            say: &|_| {},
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
            let res = accept_between_runs(&fx.paths, &fx.file(), "public/demo");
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
                fx.tree(KIT, &[("README.txt", b"read me")]);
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
