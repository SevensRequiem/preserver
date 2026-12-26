#![cfg(unix)]

use super::*;
use crate::public::versioned::SetFile;
use crate::resolve::hex;
use crate::scrub::personal::Tee;
use crate::testutil::{TempDir, locked};
use std::fmt::Write as _;
use std::os::unix::fs::MetadataExt;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize};

const PRIMARY: &str = "0123-ABCD";
const OTHER: &str = "4567-EF01";

/// A fake primary at `tmp/primary` and an empty target at `tmp/target`; the other drive
/// "mounts" at `tmp/target` while `plugged` and `mounted` are set.
struct Fake {
    tmp: TempDir,
    store: Store,
    plugged: AtomicBool,
    mounted: AtomicBool,
    fstype: Mutex<String>,
    said: Mutex<String>,
    /// A target of this many bytes, one byte per cluster: free is what its files leave.
    capacity: Mutex<Option<u64>>,
    /// Runs once when the lane next says something: right after a run's plan, before it writes.
    on_say: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

fn du(p: &Path) -> u64 {
    std::fs::read_dir(p)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| match e.metadata() {
            Ok(m) if m.is_dir() => du(&e.path()),
            Ok(m) => m.len(),
            Err(_) => 0,
        })
        .sum()
}

impl Fake {
    fn new() -> Self {
        let tmp = TempDir::new();
        let src = tmp.path().join("primary/preserver");
        for (rel, data) in [
            ("github-repos-personal/o/r.bundle.age", "bundle"),
            ("local-personal/docs/2026-11/L0.tar.zst.age", "level 0"),
            ("kit/README", "read me"),
            ("kit/bin/tool", "#!/bin/sh\n"),
            ("kit-extra/notes.txt", "mine"),
        ] {
            write(&src.join(rel), data.as_bytes());
        }
        std::os::unix::fs::symlink("README", src.join("kit/LINK")).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", src.join("kit/out")).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", src.join("kit-extra/out")).unwrap();
        std::fs::create_dir_all(tmp.path().join("target")).unwrap();
        std::fs::create_dir_all(tmp.path().join("queue")).unwrap();
        let f = Self {
            store: Store::new(tmp.path().join("queue")),
            tmp,
            plugged: AtomicBool::new(true),
            mounted: AtomicBool::new(true),
            fstype: Mutex::new("ext4".into()),
            said: Mutex::new(String::new()),
            capacity: Mutex::new(None),
            on_say: Mutex::new(None),
        };
        write(&f.home().join("identity.age"), &locked("home key"));
        f.version(
            "keys",
            "2026-11-01",
            &[
                ("gnu-keyring/a.gpg", b"key a"),
                ("fedora-keys/b.gpg", b"key b"),
            ],
        );
        f.version("specs", "2026-11-01", &[("intel-sdm/sdm.pdf", b"manual")]);
        f
    }

    fn primary(&self) -> PathBuf {
        self.tmp.path().join("primary")
    }

    fn target(&self) -> PathBuf {
        self.tmp.path().join("target")
    }

    /// The host's own copy of the key.
    fn home(&self) -> PathBuf {
        crate::testutil::paths(self.tmp.path()).personal
    }

    fn dst(&self) -> PathBuf {
        self.target().join("preserver")
    }

    /// A set version on the primary as `public` leaves it: files, SET.toml, SHA256SUMS.
    fn version(&self, set: &str, version: &str, files: &[(&str, &[u8])]) {
        let dir = self
            .primary()
            .join("preserver/public")
            .join(set)
            .join(version);
        let mut sums = String::new();
        for (rel, data) in files {
            write(&dir.join(rel), data);
            writeln!(sums, "{}  {rel}", hex(&Sha256::digest(data))).unwrap();
        }
        let sf = SetFile {
            set: set.into(),
            version: version.into(),
            ..SetFile::default()
        };
        let toml = toml::to_string(&sf).unwrap();
        write(&dir.join("SET.toml"), toml.as_bytes());
        writeln!(sums, "{}  SET.toml", hex(&Sha256::digest(toml.as_bytes()))).unwrap();
        write(&dir.join("SHA256SUMS"), sums.as_bytes());
    }

    fn with_env<T>(&self, f: impl FnOnce(&Env) -> T) -> T {
        let drive = |id: &DriveId| {
            if id.matches(PRIMARY) {
                DriveAt::Mounted(self.primary())
            } else if !id.matches(OTHER) || !self.plugged.load(Ordering::Relaxed) {
                DriveAt::Absent
            } else if self.mounted.load(Ordering::Relaxed) {
                DriveAt::Mounted(self.target())
            } else {
                DriveAt::Unmounted
            }
        };
        let fstype = |_: &Target, _: &Path| self.fstype.lock().unwrap().clone();
        let say = |s: &str| {
            self.said.lock().unwrap().push_str(s);
            let hook = self.on_say.lock().unwrap().take();
            if let Some(hook) = hook {
                hook();
            }
        };
        let cap = *self.capacity.lock().unwrap();
        let free = |_: &Path| match cap {
            Some(c) => Ok((c.saturating_sub(du(&self.target())), c)),
            None => Ok((1 << 40, 1 << 41)),
        };
        f(&Env {
            drive: &drive,
            fstype: &fstype,
            free: &free,
            cluster: &|_| if cap.is_some() { 1 } else { 4096 },
            say: &say,
            kit_lock: &self.kit_lock(),
            gate: &self.gate(),
            book: &|id, mnt| {
                assert!(id.matches(PRIMARY) && mnt == self.primary());
                self.book()
            },
            rule: &|id| rule_kind(&crate::testutil::paths(self.tmp.path()), id),
            home: &self.home(),
        })
    }

    /// The primary's records, as on FAT.
    fn book(&self) -> Book {
        let mut paths = crate::testutil::paths(self.tmp.path());
        paths.mnt = self.primary();
        let mut book = Book::new(&paths, &PRIMARY.parse().unwrap());
        book.fat = true;
        book
    }

    /// Writes a personal archive to the primary as a backup does.
    fn back_up(&self, rel: &str, data: &[u8]) {
        let dest = self.primary().join("preserver").join(rel);
        let tmp = dest.with_extension("age.tmp");
        std::fs::create_dir_all(dest.parent().unwrap()).unwrap();
        let mut tee = Tee::create(&tmp).unwrap();
        io::Write::write_all(&mut tee, data).unwrap();
        self.book()
            .publish(&tmp, &dest, tee.finish().unwrap())
            .unwrap();
    }

    fn gate(&self) -> crate::gate::Gate {
        crate::gate::Gate::new(&crate::testutil::paths(self.tmp.path()))
    }

    fn kit_lock(&self) -> PathBuf {
        self.tmp.path().join("run/preserver-kit.lock")
    }

    fn assemble(
        &self,
        set: &crate::catalog::Set,
        bins: &[crate::kit::Bin],
    ) -> Result<crate::kit::Done> {
        crate::kit::assemble(
            &self.primary().join("preserver"),
            set,
            bins,
            &|| crate::status::lock(&self.kit_lock()),
            jiff::Timestamp::now(),
        )
    }

    fn job(&self, target: Target, sets: &[&str]) -> Job {
        let cat = Catalog::embedded().unwrap();
        let tokens: Vec<String> = sets.iter().map(ToString::to_string).collect();
        let kind = JobKind::Copy {
            target,
            sets: rules::resolve_sets(&cat, &tokens).unwrap(),
            size: None,
            rule: None,
        };
        self.store
            .create(&kind, &PRIMARY.parse().unwrap(), ONE_OFF_PRIORITY)
            .unwrap()
    }

    fn dir_target(&self) -> Target {
        Target::Dir {
            path: self.target(),
        }
    }

    /// Queues a copy to the target directory and runs the lane; the job as it ended.
    fn copy(&self, sets: &[&str]) -> Job {
        let id = self.job(self.dir_target(), sets).id;
        self.with_env(|env| work(&self.store, env, Pass::FRESH))
            .unwrap();
        self.store.job(&id).unwrap()
    }
}

fn write(path: &Path, data: &[u8]) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, data).unwrap();
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap()
}

fn ino(path: &Path) -> u64 {
    std::fs::metadata(path).unwrap().ino()
}

#[test]
fn copies_everything_and_a_rerun_writes_nothing() {
    let f = Fake::new();
    let job = f.copy(&["keys", "specs", "kit"]);
    assert_eq!(job.state, JobState::Done, "{:?}", job.error);
    let d = f.dst();
    assert_eq!(
        read(&d.join("public/keys/2026-11-01/gnu-keyring/a.gpg")),
        "key a"
    );
    assert_eq!(
        read(&d.join("public/specs/2026-11-01/intel-sdm/sdm.pdf")),
        "manual"
    );
    assert!(read(&d.join("public/keys/2026-11-01/SHA256SUMS")).contains("fedora-keys/b.gpg"));
    assert_eq!(
        read(&d.join("github-repos-personal/o/r.bundle.age")),
        "bundle"
    );
    assert_eq!(
        read(&d.join("local-personal/docs/2026-11/L0.tar.zst.age")),
        "level 0"
    );
    // Assembly writes no links: one in the kit was put there by hand and stays behind.
    for link in ["kit/LINK", "kit/out", "kit-extra/out"] {
        assert!(std::fs::symlink_metadata(d.join(link)).is_err(), "{link}");
    }
    assert_eq!(read(&d.join("kit/README")), "read me");
    assert_eq!(read(&d.join("kit-extra/notes.txt")), "mine");
    assert!(!d.join("kit.tar").exists());
    assert!(d.join("INDEX.html").is_file());
    assert!(d.join(STATE).is_file());
    assert!(job.progress.bytes_done > 0);

    let before = ino(&d.join("public/keys/2026-11-01/gnu-keyring/a.gpg"));
    let personal = ino(&d.join("github-repos-personal/o/r.bundle.age"));
    let again = f.copy(&["keys", "specs", "kit"]);
    assert_eq!(again.state, JobState::Done, "{:?}", again.error);
    assert_eq!(again.progress.bytes_done, 0);
    assert_eq!(
        ino(&d.join("public/keys/2026-11-01/gnu-keyring/a.gpg")),
        before
    );
    assert_eq!(
        ino(&d.join("github-repos-personal/o/r.bundle.age")),
        personal
    );
}

impl Fake {
    /// The files of the personal trees on the target.
    fn stored(&self) -> Vec<String> {
        let mut out = Vec::new();
        for tree in ["github-repos-personal", "local-personal"] {
            walk(&self.dst().join(tree), tree, false, &mut out).unwrap();
        }
        let mut out: Vec<String> = out.into_iter().map(|(rel, ..)| rel).collect();
        out.sort();
        out
    }
}

const KEY: &str = "github-repos-personal/identity.age";
const BUNDLE: &str = "github-repos-personal/o/r.bundle.age";
const DOCS: &str = "local-personal/docs/2026-11/L0.tar.zst.age";
const DOCS_DIFF: &str = "local-personal/docs/2026-11/D05.tar.zst.age";
const MUSIC: &str = "local-personal/music/2026-11/L0.tar.zst.age";

/// A primary with a key, two folders and a differential.
fn parts_fake() -> Fake {
    let f = Fake::new();
    for rel in [DOCS_DIFF, MUSIC] {
        write(&f.primary().join("preserver").join(rel), rel.as_bytes());
    }
    write(&f.primary().join("preserver").join(KEY), &locked("key"));
    f
}

#[test]
fn a_named_part_comes_alone_with_the_key() {
    for (sets, want) in [
        (vec!["keys"], vec![KEY, BUNDLE, DOCS_DIFF, DOCS, MUSIC]),
        (
            vec!["personal/local/docs", "keys"],
            vec![KEY, DOCS_DIFF, DOCS],
        ),
        (vec!["personal/github"], vec![KEY, BUNDLE]),
        (
            vec!["keys", "-personal/local/docs"],
            vec![KEY, BUNDLE, MUSIC],
        ),
        (vec!["keys", "-personal"], vec![]),
    ] {
        let f = parts_fake();
        let job = f.copy(&sets);
        assert_eq!(job.state, JobState::Done, "{sets:?}: {:?}", job.error);
        assert_eq!(f.stored(), want, "{sets:?}");
        assert_eq!(
            f.dst().join("public/keys").is_dir(),
            sets[0] != "personal/github"
        );
        // The files, the kit left out: what the progress counts is what was copied.
        let public = if sets.contains(&"keys") { 2 } else { 0 };
        assert_eq!(job.progress.files_total, want.len() as u64 + public);
        assert_eq!(job.progress.files_done, job.progress.files_total);
        assert!(!f.said.lock().unwrap().contains("left out"), "{sets:?}");
    }
}

/// A part no longer wanted stays on the target and takes its room; the rest goes on.
#[test]
fn leaving_a_part_out_later_deletes_nothing() {
    let f = parts_fake();
    f.copy(&["personal"]);
    let all = f.stored();
    let new = "local-personal/docs/2026-12/L0.tar.zst.age";
    for rel in [new, "local-personal/music/2026-12/L0.tar.zst.age"] {
        write(&f.primary().join("preserver").join(rel), b"december");
    }
    let job = f.copy(&["personal/local/docs"]);
    assert_eq!(job.state, JobState::Done, "{:?}", job.error);
    let mut want = all;
    want.push(new.to_string());
    want.sort();
    assert_eq!(f.stored(), want);

    // Its size counts against a limit even so.
    let (kept, limit) = (du(&f.dst()), 4096);
    write(&f.dst().join(MUSIC), &vec![0; 64 << 10]);
    let scanned = |sets: &[&str]| {
        let sets: Vec<String> = sets.iter().map(ToString::to_string).collect();
        scan(
            &Catalog::embedded().unwrap(),
            &f.primary().join("preserver"),
            Some(&f.dst()),
            &sets,
            1 << 30,
            Some(limit),
            Limits::of("ext4", 1),
            &f.kit_lock(),
            true,
        )
        .unwrap()
        .0
    };
    assert!(kept < 64 << 10);
    for sets in [&["personal/local/docs"][..], &["keys"]] {
        let i = scanned(sets);
        assert!(i.personal_kept + i.other_kept >= 64 << 10, "{sets:?}");
    }
}

/// A folder added to config.toml and ticked before its first backup.
#[test]
fn a_part_the_primary_has_nothing_of_is_said_and_the_rest_is_copied() {
    let f = parts_fake();
    let job = f.copy(&["personal/local/new", "personal/github"]);
    assert_eq!(job.state, JobState::Done, "{:?}", job.error);
    assert_eq!(f.stored(), [KEY, BUNDLE]);
    let said = f.said.lock().unwrap();
    assert!(
        said.contains("personal/local/new: no backups of it on the primary yet"),
        "{said}"
    );
}

/// `init` puts the key on the primary of that day. One chosen later never gets it, and backups go
/// on there all the same.
#[test]
fn a_primary_without_the_key_makes_no_copy_without_one() {
    for (sets, archive) in [
        ("personal/local/docs", DOCS),
        ("personal/github", BUNDLE),
        ("personal", MUSIC),
    ] {
        let f = parts_fake();
        std::fs::remove_file(f.primary().join("preserver").join(KEY)).unwrap();
        write(&f.home().join("recipient.txt"), b"age1x");
        let home_key = std::fs::read(f.home().join("identity.age")).unwrap();
        let on_target = || std::fs::read(f.dst().join(KEY)).unwrap();
        let job = f.copy(&[sets]);
        assert_eq!(job.state, JobState::Done, "{:?}", job.error);
        assert!(f.stored().iter().any(|r| r == archive), "{sets}");
        assert_eq!(on_target(), home_key, "{sets}");
        assert_eq!(read(&f.dst().join(parts::RECIPIENT)), "age1x", "{sets}");

        // The target has it now, so home may lose its own.
        std::fs::remove_file(f.home().join("identity.age")).unwrap();
        let job = f.copy(&[sets]);
        assert_eq!(job.state, JobState::Done, "{:?}", job.error);

        // Another key there is the only one its older archives open with: it stays.
        write(&f.home().join("identity.age"), &locked("new key"));
        let job = f.copy(&[sets]);
        assert_eq!(job.state, JobState::Failed);
        assert!(job.error.unwrap().contains("not the one in"), "{sets}");
        assert_eq!(on_target(), home_key, "{sets}");
    }

    // No key anywhere: the archives go, and the job says what they lack.
    let f = parts_fake();
    std::fs::remove_file(f.primary().join("preserver").join(KEY)).unwrap();
    std::fs::remove_file(f.home().join("identity.age")).unwrap();
    let sets = ["personal/local/docs".to_string()];
    let plan = || {
        let primary = PRIMARY.parse().unwrap();
        f.with_env(|env| dry_run(env, &primary, &f.dir_target(), &sets, None))
            .unwrap()
    };
    assert!(plan().contains("the key for a restore: neither"));
    let job = f.copy(&["personal/local/docs"]);
    assert_eq!(job.state, JobState::Failed);
    let err = job.error.unwrap();
    assert!(err.contains("cannot be restored by itself"), "{err}");
    assert_eq!(f.stored(), [DOCS_DIFF, DOCS]);

    // Without archives there is nothing to open.
    let f = parts_fake();
    let job = f.copy(&["keys", "-personal"]);
    assert_eq!(job.state, JobState::Done, "{:?}", job.error);
    assert_eq!(f.stored(), Vec::<String>::new());
    for tree in ["github-repos-personal", "local-personal"] {
        std::fs::remove_dir_all(f.primary().join("preserver").join(tree)).unwrap();
    }
    std::fs::remove_file(f.home().join("identity.age")).unwrap();
    let job = f.copy(&["keys"]);
    assert_eq!(job.state, JobState::Done, "{:?}", job.error);
}

/// A key in clear as `age-keygen` writes it, and the `recipient.txt` that names it.
fn clear_key() -> (Vec<u8>, String) {
    use age::secrecy::ExposeSecret;
    let id = age::x25519::Identity::generate();
    let key = format!("# created: x\n{}\n", id.to_string().expose_secret());
    (key.into_bytes(), id.to_public().to_string())
}

/// A key in clear beside the archives it opens is no better than archives in clear.
#[test]
fn a_key_without_a_passphrase_never_goes_beside_the_archives() {
    // In clear, and encrypted for a key instead of a passphrase.
    let (clear, own) = clear_key();
    let to = age::x25519::Identity::generate().to_public();
    let mut w = crate::crypt::encrypt(&[to], Vec::new()).unwrap();
    io::Write::write_all(&mut w, &clear).unwrap();
    let sets = ["personal/local/docs".to_string()];
    for bad in [clear, w.finish().unwrap(), Vec::new()] {
        // The one at home, with none on the primary.
        let f = parts_fake();
        let on_primary = f.primary().join("preserver").join(KEY);
        std::fs::remove_file(&on_primary).unwrap();
        write(&f.home().join("identity.age"), &bad);
        write(&f.home().join("recipient.txt"), b"age1x");
        let plan = || {
            let primary = PRIMARY.parse().unwrap();
            f.with_env(|env| dry_run(env, &primary, &f.dir_target(), &sets, None))
                .unwrap()
        };
        assert!(plan().contains("not an age file locked with a passphrase"));
        let job = f.copy(&[&sets[0]]);
        assert_eq!(job.state, JobState::Failed);
        let err = job.error.unwrap();
        assert!(err.contains("cannot be restored by itself"), "{err}");
        assert!(err.contains(&f.home().display().to_string()), "{err}");
        assert!(err.contains("locked with a passphrase"), "{err}");
        assert_eq!(f.stored(), [DOCS_DIFF, DOCS], "no key file");

        // The one on the primary. The key at home does not make up for it.
        write(&f.home().join("identity.age"), &locked("home key"));
        write(&on_primary, &bad);
        assert!(plan().contains("on the primary is not an age file locked"));
        let job = f.copy(&[&sets[0]]);
        assert_eq!(job.state, JobState::Failed);
        let err = job.error.unwrap();
        assert!(err.contains("on the primary is not an age file"), "{err}");
        assert_eq!(f.stored(), [DOCS_DIFF, DOCS]);

        // One a copy put on the target before this was checked is not passed over.
        write(&f.dst().join(KEY), &bad);
        write(&on_primary, &bad);
        let err = f.copy(&[&sets[0]]).error.unwrap();
        let sealed = crate::crypt::is_age_file(&bad);
        let means = if sealed {
            "it is encrypted to another key"
        } else if bad.is_empty() {
            "no age X25519 key was found in it"
        } else {
            "anyone with this copy"
        };
        assert!(err.contains(means), "{err}");
        assert_eq!(
            err.contains("anyone with this copy"),
            !sealed && !bad.is_empty(),
            "{err}"
        );
        write(&on_primary, &locked("key"));
        // Which key a clear one is it says itself, an encrypted one only beside it.
        if !bad.is_empty() {
            let one = if sealed { recipient() } else { own.clone() };
            write(
                &f.primary().join("preserver").join(parts::RECIPIENT),
                one.as_bytes(),
            );
            write(&f.dst().join(parts::RECIPIENT), one.as_bytes());
        }
        let job = f.copy(&[&sets[0]]);
        assert_eq!(job.state, JobState::Done, "{:?}", job.error);
        let key = std::fs::read(f.dst().join(KEY)).unwrap();
        assert_eq!(key, std::fs::read(&on_primary).unwrap());
    }
}

/// The key was replaced by a clear one after the scan looked at it. Not one byte of that reaches
/// the target: the ones found locked are written, and the primary's file is not read again.
#[test]
fn the_key_bytes_that_were_checked_are_the_ones_written() {
    let f = parts_fake();
    let on_primary = f.primary().join("preserver").join(KEY);
    let checked = std::fs::read(&on_primary).unwrap();
    *f.on_say.lock().unwrap() = Some(Box::new(move || {
        write(&on_primary, b"AGE-SECRET-KEY-1QQQQ");
    }));
    let job = f.copy(&["personal/local/docs"]);
    assert_eq!(job.state, JobState::Done, "{:?}", job.error);
    assert_eq!(std::fs::read(f.dst().join(KEY)).unwrap(), checked);
    assert_eq!(f.stored(), [KEY, DOCS_DIFF, DOCS]);
    assert_eq!(job.progress.files_done, job.progress.files_total);

    // The next run finds the clear one, and the target keeps the key it has.
    let err = f.copy(&["personal/local/docs"]).error.unwrap();
    assert!(err.contains("on the primary is not an age file"), "{err}");
    assert_eq!(std::fs::read(f.dst().join(KEY)).unwrap(), checked);
}

fn recipient() -> String {
    age::x25519::Identity::generate().to_public().to_string()
}

/// The stick of a lost primary, copied to from its successor: its key is the only one left that
/// opens what it holds.
#[test]
fn another_locked_key_on_the_target_is_kept() {
    let (old, new) = (recipient(), recipient());
    let keys = [
        KEY,
        "local-personal/docs/identity.age",
        "github-repos-personal/Identity.age",
        "local-personal/docs/Identity.age",
    ];
    // The recipients on the primary and on the target, and whether they show one key pair.
    for (ours, theirs, one_pair) in [
        (Some(&new), Some(&old), false),
        (Some(&new), None, false),
        (None, Some(&old), false),
        (None, None, false),
        (Some(&old), Some(&old), true),
    ] {
        for key in keys {
            let beside = beside(key, "recipient.txt");
            let f = parts_fake();
            let src = f.primary().join("preserver");
            write(&src.join(key), &locked("old"));
            if let Some(r) = theirs {
                write(&src.join(&beside), r.as_bytes());
            }
            let job = f.copy(&["personal/local/docs"]);
            assert_eq!(job.state, JobState::Done, "{:?}", job.error);
            let before = std::fs::read(f.dst().join(key)).unwrap();

            // Of the same length, as every key 'init' makes: only the bytes tell them apart.
            let after = locked("new");
            assert_eq!(before.len(), after.len());
            write(&src.join(key), &after);
            let _ = std::fs::remove_file(src.join(&beside));
            if let Some(r) = ours {
                write(&src.join(&beside), r.as_bytes());
            }
            write(&src.join(DOCS), b"a new archive");
            // The second run must not find a recipient the first one put there.
            for _ in 0..2 {
                let job = f.copy(&["personal/local/docs"]);
                let there = std::fs::read(f.dst().join(key)).unwrap();
                assert_eq!(read(&f.dst().join(DOCS)), "a new archive");
                if one_pair {
                    assert_eq!(job.state, JobState::Done, "{:?}", job.error);
                    assert_eq!(there, after);
                    continue;
                }
                assert_eq!(job.state, JobState::Failed);
                let err = job.error.unwrap();
                assert!(err.contains("is another key than the one"), "{err}");
                assert_eq!(there, before, "{key} {ours:?} {theirs:?}");
                let r = std::fs::read_to_string(f.dst().join(&beside)).ok();
                assert_eq!(r.as_ref(), theirs);
            }
        }
    }
}

/// Where case tells names apart, the target's key can lie beside the primary's, or the one from
/// home, under another spelling.
#[test]
fn a_recipient_vouches_for_the_keys_of_every_spelling_beside_it() {
    const OTHER: &str = "github-repos-personal/Identity.age";
    let (old, new) = (recipient(), recipient());
    let sets = ["personal/local/docs".to_string()];
    for (from_home, theirs) in [
        (false, Some(&old)),
        (false, None),
        (true, Some(&old)),
        (true, None),
    ] {
        let f = parts_fake();
        let src = f.primary().join("preserver");
        // Marks the target as a copy's.
        f.copy(&[&sets[0]]);
        std::fs::remove_file(f.dst().join(KEY)).unwrap();
        let before = locked("old");
        write(&f.dst().join(OTHER), &before);
        if f.dst().join(KEY).exists() {
            return; // Case does not tell names apart here.
        }
        if let Some(r) = theirs {
            write(&f.dst().join(parts::RECIPIENT), r.as_bytes());
        }
        if from_home {
            std::fs::remove_file(src.join(KEY)).unwrap();
            write(&f.home().join("recipient.txt"), new.as_bytes());
        } else {
            write(&src.join(parts::RECIPIENT), new.as_bytes());
        }
        let primary = PRIMARY.parse().unwrap();
        let plan = f
            .with_env(|env| dry_run(env, &primary, &f.dir_target(), &sets, None))
            .unwrap();
        assert!(plan.contains("nothing shows that it belongs"), "{plan}");

        let job = f.copy(&[&sets[0]]);
        assert_eq!(job.state, JobState::Failed);
        let err = job.error.unwrap();
        assert!(err.contains("nothing shows that it belongs"), "{err}");
        let r = std::fs::read_to_string(f.dst().join(parts::RECIPIENT)).ok();
        assert_eq!(r.as_ref(), theirs);
        assert!(f.dst().join(KEY).exists(), "the key itself goes");

        // A recipient put there would now let this key replace the old one.
        write(&src.join(OTHER), &locked("new"));
        write(&src.join(parts::RECIPIENT), new.as_bytes());
        let err = f.copy(&[&sets[0]]).error.unwrap();
        assert!(err.contains("is another key than the one"), "{err}");
        assert_eq!(std::fs::read(f.dst().join(OTHER)).unwrap(), before);
    }
}

/// In clear or encrypted to another key, it is a key all the same: nothing else may open the
/// older archives beside it.
#[test]
fn another_key_without_a_passphrase_on_the_target_is_kept() {
    let ((clear, own), new) = (clear_key(), recipient());
    let to = age::x25519::Identity::generate().to_public();
    let mut w = crate::crypt::encrypt(&[to], Vec::new()).unwrap();
    io::Write::write_all(&mut w, &clear).unwrap();
    let sealed = w.finish().unwrap();
    // The recipients on the primary and on the target, and whether the primary's key takes over.
    for (there, ours, theirs, goes) in [
        (&clear, Some(&new), Some(&own), false),
        (&clear, Some(&new), None, false),
        (&clear, None, None, false),
        // The key itself says more than the file beside it.
        (&clear, Some(&new), Some(&new), false),
        (&clear, Some(&own), None, true),
        (&sealed, Some(&new), Some(&own), false),
        (&sealed, Some(&own), None, false),
        (&sealed, Some(&own), Some(&own), true),
    ] {
        let f = parts_fake();
        let src = f.primary().join("preserver");
        if let Some(r) = ours {
            write(&src.join(parts::RECIPIENT), r.as_bytes());
        }
        assert!(f.copy(&["keys", "-personal"]).error.is_none());
        write(&f.dst().join(KEY), there);
        if let Some(r) = theirs {
            write(&f.dst().join(parts::RECIPIENT), r.as_bytes());
        }
        // The second run must not find a recipient the first one put there.
        for _ in 0..2 {
            let job = f.copy(&["personal"]);
            let now = std::fs::read(f.dst().join(KEY)).unwrap();
            assert_eq!(read(&f.dst().join(DOCS)), "level 0");
            if goes {
                assert_eq!(job.state, JobState::Done, "{:?}", job.error);
                assert_eq!(now, std::fs::read(src.join(KEY)).unwrap());
                continue;
            }
            assert_eq!(job.state, JobState::Failed);
            let err = job.error.unwrap();
            assert!(err.contains("is another key than the one"), "{err}");
            let open = there == &clear;
            assert_eq!(err.contains("anyone with this copy"), open, "{err}");
            assert_eq!(err.contains("encrypted to another key"), !open, "{err}");
            assert_eq!(&now, there, "{ours:?} {theirs:?}");
            let r = std::fs::read_to_string(f.dst().join(parts::RECIPIENT)).ok();
            assert_eq!(r.as_ref(), theirs);
        }
    }
}

/// The header of a rotted key still says it is locked, and an equal `recipient.txt` that it is
/// the same key pair.
#[test]
fn a_key_that_rotted_on_the_primary_replaces_nothing() {
    let f = parts_fake();
    let src = f.primary().join("preserver");
    let good = std::fs::read(src.join(KEY)).unwrap();
    f.back_up(KEY, &good);
    write(&src.join(parts::RECIPIENT), recipient().as_bytes());
    let job = f.copy(&["personal"]);
    assert_eq!(job.state, JobState::Done, "{:?}", job.error);

    let mut bad = good.clone();
    *bad.last_mut().unwrap() ^= 1;
    assert_eq!(lock_of(&bad), Lock::Passphrase);
    rewrite(&src.join(KEY), &bad, 0);
    let fails = || {
        let job = f.copy(&["personal"]);
        assert_eq!(job.state, JobState::Failed);
        let err = job.error.unwrap();
        assert!(err.contains("1 personal files are damaged"), "{err}");
        assert!(err.contains(KEY), "{err}");
        err
    };
    fails();
    assert_eq!(std::fs::read(f.dst().join(KEY)).unwrap(), good);

    // Nor does it go where there is none, or its recipient without it.
    std::fs::remove_dir_all(f.dst().join("github-repos-personal")).unwrap();
    let err = fails();
    assert!(err.contains("the key beside it is damaged"), "{err}");
    assert_eq!(f.stored(), [BUNDLE, DOCS_DIFF, DOCS, MUSIC]);

    // A new passphrase is a new file, not rot.
    let new = locked("yek");
    rewrite(&src.join(KEY), &new, 600);
    let job = f.copy(&["personal"]);
    assert_eq!(job.state, JobState::Done, "{:?}", job.error);
    assert_eq!(std::fs::read(f.dst().join(KEY)).unwrap(), new);
}

/// A backup of the same day lands between the read of the records and the look at the key.
#[test]
fn a_key_recorded_again_since_the_records_were_read_is_not_damaged() {
    let f = parts_fake();
    f.back_up(KEY, &locked("key"));
    let had = f.book().load().unwrap().remove(KEY).unwrap();
    let new = locked("yek");
    f.back_up(KEY, &new);
    let book = f.book();
    // The earlier record still looks like this file's: it alone would call the key damaged.
    assert_eq!(book.sums(KEY, &had).len(), 1);
    let sha = |data: &[u8]| hex(&Sha256::digest(data));
    assert!(recorded(&book, KEY, &had, &sha(&new)).unwrap());
    assert!(!recorded(&book, KEY, &had, &sha(b"rotted")).unwrap());
}

/// As when two spellings on the primary are one name on the target: the scan saw no key there.
#[test]
fn a_key_that_lands_on_the_target_after_the_scan_is_kept() {
    let f = parts_fake();
    let src = f.primary().join("preserver");
    write(&src.join(parts::RECIPIENT), recipient().as_bytes());
    let other = locked("another");
    let (there, put) = (f.dst().join(KEY), other.clone());
    *f.on_say.lock().unwrap() = Some(Box::new(move || write(&there, &put)));
    let job = f.copy(&["personal"]);
    assert_eq!(job.state, JobState::Failed);
    let err = job.error.unwrap();
    assert!(err.contains("is another key than the one"), "{err}");
    assert_eq!(std::fs::read(f.dst().join(KEY)).unwrap(), other);
    assert!(!f.dst().join(parts::RECIPIENT).exists());
}

#[test]
fn a_replaced_key_is_found_under_another_spelling() {
    const OTHER: &str = "github-repos-personal/Identity.age";
    let left = |there: &[&str], opens| {
        let mut there = there.iter().map(|r| (r.to_string(), 1)).collect();
        replaced(&mut there, KEY, opens);
        let mut left: Vec<String> = there.into_keys().collect();
        left.sort();
        left
    };
    assert_eq!(left(&[OTHER, BUNDLE], true), [BUNDLE]);
    assert_eq!(left(&[OTHER, BUNDLE], false), [OTHER, BUNDLE]);
    // Both are listed only where case tells them apart.
    assert_eq!(left(&[KEY, OTHER], true), [OTHER]);
}

/// A key swapped on the target itself is seen though its length and the record say nothing new.
#[test]
fn a_key_changed_on_the_target_is_kept_too() {
    let f = parts_fake();
    f.copy(&["personal"]);
    let other = locked("yek");
    write(&f.dst().join(KEY), &other);
    let err = f.copy(&["personal"]).error.unwrap();
    assert!(err.contains("is another key than the one"), "{err}");
    assert_eq!(std::fs::read(f.dst().join(KEY)).unwrap(), other);
}

/// A recipient alone, without a key, would vouch for the primary's next key.
#[test]
fn a_recipient_does_not_go_beside_a_key_it_is_not_shown_to_belong_to() {
    let f = parts_fake();
    let src = f.primary().join("preserver");
    std::fs::remove_file(src.join(KEY)).unwrap();
    let (home, stale) = (recipient(), recipient());
    write(&f.home().join("recipient.txt"), home.as_bytes());
    write(&src.join(parts::RECIPIENT), stale.as_bytes());
    // The key from home lands in this very run, after the scan found none.
    for _ in 0..2 {
        let err = f.copy(&["personal/local/docs"]).error.unwrap();
        assert!(err.contains("nothing shows that it belongs"), "{err}");
        assert_eq!(read(&f.dst().join(parts::RECIPIENT)), home);
    }
    write(&src.join(KEY), &locked("next"));
    let err = f.copy(&["personal/local/docs"]).error.unwrap();
    assert!(err.contains("is another key than the one"), "{err}");
    let kept = std::fs::read(f.home().join("identity.age")).unwrap();
    assert_eq!(std::fs::read(f.dst().join(KEY)).unwrap(), kept);
}

/// `restore` takes the key from any directory above an archive.
#[test]
fn a_clear_key_anywhere_in_the_personal_trees_is_left_out() {
    let (clear, own) = clear_key();
    for rel in [
        "local-personal/identity.age",
        "local-personal/docs/identity.age",
        "local-personal/docs/2026-11/Identity.age",
        "github-repos-personal/Identity.age",
        "github-repos-personal/o/IDENTITY.AGE",
    ] {
        let f = parts_fake();
        let on_primary = f.primary().join("preserver").join(rel);
        write(&on_primary, &clear);
        let job = f.copy(&["personal"]);
        assert_eq!(job.state, JobState::Failed, "{rel}");
        let err = job.error.unwrap();
        let want = format!("{rel} on the primary is not an age file");
        assert!(err.contains(&want), "{err}");
        assert_eq!(f.stored(), [KEY, BUNDLE, DOCS_DIFF, DOCS, MUSIC]);

        // One an earlier copy left there is named, and a locked one takes its place.
        write(&f.dst().join(rel), &clear);
        let err = f.copy(&["personal"]).error.unwrap();
        assert!(err.contains("anyone with this copy"), "{err}");
        write(&on_primary, &locked("key"));
        write(
            &on_primary.with_file_name(parts::RECIPIENT_NAME),
            own.as_bytes(),
        );
        let job = f.copy(&["personal"]);
        assert_eq!(job.state, JobState::Done, "{:?}", job.error);
        let there = std::fs::read(f.dst().join(rel)).unwrap();
        assert_eq!(there, std::fs::read(&on_primary).unwrap());
    }
}

/// `age -p -a` locks a key all the same, but `restore` cannot read it.
#[test]
fn an_armored_key_is_called_that_and_not_clear() {
    let armored = crate::testutil::armored(&locked("key"));
    let f = parts_fake();
    let on_primary = f.primary().join("preserver").join(KEY);
    let told = |job: Job| {
        assert_eq!(job.state, JobState::Failed);
        let err = job.error.unwrap();
        assert!(err.contains("ASCII-armored"), "{err}");
        assert!(!err.contains("not an age file locked"), "{err}");
        assert!(!err.contains("anyone with this copy"), "{err}");
    };
    write(&on_primary, &armored);
    told(f.copy(&["personal"]));
    assert!(!f.dst().join(KEY).exists());
    // Nor is one on the target called clear, or replaced by another key.
    write(&f.dst().join(KEY), &armored);
    told(f.copy(&["personal"]));
    write(&on_primary, &locked("another"));
    let err = f.copy(&["personal"]).error.unwrap();
    assert!(err.contains("is another key than the one"), "{err}");
    assert_eq!(std::fs::read(f.dst().join(KEY)).unwrap(), armored);

    let f = parts_fake();
    std::fs::remove_file(f.primary().join("preserver").join(KEY)).unwrap();
    write(&f.home().join("identity.age"), &armored);
    told(f.copy(&["personal"]));
}

/// Unreadable is not the same as gone: it may still be the only key.
#[test]
fn a_target_key_that_cannot_be_read_is_not_replaced() {
    let f = parts_fake();
    f.copy(&["personal"]);
    let there = f.dst().join(KEY);
    std::fs::remove_file(&there).unwrap();
    std::os::unix::fs::symlink("elsewhere", &there).unwrap();
    let err = f.copy(&["personal"]).error.unwrap();
    assert!(err.contains("so it was not replaced"), "{err}");
    assert!(std::fs::symlink_metadata(&there).unwrap().is_symlink());
}

/// What a part is for: with nothing but the copy, its archives restore.
#[test]
fn an_archive_restores_from_a_copy_of_its_part_alone() {
    use crate::personal::{Hooks, local, restore};
    use age::secrecy::SecretString;
    let pw = || SecretString::from("pw".to_string());
    let f = Fake::new();
    let src = f.primary().join("preserver");
    let mut paths = crate::testutil::paths(f.tmp.path());
    paths.mnt = f.primary();
    let (locked, public) = crate::crypt::generate(pw()).unwrap();
    write(&src.join(KEY), &locked);
    write(&paths.personal.join("identity.age"), &locked);
    let recipient = paths.personal.join("recipient.txt");
    write(&recipient, format!("{public}\n").as_bytes());

    let mine = f.tmp.path().join("mine");
    write(&mine.join("a.txt"), b"one");
    let cfg = Config::parse(&format!(
        "owners = []\nprimary_uuid = \"{PRIMARY}\"\n[[local]]\nname = \"letters\"\npath = {mine:?}\n"
    ))
    .unwrap();
    let drive = PRIMARY.parse().unwrap();
    local::run(&paths, &drive, &cfg, &Hooks::NONE).unwrap();
    write(&mine.join("b.txt"), b"two");
    local::run(&paths, &drive, &cfg, &Hooks::NONE).unwrap();

    let work = f.tmp.path().join("work");
    std::fs::create_dir(&work).unwrap();
    let git = |args: &[&str]| crate::testutil::git(&work, args);
    git(&["init", "-q", "-b", "main"]);
    write(&work.join("f.txt"), b"content");
    git(&["add", "."]);
    git(&["commit", "-q", "-m", "one"]);
    git(&["bundle", "create", "-q", "plain.bundle", "--all"]);
    let to = crate::crypt::read_recipients(&recipient).unwrap();
    let mut w = crate::crypt::encrypt(&to, Vec::new()).unwrap();
    io::Write::write_all(&mut w, &std::fs::read(work.join("plain.bundle")).unwrap()).unwrap();
    write(&src.join(BUNDLE), &w.finish().unwrap());

    // Another machine: no key at home, no primary.
    let mut other = crate::testutil::paths(&f.tmp.path().join("other"));
    other.mnt = PathBuf::new();
    for (part, file, content, key_on_primary) in [
        ("personal/local/letters", "a.txt", "one", true),
        ("personal/github", "f.txt", "content", true),
        ("personal/local/letters", "a.txt", "one", false),
        ("personal/github", "f.txt", "content", false),
    ] {
        if !key_on_primary {
            let _ = std::fs::remove_file(src.join(KEY));
        }
        std::fs::remove_dir_all(f.target()).unwrap();
        std::fs::create_dir(f.target()).unwrap();
        let job = f.copy(&[part]);
        assert_eq!(job.state, JobState::Done, "{:?}", job.error);
        let archive = |r: &String| parts::is_archive(r);
        let archives: Vec<String> = f.stored().into_iter().filter(archive).collect();
        assert!(!archives.is_empty(), "{part}");
        for (n, rel) in archives.iter().enumerate() {
            let out = format!("out-{file}-{n}-{key_on_primary}");
            let out = f.tmp.path().join(out);
            restore::run_with(&other, &f.dst().join(rel), &out, |id| {
                assert_eq!(id, f.dst().join(KEY));
                Ok(pw())
            })
            .unwrap();
            assert_eq!(read(&out.join(file)), content, "{rel}");
        }
    }
}

/// The rule was edited while its job waited for the drive.
#[test]
fn a_waiting_rule_job_copies_what_the_rule_says_now() {
    let f = parts_fake();
    let mut paths = crate::testutil::paths(f.tmp.path());
    paths.queue = f.tmp.path().join("queue");
    let primary: DriveId = PRIMARY.parse().unwrap();
    let target = Target::Drive {
        id: OTHER.parse().unwrap(),
        subdir: String::new(),
        label: "stick".into(),
    };
    let save = |sets: &[&str], was: &Was| {
        let sets: Vec<String> = sets.iter().map(ToString::to_string).collect();
        save_rule(&paths, &primary, &target, "24:00:00", &sets, None, was)
    };
    let (rule, _) = save(&["personal", "keys"], &Was::New).unwrap();
    f.plugged.store(false, Ordering::Relaxed);
    let kind = rule_kind(&paths, &rule.id).unwrap();
    let id = f
        .store
        .enqueue(&kind, &primary, RULE_PRIORITY, false)
        .unwrap();
    let pass = Pass {
        retry_failed: false,
        retry_blocked: true,
    };
    f.with_env(|e| work(&f.store, e, pass)).unwrap();
    let blocked = JobState::Blocked(BlockReason::DriveAbsent);
    assert_eq!(f.store.job(&id).unwrap().state, blocked);

    let (edited, _) = save(&["personal/local/docs", "specs"], &Was::Rule(&rule)).unwrap();
    assert_eq!(edited.id, rule.id, "and with it the last run");
    let kind = rule_kind(&paths, &rule.id).unwrap();
    let again = f
        .store
        .enqueue(&kind, &primary, RULE_PRIORITY, false)
        .unwrap();
    assert_eq!(again, id, "no second job for one rule");

    f.plugged.store(true, Ordering::Relaxed);
    f.with_env(|e| work(&f.store, e, pass)).unwrap();
    let job = f.store.job(&id).unwrap();
    assert_eq!(job.state, JobState::Done, "{:?}", job.error);
    assert_eq!(f.stored(), [KEY, DOCS_DIFF, DOCS]);
    assert!(f.dst().join("public/specs").is_dir());
    assert!(!f.dst().join("public/keys").exists());

    // What was seen is not what is there any more, and a rule is not added over another.
    assert!(save(&["keys"], &Was::Rule(&rule)).is_err());
    assert!(save(&["keys"], &Was::New).is_err());
    assert_eq!(rules::load(&paths.copy_rules).unwrap(), [edited]);
    // The drive became the primary since.
    let primary = OTHER.parse().unwrap();
    let saved = save_rule(&paths, &primary, &target, "1:00:00", &[], None, &Was::Any);
    let e = saved.unwrap_err().to_string();
    assert!(e.contains("is the primary drive"), "{e}");
}

/// Job files as the version before the parts wrote them, and what it reads of ours.
#[test]
fn queued_jobs_of_the_version_before_the_parts() {
    let old = r#"{"copy":{"target":{"dir":{"path":"/media/stick"}},"sets":["personal","keys"]}}"#;
    let kind: JobKind = serde_json::from_str(old).unwrap();
    let JobKind::Copy { target, sets, .. } = &kind else {
        panic!("{kind:?}");
    };
    assert_eq!(sets, &["personal", "keys"]);
    assert!(parts::takes(sets, DOCS) && parts::takes(sets, BUNDLE));
    let written = |sets: &[&str]| {
        let kind = JobKind::Copy {
            target: target.clone(),
            sets: sets.iter().map(ToString::to_string).collect(),
            size: None,
            rule: None,
        };
        let v = serde_json::to_value(&kind).unwrap();
        assert_eq!(serde_json::from_value::<JobKind>(v.clone()).unwrap(), kind);
        v["copy"]["sets"].clone()
    };
    assert_eq!(
        written(&["personal", "keys"]),
        serde_json::json!(["personal", "keys"])
    );
    // It would copy no personal archive and call the job done.
    for sets in [&["personal/github"][..], &["personal", "!personal/github"]] {
        assert!(!written(sets).is_array(), "{sets:?}");
    }
}

/// Gives the file these bytes and its old mtime moved by `secs`.
fn rewrite(path: &Path, data: &[u8], secs: u64) {
    let mtime = std::fs::metadata(path).unwrap().modified().unwrap();
    std::fs::write(path, data).unwrap();
    let f = std::fs::File::options().write(true).open(path).unwrap();
    f.set_modified(mtime + Duration::from_secs(secs)).unwrap();
}

fn rot(path: &Path, secs: u64) {
    let mut data = std::fs::read(path).unwrap();
    data[0] ^= 1;
    rewrite(path, &data, secs);
}

/// On vfat every mtime looks new after a time zone change, so the copy goes over all of them.
#[test]
fn rot_on_the_primary_never_replaces_the_targets_copy() {
    const L0: &str = "local-personal/docs/2026-11/L0.tar.zst.age";
    const BUNDLE: &str = "github-repos-personal/o/r/2026-11-01.bundle.age";
    // It has no record.
    const OLD: &str = "github-repos-personal/o/r.bundle.age";
    const CHANGED: &str = "github-repos-personal/o/r/2026-11-02.bundle.age";
    let f = Fake::new();
    let src = f.primary().join("preserver");
    for (rel, data) in [(L0, "level 0"), (BUNDLE, "a bundle"), (CHANGED, "another")] {
        f.back_up(rel, data.as_bytes());
    }
    let job = f.copy(&["personal"]);
    assert_eq!(job.state, JobState::Done, "{:?}", job.error);

    rot(&src.join(L0), 3600);
    rot(&src.join(OLD), 3600);
    // Written by something else: no quarter of an hour.
    rot(&src.join(CHANGED), 600);
    rewrite(&src.join(BUNDLE), b"a bundle", 3600);
    let was = ino(&f.dst().join(BUNDLE));
    for _ in 0..2 {
        let job = f.copy(&["personal", "specs"]);
        assert_eq!(job.state, JobState::Failed);
        let error = job.error.unwrap();
        assert!(error.contains("1 personal files are damaged"), "{error}");
        assert!(error.contains(L0), "{error}");
        assert_eq!(read(&f.dst().join(L0)), "level 0");
        for rel in [BUNDLE, OLD, CHANGED] {
            assert_eq!(
                read(&f.dst().join(rel)),
                read(&src.join(rel)),
                "{rel} is copied"
            );
        }
        assert_ne!(ino(&f.dst().join(BUNDLE)), was);
        assert!(f.dst().join("public/specs/2026-11-01").is_dir());
        assert!(!f.dst().join(exec::PERSONAL_TMP).exists());
    }

    // The target's copy is what mends it, and then there is nothing left to say.
    std::fs::copy(f.dst().join(L0), src.join(L0)).unwrap();
    let job = f.copy(&["personal", "specs"]);
    assert_eq!(job.state, JobState::Done, "{:?}", job.error);
}

/// The records are read once for a copy that may take hours.
#[test]
fn a_bundle_written_while_the_copy_runs_is_not_taken_for_rot() {
    const BUNDLE: &str = "github-repos-personal/o/r/2026-11-01.bundle.age";
    let f = Fake::new();
    let src = f.primary().join("preserver");
    let dst = f.dst();
    let book = f.book();
    f.back_up(BUNDLE, b"morning");
    std::fs::create_dir_all(&dst).unwrap();
    let prog = Prog::default();
    let asked = AtomicUsize::new(0);
    // Asked before every chunk, so the morning's file is open.
    let stop = || {
        if asked.fetch_add(1, Ordering::Relaxed) == 0 {
            // In place, as the bytes of a file half read change.
            rot(&src.join(BUNDLE), 0);
            f.back_up(BUNDLE, b"evening, longer");
        }
        false
    };
    let ctx = Ctx {
        gate: &f.gate(),
        stop: &stop,
        prog: &prog,
        free: &|_| Ok((1 << 40, 1 << 41)),
        floor: 0,
        root: &dst,
    };
    let file = FileEnt {
        rel: BUNDLE.into(),
        len: 7,
        sha256: String::new(),
    };
    let mut damaged = Vec::new();
    let done = exec::copy_personal(
        &ctx,
        &src,
        &dst,
        &[file],
        Some(&book),
        &|| true,
        &mut damaged,
    )
    .unwrap();
    assert_eq!(damaged, []);
    assert_eq!(done[0].1, hex(&Sha256::digest(b"evening, longer")));
    assert_eq!(read(&dst.join(BUNDLE)), "evening, longer");
}

/// `/proc/self/mem` is a regular file whose first byte cannot be read: EIO, as from a bad sector.
#[cfg(target_os = "linux")]
#[test]
fn a_file_the_primary_cannot_read_does_not_stop_the_rest() {
    let f = Fake::new();
    let dst = f.dst();
    std::fs::create_dir_all(&dst).unwrap();
    write(&dst.join("mem"), b"the last good copy");
    let prog = Prog::default();
    let ctx = Ctx {
        gate: &f.gate(),
        stop: &|| false,
        prog: &prog,
        free: &|_| Ok((1 << 40, 1 << 41)),
        floor: 0,
        root: &dst,
    };
    let files = ["mem", "cmdline"].map(|rel| FileEnt {
        rel: rel.into(),
        len: 0,
        sha256: String::new(),
    });
    let book = f.book();
    let copy = |here: bool| {
        let mut damaged = Vec::new();
        let src = Path::new("/proc/self");
        exec::copy_personal(&ctx, src, &dst, &files, Some(&book), &|| here, &mut damaged)
            .map(|written| (written.len(), damaged))
    };
    let (written, damaged) = copy(true).unwrap();
    assert_eq!(written, 1);
    let [(rel, why)] = &damaged[..] else {
        panic!("{damaged:?}")
    };
    assert_eq!(rel, "mem");
    assert!(why.contains("os error 5"), "{why}");
    assert_eq!(read(&dst.join("mem")), "the last good copy");
    assert!(dst.join("cmdline").exists());
    assert!(!dst.join(exec::PERSONAL_TMP).exists());
    // On a drive that went away nothing is damaged.
    let err = copy(false).unwrap_err();
    assert!(format!("{err:#}").contains("/proc/self/mem"), "{err:#}");
}

#[test]
fn a_file_that_cannot_be_opened_is_named_and_the_rest_is_copied() {
    const LOCKED: &str = "github-repos-personal/o/r/2026-11-01.bundle.age";
    const OWN: &str = "kit-extra/notes.txt";
    let f = Fake::new();
    f.back_up(LOCKED, b"a bundle");
    let src = f.primary().join("preserver");
    write(&src.join(OWN), b"a person's");
    let from = [src.join(LOCKED), src.join(OWN)];
    let mode = |m| {
        for p in &from {
            let mode = std::os::unix::fs::PermissionsExt::from_mode(m);
            std::fs::set_permissions(p, mode).unwrap();
        }
    };
    mode(0o000);
    if std::fs::File::open(&from[0]).is_ok() {
        return; // root reads anything
    }
    let job = f.copy(&["personal", "kit", "specs"]);
    assert_eq!(job.state, JobState::Failed);
    let error = job.error.unwrap();
    // Verify and its repair never read a person's own files.
    let (archive, own) = error.split_once("--repair'; ").unwrap();
    for (part, rel) in [(archive, LOCKED), (own, OWN)] {
        let named = format!(
            "1 personal files are damaged or unreadable on the primary and were not copied, so the target keeps what it had of them: {rel} (Permission denied"
        );
        assert!(part.contains(&named), "{error}");
    }
    assert!(archive.contains("run 'preserver verify'"), "{error}");
    assert!(
        !own.contains("verify") && own.contains("by hand"),
        "{error}"
    );
    assert!(f.dst().join("public/specs/2026-11-01").is_dir());
    assert!(!f.dst().join(LOCKED).exists());
    mode(0o600);
    let job = f.copy(&["personal", "specs"]);
    assert_eq!(job.state, JobState::Done, "{:?}", job.error);
}

/// The models added in Settings are no catalog set, and config.toml may have dropped one since:
/// the version on the primary goes over whole.
#[test]
fn user_models_are_copied_like_a_catalog_set() {
    let f = Fake::new();
    f.version(
        "user-models",
        "2026-12-01",
        &[("org__m/a.gguf", b"weights"), ("org__gone/b.gguf", b"more")],
    );
    let job = f.copy(&["-kit"]);
    assert_eq!(job.state, JobState::Done, "{:?}", job.error);
    let v = f.dst().join("public/user-models/2026-12-01");
    assert_eq!(read(&v.join("org__m/a.gguf")), "weights");
    assert_eq!(read(&v.join("org__gone/b.gguf")), "more");
    assert!(read(&f.dst().join("INDEX.html")).contains("public/user-models/2026-12-01/"));

    let again = f.copy(&["user-models"]);
    assert_eq!(again.state, JobState::Done, "{:?}", again.error);
    assert_eq!(again.progress.bytes_done, 0);
}

/// `builds/` holds ISOs the kit's build-live.sh made for this drive: big, rebuilt from the
/// drive's own repos, so copies leave them out, and a target's own builds stay untouched.
#[test]
fn builds_are_neither_copied_nor_pruned() {
    let f = Fake::new();
    write(
        &f.primary().join("preserver/builds/live-2026-12-01.iso"),
        b"live iso",
    );
    let job = f.copy(&["keys", "kit"]);
    assert_eq!(job.state, JobState::Done, "{:?}", job.error);
    assert!(!f.dst().join("builds").exists());
    write(&f.dst().join("builds/live-2026-11-01.iso"), b"older iso");
    let job = f.copy(&["keys", "kit"]);
    assert_eq!(job.state, JobState::Done, "{:?}", job.error);
    assert!(!f.dst().join("builds/live-2026-12-01.iso").exists());
    assert_eq!(
        read(&f.dst().join("builds/live-2026-11-01.iso")),
        "older iso"
    );
    assert!(!f.said.lock().unwrap().contains("live-2026-12-01"));
}

#[test]
fn kit_goes_as_a_tar_on_exfat() {
    let f = Fake::new();
    *f.fstype.lock().unwrap() = "exfat".into();
    let job = f.copy(&["kit"]);
    assert_eq!(job.state, JobState::Done, "{:?}", job.error);
    assert!(!f.dst().join("kit").exists());
    let mut tar = tar::Archive::new(std::fs::File::open(f.dst().join("kit.tar")).unwrap());
    let mut seen = Vec::new();
    for e in tar.entries().unwrap() {
        let mut e = e.unwrap();
        let path = e.path().unwrap().display().to_string();
        if path == "kit/README" {
            let mut s = String::new();
            std::io::Read::read_to_string(&mut e, &mut s).unwrap();
            assert_eq!(s, "read me");
        }
        seen.push(path);
    }
    for want in ["kit/README", "kit/bin/tool"] {
        assert!(
            seen.iter().any(|p| p.trim_end_matches('/') == want),
            "{want}: {seen:?}"
        );
    }
    assert!(
        !seen.iter().any(|p| p.contains("out") || p.contains("LINK")),
        "{seen:?}"
    );
    // kit-extra/ is a person's files: a plain tree beside the tar, like personal files.
    assert_eq!(read(&f.dst().join("kit-extra/notes.txt")), "mine");
    // Personal comes along by default; nothing else was asked for.
    assert!(
        f.dst()
            .join("github-repos-personal/o/r.bundle.age")
            .is_file()
    );
    assert!(!f.dst().join("public/keys").exists());
}

/// A kit set with no sources and a host binary: what assembly needs to build a kit.
fn kit_inputs(f: &Fake) -> (crate::catalog::Set, [crate::kit::Bin; 1]) {
    let host = f.tmp.path().join("host");
    write(&host, b"host binary");
    let set =
        toml::from_str("name = \"kit\"\ntitle = \"Kit\"\npriority = 0\nestimate = 0.1\nkeep = 1\n")
            .unwrap();
    let bins = [crate::kit::Bin {
        name: "preserver-test".into(),
        path: host,
    }];
    (set, bins)
}

#[test]
fn a_file_a_copy_put_in_a_targets_kit_survives_the_kit_being_replaced() {
    let f = Fake::new();
    // A file of a person's in the primary's kit/, where kit format 1 kept them in extra/.
    write(&f.primary().join("preserver/kit/extra/howto.txt"), b"howto");
    assert_eq!(f.copy(&["kit"]).state, JobState::Done);
    assert_eq!(read(&f.dst().join("kit/extra/howto.txt")), "howto");

    let (set, bins) = kit_inputs(&f);
    let done = f.assemble(&set, &bins).unwrap();
    assert_eq!(done.kept.len(), 1);
    let kept = done.kept[0]
        .strip_prefix(f.primary().join("preserver"))
        .unwrap()
        .to_path_buf();
    assert!(kept.starts_with("kit-extra"), "{}", kept.display());

    let job = f.copy(&["kit"]);
    assert_eq!(job.state, JobState::Done, "{:?}", job.error);
    assert!(f.dst().join("kit/KIT.toml").is_file());
    assert!(!f.dst().join("kit/extra").exists());
    // Still on the target, not on the primary alone.
    assert_eq!(read(&f.dst().join(&kept).join("extra/howto.txt")), "howto");
    assert_eq!(read(&f.dst().join(&kept).join("README")), "read me");
}

/// The single tree under the primary's `kit-extra/` named `kit-kept-*`, relative to the archive.
fn kept_tree(f: &Fake) -> PathBuf {
    let extra = f.primary().join("preserver/kit-extra");
    let kept: Vec<PathBuf> = std::fs::read_dir(&extra)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .filter(|n| n.to_string_lossy().starts_with("kit-kept-"))
        .map(|n| Path::new("kit-extra").join(n))
        .collect();
    assert_eq!(kept.len(), 1, "{kept:?}");
    kept[0].clone()
}

#[test]
fn a_tree_kept_after_the_scan_reaches_the_target_before_its_kit_is_replaced() {
    let f = Fake::new();
    write(&f.primary().join("preserver/kit/extra/howto.txt"), b"howto");
    assert_eq!(f.copy(&["kit"]).state, JobState::Done);
    // The kit changed since that copy, so the next one replaces the target's.
    write(&f.primary().join("preserver/kit/README"), b"read me again");

    // An assembly between the scan and the kit's turn keeps the old kit/, howto.txt in it,
    // where the scan's listing of kit-extra/ never saw it.
    let (set, bins) = kit_inputs(&f);
    let (archive, lock) = (f.primary().join("preserver"), f.kit_lock());
    *f.on_say.lock().unwrap() = Some(Box::new(move || {
        let done = crate::kit::assemble(
            &archive,
            &set,
            &bins,
            &|| crate::status::lock(&lock),
            jiff::Timestamp::now(),
        )
        .unwrap();
        assert_eq!(done.kept.len(), 1);
    }));
    let job = f.copy(&["kit"]);
    assert!(f.on_say.lock().unwrap().is_none(), "the assembly ran");
    assert_eq!(job.state, JobState::Done, "{:?}", job.error);
    assert!(f.dst().join("kit/KIT.toml").is_file());
    let kept = kept_tree(&f);
    assert_eq!(read(&f.dst().join(&kept).join("extra/howto.txt")), "howto");
    // Recorded like any personal file, so the next copy writes nothing again.
    assert_eq!(f.copy(&["kit"]).progress.bytes_done, 0);
}

/// Leaves the primary as an assembly whose disposal failed after the swap does: the old kit in
/// `.state/kit-old/`, a new one in `kit/`.
fn old_kit_pending(f: &Fake, new_file: &[u8]) {
    let archive = f.primary().join("preserver");
    std::fs::create_dir_all(archive.join(".state")).unwrap();
    std::fs::rename(archive.join("kit"), archive.join(".state/kit-old")).unwrap();
    write(&archive.join("kit/README"), b"new");
    write(&archive.join("kit/new.bin"), new_file);
}

#[test]
fn a_kit_waiting_to_be_put_aside_on_the_primary_keeps_the_targets_kit() {
    let f = Fake::new();
    write(&f.primary().join("preserver/kit/extra/howto.txt"), b"howto");
    assert_eq!(f.copy(&["kit"]).state, JobState::Done);
    old_kit_pending(&f, b"x");

    let job = f.copy(&["kit"]);
    assert_eq!(job.state, JobState::Failed);
    let err = job.error.unwrap_or_default();
    assert!(err.contains("left as it was"), "{err}");
    assert_eq!(read(&f.dst().join("kit/extra/howto.txt")), "howto");
    assert_eq!(read(&f.dst().join("kit/README")), "read me");

    // The next assembly puts the old kit aside; then the copy carries it and replaces the kit.
    let (set, bins) = kit_inputs(&f);
    f.assemble(&set, &bins).unwrap();
    let job = f.copy(&["kit"]);
    assert_eq!(job.state, JobState::Done, "{:?}", job.error);
    assert!(f.dst().join("kit/KIT.toml").is_file());
    let extra = f.primary().join("preserver/kit-extra");
    let howto = std::fs::read_dir(&extra)
        .unwrap()
        .map(|e| Path::new("kit-extra").join(e.unwrap().file_name()))
        .find(|k| {
            f.primary()
                .join("preserver")
                .join(k)
                .join("extra/howto.txt")
                .is_file()
        })
        .expect("a kept tree with howto.txt");
    assert_eq!(read(&f.dst().join(howto).join("extra/howto.txt")), "howto");
}

#[test]
fn a_kit_dropped_for_room_stays_while_an_old_kit_waits_on_the_primary() {
    let f = Fake::new();
    write(&f.primary().join("preserver/kit/extra/howto.txt"), b"howto");
    assert_eq!(f.copy(&["kit", "-personal"]).state, JobState::Done);
    old_kit_pending(&f, &vec![7u8; 1_000_000]);
    *f.capacity.lock().unwrap() = Some(du(&f.target()) + 1000);

    let job = f.copy(&["kit", "-personal"]);
    assert!(f.said.lock().unwrap().contains("removing for room: kit"));
    assert_eq!(job.state, JobState::Failed);
    let err = job.error.unwrap_or_default();
    assert!(err.contains("has not put its old kit aside"), "{err}");
    assert_eq!(read(&f.dst().join("kit/extra/howto.txt")), "howto");
}

/// The target holds the primary's hand-made kit, `kit/extra/howto.txt` in it; an assembly with
/// a host binary of `host` bytes keeps that kit as a `kit-kept-*` tree and writes a new one.
/// The target then has room for `room` bytes more. Returns the kept tree.
fn kit_kept_then_full(f: &Fake, howto: &[u8], host: usize, room: u64) -> PathBuf {
    write(&f.primary().join("preserver/kit/extra/howto.txt"), howto);
    assert_eq!(f.copy(&["kit"]).state, JobState::Done);
    let (set, mut bins) = kit_inputs(f);
    write(&bins[0].path, &vec![7u8; host]);
    bins[0].name = "preserver-big".into();
    assert_eq!(f.assemble(&set, &bins).unwrap().kept.len(), 1);
    *f.capacity.lock().unwrap() = Some(du(&f.target()) + room);
    kept_tree(f)
}

#[test]
fn a_kit_dropped_for_room_goes_once_its_kept_files_are_on_the_target() {
    let f = Fake::new();
    let kept = kit_kept_then_full(&f, b"howto", 1_000_000, 20_000);
    let job = f.copy(&["kit"]);
    assert!(f.said.lock().unwrap().contains("removing for room: kit"));
    assert_eq!(job.state, JobState::Done, "{:?}", job.error);
    assert!(!f.dst().join("kit").exists());
    assert_eq!(read(&f.dst().join(&kept).join("extra/howto.txt")), "howto");
    assert_eq!(job.progress.files_done, job.progress.files_total);
}

#[test]
fn a_kit_whose_kept_files_cannot_go_beside_it_stays_and_the_rest_is_copied() {
    let f = Fake::new();
    let kept = kit_kept_then_full(&f, &vec![1u8; 200_000], 1_000_000, 100_000);
    write(
        &f.primary()
            .join("preserver/github-repos-personal/o/new.bundle.age"),
        b"new bundle",
    );
    let job = f.copy(&["kit"]);
    assert_eq!(job.state, JobState::Failed);
    let err = job.error.unwrap_or_default();
    assert!(
        err.contains("left as it was") && err.contains("kit-extra/"),
        "{err}"
    );
    assert_eq!(
        read(&f.dst().join("github-repos-personal/o/new.bundle.age")),
        "new bundle"
    );
    assert_eq!(du(&f.dst().join("kit/extra")), 200_000);
    assert!(!f.dst().join(&kept).exists());
}

#[test]
fn a_kit_dropped_for_room_stays_while_a_kept_file_cannot_go_on_the_target() {
    let f = Fake::new();
    let kept = kit_kept_then_full(&f, b"howto", 1_000_000, 20_000);
    write(&f.primary().join("preserver").join(&kept).join("a:b"), b"x");
    *f.fstype.lock().unwrap() = "exfat".into();
    let job = f.copy(&["kit"]);
    assert_eq!(job.state, JobState::Failed);
    let err = job.error.unwrap_or_default();
    assert!(err.contains("a:b"), "{err}");
    assert!(
        f.said
            .lock()
            .unwrap()
            .contains("left as it was on the target")
    );
    assert_eq!(read(&f.dst().join("kit/extra/howto.txt")), "howto");
}

#[test]
fn a_damaged_primary_kit_never_replaces_the_targets() {
    for fstype in ["ext4", "exfat"] {
        let f = Fake::new();
        *f.fstype.lock().unwrap() = fstype.into();
        let (set, bins) = kit_inputs(&f);
        f.assemble(&set, &bins).unwrap();
        assert_eq!(f.copy(&["kit"]).state, JobState::Done, "{fstype}");
        let on_target = f
            .dst()
            .join(if fstype == "exfat" { "kit.tar" } else { "kit" });
        let before = du(&on_target);
        let readme = if fstype == "exfat" {
            None
        } else {
            Some(read(&on_target.join("README.txt")))
        };

        // Truncated on the primary, still listed: the scan's mark changes, so the copy plans
        // to replace the target's kit with it.
        let damaged = f.primary().join("preserver/kit/README.txt");
        let text = read(&damaged);
        write(&damaged, &text.as_bytes()[..text.len() / 2]);
        let job = f.copy(&["kit"]);
        assert_eq!(job.state, JobState::Failed, "{fstype}");
        let err = job.error.unwrap_or_default();
        assert!(
            err.contains("the primary's kit is damaged"),
            "{fstype}: {err}"
        );
        assert_eq!(du(&on_target), before, "{fstype}");
        if let Some(r) = readme {
            assert_eq!(read(&on_target.join("README.txt")), r);
        }

        // A new assembly heals the primary and the copy goes through.
        f.assemble(&set, &bins).unwrap();
        let job = f.copy(&["kit"]);
        assert_eq!(job.state, JobState::Done, "{fstype}: {:?}", job.error);
    }
}

#[test]
fn a_kit_dropped_for_room_stays_while_the_primarys_holds_a_persons_file() {
    let f = Fake::new();
    write(&f.primary().join("preserver/kit/notes.txt"), b"notes");
    assert_eq!(f.copy(&["kit", "-personal"]).state, JobState::Done);
    write(
        &f.primary().join("preserver/kit/big.bin"),
        &vec![7u8; 1_000_000],
    );
    *f.capacity.lock().unwrap() = Some(du(&f.target()) + 1000);
    let job = f.copy(&["kit", "-personal"]);
    assert!(f.said.lock().unwrap().contains("removing for room: kit"));
    assert_eq!(job.state, JobState::Failed);
    let err = job.error.unwrap_or_default();
    assert!(err.contains("preserver kit"), "{err}");
    assert_eq!(read(&f.dst().join("kit/notes.txt")), "notes");
}

#[test]
fn dry_run_never_waits_on_a_copy_writing_the_kit() {
    let f = Fake::new();
    let cat = Catalog::embedded().unwrap();
    let sets = rules::resolve_sets(&cat, &["kit".into()]).unwrap();
    let primary: DriveId = PRIMARY.parse().unwrap();
    let held = crate::status::lock(&f.kit_lock()).unwrap();
    let (tx, rx) = mpsc::channel();
    std::thread::scope(|s| {
        s.spawn(|| {
            tx.send(f.with_env(|env| dry_run(env, &primary, &f.dir_target(), &sets, None)))
                .unwrap();
        });
        let text = rx.recv_timeout(Duration::from_secs(60));
        drop(held);
        let text = text.expect("the dry run waited on the kit lock").unwrap();
        assert!(text.contains("being assembled or copied"), "{text}");
    });
    let text = f
        .with_env(|env| dry_run(env, &primary, &f.dir_target(), &sets, None))
        .unwrap();
    assert!(!text.contains("being assembled or copied"), "{text}");
}

#[test]
fn a_tmp_name_in_kit_extra_is_a_persons_file() {
    let f = Fake::new();
    write(&f.primary().join("preserver/kit-extra/draft.tmp"), b"draft");
    assert_eq!(f.copy(&["kit"]).state, JobState::Done);
    assert_eq!(read(&f.dst().join("kit-extra/draft.tmp")), "draft");
}

#[test]
fn a_copying_name_in_kit_extra_is_a_persons_file_and_stays_on_the_target() {
    let f = Fake::new();
    let extra = f.primary().join("preserver/kit-extra");
    write(&extra.join("notes.txt.copying"), b"older notes");
    let job = f.copy(&["kit"]);
    assert_eq!(job.state, JobState::Done, "{:?}", job.error);
    let there = f.dst().join("kit-extra");
    assert_eq!(read(&there.join("notes.txt")), "mine");
    assert_eq!(read(&there.join("notes.txt.copying")), "older notes");

    // The person edits notes.txt and drops the other from the primary: the target keeps it.
    write(&extra.join("notes.txt"), b"mine, edited");
    std::fs::remove_file(extra.join("notes.txt.copying")).unwrap();
    let job = f.copy(&["kit"]);
    assert_eq!(job.state, JobState::Done, "{:?}", job.error);
    assert_eq!(read(&there.join("notes.txt")), "mine, edited");
    assert_eq!(read(&there.join("notes.txt.copying")), "older notes");
    assert!(!f.dst().join(exec::PERSONAL_TMP).exists());
}

#[test]
fn a_copy_without_the_kit_never_waits_on_the_kit_lock() {
    let f = Fake::new();
    let held = crate::status::lock(&f.kit_lock()).unwrap();
    let (tx, rx) = mpsc::channel();
    std::thread::scope(|s| {
        s.spawn(|| tx.send(f.copy(&["keys"])).unwrap());
        let job = rx.recv_timeout(Duration::from_secs(60));
        drop(held);
        let job = job.expect("the copy waited on the kit lock");
        assert_eq!(job.state, JobState::Done, "{:?}", job.error);
    });
}

#[test]
fn an_assembled_kit_copies_whole_as_a_tree_and_as_a_tar() {
    let f = Fake::new();
    let archive = f.primary().join("preserver");
    std::fs::remove_dir_all(archive.join("kit")).unwrap();
    let (set, bins) = kit_inputs(&f);
    f.assemble(&set, &bins).unwrap();
    // KIT.toml holds its creation time, so each assembly is compared with its own copy.
    let kit_files = |archive: &Path| -> Vec<(String, Vec<u8>)> {
        ["KIT.toml", "SHA256SUMS", "scripts/restore.sh"]
            .iter()
            .map(|r| {
                (
                    (*r).to_string(),
                    std::fs::read(archive.join("kit").join(r)).unwrap(),
                )
            })
            .collect()
    };
    let want = kit_files(&archive);

    let job = f.copy(&["kit"]);
    assert_eq!(job.state, JobState::Done, "{:?}", job.error);
    for (rel, bytes) in &want {
        assert_eq!(
            &std::fs::read(f.dst().join("kit").join(rel)).unwrap(),
            bytes,
            "{rel}"
        );
    }
    assert_eq!(read(&f.dst().join("kit-extra/notes.txt")), "mine");

    let f = Fake::new();
    let archive = f.primary().join("preserver");
    std::fs::remove_dir_all(archive.join("kit")).unwrap();
    f.assemble(&set, &bins).unwrap();
    let want = kit_files(&archive);
    *f.fstype.lock().unwrap() = "exfat".into();
    let job = f.copy(&["kit"]);
    assert_eq!(job.state, JobState::Done, "{:?}", job.error);
    let mut tar = tar::Archive::new(std::fs::File::open(f.dst().join("kit.tar")).unwrap());
    let mut seen = Vec::new();
    for e in tar.entries().unwrap() {
        let mut e = e.unwrap();
        let path = e.path().unwrap().display().to_string();
        let mut s = Vec::new();
        std::io::Read::read_to_end(&mut e, &mut s).unwrap();
        seen.push((path, s));
    }
    for (rel, bytes) in &want {
        let name = format!("kit/{rel}");
        assert!(seen.contains(&(name, bytes.clone())), "{rel}");
    }
    assert_eq!(read(&f.dst().join("kit-extra/notes.txt")), "mine");
}

#[test]
fn copy_and_assembly_serialize_on_the_kit_lock() {
    let f = Fake::new();
    let held = crate::status::lock(&f.kit_lock()).unwrap();
    let done = AtomicBool::new(false);
    std::thread::scope(|s| {
        let copy = s.spawn(|| {
            let job = f.copy(&["kit"]);
            done.store(true, Ordering::SeqCst);
            job
        });
        std::thread::sleep(Duration::from_millis(300));
        assert!(
            !done.load(Ordering::SeqCst),
            "the copy waits while assembly holds the kit"
        );
        drop(held);
        let job = copy.join().unwrap();
        assert_eq!(job.state, JobState::Done, "{:?}", job.error);
    });
    assert_eq!(read(&f.dst().join("kit/README")), "read me");
}

#[test]
fn fifos_in_the_kit_and_kit_extra_never_hang_the_copy() {
    let f = Fake::new();
    let src = f.primary().join("preserver");
    crate::testutil::fifo(&src.join("kit/pipe"));
    crate::testutil::fifo(&src.join("kit-extra/pipe"));
    let job = f.copy(&["kit"]);
    assert_eq!(job.state, JobState::Done, "{:?}", job.error);
    assert!(std::fs::symlink_metadata(f.dst().join("kit/pipe")).is_err());
    assert!(std::fs::symlink_metadata(f.dst().join("kit-extra/pipe")).is_err());
    assert_eq!(read(&f.dst().join("kit-extra/notes.txt")), "mine");
}

#[test]
fn a_kit_extra_file_the_target_cannot_hold_fails_the_job() {
    let f = Fake::new();
    write(&f.primary().join("preserver/kit-extra/a:b.txt"), b"colon");
    *f.fstype.lock().unwrap() = "exfat".into();
    let job = f.copy(&["kit"]);
    assert_eq!(job.state, JobState::Failed);
    let err = job.error.unwrap_or_default();
    assert!(err.contains("kit-extra/a:b.txt"), "{err}");
    // Already exFAT: the name is the trouble, not the filesystem.
    assert!(
        err.contains("rename them") && !err.contains("format it as exFAT"),
        "{err}"
    );
    assert_eq!(read(&f.dst().join("kit-extra/notes.txt")), "mine");
}

#[test]
fn kit_extra_is_never_deleted_from_the_target() {
    let f = Fake::new();
    assert_eq!(f.copy(&["kit"]).state, JobState::Done);
    std::fs::remove_file(f.primary().join("preserver/kit-extra/notes.txt")).unwrap();
    assert_eq!(f.copy(&["kit"]).state, JobState::Done);
    assert_eq!(read(&f.dst().join("kit-extra/notes.txt")), "mine");
    // Not asked for, it stays put too.
    assert_eq!(f.copy(&["keys"]).state, JobState::Done);
    assert_eq!(read(&f.dst().join("kit-extra/notes.txt")), "mine");
}

#[test]
fn fat32_skips_files_over_4_gib_and_says_so() {
    let f = Fake::new();
    *f.fstype.lock().unwrap() = "vfat".into();
    let vdir = f.primary().join("preserver/public/keys/2026-11-01");
    let huge = vdir.join("fedora-keys/huge.iso");
    std::fs::File::create(&huge)
        .unwrap()
        .set_len(plan::FAT_MAX + 1)
        .unwrap();
    // Never read: a FAT target never gets it.
    let mut sums = read(&vdir.join("SHA256SUMS"));
    writeln!(sums, "{}  fedora-keys/huge.iso", "ab".repeat(32)).unwrap();
    std::fs::write(vdir.join("SHA256SUMS"), sums).unwrap();

    let job = f.copy(&["keys"]);
    assert_eq!(job.state, JobState::Done, "{:?}", job.error);
    let said = f.said.lock().unwrap().clone();
    assert!(
        said.contains("huge.iso") && said.contains(plan::FAT_REASON),
        "{said}"
    );
    let t = f.dst().join("public/keys/2026-11-01");
    assert!(!t.join("fedora-keys/huge.iso").exists());
    assert_eq!(read(&t.join("fedora-keys/b.gpg")), "key b");
    assert!(!read(&t.join("SHA256SUMS")).contains("huge.iso"));
    let why = format!("1 of its files: {}", plan::FAT_REASON);
    assert_eq!(job.left_out, [("keys".to_string(), why)]);
}

#[test]
fn vfat_skips_a_short_name_shape_that_would_replace_another_file() {
    let f = Fake::new();
    *f.fstype.lock().unwrap() = "vfat".into();
    f.version(
        "keys",
        "2026-11-14",
        &[
            ("fedora-keys/INSTALLATION.TXT", b"long"),
            ("fedora-keys/INSTAL~1.TXT", b"alias"),
        ],
    );
    let job = f.copy(&["keys"]);
    assert_eq!(job.state, JobState::Done, "{:?}", job.error);
    let said = f.said.lock().unwrap().clone();
    assert!(
        said.contains("INSTAL~1.TXT") && said.contains("8.3 short name"),
        "{said}"
    );
    let t = f.dst().join("public/keys/2026-11-14");
    assert_eq!(read(&t.join("fedora-keys/INSTALLATION.TXT")), "long");
    assert!(!t.join("fedora-keys/INSTAL~1.TXT").exists());
    assert!(!read(&t.join("SHA256SUMS")).contains("INSTAL~1.TXT"));
}

#[test]
fn a_kept_kit_file_in_a_short_name_shape_fails_a_vfat_copy() {
    let f = Fake::new();
    *f.fstype.lock().unwrap() = "vfat".into();
    write(
        &f.primary().join("preserver/kit-extra/INSTALLATION.TXT"),
        b"long",
    );
    write(
        &f.primary().join("preserver/kit-extra/INSTAL~1.TXT"),
        b"alias",
    );
    let job = f.copy(&["kit"]);
    assert_eq!(job.state, JobState::Failed, "{job:?}");
    let err = job.error.unwrap_or_default();
    assert!(err.contains("kit-extra/INSTAL~1.TXT"), "{err}");
    assert_eq!(
        read(&f.dst().join("kit-extra/INSTALLATION.TXT")),
        "long",
        "the rest of personal is still copied"
    );
    assert!(!f.dst().join("kit-extra/INSTAL~1.TXT").exists());
}

#[test]
fn an_interrupted_copy_leaves_the_old_version_whole() {
    let f = Fake::new();
    assert_eq!(f.copy(&["keys"]).state, JobState::Done);
    f.version(
        "keys",
        "2026-11-14",
        &[
            ("gnu-keyring/a.gpg", b"key a2"),
            ("fedora-keys/b.gpg", b"key b2"),
        ],
    );
    let job = f.job(f.dir_target(), &["keys"]);
    let calls = AtomicUsize::new(0);
    // Trips on the second chunk: one new file is staged, then the run stops.
    let stop = || calls.fetch_add(1, Ordering::Relaxed) >= 1;
    let err = f
        .with_env(|env| execute(&job, env, &stop, &Prog::default()))
        .unwrap_err();
    assert!(err.is::<Halted>(), "{err:#}");
    let keys = f.dst().join("public/keys");
    assert_eq!(version_dirs(&keys), ["2026-11-01"]);
    assert_eq!(read(&keys.join("2026-11-01/gnu-keyring/a.gpg")), "key a");
    assert_eq!(read(&keys.join("2026-11-01/fedora-keys/b.gpg")), "key b");
    assert!(keys.join(".staging").is_dir());

    let done = f.copy(&["keys"]);
    assert_eq!(done.state, JobState::Done, "{:?}", done.error);
    assert_eq!(version_dirs(&keys), ["2026-11-14"]);
    assert_eq!(read(&keys.join("2026-11-14/gnu-keyring/a.gpg")), "key a2");
    assert!(!keys.join(".staging").exists() || version_dirs(&keys.join(".staging")).is_empty());
}

#[test]
fn a_cancel_cleans_the_stage_and_a_pause_keeps_it() {
    let f = Fake::new();
    let job = f.job(f.dir_target(), &["keys"]);
    let stop = || true;
    let err = f
        .with_env(|env| execute(&job, env, &stop, &Prog::default()))
        .unwrap_err();
    assert!(err.is::<Halted>(), "{err:#}");
    f.with_env(|env| clean_up(env, &job));
    assert!(!f.dst().join("public/keys/.staging").exists());
    assert!(!f.dst().join("kit.tar.copying").exists());
}

#[test]
fn blocked_until_the_drive_is_plugged_in() {
    let f = Fake::new();
    f.plugged.store(false, Ordering::Relaxed);
    let target = Target::Drive {
        id: OTHER.parse().unwrap(),
        subdir: "backup".into(),
        label: "STICK".into(),
    };
    let id = f.job(target, &["specs"]).id;
    f.with_env(|env| work(&f.store, env, Pass::TICK)).unwrap();
    let job = f.store.job(&id).unwrap();
    assert_eq!(job.state, JobState::Blocked(BlockReason::DriveAbsent));
    assert_eq!(job.attempts, 0);

    f.plugged.store(true, Ordering::Relaxed);
    f.with_env(|env| work(&f.store, env, Pass::TICK)).unwrap();
    assert!(
        matches!(f.store.job(&id).unwrap().state, JobState::Blocked(_)),
        "a tick leaves it"
    );
    let plug = Pass {
        retry_failed: false,
        retry_blocked: true,
    };
    f.with_env(|env| work(&f.store, env, plug)).unwrap();
    let job = f.store.job(&id).unwrap();
    assert_eq!(job.state, JobState::Done, "{:?}", job.error);
    let t = f
        .target()
        .join("backup/preserver/public/specs/2026-11-01/intel-sdm/sdm.pdf");
    assert_eq!(read(&t), "manual");
}

#[test]
fn an_unmounted_target_blocks_without_an_attempt() {
    let f = Fake::new();
    f.mounted.store(false, Ordering::Relaxed);
    let target = Target::Drive {
        id: OTHER.parse().unwrap(),
        subdir: String::new(),
        label: String::new(),
    };
    let id = f.job(target, &["specs"]).id;
    f.with_env(|env| work(&f.store, env, Pass::FRESH)).unwrap();
    let job = f.store.job(&id).unwrap();
    assert_eq!(
        (job.state, job.attempts),
        (JobState::Blocked(BlockReason::Unmounted), 0)
    );
}

#[test]
fn dry_run_writes_nothing() {
    let f = Fake::new();
    let cat = Catalog::embedded().unwrap();
    let sets = rules::resolve_sets(&cat, &["keys".into(), "kit".into()]).unwrap();
    let primary: DriveId = PRIMARY.parse().unwrap();
    let text = f
        .with_env(|env| dry_run(env, &primary, &f.dir_target(), &sets, None))
        .unwrap();
    assert!(text.contains("keys"), "{text}");
    assert_eq!(std::fs::read_dir(f.target()).unwrap().count(), 0);

    f.plugged.store(false, Ordering::Relaxed);
    let absent = Target::Drive {
        id: OTHER.parse().unwrap(),
        subdir: String::new(),
        label: String::new(),
    };
    let err = f
        .with_env(|env| dry_run(env, &primary, &absent, &sets, None))
        .unwrap_err();
    assert!(format!("{err:#}").contains("--size"), "{err:#}");
    let text = f
        .with_env(|env| dry_run(env, &primary, &absent, &sets, Some(16_000_000_000)))
        .unwrap();
    assert!(text.contains("not connected"), "{text}");
    assert_eq!(std::fs::read_dir(f.target()).unwrap().count(), 0);
}

#[test]
fn refuses_an_archive_it_did_not_make_and_the_primary() {
    let f = Fake::new();
    write(&f.dst().join("public/keys/x"), b"someone else's");
    let job = f.copy(&["keys"]);
    assert_eq!(job.state, JobState::Failed);
    assert!(
        job.error.as_deref().unwrap().contains("did not make"),
        "{:?}",
        job.error
    );
    assert_eq!(read(&f.dst().join("public/keys/x")), "someone else's");

    let inside = Target::Dir {
        path: f.primary().join("preserver/kit"),
    };
    let id = f.job(inside, &["keys"]).id;
    f.with_env(|env| work(&f.store, env, Pass::FRESH)).unwrap();
    let job = f.store.job(&id).unwrap();
    assert_eq!(job.state, JobState::Failed);
    assert!(
        job.error.as_deref().unwrap().contains("overlaps"),
        "{:?}",
        job.error
    );
}

#[test]
fn record_writes_status_and_forgets_finished_jobs() {
    let f = Fake::new();
    let ok = f.copy(&["specs"]);
    let file = f.tmp.path().join("status/copy.json");
    let start = Timestamp::now() - jiff::SignedDuration::from_secs(3600);
    assert_eq!(
        record(&f.store, &file, start).unwrap(),
        Vec::<String>::new()
    );
    assert!(f.store.job(&ok.id).is_err());
    let st = Status::read(&file);
    assert_eq!(st.sets.len(), 1);
    assert_eq!(st.sets[0]["state"], "ok");
    let key = format!("once-{}", rules::rule_id(&f.dir_target()));
    assert!(last_runs(&file).contains_key(&key));

    f.copy(&["specs"]);
    f.copy(&["specs"]);
    record(&f.store, &file, start).unwrap();
    assert_eq!(Status::read(&file).sets.len(), 1, "one entry per target");

    // Runs that found no drive do not hide the one that did, and are none to the scheduler.
    let ran = last_results(&file)[&key].clone();
    assert_eq!(ran.state, "ok");
    let mut j = f.job(f.dir_target(), &["specs"]);
    j.state = JobState::Blocked(BlockReason::DriveAbsent);
    for _ in 0..2 {
        f.store.save(&mut j).unwrap();
        record(&f.store, &file, start).unwrap();
        assert_eq!(last_results(&file)[&key], ran);
        assert!(!last_runs(&file).contains_key(&key));
    }
}

fn fs(id: &str, label: &str, mount: Option<&Path>, removable: bool) -> FsInfo {
    FsInfo {
        device: "/dev/sdx1".into(),
        id: id.into(),
        label: label.into(),
        fstype: "exfat".into(),
        size: 0,
        mount: mount.map(Path::to_path_buf),
        removable,
    }
}

#[test]
fn targets_resolve_from_dirs_ids_and_labels() {
    let tmp = TempDir::new();
    let stick = tmp.path().join("stick");
    let plain = tmp.path().join("plain");
    std::fs::create_dir_all(stick.join("sub")).unwrap();
    std::fs::create_dir_all(&plain).unwrap();
    let primary: DriveId = PRIMARY.parse().unwrap();
    let fss = [
        fs(PRIMARY, "BACKUP", None, false),
        fs(OTHER, "STICK", Some(&stick), true),
        fs("89AB-CDEF", "TWIN", None, true),
        fs("1111-2222", "TWIN", None, true),
    ];
    let r = |arg: &str| resolve_target(arg, &fss, &primary, None);

    match r(&stick.join("sub").display().to_string()).unwrap() {
        Target::Drive { id, subdir, label } => {
            assert!(id.matches(OTHER));
            assert_eq!((subdir.as_str(), label.as_str()), ("sub", "STICK"));
        }
        t @ Target::Dir { .. } => panic!("{t:?}"),
    }
    assert!(matches!(
        r(&plain.display().to_string()).unwrap(),
        Target::Dir { .. }
    ));
    assert!(matches!(r("STICK").unwrap(), Target::Drive { id, .. } if id.matches(OTHER)));
    assert!(matches!(r(OTHER).unwrap(), Target::Drive { .. }));
    assert!(matches!(r("ABCD-0001").unwrap(), Target::Drive { label, .. } if label.is_empty()));
    assert!(format!("{:#}", r("TWIN").unwrap_err()).contains("more than one"));
    assert!(format!("{:#}", r(PRIMARY).unwrap_err()).contains("primary"));
    assert!(format!("{:#}", r("BACKUP").unwrap_err()).contains("primary"));
    assert!(format!("{:#}", r("no-such-thing").unwrap_err()).contains("no such"));
    let err = resolve_target(
        &plain.display().to_string(),
        &fss,
        &primary,
        Some(tmp.path()),
    );
    assert!(format!("{:#}", err.unwrap_err()).contains("overlaps"));

    let spaced = stick.join("My Backups/é");
    std::fs::create_dir_all(&spaced).unwrap();
    match r(&spaced.display().to_string()).unwrap() {
        Target::Drive { subdir, .. } => assert_eq!(subdir, "My Backups/é"),
        t @ Target::Dir { .. } => panic!("{t:?}"),
    }
    for bad in ["../x", "/abs", "a\\b", "a\nb", "./a"] {
        let t = Target::Drive {
            id: OTHER.parse().unwrap(),
            subdir: bad.into(),
            label: String::new(),
        };
        assert!(t.validate().is_err(), "{bad:?}");
    }
}

fn big(f: &Fake, version: &str, fill: u8) {
    let files = [
        ("gnu-keyring/a.gpg", vec![fill; 100_000]),
        ("fedora-keys/b.gpg", vec![fill; 100_000]),
    ];
    let slices: Vec<(&str, &[u8])> = files.iter().map(|(n, d)| (*n, d.as_slice())).collect();
    f.version("keys", version, &slices);
}

#[test]
fn an_in_place_replacement_fits_in_the_room_the_old_version_gives_back() {
    let f = Fake::new();
    *f.fstype.lock().unwrap() = "vfat".into();
    big(&f, "2026-11-01", 1);
    assert_eq!(f.copy(&["keys"]).state, JobState::Done);
    std::fs::remove_dir_all(f.primary().join("preserver/public/keys/2026-11-01")).unwrap();
    big(&f, "2026-11-14", 2);
    *f.capacity.lock().unwrap() = Some(du(&f.target()) + 100_000);

    let job = f.copy(&["keys"]);
    assert_eq!(job.state, JobState::Done, "{:?}", job.error);
    assert!(f.said.lock().unwrap().contains("replace in place"));
    let keys = f.dst().join("public/keys");
    assert_eq!(version_dirs(&keys), ["2026-11-14"]);
    assert_eq!(
        std::fs::read(keys.join("2026-11-14/gnu-keyring/a.gpg")).unwrap(),
        vec![2u8; 100_000]
    );
    assert!(!keys.join(".staging/.retired").exists());
}

/// A repair reads the copies on a target, and Windows renames no directory with an open file.
#[test]
fn a_version_on_the_target_goes_only_once_nobody_reads_it() {
    let paths = |f: &Fake| crate::testutil::paths(f.tmp.path());
    for in_place in [false, true] {
        let f = Fake::new();
        *f.fstype.lock().unwrap() = "vfat".into();
        big(&f, "2026-11-01", 1);
        assert_eq!(f.copy(&["keys"]).state, JobState::Done);
        std::fs::remove_dir_all(f.primary().join("preserver/public/keys/2026-11-01")).unwrap();
        big(&f, "2026-11-14", 2);
        if in_place {
            *f.capacity.lock().unwrap() = Some(du(&f.target()) + 100_000);
        }
        let keys = f.dst().join("public/keys");
        let there = || keys.join("2026-11-01/gnu-keyring/a.gpg").exists();
        let (job, asked) = crate::gate::beside_a_reader(&paths(&f), there, || f.copy(&["keys"]));
        assert_eq!(job.state, JobState::Done, "{:?}", job.error);
        assert!(asked, "in place: {in_place}");
        assert_eq!(version_dirs(&keys), ["2026-11-14"]);

        // Too big for the room its old version gives back, so the set goes.
        let data = vec![3; 150_000];
        let files: [(&str, &[u8]); 2] =
            [("gnu-keyring/a.gpg", &data), ("fedora-keys/b.gpg", &data)];
        f.version("keys", "2026-11-20", &files);
        *f.capacity.lock().unwrap() = Some(du(&f.target()) + 50_000);
        let there = || keys.join("2026-11-14/gnu-keyring/a.gpg").exists();
        let (job, asked) = crate::gate::beside_a_reader(&paths(&f), there, || f.copy(&["keys"]));
        assert_eq!(job.state, JobState::Done, "{:?}", job.error);
        assert!(asked, "dropped, in place: {in_place}");
        assert!(!keys.exists());
    }
}

/// A reader may hang on a dying drive. The version it reads stays whole, and the next run does
/// what is left, also when the new version was in place already.
#[test]
fn a_copy_waiting_for_a_reader_still_pauses_and_cancels() {
    for (in_place, pause) in [(false, true), (false, false), (true, true), (true, false)] {
        let what = format!("in place: {in_place}, pause: {pause}");
        let f = Fake::new();
        *f.fstype.lock().unwrap() = "vfat".into();
        big(&f, "2026-11-01", 1);
        assert_eq!(f.copy(&["keys"]).state, JobState::Done);
        std::fs::remove_dir_all(f.primary().join("preserver/public/keys/2026-11-01")).unwrap();
        big(&f, "2026-11-14", 2);
        if in_place {
            *f.capacity.lock().unwrap() = Some(du(&f.target()) + 100_000);
        }
        let stuck = f.gate().enter(&|| false).unwrap();
        let id = f.job(f.dir_target(), &["keys"]).id;
        let ask = || {
            f.store
                .edit_control(Some(&id), |c| {
                    c.pause = pause;
                    c.cancel = !pause;
                })
                .is_ok()
        };
        let run = || {
            f.with_env(|env| work(&f.store, env, Pass::FRESH)).unwrap();
            f.store.job(&id).unwrap()
        };
        let paths = crate::testutil::paths(f.tmp.path());
        let (job, asked) = crate::gate::beside_a_reader(&paths, ask, run);
        let halted = if pause {
            JobState::Paused
        } else {
            JobState::Canceled
        };
        assert_eq!(
            (job.state, job.error, asked),
            (halted, None, true),
            "{what}"
        );
        let keys = f.dst().join("public/keys");
        assert!(keys.join("2026-11-01/gnu-keyring/a.gpg").exists(), "{what}");

        drop(stuck);
        let job = if pause {
            f.store
                .edit_control(Some(&id), |c| c.pause = false)
                .unwrap();
            run()
        } else {
            f.copy(&["keys"])
        };
        assert_eq!((job.state, job.error), (JobState::Done, None), "{what}");
        assert_eq!(version_dirs(&keys), ["2026-11-14"], "{what}");
    }
}

#[test]
fn a_stage_without_a_version_counts_as_room_and_goes_with_a_dropped_set() {
    for (extra, kept) in [(150_000, true), (50_000, false)] {
        let f = Fake::new();
        assert_eq!(f.copy(&["specs"]).state, JobState::Done);
        big(&f, "2026-11-14", 3);
        write(
            &f.dst()
                .join("public/keys/.staging/2026-11-10~full/gnu-keyring/a.gpg"),
            &vec![9u8; 100_000],
        );
        *f.capacity.lock().unwrap() = Some(du(&f.target()) + extra);

        let job = f.copy(&["keys"]);
        assert_eq!(job.state, JobState::Done, "{:?}", job.error);
        let keys = f.dst().join("public/keys");
        assert_eq!(version_dirs(&keys) == ["2026-11-14"], kept, "{extra}");
        assert_eq!(keys.exists() && du(&keys) > 0, kept, "{extra}");
    }
}

#[test]
fn the_kit_takes_room_from_later_in_place_decisions() {
    let f = Fake::new();
    big(&f, "2026-11-01", 1);
    assert_eq!(f.copy(&["keys", "-personal"]).state, JobState::Done);
    std::fs::remove_dir_all(f.primary().join("preserver/public/keys/2026-11-01")).unwrap();
    big(&f, "2026-11-14", 2);
    write(
        &f.primary().join("preserver/kit/big.bin"),
        &vec![7u8; 100_000],
    );
    *f.capacity.lock().unwrap() = Some(du(&f.target()) + 230_000);

    let job = f.copy(&["keys", "kit", "-personal"]);
    assert_eq!(job.state, JobState::Done, "{:?}", job.error);
    assert_eq!(version_dirs(&f.dst().join("public/keys")), ["2026-11-14"]);
    assert!(f.dst().join("kit/big.bin").is_file());
}

#[test]
fn personal_files_the_target_cannot_hold_fail_the_copy() {
    let f = Fake::new();
    *f.fstype.lock().unwrap() = "vfat".into();
    write(&f.primary().join("preserver/local-personal/aux"), b"x");
    let job = f.copy(&["keys"]);
    assert_eq!(job.state, JobState::Failed);
    assert!(
        job.error.as_deref().unwrap().contains("aux"),
        "{:?}",
        job.error
    );
    assert_eq!(
        read(&f.dst().join("github-repos-personal/o/r.bundle.age")),
        "bundle",
        "the rest still went across"
    );
}

#[test]
fn metadata_on_the_target_is_read_without_links_or_fifos_or_without_end() {
    let f = Fake::new();
    let d = f.tmp.path().join("meta");
    std::fs::create_dir_all(&d).unwrap();
    write(&d.join("ok"), b"fine");
    assert_eq!(read_meta(&d.join("ok")).unwrap(), b"fine");
    std::os::unix::fs::symlink("/dev/zero", d.join("zero")).unwrap();
    assert!(read_meta(&d.join("zero")).is_err());
    std::os::unix::fs::symlink(d.join("ok"), d.join("link")).unwrap();
    assert!(read_meta(&d.join("link")).is_err());
    let fifo = d.join("fifo");
    crate::testutil::fifo(&fifo);
    assert!(read_meta(&fifo).is_err());
    let sparse = std::fs::File::create(d.join("sparse")).unwrap();
    sparse.set_len(64 << 20).unwrap();
    assert!(read_meta(&d.join("sparse")).is_err());
}

#[test]
fn a_reused_file_that_rotted_on_the_target_is_copied_again() {
    let f = Fake::new();
    assert_eq!(f.copy(&["keys"]).state, JobState::Done);
    let old = f.dst().join("public/keys/2026-11-01/gnu-keyring/a.gpg");
    std::fs::write(&old, b"key X").unwrap();
    f.version(
        "keys",
        "2026-11-14",
        &[
            ("gnu-keyring/a.gpg", b"key a"),
            ("fedora-keys/b.gpg", b"key bb"),
        ],
    );
    let job = f.copy(&["keys"]);
    assert_eq!(job.state, JobState::Done, "{:?}", job.error);
    let new = f.dst().join("public/keys/2026-11-14");
    assert_eq!(read(&new.join("gnu-keyring/a.gpg")), "key a");
}

#[test]
fn a_repair_finds_the_copies_of_rules_and_one_off_runs() {
    let tmp = TempDir::new();
    let paths = crate::testutil::paths(tmp.path());
    let (usb, dir) = (tmp.path().join("usb"), tmp.path().join("dir"));
    let drive = Target::Drive {
        id: OTHER.parse().unwrap(),
        subdir: "sub".into(),
        label: "stick".into(),
    };
    rules::save(
        &paths.copy_rules,
        vec![rules::Rule {
            id: rules::rule_id(&drive),
            interval: 86_400,
            sets: vec!["keys".into()],
            size: None,
            target: drive,
        }],
    )
    .unwrap();
    let mut st = Status::default();
    for (name, target, drive) in [
        // The rule's own line, the same target copied to by hand, and a directory.
        ("rule", "stick/sub", OTHER),
        ("once-1", "stick/sub", OTHER),
        ("once-2", dir.to_str().unwrap(), ""),
        ("once-3", "gone", "1111-2222"),
        ("once-4", "relative", ""),
    ] {
        st.sets
            .push(serde_json::json!({ "name": name, "target": target, "drive": drive }));
    }
    st.write(&paths.status_file("copy")).unwrap();
    let mounted = |id: &DriveId| match id.as_str() {
        OTHER => DriveAt::Mounted(usb.clone()),
        _ => DriveAt::Absent,
    };
    // Without its state file a tree is no copy of ours.
    write(&dir.join("preserver/public/x"), b"x");
    let found = archives(&paths, &mounted).unwrap();
    assert_eq!(found.here, Vec::<PathBuf>::new());
    assert_eq!(
        found.away,
        ["stick/sub", dir.to_str().unwrap(), "gone"],
        "each target once"
    );
    write(&usb.join("sub/preserver").join(STATE), b"{}");
    write(&dir.join("preserver").join(STATE), b"{}");
    let found = archives(&paths, &mounted).unwrap();
    assert_eq!(
        found.here,
        [usb.join("sub/preserver"), dir.join("preserver")]
    );
    assert_eq!(found.away, ["gone"]);
}

fn letters_cfg() -> Config {
    Config::parse(&format!(
        "owners = []\nprimary_uuid = \"{PRIMARY}\"\n[[local]]\nname = \"letters\"\npath = \"//nas/x\"\n"
    ))
    .unwrap()
}

/// `copy --edit`: what is not given stays, and `copy --list` says what is stored in the same names.
#[test]
fn an_edit_keeps_the_settings_it_does_not_name() {
    let tmp = TempDir::new();
    let paths = crate::testutil::paths(tmp.path());
    let cfg = letters_cfg();
    let target = Target::Dir {
        path: tmp.path().into(),
    };
    let sets = ["keys".to_string()];
    let primary = &cfg.primary_uuid;
    let size = Some(32_000_000_000);
    let (rule, _) = save_rule(&paths, primary, &target, "1:00:00", &sets, size, &Was::Any).unwrap();
    let edit = |every: Option<&str>, sets: &[&str], size: Option<&str>| {
        let a = Args {
            target: None,
            every: every.map(str::to_string),
            sets: sets.iter().map(ToString::to_string).collect(),
            size: size.map(str::to_string),
            dry_run: false,
            list: false,
            remove: None,
            rule: None,
            edit: Some(rule.id.clone()),
            foreground: false,
        };
        super::edit(&paths, &cfg, &rule.id, &a)?;
        let r = rules::load(&paths.copy_rules)?.remove(0);
        let cat = Catalog::embedded()?;
        let text = list_text(&cat, std::slice::from_ref(&r), &[], &HashMap::new());
        let stores = text
            .lines()
            .find_map(|l| l.trim().strip_prefix("set to store  "));
        anyhow::Ok((
            r.id == rule.id,
            r.interval,
            r.size,
            stores.unwrap().trim().to_string(),
        ))
    };
    for (every, sets, size, want) in [
        (
            None,
            &["personal/local/letters", "kit"][..],
            None,
            (3600, Some(32_000_000_000), "personal/local/letters, kit"),
        ),
        (
            Some("2:00:00"),
            &[],
            None,
            (7200, Some(32_000_000_000), "personal/local/letters, kit"),
        ),
        (
            None,
            &[],
            Some("off"),
            (7200, None, "personal/local/letters, kit"),
        ),
        (
            None,
            &[""],
            None,
            (7200, None, "everything, also what is added later"),
        ),
        (
            None,
            &["-personal/github"],
            Some("1T"),
            (
                7200,
                Some(1_000_000_000_000),
                "everything, also what is added later, but not personal/github",
            ),
        ),
    ] {
        let (same, interval, size, stores) = edit(every, sets, size).unwrap();
        assert!(same);
        assert_eq!((interval, size, stores.as_str()), want);
    }
    assert!(edit(None, &[], None).is_err());
    assert!(edit(None, &["nope"], None).is_err());

    // A set the rule leaves out and the catalog lost since does not get in the way of an edit
    // of something else; typed, it is still refused.
    let lost = rules::Rule {
        sets: vec!["keys".into(), "-oldset".into()],
        ..rule.clone()
    };
    rules::save(&paths.copy_rules, vec![lost]).unwrap();
    assert!(edit(None, &["keys", "-oldset"], None).is_err());
    let (_, interval, _, stores) = edit(Some("3:00:00"), &[], None).unwrap();
    assert_eq!((interval, stores.as_str()), (10_800, "personal, keys"));
}

/// A folder's name is checked against config.toml and, for one no longer there, the drive.
#[test]
fn a_folder_nobody_heard_of_is_refused() {
    let tmp = TempDir::new();
    let cfg = letters_cfg();
    let token = |f: &str| vec![parts::local(f)];
    let check = |f: &str, kept: &[String], at: DriveAt| {
        check_folders(&cfg, &token(f), kept, &|_| at.clone())
    };
    std::fs::create_dir_all(tmp.path().join("preserver/local-personal/former")).unwrap();
    let here = || DriveAt::Mounted(tmp.path().into());
    assert!(check("letters", &[], DriveAt::Absent).is_ok());
    assert!(check("former", &[], here()).is_ok());
    assert!(check("former", &[], DriveAt::Unmounted).is_err());
    assert!(check("former", &token("former"), DriveAt::Unmounted).is_ok());
    assert!(check("leters", &[], here()).is_err());
}

#[test]
fn list_shows_rules_and_jobs() {
    let f = Fake::new();
    let cat = Catalog::embedded().unwrap();
    assert!(list_text(&cat, &[], &[], &HashMap::new()).contains("no copy rules"));
    let target = f.dir_target();
    let rule = rules::Rule {
        id: rules::rule_id(&target),
        interval: 86_400,
        sets: vec!["keys".into()],
        size: Some(32_000_000_000),
        target,
    };
    let job = f.job(f.dir_target(), &["keys"]);
    let text = list_text(
        &cat,
        std::slice::from_ref(&rule),
        std::slice::from_ref(&job),
        &HashMap::new(),
    );
    assert!(
        text.contains(&rule.id) && text.contains("24:00:00") && text.contains("never"),
        "{text}"
    );
    assert!(text.contains(&job.id), "{text}");

    // An error names files as they are called, and a name may hold anything.
    let last = Last {
        time: Timestamp::now(),
        state: "failed".into(),
        error: "cannot go: a\u{1b}[2Jb\nc".into(),
        left_out: vec![("specs".into(), "why\u{7}".into())],
    };
    let last = HashMap::from([(rule.id.clone(), last)]);
    let text = list_text(&cat, std::slice::from_ref(&rule), &[], &last);
    assert!(text.contains("failed: cannot go: a [2Jb c\n"), "{text:?}");
    let control = |c: char| c != '\n' && c.is_control();
    assert!(!text.contains(control), "{text:?}");
}

/// The daemon skips a rule that names a set the catalog lost: that has to be seen too.
#[test]
fn a_rule_with_a_lost_set_is_shown_as_not_running() {
    let f = Fake::new();
    let cat = Catalog::embedded().unwrap();
    let target = f.dir_target();
    let mut rule = rules::Rule {
        id: rules::rule_id(&target),
        interval: 86_400,
        sets: vec!["personal".into(), "oldset".into()],
        size: None,
        target,
    };
    let last = Last {
        time: "2026-11-01T12:00:00Z".parse().unwrap(),
        state: "ok".into(),
        error: String::new(),
        left_out: Vec::new(),
    };
    let next = |rule: &rules::Rule, jobs: &[Job]| {
        let rows = rows(&cat, rule, jobs, Some(&last), &Zoned::now());
        let next = rows.into_iter().find(|(name, _)| *name == "Next run");
        next.unwrap().1
    };
    let said = next(&rule, &[]);
    assert!(
        said.starts_with("does not run: no set \"oldset\""),
        "{said}"
    );

    // One queued before the catalog changed still runs; a failed one is not tried again.
    let mut job = f.job(f.dir_target(), &["personal"]);
    if let JobKind::Copy { rule: id, .. } = &mut job.kind {
        *id = Some(rule.id.clone());
    }
    assert_eq!(next(&rule, std::slice::from_ref(&job)), "queued");
    job.state = JobState::Failed;
    let said = next(&rule, std::slice::from_ref(&job));
    assert!(said.starts_with("does not run"), "{said}");

    rule.sets = vec!["personal".into(), "-oldset".into()];
    assert_eq!(next(&rule, &[]), "now due");
}

/// A run that ends well may have left out things the rule asks for: that has to be seen.
#[test]
fn what_a_run_left_out_is_on_record() {
    let f = Fake::new();
    let cat = Catalog::embedded().unwrap();
    let big = vec![7u8; 400_000];
    f.version("specs", "2026-11-14", &[("intel-sdm/sdm.pdf", &big)]);
    f.version(
        "isos",
        "2026-11-14",
        &[
            ("fedora-netinst/a.iso", b"small"),
            ("fedora-workstation/b.iso", &big),
        ],
    );
    *f.capacity.lock().unwrap() = Some(200_000);
    let rule = rules::Rule {
        id: rules::rule_id(&f.dir_target()),
        interval: 86_400,
        sets: ["personal/local/new", "keys", "specs", "isos"]
            .map(String::from)
            .to_vec(),
        size: None,
        target: f.dir_target(),
    };
    let paths = crate::testutil::paths(f.tmp.path());
    rules::save(&paths.copy_rules, vec![rule.clone()]).unwrap();
    let file = f.tmp.path().join("status/copy.json");
    let start = Timestamp::now() - jiff::SignedDuration::from_secs(3600);
    let kind = rule_kind(&paths, &rule.id).unwrap();
    let queue = || {
        let primary = PRIMARY.parse().unwrap();
        f.store.create(&kind, &primary, RULE_PRIORITY).unwrap()
    };
    let id = queue().id;
    f.with_env(|env| work(&f.store, env, Pass::FRESH)).unwrap();
    assert_eq!(f.store.job(&id).unwrap().state, JobState::Done);
    record(&f.store, &file, start).unwrap();

    let list = || list_text(&cat, std::slice::from_ref(&rule), &[], &last_results(&file));
    let text = list();
    let out = text
        .lines()
        .find_map(|l| l.trim().strip_prefix("left out then"))
        .unwrap_or_else(|| panic!("{text}"));
    for part in [
        "personal/local/new (no backups of it on the primary yet)",
        "specs (the smallest variant",
        "isos (in part, as ",
    ] {
        assert!(out.contains(part), "{part}: {text}");
    }
    assert!(!out.contains("keys"), "{text}");
    assert!(text.contains("ok, but not with everything"), "{text}");

    // A run that finds no drive does not hide it.
    let mut j = queue();
    j.state = JobState::Blocked(BlockReason::DriveAbsent);
    f.store.save(&mut j).unwrap();
    record(&f.store, &file, start).unwrap();
    assert_eq!(list(), text);
    f.store.remove(&j.id).unwrap();

    // Nor is it said of a later run that had room for all of it.
    *f.capacity.lock().unwrap() = None;
    f.back_up("local-personal/new/2026-11/L0.tar.zst.age", b"first");
    queue();
    f.with_env(|env| work(&f.store, env, Pass::FRESH)).unwrap();
    record(&f.store, &file, start).unwrap();
    assert!(!list().contains("left out then"), "{}", list());
}
