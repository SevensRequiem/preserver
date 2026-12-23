use super::versioned::{read_set_file, version_dirs};
use super::*;
use crate::catalog::{Kind, Resolve};
use crate::keys::RsaKey;
use crate::mirror::Anchor;
use crate::net::download::Fetch;
use crate::net::testserver::Server;
use crate::platform::DriveAt;
use crate::resolve::hex;
use crate::resolve::tests::{downloader, serve};
use crate::testutil::{TempDir, paths};
use crate::verify::testkey::TestKey;
use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use std::path::PathBuf;

mod repair;

pub(super) struct Env {
    _tmp: TempDir,
    pub(super) paths: Paths,
    srv: Server,
    pub(super) dl: Downloader,
    pub(super) store: Store,
    key: TestKey,
    notes: Mutex<Vec<String>>,
    walkers: Walkers,
    /// Replaces the test key's public half as the ring named `test`.
    pub(super) ring: Option<Vec<u8>>,
    /// An Alpine key's name and PEM.
    pub(super) rsa: Option<(String, String)>,
    pub(super) metalink: String,
    sigsum: Vec<(&'static str, crate::verify::sigsum::Policy)>,
    /// The file the kit carries as this host's binary.
    pub(super) host_bin: PathBuf,
}

pub(super) const GB: u64 = 1_000_000_000;

impl Env {
    pub(super) fn new() -> Self {
        let tmp = TempDir::new();
        let paths = paths(tmp.path());
        let host_bin = tmp.path().join("host-bin");
        std::fs::write(&host_bin, b"host binary v1\n").unwrap();
        Self {
            store: Store::new(paths.queue.clone()),
            paths,
            _tmp: tmp,
            srv: serve(&[]),
            dl: downloader(),
            key: TestKey::new(),
            notes: Mutex::new(Vec::new()),
            walkers: WALKERS,
            ring: None,
            rsa: None,
            metalink: String::new(),
            sigsum: Vec::new(),
            host_bin,
        }
    }

    fn routes(&self, routes: &[(&str, &[u8])]) {
        let map = routes
            .iter()
            .map(|(p, d)| ((*p).to_string(), d.to_vec()))
            .collect();
        self.srv.set(|b| b.routes = Some(map));
    }

    pub(super) fn with<R>(
        &self,
        cat: &Catalog,
        free: (u64, u64),
        f: impl FnOnce(&Public) -> R,
    ) -> R {
        let ring = self.ring.clone().unwrap_or_else(|| self.key.public());
        let rsa: Vec<RsaKey<'_>> = self
            .rsa
            .iter()
            .map(|(name, pem)| RsaKey {
                name,
                arches: &["x86_64"],
                pem,
            })
            .collect();
        let note = |_: bool, title: &str, body: &str| {
            self.notes.lock().unwrap().push(format!("{title}: {body}"));
        };
        let free = move |_: &Path| Ok(free);
        let gh_api = self.srv.url("gh/");
        let release_key = crate::verify::release::tests::public();
        let host = || {
            Ok(vec![kit::Bin {
                name: "preserver-test".into(),
                path: self.host_bin.clone(),
            }])
        };
        f(&Public {
            cat,
            paths: &self.paths,
            resolver: Resolver {
                dl: &self.dl,
                gh_api: &gh_api,
                hf_base: "",
                plain_http: true,
                stop: &never,
            },
            verifier: Verifier {
                keys: &[("test", &ring)],
                rsa: &rsa,
                sigsum: &self.sigsum,
                release: &release_key,
                tofu: &self.paths.tofu,
                note: &note,
            },
            reserve_percent: 10,
            free: &free,
            staged: Mutex::new(HashMap::new()),
            resolved: Mutex::new(HashMap::new()),
            gens: Mutex::new(HashMap::new()),
            walkers: self.walkers,
            metalink: &self.metalink,
            host: &host,
            locate: &|id| {
                if id.as_str() == "0123-ABCD" {
                    DriveAt::Mounted(self.paths.mnt.clone())
                } else {
                    DriveAt::Absent
                }
            },
            repairs: Mutex::new(HashMap::new()),
        })
    }

    fn work_queue(&self, cat: &Catalog) {
        self.work_with(cat, (900 * GB, 1000 * GB));
    }

    fn work_with(&self, cat: &Catalog, free: (u64, u64)) {
        let drive = "0123-ABCD".parse().unwrap();
        self.with(cat, free, |p| {
            work(p, &self.store, &self.dl, Pass::FRESH, &drive).unwrap();
        });
    }

    /// One `public` run of the catalog's first set: enqueue, work the queue, return the job.
    fn sync_with(&self, cat: &Catalog, free: (u64, u64)) -> Job {
        let drive: DriveId = "0123-ABCD".parse().unwrap();
        let ids = enqueue_all(&self.store, &[&cat.sets[0]], &drive, true, &|_| false).unwrap();
        self.with(cat, free, |p| {
            Worker {
                store: &self.store,
                dl: &self.dl,
                plan: &|job, root, ok, stop| p.plan(job, root, ok, stop),
                settle: &|job, root, ok| p.settle(job, root, ok),
                drive: &|_| DriveAt::Mounted(self.paths.mnt.clone()),
                limit: &|| {},
                patience: PATIENCE,
            }
            .run(Pass::FRESH)
            .unwrap();
        });
        self.store.job(&ids[0].1).unwrap()
    }

    pub(super) fn sync(&self, cat: &Catalog) -> Job {
        self.sync_with(cat, (900 * GB, 1000 * GB))
    }

    pub(super) fn set_dir(&self) -> PathBuf {
        self.paths.mnt.join("preserver/public/demo")
    }

    /// The set's line in status/public.json.
    fn status(&self) -> serde_json::Value {
        let st = status::Status::read(&self.paths.status_file("public"));
        let sets: Vec<_> = st.sets.iter().filter(|s| s["name"] == "demo").collect();
        assert_eq!(sets.len(), 1, "{:?}", st.sets);
        sets[0].clone()
    }

    fn fixed(&self, name: &str, path: &str) -> Source {
        Source {
            name: name.into(),
            kind: Some(Kind::Http),
            resolve: Some(Resolve::Static),
            urls: vec![self.srv.url(path)],
            license: "MIT".into(),
            ..Source::default()
        }
    }

    fn signed(&self, name: &str, path: &str) -> Source {
        Source {
            sig: ".sig".into(),
            keyring: "test".into(),
            signers: vec![self.key.fingerprint()],
            ..self.fixed(name, path)
        }
    }
}

pub(super) fn catalog(keep: usize, sources: Vec<Source>) -> Catalog {
    Catalog {
        sets: vec![Set {
            name: "demo".into(),
            title: "Demo <set>".into(),
            usage: "For tests.".into(),
            priority: 0,
            estimate: 0.001,
            keep,
            variants: Vec::new(),
            sources,
        }],
        kit: None,
    }
}

fn files(dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
            if e.file_type().unwrap().is_dir() {
                stack.push(e.path());
            } else {
                let rel = e.path().strip_prefix(dir).unwrap().to_path_buf();
                out.push(rel.to_string_lossy().replace('\\', "/"));
            }
        }
    }
    out.sort();
    out
}

#[test]
fn full_sync_publishes_only_verified_files() {
    let env = Env::new();
    let data = crate::net::testserver::body(100 << 10, 7);
    let sig = env.key.sign(&data);
    env.routes(&[("d/a.bin", &data), ("d/a.bin.sig", &sig)]);
    let cat = catalog(2, vec![env.signed("src", "d/a.bin")]);

    let job = env.sync(&cat);
    assert_eq!(job.state, JobState::Done, "{:?}", job.error);
    let versions = version_dirs(&env.set_dir());
    assert_eq!(versions.len(), 1);
    let dir = env.set_dir().join(&versions[0]);
    assert_eq!(
        files(&dir),
        ["SET.toml", "SHA256SUMS", "src/a.bin", "src/a.bin.sig"]
    );
    assert_eq!(std::fs::read(dir.join("src/a.bin")).unwrap(), data);
    assert_eq!(files(&env.set_dir().join(".staging")), Vec::<String>::new());

    let sf = read_set_file(&dir.join("SET.toml"));
    let signer = format!("gpg:{}", env.key.fingerprint());
    assert_eq!(
        (sf.set.as_str(), sf.version.as_str()),
        ("demo", versions[0].as_str())
    );
    assert_eq!(sf.bytes, (data.len() + sig.len()) as u64);
    assert_eq!(sf.entries.len(), 1);
    assert_eq!(sf.entries[0].verify, signer);
    assert_eq!(sf.entries[0].url, env.srv.url("d/a.bin"));
    assert_eq!(
        (sf.sources[0].kind.as_str(), sf.sources[0].license.as_str()),
        ("http", "MIT")
    );
    assert_eq!(sf.sources[0].verify, signer);
    assert_eq!(sf.plan.len(), 64);

    // SHA256SUMS covers every file, SET.toml included, and each line is true.
    let sums = std::fs::read_to_string(dir.join("SHA256SUMS")).unwrap();
    let listed: Vec<&str> = sums
        .lines()
        .map(|l| l.split_once("  ").unwrap().1)
        .collect();
    assert_eq!(listed, ["src/a.bin", "src/a.bin.sig", "SET.toml"]);
    for l in sums.lines() {
        let (h, rel) = l.split_once("  ").unwrap();
        assert_eq!(
            h,
            hex(&Sha256::digest(std::fs::read(dir.join(rel)).unwrap())),
            "{rel}"
        );
    }

    let st = env.status();
    assert_eq!(
        (st["name"].as_str(), st["state"].as_str()),
        (Some("demo"), Some("ok"))
    );
    assert_eq!(st["version"].as_str(), Some(versions[0].as_str()));
    assert!(st.get("detail").is_none());
    let index = std::fs::read_to_string(env.paths.mnt.join("preserver/INDEX.html")).unwrap();
    assert!(index.contains("<h2 id=\"demo\">demo</h2>"), "{index}");
    assert!(
        index.contains("Demo &lt;set&gt; <span class=\"dim\">(MIT)</span>"),
        "{index}"
    );
    assert!(index.contains(&format!("public/demo/{0}/\">{0}</a>", versions[0])));
    assert!(index.contains(&signer));
    assert!(
        !env.paths.tofu.exists(),
        "a signed file needs no trust on first use"
    );

    // The same plan again: nothing is downloaded and no version is added.
    let served = env.srv.served();
    let job = env.sync(&cat);
    assert_eq!(job.state, JobState::Done);
    assert_eq!(env.srv.served(), served);
    assert_eq!(version_dirs(&env.set_dir()), versions);
    assert_eq!(env.status()["state"].as_str(), Some("unchanged"));
    assert!(env.notes.lock().unwrap().is_empty());
}

#[test]
fn tampered_file_fails_and_stays_invisible() {
    let env = Env::new();
    let data = b"the real release\n".to_vec();
    let sig = env.key.sign(&data);
    let good = b"the readme\n".to_vec();
    let good_sig = env.key.sign(&good);
    env.routes(&[
        ("d/a.bin", b"the real release, tampered\n"),
        ("d/a.bin.sig", &sig),
        ("d/readme", &good),
        ("d/readme.sig", &good_sig),
    ]);
    let cat = catalog(
        2,
        vec![env.signed("src", "d/a.bin"), env.signed("doc", "d/readme")],
    );

    let job = env.sync(&cat);
    assert_eq!(job.state, JobState::Failed);
    let err = job.error.unwrap();
    assert!(
        err.contains("src/a.bin") && err.contains("bad signature"),
        "{err}"
    );
    assert!(
        version_dirs(&env.set_dir()).is_empty(),
        "nothing became visible"
    );
    // The bad file and its signature are gone; the file that verified waits in staging.
    let staged = files(&env.set_dir().join(".staging"));
    assert_eq!(staged.len(), 2, "{staged:?}");
    assert!(
        staged.iter().all(|f| f.contains("/doc/readme")),
        "{staged:?}"
    );
    let st = env.status();
    assert_eq!(st["state"].as_str(), Some("failed"));
    assert!(st["detail"].as_str().unwrap().contains("bad signature"));
    let index = std::fs::read_to_string(env.paths.mnt.join("preserver/INDEX.html")).unwrap();
    assert!(
        !index.contains("demo"),
        "the index lists only visible versions"
    );

    // A good signature by a key outside the keyring fails the same way.
    let stranger = TestKey::new();
    env.routes(&[
        ("d/a.bin", &data),
        ("d/a.bin.sig", &stranger.sign(&data)),
        ("d/readme", &good),
        ("d/readme.sig", &good_sig),
    ]);
    let job = env.sync(&cat);
    assert_eq!(job.state, JobState::Failed, "{:?}", job.error);
    assert_eq!(version_dirs(&env.set_dir()), Vec::<String>::new());

    // Once upstream serves the real thing, the same job publishes.
    env.routes(&[
        ("d/a.bin", &data),
        ("d/a.bin.sig", &sig),
        ("d/readme", &good),
        ("d/readme.sig", &good_sig),
    ]);
    let retried = env.sync(&cat);
    assert_eq!(retried.id, job.id, "the failed job is retried, not doubled");
    assert_eq!(retried.state, JobState::Done, "{:?}", retried.error);
    let versions = version_dirs(&env.set_dir());
    assert_eq!(versions.len(), 1);
    let dir = env.set_dir().join(&versions[0]);
    assert_eq!(std::fs::read(dir.join("src/a.bin")).unwrap(), data);
    assert_eq!(env.status()["state"].as_str(), Some("ok"));
}

#[test]
fn budget_refusal_skips_the_set() {
    let env = Env::new();
    env.routes(&[("d/a.bin", b"x")]);
    let mut cat = catalog(2, vec![env.fixed("src", "d/a.bin")]);
    let cases = [
        (
            "free space is inside the reserve",
            0.001,
            (50 * GB, 1000 * GB),
        ),
        (
            "the estimate does not fit above the reserve",
            850.0,
            (900 * GB, 1000 * GB),
        ),
    ];
    for (name, estimate, free) in cases {
        cat.sets[0].sources[0].est = estimate;
        let job = env.sync_with(&cat, free);
        assert_eq!(job.state, JobState::Done, "{name}");
        let st = env.status();
        assert_eq!(st["state"].as_str(), Some("skipped"), "{name}");
        let detail = st["detail"].as_str().unwrap();
        assert!(
            detail.starts_with("budget: needs about"),
            "{name}: {detail}"
        );
        assert!(
            detail.ends_with("free above the 10% reserve"),
            "{name}: {detail}"
        );
    }
    assert!(env.srv.hits().is_empty(), "a refused set fetches nothing");
    assert!(!env.set_dir().exists());

    cat.sets[0].sources[0].est = 799.0;
    assert_eq!(env.sync(&cat).state, JobState::Done);
    assert_eq!(env.status()["state"].as_str(), Some("ok"));
}

/// Windows renames no directory a verify run has a file open in.
#[test]
fn a_version_is_pruned_only_once_nobody_reads_it() {
    let env = Env::new();
    let cat = catalog(1, vec![env.fixed("moving", "d/b.bin")]);
    env.routes(&[("d/b.bin", &[1; 100])]);
    assert_eq!(env.sync(&cat).state, JobState::Done);
    let old = version_dirs(&env.set_dir());
    let dir = env.set_dir().join(&old[0]);
    env.routes(&[("d/b.bin", &[2; 100])]);
    std::fs::remove_file(&env.paths.tofu).unwrap();
    let there = || dir.exists();
    let (job, asked) = crate::gate::beside_a_reader(&env.paths, there, || env.sync(&cat));
    assert_eq!(job.state, JobState::Done, "{:?}", job.error);
    assert!(asked);
    let new = version_dirs(&env.set_dir());
    assert!(new.len() == 1 && new != old, "{new:?}");
}

/// Asks every job there is for a pause or a cancel, as a person does while one waits.
fn halt(store: &Store, pause: bool) -> bool {
    for j in store.jobs().unwrap() {
        store
            .edit_control(Some(&j.id), |c| {
                c.pause = pause;
                c.cancel = !pause;
            })
            .unwrap();
    }
    true
}

fn halted(pause: bool) -> JobState {
    if pause {
        JobState::Paused
    } else {
        JobState::Canceled
    }
}

/// The new version is out by then, and the next run does the prune, with nothing new upstream too.
#[test]
fn a_publish_waiting_for_a_reader_still_stops() {
    for pause in [true, false] {
        let env = Env::new();
        let cat = catalog(1, vec![env.fixed("moving", "d/b.bin")]);
        env.routes(&[("d/b.bin", &[1; 100])]);
        assert_eq!(env.sync(&cat).state, JobState::Done);
        env.routes(&[("d/b.bin", &[2; 100])]);
        std::fs::remove_file(&env.paths.tofu).unwrap();
        let stuck = Gate::new(&env.paths).enter(&|| false).unwrap();
        let ask = || halt(&env.store, pause);
        let (job, asked) = crate::gate::beside_a_reader(&env.paths, ask, || env.sync(&cat));
        assert_eq!((job.state, job.error, asked), (halted(pause), None, true));
        assert_eq!(env.status()["state"].as_str(), Some("ok"));
        let both = version_dirs(&env.set_dir());
        assert_eq!(both.len(), 2);

        drop(stuck);
        assert_eq!(env.sync(&cat).state, JobState::Done);
        assert_eq!(env.status()["state"].as_str(), Some("unchanged"));
        assert_eq!(version_dirs(&env.set_dir()), both[..1]);
        assert!(!env.set_dir().join(".staging/prune").exists());
    }
}

/// The version just published sorts below the old one when the clock was set back.
#[test]
fn a_stopped_prune_goes_on_with_the_version_it_was_to_keep() {
    let env = Env::new();
    let cat = catalog(1, vec![env.fixed("moving", "d/b.bin")]);
    env.routes(&[("d/b.bin", &[1; 100])]);
    assert_eq!(env.sync(&cat).state, JobState::Done);
    let today = version_dirs(&env.set_dir()).remove(0);
    let ahead = "2999-01-01".to_string();
    let dir = |v: &str| env.set_dir().join(v);
    std::fs::rename(dir(&today), dir(&ahead)).unwrap();
    env.routes(&[("d/b.bin", &[2; 100])]);
    std::fs::remove_file(&env.paths.tofu).unwrap();
    let stuck = Gate::new(&env.paths).enter(&|| false).unwrap();
    let ask = || halt(&env.store, true);
    let (job, _) = crate::gate::beside_a_reader(&env.paths, ask, || env.sync(&cat));
    assert_eq!(job.state, JobState::Paused, "{:?}", job.error);
    let both = version_dirs(&env.set_dir());
    assert_eq!((both.len(), &both[0]), (2, &ahead));
    let new = both[1].clone();
    drop(stuck);

    // Killed before it could say what to keep: nothing goes.
    let gate = Gate::new(&env.paths);
    let note = dir(".staging/prune");
    let kept = std::fs::read(&note).unwrap();
    std::fs::remove_file(&note).unwrap();
    versioned::finish_prune(&env.set_dir(), 1, &gate, &|| false).unwrap();
    assert_eq!(version_dirs(&env.set_dir()), both);

    std::fs::write(&note, kept).unwrap();
    versioned::finish_prune(&env.set_dir(), 1, &gate, &|| false).unwrap();
    assert_eq!(version_dirs(&env.set_dir()), [new]);
    assert!(!note.exists());
}

#[test]
fn keep_prunes_and_unchanged_files_are_hard_links() {
    let env = Env::new();
    let cat = catalog(
        2,
        vec![env.fixed("same", "d/a.bin"), env.fixed("moving", "d/b.bin")],
    );
    let a = crate::net::testserver::body(64 << 10, 3);
    let mut served_a = 0;
    for round in 1..=3u8 {
        env.routes(&[("d/a.bin", &a), ("d/b.bin", &[round; 100])]);
        // An unsigned file that changed is only taken once the user accepted it.
        let _ = std::fs::remove_file(&env.paths.tofu);
        let before = env.srv.served();
        let job = env.sync(&cat);
        assert_eq!(job.state, JobState::Done, "round {round}: {:?}", job.error);
        if env.srv.served() - before >= a.len() as u64 {
            served_a += 1;
        }
    }
    assert_eq!(served_a, 1, "the unchanged file is downloaded once");
    let versions = version_dirs(&env.set_dir());
    assert_eq!(versions.len(), 2, "{versions:?}");
    assert!(
        versions[0].ends_with("-3") && versions[1].ends_with("-2"),
        "{versions:?}"
    );
    let (new, old) = (
        env.set_dir().join(&versions[0]),
        env.set_dir().join(&versions[1]),
    );
    assert_eq!(std::fs::read(new.join("moving/b.bin")).unwrap(), [3u8; 100]);
    assert_eq!(std::fs::read(old.join("moving/b.bin")).unwrap(), [2u8; 100]);
    assert_eq!(std::fs::read(new.join("same/a.bin")).unwrap(), a);
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let ino = |d: &Path, f: &str| std::fs::metadata(d.join(f)).unwrap().ino();
        assert_eq!(ino(&new, "same/a.bin"), ino(&old, "same/a.bin"));
        assert_ne!(ino(&new, "moving/b.bin"), ino(&old, "moving/b.bin"));
    }
    // The linked file keeps its verdict and its hash line.
    let sf = read_set_file(&new.join("SET.toml"));
    assert_eq!(sf.entries.len(), 2);
    assert!(
        sf.entries.iter().all(|e| e.verify == "tofu"),
        "{:?}",
        sf.entries
    );
    let sums = std::fs::read_to_string(new.join("SHA256SUMS")).unwrap();
    assert!(sums.contains(&format!("{}  same/a.bin\n", hex(&Sha256::digest(&a)))));
    assert_eq!(files(&env.set_dir().join(".staging")), Vec::<String>::new());
    assert!(env.notes.lock().unwrap().is_empty());
}

/// The names of `dir`'s files whose bytes are not what its SHA256SUMS says.
fn off_sums(dir: &Path) -> Vec<String> {
    std::fs::read_to_string(dir.join("SHA256SUMS"))
        .unwrap()
        .lines()
        .map(|l| l.split_once("  ").unwrap())
        .filter(|(h, rel)| *h != hex(&Sha256::digest(std::fs::read(dir.join(rel)).unwrap())))
        .map(|(_, rel)| rel.to_string())
        .collect()
}

#[test]
fn a_rotted_side_file_keeps_its_old_line_in_a_new_version() {
    let env = Env::new();
    let cat = catalog(
        1,
        vec![
            env.signed("same", "d/a.bin"),
            env.fixed("moving", "d/b.bin"),
        ],
    );
    let data = b"payload".to_vec();
    let sig = env.key.sign(&data);
    let serve = |b: &[u8]| {
        env.routes(&[("d/a.bin", &data), ("d/a.bin.sig", &sig), ("d/b.bin", b)]);
        let _ = std::fs::remove_file(&env.paths.tofu);
    };
    serve(b"1");
    assert_eq!(env.sync(&cat).state, JobState::Done);
    let newest = || env.set_dir().join(&version_dirs(&env.set_dir())[0]);
    assert_eq!(off_sums(&newest()), Vec::<String>::new());
    let mut rotted = sig.clone();
    rotted[5] ^= 1;
    std::fs::write(newest().join("same/a.bin.sig"), &rotted).unwrap();
    // What a crash between the renames and the deletes of a prune leaves.
    let staging = env.set_dir().join(".staging");
    std::fs::create_dir_all(staging.join("pruned-2026-01-01/s")).unwrap();
    std::fs::write(staging.join("pruned-2026-01-01/s/x"), b"old").unwrap();

    serve(b"2");
    assert_eq!(env.sync(&cat).state, JobState::Done);
    let new = newest();
    assert_eq!(std::fs::read(new.join("moving/b.bin")).unwrap(), b"2");
    assert_eq!(off_sums(&new), ["same/a.bin.sig"]);
    assert_eq!(version_dirs(&env.set_dir()).len(), 1);
    assert_eq!(std::fs::read_dir(&staging).unwrap().count(), 0);
}

#[test]
fn a_side_file_fetched_by_an_earlier_attempt_gets_its_own_line() {
    let env = Env::new();
    let cat = catalog(
        2,
        vec![env.signed("same", "d/a.bin"), env.signed("bad", "d/b.bin")],
    );
    let data = b"payload".to_vec();
    let sig = env.key.sign(&data);
    let serve = |b: &[u8], b_sig: &[u8]| {
        env.routes(&[
            ("d/a.bin", &data),
            ("d/a.bin.sig", &sig),
            ("d/b.bin", b),
            ("d/b.bin.sig", b_sig),
        ]);
        env.sync(&cat).state
    };
    assert_eq!(serve(b"1", &env.key.sign(b"1")), JobState::Done);
    let first = env.set_dir().join(&version_dirs(&env.set_dir())[0]);
    std::fs::write(first.join("same/a.bin.sig"), b"rot").unwrap();
    // The new version waits for `bad`, its stage holding the rotted signature.
    assert_eq!(serve(b"2", &env.key.sign(b"other")), JobState::Failed);
    let stage = std::fs::read_dir(env.set_dir().join(".staging"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let staged = stage.join("same/a.bin.sig");
    assert_eq!(std::fs::read(&staged).unwrap(), b"rot");
    std::fs::remove_file(&staged).unwrap();
    std::fs::write(&staged, &sig).unwrap();

    assert_eq!(serve(b"2", &env.key.sign(b"2")), JobState::Done);
    let versions = version_dirs(&env.set_dir());
    assert_eq!(versions.len(), 2, "{versions:?}");
    let new = env.set_dir().join(&versions[0]);
    assert_eq!(off_sums(&new), Vec::<String>::new());
    assert_eq!(off_sums(&first), ["same/a.bin.sig"]);
}

#[test]
fn a_rotted_page_in_a_resumed_stage_keeps_its_old_line() {
    let env = Env::new();
    let book = Source {
        name: "book".into(),
        kind: Some(Kind::Http),
        resolve: Some(Resolve::Crawl),
        url: env.srv.url("c/index.html"),
        depth: 1,
        max_pages: 50,
        max_bytes: 1 << 20,
        license: "free".into(),
        ..Source::default()
    };
    let cat = catalog(2, vec![book, env.signed("bad", "d/b.bin")]);
    let (index, page): (&[u8], &[u8]) = (b"<a href=ch.html>1</a>", b"chapter one");
    let serve = |b: &[u8], b_sig: &[u8]| {
        env.routes(&[
            ("c/index.html", index),
            ("c/ch.html", page),
            ("d/b.bin", b),
            ("d/b.bin.sig", b_sig),
        ]);
        env.sync(&cat).state
    };
    assert_eq!(serve(b"1", &env.key.sign(b"1")), JobState::Done);
    let first = env.set_dir().join(&version_dirs(&env.set_dir())[0]);
    for name in ["book/index.html", "book/ch.html"] {
        std::fs::write(first.join(name), b"rot").unwrap();
    }
    // The new version waits for `bad`, its stage holding both rotted pages.
    assert_eq!(serve(b"2", &env.key.sign(b"other")), JobState::Failed);
    let stage = std::fs::read_dir(env.set_dir().join(".staging"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    assert_eq!(
        std::fs::read(stage.join("book/index.html")).unwrap(),
        b"rot"
    );
    // One an earlier attempt downloaded is not the previous version's.
    let staged = stage.join("book/ch.html");
    std::fs::remove_file(&staged).unwrap();
    std::fs::write(&staged, page).unwrap();

    assert_eq!(serve(b"2", &env.key.sign(b"2")), JobState::Done);
    let versions = version_dirs(&env.set_dir());
    assert_eq!(versions.len(), 2, "{versions:?}");
    let new = env.set_dir().join(&versions[0]);
    assert_eq!(off_sums(&new), ["book/index.html"]);
    let sf = read_set_file(&new.join("SET.toml"));
    let how = |n: &str| sf.entries.iter().find(|e| e.name == n).unwrap();
    assert_eq!(how("index.html").verify, "as-served");
    assert_eq!(*env.notes.lock().unwrap(), Vec::<String>::new());
}

#[test]
fn versions_sort_by_day_then_publish_of_the_day() {
    let tmp = TempDir::new();
    for v in [
        "2026-12-09-10",
        "2026-12-08-3",
        "2026-12-09",
        "2026-12-09-9",
        "2026-12-09-2",
    ] {
        std::fs::create_dir(tmp.path().join(v)).unwrap();
        std::fs::write(tmp.path().join(v).join("SET.toml"), "").unwrap();
    }
    assert_eq!(
        version_dirs(tmp.path()),
        [
            "2026-12-09-10",
            "2026-12-09-9",
            "2026-12-09-2",
            "2026-12-09",
            "2026-12-08-3"
        ]
    );
}

#[test]
fn a_same_day_publish_never_reuses_a_pruned_name() {
    let env = Env::new();
    let cat = catalog(1, vec![env.fixed("moving", "d/b.bin")]);
    for round in 1..=3u8 {
        env.routes(&[("d/b.bin", &[round; 100])]);
        let _ = std::fs::remove_file(&env.paths.tofu);
        let job = env.sync(&cat);
        assert_eq!(job.state, JobState::Done, "round {round}: {:?}", job.error);
        let versions = version_dirs(&env.set_dir());
        assert_eq!(versions.len(), 1, "round {round}: {versions:?}");
        let got = std::fs::read(env.set_dir().join(&versions[0]).join("moving/b.bin")).unwrap();
        assert_eq!(got, [round; 100], "round {round}: {versions:?}");
        assert_eq!(env.status()["version"].as_str(), Some(versions[0].as_str()));
    }
    let versions = version_dirs(&env.set_dir());
    assert!(versions[0].ends_with("-3"), "{versions:?}");
}

#[test]
fn unsigned_file_that_changes_under_the_same_version_is_refused() {
    let env = Env::new();
    // A listing takes the version from the name, so new bytes under an old name are a change.
    let page = br#"<a href="pkg-1.0.tar">pkg</a>"#;
    let mut src = env.fixed("src", "d/");
    src.resolve = Some(Resolve::Listing);
    src.url = env.srv.url("d/");
    src.urls.clear();
    src.pattern = r"^pkg-([\d.]+)\.tar$".into();
    let mut cat = catalog(1, vec![src]);
    env.routes(&[("d/", page), ("d/pkg-1.0.tar", b"first")]);
    assert_eq!(env.sync(&cat).state, JobState::Done);
    let versions = version_dirs(&env.set_dir());
    assert!(env.paths.tofu.exists());

    // The plan is the same, so the visible version is left alone: add a file to force a look.
    env.routes(&[
        ("d/", page),
        ("d/pkg-1.0.tar", b"second"),
        ("d/extra", b"e"),
    ]);
    assert_eq!(env.status()["state"].as_str(), Some("ok"));
    cat.sets[0].sources.push(env.fixed("extra", "d/extra"));
    std::fs::remove_dir_all(env.set_dir().join(&versions[0])).unwrap();
    let job = env.sync(&cat);
    assert_eq!(job.state, JobState::Failed);
    assert!(job.error.unwrap().contains("tofu: "));
    assert_eq!(version_dirs(&env.set_dir()), Vec::<String>::new());
    let notes = env.notes.lock().unwrap().clone();
    assert_eq!(notes.len(), 1, "{notes:?}");
    assert!(
        notes[0].starts_with("Unsigned download changed: "),
        "{}",
        notes[0]
    );
}

#[test]
fn a_crawled_tree_that_changes_is_published_with_a_note_naming_the_change() {
    let env = Env::new();
    let book = Source {
        name: "book".into(),
        kind: Some(Kind::Http),
        resolve: Some(Resolve::Crawl),
        url: env.srv.url("c/index.html"),
        depth: 1,
        max_pages: 50,
        max_bytes: 1 << 20,
        license: "free".into(),
        ..Source::default()
    };
    let cat = catalog(2, vec![book]);
    env.routes(&[
        (
            "c/index.html",
            b"<a href=ch1.pdf>1</a> <a href=ch2.pdf>2</a>",
        ),
        ("c/ch1.pdf", b"one"),
        ("c/ch2.pdf", b"two"),
    ]);
    // A stop asked for while resolving is the worker's to act on, not a resolve failure.
    env.with(&cat, (900 * GB, 1000 * GB), |p| {
        let err = p
            .resolve_set("job", &cat.sets[0], &env.set_dir(), &|| true)
            .unwrap_err();
        assert!(err.is::<Stopped>(), "{err:#}");
    });
    assert!(env.srv.hits().is_empty());

    assert_eq!(env.sync(&cat).state, JobState::Done);
    assert_eq!(
        env.notes.lock().unwrap().len(),
        0,
        "the first tree is first use"
    );

    // Upstream swaps chapter 2 for a file of its choosing: the page is taken as served and
    // the new file on first use, so only the note says so.
    env.routes(&[
        (
            "c/index.html",
            b"<a href=ch1.pdf>1</a> <a href=ch2-v2.pdf>2</a>",
        ),
        ("c/ch1.pdf", b"one"),
        ("c/ch2-v2.pdf", b"other"),
    ]);
    let job = env.sync(&cat);
    assert_eq!(job.state, JobState::Done, "{:?}", job.error);
    let versions = version_dirs(&env.set_dir());
    assert_eq!(versions.len(), 2, "{versions:?}");
    let notes = env.notes.lock().unwrap().clone();
    assert_eq!(notes.len(), 1, "{notes:?}");
    let want = format!(
        "Crawled pages changed upstream: demo {}: book: added ch2-v2.pdf; removed ch2.pdf; \
         edited index.html.",
        versions[0]
    );
    assert!(notes[0].starts_with(&want), "{}", notes[0]);
    assert!(
        env.set_dir()
            .join(&versions[1])
            .join("book/ch2.pdf")
            .exists()
    );

    // An unchanged tree publishes nothing and says nothing.
    assert_eq!(env.sync(&cat).state, JobState::Done);
    assert_eq!(env.notes.lock().unwrap().len(), 1);
}

#[test]
fn sets_without_work_are_skipped() {
    let env = Env::new();
    let off = Source {
        enabled: Some(false),
        todo: "later".into(),
        ..env.fixed("off", "d/a.bin")
    };
    let git = Source {
        name: "repo".into(),
        kind: Some(Kind::Repo),
        url: "https://example.invalid/r.git".into(),
        ..Source::default()
    };
    let job = env.sync(&catalog(2, vec![off.clone()]));
    assert_eq!(job.state, JobState::Done);
    let st = env.status();
    assert_eq!(st["state"].as_str(), Some("skipped"));
    assert_eq!(st["detail"].as_str(), Some("no enabled sources"));

    env.sync(&catalog(2, vec![off, git]));
    let st = status::Status::read(&env.paths.status_file("public"));
    let row = st.sets.iter().find(|s| s["name"] == "demo/repo").unwrap();
    assert_eq!(row["state"].as_str(), Some("failed"));
    assert!(
        row["detail"].as_str().unwrap().contains("needs a format"),
        "{row}"
    );
    assert!(env.srv.hits().is_empty());
}

#[test]
fn resolve_failure_fails_the_job() {
    let env = Env::new();
    let mut src = env.fixed("src", "d/");
    src.resolve = Some(Resolve::Listing);
    src.url = env.srv.url("missing/");
    src.pattern = "x".into();
    let job = env.sync(&catalog(2, vec![src]));
    assert_eq!(job.state, JobState::Failed);
    assert!(job.error.unwrap().contains("src: resolve: "));
    assert_eq!(env.status()["state"].as_str(), Some("failed"));
}

#[test]
fn enqueue_reuses_waiting_jobs_and_drops_finished_ones() {
    let env = Env::new();
    let cat = catalog(2, Vec::new());
    let drive: DriveId = "0123-ABCD".parse().unwrap();
    let sets = [&cat.sets[0]];
    let first = enqueue_all(&env.store, &sets, &drive, false, &|_| false).unwrap();
    assert_eq!(
        enqueue_all(&env.store, &sets, &drive, false, &|_| false).unwrap(),
        first
    );
    let mut job = env.store.job(&first[0].1).unwrap();
    job.state = JobState::Done;
    env.store.save(&mut job).unwrap();
    // Without the worker lock a finished job is left for the worker to tidy.
    let second = enqueue_all(&env.store, &sets, &drive, false, &|_| false).unwrap();
    assert_ne!(second, first);
    assert_eq!(env.store.jobs().unwrap().len(), 2);
    assert_eq!(
        enqueue_all(&env.store, &sets, &drive, true, &|_| false).unwrap(),
        second
    );
    assert_eq!(env.store.jobs().unwrap().len(), 1);
}

#[test]
fn enqueue_while_the_daemon_works_retries_a_stopped_job_through_its_control() {
    let env = Env::new();
    let cat = catalog(2, Vec::new());
    let drive: DriveId = "0123-ABCD".parse().unwrap();
    let sets = [&cat.sets[0]];
    let ids = enqueue_all(&env.store, &sets, &drive, false, &|_| false).unwrap();
    let retries = || env.store.control(Some(&ids[0].1)).retry;
    assert_eq!(
        enqueue_all(&env.store, &sets, &drive, false, &|_| false).unwrap(),
        ids
    );
    assert_eq!(retries(), 0, "a queued job needs no retry");
    for (n, state) in [
        JobState::Failed,
        JobState::Blocked(crate::queue::BlockReason::DriveAbsent),
    ]
    .into_iter()
    .enumerate()
    {
        // The worker applied every earlier retry before the job stopped again.
        let mut job = env.store.job(&ids[0].1).unwrap();
        job.state = state;
        job.retry_seen = retries();
        env.store.save(&mut job).unwrap();
        assert_eq!(
            enqueue_all(&env.store, &sets, &drive, false, &|_| false).unwrap(),
            ids
        );
        assert_eq!(retries(), u32::try_from(n).unwrap() + 1, "{state:?}");
        enqueue_all(&env.store, &sets, &drive, false, &|_| false).unwrap();
        assert_eq!(
            retries(),
            u32::try_from(n).unwrap() + 1,
            "a pending retry is not asked again"
        );
    }
    assert_eq!(env.store.jobs().unwrap().len(), 1, "no new job was made");
}

#[test]
fn a_daemon_pass_skips_an_idle_queue_without_touching_the_status() {
    let env = Env::new();
    daemon_pass(&env.paths, Pass::FRESH).unwrap();
    assert!(!env.paths.status_file("public").exists());
    // A CLI run holds the queue: the pass leaves it alone, even with work waiting.
    let cat = catalog(2, Vec::new());
    let drive: DriveId = "0123-ABCD".parse().unwrap();
    enqueue_all(&env.store, &[&cat.sets[0]], &drive, false, &|_| false).unwrap();
    let _held = status::try_lock(&env.paths.lock_file("queue"))
        .unwrap()
        .unwrap();
    daemon_pass(&env.paths, Pass::FRESH).unwrap();
    assert!(!env.paths.status_file("public").exists());
}

#[test]
fn dry_run_lists_what_would_be_fetched() {
    let env = Env::new();
    env.routes(&[("d/a.bin", &[0u8; 2500])]);
    let off = Source {
        enabled: Some(false),
        todo: "needs a key".into(),
        ..env.fixed("off", "d/b.bin")
    };
    let gone = env.fixed("gone", "d/");
    let gone = Source {
        resolve: Some(Resolve::Listing),
        url: env.srv.url("missing/"),
        pattern: "x".into(),
        ..gone
    };
    let mut src = env.fixed("src", "d/a.bin");
    src.est = 100.0;
    let cat = catalog(2, vec![src, off, gone]);
    let mut out = Vec::new();
    env.with(&cat, (50 * GB, 1000 * GB), |p| {
        p.dry_run(&cat.sets[0], Some(&env.paths.mnt), &mut out)
            .unwrap();
    });
    let out = String::from_utf8(out).unwrap();
    assert!(
        out.starts_with("== demo (estimate 0.0 GB)\n   would skip: budget: "),
        "{out}"
    );
    assert!(
        out.contains(&format!("   0.00 GB  {}\n", env.srv.url("d/a.bin"))),
        "{out}"
    );
    assert!(
        out.contains("off                    disabled: needs a key\n"),
        "{out}"
    );
    assert!(out.contains("gone                   FAILED: "), "{out}");
    assert!(out.ends_with("   measured total 0.00 GB\n"), "{out}");
    assert!(
        !env.set_dir().exists(),
        "a dry run writes nothing to the drive"
    );
    assert!(env.store.jobs().unwrap().is_empty());
}

#[test]
fn a_changed_file_is_checked_against_the_current_sums_file() {
    let env = Env::new();
    let a = b"unchanged\n".to_vec();
    let sums = |b: &[u8]| {
        format!(
            "{}  a.bin\n{}  b.bin\n",
            hex(&Sha256::digest(&a)),
            hex(&Sha256::digest(b))
        )
    };
    // The unchanged file comes first, so its link of the old SUMS would be in place first.
    let src = Source {
        sums: "SUMS".into(),
        urls: vec![env.srv.url("d/a.bin"), env.srv.url("d/b.bin")],
        ..env.fixed("s", "d/a.bin")
    };
    let cat = catalog(2, vec![src]);
    for round in 1..=2u8 {
        let b = vec![round; 100];
        env.routes(&[
            ("d/a.bin", &a),
            ("d/b.bin", &b),
            ("d/SUMS", sums(&b).as_bytes()),
        ]);
        let job = env.sync(&cat);
        assert_eq!(job.state, JobState::Done, "round {round}: {:?}", job.error);
    }
    let versions = version_dirs(&env.set_dir());
    assert_eq!(versions.len(), 2, "{versions:?}");
    let new = env.set_dir().join(&versions[0]);
    assert_eq!(
        std::fs::read_to_string(new.join("s/SUMS")).unwrap(),
        sums(&[2; 100])
    );
    let sf = read_set_file(&new.join("SET.toml"));
    assert!(sf.entries.iter().all(|e| e.verify == "sums"), "{sf:?}");
}

#[test]
fn a_resumed_stage_counts_toward_the_budget_and_leftovers_stay_private() {
    let env = Env::new();
    let big = crate::net::testserver::body(100 << 10, 9);
    let data = b"the real release\n".to_vec();
    let sig = env.key.sign(&data);
    // A bad signature fails the job but leaves the plan (and so the stage) as it is.
    env.routes(&[
        ("d/x.bin", &big),
        ("d/r.bin", &data),
        ("d/r.bin.sig", &env.key.sign(b"other")),
    ]);
    let mut cat = catalog(
        2,
        vec![env.fixed("big", "d/x.bin"), env.signed("bad", "d/r.bin")],
    );
    assert_eq!(env.sync(&cat).state, JobState::Failed);

    // What a crash leaves behind: bookkeeping and an earlier attempt's set files.
    let staging = env.set_dir().join(".staging");
    let stage = std::fs::read_dir(&staging)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    assert!(stage.join("big/x.bin").is_file());
    for stray in [
        "SET.toml",
        "SHA256SUMS",
        "big/x.bin.part.json",
        "big/x.bin.part.json.tmp",
    ] {
        std::fs::write(stage.join(stray), b"stale").unwrap();
    }

    // 100 GB free above the reserve and an estimate 50 kB over it: the 100 KiB already
    // staged makes it fit.
    env.routes(&[("d/x.bin", &big), ("d/r.bin", &data), ("d/r.bin.sig", &sig)]);
    #[expect(clippy::cast_precision_loss, reason = "test arithmetic")]
    let estimate = (100 * GB + 50_000) as f64 / 1e9;
    cat.sets[0].estimate = estimate;
    let served = env.srv.served();
    let job = env.sync_with(&cat, (200 * GB, 1000 * GB));
    assert_eq!(job.state, JobState::Done, "{:?}", job.error);
    assert_eq!(env.status()["state"].as_str(), Some("ok"));
    assert!(
        env.srv.served() - served < big.len() as u64,
        "the staged file is not fetched again"
    );

    let versions = version_dirs(&env.set_dir());
    let dir = env.set_dir().join(&versions[0]);
    assert_eq!(
        files(&dir),
        [
            "SET.toml",
            "SHA256SUMS",
            "bad/r.bin",
            "bad/r.bin.sig",
            "big/x.bin"
        ]
    );
    let sums = std::fs::read_to_string(dir.join("SHA256SUMS")).unwrap();
    assert_eq!(sums.lines().count(), 4, "{sums}");
    for l in sums.lines() {
        let (h, rel) = l.split_once("  ").unwrap();
        assert_eq!(
            h,
            hex(&Sha256::digest(std::fs::read(dir.join(rel)).unwrap())),
            "{rel}"
        );
    }
}

#[cfg(unix)]
#[test]
fn a_symlink_on_the_drive_is_refused_and_nothing_behind_it_is_touched() {
    let env = Env::new();
    env.routes(&[("d/x.bin", b"payload")]);
    let cat = catalog(1, vec![env.fixed("src", "d/x.bin")]);
    let victim = env.paths.mnt.join("victim");
    std::fs::create_dir_all(victim.join("keep")).unwrap();
    std::fs::write(victim.join("keep/file"), b"mine").unwrap();
    std::fs::create_dir_all(env.set_dir()).unwrap();
    for link in [
        env.set_dir().join(".staging"),
        env.set_dir().parent().unwrap().join("other"),
    ] {
        std::os::unix::fs::symlink(&victim, &link).unwrap();
    }
    let job = env.sync(&cat);
    assert_eq!(job.state, JobState::Failed);
    assert!(job.error.unwrap().contains("not a plain directory"));
    assert_eq!(files(&victim), ["keep/file"]);

    // A link that replaces the set directory itself is refused the same way.
    std::fs::remove_file(env.set_dir().join(".staging")).unwrap();
    std::fs::remove_dir(env.set_dir()).unwrap();
    std::os::unix::fs::symlink(&victim, env.set_dir()).unwrap();
    assert_eq!(env.sync(&cat).state, JobState::Failed);
    assert_eq!(files(&victim), ["keep/file"]);
}

#[test]
fn list_measures_the_newest_version_per_variant() {
    let tmp = TempDir::new();
    let cat = Catalog::embedded().unwrap();
    let text = list_text(&cat, None, &status::Status::default()).unwrap();
    assert!(
        text.find("keys").unwrap() < text.find("extras").unwrap(),
        "{text}"
    );
    assert!(
        text.contains("netinst") && text.contains("measured -"),
        "{text}"
    );

    let v = Public::public_dir(tmp.path()).join("isos/2026-11-01");
    std::fs::create_dir_all(&v).unwrap();
    std::fs::write(v.join("SET.toml"), "").unwrap();
    let text = list_text(&cat, Some(tmp.path()), &status::Status::default()).unwrap();
    let isos = text
        .lines()
        .skip_while(|l| !l.starts_with("isos"))
        .collect::<Vec<_>>();
    assert!(isos[0].contains("newest 2026-11-01"), "{text}");
    assert!(isos[1].contains("measured 0"), "{text}");
}

#[test]
fn list_shows_the_models_added_in_settings() {
    let tmp = TempDir::new();
    let base = "owners = [\"a\"]\nprimary_uuid = \"0123-ABCD\"\n";
    let none = Config::parse(base).unwrap();
    let one = Config::parse(&format!("{base}models = [{{repo=\"org/m\"}}]\n")).unwrap();
    assert!(listed_models(&none, Some(tmp.path())).is_none());
    assert!(listed_models(&one, None).is_some());

    // Published models are listed and measured though the config has dropped them.
    let v = Public::public_dir(tmp.path()).join("user-models/2026-12-01");
    std::fs::create_dir_all(v.join("org__m")).unwrap();
    std::fs::write(v.join("org__m/a.gguf"), vec![0; 2_000_000]).unwrap();
    std::fs::write(v.join("SET.toml"), "[[source]]\nname = \"org__m\"\n").unwrap();
    let set = listed_models(&none, Some(tmp.path())).unwrap();
    let mut out = String::new();
    list_set(&mut out, &set, Some(tmp.path()), &status::Status::default());
    assert!(out.starts_with("user-models"), "{out}");
    assert!(out.contains("newest 2026-12-01"), "{out}");
    assert!(
        out.contains(&format!("measured {}", gb(2_000_000))),
        "{out}"
    );
}

pub(super) fn mirror(name: &str, kind: Kind, est: f64) -> Source {
    Source {
        name: name.into(),
        kind: Some(kind),
        url: "https://example.invalid/m".into(),
        est,
        ..Source::default()
    }
}

#[test]
fn enqueue_all_makes_a_set_job_and_a_mirror_job_per_in_place_source() {
    let env = Env::new();
    let drive: DriveId = "0123-ABCD".parse().unwrap();
    let mut cat = catalog(
        2,
        vec![
            env.fixed("src", "d/a.bin"),
            mirror("g", Kind::Git, 1.0),
            mirror("r", Kind::Repo, 1.0),
            Source {
                enabled: Some(false),
                todo: "later".into(),
                ..mirror("off", Kind::Git, 1.0)
            },
        ],
    );
    let queue = |cat: &Catalog, skip: &dyn Fn(&JobKind) -> bool| {
        let sets: Vec<&Set> = cat.sets.iter().collect();
        enqueue_all(&env.store, &sets, &drive, false, skip).unwrap()
    };
    let first = queue(&cat, &|_| false);
    let names: Vec<&str> = first.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(names, ["demo", "demo/g", "demo/r"]);
    assert_eq!(queue(&cat, &|_| false), first, "waiting jobs are reused");
    assert_eq!(env.store.jobs().unwrap().len(), 3);

    let paused = JobKind::Mirror {
        set: "demo".into(),
        source: "g".into(),
    };
    let rest = queue(&cat, &|k| *k == paused);
    assert_eq!(rest.len(), 2, "a paused mirror is skipped: {rest:?}");

    cat.sets[0].sources.remove(0);
    let names: Vec<String> = queue(&cat, &|_| false)
        .into_iter()
        .map(|(n, _)| n)
        .collect();
    assert_eq!(
        names,
        ["demo/g", "demo/r"],
        "repo-only sets get mirror jobs only"
    );
}

#[test]
fn the_set_budget_leaves_out_in_place_estimates() {
    let env = Env::new();
    env.routes(&[("d/a.bin", b"x")]);
    let mut cat = catalog(
        2,
        vec![env.fixed("src", "d/a.bin"), mirror("g", Kind::Git, 800.0)],
    );
    cat.sets[0].sources[0].est = 100.0;
    let job = env.sync_with(&cat, (900 * GB, 1000 * GB));
    assert_eq!(job.state, JobState::Done);
    assert_eq!(env.status()["state"].as_str(), Some("ok"));
    cat.sets[0].sources.remove(1);
    cat.sets[0].sources[0].est = 950.0;
    env.sync_with(&cat, (900 * GB, 1000 * GB));
    assert_eq!(env.status()["state"].as_str(), Some("skipped"));
}

#[test]
fn a_pruned_version_left_behind_does_not_count_as_staged() {
    let env = Env::new();
    env.routes(&[("d/a.bin", b"x")]);
    let mut cat = catalog(2, vec![env.fixed("src", "d/a.bin")]);
    // 50 kB over what is free above the reserve; the leftover holds 100 KiB.
    cat.sets[0].sources[0].est = 800.000_05;
    let space = (900 * GB, 1000 * GB);
    let left = env.set_dir().join(".staging/pruned-2026-01-01");
    std::fs::create_dir_all(left.join("src")).unwrap();
    std::fs::write(left.join("src/a.bin"), vec![0; 100 << 10]).unwrap();
    let mut out = Vec::new();
    env.with(&cat, space, |p| {
        p.dry_run(&cat.sets[0], Some(&env.paths.mnt), &mut out)
            .unwrap();
    });
    let out = String::from_utf8(out).unwrap();
    assert!(out.contains("   would skip: budget: "), "{out}");
    assert!(left.is_dir(), "a dry run deletes nothing");

    // A refused run still gives its room back, or the set could be refused for good.
    env.sync_with(&cat, space);
    assert_eq!(env.status()["state"].as_str(), Some("skipped"));
    assert!(!left.exists());
}

#[test]
fn an_orphan_mirror_job_is_canceled() {
    let env = Env::new();
    let drive: DriveId = "0123-ABCD".parse().unwrap();
    let cat = catalog(2, vec![mirror("g", Kind::Repo, 1.0)]);
    let ids = enqueue_all(&env.store, &[&cat.sets[0]], &drive, true, &|_| false).unwrap();
    env.work_queue(&catalog(2, Vec::new()));
    assert_eq!(env.store.job(&ids[0].1).unwrap().state, JobState::Canceled);
    let st = status::Status::read(&env.paths.status_file("public"));
    assert_eq!(
        st.sets[0]["detail"].as_str(),
        Some("source no longer in the catalog")
    );
}

#[test]
fn record_mirror_drops_stale_rows_and_the_index_never_links_a_url() {
    let env = Env::new();
    let dir = env.paths.mnt.join("preserver/public/demo");
    std::fs::create_dir_all(&dir).unwrap();
    let row = |name: &str, url: &str| index::Mirror {
        name: name.into(),
        kind: "git".into(),
        url: url.into(),
        bytes: 5,
        files: Some(2),
        generation: Some("g1".into()),
        ..index::Mirror::default()
    };
    index::record_mirror(&dir, &["old", "g"], row("old", "https://a")).unwrap();
    index::record_mirror(&dir, &["g"], row("g", "javascript:alert(1)<b>")).unwrap();
    let text = std::fs::read_to_string(dir.join("MIRRORS.toml")).unwrap();
    assert!(!text.contains("old"), "{text}");
    assert!(text.contains("gen = \"g1\""), "{text}");
    index::record_mirror(&dir, &["g"], row("g", "https://b")).unwrap();
    let text = std::fs::read_to_string(dir.join("MIRRORS.toml")).unwrap();
    assert_eq!(text.matches("[[mirror]]").count(), 1, "{text}");

    index::record_mirror(&dir, &["g"], row("g", "javascript:alert(1)<b>")).unwrap();
    let cat = catalog(2, vec![mirror("g", Kind::Git, 1.0)]);
    index::write(&cat, &env.paths.mnt.join("preserver")).unwrap();
    let html = std::fs::read_to_string(env.paths.mnt.join("preserver/INDEX.html")).unwrap();
    assert!(html.contains("javascript:alert(1)&lt;b&gt;"), "{html}");
    assert!(!html.contains("href=\"javascript"), "{html}");
    assert!(html.contains("href=\"public/demo/git/g.git/\""), "{html}");
    index::write(&catalog(2, Vec::new()), &env.paths.mnt.join("preserver")).unwrap();
    let html = std::fs::read_to_string(env.paths.mnt.join("preserver/INDEX.html")).unwrap();
    assert!(
        !html.contains("javascript"),
        "a source that left the catalog has no row"
    );
}

#[test]
fn the_fat_decision_table() {
    for (fstype, est, refused) in [
        ("vfat", 4_000_000_000, true),
        ("vfat", 3_999_999_999, false),
        ("msdos", 100 * GB, true),
        ("exfat", 100 * GB, false),
        ("ext4", 100 * GB, false),
        ("", 100 * GB, false),
    ] {
        assert_eq!(fat_refuses(fstype, est), refused, "{fstype} {est}");
    }
}

#[test]
fn a_dry_run_probes_a_git_url() {
    let env = Env::new();
    let probe = "info/refs?service=git-upload-pack";
    let smart = (
        200,
        "Content-Type: application/x-git-upload-pack-advertisement\r\n".to_string(),
    );
    env.srv.set(|b| {
        b.replies.insert(format!("smart/{probe}"), smart);
        b.redirects.insert(
            format!("moved/{probe}"),
            "https://elsewhere.example/r.git/info/refs?service=x".into(),
        );
        b.routes = Some(HashMap::from([(format!("dumb/{probe}"), b"x".to_vec())]));
    });
    let mut cat = catalog(2, Vec::new());
    cat.sets[0].sources = ["smart", "moved", "dumb", "missing"]
        .map(|n| Source {
            url: env.srv.url(n),
            ..mirror(n, Kind::Git, 0.1)
        })
        .into();
    let mut out = Vec::new();
    env.with(&cat, (50 * GB, 1000 * GB), |p| {
        p.dry_run(&cat.sets[0], None, &mut out).unwrap();
    });
    let out = String::from_utf8(out).unwrap();
    for (name, said) in [
        ("smart", "ok"),
        ("moved", "redirect to elsewhere.example"),
        ("dumb", "not smart http"),
        ("missing", "HTTP 404"),
    ] {
        let line = out
            .lines()
            .find(|l| l.contains(&format!(" {name} ")))
            .unwrap();
        assert!(line.ends_with(&format!("GB): {said}")), "{line}");
    }
}

#[cfg(unix)]
#[test]
fn a_mirror_job_publishes_a_git_repo() {
    use crate::git::testcgi::{self, Cgi};
    use crate::net::throttle::Throttle;
    use crate::testutil::git;

    let mut env = Env::new();
    env.dl = Downloader::new(testcgi::agent(), Arc::new(Throttle::new(0)), CHECKPOINT);
    let remote = TempDir::new();
    let src = remote.path().join("src");
    std::fs::create_dir(&src).unwrap();
    git(&src, &["init", "-q", "-b", "main"]);
    std::fs::write(src.join("a"), "one").unwrap();
    git(&src, &["add", "a"]);
    git(&src, &["commit", "-q", "-m", "one"]);
    let want = git(&src, &["rev-parse", "HEAD"]);
    let cgi = Cgi::start(remote.path(), None);
    let g = Source {
        url: cgi.url("src"),
        license: "MIT".into(),
        ..mirror("g", Kind::Git, 0.001)
    };
    let cat = catalog(2, vec![g]);

    let job = env.sync(&cat);
    assert_eq!(job.state, JobState::Done, "{:?}", job.error);
    let repo = env.set_dir().join("git/g.git");
    assert_eq!(
        git(&repo, &["rev-parse", "refs/heads/main"]).trim(),
        want.trim()
    );
    let st = status::Status::read(&env.paths.status_file("public"));
    let row = st.sets.iter().find(|s| s["name"] == "demo/g").unwrap();
    assert_eq!(row["state"].as_str(), Some("ok"));
    assert_eq!(row["version"].as_str(), Some(&want.trim()[..7]));
    let rows = std::fs::read_to_string(env.set_dir().join("MIRRORS.toml")).unwrap();
    assert!(
        rows.contains("name = \"g\"") && rows.contains(&cgi.url("src")),
        "{rows}"
    );
    assert!(env.paths.mnt.join("preserver/INDEX.html").is_file());

    let job = env.sync(&catalog(
        2,
        vec![Source {
            url: cgi.url("nowhere"),
            ..mirror("g", Kind::Git, 0.001)
        }],
    ));
    assert_eq!(job.state, JobState::Failed);
    let st = status::Status::read(&env.paths.status_file("public"));
    let row = st.sets.iter().find(|s| s["name"] == "demo/g").unwrap();
    assert_eq!(row["state"].as_str(), Some("failed"));
}

const REL: &str = "dists/s/Release";
const LIST: &str = "dists/s/list";
const EXTRA: &str = "dists/s/extra";

/// A synthetic upstream. The Release is the anchor and names `list` and `extra` by hash and
/// size; `list` names the payload; the walk reads `list` only.
fn synth_anchor(ctx: &Ctx<'_>, src: &Source) -> Result<Anchor> {
    use crate::mirror::{Check, Entry, Meta};
    let doc = ctx
        .dl
        .get(&mirror::generation::url_of(&src.url, REL), 4096)?;
    let mut meta = Vec::new();
    for l in std::str::from_utf8(&doc)?.lines() {
        let f: Vec<&str> = l.split(' ').collect();
        let [name, h, size] = f[..] else {
            bail!("bad release line")
        };
        let check: Check = format!("sha256:{h}").parse().map_err(anyhow::Error::msg)?;
        meta.push(Meta {
            entry: Entry {
                path: format!("dists/s/{name}"),
                size: size.parse()?,
                check,
            },
            from: None,
        });
    }
    Ok(Anchor {
        docs: vec![(REL.into(), doc)],
        meta,
        swaps: vec!["dists/s".into()],
        ts: Vec::new(),
    })
}

fn synth_walk(
    _: &Source,
    _: &Anchor,
    meta: &Path,
    emit: &mut dyn FnMut(mirror::generation::Walked),
) -> Result<()> {
    use crate::mirror::{Entry, rel_path};
    for l in std::fs::read_to_string(rel_path(meta, LIST))?.lines() {
        let f: Vec<&str> = l.split(' ').collect();
        let [h, size, path] = f[..] else {
            bail!("bad list line")
        };
        emit(mirror::generation::Walked::File(Entry {
            path: path.into(),
            size: size.parse()?,
            check: format!("sha256:{h}").parse().map_err(anyhow::Error::msg)?,
        }));
    }
    Ok(())
}

fn synth_walk_meta<'a>(_: &Source, a: &'a Anchor) -> Vec<&'a mirror::Entry> {
    a.meta
        .iter()
        .map(|m| &m.entry)
        .filter(|e| e.path == LIST)
        .collect()
}

const SYNTH: Walkers = Walkers {
    anchor: synth_anchor,
    walk: synth_walk,
    walk_meta: synth_walk_meta,
};

fn sha_hex(b: &[u8]) -> String {
    hex(&Sha256::digest(b))
}

/// Serves a repo under `repo/` with the given payload, and returns its source.
fn publish_repo(env: &Env, payload: &[(&str, &[u8])]) -> Source {
    let mut list = String::new();
    for (p, b) in payload {
        let _ = writeln!(list, "{} {} {p}", sha_hex(b), b.len());
    }
    let extra = b"not read by the walk".to_vec();
    let release = format!(
        "list {} {}\nextra {} {}\n",
        sha_hex(list.as_bytes()),
        list.len(),
        sha_hex(&extra),
        extra.len()
    );
    let mut routes = vec![
        (format!("repo/{REL}"), release.into_bytes()),
        (format!("repo/{LIST}"), list.into_bytes()),
        (format!("repo/{EXTRA}"), extra),
    ];
    routes.extend(
        payload
            .iter()
            .map(|(p, b)| (format!("repo/{p}"), b.to_vec())),
    );
    env.srv
        .set(|b| b.routes = Some(routes.into_iter().collect()));
    Source {
        name: "r".into(),
        kind: Some(Kind::Repo),
        format: Some(crate::catalog::RepoFormat::Alpine),
        url: env.srv.url("repo"),
        license: "MIT".into(),
        est: 0.001,
        ..Source::default()
    }
}

fn paths_hit(env: &Env) -> Vec<String> {
    env.srv.hits().into_iter().map(|h| h.path).collect()
}

fn mirror_row(env: &Env, name: &str) -> Option<serde_json::Value> {
    let st = status::Status::read(&env.paths.status_file("public"));
    st.sets.into_iter().find(|s| s["name"] == name)
}

#[test]
fn a_synthetic_repo_mirror_runs_end_to_end() {
    let mut env = Env::new();
    env.walkers = SYNTH;
    let src = publish_repo(&env, &[("pool/a", b"aaa"), ("pool/b/c", b"bc")]);
    let cat = catalog(2, vec![src]);

    let job = env.sync(&cat);
    assert_eq!(job.state, JobState::Done, "{:?}", job.error);
    let tree = env.set_dir().join("r");
    assert_eq!(std::fs::read(tree.join("pool/b/c")).unwrap(), b"bc");
    assert!(tree.join(REL).is_file() && tree.join(LIST).is_file() && tree.join(EXTRA).is_file());
    let head = read_header(&live_path(&tree)).unwrap().unwrap();
    assert_eq!((head.files, head.bytes), (2, 5));
    let row = mirror_row(&env, "demo/r").unwrap();
    assert_eq!(row["state"].as_str(), Some("ok"));
    assert_eq!(row["version"].as_str(), Some(&head.generation[..16]));
    let rows = std::fs::read_to_string(env.set_dir().join("MIRRORS.toml")).unwrap();
    assert!(
        rows.contains("kind = \"repo\"") && rows.contains("files = 2"),
        "{rows}"
    );
    let html = std::fs::read_to_string(env.paths.mnt.join("preserver/INDEX.html")).unwrap();
    assert!(html.contains("href=\"public/demo/r/\""), "{html}");

    env.srv.clear_log();
    let job = env.sync(&cat);
    assert_eq!(job.state, JobState::Done, "{:?}", job.error);
    assert_eq!(paths_hit(&env), ["repo/dists/s/Release"]);
}

/// Windows renames and removes no directory a verify run has a file open in.
#[test]
fn a_mirror_run_changes_its_tree_only_once_nobody_reads_it() {
    let mut env = Env::new();
    env.walkers = SYNTH;
    let cat = catalog(2, vec![publish_repo(&env, &[("pool/old/a", b"aaa")])]);
    assert_eq!(env.sync(&cat).state, JobState::Done);
    let cat = catalog(2, vec![publish_repo(&env, &[("pool/new/a", b"aab")])]);
    let tree = env.set_dir().join("r/pool");
    // New files are placed before; nothing goes until the commit.
    let there = || tree.join("old/a").exists();
    let (job, asked) = crate::gate::beside_a_reader(&env.paths, there, || env.sync(&cat));
    assert_eq!(job.state, JobState::Done, "{:?}", job.error);
    assert!(asked);
    assert!(tree.join("new/a").exists() && !tree.join("old").exists());
}

/// Stopped before the swap, a run leaves the tree as it was and all it fetched; stopped before it
/// finishes the swap of a killed one, the journal.
#[test]
fn a_mirror_run_waiting_for_a_reader_still_stops() {
    for pause in [true, false] {
        let mut env = Env::new();
        env.walkers = SYNTH;
        let old: [(&str, &[u8]); 2] = [("pool/a", b"old"), ("pool/gone", b"x")];
        let cat = catalog(2, vec![publish_repo(&env, &old)]);
        assert_eq!(env.sync(&cat).state, JobState::Done);
        let new: [(&str, &[u8]); 2] = [("pool/a", b"new!"), ("pool/z", b"z")];
        let cat = catalog(2, vec![publish_repo(&env, &new)]);
        let tree = env.set_dir().join("r");
        let journal = tree.join(".preserver/swap.json");
        let read = |rel: &str| std::fs::read(tree.join(rel)).unwrap();
        let stopped = |env: &Env| {
            let _stuck = Gate::new(&env.paths).enter(&|| false).unwrap();
            let ask = || halt(&env.store, pause);
            let (job, asked) = crate::gate::beside_a_reader(&env.paths, ask, || env.sync(&cat));
            assert_eq!((job.state, asked), (halted(pause), true));
            job.error
        };

        assert_eq!(stopped(&env), None);
        assert!(!journal.exists());
        assert_eq!(
            (read("pool/a"), read("pool/gone")),
            (b"old".into(), b"x".into())
        );

        env.srv.clear_log();
        mirror::generation::crash::arm(&tree, 3);
        assert_eq!(env.sync(&cat).state, JobState::Failed);
        assert_eq!(paths_hit(&env), ["repo/dists/s/Release"]);
        assert!(journal.exists());
        stopped(&env);
        assert!(journal.exists());

        let job = env.sync(&cat);
        assert_eq!((job.state, job.error), (JobState::Done, None));
        assert!(!journal.exists() && !tree.join("pool/gone").exists());
        assert_eq!(
            (read("pool/a"), read("pool/z")),
            (b"new!".into(), b"z".into())
        );
    }
}

#[test]
fn a_failed_repo_mirror_is_recorded_and_drops_its_generation() {
    let mut env = Env::new();
    env.walkers = SYNTH;
    let src = publish_repo(&env, &[("pool/a", b"aaa")]);
    env.srv.set(|b| {
        b.routes
            .as_mut()
            .unwrap()
            .insert("repo/pool/a".into(), b"evil".to_vec());
    });
    let cat = catalog(2, vec![src]);
    let job = env.sync(&cat);
    assert_eq!(job.state, JobState::Failed);
    assert_eq!(
        mirror_row(&env, "demo/r").unwrap()["state"].as_str(),
        Some("failed")
    );
    assert!(!env.set_dir().join("r").join(REL).exists());
    env.with(&cat, (GB, GB), |p| assert!(p.gens().is_empty()));
}

#[test]
fn the_dry_run_fetches_only_what_the_walk_reads() {
    let mut env = Env::new();
    env.walkers = SYNTH;
    let src = publish_repo(&env, &[("pool/a", b"aaa"), ("pool/b/c", b"bc")]);
    let cat = catalog(2, vec![src]);
    std::fs::create_dir_all(&env.paths.mnt).unwrap();
    let mut out = Vec::new();
    env.with(&cat, (900 * GB, 1000 * GB), |p| {
        p.dry_run(&cat.sets[0], Some(&env.paths.mnt), &mut out)
            .unwrap();
    });
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("2 files, 5 bytes"), "{text}");
    assert_eq!(
        paths_hit(&env),
        ["repo/dists/s/Release", "repo/dists/s/list"]
    );
    assert_eq!(files(&env.paths.mnt), Vec::<String>::new());
    assert_eq!(
        files(&env.paths.mirrors.with_file_name("repo-meta")),
        Vec::<String>::new()
    );
}

fn row_of(text: &str, n: &str) -> String {
    text.lines()
        .find(|l| l.trim_start().starts_with(n))
        .unwrap()
        .to_string()
}

#[test]
fn list_shows_repo_and_git_rows() {
    use crate::mirror::generation::{Header, write_tsv};
    let tmp = TempDir::new();
    let cat = catalog(
        2,
        vec![mirror("r", Kind::Repo, 1.0), mirror("g", Kind::Git, 1.0)],
    );
    let dir = Public::public_dir(tmp.path()).join("demo");
    let tree = dir.join("r");
    std::fs::create_dir_all(live_path(&tree).parent().unwrap()).unwrap();
    write_tsv(
        &live_path(&tree),
        Some(&Header {
            generation: "ab".repeat(32),
            files: 3,
            bytes: 3_000_000_000,
            at: Timestamp::now(),
            anchor_ts: Vec::new(),
        }),
        &[],
    )
    .unwrap();
    index::record_mirror(
        &dir,
        &["r", "g"],
        index::Mirror {
            name: "g".into(),
            kind: "git".into(),
            bytes: 2_000_000_000,
            ..index::Mirror::default()
        },
    )
    .unwrap();
    let mut st = status::Status::default();
    st.sets
        .push(serde_json::json!({"name": "demo/r", "state": "ok", "version": "abababababababab"}));
    st.sets
        .push(serde_json::json!({"name": "demo/g", "state": "ok", "version": "1234567"}));
    let text = list_text(&cat, Some(tmp.path()), &st).unwrap();
    assert!(
        row_of(&text, "r ").contains("mirror ok  gen abababababababab  3.00 GB"),
        "{text}"
    );
    assert!(
        row_of(&text, "g ").contains("mirror ok  gen 1234567  2.00 GB"),
        "{text}"
    );
    let text = list_text(&cat, None, &status::Status::default()).unwrap();
    assert!(row_of(&text, "r ").contains("mirror -  gen -  -"), "{text}");
}

#[test]
fn resolve_cached_across_replans() {
    let env = Env::new();
    env.routes(&[
        ("d/", br#"<a href="v1/">v1</a>"#),
        ("d/v1/", br#"<a href="f-1.tar.gz">f</a>"#),
    ]);
    let mut src = env.fixed("src", "d/");
    src.resolve = Some(Resolve::Listing);
    src.urls = Vec::new();
    src.url = env.srv.url("d/");
    src.dirs = r"^v\d+/$".into();
    src.pattern = r"^f-([\d.]+)\.tar\.gz$".into();
    let cat = catalog(2, vec![src]);
    env.with(&cat, (900 * GB, 1000 * GB), |p| {
        let dir = env.set_dir();
        let first = p.resolve_set("job", &cat.sets[0], &dir, &never).unwrap();
        let listings = env.srv.hits().len();
        assert_eq!(listings, 2);
        let again = p.resolve_set("job", &cat.sets[0], &dir, &never).unwrap();
        assert_eq!(env.srv.hits().len(), listings, "a re-plan lists nothing");
        assert_eq!(first[0].1, again[0].1);
        p.resolve_set("other", &cat.sets[0], &dir, &never).unwrap();
        assert_eq!(env.srv.hits().len(), 2 * listings, "the cache is per job");
    });
}

#[test]
fn resolve_cache_survives_a_stop_and_ends_with_the_job() {
    let env = Env::new();
    env.routes(&[
        ("d/", br#"<a href="v1/">v1</a>"#),
        ("d/v1/", br#"<a href="f-1.tar.gz">f</a>"#),
    ]);
    let mut src = env.fixed("src", "d/");
    src.resolve = Some(Resolve::Listing);
    src.urls = Vec::new();
    src.url = env.srv.url("d/");
    src.dirs = r"^v\d+/$".into();
    src.pattern = r"^f-([\d.]+)\.tar\.gz$".into();
    let cat = catalog(2, vec![src]);
    let drive: DriveId = "0123-ABCD".parse().unwrap();
    let ids = enqueue_all(&env.store, &[&cat.sets[0]], &drive, true, &|_| false).unwrap();
    let mut job = env.store.job(&ids[0].1).unwrap();
    let dir = env.set_dir();
    env.with(&cat, (900 * GB, 1000 * GB), |p| {
        p.resolve_set(&job.id, &cat.sets[0], &dir, &never).unwrap();
        let listings = env.srv.hits().len();
        for state in [
            JobState::Paused,
            JobState::Queued,
            JobState::Blocked(crate::queue::BlockReason::DriveAbsent),
        ] {
            job.state = state;
            p.settle(&mut job, &env.paths.mnt, &[]);
            p.resolve_set(&job.id, &cat.sets[0], &dir, &never).unwrap();
            assert_eq!(
                env.srv.hits().len(),
                listings,
                "{state:?} keeps the listing"
            );
        }
        job.state = JobState::Canceled;
        p.settle(&mut job, &env.paths.mnt, &[]);
        p.resolve_set(&job.id, &cat.sets[0], &dir, &never).unwrap();
        assert_eq!(
            env.srv.hits().len(),
            2 * listings,
            "a finished job starts over"
        );
    });
}

#[test]
fn limit_follows_config_edits() {
    let tmp = TempDir::new();
    let cfg = tmp.path().join("config.toml");
    let head = "owners = [\"a\"]\nprimary_uuid = \"0123abcd-2d54\"\n";
    let limit = Limit {
        dir: tmp.path(),
        throttle: Arc::new(Throttle::from_mbit(80)),
        seen: Mutex::default(),
    };
    // Whole-day windows, so the answer does not depend on the time of day.
    for (text, want) in [
        ("bandwidth_mbit = 8\n".to_string(), 1e6),
        (
            "bandwidth_windows = [{from=\"00:00\",to=\"00:00\",mbit=16}]\n".to_string(),
            2e6,
        ),
        ("bandwidth_mbit = [broken\n".to_string(), 2e6),
        ("bandwidth_mbit = 0\n".to_string(), 0.0),
    ] {
        std::fs::write(&cfg, format!("{head}{text}")).unwrap();
        limit.refresh();
        assert_eq!(limit.throttle.bytes_per_sec(), want, "{text}");
    }
}

/// A visible version `<set>/2026-01-01` holding `files`, listed in its SHA256SUMS under their
/// own hashes, plus `extra` sums lines.
fn visible(set_dir: &Path, files: &[(&str, &[u8])], extra: &str) -> PathBuf {
    let vd = set_dir.join("2026-01-01");
    let mut sums = String::new();
    for (rel, data) in files {
        let p = vd.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, data).unwrap();
        let _ = writeln!(sums, "{}  {rel}", hex(&Sha256::digest(data)));
    }
    std::fs::create_dir_all(&vd).unwrap();
    std::fs::write(vd.join("SET.toml"), b"set = \"x\"\n").unwrap();
    std::fs::write(vd.join("SHA256SUMS"), sums + extra).unwrap();
    vd
}

fn hash_item(name: &str, data: &[u8]) -> Item {
    Item {
        name: name.into(),
        url: format!("https://e.example/{name}"),
        version: "1".into(),
        sha256: hex(&Sha256::digest(data)),
        size: Some(data.len() as u64),
        ..Item::default()
    }
}

fn prepared(set: &Set, dir: &Path, src: &Source, items: Vec<Item>) -> Vec<Fetch> {
    match versioned::prepare(set, dir, &[(src, items)], u64::MAX).unwrap() {
        Prepared::Staged(_, fetches) => fetches,
        Prepared::Unchanged(v) => panic!("unchanged {v}"),
    }
}

fn fetch_of<'a>(fetches: &'a [Fetch], name: &str) -> &'a Fetch {
    fetches
        .iter()
        .find(|f| f.dest.file_name().unwrap() == name)
        .unwrap()
}

#[test]
fn prepare_finds_reuse_candidates_in_order() {
    let tmp = TempDir::new();
    let public = tmp.path().join("public");
    let dir = public.join("demo");
    let (a, b) = (&b"aaa"[..], &b"bbb"[..]);
    let (upward, linked, dotted) = (&b"ccc"[..], &b"ddd"[..], &b"eee"[..]);
    let own = visible(&dir, &[("s/a.bin", a)], "");
    // `../x`, a dot directory and a link: each names an existing file with the right hash.
    std::fs::write(public.join("x"), upward).unwrap();
    std::fs::create_dir_all(dir.join(".staging/zz/s")).unwrap();
    std::fs::write(dir.join(".staging/zz/s/e.bin"), dotted).unwrap();
    let extra = format!(
        "{}  ../../x\n{}  lnk/d.bin\n{}  .staging/zz/s/e.bin\n",
        hex(&Sha256::digest(upward)),
        hex(&Sha256::digest(linked)),
        hex(&Sha256::digest(dotted)),
    );
    let other = visible(
        &public.join("other"),
        &[("t/a.bin", a), ("t/b.bin", b)],
        &extra,
    );
    std::fs::create_dir_all(tmp.path().join("elsewhere")).unwrap();
    std::fs::write(tmp.path().join("elsewhere/d.bin"), linked).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(tmp.path().join("elsewhere"), other.join("lnk")).unwrap();

    let cat = catalog(1, Vec::new());
    let src = Source {
        name: "s".into(),
        ..Source::default()
    };
    let mut up = hash_item("a2.bin", a);
    up.sha256 = up.sha256.to_ascii_uppercase();
    up.sig_url = Some("https://e.example/a2.bin.sig".into());
    let bare = Item {
        sha256: String::new(),
        ..hash_item("f.bin", a)
    };
    let items = vec![
        up,
        hash_item("b.bin", b),
        hash_item("c.bin", upward),
        hash_item("d.bin", linked),
        hash_item("e.bin", dotted),
        bare,
    ];
    let fetches = prepared(&cat.sets[0], &dir, &src, items);
    let cases = [
        ("a2.bin", Some(own.join("s/a.bin"))),
        ("b.bin", Some(other.join("t/b.bin"))),
        ("c.bin", None),
        ("d.bin", None),
        ("e.bin", None),
        ("f.bin", None),
    ];
    for (name, want) in cases {
        assert_eq!(
            fetch_of(&fetches, name).reuse,
            Vec::from_iter(want),
            "{name}"
        );
    }
    assert!(
        fetches
            .iter()
            .any(|f| f.url == "https://e.example/a2.bin.sig" && f.reuse.is_empty()),
        "a reused file still fetches its signature"
    );
}

#[test]
fn a_version_missing_a_file_of_its_plan_is_not_unchanged() {
    let tmp = TempDir::new();
    let dir = tmp.path().join("public/demo");
    let vd = visible(&dir, &[("s/a.bin", b"aaa")], "");
    let src = Source {
        name: "s".into(),
        ..Source::default()
    };
    let items = vec![hash_item("a.bin", b"aaa")];
    let by = [(&src, items.clone())];
    let sf = versioned::SetFile {
        set: "demo".into(),
        version: "2026-01-01".into(),
        plan: versioned::plan_hash(&by),
        entries: vec![versioned::PlanEntry {
            source: "s".into(),
            name: "a.bin".into(),
            ..versioned::PlanEntry::default()
        }],
        ..versioned::SetFile::default()
    };
    std::fs::write(vd.join("SET.toml"), toml::to_string(&sf).unwrap()).unwrap();
    let cat = catalog(1, Vec::new());
    let prepare = || versioned::prepare(&cat.sets[0], &dir, &by, u64::MAX).unwrap();
    assert!(matches!(prepare(), Prepared::Unchanged(_)));
    // The kit deleted an input that stopped matching its sums: the same plan fetches it again.
    std::fs::remove_file(vd.join("s/a.bin")).unwrap();
    let fetches = prepared(&cat.sets[0], &dir, &src, items);
    assert_eq!(fetch_of(&fetches, "a.bin").url, "https://e.example/a.bin");
}

#[test]
fn a_version_missing_a_side_file_fetches_it_and_verifies_its_file_again() {
    let tmp = TempDir::new();
    let dir = tmp.path().join("public/demo");
    let vd = visible(
        &dir,
        &[("s/a.bin", b"aaa"), ("s/a.bin.proof", b"proof")],
        "",
    );
    let src = Source {
        name: "s".into(),
        ..Source::default()
    };
    let mut it = hash_item("a.bin", b"aaa");
    it.sig_url = Some("https://e.example/a.bin.proof".into());
    let items = vec![it.clone()];
    let by = [(&src, items.clone())];
    let sf = versioned::SetFile {
        set: "demo".into(),
        version: "2026-01-01".into(),
        plan: versioned::plan_hash(&by),
        entries: vec![versioned::PlanEntry {
            source: "s".into(),
            name: "a.bin".into(),
            url: it.url.clone(),
            version: it.version.clone(),
            sha256: it.sha256.clone(),
            verify: "hash+sigsum".into(),
        }],
        ..versioned::SetFile::default()
    };
    std::fs::write(vd.join("SET.toml"), toml::to_string(&sf).unwrap()).unwrap();
    let cat = catalog(1, Vec::new());
    let prepare = || versioned::prepare(&cat.sets[0], &dir, &by, u64::MAX).unwrap();
    assert!(matches!(prepare(), Prepared::Unchanged(_)));
    // The kit deleted a `.proof` that stopped matching the version's SHA256SUMS.
    std::fs::remove_file(vd.join("s/a.bin.proof")).unwrap();
    let Prepared::Staged(_, fetches) = prepare() else {
        panic!("a version without its side file is not unchanged");
    };
    assert_eq!(
        fetch_of(&fetches, "a.bin.proof").url,
        "https://e.example/a.bin.proof"
    );
    // A fetch, not a carry, so publish verifies it with the fresh proof; the version still
    // has its bytes by hash.
    let main = fetch_of(&fetches, "a.bin");
    assert_eq!(main.reuse, [vd.join("s/a.bin")]);
}

/// A part and a sidecar in an old stage; an empty `expect` writes a sidecar without the field.
fn old_partial(stage: &Path, rel: &str, expect: &str, offset: u64) {
    let part = stage.join(format!("{rel}.part"));
    std::fs::create_dir_all(part.parent().unwrap()).unwrap();
    std::fs::write(&part, [7u8; 256]).unwrap();
    let mut json = serde_json::json!({
        "v": 1, "url": "https://old.example/x", "validator": {"etag": "\"v1\""},
        "offset": offset, "total": 1000, "sha256": [0, 0, 0, 0, 0, 0, 0, 0], "sha512": null,
    });
    if !expect.is_empty() {
        json["expect"] = expect.into();
    }
    std::fs::write(stage.join(format!("{rel}.part.json")), json.to_string()).unwrap();
}

#[test]
fn prepare_moves_a_matching_partial_out_of_an_old_stage() {
    let tmp = TempDir::new();
    let dir = tmp.path().join("public/demo");
    let old = dir.join(".staging/aaaaaaaaaaaaaaaa");
    let (a, b) = (&b"payload a"[..], &b"payload b"[..]);
    let tag = |d: &[u8]| format!("sha256:{}", hex(&Sha256::digest(d)));
    old_partial(&old, "s/a.bin", &tag(a), 128);
    old_partial(&old, "s/b.bin", "", 128);
    let cat = catalog(1, Vec::new());
    let src = Source {
        name: "s".into(),
        ..Source::default()
    };
    let items = vec![hash_item("a-2.bin", a), hash_item("b-2.bin", b)];
    let fetches = prepared(&cat.sets[0], &dir, &src, items);
    let fa = fetch_of(&fetches, "a-2.bin");
    assert_eq!(std::fs::read(fa.part()).unwrap(), [7u8; 256]);
    assert!(fa.sidecar().is_file());
    assert!(!fetch_of(&fetches, "b-2.bin").part().exists());
    assert!(!old.exists(), "the old stage is deleted");

    // With a visible file to reuse, the partial stays behind and goes with its stage.
    let tmp = TempDir::new();
    let dir = tmp.path().join("public/demo");
    let old = dir.join(".staging/aaaaaaaaaaaaaaaa");
    old_partial(&old, "s/a.bin", &tag(a), 128);
    let vd = visible(&dir, &[("s/a.bin", a)], "");
    let fetches = prepared(&cat.sets[0], &dir, &src, vec![hash_item("a-2.bin", a)]);
    let fa = fetch_of(&fetches, "a-2.bin");
    assert_eq!(fa.reuse, [vd.join("s/a.bin")]);
    assert!(!fa.part().exists() && !old.exists());

    // Two old stages with the same file: the one with more bytes checkpointed moves,
    // whichever stage `read_dir` lists first.
    for (first, second) in [(200, 64), (64, 200)] {
        let tmp = TempDir::new();
        let dir = tmp.path().join("public/demo");
        old_partial(
            &dir.join(".staging/aaaaaaaaaaaaaaaa"),
            "s/a.bin",
            &tag(a),
            first,
        );
        old_partial(
            &dir.join(".staging/bbbbbbbbbbbbbbbb"),
            "s/a.bin",
            &tag(a),
            second,
        );
        let fetches = prepared(&cat.sets[0], &dir, &src, vec![hash_item("a-2.bin", a)]);
        let side: serde_json::Value = serde_json::from_slice(
            &std::fs::read(fetch_of(&fetches, "a-2.bin").sidecar()).unwrap(),
        )
        .unwrap();
        assert_eq!(side["offset"], 200, "offsets {first}, {second}");
    }
}

impl Env {
    /// An Alpine-style index source: one iso with a published sha256 and size.
    fn indexed(&self) -> Source {
        Source {
            name: "src".into(),
            kind: Some(Kind::Http),
            resolve: Some(Resolve::YamlLite),
            url: self.srv.url("rel/latest.yaml"),
            assets: vec!["std".into()],
            license: "MIT".into(),
            ..Source::default()
        }
    }

    /// Serves the index for `iso` at `version` and the iso itself.
    fn serve_iso(&self, iso: &str, version: &str, data: &[u8]) {
        let yaml = format!(
            "-\n  flavor: std\n  iso: {iso}\n  version: {version}\n  sha256: {}\n  size: {}\n",
            hex(&Sha256::digest(data)),
            data.len()
        );
        self.routes(&[
            ("rel/latest.yaml", yaml.as_bytes()),
            (&format!("rel/{iso}"), data),
        ]);
    }

    fn iso_hits(&self) -> usize {
        self.srv
            .hits()
            .iter()
            .filter(|h| h.path.rsplit('.').next() == Some("iso"))
            .count()
    }
}

#[test]
fn a_version_bump_with_the_same_hash_is_linked_not_downloaded() {
    let t = Env::new();
    let data = crate::net::testserver::body(200 << 10, 21);
    let cat = catalog(2, vec![t.indexed()]);
    t.serve_iso("a-1.iso", "1", &data);
    assert_eq!(t.sync(&cat).state, JobState::Done);
    t.srv.clear_log();

    t.serve_iso("a-2.iso", "2", &data);
    let job = t.sync(&cat);
    assert_eq!(job.state, JobState::Done, "{:?}", job.error);
    assert_eq!(t.iso_hits(), 0);
    let versions = version_dirs(&t.set_dir());
    assert_eq!(versions.len(), 2, "{versions:?}");
    let new = t.set_dir().join(&versions[0]);
    assert_eq!(std::fs::read(new.join("src/a-2.iso")).unwrap(), data);
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let old = t.set_dir().join(&versions[1]);
        let ino = |p: PathBuf| std::fs::metadata(p).unwrap().ino();
        assert_eq!(ino(new.join("src/a-2.iso")), ino(old.join("src/a-1.iso")));
    }
    let sf = read_set_file(&new.join("SET.toml"));
    assert_eq!(sf.entries.len(), 1);
    assert_eq!(sf.entries[0].verify, "hash");
    let sums = std::fs::read_to_string(new.join("SHA256SUMS")).unwrap();
    assert!(sums.contains(&format!("{}  src/a-2.iso\n", hex(&Sha256::digest(&data)))));
}

#[test]
fn a_file_another_set_holds_is_reused() {
    let t = Env::new();
    let data = crate::net::testserver::body(100 << 10, 22);
    let held = visible(
        &t.set_dir().parent().unwrap().join("other"),
        &[("x/a.iso", &data)],
        "",
    );
    let cat = catalog(1, vec![t.indexed()]);
    t.serve_iso("a-1.iso", "1", &data);
    let job = t.sync(&cat);
    assert_eq!(job.state, JobState::Done, "{:?}", job.error);
    assert_eq!(t.iso_hits(), 0);
    let new = t.set_dir().join(&version_dirs(&t.set_dir())[0]);
    assert_eq!(std::fs::read(new.join("src/a-1.iso")).unwrap(), data);
    assert_eq!(std::fs::read(held.join("x/a.iso")).unwrap(), data);
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let ino = |p: PathBuf| std::fs::metadata(p).unwrap().ino();
        assert_eq!(ino(new.join("src/a-1.iso")), ino(held.join("x/a.iso")));
    }
    assert_eq!(
        read_set_file(&new.join("SET.toml")).entries[0].verify,
        "hash"
    );
}

#[test]
fn a_tampered_reuse_source_is_downloaded_instead() {
    let t = Env::new();
    let data = crate::net::testserver::body(100 << 10, 23);
    let cat = catalog(2, vec![t.indexed()]);
    t.serve_iso("a-1.iso", "1", &data);
    assert_eq!(t.sync(&cat).state, JobState::Done);
    let v1 = t.set_dir().join(&version_dirs(&t.set_dir())[0]);
    std::fs::write(v1.join("src/a-1.iso"), vec![0u8; data.len()]).unwrap();
    t.srv.clear_log();

    t.serve_iso("a-2.iso", "2", &data);
    let job = t.sync(&cat);
    assert_eq!(job.state, JobState::Done, "{:?}", job.error);
    assert_eq!(t.iso_hits(), 1);
    let new = t.set_dir().join(&version_dirs(&t.set_dir())[0]);
    assert_eq!(std::fs::read(new.join("src/a-2.iso")).unwrap(), data);
}

#[test]
fn a_fetched_file_brings_fresh_side_files() {
    let tmp = TempDir::new();
    let dir = tmp.path().join("public/demo");
    std::fs::create_dir_all(&dir).unwrap();
    let src = Source {
        name: "src".into(),
        ..Source::default()
    };
    let set = catalog(2, vec![src.clone()]).sets.remove(0);
    let item = |name: &str| Item {
        sig_url: Some(format!("https://e.example/{name}.sig")),
        sums_url: Some("https://e.example/SUMS".into()),
        ..hash_item(name, name.as_bytes())
    };
    let items = vec![item("a"), item("b")];
    let first = prepared(&set, &dir, &src, items.clone());
    let names = |fs: &[Fetch]| -> Vec<String> {
        let mut n: Vec<String> = fs
            .iter()
            .map(|f| f.dest.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        n.sort();
        n
    };
    assert_eq!(names(&first), ["SUMS", "a", "a.sig", "b", "b.sig"]);

    // A stale signature in the stage goes when its file is fetched again.
    let sig = fetch_of(&first, "a.sig").dest.clone();
    std::fs::write(&sig, b"stale").unwrap();
    let again = prepared(&set, &dir, &src, items.clone());
    assert_eq!(names(&again), ["SUMS", "a", "a.sig", "b", "b.sig"]);
    assert!(!sig.exists());

    // With its file present, the signature stays and is not fetched.
    std::fs::write(&fetch_of(&first, "a").dest, b"a").unwrap();
    std::fs::write(&sig, b"kept").unwrap();
    let third = prepared(&set, &dir, &src, items);
    assert_eq!(names(&third), ["SUMS", "b", "b.sig"]);
    assert_eq!(std::fs::read(&sig).unwrap(), b"kept");
}

/// Full GETs of `path`, not the one-byte probes.
fn full_gets(env: &Env, path: &str) -> usize {
    env.srv
        .hits()
        .iter()
        .filter(|h| h.path == path && h.method == "GET" && h.range.as_deref() != Some("bytes=0-0"))
        .count()
}

fn ledger(env: &Env) -> String {
    std::fs::read_to_string(env.set_dir().join(".preserver/bad.json")).unwrap_or_default()
}

#[test]
fn a_bad_signature_is_not_downloaded_again_until_upstream_changes() {
    let env = Env::new();
    let data = b"the real release\n".to_vec();
    let sig = env.key.sign(&data);
    let wrong = env.key.sign(b"something else");
    env.routes(&[("d/a.bin", &data), ("d/a.bin.sig", &wrong)]);
    let cat = catalog(2, vec![env.signed("src", "d/a.bin")]);

    let job = env.sync(&cat);
    assert_eq!(job.state, JobState::Failed);
    assert!(job.error.unwrap().contains("bad signature"));
    let parsed: serde_json::Value = serde_json::from_str(&ledger(&env)).unwrap();
    let e = &parsed["entries"][0];
    assert_eq!(e["urls"][0].as_str(), Some(&env.srv.url("d/a.bin")[..]));
    assert_eq!(e["urls"][1].as_str(), Some(&env.srv.url("d/a.bin.sig")[..]));
    assert_eq!(e["seen"].as_array().unwrap().len(), 2);

    env.srv.clear_log();
    let job = env.sync(&cat);
    assert_eq!((job.state, job.known_bad), (JobState::Failed, true));
    assert_eq!(full_gets(&env, "d/a.bin"), 0, "{:?}", env.srv.hits());
    assert!(env.status()["detail"].as_str().unwrap().contains("skipped"));

    // A recheck downloads it although upstream is unchanged.
    env.store
        .edit_control(Some(&job.id), |c| c.recheck += 1)
        .unwrap();
    env.srv.clear_log();
    let job = env.sync(&cat);
    assert_eq!((job.state, job.known_bad), (JobState::Failed, false));
    assert_eq!(full_gets(&env, "d/a.bin"), 1);

    // A re-signed file has a new ETag on its signature: fetched, verified, published.
    env.routes(&[("d/a.bin", &data), ("d/a.bin.sig", &sig)]);
    env.srv.clear_log();
    let job = env.sync(&cat);
    assert_eq!(job.state, JobState::Done, "{:?}", job.error);
    assert_eq!(full_gets(&env, "d/a.bin"), 1);
    assert_eq!(version_dirs(&env.set_dir()).len(), 1);
    assert!(!ledger(&env).contains("a.bin"), "{}", ledger(&env));
}

#[test]
fn a_repo_payload_that_never_matches_is_held() {
    let mut env = Env::new();
    env.walkers = SYNTH;
    let src = publish_repo(&env, &[("pool/a", b"aaa")]);
    env.srv.set(|b| {
        b.routes
            .as_mut()
            .unwrap()
            .insert("repo/pool/a".into(), b"bbb".to_vec());
    });
    let cat = catalog(2, vec![src]);
    let job = env.sync(&cat);
    assert_eq!((job.state, job.known_bad), (JobState::Failed, false));
    assert!(ledger(&env).contains(&env.srv.url("repo/pool/a")));
    assert_eq!(full_gets(&env, "repo/pool/a"), 1, "one try per run");

    env.srv.clear_log();
    let job = env.sync(&cat);
    assert_eq!((job.state, job.known_bad), (JobState::Failed, true));
    assert_eq!(full_gets(&env, "repo/pool/a"), 0, "{:?}", env.srv.hits());
}

#[test]
fn a_repo_metadata_file_that_never_matches_is_held() {
    let mut env = Env::new();
    env.walkers = SYNTH;
    // The payload is bad too, so the ledger and `reported` already name it when the metadata
    // goes bad.
    let src = publish_repo(&env, &[("pool/a", b"aaa")]);
    let extra = format!("repo/{EXTRA}");
    let put = |path: &str, body: &[u8]| {
        env.srv.set(|b| {
            b.routes
                .as_mut()
                .unwrap()
                .insert(path.into(), body.to_vec());
        });
    };
    let good = b"not read by the walk";
    put("repo/pool/a", b"bbb");
    let cat = catalog(2, vec![src]);
    let job = env.sync(&cat);
    assert_eq!((job.state, job.known_bad), (JobState::Failed, false));

    // Nothing of the first run's stage may stand in for the bad copy.
    std::fs::remove_dir_all(env.set_dir().join("r/.preserver/staging")).unwrap();
    put(&extra, &vec![b'x'; good.len()]);
    env.srv.clear_log();
    let job = env.sync(&cat);
    assert_eq!((job.state, job.known_bad), (JobState::Failed, false));
    assert!(ledger(&env).contains(&env.srv.url(&extra)));
    assert_eq!(full_gets(&env, &extra), 1);
    assert!(
        job.reported.contains(&env.srv.url("repo/pool/a")),
        "a payload the run never got to stays reported: {:?}",
        job.reported
    );

    env.srv.clear_log();
    let job = env.sync(&cat);
    assert_eq!((job.state, job.known_bad), (JobState::Failed, true));
    assert_eq!(full_gets(&env, &extra), 0, "{:?}", env.srv.hits());

    // A recheck downloads it once, then counts as done.
    env.store
        .edit_control(Some(&job.id), |c| c.recheck += 1)
        .unwrap();
    env.srv.clear_log();
    let job = env.sync(&cat);
    assert_eq!((job.state, job.recheck_seen), (JobState::Failed, 1));
    assert_eq!(full_gets(&env, &extra), 1);
    env.srv.clear_log();
    let job = env.sync(&cat);
    assert_eq!((job.state, job.known_bad), (JobState::Failed, true));
    assert_eq!(full_gets(&env, &extra), 0, "{:?}", env.srv.hits());

    // With the metadata good again the payload's failure is still no news.
    put(&extra, good);
    let job = env.sync(&cat);
    assert_eq!((job.state, job.known_bad), (JobState::Failed, true));
}

const TOOL: &[u8] = b"a tool release, proven in a sigsum log\n";
const APP: &[u8] = b"an app release, listed in its sums file\n";

/// An Env whose verifier knows the sigsum policy `test` of the returned log.
fn kit_env() -> (Env, crate::verify::sigsum::tests::TestLog) {
    let log = crate::verify::sigsum::tests::TestLog::new();
    let mut env = Env::new();
    let policy = log.policy_text("group q 2 w0 w1 w2\nquorum q\n");
    env.sigsum = vec![(
        "test",
        crate::verify::sigsum::Policy::parse(&policy).unwrap(),
    )];
    (env, log)
}

/// The demo set plus a kit shaped like the real one: `tool` proven by sigsum, `app` listed in
/// a SHA256SUMS asset and allowed to have no release yet.
fn kit_catalog(env: &Env, log: &crate::verify::sigsum::tests::TestLog) -> Catalog {
    let gh = |name: &str, asset: &str| Source {
        name: name.into(),
        kind: Some(Kind::Http),
        resolve: Some(Resolve::GhLatest),
        repo: format!("o/{name}"),
        assets: vec![asset.into()],
        license: "MIT".into(),
        ..Source::default()
    };
    let mut cat = catalog(2, vec![env.signed("src", "d/a.bin")]);
    cat.kit = Some(Set {
        name: "kit".into(),
        title: "Kit inputs".into(),
        usage: String::new(),
        priority: 0,
        estimate: 0.001,
        keep: 1,
        variants: Vec::new(),
        sources: vec![
            Source {
                sig: ".proof".into(),
                sigsum_policy: "test".into(),
                sigsum_keys: vec![log.submitter_ssh()],
                ..gh("tool", "tool-*.tar.gz")
            },
            Source {
                sums: "SHA256SUMS".into(),
                sums_sig: crate::catalog::MLDSA65.into(),
                unreleased_ok: true,
                ..gh("app", "app-*")
            },
        ],
    });
    cat
}

/// A `releases/latest` answer whose assets carry GitHub's sha256 digests.
fn gh_release(env: &Env, tag: &str, assets: &[(&str, &[u8])]) -> Vec<u8> {
    let assets: Vec<serde_json::Value> = assets
        .iter()
        .map(|(name, data)| {
            serde_json::json!({
                "name": name,
                "browser_download_url": env.srv.url(&format!("dl/{tag}/{name}")),
                "digest": format!("sha256:{}", sha_hex(data)),
                "size": data.len(),
            })
        })
        .collect();
    serde_json::to_vec(&serde_json::json!({ "tag_name": tag, "assets": assets })).unwrap()
}

/// The fake GitHub API and downloads, plus the demo set's file. Without `app` its repo
/// answers 404; without `good_proof` the tool's proof covers other bytes.
fn serve_kit(env: &Env, log: &crate::verify::sigsum::tests::TestLog, app: bool, good_proof: bool) {
    let demo = b"the demo file\n".to_vec();
    let demo_sig = env.key.sign(&demo);
    let tool = gh_release(env, "v1", &[("tool-1.tar.gz", TOOL)]);
    let proven: &[u8] = if good_proof { TOOL } else { b"other bytes" };
    let msg: [u8; 32] = Sha256::digest(proven).into();
    let proof = log.proof_text(&msg, 6, 5, &[0, 2]);
    let sums = format!("{}  app-1.bin\n", sha_hex(APP));
    let sums_sig = crate::verify::release::tests::signed(sums.as_bytes());
    let app_rel = gh_release(
        env,
        "v1",
        &[
            ("app-1.bin", APP),
            ("SHA256SUMS", sums.as_bytes()),
            ("SHA256SUMS.mldsa65", &sums_sig),
        ],
    );
    let mut routes: Vec<(&str, &[u8])> = vec![
        ("d/a.bin", &demo),
        ("d/a.bin.sig", &demo_sig),
        ("gh/o/tool/releases/latest", &tool),
        ("dl/v1/tool-1.tar.gz", TOOL),
        ("dl/v1/tool-1.tar.gz.proof", proof.as_bytes()),
    ];
    if app {
        routes.extend([
            ("gh/o/app/releases/latest", &app_rel[..]),
            ("dl/v1/app-1.bin", APP),
            ("dl/v1/SHA256SUMS", sums.as_bytes()),
            ("dl/v1/SHA256SUMS.mldsa65", &sums_sig),
        ]);
    }
    env.routes(&routes);
}

fn kit_dir(env: &Env) -> PathBuf {
    env.paths.mnt.join("preserver/.state/kit")
}

fn kit_status(env: &Env) -> serde_json::Value {
    let st = status::Status::read(&env.paths.status_file("public"));
    st.sets
        .into_iter()
        .find(|s| s["name"] == "kit")
        .unwrap_or_default()
}

/// One kit run: enqueue, work the queue, return the job.
fn sync_kit(env: &Env, cat: &Catalog) -> Job {
    let drive: DriveId = "0123-ABCD".parse().unwrap();
    let id = enqueue_kit(&env.store, &drive, true).unwrap();
    env.work_queue(cat);
    env.store.job(&id).unwrap()
}

/// The newest kit version's directory and its files.
fn newest_kit(env: &Env) -> (PathBuf, Vec<String>) {
    let versions = version_dirs(&kit_dir(env));
    assert_eq!(versions.len(), 1, "keep = 1");
    let dir = kit_dir(env).join(&versions[0]);
    let files = files(&dir);
    (dir, files)
}

#[test]
fn the_kit_publishes_verified_inputs_into_the_state_dir_and_then_is_unchanged() {
    let (env, log) = kit_env();
    let cat = kit_catalog(&env, &log);
    serve_kit(&env, &log, true, true);
    let job = sync_kit(&env, &cat);
    assert_eq!(job.state, JobState::Done, "{:?}", job.error);
    let (dir, files) = newest_kit(&env);
    for f in [
        "SET.toml",
        "SHA256SUMS",
        "app/SHA256SUMS",
        "app/SHA256SUMS.mldsa65",
        "app/app-1.bin",
        "tool/tool-1.tar.gz",
        "tool/tool-1.tar.gz.proof",
    ] {
        assert!(files.iter().any(|x| x == f), "{f}: {files:?}");
    }
    assert_eq!(std::fs::read(dir.join("app/app-1.bin")).unwrap(), APP);
    assert_eq!(std::fs::read(dir.join("tool/tool-1.tar.gz")).unwrap(), TOOL);
    let sf = read_set_file(&dir.join("SET.toml"));
    assert_eq!(sf.set, "kit");
    let verify: Vec<&str> = sf.entries.iter().map(|e| e.verify.as_str()).collect();
    assert!(verify.contains(&"hash+sigsum:test"), "{verify:?}");
    assert!(verify.contains(&"hash+sums+mldsa65"), "{verify:?}");
    assert!(!env.paths.mnt.join("preserver/public").exists());
    assert!(!env.paths.mnt.join("preserver/INDEX.html").exists());
    let st = kit_status(&env);
    assert_eq!(st["state"].as_str(), Some("ok"), "{st}");
    assert!(st.get("detail").is_none(), "{st}");

    // The same releases again: the API is asked, nothing is downloaded, no version is added.
    let version = dir.file_name().unwrap().to_owned();
    env.srv.clear_log();
    let job = sync_kit(&env, &cat);
    assert_eq!(job.state, JobState::Done, "{:?}", job.error);
    for path in ["dl/v1/tool-1.tar.gz", "dl/v1/app-1.bin", "dl/v1/SHA256SUMS"] {
        assert_eq!(full_gets(&env, path), 0, "{path}");
    }
    assert_eq!(newest_kit(&env).0.file_name().unwrap(), version);
    assert_eq!(kit_status(&env)["state"].as_str(), Some("unchanged"));
    assert!(env.notes.lock().unwrap().is_empty());
}

#[test]
fn a_kit_release_without_a_good_signature_is_not_published() {
    const SIG: &str = "dl/v1/SHA256SUMS.mldsa65";
    for missing in [true, false] {
        let (env, log) = kit_env();
        let cat = kit_catalog(&env, &log);
        serve_kit(&env, &log, true, true);
        env.srv.set(|b| {
            let routes = b.routes.as_mut().unwrap();
            if missing {
                routes.remove(SIG);
            } else {
                routes.get_mut(SIG).unwrap()[100] ^= 1;
            }
        });
        let job = sync_kit(&env, &cat);
        assert_eq!(job.state, JobState::Failed, "missing {missing}");
        let err = job.error.unwrap();
        let want = if missing {
            "SHA256SUMS.mldsa65"
        } else {
            "bad signature"
        };
        assert!(err.contains(want), "missing {missing}: {err}");
        let published = version_dirs(&kit_dir(&env))
            .iter()
            .flat_map(|v| files(&kit_dir(&env).join(v)))
            .any(|f| f.starts_with("app/"));
        assert!(!published, "missing {missing}");
    }
}

#[test]
fn the_kit_stays_out_of_select_index_and_list() {
    let (env, log) = kit_env();
    let cat = kit_catalog(&env, &log);
    serve_kit(&env, &log, true, true);
    let sets = cat.select(&[], false).unwrap();
    assert!(sets.iter().all(|s| s.name != "kit"));
    assert!(cat.select(&["kit".into()], false).is_err());
    let drive: DriveId = "0123-ABCD".parse().unwrap();
    enqueue_all(&env.store, &sets, &drive, true, &|_| false).unwrap();
    assert!(
        env.store
            .jobs()
            .unwrap()
            .iter()
            .all(|j| j.kind != JobKind::Kit)
    );
    env.work_queue(&cat);
    assert_eq!(sync_kit(&env, &cat).state, JobState::Done);

    let index = std::fs::read_to_string(env.paths.mnt.join("preserver/INDEX.html")).unwrap();
    assert!(index.contains("<h2 id=\"demo\">demo</h2>"), "{index}");
    assert!(
        !index.contains(".state")
            && !index.contains("Kit inputs")
            && index.contains("href=\"kit/README.txt\""),
        "{index}"
    );
    index::write(&cat, &env.paths.mnt.join("preserver")).unwrap();
    let index = std::fs::read_to_string(env.paths.mnt.join("preserver/INDEX.html")).unwrap();
    assert!(!index.contains("<h2 id=\"kit\">"), "{index}");
    let st = status::Status::read(&env.paths.status_file("public"));
    assert!(st.sets.iter().any(|s| s["name"] == "kit"));
    let list = list_text(&cat, Some(&env.paths.mnt), &st).unwrap();
    assert!(list.contains("demo") && !list.contains("kit"), "{list}");
}

#[test]
fn a_kit_source_without_a_release_is_left_out_until_it_has_had_one() {
    let (env, log) = kit_env();
    let mut cat = kit_catalog(&env, &log);
    serve_kit(&env, &log, false, true);

    // Only the unreleased source: nothing to fetch, a note, and the job is done.
    let full = cat.kit.as_ref().unwrap().sources.clone();
    cat.kit.as_mut().unwrap().sources = vec![full[1].clone()];
    let job = sync_kit(&env, &cat);
    assert_eq!(job.state, JobState::Done, "{:?}", job.error);
    let st = kit_status(&env);
    assert_eq!(st["state"].as_str(), Some("skipped"), "{st}");
    assert_eq!(st["detail"].as_str(), Some("app: no release yet"));
    assert_eq!(version_dirs(&kit_dir(&env)), Vec::<String>::new());

    // With the released one too, that one is published and the note stays.
    cat.kit.as_mut().unwrap().sources = full;
    let job = sync_kit(&env, &cat);
    assert_eq!(job.state, JobState::Done, "{:?}", job.error);
    let (_, files) = newest_kit(&env);
    assert!(files.iter().any(|f| f == "tool/tool-1.tar.gz"), "{files:?}");
    assert!(!files.iter().any(|f| f.starts_with("app/")), "{files:?}");
    let st = kit_status(&env);
    assert_eq!(st["state"].as_str(), Some("ok"), "{st}");
    assert_eq!(st["detail"].as_str(), Some("app: no release yet"));

    // Its first release joins the kit.
    serve_kit(&env, &log, true, true);
    let job = sync_kit(&env, &cat);
    assert_eq!(job.state, JobState::Done, "{:?}", job.error);
    let (dir, files) = newest_kit(&env);
    assert!(files.iter().any(|f| f == "app/app-1.bin"), "{files:?}");
    assert!(kit_status(&env).get("detail").is_none());

    // A 404 once a release was kept is a deleted or private repo: a failure, not a skip,
    // and the kept version stays.
    serve_kit(&env, &log, false, true);
    let job = sync_kit(&env, &cat);
    assert_eq!(job.state, JobState::Failed);
    let err = job.error.unwrap();
    assert!(
        err.contains("app: release vanished, keeping the last one"),
        "{err}"
    );
    assert!(err.contains("HTTP 404"), "{err}");
    assert_eq!(kit_status(&env)["state"].as_str(), Some("failed"));
    assert_eq!(newest_kit(&env).0, dir);
    assert_eq!(std::fs::read(dir.join("app/app-1.bin")).unwrap(), APP);
}

#[test]
fn a_bad_kit_proof_fails_and_lands_in_the_kit_ledger() {
    let (env, log) = kit_env();
    let cat = kit_catalog(&env, &log);
    serve_kit(&env, &log, true, false);
    let job = sync_kit(&env, &cat);
    assert_eq!(job.state, JobState::Failed);
    let err = job.error.unwrap();
    assert!(err.contains("tool-1.tar.gz"), "{err}");
    assert_eq!(
        version_dirs(&kit_dir(&env)),
        Vec::<String>::new(),
        "nothing unverified is visible"
    );
    let ledger = std::fs::read_to_string(kit_dir(&env).join(".preserver/bad.json")).unwrap();
    assert!(
        ledger.contains(&env.srv.url("dl/v1/tool-1.tar.gz")),
        "{ledger}"
    );

    env.srv.clear_log();
    let job = sync_kit(&env, &cat);
    assert_eq!((job.state, job.known_bad), (JobState::Failed, true));
    assert_eq!(full_gets(&env, "dl/v1/tool-1.tar.gz"), 0);
}

#[test]
fn there_is_one_unfinished_kit_job() {
    let env = Env::new();
    let drive: DriveId = "0123-ABCD".parse().unwrap();
    let a = enqueue_kit(&env.store, &drive, true).unwrap();
    let b = enqueue_kit(&env.store, &drive, true).unwrap();
    assert_eq!(a, b);
    let jobs = env.store.jobs().unwrap();
    assert_eq!(jobs.len(), 1);
    assert_eq!(jobs[0].kind, JobKind::Kit);
}

#[test]
fn a_kit_job_assembles_the_kit_and_still_does_when_the_fetch_fails() {
    let (env, log) = kit_env();
    let cat = kit_catalog(&env, &log);
    serve_kit(&env, &log, true, true);
    let job = sync_kit(&env, &cat);
    assert_eq!(job.state, JobState::Done, "{:?}", job.error);
    let kit = env.paths.mnt.join("preserver/kit");
    let host = kit.join("preserver/host/preserver-test");
    assert_eq!(std::fs::read(kit.join("tool/tool-1.tar.gz")).unwrap(), TOOL);
    assert_eq!(std::fs::read(kit.join("app/app-1.bin")).unwrap(), APP);
    assert!(kit.join("app/SHA256SUMS.mldsa65").is_file());
    assert_eq!(std::fs::read(&host).unwrap(), b"host binary v1\n");
    let kit_toml = std::fs::read_to_string(kit.join("KIT.toml")).unwrap();
    assert!(kit_toml.contains("hash+sigsum:test"), "{kit_toml}");

    // Unchanged inputs, a new host binary: the fetch half is unchanged, the kit refreshes.
    std::fs::write(&env.host_bin, b"host binary v2\n").unwrap();
    let job = sync_kit(&env, &cat);
    assert_eq!(job.state, JobState::Done, "{:?}", job.error);
    assert_eq!(kit_status(&env)["state"].as_str(), Some("unchanged"));
    assert_eq!(std::fs::read(&host).unwrap(), b"host binary v2\n");

    // Offline: the job fails with the fetch error, the kit still takes the new host binary
    // and keeps the fetched files of the last version.
    env.routes(&[]);
    std::fs::write(&env.host_bin, b"host binary v3\n").unwrap();
    let job = sync_kit(&env, &cat);
    assert_eq!(job.state, JobState::Failed);
    assert!(!job.error.unwrap().contains("kit assembly"));
    assert_eq!(std::fs::read(&host).unwrap(), b"host binary v3\n");
    assert_eq!(std::fs::read(kit.join("tool/tool-1.tar.gz")).unwrap(), TOOL);
}

#[test]
fn a_kit_assembly_failure_fails_the_job() {
    let (env, log) = kit_env();
    let cat = kit_catalog(&env, &log);
    serve_kit(&env, &log, true, true);
    std::fs::remove_file(&env.host_bin).unwrap();
    let job = sync_kit(&env, &cat);
    assert_eq!(job.state, JobState::Failed);
    let err = job.error.unwrap();
    assert!(err.starts_with("kit assembly: "), "{err}");
    assert_eq!(kit_status(&env)["state"].as_str(), Some("failed"));
    // The fetch half published all the same.
    assert_eq!(version_dirs(&kit_dir(&env)).len(), 1);
}
