use super::*;
use crate::catalog::Source;
use crate::public::versioned::{PlanEntry, SetSource};
use crate::status;
use crate::testutil::TempDir;

const KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIM1WpnEswJLPzvXJDiswowy48U+G+G1kmgwUE2eaRHZG";
const AGE: &str = "age/age-v1.4.0-linux-amd64.tar.gz";
const MUSL: &str = "preserver/preserver-x86_64-unknown-linux-musl";
const HOST: &str = "preserver/host/preserver-x86_64-unknown-linux-gnu";

fn set() -> Set {
    Set {
        name: "kit".into(),
        title: "Kit inputs".into(),
        usage: String::new(),
        priority: 0,
        estimate: 0.3,
        keep: 1,
        variants: Vec::new(),
        sources: vec![
            Source {
                name: "age".into(),
                sig: ".proof".into(),
                sigsum_policy: "sigsum-generic-2025-1".into(),
                sigsum_keys: vec![KEY.into()],
                ..Source::default()
            },
            Source {
                name: "preserver".into(),
                sums: "SHA256SUMS".into(),
                ..Source::default()
            },
        ],
    }
}

/// An archive root with a host binary outside it.
struct Fx {
    tmp: TempDir,
}

impl Fx {
    fn new() -> Self {
        let fx = Self {
            tmp: TempDir::new(),
        };
        std::fs::create_dir_all(fx.archive().join(".state/kit")).unwrap();
        fx.host(b"host v1");
        fx
    }

    fn archive(&self) -> PathBuf {
        self.tmp.path().join("drive/preserver")
    }

    fn kit(&self) -> PathBuf {
        self.archive().join("kit")
    }

    fn lock(&self) -> PathBuf {
        self.tmp.path().join("run/preserver-kit.lock")
    }

    fn host(&self, data: &[u8]) {
        std::fs::write(self.tmp.path().join("host"), data).unwrap();
    }

    fn bins(&self) -> Vec<Bin> {
        vec![Bin {
            name: "preserver-x86_64-unknown-linux-gnu".into(),
            path: self.tmp.path().join("host"),
        }]
    }

    /// A verified version as `publish` leaves it: the files, SET.toml and SHA256SUMS.
    fn version(&self, name: &str, files: &[(&str, &[u8])]) -> PathBuf {
        let dir = self.archive().join(".state/kit").join(name);
        let mut lines = String::new();
        for (rel, data) in files {
            let p = dir.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, data).unwrap();
            let _ = writeln!(lines, "{}  {rel}", sha256_hex(data));
        }
        let sf = SetFile {
            set: "kit".into(),
            version: name.into(),
            sources: vec![
                SetSource {
                    name: "age".into(),
                    version: "v1.4.0".into(),
                    verify: "hash+sigsum:sigsum-generic-2025-1".into(),
                    ..SetSource::default()
                },
                SetSource {
                    name: "preserver".into(),
                    version: "v0.9.0".into(),
                    verify: "hash+sums+mldsa65".into(),
                    ..SetSource::default()
                },
            ],
            entries: vec![PlanEntry::default()],
            ..SetFile::default()
        };
        let toml = toml::to_string(&sf).unwrap();
        std::fs::write(dir.join("SET.toml"), &toml).unwrap();
        let _ = writeln!(lines, "{}  SET.toml", sha256_hex(toml.as_bytes()));
        std::fs::write(dir.join("SHA256SUMS"), lines).unwrap();
        dir
    }

    fn full_version(&self) -> PathBuf {
        self.version(
            "2026-12-01",
            &[
                (AGE, b"age tarball"),
                ("age/age-v1.4.0-linux-amd64.tar.gz.proof", b"proof"),
                (MUSL, b"release binary"),
                ("preserver/SHA256SUMS", b"sums"),
                ("preserver/SHA256SUMS.mldsa65", b"sig"),
            ],
        )
    }

    fn assemble(&self) -> Result<Done> {
        assemble(
            &self.archive(),
            &set(),
            &self.bins(),
            &|| status::lock(&self.lock()),
            Timestamp::now(),
        )
    }

    /// An assembly that runs `f` on its `at`th tick: the first comes once the new tree is
    /// built, the second between the swap's two renames, the third before the old tree goes.
    fn ticking(&self, at: usize, f: &mut dyn FnMut() -> io::Result<()>) -> Result<Done> {
        let mut calls = 0;
        assemble_with(
            &self.archive(),
            &set(),
            &self.bins(),
            &|| status::lock(&self.lock()),
            Timestamp::now(),
            &mut || {
                calls += 1;
                if calls == at { f() } else { Ok(()) }
            },
        )
    }

    fn kit_file(&self) -> KitFile {
        toml::from_str(&std::fs::read_to_string(self.kit().join("KIT.toml")).unwrap()).unwrap()
    }

    fn leftovers(&self) -> bool {
        let state = self.archive().join(".state");
        state.join("kit-new").exists() || state.join("kit-old").exists()
    }

    /// The trees assembly kept in `kit-extra/`.
    fn kept(&self) -> Vec<PathBuf> {
        let mut out: Vec<PathBuf> = std::fs::read_dir(self.archive().join("kit-extra"))
            .into_iter()
            .flatten()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with("kit-kept-"))
            .map(|e| e.path())
            .collect();
        out.sort();
        out
    }
}

fn files(dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap().flatten() {
            let t = e.file_type().unwrap();
            if t.is_dir() {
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

/// The kit is exactly what its `SHA256SUMS` lists, every file with the hash of its bytes.
fn assert_sums(kit: &Path) {
    let text = std::fs::read_to_string(kit.join("SHA256SUMS")).unwrap();
    let mut listed = Vec::new();
    for line in text.lines() {
        let (h, rel) = line.split_once("  ").unwrap();
        assert_eq!(
            h,
            sha256_hex(&std::fs::read(kit.join(rel)).unwrap()),
            "{rel}"
        );
        listed.push(rel.to_string());
    }
    let want: Vec<String> = files(kit)
        .into_iter()
        .filter(|f| f != "SHA256SUMS")
        .collect();
    assert_eq!(listed, want);
    assert!(whole_sums(kit, &text).is_some(), "as `verify` reads it");
}

#[test]
fn assembles_the_layout_with_sums_and_kit_toml_last() {
    let fx = Fx::new();
    fx.full_version();
    assert!(fx.assemble().unwrap().changed);
    let kit = fx.kit();
    assert_eq!(
        files(&kit),
        [
            "KIT.toml",
            "README.txt",
            "SHA256SUMS",
            "age/age-v1.4.0-linux-amd64.tar.gz",
            "age/age-v1.4.0-linux-amd64.tar.gz.proof",
            "age/sigsum/age-sigsum-key.pub",
            "age/sigsum/trust-policy",
            FEDORA_KEY,
            HOST,
            "preserver/release/SHA256SUMS",
            "preserver/release/SHA256SUMS.mldsa65",
            "preserver/release/preserver-x86_64-unknown-linux-musl",
            "scripts/build-live.sh",
            "scripts/common.sh",
            "scripts/install-preserver.sh",
            "scripts/make-ks.sh",
            "scripts/offline-dnf.sh",
            "scripts/rebuild-srpm.sh",
            "scripts/recipes/gcc.sh",
            "scripts/recipes/go.sh",
            "scripts/recipes/lib.sh",
            "scripts/recipes/musl.sh",
            "scripts/recipes/node.sh",
            "scripts/recipes/rust.sh",
            "scripts/recipes/zig.sh",
            "scripts/restore-github.sh",
            "scripts/restore.bat",
            "scripts/restore.sh",
            "scripts/ventoy-stick.sh",
        ]
    );
    assert_sums(&kit);
    assert_eq!(std::fs::read(kit.join(AGE)).unwrap(), b"age tarball");
    assert_eq!(std::fs::read(kit.join(HOST)).unwrap(), b"host v1");
    assert_eq!(
        std::fs::read_to_string(kit.join("age/sigsum/trust-policy")).unwrap(),
        keys::SIGSUM_POLICIES[0].1
    );
    assert_eq!(
        std::fs::read_to_string(kit.join("age/sigsum/age-sigsum-key.pub")).unwrap(),
        format!("{KEY}\n")
    );
    let fedora = std::fs::read(kit.join(FEDORA_KEY)).unwrap();
    assert!(fedora.starts_with(b"-----BEGIN PGP PUBLIC KEY BLOCK-----\n"));
    assert_eq!(
        pgp::primary_fingerprints(&fedora),
        pgp::primary_fingerprints(keys::embedded("fedora").unwrap()),
        "the compiled-in keyring, armored"
    );
    let bat = std::fs::read(kit.join("scripts/restore.bat")).unwrap();
    let bare_lf = bat
        .iter()
        .enumerate()
        .any(|(i, b)| *b == b'\n' && (i == 0 || bat[i - 1] != b'\r'));
    assert!(!bare_lf, "restore.bat needs CRLF line ends");
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let ino = |p: &Path| std::fs::metadata(p).unwrap().ino();
        let input = fx.archive().join(".state/kit/2026-12-01").join(AGE);
        assert_ne!(
            ino(&kit.join(AGE)),
            ino(&input),
            "a copy: an edit in kit/ never reaches the verified input"
        );
    }
    let kf = fx.kit_file();
    assert_eq!(kf.format, FORMAT);
    assert_eq!(kf.fetched, "2026-12-01");
    assert_eq!(kf.inputs.len(), 64);
    assert!(kf.missing.is_empty(), "{:?}", kf.missing);
    let part = |n: &str| kf.parts.iter().find(|p| p.name == n).unwrap();
    assert_eq!(part("age").verify, "hash+sigsum:sigsum-generic-2025-1");
    assert_eq!(part("preserver").path, "preserver/release");
    assert_eq!(part("host").verify, HOST_VERIFY);
    assert_eq!(part("host").sha256, sha256_hex(b"host v1"));
    // KIT.toml is the last file written.
    let mtime = |p: &Path| std::fs::metadata(p).unwrap().modified().unwrap();
    let last = mtime(&kit.join("KIT.toml"));
    for f in files(&kit) {
        assert!(mtime(&kit.join(&f)) <= last, "{f} written after KIT.toml");
    }
    assert!(!fx.leftovers());
    assert_eq!(fx.kept(), Vec::<PathBuf>::new());
}

#[test]
fn equal_inputs_skip_and_a_new_host_binary_reassembles() {
    let fx = Fx::new();
    fx.full_version();
    fx.assemble().unwrap();
    let before = std::fs::read(fx.kit().join("KIT.toml")).unwrap();
    assert!(!fx.assemble().unwrap().changed);
    assert_eq!(std::fs::read(fx.kit().join("KIT.toml")).unwrap(), before);

    fx.host(b"host v2");
    let done = fx.assemble().unwrap();
    assert!(done.changed && done.kept.is_empty());
    assert_eq!(std::fs::read(fx.kit().join(HOST)).unwrap(), b"host v2");
    assert_ne!(
        fx.kit_file().inputs,
        toml::from_str::<KitFile>(std::str::from_utf8(&before).unwrap())
            .unwrap()
            .inputs
    );
    assert_sums(&fx.kit());

    // A new fetched version re-assembles too.
    fx.version("2026-12-02", &[(AGE, b"age tarball 2")]);
    assert!(fx.assemble().unwrap().changed);
    assert_eq!(fx.kit_file().fetched, "2026-12-02");
    assert_eq!(fx.kit_file().missing, ["preserver: not fetched yet"]);
    assert!(!fx.kit().join("preserver/release").exists());
    assert_eq!(fx.kept(), Vec::<PathBuf>::new());
}

#[test]
fn an_assembly_that_keeps_nothing_leaves_kit_extra_as_it_was() {
    let fx = Fx::new();
    fx.full_version();
    let extra = fx.archive().join("kit-extra");
    std::fs::create_dir_all(extra.join("notes")).unwrap();
    std::fs::write(extra.join("notes/howto.txt"), b"hand placed").unwrap();
    let outside = fx.tmp.path().join("outside.txt");
    std::fs::write(&outside, b"outside").unwrap();
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&outside, extra.join("out")).unwrap();
        crate::testutil::fifo(&extra.join("pipe"));
    }
    let before = files(&extra);
    for host in [b"host v2", b"host v3"] {
        fx.host(host);
        assert!(fx.assemble().unwrap().changed);
        assert_eq!(files(&extra), before);
        assert_eq!(
            std::fs::read(extra.join("notes/howto.txt")).unwrap(),
            b"hand placed"
        );
        assert_eq!(std::fs::read(&outside).unwrap(), b"outside");
        assert_sums(&fx.kit());
    }
}

#[test]
fn a_listed_file_edited_or_rotted_in_kit_heals_on_the_next_run() {
    let fx = Fx::new();
    fx.full_version();
    fx.assemble().unwrap();
    for rel in ["README.txt", AGE, HOST] {
        let path = fx.kit().join(rel);
        let want = std::fs::read(&path).unwrap();
        // Rewritten in place, inode kept: what an editor that truncates, or bit rot, does.
        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .write_all(b"X")
            .unwrap();
        let done = fx.assemble().unwrap();
        assert!(done.changed && done.kept.is_empty(), "{rel}");
        assert_eq!(std::fs::read(&path).unwrap(), want, "{rel}");
        assert_sums(&fx.kit());
        assert!(!fx.assemble().unwrap().changed, "{rel}");
    }
    // The verified inputs never saw the edits.
    let input = fx.archive().join(".state/kit/2026-12-01").join(AGE);
    assert_eq!(std::fs::read(input).unwrap(), b"age tarball");
}

#[test]
fn a_rotted_input_is_deleted_fails_the_run_and_a_new_version_heals_it() {
    let fx = Fx::new();
    let v = fx.full_version();
    fx.assemble().unwrap();
    let before = files(&fx.kit());
    let kit_toml = std::fs::read(fx.kit().join("KIT.toml")).unwrap();

    std::fs::write(v.join(MUSL), b"release binarY").unwrap();
    fx.host(b"host v2");
    let err = format!("{:#}", fx.assemble().err().unwrap());
    assert!(err.contains("does not match its SHA256SUMS"), "{err}");
    assert!(err.contains("deleted it"), "{err}");
    assert!(!v.join(MUSL).exists(), "the next fetch downloads it again");
    assert_eq!(files(&fx.kit()), before);
    assert_eq!(std::fs::read(fx.kit().join("KIT.toml")).unwrap(), kit_toml);
    assert!(!fx.leftovers());

    // The fetch that sees the file missing publishes a new version.
    fx.version(
        "2026-12-02",
        &[(AGE, b"age tarball"), (MUSL, b"release binary")],
    );
    std::fs::remove_dir_all(&v).unwrap();
    assert!(fx.assemble().unwrap().changed);
    assert_eq!(
        std::fs::read(
            fx.kit()
                .join("preserver/release/preserver-x86_64-unknown-linux-musl")
        )
        .unwrap(),
        b"release binary"
    );
    assert_sums(&fx.kit());
}

#[test]
fn a_kit_with_a_stray_file_keeps_only_what_assembly_cannot_write() {
    let fx = Fx::new();
    fx.full_version();
    fx.assemble().unwrap();
    let kit = fx.kit();
    let generated = files(&kit);
    std::fs::write(kit.join("notes.txt"), b"mine").unwrap();
    std::fs::create_dir_all(kit.join("tools/sub")).unwrap();
    std::fs::write(kit.join("tools/sub/x.sh"), b"echo x").unwrap();
    // An edited listed file is the person's now; litter is no one's.
    std::fs::write(kit.join("scripts/restore.sh"), b"my restore").unwrap();
    std::fs::write(kit.join("scripts/.DS_Store"), b"finder").unwrap();
    fx.host(b"host v2");
    let done = fx.assemble().unwrap();
    assert!(done.changed);
    assert_eq!(done.kept, fx.kept());
    assert_eq!(done.kept.len(), 1);
    let kept = &done.kept[0];
    // In kit-extra/, which every copy carries before it replaces a target's kit/.
    assert_eq!(
        kept.parent(),
        Some(fx.archive().join("kit-extra").as_path())
    );
    assert_eq!(std::fs::read(kept.join("notes.txt")).unwrap(), b"mine");
    assert_eq!(
        std::fs::read(kept.join("tools/sub/x.sh")).unwrap(),
        b"echo x"
    );
    // What an assembly writes again is gone; the sums and KIT.toml say which kit this was.
    assert_eq!(
        files(kept),
        [
            "KIT.toml",
            "SHA256SUMS",
            "notes.txt",
            "scripts/restore.sh",
            "tools/sub/x.sh"
        ]
    );
    assert!(generated.contains(&"scripts/restore.sh".to_string()));
    assert_eq!(
        std::fs::read(kept.join("scripts/restore.sh")).unwrap(),
        b"my restore"
    );
    assert!(kept_note(&done.kept).contains("kit-extra/"));
    assert_eq!(files(&kit), generated);
    assert_eq!(std::fs::read(kit.join(HOST)).unwrap(), b"host v2");
    assert_sums(&kit);
    assert!(!fx.leftovers());
    // Equal inputs never touch a pristine kit; a second keep gets its own name.
    assert!(!fx.assemble().unwrap().changed);
    std::fs::write(kit.join("more.txt"), b"more").unwrap();
    fx.host(b"host v3");
    assert_eq!(fx.assemble().unwrap().kept.len(), 1);
    assert_eq!(fx.kept().len(), 2);
}

#[test]
fn os_litter_in_kit_is_deleted_and_keeps_nothing() {
    let fx = Fx::new();
    fx.full_version();
    fx.assemble().unwrap();
    let kit = fx.kit();
    let generated = files(&kit);
    for rel in [
        ".DS_Store",
        "._README.txt",
        "Thumbs.db",
        "scripts/desktop.ini",
        "age/._x",
        ".Spotlight-V100/Store-V2/db",
        ".fseventsd/0000",
        "System Volume Information/IndexerVolumeGuid",
    ] {
        let p = kit.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, b"litter").unwrap();
    }
    std::fs::create_dir_all(kit.join(".Trashes/501")).unwrap();
    assert!(pristine(&kit), "litter is no one's file");
    fx.host(b"host v2");
    let done = fx.assemble().unwrap();
    assert!(done.changed);
    assert!(done.kept.is_empty(), "{:?}", done.kept);
    assert!(!fx.archive().join("kit-extra").exists());
    assert_eq!(files(&kit), generated);
    assert!(!fx.leftovers());

    // Litter beside a person's file goes too; only the person's file is kept.
    std::fs::write(kit.join("notes.txt"), b"mine").unwrap();
    std::fs::write(kit.join(".DS_Store"), b"finder").unwrap();
    std::fs::write(kit.join("age/._x"), b"apple double").unwrap();
    fx.host(b"host v3");
    let done = fx.assemble().unwrap();
    assert_eq!(done.kept.len(), 1);
    assert_eq!(
        files(&done.kept[0]),
        ["KIT.toml", "SHA256SUMS", "notes.txt"]
    );
}

#[test]
fn a_kept_tree_with_nothing_of_a_persons_left_is_removed() {
    let fx = Fx::new();
    fx.full_version();
    fx.assemble().unwrap();
    // A whole old kit with litter: once what assembly writes and the litter are gone, nothing
    // is left to keep, not even the sums and KIT.toml.
    let tree = fx.archive().join(".state/kit-old");
    std::fs::rename(fx.kit(), &tree).unwrap();
    std::fs::write(tree.join(".DS_Store"), b"finder").unwrap();
    assert!(prune(&tree));
    assert!(!tree.exists());
}

#[test]
fn a_name_too_long_or_too_deep_refuses_the_sums_without_costing_its_square() {
    let fx = Fx::new();
    fx.full_version();
    fx.assemble().unwrap();
    let kit = fx.kit();
    let sums = std::fs::read_to_string(kit.join("SHA256SUMS")).unwrap();
    let h = sha256_hex(b"x");
    // 1 MiB of a/a/a/...: every prefix kept as its own string would be half a TiB.
    let huge = vec!["a"; 1 << 19].join("/");
    let deep = vec!["a"; 65].join("/");
    let long = format!("a/{}", "b".repeat(4095));
    for name in [&huge, &deep, &long] {
        std::fs::write(kit.join("SHA256SUMS"), format!("{sums}{h}  {name}\n")).unwrap();
        assert!(listed(&kit).is_none(), "{} bytes", name.len());
        assert!(!pristine(&kit));
    }
    let ok = vec!["a"; 64].join("/");
    std::fs::write(kit.join("SHA256SUMS"), format!("{sums}{h}  {ok}\n")).unwrap();
    assert!(listed(&kit).is_some());
}

#[test]
fn a_hand_made_kit_is_kept_whole() {
    let fx = Fx::new();
    fx.full_version();
    let kit = fx.kit();
    std::fs::create_dir_all(kit.join("tools")).unwrap();
    std::fs::write(kit.join("tools/rescue.sh"), b"echo hi").unwrap();
    std::fs::write(kit.join("README.txt"), b"my own readme").unwrap();
    let done = fx.assemble().unwrap();
    assert!(done.changed);
    assert_eq!(done.kept.len(), 1);
    assert_eq!(
        std::fs::read(done.kept[0].join("tools/rescue.sh")).unwrap(),
        b"echo hi"
    );
    assert_eq!(
        std::fs::read(done.kept[0].join("README.txt")).unwrap(),
        b"my own readme"
    );
    assert!(!kit.join("tools").exists());
    assert_sums(&kit);
    assert!(!fx.leftovers());
}

#[test]
fn a_kit_whose_kit_toml_is_not_the_assemblers_is_kept_whole() {
    for text in [
        &b"my notes, not toml {"[..],
        b"format = 0\ninputs = \"x\"\n",
        b"",
    ] {
        let fx = Fx::new();
        fx.full_version();
        fx.assemble().unwrap();
        let kit = fx.kit();
        std::fs::write(kit.join("KIT.toml"), text).unwrap();
        fx.host(b"host v2");
        let done = fx.assemble().unwrap();
        assert_eq!(done.kept.len(), 1);
        assert_eq!(std::fs::read(done.kept[0].join("KIT.toml")).unwrap(), text);
        assert_eq!(fx.kit_file().fetched, "2026-12-01");
        assert_sums(&kit);
    }
}

#[test]
fn a_file_a_person_listed_in_the_kits_sums_is_kept_whole() {
    let fx = Fx::new();
    fx.full_version();
    fx.assemble().unwrap();
    let kit = fx.kit();
    std::fs::write(kit.join("howto.txt"), b"howto").unwrap();
    let mut sums = std::fs::read_to_string(kit.join("SHA256SUMS")).unwrap();
    writeln!(sums, "{}  howto.txt", sha256_hex(b"howto")).unwrap();
    std::fs::write(kit.join("SHA256SUMS"), sums).unwrap();
    assert!(!pristine(&kit));
    fx.host(b"host v2");
    let done = fx.assemble().unwrap();
    assert_eq!(done.kept.len(), 1);
    assert_eq!(
        std::fs::read(done.kept[0].join("howto.txt")).unwrap(),
        b"howto"
    );
    assert!(pristine(&kit));
    assert_sums(&kit);
}

/// Turns the assembled kit into one an older preserver wrote (format 2, no `listed` digest)
/// whose sums also list a person's howto.txt, a `.DS_Store` beside it, and gives back the
/// generated names.
fn format_2_kit_with_a_listed_file(fx: &Fx) -> Vec<String> {
    fx.full_version();
    fx.assemble().unwrap();
    let kit = fx.kit();
    let generated = files(&kit);
    // A format 2 kit has no `listed` digest, so its KIT.toml matching its own line proves
    // nothing about the other lines: howto.txt's was added by a person.
    let mut old = fx.kit_file();
    old.format = 2;
    old.listed.clear();
    let text = toml::to_string(&old).unwrap();
    std::fs::write(kit.join("KIT.toml"), &text).unwrap();
    std::fs::write(kit.join("howto.txt"), b"howto").unwrap();
    let mut sums = String::new();
    for line in std::fs::read_to_string(kit.join("SHA256SUMS"))
        .unwrap()
        .lines()
    {
        match line.split_once("  ") {
            Some((_, "KIT.toml")) => writeln!(sums, "{}  KIT.toml", sha256_hex(text.as_bytes())),
            _ => writeln!(sums, "{line}"),
        }
        .unwrap();
    }
    writeln!(sums, "{}  howto.txt", sha256_hex(b"howto")).unwrap();
    std::fs::write(kit.join("SHA256SUMS"), sums).unwrap();
    std::fs::write(kit.join(".DS_Store"), b"finder").unwrap();
    generated
}

#[test]
fn a_kit_before_format_3_keeps_every_listed_file_when_kept() {
    let fx = Fx::new();
    let generated = format_2_kit_with_a_listed_file(&fx);
    let kit = fx.kit();
    std::fs::write(kit.join("notes.txt"), b"mine").unwrap();
    fx.host(b"host v2");
    let done = fx.assemble().unwrap();
    assert_eq!(done.kept.len(), 1);
    let kept = &done.kept[0];
    assert_eq!(std::fs::read(kept.join("howto.txt")).unwrap(), b"howto");
    assert_eq!(std::fs::read(kept.join("notes.txt")).unwrap(), b"mine");
    // Only the litter went.
    let mut want = generated;
    want.extend(["howto.txt".to_string(), "notes.txt".to_string()]);
    want.sort();
    assert_eq!(files(kept), want);
    assert_sums(&kit);
}

#[test]
fn a_kit_before_format_3_holding_only_listed_files_is_not_taken_as_built() {
    let fx = Fx::new();
    let generated = format_2_kit_with_a_listed_file(&fx);
    let kit = fx.kit();
    // Nothing unlisted is left to give howto.txt away: only the format can.
    assert!(!pristine(&kit));
    // Holding a copy to the sums needs no provenance: every line, the person's too.
    let listed = sums(&kit).expect("a kit listing every file it holds has sums");
    assert_eq!(listed.get("howto.txt"), Some(&sha256_hex(b"howto")));
    assert_eq!(
        listed.keys().cloned().collect::<Vec<_>>(),
        files(&kit)
            .into_iter()
            .filter(|f| f != "SHA256SUMS" && f != ".DS_Store")
            .collect::<Vec<_>>()
    );
    fx.host(b"host v2");
    let done = fx.assemble().unwrap();
    assert_eq!(done.kept.len(), 1);
    let kept = &done.kept[0];
    assert_eq!(std::fs::read(kept.join("howto.txt")).unwrap(), b"howto");
    let mut want = generated;
    want.push("howto.txt".to_string());
    want.sort();
    assert_eq!(files(kept), want);
    assert_sums(&kit);
}

#[test]
fn a_kit_that_appears_while_the_first_one_is_built_is_kept_whole() {
    let fx = Fx::new();
    fx.full_version();
    let kit = fx.kit();
    let done = fx
        .ticking(1, &mut || {
            std::fs::create_dir_all(&kit)?;
            std::fs::write(kit.join("mine.txt"), b"mine")
        })
        .unwrap();
    assert_eq!(done.kept.len(), 1);
    assert_eq!(
        std::fs::read(done.kept[0].join("mine.txt")).unwrap(),
        b"mine"
    );
    assert_sums(&kit);
    assert!(!fx.leftovers());
}

#[test]
fn a_failed_rename_into_place_puts_the_old_kit_back() {
    let fx = Fx::new();
    fx.full_version();
    fx.assemble().unwrap();
    let before = files(&fx.kit());
    let kit_toml = std::fs::read(fx.kit().join("KIT.toml")).unwrap();
    fx.host(b"host v2");
    let (state, gone) = (fx.archive().join(".state"), fx.tmp.path().join("gone"));
    // Taking kit-new away between the swap's renames makes the second fail, as a held file
    // does on Windows.
    let r = fx.ticking(2, &mut || std::fs::rename(state.join("kit-new"), &gone));
    assert!(r.is_err());
    assert_eq!(files(&fx.kit()), before);
    assert_eq!(std::fs::read(fx.kit().join("KIT.toml")).unwrap(), kit_toml);
    assert!(!fx.leftovers());
    std::fs::remove_dir_all(&gone).unwrap();
    assert!(fx.assemble().unwrap().changed);
    assert_sums(&fx.kit());
}

/// What was in `kit/` before a run: a generated kit, one with a stray file, or one made by hand.
#[derive(Clone, Copy, Debug)]
enum Old {
    Generated,
    Stray,
    HandMade,
}

#[test]
fn a_crash_at_any_step_leaves_a_whole_kit_and_never_loses_a_file() {
    for old in [Old::Generated, Old::Stray, Old::HandMade] {
        for n in 0..4 {
            let fx = Fx::new();
            fx.full_version();
            let (kit, state) = (fx.kit(), fx.archive().join(".state"));
            let extra = fx.archive().join("kit-extra/mine.txt");
            std::fs::create_dir_all(extra.parent().unwrap()).unwrap();
            std::fs::write(&extra, b"extra").unwrap();
            match old {
                Old::Generated | Old::Stray => {
                    fx.assemble().unwrap();
                }
                Old::HandMade => std::fs::create_dir_all(&kit).unwrap(),
            }
            if !matches!(old, Old::Generated) {
                std::fs::write(kit.join("mine.txt"), b"mine").unwrap();
            }
            fx.host(b"host v2");
            let old_files = files(&kit);
            let case = format!("{old:?}, crash at tick {}", n + 1);

            // A crash: the run stops at the tick, none of its error paths run, the lock goes.
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                fx.ticking(n + 1, &mut || panic!("crash"))
            }));
            assert_eq!(r.is_err(), n < 3, "{case}");

            // Either the old or the new tree is whole: in place, or aside for `recover`.
            let new_whole = |p: &Path| p.join("KIT.toml").is_file() && listed(p).is_some();
            if kit.exists() {
                let f = files(&kit);
                assert!(f == old_files || new_whole(&kit), "{case}: {f:?}");
            } else {
                assert_eq!(files(&state.join("kit-old")), old_files, "{case}");
                assert!(new_whole(&state.join("kit-new")), "{case}");
            }

            // The next run finishes: a generated kit, every file a person put anywhere kept.
            fx.assemble().unwrap();
            assert_sums(&kit);
            assert_eq!(std::fs::read(kit.join(HOST)).unwrap(), b"host v2", "{case}");
            assert_eq!(std::fs::read(&extra).unwrap(), b"extra", "{case}");
            let kept = fx.kept();
            if matches!(old, Old::Generated) {
                assert!(kept.is_empty(), "{case}");
            } else {
                assert_eq!(kept.len(), 1, "{case}");
                assert_eq!(std::fs::read(kept[0].join("mine.txt")).unwrap(), b"mine");
            }
            assert!(!fx.leftovers(), "{case}");
            assert!(!fx.assemble().unwrap().changed, "{case}");
        }
    }
}

#[test]
fn leftovers_of_a_crash_are_cleaned_or_kept_even_when_nothing_changed() {
    let fx = Fx::new();
    fx.full_version();
    fx.assemble().unwrap();
    let state = fx.archive().join(".state");
    // A build cut short lists what it wrote; kit-new holds nothing else.
    std::fs::create_dir_all(state.join("kit-new/sub")).unwrap();
    std::fs::write(
        state.join("kit-new/SHA256SUMS"),
        format!("{}  sub/junk\n", sha256_hex(b"junk")),
    )
    .unwrap();
    std::fs::write(state.join("kit-new/sub/junk"), b"junk").unwrap();
    let done = fx.assemble().unwrap();
    assert!(!done.changed && done.kept.is_empty());
    assert!(!fx.leftovers());

    // A crash while the sums were written tears their last line; no file it names exists yet.
    std::fs::create_dir_all(state.join("kit-new")).unwrap();
    let h = sha256_hex(b"x");
    std::fs::write(
        state.join("kit-new/SHA256SUMS"),
        format!("{h}  README.txt\n{}", &h[..20]),
    )
    .unwrap();
    let done = fx.assemble().unwrap();
    assert!(!done.changed && done.kept.is_empty(), "{:?}", done.kept);
    assert!(!fx.leftovers());

    // kit/ gone mid-swap with an incomplete new tree: the old one comes back.
    std::fs::rename(fx.kit(), state.join("kit-old")).unwrap();
    std::fs::create_dir_all(state.join("kit-new")).unwrap();
    assert!(!fx.assemble().unwrap().changed);
    assert!(fx.kit().join("KIT.toml").is_file());
    assert!(!fx.leftovers());

    // Anything else in kit-old or kit-new is no build and no kit of ours: kept, not deleted.
    std::fs::create_dir_all(state.join("kit-old")).unwrap();
    std::fs::write(state.join("kit-old/mine.txt"), b"mine").unwrap();
    std::fs::create_dir_all(state.join("kit-new")).unwrap();
    std::fs::write(state.join("kit-new/other.txt"), b"other").unwrap();
    let done = fx.assemble().unwrap();
    assert_eq!(done.kept.len(), 2);
    assert!(!fx.leftovers());
    let all: Vec<String> = done.kept.iter().flat_map(|k| files(k)).collect();
    assert!(all.contains(&"mine.txt".to_string()) && all.contains(&"other.txt".to_string()));

    // A disposal cut short after its last unlink leaves an empty kit-old: no one's files.
    std::fs::create_dir_all(state.join("kit-old")).unwrap();
    let done = fx.assemble().unwrap();
    assert!(!done.changed && done.kept.is_empty());
    assert!(!fx.leftovers());
    assert_eq!(fx.kept().len(), 2);
}

#[cfg(unix)]
#[test]
fn a_kept_tree_never_follows_a_link_put_in_for_kit_extra() {
    let fx = Fx::new();
    fx.full_version();
    fx.assemble().unwrap();
    std::fs::write(fx.kit().join("mine.txt"), b"mine").unwrap();
    let elsewhere = fx.tmp.path().join("elsewhere");
    std::fs::create_dir_all(&elsewhere).unwrap();
    std::os::unix::fs::symlink(&elsewhere, fx.archive().join("kit-extra")).unwrap();
    fx.host(b"host v2");
    let err = format!("{:#}", fx.assemble().err().unwrap());
    assert!(err.contains("not a plain directory"), "{err}");
    assert_eq!(files(&elsewhere), Vec::<String>::new());
    // The new kit is in; the old one waits in kit-old for a kit-extra/ it can go to.
    assert_eq!(std::fs::read(fx.kit().join(HOST)).unwrap(), b"host v2");
    let old = fx.archive().join(".state/kit-old");
    assert_eq!(std::fs::read(old.join("mine.txt")).unwrap(), b"mine");
    std::fs::remove_file(fx.archive().join("kit-extra")).unwrap();
    let done = fx.assemble().unwrap();
    assert_eq!(done.kept.len(), 1);
    assert_eq!(
        std::fs::read(done.kept[0].join("mine.txt")).unwrap(),
        b"mine"
    );
    assert!(!fx.leftovers());
}

#[test]
fn a_stop_while_waiting_for_the_kit_lock_ends_the_run_with_the_old_kit() {
    let fx = Fx::new();
    fx.full_version();
    fx.assemble().unwrap();
    let before = files(&fx.kit());
    let kit_toml = std::fs::read(fx.kit().join("KIT.toml")).unwrap();
    fx.host(b"host v2");
    let stopped = || -> Result<File> {
        status::lock_or_stop(&fx.lock(), &|| true)?.ok_or_else(|| anyhow!("stopped"))
    };
    let run = |tick: &mut dyn FnMut() -> io::Result<()>| {
        assemble_with(
            &fx.archive(),
            &set(),
            &fx.bins(),
            &stopped,
            Timestamp::now(),
            tick,
        )
    };
    // Before the build, and with the build done, before the swap.
    let held = status::lock(&fx.lock()).unwrap();
    let err = run(&mut || Ok(())).err().unwrap().to_string();
    assert_eq!(err, "stopped");
    drop(held);
    let mut held = None;
    let err = run(&mut || {
        held.get_or_insert_with(|| status::lock(&fx.lock()).unwrap());
        Ok(())
    })
    .err()
    .unwrap()
    .to_string();
    assert_eq!(err, "stopped");
    drop(held);
    assert_eq!(files(&fx.kit()), before);
    assert_eq!(std::fs::read(fx.kit().join("KIT.toml")).unwrap(), kit_toml);
    assert!(!fx.leftovers());
    assert!(fx.assemble().unwrap().changed);
}

#[test]
fn copy_and_assembly_serialize_on_the_kit_lock() {
    let fx = Fx::new();
    fx.full_version();
    fx.assemble().unwrap();
    let kit_toml = std::fs::read(fx.kit().join("KIT.toml")).unwrap();
    fx.host(b"host v2");
    let held = status::lock(&fx.lock()).unwrap();
    std::thread::scope(|s| {
        let run = s.spawn(|| fx.assemble().unwrap());
        std::thread::sleep(std::time::Duration::from_millis(200));
        assert_eq!(
            std::fs::read(fx.kit().join("KIT.toml")).unwrap(),
            kit_toml,
            "no swap while the copy lane holds the kit"
        );
        drop(held);
        assert!(run.join().unwrap().changed);
    });
    assert_eq!(std::fs::read(fx.kit().join(HOST)).unwrap(), b"host v2");
}

#[cfg(unix)]
#[test]
fn links_and_fifos_in_kit_are_kept_whole_and_never_followed_or_waited_on() {
    fn outside(fx: &Fx) -> PathBuf {
        fx.tmp.path().join("outside")
    }
    type Plant = (&'static str, fn(&Fx));
    let plants: [Plant; 4] = [
        ("a link for a listed file", |fx| {
            std::fs::remove_file(fx.kit().join("README.txt")).unwrap();
            std::os::unix::fs::symlink(outside(fx).join("f"), fx.kit().join("README.txt")).unwrap();
        }),
        ("a link for a listed directory", |fx| {
            std::fs::remove_dir_all(fx.kit().join("scripts")).unwrap();
            std::os::unix::fs::symlink(outside(fx), fx.kit().join("scripts")).unwrap();
        }),
        ("a FIFO for a listed file", |fx| {
            std::fs::remove_file(fx.kit().join("README.txt")).unwrap();
            crate::testutil::fifo(&fx.kit().join("README.txt"));
        }),
        ("a FIFO beside them", |fx| {
            crate::testutil::fifo(&fx.kit().join("pipe"));
        }),
    ];
    for (what, plant) in plants {
        let fx = Fx::new();
        fx.full_version();
        fx.assemble().unwrap();
        std::fs::create_dir_all(outside(&fx)).unwrap();
        std::fs::write(outside(&fx).join("f"), b"outside").unwrap();
        std::fs::write(outside(&fx).join("restore.sh"), b"outside").unwrap();
        plant(&fx);
        // Equal inputs: the check reads every listed file, and must not wait on a FIFO.
        let done = fx.assemble().unwrap();
        assert!(done.changed, "{what}");
        assert_eq!(done.kept.len(), 1, "{what}");
        assert_sums(&fx.kit());
        assert_eq!(files(&outside(&fx)), ["f", "restore.sh"], "{what}");
        for f in ["f", "restore.sh"] {
            assert_eq!(std::fs::read(outside(&fx).join(f)).unwrap(), b"outside");
        }
    }
}

#[cfg(unix)]
#[test]
fn removal_never_follows_a_link_put_in_for_a_directory() {
    let tmp = TempDir::new();
    let (tree, outside) = (tmp.path().join("tree"), tmp.path().join("outside"));
    std::fs::create_dir_all(&tree).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("f"), b"outside").unwrap();
    std::os::unix::fs::symlink(&outside, tree.join("d")).unwrap();
    assert!(platform::remove_beneath(&tree, "d/f", false).is_err());
    assert_eq!(std::fs::read(outside.join("f")).unwrap(), b"outside");
    std::os::unix::fs::symlink(&tree, tmp.path().join("via")).unwrap();
    assert!(platform::remove_beneath(&tmp.path().join("via"), "d", false).is_err());
    assert!(std::fs::symlink_metadata(tree.join("d")).is_ok());
    // Nor climbs out of the base.
    std::fs::create_dir_all(tree.join("sub")).unwrap();
    for rel in ["sub/../../outside/f", "../outside/f", "sub//f", "./sub"] {
        assert!(
            platform::remove_beneath(&tree, rel, false).is_err(),
            "{rel}"
        );
    }
    assert_eq!(std::fs::read(outside.join("f")).unwrap(), b"outside");
}

#[cfg(unix)]
#[test]
fn a_fifo_or_link_for_an_input_is_refused_without_waiting() {
    let fx = Fx::new();
    let v = fx.full_version();
    std::fs::remove_file(v.join(MUSL)).unwrap();
    crate::testutil::fifo(&v.join(MUSL));
    let err = fx.assemble().err().unwrap().to_string();
    assert!(err.contains("not a plain file"), "{err}");
    std::fs::remove_file(v.join(MUSL)).unwrap();
    std::os::unix::fs::symlink(fx.tmp.path().join("host"), v.join(MUSL)).unwrap();
    let err = fx.assemble().err().unwrap().to_string();
    assert!(err.contains("not a plain file"), "{err}");
    assert!(!fx.kit().exists());
    assert!(!fx.leftovers());
}

#[test]
fn restore_bat_never_takes_the_gui_for_the_cli() {
    fn glob(p: &str, s: &str) -> bool {
        match p.split_once('*') {
            None => p == s,
            Some((head, rest)) => s.strip_prefix(head).is_some_and(|s| {
                (0..=s.len()).any(|i| s.is_char_boundary(i) && glob(rest, &s[i..]))
            }),
        }
    }
    let (_, bat) = EMBEDDED
        .iter()
        .find(|(rel, _)| *rel == "scripts/restore.bat")
        .unwrap();
    let pats: Vec<&str> = bat
        .lines()
        .filter_map(|l| l.split_once(r"\preserver\host\"))
        .map(|(_, p)| p.split('"').next().unwrap())
        .collect();
    assert_eq!(pats.len(), 1, "{pats:?}");
    for arch in ["x86_64", "aarch64"] {
        let takes = |name: &str| pats.iter().any(|p| glob(&p.replace("%~1", arch), name));
        assert!(
            takes(&format!("preserver-{arch}-pc-windows-msvc.exe")),
            "{pats:?}"
        );
        assert!(
            !takes(&format!("preserver-gui-{arch}-pc-windows-msvc.exe")),
            "{pats:?}"
        );
    }
}

// cmd re-reads a running batch file at a saved offset after every command, so restore.bat must
// leave the drive's file before anything waits for a password, and from then on read only the
// run dir's copies. Nothing on this host runs cmd, so this holds the text to that shape.
#[test]
fn restore_bat_runs_from_its_checked_copy() {
    let (_, bat) = EMBEDDED
        .iter()
        .find(|(rel, _)| *rel == "scripts/restore.bat")
        .unwrap();
    let lines: Vec<&str> = bat.lines().map(str::trim).collect();
    let at = |l: &str| lines.iter().position(|x| *x == l).unwrap();
    let chain = lines
        .iter()
        .position(|l| l.starts_with(r#"call "%%PRESERVER_KIT_RUN%%\restore.bat" & "#))
        .expect("no chain to the copy");
    let copied = at(":copied");
    assert!(chain < copied);
    // The copy is called with no arguments, so it must find its branch before the usage check.
    assert!(
        at(r#"if defined PRESERVER_KIT_RUN if /i "%~dp0"=="%PRESERVER_KIT_RUN%\" goto copied"#)
            < at(r#"if "%~2"=="" ("#)
    );
    for (from, to) in [
        (
            r#"set "PRESERVER_KIT_FILE=%~f1""#,
            r#"set "FILE=%PRESERVER_KIT_FILE%""#,
        ),
        (
            r#"set "PRESERVER_KIT_DEST=%~f2""#,
            r#"set "DEST=%PRESERVER_KIT_DEST%""#,
        ),
    ] {
        assert!(at(from) < chain && copied < at(to), "{from} -> {to}");
    }
    // The drive file's run ends on the chain's own line, parsed before the copy runs, both when
    // the copy returns and when it cannot start (RUN, which the copy removes, is still there).
    let l = lines[chain];
    assert!(
        l.contains(r#" & if exist "%RUN%\restore.bat" (echo "#)
            && l.contains(r#" & rd /s /q "%RUN%" 2>nul & exit /b 1) else exit /b"#)
            && l.ends_with(" else exit /b"),
        "{l}"
    );
    assert!(at(r#"call :fetch "scripts/restore.bat" restore.bat || ("#) < chain);
    // Before the chain nothing waits for the person, and after it the drive's SHA256SUMS is gone.
    for (i, l) in lines.iter().enumerate() {
        if l.contains(r"%KIT%\SHA256SUMS") {
            assert!(i < chain, "line {i} reads the drive's SHA256SUMS: {l}");
        }
        if i < chain && !l.starts_with("rem") {
            for prompt in ["preserver.exe", "age.exe", "set /p", "pause"] {
                assert!(!l.contains(prompt), "line {i} runs before the copy: {l}");
            }
        }
    }
    assert!(
        lines
            .iter()
            .any(|l| l.contains(r#"findstr /l /c:"  %~1" "%%RUN%%\SHA256SUMS""#))
    );
    // The copy deletes itself with RUN: the exit must be on the same line, already parsed.
    let rd: Vec<&&str> = lines[copied..]
        .iter()
        .filter(|l| l.starts_with(r#"rd /s /q "%RUN%""#))
        .collect();
    assert_eq!(rd, [&r#"rd /s /q "%RUN%" 2>nul & exit /b %RC%"#]);
    // DEST loses a trailing backslash (a drive root gets a dot) before preserver.exe sees it.
    let fix = at(r#"if "%DEST:~-1%"=="\" ("#);
    assert_eq!(
        lines[fix + 1],
        r#"if "%DEST:~-2,1%"==":" (set "DEST=%DEST%.") else set "DEST=%DEST:~0,-1%""#
    );
    assert!(at(r#"set "DEST=%PRESERVER_KIT_DEST%""#) < fix);
    let run = lines
        .iter()
        .position(|l| l.contains(r#"preserver.exe" restore -- "%FILE%" "%DEST%""#))
        .unwrap();
    assert!(fix < run);
}

// call parses its command a second time, doubling every caret and expanding percent signs again,
// and a for /f command runs in a cmd /c that expands them again too: a path expanded before that
// (C:\a^b, C:\100%x\, a profile path holding either) arrives changed. Such a path may only be
// named as %%VAR%%, which the second pass expands.
#[test]
fn restore_bat_never_reparses_a_path() {
    let (_, bat) = EMBEDDED
        .iter()
        .find(|(rel, _)| *rel == "scripts/restore.bat")
        .unwrap();
    let paths = [
        "%RUN%",
        "%KIT%",
        "%FILE%",
        "%DEST%",
        "%D%",
        "%ID%",
        "%OUT%",
        "%LOCALAPPDATA%",
        "%PRESERVER_KIT",
        "%~f",
        "%~d",
        "%~p",
    ];
    let mut seen = 0;
    for l in bat.lines().map(str::trim).filter(|l| !l.starts_with("rem")) {
        let reparsed = [
            l.find("call ").map(|i| {
                let call = &l[i..];
                let end = [" & ", " || "]
                    .iter()
                    .filter_map(|sep| call.find(sep))
                    .min();
                &call[..end.unwrap_or(call.len())]
            }),
            l.find("in ('")
                .map(|i| l[i..].split("')").next().unwrap_or_default()),
        ];
        for part in reparsed.into_iter().flatten() {
            seen += 1;
            // %%NAME%% is expanded by the second pass itself; only a single % was expanded before.
            let single = part.replace("%%", "\u{0}");
            for p in paths {
                assert!(!single.contains(p), "{p} is parsed twice: {l}");
            }
        }
    }
    assert!(seen >= 8, "{seen}");
}

// cmd expands percent signs in a whole for command before it runs, then scans the body again
// for loop variables on every pass: a path expanded into a body (a nested for's in () set
// included, which is the outer body) loses a %n or %~nn it holds to the loop value. A path may
// only stand in the in () set of a for that is not itself inside a body.
#[test]
fn restore_bat_keeps_paths_out_of_for_bodies() {
    let (_, bat) = EMBEDDED
        .iter()
        .find(|(rel, _)| *rel == "scripts/restore.bat")
        .unwrap();
    let paths = [
        "%RUN%",
        "%KIT%",
        "%FILE%",
        "%DEST%",
        "%D%",
        "%ID%",
        "%OUT%",
        "%LOCALAPPDATA%",
        "%PRESERVER_KIT",
        "%~f",
        "%~d",
        "%~p",
    ];
    let lines: Vec<&str> = bat
        .lines()
        .map(str::trim)
        .filter(|l| !l.starts_with("rem"))
        .collect();
    let mut seen = 0;
    for (i, l) in lines.iter().enumerate() {
        let Some(at) = l
            .match_indices("for ")
            .map(|(at, _)| at)
            .find(|&at| matches!(l.as_bytes().get(at + 4), Some(b'%' | b'/')))
        else {
            continue;
        };
        let (_, first) = l[at..].split_once(" do ").expect("a for without do");
        let mut body = vec![first];
        if first.ends_with('(') {
            body.extend(lines[i + 1..].iter().take_while(|l| **l != ")"));
        }
        seen += 1;
        for part in body {
            let single = part.replace("%%", "\u{0}");
            for p in paths {
                assert!(!single.contains(p), "{p} is expanded into a for body: {l}");
            }
        }
    }
    assert!(seen >= 8, "{seen}");
}

#[test]
fn a_fetched_file_on_a_generated_name_is_refused_and_left_intact() {
    let fx = Fx::new();
    let v = fx.version(
        "2026-12-01",
        &[
            (AGE, b"age tarball"),
            ("age/sigsum/trust-policy", b"upstream"),
        ],
    );
    let err = format!("{:#}", fx.assemble().err().unwrap());
    assert!(err.contains("trust-policy"), "{err}");
    assert_eq!(
        std::fs::read(v.join("age/sigsum/trust-policy")).unwrap(),
        b"upstream"
    );
    assert!(!fx.kit().exists());
    assert!(!fx.leftovers());
}

#[test]
fn the_running_binary_is_readable_and_named_for_this_target() {
    let bins = running().unwrap();
    assert_eq!(
        bins[0].name,
        format!(
            "preserver-{}{}",
            host_triple(),
            std::env::consts::EXE_SUFFIX
        )
    );
    let mut f = File::open(&bins[0].path).unwrap();
    assert_eq!(hash_into(&mut f, io::sink()).unwrap().len(), 64);
}

#[test]
fn without_a_version_the_kit_has_the_host_binary_and_scripts() {
    let fx = Fx::new();
    assert!(fx.assemble().unwrap().changed);
    let f = files(&fx.kit());
    assert!(f.contains(&HOST.to_string()));
    assert!(f.contains(&"scripts/restore.sh".to_string()));
    assert!(!f.iter().any(|x| x.starts_with("age/")), "{f:?}");
    let kf = fx.kit_file();
    assert_eq!(kf.fetched, "");
    assert_eq!(kf.missing.len(), 1, "{:?}", kf.missing);
    assert!(kf.missing[0].contains("no verified inputs"));
    assert_sums(&fx.kit());
}

#[test]
fn a_corrupt_version_is_refused_and_the_old_kit_stays() {
    let fx = Fx::new();
    fx.full_version();
    fx.assemble().unwrap();
    let before = files(&fx.kit());

    // A SET.toml that its sums do not list as it is.
    let v = fx.version("2026-12-03", &[(AGE, b"age tarball")]);
    std::fs::write(v.join("SET.toml"), b"set = \"other\"\n").unwrap();
    let err = fx.assemble().err().unwrap().to_string();
    assert!(err.contains("SET.toml does not match"), "{err}");
    assert_eq!(files(&fx.kit()), before);
    assert!(!fx.leftovers());
}

#[cfg(unix)]
#[test]
fn links_in_the_archive_paths_are_refused() {
    let fx = Fx::new();
    let elsewhere = fx.tmp.path().join("elsewhere");
    std::fs::create_dir_all(&elsewhere).unwrap();
    std::os::unix::fs::symlink(&elsewhere, fx.kit()).unwrap();
    let err = fx.assemble().err().unwrap().to_string();
    assert!(err.contains("not a plain directory"), "{err}");
    assert_eq!(files(&elsewhere), Vec::<String>::new());
}

#[test]
fn sources_never_land_on_reserved_names() {
    assert_eq!(dest("preserver").unwrap(), "preserver/release");
    assert_eq!(dest("age").unwrap(), "age");
    for bad in [
        "scripts",
        "offline",
        "KIT.toml",
        "README.txt",
        "SHA256SUMS",
        "../x",
        "",
    ] {
        assert!(dest(bad).is_err(), "{bad}");
    }
}

#[test]
fn the_dry_run_layout_names_every_file() {
    let fetched = vec![
        (
            "age".to_string(),
            "age-v1.4.0-linux-amd64.tar.gz".to_string(),
        ),
        (
            "age".to_string(),
            "age-v1.4.0-linux-amd64.tar.gz.proof".to_string(),
        ),
        ("preserver".to_string(), "SHA256SUMS".to_string()),
        ("preserver".to_string(), "SHA256SUMS".to_string()),
    ];
    let bins = [Bin {
        name: "preserver-test".into(),
        path: PathBuf::new(),
    }];
    let l = layout(&set(), &fetched, &bins).unwrap();
    for want in [
        "KIT.toml",
        "SHA256SUMS",
        "README.txt",
        "scripts/restore.sh",
        "scripts/offline-dnf.sh",
        "scripts/make-ks.sh",
        "scripts/ventoy-stick.sh",
        "scripts/build-live.sh",
        "scripts/rebuild-srpm.sh",
        "scripts/recipes/go.sh",
        FEDORA_KEY,
        AGE,
        "age/sigsum/trust-policy",
        "preserver/release/SHA256SUMS",
        "preserver/host/preserver-test",
    ] {
        assert!(l.iter().any(|x| x == want), "{want}: {l:?}");
    }
    assert_eq!(
        l.iter()
            .filter(|x| *x == "preserver/release/SHA256SUMS")
            .count(),
        1
    );
}

#[test]
fn embedded_text_is_plain_with_fixed_line_ends_whatever_the_checkout() {
    let texts = generated(&set(), &|_| false, &mut Vec::new()).unwrap();
    assert_eq!(
        texts.len(),
        EMBEDDED.len() + 1,
        "the embedded files and the Fedora key"
    );
    for (rel, bytes) in &texts {
        assert!(bytes.is_ascii(), "{rel}");
        let text = std::str::from_utf8(bytes).unwrap();
        if Path::new(rel).extension() == Some("bat".as_ref()) {
            let stray = text.replace("\r\n", "").contains(['\r', '\n']);
            assert!(text.contains("\r\n") && !stray, "{rel}: CRLF only");
        } else {
            assert!(!text.contains('\r'), "{rel}: LF only");
        }
    }
    assert!(host_triple().contains(std::env::consts::ARCH));
}

/// A toolchain recipe finds its files under `public/toolchains/<version>/<name>/`, so each one
/// must be named after a source the compiled-in catalog fetches into that set: a recipe whose
/// source is renamed, disabled or dropped could never run, and must go with it.
#[test]
fn every_recipe_names_an_enabled_toolchains_source() {
    let catalog = crate::catalog::Catalog::embedded().unwrap();
    let toolchains = catalog
        .sets
        .iter()
        .find(|s| s.name == "toolchains")
        .expect("the catalog has a toolchains set");
    let recipes: Vec<&str> = EMBEDDED
        .iter()
        .filter_map(|(rel, _)| rel.strip_prefix("scripts/recipes/"))
        .filter(|f| *f != "lib.sh")
        .map(|f| f.strip_suffix(".sh").expect("a recipe is a .sh file"))
        .collect();
    assert_eq!(recipes, ["go", "zig", "node", "rust", "gcc", "musl"]);
    for r in recipes {
        let s = toolchains.sources.iter().find(|s| s.name == r);
        let s = s.unwrap_or_else(|| panic!("recipe {r}: no such toolchains source"));
        assert!(s.on(), "recipe {r}: its source is disabled");
        assert!(
            !s.kind().in_place(),
            "recipe {r}: its source is not versioned"
        );
    }
}
