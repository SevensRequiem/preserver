use super::*;
use crate::catalog::Source;
use crate::public::versioned::{PlanEntry, SetSource};
use crate::testutil::TempDir;

const KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIM1WpnEswJLPzvXJDiswowy48U+G+G1kmgwUE2eaRHZG";
const AGE: &str = "age/age-v1.4.0-linux-amd64.tar.gz";
const MUSL: &str = "preserver/preserver-x86_64-unknown-linux-musl";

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

    fn assemble(&self) -> Result<Outcome> {
        assemble(&self.archive(), &set(), &self.bins(), Timestamp::now())
    }

    /// An assembly that fails at its `n`th step, as a crash there would leave it.
    fn crash(&self, n: usize, exch: bool) -> Result<Outcome> {
        let mut calls = 0;
        assemble_with(
            &self.archive(),
            &set(),
            &self.bins(),
            Timestamp::now(),
            exch,
            &mut || {
                calls += 1;
                if calls > n {
                    Err(io::Error::other("crash"))
                } else {
                    Ok(())
                }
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

/// Every file of the kit but `SHA256SUMS` and `extra/` is listed, with the hash of its bytes.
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
        .filter(|f| f != "SHA256SUMS" && !f.starts_with("extra/"))
        .collect();
    assert_eq!(listed, want);
}

#[test]
fn assembles_the_layout_with_sums_and_kit_toml_last() {
    let fx = Fx::new();
    fx.full_version();
    assert!(matches!(fx.assemble().unwrap(), Outcome::Assembled));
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
            "preserver/host/preserver-x86_64-unknown-linux-gnu",
            "preserver/release/SHA256SUMS",
            "preserver/release/SHA256SUMS.mldsa65",
            "preserver/release/preserver-x86_64-unknown-linux-musl",
            "scripts/common.sh",
            "scripts/install-preserver.sh",
            "scripts/restore-github.sh",
            "scripts/restore.bat",
            "scripts/restore.sh",
        ]
    );
    assert_sums(&kit);
    assert_eq!(std::fs::read(kit.join(AGE)).unwrap(), b"age tarball");
    assert_eq!(
        std::fs::read(kit.join("preserver/host/preserver-x86_64-unknown-linux-gnu")).unwrap(),
        b"host v1"
    );
    assert_eq!(
        std::fs::read_to_string(kit.join("age/sigsum/trust-policy")).unwrap(),
        keys::SIGSUM_POLICIES[0].1
    );
    assert_eq!(
        std::fs::read_to_string(kit.join("age/sigsum/age-sigsum-key.pub")).unwrap(),
        format!("{KEY}\n")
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
        assert_eq!(ino(&kit.join(AGE)), ino(&input), "a hard link");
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
}

#[test]
fn equal_inputs_skip_and_a_new_host_binary_reassembles() {
    let fx = Fx::new();
    fx.full_version();
    fx.assemble().unwrap();
    let before = std::fs::read(fx.kit().join("KIT.toml")).unwrap();
    assert!(matches!(fx.assemble().unwrap(), Outcome::Unchanged));
    assert_eq!(std::fs::read(fx.kit().join("KIT.toml")).unwrap(), before);

    fx.host(b"host v2");
    assert!(matches!(fx.assemble().unwrap(), Outcome::Assembled));
    assert_eq!(
        std::fs::read(
            fx.kit()
                .join("preserver/host/preserver-x86_64-unknown-linux-gnu")
        )
        .unwrap(),
        b"host v2"
    );
    assert_ne!(
        fx.kit_file().inputs,
        toml::from_str::<KitFile>(std::str::from_utf8(&before).unwrap())
            .unwrap()
            .inputs
    );
    assert_sums(&fx.kit());

    // A new fetched version re-assembles too.
    fx.version("2026-12-02", &[(AGE, b"age tarball 2")]);
    assert!(matches!(fx.assemble().unwrap(), Outcome::Assembled));
    assert_eq!(fx.kit_file().fetched, "2026-12-02");
    assert_eq!(fx.kit_file().missing, ["preserver: not fetched yet"]);
    assert!(!fx.kit().join("preserver/release").exists());
}

#[test]
fn extra_survives_every_assembly() {
    let fx = Fx::new();
    fx.full_version();
    fx.assemble().unwrap();
    let extra = fx.kit().join("extra");
    std::fs::create_dir_all(extra.join("notes")).unwrap();
    std::fs::write(extra.join("notes/howto.txt"), b"hand placed").unwrap();
    std::fs::write(extra.join("top.bin"), b"top").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("top.bin", extra.join("link")).unwrap();
    for host in [b"host v2", b"host v3"] {
        fx.host(host);
        assert!(matches!(fx.assemble().unwrap(), Outcome::Assembled));
        assert_eq!(
            std::fs::read(extra.join("notes/howto.txt")).unwrap(),
            b"hand placed"
        );
        assert_eq!(std::fs::read(extra.join("top.bin")).unwrap(), b"top");
        #[cfg(unix)]
        assert_eq!(
            std::fs::read_link(extra.join("link")).unwrap(),
            Path::new("top.bin")
        );
        assert_sums(&fx.kit());
    }
}

#[test]
fn a_kit_that_disagrees_with_its_sums_is_assembled_again_with_equal_inputs() {
    let fx = Fx::new();
    fx.full_version();
    fx.assemble().unwrap();
    let readme = fx.kit().join("README.txt");
    let want = std::fs::read(&readme).unwrap();
    std::fs::write(&readme, b"edited by hand").unwrap();
    assert!(matches!(fx.assemble().unwrap(), Outcome::Assembled));
    assert_eq!(std::fs::read(&readme).unwrap(), want);
    assert_sums(&fx.kit());
    assert!(matches!(fx.assemble().unwrap(), Outcome::Unchanged));
}

/// An assembly that runs `at` on its `n`th tick: the first is after `carry` read the old tree,
/// the last (the third with an exchange, the fourth without) right before the old tree goes.
fn assemble_ticking(fx: &Fx, exch: bool, at: usize, f: &dyn Fn()) -> Result<Outcome> {
    let mut calls = 0;
    assemble_with(
        &fx.archive(),
        &set(),
        &fx.bins(),
        Timestamp::now(),
        exch,
        &mut || {
            calls += 1;
            if calls == at {
                f();
            }
            Ok(())
        },
    )
}

#[test]
fn files_added_while_the_kit_is_assembled_are_kept() {
    for exch in [true, false] {
        let fx = Fx::new();
        fx.full_version();
        fx.assemble().unwrap();
        let kit = fx.kit();
        std::fs::create_dir_all(kit.join("extra")).unwrap();
        std::fs::write(kit.join("extra/x.txt"), b"x v1").unwrap();
        fx.host(b"host v2");
        assemble_ticking(&fx, exch, 1, &|| {
            std::fs::create_dir_all(kit.join("extra/late")).unwrap();
            std::fs::write(kit.join("extra/late/notes.tar"), b"moved in").unwrap();
            std::fs::write(kit.join("stray.txt"), b"stray").unwrap();
            // Saved by an editor that writes a new file and renames it over the old one.
            std::fs::write(kit.join("extra/x.new"), b"x v2").unwrap();
            std::fs::rename(kit.join("extra/x.new"), kit.join("extra/x.txt")).unwrap();
        })
        .unwrap();
        for (rel, data) in [
            ("late/notes.tar", &b"moved in"[..]),
            ("stray.txt", b"stray"),
            ("x.txt", b"x v1"),
            ("x.txt.kept", b"x v2"),
        ] {
            assert_eq!(
                std::fs::read(kit.join("extra").join(rel)).unwrap(),
                data,
                "exch {exch}: {rel}"
            );
        }
        assert!(!kit.join("stray.txt").exists());
        assert_sums(&kit);
        assert!(!fx.leftovers(), "exch {exch}");
    }
}

#[cfg(unix)]
#[test]
fn an_old_kit_whose_files_cannot_be_moved_is_kept_whole() {
    use std::os::unix::fs::PermissionsExt;
    for exch in [true, false] {
        let fx = Fx::new();
        fx.full_version();
        fx.assemble().unwrap();
        let (kit, state) = (fx.kit(), fx.archive().join(".state"));
        std::fs::create_dir_all(kit.join("extra")).unwrap();
        fx.host(b"host v2");
        let mode = |p: &Path, m| std::fs::set_permissions(p, std::fs::Permissions::from_mode(m));
        let (last, aside) = if exch {
            (3, state.join("kit-new"))
        } else {
            (4, state.join("kit-old"))
        };
        // A shell still inside the old extra/ writes there; the new one refuses the move.
        let r = assemble_ticking(&fx, exch, last, &|| {
            std::fs::write(aside.join("extra/late.txt"), b"late").unwrap();
            mode(&kit.join("extra"), 0o555).unwrap();
        });
        let refused = File::create_new(kit.join("extra/probe")).is_err();
        mode(&kit.join("extra"), 0o755).unwrap();
        if !refused {
            continue; // root ignores the mode
        }
        let err = format!("{:#}", r.err().unwrap());
        assert!(err.contains("the old kit is kept at"), "{err}");
        let kept: Vec<_> = std::fs::read_dir(&state)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with("kit-kept-"))
            .collect();
        assert_eq!(kept.len(), 1, "exch {exch}");
        assert_eq!(
            std::fs::read(kept[0].path().join("extra/late.txt")).unwrap(),
            b"late"
        );
        assert!(!fx.leftovers(), "exch {exch}");
        assert_sums(&kit);
    }
}

#[test]
fn files_a_person_adds_to_a_generated_kit_move_to_extra() {
    let fx = Fx::new();
    fx.full_version();
    fx.assemble().unwrap();
    let kit = fx.kit();
    std::fs::write(kit.join("notes.txt"), b"mine").unwrap();
    std::fs::write(kit.join("age/age-v1.3.0-linux-amd64.tar.gz"), b"older age").unwrap();
    std::fs::create_dir_all(kit.join("tools/sub")).unwrap();
    std::fs::write(kit.join("tools/sub/x.sh"), b"echo x").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("notes.txt", kit.join("notes.link")).unwrap();
    for host in [b"host v2", b"host v3"] {
        fx.host(host);
        assert!(matches!(fx.assemble().unwrap(), Outcome::Assembled));
        for (rel, data) in [
            ("notes.txt", &b"mine"[..]),
            ("age/age-v1.3.0-linux-amd64.tar.gz", b"older age"),
            ("tools/sub/x.sh", b"echo x"),
        ] {
            assert_eq!(std::fs::read(kit.join("extra").join(rel)).unwrap(), data);
            assert!(!kit.join(rel).exists(), "{rel} left outside extra/");
        }
        #[cfg(unix)]
        assert_eq!(
            std::fs::read_link(kit.join("extra/notes.link")).unwrap(),
            Path::new("notes.txt")
        );
        assert_sums(&kit);
        assert!(!fx.leftovers());
    }

    // A stray whose extra/ name is taken fails the assembly; nothing is overwritten or lost.
    let before = files(&kit);
    std::fs::write(kit.join("notes.txt"), b"newer notes").unwrap();
    fx.host(b"host v4");
    let err = format!("{:#}", fx.assemble().err().unwrap());
    assert!(err.contains("both exist"), "{err}");
    assert_eq!(
        std::fs::read(kit.join("notes.txt")).unwrap(),
        b"newer notes"
    );
    assert_eq!(std::fs::read(kit.join("extra/notes.txt")).unwrap(), b"mine");
    let mut want = before;
    want.push("notes.txt".into());
    want.sort();
    assert_eq!(files(&kit), want);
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
    let mut calls = 0;
    // The third tick is the one between the rename path's two renames: taking kit-new away
    // there makes the second rename fail, as a held file does on Windows.
    let r = assemble_with(
        &fx.archive(),
        &set(),
        &fx.bins(),
        Timestamp::now(),
        false,
        &mut || {
            calls += 1;
            if calls == 3 {
                std::fs::rename(state.join("kit-new"), &gone)?;
            }
            Ok(())
        },
    );
    assert!(r.is_err());
    assert_eq!(files(&fx.kit()), before);
    assert_eq!(std::fs::read(fx.kit().join("KIT.toml")).unwrap(), kit_toml);
    assert!(!fx.leftovers());
    std::fs::remove_dir_all(&gone).unwrap();
    assert!(matches!(fx.assemble().unwrap(), Outcome::Assembled));
    assert_sums(&fx.kit());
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
        let takes = |name: &str| pats.iter().any(|p| glob(&p.replace("%%a", arch), name));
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

#[test]
fn a_hand_made_kit_becomes_extra() {
    let fx = Fx::new();
    fx.full_version();
    let kit = fx.kit();
    std::fs::create_dir_all(kit.join("tools")).unwrap();
    std::fs::write(kit.join("tools/rescue.sh"), b"echo hi").unwrap();
    std::fs::write(kit.join("README.txt"), b"my own readme").unwrap();
    assert!(matches!(fx.assemble().unwrap(), Outcome::Assembled));
    assert_eq!(
        std::fs::read(kit.join("extra/tools/rescue.sh")).unwrap(),
        b"echo hi"
    );
    assert_eq!(
        std::fs::read(kit.join("extra/README.txt")).unwrap(),
        b"my own readme"
    );
    assert_ne!(
        std::fs::read(kit.join("README.txt")).unwrap(),
        b"my own readme"
    );
    assert!(!kit.join("tools").exists());
    assert_sums(&kit);
    assert!(!fx.leftovers());
}

#[test]
fn a_kit_toml_that_is_not_the_assemblers_keeps_the_tree_as_extra() {
    let fx = Fx::new();
    fx.full_version();
    let kit = fx.kit();
    std::fs::create_dir_all(kit.join("tools")).unwrap();
    std::fs::write(kit.join("tools/rescue.sh"), b"echo hi").unwrap();
    std::fs::write(kit.join("KIT.toml"), b"my notes, not toml {").unwrap();
    assert!(matches!(fx.assemble().unwrap(), Outcome::Assembled));
    assert_eq!(
        std::fs::read(kit.join("extra/tools/rescue.sh")).unwrap(),
        b"echo hi"
    );
    assert_eq!(
        std::fs::read(kit.join("extra/KIT.toml")).unwrap(),
        b"my notes, not toml {"
    );
    assert_eq!(fx.kit_file().fetched, "2026-12-01");
    assert_sums(&kit);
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
fn without_a_version_the_kit_has_the_host_binary_scripts_and_extra() {
    let fx = Fx::new();
    assert!(matches!(fx.assemble().unwrap(), Outcome::Assembled));
    let f = files(&fx.kit());
    assert!(f.contains(&"preserver/host/preserver-x86_64-unknown-linux-gnu".to_string()));
    assert!(f.contains(&"scripts/restore.sh".to_string()));
    assert!(!f.iter().any(|x| x.starts_with("age/")), "{f:?}");
    let kf = fx.kit_file();
    assert_eq!(kf.fetched, "");
    assert_eq!(kf.missing.len(), 1, "{:?}", kf.missing);
    assert!(kf.missing[0].contains("no verified inputs"));
    assert_sums(&fx.kit());
}

#[test]
fn a_corrupt_input_is_refused_and_the_old_kit_stays() {
    let fx = Fx::new();
    let v = fx.full_version();
    fx.assemble().unwrap();
    let before = files(&fx.kit());
    let kit_toml = std::fs::read(fx.kit().join("KIT.toml")).unwrap();

    // Bit rot in the newest version, a day later: a new version name makes new inputs.
    let v2 = fx.version(
        "2026-12-02",
        &[(AGE, b"age tarball"), (MUSL, b"release binary")],
    );
    std::fs::remove_dir_all(&v).unwrap();
    std::fs::write(v2.join(MUSL), b"release binarY").unwrap();
    let err = fx.assemble().err().unwrap().to_string();
    assert!(err.contains("does not match its SHA256SUMS"), "{err}");
    assert_eq!(files(&fx.kit()), before);
    assert_eq!(std::fs::read(fx.kit().join("KIT.toml")).unwrap(), kit_toml);
    assert!(!fx.leftovers());

    // A link in place of a file is refused too, never followed.
    #[cfg(unix)]
    {
        std::fs::remove_file(v2.join(MUSL)).unwrap();
        std::os::unix::fs::symlink(fx.tmp.path().join("host"), v2.join(MUSL)).unwrap();
        let err = fx.assemble().err().unwrap().to_string();
        assert!(err.contains("not a plain file"), "{err}");
        assert_eq!(files(&fx.kit()), before);
    }

    // So is a SET.toml that its sums do not list as it is.
    let v3 = fx.version("2026-12-03", &[(AGE, b"age tarball")]);
    std::fs::write(v3.join("SET.toml"), b"set = \"other\"\n").unwrap();
    let err = fx.assemble().err().unwrap().to_string();
    assert!(err.contains("SET.toml does not match"), "{err}");
    assert_eq!(files(&fx.kit()), before);
}

#[test]
fn a_crash_at_any_step_leaves_a_whole_kit_and_the_next_run_finishes() {
    for exch in [true, false] {
        for hand_made in [false, true] {
            for n in 0..6 {
                let fx = Fx::new();
                fx.full_version();
                let kit = fx.kit();
                if hand_made {
                    std::fs::create_dir_all(&kit).unwrap();
                    std::fs::write(kit.join("mine.txt"), b"mine").unwrap();
                } else {
                    fx.assemble().unwrap();
                    std::fs::create_dir_all(kit.join("extra")).unwrap();
                    std::fs::write(kit.join("extra/mine.txt"), b"mine").unwrap();
                    fx.host(b"host v2");
                }
                let case = format!("exch {exch} hand_made {hand_made} n {n}");
                if fx.crash(n, exch).is_ok() {
                    assert!(n >= 3, "{case}: no crash");
                } else {
                    // What a reader finds after the crash and recovery: a whole old or new tree.
                    let state = fx.archive().join(".state");
                    recover(
                        &fx.archive(),
                        &kit,
                        &state.join("kit-new"),
                        &state.join("kit-old"),
                    )
                    .unwrap();
                    let old_hand_made = hand_made && kit.join("mine.txt").is_file();
                    assert!(
                        old_hand_made || kit.join("KIT.toml").is_file(),
                        "{case}: {:?}",
                        files(&kit)
                    );
                    if !old_hand_made {
                        assert_eq!(
                            std::fs::read(kit.join("extra/mine.txt")).unwrap(),
                            b"mine",
                            "{case}"
                        );
                        assert_sums(&kit);
                    }
                    assert!(!fx.leftovers(), "{case}");
                }
                fx.assemble().unwrap();
                assert_eq!(
                    std::fs::read(kit.join("extra/mine.txt")).unwrap(),
                    b"mine",
                    "{case}"
                );
                assert_eq!(
                    std::fs::read(kit.join("preserver/host/preserver-x86_64-unknown-linux-gnu"))
                        .unwrap(),
                    if hand_made {
                        &b"host v1"[..]
                    } else {
                        b"host v2"
                    },
                    "{case}"
                );
                assert!(
                    matches!(fx.assemble().unwrap(), Outcome::Unchanged),
                    "{case}"
                );
                assert!(!fx.leftovers(), "{case}");
            }
        }
    }
}

#[test]
fn leftovers_of_a_crash_are_cleaned_even_when_nothing_changed() {
    let fx = Fx::new();
    fx.full_version();
    fx.assemble().unwrap();
    let state = fx.archive().join(".state");
    for d in ["kit-new", "kit-old"] {
        std::fs::create_dir_all(state.join(d).join("sub")).unwrap();
        std::fs::write(state.join(d).join("sub/junk"), b"junk").unwrap();
    }
    assert!(matches!(fx.assemble().unwrap(), Outcome::Unchanged));
    assert!(!fx.leftovers());

    // kit/ gone mid-swap with an incomplete new tree: the old one comes back.
    std::fs::rename(fx.kit(), state.join("kit-old")).unwrap();
    std::fs::create_dir_all(state.join("kit-new")).unwrap();
    assert!(matches!(fx.assemble().unwrap(), Outcome::Unchanged));
    assert!(fx.kit().join("KIT.toml").is_file());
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
        "extra",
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
    assert_eq!(texts.len(), EMBEDDED.len());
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
