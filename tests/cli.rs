//! Drives the built binary the way git, the units and a user do.

#![cfg(unix)]
#![expect(
    clippy::unwrap_used,
    reason = "helpers outside #[test] functions panic on a failed setup too"
)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_preserver");

fn fresh_dir(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("cli-{name}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("run")).unwrap();
    dir
}

/// The binary with every home-relative path inside `root`.
fn preserver(root: &Path) -> Command {
    let mut cmd = Command::new(BIN);
    cmd.env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap())
        .env("HOME", root.join("home"))
        .env("XDG_RUNTIME_DIR", root.join("run"))
        .env("USER", "u")
        .stdin(Stdio::null());
    cmd
}

fn write_config(root: &Path) {
    let dir = root.join("home/.config/preserver");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("config.toml"),
        "owners = [\"o\"]\nprimary_uuid = \"0123-ABCD\"\n",
    )
    .unwrap();
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn missing_config_names_the_file() {
    let root = fresh_dir("noconfig");
    let out = preserver(&root).arg("drives").output().unwrap();
    assert!(!out.status.success());
    assert!(stderr(&out).contains("config.toml"), "{}", stderr(&out));
}

#[test]
fn bad_config_is_rejected_before_anything_runs() {
    let root = fresh_dir("badconfig");
    let dir = root.join("home/.config/preserver");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("config.toml"),
        "owners = [\"--upload-pack=x\"]\nprimary_uuid = \"0123-ABCD\"\n",
    )
    .unwrap();
    let out = preserver(&root).arg("personal").output().unwrap();
    assert!(!out.status.success());
    assert!(stderr(&out).contains("bad owner"), "{}", stderr(&out));
}

#[test]
fn verify_list_exits_with_1_while_there_are_findings() {
    let root = fresh_dir("verify");
    write_config(&root);
    let list = || {
        let out = preserver(&root)
            .args(["verify", "--list"])
            // It reads the state only: a missing socket makes any drive lookup fail.
            .env("DBUS_SYSTEM_BUS_ADDRESS", "unix:path=/nonexistent/bus")
            .output()
            .unwrap();
        let text = String::from_utf8(out.stdout.clone()).unwrap();
        assert!(text.contains("not checked: kit-extra/"), "{text}");
        (out.status.code(), text)
    };
    let (code, text) = list();
    assert_eq!(code, Some(0), "{text}");
    assert!(text.contains("nothing checked yet"), "{text}");

    let dir = root.join("home/.local/state/preserver/verify/0123ABCD");
    std::fs::create_dir_all(&dir).unwrap();
    let state = |bad: &str| {
        let json = format!(
            r#"{{"v":1,"cursor":null,"runs":{{}},"units":{{"public/demo":"2026-12-20T10:00:00Z"}},"records":{{}},"bad":[{bad}]}}"#
        );
        std::fs::write(dir.join("state.json"), json).unwrap();
    };
    state("");
    let (code, text) = list();
    assert_eq!(code, Some(0), "{text}");
    assert!(text.contains("checked 2026-12-20"), "{text}");
    state(
        r#"{"unit":"public/demo","rel":"s/a.bin","version":"2026-12-01","kind":"mismatch","expect":"aa","size":3,"found":"bb"}"#,
    );
    let (code, text) = list();
    assert_eq!(code, Some(1), "{text}");
    assert!(text.contains("public/demo/2026-12-01/s/a.bin"), "{text}");
}

#[test]
fn serve_refuses_wide_binds_before_anything_else() {
    let root = fresh_dir("serve");
    for bind in ["0.0.0.0", "[::]:80", "8.8.8.8:80", "not-an-address"] {
        let out = preserver(&root)
            .args(["serve", "--bind", bind])
            .output()
            .unwrap();
        assert!(!out.status.success(), "{bind}");
        assert!(stderr(&out).contains("--bind"), "{bind}: {}", stderr(&out));
    }
    let out = preserver(&root).args(["serve", "--help"]).output().unwrap();
    let help = String::from_utf8_lossy(&out.stdout);
    assert!(
        help.contains("repomd.xml") && help.contains("roll"),
        "{help}"
    );
}

#[test]
fn write_iso_refuses_a_file_outside_the_public_sets_before_any_disk_is_looked_at() {
    let root = fresh_dir("write-iso");
    write_config(&root);
    let iso = root.join("Downloads/Fedora.iso");
    std::fs::create_dir_all(iso.parent().unwrap()).unwrap();
    std::fs::write(&iso, b"not verified").unwrap();
    for args in [vec![], vec!["/dev/sdb"]] {
        let out = preserver(&root)
            .arg("write-iso")
            .arg(&iso)
            .args(&args)
            // Nothing may reach udisks: a missing socket makes any attempt fail loudly.
            .env("DBUS_SYSTEM_BUS_ADDRESS", "unix:path=/nonexistent/bus")
            .output()
            .unwrap();
        assert!(!out.status.success(), "{args:?}");
        let err = stderr(&out);
        assert!(
            err.contains("not a file of a public set"),
            "{args:?}: {err}"
        );
    }
}

#[test]
fn copy_rules_are_checked_before_any_drive_is_touched() {
    let root = fresh_dir("copy");
    write_config(&root);
    let run = |args: &[&str]| preserver(&root).arg("copy").args(args).output().unwrap();

    let out = run(&["--list"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(String::from_utf8_lossy(&out.stdout).contains("no copy rules"));

    let out = run(&[".", "-t", "1:60:00"]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("1:60:00"), "{}", stderr(&out));

    let out = run(&[".", "--sets", "nope"]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("nope"), "{}", stderr(&out));

    let out = run(&["--remove", "000000000000"]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("no rule"), "{}", stderr(&out));

    let out = run(&["--edit", "000000000000", "--sets", "personal/github"]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("no rule"), "{}", stderr(&out));

    let out = run(&["--edit", "000000000000"]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("what to change"), "{}", stderr(&out));

    let out = run(&[]);
    assert!(!out.status.success());
}

#[test]
fn public_list_without_the_drive_shows_estimates() {
    let root = fresh_dir("publist");
    write_config(&root);
    // A bus address that leads nowhere: the test never talks to the real udisks.
    let out = preserver(&root)
        .env(
            "DBUS_SYSTEM_BUS_ADDRESS",
            format!("unix:path={}", root.join("no-bus").display()),
        )
        .args(["public", "--list"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("estimates only"), "{text}");
    assert!(text.contains("priority"), "{text}");
    assert!(
        text.find("keys").unwrap() < text.find("extras").unwrap(),
        "{text}"
    );
}

#[test]
fn public_refuses_an_unknown_set_before_touching_the_drive() {
    let root = fresh_dir("public");
    write_config(&root);
    let out = preserver(&root)
        .args(["public", "no-such-set", "--dry-run"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("no set \"no-such-set\" in the catalog"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn tray_without_a_session_bus_fails_cleanly() {
    // XDG_RUNTIME_DIR is the test's own, so there is no bus socket and no real tray is touched.
    let root = fresh_dir("tray");
    let out = preserver(&root).arg("tray").output().unwrap();
    assert!(!out.status.success());
    assert!(stderr(&out).contains("start the tray"), "{}", stderr(&out));
}

#[test]
fn a_second_daemon_waits_for_the_first() {
    use std::io::BufRead;
    let root = fresh_dir("daemon");
    // The test plays the running daemon by holding its lock.
    let lock = std::fs::File::create(root.join("run/preserver-daemon.lock")).unwrap();
    lock.try_lock().unwrap();
    let mut child = preserver(&root)
        .arg("daemon")
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stderr = child.stderr.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in std::io::BufReader::new(stderr).lines() {
            let _ = tx.send(line.unwrap_or_default());
        }
    });
    let mut seen = Vec::new();
    let waiting = loop {
        match rx.recv_timeout(std::time::Duration::from_secs(10)) {
            Ok(line) if line.contains("waiting for the running daemon to exit") => break true,
            Ok(line) => seen.push(line),
            Err(_) => break false,
        }
    };
    let _ = child.kill();
    let _ = child.wait();
    assert!(waiting, "{seen:?}");
    assert!(
        !root
            .join("home/.local/state/preserver/status/daemon.json")
            .exists(),
        "a waiting daemon writes nothing"
    );
}

/// A config with one local folder, an age recipient, and a system bus that leads nowhere, so
/// the test never talks to the real udisks.
fn personal_setup(name: &str, local: bool) -> (PathBuf, impl Fn() -> Command) {
    let root = fresh_dir(name);
    write_config(&root);
    let cfg = root.join("home/.config/preserver");
    if local {
        let mut text = std::fs::read_to_string(cfg.join("config.toml")).unwrap();
        text.push_str("[[local]]\nname = \"docs\"\npath = \"/nonexistent\"\n");
        std::fs::write(cfg.join("config.toml"), text).unwrap();
    }
    std::fs::create_dir_all(cfg.join("personal")).unwrap();
    std::fs::write(cfg.join("personal/recipient.txt"), "age1x\n").unwrap();
    let bus = format!("unix:path={}", root.join("no-bus").display());
    let r = root.clone();
    (root, move || {
        let mut cmd = preserver(&r);
        cmd.env("DBUS_SYSTEM_BUS_ADDRESS", &bus);
        cmd
    })
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[test]
fn local_only_without_folders_does_nothing() {
    let (root, cmd) = personal_setup("nolocal", false);
    let out = cmd().args(["personal", "--local-only"]).output().unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(
        stdout(&out).contains("no [[local]] folders"),
        "{}",
        stdout(&out)
    );
    assert!(!root.join("home/.local/state/preserver/queue").exists());
}

#[test]
fn without_a_daemon_a_missing_drive_blocks_the_job_here() {
    let (_root, cmd) = personal_setup("nodrive", true);
    let out = cmd().args(["personal", "--local-only"]).output().unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("no daemon running; running here"), "{text}");
    assert!(text.contains("local folders: blocked"), "{text}");
    let out = cmd().args(["queue", "list"]).output().unwrap();
    assert!(stdout(&out).contains("local folders"), "{}", stdout(&out));
}

#[test]
fn with_the_daemon_running_personal_only_queues() {
    let (root, cmd) = personal_setup("handoff", true);
    // The test plays the running daemon by holding its lock.
    let lock = std::fs::File::create(root.join("run/preserver-daemon.lock")).unwrap();
    lock.try_lock().unwrap();
    let out = cmd().arg("personal").output().unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(stdout(&out).contains("queued as "), "{}", stdout(&out));
    assert!(root.join("home/.local/state/preserver/queue/wake").exists());
    let out = cmd().args(["queue", "list"]).output().unwrap();
    let list = stdout(&out);
    assert!(
        list.contains("github") && list.contains("local folders"),
        "{list}"
    );
    assert!(
        !root
            .join("home/.local/state/preserver/status/local.json")
            .exists(),
        "nothing ran here"
    );
}

#[test]
fn with_the_daemon_running_kit_only_queues_one_job() {
    let (root, cmd) = personal_setup("kit", false);
    let lock = std::fs::File::create(root.join("run/preserver-daemon.lock")).unwrap();
    lock.try_lock().unwrap();
    for _ in 0..2 {
        let out = cmd().arg("kit").output().unwrap();
        assert!(out.status.success(), "{}", stderr(&out));
        assert!(stdout(&out).contains("queued as "), "{}", stdout(&out));
    }
    assert!(root.join("home/.local/state/preserver/queue/wake").exists());
    let out = cmd().args(["queue", "list"]).output().unwrap();
    let list = stdout(&out);
    assert_eq!(list.matches("kit").count(), 1, "{list}");
    assert!(
        !root
            .join("home/.local/state/preserver/status/public.json")
            .exists(),
        "nothing ran here"
    );
}

#[test]
fn a_foreground_verify_that_only_queued_is_no_clean_result() {
    let (root, cmd) = personal_setup("verifybusy", false);
    // The test plays the run in progress by holding its lane.
    let lock = std::fs::File::create(root.join("run/preserver-verify-queue.lock")).unwrap();
    lock.try_lock().unwrap();
    let out = cmd().args(["verify", "--foreground"]).output().unwrap();
    assert_eq!(out.status.code(), Some(1), "{}", stdout(&out));
    assert!(
        stderr(&out).contains("nothing was done here"),
        "{}",
        stderr(&out)
    );
    // Without the flag queueing is what was asked for.
    let out = cmd().arg("verify").output().unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    let out = cmd().args(["queue", "list"]).output().unwrap();
    let list = stdout(&out);
    assert_eq!(list.matches("  verify").count(), 1, "{list}");
}

#[test]
fn verify_repair_exits_with_1_while_findings_remain() {
    let (root, cmd) = personal_setup("repair", false);
    let repair = |args: &[&str]| {
        let out = cmd()
            .args(["verify", "--repair"])
            .args(args)
            .output()
            .unwrap();
        (out.status.code(), stdout(&out), stderr(&out))
    };
    let (code, out, _) = repair(&["--foreground"]);
    assert_eq!(code, Some(0));
    assert!(out.contains("no findings"), "{out}");

    let state = root.join("home/.local/state/preserver/verify/0123ABCD/state.json");
    std::fs::create_dir_all(state.parent().unwrap()).unwrap();
    let finding = |rel: &str, kind: &str| {
        serde_json::json!({ "unit": "public/demo", "version": "2026-12-01", "rel": rel,
            "kind": kind, "expect": "aa", "size": 1, "found": "bb" })
    };
    let list = |bad: &[serde_json::Value]| {
        let st = serde_json::json!({ "v": 1, "cursor": null, "runs": {}, "units": {},
            "records": {}, "bad": bad });
        std::fs::write(&state, st.to_string()).unwrap();
    };
    // Nothing a job could do, so none is queued.
    list(&[finding("SHA256SUMS", "record")]);
    let (code, out, err) = repair(&[]);
    assert_eq!(code, Some(1), "{out}{err}");
    assert!(out.contains("Not for --repair:"), "{out}");
    let jobs = |args: &[&str]| stdout(&cmd().args(args).output().unwrap());
    assert!(!jobs(&["queue", "list"]).contains("repair"));

    // The drive is absent: the job waits for it and the damage is still there.
    list(&[finding("src/a.bin", "mismatch")]);
    let (code, out, err) = repair(&["--foreground"]);
    assert_eq!(code, Some(1), "{out}{err}");
    assert!(out.contains("public/demo/2026-12-01/src/a.bin"), "{out}");
    assert!(jobs(&["queue", "list"]).contains("  repair"));

    let lock = std::fs::File::create(root.join("run/preserver-queue.lock")).unwrap();
    lock.try_lock().unwrap();
    let (code, _, err) = repair(&["--foreground"]);
    assert_eq!(code, Some(1));
    assert!(err.contains("nothing was done here"), "{err}");
    assert_eq!(repair(&[]).0, Some(0));
}

#[test]
fn personal_without_init_fails() {
    let root = fresh_dir("noinit");
    write_config(&root);
    let out = preserver(&root).arg("personal").output().unwrap();
    assert!(!out.status.success());
    assert!(stderr(&out).contains("init"), "{}", stderr(&out));
}

#[test]
fn restore_refuses_a_non_empty_dir_before_asking_for_the_password() {
    let root = fresh_dir("restore");
    write_config(&root);
    let target = root.join("target");
    std::fs::create_dir_all(&target).unwrap();
    std::fs::write(target.join("keep"), "mine").unwrap();
    let out = preserver(&root)
        .arg("restore")
        .arg(root.join("x.bundle.age"))
        .arg(&target)
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(stderr(&out).contains("not empty"), "{}", stderr(&out));
}

#[test]
fn ssh_shim_becomes_ssh_with_its_options_first() {
    if !Path::new("/usr/bin/ssh").exists() {
        eprintln!("skipped: /usr/bin/ssh is not installed");
        return;
    }
    let root = fresh_dir("shim");
    let shim = root.join("run/preserver-ssh");
    std::os::unix::fs::symlink(BIN, &shim).unwrap();
    // -G prints the resolved client configuration and exits without connecting.
    let out = Command::new(&shim)
        .args(["-F", "/dev/null", "-G", "-p", "2222", "git@host.invalid"])
        .env("XDG_RUNTIME_DIR", root.join("run"))
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    let config = String::from_utf8_lossy(&out.stdout).to_lowercase();
    assert!(config.contains("controlmaster false"), "{config}");
    assert!(config.contains("controlpersist 60"), "{config}");
    assert!(config.contains("batchmode yes"), "{config}");
    assert!(
        config.contains(&format!(
            "controlpath {}/preserver-ssh-",
            root.join("run").display().to_string().to_lowercase()
        )),
        "{config}"
    );
    assert!(config.contains("port 2222"), "{config}");
    assert!(config.contains("hostname host.invalid"), "{config}");
}
