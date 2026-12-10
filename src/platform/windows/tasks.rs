//! `preserver install` on Windows: the Task Scheduler XML and the schtasks.exe calls. The XML
//! and the call list carry no FFI, so their tests run on Linux too.

use std::ffi::OsString;
use std::path::Path;

/// The tasks `install` registers, each started at logon as `preserver <name>`.
pub(crate) const TASKS: [&str; 2] = ["tray", "daemon"];
/// Tasks of older installs that the daemon replaced; install and uninstall delete them.
pub(crate) const RETIRED: [&str; 2] = ["local", "public"];

fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

/// The task that runs `exe name` at `user`'s logon, in that user's session, unelevated. The
/// daemon gets two restarts: `RestartOnFailure` for a run Task Scheduler counts as failed, and
/// a repetition every 5 minutes for an exit it does not count (a crash with a code), which
/// `IgnoreNew` turns into nothing while the daemon runs.
pub(crate) fn task_xml(name: &str, user: &str, exe: &str) -> String {
    let user = esc(user);
    let daemon = name == "daemon";
    let repeat = if daemon {
        "<Repetition><Interval>PT5M</Interval><StopAtDurationEnd>false</StopAtDurationEnd></Repetition>"
    } else {
        ""
    };
    let restart = if daemon {
        "\n    <RestartOnFailure><Interval>PT1M</Interval><Count>999</Count></RestartOnFailure>"
    } else {
        ""
    };
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\n\
<Task version=\"1.4\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\n\
  <Triggers>\n\
    <LogonTrigger><Enabled>true</Enabled><UserId>{user}</UserId>{repeat}</LogonTrigger>\n\
  </Triggers>\n\
  <Principals><Principal id=\"Author\"><UserId>{user}</UserId><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>\n\
  <Settings>\n\
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\n\
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\n\
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\n\
    <StartWhenAvailable>true</StartWhenAvailable>\n\
    <Enabled>true</Enabled>\n\
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\n\
    <Priority>7</Priority>{restart}\n\
  </Settings>\n\
  <Actions Context=\"Author\">\n\
    <Exec><Command>{exe}</Command><Arguments>{name}</Arguments></Exec>\n\
  </Actions>\n\
</Task>\n",
        exe = esc(exe),
    )
}

/// UTF-16LE with a byte order mark, the encoding Task Scheduler itself exports and schtasks
/// reads whatever the console code page is.
pub(crate) fn utf16_file(xml: &str) -> Vec<u8> {
    let mut out = vec![0xFF, 0xFE];
    out.extend(xml.encode_utf16().flat_map(u16::to_le_bytes));
    out
}

/// One schtasks.exe call: its arguments, one each, and whether its failure fails the install.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Step {
    pub args: Vec<OsString>,
    pub must: bool,
}

fn step(must: bool, args: &[&str]) -> Step {
    Step {
        args: args.iter().map(OsString::from).collect(),
        must,
    }
}

fn tn(task: &str) -> String {
    format!(r"\preserver\{task}")
}

/// The schtasks.exe calls, in order. Install deletes the retired tasks first, so a delete that
/// fails stops it before the running tasks are touched; then it ends them, so the new XML and
/// binary take effect, and starts them again. `present(task)` says whether that task is
/// registered: only those are deleted, and deleting one must succeed (a task registered from an
/// elevated prompt refuses a plain user), so a removal is never reported that did not happen.
/// `xml(task)` is where that task's XML was written.
pub(crate) fn steps(
    uninstall: bool,
    present: &dyn Fn(&str) -> bool,
    xml: &dyn Fn(&str) -> OsString,
) -> Vec<Step> {
    let mut out = Vec::new();
    let remove = |out: &mut Vec<Step>, t: &str| {
        if present(t) {
            out.push(step(false, &["/End", "/TN", &tn(t)]));
            out.push(step(true, &["/Delete", "/TN", &tn(t), "/F"]));
        }
    };
    if uninstall {
        for t in TASKS.iter().chain(&RETIRED) {
            remove(&mut out, t);
        }
        return out;
    }
    for t in RETIRED {
        remove(&mut out, t);
    }
    for t in TASKS {
        out.push(step(false, &["/End", "/TN", &tn(t)]));
    }
    for t in TASKS {
        let mut s = step(true, &["/Create", "/TN", &tn(t), "/XML"]);
        s.args.push(xml(t));
        s.args.push("/F".into());
        out.push(s);
    }
    for t in TASKS {
        out.push(step(false, &["/Run", "/TN", &tn(t)]));
    }
    out
}

/// The task's command: `plain`, the installed binary's path as `%LOCALAPPDATA%` spells it,
/// when the running binary is that file (`running` and `installed` are both canonical; NTFS
/// compares names without case) and XML and Task Scheduler take its text literally: no
/// control character, and no `%`, which Task Scheduler expands. A binary run from anywhere
/// else (the kit's copy on a removable drive) would leave both tasks, the daemon's restarts
/// included, starting whatever later sits at that path.
pub(crate) fn task_command<'a>(
    running: &Path,
    installed: &Path,
    plain: &'a Path,
) -> Result<&'a str, String> {
    let same = running
        .to_str()
        .zip(installed.to_str())
        .is_some_and(|(r, i)| r.to_lowercase() == i.to_lowercase());
    if !same {
        return Err(format!(
            "{} is not the installed preserver ({}): run install.bat, which installs it there \
             and registers the tasks",
            running.display(),
            plain.display()
        ));
    }
    plain
        .to_str()
        .filter(|s| !s.chars().any(|c| c.is_control() || c == '%'))
        .ok_or_else(|| {
            format!(
                "{} cannot go into a task: it holds '%' or is not plain text",
                plain.display()
            )
        })
}

#[cfg(windows)]
pub(crate) fn install(uninstall: bool) -> anyhow::Result<()> {
    use anyhow::{Context, bail};
    use std::process::{Command, Stdio};

    // An absolute path: a bare name would be looked up next to preserver.exe first.
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
    let schtasks = Path::new(&root).join(r"System32\schtasks.exe");
    let dir = std::env::temp_dir();
    let file = |t: &str| dir.join(format!("preserver-{t}-{}.xml", std::process::id()));
    // A schtasks.exe that cannot be started is an error, never "not registered": the answer
    // decides what is deleted and whether a removal is reported.
    let registered = || -> anyhow::Result<Vec<&'static str>> {
        let mut out = Vec::new();
        for t in TASKS.iter().chain(&RETIRED) {
            let found = Command::new(&schtasks)
                .args([OsString::from("/Query"), "/TN".into(), tn(t).into()])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .context("run schtasks.exe /Query")?
                .success();
            if found {
                out.push(*t);
            }
        }
        Ok(out)
    };
    let mut written = Vec::new();
    let run = |written: &mut Vec<std::path::PathBuf>| -> anyhow::Result<()> {
        if !uninstall {
            let user = match (std::env::var("USERDOMAIN"), std::env::var("USERNAME")) {
                (Ok(d), Ok(u)) if !d.is_empty() && !u.is_empty() => format!(r"{d}\{u}"),
                _ => bail!("USERDOMAIN and USERNAME must be set"),
            };
            let Some(lad) = std::env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) else {
                bail!("LOCALAPPDATA is not set");
            };
            let plain = Path::new(&lad).join(r"preserver\bin\preserver.exe");
            let installed = std::fs::canonicalize(&plain).with_context(|| {
                format!(
                    "preserver is not installed at {}: run install.bat",
                    plain.display()
                )
            })?;
            let running = std::env::current_exe()
                .and_then(std::fs::canonicalize)
                .context("locate preserver.exe")?;
            let exe_s = task_command(&running, &installed, &plain).map_err(anyhow::Error::msg)?;
            for t in TASKS {
                let p = file(t);
                // create_new: nothing planted under this name in %TEMP% is reused.
                let _ = std::fs::remove_file(&p);
                let mut f =
                    std::fs::File::create_new(&p).with_context(|| p.display().to_string())?;
                written.push(p.clone());
                std::io::Write::write_all(&mut f, &utf16_file(&task_xml(t, &user, exe_s)))
                    .with_context(|| p.display().to_string())?;
            }
        }
        let have = registered()?;
        for s in steps(uninstall, &|t| have.contains(&t), &|t| {
            file(t).into_os_string()
        }) {
            let mut cmd = Command::new(&schtasks);
            cmd.args(&s.args).stdin(Stdio::null()).stdout(Stdio::null());
            if !s.must {
                cmd.stderr(Stdio::null());
            }
            let status = cmd.status().context("run schtasks.exe")?;
            if s.must && !status.success() {
                bail!("schtasks {:?}: {status}", s.args);
            }
        }
        Ok(())
    };
    let result = run(&mut written);
    for p in written {
        let _ = std::fs::remove_file(p);
    }
    result?;
    if uninstall {
        // Asked again after the deletes, so success is said only when it holds.
        let left: Vec<String> = registered()?.into_iter().map(tn).collect();
        if !left.is_empty() {
            bail!("still registered: {}", left.join(", "));
        }
        println!(r"no \preserver\ task is registered any more");
    } else {
        println!(
            r"tasks \preserver\tray and \preserver\daemon (at logon) are registered and started; backups run on the times under [schedule] in config.toml"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xml_escapes_and_restarts_only_the_daemon() {
        let x = task_xml("daemon", r"DOM\a&b", r"C:\Users\a<b>\preserver.exe");
        assert!(x.contains(r"<UserId>DOM\a&amp;b</UserId>"), "{x}");
        assert!(x.contains(r"<Command>C:\Users\a&lt;b&gt;\preserver.exe</Command>"));
        assert!(x.contains("<Arguments>daemon</Arguments>"));
        assert!(x.contains("<RestartOnFailure><Interval>PT1M</Interval>"));
        assert!(x.contains("<Repetition><Interval>PT5M</Interval>"));
        assert!(x.contains("<MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>"));
        assert!(x.contains("<RunLevel>LeastPrivilege</RunLevel>"));
        let t = task_xml("tray", "D\\u", "p.exe");
        assert!(
            !t.contains("RestartOnFailure") && !t.contains("Repetition"),
            "{t}"
        );
        assert!(t.contains("<Arguments>tray</Arguments>"));
        assert_eq!(esc("'\""), "&apos;&quot;");
    }

    #[test]
    fn xml_file_is_utf16le_with_a_bom() {
        assert_eq!(utf16_file("<é"), [0xFF, 0xFE, b'<', 0, 0xE9, 0]);
    }

    #[test]
    fn task_command_is_only_the_installed_binary() {
        let p = |s: &str| Path::new(s).to_path_buf();
        let installed = p(r"\\?\C:\Users\Ann\AppData\Local\preserver\bin\preserver.exe");
        let plain = p(r"C:\Users\Ann\AppData\Local\preserver\bin\preserver.exe");
        assert_eq!(
            task_command(&installed, &installed, &plain),
            Ok(plain.to_str().unwrap())
        );
        let other_case = p(r"\\?\C:\USERS\ann\AppData\Local\Preserver\bin\PRESERVER.EXE");
        assert!(task_command(&other_case, &installed, &plain).is_ok());
        let kit = p(r"\\?\E:\preserver\kit\preserver\release\preserver-x86_64-pc-windows-msvc.exe");
        let err = task_command(&kit, &installed, &plain).unwrap_err();
        assert!(err.contains("install.bat"), "{err}");
        let pct = p(r"C:\Users\%x%\AppData\Local\preserver\bin\preserver.exe");
        assert!(task_command(&installed, &installed, &pct).is_err());
        let ctl = p("C:\\Users\\a\nb\\preserver.exe");
        assert!(task_command(&installed, &installed, &ctl).is_err());
    }

    fn args(s: &Step) -> Vec<&str> {
        s.args.iter().map(|a| a.to_str().unwrap()).collect()
    }

    #[test]
    fn install_creates_both_tasks_and_retires_the_old_ones() {
        let xml = |t: &str| OsString::from(format!("X:/{t}.xml"));
        let st = steps(false, &|_| true, &xml);
        let must: Vec<_> = st
            .iter()
            .filter(|s| s.must)
            .map(args)
            .filter(|a| a[0] == "/Create")
            .collect();
        assert_eq!(
            must,
            [
                vec![
                    "/Create",
                    "/TN",
                    r"\preserver\tray",
                    "/XML",
                    "X:/tray.xml",
                    "/F"
                ],
                vec![
                    "/Create",
                    "/TN",
                    r"\preserver\daemon",
                    "/XML",
                    "X:/daemon.xml",
                    "/F"
                ],
            ]
        );
        let all: Vec<_> = st.iter().map(args).collect();
        let at = |a: &[&str]| all.iter().position(|s| s == a).unwrap();
        assert!(at(&["/End", "/TN", r"\preserver\daemon"]) < at(&must[1]));
        let first_end = at(&["/End", "/TN", r"\preserver\tray"]);
        for t in RETIRED {
            let del = at(&["/Delete", "/TN", &tn(t), "/F"]);
            assert!(
                del < first_end,
                "a failed delete must stop the install before the running tasks are ended"
            );
            assert!(
                st[del].must,
                "a retired task left registered fails the install"
            );
        }
        assert_eq!(all.last().unwrap(), &["/Run", "/TN", r"\preserver\daemon"]);
        let fresh = steps(false, &|t| TASKS.contains(&t), &xml);
        assert!(
            fresh
                .iter()
                .map(args)
                .all(|a| !RETIRED.iter().any(|r| a[2] == tn(r)))
        );
    }

    #[test]
    fn uninstall_must_delete_every_registered_task_and_skips_the_others() {
        let no_xml = |_: &str| -> OsString { unreachable!("uninstall writes no XML") };
        let st = steps(true, &|_| true, &no_xml);
        let deleted: Vec<_> = st
            .iter()
            .filter(|s| args(s)[0] == "/Delete")
            .map(|s| (args(s)[2].to_string(), s.must))
            .collect();
        let want: Vec<_> = TASKS
            .iter()
            .chain(&RETIRED)
            .map(|t| (tn(t), true))
            .collect();
        assert_eq!(deleted, want);
        assert!(st.iter().filter(|s| args(s)[0] == "/End").all(|s| !s.must));
        let only_tray = steps(true, &|t| t == "tray", &no_xml);
        assert_eq!(
            only_tray.iter().map(args).collect::<Vec<_>>(),
            [
                vec!["/End", "/TN", r"\preserver\tray"],
                vec!["/Delete", "/TN", r"\preserver\tray", "/F"]
            ]
        );
    }
}
