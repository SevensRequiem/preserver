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

/// The schtasks.exe calls, in order. Install ends the running tasks, so the new XML and binary
/// take effect, and starts them again; ending or deleting a task that is not there is no error.
/// `xml(task)` is where that task's XML was written.
pub(crate) fn steps(uninstall: bool, xml: &dyn Fn(&str) -> OsString) -> Vec<Step> {
    let mut out = Vec::new();
    let remove = |out: &mut Vec<Step>, t: &str| {
        out.push(step(false, &["/End", "/TN", &tn(t)]));
        out.push(step(false, &["/Delete", "/TN", &tn(t), "/F"]));
    };
    if uninstall {
        for t in TASKS.iter().chain(&RETIRED) {
            remove(&mut out, t);
        }
        return out;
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
    for t in RETIRED {
        remove(&mut out, t);
    }
    for t in TASKS {
        out.push(step(false, &["/Run", "/TN", &tn(t)]));
    }
    out
}

/// `exe` as the task's command, refused when XML cannot carry it as text.
pub(crate) fn exe_text(exe: &Path) -> Option<&str> {
    exe.to_str().filter(|s| !s.chars().any(char::is_control))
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
    let mut written = Vec::new();
    let run = |written: &mut Vec<std::path::PathBuf>| -> anyhow::Result<()> {
        if !uninstall {
            let user = match (std::env::var("USERDOMAIN"), std::env::var("USERNAME")) {
                (Ok(d), Ok(u)) if !d.is_empty() && !u.is_empty() => format!(r"{d}\{u}"),
                _ => bail!("USERDOMAIN and USERNAME must be set"),
            };
            let exe = std::env::current_exe().context("locate preserver.exe")?;
            let Some(exe_s) = exe_text(&exe) else {
                bail!("{} cannot go into a task: not plain Unicode", exe.display());
            };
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
        for s in steps(uninstall, &|t| file(t).into_os_string()) {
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
        println!(r"removed the tasks \preserver\{{tray,daemon,local,public}}");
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
    fn exe_text_refuses_control_characters() {
        assert_eq!(exe_text(Path::new("C:/p.exe")), Some("C:/p.exe"));
        assert_eq!(exe_text(Path::new("C:/a\nb.exe")), None);
    }

    fn args(s: &Step) -> Vec<&str> {
        s.args.iter().map(|a| a.to_str().unwrap()).collect()
    }

    #[test]
    fn install_creates_both_tasks_and_retires_the_old_ones() {
        let st = steps(false, &|t| format!("X:/{t}.xml").into());
        let must: Vec<_> = st.iter().filter(|s| s.must).map(args).collect();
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
        for t in RETIRED {
            assert!(at(&["/Delete", "/TN", &tn(t), "/F"]) > at(&must[1]));
        }
        assert_eq!(all.last().unwrap(), &["/Run", "/TN", r"\preserver\daemon"]);
    }

    #[test]
    fn uninstall_deletes_all_four_and_never_fails_on_a_missing_one() {
        let st = steps(true, &|_| unreachable!("uninstall writes no XML"));
        assert!(st.iter().all(|s| !s.must));
        let deleted: Vec<_> = st
            .iter()
            .map(args)
            .filter(|a| a[0] == "/Delete")
            .map(|a| a[2].to_string())
            .collect();
        assert_eq!(
            deleted,
            [
                r"\preserver\tray",
                r"\preserver\daemon",
                r"\preserver\local",
                r"\preserver\public"
            ]
        );
    }
}
