//! A firewalld port for the run of `preserver serve`: asked for once on the terminal, added to
//! the runtime configuration only with a timeout, so it expires even when this process cannot
//! remove it, and removed on a clean exit. Every value goes in one `--option=value` argument,
//! never a separate one, and names that came from other tools are checked first, so nothing
//! can be read as an option of its own.

use std::io::{BufRead, IsTerminal, Write};
use std::net::{IpAddr, SocketAddr};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, PoisonError};

/// A port this run opened, to close again at exit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Rule {
    pub zone: String,
    pub port: u16,
}

impl Rule {
    pub(crate) fn add(&self, hours: u32) -> Vec<String> {
        vec![
            "pkexec".into(),
            "firewall-cmd".into(),
            format!("--zone={}", self.zone),
            format!("--add-port={}/tcp", self.port),
            format!("--timeout={hours}h"),
        ]
    }

    pub(crate) fn remove(&self) -> Vec<String> {
        vec![
            "pkexec".into(),
            "firewall-cmd".into(),
            format!("--zone={}", self.zone),
            format!("--remove-port={}/tcp", self.port),
        ]
    }

    fn query(&self) -> Vec<String> {
        vec![
            "firewall-cmd".into(),
            format!("--zone={}", self.zone),
            format!("--query-port={}/tcp", self.port),
        ]
    }
}

/// The rule to remove at exit, shared with the thread that waits for Ctrl-C.
pub(crate) type Pending = Arc<Mutex<Option<Rule>>>;

/// A zone or interface name as firewalld and iproute2 print them; a leading `-` is refused so
/// a name can never pass for an option.
pub(crate) fn plain_name(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-.:+".contains(&b))
}

/// The interface that holds `addr`, from `ip -o addr show`: `<index>: <name>[@peer] inet[6]
/// <addr>/<prefix> ...`. A link-local IPv6 address also has to match its scope (the index).
pub(crate) fn iface_of(ip_out: &str, addr: SocketAddr) -> Option<String> {
    let scope = match addr {
        SocketAddr::V6(a) if a.scope_id() != 0 => Some(a.scope_id()),
        _ => None,
    };
    ip_out.lines().find_map(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        let [index, name, "inet" | "inet6", cidr, ..] = f[..] else {
            return None;
        };
        let ip: IpAddr = cidr.split('/').next()?.parse().ok()?;
        let index: u32 = index.strip_suffix(':')?.parse().ok()?;
        let name = name.split('@').next()?;
        (ip == addr.ip() && scope.is_none_or(|s| s == index) && plain_name(name))
            .then(|| name.to_string())
    })
}

fn output(args: &[String]) -> Option<String> {
    let (prog, rest) = args.split_first()?;
    let out = Command::new(prog)
        .args(rest)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn status(args: &[String]) -> bool {
    let Some((prog, rest)) = args.split_first() else {
        return false;
    };
    Command::new(prog)
        .args(rest)
        .status()
        .is_ok_and(|s| s.success())
}

fn args(a: &[&str]) -> Vec<String> {
    a.iter().map(|s| (*s).to_string()).collect()
}

/// The zone incoming connections to `addr` meet: its interface's, else the default zone.
fn zone_of(addr: SocketAddr) -> Option<String> {
    let ip_out = output(&args(&["ip", "-o", "addr", "show"]))?;
    let Some(iface) = iface_of(&ip_out, addr) else {
        println!(
            "firewalld: no interface holds {}, leaving the firewall alone",
            addr.ip()
        );
        return None;
    };
    output(&[
        "firewall-cmd".into(),
        format!("--get-zone-of-interface={iface}"),
    ])
    .or_else(|| output(&args(&["firewall-cmd", "--get-default-zone"])))
    .filter(|z| plain_name(z))
}

/// Opens `addr`'s port in firewalld when it runs and would block it and the person at the
/// terminal agrees. The rule goes into `pending` as soon as it exists.
pub(crate) fn open(addr: SocketAddr, hours: u32, pending: &Pending) {
    if addr.ip().is_loopback() || output(&args(&["firewall-cmd", "--state"])).is_none() {
        return;
    }
    let Some(zone) = zone_of(addr) else {
        return;
    };
    let rule = Rule {
        zone,
        port: addr.port(),
    };
    if output(&rule.query()).is_some() {
        println!(
            "firewalld: TCP port {} is already open in zone {}",
            rule.port, rule.zone
        );
        return;
    }
    if !std::io::stdin().is_terminal() {
        println!(
            "firewalld blocks TCP port {} in zone {}, and there is no terminal to ask: LAN clients may not get through",
            rule.port, rule.zone
        );
        return;
    }
    print!(
        "firewalld blocks TCP port {} in zone {}. Open it until this server stops (at most {hours} h, runtime only; asks for the admin password)? [y/N] ",
        rule.port, rule.zone
    );
    let _ = std::io::stdout().flush();
    let mut answer = String::new();
    if std::io::stdin().lock().read_line(&mut answer).is_err()
        || !matches!(answer.trim(), "y" | "Y" | "yes")
    {
        println!("leaving the firewall alone");
        return;
    }
    // Held across pkexec, so a stop signal meanwhile waits in `close` for the outcome instead
    // of finding nothing to remove while the rule is being added.
    let mut slot = pending.lock().unwrap_or_else(PoisonError::into_inner);
    // A signal can end pkexec after firewalld applied the rule: then firewalld says so.
    let opened = status(&rule.add(hours)) || output(&rule.query()).is_some();
    let (port, zone) = (rule.port, rule.zone.clone());
    if opened {
        *slot = Some(rule);
    }
    drop(slot);
    // A SIGHUP during pkexec has the signal's thread removing the rule now: a panic on the
    // lost terminal here would abort the process under it.
    if !opened {
        let _ = writeln!(
            std::io::stderr(),
            "firewall-cmd did not open the port; LAN clients may not get through"
        );
        return;
    }
    let _ = writeln!(
        std::io::stdout(),
        "opened TCP port {port} in zone {zone}; it closes when this server stops, or after {hours} h"
    );
}

/// Removes the port this run opened, if any. Called once at exit, maybe after SIGHUP took the
/// terminal away: the removal comes first, and messages are written with their errors
/// dropped, since `println!` panics on EIO and would abort before the port is closed.
pub(crate) fn close(pending: &Pending) {
    let Some(rule) = pending
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take()
    else {
        return;
    };
    if status(&rule.remove()) {
        let _ = writeln!(
            std::io::stdout(),
            "closed TCP port {} in zone {}",
            rule.port,
            rule.zone
        );
    } else {
        let _ = writeln!(
            std::io::stderr(),
            "firewall-cmd did not close TCP port {} in zone {}; it expires by itself",
            rule.port,
            rule.zone
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commands_keep_each_value_in_one_argument() {
        let r = Rule {
            zone: "home".into(),
            port: 41234,
        };
        assert_eq!(
            r.add(8),
            [
                "pkexec",
                "firewall-cmd",
                "--zone=home",
                "--add-port=41234/tcp",
                "--timeout=8h"
            ]
        );
        assert_eq!(
            r.remove(),
            [
                "pkexec",
                "firewall-cmd",
                "--zone=home",
                "--remove-port=41234/tcp"
            ]
        );
        assert_eq!(
            r.query(),
            ["firewall-cmd", "--zone=home", "--query-port=41234/tcp"]
        );
    }

    #[test]
    fn names_that_could_pass_for_options_are_refused() {
        for ok in [
            "home",
            "FedoraWorkstation",
            "public",
            "wlp2s0",
            "br-1a2b",
            "eth0.10",
        ] {
            assert!(plain_name(ok), "{ok}");
        }
        for bad in [
            "",
            "-x",
            "--zone=trusted",
            "a b",
            "a;b",
            "a/b",
            "a\nb",
            &"z".repeat(65),
        ] {
            assert!(!plain_name(bad), "{bad:?}");
        }
    }

    const IP: &str = "\
1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever preferred_lft forever
2: wlp2s0    inet 192.168.1.23/24 brd 192.168.1.255 scope global dynamic wlp2s0\\       valid_lft 85000sec
2: wlp2s0    inet6 fe80::1/64 scope link \\       valid_lft forever preferred_lft forever
5: veth0@if4    inet6 fe80::1/64 scope link \\       valid_lft forever preferred_lft forever
6: -evil    inet 10.0.0.9/8 scope global -evil
";

    #[test]
    fn interface_of_an_address() {
        let at = |s: &str| iface_of(IP, s.parse().unwrap());
        assert_eq!(at("192.168.1.23:80").as_deref(), Some("wlp2s0"));
        assert_eq!(at("[fe80::1%5]:80").as_deref(), Some("veth0"));
        assert_eq!(at("[fe80::1%2]:80").as_deref(), Some("wlp2s0"));
        assert_eq!(at("[fe80::1%9]:80"), None);
        assert_eq!(at("192.168.1.24:80"), None);
        assert_eq!(at("10.0.0.9:80"), None);
        assert_eq!(
            iface_of("garbage\n\n1:\n", "10.0.0.1:1".parse().unwrap()),
            None
        );
    }
}
