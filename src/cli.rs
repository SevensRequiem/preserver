use crate::config::{Config, Transport, load_drives};
use crate::paths::Paths;
use crate::{actions, copy, daemon, personal, platform, public, queue, scrub, serve, write_iso};
use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(name = "preserver", version, about)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Create the age key (asks for the restore password), or take over an existing one
    Init {
        /// A passphrase-locked identity.age to copy instead of generating a new key
        #[arg(long, value_name = "IDENTITY_AGE")]
        import: Option<PathBuf>,
    },
    /// Back up GitHub repositories and local folders
    Personal {
        #[arg(long)]
        local_only: bool,
        /// GitHub transport, overriding config.toml
        #[arg(long, value_enum)]
        transport: Option<Transport>,
        /// Run here even when the daemon runs, instead of queueing for it
        #[arg(long)]
        foreground: bool,
    },
    /// Restore a .bundle.age (git repo) or a .tar.zst.age (local folder; a Dnn needs its L0 next to it) into DIR. Symlinks with an absolute target or one that climbs out of DIR are not recreated: they are listed and the exit status is non-zero
    Restore { file: PathBuf, dir: PathBuf },
    /// Mirror the public archive sets
    Public {
        sets: Vec<String>,
        #[arg(long)]
        dry_run: bool,
        /// List the catalog sets with their sizes and what the primary holds
        #[arg(long, conflicts_with_all = ["sets", "dry_run", "first_pass"])]
        list: bool,
        #[arg(long)]
        first_pass: bool,
        /// Run here even when the daemon runs, instead of queueing for it
        #[arg(long, conflicts_with = "list")]
        foreground: bool,
        /// Download files that failed verification before, even when upstream looks unchanged
        #[arg(long, conflicts_with_all = ["list", "dry_run"])]
        recheck: bool,
    },
    /// Fetch and verify the recovery kit's inputs (age, preserver releases) into the archive
    Kit {
        /// Print what would be fetched and where it would go
        #[arg(long)]
        dry_run: bool,
        /// Run here even when the daemon runs, instead of queueing for it
        #[arg(long)]
        foreground: bool,
    },
    /// Serve the drive's repo trees to the LAN over HTTP, read-only, until Ctrl-C
    ///
    /// Other machines on the network can then install packages from the drive: the printed
    /// .repo lines go into /etc/yum.repos.d/ on each client. Only the files a tree's
    /// .preserver/live.tsv lists are served, plus the recovery kit's offline/keys/; there is no
    /// directory listing. Runs in the foreground without root. When firewalld runs and would
    /// block the port, it asks once whether to open it (pkexec firewall-cmd, runtime only, with
    /// a timeout) and closes it again on exit.
    ///
    /// Plain HTTP, no TLS: anyone on the LAN can read what is fetched, and an attacker there
    /// can change responses. Packages stay safe because dnf checks their RPM signatures
    /// (gpgcheck=1) against the Fedora key file on the client itself, never a key from this
    /// server. Fedora's repodata (repomd.xml) is not signed, so such an attacker can
    /// hold clients on old metadata or roll them back to an older one, keeping known-vulnerable
    /// versions installed; they cannot make dnf install a package Fedora did not sign. Serve
    /// only on a network you trust.
    #[command(verbatim_doc_comment)]
    Serve {
        /// The LAN address to listen on: loopback, private (RFC 1918), unique local or
        /// link-local (IPv6 with %INDEX, its interface index, after it); no port picks a free one.
        /// 0.0.0.0, :: and public addresses are refused
        #[arg(long, value_name = "ADDR[:PORT]")]
        bind: String,
        /// Serve only this repo tree (repeatable); default every repo tree on the drive
        #[arg(long, value_name = "SET/SOURCE")]
        tree: Vec<String>,
        /// Hours until an opened firewalld port closes by itself
        #[arg(long, default_value_t = 8, value_parser = clap::value_parser!(u32).range(1..=168))]
        hours: u32,
    },
    /// Write a verified ISO from a public set onto a whole USB stick or card (Linux)
    ///
    /// The ISO must be a file a published version of a set lists in its SHA256SUMS; it is
    /// hashed against it before anything is written. The disk is opened through udisks (polkit
    /// asks once; a write that takes longer than polkit keeps the answer asks again for the
    /// read-back), written, flushed, read back and compared. Refused: the primary drive, copy
    /// rule targets, registered drives, the disk holding /, /boot or this program, a disk with
    /// anything mounted, a read-only disk and one smaller than the ISO. Without a drive id it
    /// lists the disks and what refuses each. Ctrl-C stops it; the disk then holds a partial
    /// image.
    #[command(verbatim_doc_comment)]
    WriteIso {
        iso: PathBuf,
        /// The disk: its drive id as listed, its device (/dev/sdX), or a filesystem id on it
        drive: Option<String>,
    },
    /// Inspect and control the job queue
    Queue {
        #[command(subcommand)]
        action: QueueAction,
    },
    /// Copy the archive to another drive or a directory, fitted to its free space
    Copy {
        /// A directory, a filesystem id, or a filesystem label
        #[arg(required_unless_present_any = ["list", "remove", "rule", "edit"])]
        target: Option<String>,
        /// Keep copying every hh:mm:ss (a rule in copy.toml)
        #[arg(short = 't', value_name = "HH:MM:SS")]
        every: Option<String>,
        /// What to store: catalog sets, user-models (added in Settings), kit and personal; -name leaves one out
        ///
        /// Nothing named, or --sets '', is everything, also what is added later. The personal
        /// backups come along unless -personal is given or parts of them are named:
        /// personal/github, and personal/local/FOLDER for each local folder. The key a restore
        /// needs goes with any part. Nothing is deleted from a target for being left out.
        #[arg(long, value_delimiter = ',', allow_hyphen_values = true)]
        sets: Vec<String>,
        /// Use at most this much of the target, e.g. 32G (with --edit, 'off' for all of it)
        #[arg(long)]
        size: Option<String>,
        /// Print the plan and write nothing
        #[arg(long)]
        dry_run: bool,
        /// List what each drive with a rule is set to store, its last run and what that left out,
        /// its next run, and the copy jobs
        #[arg(long, conflicts_with_all = ["target", "remove"])]
        list: bool,
        /// Remove a copy rule (by id) or cancel a copy job
        #[arg(long, value_name = "ID", conflicts_with = "target")]
        remove: Option<String>,
        /// Run a saved rule now, ahead of its schedule
        #[arg(long, value_name = "ID", conflicts_with_all = ["target", "every", "sets", "size", "dry_run", "list", "remove"])]
        rule: Option<String>,
        /// Change the --sets, -t or --size of a saved rule and keep the rest; it runs when it is next due
        #[arg(long, value_name = "ID", conflicts_with_all = ["target", "dry_run", "list", "remove", "rule", "foreground"])]
        edit: Option<String>,
        /// Run here even when the daemon runs, instead of queueing for it
        #[arg(long, conflicts_with_all = ["list", "remove"])]
        foreground: bool,
    },
    /// Read the archive back and compare every file with its checksum
    ///
    /// Writes nothing on the drive without --repair. With the daemon running it queues the check and exits with
    /// 0; otherwise it runs here and exits with 1 while there are findings, as --list does. A
    /// stopped run (Ctrl-C) goes on where it was. The daemon also reads a quarter of the
    /// archive each week by itself, unless [verify] in config.toml says otherwise.
    Verify {
        /// Run here even when the daemon runs, instead of queueing for it; when a run is in
        /// progress already, queue this one and exit with 1
        #[arg(long, conflicts_with_all = ["list", "accept"])]
        foreground: bool,
        /// Print the findings of earlier runs and when each part was last checked
        #[arg(long, conflicts_with = "accept")]
        list: bool,
        /// Settle a finding: a SHA256SUMS you changed yourself, a set or mirror you removed, or
        /// a personal archive (or a directory of them) you moved, deleted or replaced
        #[arg(long, value_name = "PATH")]
        accept: Option<String>,
        /// Mend what earlier runs found in the public sets and the kit, from another version, a
        /// copy or upstream, in the personal archives, from a copy only, and in repo trees, by
        /// their mirror jobs. A damaged file stays until a good one is complete. Mounts the drives
        /// copies went to. Queued like the check; run here, it exits with 1 while findings remain
        #[arg(long, conflicts_with_all = ["list", "accept"])]
        repair: bool,
    },
    /// List the primary, registered and removable drives
    Drives,
    /// Mount the backup drive and open the archive folder
    Open,
    /// Run the tray icon
    Tray,
    /// Run the background service: the queue, config.toml schedules and copy rules, woken by drive events
    Daemon,
    /// Register the tray and daemon logon tasks (Windows; on Linux install.sh does it)
    Install {
        /// Remove the tasks instead
        #[arg(long)]
        uninstall: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum QueueAction {
    List {
        #[arg(long)]
        watch: bool,
    },
    Show {
        id: String,
    },
    /// Print the complete log of a job's last run
    Log {
        id: String,
    },
    Pause {
        id: Option<String>,
        #[arg(long)]
        all: bool,
    },
    Resume {
        id: Option<String>,
        #[arg(long)]
        all: bool,
        #[arg(long)]
        drive: Option<String>,
    },
    Cancel {
        id: String,
    },
    Retry {
        id: String,
    },
    Prio {
        id: String,
        priority: u32,
    },
    Run,
}

fn drives(paths: &Paths, cfg: &Config) -> Result<()> {
    let registered = load_drives(&paths.drives_d)?;
    println!(
        "primary: {} (mount {}, mounted: {})",
        cfg.primary_uuid,
        paths.mnt.display(),
        platform::is_mounted(&paths.mnt)
    );
    println!("registered:");
    for d in &registered {
        println!("  {}  {}  {}", d.id, d.role, d.label);
    }
    let filesystems = platform::list_filesystems().context("udisks2")?;
    println!("filesystems udisks2 sees (removable, primary or registered):");
    for f in filesystems {
        let known = platform::id_matches(&cfg.primary_uuid, &f.id)
            || registered.iter().any(|d| d.id == f.id);
        if !f.removable && !known {
            continue;
        }
        #[expect(
            clippy::cast_precision_loss,
            reason = "a size shown to one decimal place"
        )]
        let gib = f.size as f64 / f64::from(1u32 << 30);
        println!(
            "  {:<14} {:<36} {:<6} {gib:8.1} GiB  {:<12} {}",
            f.device,
            f.id,
            f.fstype,
            f.label,
            f.mount.map(|m| m.display().to_string()).unwrap_or_default()
        );
    }
    Ok(())
}

fn load() -> Result<(Paths, Config)> {
    let mut paths = Paths::from_env()?;
    let cfg = Config::load(&paths.cfg)?;
    paths.set_drive(&cfg.primary_uuid);
    Ok((paths, cfg))
}

/// # Errors
/// Returns the failure of the subcommand.
#[expect(
    clippy::too_many_lines,
    reason = "one flat dispatch arm per subcommand"
)]
pub fn run(cli: Cli) -> Result<()> {
    match cli.command {
        Command::Init { import } => {
            let (mut paths, cfg) = load()?;
            personal::init(&mut paths, &cfg, import.as_deref())
        }
        Command::Personal {
            local_only,
            transport,
            foreground,
        } => {
            let (paths, cfg) = load()?;
            personal::require_init(&paths)?;
            if local_only && cfg.local.is_empty() {
                println!("nothing to back up: config.toml lists no [[local]] folders");
                return Ok(());
            }
            let Some((_lock, ids)) =
                actions::handoff(&paths, "personal-queue", foreground, |tidy| {
                    actions::enqueue_personal(&paths, &cfg, local_only, transport, tidy)
                })?
            else {
                return Ok(());
            };
            personal::lane::foreground(&paths, &ids)
        }
        Command::Restore { file, dir } => {
            let mut paths = Paths::from_env()?;
            // Restore only needs the config to find the drive; a recovery host may have none.
            if paths.cfg.join("config.toml").exists() {
                paths.set_drive(&Config::load(&paths.cfg)?.primary_uuid);
            }
            personal::restore::run(&paths, &file, &dir)
        }
        Command::Drives => {
            let (paths, cfg) = load()?;
            drives(&paths, &cfg)
        }
        Command::Open => {
            let (mut paths, cfg) = load()?;
            paths.mount(&cfg.primary_uuid)?;
            let archive = paths.archive();
            platform::private_dir_all(&archive)?;
            platform::open_path(&archive)
        }
        Command::Tray => platform::run_tray(&Paths::from_env()?),
        Command::Daemon => daemon::run(&Paths::from_env()?),
        Command::Queue { action } => queue::cli(&Paths::from_env()?, action),
        Command::Public {
            sets,
            dry_run,
            first_pass,
            list,
            foreground,
            recheck,
        } => {
            let (mut paths, cfg) = load()?;
            if list {
                print!("{}", public::list_report(&mut paths, &cfg)?);
                return Ok(());
            }
            public::run(
                &mut paths, &cfg, &sets, dry_run, first_pass, foreground, recheck,
            )
        }
        Command::Kit {
            dry_run,
            foreground,
        } => {
            let (mut paths, cfg) = load()?;
            public::run_kit(&mut paths, &cfg, dry_run, foreground)
        }
        Command::Copy {
            target,
            every,
            sets,
            size,
            dry_run,
            list,
            remove,
            rule,
            edit,
            foreground,
        } => {
            let (mut paths, cfg) = load()?;
            copy::cli(
                &mut paths,
                &cfg,
                copy::Args {
                    target,
                    every,
                    sets,
                    size,
                    dry_run,
                    list,
                    remove,
                    rule,
                    edit,
                    foreground,
                },
            )
        }
        Command::Serve { bind, tree, hours } => serve::run(&bind, &tree, hours),
        Command::WriteIso { iso, drive } => {
            let (paths, cfg) = load()?;
            write_iso::cli(&paths, &cfg, &iso, drive.as_deref())
        }
        Command::Verify {
            foreground,
            list,
            accept,
            repair,
        } => {
            let (mut paths, cfg) = load()?;
            if repair {
                return scrub::repair::cli(&mut paths, &cfg, foreground);
            }
            scrub::cli(&mut paths, &cfg, foreground, list, accept.as_deref())
        }
        Command::Install { uninstall } => platform::install(uninstall),
    }
}
