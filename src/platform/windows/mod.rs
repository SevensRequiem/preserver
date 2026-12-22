//! Windows, phase 5 in progress. Volumes, drive events, flushes and the task install are in
//! place, checked by the cross compiler only; what still needs the OS reports `Unsupported`.

mod drives;
mod tasks;
mod volumes;

pub(crate) use drives::id_matches;
pub(crate) use tasks::install;
pub(crate) use volumes::{
    block_size, disk_free, fs_type, list_filesystems, locate, mount, sync_dir, sync_fs, sync_paths,
    watch_drives,
};

use crate::config::DriveId;
use crate::platform::{Disk, DiskIdent, HostDisks};
use anyhow::Result;
use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

fn unsupported() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "not supported on Windows yet (phase 5)",
    )
}

fn linux_only() -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, "write-iso runs on Linux only")
}

pub(crate) fn list_disks() -> Result<Vec<Disk>> {
    Err(linux_only().into())
}

pub(crate) fn host_disks() -> io::Result<HostDisks> {
    Err(linux_only())
}

pub(crate) fn open_disk(_object: &str, _write: bool) -> Result<File> {
    Err(linux_only().into())
}

pub(crate) fn disk_ident(_f: &File) -> io::Result<DiskIdent> {
    Err(linux_only())
}

/// Windows mounts a volume itself as it arrives, so the daemon has nothing to do here; the
/// drive event's pass finds it through `locate`.
#[expect(
    clippy::unnecessary_wraps,
    reason = "same signature as the linux fn, which mounts and can fail"
)]
pub(crate) fn mount_added(
    _object: &str,
    _wanted: &[DriveId],
) -> Result<Option<(DriveId, PathBuf)>> {
    Ok(None)
}

pub(crate) fn watch_queue(_dir: &Path, _on_change: impl Fn() + Send + 'static) {
    tracing::warn!("queue wake-ups are not supported on Windows yet (phase 5): 30 s tick");
}

pub(crate) fn session_env() -> Vec<(String, String)> {
    Vec::new()
}

pub(crate) fn is_mounted(_path: &Path) -> bool {
    false
}

pub(crate) fn private_file(path: &Path) -> io::Result<File> {
    File::create(path)
}

pub(crate) fn private_file_new(path: &Path) -> io::Result<File> {
    File::create_new(path)
}

pub(crate) fn private_dir_new(path: &Path) -> io::Result<()> {
    std::fs::create_dir(path)
}

#[expect(
    clippy::unnecessary_wraps,
    reason = "same signature as the linux fn; ACLs come in phase 5"
)]
pub(crate) fn restrict_dir(_path: &Path) -> io::Result<()> {
    Ok(())
}

#[expect(
    clippy::unnecessary_wraps,
    reason = "same signature as the linux fn; NTFS modes come in phase 5"
)]
pub(crate) fn set_mode(_path: &Path, _mode: u32) -> io::Result<()> {
    Ok(())
}

pub(crate) fn symlink(_target: &Path, _link: &Path) -> io::Result<()> {
    Err(unsupported())
}

pub(crate) fn run_tray(_paths: &crate::paths::Paths) -> Result<()> {
    Err(unsupported().into())
}

pub(crate) const SSH: &str = r"C:\Windows\System32\OpenSSH\ssh.exe";

/// ssh.exe makes its own connection per repo and asks for the key itself.
#[expect(clippy::unnecessary_wraps, reason = "same signature as the Linux one")]
pub(crate) fn ssh_master(
    _program: &Path,
    _runtime: &Path,
    _session: &[(String, String)],
    _stop: &dyn Fn() -> bool,
) -> Result<()> {
    Ok(())
}

pub(crate) fn ssh_ensure_master(
    program: &Path,
    runtime: &Path,
    session: &[(String, String)],
    stop: &dyn Fn() -> bool,
) -> Result<()> {
    ssh_master(program, runtime, session, stop)
}

pub(crate) fn ssh_master_stop(_runtime: &Path) {}

pub(crate) fn private_dir_all(path: &Path) -> io::Result<()> {
    std::fs::create_dir_all(path)
}

pub(crate) fn notify(_urgent: bool, _title: &str, _body: &str) {}

pub(crate) fn open_path(_path: &Path) -> Result<()> {
    Err(unsupported().into())
}

pub(crate) fn ssh_command(program: &Path, _runtime: &Path, _master: bool) -> Command {
    Command::new(program)
}

pub(crate) fn exec(mut cmd: Command) -> io::Error {
    match cmd.status() {
        Ok(status) => std::process::exit(status.code().unwrap_or(1)),
        Err(e) => e,
    }
}

#[expect(
    clippy::unnecessary_wraps,
    reason = "same signature as the linux fn; read-back on Windows comes in phase 5"
)]
pub(crate) fn drop_cache(_f: &File) -> io::Result<()> {
    Ok(())
}

/// Not looked up here, so a hard-linked file is read once per name.
#[expect(
    clippy::unnecessary_wraps,
    reason = "same signature as the linux fn, which can fail"
)]
pub(crate) fn link_id(_f: &File) -> io::Result<Option<(u64, u64)>> {
    Ok(None)
}

/// By volume and file id, read from both handles while both are open. A filesystem that has none
/// (some network redirectors) leaves the creation time, which says less: a file made within 15 s
/// under a name just freed gets the old one's. The caller compares length and mtime too.
pub(crate) fn same_file(a: &File, b: &File) -> io::Result<bool> {
    if let (Some(a), Some(b)) = (volumes::file_id(a), volumes::file_id(b)) {
        return Ok(a == b);
    }
    Ok(a.metadata()?.created()? == b.metadata()?.created()?)
}

/// Removes `rel` under `base`, a file or with `dir` an empty directory, after checking that
/// `base` and every directory on the way is a plain directory (no symlink, no junction).
pub(crate) fn remove_beneath(base: &Path, rel: &str, dir: bool) -> io::Result<()> {
    let plain = |p: &Path| match std::fs::symlink_metadata(p) {
        Ok(m) if m.is_dir() && !m.is_symlink() => Ok(()),
        Ok(_) => Err(io::Error::other("not a plain directory")),
        Err(e) => Err(e),
    };
    // `push` of a drive-relative `D:x`, a root or `..` would leave `base`: one plain name each.
    let one = |c: &str| {
        let mut parts = Path::new(c).components();
        matches!(
            (parts.next(), parts.next()),
            (Some(std::path::Component::Normal(_)), None)
        ) && !c.contains(':')
            && !c.ends_with(['.', ' '])
    };
    if !rel.split('/').all(one) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{rel:?} is not a plain relative path"),
        ));
    }
    let mut p = base.to_path_buf();
    plain(&p)?;
    let (parent, leaf) = rel.rsplit_once('/').unwrap_or(("", rel));
    for c in parent.split('/').filter(|c| !c.is_empty()) {
        p.push(c);
        plain(&p)?;
    }
    p.push(leaf);
    if dir {
        std::fs::remove_dir(&p)
    } else {
        std::fs::remove_file(&p)
    }
}

pub(crate) fn open_regular(path: &Path) -> io::Result<File> {
    if std::fs::symlink_metadata(path)?.is_symlink() {
        return Err(io::Error::other("refusing a symlink"));
    }
    let f = File::open(path)?;
    if !f.metadata()?.is_file() {
        return Err(io::Error::other("not a regular file"));
    }
    Ok(f)
}

/// `rel` under `root` with no link or junction on the way, one component at a time.
pub(crate) fn open_beneath(root: &Path, rel: &str) -> io::Result<File> {
    let mut p = root.to_path_buf();
    let mut parts = rel.split('/').peekable();
    while let Some(c) = parts.next() {
        p.push(c);
        if parts.peek().is_some() && !std::fs::symlink_metadata(&p)?.is_dir() {
            return Err(io::Error::other("not a plain directory"));
        }
    }
    open_regular(&p)
}

pub(crate) fn open_rw_regular(path: &Path) -> io::Result<File> {
    match std::fs::symlink_metadata(path) {
        Ok(m) if !m.is_file() => return Err(io::Error::other("not a regular file")),
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)?;
    if !f.metadata()?.is_file() {
        return Err(io::Error::other("not a regular file"));
    }
    Ok(f)
}

/// No atomic exchange here: the caller renames the old path aside, then the new one in.
#[expect(
    clippy::unnecessary_wraps,
    reason = "same signature as the linux fn, which can fail"
)]
pub(crate) fn exchange(_a: &Path, _b: &Path) -> io::Result<bool> {
    Ok(false)
}
