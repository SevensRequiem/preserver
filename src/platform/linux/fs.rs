use std::fs::{DirBuilder, File, OpenOptions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

/// A mount point sits on a different device than its parent directory.
pub(crate) fn is_mounted(path: &Path) -> bool {
    let (Ok(here), Some(Ok(parent))) = (
        std::fs::metadata(path),
        path.parent().map(std::fs::metadata),
    ) else {
        return false;
    };
    here.dev() != parent.dev()
}

/// Flushes the filesystem that holds `path`.
pub(crate) fn sync_fs(path: &Path) -> io::Result<()> {
    Ok(rustix::fs::syncfs(File::open(path)?)?)
}

/// `id` names the filesystem whose udisks id is `found`.
pub(crate) fn id_matches(id: &crate::config::DriveId, found: &str) -> bool {
    id.matches(found)
}

/// Flushes what a caller changed: `changed` lists every file it wrote and every directory it
/// renamed or deleted entries in, all on the filesystem of `root`, which one syncfs covers.
/// Windows flushes the listed paths one by one, so the list, not a tree walk, bounds the work.
pub(crate) fn sync_paths(root: &Path, _changed: &[std::path::PathBuf]) -> io::Result<()> {
    sync_fs(root)
}

/// Opens an owner-only file, creating or truncating it; a symlink at `path` is refused.
pub(crate) fn private_file(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits().cast_signed())
        .open(path)
}

/// Creates an owner-only file that must not exist yet, so nothing planted there is followed or reused.
pub(crate) fn private_file_new(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

/// Creates one owner-only directory that must not exist yet.
pub(crate) fn private_dir_new(path: &Path) -> io::Result<()> {
    DirBuilder::new().mode(0o700).create(path)
}

/// Makes an existing directory owner-only.
pub(crate) fn restrict_dir(path: &Path) -> io::Result<()> {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
}

pub(crate) fn set_mode(path: &Path, mode: u32) -> io::Result<()> {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
}

pub(crate) fn symlink(target: &Path, link: &Path) -> io::Result<()> {
    std::os::unix::fs::symlink(target, link)
}

/// Flushes the directory entries of `dir`.
pub(crate) fn sync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

pub(crate) fn private_dir_all(path: &Path) -> io::Result<()> {
    DirBuilder::new().recursive(true).mode(0o700).create(path)
}

/// Points `link` at the running binary, so git can start it under another name.
pub(crate) fn link_self(link: &Path) -> io::Result<()> {
    let exe = std::env::current_exe()?;
    if std::fs::read_link(link).is_ok_and(|target| target == exe) {
        return Ok(());
    }
    match std::fs::remove_file(link) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    std::os::unix::fs::symlink(exe, link)
}

/// Bytes an unprivileged user can still write, and the size, of the filesystem holding `path`.
pub(crate) fn disk_free(path: &Path) -> io::Result<(u64, u64)> {
    let st = rustix::fs::statvfs(path)?;
    Ok((
        st.f_bavail.saturating_mul(st.f_frsize),
        st.f_blocks.saturating_mul(st.f_frsize),
    ))
}

/// The filesystem type of `path`, from its superblock magic: `vfat`, `exfat`, `ntfs3`, or
/// `fuseblk` (ntfs-3g and other FUSE drivers, treated like NTFS), or `other` for the rest, which
/// all keep POSIX names and links. A drive target prefers the name udisks reports.
pub(crate) fn fs_type(path: &Path) -> io::Result<String> {
    let magic = u64::try_from(rustix::fs::statfs(path)?.f_type).unwrap_or_default();
    Ok(match magic {
        0x4d44 => "vfat",
        0x2011_bab0 => "exfat",
        0x7366_746e => "ntfs3",
        0x6573_5546 => "fuseblk",
        _ => "other",
    }
    .to_string())
}

/// The allocation unit: the cluster size on FAT and exFAT.
pub(crate) fn block_size(path: &Path) -> io::Result<u64> {
    Ok(rustix::fs::statvfs(path)?.f_bsize.max(512))
}

/// Evicts the file's clean pages, so the next read comes from the device, not the page cache.
pub(crate) fn drop_cache(f: &File) -> io::Result<()> {
    Ok(rustix::fs::fadvise(
        f,
        0,
        None,
        rustix::fs::Advice::DontNeed,
    )?)
}

/// The (device, inode) of a file that has more than one hard link, so its other names can be
/// told from other files.
pub(crate) fn link_id(f: &File) -> io::Result<Option<(u64, u64)>> {
    let m = f.metadata()?;
    Ok((m.nlink() > 1).then(|| (m.dev(), m.ino())))
}

/// Whether two open files are one. Both have to be open: FAT and exFAT make inode numbers up,
/// and give a file another once nothing holds it.
pub(crate) fn same_file(a: &File, b: &File) -> io::Result<bool> {
    let (a, b) = (a.metadata()?, b.metadata()?);
    Ok((a.dev(), a.ino()) == (b.dev(), b.ino()))
}

/// Swaps two paths in one step (`RENAME_EXCHANGE`). `Ok(false)` when the filesystem cannot,
/// so the caller renames one aside instead.
pub(crate) fn exchange(a: &Path, b: &Path) -> io::Result<bool> {
    use rustix::io::Errno;
    match rustix::fs::renameat_with(
        rustix::fs::CWD,
        a,
        rustix::fs::CWD,
        b,
        rustix::fs::RenameFlags::EXCHANGE,
    ) {
        Ok(()) => Ok(true),
        Err(Errno::INVAL | Errno::NOSYS | Errno::OPNOTSUPP) => Ok(false),
        Err(e) => Err(e.into()),
    }
}

/// Removes `rel` under `base`, a file or with `dir` an empty directory. `base` and every
/// directory on the way are opened with `O_NOFOLLOW`, so a link put in place of one fails
/// the call instead of sending it elsewhere.
pub(crate) fn remove_beneath(base: &Path, rel: &str, dir: bool) -> io::Result<()> {
    use rustix::fs::{AtFlags, CWD, Mode, OFlags, openat, unlinkat};
    // O_NOFOLLOW does not stop `..`.
    if rel
        .split('/')
        .any(|c| c.is_empty() || c == "." || c == "..")
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{rel:?} is not a plain relative path"),
        ));
    }
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut fd = openat(CWD, base, flags, Mode::empty())?;
    let (parent, leaf) = rel.rsplit_once('/').unwrap_or(("", rel));
    for c in parent.split('/').filter(|c| !c.is_empty()) {
        fd = openat(&fd, c, flags, Mode::empty())?;
    }
    let at = if dir {
        AtFlags::REMOVEDIR
    } else {
        AtFlags::empty()
    };
    Ok(unlinkat(&fd, leaf, at)?)
}

/// Opens a regular file for reading: no link as the last component, and a FIFO or device is
/// refused instead of waited on.
pub(crate) fn open_regular(path: &Path) -> io::Result<File> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(
            (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK)
                .bits()
                .cast_signed(),
        )
        .open(path)?;
    if !f.metadata()?.is_file() {
        return Err(io::Error::other("not a regular file"));
    }
    Ok(f)
}

/// Opens the regular file `rel` under the directory `root` for reading without following a
/// link anywhere below `root`: the drive is writable by whoever holds it, and a planted link
/// must not carry a read out of it. `rel` is a checked relative path.
pub(crate) fn open_beneath(root: &Path, rel: &str) -> io::Result<File> {
    use rustix::fs::{Mode, OFlags, ResolveFlags};
    let dir = File::open(root)?;
    let f = match rustix::fs::openat2(
        &dir,
        rel,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
    ) {
        Ok(fd) => File::from(fd),
        // Kernels before 5.6, or a seccomp filter that hides openat2: the same refusal one
        // component at a time, which a writer racing the walk could get past.
        Err(rustix::io::Errno::NOSYS | rustix::io::Errno::PERM) => {
            let mut p = root.to_path_buf();
            let mut parts = rel.split('/').peekable();
            while let Some(c) = parts.next() {
                p.push(c);
                if parts.peek().is_some() && !std::fs::symlink_metadata(&p)?.is_dir() {
                    return Err(io::Error::other("not a plain directory"));
                }
            }
            return open_regular(&p);
        }
        Err(e) => return Err(e.into()),
    };
    if !f.metadata()?.is_file() {
        return Err(io::Error::other("not a regular file"));
    }
    Ok(f)
}

/// Opens or creates `path` for reading and writing, without following a final link or
/// opening anything but a regular file.
pub(crate) fn open_rw_regular(path: &Path) -> io::Result<File> {
    let f = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .custom_flags(
            (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK)
                .bits()
                .cast_signed(),
        )
        .open(path)?;
    if !f.metadata()?.is_file() {
        return Err(io::Error::other("not a regular file"));
    }
    Ok(f)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TempDir;

    #[test]
    fn a_plain_directory_is_not_a_mount() {
        let tmp = TempDir::new();
        assert!(!is_mounted(tmp.path()));
        assert!(!is_mounted(&tmp.path().join("absent")));
        assert!(is_mounted(Path::new("/proc")));
    }

    #[test]
    fn private_files_and_dirs_are_owner_only() {
        let tmp = TempDir::new();
        let dir = tmp.path().join("a/b");
        private_dir_all(&dir).unwrap();
        private_file(&dir.join("f")).unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&dir), 0o700);
        assert_eq!(mode(&dir.join("f")), 0o600);
    }

    #[test]
    fn exchange_swaps_a_file_and_a_directory() {
        let tmp = TempDir::new();
        let (a, b) = (tmp.path().join("a"), tmp.path().join("b"));
        std::fs::write(&a, b"file").unwrap();
        std::fs::create_dir(&b).unwrap();
        assert!(exchange(&a, &b).unwrap(), "tmpfs supports RENAME_EXCHANGE");
        assert!(a.is_dir());
        assert_eq!(std::fs::read(&b).unwrap(), b"file");
        assert!(exchange(&a, &tmp.path().join("absent")).is_err());
    }

    #[test]
    fn link_self_replaces_a_stale_link() {
        let tmp = TempDir::new();
        let link = tmp.path().join("preserver-ssh");
        std::os::unix::fs::symlink("/nonexistent", &link).unwrap();
        link_self(&link).unwrap();
        assert_eq!(
            std::fs::read_link(&link).unwrap(),
            std::env::current_exe().unwrap()
        );
        link_self(&link).unwrap();
    }
}
