//! Volumes through the mount manager and the filesystem: enumeration, ids, free space, the drive
//! watcher and `sync_fs`. Windows mounts volumes by itself, so a volume with no path is
//! `Unmounted` and nothing here ever mounts one.
#![expect(
    unsafe_code,
    reason = "Win32 calls through windows-sys; each states its invariants on a SAFETY line"
)]

use super::drives::{self, Snapshot};
use crate::config::DriveId;
use crate::platform::{DriveAt, DriveEvent, FsInfo};
use anyhow::{Context, Result};
use std::ffi::OsStr;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::time::Duration;
use windows_sys::Win32::Foundation::{ERROR_MORE_DATA, ERROR_NO_MORE_FILES, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, BusTypeUsb, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_ID_INFO, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, FileIdInfo, FindFirstVolumeW, FindNextVolumeW, FindVolumeClose,
    GetDiskFreeSpaceExW, GetDiskFreeSpaceW, GetFileInformationByHandle,
    GetFileInformationByHandleEx, GetVolumeInformationW, GetVolumeNameForVolumeMountPointW,
    GetVolumePathNameW, GetVolumePathNamesForVolumeNameW,
};
use windows_sys::Win32::System::IO::DeviceIoControl;
use windows_sys::Win32::System::Ioctl::{
    FSCTL_GET_NTFS_VOLUME_DATA, IOCTL_STORAGE_QUERY_PROPERTY, NTFS_VOLUME_DATA_BUFFER,
    PropertyStandardQuery, STORAGE_DEVICE_DESCRIPTOR, STORAGE_PROPERTY_QUERY,
    StorageDeviceProperty,
};

/// How long a plug-in may go unseen. A latency bound, not a tuning knob: each poll only asks the
/// mount manager for names and paths, which touches no disk.
const POLL: Duration = Duration::from_secs(3);

/// Volume GUID paths are 49 characters with the NUL.
const NAME_LEN: usize = 64;

fn wide(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain([0]).collect()
}

fn len_u32(buf: &[u16]) -> u32 {
    u32::try_from(buf.len()).unwrap_or(u32::MAX)
}

/// `\\?\Volume{GUID}\` for every volume the mount manager knows.
fn volumes() -> io::Result<Vec<String>> {
    let mut buf = [0u16; NAME_LEN];
    // SAFETY: `buf` is writable for the length passed; the handle is closed below on every path.
    let find = unsafe { FindFirstVolumeW(buf.as_mut_ptr(), len_u32(&buf)) };
    if find == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    let mut out = vec![drives::from_wide(&buf)];
    let result = loop {
        // SAFETY: `find` is the open search handle, `buf` as above.
        if unsafe { FindNextVolumeW(find, buf.as_mut_ptr(), len_u32(&buf)) } == 0 {
            let e = io::Error::last_os_error();
            break if e.raw_os_error() == i32::try_from(ERROR_NO_MORE_FILES).ok() {
                Ok(out)
            } else {
                Err(e)
            };
        }
        out.push(drives::from_wide(&buf));
    };
    // SAFETY: `find` came from FindFirstVolumeW and is closed once.
    unsafe { FindVolumeClose(find) };
    result
}

/// The drive letters and folders `volume` is mounted at, empty when none.
fn mount_paths(volume: &str) -> io::Result<Vec<PathBuf>> {
    let name = wide(OsStr::new(volume));
    let mut buf = vec![0u16; 256];
    loop {
        let mut need = 0u32;
        // SAFETY: `name` is NUL-terminated, `buf` writable for the length passed, `need` a valid
        // out pointer.
        let ok = unsafe {
            GetVolumePathNamesForVolumeNameW(
                name.as_ptr(),
                buf.as_mut_ptr(),
                len_u32(&buf),
                &raw mut need,
            )
        };
        if ok != 0 {
            return Ok(drives::multi_sz(&buf)
                .into_iter()
                .map(PathBuf::from)
                .collect());
        }
        let e = io::Error::last_os_error();
        if e.raw_os_error() != i32::try_from(ERROR_MORE_DATA).ok() || need as usize <= buf.len() {
            return Err(e);
        }
        buf.resize(need as usize, 0);
    }
}

fn snapshot() -> io::Result<Snapshot> {
    volumes()?
        .into_iter()
        .map(|v| Ok((v.clone(), mount_paths(&v)?)))
        .collect()
}

/// A volume handle for IOCTLs that need no access right: it reads nothing, so it needs no
/// privilege.
fn open_volume(volume: &str) -> io::Result<File> {
    OpenOptions::new()
        .access_mode(0)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .open(volume.trim_end_matches('\\'))
}

/// The 64-bit NTFS serial udisks reports, when the volume answers.
fn ntfs_serial(vol: &File) -> Option<u64> {
    let mut out = [0u8; size_of::<NTFS_VOLUME_DATA_BUFFER>()];
    let got = ioctl(vol, FSCTL_GET_NTFS_VOLUME_DATA, None, &mut out)?;
    let at = std::mem::offset_of!(NTFS_VOLUME_DATA_BUFFER, VolumeSerialNumber);
    field(&out, got, at).map(u64::from_le_bytes)
}

/// One `METHOD_BUFFERED` IOCTL (the I/O manager copies through a buffer of its own, so `out`
/// needs no alignment). The byte count written, or `None` when the call failed.
fn ioctl(
    vol: &File,
    code: u32,
    input: Option<&STORAGE_PROPERTY_QUERY>,
    out: &mut [u8],
) -> Option<usize> {
    let (inp, in_len) = input.map_or((std::ptr::null(), 0), |q| {
        (
            std::ptr::from_ref(q).cast(),
            size_of::<STORAGE_PROPERTY_QUERY>(),
        )
    });
    let mut got = 0u32;
    // SAFETY: the handle is open for the call; `inp` is null or a live struct of `in_len` bytes;
    // `out` is writable for its length; `got` is a valid out pointer; with no OVERLAPPED the call
    // is synchronous, so nothing is written after it returns.
    let ok = unsafe {
        DeviceIoControl(
            vol.as_raw_handle(),
            code,
            inp,
            u32::try_from(in_len).ok()?,
            out.as_mut_ptr().cast(),
            u32::try_from(out.len()).ok()?,
            &raw mut got,
            std::ptr::null_mut(),
        )
    };
    (ok != 0).then_some(got as usize)
}

/// `N` bytes at `offset`, when the call wrote that far.
fn field<const N: usize>(out: &[u8], got: usize, offset: usize) -> Option<[u8; N]> {
    if offset + N > got {
        return None;
    }
    out.get(offset..offset + N)?.try_into().ok()
}

/// Removable media or a USB disk: what udisks calls removable.
fn removable(vol: &File) -> bool {
    let query = STORAGE_PROPERTY_QUERY {
        PropertyId: StorageDeviceProperty,
        QueryType: PropertyStandardQuery,
        AdditionalParameters: [0],
    };
    // The descriptor is followed by its id strings; 1 KiB holds the fixed part with room over.
    let mut out = [0u8; 1024];
    let Some(got) = ioctl(vol, IOCTL_STORAGE_QUERY_PROPERTY, Some(&query), &mut out) else {
        return false;
    };
    let media = std::mem::offset_of!(STORAGE_DEVICE_DESCRIPTOR, RemovableMedia);
    let bus = std::mem::offset_of!(STORAGE_DEVICE_DESCRIPTOR, BusType);
    field::<1>(&out, got, media).is_some_and(|m| m[0] != 0)
        || field(&out, got, bus).map(i32::from_le_bytes) == Some(BusTypeUsb)
}

/// Label, filesystem name and 32-bit serial of the volume at `root` (a path ending in `\`).
fn volume_info(root: &Path) -> io::Result<(String, String, u32)> {
    let root = wide(root.as_os_str());
    let (mut label, mut fs) = ([0u16; 261], [0u16; 261]);
    let mut serial = 0u32;
    // SAFETY: `root` is NUL-terminated; both buffers are writable for the lengths passed; the
    // out pointers we do not need are null, which the API allows.
    let ok = unsafe {
        GetVolumeInformationW(
            root.as_ptr(),
            label.as_mut_ptr(),
            len_u32(&label),
            &raw mut serial,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            fs.as_mut_ptr(),
            len_u32(&fs),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((drives::from_wide(&label), drives::from_wide(&fs), serial))
}

/// One volume's entry; `None` for a volume with no filesystem Windows reads (an empty card
/// reader, an unformatted partition).
fn fs_info(volume: String, paths: &[PathBuf]) -> Option<FsInfo> {
    let (label, fs, serial) = volume_info(Path::new(&volume)).ok()?;
    let handle = open_volume(&volume).ok();
    let ntfs = handle.as_ref().and_then(ntfs_serial);
    let size = disk_free(Path::new(&volume)).map_or(0, |(_, total)| total);
    Some(FsInfo {
        id: drives::volume_id(&fs, serial, ntfs),
        label,
        fstype: drives::fs_name(&fs).to_string(),
        size,
        mount: paths.first().cloned(),
        removable: handle.as_ref().is_some_and(removable),
        device: volume,
    })
}

pub(crate) fn list_filesystems() -> Result<Vec<FsInfo>> {
    let mut out: Vec<FsInfo> = snapshot()
        .context("list volumes")?
        .into_iter()
        .filter_map(|(v, paths)| fs_info(v, &paths))
        .collect();
    out.sort_by(|a, b| a.mount.cmp(&b.mount).then_with(|| a.device.cmp(&b.device)));
    Ok(out)
}

fn find(id: &DriveId) -> Result<Option<FsInfo>> {
    Ok(list_filesystems()?
        .into_iter()
        .find(|f| drives::id_matches(id, &f.id)))
}

/// Where the volume with this id is; an error reads as absent, as on Linux.
pub(crate) fn locate(id: &DriveId) -> DriveAt {
    match find(id) {
        Ok(Some(FsInfo { mount: Some(m), .. })) => DriveAt::Mounted(m),
        Ok(Some(_)) => DriveAt::Unmounted,
        Ok(None) => DriveAt::Absent,
        Err(e) => {
            tracing::debug!("locate {id}: {e:#}");
            DriveAt::Absent
        }
    }
}

/// Nothing to mount: the path Windows gave the volume, or why there is none.
pub(crate) fn mount(id: &DriveId) -> Result<PathBuf> {
    let f = find(id)?.with_context(|| format!("no volume with id {id}"))?;
    f.mount.with_context(|| {
        format!(
            "volume {id} ({}) has no drive letter: give it one in Disk Management",
            f.device
        )
    })
}

/// Polls the mount manager on a thread of its own and reports what changed, the way the
/// Linux watcher does. A poll, not `CM_Register_Notification`: a volume's arrival comes before
/// the mount manager gives it a letter, so a notification would still need to wait for the
/// letter, and polling alone sees the letter whenever it comes. After a failed poll it reports
/// `Changed`, since a plug-in may have been missed.
pub(crate) fn watch_drives(on_event: impl Fn(DriveEvent) + Send + 'static) {
    std::thread::spawn(move || {
        let mut last: Option<Snapshot> = None;
        let mut failing = false;
        loop {
            match snapshot() {
                Ok(now) => {
                    if std::mem::take(&mut failing) {
                        tracing::info!("drive events: listing volumes again");
                        on_event(DriveEvent::Changed);
                    } else if let Some(old) = &last {
                        for ev in drives::changes(old, &now) {
                            on_event(ev);
                        }
                    }
                    last = Some(now);
                }
                Err(e) if !failing => {
                    tracing::warn!("drive events: cannot list volumes, retrying: {e}");
                    failing = true;
                }
                Err(_) => {}
            }
            std::thread::sleep(POLL);
        }
    });
}

/// The root of the volume holding `path` (`E:\`, or a mount folder), ending in `\`.
fn volume_root(path: &Path) -> io::Result<PathBuf> {
    let p = wide(path.as_os_str());
    // The longest path Windows has: a relative `path` can name a root longer than itself.
    let mut buf = vec![0u16; 32_768];
    // SAFETY: `p` is NUL-terminated; `buf` is writable for the length passed.
    if unsafe { GetVolumePathNameW(p.as_ptr(), buf.as_mut_ptr(), len_u32(&buf)) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(PathBuf::from(drives::from_wide(&buf)))
}

pub(crate) fn fs_type(path: &Path) -> io::Result<String> {
    let (_, fs, _) = volume_info(&volume_root(path)?)?;
    Ok(drives::fs_name(&fs).to_string())
}

/// The cluster size.
pub(crate) fn block_size(path: &Path) -> io::Result<u64> {
    let root = wide(volume_root(path)?.as_os_str());
    let (mut spc, mut bps, mut free, mut total) = (0u32, 0u32, 0u32, 0u32);
    // SAFETY: `root` is NUL-terminated and the four out pointers are valid.
    let ok = unsafe {
        GetDiskFreeSpaceW(
            root.as_ptr(),
            &raw mut spc,
            &raw mut bps,
            &raw mut free,
            &raw mut total,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((u64::from(spc) * u64::from(bps)).max(512))
}

/// Bytes this user may still write (quotas count), and the size of the volume holding `path`.
pub(crate) fn disk_free(path: &Path) -> io::Result<(u64, u64)> {
    let p = wide(path.as_os_str());
    let (mut avail, mut total, mut free) = (0u64, 0u64, 0u64);
    // SAFETY: `p` is NUL-terminated and the three out pointers are valid.
    let ok =
        unsafe { GetDiskFreeSpaceExW(p.as_ptr(), &raw mut avail, &raw mut total, &raw mut free) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((avail, total))
}

/// The closest Windows has to `syncfs` for a tree the caller wrote (a stage, the kit, a git
/// directory): the whole volume when `flush_whole` can, else every regular file under `path`
/// (or `path` itself), data and metadata, then each directory. A read-only file (which cannot
/// be opened for writing) is left out, and links and junctions are not followed. Without the
/// volume flush it costs one open and one device flush per file, so a caller whose changes sit
/// in a large tree (a copy target, an in-place mirror) lists them for `sync_paths` instead.
pub(crate) fn sync_fs(path: &Path) -> io::Result<()> {
    if flush_whole(path) {
        return Ok(());
    }
    let meta = std::fs::symlink_metadata(path)?;
    if meta.is_file() {
        return flush_file(path);
    }
    let Some(top) = dir_to_flush(path, &meta) else {
        return Ok(());
    };
    // `read_dir` goes through a mount folder onto its volume. Below the top every directory is
    // a plain one: a mount folder or junction there reads as a link and is not walked.
    let mut dirs = vec![path.to_path_buf()];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir)? {
            let entry = entry?;
            let kind = entry.file_type()?;
            if kind.is_dir() {
                dirs.push(entry.path());
            } else if kind.is_file() {
                flush_file(&entry.path())?;
            }
        }
        if dir != path {
            flush_dir(&dir);
        }
    }
    flush_dir(&top);
    Ok(())
}

/// The listed files and directories, each itself (a directory is not walked): the whole volume
/// when `flush_whole` can, else one flush per path, so the work is what the caller changed. A
/// path that is gone was deleted and has nothing left to flush.
pub(crate) fn sync_paths(root: &Path, changed: &[PathBuf]) -> io::Result<()> {
    if flush_whole(root) {
        return Ok(());
    }
    for p in changed {
        match std::fs::symlink_metadata(p) {
            Ok(m) if m.is_file() => flush_file(p)?,
            Ok(m) => {
                if let Some(d) = dir_to_flush(p, &m) {
                    flush_dir(&d);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// The entries of `dir`, after renames into or out of it.
pub(crate) fn sync_dir(dir: &Path) -> io::Result<()> {
    sync_paths(dir, &[dir.to_path_buf()])
}

/// Flushes everything on the volume holding `path` in one call when Windows allows it, and says
/// whether it did. First `FlushFileBuffers` on the volume handle, which needs an administrator.
/// Then, on FAT only, the root directory: fastfat answers a flush of its root directory with a
/// flush of the volume (`FatCommonFlushBuffers` in Microsoft's fastfat source), and a FAT root
/// has no ACL to refuse a user write access. exFAT and NTFS are not assumed to do the same.
/// Both are opened by the volume's GUID path, never by the mount point: a volume mounted in a
/// folder has that folder as its mount point, a directory on the volume holding it.
fn flush_whole(path: &Path) -> bool {
    let name = match volume_root(path).and_then(|r| volume_name(&r)) {
        Ok(n) => n,
        Err(e) => {
            tracing::debug!("volume of {}: {e}", path.display());
            return false;
        }
    };
    match flush_volume(&name) {
        Ok(()) => return true,
        Err(e) => tracing::debug!("flush the volume {name}: {e}"),
    }
    let root = Path::new(&name);
    if !volume_info(root).is_ok_and(|(_, fs, _)| drives::fs_name(&fs) == "vfat") {
        return false;
    }
    match flush_one(root, true) {
        Ok(()) => true,
        Err(e) => {
            tracing::debug!("flush the FAT root {name}: {e}");
            false
        }
    }
}

fn flush_one(p: &Path, dir: bool) -> io::Result<()> {
    let flags = FILE_FLAG_OPEN_REPARSE_POINT | if dir { FILE_FLAG_BACKUP_SEMANTICS } else { 0 };
    OpenOptions::new()
        .write(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(flags)
        .open(p)?
        .sync_all()
}

fn flush_file(p: &Path) -> io::Result<()> {
    match flush_one(p, false) {
        Err(e)
            if e.kind() == io::ErrorKind::PermissionDenied
                && std::fs::symlink_metadata(p).is_ok_and(|m| m.permissions().readonly()) =>
        {
            tracing::debug!("not flushed, read-only: {}", p.display());
            Ok(())
        }
        r => r,
    }
}

/// The directory a flush of `p` (with its `symlink_metadata`) must open, or None when `p` is
/// no directory. A mount point (a drive root, or a folder a volume is mounted in, such as a
/// target's root) is its volume's GUID root: `flush_one` does not follow the reparse point, so
/// the folder itself would be the directory on the volume that holds it. std reports a mount
/// folder as a link, not a directory (its tag, `IO_REPARSE_TAG_MOUNT_POINT`, is a name
/// surrogate), so a link is asked too; a junction has the same tag but names no volume, and is
/// left alone like any other link.
fn dir_to_flush(p: &Path, meta: &std::fs::Metadata) -> Option<PathBuf> {
    if !meta.is_dir() && !meta.is_symlink() {
        return None;
    }
    match volume_name(p) {
        Ok(name) => Some(PathBuf::from(name)),
        Err(_) => meta.is_dir().then(|| p.to_path_buf()),
    }
}

/// Best effort: not every filesystem accepts a flush of a directory handle, so a refusal is
/// logged and the caller goes on.
fn flush_dir(p: &Path) {
    if let Err(e) = flush_one(p, true) {
        tracing::debug!("directory flush of {}: {e}", p.display());
    }
}

/// `\\?\Volume{GUID}\` of the volume mounted at `dir` (a drive root or a mount folder); an
/// error when `dir` is no mount point.
fn volume_name(dir: &Path) -> io::Result<String> {
    let mut point = dir.as_os_str().to_owned();
    if !point.as_encoded_bytes().ends_with(b"\\") {
        point.push("\\");
    }
    let point = wide(&point);
    let mut name = [0u16; NAME_LEN];
    // SAFETY: `point` is NUL-terminated and ends in `\`, as the call requires; `name` is
    // writable for the length passed, which fits a volume GUID path.
    let ok = unsafe {
        GetVolumeNameForVolumeMountPointW(point.as_ptr(), name.as_mut_ptr(), len_u32(&name))
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(drives::from_wide(&name))
}

/// Which file on which volume `f` is, to compare with another handle while both are open: the
/// 128-bit id of NTFS and `ReFS`, else the 64-bit index. FAT and exFAT have only the index, the
/// place of the directory entry: it changes when the file is renamed and is given out again when
/// it is deleted, but no two files have the same one at the same time. An id of all zeros or all
/// ones is how a filesystem says that it has none.
pub(super) fn file_id(f: &File) -> Option<(u64, u128)> {
    let mut info = FILE_ID_INFO::default();
    let size = u32::try_from(size_of::<FILE_ID_INFO>()).ok()?;
    // SAFETY: the handle is open for as long as `f` is borrowed; `info` is a writable
    // FILE_ID_INFO, which is what this class fills in, and `size` is its length.
    let ok = unsafe {
        GetFileInformationByHandleEx(f.as_raw_handle(), FileIdInfo, (&raw mut info).cast(), size)
    };
    let id = u128::from_le_bytes(info.FileId.Identifier);
    if ok != 0 && id != 0 && id != u128::MAX {
        return Some((info.VolumeSerialNumber, id));
    }
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the handle is open for as long as `f` is borrowed; `info` is writable.
    if unsafe { GetFileInformationByHandle(f.as_raw_handle(), &raw mut info) } == 0 {
        return None;
    }
    let index = u64::from(info.nFileIndexHigh) << 32 | u64::from(info.nFileIndexLow);
    (index != 0 && index != u64::MAX).then(|| (info.dwVolumeSerialNumber.into(), index.into()))
}

/// `name` is a volume GUID path ending in `\`; without the `\` it opens the volume itself.
fn flush_volume(name: &str) -> io::Result<()> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .open(name.trim_end_matches('\\'))?
        .sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TempDir;
    use windows_sys::Win32::Storage::FileSystem::{DeleteVolumeMountPointW, SetVolumeMountPointW};

    /// Removes the mount point; declared after the `TempDir`, so it drops before that tree goes.
    struct Mounted(Vec<u16>);

    impl Drop for Mounted {
        fn drop(&mut self) {
            // SAFETY: the mount point is NUL-terminated and ends in `\`, as the call requires.
            unsafe { DeleteVolumeMountPointW(self.0.as_ptr()) };
        }
    }

    /// NTFS gives a file made under a name just freed the old one's creation time.
    #[test]
    fn a_file_renamed_over_an_open_one_is_another_with_the_same_creation_time() {
        use crate::platform::same_file;
        use std::os::windows::fs::FileTimesExt;
        let tmp = TempDir::new();
        let (a, b) = (tmp.path().join("a"), tmp.path().join("b"));
        std::fs::write(&a, b"bad").unwrap();
        std::fs::write(&b, b"mended").unwrap();
        let old = File::open(&a).unwrap();
        assert!(same_file(&old, &File::open(&a).unwrap()).unwrap());

        let created = old.metadata().unwrap().created().unwrap();
        let times = std::fs::FileTimes::new().set_created(created);
        let new = File::options().write(true).open(&b).unwrap();
        new.set_times(times).unwrap();
        drop(new);
        std::fs::rename(&b, &a).unwrap();
        let new = File::open(&a).unwrap();
        assert_eq!(new.metadata().unwrap().created().unwrap(), created);
        assert!(!same_file(&old, &new).unwrap());
    }

    #[test]
    fn a_volume_mounted_in_a_folder_is_flushed_through_its_guid_root() {
        let tmp = TempDir::new();
        let name = volume_name(&volume_root(tmp.path()).unwrap()).unwrap();
        let folder = tmp.path().join("mnt");
        std::fs::create_dir(&folder).unwrap();
        let mut point = folder.clone().into_os_string();
        point.push("\\");
        let point = wide(&point);
        let volume = wide(OsStr::new(&name));
        // The volume holding the temp dir, mounted again in a folder on itself.
        // SAFETY: both strings are NUL-terminated and end in `\`, as the call requires.
        if unsafe { SetVolumeMountPointW(point.as_ptr(), volume.as_ptr()) } == 0 {
            let e = io::Error::last_os_error();
            assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "{e}");
            eprintln!("skipped: mounting a volume needs an administrator");
            return;
        }
        let _mounted = Mounted(point);

        let meta = std::fs::symlink_metadata(&folder).unwrap();
        assert_eq!(dir_to_flush(&folder, &meta), Some(PathBuf::from(&name)));

        let plain = tmp.path().join("plain");
        std::fs::create_dir(&plain).unwrap();
        let meta = std::fs::symlink_metadata(&plain).unwrap();
        assert_eq!(dir_to_flush(&plain, &meta), Some(plain.clone()));

        let file = plain.join("f");
        std::fs::write(&file, b"x").unwrap();
        let meta = std::fs::symlink_metadata(&file).unwrap();
        assert_eq!(dir_to_flush(&file, &meta), None);

        sync_paths(tmp.path(), &[folder, plain, file]).unwrap();
    }
}
