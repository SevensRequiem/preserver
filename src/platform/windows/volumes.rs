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
    BusTypeUsb, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, FindFirstVolumeW, FindNextVolumeW, FindVolumeClose,
    GetDiskFreeSpaceExW, GetDiskFreeSpaceW, GetVolumeInformationW,
    GetVolumeNameForVolumeMountPointW, GetVolumePathNameW, GetVolumePathNamesForVolumeNameW,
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

/// The closest Windows has to `syncfs`. First the volume itself (`FlushFileBuffers` on the volume
/// flushes everything on it, as syncfs does), which Windows allows only to an administrator, and
/// sometimes on removable media. Otherwise every regular file under `path` (or `path` itself) is
/// flushed, data and metadata, and then each directory where the filesystem accepts that. That
/// covers what the callers wrote under `path`, but not a rename's old parent outside it, and a
/// read-only file (which cannot be opened for writing) is left out. It costs one open and one
/// device flush per file, so a large tree takes a while.
pub(crate) fn sync_fs(path: &Path) -> io::Result<()> {
    match flush_volume(path) {
        Ok(()) => return Ok(()),
        Err(e) => tracing::debug!(
            "flush the volume of {}: {e}; flushing file by file",
            path.display()
        ),
    }
    let flush = |p: &Path, dir: bool| -> io::Result<()> {
        let flags = FILE_FLAG_OPEN_REPARSE_POINT | if dir { FILE_FLAG_BACKUP_SEMANTICS } else { 0 };
        OpenOptions::new()
            .write(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .custom_flags(flags)
            .open(p)?
            .sync_all()
    };
    let file = |p: &Path| match flush(p, false) {
        Err(e)
            if e.kind() == io::ErrorKind::PermissionDenied
                && std::fs::symlink_metadata(p).is_ok_and(|m| m.permissions().readonly()) =>
        {
            tracing::debug!("not flushed, read-only: {}", p.display());
            Ok(())
        }
        r => r,
    };
    let meta = std::fs::symlink_metadata(path)?;
    if meta.is_file() {
        return file(path);
    }
    if !meta.is_dir() {
        return Ok(());
    }
    // A link or junction is not followed: what it points at is not the caller's to flush.
    let mut dirs = vec![path.to_path_buf()];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir)? {
            let entry = entry?;
            let kind = entry.file_type()?;
            if kind.is_dir() {
                dirs.push(entry.path());
            } else if kind.is_file() {
                file(&entry.path())?;
            }
        }
        if let Err(e) = flush(&dir, true) {
            tracing::debug!("directory flush of {}: {e}", dir.display());
        }
    }
    Ok(())
}

fn flush_volume(path: &Path) -> io::Result<()> {
    let root = wide(volume_root(path)?.as_os_str());
    let mut name = [0u16; NAME_LEN];
    // SAFETY: `root` is a NUL-terminated mount point ending in `\`; `name` is writable for the
    // length passed, which fits a volume GUID path.
    let ok = unsafe {
        GetVolumeNameForVolumeMountPointW(root.as_ptr(), name.as_mut_ptr(), len_u32(&name))
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .open(drives::from_wide(&name).trim_end_matches('\\'))?
        .sync_all()
}
