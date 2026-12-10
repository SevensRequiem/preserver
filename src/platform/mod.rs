//! One module per OS with the same free functions; only one is ever compiled.

use std::io::Write;
use std::path::{Path, PathBuf};

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub(crate) use linux::*;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub(crate) use windows::*;

// The Windows modules with no FFI, so their tests run on Linux too.
#[cfg(all(test, not(windows)))]
#[path = "windows/drives.rs"]
mod windows_drives;
#[cfg(all(test, not(windows)))]
#[path = "windows/tasks.rs"]
mod windows_tasks;

#[derive(Debug)]
pub(crate) struct FsInfo {
    pub device: String,
    pub id: String,
    pub label: String,
    pub fstype: String,
    pub size: u64,
    pub mount: Option<PathBuf>,
    pub removable: bool,
}

/// Where a drive is, as far as a lane may know: lanes locate drives and never mount them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DriveAt {
    Absent,
    Unmounted,
    Mounted(PathBuf),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DriveEvent {
    /// A filesystem appeared (a plug-in): its udisks object path, on Windows its volume GUID path.
    Added(String),
    /// A mount changed, or events may have been missed.
    Changed,
}

/// The security key prompt went unanswered, or ssh failed after `gh` had reached GitHub.
#[derive(Debug)]
pub(crate) struct TouchMissing(pub String);

impl std::fmt::Display for TouchMissing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the security key was not touched ({})", self.0)
    }
}

impl std::error::Error for TouchMissing {}

/// `paths` (each under `root`) and every directory from their parents up to `root` itself, each
/// once: the `sync_paths` list for paths written, renamed or created under `root`. Every
/// ancestor is listed, not only the parent, because a directory made on the way (`ensure_dir`,
/// `create_dir_all`) is an entry in the one above it.
pub(crate) fn with_parents<'a>(
    root: &Path,
    paths: impl IntoIterator<Item = &'a Path>,
) -> Vec<PathBuf> {
    let mut out = std::collections::BTreeSet::new();
    for p in paths {
        out.insert(p.to_path_buf());
        for dir in p.ancestors().skip(1).take_while(|a| a.starts_with(root)) {
            if !out.insert(dir.to_path_buf()) {
                break;
            }
        }
    }
    out.into_iter().collect()
}

/// Writes an owner-only file through `<file>.tmp` and a rename, creating the parent directory.
pub(crate) fn write_private(file: &Path, data: &[u8]) -> std::io::Result<()> {
    if let Some(dir) = file.parent() {
        private_dir_all(dir)?;
    }
    let mut tmp = file.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = Path::new(&tmp);
    match std::fs::remove_file(tmp) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    private_file_new(tmp)?.write_all(data)?;
    std::fs::rename(tmp, file)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn with_parents_lists_each_file_and_directory_once() {
        let got = with_parents(
            Path::new("/t"),
            [Path::new("/t/a/x"), Path::new("/t/a/y"), Path::new("/t/z")],
        );
        let want: Vec<PathBuf> = ["/t", "/t/a", "/t/a/x", "/t/a/y", "/t/z"]
            .iter()
            .map(PathBuf::from)
            .collect();
        assert_eq!(got, want);
    }

    #[test]
    fn with_parents_lists_every_directory_up_to_root_and_none_above() {
        // `m/n` may be new, so `m` gained an entry and `r` may have too.
        let got = with_parents(Path::new("/d/r"), [Path::new("/d/r/m/n/f")]);
        let want: Vec<PathBuf> = ["/d/r", "/d/r/m", "/d/r/m/n", "/d/r/m/n/f"]
            .iter()
            .map(PathBuf::from)
            .collect();
        assert_eq!(got, want);
        let shallow_first = with_parents(
            Path::new("/d"),
            [
                Path::new("/d/a"),
                Path::new("/d/a/b/c"),
                Path::new("/d/x/y"),
            ],
        );
        let want: Vec<PathBuf> = ["/d", "/d/a", "/d/a/b", "/d/a/b/c", "/d/x", "/d/x/y"]
            .iter()
            .map(PathBuf::from)
            .collect();
        assert_eq!(shallow_first, want);
    }
}
