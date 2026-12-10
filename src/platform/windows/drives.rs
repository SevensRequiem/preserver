//! The Windows volume logic that needs no FFI: ids, filesystem names, wide strings and the drive
//! watcher's diff. Compiled on Linux too, for its tests.

use crate::config::DriveId;
use crate::platform::DriveEvent;
use std::collections::BTreeMap;
use std::path::PathBuf;

/// The name `copy::plan::Limits` and `public` use for a filesystem `GetVolumeInformationW` names.
/// Windows applies its own name rules on every volume it mounts, so anything that is not FAT or
/// exFAT plans like NTFS.
pub(crate) fn fs_name(windows: &str) -> &'static str {
    let w = windows.to_ascii_uppercase();
    if w.starts_with("FAT") {
        "vfat"
    } else if w == "EXFAT" {
        "exfat"
    } else {
        "ntfs"
    }
}

/// The id as udisks spells it, so one `drives.d` entry matches on both OSes: FAT and exFAT
/// `XXXX-XXXX`, NTFS the 64-bit serial as 16 hex digits. Without the 64-bit serial (the volume
/// would not answer `FSCTL_GET_NTFS_VOLUME_DATA`) NTFS gets its low 32 bits as 8 digits and no
/// dash, which `id_matches` reads as a partial id.
pub(crate) fn volume_id(windows_fs: &str, serial: u32, ntfs: Option<u64>) -> String {
    match ntfs {
        Some(full) if windows_fs.eq_ignore_ascii_case("NTFS") => format!("{full:016X}"),
        None if windows_fs.eq_ignore_ascii_case("NTFS") => format!("{serial:08X}"),
        _ => format!("{:04X}-{:04X}", serial >> 16, serial & 0xFFFF),
    }
}

/// `id` names this volume. A configured 16-digit NTFS id also matches the partial 8-digit one
/// on its low 32 bits, the part `GetVolumeInformationW` reports.
pub(crate) fn id_matches(id: &DriveId, volume: &str) -> bool {
    if id.matches(volume) {
        return true;
    }
    let key = id.key();
    volume.len() == 8
        && !volume.contains('-')
        && key.len() == 16
        && key.ends_with(&volume.to_ascii_uppercase())
}

/// Text up to the first NUL.
pub(crate) fn from_wide(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

/// A `REG_MULTI_SZ` style list: strings each ended by a NUL, the list by an empty one.
pub(crate) fn multi_sz(buf: &[u16]) -> Vec<String> {
    buf.split(|&c| c == 0)
        .take_while(|s| !s.is_empty())
        .map(String::from_utf16_lossy)
        .collect()
}

/// Every volume (its `\\?\Volume{GUID}\` name) with the paths it is mounted at.
pub(crate) type Snapshot = BTreeMap<String, Vec<PathBuf>>;

/// What changed between two polls, as the Linux watcher reports it: `Added` for a volume that
/// has a path now and had none (plugged in, or given a letter after arrival), one `Changed` for
/// anything else (removed, letter moved).
pub(crate) fn changes(old: &Snapshot, new: &Snapshot) -> Vec<DriveEvent> {
    let mut out = Vec::new();
    let mut other = old.keys().any(|v| !new.contains_key(v));
    for (vol, paths) in new {
        let before = old.get(vol);
        if !paths.is_empty() && before.is_none_or(Vec::is_empty) {
            out.push(DriveEvent::Added(vol.clone()));
        } else if before != Some(paths) {
            other = true;
        }
    }
    if other {
        out.push(DriveEvent::Changed);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filesystem_names_map_onto_the_planners() {
        for (w, want) in [
            ("FAT32", "vfat"),
            ("FAT", "vfat"),
            ("exFAT", "exfat"),
            ("NTFS", "ntfs"),
            ("ReFS", "ntfs"),
        ] {
            assert_eq!(fs_name(w), want, "{w}");
        }
    }

    #[test]
    fn ids_are_spelled_like_udisks() {
        assert_eq!(volume_id("FAT32", 0xABCD_1234, None), "ABCD-1234");
        assert_eq!(volume_id("exFAT", 0x0012_00EF, None), "0012-00EF");
        assert_eq!(
            volume_id("NTFS", 0x8A5C_D3A3, Some(0x6A8A_5D0D_8A5C_D3A3)),
            "6A8A5D0D8A5CD3A3"
        );
        assert_eq!(volume_id("NTFS", 0x8A5C_D3A3, None), "8A5CD3A3");
    }

    #[test]
    fn a_partial_ntfs_id_matches_on_its_low_half_only() {
        let ntfs: DriveId = "6a8a5d0d8a5cd3a3".parse().unwrap();
        assert!(id_matches(&ntfs, "6A8A5D0D8A5CD3A3"));
        assert!(id_matches(&ntfs, "8A5CD3A3"));
        assert!(
            !id_matches(&ntfs, "8A5C-D3A3"),
            "a FAT serial is not partial"
        );
        assert!(!id_matches(&ntfs, "6A8A5D0D"));
        let fat: DriveId = "ABCD-1234".parse().unwrap();
        assert!(id_matches(&fat, "ABCD-1234"));
        assert!(!id_matches(&fat, "00001234"));
    }

    #[test]
    fn wide_strings() {
        let w = |s: &str| s.encode_utf16().collect::<Vec<_>>();
        assert_eq!(from_wide(&w("C:\\\0junk")), "C:\\");
        assert_eq!(from_wide(&w("no nul")), "no nul");
        assert_eq!(
            multi_sz(&w("C:\\\0D:\\mnt\\\0\0junk")),
            ["C:\\", "D:\\mnt\\"]
        );
        assert_eq!(multi_sz(&w("\0\0")), Vec::<String>::new());
        assert_eq!(multi_sz(&[]), Vec::<String>::new());
    }

    #[test]
    fn diff_reports_arrivals_and_other_changes() {
        let snap = |v: &[(&str, &[&str])]| -> Snapshot {
            v.iter()
                .map(|(k, p)| ((*k).to_string(), p.iter().map(PathBuf::from).collect()))
                .collect()
        };
        let base = snap(&[("C", &["C:\\"])]);
        assert_eq!(changes(&base, &base), Vec::<DriveEvent>::new());
        let added = |v: &str| DriveEvent::Added(v.to_string());
        let cases = [
            (
                "plugged in",
                snap(&[("C", &["C:\\"]), ("E", &["E:\\"])]),
                vec![added("E")],
            ),
            (
                "no letter yet",
                snap(&[("C", &["C:\\"]), ("E", &[])]),
                vec![DriveEvent::Changed],
            ),
            ("removed", snap(&[]), vec![DriveEvent::Changed]),
            (
                "letter moved",
                snap(&[("C", &["D:\\"])]),
                vec![DriveEvent::Changed],
            ),
        ];
        for (name, new, want) in cases {
            assert_eq!(changes(&base, &new), want, "{name}");
        }
        let lettered = snap(&[("C", &["C:\\"]), ("E", &["E:\\"])]);
        assert_eq!(
            changes(&snap(&[("C", &["C:\\"]), ("E", &[])]), &lettered),
            [added("E")],
            "a letter given after arrival is the plug-in"
        );
        assert_eq!(
            changes(&snap(&[("C", &["C:\\"]), ("X", &["X:\\"])]), &lettered),
            [added("E"), DriveEvent::Changed]
        );
    }
}
