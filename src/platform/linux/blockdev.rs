//! Which whole disks the running system uses, from the kernel's own view: `/proc/self/mountinfo`,
//! `/proc/swaps` and the holder links in `/sys`. A filesystem on LUKS, LVM or md resolves through
//! `slaves/` to the partitions under it, and a partition to its disk, which udisks' mount points
//! alone do not show (they sit on the mapped device, not the disk). A loop device resolves
//! through its `loop/backing_file` when that is a block device, and every bound one marks the
//! disk under it busy, mounted or not.

use crate::platform::{DiskIdent, HostDisks};
use std::ffi::OsStr;
use std::io;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
struct Mount {
    dev: (u32, u32),
    point: PathBuf,
    source: String,
}

/// Fails only when mountinfo cannot be read: without it nothing is known about the system's
/// disks, and the caller refuses to write anything.
pub(crate) fn host_disks() -> io::Result<HostDisks> {
    let mounts = parse_mountinfo(&std::fs::read_to_string("/proc/self/mountinfo")?);
    let swaps = std::fs::read_to_string("/proc/swaps").unwrap_or_default();
    let exe = std::env::current_exe().ok();
    Ok(scan(
        Path::new("/sys"),
        &mounts,
        &swaps,
        exe.as_deref(),
        &block_dev,
    ))
}

/// The disk sequence number of the block device with these numbers now, `None` before Linux
/// 5.15 (no `diskseq` file).
pub(crate) fn diskseq(dev: u64) -> Option<u64> {
    let (major, minor) = (rustix::fs::major(dev), rustix::fs::minor(dev));
    std::fs::read_to_string(format!("/sys/dev/block/{major}:{minor}/diskseq"))
        .ok()?
        .trim()
        .parse()
        .ok()
}

/// Which attach of which disk an open descriptor is on: its `st_rdev` and the `diskseq` of
/// the device with those numbers, read while the descriptor is held. Device numbers are not
/// handed out again while a descriptor keeps the disk alive, so a live device with these
/// numbers is the descriptor's own, and a sequence number is never reused: a match with what
/// a listing recorded means the same attach of the same disk. No ioctl (`BLKGETDISKSEQ`), so
/// no unsafe code.
pub(crate) fn disk_ident(f: &std::fs::File) -> io::Result<DiskIdent> {
    let m = f.metadata()?;
    if !m.file_type().is_block_device() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a block device",
        ));
    }
    Ok((m.rdev(), diskseq(m.rdev())))
}

/// The device numbers of a block special file.
fn block_dev(path: &Path) -> Option<(u32, u32)> {
    let m = std::fs::metadata(path).ok()?;
    if !m.file_type().is_block_device() {
        return None;
    }
    Some((rustix::fs::major(m.rdev()), rustix::fs::minor(m.rdev())))
}

fn scan(
    sys: &Path,
    mounts: &[Mount],
    swaps: &str,
    exe: Option<&Path>,
    dev_of: &dyn Fn(&Path) -> Option<(u32, u32)>,
) -> HostDisks {
    // btrfs reports an anonymous 0:N in mountinfo, so the source device decides when it is one.
    let disks = |m: &Mount| {
        let dev = Some(&m.source)
            .filter(|s| s.starts_with("/dev/"))
            .and_then(|s| dev_of(Path::new(s)))
            .or((m.dev.0 != 0).then_some(m.dev));
        dev.map(|d| disks_of(sys, d, dev_of)).unwrap_or_default()
    };
    let mut out = HostDisks::default();
    for m in mounts {
        for d in disks(m) {
            out.busy.push((d, m.point.display().to_string()));
        }
    }
    for dev in swap_devices(swaps) {
        for d in dev_of(Path::new(&dev))
            .map(|n| disks_of(sys, n, dev_of))
            .unwrap_or_default()
        {
            out.busy.push((d, format!("swap {dev}")));
        }
    }
    // A bound loop device reads its disk whether or not anything is mounted from it, and
    // nothing else marks that disk as taken.
    for e in std::fs::read_dir(sys.join("block"))
        .into_iter()
        .flatten()
        .flatten()
    {
        let name = e.file_name().to_string_lossy().into_owned();
        let Ok(dir) = std::fs::canonicalize(e.path()) else {
            continue;
        };
        if !dir.join("loop/backing_file").exists() {
            continue;
        }
        let mut under = Vec::new();
        leaves(sys, &dir, 0, dev_of, &mut under);
        for d in under.into_iter().filter(|d| *d != name) {
            out.busy.push((d, format!("loop device /dev/{name}")));
        }
    }
    let wanted = [
        ("/", Some(Path::new("/"))),
        ("/boot", Some(Path::new("/boot"))),
        ("/boot/efi", Some(Path::new("/boot/efi"))),
        ("this program", exe),
    ];
    for (what, path) in wanted {
        let Some(at) = path.and_then(|p| std::fs::canonicalize(p).ok()) else {
            continue;
        };
        if let Some(m) = mount_for(mounts, &at) {
            for d in disks(m) {
                out.system.push((d, what.to_string()));
            }
        }
    }
    for v in [&mut out.busy, &mut out.system] {
        v.sort();
        v.dedup();
    }
    out
}

/// mountinfo escapes space, tab, newline and backslash in paths as octal.
fn unescape(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut pos = 0;
    while pos < bytes.len() {
        let octal = bytes
            .get(pos + 1..pos + 4)
            .filter(|ds| ds.iter().all(|ch| (b'0'..=b'7').contains(ch)));
        match octal {
            Some(ds) if bytes[pos] == b'\\' => {
                let value = ds
                    .iter()
                    .fold(0u32, |acc, ch| acc * 8 + u32::from(ch - b'0'));
                out.push(u8::try_from(value).unwrap_or(b'?'));
                pos += 4;
            }
            _ => {
                out.push(bytes[pos]);
                pos += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_mountinfo(text: &str) -> Vec<Mount> {
    text.lines()
        .filter_map(|line| {
            let (head, tail) = line.split_once(" - ")?;
            let head: Vec<&str> = head.split(' ').collect();
            let (maj, min) = head.get(2)?.split_once(':')?;
            let source = tail.split(' ').nth(1)?;
            Some(Mount {
                dev: (maj.parse().ok()?, min.parse().ok()?),
                point: PathBuf::from(unescape(head.get(4)?)),
                source: unescape(source),
            })
        })
        .collect()
}

/// The mount `path` lies on: the deepest mount point above it, the later one where two are
/// stacked on the same point.
fn mount_for<'a>(mounts: &'a [Mount], path: &Path) -> Option<&'a Mount> {
    mounts
        .iter()
        .filter(|m| path.starts_with(&m.point))
        .max_by_key(|m| m.point.components().count())
}

/// Swap partitions and devices; a swap file lives on a mount, which already counts.
fn swap_devices(text: &str) -> Vec<String> {
    text.lines()
        .skip(1)
        .filter_map(|l| l.split_whitespace().next())
        .map(unescape)
        .filter(|d| d.starts_with("/dev/"))
        .collect()
}

/// The whole disks under a block device, by kernel name: through every holder layer down to
/// the partitions, then to the disk each one is on.
fn disks_of(
    sys: &Path,
    dev: (u32, u32),
    dev_of: &dyn Fn(&Path) -> Option<(u32, u32)>,
) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(dir) = sys_dir(sys, dev) {
        leaves(sys, &dir, 0, dev_of, &mut out);
    }
    out.sort();
    out.dedup();
    out
}

fn sys_dir(sys: &Path, (major, minor): (u32, u32)) -> Option<PathBuf> {
    std::fs::canonicalize(sys.join(format!("dev/block/{major}:{minor}"))).ok()
}

fn leaves(
    sys: &Path,
    dir: &Path,
    depth: u8,
    dev_of: &dyn Fn(&Path) -> Option<(u32, u32)>,
    out: &mut Vec<String>,
) {
    // Real stacks are a few layers deep; the bound only keeps a looping fake tree finite.
    let deeper = depth < 16;
    let slaves: Vec<PathBuf> = std::fs::read_dir(dir.join("slaves"))
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| std::fs::canonicalize(e.path()).ok())
        .collect();
    if !slaves.is_empty() && deeper {
        for s in slaves {
            leaves(sys, &s, depth + 1, dev_of, out);
        }
        return;
    }
    // A loop device registers no holder link on what it reads, and the loop driver does not
    // claim it either: only `loop/backing_file` names it. A regular backing file lives on a
    // mount, which counts by itself, so only a block device is followed.
    let backing = std::fs::read_to_string(dir.join("loop/backing_file"))
        .ok()
        .and_then(|f| dev_of(Path::new(f.trim_end_matches('\n'))))
        .and_then(|d| sys_dir(sys, d));
    if let Some(b) = backing.filter(|_| deeper) {
        leaves(sys, &b, depth + 1, dev_of, out);
        return;
    }
    let disk = if dir.join("partition").exists() {
        dir.parent()
    } else {
        Some(dir)
    };
    if let Some(name) = disk.and_then(Path::file_name).and_then(OsStr::to_str) {
        out.push(name.to_string());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TempDir;
    use std::os::unix::fs::symlink;

    const MOUNTINFO: &str = "\
22 1 0:35 / / rw,relatime shared:1 - btrfs /dev/mapper/luks-abc rw,subvol=/root
23 22 259:2 / /boot rw,relatime shared:2 - ext4 /dev/nvme0n1p2 rw
24 22 0:35 /home /home rw,relatime shared:3 - btrfs /dev/mapper/luks-abc rw,subvol=/home
25 22 0:22 / /proc rw - proc proc rw
26 22 8:17 / /run/media/u/My\\040Stick rw,nosuid - exfat /dev/sdb1 rw
";

    #[test]
    fn mountinfo_fields_and_escapes() {
        let m = parse_mountinfo(MOUNTINFO);
        assert_eq!(m.len(), 5);
        assert_eq!(
            m[0],
            Mount {
                dev: (0, 35),
                point: "/".into(),
                source: "/dev/mapper/luks-abc".into()
            }
        );
        assert_eq!(m[4].point, Path::new("/run/media/u/My Stick"));
        assert_eq!(m[4].dev, (8, 17));
        assert_eq!(parse_mountinfo("garbage\n1 2 x / /\n"), Vec::new());
        assert_eq!(unescape(r"a\134b\011c\9"), "a\\b\tc\\9");
    }

    #[test]
    fn the_deepest_mount_holds_a_path() {
        let m = parse_mountinfo(MOUNTINFO);
        let at = |p: &str| mount_for(&m, Path::new(p)).map(|m| m.point.display().to_string());
        assert_eq!(at("/home/u/.local/bin/preserver").as_deref(), Some("/home"));
        assert_eq!(at("/boot/efi").as_deref(), Some("/boot"));
        assert_eq!(at("/usr").as_deref(), Some("/"));
        assert_eq!(
            at("/homework").as_deref(),
            Some("/"),
            "whole components only"
        );
        let stacked = parse_mountinfo(
            "1 0 8:1 / /mnt rw - ext4 /dev/sda1 rw\n2 1 8:17 / /mnt rw - ext4 /dev/sdb1 rw\n",
        );
        assert_eq!(
            mount_for(&stacked, Path::new("/mnt/x")).map(|m| m.dev),
            Some((8, 17))
        );
    }

    #[test]
    fn only_a_block_device_has_an_ident() {
        let tmp = TempDir::new();
        let file = tmp.path().join("disk.img");
        std::fs::write(&file, b"x").unwrap();
        let e = disk_ident(&std::fs::File::open(&file).unwrap()).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(diskseq(0), None, "0:0 is no disk");
    }

    #[test]
    fn swaps_list_devices_only() {
        let text = "Filename\tType\tSize\tUsed\tPriority\n/dev/zram0  partition 8G 0 100\n\
                    /swapfile  file 2G 0 -2\n/dev/dm-2  partition 4G 0 -3\n";
        assert_eq!(swap_devices(text), ["/dev/zram0", "/dev/dm-2"]);
    }

    /// A sysfs with nvme0n1 (p2 /boot, p3 under LUKS dm-0), sdb (sdb1) and md0 over sdc1+sdd.
    fn fake_sys(root: &Path) {
        let dev = |p: &str| {
            std::fs::create_dir_all(root.join(p)).unwrap();
        };
        let part = |p: &str| {
            dev(p);
            std::fs::write(root.join(p).join("partition"), "1\n").unwrap();
        };
        let n = "devices/pci0/nvme/nvme0/block/nvme0n1";
        dev(n);
        part(&format!("{n}/nvme0n1p2"));
        part(&format!("{n}/nvme0n1p3"));
        let s = "devices/pci0/usb1/block/sdb";
        dev(s);
        part(&format!("{s}/sdb1"));
        let c = "devices/pci0/sata/block/sdc";
        dev(c);
        part(&format!("{c}/sdc1"));
        dev("devices/pci0/sata/block/sdd");
        dev("devices/virtual/block/dm-0/slaves");
        symlink(
            root.join(format!("{n}/nvme0n1p3")),
            root.join("devices/virtual/block/dm-0/slaves/nvme0n1p3"),
        )
        .unwrap();
        dev("devices/virtual/block/md0/slaves");
        symlink(
            root.join(format!("{c}/sdc1")),
            root.join("devices/virtual/block/md0/slaves/sdc1"),
        )
        .unwrap();
        symlink(
            root.join("devices/pci0/sata/block/sdd"),
            root.join("devices/virtual/block/md0/slaves/sdd"),
        )
        .unwrap();
        let sde = "devices/pci0/usb2/block/sde";
        dev(sde);
        part(&format!("{sde}/sde1"));
        let sdf = "devices/pci0/usb3/block/sdf";
        dev(sdf);
        // loop0 over sde1 (bound, nothing mounted), loop1 over all of sdf, loop2 over a file,
        // loop3 unbound.
        for (name, backing) in [
            ("loop0", Some("/dev/sde1\n")),
            ("loop1", Some("/dev/sdf\n")),
            ("loop2", Some("/home/u/disk.img (deleted)\n")),
            ("loop3", None),
        ] {
            let at = format!("devices/virtual/block/{name}");
            dev(&at);
            if let Some(b) = backing {
                dev(&format!("{at}/loop"));
                std::fs::write(root.join(&at).join("loop/backing_file"), b).unwrap();
            }
        }
        dev("block");
        for name in ["sde", "sdf", "loop0", "loop1", "loop2", "loop3"] {
            let at = match name {
                "sde" => sde.to_string(),
                "sdf" => sdf.to_string(),
                _ => format!("devices/virtual/block/{name}"),
            };
            symlink(root.join(at), root.join("block").join(name)).unwrap();
        }
        dev("dev/block");
        for (num, at) in [
            ("259:2", format!("{n}/nvme0n1p2")),
            ("253:0", "devices/virtual/block/dm-0".into()),
            ("8:17", format!("{s}/sdb1")),
            ("8:16", s.into()),
            ("9:0", "devices/virtual/block/md0".into()),
            ("8:64", sde.into()),
            ("8:65", format!("{sde}/sde1")),
            ("8:80", sdf.into()),
            ("7:0", "devices/virtual/block/loop0".into()),
            ("7:1", "devices/virtual/block/loop1".into()),
            ("7:2", "devices/virtual/block/loop2".into()),
        ] {
            symlink(root.join(at), root.join("dev/block").join(num)).unwrap();
        }
    }

    fn fake_devs(p: &Path) -> Option<(u32, u32)> {
        match p.to_str()? {
            "/dev/mapper/luks-abc" => Some((253, 0)),
            "/dev/nvme0n1p2" => Some((259, 2)),
            "/dev/sdb1" => Some((8, 17)),
            "/dev/md0" => Some((9, 0)),
            "/dev/sde1" => Some((8, 65)),
            "/dev/sdf" => Some((8, 80)),
            "/dev/loop1" => Some((7, 1)),
            _ => None,
        }
    }

    #[test]
    fn holders_resolve_to_whole_disks() {
        let tmp = TempDir::new();
        fake_sys(tmp.path());
        let sys = tmp.path();
        let of = |dev| disks_of(sys, dev, &fake_devs);
        assert_eq!(of((253, 0)), ["nvme0n1"], "LUKS on a partition");
        assert_eq!(of((259, 2)), ["nvme0n1"], "a partition");
        assert_eq!(of((8, 16)), ["sdb"], "a whole disk");
        assert_eq!(of((9, 0)), ["sdc", "sdd"], "md over a partition and a disk");
        assert_eq!(of((1, 1)), Vec::<String>::new(), "unknown numbers");
        assert_eq!(of((7, 0)), ["sde"], "a loop device over a partition");
        assert_eq!(of((7, 1)), ["sdf"], "a loop device over a whole disk");
        assert_eq!(of((7, 2)), ["loop2"], "a loop device over a file");
    }

    #[test]
    fn scan_names_system_and_busy_disks() {
        let tmp = TempDir::new();
        fake_sys(tmp.path());
        let mounts = parse_mountinfo(&format!(
            "{MOUNTINFO}27 22 7:1 / /mnt/img rw - ext4 /dev/loop1 rw\n"
        ));
        let swaps = "Filename Type\n/dev/md0 partition 1G 0 -2\n";
        let got = scan(
            tmp.path(),
            &mounts,
            swaps,
            Some(Path::new("/proc/self")),
            &fake_devs,
        );
        let names = |v: &[(String, String)]| -> Vec<String> {
            v.iter().map(|(d, w)| format!("{d} {w}")).collect()
        };
        assert_eq!(
            names(&got.busy),
            [
                "nvme0n1 /",
                "nvme0n1 /boot",
                "nvme0n1 /home",
                "sdb /run/media/u/My Stick",
                "sdc swap /dev/md0",
                "sdd swap /dev/md0",
                "sde loop device /dev/loop0",
                "sdf /mnt/img",
                "sdf loop device /dev/loop1",
            ]
        );
        // `/proc/self` canonicalizes to /proc/<pid>, on the proc mount: no disk.
        assert!(got.system.iter().all(|(d, _)| d == "nvme0n1"), "{got:?}");
        assert!(got.system.iter().any(|(_, w)| w == "/"), "{got:?}");
    }
}
