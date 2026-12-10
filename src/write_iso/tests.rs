use super::*;
use crate::copy::rules::{Rule, rule_id, upsert};
use crate::testutil::{TempDir, paths};
use std::sync::Mutex;

const PRIMARY: &str = "0123-ABCD";
const MIB: u64 = 1 << 20;

fn config() -> Config {
    Config::parse(&format!("owners = [\"o\"]\nprimary_uuid = \"{PRIMARY}\"\n")).unwrap()
}

/// An ISO longer than one chunk with no repeating pattern a short read could hide.
fn iso_bytes() -> Vec<u8> {
    (0..5 * MIB + 123)
        .map(|i| u8::try_from((i * 7 + i / 4093) % 251).unwrap())
        .collect()
}

/// `<root>/mnt/preserver/public/fedora-iso/45-1/sub/F.iso`, listed in the version's sums
/// with `sum` (its real hash when `None`).
fn publish(root: &Path, data: &[u8], sum: Option<&str>) -> PathBuf {
    let vdir = root.join("mnt/preserver/public/fedora-iso/45-1");
    std::fs::create_dir_all(vdir.join("sub")).unwrap();
    std::fs::write(vdir.join("SET.toml"), "").unwrap();
    std::fs::write(vdir.join("sub/F.iso"), data).unwrap();
    std::fs::write(vdir.join("sub/notes.txt"), "x").unwrap();
    let real = hex(&Sha256::digest(data));
    std::fs::write(
        vdir.join("SHA256SUMS"),
        format!(
            "{}  sub/F.iso\n{}  sub/notes.txt\n",
            sum.unwrap_or(&real),
            hex(&Sha256::digest(b"x"))
        ),
    )
    .unwrap();
    vdir.join("sub/F.iso")
}

fn stick(size: u64) -> Disk {
    Disk {
        object: "/org/freedesktop/UDisks2/block_devices/sdb".into(),
        device: "/dev/sdb".into(),
        drive_id: "SanDisk-Cruzer-Blade-4C53".into(),
        model: "SanDisk Cruzer Blade".into(),
        size,
        read_only: false,
        ids: vec!["AAAA-0001".into()],
        mounts: Vec::new(),
    }
}

fn guard(host: HostDisks) -> Guard {
    Guard {
        primary: PRIMARY.parse().unwrap(),
        protected: vec![(
            "BBBB-0002".parse().unwrap(),
            "the target of copy rule r".into(),
        )],
        host,
    }
}

#[test]
fn an_iso_is_found_from_its_path() {
    let tmp = TempDir::new();
    let path = publish(tmp.path(), b"iso", None);
    let iso = locate_iso(&path).unwrap();
    assert_eq!(
        (
            iso.set.as_str(),
            iso.version.as_str(),
            iso.rel.as_str(),
            iso.len
        ),
        ("fedora-iso", "45-1", "sub/F.iso", 3)
    );
    assert_eq!(iso.sha256, hex(&Sha256::digest(b"iso")));
    assert_eq!(iso.name(), "fedora-iso/45-1/sub/F.iso");

    // A link from elsewhere is followed to the real file.
    #[cfg(unix)]
    {
        let link = tmp.path().join("my.iso");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert_eq!(locate_iso(&link).unwrap().rel, "sub/F.iso");
    }
}

#[test]
fn only_a_listed_file_of_a_published_version_counts() {
    let tmp = TempDir::new();
    let path = publish(tmp.path(), b"iso", None);
    let vdir = path.parent().unwrap().parent().unwrap().to_path_buf();
    let err = |p: &Path| format!("{:#}", locate_iso(p).unwrap_err());

    std::fs::write(vdir.join("sub/extra.iso"), b"x").unwrap();
    assert!(err(&vdir.join("sub/extra.iso")).contains("not listed"));
    assert!(err(&vdir.join("SET.toml")).contains("not listed"));

    let outside = tmp.path().join("Downloads/F.iso");
    std::fs::create_dir_all(outside.parent().unwrap()).unwrap();
    std::fs::write(&outside, b"iso").unwrap();
    assert!(err(&outside).contains("not a file of a public set"));

    let stage = tmp
        .path()
        .join("mnt/preserver/public/fedora-iso/.staging/abc/F.iso");
    std::fs::create_dir_all(stage.parent().unwrap()).unwrap();
    std::fs::write(&stage, b"iso").unwrap();
    assert!(err(&stage).contains("not a file of a public set"));

    let flat = tmp.path().join("mnt/preserver/public/fedora-iso/F.iso");
    std::fs::write(&flat, b"iso").unwrap();
    assert!(err(&flat).contains("not a file of a public set"));

    std::fs::remove_file(vdir.join("SET.toml")).unwrap();
    assert!(err(&path).contains("not a published version"));
}

#[test]
fn isos_lists_the_iso_files_of_every_set() {
    let tmp = TempDir::new();
    publish(tmp.path(), b"iso", None);
    let got = isos(&tmp.path().join("mnt/preserver"));
    let names: Vec<String> = got.iter().map(Iso::name).collect();
    assert_eq!(names, ["fedora-iso/45-1/sub/F.iso"]);
    assert_eq!(isos(&tmp.path().join("nowhere")), Vec::new());
}

#[test]
fn every_refusal_rule() {
    let need = 2_000_000_000;
    let ok = stick(16_000_000_000);
    assert_eq!(guard(HostDisks::default()).refusals(&ok, need), []);

    let with_id = |id: &str| Disk {
        ids: vec!["ffff-1".into(), id.into()],
        ..ok.clone()
    };
    let g = guard(HostDisks::default());
    assert_eq!(g.refusals(&with_id("0123abcd"), need), [Refusal::Primary]);
    assert_eq!(
        g.refusals(&with_id("BBBB-0002"), need),
        [Refusal::Protected("the target of copy rule r".into())]
    );

    let host = HostDisks {
        system: vec![("sdb".into(), "/".into()), ("sda".into(), "/boot".into())],
        busy: vec![("sdb".into(), "/".into()), ("sdc".into(), "/mnt".into())],
    };
    assert_eq!(
        guard(host).refusals(&ok, need),
        [Refusal::System("/".into()), Refusal::Mounted("/".into())]
    );

    let mounted = Disk {
        mounts: vec!["/run/media/u/S".into()],
        ..ok.clone()
    };
    assert_eq!(
        g.refusals(&mounted, need),
        [Refusal::Mounted("/run/media/u/S".into())]
    );
    let ro = Disk {
        read_only: true,
        ..ok.clone()
    };
    assert_eq!(g.refusals(&ro, need), [Refusal::ReadOnly]);
    assert_eq!(
        g.refusals(&stick(need - 1), need),
        [Refusal::TooSmall {
            size: need - 1,
            need
        }]
    );
    assert_eq!(g.refusals(&stick(need), need), [], "an exact fit is fine");
    assert_eq!(
        Refusal::TooSmall {
            size: 1_000_000_000,
            need
        }
        .to_string(),
        "it holds 1.00 GB, the ISO needs 2.00 GB"
    );
}

#[test]
fn guard_reads_copy_rules_and_registered_drives() {
    let tmp = TempDir::new();
    let p = paths(tmp.path());
    let target = Target::Drive {
        id: "BBBB-0002".parse().unwrap(),
        subdir: String::new(),
        label: String::new(),
    };
    std::fs::create_dir_all(&p.cfg).unwrap();
    upsert(
        &p.copy_rules,
        Rule {
            id: rule_id(&target),
            interval: 3600,
            sets: Vec::new(),
            size: None,
            target,
        },
    )
    .unwrap();
    std::fs::create_dir_all(&p.drives_d).unwrap();
    std::fs::write(p.drives_d.join("CCCC-0003.toml"), "role = \"backup\"\n").unwrap();
    let g = Guard::load(&p, &config(), HostDisks::default()).unwrap();
    let ids = |id: &str| Disk {
        ids: vec![id.into()],
        ..stick(16_000_000_000)
    };
    assert!(matches!(
        g.refusals(&ids("bbbb0002"), 1).as_slice(),
        [Refusal::Protected(w)] if w.starts_with("the target of copy rule ")
    ));
    assert_eq!(
        g.refusals(&ids("CCCC-0003"), 1),
        [Refusal::Protected("registered drive CCCC-0003".into())]
    );
    assert_eq!(g.refusals(&ids(PRIMARY), 1), [Refusal::Primary]);
}

#[test]
fn the_confirmation_is_the_model_and_size() {
    let d = stick(16_008_609_792);
    assert_eq!(phrase(&d), "SanDisk Cruzer Blade 16.01 GB");
    assert!(confirmed(&d, "SanDisk Cruzer Blade 16.01 GB\n"));
    assert!(confirmed(&d, "  SanDisk Cruzer Blade 16.01 GB  "));
    for wrong in [
        "",
        "y",
        "yes",
        "sandisk cruzer blade 16.01 gb",
        "SanDisk Cruzer Blade",
        "SanDisk Cruzer Blade 16.0 GB",
        "SanDisk  Cruzer Blade 16.01 GB",
        "/dev/sdb",
    ] {
        assert!(!confirmed(&d, wrong), "{wrong:?}");
    }
    let bare = Disk {
        model: String::new(),
        ..d
    };
    assert_eq!(phrase(&bare), "/dev/sdb 16.01 GB");
}

#[test]
fn a_disk_is_picked_by_drive_id_device_or_filesystem_id() {
    let a = stick(1);
    let b = Disk {
        object: "o/sdc".into(),
        device: "/dev/sdc".into(),
        drive_id: "Kingston-DT-1".into(),
        ids: vec!["2024-04-18-12-00-00-00".into()],
        ..stick(1)
    };
    let c = Disk {
        object: "o/sdd".into(),
        device: "/dev/sdd".into(),
        drive_id: String::new(),
        ids: vec!["2024-04-18-12-00-00-00".into()],
        ..stick(1)
    };
    let disks = [a, b, c];
    let at = |arg: &str| pick(&disks, arg).map(|d| d.device.clone());
    assert_eq!(at("SanDisk-Cruzer-Blade-4C53").unwrap(), "/dev/sdb");
    assert_eq!(at("/dev/sdd").unwrap(), "/dev/sdd");
    assert_eq!(at("aaaa0001").unwrap(), "/dev/sdb");
    let e = format!("{:#}", at("2024-04-18-12-00-00-00").unwrap_err());
    assert!(e.contains("more than one disk (/dev/sdc, /dev/sdd)"), "{e}");
    assert!(format!("{:#}", at("sdb").unwrap_err()).contains("no disk matches"));
    assert_eq!(key(&disks[0]), "SanDisk-Cruzer-Blade-4C53");
    assert_eq!(key(&disks[2]), "/dev/sdd", "no drive id: the device");
}

#[test]
fn the_listing_says_why() {
    let host = HostDisks {
        system: vec![("sda".into(), "/".into())],
        busy: vec![("sda".into(), "/".into())],
    };
    let sda = Disk {
        device: "/dev/sda".into(),
        drive_id: "Samsung-SSD".into(),
        model: "Samsung SSD".into(),
        ..stick(500_000_000_000)
    };
    let text = listing(&[sda, stick(16_000_000_000)], &guard(host), 1);
    assert_eq!(
        text,
        "  /dev/sda  Samsung SSD 500.00 GB  id Samsung-SSD\n    refused: it is the system disk (it holds /); it is in use (/)\n  \
         /dev/sdb  SanDisk Cruzer Blade 16.00 GB  id SanDisk-Cruzer-Blade-4C53\n    can be written\n"
    );
}

/// A fake bus and device: `disks` is what udisks would list, the disk is a plain file.
struct Fake {
    disks: Vec<Disk>,
    host: HostDisks,
    device: PathBuf,
    /// Read back from here instead, to play a failing stick.
    read_from: Option<PathBuf>,
    opened: Mutex<Vec<bool>>,
}

impl Fake {
    fn new(root: &Path, size: u64) -> Self {
        let device = root.join("sdb.img");
        std::fs::write(&device, vec![0xAA; usize::try_from(size).unwrap()]).unwrap();
        Self {
            disks: vec![stick(size)],
            host: HostDisks::default(),
            device,
            read_from: None,
            opened: Mutex::new(Vec::new()),
        }
    }

    fn run(&self, p: &Paths, iso: &Path, typed: &str, prog: &Progress) -> Result<String> {
        let disks = || Ok(self.disks.clone());
        let host = || Ok(self.host.clone());
        let open = |_: &Disk, w: bool| -> Result<File> {
            self.opened.lock().unwrap().push(w);
            if w {
                return Ok(std::fs::OpenOptions::new().write(true).open(&self.device)?);
            }
            Ok(File::open(self.read_from.as_ref().unwrap_or(&self.device))?)
        };
        let env = Env {
            disks: &disks,
            host: &host,
            open: &open,
        };
        write(p, &config(), &env, iso, "/dev/sdb", typed, prog)
    }

    fn opened(&self) -> Vec<bool> {
        self.opened.lock().unwrap().clone()
    }
}

const TYPED: &str = "SanDisk Cruzer Blade 0.01 GB";

#[test]
fn write_then_read_back() {
    let tmp = TempDir::new();
    let p = paths(tmp.path());
    let data = iso_bytes();
    let iso = publish(tmp.path(), &data, None);
    let fake = Fake::new(tmp.path(), 12 * MIB);
    let prog = Progress::default();
    let msg = fake.run(&p, &iso, TYPED, &prog).unwrap();
    assert!(
        msg.contains("fedora-iso/45-1/sub/F.iso written to /dev/sdb"),
        "{msg}"
    );
    assert_eq!(fake.opened(), [true, false], "write, then read back");
    let disk = std::fs::read(&fake.device).unwrap();
    assert_eq!(disk.len() as u64, 12 * MIB, "the device is never truncated");
    assert!(disk[..data.len()] == data[..], "the image");
    assert!(
        disk[data.len()..].iter().all(|b| *b == 0xAA),
        "the rest untouched"
    );
    assert_eq!(prog.stage(), Stage::Reading);
    assert_eq!(prog.line(), "reading back: 100% (0.01 GB of 0.01 GB)");
}

#[test]
fn nothing_is_opened_before_every_check_passes() {
    let tmp = TempDir::new();
    let p = paths(tmp.path());
    let data = iso_bytes();
    let wrong = "0".repeat(64);
    let iso = publish(tmp.path(), &data, Some(&wrong));
    let fake = Fake::new(tmp.path(), 12 * MIB);
    let e = format!(
        "{:#}",
        fake.run(&p, &iso, TYPED, &Progress::default()).unwrap_err()
    );
    assert!(e.contains("does not match its set's SHA256SUMS"), "{e}");

    let iso = publish(tmp.path(), &data, None);
    let e = format!(
        "{:#}",
        fake.run(&p, &iso, "SanDisk Cruzer Blade", &Progress::default())
            .unwrap_err()
    );
    assert!(
        e.contains("does not match \"SanDisk Cruzer Blade 0.01 GB\""),
        "{e}"
    );

    let small = Fake::new(tmp.path(), 4 * MIB);
    let typed = "SanDisk Cruzer Blade 0.00 GB";
    let e = format!(
        "{:#}",
        small
            .run(&p, &iso, typed, &Progress::default())
            .unwrap_err()
    );
    assert!(
        e.contains("refusing to write to /dev/sdb") && e.contains("the ISO needs"),
        "{e}"
    );

    let mut mounted = Fake::new(tmp.path(), 12 * MIB);
    mounted
        .host
        .busy
        .push(("sdb".into(), "/run/media/u/S".into()));
    let e = format!(
        "{:#}",
        mounted
            .run(&p, &iso, TYPED, &Progress::default())
            .unwrap_err()
    );
    assert!(e.contains("it is in use (/run/media/u/S)"), "{e}");

    let stopped = Progress::default();
    stopped.stop.store(true, Ordering::Relaxed);
    let e = fake.run(&p, &iso, TYPED, &stopped).unwrap_err();
    assert!(e.is::<Stopped>(), "{e:#}");
    assert!(format!("{e:#}").contains("nothing written"), "{e:#}");

    for f in [&fake, &small, &mounted] {
        assert_eq!(f.opened(), Vec::<bool>::new());
    }
    assert!(
        std::fs::read(&fake.device)
            .unwrap()
            .iter()
            .all(|b| *b == 0xAA)
    );
}

#[test]
fn a_bad_read_back_fails() {
    let tmp = TempDir::new();
    let p = paths(tmp.path());
    let data = iso_bytes();
    let iso = publish(tmp.path(), &data, None);
    let mut fake = Fake::new(tmp.path(), 12 * MIB);
    let mut bad = data.clone();
    bad[3 * usize::try_from(MIB).unwrap()] ^= 1;
    let other = tmp.path().join("bad.img");
    std::fs::write(&other, &bad).unwrap();
    fake.read_from = Some(other);
    let e = format!(
        "{:#}",
        fake.run(&p, &iso, TYPED, &Progress::default()).unwrap_err()
    );
    assert!(e.contains("the stick is bad or failing"), "{e}");

    // A device that ends before the image does.
    fake.read_from = Some(tmp.path().join("short.img"));
    std::fs::write(tmp.path().join("short.img"), &data[..1000]).unwrap();
    let e = format!(
        "{:#}",
        fake.run(&p, &iso, TYPED, &Progress::default()).unwrap_err()
    );
    assert!(
        e.contains("was written but not read back") && e.contains("read at byte 0"),
        "{e}"
    );
}

#[test]
fn progress_lines() {
    let p = Progress::default();
    assert_eq!(p.line(), "starting");
    assert!(p.fraction().abs() < f32::EPSILON);
    p.enter(Stage::Writing, 4_000_000_000);
    p.done.store(1_000_000_000, Ordering::Relaxed);
    assert_eq!(p.line(), "writing: 25% (1.00 GB of 4.00 GB)");
    assert!((p.fraction() - 0.25).abs() < 1e-6);
}
