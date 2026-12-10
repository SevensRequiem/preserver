use crate::config::DriveId;
use crate::platform::{Disk, DriveAt, DriveEvent, FsInfo};
use anyhow::{Context, Result};
use std::collections::HashMap;
use std::fs::File;
use std::path::PathBuf;
use std::time::Duration;
use zbus::MatchRule;
use zbus::blocking::{Connection, MessageIterator};
use zbus::zvariant::{ObjectPath, OwnedObjectPath, OwnedValue, Value};

const UDISKS: &str = "org.freedesktop.UDisks2";
const BLOCK: &str = "org.freedesktop.UDisks2.Block";
const FILESYSTEM: &str = "org.freedesktop.UDisks2.Filesystem";
const DRIVE: &str = "org.freedesktop.UDisks2.Drive";
const PARTITION: &str = "org.freedesktop.UDisks2.Partition";

type Interfaces = HashMap<String, HashMap<String, OwnedValue>>;
type Objects = HashMap<OwnedObjectPath, Interfaces>;

fn objects(bus: &Connection) -> Result<Objects> {
    let reply = bus.call_method(
        Some(UDISKS),
        "/org/freedesktop/UDisks2",
        Some("org.freedesktop.DBus.ObjectManager"),
        "GetManagedObjects",
        &(),
    )?;
    Ok(reply.body().deserialize()?)
}

fn prop<T: TryFrom<OwnedValue>>(ifs: &Interfaces, iface: &str, name: &str) -> Option<T> {
    ifs.get(iface)?.get(name)?.try_clone().ok()?.try_into().ok()
}

/// udisks hands out paths as NUL-terminated byte strings.
fn c_string(mut bytes: Vec<u8>) -> String {
    while bytes.last() == Some(&0) {
        bytes.pop();
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

fn filesystems(objs: &Objects) -> Vec<(&OwnedObjectPath, FsInfo)> {
    let mut out: Vec<_> = objs
        .iter()
        .filter(|(_, ifs)| ifs.contains_key(FILESYSTEM))
        .map(|(path, ifs)| {
            let removable = prop::<OwnedObjectPath>(ifs, BLOCK, "Drive")
                .and_then(|drive| prop(objs.get(&drive)?, DRIVE, "Removable"))
                .unwrap_or(false);
            let info = FsInfo {
                device: c_string(prop(ifs, BLOCK, "Device").unwrap_or_default()),
                id: prop(ifs, BLOCK, "IdUUID").unwrap_or_default(),
                label: prop(ifs, BLOCK, "IdLabel").unwrap_or_default(),
                fstype: prop(ifs, BLOCK, "IdType").unwrap_or_default(),
                size: prop(ifs, BLOCK, "Size").unwrap_or_default(),
                mount: prop::<Vec<Vec<u8>>>(ifs, FILESYSTEM, "MountPoints")
                    .and_then(|m| m.into_iter().next())
                    .map(|m| PathBuf::from(c_string(m))),
                removable,
            };
            (path, info)
        })
        .collect();
    out.sort_by(|a, b| a.1.device.cmp(&b.1.device));
    out
}

pub(crate) fn list_filesystems() -> Result<Vec<FsInfo>> {
    let objs = objects(&Connection::system()?)?;
    Ok(filesystems(&objs)
        .into_iter()
        .map(|(_, info)| info)
        .collect())
}

/// Where the filesystem with this id is, without mounting it. udisks being unreachable reads
/// as absent: the job waits for a drive event either way.
pub(crate) fn locate(id: &DriveId) -> DriveAt {
    let objs = match Connection::system()
        .map_err(anyhow::Error::from)
        .and_then(|bus| objects(&bus))
    {
        Ok(o) => o,
        Err(e) => {
            tracing::debug!("locate {id}: {e:#}");
            return DriveAt::Absent;
        }
    };
    match filesystems(&objs)
        .into_iter()
        .find(|(_, i)| id.matches(&i.id))
    {
        None => DriveAt::Absent,
        Some((_, FsInfo { mount: None, .. })) => DriveAt::Unmounted,
        Some((_, FsInfo { mount: Some(m), .. })) => DriveAt::Mounted(m),
    }
}

/// It never asks for authentication: the daemon runs unattended, and a person who asked for
/// a backup sees a failed mount as a blocked job.
fn mount_object(bus: &Connection, path: &OwnedObjectPath, info: FsInfo) -> Result<PathBuf> {
    if let Some(at) = info.mount {
        return Ok(at);
    }
    let options = HashMap::from([("auth.no_user_interaction", Value::from(true))]);
    let reply = bus.call_method(Some(UDISKS), path, Some(FILESYSTEM), "Mount", &(options,))?;
    Ok(PathBuf::from(reply.body().deserialize::<String>()?))
}

/// Mounts the filesystem with this id and returns where it is mounted. People only (CLI, tray),
/// plus the daemon's plug-in path through `mount_added`.
pub(crate) fn mount(id: &DriveId) -> Result<PathBuf> {
    let bus = Connection::system()?;
    let objs = objects(&bus)?;
    let (path, info) = filesystems(&objs)
        .into_iter()
        .find(|(_, info)| id.matches(&info.id))
        .with_context(|| format!("no filesystem with id {id}"))?;
    mount_object(&bus, path, info)
}

/// The daemon's only mount: a filesystem that was just plugged in, if it is one it has a use for.
pub(crate) fn mount_added(object: &str, wanted: &[DriveId]) -> Result<Option<(DriveId, PathBuf)>> {
    let bus = Connection::system()?;
    let objs = objects(&bus)?;
    let Some((path, info)) = filesystems(&objs)
        .into_iter()
        .find(|(p, _)| p.as_str() == object)
    else {
        return Ok(None);
    };
    let Some(id) = wanted.iter().find(|w| w.matches(&info.id)) else {
        return Ok(None);
    };
    Ok(Some((id.clone(), mount_object(&bus, path, info)?)))
}

/// Whole disks: block objects on a drive that are not partitions. Mapped devices (LUKS
/// cleartext, LVM) have no drive and count through what they sit on. `seq_of` reads a disk's
/// `diskseq` from its device numbers.
fn disks(objs: &Objects, seq_of: &dyn Fn(u64) -> Option<u64>) -> Vec<Disk> {
    let path_prop = |ifs: &Interfaces, iface: &str, name: &str| {
        prop::<OwnedObjectPath>(ifs, iface, name).filter(|p| p.as_str() != "/")
    };
    let mut out: Vec<Disk> = objs
        .iter()
        .filter(|(_, ifs)| ifs.contains_key(BLOCK) && !ifs.contains_key(PARTITION))
        .filter_map(|(path, ifs)| {
            let drive = objs.get(&path_prop(ifs, BLOCK, "Drive")?)?;
            let mut members = vec![path];
            members.extend(
                objs.iter()
                    .filter(|(_, i)| path_prop(i, PARTITION, "Table").as_ref() == Some(path))
                    .map(|(p, _)| p),
            );
            // Unlocked devices, to a fixpoint for LUKS inside LUKS.
            loop {
                let more: Vec<&OwnedObjectPath> = objs
                    .iter()
                    .filter(|(p, i)| {
                        !members.contains(p)
                            && path_prop(i, BLOCK, "CryptoBackingDevice")
                                .is_some_and(|b| members.contains(&&b))
                    })
                    .map(|(p, _)| p)
                    .collect();
                if more.is_empty() {
                    break;
                }
                members.extend(more);
            }
            let member_ifs = || members.iter().filter_map(|m| objs.get(*m));
            let text = |name| prop::<String>(drive, DRIVE, name).unwrap_or_default();
            let model = [text("Vendor"), text("Model")]
                .iter()
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join(" ");
            // A disk without device numbers keeps 0, which no descriptor matches.
            let dev = prop(ifs, BLOCK, "DeviceNumber").unwrap_or_default();
            let mut d = Disk {
                object: path.to_string(),
                device: c_string(prop(ifs, BLOCK, "Device").unwrap_or_default()),
                dev,
                seq: (dev != 0).then(|| seq_of(dev)).flatten(),
                drive_id: text("Id"),
                model,
                size: prop(ifs, BLOCK, "Size").unwrap_or_default(),
                read_only: prop(ifs, BLOCK, "ReadOnly").unwrap_or(false),
                ids: member_ifs()
                    .filter_map(|i| prop::<String>(i, BLOCK, "IdUUID"))
                    .filter(|id| !id.is_empty())
                    .collect(),
                mounts: member_ifs()
                    .filter_map(|i| prop::<Vec<Vec<u8>>>(i, FILESYSTEM, "MountPoints"))
                    .flatten()
                    .map(|m| PathBuf::from(c_string(m)))
                    .collect(),
            };
            d.ids.sort();
            d.mounts.sort();
            Some(d)
        })
        .collect();
    out.sort_by(|a, b| a.device.cmp(&b.device));
    out
}

pub(crate) fn list_disks() -> Result<Vec<Disk>> {
    Ok(disks(
        &objects(&Connection::system()?)?,
        &super::blockdev::diskseq,
    ))
}

/// Opens a whole disk through udisks, which asks polkit (`org.freedesktop.udisks2.open-device`,
/// `auth_admin_keep` for an active session) and opens it `O_EXCL`, so a disk anything holds
/// (a mount, a mapping, swap) is refused by the kernel too. Writing opens it `O_SYNC`.
pub(crate) fn open_disk(object: &str, write: bool) -> Result<File> {
    let bus = Connection::system()?;
    let path = ObjectPath::try_from(object).with_context(|| format!("udisks object {object}"))?;
    let method = if write {
        "OpenForRestore"
    } else {
        "OpenForBackup"
    };
    let options: HashMap<&str, Value> = HashMap::new();
    let reply = bus
        .call_method(Some(UDISKS), &path, Some(BLOCK), method, &(options,))
        .with_context(|| format!("udisks {method}"))?;
    let fd: zbus::zvariant::OwnedFd = reply.body().deserialize()?;
    Ok(File::from(std::os::fd::OwnedFd::from(fd)))
}

/// A filesystem appeared, or one was mounted or unmounted. One plug-in sends several of these;
/// the daemon's lanes coalesce the wake-ups.
fn drive_event(msg: &zbus::Message) -> Option<DriveEvent> {
    let header = msg.header();
    // The bus applies the match rule's sender to broadcasts only. A signal sent straight to this
    // connection reaches it from anyone, and zbus's own check lets any sender through a
    // well-known name, so a local process could fake a plug-in that way.
    if header.destination().is_some() {
        return None;
    }
    let (iface, member) = (header.interface()?, header.member()?);
    match (iface.as_str(), member.as_str()) {
        ("org.freedesktop.DBus.ObjectManager", "InterfacesAdded") => msg
            .body()
            .deserialize::<(OwnedObjectPath, Interfaces)>()
            .ok()
            .filter(|(_, ifs)| ifs.contains_key(FILESYSTEM))
            .map(|(p, _)| DriveEvent::Added(p.to_string())),
        ("org.freedesktop.DBus.Properties", "PropertiesChanged") => msg
            .body()
            .deserialize::<(String, HashMap<String, OwnedValue>, Vec<String>)>()
            .is_ok_and(|(i, changed, _)| i == FILESYSTEM && changed.contains_key("MountPoints"))
            .then_some(DriveEvent::Changed),
        _ => None,
    }
}

/// Calls `on_event` from a thread of its own whenever udisks reports a drive event.
pub(crate) fn watch_drives(on_event: impl Fn(DriveEvent) + Send + 'static) {
    watch(Connection::system, on_event);
}

/// Survives a udisks or system bus restart: on a lost or failed connection it warns once and
/// tries again every 30 s, and after a gap it reports `Changed`, since a plug-in may be missed.
fn watch(
    connect: impl Fn() -> zbus::Result<Connection> + Send + 'static,
    on_event: impl Fn(DriveEvent) + Send + 'static,
) {
    let subscribe = move || -> zbus::Result<MessageIterator> {
        // Every udisks signal, filtered here: InterfacesAdded comes from the manager object,
        // PropertiesChanged from the block devices, both under this path.
        let rule = MatchRule::builder()
            .msg_type(zbus::message::Type::Signal)
            .sender(UDISKS)?
            .path_namespace("/org/freedesktop/UDisks2")?
            .build();
        MessageIterator::for_match_rule(rule, &connect()?, None)
    };
    std::thread::spawn(move || {
        let mut failing = false;
        loop {
            match subscribe() {
                Ok(signals) => {
                    if std::mem::take(&mut failing) {
                        tracing::info!("drive events: watching udisks again");
                        on_event(DriveEvent::Changed);
                    }
                    for msg in signals {
                        match msg {
                            Ok(m) => {
                                if let Some(ev) = drive_event(&m) {
                                    on_event(ev);
                                }
                            }
                            Err(e) => tracing::debug!("drive events: {e}"),
                        }
                    }
                    tracing::warn!("drive events: the system bus connection closed");
                    failing = true;
                }
                Err(e) if !failing => {
                    tracing::warn!("drive events unavailable, retrying every 30 s: {e}");
                    failing = true;
                }
                Err(_) => {}
            }
            std::thread::sleep(Duration::from_secs(30));
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use zbus::zvariant::ObjectPath;

    type Changed<'a> = HashMap<&'a str, Value<'a>>;

    const SDB1: &str = "/org/freedesktop/UDisks2/block_devices/sdb1";

    fn signal<B: serde::Serialize + zbus::zvariant::DynamicType>(
        path: &str,
        iface: &str,
        member: &str,
        body: &B,
    ) -> zbus::Message {
        zbus::Message::signal(path, iface, member)
            .unwrap()
            .build(body)
            .unwrap()
    }

    fn added(ifaces: &[&'static str]) -> zbus::Message {
        let ifs: HashMap<&str, Changed> = ifaces.iter().map(|i| (*i, HashMap::new())).collect();
        signal(
            "/org/freedesktop/UDisks2",
            "org.freedesktop.DBus.ObjectManager",
            "InterfacesAdded",
            &(ObjectPath::from_static_str_unchecked(SDB1), ifs),
        )
    }

    fn changed(iface: &str, props: &[&'static str]) -> zbus::Message {
        let changed: Changed = props.iter().map(|p| (*p, Value::from(0u32))).collect();
        signal(
            "/org/freedesktop/UDisks2/block_devices/sdb1",
            "org.freedesktop.DBus.Properties",
            "PropertiesChanged",
            &(iface, changed, Vec::<String>::new()),
        )
    }

    #[test]
    fn drive_signals() {
        let sdb1 = || Some(DriveEvent::Added(SDB1.to_string()));
        let cases = [
            ("new filesystem", added(&[BLOCK, FILESYSTEM]), sdb1()),
            ("block without a filesystem", added(&[BLOCK]), None),
            (
                "mount points changed",
                changed(FILESYSTEM, &["MountPoints"]),
                Some(DriveEvent::Changed),
            ),
            (
                "other filesystem property",
                changed(FILESYSTEM, &["Size"]),
                None,
            ),
            (
                "mount points of another interface",
                changed(BLOCK, &["MountPoints"]),
                None,
            ),
            (
                "sent to this connection only",
                zbus::Message::signal(
                    "/org/freedesktop/UDisks2/block_devices/sdb1",
                    "org.freedesktop.DBus.Properties",
                    "PropertiesChanged",
                )
                .unwrap()
                .destination(":1.5")
                .unwrap()
                .build(&(
                    FILESYSTEM,
                    HashMap::from([("MountPoints", Value::from(0u32))]),
                    Vec::<String>::new(),
                ))
                .unwrap(),
                None,
            ),
            (
                "another signal",
                signal(
                    "/org/freedesktop/UDisks2",
                    "org.freedesktop.DBus.ObjectManager",
                    "InterfacesRemoved",
                    &(
                        ObjectPath::from_static_str_unchecked("/x"),
                        vec![FILESYSTEM],
                    ),
                ),
                None,
            ),
            (
                "wrong body",
                signal(
                    "/org/freedesktop/UDisks2",
                    "org.freedesktop.DBus.ObjectManager",
                    "InterfacesAdded",
                    &FILESYSTEM,
                ),
                None,
            ),
        ];
        for (name, msg, want) in cases {
            assert_eq!(drive_event(&msg), want, "{name}");
        }
    }

    /// Needs unix sockets and a `dbus-daemon`, so it only runs by hand outside the Claude
    /// sandbox: `PRESERVER_DBUS_TEST=1 cargo test watcher_sees_a_plug_in`.
    #[test]
    fn watcher_sees_a_plug_in() {
        if std::env::var_os("PRESERVER_DBUS_TEST").is_none() {
            return;
        }
        let tmp = crate::testutil::TempDir::new();
        let sock = tmp.path().join("bus");
        let conf = tmp.path().join("bus.conf");
        // No service directories: nothing can be activated, so no real service ever starts.
        std::fs::write(
            &conf,
            format!(
                "<!DOCTYPE busconfig PUBLIC \"-//freedesktop//DTD D-BUS Bus Configuration 1.0//EN\" \
                 \"http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd\">\n\
                 <busconfig><type>session</type><listen>unix:path={}</listen>\
                 <policy context=\"default\"><allow send_destination=\"*\" eavesdrop=\"true\"/>\
                 <allow eavesdrop=\"true\"/><allow own=\"*\"/></policy></busconfig>\n",
                sock.display()
            ),
        )
        .unwrap();
        let mut bus = std::process::Command::new("dbus-daemon")
            .arg(format!("--config-file={}", conf.display()))
            .arg("--nofork")
            .spawn()
            .unwrap();
        let addr = format!("unix:path={}", sock.display());
        let start = std::time::Instant::now();
        while !sock.exists() {
            assert!(start.elapsed() < Duration::from_secs(5), "no bus socket");
            std::thread::sleep(Duration::from_millis(20));
        }

        let udisks = zbus::blocking::connection::Builder::address(addr.as_str())
            .unwrap()
            .build()
            .unwrap();
        udisks.request_name(UDISKS).unwrap();
        let (tx, rx) = mpsc::channel();
        let watch_addr = addr.clone();
        watch(
            move || zbus::blocking::connection::Builder::address(watch_addr.as_str())?.build(),
            move |ev| {
                let _ = tx.send(ev);
            },
        );
        // The watcher subscribes on its own thread: keep announcing until it has.
        let mut seen = false;
        for _ in 0..50 {
            let ifs: HashMap<&str, Changed> = HashMap::from([(FILESYSTEM, HashMap::new())]);
            udisks
                .emit_signal(
                    None::<&str>,
                    "/org/freedesktop/UDisks2",
                    "org.freedesktop.DBus.ObjectManager",
                    "InterfacesAdded",
                    &(
                        ObjectPath::from_static_str_unchecked(
                            "/org/freedesktop/UDisks2/block_devices/sdb1",
                        ),
                        ifs,
                    ),
                )
                .unwrap();
            if let Ok(ev) = rx.recv_timeout(Duration::from_millis(100)) {
                assert_eq!(ev, DriveEvent::Added(SDB1.to_string()));
                seen = true;
                break;
            }
        }
        let _ = bus.kill();
        let _ = bus.wait();
        assert!(seen, "no drive event within 5 s");
    }

    fn ov<'a>(v: impl Into<Value<'a>>) -> OwnedValue {
        v.into().try_to_owned().unwrap()
    }

    fn opath(p: &str) -> OwnedObjectPath {
        OwnedObjectPath::try_from(p).unwrap()
    }

    fn object(ifaces: Vec<(&str, Vec<(&str, OwnedValue)>)>) -> Interfaces {
        ifaces
            .into_iter()
            .map(|(i, props)| {
                let props = props.into_iter().map(|(k, v)| (k.to_string(), v)).collect();
                (i.to_string(), props)
            })
            .collect()
    }

    const BD: &str = "/org/freedesktop/UDisks2/block_devices/";

    fn block(
        name: &str,
        drive: &str,
        uuid: &str,
        extra: Vec<(&'static str, OwnedValue)>,
    ) -> Interfaces {
        let mut props = vec![
            ("Device", ov(format!("/dev/{name}\0").into_bytes())),
            ("Drive", ov(ObjectPath::try_from(drive).unwrap())),
            ("IdUUID", ov(uuid)),
            ("Size", ov(16_000_000_000u64)),
        ];
        props.extend(extra);
        object(vec![(BLOCK, props)])
    }

    #[test]
    fn disks_gather_partitions_and_unlocked_devices() {
        let stick = "/org/freedesktop/UDisks2/drives/Stick";
        let mut objs = Objects::new();
        objs.insert(
            opath(stick),
            object(vec![(
                DRIVE,
                vec![
                    ("Vendor", ov("SanDisk ")),
                    ("Model", ov("Cruzer Blade")),
                    ("Id", ov("SanDisk-Cruzer-Blade-4C53")),
                ],
            )]),
        );
        objs.insert(
            opath(&format!("{BD}sdb")),
            block("sdb", stick, "", vec![("DeviceNumber", ov(0x810u64))]),
        );
        let mut sdb1 = block("sdb1", stick, "AAAA-0001", vec![]);
        sdb1.insert(
            PARTITION.into(),
            HashMap::from([(
                "Table".into(),
                ov(ObjectPath::try_from(format!("{BD}sdb")).unwrap()),
            )]),
        );
        sdb1.insert(
            FILESYSTEM.into(),
            HashMap::from([("MountPoints".into(), ov(vec![b"/run/media/u/S\0".to_vec()]))]),
        );
        objs.insert(opath(&format!("{BD}sdb1")), sdb1);
        let mut sdb2 = block("sdb2", stick, "cafe-luks", vec![]);
        sdb2.insert(
            PARTITION.into(),
            HashMap::from([(
                "Table".into(),
                ov(ObjectPath::try_from(format!("{BD}sdb")).unwrap()),
            )]),
        );
        objs.insert(opath(&format!("{BD}sdb2")), sdb2);
        let backing = ov(ObjectPath::try_from(format!("{BD}sdb2")).unwrap());
        let mut dm = block(
            "dm-0",
            "/",
            "BBBB-0002",
            vec![("CryptoBackingDevice", backing)],
        );
        dm.insert(
            FILESYSTEM.into(),
            HashMap::from([("MountPoints".into(), ov(vec![b"/mnt/x\0".to_vec()]))]),
        );
        objs.insert(opath(&format!("{BD}dm_2d0")), dm);
        objs.insert(
            opath(&format!("{BD}loop0")),
            block("loop0", "/", "", vec![]),
        );

        let got = disks(&objs, &|dev| (dev == 0x810).then_some(42));
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!(
            got[0],
            Disk {
                object: format!("{BD}sdb"),
                device: "/dev/sdb".into(),
                dev: 0x810,
                seq: Some(42),
                drive_id: "SanDisk-Cruzer-Blade-4C53".into(),
                model: "SanDisk Cruzer Blade".into(),
                size: 16_000_000_000,
                read_only: false,
                ids: vec!["AAAA-0001".into(), "BBBB-0002".into(), "cafe-luks".into()],
                mounts: vec!["/mnt/x".into(), "/run/media/u/S".into()],
            }
        );
    }

    #[test]
    fn c_string_drops_the_terminator() {
        assert_eq!(c_string(b"/dev/sda1\0".to_vec()), "/dev/sda1");
        assert_eq!(c_string(b"/dev/sda1".to_vec()), "/dev/sda1");
        assert_eq!(c_string(Vec::new()), "");
    }
}
