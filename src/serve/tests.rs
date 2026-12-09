use super::*;
use crate::testutil::TempDir;
use std::net::Shutdown;
use std::path::Path;
use std::time::Instant;

const SUM: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000000";
const TREE: &str = "preserver/public/repo-fedora/fedora";

fn put(root: &Path, rel: &str, data: &[u8]) {
    let p = root.join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, data).unwrap();
}

fn live(root: &Path, files: &[(&str, usize)]) {
    let mut t = String::new();
    for (p, n) in files {
        writeln!(t, "{SUM}\t{n}\t{p}").unwrap();
    }
    put(root, &format!("{TREE}/.preserver/live.tsv"), t.as_bytes());
}

/// A drive with one Fedora tree, a file it does not list and the kit's key.
fn drive() -> TempDir {
    let tmp = TempDir::new();
    let r = tmp.path();
    put(r, &format!("{TREE}/os/repodata/repomd.xml"), b"<repomd/>");
    put(r, &format!("{TREE}/os/Packages/a b.rpm"), b"0123456789");
    put(r, &format!("{TREE}/os/unlisted.rpm"), b"secret");
    put(r, &format!("{TREE}/os/short.rpm"), b"abc");
    put(r, &format!("{TREE}/.preserver/swap.json"), b"{}");
    put(r, &format!("{TREE}/.preserver/staging/x/a"), b"staged");
    put(r, "preserver/kit/offline/keys/fedora.gpg", b"KEY");
    put(r, "preserver/kit/KIT.toml", b"kit");
    live(
        r,
        &[
            ("os/Packages/a b.rpm", 10),
            ("os/repodata/repomd.xml", 9),
            ("os/short.rpm", 4),
        ],
    );
    tmp
}

fn start(root: &Path, limits: Limits) -> SocketAddr {
    let srv = Arc::new(Server::new(
        root.to_path_buf(),
        &[("repo-fedora".into(), "fedora".into())],
        limits,
    ));
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || srv.serve(&l));
    addr
}

struct Resp {
    status: u16,
    head: String,
    body: Vec<u8>,
}

/// Sends raw bytes and reads everything until the server closes.
fn raw(addr: SocketAddr, req: &[u8]) -> Resp {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    s.write_all(req).unwrap();
    let mut all = Vec::new();
    let _ = s.read_to_end(&mut all);
    split(&all)
}

fn split(all: &[u8]) -> Resp {
    let end = all
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or_else(|| panic!("no head in {:?}", String::from_utf8_lossy(all)));
    let head = String::from_utf8_lossy(&all[..end]).into_owned();
    let status = head[9..12].parse().unwrap();
    Resp {
        status,
        head,
        body: all[end + 4..].to_vec(),
    }
}

fn get(addr: SocketAddr, path: &str, extra: &str) -> Resp {
    raw(
        addr,
        format!("GET {path} HTTP/1.1\r\nHost: t\r\nConnection: close\r\n{extra}\r\n").as_bytes(),
    )
}

#[test]
fn serves_listed_files_and_nothing_else() {
    let d = drive();
    let addr = start(d.path(), Limits::DEFAULT);
    let base = "/public/repo-fedora/fedora/os";

    let r = get(addr, &format!("{base}/Packages/a%20b.rpm"), "");
    assert_eq!((r.status, r.body.as_slice()), (200, &b"0123456789"[..]));
    assert!(r.head.contains("Content-Length: 10"), "{}", r.head);
    assert!(r.head.contains("Accept-Ranges: bytes"), "{}", r.head);

    let r = get(
        addr,
        &format!("{base}/Packages/a%20b.rpm"),
        "Range: bytes=2-4\r\n",
    );
    assert_eq!((r.status, r.body.as_slice()), (206, &b"234"[..]));
    assert!(r.head.contains("Content-Range: bytes 2-4/10"), "{}", r.head);
    let r = get(
        addr,
        &format!("{base}/Packages/a%20b.rpm"),
        "Range: bytes=-3\r\n",
    );
    assert_eq!((r.status, r.body.as_slice()), (206, &b"789"[..]));
    let r = get(
        addr,
        &format!("{base}/Packages/a%20b.rpm"),
        "Range: bytes=7-99\r\n",
    );
    assert_eq!((r.status, r.body.as_slice()), (206, &b"789"[..]));
    let r = get(
        addr,
        &format!("{base}/Packages/a%20b.rpm"),
        "Range: bytes=10-\r\n",
    );
    assert_eq!(r.status, 416);
    assert!(r.head.contains("Content-Range: bytes */10"), "{}", r.head);

    let r = raw(
        addr,
        format!("HEAD {base}/repodata/repomd.xml HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
            .as_bytes(),
    );
    assert_eq!(r.status, 200);
    assert!(r.head.contains("Content-Length: 9"), "{}", r.head);
    assert_eq!(r.body, b"");

    let r = get(addr, "/kit/offline/keys/fedora.gpg", "");
    assert_eq!((r.status, r.body.as_slice()), (200, &b"KEY"[..]));

    for path in [
        format!("{base}/unlisted.rpm"),
        format!("{base}/short.rpm"),
        format!("{base}/"),
        format!("{base}/Packages"),
        "/".into(),
        "/public/repo-fedora/fedora/.preserver/live.tsv".into(),
        "/public/repo-fedora/fedora/.preserver/swap.json".into(),
        "/public/repo-fedora/fedora/.preserver/staging/x/a".into(),
        "/public/repo-fedora/fedora/%2epreserver/live.tsv".into(),
        format!("{base}/Packages/..%2F..%2Funlisted.rpm"),
        format!("{base}/Packages/%2e%2e/unlisted.rpm"),
        "/kit/KIT.toml".into(),
        "/kit/offline/keys/".into(),
        "/kit/offline/keys/../../KIT.toml".into(),
        "/preserver/kit/offline/keys/fedora.gpg".into(),
        "/public/repo-fedora/other/os/short.rpm".into(),
    ] {
        let r = get(addr, &path, "");
        assert!(matches!(r.status, 404 | 400), "{path}: {}", r.status);
        assert_ne!(r.body, b"secret");
    }

    let r = raw(
        addr,
        b"POST /x HTTP/1.1\r\nHost: t\r\nContent-Length: 0\r\n\r\n",
    );
    assert_eq!(r.status, 405);
    assert!(r.head.contains("Allow: GET, HEAD"), "{}", r.head);
    let r = raw(addr, b"GET /x HTTP/1.1\r\n\r\n");
    assert_eq!(r.status, 400);
    let mut big = b"GET /x HTTP/1.1\r\nHost: t\r\nX: ".to_vec();
    big.resize(HEAD_CAP + 10, b'a');
    let r = raw(addr, &big);
    assert_eq!(r.status, 431);
}

#[test]
fn keep_alive_without_pipelining() {
    let d = drive();
    let addr = start(d.path(), Limits::DEFAULT);
    let path = "/public/repo-fedora/fedora/os/repodata/repomd.xml";
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    for _ in 0..2 {
        s.write_all(format!("GET {path} HTTP/1.1\r\nHost: t\r\n\r\n").as_bytes())
            .unwrap();
        let mut buf = vec![0u8; 512];
        let mut n = 0;
        while !buf[..n].ends_with(b"<repomd/>") {
            let k = s.read(&mut buf[n..]).unwrap();
            assert_ne!(k, 0, "closed early");
            n += k;
        }
        assert!(buf.starts_with(b"HTTP/1.1 200"));
    }
    // Two requests in one write: the first is answered, then the connection closes.
    let two =
        format!("GET {path} HTTP/1.1\r\nHost: t\r\n\r\nGET {path} HTTP/1.1\r\nHost: t\r\n\r\n");
    let r = raw(addr, two.as_bytes());
    assert_eq!((r.status, r.body.as_slice()), (200, &b"<repomd/>"[..]));
    assert!(r.head.contains("Connection: close"), "{}", r.head);
}

#[test]
fn live_tsv_is_read_again_when_it_changes() {
    let d = drive();
    let addr = start(d.path(), Limits::DEFAULT);
    let p = "/public/repo-fedora/fedora/os/unlisted.rpm";
    assert_eq!(get(addr, p, "").status, 404);
    live(d.path(), &[("os/unlisted.rpm", 6)]);
    let r = get(addr, p, "");
    assert_eq!((r.status, r.body.as_slice()), (200, &b"secret"[..]));
    assert_eq!(
        get(
            addr,
            "/public/repo-fedora/fedora/os/repodata/repomd.xml",
            ""
        )
        .status,
        404
    );
    std::fs::remove_file(d.path().join(TREE).join(".preserver/live.tsv")).unwrap();
    assert_eq!(get(addr, p, "").status, 404);
}

#[cfg(unix)]
#[test]
fn links_on_the_drive_are_not_followed() {
    let d = drive();
    let outside = TempDir::new();
    put(outside.path(), "x/secret.rpm", b"secret");
    std::os::unix::fs::symlink(
        outside.path().join("x"),
        d.path().join(TREE).join("os/link"),
    )
    .unwrap();
    std::os::unix::fs::symlink(
        outside.path().join("x/secret.rpm"),
        d.path().join(TREE).join("os/file-link.rpm"),
    )
    .unwrap();
    live(
        d.path(),
        &[("os/link/secret.rpm", 6), ("os/file-link.rpm", 6)],
    );
    let addr = start(d.path(), Limits::DEFAULT);
    for p in ["os/link/secret.rpm", "os/file-link.rpm"] {
        let r = get(addr, &format!("/public/repo-fedora/fedora/{p}"), "");
        assert_eq!(r.status, 404, "{p}");
    }
}

#[test]
fn connections_past_the_cap_are_closed_unanswered() {
    let d = drive();
    let addr = start(
        d.path(),
        Limits {
            conns: 3,
            ..Limits::DEFAULT
        },
    );
    let quiet: Vec<TcpStream> = (0..3).map(|_| TcpStream::connect(addr).unwrap()).collect();
    // The listener accepts in connect order, so the fourth meets three running threads.
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let _ = s.write_all(b"GET / HTTP/1.1\r\nHost: t\r\n\r\n");
    let mut buf = [0u8; 64];
    assert!(matches!(s.read(&mut buf), Ok(0) | Err(_)));
    for q in &quiet {
        q.shutdown(Shutdown::Both).unwrap();
    }
    drop(quiet);
    // The slots come back once the threads see the close.
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        s.write_all(b"GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut all = Vec::new();
        let _ = s.read_to_end(&mut all);
        if !all.is_empty() {
            assert_eq!(split(&all).status, 404);
            break;
        }
        assert!(Instant::now() < deadline, "slots never came back");
        std::thread::yield_now();
    }
}

#[test]
fn a_silent_connection_is_dropped_after_the_head_timeout() {
    let d = drive();
    let addr = start(
        d.path(),
        Limits {
            head: Duration::from_millis(200),
            ..Limits::DEFAULT
        },
    );
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    s.write_all(b"GET / HTTP/1.1\r\n").unwrap();
    let t = Instant::now();
    let mut buf = [0u8; 64];
    assert!(matches!(s.read(&mut buf), Ok(0) | Err(_)));
    assert!(t.elapsed() < Duration::from_secs(10));
}

#[test]
fn bind_addresses() {
    for ok in [
        "127.0.0.1",
        "127.0.0.1:8080",
        "10.1.2.3:0",
        "172.16.0.1",
        "172.31.255.255:1",
        "192.168.1.5:41234",
        "169.254.1.1",
        "::1",
        "[::1]",
        "[::1]:80",
        "fd00::1",
        "[fe80::1%2]:80",
    ] {
        assert!(bind_addr(ok).is_ok(), "{ok}");
    }
    assert_eq!(bind_addr("192.168.1.5").unwrap().port(), 0);
    for bad in [
        "0.0.0.0",
        "0.0.0.0:80",
        "::",
        "[::]:80",
        "8.8.8.8",
        "172.32.0.1",
        "100.64.0.1",
        "2001:db8::1",
        "::ffff:192.168.1.1",
        "localhost",
        "",
        "[::1",
        "192.168.1.5:99999",
    ] {
        assert!(bind_addr(bad).is_err(), "{bad}");
    }
}

#[test]
fn repo_lines_per_repodata() {
    let files: HashMap<String, u64> = [
        "f/releases/43/Everything/x86_64/os/repodata/repomd.xml",
        "updates/43/Everything/x86_64/repodata/repomd.xml",
        "updates/43/Everything/x86_64/Packages/a.rpm",
        "notrepodata/repomd.xml",
    ]
    .iter()
    .map(|p| ((*p).to_string(), 1))
    .collect();
    let base = base_url("192.168.1.5:8080".parse().unwrap());
    let out = repo_sections(&base, "public/repo-fedora/fedora", &files, true);
    assert_eq!(
        out,
        "[preserver-lan-repo-fedora-fedora-f-releases-43-everything-x86_64-os]
name=preserver LAN public/repo-fedora/fedora/f/releases/43/Everything/x86_64/os
baseurl=http://192.168.1.5:8080/public/repo-fedora/fedora/f/releases/43/Everything/x86_64/os/
enabled=1
gpgcheck=1
repo_gpgcheck=0
gpgkey=http://192.168.1.5:8080/kit/offline/keys/fedora.gpg
skip_if_unavailable=1

[preserver-lan-repo-fedora-fedora-updates-43-everything-x86_64]
name=preserver LAN public/repo-fedora/fedora/updates/43/Everything/x86_64
baseurl=http://192.168.1.5:8080/public/repo-fedora/fedora/updates/43/Everything/x86_64/
enabled=1
gpgcheck=1
repo_gpgcheck=0
gpgkey=http://192.168.1.5:8080/kit/offline/keys/fedora.gpg
skip_if_unavailable=1

"
    );
    assert_eq!(
        base_url("[fe80::1%3]:80".parse().unwrap()),
        "http://[fe80::1%253]:80/"
    );
}

#[test]
fn trees_come_from_the_catalog_and_the_drive() {
    let d = drive();
    let cat = Catalog::embedded().unwrap();
    let want = vec![("repo-fedora".to_string(), "fedora".to_string())];
    assert_eq!(pick_trees(d.path(), &cat, &[]).unwrap(), want);
    assert_eq!(
        pick_trees(
            d.path(),
            &cat,
            &["repo-fedora/fedora".into(), "repo-fedora/fedora".into()]
        )
        .unwrap(),
        want
    );
    for bad in [
        "repo-debian/debian",
        "repo-fedora",
        "x/fedora",
        "../x",
        "repo-fedora/fedora/x",
    ] {
        assert!(pick_trees(d.path(), &cat, &[bad.into()]).is_err(), "{bad}");
    }
    let empty = TempDir::new();
    assert!(pick_trees(empty.path(), &cat, &[]).is_err());
}
