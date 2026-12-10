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

const NOT_FOUND: &[u8] = b"GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n";

/// Asserts that `s` got no answer and was not closed within `wait`.
fn unanswered(s: &mut TcpStream, wait: Duration) {
    s.set_read_timeout(Some(wait)).unwrap();
    let mut buf = [0u8; 64];
    match s.read(&mut buf) {
        Err(e) => assert!(
            matches!(
                e.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ),
            "{e}"
        ),
        Ok(n) => panic!(
            "answered or closed: {:?}",
            String::from_utf8_lossy(&buf[..n])
        ),
    }
}

fn answered(s: &mut TcpStream) -> u16 {
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let mut all = Vec::new();
    let _ = s.read_to_end(&mut all);
    split(&all).status
}

#[test]
fn connections_past_the_cap_wait_for_a_thread() {
    let d = drive();
    let addr = start(
        d.path(),
        Limits {
            conns: 3,
            per_peer: 3,
            ..Limits::DEFAULT
        },
    );
    let quiet: Vec<TcpStream> = (0..3).map(|_| TcpStream::connect(addr).unwrap()).collect();
    let mut s = TcpStream::connect(addr).unwrap();
    s.write_all(NOT_FOUND).unwrap();
    // It waits in the backlog while three threads run, instead of being closed at once.
    unanswered(&mut s, Duration::from_millis(500));
    quiet[0].shutdown(Shutdown::Both).unwrap();
    assert_eq!(answered(&mut s), 404);
}

#[test]
fn one_peer_cannot_take_every_thread() {
    let d = drive();
    let srv = Arc::new(Server::new(
        d.path().to_path_buf(),
        &[("repo-fedora".into(), "fedora".into())],
        Limits {
            conns: 8,
            per_peer: 2,
            ..Limits::DEFAULT
        },
    ));
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let s2 = Arc::clone(&srv);
    std::thread::spawn(move || s2.serve(&l));
    let quiet: Vec<TcpStream> = (0..2).map(|_| TcpStream::connect(addr).unwrap()).collect();
    let mut parked = TcpStream::connect(addr).unwrap();
    parked.write_all(NOT_FOUND).unwrap();
    unanswered(&mut parked, Duration::from_millis(500));
    // Another address is served at once while this one is at its share.
    let other = TcpListener::bind("[::1]:0").ok();
    if let Some(l6) = other {
        let a6 = l6.local_addr().unwrap();
        let s3 = Arc::clone(&srv);
        std::thread::spawn(move || s3.serve(&l6));
        let mut s = TcpStream::connect(a6).unwrap();
        s.write_all(NOT_FOUND).unwrap();
        assert_eq!(answered(&mut s), 404);
    }
    // The parked connection takes the thread its peer gives up.
    quiet[0].shutdown(Shutdown::Both).unwrap();
    assert_eq!(answered(&mut parked), 404);
}

#[test]
fn a_kept_alive_connection_gives_its_thread_up_when_all_are_busy() {
    let d = drive();
    let addr = start(
        d.path(),
        Limits {
            conns: 1,
            per_peer: 1,
            head: Duration::from_millis(200),
            idle: Duration::from_secs(60),
            ..Limits::DEFAULT
        },
    );
    let mut s = TcpStream::connect(addr).unwrap();
    s.write_all(b"GET / HTTP/1.1\r\nHost: t\r\n\r\n").unwrap();
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let mut head = [0u8; 12];
    s.read_exact(&mut head).unwrap();
    assert_eq!(&head, b"HTTP/1.1 404");
    // The only thread is taken, so the next request gets `head`, not a minute of idle.
    let t = Instant::now();
    let mut rest = Vec::new();
    let _ = s.read_to_end(&mut rest);
    assert!(t.elapsed() < Duration::from_secs(10), "{:?}", t.elapsed());
}

/// Sends a keep-alive GET on `s` and reads its whole 404 answer: the head comes back.
fn ask(s: &mut TcpStream) -> String {
    s.write_all(b"GET / HTTP/1.1\r\nHost: t\r\n\r\n").unwrap();
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let mut buf = Vec::new();
    let mut b = [0u8; 256];
    let end = loop {
        let n = s.read(&mut b).unwrap();
        assert_ne!(n, 0, "closed early: {:?}", String::from_utf8_lossy(&buf));
        buf.extend_from_slice(&b[..n]);
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i;
        }
    };
    let head = String::from_utf8_lossy(&buf[..end]).into_owned();
    let len: usize = head
        .lines()
        .find_map(|l| l.strip_prefix("Content-Length: "))
        .unwrap()
        .parse()
        .unwrap();
    let mut body = buf.len() - end - 4;
    while body < len {
        body += s.read(&mut b).unwrap();
    }
    head
}

#[test]
fn a_connection_that_keeps_asking_ends_once_its_peer_has_one_waiting() {
    let d = drive();
    let addr = start(
        d.path(),
        Limits {
            conns: 4,
            per_peer: 1,
            ..Limits::DEFAULT
        },
    );
    let mut s = TcpStream::connect(addr).unwrap();
    assert!(!ask(&mut s).contains("Connection: close"));
    let mut parked = TcpStream::connect(addr).unwrap();
    parked.write_all(NOT_FOUND).unwrap();
    unanswered(&mut parked, Duration::from_millis(300));
    // Asked again at once, well inside the head timeout: answered, and told it is the last.
    assert!(ask(&mut s).contains("Connection: close"));
    assert_eq!(answered(&mut parked), 404);
}

#[test]
fn a_connection_ends_after_its_share_of_requests() {
    let d = drive();
    let addr = start(
        d.path(),
        Limits {
            requests: 3,
            ..Limits::DEFAULT
        },
    );
    let mut s = TcpStream::connect(addr).unwrap();
    for _ in 0..2 {
        assert!(!ask(&mut s).contains("Connection: close"));
    }
    assert!(ask(&mut s).contains("Connection: close"));
    let mut rest = Vec::new();
    s.read_to_end(&mut rest).unwrap();
    assert_eq!(rest, b"", "closed after the last answer");
}

#[test]
fn each_lan_host_has_its_own_share() {
    let k = |s: &str| peer_key(s.parse().unwrap());
    // Hosts on one segment share its /64; each still gets its own share.
    assert_ne!(k("fe80::1"), k("fe80::2"));
    assert_ne!(k("fd00::10"), k("fd00::11"));
    assert_ne!(k("2001:db8:1:2::1"), k("2001:db8:1:2:ffff:eeee:dddd:cccc"));
    assert_eq!(k("fd00::10"), k("fd00::10"));
    assert_eq!(k("::ffff:192.168.1.7"), k("192.168.1.7"));
    assert_ne!(k("192.168.1.7"), k("192.168.1.8"));
}

#[test]
fn a_reader_slower_than_the_minimum_rate_is_cut_off() {
    let d = drive();
    // Sparse: 256 MiB of zeros without writing them.
    let size = 256 << 20;
    put(d.path(), &format!("{TREE}/os/big.rpm"), b"");
    File::options()
        .write(true)
        .open(d.path().join(format!("{TREE}/os/big.rpm")))
        .unwrap()
        .set_len(size as u64)
        .unwrap();
    live(d.path(), &[("os/big.rpm", size)]);
    let addr = start(
        d.path(),
        Limits {
            idle: Duration::from_secs(1),
            min_rate: 8 << 20,
            ..Limits::DEFAULT
        },
    );
    let mut s = TcpStream::connect(addr).unwrap();
    s.write_all(
        b"GET /public/repo-fedora/fedora/os/big.rpm HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .unwrap();
    s.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
    // About 1.3 MB/s: never 1 s without progress, so only the rate bound ends it. Checked as
    // the body goes out, it falls 1 s behind 8 MiB/s within a few seconds, socket buffers
    // included; a deadline for the whole body would let it read for 1 s + 32 s.
    let t = Instant::now();
    let mut got = 0;
    let mut buf = vec![0u8; 64 << 10];
    loop {
        match s.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => got += n,
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        got < size,
        "the whole body came through in {:?}",
        t.elapsed()
    );
    assert!(t.elapsed() < Duration::from_secs(10), "{:?}", t.elapsed());
}

#[test]
fn linger_ends_however_the_peer_paces_its_bytes() {
    let d = drive();
    let addr = start(d.path(), Limits::DEFAULT);
    let mut s = TcpStream::connect(addr).unwrap();
    // No Host: a 400, then linger reads what follows.
    s.write_all(b"GET / HTTP/1.1\r\n\r\n").unwrap();
    // A byte every 500 ms: a 2 s bound per read would linger 64 reads, about 32 s.
    let t = Instant::now();
    while s.write_all(b"x").is_ok() {
        assert!(t.elapsed() < Duration::from_secs(8), "still lingering");
        std::thread::sleep(Duration::from_millis(500));
    }
}

#[test]
fn a_connection_accepted_as_a_stop_runs_is_not_served() {
    let d = drive();
    let srv = Arc::new(Server::new(
        d.path().to_path_buf(),
        &[("repo-fedora".into(), "fedora".into())],
        Limits::DEFAULT,
    ));
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut client = TcpStream::connect(l.local_addr().unwrap()).unwrap();
    let (s, from) = l.accept().unwrap();
    // `serve` saw no stop after this accept; the whole stop runs before it admits.
    srv.stop();
    srv.admit(s, from.ip());
    client.write_all(NOT_FOUND).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut buf = [0u8; 64];
    assert!(matches!(client.read(&mut buf), Ok(0) | Err(_)));
    let c = srv.state();
    assert_eq!((c.active, c.open.len()), (0, 0));
}

#[test]
fn stop_ends_serving_and_every_connection() {
    let d = drive();
    let srv = Arc::new(Server::new(
        d.path().to_path_buf(),
        &[("repo-fedora".into(), "fedora".into())],
        Limits {
            conns: 2,
            per_peer: 1,
            ..Limits::DEFAULT
        },
    ));
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let s2 = Arc::clone(&srv);
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || tx.send(s2.serve(&l).is_ok()).unwrap());
    let mut running = TcpStream::connect(addr).unwrap();
    let mut parked = TcpStream::connect(addr).unwrap();
    unanswered(&mut running, Duration::from_millis(300));
    srv.stop();
    assert!(rx.recv_timeout(Duration::from_secs(10)).unwrap());
    let closed = |s: &mut TcpStream| {
        let _ = s.write_all(NOT_FOUND);
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut buf = [0u8; 64];
        assert!(matches!(s.read(&mut buf), Ok(0) | Err(_)));
    };
    closed(&mut running);
    closed(&mut parked);
    // The listener goes once `serve` returns; a connection that still gets in is not answered.
    if let Ok(mut s) = TcpStream::connect(addr) {
        closed(&mut s);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn stop_wakes_accept_when_no_connection_can_reach_it() {
    let d = drive();
    let srv = Arc::new(Server::new(
        d.path().to_path_buf(),
        &[("repo-fedora".into(), "fedora".into())],
        Limits::DEFAULT,
    ));
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let s2 = Arc::clone(&srv);
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || tx.send(s2.serve(&l).is_ok()).unwrap());
    let t = Instant::now();
    while srv.state().listening.is_empty() {
        assert!(
            t.elapsed() < Duration::from_secs(10),
            "serve never listened"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    // As if the bound address had left the host: a connection to it goes nowhere.
    let gone = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    srv.state().listening[0].0 = gone;
    srv.stop();
    assert!(rx.recv_timeout(Duration::from_secs(10)).unwrap());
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
        "fe80::1%2",
        "[fe80::1%2]",
    ] {
        assert!(bind_addr(ok).is_ok(), "{ok}");
    }
    assert_eq!(bind_addr("192.168.1.5").unwrap().port(), 0);
    let scoped = bind_addr("fe80::1%2").unwrap();
    assert_eq!(
        (scoped.port(), scoped.to_string()),
        (0, "[fe80::1%2]:0".into())
    );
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
        "fe80::1",
        "[fe80::1]:80",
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
    // The key is the client's own file, never a URL on this server (the kit's key exists here).
    let out = repo_sections(&base, "public/repo-fedora/fedora", &files);
    assert_eq!(
        out,
        "[preserver-lan-repo-fedora-fedora-f-releases-43-everything-x86_64-os]
name=preserver LAN public/repo-fedora/fedora/f/releases/43/Everything/x86_64/os
baseurl=http://192.168.1.5:8080/public/repo-fedora/fedora/f/releases/43/Everything/x86_64/os/
enabled=1
gpgcheck=1
repo_gpgcheck=0
gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-fedora-$releasever-$basearch
skip_if_unavailable=1

[preserver-lan-repo-fedora-fedora-updates-43-everything-x86_64]
name=preserver LAN public/repo-fedora/fedora/updates/43/Everything/x86_64
baseurl=http://192.168.1.5:8080/public/repo-fedora/fedora/updates/43/Everything/x86_64/
enabled=1
gpgcheck=1
repo_gpgcheck=0
gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-fedora-$releasever-$basearch
skip_if_unavailable=1

"
    );
    let d = drive();
    let srv = Server::new(
        d.path().to_path_buf(),
        &[("repo-fedora".into(), "fedora".into())],
        Limits::DEFAULT,
    );
    let banner = srv.banner("192.168.1.5:8080".parse().unwrap());
    assert!(
        banner.contains("gpgkey=file:///etc/pki/rpm-gpg/"),
        "{banner}"
    );
    assert!(!banner.contains("gpgkey=http"), "{banner}");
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
