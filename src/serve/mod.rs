//! `preserver serve`: the drive's in-place repo trees over plain HTTP on the LAN, read-only,
//! so other machines can `dnf install` from it. Only what a tree's `live.tsv` lists is served,
//! plus the kit's `offline/keys/`; there is no listing.

#[cfg(target_os = "linux")]
mod firewall;
mod http;

use crate::catalog::{Catalog, Kind};
use crate::config::Config;
use crate::mirror::generation::{parse_tsv, url_of, valid_path};
use crate::paths::Paths;
use crate::platform;
use anyhow::{Context, Result, bail};
use http::{Got, HEAD_CAP, Method, Request};
use std::collections::{HashMap, VecDeque};
use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime};

const KEYS: &str = "kit/offline/keys/";

#[derive(Debug, Clone, Copy)]
pub(crate) struct Limits {
    /// The first request's head, the rest of any head after its first byte, and the wait for
    /// the next request on a kept-alive connection while others wait for a thread.
    pub head: Duration,
    /// Waiting for the next request on a kept-alive connection, and for a stalled send.
    pub idle: Duration,
    /// Connection threads; past them new connections wait in the listen backlog.
    pub conns: usize,
    /// Threads one peer (`peer_key`) may hold; its next connections are parked, unanswered,
    /// until one of them ends, so one host cannot take every thread. At most `conns` are parked.
    pub per_peer: usize,
    /// Requests one connection may make; the last is answered with `Connection: close`, so a
    /// steady trickle of requests cannot hold a thread for ever.
    pub requests: usize,
    /// The slowest average a response body may be sent at, in bytes per second, after `idle`
    /// of grace, checked as the body goes out: a reader that falls `idle` behind that pace is
    /// cut off, however large the file.
    pub min_rate: u64,
}

impl Limits {
    pub(crate) const DEFAULT: Self = Self {
        head: Duration::from_secs(10),
        idle: Duration::from_secs(60),
        conns: 32,
        per_peer: 8,
        requests: 100,
        min_rate: 32 << 10,
    };
}

/// One tree's allowlist: path -> size from `live.tsv`, kept until the file changes.
#[derive(Default)]
struct Live {
    stamp: Option<(SystemTime, u64)>,
    files: Arc<HashMap<String, u64>>,
}

struct Tree {
    /// `public/<set>/<source>`: the URL prefix and, under `preserver/`, the directory.
    url: String,
    live: Mutex<Live>,
}

impl Tree {
    fn dir(&self) -> String {
        format!("preserver/{}", self.url)
    }

    /// The current allowlist, read again when `live.tsv` changed (a swap replaces it by a
    /// rename). A missing or unreadable list serves nothing from the tree.
    fn files(&self, root: &std::path::Path) -> Arc<HashMap<String, u64>> {
        let mut live = self.live.lock().unwrap_or_else(PoisonError::into_inner);
        let opened = platform::open_beneath(root, &format!("{}/.preserver/live.tsv", self.dir()))
            .and_then(|f| {
                let m = f.metadata()?;
                Ok((f, (m.modified()?, m.len())))
            });
        match opened {
            Ok((_, stamp)) if live.stamp == Some(stamp) => {}
            Ok((f, stamp)) => {
                let files = match parse_tsv(BufReader::new(f)) {
                    Ok(t) => t.entries.into_iter().map(|e| (e.path, e.size)).collect(),
                    Err(e) => {
                        tracing::warn!("{}: live.tsv: {e:#}; serving nothing from it", self.url);
                        HashMap::new()
                    }
                };
                *live = Live {
                    stamp: Some(stamp),
                    files: Arc::new(files),
                };
            }
            Err(e) => {
                if live.stamp.is_some() {
                    tracing::warn!("{}: live.tsv: {e}; serving nothing from it", self.url);
                }
                *live = Live::default();
            }
        }
        Arc::clone(&live.files)
    }
}

/// The connections of a server, under one lock so that a stop, a slot given back and a
/// connection parked or admitted never interleave.
#[derive(Default)]
struct Conns {
    /// Running connection threads.
    active: usize,
    /// Parked connections, all peers together.
    parked: usize,
    peers: HashMap<IpAddr, Peer>,
    /// A clone of every connection a thread serves, so `stop` can shut it down.
    open: HashMap<u64, TcpStream>,
    next_id: u64,
    /// Every listener `serve` accepts on, a clone with its address, for `stop` to wake it.
    listening: Vec<(SocketAddr, TcpListener)>,
    stopped: bool,
}

#[derive(Default)]
struct Peer {
    running: usize,
    parked: VecDeque<TcpStream>,
}

impl Conns {
    fn register(&mut self, s: TcpStream) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        self.open.insert(id, s);
        id
    }

    fn release(&mut self, peer: IpAddr, id: u64) {
        self.open.remove(&id);
        self.active -= 1;
        if let Some(p) = self.peers.get_mut(&peer) {
            p.running -= 1;
            if p.running == 0 {
                // A thread hands over to its peer's parked connections before it lets go, so
                // any left here are dropped only after a stop or a panic.
                self.parked -= p.parked.len();
                self.peers.remove(&peer);
            }
        }
    }
}

pub(crate) struct Server {
    /// The drive's mount point; every path served is below `<root>/preserver/`.
    root: PathBuf,
    trees: Vec<Tree>,
    limits: Limits,
    conns: Mutex<Conns>,
    /// Signalled when a thread lets go of its slot, and at a stop.
    freed: Condvar,
}

impl Server {
    pub(crate) fn new(root: PathBuf, trees: &[(String, String)], limits: Limits) -> Self {
        Self {
            root,
            trees: trees
                .iter()
                .map(|(set, source)| Tree {
                    url: format!("public/{set}/{source}"),
                    live: Mutex::default(),
                })
                .collect(),
            limits,
            conns: Mutex::default(),
            freed: Condvar::new(),
        }
    }

    fn state(&self) -> MutexGuard<'_, Conns> {
        self.conns.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The file a request path names, with its length, when the allowlist has it.
    fn open(&self, path: &str) -> Option<(File, u64)> {
        let (rel, want) = if let Some(name) = path.strip_prefix(KEYS) {
            if name.contains('/') {
                return None;
            }
            (format!("preserver/{path}"), None)
        } else {
            let (tree, rest) = self.trees.iter().find_map(|t| {
                let rest = path.strip_prefix(t.url.as_str())?.strip_prefix('/')?;
                Some((t, rest))
            })?;
            let size = *tree.files(&self.root).get(rest)?;
            (format!("{}/{rest}", tree.dir()), Some(size))
        };
        let f = match platform::open_beneath(&self.root, &rel) {
            Ok(f) => f,
            Err(e) => {
                if e.kind() != io::ErrorKind::NotFound {
                    tracing::warn!("{rel}: {e}");
                }
                return None;
            }
        };
        let len = f.metadata().ok()?.len();
        if want.is_some_and(|w| w != len) {
            tracing::warn!("{rel}: {len} bytes, live.tsv says {want:?}; not served");
            return None;
        }
        Some((f, len))
    }

    /// Accepts until `stop` or until the listener fails for good. A connection is accepted
    /// only while fewer than `limits.conns` threads run, so the ones past that wait in the
    /// kernel's backlog instead of being dropped.
    pub(crate) fn serve(self: &Arc<Self>, listener: &TcpListener) -> io::Result<()> {
        let entry = (listener.local_addr()?, listener.try_clone()?);
        self.state().listening.push(entry);
        loop {
            {
                let mut c = self.state();
                while c.active >= self.limits.conns && !c.stopped {
                    c = self.freed.wait(c).unwrap_or_else(PoisonError::into_inner);
                }
                if c.stopped {
                    return Ok(());
                }
            }
            match listener.accept() {
                // `admit` checks for a stop itself, under the lock `stop` takes.
                Ok((s, from)) => self.admit(s, peer_key(from.ip())),
                Err(_) if self.state().stopped => return Ok(()),
                // EINVAL: the socket does not listen (any more), nothing to wait for.
                Err(e) if e.kind() == io::ErrorKind::InvalidInput => return Err(e),
                Err(e) => {
                    // Out of descriptors or a connection reset before accept: back off so
                    // the loop does not spin while the condition lasts.
                    tracing::warn!("accept: {e}");
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
        }
    }

    /// Gives `s` a thread, or parks it when its peer already holds `limits.per_peer`. After a
    /// stop it closes `s`: the check shares the lock with `stop`, which shuts down every
    /// connection registered before it, so one accepted while a stop runs is never served.
    fn admit(self: &Arc<Self>, s: TcpStream, peer: IpAddr) {
        let mut guard = self.state();
        let c = &mut *guard;
        if c.stopped {
            return;
        }
        let p = c.peers.entry(peer).or_default();
        if p.running >= self.limits.per_peer {
            if c.parked < self.limits.conns {
                p.parked.push_back(s);
                c.parked += 1;
            }
            return;
        }
        let Ok(clone) = s.try_clone() else {
            return;
        };
        p.running += 1;
        c.active += 1;
        let id = c.register(clone);
        drop(guard);
        let slot = Slot {
            srv: Arc::clone(self),
            peer,
            id,
            held: true,
        };
        let spawned = std::thread::Builder::new()
            .name("serve-conn".into())
            .spawn(move || slot.run(s));
        // A failed spawn drops the closure, and the slot in it gives its counts back.
        if let Err(e) = spawned {
            tracing::warn!("no thread for a connection: {e}");
        }
    }

    /// Ends serving: every open connection is shut down, parked ones are closed, `serve`
    /// returns, and nothing is answered once this returns. Only stop signals call it, and
    /// those are handled on Linux only.
    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn stop(&self) {
        let addrs = {
            let mut guard = self.state();
            let c = &mut *guard;
            c.stopped = true;
            for s in c.open.values() {
                let _ = s.shutdown(Shutdown::Both);
            }
            for p in c.peers.values_mut() {
                p.parked.clear();
            }
            c.parked = 0;
            std::mem::take(&mut c.listening)
        };
        self.freed.notify_all();
        for (addr, listener) in addrs {
            // On Linux shutting a listening socket down wakes a blocked accept with EINVAL,
            // also when its address has left the host and no connection could reach it.
            #[cfg(target_os = "linux")]
            if rustix::net::shutdown(&listener, rustix::net::Shutdown::Read).is_ok() {
                continue;
            }
            // Elsewhere, or if that failed, only a connection wakes it; it sees the flag.
            drop(listener);
            let _ = TcpStream::connect_timeout(&addr, Duration::from_secs(2));
        }
    }

    /// Whether a kept-alive connection should give its thread up: every thread is taken, or
    /// its own peer has connections parked.
    fn busy(&self, peer: IpAddr) -> bool {
        let c = self.state();
        c.active >= self.limits.conns || c.peers.get(&peer).is_some_and(|p| !p.parked.is_empty())
    }

    fn connection(&self, mut s: TcpStream, peer: IpAddr) {
        let _ = s.set_write_timeout(Some(self.limits.idle));
        let _ = s.set_nodelay(true);
        let mut buf = [0u8; HEAD_CAP];
        let mut first = self.limits.head;
        for n in 1.. {
            let (len, extra) = match http::read_head(&mut s, &mut buf, first, self.limits.head) {
                Ok(Got::Head { len, extra }) => (len, extra),
                Ok(Got::TooLarge) => {
                    let _ = error(&mut s, 431, true, true);
                    return linger(s);
                }
                Ok(Got::Gone) | Err(_) => return,
            };
            let req = match http::parse(&buf[..len]) {
                Ok(r) => r,
                Err(r) => {
                    let _ = error(&mut s, r.status(), true, true);
                    return linger(s);
                }
            };
            // No pipelining: bytes after the head end the connection after this answer. A
            // connection that others wait on, or that reached its share of requests, ends with
            // this answer too, however soon it would ask again.
            let keep = req.keep_alive && !extra && n < self.limits.requests && !self.busy(peer);
            if let Err(e) = self.answer(&mut s, &req, !keep) {
                tracing::debug!("send: {e}");
                return;
            }
            if !keep {
                return linger(s);
            }
            first = if self.busy(peer) {
                self.limits.head
            } else {
                self.limits.idle
            };
        }
    }

    fn answer(&self, s: &mut TcpStream, req: &Request, close: bool) -> io::Result<()> {
        let body = req.method == Method::Get;
        let Some((mut f, len)) = req.path.as_deref().and_then(|p| self.open(p)) else {
            return error(s, 404, body, close);
        };
        let (status, first, count, range) = match http::span(req.range, len) {
            Err(()) => {
                let cr = format!("bytes */{len}");
                return head(s, 416, 0, &[("Content-Range", &cr)], close);
            }
            Ok(None) => (200, 0, len, None),
            Ok(Some((a, b))) => (206, a, b - a + 1, Some(format!("bytes {a}-{b}/{len}"))),
        };
        let mut extra = vec![
            ("Content-Type", "application/octet-stream"),
            ("Accept-Ranges", "bytes"),
        ];
        if let Some(r) = &range {
            extra.push(("Content-Range", r));
        }
        head(s, status, count, &extra, close)?;
        if !body {
            return Ok(());
        }
        f.seek(SeekFrom::Start(first))?;
        self.send(s, &mut f, count)
    }

    /// Sends `count` bytes of `f`. Each write must be done within `idle` plus the time the
    /// bytes sent so far, its own included, take at `min_rate`. The write timeout alone is per
    /// call, which a peer reading a byte now and then never hits; one deadline for the whole
    /// body would still let it hold the thread for `count / min_rate`, hours for a large file.
    fn send(&self, s: &mut TcpStream, f: &mut File, count: u64) -> io::Result<()> {
        let start = Instant::now();
        let rate = u128::from(self.limits.min_rate.max(1));
        let mut buf = vec![0u8; 64 << 10];
        let mut left = count;
        let mut sent = 0u64;
        while left > 0 {
            let want = usize::try_from(left).map_or(buf.len(), |l| l.min(buf.len()));
            let n = f.read(&mut buf[..want])?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "file shrank while it was sent",
                ));
            }
            let mut out = &buf[..n];
            while !out.is_empty() {
                let nanos = u128::from(sent + out.len() as u64) * 1_000_000_000 / rate;
                let due = Duration::from_nanos(u64::try_from(nanos).unwrap_or(u64::MAX));
                // Past what an Instant holds the bound is centuries away: idle per call is left.
                let rest = match start.checked_add(self.limits.idle + due) {
                    Some(deadline) => deadline
                        .checked_duration_since(Instant::now())
                        .filter(|d| !d.is_zero())
                        .ok_or_else(|| {
                            io::Error::new(
                                io::ErrorKind::TimedOut,
                                "peer reads slower than the minimum rate",
                            )
                        })?
                        .min(self.limits.idle),
                    None => self.limits.idle,
                };
                s.set_write_timeout(Some(rest))?;
                match s.write(out) {
                    Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                    Ok(k) => {
                        out = &out[k..];
                        sent += k as u64;
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => return Err(e),
                }
            }
            left -= n as u64;
        }
        Ok(())
    }

    /// What `serve` prints once bound: the address and a `.repo` section per repodata in each
    /// tree.
    fn banner(&self, addr: SocketAddr) -> String {
        let base = base_url(addr);
        let mut out = format!("serving {base} until Ctrl-C (read-only, plain HTTP)\n");
        let mut repos = String::new();
        for t in &self.trees {
            let files = t.files(&self.root);
            let _ = writeln!(out, "  {}  {} files", t.url, files.len());
            repos.push_str(&repo_sections(&base, &t.url, &files));
        }
        if repos.is_empty() {
            out.push_str("no repodata/repomd.xml in the served trees, so no .repo lines\n");
        } else {
            out.push_str("\nOn each LAN client, as /etc/yum.repos.d/preserver-lan.repo:\n\n");
            out.push_str(&repos);
            out.push_str(
                "(gpgkey is the client's own Fedora key file, as in its fedora.repo. Never point it at this server: \
                 an attacker on the LAN can answer that URL with a key of their own. A client without the file can \
                 copy kit/offline/keys/fedora.gpg from the drive itself, check its fingerprints and name that copy.)\n",
            );
        }
        out
    }
}

/// A connection thread's claim on a slot and on its peer's share, given back however the
/// thread ends.
struct Slot {
    srv: Arc<Server>,
    peer: IpAddr,
    /// The served connection's entry in `Conns::open`.
    id: u64,
    held: bool,
}

impl Slot {
    /// Serves `s`, then the peer's parked connections one after another.
    fn run(mut self, mut s: TcpStream) {
        loop {
            self.srv.connection(s, self.peer);
            match self.next() {
                Some(n) => s = n,
                None => return,
            }
        }
    }

    /// The peer's next parked connection, or else the slot given back in the same critical
    /// section, so a connection parked meanwhile always finds a thread that will take it.
    fn next(&mut self) -> Option<TcpStream> {
        let mut guard = self.srv.state();
        let c = &mut *guard;
        c.open.remove(&self.id);
        while !c.stopped {
            let Some(s) = c
                .peers
                .get_mut(&self.peer)
                .and_then(|p| p.parked.pop_front())
            else {
                break;
            };
            c.parked -= 1;
            if let Ok(clone) = s.try_clone() {
                self.id = c.register(clone);
                return Some(s);
            }
        }
        c.release(self.peer, self.id);
        self.held = false;
        self.srv.freed.notify_one();
        None
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        if self.held {
            self.srv.state().release(self.peer, self.id);
            self.srv.freed.notify_one();
        }
    }
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        206 => "Partial Content",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        416 => "Range Not Satisfiable",
        431 => "Request Header Fields Too Large",
        505 => "HTTP Version Not Supported",
        _ => "Error",
    }
}

fn head(
    s: &mut TcpStream,
    status: u16,
    len: u64,
    extra: &[(&str, &str)],
    close: bool,
) -> io::Result<()> {
    let mut h = format!(
        "HTTP/1.1 {status} {}\r\nContent-Length: {len}\r\n",
        reason(status)
    );
    for (k, v) in extra {
        let _ = write!(h, "{k}: {v}\r\n");
    }
    if close {
        h.push_str("Connection: close\r\n");
    }
    h.push_str("\r\n");
    s.write_all(h.as_bytes())
}

fn error(s: &mut TcpStream, status: u16, body: bool, close: bool) -> io::Result<()> {
    let text = format!("{status} {}\n", reason(status));
    let mut extra = vec![("Content-Type", "text/plain")];
    if status == 405 {
        extra.push(("Allow", "GET, HEAD"));
    }
    head(s, status, text.len() as u64, &extra, close)?;
    if body {
        s.write_all(text.as_bytes())?;
    }
    Ok(())
}

/// Closes after an answer without losing it: closing with unread bytes in the socket makes
/// the kernel send a reset, which can drop the answer before the client reads it. Two
/// seconds in all, however the peer paces what it still sends.
fn linger(mut s: TcpStream) {
    let _ = s.shutdown(Shutdown::Write);
    let end = Instant::now() + Duration::from_secs(2);
    let mut sink = [0u8; 4096];
    while let Some(left) = end
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
    {
        if s.set_read_timeout(Some(left)).is_err() || !matches!(s.read(&mut sink), Ok(n) if n > 0) {
            break;
        }
    }
}

/// The peer a connection's share and parking count against: an IPv4 address, or the /64 an
/// IPv6 address is in, since one host may hold every address of its /64 (privacy addresses
/// alone give it many). An IPv4-mapped IPv6 address is the IPv4 host it maps.
fn peer_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(a) => match a.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6((u128::from(a) & !u128::from(u64::MAX)).into()),
        },
    }
}

/// `--bind ADDR[:PORT]`: one LAN address, never every interface; port 0 (the default) picks
/// a free one.
pub(crate) fn bind_addr(s: &str) -> Result<SocketAddr> {
    let bare = s
        .strip_prefix('[')
        .and_then(|r| r.strip_suffix(']'))
        .unwrap_or(s);
    // IpAddr has no scope id, so a scoped IPv6 address without a port goes through `[a%n]:0`.
    let addr = s
        .parse::<SocketAddr>()
        .or_else(|_| bare.parse::<IpAddr>().map(|ip| SocketAddr::new(ip, 0)))
        .or_else(|_| format!("[{bare}]:0").parse::<SocketAddr>())
        .with_context(|| format!("--bind {s:?}: not ADDR or ADDR:PORT"))?;
    let ip = addr.ip();
    if ip.is_unspecified() {
        bail!("--bind {ip} listens on every interface, the public ones too: name one LAN address");
    }
    if let SocketAddr::V6(a) = addr
        && a.ip().segments()[0] & 0xffc0 == 0xfe80
        && a.scope_id() == 0
    {
        bail!("--bind {ip}: a link-local address needs its interface index, as {ip}%2");
    }
    let lan = match ip {
        IpAddr::V4(a) => a.is_loopback() || a.is_private() || a.is_link_local(),
        IpAddr::V6(a) => {
            let s0 = a.segments()[0];
            a.is_loopback() || s0 & 0xfe00 == 0xfc00 || s0 & 0xffc0 == 0xfe80
        }
    };
    if !lan {
        bail!(
            "--bind {ip}: not a loopback, private (RFC 1918), unique local (fc00::/7) or link-local address"
        );
    }
    Ok(addr)
}

fn base_url(addr: SocketAddr) -> String {
    match addr {
        SocketAddr::V4(a) => format!("http://{a}/"),
        SocketAddr::V6(a) if a.scope_id() != 0 => {
            format!("http://[{}%25{}]:{}/", a.ip(), a.scope_id(), a.port())
        }
        SocketAddr::V6(a) => format!("http://[{}]:{}/", a.ip(), a.port()),
    }
}

/// One dnf `.repo` section per `repodata/repomd.xml` the tree lists, in path order. The key
/// is the client's own: one fetched from this server over plain HTTP would let whoever answers
/// for it sign the packages (dnf imports a repo's gpgkey for an unknown signer).
fn repo_sections(base: &str, url: &str, files: &HashMap<String, u64>) -> String {
    let mut dirs: Vec<&str> = files
        .keys()
        .filter_map(|p| p.strip_suffix("repodata/repomd.xml"))
        .filter(|d| d.is_empty() || d.ends_with('/'))
        .map(|d| d.trim_end_matches('/'))
        .collect();
    dirs.sort_unstable();
    let mut out = String::new();
    for d in dirs {
        let path = if d.is_empty() {
            url.to_string()
        } else {
            format!("{url}/{d}")
        };
        let mut id = String::from("preserver-lan");
        for c in path
            .trim_start_matches("public/")
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        {
            if !c.is_empty() {
                id.push('-');
                id.push_str(&c.to_ascii_lowercase());
            }
        }
        let _ = writeln!(out, "[{id}]");
        let _ = writeln!(out, "name=preserver LAN {path}");
        let _ = writeln!(out, "baseurl={}/", url_of(base, &path));
        out.push_str(
            "enabled=1\ngpgcheck=1\nrepo_gpgcheck=0\n\
             gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-fedora-$releasever-$basearch\n\
             skip_if_unavailable=1\n\n",
        );
    }
    out
}

/// The trees to serve as (set, source): the ones asked for, each a repo source of the
/// catalog with a `live.tsv` on the drive, or with none asked for every such tree there is.
fn pick_trees(
    root: &std::path::Path,
    cat: &Catalog,
    wanted: &[String],
) -> Result<Vec<(String, String)>> {
    let repos: Vec<(&str, &str)> = cat
        .sets
        .iter()
        .flat_map(|s| {
            s.sources
                .iter()
                .filter(|x| x.kind() == Kind::Repo)
                .map(move |x| (s.name.as_str(), x.name.as_str()))
        })
        .collect();
    let live = |set: &str, src: &str| {
        valid_path(&format!("{set}/{src}"))
            && platform::open_beneath(
                root,
                &format!("preserver/public/{set}/{src}/.preserver/live.tsv"),
            )
            .is_ok()
    };
    if wanted.is_empty() {
        let found: Vec<(String, String)> = repos
            .iter()
            .filter(|(set, src)| live(set, src))
            .map(|(set, src)| ((*set).to_string(), (*src).to_string()))
            .collect();
        if found.is_empty() {
            bail!(
                "the drive holds no repo tree with a live.tsv yet (mirror one with `preserver public SET` first)"
            );
        }
        return Ok(found);
    }
    let mut out: Vec<(String, String)> = Vec::new();
    for w in wanted {
        let pair = w.split_once('/').filter(|p| repos.contains(p));
        let Some((set, src)) = pair else {
            let names: Vec<String> = repos.iter().map(|(a, b)| format!("{a}/{b}")).collect();
            bail!(
                "--tree {w:?}: not a repo source of the catalog ({})",
                names.join(", ")
            );
        };
        if !live(set, src) {
            bail!(
                "--tree {w}: no live.tsv on the drive yet (mirror it with `preserver public {set}` first)"
            );
        }
        if !out.iter().any(|(a, b)| a == set && b == src) {
            out.push((set.to_string(), src.to_string()));
        }
    }
    Ok(out)
}

/// The `serve` subcommand: foreground until Ctrl-C.
pub(crate) fn run(bind: &str, wanted: &[String], hours: u32) -> Result<()> {
    let addr = bind_addr(bind)?;
    // First, so a stop signal at any later point (the prompt, pkexec, serving) closes the
    // firewall port this run opened before the process ends.
    #[cfg(target_os = "linux")]
    let (pending, phase) = stop_on_signal()?;
    let mut paths = Paths::from_env()?;
    let cfg = Config::load(&paths.cfg)?;
    paths.mount(&cfg.primary_uuid)?;
    let trees = pick_trees(&paths.mnt, &Catalog::embedded()?, wanted)?;
    let srv = Arc::new(Server::new(paths.mnt.clone(), &trees, Limits::DEFAULT));
    let listener = TcpListener::bind(addr).with_context(|| format!("binding {addr}"))?;
    let local = listener.local_addr()?;
    print!("{}", srv.banner(local));
    let _ = io::stdout().flush();
    #[cfg(target_os = "linux")]
    {
        firewall::open(local, hours, &pending);
        serving(&phase, &srv);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = hours;
    let res = srv.serve(&listener);
    // After a stop signal too: `serve` has returned, so nothing is served while pkexec asks.
    #[cfg(target_os = "linux")]
    {
        firewall::close(&pending);
        // A signal ends the run with its status, as it does before serving starts.
        if let Phase::Stopped(status) = *phase.lock().unwrap_or_else(PoisonError::into_inner) {
            std::process::exit(status);
        }
    }
    res.context("accepting connections")
}

/// Who undoes a run at a stop signal. Before the server runs, the signal's thread closes the
/// port itself and ends the process with the signal's status. Once it runs, the thread only
/// stops it, `serve` returns and `run` closes the port and ends the process with that status.
#[cfg(target_os = "linux")]
enum Phase {
    Setup,
    Serving(Arc<Server>),
    /// A stop signal came; the status it ends the process with.
    Stopped(i32),
}

#[cfg(target_os = "linux")]
fn stop_on_signal() -> Result<(firewall::Pending, Arc<Mutex<Phase>>)> {
    let pending = firewall::Pending::default();
    let phase = Arc::new(Mutex::new(Phase::Setup));
    let (p, ph) = (Arc::clone(&pending), Arc::clone(&phase));
    platform::on_stop(move |status| {
        let was = std::mem::replace(
            &mut *ph.lock().unwrap_or_else(PoisonError::into_inner),
            Phase::Stopped(status),
        );
        if let Phase::Serving(srv) = was {
            srv.stop();
            return;
        }
        firewall::close(&p);
        std::process::exit(status);
    })
    .context("waiting for Ctrl-C")?;
    Ok((pending, phase))
}

/// Hands the server to the signal's thread, unless a signal already came: then that thread
/// is closing the port and ends the process, and returning here would end it first.
#[cfg(target_os = "linux")]
fn serving(phase: &Mutex<Phase>, srv: &Arc<Server>) {
    let mut ph = phase.lock().unwrap_or_else(PoisonError::into_inner);
    if matches!(*ph, Phase::Stopped(_)) {
        drop(ph);
        loop {
            std::thread::park();
        }
    }
    *ph = Phase::Serving(Arc::clone(srv));
}

#[cfg(test)]
mod tests;
