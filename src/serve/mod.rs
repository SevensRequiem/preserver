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
use std::collections::HashMap;
use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

const KEYS: &str = "kit/offline/keys/";

#[derive(Debug, Clone, Copy)]
pub(crate) struct Limits {
    /// The first request's head, and the rest of any head after its first byte.
    pub head: Duration,
    /// Waiting for the next request on a kept-alive connection, and for a stalled send.
    pub idle: Duration,
    /// Connection threads; a connection past them is accepted and closed at once.
    pub conns: usize,
}

impl Limits {
    pub(crate) const DEFAULT: Self = Self {
        head: Duration::from_secs(10),
        idle: Duration::from_secs(60),
        conns: 32,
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

pub(crate) struct Server {
    /// The drive's mount point; every path served is below `<root>/preserver/`.
    root: PathBuf,
    trees: Vec<Tree>,
    limits: Limits,
    active: AtomicUsize,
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
            active: AtomicUsize::new(0),
        }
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

    /// Accepts until the listener fails for good. Each connection gets a thread while fewer
    /// than `limits.conns` run; past that it is closed unanswered.
    pub(crate) fn serve(self: &Arc<Self>, listener: &TcpListener) -> io::Result<()> {
        loop {
            let s = match listener.accept() {
                Ok((s, _)) => s,
                // EINVAL: the socket does not listen (any more), nothing to wait for.
                Err(e) if e.kind() == io::ErrorKind::InvalidInput => return Err(e),
                Err(e) => {
                    // Out of descriptors or a connection reset before accept: back off so
                    // the loop does not spin while the condition lasts.
                    tracing::warn!("accept: {e}");
                    std::thread::sleep(Duration::from_millis(100));
                    continue;
                }
            };
            // Relaxed: the count publishes no other memory, and only this thread adds to it,
            // so a stale read can only see more running connections than there are.
            if self.active.load(Ordering::Relaxed) >= self.limits.conns {
                drop(s);
                continue;
            }
            self.active.fetch_add(1, Ordering::Relaxed);
            let srv = Arc::clone(self);
            let spawned = std::thread::Builder::new()
                .name("serve-conn".into())
                .spawn(move || {
                    let slot = Slot(&srv.active);
                    srv.connection(s);
                    drop(slot);
                });
            if let Err(e) = spawned {
                tracing::warn!("no thread for a connection: {e}");
                self.active.fetch_sub(1, Ordering::Relaxed);
            }
        }
    }

    fn connection(&self, mut s: TcpStream) {
        let _ = s.set_write_timeout(Some(self.limits.idle));
        let _ = s.set_nodelay(true);
        let mut buf = [0u8; HEAD_CAP];
        let mut first = self.limits.head;
        loop {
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
            // No pipelining: bytes after the head end the connection after this answer.
            let keep = req.keep_alive && !extra;
            if let Err(e) = self.answer(&mut s, &req, !keep) {
                tracing::debug!("send: {e}");
                return;
            }
            if !keep {
                return linger(s);
            }
            first = self.limits.idle;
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
        let sent = io::copy(&mut f.take(count), s)?;
        if sent != count {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "file shrank while it was sent",
            ));
        }
        Ok(())
    }

    /// What `serve` prints once bound: the address and a `.repo` section per repodata in each
    /// tree.
    fn banner(&self, addr: SocketAddr) -> String {
        let base = base_url(addr);
        let key =
            platform::open_beneath(&self.root, &format!("preserver/{KEYS}fedora.gpg")).is_ok();
        let mut out = format!("serving {base} until Ctrl-C (read-only, plain HTTP)\n");
        let mut repos = String::new();
        for t in &self.trees {
            let files = t.files(&self.root);
            let _ = writeln!(out, "  {}  {} files", t.url, files.len());
            repos.push_str(&repo_sections(&base, &t.url, &files, key));
        }
        if repos.is_empty() {
            out.push_str("no repodata/repomd.xml in the served trees, so no .repo lines\n");
        } else {
            out.push_str("\nOn each LAN client, as /etc/yum.repos.d/preserver-lan.repo:\n\n");
            out.push_str(&repos);
            if !key {
                out.push_str("(the kit has no offline/keys/fedora.gpg: dnf checks packages against the keys the client already trusts)\n");
            }
        }
        out
    }
}

/// Gives a connection's slot back however its thread ends.
struct Slot<'a>(&'a AtomicUsize);

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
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
/// the kernel send a reset, which can drop the answer before the client reads it.
fn linger(mut s: TcpStream) {
    let _ = s.shutdown(Shutdown::Write);
    let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
    let mut sink = [0u8; 4096];
    for _ in 0..64 {
        if !matches!(s.read(&mut sink), Ok(n) if n > 0) {
            break;
        }
    }
}

/// `--bind ADDR[:PORT]`: one LAN address, never every interface; port 0 (the default) picks
/// a free one.
pub(crate) fn bind_addr(s: &str) -> Result<SocketAddr> {
    let bare = s
        .strip_prefix('[')
        .and_then(|r| r.strip_suffix(']'))
        .unwrap_or(s);
    let addr = s
        .parse::<SocketAddr>()
        .or_else(|_| bare.parse::<IpAddr>().map(|ip| SocketAddr::new(ip, 0)))
        .with_context(|| format!("--bind {s:?}: not ADDR or ADDR:PORT"))?;
    let ip = addr.ip();
    if ip.is_unspecified() {
        bail!("--bind {ip} listens on every interface, the public ones too: name one LAN address");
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

/// One dnf `.repo` section per `repodata/repomd.xml` the tree lists, in path order.
fn repo_sections(base: &str, url: &str, files: &HashMap<String, u64>, key: bool) -> String {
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
        out.push_str("enabled=1\ngpgcheck=1\nrepo_gpgcheck=0\n");
        if key {
            let _ = writeln!(out, "gpgkey={}", url_of(base, &format!("{KEYS}fedora.gpg")));
        }
        out.push_str("skip_if_unavailable=1\n\n");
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
    // First, so a Ctrl-C at any later point (the prompt, pkexec, serving) closes the
    // firewall port this run opened before the process ends.
    #[cfg(target_os = "linux")]
    let pending = {
        let pending = firewall::Pending::default();
        let p = Arc::clone(&pending);
        platform::on_stop(move || {
            firewall::close(&p);
            std::process::exit(0);
        })
        .context("waiting for Ctrl-C")?;
        pending
    };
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
    firewall::open(local, hours, &pending);
    #[cfg(not(target_os = "linux"))]
    let _ = hours;
    let res = srv.serve(&listener);
    #[cfg(target_os = "linux")]
    firewall::close(&pending);
    res.context("accepting connections")
}

#[cfg(test)]
mod tests;
