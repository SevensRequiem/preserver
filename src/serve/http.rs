//! The request head as `preserver serve` reads it: GET or HEAD of one path, at most one byte
//! range, no body. Anything else is refused, and every refusal closes the connection.

use crate::mirror::generation::valid_path;
use std::io::{self, Read};
use std::net::TcpStream;
use std::time::{Duration, Instant};

/// The most a request head may hold, its blank line included.
pub(crate) const HEAD_CAP: usize = 8 << 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Method {
    Get,
    Head,
}

/// The `Range` header as asked for, before the file's length is known.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Range {
    Whole,
    /// `bytes=first-` or `bytes=first-last`, `last` inclusive.
    From(u64, Option<u64>),
    /// `bytes=-n`: the last n bytes.
    Suffix(u64),
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Request {
    pub method: Method,
    /// The decoded path without its leading `/`; `None` when it cannot name a served file.
    pub path: Option<String>,
    pub range: Range,
    pub keep_alive: bool,
}

/// A head that gets an error status and a closed connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reject {
    Bad,
    Method,
    Version,
}

impl Reject {
    pub(crate) fn status(self) -> u16 {
        match self {
            Self::Bad => 400,
            Self::Method => 405,
            Self::Version => 505,
        }
    }
}

fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

fn is_token(s: &[u8]) -> bool {
    !s.is_empty() && s.iter().copied().all(is_tchar)
}

/// Parses a head that ends in its blank line (`\r\n\r\n`), as `read_head` returns it.
pub(crate) fn parse(head: &[u8]) -> Result<Request, Reject> {
    // Keep the last line's `\r`, so every line ends in one.
    let head = head.strip_suffix(b"\n\r\n").ok_or(Reject::Bad)?;
    let mut lines = head.split(|&b| b == b'\n').map(|l| l.strip_suffix(b"\r"));
    let line = lines.next().flatten().ok_or(Reject::Bad)?;
    let parts: Vec<&[u8]> = line.split(|&b| b == b' ').collect();
    let [method, target, version] = parts[..] else {
        return Err(Reject::Bad);
    };
    let http11 = match version {
        b"HTTP/1.1" => true,
        b"HTTP/1.0" => false,
        [b'H', b'T', b'T', b'P', b'/', d, b'.', e] if d.is_ascii_digit() && e.is_ascii_digit() => {
            return Err(Reject::Version);
        }
        _ => return Err(Reject::Bad),
    };
    let method = match method {
        b"GET" => Method::Get,
        b"HEAD" => Method::Head,
        m if is_token(m) => return Err(Reject::Method),
        _ => return Err(Reject::Bad),
    };
    if !target.starts_with(b"/") || !target.iter().all(|b| (0x21..0x7f).contains(b)) {
        return Err(Reject::Bad);
    }
    let mut hosts = 0;
    let mut ranges = Vec::new();
    let mut if_range = false;
    let mut close = !http11;
    for line in lines {
        // A bare `\r` or `\n` inside a line, and obsolete line folding, are both refused.
        let line = line.ok_or(Reject::Bad)?;
        let colon = line.iter().position(|&b| b == b':').ok_or(Reject::Bad)?;
        let (name, value) = (&line[..colon], &line[colon + 1..]);
        if !is_token(name) || value.iter().any(|&b| (b < 0x20 && b != b'\t') || b == 0x7f) {
            return Err(Reject::Bad);
        }
        let value = value.trim_ascii();
        match name.to_ascii_lowercase().as_slice() {
            b"host" => hosts += 1,
            b"range" => ranges.push(value),
            b"if-range" => if_range = true,
            b"connection" => {
                close |= value
                    .split(|&b| b == b',')
                    .any(|t| t.trim_ascii().eq_ignore_ascii_case(b"close"));
            }
            // No request here has a body: one would be read as the next request.
            b"content-length" if value.iter().all(|&b| b == b'0') && !value.is_empty() => {}
            b"content-length" | b"transfer-encoding" => return Err(Reject::Bad),
            _ => {}
        }
    }
    if http11 && hosts != 1 {
        return Err(Reject::Bad);
    }
    // A server that does not evaluate If-Range must ignore Range (RFC 9110 13.1.5).
    let range = match ranges[..] {
        [r] if !if_range => parse_range(r),
        _ => Range::Whole,
    };
    Ok(Request {
        method,
        path: decode_path(target),
        range,
        keep_alive: !close,
    })
}

/// One `bytes=` range. Anything this server does not serve as a range (several ranges, other
/// units, malformed specs) is ignored and the whole file is sent, as RFC 9110 14.2 allows.
pub(crate) fn parse_range(v: &[u8]) -> Range {
    let Some(spec) = v
        .get(..6)
        .filter(|u| u.eq_ignore_ascii_case(b"bytes="))
        .and_then(|_| std::str::from_utf8(&v[6..]).ok())
    else {
        return Range::Whole;
    };
    let num = |s: &str| {
        (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
            .then(|| s.parse::<u64>().ok())
            .flatten()
    };
    let Some((a, b)) = spec.trim_matches([' ', '\t']).split_once('-') else {
        return Range::Whole;
    };
    match (a, b) {
        ("", n) => num(n).map_or(Range::Whole, Range::Suffix),
        (a, "") => num(a).map_or(Range::Whole, |a| Range::From(a, None)),
        (a, b) => match (num(a), num(b)) {
            (Some(a), Some(b)) if a <= b => Range::From(a, Some(b)),
            _ => Range::Whole,
        },
    }
}

/// The inclusive byte span to send of a file `len` bytes long: `Ok(None)` for the whole file,
/// `Err(())` when the range cannot be satisfied (416).
pub(crate) fn span(range: Range, len: u64) -> Result<Option<(u64, u64)>, ()> {
    match range {
        Range::Whole => Ok(None),
        Range::From(first, _) if first >= len => Err(()),
        Range::From(first, last) => Ok(Some((first, last.map_or(len - 1, |l| l.min(len - 1))))),
        Range::Suffix(0) => Err(()),
        Range::Suffix(_) if len == 0 => Err(()),
        Range::Suffix(n) => Ok(Some((len.saturating_sub(n), len - 1))),
    }
}

/// The request target as a path relative to the served root, or `None` when it is not one a
/// file could be served under: bad percent-encoding, not UTF-8, empty, `.` or `..` components,
/// hidden names, backslashes, control characters. A query is ignored.
pub(crate) fn decode_path(target: &[u8]) -> Option<String> {
    let path = target.split(|&b| b == b'?').next()?.strip_prefix(b"/")?;
    let mut out = Vec::with_capacity(path.len());
    let mut it = path.iter();
    while let Some(&b) = it.next() {
        if b != b'%' {
            out.push(b);
            continue;
        }
        let hex = |c: Option<&u8>| char::from(*c?).to_digit(16);
        let (hi, lo) = (hex(it.next())?, hex(it.next())?);
        out.push(u8::try_from(hi * 16 + lo).ok()?);
    }
    String::from_utf8(out).ok().filter(|p| valid_path(p))
}

/// How a wait for a head ended.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Got {
    /// The head is `buf[..len]`; `extra` means bytes came after it (a pipelined request).
    Head {
        len: usize,
        extra: bool,
    },
    /// The peer closed, or went quiet past a timeout.
    Gone,
    TooLarge,
}

/// Reads one head into `buf`: the first byte may take `first`, the rest of the head must
/// follow within `rest` of it.
pub(crate) fn read_head(
    s: &mut TcpStream,
    buf: &mut [u8; HEAD_CAP],
    first: Duration,
    rest: Duration,
) -> io::Result<Got> {
    let mut n = 0;
    let mut deadline: Option<Instant> = None;
    s.set_read_timeout(Some(first))?;
    loop {
        if let Some(d) = deadline {
            match d.checked_duration_since(Instant::now()) {
                Some(left) if !left.is_zero() => s.set_read_timeout(Some(left))?,
                _ => return Ok(Got::Gone),
            }
        }
        let got = match s.read(&mut buf[n..]) {
            Ok(0) => return Ok(Got::Gone),
            Ok(k) => k,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                return Ok(Got::Gone);
            }
            Err(e) => return Err(e),
        };
        deadline.get_or_insert_with(|| Instant::now() + rest);
        let from = n.saturating_sub(3);
        n += got;
        if let Some(i) = buf[from..n].windows(4).position(|w| w == b"\r\n\r\n") {
            let len = from + i + 4;
            return Ok(Got::Head {
                len,
                extra: len < n,
            });
        }
        if n == HEAD_CAP {
            return Ok(Got::TooLarge);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn req(head: &str) -> Result<Request, Reject> {
        parse(head.as_bytes())
    }

    fn get(target: &str, extra: &str) -> Result<Request, Reject> {
        req(&format!("GET {target} HTTP/1.1\r\nHost: h\r\n{extra}\r\n"))
    }

    #[test]
    fn plain_get_and_head() {
        let r = get("/public/s/x/a.rpm", "").unwrap();
        assert_eq!(
            r,
            Request {
                method: Method::Get,
                path: Some("public/s/x/a.rpm".into()),
                range: Range::Whole,
                keep_alive: true,
            }
        );
        let r = req("HEAD /a HTTP/1.0\r\n\r\n").unwrap();
        assert_eq!((r.method, r.keep_alive), (Method::Head, false));
        let r = get("/a", "Connection: keep-alive, Close\r\n").unwrap();
        assert!(!r.keep_alive);
        let r = get("/a?x=1", "Content-Length: 0\r\n").unwrap();
        assert_eq!(r.path.as_deref(), Some("a"));
    }

    #[test]
    fn refusals() {
        for (head, want) in [
            ("POST /a HTTP/1.1\r\nHost: h\r\n\r\n", Reject::Method),
            ("OPTIONS * HTTP/1.1\r\nHost: h\r\n\r\n", Reject::Method),
            ("get /a HTTP/1.1\r\nHost: h\r\n\r\n", Reject::Method),
            ("GET /a HTTP/2.0\r\nHost: h\r\n\r\n", Reject::Version),
            ("GET /a HTTP/1.1\r\n\r\n", Reject::Bad),
            ("GET /a HTTP/1.1\r\nHost: h\r\nHost: i\r\n\r\n", Reject::Bad),
            (
                "GET /a HTTP/1.1\r\nHost: h\r\nContent-Length: 3\r\n\r\n",
                Reject::Bad,
            ),
            (
                "GET /a HTTP/1.1\r\nHost: h\r\nContent-Length: \r\n\r\n",
                Reject::Bad,
            ),
            (
                "GET /a HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n",
                Reject::Bad,
            ),
            (
                "GET /a HTTP/1.1\r\nHost: h\r\n x: folded\r\n\r\n",
                Reject::Bad,
            ),
            ("GET /a HTTP/1.1\r\nHost : h\r\n\r\n", Reject::Bad),
            ("GET /a HTTP/1.1\nHost: h\r\n\r\n", Reject::Bad),
            ("GET /a HTTP/1.1\r\nHost: h\rx\r\n\r\n", Reject::Bad),
            ("GET /a HTTP/1.1\r\nHost: h\0\r\n\r\n", Reject::Bad),
            ("GET  /a HTTP/1.1\r\nHost: h\r\n\r\n", Reject::Bad),
            ("GET /a HTTP/1.1 \r\nHost: h\r\n\r\n", Reject::Bad),
            ("GET http://h/a HTTP/1.1\r\nHost: h\r\n\r\n", Reject::Bad),
            ("GET /a\x01b HTTP/1.1\r\nHost: h\r\n\r\n", Reject::Bad),
            ("GET /a HTTP/1.1\r\nHost: h\r\n", Reject::Bad),
            ("\r\n\r\n", Reject::Bad),
            ("", Reject::Bad),
            ("GET /a ICY/1.1\r\n\r\n", Reject::Bad),
        ] {
            assert_eq!(req(head), Err(want), "{head:?}");
        }
    }

    #[test]
    fn paths_that_name_no_served_file() {
        for t in [
            "/",
            "//a",
            "/a//b",
            "/a/",
            "/../etc/passwd",
            "/a/../../b",
            "/%2e%2e/a",
            "/%2E%2E%2Fa",
            "/a/%2e/b",
            "/.preserver/live.tsv",
            "/public/s/x/.preserver/live.tsv",
            "/public/s/x/.staging/a",
            "/a/%2epart",
            "/a%5cb",
            "/a\\b",
            "/a%00b",
            "/a%0ab",
            "/a%",
            "/a%4",
            "/a%zz",
            "/%ff%fe",
            "/a%2F",
            "/%2Fetc/passwd",
        ] {
            let r = get(t, "");
            assert!(
                matches!(r, Ok(Request { path: None, .. }) | Err(Reject::Bad)),
                "{t:?}: {r:?}"
            );
        }
        assert_eq!(decode_path(b"/a%20b/c%2Bd+e").as_deref(), Some("a b/c+d+e"));
        assert_eq!(decode_path(b"/a%2Fb").as_deref(), Some("a/b"));
    }

    #[test]
    fn ranges() {
        for (v, want) in [
            ("bytes=0-9", Range::From(0, Some(9))),
            ("Bytes=5-", Range::From(5, None)),
            ("bytes=-3", Range::Suffix(3)),
            ("bytes= 1-2 ", Range::From(1, Some(2))),
            ("bytes=9-0", Range::Whole),
            ("bytes=0-1,4-5", Range::Whole),
            ("bytes=-", Range::Whole),
            ("bytes=a-b", Range::Whole),
            ("bytes=+1-2", Range::Whole),
            ("bytes=1-2-3", Range::Whole),
            ("bytes=99999999999999999999-", Range::Whole),
            ("items=0-1", Range::Whole),
            ("bytes", Range::Whole),
            ("", Range::Whole),
        ] {
            assert_eq!(parse_range(v.as_bytes()), want, "{v:?}");
        }
        let r = get("/a", "Range: bytes=1-2\r\n").unwrap();
        assert_eq!(r.range, Range::From(1, Some(2)));
        let r = get("/a", "Range: bytes=1-2\r\nRange: bytes=3-4\r\n").unwrap();
        assert_eq!(r.range, Range::Whole);
        let r = get("/a", "Range: bytes=1-2\r\nIf-Range: \"x\"\r\n").unwrap();
        assert_eq!(r.range, Range::Whole);
    }

    #[test]
    fn spans() {
        assert_eq!(span(Range::Whole, 0), Ok(None));
        assert_eq!(span(Range::From(0, Some(9)), 5), Ok(Some((0, 4))));
        assert_eq!(span(Range::From(4, None), 5), Ok(Some((4, 4))));
        assert_eq!(span(Range::From(5, None), 5), Err(()));
        assert_eq!(span(Range::From(0, None), 0), Err(()));
        assert_eq!(span(Range::Suffix(2), 5), Ok(Some((3, 4))));
        assert_eq!(span(Range::Suffix(9), 5), Ok(Some((0, 4))));
        assert_eq!(span(Range::Suffix(0), 5), Err(()));
        assert_eq!(span(Range::Suffix(1), 0), Err(()));
        assert_eq!(
            span(Range::From(u64::MAX - 1, Some(u64::MAX)), u64::MAX),
            Ok(Some((u64::MAX - 1, u64::MAX - 1)))
        );
    }

    proptest! {
        #[test]
        fn garbage_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..2048)) {
            let _ = parse(&bytes);
            let _ = parse_range(&bytes);
            let _ = decode_path(&bytes);
        }

        #[test]
        fn mutated_heads_never_panic(
            head in "(GET|HEAD|PUT) /[a-z%./\\\\0-9]{0,40} HTTP/1\\.[01]\r\n(Host: h\r\n)?(Range: [ -~]{0,30}\r\n)?\r\n",
            flip in any::<proptest::sample::Index>(),
            byte in any::<u8>(),
        ) {
            let mut b = head.into_bytes();
            let i = flip.index(b.len());
            b[i] = byte;
            if let Ok(Request { path: Some(p), .. }) = parse(&b) {
                prop_assert!(valid_path(&p));
            }
        }

        #[test]
        fn decoded_paths_are_always_valid(target in "/[ -~]{0,64}") {
            if let Some(p) = decode_path(target.as_bytes()) {
                prop_assert!(valid_path(&p));
                prop_assert!(!p.split('/').any(|c| c.is_empty() || c.starts_with('.')));
            }
        }

        #[test]
        fn spans_stay_inside_the_file(a in any::<u64>(), b in any::<u64>(), len in 0u64..1 << 40) {
            for r in [Range::From(a, Some(a.max(b))), Range::From(a, None), Range::Suffix(b)] {
                if let Ok(Some((first, last))) = span(r, len) {
                    prop_assert!(first <= last && last < len);
                }
            }
        }
    }
}
