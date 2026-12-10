//! Links out of an untrusted HTML page, by hand: a few attributes do not need an HTML crate.
//! Nothing here fetches or resolves; the caller joins, confines and checks every URL.

use anyhow::{Result, bail};

/// Visible text kept per link, in bytes.
const CONTEXT: usize = 512;
/// The longest character reference name `decode` reads, `#x10FFFF` and the like.
const ENTITY: usize = 10;
/// The longest href kept, in bytes, the cap `valid_path` puts on a name: no file the catalog
/// fetches has a longer URL, and one that long only grows every error and log that names it.
const HREF: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Link {
    /// The attribute value, entities decoded, surrounding whitespace and the fragment dropped.
    pub href: String,
    /// `<a href>`; otherwise an `<img src>` or `<link href>` a page needs to display.
    pub anchor: bool,
    /// An anchor's visible text up to the next anchor or the end of its table row (`</tr>` or the
    /// next `<tr>`): the link's own text plus the cells after it. Tags stripped, entities
    /// decoded, whitespace collapsed.
    pub text: String,
}

/// Every link in `body`, in page order. More than `max` fails rather than truncating, since a
/// page that size is not the index the catalog describes. Comments and the insides of
/// `<script>` and `<style>` are skipped; a value that is empty, a bare fragment, longer than
/// `HREF`, or holds a backslash or a control character (which browsers would rewrite) is
/// dropped.
pub(super) fn links(body: &str, max: usize) -> Result<Vec<Link>> {
    let b = body.as_bytes();
    let mut out: Vec<Link> = Vec::new();
    let mut open: Option<usize> = None;
    let mut i = 0;
    while i < b.len() {
        let Some(lt) = memchr(b'<', &b[i..]).map(|n| i + n) else {
            add_text(&mut out, open, &body[i..]);
            break;
        };
        add_text(&mut out, open, &body[i..lt]);
        if b[lt..].starts_with(b"<!--") {
            i = find(b, lt + 4, b"-->").map_or(b.len(), |n| n + 3);
            continue;
        }
        let Some((name, close, attrs, end)) = tag(body, lt) else {
            // A `<` that opens no tag is text.
            add_text(&mut out, open, "<");
            i = lt + 1;
            continue;
        };
        i = end;
        // A row ends at `</tr>` or, in hand-written HTML that leaves it out, at the next `<tr>`.
        if let Some(o) = open
            && ((name == "a" && !close) || name == "tr")
        {
            out[o].text = collapse(&out[o].text);
            open = None;
        } else if open.is_some() {
            add_text(&mut out, open, " ");
        }
        if close {
            continue;
        }
        if name == "script" || name == "style" {
            let mut endtag = Vec::from(b"</".as_slice());
            endtag.extend_from_slice(name.as_bytes());
            i = find_ci(b, i, &endtag).unwrap_or(b.len());
            continue;
        }
        let (attr, anchor) = match name.as_str() {
            "a" => ("href", true),
            "link" => ("href", false),
            "img" => ("src", false),
            _ => continue,
        };
        let Some(href) = attribute(attrs, attr).and_then(|v| clean(&v)) else {
            continue;
        };
        if out.len() >= max {
            bail!("more than {max} links on the page");
        }
        out.push(Link {
            href,
            anchor,
            text: String::new(),
        });
        if anchor {
            open = Some(out.len() - 1);
        }
    }
    if let Some(o) = open {
        out[o].text = collapse(&out[o].text);
    }
    Ok(out)
}

fn memchr(c: u8, b: &[u8]) -> Option<usize> {
    b.iter().position(|x| *x == c)
}

fn find(b: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
    b.get(from..)?
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|n| from + n)
}

fn find_ci(b: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
    b.get(from..)?
        .windows(needle.len())
        .position(|w| w.eq_ignore_ascii_case(needle))
        .map(|n| from + n)
}

fn add_text(out: &mut [Link], open: Option<usize>, s: &str) {
    let Some(link) = open.and_then(|o| out.get_mut(o)) else {
        return;
    };
    let room = CONTEXT.saturating_sub(link.text.len());
    if room == 0 {
        return;
    }
    // A reference of at most `ENTITY + 2` bytes stands for at least one byte, so this prefix
    // fills `room` whatever it holds, and a long text run is not decoded whole.
    let mut end = s.len().min((room + 1).saturating_mul(ENTITY + 2));
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    let decoded = decode(&s[..end]);
    let mut cut = decoded.len().min(room);
    while !decoded.is_char_boundary(cut) {
        cut -= 1;
    }
    link.text.push_str(&decoded[..cut]);
}

fn collapse(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The tag at `lt`: lower-cased name, whether it closes, its attribute text, and the index
/// after its `>`. `None` when `<` does not start a tag; an unterminated tag ends the page.
fn tag(body: &str, lt: usize) -> Option<(String, bool, &str, usize)> {
    let b = body.as_bytes();
    let close = b.get(lt + 1) == Some(&b'/');
    let start = lt + 1 + usize::from(close);
    let mut name_end = start;
    while name_end < b.len() && b[name_end].is_ascii_alphanumeric() {
        name_end += 1;
    }
    if name_end == start || !b[start].is_ascii_alphabetic() {
        return None;
    }
    let name = body[start..name_end].to_ascii_lowercase();
    // Read as `attribute` reads it: only a quote right after `=` (whitespace allowed between)
    // opens a value. Elsewhere, as in `<a title=it's href=x>`, or inside an unquoted value, as
    // in `title=a="b` or `title=="b`, a quote is an ordinary character, and so is an `=`.
    let mut at = At::Name;
    for (pos, &byte) in b.iter().enumerate().skip(name_end) {
        at = match at {
            At::Quoted(q) if byte == q => At::Name,
            At::Name | At::Eq | At::Unquoted if byte == b'>' => {
                return Some((name, close, &body[name_end..pos], pos + 1));
            }
            At::Name if byte == b'=' => At::Eq,
            At::Eq if byte == b'"' || byte == b'\'' => At::Quoted(byte),
            At::Eq if !byte.is_ascii_whitespace() => At::Unquoted,
            At::Unquoted if byte.is_ascii_whitespace() => At::Name,
            At::Name | At::Eq | At::Unquoted | At::Quoted(_) => at,
        };
    }
    Some((name, close, &body[name_end..], b.len()))
}

/// Where `tag` is among the attributes.
#[derive(Clone, Copy)]
enum At {
    /// Between values: names, whitespace, a valueless attribute.
    Name,
    /// After `=`, before the value's first character.
    Eq,
    Unquoted,
    Quoted(u8),
}

/// The value of attribute `want` (lower case), quoted with either quote or unquoted.
fn attribute(attrs: &str, want: &str) -> Option<String> {
    let b = attrs.as_bytes();
    let mut i = 0;
    while i < b.len() {
        while i < b.len() && (b[i].is_ascii_whitespace() || b[i] == b'/') {
            i += 1;
        }
        let start = i;
        while i < b.len() && !b[i].is_ascii_whitespace() && !b"=/>".contains(&b[i]) {
            i += 1;
        }
        let name = &attrs[start..i];
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        if b.get(i) != Some(&b'=') {
            if i == start {
                i += 1;
            }
            continue;
        }
        i += 1;
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        let value = if let Some(q @ (b'"' | b'\'')) = b.get(i) {
            let end = memchr(*q, &b[i + 1..]).map_or(b.len(), |n| i + 1 + n);
            let v = &attrs[i + 1..end];
            i = end + 1;
            v
        } else {
            let s = i;
            while i < b.len() && !b[i].is_ascii_whitespace() {
                i += 1;
            }
            &attrs[s..i]
        };
        if name.eq_ignore_ascii_case(want) {
            return Some(decode(value));
        }
    }
    None
}

fn clean(v: &str) -> Option<String> {
    let v = v.trim_matches(|c: char| c.is_ascii_whitespace());
    let v = v.split('#').next().unwrap_or_default();
    (!v.is_empty() && v.len() <= HREF && !v.contains('\\') && !v.chars().any(char::is_control))
        .then(|| v.to_string())
}

/// The character references a link or its text plausibly uses; anything else stays as written.
fn decode(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        rest = &rest[amp..];
        // Only the next 11 bytes: searching the whole rest for every `&` is quadratic, and a
        // hostile page of `&` alone would hold the resolver for hours.
        let entity = rest.as_bytes()[1..]
            .iter()
            .take(ENTITY + 1)
            .position(|b| *b == b';')
            .map(|n| &rest[1..=n]);
        let ch = entity.and_then(|e| match e {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            "nbsp" => Some(' '),
            "ndash" => Some('\u{2013}'),
            "mdash" => Some('\u{2014}'),
            _ => {
                let n = e.strip_prefix('#')?;
                let code = match n.strip_prefix(['x', 'X']) {
                    Some(h) => u32::from_str_radix(h, 16).ok()?,
                    None => n.parse().ok()?,
                };
                char::from_u32(code).filter(|c| *c != '\0')
            }
        });
        if let (Some(c), Some(e)) = (ch, entity) {
            out.push(c);
            rest = &rest[e.len() + 2..];
        } else {
            out.push('&');
            rest = &rest[1..];
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hrefs(body: &str) -> Vec<String> {
        links(body, 1000)
            .unwrap()
            .into_iter()
            .map(|l| l.href)
            .collect()
    }

    #[test]
    fn attribute_forms() {
        let page = r##"<A HREF="a.pdf">a</A> <a class=x href='b.pdf'>b</a> <a href=c.pdf>c</a>
            <a  href = "d.pdf" >d</a> <a title="href=no" href="e.pdf">e</a>
            <a data-href="no.pdf">n</a> <a href="f.pdf#sec">f</a> <a href="#top">t</a>
            <a href="g.pdf?x=1&amp;y=2">g</a> <a href="  h.pdf  ">h</a> <a href>empty</a>
            <img src="i.png"> <link rel=stylesheet href="s.css"> <a href="">e</a>"##;
        assert_eq!(
            hrefs(page),
            [
                "a.pdf",
                "b.pdf",
                "c.pdf",
                "d.pdf",
                "e.pdf",
                "f.pdf",
                "g.pdf?x=1&y=2",
                "h.pdf",
                "i.png",
                "s.css"
            ]
        );
        let l = links(page, 100).unwrap();
        assert!(l[0].anchor && !l[8].anchor && !l[9].anchor);
    }

    #[test]
    fn a_quote_outside_a_value_is_text() {
        let page = r#"<a title=it's href="a.pdf">a</a> <img alt=x' src=b.png>
            <a data-o'k href=c.pdf>c</a> <a href = 'd.pdf'>d</a> <a href="e.pdf">e</a>"#;
        assert_eq!(hrefs(page), ["a.pdf", "b.png", "c.pdf", "d.pdf", "e.pdf"]);
        // Inside an unquoted value a quote is text, however many `=` came before it; reading
        // it as an opening quote would hide the rest of the page.
        let page = r#"<a title=x=" href=a.pdf>a</a> <a title==" href=b.pdf>b</a>
            <a title=y='z href=c.pdf>c</a> <a href=d.pdf>d</a>"#;
        assert_eq!(hrefs(page), ["a.pdf", "b.pdf", "c.pdf", "d.pdf"]);
    }

    #[test]
    fn hostile_runs_of_ampersands_stay_linear() {
        // Quadratic work over a page of this size took hours; linear work takes well under a
        // second even unoptimized, so the bound below only trips on the quadratic kind.
        let amps = "&".repeat(8 << 20);
        let started = std::time::Instant::now();
        let l = links(&format!("<a href=x>{amps}"), 1).unwrap();
        assert_eq!(l[0].text.len(), CONTEXT);
        // Decoded in full, then dropped for its length.
        let l = links(&format!("<a href=\"{amps}\">x</a>"), 1).unwrap();
        assert!(l.is_empty(), "{:?}", l.first().map(|l| l.href.len()));
        let at = &amps[..HREF];
        let l = links(&format!("<a href=\"{at}\">x</a>"), 1).unwrap();
        assert_eq!(l[0].href.len(), HREF);
        assert_eq!(decode(&amps).len(), amps.len());
        assert!(
            started.elapsed() < std::time::Duration::from_secs(30),
            "{:?}",
            started.elapsed()
        );
        // The prefix `add_text` decodes still fills the room with references that shrink.
        let refs = "&#x00000041;".repeat(CONTEXT * 2);
        let l = links(&format!("<a href=x>{refs}"), 1).unwrap();
        assert_eq!(l[0].text, "A".repeat(CONTEXT));
    }

    #[test]
    fn skips_comments_scripts_and_rewritten_values() {
        let page = r#"<!-- <a href="c.pdf">x</a> --> <script>var s = '<a href="s.pdf">';</script>
            <style>a[href="y.pdf"]{}</style><SCRIPT type="x">"<a href='t.pdf'>"</SCRIPT>
            <a href="\\evil.example/x">b</a> <a href="a&#10;b">nl</a> <a href="ok.pdf">ok</a>"#;
        assert_eq!(hrefs(page), ["ok.pdf"]);
    }

    #[test]
    fn an_href_past_the_cap_is_dropped() {
        let at = format!("{}.pdf", "a".repeat(HREF - 4));
        let over = format!("{}.pdf", "b".repeat(HREF - 3));
        let page = format!(r#"<a href="{over}">x</a> <a href="{at}">y</a>"#);
        assert_eq!(hrefs(&page), [at]);
    }

    #[test]
    fn context_runs_to_the_next_anchor_or_row_end() {
        let page = "<table><tr><td><a href=\"n5008.pdf\">N5008</a></td><td>Working Draft, \
            Programming Languages &mdash; C++</td><td>Thomas</td></tr>\n<tr><td>no link</td></tr>\
            <tr><td><a href=n5009.pdf>N5009</a><td>Editors&#39; Report<a name=x></a>after</table>";
        let l = links(page, 10).unwrap();
        assert_eq!(
            l[0].text,
            "N5008 Working Draft, Programming Languages \u{2014} C++ Thomas"
        );
        assert_eq!(l[1].text, "N5009 Editors' Report");
        // Rows left without `</tr>`: the next `<tr>` ends the context.
        let page = "<table><tr><td><a href=n1.pdf>N1</a><td>Editors' Report\
            <tr><td>N2<td>Working Draft (no link)<tr><td><a href=n3.pdf>N3</a><td>Draft</table>";
        let l = links(page, 10).unwrap();
        assert_eq!(
            (l[0].text.as_str(), l[1].text.as_str()),
            ("N1 Editors' Report", "N3 Draft")
        );
        let long = format!("<a href=x>{}</a>", "\u{e9}".repeat(CONTEXT));
        let l = links(&long, 1).unwrap();
        assert!(l[0].text.len() <= CONTEXT && l[0].text.starts_with('\u{e9}'));
    }

    #[test]
    fn entities() {
        assert_eq!(
            decode("a&amp;b&lt;&#x41;&#66;&bogus;&#0;&"),
            "a&b<AB&bogus;&#0;&"
        );
        assert_eq!(decode("&#xD800;&#99999999999;"), "&#xD800;&#99999999999;");
        assert_eq!(decode("&amp"), "&amp");
    }

    #[test]
    fn caps_the_link_count() {
        let page = "<a href=x>x</a>".repeat(11);
        assert_eq!(links(&page, 11).unwrap().len(), 11);
        let err = links(&page, 10).unwrap_err();
        assert!(err.to_string().contains("more than 10"), "{err}");
    }

    #[test]
    fn malformed_input_never_panics() {
        for page in [
            "<",
            "<a",
            "<a href",
            "<a href=",
            "<a href=\"",
            "<a href='x",
            "<!--",
            "<script>",
            "</",
            "<1a href=x>",
            "< a href=x>",
            "<a href=x",
            "&",
            "&#",
            "&#x;",
            "<a href=\"\u{e9}\u{1F600}\">\u{e9}</a",
            "<<<<a href=a>>>>",
            "<a/href=x>",
            "<a href=x/>",
        ] {
            let _ = links(page, 100).unwrap();
        }
        // A cheap deterministic generator: every prefix of a hostile page, and shuffled bytes.
        let base =
            r#"<a href="x.pdf">t</a><!--c--><img src=y><script>z</script><a href='q#f'>&amp;"#;
        for end in 0..=base.len() {
            if base.is_char_boundary(end) {
                let _ = links(&base[..end], 100).unwrap();
            }
        }
        let mut state: u32 = 0x9e37_79b9;
        let alphabet = b"<>/=\"' ahrefsciptm-!&#;x\n";
        for _ in 0..2000 {
            let page: String = (0..64)
                .map(|_| {
                    state ^= state << 13;
                    state ^= state >> 17;
                    state ^= state << 5;
                    char::from(alphabet[state as usize % alphabet.len()])
                })
                .collect();
            let _ = links(&page, 1000);
        }
        let huge = "<a href=x>".repeat(100_000);
        assert!(links(&huge, 50_000).is_err());
        let one = format!("<a href=\"{}\">", "y".repeat(1 << 20));
        assert!(links(&one, 1).unwrap().is_empty(), "past the href cap");
    }
}
