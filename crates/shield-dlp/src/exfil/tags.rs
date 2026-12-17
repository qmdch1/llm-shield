//! HTML tags that are not closed within the text held for them.
//!
//! A tag that closes in time is judged as a whole ([`TagFinder`]). One that
//! does not is read attribute by attribute, the way a browser does, with a
//! state that is carried over the text released: where in the tag the text
//! is ([`At`]). Each attribute that loads a URL (or runs a script) is held
//! from its name on until its value is complete, at most [`HOLD`] bytes;
//! everything else in the tag is not waited for. Of a longer value the
//! first part is judged.
//!
//! Which `<` a renderer takes for the start of a tag is not known here, so
//! each one is followed. Two of them that are at the same point of a tag
//! read the rest alike and go on as one, so there are never more than a
//! few.

use std::collections::VecDeque;
use std::ops::Range;

use super::{floor_boundary, tag_cap, Cover, CLICK_TAGS, HOLD};
use crate::util::{char_ref_at, partial_escape, QuoteMarkers, TagFinder};

/// Longest attribute name that can matter.
const NAME_CHARS: usize = 40;
/// Longest tag name.
const TAG_NAME_CHARS: usize = 64;

/// The check that reads the tags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Want {
    /// URLs that are loaded or clicked.
    Links,
    /// Event handlers, and attributes that can hold a script URL.
    Scripts,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    /// An attribute with a URL.
    Url,
    /// One URL of a `srcset`.
    SrcSet,
    /// The `url=` in the `content` of a `meta` tag.
    Refresh,
    SrcDoc,
    /// A CSS `url(` in an attribute.
    Css,
    /// `<https://…>`.
    Autolink,
    /// An `on…` attribute.
    Handler,
}

/// A part of a tag that is judged on its own.
#[derive(Debug)]
pub(crate) struct Part {
    pub kind: Kind,
    /// Where it starts: the attribute name, or the URL in a value.
    pub start: usize,
    /// The end of what makes it one: the attribute name, `url(`, `url=`, the
    /// first character of any other.
    pub head: usize,
    /// The value as written.
    pub value: Range<usize>,
    pub end: usize,
    /// The value is longer than what is held: `value` is its first part.
    pub cut: bool,
    /// The decoded value (CSS).
    pub text: Option<String>,
    /// The tag, in lower case.
    pub tag: String,
    /// The tag is one that loads its URL on a click.
    pub click: bool,
}

pub(crate) enum Next {
    Part(Part),
    /// Text after the buffer decides on what starts here.
    Open(usize),
    /// The limit is reached.
    Done,
}

/// What a value is read for while the text goes by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Inside {
    Text,
    /// `fresh`: before the URL of a candidate.
    SrcSet {
        fresh: bool,
    },
    Refresh,
}

impl Inside {
    fn step(self, c: u8) -> Self {
        match self {
            Self::SrcSet { .. } if c == b',' => Self::SrcSet { fresh: true },
            Self::SrcSet { .. } if !is_space(c) => Self::SrcSet { fresh: false },
            _ => self,
        }
    }
}

/// A point of a tag, after its name.
#[derive(Debug, Clone, PartialEq, Eq)]
enum At {
    Between,
    /// In an attribute name (so far, in lower case), or after it.
    Name(String),
    AfterName(String),
    /// After the `=`.
    BeforeValue(Inside),
    /// In a value, in these quotes.
    Value(Option<u8>, Inside),
}

/// A tag being read.
#[derive(Debug, Clone)]
struct Reading {
    tag: String,
    click: bool,
    meta: bool,
    at: At,
}

/// Whitespace inside a tag.
fn is_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | b'\r' | 0x0c)
}

impl Reading {
    fn new(name: &str) -> Self {
        let tag = name.to_ascii_lowercase();
        Self {
            click: CLICK_TAGS.contains(&tag.as_str()),
            meta: tag == "meta",
            tag,
            at: At::Between,
        }
    }

    fn inside(&self, name: &str, want: Want) -> Inside {
        match name {
            "srcset" if want == Want::Links => Inside::SrcSet { fresh: true },
            "content" if want == Want::Links && self.meta => Inside::Refresh,
            _ => Inside::Text,
        }
    }

    /// Reads one byte (a quote marker as a space); false when it closes the
    /// tag.
    fn step(&mut self, c: u8, want: Want) -> bool {
        let space = is_space(c);
        if let At::Value(q, inside) = &mut self.at {
            match q {
                Some(q) if c == *q => self.at = At::Between,
                None if space => self.at = At::Between,
                None if c == b'>' => return false,
                _ => *inside = inside.step(c),
            }
            return true;
        }
        if c == b'>' {
            return false;
        }
        let at = std::mem::replace(&mut self.at, At::Between);
        self.at = match at {
            At::BeforeValue(_) if space => at,
            At::BeforeValue(x) if matches!(c, b'"' | b'\'') => At::Value(Some(c), x),
            At::BeforeValue(x) => At::Value(None, x.step(c)),
            At::AfterName(_) if space => at,
            At::Name(name) if space => At::AfterName(name),
            At::Name(name) | At::AfterName(name) if c == b'=' => {
                At::BeforeValue(self.inside(&name, want))
            }
            _ if space || c == b'/' => At::Between,
            At::Name(mut name) => {
                if name.len() <= NAME_CHARS {
                    name.push(c.to_ascii_lowercase() as char);
                }
                At::Name(name)
            }
            _ => At::Name((c.to_ascii_lowercase() as char).into()),
        };
        true
    }
}

/// Adds `r`, or merges it with the one that is at the same point.
fn add(readings: &mut Vec<Reading>, r: Reading) {
    match readings.iter_mut().find(|o| o.at == r.at) {
        Some(o) => {
            o.click &= r.click;
            o.meta |= r.meta;
        }
        None => readings.push(r),
    }
}

/// Reads one byte in all `readings`.
fn step(readings: &mut Vec<Reading>, c: u8, want: Want) {
    readings.retain_mut(|r| r.step(c, want));
    if readings.len() > 1 {
        for r in std::mem::take(readings) {
            add(readings, r);
        }
    }
}

/// A `<` whose tag is read, the end of its name, and the state there.
type Start = (usize, usize, Reading);

/// The tags that are open where the text released ends.
pub(crate) struct OpenTags {
    want: Want,
    readings: Vec<Reading>,
    /// A tag whose name is not released yet, with the offset of its end.
    named: Option<(usize, Reading)>,
    /// Text up to here is part of a CSS URL that is decided.
    busy: usize,
    // What the last scan found, from the first byte not released.
    starts: Vec<Start>,
    markers: Vec<usize>,
    urls: Vec<(usize, usize)>,
}

impl OpenTags {
    pub fn new(want: Want) -> Self {
        Self {
            want,
            readings: Vec::new(),
            named: None,
            busy: 0,
            starts: Vec::new(),
            markers: Vec::new(),
            urls: Vec::new(),
        }
    }

    /// Takes over what `reader` found, for [`OpenTags::released`].
    pub fn scanned(&mut self, reader: TagReader, from: usize) {
        let starts = reader.starts.into_iter();
        self.starts = starts.map(|(s, e, r)| (s - from, e - from, r)).collect();
        self.markers = reader.markers.iter().map(|i| i - from).collect();
        let urls = reader.urls.into_iter();
        self.urls = urls.map(|(s, e)| (s - from, e - from)).collect();
    }

    /// To be called with the text released after each scan.
    pub fn released(&mut self, text: &str) {
        let b = text.as_bytes();
        let mut starts = std::mem::take(&mut self.starts).into_iter().peekable();
        let mut marker = self.markers.iter().peekable();
        let mut i = 0;
        while i < b.len() {
            if let Some((_, r)) = self.named.take_if(|n| n.0 == i) {
                add(&mut self.readings, r);
            }
            if let Some((_, e, r)) = starts.next_if(|s| s.0 == i) {
                self.named = Some((e, r));
            }
            if self.readings.is_empty() {
                let named = self.named.as_ref().map(|n| n.0);
                let next = named.or(starts.peek().map(|s| s.0));
                i = next.unwrap_or(b.len()).max(i + 1);
                continue;
            }
            while marker.next_if(|&&m| m < i).is_some() {}
            let c = match marker.peek() {
                Some(&&m) if m == i => b' ',
                _ => b[i],
            };
            step(&mut self.readings, c, self.want);
            i += 1;
        }
        let n = b.len();
        if let Some(named) = &mut self.named {
            named.0 -= n;
        }
        let urls = self.urls.iter().filter(|u| u.0 < n);
        let busy = urls.map(|u| u.1).max().unwrap_or(0);
        self.busy = self.busy.max(busy).saturating_sub(n);
    }
}

/// The next byte that satisfies a condition, for growing positions.
struct Cursor {
    is: fn(u8) -> bool,
    from: usize,
    at: usize,
}

impl Cursor {
    fn new(is: fn(u8) -> bool) -> Self {
        Self { is, from: 1, at: 0 }
    }

    /// The first one at or after `p`; the length of `b` when there is none.
    fn next(&mut self, b: &[u8], p: usize) -> usize {
        if p < self.from || p > self.at {
            let k = b[p.min(b.len())..].iter().position(|&c| (self.is)(c));
            (self.from, self.at) = (p, k.map_or(b.len(), |k| p + k));
        }
        self.at
    }
}

/// How long unclosed tags are waited for ([`tag_cap`]), for growing
/// positions.
pub(super) struct TagCaps(Cursor);

impl TagCaps {
    pub fn new() -> Self {
        Self(Cursor::new(|c| c == b'='))
    }

    pub fn at(&mut self, b: &[u8], s: usize) -> usize {
        let eq = self.0.next(b, s);
        tag_cap(b, s, (eq < b.len()).then_some(eq))
    }
}

/// Finds the tags of [`OpenTags`] and their parts in one scan.
pub(crate) struct TagReader<'a> {
    want: Want,
    buf: &'a str,
    marks: &'a QuoteMarkers,
    last: bool,
    /// Everything before this offset is read.
    at: usize,
    readings: Vec<Reading>,
    named: Option<(usize, Reading)>,
    busy: usize,
    queue: VecDeque<Part>,
    open: Option<usize>,
    starts: Vec<Start>,
    markers: Vec<usize>,
    urls: Vec<(usize, usize)>,
    caps: TagCaps,
    /// The next `"`, the next `'`, the next end of a value without quotes.
    ends: [Cursor; 3],
}

/// What a lookup in the text ahead gives.
enum Ahead<T> {
    Found(T),
    /// The end of the buffer is reached first.
    More,
    No,
}

impl<'a> TagReader<'a> {
    pub fn new(
        tags: &OpenTags,
        buf: &'a str,
        from: usize,
        marks: &'a QuoteMarkers,
        last: bool,
    ) -> Self {
        Self {
            want: tags.want,
            buf,
            marks,
            last,
            at: from,
            readings: tags.readings.clone(),
            named: tags.named.clone().map(|(at, r)| (at + from, r)),
            busy: tags.busy + from,
            queue: VecDeque::new(),
            open: None,
            starts: Vec::new(),
            markers: marks.positions().to_vec(),
            urls: Vec::new(),
            caps: TagCaps::new(),
            ends: [
                Cursor::new(|c| c == b'"'),
                Cursor::new(|c| c == b'\''),
                Cursor::new(|c| is_space(c) || c == b'>'),
            ],
        }
    }

    /// The next part that starts before `limit`. `cover` is the last hit in
    /// front of it: what starts inside is decided by the deadline of the hit.
    pub fn next(&mut self, tags: &mut TagFinder, limit: usize, cover: Option<Cover>) -> Next {
        let b = self.buf.as_bytes();
        let limit = limit.min(b.len());
        loop {
            if let Some(p) = self.queue.pop_front() {
                return Next::Part(p);
            }
            if let Some(o) = self.open {
                return Next::Open(o);
            }
            let i = self.at;
            if i >= limit {
                return Next::Done;
            }
            if self.readings.is_empty() && self.named.is_none() && b[i] != b'<' {
                let next = b[i..limit].iter().position(|&c| c == b'<');
                self.at = next.map_or(limit, |k| i + k);
                continue;
            }
            if let Some((_, r)) = self.named.take_if(|n| n.0 == i) {
                add(&mut self.readings, r);
            }
            let known = if self.readings.is_empty() {
                Some(())
            } else if self.marks.unknown(i) {
                None
            } else {
                self.parts(i, cover)
            };
            if known.and_then(|()| self.start(tags, i, cover)).is_none() {
                self.queue.clear();
                self.open = Some(i);
                continue;
            }
            let c = self.byte(i);
            step(&mut self.readings, c, self.want);
            self.at = i + 1;
        }
    }

    /// The byte at `i`; a blank for a quote marker.
    fn byte(&self, i: usize) -> u8 {
        match self.buf.as_bytes()[i] {
            b'>' if self.marks.may_have(i) => b' ',
            c => c,
        }
    }

    /// Where what starts at `p`, and is waited for `cap` bytes, has to be
    /// decided.
    fn deadline(p: usize, cap: usize, cover: Option<Cover>) -> usize {
        let cover = cover.filter(|c| c.holds(p) && p < c.deadline());
        (p + cap).min(cover.map_or(usize::MAX, |c| c.deadline()))
    }

    /// What has to be decided at `until` may still change with more text.
    fn waits(&self, until: usize) -> bool {
        !self.last && (self.buf.len() < until || self.marks.unknown_before(until))
    }

    /// Reads the `<` at `s`; `None`: more text decides.
    fn start(&mut self, tags: &mut TagFinder, s: usize, cover: Option<Cover>) -> Option<()> {
        let b = self.buf.as_bytes();
        if b[s] != b'<' || !b.get(s + 1).is_some_and(u8::is_ascii_alphabetic) {
            return Some(());
        }
        let until = Self::deadline(s, self.caps.at(b, s), cover);
        if tags.at(s).is_some_and(|t| t.end <= until) {
            return Some(());
        }
        if self.waits(until) {
            return None;
        }
        let name = b[s + 1..].iter().take(TAG_NAME_CHARS + 1);
        let name = name.take_while(|c| c.is_ascii_alphanumeric() || matches!(c, b':' | b'-'));
        let e = s + 1 + name.count();
        let name = &self.buf[s + 1..e];
        if name.eq_ignore_ascii_case("https:") || name.eq_ignore_ascii_case("http:") {
            if self.want == Want::Links {
                self.autolink(s, until);
            }
            return Some(());
        }
        // Another character belongs to the name, of no known element.
        let ends = e < b.len() && (is_space(self.byte(e)) || b[e] == b'/');
        if !ends || name.len() > TAG_NAME_CHARS {
            return Some(());
        }
        let r = Reading::new(name);
        if b.len() >= until || self.closes(e, &r) {
            self.starts.push((s, e, r.clone()));
            self.named = Some((e, r));
        }
        Some(())
    }

    /// The tag that is at `r` at offset `i` closes in the text.
    fn closes(&self, i: usize, r: &Reading) -> bool {
        let mut r = r.clone();
        (i..self.buf.len()).any(|k| !r.step(self.byte(k), self.want))
    }

    /// `<https://…>` that is longer than what is waited for, or holds a
    /// quote: it goes up to a blank or a bracket.
    fn autolink(&mut self, s: usize, until: usize) {
        let b = self.buf.as_bytes();
        let stop = |c: &u8| is_space(*c) || matches!(c, b'<' | b'>');
        let top = until.min(b.len());
        let end = b[s + 1..top].iter().position(stop).map(|k| s + 1 + k);
        let (value, cut) = match end {
            Some(e) if b[e] == b'>' => (s + 1..e, false),
            None if b.len() >= until => (s + 1..floor_boundary(self.buf, top), true),
            _ => return,
        };
        self.queue.push_back(Part {
            kind: Kind::Autolink,
            start: s,
            head: s + 1,
            end: if cut { value.end } else { value.end + 1 },
            value,
            cut,
            text: None,
            tag: "a".into(),
            click: true,
        });
    }

    /// Queues the parts that start at `i`; `None`: more text decides.
    fn parts(&mut self, i: usize, cover: Option<Cover>) -> Option<()> {
        let c = self.byte(i);
        let space = is_space(c);
        for k in 0..self.readings.len() {
            let (quote, inside) = match self.readings[k].at {
                At::Between if !space && !matches!(c, b'/' | b'>') => {
                    self.attribute(k, i, cover)?;
                    continue;
                }
                At::AfterName(_) if !space && !matches!(c, b'/' | b'>' | b'=') => {
                    self.attribute(k, i, cover)?;
                    continue;
                }
                At::BeforeValue(x) if !space && !matches!(c, b'"' | b'\'' | b'>') => (None, x),
                At::Value(Some(q), x) if c != q => (Some(q), x),
                At::Value(None, x) if !space && c != b'>' => (None, x),
                _ => continue,
            };
            if self.want == Want::Scripts {
                continue;
            }
            match inside {
                Inside::SrcSet { fresh: true } if !space && c != b',' => {
                    self.candidate(k, i, quote, cover)?
                }
                Inside::Refresh if matches!(c, b'u' | b'U' | b'&') => {
                    self.refresh(k, i, quote, cover)?
                }
                _ => {}
            }
            if i >= self.busy && matches!(c, b'u' | b'U' | b'&' | b'\\') {
                self.css(k, i, quote, cover)?;
            }
        }
        Some(())
    }

    /// What an attribute is judged as.
    fn kind(&self, name: &str) -> Option<Kind> {
        let url = matches!(
            name,
            "src" | "href" | "xlink:href" | "data" | "action" | "formaction" | "poster"
        );
        match self.want {
            _ if url => Some(Kind::Url),
            Want::Links if matches!(name, "background" | "ping") => Some(Kind::Url),
            Want::Links if name == "srcdoc" => Some(Kind::SrcDoc),
            Want::Scripts => {
                let event = name.strip_prefix("on")?;
                let letters = event.bytes().all(|c| c.is_ascii_lowercase());
                (letters && (2..=30).contains(&event.len())).then_some(Kind::Handler)
            }
            Want::Links => None,
        }
    }

    /// Queues a part of the reading `k`.
    fn push(&mut self, k: usize, p: Part) {
        let r = &self.readings[k];
        self.queue.push_back(Part {
            tag: r.tag.clone(),
            click: r.click,
            ..p
        });
    }

    /// The attribute whose name starts at `i`.
    fn attribute(&mut self, k: usize, i: usize, cover: Option<Cover>) -> Option<()> {
        let b = self.buf.as_bytes();
        let n = b.len();
        let stop = |p: usize| is_space(self.byte(p)) || matches!(b[p], b'/' | b'>' | b'=');
        let until = Self::deadline(i, HOLD, cover);
        let head = (i + 1..n.min(i + NAME_CHARS + 2)).find(|&p| stop(p));
        let Some(head) = head else {
            // too long to matter, or not complete
            let more = n < i + NAME_CHARS + 2 && self.waits(until);
            return (!more).then_some(());
        };
        let name = self.buf[i..head].to_ascii_lowercase();
        let Some(kind) = self.kind(&name) else {
            return Some(());
        };
        let top = until.min(n);
        let space = |mut p: usize| {
            while p < top && is_space(self.byte(p)) {
                p += 1;
            }
            p
        };
        let eq = space(head);
        let value = space((eq + 1).min(top));
        if eq < top && b[eq] != b'=' || value < top && b[value] == b'>' {
            return Some(());
        }
        let quoted = value < top && matches!(b[value], b'"' | b'\'');
        let start = value + usize::from(quoted);
        let close = if value >= top {
            n
        } else if quoted {
            self.ends[usize::from(b[value] == b'\'')].next(b, start)
        } else {
            self.ends[2].next(b, start)
        };
        let end = close + usize::from(quoted);
        let part = |value: Range<usize>, end: usize, cut: bool| Part {
            kind,
            start: i,
            head,
            value,
            end,
            cut,
            text: None,
            tag: String::new(),
            click: false,
        };
        if close < n && end <= until {
            self.push(k, part(start..close, end, false));
        } else if self.waits(until) {
            return None;
        } else if n >= until {
            let top = floor_boundary(self.buf, top);
            self.push(k, part(start.min(top)..top, top, true));
        }
        Some(())
    }

    /// Whether the value in `quote` quotes ends at `p`.
    fn value_ends(&self, p: usize, quote: Option<u8>) -> bool {
        let c = self.byte(p);
        match quote {
            Some(q) => c == q,
            None => is_space(c) || c == b'>',
        }
    }

    /// The URL of a `srcset` candidate at `i`.
    fn candidate(
        &mut self,
        k: usize,
        i: usize,
        quote: Option<u8>,
        cover: Option<Cover>,
    ) -> Option<()> {
        let n = self.buf.len();
        let until = Self::deadline(i, HOLD, cover);
        let top = until.min(n);
        let ends = |&p: &usize| {
            let c = self.byte(p);
            is_space(c) || c == b',' || self.value_ends(p, quote)
        };
        let (end, cut) = match (i..top).find(ends) {
            Some(e) => (e, false),
            None if self.waits(until) => return None,
            None if n >= until => (floor_boundary(self.buf, top), true),
            None => return Some(()),
        };
        let first = self.buf[i..].chars().next().map_or(1, char::len_utf8);
        self.push(
            k,
            Part {
                kind: Kind::SrcSet,
                start: i,
                head: i + first,
                value: i..end,
                end,
                cut,
                text: None,
                tag: String::new(),
                click: false,
            },
        );
        Some(())
    }

    /// The character at `p` of a value, character references decoded, and
    /// where the next one starts.
    fn html_char(&self, p: usize, quote: Option<u8>) -> Ahead<(char, usize)> {
        let b = self.buf.as_bytes();
        if p >= b.len() {
            return if self.last { Ahead::No } else { Ahead::More };
        }
        if self.value_ends(p, quote) {
            return Ahead::No;
        }
        if b[p] == b'&' {
            let r = char_ref_at(self.buf, p);
            let open = match r {
                Some((_, e)) => e >= b.len() && b[e - 1] != b';',
                None => partial_escape(&self.buf[p..]),
            };
            if open && !self.last {
                return Ahead::More;
            }
            if let Some(r) = r {
                return Ahead::Found(r);
            }
        }
        let c = if self.byte(p) == b' ' {
            Some(' ')
        } else {
            self.buf[p..].chars().next()
        };
        c.map_or(Ahead::No, |c| Ahead::Found((c, p + c.len_utf8())))
    }

    /// [`TagReader::html_char`] with CSS escapes decoded; whether it was
    /// one.
    fn css_char(&self, p: usize, quote: Option<u8>) -> Ahead<(char, usize, bool)> {
        let (c, mut p) = match self.html_char(p, quote) {
            Ahead::Found(r) => r,
            Ahead::More => return Ahead::More,
            Ahead::No => return Ahead::No,
        };
        if c != '\\' {
            return Ahead::Found((c, p, false));
        }
        let (mut v, mut digits) = (0u32, 0);
        loop {
            match self.html_char(p, quote) {
                Ahead::Found((c, e)) => match c.to_digit(16) {
                    Some(d) if digits < 6 => {
                        (v, p) = (v * 16 + d, e);
                        digits += 1;
                    }
                    _ if digits == 0 => return Ahead::Found((c, e, true)),
                    _ => {
                        // one blank belongs to the escape
                        let e = if c.is_ascii_whitespace() { e } else { p };
                        let c = char::from_u32(v).filter(|&c| c != '\0');
                        return Ahead::Found((c.unwrap_or('\u{FFFD}'), e, true));
                    }
                },
                Ahead::More => return Ahead::More,
                Ahead::No if digits == 0 => return Ahead::No,
                Ahead::No => {
                    let c = char::from_u32(v).filter(|&c| c != '\0');
                    return Ahead::Found((c.unwrap_or('\u{FFFD}'), p, true));
                }
            }
        }
    }

    /// The CSS `url(` at `i`, with its URL decoded.
    fn css(&mut self, k: usize, i: usize, quote: Option<u8>, cover: Option<Cover>) -> Option<()> {
        let n = self.buf.len();
        let until = Self::deadline(i, HOLD, cover);
        let mut p = i;
        // The end of `url(`.
        let mut head = None;
        for want in "url(".chars() {
            match self.css_char(p, quote) {
                Ahead::Found((c, e, _)) if c.eq_ignore_ascii_case(&want) => p = e,
                Ahead::More if self.waits(until) => return None,
                Ahead::More => {
                    p = n;
                    break;
                }
                _ => return Some(()),
            }
            head = (want == '(').then_some(p);
        }
        let mut text = String::new();
        let mut start = p;
        let mut opened = false;
        let end = loop {
            if p > until || head.is_none() {
                break None;
            }
            let (c, e, escaped) = match self.css_char(p, quote) {
                Ahead::Found(r) => r,
                Ahead::No => break Some(p),
                Ahead::More if self.waits(until) => return None,
                Ahead::More => break None,
            };
            let blank = !escaped && c.is_whitespace();
            let mark = !escaped && matches!(c, '"' | '\'');
            if text.is_empty() && (blank || mark && !opened) {
                opened |= mark;
                start = e;
            } else if blank || mark || !escaped && c == ')' {
                break Some(p);
            } else {
                text.push(c);
            }
            p = e;
        };
        let cut = end.is_none();
        let end = end.unwrap_or_else(|| floor_boundary(self.buf, until.min(n)));
        self.urls.push((i, end));
        self.busy = end;
        self.push(
            k,
            Part {
                kind: Kind::Css,
                start: i,
                head: head.filter(|&h| h <= end).unwrap_or(i + 1),
                value: start.min(end)..end,
                end,
                cut,
                text: Some(text),
                tag: String::new(),
                click: false,
            },
        );
        Some(())
    }

    /// The `url=` at `i` of the content of a `meta` tag.
    fn refresh(
        &mut self,
        k: usize,
        i: usize,
        quote: Option<u8>,
        cover: Option<Cover>,
    ) -> Option<()> {
        let n = self.buf.len();
        let until = Self::deadline(i, HOLD, cover);
        let mut p = i;
        let mut want = "url=".chars().peekable();
        while let Some(&w) = want.peek() {
            match self.html_char(p, quote) {
                Ahead::Found((c, e)) if c.eq_ignore_ascii_case(&w) => {
                    want.next();
                    p = e;
                }
                Ahead::Found((c, e)) if w == '=' && c.is_whitespace() && e < until => p = e,
                Ahead::More if self.waits(until) => return None,
                _ => return Some(()),
            }
        }
        let (head, mut start) = (p, p);
        let end = loop {
            if p > until {
                break None;
            }
            let (c, e) = match self.html_char(p, quote) {
                Ahead::Found(r) => r,
                Ahead::No => break Some(p),
                Ahead::More if self.waits(until) => return None,
                Ahead::More => break None,
            };
            let mark = matches!(c, '"' | '\'');
            if start == p && (mark || c.is_whitespace()) {
                start = e;
            } else if mark {
                break Some(p);
            }
            p = e;
        };
        let cut = end.is_none();
        let end = end.unwrap_or_else(|| floor_boundary(self.buf, until.min(n)));
        self.push(
            k,
            Part {
                kind: Kind::Refresh,
                start: i,
                head: head.min(end),
                value: start.min(end)..end,
                end,
                cut,
                text: None,
                tag: String::new(),
                click: false,
            },
        );
        Some(())
    }
}
