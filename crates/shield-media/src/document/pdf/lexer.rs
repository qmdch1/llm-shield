//! PDF tokens and objects (ISO 32000 7.2-7.3), lenient and bounded.

/// A PDF object. Streams are kept by the store (dictionary + byte range).
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Obj {
    Null,
    Bool(bool),
    Int(i64),
    Real(f64),
    Str(Vec<u8>),
    Name(Vec<u8>),
    Array(Vec<Obj>),
    Dict(Dict),
    Ref(u32, u16),
}

/// Dictionary (insertion order kept; the first of duplicate keys wins).
#[derive(Debug, Clone, PartialEq, Default)]
pub(crate) struct Dict(pub Vec<(Vec<u8>, Obj)>);

impl Dict {
    pub(crate) fn get(&self, k: &[u8]) -> Option<&Obj> {
        self.0.iter().find(|(kk, _)| kk == k).map(|(_, v)| v)
    }

    pub(crate) fn has(&self, k: &[u8]) -> bool {
        self.get(k).is_some()
    }

    /// Name value of `k` (direct only).
    pub(crate) fn name(&self, k: &[u8]) -> Option<&[u8]> {
        self.get(k).and_then(Obj::as_name)
    }

    pub(crate) fn is_type(&self, t: &[u8]) -> bool {
        self.name(b"Type") == Some(t)
    }
}

impl Obj {
    pub(crate) fn as_int(&self) -> Option<i64> {
        match self {
            Self::Int(i) => Some(*i),
            Self::Real(r) if r.is_finite() => Some(*r as i64),
            _ => None,
        }
    }

    pub(crate) fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Int(i) => Some(*i as f64),
            Self::Real(r) if r.is_finite() => Some(*r),
            _ => None,
        }
    }

    pub(crate) fn as_name(&self) -> Option<&[u8]> {
        match self {
            Self::Name(n) => Some(n),
            _ => None,
        }
    }

    pub(crate) fn as_str(&self) -> Option<&[u8]> {
        match self {
            Self::Str(s) => Some(s),
            _ => None,
        }
    }

    pub(crate) fn as_dict(&self) -> Option<&Dict> {
        match self {
            Self::Dict(d) => Some(d),
            _ => None,
        }
    }

    pub(crate) fn as_array(&self) -> Option<&[Obj]> {
        match self {
            Self::Array(a) => Some(a),
            _ => None,
        }
    }
}

/// A token.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Tok<'a> {
    Int(i64),
    Real(f64),
    Str(Vec<u8>),
    Name(Vec<u8>),
    ArrOpen,
    ArrClose,
    DictOpen,
    DictClose,
    BraceOpen,
    BraceClose,
    Kw(&'a [u8]),
}

pub(crate) fn is_ws(c: u8) -> bool {
    matches!(c, 0 | 9 | 10 | 12 | 13 | 32)
}

pub(crate) fn is_delim(c: u8) -> bool {
    matches!(
        c,
        b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%'
    )
}

pub(crate) fn is_regular(c: u8) -> bool {
    !is_ws(c) && !is_delim(c)
}

/// Names whose `#xx`-escaped spelling only serves to evade scanners.
const SECURITY_NAMES: &[&[u8]] = &[
    b"JavaScript",
    b"JS",
    b"OpenAction",
    b"AA",
    b"Launch",
    b"EmbeddedFile",
    b"EmbeddedFiles",
    b"URI",
    b"SubmitForm",
    b"ImportData",
    b"GoToR",
    b"GoToE",
    b"RichMedia",
    b"XFA",
    b"AcroForm",
    b"Encrypt",
    b"ObjStm",
    b"FileAttachment",
    b"Filter",
    b"FlateDecode",
];

/// Tokenizer over a byte slice.
pub(crate) struct Lexer<'a> {
    pub data: &'a [u8],
    pub pos: usize,
    /// Security-relevant names written with `#xx` escapes.
    pub obfuscated: Vec<String>,
    /// Estimated bytes of the objects [`parse_obj`] built with this lexer
    /// ([`node_cost`] per node).
    pub cost: usize,
    /// [`parse_obj`] stops adding to arrays and dictionaries once `cost`
    /// is over this (the caller refuses what it got: see
    /// [`Lexer::over_budget`]).
    pub max_cost: usize,
}

impl<'a> Lexer<'a> {
    pub(crate) fn new(data: &'a [u8], pos: usize) -> Self {
        Self {
            data,
            pos,
            obfuscated: Vec::new(),
            cost: 0,
            max_cost: usize::MAX,
        }
    }

    /// Whether [`parse_obj`] stopped early because of `max_cost`.
    pub(crate) fn over_budget(&self) -> bool {
        self.cost > self.max_cost
    }

    pub(crate) fn skip_ws(&mut self) {
        let d = self.data;
        while self.pos < d.len() {
            let c = d[self.pos];
            if is_ws(c) {
                self.pos += 1;
            } else if c == b'%' {
                while self.pos < d.len() && d[self.pos] != b'\n' && d[self.pos] != b'\r' {
                    self.pos += 1;
                }
            } else {
                break;
            }
        }
    }

    pub(crate) fn next(&mut self) -> Option<Tok<'a>> {
        self.skip_ws();
        let d = self.data;
        let c = *d.get(self.pos)?;
        match c {
            b'(' => Some(Tok::Str(self.literal())),
            b'<' => {
                if d.get(self.pos + 1) == Some(&b'<') {
                    self.pos += 2;
                    Some(Tok::DictOpen)
                } else {
                    Some(Tok::Str(self.hex()))
                }
            }
            b'>' => {
                if d.get(self.pos + 1) == Some(&b'>') {
                    self.pos += 2;
                    Some(Tok::DictClose)
                } else {
                    self.pos += 1;
                    Some(Tok::Kw(b">"))
                }
            }
            b'[' => {
                self.pos += 1;
                Some(Tok::ArrOpen)
            }
            b']' => {
                self.pos += 1;
                Some(Tok::ArrClose)
            }
            b'{' => {
                self.pos += 1;
                Some(Tok::BraceOpen)
            }
            b'}' => {
                self.pos += 1;
                Some(Tok::BraceClose)
            }
            b')' => {
                self.pos += 1;
                Some(Tok::Kw(b")"))
            }
            b'/' => Some(Tok::Name(self.name())),
            b'+' | b'-' | b'.' | b'0'..=b'9' => {
                let start = self.pos;
                while self.pos < d.len() && is_regular(d[self.pos]) {
                    self.pos += 1;
                }
                let s = &d[start..self.pos];
                Some(parse_number(s).unwrap_or(Tok::Kw(s)))
            }
            _ => {
                let start = self.pos;
                while self.pos < d.len() && is_regular(d[self.pos]) {
                    self.pos += 1;
                }
                if self.pos == start {
                    self.pos += 1;
                }
                Some(Tok::Kw(&d[start..self.pos]))
            }
        }
    }

    fn literal(&mut self) -> Vec<u8> {
        let d = self.data;
        self.pos += 1;
        let mut out = Vec::new();
        let mut depth = 1usize;
        while self.pos < d.len() {
            let c = d[self.pos];
            self.pos += 1;
            match c {
                b'\\' => {
                    let Some(&e) = d.get(self.pos) else { break };
                    self.pos += 1;
                    match e {
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'b' => out.push(8),
                        b'f' => out.push(12),
                        b'\r' => {
                            if d.get(self.pos) == Some(&b'\n') {
                                self.pos += 1;
                            }
                        }
                        b'\n' => {}
                        b'0'..=b'7' => {
                            let mut v = u32::from(e - b'0');
                            for _ in 0..2 {
                                match d.get(self.pos) {
                                    Some(&o @ b'0'..=b'7') => {
                                        v = v * 8 + u32::from(o - b'0');
                                        self.pos += 1;
                                    }
                                    _ => break,
                                }
                            }
                            out.push((v & 0xFF) as u8);
                        }
                        other => out.push(other),
                    }
                }
                b'(' => {
                    depth += 1;
                    out.push(c);
                }
                b')' => {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                    out.push(c);
                }
                b'\r' => {
                    // EOL in a literal string is a newline.
                    if d.get(self.pos) == Some(&b'\n') {
                        self.pos += 1;
                    }
                    out.push(b'\n');
                }
                _ => out.push(c),
            }
        }
        out
    }

    fn hex(&mut self) -> Vec<u8> {
        let d = self.data;
        self.pos += 1;
        let mut out = Vec::new();
        let mut hi: Option<u8> = None;
        while self.pos < d.len() {
            let c = d[self.pos];
            self.pos += 1;
            if c == b'>' {
                break;
            }
            let v = match c {
                b'0'..=b'9' => c - b'0',
                b'a'..=b'f' => c - b'a' + 10,
                b'A'..=b'F' => c - b'A' + 10,
                _ => continue,
            };
            match hi.take() {
                Some(h) => out.push(h << 4 | v),
                None => hi = Some(v),
            }
        }
        if let Some(h) = hi {
            out.push(h << 4);
        }
        out
    }

    fn name(&mut self) -> Vec<u8> {
        let d = self.data;
        self.pos += 1;
        let mut out = Vec::new();
        let mut escaped = false;
        while self.pos < d.len() && is_regular(d[self.pos]) {
            let c = d[self.pos];
            if c == b'#' {
                let h = d.get(self.pos + 1..self.pos + 3);
                if let Some(v) = h
                    .and_then(|h| std::str::from_utf8(h).ok())
                    .and_then(|h| u8::from_str_radix(h, 16).ok())
                {
                    out.push(v);
                    self.pos += 3;
                    escaped = true;
                    continue;
                }
            }
            out.push(c);
            self.pos += 1;
        }
        if escaped && SECURITY_NAMES.contains(&out.as_slice()) && self.obfuscated.len() < 16 {
            self.obfuscated
                .push(String::from_utf8_lossy(&out).into_owned());
        }
        out
    }
}

fn parse_number(s: &[u8]) -> Option<Tok<'static>> {
    let t = std::str::from_utf8(s).ok()?;
    if let Ok(i) = t.parse::<i64>() {
        return Some(Tok::Int(i));
    }
    // Lenient reals: "--5", "1.2.3", "5." and "-.5".
    let neg = t.starts_with('-');
    let body = t.trim_start_matches(['+', '-']);
    let mut seen_dot = false;
    let clean: String = body
        .chars()
        .take_while(|c| {
            if *c == '.' {
                if seen_dot {
                    return false;
                }
                seen_dot = true;
                true
            } else {
                c.is_ascii_digit()
            }
        })
        .collect();
    if clean.is_empty() || clean == "." {
        return None;
    }
    let v: f64 = if seen_dot {
        format!("0{clean}0")
    } else {
        format!("0{clean}")
    }
    .parse()
    .ok()?;
    let v = if neg { -v } else { v };
    if !seen_dot && v.abs() < 9.0e15 {
        return Some(Tok::Int(v as i64));
    }
    Some(Tok::Real(v))
}

/// Heap bytes of a byte vector as the allocator hands them out (at least
/// 16, in 16-byte steps).
fn heap(len: usize) -> usize {
    if len == 0 {
        0
    } else {
        len.max(16).next_multiple_of(16)
    }
}

/// Estimated memory of one parsed node: its slot in the parent (or in the
/// store) plus its own byte data. Arrays and dictionaries are trimmed to
/// their length, so their element storage is the slots of their elements.
fn node_cost(o: &Obj) -> usize {
    std::mem::size_of::<Obj>()
        + match o {
            Obj::Str(s) | Obj::Name(s) => heap(s.len()),
            _ => 0,
        }
}

/// Estimated memory of a dictionary key (beside its value's node).
fn key_cost(k: &[u8]) -> usize {
    std::mem::size_of::<Vec<u8>>() + heap(k.len())
}

/// Estimated memory held by `o` and everything in it (what [`parse_obj`]
/// counts while building it).
pub(crate) fn obj_cost(o: &Obj) -> usize {
    let mut total = 0usize;
    let mut stack = vec![o];
    while let Some(o) = stack.pop() {
        total = total.saturating_add(node_cost(o));
        match o {
            Obj::Array(a) => stack.extend(a.iter()),
            Obj::Dict(d) => {
                for (k, v) in &d.0 {
                    total = total.saturating_add(key_cost(k));
                    stack.push(v);
                }
            }
            _ => {}
        }
    }
    total
}

/// Estimated memory held by a dictionary (see [`obj_cost`]).
pub(crate) fn dict_cost(d: &Dict) -> usize {
    std::mem::size_of::<Obj>()
        + d.0
            .iter()
            .map(|(k, v)| key_cost(k).saturating_add(obj_cost(v)))
            .fold(0usize, usize::saturating_add)
}

/// Parses one object at the lexer position. `None` at EOF or when the next
/// token is a keyword that does not start an object (the lexer is then
/// left before that keyword). Adds the estimated memory of what it builds
/// to `lx.cost` and stops filling arrays and dictionaries once that is
/// over `lx.max_cost` (byte vectors and containers are trimmed to their
/// length, so the estimate is what stays allocated).
pub(crate) fn parse_obj(lx: &mut Lexer<'_>, depth: usize, max_depth: usize) -> Option<Obj> {
    let o = parse_node(lx, depth, max_depth)?;
    lx.cost = lx.cost.saturating_add(node_cost(&o));
    Some(o)
}

fn parse_node(lx: &mut Lexer<'_>, depth: usize, max_depth: usize) -> Option<Obj> {
    let save = lx.pos;
    let tok = lx.next()?;
    Some(match tok {
        Tok::Int(n) => {
            // `n g R`?
            let after = lx.pos;
            if let Some(Tok::Int(g)) = lx.next() {
                if let Some(Tok::Kw(b"R")) = lx.next() {
                    if (0..=i64::from(u32::MAX >> 1)).contains(&n) && (0..=65535).contains(&g) {
                        return Some(Obj::Ref(n as u32, g as u16));
                    }
                }
            }
            lx.pos = after;
            Obj::Int(n)
        }
        Tok::Real(r) => Obj::Real(r),
        Tok::Str(mut s) => {
            s.shrink_to_fit();
            Obj::Str(s)
        }
        Tok::Name(mut n) => {
            n.shrink_to_fit();
            Obj::Name(n)
        }
        Tok::ArrOpen => {
            let mut v = Vec::new();
            loop {
                if lx.over_budget() {
                    break;
                }
                lx.skip_ws();
                match lx.data.get(lx.pos) {
                    None => break,
                    Some(b']') => {
                        lx.pos += 1;
                        break;
                    }
                    _ => {}
                }
                if depth + 1 > max_depth {
                    skip_to_close(lx, b']');
                    break;
                }
                match parse_obj(lx, depth + 1, max_depth) {
                    Some(o) => v.push(o),
                    None => {
                        // Stray keyword inside an array: skip it.
                        let p = lx.pos;
                        match lx.next() {
                            Some(Tok::Kw(b"endobj" | b"stream" | b"endstream" | b"obj")) | None => {
                                lx.pos = p;
                                break;
                            }
                            _ => {}
                        }
                    }
                }
            }
            v.shrink_to_fit();
            Obj::Array(v)
        }
        Tok::DictOpen => {
            let mut d = Vec::new();
            loop {
                if lx.over_budget() {
                    break;
                }
                let p = lx.pos;
                match lx.next() {
                    None | Some(Tok::DictClose) => break,
                    Some(Tok::Name(mut k)) => {
                        if depth + 1 > max_depth {
                            skip_to_close(lx, b'>');
                            break;
                        }
                        k.shrink_to_fit();
                        lx.cost = lx.cost.saturating_add(key_cost(&k));
                        let v = match parse_obj(lx, depth + 1, max_depth) {
                            Some(v) => v,
                            None => {
                                lx.cost = lx.cost.saturating_add(node_cost(&Obj::Null));
                                Obj::Null
                            }
                        };
                        d.push((k, v));
                    }
                    Some(Tok::Kw(b"endobj" | b"stream" | b"endstream" | b"obj")) => {
                        lx.pos = p;
                        break;
                    }
                    Some(_) => {}
                }
            }
            d.shrink_to_fit();
            Obj::Dict(Dict(d))
        }
        Tok::Kw(b"true") => Obj::Bool(true),
        Tok::Kw(b"false") => Obj::Bool(false),
        Tok::Kw(b"null") => Obj::Null,
        _ => {
            lx.pos = save;
            return None;
        }
    })
}

/// Skips to after the matching close of a too-deep array / dictionary.
fn skip_to_close(lx: &mut Lexer<'_>, _close: u8) {
    let mut depth = 1usize;
    while let Some(t) = lx.next() {
        match t {
            Tok::ArrOpen | Tok::DictOpen => depth += 1,
            Tok::ArrClose | Tok::DictClose => depth -= 1,
            _ => {}
        }
        if depth == 0 {
            break;
        }
    }
}

/// Decodes a PDF text string: UTF-16BE / UTF-16LE / UTF-8 with BOM, else
/// PDFDocEncoding.
pub(crate) fn text_string(s: &[u8]) -> String {
    if s.len() >= 2 && s[0] == 0xFE && s[1] == 0xFF {
        let units = s[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_be_bytes([c[0], c[1]]));
        return char::decode_utf16(units)
            .map(|r| r.unwrap_or('\u{FFFD}'))
            .collect();
    }
    if s.len() >= 2 && s[0] == 0xFF && s[1] == 0xFE {
        let units = s[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes([c[0], c[1]]));
        return char::decode_utf16(units)
            .map(|r| r.unwrap_or('\u{FFFD}'))
            .collect();
    }
    if s.len() >= 3 && s[..3] == [0xEF, 0xBB, 0xBF] {
        return String::from_utf8_lossy(&s[3..]).into_owned();
    }
    s.iter().map(|&b| super::font::pdfdoc(b)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn obj(s: &[u8]) -> Obj {
        parse_obj(&mut Lexer::new(s, 0), 0, 64).expect("object")
    }

    #[test]
    fn objects() {
        assert_eq!(obj(b"12 0 R"), Obj::Ref(12, 0));
        assert_eq!(obj(b"12 0"), Obj::Int(12));
        assert_eq!(obj(b"-.5"), Obj::Real(-0.5));
        assert_eq!(obj(b"(a\\(b\\)\\101)"), Obj::Str(b"a(b)A".to_vec()));
        assert_eq!(obj(b"<48 6>"), Obj::Str(b"H`".to_vec()));
        let mut lx = Lexer::new(b"<< /J#61vaScript (x) /K [1 2 /N] >>", 0);
        let d = parse_obj(&mut lx, 0, 64).expect("dict");
        assert_eq!(lx.obfuscated, vec!["JavaScript".to_string()]);
        let d = d.as_dict().expect("dict").clone();
        assert!(d.has(b"JavaScript"));
        assert_eq!(
            d.get(b"K").and_then(Obj::as_array).map(<[Obj]>::len),
            Some(3)
        );
        // Depth bomb stays bounded.
        let deep = [b"[".repeat(10_000), b"]".repeat(10_000)].concat();
        let _ = parse_obj(&mut Lexer::new(&deep, 0), 0, 64);
        assert_eq!(text_string(b"\xFE\xFF\xD5\x5C\xAE\x00"), "한글");
    }
}
