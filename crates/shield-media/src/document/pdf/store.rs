//! The object store: every object of the file, every revision.
//!
//! The whole file is scanned for `N G obj` definitions (stream data is
//! skipped by its length), object streams are expanded, and the
//! cross-reference chain (tables, streams, hybrid files, `/Prev`) is
//! followed separately. The xref view decides which definition of an
//! object number is current (what a viewer shows); all other definitions
//! stay available as *shadowed* objects and are inspected too.
//! Disagreements between the xref and the file are anomalies.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::ops::Range;
use std::rc::Rc;

use memchr::memmem;

use super::filters::{self, Decoded, FilterError};
use super::lexer::{parse_obj, Dict, Lexer, Obj, Tok};
use crate::document::Ctx;
use crate::MediaError;

/// One object definition.
#[derive(Debug, Clone)]
pub(crate) struct Entry {
    pub num: u32,
    pub gen: u16,
    /// Offset of the definition (for object-stream members: of the stream).
    pub offset: usize,
    pub obj: Obj,
    /// Raw stream data in the file.
    pub stream: Option<Range<usize>>,
    /// (object stream entry, index) for compressed objects.
    pub in_objstm: Option<(usize, u32)>,
}

impl Entry {
    pub(crate) fn dict(&self) -> Option<&Dict> {
        self.obj.as_dict()
    }
}

#[derive(Debug, Clone, Copy)]
enum XrefKind {
    InUse(usize),
    Compressed(u32, u32),
    Free,
}

/// Why a stream could not be decoded.
#[derive(Debug, Clone)]
pub(crate) enum StreamError {
    Unsupported(String),
    TooLarge,
}

/// Decoded stream content.
#[derive(Debug, Clone)]
pub(crate) enum Content {
    Data(Rc<Vec<u8>>),
    Image {
        codec: &'static str,
        data: Rc<Vec<u8>>,
    },
}

#[derive(Debug, Default)]
pub(crate) struct Anomalies {
    /// xref entries pointing at no / another object.
    pub bad_offsets: usize,
    /// Objects where the xref picks another definition than the last one
    /// in the file.
    pub disagreements: usize,
    /// No usable xref: objects recovered by scanning.
    pub recovered: bool,
    /// Objects that failed to parse.
    pub unparsable: usize,
}

pub(crate) struct Store<'a> {
    pub data: &'a [u8],
    pub entries: Vec<Entry>,
    /// Object number -> current definition.
    pub effective: HashMap<u32, usize>,
    pub trailer: Dict,
    /// Every trailer / xref-stream dictionary found anywhere.
    pub trailers: Vec<Dict>,
    pub obfuscated: Vec<String>,
    pub anomalies: Anomalies,
    /// Number of `%%EOF` markers.
    pub eof_markers: usize,
    /// Bytes after the last `%%EOF` (whitespace ignored).
    pub trailing: Range<usize>,
    max_depth: usize,
    cache: RefCell<HashMap<usize, Result<Content, StreamError>>>,
}

fn bad(why: &str) -> MediaError {
    MediaError::decode(crate::MediaKind::Document, format!("PDF: {why}"))
}

/// Parses `N G` right before `obj` at `at` (backwards). Returns (num, gen,
/// start offset).
fn header_before(d: &[u8], at: usize) -> Option<(u32, u16, usize)> {
    let mut i = at;
    let skip_ws = |i: &mut usize| {
        while *i > 0 && super::lexer::is_ws(d[*i - 1]) {
            *i -= 1;
        }
    };
    let digits = |i: &mut usize| -> Option<u64> {
        let end = *i;
        while *i > 0 && d[*i - 1].is_ascii_digit() && end - *i < 10 {
            *i -= 1;
        }
        if *i == end {
            return None;
        }
        std::str::from_utf8(&d[*i..end]).ok()?.parse().ok()
    };
    skip_ws(&mut i);
    if i == at {
        // "12 0obj" is tolerated only with whitespace before obj in
        // practice; require at least one.
        return None;
    }
    let gen = digits(&mut i)?;
    let before_gen = i;
    skip_ws(&mut i);
    if i == before_gen {
        return None;
    }
    let num = digits(&mut i)?;
    if i > 0 && super::lexer::is_regular(d[i - 1]) {
        return None;
    }
    if gen > 65535 || num > u64::from(u32::MAX >> 1) {
        return None;
    }
    Some((num as u32, gen as u16, i))
}

impl<'a> Store<'a> {
    /// Scans `data` (the file from its `%PDF-` header on).
    pub(crate) fn open(
        data: &'a [u8],
        header_offset: usize,
        cx: &mut Ctx<'_>,
    ) -> Result<Self, MediaError> {
        let max_depth = cx.cfg.max_nesting_depth as usize * 8;
        let mut entries: Vec<Entry> = Vec::new();
        let mut obfuscated = Vec::new();
        let mut anomalies = Anomalies::default();
        let finder = memmem::Finder::new(b"obj");
        let mut skip_until = 0usize;
        for cand in finder.find_iter(data) {
            if cand < skip_until {
                continue;
            }
            cx.tick("pdf:scan")?;
            if data
                .get(cand + 3)
                .is_some_and(|&c| super::lexer::is_regular(c))
            {
                continue;
            }
            let Some((num, gen, start)) = header_before(data, cand) else {
                continue;
            };
            let mut lx = Lexer::new(data, cand + 3);
            let obj = match parse_obj(&mut lx, 0, max_depth) {
                Some(o) => o,
                None => {
                    anomalies.unparsable += 1;
                    Obj::Null
                }
            };
            obfuscated.append(&mut lx.obfuscated);
            let after_obj = lx.pos;
            let mut stream = None;
            let mut end = after_obj;
            match lx.next() {
                Some(Tok::Kw(b"stream")) => {
                    let mut s = lx.pos;
                    if data.get(s) == Some(&b'\r') {
                        s += 1;
                    }
                    if data.get(s) == Some(&b'\n') {
                        s += 1;
                    }
                    let direct_len = obj
                        .as_dict()
                        .and_then(|d| d.get(b"Length"))
                        .and_then(Obj::as_int)
                        .and_then(|l| usize::try_from(l).ok());
                    let by_len = direct_len.and_then(|l| {
                        let e = s.checked_add(l)?;
                        let rest = data.get(e..)?;
                        let k = rest
                            .iter()
                            .take(4)
                            .take_while(|c| super::lexer::is_ws(**c))
                            .count();
                        rest[k..].starts_with(b"endstream").then_some(e)
                    });
                    let e = by_len.unwrap_or_else(|| {
                        let found =
                            memmem::find(&data[s..], b"endstream").map_or(data.len(), |p| s + p);
                        let mut e = found;
                        if e > s && data[e - 1] == b'\n' {
                            e -= 1;
                        }
                        if e > s && data[e - 1] == b'\r' {
                            e -= 1;
                        }
                        e
                    });
                    stream = Some(s..e);
                    end = memmem::find(&data[e..], b"endstream").map_or(data.len(), |p| e + p + 9);
                }
                Some(Tok::Kw(b"endobj")) => end = lx.pos,
                _ => {}
            }
            skip_until = end.max(cand + 3);
            entries.push(Entry {
                num,
                gen,
                offset: start,
                obj,
                stream,
                in_objstm: None,
            });
            if entries.len() > cx.cfg.max_objects {
                return Err(MediaError::too_large(
                    "pdf_objects",
                    cx.cfg.max_objects as u64,
                    entries.len() as u64,
                ));
            }
        }
        if entries.is_empty() {
            return Err(bad("no objects"));
        }
        let eof_markers = memmem::find_iter(data, b"%%EOF").count();
        let last_eof = memmem::rfind(data, b"%%EOF").map_or(data.len(), |p| p + 5);
        let tail = &data[last_eof.min(data.len())..];
        let lead = tail.iter().take_while(|c| super::lexer::is_ws(**c)).count();
        let trailing = (last_eof + lead).min(data.len())..data.len();

        let mut store = Store {
            data,
            entries,
            effective: HashMap::new(),
            trailer: Dict::default(),
            trailers: Vec::new(),
            obfuscated,
            anomalies,
            eof_markers,
            trailing,
            max_depth,
            cache: RefCell::new(HashMap::new()),
        };
        store.build_last_in_file();
        store.fix_indirect_lengths();
        store.expand_object_streams(cx)?;
        store.build_last_in_file();
        store.read_xref(header_offset, cx)?;
        store.collect_trailers();
        Ok(store)
    }

    fn build_last_in_file(&mut self) {
        self.effective.clear();
        for (i, e) in self.entries.iter().enumerate() {
            let replace = match self.effective.get(&e.num) {
                Some(&j) => {
                    let o = &self.entries[j];
                    (e.offset, e.in_objstm.map_or(0, |x| x.1))
                        >= (o.offset, o.in_objstm.map_or(0, |x| x.1))
                }
                None => true,
            };
            if replace {
                self.effective.insert(e.num, i);
            }
        }
    }

    /// Streams whose `/Length` is an indirect reference: use it when it
    /// lands on `endstream` (binary data containing "endstream").
    fn fix_indirect_lengths(&mut self) {
        let data = self.data;
        let mut fixes = Vec::new();
        for (i, e) in self.entries.iter().enumerate() {
            let Some(r) = &e.stream else { continue };
            let Some(Obj::Ref(n, _)) = e.dict().and_then(|d| d.get(b"Length")) else {
                continue;
            };
            let Some(len) = self
                .effective
                .get(n)
                .and_then(|&j| self.entries[j].obj.as_int())
                .and_then(|l| usize::try_from(l).ok())
            else {
                continue;
            };
            let Some(end) = r.start.checked_add(len) else {
                continue;
            };
            if end == r.end || end > data.len() {
                continue;
            }
            let rest = &data[end..];
            let k = rest
                .iter()
                .take(4)
                .take_while(|c| super::lexer::is_ws(**c))
                .count();
            if rest[k..].starts_with(b"endstream") {
                fixes.push((i, r.start..end));
            }
        }
        for (i, r) in fixes {
            self.entries[i].stream = Some(r);
        }
    }

    fn expand_object_streams(&mut self, cx: &mut Ctx<'_>) -> Result<(), MediaError> {
        let stms: Vec<usize> = self
            .entries
            .iter()
            .enumerate()
            .filter(|(_, e)| e.stream.is_some() && e.dict().is_some_and(|d| d.is_type(b"ObjStm")))
            .map(|(i, _)| i)
            .collect();
        for si in stms {
            cx.tick("pdf:objstm")?;
            let Ok(Content::Data(data)) = self.stream(si, cx) else {
                continue;
            };
            let d = self.entries[si].dict().cloned().unwrap_or_default();
            let n = d
                .get(b"N")
                .and_then(Obj::as_int)
                .unwrap_or(0)
                .clamp(0, 1_000_000) as usize;
            let first = d.get(b"First").and_then(Obj::as_int).unwrap_or(0).max(0) as usize;
            if first > data.len() {
                continue;
            }
            let mut lx = Lexer::new(&data[..first], 0);
            let mut pairs = Vec::new();
            for _ in 0..n {
                match (lx.next(), lx.next()) {
                    (Some(Tok::Int(num)), Some(Tok::Int(off))) if num >= 0 && off >= 0 => {
                        pairs.push((num as u32, off as usize));
                    }
                    _ => break,
                }
            }
            let offset = self.entries[si].offset;
            // Each member is parsed only up to the next member's offset (the
            // layout the format prescribes): every byte of the stream is
            // parsed at most once, and an offset at most once.
            let mut starts: Vec<usize> = pairs
                .iter()
                .filter_map(|&(_, off)| first.checked_add(off).filter(|&a| a < data.len()))
                .collect();
            starts.sort_unstable();
            starts.dedup();
            let mut taken = vec![false; starts.len()];
            for (k, (num, off)) in pairs.into_iter().enumerate() {
                cx.tick("pdf:objstm")?;
                let Some(at) = first.checked_add(off).filter(|&a| a < data.len()) else {
                    continue;
                };
                let slot = starts.partition_point(|&s| s < at);
                let end = starts.get(slot + 1).copied().unwrap_or(data.len());
                let obj = if std::mem::replace(&mut taken[slot], true) {
                    // A second member at the same offset.
                    self.anomalies.unparsable += 1;
                    Obj::Null
                } else {
                    let mut lx = Lexer::new(&data[..end], at);
                    let obj = parse_obj(&mut lx, 0, self.max_depth).unwrap_or(Obj::Null);
                    self.obfuscated.append(&mut lx.obfuscated);
                    obj
                };
                self.entries.push(Entry {
                    num,
                    gen: 0,
                    offset,
                    obj,
                    stream: None,
                    in_objstm: Some((si, k as u32)),
                });
                if self.entries.len() > cx.cfg.max_objects {
                    return Err(MediaError::too_large(
                        "pdf_objects",
                        cx.cfg.max_objects as u64,
                        self.entries.len() as u64,
                    ));
                }
            }
        }
        Ok(())
    }

    /// Follows the xref chain from the last `startxref`.
    fn read_xref(&mut self, header_offset: usize, cx: &mut Ctx<'_>) -> Result<(), MediaError> {
        let data = self.data;
        let by_offset: HashMap<usize, usize> = self
            .entries
            .iter()
            .enumerate()
            .filter(|(_, e)| e.in_objstm.is_none())
            .map(|(i, e)| (e.offset, i))
            .collect();
        let mut members: HashMap<(u32, u32), usize> = HashMap::new();
        for (i, e) in self.entries.iter().enumerate() {
            if let Some((si, k)) = e.in_objstm {
                members.insert((self.entries[si].num, k), i);
            }
        }
        let start = memmem::rfind(data, b"startxref").and_then(|p| {
            let mut lx = Lexer::new(data, p + 9);
            match lx.next() {
                Some(Tok::Int(o)) if o >= 0 => usize::try_from(o).ok(),
                _ => None,
            }
        });
        let mut table: HashMap<u32, XrefKind> = HashMap::new();
        let mut trailer = Dict::default();
        let mut visited = HashSet::new();
        let mut queue: Vec<usize> = start.into_iter().collect();
        let mut ok_sections = 0usize;
        while let Some(off) = queue.pop() {
            cx.tick("pdf:xref")?;
            if !visited.insert(off) || visited.len() > 256 {
                continue;
            }
            let Some((entries, tdict)) = self.xref_section(off, header_offset, &by_offset, cx)
            else {
                self.anomalies.bad_offsets += 1;
                continue;
            };
            ok_sections += 1;
            for (num, k) in entries {
                table.entry(num).or_insert(k);
            }
            for (k, v) in &tdict.0 {
                if !trailer.has(k) && k.as_slice() != b"Prev" && k.as_slice() != b"XRefStm" {
                    trailer.0.push((k.clone(), v.clone()));
                }
            }
            // Hybrid: the xref stream is consulted after this table, then
            // the previous section.
            if let Some(p) = tdict
                .get(b"Prev")
                .and_then(Obj::as_int)
                .and_then(|p| usize::try_from(p).ok())
            {
                queue.insert(0, p);
            }
            if let Some(x) = tdict
                .get(b"XRefStm")
                .and_then(Obj::as_int)
                .and_then(|p| usize::try_from(p).ok())
            {
                queue.push(x);
            }
        }
        if ok_sections == 0 {
            self.anomalies.recovered = true;
            return Ok(());
        }
        let last = self.effective.clone();
        for (num, k) in table {
            match k {
                XrefKind::InUse(off) => {
                    let idx = by_offset
                        .get(&off)
                        .or_else(|| by_offset.get(&(off + header_offset)))
                        .copied()
                        .filter(|&i| self.entries[i].num == num);
                    match idx {
                        Some(i) => {
                            if last.get(&num).is_some_and(|&l| l != i) {
                                self.anomalies.disagreements += 1;
                            }
                            self.effective.insert(num, i);
                        }
                        None => {
                            if last.contains_key(&num) {
                                self.anomalies.bad_offsets += 1;
                            }
                        }
                    }
                }
                XrefKind::Compressed(stm, k) => match members.get(&(stm, k)) {
                    Some(&i) if self.entries[i].num == num => {
                        if last.get(&num).is_some_and(|&l| l != i) {
                            self.anomalies.disagreements += 1;
                        }
                        self.effective.insert(num, i);
                    }
                    _ => {
                        if last.contains_key(&num) {
                            self.anomalies.bad_offsets += 1;
                        }
                    }
                },
                XrefKind::Free => {
                    // Deleted in the current revision: not part of the view
                    // (still inspected as a shadowed object).
                    if num != 0 {
                        self.effective.remove(&num);
                    }
                }
            }
        }
        self.trailer = trailer;
        Ok(())
    }

    /// One xref section at `off`: classic table + trailer, or xref stream.
    fn xref_section(
        &mut self,
        off: usize,
        header_offset: usize,
        by_offset: &HashMap<usize, usize>,
        cx: &mut Ctx<'_>,
    ) -> Option<(Vec<(u32, XrefKind)>, Dict)> {
        let data = self.data;
        for base in [off, off + header_offset] {
            if base >= data.len() {
                continue;
            }
            let mut lx = Lexer::new(data, base);
            lx.skip_ws();
            if data[lx.pos..].starts_with(b"xref") {
                lx.pos += 4;
                let mut out = Vec::new();
                loop {
                    let save = lx.pos;
                    match lx.next() {
                        Some(Tok::Int(first)) => {
                            let Some(Tok::Int(count)) = lx.next() else {
                                return None;
                            };
                            if first < 0 || !(0..=10_000_000).contains(&count) {
                                return None;
                            }
                            for k in 0..count {
                                let (Some(Tok::Int(o)), Some(Tok::Int(_g)), Some(Tok::Kw(t))) =
                                    (lx.next(), lx.next(), lx.next())
                                else {
                                    return None;
                                };
                                let num = u32::try_from(first + k).ok()?;
                                let kind = if t == b"n" {
                                    XrefKind::InUse(usize::try_from(o).ok()?)
                                } else {
                                    XrefKind::Free
                                };
                                out.push((num, kind));
                                if out.len() > cx.cfg.max_objects * 2 {
                                    return None;
                                }
                            }
                        }
                        Some(Tok::Kw(b"trailer")) => {
                            let d = parse_obj(&mut lx, 0, self.max_depth)?;
                            return Some((out, d.as_dict()?.clone()));
                        }
                        _ => {
                            lx.pos = save;
                            return None;
                        }
                    }
                }
            }
            if let Some(&i) = by_offset.get(&base) {
                let e = &self.entries[i];
                let d = e.dict()?.clone();
                if !d.is_type(b"XRef") {
                    return None;
                }
                let Ok(Content::Data(raw)) = self.stream(i, cx) else {
                    return None;
                };
                let w: Vec<usize> = d
                    .get(b"W")
                    .and_then(Obj::as_array)?
                    .iter()
                    .map(|o| o.as_int().unwrap_or(0).clamp(0, 8) as usize)
                    .collect();
                if w.len() < 3 {
                    return None;
                }
                let size = d.get(b"Size").and_then(Obj::as_int).unwrap_or(0).max(0);
                let index: Vec<i64> = d
                    .get(b"Index")
                    .and_then(Obj::as_array)
                    .map(|a| a.iter().filter_map(Obj::as_int).collect())
                    .unwrap_or_else(|| vec![0, size]);
                let rec = w[0] + w[1] + w[2];
                if rec == 0 {
                    return None;
                }
                let field = |b: &[u8]| b.iter().fold(0u64, |a, &x| a << 8 | u64::from(x));
                let mut out = Vec::new();
                let mut pos = 0usize;
                for pair in index.chunks(2) {
                    let (first, count) = (pair[0], *pair.get(1).unwrap_or(&0));
                    if first < 0 || count < 0 {
                        return None;
                    }
                    for k in 0..count {
                        let Some(r) = raw.get(pos..pos + rec) else {
                            break;
                        };
                        pos += rec;
                        let t = if w[0] == 0 { 1 } else { field(&r[..w[0]]) };
                        let f2 = field(&r[w[0]..w[0] + w[1]]);
                        let f3 = field(&r[w[0] + w[1]..]);
                        let num = u32::try_from(first + k).ok()?;
                        let kind = match t {
                            0 => XrefKind::Free,
                            1 => XrefKind::InUse(usize::try_from(f2).ok()?),
                            2 => XrefKind::Compressed(
                                u32::try_from(f2).ok()?,
                                u32::try_from(f3).ok()?,
                            ),
                            _ => continue,
                        };
                        out.push((num, kind));
                        if out.len() > cx.cfg.max_objects * 2 {
                            return None;
                        }
                    }
                }
                return Some((out, d));
            }
        }
        None
    }

    /// All trailer dictionaries in the file (classic `trailer` keywords and
    /// xref streams), and a recovered trailer when the xref chain failed.
    fn collect_trailers(&mut self) {
        let data = self.data;
        let mut found = Vec::new();
        for p in memmem::find_iter(data, b"trailer") {
            let mut lx = Lexer::new(data, p + 7);
            if let Some(Obj::Dict(d)) = parse_obj(&mut lx, 0, self.max_depth) {
                found.push(d);
            }
        }
        for e in &self.entries {
            if let Some(d) = e.dict() {
                if d.is_type(b"XRef") {
                    found.push(d.clone());
                }
            }
        }
        if self.trailer.get(b"Root").is_none() {
            // Recovery: the last trailer with /Root, else the catalog.
            for d in found.iter().rev() {
                for (k, v) in &d.0 {
                    if !self.trailer.has(k) {
                        self.trailer.0.push((k.clone(), v.clone()));
                    }
                }
                if self.trailer.has(b"Root") {
                    break;
                }
            }
            if !self.trailer.has(b"Root") {
                let cat = self
                    .effective
                    .iter()
                    .filter(|(_, &i)| {
                        self.entries[i]
                            .dict()
                            .is_some_and(|d| d.is_type(b"Catalog"))
                    })
                    .map(|(&n, &i)| (n, self.entries[i].gen))
                    .max();
                if let Some((n, g)) = cat {
                    self.trailer.0.push((b"Root".to_vec(), Obj::Ref(n, g)));
                }
            }
        }
        found.push(self.trailer.clone());
        self.trailers = found;
    }

    /// The current definition of object `num`.
    pub(crate) fn get(&self, num: u32) -> Option<&Entry> {
        self.effective.get(&num).map(|&i| &self.entries[i])
    }

    /// Follows references (bounded).
    pub(crate) fn deref<'s>(&'s self, o: &'s Obj) -> &'s Obj {
        let mut cur = o;
        for _ in 0..32 {
            match cur {
                Obj::Ref(n, _) => match self.get(*n) {
                    Some(e) => cur = &e.obj,
                    None => return &Obj::Null,
                },
                _ => return cur,
            }
        }
        &Obj::Null
    }

    pub(crate) fn dict<'s>(&'s self, o: &'s Obj) -> Option<&'s Dict> {
        self.deref(o).as_dict()
    }

    pub(crate) fn get_in<'s>(&'s self, d: &'s Dict, k: &[u8]) -> &'s Obj {
        d.get(k).map_or(&Obj::Null, |o| self.deref(o))
    }

    /// Entry index behind a reference (current definition).
    pub(crate) fn ref_index(&self, o: &Obj) -> Option<usize> {
        match o {
            Obj::Ref(n, _) => self.effective.get(n).copied(),
            _ => None,
        }
    }

    /// Decodes the stream of entry `i` (cached; bounded by the document
    /// budget).
    pub(crate) fn stream(&self, i: usize, cx: &mut Ctx<'_>) -> Result<Content, StreamError> {
        if let Some(r) = self.cache.borrow().get(&i) {
            return r.clone();
        }
        let r = self.decode_stream(i, cx);
        // Large streams are not cached (memory).
        let small = match &r {
            Ok(Content::Data(d)) | Ok(Content::Image { data: d, .. }) => d.len() < 4 * 1024 * 1024,
            Err(_) => true,
        };
        if small {
            self.cache.borrow_mut().insert(i, r.clone());
        }
        r
    }

    fn decode_stream(&self, i: usize, cx: &mut Ctx<'_>) -> Result<Content, StreamError> {
        let e = &self.entries[i];
        let Some(range) = e.stream.clone() else {
            return Err(StreamError::Unsupported("not a stream".into()));
        };
        let d = e.dict().cloned().unwrap_or_default();
        let raw = &self.data[range];
        let filters = self.filter_list(&d);
        let limit = usize::try_from(cx.stream_budget()).unwrap_or(usize::MAX);
        let mut partial = false;
        let out = filters::decode(raw, &filters, limit, &mut partial);
        match out {
            Ok(Decoded::Data(v)) => {
                if cx.charge(v.len() as u64).is_err() {
                    return Err(StreamError::TooLarge);
                }
                Ok(Content::Data(Rc::new(v)))
            }
            Ok(Decoded::Image { codec, data }) => {
                if cx.charge(data.len() as u64).is_err() {
                    return Err(StreamError::TooLarge);
                }
                Ok(Content::Image {
                    codec,
                    data: Rc::new(data),
                })
            }
            Err(FilterError::TooLarge) => Err(StreamError::TooLarge),
            Err(FilterError::Unsupported(f)) => Err(StreamError::Unsupported(f)),
        }
    }

    /// `/Filter` + `/DecodeParms` as a list.
    pub(crate) fn filter_list(&self, d: &Dict) -> Vec<(Vec<u8>, Option<Dict>)> {
        let f = self.get_in(d, b"Filter");
        let p = d
            .get(b"DecodeParms")
            .or_else(|| d.get(b"DP"))
            .map_or(&Obj::Null, |o| self.deref(o));
        let names: Vec<Vec<u8>> = match f {
            Obj::Name(n) => vec![n.clone()],
            Obj::Array(a) => a
                .iter()
                .filter_map(|o| self.deref(o).as_name().map(<[u8]>::to_vec))
                .collect(),
            _ => Vec::new(),
        };
        let parms: Vec<Option<Dict>> = match p {
            Obj::Dict(d) => vec![Some(d.clone())],
            Obj::Array(a) => a.iter().map(|o| self.dict(o).cloned()).collect(),
            _ => Vec::new(),
        };
        names
            .into_iter()
            .enumerate()
            .map(|(k, n)| (n, parms.get(k).cloned().flatten()))
            .collect()
    }

    /// Indices of entries that are not the current definition of their
    /// number (earlier revisions, freed objects).
    pub(crate) fn is_current(&self, i: usize) -> bool {
        self.effective.get(&self.entries[i].num) == Some(&i)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::document::test_ctx;

    fn nodes(o: &Obj) -> usize {
        match o {
            Obj::Array(a) => 1 + a.iter().map(nodes).sum::<usize>(),
            Obj::Dict(d) => 1 + d.0.iter().map(|(_, v)| nodes(v)).sum::<usize>(),
            _ => 1,
        }
    }

    /// An object stream whose header lists `members` objects at the same
    /// offset, in front of one array of `ints` integers.
    fn objstm_pdf(members: usize, ints: usize, step: usize) -> Vec<u8> {
        let mut head = String::new();
        for k in 0..members {
            head.push_str(&format!("{} {} ", 10 + k, k * step));
        }
        let first = head.len();
        let body = format!("[{}]", "0 ".repeat(ints));
        let stm = format!("{head}{body}");
        let z = miniz_oxide::deflate::compress_to_vec_zlib(stm.as_bytes(), 9);
        let mut out = b"%PDF-1.5\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n2 0 obj\n<< /Type /Pages /Kids [] /Count 0 >>\nendobj\n".to_vec();
        out.extend(
            format!(
                "3 0 obj\n<< /Type /ObjStm /N {members} /First {first} /Filter /FlateDecode /Length {} >>\nstream\n",
                z.len()
            )
            .as_bytes(),
        );
        out.extend(&z);
        out.extend(b"\nendstream\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n");
        out
    }

    /// Every byte of an object stream is parsed at most once, whatever
    /// offsets its header lists; well-formed members are all kept.
    #[test]
    fn object_stream_members_parse_each_byte_once() {
        let ints = 10_000;
        for (members, step) in [(1000, 0), (1000, 2)] {
            let pdf = objstm_pdf(members, ints, step);
            assert!(pdf.len() < 8 * 1024, "{}", pdf.len());
            let total = test_ctx(|cx| {
                let s = Store::open(&pdf, 0, cx).expect("store");
                s.entries.iter().map(|e| nodes(&e.obj)).sum::<usize>()
            });
            // One array, plus a node per listed member.
            assert!(
                total <= ints + 2 * members + 16,
                "{members}/{step}: {total} nodes"
            );
        }
        // A well-formed stream keeps every member.
        let mut head = String::new();
        let mut body = String::new();
        for k in 0..5 {
            head.push_str(&format!("{} {} ", 10 + k, body.len()));
            body.push_str(&format!("<< /K {k} /A [1 2 3] >> "));
        }
        let stm = format!("{head}{body}");
        let mut pdf = b"%PDF-1.5\n".to_vec();
        pdf.extend(
            format!(
                "3 0 obj\n<< /Type /ObjStm /N 5 /First {} /Length {} >>\nstream\n{stm}\nendstream\nendobj\n",
                head.len(),
                stm.len()
            )
            .as_bytes(),
        );
        test_ctx(|cx| {
            let s = Store::open(&pdf, 0, cx).expect("store");
            for k in 0..5u32 {
                let d = s.get(10 + k).and_then(Entry::dict).expect("member");
                assert_eq!(d.get(b"K").and_then(Obj::as_int), Some(i64::from(k)));
                assert_eq!(
                    d.get(b"A").and_then(Obj::as_array).map(<[Obj]>::len),
                    Some(3)
                );
            }
        });
    }
}
