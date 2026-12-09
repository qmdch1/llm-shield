//! MP4 / M4A (ISO base media file format, QuickTime): the box structure
//! (walked here: limits, tracks, metadata text, junk) and the first audio
//! track (decoded by Symphonia, see [`super::codec`]).
//!
//! * Limits: every box inside its parent (an overrun refuses the item;
//!   only a truncated top-level `mdat` is tolerated, with
//!   `media.audio_truncated`), at most [`MAX_DEPTH`] levels and
//!   [`MAX_BOXES`] boxes.
//! * Tracks: a video track (`mdia` `hdlr` `vide`, `pict` or `auxv`, or a
//!   visual sample entry) makes the file video, which is refused. Without an audio track the
//!   item is refused. Further audio tracks and non-audio tracks (text,
//!   timecode, hint, ...) are dropped with `media.unknown_chunks`.
//!   Encrypted audio is refused.
//! * Metadata text (iTunes `ilst` items, QuickTime / 3GPP `udta` strings,
//!   XMP, readable `free` boxes) goes to the detectors; cover art (`covr`,
//!   image data atoms) is dropped uninspected like ID3 `APIC`; none of it
//!   is forwarded.
//! * Unknown top-level boxes with a payload raise `media.unknown_chunks`
//!   (their readable text is extracted); bytes after the last box and
//!   media data (`mdat`) that no packet of any track covers raise
//!   `media.trailing_data` (beyond [`codec::JUNK_TOLERANCE`]), with the
//!   readable text extracted.

use super::codec::{self, Container};
use super::tags::{self, TagInfo};
use super::{Decoded, Limits};
use crate::deadline::Deadline;
use crate::image::meta::{latin1, parse_xmp, utf8_or_latin1, MetaSink};
use crate::{MediaError, MediaKind, Severity, Signal};

/// Deepest box nesting (an `ilst` value sits at depth 6 in `moov`).
pub(crate) const MAX_DEPTH: u32 = 16;
/// Most boxes in one file.
pub(crate) const MAX_BOXES: usize = 10_000;
const XMP_UUID: [u8; 16] = [
    0xbe, 0x7a, 0xcf, 0xcb, 0x97, 0xa9, 0x42, 0xe8, 0x9c, 0x71, 0x99, 0x94, 0x91, 0xe3, 0xaf, 0xac,
];
/// Shortest readable run taken from binary boxes.
const BOX_TEXT_RUN: usize = 8;
/// Visual sample entries (a track with one is video whatever its handler).
const VISUAL: &[&[u8; 4]] = &[
    b"avc1", b"avc2", b"avc3", b"avc4", b"hvc1", b"hev1", b"mp4v", b"vp08", b"vp09", b"av01",
    b"encv", b"s263", b"jpeg", b"mjp2", b"dvh1", b"dvhe", b"vvc1", b"vvi1",
];

fn bad(reason: impl Into<String>) -> MediaError {
    MediaError::decode(MediaKind::Audio, format!("MP4: {}", reason.into()))
}

fn be16(b: &[u8], off: usize) -> Option<usize> {
    Some(usize::from(u16::from_be_bytes(
        b.get(off..off + 2)?.try_into().ok()?,
    )))
}

fn be32(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(off..off + 4)?.try_into().ok()?))
}

fn be64(b: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_be_bytes(b.get(off..off + 8)?.try_into().ok()?))
}

/// Printable name of a box type.
fn name(t: [u8; 4]) -> String {
    t.iter()
        .map(|&c| {
            if c.is_ascii_graphic() || c == b' ' {
                char::from(c)
            } else if c == 0xa9 {
                '©'
            } else {
                '?'
            }
        })
        .collect()
}

fn plausible_type(t: [u8; 4]) -> bool {
    t.iter()
        .all(|&c| c.is_ascii_alphanumeric() || c == b' ' || c == 0xa9 || c == b'-' || c == b'_')
}

/// A box header at `off` (within `end`): (type, payload range end,
/// payload start). `Ok(None)` when fewer than 8 bytes are left.
#[derive(Debug, Clone, Copy)]
struct BoxHeader {
    typ: [u8; 4],
    payload: usize,
    end: usize,
    /// The declared size ran past `end` (clamped).
    overrun: bool,
}

fn header(b: &[u8], off: usize, end: usize) -> Option<BoxHeader> {
    if end.saturating_sub(off) < 8 {
        return None;
    }
    let size32 = be32(b, off)?;
    let typ: [u8; 4] = b.get(off + 4..off + 8)?.try_into().ok()?;
    let (size, payload) = match size32 {
        0 => ((end - off) as u64, off + 8),
        1 => (be64(b, off + 8)?, off + 16),
        n => (u64::from(n), off + 8),
    };
    let hdr = (payload - off) as u64;
    if size < hdr {
        return None;
    }
    let declared_end = (off as u64).saturating_add(size);
    let overrun = declared_end > end as u64;
    Some(BoxHeader {
        typ,
        payload,
        end: if overrun { end } else { declared_end as usize },
        overrun,
    })
}

#[derive(Debug, Default)]
struct Track {
    handler: Option<[u8; 4]>,
    entry: Option<[u8; 4]>,
}

impl Track {
    fn video(&self) -> bool {
        // Video, image sequences and their auxiliary (alpha, depth) tracks.
        matches!(self.handler.as_ref(), Some(b"vide" | b"pict" | b"auxv"))
            || self.entry.is_some_and(|e| VISUAL.contains(&&e))
    }

    fn audio(&self) -> bool {
        !self.video() && self.handler == Some(*b"soun")
    }
}

struct Walker<'a, 's> {
    b: &'a [u8],
    sink: &'s mut MetaSink,
    info: TagInfo,
    boxes: usize,
    tracks: Vec<Track>,
    current: Option<Track>,
    moov: bool,
    mdat: Vec<(usize, usize)>,
    mdat_truncated: bool,
    unknown: Vec<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Ctx {
    Plain,
    /// Children of a track's `mdia` (its `hdlr` names the track type).
    Mdia,
    Udta,
    Ilst,
}

impl Walker<'_, '_> {
    fn note(&mut self, what: String) {
        if self.unknown.len() < 8 && !self.unknown.contains(&what) {
            self.unknown.push(what);
        }
    }

    fn count(&mut self) -> Result<(), MediaError> {
        self.boxes += 1;
        if self.boxes > MAX_BOXES {
            return Err(bad(format!("more than {MAX_BOXES} boxes")));
        }
        Ok(())
    }

    /// Children of a container box: `[start, end)`.
    fn children(
        &mut self,
        start: usize,
        end: usize,
        depth: u32,
        ctx: Ctx,
    ) -> Result<(), MediaError> {
        if depth > MAX_DEPTH {
            return Err(bad(format!("boxes nested deeper than {MAX_DEPTH} levels")));
        }
        let mut off = start;
        while off < end {
            let Some(h) = header(self.b, off, end) else {
                // A short remainder: QuickTime ends some lists with a
                // 32-bit zero. Anything else is malformed.
                if self.b[off..end].iter().all(|&c| c == 0) && end - off < 8 {
                    break;
                }
                return Err(bad("a box with an invalid size"));
            };
            if h.overrun {
                return Err(bad(format!("box {} overruns its parent", name(h.typ))));
            }
            self.count()?;
            self.child(h, depth, ctx)?;
            off = h.end;
        }
        Ok(())
    }

    fn child(&mut self, h: BoxHeader, depth: u32, ctx: Ctx) -> Result<(), MediaError> {
        let b = self.b;
        let p = &b[h.payload..h.end];
        if ctx == Ctx::Ilst {
            return self.ilst_item(h, depth);
        }
        match &h.typ {
            b"trak" => {
                let prev = self.current.replace(Track::default());
                self.children(h.payload, h.end, depth + 1, Ctx::Plain)?;
                if let Some(t) = std::mem::replace(&mut self.current, prev) {
                    self.tracks.push(t);
                }
            }
            b"mdia" => self.children(h.payload, h.end, depth + 1, Ctx::Mdia)?,
            b"minf" | b"stbl" | b"dinf" | b"edts" | b"mvex" | b"moof" | b"traf" | b"tref"
            | b"sinf" | b"schi" => self.children(h.payload, h.end, depth + 1, Ctx::Plain)?,
            b"udta" => self.children(h.payload, h.end, depth + 1, Ctx::Udta)?,
            b"meta" => {
                // ISO meta is a full box; QuickTime's has no version and
                // flags (its first child follows at once).
                let skip = if p.get(4..8) == Some(b"hdlr") { 0 } else { 4 };
                self.children((h.payload + skip).min(h.end), h.end, depth + 1, Ctx::Plain)?
            }
            b"ilst" => self.children(h.payload, h.end, depth + 1, Ctx::Ilst)?,
            b"hdlr" if ctx == Ctx::Mdia => {
                // version/flags, pre_defined, handler type.
                if let (Some(t), Some(handler)) = (
                    self.current.as_mut(),
                    p.get(8..12).and_then(|s| <[u8; 4]>::try_from(s).ok()),
                ) {
                    if t.handler.is_none() {
                        t.handler = Some(handler);
                    }
                }
            }
            b"stsd" => {
                // version/flags, entry count, then sample entries.
                if let (Some(t), Some(e)) = (
                    self.current.as_mut(),
                    p.get(12..16).and_then(|s| <[u8; 4]>::try_from(s).ok()),
                ) {
                    t.entry.get_or_insert(e);
                }
            }
            b"uuid" => {
                if p.get(..16) == Some(&XMP_UUID[..]) {
                    parse_xmp(&p[16..], "xmp", self.sink);
                }
            }
            b"XMP_" => parse_xmp(p, "xmp", self.sink),
            b"free" | b"skip" | b"wide" => {
                if let Some(t) = tags::text_runs(p, BOX_TEXT_RUN) {
                    self.sink.push("mp4", "free", &t);
                }
            }
            t if ctx == Ctx::Udta => self.udta_string(*t, p),
            _ => {}
        }
        Ok(())
    }

    /// A text-bearing `udta` child: QuickTime `©xxx` strings (16-bit
    /// length, 16-bit language, text), 3GPP asset strings (version/flags,
    /// language, UTF-8 or UTF-16 text), anything else by readable runs.
    fn udta_string(&mut self, t: [u8; 4], p: &[u8]) {
        let field = name(t);
        let text = if t[0] == 0xa9 {
            be16(p, 0).and_then(|n| p.get(4..4 + n)).map(utf8_or_latin1)
        } else if matches!(
            &t,
            b"titl" | b"auth" | b"dscp" | b"perf" | b"gnre" | b"cprt" | b"albm" | b"kywd" | b"loci"
        ) {
            p.get(6..).map(|s| {
                if let Some(u) = s.strip_prefix(b"\xfe\xff") {
                    let units: Vec<u16> = u
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .map(|c| u16::from_be_bytes(*c))
                        .collect();
                    String::from_utf16_lossy(&units)
                } else {
                    let end = s.iter().position(|&c| c == 0).unwrap_or(s.len());
                    utf8_or_latin1(&s[..end])
                }
            })
        } else if &t == b"name" {
            Some(utf8_or_latin1(p))
        } else {
            tags::text_runs(p, BOX_TEXT_RUN)
        };
        if let Some(text) = text {
            self.sink.push("mp4", &field, &text);
        }
    }

    /// One `ilst` item: its `data` atoms (and `mean` / `name` for
    /// free-form `----` items).
    fn ilst_item(&mut self, item: BoxHeader, depth: u32) -> Result<(), MediaError> {
        if depth > MAX_DEPTH {
            return Err(bad(format!("boxes nested deeper than {MAX_DEPTH} levels")));
        }
        let mut field = name(item.typ);
        let mut off = item.payload;
        while off < item.end {
            let Some(h) = header(self.b, off, item.end) else {
                break;
            };
            if h.overrun {
                return Err(bad(format!("box {} overruns its parent", name(h.typ))));
            }
            self.count()?;
            let b = self.b;
            let p = &b[h.payload..h.end];
            match &h.typ {
                b"name" => {
                    field = utf8_or_latin1(p.get(4..).unwrap_or(&[]))
                        .chars()
                        .take(48)
                        .collect();
                }
                b"data" => {
                    // Type indicator (version 0 + 24-bit type), locale, value.
                    let ty = be32(p, 0).unwrap_or(0) & 0x00ff_ffff;
                    let value = p.get(8..).unwrap_or(&[]);
                    match ty {
                        _ if &item.typ == b"covr" => self.info.binary("mp4 cover art"),
                        13 | 14 | 27 => self.info.binary("mp4 picture"),
                        1 | 4 => self.sink.push("mp4", &field, &utf8_or_latin1(value)),
                        2 | 5 => {
                            let units: Vec<u16> = value
                                .as_chunks::<2>()
                                .0
                                .iter()
                                .map(|c| u16::from_be_bytes(*c))
                                .collect();
                            self.sink
                                .push("mp4", &field, &String::from_utf16_lossy(&units));
                        }
                        3 => self.sink.push("mp4", &field, &latin1(value)),
                        // Implicit / binary: text only when it reads as text.
                        0 => {
                            if let Some(t) = super::wav::readable_text(value) {
                                self.sink.push("mp4", &field, &t);
                            }
                        }
                        _ => {} // integers, dates, ...
                    }
                }
                _ => {}
            }
            off = h.end;
        }
        Ok(())
    }
}

/// Name of what an `ftyp` file without audio is, for refusals.
fn brand_kind(b: &[u8]) -> &'static str {
    match b.get(8..12) {
        Some(b"heic" | b"heix" | b"hevc" | b"hevx" | b"mif1" | b"msf1" | b"heim" | b"heis") => {
            "image/heic"
        }
        Some(b"avif" | b"avis") => "image/avif",
        _ => "video/mp4",
    }
}

pub(crate) fn decode(
    b: &[u8],
    limits: &Limits,
    sink: &mut MetaSink,
    signals: &mut Vec<Signal>,
    deadline: Deadline,
) -> Result<Decoded, MediaError> {
    let mut w = Walker {
        b,
        sink,
        info: TagInfo::default(),
        boxes: 0,
        tracks: Vec::new(),
        current: None,
        moov: false,
        mdat: Vec::new(),
        mdat_truncated: false,
        unknown: Vec::new(),
    };
    let mut off = 0usize;
    let mut tail: Option<usize> = None;
    // A top-level mdat running past the end of the file (truncated).
    let mut cut_mdat: Option<usize> = None;
    while off < b.len() {
        let h = match header(b, off, b.len()) {
            Some(h) if plausible_type(h.typ) => h,
            _ => {
                tail = Some(off);
                break;
            }
        };
        w.count()?;
        if h.overrun && &h.typ != b"mdat" {
            if &h.typ == b"moov" {
                return Err(bad("the moov box is truncated"));
            }
            // A box running past the end: not part of the structure.
            tail = Some(off);
            break;
        }
        let p = &b[h.payload..h.end];
        match &h.typ {
            b"ftyp" | b"mfra" | b"sidx" | b"styp" | b"ssix" | b"prft" | b"emsg" | b"pdin" => {}
            b"moov" => {
                if w.moov {
                    return Err(bad("two moov boxes"));
                }
                w.moov = true;
                w.children(h.payload, h.end, 1, Ctx::Plain)?;
            }
            b"moof" | b"meta" | b"free" | b"skip" | b"wide" | b"uuid" | b"udta" => {
                w.child(h, 0, Ctx::Plain)?;
            }
            b"mdat" => {
                w.mdat.push((h.payload, h.end));
                if h.overrun {
                    w.mdat_truncated = true;
                    cut_mdat = Some(off);
                }
            }
            t => {
                let n = name(*t);
                if p.iter().any(|&c| c != 0) {
                    if let Some(text) = tags::text_runs(p, BOX_TEXT_RUN) {
                        w.sink.push("mp4", &n, &text);
                    }
                    w.note(format!("top-level box {n}"));
                }
            }
        }
        off = h.end;
    }
    deadline.check("audio:decode")?;
    if !w.moov {
        return Err(bad("no moov box (not an MP4 file, or truncated)"));
    }
    if w.tracks.iter().any(Track::video) {
        return Err(MediaError::UnsupportedFormat {
            kind: MediaKind::Audio,
            detected: Some("video/mp4"),
            reason: format!(
                "the MP4 has a video track: video is not accepted, only audio-only MP4 / M4A. Send {}",
                super::format::ACCEPTED
            ),
        });
    }
    let audio = w.tracks.iter().filter(|t| t.audio()).count();
    if audio == 0 {
        return Err(MediaError::UnsupportedFormat {
            kind: MediaKind::Audio,
            detected: Some(brand_kind(b)),
            reason: "the MP4 file has no audio track".into(),
        });
    }
    if w.tracks
        .iter()
        .any(|t| t.audio() && matches!(t.entry.as_ref(), Some(b"enca" | b"drms")))
    {
        return Err(MediaError::UnsupportedFormat {
            kind: MediaKind::Audio,
            detected: Some("audio/mp4"),
            reason: "encrypted (DRM-protected) MP4 audio cannot be inspected".into(),
        });
    }
    let mut dropped: Vec<String> = Vec::new();
    if audio > 1 {
        dropped.push(format!(
            "{} further audio track(s) (only the first is inspected and forwarded)",
            audio - 1
        ));
    }
    for t in w.tracks.iter().filter(|t| !t.audio()) {
        let h = t.handler.map_or_else(|| "unknown".to_string(), name);
        let d = format!("{h} track");
        if !dropped.contains(&d) {
            dropped.push(d);
        }
    }
    let Walker {
        sink,
        info,
        mdat,
        mdat_truncated,
        unknown,
        ..
    } = w;
    codec::report_unknown("non-standard MP4 boxes", &unknown, signals);
    codec::report_unknown("non-audio MP4 content", &dropped, signals);

    // Symphonia reads no sample of an mdat box that claims more bytes than
    // the file has: give it the box with its actual size (the samples that
    // lie past the end are then reported as a truncated stream).
    let patched;
    let data = match cut_mdat {
        Some(at) => {
            let mut v = b.to_vec();
            let actual = (b.len() - at) as u64;
            if be32(b, at) == Some(1) {
                v[at + 8..at + 16].copy_from_slice(&actual.to_be_bytes());
            } else {
                let n = u32::try_from(actual).map_err(|_| bad("mdat too large"))?;
                v[at..at + 4].copy_from_slice(&n.to_be_bytes());
            }
            patched = v;
            &patched[..]
        }
        None => b,
    };
    let dm = codec::decode(data, Container::Mp4, limits, deadline)?;
    codec::report(&dm, "MP4", &info, signals);
    if mdat_truncated && !dm.cut_short {
        signals.push(Signal::new(
            "media.audio_truncated",
            Severity::Low,
            "the MP4 media data is shorter than its box declares (the samples present were inspected)",
        ));
    }
    let regions: Vec<&[u8]> = mdat.iter().map(|&(s, e)| &b[s..e]).collect();
    let mdat_len: usize = regions.iter().map(|r| r.len()).sum();
    codec::report_media_junk(
        dm.unreferenced(mdat_len, 0),
        dm.junk_tolerance(),
        "of the MP4 media data belong to no track",
        &regions,
        sink,
        signals,
    );
    if let Some(t) = tail {
        let rest = &b[t..];
        if rest.iter().any(|&c| c != 0) {
            codec::report_junk(
                rest.len() as u64,
                "after the last MP4 box",
                &[rest],
                BOX_TEXT_RUN,
                sink,
                signals,
            );
        }
    }
    Ok(dm.decoded)
}
