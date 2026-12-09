//! Ogg: the page structure (walked here: limits, CRC, streams, header
//! packets, junk) and one Vorbis or FLAC stream (decoded by Symphonia,
//! see [`super::codec`]).
//!
//! * At most [`MAX_PAGES`] pages; every page's CRC is checked. A page that
//!   fails it is skipped by the decoder too: its readable text is
//!   extracted and `media.audio_truncated` raised.
//! * Exactly one audio stream (Vorbis or FLAC). Opus and Speex streams,
//!   video streams (Theora, Dirac, VP8), chained or multiplexed audio
//!   streams are refused. Other streams (Skeleton, Kate, ...) are dropped
//!   with `media.unknown_chunks`; their readable text is extracted.
//! * The comment header (Vorbis) or metadata blocks (FLAC) go to the
//!   detectors (see [`super::tags::vorbis_comments`], [`super::flac`]).
//! * Bytes that are not pages (between pages, after the last one) and
//!   pages of undeclared streams raise `media.trailing_data`; their
//!   readable text is extracted.

use super::codec::{self, Container};
use super::flac;
use super::format::OggCodec;
use super::tags::{self, TagInfo};
use super::{Decoded, Limits};
use crate::deadline::Deadline;
use crate::image::meta::MetaSink;
use crate::{MediaError, MediaKind, Signal};

/// Most pages in one item (64 KiB pages hold ~1 h of audio in a few
/// thousand; tiny pages cannot exceed this within the input size limit).
pub(crate) const MAX_PAGES: u64 = 1 << 20;
/// Header packets collected per stream (Vorbis 3, FLAC 1 + its blocks).
const MAX_HEADER_PACKETS: usize = 1 + flac::MAX_BLOCKS;
/// Shortest readable run taken from junk and dropped streams.
const JUNK_TEXT_RUN: usize = 8;

const CRC_TABLE: [u32; 256] = {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut r = (i as u32) << 24;
        let mut k = 0;
        while k < 8 {
            r = if r & 0x8000_0000 != 0 {
                (r << 1) ^ 0x04c1_1db7
            } else {
                r << 1
            };
            k += 1;
        }
        t[i] = r;
        i += 1;
    }
    t
};

pub(crate) fn crc_update(mut crc: u32, data: &[u8]) -> u32 {
    for &b in data {
        crc = (crc << 8) ^ CRC_TABLE[((crc >> 24) as u8 ^ b) as usize];
    }
    crc
}

/// One page, bounds-checked.
#[derive(Debug)]
struct Page<'a> {
    len: usize,
    flags: u8,
    serial: u32,
    segments: &'a [u8],
    body: &'a [u8],
    crc_ok: bool,
}

fn page(b: &[u8], off: usize) -> Option<Page<'_>> {
    let h = b.get(off..off.checked_add(27)?)?;
    if &h[..4] != b"OggS" || h[4] != 0 {
        return None;
    }
    let nseg = usize::from(h[26]);
    let segments = b.get(off + 27..off + 27 + nseg)?;
    let body_len: usize = segments.iter().map(|&s| usize::from(s)).sum();
    let body_start = off + 27 + nseg;
    let body = b.get(body_start..body_start + body_len)?;
    let stored = u32::from_le_bytes([h[22], h[23], h[24], h[25]]);
    let mut crc = crc_update(0, &h[..22]);
    crc = crc_update(crc, &[0; 4]);
    crc = crc_update(crc, &h[26..]);
    crc = crc_update(crc, segments);
    crc = crc_update(crc, body);
    Some(Page {
        len: 27 + nseg + body_len,
        flags: h[5],
        serial: u32::from_le_bytes([h[14], h[15], h[16], h[17]]),
        segments,
        body,
        crc_ok: crc == stored,
    })
}

/// Whether a valid page header at `off` declares more bytes than remain.
fn page_cut(b: &[u8], off: usize) -> bool {
    let Some(h) = b.get(off..off + 27) else {
        return true;
    };
    if h[4] != 0 {
        return false;
    }
    let nseg = usize::from(h[26]);
    match b.get(off + 27..off + 27 + nseg) {
        None => true,
        Some(t) => off + 27 + nseg + t.iter().map(|&s| usize::from(s)).sum::<usize>() > b.len(),
    }
}

#[derive(Debug)]
struct Stream {
    serial: u32,
    codec: OggCodec,
    /// Complete header packets so far (audio streams only).
    headers: Vec<Vec<u8>>,
    /// The packet being assembled.
    partial: Vec<u8>,
    /// Header packets wanted (FLAC: from its first packet).
    wanted: usize,
}

impl Stream {
    fn collecting(&self) -> bool {
        matches!(self.codec, OggCodec::Vorbis | OggCodec::Flac) && self.headers.len() < self.wanted
    }

    /// Adds the packets of one page while header packets are wanted.
    fn add(&mut self, p: &Page<'_>) {
        if p.flags & 0x01 == 0 {
            // Not a continuation: a packet left open by the previous page
            // was cut off.
            self.partial.clear();
        }
        let mut pos = 0usize;
        for &seg in p.segments {
            if !self.collecting() {
                return;
            }
            let n = usize::from(seg);
            self.partial
                .extend_from_slice(p.body.get(pos..pos + n).unwrap_or(&[]));
            pos += n;
            if seg < 255 {
                let packet = std::mem::take(&mut self.partial);
                if self.headers.is_empty() && self.codec == OggCodec::Flac {
                    // 0x7f "FLAC" major minor, number of header packets
                    // (big endian, 0 = unknown), "fLaC", STREAMINFO.
                    let n = packet
                        .get(7..9)
                        .map_or(0, |c| usize::from(u16::from_be_bytes([c[0], c[1]])));
                    self.wanted = if n == 0 {
                        MAX_HEADER_PACKETS
                    } else {
                        (1 + n).min(MAX_HEADER_PACKETS)
                    };
                }
                if self.codec == OggCodec::Flac
                    && !self.headers.is_empty()
                    && packet.first() == Some(&0xff)
                {
                    // An audio frame: the headers are complete.
                    self.wanted = self.headers.len();
                    return;
                }
                self.headers.push(packet);
            }
        }
    }
}

fn unsupported(detected: &'static str, reason: String) -> MediaError {
    MediaError::UnsupportedFormat {
        kind: MediaKind::Audio,
        detected: Some(detected),
        reason,
    }
}

/// What the page walk found.
struct Walk {
    audio: Option<Stream>,
    /// (offset, length) of bytes that are not pages of a declared stream.
    junk: Vec<(usize, usize)>,
    junk_bytes: u64,
    bad_crc: u64,
    dropped: Vec<String>,
    /// The file ends inside a page.
    truncated: bool,
    /// Where the complete pages end (the decoder gets only those).
    end: usize,
}

fn walk(b: &[u8], sink: &mut MetaSink, deadline: Deadline) -> Result<Walk, MediaError> {
    let mut streams: Vec<Stream> = Vec::new();
    let mut audio_serials: Vec<u32> = Vec::new();
    let mut w = Walk {
        audio: None,
        junk: Vec::new(),
        junk_bytes: 0,
        bad_crc: 0,
        dropped: Vec::new(),
        truncated: false,
        end: b.len(),
    };
    let add_junk = |w: &mut Walk, off: usize, len: usize| {
        let d = &b[off..off + len];
        if d.iter().any(|&c| c != 0) {
            w.junk_bytes += len as u64;
            if w.junk.len() < 64 {
                w.junk.push((off, len));
            }
        }
    };
    let mut pos = 0usize;
    let mut pages = 0u64;
    let mut seen_data_page = false;
    while pos < b.len() {
        if pages.is_multiple_of(1024) {
            deadline.check("audio:decode")?;
        }
        let Some(p) = page(b, pos) else {
            if b[pos..].starts_with(b"OggS") && page_cut(b, pos) {
                // The file ends inside this page (truncated download or
                // recording): not junk.
                w.truncated = true;
                w.end = pos;
                break;
            }
            // Not a page: junk up to the next capture pattern.
            let next =
                memchr::memmem::find(&b[pos + 1..], b"OggS").map_or(b.len(), |i| pos + 1 + i);
            add_junk(&mut w, pos, next - pos);
            pos = next;
            continue;
        };
        pages += 1;
        if pages > MAX_PAGES {
            return Err(MediaError::decode(
                MediaKind::Audio,
                format!("Ogg: more than {MAX_PAGES} pages"),
            ));
        }
        if !p.crc_ok {
            w.bad_crc += 1;
            if let Some(t) = tags::text_runs(p.body, JUNK_TEXT_RUN) {
                sink.push("trailer", "appended", &t);
            }
            pos += p.len;
            continue;
        }
        if p.flags & 0x02 != 0 {
            // Beginning of a stream: its codec from the first packet.
            if streams.iter().any(|s| s.serial == p.serial) {
                return Err(MediaError::decode(
                    MediaKind::Audio,
                    "Ogg: a stream begins twice",
                ));
            }
            let first_len = p
                .segments
                .iter()
                .position(|&s| s < 255)
                .map_or(p.body.len(), |i| {
                    p.segments[..=i].iter().map(|&s| usize::from(s)).sum()
                });
            let codec = OggCodec::of(p.body.get(..first_len).unwrap_or(&[]));
            match codec {
                OggCodec::Video => {
                    return Err(unsupported(
                        "video/ogg",
                        "the Ogg file has a video stream: video is not accepted".into(),
                    ))
                }
                OggCodec::Opus => {
                    return Err(unsupported(
                        "audio/ogg; codecs=opus",
                        format!(
                            "Opus audio is not supported. Send {}",
                            super::format::ACCEPTED
                        ),
                    ))
                }
                OggCodec::Speex => {
                    return Err(unsupported(
                        "audio/ogg; codecs=speex",
                        format!(
                            "Speex audio is not supported. Send {}",
                            super::format::ACCEPTED
                        ),
                    ))
                }
                OggCodec::Vorbis | OggCodec::Flac => {
                    audio_serials.push(p.serial);
                    if audio_serials.len() > 1 || seen_data_page {
                        return Err(unsupported(
                            "audio/ogg",
                            "Ogg files with several audio streams (chained or multiplexed) are not supported".into(),
                        ));
                    }
                }
                OggCodec::Other => {
                    let name = match p.body.get(..8) {
                        Some(b"fishead\0") => "skeleton",
                        Some(m) if m.starts_with(b"\x80kate") => "kate",
                        _ => "unknown",
                    };
                    if !w.dropped.iter().any(|d| d == name) {
                        w.dropped.push(name.to_string());
                    }
                }
            }
            streams.push(Stream {
                serial: p.serial,
                codec,
                headers: Vec::new(),
                partial: Vec::new(),
                wanted: 3,
            });
        } else {
            seen_data_page = true;
        }
        match streams.iter_mut().find(|s| s.serial == p.serial) {
            None => add_junk(&mut w, pos, p.len),
            Some(s) if matches!(s.codec, OggCodec::Other) => {
                if let Some(t) = tags::text_runs(p.body, JUNK_TEXT_RUN) {
                    sink.push("ogg", "dropped-stream", &t);
                }
            }
            Some(s) => s.add(&p),
        }
        pos += p.len;
    }
    let serial = audio_serials.first().copied();
    w.audio = streams.into_iter().find(|s| Some(s.serial) == serial);
    Ok(w)
}

pub(crate) fn decode(
    b: &[u8],
    limits: &Limits,
    sink: &mut MetaSink,
    signals: &mut Vec<Signal>,
    deadline: Deadline,
) -> Result<Decoded, MediaError> {
    let w = walk(b, sink, deadline)?;
    let Some(audio) = w.audio else {
        return Err(unsupported(
            "audio/ogg",
            format!(
                "the Ogg file has no Vorbis or FLAC stream. Send {}",
                super::format::ACCEPTED
            ),
        ));
    };
    let mut info = TagInfo::default();
    let mut unknown = Vec::new();
    match audio.codec {
        OggCodec::Vorbis => {
            if let Some(c) = audio
                .headers
                .get(1)
                .and_then(|p| p.strip_prefix(b"\x03vorbis"))
            {
                tags::vorbis_comments(c, "vorbis", sink, &mut info);
            }
        }
        _ => {
            // First packet: 13-byte mapping header, then the STREAMINFO
            // block; then one metadata block per packet.
            for (i, p) in audio.headers.iter().enumerate() {
                let blk = if i == 0 { p.get(13..) } else { Some(&p[..]) };
                let Some(blk) = blk.filter(|b| b.len() >= 4) else {
                    return Err(MediaError::decode(
                        MediaKind::Audio,
                        "Ogg FLAC: a truncated header packet",
                    ));
                };
                flac::block(
                    blk[0] & 0x7f,
                    &blk[4..],
                    i == 0,
                    limits,
                    sink,
                    &mut info,
                    &mut unknown,
                )?;
            }
        }
    }
    codec::report_unknown("non-standard FLAC metadata", &unknown, signals);
    let streams: Vec<String> = w.dropped.iter().map(|d| format!("{d} stream")).collect();
    codec::report_unknown("non-audio Ogg streams", &streams, signals);
    let dm = codec::decode(&b[..w.end], Container::Ogg, limits, deadline)?;
    codec::report(&dm, "Ogg", &info, signals);
    if w.truncated && !dm.cut_short {
        signals.push(Signal::new(
            "media.audio_truncated",
            crate::Severity::Low,
            "the Ogg file ends inside a page (the complete pages were inspected)",
        ));
    }
    if w.bad_crc > 0 {
        signals.push(Signal::new(
            "media.audio_truncated",
            crate::Severity::Low,
            format!(
                "{} Ogg page(s) failed their checksum and were skipped (their readable text was extracted)",
                w.bad_crc
            ),
        ));
    }
    if w.junk_bytes > 0 {
        let regions: Vec<&[u8]> = w.junk.iter().map(|&(o, n)| &b[o..o + n]).collect();
        codec::report_junk(
            w.junk_bytes,
            "of the Ogg file are not pages of its audio stream",
            &regions,
            JUNK_TEXT_RUN,
            sink,
            signals,
        );
    }
    Ok(dm.decoded)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc_matches_the_ogg_polynomial() {
        // CRC-32/OGG ("123456789") = 0x89a1897f.
        assert_eq!(crc_update(0, b"123456789"), 0x89a1_897f);
    }
}
