//! Native FLAC: ID3 tags around the stream (some taggers add them), the
//! metadata blocks (walked here: limits, text) and the frames (decoded by
//! Symphonia, see [`super::codec`]).
//!
//! Metadata: at most [`MAX_BLOCKS`] blocks, each inside the file (a
//! block that overruns it refuses the item), `STREAMINFO` first and only
//! once. `VORBIS_COMMENT` fields, `PICTURE` descriptions, the `CUESHEET`
//! catalogue number and the readable text of `APPLICATION`, reserved and
//! non-zero `PADDING` blocks go to the detectors; pictures are dropped
//! uninspected (like ID3 `APIC`); nothing of it is forwarded. The total
//! sample count of `STREAMINFO` is checked against the duration limit
//! before decoding. Bytes between or after the frames that no frame
//! covers raise `media.trailing_data` (beyond [`codec::JUNK_TOLERANCE`]).

use super::codec::{self, Container};
use super::tags::{self, TagInfo};
use super::{Decoded, Limits};
use crate::deadline::Deadline;
use crate::image::meta::{utf8_or_latin1, MetaSink};
use crate::{MediaError, MediaKind, Signal};

/// Most metadata blocks.
pub(crate) const MAX_BLOCKS: usize = 1024;
const STREAMINFO: u8 = 0;
/// Shortest readable run taken from binary metadata blocks.
const BLOCK_TEXT_RUN: usize = 8;

fn bad(reason: &str) -> MediaError {
    MediaError::decode(MediaKind::Audio, format!("FLAC: {reason}"))
}

/// One metadata block (native FLAC, or a header packet of Ogg FLAC).
/// `first`: the first block, which must be `STREAMINFO`. Non-standard
/// blocks are named in `unknown`.
pub(crate) fn block(
    ty: u8,
    body: &[u8],
    first: bool,
    limits: &Limits,
    sink: &mut MetaSink,
    info: &mut TagInfo,
    unknown: &mut Vec<String>,
) -> Result<(), MediaError> {
    if first != (ty == STREAMINFO) {
        return Err(bad(if first {
            "the first metadata block is not STREAMINFO"
        } else {
            "a second STREAMINFO block"
        }));
    }
    let mut note = |name: String| {
        if unknown.len() < 8 && !unknown.contains(&name) {
            unknown.push(name);
        }
    };
    match ty {
        STREAMINFO => {
            let Some(si) = body.get(..34) else {
                return Err(bad("STREAMINFO is truncated"));
            };
            let rate =
                (u32::from(si[10]) << 12) | (u32::from(si[11]) << 4) | u32::from(si[12] >> 4);
            let total = (u64::from(si[13] & 0x0f) << 32)
                | u64::from(u32::from_be_bytes([si[14], si[15], si[16], si[17]]));
            // 0 = unknown total.
            if rate > 0 && total > 0 {
                limits.check_duration(total, rate)?;
            }
        }
        1 => {
            if body.iter().any(|&c| c != 0) {
                if let Some(t) = tags::text_runs(body, BLOCK_TEXT_RUN) {
                    sink.push("flac", "padding", &t);
                }
                note("non-zero PADDING".into());
            }
        }
        2 => {
            let id: String = body
                .get(..4)
                .map(|i| {
                    i.iter()
                        .map(|&c| {
                            if c.is_ascii_graphic() {
                                char::from(c)
                            } else {
                                '?'
                            }
                        })
                        .collect()
                })
                .unwrap_or_default();
            if let Some(t) = tags::text_runs(body.get(4..).unwrap_or(&[]), BLOCK_TEXT_RUN) {
                sink.push("flac", &format!("application:{id}"), &t);
            }
            note(format!("APPLICATION {id}"));
        }
        3 => {} // SEEKTABLE
        4 => tags::vorbis_comments(body, "flac", sink, info),
        5 => {
            // CUESHEET: the media catalogue number (128 bytes of ASCII).
            if let Some(c) = body.get(..128) {
                let end = c.iter().position(|&x| x == 0).unwrap_or(c.len());
                sink.push("flac", "cuesheet", &utf8_or_latin1(&c[..end]));
            }
        }
        6 => tags::flac_picture(body, "flac", sink, info),
        127 => return Err(bad("invalid metadata block type 127")),
        other => {
            if let Some(t) = tags::text_runs(body, BLOCK_TEXT_RUN) {
                sink.push("flac", &format!("block{other}"), &t);
            }
            note(format!("metadata block type {other}"));
        }
    }
    Ok(())
}

/// Walks the metadata blocks after the `fLaC` marker: the offset (in `d`)
/// where the frames start.
fn metadata(
    d: &[u8],
    limits: &Limits,
    sink: &mut MetaSink,
    info: &mut TagInfo,
    unknown: &mut Vec<String>,
) -> Result<usize, MediaError> {
    let mut off = 0usize;
    for n in 0..MAX_BLOCKS {
        let Some(h) = d.get(off..off + 4) else {
            return Err(bad("the metadata is truncated"));
        };
        let last = h[0] & 0x80 != 0;
        let ty = h[0] & 0x7f;
        let len = (usize::from(h[1]) << 16) | (usize::from(h[2]) << 8) | usize::from(h[3]);
        let Some(body) = d.get(off + 4..off + 4 + len) else {
            return Err(bad("a metadata block overruns the file"));
        };
        block(ty, body, n == 0, limits, sink, info, unknown)?;
        off += 4 + len;
        if last {
            return Ok(off);
        }
    }
    Err(bad(&format!("more than {MAX_BLOCKS} metadata blocks")))
}

pub(crate) fn decode(
    b: &[u8],
    limits: &Limits,
    sink: &mut MetaSink,
    signals: &mut Vec<Signal>,
    deadline: Deadline,
) -> Result<Decoded, MediaError> {
    let mut info = TagInfo::default();
    let (start, end) = codec::strip_tags(b, sink, &mut info);
    let stream = &b[start..end];
    let Some(meta) = stream.strip_prefix(b"fLaC") else {
        return Err(bad("no fLaC marker"));
    };
    let mut unknown = Vec::new();
    let frames_at = 4 + metadata(meta, limits, sink, &mut info, &mut unknown)?;
    codec::report_unknown("non-standard FLAC metadata", &unknown, signals);
    let dm = codec::decode(stream, Container::Flac, limits, deadline)?;
    codec::report(&dm, "FLAC", &info, signals);
    let frames = stream.get(frames_at..).unwrap_or(&[]);
    codec::report_media_junk(
        dm.unreferenced(frames.len(), 0),
        dm.junk_tolerance(),
        "between or after the FLAC frames are not audio",
        &[frames],
        sink,
        signals,
    );
    Ok(dm.decoded)
}
