//! MP3: tag stripping (ID3v2 at the start, APEv2 / ID3v1 at the end) and
//! decoding with `nanomp3-core` (a safe Rust port of minimp3), downmixed
//! to mono.
//!
//! Only MPEG layer III is decoded (the crate is built without layer I/II).
//! The sample rate must stay constant over the stream (a change is refused:
//! no legitimate encoder does it, and resampling pieces separately would
//! complicate the pipeline). Bytes that are not MPEG frames (between or
//! after frames, beyond what decoders skip normally) are reported and their
//! readable text is extracted.

use nanomp3_core::{DecodeError, Decoder, MAX_SAMPLES_PER_FRAME};

use super::tags::{self, TagInfo};
use super::wav::readable_text;
use super::{Decoded, Limits};
use crate::deadline::Deadline;
use crate::image::meta::MetaSink;
use crate::{MediaError, MediaKind, Severity, Signal};

/// Junk tolerated without a signal (encoder padding, a stray partial frame).
const JUNK_TOLERANCE: usize = 2048;

pub(crate) fn decode(
    b: &[u8],
    limits: &Limits,
    sink: &mut MetaSink,
    signals: &mut Vec<Signal>,
    deadline: Deadline,
) -> Result<Decoded, MediaError> {
    let mut info = TagInfo::default();
    // Leading ID3v2 tags (possibly several, possibly zero-padded).
    let mut start = 0usize;
    for _ in 0..8 {
        match tags::parse_id3v2(&b[start..], sink, &mut info) {
            Some(n) => start = start.saturating_add(n).min(b.len()),
            None => break,
        }
        start += b[start..]
            .iter()
            .take(4096)
            .take_while(|&&c| c == 0)
            .count();
    }
    // Trailing ID3v1 and APEv2.
    let mut end = b.len();
    if end >= start + 128 && &b[end - 128..end - 125] == b"TAG" {
        tags::parse_id3v1(&b[end - 128..end], sink);
        end -= 128;
    }
    if let Some(ape) = tags::parse_ape(&b[start..end], sink, &mut info) {
        end = start + ape;
    }
    if !info.binary.is_empty() {
        signals.push(Signal::new(
            "media.audio_binary_metadata",
            Severity::Low,
            format!(
                "binary metadata dropped without inspection: {}",
                info.binary.join(", ")
            ),
        ));
    }

    let mut dec = Decoder::new();
    let mut pcm = vec![0f32; MAX_SAMPLES_PER_FRAME];
    let mut mono: Vec<f32> = Vec::new();
    let mut energy = [0f64; 2];
    let mut mono_energy = 0f64;
    let mut rate: Option<u32> = None;
    let mut max_channels = 1u16;
    let mut data = &b[start..end];
    let mut pos = start;
    let mut junk: Vec<(usize, usize)> = Vec::new();
    let mut junk_total = 0usize;
    let mut corrupt = 0usize;
    let mut frames = 0usize;
    let mut decoded_any = false;
    while !data.is_empty() {
        if frames.is_multiple_of(256) {
            deadline.check("audio:decode")?;
        }
        frames += 1;
        let (consumed, res) = dec.decode(data, &mut pcm);
        if consumed == 0 {
            break;
        }
        match res {
            Ok(fi) => {
                if fi.layer != 3 {
                    return Err(MediaError::UnsupportedFormat {
                        kind: MediaKind::Audio,
                        detected: Some("audio/mpeg"),
                        reason: format!("MPEG layer {} audio is not supported", fi.layer),
                    });
                }
                match rate {
                    None => {
                        if !(super::MIN_RATE..=super::MAX_RATE).contains(&fi.sample_rate) {
                            return Err(MediaError::UnsupportedFormat {
                                kind: MediaKind::Audio,
                                detected: Some("audio/mpeg"),
                                reason: format!("MP3 sample rate {} Hz", fi.sample_rate),
                            });
                        }
                        rate = Some(fi.sample_rate);
                    }
                    Some(r) if r != fi.sample_rate => {
                        return Err(MediaError::decode(
                            MediaKind::Audio,
                            format!(
                                "MP3 sample rate changes mid-stream ({r} -> {} Hz)",
                                fi.sample_rate
                            ),
                        ));
                    }
                    Some(_) => {}
                }
                let ch = usize::from(fi.channels.num());
                max_channels = max_channels.max(u16::from(fi.channels.num()));
                let n = fi.samples_produced;
                // Checked before appending, so the buffer never exceeds the
                // limit.
                limits.check_duration((mono.len() + n) as u64, fi.sample_rate)?;
                for f in pcm[..n * ch].chunks_exact(ch) {
                    let m = if ch == 2 {
                        energy[0] += f64::from(f[0] * f[0]);
                        energy[1] += f64::from(f[1] * f[1]);
                        0.5 * (f[0] + f[1])
                    } else {
                        energy[0] += f64::from(f[0] * f[0]);
                        energy[1] += f64::from(f[0] * f[0]);
                        f[0]
                    };
                    let m = if m.is_finite() { m } else { 0.0 };
                    mono_energy += f64::from(m * m);
                    mono.push(m);
                }
                decoded_any = true;
            }
            Err(DecodeError::NoFrame) => {
                // Bytes that are not frames. At the very end this is the
                // decoder giving up on the last (partial) frame.
                if junk.len() < 64 {
                    junk.push((pos, consumed));
                }
                junk_total += consumed;
            }
            Err(DecodeError::ReservoirUnavailable(_)) => {}
            Err(DecodeError::Corrupt(_)) => corrupt += 1,
            Err(DecodeError::UnsupportedLayer(fi)) => {
                return Err(MediaError::UnsupportedFormat {
                    kind: MediaKind::Audio,
                    detected: Some("audio/mpeg"),
                    reason: format!("MPEG layer {} audio is not supported", fi.layer),
                });
            }
            Err(_) => corrupt += 1,
        }
        pos += consumed;
        data = &data[consumed.min(data.len())..];
    }
    let Some(rate) = rate.filter(|_| decoded_any && !mono.is_empty()) else {
        return Err(MediaError::decode(
            MediaKind::Audio,
            "no decodable MP3 frames",
        ));
    };
    if junk_total > JUNK_TOLERANCE {
        signals.push(Signal::new(
            "media.trailing_data",
            Severity::Medium,
            format!("{junk_total} bytes in the MP3 stream are not audio frames (stripped)"),
        ));
        for &(o, n) in &junk {
            if n >= 16 {
                if let Some(s) = readable_text(&b[o..o + n]) {
                    sink.push("trailer", "appended", &s);
                }
            }
        }
    }
    if corrupt > 0 {
        signals.push(Signal::new(
            "media.audio_truncated",
            Severity::Low,
            format!("{corrupt} corrupt MP3 frame(s) were skipped (the rest was inspected)"),
        ));
    }
    let channels = max_channels;
    let channel_energy = if channels == 2 {
        energy.to_vec()
    } else {
        vec![energy[0]]
    };
    Ok(Decoded {
        rate,
        channels,
        mono,
        channel_energy,
        mono_energy,
    })
}
