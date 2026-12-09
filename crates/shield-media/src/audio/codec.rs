//! Demuxing and decoding of FLAC, Ogg (Vorbis, FLAC), MP4 / M4A (AAC-LC,
//! ALAC) and ADTS AAC with Symphonia (pure Rust, `forbid(unsafe_code)`),
//! downmixed to mono.
//!
//! The container modules ([`super::flac`], [`super::ogg`], [`super::mp4`],
//! [`super::adts`]) walk the structure themselves first (limits, metadata
//! text, video tracks, junk) and hand the byte range to this module, which
//! only decodes. Hardening on top of Symphonia's own (bounded table
//! pre-allocation, no allocation from untrusted lengths beyond the input):
//!
//! * the [`Deadline`] every 64 packets, at most [`MAX_PACKETS`] packets and
//!   the duration limit before any decoded block is appended (and from the
//!   container's declared length before decoding starts);
//! * the sample rate (8..=192 kHz) and channel count (1..=8) must stay
//!   constant over the stream (a change is refused, as for MP3);
//! * demuxer errors end the stream after a few consecutive ones (what was
//!   decoded is inspected and forwarded, the rest is reported by the
//!   container module as unreferenced data), packets that fail to decode
//!   are skipped and counted;
//! * a panic inside Symphonia is caught and refuses the item
//!   (`panic = "unwind"` is kept in every profile for this reason).

use std::io::Cursor;
use std::panic::{catch_unwind, AssertUnwindSafe};

use symphonia_core::codecs::audio::well_known::{
    CODEC_ID_AAC, CODEC_ID_AC3, CODEC_ID_ALAC, CODEC_ID_EAC3, CODEC_ID_FLAC, CODEC_ID_MP1,
    CODEC_ID_MP2, CODEC_ID_MP3, CODEC_ID_OPUS, CODEC_ID_SPEEX, CODEC_ID_VORBIS,
};
use symphonia_core::codecs::audio::{AudioCodecId, AudioDecoder, AudioDecoderOptions};
use symphonia_core::codecs::CodecParameters;
use symphonia_core::errors::Error as SymError;
use symphonia_core::formats::{FormatOptions, FormatReader};
use symphonia_core::io::{MediaSourceStream, MediaSourceStreamOptions, ReadOnlySource};

use super::tags::{self, TagInfo};
use super::{Decoded, Limits, MAX_CHANNELS, MAX_RATE, MIN_RATE};
use crate::deadline::Deadline;
use crate::image::meta::MetaSink;
use crate::{MediaError, MediaKind, Severity, Signal};

/// Most packets read from one item (all tracks). An hour of the smallest
/// legitimate packets (Vorbis short blocks at 8 kHz) is ~225 000.
pub(crate) const MAX_PACKETS: u64 = 1_000_000;
/// Consecutive demuxer errors after which the stream is considered ended.
const MAX_DEMUX_ERRORS: u32 = 8;
/// Bytes outside the packets tolerated without a signal (encoder padding,
/// a stray partial frame), as for MP3.
pub(crate) const JUNK_TOLERANCE: u64 = 2048;
/// Shortest run of readable characters taken from media data whose junk
/// position is not known exactly (compressed audio essentially never
/// contains 32 printable characters in a row).
pub(crate) const MEDIA_TEXT_RUN: usize = 32;

/// The container to demux.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Container {
    Flac,
    Ogg,
    Mp4,
    Adts,
}

impl Container {
    fn name(self) -> &'static str {
        match self {
            Self::Flac => "FLAC",
            Self::Ogg => "Ogg",
            Self::Mp4 => "MP4",
            Self::Adts => "ADTS AAC",
        }
    }

    fn mime(self) -> &'static str {
        match self {
            Self::Flac => "audio/flac",
            Self::Ogg => "audio/ogg",
            Self::Mp4 => "audio/mp4",
            Self::Adts => "audio/aac",
        }
    }
}

/// Decoded audio and what the demuxer saw.
#[derive(Debug)]
pub(crate) struct Demuxed {
    pub decoded: Decoded,
    /// Bytes of every packet the demuxer returned (all tracks): the part
    /// of the media data that belongs to a track.
    pub packet_bytes: u64,
    /// Packets returned (all tracks).
    pub packets: u64,
    /// Largest packet.
    pub max_packet: u64,
    /// Packets of the decoded track that failed to decode (skipped).
    pub corrupt: u64,
    /// The demuxer stopped on errors or a truncated file before the end.
    pub cut_short: bool,
}

fn unsupported(c: Container, reason: String) -> MediaError {
    MediaError::UnsupportedFormat {
        kind: MediaKind::Audio,
        detected: Some(c.mime()),
        reason,
    }
}

fn codec_name(id: AudioCodecId) -> String {
    let name = match id {
        CODEC_ID_AAC => "AAC",
        CODEC_ID_ALAC => "ALAC",
        CODEC_ID_FLAC => "FLAC",
        CODEC_ID_VORBIS => "Vorbis",
        CODEC_ID_OPUS => "Opus",
        CODEC_ID_SPEEX => "Speex",
        CODEC_ID_MP1 | CODEC_ID_MP2 | CODEC_ID_MP3 => "MPEG audio",
        CODEC_ID_AC3 => "AC-3",
        CODEC_ID_EAC3 => "E-AC-3",
        other => return format!("{other:?}"),
    };
    name.to_string()
}

fn supported(id: AudioCodecId) -> bool {
    matches!(
        id,
        CODEC_ID_AAC | CODEC_ID_ALAC | CODEC_ID_FLAC | CODEC_ID_VORBIS
    )
}

/// Demuxes `data` as `container` and decodes its first supported audio
/// track to mono. Panics inside the decoder refuse the item.
pub(crate) fn decode(
    data: &[u8],
    container: Container,
    limits: &Limits,
    deadline: Deadline,
) -> Result<Demuxed, MediaError> {
    match catch_unwind(AssertUnwindSafe(|| {
        decode_inner(data, container, limits, deadline)
    })) {
        Ok(r) => r,
        Err(_) => Err(MediaError::decode(
            MediaKind::Audio,
            format!("the {} decoder failed on malformed input", container.name()),
        )),
    }
}

fn open<'a>(data: &'a [u8], container: Container) -> Result<Box<dyn FormatReader + 'a>, SymError> {
    let mss = MediaSourceStream::new(
        Box::new(Cursor::new(data)),
        MediaSourceStreamOptions::default(),
    );
    let opts = FormatOptions::default();
    Ok(match container {
        Container::Flac => Box::new(symphonia_bundle_flac::FlacReader::try_new(mss, opts)?),
        Container::Ogg => match symphonia_format_ogg::OggReader::try_new(mss, opts) {
            Ok(r) => Box::new(r),
            // The reader probes the end of a seekable stream for its
            // length and fails on a file that stops before the last page
            // of its stream: read such a file front to back instead (the
            // length is then checked while decoding).
            Err(SymError::IoError(_)) => {
                let unseekable = MediaSourceStream::new(
                    Box::new(ReadOnlySource::new(Cursor::new(data))),
                    MediaSourceStreamOptions::default(),
                );
                Box::new(symphonia_format_ogg::OggReader::try_new(
                    unseekable,
                    FormatOptions::default(),
                )?)
            }
            Err(e) => return Err(e),
        },
        Container::Mp4 => Box::new(symphonia_format_isomp4::IsoMp4Reader::try_new(mss, opts)?),
        Container::Adts => Box::new(symphonia_codec_aac::AdtsReader::try_new(mss, opts)?),
    })
}

fn decode_inner(
    data: &[u8],
    container: Container,
    limits: &Limits,
    deadline: Deadline,
) -> Result<Demuxed, MediaError> {
    let name = container.name();
    let mut reader = open(data, container).map_err(|e| match e {
        SymError::Unsupported(what) => unsupported(container, format!("{name}: {what}")),
        other => MediaError::decode(MediaKind::Audio, format!("{name}: {other}")),
    })?;
    deadline.check("audio:decode")?;
    let tracks = reader.tracks();
    if tracks
        .iter()
        .any(|t| matches!(t.codec_params, Some(CodecParameters::Video(_))))
    {
        return Err(MediaError::UnsupportedFormat {
            kind: MediaKind::Audio,
            detected: Some("video/mp4"),
            reason: format!("the {name} file has a video track: video is not accepted"),
        });
    }
    let audio = |t: &&symphonia_core::formats::Track| match &t.codec_params {
        Some(CodecParameters::Audio(a)) => Some(a.codec),
        _ => None,
    };
    let Some(track) = tracks
        .iter()
        .find(|t| audio(t).is_some_and(supported))
        .cloned()
    else {
        return Err(match tracks.iter().find_map(|t| audio(&t)) {
            Some(codec) => unsupported(
                container,
                format!(
                    "{name} audio coded as {} is not supported (AAC-LC, ALAC, FLAC and Vorbis are)",
                    codec_name(codec)
                ),
            ),
            None => MediaError::decode(MediaKind::Audio, format!("{name} without an audio track")),
        });
    };
    let Some(CodecParameters::Audio(params)) = &track.codec_params else {
        return Err(MediaError::Internal(
            "audio track without parameters".into(),
        ));
    };
    // The declared length, before any decoding (exact for FLAC, Ogg and
    // MP4; the ADTS reader only estimates it from a few frames).
    let exact_frames = track.num_frames.filter(|_| container != Container::Adts);
    if let (Some(frames), Some(rate)) = (exact_frames, params.sample_rate) {
        if rate > 0 {
            limits.check_duration(frames, rate)?;
        }
    }
    // Packets never hold more than the file (plus slack for headers that
    // demuxers strip or repeat): bounds the copying a sample table whose
    // entries overlap could cause.
    let max_packet_bytes = (data.len() as u64).saturating_mul(2) + (64 << 10);
    let opts = AudioDecoderOptions::default();
    let made: Result<Box<dyn AudioDecoder>, SymError> = match params.codec {
        CODEC_ID_AAC => {
            symphonia_codec_aac::AacDecoder::try_new(params, &opts).map(|d| Box::new(d) as _)
        }
        CODEC_ID_ALAC => {
            symphonia_codec_alac::AlacDecoder::try_new(params, &opts).map(|d| Box::new(d) as _)
        }
        CODEC_ID_FLAC => {
            symphonia_bundle_flac::FlacDecoder::try_new(params, &opts).map(|d| Box::new(d) as _)
        }
        CODEC_ID_VORBIS => {
            symphonia_codec_vorbis::VorbisDecoder::try_new(params, &opts).map(|d| Box::new(d) as _)
        }
        other => {
            return Err(unsupported(
                container,
                format!("{} audio is not supported", codec_name(other)),
            ))
        }
    };
    let codec = codec_name(params.codec);
    let mut dec = made.map_err(|e| match e {
        SymError::Unsupported(what) => unsupported(
            container,
            format!(
                "this {codec} stream is not supported ({what}); AAC must be AAC-LC (HE-AAC v1 is decoded as its AAC-LC core) with 1 or 2 channels"
            ),
        ),
        other => MediaError::decode(MediaKind::Audio, format!("{codec}: {other}")),
    })?;

    let track_id = track.id;
    let mut mono: Vec<f32> = Vec::new();
    let mut energy: Vec<f64> = Vec::new();
    let mut mono_energy = 0f64;
    let mut spec: Option<(u32, usize)> = None;
    let mut tmp: Vec<f32> = Vec::new();
    let (mut packets, mut packet_bytes, mut corrupt) = (0u64, 0u64, 0u64);
    let mut max_packet = 0u64;
    let mut unsupported_packets = 0u64;
    let mut demux_errors = 0u32;
    let mut cut_short = false;
    loop {
        if packets.is_multiple_of(64) {
            deadline.check("audio:decode")?;
        }
        let pkt = match reader.next_packet() {
            Ok(Some(p)) => p,
            Ok(None) => break,
            Err(SymError::ResetRequired) => {
                return Err(unsupported(
                    container,
                    format!("the {name} stream changes its tracks mid-stream (chained streams)"),
                ))
            }
            Err(SymError::IoError(_)) => {
                // Truncated: the data present was inspected.
                cut_short = true;
                break;
            }
            Err(_) => {
                demux_errors += 1;
                if demux_errors >= MAX_DEMUX_ERRORS {
                    cut_short = true;
                    break;
                }
                continue;
            }
        };
        demux_errors = 0;
        packets += 1;
        if packets > MAX_PACKETS {
            return Err(MediaError::too_large("packets", MAX_PACKETS, packets));
        }
        packet_bytes += pkt.data.len() as u64;
        max_packet = max_packet.max(pkt.data.len() as u64);
        if packet_bytes > max_packet_bytes {
            return Err(MediaError::decode(
                MediaKind::Audio,
                format!("{name}: the packets reference more data than the file holds"),
            ));
        }
        if pkt.track_id != track_id {
            continue;
        }
        let buf = match dec.decode(&pkt) {
            Ok(buf) => buf,
            Err(SymError::ResetRequired) => {
                return Err(unsupported(
                    container,
                    format!("the {codec} stream changes its parameters mid-stream"),
                ))
            }
            Err(SymError::Unsupported(_)) => {
                unsupported_packets += 1;
                corrupt += 1;
                continue;
            }
            Err(_) => {
                corrupt += 1;
                continue;
            }
        };
        let frames = buf.frames();
        if frames == 0 {
            continue;
        }
        let rate = buf.spec().rate();
        let ch = buf.spec().channels().count();
        if check_spec(&mut spec, rate, ch, container, &codec)? {
            energy = vec![0f64; ch];
        }
        // Checked before appending, so the buffer never exceeds the limit.
        limits.check_duration((mono.len() + frames) as u64, rate)?;
        buf.copy_to_vec_interleaved::<f32>(&mut tmp);
        let inv = 1.0 / ch as f32;
        mono.reserve(frames);
        for f in tmp.chunks_exact(ch) {
            let mut sum = 0f32;
            for (e, &v) in energy.iter_mut().zip(f) {
                let v = if v.is_finite() { v } else { 0.0 };
                *e += f64::from(v * v);
                sum += v;
            }
            let m = sum * inv;
            mono_energy += f64::from(m * m);
            mono.push(m);
        }
    }
    // An end-of-file error after every declared frame was decoded is
    // trailing data, not a truncated stream.
    if exact_frames.is_some_and(|n| n > 0 && mono.len() as u64 >= n) {
        cut_short = false;
    }
    let Some((rate, ch)) = spec.filter(|_| !mono.is_empty()) else {
        return Err(if unsupported_packets > 0 {
            unsupported(
                container,
                format!("this {codec} stream uses features that are not supported"),
            )
        } else {
            MediaError::decode(MediaKind::Audio, format!("no decodable {codec} audio"))
        });
    };
    Ok(Demuxed {
        decoded: Decoded {
            rate,
            channels: u16::try_from(ch).unwrap_or(MAX_CHANNELS),
            mono,
            channel_energy: energy,
            mono_energy,
        },
        packet_bytes,
        packets,
        max_packet,
        corrupt,
        cut_short,
    })
}

/// Checks the sample rate and channel count of a decoded block: within
/// range for the first block (`Ok(true)`), unchanged afterwards.
pub(crate) fn check_spec(
    spec: &mut Option<(u32, usize)>,
    rate: u32,
    ch: usize,
    container: Container,
    codec: &str,
) -> Result<bool, MediaError> {
    match *spec {
        None => {
            if !(MIN_RATE..=MAX_RATE).contains(&rate) {
                return Err(unsupported(
                    container,
                    format!("{codec} sample rate {rate} Hz ({MIN_RATE}..={MAX_RATE} accepted)"),
                ));
            }
            if ch == 0 || ch > usize::from(MAX_CHANNELS) {
                return Err(unsupported(
                    container,
                    format!("{codec} with {ch} channels (1..={MAX_CHANNELS} accepted)"),
                ));
            }
            *spec = Some((rate, ch));
            Ok(true)
        }
        Some((r, c)) if r != rate || c != ch => Err(MediaError::decode(
            MediaKind::Audio,
            format!(
                "{codec} stream changes mid-stream ({r} Hz x {c} -> {rate} Hz x {ch} channels)"
            ),
        )),
        Some(_) => Ok(false),
    }
}

impl Demuxed {
    /// Bytes of `region_len` (the part of the file that holds the packets,
    /// plus `per_packet` header bytes for each) that no packet covers.
    pub(crate) fn unreferenced(&self, region_len: usize, per_packet: u64) -> u64 {
        (region_len as u64)
            .saturating_sub(self.packet_bytes)
            .saturating_sub(self.packets.saturating_mul(per_packet))
    }

    /// Junk tolerated without a signal: a truncated file ends with a
    /// partial packet, which is not junk.
    pub(crate) fn junk_tolerance(&self) -> u64 {
        JUNK_TOLERANCE + if self.cut_short { self.max_packet } else { 0 }
    }
}

/// `media.audio_binary_metadata`, `media.audio_truncated` for what the
/// demuxer and decoder reported.
pub(crate) fn report(dm: &Demuxed, name: &str, info: &TagInfo, signals: &mut Vec<Signal>) {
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
    if dm.corrupt > 0 {
        signals.push(Signal::new(
            "media.audio_truncated",
            Severity::Low,
            format!(
                "{} corrupt {name} packet(s) were skipped (the rest was inspected)",
                dm.corrupt
            ),
        ));
    }
    if dm.cut_short {
        signals.push(Signal::new(
            "media.audio_truncated",
            Severity::Low,
            format!(
                "the {name} data is truncated or corrupt after {:.1} s (the decoded part was inspected)",
                dm.decoded.mono.len() as f64 / f64::from(dm.decoded.rate.max(1))
            ),
        ));
    }
}

/// Junk in media data whose position is only known by size (FLAC and
/// ADTS frames, MP4 `mdat`): `unreferenced` bytes no packet covers in
/// `regions`. Reported when over `tolerance`, or when the regions hold
/// readable text (32+ printable characters in a row, which compressed
/// audio does not produce) and anything is unreferenced: the text is then
/// extracted.
pub(crate) fn report_media_junk(
    unreferenced: u64,
    tolerance: u64,
    what: &str,
    regions: &[&[u8]],
    sink: &mut MetaSink,
    signals: &mut Vec<Signal>,
) {
    if unreferenced == 0 {
        return;
    }
    let text: Vec<String> = regions
        .iter()
        .filter_map(|r| tags::text_runs(r, MEDIA_TEXT_RUN))
        .collect();
    if unreferenced > tolerance || !text.is_empty() {
        signals.push(Signal::new(
            "media.trailing_data",
            Severity::Medium,
            format!("{unreferenced} bytes {what} (stripped)"),
        ));
        for t in text {
            sink.push("trailer", "appended", &t);
        }
    }
}

/// `media.trailing_data` for `bytes` outside the known structures; the
/// readable text of `regions` (runs of at least `min_chars`) is extracted.
pub(crate) fn report_junk(
    bytes: u64,
    what: &str,
    regions: &[&[u8]],
    min_chars: usize,
    sink: &mut MetaSink,
    signals: &mut Vec<Signal>,
) {
    signals.push(Signal::new(
        "media.trailing_data",
        Severity::Medium,
        format!("{bytes} bytes {what} (stripped)"),
    ));
    for r in regions {
        if let Some(t) = tags::text_runs(r, min_chars) {
            sink.push("trailer", "appended", &t);
        }
    }
}

/// `media.unknown_chunks` for non-standard structures that were dropped.
pub(crate) fn report_unknown(what: &str, names: &[String], signals: &mut Vec<Signal>) {
    if !names.is_empty() {
        signals.push(Signal::new(
            "media.unknown_chunks",
            Severity::Low,
            format!("{what} (dropped): {}", names.join(", ")),
        ));
    }
}

/// Parses leading ID3v2 tags (possibly several, possibly zero-padded) and
/// trailing ID3v1 / APEv2 tags into `sink`: the range between them.
pub(crate) fn strip_tags(b: &[u8], sink: &mut MetaSink, info: &mut TagInfo) -> (usize, usize) {
    let mut start = 0usize;
    for _ in 0..8 {
        match b
            .get(start..)
            .and_then(|r| tags::parse_id3v2(r, sink, info))
        {
            Some(n) => start = start.saturating_add(n).min(b.len()),
            None => break,
        }
        start += b[start..]
            .iter()
            .take(4096)
            .take_while(|&&c| c == 0)
            .count();
    }
    let mut end = b.len();
    if end >= start + 128 && &b[end - 128..end - 125] == b"TAG" {
        tags::parse_id3v1(&b[end - 128..end], sink);
        end -= 128;
    }
    if let Some(ape) = tags::parse_ape(&b[start..end], sink, info) {
        end = start + ape;
    }
    (start, end)
}
