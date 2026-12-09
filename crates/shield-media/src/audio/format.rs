//! Audio format sniffing (magic bytes only) and declared-type checks.

use crate::sniff;
use crate::{MediaError, MediaKind};

/// Accepted audio containers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AudioType {
    /// RIFF/WAVE with PCM (8/16/24/32-bit integer) or IEEE float samples.
    Wav,
    /// MPEG-1/2/2.5 layer III, optionally with ID3v2/ID3v1/APEv2 tags.
    Mp3,
    /// Native FLAC (`fLaC`), optionally behind ID3v2 / before ID3v1 tags.
    Flac,
    /// Ogg with one Vorbis stream.
    OggVorbis,
    /// Ogg with one FLAC stream (the Ogg FLAC mapping).
    OggFlac,
    /// ISO base media file (MP4 / M4A / 3GP) with an audio track
    /// (AAC-LC or ALAC) and no video track.
    Mp4,
    /// AAC in ADTS frames (`.aac`), optionally with ID3 tags.
    Adts,
}

impl AudioType {
    pub fn mime(self) -> &'static str {
        match self {
            Self::Wav => "audio/wav",
            Self::Mp3 => "audio/mpeg",
            Self::Flac => "audio/flac",
            Self::OggVorbis | Self::OggFlac => "audio/ogg",
            Self::Mp4 => "audio/mp4",
            Self::Adts => "audio/aac",
        }
    }

    fn extensions(self) -> &'static [&'static str] {
        match self {
            Self::Wav => &["wav", "wave"],
            Self::Mp3 => &["mp3", "mpga", "mpeg"],
            Self::Flac => &["flac", "fla"],
            Self::OggVorbis => &["ogg", "oga"],
            Self::OggFlac => &["ogg", "oga", "flac"],
            Self::Mp4 => &["m4a", "mp4", "m4b", "m4r", "3gp", "3ga", "aac"],
            Self::Adts => &["aac", "adts"],
        }
    }

    /// Normalised declared types (see [`normalize_declared`]) that name
    /// this content: the container, or for AAC in MP4 also the codec
    /// (`aac` is what clients commonly call an M4A file); for FLAC in Ogg
    /// also `audio/flac`.
    fn accepts(self, declared: &str) -> bool {
        declared == self.mime()
            || matches!(
                (self, declared),
                (Self::Mp4, "audio/aac") | (Self::OggFlac, "audio/flac")
            )
    }
}

/// The accepted formats, for refusal messages.
pub(crate) const ACCEPTED: &str =
    "WAV (PCM / float), MP3, FLAC, Ogg Vorbis, M4A / MP4 audio (AAC-LC, ALAC) and ADTS AAC";

/// Whether `h` starts with an MPEG audio layer III frame header (valid
/// version, bitrate and sample-rate fields).
pub(crate) fn mp3_frame_header(h: &[u8]) -> bool {
    if h.len() < 4 || h[0] != 0xff || h[1] & 0xe0 != 0xe0 {
        return false;
    }
    let version = (h[1] >> 3) & 3; // 0 = 2.5, 1 = reserved, 2 = 2, 3 = 1
    let layer = (h[1] >> 1) & 3; // 1 = layer III
    let bitrate = h[2] >> 4;
    let rate = (h[2] >> 2) & 3;
    version != 1 && layer == 1 && bitrate != 0xf && rate != 3
}

/// Size of an ID3v2 tag at the start of `b` (header + body + footer).
pub(crate) fn id3v2_len(b: &[u8]) -> Option<usize> {
    if b.len() < 10 || &b[..3] != b"ID3" || b[3] == 0xff || b[4] == 0xff {
        return None;
    }
    if b[6..10].iter().any(|&c| c & 0x80 != 0) {
        return None;
    }
    let size = b[6..10]
        .iter()
        .fold(0usize, |a, &c| (a << 7) | usize::from(c));
    let footer = if b[5] & 0x10 != 0 { 10 } else { 0 };
    Some(10 + size + footer)
}

/// Length of the leading ID3v2 tags of `b` (several, zero padding
/// between them and after the last one included), at most 8 tags.
pub(crate) fn id3v2_prefix_len(b: &[u8]) -> usize {
    let mut off = 0usize;
    for _ in 0..8 {
        let Some(n) = b.get(off..).and_then(id3v2_len) else {
            break;
        };
        off = off.saturating_add(n).min(b.len());
        let rest = b.get(off..).unwrap_or(&[]);
        off += rest.iter().take(4096).take_while(|&&c| c == 0).count();
    }
    off
}

/// ADTS frame header at the start of `h`: (frame length, header length).
/// Requires the sync word, layer 0, a valid sampling-frequency index and
/// a frame length that holds at least the header.
pub(crate) fn adts_header(h: &[u8]) -> Option<(usize, usize)> {
    if h.len() < 7 || h[0] != 0xff || h[1] & 0xf6 != 0xf0 {
        return None;
    }
    let protection_absent = h[1] & 1 == 1;
    let rate_index = (h[2] >> 2) & 0x0f;
    if rate_index >= 12 {
        return None;
    }
    let frame_len =
        (usize::from(h[3] & 3) << 11) | (usize::from(h[4]) << 3) | usize::from(h[5] >> 5);
    let header = if protection_absent { 7 } else { 9 };
    (frame_len > header).then_some((frame_len, header))
}

/// Ogg logical stream codecs, from the first packet of a stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OggCodec {
    Vorbis,
    Flac,
    Opus,
    Speex,
    /// Theora, Dirac, VP8, OGM video.
    Video,
    /// Skeleton, Kate, CMML and other streams without audio.
    Other,
}

impl OggCodec {
    pub(crate) fn of(first_packet: &[u8]) -> Self {
        let p = first_packet;
        if p.starts_with(b"\x01vorbis") {
            Self::Vorbis
        } else if p.starts_with(b"\x7fFLAC") {
            Self::Flac
        } else if p.starts_with(b"OpusHead") {
            Self::Opus
        } else if p.starts_with(b"Speex   ") {
            Self::Speex
        } else if p.starts_with(b"\x80theora")
            || p.starts_with(b"BBCD\0")
            || p.starts_with(b"OVP80")
            || p.starts_with(b"\x01video")
        {
            Self::Video
        } else {
            Self::Other
        }
    }
}

/// Codecs of the streams that begin on the first (BOS) pages of an Ogg
/// file (every stream of a non-chained file starts there).
pub(crate) fn ogg_bos_codecs(b: &[u8]) -> Vec<OggCodec> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while out.len() < 16 {
        let Some(h) = b.get(off..off.saturating_add(27)) else {
            break;
        };
        if &h[..4] != b"OggS" || h[5] & 0x02 == 0 {
            break;
        }
        let nseg = usize::from(h[26]);
        let Some(table) = b.get(off + 27..off + 27 + nseg) else {
            break;
        };
        let body: usize = table.iter().map(|&s| usize::from(s)).sum();
        let first_len: usize = table
            .iter()
            .position(|&s| s < 255)
            .map_or(body, |i| table[..=i].iter().map(|&s| usize::from(s)).sum());
        let start = off + 27 + nseg;
        let Some(first) = b.get(start..start.saturating_add(first_len).min(b.len())) else {
            break;
        };
        out.push(OggCodec::of(first));
        off = start + body;
    }
    out
}

/// The accepted audio type of `b`, by magic bytes only (for Ogg also the
/// codec of its streams, for ADTS a second frame header where the first
/// frame ends).
pub fn audio_type(b: &[u8]) -> Option<AudioType> {
    if b.len() >= 12 && &b[..4] == b"RIFF" && &b[8..12] == b"WAVE" {
        return Some(AudioType::Wav);
    }
    if b.len() >= 12 && &b[4..8] == b"ftyp" {
        // Audio or video is decided by the tracks (mp4.rs): an MP4 with a
        // video track is refused there.
        return Some(AudioType::Mp4);
    }
    if b.starts_with(b"OggS") {
        let codecs = ogg_bos_codecs(b);
        let audio: Vec<OggCodec> = codecs
            .iter()
            .copied()
            .filter(|c| !matches!(c, OggCodec::Other))
            .collect();
        return match audio.as_slice() {
            [OggCodec::Vorbis] => Some(AudioType::OggVorbis),
            [OggCodec::Flac] => Some(AudioType::OggFlac),
            _ => None,
        };
    }
    // Skip (possibly several) ID3v2 tags, then look for a FLAC marker, an
    // MPEG layer III frame or an ADTS frame.
    let off = id3v2_prefix_len(b);
    let rest = b.get(off..).unwrap_or(&[]);
    if rest.starts_with(b"fLaC") {
        return Some(AudioType::Flac);
    }
    if mp3_frame_header(rest) {
        return Some(AudioType::Mp3);
    }
    if let Some((len, _)) = adts_header(rest) {
        // A second header where the first frame ends (or the end of the
        // data): random bytes rarely pass both checks.
        let next = rest.get(len..).unwrap_or(&[]);
        if next.is_empty() || adts_header(next).is_some() {
            return Some(AudioType::Adts);
        }
    }
    None
}

/// Best-effort name of an audio (or other) format that is not accepted.
pub fn identify_other(b: &[u8]) -> Option<&'static str> {
    let starts = |m: &[u8]| b.starts_with(m);
    // Formats that hide behind an ID3v2 tag (FLAC, AAC) are named too.
    let after_id3 = id3v2_len(b).and_then(|n| b.get(n..)).unwrap_or(b);
    if starts(b"fLaC") || after_id3.starts_with(b"fLaC") {
        return Some("audio/flac");
    }
    if starts(b"OggS") {
        let codecs = ogg_bos_codecs(b);
        return Some(if codecs.contains(&OggCodec::Video) {
            "video/ogg"
        } else if codecs.contains(&OggCodec::Opus) {
            "audio/ogg; codecs=opus"
        } else if codecs.contains(&OggCodec::Speex) {
            "audio/ogg; codecs=speex"
        } else {
            "audio/ogg"
        });
    }
    if b.len() >= 12 && &b[4..8] == b"ftyp" {
        return Some(match &b[8..12] {
            b"M4A " | b"M4B " | b"M4P " => "audio/mp4",
            b"3gp4" | b"3gp5" | b"3gp6" | b"3g2a" => "audio/3gpp",
            _ => "video/mp4",
        });
    }
    if b.len() >= 12 && &b[..4] == b"FORM" && matches!(&b[8..12], b"AIFF" | b"AIFC") {
        return Some("audio/aiff");
    }
    if b.len() >= 12 && &b[..4] == b"RIFF" {
        return Some(match &b[8..12] {
            b"AVI " => "video/x-msvideo",
            b"WEBP" => "image/webp",
            b"RMID" => "audio/midi",
            _ => "application/x-riff",
        });
    }
    if starts(b"RF64") || starts(b"BW64") {
        return Some("audio/wav (RF64, not supported)");
    }
    if starts(b"RIFX") {
        return Some("audio/wav (big-endian RIFX, not supported)");
    }
    if starts(b"\x1a\x45\xdf\xa3") {
        return Some("audio/webm");
    }
    if starts(b"#!AMR") {
        return Some("audio/amr");
    }
    if starts(b"caff") {
        return Some("audio/x-caf");
    }
    if starts(b".snd") {
        return Some("audio/basic");
    }
    if starts(b"MThd") {
        return Some("audio/midi");
    }
    if starts(b"MAC ") {
        return Some("audio/ape");
    }
    if starts(b"wvpk") {
        return Some("audio/wavpack");
    }
    if starts(b"0&\xb2\x75\x8e\x66\xcf\x11") {
        return Some("audio/x-ms-wma");
    }
    // ADTS AAC (layer bits 00) and MPEG layer I/II frames.
    let h = after_id3;
    if h.len() >= 2 && h[0] == 0xff && h[1] & 0xf6 == 0xf0 {
        return Some("audio/aac");
    }
    if h.len() >= 4 && h[0] == 0xff && h[1] & 0xe0 == 0xe0 {
        return Some(match (h[1] >> 1) & 3 {
            2 => "audio/mpeg (layer II, not supported)",
            3 => "audio/mpeg (layer I, not supported)",
            _ => "audio/mpeg (invalid frame header)",
        });
    }
    if starts(b"ID3") {
        return Some("audio/mpeg (ID3 tag without audio frames)");
    }
    sniff::identify_other(b)
}

/// Accepts `b` as audio or explains why not.
pub(crate) fn require_audio(b: &[u8]) -> Result<AudioType, MediaError> {
    audio_type(b).ok_or_else(|| {
        let detected = identify_other(b);
        let reason = match detected {
            Some(d) if d.contains("opus") => format!(
                "Opus audio is not supported (there is no mature pure Rust Opus decoder yet). Send {ACCEPTED} (checked by magic bytes)"
            ),
            Some("audio/webm") => format!(
                "WebM / Matroska audio (usually Opus) is not supported. Send {ACCEPTED} (checked by magic bytes)"
            ),
            Some("video/ogg") => {
                format!("Ogg with a video stream is video, which is not accepted. Send {ACCEPTED}")
            }
            Some("audio/ogg") | Some("audio/ogg; codecs=speex") => format!(
                "only Ogg files with exactly one Vorbis or FLAC stream are accepted (not Speex, chained or multiplexed streams). Send {ACCEPTED}"
            ),
            _ => format!("only {ACCEPTED} are accepted (checked by magic bytes)"),
        };
        MediaError::UnsupportedFormat {
            kind: MediaKind::Audio,
            detected,
            reason,
        }
    })
}

/// The declared type folded to the [`AudioType::mime`] of the format it
/// names where it is an alias (including the bare `input_audio.format`
/// values `wav`, `mp3`, `flac`, `ogg`, `m4a`, `aac`, ...). `None` for
/// absent or generic types.
pub(crate) fn normalize_declared(declared: &str) -> Option<String> {
    let m = sniff::normalize_mime(declared)?;
    Some(match m.as_str() {
        "audio/*" => return None,
        "wav" | "wave" | "audio/x-wav" | "audio/wave" | "audio/vnd.wave" | "audio/x-pn-wav" => {
            "audio/wav".into()
        }
        "mp3" | "mpeg" | "audio/mp3" | "audio/x-mp3" | "audio/mpeg3" | "audio/x-mpeg"
        | "audio/x-mpeg-3" | "audio/mpg" | "audio/x-mpg" => "audio/mpeg".into(),
        "flac" | "fla" | "audio/x-flac" => "audio/flac".into(),
        "ogg" | "oga" | "vorbis" | "audio/x-ogg" | "application/ogg" | "audio/vorbis"
        | "audio/x-vorbis" | "audio/x-vorbis+ogg" => "audio/ogg".into(),
        "m4a" | "mp4" | "m4b" | "audio/x-m4a" | "audio/m4a" | "audio/x-mp4" | "audio/mp4a-latm" => {
            "audio/mp4".into()
        }
        "aac"
        | "adts"
        | "audio/x-aac"
        | "audio/aacp"
        | "audio/x-hx-aac-adts"
        | "audio/vnd.dlna.adts" => "audio/aac".into(),
        "opus" | "audio/x-opus" => "audio/opus".into(),
        _ => m,
    })
}

/// `Err(MimeMismatch)` when `declared` names a different type than `t`.
pub(crate) fn check_declared(declared: Option<&str>, t: AudioType) -> Result<(), MediaError> {
    let Some(d) = declared.and_then(normalize_declared) else {
        return Ok(());
    };
    if t.accepts(&d) {
        Ok(())
    } else {
        Err(MediaError::MimeMismatch {
            declared: d.chars().take(64).collect(),
            detected: t.mime(),
        })
    }
}

/// The file name's extension when it contradicts the sniffed type.
pub(crate) fn extension_mismatch(filename: &str, t: AudioType) -> Option<String> {
    let ext = filename.rsplit_once('.')?.1.to_ascii_lowercase();
    if ext.is_empty() || ext.len() > 8 || t.extensions().contains(&ext.as_str()) {
        None
    } else {
        Some(ext.chars().filter(|c| c.is_ascii_alphanumeric()).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sniffing() {
        assert_eq!(audio_type(b"RIFF\x24\0\0\0WAVEfmt "), Some(AudioType::Wav));
        assert_eq!(audio_type(b"RIFF\x24\0\0\0WEBPVP8 "), None);
        // MPEG-1 layer III, 128 kbit/s, 44.1 kHz.
        assert_eq!(
            audio_type(&[0xff, 0xfb, 0x90, 0x64, 0, 0]),
            Some(AudioType::Mp3)
        );
        let mut tagged = b"ID3\x04\0\0\0\0\0\x02\0\0".to_vec();
        tagged.extend_from_slice(&[0xff, 0xf3, 0x48, 0xc4]);
        assert_eq!(audio_type(&tagged), Some(AudioType::Mp3));
        // Layer II and ADTS AAC are refused and named.
        assert_eq!(audio_type(&[0xff, 0xfd, 0x90, 0x64]), None);
        assert_eq!(
            identify_other(&[0xff, 0xfd, 0x90, 0x64]),
            Some("audio/mpeg (layer II, not supported)")
        );
        assert_eq!(identify_other(&[0xff, 0xf1, 0x50, 0x80]), Some("audio/aac"));
        assert_eq!(identify_other(b"fLaC\0\0\0\x22"), Some("audio/flac"));
        assert_eq!(identify_other(b"OggS\0\x02"), Some("audio/ogg"));
        assert_eq!(
            identify_other(b"\0\0\0\x20ftypM4A \0\0\0\0"),
            Some("audio/mp4")
        );
        assert_eq!(identify_other(b"FORM\0\0\0\0AIFF"), Some("audio/aiff"));
        assert_eq!(identify_other(b"\x89PNG\r\n\x1a\n"), None);
        assert_eq!(identify_other(b"%PDF-1.7"), Some("application/pdf"));
        // FLAC (also behind ID3v2), MP4, Ogg Vorbis are accepted now.
        let mut id3_flac = b"ID3\x04\0\0\0\0\0\x02\0\0".to_vec();
        id3_flac.extend_from_slice(b"fLaC");
        assert_eq!(audio_type(&id3_flac), Some(AudioType::Flac));
        assert_eq!(audio_type(b"fLaC\0\0\0\x22"), Some(AudioType::Flac));
        assert_eq!(
            audio_type(b"\0\0\0\x20ftypM4A \0\0\0\0"),
            Some(AudioType::Mp4)
        );
        // An Ogg page header without a complete first packet: refused.
        assert_eq!(audio_type(b"OggS\0\x02"), None);
    }

    #[test]
    fn declared_types() {
        assert!(check_declared(Some("audio/x-wav"), AudioType::Wav).is_ok());
        assert!(check_declared(Some("wav"), AudioType::Wav).is_ok());
        assert!(check_declared(Some("audio/mp3"), AudioType::Mp3).is_ok());
        assert!(check_declared(Some("application/octet-stream"), AudioType::Mp3).is_ok());
        assert!(check_declared(None, AudioType::Mp3).is_ok());
        assert!(matches!(
            check_declared(Some("audio/mpeg"), AudioType::Wav),
            Err(MediaError::MimeMismatch { .. })
        ));
        assert!(matches!(
            check_declared(Some("image/png"), AudioType::Wav),
            Err(MediaError::MimeMismatch { .. })
        ));
        assert_eq!(extension_mismatch("a.WAV", AudioType::Wav), None);
        assert_eq!(
            extension_mismatch("a.exe", AudioType::Mp3).as_deref(),
            Some("exe")
        );
    }
}
