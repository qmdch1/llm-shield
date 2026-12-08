//! Audio format sniffing (magic bytes only) and declared-type checks.

use crate::sniff;
use crate::{MediaError, MediaKind};

/// Accepted audio containers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AudioType {
    /// RIFF/WAVE with PCM (8/16/24/32-bit integer) or IEEE float samples.
    Wav,
    /// MPEG-1/2/2.5 layer III, optionally with ID3v2/ID3v1/APEv2 tags.
    Mp3,
}

impl AudioType {
    pub fn mime(self) -> &'static str {
        match self {
            Self::Wav => "audio/wav",
            Self::Mp3 => "audio/mpeg",
        }
    }

    fn extensions(self) -> &'static [&'static str] {
        match self {
            Self::Wav => &["wav", "wave"],
            Self::Mp3 => &["mp3", "mpga", "mpeg"],
        }
    }
}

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

/// The accepted audio type of `b`, by magic bytes only.
pub fn audio_type(b: &[u8]) -> Option<AudioType> {
    if b.len() >= 12 && &b[..4] == b"RIFF" && &b[8..12] == b"WAVE" {
        return Some(AudioType::Wav);
    }
    // Skip (possibly several) ID3v2 tags, then require a layer III frame.
    let mut off = 0usize;
    let mut tags = 0;
    while let Some(n) = id3v2_len(&b[off..]) {
        off = off.saturating_add(n);
        tags += 1;
        if off >= b.len() || tags > 8 {
            break;
        }
    }
    let rest = b.get(off..).unwrap_or(&[]);
    if mp3_frame_header(rest) {
        return Some(AudioType::Mp3);
    }
    // Some encoders pad between the tag and the first frame.
    if tags > 0 {
        let pad = rest.iter().take(4096).take_while(|&&c| c == 0).count();
        if mp3_frame_header(&rest[pad..]) {
            return Some(AudioType::Mp3);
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
        return Some(
            if sniff::find(&b[..b.len().min(256)], b"OpusHead").is_some() {
                "audio/ogg; codecs=opus"
            } else {
                "audio/ogg"
            },
        );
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
    audio_type(b).ok_or_else(|| MediaError::UnsupportedFormat {
        kind: MediaKind::Audio,
        detected: identify_other(b),
        reason: "only WAV (PCM / float) and MP3 audio is accepted (checked by magic bytes)".into(),
    })
}

/// The declared type folded to `audio/wav` / `audio/mpeg` where it is an
/// alias of one of them (including the bare `input_audio.format` values
/// `wav` and `mp3`). `None` for absent or generic types.
pub(crate) fn normalize_declared(declared: &str) -> Option<String> {
    let m = sniff::normalize_mime(declared)?;
    Some(match m.as_str() {
        "audio/*" => return None,
        "wav" | "wave" | "audio/x-wav" | "audio/wave" | "audio/vnd.wave" | "audio/x-pn-wav" => {
            "audio/wav".into()
        }
        "mp3" | "mpeg" | "audio/mp3" | "audio/x-mp3" | "audio/mpeg3" | "audio/x-mpeg"
        | "audio/x-mpeg-3" | "audio/mpg" | "audio/x-mpg" => "audio/mpeg".into(),
        _ => m,
    })
}

/// `Err(MimeMismatch)` when `declared` names a different type than `t`.
pub(crate) fn check_declared(declared: Option<&str>, t: AudioType) -> Result<(), MediaError> {
    let Some(d) = declared.and_then(normalize_declared) else {
        return Ok(());
    };
    if d == t.mime() {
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
        let mut id3_flac = b"ID3\x04\0\0\0\0\0\x02\0\0".to_vec();
        id3_flac.extend_from_slice(b"fLaC");
        assert_eq!(audio_type(&id3_flac), None);
        assert_eq!(identify_other(&id3_flac), Some("audio/flac"));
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
