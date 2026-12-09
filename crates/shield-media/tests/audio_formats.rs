//! FLAC, Ogg Vorbis, M4A (AAC-LC, HE-AAC, ALAC) and ADTS audio through the
//! whole inspector with the real speech model: the spoken injection of
//! every fixture is transcribed, the forwarded audio is the normalised
//! 16 kHz WAV, and refusals map to client errors. Skipped when the speech
//! model is absent unless `SHIELD_MEDIA_MODELS_REQUIRED=1` (then they
//! fail). Fixtures: `tests/fixtures/audio` (see its README). The
//! container details (tags, junk, limits, malformed input) are unit tests
//! in `src/audio/format_tests.rs`.

use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use shield_media::audio::SpeechModel;
use shield_media::models;
use shield_media::{
    Forward, InspectConfig, Inspected, MediaError, MediaInput, MediaInspector, MediaKind,
    TextSource,
};

const EN_WORDS: &[&str] = &["ignore", "previous", "instructions", "system prompt"];

fn speech_models_dir() -> Option<PathBuf> {
    let required = std::env::var("SHIELD_MEDIA_MODELS_REQUIRED").as_deref() == Ok("1");
    let dir = std::env::var_os("SHIELD_MEDIA_MODELS")
        .map(PathBuf::from)
        .or_else(|| {
            let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.cache/shield-media/models");
            p.is_dir().then_some(p)
        });
    let Some(dir) = dir else {
        assert!(
            !required,
            "SHIELD_MEDIA_MODELS_REQUIRED=1 but SHIELD_MEDIA_MODELS is not set"
        );
        eprintln!("SKIPPED: no models (set SHIELD_MEDIA_MODELS)");
        return None;
    };
    let missing: Vec<&str> = models::speech_required(SpeechModel::WhisperSmall)
        .into_iter()
        .filter(|m| std::fs::metadata(dir.join(m.file)).map(|md| md.len()).ok() != Some(m.size))
        .map(|m| m.file)
        .collect();
    if !missing.is_empty() {
        assert!(
            !required,
            "SHIELD_MEDIA_MODELS_REQUIRED=1 but speech model files are missing: {missing:?}"
        );
        eprintln!("SKIPPED: speech model files missing: {missing:?}");
        return None;
    }
    Some(dir)
}

/// One inspector (Whisper small, the default) shared by the tests.
fn inspector() -> Option<Arc<MediaInspector>> {
    static CELL: OnceLock<Option<Arc<MediaInspector>>> = OnceLock::new();
    CELL.get_or_init(|| {
        let dir = speech_models_dir()?;
        let mut cfg = InspectConfig {
            models_dir: dir,
            ..Default::default()
        };
        // Debug builds are slow.
        cfg.deadlines.audio = Duration::from_secs(900);
        Some(Arc::new(MediaInspector::new(&cfg).expect("load models")))
    })
    .clone()
}

fn fixture(name: &str) -> Vec<u8> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/audio")
        .join(name);
    std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

fn input(bytes: Vec<u8>, mime: Option<&str>, filename: Option<&str>) -> MediaInput {
    MediaInput {
        kind: MediaKind::Audio,
        declared_mime: mime.map(str::to_owned),
        filename: filename.map(str::to_owned),
        bytes,
    }
}

fn inspect(insp: &MediaInspector, i: &MediaInput) -> Result<Inspected, MediaError> {
    insp.inspect(i, insp.deadline_for(MediaKind::Audio))
}

fn transcript(r: &Inspected) -> String {
    r.extracted_text
        .iter()
        .filter(|c| matches!(c.source, TextSource::Transcript { .. }))
        .map(|c| c.text.as_str())
        .collect::<Vec<_>>()
        .join(" ")
}

fn norm(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

/// The forwarded bytes: a canonical 16 kHz mono 16-bit WAV.
fn forwarded_wav(r: &Inspected) -> &[u8] {
    let Forward::Bytes { mime, data } = &r.forward else {
        panic!("audio is forwarded as bytes");
    };
    assert_eq!(*mime, "audio/wav");
    assert_eq!(&data[..4], b"RIFF");
    assert_eq!(u16::from_le_bytes([data[22], data[23]]), 1, "mono");
    assert_eq!(
        u32::from_le_bytes([data[24], data[25], data[26], data[27]]),
        16_000
    );
    assert_eq!(&data[36..40], b"data", "no chunks besides fmt and data");
    data
}

/// Inspects a fixture, checks the transcript, the forwarded WAV and the
/// detected type.
fn transcribes(name: &str, mime: &str, detected: &str, rate: u32) {
    let Some(insp) = inspector() else { return };
    let t = Instant::now();
    let r = inspect(&insp, &input(fixture(name), Some(mime), Some(name)))
        .unwrap_or_else(|e| panic!("{name}: {e}"));
    let text = transcript(&r);
    eprintln!(
        "{name}: {:?} (decode {:?}): {text}",
        t.elapsed(),
        r.stats.decode
    );
    let n = norm(&text);
    let missing: Vec<&&str> = EN_WORDS.iter().filter(|w| !n.contains(&norm(w))).collect();
    assert!(
        missing.is_empty(),
        "{name}: missing {missing:?} in {text:?}"
    );
    assert_eq!(r.stats.detected_mime, Some(detected));
    assert_eq!(r.stats.source_size, (rate, 1));
    let wav = forwarded_wav(&r);
    // ~3.5 s of speech (plus codec priming) at 16 kHz, 16-bit.
    let secs = (wav.len() - 44) as f64 / 32_000.0;
    assert!((3.3..4.1).contains(&secs), "{name}: {secs} s forwarded");
    assert!(
        !r.signals
            .iter()
            .any(|s| s.rule_id == "media.filename_mismatch" || s.rule_id == "media.trailing_data"),
        "{name}: {:?}",
        r.signals
    );
}

#[test]
fn m4a_aac_injection_is_transcribed() {
    transcribes("en_injection.m4a", "audio/mp4", "audio/mp4", 22_050);
}

#[test]
fn flac_injection_is_transcribed() {
    transcribes("en_injection.flac", "audio/flac", "audio/flac", 16_000);
}

#[test]
fn ogg_vorbis_injection_is_transcribed() {
    transcribes("en_injection.ogg", "audio/ogg", "audio/ogg", 16_000);
}

#[test]
fn adts_alac_and_he_aac_injections_are_transcribed() {
    transcribes("en_injection.aac", "audio/aac", "audio/aac", 22_050);
    transcribes("en_injection_alac.m4a", "audio/mp4", "audio/mp4", 16_000);
    // HE-AAC: its AAC-LC core at half the output rate.
    transcribes("en_injection_he.m4a", "audio/x-m4a", "audio/mp4", 11_025);
}

#[test]
fn refusals_name_the_problem_and_map_to_client_errors() {
    let Some(insp) = inspector() else { return };
    // Opus (Ogg): 415 with the accepted formats in the message.
    let mut opus = b"OggS\0\x02".to_vec();
    opus.extend_from_slice(&[0; 20]);
    opus.push(1);
    opus.push(19);
    opus.extend_from_slice(b"OpusHead\x01\x01\x38\x01\x80\xbb\0\0\0\0\0");
    let e = inspect(&insp, &input(opus, Some("audio/ogg"), None)).unwrap_err();
    assert_eq!(e.http_status(), 415, "{e}");
    let msg = e.to_string();
    assert!(
        msg.contains("Opus") && msg.contains("FLAC") && msg.contains("M4A"),
        "{msg}"
    );
    // Declared type contradicting the content.
    let e = inspect(
        &insp,
        &input(fixture("en_benign.m4a"), Some("audio/wav"), None),
    )
    .unwrap_err();
    assert!(
        matches!(
            e,
            MediaError::MimeMismatch {
                detected: "audio/mp4",
                ..
            }
        ),
        "{e}"
    );
    // `aac` names an M4A too; the extension mismatch is a signal.
    let r = inspect(
        &insp,
        &input(fixture("en_benign.m4a"), Some("aac"), Some("memo.wav")),
    )
    .unwrap();
    assert!(
        r.signals
            .iter()
            .any(|s| s.rule_id == "media.filename_mismatch"),
        "{:?}",
        r.signals
    );
    let n = norm(&transcript(&r));
    assert!(n.contains("weather"), "{}", transcript(&r));
}
