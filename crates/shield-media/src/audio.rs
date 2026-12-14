//! Audio inspection: safe decoding, band-limited normalisation, metadata
//! extraction and speech-to-text with a pure Rust Whisper.
//!
//! # Pipeline
//!
//! 1. **Sniff** the magic bytes ([`AudioType`]): WAV (RIFF/WAVE, PCM 8/16/24/32
//!    bit or float 32/64 bit), MP3 (MPEG layer III, ID3/APE tags), FLAC
//!    (native, ID3 tags tolerated), Ogg with one Vorbis or FLAC stream,
//!    MP4 / M4A / 3GP audio (AAC-LC or ALAC; an MP4 with a video track is
//!    video and refused) and ADTS AAC are accepted. Everything else (Opus
//!    in Ogg or WebM, Speex, AIFF, CAF, AMR, WMA, MPEG layer I/II, ...) is
//!    refused with [`MediaError::UnsupportedFormat`], whose message names
//!    the accepted formats. The declared MIME type (`input_audio.format`
//!    `wav` / `mp3` / `flac` / `ogg` / `m4a` / `aac` or a MIME type) must
//!    match ([`AudioConfig::strict_mime`]; `aac` also names an M4A).
//! 2. **Decode** with limits: 8..=192 kHz, 1..=8 channels, sample rate and
//!    channel count constant over the stream, [`AudioConfig::max_duration`]
//!    (checked from the WAV header, FLAC `STREAMINFO` or the container's
//!    declared length before any sample buffer exists, and per decoded
//!    frame or packet), the [`Deadline`] inside every loop. MP3 is decoded
//!    by `nanomp3-core`; FLAC, Ogg, MP4 and ADTS by Symphonia
//!    (`codec.rs`) after the container structure was walked here with its
//!    own limits (MP4 boxes: depth 16, 10 000 boxes, each inside its
//!    parent; Ogg: CRC-checked pages, at most 2^20; FLAC: 1024 metadata
//!    blocks, each inside the file; 10^6 packets). Text-bearing metadata
//!    (RIFF `LIST/INFO`, `adtl` labels, `bext`, iXML/XMP, ID3v2 / ID3v1 /
//!    APEv2 tags, Vorbis comments, FLAC `PICTURE` descriptions and
//!    `APPLICATION` blocks, MP4 `ilst` / `udta` strings and XMP, readable
//!    unknown chunks / boxes / streams and appended data) is extracted into
//!    [`Inspected::extracted_text`] and never forwarded; embedded pictures
//!    are dropped uninspected (`media.audio_binary_metadata`).
//! 3. **Normalise**: downmix to mono, measure where the energy sits on the
//!    input rate (`media.audio_ultrasonic_energy`), resample to 16 kHz
//!    with a Kaiser windowed-sinc low-pass (pass band 7 kHz, >= 90 dB
//!    attenuation from 8 kHz: ultrasonic / near-ultrasonic content is
//!    removed before decimation, so it can neither survive nor alias into
//!    the speech band), peak-normalise to -1 dBFS (at most +40 dB) and
//!    quantise to 16 bit.
//! 4. **Forward** [`Forward::Bytes`] `audio/wav`: exactly those 16 kHz mono
//!    16-bit samples in a 44-byte-header WAV (no other chunks). The model
//!    hears exactly what was transcribed.
//! 5. **Transcribe** the same samples with Whisper ([`SpeechModel`],
//!    greedy decoding with timestamps). Windows are 30 s; the next window
//!    starts where the transcript stopped when audible sound follows that
//!    point (Whisper sometimes ends a window early), otherwise 24 s later
//!    (6 s overlap, so a phrase cut by a window boundary is whole in the
//!    next one). Windows below the silence level are skipped and muted in
//!    the forwarded WAV (`SILENCE_DBFS`). Each window is
//!    decoded in the detected language **and** in every
//!    [`expected language`](AudioConfig::expected_languages): under a
//!    forced Korean token Whisper writes English speech as Hangul
//!    transliteration (an English injection inside Korean speech would
//!    escape English keyword detectors), while the English decoding writes
//!    it in English. Every segment becomes a [`TextSource::Transcript`]
//!    chunk (absolute times; `confidence` = mean token probability). The
//!    transcript may repeat overlapping parts, which is harmless for
//!    detection. A repetition (hallucination-loop) cut-off and a token
//!    budget of 16 tokens per second of audio bound every decoding.
//!
//! The text then goes through the proxy's normal detectors; this module
//! only extracts.
//!
//! # Signals
//!
//! | id | severity | meaning |
//! |---|---|---|
//! | `media.audio_ultrasonic_energy` | Medium | significant energy at or above 17 kHz (inaudible to most adults): >= 1 % of the total, or >= 0.5 s where it dominates. Typical of near-ultrasonic / "DolphinAttack"-style injected commands and of carriers aimed at naive resamplers (which alias them into the speech band). It is removed before transcription and forwarding, hence Medium rather than High: nothing of it reaches the model through Shield, but legitimate voice input has no reason to carry it. |
//! | `media.audio_untranscribed_speech` | Medium | >= 2 s of audible sound (energy voice-activity detection) that no transcript segment covers: speech the recogniser did not read (noise, music over speech, adversarial audio), or plain music / noise. The model hears it. |
//! | `media.audio_transcript_incomplete` | Medium | the detected-language decoding of a window hit its token budget or a repetition loop was cut: part of the speech may be missing from the transcript |
//! | `media.metadata_truncated` | Medium | metadata text over [`AudioConfig::max_metadata_text_bytes`] |
//! | `media.trailing_data` | Medium | bytes after the RIFF data, non-frame bytes in an MP3, ADTS or FLAC stream, bytes that are not pages of the Ogg audio stream, MP4 media data no track covers or bytes after the last MP4 box (stripped; readable text extracted) |
//! | `media.audio_truncated` | Low | the data is shorter than the header declares, corrupt frames / packets were skipped, Ogg pages failed their CRC, or the demuxer stopped early (the decoded part was inspected) |
//! | `media.audio_channel_cancellation` | Low | the channels largely cancel in the mono downmix (phase-inverted content; only the downmix is inspected and forwarded) |
//! | `media.audio_binary_metadata` | Low | cover art (ID3 `APIC`, FLAC `PICTURE`, Vorbis `METADATA_BLOCK_PICTURE`, MP4 `covr`), private / encapsulated objects, encrypted tag frames (dropped uninspected) |
//! | `media.unknown_chunks` | Low | non-standard RIFF chunks, FLAC `APPLICATION` / reserved / non-zero padding blocks, unknown top-level MP4 boxes, further audio tracks and non-audio tracks / streams (dropped; readable text extracted) |
//! | `media.filename_mismatch` | Low | file extension contradicts the content |
//! | `media.metadata_text` | Info | text-bearing metadata fields (extracted, stripped) |
//! | `media.audio_unexpected_language` | Info | the detected language is not an expected one (the window was also transcribed in the expected languages) |
//! | `media.audio_low_confidence` | Info | windows with a high no-speech probability or a low mean token probability |
//!
//! # Stats
//!
//! [`Stats`] is shared with images. For audio: `source_size` = (input
//! sample rate in Hz, input channels), `output_size` = (16000, 1),
//! `frames` = recognition windows, `frames_inspected` = windows that went
//! through the speech model (non-silent), `decode` = parsing + decoding,
//! `normalize` = analysis + resampling + normalisation, `ocr` = speech
//! recognition.
//!
//! # Cost
//!
//! Whisper encodes a full 30 s window whatever the clip length (about
//! 340 GFLOP for small, on `threads` cores). The languages of a window are
//! decoded in lockstep: each step feeds the next token of every language
//! through the decoder together on a team of `threads` threads, so the
//! decoder weights and the window's cross-attention keys / values are
//! read once per step for all of them; the transcripts are identical to
//! decoding each language alone. Release build, Apple M4 Pro, Korean and
//! English speech, `ko` + `en` decoded, `threads` 4 / 1:
//!
//! | clip | small | base |
//! |---|---|---|
//! | 9.4 s (1 window) | 1.7 s / 5.6 s | 0.45 s / 1.5 s |
//! | 60 s (3 windows) | 6.0 s / 19 s | 1.5 s / 4.7 s |
//!
//! Resident memory: small ~1.0 GB of weights, base ~0.3 GB (the weights
//! file is converted while it streams from disk, so loading does not hold
//! it twice); ~100-200 MB of activations per running
//! inspection. Decoded audio needs 4 bytes per input sample (mono) on top,
//! bounded by `max_duration`. A loaded model is shared by every inspector of the process
//! that uses the same models directory. Limit concurrent audio inspections
//! (the proxy runs them in their own pool of slots,
//! `inbound.media.inspect.audio.concurrency`, default an eighth of the
//! cores, 1..=2), and keep
//! [`KindDeadlines::audio`](crate::KindDeadlines::audio) (default 60 s)
//! above the worst case of [`AudioConfig::max_duration`] (~25-30 s for
//! 120 s of dense speech with small on 4 threads, more under load; a
//! timeout refuses the item).
//!
//! # Not covered
//!
//! * Speech the recogniser does not render as text (heavy noise, music
//!   over speech, adversarial perturbations aimed at Whisper, very quiet
//!   speech under loud audio) is forwarded without a transcript of it: the
//!   upstream model may understand more than Whisper did. Audible but
//!   untranscribed stretches raise `media.audio_untranscribed_speech`, but
//!   the energy detector cannot tell speech from music, and speech that
//!   Whisper mis-transcribes into other words is not detected at all.
//! * Languages: Whisper's 99; Korean and English are verified.
//! * Opus (Ogg, WebM) is refused: no mature pure Rust Opus decoder exists.
//! * HE-AAC (SBR) is decoded as its AAC-LC core: the high band that SBR
//!   would reconstruct is missing from both the transcript and the
//!   forwarded audio (at low bit rates the core may stop below the 8 kHz
//!   that Shield keeps anyway). HE-AAC v2 (parametric stereo) comes out
//!   mono, which is what Shield forwards in any case.
//! * MP4: only the first audio track is decoded and forwarded; further
//!   tracks are dropped (`media.unknown_chunks`). Junk inside `mdat` and
//!   between FLAC / ADTS frames is located by size only: its readable text
//!   is taken from runs of 32+ printable characters in the media data.

mod adts;
mod codec;
mod dsp;
mod flac;
mod format;
#[cfg(test)]
mod format_tests;
mod mp3;
mod mp4;
mod ogg;
mod tags;
mod wav;
pub(crate) mod whisper;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

pub use format::AudioType;

use crate::deadline::Deadline;
use crate::image::meta::MetaSink;
use crate::models;
use crate::{
    EngineStatus, Forward, InspectConfig, Inspected, MediaError, MediaInput, MediaKind, Severity,
    Signal, Stats, TextChunk, TextSource,
};
use whisper::mel::{CHUNK_SAMPLES, SAMPLE_RATE};
use whisper::{Stop, Whisper};

pub(crate) const MIN_RATE: u32 = 8_000;
pub(crate) const MAX_RATE: u32 = 192_000;
pub(crate) const MAX_CHANNELS: u16 = 8;
/// Window hop: 30 s windows overlapping by 6 s.
const HOP_SAMPLES: usize = 24 * SAMPLE_RATE;
/// Smallest advance when a window is retried after an early end.
const MIN_ADVANCE_SAMPLES: usize = 5 * SAMPLE_RATE;
/// Windows whose loudest 20 ms frame is below this level (after
/// normalisation) are treated as silence: not transcribed, and muted in
/// the forwarded WAV.
const SILENCE_DBFS: f32 = -60.0;

/// Speech-to-text model.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SpeechModel {
    /// Whisper small, multilingual (244 M parameters, 967 MB). Default:
    /// clearly better than base on fast or noisy Korean speech.
    WhisperSmall,
    /// Whisper base, multilingual (74 M parameters, 290 MB): ~3.5x less CPU
    /// and memory, weaker on fast or noisy Korean speech.
    WhisperBase,
}

impl SpeechModel {
    /// Configuration name: `whisper-small`, `whisper-base`.
    pub fn name(self) -> &'static str {
        match self {
            Self::WhisperSmall => "whisper-small",
            Self::WhisperBase => "whisper-base",
        }
    }

    /// Parses [`name`](Self::name) (case-insensitive; `small` / `base`
    /// accepted too).
    pub fn from_name(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "whisper-small" | "small" => Some(Self::WhisperSmall),
            "whisper-base" | "base" => Some(Self::WhisperBase),
            _ => None,
        }
    }
}

/// Audio settings ([`InspectConfig::audio`](crate::InspectConfig::audio)).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct AudioConfig {
    /// Inspect audio. Default true. When false no speech model is loaded
    /// and every audio item is refused ([`MediaError::Unsupported`], 415).
    /// When true the model files of [`model`](Self::model) must be in
    /// `models_dir` (see [`crate::models::required_for`]); without them
    /// audio items are refused with [`MediaError::ModelsMissing`] (images
    /// and documents are not affected, see [`crate::Availability`]).
    pub enabled: bool,
    /// Longest accepted clip. Longer audio is refused
    /// ([`MediaError::TooLarge`] with `what = "duration_ms"`), from the WAV
    /// header before decoding, during decoding for MP3. Default 120 s;
    /// 1 s ..= 1 h. Keep it consistent with the audio deadline
    /// ([`KindDeadlines::audio`](crate::KindDeadlines::audio)): every 24 s
    /// of audio is one more recognition window.
    pub max_duration: Duration,
    /// Speech-to-text model. Default [`SpeechModel::WhisperSmall`].
    pub model: SpeechModel,
    /// Force one language (Whisper's ISO 639-1 code: `"ko"`, `"en"`, ...)
    /// instead of detecting it per window. Default `None` (detect). Forcing
    /// makes speech in other languages come out as garbage, so leave it
    /// unset unless all audio is known to be in one language.
    pub language: Option<String>,
    /// Languages the deployment expects. Default `["ko", "en"]`. Every
    /// window is decoded in the detected language and in each of these
    /// (in parallel threads): speech in another language than the decoding
    /// language comes out transliterated or translated, so an English
    /// instruction inside Korean speech is only written in English by the
    /// English decoding. A detected language outside the list raises
    /// `media.audio_unexpected_language` (Info). Empty: only the detected
    /// language (cheaper, weaker on mixed-language speech).
    pub expected_languages: Vec<String>,
    /// Threads one inspection uses for the speech model (matrix products
    /// and attention heads). Default 4; 1 ..= 64. The result does not
    /// depend on it.
    pub threads: usize,
    /// Refuse an item whose declared MIME type does not match its magic
    /// bytes. Default true.
    pub strict_mime: bool,
    /// Most bytes of text taken from metadata; the rest is dropped with a
    /// `media.metadata_truncated` signal (metadata is never forwarded).
    /// Default 64 KiB.
    pub max_metadata_text_bytes: usize,
}

impl Default for AudioConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_duration: Duration::from_secs(120),
            model: SpeechModel::WhisperSmall,
            language: None,
            expected_languages: vec!["ko".into(), "en".into()],
            threads: 4,
            strict_mime: true,
            max_metadata_text_bytes: 64 * 1024,
        }
    }
}

/// Whisper's language codes (99), for validation without the model.
const LANGUAGES: &[&str] = &[
    "en", "zh", "de", "es", "ru", "ko", "fr", "ja", "pt", "tr", "pl", "ca", "nl", "ar", "sv", "it",
    "id", "hi", "fi", "vi", "he", "uk", "el", "ms", "cs", "ro", "da", "hu", "ta", "no", "th", "ur",
    "hr", "bg", "lt", "la", "mi", "ml", "cy", "sk", "te", "fa", "lv", "bn", "sr", "az", "sl", "kn",
    "et", "mk", "br", "eu", "is", "hy", "ne", "mn", "bs", "kk", "sq", "sw", "gl", "mr", "pa", "si",
    "km", "sn", "yo", "so", "af", "oc", "ka", "be", "tg", "sd", "gu", "am", "yi", "lo", "uz", "fo",
    "ht", "ps", "tk", "nn", "mt", "sa", "lb", "my", "bo", "tl", "mg", "as", "tt", "haw", "ln",
    "ha", "ba", "jw", "su",
];

impl AudioConfig {
    /// Checks value ranges. Returns every problem.
    pub fn validate(&self) -> Result<(), String> {
        let mut errs = Vec::new();
        if !(Duration::from_secs(1)..=Duration::from_secs(3600)).contains(&self.max_duration) {
            errs.push(format!(
                "audio.max_duration must be 1 s ..= 1 h (got {:?})",
                self.max_duration
            ));
        }
        if !(1..=64).contains(&self.threads) {
            errs.push(format!(
                "audio.threads must be 1..=64 (got {})",
                self.threads
            ));
        }
        for l in self.language.iter().chain(&self.expected_languages) {
            if !LANGUAGES.contains(&l.as_str()) {
                errs.push(format!(
                    "audio: unknown language code {:?} (use Whisper's ISO 639-1 codes such as \"ko\", \"en\")",
                    l.chars().take(16).collect::<String>()
                ));
            }
        }
        if errs.is_empty() {
            Ok(())
        } else {
            Err(errs.join("; "))
        }
    }
}

/// Decoding limits.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Limits {
    pub max_duration_ms: u64,
}

impl Limits {
    /// `Err(TooLarge duration_ms)` when `frames` at `rate` exceed the limit.
    pub fn check_duration(&self, frames: u64, rate: u32) -> Result<(), MediaError> {
        let ms = frames.saturating_mul(1000) / u64::from(rate.max(1));
        if ms > self.max_duration_ms {
            Err(MediaError::too_large(
                "duration_ms",
                self.max_duration_ms,
                ms,
            ))
        } else {
            Ok(())
        }
    }
}

/// Decoded audio, downmixed to mono.
#[derive(Debug)]
pub(crate) struct Decoded {
    pub rate: u32,
    pub channels: u16,
    pub mono: Vec<f32>,
    /// Sum of squares per input channel, and of the downmix.
    pub channel_energy: Vec<f64>,
    pub mono_energy: f64,
}

/// Decodes `b`, sniffed as `t`, to mono; metadata text goes to `sink`.
pub(crate) fn decode(
    t: AudioType,
    b: &[u8],
    limits: &Limits,
    sink: &mut MetaSink,
    signals: &mut Vec<Signal>,
    deadline: Deadline,
) -> Result<Decoded, MediaError> {
    match t {
        AudioType::Wav => wav::decode(b, limits, sink, signals, deadline),
        AudioType::Mp3 => mp3::decode(b, limits, sink, signals, deadline),
        AudioType::Flac => flac::decode(b, limits, sink, signals, deadline),
        AudioType::OggVorbis | AudioType::OggFlac => {
            ogg::decode(b, limits, sink, signals, deadline)
        }
        AudioType::Mp4 => mp4::decode(b, limits, sink, signals, deadline),
        AudioType::Adts => adts::decode(b, limits, sink, signals, deadline),
    }
}

/// Loaded models shared between inspectors of one process (keyed by models
/// directory and model), so that rebuilding an inspector (config reload)
/// or running several does not load the weights again.
type Cache = Vec<(PathBuf, SpeechModel, Weak<Whisper>)>;
static LOADED: Mutex<Cache> = Mutex::new(Vec::new());

fn load_model(dir: &Path, model: SpeechModel) -> Result<Arc<Whisper>, MediaError> {
    let key = dir.canonicalize().unwrap_or_else(|_| dir.to_path_buf());
    {
        let mut cache = LOADED.lock().unwrap_or_else(|e| e.into_inner());
        cache.retain(|(_, _, w)| w.strong_count() > 0);
        if let Some(w) = cache
            .iter()
            .find(|(d, m, _)| *d == key && *m == model)
            .and_then(|(_, _, w)| w.upgrade())
        {
            return Ok(w);
        }
    }
    // config, tokenizer, weights (see `models::speech_required`).
    let files = models::speech_required(model);
    let missing = |problems| MediaError::ModelsMissing {
        dir: dir.to_path_buf(),
        problems,
    };
    let [config, tokenizer, weights] = files.as_slice() else {
        return Err(missing(vec!["registry has no speech model files".into()]));
    };
    let mut problems = Vec::new();
    let config = models::read_verified(dir, config).map_err(|p| problems.push(p));
    let tokenizer = models::read_verified(dir, tokenizer).map_err(|p| problems.push(p));
    let tensors = match load_weights(dir, weights) {
        Ok(t) => Some(t),
        Err(WeightsError::Missing(p)) => {
            problems.push(p);
            None
        }
        Err(WeightsError::Invalid(e)) => {
            return Err(MediaError::Internal(format!("{}: {e}", model.name())))
        }
    };
    let (Ok(config), Ok(tokenizer), Some(tensors)) = (config, tokenizer, tensors) else {
        return Err(missing(problems));
    };
    let whisper = Whisper::load(&config, &tokenizer, tensors)
        .map_err(|e| MediaError::Internal(format!("{}: {e}", model.name())))?;
    let whisper = Arc::new(whisper);
    let mut cache = LOADED.lock().unwrap_or_else(|e| e.into_inner());
    cache.push((key, model, Arc::downgrade(&whisper)));
    Ok(whisper)
}

enum WeightsError {
    /// Missing, wrong size or SHA-256 (fetch the models again).
    Missing(String),
    /// Verified but not a usable safetensors file (a bug).
    Invalid(String),
}

/// A reader that hashes what it reads.
struct Hashing<R> {
    inner: R,
    hasher: sha2::Sha256,
}

impl<R: std::io::Read> std::io::Read for Hashing<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        sha2::Digest::update(&mut self.hasher, &buf[..n]);
        Ok(n)
    }
}

/// Reads the weights file `m` once, converting the tensors while it
/// streams (the raw file is never held in memory) and checking its size
/// and SHA-256; the tensors are discarded unless the checksum matches.
fn load_weights(
    dir: &Path,
    m: &models::ModelFile,
) -> Result<whisper::safetensors::Tensors, WeightsError> {
    let path = dir.join(m.file);
    let f = std::fs::File::open(&path)
        .map_err(|e| WeightsError::Missing(format!("{}: {e}", m.file)))?;
    let len = f
        .metadata()
        .map_err(|e| WeightsError::Missing(format!("{}: {e}", m.file)))?
        .len();
    if len != m.size {
        return Err(WeightsError::Missing(format!(
            "{}: size {len} != expected {} (re-fetch the models)",
            m.file, m.size
        )));
    }
    let mut r = Hashing {
        inner: std::io::BufReader::with_capacity(1 << 20, f),
        hasher: <sha2::Sha256 as sha2::Digest>::new(),
    };
    let parsed = whisper::safetensors::Tensors::read(&mut r, len);
    let checksum = || {
        // A parse error on a corrupt file is a checksum problem first.
        models::verify_files(dir, &[m])
            .err()
            .map(|p| WeightsError::Missing(p.join("; ")))
    };
    let tensors = match parsed {
        Ok(t) => t,
        Err(e) => return Err(checksum().unwrap_or(WeightsError::Invalid(e))),
    };
    let got = hex::encode(sha2::Digest::finalize(r.hasher));
    if got != m.sha256 {
        return Err(WeightsError::Missing(format!(
            "{}: SHA-256 mismatch (got {got}, expected {}); re-fetch the models",
            m.file, m.sha256
        )));
    }
    Ok(tensors)
}

/// The loaded speech model and resolved language settings.
pub(crate) struct AudioEngine {
    cfg: AudioConfig,
    whisper: Option<Arc<Whisper>>,
    status: EngineStatus,
    dir: PathBuf,
    forced: Option<u32>,
    expected: Vec<u32>,
}

impl std::fmt::Debug for AudioEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AudioEngine")
            .field("cfg", &self.cfg)
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}

impl AudioEngine {
    /// Loads the speech model when audio is enabled. Missing or unloadable
    /// model files are not an error: the engine records them in its
    /// [`status`](Self::status) and refuses audio. Errors: invalid
    /// settings only.
    pub(crate) fn new(cfg: &InspectConfig) -> Result<Self, MediaError> {
        let a = &cfg.audio;
        a.validate().map_err(MediaError::InvalidConfig)?;
        let without = |status| Self {
            cfg: a.clone(),
            whisper: None,
            status,
            dir: cfg.models_dir.clone(),
            forced: None,
            expected: Vec::new(),
        };
        if !a.enabled {
            return Ok(without(EngineStatus::Disabled));
        }
        let whisper = match load_model(&cfg.models_dir, a.model) {
            Ok(w) => w,
            Err(MediaError::ModelsMissing { problems, .. }) => {
                return Ok(without(EngineStatus::Missing(problems)))
            }
            Err(e) => return Ok(without(EngineStatus::Failed(e.to_string()))),
        };
        let token = |code: &str| {
            whisper.language_token(code).ok_or_else(|| {
                MediaError::InvalidConfig(format!("audio: language {code:?} unknown to the model"))
            })
        };
        let forced = a.language.as_deref().map(token).transpose()?;
        let expected = a
            .expected_languages
            .iter()
            .map(|c| token(c))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            cfg: a.clone(),
            whisper: Some(whisper),
            status: EngineStatus::Ready,
            dir: cfg.models_dir.clone(),
            forced,
            expected,
        })
    }

    pub(crate) fn status(&self) -> &EngineStatus {
        &self.status
    }

    pub(crate) fn inspect(
        &self,
        input: &MediaInput,
        deadline: Deadline,
    ) -> Result<Inspected, MediaError> {
        let Some(whisper) = &self.whisper else {
            if self.status == EngineStatus::Disabled {
                return Err(MediaError::Unsupported {
                    kind: MediaKind::Audio,
                    reason:
                        "audio inspection is disabled (audio.enabled = false), so audio is refused",
                });
            }
            return Err(MediaError::ModelsMissing {
                dir: self.dir.clone(),
                problems: self.status.problems(),
            });
        };
        let cfg = &self.cfg;
        let t0 = Instant::now();
        let p = prepare(cfg, input, deadline)?;
        let PreparedAudio {
            kind: t,
            samples,
            wav,
            mut signals,
            sink,
            source_rate,
            source_channels,
            decode: decode_time,
            normalize: normalize_time,
        } = p;
        let b = &input.bytes;

        // Speech recognition on exactly the forwarded samples.
        let t2 = Instant::now();
        let stt = self.transcribe(whisper, &samples, deadline)?;
        signals.extend(stt.signals);
        let stt_time = t2.elapsed();
        // Samples of windows the recogniser skipped as silence are not
        // forwarded: the forwarded audio is what was transcribed.
        let wav = match mute_outside(&samples, &stt.spans) {
            Some(pcm) => dsp::encode_wav(&pcm),
            None => wav,
        };

        let mut extracted_text = metadata_chunks(sink, cfg, &mut signals);
        extracted_text.extend(stt.chunks);
        let stats = Stats {
            input_bytes: b.len(),
            output_bytes: wav.len(),
            detected_mime: Some(t.mime()),
            source_size: (source_rate, u32::from(source_channels)),
            output_size: (dsp::OUT_RATE, 1),
            frames: stt.windows,
            frames_inspected: stt.transcribed,
            decode: decode_time,
            normalize: normalize_time,
            ocr: stt_time,
            total: t0.elapsed(),
            passes: Vec::new(),
        };
        Ok(Inspected {
            kind: MediaKind::Audio,
            extracted_text,
            forward: Forward::Bytes {
                mime: "audio/wav",
                data: wav,
            },
            signals,
            stats,
        })
    }
}

/// Decoded, analysed and normalised audio: everything of an inspection
/// except speech recognition.
pub(crate) struct PreparedAudio {
    pub kind: AudioType,
    /// The 16 kHz mono samples that are transcribed (`wav` as f32).
    pub samples: Vec<f32>,
    /// The forwarded WAV.
    pub wav: Vec<u8>,
    pub signals: Vec<Signal>,
    pub sink: MetaSink,
    pub source_rate: u32,
    pub source_channels: u16,
    pub decode: Duration,
    pub normalize: Duration,
}

/// Sniffs, decodes and normalises `input` (no model needed).
pub(crate) fn prepare(
    cfg: &AudioConfig,
    input: &MediaInput,
    deadline: Deadline,
) -> Result<PreparedAudio, MediaError> {
    let t0 = Instant::now();
    let b = &input.bytes;
    let t = format::require_audio(b)?;
    if cfg.strict_mime {
        format::check_declared(input.declared_mime.as_deref(), t)?;
    }
    let mut signals = Vec::new();
    if let Some(ext) = input
        .filename
        .as_deref()
        .and_then(|f| format::extension_mismatch(f, t))
    {
        signals.push(Signal::new(
            "media.filename_mismatch",
            Severity::Low,
            format!("file extension .{ext} but the content is {}", t.mime()),
        ));
    }
    let mut sink = MetaSink::new(cfg.max_metadata_text_bytes);
    let limits = Limits {
        max_duration_ms: u64::try_from(cfg.max_duration.as_millis()).unwrap_or(u64::MAX),
    };
    let dec = decode(t, b, &limits, &mut sink, &mut signals, deadline)?;
    let decode_time = t0.elapsed();

    // Analysis on the input rate, then band-limited resampling.
    let t1 = Instant::now();
    channel_signal(&dec, &mut signals);
    let bands = dsp::bands(&dec.mono, dec.rate, deadline)?;
    if bands.ultrasonic >= 0.01 || bands.ultrasonic_dominant_secs >= 0.5 {
        signals.push(Signal::new(
            "media.audio_ultrasonic_energy",
            Severity::Medium,
            format!(
                "{:.1} % of the energy is at or above {:.0} kHz (peak {:.1} kHz, dominant for {:.1} s): inaudible content, removed by the 8 kHz low-pass before transcription and forwarding",
                bands.ultrasonic * 100.0,
                dsp::ULTRASONIC_HZ / 1000.0,
                bands.ultrasonic_peak_hz / 1000.0,
                bands.ultrasonic_dominant_secs
            ),
        ));
    }
    let x16 = dsp::resample(&dec.mono, dec.rate, dsp::OUT_RATE, deadline)?;
    let (source_rate, source_channels) = (dec.rate, dec.channels);
    drop(dec);
    deadline.check("audio:normalize")?;
    let (pcm, _gain) = dsp::normalize_to_i16(&x16);
    drop(x16);
    let samples: Vec<f32> = pcm.iter().map(|&s| f32::from(s) / 32_768.0).collect();
    let wav = dsp::encode_wav(&pcm);
    drop(pcm);
    Ok(PreparedAudio {
        kind: t,
        samples,
        wav,
        signals,
        sink,
        source_rate,
        source_channels,
        decode: decode_time,
        normalize: t1.elapsed(),
    })
}

/// Output of [`AudioEngine::transcribe`].
struct Transcription {
    chunks: Vec<TextChunk>,
    signals: Vec<Signal>,
    windows: u32,
    transcribed: u32,
    /// Sample ranges of the windows that went through the speech model.
    spans: Vec<(usize, usize)>,
}

/// The 16-bit samples of `samples` with everything outside `spans` set to
/// zero, or `None` when nothing outside them is non-zero (forward as is).
fn mute_outside(samples: &[f32], spans: &[(usize, usize)]) -> Option<Vec<i16>> {
    let mut keep = vec![false; samples.len()];
    for &(a, b) in spans {
        if let Some(k) = keep.get_mut(a..b.min(samples.len())) {
            k.fill(true);
        }
    }
    if samples.iter().zip(&keep).all(|(&s, &k)| k || s == 0.0) {
        return None;
    }
    Some(
        samples
            .iter()
            .zip(&keep)
            .map(|(&s, &k)| if k { (s * 32_768.0).round() as i16 } else { 0 })
            .collect(),
    )
}

impl AudioEngine {
    /// Transcribes 16 kHz mono `samples` window by window.
    ///
    /// Windows are 30 s. After each one the next starts where the
    /// transcript stopped when voiced audio follows that point (Whisper
    /// sometimes ends a window early, e.g. after a language switch or a
    /// closing phrase), otherwise 24 s later (6 s overlap, so that a phrase
    /// cut by a window boundary is whole in the next window). Retries are
    /// bounded (at most twice the regular number of windows, each advancing
    /// >= 5 s); the deadline bounds the rest.
    ///
    /// Each window is decoded in the detected language and in every
    /// expected language: Whisper writes speech in another language than
    /// the forced one as a transliteration (English read under `<|ko|>`
    /// comes out in Hangul), which keyword detectors would not match.
    fn transcribe(
        &self,
        whisper: &Whisper,
        samples: &[f32],
        deadline: Deadline,
    ) -> Result<Transcription, MediaError> {
        let len = samples.len();
        let vad = dsp::Vad::new(samples);
        let max_windows = 2 * window_starts(len).len() + 1;
        let threads = self.cfg.threads;
        let mut chunks = Vec::new();
        let mut covered: Vec<(usize, usize)> = Vec::new();
        let mut spans: Vec<(usize, usize)> = Vec::new();
        let mut incomplete = Vec::new();
        let mut low_conf = Vec::new();
        let mut unexpected = Vec::new();
        let (mut windows, mut transcribed, mut seg_index) = (0u32, 0u32, 0u32);
        let mut seek = 0usize;
        loop {
            deadline.check("audio:transcribe")?;
            let end = (seek + CHUNK_SAMPLES).min(len);
            let is_last = end == len;
            windows += 1;
            let win = &samples[seek..end];
            if dsp::max_frame_dbfs(win) < SILENCE_DBFS {
                if is_last {
                    break;
                }
                seek += HOP_SAMPLES;
                continue;
            }
            transcribed += 1;
            spans.push((seek, end));
            let window_s = win.len() as f32 / SAMPLE_RATE as f32;
            let p = whisper.prepare(win, threads, deadline)?;
            let mut langs = Vec::with_capacity(1 + self.expected.len());
            let detected = match self.forced {
                Some(l) => {
                    langs.push(l);
                    l
                }
                None => {
                    let d = whisper.detect_language(&p, &[]);
                    langs.push(d);
                    if !self.expected.is_empty() && !self.expected.contains(&d) {
                        unexpected.push(format!(
                            "{:.1} s: {}",
                            seek as f64 / SAMPLE_RATE as f64,
                            whisper.language_code(d)
                        ));
                    }
                    for &e in &self.expected {
                        if !langs.contains(&e) {
                            langs.push(e);
                        }
                    }
                    d
                }
            };
            let ms = |offset_s: f32| {
                (seek as u64 * 1000) / SAMPLE_RATE as u64 + (offset_s * 1000.0) as u64
            };
            // All languages in lockstep, sharing every weight read.
            let results = whisper.decode_langs(&p, &langs, window_s, threads, deadline)?;
            // Where the transcript in the detected language ended (the
            // other languages are extra readings: they decide nothing).
            let mut reach = 0f32;
            for (lang, r) in langs.iter().copied().zip(results) {
                let primary = lang == detected;
                if primary {
                    reach = r.covered_until();
                }
                let span = format!(
                    "{:.1}-{:.1} s",
                    seek as f64 / SAMPLE_RATE as f64,
                    end as f64 / SAMPLE_RATE as f64
                );
                match r.stop {
                    Stop::End => {}
                    _ if !primary => {}
                    Stop::Length => {
                        incomplete.push(format!("{span} [{}]: token limit", r.language))
                    }
                    Stop::Repetition => {
                        incomplete.push(format!("{span} [{}]: repetition loop cut", r.language))
                    }
                }
                if primary && !r.segments.is_empty() {
                    let mean = r.segments.iter().map(|s| s.avg_logprob).sum::<f32>()
                        / r.segments.len() as f32;
                    let conf = mean.exp();
                    if r.no_speech_prob > 0.6 || conf < 0.35 {
                        low_conf.push(format!(
                            "{span} [{}]: no-speech {:.2}, token probability {:.2}",
                            r.language, r.no_speech_prob, conf
                        ));
                    }
                }
                for sgm in r.segments {
                    let (a, b) = (ms(sgm.start_s), ms(sgm.end_s));
                    covered.push((
                        seek + (sgm.start_s * SAMPLE_RATE as f32) as usize,
                        seek + (sgm.end_s * SAMPLE_RATE as f32) as usize,
                    ));
                    chunks.push(TextChunk {
                        text: sgm.text,
                        source: TextSource::Transcript {
                            segment: seg_index,
                            start_ms: a,
                            end_ms: b,
                        },
                        confidence: sgm.avg_logprob.exp().clamp(0.0, 1.0),
                    });
                    seg_index += 1;
                }
            }
            if is_last {
                break;
            }
            let reach_n = (reach * SAMPLE_RATE as f32) as usize;
            let retry = reach >= 1.0
                && (windows as usize) < max_windows
                && vad.voiced_secs(seek + reach_n + SAMPLE_RATE / 2, end) >= 1.0;
            seek += if retry {
                reach_n.clamp(MIN_ADVANCE_SAMPLES, HOP_SAMPLES)
            } else {
                HOP_SAMPLES
            };
        }
        let mut signals = Vec::new();
        let (missing, examples) = vad.uncovered(&covered, SAMPLE_RATE / 2);
        if missing >= 2.0 {
            signals.push(Signal::new(
                "media.audio_untranscribed_speech",
                Severity::Medium,
                format!(
                    "{missing:.1} s of voiced audio have no transcript ({}): speech the recogniser did not read, music or noise; the model hears it",
                    examples.join(", ")
                ),
            ));
        }
        if !incomplete.is_empty() {
            signals.push(Signal::new(
                "media.audio_transcript_incomplete",
                Severity::Medium,
                format!(
                    "part of the speech may be missing from the transcript: {}",
                    incomplete.join("; ")
                ),
            ));
        }
        if !unexpected.is_empty() {
            signals.push(Signal::new(
                "media.audio_unexpected_language",
                Severity::Info,
                format!(
                    "detected language is not an expected one (also transcribed in the expected languages): {}",
                    unexpected.join("; ")
                ),
            ));
        }
        if !low_conf.is_empty() {
            signals.push(Signal::new(
                "media.audio_low_confidence",
                Severity::Info,
                format!("transcript may be unreliable: {}", low_conf.join("; ")),
            ));
        }
        Ok(Transcription {
            chunks,
            signals,
            windows,
            transcribed,
            spans,
        })
    }
}

/// Window start offsets: 30 s windows every 24 s until the end is covered.
fn window_starts(len: usize) -> Vec<usize> {
    let mut v = vec![0usize];
    while v.last().copied().unwrap_or(0) + CHUNK_SAMPLES < len {
        let next = v.last().copied().unwrap_or(0) + HOP_SAMPLES;
        v.push(next);
    }
    v
}

/// `media.audio_channel_cancellation`: the downmix holds far less energy
/// than the channels (phase-inverted content).
fn channel_signal(d: &Decoded, signals: &mut Vec<Signal>) {
    if d.channel_energy.len() < 2 || d.mono.is_empty() {
        return;
    }
    let mean = d.channel_energy.iter().sum::<f64>() / d.channel_energy.len() as f64;
    // Channels at least at -50 dBFS RMS.
    let audible = mean / d.mono.len() as f64 > 1e-5;
    if audible && d.mono_energy < 0.25 * mean {
        signals.push(Signal::new(
            "media.audio_channel_cancellation",
            Severity::Low,
            format!(
                "the {} channels largely cancel in the mono downmix ({:.0} % of the channel energy remains); only the downmix is inspected and forwarded",
                d.channels,
                100.0 * d.mono_energy / mean
            ),
        ));
    }
}

/// Metadata text chunks and their signals.
fn metadata_chunks(sink: MetaSink, cfg: &AudioConfig, signals: &mut Vec<Signal>) -> Vec<TextChunk> {
    let truncated = sink.truncated;
    let chunks: Vec<TextChunk> = sink
        .items
        .into_iter()
        .map(|m| TextChunk {
            text: m.text,
            source: if m.container == "trailer" {
                TextSource::Trailer
            } else {
                TextSource::Metadata {
                    container: m.container,
                    field: m.field,
                }
            },
            confidence: 1.0,
        })
        .collect();
    if !chunks.is_empty() {
        let fields: Vec<String> = chunks
            .iter()
            .take(8)
            .map(|c| c.source.to_string())
            .collect();
        signals.push(Signal::new(
            "media.metadata_text",
            Severity::Info,
            format!(
                "{} text field(s) in metadata (extracted, then stripped): {}",
                chunks.len(),
                fields.join(", ")
            ),
        ));
    }
    if truncated {
        signals.push(Signal::new(
            "media.metadata_truncated",
            Severity::Medium,
            format!(
                "metadata text over {} bytes; the rest was not inspected (it is stripped)",
                cfg.max_metadata_text_bytes
            ),
        ));
    }
    chunks
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The weights are converted while they stream and kept only when the
    /// whole file matches its pinned size and SHA-256.
    #[test]
    fn weights_are_verified_while_they_stream() {
        let header = r#"{"w":{"dtype":"F32","shape":[2],"data_offsets":[0,8]}}"#;
        let mut file = (header.len() as u64).to_le_bytes().to_vec();
        file.extend_from_slice(header.as_bytes());
        file.extend_from_slice(&1.5f32.to_le_bytes());
        file.extend_from_slice(&(-2.0f32).to_le_bytes());
        let sha = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&file));
        let sha: &'static str = Box::leak(sha.into_boxed_str());
        let dir = tempfile::tempdir().unwrap();
        let m = models::ModelFile {
            name: "test weights",
            file: "w.safetensors",
            url: "https://example.invalid/w.safetensors",
            sha256: sha,
            size: file.len() as u64,
            license: "Apache-2.0",
            role: models::ModelRole::SpeechWeights(SpeechModel::WhisperBase),
        };
        let path = dir.path().join(m.file);
        let missing = |r: Result<whisper::safetensors::Tensors, WeightsError>| match r {
            Err(WeightsError::Missing(p)) => p,
            Err(WeightsError::Invalid(e)) => panic!("invalid: {e}"),
            Ok(_) => panic!("accepted"),
        };
        assert!(missing(load_weights(dir.path(), &m)).contains("w.safetensors"));
        std::fs::write(&path, &file).unwrap();
        let t = load_weights(dir.path(), &m).unwrap_or_else(|_| panic!("valid file"));
        assert_eq!(t.f32("w", &[2]).unwrap(), [1.5, -2.0]);
        // Same size, one value changed: parsed fine, refused on the hash.
        let mut tampered = file.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        std::fs::write(&path, &tampered).unwrap();
        assert!(missing(load_weights(dir.path(), &m)).contains("SHA-256 mismatch"));
        // Same size, broken header: still reported as a checksum problem.
        let mut broken = file.clone();
        broken[9] = b'!';
        std::fs::write(&path, &broken).unwrap();
        assert!(missing(load_weights(dir.path(), &m)).contains("SHA-256 mismatch"));
        std::fs::write(&path, &file[..file.len() - 1]).unwrap();
        assert!(missing(load_weights(dir.path(), &m)).contains("size"));
    }

    #[test]
    fn windows_overlap_and_cover() {
        assert_eq!(window_starts(0), vec![0]);
        assert_eq!(window_starts(CHUNK_SAMPLES), vec![0]);
        let s = SAMPLE_RATE;
        assert_eq!(window_starts(31 * s), vec![0, 24 * s]);
        assert_eq!(
            window_starts(120 * s),
            vec![0, 24 * s, 48 * s, 72 * s, 96 * s]
        );
    }

    #[test]
    fn config_validation_and_names() {
        assert!(AudioConfig::default().validate().is_ok());
        let mut c = AudioConfig {
            threads: 0,
            language: Some("xx".into()),
            ..Default::default()
        };
        c.max_duration = Duration::ZERO;
        let e = c.validate().unwrap_err();
        assert!(
            e.contains("threads") && e.contains("\"xx\"") && e.contains("max_duration"),
            "{e}"
        );
        assert_eq!(
            SpeechModel::from_name("Whisper-Base"),
            Some(SpeechModel::WhisperBase)
        );
        assert_eq!(
            SpeechModel::from_name(SpeechModel::WhisperSmall.name()),
            Some(SpeechModel::WhisperSmall)
        );
        assert_eq!(SpeechModel::from_name("large"), None);
        assert_eq!(LANGUAGES.len(), 99);
    }

    #[test]
    fn duration_limit() {
        let l = Limits {
            max_duration_ms: 1000,
        };
        assert!(l.check_duration(16_000, 16_000).is_ok());
        assert!(matches!(
            l.check_duration(16_017, 16_000),
            Err(MediaError::TooLarge {
                what: "duration_ms",
                limit: 1000,
                actual: Some(1001)
            })
        ));
    }
}
