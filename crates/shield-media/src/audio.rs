//! Audio inspection — **not implemented yet**: every audio item is refused
//! with [`MediaError::Unsupported`] (fail-closed).
//!
//! # Extension point (for the audio worker)
//!
//! Everything audio-specific lives in this file; the image code does not
//! need to change.
//!
//! * [`AudioConfig`]: add the settings (max duration, sample-rate limits,
//!   STT model size, languages, ...). It is reachable as
//!   [`InspectConfig::audio`](crate::InspectConfig::audio).
//! * [`AudioEngine::new`]: load the speech-to-text models once (add the
//!   files to [`crate::models::REGISTRY`] with pinned URLs and SHA-256 and
//!   load them through [`crate::models`]), returning
//!   [`MediaError::ModelsMissing`] when absent.
//! * [`AudioEngine::inspect`]: sniff (WAV/MP3/... by magic bytes, see
//!   [`crate::sniff`]), decode with limits, check the [`Deadline`] inside
//!   loops, transcribe, and return
//!   [`Inspected`] with `extracted_text` = transcript chunks
//!   ([`TextSource::Transcript`](crate::TextSource::Transcript)) and
//!   `forward` = [`Forward::Text`](crate::Forward::Text) (the transcript
//!   replaces the audio, so the model hears nothing Shield did not read)
//!   or re-encoded audio bytes.

use crate::deadline::Deadline;
use crate::{InspectConfig, Inspected, MediaError, MediaInput, MediaKind};

/// Audio settings (none yet).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct AudioConfig {}

/// Loaded audio models (none yet).
#[derive(Debug)]
pub(crate) struct AudioEngine {}

impl AudioEngine {
    pub(crate) fn new(_cfg: &InspectConfig) -> Result<Self, MediaError> {
        Ok(Self {})
    }

    pub(crate) fn inspect(
        &self,
        _input: &MediaInput,
        _deadline: Deadline,
    ) -> Result<Inspected, MediaError> {
        // TODO(audio): speech-to-text (pure Rust Whisper) and re-encoding.
        Err(MediaError::Unsupported {
            kind: MediaKind::Audio,
            reason: "audio inspection is not implemented yet, so audio is refused",
        })
    }
}
