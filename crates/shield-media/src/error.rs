//! [`MediaError`]: why an item could not be inspected.
//!
//! Every error means "refuse the item" (fail-closed). The variants are
//! coarse on purpose so that the proxy can map them to HTTP statuses
//! ([`MediaError::http_status`]) and stable error codes
//! ([`MediaError::code`]) without parsing messages. Messages never contain
//! bytes of the input.

use std::path::PathBuf;

use crate::MediaKind;

/// Why a media item was not inspected (and must therefore be refused).
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum MediaError {
    /// The bytes are not one of the accepted formats of `kind` (for images:
    /// PNG, JPEG, GIF, WebP). `detected` names what the magic bytes look
    /// like when known (`"image/svg+xml"`, `"image/tiff"`, ...).
    #[error("unsupported {kind} format{}: {reason}", detected.map(|d| format!(" ({d})")).unwrap_or_default())]
    UnsupportedFormat {
        kind: MediaKind,
        detected: Option<&'static str>,
        reason: String,
    },

    /// The whole media kind is refused by configuration (audio with
    /// `audio.enabled = false`, a document image page with document OCR
    /// turned off).
    #[error("{kind} inspection is not supported: {reason}")]
    Unsupported {
        kind: MediaKind,
        reason: &'static str,
    },

    /// The declared MIME type (data URI, `Content-Type`, `format` field)
    /// does not match the magic bytes.
    #[error("declared type {declared:?} does not match the content ({detected})")]
    MimeMismatch {
        declared: String,
        detected: &'static str,
    },

    /// A configured limit was exceeded. `what` is one of `bytes`, `width`,
    /// `height`, `pixels`, `allocation`, `frames`, `text_lines`.
    /// Checked before the expensive work (for images: before the pixel
    /// buffer is allocated).
    #[error("{what} limit exceeded: {} (limit {limit})", actual.map(|a| a.to_string()).unwrap_or_else(|| "over".into()))]
    TooLarge {
        what: &'static str,
        limit: u64,
        actual: Option<u64>,
    },

    /// The content claims a supported format but cannot be decoded
    /// (truncated, corrupt, unsupported sub-format such as arithmetic-coded
    /// JPEG).
    #[error("could not decode the {kind}: {reason}")]
    DecodeFailed { kind: MediaKind, reason: String },

    /// The deadline passed before inspection finished. `stage` names where
    /// it was noticed (`decode`, `normalize`, `ocr:det`, ...).
    #[error("inspection deadline exceeded during {stage}")]
    DeadlineExceeded { stage: &'static str },

    /// The models needed for this kind are missing or fail their checksum
    /// (OCR: images and image-only document pages; speech: audio; the other
    /// kinds are not affected). `problems` lists one line per file. Fix
    /// with `shield_media::models::fetch_only` (`shield models fetch`).
    #[error("inspection models missing or invalid in {}: {}", dir.display(), problems.join("; "))]
    ModelsMissing { dir: PathBuf, problems: Vec<String> },

    /// [`InspectConfig::validate`](crate::InspectConfig::validate) failed
    /// (startup only).
    #[error("invalid media inspection config: {0}")]
    InvalidConfig(String),

    /// A bug or an unexpected model/runtime failure.
    #[error("internal media inspection error: {0}")]
    Internal(String),
}

impl MediaError {
    /// The HTTP status the proxy should answer with.
    ///
    /// * 415: [`UnsupportedFormat`](Self::UnsupportedFormat),
    ///   [`Unsupported`](Self::Unsupported), [`MimeMismatch`](Self::MimeMismatch)
    /// * 413: [`TooLarge`](Self::TooLarge)
    /// * 422: [`DecodeFailed`](Self::DecodeFailed)
    /// * 503: [`DeadlineExceeded`](Self::DeadlineExceeded),
    ///   [`ModelsMissing`](Self::ModelsMissing) (the server cannot inspect
    ///   right now; the client did nothing wrong)
    /// * 500: [`Internal`](Self::Internal), [`InvalidConfig`](Self::InvalidConfig)
    pub fn http_status(&self) -> u16 {
        match self {
            Self::UnsupportedFormat { .. }
            | Self::Unsupported { .. }
            | Self::MimeMismatch { .. } => 415,
            Self::TooLarge { .. } => 413,
            Self::DecodeFailed { .. } => 422,
            Self::DeadlineExceeded { .. } | Self::ModelsMissing { .. } => 503,
            Self::Internal(_) | Self::InvalidConfig(_) => 500,
        }
    }

    /// Stable machine-readable code (for the error body, events and metrics).
    pub fn code(&self) -> &'static str {
        match self {
            Self::UnsupportedFormat { .. } => "media_unsupported_format",
            Self::Unsupported { .. } => "media_kind_unsupported",
            Self::MimeMismatch { .. } => "media_mime_mismatch",
            Self::TooLarge { .. } => "media_too_large",
            Self::DecodeFailed { .. } => "media_decode_failed",
            Self::DeadlineExceeded { .. } => "media_inspection_timeout",
            Self::ModelsMissing { .. } => "media_models_missing",
            Self::InvalidConfig(_) => "media_invalid_config",
            Self::Internal(_) => "media_internal_error",
        }
    }

    pub(crate) fn too_large(what: &'static str, limit: u64, actual: u64) -> Self {
        Self::TooLarge {
            what,
            limit,
            actual: Some(actual),
        }
    }

    pub(crate) fn decode(kind: MediaKind, reason: impl Into<String>) -> Self {
        Self::DecodeFailed {
            kind,
            reason: reason.into(),
        }
    }
}
