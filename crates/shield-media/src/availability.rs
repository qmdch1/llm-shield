//! Which media kinds can be inspected: the state of each inspection engine.
//!
//! The engines are independent. A [`MediaInspector`](crate::MediaInspector)
//! loads every engine whose models are present and verified, and refuses
//! only the kinds whose engine is missing:
//!
//! | kind | needs | without it |
//! |---|---|---|
//! | image | OCR models | refused ([`MediaError::ModelsMissing`], 503) |
//! | document | nothing (text-based formats); OCR for image-only (scanned) pages | text-based documents are inspected; a document with an image-only page is refused (503); other pictures are skipped (`doc.image_not_inspected`, they are never forwarded) |
//! | audio | the speech model of [`AudioConfig::model`](crate::audio::AudioConfig::model) | refused (503); `audio.enabled = false` refuses audio with 415 and loads nothing |
//!
//! [`Availability::check`] answers the same question from the files alone
//! (size and SHA-256, nothing loaded), for configuration checks;
//! [`MediaInspector::availability`](crate::MediaInspector::availability)
//! reports what was actually loaded.

use std::path::PathBuf;

use crate::audio::SpeechModel;
use crate::{models, InspectConfig, MediaError, MediaKind};

/// State of one inspection engine (OCR or speech-to-text).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum EngineStatus {
    /// Models verified (and, in an inspector, loaded).
    Ready,
    /// Turned off in the configuration (`audio.enabled = false`): its
    /// items are refused with [`MediaError::Unsupported`] (415).
    Disabled,
    /// Model files missing or failing their size / SHA-256 check, one line
    /// per file. Fix: fetch the models (`shield models fetch`).
    Missing(Vec<String>),
    /// The files verified but the model could not be loaded.
    Failed(String),
}

impl EngineStatus {
    pub fn is_ready(&self) -> bool {
        matches!(self, Self::Ready)
    }

    /// Missing or failed (a disabled engine is the operator's choice).
    pub fn is_unavailable(&self) -> bool {
        matches!(self, Self::Missing(_) | Self::Failed(_))
    }

    /// One line per problem (empty when ready or disabled).
    pub fn problems(&self) -> Vec<String> {
        match self {
            Self::Missing(p) => p.clone(),
            Self::Failed(e) => vec![e.clone()],
            Self::Ready | Self::Disabled => Vec::new(),
        }
    }

    pub(crate) fn from_files(r: Result<(), Vec<String>>) -> Self {
        match r {
            Ok(()) => Self::Ready,
            Err(p) => Self::Missing(p),
        }
    }
}

/// Per-kind availability of media inspection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Availability {
    pub models_dir: PathBuf,
    /// OCR: images, image-only (scanned) document pages, pictures inside
    /// documents.
    pub ocr: EngineStatus,
    /// Speech-to-text: audio.
    pub speech: EngineStatus,
    /// The configured speech model.
    pub speech_model: SpeechModel,
    /// `document.ocr_images`: documents OCR their images.
    pub document_ocr: bool,
}

impl Availability {
    /// What an inspector built from `cfg` would be able to inspect, from
    /// the model files alone (presence, size, SHA-256; nothing is loaded).
    /// Reads every needed file once (about 1 GB with whisper-small).
    pub fn check(cfg: &InspectConfig) -> Self {
        let dir = &cfg.models_dir;
        let ocr = EngineStatus::from_files(models::verify_files(
            dir,
            &models::required(&cfg.ocr.languages),
        ));
        let speech = if cfg.audio.enabled {
            EngineStatus::from_files(models::verify_files(
                dir,
                &models::speech_required(cfg.audio.model),
            ))
        } else {
            EngineStatus::Disabled
        };
        Self {
            models_dir: dir.clone(),
            ocr,
            speech,
            speech_model: cfg.audio.model,
            document_ocr: cfg.document.ocr_images,
        }
    }

    /// Whether items of `kind` can be inspected (documents always can;
    /// see [`scanned_pages`](Self::scanned_pages)). A disabled kind is
    /// not inspectable either (refused with 415).
    pub fn can_inspect(&self, kind: MediaKind) -> bool {
        match kind {
            MediaKind::Image => self.ocr.is_ready(),
            MediaKind::Audio => self.speech.is_ready(),
            MediaKind::Document => true,
        }
    }

    /// Whether image-only (scanned) document pages can be read.
    pub fn scanned_pages(&self) -> bool {
        self.document_ocr && self.ocr.is_ready()
    }

    /// Every engine the configuration asks for is ready (nothing missing
    /// or failed).
    pub fn complete(&self) -> bool {
        !self.ocr.is_unavailable() && !self.speech.is_unavailable()
    }

    /// One line per kind, for logs and checks:
    /// `image: ok, document: ok (scanned pages: ok), audio: ok (whisper-small)`.
    pub fn summary(&self) -> String {
        let image = match &self.ocr {
            EngineStatus::Ready => "ok".to_string(),
            EngineStatus::Missing(_) => "missing OCR models".to_string(),
            EngineStatus::Failed(_) => "unavailable (the OCR models failed to load)".to_string(),
            EngineStatus::Disabled => "disabled".to_string(),
        };
        let scanned = if self.scanned_pages() {
            "ok"
        } else if !self.document_ocr {
            "refused, document OCR is disabled"
        } else if matches!(self.ocr, EngineStatus::Missing(_)) {
            "refused, OCR models missing"
        } else {
            "refused, OCR unavailable"
        };
        let name = self.speech_model.name();
        let audio = match &self.speech {
            EngineStatus::Ready => format!("ok ({name})"),
            EngineStatus::Disabled => "disabled (refused)".to_string(),
            EngineStatus::Missing(_) => format!("missing {name}"),
            EngineStatus::Failed(_) => format!("unavailable ({name} failed to load)"),
        };
        format!("image: {image}, document: ok (scanned pages: {scanned}), audio: {audio}")
    }

    /// Every problem of every engine, one line each.
    pub fn problems(&self) -> Vec<String> {
        let mut v = self.ocr.problems();
        for p in self.speech.problems() {
            if !v.contains(&p) {
                v.push(p);
            }
        }
        v
    }

    /// The error [`MediaInspector::inspect`](crate::MediaInspector::inspect)
    /// returns at once for an item of `kind` because its engine is missing
    /// or failed ([`MediaError::ModelsMissing`]). `None` for documents
    /// (only an image-only page needs OCR, which is known after parsing)
    /// and for ready or disabled engines.
    pub fn refusal(&self, kind: MediaKind) -> Option<MediaError> {
        match kind {
            MediaKind::Image => self.engine_error(&self.ocr),
            MediaKind::Audio => self.engine_error(&self.speech),
            MediaKind::Document => None,
        }
    }

    pub(crate) fn engine_error(&self, status: &EngineStatus) -> Option<MediaError> {
        status.is_unavailable().then(|| MediaError::ModelsMissing {
            dir: self.models_dir.clone(),
            problems: status.problems(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn avail(ocr: EngineStatus, speech: EngineStatus) -> Availability {
        Availability {
            models_dir: "/m".into(),
            ocr,
            speech,
            speech_model: SpeechModel::WhisperSmall,
            document_ocr: true,
        }
    }

    #[test]
    fn summary_names_each_kind() {
        let missing = || EngineStatus::Missing(vec!["x: not found".into()]);
        let a = avail(EngineStatus::Ready, EngineStatus::Ready);
        assert!(a.complete());
        assert_eq!(
            a.summary(),
            "image: ok, document: ok (scanned pages: ok), audio: ok (whisper-small)"
        );
        let a = avail(EngineStatus::Ready, missing());
        assert!(!a.complete());
        assert!(a.can_inspect(MediaKind::Image) && !a.can_inspect(MediaKind::Audio));
        assert_eq!(
            a.summary(),
            "image: ok, document: ok (scanned pages: ok), audio: missing whisper-small"
        );
        assert!(a.refusal(MediaKind::Audio).is_some());
        assert!(a.refusal(MediaKind::Image).is_none());
        assert!(a.refusal(MediaKind::Document).is_none());
        let a = avail(missing(), EngineStatus::Disabled);
        assert!(!a.complete());
        assert!(a.can_inspect(MediaKind::Document) && !a.scanned_pages());
        assert_eq!(
            a.summary(),
            "image: missing OCR models, document: ok (scanned pages: refused, OCR models \
             missing), audio: disabled (refused)"
        );
        assert_eq!(a.problems(), ["x: not found"]);
        // Disabled is a choice, not a problem.
        let a = avail(EngineStatus::Ready, EngineStatus::Disabled);
        assert!(a.complete());
        assert!(a.refusal(MediaKind::Audio).is_none());
        let mut a = avail(EngineStatus::Failed("boom".into()), EngineStatus::Ready);
        a.document_ocr = false;
        assert!(a.summary().starts_with(
            "image: unavailable (the OCR models failed to load), document: ok (scanned pages: \
             refused, document OCR is disabled)"
        ));
    }
}
