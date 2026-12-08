//! Document inspection (PDF, Office) — **not implemented yet**: every
//! document is refused with [`MediaError::Unsupported`] (fail-closed).
//!
//! # Extension point (for the document worker)
//!
//! Everything document-specific lives in this file; the image code does not
//! need to change.
//!
//! * [`DocumentConfig`]: add the settings (max pages, max decompressed
//!   size, allowed formats, ...). Reachable as
//!   [`InspectConfig::document`](crate::InspectConfig::document).
//! * [`DocumentEngine::inspect`] receives the [`MediaInspector`]: images
//!   embedded in a document go through the full image pipeline with
//!   [`MediaInspector::inspect_embedded_image`] (pass the page number; the
//!   OCR text chunks are tagged with it). Text layers / XML parts become
//!   [`TextSource::Embedded`](crate::TextSource::Embedded) chunks.
//! * Return [`Inspected`] with `forward` = [`Forward::Text`](crate::Forward::Text)
//!   (the extracted text replaces the document, so the model reads nothing
//!   Shield did not read).
//! * Check the [`Deadline`] per page / part and bound every decompression.

use crate::deadline::Deadline;
use crate::{InspectConfig, Inspected, MediaError, MediaInput, MediaInspector, MediaKind};

/// Document settings (none yet).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct DocumentConfig {}

/// Document inspection state (none yet).
#[derive(Debug)]
pub(crate) struct DocumentEngine {}

impl DocumentEngine {
    pub(crate) fn new(_cfg: &InspectConfig) -> Result<Self, MediaError> {
        Ok(Self {})
    }

    pub(crate) fn inspect(
        &self,
        _inspector: &MediaInspector,
        _input: &MediaInput,
        _deadline: Deadline,
    ) -> Result<Inspected, MediaError> {
        // TODO(document): PDF / Office text extraction + embedded image OCR.
        Err(MediaError::Unsupported {
            kind: MediaKind::Document,
            reason: "document inspection is not implemented yet, so documents are refused",
        })
    }
}
