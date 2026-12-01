//! Text normalization extension point (NFKC, zero-width removal, decoding...).

use crate::types::Finding;

/// Output of a [`Normalizer`].
#[derive(Debug, Clone, Default, PartialEq)]
pub struct NormalizedText {
    /// Canonical text all detectors run on.
    pub primary: String,
    /// Additional decoded variants (base64, hex, rot13...) that are also inspected.
    pub variants: Vec<String>,
    /// Findings produced by normalization itself (e.g. Unicode tag
    /// characters or bidi controls that were stripped).
    pub findings: Vec<Finding>,
}

/// Turns raw client text into the canonical form(s) detectors inspect.
pub trait Normalizer: Send + Sync {
    fn normalize(&self, text: &str) -> NormalizedText;
}

/// Default normalizer: returns the text unchanged.
#[derive(Debug, Default, Clone, Copy)]
pub struct IdentityNormalizer;

impl Normalizer for IdentityNormalizer {
    fn normalize(&self, text: &str) -> NormalizedText {
        NormalizedText {
            primary: text.to_string(),
            ..Default::default()
        }
    }
}
