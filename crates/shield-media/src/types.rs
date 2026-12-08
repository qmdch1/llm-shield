//! Input and output types of [`MediaInspector::inspect`](crate::MediaInspector::inspect).

use std::fmt;
use std::time::Duration;

use crate::config::Background;

/// Kind of media item, as the request declared it (an `image_url` part, an
/// `input_audio` part, a `file` part, ...).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MediaKind {
    Image,
    Audio,
    Document,
}

impl MediaKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Image => "image",
            Self::Audio => "audio",
            Self::Document => "document",
        }
    }
}

impl fmt::Display for MediaKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One media item to inspect. `bytes` is the decoded payload (not base64).
#[derive(Debug, Clone)]
pub struct MediaInput {
    pub kind: MediaKind,
    /// MIME type the client declared (data URI type, `input_audio.format`
    /// mapped to a MIME type, multipart `Content-Type`), if any. Compared
    /// with the magic bytes when `image.strict_mime` is on. Parameters
    /// (`;charset=...`) are ignored.
    pub declared_mime: Option<String>,
    /// File name the client gave, if any (only used for signals).
    pub filename: Option<String>,
    pub bytes: Vec<u8>,
}

impl MediaInput {
    /// An image with a declared MIME type.
    pub fn image(bytes: Vec<u8>, declared_mime: Option<&str>) -> Self {
        Self {
            kind: MediaKind::Image,
            declared_mime: declared_mime.map(str::to_owned),
            filename: None,
            bytes,
        }
    }
}

/// Result of a successful inspection.
///
/// The proxy must run its text detectors over [`extracted_text`]
/// (see [`Inspected::text_for_detection`]), apply its policy to
/// [`signals`], and — if the request is allowed — replace the original item
/// with [`forward`]. Forwarding the original bytes would defeat the
/// inspection: only `forward` is what was inspected.
///
/// [`extracted_text`]: Inspected::extracted_text
/// [`signals`]: Inspected::signals
/// [`forward`]: Inspected::forward
#[derive(Debug, Clone)]
pub struct Inspected {
    pub kind: MediaKind,
    /// All text found: OCR lines (deduplicated across passes, in reading
    /// order per frame), metadata fields, transcripts, document text.
    pub extracted_text: Vec<TextChunk>,
    /// What to send upstream instead of the original item.
    pub forward: Forward,
    /// Structural findings (risk indicators) for the policy.
    pub signals: Vec<Signal>,
    pub stats: Stats,
}

impl Inspected {
    /// All extracted text, one chunk per line, for the text detectors.
    /// Lines keep their reading order so that a sentence wrapped over two
    /// lines is still contiguous.
    pub fn text_for_detection(&self) -> String {
        let mut out = String::new();
        for c in &self.extracted_text {
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(&c.text);
        }
        out
    }

    /// The most severe signal, if any.
    pub fn max_severity(&self) -> Option<Severity> {
        self.signals.iter().map(|s| s.severity).max()
    }
}

/// A piece of extracted text and where it came from.
#[derive(Debug, Clone, PartialEq)]
pub struct TextChunk {
    pub text: String,
    pub source: TextSource,
    /// 0..=1. Mean character confidence for OCR and speech recognition;
    /// 1.0 for text read from the file itself (metadata, text layers).
    pub confidence: f32,
}

/// Where a [`TextChunk`] came from. `Display` gives a compact form such as
/// `ocr:pass=contrast,frame=0,page=-,bg=white` for logs and events.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum TextSource {
    /// Recognised in pixels.
    Ocr {
        pass: OcrPass,
        /// Animation frame (0 = the forwarded frame).
        frame: u32,
        /// Page of a document (`None` for plain images).
        page: Option<u32>,
        /// Background transparent pixels were composited on.
        background: Background,
        /// Line box in the normalised image: x, y, width, height.
        bbox: [u32; 4],
    },
    /// A text-bearing metadata field (`container`: `exif`, `png`, `xmp`,
    /// `jpeg-com`, `iptc`, `gif-comment`, `webp`; `field`: tag or keyword).
    Metadata {
        container: &'static str,
        field: String,
    },
    /// Data after the end of the image (polyglot/appended payload) that is
    /// readable text.
    Trailer,
    /// Text stored in a document (text layer, XML part). For the document
    /// pipeline; `part` names the stream / XML part.
    Embedded { page: Option<u32>, part: String },
    /// Speech-to-text output. For the audio pipeline.
    Transcript {
        segment: u32,
        start_ms: u64,
        end_ms: u64,
    },
}

impl fmt::Display for TextSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ocr {
                pass,
                frame,
                page,
                background,
                ..
            } => {
                write!(f, "ocr:pass={pass},frame={frame},page=")?;
                match page {
                    Some(p) => write!(f, "{p}")?,
                    None => f.write_str("-")?,
                }
                write!(f, ",bg={}", background.as_str())
            }
            Self::Metadata { container, field } => write!(f, "metadata:{container}:{field}"),
            Self::Trailer => f.write_str("trailer"),
            Self::Embedded { page, part } => match page {
                Some(p) => write!(f, "embedded:page={p},part={part}"),
                None => write!(f, "embedded:part={part}"),
            },
            Self::Transcript {
                segment,
                start_ms,
                end_ms,
            } => write!(f, "transcript:segment={segment},ms={start_ms}-{end_ms}"),
        }
    }
}

/// OCR pass (image variant) a line was read in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum OcrPass {
    /// The forwarded pixels, unchanged.
    Base,
    /// Contrast stretch + histogram equalisation.
    Contrast,
    /// Negative of the contrast pass.
    Inverted,
    /// Per-channel local contrast normalisation.
    LocalContrast,
    /// 2x upscale.
    SmallText,
    /// Composite on the non-forwarded background.
    AltBackground,
    /// Colour channels with alpha ignored.
    AlphaIgnored,
}

impl OcrPass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Base => "base",
            Self::Contrast => "contrast",
            Self::Inverted => "inverted",
            Self::LocalContrast => "local_contrast",
            Self::SmallText => "small_text",
            Self::AltBackground => "alt_background",
            Self::AlphaIgnored => "alpha_ignored",
        }
    }
}

impl fmt::Display for OcrPass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What to send upstream in place of the original item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Forward {
    /// Re-encoded media (images: PNG or JPEG, metadata-free, at most
    /// `max_side` pixels on the longest side). Put it in a `data:` URI with
    /// this MIME type.
    Bytes { mime: &'static str, data: Vec<u8> },
    /// Media replaced by text (documents converted to text, audio
    /// transcripts) — to be sent as a text part.
    Text(String),
}

impl Forward {
    /// MIME type of the forwarded payload (`text/plain` for text).
    pub fn mime(&self) -> &'static str {
        match self {
            Self::Bytes { mime, .. } => mime,
            Self::Text(_) => "text/plain",
        }
    }
}

/// A structural finding (risk indicator), independent of the text content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signal {
    /// Stable id. Images emit:
    ///
    /// | id | severity | meaning |
    /// |---|---|---|
    /// | `media.hidden_text_low_contrast` | High | text read in a region with < 12.5 % contrast |
    /// | `media.hidden_text_transparency` | High | text visible only on the non-forwarded background |
    /// | `media.text_under_transparent_pixels` | High | text drawn in fully transparent pixels |
    /// | `media.text_in_other_frame` | Medium | text only in animation frames that are not forwarded |
    /// | `media.trailing_data` | Medium (Low for MPF) | bytes after the end of the image |
    /// | `media.polyglot` | Medium | markers of other formats / active content |
    /// | `media.metadata_truncated` | Medium | metadata text over the budget |
    /// | `media.small_text` | Low | text found only by the 2x upscale pass |
    /// | `media.hidden_rgb_under_alpha` | Low | colour data under alpha 0 (dropped) |
    /// | `media.unknown_chunks` | Low | non-standard PNG / WebP chunks (dropped) |
    /// | `media.malformed_container` | Low | structure walker gave up (decoder accepted) |
    /// | `media.filename_mismatch` | Low | file extension contradicts the content |
    /// | `media.animated` | Info | frame counts |
    /// | `media.metadata_text` | Info | text-bearing metadata fields (extracted, stripped) |
    pub rule_id: &'static str,
    pub severity: Severity,
    /// Human-readable detail (never contains raw input bytes).
    pub detail: String,
}

impl Signal {
    pub(crate) fn new(
        rule_id: &'static str,
        severity: Severity,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            rule_id,
            severity,
            detail: detail.into(),
        }
    }
}

/// Severity of a [`Signal`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// Normal but worth recording (animation, metadata present).
    Info,
    /// Unusual; harmless after re-encoding.
    Low,
    /// Suspicious structure (polyglot, appended data, hidden pixels).
    Medium,
    /// Strong evidence of hiding text from humans (text only readable
    /// after contrast amplification, under transparency, in a non-forwarded
    /// frame).
    High,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }
}

/// Measurements of one inspection.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Stats {
    pub input_bytes: usize,
    /// Bytes of [`Forward::Bytes`] / [`Forward::Text`].
    pub output_bytes: usize,
    /// Sniffed MIME type of the input.
    pub detected_mime: Option<&'static str>,
    /// Canvas size of the input.
    pub source_size: (u32, u32),
    /// Size of the forwarded (and OCR'd) image.
    pub output_size: (u32, u32),
    /// Frames in the input (1 for still images).
    pub frames: u32,
    /// Distinct frames that went through OCR (identical frames are
    /// inspected once).
    pub frames_inspected: u32,
    pub decode: Duration,
    pub normalize: Duration,
    pub ocr: Duration,
    pub total: Duration,
    pub passes: Vec<PassStat>,
}

/// Timing of one OCR pass.
#[derive(Debug, Clone, PartialEq)]
pub struct PassStat {
    pub pass: OcrPass,
    pub frame: u32,
    /// Text boxes found by the detector.
    pub boxes: usize,
    /// Boxes recognised (others were already read in an earlier pass).
    pub recognized: usize,
    /// Lines kept (confidence >= `ocr.min_confidence`).
    pub lines: usize,
    pub det: Duration,
    pub rec: Duration,
    pub elapsed: Duration,
}
