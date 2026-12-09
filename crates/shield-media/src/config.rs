//! [`InspectConfig`]: everything the media pipeline can be tuned with.
//!
//! A plain struct with documented defaults ([`Default`]); the proxy maps its
//! own YAML schema onto it. Call [`InspectConfig::validate`] (done by
//! [`MediaInspector::new`](crate::MediaInspector::new)) before use.

use std::path::PathBuf;
use std::time::Duration;

use crate::audio::AudioConfig;
use crate::document::DocumentConfig;
use crate::MediaKind;

/// Configuration of a [`MediaInspector`](crate::MediaInspector).
#[derive(Debug, Clone, PartialEq)]
pub struct InspectConfig {
    /// Directory with the OCR and speech models (see [`crate::models`]).
    /// Missing or corrupt models disable only the engine that needs them:
    /// [`MediaInspector::inspect`](crate::MediaInspector::inspect) refuses
    /// its kinds with [`MediaError::ModelsMissing`](crate::MediaError::ModelsMissing)
    /// (see [`Availability`](crate::Availability)).
    pub models_dir: PathBuf,
    /// Largest accepted item, in bytes of decoded (not base64) data.
    /// Checked first, before sniffing. Default 20 MiB.
    pub max_input_bytes: u64,
    pub image: ImageConfig,
    pub ocr: OcrConfig,
    /// Audio settings: decoding limits and the speech-to-text model
    /// (Whisper small by default; `enabled: false` refuses audio and loads
    /// no speech model).
    pub audio: AudioConfig,
    /// Document settings: accepted formats, parser limits, OCR of
    /// embedded images.
    pub document: DocumentConfig,
    /// Inspection time budget per kind. The proxy turns this into the
    /// `deadline` passed to [`MediaInspector::inspect`](crate::MediaInspector::inspect)
    /// (see [`InspectConfig::deadline_for`]).
    pub deadlines: KindDeadlines,
}

impl Default for InspectConfig {
    fn default() -> Self {
        Self {
            models_dir: PathBuf::from("models"),
            max_input_bytes: 20 * 1024 * 1024,
            image: ImageConfig::default(),
            ocr: OcrConfig::default(),
            audio: AudioConfig::default(),
            document: DocumentConfig::default(),
            deadlines: KindDeadlines::default(),
        }
    }
}

impl InspectConfig {
    /// The configured time budget for `kind`.
    pub fn deadline_for(&self, kind: MediaKind) -> Duration {
        match kind {
            MediaKind::Image => self.deadlines.image,
            MediaKind::Audio => self.deadlines.audio,
            MediaKind::Document => self.deadlines.document,
        }
    }

    /// Checks value ranges (including the audio and document settings).
    /// Returns every problem, `; `-separated.
    pub fn validate(&self) -> Result<(), String> {
        let mut errs = Vec::new();
        for r in [self.audio.validate(), self.document.validate()] {
            if let Err(e) = r {
                errs.push(e);
            }
        }
        let i = &self.image;
        if self.max_input_bytes == 0 {
            errs.push("max_input_bytes must be > 0".to_string());
        }
        if !(32..=8192).contains(&i.max_side) {
            errs.push(format!(
                "image.max_side must be 32..=8192 (got {})",
                i.max_side
            ));
        }
        if i.limits.max_width == 0 || i.limits.max_height == 0 || i.limits.max_pixels == 0 {
            errs.push("image.limits: max_width, max_height and max_pixels must be > 0".into());
        }
        if i.limits.max_alloc_bytes < 16 * 1024 * 1024 {
            errs.push("image.limits.max_alloc_bytes must be >= 16 MiB".into());
        }
        if !(1..=256).contains(&i.max_frames) {
            errs.push(format!(
                "image.max_frames must be 1..=256 (got {})",
                i.max_frames
            ));
        }
        if let Reencode::Jpeg { quality } = i.reencode {
            if !(50..=100).contains(&quality) {
                errs.push(format!(
                    "image.reencode jpeg quality must be 50..=100 (got {quality})"
                ));
            }
        }
        let o = &self.ocr;
        if o.languages.is_empty() {
            errs.push("ocr.languages must not be empty".into());
        }
        for (name, v) in [
            ("ocr.min_confidence", o.min_confidence),
            ("ocr.det_threshold", o.det_threshold),
            ("ocr.det_box_threshold", o.det_box_threshold),
        ] {
            if !(0.0..1.0).contains(&v) {
                errs.push(format!("{name} must be in [0, 1) (got {v})"));
            }
        }
        if !(1.0..=4.0).contains(&o.det_unclip_ratio) {
            errs.push(format!(
                "ocr.det_unclip_ratio must be 1..=4 (got {})",
                o.det_unclip_ratio
            ));
        }
        if !(256..=4096).contains(&o.det_max_tile) {
            errs.push(format!(
                "ocr.det_max_tile must be 256..=4096 (got {})",
                o.det_max_tile
            ));
        }
        if !(1..=64).contains(&o.threads) {
            errs.push(format!("ocr.threads must be 1..=64 (got {})", o.threads));
        }
        if o.max_lines_per_pass == 0 {
            errs.push("ocr.max_lines_per_pass must be > 0".into());
        }
        for (name, d) in [
            ("deadlines.image", self.deadlines.image),
            ("deadlines.audio", self.deadlines.audio),
            ("deadlines.document", self.deadlines.document),
        ] {
            if d.is_zero() {
                errs.push(format!("{name} must be > 0"));
            }
        }
        if errs.is_empty() {
            Ok(())
        } else {
            Err(errs.join("; "))
        }
    }
}

/// Image decoding and normalisation.
#[derive(Debug, Clone, PartialEq)]
pub struct ImageConfig {
    /// Decoder limits, checked from the headers before pixels are
    /// allocated and enforced again inside the decoders.
    pub limits: ImageLimits,
    /// Most frames of an animated GIF / WebP / APNG that are inspected.
    /// An image with more frames is refused
    /// ([`MediaError::TooLarge`](crate::MediaError::TooLarge) `frames`): a
    /// payload can sit in any frame and flattening would hide it. Only the
    /// first (default) frame is forwarded. Default 16.
    pub max_frames: u32,
    /// Longest side, in pixels, of the forwarded (and OCR'd) image. Larger
    /// images are downscaled with an area-averaging filter. Default 1568:
    /// Qwen2-/2.5-VL accept it unchanged (it is 56 x 28 px patches, under
    /// the default `max_pixels`), it is the common "long edge" bound of
    /// hosted VLM APIs, and it keeps OCR within budget. Set it to the
    /// upstream model's native input (Llama 3.2 Vision: 1120, Gemma 3: 896,
    /// LLaVA-NeXT: 672) so the server does not resample again.
    pub max_side: u32,
    /// How the normalised image is re-encoded before it is forwarded.
    pub reencode: Reencode,
    /// Background that transparent pixels are composited on in the
    /// forwarded image. OCR also runs on the other background
    /// ([`OcrPasses::alt_background`]).
    pub forward_background: Background,
    /// Apply the EXIF orientation before inspection (the forwarded image is
    /// then upright and carries no EXIF). Default true.
    pub apply_orientation: bool,
    /// Refuse an item whose declared MIME type does not match its magic
    /// bytes. Default true.
    pub strict_mime: bool,
    /// Most bytes of text taken from metadata (EXIF, PNG text chunks, XMP,
    /// comments). The rest is dropped with a `media.metadata_truncated`
    /// signal (metadata is never forwarded). Default 64 KiB.
    pub max_metadata_text_bytes: usize,
}

impl Default for ImageConfig {
    fn default() -> Self {
        Self {
            limits: ImageLimits::default(),
            max_frames: 16,
            max_side: 1568,
            reencode: Reencode::default(),
            forward_background: Background::White,
            apply_orientation: true,
            strict_mime: true,
            max_metadata_text_bytes: 64 * 1024,
        }
    }
}

/// Decoder limits for untrusted images.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImageLimits {
    /// Default 8192.
    pub max_width: u32,
    /// Default 8192.
    pub max_height: u32,
    /// Width x height (canvas). Default 40 000 000.
    pub max_pixels: u64,
    /// Largest single allocation a decoder may make. Default 256 MiB.
    pub max_alloc_bytes: u64,
}

impl Default for ImageLimits {
    fn default() -> Self {
        Self {
            max_width: 8192,
            max_height: 8192,
            max_pixels: 40_000_000,
            max_alloc_bytes: 256 * 1024 * 1024,
        }
    }
}

/// Re-encoding of the forwarded image. Both drop all metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reencode {
    /// Lossless. The model sees bit-exactly what was OCR'd, but
    /// least-significant-bit steganography in images that were not
    /// downscaled survives.
    Png,
    /// Lossy (default, quality 90). OCR runs on the decoded JPEG, so the
    /// model still sees what was inspected. Quantisation destroys LSB
    /// steganography and weakens (does not remove) adversarial
    /// perturbations; text stays legible. Smaller requests.
    Jpeg { quality: u8 },
}

impl Default for Reencode {
    fn default() -> Self {
        Self::Jpeg { quality: 90 }
    }
}

impl Reencode {
    /// MIME type of the forwarded bytes.
    pub fn mime(self) -> &'static str {
        match self {
            Self::Png => "image/png",
            Self::Jpeg { .. } => "image/jpeg",
        }
    }
}

/// Background for compositing transparent pixels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Background {
    White,
    Black,
}

impl Background {
    pub(crate) fn value(self) -> f32 {
        match self {
            Self::White => 255.0,
            Self::Black => 0.0,
        }
    }

    pub(crate) fn other(self) -> Self {
        match self {
            Self::White => Self::Black,
            Self::Black => Self::White,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::White => "white",
            Self::Black => "black",
        }
    }
}

/// OCR settings.
#[derive(Debug, Clone, PartialEq)]
pub struct OcrConfig {
    /// Scripts that must be recognised. Default Korean, English, Chinese
    /// and Japanese: text in a script the OCR does not read is invisible
    /// to the detectors, so an injection written in Chinese or Japanese
    /// would pass an image unseen. One recogniser serves each group
    /// ([`crate::models::recognizer_languages`]):
    ///
    /// * `Korean`: Hangul + Latin letters, digits and punctuation, so
    ///   `[Korean, English]` loads only the Korean recogniser;
    /// * `Chinese` / `Japanese`: one PP-OCRv5 model for simplified and
    ///   traditional Chinese, Japanese (kana and kanji) and Latin script
    ///   (16.6 MB);
    /// * `English` alone: the smaller English recogniser.
    ///
    /// Korean together with Chinese or Japanese (the default) loads both
    /// recognisers: every line is read by each and the more confident
    /// reading is kept. That roughly doubles the recognition time;
    /// detection, the larger part of an image inspection, is unchanged,
    /// so an image takes about 14 % longer than with `[Korean, English]`
    /// (small text-only images up to ~50 %), and the loaded recogniser
    /// adds about 200 MB of resident memory.
    pub languages: Vec<OcrLanguage>,
    /// Extra passes for hidden / low-visibility text. The `base` pass on
    /// the forwarded pixels always runs.
    pub passes: OcrPasses,
    /// Run every enabled pass on every frame of an animation. Default
    /// false: frames other than the forwarded one get the `base` and
    /// `local_contrast` passes (they never reach the model; the passes
    /// are there to catch a payload aimed at servers that read other
    /// frames).
    pub all_passes_on_every_frame: bool,
    /// Lines recognised with a lower mean character confidence are
    /// dropped. Default 0.5.
    pub min_confidence: f32,
    /// Most text boxes sent to the recogniser in one pass (boxes already
    /// read in an earlier pass do not count); more is refused
    /// ([`MediaError::TooLarge`](crate::MediaError::TooLarge) `text_lines`).
    /// Default 600.
    pub max_lines_per_pass: usize,
    /// DB detector: probability threshold for text pixels. Default 0.3.
    pub det_threshold: f32,
    /// DB detector: minimum mean probability of a box. Default 0.5 (lower
    /// than PaddleOCR's 0.6 so faint text is still read).
    pub det_box_threshold: f32,
    /// DB detector: box expansion (unclip) ratio. Default 1.6.
    pub det_unclip_ratio: f32,
    /// Largest detector tile side, in pixels (multiple of 32, >= 256).
    /// Larger images are detected in overlapping tiles. The detector needs
    /// ~180 bytes per pixel of a tile: 1024 bounds one run at ~240 MB.
    /// Default 1024.
    pub det_max_tile: u32,
    /// The `small_text` pass (2x upscale) runs only while the upscaled
    /// image has at most this many pixels. Default 4 194 304 (2048 x 2048),
    /// i.e. normalised images up to 1024 x 1024.
    pub small_text_max_pixels: u64,
    /// Most threads one image inspection uses for OCR (the detector runs of
    /// all passes, then the recogniser runs of each pass, in parallel).
    /// The threads beyond the first come from a process-wide budget of a
    /// quarter of the CPUs (at least 1) shared by all inspections, so under
    /// load inspections fall back to one thread each instead of
    /// oversubscribing the CPUs; each running detector tile needs up to
    /// ~180 bytes per pixel (~190 MB for a 1024 x 1024 tile). Results do
    /// not depend on it. 1 = sequential. Default 4.
    pub threads: usize,
}

impl Default for OcrConfig {
    fn default() -> Self {
        Self {
            languages: vec![
                OcrLanguage::Korean,
                OcrLanguage::English,
                OcrLanguage::Chinese,
                OcrLanguage::Japanese,
            ],
            passes: OcrPasses::default(),
            all_passes_on_every_frame: false,
            min_confidence: 0.5,
            max_lines_per_pass: 600,
            det_threshold: 0.3,
            det_box_threshold: 0.5,
            det_unclip_ratio: 1.6,
            det_max_tile: 1024,
            small_text_max_pixels: 2048 * 2048,
            threads: 4,
        }
    }
}

/// Which extra OCR passes run (all on by default). See the module docs of
/// [`crate::image`] for what each one targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OcrPasses {
    /// Percentile contrast stretch + luminance histogram equalisation.
    pub contrast: bool,
    /// Inverted (negative) of the contrast-stretched image.
    pub inverted: bool,
    /// Per-channel local contrast normalisation: makes near-background
    /// colours (`#FEFEFE` on `#FFFFFF`, one-channel differences) visible.
    pub local_contrast: bool,
    /// 2x upscale for tiny text (bounded by `small_text_max_pixels`).
    pub small_text: bool,
    /// Transparent images: also OCR the composite on the other background.
    pub alt_background: bool,
    /// Transparent images whose fully transparent pixels still carry
    /// varying colour: OCR the colour channels with alpha ignored (what a
    /// server that drops alpha would show).
    pub alpha_ignored: bool,
}

impl Default for OcrPasses {
    fn default() -> Self {
        Self {
            contrast: true,
            inverted: true,
            local_contrast: true,
            small_text: true,
            alt_background: true,
            alpha_ignored: true,
        }
    }
}

/// Recognisable scripts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum OcrLanguage {
    Korean,
    English,
    /// Simplified and traditional Chinese (with Latin script).
    Chinese,
    /// Japanese: kana and kanji (with Latin script). Read by the same
    /// recogniser as [`OcrLanguage::Chinese`].
    Japanese,
}

impl OcrLanguage {
    /// Lower-case name (`korean`, `english`, `chinese`, `japanese`).
    pub fn name(self) -> &'static str {
        match self {
            Self::Korean => "korean",
            Self::English => "english",
            Self::Chinese => "chinese",
            Self::Japanese => "japanese",
        }
    }

    /// The language for a name accepted by [`OcrLanguage::name`].
    pub fn from_name(s: &str) -> Option<Self> {
        [Self::Korean, Self::English, Self::Chinese, Self::Japanese]
            .into_iter()
            .find(|l| l.name() == s)
    }
}

/// Inspection time budget per media kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KindDeadlines {
    /// Default 20 s.
    pub image: Duration,
    /// Default 60 s.
    pub audio: Duration,
    /// Default 30 s.
    pub document: Duration,
}

impl Default for KindDeadlines {
    fn default() -> Self {
        Self {
            image: Duration::from_secs(20),
            audio: Duration::from_secs(60),
            document: Duration::from_secs(30),
        }
    }
}
