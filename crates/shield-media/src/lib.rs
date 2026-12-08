//! Media inspection for LLM Shield: every image (and later audio clip and
//! document) is inspected *inside* Shield before it is forwarded to the
//! model, and what is forwarded is exactly what was inspected.
//!
//! * Fail-closed: anything that cannot be inspected (unknown format, over
//!   a limit, corrupt, deadline passed, models missing, kind not
//!   implemented) is a [`MediaError`] and must be refused by the caller.
//! * The original bytes are never forwarded: images are decoded,
//!   normalised and re-encoded ([`Forward`]), and OCR runs on the
//!   re-encoded pixels.
//! * Pure Rust: `image` (png, zune-jpeg, gif, image-webp) for decoding and
//!   `tract` for the PaddleOCR ONNX models. No C/C++ libraries.
//!
//! # Usage (proxy side)
//!
//! ```no_run
//! use std::sync::Arc;
//! use std::time::Instant;
//! use shield_media::{InspectConfig, MediaInput, MediaInspector, MediaKind};
//!
//! # fn main() -> Result<(), shield_media::MediaError> {
//! let cfg = InspectConfig { models_dir: "/var/lib/shield/models".into(), ..Default::default() };
//! // Once at startup (loads and verifies the OCR models).
//! let inspector = Arc::new(MediaInspector::new(&cfg)?);
//! // Per item, inside tokio::task::spawn_blocking (CPU-bound):
//! let input = MediaInput::image(std::fs::read("photo.png").unwrap(), Some("image/png"));
//! let deadline = Instant::now() + cfg.deadline_for(MediaKind::Image);
//! let inspected = inspector.inspect(&input, deadline)?;
//! // Run the text detectors on inspected.text_for_detection(), apply the
//! // policy to inspected.signals, then forward inspected.forward.
//! # Ok(()) }
//! ```
//!
//! See [`image`] for the pipeline and its residual risks, [`models`] for
//! fetching the OCR models, [`audio`] / [`document`] for the extension
//! points of the other kinds.

#![forbid(unsafe_code)]

pub mod audio;
mod config;
mod deadline;
pub mod document;
mod error;
pub mod image;
pub mod models;
mod ocr;
pub mod sniff;
mod text;
mod types;

use std::time::Instant;

pub use config::{
    Background, ImageConfig, ImageLimits, InspectConfig, KindDeadlines, OcrConfig, OcrLanguage,
    OcrPasses, Reencode,
};
pub use deadline::Deadline;
pub use error::MediaError;
pub use types::{
    Forward, Inspected, MediaInput, MediaKind, OcrPass, PassStat, Severity, Signal, Stats,
    TextChunk, TextSource,
};

use audio::AudioEngine;
use document::DocumentEngine;
use ocr::OcrEngine;

/// Inspects media items. Create once (it loads the models), share behind an
/// `Arc`; [`inspect`](Self::inspect) takes `&self` and is safe to call from
/// many threads at once (each call uses one CPU core).
pub struct MediaInspector {
    cfg: InspectConfig,
    ocr: OcrEngine,
    audio: AudioEngine,
    document: DocumentEngine,
}

// Shared across request tasks behind an `Arc` (compile-time check).
const _: () = {
    const fn send_sync<T: Send + Sync>() {}
    send_sync::<MediaInspector>();
};

impl std::fmt::Debug for MediaInspector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MediaInspector")
            .field("cfg", &self.cfg)
            .finish_non_exhaustive()
    }
}

impl MediaInspector {
    /// Validates `cfg`, verifies (SHA-256) and loads the models.
    ///
    /// Errors: [`MediaError::InvalidConfig`], [`MediaError::ModelsMissing`]
    /// (fetch them with [`models::fetch`]), [`MediaError::Internal`] (a
    /// model failed to load in the inference runtime).
    pub fn new(cfg: &InspectConfig) -> Result<Self, MediaError> {
        cfg.validate().map_err(MediaError::InvalidConfig)?;
        let models = models::load(&cfg.models_dir, &cfg.ocr.languages)?;
        let ocr = OcrEngine::new(&models, &cfg.ocr)?;
        Ok(Self {
            cfg: cfg.clone(),
            ocr,
            audio: AudioEngine::new(cfg)?,
            document: DocumentEngine::new(cfg)?,
        })
    }

    pub fn config(&self) -> &InspectConfig {
        &self.cfg
    }

    /// Compiles the OCR recogniser plans ahead of the first request
    /// (otherwise done lazily, ~0.5 s in total). Call it from a blocking
    /// thread at startup.
    pub fn warm_up(&self) -> Result<(), MediaError> {
        self.ocr.warm_up()
    }

    /// `Instant::now()` + the configured budget for `kind`.
    pub fn deadline_for(&self, kind: MediaKind) -> Instant {
        Instant::now() + self.cfg.deadline_for(kind)
    }

    /// Inspects one item. Synchronous and CPU-bound: call it from
    /// `spawn_blocking`. Returns [`MediaError::DeadlineExceeded`] soon
    /// after `deadline` (checked between steps; the longest step is one
    /// model run).
    pub fn inspect(&self, input: &MediaInput, deadline: Instant) -> Result<Inspected, MediaError> {
        let deadline = Deadline::new(deadline);
        let len = input.bytes.len() as u64;
        if len > self.cfg.max_input_bytes {
            return Err(MediaError::too_large(
                "bytes",
                self.cfg.max_input_bytes,
                len,
            ));
        }
        if input.bytes.is_empty() {
            return Err(MediaError::decode(input.kind, "empty item"));
        }
        match input.kind {
            MediaKind::Image => self.inspect_image(
                &input.bytes,
                input.declared_mime.as_deref(),
                input.filename.as_deref(),
                None,
                deadline,
            ),
            MediaKind::Audio => self.audio.inspect(input, deadline),
            MediaKind::Document => self.document.inspect(self, input, deadline),
        }
    }

    /// Runs the full image pipeline on an image found inside another item
    /// (a document page or embedded picture). OCR chunks carry `page`.
    /// The MIME type is taken from the magic bytes.
    pub fn inspect_embedded_image(
        &self,
        bytes: &[u8],
        page: Option<u32>,
        deadline: Instant,
    ) -> Result<Inspected, MediaError> {
        self.inspect_image(bytes, None, None, page, Deadline::new(deadline))
    }

    fn inspect_image(
        &self,
        bytes: &[u8],
        declared_mime: Option<&str>,
        filename: Option<&str>,
        page: Option<u32>,
        deadline: Deadline,
    ) -> Result<Inspected, MediaError> {
        let t0 = Instant::now();
        let mut frames: Vec<Vec<ocr::passes::Line>> = Vec::new();
        let mut pass_stats = Vec::new();
        let mut hidden = Vec::new();
        let prepared = image::prepare_with(
            bytes,
            declared_mime,
            filename,
            &self.cfg.image,
            deadline,
            &mut |f| {
                let lines =
                    ocr::passes::ocr_frame(&self.ocr, f, &self.cfg.ocr, deadline, &mut pass_stats)?;
                if f.index == 0 {
                    hidden = ocr::passes::hidden_text_signals(&lines, f.rgb, f.width);
                }
                frames.push(lines);
                Ok(())
            },
        )?;
        let (ocr_chunks, frame_signals) = ocr::passes::finish(frames, page);
        let mut extracted_text = prepared.metadata_text;
        extracted_text.extend(ocr_chunks);
        let mut signals = prepared.signals;
        signals.extend(hidden);
        signals.extend(frame_signals);
        let output_bytes = match &prepared.forward {
            Forward::Bytes { data, .. } => data.len(),
            Forward::Text(t) => t.len(),
        };
        let stats = Stats {
            input_bytes: bytes.len(),
            output_bytes,
            detected_mime: Some(prepared.detected.mime()),
            source_size: prepared.source_size,
            output_size: prepared.size,
            frames: prepared.frames,
            frames_inspected: prepared.frames_inspected,
            decode: prepared.decode,
            normalize: prepared.normalize,
            ocr: ocr::passes::total(&pass_stats),
            total: t0.elapsed(),
            passes: pass_stats,
        };
        Ok(Inspected {
            kind: MediaKind::Image,
            extracted_text,
            forward: prepared.forward,
            signals,
            stats,
        })
    }
}
