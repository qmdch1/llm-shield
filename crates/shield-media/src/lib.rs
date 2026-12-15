//! Media inspection for LLM Shield: every image, audio clip and document
//! is inspected *inside* Shield before it is forwarded to the model, and
//! what is forwarded is exactly what was inspected.
//!
//! * Fail-closed: anything that cannot be inspected (unknown format, over
//!   a limit, corrupt, deadline passed, models of that kind missing, kind
//!   disabled) is a [`MediaError`] and must be refused by the caller.
//! * The original bytes are never forwarded: images are decoded,
//!   normalised and re-encoded ([`Forward`]) and OCR runs on the
//!   re-encoded pixels; audio is decoded and forwarded as the 16 kHz WAV
//!   that was transcribed; documents are replaced by their extracted text.
//! * Engines are independent ([`Availability`]): the OCR models serve
//!   images and scanned document pages, the speech model serves audio,
//!   text-based documents need no model. A missing engine refuses only
//!   its kinds.
//! * Pure Rust: `image` (png, zune-jpeg, gif, image-webp, bmp) and
//!   `tiff` for decoding,
//!   `tract` for the PaddleOCR ONNX models, an own Whisper implementation
//!   for speech. No C/C++ libraries.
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
//! // Once at startup (verifies and loads the models that are present).
//! let inspector = Arc::new(MediaInspector::new(&cfg)?);
//! println!("{}", inspector.availability().summary());
//! // Per item, inside tokio::task::spawn_blocking (CPU-bound):
//! let input = MediaInput::image(std::fs::read("photo.png").unwrap(), Some("image/png"));
//! let deadline = Instant::now() + cfg.deadline_for(MediaKind::Image);
//! let inspected = inspector.inspect(&input, deadline)?;
//! // Run the text detectors on inspected.text_for_detection(), apply the
//! // policy to inspected.signals, then forward inspected.forward.
//! # Ok(()) }
//! ```
//!
//! See [`image`], [`audio`] and [`document`] for the pipelines and their
//! residual risks, [`models`] for fetching the models.

#![forbid(unsafe_code)]

pub mod audio;
mod availability;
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

pub use availability::{Availability, EngineStatus};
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
/// many threads at once (images and scanned pages use up to
/// [`OcrConfig::threads`] cores per call, from a process-wide budget, audio
/// [`AudioConfig::threads`](audio::AudioConfig::threads)).
pub struct MediaInspector {
    cfg: InspectConfig,
    /// `None`: the OCR models are missing or failed to load.
    ocr: Option<OcrEngine>,
    audio: AudioEngine,
    document: DocumentEngine,
    availability: Availability,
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
            .field("availability", &self.availability)
            .finish_non_exhaustive()
    }
}

impl MediaInspector {
    /// Validates `cfg`, then verifies (size, SHA-256) and loads the models
    /// of every engine that is configured and present: the OCR models
    /// (images, scanned document pages) and the speech model (audio,
    /// unless `audio.enabled` is false). A missing engine does not fail
    /// construction: [`inspect`](Self::inspect) refuses only its kinds with
    /// [`MediaError::ModelsMissing`], and [`availability`](Self::availability)
    /// says which (fetch the models with [`models::fetch_only`] and
    /// [`models::required_for`]). Each model is read once and shared by
    /// every inspector of the process that uses the same models directory
    /// (speech) or held once by this inspector (OCR).
    ///
    /// Errors: [`MediaError::InvalidConfig`] only.
    pub fn new(cfg: &InspectConfig) -> Result<Self, MediaError> {
        cfg.validate().map_err(MediaError::InvalidConfig)?;
        let document = DocumentEngine::new(cfg)?;
        let loaded = models::load(&cfg.models_dir, &cfg.ocr.languages)
            .and_then(|m| OcrEngine::new(&m, &cfg.ocr));
        let (ocr, ocr_status) = match loaded {
            Ok(e) => (Some(e), EngineStatus::Ready),
            Err(MediaError::ModelsMissing { problems, .. }) => {
                (None, EngineStatus::Missing(problems))
            }
            Err(e) => (None, EngineStatus::Failed(e.to_string())),
        };
        let audio = AudioEngine::new(cfg)?;
        let availability = Availability {
            models_dir: cfg.models_dir.clone(),
            ocr: ocr_status,
            speech: audio.status().clone(),
            speech_model: cfg.audio.model,
            document_ocr: cfg.document.ocr_images,
        };
        Ok(Self {
            cfg: cfg.clone(),
            ocr,
            audio,
            document,
            availability,
        })
    }

    pub fn config(&self) -> &InspectConfig {
        &self.cfg
    }

    /// Which kinds this inspector can inspect (what was loaded).
    pub fn availability(&self) -> &Availability {
        &self.availability
    }

    /// Compiles the OCR recogniser plans ahead of the first request
    /// (otherwise done lazily, ~0.5 s in total). Call it from a blocking
    /// thread at startup. Does nothing without the OCR models.
    pub fn warm_up(&self) -> Result<(), MediaError> {
        match &self.ocr {
            Some(ocr) => ocr.warm_up(),
            None => Ok(()),
        }
    }

    /// `Instant::now()` + the configured budget for `kind`.
    pub fn deadline_for(&self, kind: MediaKind) -> Instant {
        Instant::now() + self.cfg.deadline_for(kind)
    }

    /// Inspects one item. Synchronous and CPU-bound: call it from
    /// `spawn_blocking`. Returns [`MediaError::DeadlineExceeded`] soon
    /// after `deadline` (checked between steps; the longest step is one
    /// model run), [`MediaError::ModelsMissing`] at once for an image or
    /// audio item whose engine is not loaded (and for a document with an
    /// image-only page without OCR).
    pub fn inspect(&self, input: &MediaInput, deadline: Instant) -> Result<Inspected, MediaError> {
        if let Some(e) = self.availability.refusal(input.kind) {
            return Err(e);
        }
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
        let Some(ocr) = &self.ocr else {
            return Err(self
                .availability
                .engine_error(&self.availability.ocr)
                .unwrap_or_else(|| MediaError::Internal("OCR engine not loaded".into())));
        };
        let t0 = Instant::now();
        let mut frames: Vec<Vec<ocr::passes::Line>> = Vec::new();
        let mut pass_stats = Vec::new();
        let mut hidden = Vec::new();
        let mut ocr_time = std::time::Duration::ZERO;
        let prepared = image::prepare_with(
            bytes,
            declared_mime,
            filename,
            &self.cfg.image,
            deadline,
            &mut |f| {
                let t = Instant::now();
                let lines =
                    ocr::passes::ocr_frame(ocr, f, &self.cfg.ocr, deadline, &mut pass_stats)?;
                ocr_time += t.elapsed();
                if f.index == 0 {
                    hidden = ocr::passes::hidden_text_signals(&lines, f.rgb, f.width);
                }
                frames.push(lines);
                Ok(())
            },
        )?;
        let (ocr_chunks, frame_signals) = ocr::passes::finish(frames, page, deadline)?;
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
            ocr: ocr_time,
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
