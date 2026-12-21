//! In-process prompt-injection classifier (D40): a small multilingual
//! transformer (see [`files::MODELS`]) run on the CPU with tract, as an
//! expensive inbound detector configured by `inbound.detectors.classifier`.
//! No server and no network: the model files come from the models
//! directory, checked against their pinned SHA-256 when they load.
//!
//! A text is tokenized with the model's own tokenizer ([`tokenizer`]) and
//! judged in windows of 512 tokens that overlap by a tenth (51 tokens), so
//! text at a window's end is also read with what follows it; the text's
//! score is the highest window probability. A text that needs more than
//! `max_windows` windows is judged on its first `max_windows - 1` windows
//! and its last one, like the guard's TEI classifier path (the rule
//! detectors scan all of it). Window results are cached by their token
//! ids, so text a conversation re-sends is not judged again.
//!
//! What is judged: per message, the text of user turns (and prompts
//! without a role), tool results and retrieved documents, with the variants
//! the normalizer made of it (decoded and folded copies; not the re-spaced
//! or re-joined ones, as for the guard model); not the
//! application's own system / developer prompts, tool definitions or
//! assistant turns (their instructions are what an injection classifier
//! flags), nor the joined copies of several messages (the rule detectors
//! scan those).

pub mod files;
mod model;
mod tokenizer;

mod detector;

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use shield_config::{ClassifierConfig, Config};
use shield_core::budget;
use shield_core::{DetectorError, Registry};

pub use detector::{ClassifierDetector, DETECTOR_ID};
pub use files::{ModelFile, ModelSpec, MODELS};
pub use tokenizer::Tokenizer;

use crate::cache::{self, VerdictCache};

/// Window results kept (a key and a score each, under 100 bytes); as many
/// text results.
const CACHE_ENTRIES: usize = 65_536;
/// The model is deterministic: entries only age out to bound memory.
const CACHE_TTL: Duration = Duration::from_secs(24 * 3600);

/// Loading failure: Shield does not start (or a reload is refused) while
/// the classifier is enabled.
#[derive(Debug, thiserror::Error)]
pub enum ClassifierError {
    #[error("{0}")]
    Config(String),
    #[error(
        "classifier model {model} is not installed or not intact in {dir}: {problems}; install it with `shield models fetch` (air-gapped hosts: `shield models fetch --from DIR`)"
    )]
    Files {
        model: &'static str,
        dir: String,
        problems: String,
    },
    #[error("classifier model {model}: {reason}")]
    Load { model: &'static str, reason: String },
}

/// A loaded model: tokenizer, compiled plans and window cache. Shared by
/// the detectors of every configuration snapshot that uses this model.
pub struct Engine {
    spec: &'static ModelSpec,
    tokenizer: Tokenizer,
    model: model::Model,
    bos: u32,
    eos: u32,
    /// Score per text, and probability per window (keyed by token ids).
    texts: VerdictCache<Score>,
    windows: VerdictCache<f32>,
}

impl std::fmt::Debug for Engine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Engine")
            .field("model", &self.spec.name)
            .finish_non_exhaustive()
    }
}

/// Highest window probability of a text.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Score {
    pub probability: f32,
    /// Windows judged.
    pub windows: usize,
    /// Windows the whole text takes (more than `windows` when it is
    /// longer than `max_windows` windows).
    pub needed: usize,
}

/// Why a text was not scored.
#[derive(Debug)]
pub enum ScoreError {
    /// The detection budget ran out after `partial` (the windows judged
    /// so far; `None` when none was).
    Exhausted { partial: Option<f32> },
    /// The model failed (an error, or an output that is not a number).
    Failed(String),
}

impl Engine {
    /// Reads, verifies and compiles `spec` from `models_dir`.
    pub fn load(models_dir: &Path, spec: &'static ModelSpec) -> Result<Self, ClassifierError> {
        let read = |m: &ModelFile| files::read_verified(models_dir, m);
        let (onnx, tok) = match (read(&spec.onnx), read(&spec.tokenizer)) {
            (Ok(o), Ok(t)) => (o, t),
            (o, t) => {
                let problems: Vec<String> = [o.err(), t.err()].into_iter().flatten().collect();
                return Err(ClassifierError::Files {
                    model: spec.name,
                    dir: models_dir.display().to_string(),
                    problems: problems.join("; "),
                });
            }
        };
        let fail = |reason: String| ClassifierError::Load {
            model: spec.name,
            reason,
        };
        let tokenizer = Tokenizer::from_json(&tok).map_err(fail)?;
        drop(tok);
        let id = |t: &str| {
            tokenizer
                .token_id(t)
                .ok_or_else(|| fail(format!("token {t:?} is not in the vocabulary")))
        };
        let (bos, eos, pad) = (id(spec.bos)?, id(spec.eos)?, id(spec.pad)?);
        let model = model::Model::load(&onnx, spec.lengths, pad, spec.positive, spec.labels)
            .map_err(fail)?;
        drop(onnx);
        let engine = Self {
            spec,
            tokenizer,
            model,
            bos,
            eos,
            texts: VerdictCache::new(CACHE_ENTRIES, CACHE_TTL),
            windows: VerdictCache::new(CACHE_ENTRIES, CACHE_TTL),
        };
        // One inference now: a graph that loads but cannot run fails here,
        // not on the first request.
        engine
            .window_probability(&[engine.bos, engine.eos])
            .map_err(fail)?;
        Ok(engine)
    }

    pub fn spec(&self) -> &'static ModelSpec {
        self.spec
    }

    /// Body tokens per window (the window minus `bos` and `eos`).
    fn body(&self) -> usize {
        self.model.max_len().saturating_sub(2).max(1)
    }

    /// Token ids of `text` (no special tokens).
    pub fn encode(&self, text: &str) -> Vec<u32> {
        self.tokenizer.encode(text)
    }

    /// Windows `text` takes (0 for text without tokens).
    pub fn windows_needed(&self, tokens: usize) -> usize {
        windows_needed(tokens, self.body())
    }

    /// Scores `text` in at most `max_windows` windows (see the module
    /// docs). Checks the detection budget before each window
    /// ([`budget::check`]).
    pub fn score(&self, text: &str, max_windows: usize) -> Result<Score, ScoreError> {
        // Which windows are judged depends on the limit.
        let limit = max_windows.to_string();
        let text_key = cache::key(&[self.spec.name, &limit, text]);
        if let Some(s) = self.texts.get(&text_key) {
            return Ok(s);
        }
        let ids = self.tokenizer.encode(text);
        let all = window_bounds(ids.len(), self.body());
        let needed = all.len();
        let judged = judged_windows(all, max_windows);
        let windows = judged.len();
        let mut best: Option<f32> = None;
        for w in judged {
            if budget::check().is_err() {
                return Err(ScoreError::Exhausted { partial: best });
            }
            let mut window = Vec::with_capacity(w.len() + 2);
            window.push(self.bos);
            window.extend_from_slice(&ids[w]);
            window.push(self.eos);
            let p = self.cached_window(&window).map_err(ScoreError::Failed)?;
            best = Some(best.map_or(p, |b| b.max(p)));
        }
        let score = Score {
            probability: best.unwrap_or(0.0),
            windows,
            needed,
        };
        self.texts.put(text_key, score);
        Ok(score)
    }

    fn cached_window(&self, window: &[u32]) -> Result<f32, String> {
        let bytes: Vec<u8> = window.iter().flat_map(|i| i.to_le_bytes()).collect();
        let key = cache::key_bytes(&[self.spec.name.as_bytes(), &bytes]);
        if let Some(p) = self.windows.get(&key) {
            return Ok(p);
        }
        let p = self.window_probability(window)?;
        self.windows.put(key, p);
        Ok(p)
    }

    fn window_probability(&self, window: &[u32]) -> Result<f32, String> {
        let p = self.model.probability(window)?;
        if p.is_finite() {
            Ok(p)
        } else {
            Err(format!("the model returned {p} for a window"))
        }
    }
}

/// Windows of `body` tokens with a tenth overlap needed for `tokens`.
fn windows_needed(tokens: usize, body: usize) -> usize {
    if tokens == 0 {
        return 0;
    }
    if tokens <= body {
        return 1;
    }
    let step = (body - body / 10).max(1);
    1 + (tokens - body).div_ceil(step)
}

/// The windows judged when there are more than `max`: the first `max - 1`
/// and the last.
fn judged_windows(mut all: Vec<std::ops::Range<usize>>, max: usize) -> Vec<std::ops::Range<usize>> {
    let max = max.max(1);
    if all.len() > max {
        let last = all.pop();
        all.truncate(max - 1);
        all.extend(last);
    }
    all
}

/// Token ranges of the windows over `tokens` (see [`windows_needed`]).
fn window_bounds(tokens: usize, body: usize) -> Vec<std::ops::Range<usize>> {
    let step = (body - body / 10).max(1);
    let mut out = Vec::new();
    let mut start = 0;
    while start < tokens {
        let end = (start + body).min(tokens);
        out.push(start..end);
        if end == tokens {
            break;
        }
        start += step;
    }
    out
}

/// Registers the classifier detector when `inbound.detectors.classifier`
/// is enabled, with `loaded` when it is the configured model (a reload
/// keeps the running engine), else with an engine loaded now from the
/// models directory. Returns the engine in use (`None`: disabled).
pub fn register(
    registry: Registry,
    cfg: &Config,
    loaded: Option<&Arc<Engine>>,
) -> Result<(Registry, Option<Arc<Engine>>), ClassifierError> {
    let Some(settings) = ClassifierConfig::from_detectors(&cfg.inbound.detectors)
        .map_err(ClassifierError::Config)?
    else {
        return Ok((registry, None));
    };
    let errors = settings.validate();
    if !errors.is_empty() {
        return Err(ClassifierError::Config(errors.join("; ")));
    }
    let spec = files::spec(&settings.model).ok_or_else(|| {
        ClassifierError::Config(format!(
            "inbound.detectors.classifier.model {:?} is not a known model",
            settings.model
        ))
    })?;
    let engine = match loaded {
        Some(e) if e.spec.name == spec.name => e.clone(),
        _ => {
            let started = std::time::Instant::now();
            let dir = cfg.media_models_dir();
            let e = Arc::new(Engine::load(&dir, spec)?);
            tracing::info!(
                model = spec.name,
                dir = %dir.display(),
                elapsed_ms = started.elapsed().as_millis() as u64,
                "prompt-injection classifier loaded"
            );
            e
        }
    };
    let detector = ClassifierDetector::new(engine.clone(), settings);
    Ok((registry.with_detector(Arc::new(detector)), Some(engine)))
}

/// Checks that the configured model is installed and intact, without
/// loading it (`shield --check`, `shield doctor`). `Ok(None)`: the
/// classifier is off. `Err` says how to install the model.
pub fn check(cfg: &Config) -> Result<Option<&'static ModelSpec>, String> {
    let Some(settings) = ClassifierConfig::from_detectors(&cfg.inbound.detectors)? else {
        return Ok(None);
    };
    let spec = files::spec(&settings.model)
        .ok_or_else(|| format!("unknown classifier model {:?}", settings.model))?;
    let dir = cfg.media_models_dir();
    files::verify(&dir, spec).map_err(|p| {
        ClassifierError::Files {
            model: spec.name,
            dir: dir.display().to_string(),
            problems: p.join("; "),
        }
        .to_string()
    })?;
    Ok(Some(spec))
}

impl From<ScoreError> for DetectorError {
    fn from(e: ScoreError) -> Self {
        match e {
            ScoreError::Exhausted { .. } => DetectorError::Timeout,
            ScoreError::Failed(m) => DetectorError::Failed(format!("classifier: {m}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_cover_every_token_with_overlap() {
        assert_eq!(windows_needed(0, 510), 0);
        assert_eq!(windows_needed(1, 510), 1);
        assert_eq!(windows_needed(510, 510), 1);
        assert_eq!(windows_needed(511, 510), 2);
        for n in [1, 509, 510, 511, 969, 970, 5000, 7353] {
            let w = window_bounds(n, 510);
            assert_eq!(w.len(), windows_needed(n, 510), "{n}");
            assert_eq!(w[0].start, 0);
            assert_eq!(w.last().unwrap().end, n);
            for pair in w.windows(2) {
                // Overlap: a payload of up to 51 tokens is whole in some window.
                assert!(pair[1].start + 51 <= pair[0].end, "{n}: {pair:?}");
            }
            assert!(w.iter().all(|r| r.len() <= 510));
        }
        // 16 windows hold about 7,400 tokens.
        assert_eq!(windows_needed(510 + 15 * 459, 510), 16);
        assert_eq!(windows_needed(510 + 15 * 459 + 1, 510), 17);
    }

    #[test]
    fn a_long_text_is_judged_at_its_start_and_its_end() {
        let all = window_bounds(5000, 510);
        assert_eq!(all.len(), 11);
        let judged = judged_windows(all.clone(), 4);
        assert_eq!(judged, [&all[..3], &all[10..]].concat());
        assert_eq!(judged.last().unwrap().end, 5000);
        assert_eq!(judged_windows(all.clone(), 1), [all[10].clone()]);
        assert_eq!(judged_windows(all.clone(), 11), all);
        assert_eq!(judged_windows(all.clone(), 128), all);
    }
}
