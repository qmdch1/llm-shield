//! In-process prompt-injection classifier (D40): a small multilingual
//! transformer (see [`files::MODELS`]) run on the CPU with tract, as an
//! expensive inbound detector configured by `inbound.detectors.classifier`.
//! No server and no network: the model files come from the models
//! directory, checked against their pinned SHA-256 when they load.
//!
//! A text is tokenized with the model's own tokenizer ([`tokenizer`]) and
//! judged in windows of 512 tokens that overlap by a tenth (51 tokens), so
//! text at a window's end is also read with what follows it; the text's
//! score is the highest window probability. Every window of a text is
//! judged: a text that needs more than `max_windows` windows is over the
//! limit ([`ScoreError::TooLong`]; the proxy applies `over_limit`, not
//! `failure_policy`). With `over_limit: rules_only` such a text is judged
//! on a sample of `max_windows` of its windows ([`Engine::score_sample`]:
//! the first half, the last, the rest spread evenly between) and still
//! reported as over the limit when the sample finds nothing. Window results
//! are cached by their token ids and text results by the text (whole
//! texts only, never a sample), so text a conversation re-sends is not
//! judged again.
//!
//! Work is charged before it is done: [`Engine::score`] charges the
//! windows it has to compute for a text (those not in the cache) to the
//! detection budget ([`budget::charge`]), all at once, before it computes
//! any, and checks the budget's deadline between windows. The proxy's
//! pipeline relies on this to count the windows a request needs before
//! any inference: it offers each text in a budget scope with no allowance,
//! where the charge fails and the scope's counter holds the count.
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

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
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
    /// The models directory its files were read (and verified) from.
    dir: PathBuf,
    tokenizer: Tokenizer,
    model: model::Model,
    bos: u32,
    eos: u32,
    /// Score per text, and probability per window (keyed by token ids).
    texts: VerdictCache<Score>,
    windows: VerdictCache<f32>,
    /// Windows run through the model since load (diagnostics, tests).
    inferences: AtomicU64,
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
    /// Windows the text takes, all of them judged.
    pub windows: usize,
}

/// Highest window probability of a sample of a text's windows
/// ([`Engine::score_sample`]).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Sampled {
    pub probability: f32,
    /// Windows judged.
    pub judged: usize,
    /// Windows the text takes.
    pub windows: usize,
}

/// Why a text was not scored.
#[derive(Debug, PartialEq)]
pub enum ScoreError {
    /// The text takes more windows than the cap: nothing of it was judged.
    TooLong { needed: usize, cap: usize },
    /// The detection budget ran out (its deadline passed, or the windows
    /// to compute did not fit its allowance) after `partial`: the highest
    /// probability of the windows already judged (`None`: none).
    Exhausted { partial: Option<f32> },
    /// The model failed (an error, or an output that is not a number).
    Failed(String),
}

impl std::fmt::Display for ScoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ScoreError::TooLong { needed, cap } => write!(
                f,
                "{}: a text needs {needed} windows, more than \
                 inbound.detectors.classifier.max_windows ({cap}); it was not judged",
                shield_config::CLASSIFIER_OVER_LIMIT
            ),
            ScoreError::Exhausted { .. } => f.write_str("classifier: detection budget exhausted"),
            ScoreError::Failed(m) => write!(f, "classifier: {m}"),
        }
    }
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
            dir: models_dir.to_path_buf(),
            tokenizer,
            model,
            bos,
            eos,
            texts: VerdictCache::new(CACHE_ENTRIES, CACHE_TTL),
            windows: VerdictCache::new(CACHE_ENTRIES, CACHE_TTL),
            inferences: AtomicU64::new(0),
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

    /// The models directory the engine's files were read (and verified)
    /// from.
    pub fn dir(&self) -> &Path {
        &self.dir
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

    /// Windows run through the model since the engine was loaded (cache
    /// hits are not counted).
    #[doc(hidden)]
    pub fn inferences(&self) -> u64 {
        self.inferences.load(Ordering::Relaxed)
    }

    /// Scores `text` on all its windows, or refuses it when it takes more
    /// than `cap` (see the module docs). The windows not in the cache are
    /// charged to the detection budget before any is computed
    /// ([`budget::charge`]), and its deadline is checked before each.
    pub fn score(&self, text: &str, cap: usize) -> Result<Score, ScoreError> {
        let text_key = cache::key(&[self.spec.name, text]);
        if let Some(s) = self.texts.get(&text_key) {
            // The cap holds whatever the cache knows: a text judged under a
            // larger cap is refused like a new one.
            if s.windows > cap {
                return Err(ScoreError::TooLong {
                    needed: s.windows,
                    cap,
                });
            }
            return Ok(s);
        }
        let ids = self.tokenizer.encode(text);
        let needed = self.windows_needed(ids.len());
        if needed > cap {
            return Err(ScoreError::TooLong { needed, cap });
        }
        let bounds = window_bounds(ids.len(), self.body());
        let best = self.judge_windows(&ids, &bounds)?;
        let score = Score {
            probability: best.unwrap_or(0.0),
            windows: needed,
        };
        self.texts.put(text_key, score);
        Ok(score)
    }

    /// Scores a sample of `cap` windows of `text`, for a text over the cap
    /// that is judged anyway (`over_limit: rules_only`): the first half of
    /// the cap, the last window, and the rest spread evenly between (see
    /// [`sample`]). A text within the cap is judged whole, as by
    /// [`Engine::score`]. Charged and checked like [`Engine::score`]; the
    /// result of a sample is not cached as the text's score (its windows
    /// are, each one judged whole).
    pub fn score_sample(&self, text: &str, cap: usize) -> Result<Sampled, ScoreError> {
        let cap = cap.max(1);
        let ids = self.tokenizer.encode(text);
        let bounds = window_bounds(ids.len(), self.body());
        let picked: Vec<std::ops::Range<usize>> = sample(bounds.len(), cap)
            .into_iter()
            .map(|i| bounds[i].clone())
            .collect();
        let best = self.judge_windows(&ids, &picked)?;
        Ok(Sampled {
            probability: best.unwrap_or(0.0),
            judged: picked.len(),
            windows: bounds.len(),
        })
    }

    /// Highest probability of the windows `bounds` of `ids` (`None`: no
    /// window). Windows already judged come from the cache; each other
    /// distinct window is computed once, all of them charged to the
    /// detection budget before any is computed.
    fn judge_windows(
        &self,
        ids: &[u32],
        bounds: &[std::ops::Range<usize>],
    ) -> Result<Option<f32>, ScoreError> {
        let mut best: Option<f32> = None;
        let mut todo: Vec<(cache::Key, Vec<u32>)> = Vec::new();
        let mut queued = std::collections::HashSet::new();
        for w in bounds {
            let mut window = Vec::with_capacity(w.len() + 2);
            window.push(self.bos);
            window.extend_from_slice(&ids[w.clone()]);
            window.push(self.eos);
            let key = self.window_key(&window);
            match self.windows.get(&key) {
                Some(p) => best = highest(best, p),
                None if queued.insert(key) => todo.push((key, window)),
                None => {}
            }
        }
        if budget::charge(todo.len()).is_err() {
            return Err(ScoreError::Exhausted { partial: best });
        }
        for (key, window) in todo {
            if budget::check().is_err() {
                return Err(ScoreError::Exhausted { partial: best });
            }
            let p = self
                .window_probability(&window)
                .map_err(ScoreError::Failed)?;
            self.windows.put(key, p);
            best = highest(best, p);
        }
        Ok(best)
    }

    fn window_key(&self, window: &[u32]) -> cache::Key {
        let bytes: Vec<u8> = window.iter().flat_map(|i| i.to_le_bytes()).collect();
        cache::key_bytes(&[self.spec.name.as_bytes(), &bytes])
    }

    fn window_probability(&self, window: &[u32]) -> Result<f32, String> {
        self.inferences.fetch_add(1, Ordering::Relaxed);
        let p = self.model.probability(window)?;
        if p.is_finite() {
            Ok(p)
        } else {
            Err(format!("the model returned {p} for a window"))
        }
    }
}

fn highest(best: Option<f32>, p: f32) -> Option<f32> {
    Some(best.map_or(p, |b| b.max(p)))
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

/// Indices of the windows judged when a text of `windows` windows is
/// judged on `cap` of them: all of them within the cap; else the first
/// half of the cap, the last window, and the rest spread evenly over the
/// windows between (an instruction at the start or the end of a long text
/// is in the sample; one in the middle may not be). Ascending, distinct.
fn sample(windows: usize, cap: usize) -> Vec<usize> {
    if windows <= cap {
        return (0..windows).collect();
    }
    if cap <= 1 {
        return vec![0];
    }
    let head = cap / 2;
    let spread = cap - head - 1;
    // Windows strictly between the head and the last one (more than
    // `spread`, since `cap < windows`).
    let span = windows - 1 - head;
    let mut out: Vec<usize> = (0..head).collect();
    out.extend((0..spread).map(|i| head + (2 * i + 1) * span / (2 * spread)));
    out.push(windows - 1);
    out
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
/// is enabled, with `loaded` when it is the configured model read from the
/// configured models directory (a reload keeps the running engine), else
/// with an engine loaded now from the models directory, its files verified.
/// Returns the engine in use (`None`: disabled).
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
    let dir = cfg.media_models_dir();
    let engine = match loaded {
        // Another directory may hold other files under the same names: an
        // engine is reused only for the files it was loaded from.
        Some(e) if e.spec.name == spec.name && e.dir == dir => e.clone(),
        _ => {
            let started = std::time::Instant::now();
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
            e => DetectorError::Failed(e.to_string()),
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

    /// The cap counts every window a text takes: 128 windows hold about
    /// 58,800 tokens.
    #[test]
    fn the_cap_covers_whole_texts() {
        let cap = shield_config::CLASSIFIER_MAX_WINDOWS;
        assert_eq!(windows_needed(510 + (cap - 1) * 459, 510), cap);
        assert_eq!(windows_needed(510 + (cap - 1) * 459 + 1, 510), cap + 1);
        assert_eq!(
            window_bounds(510 + (cap - 1) * 459, 510).len(),
            windows_needed(510 + (cap - 1) * 459, 510)
        );
    }

    /// The sample of an over-long text: the first half of the cap, the
    /// last window, the rest spread between; never more than the cap,
    /// never a window twice.
    #[test]
    fn samples_hold_the_start_the_end_and_a_spread() {
        assert_eq!(sample(5, 8), vec![0, 1, 2, 3, 4]);
        assert_eq!(sample(5, 5), vec![0, 1, 2, 3, 4]);
        assert_eq!(sample(10, 1), vec![0]);
        assert_eq!(sample(10, 2), vec![0, 9]);
        assert_eq!(sample(10, 4), vec![0, 1, 5, 9]);
        assert_eq!(sample(140, 8), vec![0, 1, 2, 3, 26, 71, 116, 139]);
        for windows in [2, 3, 17, 129, 140, 1000] {
            for cap in 1..windows.min(130) {
                let s = sample(windows, cap);
                assert_eq!(s.len(), cap, "{windows} {cap}");
                assert!(s.windows(2).all(|p| p[0] < p[1]), "{windows} {cap}: {s:?}");
                assert_eq!(s[0], 0);
                if cap > 1 {
                    assert_eq!(*s.last().unwrap(), windows - 1);
                }
            }
        }
    }

    #[test]
    fn score_errors_name_the_setting() {
        let e = DetectorError::from(ScoreError::TooLong {
            needed: 140,
            cap: 128,
        });
        assert!(
            matches!(&e, DetectorError::Failed(m) if m.contains("140 windows") && m.contains("max_windows (128)")),
            "{e:?}"
        );
        // Told apart from other failures: over_limit applies, not
        // failure_policy.
        assert!(
            matches!(&e, DetectorError::Failed(m) if shield_config::is_classifier_over_limit(m)),
            "{e:?}"
        );
        assert!(matches!(
            DetectorError::from(ScoreError::Exhausted { partial: None }),
            DetectorError::Timeout
        ));
        assert!(matches!(
            DetectorError::from(ScoreError::Failed("nan".into())),
            DetectorError::Failed(m) if m == "classifier: nan"
        ));
    }
}
