//! Media inspection service: every image, audio clip and file of a request
//! is inspected inside Shield (`shield-media`) before anything is
//! forwarded.
//!
//! * The [`MediaInspector`] is built once at startup off the async runtime
//!   ([`MediaService::load`], OCR plans warmed up) and shared by every
//!   request; nothing is loaded when `inbound.media.max_items` is 0. Its
//!   engines are independent ([`Availability`]): when the OCR models are
//!   missing, images and scanned document pages are refused with 503
//!   `media_inspection_unavailable` (text-based documents and audio still
//!   work); when the speech model is missing, audio is refused the same
//!   way. Fail-closed until `shield models fetch` was run and Shield
//!   restarted; text is always served.
//! * Per item: the payload is base64-decoded (its size was checked from the
//!   base64 length before), hashed (SHA-256), looked up in a bounded
//!   verdict cache (key: SHA-256 + kind, declared type, file name, the
//!   inspection settings and the client identity; capacity in bytes, least
//!   recently used out). The identity is the one of the inbound inspection
//!   cache (`crate::inspect_cache`: user with its key, else key, else
//!   client IP): a hit is answered in milliseconds where an inspection
//!   takes seconds, so a cache shared between clients would tell one of
//!   them, from the response time, that another already sent the same
//!   file. On a
//!   miss the item waits at most `inbound.media.inspect.queue_wait_ms` for
//!   one of `concurrency` inspection slots (503 `media_inspection_busy`
//!   with `Retry-After` after), then runs in `spawn_blocking` with the
//!   per-kind deadline (the inspector checks it itself; the request stops
//!   waiting shortly after it: 503 `media_inspection_timeout`). The slot is
//!   held by the blocking task, so an abandoned inspection still counts
//!   against the concurrency until it ends. Audio has its own, smaller
//!   pool of slots (`inbound.media.inspect.audio.concurrency`, default an
//!   eighth of the cores, 1..=2): one transcription uses several cores for
//!   seconds, and must neither starve image inspections nor be starved by
//!   them.
//! * Identical items of one request are inspected once.
//!
//! Chat clients resend the same images, files and clips on every turn:
//! without the cache each turn would run the OCR / transcription again
//! (about 1-2 s per image, seconds per audio clip). Documents and audio
//! are cached like images (same key, the forwarded text / WAV is the
//! cached value).
//!
//! Memory: about 390 MB for the OCR models (default languages; 190 MB
//! with `[korean, english]`; each opt-in script of
//! `inbound.media.inspect.languages` adds its recogniser) and about 1 GB for
//! whisper-small (0.3 GB for whisper-base) once, up to ~250 MB per
//! concurrent image inspection and 100-200 MB per audio inspection; the
//! default concurrency is half the cores, at most 4 (audio: 1-2).

use std::collections::{BTreeMap, HashMap};
use std::hash::{Hash, Hasher};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use shield_config::{Config, MediaOcrLanguage, MediaReencode, MediaSpeechModel};
use shield_core::Source;
use shield_media::audio::SpeechModel;
use shield_media::{
    Availability, Forward, InspectConfig, Inspected, KindDeadlines, MediaError, MediaInput,
    MediaInspector, MediaKind, OcrLanguage, Reencode,
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Component name of media inspection in `system.degraded` events and
/// `--check` output.
pub const MEDIA_INSPECTION: &str = "media_inspection";

/// The command that installs the models (named in every message about
/// missing models).
pub const FETCH_COMMAND: &str = "shield models fetch";

/// Extra time the request waits past the deadline for the inspector to
/// report its own `DeadlineExceeded` (the longest uninterruptible step is
/// one model run).
const DEADLINE_GRACE: Duration = Duration::from_secs(2);

/// `Retry-After` for a busy or timed-out inspection.
pub(crate) const RETRY_AFTER_S: u64 = 5;

/// Cache entries larger than this share of the capacity are not cached.
const MAX_ENTRY_SHARE: u64 = 8;

/// `shield_media::InspectConfig` for `cfg` (`inbound.media` and
/// `inbound.media.inspect`; the models directory from
/// [`Config::media_models_dir`]).
pub fn inspect_config(cfg: &Config) -> InspectConfig {
    let m = &cfg.inbound.media;
    let i = &m.inspect;
    let mut c = InspectConfig {
        models_dir: cfg.media_models_dir(),
        max_input_bytes: u64::try_from(m.max_item_kb.max(1))
            .unwrap_or(u64::MAX)
            .saturating_mul(1024),
        ..InspectConfig::default()
    };
    c.image.max_side = i.max_side;
    c.image.max_frames = i.max_frames;
    c.image.reencode = match i.reencode {
        MediaReencode::Jpeg => Reencode::Jpeg {
            quality: i.jpeg_quality,
        },
        MediaReencode::Png => Reencode::Png,
    };
    c.ocr.languages = i.languages.iter().map(|&l| ocr_language(l)).collect();
    c.ocr.threads = i.effective_ocr_threads();
    c.deadlines = KindDeadlines {
        image: Duration::from_secs(i.deadline_s.image),
        audio: Duration::from_secs(i.deadline_s.audio),
        document: Duration::from_secs(i.deadline_s.document),
    };
    let a = &i.audio;
    c.audio.enabled = a.enabled;
    c.audio.model = match a.model {
        MediaSpeechModel::WhisperSmall => SpeechModel::WhisperSmall,
        MediaSpeechModel::WhisperBase => SpeechModel::WhisperBase,
    };
    c.audio.threads = a.effective_threads();
    c.audio.max_duration = Duration::from_secs(a.max_duration_s);
    c
}

/// The `shield_media` language of an `inbound.media.inspect.languages`
/// value.
pub(crate) fn ocr_language(l: MediaOcrLanguage) -> OcrLanguage {
    match l {
        MediaOcrLanguage::Korean => OcrLanguage::Korean,
        MediaOcrLanguage::English => OcrLanguage::English,
        MediaOcrLanguage::Chinese => OcrLanguage::Chinese,
        MediaOcrLanguage::Japanese => OcrLanguage::Japanese,
        MediaOcrLanguage::Latin => OcrLanguage::Latin,
        MediaOcrLanguage::Cyrillic => OcrLanguage::Cyrillic,
        MediaOcrLanguage::Arabic => OcrLanguage::Arabic,
        MediaOcrLanguage::Devanagari => OcrLanguage::Devanagari,
        MediaOcrLanguage::Thai => OcrLanguage::Thai,
        MediaOcrLanguage::Greek => OcrLanguage::Greek,
        MediaOcrLanguage::Tamil => OcrLanguage::Tamil,
        MediaOcrLanguage::Telugu => OcrLanguage::Telugu,
    }
}

/// What is refused while `a` is incomplete, for messages.
fn refused_kinds(a: &Availability) -> Vec<&'static str> {
    let mut v = Vec::new();
    if a.ocr.is_unavailable() {
        v.push("images");
        if a.document_ocr {
            v.push("image-only (scanned) document pages");
        }
    }
    if a.speech.is_unavailable() {
        v.push("audio");
    }
    v
}

/// The `system.degraded` reason (startup, `--check`, `shield doctor`) for
/// an incomplete [`Availability`]: the per-kind summary, what is refused,
/// the fix and the file problems. `None` when every configured engine is
/// ready.
pub fn media_degraded_reason(a: &Availability) -> Option<String> {
    if a.complete() {
        return None;
    }
    Some(format!(
        "{} — run `{FETCH_COMMAND} --dir {}` and restart Shield. Until then {} are refused \
         (503 media_inspection_unavailable); text and the other media are served normally. \
         Problems: {}",
        a.summary(),
        a.models_dir.display(),
        refused_kinds(a).join(", "),
        a.problems().join("; ")
    ))
}

/// Why an item was not inspected.
#[derive(Debug)]
pub(crate) enum Failure {
    /// The inspector refused it (format, limit, corrupt, deadline, ...).
    Media(MediaError),
    /// No inspection slot within `queue_wait_ms`.
    Busy,
    /// The request stopped waiting for the inspection.
    Timeout,
    /// Inspection is not available (models missing / not loaded).
    Unavailable(String),
    /// The inspection task failed (panic).
    Internal(String),
}

impl Failure {
    pub(crate) fn status(&self) -> u16 {
        match self {
            Self::Media(MediaError::ModelsMissing { .. }) => 503,
            Self::Media(e) => e.http_status(),
            Self::Busy | Self::Timeout | Self::Unavailable(_) => 503,
            Self::Internal(_) => 500,
        }
    }

    /// Stable error code (also the rule id of the event).
    pub(crate) fn code(&self) -> &'static str {
        match self {
            Self::Media(MediaError::ModelsMissing { .. }) | Self::Unavailable(_) => {
                "media_inspection_unavailable"
            }
            Self::Media(e) => e.code(),
            Self::Busy => "media_inspection_busy",
            Self::Timeout => "media_inspection_timeout",
            Self::Internal(_) => "media_internal_error",
        }
    }

    /// Seconds a client should wait before retrying (busy / timeout).
    pub(crate) fn retry_after(&self) -> Option<u64> {
        match self {
            Self::Busy | Self::Timeout | Self::Media(MediaError::DeadlineExceeded { .. }) => {
                Some(RETRY_AFTER_S)
            }
            _ => None,
        }
    }

    /// Client-facing explanation for an item of `kind` (never contains
    /// input bytes).
    pub(crate) fn message(&self, kind: MediaKind) -> String {
        match self {
            Self::Media(MediaError::ModelsMissing { .. }) => unavailable_message(Some(kind)),
            Self::Unavailable(_) => unavailable_message(None),
            Self::Media(e @ MediaError::Unsupported { .. }) => format!(
                "{e}. This gateway inspects every image, audio clip and file before the model \
                 sees it and refuses what it cannot inspect."
            ),
            Self::Media(e) => e.to_string(),
            Self::Busy => format!(
                "All media inspection slots are busy (inbound.media.inspect.concurrency); retry \
                 in {RETRY_AFTER_S} s."
            ),
            Self::Timeout => format!(
                "The media inspection did not finish in time \
                 (inbound.media.inspect.deadline_s); retry in {RETRY_AFTER_S} s or send a \
                 smaller item."
            ),
            Self::Internal(_) => "The media inspection failed unexpectedly.".into(),
        }
    }
}

/// Message of 503 `media_inspection_unavailable`: for one kind whose
/// engine is missing, or (`None`) for media inspection as a whole.
pub(crate) fn unavailable_message(kind: Option<MediaKind>) -> String {
    let fix = format!("the operator must run `{FETCH_COMMAND}` and restart Shield");
    match kind {
        None => format!(
            "This gateway cannot inspect images, audio or files right now (media inspection is \
             not available; {fix}), so requests with media are refused. Text-only requests work."
        ),
        Some(MediaKind::Image) => format!(
            "This gateway cannot inspect images right now (its OCR models are missing or \
             invalid; {fix}), so the image was refused. Text-only requests work."
        ),
        Some(MediaKind::Audio) => format!(
            "This gateway cannot inspect audio right now (its speech-to-text model is missing \
             or invalid; {fix}), so the audio was refused. Text-only requests work."
        ),
        Some(MediaKind::Document) => format!(
            "This gateway cannot read the image-only (scanned) pages of this document right \
             now (its OCR models are missing or invalid; {fix}), so the document was refused. \
             Text-based documents and text-only requests work."
        ),
    }
}

/// The inspection result of one item.
#[derive(Debug, Clone)]
pub(crate) struct Verdict {
    pub inspected: Arc<Inspected>,
    pub sha256: [u8; 32],
    /// Served from the verdict cache.
    pub cached: bool,
}

impl Verdict {
    /// First 8 bytes of the SHA-256, hex (for events and logs).
    pub fn sha_prefix(&self) -> String {
        hex::encode(&self.sha256[..8])
    }
}

enum Status {
    NotLoaded,
    Ready {
        inspector: Arc<MediaInspector>,
        fingerprint: u64,
    },
    Unavailable(String),
}

/// What [`MediaService::load`] reports.
#[derive(Debug, Clone)]
pub struct MediaReady {
    pub models_dir: std::path::PathBuf,
    /// Concurrent image / document inspections.
    pub concurrency: usize,
    /// Concurrent audio inspections.
    pub audio_concurrency: usize,
    pub cache_mb: u64,
    pub load_time: Duration,
    /// Which kinds can be inspected (the engines that loaded).
    pub availability: Availability,
}

impl MediaReady {
    /// The `system.degraded` reason when an engine is missing (see
    /// [`media_degraded_reason`]).
    pub fn degraded(&self) -> Option<String> {
        media_degraded_reason(&self.availability)
    }
}

/// Media inspection state of an [`crate::AppState`].
pub(crate) struct MediaService {
    /// `inbound.media.max_items > 0`.
    enabled: bool,
    cfg: InspectConfig,
    status: RwLock<Status>,
    /// Image and document inspections.
    permits: Arc<Semaphore>,
    concurrency: usize,
    /// Audio inspections (separate: each one uses several cores).
    audio_permits: Arc<Semaphore>,
    audio_concurrency: usize,
    queue_wait: Duration,
    cache_mb: u64,
    cache: VerdictCache,
    inspections: AtomicU64,
    cache_hits: AtomicU64,
}

impl MediaService {
    pub(crate) fn new(config: &Config) -> Self {
        let m = &config.inbound.media;
        let concurrency = m.inspect.effective_concurrency();
        let audio_concurrency = m.inspect.audio.effective_concurrency();
        Self {
            enabled: m.enabled(),
            cfg: inspect_config(config),
            status: RwLock::new(Status::NotLoaded),
            permits: Arc::new(Semaphore::new(crate::clock::permits(concurrency))),
            concurrency,
            audio_permits: Arc::new(Semaphore::new(crate::clock::permits(audio_concurrency))),
            audio_concurrency,
            queue_wait: Duration::from_millis(m.inspect.queue_wait_ms),
            cache_mb: m.inspect.cache_mb,
            cache: VerdictCache::new(m.inspect.cache_mb.saturating_mul(1024 * 1024)),
            inspections: AtomicU64::new(0),
            cache_hits: AtomicU64::new(0),
        }
    }

    pub(crate) fn enabled(&self) -> bool {
        self.enabled
    }

    pub(crate) fn config(&self) -> &InspectConfig {
        &self.cfg
    }

    fn set(&self, s: Status) {
        *self.status.write().unwrap_or_else(|e| e.into_inner()) = s;
    }

    /// Uses `inspector` (its own configuration decides deadlines and the
    /// cache fingerprint).
    pub(crate) fn install(&self, inspector: Arc<MediaInspector>) {
        let fingerprint = fingerprint(inspector.config());
        self.set(Status::Ready {
            inspector,
            fingerprint,
        });
    }

    pub(crate) fn set_unavailable(&self, reason: String) {
        self.set(Status::Unavailable(reason));
    }

    /// Builds the inspector (verifies and loads the models that are
    /// present, compiles the OCR plans) on a blocking thread and installs
    /// it. Missing models do not fail the load: the kinds that need them
    /// are refused ([`MediaReady::degraded`] says which and names the
    /// fix). `Err` (invalid settings, a crash while loading) explains why
    /// all media will be refused.
    pub(crate) async fn load(&self) -> Result<MediaReady, String> {
        let cfg = self.cfg.clone();
        let t0 = Instant::now();
        let res = tokio::task::spawn_blocking(move || {
            let insp = MediaInspector::new(&cfg)?;
            insp.warm_up()?;
            Ok::<_, MediaError>(insp)
        })
        .await;
        let dir = self.cfg.models_dir.display().to_string();
        let res = match res {
            Ok(Ok(insp)) => Ok(insp),
            Ok(Err(e)) => Err(format!(
                "{e}; images, audio and files are refused (503 media_inspection_unavailable); \
                 check inbound.media.inspect and the models in {dir} (`{FETCH_COMMAND}`), then \
                 restart Shield (the proxy serves text normally)"
            )),
            Err(e) => Err(format!(
                "loading the media inspection models failed: {e}; images, audio and files are \
                 refused (503 media_inspection_unavailable)"
            )),
        };
        match res {
            Ok(insp) => {
                let availability = insp.availability().clone();
                self.install(Arc::new(insp));
                Ok(MediaReady {
                    models_dir: self.cfg.models_dir.clone(),
                    concurrency: self.concurrency,
                    audio_concurrency: self.audio_concurrency,
                    cache_mb: self.cache_mb,
                    load_time: t0.elapsed(),
                    availability,
                })
            }
            Err(why) => {
                self.set_unavailable(why.clone());
                Err(why)
            }
        }
    }

    fn ready(&self) -> Result<(Arc<MediaInspector>, u64), Failure> {
        match &*self.status.read().unwrap_or_else(|e| e.into_inner()) {
            Status::Ready {
                inspector,
                fingerprint,
            } => Ok((inspector.clone(), *fingerprint)),
            Status::NotLoaded => Err(Failure::Unavailable(
                "media inspection was not started".into(),
            )),
            Status::Unavailable(why) => Err(Failure::Unavailable(why.clone())),
        }
    }

    /// Whether items can be inspected now.
    pub(crate) fn available(&self) -> bool {
        self.ready().is_ok()
    }

    pub(crate) fn inspections(&self) -> u64 {
        self.inspections.load(Ordering::Relaxed)
    }

    pub(crate) fn cache_hits(&self) -> u64 {
        self.cache_hits.load(Ordering::Relaxed)
    }

    /// Which kinds can be inspected (`None`: no inspector installed).
    pub(crate) fn availability(&self) -> Option<Availability> {
        self.ready()
            .ok()
            .map(|(insp, _)| insp.availability().clone())
    }

    /// The slots an item of `kind` runs in.
    fn permits_for(&self, kind: MediaKind) -> &Arc<Semaphore> {
        match kind {
            MediaKind::Audio => &self.audio_permits,
            MediaKind::Image | MediaKind::Document => &self.permits,
        }
    }

    /// Takes every inspection slot of `kind`'s pool (tests: saturation).
    pub(crate) fn hold_all_slots(&self, kind: MediaKind) -> Option<OwnedSemaphorePermit> {
        let (sem, n) = match kind {
            MediaKind::Audio => (&self.audio_permits, self.audio_concurrency),
            MediaKind::Image | MediaKind::Document => (&self.permits, self.concurrency),
        };
        sem.clone()
            .try_acquire_many_owned(u32::try_from(n).ok()?)
            .ok()
    }

    /// Inspects `inputs` (in order). `Err((i, why))`: item `i` could not be
    /// inspected (the request must be refused).
    /// `client`: the request's source; verdicts are cached per client
    /// identity (see the module docs). A client without an identity of its
    /// own (a client a trusted proxy did not name, without a key or user)
    /// neither reads nor fills the cache: under the proxy's address it
    /// would share verdicts with every such client.
    pub(crate) async fn inspect_all(
        &self,
        inputs: Vec<MediaInput>,
        client: &Source,
    ) -> Result<Vec<Verdict>, (usize, Failure)> {
        let (inspector, fp) = self.ready().map_err(|f| (0, f))?;
        let shared = !crate::client_ip::is_anonymous_unresolved(client);
        let cached = |key: &Key| shared.then(|| self.cache.get(key)).flatten();
        // Identical items (same key) are inspected once.
        let mut keys = Vec::with_capacity(inputs.len());
        let mut first: HashMap<Key, usize> = HashMap::new();
        let mut unique = Vec::new();
        for (i, input) in inputs.into_iter().enumerate() {
            let sha: [u8; 32] = Sha256::digest(&input.bytes).into();
            let key = Key {
                sha256: sha,
                variant: variant(&input, fp, client),
            };
            keys.push(key);
            if let std::collections::hash_map::Entry::Vacant(e) = first.entry(key) {
                e.insert(i);
                unique.push((i, key, input));
            }
        }
        // A kind whose engine is not loaded is refused at once (no slot
        // wait): 503 media_inspection_unavailable for that item.
        for (i, _, input) in &unique {
            if let Some(e) = inspector.availability().refusal(input.kind) {
                return Err((*i, Failure::Media(e)));
            }
        }
        // Cached verdicts first; the rest is inspected with as many of the
        // request's items in parallel as there are free slots of their
        // kind. The bounded queue wait applies only while none of the
        // request's own items is running: a request with many items on a
        // small host waits for its own inspections, not for a timeout.
        let mut done: HashMap<Key, (Arc<Inspected>, bool)> = HashMap::new();
        let mut pending = std::collections::VecDeque::new();
        for (i, key, input) in unique {
            match cached(&key) {
                Some(hit) => {
                    self.cache_hits.fetch_add(1, Ordering::Relaxed);
                    done.insert(key, (hit, true));
                }
                None => pending.push_back((i, key, input)),
            }
        }
        let mut running = futures::stream::FuturesUnordered::new();
        loop {
            // Start every pending item that has a free slot of its kind.
            let mut idx = 0;
            while idx < pending.len() {
                let kind = pending[idx].2.kind;
                let Ok(permit) = self.permits_for(kind).clone().try_acquire_owned() else {
                    idx += 1;
                    continue;
                };
                let Some((i, key, input)) = pending.remove(idx) else {
                    break;
                };
                // Another request may have inspected the same item meanwhile.
                if let Some(hit) = cached(&key) {
                    self.cache_hits.fetch_add(1, Ordering::Relaxed);
                    done.insert(key, (hit, true));
                    continue;
                }
                running.push(self.run(inspector.clone(), i, key, input, permit, shared));
            }
            if running.is_empty() {
                // Nothing of this request runs: wait (bounded) for a slot
                // for the first pending item.
                let Some((next, kind)) = pending.front().map(|(i, _, x)| (*i, x.kind)) else {
                    break;
                };
                let permit = match tokio::time::timeout(
                    self.queue_wait,
                    self.permits_for(kind).clone().acquire_owned(),
                )
                .await
                {
                    Ok(Ok(p)) => p,
                    _ => return Err((next, Failure::Busy)),
                };
                let Some((i, key, input)) = pending.pop_front() else {
                    break;
                };
                if let Some(hit) = cached(&key) {
                    self.cache_hits.fetch_add(1, Ordering::Relaxed);
                    done.insert(key, (hit, true));
                    continue;
                }
                running.push(self.run(inspector.clone(), i, key, input, permit, shared));
                continue;
            }
            match futures::StreamExt::next(&mut running).await {
                None => break,
                Some((_, key, Ok(inspected))) => {
                    done.insert(key, (inspected, false));
                }
                Some((i, _, Err(f))) => return Err((i, f)),
            }
        }
        Ok(keys
            .iter()
            .enumerate()
            .map(|(i, k)| {
                let (inspected, cached) = done[k].clone();
                Verdict {
                    inspected,
                    sha256: k.sha256,
                    // A duplicate within the request reuses the first one.
                    cached: cached || first[k] != i,
                }
            })
            .collect())
    }

    /// Runs one inspection in `spawn_blocking` with `permit` (held by the
    /// blocking task until the inspection really ends) under the per-kind
    /// deadline; caches a successful verdict when `store` is set.
    async fn run(
        &self,
        inspector: Arc<MediaInspector>,
        i: usize,
        key: Key,
        input: MediaInput,
        permit: OwnedSemaphorePermit,
        store: bool,
    ) -> (usize, Key, Result<Arc<Inspected>, Failure>) {
        let budget = inspector.config().deadline_for(input.kind);
        let deadline = crate::clock::after_std(Instant::now(), budget);
        self.inspections.fetch_add(1, Ordering::Relaxed);
        let task = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            inspector.inspect(&input, deadline)
        });
        let res = match tokio::time::timeout(budget.saturating_add(DEADLINE_GRACE), task).await {
            Err(_) => Err(Failure::Timeout),
            Ok(Err(e)) => Err(Failure::Internal(e.to_string())),
            Ok(Ok(Err(e))) => Err(Failure::Media(e)),
            Ok(Ok(Ok(inspected))) => {
                let inspected = Arc::new(inspected);
                if store {
                    self.cache.put(key, inspected.clone());
                }
                Ok(inspected)
            }
        };
        (i, key, res)
    }
}

/// A hash of the inspection settings (part of every cache key).
fn fingerprint(cfg: &InspectConfig) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    format!("{cfg:?}").hash(&mut h);
    h.finish()
}

/// Domain separation and format version of [`variant`].
const VARIANT_DOMAIN: &[u8] = b"llm-shield/media-verdict-cache/v2";

/// Everything besides the bytes that a verdict depends on or belongs to:
/// kind, declared type (strict MIME check), file name (signals), the
/// settings and the client identity. SHA-256 with length-prefixed fields:
/// a client-chosen file name cannot collide with another entry's.
fn variant(input: &MediaInput, fingerprint: u64, client: &Source) -> [u8; 32] {
    use crate::inspect_cache::field;
    let mut h = Sha256::new();
    field(&mut h, VARIANT_DOMAIN);
    field(&mut h, &fingerprint.to_le_bytes());
    field(&mut h, input.kind.as_str().as_bytes());
    match input.declared_mime.as_deref() {
        Some(m) => {
            let m = m
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            h.update([1]);
            field(&mut h, m.as_bytes());
        }
        None => h.update([0]),
    }
    match input.filename.as_deref() {
        Some(f) => {
            h.update([1]);
            field(&mut h, f.as_bytes());
        }
        None => h.update([0]),
    }
    crate::inspect_cache::identity(&mut h, client);
    h.finalize().into()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Key {
    sha256: [u8; 32],
    variant: [u8; 32],
}

/// Bytes an entry keeps alive.
fn entry_size(i: &Inspected) -> u64 {
    let fwd = match &i.forward {
        Forward::Bytes { data, .. } => data.len(),
        Forward::Text(t) => t.len(),
    };
    let text: usize = i.extracted_text.iter().map(|c| c.text.len() + 64).sum();
    let signals: usize = i.signals.iter().map(|s| s.detail.len() + 64).sum();
    (fwd + text + signals + 512) as u64
}

/// Bounded verdict cache: capacity in bytes, least recently used out.
struct VerdictCache {
    cap: u64,
    inner: Mutex<CacheInner>,
}

#[derive(Default)]
struct CacheInner {
    map: HashMap<Key, (Arc<Inspected>, u64, u64)>,
    /// Use tick -> key, oldest first.
    order: BTreeMap<u64, Key>,
    tick: u64,
    bytes: u64,
}

impl VerdictCache {
    fn new(cap: u64) -> Self {
        Self {
            cap,
            inner: Mutex::new(CacheInner::default()),
        }
    }

    fn get(&self, k: &Key) -> Option<Arc<Inspected>> {
        if self.cap == 0 {
            return None;
        }
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let c = &mut *g;
        c.tick += 1;
        let tick = c.tick;
        let (v, t, _) = c.map.get_mut(k)?;
        c.order.remove(t);
        *t = tick;
        c.order.insert(tick, *k);
        Some(v.clone())
    }

    fn put(&self, k: Key, v: Arc<Inspected>) {
        let size = entry_size(&v);
        if self.cap == 0 || size > self.cap / MAX_ENTRY_SHARE {
            return;
        }
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let c = &mut *g;
        c.tick += 1;
        let tick = c.tick;
        if let Some((_, t, s)) = c.map.insert(k, (v, tick, size)) {
            c.order.remove(&t);
            c.bytes -= s;
        }
        c.order.insert(tick, k);
        c.bytes += size;
        while c.bytes > self.cap {
            let Some((_, old)) = c.order.pop_first() else {
                break;
            };
            if let Some((_, _, s)) = c.map.remove(&old) {
                c.bytes -= s;
            }
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.inner.lock().unwrap().map.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use shield_media::{MediaKind, Stats};

    fn inspected(n: usize) -> Arc<Inspected> {
        Arc::new(Inspected {
            kind: MediaKind::Image,
            extracted_text: Vec::new(),
            forward: Forward::Bytes {
                mime: "image/jpeg",
                data: vec![0; n],
            },
            signals: Vec::new(),
            stats: Stats::default(),
        })
    }

    fn key(b: u8) -> Key {
        Key {
            sha256: [b; 32],
            variant: [1; 32],
        }
    }

    fn input(filename: Option<&str>) -> MediaInput {
        MediaInput {
            kind: MediaKind::Document,
            declared_mime: Some("text/plain; charset=utf-8".into()),
            filename: filename.map(str::to_string),
            bytes: b"x".to_vec(),
        }
    }

    /// The cache key separates client identities, file names and the
    /// absence of a name; the declared type is compared without
    /// parameters and case.
    #[test]
    fn variant_separates_identities_and_names() {
        let ip = |a: &str| Source::from_peer(a.parse().unwrap());
        let with_key = |k: &str, u: Option<&str>| {
            let mut s = ip("10.0.0.1");
            s.key_id = Some(k.into());
            s.user_id = u.map(str::to_string);
            s
        };
        let a = with_key("a", None);
        let v = |i: &MediaInput, s: &Source| variant(i, 7, s);
        let base = v(&input(Some("n.txt")), &a);
        assert_eq!(base, v(&input(Some("n.txt")), &a), "deterministic");
        assert_ne!(base, v(&input(Some("n.txt")), &with_key("b", None)));
        assert_ne!(base, v(&input(Some("n.txt")), &with_key("a", Some("u"))));
        assert_ne!(base, v(&input(Some("n.txt")), &ip("10.0.0.1")));
        assert_ne!(
            v(&input(None), &ip("10.0.0.1")),
            v(&input(None), &ip("10.0.0.2"))
        );
        assert_ne!(base, v(&input(None), &a));
        assert_ne!(v(&input(Some("")), &a), v(&input(None), &a));
        assert_ne!(base, variant(&input(Some("n.txt")), 8, &a), "settings");
        let mut upper = input(Some("n.txt"));
        upper.declared_mime = Some("TEXT/PLAIN".into());
        assert_eq!(base, v(&upper, &a));
    }

    #[test]
    fn cache_evicts_least_recently_used_by_bytes() {
        let c = VerdictCache::new(16 * 1024);
        c.put(key(1), inspected(1000));
        c.put(key(2), inspected(1000));
        assert!(c.get(&key(1)).is_some()); // 1 is now the most recent
        for b in 3..20 {
            c.put(key(b), inspected(1000));
        }
        assert!(c.get(&key(2)).is_none(), "oldest evicted");
        assert!(c.inner.lock().unwrap().bytes <= 16 * 1024);
        // Too large for the cache: not stored.
        c.put(key(99), inspected(8 * 1024));
        assert!(c.get(&key(99)).is_none());
        // Disabled cache.
        let off = VerdictCache::new(0);
        off.put(key(1), inspected(10));
        assert!(off.get(&key(1)).is_none());
        assert_eq!(off.len(), 0);
    }

    #[test]
    fn config_maps_onto_inspect_config() {
        let cfg = Config::from_yaml_str_with(
            "upstream: { url: 'http://127.0.0.1:1' }\nauth: { keys: [ { id: a, key: s } ] }\n\
             history: { url: 'sqlite:///data/h.db' }\n\
             inbound: { media: { max_item_kb: 2048, inspect: { max_side: 896, reencode: png, \
             languages: [english], ocr_threads: 2, \
             deadline_s: { image: 7, audio: 8, document: 9 } } } }\n",
            |_| None,
        )
        .unwrap();
        let c = inspect_config(&cfg);
        assert_eq!(c.max_input_bytes, 2048 * 1024);
        assert_eq!(c.image.max_side, 896);
        assert_eq!(c.image.reencode, Reencode::Png);
        assert_eq!(c.ocr.languages, [OcrLanguage::English]);
        assert_eq!(c.ocr.threads, 2);
        assert_eq!(c.deadlines.image, Duration::from_secs(7));
        assert_eq!(c.deadline_for(MediaKind::Document), Duration::from_secs(9));
        assert!(c.validate().is_ok());
        if std::env::var_os(shield_config::MODELS_DIR_ENV).is_none() {
            assert_eq!(c.models_dir, std::path::PathBuf::from("/data/models"));
        }
        let d = inspect_config(
            &Config::from_yaml_str_with(
                "upstream: { url: 'http://127.0.0.1:1' }\nauth: { keys: [ { id: a, key: s } ] }\n",
                |_| None,
            )
            .unwrap(),
        );
        assert_eq!(d.image.reencode, Reencode::Jpeg { quality: 90 });
        // Default: every script the OCR can read (an injection in Chinese
        // or Japanese must not pass an image unread), shield-media's
        // default thread count.
        assert_eq!(
            d.ocr.languages,
            [
                OcrLanguage::Korean,
                OcrLanguage::English,
                OcrLanguage::Chinese,
                OcrLanguage::Japanese
            ]
        );
        assert_eq!(d.ocr, shield_media::OcrConfig::default());
        assert!(d.validate().is_ok());
        let cjk = inspect_config(
            &Config::from_yaml_str_with(
                "upstream: { url: 'http://127.0.0.1:1' }\nauth: { keys: [ { id: a, key: s } ] }\n\
                 inbound: { media: { inspect: { languages: [japanese, chinese] } } }\n",
                |_| None,
            )
            .unwrap(),
        );
        assert_eq!(
            cjk.ocr.languages,
            [OcrLanguage::Japanese, OcrLanguage::Chinese]
        );
    }

    /// Every `inbound.media.inspect.languages` value maps onto the
    /// `shield_media` language of the same name, and the opt-in scripts
    /// select their recognisers.
    #[test]
    fn every_ocr_language_maps_by_name() {
        for l in MediaOcrLanguage::ALL {
            assert_eq!(ocr_language(l).name(), l.as_str());
            assert_eq!(OcrLanguage::from_name(l.as_str()), Some(ocr_language(l)));
        }
        let cfg = inspect_config(
            &Config::from_yaml_str_with(
                "upstream: { url: 'http://127.0.0.1:1' }\nauth: { keys: [ { id: a, key: s } ] }\n\
                 inbound: { media: { inspect: { languages: [korean, english, chinese, \
                 japanese, cyrillic, arabic] } } }\n",
                |_| None,
            )
            .unwrap(),
        );
        assert_eq!(
            cfg.ocr.languages[4..],
            [OcrLanguage::Cyrillic, OcrLanguage::Arabic]
        );
        assert!(cfg.validate().is_ok());
        assert_eq!(
            shield_media::models::recognizer_languages(&cfg.ocr.languages),
            [
                OcrLanguage::Korean,
                OcrLanguage::Chinese,
                OcrLanguage::Cyrillic,
                OcrLanguage::Arabic
            ]
        );
        let files: Vec<&str> = shield_media::models::required_for(&cfg)
            .iter()
            .map(|m| m.file)
            .collect();
        for f in [
            "cyrillic_PP-OCRv5_rec_mobile.onnx",
            "ppocrv5_cyrillic_dict.txt",
            "arabic_PP-OCRv5_rec_mobile.onnx",
            "ppocrv5_arabic_dict.txt",
        ] {
            assert!(files.contains(&f), "{f}: {files:?}");
        }
    }

    #[test]
    fn failures_map_to_statuses_and_codes() {
        let f = Failure::Media(MediaError::Unsupported {
            kind: MediaKind::Audio,
            reason: "not yet",
        });
        assert_eq!((f.status(), f.code()), (415, "media_kind_unsupported"));
        assert!(f
            .message(MediaKind::Audio)
            .contains("refuses what it cannot inspect"));
        let f = Failure::Media(MediaError::ModelsMissing {
            dir: "/x".into(),
            problems: vec![],
        });
        assert_eq!(
            (f.status(), f.code()),
            (503, "media_inspection_unavailable")
        );
        for (kind, what) in [
            (MediaKind::Image, "cannot inspect images"),
            (MediaKind::Audio, "cannot inspect audio"),
            (MediaKind::Document, "scanned"),
        ] {
            let m = f.message(kind);
            assert!(m.contains(FETCH_COMMAND) && m.contains(what), "{m}");
        }
        assert!(Failure::Unavailable(String::new())
            .message(MediaKind::Image)
            .contains("images, audio or files"));
        assert_eq!(Failure::Busy.retry_after(), Some(RETRY_AFTER_S));
        assert_eq!(Failure::Busy.code(), "media_inspection_busy");
        assert_eq!(Failure::Timeout.status(), 503);
        let f = Failure::Media(MediaError::TooLarge {
            what: "pixels",
            limit: 1,
            actual: Some(2),
        });
        assert_eq!((f.status(), f.code()), (413, "media_too_large"));
    }
}
