//! How the inbound pipeline uses the inspection result cache
//! (`inbound.inspect_cache_mb`, [`shield_core::InspectCache`]).
//!
//! Conversations re-send every earlier turn, so most segments of a request
//! were inspected before. For each per-segment inspection job the pipeline
//! looks up the result of the normalizer and of the *cacheable* cheap
//! detectors; on a hit it skips normalizing the text and running those
//! detectors on it.
//!
//! The joined jobs (all user text, all tool text, the cross-role text) are
//! not cached: they grow with every turn, so an entry would only ever be hit
//! by an identical re-send, and their size (the whole conversation and its
//! variants) would push the per-segment entries out. Measured with
//! `shield-bench --scenario conversation`: caching them lowered the
//! throughput (64 MiB filled with entries that were never hit, constant
//! evictions). The key format still tells the two kinds apart.
//!
//! # What the result depends on (the key)
//!
//! The key is SHA-256 over, each field length-prefixed:
//!
//! * a domain / version string,
//! * the client identity (below),
//! * the kind of job (always "segment" today; see above),
//! * the stage the job is inspected in,
//! * the role (`InspectCtx::role`: the message role, or `user` / `tool` /
//!   `conversation` for the joined jobs),
//! * the text.
//!
//! That is everything the cached components read: the normalizer reads
//! only the text; of the cheap detectors registered by
//! `shield_detect::register` (the cache's scope), `rules.injection` and
//! `rules.special_token` read the text, `InspectCtx::stage` and
//! `InspectCtx::role`, and `rules.structure` only the text. None of them
//! reads the message index, the request id, the path, the model, the
//! declared tools, the prompt / system text, the clock or any per-request
//! state, and their findings carry no position outside the text (a span is
//! relative to the text, which the key fixes). Any other cheap detector
//! (another crate, a test, a plugin) is outside the scope and runs on every
//! request, cached segment or not. The configuration (rules, thresholds,
//! normalizer settings) is fixed for the cache's lifetime: the cache
//! belongs to one registry build, and a reload builds a new one.
//!
//! # Isolation
//!
//! The client identity is part of the key: the signed end-user id (with
//! the API key id it came with) when there is one, else the API key id,
//! else the client IP. A cache hit is faster than a miss, so a cache shared
//! between clients would let one client find out from response timing
//! whether another client already sent a given text (a prompt, a document,
//! a secret). With the identity in the key a client only ever hits its own
//! earlier inspections.
//!
//! # When a result is stored
//!
//! Only after the cheap pass finished with every detector call successful,
//! inside its detection budget, while the request was still waiting for it:
//! never the result of an inspection that failed, timed out, panicked or
//! ran out of detection budget (the normalizer and the detectors stop early
//! and return partial results then). The raw-text fallback after a
//! normalizer failure is never cached.
//!
//! # Budget
//!
//! A cached job is not charged to the detection budget
//! (`inbound.detect_budget_bytes`): its text is not scanned again.
//!
//! # Expensive detectors
//!
//! An entry keeps the normalized texts (primary and variants), so the
//! expensive pass (guard model) receives exactly the texts it would have
//! received without the cache; it keeps its own verdict cache and is never
//! served from this one.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use sha2::{Digest, Sha256};
use shield_core::{
    CacheKey, CachedInspection, Category, Detector, Finding, InspectCache, InspectCtx, Registry,
    Source, Stage,
};

/// Domain separation and format version of the key.
const KEY_DOMAIN: &[u8] = b"llm-shield/inbound-inspect-cache/v1";

/// What kind of inspection job a key is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum JobKind {
    Segment = 1,
    Joined = 2,
}

/// Feeds a length-prefixed field into the digest (fields cannot run into
/// each other).
pub(crate) fn field(h: &mut Sha256, bytes: &[u8]) {
    h.update((bytes.len() as u64).to_le_bytes());
    h.update(bytes);
}

/// The client identity of [`Source`] fed into the key (see the module
/// docs): user (with its key), else key, else client IP. Also keys the
/// media verdict cache (`crate::media_inspect`).
pub(crate) fn identity(h: &mut Sha256, source: &Source) {
    match (&source.user_id, &source.key_id) {
        (Some(user), key) => {
            field(h, b"user");
            field(h, key.as_deref().unwrap_or_default().as_bytes());
            field(h, user.as_bytes());
        }
        (None, Some(key)) => {
            field(h, b"key");
            field(h, key.as_bytes());
        }
        (None, None) => {
            field(h, b"ip");
            field(h, source.client_ip.to_string().as_bytes());
        }
    }
}

/// The cache as one request uses it: the cache, the key prefix of the
/// request's client, which cheap detectors are cacheable, and whether the
/// request is still waiting for the results.
pub(crate) struct RequestCache {
    cache: Arc<InspectCache>,
    prefix: Sha256,
    /// For each detector of the cheap pass (in pass order), its slot in the
    /// cache's scope (`None`: not cacheable).
    slots: Vec<Option<usize>>,
    /// Set by the request task when it stopped waiting (timeout): results
    /// computed after that are not stored.
    abandoned: Arc<AtomicBool>,
}

impl RequestCache {
    /// `None` when the registry has no cache, or its normalizer is not the
    /// one the cache was built for, or the client has no identity of its
    /// own (a client a trusted proxy did not name, without a key or user:
    /// under the proxy's address its entries would be shared with every
    /// such client, and response times would tell one what another sent).
    pub(crate) fn new(
        registry: &Registry,
        base: &InspectCtx,
        cheap: &[Arc<dyn Detector>],
    ) -> Option<Self> {
        let cache = registry.inspect_cache.clone()?;
        if !cache.covers_normalizer(&registry.normalizer)
            || crate::client_ip::is_anonymous_unresolved(&base.source)
        {
            return None;
        }
        let mut prefix = Sha256::new();
        field(&mut prefix, KEY_DOMAIN);
        identity(&mut prefix, &base.source);
        let slots = cheap.iter().map(|d| cache.detector_slot(d)).collect();
        Some(Self {
            cache,
            prefix,
            slots,
            abandoned: Arc::default(),
        })
    }

    /// Flag the request task sets when it gives up waiting.
    pub(crate) fn abandoned(&self) -> Arc<AtomicBool> {
        self.abandoned.clone()
    }

    pub(crate) fn key(
        &self,
        kind: JobKind,
        stage: Stage,
        role: Option<&str>,
        text: &str,
    ) -> CacheKey {
        let mut h = self.prefix.clone();
        h.update([kind as u8]);
        field(&mut h, stage.as_str().as_bytes());
        match role {
            Some(r) => {
                h.update([1]);
                field(&mut h, r.as_bytes());
            }
            None => h.update([0]),
        }
        field(&mut h, text.as_bytes());
        h.finalize().into()
    }

    pub(crate) fn get(&self, key: &CacheKey) -> Option<Arc<CachedInspection>> {
        self.cache.get(key)
    }

    /// Slot of the `i`-th cheap detector (`None`: not cacheable).
    pub(crate) fn slot(&self, i: usize) -> Option<usize> {
        self.slots.get(i).copied().flatten()
    }

    /// Number of cacheable detectors (the size of an entry's detections).
    pub(crate) fn scope_len(&self) -> usize {
        self.cache.detector_count()
    }

    pub(crate) fn insert(&self, key: CacheKey, value: CachedInspection) {
        if !self.abandoned.load(Ordering::Acquire) {
            self.cache.insert(key, value);
        }
    }
}

/// Normalizer findings of a joined job that the pipeline reports (only a
/// limit hit by the longer joined text; see `pipeline::prepare_into`).
pub(crate) fn joined_reported(f: &Finding) -> bool {
    f.category == Category::DetectorFailure
}

/// A job's cache state.
#[derive(Clone, Default)]
pub(crate) enum JobCache {
    /// Not cached (cache off, joined fallback, expensive pass).
    #[default]
    Off,
    /// Served from the cache.
    Hit(Arc<CachedInspection>),
    /// Computed now; stored under `key` if the pass completes.
    Miss {
        key: CacheKey,
        normalizer_findings: Vec<Finding>,
    },
}

/// One finished call of a cacheable detector on a missed job.
struct Call {
    job: usize,
    slot: usize,
    text: usize,
    findings: Vec<Finding>,
}

/// Per cacheable detector (slot), per text: the findings of the finished
/// calls (`None` in the outer vector: the detector does not inspect the
/// job's stage; `None` inside: the call has not finished).
type Collected = Vec<Option<Vec<Option<Vec<Finding>>>>>;

/// Findings of the cacheable detectors on the missed jobs of one pass,
/// recorded as the calls finish, and whether any call of the pass failed.
#[derive(Default)]
pub(crate) struct Recorder {
    calls: Mutex<Vec<Call>>,
    failed: AtomicBool,
}

impl Recorder {
    pub(crate) fn record(&self, job: usize, slot: usize, text: usize, findings: &[Finding]) {
        if let Ok(mut c) = self.calls.lock() {
            c.push(Call {
                job,
                slot,
                text,
                findings: findings.to_vec(),
            });
        }
    }

    pub(crate) fn fail(&self) {
        self.failed.store(true, Ordering::Release);
    }

    /// Builds and stores the entry of every missed job whose cacheable
    /// detector calls all completed. `jobs[j]` is the stage, texts and cache
    /// state of job `j`; `applies(slot, stage)` tells whether the cacheable
    /// detector of `slot` inspects `stage` in this pass. Must run inside the
    /// pass's budget scope: with an exhausted budget nothing is stored.
    pub(crate) fn store(
        self,
        rc: &RequestCache,
        jobs: &[(Stage, Arc<[String]>, JobCache)],
        applies: impl Fn(usize, Stage) -> bool,
    ) {
        if self.failed.load(Ordering::Acquire) || shield_core::budget::exhausted().is_some() {
            return;
        }
        let Ok(calls) = self.calls.into_inner() else {
            return;
        };
        let n = rc.scope_len();
        let mut per_job: Vec<Collected> = jobs
            .iter()
            .map(|(stage, texts, _)| {
                (0..n)
                    .map(|slot| applies(slot, *stage).then(|| vec![None; texts.len()]))
                    .collect()
            })
            .collect();
        for call in calls {
            let cell = per_job
                .get_mut(call.job)
                .and_then(|j| j.get_mut(call.slot))
                .and_then(Option::as_mut)
                .and_then(|per_text| per_text.get_mut(call.text));
            if let Some(cell) = cell {
                *cell = Some(call.findings);
            }
        }
        for ((_, texts, cache), collected) in jobs.iter().zip(per_job) {
            let JobCache::Miss {
                key,
                normalizer_findings,
            } = cache
            else {
                continue;
            };
            // Every applicable (detector, text) call must have finished.
            let complete: Option<Vec<Option<Vec<Vec<Finding>>>>> = collected
                .into_iter()
                .map(|d| match d {
                    None => Some(None),
                    Some(per_text) => per_text.into_iter().collect::<Option<Vec<_>>>().map(Some),
                })
                .collect();
            let Some(detections) = complete else {
                continue;
            };
            rc.insert(
                *key,
                CachedInspection {
                    normalizer_findings: normalizer_findings.clone(),
                    texts: texts.clone(),
                    detections,
                },
            );
        }
    }
}
