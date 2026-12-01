//! Webhook delivery worker (docs/04 sections 1-3).
//!
//! Consumes the `deliveries` outbox written by `shield-history`, POSTs the
//! stored payload to each target with an HMAC signature, retries with
//! exponential backoff, keeps a circuit breaker per target and folds
//! repeated (key, category) alerts into digest notifications.
//!
//! Entry point: [`spawn`].
#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use ipnet::IpNet;
use sha2::Sha256;
use shield_config::NotifyConfig;
use shield_core::Severity;
use shield_history::{
    status, DeliveryUpdate, DigestRecord, DueDelivery, HistoryError, HistorySink, HistoryStore,
    NotifyTargetRow,
};
use tokio::task::JoinHandle;

/// Backoff schedule after the n-th failed attempt (docs/04: 1s → 5s → 30s → 5m → 30m → 1h).
pub const BACKOFF: [Duration; 6] = [
    Duration::from_secs(1),
    Duration::from_secs(5),
    Duration::from_secs(30),
    Duration::from_secs(300),
    Duration::from_secs(1800),
    Duration::from_secs(3600),
];

/// Delay before the next attempt after `attempts` failed attempts (>= 1).
pub fn backoff(attempts: i64) -> Duration {
    let idx = (attempts.max(1) as usize - 1).min(BACKOFF.len() - 1);
    BACKOFF[idx]
}

/// `v1=<hex(HMAC_SHA256(secret, timestamp + "." + body))>`.
pub fn sign(secret: &str, timestamp: i64, body: &[u8]) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key");
    mac.update(timestamp.to_string().as_bytes());
    mac.update(b".");
    mac.update(body);
    format!("v1={}", hex::encode(mac.finalize().into_bytes()))
}

/// Constant-time verification of a [`sign`] header (for receivers / tests).
pub fn verify(secret: &str, timestamp: i64, body: &[u8], header: &str) -> bool {
    let Some(hex_sig) = header.strip_prefix("v1=") else {
        return false;
    };
    let Ok(sig) = hex::decode(hex_sig) else {
        return false;
    };
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key");
    mac.update(timestamp.to_string().as_bytes());
    mac.update(b".");
    mac.update(body);
    mac.verify_slice(&sig).is_ok()
}

/// SSRF policy for runtime-registered target URLs.
#[derive(Debug, Clone, Default)]
pub struct UrlPolicy {
    /// Allow `http://` (default: https only).
    pub allow_http: bool,
    /// Literal-IP hosts in these ranges are accepted even if private/loopback.
    pub allowed_nets: Vec<IpNet>,
    /// Accept any literal IP (tests).
    pub allow_any_ip: bool,
}

/// Validates a webhook URL: scheme, no credentials, and literal IP hosts
/// must not be loopback / link-local / private / unspecified unless allowed.
pub fn validate_target_url(url: &str, policy: &UrlPolicy) -> Result<(), String> {
    let u = reqwest::Url::parse(url).map_err(|e| format!("invalid url: {e}"))?;
    match u.scheme() {
        "https" => {}
        "http" if policy.allow_http => {}
        s => return Err(format!("scheme {s:?} not allowed (https required)")),
    }
    if !u.username().is_empty() || u.password().is_some() {
        return Err("credentials in url are not allowed".into());
    }
    let host = u.host_str().ok_or("url has no host")?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if host.eq_ignore_ascii_case("localhost") || host.ends_with(".localhost") {
        if policy.allow_any_ip {
            return Ok(());
        }
        return Err("localhost targets are not allowed".into());
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        if policy.allow_any_ip || policy.allowed_nets.iter().any(|n| n.contains(&ip)) {
            return Ok(());
        }
        let bad = match ip {
            IpAddr::V4(v) => {
                v.is_loopback()
                    || v.is_private()
                    || v.is_link_local()
                    || v.is_unspecified()
                    || v.is_broadcast()
                    || v.octets()[0] == 100 && (v.octets()[1] & 0xc0) == 64
            }
            IpAddr::V6(v) => {
                v.is_loopback()
                    || v.is_unspecified()
                    || (v.segments()[0] & 0xfe00) == 0xfc00
                    || (v.segments()[0] & 0xffc0) == 0xfe80
                    || v.to_ipv4_mapped().is_some()
            }
        };
        if bad {
            return Err(format!("target address {ip} is not allowed"));
        }
    }
    Ok(())
}

/// Options not (yet) present in [`NotifyConfig`].
#[derive(Debug, Clone)]
pub struct NotifyOptions {
    pub timeout: Duration,
    /// Deliveries older than this become `dead`.
    pub give_up_after: Duration,
    /// Consecutive failures that open a target's circuit.
    pub breaker_threshold: u32,
    /// How long an open circuit rejects attempts before a half-open probe.
    pub breaker_cooldown: Duration,
    /// Fallback poll interval when nothing wakes the worker.
    pub poll_interval: Duration,
    pub batch_size: u32,
    pub url_policy: UrlPolicy,
}

impl Default for NotifyOptions {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(5),
            give_up_after: Duration::from_secs(24 * 3600),
            breaker_threshold: 5,
            breaker_cooldown: Duration::from_secs(60),
            poll_interval: Duration::from_secs(1),
            batch_size: 100,
            url_policy: UrlPolicy::default(),
        }
    }
}

#[derive(Debug, Clone, Default)]
struct Breaker {
    failures: u32,
    open_until: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone)]
struct DedupWindow {
    start: DateTime<Utc>,
    severity: Severity,
    suppressed: u64,
    samples: Vec<String>,
}

/// Circuit state of a target (admin view).
#[derive(Debug, Clone, serde::Serialize)]
pub struct CircuitState {
    pub target_id: String,
    pub consecutive_failures: u32,
    pub open_until: Option<DateTime<Utc>>,
}

struct Inner {
    store: HistoryStore,
    history: Arc<HistorySink>,
    client: reqwest::Client,
    node: String,
    dedup_window: chrono::Duration,
    opts: NotifyOptions,
    breakers: Mutex<HashMap<String, Breaker>>,
    /// (target_id, dedup key) -> window.
    dedup: Mutex<HashMap<(String, String), DedupWindow>>,
}

/// Delivery worker. Cheap to clone.
#[derive(Clone)]
pub struct Notifier {
    inner: Arc<Inner>,
}

/// Result of a test delivery.
#[derive(Debug, Clone, serde::Serialize)]
pub struct TestResult {
    pub ok: bool,
    pub http_status: Option<u16>,
    pub error: Option<String>,
}

fn dur(d: Duration) -> chrono::Duration {
    chrono::Duration::from_std(d).unwrap_or(chrono::Duration::MAX)
}

/// Event types folded by the dedup window (alerts, not state changes).
fn dedupable(kind: &str) -> bool {
    !(kind.starts_with("principal.") || kind.starts_with("system.") || kind == "digest")
}

impl Notifier {
    /// Builds a notifier (does not spawn anything; see [`spawn`]).
    pub fn new(
        cfg: &NotifyConfig,
        history: Arc<HistorySink>,
        opts: NotifyOptions,
    ) -> Result<Self, HistoryError> {
        let client = reqwest::Client::builder()
            .timeout(opts.timeout)
            .redirect(reqwest::redirect::Policy::none())
            .user_agent("llm-shield-notify/1")
            .build()
            .map_err(|e| HistoryError::Config(format!("http client: {e}")))?;
        Ok(Self {
            inner: Arc::new(Inner {
                store: history.store().clone(),
                history,
                client,
                node: cfg.node.clone().unwrap_or_else(|| "shield".into()),
                dedup_window: chrono::Duration::seconds(cfg.dedup_window_s as i64),
                opts,
                breakers: Mutex::new(HashMap::new()),
                dedup: Mutex::new(HashMap::new()),
            }),
        })
    }

    pub fn url_policy(&self) -> &UrlPolicy {
        &self.inner.opts.url_policy
    }

    pub fn circuits(&self) -> Vec<CircuitState> {
        let g = self
            .inner
            .breakers
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut v: Vec<CircuitState> = g
            .iter()
            .map(|(k, b)| CircuitState {
                target_id: k.clone(),
                consecutive_failures: b.failures,
                open_until: b.open_until,
            })
            .collect();
        v.sort_by(|a, b| a.target_id.cmp(&b.target_id));
        v
    }

    fn now(&self) -> DateTime<Utc> {
        self.inner.store.now()
    }

    /// Processes every due delivery once. Returns how many were handled.
    pub async fn process_due(&self) -> Result<usize, HistoryError> {
        self.flush_digests();
        let now = self.now();
        let due = self
            .inner
            .store
            .due_deliveries(now, self.inner.opts.batch_size)
            .await?;
        let n = due.len();
        for d in due {
            if let Err(e) = self.handle(d).await {
                tracing::error!(error = %e, "delivery bookkeeping failed");
            }
        }
        Ok(n)
    }

    async fn handle(&self, d: DueDelivery) -> Result<(), HistoryError> {
        let now = self.now();
        // Circuit breaker: postpone without counting an attempt.
        let open_until = {
            let g = self
                .inner
                .breakers
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            g.get(&d.target_id).and_then(|b| b.open_until)
        };
        if let Some(until) = open_until {
            if until > now {
                return self.inner.store.postpone_delivery(&d.id, until).await;
            }
        }

        if self.suppress(&d, now) {
            return self
                .inner
                .store
                .update_delivery(
                    &d.id,
                    &DeliveryUpdate {
                        status: status::SUPPRESSED,
                        attempts: d.attempts,
                        next_attempt_at_ms: now.timestamp_millis(),
                        last_http_status: None,
                        last_error: Some("deduplicated".into()),
                        delivered_at_ms: None,
                    },
                )
                .await;
        }

        let res = self
            .post(
                &d.target_url,
                d.secret.as_deref(),
                &d.event_id,
                &d.event_type,
                &d.payload,
            )
            .await;
        let attempts = d.attempts + 1;
        let now = self.now();
        let update = match res {
            Ok(code) if (200..300).contains(&code) => {
                self.record_result(&d.target_id, true, now);
                DeliveryUpdate {
                    status: status::DELIVERED,
                    attempts,
                    next_attempt_at_ms: now.timestamp_millis(),
                    last_http_status: Some(code as i64),
                    last_error: None,
                    delivered_at_ms: Some(now.timestamp_millis()),
                }
            }
            other => {
                self.record_result(&d.target_id, false, now);
                let (code, err) = match other {
                    Ok(code) => (Some(code as i64), format!("HTTP {code}")),
                    Err(e) => (None, e),
                };
                let created = shield_history::clock::from_ms(d.created_at_ms);
                let next = now + dur(backoff(attempts));
                let dead = next - created >= dur(self.inner.opts.give_up_after);
                tracing::warn!(target_id = %d.target_id, event_id = %d.event_id, attempts, error = %err, dead, "webhook delivery failed");
                DeliveryUpdate {
                    status: if dead { status::DEAD } else { status::FAILED },
                    attempts,
                    next_attempt_at_ms: next.timestamp_millis(),
                    last_http_status: code,
                    last_error: Some(err),
                    delivered_at_ms: None,
                }
            }
        };
        self.inner.store.update_delivery(&d.id, &update).await
    }

    fn record_result(&self, target: &str, ok: bool, now: DateTime<Utc>) {
        let mut g = self
            .inner
            .breakers
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let b = g.entry(target.to_string()).or_default();
        if ok {
            *b = Breaker::default();
        } else {
            b.failures += 1;
            if b.failures >= self.inner.opts.breaker_threshold {
                b.open_until = Some(now + dur(self.inner.opts.breaker_cooldown));
                tracing::warn!(target_id = %target, failures = b.failures, "notify circuit opened");
            }
        }
    }

    /// True when this delivery falls into an open dedup window.
    fn suppress(&self, d: &DueDelivery, now: DateTime<Utc>) -> bool {
        if self.inner.dedup_window <= chrono::Duration::zero()
            || d.attempts > 0
            || !dedupable(&d.event_type)
        {
            return false;
        }
        let who = d
            .user_id
            .as_ref()
            .map(|u| format!("user:{u}"))
            .or_else(|| d.key_id.as_ref().map(|k| format!("key:{k}")))
            .or_else(|| d.client_ip.as_ref().map(|i| format!("ip:{i}")))
            .unwrap_or_else(|| "-".into());
        let key = format!("{who}|{}", d.category.as_deref().unwrap_or("-"));
        let sev = d.severity.parse::<Severity>().unwrap_or_default();
        let mut g = self.inner.dedup.lock().unwrap_or_else(|e| e.into_inner());
        let k = (d.target_id.clone(), key);
        match g.get_mut(&k) {
            Some(w) if now - w.start < self.inner.dedup_window => {
                w.suppressed += 1;
                w.severity = w.severity.max(sev);
                if w.samples.len() < 10 {
                    w.samples.push(d.event_id.clone());
                }
                true
            }
            _ => {
                g.insert(
                    k,
                    DedupWindow {
                        start: now,
                        severity: sev,
                        suppressed: 0,
                        samples: Vec::new(),
                    },
                );
                false
            }
        }
    }

    /// Emits digests for closed dedup windows that suppressed something.
    fn flush_digests(&self) {
        let now = self.now();
        let window = self.inner.dedup_window;
        let closed: Vec<((String, String), DedupWindow)> = {
            let mut g = self.inner.dedup.lock().unwrap_or_else(|e| e.into_inner());
            let keys: Vec<_> = g
                .iter()
                .filter(|(_, w)| now - w.start >= window)
                .map(|(k, _)| k.clone())
                .collect();
            keys.into_iter()
                .filter_map(|k| g.remove(&k).map(|w| (k, w)))
                .collect()
        };
        for ((target_id, dedup_key), w) in closed {
            if w.suppressed == 0 {
                continue;
            }
            let rec = DigestRecord {
                target_id,
                severity: w.severity,
                dedup_key,
                suppressed: w.suppressed,
                window_start: w.start,
                window_end: w.start + window,
                sample_event_ids: w.samples,
            };
            if let Err(e) = self.inner.history.record_digest(rec) {
                tracing::error!(error = %e, "failed to queue digest");
            }
        }
    }

    async fn post(
        &self,
        url: &str,
        secret: Option<&str>,
        event_id: &str,
        event_type: &str,
        body: &str,
    ) -> Result<u16, String> {
        let ts = self.now().timestamp();
        let mut req = self
            .inner
            .client
            .post(url)
            .header("Content-Type", "application/json")
            .header("X-Shield-Event-Id", event_id)
            .header("X-Shield-Event-Type", event_type)
            .header("X-Shield-Timestamp", ts.to_string());
        if let Some(s) = secret.filter(|s| !s.is_empty()) {
            req = req.header("X-Shield-Signature", sign(s, ts, body.as_bytes()));
        }
        match req.body(body.to_string()).send().await {
            Ok(r) => Ok(r.status().as_u16()),
            Err(e) if e.is_timeout() => Err("timeout".into()),
            Err(e) => Err(format!("request failed: {e}")),
        }
    }

    /// Sends a synthetic `system.test` event straight to a target (not via
    /// the outbox) — `POST /admin/notify/targets/{id}/test`.
    pub async fn send_test(&self, target: &NotifyTargetRow) -> Result<TestResult, HistoryError> {
        let secret = self.inner.store.target_secret(target)?;
        let id = format!("evt_test_{}", uuid::Uuid::now_v7().simple());
        let now = self.now();
        let body = serde_json::json!({
            "version": shield_history::record::PAYLOAD_VERSION,
            "event_id": id,
            "occurred_at": shield_history::clock::fmt_ts(now),
            "type": "system.test",
            "severity": "info",
            "action": "allow",
            "node": self.inner.node,
            "findings": [],
            "summary": "LLM Shield 테스트 알림",
        })
        .to_string();
        Ok(
            match self
                .post(&target.url, secret.as_deref(), &id, "system.test", &body)
                .await
            {
                Ok(code) => TestResult {
                    ok: (200..300).contains(&code),
                    http_status: Some(code),
                    error: None,
                },
                Err(e) => TestResult {
                    ok: false,
                    http_status: None,
                    error: Some(e),
                },
            },
        )
    }

    async fn run(self, mut stop: tokio::sync::watch::Receiver<bool>) {
        loop {
            match self.process_due().await {
                Ok(n) if n >= self.inner.opts.batch_size as usize => continue,
                Ok(_) => {}
                Err(e) => tracing::error!(error = %e, "notify worker poll failed"),
            }
            tokio::select! {
                _ = self.inner.store.wait_for_deliveries() => {}
                _ = tokio::time::sleep(self.inner.opts.poll_interval) => {}
                _ = stop.changed() => return,
            }
        }
    }
}

/// Owns the worker task.
pub struct NotifyHandle {
    notifier: Notifier,
    stop: tokio::sync::watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl NotifyHandle {
    pub fn notifier(&self) -> &Notifier {
        &self.notifier
    }

    pub async fn shutdown(self) {
        let _ = self.stop.send(true);
        let _ = self.task.await;
    }
}

/// Syncs `notify.targets` from config into the DB and spawns the delivery worker.
pub async fn spawn(
    cfg: &NotifyConfig,
    history: Arc<HistorySink>,
) -> Result<NotifyHandle, HistoryError> {
    spawn_with(cfg, history, NotifyOptions::default()).await
}

/// [`spawn`] with explicit options.
pub async fn spawn_with(
    cfg: &NotifyConfig,
    history: Arc<HistorySink>,
    opts: NotifyOptions,
) -> Result<NotifyHandle, HistoryError> {
    history.store().sync_config_targets(&cfg.targets).await?;
    let notifier = Notifier::new(cfg, history, opts)?;
    let (stop, rx) = tokio::sync::watch::channel(false);
    let task = tokio::spawn(notifier.clone().run(rx));
    Ok(NotifyHandle {
        notifier,
        stop,
        task,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signature_roundtrip() {
        let s = sign("k", 1764547200, b"{}");
        assert!(s.starts_with("v1="));
        assert!(verify("k", 1764547200, b"{}", &s));
        assert!(!verify("k", 1764547201, b"{}", &s));
        assert!(!verify("x", 1764547200, b"{}", &s));
    }

    #[test]
    fn known_vector() {
        // HMAC-SHA256("secret", "1.{}")
        let expect = {
            let mut m = Hmac::<Sha256>::new_from_slice(b"secret").unwrap();
            m.update(b"1.{}");
            hex::encode(m.finalize().into_bytes())
        };
        assert_eq!(sign("secret", 1, b"{}"), format!("v1={expect}"));
    }

    #[test]
    fn backoff_schedule() {
        assert_eq!(backoff(1), Duration::from_secs(1));
        assert_eq!(backoff(2), Duration::from_secs(5));
        assert_eq!(backoff(6), Duration::from_secs(3600));
        assert_eq!(backoff(50), Duration::from_secs(3600));
    }

    #[test]
    fn url_policy() {
        let p = UrlPolicy::default();
        assert!(validate_target_url("https://alert.corp.example/hook", &p).is_ok());
        assert!(validate_target_url("http://alert.corp.example/hook", &p).is_err());
        assert!(validate_target_url("https://127.0.0.1/x", &p).is_err());
        assert!(validate_target_url("https://169.254.169.254/latest", &p).is_err());
        assert!(validate_target_url("https://10.0.0.1/x", &p).is_err());
        assert!(validate_target_url("https://[::1]/x", &p).is_err());
        assert!(validate_target_url("https://localhost/x", &p).is_err());
        assert!(validate_target_url("https://u:p@host.example/x", &p).is_err());
        assert!(validate_target_url("file:///etc/passwd", &p).is_err());
        let p = UrlPolicy {
            allowed_nets: vec!["10.0.0.0/8".parse().unwrap()],
            ..Default::default()
        };
        assert!(validate_target_url("https://10.0.0.1/x", &p).is_ok());
    }
}
