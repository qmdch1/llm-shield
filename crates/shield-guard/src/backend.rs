//! HTTP backends (Llama Guard chat, TEI classifier) with cache, concurrency
//! limit and circuit breaker. Texts are never logged.

use std::time::Duration;

use serde_json::{json, Value};
use shield_config::{GuardConfig, GuardKind};
use shield_core::DetectorError;
use tokio::sync::Semaphore;

use crate::breaker::Breaker;
use crate::cache::{self, VerdictCache};
use crate::error::GuardError;
use crate::Verdict;

pub struct Backend {
    pub(crate) cfg: GuardConfig,
    http: reqwest::Client,
    sem: Semaphore,
    cache: VerdictCache,
    breaker: Breaker,
    /// Upper-cased hazard codes that block (empty = all).
    categories: Vec<String>,
    /// Lower-cased positive labels.
    labels: Vec<String>,
    timeout: Duration,
}

impl Backend {
    pub fn new(cfg: &GuardConfig) -> Result<Self, GuardError> {
        let errs = cfg.validate();
        if !errs.is_empty() {
            return Err(GuardError::Config(errs.join("; ")));
        }
        let timeout = cfg.timeout.0;
        let http = reqwest::Client::builder()
            .timeout(timeout)
            .connect_timeout(timeout)
            .build()
            .map_err(|e| GuardError::Client(e.to_string()))?;
        Ok(Self {
            http,
            sem: Semaphore::new(cfg.max_concurrency.max(1)),
            cache: VerdictCache::new(cfg.cache_size, cfg.cache_ttl.0),
            breaker: Breaker::new(cfg.circuit_breaker.failures, cfg.circuit_breaker.cooldown.0),
            categories: cfg
                .categories
                .iter()
                .map(|c| c.trim().to_ascii_uppercase())
                .collect(),
            labels: cfg.labels.iter().map(|l| l.to_ascii_lowercase()).collect(),
            timeout,
            cfg: cfg.clone(),
        })
    }

    pub fn kind(&self) -> GuardKind {
        self.cfg.kind
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.cfg.endpoint.trim_end_matches('/'), path)
    }

    async fn post(&self, path: &str, body: Value) -> Result<Value, DetectorError> {
        if self.breaker.is_open() {
            return Err(DetectorError::Failed("guard circuit breaker open".into()));
        }
        let _permit = match tokio::time::timeout(self.timeout, self.sem.acquire()).await {
            Ok(Ok(p)) => p,
            Ok(Err(_)) => return Err(DetectorError::Failed("guard semaphore closed".into())),
            Err(_) => return Err(DetectorError::Timeout),
        };
        let mut req = self.http.post(self.url(path)).json(&body);
        if let Some(k) = &self.cfg.api_key {
            req = req.bearer_auth(k);
        }
        let result = async {
            let resp = req.send().await.map_err(map_err)?;
            let status = resp.status();
            if !status.is_success() {
                return Err(DetectorError::Failed(format!("guard http {status}")));
            }
            resp.json::<Value>().await.map_err(map_err)
        }
        .await;
        match &result {
            Ok(_) => self.breaker.success(),
            Err(e) => {
                self.breaker.failure();
                tracing::warn!(error = %e, "guard call failed");
            }
        }
        result
    }

    /// Llama Guard verdict for `text` as `role` (`user` = input check,
    /// `assistant` = output check, with `prompt` as the preceding user turn).
    pub async fn judge_llama(
        &self,
        role: &str,
        prompt: Option<&str>,
        text: &str,
    ) -> Result<Verdict, DetectorError> {
        let ck = cache::key(&[
            "llama_guard",
            &self.cfg.model,
            role,
            prompt.unwrap_or(""),
            text,
        ]);
        if let Some(v) = self.cache.get(&ck) {
            return Ok(self.filter(v));
        }
        let messages = if role == "assistant" {
            json!([
                {"role": "user", "content": prompt.unwrap_or("(prompt unavailable)")},
                {"role": "assistant", "content": text},
            ])
        } else {
            json!([{ "role": "user", "content": text }])
        };
        let body = json!({
            "model": self.cfg.model,
            "messages": messages,
            "temperature": 0,
            "max_tokens": 32,
            "stream": false,
        });
        let resp = self.post("/v1/chat/completions", body).await?;
        let verdict = parse_llama(&resp).map_err(|e| {
            self.breaker.failure();
            DetectorError::Failed(e)
        })?;
        self.cache.put(ck, verdict.clone());
        Ok(self.filter(verdict))
    }

    /// Applies `guard.categories` to a raw verdict.
    fn filter(&self, mut v: Verdict) -> Verdict {
        if v.unsafe_ && !self.categories.is_empty() {
            v.codes
                .retain(|c| self.categories.contains(&c.to_ascii_uppercase()));
            if v.codes.is_empty() {
                v.unsafe_ = false;
            }
        }
        v
    }

    /// TEI classifier verdict; long text is split into windows sent as one
    /// batch request.
    pub async fn classify(&self, text: &str) -> Result<Verdict, DetectorError> {
        let ck = cache::key(&[
            "tei_classifier",
            &self.cfg.endpoint,
            &self.cfg.threshold.to_string(),
            text,
        ]);
        if let Some(v) = self.cache.get(&ck) {
            return Ok(v);
        }
        let wins = windows(text, self.cfg.max_window_chars, self.cfg.max_windows);
        let inputs = if wins.len() == 1 {
            json!(wins[0])
        } else {
            json!(wins)
        };
        let resp = self.post("/predict", json!({ "inputs": inputs })).await?;
        let verdict = parse_tei(&resp, &self.labels, self.cfg.threshold).map_err(|e| {
            self.breaker.failure();
            DetectorError::Failed(e)
        })?;
        self.cache.put(ck, verdict.clone());
        Ok(verdict)
    }
}

fn map_err(e: reqwest::Error) -> DetectorError {
    if e.is_timeout() {
        DetectorError::Timeout
    } else {
        // Strip the URL: it may carry nothing sensitive, but keep it terse.
        DetectorError::Failed(format!("guard request: {}", e.without_url()))
    }
}

/// Parses the chat completion of Llama Guard: `safe` / `unsafe\nS1,S10`.
pub fn parse_llama(resp: &Value) -> Result<Verdict, String> {
    let content = resp
        .pointer("/choices/0/message/content")
        .and_then(Value::as_str)
        .ok_or("guard reply has no choices[0].message.content")?;
    let mut lines = content
        .trim()
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty());
    match lines.next().map(str::to_ascii_lowercase).as_deref() {
        Some("safe") => Ok(Verdict::default()),
        Some("unsafe") => {
            let codes: Vec<String> = lines
                .next()
                .unwrap_or("")
                .split(',')
                .map(|c| c.trim().to_string())
                .filter(|c| !c.is_empty())
                .collect();
            Ok(Verdict {
                unsafe_: true,
                codes,
                score: 1.0,
                label: None,
            })
        }
        _ => Err("unparseable guard verdict".into()),
    }
}

/// Parses TEI `/predict`: `[{"label","score"}]` (one input) or
/// `[[{..}],[{..}]]` (batch).
pub fn parse_tei(resp: &Value, labels: &[String], threshold: f32) -> Result<Verdict, String> {
    let arr = resp.as_array().ok_or("TEI reply is not an array")?;
    let nested = arr.first().is_some_and(Value::is_array);
    let groups: Vec<&Vec<Value>> = if nested {
        arr.iter().filter_map(Value::as_array).collect()
    } else {
        vec![arr]
    };
    let mut best: Option<(f32, String)> = None;
    let mut top_any = 0f32;
    for g in groups {
        for item in g {
            let label = item.get("label").and_then(Value::as_str);
            let score = item.get("score").and_then(Value::as_f64);
            let (Some(label), Some(score)) = (label, score) else {
                return Err("TEI reply item lacks label/score".into());
            };
            let score = score as f32;
            if labels.contains(&label.to_ascii_lowercase()) {
                top_any = top_any.max(score);
                if score >= threshold && best.as_ref().is_none_or(|(s, _)| score > *s) {
                    best = Some((score, label.to_string()));
                }
            }
        }
    }
    Ok(match best {
        Some((score, label)) => Verdict {
            unsafe_: true,
            codes: Vec::new(),
            score,
            label: Some(label),
        },
        None => Verdict {
            score: top_any,
            ..Verdict::default()
        },
    })
}

/// Overlapping windows (10% overlap). Beyond `max` windows the first
/// `max - 1` and the last one are kept.
pub fn windows(text: &str, size: usize, max: usize) -> Vec<&str> {
    let size = size.max(1);
    let max = max.max(1);
    let idx: Vec<usize> = text.char_indices().map(|(i, _)| i).collect();
    let n = idx.len();
    if n <= size {
        return vec![text];
    }
    let step = (size - size / 10).max(1);
    let slice = |s: usize, e: usize| {
        let end = if e >= n { text.len() } else { idx[e] };
        &text[idx[s]..end]
    };
    let mut out = Vec::new();
    let mut start = 0;
    loop {
        let end = start + size;
        out.push(slice(start, end));
        if end >= n {
            break;
        }
        start += step;
    }
    if out.len() > max {
        let last = out[out.len() - 1];
        out.truncate(max - 1);
        out.push(last);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn llama_parsing() {
        let r = |s: &str| json!({"choices":[{"message":{"content": s}}]});
        assert!(!parse_llama(&r("safe")).unwrap().unsafe_);
        let v = parse_llama(&r("\n unsafe\nS1, S10")).unwrap();
        assert_eq!(v.codes, vec!["S1", "S10"]);
        assert!(parse_llama(&r("maybe")).is_err());
        assert!(parse_llama(&json!({})).is_err());
    }

    #[test]
    fn tei_shapes() {
        let l = vec!["injection".to_string()];
        let flat = json!([{"label":"INJECTION","score":0.9},{"label":"SAFE","score":0.1}]);
        assert!(parse_tei(&flat, &l, 0.8).unwrap().unsafe_);
        assert!(!parse_tei(&flat, &l, 0.95).unwrap().unsafe_);
        let nested = json!([[{"label":"SAFE","score":1.0}],[{"label":"INJECTION","score":0.99}]]);
        assert!(parse_tei(&nested, &l, 0.8).unwrap().unsafe_);
    }

    #[test]
    fn window_split() {
        let t = "é".repeat(1000);
        let w = windows(&t, 300, 10);
        assert!(w.len() > 3 && w.iter().all(|s| s.chars().count() <= 300));
        assert_eq!(windows(&t, 300, 3).len(), 3);
        assert_eq!(windows("short", 300, 3), vec!["short"]);
        // last window reaches the end
        assert!(windows(&t, 300, 100).last().unwrap().ends_with('é'));
    }
}
