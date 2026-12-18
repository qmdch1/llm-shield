# 03. Rust Design

## Workspace Layout

```
llm-shield/
├── crates/
│   ├── shield-core/      # Common types: Request/Response models, Finding, Event, Stage, Action
│   ├── shield-detect/    # Detector trait and implementations (rules, pii, secrets, canary, onnx)
│   ├── shield-policy/    # Score aggregation, policy evaluation, action decision, auto-block (strike)
│   ├── shield-proxy/     # axum/hyper reverse proxy, SSE stream inspection
│   ├── shield-egress/    # CONNECT forward proxy, DNS guard, context binding
│   ├── shield-notify/    # outbox consumption, webhook delivery, retry, circuit breaker
│   ├── shield-siem/      # syslog forwarding to a SIEM (CEF / JSON over UDP, TCP, TLS)
│   ├── shield-history/   # History DB (sqlx: SQLite/PostgreSQL), hash chain, query API
│   └── shield-config/    # YAML schema (serde), validation, hot reload
├── bin/shield/           # main: listener assembly, runtime startup
├── rules/                # Default signatures (ko/en)
├── deploy/               # systemd, nftables templates, docker-compose
└── models/               # ONNX classifier (optional)
```

## Key Crates

`tokio`, `axum`, `hyper` 1.x, `hyper-util`, `tower`/`tower-http`, `rustls`/`tokio-rustls`, `reqwest` 0.13 with rustls on the aws-lc-rs provider (webhook delivery, upstream and admin CLI; X25519MLKEM768 post-quantum key exchange preferred, classical ECDHE kept for older peers; server certificates are checked against the OS trust store through `rustls-platform-verifier`, not bundled roots; `deny.toml` bans OpenSSL, native-tls, aws-lc-fips-sys (cmake and Go), libz-sys and zstd-sys), `serde`/`serde_yaml`, `sqlx`, `regex`, `aho-corasick`, `ort`, `tokenizers`, `governor`, `arc-swap`, `notify` (file watch), `tracing`, `metrics` 0.24 (pinned by `tract`) + `metrics-exporter-prometheus`, `sha2`, `hmac`, `uuid`, `hickory-dns` (DNS guard)

Security principles: `#![forbid(unsafe_code)]`, and run `cargo-audit`/`cargo-deny` in CI.

## Core Traits

```rust
pub enum Stage { RequestPrompt, ToolResult, ResponseChunk, ResponseFinal, Egress, Transport }

pub enum Method { Deterministic, Probabilistic }

pub struct Finding {
    pub detector: &'static str,
    pub rule_id: String,             // e.g. "special_token_injection"
    pub category: Category,          // Injection, Jailbreak, Pii(Kind), Secret, Canary, EgressViolation...
    pub method: Method,
    pub score: f32,                  // 1.0 for deterministic detection
    pub span: Option<Range<usize>>,  // for redact
    pub evidence: String,            // short excerpt, already masked
}

#[async_trait]
pub trait Detector: Send + Sync {
    fn id(&self) -> &'static str;
    fn stages(&self) -> &[Stage];
    fn cost(&self) -> Cost;          // Cheap (rules) / Expensive (ML) → run cheap ones first, short-circuit once confirmed
    async fn inspect(&self, ctx: &InspectCtx, text: &str) -> Vec<Finding>;
}

pub enum Action {
    Allow,
    AllowWithAlert,
    Redact(Vec<Range<usize>>),
    Block { reason: String },
    Quarantine { target: Principal, level: u8, until: DateTime<Utc> },
}

pub trait PolicyEngine: Send + Sync {
    fn decide(&self, ctx: &InspectCtx, findings: &[Finding]) -> Action;
}

pub struct SecurityEvent {           // → History DB (outbox) → Notifier / Metrics
    pub id: Uuid,
    pub ts: DateTime<Utc>,
    pub severity: Severity,
    pub request_id: Option<Uuid>,
    pub source: Source,              // peer_ip, forwarded_chain, client_ip, user_id, key_id
    pub stage: Stage,
    pub action: Action,
    pub findings: Vec<Finding>,
}
```

## Request Processing Flow

1. The `axum` handler receives the `/v1/chat/completions` request. It issues a request_id and registers it in the active request table (`DashMap`). This table is also used for egress context binding.
2. Check the block list (IP, user, key).
3. Normalize the messages, run the cheap detectors in parallel (`join_all`), and run the expensive detectors only when needed.
4. If the `PolicyEngine::decide` result is Block, return `403` + an OpenAI-format error JSON and emit an event. The block response text is fixed so the detection reason is not exposed.
5. Forward to the upstream. The client's authentication header is removed and replaced with internal credentials.
6. For streaming responses, `StreamInspector` parses SSE events, applies DLP through the hold-back buffer, and then re-serializes them. If a Block occurs, it cuts the stream and sends a `finish_reason: "content_filter"` chunk.
7. On completion, remove the entry from the active request table and record metadata in `request_log`.
