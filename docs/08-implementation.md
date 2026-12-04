# 08. Implementation Structure (MVP)

This is the result of turning [03. Rust Design](03-rust-design.md) into actual code. Feature crates do not reference each other directly; they only implement traits from `shield-core`. Assembly happens in one place, `build_registry` in `bin/shield`.

## Crates

| Crate | Role | Status |
|---|---|---|
| `shield-core` | Common types (`Stage`, `Finding`, `Action`, `Source`, `SecurityEvent`, `InspectCtx`...), extension traits, `Registry`, active request table | Implemented |
| `shield-config` | YAML schema (serde), `${VAR}` substitution, validation, plaintext key → SHA-256 conversion | Implemented |
| `shield-proxy` | axum/hyper reverse proxy, auth, rate limit, and request validation, detection pipeline, SSE stream inspection, TLS | Implemented |
| `shield-detect` | Normalization (NFKC, zero-width, confusables, Korean, decoding variants), rule detectors (injection EN/KO, special token, structure) | Implemented |
| `shield-policy` | `WeightedPolicy` (detector and stage weights, per-category aggregation) | Implemented |
| `shield-history` | History DB (SQLite), hash chain, outbox, non-blocking `EventSink` | Implemented |
| `shield-notify` | webhook delivery (HMAC signature), retry, circuit breaker, digest | Implemented |
| `shield-dlp` | Response DLP (PII, secrets, canary, system prompt leak, exfil links, Unicode smuggling) | Implemented |
| `shield-block` | Auto-block `BlockList` (identity priority, strike, tiered blocking, restore on restart) | Implemented |
| `shield-admin` | Admin API (`listen.admin`, Bearer token = `SHIELD_ADMIN_TOKEN` environment variable) | Implemented |
| `bin/shield` | CLI (`--config`, `--check`, `--hash-key`), assembly, graceful shutdown | Implemented |

## Request Processing Order (`shield-proxy/src/handler.rs`)

1. Issue a request_id (UUID v7) and compute `Source` (`X-Forwarded-For` is trusted only when it comes from `trusted_proxies`)
2. `BlockList::is_blocked` (by IP)
3. Global concurrency limit (503 when exceeded)
4. Path and method allowlist. A path that is not allowed gets 404, and if it is an LLM server admin path (`/api/pull`, `/metrics`, etc.), an `admin_endpoint_probe` event + `record_violation` is raised
5. Per-IP rate limit → API key authentication (401 on failure, `record_auth_failure`) → signed user (`X-Shield-User`) check
6. `BlockList::is_blocked` (including key and user) → per-key rate limit → register in the active request table
7. Content-Type, body size, strict JSON (duplicate keys, depth), per-endpoint validation (unknown fields, forbidden parameters, `max_tokens` cap, `n` upper bound, message count, system role policy, model RBAC)
8. `Normalizer` → cheap `Detector`s in parallel → expensive `Detector`s if needed → `PolicyEngine::decide`
9. If blocked, 403 + fixed text (reason not disclosed), `inbound.blocked` event, `record_violation`
10. Forward to the upstream (`upstream.api_key` replaces the client's authentication header). The response goes through the `ResponseInspector` chain. If blocked mid-stream, a `finish_reason: "content_filter"` chunk and `[DONE]` are sent and the stream is cut

Protocol checks (authentication, rate limit, parameter policy, etc.) are always applied, even in shadow mode. Shadow mode only records the results of detectors and response inspectors and does not block. On detector error or timeout, the request is blocked (closed) or passed through (open) according to `failure_policy`, and either way a `system.degraded` event is emitted.

## Extension Points (`shield-core`)

| trait | Registration | Purpose |
|---|---|---|
| `Normalizer` | `Registry::with_normalizer` | Original text → `NormalizedText { primary, variants, findings }`. Things removed during normalization, such as Tag characters, are reported as `findings` |
| `Detector` | `Registry::with_detector` | Receives only text matching its `stages()`. If `cost()` is `Expensive`, it runs only when blocking was not already confirmed in the cheap phase |
| `PolicyEngine` | `Registry::with_policy` | findings → `Action`. The default is `ThresholdPolicy` (compares the highest score against thresholds) |
| `ResponseInspectorFactory` / `ResponseInspector` | `Registry::with_response_inspector` | A new instance per response (per choice). `feed(chunk)` returns the text to emit (`emit_text`), so the hold-back buffer and masking are implemented directly. Chained in registration order |
| `EventSink` | `Registry::with_sink` | Receives every `SecurityEvent`. It is awaited in order before the response, so enqueue quickly and return. Register the history sink first |
| `BlockList` | `Registry::with_blocklist` | `is_blocked`, `record_violation`, `record_auth_failure`. Immediate block signals, identity priority, `never_block_ip`, and tiered blocking are decided by the implementation. When a block occurs it returns `BlockInfo`, and the proxy emits a `principal.quarantined` event |
| `ActiveRequestTable` | `Registry::with_active_requests` | In-flight requests (DashMap). The egress guard shares the same instance |

Registration example (`build_registry` in `bin/shield/src/main.rs`):

```rust
Registry::new()
    .with_normalizer(Arc::new(shield_detect::Normalizer::from_config(&cfg)))
    .with_detector(Arc::new(shield_detect::RulesDetector::load(&cfg)?))
    .with_policy(Arc::new(shield_policy::WeightedPolicy::new(&cfg)))
    .with_blocklist(auto_block.clone())
    .with_response_inspector(Arc::new(shield_detect::DlpFactory::new(&cfg)))
    .with_sink(history_sink)   // first: history (outbox)
    .with_sink(Arc::new(TracingSink))
```

Per-detector settings live under `inbound.detectors.<name>` as free-form keys and are read with `DetectorConfig::settings::<T>()`. The other sections (`response_dlp`, `auto_block`, `notify`, `history`, `egress`) have types defined exactly as in the example config.

## Tests

`cargo test --workspace`. `crates/shield-proxy/tests/` starts a mock upstream (axum) and Shield on 127.0.0.1:0 and verifies pass-through (normal and streaming), authentication failure, rate limit, path blocking, body size, forbidden parameters, detector blocking, mid-stream blocking, response masking, shadow mode, and fail-closed/open. The test detector, inspector, and sink implementations (`tests/common/mod.rs`) also serve as usage examples of the extension points.

## Not Yet Done

- PostgreSQL history driver (`history.driver: postgres` is accepted but only SQLite is implemented)
- Config hot reload (restart to apply changes; keys can be blocked at runtime through `POST /admin/blocks`), Prometheus-format metrics (currently `/admin/metrics` is JSON)
- Accurate token counting (input tokens are estimated from character count; quotas are corrected using the upstream `usage`)
- Non-text content parts such as images are rejected (D25 magic-byte validation is documented as a rule to apply if they are allowed)

The egress forward proxy, nftables integration (`auto_block.kernel_drop`), mTLS and JWT listed here earlier are implemented. For the partially implemented and missing items identified in the 2026-12 review, and the actions taken, see the "Implementation review" section of [05. Defense Techniques](05-defense-techniques.md).
