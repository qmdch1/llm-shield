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
| `shield-history` | History DB (SQLite), hash chain, outbox, non-blocking `EventSink`; degrades to a bounded in-memory store instead of blocking startup, disk watermarks | Implemented |
| `shield-notify` | webhook delivery (HMAC signature), retry, circuit breaker, digest, per-target rate limit, `allowed_nets` | Implemented |
| `shield-dlp` | Response DLP (PII, secrets, canary, system prompt leak, exfil links, Unicode smuggling) | Implemented |
| `shield-block` | Auto-block `BlockList` (identity priority, strikes from attack evidence only, shared-IP policy, tiered blocking, release forgives, kernel drop, restore on restart) | Implemented |
| `shield-admin` | Admin API (`listen.admin`, Bearer token = `SHIELD_ADMIN_TOKEN` environment variable; `/admin/status`, login throttle) | Implemented |
| `bin/shield` | CLI (`--config`, `--check`, `--hash-key`), assembly, pre-flight (optional components disable themselves), graceful shutdown (`listen.shutdown_grace_s`) | Implemented |

## Request Processing Order (`shield-proxy/src/handler.rs`)

1. Issue a request_id (UUID v7) and compute `Source` (`X-Forwarded-For` is trusted only when it comes from `trusted_proxies`)
2. `BlockList::is_blocked` (by IP)
3. Global concurrency limit (503 when exceeded)
4. Path and method allowlist. A path that is not allowed gets 404 `path_not_allowed` (the message names the supported routes); only management and scanner paths (`/api/pull`, `/admin`, `/.env`, `/.git/*`, traversal, etc.) raise an `admin_endpoint_probe` event + `record_violation`. Health and discovery paths (`/health`, `/metrics`, `/api/tags`, ...) are plain 404s
5. Per-IP rate limit (requests without credentials; authenticated ones meet only the higher `per_ip_authenticated_rpm` ceiling) → API key authentication (401 on failure, `record_auth_failure`) → signed user (`X-Shield-User`) check
6. `BlockList::is_blocked` (including key and user) → per-key rate limit → register in the active request table
7. Content-Type, body size, strict JSON (duplicate keys, depth), per-endpoint validation (unknown and server-owned fields are stripped by default, forbidden parameters, `max_tokens` cap, `n` upper bound, message count, system role policy, model RBAC)
8. `Normalizer` → cheap `Detector`s in parallel → expensive `Detector`s if needed → `PolicyEngine::decide`
9. If blocked, 403 + fixed text (reason not disclosed), `inbound.blocked` event, `record_violation` (only attack findings become strikes). If inspection itself failed under fail-closed, 503 `inspection_unavailable` + `Retry-After` (413 `inspection_budget_exceeded` for the byte allowance), with no strike
10. Forward to the upstream (`upstream.api_key` replaces the client's authentication header). The response goes through the `ResponseInspector` chain. If blocked mid-stream by the response inspectors, a `finish_reason: "content_filter"` chunk and `[DONE]` are sent and the stream is cut; if the upstream fails or stalls mid-stream (`idle_timeout_s`, `max_stream_s`), the stream ends with an OpenAI-style `error` event and no `[DONE]`

Protocol checks (authentication, rate limit, parameter policy, etc.) are always applied, even in shadow mode. Shadow mode only records the results of detectors and response inspectors and does not block. On detector error or timeout, the request is blocked (closed, answered with 503 `inspection_unavailable`) or passed through (open) according to `failure_policy`, and either way a `system.degraded` event is emitted.

## Startup, Degraded Components and Shutdown (`bin/shield`)

`Preflight` (`bin/shield/src/preflight.rs`) is shared by startup and `shield --check`, so `--check` reports what a restart would do. Three outcomes:

- **Fatal** (Shield refuses to start): an unreadable API TLS certificate or key, JWT key problems, a world-writable config file (unless on a read-only mount), configuration errors.
- **Disabled** (Shield starts without the component, logs an ERROR and emits `system.degraded` with rule `component_disabled`): the admin listener (bind failure, unreadable `admin.tls` files, a non-loopback address without `admin.allow_non_loopback`), the egress listener, the integrity probe's `prompts_file`, `kernel_drop` (invalid configuration or start error), notify targets, the history store (falls back to an in-memory store), the canary file. `shield --check` prints each as an `error:` line and still exits 0 when the proxy would start.
- **Warnings**: a config owned by another non-root user, group/world-readable config, key or canary files.

At startup the soft `RLIMIT_NOFILE` is raised toward the hard limit; `max_connections` is clamped with a warning when descriptors are short. Logging is non-blocking and drops lines under a stalled sink; repeated security-event log lines are summarised. On SIGTERM/SIGINT Shield saves risk and quota state first, stops accepting connections, drains all listeners concurrently within `listen.shutdown_grace_s` (default 25), and stops the notifier and history store with the reserved remainder; a second signal exits at once. SIGHUP is ignored and logged (no hot reload).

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

## 2026-12 Robustness Round

Operators and agents had hit outages caused by Shield's own defaults, so this round changed behaviour, not features. The per-technique details are in [05, section R](05-defense-techniques.md); the operator-facing list of changed defaults is [INSTALL.md, "Upgrading from 0.1.0"](INSTALL.md#upgrading-from-010).

| Area | Change |
|---|---|
| Startup and shutdown | Optional components disable themselves instead of stopping Shield; `--check` shares the pre-flight; `shutdown_grace_s`; fd limit handling |
| Upstream and streaming | `timeout_s` bounds only the wait for headers; `idle_timeout_s`, `max_stream_s`, `max_response_s`, `max_response_mb`, `max_buffered_response_mb`; SSE keepalives; mid-stream errors end with an error event; new error codes |
| Request policy | Defaults sized for 128k-context models and coding agents; unknown and server-owned fields stripped; embeddings limits; per-key/user/JWT rate limits and authenticated per-IP ceilings |
| Detection and risk | Risk scores only new content, per key + IP; mentions and many-shot only alert; detector failures answer 503 and are never strikes |
| Auto-block | Strikes only from attack evidence; shared-IP policy; allowlists by key/user; release forgives; safer kernel drop |
| Response DLP and tool guard | Alert-first defaults for HTML, links, system-prompt overlap, code rewriting, invalid arguments, private URLs, routine config files, tool rounds |
| History, notify, admin | History never blocks startup; incremental verification; disk watermarks; webhook rate limits and `allowed_nets`; `/admin/status`, login throttle, forgive endpoint |

## Tests

`cargo test --workspace`. `crates/shield-proxy/tests/` starts a mock upstream (axum) and Shield on 127.0.0.1:0 and verifies pass-through (normal and streaming), authentication failure, rate limit, path blocking, body size, forbidden parameters, detector blocking, mid-stream blocking, response masking, shadow mode, and fail-closed/open. The test detector, inspector, and sink implementations (`tests/common/mod.rs`) also serve as usage examples of the extension points.

## Not Yet Done

- PostgreSQL history driver (`history.driver: postgres` is accepted but only SQLite is implemented)
- Config hot reload (restart to apply changes; SIGHUP is ignored; keys can be blocked at runtime through `POST /admin/blocks`), Prometheus-format metrics (currently `/admin/metrics` is JSON)
- Accurate token counting (input tokens are estimated from character count; quotas are corrected using the upstream `usage`)
- Non-text content parts such as images are rejected (D25 magic-byte validation is documented as a rule to apply if they are allowed)

The egress forward proxy, nftables integration (`auto_block.kernel_drop`), mTLS and JWT listed here earlier are implemented. For the partially implemented and missing items identified in the 2026-12 review, and the actions taken, see the "Implementation review" section of [05. Defense Techniques](05-defense-techniques.md).
