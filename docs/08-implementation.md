# 08. Implementation Structure (MVP)

This is the result of turning [03. Rust Design](03-rust-design.md) into actual code. The engines implement traits from `shield-core` and are assembled in one place, `build_registry` in `bin/shield`.

## Layering

Which workspace crate may depend on which is a table in `scripts/check-layering.py`; CI fails on a dependency that is not in it (tests and benches are not restricted).

| Layer | Crates | May depend on |
|---|---|---|
| Foundations | `shield-core`, `shield-tls` | nothing in the workspace |
| Configuration | `shield-config` | `shield-core` |
| Engines | `shield-detect`, `shield-dlp`, `shield-policy`, `shield-guard`, `shield-media`, `shield-egress`, `shield-siem` | core, config, tls. Never the proxy, the history store or each other |
| Storage | `shield-history` | core, config. The only crate that owns the database |
| Recording and delivery | `shield-block`, `shield-notify`, `shield-cluster`, `shield-admin` | core, config, tls, the history store, and `shield-block` / `shield-notify` where the table says so |
| Proxy | `shield-proxy` | core, config, tls, `shield-detect` (the request neutraliser), `shield-media` (the inspection service), `shield-history` (key files). The DLP, the policy, the block list and the notifier reach it only through the traits of `shield-core` |
| Assembly | `bin/shield` | everything |

Dependency versions are declared once, in `[workspace.dependencies]` of the root `Cargo.toml`; `[workspace.lints]` forbids `unsafe` in every target.

## Crates

| Crate | Role | Status |
|---|---|---|
| `shield-core` | Common types (`Stage`, `Finding`, `Action`, `Source`, `SecurityEvent`, `InspectCtx`...), extension traits, `Registry`, active request table | Implemented |
| `shield-config` | YAML schema (serde), `${VAR}` substitution, validation, plaintext key → SHA-256 conversion, reload planning (`reload.rs`: which changed keys apply without a restart) | Implemented |
| `shield-proxy` | axum/hyper reverse proxy, auth, rate limit, and request validation, detection pipeline, SSE stream inspection, TLS; Ollama native API (`ollama.rs`), OpenAI Responses API (`responses_*.rs`), media input validation (`media.rs`) and the media inspection service (`media_inspect.rs`: verdict cache, concurrency slots, deadlines), upstream content decoding (`decode.rs`) | Implemented |
| `shield-media` | Media inspection in pure Rust: safe image decoding (PNG, JPEG, GIF, WebP, BMP, TIFF) and re-encoding, PaddleOCR (Korean, English, Chinese, Japanese by default; opt-in Latin, Cyrillic, Arabic, Devanagari, Thai, Greek, Tamil, Telugu) on `tract`, audio decoding (WAV, MP3, FLAC, Ogg, MP4 / AAC through Symphonia) / 16 kHz normalisation / Whisper speech-to-text, document parsing (PDF, OOXML, ODF, RTF, HWP / HWPX, legacy Office DOC / XLS / PPT, e-mail, WMF / EMF pictures, text in UTF-8 and legacy encodings) with hidden-text and structural signals, pinned and SHA-256-verified model registry (`models.rs`). No dependency on other Shield crates | Implemented |
| `shield-detect` | Normalization (NFKC, zero-width, confusables, Korean, decoding variants), rule detectors (injection EN/KO and override / extraction phrasings in other languages, with user self-override handling, special token detect/neutralize, structure) | Implemented |
| `shield-policy` | `WeightedPolicy` (detector and stage weights, per-category aggregation) | Implemented |
| `shield-history` | History DB (SQLite, schema v5), four hash chains (events, block history, admin audit trail, access records), outbox, non-blocking `EventSink`, access records (`RequestRecorder`) and encrypted raw evidence; degrades to a bounded in-memory store instead of blocking startup, disk watermarks | Implemented |
| `shield-tls` | The TLS crypto provider every component uses (`crypto_provider`, `install_crypto_provider`): the one place that names rustls' aws-lc-rs provider and the key exchange groups (the hybrid post-quantum X25519MLKEM768 first, then X25519, P-256, P-384), so that a change of provider is a change of this crate and of the workspace's `rustls` features | Implemented |
| `shield-cluster` | Block-state replication between instances (`cluster`): signed peer protocol (HMAC-SHA256 over TLS), per-peer queues and senders, periodic comparison with release tombstones; applies peers' changes through `shield-block`'s change hooks. Shared usage (`cluster.share`): rate-limit, quota and risk deltas in per-peer backlogs merged per key, sent every interval and applied once per (boot, sequence) | Implemented |
| `shield-siem` | Syslog forwarding (RFC 5424 / 3164, CEF / JSON, UDP / TCP / TLS) of security events, the admin audit trail and access records; bounded per-target queues, background senders | Implemented |
| `shield-notify` | webhook delivery (HMAC signature), retry, circuit breaker, digest, per-target rate limit, `allowed_nets`; delivery settings reconfigurable on reload | Implemented |
| `shield-dlp` | Response DLP (PII, secrets, canary, system prompt leak, exfil links, Unicode smuggling); request-side DLP engine (`PromptDlp`: PII, secrets, keywords) | Implemented |
| `shield-block` | Auto-block `BlockList` (identity priority, strikes from attack evidence only, shared-IP policy, tiered blocking, release forgives, kernel drop via `nft -f -` with restore on restart; thresholds and ladder reconfigurable on reload) | Implemented |
| `shield-admin` | Admin API (`listen.admin`, Bearer token = `admin.tokens` or the `SHIELD_ADMIN_TOKEN` environment variable, at least 16 characters; `/admin/status`, failed-login lockout per IPv4 address or IPv6 /64 with 127.0.0.0/8 as one client, `/admin/metrics` in JSON and Prometheus text, `POST /admin/reload`; tokens and allowed hosts rotated on reload) | Implemented |
| `bin/shield` | CLI (`--config`, `--check`, `--hash-key`, `shield models fetch \| verify`, `shield reload`), assembly, configuration reload (`reload.rs`), pre-flight (optional components disable themselves), graceful shutdown (`listen.shutdown_grace_s`); the admin commands and `shield doctor` send no environment secret on the strength of a `./shield.yaml` from the current directory that others can change | Implemented |

## Request Processing Order (`shield-proxy/src/handler.rs`)

1. Issue a request_id (UUID v7) and compute `Source` (`X-Forwarded-For` is trusted only when it comes from `trusted_proxies`)
2. `BlockList::is_blocked` (by IP)
3. Global concurrency limit (503 when exceeded)
4. Path and method allowlist. A path that is not allowed gets 404 `path_not_allowed` (the message names the supported routes); only management and scanner paths (`/api/pull`, `/admin`, `/.env`, `/.git/*`, traversal, etc.) raise an `admin_endpoint_probe` event + `record_violation`. Health and discovery paths (`/health`, `/metrics`, ...) are plain 404s. With `upstream.flavor: ollama` (or `auto` once the upstream answers `/api/version`) Ollama's native routes (`/api/chat`, `/api/generate`, `/api/embed`, `/api/embeddings`, `/api/tags`, `/api/ps`, `/api/version`, `/api/show`) are served and mapped onto the `/v1` pipeline below; `/v1/responses` routes are served while `/v1/chat/completions` is in `inbound.allowed_paths`
5. Per-IP rate limit (requests without credentials; authenticated ones meet only the higher `per_ip_authenticated_rpm` ceiling) → API key authentication (401 on failure, `record_auth_failure`) → signed user (`X-Shield-User`) check
6. `BlockList::is_blocked` (including key and user) → per-key rate limit → register in the active request table
7. Content-Type, body size, strict JSON (duplicate keys, depth), the request-body memory budget (`inbound.max_buffered_request_mb`: 503 + `Retry-After` while full, 413 for a body larger than the budget; the body limit is `inbound.media.max_body_kb` when the request carries media), per-endpoint validation (media items collected and checked against `inbound.media`: base64 `data:` URIs only, item count and size, remote URLs and file ids refused; unknown and server-owned fields are stripped by default; Ollama `template`, `context`, hardware options, `raw`, `keep_alive` and `num_ctx` follow `inbound.ollama`; Responses API `background`, `conversation`, `prompt`, `item_reference`, file ids/URLs and remote `mcp` are refused and built-in tools follow `inbound.responses_api`; forbidden parameters, `max_tokens` cap, `n` upper bound, message count, system role policy, model RBAC)
8. **Media inspection** (when the request carries images, audio or files): each item is decoded, hashed, looked up in the verdict cache and otherwise inspected by `shield-media` in a blocking task under a concurrency slot and a per-kind deadline (refusals: 415 / 413 / 422 / 503, see [INSTALL.md](INSTALL.md#upgrading-from-010)). The extracted text (OCR, metadata, transcript, document text) is added as a segment of the message that carried the item, high signals become blocking findings (`media_attack_detected`), medium ones an alert, and each item in the forwarded body is replaced by what was inspected (re-encoded image, 16 kHz WAV, extracted text)
9. An inspection slot (`inbound.inspect_concurrency`, one per detection thread by default: taken for every CPU-bound step before its deadline starts and held until the step really ends; a request that gets none within `inbound.inspect_queue_wait_ms` is answered 503 `inspection_busy` + `Retry-After` and is not forwarded) → `Normalizer` → special tokens in client text are neutralized (default `special_token.action: neutralize`, on every route) → cheap `Detector`s in parallel (typed and extracted text alike; a Responses `previous_response_id` continuation brings the stored history of its chain as earlier-turn segments) → expensive `Detector`s if needed → `PolicyEngine::decide`
10. If blocked, 403 + fixed text (reason not disclosed), `inbound.blocked` event, `record_violation` (only attack findings become strikes). If inspection itself failed under fail-closed, 503 `inspection_unavailable` + `Retry-After` (413 `inspection_budget_exceeded` for the byte allowance), with no strike. A `normalizer/normalization_incomplete` finding (a size limit would leave part of a text unscanned) blocks with 403, also with no strike
11. Forward to the upstream (`upstream.api_key` replaces the client's authentication header). `gzip`, `deflate` (miniz_oxide), `br` (brotli-decompressor, window up to 16 MiB) and `zstd` (ruzstd, window up to 8 MiB, no dictionaries, checksums verified) response bodies are decoded first (Shield sends `Accept-Encoding: identity`; stacked codings: 502 `upstream_encoding`; zstd streams arrive in bursts because the decoder holds up to a window until the frame ends, but each decoded block resets the `idle_timeout_s` timer; decompression beyond `max_response_mb` or the stream ratio limit: 502 `upstream_response_too_large`). The response goes through the `ResponseInspector` chain. If blocked mid-stream by the response inspectors, a `finish_reason: "content_filter"` chunk and `[DONE]` are sent and the stream is cut (NDJSON on Ollama native routes: a `{"error": ...}` line; Responses API: its own failure events); if the upstream fails or stalls mid-stream (`idle_timeout_s`, `max_stream_s`), the stream ends with an OpenAI-style `error` event and no `[DONE]`

Protocol checks (authentication, rate limit, parameter policy, etc.) are always applied, even in shadow mode. Shadow mode only records the results of detectors and response inspectors and does not block. On detector error or timeout, the request is blocked (closed, answered with 503 `inspection_unavailable`) or passed through (open) according to `failure_policy`, and either way a `system.degraded` event is emitted. A request that got no inspection slot in time is refused under either policy (503 `inspection_busy`, no `detector_failure` finding); shadow mode forwards it uninspected and records `system.degraded`.

## Startup, Degraded Components and Shutdown (`bin/shield`)

`Preflight` (`bin/shield/src/preflight.rs`) is shared by startup and `shield --check`, so `--check` reports what a restart would do. Three outcomes:

- **Fatal** (Shield refuses to start): an unreadable API TLS certificate or key, JWT key problems, a world-writable config file (unless on a read-only mount), configuration errors.
- **Disabled** (Shield starts without the component, logs an ERROR and emits `system.degraded` with rule `component_disabled`): the admin listener (bind failure, unreadable `admin.tls` files, a non-loopback address without `admin.allow_non_loopback`), the egress listener, the integrity probe's `prompts_file`, `kernel_drop` (invalid configuration or start error), notify targets, the history store (falls back to an in-memory store), the canary file. `shield --check` prints each as an `error:` line and still exits 0 when the proxy would start.
- **Warnings**: a config owned by another non-root user, group/world-readable config, key or canary files.

At startup the soft `RLIMIT_NOFILE` is raised toward the hard limit; `max_connections` is clamped with a warning when descriptors are short. Logging is non-blocking and drops lines under a stalled sink; repeated security-event log lines are summarised. On SIGTERM/SIGINT Shield saves risk and quota state first, stops accepting connections, drains all listeners concurrently within `listen.shutdown_grace_s` (default 25), and stops the notifier and history store with the reserved remainder; a second signal exits at once.

SIGHUP, `POST /admin/reload` and `shield reload` reload the configuration (`bin/shield/src/reload.rs`): the file and the files it names are read and checked like at startup, `shield_config::reload::plan` takes over the reloadable keys (an allowlist; every other key keeps its running value), a new snapshot is built, and only then is it swapped in together with the new certificates, block list settings (`AutoBlock::reconfigure`), notifier settings (`Notifier::reconfigure`) and admin tokens. In-flight requests finish with the old snapshot; security state is shared between the two. The block list, notifier and admin API are shared by all snapshots, so their new settings apply to everything they handle from the swap on. A SIGHUP during shutdown is ignored.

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
| `PromptInspector` | `Registry::with_prompt_inspector` | Request-side DLP: `scan(text)` returns `PromptMatch { span, kind, action, replacement, finding }`. Pure and thread-safe; the proxy applies the result |
| `RequestRecorder` | `Registry::with_recorder` | Receives one `AccessRecord` per finished API request; `stores_raw()` / `store_raw()` for raw evidence. Called from the response path: enqueue and return |
| `AdminAuditSink` | `AdminState::with_audit_sink` | Receives one `AdminAuditRecord` per admin API request (never a token) |
| `InspectCache` | `Registry::with_inspect_cache` | Shared cache of inbound inspection results (sized by `inbound.inspect_cache_mb`) |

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

## 2026-12 Round 5: Native APIs, Media and Hardening

| Area | Change |
|---|---|
| Ollama native API | `upstream.flavor: openai \| ollama \| auto`; `/api/chat`, `/api/generate`, `/api/embed`, `/api/embeddings` inspected through the `/v1` pipeline; `/api/tags`, `/api/ps` (filtered by the key's model allowlist), `/api/version`, `/api/show` (Modelfile fields removed); management routes never served; NDJSON streams share the DLP, tool guard and stream shaping |
| Responses API | `/v1/responses` with response ids bound to the creating principal, retrieved responses re-scanned, built-in tools stripped or rejected; state in `responses-state.json` (version 3, authenticated as a whole; see [INSTALL.md](INSTALL.md#responses-api-state-and-backups)) |
| Media | Images and audio accepted by default (`inbound.media`), magic-byte checked. Round 5 forwarded them uninspected; that was replaced by the media inspection round below |
| Memory | `inbound.max_buffered_request_mb` request-body budget next to the response budget |
| Detection | User self-override alerts instead of blocking unless combined with an attack target; special tokens are neutralized by default; badge host allowlist for markdown exfil; `redact_in_code: high_confidence` |
| Auth off | Anonymous traffic of an `auth.required: false` deployment uses the authenticated per-IP ceilings |
| Kernel drop | `nft -f -` on stdin, unsafe tokens refused, failure hints, `active_blocks.kernel_drop` (schema v3), real-nftables tests and the CI job `kernel-drop-linux` |
| Upstream | `gzip` / `deflate` bodies decoded and bounded |
| Dependencies | sha2 0.11, hmac 0.13, aes-gcm 0.11, rand 0.10, base64 0.23; `chrono` replaced by `time` |

Details: [05, section S](05-defense-techniques.md) and [INSTALL.md, "Upgrading from 0.1.0"](INSTALL.md#upgrading-from-010).

## 2026-12 Round 6: Media Inspection

Every non-text input is inspected inside Shield before it is forwarded; attacks are blocked, what cannot be inspected is refused, and the model receives only what was inspected. Details: [05, section T](05-defense-techniques.md); models and memory: [INSTALL.md, "Media inspection models"](INSTALL.md#media-inspection-models).

| Area | Status |
|---|---|
| Images (PNG, JPEG, GIF, WebP, BMP, TIFF) | Implemented: limits, metadata text, decode, area-averaging resize, JPEG q90 / PNG re-encode, OCR (Korean, English, Chinese, Japanese by default, other scripts opt-in; multi-pass for low-contrast, inverted, small and transparent text), hidden-text and container signals; every page of a multi-page TIFF is OCR'd |
| Audio (WAV, MP3, FLAC, Ogg Vorbis / FLAC, M4A / MP4 with AAC-LC or ALAC, ADTS AAC) | Implemented: limits, metadata text, 16 kHz mono normalisation with ultrasonic removal, Whisper small transcription (Korean + English decoding), audio that no transcript covers muted, untranscribed-speech and ultrasonic signals |
| Files (PDF, DOCX, XLSX, PPTX, ODT, ODS, ODP, RTF, HWP, HWPX, DOC, XLS, PPT including Word 6/95 and Excel 5/95, MSG, EML, text in UTF-8 / UTF-16 or a legacy encoding) | Implemented: limits, text extraction including hidden text, scanned pages and embedded images through OCR, WMF / EMF text records, e-mail attachments inspected recursively, hidden-text and structural signals (macros, scripts, JavaScript, external references, embedded objects, polyglots, XXE) |
| Service | Implemented: verdict cache, concurrency slots, queue wait, per-kind deadlines, fail-closed error codes, `shield models fetch \| verify`, Docker image with models, `shield doctor` and `--check` report |
| Policy | Remote image URLs and file ids / URLs always refused; no uninspected path (`allow_uninspected` is a configuration error) |

## 2026-12 Enterprise Round

What changed in the code for the enterprise release (operator view: [INSTALL.md](INSTALL.md#8-enterprise-deployment)).

| Area | Where | Notes |
|---|---|---|
| Admin roles | `shield-admin/src/rbac.rs` (`PERMISSIONS`), `shield-config` `AdminTokenConfig` | One table of `(method, route template, minimum role)`, exhaustive and deny by default; a unit test fails when a registered route has no entry. Expiry is checked per request. `AdminAuditSink` (core) gets one `AdminAuditRecord` per request |
| Admin audit trail | `shield-history` schema v4, `HistoryStore::log_admin_access_from` | `client_ip` is part of the hashed chain content only when a row has one, so rows of older releases keep their hashes |
| Access records | `shield-proxy/src/access.rs`, `shield-core/src/access.rs` | `AccessTable` holds one `Trace` per in-flight request; `Pending` (a guard) and the `Recorded` body wrapper write the `AccessRecord` exactly once: when the body ends, fails or is dropped, or when the handler future is dropped (499). `VerdictSink` is an `EventSink` that turns the request's events into its verdict. Nothing is traced without a `RequestRecorder` |
| Raw evidence | `handler.rs` `store_raw_evidence`, `HistorySink::store_raw` | Before the `inbound.blocked` / `inbound.alert` event of a detector, up to 1 MiB, encrypted; read by `GET /admin/events/{id}/raw` (admin) |
| Request-side DLP | `shield-proxy/src/prompt_dlp.rs` (step 9b), `shield-dlp/src/prompt.rs` | The engine (`PromptInspector`) only finds; the proxy decides what is judged (`roles`, `scope`), refuses or records, and rewrites the forwarded body (OpenAI, native Ollama and native Responses shapes). Never a strike |
| Client texts | `shield-config/src/messages.rs`, `ApiError`, `sse.rs` `block_now` | `messages.stream_notice` puts the notice into the chunk that ends a blocked stream |
| SIEM | `crates/shield-siem` | `start()` returns a handle with an `EventSink`, an `AdminAuditSink` and a `RequestRecorder`; one bounded queue and one sender task per target; publishing never does I/O. An optional component (`preflight::SIEM`) |
| Status | `shield-admin` `with_status_source`, `COMPONENTS_KEY` | Sources add keys to `/admin/status`; a non-empty `components` makes `ok` false and `shield_degraded` 1 |
| Inspection speed | `shield-detect` normalizer, `shield-core/src/inspect_cache.rs`, `pipeline.rs` | Normalizer hot paths rewritten with identical output (a frozen reference implementation and differential tests guard it); `InspectCache` keeps per-identity results of inspected segments, never of the joined-text jobs; hits are not charged to the detect budget |
| Second factor, single sign-on | `shield-admin/src/totp.rs`, `sso.rs`, `bin/shield/src/admin_sso.rs`, `totp_cmd.rs`, `shield-proxy/src/jwt.rs` (`verify_claims`) | The code check sits after the token's own `allowed_ips` and before the role; sessions are (token id, client address) for `admin.mfa.session_minutes`; the last accepted step per token defeats replays; an unusable secret file refuses the token. `AdminSso` is a trait in shield-admin, implemented in the binary with the proxy's JWT verifier |
| Web console | `shield-admin/src/console.rs`, `shield-admin/assets/console/` (`index.html`, `app.css`, `i18n.js`, `core.js`, `app.js`), `tests/console.rs`, `tests/js/` | Static files embedded with `include_bytes!`, served by `AdminState::with_console` on a listener `console::serve_check` accepts (loopback or TLS; otherwise `preflight::ADMIN_CONSOLE`). `console::browser_request_allowed` is the only exception to the browser guard and is never called with the console off. The scripts build the page with DOM calls only (no markup strings, no `eval`, no URL sinks: a test scans for them) and run under Node in CI when Node is present (`SHIELD_REQUIRE_NODE=1` makes that mandatory) |
| Cluster | `crates/shield-cluster`, `shield-block/src/replication.rs` | `AutoBlock` change hooks report strikes, auth failures, blocks, releases; remote changes are applied without re-notifying. Most recent version wins; releases leave tombstones (30 days). An optional component (`preflight::CLUSTER`) |
| Shared usage | `shield-cluster/src/usage.rs`, `shield-proxy/src/share.rs`, `ratelimit.rs`, `quota.rs`, `risk.rs`, `bin/shield/src/cluster_share.rs` | Rate limits are GCRA buckets of Shield's own (a peer's `n` requests with virtual arrival time `v` move a bucket to `max(TAT + n * cell, v)`); settled quota charges per bucket and UTC day (one entry counts at most the receiver's largest budget times the instances, never more than 2^40 tokens; the excess is refused and peers never raise a counter beyond that cap); risk contributions with content fingerprints. Recorded on the request path into bounded maps, handed to the cluster every `cluster.share.interval_ms`; the binary converts between the two crates' types |
| More PII kinds | `shield-dlp/src/address.rs`, `names.rs` | Hand-written matchers (district lists, labels, family names, stop lists); `Kind::FIXED_FORMAT` is what one-word settings mean by "all personal data" |
| Access-record chain | `shield-history/src/chain.rs` (`REQUEST_LOG_CHAIN`, `RequestLogContent`), `writer.rs` (`run_request_log_writer`), `store.rs` | The batch writer hashes each record (`aux_chain_hash` over every stored column) and commits rows and head in one transaction; `seq` and `hash` columns, no `prev_hash`; retention cuts a prefix in chain order and signs an anchor; rows from before schema v5 are sealed by count and newest timestamp (`request_log_legacy`), so a later unchained row is a finding |
| Per-key networks | `shield-proxy/src/auth.rs` (`KeyEntry::allows_client`, `AuthOutcome::KeyIpNotAllowed`, `Authenticator::authenticate_from` / `policy_key`), `handler.rs` step 5 | Checked after the secret, `enabled` and `expires_at`; the refusal takes the wrong-key path (same answer and accounting) with its own rule id and event gate (`RULE_KEY_IP_NOT_ALLOWED`) |
| Admin sessions | `shield-admin/src/lib.rs` (`MfaTable`, `POST /admin/session/end`, `previous_access`), `assets/console/core.js` (idle clock), `bin/shield/src/admin_ops.rs` (`shield signout`) | Sessions are (token id, client address); `single_session` ends the others when a code is accepted; previous access is an in-memory map of at most 4096 ids. The console measures idleness with timestamps, not timer ticks |
| Single sign-on policy | `bin/shield/src/admin_sso.rs` (`Policy`, `JwtAdminSso::set_policy`), `reload.rs` | `admin.jwt.revoked` and `max_age_s` are checked after the signature and before the role mapping; a reload swaps the policy without rebuilding the verifier |
| Compliance | `bin/shield/src/compliance.rs`, `init.rs`, `hardening.rs` | 32 checks with English and Korean texts; `--profile enterprise`; core dumps disabled at start (`SHIELD_ALLOW_CORE_DUMPS=1` to keep them) |
| Packaging | `deploy/packaging`, `deploy/offline`, `scripts/` | nfpm rpm / deb, offline bundle and installer, `THIRD-PARTY-LICENSES.md` generator with a CI check |

## 2026-12 Audit Round

Every crate was reviewed by its own reviewer and each fix was first shown by a test (what is enforced: [05, section W](05-defense-techniques.md); what operators notice: [INSTALL.md](INSTALL.md#audit-round-2026-12)). Where the new pieces live:

| Area | Where | Notes |
|---|---|---|
| One-command installation | `bin/shield/src/provision.rs` (`shield setup`) | Steps behind a `Host` trait (run a command, look up an account, change an owner on a handle, probe a port, wait for health), faked in unit tests; the real sequence is exercised in systemd containers by `deploy/packaging/install-test/setup-flow.sh`. Reuses `init.rs`, `models.rs`, `doctor.rs`, `compliance.rs` |
| Files in directories of another account | `bin/shield/src/fsafe.rs` | Paths are opened component by component (`openat`); a link is followed only in a directory owned by root or the caller and writable by nobody else, or on a read-only mount; type, size and link count are checked on the handle; writes go through a temporary file created in the same directory (0600 before the first byte, fsync, `renameat`). Used by every command root runs on the service account's files |
| Service supervision | `bin/shield/src/service.rs`, `deploy/systemd/shield.service` | The systemd notification protocol without a dependency: `READY=1` with a status line once every listener is bound, `RELOADING=1` / `READY=1` around a reload, `STOPPING=1`, and `WATCHDOG=1` from a thread outside the runtime while a heartbeat task is fresh. A start the configuration refuses exits 78 (`RestartPreventExitStatus=78`). The unit text has one source (`include_str!` in the binary, `sed` of `ExecStart` in the packaging scripts; CI checks it) |
| Background tasks | `shield-siem/src/sender.rs`, `shield-block/src/kernel.rs`, `shield-cluster/src/supervise.rs`, `shield_history::supervise` | Senders, the kernel-drop worker and the cluster's listener, senders and comparisons are restarted after a panic (back-off 1 s to 60 s) and counted (`restarts` in `/admin/status` and the Prometheus output) |
| Configuration checks | `shield-config/src/validate.rs`, `nesting.rs`, `secret.rs`, `interpolate.rs` | Values that load but switch a protection off are errors or warnings; errors name the key and never repeat a secret; YAML depth and merge keys are checked before parsing. `shield --check` builds the detectors, the policy and the guard client (`bin/shield/src/preflight.rs`) |
| Request bounds | `shield-proxy/src/strict_json.rs` (`parse_metered`), `media.rs` (`BodyBudget::admit` / `charge`), `request.rs` | JSON values and input items are counted, the parsed tree is charged to the request-body budget, and a declared length reserves nothing |
| Tool calls | `shield-proxy/src/toolguard.rs` (`builtin_call`, `check_builtin`, lenient readings), `config_write.rs` (`unscanned`), `responses_store.rs` (`ToolContext`) | Built-in tool items of the Responses API are judged like function calls; the tool guard's context is kept per binding for continuations; what the config-write guard cannot judge in full fails closed |
| Tool history, faster | `shield-proxy/src/config_write.rs`, `src/toolguard_reference/` | The per-request rebuild of an agent conversation's tool history is seven to eight times cheaper. `toolguard_reference/` is a frozen, test-only copy of the previous implementation; `differential.rs` compares both on generated agent conversations (like the normaliser's reference) |
| Verification under retention | `shield-history/src/chain.rs` | A walk that meets a gap reads the signed retention anchor again; no lock or transaction is held across pages. A database of a newer schema version is refused in `db.rs` |
| Media | `shield-media/src/document/mutation_tests.rs`, `pdf/` | A deterministic mutation harness over every format (a short run in the suite, a long one behind `#[ignore]`); per-page caps and deadline checks by processed data in the PDF interpreter |
| Release | `.github/workflows/release.yml`, `scripts/release-assets.sh` | Static builds for both architectures are required jobs; the release builds the packages and the offline bundles, signs one checksum list over every asset, and the dry run covers everything but publishing |
| Workspace | root `Cargo.toml`, `scripts/check-layering.py` | Dependency versions in one table, `unsafe` forbidden by a workspace lint, the layering table checked in CI |

## 2026-12 Residual-Risk Round

The residual risks the earlier rounds had documented, taken up one by one (what is enforced and what remains: [05, section X](05-defense-techniques.md); what operators notice: [INSTALL.md](INSTALL.md#residual-risk-round-2026-12)). Where the new pieces live:

| Area | Where | Notes |
|---|---|---|
| Configuration check on upgrade | `bin/shield/src/svccheck.rs` | Unit files, drop-ins and environment files are read the way systemd reads them; the check runs this binary as the unit's `User=` through `runuser` with a clean environment (values only in the child's environment, never on a command line). Used by the package scripts, the offline installer, `install.sh` and `shield setup`; exercised in containers by `deploy/packaging/install-test/config-check.sh` |
| Decoded readings | `shield-dlp/src/decoded.rs`, `tables.rs` | Candidate runs are sampled (32 characters per alignment) before they are decoded; the secret and PII finders run their definite rules over the decoded text. `Scanner::released` lets a scanner follow the released text of a stream (the table state) |
| Derived Korean forms | `shield-detect/src/transcribed.rs` | The rules' Korean patterns rewritten per syllable into initial consonants and Revised Romanization; compiled at load (`RulesDetector::warm_up`) |
| Audio coverage | `shield-media/src/audio.rs` (`schedule`, `covers`, `kept_ranges`) | The window schedule and the muting decision are separate from the speech model, so tests drive them with a stand-in recogniser |
| History index, scan budget | `shield-proxy/src/config_write.rs` (`PriorFiles`, `SuffixIndex`, `ScanBudget`) | A tree of path segments read from the last one answers "the most recent file whose path ends like this one" in the length of the path; the budget of scanned script bytes of a response is held by its `ToolPolicy` |
| Cross-item DLP | `shield-proxy/src/responses_out.rs` (`View::gate_seams`), `responses_sse.rs` (`Seams`) | A window across an item boundary is compared with its two sides inspected alone, so only what the join adds counts |
| Clients without an address of their own | `shield-core` (`Source::client_unknown`), `shield-proxy/src/client_ip.rs` (`is_anonymous_unresolved`) | One marker entry in `forwarded_chain`; the predicate gates the caches, the first-seen pins and the owner of stored responses |

## Tests

`cargo test --workspace`. `crates/shield-proxy/tests/` starts a mock upstream (axum) and Shield on 127.0.0.1:0 and verifies pass-through (normal and streaming), authentication failure, rate limit, path blocking, body size, forbidden parameters, detector blocking, mid-stream blocking, response masking, shadow mode, and fail-closed/open. The test detector, inspector, and sink implementations (`tests/common/mod.rs`) also serve as usage examples of the extension points.

## Not Yet Done

- PostgreSQL history driver (`history.driver: postgres` is accepted but only SQLite is implemented)
- Shared state beyond the block list (rate-limit counters, quotas, risk scores, history); see [INSTALL.md](INSTALL.md#high-availability-and-sizing)
- Administrator sign-on beyond bearer tokens, TOTP and identity-provider JWTs (no SAML, LDAP, FIDO2, login page)
- Installation tested on real RHEL / Ubuntu hosts (it is tested in systemd containers on arm64: both install paths, upgrades, the offline bundle), on x86_64, with SELinux enforcing, across a reboot and on RHEL 8's systemd 239
- One shared implementation of private, atomic file writes: the binary has it (`fsafe.rs`), while the history store, the proxy's state files, the admin API's secret files and the model registry still carry their own
- Reloading every setting: only the reloadable keys apply without a restart, see [INSTALL.md](INSTALL.md#reloading-the-configuration)
- Accurate token counting (input tokens are estimated from character count; quotas are corrected using the upstream `usage`)
- Media inspection gaps: video (frame-sampled OCR, audio track; D121), Opus, Speex and other audio codecs, HEIC / AVIF / ICO images (no acceptable pure-Rust decoder), encrypted / DRM HWP and encrypted documents, HWP 3, Word 2, Excel 4 and older, PowerPoint 95, Visio, pictures inside Word 6/95 files, WMF device-dependent bitmaps / PICT / SVM pictures, Vietnamese tone marks and OCR of scripts that have no model (the opt-in scripts of `inbound.media.inspect.languages` cover Latin, Cyrillic, Arabic, Devanagari, Thai, Greek, Tamil and Telugu), defenses against adversarial image and audio perturbation (only weakened by re-encoding and normalisation)

The egress forward proxy, nftables integration (`auto_block.kernel_drop`), mTLS and JWT listed here earlier are implemented. For the partially implemented and missing items identified in the 2026-12 review, and the actions taken, see the "Implementation review" section of [05. Defense Techniques](05-defense-techniques.md).
