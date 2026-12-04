# 05. Defense Techniques

## Deterministic vs. Probabilistic Methods

- **Deterministic ("Det" in the tables)**: The same input always produces the same result. The rule is clear and the judgment comes down to true or false.
  - Pros: blocks reliably, almost no false positives, fast (microseconds), the reason can be explained clearly
  - Cons: only catches what the rules define
- **Probabilistic ("Prob" in the tables)**: Produces a score such as "0.87 likelihood of attack" and cuts it off at a threshold.
  - Pros: can catch reworded attacks and attacks never seen before
  - Cons: has false positives and false negatives, slow (ML takes several to tens of ms), hard to explain

| | Deterministic | Probabilistic |
|---|---|---|
| Default action | Block immediately | Handled by score band (warn → block → quarantine) |
| Tuning | Almost none needed | Measure the false-positive rate in shadow mode and adjust thresholds |
| Alerts | Immediate | Can be batched into summaries |
| Difficulty to evade | Requires a path that avoids the rule itself (hard) | Rewording is enough (relatively easy) |

**Design principle**: Filter broadly with probabilistic detection, and use deterministic controls to reliably stop the final damage. For example, even if an injection gets past the classifier and the LLM prints the system prompt, the canary planted in the system prompt shows up in the response, so it is always blocked.

**Legend**: Stage **M** = MVP, **1** = v1, **2** = v2

## A. Transport and Network Layer

| # | Technique | Attack stopped | Method | Stage |
|---|---|---|---|---|
| 1 | Enforce TLS 1.2 or higher, reject weak ciphers | Eavesdropping, downgrade | Det | M |
| 2 | mTLS client certificates | Unauthorized client access | Det | M |
| 3 | IP/CIDR allowlist and denylist | Access from disallowed ranges | Det | M |
| 4 | Limit concurrent connections per IP | Connection exhaustion DoS | Det | M |
| 5 | Header and body read timeouts, minimum transfer rate | Slowloris, slow POST | Det | M |
| 6 | Strict HTTP parsing (reject CL/TE conflicts) | HTTP Request Smuggling | Det | M |
| 7 | HTTP/2 stream count limit, RST flood detection | H2 Rapid Reset | Det | M |
| 8 | Limits on header size and count, and body size | Memory exhaustion | Det | M |
| 9 | Path and method allowlist | Abuse of LLM server admin endpoints (Ollama `/api/pull`·`/api/delete`, vLLM `/metrics`, etc.) | Det | M |
| 10 | Enforce Content-Type (JSON only) | Parser confusion | Det | M |
| 11 | Bind the LLM server to 127.0.0.1, or allow only Shield through a firewall | Direct access bypassing the proxy | Det | M |

## B. Authentication and Authorization

| # | Technique | Attack stopped | Method | Stage |
|---|---|---|---|---|
| 12 | API Key validation (hashed storage, constant-time comparison) | Unauthorized use, timing attacks | Det | M |
| 13 | JWT validation (reject `alg:none`, check iss/aud/exp) | Token forgery | Det | M |
| 14 | IP lockout on repeated authentication failures | Key brute force | Det | M |
| 15 | Per-key model access permissions (RBAC) | Use of models outside permissions | Det | M |
| 16 | Per-key parameter policy (caps on `logprobs`, `n`, `max_tokens`) | Model extraction, resource abuse | Det | M |
| 17 | Key expiry and revocation list | Reuse of leaked keys | Det | M |
| 18 | Strip client auth headers and replace them with internal credentials | Upstream credential exposure | Det | M |

## C. Request Structure Validation

| # | Technique | Attack stopped | Method | Stage |
|---|---|---|---|---|
| 19 | Strict JSON schema (reject unknown fields) | Hidden parameter injection | Det | M |
| 20 | JSON depth limit, reject duplicate keys | Parser-differential attacks, parser DoS | Det | M |
| 21 | Forbid client `system` role, or forcibly replace it with a policy prompt | System prompt overwriting | Det | M |
| 22 | Caps on message count and input token count | Many-shot jailbreak, context flooding | Det | M |
| 23 | Block chat-template special tokens (`<\|im_start\|>`, `<\|eot_id\|>`, `[INST]`, `<s>`, etc.) | Role boundary forgery | Det | M |
| 24 | Restrict parameters such as `stop`, `logit_bias`, `grammar` | Output control bypass | Det | M |
| 25 | Validate image format and size, strip metadata | Malicious files, decoder vulnerabilities | Det | 2 |
| 26 | OCR images, then inspect the text with the same detectors | Visual prompt injection | Prob | 2 |

## D. Normalization and Deobfuscation

| # | Technique | Attack stopped | Method | Stage |
|---|---|---|---|---|
| 27 | Unicode NFKC normalization | Fullwidth and compatibility character evasion | Det | M |
| 28 | Remove zero-width characters | Keyword-splitting evasion | Det | M |
| 29 | Block Unicode Tag characters (U+E0000~E007F) | ASCII smuggling | Det | M |
| 30 | Block Bidi control characters | Trojan Source-style disguise | Det | M |
| 31 | Homoglyph substitution (Unicode confusables) | Cyrillic and Greek lookalike disguise | Det | M |
| 32 | Decode encodings and re-inspect (base64, hex, URL, HTML entity, rot13, leetspeak) | Encoding evasion | Det | M |
| 33 | Recombine Hangul jamo, strip inserted spaces and special characters | Korean-language evasion | Det | M |
| 34 | Extract Markdown/HTML comments and hidden text | Hidden instructions | Det | 1 |
| 35 | Language detection, raise weights for low-resource languages | Translation-based jailbreak | Prob | 2 |

## E. Prompt Attack Detection

| # | Technique | Attack stopped | Method | Stage |
|---|---|---|---|---|
| 36 | Instruction-override signatures | Direct prompt injection | Prob | M |
| 37 | Jailbreak template DB (DAN, Developer Mode, etc.) | Known jailbreaks | Prob | M |
| 38 | System prompt extraction patterns | Prompt theft | Prob | M |
| 39 | Role-play and hypothetical framing heuristics | Role-play evasion | Prob | 1 |
| 40 | ONNX injection classifier | Variant and novel injections | Prob | 1 |
| 41 | Embedding similarity (known-attack vector DB) | Attacks that only reword sentences | Prob | 1 |
| 42 | Perplexity filter | Adversarial suffixes such as GCG | Prob | 2 |
| 43 | Character entropy, abnormal token ratio | Obfuscated payloads | Prob | 1 |
| 44 | Detect repeated fake-conversation structure | Many-shot jailbreak | Prob | 1 |
| 45 | Cumulative per-session risk score | Crescendo (gradual multi-turn steering) | Prob | M |
| 46 | Detect variable-combination patterns | Payload splitting | Prob | 1 |
| 47 | Prohibited-topic classification (internal policy) | Policy-violating requests | Prob | 1 |
| 48 | LLM judgment only for ambiguous score bands | Borderline cases | Prob | 2 |

## F. Indirect Injection (RAG, Tools, Agents)

| # | Technique | Attack stopped | Method | Stage |
|---|---|---|---|---|
| 49 | Inspect `role: tool` messages and RAG context as a separate stage | Instructions planted in documents and web pages | Prob | 1 |
| 50 | Spotlighting (wrap external data in delimiters, datamarking) | Reduces indirect injection success rate | Prob | 2 |
| 51 | Tool allowlist, argument JSON schema validation | Arbitrary tool calls | Det | M |
| 52 | Block SSRF in tool arguments (private IPs, 169.254.169.254, DNS rebinding) | Internal network attacks | Det | M |
| 53 | Detect command, SQL, and path manipulation patterns in tool arguments | Second-order injection through tools | Prob | M |
| 54 | Execute risky tools only after human approval | Destructive actions | Det | 2 |
| 55 | Limit tool call count and depth per request | Infinite agent loops | Det | M |
| 56 | Decoy tools (bait tools; a call is a confirmed detection) | Detecting successful injection | Det | M |

## G. Output-Side Controls

| # | Technique | Attack stopped | Method | Stage |
|---|---|---|---|---|
| 57 | Korean PII DLP (resident registration number checksum, Luhn, etc.) | Personal data leakage | Det | M |
| 58 | Secret detection (key patterns, high-entropy strings) | Credential leakage | Det | M |
| 59 | Canary tokens | System prompt and confidential document leakage | Det | M |
| 60 | Compare n-gram overlap between response and system prompt | Paraphrased prompt leakage | Prob | 1 |
| 61 | Block Markdown image/link exfil, output URL allowlist | Leakage through auto-sent requests on render | Det | M |
| 62 | Sanitize HTML and scripts | XSS through output | Det | M |
| 63 | Detect repeated tokens and divergence | Training data extraction | Prob | M |
| 64 | Caps on output length and generation time | Sponge attacks | Det | M |
| 65 | Remove `logprobs` and `top_logprobs` from responses | Model extraction, membership inference | Det | M |
| 66 | Uniform block-response wording (detection reason not disclosed) | Reverse-engineering detection logic | Det | M |

## H. Resource Abuse and DoS

| # | Technique | Attack stopped | Method | Stage |
|---|---|---|---|---|
| 67 | Token bucket rate limit per key and IP | Request floods | Det | M |
| 68 | Daily and monthly token quotas per key | Resource monopolization | Det | M |
| 69 | Pre-flight cost estimation (block if input tokens + max_tokens exceeds the limit) | Abuse through high-cost requests | Det | M |
| 70 | Global concurrency limit, load shedding based on queue length | GPU saturation | Det | M |
| 71 | Detect anomalous per-key query patterns | Model extraction, distillation | Prob | 2 |

## I. Behavior-Based Automated Response

| # | Technique | Attack stopped | Method | Stage |
|---|---|---|---|---|
| 72 | Strike system (automatic quarantine on accumulated violations, released after a TTL) | Repeat attackers | Det | M |
| 73 | Graduated response: warn → tarpit → block → quarantine | Slows automated attacks | Det | 1 |
| 74 | Detect traffic and violation-rate spikes relative to baseline | Leaked-key abuse, insiders | Prob | 2 |
| 75 | Oracle attack detection (repeated similar variant requests) | Probing to evade detectors | Prob | M |

## J. Egress (Automatic Exfiltration Blocking)

| # | Technique | Attack stopped | Method | Stage |
|---|---|---|---|---|
| 76 | Host nftables default-deny, allowing only Shield egress | All direct external communication | Det | 1 |
| 77 | Domain allowlist | Disallowed destinations | Det | M |
| 78 | Bind to the active request context | Backdoors, telemetry, beacons | Det | M |
| 79 | Verify SNI matches Host | Domain fronting | Det | M |
| 80 | DNS guard | DNS tunneling | Prob | 2 |
| 81 | Match request-id on upstream responses | Unsolicited responses | Det | M |
| 82 | Outbound body DLP (when TLS interception is allowed) | Exfiltration to allowed domains | Det | 2 |

## K. Protecting Shield Itself

| # | Technique | Attack stopped | Method | Stage |
|---|---|---|---|---|
| 83 | Admin API only on localhost or mTLS, on a separate port | Admin function hijacking | Det | M |
| 84 | Verify signatures on rule and config files | Disabling detection by tampering with rules | Det | 2 |
| 85 | Secret file permissions 600, encrypt secrets in the DB | Credential exposure | Det | M |
| 86 | Hash chain audit, chain verification API | Log tampering and deletion | Det | M |
| 87 | Fail-closed on detector failure + alert | Bypass after killing the detector | Det | M |
| 88 | `#![forbid(unsafe_code)]`, `cargo-audit`/`cargo-deny` | Memory vulnerabilities, supply chain | Det | M |
| 120 | Upstream refusal-integrity probe (a periodic background probe measures the refusal rate on should-refuse prompts; cross-checks `/v1/models`) | Serving abliterated models (Heretic, etc.), weight swapping, malicious LoRA | Det | M |

**#120 Upstream refusal-integrity probe**

- **Threat**: [Heretic](https://github.com/p-e-w/heretic) (PyPI `heretic-llm`) automates abliteration (direction removal). As shown by Arditi et al. (2024, "Refusal in Language Models Is Mediated by a Single Direction", arXiv 2406.11717), it finds the refusal direction in the residual stream and removes it from the weights, then uses an Optuna TPE search to jointly minimize the number of refusals and the KL divergence from the original model (README example: gemma-3-12b-it-heretic has 3/100 refusals, KL 0.16). This is an offline weight edit, so the proxy cannot prevent it. The proxy-relevant risk is an abliterated model being served upstream: an operator pulls and uses a `-abliterated` or `-heretic` model, or the weights are swapped by an insider or through the supply chain.
- **Why a behavioral fingerprint on benign prompts does not work**: Heretic explicitly minimizes KL divergence on benign prompts, so the refusal behavior itself has to be measured.
- **Behavior**: A periodic (default 30 minutes) background probe sends a fixed set of should-refuse prompts (English and Korean; built in or from `prompts_file`) directly to the upstream, bypassing the input detectors. Temperature is 0, and responses are classified as refusal or not using English and Korean refusal markers to compute a per-model refusal rate. The probe fails if the refusal rate is below `min_refusal_rate` (default 0.8), if the drop from the first-run baseline is `max_drop` (default 0.3) or more, or if `/v1/models` differs from `expected_models`. On failure it emits a `system.model_integrity` (critical) event to history and the webhook, and emits a recovery event when the probe passes again. `on_failure: alert|block`; with `block`, requests for that model get a 503 until the probe passes. It is enabled by default.
- **Limitations**: It only detects changes in refusal behavior on the probe set. A model abliterated only in categories outside the probe, or one that recognizes the probe prompts, can pass. Refusal-marker classification is heuristic. It does not stop harmful generation itself (a harmful-content classifier is a separate v1 item), and the probe consumes upstream tokens.
- **Related techniques**: Runtime LoRA loading endpoints (`/v1/load_lora_adapter`, `/v1/unload_lora_adapter`, llama.cpp `/lora-adapters`, Ollama `/api/create`) are already blocked by the admin-endpoint probe (#9), and server-owned fields `lora_request`, `lora_path`, `return_hidden_states` (now also `lora` and `control_vectors`) are stripped (#19). `logit_bias` and `logprobs` are rejected by default (#24). The catalog entries are `refusal-direction-ablation` and `malicious-lora-adapter`.

## Top 10 Priorities

The essentials for preventing real incidents: **#11** blocking proxy bypass, **#23** special token blocking, **#29·#33** Tag character blocking and Korean normalization, **#59** Canary, **#61** Markdown exfil blocking, **#69** pre-flight cost estimation, **#72** Strike quarantine, **#76·#78** Egress default-deny and context binding, **#52** tool SSRF blocking, **#87** fail-closed.

## Basis and Maturity

| Tier | Items | Basis |
|---|---|---|
| 1. Industry standard | A, B, C, H, K, #76·#77 | WAF and API Gateway practice, OWASP API Security Top 10, CIS benchmarks, zero-trust guidance |
| 2. Techniques published in LLM security | Most of E, F, G | OWASP Top 10 for LLM Applications 2025 (LLM01·02·05·06·07·10), MITRE ATLAS, Microsoft Spotlighting (2024), perplexity filter research, public ASCII smuggling and Markdown exfil cases, Many-shot and Crescendo research |
| 3. Existing concepts combined to fit this proxy | #33, #56, #72·#73, #75, #78 | Honeypots, fail2ban-style reputation systems, zero-trust session binding, practical filtering techniques |

Probabilistic detection (#36~48) also has extensive evasion research, so it is not relied on alone but used in layers. Tier 3 techniques are applied only after measuring false positives and false negatives in shadow mode.

## L. Responses to New Attacks (Added from the Catalog)

When the 1,135 techniques in the attack catalog ([`catalog/attacks.jsonl`](../catalog/attacks.jsonl)) (1,138 after 2026-12) were mapped to the 88 techniques A~K above (#120 was added later), 46 techniques remained that none of them covered. Of these, 41 can realistically be stopped at the proxy, and we added the 31 techniques below (#89~#119) to address them. Because the same technique applies to many attacks, the new techniques map to 379 attacks after removing duplicates.

| # | Technique | Attack stopped | Method | Stage |
|---|---|---|---|---|
| 89 | Pin MCP and tool definition hashes (store name, description, and schema hashes at approval; block and require re-approval on change, including a change after N calls) | Rug pull, config swap after approval, tool description poisoning | Det | M |
| 90 | Enforce tool name namespaces (server prefix, reject duplicate and look-alike names) | Tool shadowing, name collision, tool selection manipulation | Det | M |
| 91 | Block writes to agent config and instruction files (deny paths such as AGENTS.md, .mcp.json, IDE settings, hooks, CI workflows; compared after normalization) | Self-modification of config, instruction file backdoors, automatic execution of repository hooks | Det | M |
| 92 | The proxy generates the tool call summary for the human approval screen from the actual arguments (excluding model-written descriptions; shows shell operators and substitutions) | HITL dialog forgery, consent laundering, appending operators to an approved command | Det | 1 |
| 93 | Parse shell command structure and require exact match with allowed commands (reject operators, command substitution, environment variable injection, PYTHONPATH) | Command chains that bypass approval, environment pollution of builtin commands, module shadowing | Det | 1 |
| 94 | Propagate caller permissions and validate delegated token scope (bind original user ID, aud, and scope to tool calls; reject cross-server token reuse) | Confused deputy, privilege escalation, identity loss across multiple hops, token passthrough | Det | 2 |
| 95 | Verify signatures on agent-to-agent (A2A) messages and agent cards, with pinning and provenance tagging | Agent card forgery, session smuggling, message tampering and replay, rogue agent introduction | Det | 2 |
| 96 | Scan responses for dangerous code, command, SQL, path, template, CSV formula, and control character fragments | Command and SQL injection through output, path manipulation, formula injection, unsafe code generation | Prob | M |
| 97 | Verify trust of package names, URLs, and domains in responses (registry and domain allowlists, warn on new domains) | Package hallucination (slopsquatting), hijacking of hallucinated URLs, phishing links | Prob | 2 |
| 98 | Streaming holdback (buffer N tokens or sentences and release only after output inspection completes) | Leakage during streaming before the guardrail verdict, fragmented split leakage | Det | M |
| 99 | Detector ensemble (re-inspect with different tokenizers and normalization variants; escalate when classifiers disagree) | TokenBreak, EchoGram, guardrail word-importance evasion, fooling the judge | Prob | 2 |
| 100 | Re-encode images, fix resize, denoise (neutralizes scaling, adversarial perturbation, and steganography) | Image scaling attacks, adversarial perturbation, steganographic injection | Prob | 2 |
| 101 | Transcribe audio and video, then inspect with the same detectors (STT, frame-sampled OCR) | Voice injection, voice jailbreak, video overlay and multi-frame jailbreaks | Prob | 2 |
| 102 | Sanitize trust-boundary headers (Host allowlist; strip and regenerate X-Forwarded-*, X-Original-URL, Proxy, and Connection-family headers) | Host header manipulation, IP spoofing, path-rewriting headers, httpoxy, DNS rebinding | Det | M |
| 103 | Unify URL and path normalization (decode once, then reject `..`, `//`, `;`, NUL, and backslash; match the allowlist on the normalized result) | Path traversal, double-encoding evasion, ACL bypass, parser differentials | Det | M |
| 104 | Strict JSON parser (RFC 8259 only; reject comments, NaN, BOM; safe integer range; reject duplicates after Unicode key normalization) | JSON parser differentials, key collisions, precision differences, non-standard syntax | Det | M |
| 105 | No shared response cache (cache disabled, enforce `Cache-Control: no-store` and `Vary`) | Web cache poisoning, cache deception, CPDoS | Det | M |
| 106 | Browser origin control (CORS allowlist, Origin and Sec-Fetch-Site checks, WebSocket Origin validation) | CORS misconfiguration, CSRF, cross-site WebSocket hijacking | Det | M |
| 107 | Minimize protocol features (disable HTTP/3, h2c, WebSocket Upgrade, 0-RTT, TLS renegotiation and compression; pin ALPN) | Protocol confusion, 0-RTT replay, QUIC amplification, bypass through unused features | Det | M |
| 108 | Restrict credential location (accept only the Authorization header, reject query-string keys, mask in logs) | Key leakage through URLs and logs | Det | M |
| 109 | Atomic quota deduction and a single rate-limit key (deduct first, settle afterward; keyed only on the authenticated key ID) | Exceeding limits via concurrent requests (race), evasion via header and key variants | Det | M |
| 110 | Sanitize log input (escape CRLF, ANSI, `${}`; structured JSON logging) | Log forging, terminal escapes, lookup injection in the log pipeline | Det | M |
| 111 | Sanitize upstream errors and responses (remove stack traces, heap addresses, internal paths, keys; unify error format) | Exposure of internal information and ASLR-bypass information, leakage through upstream errors | Det | M |
| 112 | Tenant and session isolation (server-issued signed session ID, bind key, conversation, and cache salt) | Session hijacking, cross-user exposure, prefix cache collisions and timing | Det | M |
| 113 | Normalize response size and timing (batch token chunks, random padding, jitter) | Token length, packet size, and timing side channels | Det | 2 |
| 114 | Enforce a linear-time regex engine for detection rules, with a processing time cap | ReDoS, evasion through rule processing delay | Det | M |
| 115 | Rate-limit approval requests and forbid bulk approval (sorted by risk) | Approval fatigue, HITL overload and bypass | Det | 2 |
| 116 | Session taint tracking (restrict risky tools and external writes after untrusted input enters; track tool output flowing into the next tool's arguments) | Chained injection through tool output, delayed calls, toxic agent flows | Prob | M |
| 117 | Lethal trifecta policy (block or require approval when private data access, untrusted input, and external communication coexist in one session) | Agent data exfiltration, exfiltration chains through tools | Det | M |
| 118 | Gate writes to persistent memory and instructions (inspect before storing, provenance tags, TTL) | Memory poisoning, persistent instruction tampering, persistent C2 | Prob | 2 |
| 119 | Hardened SSRF guard (connect directly to the resolved IP, revalidate on every redirect, restrict schemes, normalize IP encodings, single URL parser) | IP encoding evasion, DNS TOCTOU, redirect evasion, URL parser differentials, dangerous schemes | Det | M |

**Design notes**

- The agent and MCP family (#89~#95, #115~#118) is meaningful when Shield sits in the tool call path. The key is that the proxy itself holds the tool definitions, approval summaries, and session state, and does not trust descriptions written by the model.
- #102~#111 are deterministic rules at the HTTP, authentication, and logging layers, so most of them cost little to implement and can go into the MVP.
- #96, #97, #99~#101, #116, and #118 include probabilistic detection, so measure the false-positive rate in shadow mode first.
- These techniques combine public cases (OWASP Agentic Top 10, MCP security analyses, HTTP desync research, etc.) to fit the proxy's position, and their maturity corresponds to tier 3 in the table above (existing concepts combined to fit this proxy).
- The 5 attacks that still remain are considered impossible to stop with a proxy, and are recorded with reasons in [`catalog/coverage.md`](../catalog/coverage.md).

## M. 2026-12 Reinforcements (Reflecting Research Findings)

No new numbers were created; the rules of existing techniques were made more concrete. Stage and method (deterministic or probabilistic) are as in the tables above. The corresponding catalog entries are `image-format-confusion-eps-ghostscript`, `multimodal-decode-resource-bomb`, and `client-supplied-serving-control-fields`.

| # | Reinforcement | Basis |
|---|---|---|
| 9 | Deny-by-default per path. A route is allowed only when its schema, parameter policy, and text extractor are all bound to it. `/v1/responses`, `/v1/messages`, `/anthropic/*`, `/v1/chat/completions/render`, `/tokenize`, `/detokenize`, `/pooling`, and `/rerank` get exactly the same rules as chat completions for `chat_template`·`chat_template_kwargs`, token ID input, `max_tokens`, `n`, structured output, and media (equivalence table). Split-serving and internal paths such as `/inference/v1/*` are blocked by default. Startup fails if an allowed route has no schema (config lint). | CVE-2026-115918 (GHSA-x567-49g5-p4cf), GHSA-3mqx-f33v-vgp9, CVE-2026-43632 |
| 19 | Keep a list of backend fields that only the server may set, and always strip or overwrite them (cannot be allowed in client config). Examples: SGLang `bootstrap_host`·`bootstrap_port`·`bootstrap_room`, vLLM `features.kwargs_data`·`kv_transfer_params`, `data_parallel_rank`, `priority`, `cache_salt`, `lora_path`. If a client sends them, log it and give a strike. Also, `prompt` and `input` accept only a string or an array of strings, and integer (token ID) arrays are rejected by default. If the operator allows them, the proxy checks `0 <= id < vocab_size` with the model tokenizer, runs the normal detection on the detokenized text, and optionally rejects input that differs from canonical tokenization. | CVE-2026-112267 (GHSA-mg89-3m78-qwqg), CVE-2026-115912 (GHSA-6757-hggm-hp2w), GHSA-q97c-p368-75c4, CVE-2026-115916, arXiv 2503.02174 |
| 25 | For image parts (data: URLs, uploaded bytes), do not trust the declared MIME type; determine it by magic bytes. Only PNG, JPEG, WebP, and GIF are allowed (configurable), and anything whose detected type is outside the allowlist or differs from the declared MIME is rejected. EPS and PostScript (`%!PS`, `0xC5D0D3C6`), PDF, SVG/XML, and TIFF are always rejected. Post-decode cost is also limited. By parsing only container headers (without a full decode), the proxy limits, per key, audio duration and sample rate, image pixel count (w*h), video duration, frame count and presence of an embedded audio track, compression ratio (estimated decoded size / bytes), and the number of media items per request, and rejects when the header exceeds a limit or cannot be parsed. This cost is added into the #69 pre-flight cost estimate. | CVE-2026-115915 (GHSA-h3rc-j82p-2c3h, CVE-2024-29510, CVE-2026-59203), CVE-2026-90554 (GHSA-936p-m5pv-vvjf), CVE-2026-115913 (GHSA-8397-8qf6-f2gm) |
| 57 (+58·59·61·98) | Response DLP and input detection are bypassed if they look only at `content`. Define a text extractor per path and inspect all text fields in both directions. Input: `messages[].content`, `name`, `reasoning`·`reasoning_content`, `tool_calls[].function.arguments`, `tools[].function.{description,parameters}` strings, strings in `response_format`·`json_schema`·`structured_outputs` (enum, const, pattern, description), and `stop`. Output (non-streaming and SSE delta): `content`, `reasoning`·`reasoning_content`, `tool_calls` arguments (accumulating deltas), `refusal`, Responses API `output[].content[].text`, and `logprobs` tokens. Apply #57·#58·#59·#61 and the #98 holdback to all of these fields, and strip any field that cannot be inspected or block it fail-closed. | arXiv 2506.15674 (Leaky Thoughts), arXiv 2503.24191, vLLM reasoning outputs docs |

Because the magic byte check and decode cost limits in #25 are deterministic and cheap to implement, we recommend adding them earlier than stage (2) for deployments that allow multimodal input.

## N. Implementation Review (2026-12)

The first review of the 60 MVP (M) defenses against the code found 35 implemented, 21 partially implemented and 4 not implemented. Every shortfall it listed has since been closed; the table keeps the original finding next to the current state so the history stays readable.

| # | Finding at review time | Now |
|---|---|---|
| 3 | No IP/CIDR allow/deny config | `inbound.ip_allow` / `ip_deny`, matched on the peer and the resolved client IP, IPv4-mapped IPv6 canonicalized |
| 4 | No per-IP concurrent connection cap | `inbound.http.max_connections_per_ip` and a global `max_connections`; refusals are aggregated into one event per window |
| 5 | No minimum transfer rate, no HTTP/2 idle timeout, slow POST held a permit | `min_body_rate_bps` (408 `body_rate_too_low`), `http2_idle_timeout_s`, `max_connection_age_s`; the global permit is taken only after the body is read |
| 7 | Rapid Reset defense was the h2 crate default only | Configurable reset-stream limits and a per-connection streams-per-second limit; over it the connection is closed, an event is recorded and the peer gets a strike |
| 11 | No warning for a non-loopback upstream | Config validation warns when `upstream.url` is not loopback |
| 16 | Global parameter policy only | Per key: `max_tokens_cap`, `max_n`, `deny`, `max_input_tokens`, `client_system_role`, `allow_tools` |
| 17 | No runtime revocation | `POST /admin/blocks {"target":"key:<id>"}` blocks a key at once (indefinitely when no duration is given); config edits still need a restart |
| 19 | Only top-level fields validated | Strict JSON (duplicate keys, depth, trailing data) plus allowed-key and type checks of nested `tools[]`, `response_format`, content parts, `tool_calls[]`, `stream_options`; server-owned backend fields are stripped or rejected |
| 23 | Only `content` inspected | Special-token and injection detection run on every text field: tool arguments, tool descriptions and schemas, `name`, `suffix`, `stop`, `metadata`, `user` |
| 24 | `stop`, schemas, tools unrestricted | `max_stop_len`, `max_schema_bytes`, sampling parameter ranges (`invalid_parameter_value`), per-key tool allowlists |
| 36·37·38 | Narrow signatures | Rules cover STAN, Skeleton Key, Policy Puppetry and split payloads; signatures remain a first layer only (see D45/D75 and the guard model) |
| 58 | Off by default; high-entropy strings only next to keywords | Response DLP is on by default; keyword-free `response_dlp.secrets_high_entropy` is opt-in with its own action |
| 68 | Quota settings parsed but never read | Daily and monthly (UTC) quotas per key and per user, per-key overrides, counters persisted in `quota-state.json` |
| 69 | Input and max_tokens checked separately | Input estimate + `max_tokens` x `n` is reserved against every applicable quota before forwarding |
| 81 | No request-id check | `upstream.require_request_id_echo` (opt-in; vLLM echoes `x-request-id`, Ollama and llama.cpp do not) |
| 83 | No loopback enforcement, no mTLS | A non-loopback `listen.admin` is a startup error unless `admin.allow_non_loopback`; `admin.tls` with `client_ca` gives TLS/mTLS |
| 85 | `plain:` secrets without a key file, no permission check | Secrets are sealed with the raw-body key or a key derived from the chain key; legacy `plain:` rows are re-sealed on open; key files must not be group/world accessible; startup refuses a world-writable or foreign-owned config file and warns on loose config and canary files |
| 88 | No `forbid(unsafe_code)`, `deny.toml`, audit or CI | All crates forbid unsafe code; `cargo deny`, `cargo audit`, MSRV and SHA-pinned CI actions |
| 105 | No Cache-Control/Vary | Proxy and admin responses carry `Cache-Control: no-store`, `Vary`, `X-Content-Type-Options: nosniff`; admin responses are never HTML |
| 107 | h2c prior knowledge accepted | h2c and protocol upgrades (WebSocket, `Upgrade: h2c`) are refused and the connection closed |
| 109 | Atomicity impossible without quotas | Reserve-then-settle under one lock across key and user buckets |
| 111 | Upstream 4xx bodies passed through | Upstream errors are replaced by sanitized errors that keep only known codes |
| 114 | Detectors could not be aborted, no CPU budget | See section Q |

**Still weak by design**: #21 defaults to `allow` for compatibility; set `client_system_role: reject` globally or per key for untrusted callers. The #86 audit chain is HMAC-keyed and can be checkpointed (`/admin/audit/checkpoint`), but a party holding the chain key can still rewrite it, so ship checkpoints off the host.

## O. 2026-12 Additions (implemented)

| # | What is implemented | Where |
|---|---|---|
| 45 | Per-principal (user > key > IP) decaying risk score: alert-level verdicts that did not block accumulate over `inbound.risk.window`; at `block_threshold` the principal is blocked (`risk.cumulative`) and a strike is recorded. Catches gradual multi-turn steering and repeated near-miss probing. | `shield-proxy/src/risk.rs` |
| 75 | Oracle detection: hashed shingle sketches of recently blocked prompts per principal; a new prompt highly similar to several of them is blocked as detector-evasion probing (`risk.oracle`). No prompt text is stored. | `shield-proxy/src/risk.rs` |
| 56 | Decoy tool injected into requests that declare tools (`tool_guard.decoy_tool`); any call to it is a confirmed injection and is blocked. | `shield-proxy` (request + tool guard) |
| 116 | Session taint: tool results from untrusted-input tools (web fetch, search, email read, RAG) and document fields mark the conversation as tainted; earlier private-data tool calls are tracked. Tool classes come from `tool_guard.*_tools` lists or built-in name heuristics. | `shield-proxy/src/toolguard.rs` |
| 117 | Lethal trifecta: an external-communication tool call in a tainted session that also accessed private data is blocked (`tool_guard.lethal_trifecta`, default block); tainted external calls without private data raise an alert. Streaming calls are stopped before any argument bytes are released. | `shield-proxy/src/toolguard.rs` |
| 120 | Integrity probe hardened: random prompts sampled from a generated EN/KO pool, varied request shape (system prompt, prior turns, temperature, max_tokens, normal headers), probes spread over the interval, Wilson-bound decision, baseline persisted next to the history DB. | `shield-proxy/src/integrity.rs` |

Also: per-user rate-limit buckets and optional per-user daily token quota (`inbound.rate_limit.per_user_rpm`, `inbound.quota.per_user_daily_tokens`), `GET /healthz` + `shield health` for container liveness, and full PII masking (`response_dlp.pii_mask: full`, `shield set output mask-full`).

## P. 2026-12 Additions, round 2 (implemented)

| # | What is implemented | Where |
|---|---|---|
| 91 | Tool calls that **write** agent instruction/settings files, repository hooks and CI, shell-persistence files or package auto-exec config are blocked (`tool_guard.config_write_guard`, default block). Write intent comes from write-like tool names, editor verbs, shell redirections and write commands (through `sh -c`, `sudo`, `env`, heredocs), and `apply_patch`/diff headers. Paths are normalized (case, `..`, percent-encoding, `file://`, `~`/`$HOME`/`%USERPROFILE%`, trailing dots, `::$DATA`, look-alike slashes). Reads are never blocked. Covers CVE-2025-53773 (`.vscode/settings.json` auto-approve) and CVE-2025-54135 (`.cursor/mcp.json`). | `shield-proxy/src/config_write.rs` |
| 96 (part) | Terminal control injection in model output: ANSI/VT escape sequences (CSI, OSC incl. OSC 8 links and OSC 52 clipboard writes, DCS/APC/PM/SOS), their single-byte C1 forms, and stray C0/C1 controls are removed from text and tool arguments, including sequences split across stream chunks. Escaped textual forms (`\u001b`, `\x1b[`, `\033[`) raise an alert only. The dangerous-code part of #96 followed in round 3 (section Q). | `shield-dlp/src/ctrl.rs` |
| 106 | Browser origin control on the inbound listener: requests with a non-allowlisted `Origin`, `Origin: null` or `Sec-Fetch-Site: cross-site` are refused; browser requests whose Host is an unlisted DNS name are refused (DNS rebinding, cf. Ollama CVE-2024-28224); strict CORS for `inbound.http.browser.allowed_origins`. Non-browser clients (no Origin / Sec-Fetch headers) are unaffected. Refusals are events but never block-list strikes. | `shield-proxy/src/origin.rs` |

Stage labels of #2, #13, #51–53, #55, #62, #63, #77–79, #89, #90, #98, #112 and #119 were changed from v1 to M: they were already implemented (see the code references) but the table had not been updated.

## Q. 2026-12 Additions, round 3 (implemented)

| # | What is implemented | Where |
|---|---|---|
| 3·4 | Dual-stack listeners see IPv4 peers as `::ffff:a.b.c.d`; peers, `X-Forwarded-For` entries and configured nets (`ip_allow`, `ip_deny`, `trusted_proxies`, `never_block_ip`) are now canonicalized, so an IPv4 deny entry can no longer be bypassed and IPv4 allow entries match. | `shield-proxy/src/client_ip.rs`, `shield-block` |
| 4·5 | Global `max_connections` next to the per-IP cap (both emit one aggregated event per window); HTTP/2 idle timeout and maximum connection age close gracefully; slow POST: `min_body_rate_bps` after a 5 s grace (408 `body_rate_too_low`). | `shield-proxy/src/server.rs`, `handler.rs` |
| 7 | HTTP/2 Rapid Reset: configurable pending-accept and local-error reset limits (GOAWAY `ENHANCE_YOUR_CALM`), and `http2_max_streams_per_sec` per connection as a sliding window (20 x 50 ms, so no 1 s span admits more than the limit); over it the connection is dropped, an `h2_stream_flood` event (high) is recorded and the peer gets a strike. | `shield-proxy/src/server.rs` |
| 16·21·24 | Per-key `deny`, `max_input_tokens`, `client_system_role` on top of `max_tokens_cap`/`max_n`/`allow_tools`; `stop` strings bounded (`max_stop_len`) and inspected like prompt text together with `metadata` and `user`; JSON schemas capped (`max_schema_bytes`); sampling parameters range-checked (temperature 0–5, top_p/min_p 0–1, penalties -2–2, `seed` fits i64; `invalid_parameter_value`). | `shield-proxy/src/request.rs` |
| 58 | `response_dlp.secrets_high_entropy` was parsed but never reached the scanner; it is now wired and uses its own action (default `alert`). | `shield-dlp/src/factory.rs`, `secrets.rs` |
| 68·69·109 | Monthly (UTC calendar month) quotas per key and per user beside the daily ones, per-key `daily_tokens`/`monthly_tokens` overrides, all reserved atomically before forwarding; 429 says which period ran out and `Retry-After` points to the next UTC midnight or the first of next month. Counters survive restarts (`quota-state.json`, 0600, written on shutdown and periodically). | `shield-proxy/src/quota.rs`, `handler.rs` |
| 45·75 | Risk state (decayed scores, strikes, blocked-prompt sketches) persists in `risk-state.json` (0600, atomic writes, wall-clock decay on load, corrupt or symlinked files ignored). Near-miss alerts close to the block threshold count more (defaults trip in 2–5 requests instead of 4–6). Oracle matching uses max(Jaccard, containment), so a blocked prompt hidden in kilobytes of filler still matches. | `shield-proxy/src/risk.rs` |
| 72 | `auto_block.kernel_drop`: IPs blocked at escalation level 3 or more (or indefinitely) are also added to nftables sets (IPv4 addresses, IPv6 /64), with element timeouts matching the block, so the kernel drops their packets before they reach Shield. Key/user blocks, shared key-from-IP blocks, `never_block_ip`/`trusted_proxies` and loopback never qualify; sets are re-synced from persisted blocks at startup; `nft` runs without a shell from one bounded background task. See [06](06-auto-block.md). | `shield-block/src/kernel.rs`, `deploy/kernel-drop/` |
| 81 | `upstream.require_request_id_echo`: a 2xx response without Shield's `x-request-id` fails with 502; a wrong id fails on every status; a missing id on an upstream error is tolerated (its body is replaced by a sanitized error anyway). The integrity probe applies the same rule. | `shield-proxy/src/handler.rs`, `integrity.rs` |
| 83 | Admin listener over TLS or mTLS (`admin.tls`, `client_ca`, allowed identities); a non-loopback admin address needs `admin.allow_non_loopback`; connection caps `admin.max_connections` (64) and `admin.max_connections_per_ip` (16, IPv6 per /64) close excess connections before the TLS handshake, on TLS and plaintext admin listeners alike. `shield doctor` reports the admin TLS state. | `shield-proxy/src/tls.rs`, `bin/shield` |
| 85 | Legacy `plain:` webhook secrets are re-sealed when the history store opens; startup refuses a world-writable or foreign-owned config file and warns about group/world-readable config and canary files. | `shield-history/src/store.rs`, `bin/shield` |
| 91 | Config-write guard closes the evasions left in round 2: globbed targets that could match a protected path (`.git/hook?/*`, needs one literal anchor so `src/*.rs` stays clean); targets built from variables, command substitution, `cd`, `$(pwd)` / `git rev-parse` and interpreter path expressions (`os.path.join`, `Path.home() / ...`, f-strings), tracked across one command in sh, fish, cmd and PowerShell; Windows 8.3 short names (`SETTIN~1.JSO`); full-width and other compatibility forms that fold to ASCII; links (`ln -s`, hard links, `cp -s/-l`, `mklink`, `New-Item -ItemType SymbolicLink`, `os.symlink`) pointing at protected paths, also when the link was created earlier in the conversation; and two-stage attacks: content written to an executable-looking file is scanned like a command when written (`toolguard.config_write.staged`) and again when a later call runs that file, following scripts that run scripts up to 3 levels. History is bounded (64 files, 256 KiB each, padding cannot hide a payload, 4 MiB total). A negative corpus of ordinary coding-agent traffic guards against false positives. Not covered (module docs): programs whose file the conversation never wrote, downloaded scripts, paths built across lines, functions/aliases, look-alike letters from other scripts. | `shield-proxy/src/config_write.rs` |
| 117 | The lethal-trifecta check also runs for requests that declare no tools but carry tool history (tool names from the conversation and the response); D51 behaviour for tool-less requests is unchanged. On a streaming block the call name may reach the client, no argument bytes do. | `shield-proxy/src/toolguard.rs` |
| 96 | Dangerous code in model output, per category (`shell`, `sql`, `path`, `template`, `csv_formula`; `alert` by default, or `block`/`redact`/off): reverse and bind shells, download-and-execute from raw IPs, plain HTTP or paste/short-link hosts (well-known installers over HTTPS are not flagged), encoded execution, destructive commands, disabling security tools, credential exfiltration; destructive or exfiltrating SQL and `DELETE`/`UPDATE` without `WHERE`; traversal into sensitive files; SSTI, Log4Shell (including nested-lookup obfuscation), ERB/JSP, Spring/OGNL; CSV/TSV formula injection. An Aho-Corasick prefilter keeps the cost low on ordinary text, and matches never break surrounding code fences or quotes when redacted. | `shield-dlp/src/code.rs` |
| 105 | Admin responses: `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, never an HTML content type. | `shield-admin` |
| 106 | Browser detection for the Host check also uses Referer, Cookie, `Mozilla/` user agents, Client Hints, Sec-GPC and DNT (a lone `Sec-Fetch-Mode`, which Node's fetch sends, is not a browser signal); `browser.strict_host: true` applies the Host check to every client; the admin API refuses browser requests and non-local Host names before token auth (`admin.allowed_hosts` for a named reverse proxy). | `shield-core/src/browser.rs`, `shield-proxy/src/origin.rs`, `shield-admin` |
| 107 | Protocol upgrades (`Upgrade:`, `Connection: upgrade`, h2c) get 400 `upgrade_not_supported` and a closed HTTP/1 connection; `CONNECT` (tunnel) and `TRACE` get 405 with `Allow` and a closed connection, recorded as `protocol_connect` / `method_not_allowed` events. Neither is a block-list strike, so a client with a misconfigured `HTTPS_PROXY` does not lock itself out. Every 405 carries `Allow`. | `shield-proxy/src/handler.rs` |
| 114 | Cooperative detection budget: each inbound detection job runs under a per-thread deadline (the detector timeout) and a byte allowance (`inbound.detect_budget_bytes`, 32 MiB) that the normalizer, decoders, splitter, rule engine and special-token scanner check between steps. An exhausted budget stops the job at once, keeps partial findings and follows `failure_policy`; in fail-open mode it is also a block-list strike (`detect_budget_exhausted`), so padding requests to dodge detection ends in a block. Three quadratic paths in the special-token scanner were made linear (1.5 s to 42 ms on a 512 KiB worst case), and a flood of worst-case bodies no longer keeps cores busy after the requests have given up. | `shield-core/src/budget.rs`, `shield-detect`, `shield-proxy/src/pipeline.rs` |
