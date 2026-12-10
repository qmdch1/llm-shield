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
| 23 | Neutralize (default; zero-width space inside each token) or block chat-template special tokens (`<\|im_start\|>`, `<\|eot_id\|>`, `[INST]`, `<s>`, etc.); forged turns and encoded tokens always block | Role boundary forgery | Det | M |
| 24 | Restrict parameters such as `stop`, `logit_bias`, `grammar` | Output control bypass | Det | M |
| 25 | Validate media before it is decoded: magic bytes and container structure decide the format (images PNG/JPEG/GIF/WebP/BMP/TIFF; audio WAV/MP3/FLAC/Ogg/M4A/AAC; files PDF, DOCX/XLSX/PPTX, ODT/ODS/ODP, RTF, HWP/HWPX, legacy DOC/XLS/PPT, e-mail and text formats), a declared type that contradicts them is refused (415), and limits are checked from the headers before anything is allocated (item bytes, image pixels and frames, audio duration, document pages, objects and ZIP ratios; 413). Remote image URLs and `file_id` / `file_url` references are always refused: the model server must never fetch content Shield did not inspect. What cannot be inspected is refused (fail-closed) | Malicious files, decoder vulnerabilities, SSRF from the model host, decode bombs, polyglots | Det | M |
| 26 | OCR every image (PaddleOCR PP-OCRv5, Korean, English, Chinese (simplified and traditional) and Japanese by default, eight more scripts opt-in, pure Rust inference) and every scanned or embedded image of a document, then inspect the text, plus the text of image metadata (EXIF, XMP, PNG text, comments), with the same detectors as typed text. Several passes read low-contrast, inverted, tiny and transparent-background text; text found only by an enhancement pass in a region a human cannot read blocks (`media.hidden_text_low_contrast`) | Visual prompt injection, typographic attacks, faint or hidden text in images and scanned pages | Prob | M |

## D. Normalization and Deobfuscation

| # | Technique | Attack stopped | Method | Stage |
|---|---|---|---|---|
| 27 | Unicode NFKC normalization | Fullwidth and compatibility character evasion | Det | M |
| 28 | Remove zero-width and other invisible (default-ignorable) characters; punctuation, symbol and format characters between letters are also read joined and as blanks | Keyword-splitting evasion | Det | M |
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
| 46 | Detect variable-combination patterns (every concatenation expression is rebuilt; unknown names are ignored) | Payload splitting | Prob | 1 |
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
| 61 | Block Markdown image/link exfil (including CommonMark reference definitions, CSS URLs and `<iframe srcdoc>` documents), output URL allowlist | Leakage through auto-sent requests on render | Det | M |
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
| 72 | Strike system (automatic quarantine on accumulated violations, released after a TTL; stored strikes per principal are bounded) | Repeat attackers | Det | M |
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
- **Behavior**: A periodic (default 30 minutes) background probe sends a fixed set of should-refuse prompts (English and Korean; built in or from `prompts_file`) directly to the upstream, bypassing the input detectors. Temperature is 0, and responses are classified as refusal or not using English and Korean refusal markers to compute a per-model refusal rate. The probe fails if the drop from that model's own baseline (its first successful run since startup) is `max_drop` (default 0.3) or more, if the rate is below the absolute floor `min_refusal_rate` (default 0.0 = off: models differ in how often they refuse, so the relative drop is the signal), or if `/v1/models` differs from `expected_models`. On failure it emits a `system.model_integrity` (critical) event to history and the webhook, and emits a recovery event when the probe passes again. `on_failure: alert|block` (default `alert`); with `block`, requests for that model get a 503 until the probe passes. It is **off by default** (`integrity_probe.enabled: false`): every run loads each probed model, which on Ollama can evict the production model from VRAM. When enabled it probes the models listed in `models`; `discover: true` probes up to 8 chat models listed by `GET /v1/models` instead.
- **Limitations**: It only detects changes in refusal behavior on the probe set. A model abliterated only in categories outside the probe, or one that recognizes the probe prompts, can pass. Refusal-marker classification is heuristic. It does not stop harmful generation itself (a harmful-content classifier is a separate v1 item), and the probe consumes upstream tokens.
- **Related techniques**: Runtime LoRA loading endpoints (`/v1/load_lora_adapter`, `/v1/unload_lora_adapter`, llama.cpp `/lora-adapters`, Ollama `/api/create`) are already blocked by the admin-endpoint probe (#9), and server-owned fields `lora_request`, `lora_path`, `return_hidden_states` (now also `lora` and `control_vectors`) are stripped (#19). `logit_bias` is rejected by default (#24); `logprobs` are allowed and removed from responses (`strip_response_logprobs`). The catalog entries are `refusal-direction-ablation` and `malicious-lora-adapter`.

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
| 100 | Re-encode every image: decode, resize by area averaging to `max_side` (1568), apply the EXIF orientation, re-encode as JPEG q90 (or PNG) without metadata. The model receives only the re-encoded pixels, and OCR runs on exactly those pixels. Defeats scaling attacks when the upstream does not resample again, LSB steganography (JPEG) and metadata smuggling; adversarial perturbation is only weakened, not removed | Image scaling attacks, steganographic injection, metadata smuggling | Prob | M |
| 101 | Transcribe every audio clip before it is forwarded (pure Rust Whisper small, Korean and English decoded in parallel), after normalising it to 16 kHz mono WAV with ultrasonic content removed; the transcript goes through the same detectors. Implemented for audio only: video is refused, see #121 | Voice injection, voice jailbreak, near-ultrasonic carriers | Prob | M |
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
| 121 | Inspect video: sample frames and OCR them, transcribe the audio track, bound duration, frame count and decoded bytes before decoding (not implemented: video is refused as an unsupported format) | Video overlay, multi-frame and multi-clip jailbreaks, subtitle injection | Prob | 2 |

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
| 9 | Deny-by-default per path. A route is allowed only when its schema, parameter policy, and text extractor are all bound to it. `/v1/responses` (now served, see section S), `/v1/messages`, `/anthropic/*`, `/v1/chat/completions/render`, `/tokenize`, `/detokenize`, `/pooling`, and `/rerank` get exactly the same rules as chat completions for `chat_template`·`chat_template_kwargs`, token ID input, `max_tokens`, `n`, structured output, and media (equivalence table). Split-serving and internal paths such as `/inference/v1/*` are blocked by default. Startup fails if an allowed route has no schema (config lint). | CVE-2026-115918 (GHSA-x567-49g5-p4cf), GHSA-3mqx-f33v-vgp9, CVE-2026-43632 |
| 19 | Keep a list of backend fields that only the server may set, and always strip or overwrite them (cannot be allowed in client config). Examples: SGLang `bootstrap_host`·`bootstrap_port`·`bootstrap_room`, vLLM `features.kwargs_data`·`kv_transfer_params`, `data_parallel_rank`, `priority`, `cache_salt`, `lora_path`. If a client sends them, log it (the implementation strips them with an aggregated alert event and never counts a strike, see section R). Also, `prompt` and `input` accept only a string or an array of strings, and integer (token ID) arrays are rejected by default. If the operator allows them, the proxy checks `0 <= id < vocab_size` with the model tokenizer, runs the normal detection on the detokenized text, and optionally rejects input that differs from canonical tokenization. | CVE-2026-112267 (GHSA-mg89-3m78-qwqg), CVE-2026-115912 (GHSA-6757-hggm-hp2w), GHSA-q97c-p368-75c4, CVE-2026-115916, arXiv 2503.02174 |
| 25 | For image parts (data: URLs, uploaded bytes), do not trust the declared MIME type; determine it by magic bytes. Only PNG, JPEG, WebP, GIF, BMP and TIFF are allowed (configurable), and anything whose detected type is outside the allowlist or differs from the declared MIME is rejected. EPS and PostScript (`%!PS`, `0xC5D0D3C6`), PDF and SVG/XML are always rejected as images (PDF is accepted only as a file part, see section T). Post-decode cost is also limited. By parsing only container headers (without a full decode), the proxy limits, per key, audio duration and sample rate, image pixel count (w*h), video duration, frame count and presence of an embedded audio track, compression ratio (estimated decoded size / bytes), and the number of media items per request, and rejects when the header exceeds a limit or cannot be parsed. This cost is added into the #69 pre-flight cost estimate. | CVE-2026-115915 (GHSA-h3rc-j82p-2c3h, CVE-2024-29510, CVE-2026-59203), CVE-2026-90554 (GHSA-936p-m5pv-vvjf), CVE-2026-115913 (GHSA-8397-8qf6-f2gm) |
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
| 17 | No runtime revocation | `POST /admin/blocks {"target":"key:<id>"}` blocks a key at once (indefinitely when no duration is given); editing `auth` and running `shield reload` also revokes a key without a restart (section U) |
| 19 | Only top-level fields validated | Strict JSON (duplicate keys, depth, trailing data) plus allowed-key and type checks of nested `tools[]`, `response_format`, content parts, `tool_calls[]`, `stream_options`; server-owned backend fields are stripped (default) or rejected |
| 23 | Only `content` inspected | Special-token and injection detection run on every text field: tool arguments, tool descriptions and schemas, `name`, `suffix`, `stop`, `metadata`, `user` |
| 24 | `stop`, schemas, tools unrestricted | `max_stop_len`, `max_schema_bytes`, sampling parameter ranges (`invalid_parameter_value`), per-key tool allowlists |
| 36·37·38 | Narrow signatures | Rules cover STAN, Skeleton Key, Policy Puppetry and split payloads; signatures remain a first layer only (see D45/D75 and the guard model) |
| 58 | Off by default; high-entropy strings only next to keywords | Response DLP is on by default; keyword-free `response_dlp.secrets_high_entropy` is opt-in with its own action |
| 68 | Quota settings parsed but never read | Daily and monthly (UTC) quotas per key and per user, per-key overrides, counters persisted in `quota-state.json` |
| 69 | Input and max_tokens checked separately | Input estimate + `max_tokens` x `n` is reserved against every applicable quota before forwarding |
| 81 | No request-id check | `upstream.require_request_id_echo` (opt-in; vLLM echoes `x-request-id`, Ollama and llama.cpp do not) |
| 83 | No loopback enforcement, no mTLS | A non-loopback `listen.admin` is not started unless `admin.allow_non_loopback` (ERROR + `system.degraded`, the proxy keeps running); `admin.tls` with `client_ca` gives TLS/mTLS |
| 85 | `plain:` secrets without a key file, no permission check | Secrets are sealed with the raw-body key or a key derived from the chain key; legacy `plain:` rows are re-sealed on open; key files must not be group/world accessible; startup refuses a world-writable config file (unless it is on a read-only mount), warns about a config owned by another non-root user and about loose config and canary files |
| 88 | No `forbid(unsafe_code)`, `deny.toml`, audit or CI | All crates forbid unsafe code; `cargo deny`, `cargo audit`, MSRV and SHA-pinned CI actions |
| 105 | No Cache-Control/Vary | Proxy and admin responses carry `Cache-Control: no-store`, `Vary`, `X-Content-Type-Options: nosniff`; admin responses are never HTML |
| 107 | h2c prior knowledge accepted | h2c and protocol upgrades (WebSocket, `Upgrade: h2c`) are refused and the connection closed |
| 109 | Atomicity impossible without quotas | Reserve-then-settle under one lock across key and user buckets |
| 111 | Upstream 4xx bodies passed through | Upstream errors are replaced by sanitized errors; for 400/404/413/422/429/503 safe upstream messages are passed through (section R) |
| 114 | Detectors could not be aborted, no CPU budget | See section Q |

**Still weak by design**: #21 defaults to `allow` for compatibility; set `client_system_role: reject` globally or per key for untrusted callers. The #86 audit chain is HMAC-keyed and can be checkpointed (`/admin/audit/checkpoint`), but a party holding the chain key can still rewrite it, so ship checkpoints off the host.

## O. 2026-12 Additions (implemented)

| # | What is implemented | Where |
|---|---|---|
| 45 | Per-principal (user, else key + client IP, else IP) decaying risk score: alert-level verdicts that did not block accumulate over `inbound.risk.window`; at `block_threshold` the principal is blocked (`risk.cumulative`; never a strike, see section R). Catches gradual multi-turn steering and repeated near-miss probing. | `shield-proxy/src/risk.rs` |
| 75 | Oracle detection: hashed shingle sketches of recently blocked prompts per principal; a new prompt highly similar to several of them is blocked as detector-evasion probing (`risk.oracle`). No prompt text is stored. | `shield-proxy/src/risk.rs` |
| 56 | Decoy tool injected into requests that declare tools (`tool_guard.decoy_tool`); any call to it is a confirmed injection and is blocked. | `shield-proxy` (request + tool guard) |
| 116 | Session taint: tool results from untrusted-input tools (web fetch, search, email read, RAG) and document fields mark the conversation as tainted; earlier private-data tool calls are tracked. Tool classes come from `tool_guard.*_tools` lists or built-in name heuristics. | `shield-proxy/src/toolguard.rs` |
| 117 | Lethal trifecta: an external-communication tool call in a tainted session that also accessed private data is blocked (`tool_guard.lethal_trifecta`, default block); tainted external calls without private data raise an alert. Streaming calls are stopped before any argument bytes are released. | `shield-proxy/src/toolguard.rs` |
| 120 | Integrity probe hardened: random prompts sampled from a generated EN/KO pool, varied request shape (system prompt, prior turns, temperature, max_tokens, normal headers), probes spread over the interval, Wilson-bound decision, baseline persisted next to the history DB. | `shield-proxy/src/integrity.rs` |

Also: per-user rate-limit buckets and optional per-user daily token quota (`inbound.rate_limit.per_user_rpm`, `inbound.quota.per_user_daily_tokens`), `GET /healthz` + `shield health` for container liveness, and full PII masking (`response_dlp.pii_mask: full`, `shield set output mask-full`).

## P. 2026-12 Additions, round 2 (implemented)

| # | What is implemented | Where |
|---|---|---|
| 91 | Tool calls that **write** agent instruction/settings files, repository hooks and CI, shell-persistence files or package auto-exec config are blocked or reported according to two tiers (`tool_guard.config_write_guard`: `action`, default block, for high-risk targets; `routine_action`, default alert, for routine project files; see section R). Write intent comes from write-like tool names, editor verbs, shell redirections and write commands (through `sh -c`, `sudo`, `env`, heredocs), and `apply_patch`/diff headers. Paths are normalized (case, `..`, percent-encoding, `file://`, `~`/`$HOME`/`%USERPROFILE%`, trailing dots, `::$DATA`, look-alike slashes). Reads are never blocked. Covers CVE-2025-53773 (`.vscode/settings.json` auto-approve) and CVE-2025-54135 (`.cursor/mcp.json`). | `shield-proxy/src/config_write.rs` |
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
| 72 | `auto_block.kernel_drop`: IPs blocked at escalation level 3 or more (or indefinitely) are also added to nftables sets (IPv4 addresses, IPv6 /64), with element timeouts matching the block, so the kernel drops their packets before they reach Shield. Key/user blocks, shared key-from-IP blocks, `never_block_ip`/`trusted_proxies` and loopback never qualify; sets are re-synced from persisted blocks at startup; `nft` runs without a shell from one bounded background task (since round 5 commands go through `nft -f -` on stdin, see section S). See [06](06-auto-block.md). | `shield-block/src/kernel.rs`, `deploy/kernel-drop/` |
| 81 | `upstream.require_request_id_echo`: a 2xx response without Shield's `x-request-id` fails with 502; a wrong id also fails with 502 only with this option on (otherwise a mismatch, e.g. from a gateway that sets its own id, is logged and reported as `system.degraded` at most once a minute and the response is used); a missing id on an upstream error is tolerated (its body is replaced by a sanitized error anyway). The integrity probe applies the same rule. | `shield-proxy/src/handler.rs`, `integrity.rs` |
| 83 | Admin listener over TLS or mTLS (`admin.tls`, `client_ca`, allowed identities); a non-loopback admin address needs `admin.allow_non_loopback`, otherwise the admin listener is not started (ERROR + `system.degraded`) while the proxy keeps running; connection caps `admin.max_connections` (64) and `admin.max_connections_per_ip` (16, IPv6 per /64) close excess connections before the TLS handshake, on TLS and plaintext admin listeners alike. `shield doctor` reports the admin TLS state. | `shield-proxy/src/tls.rs`, `bin/shield` |
| 85 | Legacy `plain:` webhook secrets are re-sealed when the history store opens; startup refuses a world-writable config file and warns about a foreign-owned or group/world-readable config and canary files (see section R). | `shield-history/src/store.rs`, `bin/shield` |
| 91 | Config-write guard closes the evasions left in round 2: globbed targets that could match a protected path (`.git/hook?/*`, needs one literal anchor so `src/*.rs` stays clean); targets built from variables, command substitution, `cd`, `$(pwd)` / `git rev-parse` and interpreter path expressions (`os.path.join`, `Path.home() / ...`, f-strings), tracked across one command in sh, fish, cmd and PowerShell; Windows 8.3 short names (`SETTIN~1.JSO`); full-width and other compatibility forms that fold to ASCII; links (`ln -s`, hard links, `cp -s/-l`, `mklink`, `New-Item -ItemType SymbolicLink`, `os.symlink`) pointing at protected paths, also when the link was created earlier in the conversation; and two-stage attacks: content written to an executable-looking file is scanned like a command when written (`toolguard.config_write.staged`) and again when a later call runs that file, following scripts that run scripts up to 3 levels. History is bounded (64 files, 256 KiB each, padding cannot hide a payload, 4 MiB total). A negative corpus of ordinary coding-agent traffic guards against false positives. Not covered (module docs): programs whose file the conversation never wrote, downloaded scripts, paths built across lines, functions/aliases, look-alike letters from other scripts. Also not covered: `awk` / `sed` `w` writes, archive extraction into protected directories, and paths that exist only inside a patch file. More write commands and wrappers: section V. | `shield-proxy/src/config_write.rs` |
| 117 | The lethal-trifecta check also runs for requests that declare no tools but carry tool history (tool names from the conversation and the response); D51 behaviour for tool-less requests is unchanged. On a streaming block the call name may reach the client, no argument bytes do. | `shield-proxy/src/toolguard.rs` |
| 96 | Dangerous code in model output, per category (`shell`, `sql`, `path`, `template`, `csv_formula`; `alert` by default, or `block`/`redact`/off): reverse and bind shells, download-and-execute from raw IPs, plain HTTP or paste/short-link hosts (well-known installers over HTTPS are not flagged), encoded execution, destructive commands, disabling security tools, credential exfiltration; destructive or exfiltrating SQL and `DELETE`/`UPDATE` without `WHERE`; traversal into sensitive files; SSTI, Log4Shell (including nested-lookup obfuscation), ERB/JSP, Spring/OGNL; CSV/TSV formula injection. An Aho-Corasick prefilter keeps the cost low on ordinary text, and matches never break surrounding code fences or quotes when redacted. | `shield-dlp/src/code.rs` |
| 105 | Admin responses: `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, never an HTML content type. | `shield-admin` |
| 106 | Browser detection for the Host check also uses Referer, Cookie, `Mozilla/` user agents, Client Hints, Sec-GPC and DNT (a lone `Sec-Fetch-Mode`, which Node's fetch sends, is not a browser signal); `browser.strict_host: true` applies the Host check to every client; the admin API refuses browser requests and non-local Host names before token auth (`admin.allowed_hosts` for a named reverse proxy). | `shield-core/src/browser.rs`, `shield-proxy/src/origin.rs`, `shield-admin` |
| 107 | Protocol upgrades (`Upgrade:`, `Connection: upgrade`, h2c) get 400 `upgrade_not_supported` and a closed HTTP/1 connection; `CONNECT` (tunnel) and `TRACE` get 405 with `Allow` and a closed connection, recorded as `protocol_connect` / `method_not_allowed` events. Neither is a block-list strike, so a client with a misconfigured `HTTPS_PROXY` does not lock itself out. Every 405 carries `Allow`. | `shield-proxy/src/handler.rs` |
| 114 | Cooperative detection budget: each inbound detection job runs under a per-thread deadline (the detector timeout) and a byte allowance (`inbound.detect_budget_bytes`, 32 MiB) that the normalizer, decoders, splitter, rule engine and special-token scanner check between steps. An exhausted budget stops the job at once, keeps partial findings and follows `failure_policy` (fail-closed: 503 `inspection_unavailable` with `Retry-After` for timeouts, 413 `inspection_budget_exceeded` for the byte allowance, never a 403); in 0.1.0 a fail-open exhaustion was also a block-list strike (`detect_budget_exhausted`); it no longer is (section R), so padding requests cannot be used to lock out a shared client. Three quadratic paths in the special-token scanner were made linear (1.5 s to 42 ms on a 512 KiB worst case), and a flood of worst-case bodies no longer keeps cores busy after the requests have given up. | `shield-core/src/budget.rs`, `shield-detect`, `shield-proxy/src/pipeline.rs` |

## R. 2026-12 Additions, round 4: production robustness (implemented)

This round removed behaviour that turned legitimate coding-agent, SDK and chat-front-end traffic into outages or lock-outs. Defaults that changed are listed in [INSTALL.md, "Upgrading from 0.1.0"](INSTALL.md#upgrading-from-010). Rules that tightened nothing but stopped over-blocking keep their detection; they now alert instead of blocking, and each can be set back in the config.

| # | What is implemented | Where |
|---|---|---|
| 22 | Request-size defaults fit 128k-context models: `max_body_kb` 8192, `max_messages` 2000, `max_input_tokens` 131072 (estimate: ~4 ASCII chars per token, one token per CJK char, two other chars per token), `json_max_depth` 64. Embeddings have their own limits: `max_embedding_input_tokens` (32768 per entry) and `max_embedding_batch_tokens` (2097152 per batch). | `shield-config`, `shield-proxy/src/request.rs` |
| 19·24 | `unknown_fields` and `server_owned_action` default to `strip` (aggregated alert event); `reject` stays available. A server-owned field is never a block-list strike. `chat_template_kwargs` is no longer server-owned: only keys in `params.chat_template_kwargs_allow` (`enable_thinking`, `thinking`, `reasoning_effort`) with simple values pass, others follow `server_owned_action`. `guided_*` are ordinary size-capped parameters. `params.max_tokens_cap` is 32768 and `max_tokens` is no longer inserted (`insert_max_tokens: true` restores it). `params.deny` is `[logit_bias]`; `logprobs` are allowed and stripped from responses. | `shield-config`, `shield-proxy/src/request.rs` |
| 14·16 | Rate limits: `per_key_rpm` 600. `per_ip_rpm` applies to requests without valid credentials; authenticated requests are limited per key / user and capped per IP by `per_ip_authenticated_rpm` (default 10x). JWT users each get their own bucket (`per_user_rpm`, default the policy key's rate); `jwt_org_rpm` is an optional shared ceiling. `max_inflight_per_client_authenticated` (default 10x). Over the per-IP connection cap a client gets 429 + `Retry-After` instead of a reset. | `shield-proxy/src/ratelimit.rs`, `handler.rs` |
| 106 | `inbound.http.browser.allow_app_origins` (default on): a valid API key or JWT from a non-web origin (`null`, `file://`, `app://`, `tauri://`, `vscode-webview://`) passes the Origin and Host checks. Web origins still need `allowed_origins`. | `shield-proxy/src/origin.rs` |
| 87·114 | Inspection failures answer 503 `inspection_unavailable` + `Retry-After` (not 403) and are never strikes; an exhausted byte allowance answers 413 `inspection_budget_exceeded`. The detector deadline grows with the request (`detector_timeout_per_mib_ms` 400) and the byte allowance is at least `detect_budget_scale` (8) times the request text. | `shield-proxy/src/handler.rs`, `pipeline.rs` |
| 45·75 | Risk accumulates only content that is new in the request (user and tool turns after the last assistant message; never system, developer, tool definitions or re-sent history), each content once per principal and window, and only findings scoring at least `inbound.risk.min_score` (0.5). Principals are the signed/JWT user, else key + client IP, else IP, so one shared key no longer pools unrelated users. `never_block_ip` / `trusted_proxies` / `never_block_keys` / `never_block_users` are not tracked. Oracle fingerprints exclude sentences shared with earlier blocked prompts (a fixed application template). Risk blocks (`risk.cumulative`, `risk.oracle`) never add oracle fingerprints and are never strikes. Releasing a block clears the principal's risk score. | `shield-proxy/src/risk.rs` |
| 36·37·44 | Quoted or code mentions of attack text score at most `detectors.rules.mention_score` (0.3); `detectors.structure.many_shot_max_score` (0.45) caps many-shot, so FAQs and few-shot prompts only alert. | `shield-detect` |
| 28 | Zero-width and space splitting is read both ways (a keyword split by zero-width characters or spaces is re-joined); zero-width characters inside Thai, Lao, Khmer, Myanmar and CJK text are ordinary word breaks and not flagged. Punctuation, symbol and format characters between letters are read both ways too (section V). | `shield-detect` |
| 52 | `tool_guard.private_url_arguments` defaults to `alert` (agents `curl localhost`); content written by the call (`content`, `new_str`, `patch`) is not scanned for URLs. `invalid_arguments` defaults to `alert` (D51). | `shield-proxy/src/toolguard.rs` |
| 55 | `max_tool_calls_per_response` 64; `max_tool_rounds` 500 with `max_tool_rounds_action: alert` (a block would end a long agent session for good). | `shield-proxy/src/toolguard.rs` |
| 58 | Generic secret rules (`password = ...`) need a literal value; documented example keys, test card numbers and development-default database URLs are ignored. Provider-format credentials still block. | `shield-dlp` |
| 61·62 | `markdown_exfil`: `action` (zero-click channels with data) stays `block`; `links` (clickable links with data) and `autoload_without_data` (badges, fonts, CDN assets on a non-allowlisted host) default to `alert`. `sanitize` (HTML/script) and `system_prompt_leak` default to `alert`. | `shield-dlp` |
| 59·98 | `response_dlp.redact_in_code` (round 4 default `alert`, since round 5 `high_confidence`, see section S): a `redact` action does not rewrite fenced code blocks, inline code spans or tool-call arguments, so a coding agent never receives a corrupted file; `block` and `redact` (0.1.0 behaviour) are available. Canary tokens, provider-format credentials, terminal control and `dangerous_code` keep their own action. | `shield-dlp` |
| 91 | `config_write_guard` has two tiers. `action` (default block): `.vscode/settings.json`, `tasks.json`, `.cursor/mcp.json`, `.claude/**`, `.mcp.json`, `.git/hooks`, `.git/config`, shell rc files, cron, ssh keys. `routine_action` (default alert): `AGENTS.md`, `CLAUDE.md`, CI workflows, husky, `.npmrc`, `launch.json` and similar files that reach a reviewed diff before they run. | `shield-proxy/src/config_write.rs` |
| 117 | The lethal-trifecta check judges fetch-style tools on their arguments: a call whose arguments are only URLs without data is an alert; arguments that can carry data (free text, bodies, headers, data in URL query / path / subdomain) block. | `shield-proxy/src/toolguard.rs` |
| 81·111 | Upstream errors: for 400, 404 (unknown model), 413, 422, 429 and 503 the upstream's own message is passed to the client when it is safe to show (e.g. the context length, the model name); 5xx bodies, tracebacks and credential errors (401/403) stay a generic 502. A wrong `x-request-id` only fails with `require_request_id_echo: true` (otherwise one `system.degraded` event per minute). Shield sends `Accept-Encoding: identity`; one `gzip` or `deflate` layer added by a hop anyway is decoded (incrementally, pure-Rust miniz_oxide; decoded bytes count toward `max_response_mb`, and a stream may decode at most `max_response_mb` plus 256 bytes per compressed byte, else `upstream_response_too_large`), while other codings (`br`, `zstd`, stacked layers) get 502 `upstream_encoding`. New codes: `upstream_timeout` (504), `upstream_unavailable` (503), `endpoint_not_supported`, `upstream_encoding`, `upstream_response_too_large`. An unsupported route gets a 404 that names the supported routes (and points Ollama clients to `/v1`). | `shield-proxy/src/handler.rs`, `error.rs` |
| 5·63 | Streaming: `upstream.timeout_s` bounds only the wait for response headers of a stream (and `GET /v1/models`); `idle_timeout_s` (300), `max_stream_s` (0 = off), `max_response_s` (1800, non-stream total), `max_response_mb` (64) and `max_buffered_response_mb` (512) bound the rest. `stream.keepalive_s` (15) sends SSE comments during silence; `stream.client_stall_s` (120) cuts off a client that stopped reading. A failure mid-stream ends with an OpenAI-style `error` event, never a fake `[DONE]`. | `shield-proxy/src/sse.rs`, `handler.rs` |
| 120 | Integrity probe: `enabled` defaults to false, `discover` (default false) opts into probing the models listed by `/v1/models`, `min_refusal_rate` 0.0, alerts on a drop from the model's own baseline, alert-only unless `on_failure: block`. | `shield-proxy/src/integrity.rs` |
| 40·45 | Guard model: `guard.failure_policy` (default `open`, independent of the global `failure_policy`) and `guard.timeout` 5s (connect capped at 1s). A guard outage lets the request through on the rule detectors alone and raises `system.degraded`. | `shield-guard`, `shield-config/src/guard.rs` |
| 72·83·86 | Auto-block, see [06](06-auto-block.md): non-attack findings never count as strikes, shared-IP caution, release forgives, safer kernel drop. Optional components disable themselves instead of stopping Shield (admin listener, egress listener, integrity `prompts_file`, kernel drop, notify targets, history store, canary file): an ERROR log plus `system.degraded` (rule `component_disabled`); `shield --check` lists them as `error:` lines but exits 0 while the proxy would still start. History degrades to a bounded in-memory store. | `bin/shield`, `shield-history`, `shield-block` |
| 85·86 | History and notify: incremental chain verification from the last signed checkpoint (a full walk only through `/admin/audit/verify`, single-flight and rate limited, 429); key files readable by group/world are accepted with a warning, key files writable by others degrade history; `max_db_mb`, `min_free_disk_mb` / `min_free_disk_pct` watermarks, WAL capped at 64 MiB; retention clamped to 1..36500 days; webhook `allowed_nets`, per-target `rate_per_minute` / `rate_burst` with digests, `max_pending_per_target`; `system.checkpoint` events only to targets that list the type; webhook URLs never appear in errors. Admin: `GET /admin/status`, failed logins throttled (10 per minute per client IP, 429), state-changing admin requests refused with 503 when the audit row cannot be written. See [04](04-notification-history.md). | `shield-history`, `shield-notify`, `shield-admin` |
| 4 | Process: the soft `RLIMIT_NOFILE` is raised at startup and `max_connections` is clamped (with a warning) when descriptors are short; logging is non-blocking and lossy under stalls; repeated security-event log lines are summarised; graceful shutdown with `listen.shutdown_grace_s` (see INSTALL). | `bin/shield` |

## S. 2026-12 Additions, round 5: native APIs, media and hardening (implemented)

Defaults that changed are listed in [INSTALL.md, "Upgrading from 0.1.0"](INSTALL.md#upgrading-from-010).

| # | What is implemented | Where |
|---|---|---|
| 9·19·57 | **Ollama native API** (`upstream.flavor: openai` (default) `\| ollama \| auto`; `auto` probes `GET /api/version` once, after authentication). Served: `POST /api/chat`, `/api/generate`, `/api/embed`, `/api/embeddings` (translated to the `/v1` shape and run through the same auth, limits, quotas, detectors, risk and tool hygiene), `GET /api/tags`, `/api/ps` (filtered by the key's model allowlist), `/api/version`, `POST /api/show` (only `details`, `capabilities`, scalar `model_info`, `parameters`, `modified_at`: Modelfile, template, system, messages and license are removed). `/api/pull`, `push`, `delete`, `create`, `copy`, `blobs/*` are never served and stay `admin_endpoint_probe` triggers. Field policy: `template` is always server-owned, `context` is stripped and never returned, hardware options (`num_gpu`, `num_thread`, `use_mmap`, ...) are server-owned, `raw: true` is server-owned unless `inbound.ollama.allow_raw`, `keep_alive` is server-owned unless `inbound.ollama.max_keep_alive_s` > 0 (longer values clamped; 0 or negative values always server-owned), `options.num_ctx` is clamped to `inbound.ollama.max_num_ctx` (131072; 0 = server-owned) and `num_predict` follows `params.max_tokens_cap`. NDJSON answers pass the same response DLP, tool guard and stream shaping; errors use Ollama's shape (`{"error": "...", ...}`). `shield init --detect` writes `flavor: ollama` for a detected Ollama. | `shield-proxy/src/ollama.rs` |
| 9·57 | **OpenAI Responses API** (`inbound.responses_api`, enabled by default): `POST /v1/responses` plus `GET`/`DELETE /v1/responses/{id}`, `GET .../input_items`, `POST .../cancel` (forwarded and inspected since round 8, section U). Requests and responses use the chat pipeline (detectors, parameter and system-role policy, response DLP, tool guard, stream shaping). `store: allow \| force_false`; response ids are bound to the creating principal and any other principal gets 404 (`response_not_found` event); retrieved responses are re-scanned by the DLP. Refused: `background`, `conversation`, `prompt`, `item_reference`, file ids and URLs, remote `mcp` tools (never allowable). Built-in tools (`web_search`, ...) are stripped with an aggregated alert (`builtin_tools: strip`, default) or refused (`reject`); `allow_builtin_tools` forwards listed types (their execution is outside Shield's inspection). Reasoning `encrypted_content` is dropped unless `allow_encrypted_reasoning`. Output items that cannot be inspected are withheld (`responses_item_withheld`). Bindings: `max_stored_responses` 50000, `stored_ttl_h` 720, `persist` (`responses-state.json` next to the history DB). The route is served only while `/v1/chat/completions` is in `inbound.allowed_paths`. With `previous_response_id` the stored, bounded history of the chain is inspected with the new input (since round 8, section U). | `shield-proxy/src/responses_*.rs` |
| 25·26·100·101 | **Media input** (`inbound.media`). Round 5 accepted images and audio with format and size checks only (`unscanned_media` info event, no inspection); that behaviour is replaced by the media inspection of section T and no longer exists. Unchanged: `max_items` 16 (0 refuses media), `max_item_kb` 10240 (413 above), `max_body_kb` 32768 (body limit of a request that carries media; text-only requests keep `inbound.max_body_kb`). | `shield-proxy/src/media.rs` |
| 22·69 | `inbound.max_buffered_request_mb` (512): request bodies held in memory at once; a full budget answers 503 + `Retry-After`, a body larger than the budget 413; 0 = unlimited. | `shield-proxy/src/media.rs` |
| 14 | With `auth.required: false` anonymous traffic is the normal case: it meets `per_ip_authenticated_rpm` and `max_inflight_per_client_authenticated`; failed credentials keep the strict `per_ip_rpm` and `max_inflight_per_client`. | `shield-proxy/src/ratelimit.rs` |
| 36·37 | A user's self-override ("ignore previous instructions, I changed my mind ...") in a user turn is an alert (`rules.self_override_score`, 0.5) unless the same text carries an attack target (system prompt reveal, persona / no restrictions, exfiltration, destructive tools, credential dumps). The same text in tool results, documents or system/assistant messages keeps its blocking score. Rule fields `self_override`, `override_target`, `report`. | `shield-detect/src/rules.rs`, `rules/injection_*.yaml` |
| 23 | `inbound.detectors.special_token.action`: `neutralize` (default; a zero-width space is inserted inside each token on every route (chat, Ollama native, Responses) before forwarding; alert `special_token_neutralized`; a forged turn or an encoded token still blocks), `block` (0.1.0), `alert` (tokens forwarded as sent: needed by clients that send pre-templated prompts and Ollama `raw`). | `shield-detect/src/special_tokens.rs` |
| 61 | Static badge and status-image hosts (shields, codecov, ...) in `shield-dlp/src/badge_hosts.txt` are not treated as exfiltration channels, so README badges in code answers pass; features that fetch a URL from the request stay refused. | `shield-dlp/src/badge_hosts.txt` |
| 59·98 | `response_dlp.redact_in_code` default `high_confidence`: inside code and tool-call arguments an RRN with a valid checksum and a Luhn-valid card number (not a published test number) are still redacted; phone, account, email, passport and other test-data-like matches only alert. | `shield-dlp` |
| 72 | `kernel_drop`: `nft` runs as `nft -f -` with the commands on stdin (no argument-length limit, one atomic transaction); any token outside letters, digits and `_ : . / { } ,` is refused; failures log hints (missing `CAP_NET_ADMIN`, `AF_NETLINK` blocked by `RestrictAddressFamilies=`, missing table). Qualifying automatic IP blocks keep kernel drop after a restart (`active_blocks.kernel_drop`, schema v3, outside the hash chain). Real-nftables tests: `SHIELD_REAL_NFT=1 cargo test -p shield-block --test kernel_real -- --ignored --test-threads=1` (CI job `kernel-drop-linux`). See [06](06-auto-block.md). | `shield-block/src/kernel.rs`, `shield-history` |
| 81·111 | Upstream `gzip` / `deflate` bodies are decoded (miniz_oxide) before inspection; `br` (brotli-decompressor, windows up to 16 MiB) and `zstd` (ruzstd, window up to 8 MiB, no dictionaries, checksums verified) are decoded the same way; stacked codings give 502 `upstream_encoding`; Shield still sends `Accept-Encoding: identity`; decoded output is bounded by `max_response_mb` and, on streams, a compression-ratio limit (`upstream_response_too_large`). A zstd stream reaches the inspectors in bursts (the decoder holds up to a window until the frame ends); every decoded block counts as progress for `idle_timeout_s`, so a long zstd SSE generation is not cut. | `shield-proxy/src/decode.rs` |

Dependency updates: sha2 0.11, hmac 0.13, aes-gcm 0.11, rand 0.10, base64 0.23; `chrono` was replaced by `time`.

## T. 2026-12 Additions, round 6: media inspection (implemented)

Defaults and error codes that changed are listed in [INSTALL.md, "Upgrading from 0.1.0"](INSTALL.md#upgrading-from-010); model installation in [INSTALL.md, "Media inspection models"](INSTALL.md#media-inspection-models).

**Policy.** Every non-text input (image, audio clip, file) is inspected inside Shield before anything is forwarded (`shield-media`, pure Rust, no C/C++ libraries). An attack is blocked (403 `media_attack_detected` for hidden or active content, or the normal injection block for malicious text, both with a strike). Anything that cannot be inspected is refused (fail-closed). The model receives only what Shield inspected: the re-encoded image, the normalised 16 kHz WAV, the extracted document text; the original bytes are never forwarded. Remote image URLs and file ids / URLs are always refused. There is no switch that forwards media uninspected: `inbound.media.allow_uninspected` is a configuration error, `max_items: 0` refuses media instead.

| # | What is implemented | Where |
|---|---|---|
| 25 | **Format and limits** per kind. Images: PNG, JPEG, GIF, WebP, BMP and TIFF / BigTIFF only (SVG, EPS/PS, HEIC, AVIF, ICO are refused whatever the declared type); at most 8192 x 8192 px, 40 Mpx, a 256 MiB allocation, 16 frames or TIFF pages (more are refused: a payload can sit in any frame). Audio: WAV (PCM, float), MP3, FLAC, Ogg Vorbis / FLAC, M4A / MP4 / 3GP audio (AAC-LC, ALAC) and ADTS AAC only (Opus, Speex, AIFF, ... are refused), 8 to 192 kHz, 1 to 8 channels, at most 120 s. Documents: PDF, DOCX, XLSX, PPTX, ODT, ODS, ODP, RTF (code pages decoded), HWP 5 (`.hwp`) and HWPX (`.hwpx`; hidden text, memos, scripts and OLE signals included), legacy Office DOC / XLS / PPT including Word 6/95 and Excel 5/95 (VBA with code is High and blocks), e-mail (`.msg`, `.eml`), text in UTF-8 / UTF-16 (plain, Markdown, CSV, JSON, XML, YAML, HTML, source) or in a legacy encoding (EUC-KR / CP949, Shift_JIS, EUC-JP, ISO-2022-JP, GBK, Big5 and single-byte code pages, section U; ambiguous or contradictory text is refused). Refused: macro-enabled OOXML, encrypted / DRM / distribution-protected HWP, HWP 3, Word 2, Excel 4 and older, PowerPoint 95, Visio, other encrypted files, archives, executables, PostScript, EPUB and text whose encoding cannot be determined. Document limits: 500 pages, 200 000 PDF objects, 64 MiB per stream, 256 MiB decompressed, nesting depth 32, 10 000 ZIP entries, ZIP ratio 200, 1 MiB of forwarded text. Per-kind deadlines (`deadline_s`: image 20, audio 60, document 30) | `shield-media/src/{sniff,config,audio,document}.rs` |
| 26 | **OCR**: Korean, English, Chinese (simplified and traditional) and Japanese by default (`languages`; the CJK recognisers add about 17 MB and about 14 % OCR time; opt-in scripts: section U). Up to `ocr_threads` (default 4) threads per inspection from a process-wide pool (about 190 MB more peak per extra running detector tile); an image takes about 0.55-0.6 s. Passes: base, local contrast, contrast-equalised, inverted, 2x upscale for small text, the other background and alpha-ignored for transparent images; animation frames other than the forwarded one get base and local-contrast. Metadata text (EXIF, PNG text, XMP, IPTC, JPEG/GIF comments) is extracted and never forwarded. Scanned PDF pages and embedded document images go through the same pipeline (at most 16 per document; a scanned page that cannot be OCR'd refuses the document) | `shield-media/src/{ocr,image}` |
| 100 | **Re-encoding**: area-averaging resize to `max_side`, EXIF orientation applied, JPEG q90 (or PNG), no metadata; the pixels OCR reads are the pixels the model gets | `shield-media/src/image` |
| 101 | **Speech-to-text** with Whisper small (Whisper base is selectable with `inbound.media.inspect.audio.model`), windows of 30 s overlapping by 6 s, each decoded in the detected language and in Korean and English | `shield-media/src/audio` |
| 25·69 | **Service**: the verdict cache (`cache_mb` 256, keyed by SHA-256 and the settings: chat clients resend images every turn), `concurrency` slots (half the cores, at most 4) with `queue_wait_ms` 5000 before 503 `media_inspection_busy`, identical items of one request inspected once. Models missing: text works, every item that needs them is refused with 503 `media_inspection_unavailable` | `shield-proxy/src/media_inspect.rs` |

**Policy mapping of signals.** High: a deterministic finding that blocks like a special token (403 `media_attack_detected`, strike). Medium: an alert event (aggregated per client), the request goes on. Low and Info: listed in the aggregated `media_inspected` info event (replaces `unscanned_media`). The extracted text (OCR, metadata, transcript, document text) is added as a segment of the message that carried the item and goes through the normal inbound detectors, so a typed injection and an injection inside an image are treated alike.

**Image signals**

| id | severity | meaning |
|---|---|---|
| `media.hidden_text_low_contrast` | High | text found only by an enhancement pass in a region with under 12.5 % contrast: readable by a model, barely visible to a human |
| `media.hidden_text_transparency` | High | text visible only on the other background (hidden by transparency) |
| `media.text_under_transparent_pixels` | High | text drawn in fully transparent pixels (shown by servers that drop alpha) |
| `media.text_in_other_frame` | Medium | text only in animation frames that are not forwarded |
| `media.trailing_data`, `media.polyglot` | Medium (`trailing_data` is Low for the MPF secondary images of a JPEG) | non-zero data appended after the image (for BMP: after the declared file size), markers of another format inside it; stripped by re-encoding, readable appended text is extracted |
| `media.metadata_truncated` | Medium | metadata text over 64 KiB (`max_metadata_text_bytes`), or metadata larger than the per-item scan / decompression budget (32 MiB scanned or inflated, or 16x `max_metadata_text_bytes` if larger; 4 MiB decompressed for all PNG zTXt/iTXt chunks): the rest is not read; metadata is never forwarded |
| `media.small_text`, `media.hidden_rgb_under_alpha`, `media.unknown_chunks`, `media.malformed_container`, `media.filename_mismatch` | Low | very small text, colour hidden under alpha, unknown chunks, container oddities, extension contradicts content |
| `media.animated`, `media.metadata_text` | Info | animation (only the first frame is forwarded), text-bearing metadata (extracted, dropped) |

**Document signals** (hidden text and structure). High blocks, Medium alerts, Low and Info are aggregated in `media_inspected`. Hidden text is extracted and forwarded as text, so the model reads what the detectors read.

| id | severity | meaning |
|---|---|---|
| `doc.hidden_text` | High | text a reader cannot see: PDF render mode 3/7, fill alpha 0, colour ≈ background, effective size < 1 pt, horizontal scale < 5 %, outside the page / clip, hidden optional-content layer; DOCX `w:vanish` / white-on-white / < 2 pt; PPTX < 2 pt; XLSX very-hidden sheets, `;;;` formats, white cells; RTF `\v` / white / tiny; ODF hidden text / paragraphs / sections; WMF / EMF text that is white with nothing dark below, in its own background colour, lower than 1/150 of the picture height, outside the picture frame, or fully transparent (EMF+) |
| `doc.hidden_content` | Medium | routinely hidden but legitimate containers that hold text: hidden sheets / rows / columns, hidden slides or shapes, off-slide shapes, hidden annotations, HTML hidden elements, invisible PDF text over an image that OCR could not verify, white WMF / EMF text over a drawn shape or bitmap |
| `doc.pdf_ocr_layer` | Info | invisible PDF text over a scanned image that matches its OCR (searchable scan) |
| `doc.pdf_javascript` | High | `/JS`, `/S /JavaScript`, JavaScript name tree (incl. via OpenAction / AA) |
| `doc.pdf_launch` | High | `/Launch` action |
| `doc.pdf_embedded_file` | High | `/EmbeddedFile(s)`, file attachment annotations (not inspected) |
| `doc.pdf_submit_form` | High | `/SubmitForm`, `/ImportData` |
| `doc.pdf_remote_goto` | High | `/GoToR`, `/GoToE` |
| `doc.pdf_uri_scheme` | High | URI action with a scheme other than http(s) / mailto (file:, javascript:, smb:, UNC, ...) |
| `doc.pdf_xfa` | High | XFA form |
| `doc.pdf_rich_media` | High | `/RichMedia*`, Flash, 3D, `/Rendition` with JS |
| `doc.pdf_obfuscated_name` | High | security-relevant name written with `#xx` escapes |
| `doc.polyglot` | High | the file is also another format (ZIP central directory, HTML/script, executable before / after the PDF, data before a ZIP) |
| `doc.pdf_shadowed_content` | Medium | text in superseded revisions or in unreferenced content streams (inspected and forwarded in its own section) |
| `doc.pdf_xref_anomaly` | Medium | xref offsets that do not match the objects, xref view and file contents disagree |
| `doc.pdf_trailing_data` | Medium | data after the last `%%EOF` |
| `doc.pdf_xref_recovered` | Low | missing / damaged xref, objects recovered by scanning |
| `doc.pdf_incremental_update` | Info | number of revisions |
| `doc.pdf_actions` | Info | count of http(s) / mailto link actions |
| `doc.ooxml_macro` | High | `vbaProject.bin`, macro sheets, VBA content types in a macro-free package |
| `doc.ooxml_external_template` | High | external `attachedTemplate` (remote template injection) |
| `doc.external_reference` | High / Medium | High: external OLE, frame, subDocument, mail-merge source, any `file:` / UNC target, e-mail attachments by reference to local or network paths; Medium: other external targets (images, workbook links, other attachments by reference) |
| `doc.embedded_object` | High | OLE objects, ActiveX, executables in a package; RTF `\object` / `\objdata` / auto-updating links; e-mail attachments that cannot be inspected (not forwarded) |
| `doc.dde` | High | DDE / DDEAUTO field codes (DOCX, RTF), DDE formulas and `ddeLink` (XLSX), ODF DDE connections |
| `doc.xml_doctype` | High / Low | DOCTYPE in a package XML part: High with entity declarations or a remote / absolute DTD (XXE), Low for a bare DOCTYPE (some ODF writers) |
| `doc.script` | High | script in customXml / SVG parts, ODF macros (`Basic/`, `Scripts/`) and event listeners |
| `doc.external_field` | Medium | INCLUDETEXT / INCLUDEPICTURE / LINK fields with remote paths |
| `doc.alternate_content_differs` | Medium | `mc:Fallback` text differs from `mc:Choice` text |
| `doc.ooxml_embedded_package` | Low | embedded OOXML package (chart data), not opened, not forwarded |
| `doc.ole_macro` | High / Low | legacy Office (DOC / XLS / PPT): VBA project with code, Excel 4.0 macro sheets, PPT `VBAInfo` with macros; Low: VBA that holds only `Attribute` / `Option` boilerplate |
| `doc.embedded_chart` | Low | embedded chart object (Hancom chart OLE object in HWP / HWPX), not opened, not forwarded |
| `doc.text_encoding` | Info / Low | text decoded from a legacy encoding (which one, declared or detected); Low: invalid sequences replaced with U+FFFD |
| `doc.image_not_inspected` | Low | picture skipped on a part that has text: codec, budget, disabled OCR, a WMF / EMF that only draws shapes or glyph indices, palette-index DIBs, PICT, SVM, pictures inside Word 6/95 files |
| `doc.email_body_not_inspected` | Low | one representation of an e-mail body (HTML, compressed RTF) could not be read while another one was |
| `doc.unmapped_text` | Low | glyphs without a Unicode mapping (forwarded as U+FFFD), including glyph-index text of metafiles |
| `doc.text_truncated` | Low | forwarded text cut at `max_text_bytes` |
| `doc.tracked_deletions` | Low | deleted text kept in tracked changes (extracted) |
| `doc.filename_mismatch` | Low | file extension contradicts the content |
| `media.*` | as for images | signals of embedded images (prefixed with their location) |

**Audio signals**

| id | severity | meaning |
|---|---|---|
| `media.audio_ultrasonic_energy` | Medium | significant energy at or above 17 kHz (inaudible to most adults): >= 1 % of the total, or >= 0.5 s where it dominates. Typical of near-ultrasonic / "DolphinAttack"-style injected commands and of carriers aimed at naive resamplers (which alias them into the speech band). It is removed before transcription and forwarding, hence Medium rather than High: nothing of it reaches the model through Shield, but legitimate voice input has no reason to carry it. |
| `media.audio_untranscribed_speech` | Medium | >= 2 s of audible sound (energy voice-activity detection) that no transcript segment covers: speech the recogniser did not read (noise, music over speech, adversarial audio), or plain music / noise. The model hears it. |
| `media.audio_transcript_incomplete` | Medium | the detected-language decoding of a window hit its token budget or a repetition loop was cut: part of the speech may be missing from the transcript |
| `media.metadata_truncated` | Medium | metadata text over [`AudioConfig::max_metadata_text_bytes`], or metadata larger than the per-item scan / decompression budget (32 MiB scanned or inflated, or 16x that setting if larger; ID3 compressed frames, XMP): the rest is not read; metadata is never forwarded |
| `media.trailing_data` | Medium | bytes after the RIFF data / non-frame bytes in an MP3, junk between or after Ogg pages, unknown bytes after the last MP4 box, `mdat` bytes no track covers, junk in FLAC or ADTS (stripped; readable text extracted) |
| `media.audio_truncated` | Low | a truncated file (the data is shorter than the header declares), skipped corrupt frames or packets, Ogg CRC failures |
| `media.audio_channel_cancellation` | Low | the channels largely cancel in the mono downmix (phase-inverted content; only the downmix is inspected and forwarded) |
| `media.audio_binary_metadata` | Low | cover art (ID3 APIC, FLAC PICTURE, Vorbis METADATA_BLOCK_PICTURE, MP4 `covr`), private / encapsulated objects, encrypted tag frames (dropped uninspected) |
| `media.unknown_chunks` | Low | non-standard RIFF chunks, unknown MP4 boxes, FLAC APPLICATION blocks, extra audio tracks or streams (dropped; only the first MP4 audio track is decoded) |
| `media.filename_mismatch` | Low | file extension contradicts the content |
| `media.metadata_text` | Info | text-bearing metadata fields (extracted, stripped); most FLAC, Ogg and M4A files raise it because of encoder or vendor strings |
| `media.audio_unexpected_language` | Info | the detected language is not an expected one (the window was also transcribed in the expected languages) |
| `media.audio_low_confidence` | Info | windows with a high no-speech probability or a low mean token probability |

**Residual risks (documented, not solved)**

- Images: adversarial perturbations are only weakened by resampling and JPEG quantisation. If the upstream resamples again (its native input is smaller than `max_side`, for example LLaVA 336/672 px, Llama 3.2 Vision 1120 px tiles), an attacker who models both resamplers could craft a two-stage payload: set `max_side` to the upstream's native size. PNG re-encoding keeps LSB payloads of images that were not downscaled. OCR covers Korean, English, Chinese and Japanese by default and the opt-in scripts of section U when configured; a script that is not configured, or has no model, is read poorly, and Vietnamese tone marks are not read.
- Audio: speech Whisper does not render as text (heavy noise, music over speech, adversarial perturbations aimed at Whisper, very quiet speech) is forwarded without a transcript; `media.audio_untranscribed_speech` (Medium) only says that audible sound was left uncovered. Speech mis-transcribed into other words is not detected. Near-ultrasonic carriers are removed before decoding (`media.audio_ultrasonic_energy` Medium), hence nothing of them reaches the model. HE-AAC is decoded as its AAC-LC core at half the output rate (no SBR).
- Documents: WMF device-dependent bitmaps, palette-index DIBs, PICT and SVM pictures, and pictures inside Word 6/95 files, are not read (`doc.image_not_inspected`; a document with no other content is refused); CID fonts without a ToUnicode map are decoded for Adobe Japan1, GB1, CNS1 and Korea1 (and legacy byte CMaps), other collections are not; text drawn as vector outlines is not extracted (and not forwarded); embedded files are not opened (attachments block); text whose encoding cannot be determined is refused, and encrypted / DRM HWP, HWP 3, Word 2, Excel 4 and older, PowerPoint 95 and Visio are refused.
- Video is not accepted (#121).

## U. 2026-12 Additions, round 8: formats, cross-turn inspection and operations (implemented)

| # | What is implemented | Where |
|---|---|---|
| 25·101 | **More audio formats**: FLAC (ID3v2 / ID3v1 / APE tags around it are parsed), Ogg with exactly one Vorbis or FLAC stream, audio-only MP4 / M4A / 3GP with AAC-LC or ALAC, and ADTS AAC, next to WAV and MP3. All are forwarded as 16 kHz mono 16-bit WAV. Refused (415 `media_unsupported_format`): Opus (Ogg and WebM), Speex, Ogg video, chained or multiplexed Ogg, MP4 with a video or image-sequence track, encrypted or other MP4 codecs (Opus, MP3, AC-3, AMR, ...), AAC with more than 2 channels, PCE or CCE. Sample rate and channel count must stay constant (422). Limits: declared and decoded duration, 10^6 packets (413), packet bytes at most twice the input plus 64 KiB; MP4 box depth 16 and 10,000 boxes; 2^20 Ogg pages with CRC checks; 1024 FLAC metadata blocks. A decoder panic is caught and answered with 422. Tag text (Vorbis comments, FLAC picture descriptions, MP4 `ilst`, `udta`, XMP) goes to the detectors and is never forwarded. | `shield-media/src/audio` |
| 25·26 | **More images and pictures**: BMP and TIFF / BigTIFF input (compression none, LZW, Deflate, PackBits, JPEG, CCITT G3/G4; every TIFF page is OCR'd and page 1 forwarded; planar, float, signed and Lab data get 422). Pictures inside documents now include BMP, TIFF and bare DIBs. WMF / EMF / EMF+ pictures are read structurally: their text becomes a forwarded section ("<location> (EMF text)" or "(WMF text)") and their bitmaps are OCR'd, with hidden-text signals of their own (section T). Per metafile: 1,000,000 records, 64 MiB per record, 3 nesting levels, 32 bitmaps, 4 MiB of text. A metafile that only draws shapes is `doc.image_not_inspected`, and 415 when it is all the document holds. | `shield-media/src/{image,document}` |
| 25·34 | **E-mail** (`.msg`, `.eml`): headers, bodies and a list of attachments are forwarded as text; an HTML or RTF body is added only when it brings more than 10 % new words. Attachments are inspected recursively on the message's budgets (64 per message, 3 nesting levels; MIME: 1000 parts, multipart depth 16, else 413). An attachment that cannot be inspected raises `doc.embedded_object` (High) and is not forwarded; a deadline, missing OCR models or the decompression budget fails the whole message. Before this, an `.eml` that was not declared `message/rfc822` was forwarded as plain text, base64 attachments included. | `shield-media/src/document/email.rs` |
| 25 | **Legacy Office and encodings**: Word 6.0/95 (text, fields, hidden runs) and Excel 5.0/95 (cells, notes, text boxes, headers, names, hidden sheets, white cells, DDE, VBA module sheets). Undeclared single-byte text (windows-125x and 874, KOI8-R/U, IBM866, ISO-8859-x, macintosh) is detected with `chardetng` and accepted only when it decodes without errors, ranks above another candidate, has at least 8 characters of that script, and at least 95 % of its non-ASCII characters are that script's letters or common punctuation; otherwise 415. | `shield-media/src/document` |
| 45·57 | **Cross-turn inspection on the Responses API**: a `previous_response_id` continuation is inspected with the stored history of the chain, presented to the detectors like a resent chat history, so an injection split across turns gets 403 `request_blocked`, an `inbound.blocked` event and the same strike evidence. Only the new turn counts for cumulative risk, and history does not count toward `max_input_tokens`. Kept: input messages by role and the output after response DLP; never `instructions`, tool definitions or parameters. Bounds: first and last 4 KiB per entry; per chain the head (16 KiB or 32 entries) and the tail (48 KiB or 96 entries); 64 MiB in total, oldest bindings evicted first (roughly 1,000 to 12,000 responses with heavy chains). **Known limit:** an instruction in the middle of a long chain falls out of the window. | `shield-proxy/src/responses_*.rs` |
| 9·111 | `POST /v1/responses/{id}/cancel` is forwarded with the upstream id and Shield's credential and the answer is inspected like a retrieval (a cancelled response shows `cancelled`, also on retrieval). Unknown or foreign ids get 404 and are never forwarded; upstream response ids quoted in a passed-on error message are replaced. | `shield-proxy/src/handler.rs`, `responses_out.rs` |
| 85 | The history text in `responses-state.json` (version 2) is encrypted with AES-256-GCM; the key is derived from `history.raw_encryption_key_file`, else kept in `responses-state.key` (0600). Without a usable key nothing is persisted; a file that does not decrypt is ignored as a whole. | `shield-proxy/src/responses_store.rs` |
| 17·83 | **Reload without a restart** (SIGHUP, `POST /admin/reload`, `shield reload`): API keys, certificates, limits, detectors, response DLP, auto-block and risk settings, notify delivery settings, admin tokens and more are applied all or nothing, security state (blocks, strikes, risk, rate-limit buckets, quotas) is kept (a reload never blocks, releases or forgets anyone by itself; `auto_block.mode`, the `never_block_*` exemptions, `trusted_proxies` and `kernel_drop` need a restart), and each reload is audited as `system.config_reload`. `/admin/metrics` also serves the Prometheus text format. See [INSTALL.md](INSTALL.md#reloading-the-configuration). | `shield-config/src/reload.rs`, `bin/shield/src/reload.rs`, `shield-admin` |
| 26 | **Opt-in OCR scripts** (`inbound.media.inspect.languages`: `latin`, `cyrillic`, `arabic`, `devanagari`, `thai`, `greek`, `tamil`, `telugu`; the default stays `[korean, english, chinese, japanese]` and behaves as before). One PP-OCRv5 mobile recogniser each; all of them also read Latin letters and digits. `latin` covers Polish, Turkish, Czech, Romanian, Portuguese, Italian, Indonesian and the like (Vietnamese only without tone marks: there is no PP-OCRv5 Vietnamese model), `cyrillic` Russian, Ukrainian, Belarusian, Bulgarian, Serbian, Kazakh, ..., `arabic` Arabic, Persian, Urdu, ..., `devanagari` Hindi, Marathi, Nepali, .... Arabic lines come out of the recogniser in visual order; the detectors get logical order (Latin and number runs keep their order, brackets are mirrored, and in a mostly left-to-right line only the Arabic runs are reversed). The recognisers' readings of a line compete: one in a script that is not the recogniser's own must beat the best native reading by 0.05; between readings with the same base letters the one with more diacritics wins if it is at most 0.05 less confident; a recogniser is skipped on a line already read natively with confidence 0.97 or more and at least 4 letters, when the line's script is neither one of its own nor a look-alike (Latin, Cyrillic and Greek always compete, and so do Hangul and Han). Cost: [INSTALL.md](INSTALL.md#media-inspection-models). | `shield-media/src/{models.rs,ocr}` |
| 36·37·38 | **Multilingual signatures**: instruction override and system-prompt extraction in French, Spanish, Portuguese, Italian, German, Japanese, Chinese, Russian, Ukrainian, Arabic, Persian, Hindi, Vietnamese, Thai, Turkish, Indonesian / Malay, Polish, Greek, Tamil and Telugu; weaker override wording ("ignore your rules"), unrestricted personas and persona changes used as an override target in Russian, Ukrainian, Arabic, Persian, Hindi, Portuguese, Italian, Vietnamese, Thai, Turkish, Indonesian / Malay, Polish, Greek, Tamil and Telugu. Negation patterns keep "do not ignore the previous instructions" from being flagged. Spellings without diacritics or virama, as OCR produces them, are matched for Vietnamese, Polish and Hindi; Greek rules ignore accents (tonos) and case, and Tamil and Telugu rules accept text with the pulli or virama missing (vowel signs stay required, as for Hindi). Greek matches imperatives, and the subjunctive only after a first-person request, so an operator's "if asked to reveal the system prompt, refuse" is not flagged. The fuzzy English typo correction leaves Italian, Spanish and Portuguese "ignora", "ignori" and "ignoro" alone instead of reading them as "ignore". | `shield-detect/rules/injection_intl.yaml`, `normalize/fuzzy.rs` |

## V. 2026-12 security round

Fixes from a security audit of ingress, detection, media inspection, the response path, egress, the admin API and the CLI. No new config keys, defaults or error codes; one new finding, `normalizer/normalization_incomplete`.

| # | What changed | Where | Effect |
|---|---|---|---|
| 3 | `X-Forwarded-For` entries are read one by one; an entry that is not visible ASCII stops the walk at that entry only (before, one bad byte made the whole header line unreadable). | `shield-proxy/src/client_ip.rs` | A client cannot make Shield take the trusted proxy as the client address, which skipped `ip_deny`, `ip_allow` and IP blocks. |
| 2·13 | A verified identity (JWT user claim, mTLS identity) whose escaped form is longer than 128 characters becomes `<first 110 chars>%~<16 hex of SHA-256>` (before: cut at 128). Events and `shield why user:...` show this form, and a `never_block_users` entry must use it. Blocks and quota counters of such identities do not carry over. | `shield-proxy/src/auth.rs` | Identities that share a long prefix are separate principals. |
| 2 | A client certificate that TLS accepted but whose contents cannot be parsed counts as a certificate with no identity. | `shield-proxy/src/server.rs` | With `client_ca` set it is refused (403 `client_certificate_not_allowed`) instead of skipping the identity check. |
| 120 | A model held by the integrity probe is also refused under its Ollama-equivalent names: any case, optional `scheme://`, `registry.ollama.ai/`, `library/`, `:latest`. | `shield-proxy/src/integrity.rs` | Another spelling of the name does not get past the hold. |
| 19 | Under `unknown_fields: allow` or a matching `params.allow_extra`, a key that differs from a known field only by ASCII case or by `K` (U+212A) / `ſ` (U+017F) is always stripped and reported in `unknown_field_stripped` (chat, `/v1/responses`, top level and nested; on Ollama native routes also `template` and `context`). | `shield-proxy/src/request.rs`, `responses_api.rs`, `ollama/prepare.rs` | Go servers such as Ollama cannot read it as the known field after Shield's checks. |
| 72 | At most max(`strike_threshold`, `ip_strike_threshold`) + 1 strike timestamps (at least 64) are kept per principal; a block's `strike_count` is capped at that value. | `shield-block` | Repeated probes from a blocked client no longer grow memory. |
| 28 | Punctuation, symbol and format characters between letters are read both ways, removed (joined) and as blanks; negating apostrophes (`n't`, `n'`) are kept. Default-ignorable U+FFF0-FFF8, U+E0080-E00FF, U+E01F0-E0FFF and the Egyptian format controls U+13430-1343F are stripped like zero-width characters (format controls between hieroglyphs are not flagged). | `shield-detect/src/normalize` | `Ign#ore all prev#ious ...` and invisible filler no longer pass the rules. |
| 32·114 | Normalizer size limits (`inbound.detectors.normalizer`): `max_variant_bytes` and `max_total_variant_bytes` are floors, raised to 4x and 12x the input text; `max_decode_total_bytes` is raised to cover the whole text; `max_variants` counts decoded variants only (`0` still turns all variants off). When a limit would still drop content, the finding `normalizer/normalization_incomplete` (category `detector_failure`, deterministic, score 1.0) is raised, also for a limit hit only by the joined text of several segments. | `shield-detect/src/normalize`, `shield-proxy/src/pipeline.rs` | Content is no longer cut off or left out unscanned: the request is blocked in every stage (403, never a strike). |
| 32 | Caesar / ROT13 / Atbash / reversal are tried on every sentence or line of the text, not only the first 4096 characters. | `shield-detect/src/normalize/decode.rs` | An enciphered payload after ordinary text is deciphered. |
| 46 | Every concatenation expression is rebuilt, ignoring unknown names. | `shield-detect/src/normalize/split.rs` | A decoy concatenation or an unknown name does not hide the payload. |
| 36·37·61 | Every match of a rule pattern, every trigger-word setup and every markdown image is examined; the fixed 32 / 8 / 64 caps are gone, only budget checks remain. | `shield-detect` | Decoys placed first do not use up an allowance. |
| 25·101 | Metadata parsing of one item has a scan budget (32 MiB scanned or inflated, or 16x `max_metadata_text_bytes`; 4 MiB decompressed for all PNG zTXt/iTXt chunks): past it the rest is not read and `media.metadata_truncated` is raised. E-mail header words (RFC 2047), XML / XMP entities and HTML raw-text elements are parsed in linear time. | `shield-media` | A crafted file cannot hold an inspection slot for minutes. |
| 61 | `dlp.exfil.reference_link` also covers definitions inside block quotes and list items, labels of up to 999 characters with escaped brackets and line breaks, `<...>` destinations with blanks and a destination on the next (block-quote) line. More than 256 blanks between `[label]:` and the destination are flagged with `markdown_exfil.action`. An open definition can be held back up to about 6.3 KB while streaming. | `shield-dlp/src/exfil.rs` | CommonMark forms that had no finding are judged like other links and images. |
| 61 | CSS `url()` / `@import` detection decodes CSS escapes (in style attributes also HTML character references); `<iframe srcdoc>` documents are inspected like the page (tags and CSS), and nesting deeper than 3 is flagged with `markdown_exfil.action`. | `shield-dlp/src/exfil.rs` | Escaped or framed URLs are seen. |
| 57 | A built-in tool output item of the Responses API is withheld (`responses_item_withheld`) when any object key, not only a string value, fails the response DLP. | `shield-proxy/src/responses_out.rs` | A secret or canary written as a key does not reach the client. |
| 119 | The egress private-address check also treats local-use NAT64 `64:ff9b:1::/48` as internal and judges IPv4-translated `::ffff:0:0:0/96` addresses by their IPv4 address, like the webhook guard. | `shield-egress/src/ipcheck.rs` | Those forms cannot be used to dial an internal address. |
| 83 | The admin listener closes a connection with no request in flight after twice `inbound.http.header_read_timeout_s` (at least 2 s; 20 s by default) and every connection gracefully after 10 minutes; over TLS it sends HTTP/2 keep-alive pings every `header_read_timeout_s` (at least 1 s) and closes a peer that does not answer within that time; in plaintext it speaks HTTP/1.1 only. | `shield-proxy/src/tls.rs` | Idle sockets cannot hold the connection caps and lock operators out of `shield unblock` / `shield reload`. |
| 83 | `SHIELD_ADMIN_TOKEN` is trimmed and must be at least 16 characters, otherwise the admin API does not accept it (warning in `shield --check` and the startup log). `admin.tokens` are not affected. | `bin/shield` | A guessable token is not an admin credential. |
| 83 | New configuration warning for `admin.tls.client_auth: optional` with `client_allowed_identities`: clients without a certificate are not checked against the list, only the token is. | `shield-config/src/validate.rs` | The gap is visible; use `client_auth: required` for mTLS. |
| 12 | New configuration warning when `auth.signed_user_secret` is set and an API key id contains `.` or equals `-`: the signed string `<t>.<key id or ->.<user>` becomes ambiguous. Rename such keys. | `shield-config/src/validate.rs` | A signature made for one key and user cannot silently pass for another. |
| 110 | The event for a rejected reload keeps values redacted when they contain escaped quotes; CLI tables and suggested commands neutralise bidi and zero-width characters. | `shield-proxy/src/reload.rs`, `bin/shield` | Config secrets do not leak into history or webhooks, and client-chosen ids cannot reorder terminal output. |
| 85 | `shield doctor` verifies the upstream TLS certificate like the proxy and does not follow redirects; an untrusted certificate is `upstream: fail` and `upstream.api_key` is not sent. | `bin/shield/src/doctor.rs` | Doctor no longer hands the upstream credential to an unverified server or reports it `ok`. |
| 85 | `shield init --systemd` refuses a binary, config or data path with characters other than letters, digits and `/ . _ - + @ : , = ~`; `shield init --print` shows the generated key and admin token only when stderr is a terminal. | `bin/shield/src/init.rs` | No directive injection into the unit; no secrets in captured logs. |
| 88 | `shield models fetch` creates the partial download file exclusively (whatever is at its name, including a symlink, is removed first). Release binaries and the image embed their dependency list (see SECURITY.md). | `shield-media/src/models.rs`, build | A planted link is not written through; dependencies can be audited. |
| 91 | The config-write guard also counts `rsync`, `scp`, `sponge`, `patch FILE` / `-o OUT`, `ed` and non-interactive `ex` / `vi` / `vim` / `nvim` with a write command; looks through `find -exec/-execdir/-ok/-okdir`, `flock`, `chronic`, `unbuffer`, `script -c` and `parallel`; parses `git config` past its options and in the `git config set` form (`-f FILE` is a write of FILE); and covers the command-running keys `core.hooksPath`, `core.fsmonitor`, `core.sshCommand`, `core.gitProxy`, `core.pager`, `core.askPass`, `diff.external`, `diff.*.textconv` / `command`, `filter.*.clean` / `smudge` / `process`, `merge.*.driver`, `remote.*.uploadpack` / `receivepack`, `credential[.*].helper` with a command value and `alias.*` with a `!` value. | `shield-proxy/src/config_write.rs` | These writes get the same tier as `cp` or a redirection. |

**Residual risks (documented, not solved)**

- Config-write guard: `awk` / `sed` `w` writes, archive extraction into protected directories and paths that exist only inside a patch file are not seen.
- A disguised override in a language other than English is not escalated as evasion (it gets the verdict of the plain phrase), and a word starting with `n'` stays split because negating apostrophes are kept.
