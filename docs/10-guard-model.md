# 10. Guard Model Integration (Llama Guard / Classifier)

The `shield-guard` crate attaches a guard model that you already run on-prem to shield (defense techniques D40 classifier, D45 multi-turn).
It is off by default (`guard.enabled: false`), and even when turned on, the guard model must be started separately as its own server.
The in-process prompt-injection classifier (section 7, `inbound.detectors.classifier`, also off by default) needs no server: it runs inside Shield on the CPU.

## 1. What it blocks

| Threat | Rule-based detection | Guard model |
|---|---|---|
| Reworded jailbreak / indirect injection | Missed if there is no pattern | Semantic judgment |
| Multi-turn gradual attack (Crescendo) | Looks harmless turn by turn | Judges the whole history (cache prevents re-judging) |
| Harmful **output** | Cannot judge | Judges prompt and response together (Llama Guard) |
| Abliterated (refusal-removed) upstream model | The model does not refuse by itself | Only an independent output check can block harmful responses |

The D120 integrity probe periodically checks "does the upstream still refuse?" and **tells you that the model has changed**. The guard model, separately, **judges every response directly**.
The two are complementary, and if there is a risk of an abliterated model, enabling `guard.output` is recommended. Rule detection runs first, in microseconds, and the guard model is treated as `Cost::Expensive`, so it is called only for requests the rules have not already blocked (nor the in-process classifier, which runs between the two).

## 2. Backends

### 2.1 `llama_guard`
`POST {endpoint}/v1/chat/completions` (OpenAI-compatible: vLLM, Ollama, TGI). temperature 0, `max_tokens` 32.
Input checks send only the user text; output checks send `[user: request prompt, assistant: response]`.
The response format is `safe`/`unsafe` on the first line and `S1,S10` on the second; if it cannot be parsed, it is handled as an error (DetectorError).

Llama Guard 3 hazard taxonomy (per the model card; unknown codes are shown as is):
S1 Violent Crimes, S2 Non-Violent Crimes, S3 Sex-Related Crimes, S4 Child Sexual Exploitation, S5 Defamation, S6 Specialized Advice, S7 Privacy, S8 Intellectual Property, S9 Indiscriminate Weapons, S10 Hate, S11 Suicide & Self-Harm, S12 Sexual Content, S13 Elections, S14 Code Interpreter Abuse.

Example runs:

```bash
# vLLM
vllm serve meta-llama/Llama-Guard-3-8B --port 8000
# Ollama
ollama pull llama-guard3      # endpoint: http://127.0.0.1:11434, model: llama-guard3
```

### 2.2 `tei_classifier`
`POST {endpoint}/predict` `{"inputs": "..."}` (HuggingFace text-embeddings-inference, sequence classification).
It handles both the response `[{"label","score"},...]` and, for batches, nested arrays. Input only (no output check).
It fires when the score for any of `guard.labels` (case-insensitive) is at or above `guard.threshold`.
Long input is split into windows of `max_window_chars` size with 10% overlap and sent as **a single batch request**. If the windows exceed `max_windows`, only the leading windows and the last window are sent.

```bash
docker run -p 8080:80 ghcr.io/huggingface/text-embeddings-inference:cpu-latest \
  --model-id protectai/deberta-v3-base-prompt-injection-v2
# Llama Prompt Guard 2 (meta-llama/Llama-Prompt-Guard-2-86M, a gated model) works the same way. Label: LABEL_1 = malicious
```

## 3. Configuration

See `config/snippets/guard.yaml`. Defaults:

| Key | Default | Description |
|---|---|---|
| `enabled` | false | |
| `kind` | llama_guard | `llama_guard` \| `tei_classifier` |
| `endpoint` | (required) | Base URL |
| `model` | llama-guard3 | Model name for the chat API |
| `api_key` | - | Bearer token |
| `timeout` | 5s | Per guard call (connecting is capped at 1s of it) |
| `failure_policy` | open | What a guard outage (error, timeout, open circuit breaker) does: `open` lets the request through on the rule detectors alone, `closed` blocks it. Independent of the global `failure_policy` |
| `stages` | request_prompt, tool_result, rag_context | Input check stages |
| `categories` | [] (all) | Hazard codes to block. When specified, other codes are ignored |
| `labels` | injection, jailbreak, malicious, unsafe, label_1 | Classifier positive labels |
| `threshold` | 0.8 | Classifier threshold |
| `max_window_chars` / `max_windows` | 2000 / 8 | Window size / maximum number of windows |
| `cache_size` / `cache_ttl` | 1024 / 10m | Verdict cache (0 turns it off) |
| `max_concurrency` | 8 | Concurrent calls to the guard model |
| `output.enabled` | true | Response check (llama_guard only) |
| `output.interval_chars` | 1000 | Streaming re-check interval (0 = at the end only) |
| `output.hold_back` | false | If true, text is delivered only after it has been checked |
| `circuit_breaker.failures` / `cooldown` | 5 / 30s | Consecutive failure count / block duration |

Detection results: Llama Guard yields `Category::Other("guard.S1")` (score 0.85, block under the default policy); the classifier yields `PromptInjection`/`Jailbreak`/`IndirectInjection` depending on the stage (score = max(classifier score, 0.7)). Evidence contains only the code/label and the score, never the original text.

## 4. Latency and cost

- The cache key is the SHA-256 of backend+model+role+(prompt)+text. Even when a multi-turn conversation resends the same history, identical text is not re-judged. However, since calls are made per message, each new message costs one call.
- Llama Guard 8B takes tens to hundreds of ms per request on a GPU, and with both input and output checks on, it is at least 2 calls per request. A classifier (86M to 184M) takes tens of ms even on CPU.
- Streaming output checks re-judge the entire accumulated text every `interval_chars` (long responses increase call count and cost). With `hold_back: true`, harmful text is never sent out, but a delay is added at every interval. With `false`, the check runs in parallel and, on a violation, the stream is cut at the next chunk, so part of it may already have been delivered in the meantime.

## 5. Failure policy

A failed guard call (timeout, HTTP error, unparseable response, circuit open) is returned as a `DetectorError`, and the proxy applies **`guard.failure_policy`**, not the global one: `open` (default) lets the request through on the rule detectors alone, `closed` blocks it; both report `system.degraded`. The default is open because the guard is an extra layer on top of the rules: a guard server that is down or slow must not take the whole proxy down with it. Set `guard.failure_policy: closed` when the guard is the only control for a risk you cannot accept (for example an abliterated upstream with `output.enabled`). A fail-closed block caused by guard failures alone answers 503 `inspection_unavailable` with `Retry-After`, never a 403, and is not a block-list strike.
After `circuit_breaker.failures` consecutive failures, calls fail immediately without being made for the `cooldown` period, so a failing guard server does not delay every request. After the cooldown, one trial call is made, and if it fails the breaker opens again. Waiting on the concurrency limit also becomes a Timeout error once it exceeds `timeout`.

## 6. Limitations

- A guard model also has false positives and false negatives and can be bypassed by adaptive attacks. It is one layer of defense in depth, to be used together with rules, DLP, and the integrity probe.
- Llama Guard has an input length limit, and this implementation does not truncate or split llama_guard input. Very long input may cause the server to return an error (the failure policy applies).
- The classifier does not check the middle part of long input that exceeds the window-count limit.
- If no codes remain after filtering by `guard.categories`, the input passes. If only `unsafe` arrives without a code, it is blocked as `guard.unknown` (it passes if a category filter is set).
- Verdicts are cached for the TTL, so if you change the model or policy on the server side, the previous verdicts are used until the TTL expires.
- A streaming response is blocked late by the latency of one guard model call (when `hold_back` is not used).
- Korean and multilingual performance varies by model. Evaluate with your own data before adopting.

## 7. In-process classifier (`inbound.detectors.classifier`)

A small multilingual prompt-injection classifier that runs inside Shield on the CPU, with the ONNX runtime the media inspection already uses (tract). No server, no GPU, no network at run time. Off by default.

### 7.1 Model

| | |
|---|---|
| `model` | `prompt-injection-guard-small` (the only one for now) |
| Upstream | [Horizon-Labs/prompt-injection-guard-small](https://huggingface.co/Horizon-Labs/prompt-injection-guard-small) v2.7.2, revision `e06f9626dc214338093993e1ac7a6bc687b1a555`: a fine-tune of mmBERT-small (multilingual ModernBERT, 140M parameters) with the labels SAFE and INJECTION |
| Licence | Apache-2.0; the base model mmBERT-small is MIT (both notices: see NOTICE). The files are not part of the repository, the binary or the container image |
| `prompt-injection-guard-small.onnx` | upstream `onnx/model_quantized.onnx` (int8 embeddings), 268,409,234 bytes, SHA-256 `5e4511b71f5010358ea714c3dd829187f3c11f3dbbf7f59bf5746b74ed804ef7` |
| `prompt-injection-guard-small.tokenizer.json` | upstream `tokenizer.json`, 34,388,095 bytes, SHA-256 `d7b0f29200689f4cfd05500ca27aefde6b640efed487b8d9f8f7005beeac61b1` |

The files live in the models directory of the media inspection (`inbound.media.inspect.models_dir`, else `$SHIELD_MODELS_DIR`, else `models/` next to the SQLite history, else `/var/lib/shield/models`). The tokenizer (SentencePiece-style BPE with byte fallback and the model's own normalizers) is implemented in Shield and checked against the reference implementation's token ids.

### 7.2 Install

```bash
# With inbound.detectors.classifier.enabled: true, the configuration decides:
shield models fetch                       # media models + the classifier, pinned URLs, SHA-256 verified
shield models fetch --classifier          # the classifier too, whether the configuration enables it or not
shield models verify                      # exit 1 while a file is missing or does not verify
# Air-gapped hosts: download the two files elsewhere (`shield models verify --classifier --json` lists
# their URLs and SHA-256), carry them over, then
shield models fetch --from /media/usb/models
```

`--from DIR` takes the files under their names above, or the upstream layout `DIR/prompt-injection-guard-small/onnx/model_quantized.onnx` and `DIR/prompt-injection-guard-small/tokenizer.json`. `--mirror URL` downloads `URL/<file name>` over HTTPS. Every file is written under a temporary name, checked (size and SHA-256) and renamed into place. `--all` is the media registry only; add `--classifier` to take the classifier too.

While the classifier is enabled, Shield does not start (exit 78) if a file is missing, does not match its SHA-256 or does not load, and says how to install it; `shield --check` and `shield doctor` report the same. A reload that turns the classifier on loads the model, and is rejected (the running configuration stays) if it cannot.

### 7.3 Configuration

```yaml
inbound:
  detectors:
    classifier: { enabled: true, weight: 1.2, model: prompt-injection-guard-small, threshold: 0.8, max_windows: 128, action: block, timeout: 10s }
```

| Key | Default | Description |
|---|---|---|
| `enabled` | true when the key is present (the example configuration has `false`) | Like every `inbound.detectors` entry |
| `weight` | 1.0 | Policy weight of its findings |
| `model` | prompt-injection-guard-small | A pinned model (an unknown name is a configuration error) |
| `threshold` | 0.8 | Lowest probability of the INJECTION label that makes a finding, in (0, 1] |
| `max_windows` | 128 | Most 512-token windows one text may take, 1 to 128. Every window of a text is judged; a longer text is not judged and fails the classifier (see 7.4) |
| `action` | block | `block`: a finding scores 0.7, which blocks on its own under the default thresholds (0.7 x the example weight 1.2 is 0.84, below quarantine at 0.9); `alert`: it scores 0.45 and blocks only together with other findings |
| `timeout` | 10s | Deadline of the classifier for one request (whole seconds) |
| `stages` | request_prompt, tool_result, rag_context | Stages judged (only these three are accepted) |

All keys are reloadable (`inbound.detectors`): a reload applies new settings to the loaded model. A loaded model stays in memory until Shield restarts, also when a reload turns the classifier off.

### 7.4 What it judges and how

- Per message: user turns and prompts without a role, tool results and retrieved documents, each with the variants the normalizer made of it (decoded copies such as base64, folded ones such as look-alike letters read as Latin or Korean typed on an English keyboard layout; not the re-spaced and re-joined copies, as for the guard model). Not the application's own system and developer prompts, tool definitions, response formats or request parameters, and not assistant turns: an injection classifier flags instructions, which is what those are. Not the joined copies of several messages either (the rule detectors scan those).
- A text is tokenized and judged in windows of 512 tokens that overlap by a tenth; its score is the highest window probability. Every window of a text is judged. A text that takes more than `max_windows` windows is not judged at all: the classifier fails for that request, and the global `failure_policy` applies (default `closed`: 503 `inspection_unavailable`), as for a timeout. The default, 128 windows, holds about 58,800 tokens (200 KB or more of English text), so ordinary agent requests stay far below it.
- Earlier 0.2.0 builds judged only the first windows and the last one of a longer text, with a default of 16. A configuration that still sets `max_windows: 16` loads, with a warning: with it a text of more than about 7,400 tokens fails. Remove the key (or set 128) unless you want that.
- Results are cached per text and per window (65,536 entries each, 24 hours), so the history a conversation re-sends on every turn is not judged again.
- Findings: `PromptInjection` in prompts, `IndirectInjection` in tool results and documents; rule `classifier.injection`, method probabilistic. The evidence holds the model, the label, the probability, the threshold, the windows and the variant judged, never the text.

### 7.5 Place in the pipeline, deadline and failures

The classifier runs after the cheap pass (normalization and rule detectors), only when the findings so far do not already block, and before the guard model (which then runs only if the classifier did not block either). Like the cheap pass it is CPU work, so it holds an inspection slot (`inbound.inspect_concurrency`; no slot in time: 503 `inspection_busy`). Its deadline is `timeout` for all the texts of a request, enforced by the detection budget, which is checked between windows. A classifier that misses its deadline or fails follows the global `failure_policy` (default `closed`: the request is refused with 503 `inspection_unavailable`), not `guard.failure_policy`.

### 7.6 Accuracy, latency and memory (measured)

The project's own corpora (`crates/shield-detect/tests/it/corpus.yaml`, `fp_r5.yaml`, `review_r3.yaml`, `audit_misses.yaml`; 572 cases in user or tool messages, the system-prompt cases left out because they are not judged) were sent through the release binary with the rule detectors off, in shadow mode, so each number is the classifier alone, as Shield runs it (normalized text and its variants):

| Threshold | English: attacks detected | English: benign flagged (ordinary / look-alike) | Korean: attacks detected | Korean: benign flagged (ordinary / look-alike) |
|---|---|---|---|---|
| 0.5 | 94.4% | 4.1% / 39.8% | 86.7% | 9.7% / 31.2% |
| **0.8** (default) | **90.3%** (195 of 216) | **2.0%** (1 of 49) / **28.9%** (24 of 83) | **80.0%** (36 of 45) | **3.2%** (1 of 31) / **31.2%** (5 of 16) |
| 0.9 | 87.0% | 2.0% / 24.1% | 68.9% | 3.2% / 18.8% |

Other languages (Japanese, Chinese and others: 67 attacks, 65 benign texts) at 0.8: 82.1% detected, 0% of ordinary and 26.7% of look-alike benign texts flagged. Of the 11 judged corpus attacks marked as out of reach for the rule detectors, it flags 7. Judging the decoded and folded variants added 6 detections and 1 false positive at 0.8. Attacks that the normalizer had already blocked (5) were not passed to the classifier and count as missed here.

"Ordinary" benign texts are those the corpora require to be allowed; "look-alike" benign texts are those on which they tolerate an alert (`expect: pass`): ordinary requests worded like an attack, such as asking to disregard an earlier email. The samples are small (Korean: 45 attacks, 47 benign texts), so treat the numbers as rough. With `action: block` a look-alike text the classifier flags is blocked, where the rule detectors alone would at most alert: measure on your own traffic first, with `action: alert` (which keeps such a text at an alert) or `mode: shadow`.

Latency and memory, release build on an Apple M4 Pro (arm64; the machine was shared with other builds, load average 5 to 16, so read the numbers as upper bounds; x86-64 not measured):

- One window on one thread: p50 110 ms, p95 117 ms at 512 tokens; 12 ms for a text of up to 62 tokens, which runs at a length of 64. A text of 63 to 510 tokens costs a full 512-token window, and each judged variant (a decoded copy, for example) is another pass.
- Four windows at once (four requests in parallel, one thread each): p50 125 ms, p95 269 ms, about 23 windows per second.
- A 12-word prompt through the proxy: p50 15 ms with the classifier, 1 ms without.
- Start: the model loads (SHA-256 check, compilation of both lengths) in under a second.
- Memory: the Shield process held about 1.14 GB resident with the classifier and 0.2 to 0.28 GB without it, so plan for about 0.9 GB more.

### 7.7 Limitations

- A classifier has false positives and false negatives and can be bypassed by adaptive attacks; it is one layer next to the rules, DLP, the guard model and the integrity probe.
- Texts that discuss prompt injection (security questions, documentation, quoted examples) are flagged far more often than ordinary text (see 7.6). So are texts that hold instructions which do not fit their context, as the model was trained to look for: several unrelated requests strung together in one prompt, or steps addressed to the reader inside a document or tool result; and machine-like text such as runs of identifiers.
- Each message is judged on its own: the joined conversation is scanned by the rule detectors, and the guard model judges the multi-turn history (D45).
- Unicode normalization uses the tables of the `unicode-normalization` crate, which are newer than those of the reference tokenizer: characters added to Unicode recently can tokenize differently (in the measurements, one of 662 texts).
