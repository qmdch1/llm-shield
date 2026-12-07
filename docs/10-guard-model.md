# 10. Guard Model Integration (Llama Guard / Classifier)

The `shield-guard` crate attaches a guard model that you already run on-prem to shield (defense techniques D40 classifier, D45 multi-turn).
It is off by default (`guard.enabled: false`), and even when turned on, the guard model must be started separately as its own server.

## 1. What it blocks

| Threat | Rule-based detection | Guard model |
|---|---|---|
| Reworded jailbreak / indirect injection | Missed if there is no pattern | Semantic judgment |
| Multi-turn gradual attack (Crescendo) | Looks harmless turn by turn | Judges the whole history (cache prevents re-judging) |
| Harmful **output** | Cannot judge | Judges prompt and response together (Llama Guard) |
| Abliterated (refusal-removed) upstream model | The model does not refuse by itself | Only an independent output check can block harmful responses |

The D120 integrity probe periodically checks "does the upstream still refuse?" and **tells you that the model has changed**. The guard model, separately, **judges every response directly**.
The two are complementary, and if there is a risk of an abliterated model, enabling `guard.output` is recommended. Rule detection runs first, in microseconds, and the guard model is treated as `Cost::Expensive`, so it is called only for requests the rules have not already blocked.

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
