# LLM Shield

A **Rust security proxy** that sits in front of on-prem LLMs (vLLM, Ollama, llama.cpp, TGI, and any other OpenAI-compatible API). Besides `/v1` chat, completions and embeddings it serves the OpenAI Responses API (`/v1/responses`, e.g. Codex CLI) and Ollama's native `/api/*` routes (`upstream.flavor: ollama`), and inspects image, audio and file input inside Shield before the model sees it.

- **Blocks attacks automatically**: detects and blocks prompt injection, jailbreaks, protocol attacks, and resource abuse.
- **Stops data from leaking out on its own**: response DLP, a default-deny egress guard, and request-context binding stop data from leaving when no request asked for it.
- **Inspects images, audio and files**: OCR (Korean + English) of images and scanned pages, speech-to-text of audio, hidden-text extraction of PDF/Office/OpenDocument/RTF files, all inside Shield and through the same detectors as typed text; the model receives only what was inspected (re-encoded image, normalised audio, extracted text), attacks are blocked and anything that cannot be inspected is refused. Needs about 1 GB of models: `shield models fetch` (the Docker image includes them).
- **Honest limits**: adversarial image and audio perturbations are only weakened, not removed; OCR reads Korean and English; video is refused. See [05, section T](docs/05-defense-techniques.md).
- **Alerts and history**: blocked events are sent to registered webhook hosts and stored in a tamper-evident (hash-chained) history database.

> **Status**: the proxy, inbound detection and policy, response DLP, history (hash chain), webhook alerts, auto-block, admin API, Egress Guard, guard-model integration (Llama Guard / TEI), tool-call guard, mTLS / JWT auth, and the one-command setup (`shield start`, `shield set`, `shield status`) are implemented. See [08. Implementation](docs/08-implementation.md). Upgrading from 0.1.0? Defaults and behaviour changed: read [Upgrading from 0.1.0](docs/INSTALL.md#upgrading-from-010) first.

## 1. Install

Run on the machine where your LLM server (Ollama, vLLM, llama.cpp, TGI, LM Studio, SGLang, any OpenAI-compatible API) runs. Shield finds it automatically: no ports or config files to write.

```sh
TAG=vX.Y.Z   # a released tag: https://github.com/qmdch1/llm-shield/releases (not `main`)
curl --proto '=https' --tlsv1.2 -fsSL "https://raw.githubusercontent.com/qmdch1/llm-shield/$TAG/install.sh" | sh -s -- --version "$TAG"   # install the shield binary
shield models fetch                                                                     # images/audio/files need the inspection models (about 1 GB; Docker image: included)
shield set alert https://hooks.slack.com/services/XXX                                  # (optional) where alerts go; Slack format is automatic
shield set input block                                                                  # (optional) attacks in requests: block (default) | alert | off
shield set output mask                                                                  # (optional) PII/secrets in responses: mask (default) | block | alert | off
shield start                                                                            # finds the LLM, creates the config, serves on :8443
```

`shield status` shows the settings and whether the LLM is reachable; `shield test alert` sends a test alert. After changing a setting while Shield is running, restart it (SIGHUP does not reload the config). `shield --check` runs the startup pre-flight and lists optional components that would disable themselves. If the LLM runs on another machine, point Shield at it once with `shield set upstream http://<host>:<port>`.

To let an AI coding agent (Claude Code, Codex, Cursor) do this for you: `Install https://github.com/qmdch1/llm-shield in front of the LLM on my server. Follow AGENTS.md.`

## 2. Connect

Point your apps at Shield instead of the LLM server: only the base URL changes (`http://<shield-host>:8443/v1`).

```python
from openai import OpenAI
client = OpenAI(base_url="http://<shield-host>:8443/v1", api_key="unused")
client.chat.completions.create(model="llama3", messages=[{"role": "user", "content": "hello"}])
```

```sh
export OPENAI_BASE_URL=http://<shield-host>:8443/v1        # most OpenAI-compatible tools read this
curl http://<shield-host>:8443/v1/chat/completions -H 'content-type: application/json' \
  -d '{"model":"llama3","messages":[{"role":"user","content":"hello"}]}'
```

Ollama clients that use the native API (`/api/chat`, ...) need `upstream.flavor: ollama` (written by `shield init --detect`; see the [install guide](docs/INSTALL.md)). Codex CLI uses `wire_api = "responses"`.

Make sure clients can no longer reach the LLM server directly (bind it to `127.0.0.1` or firewall its port); otherwise they can bypass Shield. Networking, TLS and client authentication are left to your infrastructure; see the [install guide](docs/INSTALL.md) for Docker, systemd, API keys and TLS.

## How it works

<p align="center">
  <picture>
    <source media="(prefers-reduced-motion: reduce)" srcset="docs/assets/flow-static.svg">
    <img src="docs/assets/flow.svg" alt="LLM Shield traffic flow: normal request, attack blocked with alert, response DLP, egress blocked, auto-quarantine" width="100%">
  </picture>
</p>

| # | Scene | Where in the flow | What happens |
|---|---|---|---|
| 01 | Normal request | Gate → Normalize → Detect → Policy → LLM → Response DLP | Only requests that pass auth, rate limits, schema checks, and detection are forwarded upstream |
| 02 | Attack blocked | Normalize → Detect → Policy | Injections hidden with base64, Unicode tricks, etc. are unwrapped by normalization and detected; 403 (reason not disclosed), history record, webhook alert |
| 03 | Response leak blocked | Response DLP | National ID / phone / card numbers, API keys, canaries, and system-prompt leaks in streaming responses are masked or blocked regardless of chunk boundaries |
| 04 | Unsolicited egress blocked | Egress Guard | Outbound traffic from the LLM server that does not match an in-flight request is blocked default-deny |
| 05 | Auto-block | Auto-block → Gate | As violation strikes accumulate, the target is chosen (user > API key > IP) and quarantined step by step; later requests are refused at the gate |

Every block event is first written to the History DB (SHA-256 hash chain), then delivered through an outbox to registered hosts as an HMAC-signed webhook.

## Performance

End-to-end results from the bundled `shield-bench` harness: full inspection pipeline (detection, policy, response DLP, history), mock OpenAI-compatible upstream, 16 concurrent clients, release build with mimalloc, Apple M4 Pro; median of three 10-second runs.

| Scenario | Throughput | p50 latency | p99 latency |
|---|---|---|---|
| Chat (2 KB response) | ~33,000 req/s | 0.49 ms | 0.73 ms |
| Streaming (4-char deltas, 2 KB) | ~2,000 req/s | 7.6 ms | 12.4 ms |
| Attack (blocked with 403) | ~83,000 req/s | 0.19 ms | 0.33 ms |

Streaming latency is the total for 512 deltas sent back to back by a zero-latency mock (about 15 µs of inspection per delta); against a real model generating tokens it adds only that per-token cost. The dangerous-code scanner in response DLP (D96, on by default in alert mode) accounts for about 5% of the chat figure.

Reproduce:

```sh
cargo run --release -p shield-bench --features mimalloc -- --scenario chat --concurrency 16 --duration 12
cargo run --release -p shield-bench --features mimalloc -- --scenario stream --concurrency 16 --duration 12
```

## Documentation

| Document | Contents |
|---|---|
| [01. Overview and architecture](docs/01-overview-architecture.md) | Requirements, overall structure, core principles |
| [02. Features](docs/02-features.md) | Inbound Guard, Response DLP, Egress Guard, operations |
| [03. Rust design](docs/03-rust-design.md) | Workspace, crates, core traits, request flow |
| [04. Alerts and history](docs/04-notification-history.md) | Webhook API spec, host registration, history schema, block records |
| [05. Defense techniques](docs/05-defense-techniques.md) | 120 defense techniques (D1–D120), deterministic vs. probabilistic, rationale |
| [06. Auto-block](docs/06-auto-block.md) | Target selection, what counts as a strike, shared IPs, immediate-block signals, staged blocking |
| [07. Threat research](docs/07-threat-research.md) | Summary of the attack technique catalog |
| [08. Implementation](docs/08-implementation.md) | Crate layout, request processing order, extension points |
| [09. Egress Guard](docs/09-egress-guard.md) | Forward proxy, allowlist, DNS pinning, request binding, deployment |
| [10. Guard model](docs/10-guard-model.md) | Llama Guard / TEI classifier integration |
| [Install guide](docs/INSTALL.md) | Binary, Docker, source, client configuration, shutdown and degraded mode, upgrade, uninstall |
| [Upgrading from 0.1.0](docs/INSTALL.md#upgrading-from-010) | Changed defaults, new error codes and behaviour changes operators must know |
| [AGENTS.md](AGENTS.md) | Install procedure for AI agents |
| [Example config](config/shield.example.yaml) | Full configuration file example |

## Roadmap

| Stage | Scope |
|---|---|
| Done | Reverse proxy (incl. streaming), auth (API keys, mTLS, JWT), rate limits, rule detection, Korean PII / secret DLP, canaries, webhook alerts, history DB, auto-block, shadow mode, Egress Guard + request-context binding, nftables templates, guard models, tool-call guard, tenant prefix-cache isolation, stream shaping, daily/monthly token quotas, dangerous-code output scanning, detection CPU budget, kernel-level drop of repeat attackers (nftables), admin TLS/mTLS, long-stream and large-context robustness (idle timeouts, SSE keepalives, 128k-context limits), strikes from attack evidence only, graceful degradation of optional components, Ollama native API, OpenAI Responses API, image/audio/file inspection (OCR, speech-to-text, document text extraction), special-token neutralization, gzip/deflate upstream decoding |
| Next | ONNX classifier, hot reload, Prometheus metrics |
| Later | Video inspection, indirect-injection inspection, full DNS guard, admin UI, multi-tenant policies |

## License

[Apache License 2.0](LICENSE)
