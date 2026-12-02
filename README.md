# LLM Shield

A **Rust security proxy** that sits in front of on-prem LLMs (vLLM, Ollama, llama.cpp, TGI, and any other OpenAI-compatible API).

- **Blocks attacks automatically**: detects and blocks prompt injection, jailbreaks, protocol attacks, and resource abuse.
- **Stops data from leaking out on its own**: response DLP, a default-deny egress guard, and request-context binding stop data from leaving when no request asked for it.
- **Alerts and history**: blocked events are sent to registered webhook hosts and stored in a tamper-evident (hash-chained) history database.

> **Status**: the proxy, inbound detection and policy, response DLP, history (hash chain), webhook alerts, auto-block, admin API, Egress Guard, guard-model integration (Llama Guard / TEI), tool-call guard, mTLS / JWT auth, and the `shield init` / `shield doctor` installer are implemented. See [08. Implementation](docs/08-implementation.md).

## Quick start

```sh
curl -fsSL https://raw.githubusercontent.com/qmdch1/llm-shield/main/install.sh | sh   # install
shield init --detect                                                                    # generate config and API key
shield --config ./shield.yaml                                                           # run (as root, use --systemd)
```

Then verify with `shield doctor --self-test` and point your clients' `base_url` at `http://<host>:8443/v1`. For Docker, building from source, and client examples, see the [install guide](docs/INSTALL.md).

## Install with an AI agent

Give the following prompt to an AI coding agent such as Claude Code, Codex, or Cursor. The agent follows the procedure in [AGENTS.md](AGENTS.md) (install, generate config, verify, report back) and asks you first before anything that affects the system, such as firewall changes or restarting your LLM server.

```text
Install https://github.com/qmdch1/llm-shield in front of the LLM on my server. Follow the AGENTS.md procedure.
```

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

End-to-end throughput measured with the bundled `shield-bench` harness (mock OpenAI-compatible upstream, 16 concurrent clients, release build).

| Scenario | Before | After |
|---|---|---|
| Chat | ~39k req/s | ~50k req/s (with mimalloc) |
| Streaming throughput | ~1,260 req/s | ~1,470 req/s |
| Streaming p99 latency | ~22 ms | ~15 ms |

Component speedups: streaming DLP inspection ~7.3×, history writes ~2.5×, input normalization 1.6–4.6×. Detection results are unchanged by the optimizations.

Reproduce:

```sh
cargo run --release -p shield-bench -- --scenario chat --concurrency 16 --duration 12
cargo run --release -p shield-bench -- --scenario stream --concurrency 16 --duration 12
```

## Documentation

Design documents are written in Korean.

| Document | Contents |
|---|---|
| [01. Overview and architecture](docs/01-overview-architecture.md) | Requirements, overall structure, core principles |
| [02. Features](docs/02-features.md) | Inbound Guard, Response DLP, Egress Guard, operations |
| [03. Rust design](docs/03-rust-design.md) | Workspace, crates, core traits, request flow |
| [04. Alerts and history](docs/04-notification-history.md) | Webhook API spec, host registration, history schema, block records |
| [05. Defense techniques](docs/05-defense-techniques.md) | 120 defense techniques (D1–D120), deterministic vs. probabilistic, rationale |
| [06. Auto-block](docs/06-auto-block.md) | Target selection, immediate-block signals, staged blocking |
| [07. Threat research](docs/07-threat-research.md) | Summary of the attack technique catalog |
| [08. Implementation](docs/08-implementation.md) | Crate layout, request processing order, extension points |
| [09. Egress Guard](docs/09-egress-guard.md) | Forward proxy, allowlist, DNS pinning, request binding, deployment |
| [10. Guard model](docs/10-guard-model.md) | Llama Guard / TEI classifier integration |
| [Install guide](docs/INSTALL.md) | Binary, Docker, source, client configuration, upgrade, uninstall |
| [AGENTS.md](AGENTS.md) | Install procedure for AI agents (English) |
| [Example config](config/shield.example.yaml) | Full configuration file example |

## Roadmap

| Stage | Scope |
|---|---|
| Done | Reverse proxy (incl. streaming), auth (API keys, mTLS, JWT), rate limits, rule detection, Korean PII / secret DLP, canaries, webhook alerts, history DB, auto-block, shadow mode, Egress Guard + request-context binding, nftables templates, guard models, tool-call guard, tenant prefix-cache isolation, stream shaping |
| Next | ONNX classifier, hot reload, Prometheus metrics |
| Later | Indirect-injection inspection, full DNS guard, admin UI, multi-tenant policies |

## License

[Apache License 2.0](LICENSE)
