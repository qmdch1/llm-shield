# LLM Shield

A **Rust security proxy** that sits in front of on-prem LLMs (vLLM, Ollama, llama.cpp, TGI, and any other OpenAI-compatible API).

- **Blocks attacks automatically**: detects and blocks prompt injection, jailbreaks, protocol attacks, and resource abuse.
- **Stops data from leaking out on its own**: response DLP, a default-deny egress guard, and request-context binding stop data from leaving when no request asked for it.
- **Alerts and history**: blocked events are sent to registered webhook hosts and stored in a tamper-evident (hash-chained) history database.

> **Status**: the proxy, inbound detection and policy, response DLP, history (hash chain), webhook alerts, auto-block, admin API, Egress Guard, guard-model integration (Llama Guard / TEI), tool-call guard, mTLS / JWT auth, and the one-command setup (`shield start`, `shield set`, `shield status`) are implemented. See [08. Implementation](docs/08-implementation.md).

## Quick start

Shield sits between your clients and the LLM server. The only thing you have to tell it is where the LLM is:

```sh
curl -fsSL https://raw.githubusercontent.com/qmdch1/llm-shield/main/install.sh | sh   # install
shield start --upstream http://127.0.0.1:11434                                          # run (creates ./shield.yaml on first run)
```

Point your clients' `base_url` at `http://<shield-host>:8443/v1` instead of the LLM server. Networking, port forwarding and client authentication are left to your infrastructure (enable API keys with `shield init` if you want Shield to check them).

Everything else is one command, no YAML editing:

```sh
shield set alert https://hooks.slack.com/services/...   # where alerts go (Slack format is detected automatically)
shield set input  block | alert | off                   # attacks in requests: block (default), only alert, or ignore
shield set output block | mask  | alert | off           # PII/secrets in responses: block, mask (default), only alert, or ignore
shield status                                           # one-screen summary, upstream reachability
shield test alert                                       # send a test event to every alert target
```

Restart Shield after a change (`systemctl restart shield`, or run `shield start` again). For Docker, systemd, building from source and client examples, see the [install guide](docs/INSTALL.md).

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

End-to-end results from the bundled `shield-bench` harness: full inspection pipeline (detection, policy, response DLP, history), mock OpenAI-compatible upstream, 16 concurrent clients, release build with mimalloc, Apple M4 Pro.

| Scenario | Throughput | p50 latency | p99 latency |
|---|---|---|---|
| Chat (2 KB response) | ~50,000 req/s | 0.31 ms | 0.46 ms |
| Streaming (4-char deltas, 2 KB) | ~1,450 req/s | 11 ms | 15 ms |
| Attack (blocked with 403) | ~87,000 req/s | 0.17 ms | 0.35 ms |

Reproduce:

```sh
cargo run --release -p shield-bench -- --scenario chat --concurrency 16 --duration 12
cargo run --release -p shield-bench -- --scenario stream --concurrency 16 --duration 12
```

## Documentation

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
| [AGENTS.md](AGENTS.md) | Install procedure for AI agents |
| [Example config](config/shield.example.yaml) | Full configuration file example |

## Roadmap

| Stage | Scope |
|---|---|
| Done | Reverse proxy (incl. streaming), auth (API keys, mTLS, JWT), rate limits, rule detection, Korean PII / secret DLP, canaries, webhook alerts, history DB, auto-block, shadow mode, Egress Guard + request-context binding, nftables templates, guard models, tool-call guard, tenant prefix-cache isolation, stream shaping |
| Next | ONNX classifier, hot reload, Prometheus metrics |
| Later | Indirect-injection inspection, full DNS guard, admin UI, multi-tenant policies |

## License

[Apache License 2.0](LICENSE)
