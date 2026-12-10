# 01. Overview and Architecture

## Requirements

| Requirement | What is actually needed |
|---|---|
| Automatically block attacks | **Inbound Guard**: detect and block prompt injection, jailbreaks, protocol attacks, and abuse |
| Block data leaving without a request | ① **Response DLP**: block sensitive information mixed into responses<br>② **Egress Guard**: block the LLM server, tools, and plugins from communicating externally on their own<br>③ **Unsolicited blocking**: block responses and connections that have no matching request |
| Notify on blocks | **Notifier**: send to registered hosts using a fixed API specification |
| Keep a block history | **History**: record IP, defense reason, and action in an internal DB |

**Assumptions**
- The upstream is an OpenAI-compatible API (vLLM, Ollama, TGI, llama.cpp server). Ollama's native API (`upstream.flavor: ollama`) and the OpenAI Responses API (`/v1/responses`) are served through the same pipeline; a Responses continuation (`previous_response_id`) is inspected together with the stored history of its conversation.
- SSE streaming responses are supported.
- Images, audio and files are inspected inside Shield (OCR, speech-to-text, document text extraction) and the model receives only the inspected result; this needs the media inspection models (about 1 GB, `shield models fetch`; the Docker image includes them).

## Overall Architecture

```
                         ┌──────────────────── LLM Shield (Rust) ───────────────────────────┐
 Client ──TLS──▶ [Ingress]─▶ Auth ─▶ RateLimit ─▶ Normalize ─▶ Inbound Detectors ─┐         │
                         │                                                        ▼         │
                         │                                              Policy Engine       │
                         │                                     (allow/redact/block)         │
                         │                                                        │         │
                         │   ◀── Response DLP ◀── Stream Inspector ◀── Upstream ◀─┘         │
 Client ◀────────────────┤        (PII/Secret/Canary)              Client(hyper)            │──▶ LLM server
                         │                                                                  │   (vLLM, etc.)
                         │  [Egress Proxy :3128]  ◀── all external traffic from LLM server ─│◀──┘
                         │   allowlist + request-context match, otherwise block             │
                         │                                                                  │
                         │  Event Bus (tokio mpsc) ─▶ History DB (hash chain)               │
                         │                         └▶ Webhook Notifier ─▶ registered host   │
                         │                         └▶ /admin/metrics (JSON, Prometheus)     │
                         │                         └▶ Syslog (CEF/JSON) ─▶ SIEM             │
                         └──────────────────────────────────────────────────────────────────┘

 Network enforcement: the LLM server host default-denies egress with nftables and
                      allows only traffic that leaves through Shield's egress port.
```

## Core Principles

1. **Make Shield the only exit.** A proxy alone cannot stop data that leaves on its own: a process can simply ignore the proxy settings and open a socket directly. Apply default-deny at the network layer and let only Shield through.
2. **Make the LLM server reachable only through Shield.** Bind the LLM server to 127.0.0.1, or use a firewall to block any access other than Shield's.
3. **Filter broadly with probabilistic detection, and stop the final damage with deterministic controls.** Assuming injection detection can be bypassed, the points where real damage occurs (leaks, external communication, dangerous tool execution) are blocked deterministically. See [05. Defense Techniques](05-defense-techniques.md).
4. **Write history first, then send the notification.** Events are not lost even if the notification server is down.
5. **Notifications and logs must not become another leak path.** Only masked excerpts are kept as evidence.

## Performance Targets

| Item | Target |
|---|---|
| Added latency for rule-based inspection | p99 < 5ms |
| ONNX classifier (CPU, 512 tokens) | p99 < 30ms (< 5ms on GPU) |
| Added latency for the first streamed token | < 50ms |
| Throughput | Thousands of RPS on a single node (the bottleneck is the LLM side) |

## Limitations

- Media inspection has residual risks: adversarial image and audio perturbations are only weakened (re-encoding, 16 kHz normalisation), OCR covers Korean, English, Chinese and Japanese by default (eight more scripts are opt-in, section U; other scripts are read poorly), and video is refused. See [05, section T](05-defense-techniques.md).
- The Responses API history that Shield keeps for cross-turn inspection is bounded: an instruction in the middle of a long chain falls out of the window.
- Prompt injection detection is **probabilistic**, so 100% blocking is impossible. The design is therefore a layered defense that overlaps with deterministic controls such as canary, egress blocking, and tool-call restrictions.
- The effectiveness of egress blocking depends on the host firewall configuration.
- The hold-back buffer size for streaming DLP is a trade-off between latency and detection rate. Constructs that may still be growing are held longer than `holdback_chars`: markdown constructs up to about 3.6 KB, an open reference definition up to about 6.3 KB.
