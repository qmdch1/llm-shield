# LLM Shield

A **Rust security proxy** that sits in front of on-prem LLMs (vLLM, Ollama, llama.cpp, TGI, and any other OpenAI-compatible API). Besides `/v1` chat, completions and embeddings it serves the OpenAI Responses API (`/v1/responses`, e.g. Codex CLI) and Ollama's native `/api/*` routes (`upstream.flavor: ollama`), and inspects image, audio and file input inside Shield before the model sees it.

- **Blocks attacks automatically**: detects and blocks prompt injection, jailbreaks, protocol attacks, and resource abuse.
- **Stops data from leaking out on its own**: response DLP, a default-deny egress guard, and request-context binding stop data from leaving when no request asked for it.
- **Inspects images, audio and files**: OCR (Korean, English, Chinese and Japanese by default; more scripts opt-in) of images and scanned pages, speech-to-text of audio, hidden-text extraction of PDF/Office/OpenDocument/RTF/HWP files and e-mail with its attachments, all inside Shield and through the same detectors as typed text; the model receives only what was inspected (re-encoded image, normalised audio, extracted text), attacks are blocked and anything that cannot be inspected is refused. Needs about 1 GB of models: `shield models fetch` (the Docker image includes them).
- **Honest limits**: adversarial image and audio perturbations are only weakened, not removed; OCR reads Korean, English, Chinese and Japanese by default (Latin with diacritics, Cyrillic, Arabic, Devanagari, Thai, Greek, Tamil and Telugu are opt-in; other scripts are read poorly, and Vietnamese tone marks not at all); video is refused; the Responses API history re-inspected on a continuation is bounded, so the middle of a long chain drops out. See [05, section T](docs/05-defense-techniques.md).
- **Alerts and history**: blocked events are sent to registered webhook hosts and stored in a tamper-evident (hash-chained) history database.
- **Keeps personal data out of prompts**: request-side DLP (`inbound.dlp`) blocks or masks resident registration numbers, card numbers, credentials and operator keywords before the model sees them; the refusal names the kind of data that was found, in Korean if configured (`messages`).
- **Built for a security review**: admin roles with per-person expiring tokens, an access record for every request, syslog forwarding to a SIEM (CEF / JSON), a compliance self-check, rpm / deb packages and an offline bundle. See [Enterprise deployment](#enterprise-deployment).
- **Operations without restarts**: `shield reload` (or SIGHUP) applies changed keys, certificates, limits, auto-block thresholds and admin tokens while requests keep running; `/admin/metrics` also speaks Prometheus.

> **Status**: the proxy, inbound detection and policy, response DLP, history (hash chain), webhook alerts, auto-block, admin API, Egress Guard, guard-model integration (Llama Guard / TEI), tool-call guard, mTLS / JWT auth, and the one-command setup (`shield start`, `shield set`, `shield status`) are implemented. See [08. Implementation](docs/08-implementation.md). The enterprise round adds admin roles, access records, request-side DLP, SIEM forwarding, a compliance self-check and packages ([Enterprise deployment](#enterprise-deployment)), and a kill switch with limits on agent autonomy ([Kill switch](docs/INSTALL.md#kill-switch-shield-halt)). Upgrading? Read [Upgrading](docs/INSTALL.md#6-upgrading) first: the history database schema changes, and coming from 0.1.0 defaults and behaviour changed ([Upgrading from 0.1.0](docs/INSTALL.md#upgrading-from-010)).

### What Shield inspects

**Routes**: `/v1/chat/completions`, `/v1/completions`, `/v1/embeddings`, `/v1/models`, `/v1/responses` (OpenAI Responses API) and, with `upstream.flavor: ollama`, Ollama's `/api/chat`, `/api/generate`, `/api/embed`, `/api/embeddings`, `/api/tags`, `/api/show`, `/api/ps`, `/api/version`. Model management routes (`/api/pull`, `/api/delete`, `/api/create`, ...) are blocked.

**Prompt text (requests)**: every place a client can put text that reaches the model is inspected with the same detectors:

| Where | Fields |
|---|---|
| Messages | `system` / `developer` / `user` / `assistant` / `tool` content, reasoning text, `name` |
| Tools | tool names, descriptions and JSON-schema keys/descriptions, tool results (`tool` messages, `function_call_output`) |
| Other request fields | `stop`, `user`, `metadata`, `suffix`, `response_format` / `guided_*` / `text.format` schemas |
| Responses API | `input` (string or items), `instructions`, function-call items, and with `previous_response_id` the stored (bounded) history of the conversation |
| Ollama native | `messages`, `prompt`, `system`, `suffix`, `tools` |
| Image, audio, file input | the text extracted from them (below) |

Before detection, text is normalised so hidden attacks are unwrapped: base64, hex, URL and HTML encoding (also when the encoded text is wrapped over lines or shown as a hex dump), ROT13, reversed or spaced-out letters, leetspeak, full-width and zero-width characters, words split by spaces or invisible characters, chat-template special tokens. Rules cover Korean (including jamo and hanja forms) and English, plus instruction-override and system-prompt-extraction phrasings in French, Spanish, Portuguese, Italian, German, Japanese, Chinese, Russian, Ukrainian, Arabic, Persian, Hindi, Vietnamese, Thai, Turkish, Indonesian / Malay, Polish, Greek, Tamil and Telugu. Weaker override wording and unrestricted-persona phrasings are also covered, in the same list except French, Spanish, German, Japanese and Chinese.

**Image, audio and file input**: decoded and inspected inside Shield; the format is identified from the bytes, not from the file name or declared MIME type.

| Kind | Accepted formats (extensions) | What is checked | What the model receives |
|---|---|---|---|
| Image | PNG (`.png`), JPEG (`.jpg`, `.jpeg`), GIF (`.gif`, up to 16 frames), WebP (`.webp`), BMP (`.bmp`, `.dib`), TIFF / BigTIFF (`.tif`, `.tiff`, up to 16 pages) | OCR of Korean, English, Chinese and Japanese text by default (opt-in: Latin, Cyrillic, Arabic, Devanagari, Thai, Greek, Tamil, Telugu), including low-contrast, inverted, small and transparent-area text, later animation frames and every TIFF page; text in EXIF / PNG text / XMP metadata | The re-encoded image (first frame or page, resized, metadata removed) |
| Document | PDF (`.pdf`); Word, Excel, PowerPoint (`.docx`, `.dotx`, `.xlsx`, `.xltx`, `.pptx`, `.ppsx`, `.potx`); OpenDocument (`.odt`, `.ott`, `.ods`, `.ots`, `.odp`, `.otp`); RTF (`.rtf`); Hancom HWP 5 and HWPX (`.hwp`, `.hwpx`); legacy Office (`.doc`, `.xls`, `.ppt`, including Word 6/95 and Excel 5/95) | All text, including hidden text (white, invisible, under 1 pt, off-page, hidden layers, `w:vanish`, hidden sheets, HWP hidden text and memos), comments, notes, headers, metadata; scanned pages by OCR (including JPX, JBIG2 and CCITT scans); embedded pictures by OCR, WMF / EMF pictures by reading their text records; JavaScript, macros (legacy Office VBA with code too), scripts, external templates, DDE, embedded objects and launch actions are blocked | The extracted text |
| E-mail | Outlook `.msg`, `.eml` (RFC 5322 / MIME) | Headers, plain / HTML / RTF bodies, and every attachment (documents, pictures, attached messages), inspected recursively; an attachment that cannot be inspected blocks | The extracted text of the message and its attachments |
| Text file | UTF-8 / UTF-16 text, or text in a legacy encoding (EUC-KR / CP949, Shift_JIS, EUC-JP, ISO-2022-JP, GBK, Big5, and the Windows, ISO-8859, KOI8, IBM866 and Mac single-byte code pages; ambiguous or contradictory text is refused): `.txt`, `.md`, `.csv`, `.tsv`, `.json`, `.jsonl`, `.xml`, `.html`, `.yaml`, `.log`, source code (`.py`, `.js`, `.ts`, `.rs`, `.go`, `.java`, `.sql`, `.sh`, ...) | The full text (HTML / JSON / XML also decoded) | The text |
| Audio | WAV (`.wav`), MP3 (`.mp3`), FLAC (`.flac`), Ogg Vorbis or Ogg FLAC (`.ogg`, `.oga`), M4A / MP4 / 3GP audio with AAC-LC or ALAC (`.m4a`, `.mp4`, `.m4b`, `.3gp`), ADTS AAC (`.aac`), up to 120 s | Speech-to-text (Whisper, Korean and English), text in the file's tags and metadata; inaudible ultrasonic content is removed and reported | The normalised 16 kHz mono WAV that was transcribed |

Refused: remote image URLs and file ids (Shield cannot inspect what it does not receive), video, SVG, HEIC, AVIF, ICO, EPS/PostScript, macro-enabled OOXML (`.docm`, `.xlsm`, `.pptm`), encrypted, DRM or distribution-protected documents (PDF, Office, HWP), HWP 3, Word 2, Excel 4 and older, PowerPoint 95, Visio, archives (`.zip`, `.7z`, `.rar`, `.tar`), executables, text whose encoding cannot be determined, and Opus, Speex, AIFF, CAF, AMR or WMA audio.

An attack found anywhere is blocked (403) and counts toward auto-block; anything that cannot be inspected is refused. **Responses** are inspected too: text, streamed deltas and tool-call arguments go through DLP (PII, secrets, canaries, system-prompt leaks, markdown-image exfiltration, dangerous code) and the tool-call guard.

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

On a Linux server, as root: `shield setup --upstream http://127.0.0.1:11434` (or `--detect`) configures, starts and verifies the systemd service in one command, and can be run again.

An upgrade checks your configuration by itself: the rpm, the deb, `install-offline.sh` and `install.sh` have the new binary run `shield --check --service` (as the service account, with the unit's `Environment=` and `EnvironmentFile=`) when it is put in place. A configuration the new version would refuse is shown with its `error:` lines; the packages install and warn, the offline installer and `install.sh` stop without changing anything (`--skip-config-check` installs anyway).

`shield status` shows the settings and whether the LLM is reachable; `shield test alert` sends a test alert. After changing a setting while Shield is running, apply it with `shield reload` (or `systemctl reload shield`, SIGHUP); the command lists any changed key that still needs a restart. `shield --check` runs the startup pre-flight and lists optional components that would disable themselves. If the LLM runs on another machine, point Shield at it once with `shield set upstream http://<host>:<port>`.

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

## 3. Set up

The config file is `--config FILE`, else `$SHIELD_CONFIG`, else `/etc/shield/shield.yaml` (when it exists, or as root), else `./shield.yaml`. All settings: [config/shield.example.yaml](config/shield.example.yaml).

| What you want | Command or setting |
|---|---|
| Point Shield at the LLM | `shield set upstream http://127.0.0.1:11434` (`upstream.url`; restart) |
| Change the address or port | `listen.api: "0.0.0.0:8443"`, or `shield start --listen 127.0.0.1:8443` (restart). The admin API (`listen.admin`) stays on loopback |
| Serve HTTPS | New config: `shield init --tls-cert cert.pem --tls-key key.pem`. Existing: `tls.enabled: true`, `tls.cert`, `tls.key` (restart; a renewed certificate needs only a reload) |
| Require client API keys | `shield start --require-key` writes one to `secrets/client-api-key` next to the config. Own keys: `auth.required: true` and `auth.keys[]` with `id` and `sha256` (`shield --hash-key < app.key`) |
| Admin token | `shield init` / `start` write one to `secrets/admin-token`. More: `admin.tokens[]` (hash with `shield --hash-key`), or `SHIELD_ADMIN_TOKEN` (16 characters or more) |
| Get alerts | `shield set alert https://hooks.slack.com/services/XXX`, then `shield test alert` (`notify.targets`) |
| Attacks in requests | `shield set input block` \| `alert` \| `off` |
| Personal data and secrets in answers | `shield set output mask` \| `mask-full` \| `block` \| `alert` \| `off` |
| Watch without blocking | `shield set mode shadow` (restart) |
| Which client networks may connect | `inbound.ip_allow`; a generated config on a network address allows private networks only. `shield set allow <cidr>`, `shield unset allow <cidr>` (`all` removes the list) |
| Run behind a proxy | `auto_block.trusted_proxies: ["<proxy address>/32"]` (restart); the proxy's address must also pass `inbound.ip_allow`. See below |
| Apply changes | `shield reload` (or `systemctl reload shield`); it lists the keys that still need a restart |
| Check | `shield status`, `shield --check` (startup pre-flight), `shield doctor` (`--self-test`, `--compliance`) |

## Deployment options

Shield works on its own, or behind a web server, CDN or load balancer. Steps and tested example files: [deployment recipes](docs/DEPLOYMENT.md) and [deploy/proxy/](deploy/proxy/README.md). Behind Cloudflare, Shield can verify Cloudflare Access tokens itself (`auth.cloudflare_access`) and send AI Gateway headers upstream (`upstream.headers`).

| Method | For | Settings that matter | Recipe |
|---|---|---|---|
| Shield alone | No web tier | `tls`, `listen.api` | [Install guide](docs/INSTALL.md) |
| nginx | TLS proxy | `proxy_buffering off`, `client_max_body_size 32m`, `proxy_read_timeout` | [nginx](docs/DEPLOYMENT.md#nginx) |
| Apache httpd | Web server, e.g. in front of Tomcat | `ProxyPass ... timeout=600 ttl=5`, `SetEnv no-gzip 1`, `SSLProxyVerify require` | [Apache httpd](docs/DEPLOYMENT.md#apache-httpd) |
| Apache Tomcat | Java applications that call the LLM | Base URL, trust store for a private CA, HTTP/1.1 for `http://` | [Tomcat](docs/DEPLOYMENT.md#apache-tomcat-and-java-applications) |
| Cloudflare | Tunnel, proxied DNS, Access, AI Gateway | Tunnel ingress, `trusted_proxies`, WAF skip rule | [Cloudflare](docs/DEPLOYMENT.md#cloudflare) |
| HAProxy | Load balancer | `timeout server`, `option forwardfor` | [HAProxy](docs/DEPLOYMENT.md#haproxy) |
| Caddy | Small TLS proxy | `keepalive 5s`, `read_timeout` | [Caddy](docs/DEPLOYMENT.md#caddy) |
| Traefik | Edge router | `readTimeout`, `idleConnTimeout`, no buffering | [Traefik](docs/DEPLOYMENT.md#traefik) |
| Kubernetes | Cluster | `HTTPRoute` `timeouts`, `externalTrafficPolicy: Local`, NetworkPolicy | [Kubernetes](docs/DEPLOYMENT.md#kubernetes-gateway-api) |
| AWS ALB | AWS | Idle timeout, `/healthz`, ALB subnets in `trusted_proxies` | [AWS ALB](docs/DEPLOYMENT.md#aws-application-load-balancer) |

For WebtoB, F5 BIG-IP, IIS ARR and other products, use the [common checklist](docs/DEPLOYMENT.md#common-checklist).

## Enterprise deployment

For a security review, an air-gapped host or a regulated environment (details: [install guide, section 8](docs/INSTALL.md#8-enterprise-deployment); Korean operator guides: [docs/ko](docs/ko/README.md)):

```sh
sh install-offline.sh --require-signature          # from the offline bundle (or the rpm / deb): no network access
shield init --profile enterprise --upstream http://127.0.0.1:11434 \
  --tls-cert /etc/shield/tls/cert.pem --tls-key /etc/shield/tls/key.pem
shield doctor --compliance                         # 32 checks mapped to the Korean safety-measures standard and ISMS-P
```

| Need | What Shield provides |
|---|---|
| Separation of duties | Admin roles `admin` / `operator` / `auditor`, one expiring token per person, source-network limits, a hash-chained audit trail with the token id and client address |
| Administrator sign-on | A second factor per token (TOTP one-time codes, `shield totp`) with sessions that can be ended (`shield signout`) and limited to one place (`admin.mfa.single_session`), or single sign-on with the identity provider's JWTs, role mapping, a revocation list and a token age limit (`admin.jwt`); `whoami` shows the previous access |
| Several instances | Blocks, releases and strikes shared between instances over an authenticated link (`cluster`) |
| Web console | Optional page on the admin listener (`admin.console`, off by default): status, security events, access records, blocks, the audit trail and reload, with the same tokens, roles, second factor and audit trail as the command line; idle sign-out, an access notice on the sign-in page, no external resource, Korean and English |
| Access records | One record per API request: who, when, from where, route, model, verdict, tokens; never the prompt (`shield requests`, `GET /admin/requests`). Tamper-evident like the events and the audit trail: a keyed hash chain with signed checkpoints (`GET /admin/audit/verify`) |
| API keys | Per key: models, tools, quotas, expiry and the networks it may be used from (`auth.keys[].allowed_ips`); a key used from elsewhere is answered like a wrong key and recorded with its id |
| Personal data in prompts | Request-side DLP: resident registration, card, phone, account, passport and licence numbers, e-mail, Korean postal addresses, labelled names, credentials, keywords; block, mask or record (`inbound.dlp`) |
| User-facing notices | Block notices in Korean with a contact line (`messages`); error codes stay stable |
| Central logging | Syslog to a SIEM: CEF or JSON over UDP, TCP or TLS; events, the admin audit trail and access records (`siem`) |
| Evidence | Optional encrypted storage of the raw request of a detected attack, readable by the `admin` role only (`history.store_raw`) |
| Delivery | Static x86_64 and aarch64 binaries, rpm / deb and an offline bundle; releases signed with the release key ([SECURITY.md](SECURITY.md#verifying-what-you-run)), with build provenance and SBOMs; third-party licence list |

What it does not have: CC, GS or KCMVP certification (`shield doctor --compliance` is a checklist aid, not a certificate); a shared history database between instances (blocks, rate limits, quotas and risk scores are shared; the history and the audit chain stay per instance); SAML, direct LDAP / AD or FIDO2 for administrators (one-time codes and identity-provider JWTs only); detection of personal names in free text (labelled names and postal addresses only); post-quantum certificate signatures in TLS (the key exchange is post-quantum: X25519MLKEM768, with ECDHE for older peers).

## Unblocking a client (false positive or pentest)

The admin commands talk to the running Shield's admin API. The token comes from `SHIELD_ADMIN_TOKEN` (at least 16 characters) or `secrets/admin-token` next to the config (never from a flag); `SHIELD_ADMIN_TOKEN` is not sent on the strength of a `./shield.yaml` from the current directory that other users can change (name it with `--config`). In Docker, run them in the container: `docker compose -f deploy/docker/compose.ollama.yml exec shield shield unblock ...`.

```sh
shield blocks                                              # active blocks
shield why 203.0.113.7                                     # why: the block, its reason and the events behind it (also key:<id>, user:<id>, --request-id <id>)
shield unblock 203.0.113.7 --note "false positive, ticket 123"   # release and forgive: strikes, level and risk score are reset
shield block 203.0.113.7 --for 24h --reason "credential stuffing"   # or --until 2026-12-31T00:00:00Z; without either, until unblocked
shield events --since 1h --ip 203.0.113.7                  # filters: --rule --category --severity --type --key --user --limit
shield requests --since 1h --verdict block                  # access records: who, when, from where, result (filters: --ip --key --user --model --status)
```

Every command takes `--json`. `--note` and `--reason` are required and written to the admin audit log.

- **False positive.** Find the reason with `shield why`, then `shield unblock <target> --note "..."`. If one rule keeps producing false positives, add it to `auto_block.no_strike_rules` and run `shield reload`.
- **Authorised pentest.** Before the test add the testers' addresses, keys and users to `auto_block.never_block_ip`, `never_block_keys` and `never_block_users` (violations are then logged and alerted, never blocked), and remove them afterwards; these three lists take effect only after a restart. If a tester was blocked anyway, `shield unblock` it.
- **Real attacker.** `shield block <target> --reason "..."` blocks indefinitely until you unblock it.

For an admin listener with TLS the commands pin the configured `admin.tls.cert`; `--ca`, `--insecure`, `--client-cert` / `--client-key` (mTLS) and `--url` cover other setups. Details: [06](docs/06-auto-block.md).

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

End-to-end results from the bundled `shield-bench` harness: full inspection pipeline (detection, policy, response DLP, history, one access record per request), mock OpenAI-compatible upstream with zero latency, 16 concurrent clients, release build with mimalloc, plain HTTP, Apple M4 Pro (14 cores); median of seven 6-second runs. Latency is the whole round trip through Shield (0.1 to 0.3 ms without it).

| Scenario | Throughput | p50 | p99 |
|---|---:|---:|---:|
| Chat, short prompt (2 KB response) | 39,000 req/s | 0.40 ms | 0.64 ms |
| Streaming (4-char deltas, 2 KB = 512 deltas) | 3,580 req/s | 4.4 ms | 5.2 ms |
| Attack (blocked with 403) | 81,500 req/s | 0.19 ms | 0.36 ms |
| Conversation of 8 KB in 8 messages | 6,510 req/s | 2.3 ms | 4.5 ms |
| Conversation of 32 KB in 16 messages | 2,140 req/s | 7.3 ms | 11.8 ms |
| Conversation of 128 KB in 40 messages | 577 req/s | 26.8 ms | 42.5 ms |
| Growing conversations (2 KB per turn, 20 turns), inspection cache off | 1,610 req/s | 9.7 ms | 23.5 ms |
| Growing conversations, inspection cache on (64 MiB, the default) | 2,340 req/s | 6.6 ms | 14.8 ms |

Every row but the last was measured with the inspection result cache off (`--inspect-cache-mb 0`), so every byte of every request is inspected: the harness re-sends identical prompts, which the cache would answer from memory. No scenario produced an error response (other than the intended 403s).

Compared with the previous release on the same machine in the same session (measured before the security audit and its second pass described next, which took 3 to 4% off the long conversations): long conversations are inspected 1.56x (8 KB), 1.77x (32 KB) and 1.83x (128 KB) faster with identical detection results; the cache adds 1.48x on growing conversations; short chat requests are about 5% slower (0.02 ms each) because every request now gets an access record; streaming is unchanged within noise.

The security audit that followed, and the second pass over the residual risks it had documented, added inspection work (more normaliser readings, a second view for system-prompt leaks, more DLP forms including encoded secrets in responses, the Korean rules read in romanised and initial-consonant form, a metered JSON parser, tool-call checks for more shapes). Measured against the build before the audit, seven runs each with the two builds alternating: long conversations sent whole are 3 to 4% slower (medians: 8 KB 3.2%, 32 KB 4.1%, 128 KB 3.5%) and the other scenarios 0 to 3% slower, all of it less than the spread between runs (7 to 28% in that session). A single-thread profile of the inspection alone (`cargo run --release -p shield-detect --example inspect_profile`), which is far less noisy, puts the second pass at about 5% of inspection time on long text. About half of that is the romanised and initial-consonant reading of the Korean rules, which `inbound.detectors.rules.disabled_rules: ["ko.transcribed"]` switches off. The one larger cost the audit had introduced (up to 12% on requests with a system prompt) was removed without changing a result. Input made of nested encodings is inspected about 40% more slowly than before: decoded text now gets the same readings as written text, and nesting beyond `max_depth` is refused instead of passed unscanned. Not in the table: the tool guard rebuilds a coding-agent conversation's tool history on every request, with or without the inspection cache. That takes about 0.43 ms with 50 earlier tool calls, 1.7 ms with 200 and 9.0 ms with 1000: the history work itself was made seven to eight times cheaper in this release (0.35, 1.4 and 7.4 ms), with results checked identical against the previous implementation on generated agent conversations, and the search for calls that read credentials, added afterwards, is the rest.

The residual lists were then gone through once more (more encoded forms in detection and data protection, more written forms of links and tags, calls that read credentials, a detection time limit that every step keeps). The table above was measured before that pass. Against the build before it, with the two builds alternating: short chat requests are 9.5% slower (14 rounds, slower in every one; about 0.05 ms per request) and streaming is 3.5 to 4% slower (10 rounds, slower in nine), because the response checks read more written forms and cost more per byte: on one thread the checks on a 2 KB answer take 47 µs instead of 34 µs, and on 64 KB streamed in 4-character deltas 8.4 ms instead of 6.8 ms. Blocked attacks are unchanged (0.4% in 10 rounds), and the long conversations cannot be told apart from before: their inspection, profiled on one thread, takes 16.0 ms a request for the 128 KB conversation against 16.1 ms. Compiling the rules at start takes 285 ms instead of 202 ms. Since that pass at most one request per CPU has its text inspected at the same time (`inbound.inspect_concurrency`); with the 16 clients of this benchmark on 14 CPUs the scenarios are unchanged within the spread between runs. What the bound is for shows under overload, measured on Linux: with 64 clients sending varied texts of 64 KiB, 35 to 38 % of the requests were refused for a detector timeout and the process reached 4.6 GB before; now 0.2 to 0.4 % are, at 1.9 GB.

Streaming latency is the total for 512 deltas sent back to back by a zero-latency mock; against a real model generating tokens it adds only the per-delta inspection cost. These are numbers from a development laptop, not a server sizing: measure on the target hardware. Sizing notes (CPU, memory, disk per access record): [docs/ko/deployment-ha.md](docs/ko/deployment-ha.md).

Reproduce (all commands: [crates/shield-bench/README.md](crates/shield-bench/README.md)):

```sh
cargo build --release --locked -p shield-bench --features shield-bench/mimalloc
target/release/shield-bench --scenario all --inspect-cache-mb 0 --concurrency 16 --duration 6
target/release/shield-bench --scenario context --context-bytes 131072 --context-turns 40 --inspect-cache-mb 0 --concurrency 16 --duration 6
target/release/shield-bench --scenario conversation --turn-bytes 2048 --session-turns 20 --inspect-cache-mb 64 --concurrency 16 --duration 6
```

## Documentation

| Document | Contents |
|---|---|
| [01. Overview and architecture](docs/01-overview-architecture.md) | Requirements, overall structure, core principles |
| [02. Features](docs/02-features.md) | Inbound Guard, Response DLP, Egress Guard, operations |
| [03. Rust design](docs/03-rust-design.md) | Workspace, crates, core traits, request flow |
| [04. Alerts and history](docs/04-notification-history.md) | Webhook API spec, host registration, history schema, block records |
| [05. Defense techniques](docs/05-defense-techniques.md) | 122 defense techniques (D1–D122), deterministic vs. probabilistic, rationale |
| [06. Auto-block](docs/06-auto-block.md) | Target selection, what counts as a strike, shared IPs, immediate-block signals, staged blocking, the `shield unblock` / `why` / `block` commands |
| [07. Threat research](docs/07-threat-research.md) | Summary of the attack technique catalog |
| [08. Implementation](docs/08-implementation.md) | Crate layout, request processing order, extension points |
| [09. Egress Guard](docs/09-egress-guard.md) | Forward proxy, allowlist, DNS pinning, request binding, deployment |
| [10. Guard model](docs/10-guard-model.md) | Llama Guard / TEI classifier integration, in-process ONNX prompt-injection classifier |
| [Install guide](docs/INSTALL.md) | Binary, Docker, source, client configuration, shutdown and degraded mode, reload, metrics, backups, upgrade, uninstall, enterprise deployment (packages, enterprise profile, admin roles, request-side DLP, access records, SIEM) |
| [Deployment recipes](docs/DEPLOYMENT.md) | nginx, Apache httpd, Tomcat, Cloudflare, HAProxy, Caddy, Traefik, Kubernetes, AWS ALB; a checklist for other products ([example files](deploy/proxy/README.md)) |
| [한국어 문서 (Korean operator guides)](docs/ko/README.md) | 설치(폐쇄망), 운영, 검수 절차, 관리자 권한, 개인정보 보호, SIEM 연동, 컴플라이언스 대응, 구성·이중화·용량, 웹서버·CDN 적용 방법 |
| [Changelog](CHANGELOG.md) | What changed per release, with upgrade notes |
| [Upgrading from 0.1.0](docs/INSTALL.md#upgrading-from-010) | Changed defaults, new error codes and behaviour changes operators must know |
| [AGENTS.md](AGENTS.md) | Install procedure for AI agents |
| [Example config](config/shield.example.yaml) | Full configuration file example |

## Roadmap

| Stage | Scope |
|---|---|
| Done | Reverse proxy (incl. streaming), auth (API keys, mTLS, JWT), rate limits, rule detection, Korean PII / secret DLP, canaries, webhook alerts, history DB, auto-block, shadow mode, Egress Guard + request-context binding, nftables templates, guard models, tool-call guard, tenant prefix-cache isolation, stream shaping, daily/monthly token quotas, dangerous-code output scanning, detection CPU budget, kernel-level drop of repeat attackers (nftables), admin TLS/mTLS, long-stream and large-context robustness (idle timeouts, SSE keepalives, 128k-context limits), strikes from attack evidence only, graceful degradation of optional components, Ollama native API, OpenAI Responses API, image/audio/file inspection (OCR, speech-to-text, document text extraction), special-token neutralization, gzip/deflate/br/zstd upstream decoding, admin CLI (blocks, why, unblock, events), FLAC / Ogg / M4A / AAC audio, BMP / TIFF images, WMF / EMF pictures, e-mail (`.msg`, `.eml`), Word 6/95 and Excel 5/95, single-byte encoding detection, cross-turn inspection and cancel on the Responses API, Prometheus metrics, configuration reload without a restart (including auto-block, risk, notify and admin token settings), opt-in OCR scripts, override and extraction rules in more languages |
| Done (enterprise round) | Admin roles with expiring per-person tokens and source networks, client address in the hash-chained admin audit trail, access records for every request, encrypted raw evidence, request-side DLP, Korean block notices, syslog forwarding to a SIEM (CEF / JSON over UDP / TCP / TLS), compliance self-check and enterprise profile, core-dump hardening, HSTS, rpm / deb packages and offline bundle, third-party licence list, faster long-context inspection and the inspection result cache, Korean operator guides, in-process ONNX prompt-injection classifier (off by default), web console, block state and usage shared between instances (`cluster`), second factor and identity-provider sign-on for administrators, kill switch, circuit breaker and autonomy budget for agents |
| Done (0.3.0) | Kill switch record anchored in the history database and reported to the SIEM, PostgreSQL history database, signed releases with provenance and SBOMs, classifier size limits of their own (`over_limit`), credentials checked before routing (`auth.check_before_routing`), proxies for key fetches and guard models, the tool guard read for npm 8 to 11 and package-manager settings |
| Later | Video inspection, full DNS guard, multi-tenant policies, a history database shared between instances, SAML / LDAP / FIDO2 for administrators |

## Security

Found a way past Shield (a detection bypass, a leak, an authentication bypass, a crash from request input)? Report it privately through [GitHub's private vulnerability reporting](https://github.com/qmdch1/llm-shield/security/advisories/new), never in a public issue. Scope and process: [SECURITY.md](SECURITY.md).

## Contributing

Bug reports, false positives and pull requests are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[Apache License 2.0](LICENSE)
