# 09. Egress Guard (Automatic Exfiltration Blocking)

This is the part that enforces "no request, no outbound data." The only path by which the LLM server, and the tool runners and plugins on top of it, can reach the outside is Shield's forward proxy (`listen.egress`), and everything is blocked by default. For the feature specification see [02. Feature Specification §3](02-features.md); for the defense techniques see D76–D80 and D119 in [05 §J](05-defense-techniques.md). For deployment (firewall, systemd, Docker, K8s) see [deploy/egress/README.md](../deploy/egress/README.md).

## 1. Behavior

`crates/shield-egress`. Each connection is checked in the order below. If any check fails, the connection is rejected and an `egress.blocked` event is recorded.

| Order | Check | Technique | On rejection |
|---|---|---|---|
| 1 | Read request headers: must finish within `max_header_bytes` and `header_timeout` (slowloris) | | 431 / 408 |
| 2 | Format: only absolute-form such as `CONNECT host:port` or `GET http://host/path`. origin-form (`GET /`), `https://` absolute-form, and any other scheme are rejected | | 400 |
| 3 | **Request-context binding**: reject if there is no user request in flight. With `binding: token`, the client must present the **egress token** of an in-flight request (never the request ID) | D78 | 403 (critical) / 407 |
| 4 | **Host normalization**: lowercase, strip trailing `.`, reject non-ASCII (punycode `xn--` is kept as is), reject non-canonical numeric IPs such as `2130706433`, `0x7f.1`, `0177.0.0.1`, and `127.1` | D119 | 403 |
| 5 | **Label guard**: reject labels longer than `dns_guard.max_label_len` | D80 | 403 |
| 6 | **allowlist**: only hosts and ports matching `egress.allow` are allowed (`default: deny`) | D77 | 403 |
| 7 | **Encoded label**: when allowed via a `*.suffix` wildcard, reject if a label to the left of the suffix looks like encoded data | D80 | 403 |
| 8 | **DNS pinning**: resolve once and check every address. Reject if any address is internal (loopback, private, link-local, CGNAT, ULA, multicast, unspecified, metadata `169.254.169.254` and `fd00:ec2::254`, local-use NAT64 `64:ff9b:1::/48`, and an internal IPv4 address embedded in an IPv6 one: IPv4-mapped, NAT64 `64:ff9b::/96`, IPv4-translated `::ffff:0:0:0/96`, 6to4, etc.) and not in `allow_private`. Connect only to the checked IP (no re-resolution, so DNS rebinding is impossible) | D119 | 403 |
| 9 | CONNECT: after the `200` response, **before connecting upstream**, read the client's first bytes. Reject if it is not a TLS ClientHello (relaxable with `allow_non_tls_connect`), and reject if an SNI is present but differs from the CONNECT host (domain fronting). A tunnel CONNECTed by IP that carries an SNI is likewise a mismatch | D79 | Connection closed |
| 9' | Plaintext HTTP: reject if the `Host` header differs from the host and port of the request URL. A `Transfer-Encoding` body is not accepted (411), and a `Content-Length` over the upload limit returns 413. The forwarded request carries one `Content-Length`, written by the proxy from the length it read (a `Connection` header cannot remove it) | D79 | 403 / 411 / 413 |
| 10 | After connecting: client→remote bytes are capped at `max_upload_bytes` per connection and at `max_upload_bytes_per_request` over all connections attributed to the same request, the two-way total at `max_total_bytes`, and inactivity at `idle_timeout`. When a limit is exceeded, the connection is cut immediately and an event is emitted. For plaintext HTTP the forwarded head and the declared body are charged up front | | Connection closed / 413 |
| 11 | When the request the connection is attributed to ends while it is open, the connection is cut within 0.5 seconds, with either binding (another request still being in flight does not keep it open). This covers the set-up too: a tunnel whose request ended while its first bytes were awaited is not dialled, and the body of a plain-HTTP request stops being forwarded | D78 | Connection closed |

- Concurrent connections (including those waiting for headers) are capped at `max_tunnels` (default 32). Beyond that, 503 plus an event (`max_tunnels`).
- **Per-request budget** (step 3): every allowed connection is attributed to exactly one in-flight request. A request may hold at most `max_tunnels_per_request` (default 4) connections at once (beyond that 429, `request_tunnel_cap`) and upload at most `max_upload_bytes_per_request` (default 10 MiB) over all of them (`request_upload_cap`, 413 or connection cut). Without this, one slow request (e.g. a trickled body) would authorize `max_tunnels × max_upload_bytes` of egress.
- Plaintext HTTP handles only one request per connection. `Connection: close` is added to the upstream request, and hop-by-hop headers, `Proxy-Authorization`, `X-Shield-Egress-Token`, and `X-Shield-Request-Id` are stripped before sending.
- The rejection response body does not state the reason (`403 Forbidden`). The reason is recorded only in events and logs.
- When an allowed connection closes, it writes a `tracing` info log (`target=shield::egress`) with the destination, the IP connected to, bytes sent and received, duration, close reason, and the bound request_id.

### Request-context binding (D78)

While `shield-proxy` is handling a request, it registers the request in the `ActiveRequestTable` (`Registry::active_requests`) and removes it when the response (including streaming) finishes. The Egress Guard consults the same table.

- If `require_request_context: true` (the default) and the table is empty, the connection is **always rejected, with severity critical** (`unsolicited_egress`). This is the situation where the host reaches out although nobody asked it to: a backdoor, telemetry, or a beacon.
- `binding: any_active` (default): passes if at least one request is in flight. The connection is attributed to the in-flight request with the most remaining upload budget (ties: fewer open connections, then the older request); a valid egress token picks its request instead. Events carry the attributed request (`request_id`) and **all candidate request IDs** in the reason text (`candidate_requests=[...]`, up to 16), because under `any_active` Shield cannot know which request really caused the connection. **`any_active` is unsafe on multi-tenant hosts**: any tenant's request opens the egress window for every process on the LLM host (bounded only by the per-request caps). Shield prints a config warning for it; use `token` there.
- `binding: token`: the client must present the **egress token** of an in-flight request: a 128-bit random secret (32 hex characters) generated when the request is registered, stored only in the `ActiveRequestTable`, and never derived from or equal to the request ID. Via `Proxy-Authorization: Bearer <token>`, `X-Shield-Egress-Token: <token>`, or the username or password of `Proxy-Authorization: Basic` (`HTTPS_PROXY=http://<token>@shield:3128`). Tokens are compared in constant time. If it is missing, 407 (`missing_request_token`); if the token is wrong or its request has ended, 403 (`unknown_request_token`).
  - **The request ID is not a credential.** Shield sends it to the LLM host as `X-Request-Id` (D81), i.e. to the party the egress guard is meant to contain, so a request ID (or the old `X-Shield-Request-Id` header) is always rejected.
  - **Token delivery** (`token_delivery`): `none` (default) sends the token nowhere; a trusted integration in the same process reads it with `ActiveRequestTable::egress_token(request_id)`. `upstream_header` adds `X-Shield-Egress-Token: <token>` to the upstream request (`shield_egress::upstream_token_header`). That hands the token to the LLM host, so it only adds protection when the egress caller is a **trusted tool runner in front of the model** that strips the header before the model server sees it; if the model server itself receives the header, `token` binding is no stronger than `any_active` with the per-request caps.

### Label guard (D80, partial)

- All hosts: reject if a label is longer than `max_label_len` (default 50).
- Hosts allowed only via `*.suffix`: reject if any label to the left of the suffix matches one of the following (labels shorter than `entropy_min_len` are excluded).
  - A hexadecimal string of 16 or more characters (mixed digits and letters)
  - 4 or more letter↔digit transitions (base32/base64 shapes; `xn--` labels excluded)
  - 20 or more characters with Shannon entropy at or above `max_entropy` (default 4.0 bit/char)
- Hosts allowed by an exact entry (`api.example.com`) are not entropy-checked.

### Events

| Field | Value |
|---|---|
| `kind` | `egress.blocked` |
| `stage` | `egress` |
| `findings[0]` | detector `egress`, rule `egress.<reason>`, category `egress_violation`, evidence `host:port <reason> (details)` |
| `severity` | `unsolicited_egress` is critical; `malformed_client_hello`, `total_cap`, and `max_tunnels` are medium; the rest are high |
| `request_id`, `path`, `model` | The request the connection is attributed to, if any |
| `reason_text` | `egress denied: <evidence>`, plus `; candidate_requests=[id,...]` whenever requests were in flight |
| `source.client_ip` | The address connected to the proxy (the LLM host) |

reason: `unsolicited_egress`, `missing_request_token`, `unknown_request_token`, `invalid_host`, `not_allowlisted`, `private_address`, `dns_label_too_long`, `dns_label_encoded`, `sni_mismatch`, `non_tls_tunnel`, `malformed_client_hello`, `host_header_mismatch`, `upload_cap`, `total_cap`, `max_tunnels`, `request_tunnel_cap`, `request_upload_cap`.

**Burst aggregation**: for the same destination (`host:port`) and the same reason, only the first occurrence within `event_window` (default 60 seconds) is emitted immediately. The rest are counted and, when the window closes, emitted as a single summary event with "repeated N more time(s) within 60s" attached. Even if a beacon tries dozens of times per second, there are at most two alerts per window.

## 2. Configuration

```yaml
listen:
  egress: "127.0.0.1:3128"

egress:
  default: deny
  allow: ["huggingface.internal.corp", "*.mirror.corp", "pypi.corp:8443", "10.20.0.0/16:443"]
  require_request_context: true
```

Full example: [config/snippets/egress.yaml](../config/snippets/egress.yaml).

| Key | Default | Description |
|---|---|---|
| `default` | `deny` | Setting it to `allow` skips the allowlist check (other checks remain). Prints a warning |
| `allow` | `[]` | List of allowed destinations (syntax below) |
| `default_ports` | `[80, 443]` | Ports allowed for entries that do not specify a port |
| `require_request_context` | `true` | Reject if no request is in flight (critical) |
| `binding` | `any_active` | `any_active` or `token` |
| `token_delivery` | `none` | `none` or `upstream_header` (adds `X-Shield-Egress-Token` to the upstream request; hands the token to the LLM host, prints a warning) |
| `allow_private` | `[]` | Internal ranges (CIDR) that may be connected to. If an internal mirror has a private IP, put it here |
| `allow_non_tls_connect` | `false` | Allow non-TLS CONNECT tunnels (SNI cannot be checked). Waits 1 second for the first bytes, then also lets through protocols where the server speaks first |
| `max_upload_bytes` | `10485760` (10 MiB) | Client→remote byte limit per connection |
| `max_total_bytes` | none (unlimited) | Two-way total limit per connection |
| `connect_timeout` | `10s` | Limit for each of DNS resolution and the upstream TCP connection |
| `idle_timeout` | `2m` | Close when there is no traffic in either direction |
| `header_timeout` | `10s` | Limit for receiving request headers (for CONNECT, up to the ClientHello) |
| `max_header_bytes` | `16384` | Maximum request header size (up to 64 headers) |
| `max_tunnels` | `32` | Number of concurrent connections |
| `max_tunnels_per_request` | `4` | Concurrent egress connections attributed to one in-flight request |
| `max_upload_bytes_per_request` | `10485760` (10 MiB) | Client→remote bytes over all connections attributed to one in-flight request |
| `event_window` | `60s` | Event aggregation window |
| `dns_guard.max_label_len` | `50` | Maximum label length (1–63) |
| `dns_guard.entropy_check` | `true` | Check for encoded labels under a wildcard |
| `dns_guard.entropy_min_len` | `12` | Labels shorter than this are excluded from the entropy check |
| `dns_guard.max_entropy` | `4.0` | Entropy threshold (bit/char) for labels of 20 or more characters |

### allow syntax

| Entry | Meaning |
|---|---|
| `api.example.com` | Exactly that host, on `default_ports` |
| `*.mirror.corp` | Every name **under** `mirror.corp` (`a.mirror.corp`, `a.b.mirror.corp`). Not `mirror.corp` itself |
| `pypi.corp:8443` | Only the specified port |
| `files.corp:*` | All ports |
| `203.0.113.7`, `10.20.0.0/16:443` | Destinations reached directly by IP (CONNECT 10.20.1.5:443). Not used when the connection is made by name |
| `[2001:db8::/32]:443`, `2001:db8::1` | IPv6 (use brackets to attach a port) |

- To allow an internal IP as a destination, you need **both** `allow` (the destination) and `allow_private` (the SSRF exception). An internal mirror whose name resolves to an internal IP also needs `allow_private`.
- Validation errors (startup fails): invalid allow entries (a URL, a mid-string wildcard, port 0, etc.), an empty `default_ports`, a limit or timeout of 0, `max_label_len` out of range.
- If the `listen.egress` listener cannot bind (address not on this host, port in use), the egress guard is disabled instead of stopping Shield: an ERROR is logged and a `system.degraded` event (rule `component_disabled`) is emitted. The LLM host then has no egress proxy: watch for it, because `nftables.nft` still blocks its direct outbound traffic.
- Validation also rejects `max_tunnels_per_request: 0` and `max_upload_bytes_per_request: 0`.
- Warnings: `binding: any_active` (multi-tenant caveat), `token_delivery: upstream_header`, `default: allow`, `require_request_context: false`, `allow_non_tls_connect: true`, `/0` in `allow_private`, a whole-TLD wildcard (`*.com`), entropy check turned off.

## 3. Limitations

- **TLS is not intercepted.** The inside of a CONNECT tunnel is ciphertext, so body DLP (D82) is not possible. Exfiltration to an allowed domain is reduced only by the upload limit (`max_upload_bytes`) and context binding. Body inspection arrives in v2 (D82, when TLS interception is permitted).
- **DNS tunneling cannot be stopped by the proxy alone.** Shield sees only names that come in through the proxy. If the LLM host queries port 53 directly, it bypasses Shield, so you must **block direct DNS** with nftables/NetworkPolicy ([deploy/egress](../deploy/egress/README.md)). The label guard covers only exfiltration carried in subdomains under an allowed domain (part of D80; query-frequency detection and a built-in DNS resolver are v2).
- **Loopback DNS stubs.** A rule like "allow everything on `lo`" lets the LLM user reach a local resolver (systemd-resolved at 127.0.0.53:53), which forwards queries upstream. The shipped nftables template drops DNS ports on loopback first and allows `lo` only for explicitly listed IPC ports; custom firewall rules must do the same.
- **Egress token binding** (`binding: token`) uses a per-request random token that is not sent to the upstream by default (`token_delivery: none`); it is delivered only to a trusted in-process integration, or via the `upstream_header` option that exposes it to the model server (see [deploy/egress](../deploy/egress/README.md)). The request ID is never accepted as a token.
- **ECH (Encrypted ClientHello)**: only the outer SNI is visible. If the outer SNI differs from the CONNECT host, it is rejected as a mismatch; if it matches, the inner name cannot be verified.
- A ClientHello without an SNI passes (because the CONNECT host has already passed the allowlist). Whether the upstream certificate belongs to that host is left to the client's TLS verification.
- Plaintext HTTP supports one request per connection and only `Content-Length` bodies (chunked uploads get 411). Keep-alive pipelining is not supported.
- **`any_active` and multi-tenant hosts**: `any_active` only checks whether "someone's request is in flight." The per-request caps bound how much one request can authorize, and each connection dies with the request it is attributed to, but the attribution is a guess: on a host shared by several tenants, tenant A's request opens egress for code acting for tenant B. Use `token` binding (with a trusted tool runner holding the token) wherever tenants share an LLM host.
- **Token delivery trade-off**: the egress token proves "this connection belongs to request X" only if the LLM host never sees it. `token_delivery: none` keeps it inside Shield and trusted integrations; `upstream_header` is convenient but hands it to the upstream, so it is only meaningful when the upstream is a trusted tool runner that strips the header before the model server. The request ID (`X-Request-Id`) is never accepted as a token.
- It uses the system resolver (`getaddrinfo`). It follows `/etc/hosts` and the system DNS settings, and the resolution result is checked on every connection.
- Shield cannot see traffic that does not go through the proxy. Without the host firewall (D76), the Egress Guard only stops cooperative clients.
