# 06. Auto-Block

Clear-cut attacks are blocked automatically. However, the target of a block must be **the actual attacking party, not the IP**.

## When IP Blocking Becomes a Problem

1. **Requests arrive through an app server**: From Shield's point of view, every request comes from the app server's IP. Blocking that IP takes down the entire service.
2. **Users behind NAT, VDI, or a proxy**: One person gets an entire department blocked.
3. **Indirect injection**: A requester caught because of an attack string hidden inside a document is a victim, not the attacker.
4. **Abusing auto-block**: An attacker can plant an attack string in a shared document and get colleagues blocked one after another.
5. **IP spoofing**: If `X-Forwarded-For` is trusted blindly, someone else's IP can be blocked.

## Choosing the Block Target

| Situation | What to block |
|---|---|
| User connects to Shield directly | IP |
| Request arrives through an app server | End-user ID (passed in an app-signed header) |
| App does not pass the user ID | Quarantine at the API key level + admin notification (no automatic IP block) |
| App server, monitoring server | On the never-block IP list; block only at the user level |

The app server attaches `X-Shield-User: <user ID>` and an HMAC signature header to each request. `X-Forwarded-For` is trusted only when it comes from an IP registered in `trusted_proxies`.

### Signed user header

`X-Shield-User` is honoured **only** with a valid signature (`auth.signed_user_secret`). It is never trusted because of the peer address: without a secret, or with a missing, stale or wrong signature, the header is ignored and the request is attributed to its API key / IP. (An unsigned header would let an attacker rotate random user ids to dodge auto-block, or send a colleague's id to get them blocked.)

```
X-Shield-User: kim
X-Shield-User-Signature: t=<unix seconds>,v1=<hex(HMAC_SHA256(secret, "<t>.<key_id>.<user>"))>
```

- `t` must be within 300 seconds of Shield's clock.
- `<key_id>` is the `id` of the API key the request authenticates with (`-` for a request without a key), so a signature cannot be replayed with another key.
- The user id must be 1-128 characters without `:`, `|`, control characters or surrounding spaces.
- The old format `hex(HMAC_SHA256(secret, user))` (no timestamp, not key-bound, replayable) is accepted only with `auth.legacy_user_signature: true` (default `false`); use it only while migrating app servers.

Example (Python app server):

```python
import hashlib, hmac, time

def shield_user_headers(secret: bytes, key_id: str, user: str) -> dict:
    t = str(int(time.time()))
    mac = hmac.new(secret, f"{t}.{key_id}.{user}".encode(), hashlib.sha256).hexdigest()
    return {"X-Shield-User": user, "X-Shield-User-Signature": f"t={t},v1={mac}"}
```

### Trusted proxies and IP blocks

- `X-Forwarded-For` is walked from the right: hops in `trusted_proxies` are skipped and the first untrusted address is the client. At most 64 hops / 8 KiB are examined; if no untrusted address is found within that bound, the last trusted hop is used (never an entry the client wrote). `0.0.0.0/0` and `::/0` are rejected in `trusted_proxies`.
- The IP block list is checked before authentication for **every** request. A request on a blocked IP gets through only with a **valid** credential (API key or JWT), which is then checked against its own key / user block. Any invalid credential (bogus key, `Authorization: Basic ...`) on a blocked IP is refused with 403.
- Rejections of unauthenticated traffic (404, admin-endpoint probes, 401, 429, IP deny) are rate limited per IP before any event is emitted, and summarized: at most one event per IP and rule per 60 seconds, with the number of suppressed repeats in the finding evidence.

## Immediate-Block Signals

**Safe to block immediately** (protocol level; a legitimate user would never produce these)
- HTTP Request Smuggling attempts, abnormal header manipulation
- Scans of LLM server admin endpoints (`/api/pull`, `/api/delete`, `/metrics`, etc.)
- Known CVE exploit payloads
- Repeated authentication failures
- Chat-template special token injection
- Instructions hidden with Unicode Tag characters
- DoS patterns such as H2 Rapid Reset

**Must not be auto-blocked** (the requester may be the victim)
- Injection found in RAG documents or tool results → quarantine the document source and send an alert only
- Canary leak → block only the response; let a human determine the cause
- Probabilistic detection scores → reflect them only through accumulated strikes

## Graduated Blocking

| Violation count | Action |
|---|---|
| 1st | Blocked for 10 minutes |
| 2nd (within 24 hours) | Blocked for 1 hour |
| 3rd | Blocked for 24 hours |
| 4th or more | Indefinite; an admin must release it manually |

- Each time a block is applied, send a `principal.quarantined` notification and include a link to the release API in it.
- Both blocks and releases are recorded in `block_history` ([04. Notifications and History](04-notification-history.md)).
- With `auto_block.kernel_drop` on, IPs that attack repeatedly are also added to nftables sets so their packets are dropped in the kernel before they reach Shield:
  - Qualifying blocks are plain IP and unauthenticated-IP blocks at level `after_level` (default 3) or higher, plus any indefinite IP block. Key, user and key-from-IP blocks never reach the kernel, nor do addresses in `never_block_ip` / `trusted_proxies`, loopback, or shadow mode.
  - Timed blocks get an nft element timeout, so the kernel expires them even if Shield is down; releases remove the element; Shield re-syncs the sets from its persisted blocks at startup and after a queue overflow.
  - `ipset: "shield_block"` means table `inet shield`, sets `shield_block` (IPv4) and `shield_block6` (IPv6 /64 networks); `"<inet|ip|ip6> <table> <set>"` picks another table. Load [`deploy/kernel-drop/shield-block.nft`](../deploy/kernel-drop/shield-block.nft) first and give the service `CAP_NET_ADMIN` ([`deploy/kernel-drop/README.md`](../deploy/kernel-drop/README.md)); `shield doctor` checks both.
  - `nft` runs without a shell, with argument lists built from parsed addresses and validated names, from one background task (bounded queue, batched, 5 s timeout per call). Failures raise one `system.degraded` event per failure streak.
  - The drop rule sits on the input hook: Docker-published ports (forward hook) and clients behind trusted proxies are not covered.

## Configuration Example

```yaml
auto_block:
  mode: enforce                  # recommended to start with shadow
  identity_priority: [signed_user, api_key, ip]
  trusted_proxies: ["10.0.1.5/32"]
  never_block_ip: ["10.0.1.0/24", "10.0.9.10/32"]
  instant_triggers:
    - http_smuggling
    - admin_endpoint_probe
    - known_exploit
    - special_token_injection
    - unicode_tag_smuggling
    - auth_bruteforce
  no_auto_block_stages: [tool_result, rag_context]
  escalation: [10m, 1h, 24h, manual]
  window: 24h
  kernel_drop: { enabled: true, ipset: "shield_block", after_level: 3 }
```
