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
- With `auth.signed_user_secret` set, do not use an API key id that contains `.` or equals `-`: the signed string becomes ambiguous (key `a.b` with user `c` signs the same string as key `a` with user `b.c`). Shield warns about such ids; rename the keys.
- The old format `hex(HMAC_SHA256(secret, user))` (no timestamp, not key-bound, replayable) is accepted only with `auth.legacy_user_signature: true` (default `false`); use it only while migrating app servers.

Example (Python app server):

```python
import hashlib, hmac, time

def shield_user_headers(secret: bytes, key_id: str, user: str) -> dict:
    t = str(int(time.time()))
    mac = hmac.new(secret, f"{t}.{key_id}.{user}".encode(), hashlib.sha256).hexdigest()
    return {"X-Shield-User": user, "X-Shield-User-Signature": f"t={t},v1={mac}"}
```

### Long verified identities

Identities from a JWT claim or an mTLS certificate are escaped (`%`, `:`, `|` and control characters are percent-encoded). An escaped identity longer than 128 characters becomes its first 110 characters, `%~` and 16 hex digits of the SHA-256 of the whole escaped identity. Events and `shield why user:...` show that form, and a `never_block_users` entry for such a user must use it. Blocks and quota counters recorded under the earlier form (cut at 128 characters) do not carry over.

### Trusted proxies and IP blocks

- `X-Forwarded-For` is walked from the right: hops in `trusted_proxies` are skipped and the first untrusted address is the client. Entries are read one by one; an entry that is not visible ASCII stops the walk at that entry, and the hops to its right still count. At most 64 hops / 8 KiB are examined; if no untrusted address is found within that bound, the last trusted hop is used (never an entry the client wrote). `0.0.0.0/0` and `::/0` are rejected in `trusted_proxies`.
- The IP block list is checked before authentication for **every** request. A request on a blocked IP gets through only with a **valid** credential (API key or JWT), which is then checked against its own key / user block. Any invalid credential (bogus key, `Authorization: Basic ...`) on a blocked IP is refused with 403.
- Rejections of unauthenticated traffic (404, admin-endpoint probes, 401, 429, IP deny) are rate limited per IP before any event is emitted, and summarized: at most one event per IP and rule per 60 seconds, with the number of suppressed repeats in the finding evidence.

## What Counts as a Strike

Only evidence of an attack by the requester counts toward a block. These never do: detector failures (timeouts, guard outages, `detect_budget_exhausted`, `normalizer/normalization_incomplete`), blocks by the risk engine (`risk.cumulative`, `risk.oracle`), request-shape and parameter-policy rejections (unknown or server-owned fields, size limits), rate limits, authentication failures (brute force is counted separately, see `auth_failure_threshold`), and anything found in tool results, retrieved documents, model responses or egress traffic. Canary leaks, PII and secret findings are also not strikes, and a request-side DLP match (`inbound.dlp`) is never one, also when it blocks the request. Add your own with `no_strike_rules` (rule ids or categories).

- `strike_dedup_window` (default `60s`): the same rule and stage by one principal within the window counts once, so an agent retrying a rejected request does not collect several strikes.
- `strike_threshold` (default 3) strikes within `window` trigger the first block.
- At most max(`strike_threshold`, `ip_strike_threshold`) + 1 strike timestamps (at least 64) are kept per principal, and a block's `strike_count` is capped at that value.
- **Shared addresses.** An IP-only principal (an unauthenticated client, or `identity_priority` resolving to the IP) may be a NAT or a chat front-end used by many people. `shared_ip_policy`: `threshold` (default) needs `ip_strike_threshold` (default 10) strikes, and an instant trigger from request content counts as one strike (only transport-level triggers, e.g. probes, block at once); `alert_only` blocks IP-only principals only on transport-level triggers; `block` applies the same rules as keys and users (the 0.1.0 behaviour).
- An address taken from `X-Forwarded-For` (via `trusted_proxies`) never escalates beyond level 1.
- `never_block_keys` (API key ids) and `never_block_users` (signed user ids) work like `never_block_ip`: violations are logged and alerted, never blocked.
- A key without a signed user is not blocked as a whole: the evidence blocks that key from that client IP only.

## Immediate-Block Signals

**Safe to block immediately** (protocol level; a legitimate user would never produce these)
- HTTP Request Smuggling attempts, abnormal header manipulation
- Scans of management and scanner endpoints (`/api/pull`, `/api/delete`, `/v1/load_lora_adapter`, `/admin`, `/.env`, `/.git/*`, `/wp-admin`, path traversal, etc.). Health and discovery paths (`/health`, `/metrics`, `/version`, `/api/tags`, `/api/version`, ...) and the native Ollama/TGI/llama.cpp inference paths are a plain 404 `path_not_allowed`, not a probe: chat front-ends poll them, and the 404 names the supported routes. On a listener without TLS and without required authentication, a probe request that has the shape of a browser's own request (a web page can make a visitor's browser send one: GET or HEAD without credentials, with a browser's `User-Agent`, `Accept-Language` and `Accept`) raises the event marked `(browser-shaped, no strike)` and earns no strike, so that a block follows only from what the blocked client chose to send; listeners with TLS or with required authentication keep the strike for every probe.
- Known CVE exploit payloads
- Repeated authentication failures
- Chat-template special token injection (opt-in: not in the example `instant_triggers`, because documents and code legitimately contain such tokens; its strikes still count toward `strike_threshold`)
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
| 4th or more | Stays at the last timed step (24 hours); an automatic block is never indefinite. An indefinite block (the `manual` step) is applied only by an admin (`POST /admin/blocks`) and must be released manually |

- Each time a block is applied, send a `principal.quarantined` notification and include a link to the release API in it.
- **Release forgives.** `POST /admin/blocks/{target}/release` (and `DELETE /admin/blocks/{target}`) ends the block and resets the principal's strikes and escalation level, and the principal's risk score is cleared too; the audit rows stay. `POST /admin/blocks/{target}/forgive` resets the same state without a block being active. A principal that re-offends after a release starts again at level 1.
- **Operator commands.** `shield blocks` lists active blocks; `shield why <ip|ip:<addr>|key:<id>|user:<id>>` (or `--request-id <id>`) shows the block, its reason and the events behind it; `shield unblock <target> --note "..."` is the release-and-forgive above (the note is required and audited); `shield block <target> [--for 24h | --until <RFC 3339>] --reason "..."` applies a block (indefinite without `--for` / `--until`); `shield events [--since 1h --ip --rule --category --severity --type --key --user --limit]` queries the history. All take `--json`. They call the admin API: the token is read from `SHIELD_ADMIN_TOKEN` or `secrets/admin-token` next to the config (never a flag), an `https` admin listener is verified against the configured `admin.tls.cert` (or `--ca`; `--insecure` skips the check), `--client-cert` / `--client-key` present an mTLS certificate. `SHIELD_ADMIN_TOKEN` is not sent on the strength of a `./shield.yaml` from the current directory that other users can change: name it with `--config`, or use `--url` ([INSTALL.md](INSTALL.md#admin-commands-config-and-token)). In Docker: `docker compose exec shield shield unblock <target> --note "..."`.
- **Pentests.** Add the testers to `never_block_ip` / `never_block_keys` / `never_block_users` before the test and remove them afterwards; rules that produce false positives can be listed in `no_strike_rules`. The `never_block_*` lists take effect only after a restart; `no_strike_rules` applies with `shield reload`.
- Both blocks and releases are recorded in `block_history` ([04. Notifications and History](04-notification-history.md)).
- With `auto_block.kernel_drop` on, IPs that attack repeatedly are also added to nftables sets so their packets are dropped in the kernel before they reach Shield:
  - Qualifying blocks are all-scope IP blocks (applying to everyone behind the address) at level `after_level` (default 3) or higher, plus indefinite ones, that come from the admin API or from attack evidence where the client IP is the TCP peer (not taken from `X-Forwarded-For`). Unauthenticated-only IP blocks never reach the kernel (they must not cut off authenticated users behind the same NAT), nor do key, user and key-from-IP blocks, probe-only or auth-failure blocks, addresses in `never_block_ip` / `trusted_proxies`, loopback, or shadow mode.
  - Timed blocks get an nft element timeout, so the kernel expires them even if Shield is down; releases remove the element; Shield re-syncs the sets from its persisted blocks at startup, after a queue overflow, after a failed `nft` run, and every `resync_interval` (default `5m`, `0s` = off; a flush and re-add, so elements lost to a firewall reload come back).
  - `ipset: "shield_block"` means table `inet shield`, sets `shield_block` (IPv4) and `shield_block6` (IPv6 /64 networks); `"<inet|ip|ip6> <table> <set>"` picks another table. Load [`deploy/kernel-drop/shield-block.nft`](../deploy/kernel-drop/shield-block.nft) first (installed by the packages at `/usr/share/llm-shield/kernel-drop/shield-block.nft`, in the offline bundle under `kernel-drop/`; the README has a unit drop-in that loads it) and give the service `CAP_NET_ADMIN` ([`deploy/kernel-drop/README.md`](../deploy/kernel-drop/README.md)); `shield doctor` checks both.
  - `nft` runs as `nft -f -` without a shell: the commands are built from parsed addresses and validated names, refused if any token falls outside letters, digits and `_ : . / { } ,`, and written to its stdin (no argument-length limit, one atomic transaction per batch), from one background task (bounded queue, batched, 5 s timeout per call). Failures log a hint for the usual causes (missing `CAP_NET_ADMIN`, `AF_NETLINK` blocked by `RestrictAddressFamilies=`, missing table) and raise one `system.degraded` event per failure streak. A `kernel_drop` configuration or start error (e.g. an invalid `ipset` name) disables kernel drop with an ERROR and `system.degraded`; Shield keeps refusing blocked clients itself.
  - Whether a block qualifies is stored with it (`active_blocks.kernel_drop`, schema v3, in the current-state table and not in the hash chain), so an automatic IP block that qualified keeps its kernel drop after a restart. Rows written before v3 fall back to the old rule (manual blocks keep it, automatic ones do not).
  - Real nftables tests: `SHIELD_REAL_NFT=1 cargo test -p shield-block --test kernel_real -- --ignored --test-threads=1` (Linux, private network namespaces); CI job `kernel-drop-linux`.
  - The drop rule sits on the input hook: Docker-published ports (forward hook) and clients behind trusted proxies are not covered.

## Changing the Settings on a Running Shield

`shield reload` (or SIGHUP, [INSTALL.md](INSTALL.md#reloading-the-configuration)) applies `identity_priority`, `signed_user_header`, `instant_triggers`, `no_auto_block_stages`, `escalation`, `window`, `auth_failure_threshold`, `strike_threshold`, `shared_ip_policy`, `ip_strike_threshold`, `strike_dedup_window` and `no_strike_rules`. `mode`, `never_block_ip`, `never_block_keys`, `never_block_users`, `trusted_proxies` and `kernel_drop` need a restart: shadow mode or a new exemption would stop enforcing blocks that are already active, and a reload must never unblock anyone.

- A reload never blocks, releases or forgets anyone by itself. Active blocks keep their level, expiry and scope.
- `strike_threshold`, `ip_strike_threshold` and `auth_failure_threshold` are compared at the principal's next strike or authentication failure, together with what is already recorded in the window. With 2 strikes and `strike_threshold` lowered from 3 to 2, nobody is blocked at reload time; the next strike makes 3 and blocks. A raised threshold keeps the strikes and needs more of them.
- A new `escalation` ladder applies to the next block, at the level the kept escalation history gives.
- A shorter `window` takes effect only after the old window has run out (no strike expires early). A longer window applies at once.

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
    - unicode_tag_smuggling
    - auth_bruteforce
  no_auto_block_stages: [tool_result, rag_context]
  escalation: [10m, 1h, 24h, manual]
  window: 24h
  never_block_keys: []           # key ids that are only logged / alerted
  never_block_users: []
  shared_ip_policy: threshold    # threshold | alert_only | block
  ip_strike_threshold: 10        # for IP-only principals
  strike_dedup_window: 60s
  no_strike_rules: []
  kernel_drop: { enabled: true, ipset: "shield_block", after_level: 3, resync_interval: 5m }
```
