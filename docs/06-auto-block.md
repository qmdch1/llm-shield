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
- IPs that attack repeatedly are added to an nftables ipset so packets are dropped at the kernel level.

## Configuration Example

```yaml
auto_block:
  mode: enforce                  # recommended to start with shadow
  identity_priority: [signed_user, api_key, ip]
  trusted_proxies: ["10.0.1.5/32"]
  never_block_ip: ["10.0.1.0/24", "10.0.9.10"]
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
