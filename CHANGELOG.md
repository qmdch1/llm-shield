# Changelog

Changes that operators and integrators need to know about, newest first. Upgrade instructions: [docs/INSTALL.md, section 6](docs/INSTALL.md#6-upgrading).

## 0.2.0 (beta): enterprise round (2026-12)

`shield --version` reports 0.2.0. Still a beta: see "Known limits".

### Added

- **Admin roles.** `admin.tokens[]` gained `role` (`admin` by default, `operator`, `auditor`), `expires_at` and `allowed_ips`; `admin.allowed_ips` limits where the admin API may be used from. The route table is exhaustive and denies by default. `GET /admin/whoami` shows a token's role and permissions. Refused requests are audited with the token id.
- **Second factor for administrators.** `admin.tokens[].totp_secret_file` adds a time-based one-time code (RFC 6238) to a token: `shield totp new` creates the secret for the authenticator app, the admin commands take `--otp` (API header `X-Shield-OTP`), a verified code is good for `admin.mfa.session_minutes` from the same address, codes are single use, wrong codes count toward the lockout, and a token whose secret cannot be read is refused rather than accepted with one factor.
- **Single sign-on for administrators** (`admin.jwt`): the admin API accepts JWTs of the organisation's identity provider, takes the administrator's id (`sso:<name>`) and role from claims, and can insist on the provider's second factor (`require_amr`).
- **Web console** (`admin.console`, off by default): a page on the admin listener under `/console/` with the overview, security events, access records, blocks (manual block and release), the audit trail and configuration reload, in Korean and English. It is embedded in the binary, loads nothing from elsewhere and uses the existing admin API with the administrator's token, so roles, the second factor, the lockout and the audit trail apply unchanged; the token is kept in the tab's memory only. The browser guard of the admin API lets through the console's own same-origin requests and nothing else; on a listener beyond loopback the console is served over `admin.tls` only.
- **Block state shared between instances** (`cluster`): blocks, releases, strikes and failed authentications are replicated to peer instances over an authenticated link (HMAC-SHA256 with a shared secret, TLS), with per-peer queues and a periodic comparison that repairs what was missed. A client blocked on one instance is blocked on all; strikes add up across instances.
- **Access records.** One record per finished API request (who, when, from where, route, model, status, verdict, token counts, latency; never the prompt): `shield requests`, `GET /admin/requests`. Refused requests and abandoned streams are recorded too; refusals before a model was named (wrong key, rate limit, unknown path) are limited to 60 records per client address per minute so that a flood cannot fill the log.
- **Raw evidence.** With `history.store_raw` and `history.raw_encryption_key_file`, the body of a request a detector blocked or alerted on is stored encrypted and can be read by the `admin` role only (`GET /admin/events/{id}/raw`).
- **Two more PII kinds** for both DLP directions: `address` (Korean postal addresses) and `name` (Korean personal names next to a label such as 성명 / 이름 / 담당자, also in JSON form). Opt-in like every kind; not part of `shield set output ...`.
- **Request-side DLP** (`inbound.dlp`, off by default): personal data, credentials and operator keywords in prompts, tool results and attached documents are blocked (403 `sensitive_data_blocked`, the kinds found are named), masked before forwarding, or recorded. Never a block-list strike.
- **Client texts** (`messages`): block notices in English or Korean, replaceable, with a contact line. `messages.stream_notice` lets a blocked stream end with the notice text.
- **SIEM forwarding** (`siem`): security events, the admin audit trail (`admin.audit`) and access records (`request.log`) as syslog (RFC 5424 / 3164) with a CEF or JSON payload over UDP, TCP or TLS; per-target filters, bounded queues, state in `/admin/status` and Prometheus.
- **Compliance self-check**: `shield doctor --compliance` (30 checks, English and Korean, JSON output, exit code 1 on a `FAIL`; ADM-06 judges the administrators' second factor) and `shield init --profile enterprise`.
- **Packaging**: rpm and deb packages, an offline bundle with an installer for air-gapped hosts, `THIRD-PARTY-LICENSES.md`. `scripts/build-packages.sh --sign-key FILE` signs both packages with a GPG key (RSA, 2048 bits or more) and ships the public key and signed checksums with them; the release workflow signs when the `PKG_SIGNING_KEY` / `PKG_SIGNING_PASSPHRASE` secrets exist ([deploy/packaging/README.md](deploy/packaging/README.md)).
- **Inspection result cache** (`inbound.inspect_cache_mb`, default 64): text a client re-sends is not inspected again; results are unchanged.
- **Hardening**: core dumps are disabled at start; `tls.hsts_max_age_s` adds HSTS.
- `/admin/status` lists optional components that are not running (`components`), the inspection cache counters, the suppressed access records and the cluster link; new Prometheus families `shield_siem_target_*`, `shield_cluster_peer_*`, `shield_cluster_rejected_total`, `shield_inspect_cache_*` and `shield_access_records_suppressed_total`.
- Korean operator guides under `docs/ko/`.

### Changed

- **The history database moves to schema 4** on the first start: the admin audit trail (`GET /admin/audit/access-log`) records the client address of every request. Existing rows keep their hashes and still verify.
- Every API request now produces an access record. Before, `request_log` stayed empty.
- `history.store_raw: true` now stores raw bodies. Before, the setting had no effect.
- `/admin/status` answers `ok: false`, and `shield_degraded` is 1, while an optional component is not running (for example media inspection without its models).
- A request-side DLP redaction is an event with action `redact` and an access record with verdict `redact`.
- `shield init --profile enterprise` writes `messages: { language: ko, stream_notice: true }`.
- Long conversations are inspected 1.6 to 1.8 times faster (8 KB to 128 KB of context), with identical detection results. Short requests are about 5% slower because of the access record (0.02 ms).

### Fixed

- Configuring `history.raw_encryption_key_file` on an existing installation changed the audit chain key on the next start, and the intact audit trail was reported as tampered with (`AUDIT CHAIN INTEGRITY FAILURE`). A key file that exists next to the database now stays the chain key.
- `shield --check` accepted `history.store_raw: true` without an encryption key although the service then refused to start. The configuration check now reports it.
- Components that disabled themselves at start-up did not show in `/admin/status`.
- A warning about the egress guard was printed for configurations without an egress listener.

### Upgrade notes

- Back up the configuration and the data directory before upgrading (stop the service for a consistent copy of the database).
- **Rolling back:** a release without schema 4 cannot verify audit rows written by this one and reports them as an integrity failure. Restore the pre-upgrade backup instead of only replacing the binary.
- Plan disk space for access records: about 185 bytes per request, kept for `history.retention.request_log_days` (default 90 days).
- Monitoring that alerts on `/admin/status` `ok` or on `shield_degraded` now also fires when an optional component is not running.
- If the history database was created with `history.raw_encryption_key_file` already set (there is no `<db>.chain.key` file), the audit chain key is derived from that key: do not replace or remove it.
- Existing admin tokens keep the `admin` role. Issue one token per person with the smallest role and an expiry.
- All other new settings are off or neutral by default.

### Known limits

- Between instances only the block state is shared (`cluster`): rate-limit counters, token quotas, risk scores, the history database and the audit chain stay per instance; peers are a static list.
- Administrator sign-on: one-time codes (TOTP) and identity-provider JWTs. No SAML, no direct LDAP, no FIDO2, no login page, and an issued single sign-on token cannot be revoked before it expires.
- The web console shows and acts on what the admin API offers (queries, blocks, releases, reload): no configuration editing, no token management, no idle sign-out, and no report export. It needs a browser with Fetch Metadata (Chrome / Edge 76, Firefox 90, Safari 16.4 or later).
- No CC, GS or KCMVP certification. The compliance self-check is a checklist aid.
- The packages and the offline installer have not been installed on a real RHEL or Ubuntu host yet, and `rpm -K` on a signed rpm has only been exercised in CI.
- The request-side and response DLP find values with a known format, Korean postal addresses, labelled Korean names and operator keywords: not names in free text, and not other free-form personal data.

## 0.1.x

See [Upgrading from 0.1.0](docs/INSTALL.md#upgrading-from-010) and "Security follow-up round (2026-12)" in the install guide for the changes between 0.1.0 and the round above.
