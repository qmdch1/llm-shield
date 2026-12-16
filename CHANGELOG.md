# Changelog

Changes that operators and integrators need to know about, newest first. Upgrade instructions: [docs/INSTALL.md, section 6](docs/INSTALL.md#6-upgrading).

## 0.2.0 (beta): enterprise round (2026-12)

`shield --version` reports 0.2.0. Still a beta: see "Known limits".

### Added

- **Admin roles.** `admin.tokens[]` gained `role` (`admin` by default, `operator`, `auditor`), `expires_at` and `allowed_ips`; `admin.allowed_ips` limits where the admin API may be used from. The route table is exhaustive and denies by default. `GET /admin/whoami` shows a token's role and permissions. Refused requests are audited with the token id.
- **Second factor for administrators.** `admin.tokens[].totp_secret_file` adds a time-based one-time code (RFC 6238) to a token: `shield totp new` creates the secret for the authenticator app, the admin commands take `--otp` (API header `X-Shield-OTP`), a verified code is good for `admin.mfa.session_minutes` from the same address, codes are single use, wrong codes count toward the lockout, and a token whose secret cannot be read is refused rather than accepted with one factor.
- **Single sign-on for administrators** (`admin.jwt`): the admin API accepts JWTs of the organisation's identity provider, takes the administrator's id (`sso:<name>`) and role from claims, and can insist on the provider's second factor (`require_amr`).
- **Web console** (`admin.console`, off by default): a page on the admin listener under `/console/` with the overview, security events, access records, blocks (manual block and release), the audit trail and configuration reload, in Korean and English. It is embedded in the binary, loads nothing from elsewhere and uses the existing admin API with the administrator's token, so roles, the second factor, the lockout and the audit trail apply unchanged; the token is kept in the tab's memory only. It signs out by itself after `admin.console.idle_minutes` (default 10) without input and ends the second-factor session, can show an access notice on the sign-in page (`admin.console.notice`), shows the previous access after sign-in, and requires Trusted Types in its Content-Security-Policy. The browser guard of the admin API lets through the console's own same-origin requests and nothing else; on a listener beyond loopback the console is served over `admin.tls` only.
- **Access records are tamper-evident.** `request_log` is the fourth keyed hash chain of the history database (schema 5), next to the events, the block history and the admin audit trail: a changed, deleted, re-ordered or forged access record and a truncated tail are found by `GET /admin/audit/verify`, the periodic integrity check and the signed checkpoints. Hashing happens in the batch writer, not on the request path; about 86 bytes more per record; a million records verify in about four seconds.
- **API keys limited to source networks** (`auth.keys[].allowed_ips`): a key presented from another client address is answered exactly like a wrong key (401, nothing tells a thief that the key is valid) and recorded with the real reason (rule `key_ip_not_allowed`, the key id, medium severity). Applies to JWT users of the key's policy; reloadable.
- **Administrator sessions.** `shield signout` (`POST /admin/session/end`) ends a second-factor session at once; `admin.mfa.single_session` keeps one session per token; `GET /admin/whoami` shows the previous access (time and address).
- **Single sign-on: revocation and age limit.** `admin.jwt.revoked` shuts out an administrator or one token (`jti:`) before the token expires and `admin.jwt.max_age_s` caps a token's age; both are applied by `shield reload`.
- **Block state shared between instances** (`cluster`): blocks, releases, strikes and failed authentications are replicated to peer instances over an authenticated link (HMAC-SHA256 with a shared secret, TLS), with per-peer queues and a periodic comparison that repairs what was missed. A client blocked on one instance is blocked on all; strikes add up across instances.
- **Access records.** One record per finished API request (who, when, from where, route, model, status, verdict, token counts, latency; never the prompt): `shield requests`, `GET /admin/requests`. Refused requests and abandoned streams are recorded too; refusals before a model was named (wrong key, rate limit, unknown path) are limited to 60 records per client address per minute so that a flood cannot fill the log.
- **Raw evidence.** With `history.store_raw` and `history.raw_encryption_key_file`, the body of a request a detector blocked or alerted on is stored encrypted and can be read by the `admin` role only (`GET /admin/events/{id}/raw`).
- **Two more PII kinds** for both DLP directions: `address` (Korean postal addresses) and `name` (Korean personal names next to a label such as 성명 / 이름 / 담당자, also in JSON form). Opt-in like every kind; not part of `shield set output ...`.
- **Request-side DLP** (`inbound.dlp`, off by default): personal data, credentials and operator keywords in prompts, tool results and attached documents are blocked (403 `sensitive_data_blocked`, the kinds found are named), masked before forwarding, or recorded. Never a block-list strike.
- **Client texts** (`messages`): block notices in English or Korean, replaceable, with a contact line. `messages.stream_notice` lets a blocked stream end with the notice text.
- **SIEM forwarding** (`siem`): security events, the admin audit trail (`admin.audit`) and access records (`request.log`) as syslog (RFC 5424 / 3164) with a CEF or JSON payload over UDP, TCP or TLS; per-target filters, bounded queues, state in `/admin/status` and Prometheus.
- **Compliance self-check**: `shield doctor --compliance` (32 checks, English and Korean, JSON output, exit code 1 on a `FAIL`; ADM-06 judges the administrators' second factor, ADM-07 the web console's idle sign-out, AUTH-04 whether API keys work from any address) and `shield init --profile enterprise`.
- **Packaging**: rpm and deb packages, an offline bundle with an installer for air-gapped hosts, `THIRD-PARTY-LICENSES.md`. `scripts/build-packages.sh --sign-key FILE` signs both packages with a GPG key (RSA, 2048 bits or more) and ships the public key and signed checksums with them; the release workflow signs when the `PKG_SIGNING_KEY` / `PKG_SIGNING_PASSPHRASE` secrets exist ([deploy/packaging/README.md](deploy/packaging/README.md)).
- **Install tests in containers** (`deploy/packaging/install-test/`): `run.sh` installs the rpm, the deb and the offline bundle in containers of the supported distributions with systemd, following the install guide, and checks every step, an upgrade from the previous build and the removal.
- **Inspection result cache** (`inbound.inspect_cache_mb`, default 64): text a client re-sends is not inspected again; results are unchanged.
- **Hardening**: core dumps are disabled at start; `tls.hsts_max_age_s` adds HSTS.
- `/admin/status` lists optional components that are not running (`components`), the inspection cache counters, the suppressed access records and the cluster link; new Prometheus families `shield_siem_target_*`, `shield_cluster_peer_*`, `shield_cluster_rejected_total`, `shield_inspect_cache_*` and `shield_access_records_suppressed_total`.
- Korean operator guides under `docs/ko/`.

- **`shield setup`**: one command from an installed package, offline bundle or bare binary to a running, verified service (account, unit, configuration, models, ownership, check as the service account, start, self-test, compliance self-check). It can be run again without flags; `shield setup --restart` is the upgrade step. The packages and the installers end by naming it.
- **Service supervision**: the systemd unit is `Type=notify` (readiness, reload and stop are reported; `systemctl status` shows Shield's status line), does not restart a start refused by the configuration (exit status 78), and offers a watchdog (`WatchdogSec=`, off by default).
- **Release assets**: static binaries, rpm, deb and offline bundles for x86_64 and aarch64 as required jobs, one signed `SHA256SUMS` over every asset, and a dry run that covers everything but publishing.
- **Upgrades check the configuration by themselves.** `shield --check --service` checks the configuration the way the installed service starts: this binary, as the unit's account, with the unit's `Environment=` and `EnvironmentFile=`, reading only (exit status 0 would start, 1 would refuse, 2 could not be checked). The rpm and the deb run it after they are installed over an existing configuration and print the verdict; `install-offline.sh` and `install.sh` run it before they change anything and stop when the new binary refuses the configuration (`--skip-config-check` installs anyway).
- `shield setup` checks the configuration with the unit's environment, so a configuration that takes `${VAR}` values from `Environment=` or an `EnvironmentFile=` passes its check like it starts.

### Changed

- **The history database moves to schema 5** on the first start: the admin audit trail (`GET /admin/audit/access-log`) records the client address of every request (schema 4), and access records are chained (schema 5). Existing rows keep their hashes and still verify; access records written before the upgrade are kept and reported as `legacy_unchained`, not as damage. An older build must not run on an upgraded database: restore the backup to roll back.
- Every API request now produces an access record. Before, `request_log` stayed empty.
- `history.store_raw: true` now stores raw bodies. Before, the setting had no effect.
- `/admin/status` answers `ok: false`, and `shield_degraded` is 1, while an optional component is not running (for example media inspection without its models).
- A request-side DLP redaction is an event with action `redact` and an access record with verdict `redact`.
- `shield init --profile enterprise` writes `messages: { language: ko, stream_notice: true }`.
- Long conversations are inspected about 1.5 to 1.8 times faster than in the previous release (8 KB to 128 KB of context). Short requests are about 5% slower because of the access record (0.02 ms). The inspection work added by the audit and by the second pass costs long conversations 3 to 4% against the build before them and the other benchmark scenarios 0 to 3%, less than the spread between runs; on long text the second pass is about 5% of inspection time, half of it the romanised and initial-consonant reading of the Korean rules (`inbound.detectors.rules.disabled_rules: ["ko.transcribed"]` switches that off).
- Long coding-agent sessions: the tool guard rebuilds the conversation's tool history seven to eight times faster (about 1.5 ms per request with 200 earlier tool calls, 7.5 ms with 1000), with identical results (a differential test against the previous implementation).

### Fixed

- Configuring `history.raw_encryption_key_file` on an existing installation changed the audit chain key on the next start, and the intact audit trail was reported as tampered with (`AUDIT CHAIN INTEGRITY FAILURE`). A key file that exists next to the database now stays the chain key.
- `shield --check` accepted `history.store_raw: true` without an encryption key although the service then refused to start. The configuration check now reports it.
- Components that disabled themselves at start-up did not show in `/admin/status`.
- A warning about the egress guard was printed for configurations without an egress listener.

### Security and robustness audit

Every crate was reviewed for ways past Shield, for input that crashes, hangs or exhausts it, and for settings that do not do what they say; each fix has a regression test. The changes an installation can notice are listed, with what to do, in [docs/INSTALL.md, "Audit round (2026-12)"](docs/INSTALL.md#audit-round-2026-12). In short:

- **Configuration**: entries that share a secret, an empty signed-user secret, auto-block and detector settings that can never act, revocation entries that can never match and values beyond what the runtime supports are refused; protections that are configured but not running, zeros that do not mean "off" and listener clashes are reported; errors name the key and never repeat a secret or a URL; `shield --check` predicts a start (it builds the detectors, the policy and the guard client).
- **Detection**: words separated by control characters, invisible runs or terminal sequences, text disguised inside an encoding and encodings nested past the limit no longer pass; EXAONE turn tokens are special tokens; misspelled detector settings are refused; a guard reply must judge every input sent.
- **Requests**: bounded JSON values (1,048,576) and `prompt` / `input` items (2048) per request; the request-body budget charges only bytes that arrived; fields kept by `params.allow_extra` or `unknown_fields: allow` are inspected; the media verdict cache is per client identity.
- **Data protection**: numbers written over two lines, registration numbers without a check digit next to their label and more written forms of phone, licence and passport numbers are masked; a password is an example only when it unmistakably is one (a `.local` host and a password that contains `1234` are real); a leaked system prompt written with other joiners is found.
- **Responses**: a Responses API id is never shared between principals; call namespaces, error codes and echoed upstream fields are inspected; choices, tool calls, findings per event and what a stream retains are bounded.
- **Codex and the Responses API**: built-in tool calls (`shell`, `apply_patch`, custom tools) get the tool-call checks, and a conversation continued by id keeps the tool guard's context; extra fields on the Responses API and native Ollama routes are inspected like on the OpenAI routes.
- **Tool calls**: a call the agent-config write guard cannot judge in full is refused (`toolguard.config_write.unscanned`); more persistence files and ways of writing are covered; arguments are also judged as lenient JSON readers read them; ordinary non-ASCII text in an argument no longer ends the response; request-side DLP masks every string it judges.
- **Media memory**: one document inspection holds a bounded amount of memory (a 0.5 MiB XLSX could hold 3 GiB, an 8 KiB PDF 340 MiB); the worst-case figures per inspection are measured and documented.
- **Media**: audio is forwarded only where it was transcribed; one PDF can no longer take hundreds of megabytes or minutes through object streams, repeated page content, predictor rows or operands without a deadline check; a mutation harness (1.6 million cases over 30 formats) is part of the tests.
- **Administration**: wrong one-time codes are limited per token across addresses (429 `otp_locked`); commands run by root do not follow links planted in the service account's directories; `shield init` writes all files or none; admin commands refuse an answer that is not JSON.
- **Audit trail**: rows inserted outside the chained writer and a re-sealed legacy head are reported; raw evidence decrypts only under its own event.
- **Background tasks**: the SIEM senders, the kernel-drop worker and the cluster's tasks are restarted after a panic and counted in the status; audit verification raises no false alarm while retention runs; a history database of a newer release is refused instead of written.
- **Cluster, egress, notifications, kernel drop**: versions stamped far ahead of the clock are not adopted; forwarded bodies carry the proxy's own length and nothing is sent after a request ended; `SHIELD_NOTIFY_ALLOWED_NETS` follows the `allowed_nets` rules; `nft` is never taken from a relative `PATH` entry.

A second pass took up the residual risks the audit had documented (what was closed and what remains: [docs/05, section X](docs/05-defense-techniques.md); what an installation can notice: [docs/INSTALL.md, "Residual-risk round (2026-12)"](docs/INSTALL.md#residual-risk-round-2026-12)):

- **Encoded values**: secrets in base64, hex, letter-spaced or reversed form, registration and card numbers in base64 or hex, numbers in Korean digit syllables, spaced business registration numbers and names in table columns are found; the system-prompt leak check reads encoded, ROT13 and reversed responses.
- **Detection**: text written one letter per line is read joined; Korean attack phrases written as initial consonants or romanised raise an alert-level finding (`ko.transcribed`).
- **Media**: forwarded audio keeps only what was transcribed; document content that is not read is signalled or refused, more text locations are extracted, and PPTX text coloured like its background is hidden text; metafile text and OCR line merging are bounded.
- **Tool calls**: tool classes no longer depend on how a tool's name is written (CamelCase, MCP namespaces); built-in Responses API calls count toward the per-response limit with function calls; the agent-config write guard follows deeper script chains, keeps older files, and judges commands fed from input and settings changed through a tool's own command; every tool definition is pinned; the integrity probe's baseline file is authenticated.
- **The cost of checking a tool call** no longer grows with the files a conversation wrote: they are looked up through an index, and the calls of one response share a budget of scanned script bytes.
- **Responses API**: a value split between a message and a built-in tool item does not pass whole; a retrieved response is judged with its conversation's tool context.
- **Clients a trusted proxy does not name** are marked and share nothing Shield keeps per client; on a plain-HTTP listener without required authentication a web page cannot earn its visitor's address a probe strike; with `--url`, a `./shield.yaml` others can change names no certificate to trust.

### Upgrade notes

- Back up the configuration and the data directory before upgrading (stop the service for a consistent copy of the database).
- **Rolling back:** an older build (schema 4 or lower) cannot verify audit rows written by this one and reports them as an integrity failure, and the access records it writes break the new chain. Restore the pre-upgrade backup instead of only replacing the binary.
- Plan disk space for access records: about 185 bytes per request, kept for `history.retention.request_log_days` (default 90 days).
- Monitoring that alerts on `/admin/status` `ok` or on `shield_degraded` now also fires when an optional component is not running.
- After installing a new package or bundle: `shield setup --restart` (checks the configuration with the new binary as the service account, then restarts and runs the self-test). The new unit is `Type=notify`; an older unit keeps working.
- The audit round refuses some configurations that used to load, see [docs/INSTALL.md, "Audit round (2026-12)"](docs/INSTALL.md#audit-round-2026-12). The packages and the installers of this version check the existing configuration with the new binary and say so when it is one of them; correct it before the service restarts (`shield --check --service` must end with exit status 0). With Docker, make the check yourself before `up -d` ([docs/INSTALL.md, section 6](docs/INSTALL.md#6-upgrading)).
- With `integrity_probe.enabled`: the first start reports the earlier build's baseline file once (`integrity.state_rejected`, High), keeps it as `integrity-baseline.json.rejected.<time>` and learns the baseline again.
- Responses API responses stored before the upgrade cannot be read back with `GET` while the tool guard is on (404); continuing them with `previous_response_id` works.
- If the history database was created with `history.raw_encryption_key_file` already set (there is no `<db>.chain.key` file), the audit chain key is derived from that key: do not replace or remove it.
- Existing admin tokens keep the `admin` role. Issue one token per person with the smallest role and an expiry.
- All other new settings are off or neutral by default.

### Known limits

- Between instances only the block state is shared (`cluster`): rate-limit counters, token quotas, risk scores, the history database and the audit chain stay per instance; peers are a static list.
- Administrator sign-on: one-time codes (TOTP) and identity-provider JWTs. No SAML, no direct LDAP, no FIDO2, no login page. A single sign-on token is shut out before it expires through a list in the configuration (`admin.jwt.revoked`), not by asking the identity provider. Second-factor sessions, `single_session` and the previous access are per instance.
- Access records written before the upgrade to schema 5 are not covered by the chain, and someone who can write the database and the chain key and checkpoint files can still roll everything back: keep checkpoints or a SIEM copy outside the host.
- TLS uses rustls with the *ring* provider (ECDHE and AEAD suites): no post-quantum key exchange. rustls 0.23.48 marks that provider deprecated for this reason; the choice is in one crate (`shield-tls`).
- The web console shows and acts on what the admin API offers (queries, blocks, releases, reload): no configuration editing, no token management and no report export. Its idle sign-out is enforced by the page, not by the server. It needs a browser with Fetch Metadata (Chrome / Edge 76, Firefox 90, Safari 16.4 or later).
- No CC, GS or KCMVP certification. The compliance self-check is a checklist aid.
- The packages and the offline installer were installed, following the install guide, in arm64 containers of Rocky Linux 9 and 10, Ubuntu 22.04 and 24.04 and Debian 12 with systemd (signature check with `rpm -K` and gpg, service start with the unit's hardening, self-test, upgrade from the previous build, removal), and on Rocky Linux 8 without systemd. Not covered: an x86_64 host, SELinux, firewalld, the nftables kernel drop on a real kernel, a reboot, and the unit under RHEL 8's systemd 239.
- The request-side and response DLP find values with a known format, Korean postal addresses, labelled Korean names and operator keywords: not names in free text, and not other free-form personal data.

## 0.1.x

See [Upgrading from 0.1.0](docs/INSTALL.md#upgrading-from-010) and "Security follow-up round (2026-12)" in the install guide for the changes between 0.1.0 and the round above.
