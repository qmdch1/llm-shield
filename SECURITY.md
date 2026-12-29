# Security Policy

Shield sits between clients and an LLM and is trusted to stop attacks and leaks. A way around it is a vulnerability for every deployment, so please report it privately.

## Reporting a vulnerability

Report it through GitHub's private vulnerability reporting:

**[Report a vulnerability](https://github.com/qmdch1/llm-shield/security/advisories/new)** (repository **Security** tab → **Report a vulnerability**)

Only the maintainers and you can see the report. Do **not** open a public issue, pull request or discussion for anything in the scope below, and do not post a working bypass anywhere public before the advisory is published.

Please include:

- the Shield version (`shield --version`) or commit, and how it runs (binary, Docker, source);
- the relevant configuration, with secrets removed (say which settings differ from the defaults);
- steps or a minimal request that reproduces it, and what Shield did versus what it should have done;
- the impact as you see it.

Use synthetic data. Never send real secrets, personal data or confidential prompts, yours or anyone else's.

## Scope

Report privately (security vulnerabilities):

- **Detection bypass**: input that gets an attack Shield claims to block (prompt injection, jailbreak, protocol attack, special tokens, hidden text in images, audio or documents) through to the model with the default configuration or a documented one. This includes encoding, normalisation, chunking and streaming tricks. A bypass that works on default settings works on every such deployment, so it is in scope even if it is "just a prompt".
- **Data leaving past the guards**: secrets, personal data, canaries or the system prompt getting past response DLP, the egress guard or request-context binding; a value of a kind the request-side DLP (`inbound.dlp`) is configured to block or mask reaching the model in a form the documentation says is covered.
- **Authentication and authorisation**: getting past client authentication (API keys, mTLS, JWT), the admin API (tokens, their roles, expiry and networks, `allowed_ips`, `allowed_hosts`) or the egress allowlist. A lower admin role doing what the role table reserves for a higher one counts, and so does an expired token that still works, a token with a second factor accepted without a valid one-time code (or with a replayed one), and an identity-provider token accepted with a bad signature, issuer, audience, expiry or without a mapped role.
- **Web console** (`admin.console`): a request from another origin (or from a page other than the console) that the admin API accepts, the console's page loading or sending anything outside its own listener, script injection through data shown in the console (events, reasons, identifiers), the token reaching storage, a URL or a log, or the console served in clear text beyond loopback. (A compromised administrator workstation or browser extension reading the token from the tab is documented, not a vulnerability.)
- **Cluster link** (`cluster`): a message accepted without the shared secret, a replayed or stale message accepted, or anything but block state reachable through the peer listener. (Holding the shared secret is holding the block list: that is documented, not a vulnerability.)
- **Per-key networks** (`auth.keys[].allowed_ips`): using a key from outside its networks, or telling from Shield's answer that a key refused for its network is a valid one.
- **Administrator sessions**: a second-factor session that survives `POST /admin/session/end` or `admin.mfa.single_session`, a single sign-on token accepted although it is listed in `admin.jwt.revoked` or older than `admin.jwt.max_age_s`. (The console's idle sign-out is enforced by the page: bypassing it on a workstation you control is documented, not a vulnerability.)
- **Auto-block**: escaping an active block, or getting someone else blocked (for example by spoofing `X-Forwarded-For` or the signed user header with `trusted_proxies` and `signed_user_header` configured as documented).
- **Crashes and resource exhaustion from request input**: a request, or a small number of them, that crashes or hangs Shield, or uses memory or CPU well beyond the configured limits (parser bugs, decompression bombs, media files).
- **Integrity and confidentiality of stored data**: changing the history database (events, block history, the admin audit trail, access records written since schema 5) without the hash chain noticing, reading stored raw requests without the `admin` role or without the key, reading the sealed Responses API state without its key, reading secrets Shield holds, or prompt text, API keys or tokens appearing in logs, access records or syslog messages.
- **Supply chain**: getting an unverified model file, release binary or install script accepted (Shield checks SHA-256 hashes and build-provenance attestations).

If you are not sure whether something is in scope, report it privately anyway.

Not vulnerabilities (a public [issue](https://github.com/qmdch1/llm-shield/issues/new/choose) is fine):

- **False positives**: a legitimate request blocked or masked. Remove confidential content before posting.
- **Documented limits**: residual risks listed in [docs/05, section T](docs/05-defense-techniques.md#t-2026-12-additions-round-6-media-inspection-implemented) ("Residual risks") and the formats Shield refuses (README). A new way to exploit a documented limit more broadly than described is still worth a private report.
- **Configurations the docs warn against**: shadow mode, `input off`, an LLM server that clients can reach without going through Shield ([Bypass Prevention](docs/INSTALL.md#4-bypass-prevention-important)), client authentication left off on a network you do not control.
- **Attacks that need control of the host already**: root or the Shield user on its machine, write access to the configuration, the models directory or the data directory, or an admin token.
- What the upstream model says on its own, where Shield makes no claim to filter it.
- Plain volume (flooding) that stays within the configured rate limits and connection caps.
- Advisories in dependencies that Shield does not reach. If Shield does reach one, report it here as well as upstream.

## What happens next

These are best-effort targets, not guarantees:

- acknowledgement within 7 days, and a first assessment within 14 days;
- a fix as soon as practical, normally within 90 days, released on `main` and in a new release;
- a published [GitHub Security Advisory](https://github.com/qmdch1/llm-shield/security/advisories), with a CVE requested when the impact calls for one, crediting you unless you prefer otherwise.

Please keep the details private until the advisory is published or 90 days have passed, whichever comes first, unless we agree on another date together.

## Supported versions

| Version | Security fixes |
|---|---|
| Latest release | Yes |
| `main` | Yes |
| Older releases | No: upgrade to the latest release ([Upgrading](docs/INSTALL.md#6-upgrading)) |

## Good-faith research

Testing your own deployment of Shield is welcome. Do not test against systems you do not own or have permission to test, and do not access, change or keep other people's data. Research done in good faith under this policy will not be treated as hostile.

## Verifying what you run

Release archives come with SHA-256 checksums, and both the archives and the Docker image (`ghcr.io/qmdch1/llm-shield`) carry build-provenance attestations; `install.sh` verifies the checksum, and the attestation too when `gh` is installed (see [docs/INSTALL.md](docs/INSTALL.md)). Media inspection models are downloaded from pinned URLs and verified by SHA-256 (`shield models verify`). Releases after v0.1.0 embed their dependency list in the binary (cargo-auditable), so `cargo audit bin "$(command -v shield)"`, Trivy or Syft can check an installed binary or the image for vulnerable crates.

From v0.3.0 the rpm and deb packages and the `SHA256SUMS` of a release are signed with this OpenPGP key (RSA 4096, sign only, valid until 2028-12-28):

```
37D3 0686 DE01 D820 391B  6067 6F0D 5B81 A091 C5EC
LLM Shield package signing (https://github.com/qmdch1/llm-shield)
```

The public key is [deploy/packaging/RPM-GPG-KEY-llm-shield](deploy/packaging/RPM-GPG-KEY-llm-shield) in this repository and `RPM-GPG-KEY-llm-shield` in every signed release. Compare all 40 digits of the fingerprint with the value above and, for a contract, with the one in your contract documents: a key that arrives only next to the packages proves nothing. A new or extended key is announced here and in the release notes before it signs anything.
