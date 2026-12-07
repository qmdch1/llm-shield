# Installation Guide

How to install LLM Shield (`shield`) in front of an on-premises LLM server. To hand the job to an AI coding agent, see [AGENTS.md](../AGENTS.md).

Layout: client -> **Shield (8443)** -> LLM server (127.0.0.1). Installation includes preventing clients from connecting to the LLM server directly (see "Bypass Prevention" below).

## 1. Binary Installation (Linux, macOS)

```sh
# Pin to a released tag (https://github.com/qmdch1/llm-shield/releases), not to `main`
TAG=vX.Y.Z
curl --proto '=https' --tlsv1.2 -fsSL "https://raw.githubusercontent.com/qmdch1/llm-shield/$TAG/install.sh" | sh -s -- --version "$TAG"
shield --version
```

- Installs to `/usr/local/bin` if run as root, otherwise to `~/.local/bin`. Release binaries are installed only after SHA-256 verification; if `gh` is installed the build-provenance attestation is verified too (the installer says when that was skipped).
- If the download or a check fails, the installer **stops with an error**. It never falls back to building an unpinned branch.
- Options: `--version vX.Y.Z` (a specific version), `--prefix DIR` (install into `DIR/bin`), `--from-source` (build the same release tag with cargo; requires Rust 1.94 or later), `--rev SHA` (with `--from-source`: build an exact commit). Source builds are not checked against a published checksum.
- Example: `... | sh -s -- --version v0.1.0 --prefix /opt/shield`

### Configure and Run (one command)

```sh
shield start    # finds the LLM server on this machine (default ports, then every listening port); remote LLM: shield set upstream http://<host>:<port>
```

- On first run this creates a minimal config (`/etc/shield/shield.yaml` as root, otherwise `./shield.yaml`) and starts serving on `0.0.0.0:8443`. Clients then use `base_url = http://<shield-host>:8443/v1`.
- Client authentication is off by default: networking and access control are left to your infrastructure. To have Shield check API keys, generate the config with `shield init` instead (advanced: API key, TLS, systemd; see `shield init --help`).
- Change settings without editing YAML, then restart Shield:

```sh
shield set upstream http://10.0.0.5:8000
shield set alert https://hooks.slack.com/services/...    # Slack URLs get Slack formatting
shield set input  block | alert | off                    # request attacks
shield set output block | mask  | alert | off            # PII/secrets in responses
shield set mode   enforce | shadow                       # shadow: record only, never block
shield unset alert <URL>|all
shield status                                            # summary + upstream reachability
shield test alert                                        # test event to every alert target
```

### Running

systemd (root): run `shield init --systemd` (see `shield init --help`), or copy `deploy/systemd/shield.service`. Use the shipped unit: it runs as the unprivileged `shield` user (`useradd --system --no-create-home --shell /usr/sbin/nologin shield`) with sandboxing. Do not write your own unit with `ExecStart=shield start`: without `User=` it runs as root. Then:

```sh
systemctl daemon-reload && systemctl enable --now shield
```

Run directly: `shield start` (uses the config created on first run).

### Checking

```sh
shield doctor --config ./shield.yaml                              # checks config, upstream, permissions, and exposure
SHIELD_API_KEY=sk-shield-... shield doctor --config ./shield.yaml --self-test
```

`--self-test` verifies that a normal request returns 2xx, a prompt injection request returns 403, and a request without a key returns 401. On failure the exit code is non-zero. `--json` gives machine-readable output, and `--model NAME` selects the model.

## 2. Docker

```sh
docker compose -f deploy/docker/compose.ollama.yml up -d ollama
docker compose -f deploy/docker/compose.ollama.yml run --rm --no-deps shield \
  init --upstream http://ollama:11434 --out /etc/shield/shield.yaml --data-dir /var/lib/shield --json
docker compose -f deploy/docker/compose.ollama.yml up -d shield
```

> **Docker bypasses ufw.** A published port (`ports: "8443:8443"`) is routed by Docker's own firewall rules (the `DOCKER` chain), so `ufw deny 8443` or firewalld INPUT rules do **not** block it. Bind the port to a specific address (`"10.0.0.5:8443:8443"`, or `"127.0.0.1:8443:8443"` behind a reverse proxy) and/or filter in the `DOCKER-USER` chain. Never publish the LLM server's own port.
>
> The image's `HEALTHCHECK` runs `shield health`, a real `GET /healthz` on the API listener (no auth, no upstream call). It proves Shield is serving, not that the model answers: use `shield doctor --self-test` for an end-to-end test. Shield drains in-flight streams for up to ~30 s on stop: the compose files set `stop_grace_period: 45s`; with plain `docker run` pass `--stop-timeout 45`. Base images in the Dockerfile and the Ollama/vLLM compose files are pinned by digest; for production also pin the Shield image to a release tag or digest.

For vLLM, use `compose.vllm.yml`. In both files the LLM server is attached only to the internal network, and only Shield's 8443 is published externally. Image: `ghcr.io/qmdch1/llm-shield:latest`. For detailed steps and how to download models, see the comments at the top of each compose file.

## 3. Building from Source

```sh
git clone https://github.com/qmdch1/llm-shield && cd llm-shield
cargo build --release -p shield          # output: target/release/shield
```

Rust 1.94 or later is required.

## 4. Bypass Prevention (Important)

If the LLM server can be reached directly without going through Shield, there is no protection.

- Bind the LLM server to `127.0.0.1` only: Ollama `OLLAMA_HOST=127.0.0.1:11434`, vLLM/SGLang/llama.cpp `--host 127.0.0.1`, TGI `--hostname 127.0.0.1`.
- Or block the LLM port with a firewall (e.g. `ufw deny 11434/tcp`).
- `shield doctor` emits a `bypass` warning if the upstream port is also open on a non-loopback address.
- Exposing `0.0.0.0:8443` without TLS means plaintext HTTP. To expose it outside a trusted network, generate the config with `shield init --tls-cert/--tls-key` or use a TLS-terminating proxy.

## 5. Client Configuration

`<KEY>` is the client API key printed by `shield init`, and `<HOST>` is the Shield server address.

Python (OpenAI SDK):

```python
from openai import OpenAI
client = OpenAI(base_url="http://<HOST>:8443/v1", api_key="<KEY>")
print(client.chat.completions.create(
    model="MODEL", messages=[{"role": "user", "content": "Hello"}]
).choices[0].message.content)
```

JavaScript:

```js
import OpenAI from "openai";
const client = new OpenAI({ baseURL: "http://<HOST>:8443/v1", apiKey: "<KEY>" });
const r = await client.chat.completions.create({
  model: "MODEL", messages: [{ role: "user", content: "Hello" }],
});
console.log(r.choices[0].message.content);
```

curl:

```sh
curl http://<HOST>:8443/v1/chat/completions \
  -H "Authorization: Bearer <KEY>" -H "Content-Type: application/json" \
  -d '{"model":"MODEL","messages":[{"role":"user","content":"Hello"}]}'
```

Tools that use environment variables: `OPENAI_BASE_URL=http://<HOST>:8443/v1`, `OPENAI_API_KEY=<KEY>`.

**Browser frontends and DNS names.** Shield rejects (403) requests that a web page sends from a browser, so a malicious site cannot use the API through the user's browser (CSRF, DNS rebinding). This does not affect SDKs, curl or frontends that call Shield from their own server; most chat UIs (Open WebUI, LibreChat, ...) do that. If your frontend calls Shield **from the browser** (JavaScript in the page), list its origin:

```yaml
inbound:
  http:
    browser:
      allowed_origins: ["https://chat.example.internal"]   # scheme://host[:port], no path
```

Browser requests are also checked against DNS rebinding. A browser that reaches Shield by IP address, `localhost`, a single-label name (`shield`, a Docker service name), the machine's host name or a DNS name in the TLS certificate is accepted. If browsers reach Shield through any other DNS name (for example `http://llm.corp.example:8443`), add that name to `allowed_hosts: ["llm.corp.example"]` (or `"*.corp.example"`). SDKs, curl and backend servers are not affected and may use any name. To try the checks out first, set `action: alert`, which records `shield.origin` events without blocking.

## 6. Upgrading

- Binary: re-run `install.sh` (same options), then `systemctl restart shield`. The config and keys are kept (re-running `shield init` without `--force` refuses rather than overwriting).
- Docker: `docker compose -f deploy/docker/compose.ollama.yml pull shield && docker compose -f deploy/docker/compose.ollama.yml up -d shield`
- After upgrading, verify with `shield doctor --self-test`.

## 7. Uninstalling

```sh
systemctl disable --now shield; rm -f /etc/systemd/system/shield.service && systemctl daemon-reload
rm -f /usr/local/bin/shield ~/.local/bin/shield
rm -rf /etc/shield /var/lib/shield      # config, keys, history DB (unrecoverable; keep /var/lib/shield if you need to preserve audit data)
docker compose -f deploy/docker/compose.ollama.yml down      # if using Docker; keeps the volumes (config, keys, audit history)
# `down -v` also deletes those volumes (irreversible). Only after backing them up or when the history is not needed.
```

Before uninstalling, point clients back to the LLM server's original address and revert the binding and firewall changes.
