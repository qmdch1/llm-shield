# Installation Guide

How to install LLM Shield (`shield`) in front of an on-premises LLM server. To hand the job to an AI coding agent, see [AGENTS.md](../AGENTS.md).

Layout: client -> **Shield (8443)** -> LLM server (127.0.0.1). Installation includes preventing clients from connecting to the LLM server directly (see "Bypass Prevention" below).

## 1. Binary Installation (Linux, macOS)

```sh
curl -fsSL https://raw.githubusercontent.com/qmdch1/llm-shield/main/install.sh | sh
shield --version
```

- Installs to `/usr/local/bin` if run as root, otherwise to `~/.local/bin`. Release binaries are installed after SHA-256 verification.
- Options: `--version vX.Y.Z` (a specific version), `--prefix DIR` (install into `DIR/bin`), `--from-source` (build with cargo; requires Rust 1.94 or later).
- Example: `curl -fsSL .../install.sh | sh -s -- --version v0.1.0 --prefix /opt/shield`

### Generating the Configuration

```sh
shield init --detect          # find the LLM server on localhost and generate the config, API key, and admin token
```

- If the server is elsewhere, use `--upstream http://HOST:PORT`.
- Main options: `--listen 0.0.0.0:8443`, `--admin 127.0.0.1:9000`, `--out PATH`, `--data-dir DIR`, `--shadow`(log only, do not block), `--webhook URL [--webhook-secret S]`, `--tls-cert/--tls-key`, `--json`, `--print` (preview without saving), `--force` (overwrite; a new key and token are issued).
- Run as root, it creates `/etc/shield/shield.yaml` and `/var/lib/shield`; as a regular user, it creates `./shield.yaml` and `./shield-data`.
- The client API key and admin token are shown **only once in the output** (files are under `secrets/`, with permissions 0600). Only SHA-256 hashes are stored in the config file.

### Running

systemd (root):

```sh
shield init --detect --systemd        # creates /etc/systemd/system/shield.service
systemctl daemon-reload && systemctl enable --now shield
```

Run directly:

```sh
shield --config ./shield.yaml --check     # confirm "configuration OK"
shield --config ./shield.yaml
```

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
- Exposing `0.0.0.0:8443` without TLS means plaintext HTTP. To expose it outside a trusted network, use `--tls-cert/--tls-key` or a TLS-terminating proxy.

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

## 6. Upgrading

- Binary: re-run `install.sh` (same options), then `systemctl restart shield`. The config and keys are kept (re-running `shield init` without `--force` refuses rather than overwriting).
- Docker: `docker compose -f deploy/docker/compose.ollama.yml pull shield && docker compose -f deploy/docker/compose.ollama.yml up -d shield`
- After upgrading, verify with `shield doctor --self-test`.

## 7. Uninstalling

```sh
systemctl disable --now shield; rm -f /etc/systemd/system/shield.service && systemctl daemon-reload
rm -f /usr/local/bin/shield ~/.local/bin/shield
rm -rf /etc/shield /var/lib/shield      # config, keys, history DB (unrecoverable; keep /var/lib/shield if you need to preserve audit data)
docker compose -f deploy/docker/compose.ollama.yml down -v    # if using Docker (-v also deletes volumes)
```

Before uninstalling, point clients back to the LLM server's original address and revert the binding and firewall changes.
