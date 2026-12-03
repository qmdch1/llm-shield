# Egress Guard Deployment Guide

How to narrow the paths by which the LLM server (and the tool runners and plugins running on top of it) can communicate externally down to **Shield's forward proxy alone**. For behavior and configuration keys, see [docs/09-egress-guard.md](../../docs/09-egress-guard.md).

It is blocked in two layers.

1. **Proxy assignment**: set `HTTP_PROXY`/`HTTPS_PROXY` on the LLM process so normal traffic goes through Shield.
2. **Bypass prevention (D76)**: block by default with a host firewall or network policy, so that even code that ignores the proxy settings (backdoors, malicious plugins, direct sockets) cannot get out. If you do only 1 and skip 2, the Egress Guard stops only "cooperative clients."

## 1. Shield Configuration

```yaml
listen:
  egress: "127.0.0.1:3128"   # same host. If on a separate host, an internal IP reachable only from the LLM server
egress:
  allow: ["huggingface.internal.corp", "*.mirror.corp"]
  require_request_context: true
```

For the full example, see [config/snippets/egress.yaml](../../config/snippets/egress.yaml).

## 2. Proxy Environment Variables

| Variable | Value | Notes |
|---|---|---|
| `HTTPS_PROXY` / `https_proxy` | `http://127.0.0.1:3128` | TLS destinations go out through a CONNECT tunnel. The proxy URL scheme is `http://`. |
| `HTTP_PROXY` / `http_proxy` | `http://127.0.0.1:3128` | Plaintext HTTP destinations (absolute-form requests) |
| `NO_PROXY` / `no_proxy` | `localhost,127.0.0.1,::1` | Runtime-internal traffic only. If you put an external domain here, the attempt to bypass the proxy gets blocked by the firewall. |

Some libraries in some languages read only one of the two cases, so set **both**.

With `binding: token`, the egress caller must present the request's **egress token** (a 128-bit random secret, not the `X-Request-Id`, which is sent to the LLM host and is always rejected) as `Proxy-Authorization: Bearer <token>` or `X-Shield-Egress-Token: <token>`. A client that can only use environment variables can also use `HTTPS_PROXY=http://<token>@127.0.0.1:3128` (the username of Basic auth). The token reaches the caller either through a trusted in-process integration (`ActiveRequestTable::egress_token`, `token_delivery: none`, the default) or, with `token_delivery: upstream_header`, as an `X-Shield-Egress-Token` header on the upstream request. Use `upstream_header` only when a trusted tool runner sits in front of the model and strips the header; otherwise the model server receives the token too.

### Notes by Runtime

- **vLLM**: Python (`requests`, `huggingface_hub`, `httpx`) honors `HTTPS_PROXY`. For offline operation, it is better to turn off downloads entirely with `HF_HUB_OFFLINE=1`. Multi-process/tensor parallelism uses loopback, so put loopback in `NO_PROXY`.
- **Ollama**: Model pulls use `HTTPS_PROXY`. As the Ollama docs say, do not set `HTTP_PROXY` (it tries to send even client connections through the proxy). To use the registry, put `registry.ollama.ai` and the blob CDN domains in allow; otherwise allow only an internal mirror.
- **llama.cpp** (`llama-server -hf ...`): libcurl reads `https_proxy` (lowercase) and `HTTPS_PROXY`. If you use only local GGUF files, leave allow empty.
- **TGI**: The launcher/router (Rust) and the downloader (Python) both honor `HTTPS_PROXY`. You can block downloads after startup with `HF_HUB_OFFLINE=1`.

## 3. systemd drop-in

`systemctl edit vllm.service` (`ollama.service` for Ollama):

```ini
[Service]
Environment="HTTPS_PROXY=http://127.0.0.1:3128" "https_proxy=http://127.0.0.1:3128"
Environment="HTTP_PROXY=http://127.0.0.1:3128" "http_proxy=http://127.0.0.1:3128"
Environment="NO_PROXY=localhost,127.0.0.1,::1" "no_proxy=localhost,127.0.0.1,::1"
# Independently of the firewall, you can also apply systemd's own filter (cgroup BPF).
IPAddressDeny=any
IPAddressAllow=localhost
# If Shield is on another host: IPAddressAllow=10.0.0.5
```

`IPAddressDeny=any` + `IPAddressAllow=localhost`alone is enough to keep the LLM service from reaching anything except loopback (= Shield egress). However, incoming API connections are subject to the same filter, so this can be used as is only in a setup where Shield is on the same host and connects to the upstream over loopback.

## 4. nftables (host default-deny)

[nftables.nft](nftables.nft)edit the `define`s (Shield uid, LLM uid, egress address and port, admin port) and then apply it.

```sh
nft -c -f deploy/egress/nftables.nft   # syntax check
nft -f deploy/egress/nftables.nft
sudo -u vllm curl -m3 https://example.com                                  # should fail
sudo -u vllm env HTTPS_PROXY=http://127.0.0.1:3128 curl -m3 https://example.com  # follows Shield's policy
```

- Instead of the uid, you can match on the systemd service cgroup (`socket cgroupv2 level 2 "system.slice/vllm.service"`).
- **Loopback is restricted, too.** Only Shield's egress port and the runtime's IPC ports (`LLM_IPC_PORTS`) are reachable on `lo` for the LLM user; DNS (53/853/5353) on loopback is dropped first, because a local stub resolver such as systemd-resolved (127.0.0.53) forwards queries to the network and would reopen DNS exfiltration. The rest of the host is unaffected (the chain policy stays `accept`, only the LLM uid is scoped). Set `LLM_IPC_PORTS` to the narrowest ports your runtime needs and test it. `IPAddressAllow=localhost` in the systemd drop-in above does not close this hole by itself: it still allows 127.0.0.53.
- **DNS (53/udp and tcp) is blocked too.** When a proxy is used, the client does not resolve names itself. If you leave DNS open, data leaks out straight through DNS tunneling (D80).
- Environments with only iptables: `iptables -A OUTPUT -m owner --uid-owner vllm -d 127.0.0.1 -p tcp --dport 3128 -j ACCEPT`, `-o lo -j ACCEPT`, and finally `-m owner --uid-owner vllm -j REJECT`. Add the same rules with ip6tables as well.

## 5. Docker: internal network

If you attach the LLM container only to an `internal: true` network, there is no default gateway and it cannot reach the outside. Only Shield is attached to both networks.

```yaml
services:
  vllm:
    image: vllm/vllm-openai:latest
    networks: [llm_internal]
    environment:
      HTTPS_PROXY: http://shield:3128
      HTTP_PROXY: http://shield:3128
      NO_PROXY: localhost,127.0.0.1
  shield:
    image: llm-shield:latest
    networks: [llm_internal, egress_out]
    ports: ["8443:8443"]            # only the API is published externally
    # shield.yaml: listen.egress: "0.0.0.0:3128" (reachable only from llm_internal)
    #              upstream.url: http://vllm:8000
networks:
  llm_internal:
    internal: true                  # no external routing
  egress_out: {}
```

Docker's built-in DNS (127.0.0.11) is used for service name resolution even on internal networks. External names do not resolve, but to be strict you can use the Shield container's fixed IP in `HTTPS_PROXY` and block the container's `dns:` setting.

## 6. Kubernetes NetworkPolicy (sketch)

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: { name: llm-egress-only-shield, namespace: llm }
spec:
  podSelector: { matchLabels: { app: vllm } }
  policyTypes: [Egress]
  egress:
    - to:
        - namespaceSelector: { matchLabels: { kubernetes.io/metadata.name: shield } }
          podSelector: { matchLabels: { app: shield } }
      ports: [{ protocol: TCP, port: 3128 }]
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: { name: shield-ingress, namespace: shield }
spec:
  podSelector: { matchLabels: { app: shield } }
  policyTypes: [Ingress]
  ingress:
    - from:
        - namespaceSelector: { matchLabels: { kubernetes.io/metadata.name: llm } }
          podSelector: { matchLabels: { app: vllm } }
      ports: [{ protocol: TCP, port: 3128 }]
    # + the API port is opened from the client side
```

- The policy above **blocks kube-dns too.** Put the Shield Service's ClusterIP directly in `HTTPS_PROXY` (`http://10.96.12.34:3128`). If you must open DNS, allow only kube-dns port 53, and either turn off external forwarding in CoreDNS or monitor its logs. Open DNS is a tunneling path.
- NetworkPolicy works only if the CNI (Calico, Cilium, etc.) supports it. With Cilium, keeping this structure (Shield as the single exit) instead of FQDN policies also gets you context binding and events.
- Shield blocks node metadata (169.254.169.254), but the direct path from a Pod must be blocked by NetworkPolicy (the policy above blocks everything except Shield, so it is covered).

## Checklist

- [ ] `curl https://example.com` (without the proxy) as the LLM user fails
- [ ] `dig example.com @8.8.8.8` as the LLM user fails
- [ ] When there is no request, a connection through the proxy gets 403 and an `egress.blocked` (critical, `unsolicited_egress`) event is raised
- [ ] Allowed domains pass only while a request is being processed
- [ ] The LLM user cannot connect to the Shield admin port
