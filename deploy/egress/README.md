# Egress Guard 배포 가이드

LLM 서버(와 그 위에서 도는 툴 실행기·플러그인)가 외부와 통신할 수 있는 길을 **Shield의 forward proxy 하나**로 좁히는 방법입니다. 동작과 설정 키는 [docs/09-egress-guard.md](../../docs/09-egress-guard.md)를 보세요.

두 겹으로 막습니다.

1. **프록시 지정**: LLM 프로세스에 `HTTP_PROXY`/`HTTPS_PROXY`를 줘서 정상 트래픽이 Shield를 거치게 합니다.
2. **우회 차단(D76)**: 프록시 설정을 무시하는 코드(백도어, 악성 플러그인, 직접 소켓)도 나갈 수 없게 호스트 방화벽·네트워크 정책으로 기본 차단합니다. 1만 하고 2를 빼면 Egress Guard는 "협조적인 클라이언트"만 막습니다.

## 1. Shield 설정

```yaml
listen:
  egress: "127.0.0.1:3128"   # 같은 호스트. 별도 호스트면 LLM 서버에서만 닿는 내부 IP
egress:
  allow: ["huggingface.internal.corp", "*.mirror.corp"]
  require_request_context: true
```

전체 예시는 [config/snippets/egress.yaml](../../config/snippets/egress.yaml)입니다.

## 2. 프록시 환경 변수

| 변수 | 값 | 비고 |
|---|---|---|
| `HTTPS_PROXY` / `https_proxy` | `http://127.0.0.1:3128` | TLS 목적지는 CONNECT 터널로 나갑니다. 프록시 URL 스킴은 `http://`입니다. |
| `HTTP_PROXY` / `http_proxy` | `http://127.0.0.1:3128` | 평문 HTTP 목적지 (absolute-form 요청) |
| `NO_PROXY` / `no_proxy` | `localhost,127.0.0.1,::1` | 런타임 내부 통신만. 외부 도메인을 넣으면 프록시를 우회하려다 방화벽에 막힙니다. |

언어별로 대소문자 중 한쪽만 읽는 라이브러리가 있으니 **둘 다** 설정하세요.

`binding: token`을 쓰면 툴 실행기는 Shield가 업스트림에 붙여 주는 `X-Request-Id` 값을 받아 프록시 요청에 `Proxy-Authorization: Bearer <id>` 또는 `X-Shield-Request-Id: <id>`로 실어야 합니다. 환경 변수만 쓸 수 있는 클라이언트는 `HTTPS_PROXY=http://<id>@127.0.0.1:3128`(Basic 인증의 사용자 이름)도 됩니다.

### 런타임별 메모

- **vLLM**: Python(`requests`, `huggingface_hub`, `httpx`)이 `HTTPS_PROXY`를 따릅니다. 오프라인 운영이면 `HF_HUB_OFFLINE=1`로 다운로드 자체를 끄는 편이 낫습니다. 멀티 프로세스/텐서 병렬은 loopback을 쓰므로 `NO_PROXY`에 loopback을 넣습니다.
- **Ollama**: 모델 pull은 `HTTPS_PROXY`를 씁니다. Ollama 문서대로 `HTTP_PROXY`는 설정하지 마세요(클라이언트 연결까지 프록시로 보내려 합니다). 레지스트리를 쓰려면 `registry.ollama.ai`와 blob CDN 도메인을 allow에 넣고, 아니면 사내 미러만 허용합니다.
- **llama.cpp** (`llama-server -hf ...`): libcurl이 `https_proxy`(소문자)와 `HTTPS_PROXY`를 읽습니다. 로컬 GGUF만 쓰면 allow를 비워 두세요.
- **TGI**: 런처·라우터(Rust)와 다운로더(Python) 모두 `HTTPS_PROXY`를 따릅니다. `HF_HUB_OFFLINE=1`로 기동 후 다운로드를 막을 수 있습니다.

## 3. systemd drop-in

`systemctl edit vllm.service` (Ollama는 `ollama.service`):

```ini
[Service]
Environment="HTTPS_PROXY=http://127.0.0.1:3128" "https_proxy=http://127.0.0.1:3128"
Environment="HTTP_PROXY=http://127.0.0.1:3128" "http_proxy=http://127.0.0.1:3128"
Environment="NO_PROXY=localhost,127.0.0.1,::1" "no_proxy=localhost,127.0.0.1,::1"
# 방화벽과 별개로 systemd 자체 필터도 걸 수 있습니다 (cgroup BPF).
IPAddressDeny=any
IPAddressAllow=localhost
# Shield가 다른 호스트면: IPAddressAllow=10.0.0.5
```

`IPAddressDeny=any` + `IPAddressAllow=localhost`만으로도 LLM 서비스는 loopback(=Shield egress) 외에는 나갈 수 없습니다. 다만 들어오는 API 연결도 같은 필터를 받으므로 Shield가 같은 호스트에서 loopback으로 업스트림에 붙는 구성에서만 그대로 쓸 수 있습니다.

## 4. nftables (호스트 default-deny)

[nftables.nft](nftables.nft)의 `define`(Shield uid, LLM uid, egress 주소·포트, admin 포트)을 고친 뒤 적용합니다.

```sh
nft -c -f deploy/egress/nftables.nft   # 문법 검사
nft -f deploy/egress/nftables.nft
sudo -u vllm curl -m3 https://example.com                                  # 실패해야 함
sudo -u vllm env HTTPS_PROXY=http://127.0.0.1:3128 curl -m3 https://example.com  # Shield 정책대로
```

- uid 대신 systemd 서비스 cgroup(`socket cgroupv2 level 2 "system.slice/vllm.service"`)으로 매칭할 수 있습니다.
- **DNS(53/udp·tcp)도 막습니다.** 프록시를 쓰면 클라이언트는 이름을 직접 해석하지 않습니다. DNS를 열어 두면 DNS 터널링으로 그대로 새어 나갑니다(D80).
- iptables만 있는 환경: `iptables -A OUTPUT -m owner --uid-owner vllm -d 127.0.0.1 -p tcp --dport 3128 -j ACCEPT`, `-o lo -j ACCEPT`, 마지막에 `-m owner --uid-owner vllm -j REJECT`. ip6tables도 같이 넣어야 합니다.

## 5. Docker: internal 네트워크

LLM 컨테이너를 `internal: true` 네트워크에만 붙이면 기본 게이트웨이가 없어 외부로 나갈 수 없습니다. Shield만 두 네트워크에 붙입니다.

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
    ports: ["8443:8443"]            # API만 외부 공개
    # shield.yaml: listen.egress: "0.0.0.0:3128" (llm_internal에서만 닿음)
    #              upstream.url: http://vllm:8000
networks:
  llm_internal:
    internal: true                  # 외부 라우팅 없음
  egress_out: {}
```

Docker 내장 DNS(127.0.0.11)는 internal 네트워크에서도 서비스 이름 해석에 쓰입니다. 외부 이름은 해석되지 않지만, 엄격하게 하려면 `HTTPS_PROXY`에 Shield 컨테이너의 고정 IP를 쓰고 컨테이너 `dns:` 설정을 막을 수 있습니다.

## 6. Kubernetes NetworkPolicy (스케치)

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
    # + API 포트는 클라이언트 쪽에서
```

- 위 정책은 **kube-dns도 막습니다.** `HTTPS_PROXY`에는 Shield Service의 ClusterIP를 직접 넣으세요(`http://10.96.12.34:3128`). DNS를 꼭 열어야 하면 kube-dns 53번만 허용하고, CoreDNS에서 외부 포워딩을 끄거나 로그를 감시하세요. 열린 DNS는 터널링 경로입니다.
- NetworkPolicy는 CNI(Calico, Cilium 등)가 지원해야 동작합니다. Cilium이면 FQDN 정책 대신 이 구조(Shield 단일 출구)를 유지하는 편이 컨텍스트 바인딩·이벤트를 함께 얻습니다.
- 노드 메타데이터(169.254.169.254)는 Shield가 차단하지만, Pod에서 직접 가는 길은 NetworkPolicy가 막아야 합니다(위 정책은 Shield 외 전부 차단이므로 포함).

## 점검 목록

- [ ] LLM 사용자로 `curl https://example.com`(프록시 없이)이 실패한다
- [ ] LLM 사용자로 `dig example.com @8.8.8.8`이 실패한다
- [ ] 요청이 없을 때 프록시 경유 접속이 403이고 `egress.blocked`(critical, `unsolicited_egress`) 이벤트가 생긴다
- [ ] 허용 도메인은 요청 처리 중에만 통과한다
- [ ] Shield admin 포트에 LLM 사용자가 붙을 수 없다
