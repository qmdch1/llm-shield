# 09. Egress Guard (자동 유출 차단)

"요청이 없으면 데이터는 나가지 않는다"를 지키는 부분입니다. LLM 서버와 그 위의 툴 실행기·플러그인이 외부로 나가는 유일한 길을 Shield의 forward proxy(`listen.egress`)로 만들고, 기본은 전부 차단합니다. 기능 명세는 [02. 기능 명세 §3](02-features.md), 방어 기법은 [05 §J](05-defense-techniques.md)의 D76–D80과 D119입니다. 배포(방화벽, systemd, Docker, K8s)는 [deploy/egress/README.md](../deploy/egress/README.md)를 보세요.

## 1. 동작

`crates/shield-egress`. 연결 하나마다 아래 순서로 검사하고, 하나라도 걸리면 거부하고 `egress.blocked` 이벤트를 남깁니다.

| 순서 | 검사 | 기법 | 거부 시 |
|---|---|---|---|
| 1 | 요청 헤더 읽기: `max_header_bytes`, `header_timeout` 안에 끝나야 함 (slowloris) | | 431 / 408 |
| 2 | 형식: `CONNECT host:port` 또는 `GET http://host/path` 같은 absolute-form만. origin-form(`GET /`), `https://` absolute-form, 그 밖의 스킴은 거부 | | 400 |
| 3 | **요청 컨텍스트 바인딩**: 진행 중인 사용자 요청이 없으면 거부. `binding: token`이면 진행 중인 요청 ID를 직접 대야 함 | D78 | 403 (critical) / 407 |
| 4 | **호스트 정규화**: 소문자, 끝의 `.` 제거, 비ASCII 거부(punycode `xn--`는 그대로), `2130706433`·`0x7f.1`·`0177.0.0.1`·`127.1` 같은 비정규 숫자 IP 거부 | D119 | 403 |
| 5 | **라벨 가드**: 라벨 길이 `dns_guard.max_label_len` 초과 거부 | D80 | 403 |
| 6 | **allowlist**: `egress.allow`에 맞는 호스트·포트만 허용 (`default: deny`) | D77 | 403 |
| 7 | **인코딩 라벨**: `*.suffix` 와일드카드로 허용된 경우, 접미사 왼쪽 라벨이 인코딩된 데이터처럼 보이면 거부 | D80 | 403 |
| 8 | **DNS 고정**: 한 번만 해석하고 모든 주소를 검사. 하나라도 내부 주소(loopback, 사설, link-local, CGNAT, ULA, multicast, unspecified, 메타데이터 `169.254.169.254`·`fd00:ec2::254`, IPv4-mapped 등)이고 `allow_private`에 없으면 거부. 연결은 검사한 IP로만 (재해석 없음 → DNS rebinding 불가) | D119 | 403 |
| 9 | CONNECT: `200` 응답 후 **업스트림에 붙기 전에** 클라이언트의 첫 바이트를 읽음. TLS ClientHello가 아니면 거부(`allow_non_tls_connect`로 완화), SNI가 있는데 CONNECT 호스트와 다르면 거부(도메인 프론팅). IP로 CONNECT한 터널에 SNI가 있으면 역시 불일치 | D79 | 연결 종료 |
| 9' | 평문 HTTP: `Host` 헤더가 요청 URL의 호스트·포트와 다르면 거부. `Transfer-Encoding` 본문은 받지 않음(411), `Content-Length`가 업로드 한도를 넘으면 413 | D79 | 403 / 411 / 413 |
| 10 | 연결 후: 클라이언트→원격 바이트 `max_upload_bytes`, 양방향 합계 `max_total_bytes`, 무통신 `idle_timeout`. 한도를 넘으면 즉시 끊고 이벤트 | | 연결 종료 |
| 11 | 연결 중 바인딩한 요청이 끝나면(any_active: 진행 중 요청이 0개, token: 지정한 요청 종료) 0.5초 안에 연결을 끊음 | D78 | 연결 종료 |

- 동시 연결(헤더 대기 포함)은 `max_tunnels`개까지. 넘으면 503 + 이벤트(`max_tunnels`).
- 평문 HTTP는 연결당 요청 하나만 처리합니다. 업스트림에는 `Connection: close`를 붙이고, hop-by-hop 헤더와 `Proxy-Authorization`, `X-Shield-Request-Id`는 빼고 보냅니다.
- 거부 응답 본문에는 이유를 쓰지 않습니다(`403 Forbidden`). 이유는 이벤트와 로그에만 남습니다.
- 허용된 연결은 닫힐 때 `tracing` info 로그(`target=shield::egress`)로 목적지, 연결한 IP, 송수신 바이트, 지속 시간, 종료 사유, 바인딩된 request_id를 남깁니다.

### 요청 컨텍스트 바인딩 (D78)

`shield-proxy`가 요청을 처리하는 동안 `ActiveRequestTable`(`Registry::active_requests`)에 요청을 등록하고, 응답(스트리밍 포함)이 끝나면 지웁니다. Egress Guard는 같은 테이블을 봅니다.

- `require_request_context: true`(기본)이고 테이블이 비어 있으면 **무조건 거부, severity critical** (`unsolicited_egress`). 아무도 묻지 않았는데 호스트가 밖으로 말을 거는 상황 — 백도어, 텔레메트리, 비콘입니다.
- `binding: any_active`(기본): 진행 중인 요청이 하나라도 있으면 통과. 이벤트에는 클라이언트가 댄 요청 ID, 또는 진행 중 요청이 하나뿐이면 그 ID를 붙입니다.
- `binding: token`: 클라이언트가 진행 중인 요청 ID를 대야 합니다. `Proxy-Authorization: Bearer <id>`, `X-Shield-Request-Id: <id>`, 또는 `Proxy-Authorization: Basic`의 사용자 이름이나 비밀번호(`HTTPS_PROXY=http://<id>@shield:3128`). 없으면 407(`missing_request_token`), 끝났거나 모르는 ID면 403(`unknown_request_token`). Shield는 업스트림 요청에 `X-Request-Id: <id>`를 붙이므로 툴 실행기가 이 값을 받아 쓰면 됩니다.

### 라벨 가드 (D80, 일부)

- 모든 호스트: 라벨이 `max_label_len`(기본 50)보다 길면 거부.
- `*.suffix`로만 허용된 호스트: 접미사 왼쪽 라벨 중 하나라도 아래에 해당하면 거부(`entropy_min_len` 미만 라벨은 제외).
  - 16자 이상의 16진수 문자열(숫자·문자 섞임)
  - 문자↔숫자 전환이 4번 이상(base32/base64 형태, `xn--` 라벨은 제외)
  - 20자 이상이고 Shannon 엔트로피가 `max_entropy`(기본 4.0 bit/char) 이상
- 정확히 일치하는 항목(`api.example.com`)으로 허용된 호스트에는 엔트로피 검사를 하지 않습니다.

### 이벤트

| 필드 | 값 |
|---|---|
| `kind` | `egress.blocked` |
| `stage` | `egress` |
| `findings[0]` | detector `egress`, rule `egress.<reason>`, category `egress_violation`, evidence `host:port <reason> (상세)` |
| `severity` | `unsolicited_egress` critical, `malformed_client_hello`·`total_cap`·`max_tunnels` medium, 나머지 high |
| `request_id`, `path`, `model` | 바인딩된 요청이 있으면 |
| `source.client_ip` | 프록시에 붙은 주소(LLM 호스트) |

reason: `unsolicited_egress`, `missing_request_token`, `unknown_request_token`, `invalid_host`, `not_allowlisted`, `private_address`, `dns_label_too_long`, `dns_label_encoded`, `sni_mismatch`, `non_tls_tunnel`, `malformed_client_hello`, `host_header_mismatch`, `upload_cap`, `total_cap`, `max_tunnels`.

**폭주 집계**: 같은 목적지(`host:port`)와 같은 reason은 `event_window`(기본 60초) 안에서 첫 건만 바로 발행하고, 나머지는 세어 두었다가 창이 닫힐 때 "repeated N more time(s) within 60s"가 붙은 요약 이벤트 한 건으로 발행합니다. 비콘이 초당 수십 번 시도해도 알림은 창마다 최대 두 건입니다.

## 2. 설정

```yaml
listen:
  egress: "127.0.0.1:3128"

egress:
  default: deny
  allow: ["huggingface.internal.corp", "*.mirror.corp", "pypi.corp:8443", "10.20.0.0/16:443"]
  require_request_context: true
```

예시 전체: [config/snippets/egress.yaml](../config/snippets/egress.yaml).

| 키 | 기본값 | 설명 |
|---|---|---|
| `default` | `deny` | `allow`로 바꾸면 allowlist 검사를 건너뜀(다른 검사는 유지). 경고 출력 |
| `allow` | `[]` | 허용 목적지 목록 (아래 문법) |
| `default_ports` | `[80, 443]` | 포트를 적지 않은 항목이 허용하는 포트 |
| `require_request_context` | `true` | 진행 중인 요청이 없으면 거부(critical) |
| `binding` | `any_active` | `any_active` 또는 `token` |
| `allow_private` | `[]` | 접속을 허용할 내부 대역(CIDR). 사내 미러가 사설 IP면 여기에 넣음 |
| `allow_non_tls_connect` | `false` | TLS가 아닌 CONNECT 터널 허용(SNI 검사 불가). 첫 바이트를 1초 기다린 뒤 서버가 먼저 말하는 프로토콜도 통과 |
| `max_upload_bytes` | `10485760` (10 MiB) | 연결당 클라이언트→원격 바이트 한도 |
| `max_total_bytes` | 없음(무제한) | 연결당 양방향 합계 한도 |
| `connect_timeout` | `10s` | DNS 해석과 업스트림 TCP 연결 각각의 제한 |
| `idle_timeout` | `2m` | 양방향 모두 무통신이면 종료 |
| `header_timeout` | `10s` | 요청 헤더(CONNECT는 ClientHello까지) 수신 제한 |
| `max_header_bytes` | `16384` | 요청 헤더 최대 크기(최대 64개 헤더) |
| `max_tunnels` | `256` | 동시 연결 수 |
| `event_window` | `60s` | 이벤트 집계 창 |
| `dns_guard.max_label_len` | `50` | 라벨 최대 길이(1–63) |
| `dns_guard.entropy_check` | `true` | 와일드카드 아래 인코딩 라벨 검사 |
| `dns_guard.entropy_min_len` | `12` | 이보다 짧은 라벨은 엔트로피 검사 제외 |
| `dns_guard.max_entropy` | `4.0` | 20자 이상 라벨의 엔트로피 기준(bit/char) |

### allow 문법

| 항목 | 의미 |
|---|---|
| `api.example.com` | 정확히 그 호스트, `default_ports` |
| `*.mirror.corp` | `mirror.corp` **아래의** 모든 이름(`a.mirror.corp`, `a.b.mirror.corp`). `mirror.corp` 자체는 아님 |
| `pypi.corp:8443` | 지정 포트만 |
| `files.corp:*` | 모든 포트 |
| `203.0.113.7`, `10.20.0.0/16:443` | IP로 직접 접속하는 목적지(CONNECT 10.20.1.5:443). 이름으로 접속한 경우에는 쓰이지 않음 |
| `[2001:db8::/32]:443`, `2001:db8::1` | IPv6 (포트를 붙이려면 대괄호) |

- 내부 IP를 목적지로 허용하려면 `allow`(목적지)와 `allow_private`(SSRF 예외) **둘 다** 필요합니다. 이름이 내부 IP로 해석되는 사내 미러도 `allow_private`가 필요합니다.
- 검증 오류(시작 실패): 잘못된 allow 항목(URL, 중간 와일드카드, 포트 0 등), 빈 `default_ports`, 0인 한도·타임아웃, `max_label_len` 범위 밖.
- 경고: `default: allow`, `require_request_context: false`, `allow_non_tls_connect: true`, `allow_private`에 `/0`, TLD 전체 와일드카드(`*.com`), 엔트로피 검사 끔.

## 3. 한계

- **TLS를 가로채지 않습니다.** CONNECT 터널 안은 암호문이라 본문 DLP(D82)는 불가능합니다. 허용 도메인으로의 유출은 업로드 한도(`max_upload_bytes`)와 컨텍스트 바인딩으로만 줄입니다. 본문 검사는 v2(D82, TLS 가로채기 허용 시)입니다.
- **DNS 터널링은 프록시만으로 못 막습니다.** Shield는 프록시로 들어온 이름만 봅니다. LLM 호스트가 53번으로 직접 질의하면 Shield를 거치지 않으므로 nftables/NetworkPolicy로 **직접 DNS를 막아야** 합니다([deploy/egress](../deploy/egress/README.md)). 라벨 가드는 허용 도메인 아래 서브도메인에 실어 보내는 유출만 다룹니다(D80 일부; 질의 빈도 탐지와 내장 DNS 리졸버는 v2).
- **ECH(Encrypted ClientHello)**: 바깥 SNI만 보입니다. 바깥 SNI가 CONNECT 호스트와 다르면 불일치로 거부되고, 같으면 안쪽 이름은 확인하지 못합니다.
- SNI가 없는 ClientHello는 통과합니다(CONNECT 호스트가 allowlist를 통과한 뒤이므로). 업스트림 인증서가 그 호스트의 것인지는 클라이언트의 TLS 검증에 맡깁니다.
- 평문 HTTP는 연결당 요청 하나, `Content-Length` 본문만 지원합니다(chunked 업로드는 411). keep-alive 파이프라이닝은 지원하지 않습니다.
- `any_active` 바인딩은 "누군가의 요청이 진행 중"인지만 봅니다. 동시 요청이 많은 서버에서는 요청과 아웃바운드의 대응을 보장하지 않으므로, 툴 실행기처럼 요청 ID를 전달할 수 있는 구성에서는 `token`을 쓰세요.
- 시스템 리졸버(`getaddrinfo`)를 씁니다. `/etc/hosts`와 시스템 DNS 설정을 따르고, 해석 결과는 매 연결 검사합니다.
- 프록시를 거치지 않는 트래픽은 Shield가 볼 수 없습니다. 호스트 방화벽(D76)이 빠지면 Egress Guard는 협조적인 클라이언트만 막습니다.
