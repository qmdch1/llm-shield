# 웹서버·CDN·로드밸런서 뒤에 배치하기

Shield 는 `listen.api`(기본 `0.0.0.0:8443`)에서 HTTP(또는 HTTPS)로 서비스합니다. HTTP 를 중계하는 장비나 서비스라면 무엇이든 앞에 둘 수 있습니다. 이 문서는 제품별 적용 방법과, 여기에 없는 제품에 적용할 공통 점검 항목을 정리합니다. Shield 자체의 설치는 [설치 안내서](install.md)를 보십시오. 영문판: [docs/DEPLOYMENT.md](../DEPLOYMENT.md)

예제 설정 파일은 [deploy/proxy/](../../deploy/proxy/README.md)에 있으며 다음 자리표시자를 씁니다.

| 자리표시자 | 뜻 |
|---|---|
| `llm.example.com` | 업무 시스템이 호출하는 이름 |
| `shield.example.net:8443` | 프록시가 Shield 에 접속하는 주소 (같은 서버면 `127.0.0.1:8443`) |
| `#tls ` 로 시작하는 줄 | Shield 가 직접 HTTPS 를 서비스할 때 사용합니다. 앞의 `#tls ` 를 지우고 그 위의 주석을 따르십시오 |

## 방법 선택

| 현재 구성 | 사용할 방법 | 해당 절 | 검증 방식 |
|---|---|---|---|
| 웹서버 없이 Shield 서버 1대 | Shield 자체 TLS(`tls:`). 프록시 불필요 | [설치 안내서](install.md) | |
| nginx | nginx 를 TLS 프록시로 | [nginx](#nginx) | 컨테이너에서 실행 |
| Apache httpd (Tomcat 앞의 웹서버) | `mod_proxy_http` | [Apache httpd](#apache-httpd) | 컨테이너에서 실행 |
| Tomcat 의 Java 업무 시스템이 LLM 을 호출 | 애플리케이션의 호출 주소를 Shield 로 변경 | [Apache Tomcat](#apache-tomcat-과-java-애플리케이션) | 컨테이너에서 실행 |
| Cloudflare | Tunnel, 프록시 DNS, Access, AI Gateway | [Cloudflare](#cloudflare) | 공급사 문서 기준 (Tunnel 파일은 문법 검사) |
| HAProxy | HTTP frontend / backend | [HAProxy](#haproxy) | 컨테이너에서 실행 |
| Caddy | `reverse_proxy` | [Caddy](#caddy) | 컨테이너에서 실행 |
| Traefik v3 | 라우터와 서비스 | [Traefik](#traefik) | 컨테이너에서 실행 |
| Kubernetes | Gateway API `HTTPRoute` | [Kubernetes](#kubernetes-gateway-api) | 스키마 검사만 |
| AWS | Application Load Balancer | [AWS ALB](#aws-application-load-balancer) | 공급사 문서 기준 |
| WebtoB, F5 BIG-IP, IIS ARR, 그 밖의 제품 | 공통 점검 항목을 해당 제품 설정에 적용 | [공통 점검 항목](#공통-점검-항목) | |

실행해 확인한 버전(2026년 12월): nginx 1.30.9, Apache httpd 2.4.72, HAProxy 3.2.29, Caddy 2.11.9, Traefik 3.8.3, Tomcat 10.1.63(JDK 21). 뒤에는 Shield 와 모의 모델 서버를 두었습니다.

## 공통 점검 항목

| | 항목 | 내용 |
|---|---|---|
| a | 스트리밍 응답을 버퍼링하지 않기 | 도착한 조각을 바로 전달합니다. `text/event-stream` 은 압축하지 마십시오. 압축된 크기로 `stream.padding` 이 감추는 정보가 드러날 수 있습니다. |
| b | 읽기·유휴 제한 시간은 keepalive 간격보다 길게 | 스트림이 조용한 동안 Shield 는 `stream.keepalive_s`(15초)마다 `: keepalive` 를 보냅니다. 스트리밍이 아닌 응답은 완성될 때까지 아무것도 보내지 않으므로 가장 긴 생성 시간(`upstream.max_response_s`, 기본 1800초)도 감당해야 합니다. 예제는 600초입니다. |
| c | 요청 본문 제한은 Shield 이상으로 | 텍스트는 `inbound.max_body_kb`(8192)까지입니다. 이미지·음성·파일은 base64 로 JSON 안에 실려 오며, 이런 요청은 `inbound.media.max_body_kb`(32768)까지 갑니다. 32 MiB 를 허용하십시오. |
| d | 클라이언트 주소는 `X-Forwarded-For` 로 전달 | Shield 에서 보이는 프록시의 접속 주소를 `auto_block.trusted_proxies` 에 등록하고, `inbound.ip_allow` 도 확인합니다. [아래](#클라이언트-주소) 참고. |
| e | API 리스너만 중계 | `listen.admin`(기본 `127.0.0.1:9000`)은 중계하거나 외부에 열지 마십시오. |
| f | 상태 확인은 `GET /healthz` | 인증이 필요 없으며 `200` 과 `ok` 를 반환합니다. |
| g | Shield 우회 차단 | 클라이언트가 LLM 서버에 직접 접속할 수 없어야 합니다. LLM 서버는 루프백에 바인딩하거나 방화벽으로 막으십시오. |
| h | TLS | 프록시에서 TLS 를 종료하고 루프백·내부망으로 Shield 에 접속하거나, 사내 CA 로 Shield 자체 TLS 에 접속합니다. [아래](#프록시와-shield-사이의-tls) 참고. |

다음 항목도 확인하십시오. 실제 문제는 대부분 여기에서 생깁니다.

| | Shield 의 동작 | 조치 |
|---|---|---|
| i | 유휴 연결을 `inbound.http.header_read_timeout_s`(10초) 뒤에 닫음 | 프록시의 Shield 쪽 keep-alive 를 그보다 짧게 하거나(예제는 5초) 값을 늘립니다(재시작 필요). 그렇지 않으면 재사용한 연결에서 502 가 날 수 있습니다. |
| j | `Upgrade` 헤더가 있으면 거부(`400 upgrade_not_supported`). 단, HTTP/1.1 에서 `h2c` 만 제안하는 경우(JDK `HttpClient` 가 `http://` URL 에 보냄)는 제안을 무시하고 HTTP/1.1 로 응답 | `Upgrade` / `Connection: upgrade` 를 전달하지 마십시오. 다른 곳에서 복사한 WebSocket 설정은 지웁니다. |
| k | 인증은 `Authorization: Bearer` 만 받음 | 프록시는 이 헤더를 그대로 전달해야 하며 자체 `Basic` 인증 정보를 넣으면 안 됩니다. |
| l | 브라우저 요청은 `Origin`·`Host` 를 검사 | 웹 화면이 프록시를 거쳐 Shield 를 호출하면 공개 이름을 `inbound.http.browser.allowed_hosts` 에, 화면의 출처를 `allowed_origins` 에 추가합니다(reload). 없으면 `403 origin_not_allowed`. SDK 와 `curl` 은 해당 없습니다. |
| m | `inbound.http.body_read_timeout_s`(30초)는 본문을 받는 **전체** 시간 | 업로드를 그대로 흘려보내는 프록시는 느린 클라이언트의 속도가 Shield 까지 전달됩니다. 느린 회선에서 큰 파일을 보내면 값을 늘리십시오(재시작). nginx 는 기본으로 본문을 모아서 보냅니다. |
| n | 응답 검사를 위해 끝부분을 잠시 보류함 | 짧은 답변은 마지막에 한꺼번에 도착할 수 있습니다. 긴 답변으로 확인한 뒤에 프록시를 의심하십시오. |
| o | Ollama 고유 스트림(`/api/chat`, `/api/generate`, NDJSON)에는 keepalive 가 없음 | Ollama 클라이언트는 모든 줄을 JSON 으로 해석하므로 채움 데이터를 보낼 수 없습니다. 이 경로의 프록시 읽기·유휴 제한 시간을 `upstream.timeout_s`(120초, 모델 서버의 첫 응답을 기다리는 시간)와 `upstream.idle_timeout_s`(300초, 스트림 중간에 모델 서버의 침묵을 허용하는 시간)를 더한 값 이상으로 하십시오. 예제의 600초는 두 기본값을 모두 감당합니다. Shield 가 완성될 때까지 보류하는 긴 도구 호출은 침묵을 더 늘릴 수 있습니다. 또는 `: keepalive` 가 오는 `/v1` 경로를 쓰십시오. |

### 프록시 뒤에 둘 때의 Shield 설정

```yaml
auto_block:
  trusted_proxies: ["192.0.2.10/32"]   # Shield 에서 보이는 프록시 주소 (재시작)
inbound:
  http:
    browser:                           # 브라우저가 프록시를 거쳐 호출할 때만 (reload)
      allowed_hosts: ["llm.example.com"]
      allowed_origins: ["https://chat.example.com"]
```

### 키 없는 클라이언트가 보는 응답

| 요청 | 기본 | `auth.check_before_routing: true` |
|---|---|---|
| Shield 가 제공하는 경로 | `401` | `401` |
| 제공하는 경로에 다른 메서드 | `405` 와 `Allow` | `401` |
| Shield 가 제공하지 않는 경로 | 제공하는 경로 목록이 담긴 `404` | `401` (제공하는 경로와 같은 응답) |
| 허용된 origin 의 CORS preflight (`Origin`, `Access-Control-Request-Method` 가 있는 `OPTIONS`) | 경로와 관계없이 같은 `204` | 같음 |
| `GET /healthz` | `200` | `200` |

`auth.check_before_routing`(기본 `false`, reload 로 적용)은 `auth.cloudflare_access` 가 토큰을 확인하듯, Shield 가 경로를 보기 전에 키나 JWT 를 확인합니다. 유효한 인증 정보가 없는 클라이언트는 어떤 경로가 있는지 알 수 없습니다. 유효한 키가 있으면 기본 열과 같이 응답합니다. 제공하지 않는 경로로 온 요청은 그대로 이벤트를 남기고(관리·스캐너 경로는 `admin_endpoint_probe`, 나머지는 `path_not_allowed`), 탐색 경로 요청은 차단 목록 위반 1회(탐색)만 기록하며 인증 실패를 함께 세지 않습니다. 그 밖의 거부는 모두 인증 실패로 셉니다(`auto_block.auth_failure_threshold`). 그래서 키 없이 `/health` 나 `/api/tags` 를 주기적으로 묻는 프런트엔드도 인증 실패로 셉니다. 기본값이 꺼짐인 이유는, 제공하는 경로를 알려 주는 `404` 가 기본 URL 을 잘못 적은 클라이언트에 도움이 되고, 켜면 그런 주기적 요청이 인증 실패로 쌓이기 때문입니다. `auth.required: false` 에서는 잘못된 인증 정보만 경로 확인 전에 거부합니다.

### 외부 연결과 프록시

| 연결 | 프록시 |
|---|---|
| 업스트림 모델 서버, guard 모델(`guard.endpoint`), 웹훅, 클러스터 노드 | 항상 직접 연결합니다. `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY` 는 읽지 않습니다 |
| 서명 키(`auth.jwt.jwks_url`, `auth.cloudflare_access`, `admin.jwt.jwks_url`) | 설정되어 있으면 `auth.key_fetch_proxy`([아래](#cloudflare-access-를-앞에-두기)), 환경 변수는 읽지 않습니다 |
| `shield models fetch` (서버가 아니라 명령) | curl 처럼 `HTTPS_PROXY` / `https_proxy`, `ALL_PROXY`, `NO_PROXY` 를 읽고, 내려받기 전에 사용하는 프록시를 출력합니다(사용자 이름과 비밀번호는 빼고) |

이전 버전은 guard 모델 호출을 환경 변수에 적힌 프록시로 보냈습니다. 이 변수들이 `guard.endpoint` 에 적용될 프록시를 가리키면 Shield 는 시작할 때 경고를 남기고 `shield doctor` 는 `guard.proxy` 를 보고합니다. guard 모델은 모든 프롬프트를 받으므로 Shield 가 직접 닿는 곳에서 실행하십시오(직접 닿는다면 그 호스트를 `NO_PROXY` 에 적어 경고를 없앨 수 있습니다). 이 연결들의 오류는 그 안의 URL 에서 사용자 이름과 비밀번호를 뺀 뒤 기록합니다.

### 클라이언트 주소

Shield 는 클라이언트 주소를 `X-Forwarded-For` 에서만 읽습니다. `Forwarded`, `X-Real-IP`, `True-Client-IP`, `CF-Connecting-IP` 는 읽지 않습니다. 접속해 온 상대가 `auto_block.trusted_proxies` 에 있을 때만 이 헤더를 믿습니다. 오른쪽에서 왼쪽으로 읽으면서 신뢰하는 주소는 건너뛰고 처음 만나는 다른 주소를 클라이언트로 봅니다. 따라서 CDN, 로드밸런서, 웹서버처럼 거치는 장비를 모두 등록해야 합니다. 모든 주소를 포함하는 대역은 거부됩니다.

이 설정이 없으면 모든 클라이언트가 프록시 한 대로 보입니다. 속도 제한을 함께 쓰게 되고, `ip_allow`·`allowed_ips` 로 구분할 수 없으며, 공격자 한 명 때문에 프록시 주소가 차단되어 전원이 막힐 수 있습니다. 프록시가 Shield 와 같은 서버에 있어 `127.0.0.1/32` 를 등록하면, 그 서버의 모든 로컬 프로세스가 임의의 주소를 주장할 수 있다는 점도 고려하십시오.

**접속 허용 대역.** `shield init`·`start`·`setup` 이 루프백이 아닌 주소용으로 만든 설정은 사설 대역만 허용합니다(`inbound.ip_allow`). 이 목록이 있으면 **클라이언트 주소와 프록시 주소가 모두** 목록에 있어야 합니다. CDN 을 거쳐 오는 것처럼 공인 주소를 가진 클라이언트는 `403 request_blocked`(이벤트 `ip_denied`)를 받습니다. `shield set allow <cidr>` 로 대역(프록시 포함)을 추가하거나, API 키와 방화벽으로 보호되는 경우 `shield unset allow all` 로 목록을 없앤 뒤 `shield reload` 하십시오.

### 프록시와 Shield 사이의 TLS

| 구성 | `shield doctor --compliance` TLS-01 | `shield doctor` `listen` 항목 | `shield init --profile enterprise` |
|---|---|---|---|
| 같은 서버의 프록시에서 TLS 종료, Shield 는 `tls` 없이 `127.0.0.1:8443` | WARN(주의). 선언하면 PASS(아래) | 경고 없음 | 허용 |
| 다른 서버의 프록시에서 TLS 종료, Shield 는 `tls` 없이 내부망 주소 | **FAIL(미흡)**. 선언하면 PASS(아래) | WARN | `--tls-cert` / `--tls-key` 없이는 거부 |
| 프록시가 Shield 에 TLS 로 접속 (`tls.enabled: true`) | PASS(적합) | 경고 없음 | 허용 |

Shield 는 앞단의 프록시를 알 수 없습니다. 신뢰된 프록시가 앞에서 TLS 를 종료한다면 그 구성을 선언해 점검에 반영하십시오.

```yaml
listen:
  api: "10.0.0.5:8443"            # 프록시가 접속하는 루프백 또는 사설 주소
inbound:
  http:
    tls_terminated_by_proxy: true # `shield doctor --compliance` 만 읽는 설정
```

그러면 `listen.api` 가 루프백 또는 사설 주소(RFC 1918, IPv6 ULA)일 때 TLS-01 이 적합이 되고, 보고서에 TLS 가 앞단에서 종료된다는 설명이 붙습니다. `0.0.0.0` / `::` 이면 주의(프록시를 거치지 않고 평문 포트에 접속할 수 있음), 공인 주소면 그대로 미흡입니다. 이 설정은 실행 동작을 바꾸지 않으므로 방화벽이나 바인딩 주소로 프록시만 이 포트에 접속하게 하십시오. `shield --check` 의 `TLS is disabled` 경고는 그대로 나옵니다. 심사에서 구간 암호화를 모두 요구하면 세 번째 구성을 쓰십시오.

Shield 가 클라이언트 인증서를 요구하는 경우(`tls.client_ca` 와 `client_auth: required`)에는 프록시에 인증서를 지정합니다.

| 프록시 | 설정 |
|---|---|
| nginx | `proxy_ssl_certificate`, `proxy_ssl_certificate_key` |
| Apache httpd | `SSLProxyMachineCertificateFile` (인증서와 키를 한 파일에) |
| HAProxy | `server` 줄의 `crt <파일>` |
| Caddy | `transport http` 의 `tls_client_auth <인증서> <키>` |
| Traefik | `serversTransports.<이름>.certificates` |

위 클라이언트 인증서 설정은 공급사 문서 기준이며 이 문서를 위해 실행해 보지는 않았습니다.

### 확인 명령

아래 각 절의 "적용 확인" 표에서 사용합니다. 이름, 키, `<MODEL>` 은 바꿔 쓰십시오.

```sh
# [읽기] 상태 확인
curl -i https://llm.example.com/healthz

# [읽기] 스트리밍: data: 줄이 끝에 몰리지 않고 시간 차를 두고 나와야 합니다
curl -N https://llm.example.com/v1/chat/completions -H "Authorization: Bearer $API_KEY" \
  -H 'content-type: application/json' \
  -d '{"model":"<MODEL>","stream":true,"messages":[{"role":"user","content":"바다에 대해 20문장으로 써 줘."}]}'

# [읽기] 클라이언트 주소 (Shield 서버에서): 프록시가 아니라 본인 PC 주소여야 합니다
shield requests --limit 1

# [읽기] 본문 크기: 5 MB 요청이 프록시에서 413 이 되면 안 됩니다
python3 -c 'import json;print(json.dumps({"model":"<MODEL>","messages":[{"role":"user","content":"hello"}]})+" "*5000000)' > big.json
curl -s -o /dev/null -w '%{http_code}\n' https://llm.example.com/v1/chat/completions \
  -H "Authorization: Bearer $API_KEY" -H 'content-type: application/json' --data-binary @big.json
```

## nginx

**이럴 때:** 이미 nginx 를 운영 중이거나, Shield 앞에 가벼운 TLS 프록시를 두려 할 때.

| 단계 | 할 일 | 설정·명령 |
|---|---|---|
| 1 | 공개 이름의 인증서 배치 | `/etc/nginx/tls/llm.example.com.crt`, `.key` |
| 2 | [nginx/shield.conf](../../deploy/proxy/nginx/shield.conf) 복사 후 이름 수정 | `/etc/nginx/conf.d/shield.conf` |
| 3 | Shield 에 프록시 주소 등록 후 재시작 | `auto_block.trusted_proxies` |
| 4 | SELinux 를 쓰는 RHEL 계열: nginx 의 외부 접속 허용 | `sudo setsebool -P httpd_can_network_connect 1` |
| 5 | 검사 후 적용 | `sudo nginx -t && sudo nginx -s reload` |
| 6 | Shield 가 HTTPS 를 쓰는 경우만: `https://` 로 바꾸고 `#tls ` 제거, CA 복사 | `proxy_ssl_verify on` (기본값은 off) |

```nginx
# LLM Shield behind nginx (TLS to clients ends here).
# Install: /etc/nginx/conf.d/shield.conf, then `nginx -t && nginx -s reload`.
# Guide: docs/DEPLOYMENT.md#nginx

upstream llm_shield {
    # Shield's API listener (listen.api). On the same host: 127.0.0.1:8443.
    server shield.example.net:8443;
    keepalive 32;
    # Shield closes an idle connection after 10 s
    # (inbound.http.header_read_timeout_s): drop it here first.
    keepalive_timeout 5s;
}

server {
    listen 443 ssl;
    http2 on;
    server_name llm.example.com;

    ssl_certificate     /etc/nginx/tls/llm.example.com.crt;
    ssl_certificate_key /etc/nginx/tls/llm.example.com.key;
    ssl_protocols       TLSv1.2 TLSv1.3;

    # Images and files travel base64 inside JSON; Shield takes up to
    # inbound.media.max_body_kb (32 MiB). The nginx default, 1m, answers
    # 413 to most of them.
    client_max_body_size 32m;

    location / {
        proxy_pass         http://llm_shield;
        proxy_http_version 1.1;
        proxy_set_header   Connection "";
        proxy_set_header   Host              $host;
        proxy_set_header   X-Forwarded-For   $proxy_add_x_forwarded_for;
        proxy_set_header   X-Forwarded-Proto $scheme;

        # Streamed answers: pass every piece on as it arrives.
        proxy_buffering    off;
        # Longest silence between two reads (not the whole answer). Streams
        # get a keepalive from Shield every 15 s; a non-streaming answer
        # sends nothing until it is complete. Native Ollama streams (/api/*)
        # get no keepalive: 600 s covers Shield's default upstream limits.
        proxy_read_timeout 600s;
        proxy_send_timeout 600s;

        # Shield serves HTTPS itself (tls.enabled: true): change http:// to
        # https:// in proxy_pass above and remove "#tls " below.
        #tls proxy_ssl_trusted_certificate /etc/nginx/tls/shield-ca.crt;
        #tls proxy_ssl_verify              on;
        #tls proxy_ssl_verify_depth        2;
        #tls proxy_ssl_server_name         on;
        #tls proxy_ssl_name                shield.example.net;
    }
}
```

**적용 확인**

| 확인 항목 | 방법 | 정상 결과 |
|---|---|---|
| 설정 문법 | `sudo nginx -t` | 오류 없음 |
| 상태 확인 | `curl -i https://llm.example.com/healthz` | `200`, `ok` |
| 스트리밍 | [스트리밍 명령](#확인-명령) | 글이 조금씩 나뉘어 도착 |
| 클라이언트 주소 | `shield requests --limit 1` | 프록시가 아닌 본인 PC 주소 |
| 본문 크기 제한 | [5 MB 요청](#확인-명령) | `413` 이 아님 |
| 관리 API 미노출 | `curl -i https://llm.example.com/admin/status` | `404` |

| 주의할 점 | 결과 |
|---|---|
| `client_max_body_size` 를 기본값 1m 로 둠 | 이미지·파일 대부분이 `413` (5 MB 요청으로 확인) |
| `proxy_buffering` 을 켜 둠 | nginx 가 응답을 모아서 보냅니다 (Shield 의 이벤트 스트림은 버퍼링하지 말라고 알리지만, 설정도 꺼 두십시오) |
| `proxy_read_timeout` 을 기본값 60초로 둠 | 스트림은 keepalive 덕분에 유지되지만, 60초를 넘는 비스트리밍 응답은 끊깁니다. `stream.keepalive_s: 0` 이면 조용한 스트림도 끊깁니다 |
| 1.29.7 이전 nginx 에서 `proxy_http_version 1.1` 누락 | Shield 에 HTTP/1.0 으로 접속하고 연결을 재사용하지 않음 |

## Apache httpd

**이럴 때:** Apache httpd 가 웹 계층일 때 (예: Tomcat 앞단).

| 단계 | 할 일 | 설정·명령 |
|---|---|---|
| 1 | 모듈 활성화 | Debian/Ubuntu: `sudo a2enmod ssl proxy proxy_http headers`, RHEL: `sudo dnf install mod_ssl` |
| 2 | [apache/shield.conf](../../deploy/proxy/apache/shield.conf) 복사 후 이름·인증서 경로 수정 | `/etc/httpd/conf.d/shield.conf`, 또는 `/etc/apache2/sites-available/shield.conf` 후 `sudo a2ensite shield` |
| 3 | Shield 에 프록시 주소 등록 후 재시작 | `auto_block.trusted_proxies` |
| 4 | SELinux 를 쓰는 RHEL 계열: httpd 의 외부 접속 허용 | `sudo setsebool -P httpd_can_network_connect 1` |
| 5 | 검사 후 적용 | `sudo apachectl configtest && sudo systemctl reload httpd` (Debian/Ubuntu 는 `apache2`) |
| 6 | Shield 가 HTTPS 를 쓰는 경우만: `https://` 로 바꾸고 `#tls ` 제거, CA 복사 | `SSLProxyEngine on`, `SSLProxyVerify require` |

```apache
# LLM Shield behind Apache httpd 2.4 (TLS to clients ends here).
# Modules: ssl, proxy, proxy_http, headers (Debian/Ubuntu: `a2enmod ssl proxy
# proxy_http headers`; RHEL: the mod_ssl package).
# Install: /etc/apache2/sites-available/ (then `a2ensite shield`) or
# /etc/httpd/conf.d/. Guide: docs/DEPLOYMENT.md#apache-httpd

# Delete this line if your main configuration already listens on 443.
Listen 443

<VirtualHost *:443>
    ServerName llm.example.com

    SSLEngine             on
    SSLCertificateFile    /etc/httpd/tls/llm.example.com.crt
    SSLCertificateKeyFile /etc/httpd/tls/llm.example.com.key
    SSLProtocol           -all +TLSv1.2 +TLSv1.3

    # Images and files travel base64 inside JSON; Shield takes up to
    # inbound.media.max_body_kb (32 MiB).
    LimitRequestBody 33554432

    # Do not compress answers here: compressed sizes can give away what
    # Shield's stream.padding hides.
    SetEnv no-gzip 1

    ProxyRequests     Off
    ProxyPreserveHost On
    # mod_proxy_http appends the client address to X-Forwarded-For itself.
    RequestHeader set X-Forwarded-Proto "https"

    # flushpackets=on: send on each piece at once. httpd documents it for AJP
    # and FastCGI only; mod_proxy_http already forwards data as it arrives.
    # timeout: longest silence on the connection to Shield (a non-streaming
    # answer sends nothing until it is complete).
    # ttl: Shield closes an idle connection after 10 s
    # (inbound.http.header_read_timeout_s), so never reuse an older one.
    ProxyPass        "/" "http://shield.example.net:8443/" flushpackets=on timeout=600 ttl=5
    ProxyPassReverse "/" "http://shield.example.net:8443/"

    # Shield serves HTTPS itself (tls.enabled: true): change http:// to
    # https:// in the two lines above and remove "#tls " below.
    # SSLProxyVerify is "none" by default: without it the certificate is not
    # checked at all. ProxyPreserveHost must be Off here, or httpd checks
    # Shield's certificate against the public name.
    #tls ProxyPreserveHost          Off
    #tls SSLProxyEngine             on
    #tls SSLProxyVerify             require
    #tls SSLProxyVerifyDepth        2
    #tls SSLProxyCheckPeerName      on
    #tls SSLProxyCACertificateFile  /etc/httpd/tls/shield-ca.crt
</VirtualHost>
```

**적용 확인**

| 확인 항목 | 방법 | 정상 결과 |
|---|---|---|
| 설정 문법 | `sudo apachectl configtest` | 오류 없음 |
| 상태 확인 | `curl -i https://llm.example.com/healthz` | `200`, `ok` |
| 스트리밍 | [스트리밍 명령](#확인-명령) | 글이 조금씩 나뉘어 도착 |
| 클라이언트 주소 | `shield requests --limit 1` | 프록시가 아닌 본인 PC 주소 |
| 본문 크기 제한 | [5 MB 요청](#확인-명령) | `413` 이 아님 |
| 관리 API 미노출 | `curl -i https://llm.example.com/admin/status` | `404` |

| 주의할 점 | 결과 |
|---|---|
| `SSLProxyVerify require` 없이 `SSLProxyEngine on` | Shield 인증서를 검증하지 않아, 어떤 CA 의 인증서든 받아들입니다 (시험에서 확인) |
| Shield 에 TLS 로 접속하면서 `ProxyPreserveHost On` | httpd 가 Shield 인증서를 공개 이름과 비교해 `500` |
| `mod_deflate` 로 응답 압축 | `SetEnv no-gzip 1` 을 유지하십시오. 시험에서 deflate 가 이벤트를 늦추지는 않았지만, 압축 크기 때문에 `stream.padding` 의 효과가 없어집니다 |
| `ProxyPass` 에 `timeout=` 없음 | `Timeout` / `ProxyTimeout`(배포판에 따라 60초)이 적용되어 긴 비스트리밍 응답이 끊김 |
| 다른 곳에서 `LimitRequestBody` 를 낮게 설정 | 이미지·파일이 `413` |
| 동시 스트림이 많음 | 열린 스트림마다 작업 스레드를 하나씩 씁니다. `MaxRequestWorkers` 를 그에 맞추십시오 |

httpd 가 이미 웹 애플리케이션을 Tomcat 으로 넘기고 있다면(`mod_jk`, AJP, `mod_proxy`) 그대로 두십시오. LLM 호출은 Tomcat 에서 밖으로 나가므로 다음 절을 따릅니다.

## Apache Tomcat 과 Java 애플리케이션

**이럴 때:** Tomcat(또는 다른 WAS)의 Java 애플리케이션이 LLM 을 호출할 때. Tomcat 은 프록시가 아닙니다. 애플리케이션이 LLM 호출을 보내는 주소만 바꾸고 나머지는 그대로 둡니다.

| 단계 | 할 일 | 설정·명령 |
|---|---|---|
| 1 | 애플리케이션용 API 키를 만들고 해시를 Shield 의 `auth.keys` 에 등록한 뒤 `shield reload` | `shield --hash-key < app.key` |
| 2 | 기본 URL 설정 | [아래 표](#라이브러리별-기본-url) |
| 3 | 키는 WAR 에 넣지 않기 | Tomcat 계정만 읽는 파일, 또는 사내 비밀 저장소 |
| 4 | 사설 CA 면 신뢰 저장소 만들기 | [아래 `keytool` 명령](#사설-ca-신뢰) |
| 5 | [tomcat/setenv.sh](../../deploy/proxy/tomcat/setenv.sh) 를 복사·수정하고 Tomcat 재시작 | `$CATALINA_BASE/bin/setenv.sh` |
| 6 | `tls.client_ca` 를 쓰면 클라이언트 인증서 지정 | `javax.net.ssl.keyStore` |
| 7 | 긴 응답 대비 | 클라이언트 제한 시간을 몇 분 이상으로. 가능하면 스트리밍 사용 |

### 라이브러리별 기본 URL

| 라이브러리 | 설정 | `/v1` 로 끝나는가 |
|---|---|---|
| OpenAI Java SDK | `.baseUrl(...)`, 또는 `fromEnv()` 와 `OPENAI_BASE_URL`·`-Dopenai.baseUrl` | 예 |
| Spring AI 2.x | `spring.ai.openai.base-url` | 예 |
| Spring AI 1.x | `spring.ai.openai.base-url` | **아니오** (Spring AI 가 `/v1/chat/completions` 를 붙임) |
| LangChain4j | `OpenAiChatModel.builder().baseUrl(...)` | 예 |
| `java.net.http.HttpClient` | 전체 URL, `.../v1/chat/completions` | |

```java
// OpenAI Java SDK
OpenAIClient client = OpenAIOkHttpClient.builder()
        .baseUrl("https://llm.example.com/v1")
        .apiKey(System.getenv("OPENAI_API_KEY"))
        .timeout(Duration.ofMinutes(10))
        .build();

// LangChain4j
OpenAiChatModel model = OpenAiChatModel.builder()
        .baseUrl("https://llm.example.com/v1")
        .apiKey(System.getenv("OPENAI_API_KEY"))
        .modelName("<MODEL>")
        .timeout(Duration.ofMinutes(10))
        .build();
```

```properties
# Spring AI 2.x, application.properties
spring.ai.openai.base-url=https://llm.example.com/v1
spring.ai.openai.api-key=${OPENAI_API_KEY}
spring.ai.openai.timeout=10m
```

```java
// JDK 기본 클라이언트. http:// URL 에서 기본 버전은 h2c 업그레이드를 제안하며,
// Shield 는 이를 무시하고 HTTP/1.1 로 답합니다. HTTP_1_1 을 지정하면 불필요한
// 헤더가 빠집니다(이 변경 이전 버전의 Shield 는 400 upgrade_not_supported 로 답하므로 필수).
HttpClient client = HttpClient.newBuilder()
        .version(HttpClient.Version.HTTP_1_1)
        .connectTimeout(Duration.ofSeconds(5))
        .build();
HttpRequest request = HttpRequest.newBuilder(URI.create(System.getenv("OPENAI_BASE_URL") + "/chat/completions"))
        .header("Authorization", "Bearer " + System.getenv("OPENAI_API_KEY"))
        .header("Content-Type", "application/json")
        .timeout(Duration.ofMinutes(10))   // 응답 헤더가 올 때까지의 시간
        .POST(HttpRequest.BodyPublishers.ofString(body))
        .build();
```

`http://` URL 에 JDK 클라이언트를 쓰는 라이브러리도 기본 버전 그대로 동작합니다. `https://` 라면 버전과 관계없습니다.

### 사설 CA 신뢰

JDK 의 `cacerts` 를 복사한 별도 신뢰 저장소에 사내 CA 를 추가하십시오. 공인 CA 는 계속 신뢰되고, JDK 원본은 건드리지 않으며, JDK 를 올려도 사내 CA 가 사라지지 않습니다. 추가할 CA 는 애플리케이션이 접속하는 서버(프록시 또는 Shield)의 인증서를 서명한 CA 입니다.

```sh
# [변경] 작업 디렉터리에 신뢰 저장소 파일을 만듭니다
cp "$JAVA_HOME/lib/security/cacerts" cacerts.copy
keytool -importkeystore -srckeystore cacerts.copy -srcstorepass changeit \
  -destkeystore shield-truststore.p12 -deststoretype PKCS12 -deststorepass changeit
keytool -importcert -noprompt -alias llm-shield-ca -file shield-ca.crt \
  -keystore shield-truststore.p12 -storetype PKCS12 -storepass changeit
```

`shield-truststore.p12` 를 `$CATALINA_BASE/conf/` 에 복사합니다. 이 설정은 JVM 전체, 즉 그 Tomcat 의 모든 애플리케이션에 적용됩니다.

클라이언트 인증서는 키와 함께 묶은 뒤 `keyStore` 줄의 주석을 해제합니다.

```sh
openssl pkcs12 -export -in client.crt -inkey client.key -name llm-app -out shield-client.p12
```

### Tomcat 에 설정하는 위치

```sh
# shellcheck shell=sh
# Apache Tomcat: $CATALINA_BASE/bin/setenv.sh, for Java applications that call
# the LLM through Shield. Tomcat is not the proxy: only the outbound LLM call
# changes. Guide: docs/DEPLOYMENT.md#apache-tomcat-and-java-applications

# Read by the OpenAI Java SDK's fromEnv(), and by Spring AI 2.x when no base
# URL is configured. Use your proxy's name, or Shield's own address.
export OPENAI_BASE_URL="https://llm.example.com/v1"

# The API key stays in a file only the Tomcat account can read.
if [ -r "$CATALINA_BASE/conf/shield-api-key" ]; then
    OPENAI_API_KEY="$(cat "$CATALINA_BASE/conf/shield-api-key")"
    export OPENAI_API_KEY
fi

# Private CA: a copy of the JDK's cacerts plus your CA (commands in the guide).
# "changeit" is the JDK's default; a trust store holds certificates only.
CATALINA_OPTS="$CATALINA_OPTS -Djavax.net.ssl.trustStore=$CATALINA_BASE/conf/shield-truststore.p12"
CATALINA_OPTS="$CATALINA_OPTS -Djavax.net.ssl.trustStorePassword=changeit"
CATALINA_OPTS="$CATALINA_OPTS -Djavax.net.ssl.trustStoreType=PKCS12"

# Only when the server you call requires a client certificate (tls.client_ca).
# The key store holds the private key: give it a password of its own and make
# it readable by the Tomcat account only (other accounts on the host can see
# this password in the process list).
# CATALINA_OPTS="$CATALINA_OPTS -Djavax.net.ssl.keyStore=$CATALINA_BASE/conf/shield-client.p12"
# CATALINA_OPTS="$CATALINA_OPTS -Djavax.net.ssl.keyStorePassword=<key store password>"
# CATALINA_OPTS="$CATALINA_OPTS -Djavax.net.ssl.keyStoreType=PKCS12"

# JDK HttpClient: drop idle connections before Shield does (10 s).
CATALINA_OPTS="$CATALINA_OPTS -Djdk.httpclient.keepalive.timeout=5"
export CATALINA_OPTS
```

Windows 에서는 `bin\setenv.bat` 를 씁니다 (이 문서를 위해 실행해 보지는 않았습니다).

```bat
set "OPENAI_BASE_URL=https://llm.example.com/v1"
set /p OPENAI_API_KEY=<"%CATALINA_BASE%\conf\shield-api-key"
set CATALINA_OPTS=%CATALINA_OPTS% "-Djavax.net.ssl.trustStore=%CATALINA_BASE%\conf\shield-truststore.p12"
set CATALINA_OPTS=%CATALINA_OPTS% -Djavax.net.ssl.trustStorePassword=changeit -Djavax.net.ssl.trustStoreType=PKCS12
set CATALINA_OPTS=%CATALINA_OPTS% -Djdk.httpclient.keepalive.timeout=5
```

Windows 서비스나 배포판의 systemd 유닛으로 띄운 Tomcat 은 `setenv` 를 실행하지 않을 수 있습니다. 그 서비스가 옵션을 읽는 곳(Windows 서비스는 Java 옵션, `++JvmOptions`)에 같은 값을 넣으십시오.

**적용 확인**

| 확인 항목 | 방법 | 정상 결과 |
|---|---|---|
| 옵션이 JVM 에 전달됨 | `jcmd <PID> VM.system_properties \| grep -E 'trustStore\|keepalive'` | 설정한 값 |
| 호출 성공 | 애플리케이션의 LLM 기능 하나 실행 | 답변 수신. `PKIX path building failed` 없음 |
| Shield 경유 | Shield 서버에서 `shield requests --limit 1` | Tomcat 서버 주소의 기록 |

| 주의할 점 | 결과 |
|---|---|
| 신뢰 저장소에 사설 CA 가 없음 | `SSLHandshakeException: PKIX path building failed` |
| JDK `HttpClient` 를 기본 HTTP 버전으로 이전 버전 Shield 의 `http://` 에 사용 | `400 upgrade_not_supported` (현재 버전은 h2c 제안을 무시) |
| 유휴 연결을 Shield 의 10초보다 오래 유지 (JDK 기본 30초) | 잠시 쉰 뒤 첫 호출에서 가끔 오류 |
| Spring AI 1.x 의 base URL 에 `/v1` 을 붙임 | `/v1/v1/chat/completions` 가 되어 `404` |

확인한 범위: 위 `setenv.sh` 와 Tomcat 안의 JDK 클라이언트를 사설 CA 의 HTTPS 로 실행했습니다. SDK, Spring AI, LangChain4j 예시는 각 문서를 따른 것이며 실행해 보지는 않았습니다.

## Cloudflare

Cloudflare 는 자사 구간에서 TLS 를 종료하므로 **프롬프트와 답변이 Cloudflare 에서 평문이 됩니다.** 아래 방법을 쓰기 전에 개인정보·망분리·클라우드 이용 규정상 가능한지 먼저 확인하십시오. 이 절의 방법은 실행해 보지 않았으며, 2026년 12월 기준 Cloudflare 문서를 따릅니다.

| 방법 | 이럴 때 |
|---|---|
| [Tunnel](#cloudflare-tunnel) (권장) | 인바운드 포트를 열지 않고 Cloudflare 를 앞에 두려 할 때 |
| [프록시 DNS](#공개-원본-서버에-프록시-dns) | Shield 또는 앞단 프록시에 이미 공인 주소가 있을 때 |
| [Access](#cloudflare-access-를-앞에-두기) | 정해진 서비스·사용자만 접속하게 할 때 (위 두 방법과 함께). Shield 가 Access 토큰을 직접 검증할 수 있음 |
| [AI Gateway](#ai-gateway-를-shield-의-upstream-으로) | 모델이 외부 제공사에 있고 Shield 와 제공사 사이에 Cloudflare 를 둘 때 |

### Cloudflare Tunnel

| 단계 | 할 일 | 설정·명령 |
|---|---|---|
| 1 | Shield 서버에 `cloudflared` 설치 후 터널 생성 | `cloudflared tunnel login`, `cloudflared tunnel create <NAME>` |
| 2 | Shield 는 루프백에만 | `listen.api: "127.0.0.1:8443"` |
| 3 | [cloudflare/cloudflared.yml](../../deploy/proxy/cloudflare/cloudflared.yml) 복사, 터널 id 와 호스트 이름 수정 | `/etc/cloudflared/config.yml` |
| 4 | `cloudflared` 를 신뢰 프록시로 등록 후 Shield 재시작 | `auto_block.trusted_proxies: ["127.0.0.1/32"]` |
| 5 | 클라이언트 허용: 이제 공인 주소로 보입니다 ([허용 대역](#클라이언트-주소)) | `shield set allow <cidr>` (`127.0.0.0/8` 은 유지), 또는 `shield unset allow all` |
| 6 | 검사, 이름 공개, 서비스 등록 | `cloudflared tunnel ingress validate`, `cloudflared tunnel route dns <NAME> llm.example.com`, `sudo cloudflared --config /etc/cloudflared/config.yml service install` |

```yaml
# LLM Shield behind Cloudflare Tunnel (locally managed tunnel).
# Install: /etc/cloudflared/config.yml on the Shield host; check with
# `cloudflared tunnel ingress validate`. No inbound port is opened.
# Clients now have public addresses: check Shield's inbound.ip_allow.
# Guide: docs/DEPLOYMENT.md#cloudflare-tunnel

# Replace with the id and credentials file of your tunnel.
tunnel: 00000000-0000-0000-0000-000000000000
credentials-file: /etc/cloudflared/00000000-0000-0000-0000-000000000000.json

ingress:
  - hostname: llm.example.com
    # Shield's API listener (listen.api). Never the admin listener.
    service: http://127.0.0.1:8443
    originRequest:
      # Shield closes an idle connection after 10 s
      # (inbound.http.header_read_timeout_s): drop it here first.
      keepAliveTimeout: 5s
      # Shield serves HTTPS itself: change http:// to https:// above and
      # remove "#tls " below.
      #tls originServerName: shield.example.net
      #tls caPool: /etc/cloudflared/shield-ca.pem
      # With a Cloudflare Access application on this hostname, cloudflared
      # can also refuse requests that carry no valid Access token:
      # access:
      #   required: true
      #   teamName: your-team-name
      #   audTag: ["your-access-application-aud-tag"]
      # Shield can check the same token itself: auth.cloudflare_access.
  - service: http_status:404
```

### 공개 원본 서버에 프록시 DNS

| 단계 | 할 일 | 설정·명령 |
|---|---|---|
| 1 | 공개 이름에 프록시(주황 구름) DNS 레코드 추가 | Cloudflare 대시보드의 DNS |
| 2 | Cloudflare 가 전달하는 포트(443, 8443 등)에서 HTTPS 서비스 | 이 문서의 프록시, 또는 Shield 자체 `tls` |
| 3 | SSL 모드를 Full (strict) 로 하고 Origin CA 인증서 설치 | `tls.cert`, `tls.key` (이 CA 는 Cloudflare 만 신뢰합니다) |
| 4 | Cloudflare 에서 오는 접속만 허용 | 아래 대역만 여는 방화벽, 또는 **자체 인증서**를 쓰는 Authenticated Origin Pulls (`tls.client_ca`, `client_auth: required`) |
| 5 | Cloudflare 대역을 신뢰 프록시로 등록 후 Shield 재시작 | `auto_block.trusted_proxies`: 모든 대역, 중간에 자체 프록시가 있으면 그 주소도 |
| 6 | `inbound.ip_allow` 확인: 목록을 쓰면 클라이언트 대역과 함께 Cloudflare 대역도 필요 | [허용 대역](#클라이언트-주소) |

대역 목록은 <https://www.cloudflare.com/ips-v4> 와 <https://www.cloudflare.com/ips-v6> 에 있습니다. 다른 곳에서 복사하지 마십시오. 주기적으로 두 파일을 받아 설정·방화벽과 비교하고, 바뀌었으면 반영합니다(`trusted_proxies` 는 Shield 재시작 필요).

```sh
# [읽기]
curl -fsS https://www.cloudflare.com/ips-v4; echo; curl -fsS https://www.cloudflare.com/ips-v6
```

같은 대역에서 다른 Cloudflare 고객의 요청도 올 수 있습니다. 주소 제한만으로는 "Cloudflare 를 거쳤다"는 것만 알 수 있고, 자체 인증서를 쓰는 Authenticated Origin Pulls 를 해야 "우리 영역(zone)을 거쳤다"는 것이 확인됩니다.

### Cloudflare Access 를 앞에 두기

| 단계 | 할 일 | 설정·명령 |
|---|---|---|
| 1 | 해당 호스트 이름에 Access 애플리케이션과 서비스 토큰 생성 | 정책 동작 **Service Auth** |
| 2 | 모든 요청에 토큰 전달 | 헤더 `CF-Access-Client-Id`, `CF-Access-Client-Secret` |
| 3 | Shield 의 API 키는 그대로 사용 | 기존처럼 `Authorization: Bearer` |

```python
client = OpenAI(base_url="https://llm.example.com/v1", api_key=key,
                default_headers={"CF-Access-Client-Id": cf_id, "CF-Access-Client-Secret": cf_secret})
```

Java: OpenAI SDK 빌더의 `.putHeader(name, value)`, LangChain4j 의 `.customHeaders(Map.of(...))`.

Shield 는 Access 가 통과시킨 요청에 붙이는 `Cf-Access-Jwt-Assertion` 헤더를 검증할 수 있습니다. 설정하면 Access 를 거치지 않은 요청(예: 원본 서버에 직접 접속)은 유효한 API 키가 있어도 거부됩니다.

```yaml
auth:
  cloudflare_access:
    team_domain: your-team-name.cloudflareaccess.com
    audience: ["<애플리케이션 AUD 태그>"]   # Access, 애플리케이션, 개요
    # key: sso-users   # 선택, 아래 참고
```

| | |
|---|---|
| 검증 내용 | `https://<team_domain>/cdn-cgi/access/certs` 의 키로 RS256 서명 확인(Shield 가 받아 캐시하며, 모르는 키 ID 가 오면 최대 30초에 한 번 다시 받음), `iss` = `https://<team_domain>`, `aud` 에 `audience` 중 하나 포함, `exp` / `nbf` 는 30초 오차 허용(`leeway_s`) |
| 실패하면 | 헤더 없음·여러 개, 서명·클레임 오류, 모르는 키 ID, 키를 받을 수 없고 캐시도 없음: `401`, 잘못된 키와 같이 집계 |
| 사용자 식별 | `email`, 서비스 토큰이면 `common_name`(클라이언트 ID). 이벤트와 `shield requests` 의 사용자로 기록 |
| `key` 없음 (기본) | Shield 자체 인증에 **더해** 토큰이 필요합니다. 클라이언트는 계속 Shield 키(또는 `auth.jwt` 토큰)를 `Authorization: Bearer` 로 보냅니다 |
| `key: <auth.keys 의 id>` | 유효한 토큰이 있고 `Authorization` 헤더가 없는 요청은 그 키의 정책(모델, 제한, 할당량, `allowed_ips`)으로 처리하며, 사용자마다 속도 제한을 따로 둡니다. `Authorization` 을 보낸 요청은 평소대로 확인합니다 |

Shield 는 `https://<team_domain>` 에서 키를 직접 가져옵니다(외부 방화벽에서 허용). 인터넷에 HTTP 프록시로만 나갈 수 있는 호스트는 `auth.key_fetch_proxy` 에 그 프록시를 적습니다(아래). `/healthz` 는 토큰이 필요 없습니다. 설정하면 그 밖의 모든 경로에 토큰이 필요하고, Shield 가 경로를 보기 전에 확인합니다. 유효한 토큰이 없으면 Shield 가 제공하는 경로든 아니든 같은 `401` 을 받으므로, Access 를 거치지 않은 클라이언트는 어떤 경로가 있는지 알 수 없습니다(관리 경로 탐색은 그대로 `admin_endpoint_probe` 로 기록되며, 차단 목록 위반은 1회만 세고 인증 실패를 함께 세지 않습니다). CORS preflight 는 토큰이 필요 없고 경로와 관계없이 같은 응답을 받습니다. 모든 클라이언트가 Access 를 거칠 때만 설정하십시오. 키와 토큰을 모두 요구하는 것이 기본인 이유는 서로 독립된 두 가지 확인을 유지하기 때문입니다. `key` 를 쓰면 접속 허용 여부는 Access 만 결정합니다. Tunnel 을 쓴다면 `originRequest.access` 로 `cloudflared` 도 토큰을 확인하게 할 수 있습니다.

```yaml
auth:
  # 인터넷에 직접 나갈 수 없는 호스트에서만. Access 인증서와 auth.jwt.jwks_url
  # 을 가져올 때만 쓰고, 다른 연결은 이 프록시를 거치지 않습니다.
  key_fetch_proxy: "http://proxy.example.com:3128"
  # key_fetch_proxy: "http://${KEY_PROXY_USER}:${KEY_PROXY_PASSWORD}@proxy.example.com:3128"
```

| | |
|---|---|
| 형식 | `http://host:port` 또는 `https://host:port`, 경로 없음. 설정을 읽을 때 확인합니다(오류에 값을 다시 적지 않음) |
| HTTPS 키 URL | `CONNECT` 로 터널링하며, 키 서버 인증서는 프록시가 없을 때와 똑같이 검증합니다 |
| `user:password@` | 프록시에만 `Proxy-Authorization: Basic` 으로 보냅니다. 관리 API 의 설정 미리보기에는 프록시의 scheme 과 호스트만 나옵니다. 인증 정보는 환경 변수(`${VAR}`)로 두십시오 |
| 환경 변수 | `HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY` 는 읽지 않습니다. `key_fetch_proxy` 가 없으면 키를 직접 가져옵니다 |
| 가져오는 키 | `auth.jwt.jwks_url`, `auth.cloudflare_access` 인증서, `admin.jwt.jwks_url`(관리자 SSO) |
| 변경 | `shield reload` 로 적용되며 키 캐시를 새로 시작합니다. `admin.jwt` 는 재시작해야 적용됩니다 |

### AI Gateway 를 Shield 의 upstream 으로

Shield 는 제공사 인증 정보를 직접 보냅니다. `upstream.api_key` 를 `Authorization: Bearer` 로 보내며, 클라이언트의 키와 헤더는 전달하지 않습니다. 게이트웨이가 요구하는 헤더는 `upstream.headers` 로 추가합니다. Cloudflare REST API 는 Bearer 토큰을 받고, `cf-aig-gateway-id` 로 게이트웨이를 고릅니다(없으면 계정의 `default` 게이트웨이).

```yaml
upstream:
  url: "https://api.cloudflare.com/client/v4/accounts/<ACCOUNT_ID>/ai"
  api_key: ${CLOUDFLARE_API_TOKEN}
  headers:
    cf-aig-gateway-id: { value: "<GATEWAY_ID>" }
    # gateway.ai.cloudflare.com 의 인증 게이트웨이는 토큰을 별도 헤더로 받습니다.
    # 값은 파일에 적지 마십시오:
    # cf-aig-authorization: { secret: "Bearer ${CF_AIG_TOKEN}" }
```

항목마다 `value`(다른 설정처럼 표시) 또는 `secret`(`upstream.api_key` 처럼 보통 `${VAR}` 로 지정, 로그에 남지 않고 관리 API 의 설정 미리보기에서 가려짐) 중 하나를 씁니다. 홉 간 헤더, `Host`, `Content-Length`, `Transfer-Encoding`, Shield 가 직접 넣는 헤더(`Authorization`, `Accept`, `Accept-Encoding`, `Content-Type`, `Content-Encoding`, `Expect`, `X-Request-Id`, `X-Shield-*`)는 설정을 읽을 때 거부됩니다. 헤더는 Shield 가 upstream 으로 보내는 모든 요청, 거부 무결성 점검(integrity probe), `shield doctor` 의 upstream 확인에 붙으며, 바꾸면 재시작해야 적용됩니다.

Shield 는 기본적으로 클라이언트 경로(`/v1/chat/completions`, `/v1/models` 등)를 `upstream.url` 뒤에 붙입니다. 위 REST API 가 이 방식이며 모델 이름은 `@cf/author/model` 형식입니다. 게이트웨이의 OpenAI 호환 엔드포인트 `https://gateway.ai.cloudflare.com/v1/<ACCOUNT_ID>/<GATEWAY_ID>/compat` 는 그 자체가 `/v1` 에 해당합니다(채팅 완성은 `.../compat/chat/completions`). 이때는 `upstream.url_replaces_v1: true` 로 클라이언트 경로의 `/v1` 을 붙이는 대신 `upstream.url` 로 바꿉니다.

```yaml
upstream:
  url: "https://gateway.ai.cloudflare.com/v1/<ACCOUNT_ID>/<GATEWAY_ID>/compat"
  url_replaces_v1: true        # /v1/chat/completions -> .../compat/chat/completions
  api_key: ${PROVIDER_API_KEY} # Authorization: Bearer 로 전송
  headers:
    cf-aig-authorization: { secret: "Bearer ${CF_AIG_TOKEN}" }   # 인증 게이트웨이
```

| | |
|---|---|
| 경로 | 맨 앞의 `/v1` 구간만 바꿉니다(`/v1/models` -> `<url>/models`). Shield 가 upstream 으로 보내는 모든 요청, 무결성 점검(`integrity_probe`), `shield doctor` 의 upstream 확인이 이를 따릅니다 |
| 조건 | `upstream.flavor: openai`(기본값)와 경로가 있는 `upstream.url`. 아니면 설정을 읽을 때 거부합니다 |
| 변경 | `upstream.url` 처럼 재시작해야 적용됩니다 |
| 기본값 `false` | 기존 설정은 그대로입니다. 이 옵션 없이 `upstream.url` 이 `/v1` 로 끝나면 경고합니다(요청이 `.../v1/v1/...` 로 감) |

자체 접두어가 있는 다른 OpenAI 호환 주소(예: 제공사 형식 게이트웨이 URL `.../<GATEWAY_ID>/openai`)에도 같은 옵션을 씁니다. `compat` 의 모델 이름에는 제공사가 들어갑니다. Cloudflare 에서 실행해 보지 않았으므로 실제 요청 1건(`/v1/models` 포함)으로 확인한 뒤 사용하십시오. 프롬프트가 내부망 밖으로 나갑니다.

### 적용 확인

| 확인 항목 | 방법 | 정상 결과 |
|---|---|---|
| 상태 확인 | `curl -i https://llm.example.com/healthz` | `200`, `ok` |
| 스트리밍 | [스트리밍 명령](#확인-명령) | 글이 조금씩 나뉘어 도착 |
| 클라이언트 주소 | `shield requests --limit 1` | 프록시가 아닌 본인 PC 주소 |
| 본문 크기 제한 | [5 MB 요청](#확인-명령) | `413` 이 아님 |
| 관리 API 미노출 | `curl -i https://llm.example.com/admin/status` | `404` (`auth.cloudflare_access` 를 쓰고 Access 토큰이 없거나 `auth.check_before_routing` 을 켜면 `401`) |

### 주의할 점

| 주의할 점 | 결과 | 조치 |
|---|---|---|
| 프록시 읽기 제한 시간 (기본 125초) | `524` | 스트림은 15초마다의 keepalive 로 유지됩니다. 125초를 넘는 비스트리밍 응답은 끊기므로 스트리밍을 쓰십시오. Ollama 고유 스트림에는 keepalive 가 없으므로([점검 항목 o](#공통-점검-항목)) Cloudflare 를 거칠 때는 `/v1` 경로를 쓰십시오. Enterprise 요금제는 늘릴 수 있습니다 |
| 요금제별 요청 본문 제한 (Free·Pro 100 MB, Business 200 MB) | `413` | Shield 의 32 MiB 보다 커서 조치 불필요 |
| Bot Fight Mode | API 클라이언트가 확인 절차(challenge)에 걸릴 수 있고, WAF 규칙으로 건너뛸 수 없음 | 해당 영역에서 끄십시오 |
| WAF 관리 규칙, 속도 제한, challenge | 코드·SQL 이 든 프롬프트가 차단됨. SDK 는 challenge 를 통과할 수 없음 | `http.host eq "llm.example.com"` 에 Skip 동작을 주는 WAF 사용자 규칙. API 이름에서 그 보호가 빠지며, 요청 검사는 Shield 가 계속합니다 |
| 모든 것을 캐시하는 Cache 규칙 | 응답이나 오류가 캐시될 수 있음 | `/v1/*` 에 캐시 규칙을 두지 마십시오 (POST 는 기본적으로 캐시되지 않음) |
| 압축 | Cloudflare 목록상 `text/event-stream` 은 압축 대상이 아님 | API 이름에 압축 규칙을 추가하지 마십시오 |

## HAProxy

**이럴 때:** 이미 HAProxy 로 부하를 분산하고 있을 때.

| 단계 | 할 일 | 설정·명령 |
|---|---|---|
| 1 | 인증서 체인과 키를 한 파일로 배치 | `/etc/haproxy/tls/llm.example.com.pem` |
| 2 | [haproxy/haproxy.cfg](../../deploy/proxy/haproxy/haproxy.cfg) 복사 후 이름 수정 | `/etc/haproxy/haproxy.cfg` |
| 3 | Shield 에 프록시 주소 등록 후 재시작 | `auto_block.trusted_proxies` |
| 4 | 검사 후 적용 | `sudo haproxy -c -f /etc/haproxy/haproxy.cfg && sudo systemctl reload haproxy` |

```haproxy
# LLM Shield behind HAProxy (TLS to clients ends here).
# Install: /etc/haproxy/haproxy.cfg; check with `haproxy -c -f <file>`.
# Guide: docs/DEPLOYMENT.md#haproxy

global
    log stdout format raw local0
    ssl-default-bind-options ssl-min-ver TLSv1.2

defaults
    mode http
    log global
    option httplog
    timeout connect         5s
    timeout http-request    10s
    timeout http-keep-alive 10s
    # Inactivity, not total duration. Streams get a keepalive from Shield
    # every 15 s; a non-streaming answer sends nothing until it is complete.
    # Native Ollama streams (/api/*) get no keepalive: 600 s covers Shield's
    # default upstream limits.
    timeout client          600s
    timeout server          600s

frontend llm
    # The .pem holds the certificate chain followed by its private key.
    bind :443 ssl crt /etc/haproxy/tls/llm.example.com.pem alpn h2,http/1.1
    default_backend shield

backend shield
    # HAProxy appends the client address; HAProxy sets no body size limit.
    option forwardfor
    http-request set-header X-Forwarded-Proto https
    option httpchk
    http-check send meth GET uri /healthz ver HTTP/1.1 hdr Host shield.example.net
    http-check expect status 200
    # Shield's API listener (listen.api). On the same host: 127.0.0.1:8443.
    # Idle connections are purged every 5 s by default (pool-purge-delay);
    # Shield closes them after 10 s.
    server shield1 shield.example.net:8443 check
    # Shield serves HTTPS itself (tls.enabled: true): delete the server line
    # above and remove "#tls " below.
    #tls server shield1 shield.example.net:8443 check ssl verify required ca-file /etc/haproxy/tls/shield-ca.crt sni str(shield.example.net) check-sni shield.example.net
```

**적용 확인**

| 확인 항목 | 방법 | 정상 결과 |
|---|---|---|
| 설정 문법 | `haproxy -c -f /etc/haproxy/haproxy.cfg` | 오류 없음 |
| 상태 확인 | `curl -i https://llm.example.com/healthz` | `200`, `ok` |
| 스트리밍 | [스트리밍 명령](#확인-명령) | 글이 조금씩 나뉘어 도착 |
| 클라이언트 주소 | `shield requests --limit 1` | 프록시가 아닌 본인 PC 주소 |
| 본문 크기 제한 | [5 MB 요청](#확인-명령) | `413` 이 아님 |
| 관리 API 미노출 | `curl -i https://llm.example.com/admin/status` | `404` |

| 주의할 점 | 결과 |
|---|---|
| `timeout server` / `timeout client` 를 흔히 쓰는 30~60초로 둠 | 긴 비스트리밍 응답이 `504` |
| `server ... ssl verify none` | Shield 인증서를 검증하지 않음 |
| `option forwardfor` 누락 | 모든 클라이언트가 HAProxy 로 보임 |

## Caddy

**이럴 때:** 설정이 아주 짧은 프록시가 필요할 때.

| 단계 | 할 일 | 설정·명령 |
|---|---|---|
| 1 | [caddy/Caddyfile](../../deploy/proxy/caddy/Caddyfile) 복사 후 이름 수정 | `/etc/caddy/Caddyfile` |
| 2 | `tls` 에 인증서 지정 (공인 인증서를 자동 발급받으려면 줄 삭제) | `tls <인증서> <키>` |
| 3 | Shield 에 프록시 주소 등록 후 재시작 | `auto_block.trusted_proxies` |
| 4 | 검사 후 적용 | `caddy validate --config /etc/caddy/Caddyfile && sudo systemctl reload caddy` |

```caddyfile
# LLM Shield behind Caddy (TLS to clients ends here).
# Install: /etc/caddy/Caddyfile; check with `caddy validate --config <file>`.
# Guide: docs/DEPLOYMENT.md#caddy

llm.example.com {
	# Your own certificate. Without this line Caddy obtains one from a public
	# CA, which needs the name to resolve to this host from the internet.
	tls /etc/caddy/tls/llm.example.com.crt /etc/caddy/tls/llm.example.com.key

	# Images and files travel base64 inside JSON; Shield takes up to
	# inbound.media.max_body_kb (32 MiB).
	request_body {
		max_size 32MiB
	}

	# Caddy sets X-Forwarded-For itself and flushes event streams at once, so
	# no flush_interval is needed. On the same host: http://127.0.0.1:8443.
	reverse_proxy http://shield.example.net:8443 {
		transport http {
			# Shield closes an idle connection after 10 s
			# (inbound.http.header_read_timeout_s): drop it here first.
			keepalive 5s
			# Longest silence from Shield (default: none).
			read_timeout 600s
			# Shield serves HTTPS itself (tls.enabled: true): change http://
			# to https:// above and remove "#tls " below.
			#tls tls_trust_pool file /etc/caddy/tls/shield-ca.crt
		}
	}
}
```

**적용 확인**

| 확인 항목 | 방법 | 정상 결과 |
|---|---|---|
| 설정 문법 | `caddy validate --config /etc/caddy/Caddyfile` | 오류 없음 |
| 상태 확인 | `curl -i https://llm.example.com/healthz` | `200`, `ok` |
| 스트리밍 | [스트리밍 명령](#확인-명령) | 글이 조금씩 나뉘어 도착 |
| 클라이언트 주소 | `shield requests --limit 1` | 프록시가 아닌 본인 PC 주소 |
| 본문 크기 제한 | [5 MB 요청](#확인-명령) | `413` 이 아님 |
| 관리 API 미노출 | `curl -i https://llm.example.com/admin/status` | `404` |

| 주의할 점 | 결과 |
|---|---|
| upstream `keepalive` 를 기본값 2분으로 둠 | Shield 가 닫은 연결을 재사용하면 `502` |
| 앞에 다른 프록시·CDN 이 있는데 전역 `trusted_proxies` 가 없음 | Caddy 가 `X-Forwarded-For` 를 새로 써서, Shield 에는 그 앞단 장비가 클라이언트로 보임 |
| `flush_interval -1` 추가 | 이벤트 스트림에는 불필요하며, 클라이언트가 떠난 뒤에도 Shield 쪽 요청이 계속됨 |

## Traefik

**이럴 때:** Traefik v3 를 진입점으로 쓰고 있을 때.

| 단계 | 할 일 | 설정·명령 |
|---|---|---|
| 1 | [traefik/traefik.yml](../../deploy/proxy/traefik/traefik.yml)(정적)과 [traefik/shield.yml](../../deploy/proxy/traefik/shield.yml)(동적) 복사 | `/etc/traefik/` |
| 2 | 이름과 인증서 경로 수정 | `Host(...)`, `tls.certificates` |
| 3 | Shield 에 프록시 주소 등록 후 재시작 | `auto_block.trusted_proxies` |
| 4 | Traefik 재시작 후 로그 확인 | file provider 오류가 없어야 함 |

```yaml
# LLM Shield behind Traefik v3: static configuration.
# Install: /etc/traefik/traefik.yml (with shield.yml beside it).
# Guide: docs/DEPLOYMENT.md#traefik

entryPoints:
  websecure:
    address: ":443"
    transport:
      respondingTimeouts:
        # Time to read a whole request, uploads included (default 60s).
        readTimeout: 600s
    # Only when another proxy or CDN sits in front of Traefik:
    # forwardedHeaders:
    #   trustedIPs: ["192.0.2.0/24"]

providers:
  file:
    filename: /etc/traefik/shield.yml
```

```yaml
# LLM Shield behind Traefik v3: dynamic configuration (TLS to clients ends
# here). Do not add the buffering middleware: it holds back streamed answers.
# Guide: docs/DEPLOYMENT.md#traefik

http:
  routers:
    llm:
      rule: Host(`llm.example.com`)
      entryPoints: [websecure]
      service: shield
      tls: {}

  services:
    shield:
      loadBalancer:
        servers:
          # Shield's API listener (listen.api). On the same host:
          # http://127.0.0.1:8443. With tls.enabled: true use https://.
          - url: http://shield.example.net:8443
        serversTransport: shield
        healthCheck:
          path: /healthz
          interval: 10s

  serversTransports:
    shield:
      forwardingTimeouts:
        # Shield closes an idle connection after 10 s
        # (inbound.http.header_read_timeout_s): drop it here first.
        idleConnTimeout: 5s
      # Shield serves HTTPS itself: change the url above to https:// and
      # remove "#tls " below.
      #tls serverName: shield.example.net
      #tls rootCAs: [/etc/traefik/tls/shield-ca.crt]

tls:
  certificates:
    - certFile: /etc/traefik/tls/llm.example.com.crt
      keyFile: /etc/traefik/tls/llm.example.com.key
```

**적용 확인**

| 확인 항목 | 방법 | 정상 결과 |
|---|---|---|
| 설정 문법 | `docker logs <traefik> (또는 journalctl -u traefik)` | 오류 없음 |
| 상태 확인 | `curl -i https://llm.example.com/healthz` | `200`, `ok` |
| 스트리밍 | [스트리밍 명령](#확인-명령) | 글이 조금씩 나뉘어 도착 |
| 클라이언트 주소 | `shield requests --limit 1` | 프록시가 아닌 본인 PC 주소 |
| 본문 크기 제한 | [5 MB 요청](#확인-명령) | `413` 이 아님 |
| 관리 API 미노출 | `curl -i https://llm.example.com/admin/status` | `404` |

| 주의할 점 | 결과 |
|---|---|
| `respondingTimeouts.readTimeout` 을 기본값 60초로 둠 | 업로드가 그보다 오래 걸리는 요청이 끊김 |
| `idleConnTimeout` 을 기본값 90초로 둠 | Shield 가 닫은 연결을 재사용하면 `502` |
| 이 라우터에 `buffering` 미들웨어 적용 | 스트리밍 답변이 끝에 한꺼번에 도착 |
| 앞에 다른 프록시·CDN 이 있는데 `forwardedHeaders.trustedIPs` 가 없음 | Traefik 이 `X-Forwarded-For` 를 바꿔, Shield 에는 그 앞단 장비가 클라이언트로 보임 |

## Kubernetes (Gateway API)

**이럴 때:** Shield 를 클러스터에서 운영할 때. 커뮤니티 `ingress-nginx` 컨트롤러는 2026년 3월에 지원이 종료되어 더 이상 수정되지 않습니다. Gateway API 구현체를 사용하십시오.

| 단계 | 할 일 | 설정·명령 |
|---|---|---|
| 1 | Shield 를 Deployment 로 실행 (라벨 `app: llm-shield`, 포트 8443, readiness `GET /healthz`). 설정과 키는 Secret 에서 | 컨테이너 이미지: [설치 안내서](../INSTALL.md#2-docker) |
| 2 | [kubernetes/shield-gateway.yaml](../../deploy/proxy/kubernetes/shield-gateway.yaml) 수정 후 적용 | `kubectl apply -f shield-gateway.yaml` |
| 3 | 게이트웨이 파드 주소를 신뢰 프록시로 등록 후 Shield 재시작 | `auto_block.trusted_proxies`: 게이트웨이 파드 대역 |
| 4 | 게이트웨이의 `LoadBalancer` Service 에서 클라이언트 주소 보존 | `externalTrafficPolicy: Local` |
| 5 | 본문 크기 제한과 upstream 유휴 시간은 구현체의 정책으로 설정 | Gateway API 에는 두 항목의 표준 필드가 없음 |

```yaml
# LLM Shield behind a Kubernetes Gateway (Gateway API).
# You bring the Gateway (TLS listener for llm.example.com) and the Shield
# Deployment (label app: llm-shield, port 8443, readiness GET /healthz).
# Guide: docs/DEPLOYMENT.md#kubernetes-gateway-api

apiVersion: v1
kind: Service
metadata:
  name: llm-shield
  namespace: llm
spec:
  selector:
    app: llm-shield
  ports:
    # The API listener only. Never add the admin port here.
    - name: api
      port: 8443
      targetPort: 8443
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: llm-shield
  namespace: llm
spec:
  parentRefs:
    - name: public
      namespace: gateway
  hostnames:
    - llm.example.com
  rules:
    - backendRefs:
        - name: llm-shield
          port: 8443
      timeouts:
        # "0s" turns the whole-request timeout off: several implementations
        # apply it to the whole streamed answer.
        request: "0s"
---
# Only Shield may reach the model server (needs a CNI that enforces it).
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: llm-server-from-shield-only
  namespace: llm
spec:
  podSelector:
    matchLabels:
      app: llm-server
  policyTypes: [Ingress]
  ingress:
    - from:
        - podSelector:
            matchLabels:
              app: llm-shield
      ports:
        - protocol: TCP
          port: 8000
# Shield serves HTTPS itself (Gateway API 1.4 or later): remove "#tls " below
# and put the CA in the ConfigMap llm-shield-ca (key ca.crt).
#tls ---
#tls apiVersion: gateway.networking.k8s.io/v1
#tls kind: BackendTLSPolicy
#tls metadata:
#tls   name: llm-shield
#tls   namespace: llm
#tls spec:
#tls   targetRefs:
#tls     - group: ""
#tls       kind: Service
#tls       name: llm-shield
#tls   validation:
#tls     caCertificateRefs:
#tls       - group: ""
#tls         kind: ConfigMap
#tls         name: llm-shield-ca
#tls     hostname: shield.example.net
```

**적용 확인**

| 확인 항목 | 방법 | 정상 결과 |
|---|---|---|
| 라우트 수락 | `kubectl -n llm describe httproute llm-shield` | `Accepted`, `ResolvedRefs` 가 `True` |
| 상태 확인 | `curl -i https://llm.example.com/healthz` | `200`, `ok` |
| 모델 서버 직접 접속 차단 | 다른 파드에서 `llm-server:8000` 접속 | 거부 또는 시간 초과 |
| 클라이언트 주소 | Shield 파드에서 `shield requests --limit 1` | 클라이언트 주소 |

| 주의할 점 | 결과 |
|---|---|
| 라우트에 요청 제한 시간 설정 | 응답 전체에 시간을 재는 구현체에서는 긴 스트림이 끊김 |
| NetworkPolicy 를 지원하지 않는 CNI | 정책은 등록되지만 효과가 없음 |
| `externalTrafficPolicy: Cluster` | Shield 에 클라이언트 대신 노드 주소가 보일 수 있음 |
| Service 에 관리 포트 추가 | 클러스터 안에서 관리 API 에 접속할 수 있게 됨 |

파드에 TLS 가 없으면 TLS-01 은 미흡이며, `inbound.http.tls_terminated_by_proxy: true` 를 선언해도 파드가 모든 인터페이스에서 수신하므로 주의입니다([위 표](#프록시와-shield-사이의-tls)). 이 매니페스트는 스키마 검사만 했고 클러스터에서 실행하지는 않았습니다.

## AWS Application Load Balancer

**이럴 때:** EC2, ECS, EKS 의 Shield 앞에 ALB 를 둘 때. AWS 문서 기준이며 실행해 보지는 않았습니다.

| 단계 | 할 일 | 설정·명령 |
|---|---|---|
| 1 | Shield 8443 포트를 대상 그룹으로 | Shield 의 `tls` 를 쓰면 HTTPS, 아니면 HTTP |
| 2 | 상태 확인 | 경로 `/healthz`, 성공 코드 200 |
| 3 | 인증서를 지정한 HTTPS 리스너 | ACM |
| 4 | 유휴 시간 늘리기 (기본 60초) | 로드밸런서 속성 `idle_timeout.timeout_seconds`, 예: `600` |
| 5 | Shield 의 유휴 연결 유지 시간을 ALB 보다 길게 | `inbound.http.header_read_timeout_s`, 예: `605` (재시작) |
| 6 | `X-Forwarded-For` 추가 방식(기본값) 유지, ALB 서브넷을 신뢰 | `auto_block.trusted_proxies`: 서브넷 대역. 인터넷용 ALB 면 [허용 대역](#클라이언트-주소)도 확인 |
| 7 | 보안 그룹: ALB 만 8443 에 접속 | |

**적용 확인**

| 확인 항목 | 방법 | 정상 결과 |
|---|---|---|
| 대상 상태 | 대상 그룹의 Targets 탭 | `healthy` |
| 상태 확인 | `curl -i https://llm.example.com/healthz` | `200`, `ok` |
| 클라이언트 주소 | `shield requests --limit 1` | ALB 의 `10.x` 가 아니라 클라이언트 주소 |

| 주의할 점 | 결과 |
|---|---|
| 유휴 시간을 60초로 둠 | 60초를 넘는 비스트리밍 응답이 `504` |
| Shield 가 ALB 보다 먼저 유휴 연결을 닫음 (기본 10초) | 간헐적인 `502` |
| HTTPS 대상 그룹 | ALB 는 암호화만 하고 Shield 인증서를 검증하지 않음 |

`header_read_timeout_s` 를 늘리면 느린 클라이언트가 헤더를 보낼 수 있는 시간도 늘어납니다. 보안 그룹이 ALB 외의 접속을 막고 있을 때에만 허용할 수 있습니다.
