# LLM Shield 관리자 계정·권한 가이드

이 문서는 LLM Shield 의 관리 API 에 누가, 어디서, 무엇을 할 수 있는지를 정하는 방법을 설명합니다. 대상 독자는 관리자 계정을 발급·회수하는 운영 책임자와, 접근통제·직무 분리·접속기록을 검토하는 정보보호 담당자입니다. 표기 방법은 [install.md 0장](install.md#0-표기-방법), 용어는 [README.md 5장](README.md#5-용어-정리) 을 따릅니다.

`shield blocks`, `shield unblock`, `shield events`, `shield requests`, `shield reload` 같은 관리 명령과 `/admin/*` 경로는 모두 관리 API 를 사용합니다. 웹 콘솔은 선택 기능이며(기본 꺼짐) 같은 관리 API 를 같은 토큰으로 사용합니다([11장](#11-웹-콘솔)).

## 1. 접근통제 구조

관리 API 요청은 아래 순서로 검사하며, 한 단계에서 거부되면 다음 단계로 가지 않습니다.

| 순서 | 검사 | 거부 시 응답 | 관련 설정 |
|---|---|---|---|
| 1 | 수신 주소. 기본값은 `127.0.0.1:9000` 이며 서버 밖에서는 접속할 수 없습니다. | 접속 불가 | `listen.admin`, `admin.allow_non_loopback` |
| 2 | 연결 수 제한(전체 64, IP 당 16) | 연결 종료 | `admin.max_connections`, `admin.max_connections_per_ip` |
| 3 | 웹 브라우저에서 온 요청(웹 콘솔을 켠 경우 콘솔 자신의 요청은 예외), 허용하지 않은 `Host` 이름 | 403 `browser_request` 등 | `admin.allowed_hosts`, `admin.console` |
| 4 | 접속 IP 허용 목록(TCP 접속 주소 기준) | 403 `ip_not_allowed` | `admin.allowed_ips` |
| 5 | 로그인 실패 잠금 | 429 | (고정값, [6장](#6-로그인-실패-잠금)) |
| 6 | 토큰. 없거나, 틀리거나, 만료된 토큰은 구분 없이 같은 응답 | 401 `unauthorized` | `admin.tokens` |
| 7 | 토큰별 접속 IP 허용 목록 | 403 `token_ip_not_allowed` | `admin.tokens[].allowed_ips` |
| 8 | 2단계 인증(일회용 코드). 설정한 토큰만 | 401 `otp_required` / `otp_invalid` / `otp_unavailable` | `admin.tokens[].totp_secret_file`, `admin.mfa` ([9장](#9-2단계-인증-일회용-코드)) |
| 9 | 역할(권한) | 403 `insufficient_role` | `admin.tokens[].role` |

- 3, 4 단계는 토큰을 확인하기 전에 수행합니다. 허용되지 않은 위치에서는 토큰이 맞는지조차 알 수 없습니다.
- 7 ~ 9 단계에서 거부된 요청은 토큰이 확인된 요청이므로 **토큰 ID 와 함께** 감사 추적에 남습니다([7장](#7-감사-추적-관리자-접속기록)).
- 6 단계에서 `admin.tokens` 에 없는 토큰은, SSO 를 설정한 경우 사내 인증 서버가 발급한 토큰인지 확인합니다([10장](#10-sso-사내-인증-서버의-토큰)).
- 모든 응답에 `Cache-Control: no-store` 가 붙습니다. CORS 헤더는 보내지 않습니다.

## 2. 역할

역할은 세 가지이며 위 역할이 아래 역할의 권한을 포함합니다(`auditor` < `operator` < `admin`). 표에 없는 경로와 메서드는 `admin` 만 사용할 수 있습니다(기본 거부).

| 역할 | 용도 | 할 수 있는 일 |
|---|---|---|
| `auditor` | 감사·보안 관제·수집기 계정 | 조회만 가능: 보안 이벤트, 접속기록, 차단 현황·이력, 감사 추적, 통계, 상태, 메트릭, 무결성 검증, 알림 대상 목록 |
| `operator` | 일상 운영 | `auditor` 의 권한 + 차단·해제, 위반 횟수 초기화, 알림 재전송·시험, 설정 리로드 |
| `admin` | 책임자 | 전부. 알림 대상의 생성·변경·삭제, 감사 체인 체크포인트 발급, **저장된 원문 조회**, 토큰 관리([3.5](#35-관리-api콘솔로-관리-admin--변경)) 포함 |

역할별 경로는 다음과 같습니다.

| 메서드와 경로 | 최소 역할 |
|---|---|
| `GET /admin/whoami` | auditor |
| `POST /admin/session/end` (자신의 2단계 인증 세션 종료) | auditor |
| `GET /admin/events`, `GET /admin/events/{id}` | auditor |
| `GET /admin/requests` | auditor |
| `GET /admin/stats`, `GET /admin/stats/top-attackers` | auditor |
| `GET /admin/blocks`, `GET /admin/blocks/history` | auditor |
| `GET /admin/deliveries` | auditor |
| `GET /admin/audit/verify`, `POST /admin/audit/verify` | auditor |
| `GET /admin/audit/access-log` | auditor |
| `GET /admin/export/{dataset}` (보고서 내보내기: `events`, `requests`, `audit`) | auditor |
| `GET /admin/notify/targets` | auditor (URL 은 `scheme://host/...` 까지만 표시) |
| `GET /admin/metrics`, `GET /admin/status` | auditor |
| `POST /admin/blocks`, `DELETE /admin/blocks/{target}` | operator |
| `POST /admin/blocks/{target}/release`, `POST /admin/blocks/{target}/forgive` | operator |
| `POST /admin/deliveries/{id}/retry` | operator |
| `POST /admin/notify/targets/{id}/test` | operator |
| `POST /admin/reload` | operator |
| `GET /admin/events/{id}/raw` | admin |
| `POST /admin/notify/targets`, `PATCH`·`DELETE /admin/notify/targets/{id}` | admin |
| `POST /admin/audit/checkpoint` | admin |
| `GET /admin/tokens`, `POST /admin/tokens` (토큰 목록·발급) | admin |
| `POST /admin/tokens/{kind}/{id}`, `POST /admin/tokens/{kind}/{id}/revoke` (변경·폐기) | admin |
| `GET /admin/config`, `POST /admin/config` (설정 편집, [11.6](#116-설정-편집-admin--변경)) | admin |

`shield` 명령과 역할의 관계는 다음과 같습니다.

| 명령 | 최소 역할 |
|---|---|
| `shield blocks`, `shield why`, `shield events`, `shield requests`, `shield signout` | auditor |
| `shield block`, `shield unblock`, `shield reload` | operator |

저장된 원문(`GET /admin/events/{id}/raw`)은 클라이언트가 보낸 요청 본문이므로 개인정보가 들어 있을 수 있습니다. 그래서 조회 전용 역할이 아니라 `admin` 에게만 허용합니다. 원문은 `history.store_raw: true` 일 때만 저장됩니다([data-protection.md 6장](data-protection.md#6-저장-데이터-보호)).

### 2.1 내 권한 확인 [읽기]

```sh
curl -sS -H @<(AUTH_AUDITOR) http://127.0.0.1:9000/admin/whoami
```

`AUTH_AUDITOR` 는 [operations.md 1장](operations.md#1-운영-전-준비) 의 함수입니다. 응답 예:

```json
{"expires_at":"2027-12-10T04:28:08Z","id":"auditor","permissions":["GET /admin/whoami","GET /admin/events","..."],"role":"auditor"}
```

권한이 부족한 요청의 응답 예(HTTP 403):

```json
{"error":"forbidden","reason":"insufficient_role","required_role":"operator","role":"auditor"}
```

## 3. 관리자 토큰

토큰은 설정 파일의 `admin.tokens` 에 **해시(SHA-256)만** 저장합니다. 원래 값은 발급받은 사람만 가집니다.

| 필드 | 필수 | 의미 |
|---|---|---|
| `id` | 예 | 토큰 소유자의 식별자. 감사 추적과 SIEM 메시지에 그대로 남습니다. 사람 이름이나 사번처럼 개인을 식별할 수 있는 값을 쓰십시오. |
| `sha256` | 예 | 토큰의 SHA-256 해시(`shield --hash-key` 출력) |
| `role` | 아니오 | `admin`(기본), `operator`, `auditor` |
| `expires_at` | 아니오 | 만료 시각(RFC 3339, 예: `2027-06-30T00:00:00Z`). 생략하면 만료되지 않습니다. |
| `allowed_ips` | 아니오 | 이 토큰을 쓸 수 있는 접속 대역(CIDR). `admin.allowed_ips` 에 더해 적용됩니다. |
| `totp_secret_file` | 아니오 | 2단계 인증(일회용 코드)의 비밀 값 파일. 지정하면 토큰과 함께 코드가 필요합니다([9장](#9-2단계-인증-일회용-코드)). |

원칙:

- **한 사람에 토큰 하나.** 토큰을 공유하면 감사 추적에서 행위자를 구분할 수 없습니다.
- **역할은 필요한 만큼만.** 조회만 하는 사람과 수집기에는 `auditor` 를 발급합니다.
- **만료일을 반드시 지정합니다.** 만료 시각은 요청마다 시계와 비교하므로 리로드 없이도 그 시각부터 401 이 됩니다.
- `id` 가 중복되거나, `env` 이거나, `sso:` 로 시작하면 관리 API 가 시작되지 않거나 리로드가 거부됩니다. 이때에도 프록시는 계속 동작합니다.

### 3.1 발급 [root · 변경]

`<ADMIN_ID>` 는 새 관리자의 식별자입니다.

1. 토큰을 만들고 해시를 구합니다.

```sh
(umask 077; openssl rand -hex 32 > /etc/shield/secrets/<ADMIN_ID>.token)
shield --hash-key < /etc/shield/secrets/<ADMIN_ID>.token
date -u -d '+180 days' +%Y-%m-%dT00:00:00Z        # expires_at 에 쓸 값
```

2. `/etc/shield/shield.yaml` 의 `admin.tokens` 에 항목을 추가합니다.

```yaml
admin:
  tokens:
    - id: <ADMIN_ID>
      sha256: "<위에서 출력한 해시>"
      role: operator
      expires_at: "<만료 시각>"
      allowed_ips: ["<관리 단말 대역, 예: 10.0.9.0/24>"]   # 원격 접속을 허용한 경우에만
```

3. 반영하고 확인합니다.

```sh
chown shield:shield /etc/shield/shield.yaml && chmod 600 /etc/shield/shield.yaml
shield reload                                    # 출력: Applied (1): admin.tokens
```

4. 토큰 파일을 당사자에게 안전한 경로로 전달한 뒤 서버의 사본(`/etc/shield/secrets/<ADMIN_ID>.token`)을 삭제합니다. 메신저, 전자우편, 티켓에 토큰 값을 붙여 넣지 마십시오.

### 3.2 사용

`shield` 관리 명령은 환경 변수 `SHIELD_ADMIN_TOKEN` 을 먼저 읽고, 없으면 설정 파일 옆의 `secrets/admin-token` 을 읽습니다. 개인 토큰은 본인 계정만 읽을 수 있는 파일(권한 0600)에 두고 다음과 같이 사용합니다. `<TOKEN_FILE>` 은 본인의 토큰 파일입니다.

```sh
SHIELD_ADMIN_TOKEN="$(cat <TOKEN_FILE>)" shield blocks
```

`curl` 을 쓸 때는 토큰이 프로세스 목록과 셸 기록에 남지 않도록 함수로 헤더를 전달합니다.

```sh
AUTH() { printf 'Authorization: Bearer %s\n' "$(cat <TOKEN_FILE>)"; }
curl -sS -H @<(AUTH) http://127.0.0.1:9000/admin/whoami
```

토큰을 명령행 인자(`-H 'Authorization: Bearer ...'`)로 직접 쓰지 마십시오.

### 3.3 회수와 교체 [root · 변경]

| 상황 | 조치 |
|---|---|
| 담당자 변경·퇴직 | `admin.tokens` 에서 해당 `id` 항목을 삭제하고 `shield reload`. 그 토큰은 다음 요청부터 401 입니다. |
| 유출 의심 | 즉시 위와 같이 삭제하고, [7장](#7-감사-추적-관리자-접속기록)의 감사 추적에서 해당 `id` 의 사용 내역을 확인합니다. |
| 만료 임박 | [operations.md 9.3](operations.md#93-관리자-토큰-365일-만료) 의 절차로 교체합니다. |
| 모든 `admin` 토큰 분실·만료 | root 로 설정 파일을 수정한 뒤 `systemctl reload shield`. 이 방법은 관리 토큰이 필요 없습니다. |

진행 중이던 요청은 정상 종료하며, 리로드 이후의 요청부터 새 토큰 목록으로 검사합니다.

### 3.5 관리 API·콘솔로 관리 [admin · 변경]

관리자 토큰(`admin.tokens`)과 클라이언트 API 키(`auth.keys`)는 관리 API 와 웹 콘솔의 "토큰 관리" 메뉴로도 조회·발급·변경·폐기할 수 있습니다. `admin` 역할만 사용할 수 있습니다. 변경 기능은 기본으로 꺼져 있고, 켜도 2단계 인증이 있어야 합니다.

```yaml
admin:
  manage:
    enabled: true        # 기본 false: 목록과 설정은 조회만 되고 모든 변경은 403 management_disabled. 재시작 필요
```

켜면 모든 변경(미리보기 포함)은 2단계 인증을 거친 요청으로만 할 수 있습니다. `totp_secret_file` 이 있는 토큰과 그 일회용 코드, 또는 `admin.jwt.require_amr` 을 통과한 SSO 토큰입니다. 그렇지 않은 요청은 403 `second_factor_required` 로 거부하며, 2단계 인증이 설정된 관리자가 하나도 없어도 마찬가지입니다(2단계 인증이 없으면 변경도 없습니다. 이런 설정은 시작할 때와 `shield --check` 가 경고합니다). `GET` 응답의 `changes_enabled`, `second_factor` 로 변경 가능 여부를 알 수 있고, 변경할 수 없으면 콘솔은 화면을 읽기 전용으로 보여 줍니다. 이 설정을 켜지 않으면 관리자 토큰이 유출되어도 그 토큰으로 토큰을 추가하거나 요청이 가는 곳을 바꿀 수 없습니다. 토큰은 계속 설정 파일에 있습니다. 변경은 `shield set` 과 같은 방식으로 설정 파일을 고치고(맨 앞의 주석 블록은 유지, 나머지 주석은 유지되지 않음, 시작할 때와 같은 검증을 통과해야 함, 임시 파일과 이름 바꾸기로 한 번에 교체, 권한 0600) 설정을 리로드합니다. 리로드가 새 설정을 거부하면 파일을 원래 내용으로 되돌립니다. 다만 파일이 이 변경이 쓴 내용 그대로일 때만 되돌립니다. 그사이 다른 사람이 파일을 바꿨으면 그 내용을 그대로 두고, 응답에 `"written_back": false`, 감사 기록 끝에 `file not written back` 을 남깁니다(파일을 확인하십시오).

```
GET  /admin/tokens                              # 목록: id, 역할/모델/사용 여부, expires_at, expired, allowed_ips, mfa, base, you
POST /admin/tokens                              # 발급: {kind: admin|api, id, role(admin), models(api), expires_at, allowed_ips, base, dry_run}
POST /admin/tokens/{admin|api}/{id}             # 변경: {role(admin), expires_at(null 이면 만료 없음), allowed_ips([] 이면 제한 없음), enabled(api), base, dry_run}
POST /admin/tokens/{admin|api}/{id}/revoke      # 폐기: {base, dry_run}. 설정 파일에서 항목을 지웁니다.
```

- **비밀값**: 새 토큰은 무작위 32바이트로 만듭니다(`shield-admin-`, `shield-operator-`, `shield-auditor-`, `sk-shield-` 접두어). 설정 파일에는 SHA-256 만 저장하며, 비밀값은 발급 요청의 응답(201)에 **한 번만** 들어 있습니다. 목록과 미리보기에는 비밀값, 해시, `totp_secret_file` 이 나오지 않습니다.
- **미리보기**: `"dry_run": true` 이면 아무것도 쓰지 않고, 변경 전후의 설정을 YAML 로 읽어 같은 표준 형식으로 쓴 뒤 줄 단위 차이를 돌려줍니다. 그래서 손으로 작성한 설정 파일을 처음 바꿀 때도 변경한 부분만 보입니다. 비밀값은 어느 쪽에도 나오지 않습니다. 비밀값으로 보이는 키(`sha256`, `key`, `secret`, `password`, `token`, `authorization`, `_secret`·`_key`·`_token`·`-key` 로 끝나는 이름 등)의 값은 통째로 `<redacted>` 로 바꾸고(변경 후 쪽에서 값이 바뀐 경우 `<redacted, changed>`), 모든 URL 은 `scheme://host/...` 까지만 보이며, 주석은 빠집니다. 파일이 어떤 YAML 형식(한 줄 형식 `{...}`·`[...]` 포함)으로 쓰여 있어도 같습니다.
- **동시 변경 방지**: 모든 응답에 설정 파일 내용의 SHA-256(`base`)이 있고, 변경 요청은 이 값을 함께 보내야 합니다. 그사이 파일이 바뀌었으면(`shield set`, 직접 편집, 다른 콘솔 탭) 409 `config_changed` 로 거부합니다. API 를 통한 변경은 한 번에 하나씩 처리합니다.
- **보호 장치**: 요청에 사용한 토큰 자신은 바꾸거나 폐기할 수 없습니다(409 `own_token`). 그래서 요청한 관리자의 `admin` 접근은 항상 남습니다. 변경에는 `admin.manage.enabled` 와 2단계 인증을 거친 요청이 필요합니다(위). ID 는 영문자·숫자로 시작하는 64자 이하(영문자, 숫자, `.`, `_`, `@`, `-`)이며 `env` 는 쓸 수 없습니다. 새 토큰에는 2단계 인증이 없으므로 서버에서 `shield totp new` 로 등록합니다([9.1](#91-적용-root--변경)).
- **감사**: 요청 자체의 기록에 더해, 적용된(또는 리로드가 거부한) 변경마다 무엇이 바뀌었는지 `query` 에 적은 행을 감사 추적에 남깁니다(예: `token created kind=admin id=ci role=auditor expires_at=never allowed_ips=any`). 비밀값과 해시는 남기지 않습니다.

```sh
# 목록과 base
curl -sS -H @<(AUTH_ADMIN) http://127.0.0.1:9000/admin/tokens
# 미리보기 후 발급(응답의 secret 을 당사자에게 안전하게 전달)
curl -sS -H @<(AUTH_ADMIN) -H 'Content-Type: application/json' \
  -d '{"kind":"admin","id":"<ADMIN_ID>","role":"operator","expires_at":"<만료 시각>","base":"<base>","dry_run":true}' \
  http://127.0.0.1:9000/admin/tokens
```

### 3.4 `SHIELD_ADMIN_TOKEN` 환경 변수(서비스 측)

**서비스의 환경**에 `SHIELD_ADMIN_TOKEN` 을 넣으면 그 값은 `id` 가 `env`, 역할이 `admin`, 만료와 접속 대역 제한이 없는 토큰으로 동작합니다. 개인을 식별할 수 없고 만료되지 않으므로 운영 환경의 유닛 파일에는 넣지 마십시오. `shield doctor --compliance` 의 `ADM-03` 이 이 사용을 `WARN` 으로 표시합니다.

위 3.2 의 사용법은 **명령을 실행하는 사람의 셸**에서 변수를 주는 것이며 서비스 환경과 무관합니다.

## 4. 접속 위치 제한

### 4.1 기본 구성: 서버 안에서만 사용

`listen.admin` 의 기본값은 `127.0.0.1:9000` 입니다. 관리자는 SSH 로 서버에 접속한 뒤 명령을 실행합니다. 이 구성에서는 서버의 SSH 접근통제(계정, 접속 대역, 다중 인증, 세션 기록)가 관리 API 의 접근통제에 더해집니다. **이 구성을 권장합니다.**

### 4.2 접속 IP 허용 목록

```yaml
admin:
  allowed_ips: ["127.0.0.0/8", "10.0.9.0/24"]
```

- TCP 접속 주소를 기준으로 합니다. 프록시가 붙이는 헤더(`X-Forwarded-For` 등)는 보지 않습니다.
- 빈 목록(기본)은 수신 주소에 도달할 수 있는 모든 주소를 허용한다는 뜻입니다.
- `shield` 관리 명령을 서버 안에서 쓰려면 `127.0.0.0/8` 을 포함하십시오.
- 리로드로 반영됩니다.

### 4.3 원격 접속을 허용해야 하는 경우

루프백이 아닌 주소에서 관리 API 를 열려면 아래와 같이 설정합니다. `admin.allow_non_loopback: true` 가 없으면 관리 API 만 시작되지 않고(`ERROR` 로그, `system.degraded` 이벤트) 프록시는 계속 동작합니다. `admin.tls` 없이도 시작은 되지만 토큰이 평문으로 전송되므로 반드시 TLS 를 함께 설정하십시오(`shield doctor --compliance` 의 `ADM-01` 이 `FAIL` 로 표시합니다).

```yaml
listen:
  admin: "<관리망 IP>:9000"
admin:
  allow_non_loopback: true
  allowed_ips: ["<관리 단말 대역>"]
  tls:
    enabled: true
    cert: /etc/shield/tls/admin-cert.pem
    key: /etc/shield/tls/admin-key.pem
    client_ca: /etc/shield/tls/admin-ca.pem      # 클라이언트 인증서 검증(mTLS)
    client_auth: required
    client_allowed_identities: ["<관리 단말 인증서의 이름>"]
```

- 이 변경은 재시작이 필요합니다.
- 관리 API 는 방화벽에서도 관리망으로만 허용하십시오.
- 원격 단말에서는 `shield blocks --url https://<관리망 이름>:9000 --ca <CA_FILE> --client-cert <CERT> --client-key <KEY>` 와 같이 사용합니다.
- `Host` 이름이 IP, `localhost`, 한 단어 이름, 서버의 호스트 이름이 아니면 `admin.allowed_hosts` 에 추가해야 합니다.

## 5. 웹 브라우저 차단

브라우저에서 온 것으로 보이는 요청(`Origin`, `Sec-Fetch-*`, `Referer`, `Cookie` 헤더, `Mozilla/` 로 시작하는 User-Agent 등)은 토큰과 무관하게 403 으로 거부합니다. 관리자의 브라우저를 경유한 공격(CSRF, DNS 리바인딩)을 막기 위한 것입니다.

```json
{"error":"forbidden","reason":"browser_request"}
```

웹 콘솔(`admin.console.enabled: true`)을 켠 경우에만 예외가 하나 있습니다. 콘솔 페이지 자신이 같은 주소로 보내는 요청은 받습니다. 다른 사이트에서 온 요청, 다른 탭의 페이지가 보낸 요청, 주소창에 `/admin/...` 을 직접 입력한 요청은 콘솔을 켜도 계속 거부합니다([11.3](#113-브라우저-요청을-받는-조건)). 콘솔을 켜지 않으면 이 장의 동작은 달라지지 않습니다.

## 6. 로그인 실패 잠금

| 항목 | 값 |
|---|---|
| 잠금 조건 | 같은 접속 주소에서 60초 안에 인증 실패 10회 |
| 잠금 시간 | 60초. 반복되면 늘어나며 최대 15분 |
| 잠금 중 응답 | 429. 올바른 토큰도 거부됩니다. |
| 접속 주소 단위 | IPv4 주소 1개, IPv6 는 /64. `127.0.0.0/8` 은 전체를 하나로 봅니다. |

- 만료된 토큰도 인증 실패로 계산합니다. 만료된 토큰을 계속 보내는 수집기는 같은 서버의 다른 관리자까지 잠글 수 있습니다. 만료 전에 교체하십시오.
- 동시에 4096개를 넘는 접속 주소가 실패하면, 그 뒤의 주소들은 하나의 공동 한도(60초에 10회, 이후 60초에서 최대 15분까지 잠금)로 계산합니다. Shield 가 설치된 서버 자신(`127.0.0.0/8`, `::1`)과 최근 7일 안에 인증에 성공한 주소(최대 1024개, 인스턴스별, 재시작 시 초기화)는 공동 한도의 영향을 받지 않습니다. 이런 상황에서 새 주소의 관리자는 실패한 적이 없어도 429 를 받을 수 있으므로, 그때는 Shield 서버에서 직접 명령을 실행하십시오. 토큰은 `openssl rand -hex 32` 와 같은 긴 무작위 값을 쓰십시오.
- 잠금 값은 설정으로 바꿀 수 없습니다.

## 7. 감사 추적 (관리자 접속기록)

모든 관리 API 요청은 이력 DB 의 감사 추적에 기록됩니다. 기록은 해시 체인으로 연결되어 있어 수정·삭제를 [무결성 검증](operations.md#71-무결성-검증)으로 확인할 수 있습니다.

```sh
curl -sS -H @<(AUTH_AUDITOR) 'http://127.0.0.1:9000/admin/audit/access-log?limit=50'
```

| 필드 | 의미 |
|---|---|
| `ts` | 일시(UTC) |
| `admin_id` | 토큰 ID. 인증되지 않은 요청은 `-` |
| `client_ip` | 접속 주소(TCP 접속 주소) |
| `endpoint` | 메서드와 경로. 예: `POST /admin/blocks` |
| `query` | 조회 조건(쿼리 문자열) 또는 거부 사유 |
| `status` | 응답 상태. 상태를 바꾸는 요청은 실행 **전**에 `status` 가 비어 있는 행을 먼저 쓰고, 실행 후 결과 행을 씁니다. |

- 상태를 바꾸는 요청(차단, 해제, 리로드 등)은 감사 기록을 쓸 수 없으면 **실행하지 않고 거부**합니다. 조회는 계속됩니다.
- 권한 부족(403)은 `query` 가 `denied insufficient_role: required=<역할> role=<역할>`, 토큰별 대역 위반은 `denied token_ip_not_allowed` 로 시작합니다. "`admin_id` 가 `-` 가 아니고 `status` 가 403" 인 행이 권한 밖의 시도입니다.
- 인증 실패와 사전 거부(브라우저, 접속 IP)는 `admin_id` 가 `-` 이며, 기록이 무한히 늘지 않도록 분당 1건으로 요약합니다(`suppressed=<건수>`).
- 차단 해제에는 사유(`shield unblock <대상> --note "<사유>"`)가 필수이며 차단 이력에 행위자와 함께 남습니다.
- 토큰 값과 `Authorization` 헤더는 어떤 기록에도 남지 않습니다.
- `client_ip` 는 0.2.0 부터 기록합니다. 업그레이드 전에 쓰인 행은 값이 비어 있습니다.

### 7.1 보고서 내보내기 [읽기]

보안 이벤트, 접속기록, 관리자 감사 추적을 기간을 정해 CSV 또는 JSON 파일로 받을 수 있습니다(`auditor` 이상). 웹 콘솔의 "보고서 내보내기" 메뉴도 같은 API 를 씁니다.

```sh
curl -sS -H @<(AUTH_AUDITOR) -o audit.csv -D - \
  'http://127.0.0.1:9000/admin/export/audit?from=2026-12-01T00:00:00Z&to=2026-12-02T00:00:00Z&format=csv'
```

- 대상은 `events`(보안 이벤트, 저장된 원문과 웹훅 본문 제외), `requests`(접속기록), `audit`(관리자 감사 추적)입니다. `from`, `to` 는 필수이며 최대 366일입니다(`from` 이상 `to` 미만).
- 한 응답은 최대 5000건(`limit`)이며 최신 순입니다. 다음 페이지가 있으면 응답 헤더 `X-Shield-Export-Next` 의 값을 `cursor` 로 넘깁니다. 서버는 한 번에 한 페이지만 메모리에 둡니다. 콘솔은 페이지를 이어 받아 최대 100,000건을 한 파일로 저장합니다.
- CSV 는 첫 페이지에만 머리글 행과 UTF-8 BOM 을 붙입니다(엑셀에서 한글이 깨지지 않게). `=`, `+`, `-`, `@`, 탭으로 시작하는 문자열 칸에는 앞에 `'` 를 붙여 클라이언트가 보낸 문자열이 스프레드시트 수식으로 실행되지 않게 합니다.
- 내보내기도 조건(쿼리)과 함께 감사 추적에 남습니다.

감사 추적은 Shield 서버 안에 있으므로, 서버 관리자 권한을 가진 사람으로부터 독립된 사본이 필요합니다. `siem.admin_audit: true`(기본)로 SIEM 에 실시간 전송하십시오([siem.md](siem.md)). 유형은 `admin.audit`, 결과는 `allowed`, `denied`, `unauthenticated`, `rejected` 입니다.

## 8. 점검 항목

| 주기 | 점검 | 방법 |
|---|---|---|
| 분기 | 계정 검토: 사용하지 않는 토큰, 퇴직·전보자, 과도한 역할 | `admin.tokens` 의 `id`·`role`·`expires_at` 을 인사 정보와 대조 |
| 월 | 권한 밖의 시도, 인증 실패 급증 | 감사 추적에서 `status` 403·401·429 확인, SIEM 의 `admin.audit` |
| 월 | 만료 임박 토큰 | `grep -B3 'expires_at' /etc/shield/shield.yaml` |
| 월 | 본인이 사용하지 않은 접속 | `whoami` 의 `previous_access`(콘솔 화면 위쪽의 "이전 접속")를 각 관리자가 확인 |
| 퇴직·권한 회수 시 | SSO 관리자의 즉시 차단 | `admin.jwt.revoked` 에 추가 후 `shield reload` ([10장](#10-sso-사내-인증-서버의-토큰)) |
| 변경 시 | 자체 점검 | `shield doctor --compliance --lang ko` 의 `ADM-01` ~ `ADM-07` |

자체 점검 항목과 근거 기준은 [compliance.md](compliance.md) 를 참조하십시오.

| ID | 점검 내용 |
|---|---|
| `ADM-01` | 관리 API 노출 범위(루프백 또는 TLS) |
| `ADM-02` | 관리자 접속 IP 제한 |
| `ADM-03` | 개인별 계정 사용(토큰 2개 이상, `SHIELD_ADMIN_TOKEN` 미사용) |
| `ADM-04` | 직무 분리(`admin` 과 별도의 `operator` 또는 `auditor`) |
| `ADM-05` | 토큰 유효기간 |
| `ADM-06` | 2단계 인증(토큰별 일회용 코드 또는 SSO 의 `require_amr`) |
| `ADM-07` | 웹 콘솔 무활동 자동 로그아웃(`admin.console.idle_minutes`: 1 ~ 30분이면 `PASS`, 30분 초과 `WARN`, 0 이면 `FAIL`, 콘솔을 쓰지 않으면 `N/A`) |

## 9. 2단계 인증 (일회용 코드)

관리자 토큰에 시간 기반 일회용 코드(TOTP, RFC 6238: 6자리, 30초 주기)를 두 번째 인증 수단으로 추가할 수 있습니다. 토큰(알고 있는 것)과 인증 앱이 설치된 기기(가지고 있는 것)를 함께 요구하므로, 토큰 파일이 유출되어도 그것만으로는 관리 API 를 쓸 수 없습니다. Google Authenticator, Microsoft Authenticator, FreeOTP 등 표준 TOTP 앱을 그대로 사용합니다.

### 9.1 적용 [root · 변경]

1. 토큰별 비밀 값을 만듭니다. `<ADMIN_ID>` 는 `admin.tokens` 의 `id` 입니다.

```sh
shield totp new --id <ADMIN_ID> --out /etc/shield/secrets/<ADMIN_ID>.totp
chown shield:shield /etc/shield/secrets/<ADMIN_ID>.totp
```

이 명령은 비밀 값을 파일(권한 0600)에 쓰고, 인증 앱에 등록할 `otpauth://` 주소와 직접 입력용 문자열을 화면에 **한 번만** 출력합니다. 당사자가 그 자리에서 인증 앱에 등록하게 하고, 출력 내용을 로그·메신저·티켓에 남기지 마십시오. 이미 있는 파일은 덮어쓰지 않습니다.

2. 해당 토큰 항목에 파일을 지정하고 반영합니다.

```yaml
admin:
  mfa:
    session_minutes: 15          # 코드 확인 후 같은 토큰·같은 접속 주소에서 코드 없이 쓸 수 있는 시간(1 ~ 1440분)
    single_session: false        # true: 다른 접속 주소에서 코드가 확인되면 그 토큰의 기존 세션을 모두 종료(중복 접속 방지)
  tokens:
    - id: <ADMIN_ID>
      sha256: "..."
      role: operator
      expires_at: "2027-06-30T00:00:00Z"
      totp_secret_file: /etc/shield/secrets/<ADMIN_ID>.totp
```

```sh
shield --check --config /etc/shield/shield.yaml     # "admin_mfa" 오류가 없어야 합니다
shield reload
```

### 9.2 사용

```sh
shield blocks --otp 123456                       # 인증 앱에 표시된 현재 코드
SHIELD_ADMIN_OTP=123456 shield unblock <CLIENT_IP> --note "<사유>"
curl -sS -H @<(AUTH) -H 'X-Shield-OTP: 123456' http://127.0.0.1:9000/admin/whoami
shield signout                                   # 작업을 마치면 세션 종료: 다음 명령부터 다시 코드가 필요합니다
```

| 동작 | 내용 |
|---|---|
| 코드 확인 후 | 같은 토큰을 **같은 접속 주소**에서 `session_minutes` 동안 코드 없이 사용합니다. 사용한다고 시간이 늘어나지 않으며, 새 코드를 내면 그때부터 다시 계산합니다. |
| 코드의 유효 범위 | 현재 30초 구간과 앞뒤 한 구간(시계 오차 약 ±30초 허용) |
| 재사용 | 한 번 받아들인 코드와 그 이전 구간의 코드는 다시 받지 않습니다. 같은 30초 안에 두 번째 명령을 실행하려면 세션을 이용하거나 다음 코드를 기다리십시오. |
| 세션 종료 | `shield signout`(`POST /admin/session/end`)은 이 토큰의 **이 접속 주소** 세션을 즉시 끝냅니다. 응답은 `{"ended": true}` 이며, 끝낼 세션이 없었으면 `false` 입니다(2단계 인증이 없는 토큰, SSO 토큰). 이미 만료된 세션이면 401 `otp_required` 가 돌아오며 `shield signout` 은 이를 "이미 종료됨"으로 표시합니다. 다른 접속 주소의 세션과 다른 토큰은 영향을 받지 않습니다. 감사 추적에 남습니다. |
| 중복 접속 방지 | `admin.mfa.single_session: true` 이면 한 토큰의 세션은 한 접속 주소에만 있습니다. 다른 주소에서 코드가 확인되면 기존 주소의 세션이 끝나고(그쪽의 다음 요청은 `otp_required`), 서버 로그에 종료된 주소가 경고로 남습니다. 틀린 코드는 아무것도 끝내지 않습니다. 리로드로 반영됩니다. |
| `GET /admin/whoami` | `mfa`(2단계 인증 적용 여부), `mfa_session_expires_at`(세션 만료 시각), `previous_access`(이 관리자 ID 의 직전 인증 성공 요청의 시각 `ts` 와 접속 주소 `client_ip`. 서버 재시작 후 첫 요청에서는 `null`) |

오류 응답은 모두 HTTP 401 이며 `shield` 명령이 해야 할 일을 한 줄로 안내합니다.

| `error` | 의미 | 로그인 실패 잠금에 포함 |
|---|---|---|
| `otp_required` | 토큰은 맞지만 코드가 필요합니다. | 아니오 |
| `otp_invalid` | 코드가 틀렸거나, 형식이 잘못되었거나, 이미 사용한 코드입니다. | **예** (60초에 10회 실패 시 잠금: 코드를 추측할 수 없습니다) |
| `otp_unavailable` | 서버에서 이 토큰의 비밀 값 파일을 사용할 수 없습니다(파일 없음, 권한 문제 등). 서버 담당자가 조치해야 합니다. | 아니오 |

**토큰별 코드 잠금.** 틀리거나 이미 사용한 코드는 접속 주소별 잠금과 별도로 토큰 단위로도 셉니다. 한 토큰에 대해 60초 안에 10회(주소가 달라도 합산) 틀리면 그 토큰의 코드 확인이 60초 동안 잠기고, 반복되면 최대 15분까지 늘어납니다. 잠긴 동안 코드를 붙인 요청은 HTTP 429 와 `Retry-After`, 본문 `"reason": "otp_locked"` 를 받으며 코드는 확인하지 않습니다(감사 추적에는 `denied otp_locked`). 이미 열린 세션, 다른 토큰, 코드 없는 요청은 영향을 받지 않고, 올바른 코드가 한 번 승인되면 잠금 이력이 지워집니다. 여러 주소에서 나눠 시도해도 코드를 추측할 수 없게 하기 위한 것입니다.

세 경우 모두 토큰 ID 와 함께 감사 추적에 남습니다(`query` 가 `denied otp_required` 등으로 시작).

### 9.3 운영 시 알아 둘 점

- **비밀 값 파일을 쓸 수 없으면 그 토큰은 거부됩니다.** 2단계 인증이 설정된 토큰이 1단계만으로 통과되는 일은 없습니다. 다른 토큰과 프록시는 정상 동작하며, 기동 로그와 `/admin/status` 의 `components` 에 `admin_mfa` 로 표시됩니다. 리로드 시점에 파일을 쓸 수 없으면 리로드가 거부되고 기존 설정이 유지됩니다.
- **교체**: 파일을 지우고 `shield totp new` 로 다시 만든 뒤 `shield reload` 합니다(비밀 값은 리로드할 때마다 다시 읽습니다). 교체하면 기존 세션은 끝납니다. 기기 분실·교체, 담당자 변경 시 수행하십시오.
- **시각 동기화**: 서버와 인증 앱 기기의 시계가 30초 이상 어긋나면 코드가 맞지 않습니다. 서버는 NTP 로 동기화하십시오.
- **세션의 범위**: 세션은 토큰 ID 와 접속 주소의 조합에 묶입니다. 같은 서버(127.0.0.1)에서 같은 토큰을 쓰는 다른 프로세스(예: 수집기)도 그 시간 동안 코드 없이 통과합니다. 수집기에는 2단계 인증이 없는 별도의 `auditor` 토큰을 발급하십시오.
- **세션을 끝낸 직후에는 다음 코드가 필요합니다.** 세션을 연 코드는 다시 쓸 수 없으므로, `shield signout` 직후에 다시 작업하려면 인증 앱의 다음 코드(최대 30초 대기)를 사용합니다.
- **이전 접속 정보(`previous_access`)** 는 본인이 쓰지 않은 시각·주소에서 토큰이 사용되었는지 확인하는 용도입니다. 인증에 실패한 요청과 다른 토큰의 요청은 반영되지 않습니다. 서버 메모리에만 있으므로(관리자 ID 최대 4096개) 재시작하면 비워지고, 인스턴스마다 따로 유지됩니다. 영구 기록은 감사 추적([7장](#7-감사-추적-관리자-접속기록))입니다.
- `single_session` 과 세션 종료는 일회용 코드가 적용된 토큰에만 의미가 있습니다. 코드가 없는 토큰과 SSO 토큰에는 서버 세션이 없습니다.
- `SHIELD_ADMIN_TOKEN`(서비스 환경 변수의 토큰)에는 2단계 인증을 걸 수 없습니다. 운영 환경에서는 사용하지 마십시오.
- 비밀 값 파일은 서버에 평문(base32)으로 있습니다. 설정 파일·키 파일과 같은 수준으로 보호하고 백업 대상에 포함하십시오([operations.md 8장](operations.md#8-백업과-복구)).
- `shield totp code --secret-file <FILE>` 은 현재 코드를 출력합니다. 검수와 자동화용이며, 이 명령을 쓸 수 있는 사람(서버의 root)에게는 2단계 인증이 의미가 없다는 점을 감안하십시오.
- 자체 점검 `ADM-06` 은 미만료 토큰 전부에 일회용 코드가 적용되어 있으면 `PASS` 입니다. 관리 API 가 루프백이면 `MANUAL`(서버 로그인 단계의 2단계 인증 확인), 다른 호스트에서 접속 가능하면 `WARN` 입니다.

## 10. SSO (사내 인증 서버의 토큰)

사내 인증 서버(IdP: Keycloak, ADFS, Okta 등 OIDC 호환 제품)가 발급한 JWT 를 관리 API 의 토큰으로 받을 수 있습니다. 관리자는 인증 서버에 로그인하고(2단계 인증은 인증 서버가 수행), 발급받은 토큰을 `shield` 명령이나 API 호출에 사용합니다. Shield 는 서명, 발급자, 대상, 만료를 검증하고 토큰의 클레임에서 ID 와 역할을 읽습니다.

```yaml
admin:
  jwt:
    issuer: https://sso.corp.local/realms/corp
    audience: [llm-shield-admin]
    jwks_url: https://sso.corp.local/realms/corp/protocol/openid-connect/certs
    # public_keys: [/etc/shield/sso-pub.pem]      # 인증 서버에 접속할 수 없는 망에서는 공개키 파일 사용
    id_claim: preferred_username                 # 감사 추적에 sso:<값> 으로 기록 (기본 sub)
    role_claim: realm_access.roles               # 문자열 또는 문자열 배열. 점으로 객체 안을 가리킵니다 (기본 roles)
    roles:
      admin: [shield-admin]
      operator: [shield-ops]
      auditor: [shield-audit]
    require_amr: [mfa, otp]                      # 토큰의 amr 클레임에 이 중 하나가 없으면 거부
    max_age_s: 3600                              # 발급(iat) 후 이 시간이 지난 토큰은 exp 와 무관하게 거부 (60 ~ 86400초)
    revoked: [kim, "jti:3f9c"]                   # 만료 전 차단: id_claim 값(관리자) 또는 jti:<값>(토큰 1개)
```

```sh
SHIELD_ADMIN_TOKEN="$(cat <인증 서버에서 받은 토큰 파일>)" shield blocks
```

| 항목 | 동작 |
|---|---|
| 검증 | 비대칭 서명(RS256, ES256, EdDSA 등 `algorithms` 에 적은 것만), `iss`, `aud`, `exp`, `nbf`. `none` 과 HMAC 서명은 받지 않습니다. |
| 관리자 ID | `sso:<id_claim 값>`. 감사 추적과 SIEM 에 이 값이 남습니다. |
| 역할 | `role_claim` 의 값 중 `roles` 목록에 있는 것. 여러 개가 해당하면 가장 높은 역할. **해당하는 값이 없으면 거부**합니다. 대소문자를 구분합니다. |
| 2단계 인증 | `require_amr` 을 설정하면 인증 서버가 `amr` 클레임으로 2단계 인증을 수행했다고 알린 토큰만 받습니다. 9장의 일회용 코드는 SSO 토큰에 적용하지 않습니다. |
| 만료 | 토큰의 `exp` 까지. `whoami` 의 `expires_at` 에 표시됩니다. `max_age_s` 를 설정하면 발급 시각(`iat`)에서 그 시간이 지난 토큰은 `exp` 가 남아 있어도 거부하며, `iat` 가 없는 토큰도 거부합니다. |
| 만료 전 차단(`revoked`) | 목록에 있는 관리자(`id_claim` 값, 감사 추적의 `sso:` 뒤 이름)와 토큰(`jti:<값>`)은 인증 서버의 토큰이 유효해도 거부합니다. 정확히 일치하는 값만 해당합니다(대소문자 구분). 최대 10000개. |
| 거부 | 다른 인증 실패와 같은 401 이며 로그인 실패 잠금에 포함됩니다. 거부 사유는 서버 로그에만 남습니다. |
| `admin.tokens` 와의 관계 | 함께 쓸 수 있습니다. 설정된 토큰을 먼저 확인합니다. `admin.allowed_ips` 는 SSO 토큰에도 적용됩니다. |
| 설정 반영 | `admin.jwt.revoked` 와 `admin.jwt.max_age_s` 는 `shield reload` 로 즉시 반영됩니다. 그 밖의 `admin.jwt` 항목(키, 발급자, 클레임 매핑)은 재시작이 필요합니다. 키를 읽을 수 없으면 SSO 만 꺼지고(`admin_sso` 로 표시) `admin.tokens` 는 계속 동작합니다. |

알아 둘 점:

- Shield 는 로그인 화면이나 리다이렉트 흐름을 제공하지 않습니다. 토큰은 인증 서버의 도구(CLI, 포털)로 발급받습니다.
- **인증 서버에서 계정을 잠가도 이미 발급된 토큰은 `exp` 까지 유효합니다.** Shield 는 인증 서버에 토큰의 상태를 다시 묻지 않습니다. 퇴직·권한 회수·단말 분실 시에는 `admin.jwt.revoked` 에 그 관리자(또는 토큰의 `jti`)를 추가하고 `shield reload` 하십시오. 그 순간부터 거부됩니다(다른 인증 실패와 같은 401 이며 사유는 서버 로그에만 남습니다). 해당 토큰이 모두 만료된 뒤 목록에서 지워도 됩니다.
- 관리용 토큰의 수명은 짧게(예: 15분 ~ 1시간) 발급하도록 인증 서버를 설정하고, 인증 서버 설정을 바꿀 수 없으면 `max_age_s` 로 상한을 두십시오.
- `revoked` 는 인스턴스마다 설정 파일에 있습니다. 여러 인스턴스를 운영하면 모든 인스턴스의 설정을 바꾸고 각각 리로드해야 합니다.
- `jwks_url` 을 쓰면 Shield 서버에서 인증 서버로의 접속이 필요합니다. 키는 캐시하며(`jwks_refresh_s`), 갱신 실패가 `jwks_max_age_s`(기본 24시간)를 넘으면 SSO 인증을 거부합니다.
- 역할 매핑은 인증 서버의 그룹·역할 관리에 의존합니다. 그 그룹에 누가 들어 있는지가 곧 Shield 관리 권한이므로 정기 검토 대상에 포함하십시오.

## 11. 웹 콘솔

관리 API 를 브라우저 화면으로 사용하는 선택 기능입니다. 기본값은 꺼짐이며, 켜지 않으면 `/console/` 을 포함한 모든 브라우저 요청이 5장대로 거부됩니다.

콘솔은 Shield 실행 파일에 들어 있는 정적 페이지(HTML 1개, 스크립트 3개, 스타일 1개, 약 200 KB)이고 관리 리스너(`listen.admin`)가 `/console/` 경로로 제공합니다. 별도 서버, 별도 포트, 외부 CDN·글꼴·이미지가 없으므로 폐쇄망에서 그대로 동작합니다. 페이지는 기존 `/admin/*` API 를 관리자 토큰으로 호출할 뿐이며, 콘솔 전용 계정·세션·쿠키·로그인 API 는 없습니다. 따라서 1장의 모든 검사(IP 허용 목록, 실패 잠금, 토큰, 2단계 인증, 역할)와 감사 추적이 명령줄과 똑같이 적용됩니다.

### 11.1 켜기

```yaml
admin:
  console:
    enabled: true
    # language: ko        # 화면의 처음 언어(ko, en). 생략하면 messages.language. 화면에서 바꿀 수 있습니다.
    idle_minutes: 10      # 입력 없이 이 시간이 지나면 자동 로그아웃(1 ~ 720분, 0 은 사용 안 함)
    # notice: |           # 로그인 화면에 표시할 접속 안내문(일반 텍스트, 최대 2000자)
    #   이 시스템은 인가된 관리자만 사용할 수 있습니다. 모든 접속은 기록됩니다.
```

`admin.console` 은 재시작이 필요합니다. 접속 방법은 관리 API 의 수신 주소에 따라 둘 중 하나입니다.

| 관리 API 수신 주소 | 접속 방법 |
|---|---|
| 루프백(`127.0.0.1:9000`, 기본값) | 관리자 PC 에서 SSH 터널을 열고 브라우저로 `http://127.0.0.1:9000/console/` 에 접속합니다. |
| 다른 호스트에서 접속 가능한 주소 | **`admin.tls` 가 필요합니다**([4.3](#43-원격-접속을-허용해야-하는-경우)). `https://<관리 주소>:<포트>/console/` 로 접속합니다. |

```sh
ssh -N -L 9000:127.0.0.1:9000 <관리자 계정>@<Shield 서버>      # 관리자 PC 에서. 이후 브라우저로 http://127.0.0.1:9000/console/
```

- 루프백이 아닌 주소에서 TLS 없이 콘솔을 켜면 **콘솔만 제공하지 않습니다**(토큰과 일회용 코드가 평문으로 망을 지나가게 되기 때문입니다). 프록시와 관리 API 는 그대로 동작하고, `shield --check` 의 `error: admin_console will not be started ...` 와 `/admin/status` 의 `components` 에 표시됩니다.
- 콘솔 파일과 `/console/config.json`(화면 언어, 버전, 인스턴스 이름, 자동 로그아웃 시간, 접속 안내문 다섯 가지만 들어 있습니다)은 토큰 없이 받을 수 있습니다. 비밀 값이나 운영 데이터는 들어 있지 않으며, `admin.allowed_ips` 와 `Host` 검사는 이 경로에도 적용됩니다. **접속 안내문은 로그인 전에 누구에게나 보이므로** 내부 정보(서버 이름, 담당자 연락처 등)를 넣을지 정책에 따라 판단하십시오.
- 터널의 로컬 포트를 바꿔도 됩니다(`-L 19000:127.0.0.1:9000` → `http://127.0.0.1:19000/console/`).

### 11.2 로그인과 화면

로그인 화면에 관리자 토큰(또는 SSO 토큰)을 붙여 넣습니다. 2단계 인증을 설정한 토큰이면 일회용 코드 입력란이 이어서 나옵니다. 화면에는 그 토큰의 역할로 사용할 수 있는 메뉴만 보입니다(권한 검사는 서버가 하며, 화면의 표시는 편의 기능입니다).

| 메뉴 | 내용 | 필요한 역할 |
|---|---|---|
| 개요 | 상태(`/admin/status`), 시작하지 못한 구성 요소, 기간별 통계 | `auditor` 이상 |
| 보안 이벤트 | 조건 조회, 상세. 저장된 원문 열람은 확인 단계를 거치며 열람 자체가 감사 추적에 남습니다. | `auditor` 이상 (원문은 `admin`) |
| 접속기록 | 조건 조회(기간, IP, 키, 사용자, 모델, 결과) | `auditor` 이상 |
| 차단 | 차단 목록과 이력, 수동 차단, 해제(사유 필수) | 조회 `auditor`, 차단·해제 `operator` 이상 |
| 감사 추적 | 관리자 접속기록 조회, 해시 체인 검증 | `auditor` 이상 |
| 보고서 내보내기 | 보안 이벤트·접속기록·감사 추적을 기간별 CSV·JSON 파일로 저장([7.1](#71-보고서-내보내기-읽기)) | `auditor` 이상 |
| 토큰 관리 | 관리자 토큰·API 키 목록, 발급(비밀값은 한 번만 표시), 변경, 폐기. 실행 전에 설정 파일 변경 내용을 보여 줌([3.5](#35-관리-api콘솔로-관리-admin--변경)) | `admin` |
| 설정 편집 | `shield set`·`shield unset` 으로 바꿀 수 있는 설정을 하나씩 변경. 실행 전에 설정 파일 변경 내용을 보여 줌([11.6](#116-설정-편집-admin--변경)) | `admin` |
| 설정 리로드 | 리로드 실행과 결과 | `admin` |

- 토큰은 **그 탭의 메모리에만** 있습니다. 쿠키, 로컬 저장소, 세션 저장소에 쓰지 않으므로 페이지를 새로 고치거나 탭을 닫으면 로그아웃됩니다.
- **자동 로그아웃**: 키보드·마우스·터치 입력이 `idle_minutes`(기본 10분) 동안 없으면 콘솔이 스스로 로그아웃합니다. 1분 전에 남은 시간과 "로그인 유지" 버튼이 표시되며, 로그아웃 후 로그인 화면에 사유가 표시됩니다. 화면의 자동 새로고침은 입력으로 치지 않습니다. PC 가 절전에 들어갔거나 탭이 가려져 있던 동안 시간이 지났으면, 돌아오는 즉시 데이터를 다시 그리기 전에 로그아웃합니다.
- **로그아웃(버튼·자동)** 은 탭의 토큰과 화면의 데이터를 지우고, 서버에 2단계 인증 세션 종료(`POST /admin/session/end`)를 요청합니다. 따라서 로그아웃 후에는 같은 PC 에서도 다음 일회용 코드가 있어야 다시 들어올 수 있습니다. 서버에 연결할 수 없어도 화면의 로그아웃은 완료됩니다.
- **이전 접속 표시**: 로그인하면 화면 위쪽에 이 관리자 ID 의 이전 접속 시각과 접속 주소가 표시됩니다([9.2](#92-사용) 의 `previous_access`). 본인이 사용하지 않은 시각이나 주소이면 토큰 유출을 의심하고 토큰을 교체하십시오. 서버 재시작 후 첫 로그인에는 "마지막 재시작 이후 기록 없음"으로 표시됩니다.
- **접속 안내문**: `notice` 를 설정하면 로그인 화면의 입력란 위에 그대로(일반 텍스트, 줄바꿈 유지) 표시됩니다.
- 2단계 인증 등록과 `shield set` 이 다루지 않는 설정은 콘솔에서 바꿀 수 없습니다. 9장의 절차와 설정 파일을 그대로 사용합니다.
- 시각은 브라우저의 현지 시각으로 표시하며 마우스를 올리면 UTC 시각이 보입니다. 한국어와 영어를 화면에서 바꿀 수 있습니다.
- 콘솔에서 한 조회와 조치는 명령줄과 같은 형식으로 감사 추적에 남습니다(토큰 ID, 접속 IP, 경로, 결과). 콘솔에서 한 것인지 명령줄에서 한 것인지는 구분하지 않습니다.

### 11.3 브라우저 요청을 받는 조건

콘솔을 켜면 아래 세 가지 요청만 브라우저에서 받습니다. 판정에는 브라우저가 붙이고 페이지의 스크립트가 바꿀 수 없는 헤더(`Sec-Fetch-Site` 등)를 씁니다.

| 요청 | 조건 |
|---|---|
| 콘솔 페이지 열기(`/console/`) | 주소창 입력·즐겨찾기·새로 고침이거나 콘솔 자신의 이동. 다른 사이트의 링크로 여는 것과 프레임에 넣는 것은 거부 |
| 콘솔의 스크립트·스타일 | 같은 주소의 콘솔 페이지가 불러오는 경우 |
| 콘솔의 API 호출(`/admin/*`) | 같은 주소에서 온 요청(`Sec-Fetch-Site: same-origin`)이고, `X-Shield-Console: 1` 헤더가 있으며, `Origin` 이 있으면 요청의 `Host` 와 같을 것 |

- 다른 사이트의 페이지는 관리자의 브라우저로 이 요청을 만들 수 없습니다. 브라우저가 `Sec-Fetch-Site` 를 `cross-site` 로 붙이고, `X-Shield-Console` 헤더를 붙이려면 사전 요청(CORS preflight)이 필요한데 Shield 는 이를 거부하며 CORS 헤더를 보내지 않습니다.
- 인증은 쿠키가 아니라 요청마다 붙이는 토큰이므로, 다른 사이트가 요청을 보내게 만들어도 토큰이 따라가지 않습니다.
- 콘솔 응답에는 `Content-Security-Policy`(인라인 스크립트 금지, 다른 출처의 자원 금지, 프레임 금지, 폼 전송 금지, Trusted Types 강제: 문자열을 HTML 이나 스크립트로 바꾸는 동작을 브라우저가 차단), `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store` 가 붙습니다. Trusted Types 는 Chromium 계열(Chrome, Edge)에서 적용되며, 지원하지 않는 브라우저는 그 지시문만 무시합니다.
- `Sec-Fetch-*` 헤더를 보내지 않는 구형 브라우저(Chrome·Edge 76 미만, Firefox 90 미만, Safari 16.4 미만)에서는 콘솔을 쓸 수 없습니다. 브라우저는 이 헤더를 HTTPS 와 루프백 주소에만 보내므로, 11.1 의 두 접속 방법 외에는 동작하지 않습니다.

### 11.4 운영 시 유의 사항

콘솔은 관리자 PC 의 브라우저를 관리 경로에 넣습니다. 명령줄만 쓸 때에는 없던 위험이므로 아래를 감안해 사용 여부를 정하십시오. 콘솔이 필요하지 않으면 켜지 않는 것이 가장 안전합니다.

- **관리자 PC 의 브라우저가 신뢰 경계에 들어옵니다.** 악성 브라우저 확장 프로그램이나 감염된 PC 는 탭의 메모리에 있는 토큰을 읽을 수 있습니다. 관리 전용 브라우저 프로필(확장 프로그램 없음)이나 관리 전용 단말을 사용하십시오.
- **토큰을 브라우저의 비밀번호 저장 기능에 저장하지 마십시오.** 콘솔은 저장을 요청하지 않지만 브라우저나 비밀번호 관리자가 저장을 제안할 수 있습니다.
- **자동 로그아웃은 서버도 강제합니다.** 로그인할 때 페이지가 무작위 세션 ID(`X-Shield-Console-Session`, 토큰처럼 탭의 메모리에만 보관)를 만들고, 모든 요청에 마지막 입력 후 지난 초(`X-Shield-Console-Idle`)를 보냅니다. 다른 요청이 없으면 입력 후 30초 안에 `GET /admin/whoami` 로 알립니다. 서버는 콘솔 세션마다 시계를 두고, 입력 보고 없이 `idle_minutes` 가 지나면 그 세션의 요청을 401 `console_idle` 로 거부하고(감사 추적에 `denied console_idle`, 로그인 실패로 세지 않음) 그 주소의 2단계 인증 세션을 끝냅니다. 따라서 페이지의 타이머가 멈췄거나 스크립트가 변조되어도 2단계 인증이 있는 토큰은 다음 일회용 코드 없이는 다시 들어올 수 없습니다. 세션 ID 는 인증 수단이 아닙니다(인증은 토큰과 코드가 합니다). 새로 로그인하면 새 시계가 시작되고 끝난 세션은 계속 거부됩니다. 다만 서버는 실제 입력을 볼 수 없으므로 변조된 페이지가 거짓 입력을 보고하는 것은 막지 못합니다. 이 때문에 2단계 인증, `admin.mfa.session_minutes`, 토큰의 `expires_at` 이 최종 상한입니다. `X-Shield-Console` 헤더 없이 `curl`·명령줄로 쓰는 토큰에는 이 시계가 적용되지 않습니다. 시계는 메모리에만 있습니다(최대 1024개 세션). **2단계 인증이 없으면 자동 로그아웃은 권고 수준입니다.** 자동 로그아웃이 끝내는 것은 콘솔 세션과 2단계 인증 세션이므로, 2단계 인증이 없는 토큰(또는 `require_amr` 이 없는 SSO 토큰)은 토큰만으로 바로 다시 로그인할 수 있습니다. 자동 로그아웃을 강제력 있는 통제로 쓰려면 콘솔을 쓰는 관리자 모두에게 2단계 인증을 적용하십시오. `idle_minutes: 0`(사용 안 함)은 자체 점검 `ADM-07` 이 `FAIL` 로 판정합니다. 자리를 비울 때에는 단말의 화면 잠금도 사용하십시오.
- **탭을 닫거나 새로 고치면 서버 세션은 남습니다.** 로그아웃 버튼이나 자동 로그아웃과 달리 세션 종료 요청이 가지 않으므로, 2단계 인증 세션은 `session_minutes` 가 지날 때까지 유지됩니다. 작업을 마치면 탭을 닫기 전에 로그아웃 버튼을 누르십시오.
- 2단계 인증을 설정하지 않은 토큰은 콘솔에서도 토큰만으로 로그인됩니다. 콘솔을 원격(TLS)으로 열 때에는 모든 토큰에 2단계 인증을 적용하거나 SSO 의 `require_amr` 을 사용하고, `admin.allowed_ips` 로 접속 위치를 관리망으로 제한하십시오.
- 콘솔에서 보안 이벤트 원문을 열람하면 개인정보가 관리자 PC 의 화면에 표시됩니다. 화면 캡처·출력 통제는 단말 보안 정책으로 다루어야 합니다.

### 11.5 확인

```sh
shield --check --config /etc/shield/shield.yaml            # "admin_console" 오류가 없어야 합니다
sudo journalctl -u shield | grep 'admin web console'       # "admin web console enabled at /console/ on the admin listener"
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:9000/console/      # 200 이면 콘솔이 켜져 있습니다(꺼져 있으면 401). 페이지 파일에는 데이터가 없습니다.
```

브라우저로 접속해 로그인 화면에 접속 안내문과 자동 로그아웃 시간이 표시되는지 확인하고, 로그인한 뒤 콘솔의 "감사 추적" 화면이나 [7장](#7-감사-추적-관리자-접속기록)의 조회 명령으로 방금 한 조회가 토큰 ID 와 함께 남았는지 확인하십시오.

### 11.6 설정 편집 [admin · 변경]

`shield set`·`shield unset` 으로 바꿀 수 있는 설정은 관리 API 와 콘솔의 "설정 편집" 메뉴로도 바꿀 수 있습니다. `admin` 역할만 사용할 수 있으며, 한 번에 설정 하나씩 바꿉니다. 설정 파일 처리, 미리보기(`dry_run`), 동시 변경 방지(`base`), `admin.manage.enabled` 와 2단계 인증 조건, 리로드와 실패 시 되돌리기, 감사 기록은 토큰 관리([3.5](#35-관리-api콘솔로-관리-admin--변경))와 같습니다. 그 밖의 설정은 바꿀 수 없고, 설정 파일을 글 그대로 받거나 돌려주지도 않습니다.

```
GET  /admin/config     # {base, settings: {upstream, input, output, mode, allow, alerts: [{index, url, min_severity, format, signed}]}}
POST /admin/config     # {setting, value, min_severity, index, base, dry_run}
```

| `setting` | 같은 명령 | 값 |
|---|---|---|
| `upstream` | `shield set upstream <url>` | 주소. 업스트림 자격 증명(`upstream.api_key`, `upstream.api_key_file`, `upstream.headers` 의 `secret`)이 설정되어 있으면 스킴·호스트·포트가 같은 주소만 받습니다(다르면 409 `upstream_credentials`: 자격 증명이 새 주소로 전송되기 때문이며, 이 변경은 설정 파일에서 합니다). |
| `input` | `shield set input` | `block`, `alert`, `off` |
| `output` | `shield set output` | `block`, `mask`, `mask-full`, `alert`, `off` |
| `mode` | `shield set mode` | `enforce`, `shadow` |
| `allow_add` / `allow_remove` | `shield set allow` / `shield unset allow` | 대역. `all` 은 받지 않습니다(모든 주소가 접속할 수 있게 되므로). |
| `alert_add` | `shield set alert <url> [--min-severity]` | https 주소, `min_severity` 선택. 서명 비밀값은 받지 않습니다(설정 파일에 `secret: ${환경 변수}` 로). |
| `alert_remove` | `shield unset alert <url>` | `index`: `alerts` 목록의 위치 |

- 명령의 검사가 그대로 적용됩니다(알림 주소의 URL 정책, 허용 대역 목록을 비우는 삭제 거부 등). 명령이 출력하던 결과와 경고는 응답의 `notes` 로 돌려줍니다.
- 웹훅 주소는 경로 자체가 비밀일 수 있으므로 `scheme://host/...` 형태로만 보여 주며, 감사 기록에도 같은 형태로 남습니다(예: `setting alert added=https://hooks.example.com/... min_severity=high`).
- `mode: shadow` 와 검사 끄기(`off`)는 콘솔이 실행 전에 경고합니다.

## 12. 한계

- 2단계 인증은 TOTP 일회용 코드 한 가지입니다. FIDO2 보안 키, 인증서 기반 2단계 인증, 푸시 승인은 제공하지 않습니다(관리 API 의 mTLS 는 별도로 사용할 수 있습니다: [4.3](#43-원격-접속을-허용해야-하는-경우)).
- SSO 는 인증 서버가 발급한 JWT 를 받는 방식입니다. SAML, LDAP 직접 연동, 로그인 리다이렉트 화면은 제공하지 않습니다. 토큰의 만료 전 차단은 설정 파일의 목록(`admin.jwt.revoked`)으로 하며, 인증 서버의 폐기 목록이나 토큰 조회(introspection)와 연동하지 않습니다.
- 웹 콘솔은 조회, 차단·해제, 리로드, 보고서 내보내기, 토큰 관리, `shield set` 범위의 설정 편집을 제공합니다(변경은 `admin.manage.enabled` 와 2단계 인증이 있을 때만, `upstream.api_key` 가 있는 업스트림의 주소 이동은 설정 파일로만). 그 밖의 설정은 설정 파일로 바꾸며, 대시보드 사용자 정의는 없습니다. 자동 로그아웃은 서버도 강제하지만, 서버는 실제 입력을 볼 수 없어 변조된 페이지가 보고하는 거짓 입력은 구분하지 못합니다([11.4](#114-운영-시-유의-사항)).
- 2단계 인증 세션, 중복 접속 방지(`single_session`), 이전 접속 정보는 인스턴스마다 메모리에 따로 유지되며 `cluster` 로 공유되지 않습니다.
- 역할은 세 가지로 고정되어 있으며 경로별 사용자 정의 권한은 없습니다.
- 토큰 발급·회수는 설정 파일 편집과 리로드로 합니다(직접 편집하거나 관리 API·콘솔의 토큰 관리로). 설정 파일을 수정할 수 있는 OS 계정(root, `shield`)은 관리자 토큰을 만들 수 있으므로, 서버 계정 관리와 설정 파일 변경 감시가 함께 필요합니다.
- 비밀번호 복잡도·주기 변경 강제 기능은 없습니다. 유효기간(`expires_at`)과 무작위 생성으로 대신합니다.
