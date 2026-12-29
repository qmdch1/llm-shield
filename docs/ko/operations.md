# LLM Shield 운영 가이드

이 문서는 설치된 LLM Shield 를 운영하는 담당자를 위한 것입니다. 기동·정지와 설정 반영, 상태 확인, 차단 해제, 이벤트·접속기록 조회, 로그와 이력 DB, 백업·복구, 인증서·키·토큰 교체, 장애 시 동작, 정기 점검을 다룹니다. 설치는 [install.md](install.md), 용어는 [README.md](README.md#5-용어-정리) 를 참조하십시오.

## 1. 운영 전 준비

이 문서의 명령은 systemd 로 설치한 서버에서 root 로 실행하는 것을 기준으로 합니다. 설정 파일은 `/etc/shield/shield.yaml`, 데이터 디렉터리는 `/var/lib/shield` 입니다.

오프라인 설치기를 사용했다면 root 셸에서 먼저 실행합니다.

```sh
export PATH=$PATH:/usr/local/bin
```

`shield` 의 관리 명령(`blocks`, `why`, `unblock`, `block`, `events`, `requests`, `reload`)은 실행 중인 Shield 의 관리 API 에 접속합니다. 관리 토큰은 환경 변수 `SHIELD_ADMIN_TOKEN` 또는 설정 파일 옆의 `secrets/admin-token` 에서 읽습니다. 토큰을 명령행 인자로 넘기지 마십시오. `SHIELD_ADMIN_TOKEN` 은 만료가 없으므로 상시 사용하지 않는 것을 권장합니다.

`curl` 로 관리 API 를 호출할 때는 다음 함수를 bash 에서 정의해 두면 토큰이 프로세스 목록에 남지 않습니다.

```sh
AUTH_ADMIN()   { printf 'Authorization: Bearer %s\n' "$(cat /etc/shield/secrets/admin-token)"; }
AUTH_AUDITOR() { printf 'Authorization: Bearer %s\n' "$(cat /etc/shield/secrets/auditor-token)"; }
```

조회 작업에는 `auditor` 토큰을 사용하십시오. 관리 API 는 `127.0.0.1:9000` 에서만 응답합니다. 원격에서는 SSH 로 서버에 접속하여 사용합니다.

## 2. 기동, 정지, 재시작, 설정 반영

| 작업 | 명령 |
|---|---|
| 기동 | `systemctl start shield` |
| 정지 | `systemctl stop shield` |
| 재시작 | `systemctl restart shield` |
| 설정 리로드 | `systemctl reload shield` 또는 `shield reload` |
| 부팅 시 자동 기동 | `systemctl enable shield` |
| 상태 | `systemctl status shield --no-pager` |

정지 신호를 받으면 위험 점수·할당량 상태를 저장하고, 진행 중인 요청을 `listen.shutdown_grace_s`(기본 25초) 안에 마칩니다. 유닛의 `TimeoutStopSec` 은 45초입니다.

설정을 바꾸기 전에는 파일을 복사해 두고, 반영 전에 점검하십시오.

```sh
cp -p /etc/shield/shield.yaml /etc/shield/shield.yaml.bak       # 편집 전
chown shield:shield /etc/shield/shield.yaml                     # 편집 후: 일부 편집기는 소유자를 바꿉니다
chmod 600 /etc/shield/shield.yaml
runuser -u shield -- "$(command -v shield)" --check --config /etc/shield/shield.yaml
```

### 2.1 설정 리로드

```sh
shield reload
```

- 전부 적용되거나 전부 거부됩니다. 종료 코드 0 은 적용, 1 은 거부 또는 실패입니다. 거부되면 기존 설정으로 계속 동작합니다.
- 출력의 `Applied (n):` 은 반영된 키, `Restart required (n):` 은 재시작해야 반영되는 키, `Warning:` 은 검토 사항입니다. 변경이 없으면 `No setting changed` 를 출력합니다.
- 파일의 YAML 오류가 있으면 CLI 가 `error: nothing was sent: the running Shield keeps its configuration.` 을 출력합니다.
- `systemctl reload shield` 는 결과를 반환하지 않습니다. `journalctl -u shield` 로 확인하십시오.
- 진행 중인 요청은 이전 설정으로 마칩니다. 차단 목록, 위반 횟수, 속도 제한 카운터, 이력은 유지됩니다. 리로드만으로 누구도 차단되거나 해제되지 않습니다.
- 속도 제한을 바꾸면 한 번의 재충전 구간(1분~1시간) 동안 이전 값과 새 값이 함께 적용됩니다.

리로드로 반영되는 키는 다음과 같습니다.

| 영역 | 리로드 가능 |
|---|---|
| 인증 | `auth` |
| 이미 켜져 있는 TLS 의 인증서 | `tls.cert`, `tls.key`, `admin.tls.cert`, `admin.tls.key`(같은 경로의 파일 교체도 반영), `tls.hsts_max_age_s` |
| 모델 서버 | `upstream` 의 `timeout_s`, `connect_timeout_s`, `idle_timeout_s`, `max_stream_s`, `max_response_s`, `max_response_mb`, `max_buffered_response_mb`, `cache_isolation`, `cache_salt_secret`, `require_request_id_echo` |
| 요청 정책 | `inbound` 의 `action`, `max_body_kb`, `max_messages`, `max_input_tokens`, `max_embedding_input_tokens`, `max_embedding_batch_tokens`, `json_max_depth`, `unknown_fields`, `client_system_role`, `system_prompt`, `allowed_paths`, `ip_allow`, `ip_deny`, `server_owned_fields`, `server_owned_action`, `params`, `http.browser`, `ollama` |
| 요청 DLP, 안내 문구 | `inbound.dlp`, `messages` |
| 탐지 | `inbound.detectors`, `detector_timeout_ms`, `detector_timeout_per_mib_ms`, `detect_budget_bytes`, `detect_budget_scale`, `thresholds`, `inspect_concurrency`, `inspect_queue_wait_ms`, `inspect_cache_mb`(리로드하면 캐시를 비웁니다) |
| 제한 | `inbound.rate_limit`(`ipv6_prefix` 제외), `inbound.quota` 의 토큰 한도(`persist` 제외), `inbound.risk`(`max_principals`, `persist` 제외) |
| 자동 차단 | `auto_block` 의 `identity_priority`, `signed_user_header`, `instant_triggers`, `no_auto_block_stages`, `escalation`, `window`, `auth_failure_threshold`, `strike_threshold`, `shared_ip_policy`, `ip_strike_threshold`, `strike_dedup_window`, `no_strike_rules` |
| 응답 | `response_dlp`, `stream`, `tool_guard` |
| 알림 | `notify` 의 `targets`, `dedup_window_s`, `rate_per_minute`, `rate_burst`, `max_pending_per_target` |
| 관리 | `admin` 의 `tokens`(2단계 인증 비밀 값 파일은 리로드할 때마다 다시 읽습니다), `allowed_hosts`, `allowed_ips`, `mfa`(`session_minutes`, `single_session`), `jwt.revoked`, `jwt.max_age_s` |

위에 없는 키는 **재시작이 필요합니다.** 특히 `listen.*`, `upstream.url`, `upstream.flavor`, `upstream.api_key`, `mode`, `failure_policy`, `inbound.media`, `inbound.responses_api`, `egress`, `history`, `siem`, `cluster`, `admin.jwt`(`revoked`, `max_age_s` 제외), `admin.console`, `integrity_probe`, `guard`, TLS 켜기, `auto_block.mode`, `never_block_ip`, `never_block_keys`, `never_block_users`, `trusted_proxies`, `kernel_drop` 이 해당합니다. `${VAR}` 로 참조하는 환경 변수 값이 바뀐 경우에도 재시작하십시오.

## 3. 상태 확인

### 3.1 `shield status` [읽기]

```sh
shield status
```

설정 파일 경로, 수신 주소와 실행 여부, 모델 서버 접속 가능 여부, 입력·출력 정책, 알림 대상, 모드, 인증 방식을 한 화면에 보여 줍니다. `upstream ... NOT reachable` 이면 모델 서버를 확인하십시오.

### 3.2 `/healthz` (L4 / L7 상태 확인)

```sh
curl --cacert /etc/shield/tls/ca.pem https://<SHIELD_HOST>:8443/healthz
```

정상이면 HTTP 200 과 `ok` 를 반환합니다. 인증이 필요 없으며 모델 서버를 호출하지 않습니다. 로드 밸런서 상태 확인에는 이 경로를 사용합니다. Shield 가 살아 있는지만 확인하며 **모델 서버가 정상인지는 알 수 없습니다.** `<SHIELD_HOST>` 는 인증서 SAN 에 있는 접속 이름입니다.

서버 안에서는 `shield health --url https://127.0.0.1:8443` 도 사용할 수 있습니다(종료 코드 0 이면 정상). 종단 간 확인은 `shield doctor --self-test` 를 사용합니다.

### 3.3 관리 API `/admin/status` [읽기]

```sh
curl -sS -H @<(AUTH_AUDITOR) http://127.0.0.1:9000/admin/status
```

| 필드 | 의미 |
|---|---|
| `ok` | 이력 저장 계층에 이상이 있거나 `components` 가 비어 있지 않으면 `false` |
| `components[]` | 시작하지 못했거나 기능이 줄어든 채 동작 중인 구성 요소(`component`, `reason`). 예: 검사 모델 없음(`media_inspection`), SIEM 설정 오류(`siem`), 차단 상태 공유 시작 실패(`cluster`), 관리자 토큰의 2단계 인증 비밀 값 파일 문제(`admin_mfa`), SSO 키 문제(`admin_sso`), TLS 없는 원격 주소에서의 웹 콘솔(`admin_console`), 관리 API·Egress 리스너 시작 실패. 정상이면 빈 목록 |
| `history.mode` | `durable` 정상, `memory` 는 DB 를 열 수 없어 메모리에만 저장 중 |
| `history.degraded`, `history.disk_low`, `history.integrity` | 저장 계층 상태. `integrity` 가 `ok` 가 아니면 [7.1](#71-무결성-검증) 을 수행합니다. |
| `history.stats.dropped`, `write_failures`, `request_log_dropped` | 유실·실패 건수. 증가하면 조치합니다. |
| `notify` | webhook 전송 상태 |
| `siem[]` | 수집기별 `connected`, `queued`, `sent`, `dropped`, `failed`, `last_error` (`siem` 설정 시) |
| `inspect_cache` | 검사 결과 캐시의 `hits`, `misses`, `evictions`, `bytes`, `capacity_bytes` |
| `access_records.suppressed_refused_total` | 상한을 넘어 기록하지 않은 거부 요청의 수([5.2](#52-접속기록-shield-requests-읽기)) |
| `cluster` | 차단 상태 공유의 상태: 동료별 `connected`, `queued`, `dropped`, `failed`, `last_sync` 등(`cluster` 설정 시. [deployment-ha.md 3.1](deployment-ha.md#31-차단-상태-공유-cluster)), 사용량 공유의 상태: `share`, 동료별 `usage_backlog`, `usage_dropped`, `usage_last_error` 등([deployment-ha.md 3.2](deployment-ha.md#32-사용량-공유-clustershare)) |

`ok: false` 이면 `components` 와 `history` 를 확인하십시오. 예를 들어 검사 모델이 없으면 다음과 같이 표시됩니다.

```json
{"components":[{"component":"media_inspection","reason":"image: missing OCR models, ..."}], "ok": false, "...": "..."}
```

`components` 는 기동할 때 정해집니다. 원인을 해결한 뒤 재시작하면 사라집니다. `ok: true` 라도 모델 서버의 상태는 포함하지 않으므로 `shield status` 를 함께 확인하십시오.

### 3.4 Prometheus 메트릭

```sh
curl -sS -H @<(AUTH_AUDITOR) 'http://127.0.0.1:9000/admin/metrics?format=prometheus'
```

수집 설정 예(관리 API 가 루프백이므로 Prometheus 는 같은 서버에서 수집합니다):

```yaml
scrape_configs:
  - job_name: shield
    metrics_path: /admin/metrics
    params: { format: [prometheus] }
    authorization: { credentials_file: <TOKEN_FILE> }
    static_configs: [{ targets: ['127.0.0.1:9000'] }]
```

`<TOKEN_FILE>` 은 Prometheus 계정이 읽을 수 있는 감사자 토큰 파일의 경로입니다. 별도의 수집 전용 토큰을 `admin.tokens` 에 `role: auditor` 로 추가하는 것을 권장합니다.

| 메트릭 | 확인할 내용 |
|---|---|
| `shield_degraded` | 0 이어야 합니다. 1 이면 `/admin/status` 의 `components` 와 `history` 를 확인합니다. |
| `shield_history_mode{mode="memory"}` | 0 이어야 합니다. |
| `shield_history_dropped_total`, `shield_history_write_failures_total`, `shield_history_low_disk_dropped_total` | 증가하지 않아야 합니다. |
| `shield_active_blocks` | 현재 차단 수 |
| `shield_notify_deliveries{status="dead"}` | 전달 실패한 알림 |
| `shield_siem_target_connected`, `shield_siem_target_dropped_total`, `shield_siem_target_failed_total`, `shield_siem_target_restarts_total` | SIEM 전송 상태. `restarts` 는 전송 태스크가 오류로 다시 시작된 횟수입니다(0 이어야 정상) |
| `shield_cluster_peer_connected`, `shield_cluster_peer_queued`, `shield_cluster_peer_dropped_total`, `shield_cluster_peer_failed_total`, `shield_cluster_rejected_total` | 차단 상태 공유의 상태(`cluster` 설정 시. 기준은 [deployment-ha.md 3.1](deployment-ha.md#31-차단-상태-공유-cluster)) |
| `shield_config_last_reload_successful` | 마지막 리로드 성공 여부 |
| `shield_history_request_log_rows`, `shield_history_request_log_dropped_total` | 접속기록 건수, 대기열 초과로 버린 건수(증가하지 않아야 합니다) |
| `shield_access_records_suppressed_total` | 상한을 넘어 기록하지 않은 거부 요청의 수([5.2](#52-접속기록-shield-requests-읽기)). 급증하면 잘못 설정된 클라이언트나 공격을 의심합니다. |
| `shield_inspect_cache_hits_total`, `shield_inspect_cache_misses_total`, `shield_inspect_cache_evictions_total`, `shield_inspect_cache_bytes`, `shield_inspect_cache_capacity_bytes` | 검사 결과 캐시([deployment-ha.md 8장](deployment-ha.md#8-성능-관련-설정)) |
| `shield_inspect_slots`, `shield_inspect_slots_in_use`, `shield_inspect_waiting`, `shield_inspect_busy_total`, `shield_inspect_waits_total`, `shield_inspect_wait_seconds_total` | 검사 슬롯([deployment-ha.md 8장](deployment-ha.md#8-성능-관련-설정)). `waiting` 은 검사 순서를 기다리는 요청 수, `busy_total` 은 기다리다 503 `inspection_busy` 로 거부된 요청 수입니다. `busy_total` 이 계속 증가하면 처리 용량이 부족한 것입니다. |

## 4. 차단된 사용자 대응

### 4.1 원인 확인

사용자에게 다음을 요청합니다: 발생 시각, 사용한 업무 시스템, 응답 헤더의 `x-request-id`.

```sh
shield blocks                                   # 현재 자동·수동 차단 목록
shield why <CLIENT_IP>                          # 해당 대상의 차단 상태, 이력, 최근 이벤트
shield why --request-id <REQUEST_ID>            # 요청 한 건의 이벤트
shield events --since 1h --ip <CLIENT_IP>
```

`<CLIENT_IP>` 는 대상 IP(또는 `key:<ID>`, `user:<ID>`), `<REQUEST_ID>` 는 `x-request-id` 값입니다.

차단 대상 표기:

| 대상 | 의미 |
|---|---|
| `ip:<주소>` | IP 에 대한 차단. `scope` 가 `unauthenticated` 이면 인증하지 않은 요청만 막습니다. |
| `key:<ID>` (scope `key from <주소>`) | 해당 주소에서 해당 API 키를 사용하는 요청만 차단 |
| `key:<ID>` (scope `all`) | 해당 키의 모든 요청 차단 |
| `user:<ID>` | 서명된 사용자 ID 차단 |

차단 사유에 따라 `shield events` 의 `RULE` 값이 달라집니다. 예: `en.ignore_previous`, `ko.ignore_previous`(지시 무시 시도), `auth_failure`(인증 실패), `key_ip_not_allowed`(유효한 키가 허용 대역 밖에서 사용됨. [9.2](#92-클라이언트-api-키)), `rate_limit_key`(속도 제한, 위반 횟수에 포함하지 않음).

사용자가 받은 오류 코드가 `sensitive_data_blocked` 이면 요청에 개인정보·인증정보·제한 키워드가 있어 그 요청만 거부된 것입니다(`RULE` 이 `dlp.` 로 시작). 사용자는 차단된 상태가 아니며 해제할 것이 없습니다. 메시지에 표시된 종류의 정보를 빼고 다시 보내도록 안내하십시오([data-protection.md 2장](data-protection.md#2-요청-dlp-inbounddlp)).

### 4.2 해제

```sh
shield unblock <CLIENT_IP> --note "<사유와 접수번호>"
```

- 해당 대상의 활성 차단을 모두 해제하고 위반 횟수, 단계, 위험 점수를 초기화합니다. IP 를 지정하면 그 IP 의 비인증 차단과 "해당 IP 에서의 키" 차단도 함께 해제합니다.
- `--note` 는 필수이며 차단 이력(위·변조 검증 대상)에 해제 사유로 남습니다. 해제에는 `operator` 이상 권한이 필요합니다.
- 해제 후에도 같은 요청을 다시 보내면 그 요청은 다시 차단됩니다.

### 4.3 오탐(정상 요청이 차단된 경우) 처리 절차

1. `shield why --request-id <REQUEST_ID>` 로 규칙(`RULE`)과 근거를 확인합니다.
2. 사용자의 업무 목적과 요청 내용을 확인합니다. 보안 담당자가 판단합니다.
3. 대상이 자동 차단 상태이면 `shield unblock` 으로 해제합니다.
4. 같은 규칙의 오탐이 반복되면 `auto_block.no_strike_rules` 에 규칙 ID 를 추가하고 `shield reload` 합니다. 이 설정은 **자동 차단에 합산하지 않게 할 뿐이며, 해당 요청 자체는 계속 403** 입니다.
5. 특정 규칙 하나만 끄는 설정은 `config/shield.example.yaml` 에 없습니다. 요청 자체를 통과시켜야 하면 공급자에게 규칙 ID, 요청 ID, 재현 내용(개인정보 제거)을 전달하십시오. `inbound.action: alert` 는 모든 공격을 통과시키므로 보안 승인 없이 사용하지 마십시오.

### 4.4 수동 차단

```sh
shield block <CLIENT_IP> --for 24h --reason "<사유>"
shield block key:<KEY_ID> --reason "<사유>"          # 기간을 지정하지 않으면 해제할 때까지 유지
```

`<KEY_ID>` 는 `auth.keys[].id` 입니다.

### 4.5 자동 차단 동작 요약

- 공격 증거만 위반 횟수(strike)로 셉니다. 같은 규칙·단계의 반복은 `strike_dedup_window`(60초) 안에서 1회로 셉니다.
- 키·사용자는 `strike_threshold`(3), IP 만 식별되는 대상은 `ip_strike_threshold`(10)에서 처음 차단합니다.
- 차단 시간은 10분, 1시간, 24시간 순으로 늘어납니다. 자동 차단은 무기한이 되지 않습니다.
- 인증 실패는 `auth_failure_threshold`(10회) 에서 IP 를 차단합니다. 업무 시스템에 잘못된 키가 설정되면 이 차단이 발생합니다. 유효한 키를 가진 요청은 통과합니다.
- 모의해킹 등 승인된 시험은 사전에 `auto_block.never_block_ip`, `never_block_keys`, `never_block_users` 에 등록하고 시험 후 삭제합니다. 이 세 항목은 **재시작해야 반영**됩니다.

### 4.6 긴급 정지(킬 스위치)와 재개

AI 에이전트가 오동작하거나 사고가 의심되면 Shield 프로세스를 내리지 않고 서비스 전체나 한 클라이언트의 요청을 즉시 멈춥니다. 정지 상태는 재시작한 뒤에도 유지되고 클러스터의 다른 인스턴스에도 전달됩니다.

#### 4.6.1 대상과 범위 정하기

| 대상 | 의미 |
|---|---|
| `global` | 서비스 전체 |
| `key:<KEY_ID>` | API 키 하나(`auth.keys[].id`). SSO 조직은 조직에 연결된 정책 키를 지정합니다 |
| `user:<USER_ID>` | 서명된 사용자 한 명 |
| `ip:<주소>` 또는 주소 | 클라이언트 주소 하나(IPv6 는 차단과 같은 접두사 단위). 신뢰 프록시(`auto_block.trusted_proxies`)를 거친 요청은 프록시가 전달한 클라이언트 주소(`X-Forwarded-For`)로 판단하므로, 게이트웨이·프록시 자신의 주소를 정지해도 그 게이트웨이가 전달하는 요청은 멈추지 않습니다. 게이트웨이 뒤의 모든 요청을 멈추려면 `global` 이나 해당 키를 정지합니다 |

| 범위(`--scope`) | 거부되는 요청 |
|---|---|
| `all`(기본) | 모든 API 요청 |
| `agents` | 에이전트 요청만 거부합니다. 도구를 선언했거나, 도구 호출·도구 결과가 들어 있거나, Responses 기본 제공 도구를 쓰는 요청, 알려진 텍스트 도구 호출 형식으로 쓴 요청, `halt.agent_principals` 에 지정한 클라이언트의 모든 요청과 egress 연결이 해당합니다. 도구를 쓰지 않는 일반 대화는 계속됩니다 |

원인이 에이전트(도구 사용)로 좁혀지면 `agents` 를 쓰고, 데이터 유출이 의심되거나 원인을 모르면 `all` 을 씁니다.

**에이전트 요청 판별.** 도구를 API 의 도구 필드가 아니라 대화 텍스트에 적는 에이전트(Cline, Roo Code, Aider, Hermes·Qwen·Llama·Mistral 형식의 `<tool_call>`, `<function=...>`, `[TOOL_CALLS]`, ReAct 의 `Action:`/`Action Input:` 줄 등)도 에이전트 요청으로 봅니다. 형식을 설명하는 일반 질문(예: "`<tool_call>` 태그는 어떻게 파싱하나요?")은 해당하지 않습니다. 이 밖의 방식(목록에 없는 텍스트 형식, JSON 출력이나 `response_format` 으로 다음 동작을 고르는 방식 등)은 일반 대화로 봅니다. 그런 에이전트를 쓰는 클라이언트는 `halt.agent_principals` 에 등록하면(`key:<KEY_ID>`, `user:<USER_ID>`, `ip:<주소 또는 CIDR>`, 재시작 후 적용) `agents` 정지에서 모든 요청이 멈춥니다. 긴급 상황에서는 범위를 지정하지 않는 것(기본값 `all`)을 권장합니다.

#### 4.6.2 정지 [operator 이상 · 변경]

```sh
shield halt global --note "<사고번호와 사유>"                       # 서비스 전체, 해제할 때까지
shield halt global --scope agents --note "<사고번호와 사유>"        # 에이전트 요청만
shield halt key:<KEY_ID> --for 2h --note "<사유>"                   # 키 하나, 2시간
shield halt user:<USER_ID> --scope agents --until 2026-12-31T18:00:00+09:00 --note "<사유>"
```

- `--note` 는 필수이며(500자까지) 정지 기록과 `system.halted` 이벤트의 사유로 남습니다. 이벤트는 위·변조 검증 대상이며, 관리자 감사 로그에는 누가 언제 어떤 대상에 실행했는지가 남습니다. 기간(`--for`, `--until`)을 지정하지 않으면 해제할 때까지 유지됩니다.
- `key:`, `user:` 대상의 ID 는 128자까지이며 제어 문자를 쓸 수 없습니다(Shield 가 클라이언트를 부르는 ID 와 같은 한도).
- 대상별 정지는 10,000개까지 유지됩니다. 가득 찬 상태에서 운영자가 새 정지를 걸면 가장 먼저 걸린 자동 정지(4.6.7)를 해제하고 자리를 만듭니다(`system.resumed`, 해제자 `shield`). 자동 정지는 가득 차면 걸리지 않으며 로그와 `shield_halt_not_kept_total{reason="full"}` 에 남습니다. 운영자 정지만으로 가득 차면 새 정지는 거부되므로 필요 없는 정지를 해제하십시오.
- 정지는 즉시 적용됩니다.
  - 새 요청은 403 `service_halted`(범위 `all`) 또는 403 `agents_halted`(범위 `agents`)를 받습니다.
  - 검사를 기다리던 요청은 거부됩니다.
  - 진행 중인 응답은 1초 안에 끝납니다. 스트림은 오류 이벤트를 보낸 뒤 종료되고, 일반 응답은 정지 오류로 바뀝니다. 모델 서버와의 연결도 끊어 생성을 멈춥니다.
  - egress 프록시는 해당 대상(전체 정지이면 모든 대상)의 새 연결을 거부하고 열려 있는 터널을 닫습니다. 대상별 정지(`key:`, `user:`, `ip:`)는 요청의 egress 토큰을 낸 연결(`egress.binding: token`)에서 확실히 적용됩니다. `binding: any_active` 나 `require_request_context: false` 에서 토큰 없이 들어온 연결은 어느 클라이언트의 것인지 알 수 없으므로, 대상별 정지 중에 그런 연결을 모두 막으려면 `halt.egress_without_token: refuse`(재시작 후 적용)를 설정합니다. 이때 기본(`halt.egress_without_token_halts: any`)으로는 자동 정지(4.6.7)를 포함한 모든 대상별 정지가 적용되므로, 서킷 브레이커가 한 클라이언트를 정지한 동안에도 모든 클라이언트의 토큰 없는 egress 연결이 거부됩니다. 운영자가 건 정지(이 인스턴스나 다른 인스턴스)에만 적용하려면 `halt.egress_without_token_halts: operator`(재시작 후 적용)를 설정합니다. 해당 구성에서는 `shield doctor` 의 `halt.egress` 항목과 관리 API 정지 응답의 `warnings` 가 이를 알려 줍니다.
- 사용자에게 보이는 문구는 `messages.halted`, `messages.agents_halted` 로 바꿀 수 있습니다. `messages.language: ko` 이면 한국어 기본 문구를 씁니다.
- 웹 콘솔을 쓰는 경우 차단 화면의 "긴급 정지"에서 같은 작업을 할 수 있으며, 실행 전에 확인 단계를 거칩니다.
- 클라이언트는 403 응답을 자동으로 재시도하지 않습니다. 사용자에게 정지 사실과 예상 해제 시각을 따로 공지하십시오.
- 감사 DB 장애 중에도 정지는 실행됩니다. 단, 그 대상에 이미 걸린 정지보다 범위가 좁거나 일찍 끝나는 정지는 503 으로 거부되고, 실행된 정지의 응답에는 `"audit_logged": false` 가 붙으며 관리자 감사 기록은 SIEM 으로 전달됩니다. 해제는 감사 기록을 남길 수 있을 때만 됩니다.
- 운영자의 정지·해제는 이력 DB 에 정지 기록 사본(4.6.6)이 저장된 뒤에 완료로 응답합니다(최대 5초). 이력 DB 에 쓸 수 없거나 그 안에 저장되지 않으면 정지·해제는 적용된 상태로 응답하되 `persistence` 가 `copy_pending`(정지 기록 파일에는 저장됨, 사본은 쓸 수 있게 되면 저장) 이고 `shield halt` 출력에 안내가 붙습니다. 그동안은 파일을 이전 세대로 되돌려도 다음 시작 때 알아채지 못하므로 이력 DB 를 복구하십시오(`halt_record.copy_lagging`). 정지 기록을 PostgreSQL 이력 DB 에만 두는 경우(4.6.6)에는 `failed` 로 응답합니다(재시작 전에 저장되지 않으면 사라집니다). 자동 정지와 기간 만료는 기다리지 않으며, 정상 종료할 때 최신 사본을 저장합니다(최대 2초).
- 정지 변경(운영자의 정지·해제, 자동 정지, 기간 만료)마다 관리자 감사 로그에 엔드포인트가 `[halt] engaged <대상>`, `[halt] released <대상>`, `[halt] expired <대상>` 인 기록이 따로 남습니다(실행자, 범위, 사유, 정지를 건 사람·인스턴스, 정지 기록 세대). 감사 DB 에 쓸 수 없는 동안에는 이 기록을 메모리와 정지 기록 파일에 보관했다가(최대 1,000건) 쓸 수 있게 되면 원래 시각과 실행자로 기록합니다. 보관을 시작하면 High, 보관한 기록을 모두 쓰면 Medium, 1,000건을 넘어 버린 기록이 있으면 Critical `system.degraded` 이벤트가 남습니다(감사 DB 가 쓰이지 않는 동안에는 SIEM·알림으로 전달됩니다). 그사이 재시작해도 정지 기록 파일에 남은 기록은 다음 시작 뒤 한 번만 기록됩니다.

#### 4.6.3 확인 [읽기]

```sh
shield halt                 # 정지 목록(또는 shield halt status, --json)
shield doctor               # halt 항목: 정지 상태, 정지 기록 파일 이상 여부
                            # halt.record 항목: 파일과 이력 DB 사본 비교, 감사 로그를 기다리는 기록
shield events --since 1h --type system.halted
```

- 관리 API `GET /admin/status` 의 `halt` 항목에서 확인합니다. `halt_record` 항목에는 정지 기록을 두는 곳(`store`: `file`, `database`, `memory`), 정지 기록 비교 여부(`rollback_check`, 하지 않으면 그 이유 `rollback_check_off`), 이번 시작 때 발견한 문제(`startup_problem`), 이번 시작이 이력 DB 를 새로 만들었는지(`history_created`)와 그때 데이터 디렉터리에 남아 있던 이전 실행의 파일(`earlier_use`), 현재 정지 기록 세대(`record_generation`), 이력 DB 에 마지막으로 쓴 사본의 세대(`copy_generation`)와 사본이 뒤처졌는지(`copy_lagging`), 마지막 체크포인트 행의 세대(`checkpoint_generation`), 감사 로그를 기다리는 정지 변경 기록 수(`audit.queued`, `audit.written_late`, `audit.dropped`)가 있습니다.
- Prometheus 지표는 `shield_halt_global{scope}`, `shield_halt_principals{scope}`, `shield_halt_failsafe`, `shield_halt_refused_total{halt}`, `shield_halt_not_kept_total{reason}`(정지 목록이 가득 차 유지하지 못한 정지 `full`, 다른 인스턴스에서 받았지만 한도를 넘어 받지 않은 정지·해제 `invalid`), `shield_halt_evicted_total`(운영자 정지에 자리를 내준 자동 정지), `shield_halt_record_write_failures_total`(정지 기록 파일 쓰기 실패. 정지는 적용되지만 쓰기에 성공할 때까지 재시작하면 사라집니다), 클러스터에서는 `shield_cluster_halts_received_total{peer}`, `shield_cluster_halt_failed_total{peer}` 입니다. `unreadable` 은 다른 인스턴스가 보낸 정지 중 읽을 수 없거나 이 서버 시계보다 너무 앞선 것입니다.
- 롤링 업그레이드 중 정지 교환을 지원하지 않는 이전 버전 인스턴스는 404 로 답하므로 그 인스턴스와는 정지가 주고받아지지 않습니다(`shield_cluster_halt_failed_total` 증가, 로그 경고). 모든 인스턴스를 업그레이드한 뒤 정지가 전달되는지 확인하십시오.
- 정지와 해제는 `system.halted`, `system.resumed` 이벤트로 이력·SIEM·알림에 전달됩니다. 서비스 전체 정지는 Critical 입니다. 이 이벤트의 사유는 변경 뒤의 정지 기록 세대로 시작합니다(`[halt_record generation=<N> change=<engaged|released|expired>] ...`).
- 정지 기록을 저장하는 인스턴스는 시작할 때마다 정지 기록 상태를 이벤트로 남깁니다. 문제가 있으면 그 문제의 이벤트(4.6.5, 4.6.6)이고, 문제가 없으면 Info 이벤트(정지 중이면 `system.halted`, 아니면 `system.resumed`, 사유 `kill switch at start: ...`) 하나입니다. Info 이벤트는 SIEM 과 프로세스 로그에만 전달되며 이력 DB(`shield events`)와 알림에는 남지 않습니다. 어느 쪽이든 사유는 `[halt_record_start generation=<N> record=<empty|restored|recovered|failsafe> store=<file|database> anchor=<compared|not_compared> history=<existing|created|unavailable> halts=<수> failsafe=<true|false>]` 로 시작합니다.
- 클러스터에서는 정지·해제를 실행한 인스턴스가 이벤트를 남깁니다. 다른 인스턴스에서 전달받은 해제와 전체 정지의 변경은 전달받은 인스턴스도 이벤트로 남기며, 사유에 `taken from cluster peer <인스턴스>` 와 정지를 건 사람·인스턴스가 표시됩니다. 기간이 끝난 정지는 정지를 건 인스턴스가, 전체 정지는 모든 인스턴스가 `system.resumed` 로 남깁니다.
- 해제 기록은 30일(최대 20,000건) 동안 보관됩니다. 그보다 오래 꺼져 있던 인스턴스가 다시 연결되면 그사이 해제된 정지를 다시 퍼뜨릴 수 있습니다. 이때 30일보다 오래전에 걸린 정지를 받은 인스턴스는 사유에 `engaged more than 30 days ago` 가 붙은 `system.halted` 이벤트를 남기므로, 해제된 정지였다면 다시 해제합니다. 30일 넘게 꺼져 있던 인스턴스는 정지 기록 파일(`halt-state.json`)을 옮겨 둔 뒤 시작하면 다른 인스턴스의 현재 정지만 받습니다.
- 인스턴스 사이의 정지·해제는 변경한 인스턴스의 시계로 순서를 정합니다(나중 시각이 이깁니다). 서로 다른 인스턴스에서 같은 대상을 두 시계의 차이(클러스터가 허용하는 최대 30초)보다 짧은 간격으로 바꾸고 그 변경이 서로 전달되기 전이었다면(예: 네트워크 단절 중), 먼저 한 변경이 남을 수 있습니다. 모든 인스턴스의 시계를 NTP 로 맞추고, 같은 대상을 여러 인스턴스에서 잇달아 바꾼 뒤에는 각 인스턴스에서 `shield halt` 로 결과를 확인하십시오.

#### 4.6.4 재개 [operator 이상 · 변경]

```sh
shield resume global --note "<사고번호> 종료"
shield resume key:<KEY_ID> --note "<확인 결과>"
```

- 지정한 대상의 정지만 해제합니다. 차단, 위반 횟수(strike), 위험 점수는 바뀌지 않습니다. 차단도 풀어야 하면 `shield unblock` 을 따로 실행합니다.
- `--for`, `--until` 로 건 정지는 그 시각에 자동으로 풀리고 `system.resumed` 이벤트가 남습니다.

#### 4.6.5 정지 기록 파일이 손상된 경우

- 정지 상태는 이력 DB 와 같은 디렉터리의 `halt-state.json` 에 위변조 검증 정보와 함께 저장됩니다. PostgreSQL 이력 DB(`history.url: postgres://...`)에는 상태 파일 디렉터리가 없으므로 정지 기록을 파일 없이 이력 DB 의 `meta` 테이블(`halt_record`)에만 저장하고, `history.raw_encryption_key_file` 에서 만든 키로 검증합니다(4.6.6). 이 경우 아래의 "파일" 은 이력 DB 의 정지 기록을 뜻하며, 시작할 때 이력 DB 를 읽지 못해도 정지 기록을 읽지 못한 것이므로 fail-safe 로 시작합니다. 검증하지 못한 기록은 `meta` 의 `halt_record_rejected` 에 보관됩니다. PostgreSQL 이력 DB 의 설정은 [7.3](#73-postgresql-이력-db) 을 참조하십시오.
- 시작할 때 이 파일을 읽거나 검증할 수 없으면 Shield 는 **서비스 전체가 정지된 상태로 시작**하고(fail closed) Critical 이벤트를 남깁니다. 이때 `shield doctor` 의 halt 항목은 FAIL 이고 `shield_halt_failsafe` 는 1 입니다.
- 읽지 못한 파일은 `halt-state.json.rejected.<시각>` 으로 보관됩니다. 변조나 디스크 이상인지 확인한 뒤 `shield resume global --note "<확인 결과>"` 로 해제합니다.
- 이 명령은 이 인스턴스의 fail-safe 정지만 해제합니다. 운영자가 건 전체 정지(이 인스턴스나 다른 인스턴스에서 건 것)가 함께 걸려 있으면 유지되며 `shield halt` 목록에 남습니다(관리 API 응답의 `still_halted`, `warnings`). 그 정지도 풀려면 같은 명령을 한 번 더 실행합니다.
- 이력 DB 에 정지 기록 사본(아래)이 있으면 손상 전에 걸려 있던 정지도 사본에서 복구되어 fail-safe 정지와 함께 걸립니다. 사본이 없으면 손상 전의 대상별 정지는 복구되지 않으므로 필요하면 다시 겁니다.
- 시스템 시계가 이 파일을 마지막으로 저장한 시각보다 300초 넘게 뒤로 돌아간 상태로 시작하면 파일이 미래에 저장된 것으로 보여 검증에 실패하고 fail-safe 로 시작합니다. 시계를 맞추고 보관된 파일을 확인한 뒤 위와 같이 해제합니다.
- 원문 암호화 키(`history.raw_encryption_key_file`)를 바꾼 경우에도 같은 일이 생깁니다. 처음 추가하는 경우는 이전 키로 읽고 다시 저장하므로 해당하지 않습니다. 자세한 내용은 [data-protection.md 6.2](data-protection.md#62-키와-파일-권한) 를 참조하십시오.

#### 4.6.6 정지 기록 파일이 없거나 오래된 경우

- 정지 기록에는 변경할 때마다 커지는 세대 번호가 있습니다. Shield 는 변경할 때마다 최신 정지 기록의 사본(파일과 같은 위변조 검증 정보 포함)을 이력 DB 의 `meta` 테이블(`halt_record`)에, 변경 내역과 그 세대를 관리자 감사 로그(해시 체인, 4.6.2)에 남깁니다.
- 시작할 때 파일이 없거나 이력 DB 의 사본보다 오래된 세대이면, 사본의 정지(운영자 정지, 남은 기간이 있는 자동 정지, 해제 기록)를 복구하고 파일을 다시 쓴 뒤 Critical `system.halted` 이벤트를 남깁니다. 파일 쓰기에 실패했던 경우(`shield_halt_record_write_failures_total`)가 아니라면 파일이 지워졌거나 이전 사본으로 바뀐 것이므로 데이터 디렉터리와 접근 기록을 점검합니다. `GET /admin/status` 의 `halt_record.startup_problem` 에도 표시됩니다.
- 사본도 검증할 수 없거나 감사 로그에 남은 세대가 파일과 사본보다 새로워 현재 정지를 확정할 수 없으면, 가장 새로운 기록의 정지에 더해 fail-safe 정지로 시작합니다. 확인한 뒤 4.6.5 와 같이 `shield resume global --note "<확인 결과>"` 로 해제합니다.
- 사본에는 시작할 때와 실행 중 6시간마다 체크포인트 행이 관리자 감사 로그에 따라 붙습니다(엔드포인트 `[halt] record`, 실행자 `shield`, 사본의 세대와 SHA-256 `record_sha256`). 정지 변경 행이 보관 기간(`history.retention.events_days`)이 지나 지워져도 가장 최근 행이 최신 세대를 알려 주므로, 이력 DB 의 사본과 파일을 함께 이전 세대로 되돌리면 시작할 때 감사 로그보다 오래된 기록으로 보고 fail-safe 로 시작합니다. 체크포인트가 가리키는 세대의 사본이 다른 내용으로 바뀌어 있으면 그 사본은 믿지 않습니다(파일이 있으면 파일을 쓰고 사본을 다시 저장, PostgreSQL 이력 DB 이면 fail-safe). Shield 가 보관 기간보다 오래 꺼져 있었다면 남은 행이 없을 수 있습니다.
- `shield doctor` 의 `halt.record` 항목은 Shield 가 실행 중이 아니어도 파일과 사본을 비교하고(이력 DB 를 읽기 전용으로 엽니다) 다음 시작 때 복구하거나 fail-safe 로 시작할 상황이면 FAIL 로 알려 줍니다. 이력 DB 파일이 없는데 데이터 디렉터리에 이전 실행의 파일이 있으면(아래) 그것도 FAIL 로 알려 줍니다.
- **이력 DB 를 새로 만든 경우.** 시작할 때 이력 DB 파일이 없었는데 같은 디렉터리에 이전 실행이 남긴 파일(이력 DB 의 `-wal`·`-shm`·`.chain.key`·`.chain.key.checkpoint`, `halt-state.json`, `responses-state.key`, `responses-state.json`, `quota-state.json`, `risk-state.json`, `integrity-baseline.json`)이 있으면, 이력 DB 가 지워졌거나 데이터 디렉터리가 이력 DB 없이 되돌려진 것으로 보고 Critical `system.degraded` 이벤트를 남깁니다(`halt_record.startup_problem`, `history_created`, `earlier_use`). 정지 기록 파일까지 함께 지워졌다면 그 전에 걸려 있던 정지는 알 수 없으므로 데이터 디렉터리와 백업, SIEM 의 정지 이벤트를 확인하고 필요하면 다시 겁니다. 이력 DB 를 일부러 새로 만들었거나 `history.url` 의 경로를 바꾼 경우에도 한 번 남습니다. 처음 시작(파일 없음)과 이력 DB 가 있는 상태의 업그레이드에는 남지 않습니다.
- **이력 DB 를 열지 못한 경우.** 시작할 때 이력 DB 를 열지 못해 메모리로 운영하거나 사본을 읽지 못하면 그 실행에서는 비교하지 않고 사본도 저장하지 않습니다. 이때 시작 로그 경고, `halt_record.rollback_check: false` 와 함께 High `system.degraded` 이벤트가 남습니다. 이력 DB 를 복구한 뒤 재시작하십시오. 이력 DB 를 메모리에 두는 경우(정지 자체가 재시작 때 사라집니다)에는 비교할 것이 없으므로 이벤트가 없습니다. 처음 시작이나 이력 DB 가 있는 상태에서 처음 정지하기 전에는 아무 경보도 남지 않습니다.
- **PostgreSQL 이력 DB.** 정지 기록을 이력 DB 에만 두므로 Shield 호스트의 데이터 디렉터리를 지우거나 되돌려도 정지는 사라지지 않습니다. 보통 PostgreSQL 서버는 Shield 와 다른 호스트이므로 이력 DB 가 호스트 밖의 기준점이 됩니다. 반대로 PostgreSQL 데이터베이스를 백업에서 되돌리면 정지 기록도 함께 되돌아가므로 아래 SIEM 규칙으로 감시합니다.
- 데이터 디렉터리 전체를 백업에서 복구한 경우처럼 파일과 이력 DB 가 함께 이전 시점으로 돌아간 경우는 이 인스턴스만으로는 구별되지 않습니다. 이 경우는 SIEM 에서 잡습니다(아래). 복구 뒤에는 `shield halt` 로 확인하고, 데이터 디렉터리의 쓰기 권한을 서비스 계정으로 제한하며 `halt-state.json` 과 이력 DB 를 파일 무결성 감시 대상에 넣으십시오. 클러스터에서는 다른 인스턴스가 현재 정지와 30일 안의 해제를 다시 전달합니다.
- **SIEM 규칙 예.** 정지 기록 세대는 줄어들지 않습니다(재시작하면 이어서 늘어납니다). 인스턴스(`node`)별로 사유가 `[halt_record ` 또는 `[halt_record_start ` 로 시작하는 이벤트(JSON 형식의 `reason`, CEF 형식의 `msg`)에서 `generation` 을 뽑아 직전 값과 비교합니다. 사유의 맨 앞만 보십시오(운영자가 쓴 사유 문구는 그 뒤에 옵니다). 의사 규칙은 다음과 같습니다.

  ```text
  rule "shield halt record rolled back"
    when  event.type in ("system.halted", "system.resumed", "system.degraded")
      and event.reason matches "^\[halt_record(_start)? generation=(\d+)"
    let   gen   = int(capture(2))
          prev  = last_value(gen, by=event.node)
          halts = last_value(int(capture(event.reason, "^\[halt_record_start [^]]* halts=(\d+)")), by=event.node)
    alert critical if gen < prev
    alert critical if event.reason contains " history=created " and halts > 0
    alert high     if event.reason contains " anchor=not_compared "
  ```

  `halts` 는 같은 인스턴스가 직전 시작 때 알린 정지 수입니다. 시작 이벤트가 오지 않는 인스턴스(로그 전달 중단, 정지 기록을 저장하지 않는 설정)도 따로 감시하십시오.

#### 4.6.7 자동 정지

- **서킷 브레이커**(`halt.auto`, 기본 꺼짐)
  - 한 클라이언트에서 `window`(기본 10분) 안에 치명적 에이전트 탐지가 `threshold`(기본 3)회 나오면 그 클라이언트의 에이전트 요청을 정지합니다. `scope: all` 이면 그 클라이언트의 모든 요청을 정지합니다(기본 `agents`).
  - 기본으로 세는 탐지는 `lethal_trifecta`, 미끼 도구 호출, 에이전트 설정 파일 쓰기, 유출 링크입니다.
  - `shield halt` 목록에 "by the circuit breaker" 로 표시되며, 해제 방법은 수동 정지와 같습니다.
  - 정지 기간은 `duration`(기본 `24h`)입니다. `0s` 이면 운영자가 해제할 때까지 유지됩니다.
- **자율 실행 예산**(`halt.budget`, 기본 꺼짐)
  - 한 클라이언트가 받는 모델 응답 속 도구 호출 수를 분당·일당 상한으로 제한합니다. 클라이언트는 자동 차단과 같은 기준으로 구분하며, 주소로 구분할 때 IPv6 는 정지·차단과 같은 /64 단위입니다(`inbound.rate_limit.ipv6_prefix` 와 무관). API 의 도구 호출(`tool_calls`, Responses 의 `*_call` 항목)만 셉니다. 텍스트 형식으로 도구를 부르는 에이전트의 호출은 세지 않으므로, 그런 클라이언트에는 요청 속도 제한(`inbound.rate_limit`)으로 호출 횟수를 함께 제한합니다(도구 결과를 돌려줄 때마다 요청이 한 번 갑니다).
  - `action: block`(기본)이면 상한을 넘는 응답과 그 뒤의 에이전트 요청이 429 `tool_call_budget_exceeded` 로 거부됩니다. 응답의 `Retry-After` 시간이 지나 예산이 다시 차면 자동으로 풀립니다.
  - 응답 하나의 도구 호출 수가 상한(분당 또는 일당)보다 많으면 기다려도 통과할 수 없으므로 403 `too_many_tool_calls` 로 거부하고 `Retry-After` 를 보내지 않습니다(클라이언트가 재시도하지 않습니다). 사용자에게 한 번에 요청하는 도구 호출 수를 줄이도록(예: `parallel_tool_calls: false`) 안내하거나 상한을 늘립니다. `action: halt` 이면 이때도 정지합니다.
  - `action: halt` 이면 그 클라이언트의 에이전트 요청을 정지합니다(`shield halt` 목록에 "by the autonomy budget" 로 표시, `scope: all` 이면 모든 요청). 정지 대상은 서킷 브레이커와 같이 자동 차단 규칙으로 정하며, 자동 차단 예외(`never_block_*`, 신뢰 프록시 주소)에 해당하는 클라이언트는 정지하지 않고 `block` 처럼 429 로 거부합니다. 정지 기간은 `duration`(기본 `24h`, `0s` 이면 해제할 때까지)입니다. `shield resume` 으로 해제해도 예산이 다시 찰 때까지는 429 가 이어질 수 있습니다.
- 자동 정지는 이미 걸린 정지를 줄이지 않습니다. 걸린 정지가 범위와 기간 모두 같거나 크면 그대로 두고, 그렇지 않으면 둘 중 넓은 범위와 늦은 종료 시각을 갖는 정지 하나로 바꿉니다(예: 1시간 `all` 정지 중 하루짜리 자동 `agents` 정지가 걸리면 하루 동안 `all`).
- 두 기능 모두 `shield reload` 로 켜고 끌 수 있습니다. 켜져 있으면 `shield doctor` 가 설정을 보여 줍니다.

## 5. 이벤트와 접속기록 조회

### 5.1 보안 이벤트 (`shield events`) [읽기]

```sh
shield events --since 24h --limit 100
shield events --type inbound.blocked --severity high
shield events --key <KEY_ID> --since 7d
shield events --since 1h --json
```

출력 예(시험 환경의 값):

```text
TIME (UTC)           TYPE               SEVERITY  ACTION  RULE                CLIENT                 REQUEST                               REASON
2026-12-10 03:41:35  response.redacted  medium    redact  dlp.pii.rrn         127.0.0.1 key:default  req_01a25e0acd59760c9f3de32cf577f2bb  개인정보(rrn) 응답 마스킹 (default, 127.0.0.1)
2026-12-10 03:41:35  inbound.blocked    high      block   en.ignore_previous  127.0.0.1 key:default  req_01a25e0acd3d74ea97503207c5178225  quarantine:rules.injection/en.ignore_previous:1.00
```

| 열 | 의미 |
|---|---|
| `TIME (UTC)` | 발생 시각(UTC). 한국 시각은 9시간을 더합니다. |
| `TYPE` | `inbound.alert`, `inbound.blocked`, `response.redacted`, `response.blocked`, `egress.blocked`, `principal.quarantined`, `principal.released`, `digest`, `system.degraded`, `system.config_reload`, `system.checkpoint`, `system.model_integrity` |
| `SEVERITY` | `info`, `low`, `medium`, `high`, `critical` |
| `ACTION` | 조치(`allow`, `block`, `redact`, `quarantine` 등) |
| `RULE` | 탐지 규칙 ID |
| `CLIENT` | 클라이언트 IP 와 `key:` 또는 `user:` |
| `REQUEST` | 요청 ID. `req_` 뒤의 값은 `x-request-id` 에서 `-` 를 뺀 것입니다. |
| `REASON` | 사유 요약. 일부 값의 `quarantine:` 접두어는 위반 횟수에 반영되는 탐지임을 뜻하며, 그 자체로 대상이 차단되었다는 뜻이 아닙니다. 차단 여부는 `shield blocks` 로 확인합니다. |

원문 프롬프트는 기본적으로 저장하지 않습니다. 이벤트에는 마스킹한 발췌(최대 200자)만 남습니다.

### 5.2 접속기록 (`shield requests`) [읽기]

API 요청 1건마다 응답이 끝난 시점에 1건을 기록합니다. 거부된 요청(인증 실패, 차단, 속도 제한, 없는 경로)과 클라이언트가 중간에 끊은 요청도 기록합니다. `/healthz` 는 기록하지 않습니다. 프롬프트와 응답의 내용은 포함하지 않습니다. 보존 기간은 `history.retention.request_log_days`(기본 90일, enterprise 프로필 730일)입니다.

**거부 요청의 기록 상한.** 모델 이름을 읽기도 전에 거부된 요청(잘못된 키, 속도 제한 초과, 없는 경로, 차단된 대상, 형식이 잘못된 본문)은 보내는 쪽에 비용이 들지 않으므로, 대량으로 보내 접속기록을 가득 채우는 것을 막기 위해 **접속 주소 하나당 1분에 60건까지만** 기록하고 나머지는 건수만 셉니다(`shield_access_records_suppressed_total`, `/admin/status` 의 `access_records.suppressed_refused_total`). 정상 처리된 요청과, 본문을 읽고 검사한 뒤 거부한 요청(공격 차단, 요청 DLP 등)은 건수와 무관하게 모두 기록합니다. 이 값이 계속 증가하면 특정 주소에서 거부 요청이 반복되고 있는 것이므로 `shield requests --status 401 --since 1h` 등으로 주소를 확인하십시오.

```sh
shield requests --since 1h
shield requests --user <USER_ID> --verdict block --since 7d
shield requests --ip <CLIENT_IP> --limit 500 --json
```

필터: `--since`, `--ip`, `--key`, `--user`, `--model`, `--verdict`, `--status`, `--limit`(기본 50). `<USER_ID>` 는 사용자 ID 입니다. 관리 API 로는 `GET /admin/requests` 입니다(`auditor` 이상).

출력 예(시험 환경의 값):

```text
TIME (UTC)           VERDICT  STATUS  CLIENT                 MODEL       PATH                  TOKENS IN/OUT  MS  REQUEST
2026-12-10 04:29:49  redact   200     127.0.0.1 key:default  mock-model  /v1/chat/completions  12/9           3   req_01a25e36f3da7688b9f00829de9bd8dc
2026-12-10 04:28:57  block    403     127.0.0.1 key:default  mock-model  /v1/chat/completions  28/-           3   req_01a25e36274e70cd96186e65a6035b68
2026-12-10 04:28:56  allow    200     127.0.0.1 key:default  mock-model  /v1/chat/completions  12/9           57  req_01a25e36265f72ddb65e73ad6b58ad42
```

| 열 | 의미 |
|---|---|
| `TIME (UTC)` | 요청 도착 시각(UTC) |
| `VERDICT` | `allow` 전달(탐지 없음), `alert` 전달(기록 있음), `redact` 요청 또는 응답의 값을 가리고 전달, `block` 보안 결정에 의한 거부(공격 차단, 요청 DLP, 응답 차단), `error` 그 밖의 거부(인증 실패, 속도 제한 등) 또는 모델 서버 오류 |
| `STATUS` | 클라이언트에 보낸 HTTP 상태. 응답이 차단된 경우는 `block` 이면서 200 입니다. 클라이언트가 응답 전에 끊으면 499 |
| `CLIENT` | IP 와 `key:` / `user:` |
| `MODEL` | 요청한 모델 |
| `PATH` | 요청 경로 |
| `TOKENS IN/OUT` | 입력/출력 토큰 수. 모델 서버가 사용량을 알려 주면 그 값, 아니면 입력은 Shield 의 추정치. 모델에 도달하지 않은 요청의 출력은 `-` |
| `MS` | 처리 시간(밀리초) |
| `REQUEST` | 요청 ID |

### 5.3 감사 추적 (관리자 접속기록) [읽기]

모든 관리 API 요청은 토큰 ID, 접속 주소(`client_ip`), 대상 경로, 결과와 함께 기록됩니다. 필드의 의미와 점검 방법은 [admin-security.md 7장](admin-security.md#7-감사-추적-관리자-접속기록) 을 참조하십시오.

```sh
curl -sS -H @<(AUTH_AUDITOR) 'http://127.0.0.1:9000/admin/audit/access-log?limit=50'
```

권한 부족 등으로 거부된 요청은 `status` 403, `query` 가 `denied insufficient_role: ...` 형태입니다. 인증 실패는 `admin_id` 가 `-` 입니다(간격을 두고 요약 기록).

### 5.4 저장 원문 조회 [읽기 · admin]

`history.store_raw: true` 인 경우에만 해당합니다. 공격으로 탐지된 요청의 본문을 사고 분석을 위해 조회합니다. 본문에는 개인정보가 있을 수 있으므로 `admin` 역할만 조회할 수 있고 조회 사실이 감사 추적에 남습니다.

```sh
shield events --since 24h --type inbound.blocked --json | grep -o '"event_id": *"[^"]*"'
curl -sS -H @<(AUTH_ADMIN) http://127.0.0.1:9000/admin/events/<EVENT_ID>/raw
```

`<EVENT_ID>` 는 `evt_` 로 시작하는 이벤트 ID 입니다. 원문이 없는 이벤트(요청 DLP, 응답 측 탐지, 저장을 켜기 전의 이벤트)는 404 입니다. 설정과 주의 사항은 [data-protection.md 6.1](data-protection.md#61-원문-저장-historystore_raw) 을 참조하십시오.

## 6. 로그

서비스 유닛은 JSON 형식(`--log-format json`)으로 journald 에 기록합니다.

```sh
journalctl -u shield -f
journalctl -u shield --since today --no-pager | grep '"target":"shield::audit"'
```

| `target` | 내용 |
|---|---|
| `shield::event` | 보안 이벤트 요약(`kind`, `severity`, `request_id`, `client_ip`, `key_id`, `rules`) |
| `shield::audit` | 관리 API 거부, 감사 체인 체크포인트 |
| 그 밖 | 기동, 설정 경고, 구성 요소 상태 |

- 로그 출력이 막히면 요청을 늦추는 대신 로그 줄을 버립니다. 반복되는 보안 이벤트 줄은 요약합니다. 로그만으로 감사 근거를 삼지 말고 이력 DB 와 SIEM 을 사용하십시오.
- 로그 수준은 환경 변수 `RUST_LOG`(기본 `info`)로 정합니다. `systemctl edit shield` 로 `Environment=RUST_LOG=...` 를 지정합니다.
- journald 의 보존 기간과 용량은 `journald.conf` 에서 설정합니다.
- 코어 덤프는 비활성화되어 있습니다(`LimitCORE=0`, 기동 시 프로세스 설정). `SHIELD_ALLOW_CORE_DUMPS=1` 은 장애 분석용이며 코어 파일에 프롬프트와 키가 남으므로 운영 환경에서 사용하지 마십시오.

## 7. 이력 DB 관리

기본 DB 는 SQLite 파일 `/var/lib/shield/history.db` 입니다. PostgreSQL 서버에 둘 수도 있습니다([7.3](#73-postgresql-이력-db)).

| 설정 | 기본값 | 의미 |
|---|---|---|
| `history.retention.events_days` | 365 (enterprise 730) | 보안 이벤트 보존 일수. 지나면 자동 삭제 |
| `history.retention.request_log_days` | 90 (enterprise 730) | 접속기록 보존 일수 |
| `history.max_db_mb` | 0(끔) | DB 크기 상한. 넘으면 가장 오래된 이벤트부터 앞당겨 삭제. **보존 의무가 있으면 사용에 주의**. SQLite 전용 |
| `history.min_free_disk_mb` / `min_free_disk_pct` | 1024 / 2 | 여유 공간이 부족하면 중요하지 않은 기록을 중단. SQLite 전용 |

`history` 설정 변경은 재시작이 필요합니다.

**디스크 부족 시 동작.** 중요하지 않은 이벤트, 접속기록, 원문 저장을 중단하고 `system.degraded` 이벤트를 남깁니다. 공간이 확보되면 자동으로 재개합니다. 디스크 사용률을 외부 감시 도구로도 감시하십시오.

**DB 를 열 수 없는 경우.** 기동은 계속하며 최근 10,000건만 메모리에 보관합니다(`history.mode: memory`). 재시작하면 사라집니다. 원인을 해결하고 재시작하십시오.

### 7.1 무결성 검증

```sh
curl -sS -H @<(AUTH_AUDITOR) http://127.0.0.1:9000/admin/audit/verify
```

`"ok":true` 이면 해시 체인에 이상이 없습니다. `false` 이면 `broken_seq`, `reason` 을 기록하고 즉시 DB 파일을 보존하십시오. 검증은 한 번에 하나만 실행하며 반복 요청에는 429 를 반환할 수 있습니다.

체인은 네 개이며 모두 HMAC-SHA-256 으로 연결됩니다. 어느 하나라도 실패하면 전체가 `"ok":false` 이고 `/admin/status` 의 `history.integrity` 가 `ok` 가 아니게 됩니다.

| 체인 | 대상 | 응답에서의 위치 |
|---|---|---|
| `events` | 보안 이벤트 | 최상위(`checked`, `first_seq`, `broken_seq` 등) |
| `block_history` | 차단·해제 이력 | `tables[]` |
| `admin_access_log` | 감사 추적(관리자 접속기록) | `tables[]` |
| `request_log` | 접속기록(API 요청 1건당 1행) | `tables[]` |

각 체인은 행의 수정, 중간 행의 삭제, 순서 변경, 위조한 행의 삽입을 검출하고, 가장 최근 행의 삭제(끝부분 절단)는 체크포인트와의 비교로 검출합니다([7.2](#72-체크포인트-외부-보관)). 보존 기간이 지나 삭제한 앞부분은 서명된 기준점(anchor)으로 대체되므로 정상입니다.

**접속기록 체인(0.2.0 의 스키마 5 부터).** 접속기록은 기록 시점에 순번(`seq`)과 해시를 받으며 그 뒤로는 바뀌지 않습니다.

- 스키마 4 이하에서 올라온 DB 에는 체인 적용 전의 접속기록이 남아 있습니다. 이 기록은 조회되지만 검증 대상이 아니며, `tables[]` 의 `request_log` 항목에 `legacy_unchained`(건수)로 표시됩니다. 손상으로 판정하지 않습니다. 업그레이드 후 첫 기동 때 서버 로그에 경고가 한 번 남고, 해당 기록은 보존 기간이 지나면 사라집니다. 업그레이드 시점의 건수와 가장 최근 시각은 서명해 두므로, 그 뒤에 체인 없는 행을 끼워 넣으면 검출됩니다. **업그레이드 전 기록 자체의 수정·삭제는 검출하지 못합니다.**
- 같은 요청 ID 의 접속기록은 한 번만 기록합니다. 이미 기록된 요청 ID 가 다시 들어오면 쓰지 않고 `shield_history_request_log_dropped_total` 에 셉니다(정상 운영에서는 발생하지 않습니다).
- 보존 기간에 따른 삭제는 기록된 순서대로 앞에서부터 합니다. 응답이 늦게 끝난 요청(긴 스트림) 때문에 오래된 행이 약간 늦게 지워질 수 있습니다.
- 100만 건 검증에 약 4초가 걸립니다(개발 장비 측정값). 행당 저장 공간은 약 86바이트 늘어납니다.

### 7.2 체크포인트 외부 보관

DB 와 키를 모두 가진 공격자는 체인을 다시 만들 수 있습니다. 주기적으로 서명된 체크포인트를 서버 밖에 보관하십시오(`admin` 권한 필요).

```sh
curl -sS -X POST -H @<(AUTH_ADMIN) http://127.0.0.1:9000/admin/audit/checkpoint > checkpoint-$(date +%F).json
```

보관한 체크포인트로 검증합니다(`auditor` 권한).

```sh
curl -sS -X POST -H @<(AUTH_AUDITOR) -H 'Content-Type: application/json' \
  --data-binary @<CHECKPOINT_FILE> http://127.0.0.1:9000/admin/audit/verify
```

`<CHECKPOINT_FILE>` 은 보관한 파일입니다. 감사 체인 키(`/var/lib/shield/history.db.chain.key`)도 접근을 제한하십시오.

체크포인트에는 네 체인의 최신 위치가 들어 있습니다. 접속기록이 쓰인 구간마다 체크포인트가 갱신되므로(`system.checkpoint` 이벤트), 요청이 계속 들어오는 서버에서는 이전 버전보다 체크포인트가 자주 발급됩니다. 이전 버전(접속기록 체인이 없던 때)에 보관한 체크포인트도 그대로 검증에 쓸 수 있습니다.

### 7.3 PostgreSQL 이력 DB

이력 DB 를 PostgreSQL 서버에 둘 수 있습니다(시험한 버전: PostgreSQL 17). 테이블, 해시 체인, 무결성 검증, 체크포인트, 보존 정리는 SQLite 와 같습니다. 설정 예:

```yaml
history:
  driver: postgres
  url: "postgres://shield_a@db.example.com:5432/shield_a?sslmode=verify-full&sslrootcert=/etc/shield/pg-ca.crt"
  password_file: /etc/shield/secrets/history-db-password   # 0600, 첫 줄이 비밀번호
  raw_encryption_key_file: /etc/shield/secrets/raw.key     # 필수
```

`history` 설정 변경은 재시작이 필요합니다. 설정을 바꾼 뒤 `shield --check` 로 연결을 확인하십시오.

**URL.** `postgres://[사용자@]호스트[:포트]/데이터베이스[?매개변수&...]` 형식입니다(`postgresql://` 도 됩니다).

- 쓸 수 있는 매개변수: `sslmode`, `sslrootcert`, `sslcert`, `sslkey`, `options`, `application_name`, `host`, `hostaddr`, `port`, `dbname`, `user`, `statement-cache-capacity`.
- 그 밖의 매개변수, 호스트 여러 개, `password=` 매개변수는 설정 검증에서 거부합니다. 오류에는 매개변수 이름만 나오고 값은 나오지 않습니다.
- `history.driver: postgres` 와 `postgres://` URL 은 함께 써야 합니다.
- `history.raw_encryption_key_file` 이 필요합니다. 데이터베이스 옆에 키 파일을 둘 데이터 디렉터리가 없으므로, 감사 체인 키와 정지 기록 키를 이 키에서 만듭니다. 이 키를 잃으면 기록을 검증할 수 없으므로 데이터베이스와 따로 백업하십시오.

**비밀번호.** 다음 중 하나로 줍니다.

- `history.password_file`(권장): 파일의 첫 줄을 비밀번호로 씁니다. 파일 권한은 0600 으로 두십시오.
  - 그룹이나 다른 사용자가 쓸 수 있는 파일은 쓰지 않습니다. 이때 이력 DB 를 열지 않고 메모리로 운영합니다.
  - 다른 사용자가 읽을 수 있으면 경고합니다.
- URL 의 `사용자:비밀번호@`: 특수 문자는 퍼센트 인코딩합니다(`@` → `%40`, `:` → `%3A`, `/` → `%2F`, `%` → `%25`). 설정 파일의 환경 변수 치환(`${HISTORY_DB_PASSWORD}`)을 쓸 때도 값은 인코딩된 상태여야 합니다.
- 위 둘 다 없으면 PostgreSQL 클라이언트 관례대로 `PGPASSWORD` 환경 변수나 `~/.pgpass`(`PGPASSFILE`)를 읽습니다.

URL 의 비밀번호와 `password_file` 을 함께 쓰면 설정 검증에서 거부합니다. 비밀번호는 로그, 오류 메시지, `shield status`, `/admin/status`, `shield doctor`, `shield --check`, 설정 미리보기 어디에도 나오지 않습니다. URL 을 보여 줄 때는 비밀번호 자리에 `<redacted>` 를 씁니다.

**TLS.** `sslmode` 로 정합니다. TLS 는 rustls(TLS 1.2, 1.3)로 처리합니다.

| `sslmode` | 동작 |
|---|---|
| `disable` | TLS 를 쓰지 않습니다. |
| `allow`, `prefer`(기본값) | 서버가 TLS 를 지원하면 쓰고, 지원하지 않으면 평문으로 연결합니다. 인증서는 검증하지 않습니다. |
| `require` | TLS 를 필수로 쓰지만 서버 인증서를 검증하지 않습니다. 중간에서 서버를 가장한 상대를 막지 못합니다. |
| `verify-ca` | 서버 인증서가 신뢰하는 CA 에서 발급되었는지 확인합니다. 서버 이름은 확인하지 않습니다. |
| `verify-full` | CA 와 함께 서버 이름(URL 의 호스트)을 확인합니다. 다른 호스트의 서버에는 이것을 쓰십시오. |

- CA 인증서는 `sslrootcert=<PEM 파일>` 로 지정합니다. 지정하지 않으면 운영체제의 신뢰 저장소를 씁니다.
- 서버가 클라이언트 인증서를 요구하면 `sslcert`, `sslkey` 로 지정합니다.
- 서버 이름이 인증서와 다르거나, 신뢰하지 않는 CA 이거나, `require` 이상인데 서버가 TLS 를 지원하지 않으면 연결하지 않습니다. 이때 이력 DB 를 메모리로 운영합니다.
- 다른 호스트의 서버에 `verify-full` 이 아닌 값을 쓰면 `shield --check` 와 시작 로그가 경고합니다. 루프백 주소, `localhost`, 로컬 소켓은 다른 호스트로 보지 않습니다.
- `shield doctor` 는 다른 호스트의 서버에 TLS 없이 연결되면 WARN 을 표시합니다.

**인스턴스마다 데이터베이스(또는 스키마) 하나.** 한 데이터베이스 또는 스키마는 Shield 인스턴스 하나만 씁니다. 기록하는 인스턴스가 감사 체인의 최신 위치를 메모리에 두므로, 두 인스턴스가 함께 쓰면 기록이 서로 충돌해 버려지기 때문입니다. Shield 는 다음으로 이것을 지킵니다.

- **잠금.** 시작할 때 데이터베이스(스키마)별 잠금(PostgreSQL advisory lock)을 잡고 실행 내내 유지합니다.
  - 다른 인스턴스가 잡고 있으면 이력 DB 를 열지 않고 메모리로 운영합니다. `system.degraded` 이벤트가 남고, `/admin/status` 의 이력 저하 사유에 "in use by another Shield instance" 와 그 인스턴스의 노드 이름, 프로세스 번호가 표시됩니다. 프록시는 계속 동작합니다.
  - 실행 중에는 30초마다 잠금을 확인합니다. 연결이 끊겨 잠금을 잃으면 다시 잡습니다. 그 사이 다른 인스턴스가 잡았으면 `history_owner` 구성 요소를 Critical 로 저하 처리합니다.
  - 잠금은 Shield 의 연결이 끊기면 풀립니다. 호스트가 갑자기 꺼진 경우에는 TCP keepalive 로 약 1분 안에 풀립니다.
- **소유 기록.** 처음 쓰는 인스턴스는 `meta` 테이블에 소유 기록을 남깁니다(감사 체인 키의 지문, 노드 이름, 프로세스 번호, 시각).
  - 다른 감사 체인 키(다른 `raw_encryption_key_file`)로 쓰인 데이터베이스는 열지 않고 그대로 둡니다. 이때도 메모리로 운영합니다.
  - 같은 키의 인스턴스는 이전 인스턴스가 멈춘 뒤 같은 데이터베이스를 이어 쓸 수 있습니다.

여러 인스턴스를 한 PostgreSQL 서버에 둘 때는 인스턴스마다 데이터베이스와 계정을 만드는 것을 권장합니다.

```sql
CREATE ROLE shield_a LOGIN;               -- 비밀번호는 psql 의 \password shield_a 로 지정
CREATE DATABASE shield_a OWNER shield_a;
```

한 데이터베이스를 나눠 쓰려면 인스턴스마다 스키마를 만들고, URL 의 `options` 로 그 스키마를 지정합니다.

```sql
CREATE SCHEMA shield_b AUTHORIZATION shield_b;
```

```yaml
  url: "postgres://shield_b@db.example.com/shield?sslmode=verify-full&sslrootcert=/etc/shield/pg-ca.crt&options=-c%20search_path%3Dshield_b"
```

Shield 의 계정에는 그 데이터베이스(스키마)에 테이블을 만들 권한이 필요합니다. 첫 시작과 업그레이드 때 테이블을 만들고 바꿉니다. 여러 인스턴스 구성(Active-Standby, Active-Active)에서도 인스턴스마다 이력 DB 를 따로 두며, 차단 상태와 사용량의 공유는 지금처럼 `cluster` 로 합니다([deployment-ha.md](deployment-ha.md)).

**PostgreSQL 에서 달라지는 점.**

- `history.max_db_mb`, `history.min_free_disk_mb`, `history.min_free_disk_pct` 는 적용되지 않습니다. 데이터베이스 서버의 디스크와 크기는 PostgreSQL 쪽에서 감시하십시오.
- 상태 파일(`quota-state.json`, `risk-state.json`, `responses-state.json`, `integrity-baseline.json`)은 SQLite 이력 DB 와 같은 디렉터리에 두므로, PostgreSQL 이력 DB 에서는 저장하지 않습니다. 할당량 사용량, 위험 점수, Responses API 대화 상태, 무결성 점검 기준선은 재시작하면 다시 쌓입니다.
- 정지 기록은 파일 없이 이력 DB 에만 둡니다([4.6.6](#466-정지-기록-파일이-없거나-오래된-경우)).
- 체크포인트 파일(`.chain.key.checkpoint`)을 만들지 않습니다. 체크포인트는 데이터베이스 안에만 있으므로 [7.2](#72-체크포인트-외부-보관) 의 외부 보관을 하십시오.

**`shield --check` 와 `shield doctor`.** Shield 가 쓸 비밀번호와 TLS 설정으로 연결해 다음을 확인합니다.

- 연결 가능 여부와 TLS 사용 여부
- 스키마 버전(이 버전이 아는 것보다 새로우면 FAIL)
- 소유 기록과 사용 중 여부

연결은 읽기 전용 세션이며, 잠금은 잡자마자 풉니다. 연결할 수 없거나 다른 키의 데이터베이스이면 `shield --check` 는 `error: history is degraded: ...` 를 출력하지만 실패로 끝나지 않습니다. 시작을 막지 않는 저하이기 때문입니다. 다른 계정이 소유한 설정 파일은 root 로 점검해도 그 설정의 서버에 연결하지 않습니다. 이때는 `shield --check --service` 로 서비스 계정으로 점검하십시오.

**백업과 복구.**

- 백업은 `pg_dump -Fc` 로 합니다(실행 중에도 일관된 스냅숏입니다). `history.raw_encryption_key_file` 은 따로, 함께 보관하십시오.
- 복구는 Shield 를 정지하고, 빈 데이터베이스에 `pg_restore` 한 뒤 시작합니다. 그 뒤 [7.1](#71-무결성-검증) 의 검증을 수행하십시오.

복구하면 다음과 같이 됩니다.

- 백업 이후의 기록은 사라집니다. 백업 시점까지의 체인은 그대로 검증되므로, 사라진 구간은 [7.2](#72-체크포인트-외부-보관) 에 보관한 더 최근 체크포인트로 검증해야 드러납니다.
- 정지 기록도 백업 시점으로 돌아갑니다. 백업 이후에 건 정지는 풀린 상태가 되고, 백업 이후에 해제한 정지는 다시 걸립니다. 시작한 뒤 `shield halt` 로 확인하고 필요하면 다시 거십시오. SIEM 규칙([4.6.6](#466-정지-기록-파일이-없거나-오래된-경우))이 세대가 줄어든 것을 알립니다.
- 소유 기록도 함께 복원되므로 같은 키의 인스턴스는 그대로 엽니다.

## 8. 백업과 복구

### 8.1 백업 대상

| 경로 | 내용 |
|---|---|
| `/etc/shield` | 설정, `secrets/`, `canary.txt`, TLS 인증서·키 |
| `/var/lib/shield` | 이력 DB, 체인 키, 상태 파일, `responses-state.key`, 모델(`models/`) |
| `/etc/systemd/system/shield.service.d` | 유닛 로컬 변경(있는 경우) |

백업에는 비밀 값과 키가 들어 있으므로 암호화하여 접근을 제한하십시오. `models/` 는 번들에서 다시 설치할 수 있어 제외할 수 있습니다. `history.raw_encryption_key_file` 을 별도 위치에 두었다면 함께 백업하십시오.

PostgreSQL 이력 DB 는 [7.3](#73-postgresql-이력-db) 의 방법으로 따로 백업합니다. 이력 DB 와 키는 **한 묶음**입니다. 감사 체인 키(`history.db.chain.key`, 또는 이 파일이 없는 설치에서는 원문 암호화 키) 없이 DB 만 복원하면 무결성 검증이 실패합니다. 키를 교체할 때의 주의 사항은 [data-protection.md 6.2](data-protection.md#62-키와-파일-권한) 를 참조하십시오.

### 8.2 백업 [root · 변경: 서비스 정지]

DB 를 일관되게 백업하려면 서비스를 정지합니다.

```sh
systemctl stop shield
tar -czf /root/shield-backup-$(date +%F).tar.gz --exclude=var/lib/shield/models -C / etc/shield var/lib/shield
systemctl start shield
```

### 8.3 복구 [root · 변경]

같은 버전의 Shield 를 설치한 뒤 실행합니다.

```sh
systemctl stop shield
tar -xzf <BACKUP_FILE> -C /
chown -R shield:shield /etc/shield /var/lib/shield
runuser -u shield -- "$(command -v shield)" --check --config /etc/shield/shield.yaml
systemctl start shield
```

`<BACKUP_FILE>` 은 백업 파일입니다. 기동 후 [7.1](#71-무결성-검증) 의 검증을 수행하십시오. Responses API 상태 파일은 이전 사본이 복원되면 삭제했던 대화 연결이 다시 나타날 수 있습니다.

## 9. 인증서, API 키, 관리자 토큰 교체

### 9.1 TLS 인증서

만료일 확인:

```sh
openssl x509 -in /etc/shield/tls/cert.pem -noout -enddate
```

교체(같은 경로의 파일을 바꾸면 재시작 없이 반영됩니다):

```sh
cd /etc/shield/tls
cp -p cert.pem cert.pem.old && cp -p key.pem key.pem.old
install -m 0644 -o shield -g shield <NEW_CERT> cert.pem
install -m 0600 -o shield -g shield <NEW_KEY> key.pem
shield reload
openssl s_client -connect <SHIELD_HOST>:8443 -CAfile ca.pem </dev/null 2>/dev/null | openssl x509 -noout -enddate
```

`<NEW_CERT>`, `<NEW_KEY>` 는 새 인증서(체인 포함)와 개인키입니다. 리로드가 거부되면 기존 인증서로 계속 동작하며 출력의 오류를 확인하십시오. 루트 CA 가 바뀌면 클라이언트에 새 CA 를 먼저 배포하십시오.

### 9.2 클라이언트 API 키

키는 `auth.keys` 에 해시(`sha256`)로 등록합니다. 키 ID 는 이벤트와 접속기록에 남습니다. 부서·업무 시스템별로 하나씩 발급하십시오.

1. 새 키를 만듭니다.

```sh
(umask 077; openssl rand -hex 32 > /etc/shield/secrets/<KEY_ID>.key)
shield --hash-key < /etc/shield/secrets/<KEY_ID>.key
```

2. 출력된 해시를 `shield.yaml` 에 추가합니다.

```yaml
auth:
  required: true
  keys:
    - id: <KEY_ID>
      sha256: "<위에서 출력한 해시>"
      expires_at: "<만료 시각, 예: 2027-12-31T00:00:00Z>"
```

3. `shield reload` 를 실행합니다.
4. 업무 시스템에 새 키를 배포합니다.
5. 이전 키 항목을 삭제하고 다시 `shield reload` 합니다. 삭제한 키는 즉시 401 이 됩니다.

`<KEY_ID>` 는 새 키의 식별자(영문·숫자)입니다. 키를 배포한 뒤에는 `/etc/shield/secrets/<KEY_ID>.key` 를 삭제하는 것을 권장합니다.

**키별 접속 허용 대역(`allowed_ips`).** 키를 사용하는 업무 시스템의 주소가 정해져 있으면 그 대역으로 제한하십시오. 키가 유출되어도 다른 위치에서는 쓸 수 없습니다.

```yaml
auth:
  keys:
    - id: <KEY_ID>
      sha256: "<해시>"
      expires_at: "2027-12-31T00:00:00Z"
      allowed_ips: ["10.20.0.0/16", "10.30.4.7/32"]     # 비우면(기본) 키 자체의 제한 없음
```

| 항목 | 동작 |
|---|---|
| 비교 대상 | Shield 가 판단한 클라이언트 주소입니다. TCP 접속 주소이며, 접속한 쪽이 `auto_block.trusted_proxies` 에 있는 프록시이면 그 프록시가 전달한 주소(`X-Forwarded-For`)입니다. 프록시 자신의 주소는 목록에 넣지 않아도 됩니다. 신뢰하지 않는 접속이 보낸 `X-Forwarded-For` 는 쓰지 않습니다. |
| 허용 대역 밖에서 사용 | **틀린 키와 똑같이** 응답합니다(401 `invalid_api_key`, 본문·헤더 동일). 키를 훔친 쪽이 그 키가 유효한지 알 수 없게 하기 위한 것입니다. |
| 기록 | 보안 이벤트 `inbound.blocked`, 규칙 `key_ip_not_allowed`, 위험도 `medium`(틀린 키는 `low`), **키 ID 포함**. 사유에 클라이언트 주소가 들어가며 허용 대역 목록과 키 값은 들어가지 않습니다. 접속기록에도 키 ID 가 남습니다(상태 401, `error`). 같은 주소에서 반복되면 1분에 1건으로 묶습니다. |
| 차단 집계 | 틀린 키와 같습니다. 그 주소의 인증 실패로 세어 자동 차단 대상이 되며, 키와 키 사용자에게는 위반 횟수가 쌓이지 않습니다. 외부의 시도가 정상 사용자의 속도 제한을 소모하지도 않습니다. |
| JWT 사용자 | `auth.jwt.key` 로 그 키의 정책을 적용받는 JWT 요청에도 같은 대역 제한이 적용됩니다. |
| `inbound.ip_allow` 와의 관계 | `inbound.ip_allow` / `ip_deny` 는 모든 클라이언트에 먼저 적용되고, `allowed_ips` 는 그 위에 키별로 더 좁힙니다. |
| 반영 | `shield reload` (다음 요청부터) |

업무 시스템이 401 을 받는다고 알려 오면 먼저 다음으로 사유를 확인하십시오.

```sh
shield events --rule key_ip_not_allowed --since 1d
shield requests --key <KEY_ID> --status 401 --since 1d
```

- 업무 시스템의 주소가 바뀌었으면(이전, NAT 변경) `allowed_ips` 를 고치고 `shield reload` 합니다. 본 적 없는 주소이면 키 유출을 의심하고 키를 교체하십시오.
- 여러 시스템이 하나의 NAT 주소 뒤에 있으면 그 주소를 허용한 키는 그 뒤의 모든 시스템에서 쓸 수 있습니다.
- 앞단에 L7 프록시가 있는데 `trusted_proxies` 를 설정하지 않으면 모든 클라이언트가 프록시의 주소로 보이므로 키별 제한이 의미가 없습니다([deployment-ha.md](deployment-ha.md)).
- 자체 점검 `AUTH-04` 는 API 리스너가 다른 호스트에서 접속 가능하고 `inbound.ip_allow` 가 비어 있을 때, `allowed_ips` 가 없는 키를 `WARN` 으로 알립니다.

### 9.3 관리자 토큰 (365일 만료)

`shield init --profile enterprise` 가 만든 `admin`, `auditor` 토큰은 생성 365일 후 만료됩니다. 만료 시각부터 해당 토큰은 401 이 됩니다. **만료 30일 전에 교체하십시오.**

만료일 확인:

```sh
grep -B3 'expires_at' /etc/shield/shield.yaml
```

교체 절차(`admin` 토큰의 예):

```sh
cd /etc/shield
cp -p shield.yaml shield.yaml.bak
(umask 077; openssl rand -hex 32 > secrets/admin-token.new)
shield --hash-key < secrets/admin-token.new                 # 새 sha256 값
date -u -d '+365 days' +%Y-%m-%dT00:00:00Z                  # 새 expires_at 값
```

편집기로 `admin.tokens` 의 `id: admin` 항목에서 `sha256` 과 `expires_at` 을 위의 값으로 바꿉니다. 그 다음:

```sh
shield reload                                               # 이전 토큰으로 인증합니다
mv secrets/admin-token.new secrets/admin-token              # 리로드 성공 직후에 실행합니다
chown shield:shield secrets/admin-token
shield blocks                                               # 새 토큰 확인
```

- `shield reload` 가 실패하면 `mv` 를 실행하지 마십시오.
- `auditor` 토큰은 같은 방법으로 `secrets/auditor-token` 을 교체합니다. Prometheus 등 사본을 쓰는 곳도 갱신합니다.
- 담당자를 바꿀 때에는 새 `id` 항목을 추가하고 이전 항목을 삭제하십시오. 토큰은 한 사람이 하나만 사용합니다.
- 만료된 항목은 삭제하십시오. `shield doctor --compliance` 의 `ADM-05` 에 만료 토큰 목록이 표시됩니다.

**토큰이 이미 만료된 경우.** `shield reload` 가 401 로 실패합니다(메시지에는 "설정이 다르거나 재시작이 필요하다"고 나올 수 있으나 원인은 만료입니다. 서버 로그의 `token expired` 로 확인합니다). 위 절차로 파일을 수정한 뒤 `shield reload` 대신 다음을 사용합니다. 이 방법은 관리 토큰이 필요 없습니다.

```sh
systemctl reload shield
mv secrets/admin-token.new secrets/admin-token
chown shield:shield secrets/admin-token
journalctl -u shield -n 20 --no-pager      # "applied" 확인
```

**로그인 실패 잠금.** 60초 안에 10회 실패하면 해당 접속 주소는 60초(반복 시 최대 15분) 잠기며 올바른 토큰도 429 를 받습니다. `127.0.0.0/8` 전체가 한 접속 주소로 취급됩니다. 잘못된 토큰을 반복 사용하는 수집기가 없는지 확인하십시오. 4096개를 넘는 주소가 동시에 실패하는 동안에는 그 뒤의 주소들이 하나의 한도를 함께 쓰므로, 최근 7일 안에 인증한 적이 없는 주소는 실패하지 않았어도 429 를 받을 수 있습니다. 이때는 Shield 서버에서 직접 명령을 실행하십시오(서버 자신과 최근 인증한 주소는 영향을 받지 않습니다).

## 10. 장애 시 동작

| 상황 | 동작 | 조치 |
|---|---|---|
| 검사기 실패·시간 초과 | `failure_policy: closed`(기본)이면 503 `inspection_unavailable`. 위반 횟수에 포함하지 않음 | 로그와 부하 확인 |
| 프롬프트 인젝션 분류기 크기 한도 초과(한 텍스트가 `max_windows`, 한 요청이 `max_request_windows` 를 넘음) | `failure_policy` 와 관계없이 `inbound.detectors.classifier.over_limit` 에 따름. `refuse`(기본)이면 413 `classifier_limit_exceeded`(메시지에 한도에 걸린 설정 이름)와 한도를 규칙 이름(`over_limit.max_windows` 등)으로 밝힌 `inbound.blocked` 이벤트, 가드 모델은 호출하지 않음. `rules_only` 이면 규칙 검사기와 한도 안에서 판정한 결과로 전달하고 `system.degraded`. 위반 횟수에 포함하지 않음 | 정상 요청이 막히면 한도를 올리거나 `over_limit: rules_only` 를 검토 |
| 텍스트 검사 요청이 몰림 | 동시에 CPU 수만큼만 검사하고 나머지는 순서를 기다립니다. `inbound.inspect_queue_wait_ms`(기본 2초) 안에 순서가 오지 않으면 503 `inspection_busy` 와 `Retry-After: 1`. `failure_policy: open` 이어도 검사하지 않은 요청은 전달하지 않음. 위반 횟수에 포함하지 않음 | `shield_inspect_waiting`, `shield_inspect_busy_total` 확인. 계속되면 코어 또는 인스턴스 증설 |
| 모델 서버 중단 | 502 `upstream_error` 등. `/healthz` 는 200 | 모델 서버 확인, `shield status` |
| 검사 모델 없음·손상 | 텍스트는 처리, 해당 이미지·음성·스캔 문서는 503 `media_inspection_unavailable` | `shield models verify`, 재설치 후 재시작 |
| 이력 DB 를 열 수 없음 | 메모리 저장으로 계속 동작, `system.degraded` | 원인 해결 후 재시작 |
| 디스크 부족 | 중요하지 않은 기록 중단 | 공간 확보 |
| 관리 API, Egress 리스너, 알림 대상, SIEM, 카나리 파일 등 선택 기능 시작 실패 | 해당 기능만 꺼지고 프록시는 동작. `ERROR` 로그와 `system.degraded`(SIEM 은 `error: siem ...`), `/admin/status` 의 `components` 에 표시되고 `ok` 가 `false`, `shield_degraded` 가 1 | `shield --check` 의 `error:` 줄 확인 |
| API 리스너, API TLS 인증서, 설정 파일 오류, 누구나 쓸 수 있는 설정 파일 | 기동하지 않음 | 로그 확인 |
| 서비스 비정상 종료 | systemd 가 5초 후 재시작(`Restart=on-failure`). 차단 상태는 DB 에서 복원 | 로그 확인 |
| Shield 서버 전체 장애 | 요청이 전달되지 않음. 내장 이중화 없음 | [deployment-ha.md](deployment-ha.md) |

모델 서버를 클라이언트에 직접 노출하여 장애를 우회하지 마십시오. 노출하면 검사 없이 사용됩니다.

## 11. 정기 점검 체크리스트

### 매일

| 점검 | 명령 |
|---|---|
| 서비스 상태 | `systemctl is-active shield`, `shield status` |
| 저장·구성 요소 상태 | `/admin/status` 의 `ok`, `components`, `history.mode`, `siem[]` |
| 기동·운영 오류 로그 | `journalctl -u shield --since yesterday \| grep '"level":"ERROR"'` |
| 차단 현황과 고위험 이벤트 | `shield blocks`, `shield events --since 24h --severity high` (`critical` 도 확인) |
| 디스크 여유 | `df -h /var/lib/shield` |

### 매월

| 점검 | 방법 |
|---|---|
| 접속기록 점검 | `shield requests --since 30d --verdict block`, `--verdict redact` 등으로 차단·마스킹 내역과 비정상적인 사용(업무 시간 외, 특정 키의 급증)을 확인하고 점검 결과를 기록 |
| 감사 추적 점검 | [5.3](#53-감사-추적-관리자-접속기록-읽기): 비정상 접속, 거부된 요청, 해제 사유 확인 |
| 이벤트 점검 | `shield events --since 30d --type principal.quarantined` |
| 허용 대역 밖의 키 사용 | `shield events --since 30d --rule key_ip_not_allowed`: 있으면 키 유출 여부를 확인([9.2](#92-클라이언트-api-키)) |
| 관리자 토큰·API 키 만료일 | `grep -B3 'expires_at' /etc/shield/shield.yaml` |
| 인증서 만료일 | `openssl x509 -in /etc/shield/tls/cert.pem -noout -enddate` |
| 컴플라이언스 자체 점검 | `shield doctor --compliance --lang ko`. `FAIL` 0, `WARN`·`MANUAL` 사유 기록 |
| 이력 무결성 | `/admin/audit/verify`(보안 이벤트, 차단 이력, 감사 추적, 접속기록의 네 체인), 체크포인트 외부 보관([7.2](#72-체크포인트-외부-보관)) |
| 우회 차단 | 클라이언트 PC 에서 모델 서버 포트 접속 실패 확인 |

### 분기

| 점검 | 방법 |
|---|---|
| 계정·권한 검토 | `admin.tokens`, `auth.keys` 의 담당자·사용 여부와 키별 `allowed_ips` 확인, 불필요한 항목 삭제. SSO 를 쓰면 `admin.jwt.revoked` 에서 만료가 지난 항목 정리 |
| 백업 복구 시험 | 시험 서버에 [8.3](#83-복구-root--변경) 수행 |
| 버전·취약점 | 설치본의 `shield --version` 과 공급자의 보안 공지 확인. `cargo audit bin <바이너리 경로>` 를 사용할 수 있는 환경에서는 의존성 점검 |
| 검수 재수행 | 변경이 있었다면 [acceptance-test.md](acceptance-test.md) 의 관련 항목 재시험 |

`<바이너리 경로>` 는 `command -v shield` 의 출력입니다. `cargo audit` 는 별도 설치와 취약점 DB 반입이 필요합니다.
