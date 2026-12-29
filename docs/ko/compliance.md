# 컴플라이언스 대응

이 문서는 LLM Shield 의 기능이 국내 개인정보보호·정보보호 요구사항의 어느 항목에 대응하는지, 그리고 그 근거 자료(증적)를 어떻게 수집하는지 설명합니다. 대상 독자는 도입을 검토하는 정보보호 담당자와 내부 감사 담당자입니다.

## 1. 이 문서의 성격

- 이 문서와 `shield doctor --compliance` 는 **자체 점검 보조 자료**입니다. 인증서나 법률 자문이 아닙니다.
- 요구사항 충족 여부의 최종 판단은 고객사의 정보보호 조직과 심사 기관이 합니다.
- 법령·고시·인증기준의 조문은 요약하지 않고 조항 이름만 적었습니다. 정확한 요구 내용은 원문을 확인하십시오.
- 제품이 보유하지 않은 인증과 제약은 [5장](#5-보유하지-않은-인증과-제약)에 적었습니다. 검토 시 먼저 확인하십시오.

## 2. 자체 점검 도구

```sh
shield doctor --compliance --config /etc/shield/shield.yaml --lang ko
shield doctor --compliance --config /etc/shield/shield.yaml --json > compliance-report.json
```

| 항목 | 내용 |
|---|---|
| 점검 대상 | 설정 파일과, 명령을 실행한 호스트(파일 권한, 소유자, 환경변수, 로컬 포트). 실행 중인 Shield 는 조회하지 않습니다. |
| 언어 | `--lang ko` 또는 `--lang en`. 생략하면 `messages.language: ko` 이거나 `LANG` / `LC_ALL` 이 `ko` 로 시작할 때 한국어입니다. |
| 판정 | `PASS`, `WARN`(권고 미충족), `FAIL`(필수 미충족), `MANUAL`(설정으로 확인할 수 없어 수동 확인 필요), `N/A`(해당 없음) |
| 종료 코드 | `FAIL` 이 하나라도 있으면 1, 없으면 0 |
| 출력 | 영역별 점검 결과, PASS 가 아닌 항목의 확인 내용과 조치 방법(바꿀 설정 키와 예시 값), 근거 기준별 항목 목록, 합계 |

유의 사항:

- 설정 파일을 기준으로 판정합니다. 재시작이 필요한 설정을 바꾼 뒤 재시작하지 않았다면 실행 중인 상태와 다를 수 있습니다.
- `SHIELD_ADMIN_TOKEN`, `SHIELD_ALLOW_CORE_DUMPS` 는 점검 명령을 실행한 셸의 환경변수를 읽습니다. 서비스의 환경과 같은지 확인하십시오.
- 기본 설정(`shield init`)은 `LOG-02` 가 FAIL 입니다(요청 기록 보존 90일). `shield init --profile enterprise` 로 만든 설정은 FAIL 이 없도록 생성됩니다. 남는 WARN / MANUAL 항목은 SIEM 주소처럼 생성 시점에 알 수 없는 값입니다.

## 3. 점검 항목 (32개)

판정 기준은 요약입니다. 정확한 판정 사유와 조치 방법은 도구 출력의 "확인 내용", "조치 방법"을 따르십시오.

### 3.1 전송 구간 보호

| ID | 항목 | PASS 조건(요약) | 관련 설정 | 근거 |
|---|---|---|---|---|
| TLS-01 | API 수신 구간 TLS 암호화 | `tls.enabled`. 루프백 주소에서 TLS 없이 수신하면 WARN, 그 밖의 주소에서 TLS 가 없으면 FAIL | `tls`, `listen.api` | 개인정보의 안전성 확보조치 기준 제7조(개인정보의 암호화), ISMS-P 2.7.1 암호정책 적용, ISMS-P 2.10.5 정보전송 보안 |
| TLS-02 | 모델 서버(upstream) 구간 보호 | `upstream.url` 이 https 이거나 루프백 호스트. 다른 호스트로 평문 http 이면 WARN | `upstream.url` | 위와 같음 |

### 3.2 인증 및 접근통제

| ID | 항목 | PASS 조건(요약) | 관련 설정 | 근거 |
|---|---|---|---|---|
| AUTH-01 | 클라이언트 인증 | `auth.required` 이고 유효한 API 키, `auth.jwt`, 필수 mTLS 중 하나 이상. 아니면 FAIL | `auth`, `tls.client_ca` | 개인정보의 안전성 확보조치 기준 제5조(접근 권한의 관리), 제6조(접근통제), ISMS-P 2.5.3 사용자 인증 |
| AUTH-02 | API 키 유효기간 설정 | 사용 중인 모든 키에 `expires_at`. 없으면 WARN | `auth.keys[].expires_at` | ISMS-P 2.5.4 비밀번호 관리, ISMS-P 2.5.6 접근권한 검토 |
| AUTH-03 | 요청 속도 제한 적용 | 키별·IP별 제한이 0 이 아님 | `inbound.rate_limit` | ISMS-P 2.6.2 정보시스템 접근 |
| AUTH-04 | API 키 접속 위치 제한 | API 수신이 루프백, 또는 `inbound.ip_allow` 지정, 또는 활성 키 전부에 `allowed_ips`. 어느 주소에서나 쓸 수 있는 키가 있으면 WARN(키 ID 표시) | `auth.keys[].allowed_ips`, `inbound.ip_allow` | 개인정보의 안전성 확보조치 기준 제6조(접근통제), ISMS-P 2.6.1 네트워크 접근, ISMS-P 2.6.2 정보시스템 접근 |
| ADM-01 | 관리자 API 노출 범위 | 관리자 수신 없음, 루프백, 또는 `admin.tls` 사용. 루프백이 아닌 주소에서 TLS 가 없으면 FAIL | `listen.admin`, `admin.tls` | 개인정보의 안전성 확보조치 기준 제6조(접근통제), ISMS-P 2.6.2 정보시스템 접근, ISMS-P 2.6.6 원격접근 통제 |
| ADM-02 | 관리자 접속 IP 제한 | 루프백, `admin.allowed_ips` 지정, 또는 관리자 mTLS | `admin.allowed_ips` | 위와 같음 |
| ADM-03 | 관리자 개인별 계정 사용 | 만료되지 않은 서로 다른 토큰 2개 이상. 토큰 1개 또는 `SHIELD_ADMIN_TOKEN` 사용이면 WARN | `admin.tokens` | 개인정보의 안전성 확보조치 기준 제5조(접근 권한의 관리), ISMS-P 2.5.1 사용자 계정 관리, ISMS-P 2.5.2 사용자 식별 |
| ADM-04 | 직무 분리(관리자 역할 구분) | `admin` 토큰과 별도의 `operator` 또는 `auditor` 토큰 | `admin.tokens[].role` | ISMS-P 2.2.2 직무 분리, ISMS-P 2.5.5 특수 계정 및 권한 관리 |
| ADM-05 | 관리자 토큰 유효기간 설정 | 모든 토큰에 미래 시점의 `expires_at` | `admin.tokens[].expires_at` | ISMS-P 2.5.4 비밀번호 관리, ISMS-P 2.5.6 접근권한 검토 |
| ADM-06 | 관리자 다중 인증(2단계 인증) | 미만료 토큰 전부에 일회용 코드(`totp_secret_file`), SSO 사용 시 `admin.jwt.require_amr` 지정. 없으면 루프백 수신은 MANUAL(서버 로그인 단계의 2단계 인증을 수동 확인), 그 밖의 주소는 WARN | `admin.tokens[].totp_secret_file`, `admin.jwt.require_amr` | 개인정보의 안전성 확보조치 기준 제6조(접근통제), ISMS-P 2.5.3 사용자 인증, ISMS-P 2.6.6 원격접근 통제 |
| ADM-07 | 웹 콘솔 무활동 자동 로그아웃 | 웹 콘솔 사용 시 `admin.console.idle_minutes` 가 1 ~ 30. 30 초과는 WARN, 0(사용 안 함)은 FAIL. 콘솔을 쓰지 않으면 N/A | `admin.console.idle_minutes` | 개인정보의 안전성 확보조치 기준 제6조(접근통제), ISMS-P 2.6.2 정보시스템 접근 |

### 3.3 로그 및 접속기록

| ID | 항목 | PASS 조건(요약) | 관련 설정 | 근거 |
|---|---|---|---|---|
| LOG-01 | 보안 이벤트 1년 이상 보관 | `events_days >= 365`. 미만이면 FAIL. `history.max_db_mb` 를 쓰면 조기 삭제 가능성 때문에 WARN | `history.retention.events_days` | 개인정보의 안전성 확보조치 기준 제8조(접속기록의 보관 및 점검), ISMS-P 2.9.4 로그 및 접속기록 관리 |
| LOG-02 | 요청(접속) 기록 1년 이상 보관 | `request_log_days >= 365`. 기본값 90 은 FAIL | `history.retention.request_log_days` | 위와 같음 |
| LOG-03 | 기록의 위·변조 확인 및 영속 저장 | 이력 DB 가 파일 기반 SQLite 또는 PostgreSQL. 메모리 DB 등은 FAIL | `history.url` | 위와 같음 |
| LOG-04 | 보안 이벤트 외부 전송 | `siem.targets` 또는 `notify.targets` 1개 이상 | `siem`, `notify` | ISMS-P 2.9.4 로그 및 접속기록 관리, ISMS-P 2.9.5 로그 및 접속기록 점검, ISMS-P 2.11.3 이상행위 분석 및 모니터링 |
| LOG-05 | 관리자 접속기록 외부 전송 | `siem.admin_audit` 이고, `admin.audit` 유형을 `min_severity` 제한 없이 받는 대상이 있음 | `siem.targets[].types`, `min_severity` | 위와 같음 |
| LOG-06 | 시각 동기화 | 항상 MANUAL (NTP / chrony 확인) | (호스트) | ISMS-P 2.9.6 시간 동기화 |
| LOG-07 | 요청(접속) 기록 외부 전송 | `siem.access_log` 이고, `request.log` 유형을 `min_severity` 제한 없이 받는 대상이 있음 | `siem.access_log` | 개인정보의 안전성 확보조치 기준 제8조(접속기록의 보관 및 점검), ISMS-P 2.9.4, ISMS-P 2.9.5 |

### 3.4 개인정보 및 기밀 보호

| ID | 항목 | PASS 조건(요약) | 관련 설정 | 근거 |
|---|---|---|---|---|
| DATA-01 | 요청 내 고유식별정보(주민등록번호) 유출 방지 | `inbound.dlp` 사용, `rrn` 이 `block` 또는 `redact`, `roles` 에 `user` 포함, shadow 모드 아님 | `inbound.dlp` | 개인정보 보호법 제24조의2(주민등록번호 처리의 제한), 개인정보 보호법 제29조(안전조치의무) |
| DATA-02 | 응답 내 개인정보 유출 방지 | `response_dlp.enabled` 이고 `rrn` 이 `redact` 또는 `block`. 꺼져 있으면 FAIL | `response_dlp` | 위와 같음 |
| DATA-03 | 저장 원문 암호화 | `history.store_raw: false`, 또는 true 이면서 `raw_encryption_key_file` 지정. 키 파일 없이 true 인 설정은 설정 오류로 거부되어(`shield --check`) 기동하지 않습니다 | `history.store_raw` | 개인정보의 안전성 확보조치 기준 제7조(개인정보의 암호화), ISMS-P 2.7.1 암호정책 적용 |
| DATA-04 | 설정·키 파일 접근권한 | 설정 파일 0600, 데이터 디렉터리 0700, 키 파일 0600. 설정 파일의 소유자는 root, 서비스 계정(설치된 `shield.service` 의 `User=`), 점검 실행 계정 중 하나 | (파일 권한) | ISMS-P 2.7.2 암호키 관리, ISMS-P 2.6.2 정보시스템 접근 |

### 3.5 보안 정책 운영, 네트워크, 시스템

| ID | 항목 | PASS 조건(요약) | 관련 설정 | 근거 |
|---|---|---|---|---|
| POL-01 | 공격 차단 모드 운영 | `mode: enforce` 이고 `inbound.action: block`. shadow / alert 는 WARN, off 는 FAIL | `mode`, `inbound.action` | ISMS-P 2.10.1 보안시스템 운영 |
| POL-02 | 검사 실패 시 차단(fail-closed) | `failure_policy: closed` | `failure_policy` | 위와 같음 |
| POL-03 | 자동 차단 적용 | `auto_block.mode: enforce` | `auto_block.mode` | ISMS-P 2.11.3 이상행위 분석 및 모니터링 |
| NET-01 | 모델 서버 우회 접근 차단 | 모델 서버 포트가 루프백이 아닌 주소에서 응답하지 않음. 응답하면 WARN, 확인할 수 없으면 MANUAL | (호스트, 방화벽) | ISMS-P 2.6.1 네트워크 접근 |
| NET-02 | 모델 서버의 외부 통신 통제 | `listen.egress` 설정 | `listen.egress`, `egress` | ISMS-P 2.6.7 인터넷 접속 통제 |
| SYS-01 | root 계정 미사용 | 설정 파일과 데이터 디렉터리의 소유자가 root 가 아님 | (파일 소유자) | ISMS-P 2.5.5 특수 계정 및 권한 관리 |
| SYS-02 | 코어 덤프 비활성화 | `SHIELD_ALLOW_CORE_DUMPS` 미설정 | (환경변수) | ISMS-P 2.10.1 보안시스템 운영 |
| SYS-03 | 배포물 무결성 및 취약점 점검 | 항상 MANUAL (체크섬·빌드 출처 검증, `cargo audit bin`) | (배포물) | ISMS-P 2.10.8 패치관리, ISMS-P 2.11.2 취약점 점검 및 조치 |

## 4. 요구사항별 대응

### 4.1 개인정보의 안전성 확보조치 기준

| 조항 | Shield 가 제공하는 것 | 관련 설정 / 점검 항목 | 증적과 수집 방법 |
|---|---|---|---|
| 제5조(접근 권한의 관리) | API 키별 허용 모델·허용 도구·만료일. 관리자 토큰의 개인별 발급, 역할(`admin` / `operator` / `auditor`), 만료일. 인증 실패 누적 시 자동 차단(`auto_block.auth_failure_threshold`, 기본 10회), 관리자 API 는 60초 내 10회 실패 시 잠금(60초에서 최대 15분). 설정 변경은 `system.config_reload` 이벤트로 기록(변경된 키 이름만, 값은 기록하지 않음) | `auth.keys`, `admin.tokens` / AUTH-01, AUTH-02, ADM-03, ADM-04, ADM-05 | 설정 파일(키와 토큰은 SHA-256 해시만 저장), `GET /admin/whoami`, `shield events --type system.config_reload`, `GET /admin/audit/access-log` |
| 제6조(접근통제) | 접속 허용 IP(`inbound.ip_allow`, `ip_deny`), 인증(API 키, JWT, mTLS), 허용 경로 목록, 속도 제한, 반복 공격자 자동 차단. 관리자 API 는 기본 루프백 전용이며 접속 IP 제한(`admin.allowed_ips`, 토큰별 `allowed_ips`)과 TLS / mTLS 를 지원. 요청이 없는 관리자 연결은 자동 종료. API 키별 접속 허용 대역(`auth.keys[].allowed_ips`). 웹 콘솔은 무활동 시 자동 로그아웃하고 2단계 인증 세션을 종료하며, 2단계 인증 세션은 서버에서 최대 `admin.mfa.session_minutes` 동안만 유효. 중복 접속 방지(`admin.mfa.single_session`) | `inbound`, `auth.keys`, `admin`, `auto_block` / AUTH-01, AUTH-03, AUTH-04, ADM-01, ADM-02, ADM-06, ADM-07, POL-03 | `shield doctor`, `shield blocks`, `shield events --type inbound.blocked` |
| 제7조(개인정보의 암호화) | 전송 구간 TLS 1.2 / 1.3 (AEAD 암호 스위트만). API 키와 관리자 토큰은 SHA-256 해시로만 저장. 원문 보관(`history.store_raw`)은 AES-256-GCM 으로 암호화. 요청·응답의 주민등록번호 등은 DLP 로 차단 또는 마스킹 | `tls`, `history.raw_encryption_key_file`, `inbound.dlp`, `response_dlp` / TLS-01, TLS-02, DATA-01, DATA-02, DATA-03, DATA-04 | 설정 파일, 외부 TLS 점검 도구의 결과, `shield doctor --compliance` |
| 제8조(접속기록의 보관 및 점검) | 모든 API 요청의 접속기록(식별자: API 키 ID·사용자 ID, 일시, 접속지 IP, 수행 내용: 경로·모델·판정·HTTP 상태). 보존기간 설정. 관리자 요청의 접속기록(`admin_access_log`). 보안 이벤트·차단 이력·관리자 접속기록·**요청(접속) 기록**은 해시 체인(HMAC-SHA-256)과 서명된 체크포인트로 위·변조를 탐지 | `history.retention`, `siem.access_log`, `siem.admin_audit` / LOG-01 ~ LOG-07 | `shield requests --since 30d --json`, `GET /admin/audit/access-log`, `GET /admin/audit/verify` |

제8조 관련 유의 사항:

- **요청(접속) 기록(`request_log`)도 해시 체인 대상입니다**(이력 DB 스키마 5 부터). 행의 수정, 삭제, 순서 변경, 위조 삽입, 끝부분 절단을 `GET /admin/audit/verify` 가 검출합니다([operations.md 7.1](operations.md#71-무결성-검증)). 한 번 기록된 접속기록은 변경하지 않습니다.
- 다만 다음은 체인만으로 막지 못하므로 외부 전송(`siem.access_log: true`, LOG-07)과 체크포인트의 외부 보관을 함께 적용하십시오. (1) DB 파일과 체인 키·체크포인트 파일을 모두 쓸 수 있는 사람(서버의 root)은 전체를 이전 시점으로 되돌릴 수 있습니다. (2) 스키마 4 이하에서 업그레이드하기 전에 쓰인 접속기록은 체인에 포함되지 않습니다(건수만 `legacy_unchained` 로 표시). (3) 부하나 디스크 부족으로 기록되지 못한 요청은 체인에 없습니다(건수는 `shield_history_request_log_dropped_total`).
- 접속기록에는 프롬프트와 응답 내용을 남기지 않습니다. 따라서 "처리한 정보주체 정보"는 Shield 의 접속기록만으로는 식별할 수 없습니다. 이 항목이 필요하면 업무 시스템(클라이언트) 측 기록과 요청 ID(`x-request-id` 응답 헤더)로 연계하십시오.
- 접속기록의 정기 점검(월 1회 이상 등)은 운영 절차입니다. [operations.md](operations.md) 의 정기 점검 체크리스트를 참조하십시오.

### 4.2 ISMS-P 인증기준

| 통제 항목 | Shield 가 제공하는 것 | 점검 항목 |
|---|---|---|
| 2.2.2 직무 분리 | 관리자 토큰 역할 분리: 변경 권한(`admin`), 일상 운영(`operator`), 조회 전용(`auditor`) | ADM-04 |
| 2.5.1 사용자 계정 관리, 2.5.2 사용자 식별 | 관리자 토큰을 사람별로 발급하고 ID 를 감사 추적에 기록. API 키 ID, 사용자 ID(서명 헤더·JWT·mTLS)를 접속기록에 기록 | ADM-03 |
| 2.5.3 사용자 인증 | API 키, JWT, mTLS, 인증 실패 제한. 관리자: 토큰 + 일회용 코드(2단계 인증), SSO(만료 전 차단 목록, 토큰 최대 수명), 세션 종료와 중복 접속 방지, 이전 접속 표시 | AUTH-01, ADM-06 |
| 2.5.4 비밀번호 관리, 2.5.6 접근권한 검토 | 키와 토큰의 만료일, 해시 저장, 무중단 교체(`shield reload`) | AUTH-02, ADM-05 |
| 2.5.5 특수 계정 및 권한 관리 | 비특권 계정(`shield`)으로 실행, 관리자 역할 구분 | ADM-04, SYS-01 |
| 2.6.1 네트워크 접근 | 모델 서버 우회 접근 점검, API 키별 접속 허용 대역 | NET-01, AUTH-04 |
| 2.6.2 정보시스템 접근, 2.6.6 원격접근 통제 | 관리자 API 루프백 기본, 접속 IP 제한, TLS / mTLS, 속도 제한, 파일 권한 점검, 웹 콘솔 무활동 자동 로그아웃 | AUTH-03, AUTH-04, ADM-01, ADM-02, ADM-07, DATA-04 |
| 2.6.7 인터넷 접속 통제 | Egress Guard: 모델 서버의 외부 통신을 기본 차단하고 허용 목록만 통과 | NET-02 |
| 2.7.1 암호정책 적용, 2.7.2 암호키 관리 | TLS, AES-256-GCM 저장 암호화, 키 파일 권한 점검 | TLS-01, TLS-02, DATA-03, DATA-04 |
| 2.9.4 로그 및 접속기록 관리, 2.9.5 로그 및 접속기록 점검 | 보안 이벤트·접속기록·관리자 접속기록 보관, 네 기록 모두의 해시 체인 검증, SIEM 전송, 조회 명령 | LOG-01 ~ LOG-05, LOG-07 |
| 2.9.6 시간 동기화 | 호스트 시각을 사용(UTC 로 기록). 동기화는 호스트에서 구성 | LOG-06 |
| 2.10.1 보안시스템 운영 | 차단 모드 운영, 검사 실패 시 차단, 코어 덤프 비활성화 | POL-01, POL-02, SYS-02 |
| 2.10.5 정보전송 보안 | 클라이언트 구간과 모델 서버 구간의 TLS | TLS-01, TLS-02 |
| 2.10.8 패치관리, 2.11.2 취약점 점검 및 조치 | 배포물 체크섬과 빌드 출처 증명, 바이너리에 포함된 의존성 목록(`cargo audit bin` 으로 점검 가능), 오픈소스 목록(`THIRD-PARTY-LICENSES.md`) | SYS-03 |
| 2.11.3 이상행위 분석 및 모니터링 | 공격 탐지 이벤트, 자동 차단, 웹훅·SIEM 실시간 전송 | LOG-04, LOG-05, POL-03 |

### 4.3 OWASP Top 10 for LLM Applications (2025)

| 항목 | 대응 수준 | Shield 의 대응 |
|---|---|---|
| LLM01 Prompt Injection | 대응 | 정규화(인코딩·유니코드 우회 해제) 후 규칙 탐지, 도구 결과·문서·이미지·음성 안의 지시문 검사, 특수 토큰 무력화, 누적 위험 점수, 선택적 가드 모델 연동. 규칙·모델 기반 탐지이므로 모든 변형을 막는다고 보장하지 않습니다. |
| LLM02 Sensitive Information Disclosure | 대응 | 응답 DLP(개인정보·비밀 값·카나리 토큰), 요청 DLP(`inbound.dlp`), 마크다운 이미지를 이용한 반출 차단 |
| LLM03 Supply Chain | 부분 대응 | 검사 모델 파일의 SHA-256 고정 검증, 배포물 체크섬·빌드 출처 증명, 모델 변조 징후 탐지(거부율 점검, `integrity_probe`). LLM 모델 파일 자체의 출처 검증은 범위 밖입니다. |
| LLM04 Data and Model Poisoning | 미대응 | 학습 데이터와 파인튜닝 과정은 범위 밖입니다. 서빙 중인 모델이 교체된 징후만 `integrity_probe` 로 탐지합니다. |
| LLM05 Improper Output Handling | 부분 대응 | 응답의 스크립트·터미널 제어 문자·위험 코드 패턴 탐지와 차단(기본은 경보). 응답을 사용하는 업무 시스템의 출력 처리는 해당 시스템의 책임입니다. |
| LLM06 Excessive Agency | 부분 대응 | 도구 호출 가드(선언하지 않은 도구 호출 차단, 인자 검사, 에이전트 설정 파일 쓰기 차단), Egress Guard. 도구 실행 자체는 업무 시스템에서 일어납니다. |
| LLM07 System Prompt Leakage | 대응 | 시스템 프롬프트 추출 시도 탐지(요청), 시스템 프롬프트 유출 탐지와 카나리 토큰(응답) |
| LLM08 Vector and Embedding Weaknesses | 부분 대응 | 임베딩 요청 검사와 한도. 벡터 DB 와 검색 파이프라인은 범위 밖입니다. |
| LLM09 Misinformation | 미대응 | 응답의 사실 여부는 검사하지 않습니다. |
| LLM10 Unbounded Consumption | 대응 | 속도 제한, 토큰 할당량(일·월), `max_tokens` 상한, 동시 요청·연결 제한, 스트림 시간 제한, 반복 출력 차단 |

### 4.4 금융권 AI 에이전트 보안 평가기준

금융보안원 「금융분야 AI 에이전트 보안 평가기준」(2026-10, 17개 항목)과 「금융 AI 안전성·신뢰성 평가 프레임워크」(2026-08)의 항목별 대응, 범위 밖 항목, 제출할 수 있는 증적은 [finance-ai-agent.md](finance-ai-agent.md)에 정리했습니다.

## 5. 보유하지 않은 인증과 제약

검토 시 다음을 전제로 판단하십시오.

| 구분 | 내용 |
|---|---|
| CC 인증, GS 인증 | 보유하지 않습니다. |
| 암호모듈 검증(KCMVP) | 검증필 암호모듈을 사용하지 않습니다. 국산 알고리즘(ARIA, SEED, LEA)을 지원하지 않습니다. TLS 는 rustls(aws-lc-rs) 구현으로 TLS 1.2 / 1.3, AEAD 암호 스위트(AES-GCM, ChaCha20-Poly1305)만 사용합니다. 키 교환은 양자내성(PQC) 하이브리드 X25519MLKEM768(ML-KEM-768 + X25519)을 우선하고, 지원하지 않는 상대와는 ECDHE(X25519, P-256, P-384)를 사용합니다. 서명(인증서)은 기존 방식이며 양자내성 서명은 없습니다. Shield 가 쓰는 AWS-LC 빌드는 FIPS 검증 모듈이 아닙니다. 저장 암호화는 AES-256-GCM, 해시는 SHA-256, 이력 체인은 HMAC-SHA-256 입니다. |
| 인증정보 저장 | API 키와 관리자 토큰은 솔트 없는 SHA-256 해시로 저장합니다. 충분히 긴 무작위 값을 전제로 한 방식이므로, `shield init` 이 생성한 값이나 동등한 무작위 값을 사용하십시오. 사람이 정한 짧은 문자열을 키로 쓰지 마십시오. |
| 관리 화면 | 명령줄(`shield ...`)과 관리자 API 로 운영합니다. 웹 콘솔은 선택 기능이며(기본 꺼짐) 조회와 차단·해제·리로드만 제공합니다. 켜는 경우 관리자 PC 의 브라우저가 관리 경로에 포함되므로 [admin-security.md 11.4](admin-security.md#114-운영-시-유의-사항) 의 유의 사항을 검토하십시오. |
| 관리자 인증 | 비밀번호 로그인이 없습니다. 토큰(Bearer) 방식이며, 토큰별 일회용 코드(TOTP)로 2단계 인증을 적용할 수 있고, 사내 인증 서버가 발급한 JWT(SSO)를 받을 수 있습니다. 선택적으로 mTLS 를 함께 씁니다. SAML·LDAP 직접 연동과 FIDO2 는 없습니다([admin-security.md](admin-security.md)). |
| 이중화 | 인스턴스 사이에 공유되는 것은 차단 상태와 사용량(속도 제한, 할당량, 위험 점수)입니다(`cluster` 설정 시). 이력 DB 와 감사 체인은 인스턴스별입니다. [deployment-ha.md](deployment-ha.md) 를 참조하십시오. |
| 접속기록 | 요청(접속) 기록은 스키마 5 부터 해시 체인 대상입니다. 업그레이드 전에 쓰인 기록은 포함되지 않습니다([4.1](#41-개인정보의-안전성-확보조치-기준) 유의 사항). 프롬프트 내용은 기록하지 않습니다. |
| 설치 패키지 | RPM / DEB 와 오프라인 설치기는 Rocky Linux 9·10, Ubuntu 22.04·24.04, Debian 12 컨테이너(arm64)에서 설치 절차대로 확인했습니다(Rocky Linux 8 은 systemd 제외). OrbStack 머신(실제 systemd, 리눅스 VM 커널)에서 x86_64 Rocky Linux 9·Ubuntu 24.04(Rosetta 로 실행한 x86_64 사용자 영역)와 systemd 239 의 Rocky Linux 8 에 설치해 firewalld, nftables 커널 차단, 머신 재시작 후 자동 기동도 확인했습니다. SELinux, 커널 자체의 재부팅, 실제 x86_64 장비는 확인하지 않았으므로 납품 장비에서의 설치 검증이 필요합니다([README.md 4장](README.md#4-문서-작성-시-확인-범위)). |
| 탐지 한계 | 규칙·모델 기반 탐지는 오탐과 미탐이 있습니다. 이미지·음성의 적대적 변형은 약화할 뿐 제거하지 못합니다. 상세는 [README.md](README.md) 의 한계 항목을 참조하십시오. |

## 6. 감사 증적 수집 절차

관리자 API 를 쓰는 명령은 관리자 토큰이 필요합니다. 조회만 하는 감사 담당자에게는 `auditor` 역할의 토큰을 발급하십시오([admin-security.md](admin-security.md)).

| 증적 | 명령 | 비고 |
|---|---|---|
| 자체 점검 결과 | `shield doctor --compliance --config /etc/shield/shield.yaml --json > compliance-report.json` | 실행 일시와 버전이 포함됩니다 |
| 제품 버전 | `shield --version` | |
| 접속기록(기간별) | `shield requests --since 30d --limit 10000 --json > requests.json` | `--user`, `--key`, `--ip`, `--verdict`, `--status` 로 좁힐 수 있습니다 |
| 보안 이벤트 | `shield events --since 30d --limit 10000 --json > events.json` | 증적 발췌는 마스킹되어 있습니다 |
| 차단 현황과 사유 | `shield blocks --json`, `shield why <대상>` | |
| 관리자 접속기록 | 관리자 API `GET /admin/audit/access-log?limit=500` | 거부된 요청은 `query` 가 `denied` 로 시작합니다 |
| 이력 무결성 검증 | 관리자 API `GET /admin/audit/verify` | 이벤트, 차단 이력, 관리자 접속기록, 요청(접속) 기록의 해시 체인을 다시 계산합니다 |
| 현재 토큰의 권한 | 관리자 API `GET /admin/whoami` | 역할과 허용 작업 목록 |
| 오픈소스 구성요소 | 배포물의 `THIRD-PARTY-LICENSES.md` | 이름, 버전, 라이선스 |
| 알려진 취약점 점검 | `cargo audit bin /usr/bin/shield` (점검 장비에서) | 바이너리에 포함된 의존성 목록을 사용합니다 |

관리자 API 호출 예(관리자 API 가 루프백에서 수신하는 경우, Shield 서버에서 실행):

```sh
curl -s -H "Authorization: Bearer $(cat /etc/shield/secrets/auditor-token)" \
  http://127.0.0.1:9000/admin/audit/verify
```

토큰 값을 명령 이력이나 문서에 남기지 마십시오. 위 예처럼 파일에서 읽어 전달하십시오.
