# LLM Shield 한국어 문서 안내

이 문서는 LLM Shield(실행 파일 이름 `shield`)의 개요와 문서 구성을 설명합니다. 대상 독자는 제품을 설치·운영하는 인프라 담당자와 도입을 검토하는 정보보호 담당자입니다. 제품이 하는 일, 배치 위치, 용어, 그리고 제품이 하지 않는 일을 먼저 확인하십시오.

제품 버전은 `shield --version` 의 출력으로 확인합니다.

## 1. 제품 개요

LLM Shield 는 사내(on-prem) LLM 서버 앞에 두는 보안 리버스 프록시입니다. 클라이언트는 LLM 서버 대신 Shield 에 접속합니다. Shield 는 다음 일을 합니다.

- 요청을 검사하여 프롬프트 인젝션, 탈옥 시도, 프로토콜 공격, 자원 남용을 차단합니다.
- 응답을 검사하여 개인정보, 비밀 값, 카나리 토큰, 시스템 프롬프트 유출 등을 마스킹하거나 차단합니다.
- 이미지, 음성, 문서 파일을 Shield 내부에서 검사한 뒤, 검사한 내용만 모델에 전달합니다.
- 보안 이벤트를 위·변조 확인이 가능한 이력 DB(해시 체인)에 기록하고, 지정한 수신처로 알립니다.

### 1.1 배치 위치

```
  [클라이언트 / 업무 시스템]
            |
            |  HTTPS  8443 (API)
            v
  +-----------------------------+        syslog / webhook      +----------------+
  |  LLM Shield (shield)        | ---------------------------> | SIEM / 수신처  |
  |   관리 API 127.0.0.1:9000   |                              +----------------+
  |   이력 DB /var/lib/shield   |
  +-----------------------------+
            |
            |  HTTP 또는 HTTPS (예: 127.0.0.1:11434)
            v
  [LLM 서버: Ollama / vLLM / llama.cpp / TGI / LM Studio / SGLang 등]
```

- 클라이언트가 LLM 서버에 직접 접속할 수 있으면 Shield 의 보호를 받지 못합니다. 반드시 우회 경로를 차단하십시오([install.md](install.md#7-우회-차단-필수)).
- LLM 서버의 외부 통신까지 통제하려면 Egress Guard(`listen.egress`)를 별도로 구성합니다. 방화벽 설정이 함께 필요합니다. 구성 방법은 [deploy/egress/README.md](../../deploy/egress/README.md)(영문)를 참조하십시오.

### 1.2 지원 LLM 서버와 API 경로

OpenAI 호환 API 를 제공하는 서버를 지원합니다(Ollama, vLLM, llama.cpp, TGI, LM Studio, SGLang 등).

| 구분 | 경로 | 조건 |
|---|---|---|
| OpenAI 호환 | `/v1/chat/completions`, `/v1/completions`, `/v1/embeddings`, `/v1/models` | 기본 |
| OpenAI Responses API | `/v1/responses`(및 조회·삭제·취소 경로) | `inbound.responses_api.enabled`(기본 사용), `inbound.allowed_paths` 에 `/v1/chat/completions` 포함 |
| Ollama 네이티브 | `/api/chat`, `/api/generate`, `/api/embed`, `/api/embeddings`, `/api/tags`, `/api/show`, `/api/ps`, `/api/version` | `upstream.flavor: ollama` 또는 `auto` |
| 상태 확인 | `/healthz` | 인증 없음 |

모델 관리 경로(`/api/pull`, `/api/delete`, `/api/create` 등)는 제공하지 않으며 차단합니다. 지원하지 않는 경로는 404 를 반환합니다.

### 1.3 검사 대상

| 대상 | 검사 내용 |
|---|---|
| 프롬프트(요청) | 메시지, 도구 정의와 도구 결과, `stop`, `metadata` 등 모델에 전달되는 모든 텍스트. base64, hex, URL, HTML 인코딩(여러 줄로 나누어 적었거나 hex 덤프 형태인 것 포함), ROT13, 전각·폭 없는 문자 등으로 감춘 내용은 풀어서 검사합니다. |
| 응답 | 본문, 스트리밍 조각, 도구 호출 인자. 개인정보, 비밀 값, 카나리, 시스템 프롬프트 유출, 마크다운 이미지를 이용한 반출, 위험 코드를 검사합니다. |
| 이미지 | PNG, JPEG, GIF, WebP, BMP, TIFF. 문자 인식(OCR) 후 동일한 규칙으로 검사하고 재인코딩한 이미지를 전달합니다. 기본 인식 언어는 한국어, 영어, 중국어, 일본어입니다. |
| 음성 | WAV, MP3, FLAC, Ogg(Vorbis/FLAC), M4A/MP4(AAC-LC, ALAC), ADTS AAC. 최대 120초. 음성 인식 후 검사합니다. |
| 문서 | PDF, Word·Excel·PowerPoint, OpenDocument, RTF, HWP/HWPX, 전자우편(`.msg`, `.eml`), 텍스트 파일. 숨김 텍스트와 매크로 등 능동 콘텐츠를 확인합니다. |

검사할 수 없는 항목은 전달하지 않고 거부합니다. 이미지·음성·문서(스캔 문서) 검사에는 별도의 모델 파일(약 1 GB)이 필요합니다([install.md](install.md#55-모델-파일-확인-root)).

## 2. 핵심 기능 요약

| 기능 | 내용 | 기본값 / 설정 |
|---|---|---|
| 공격 차단 | 규칙·구조 기반 탐지 후 403 `request_blocked` | `inbound.action: block`, `mode: enforce` |
| 응답 DLP | 개인정보·비밀 값 마스킹 또는 차단 | `response_dlp` |
| 요청 DLP | 요청에 든 개인정보·인증정보·지정 키워드를 모델에 전달하기 전에 차단·마스킹. 403 `sensitive_data_blocked` | `inbound.dlp` (기본 꺼짐, enterprise 프로필 켜짐) |
| 차단 안내 문구 | 차단 시 사용자에게 보이는 문구(한국어)와 문의처 | `messages` |
| 미디어 검사 | 이미지·음성·문서를 내부에서 검사 | `inbound.media` |
| 인증 | API 키(키별 허용 모델·만료일·접속 허용 대역), mTLS, JWT | `auth`, `auth.keys[].allowed_ips` |
| 속도·사용량 제한 | 키·사용자·IP 별 분당 요청 수, 토큰 할당량 | `inbound.rate_limit`, `inbound.quota` |
| 자동 차단 | 위반이 누적된 대상(IP, API 키, 사용자)을 단계적으로 차단 | `auto_block` |
| 이력 | 보안 이벤트, 차단 이력, 감사 추적, 접속기록을 해시 체인으로 보관(위·변조 검증) | `history`, `GET /admin/audit/verify` |
| 접속기록 | API 요청 1건당 1건(누가, 언제, 어디서, 어떤 경로·모델, 결과). 프롬프트 내용은 남기지 않음. 한 번 기록되면 바뀌지 않음 | `history.retention.request_log_days`, `shield requests` |
| 알림·연동 | webhook, syslog(CEF/JSON)로 이벤트·감사 추적·접속기록 전송 | `notify`, `siem` |
| 관리 | 관리 API, `shield` 명령, 역할(admin/operator/auditor), 2단계 인증과 세션 종료, SSO(만료 전 차단 목록), 웹 콘솔(선택, 무활동 자동 로그아웃), Prometheus | `admin`, `listen.admin` |
| 무중단 설정 반영 | `shield reload` 또는 SIGHUP | 일부 키는 재시작 필요 |
| 자체 점검 | `shield doctor --compliance` (32개 항목) | 인증이 아닌 점검 보조 도구 |

## 3. 문서 목록

| 문서 | 내용 |
|---|---|
| [install.md](install.md) | 설치(폐쇄망 포함), TLS 인증서, 우회 차단, 업그레이드·제거, 문제 해결 |
| [deployment-recipes.md](deployment-recipes.md) | 웹서버·CDN·로드밸런서 뒤 배치(nginx, Apache httpd, Tomcat, Cloudflare, HAProxy, Caddy, Traefik, Kubernetes, AWS ALB)와 공통 점검 항목 |
| [operations.md](operations.md) | 기동·정지, 상태 확인, 차단 해제, 이력·로그, 백업, 키·토큰 교체, 정기 점검 |
| [acceptance-test.md](acceptance-test.md) | 설치 검수(인수 시험) 절차서 |
| [admin-security.md](admin-security.md) | 관리자 계정·권한 |
| [data-protection.md](data-protection.md) | 개인정보·기밀 보호 |
| [siem.md](siem.md) | SIEM 연동 |
| [compliance.md](compliance.md) | 컴플라이언스 대응 |
| [finance-ai-agent.md](finance-ai-agent.md) | 금융권 AI 에이전트 보안 평가기준 대응 |
| [deployment-ha.md](deployment-ha.md) | 구성·이중화·용량 |

설정 순서: [install.md](install.md) 로 Shield 를 설치한 뒤, 앞에 웹서버나 CDN 을 두거나 Tomcat 의 업무 시스템을 연결하려면 [deployment-recipes.md](deployment-recipes.md) 의 "방법 선택" 표에서 해당 절을 따르십시오. 프록시를 두는 경우에는 Shield 의 `auto_block.trusted_proxies` 에 프록시 주소를 등록해야 클라이언트 주소가 올바르게 기록됩니다. 예제 설정 파일은 [deploy/proxy/](../../deploy/proxy/README.md)에 있습니다.

영문 원문은 [docs/INSTALL.md](../INSTALL.md), [docs/01](../01-overview-architecture.md) ~ [docs/10](../10-guard-model.md), 설정 전체 목록은 [config/shield.example.yaml](../../config/shield.example.yaml) 입니다. 설정 키는 이 파일에 있는 이름을 그대로 사용하십시오.

## 4. 문서 작성 시 확인 범위

이 문서의 명령과 결과는 개발 장비(macOS, arm64)에서 시험용 모델 서버를 두고 실제 실행 파일로 확인한 것과, 소스 코드 및 자동화 시험을 근거로 한 것입니다. 다음 사항은 확인되지 않았습니다. 도입 검토와 검수 시 직접 확인하십시오.

| 항목 | 상태 |
|---|---|
| RHEL / Rocky Linux / Ubuntu 설치 | 컨테이너(arm64)에서 [install.md 5장](install.md#5-폐쇄망-설치-절차-rhel-8-기준) 절차대로 확인했습니다. Rocky Linux 9·10, Ubuntu 22.04·24.04, Debian 12 에서 패키지 서명 확인, RPM / DEB 설치, systemd 기동(유닛의 보안 설정 포함), 자체 시험, 이전 빌드에서의 업그레이드(이력 DB 변환 포함), 제거까지 수행했고, Rocky Linux 9 에서는 네트워크가 없는 상태에서 오프라인 설치기로 설치했습니다. 같은 대상에서 단계별 절차와 `shield setup` 한 명령 경로를 모두 수행했고, 실행 파일만 설치한 호스트, 유닛의 준비 완료 통지(`Type=notify`), 설정 오류 시 종료 코드 78 과 재시작 안 함, 워치독에 의한 재시작, 리로드 중 유닛 상태도 실제 systemd(249·252·255·257)에서 확인했습니다. 이어서 OrbStack 머신(실제 systemd 가 PID 1 인 시스템 컨테이너, 리눅스 VM 의 실제 커널)에서 x86_64 Rocky Linux 9 와 Ubuntu 24.04(Rosetta 로 실행한 x86_64 사용자 영역), systemd 239 의 Rocky Linux 8(arm64·x86_64)에 설치해 서명 확인, 유닛 보안 설정을 포함한 기동, 자체 시험, 0.1.0 릴리즈에서의 업그레이드, 제거, firewalld, nftables 커널 차단, 머신 재시작 후 자동 기동과 차단 복원을 확인했습니다. RHEL 8 의 systemd 239 는 `ProtectKernelLogs`, `ProtectClock`, `ProtectHostname`, `ProtectProc` 를 무시합니다. **확인하지 않은 것**: SELinux(시험 환경 커널에 없음), 커널 자체의 재부팅, 실제 x86_64 장비. 납품 장비에서 설치 절차와 검수를 수행하십시오. 이 확인은 저장소의 `deploy/packaging/install-test/run.sh` 로 다시 실행할 수 있습니다(영문 설명: `deploy/packaging/install-test/README.md`). |
| 실제 모델 서버와의 연동 | 시험용 모델 서버로 확인했습니다. 납품 환경의 모델 서버(vLLM, Ollama 등)와 모델로 [acceptance-test.md](acceptance-test.md) 를 수행하십시오. |
| 성능 수치 | 개발 장비에서 측정한 값입니다([deployment-ha.md 6장](deployment-ha.md#6-성능-측정-결과)). 납품 장비의 값이 아닙니다. |
| 이미지·음성 검사의 검수 | [acceptance-test.md](acceptance-test.md) 는 검사 모델 파일 확인(T-25)과 텍스트 첨부 문서의 차단(T-31)까지 다룹니다. 이미지(문자 인식)와 음성(음성 인식)을 실제 파일로 시험하는 항목은 포함되어 있지 않습니다. |
| 웹 콘솔의 브라우저 호환성 | 개발 장비의 Chrome 한 가지 버전에서 루프백 주소로 로그인, 전체 화면, 수동 차단·해제, 로그아웃을 확인했습니다. Edge, Firefox, Safari 와 `admin.tls` 를 통한 원격 접속은 실제 브라우저로 확인하지 않았습니다. 사용할 브라우저로 [acceptance-test.md](acceptance-test.md) T-34 를 수행하십시오. |
| `shield doctor --compliance` 의 의미 | 설정과 실행 호스트의 상태를 판정합니다. 실행 중인 서비스의 동작을 시험하지 않습니다. 따라서 `PASS` 는 기능이 실제로 동작한다는 증거가 아닙니다. 동작은 검수 절차로 확인합니다. |

접속기록(`shield requests`, `GET /admin/requests`, SIEM 의 `request.log`), 요청 DLP(`inbound.dlp`), 차단 안내 문구(`messages`), 역할별 권한, SIEM 전송은 실제 실행 파일을 띄워 [data-protection.md](data-protection.md), [siem.md](siem.md), [admin-security.md](admin-security.md) 에 적힌 응답과 메시지를 확인했습니다.

## 5. 용어 정리

모든 문서에서 아래 용어를 같은 뜻으로 사용합니다.

| 용어 | 뜻 |
|---|---|
| 차단(block) | 요청 또는 응답을 거부하는 것. 공격 차단은 HTTP 403, 오류 코드 `request_blocked` 입니다. |
| 자동 차단 | 위반이 누적된 대상(IP, API 키, 사용자)의 후속 요청까지 일정 시간 거부하는 것(`auto_block`). |
| 해제 | 차단 대상의 차단을 풀고 위반 횟수(strike), 단계, 위험 점수를 초기화하는 것(`shield unblock`). |
| 경보(alert) | 요청을 통과시키되 기록하고 알리는 것. |
| 마스킹(redact, mask) | 해당 문자열의 일부를 가려서 전달하는 것. 예: `900101-1******`. |
| 섀도 모드(shadow) | 탐지하고 기록만 하며 차단하지 않는 모드(`mode: shadow`). |
| fail-closed | 검사에 실패하면 통과시키지 않고 거부하는 것(`failure_policy: closed`). |
| 보안 이벤트 | 탐지·차단·마스킹 등의 기록. `shield events` 로 조회합니다. |
| 접속기록 | API 요청 1건마다 남기는 메타데이터 기록(누가, 언제, 어디서, 어떤 경로·모델, 결과). 프롬프트 내용은 포함하지 않습니다. |
| 감사 추적 | 관리 API 사용 기록(어느 관리자 토큰이 무엇을 했는지). 접속기록과 구분합니다. |
| 이력 DB | 위 기록을 저장하는 데이터베이스(`history`). |
| 모델 서버(upstream) | Shield 뒤의 LLM 서버. |
| 폐쇄망 | 인터넷에 연결되지 않은 망. |

## 6. 제품이 하지 않는 것과 한계

### 6.1 제공하지 않는 것

- 웹 콘솔은 선택 기능입니다(기본 꺼짐). 조회, 차단·해제, 리로드, 보고서 내보내기, 토큰 관리, `shield set` 범위의 설정 편집을 제공하며(변경은 `admin.manage.enabled` 와 2단계 인증이 있을 때만), 그 밖의 설정과 2단계 인증 등록은 설정 파일과 `shield` 명령으로 합니다. 무활동 자동 로그아웃은 서버도 강제하지만, 서버는 실제 입력을 볼 수 없어 변조된 페이지가 보고하는 거짓 입력은 구분하지 못합니다([admin-security.md 11장](admin-security.md#11-웹-콘솔)).
- 관리자 2단계 인증은 TOTP 일회용 코드, SSO 는 사내 인증 서버가 발급한 JWT 를 받는 방식입니다. SAML, LDAP·AD 직접 연동, 로그인 리다이렉트 화면, FIDO2 보안 키는 없습니다. SSO 토큰의 만료 전 차단은 설정 파일의 목록으로 하며 인증 서버의 폐기 상태를 조회하지 않습니다([admin-security.md 12장](admin-security.md#12-한계)).
- TLS 인증서 서명에 양자내성(PQC) 방식이 없습니다. 키 교환은 양자내성 하이브리드 X25519MLKEM768 을 우선하고 지원하지 않는 상대와는 ECDHE(X25519, P-256, P-384)를 쓰며, 암호 스위트는 AEAD 만 사용합니다([compliance.md 5장](compliance.md#5-보유하지-않은-인증과-제약)).
- 형식이 없는 개인정보는 일부만 찾습니다. 요청·응답 DLP 는 정해진 형식의 값(주민등록번호, 카드번호 등), 한국 주소, 라벨이 붙은 성명(`성명: 홍길동`), 지정 키워드를 대상으로 하며, 라벨 없이 문장 속에 쓰인 이름은 찾지 못합니다([data-protection.md 9장](data-protection.md#9-한계)).
- 인스턴스 사이에 공유되는 것은 차단 상태(차단·해제·위반 횟수)와 사용량(속도 제한 카운터, 할당량, 위험 점수. 정해진 초과 폭 안의 최종 일관성)이며 `cluster` 설정이 필요합니다. 이력 DB 와 감사 체인은 인스턴스마다 따로 유지합니다. 구성 방안은 [deployment-ha.md](deployment-ha.md) 를 참조하십시오.
- CC 인증, GS 인증, KCMVP 검증을 보유하고 있지 않습니다. `shield doctor --compliance` 는 자체 점검 보조 도구이며 인증이나 법률 자문이 아닙니다.
- 이력 DB 를 PostgreSQL 에 두는 경우(`history.driver: postgres`) 데이터베이스(또는 스키마) 하나는 인스턴스 하나만 씁니다. 여러 인스턴스가 한 데이터베이스를 함께 쓰는 구성은 지원하지 않으며, 두 번째 인스턴스는 이력을 메모리로 운영합니다. `history.max_db_mb` 와 여유 디스크 기준은 SQLite 에만 적용되고, 상태 파일(할당량, 위험 점수, Responses API 대화 상태)은 재시작하면 다시 쌓입니다([operations.md 7.3](operations.md#73-postgresql-이력-db)).
- 프롬프트 인젝션 ONNX 분류기(`inbound.detectors.classifier`, 기본 꺼짐)는 Shield 안에서 CPU 로 동작하며, 모델 파일(약 290 MB)을 `shield models fetch --classifier` 로 따로 설치해야 합니다. 공격처럼 보이는 정상 문장(보안 질문, 공격 예시 인용 등)을 자주 탐지하므로(프로젝트 오탐 세트의 약 30 %) 처음에는 `action: alert` 나 `mode: shadow` 로 확인하십시오. 외부 가드 모델 연동(`guard`)은 별도 서버가 필요합니다.
- 영상(video) 입력은 거부합니다. 원격 이미지 URL 과 `file_id` 참조도 거부합니다.
- 모델 서버를 포함하지 않으며 모델의 답변 품질이나 내용 자체를 보증하지 않습니다.

### 6.2 탐지의 한계

- 프롬프트 인젝션 탐지는 확률적 성격이 있어 100% 차단은 불가능합니다. 응답 DLP, Egress Guard, 도구 호출 제한, 최소 권한 설계를 함께 적용하십시오.
- 이미지와 음성의 적대적 교란(adversarial perturbation)은 약화할 뿐 제거하지 못합니다. 모델 서버가 이미지를 다시 축소하는 경우 `inbound.media.inspect.max_side` 를 모델의 입력 크기에 맞추십시오.
- OCR 은 설정한 문자 체계만 읽습니다. 설정하지 않은 문자는 잘 읽지 못하며 베트남어 성조 기호는 읽지 못합니다.
- 음성은 전사된 구간(앞뒤 0.5초 포함)만 모델에 전달하고 나머지는 무음으로 바꿉니다. 음악, 잡음, 전사되지 않은 발화는 모델에 전달되지 않습니다. 전사된 구간 안에서 다른 말로 잘못 전사된 발화는 탐지하지 못합니다.
- 문서의 일부 그림 형식(WMF 장치 종속 비트맵, PICT, SVM, Word 6/95 안의 그림), ToUnicode 정보가 없는 일부 PDF 글꼴, 벡터 도형으로 그린 글자는 읽지 못합니다.
- Responses API 의 이전 대화 재검사는 범위가 제한됩니다. 긴 대화의 중간 부분은 검사 범위에서 빠질 수 있습니다.
- 도구 호출 중 설정 파일 쓰기 방지(`tool_guard.config_write_guard`)는 내용을 알 수 없는 압축 파일·패치·Makefile 을 통한 쓰기를 보지 못합니다(놓이는 위치로만 판정).
- 관리 API 의 로그인 실패 잠금은 4096개를 넘는 접속 주소가 동시에 실패하면 그 뒤의 주소들을 하나의 공동 한도로 제한합니다. 이때 최근 7일 안에 인증한 적이 없는 새 주소의 관리자는 실패하지 않았어도 429 를 받을 수 있습니다(Shield 서버 자신은 예외). 관리자 토큰은 `shield init` 이 만든 것과 같은 긴 무작위 값을 사용하십시오.
- 상세한 잔여 위험은 [docs/05](../05-defense-techniques.md) 의 T 절, V 절, Y 절 "Residual risks"(영문)를 참조하십시오. Y 절에는 이전 점검에서 남겨 두었던 위험을 다시 검토해 해결한 것과, 남은 것을 이유와 함께 정리했습니다.
