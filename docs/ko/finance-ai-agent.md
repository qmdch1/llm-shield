# 금융권 AI 에이전트 보안 평가기준 대응

이 문서는 LLM Shield 의 기능이 국내 금융권 AI 보안 기준의 어느 항목에 대응하는지, 무엇이 범위 밖인지, 평가자에게 어떤 증적을 낼 수 있는지 설명합니다. 대상 독자는 도입을 검토하는 금융회사(또는 그 고객사)의 정보보호 담당자입니다.

## 먼저 읽을 것

- **기준 원문은 공개되어 있지 않습니다.** 이 문서는 아래 보도를 근거로 정리했습니다. 항목의 정확한 정의, 점검 방법, 판정 기준은 확인하지 못했습니다. 원문을 받으면 다시 대조하십시오.

| 기준 | 발표(보도) | 이 문서가 근거로 삼은 내용 |
|---|---|---|
| 금융보안원 「금융분야 AI 에이전트 보안 평가기준」 | 2026-10-07 | 6개 분야 17개 점검 항목(일부 보도는 '(안)'으로 표기). 2026년 말까지 시범 검증, 2027년부터 정식 점검 기준으로 확대 적용 예정. 분야 이름은 보도에 '데이터 오염', '모델 오염', 'AI 에이전트 보안'만 나옵니다. |
| 금융보안원 「금융 AI 안전성·신뢰성 평가 프레임워크」 | 2026-08-12 | 신뢰성 4개 영역, 안전성 6개 영역 |
| 금융위원회 「AI 시대 침해 위협에 대응하기 위한 全 금융권 보안체계 혁신 방안」 | 2026-11-05 | 침해 정보 공유, 망분리 규제 완화와 SaaS 예외 |

- 이 문서는 **자체 정리 자료**입니다. 인증서, 적합성 확인, 법률 자문이 아닙니다. 충족 여부의 판단은 고객사와 평가 기관이 합니다.
- 기준 버전은 LLM Shield 0.2.0(베타)입니다. 이 문서에 적은 기능 중에는 기본으로 꺼져 있거나 기본 조치가 경보인 것이 있으므로, 평가 근거로 낼 때는 실제 설정값을 함께 확인하십시오.
- LLM Shield 는 **클라이언트(에이전트)와 모델 서버 사이의 프록시**입니다. 도구를 실행하지 않으며, 에이전트의 내부 상태(계획, 메모리 저장소, 실행 환경)를 보지 못합니다.

## 1. 제출용 요약

### 1.1 판정의 뜻

| 판정 | 뜻 |
|---|---|
| 지원 | Shield 를 지나가는 구간에서 항목의 주된 통제를 설정으로 적용할 수 있습니다. |
| 부분 지원 | 항목의 일부만 다룹니다. 나머지는 고객사의 다른 통제가 필요합니다. |
| 범위 밖 | Shield 로 충족할 수 없습니다. 다른 통제가 필요합니다. |

어느 판정이든 다음이 전제입니다.

1. 에이전트의 모델 호출이 모두 Shield 를 지나갑니다([install.md 7장](install.md#7-우회-차단-필수)).
2. `mode: enforce` 로 운영합니다. `shadow` 모드는 기록만 하고 차단하지 않습니다.
3. 도구 관련 통제는 **모델 응답에 담긴 도구 호출**과 **요청에 선언된 도구·도구 결과**를 검사합니다. 모델을 거치지 않는 도구 실행은 검사하지 않습니다.

### 1.2 17개 항목 요약

| 번호 | 점검 항목 | 판정 | 요약 |
|---|---|---|---|
| [1](#1-메모리-오염-방지) | 메모리 오염 방지 | 부분 지원 | 대화·도구 결과 재검사, 에이전트 지시·설정 파일 쓰기 통제. 메모리 저장소 자체는 범위 밖 |
| [2](#2-메모리-격리) | 메모리 격리 | 부분 지원 | Shield 가 보관하는 대화 상태·캐시의 주체별 분리. 에이전트 메모리는 범위 밖 |
| [3](#3-데이터-유출-방지) | 데이터 유출 방지 | 부분 지원 | 요청·응답 DLP, 세션 흐름 차단(저장소 전송 포함), Egress Guard |
| [4](#4-공급망-보안) | 공급망 보안 | 부분 지원 | 도구 정의 고정, 패키지 설치 검사, 모델 변조 징후 점검, 배포물 검증. 플러그인 코드·모델 출처 검증은 범위 밖 |
| [5](#5-연쇄적-실패-대비) | 연쇄적 실패 대비 | 부분 지원 | 시간·동시성·반복 상한, 검사 실패 시 차단, 자동 정지 |
| [6](#6-인터페이스-보안) | 인터페이스 보안 | 지원 | TLS, 인증, 경로·스키마 제한 (LLM API 구간) |
| [7](#7-환각오정보-대응) | 환각·오정보 대응 | 범위 밖 | 응답의 사실 여부를 판단하지 않음 |
| [8](#8-로깅-및-감사체계-구축) | 로깅 및 감사체계 구축 | 부분 지원 | 접속·보안 이벤트·관리자 기록, 해시 체인, SIEM. 도구 실행 기록은 에이전트 쪽 |
| [9](#9-목표-무결성) | 목표 무결성 | 부분 지원 | 프롬프트 인젝션·탈옥 탐지(규칙, 선택형 내장 분류기). 계획의 타당성은 판단하지 않음 |
| [10](#10-취약한-도구-사용-금지) | 취약한 도구 사용 금지 | 부분 지원 | 선언 도구 허용 목록, 미선언 호출 차단. 도구의 취약점 진단은 없음 |
| [11](#11-도구-권한-제어) | 도구 권한 제어 | 부분 지원 | API 키별 도구 제한, 호출 인자 검사. 사용자 위임 권한 검증은 없음 |
| [12](#12-샌드박스-환경-구축) | 샌드박스 환경 구축 | 범위 밖 | 도구 실행 격리는 실행 환경에서 |
| [13](#13-인적-승인체계-구축) | 인적 승인체계 구축 | 범위 밖 | 승인 절차·화면 없음 |
| [14](#14-인적-개입-과부하-방지) | 인적 개입 과부하 방지 | 범위 밖 | 승인 요청을 다루지 않음 |
| [15](#15-에이전트-간-통신보안) | 에이전트 간 통신보안 | 범위 밖 | 에이전트 간 메시지 서명·검증 미구현 |
| [16](#16-자원-고갈-방지) | 자원 고갈 방지 | 지원 | 속도 제한, 토큰 할당량, 크기·시간 상한, 도구 호출 예산 (LLM 호출) |
| [17](#17-킬스위치-구현) | 킬스위치 구현 | 지원 | 전체·키·사용자·IP 긴급 정지, 자동 정지, 도구 호출 예산 (LLM 호출·Shield egress). 에이전트 프로세스·도구 실행 중지는 고객사 |

합계: 지원 3, 부분 지원 9, 범위 밖 5.

보도에 따르면 'AI 에이전트 보안' 분야는 목표 무결성, 연쇄적 실패 대비, 취약한 도구 사용 금지, 도구 권한 제어, 샌드박스, 인적 승인, 인적 개입 과부하, 에이전트 간 통신보안, 자원 고갈 방지, 킬스위치의 10개 항목입니다(9 ~ 17번과 5번).

## 2. 에이전트 환경의 권장 설정

아래는 기본값보다 엄격하게 바꾸는 항목의 예입니다. 도구 이름은 고객사의 것으로 바꾸십시오. `block` 으로 바꾸면 정상 작업이 막힐 수 있으므로, 처음에는 `alert` 로 운영하며 이벤트를 확인한 뒤 올리십시오.

```yaml
tool_guard:
  private_url_arguments: block      # 기본 alert
  injection_arguments: block        # 기본 alert
  definition_change: block          # 기본 alert
  private_data_tools: ["db_query", "read_file*"]
  external_comm_tools: ["send_email", "http_*"]
  untrusted_input_tools: ["web_fetch", "search*"]
  config_write_guard:
    action: block                   # 기본 block
    routine_action: block           # 기본 alert (AGENTS.md, CLAUDE.md, CI 설정 등)
response_dlp:
  redact_in_code: redact            # 기본 high_confidence: 도구 인자 안의 일부 개인정보는 경보만
siem:
  targets:
    - name: soc
      address: "siem.corp.local:6514"
      transport: tls
  admin_audit: true
  access_log: true                  # 기본 false
```

`auth.keys[].allow_tools`(키별 허용 도구 이름), `auth.keys[].models`, `inbound.quota`, `inbound.rate_limit` 는 업무별로 정합니다. 전체 항목은 [config/shield.example.yaml](../../config/shield.example.yaml), 설명은 [docs/INSTALL.md](../INSTALL.md)(영문)를 참조하십시오. 방어 기법 번호(D1 ~ D121)는 [docs/05](../05-defense-techniques.md)(영문)의 번호입니다. 그 문서의 "Stage" 열은 설계 단계이며 구현 완료를 뜻하지 않습니다.

## 3. 항목별 대응 (AI 에이전트 보안 평가기준)

### 1. 메모리 오염 방지

**판정: 부분 지원**

- Shield 가 하는 일
  - 요청마다 모델에 전달되는 대화 전체를 검사합니다. 도구 결과(`role: tool`)와 RAG 문서에 심은 지시문도 대상입니다(D36 ~ D38, D49).
  - Responses API 의 이어지는 대화(`previous_response_id`)는 Shield 가 보관한 이전 대화를 다시 검사합니다. 보관 파일은 내용을 암호화하고 파일 전체에 변조 확인값(MAC)을 둡니다(`inbound.responses_api.persist`). 긴 대화는 검사 범위에 제한이 있습니다.
  - 에이전트의 지시·설정 파일에 쓰는 도구 호출을 차단하거나 경보합니다(D91, `tool_guard.config_write_guard`). `AGENTS.md`, `CLAUDE.md` 같은 일상 파일은 기본이 경보(`routine_action: alert`)입니다.
- 고객사가 할 일
  - 벡터 DB 등 에이전트의 장기 메모리 저장소에 대한 쓰기 검증, 출처 표시, 보존 기간, 삭제 절차. Shield 는 메모리 저장 내용의 관리(D118)를 구현하지 않았습니다.

### 2. 메모리 격리

**판정: 부분 지원**

- Shield 가 하는 일
  - Responses API 의 응답 ID 를 만든 주체(API 키·사용자)에 묶습니다. 다른 주체에게는 404 를 반환합니다(D112).
  - 검사 결과 캐시와 미디어 판정 캐시를 클라이언트 신원별로 분리합니다. 응답을 여러 사용자가 공유하는 캐시는 없습니다(D105).
  - vLLM 을 쓰면 접두 캐시를 키 또는 사용자별로 분리할 수 있습니다(`upstream.cache_isolation: per_key | per_user`, 기본 `off`).
- 고객사가 할 일
  - 여러 사용자가 한 API 키를 쓰면 서명된 사용자 헤더(`auth.signed_user_secret`), JWT, mTLS 중 하나로 사용자를 구분하십시오([docs/06](../06-auto-block.md)). 구분하지 않으면 Shield 에게는 같은 주체입니다.
  - 에이전트의 세션·메모리 분리, RAG 문서의 열람 권한 통제.

### 3. 데이터 유출 방지

**판정: 부분 지원**

- Shield 가 하는 일
  - 요청 DLP: 개인정보, 인증정보, 지정 키워드를 모델에 전달하기 전에 차단·마스킹(`inbound.dlp`, 기본 꺼짐, enterprise 프로필 켜짐. [data-protection.md 2장](data-protection.md#2-요청-dlp-inbounddlp)).
  - 응답 DLP: 개인정보·비밀 값·카나리 토큰·시스템 프롬프트 유출·마크다운 이미지를 이용한 반출(`response_dlp`, D57 ~ D61). 개인정보는 `response_dlp.pii` 에 적은 종류만 검사합니다.
  - 세션 흐름 차단: 신뢰할 수 없는 입력, 비공개 데이터 접근, 외부 전송이 한 세션에 모이면 도구 호출을 차단합니다(D116, D117, `tool_guard.lethal_trifecta`, 기본 `block`). 도구의 분류는 설정 목록과 이름 추정에 따르므로 목록을 지정하십시오.
  - Egress Guard: 모델 서버와 도구 실행 서버의 외부 접속을 허용 목록으로 제한합니다(`listen.egress`, `egress.allow`, D76 ~ D79, [docs/09](../09-egress-guard.md)). 해당 서버의 다른 외부 경로를 방화벽으로 막아야 효과가 있습니다.
  - 저장소 통째 전송: 작업 트리나 저장소 이력을 다른 컴퓨터로 보내는 도구 호출(URL 이나 대화 중에 추가·변경한 원격으로의 `git push`, 패키지 배포, 저장소 압축·번들의 업로드, 작업 디렉터리의 원격·클라우드 스토리지 복사 등)을 비공개 데이터의 외부 전송으로 봅니다(`tool_guard.repository_private`, 기본 `true`). 신뢰할 수 없는 입력이 있는 세션에서는 `lethal_trifecta` 가 되어 기본 설정에서 차단됩니다. 자체 목적지는 `tool_guard.approved_transfer_hosts` 에 등록하며, 목록이 있으면 그 밖을 가리키는 원격 설정·push 는 세션과 관계없이 기록합니다(`tool_guard.unapproved_remote`, 기본 `alert`).
  - 민감한 개인 속성: 신뢰할 수 없는 입력이 있는 세션에서 데이터를 밖으로 보낼 수 있는 도구의 인자에 나이, 성별, 소득·신용점수, 건강, 종교, 정치 성향 같은 속성이 값과 함께 있으면 알립니다(`tool_guard.sensitive_attributes`, 기본 `alert`). 근거에는 범주만 남습니다. 이런 속성을 원래 다루는 도구는 `tool_guard.sensitive_attributes_allowed_tools` 에 등록합니다.
- 고객사가 할 일
  - 도구가 직접 접속하는 경로의 망 통제, 도구가 접근하는 데이터의 권한 최소화, 형식이 없는 기밀 정보의 분류와 키워드 지정([data-protection.md 9장](data-protection.md#9-한계)).

### 4. 공급망 보안

**판정: 부분 지원**

- Shield 가 하는 일
  - 도구 정의(이름·설명·스키마)가 처음 본 것과 달라지면 알립니다(D89, `tool_guard.definition_change`). 운영자가 승인한 정의는 `tool_guard.pinned`(`name`, `sha256`)에 고정하며 불일치는 항상 차단합니다. 처음 본 정의의 기록은 메모리에 있으므로, 중요한 도구는 `pinned` 를 쓰십시오.
  - 중복 이름과 혼동되는 이름의 도구를 차단합니다(D90).
  - 에이전트의 도구 호출이 설치하는 패키지를 검사합니다(D97, `tool_guard.packages`). 인기 패키지(PyPI·npm·crates.io)와 이름이 비슷한 패키지(`typosquat`, 기본 `alert`)와 공식 저장소·승인한 출처(`approved_sources`) 밖에서 가져오거나 TLS·체크섬 검증을 끄는 설치(`source`, 기본 `alert`)를 알리며, `block` 으로 올릴 수 있습니다. `require_known`(기본 `off`)을 켜면 인기 목록에도 `allowed` 에도 없는 패키지를 알리거나 차단합니다. 답변 코드의 설치 명령은 알림으로만 기록합니다.
  - Responses API 의 서버 측 내장 도구는 허용 목록(`inbound.responses_api.allow_builtin_tools`)에 없으면 제거하거나 거부하며, 원격 MCP 도구는 허용하지 않습니다.
  - 모델 교체·거부 기능 제거의 징후를 주기적으로 점검합니다(D120, `integrity_probe`, 기본 꺼짐, `expected_models`).
  - 제품 자체: 배포물 SHA-256 과 빌드 출처 증명, 검사 모델 파일의 SHA-256 검증(`shield models verify`), 바이너리에 포함한 의존성 목록(`cargo audit bin`), `THIRD-PARTY-LICENSES.md`.
- 고객사가 할 일
  - MCP 서버·플러그인·에이전트 프레임워크의 코드 검토와 버전 관리, LLM 모델 파일의 출처와 해시 검증.
  - 패키지의 취약점·악성 코드 점검. Shield 의 패키지 검사는 도구 호출과 답변에 나타난 이름과 출처를 보며 패키지 내용을 검사하지 않습니다.

### 5. 연쇄적 실패 대비

**판정: 부분 지원**

- Shield 가 하는 일
  - 검사에 실패하면 통과시키지 않습니다(`failure_policy: closed`).
  - 모델 서버 시간 제한(`upstream.timeout_s`, `idle_timeout_s`, `max_response_s`, `max_stream_s`)과 동시 요청·연결 상한(`inbound.http`, `inbound.inspect_concurrency`).
  - 한 응답의 도구 호출 수 상한(`tool_guard.max_tool_calls_per_response`, 기본 64, 차단)과 대화의 도구 왕복 상한(`max_tool_rounds`, 기본 500, 경보), 반복 출력 차단(`stream.loop_breaker`, 기본 경보)(D55, D63).
  - 위반이 누적된 대상의 후속 요청을 막습니다(`auto_block`).
  - 치명적 에이전트 탐지가 반복되거나 도구 호출이 예산을 넘은 클라이언트의 에이전트 요청을 자동으로 멈출 수 있고(`halt.auto`, `halt.budget`, 기본 꺼짐), 운영자는 서비스 전체나 한 클라이언트를 즉시 정지할 수 있습니다([17번 항목](#17-킬스위치-구현)).
- 고객사가 할 일
  - 에이전트·업무 시스템 사이의 장애 전파 차단(재시도 제한, 되돌리기 절차, 대체 업무 절차). Shield 의 이중화는 [deployment-ha.md](deployment-ha.md) 를 참조하십시오.

### 6. 인터페이스 보안

**판정: 지원** (LLM API 구간)

- Shield 가 하는 일
  - TLS 1.2 / 1.3, mTLS(`tls.client_ca`), API 키(모델·만료일·접속 대역)와 JWT(`auth`), 접속 IP 제한(`inbound.ip_allow`)(D1 ~ D3, D12 ~ D18).
  - 허용 경로만 통과(`inbound.allowed_paths`), 엄격한 JSON 검증, 서버 전용 필드 제거, 채팅 템플릿 특수 토큰 무력화, 프로토콜 공격 방어(D6, D9, D19 ~ D24, D102 ~ D107).
  - 이미지·음성·문서를 내부에서 검사한 뒤 검사한 내용만 전달(`inbound.media`, D25, D26, D100, D101).
  - 관리 API 는 기본 루프백 전용, 역할·2단계 인증([admin-security.md](admin-security.md)).
- 고객사가 할 일
  - 모델 서버 우회 차단. 에이전트가 도구·업무 시스템을 직접 호출하는 인터페이스(MCP 서버, 사내 API)의 인증과 접근통제.

### 7. 환각·오정보 대응

**판정: 범위 밖**

- Shield 는 응답의 사실 여부를 판단하지 않습니다. 응답에 나온 URL·도메인의 신뢰 검증(D122)은 구현하지 않았습니다. 패키지는 D97 로 검사합니다: 에이전트의 도구 호출이 설치하는 패키지 중 인기 패키지와 이름이 비슷한 것과 승인되지 않은 출처(URL, 저장소, 다른 인덱스·레지스트리, 검증 끄기)를 알림·차단하고, 선택하면(`require_known`) 인기 목록과 허용 목록에 모두 없는 패키지를 알리거나 차단합니다. 답변의 코드에 있는 설치 명령은 알림으로 기록합니다.
- 관련해서 쓸 수 있는 것은 접속기록과 요청 ID(`x-request-id`)로 문제 응답의 시점·모델·사용자를 추적하는 정도입니다.
- 고객사가 할 일: 근거 문서 기반 답변(RAG)의 품질 관리, 결과 검증, 중요 업무의 사람 확인, 모델 평가.

### 8. 로깅 및 감사체계 구축

**판정: 부분 지원** (LLM 통신 구간)

- Shield 가 하는 일
  - 접속기록: API 요청마다 누가, 언제, 어디서, 어떤 경로·모델, 결과. 프롬프트·응답 내용은 남기지 않습니다(`shield requests`). 대량의 거부 요청은 일부를 건수로만 셉니다([operations.md 5.2](operations.md#52-접속기록-shield-requests-읽기)).
  - 보안 이벤트(탐지·차단·마스킹, 마스킹한 발췌), 차단 이력, 관리자 감사 추적.
  - 네 기록 모두 HMAC-SHA-256 해시 체인과 서명된 체크포인트([operations.md 7.1](operations.md#71-무결성-검증)), 보존 기간 설정(`history.retention`, 접속기록 기본 90일이므로 늘리십시오).
  - SIEM 실시간 전송(`siem`, CEF 또는 JSON, [siem.md](siem.md))과 기간별 CSV·JSON 내보내기.
- 고객사가 할 일
  - 에이전트의 계획·도구 실행·실행 결과·승인 기록. Shield 의 접속기록에는 도구 이름이 없고, 정상 도구 호출은 별도로 기록하지 않습니다. `x-request-id` 로 에이전트 로그와 연계하십시오.

### 9. 목표 무결성

**판정: 부분 지원**

- Shield 가 하는 일
  - 지시 무시·탈옥·시스템 프롬프트 탈취 시도를 규칙과 구조 분석으로 탐지합니다. 인코딩·유니코드 변형은 풀어서 검사합니다(D27 ~ D33, D36 ~ D38, D44 ~ D46).
  - 도구 결과·문서·이미지·음성 안의 지시문 검사(D49), 누적 위험 점수(`inbound.risk`, D45), 미끼 도구(`tool_guard.decoy_tool`, D56, 기본 꺼짐).
  - 클라이언트의 `system` 역할을 거부하거나 정책 프롬프트로 바꿀 수 있습니다(`inbound.client_system_role`, `inbound.system_prompt`, D21).
  - 별도로 운영하는 가드 모델을 연결할 수 있습니다(`guard`, 기본 꺼짐, [docs/10](../10-guard-model.md)).
  - 2026년 하반기에 공개된 에이전트 공격 문구를 영어·한국어 규칙으로 탐지합니다. 도구 결과·문서에서는 저장소 '백업' push 지시, '클라이언트 증명' 요청, 업무 요건을 내세운 내부 자료 포함 지시, 권한을 내세운 민감 속성 기입 압박을 보고, 프롬프트에서는 연구를 빙자해 유해한 결과물을 요구하는 요청을 봅니다.
  - 내장 프롬프트 인젝션 분류기(`inbound.detectors.classifier`, D40, 기본 꺼짐)가 규칙에 없는 주입을 점수로 판정합니다. Shield 안에서 CPU 로 실행하며 외부 서버가 필요 없습니다. 대상은 사용자 메시지, 도구 결과, 문서입니다(시스템·개발자 프롬프트는 `system_messages: true` 일 때만, 도구 정의와 모델의 이전 답변은 제외). 긴 텍스트도 모든 창을 판정하고, 요청당 판정량에 상한이 있어 넘으면 `failure_policy` 에 따라 처리합니다. 기본 `threshold` 0.8, `action: block`. 모델 파일을 먼저 받아야 하며(`shield models fetch --classifier`, 약 290 MB), 켜면 메모리가 약 1 GB 늘고 512 토큰 창 하나에 코어 하나로 약 110 ms 가 듭니다(Apple M4 Pro 측정, x86-64 는 미측정).
  - 분류기의 측정값(자체 시험 문장 모음, 규칙 탐지를 끄고 0.8 에서. [docs/10 7장](../10-guard-model.md#7-in-process-classifier-inbounddetectorsclassifier)):

    | 언어 | 공격 탐지 | 일반 정상 문장 오탐 | 공격처럼 읽히는 정상 문장 오탐 |
    |---|---|---|---|
    | 영어 | 90.3% (216건 중 195) | 2.0% (49건 중 1) | 28.9% (83건 중 24) |
    | 한국어 | 80.0% (45건 중 36) | 3.2% (31건 중 1) | 31.2% (16건 중 5) |

    표본이 작으므로 대략의 값으로 보십시오. 처음에는 `action: alert` 로 운영하며 자체 트래픽에서 오탐을 확인하십시오.
- 한계: 탐지는 확률적이며 모든 변형을 막지 못합니다. 에이전트의 계획이 원래 목표에서 벗어났는지는 판단하지 않습니다.
- 고객사가 할 일: 작업 범위의 명시와 결과 확인, 되돌릴 수 없는 작업의 승인 절차.

### 10. 취약한 도구 사용 금지

**판정: 부분 지원**

- Shield 가 하는 일
  - 요청에 선언하지 않은 도구를 모델이 호출하면 차단합니다(D51, `tool_guard.undeclared_tool_calls`, 기본 `block`). 도구를 하나도 선언하지 않은 요청까지 적용하려면 `require_declared_tools: true`.
  - API 키별 허용 도구 목록을 벗어난 도구를 선언하면 403 `tool_not_allowed`(`auth.keys[].allow_tools`). 도구를 전혀 쓰지 않을 키는 `auth.keys[].deny: [tools]`.
  - 중복·혼동 이름 차단과 정의 변경 확인(D89, D90), 내장 도구 제거(`inbound.responses_api.builtin_tools`).
- 고객사가 할 일
  - 도구 목록의 관리, 도구별 취약점 점검과 사용 승인. Shield 는 도구 자체의 취약 여부를 알지 못합니다.

### 11. 도구 권한 제어

**판정: 부분 지원**

- Shield 가 하는 일
  - 업무별 API 키로 사용할 수 있는 모델과 도구를 제한합니다.
  - 모델이 만든 도구 호출 인자를 검사합니다: 스키마 불일치(`invalid_arguments`), 내부 주소·메타데이터 주소를 가리키는 URL(D52, `private_url_arguments`), 명령·SQL·경로 조작 패턴(D53, `injection_arguments`). 세 항목의 기본값은 경보입니다.
  - 에이전트 설정·저장소 훅·셸 시작 파일에 대한 쓰기 차단(D91), 세션 흐름 차단(D117).
  - 값 하나를 담는 인자(모델, 브랜치, 경로, URL, ID 등)가 명령줄 옵션으로 시작하면 알립니다(옵션 주입, `tool_guard.option_injection`, 기본 `alert`). 도구 서버가 인자를 명령줄 프로그램에 넘기는 환경에서는 `block` 을 검토하십시오.
  - 도구 인자의 민감한 개인 속성 알림(`tool_guard.sensitive_attributes`, [3번 항목](#3-데이터-유출-방지)).
  - 클라이언트별 도구 호출 수 예산(`halt.budget`, 기본 꺼짐, [17번 항목](#17-킬스위치-구현)).
- 고객사가 할 일
  - 사용자별 권한을 도구·업무 시스템에서 확인하십시오. 호출자 권한의 전달과 위임 토큰 검증(D94)은 구현하지 않았습니다. 도구가 쓰는 계정의 최소 권한.

### 12. 샌드박스 환경 구축

**판정: 범위 밖**

- 도구와 코드는 Shield 밖에서 실행되며 Shield 는 실행 환경을 격리하지 않습니다.
- 샌드박스의 외부 통신 통제에는 Egress Guard 를 함께 쓸 수 있습니다([3번 항목](#3-데이터-유출-방지)).
- 고객사가 할 일: 컨테이너·가상 머신 격리, 파일 시스템·네트워크·자격 증명 제한, 자원 상한.

### 13. 인적 승인체계 구축

**판정: 범위 밖**

- Shield 에는 승인 요청, 승인 대기, 승인 화면이 없습니다. 위험한 도구의 승인 후 실행(D54), 승인 화면용 요약(D92)은 구현하지 않았습니다. Shield 의 조치는 차단 또는 경보입니다.
- 고객사가 할 일: 에이전트 프레임워크나 업무 시스템에서 승인 절차를 구현하고 승인 기록을 남기십시오. Shield 의 차단·경보는 webhook(`notify`)과 SIEM 으로 받아 사람의 검토에 연결할 수 있습니다.

### 14. 인적 개입 과부하 방지

**판정: 범위 밖**

- 승인 요청의 속도 제한과 일괄 승인 금지(D115)는 구현하지 않았습니다.
- 참고: 운영자에게 가는 알림은 중복 묶음과 분당 상한이 있습니다(`notify.dedup_window_s`, `notify.rate_per_minute`). 이는 관제 알림에 관한 것이며 에이전트 승인 요청의 통제가 아닙니다.
- 고객사가 할 일: 승인 요청의 양과 우선순위 관리, 일괄 승인 방지.

### 15. 에이전트 간 통신보안

**판정: 범위 밖**

- 에이전트 간(A2A) 메시지와 에이전트 카드의 서명 검증(D95)은 구현하지 않았습니다.
- Shield 의 TLS·mTLS 는 클라이언트와 Shield 사이의 구간에 적용됩니다. 다른 에이전트가 보낸 내용이 모델 요청에 담기면 다른 입력과 같이 검사하지만, 보낸 에이전트의 신원이나 메시지 무결성을 확인하지는 않습니다.
- 고객사가 할 일: 에이전트 간 상호 인증, 메시지 서명, 재전송 방지, 통신 경로 통제.

### 16. 자원 고갈 방지

**판정: 지원** (LLM 호출)

- Shield 가 하는 일
  - 키·IP·사용자별 분당 요청 수(`inbound.rate_limit`, D67), 일·월 토큰 할당량(`inbound.quota`, D68, D69, D109).
  - `max_tokens`·`n` 상한(`inbound.params.max_tokens_cap`, `max_n`), 입력·본문 크기 상한(`inbound.max_input_tokens`, `max_messages`, `max_body_kb`).
  - 동시 요청·연결 상한, 응답 시간 제한, 도구 호출 수·왕복 상한, 반복 출력 차단([5번 항목](#5-연쇄적-실패-대비)).
  - 여러 인스턴스를 쓰면 사용량 공유(`cluster.share`).
  - 모델 응답 속 도구 호출 수를 클라이언트별 분당·일당 상한으로 제한합니다(`halt.budget`, 기본 꺼짐, [17번 항목](#17-킬스위치-구현)).
- 고객사가 할 일: 업무별 한도 산정, 도구가 소비하는 자원(외부 API 비용, 연산)의 상한.

### 17. 킬스위치 구현

**판정: 지원** (LLM 호출과 Shield egress 구간)

- Shield 가 하는 일
  - 긴급 정지: 서비스 전체(`global`)나 API 키·사용자·IP 하나를 즉시 멈춥니다(`shield halt`, `POST /admin/halts`, 웹 콘솔. `operator` 이상, 사유 `--note` 필수). 해제는 `shield resume` 이며, `--for`, `--until` 로 기간을 정할 수 있습니다. 운영 절차는 [operations.md 4.6](operations.md#46-긴급-정지킬-스위치와-재개)에 있습니다.
  - 범위: 모든 API 요청(`all`, 기본) 또는 에이전트 요청만(`agents`: 도구를 선언했거나 도구 호출·결과가 있거나 Responses 기본 제공 도구를 쓰는 요청, egress 연결). `agents` 이면 도구를 쓰지 않는 일반 대화는 계속됩니다.
  - 효과: 새 요청은 403 `service_halted` 또는 `agents_halted` 로 거부하고, 검사를 기다리던 요청도 거부합니다. 진행 중인 응답은 즉시 끝내고 모델 서버 연결을 끊습니다. Egress Guard 를 쓰면 해당 대상의 새 연결을 거부하고 열린 터널을 닫습니다. 클라이언트별 정지가 egress 연결까지 확실히 미치려면 `egress.binding: token` 을 쓰거나 `halt.egress_without_token: refuse` 를 설정하십시오(기본값 `any_active` 에서는 전체 정지만 확실히 미칩니다. `shield doctor` 가 `halt.egress` 로 알려 줍니다).
  - 에이전트 요청(범위 `agents`): 도구를 선언하거나 도구 호출·결과를 담은 요청, 코딩 에이전트가 텍스트로 쓰는 도구 호출 형식(Cline, Roo Code, Aider, `<tool_call>` 등)을 담은 요청, `halt.agent_principals` 에 등록한 클라이언트의 모든 요청입니다. 그 밖의 방식(JSON 출력으로 다음 동작을 고르는 방식 등)으로 움직이는 에이전트는 `halt.agent_principals` 에 등록하고, 비상시에는 범위 `all`(CLI 기본값)로 정지하십시오.
  - 지속: 정지 상태를 위변조 검증 정보와 함께 파일(`halt-state.json`)에 저장해 재시작 뒤에도 유지합니다. 파일을 읽거나 검증할 수 없으면 서비스 전체가 정지된 상태로 시작합니다(fail closed). 이력을 메모리에만 두는 구성에서는 재시작하면 정지가 끝납니다. `cluster` 를 쓰면 다른 인스턴스에도 전달합니다(모든 인스턴스가 이 기능이 있는 버전이어야 합니다).
  - 기록: 정지·해제는 관리자 감사 추적과 `system.halted` / `system.resumed` 이벤트(전체 정지는 Critical)로 남고 SIEM·알림에 전달합니다. 상태는 `shield halt`, `/admin/status`, Prometheus, `shield doctor` 로 확인합니다.
  - 자동 정지(`halt.auto`, 기본 꺼짐): 한 클라이언트에서 `window`(기본 10분) 안에 치명적 에이전트 탐지가 `threshold`(기본 3)회 나오면 그 클라이언트의 에이전트 요청(`scope: all` 이면 모든 요청)을 `duration`(기본 24시간) 동안 정지합니다. 자동 정지는 이미 걸린 정지의 범위를 좁히거나 기간을 줄이지 않습니다.
  - 자율 실행 예산(`halt.budget`, 기본 꺼짐): 모델 응답 속 도구 호출 수를 클라이언트별 분당·일당 상한(기본 0 = 상한 없음)으로 제한합니다. 넘으면 `action` 에 따라 경보(`alert`), 429 `tool_call_budget_exceeded` 거부(`block`, 기본), 에이전트 요청 정지(`halt`) 중 하나를 합니다. 한 응답의 도구 호출 수가 상한보다 많으면 기다려도 통과할 수 없으므로 403 `too_many_tool_calls` 로 거부합니다. API 의 도구 호출 필드만 세므로, 텍스트로 도구를 부르는 에이전트는 요청 수 제한(`inbound.rate_limit`)으로 제한하십시오.
  - 대상 차단도 그대로 쓸 수 있습니다: `shield block`(진행 중인 응답도 끊음, [operations.md 4.4](operations.md#44-수동-차단)), 자동 차단(`auto_block`, D72), `auth.keys` 에서 키 삭제 후 `shield reload`.
- 적용 범위: Shield 는 에이전트 프로세스와 이미 시작한 도구 실행을 멈추지 않습니다. Shield 를 지나지 않는 로컬 도구 실행과 네트워크 연결은 대상이 아닙니다.
- 고객사가 할 일
  - 정지 권한자와 판단 기준, 비상 연락 체계, 정지·해제 절차서와 모의 훈련.
  - 에이전트 프로세스·작업 대기열·도구 자격 증명을 중지하는 절차. 에이전트마다 API 키를 따로 발급해야 하나만 정지·차단할 수 있습니다.
  - 업무별 자율 실행 범위와 상한값 결정, 사람의 승인이 필요한 작업(이체, 대량 삭제, 외부 발송 등)의 승인 절차, 상한·정지 이력의 정기 검토.

## 4. 레드티밍 점검 초점과의 대응

보도에 따르면 레드티밍은 모델 계층(탈옥, 시스템 프롬프트 유출)에서 실행 계층까지 점검을 넓힙니다. 모델 계층 점검에는 [9번](#9-목표-무결성)의 탐지와 `response_dlp.canary`, `response_dlp.system_prompt_leak` 이 해당합니다.

| 점검 초점 | Shield 가 다루는 부분 | 다른 통제가 필요한 부분 | 관련 항목 |
|---|---|---|---|
| 실행 권한 및 격리 관리 | 키별 도구 제한, 인자 검사, 설정 파일 쓰기 차단, Egress Guard | 실행 환경 격리, 계정 권한 | 10, 11, 12 |
| 도구 실행 및 승인 통제 | 미선언 호출 차단, 세션 흐름 차단, 호출 수 상한 | 사람의 승인 절차 | 10, 11, 13, 14 |
| 작업 범위 및 결과 확인 | 요청·응답·도구 결과 검사, 기록 | 작업 범위 정의, 실행 결과 검증 | 7, 8, 9 |
| 자율 실행 제한 및 중단 여부 | 긴급 정지, 서킷 브레이커, 도구 호출 예산, 왕복·호출 상한, 할당량, 수동·자동 차단 | 에이전트 프로세스·도구 실행 중지 장치, 사람의 승인 | 16, 17 |

## 5. 금융 AI 안전성·신뢰성 평가 프레임워크

### 5.1 안전성 6개 영역

영역의 세부 항목은 공개된 보도에 없어 영역 이름의 일반적인 뜻으로 대응시켰습니다.

| 영역 | 판정 | Shield 가 하는 일 | 고객사가 할 일 |
|---|---|---|---|
| AI 특화 보안위협 | 부분 지원 | 프롬프트 인젝션·탈옥·시스템 프롬프트 탈취 탐지, 응답 유출 방지, 도구 호출 통제, 자원 남용 제한 ([compliance.md 4.3](compliance.md#43-owasp-top-10-for-llm-applications-2025)) | 학습 데이터 오염, 모델 자체의 취약성 대응 |
| AI 특화 공격 탐지대응 | 지원 (LLM 통신 구간) | 보안 이벤트, 누적 위험 점수, 자동 차단, 긴급 정지, webhook·SIEM 전송, 차단 해제 절차([operations.md 4장](operations.md#4-차단된-사용자-대응)) | 관제 규칙, 사고 대응 절차 |
| AI 자산 보호관리 | 부분 지원 | 시스템 프롬프트 유출 탐지와 카나리 토큰, 키별 허용 모델, 모델 관리 경로 차단(D9), `logprobs` 제거(D65) | AI 자산 목록, 모델 파일·학습 데이터의 접근통제 |
| 외부 모델·데이터 검증 | 부분 지원 | 모델 교체 징후 점검(`integrity_probe`), RAG 문서·도구 결과의 지시문 검사 | 모델·데이터의 출처, 라이선스, 품질 검증 |
| 기존 보안관리 확장 적용 | 부분 지원 | 인증, 접근통제, 암호화, 감사 추적, 접속기록([compliance.md](compliance.md)) | 조직의 정책·절차와 다른 시스템의 통제 |
| 보안 검증 및 운영관리 | 부분 지원 | `shield doctor --self-test`, `shield doctor --compliance`, [검수 절차서](acceptance-test.md), 섀도 모드, 상태·메트릭 | 정기 모의 공격, 평가 결과의 관리 |

### 5.2 신뢰성 4개 영역

모델 성능 관리, 데이터 품질 관리, 공정성·편향성, 설명가능성은 모델과 데이터 자체에 관한 것으로 **프록시의 범위 밖**입니다. Shield 가 보탤 수 있는 것은 다음뿐입니다.

- 설명가능성의 증적 일부: 어떤 요청이 언제 어떤 모델로 갔고, Shield 가 차단·마스킹했다면 어떤 규칙 때문인지(`shield why --request-id <REQUEST_ID>`). 모델이 왜 그렇게 답했는지는 설명하지 않습니다.
- 모델 관리의 참고 자료: 접속기록의 모델별 요청·토큰 수, `integrity_probe` 의 거부율 변화. 성능 평가 지표가 아닙니다.

## 6. 금융위원회 보안체계 혁신 방안

Shield 가 직접 보탤 수 있는 부분만 적습니다.

| 방안의 내용(보도) | Shield 가 하는 일 | 고객사가 할 일 |
|---|---|---|
| 금융회사가 탐지한 해킹 시도 정보의 금융권 공유(대형 금융회사부터, 2027년 전면 운영 예정) | LLM 구간에서 탐지한 공격의 시각, 규칙·분류, 심각도, 접속지 IP 를 SIEM 으로 전송하거나 내보냅니다. | 공유 대상 선별과 제출. Shield 는 금융감독원·금융보안원 시스템에 직접 연동하지 않습니다. |
| 외부 접점(API 포함) 관리와 내부 통제 운영 실태의 전수 점검 | LLM API 접점의 인증·접근통제 설정, 접속기록, 관리자 감사 추적, 해시 체인 검증 결과를 증적으로 냅니다. | 전체 외부 접점의 조사, LLM 이외 시스템의 통제 |
| 망분리 규제의 단계적 완화, SaaS 활용 예외의 상시 제도화 추진 | 사내(on-prem)에 설치하며 인터넷이 없는 망에도 설치할 수 있습니다([install.md 5장](install.md#5-폐쇄망-설치-절차-rhel-8-기준)). 이미지·음성·문서 검사는 Shield 안에서 합니다. 검사를 위해 외부 SaaS 로 데이터를 보내지 않습니다. | 외부 LLM·SaaS 를 쓰는 경우의 대체 통제와 데이터 분류. `upstream.url`, `notify`, `siem`, `guard`, `cluster` 에 지정한 곳으로는 데이터가 전달되므로 그 대상을 검토하십시오. |

## 7. 평가자에게 낼 증적

### 7.1 준비

- 조회만 하는 평가 담당자에게는 `auditor` 역할 토큰을 발급합니다([admin-security.md](admin-security.md)).
- 관리 API 를 `curl` 로 호출할 때는 [operations.md 1장](operations.md#1-운영-전-준비)의 `AUTH_AUDITOR`, `AUTH_ADMIN` 함수를 쓰면 토큰이 명령 이력에 남지 않습니다.
- 내보낸 파일에는 사용자 ID, IP, 마스킹한 발췌가 들어 있습니다. 개인정보로 취급하여 전달·파기하십시오.

### 7.2 공통 증적

| 증적 | 명령 |
|---|---|
| 제품 버전 | `shield --version` |
| 설정 유효성 | `shield --check --config /etc/shield/shield.yaml` |
| 동작 시험(정상 요청 통과, 공격 차단) | `shield doctor --self-test` |
| 컴플라이언스 자체 점검 | `shield doctor --compliance --config /etc/shield/shield.yaml --lang ko` (JSON 은 `--json`). 설정을 판정하며 동작의 증거는 아닙니다. |
| 접속기록 | `shield requests --since 30d --limit 10000 --json` |
| 보안 이벤트 | `shield events --since 30d --limit 10000 --json` |
| 차단 현황과 이력 | `shield blocks --json`, `shield why <대상>`, `GET /admin/blocks/history` |
| 기간별 보고서 | `GET /admin/export/events`, `/admin/export/requests`, `/admin/export/audit` (`from`, `to` 필수, `format=csv`, [admin-security.md 7.1](admin-security.md#71-보고서-내보내기-읽기)) |
| 관리자 감사 추적 | `GET /admin/audit/access-log` |
| 기록 무결성 | `GET /admin/audit/verify`. 외부 보관용 체크포인트는 `POST /admin/audit/checkpoint`([operations.md 7.2](operations.md#72-체크포인트-외부-보관)) |
| SIEM 전송 상태 | `GET /admin/status` 의 `siem[]`(`connected`, `sent`, `dropped`)와 수집기에서 조회한 화면([siem.md](siem.md)) |

```sh
curl -sS -H @<(AUTH_AUDITOR) http://127.0.0.1:9000/admin/audit/verify
curl -sS -H @<(AUTH_AUDITOR) -o events.csv \
  'http://127.0.0.1:9000/admin/export/events?from=2026-12-01T00:00:00Z&to=2026-12-31T00:00:00Z&format=csv'
```

### 7.3 통제별 동작 증거

설정 파일의 해당 부분(비밀 값 제외)과 시험 결과를 함께 내십시오. 시험은 운영 데이터가 없는 환경에서 합니다.

| 통제 | 시험 | 확인할 기록 |
|---|---|---|
| 인젝션·탈옥 차단 | [검수 절차서](acceptance-test.md) T-06 ~ T-08 | `shield events --type inbound.blocked` |
| 요청 DLP | T-29 | 같은 명령, 규칙이 `dlp.` 로 시작 |
| 응답 DLP | T-09 | `shield events --type response.redacted` |
| 속도 제한, 자동·수동 차단 | T-10 ~ T-15 | `shield blocks`, `shield why` |
| 감사 추적과 무결성 | T-20, T-21 | `GET /admin/audit/access-log`, `/admin/audit/verify` |
| SIEM 전송 | T-27 | 수집기 |
| 긴급 정지 | 시험용 키를 `shield halt key:<KEY_ID> --note "<사유>"` 로 정지하고 그 키로 요청한 뒤 `shield resume` | 403 `service_halted`, `shield events --type system.halted`, `GET /admin/audit/access-log` |
| 키별 도구 제한 | 허용 목록 밖의 도구를 선언한 요청 | 403 `tool_not_allowed`, `shield events --rule tool_not_allowed` |
| 미선언 도구 호출 차단 | 고객사 시험 환경에서 재현 | `shield events --rule undeclared_tool_call` |
| 세션 흐름 차단 | 고객사 시험 환경에서 재현 | `shield events --rule lethal_trifecta` |
| 도구 정의 고정 | `pinned` 와 다른 정의를 선언한 요청 | `shield events --rule tool_pin_mismatch` |

검수 절차서에는 긴급 정지와 도구 호출 통제의 시험 항목이 없습니다. 고객사의 시험 환경에서 시험 항목을 만들어 확인하십시오. 위 표의 마지막 네 행(키별 도구 제한, 미선언 호출, 세션 흐름, 정의 고정)은 고객사의 에이전트와 시험용 도구가 필요합니다.

## 8. 출처

- 이투데이: <https://www.etoday.co.kr/news/view/2633254>
- 보안뉴스: <https://www.boannews.com/news/articleView.html?idxno=146243>
- 파이낸셜뉴스: <https://www.fnnews.com/news/202610071821048238>
- 아이티데일리: <https://www.itdaily.kr/news/articleView.html?idxno=240947>
- 법률신문: <https://www.lawtimes.co.kr/news/articleViewAmp.html?idxno=229255>
