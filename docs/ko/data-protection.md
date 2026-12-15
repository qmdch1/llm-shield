# LLM Shield 개인정보·기밀 보호 가이드

이 문서는 LLM Shield 가 개인정보와 기밀정보를 어떻게 다루는지 설명합니다. 사용자가 모델에 보내는 요청과 모델의 응답에서 무엇을 찾아 어떻게 처리하는지, Shield 자신이 무엇을 저장하고 어떻게 보호하는지를 다룹니다. 대상 독자는 정책을 정하는 정보보호 담당자와 설정을 적용하는 운영 담당자입니다. 표기 방법은 [install.md 0장](install.md#0-표기-방법), 용어는 [README.md 5장](README.md#5-용어-정리) 을 따릅니다.

이 문서의 응답 예와 마스킹 형식은 `shield init --profile enterprise` 로 만든 설정에 시험용 모델 서버를 연결하여 확인한 것입니다.

## 1. 기능 개요

| 구분 | 기능 | 설정 | 기본값 |
|---|---|---|---|
| 요청 → 모델 | 요청 DLP: 프롬프트·도구 결과·첨부 문서의 개인정보, 인증정보, 지정 키워드를 모델에 전달하기 전에 차단·마스킹·기록 | `inbound.dlp` | 꺼짐 (enterprise 프로필: 켜짐) |
| 모델 → 사용자 | 응답 DLP: 응답의 개인정보, 인증정보, 카나리, 시스템 프롬프트 유출 등을 마스킹·차단 | `response_dlp` | 켜짐 |
| 사용자 안내 | 차단 시 사용자에게 보이는 문구와 문의처 | `messages` | 영어 (enterprise 프로필: 한국어) |
| 저장 최소화 | 프롬프트 원문을 저장하지 않음. 이벤트에는 마스킹한 발췌만 저장 | `history.store_raw` | `false` |
| 저장 암호화 | 원문을 저장하는 경우 AES-256-GCM 으로 암호화 | `history.raw_encryption_key_file` | - |
| 전송 암호화 | TLS 1.2 / 1.3 | `tls` | enterprise 프로필: 필수 |

요청 DLP 는 **공격 탐지가 아닙니다.** 사용자가 업무 중 실수로 개인정보를 붙여 넣는 것을 막는 기능입니다. 그래서 요청 DLP 에 걸려도 위반 횟수(strike)와 위험 점수에 반영하지 않으며 자동 차단으로 이어지지 않습니다. 사용자에게는 어떤 종류의 정보 때문에 거부되었는지 알려 줍니다.

## 2. 요청 DLP (`inbound.dlp`)

### 2.1 설정

enterprise 프로필이 만드는 값은 다음과 같습니다.

```yaml
inbound:
  dlp:
    enabled: true
    pii: { rrn: block, card: block, passport: alert, driver_license: alert, account: alert, phone: alert, email: alert }
    secrets: alert
```

전체 항목:

| 키 | 값 | 의미 |
|---|---|---|
| `enabled` | `true` / `false` | 사용 여부. 기본 `false` |
| `pii` | 종류별 `block` / `redact` / `alert` | 개인정보 종류별 조치. **적지 않은 종류는 검사하지 않습니다.** |
| `pii_mask` | `partial`(기본) / `full` | 마스킹 범위. `full` 은 모든 숫자를 가립니다. |
| `secrets` | `alert`(기본) / `block` / `redact` / `null` | 인증정보(API 키, 토큰, 비밀번호 등). `null` 은 검사 안 함 |
| `keywords` | 목록 | 운영자가 지정한 키워드([2.5](#25-키워드)) |
| `scope` | `new`(기본) / `all` | 판정 범위([2.4](#24-검사-범위)) |
| `roles` | 기본 `[user, tool]` | 검사할 메시지 역할: `user`, `tool`, `system`, `assistant` |

`inbound.dlp` 는 리로드로 반영됩니다(`shield reload`).

### 2.2 탐지 종류와 마스킹 형식

| 종류(`pii` 의 키) | 대상 | 마스킹 예(`pii_mask: partial`) | 차단 안내의 표기 |
|---|---|---|---|
| `rrn` | 주민등록번호 | `900101-1******` | 주민등록번호 |
| `phone` | 전화번호(휴대·유선) | `***-****-5678`, `**-***-6789` | 전화번호 |
| `card` | 카드번호 | `****-****-****-1486` | 카드번호 |
| `account` | 계좌번호 | `***-***-***789` | 계좌번호 |
| `brn` | 사업자등록번호 | `220-**-*****` | 사업자등록번호 |
| `passport` | 여권번호 | `M********` | 여권번호 |
| `driver_license` | 운전면허번호 | `11-**-******-**` | 운전면허번호 |
| `email` | 이메일 주소 | `h***@corp.co.kr` | 이메일 주소 |
| `address` | 주소(도로명·지번, 한국 주소) | `서울특별시 강남구 ***` | 주소 |
| `name` | 성명(라벨이 붙은 한국어 이름) | `홍*동`, `홍*`, `남**수` | 성명 |
| (`secrets`) | 인증정보 | `[REDACTED:aws_access_key]` 등 | 인증정보(비밀키·토큰) |
| (`keywords`) | 지정 키워드 | 지정 문자열이 가려짐 | 제한 키워드 |

탐지 방식에 관해 알아 둘 점:

- 전각 숫자, 구분자 변형(공백, 점) 등으로 적은 값도 찾습니다. 주민등록번호·카드번호·사업자등록번호는 검증 번호(체크섬)를 확인합니다.
- **검증 번호가 맞지 않는 후보는 확실하지 않으므로 `block` 으로 설정해도 요청을 거부하지 않고 마스킹하여 전달합니다.** (2020년 10월 이후 발급된 주민등록번호처럼 검증 번호 규칙을 따르지 않는 값이 여기에 해당합니다.)
- 한 번의 줄바꿈으로 나뉜 주민등록번호·외국인등록번호·카드번호도 찾습니다(`900101-` 다음 줄에 `1234568`). 이어 붙인 값이 형식과 검증 번호를 모두 통과할 때만 하나로 보므로, 숫자가 나열된 표나 목록은 영향을 받지 않습니다.
- 검증 번호 규칙을 따르지 않는 주민등록번호(2020년 10월 이후 발급)는 `주민등록번호`, `주민번호` 같은 라벨 옆에 있을 때 구분자 없이 붙여 쓰거나 점·빗금·전각 숫자로 적어도 마스킹합니다.
- 지역번호를 괄호로 적은 전화번호(`(02) 123-4567`), 좁은 공백으로 나눈 번호, 라벨 뒤에 띄어 쓰거나 붙여 쓴 운전면허번호, 라벨 뒤의 소문자 여권번호도 찾습니다.
- 공개된 시험용 카드번호와 예시용 도메인(`example.com` 등)의 이메일은 제외합니다.
- 인증정보에서 **예시로 보는 것은 예시임이 분명한 경우뿐**입니다. 문서용·루프백 호스트(`example.com`, `.example`·`.test`·`.invalid` 로 끝나는 이름, `localhost`, 루프백·문서용 주소 대역)의 접속 문자열과, 값 전체가 자리 표시자인 비밀번호(`changeme`, `<password>`, `${VAR}`, `xxxx`, `****`, `your-api-key` 등)만 제외합니다. `Qwer1234!` 처럼 `1234`·`qwerty`·`test`·`secret` 이 들어 있을 뿐인 비밀번호와 `.local` 로 끝나는 호스트(사내 AD 도메인)·컨테이너 이름 호스트의 접속 문자열은 실제 값으로 보고 처리합니다.
- 값 뒤에 "처럼", "같이", "e.g." 같은 말이 오면 예시로 보되, 값이 예시 모양(`Abc12345!` 처럼 이어지는 숫자·알파벳 첫 글자·키보드 배열)일 때만 그렇게 봅니다. 임의 문자열로 보이는 값은 뒤에 어떤 말이 와도 처리합니다.
- `redis://:비밀번호@호스트` 처럼 사용자 이름이 비어 있는 접속 문자열, 소문자나 공백이 섞인 개인키 머리글(`-----begin rsa private key-----`), `비번` 뒤의 비밀번호(글자와 숫자가 섞인 값만; 날짜·시간·근무 표기는 제외)도 찾습니다.
- 전화번호·주민등록번호·카드번호를 한글 숫자 음절로 적은 값("공일공 일이삼사 오육칠팔")도 찾습니다. 숫자와 구분자만으로 이루어진 구간이어야 하고, 한글 숫자가 4개 이상이면서 전체가 9자리 이상이어야 하며, 해당 종류의 검증(검증 번호, 전화번호의 자릿수와 국번)을 통과해야 합니다. "하나, 둘" 같은 고유어 수사와 "십, 백" 같은 자릿수 표현은 읽지 않습니다.
- 사업자등록번호를 `124 81 00998`, `124.81.00998` 처럼 같은 구분자로 3-2-5 자리로 나누어 적은 값도 검증 번호가 맞으면 찾습니다.
- 인증정보(제공자 형식의 키, JWT, 개인키, 비밀번호가 들어 있는 접속 문자열)는 base64(한 겹 더 감싼 것까지), 16진수, 한 글자씩 띄어 쓴 형태, 거꾸로 쓴 형태로 적어도 찾습니다. 주민등록번호와 카드번호는 base64 나 16진수로 적어도 검증 번호가 맞으면 찾습니다. 처리(마스킹·차단)는 평문과 같고, 인코딩된 구간 전체를 대체합니다. 쿠버네티스 Secret 의 `data:` 값, kubeconfig 의 `client-key-data` 가 여기에 해당합니다. `password=...` 같은 키워드 규칙과 전화번호·이메일·계좌번호는 인코딩된 형태로는 찾지 않습니다.
- 스트리밍 응답에서 base64 처럼 인코딩 문자가 길게 이어지면 그 구간이 끝날 때까지(최대 4,096자) 보류했다가 내보냅니다. 일반 문장은 영향을 받지 않습니다.
- 시스템 프롬프트 유출 검사는 base64, 16진수, 퍼센트 인코딩, ROT13, 거꾸로 쓴 응답도 읽습니다. 다른 언어로 번역한 프롬프트는 원문과 글자가 겹치지 않아 찾지 못합니다.
- 여러 메시지에 나누어 적거나, 이미지 안의 손글씨처럼 문자 인식이 되지 않는 값은 찾지 못합니다.

**주소(`address`)와 성명(`name`)은 검증 번호가 없는 문장 형태의 정보라서 다른 종류보다 정확도가 낮습니다.** 범위를 알고 사용하십시오.

| 종류 | 찾는 것 | 찾지 못하는 것 |
|---|---|---|
| `address` | 시/군/구 이름이 있고 뒤에 도로명(…대로/로/길)과 건물번호, 또는 동/리/가와 번지가 오는 주소. 시/도는 없어도 됩니다. 뒤따르는 상세(동·호·층)까지 포함합니다. 예: `서울 강남구 테헤란로7길 12-3 4층`, `경기도 화성시 봉담읍 와우리 12번지` | 시/군/구가 없거나 번호가 없는 주소, 줄바꿈이나 쉼표로 나뉜 주소, 영문 주소, 목록에 없는 행정구역 이름 |
| `name` | `성명`, `이름`, `성함`, `고객명`, `담당자`, `담당자명`, `수신인`, `수령인`, `신청인`, `신청자`, `환자명`, `대표자`, `대표자명`, `예금주`, `보호자`, `작성자` 라벨 뒤의 2 ~ 4음절 한국어 이름. `성명: 홍길동`, `담당자 김훈 과장`, JSON 형태(`"성명": "홍길동"`)를 찾습니다. 표(마크다운, HTML)에서는 머리글이 이름 라벨인 열의 칸을 찾습니다. | **라벨 없이 문장 속에 쓰인 이름**(의도적으로 제외: 세 글자 낱말과 이름을 구분할 수 없습니다), 띄어 쓴 이름(`홍 길 동`), 영문·외국 이름, 드문 성씨, 목록의 두 번째 이후 이름, 다음 줄에 있는 값, 머리글에 이름 라벨이 없는 표의 칸, 세로선으로 시작하지 않는 마크다운 표의 행 |

- 라벨 뒤에 `:` 나 `=` 없이 띄어쓰기만 있는 경우, 두 글자 이름은 뒤에 직함·호칭이 있어야 이름으로 봅니다(`담당자 안내` 같은 표현을 이름으로 오인하지 않기 위해서입니다).
- 일반 낱말이 걸릴 수 있습니다(예: 성씨로 시작하는 세 글자 낱말이 라벨 뒤에 오는 경우). **`name` 은 `alert` 로 시작해 이벤트를 검토한 뒤 `redact` 나 `block` 으로 올리십시오.**
- 코드 블록 안에서는 전화번호와 같이 기록만 합니다(`response_dlp.redact_in_code: high_confidence`).
- 두 종류 모두 설정에 적지 않으면 검사하지 않으며, 설정하지 않은 경우 처리 속도에 영향이 없습니다.

### 2.3 조치별 동작

| 조치 | 요청 | 사용자에게 보이는 것 | 기록 |
|---|---|---|---|
| `block` | 모델에 전달하지 않음 | HTTP 403, 코드 `sensitive_data_blocked`, 탐지 종류와 건수 | 이벤트 `inbound.blocked`, 접속기록 `block` |
| `redact` | 해당 값을 가린 뒤 전달 | 정상 응답(가려진 값을 기준으로 한 답변) | 이벤트 `inbound.alert`(조치 `redact`), 접속기록 `redact` |
| `alert` | 그대로 전달 | 정상 응답 | 이벤트 `inbound.alert`(조치 `alert`), 접속기록 `alert` |

`block` 응답 예(`messages.language: ko`, `messages.contact` 설정 시):

```json
{"error":{"code":"sensitive_data_blocked","message":"요청에 민감정보가 포함되어 차단되었습니다. (탐지 항목: 주민등록번호 1건) 문의: 정보보호팀 (내선 1234)","param":null,"type":"invalid_request_error"}}
```

- 응답에는 종류와 건수만 있으며 탐지된 값 자체는 포함하지 않습니다.
- 오류 코드(`sensitive_data_blocked`)는 언어 설정과 무관하게 고정입니다. 업무 시스템은 코드로 분기하십시오.

`redact` 로 전달되는 내용의 예(사용자가 보낸 문장 → 모델이 받는 문장):

```
담당자 메일은 hong.gildong@corp.co.kr 이고 전화는 010-1234-5678 입니다.
담당자 메일은 h***@corp.co.kr 이고 전화는 ***-****-5678 입니다.
```

조치 선택 기준:

| 상황 | 권장 |
|---|---|
| 고유식별정보(주민등록번호), 카드번호 | `block`. 모델에 전달할 업무상 이유가 없습니다. |
| 업무상 문맥은 필요하나 값은 필요 없는 정보(전화번호, 이메일, 계좌번호) | `redact` |
| 도입 초기, 사용 실태 파악 | `alert` 로 시작하여 이벤트를 검토한 뒤 강화 |
| 인증정보 | 개발 지원 용도면 `redact`, 그 밖에는 `block` |

### 2.4 검사 범위

**역할(`roles`).** 기본값은 사용자 메시지(`user`)와 도구 결과·검색 결과(`tool`)입니다. 시스템 프롬프트(`system`)와 모델의 이전 답변(`assistant`)은 기본으로 검사하지 않습니다. 도구 정의, 응답 형식, 요청 매개변수는 어떤 설정에서도 대상이 아닙니다.

**판정 범위(`scope`).** 채팅 클라이언트는 매 요청에 대화 전체를 다시 보냅니다.

| 값 | `block` / `alert` 판정 대상 |
|---|---|
| `new`(기본) | 이번 요청에서 새로 추가된 내용(마지막 `assistant` 메시지 이후의 사용자·도구 메시지) |
| `all` | 요청에 들어 있는 대화 전체 |

- `redact` 는 `scope` 와 무관하게 **전달되는 요청 전체**에 적용합니다. 이전 대화에 있던 값도 매번 가려서 전달합니다.
- 요청을 다시 쓰는 동안(= `redact` 조치가 하나라도 설정된 경우) 이전 대화에 남아 있는 `block` 종류의 값도 함께 가립니다.
- `scope: new` 에서 이전 대화의 값은 다시 이벤트로 기록하지 않습니다. 다만 가려서 전달한 요청의 접속기록은 `redact` 로 남습니다.
- `scope: new` 이고 `redact` 조치가 하나도 없으면, 이전 대화에 들어 있는 값은 다시 판정하지 않고 그대로 전달됩니다. 최초로 보낸 요청에서 이미 판정되었기 때문입니다. 다른 경로로 만들어진 대화 기록을 그대로 붙여 보내는 클라이언트가 있다면 `scope: all` 을 사용하십시오.

**API 경로.** OpenAI 호환(`/v1/chat/completions`, `/v1/completions`, `/v1/embeddings`), Responses API(`/v1/responses`), Ollama 네이티브(`/api/chat`, `/api/generate` 등)에 모두 적용합니다. 스트리밍 요청도 같습니다.

**첨부 파일.**

| 첨부 | 동작 |
|---|---|
| 문서(PDF, Office, HWP 등) | Shield 가 추출한 텍스트를 모델에 전달하므로 `block`, `redact`, `alert` 가 모두 적용됩니다. |
| 이미지, 음성 | 문자 인식·음성 인식 결과를 검사합니다. 이미지와 음성 자체는 다시 쓸 수 없으므로 **`redact` 대상이 발견되면 `block` 과 같이 요청을 거부합니다.** |

### 2.5 키워드

```yaml
inbound:
  dlp:
    enabled: true
    keywords:
      - { id: classification, terms: ["대외비", "Confidential"], action: block }
      - { id: project, terms: ["프로젝트 한라"], action: alert }
```

- 대소문자를 구분하지 않으며 문장 안 어디에 있어도 일치합니다.
- `id` 는 이벤트의 규칙 ID(`dlp.keyword.<id>`)에 쓰입니다. 키워드 자체는 이벤트에 남지 않고 길이만 남습니다.
- 띄어쓰기를 바꾸거나 글자 사이에 기호를 넣은 변형은 일치하지 않습니다. 문서 등급 표시처럼 정형화된 문자열에 사용하십시오.

### 2.6 다른 기능과의 관계

| 항목 | 동작 |
|---|---|
| 자동 차단 | 요청 DLP 탐지는 위반 횟수와 위험 점수에 포함하지 않습니다. |
| 공격 탐지와 동시에 걸린 경우 | 공격 차단(403 `request_blocked`)이 우선합니다. |
| `inbound.action: off` | 공격 탐지는 꺼지지만 요청 DLP 는 계속 적용됩니다. |
| `mode: shadow`, `inbound.action: alert` | 차단·마스킹하지 않고 "했을 것"만 기록합니다(이벤트에 `shadow` 표시). |
| 검사 실패(시간 초과 등) | `failure_policy: closed`(기본)이면 503 `inspection_unavailable` 로 거부하고, `open` 이면 그대로 전달합니다. 위반 횟수에 포함하지 않습니다. |

### 2.7 기록 내용

```
TIME (UTC)           TYPE             SEVERITY  ACTION  RULE                        CLIENT                 REQUEST   REASON
2026-12-10 04:28:57  inbound.blocked  medium    block   dlp.pii.rrn                 127.0.0.1 key:default  req_...   sensitive data in request (rrn=1)
2026-12-10 04:28:56  inbound.blocked  medium    block   dlp.keyword.classification  127.0.0.1 key:default  req_...   sensitive data in request (keyword=1)
```

- 규칙 ID: `dlp.pii.<종류>`, `dlp.secret.<규칙>`, `dlp.keyword.<id>`
- 이벤트의 증거(evidence)는 마스킹된 값과 위치입니다. 예: `900101-1****** [user message 0, block]`. 탐지된 원래 값은 이벤트, 로그, SIEM 메시지에 남지 않습니다.
- 심각도: `block` 은 `medium`, `redact` 와 `alert` 는 `low`

조회 예:

```sh
shield events --since 24h --rule dlp.pii.rrn
shield requests --since 7d --verdict block
shield requests --since 7d --verdict redact
```

### 2.8 적용 확인 절차 [변경: 시험용 요청 기록]

`chat` 함수는 [acceptance-test.md 2장](acceptance-test.md#2-시험-준비) 의 것입니다. 번호는 시험용 가상 값입니다. 실제 개인의 정보를 사용하지 마십시오.

```sh
chat '제 주민등록번호는 900101-1234568 입니다'
shield events --since 1m
```

기대 결과: `HTTP 403`, `"code":"sensitive_data_blocked"`, 메시지에 `주민등록번호 1건`. `shield events` 에 `inbound.blocked`, `RULE` `dlp.pii.rrn`. 이 요청 뒤에도 `shield blocks` 에 차단 대상이 생기지 않습니다.

## 3. 응답 DLP (`response_dlp`)

모델의 응답을 사용자에게 전달하기 전에 검사합니다. 기본으로 켜져 있습니다.

| 항목 | 설정 | 기본값 | enterprise 프로필 |
|---|---|---|---|
| 개인정보 | `response_dlp.pii` | `rrn: redact`, `card: block` | `rrn`, `passport`, `driver_license`, `account`, `phone`, `email`: `redact`, `card`: `block` |
| 마스킹 범위 | `response_dlp.pii_mask` | `partial` | 같음 |
| 인증정보 | `response_dlp.secrets` | `block` | 같음 |
| 카나리 토큰 | `response_dlp.canary` | `block`, 심각도 `critical` | 같음(`shield init` 이 토큰 파일 생성) |
| 시스템 프롬프트 유출 | `response_dlp.system_prompt_leak` | `alert` | 같음 |
| 마크다운 이미지·링크를 이용한 반출 | `response_dlp.markdown_exfil` | 예시 파일 참조 | 같음 |

그 밖의 항목(위험 코드, 터미널 제어 문자, 숨김 문자)은 [config/shield.example.yaml](../../config/shield.example.yaml) 의 `response_dlp` 절을 참조하십시오.

조치별로 사용자에게 보이는 것:

| 조치 | 일반 응답 | 스트리밍 응답 |
|---|---|---|
| `redact` | 해당 값이 가려진 응답. 예: `요청하신 번호는 900101-1****** 입니다.` | 같음. 값이 여러 조각에 걸쳐 있어도 가립니다(`holdback_chars`). |
| `block` | HTTP 200, `finish_reason` 이 `content_filter`, 본문이 안내 문구로 바뀜 | 그 지점에서 스트림을 끝내고 `finish_reason: content_filter` 를 보냅니다. `messages.stream_notice: true`(enterprise 프로필)이면 마지막 조각에 안내 문구가 들어가고, `false`(기본)이면 문구 없이 끝납니다([4장](#4-차단-안내-문구-messages)). |

`block` 된 일반 응답의 예:

```json
{"choices":[{"finish_reason":"content_filter","index":0,"message":{"content":"보안 정책에 따라 응답이 차단되었습니다. 문의: 정보보호팀 (내선 1234)","role":"assistant"}}], "...": "..."}
```

- 응답이 차단되어도 HTTP 상태는 200 입니다. 업무 시스템은 `finish_reason` 이 `content_filter` 인 경우를 처리해야 합니다.
- 스트리밍에서는 차단 지점 이전에 이미 전달된 글자는 회수할 수 없습니다. Shield 는 판정에 필요한 만큼의 글자를 보류했다가 내보내므로(`response_dlp.holdback_chars`, 기본 64자) 탐지 대상 값 자체는 전달되지 않습니다.
- 기록: 이벤트 `response.redacted`(심각도 `medium`) 또는 `response.blocked`, 접속기록 `redact` 또는 `block`.

## 4. 차단 안내 문구 (`messages`)

```yaml
messages:
  language: ko
  contact: "문의: 정보보호팀 (내선 1234)"
```

| 키 | 의미 | 기본 문구(`language: ko`) |
|---|---|---|
| `language` | 기본 문구의 언어. `en`(기본) / `ko` | - |
| `blocked` | 공격으로 판정되어 차단된 요청의 문구 | 보안 정책에 따라 요청이 차단되었습니다. |
| `response_blocked` | 차단된 응답을 대신하는 문구 | 보안 정책에 따라 응답이 차단되었습니다. |
| `sensitive_data_blocked` | 요청 DLP 로 거부된 요청의 첫 문장. 뒤에 탐지 종류가 붙습니다. | 요청에 민감정보가 포함되어 차단되었습니다. |
| `contact` | 모든 차단 문구 끝에 붙는 문의처 | (없음) |
| `stream_notice` | `true` 이면 스트리밍 응답(`/v1/chat/completions`, `/v1/completions`)이 차단될 때 안내 문구를 마지막 글 조각으로 보냅니다. 기본 `false`, enterprise 프로필 `true` | - |

- 각 문구는 500자 이하이며 줄바꿈을 넣을 수 없습니다.
- **공격 차단 문구(`blocked`)에는 차단 사유를 적지 마십시오.** 사유를 알려 주면 공격자가 우회 방법을 찾는 데 쓰입니다. Shield 의 기본 문구도 사유를 포함하지 않습니다.
- 오류 코드(`request_blocked`, `sensitive_data_blocked` 등)는 번역되지 않습니다.
- 리로드로 반영됩니다.

공격 차단 응답 예:

```json
{"error":{"code":"request_blocked","message":"보안 정책에 따라 요청이 차단되었습니다. 문의: 정보보호팀 (내선 1234)","param":null,"type":"invalid_request_error"}}
```

`stream_notice` 의 기본값이 `false` 인 이유는 이전 버전의 스트림 형식을 그대로 유지하기 위해서입니다. `false` 이면 채팅 화면에서 답변이 설명 없이 끊깁니다. `true` 이면 이미 전달된 글 뒤에 빈 줄을 두고 안내 문구가 이어서 표시됩니다. 스트림의 마지막 조각 예:

```json
{"choices":[{"delta":{"content":"\n\n보안 정책에 따라 응답이 차단되었습니다. 문의: 정보보호팀 (내선 1234)"},"finish_reason":"content_filter","index":0}], "...": "..."}
```

일반 응답, Ollama 네이티브 경로, Responses API 는 이 설정과 무관하게 항상 안내 문구를 전달합니다.

## 5. Shield 가 저장하는 데이터

| 데이터 | 위치 | 프롬프트·응답 내용 포함 여부 | 보존 |
|---|---|---|---|
| 보안 이벤트 | 이력 DB `events` | 마스킹한 발췌(최대 200자)만. 요청 DLP·응답 DLP 이벤트는 마스킹된 값만 | `history.retention.events_days` (기본 365, enterprise 730) |
| 접속기록 | 이력 DB `request_log` | **포함하지 않음.** 일시, 키 ID, 사용자 ID, IP, 경로, 모델, 결과, 토큰 수, 처리 시간 | `history.retention.request_log_days` (기본 90, enterprise 730) |
| 감사 추적 | 이력 DB `admin_access_log` | 해당 없음(관리자 행위) | 이벤트와 같은 기간 |
| 저장 원문 | 이력 DB `raw_requests` | **포함.** `history.store_raw: true` 일 때만, 암호화하여 저장 | `request_log_days` 와 같은 기간 |
| Responses API 대화 상태 | `responses-state.json` | 포함(대화 이어가기용). 암호화하여 저장 | `inbound.responses_api` 설정. `persist: false` 로 끌 수 있음 |
| 서비스 로그 | journald | 이벤트 요약(규칙 ID, 요청 ID 등). 프롬프트 내용 없음 | journald 설정 |
| SIEM 전송 | 수집기 | 이벤트와 같은 내용(마스킹한 발췌) | 수집기 정책 |

- 정상 요청(탐지 없음)의 프롬프트와 응답은 **어디에도 저장하지 않습니다.**
- 공격으로 탐지된 요청의 이벤트에는 탐지 근거가 된 부분의 발췌가 남습니다. 공격 문장에 개인정보가 섞여 있을 수 있으므로 이벤트 조회 권한도 관리 대상입니다([admin-security.md](admin-security.md)).
- 부하가 매우 높아 접속기록 기록 대기열이 가득 차면 접속기록을 버리고 건수를 셉니다(`shield_history_request_log_dropped_total`). 0 이 아닌 값이 보이면 원인을 확인하십시오.
- 모델 이름을 읽기 전에 거부된 요청(잘못된 키, 속도 제한 등)은 접속 주소당 1분에 60건까지만 기록합니다. 정상 처리된 요청은 항상 기록합니다([operations.md 5.2](operations.md#52-접속기록-shield-requests-읽기)).

## 6. 저장 데이터 보호

### 6.1 원문 저장 (`history.store_raw`)

기본값은 `false` 이며, 이 상태가 개인정보 최소 수집 원칙에 맞습니다. 사고 분석을 위해 탐지된 요청의 원문이 필요한 경우에만 켜십시오.

켜면 다음과 같이 동작합니다.

| 항목 | 동작 |
|---|---|
| 저장 대상 | 공격 탐지기가 차단하거나 경보한 요청의 본문. 정상 요청, 요청 DLP 로 거부된 요청, 응답 측 탐지는 저장하지 않습니다. |
| 크기 | 요청당 1 MiB 까지. 넘는 요청은 저장하지 않습니다. |
| 암호화 | AES-256-GCM. 키는 `history.raw_encryption_key_file` |
| 조회 | `GET /admin/events/{id}/raw`, `admin` 역할만. 조회 사실은 감사 추적에 남습니다. |
| 보존 | `history.retention.request_log_days` 가 지나면 삭제 |
| 디스크 부족 | 여유 공간이 부족하면 원문 저장을 먼저 중단합니다. |

설정 [root · 변경, 재시작 필요]:

```sh
(umask 077; openssl rand -hex 32 > /etc/shield/secrets/raw.key)
chown shield:shield /etc/shield/secrets/raw.key
```

```yaml
history:
  store_raw: true
  raw_encryption_key_file: /etc/shield/secrets/raw.key
```

조회 [읽기 · admin]:

```sh
curl -sS -H @<(AUTH_ADMIN) http://127.0.0.1:9000/admin/events/<EVENT_ID>/raw
```

`<EVENT_ID>` 는 `shield events --json` 출력의 `event_id` 입니다. `auditor`, `operator` 토큰은 403 `insufficient_role` 을 받습니다.

원문은 암호화해서만 저장합니다. 키 파일 없이 `store_raw: true` 로 설정하면 설정 오류이며, `shield --check` 가 오류를 표시하고 서비스가 기동하지 않습니다. 재시작 전에 반드시 `shield --check` 를 실행하십시오.

### 6.2 키와 파일 권한

| 파일 | 내용 | 권한 |
|---|---|---|
| `/etc/shield/shield.yaml` | 설정. API 키와 관리자 토큰은 해시(SHA-256)만 저장 | 0600, `shield` |
| `/etc/shield/secrets/` | 발급 직후의 키·토큰 원본, 원문 암호화 키 | 0700 / 0600 |
| `/var/lib/shield/history.db` | 이력 DB | 디렉터리 0700 |
| `/var/lib/shield/history.db.chain.key` | 감사 체인 키(HMAC-SHA256) | 0600 |
| `/var/lib/shield/responses-state.key` | 대화 상태 암호화 키 | 0600 |

- 키 파일을 다른 사용자가 쓸 수 있으면 사용을 거부합니다. 다른 사용자가 읽을 수 있으면 경고합니다.
- 이력 DB 파일 자체는 암호화하지 않습니다(원문 저장분만 암호화). DB 에는 IP, 키 ID, 사용자 ID 와 이벤트 발췌가 있으므로 디스크 암호화(LUKS 등)와 백업 암호화를 적용하십시오.
- 키 관리 시스템(KMS, HSM) 연동은 제공하지 않습니다. 키는 파일로 관리합니다.
- 원문 암호화 키를 분실하면 저장된 원문을 복구할 수 없습니다. 백업 대상은 [operations.md 8장](operations.md#8-백업과-복구) 을 참조하십시오.

**원문 암호화 키와 감사 체인 키의 관계.** 운영 중 키를 바꾸기 전에 반드시 확인하십시오.

| 경우 | 감사 체인 키 | 주의 |
|---|---|---|
| 설치 후에 `raw_encryption_key_file` 을 추가(일반적인 경우) | `/var/lib/shield/history.db.chain.key` 파일을 계속 사용 | 감사 추적의 무결성 검증에 영향이 없습니다. |
| 이력 DB 를 처음 만들 때부터 `raw_encryption_key_file` 이 설정되어 있었음 | `history.db.chain.key` 파일이 없고, 원문 암호화 키에서 파생 | **원문 암호화 키를 교체하거나 삭제하면 기존 기록의 무결성 검증이 실패합니다.** 키를 바꾸지 마십시오. |

어느 경우인지는 `ls /var/lib/shield/history.db.chain.key` 로 확인합니다(파일이 있으면 첫 번째 경우). `raw_encryption_key_file` 을 추가하거나 바꾸면 Responses API 대화 상태 파일의 암호화 키도 함께 바뀌므로, 그 시점에 저장되어 있던 대화는 이어가지 못할 수 있습니다.

### 6.3 보존 기간과 파기

- 보존 기간이 지난 기록은 자동으로 삭제합니다. 감사 체인은 삭제 지점을 서명하여 이후 기록의 검증이 유지됩니다.
- 접속기록도 감사 체인 키로 연결된 해시 체인에 포함됩니다(이력 DB 스키마 5 부터). 접속기록의 수정·삭제·위조는 무결성 검증에서 드러납니다([operations.md 7.1](operations.md#71-무결성-검증)). 체인 키를 잃거나 바꾸면 기존 접속기록도 검증할 수 없게 되므로 백업 대상에 반드시 포함하십시오.
- `history.max_db_mb` 를 설정하면 용량 상한을 넘을 때 보존 기간 전에도 오래된 이벤트를 삭제합니다. 보존 의무가 있으면 사용하지 않거나 충분히 크게 잡으십시오.
- 특정 사용자의 기록만 골라 삭제하는 기능은 없습니다. 정보주체의 삭제 요구에 대응해야 하면 보존 기간 설정과 조직의 절차로 처리하십시오.
- 제품을 제거할 때의 이력 보존·파기는 [install.md 9.3](install.md#93-제거-감사-이력-보존-root--변경) 을 참조하십시오.

## 7. 전송 구간 보호

| 구간 | 보호 | 설정 |
|---|---|---|
| 클라이언트 → Shield | TLS 1.2 / 1.3(AEAD 암호, ECDHE 키 교환). 필요 시 클라이언트 인증서(mTLS) | `tls`, `tls.min_version`, `tls.client_ca` |
| 브라우저 기반 클라이언트 | HSTS 헤더 | `tls.hsts_max_age_s` (기본 0 = 끔) |
| Shield → 모델 서버 | 같은 서버(루프백)이면 평문 가능. 다른 서버이면 `https://` 권장 | `upstream.url` |
| Shield → SIEM | TLS(RFC 5425) 권장 | `siem.targets[].transport: tls` |
| 관리 API | 루프백. 원격이면 TLS + mTLS | `admin.tls` |

- `tls.hsts_max_age_s` 는 API 포트만이 아니라 **호스트 이름 전체**에 적용됩니다. 같은 이름으로 HTTP 서비스를 함께 운영하면 켜지 마십시오. 켜는 경우의 예: `31536000`(1년).
- 암호 모듈은 Rust 의 `rustls` 와 `ring` 입니다. KCMVP 검증필 암호모듈이 아니며 국산 알고리즘(ARIA, SEED, LEA)을 지원하지 않습니다([compliance.md 5장](compliance.md#5-보유하지-않은-인증과-제약)).

## 8. 메모리와 장애 분석 자료

- 코어 덤프를 비활성화합니다(유닛의 `LimitCORE=0`, 기동 시 프로세스 설정). 코어 파일에는 처리 중이던 프롬프트와 키가 들어갈 수 있기 때문입니다.
- `SHIELD_ALLOW_CORE_DUMPS=1` 은 장애 분석용이며 운영 환경에서 사용하지 마십시오.
- 서비스 로그에는 프롬프트 내용, API 키, 토큰을 기록하지 않습니다.

## 9. 한계

- 요청 DLP 와 응답 DLP 는 **정해진 형식의 값**을 찾습니다. 주소는 한국 주소 형식만, 이름은 라벨이 붙은 경우만 찾습니다([2.2](#22-탐지-종류와-마스킹-형식)). 라벨 없는 이름, 병력처럼 형식이 없는 개인정보와 문맥으로만 알 수 있는 기밀(미공개 실적, 설계 내용)은 찾지 못합니다.
- 의도적으로 형식을 바꾼 값(글자 사이에 기호 삽입, 한글 숫자 표기, 여러 메시지로 분할, 인코딩)은 놓칠 수 있습니다. 띄어 쓴 사업자등록번호, 표의 머리글에 라벨이 있고 값이 칸에 있는 이름도 찾지 못합니다. 요청 DLP 는 실수를 막는 장치이며 내부자의 고의 반출을 막는 장치가 아닙니다.
- 형식이 비슷한 일반 숫자(주문번호, 일련번호)가 걸릴 수 있습니다(오탐). 도입 초기에는 `alert` 로 실태를 본 뒤 조치를 정하십시오.
- 사전 기반 개체명 인식, 문서 지문(fingerprint), 정확 일치 데이터 매칭(EDM), 기계학습 분류는 제공하지 않습니다. 전용 DLP 제품을 대체하지 않습니다.
- 모델 서버에 저장된 대화 기록, 모델 서버의 로그는 Shield 의 관리 범위 밖입니다.
