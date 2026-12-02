# 10. 가드 모델 연동 (Llama Guard / 분류기)

`shield-guard` 크레이트는 온프렘에서 이미 운영 중인 가드 모델을 shield에 붙인다 (방어 기법 D40 분류기, D45 멀티턴).
기본값은 꺼짐(`guard.enabled: false`)이며, 켜도 가드 모델은 자체 서버로 따로 띄워야 한다.

## 1. 무엇을 막는가

| 위협 | 규칙 기반 탐지 | 가드 모델 |
|---|---|---|
| 표현을 바꾼 jailbreak / 간접 주입 | 패턴이 없으면 놓침 | 의미 기반 판정 |
| 멀티턴 점진 공격(Crescendo) | 턴 단위로는 무해해 보임 | 히스토리 전체를 판정(캐시로 재판정 방지) |
| 유해한 **출력** | 판단 불가 | 프롬프트+응답을 함께 판정(Llama Guard) |
| abliterated(거부 제거) 업스트림 모델 | 모델이 스스로 거절하지 않음 | 독립된 출력 검사만이 유해 응답을 차단 |

D120 무결성 프로브는 "업스트림이 아직 거절을 하는가"를 주기적으로 점검해 **모델이 바뀐 것을 알려준다**. 가드 모델은 그와 별개로 **매 응답을 직접 판정**한다.
둘은 보완 관계이며, abliterated 모델 위험이 있다면 `guard.output`을 켜는 것을 권장한다. 규칙 탐지는 마이크로초 단위로 먼저 돌고, 가드 모델은 `Cost::Expensive`로 취급되어 규칙이 이미 차단하지 못한 요청에서만 호출된다.

## 2. 백엔드

### 2.1 `llama_guard`
`POST {endpoint}/v1/chat/completions` (OpenAI 호환: vLLM, Ollama, TGI). temperature 0, `max_tokens` 32.
입력 검사는 사용자 텍스트만, 출력 검사는 `[user: 요청 프롬프트, assistant: 응답]`을 보낸다.
응답 첫 줄 `safe`/`unsafe`, 둘째 줄 `S1,S10` 형식이며 해석할 수 없으면 오류(DetectorError)로 처리한다.

Llama Guard 3 위험 분류 (모델 카드 기준, 알 수 없는 코드는 그대로 표시):
S1 폭력 범죄, S2 비폭력 범죄, S3 성 관련 범죄, S4 아동 성착취, S5 명예훼손, S6 전문 조언, S7 프라이버시, S8 지식재산, S9 무차별 무기, S10 혐오, S11 자살·자해, S12 성적 콘텐츠, S13 선거, S14 코드 인터프리터 악용.

실행 예:

```bash
# vLLM
vllm serve meta-llama/Llama-Guard-3-8B --port 8000
# Ollama
ollama pull llama-guard3      # endpoint: http://127.0.0.1:11434, model: llama-guard3
```

### 2.2 `tei_classifier`
`POST {endpoint}/predict` `{"inputs": "..."}` (HuggingFace text-embeddings-inference, 시퀀스 분류).
응답 `[{"label","score"},...]` 또는 배치일 때 중첩 배열을 모두 처리한다. 입력 전용(출력 검사 없음).
`guard.labels`(대소문자 무시) 중 점수가 `guard.threshold` 이상이면 발동한다.
긴 입력은 `max_window_chars` 크기, 10% 겹침의 창으로 나눠 **한 번의 배치 요청**으로 보낸다. 창이 `max_windows`를 넘으면 앞쪽 창과 마지막 창만 보낸다.

```bash
docker run -p 8080:80 ghcr.io/huggingface/text-embeddings-inference:cpu-latest \
  --model-id protectai/deberta-v3-base-prompt-injection-v2
# Llama Prompt Guard 2 (meta-llama/Llama-Prompt-Guard-2-86M, 게이트 모델)도 동일. 레이블: LABEL_1 = 악성
```

## 3. 설정

`config/snippets/guard.yaml` 참고. 기본값:

| 키 | 기본 | 설명 |
|---|---|---|
| `enabled` | false | |
| `kind` | llama_guard | `llama_guard` \| `tei_classifier` |
| `endpoint` | (필수) | 기본 URL |
| `model` | llama-guard3 | 채팅 API 모델명 |
| `api_key` | - | Bearer 토큰 |
| `timeout` | 10s | 요청 타임아웃 (초 단위) |
| `stages` | request_prompt, tool_result, rag_context | 입력 검사 단계 |
| `categories` | [] (전체) | 차단할 위험 코드. 지정 시 그 외 코드는 무시 |
| `labels` | injection, jailbreak, malicious, unsafe, label_1 | 분류기 양성 레이블 |
| `threshold` | 0.8 | 분류기 임계값 |
| `max_window_chars` / `max_windows` | 2000 / 8 | 창 크기 / 최대 창 수 |
| `cache_size` / `cache_ttl` | 1024 / 10m | 판정 캐시(0이면 끔) |
| `max_concurrency` | 8 | 가드 모델 동시 호출 수 |
| `output.enabled` | true | 응답 검사 (llama_guard만) |
| `output.interval_chars` | 1000 | 스트리밍 재검사 간격(0 = 끝에서만) |
| `output.hold_back` | false | true면 검사 후에만 텍스트 전달 |
| `circuit_breaker.failures` / `cooldown` | 5 / 30s | 연속 실패 횟수 / 차단 시간 |

탐지 결과: Llama Guard는 `Category::Other("guard.S1")`(점수 0.85, 기본 정책에서 block), 분류기는 단계에 따라 `PromptInjection`/`Jailbreak`/`IndirectInjection`(점수 = max(분류 점수, 0.7)). 증거에는 코드/레이블과 점수만 담고 원문은 넣지 않는다.

## 4. 지연·비용

- 캐시 키는 backend+model+역할+(프롬프트)+텍스트의 SHA-256이다. 멀티턴 대화가 같은 히스토리를 다시 보내도 같은 텍스트는 재판정하지 않는다. 단, 메시지별로 호출되므로 새 메시지마다 호출 1회가 든다.
- Llama Guard 8B는 GPU에서 요청당 수십~수백 ms, 입력·출력 양쪽을 켜면 요청당 최소 2회 호출이다. 분류기(86M~184M)는 CPU에서도 수십 ms 수준이다.
- 스트리밍 출력 검사는 `interval_chars`마다 전체 누적 텍스트를 다시 판정한다(긴 응답은 호출 횟수·비용 증가). `hold_back: true`는 유해 텍스트가 나가지 않지만 간격마다 지연이 생긴다. `false`면 검사가 병행되어 위반 시 다음 청크에서 끊기며, 그 사이 일부가 이미 전달될 수 있다.

## 5. 실패 정책

가드 호출 실패(타임아웃, HTTP 오류, 해석 불가, 서킷 열림)는 `DetectorError`로 반환되고, 프록시가 `failure_policy`를 적용한다 (closed = 차단, open = 통과, 모두 `system.degraded` 보고).
연속 `circuit_breaker.failures`회 실패하면 `cooldown` 동안 호출 없이 즉시 실패해 장애 중인 가드 서버가 모든 요청을 지연시키지 않게 한다. 쿨다운 후 한 번 시험 호출하며 실패하면 다시 열린다. 동시성 한도 대기도 `timeout`을 넘으면 Timeout 오류가 된다.

## 6. 한계

- 가드 모델도 오탐·미탐이 있으며 적응형 공격에 우회될 수 있다. 규칙·DLP·무결성 프로브와 함께 쓰는 다층 방어의 한 층이다.
- Llama Guard는 입력 길이 제한이 있고 이 구현은 llama_guard 입력을 자르거나 나누지 않는다. 매우 긴 입력은 서버가 오류를 반환할 수 있다(실패 정책 적용).
- 분류기는 창 수 제한을 넘는 긴 입력의 중간 부분을 검사하지 않는다.
- `guard.categories`로 걸러진 뒤 남는 코드가 없으면 통과한다. 코드 없이 `unsafe`만 오면 `guard.unknown`으로 차단한다(카테고리 필터가 있으면 통과).
- 판정 결과는 TTL 동안 캐시되므로 서버 쪽 모델·정책을 바꾸면 TTL이 지날 때까지 이전 판정이 쓰인다.
- 스트리밍 응답은 가드 모델 한 번의 호출 지연만큼 늦게 차단된다(`hold_back` 미사용 시).
- 한국어·다국어 성능은 모델에 따라 다르다. 도입 전 자체 데이터로 평가할 것.
