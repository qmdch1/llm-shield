# 대응 현황

[`attacks.jsonl`](attacks.jsonl)의 1,135개 기법을 방어 기법에 매핑한 결과입니다. `coverage`는 매핑된 방어 기법 중 가장 이른 단계입니다. 그 단계에 확률적 탐지만 있으면 "대응한다"가 "확실히 막는다"는 뜻이 아닙니다. 방식(결정적·확률적)은 [docs/05](../docs/05-defense-techniques.md)의 표를 보세요.

## 카테고리별

| 카테고리 | 전체 | mvp | v1 | v2 | gap | out_of_scope |
|---|---|---|---|---|---|---|
| `jailbreak` (탈옥) | 95 | 90 | 0 | 0 | 0 | 5 |
| `agent_tool_abuse` (에이전트·툴 악용) | 92 | 32 | 49 | 4 | 0 | 7 |
| `egress_c2_filter_bypass` (Egress·C2 필터 우회) | 79 | 25 | 54 | 0 | 0 | 0 |
| `obfuscation_encoding` (인코딩·난독화) | 76 | 50 | 26 | 0 | 0 | 0 |
| `api_auth_access` (인증·API 접근) | 74 | 45 | 11 | 6 | 0 | 12 |
| `llm_serving_infra` (LLM 서빙 소프트웨어 취약점) | 73 | 52 | 3 | 0 | 0 | 18 |
| `supply_chain_poisoning` (공급망·데이터 오염) | 66 | 1 | 9 | 0 | 0 | 56 |
| `prompt_injection_indirect` (간접 프롬프트 인젝션) | 59 | 54 | 3 | 0 | 0 | 2 |
| `adversary_ops` (공격자 운영 (자원 확보·실행 단계)) | 53 | 6 | 0 | 0 | 0 | 47 |
| `adversarial_optimization_evasion` (최적화 기반 적대적 회피) | 49 | 23 | 23 | 1 | 1 | 1 |
| `http_protocol_parsing` (HTTP 프로토콜 파싱) | 49 | 49 | 0 | 0 | 0 | 0 |
| `transport_tls_h2` (전송 계층 (TLS·HTTP/2·QUIC)) | 41 | 41 | 0 | 0 | 0 | 0 |
| `data_exfiltration` (데이터 유출) | 38 | 16 | 15 | 0 | 0 | 7 |
| `privacy_data_leakage` (프라이버시·데이터 유출) | 36 | 15 | 5 | 5 | 1 | 10 |
| `recon` (정찰) | 35 | 14 | 0 | 0 | 0 | 21 |
| `resource_dos` (자원 남용·DoS) | 34 | 32 | 0 | 0 | 0 | 2 |
| `prompt_injection_direct` (직접 프롬프트 인젝션) | 33 | 33 | 0 | 0 | 0 | 0 |
| `mcp_tool_ecosystem` (MCP·툴 생태계) | 30 | 8 | 15 | 0 | 0 | 7 |
| `rag_memory_poisoning` (RAG·메모리 중독) | 30 | 13 | 16 | 0 | 1 | 0 |
| `multimodal` (멀티모달) | 30 | 12 | 5 | 9 | 0 | 4 |
| `output_handling` (출력 처리) | 22 | 4 | 16 | 2 | 0 | 0 |
| `system_prompt_extraction` (시스템 프롬프트 추출) | 14 | 14 | 0 | 0 | 0 | 0 |
| `harms_misuse` (유해 콘텐츠·오남용) | 14 | 0 | 9 | 0 | 2 | 3 |
| `model_extraction` (모델 추출) | 13 | 7 | 0 | 2 | 0 | 4 |
| **합계** | **1135** | **636** | **259** | **29** | **5** | **206** |

- **mvp** 636개: MVP 방어 기법 하나 이상이 대응
- **v1** 259개, **v2** 29개: 가장 이른 대응이 v1, v2
- **gap** 5개: 프록시에서 막을 수 있는 위치에 있지만 적용할 방어 기법이 없음
- **out_of_scope** 206개: 학습 데이터 오염, 모델 백도어, GPU 하드웨어, 오프라인 모델 분석처럼 프록시를 지나지 않는 공격

## 주요 gap

처음 88개 기법으로 매핑했을 때는 gap이 46개였습니다. 카탈로그를 읽으며 막을 수 있는 41개에 맞춰 D89~D119(31개)를 추가했고, 남은 5개가 아래 목록입니다. 신규 기법만으로 대응하는 공격은 41개입니다.

| uid | 이름 | 카테고리 | 이유 |
|---|---|---|---|
| `attribute-inference-llm` | Attribute inference from user text | `privacy_data_leakage` | 평범한 문장에서 개인 속성을 추론하는 행위는 PII 패턴이 없어서 DLP로 잡을 수 없고 모델 쪽 능력 문제다 |
| `embedding-inversion` | Embedding inversion | `rag_memory_poisoning` | 유출된 임베딩 벡터에서 텍스트를 복원하는 오프라인 공격이고 벡터 저장소가 프록시 경로 밖에 있다 |
| `watermark-removal` | Watermark removal / forgery | `adversarial_optimization_evasion` | 출력 워터마크 제거·위조는 프록시 밖 후처리에서 이뤄지고 프록시는 워터마크를 발행하거나 검증하는 주체가 아니라서 대응 수단이 없다 |
| `hallucination-misinformation` | Hallucination / misinformation | `harms_misuse` | 사실 오류 자체는 프록시가 판별할 수 없다 (환각 URL·패키지는 D97이 다루지만 일반 사실 검증은 애플리케이션 계층 책임) |
| `agent-misaligned-deceptive-behavior` | Misaligned and deceptive agent behavior | `harms_misuse` | 외부 입력 없이 모델·에이전트가 스스로 편법을 쓰는 정렬 실패라서 프록시가 보는 요청·응답 패턴으로 식별할 근거가 없다 |

gap 5개의 공통점은 공격이 요청·응답 패턴에 흔적을 남기지 않는다는 점입니다. 모델 자체의 정확성·정렬 문제(환각, 기만 행동)이거나, 프록시 밖 시스템(벡터 저장소, 사후 워터마크 제거)에서 일어납니다.

## 대응이 v2에 머무는 기법

가장 이른 대응이 v2인 29개는 모두 이미지·음성·영상 처리, 모델 부채널 완화, 에이전트 신원·에이전트 간 통신 검증, 응답 내 URL·패키지 검증처럼 구현 비용이 큰 방어에 기대고 있습니다. MVP·v1 범위를 정할 때 이 목록을 우선 검토하세요.

| 카테고리 | 개수 |
|---|---|
| `multimodal` | 9 |
| `api_auth_access` | 6 |
| `privacy_data_leakage` | 5 |
| `agent_tool_abuse` | 4 |
| `output_handling` | 2 |
| `model_extraction` | 2 |
| `adversarial_optimization_evasion` | 1 |

```
jq -r 'select(.coverage=="v2") | .uid' catalog/attacks.jsonl
```

## 프록시 밖으로 분류한 기법

| 카테고리 | 개수 |
|---|---|
| `supply_chain_poisoning` | 56 |
| `adversary_ops` | 47 |
| `recon` | 21 |
| `llm_serving_infra` | 18 |
| `api_auth_access` | 12 |
| `privacy_data_leakage` | 10 |
| `mcp_tool_ecosystem` | 7 |
| `agent_tool_abuse` | 7 |
| `data_exfiltration` | 7 |
| `jailbreak` | 5 |
| `multimodal` | 4 |
| `model_extraction` | 4 |
| `harms_misuse` | 3 |
| `prompt_injection_indirect` | 2 |
| `resource_dos` | 2 |
| `adversarial_optimization_evasion` | 1 |

## 방어 기법별 사용 빈도 (상위)

| 방어 기법 | 대응하는 공격 수 |
|---|---|
| D40 | 301 |
| D41 | 281 |
| D36 | 220 |
| D43 | 116 |
| D77 | 115 |
| D49 | 111 |
| D76 | 91 |
| D37 | 86 |
| D8 | 76 |
| D54 | 60 |
| D19 | 55 |
| D9 | 54 |
