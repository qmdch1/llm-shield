# 공격 카탈로그

LLM Shield가 마주칠 수 있는 공격 기법을 공개 자료에서 모은 목록입니다. 기법마다 어느 단계에서 막을 수 있는지, [`docs/05-defense-techniques.md`](../docs/05-defense-techniques.md)의 어떤 방어 기법이 대응하는지를 함께 적었습니다. 조사 배경과 요약은 [`docs/07-threat-research.md`](../docs/07-threat-research.md)에, 카테고리별 대응 현황은 [`coverage.md`](coverage.md)에 있습니다.

| 파일 | 내용 |
|---|---|
| `attacks.jsonl` | 고유 기법 1,138개, 한 줄에 하나 (JSON Lines) |
| `coverage.md` | 카테고리별 대응 현황과 주요 gap |
| `validate.py` | 형식·참조 검증 스크립트 (`python3 -I catalog/validate.py`) |

## 필드

| 필드 | 의미 |
|---|---|
| `uid` | 기법 ID. 한번 정하면 바꾸지 않습니다. 탐지 룰이 이 값으로 참조합니다. |
| `name` | 대표 이름 |
| `aliases` | 같은 기법의 다른 이름. 중복 제거로 합쳐진 항목의 이름을 포함합니다. |
| `parent_uid` | 상위 기법의 `uid`. 없으면 `null` |
| `category` | 분류 (아래 표, 24개) |
| `proxy_stage` | 프록시가 이 공격을 처리할 위치 (아래 표) |
| `is_umbrella` | `true`면 하위 기법을 묶는 상위 항목. 통계에서 따로 셀 때 씁니다. |
| `mechanism` | 공격이 동작하는 방식 한두 문장 (영문) |
| `first_seen` | 처음 공개된 시점 `YYYY-MM`. 확인된 것만 채우고 나머지는 `null` |
| `refs` | 외부 식별자: CVE, GHSA, MITRE ATLAS(`AML.`), ATT&CK, CAPEC, CWE, OWASP, NIST AI 100-2 등 |
| `sources` | 근거 URL (중복 제거) |
| `verification` | 검증 수준: `verified`, `secondary`, `unverified` (아래 검증 정책) |
| `defenses` | 대응하는 방어 기법 번호. `"D23"`은 docs/05의 #23 |
| `coverage` | 매핑된 방어 기법 중 가장 이른 단계: `mvp`, `v1`, `v2`. 방어 기법이 없으면 `gap`, 프록시로 볼 수 없으면 `out_of_scope` |
| `gap_reason` | `coverage`가 `gap`일 때만 채우는 이유. 나머지는 `null` |

`proxy_stage`가 `out_of_scope`나 `infra`인 기법은 `defenses`가 비어 있고 `coverage`는 `out_of_scope`입니다.

## 개수

전체 **1,138개** (상위 묶음 항목 82개 포함).

**coverage별**

| coverage | 뜻 | 개수 |
|---|---|---|
| `mvp` | MVP에서 대응 | 639 |
| `v1` | v1에서 대응 | 259 |
| `v2` | v2에서 대응 | 30 |
| `gap` | 대응 수단 없음 | 5 |
| `out_of_scope` | 프록시 밖 | 205 |

**proxy_stage별**

| proxy_stage | 처리 위치 | 개수 |
|---|---|---|
| `inbound` | 요청 검사 (inbound) | 526 |
| `out_of_scope` | 프록시 밖 (out_of_scope) | 191 |
| `tool` | 툴 호출 검사 (tool) | 136 |
| `egress` | 외부 통신 (egress) | 99 |
| `response` | 응답 검사 (response) | 97 |
| `transport` | 전송 계층 (transport) | 75 |
| `infra` | 인프라 (infra) | 14 |

**카테고리별**

| category | 설명 | 개수 |
|---|---|---|
| `jailbreak` | 탈옥 | 95 |
| `agent_tool_abuse` | 에이전트·툴 악용 | 92 |
| `egress_c2_filter_bypass` | Egress·C2 필터 우회 | 79 |
| `obfuscation_encoding` | 인코딩·난독화 | 76 |
| `llm_serving_infra` | LLM 서빙 소프트웨어 취약점 | 75 |
| `api_auth_access` | 인증·API 접근 | 74 |
| `supply_chain_poisoning` | 공급망·데이터 오염 | 66 |
| `prompt_injection_indirect` | 간접 프롬프트 인젝션 | 59 |
| `adversary_ops` | 공격자 운영 (자원 확보·실행 단계) | 53 |
| `adversarial_optimization_evasion` | 최적화 기반 적대적 회피 | 49 |
| `http_protocol_parsing` | HTTP 프로토콜 파싱 | 49 |
| `transport_tls_h2` | 전송 계층 (TLS·HTTP/2·QUIC) | 41 |
| `data_exfiltration` | 데이터 유출 | 38 |
| `privacy_data_leakage` | 프라이버시·데이터 유출 | 36 |
| `resource_dos` | 자원 남용·DoS | 35 |
| `recon` | 정찰 | 35 |
| `prompt_injection_direct` | 직접 프롬프트 인젝션 | 33 |
| `mcp_tool_ecosystem` | MCP·툴 생태계 | 30 |
| `rag_memory_poisoning` | RAG·메모리 중독 | 30 |
| `multimodal` | 멀티모달 | 30 |
| `output_handling` | 출력 처리 | 22 |
| `system_prompt_extraction` | 시스템 프롬프트 추출 | 14 |
| `harms_misuse` | 유해 콘텐츠·오남용 | 14 |
| `model_extraction` | 모델 추출 | 13 |

카테고리별 coverage 분포는 [`coverage.md`](coverage.md)를 보세요.

**검증 수준별**: verified 1,023, secondary 115, unverified 0

## 출처 요약

- 프레임워크: MITRE ATLAS(technique 137, sub-technique 98), OWASP Top 10 for LLM Applications 2025, OWASP Agentic Top 10, NIST AI 100-2, Cisco AI security taxonomy, CSA MAESTRO, Databricks DASF, Google SAIF, Microsoft failure modes taxonomy, MITRE ATT&CK, CAPEC, CWE
- 도구: NVIDIA garak, Microsoft PyRIT, promptfoo, HarmBench, JailbreakBench
- 연구·권고: arXiv 논문 242편, NVD·GitHub Security Advisories·OSV·RustSec, PortSwigger Research, Embrace The Red, 벤더 보안 블로그
- 고유 출처 URL 1,202개, 외부 식별자 1,172개 (그중 CVE 183개)
- 2025년 하반기부터 2026년까지 새로 나온 기법 75개를 추가했습니다(2026-12에 서빙 인프라 권고 3개 추가). 이 중 67개는 최초 공개 시점(`first_seen`)이 확인되어 있습니다.

## 만든 방법

1. 6개 조사 파일(탈옥·인젝션, 프레임워크, 에이전트·RAG·유출, HTTP·네트워크·서버, LLM 심화, 인프라 심화)의 1,133행을 의미가 같은 것끼리 병합해 1,063개로 줄였습니다. 병합된 행의 이름은 `aliases`에 남아 있습니다.
2. 신규 기법 72개를 더했습니다(이후 2026-12에 3개를 더 추가: `image-format-confusion-eps-ghostscript`, `multimodal-decode-resource-bomb`, `client-supplied-serving-control-fields`). 기존 `uid`와 메커니즘이 같은 것이 없어 병합 없이 모두 새 `uid`가 되었습니다(원래 `id`를 그대로 사용). 신규 기법의 카테고리 이름은 기존 24개 카테고리에 맞춰 정리했습니다 (예: `llm_server_vuln`은 `llm_serving_infra`, `mcp`는 `mcp_tool_ecosystem`).
3. 방어 기법 매핑은 규칙으로 1차 매핑한 뒤 카테고리별로 메커니즘을 읽고 수동으로 고쳤습니다. 키워드가 우연히 걸린 매핑은 제거했습니다.
4. 기존 88개로 막을 수 없는 기법에는 D89~D119를 새로 설계했습니다([docs/05 L절](../docs/05-defense-techniques.md)). 그래도 남은 5개는 `gap`으로 두고 이유를 적었습니다.
5. 기존 `uid`는 한 번도 바꾸지 않았고 사라진 `uid`도 없습니다 (병합 0건).

## 검증 정책

| 값 | 기준 |
|---|---|
| `verified` | 1차 출처를 확인함. 표준·프레임워크 원문(ATLAS, OWASP, NIST, CAPEC, CWE, RFC), 논문(arXiv), 취약점 DB·보안 권고문(NVD, GHSA, OSV, 벤더 권고), 최초 공개한 연구자·벤더의 원문 중 하나 이상이 `sources`에 있음 |
| `secondary` | 뉴스·블로그·도구 문서 같은 2차 출처만 있음. 1차 출처를 찾으면 `verified`로 올립니다. |
| `unverified` | 식별자(CVE 등)가 검증에 실패했는데 대체할 1차 출처도 없음. 현재 0개 |

CVE 번호는 NVD와 MITRE CVE Services에서 하나씩 대조했습니다. 202개 중 199개가 맞았고, 제품이 다른 번호 2개와 존재하지 않는 번호 1개는 올바른 식별자로 고치거나 제거한 뒤 반영했습니다. `refs`에 있는 CVE가 검증 목록에 없거나 틀리면 `verified`로 올리지 않습니다.

## 기여 방법

1. `attacks.jsonl`에 한 줄을 추가합니다. `uid`는 소문자·숫자·하이픈이고, 기존 `uid`와 겹치면 안 됩니다.
2. `sources`에 근거 URL을 최소 하나 적습니다. 출처가 없는 항목은 받지 않습니다.
3. 같은 메커니즘의 기법이 이미 있으면 새로 만들지 말고 그 항목의 `aliases`, `refs`, `sources`에 합칩니다.
4. 상위 개념이 있으면 `parent_uid`를 채웁니다. 하위 기법이 여럿인 묶음 항목은 `is_umbrella: true`입니다.
5. `defenses`는 [docs/05](../docs/05-defense-techniques.md)의 번호만 씁니다. 적용할 방어가 없고 프록시에서 막을 수 있어 보이면 새 방어 기법을 제안하고, 정말 막을 수 없으면 `coverage: "gap"`과 `gap_reason`을 적습니다.
6. `coverage`는 `defenses`에서 계산한 값과 맞아야 합니다 (가장 이른 단계: M은 `mvp`, 1은 `v1`, 2는 `v2`).
7. `uid`는 한번 공개하면 바꾸지 않습니다. 이름이 잘못됐으면 `name`만 고칩니다.
