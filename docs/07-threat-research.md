# 07. 위협 리서치 요약

프록시가 마주칠 수 있는 공격 기법을 공개 자료에서 수집해 카탈로그로 만들었습니다(2026-12 기준). 전체 목록은 [`catalog/attacks.jsonl`](../catalog/attacks.jsonl)에 있고, 필드 설명과 검증 정책은 [`catalog/README.md`](../catalog/README.md), 카테고리별 대응 현황은 [`catalog/coverage.md`](../catalog/coverage.md)에 있습니다.

## 결과

| 기준 | 개수 |
|---|---|
| 원본 수집 (중복 포함) | 1,208 |
| 의미가 같은 항목 병합 후 | **1,138** |
| 상위 묶음 항목 제외 | 1,056 |
| 프록시가 막거나 탐지할 수 있는 것 | **927** |
| 프록시가 볼 수 있는 위치지만 대응 수단이 없는 것 | 5 |
| 프록시로는 원천적으로 못 보는 것 (학습 데이터 오염, 모델 백도어, GPU 하드웨어 등) | 206 |

원본 1,208행은 기존 수집 1,133행과 2025년 하반기부터 2026년까지의 신규 조사 72행, 2026-12 서빙 인프라 권고 조사 3행입니다. 신규 75개는 기존 항목과 메커니즘이 겹치지 않아 모두 별도 기법으로 남았습니다. 2026-12에 추가한 3개는 이미지 포맷 혼동(EPS→Ghostscript), 멀티모달 디코드 자원 폭탄, 클라이언트가 보내는 분산 서빙 제어 필드입니다.

**처리 위치별** (프록시 밖 206개 제외)

| 위치 | 개수 |
|---|---|
| 요청 검사 (inbound) | 523 |
| 툴 호출 검사 | 136 |
| 외부 통신 (egress) | 99 |
| 응답 검사 | 96 |
| 전송 계층 (TLS·HTTP) | 75 |

**대응 단계별**

| 가장 이른 대응 | 개수 |
|---|---|
| MVP | 638 |
| v1 | 259 |
| v2 | 30 |
| 대응 없음 (gap) | 5 |

**많은 영역**: 탈옥 95, 에이전트·툴 악용 92, Egress·C2 필터 우회 79, 인코딩·난독화 76, LLM 서빙 소프트웨어 취약점 75, 인증·API 접근 74, 간접 프롬프트 인젝션 59

카탈로그를 매핑하면서 기존 88개 방어 기법으로 막을 수 없는 공격이 나와 31개(#89~#119)를 추가했습니다. [docs/05 L절](05-defense-techniques.md)을 보세요. 그래도 남는 5개의 이유는 [`catalog/coverage.md`](../catalog/coverage.md)에 적었습니다. 이후 abliteration(Heretic)처럼 변조된 모델이 업스트림에 서빙되는 위험에 대응하는 #120(업스트림 거절 무결성 점검)을 더해 방어 기법은 총 120개이고, `refusal-direction-ablation`은 `out_of_scope`에서 `mvp`로 바뀌었습니다(mvp 639, out_of_scope 205).

## 출처

- 프레임워크: MITRE ATLAS (technique 137, sub-technique 98), OWASP Top 10 for LLM Applications 2025, OWASP Agentic Top 10, NIST AI 100-2, Cisco AI security taxonomy, CSA MAESTRO, Databricks DASF, Google SAIF, Microsoft failure modes taxonomy
- 도구: NVIDIA garak, Microsoft PyRIT, promptfoo, HarmBench, JailbreakBench
- 연구·블로그: arXiv 논문 242편, Embrace The Red, PortSwigger Research, MITRE ATT&CK (TA0010, TA0011), NVD, GitHub Security Advisories

## 검증

CVE 번호는 NVD와 MITRE CVE Services에서 하나씩 대조했습니다. 202개 중 199개가 맞았고 나머지 3개(제품이 다른 번호 2개, 존재하지 않는 번호 1개)는 고쳐서 반영했습니다. 항목마다 `verification` 값이 있어 1차 출처를 확인한 것(`verified` 1,023개)과 2차 출처만 있는 것(`secondary` 115개)을 구분합니다. 기준은 [`catalog/README.md`](../catalog/README.md)에 있습니다.

## 남은 조사 영역

Lakera·Pillar 분류 체계, promptfoo 취약점 DB, ENISA, gRPC·protobuf 파싱 공격, safetensors·GGUF 헤더 공격(일부는 카탈로그에 반영), 알림 폭주로 SOC를 마비시키는 공격, webhook SSRF 변형.
