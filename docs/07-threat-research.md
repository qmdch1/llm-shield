# 07. 위협 리서치 요약

프록시가 마주칠 수 있는 공격 기법을 공개 자료에서 최대한 수집해 카탈로그로 만들었습니다(2026-12 기준, 수집 진행 중).

## 결과

| 기준 | 개수 |
|---|---|
| 원본 수집 (중복 포함) | 1,133 |
| 의미가 같은 항목 병합 후 | **1,063** |
| 상위 묶음 항목 제외 | 981 |
| 프록시가 막거나 탐지할 수 있는 것 | **866** |
| 프록시로는 원천적으로 못 보는 것 (학습 데이터 오염, 모델 백도어, GPU 하드웨어 등) | 197 |

**처리 위치별**

| 위치 | 개수 |
|---|---|
| 요청 검사 (inbound) | 507 |
| 툴 호출 검사 | 110 |
| 외부 통신 (egress) | 92 |
| 응답 검사 | 88 |
| 전송 계층 (TLS·HTTP) | 69 |

**많은 영역**: 탈옥 92, egress·C2 우회 78, 인코딩·난독화 76, 에이전트·툴 악용 75, 인증·API 66, LLM 서빙 소프트웨어 취약점 64

## 출처

- 프레임워크: MITRE ATLAS (technique 137, sub-technique 98), OWASP Top 10 for LLM Applications 2025, OWASP Agentic Top 10, NIST AI 100-2, Cisco AI security taxonomy, CSA MAESTRO, Databricks DASF, Google SAIF, Microsoft failure modes taxonomy
- 도구: NVIDIA garak, Microsoft PyRIT, promptfoo, HarmBench, JailbreakBench
- 연구·블로그: arXiv 논문 약 150편, Embrace The Red, PortSwigger Research, MITRE ATT&CK (TA0010, TA0011), NVD, GitHub Security Advisories

## 아직 공개하지 않은 것

카탈로그 원본은 일부 CVE 번호가 2차 출처로만 확인된 상태라 검증 후 `research/`에 추가할 예정입니다.

## 남은 조사 영역

Lakera·Pillar 분류 체계, promptfoo 취약점 DB, ENISA, gRPC·protobuf 파싱 공격, safetensors·GGUF 헤더 공격, 알림 폭주로 SOC를 마비시키는 공격, webhook SSRF 변형, 출력을 통한 CSV 수식 주입.
