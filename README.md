# LLM Shield

온프레미스 LLM(vLLM, Ollama, llama.cpp, TGI 등 OpenAI 호환 API) 최앞단에 두는 **Rust 기반 보안 프록시**입니다.

- **공격 자동 차단**: 프롬프트 인젝션, 탈옥, 프로토콜 공격, 자원 남용을 탐지하고 차단합니다.
- **자동 유출 차단**: 응답 DLP, egress 통제, 요청과 매칭되지 않는 응답 차단으로 요청 없이 데이터가 나가는 것을 막습니다.
- **알림과 히스토리**: 차단 내역을 등록된 webhook host로 전송하고, 내부 DB에 변조 탐지 가능한 이력으로 남깁니다.

> **상태**: MVP 구현 진행 중입니다. 프록시 기반(인증, rate limit, 요청 검증, 스트리밍 검사, 확장 trait)이 들어가 있고 탐지기·DLP·히스토리·알림·자동 차단은 작업 중입니다. [08. 구현 구조](docs/08-implementation.md) 참고.

## 구조

```
 Client ──TLS──▶ Ingress ─▶ Auth ─▶ RateLimit ─▶ Normalize ─▶ Inbound Detectors ─▶ Policy
                                                                                      │
 Client ◀── Response DLP ◀── Stream Inspector ◀── Upstream client ◀───────────────────┘──▶ LLM 서버
                                                                                             │
             Egress Proxy (default-deny, 요청 컨텍스트 바인딩) ◀── LLM 서버의 모든 외부 통신 ─┘
             Event Bus ─▶ History DB (해시 체인) ─▶ Webhook Notifier ─▶ 등록된 host들
```

## 문서

| 문서 | 내용 |
|---|---|
| [01. 개요와 아키텍처](docs/01-overview-architecture.md) | 요구사항 정리, 전체 구조, 핵심 원칙 |
| [02. 기능 명세](docs/02-features.md) | Inbound Guard, Response DLP, Egress Guard, 운영 기능 |
| [03. Rust 설계](docs/03-rust-design.md) | 워크스페이스, 크레이트, 핵심 trait, 요청 흐름 |
| [04. 알림과 히스토리](docs/04-notification-history.md) | Webhook API 규격, host 등록, 히스토리 스키마, 차단 기록 |
| [05. 방어 기법 목록](docs/05-defense-techniques.md) | 88개 방어 기법, 결정적/확률적 방식 비교, 근거 |
| [06. 자동 차단](docs/06-auto-block.md) | 차단 대상 선정, 즉시 차단 신호, 단계적 차단 |
| [07. 위협 리서치](docs/07-threat-research.md) | 공격 기법 카탈로그 조사 결과 요약 |
| [08. 구현 구조](docs/08-implementation.md) | 크레이트 구성, 요청 처리 순서, 확장 지점 |
| [설정 예시](config/shield.example.yaml) | 전체 설정 파일 예시 |

## 로드맵

| 단계 | 범위 |
|---|---|
| MVP | 리버스 프록시(스트리밍 포함), 인증·rate limit, 룰 탐지, 한국형 PII/시크릿 DLP, canary, webhook 알림, 히스토리 DB, 자동 차단, shadow mode |
| v1 | Egress forward proxy + 요청 컨텍스트 바인딩, nftables 템플릿, ONNX 분류기, hot reload, Prometheus |
| v2 | Tool-call guard, 간접 인젝션 검사, DNS 가드, 관리 UI, 멀티테넌트 정책 |

## 라이선스

[Apache License 2.0](LICENSE)
