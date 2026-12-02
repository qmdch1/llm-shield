# LLM Shield

온프레미스 LLM(vLLM, Ollama, llama.cpp, TGI 등 OpenAI 호환 API) 최앞단에 두는 **Rust 기반 보안 프록시**입니다.

- **공격 자동 차단**: 프롬프트 인젝션, 탈옥, 프로토콜 공격, 자원 남용을 탐지하고 차단합니다.
- **자동 유출 차단**: 응답 DLP, egress 통제, 요청과 매칭되지 않는 응답 차단으로 요청 없이 데이터가 나가는 것을 막습니다.
- **알림과 히스토리**: 차단 내역을 등록된 webhook host로 전송하고, 내부 DB에 변조 탐지 가능한 이력으로 남깁니다.

> **상태**: MVP 구현 완료(`feat/mvp`). 프록시, 입력 탐지·정책, 응답 DLP, 히스토리(해시 체인), webhook 알림, 자동 차단, 관리 API가 동작합니다. Egress Guard는 v1 범위입니다. [08. 구현 구조](docs/08-implementation.md) 참고.

## 빠른 시작

```sh
curl -fsSL https://raw.githubusercontent.com/qmdch1/llm-shield/main/install.sh | sh   # 설치
shield init --detect                                                                    # 설정, API 키 생성
shield --config ./shield.yaml                                                           # 실행 (root면 --systemd 사용)
```

이후 `shield doctor --self-test`로 확인하고, 클라이언트의 `base_url`을 `http://<호스트>:8443/v1`로 바꿉니다. Docker, 소스 빌드, 클라이언트 예제는 [설치 가이드](docs/INSTALL.md)를 참고하세요.

## AI 에이전트로 설치하기

Claude Code, Codex, Cursor 같은 AI 코딩 에이전트에게 아래 문장을 그대로 전달하세요. 에이전트는 [AGENTS.md](AGENTS.md)의 절차(설치, 설정 생성, 검증, 보고)를 따르고, 방화벽 변경이나 LLM 서버 재시작처럼 시스템에 영향을 주는 작업은 먼저 물어봅니다.

```text
https://github.com/qmdch1/llm-shield 를 내 서버의 LLM 앞에 설치해줘. AGENTS.md 절차를 따라줘.
```

## 동작 방식

<p align="center">
  <picture>
    <source media="(prefers-reduced-motion: reduce)" srcset="docs/assets/flow-static.svg">
    <img src="docs/assets/flow.svg" alt="LLM Shield 트래픽 흐름: 정상 요청, 공격 차단과 알림, 응답 DLP, egress 차단, 자동 격리" width="100%">
  </picture>
</p>

| # | 장면 | 트래픽 위치 | 하는 일 |
|---|---|---|---|
| 01 | 정상 요청 | Gate → Normalize → Detect → Policy → LLM → Response DLP | 인증·rate limit·스키마 검사와 탐지를 통과한 요청만 업스트림으로 전달 |
| 02 | 공격 차단 | Normalize → Detect → Policy | base64·유니코드 등으로 숨긴 인젝션을 정규화로 풀어 탐지, 403(이유 비노출), 히스토리 기록, webhook 알림 |
| 03 | 응답 유출 차단 | Response DLP | 스트리밍 응답의 주민번호·전화·카드·API 키·canary·system prompt 유출을 청크 경계와 무관하게 마스킹/차단 |
| 04 | 요청 없는 유출 차단 | Egress Guard *(v1)* | 요청 컨텍스트와 매칭되지 않는 LLM 서버의 외부 통신을 default-deny로 차단 |
| 05 | 자동 차단 | Auto-block → Gate | 위반 strike 누적 시 사용자 > API 키 > IP 순으로 대상을 골라 단계적으로 격리, 이후 요청은 입구에서 거부 |

모든 차단 이벤트는 History DB(SHA-256 해시 체인)에 먼저 기록되고, outbox를 거쳐 HMAC 서명된 webhook으로 등록된 host에 전달됩니다.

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
