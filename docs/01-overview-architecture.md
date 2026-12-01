# 01. 개요와 아키텍처

## 요구사항

| 요구사항 | 실제로 필요한 것 |
|---|---|
| 공격 자동 차단 | **Inbound Guard**: 프롬프트 인젝션, 탈옥, 프로토콜 공격, 남용 탐지와 차단 |
| 요청 없이 데이터가 나가는 것 차단 | ① **Response DLP**: 응답에 섞여 나가는 민감정보 차단<br>② **Egress Guard**: LLM 서버나 툴·플러그인이 외부로 직접 통신하는 것 차단<br>③ **Unsolicited 차단**: 대응하는 요청이 없는 응답·연결 차단 |
| 차단 내역 알림 | **Notifier**: 정해진 API 규격으로 등록된 host에 전송 |
| 차단 이력 보관 | **History**: 내부 DB에 IP, 방어 이유, 조치를 기록 |

**전제**
- 업스트림은 OpenAI 호환 API입니다(vLLM, Ollama, TGI, llama.cpp server).
- SSE 스트리밍 응답을 지원합니다.

## 전체 구조

```
                         ┌──────────────────── LLM Shield (Rust) ────────────────────┐
 Client ──TLS──▶ [Ingress]─▶ Auth ─▶ RateLimit ─▶ Normalize ─▶ Inbound Detectors ─┐  │
                         │                                                        ▼  │
                         │                                              Policy Engine │
                         │                                     (allow/redact/block)   │
                         │                                                        │  │
                         │   ◀── Response DLP ◀── Stream Inspector ◀── Upstream ◀─┘  │
 Client ◀────────────────┤        (PII/Secret/Canary)              Client(hyper)      │──▶ LLM 서버
                         │                                                            │   (vLLM 등)
                         │  [Egress Proxy :3128]  ◀── LLM 서버의 모든 외부 통신 ───────│◀──┘
                         │   allowlist + 요청 컨텍스트 매칭 → 아니면 차단             │
                         │                                                            │
                         │  Event Bus (tokio mpsc) ─▶ History DB (해시 체인)          │
                         │                         └▶ Webhook Notifier ─▶ 등록된 host │
                         │                         └▶ Prometheus /metrics             │
                         └────────────────────────────────────────────────────────────┘

 네트워크 강제: LLM 서버 호스트는 nftables로 egress를 기본 차단(default-deny)하고,
               Shield의 egress 포트로 나가는 통신만 허용합니다.
```

## 핵심 원칙

1. **유일한 출구를 Shield로 만든다.** 프록시만으로는 "알아서 나가는 데이터"를 막을 수 없습니다. 프로세스가 프록시 설정을 무시하고 직접 소켓을 열면 그만이기 때문입니다. 네트워크 레이어에서 default-deny를 걸고 Shield만 통과시킵니다.
2. **LLM 서버는 Shield를 통해서만 접근 가능하게 한다.** LLM 서버를 127.0.0.1에 바인딩하거나 방화벽으로 Shield 외 접근을 막습니다.
3. **확률적 탐지로 넓게 거르고, 결정적 통제로 최종 피해를 막는다.** 인젝션 탐지는 뚫릴 수 있다는 전제로, 실제 피해(유출, 외부 통신, 위험한 툴 실행)가 나는 지점은 결정적 방식으로 막습니다. [05. 방어 기법 목록](05-defense-techniques.md) 참고.
4. **히스토리를 먼저 쓰고 알림을 보낸다.** 알림 서버가 죽어 있어도 이벤트는 유실되지 않습니다.
5. **알림과 로그가 또 다른 유출 경로가 되면 안 된다.** 증거는 마스킹한 발췌만 남깁니다.

## 성능 목표

| 항목 | 목표 |
|---|---|
| 룰 기반 검사 추가 지연 | p99 < 5ms |
| ONNX 분류기(CPU, 512토큰) | p99 < 30ms (GPU면 < 5ms) |
| 스트리밍 첫 토큰 추가 지연 | < 50ms |
| 처리량 | 단일 노드 수천 RPS (병목은 LLM 쪽) |

## 한계

- 프롬프트 인젝션 탐지는 **확률적**이라 100% 차단은 불가능합니다. 그래서 canary, egress 차단, tool-call 제한 같은 결정적 통제와 겹쳐 쓰는 다층 방어로 설계했습니다.
- Egress 차단의 실효성은 호스트 방화벽 설정에 달려 있습니다.
- 스트리밍 DLP의 hold-back 버퍼 크기는 지연과 탐지율 사이의 트레이드오프입니다.
