# 08. 구현 구조 (MVP)

[03. Rust 설계](03-rust-design.md)를 실제 코드로 옮긴 결과입니다. 기능 크레이트는 서로를 직접 참조하지 않고 `shield-core`의 trait만 구현합니다. 조립은 `bin/shield`의 `build_registry` 한 곳에서 합니다.

## 크레이트

| 크레이트 | 역할 | 상태 |
|---|---|---|
| `shield-core` | 공통 타입(`Stage`, `Finding`, `Action`, `Source`, `SecurityEvent`, `InspectCtx`...), 확장 trait, `Registry`, 활성 요청 테이블 | 구현 |
| `shield-config` | YAML 스키마(serde), `${VAR}` 치환, 검증, 평문 키 → SHA-256 변환 | 구현 |
| `shield-proxy` | axum/hyper 리버스 프록시, 인증·rate limit·요청 검증, 탐지 파이프라인, SSE 스트림 검사, TLS | 구현 |
| `shield-detect` | 정규화(NFKC·제로폭·confusables·한글·디코딩 변형), 룰 탐지기(injection EN/KO, special token, structure) | 구현 |
| `shield-policy` | `WeightedPolicy`(탐지기·단계 가중치, 카테고리별 합산) | 구현 |
| `shield-history` | 히스토리 DB(SQLite), 해시 체인, outbox, 비차단 `EventSink` | 구현 |
| `shield-notify` | webhook 전송(HMAC 서명), 재시도, circuit breaker, digest | 구현 |
| `shield-dlp` | 응답 DLP(PII·시크릿·canary·system prompt 유출·exfil 링크·유니코드 밀수) | 구현 |
| `shield-block` | 자동 차단 `BlockList`(신원 우선순위, strike, 단계적 차단, 재시작 복원) | 구현 |
| `shield-admin` | 관리 API(`listen.admin`, Bearer 토큰 = `SHIELD_ADMIN_TOKEN` 환경변수) | 구현 |
| `bin/shield` | CLI(`--config`, `--check`, `--hash-key`), 조립, graceful shutdown | 구현 |

## 요청 처리 순서 (`shield-proxy/src/handler.rs`)

1. request_id(UUID v7) 발급, `Source` 계산 (`X-Forwarded-For`는 `trusted_proxies`에서 온 경우만 신뢰)
2. `BlockList::is_blocked` (IP 기준)
3. 전역 동시성 제한 (초과 시 503)
4. 경로·메서드 allowlist. 허용되지 않은 경로는 404이고, LLM 서버 관리 경로(`/api/pull`, `/metrics` 등)면 `admin_endpoint_probe` 이벤트 + `record_violation`
5. IP별 rate limit → API 키 인증(실패 시 401, `record_auth_failure`) → 서명된 사용자(`X-Shield-User`) 확인
6. `BlockList::is_blocked` (키·사용자 포함) → 키별 rate limit → 활성 요청 테이블 등록
7. Content-Type, 본문 크기, 엄격한 JSON(중복 키·깊이), 엔드포인트별 검증(모르는 필드, 금지 파라미터, `max_tokens` cap, `n` 상한, 메시지 수, system role 정책, 모델 RBAC)
8. `Normalizer` → 저비용 `Detector` 병렬 실행 → 필요 시 고비용 `Detector` → `PolicyEngine::decide`
9. 차단이면 403 + 고정 문구(이유 비노출), `inbound.blocked` 이벤트, `record_violation`
10. 업스트림 전달(클라이언트 인증 헤더 대신 `upstream.api_key`). 응답은 `ResponseInspector` 체인을 거침. 스트리밍 중 차단되면 `finish_reason: "content_filter"` 청크와 `[DONE]`을 보내고 끊음

프로토콜 검사(인증, rate limit, 파라미터 정책 등)는 shadow mode에서도 항상 적용됩니다. shadow mode는 탐지기·응답 검사기 결과만 기록하고 차단하지 않습니다. 탐지기 오류·타임아웃은 `failure_policy`에 따라 차단(closed) 또는 통과(open)하고, 어느 쪽이든 `system.degraded` 이벤트를 냅니다.

## 확장 지점 (`shield-core`)

| trait | 등록 | 용도 |
|---|---|---|
| `Normalizer` | `Registry::with_normalizer` | 원문 → `NormalizedText { primary, variants, findings }`. 정규화 중 제거한 Tag 문자 등은 `findings`로 보고 |
| `Detector` | `Registry::with_detector` | `stages()`에 해당하는 텍스트만 받음. `cost()`가 `Expensive`면 저비용 단계에서 차단이 확정되지 않았을 때만 실행 |
| `PolicyEngine` | `Registry::with_policy` | findings → `Action`. 기본값은 `ThresholdPolicy`(최고 점수와 임계값 비교) |
| `ResponseInspectorFactory` / `ResponseInspector` | `Registry::with_response_inspector` | 응답마다(choice마다) 새 인스턴스. `feed(chunk)`가 내보낼 텍스트(`emit_text`)를 돌려주므로 hold-back 버퍼와 마스킹을 직접 구현. 등록 순서대로 체인 |
| `EventSink` | `Registry::with_sink` | 모든 `SecurityEvent` 수신. 응답 전에 순서대로 await하므로 빠르게 큐에 넣고 반환. 히스토리 sink를 먼저 등록 |
| `BlockList` | `Registry::with_blocklist` | `is_blocked`, `record_violation`, `record_auth_failure`. 즉시 차단 신호, 신원 우선순위, `never_block_ip`, 단계적 차단은 구현체가 결정. 차단이 생기면 `BlockInfo`를 반환하고, 프록시가 `principal.quarantined` 이벤트를 발행 |
| `ActiveRequestTable` | `Registry::with_active_requests` | 진행 중 요청(DashMap). egress guard가 같은 인스턴스를 공유 |

등록 예시 (`bin/shield/src/main.rs`의 `build_registry`):

```rust
Registry::new()
    .with_normalizer(Arc::new(shield_detect::Normalizer::from_config(&cfg)))
    .with_detector(Arc::new(shield_detect::RulesDetector::load(&cfg)?))
    .with_policy(Arc::new(shield_policy::WeightedPolicy::new(&cfg)))
    .with_blocklist(auto_block.clone())
    .with_response_inspector(Arc::new(shield_detect::DlpFactory::new(&cfg)))
    .with_sink(history_sink)   // 먼저: 히스토리(outbox)
    .with_sink(Arc::new(TracingSink))
```

탐지기별 설정은 `inbound.detectors.<이름>` 아래 자유 키로 두고 `DetectorConfig::settings::<T>()`로 읽습니다. 그 외 섹션(`response_dlp`, `auto_block`, `notify`, `history`, `egress`)은 예시 설정 그대로 타입이 정의돼 있습니다.

## 테스트

`cargo test --workspace`. `crates/shield-proxy/tests/`는 127.0.0.1:0에 mock 업스트림(axum)과 Shield를 띄우고 통과(일반·스트리밍), 인증 실패, rate limit, 경로 차단, 본문 크기, 금지 파라미터, 탐지기 차단, 스트리밍 중간 차단, 응답 마스킹, shadow mode, fail-closed/open을 검증합니다. 테스트용 탐지기·검사기·sink 구현(`tests/common/mod.rs`)은 확장 지점 사용 예시이기도 합니다.

## 아직 안 된 것

- Egress forward proxy(v1), nftables 연동(`auto_block.kernel_drop`), PostgreSQL 드라이버
- mTLS(`tls.client_ca`), JWT, hot reload, Prometheus 형식 지표(현재 `/admin/metrics`는 JSON)
- 정확한 토큰 수 계산(입력 토큰은 글자 수 기반 추정, 쿼터는 업스트림 `usage`로 보정)
- 이미지 등 텍스트가 아닌 content part는 거부(D25 매직 바이트 검증은 허용 시 적용할 규칙으로 문서화)

2026-12 점검에서 확인된 부분 구현·누락 항목과 조치 내용은 [05. 방어 기법](05-defense-techniques.md)의 "구현 점검" 절을 참고하세요.
