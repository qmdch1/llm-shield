# 03. Rust 설계

## 워크스페이스 구조

```
llm-shield/
├── crates/
│   ├── shield-core/      # 공통 타입: Request/Response 모델, Finding, Event, Stage, Action
│   ├── shield-detect/    # Detector trait와 구현체(rules, pii, secrets, canary, onnx)
│   ├── shield-policy/    # 점수 합산, 정책 평가, 액션 결정, 자동 차단(strike)
│   ├── shield-proxy/     # axum/hyper 리버스 프록시, SSE 스트림 검사
│   ├── shield-egress/    # CONNECT forward proxy, DNS 가드, 컨텍스트 바인딩
│   ├── shield-notify/    # outbox 소비, webhook 전송, 재시도, circuit breaker
│   ├── shield-history/   # 히스토리 DB(sqlx: SQLite/PostgreSQL), 해시 체인, 조회 API
│   └── shield-config/    # YAML 스키마(serde), 검증, hot reload
├── bin/shield/           # main: 리스너 조립, 런타임 기동
├── rules/                # 기본 시그니처 (ko/en)
├── deploy/               # systemd, nftables 템플릿, docker-compose
└── models/               # ONNX 분류기 (선택)
```

## 주요 크레이트

`tokio`, `axum`, `hyper` 1.x, `hyper-util`, `tower`/`tower-http`, `rustls`/`tokio-rustls`, `reqwest`(webhook 전송), `serde`/`serde_yaml`, `sqlx`, `regex`, `aho-corasick`, `ort`, `tokenizers`, `governor`, `arc-swap`, `notify`(파일 watch), `tracing`, `metrics` + `metrics-exporter-prometheus`, `sha2`, `hmac`, `uuid`, `hickory-dns`(DNS 가드)

보안 원칙: `#![forbid(unsafe_code)]`, CI에서 `cargo-audit`/`cargo-deny` 실행.

## 핵심 trait

```rust
pub enum Stage { RequestPrompt, ToolResult, ResponseChunk, ResponseFinal, Egress, Transport }

pub enum Method { Deterministic, Probabilistic }

pub struct Finding {
    pub detector: &'static str,
    pub rule_id: String,             // 예: "special_token_injection"
    pub category: Category,          // Injection, Jailbreak, Pii(Kind), Secret, Canary, EgressViolation...
    pub method: Method,
    pub score: f32,                  // 결정적 탐지는 1.0
    pub span: Option<Range<usize>>,  // redact용
    pub evidence: String,            // 이미 마스킹된 짧은 발췌
}

#[async_trait]
pub trait Detector: Send + Sync {
    fn id(&self) -> &'static str;
    fn stages(&self) -> &[Stage];
    fn cost(&self) -> Cost;          // Cheap(룰) / Expensive(ML) → 저비용 먼저 실행, 확정 시 short-circuit
    async fn inspect(&self, ctx: &InspectCtx, text: &str) -> Vec<Finding>;
}

pub enum Action {
    Allow,
    AllowWithAlert,
    Redact(Vec<Range<usize>>),
    Block { reason: String },
    Quarantine { target: Principal, level: u8, until: DateTime<Utc> },
}

pub trait PolicyEngine: Send + Sync {
    fn decide(&self, ctx: &InspectCtx, findings: &[Finding]) -> Action;
}

pub struct SecurityEvent {           // → History DB(outbox) → Notifier / Metrics
    pub id: Uuid,
    pub ts: DateTime<Utc>,
    pub severity: Severity,
    pub request_id: Option<Uuid>,
    pub source: Source,              // peer_ip, forwarded_chain, client_ip, user_id, key_id
    pub stage: Stage,
    pub action: Action,
    pub findings: Vec<Finding>,
}
```

## 요청 처리 흐름

1. `axum` 핸들러가 `/v1/chat/completions` 요청을 받습니다. request_id를 발급하고 활성 요청 테이블(`DashMap`)에 등록합니다. 이 테이블은 egress 컨텍스트 바인딩에도 씁니다.
2. 차단 목록(IP·사용자·키)을 확인합니다.
3. 메시지를 정규화한 뒤 저비용 탐지기를 병렬로 돌리고(`join_all`) 필요할 때만 고비용 탐지기를 실행합니다.
4. `PolicyEngine::decide` 결과가 Block이면 `403` + OpenAI 형식 에러 JSON을 반환하고 이벤트를 발행합니다. 차단 응답 문구는 고정해서 탐지 이유를 노출하지 않습니다.
5. 업스트림으로 전달합니다. 클라이언트 인증 헤더는 제거하고 내부 자격증명으로 교체합니다.
6. 스트리밍 응답은 `StreamInspector`가 SSE 이벤트를 파싱하고 hold-back 버퍼를 거쳐 DLP를 적용한 뒤 다시 직렬화합니다. Block이 나오면 스트림을 끊고 `finish_reason: "content_filter"` 청크를 보냅니다.
7. 완료되면 활성 요청 테이블에서 제거하고 `request_log`에 메타데이터를 기록합니다.
