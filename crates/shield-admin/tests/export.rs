//! Report export (`GET /admin/export/{dataset}`, `shield_admin::export`):
//! the role matrix, refusals, the range, both formats, paging and the
//! audit trail of exports.

use std::net::IpAddr;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{HeaderMap, Method, Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use serde_json::Value;
use shield_admin::{router, AdminRole, AdminState, AdminToken};
use shield_config::HistoryConfig;
use shield_core::datetime::{self, SignedDuration, UtcDateTime};
use shield_core::{Action, EventKind, EventSink, SecurityEvent, Severity, Source, Stage};
use shield_history::{HistoryHandle, HistoryOptions, HistorySink, ManualClock, RequestLogEntry};
use tower::ServiceExt;

const ADMIN: &str = "export-admin-token-0123456789";
const OPERATOR: &str = "export-operator-token-0123456789";
const AUDITOR: &str = "export-auditor-token-0123456789";

struct Env {
    _dir: tempfile::TempDir,
    sink: Arc<HistorySink>,
    _handle: HistoryHandle,
    app: Router,
}

async fn env() -> Env {
    let dir = tempfile::tempdir().unwrap();
    let cfg = HistoryConfig {
        url: format!("sqlite://{}", dir.path().join("h.db").display()),
        ..Default::default()
    };
    let (sink, handle) = shield_history::start_with(
        &cfg,
        HistoryOptions {
            retention_interval: None,
            clock: Arc::new(ManualClock::fixed()),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let app = router(
        AdminState::new(sink.clone())
            .with_token("admin-1", ADMIN)
            .with_admin_token(
                AdminToken::from_plain("olive", OPERATOR).with_role(AdminRole::Operator),
            )
            .with_admin_token(
                AdminToken::from_plain("audrey", AUDITOR).with_role(AdminRole::Auditor),
            ),
    );
    Env {
        _dir: dir,
        sink,
        _handle: handle,
        app,
    }
}

struct Answer {
    status: StatusCode,
    headers: HeaderMap,
    text: String,
}

impl Answer {
    fn json(&self) -> Value {
        serde_json::from_str(&self.text).unwrap_or(Value::Null)
    }
}

async fn get(app: &Router, token: Option<&str>, uri: &str, extra: &[(&str, &str)]) -> Answer {
    let mut b = Request::builder().method(Method::GET).uri(uri);
    if let Some(t) = token {
        b = b.header("authorization", format!("Bearer {t}"));
    }
    for (k, v) in extra {
        b = b.header(*k, *v);
    }
    let resp = app
        .clone()
        .oneshot(b.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    Answer {
        status,
        headers,
        text: String::from_utf8(bytes.to_vec()).unwrap(),
    }
}

fn t(s: &str) -> UtcDateTime {
    datetime::parse_rfc3339(s).unwrap()
}

fn at(base: &str, mins: i64) -> UtcDateTime {
    datetime::saturating_add(t(base), SignedDuration::minutes(mins))
}

fn event(ts: UtcDateTime, ua: &str) -> SecurityEvent {
    let mut s = Source::from_peer("10.0.0.7".parse::<IpAddr>().unwrap());
    s.user_agent = Some(ua.into());
    let mut e = SecurityEvent::new(
        EventKind::InboundBlocked,
        s,
        Stage::RequestPrompt,
        Action::Block { reason: "x".into() },
    )
    .with_severity(Severity::High);
    e.ts = ts;
    e
}

fn request(ts: UtcDateTime, n: u16) -> RequestLogEntry {
    RequestLogEntry {
        request_id: uuid::Uuid::now_v7(),
        ts,
        key_id: Some("team-a".into()),
        user_id: Some(format!("user-{n}")),
        client_ip: Some("10.0.0.7".parse().unwrap()),
        model: Some("m".into()),
        path: Some("/v1/chat/completions".into()),
        prompt_tokens: Some(10),
        completion_tokens: Some(5),
        latency_ms: Some(30),
        status: Some(200),
        verdict: "allow".into(),
    }
}

const RANGE: &str = "from=2026-12-01T00:00:00Z&to=2026-12-02T00:00:00Z";

#[tokio::test]
async fn every_role_may_export_and_nothing_else_may() {
    let e = env().await;
    for ds in ["events", "requests", "audit"] {
        for tok in [ADMIN, OPERATOR, AUDITOR] {
            for fmt in ["json", "csv"] {
                let a = get(
                    &e.app,
                    Some(tok),
                    &format!("/admin/export/{ds}?{RANGE}&format={fmt}"),
                    &[],
                )
                .await;
                assert_eq!(a.status, StatusCode::OK, "{ds} {fmt}: {}", a.text);
                let cd = a.headers["content-disposition"].to_str().unwrap();
                assert!(cd.starts_with("attachment; filename=\"shield-"), "{cd}");
                assert!(cd.ends_with(&format!(".{fmt}\"")), "{cd}");
                let ct = a.headers["content-type"].to_str().unwrap();
                assert!(
                    ct.starts_with(if fmt == "csv" {
                        "text/csv"
                    } else {
                        "application/json"
                    }),
                    "{ct}"
                );
                assert_eq!(a.headers["cache-control"], "no-store");
                assert_eq!(a.headers["x-content-type-options"], "nosniff");
            }
        }
        // No token, a wrong token: 401; a browser: 403 before the token.
        let a = get(&e.app, None, &format!("/admin/export/{ds}?{RANGE}"), &[]).await;
        assert_eq!(a.status, StatusCode::UNAUTHORIZED);
        let a = get(
            &e.app,
            Some("nope-0123456789abcdef"),
            &format!("/admin/export/{ds}?{RANGE}"),
            &[],
        )
        .await;
        assert_eq!(a.status, StatusCode::UNAUTHORIZED);
        let a = get(
            &e.app,
            Some(ADMIN),
            &format!("/admin/export/{ds}?{RANGE}"),
            &[
                ("origin", "https://evil.example"),
                ("sec-fetch-site", "cross-site"),
            ],
        )
        .await;
        assert_eq!(a.status, StatusCode::FORBIDDEN);
        assert_eq!(a.json()["reason"], "browser_request");
    }
    // Not a dataset, or another method: refused.
    let a = get(
        &e.app,
        Some(AUDITOR),
        &format!("/admin/export/raw?{RANGE}"),
        &[],
    )
    .await;
    assert_eq!(a.status, StatusCode::NOT_FOUND);
    let resp = e
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/admin/export/events?{RANGE}"))
                .header("authorization", format!("Bearer {AUDITOR}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::FORBIDDEN,
        "deny by default: admin only, and no route"
    );
}

#[tokio::test]
async fn bad_queries_are_refused() {
    let e = env().await;
    for q in [
        "",
        "from=2026-12-01T00:00:00Z",
        "from=2026-12-02T00:00:00Z&to=2026-12-01T00:00:00Z",
        "from=2025-01-01T00:00:00Z&to=2026-12-01T00:00:00Z",
        "from=yesterday&to=2026-12-01T00:00:00Z",
        &format!("{RANGE}&format=xlsx"),
        &format!("{RANGE}&limit=0"),
        &format!("{RANGE}&limit=100000"),
        &format!("{RANGE}&ip=10.0.0.7"),
        &format!("{RANGE}&cursor=garbage"),
    ] {
        let a = get(
            &e.app,
            Some(AUDITOR),
            &format!("/admin/export/audit?{q}"),
            &[],
        )
        .await;
        assert_eq!(a.status, StatusCode::BAD_REQUEST, "{q}: {}", a.text);
    }
}

#[tokio::test]
async fn events_in_the_range_as_json_and_csv_with_formulas_neutralised() {
    let e = env().await;
    e.sink
        .publish(&event(at("2026-11-30T23:59:00Z", 0), "before"))
        .await;
    e.sink
        .publish(&event(
            at("2026-12-01T00:00:00Z", 0),
            "=HYPERLINK(\"x\",\"y\")",
        ))
        .await;
    e.sink
        .publish(&event(at("2026-12-01T12:00:00Z", 0), "curl/8, plain"))
        .await;
    e.sink
        .publish(&event(at("2026-12-02T00:00:00Z", 0), "after"))
        .await;
    e.sink.flush().await.unwrap();

    let a = get(
        &e.app,
        Some(AUDITOR),
        &format!("/admin/export/events?{RANGE}"),
        &[],
    )
    .await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.text);
    let v = a.json();
    assert_eq!(v["dataset"], "events");
    assert_eq!(v["rows"], 2);
    assert!(v["next_cursor"].is_null());
    assert!(a.headers.get("x-shield-export-next").is_none());
    let uas: Vec<&str> = v["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["user_agent"].as_str().unwrap())
        .collect();
    assert_eq!(
        uas,
        ["curl/8, plain", "=HYPERLINK(\"x\",\"y\")"],
        "newest first, [from, to)"
    );
    for i in v["items"].as_array().unwrap() {
        assert!(i.get("payload").is_none(), "no webhook body");
        assert!(i["hash"].is_string());
    }

    let a = get(
        &e.app,
        Some(AUDITOR),
        &format!("/admin/export/events?{RANGE}&format=csv"),
        &[],
    )
    .await;
    assert_eq!(a.status, StatusCode::OK);
    assert!(
        a.text.starts_with("\u{feff}event_id,ts,type,"),
        "{}",
        a.text
    );
    let lines: Vec<&str> = a.text.split("\r\n").filter(|l| !l.is_empty()).collect();
    assert_eq!(lines.len(), 3, "{lines:?}");
    assert!(lines[1].contains(",\"curl/8, plain\","), "{}", lines[1]);
    assert!(
        lines[2].contains(",\"'=HYPERLINK(\"\"x\"\",\"\"y\"\")\","),
        "{}",
        lines[2]
    );
    assert!(!a.text.contains(",=HYPERLINK"));
}

#[tokio::test]
async fn pages_follow_the_cursor_and_cover_every_row_once() {
    let e = env().await;
    for n in 0..12u16 {
        e.sink
            .log_request(request(at("2026-12-01T01:00:00Z", i64::from(n)), n));
    }
    // Two rows at the same millisecond: the cursor keeps them apart.
    e.sink
        .log_request(request(at("2026-12-01T01:00:00Z", 5), 99));
    e.sink.flush().await.unwrap();
    for fmt in ["json", "csv"] {
        let mut users = Vec::new();
        let mut cursor: Option<String> = None;
        let mut pages = 0;
        loop {
            let mut uri = format!("/admin/export/requests?{RANGE}&format={fmt}&limit=5");
            if let Some(c) = &cursor {
                uri.push_str(&format!("&cursor={}", c.replace(':', "%3A")));
            }
            let a = get(&e.app, Some(OPERATOR), &uri, &[]).await;
            assert_eq!(a.status, StatusCode::OK, "{}", a.text);
            pages += 1;
            if fmt == "json" {
                for i in a.json()["items"].as_array().unwrap() {
                    users.push(i["user_id"].as_str().unwrap().to_string());
                }
            } else {
                let mut lines = a.text.split("\r\n").filter(|l| !l.is_empty());
                if cursor.is_none() {
                    assert!(lines.next().unwrap().starts_with("\u{feff}request_id,"));
                } else {
                    assert!(!a.text.contains("request_id,ts"), "header only on page 1");
                    assert!(!a.text.starts_with('\u{feff}'));
                }
                for l in lines {
                    users.push(l.split(',').nth(3).unwrap().to_string());
                }
            }
            cursor = a
                .headers
                .get("x-shield-export-next")
                .map(|v| v.to_str().unwrap().to_string());
            if cursor.is_none() {
                break;
            }
        }
        assert_eq!(pages, 3, "{fmt}");
        users.sort();
        let mut want: Vec<String> = (0..12).map(|n| format!("user-{n}")).collect();
        want.push("user-99".into());
        want.sort();
        assert_eq!(users, want, "{fmt}");
    }
}

#[tokio::test]
async fn the_audit_trail_exports_its_range_and_every_export_is_audited() {
    let e = env().await;
    let store = e.sink.store();
    // Rows at the manual clock's time; the range below covers it.
    store
        .log_admin_access_from("kim", "POST /admin/reload", None, Some(200), None)
        .await
        .unwrap();
    let now = store.now();
    let from = datetime::format_rfc3339(datetime::saturating_sub(now, SignedDuration::hours(1)));
    let to = datetime::format_rfc3339(datetime::saturating_add(now, SignedDuration::hours(1)));
    let q = format!("from={from}&to={to}").replace(':', "%3A");
    let a = get(
        &e.app,
        Some(AUDITOR),
        &format!("/admin/export/audit?{q}"),
        &[],
    )
    .await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.text);
    let items = a.json()["items"].as_array().unwrap().clone();
    assert!(items
        .iter()
        .any(|i| i["admin_id"] == "kim" && i["endpoint"] == "POST /admin/reload"));
    // The export itself is a row of the trail, with its query.
    let log = store.admin_access_log(10).await.unwrap();
    let row = log
        .iter()
        .find(|r| r.endpoint == "GET /admin/export/audit")
        .expect("export audited");
    assert_eq!(row.admin_id, "audrey");
    assert_eq!(row.status, Some(200));
    assert!(row.query.as_deref().unwrap().starts_with("from="));
    // Outside the range: nothing.
    let a = get(
        &e.app,
        Some(AUDITOR),
        "/admin/export/audit?from=2020-01-01T00:00:00Z&to=2020-01-02T00:00:00Z",
        &[],
    )
    .await;
    assert_eq!(a.json()["rows"], 0);
}
