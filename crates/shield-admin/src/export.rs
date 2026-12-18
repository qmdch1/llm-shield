//! Report export: `GET /admin/export/{dataset}` (any role; the same rows an
//! auditor can already read through `/admin/events`, `/admin/requests` and
//! `/admin/audit/access-log`, for a time range, as CSV or JSON).
//!
//! # Request
//!
//! `dataset` is `events` (security events, without the stored raw request
//! or the webhook body), `requests` (access records: metadata, never the
//! prompt) or `audit` (the admin audit trail). Query:
//!
//! - `from`, `to` (RFC 3339, both required, `from < to`, at most
//!   [`MAX_RANGE_DAYS`] apart): rows with `from <= ts < to`;
//! - `format`: `json` (default) or `csv`;
//! - `cursor`: from the previous page (below);
//! - `limit`: rows of this page, 1 to [`PAGE_ROWS`] (default).
//!
//! # Answer
//!
//! Rows come newest first, one page per request, so no answer is larger
//! than [`PAGE_ROWS`] rows and memory stays bounded however wide the range
//! is. Every answer carries `X-Shield-Export-Rows` (the rows of this page)
//! and, when more rows follow, `X-Shield-Export-Next` (the cursor of the
//! next page); the console follows it and assembles the
//! file, stopping at [`MAX_ROWS`]. The export is not a snapshot: rows
//! written while it is paged are included or not depending on their time.
//!
//! - JSON: `{"dataset", "from", "to", "rows", "items": [...],
//!   "next_cursor"}`; items have the shape of the matching list endpoint.
//! - CSV (`text/csv; charset=utf-8`, RFC 4180, CRLF line ends): a fixed
//!   header row on the first page only (without `cursor`), preceded by a
//!   UTF-8 byte order mark so spreadsheet programs read Korean text
//!   correctly. Nested values are JSON text. A text cell that starts with
//!   `=`, `+`, `-`, `@`, a tab or a carriage return gets a leading `'`:
//!   event fields hold what clients sent, and a spreadsheet must not run
//!   it as a formula.
//!
//! Both carry `Content-Disposition: attachment` with a file name made of
//! the dataset and the range. Every export is in the admin audit trail
//! like any other read (with its query).

use axum::http::{header, HeaderValue};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use shield_core::datetime::{self, SignedDuration, UtcDateTime};
use shield_history::{EventFilter, HistoryError, HistoryStore, RequestLogFilter};
use sqlx::Row;

use crate::ApiError;

/// Rows per page (one answer).
pub const PAGE_ROWS: usize = 5000;
/// Rows the console assembles into one file at most.
pub const MAX_ROWS: usize = 100_000;
/// Widest range of one export.
pub const MAX_RANGE_DAYS: i64 = 366;
/// Header with the cursor of the next page.
pub const NEXT_HEADER: &str = "x-shield-export-next";
/// Header with the number of rows of the page (both formats).
pub const ROWS_HEADER: &str = "x-shield-export-rows";
/// Rows per query of the history store (its own page limit).
const STORE_PAGE: u32 = 500;

/// The datasets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dataset {
    Events,
    Requests,
    Audit,
}

impl Dataset {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "events" => Some(Self::Events),
            "requests" => Some(Self::Requests),
            "audit" => Some(Self::Audit),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Events => "events",
            Self::Requests => "requests",
            Self::Audit => "audit",
        }
    }

    /// CSV columns, in order (keys of the JSON items).
    pub fn columns(self) -> &'static [&'static str] {
        match self {
            Self::Events => &[
                "event_id",
                "ts",
                "type",
                "severity",
                "action",
                "stage",
                "method",
                "request_id",
                "peer_ip",
                "client_ip",
                "forwarded_chain",
                "user_id",
                "key_id",
                "user_agent",
                "tls_fingerprint",
                "model",
                "path",
                "score",
                "rule_id",
                "category",
                "reason_text",
                "summary",
                "block_target",
                "block_level",
                "block_until",
                "strike_count",
                "shadow",
                "body_size",
                "prompt_tokens",
                "prev_hash",
                "hash",
            ],
            Self::Requests => &[
                "request_id",
                "ts",
                "key_id",
                "user_id",
                "client_ip",
                "model",
                "path",
                "prompt_tokens",
                "completion_tokens",
                "latency_ms",
                "status",
                "verdict",
            ],
            Self::Audit => &[
                "id",
                "ts",
                "admin_id",
                "client_ip",
                "endpoint",
                "query",
                "status",
            ],
        }
    }
}

/// The query of an export.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportQuery {
    #[serde(default, with = "shield_core::datetime::serde_rfc3339::option")]
    from: Option<UtcDateTime>,
    #[serde(default, with = "shield_core::datetime::serde_rfc3339::option")]
    to: Option<UtcDateTime>,
    format: Option<String>,
    cursor: Option<String>,
    limit: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Format {
    Json,
    Csv,
}

/// A checked export request.
struct Plan {
    dataset: Dataset,
    from: UtcDateTime,
    to: UtcDateTime,
    format: Format,
    cursor: Option<String>,
    limit: usize,
}

fn plan(dataset: &str, q: ExportQuery) -> Result<Plan, ApiError> {
    let dataset = Dataset::parse(dataset).ok_or(ApiError::NotFound)?;
    let (Some(from), Some(to)) = (q.from, q.to) else {
        return Err(ApiError::BadRequest(
            "from and to (RFC 3339) are required".into(),
        ));
    };
    if from >= to {
        return Err(ApiError::BadRequest("from must be before to".into()));
    }
    if to - from > SignedDuration::days(MAX_RANGE_DAYS) {
        return Err(ApiError::BadRequest(format!(
            "the range must not exceed {MAX_RANGE_DAYS} days"
        )));
    }
    let format = match q.format.as_deref() {
        None | Some("json") => Format::Json,
        Some("csv") => Format::Csv,
        Some(_) => {
            return Err(ApiError::BadRequest("format must be json or csv".into()));
        }
    };
    let limit = match q.limit {
        None => PAGE_ROWS,
        Some(n) if n >= 1 && n as usize <= PAGE_ROWS => n as usize,
        Some(_) => {
            return Err(ApiError::BadRequest(format!(
                "limit must be 1..={PAGE_ROWS}"
            )))
        }
    };
    let cursor = q.cursor.filter(|c| !c.is_empty());
    if cursor.as_ref().is_some_and(|c| c.len() > 200) {
        return Err(ApiError::BadRequest("invalid cursor".into()));
    }
    Ok(Plan {
        dataset,
        from,
        to,
        format,
        cursor,
        limit,
    })
}

/// One page of rows (JSON objects) and the cursor of the next one.
async fn page(store: &HistoryStore, p: &Plan) -> Result<(Vec<Value>, Option<String>), ApiError> {
    let mut items = Vec::new();
    let mut cursor = p.cursor.clone();
    loop {
        let want = (p.limit - items.len()).min(STORE_PAGE as usize) as u32;
        let (rows, next) = match p.dataset {
            Dataset::Events => {
                let f = EventFilter {
                    from: Some(p.from),
                    to: Some(p.to),
                    cursor: cursor.clone(),
                    limit: Some(want),
                    ..Default::default()
                };
                let page = store.list_events(&f).await?;
                let rows = page.items.iter().map(|e| e.to_json()).collect();
                (rows, page.next_cursor)
            }
            Dataset::Requests => {
                let f = RequestLogFilter {
                    from: Some(p.from),
                    to: Some(p.to),
                    cursor: cursor.clone(),
                    limit: Some(want),
                    ..Default::default()
                };
                let page = store.list_request_log(&f).await?;
                let rows = page
                    .items
                    .iter()
                    .map(|r| serde_json::to_value(r).unwrap_or(Value::Null))
                    .collect();
                (rows, page.next_cursor)
            }
            Dataset::Audit => audit_page(store, p.from, p.to, cursor.as_deref(), want).await?,
        };
        items.extend(rows);
        cursor = next;
        if cursor.is_none() || items.len() >= p.limit {
            return Ok((items, cursor));
        }
    }
}

/// A page of the admin audit trail in `[from, to)`, newest first; cursor
/// `<ms>:<row id>` of the last row.
///
/// The history store has no ranged query of this table (its own one returns
/// the newest rows only), so this one reads it directly with the same
/// columns and order.
async fn audit_page(
    store: &HistoryStore,
    from: UtcDateTime,
    to: UtcDateTime,
    cursor: Option<&str>,
    limit: u32,
) -> Result<(Vec<Value>, Option<String>), ApiError> {
    let from_ms = datetime::unix_millis(from);
    let to_ms = datetime::unix_millis(to);
    let n = i64::from(limit) + 1;
    let rows = match cursor {
        None => sqlx::query(
            "SELECT id, ts, admin_id, endpoint, query, status, client_ip FROM admin_access_log \
                 WHERE ts >= $1 AND ts < $2 ORDER BY ts DESC, id DESC LIMIT $3",
        )
        .bind(from_ms)
        .bind(to_ms)
        .bind(n)
        .fetch_all(store.pool())
        .await,
        Some(c) => {
            let (ms, id) = c
                .split_once(':')
                .and_then(|(ms, id)| Some((ms.parse::<i64>().ok()?, id)))
                .filter(|(_, id)| !id.is_empty())
                .ok_or_else(|| ApiError::BadRequest("invalid cursor".into()))?;
            sqlx::query(
                "SELECT id, ts, admin_id, endpoint, query, status, client_ip FROM admin_access_log \
                 WHERE ts >= $1 AND ts < $2 AND (ts < $3 OR (ts = $4 AND id < $5)) \
                 ORDER BY ts DESC, id DESC LIMIT $6",
            )
            .bind(from_ms)
            .bind(to_ms)
            .bind(ms)
            .bind(ms)
            .bind(id.to_string())
            .bind(n)
            .fetch_all(store.pool())
            .await
        }
    }
    .map_err(|e| ApiError::from(HistoryError::from(e)))?;
    let mut items = Vec::with_capacity(rows.len());
    let mut last = None;
    for r in rows.iter().take(limit as usize) {
        let get = || -> Result<(Value, String), sqlx::Error> {
            let id: String = r.try_get("id")?;
            let ts: i64 = r.try_get("ts")?;
            let v = json!({
                "id": id,
                "ts": shield_history::clock::fmt_ms(ts),
                "admin_id": r.try_get::<String, _>("admin_id")?,
                "endpoint": r.try_get::<String, _>("endpoint")?,
                "query": r.try_get::<Option<String>, _>("query")?,
                "status": r.try_get::<Option<i64>, _>("status")?,
                "client_ip": r.try_get::<Option<String>, _>("client_ip")?,
            });
            Ok((v, format!("{ts}:{id}")))
        };
        let (v, c) = get().map_err(|e| ApiError::from(HistoryError::from(e)))?;
        items.push(v);
        last = Some(c);
    }
    let next = if rows.len() > limit as usize {
        last
    } else {
        None
    };
    Ok((items, next))
}

/// A CSV cell of a JSON value (see the module docs).
pub fn csv_cell(v: &Value) -> String {
    let text = match v {
        Value::Null => return String::new(),
        Value::Bool(b) => return b.to_string(),
        Value::Number(n) => return n.to_string(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    };
    let guarded = if text.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        format!("'{text}")
    } else {
        text
    };
    if guarded.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", guarded.replace('"', "\"\""))
    } else {
        guarded
    }
}

/// CSV lines (CRLF) of `items` under `columns`, with the header row when
/// `header`.
pub fn csv(columns: &[&str], items: &[Value], header: bool) -> String {
    let mut out = String::new();
    if header {
        out.push('\u{feff}');
        out.push_str(&columns.join(","));
        out.push_str("\r\n");
    }
    let empty = Map::new();
    for item in items {
        let obj = item.as_object().unwrap_or(&empty);
        let line: Vec<String> = columns
            .iter()
            .map(|c| csv_cell(obj.get(*c).unwrap_or(&Value::Null)))
            .collect();
        out.push_str(&line.join(","));
        out.push_str("\r\n");
    }
    out
}

/// `20261210T030000Z` of `t` (file names).
fn stamp(t: UtcDateTime) -> String {
    datetime::format_rfc3339(t)
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect()
}

/// `GET /admin/export/{dataset}` (see the module docs).
pub(crate) async fn export(
    store: &HistoryStore,
    dataset: &str,
    q: ExportQuery,
) -> Result<Response, ApiError> {
    let p = plan(dataset, q)?;
    let (items, next) = page(store, &p).await?;
    let items_len = items.len();
    let ext = match p.format {
        Format::Json => "json",
        Format::Csv => "csv",
    };
    let name = format!(
        "shield-{}-{}-{}.{ext}",
        p.dataset.as_str(),
        stamp(p.from),
        stamp(p.to)
    );
    let mut resp = match p.format {
        Format::Json => axum::Json(json!({
            "dataset": p.dataset.as_str(),
            "from": datetime::Rfc3339(p.from),
            "to": datetime::Rfc3339(p.to),
            "rows": items.len(),
            "items": items,
            "next_cursor": next,
        }))
        .into_response(),
        Format::Csv => (
            [(header::CONTENT_TYPE, "text/csv; charset=utf-8")],
            csv(p.dataset.columns(), &items, p.cursor.is_none()),
        )
            .into_response(),
    };
    let rows = HeaderValue::from(items_len);
    let h = resp.headers_mut();
    h.insert(ROWS_HEADER, rows);
    if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"{name}\"")) {
        h.insert(header::CONTENT_DISPOSITION, v);
    }
    if let Some(c) = next.and_then(|c| HeaderValue::from_str(&c).ok()) {
        h.insert(NEXT_HEADER, c);
    }
    Ok(resp)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cells_are_quoted_and_formulas_are_neutralised() {
        assert_eq!(csv_cell(&Value::Null), "");
        assert_eq!(csv_cell(&json!(3)), "3");
        assert_eq!(csv_cell(&json!(-3)), "-3", "numbers are not text");
        assert_eq!(csv_cell(&json!(true)), "true");
        assert_eq!(csv_cell(&json!("plain")), "plain");
        assert_eq!(csv_cell(&json!("a,b")), "\"a,b\"");
        assert_eq!(csv_cell(&json!("say \"hi\"")), "\"say \"\"hi\"\"\"");
        assert_eq!(csv_cell(&json!("two\nlines")), "\"two\nlines\"");
        for f in ["=1+1", "+1", "-1", "@SUM(A1)", "\tx", "\rx"] {
            let c = csv_cell(&json!(f));
            assert!(
                c.starts_with('\'') || c.starts_with("\"'"),
                "{f:?} -> {c:?}"
            );
        }
        assert_eq!(
            csv_cell(&json!("=HYPERLINK(\"x\",\"y\")")),
            "\"'=HYPERLINK(\"\"x\"\",\"\"y\"\")\""
        );
        assert_eq!(csv_cell(&json!([1, "a"])), "\"[1,\"\"a\"\"]\"");
    }

    #[test]
    fn csv_has_a_header_only_on_the_first_page() {
        let items = vec![json!({"id": "1", "ts": "t", "admin_id": "kim", "status": 200})];
        let first = csv(Dataset::Audit.columns(), &items, true);
        assert_eq!(
            first,
            "\u{feff}id,ts,admin_id,client_ip,endpoint,query,status\r\n1,t,kim,,,,200\r\n"
        );
        let next = csv(Dataset::Audit.columns(), &items, false);
        assert_eq!(next, "1,t,kim,,,,200\r\n");
    }

    fn q(s: &str) -> ExportQuery {
        serde_json::from_value(
            serde_json::to_value(
                s.split('&')
                    .filter(|p| !p.is_empty())
                    .map(|p| {
                        let (k, v) = p.split_once('=').unwrap();
                        let v = match v.parse::<u64>() {
                            Ok(n) => json!(n),
                            Err(_) => Value::String(v.to_string()),
                        };
                        (k.to_string(), v)
                    })
                    .collect::<Map<String, Value>>(),
            )
            .unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn plans_are_checked() {
        let ok = "from=2026-01-01T00:00:00Z&to=2026-01-02T00:00:00Z";
        assert!(plan("events", q(ok)).is_ok());
        assert!(matches!(plan("secrets", q(ok)), Err(ApiError::NotFound)));
        for bad in [
            "to=2026-01-02T00:00:00Z",
            "from=2026-01-02T00:00:00Z&to=2026-01-01T00:00:00Z",
            "from=2026-01-01T00:00:00Z&to=2026-01-01T00:00:00Z",
            "from=2025-01-01T00:00:00Z&to=2026-01-03T00:00:00Z",
            &format!("{ok}&format=xml"),
            &format!("{ok}&limit=0"),
            &format!("{ok}&limit=5001"),
        ] {
            assert!(
                matches!(plan("audit", q(bad)), Err(ApiError::BadRequest(_))),
                "{bad}"
            );
        }
        let p = plan("requests", q(&format!("{ok}&format=csv&limit=10"))).unwrap();
        assert_eq!((p.format, p.limit), (Format::Csv, 10));
    }
}
