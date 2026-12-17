//! OpenAI-style error responses.

use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::json;
use shield_core::datetime::{self, Time, UtcDateTime};
use uuid::Uuid;

/// Default message for policy blocks (`messages` section unset). Never
/// reveals the detection reason. Clients get
/// [`shield_config::MessagesConfig::blocked`] of the request's
/// configuration snapshot.
pub const BLOCKED_MESSAGE: &str = shield_config::BLOCKED_EN;
/// Default text that replaces a blocked response (`messages` section
/// unset); clients get [`shield_config::MessagesConfig::response_blocked`].
pub const RESPONSE_BLOCKED_MESSAGE: &str = shield_config::RESPONSE_BLOCKED_EN;
/// Fixed message while a model is held back by the integrity probe (D120).
pub const MODEL_UNAVAILABLE_MESSAGE: &str = "The requested model is temporarily unavailable.";

#[derive(Debug, Clone)]
pub struct ApiError {
    pub status: StatusCode,
    pub kind: &'static str,
    pub code: &'static str,
    pub message: String,
    pub retry_after_s: Option<u64>,
}

impl ApiError {
    pub fn new(
        status: StatusCode,
        kind: &'static str,
        code: &'static str,
        msg: impl Into<String>,
    ) -> Self {
        Self {
            status,
            kind,
            code,
            message: msg.into(),
            retry_after_s: None,
        }
    }

    /// 403 `request_blocked` with the configured block notice (never the
    /// detection reason).
    pub fn blocked(messages: &shield_config::MessagesConfig) -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            "invalid_request_error",
            "request_blocked",
            messages.blocked(),
        )
    }

    /// 403 `sensitive_data_blocked` for a request refused by
    /// `inbound.dlp`: names the kinds of data found and how often, never
    /// the values. `kinds` are `(kind key, count)` pairs sorted by kind.
    pub fn sensitive_data(
        messages: &shield_config::MessagesConfig,
        kinds: &[(&str, usize)],
    ) -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            "invalid_request_error",
            "sensitive_data_blocked",
            messages.sensitive_data_blocked(kinds),
        )
    }

    pub fn unauthorized() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "invalid_request_error",
            "invalid_api_key",
            "Invalid or missing API key.",
        )
    }

    pub fn not_found() -> Self {
        Self::new(
            StatusCode::NOT_FOUND,
            "invalid_request_error",
            "not_found",
            "Not found.",
        )
    }

    pub fn method_not_allowed() -> Self {
        Self::new(
            StatusCode::METHOD_NOT_ALLOWED,
            "invalid_request_error",
            "method_not_allowed",
            "Method not allowed.",
        )
    }

    pub fn rate_limited(retry_after_s: u64) -> Self {
        let mut e = Self::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limit_error",
            "rate_limit_exceeded",
            "Rate limit exceeded.",
        );
        e.retry_after_s = Some(retry_after_s.max(1));
        e
    }

    /// Token quota exhausted; retry after the next UTC midnight (daily) or
    /// the first of the next UTC month (monthly).
    pub fn quota_exceeded(period: crate::quota::QuotaPeriod) -> Self {
        Self::quota_exceeded_at(period, UtcDateTime::now())
    }

    /// [`Self::quota_exceeded`] at `now` (one hour when the next period
    /// start is beyond the supported date range).
    pub(crate) fn quota_exceeded_at(period: crate::quota::QuotaPeriod, now: UtcDateTime) -> Self {
        let today = now.date();
        let (next_day, msg) = match period {
            crate::quota::QuotaPeriod::Daily => (today.next_day(), "Daily token quota exceeded."),
            crate::quota::QuotaPeriod::Monthly => (
                crate::quota::first_of_next_month(today),
                "Monthly token quota exceeded.",
            ),
        };
        let next = next_day
            .filter(|d| datetime::date_in_range(*d))
            .map(|d| UtcDateTime::new(d, Time::MIDNIGHT));
        let mut e = Self::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limit_error",
            "quota_exceeded",
            msg,
        );
        e.retry_after_s = Some(next.map_or(3600, |t| (t - now).whole_seconds().max(1) as u64));
        e
    }

    pub fn bad_request(code: &'static str, msg: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "invalid_request_error", code, msg)
    }

    pub fn payload_too_large() -> Self {
        Self::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "invalid_request_error",
            "payload_too_large",
            "Request body too large.",
        )
    }

    /// The request body did not arrive in time (total timeout, or below the
    /// minimum transfer rate: slow POST).
    pub fn request_timeout() -> Self {
        Self::new(
            StatusCode::REQUEST_TIMEOUT,
            "invalid_request_error",
            "request_timeout",
            "Request body read timed out.",
        )
    }

    /// The request asked for a protocol upgrade (`Upgrade:`, including
    /// `h2c`, or `Connection: upgrade`), which Shield never performs (D107).
    ///
    /// 400, not 426: RFC 9110 §15.5.22 requires a 426 to carry an `Upgrade`
    /// header naming a protocol the client must switch to, and Shield
    /// supports none.
    pub fn upgrade_refused() -> Self {
        Self::bad_request(
            "upgrade_not_supported",
            "Protocol upgrades are not supported.",
        )
    }

    pub fn overloaded() -> Self {
        Self::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "server_error",
            "overloaded",
            "Server is overloaded, retry later.",
        )
    }

    /// No inspection slot came free within `inbound.inspect_queue_wait_ms`
    /// (`inbound.inspect_concurrency`): the request was not inspected, so
    /// it is never forwarded.
    pub fn inspection_busy() -> Self {
        let mut e = Self::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "server_error",
            "inspection_busy",
            "The security inspection is busy with other requests, so the request was not \
             forwarded. Retry shortly.",
        );
        e.retry_after_s = Some(1);
        e
    }

    /// The model failed the refusal-integrity probe (`on_failure: block`).
    pub fn model_integrity() -> Self {
        Self::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "server_error",
            "model_integrity",
            MODEL_UNAVAILABLE_MESSAGE,
        )
    }

    pub fn upstream(status: StatusCode) -> Self {
        Self::new(
            status,
            "server_error",
            "upstream_error",
            "Upstream model server error.",
        )
    }

    pub fn internal() -> Self {
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "internal_error",
            "Internal error.",
        )
    }

    pub fn into_response_with_id(self, request_id: Option<Uuid>) -> Response {
        let mut resp = self.clone().into_response();
        if let Some(id) = request_id {
            if let Ok(v) = HeaderValue::from_str(&id.to_string()) {
                resp.headers_mut().insert("x-request-id", v);
            }
        }
        resp
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = json!({
            "error": {
                "message": self.message,
                "type": self.kind,
                "param": null,
                "code": self.code,
            }
        });
        let mut resp = (self.status, axum::Json(body)).into_response();
        if let Some(s) = self.retry_after_s {
            if let Ok(v) = HeaderValue::from_str(&s.to_string()) {
                resp.headers_mut().insert(header::RETRY_AFTER, v);
            }
        }
        resp
    }
}
