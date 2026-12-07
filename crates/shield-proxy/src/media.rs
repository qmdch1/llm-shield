//! Image and audio input (`inbound.media`) and the request-body memory
//! budget (`inbound.max_buffered_request_mb`).
//!
//! Media cannot be inspected as text. They are accepted only in shapes
//! that cannot smuggle anything else:
//!
//! * `data:` URIs with base64 data, for `image/png`, `image/jpeg`,
//!   `image/gif` and `image/webp`: the alphabet is checked over the whole
//!   string (no allocation) and the first decoded bytes must carry the
//!   magic number of the declared type (D25);
//! * `input_audio` (`{data, format}`), base64 `wav` / `mp3`, same checks;
//! * Ollama `images` (raw base64): PNG / JPEG / GIF / WebP by magic number;
//! * remote image URLs only over `https`, to an exact host of
//!   `inbound.media.allowed_url_hosts` on the default port (the model server
//!   fetches them: an open URL would be server-side request forgery from
//!   the model host). Their URL text is inspected with the message.
//!
//! Each item counts against `max_items` and `max_item_kb` (413 naming the
//! key), and a request that carries media may use the larger
//! `inbound.media.max_body_kb` body limit; text-only requests keep
//! `inbound.max_body_kb`. The handler emits an info-level `unscanned_media`
//! event per request with media (aggregated, no strike, no block).
//!
//! The request-body budget bounds the bytes of request bodies held in
//! memory across all requests: a declared `Content-Length` is reserved
//! before the body is read (waiting briefly for room, then 503 with
//! `Retry-After`), a chunked body is charged as it arrives.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::http::StatusCode;
use base64::Engine as _;
use futures::StreamExt;
use shield_config::{InboundConfig, MediaConfig};
use shield_core::Category;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::error::ApiError;
use crate::request::{reject, Rejection};

/// What a request carries besides text (see the module docs).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MediaSummary {
    /// Media items (inline and remote).
    pub items: usize,
    /// Decoded bytes of inline items.
    pub bytes: u64,
    /// Remote (allowlisted URL) items.
    pub remote: usize,
}

/// Image types accepted in `data:` URIs.
const IMAGE_TYPES: &[&str] = &["image/png", "image/jpeg", "image/gif", "image/webp"];
/// `input_audio.format` values.
const AUDIO_FORMATS: &[&str] = &["wav", "mp3"];
/// Base64 characters decoded to check the magic number (12 bytes).
const HEAD_CHARS: usize = 16;

/// The v0.1.0 answer, kept for `inbound.media.max_items: 0`.
pub(crate) fn unsupported_part() -> Rejection {
    reject(
        "unsupported_content",
        "unsupported_content_part",
        Category::ProtocolViolation,
        "Only text content parts ({\"type\": \"text\", \"text\": ...}) are supported; \
         image_url, input_audio and file parts are not accepted by this gateway. Send the \
         content as text.",
    )
}

fn invalid(msg: impl Into<String>) -> Rejection {
    reject(
        "invalid_media",
        "invalid_media",
        Category::ProtocolViolation,
        msg,
    )
}

fn too_many(max: usize) -> Rejection {
    reject(
        "too_many_media_items",
        "media_max_items",
        Category::ResourceAbuse,
        format!(
            "Too many images / audio items in the request: the limit is {max} \
             (inbound.media.max_items)."
        ),
    )
}

/// 413 (see `Rejection::into_error`) for one item over `max_item_kb`.
fn item_too_large(kb: u64, max_kb: usize) -> Rejection {
    reject(
        "payload_too_large",
        "media_item_too_large",
        Category::ResourceAbuse,
        format!(
            "Image / audio item too large: about {kb} KiB decoded; the limit is {max_kb} KiB per \
             item (inbound.media.max_item_kb)."
        ),
    )
}

fn remote_refused() -> Rejection {
    reject(
        "media_url_not_allowed",
        "media_remote_url",
        Category::ParamPolicy,
        "Remote image URLs are not accepted: the model server would fetch them. Send the image \
         inline as a data: URI (base64), or ask the operator to list the host in \
         inbound.media.allowed_url_hosts (https only).",
    )
}

/// The caps for one more item (`decoded` bytes, `None` for a remote URL),
/// checked before the (linear) data validation.
fn check_caps(
    cfg: &MediaConfig,
    sum: &MediaSummary,
    decoded: Option<u64>,
) -> Result<(), Rejection> {
    if !cfg.enabled() {
        return Err(unsupported_part());
    }
    if sum.items >= cfg.max_items {
        return Err(too_many(cfg.max_items));
    }
    if let Some(n) = decoded {
        let max = u64::try_from(cfg.max_item_kb)
            .unwrap_or(u64::MAX)
            .saturating_mul(1024);
        if n > max {
            return Err(item_too_large(n.div_ceil(1024), cfg.max_item_kb));
        }
    }
    Ok(())
}

/// Counts a validated item.
fn count(sum: &mut MediaSummary, decoded: Option<u64>) {
    match decoded {
        Some(n) => sum.bytes = sum.bytes.saturating_add(n),
        None => sum.remote += 1,
    }
    sum.items += 1;
}

/// Decoded length of standard base64 (padding optional), or `None` when
/// `s` is not base64. Scans without allocating.
fn base64_decoded_len(s: &str) -> Option<u64> {
    let b = s.as_bytes();
    let body = b
        .strip_suffix(b"==")
        .or_else(|| b.strip_suffix(b"="))
        .unwrap_or(b);
    let pad = b.len() - body.len();
    if body.is_empty()
        || !body
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/'))
    {
        return None;
    }
    // Unpadded tails of 2 or 3 chars are complete; 1 never is. Padding
    // only completes a 4-char group.
    match (body.len() % 4, pad) {
        (0, 0) | (2, 0) | (3, 0) | (2, 2) | (3, 1) => {}
        _ => return None,
    }
    Some((body.len() as u64 * 6) / 8)
}

/// The first decoded bytes of `b64` (already validated).
fn head(b64: &str) -> Option<Vec<u8>> {
    let n = b64.len().min(HEAD_CHARS) / 4 * 4;
    base64::engine::general_purpose::STANDARD
        .decode(&b64.as_bytes()[..n])
        .ok()
}

/// MIME type of the image whose first bytes are `h`, by magic number.
fn sniff_image(h: &[u8]) -> Option<&'static str> {
    if h.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("image/png")
    } else if h.starts_with(b"\xff\xd8\xff") {
        Some("image/jpeg")
    } else if h.starts_with(b"GIF87a") || h.starts_with(b"GIF89a") {
        Some("image/gif")
    } else if h.len() >= 12 && h.starts_with(b"RIFF") && &h[8..12] == b"WEBP" {
        Some("image/webp")
    } else {
        None
    }
}

fn sniff_audio(h: &[u8]) -> Option<&'static str> {
    if h.len() >= 12 && h.starts_with(b"RIFF") && &h[8..12] == b"WAVE" {
        Some("wav")
    } else if h.starts_with(b"ID3") || (h.len() >= 2 && h[0] == 0xff && h[1] & 0xe0 == 0xe0) {
        Some("mp3")
    } else {
        None
    }
}

/// Validates base64 data and returns (decoded length, first bytes).
fn decode_checked(b64: &str, what: &str) -> Result<(u64, Vec<u8>), Rejection> {
    let bad = || invalid(format!("{what} is not valid base64 data."));
    let len = base64_decoded_len(b64).ok_or_else(bad)?;
    let h = head(b64).filter(|h| !h.is_empty()).ok_or_else(bad)?;
    Ok((len, h))
}

/// An `image_url.url` value: a base64 `data:` URI or an allowlisted https
/// URL. Returns the URL text to inspect (remote URLs only).
pub(crate) fn check_image_url<'a>(
    url: &'a str,
    cfg: &MediaConfig,
    sum: &mut MediaSummary,
) -> Result<Option<&'a str>, Rejection> {
    if !cfg.enabled() {
        return Err(unsupported_part());
    }
    let Some(rest) = strip_prefix_ci(url, "data:") else {
        return check_remote(url, cfg, sum).map(|()| Some(url));
    };
    let (meta, data) = rest
        .split_once(',')
        .ok_or_else(|| invalid("image_url: malformed data: URI."))?;
    let mut params = meta.split(';');
    let mime = params.next().unwrap_or("").trim().to_ascii_lowercase();
    if !params.any(|p| p.trim().eq_ignore_ascii_case("base64")) {
        return Err(invalid(
            "image_url: only base64 data: URIs (data:<type>;base64,...) are accepted.",
        ));
    }
    if !IMAGE_TYPES.contains(&mime.as_str()) {
        return Err(invalid(format!(
            "image_url: image type {:?} is not accepted (accepted: {}).",
            mime.chars().take(40).collect::<String>(),
            IMAGE_TYPES.join(", ")
        )));
    }
    // Caps first (cheap), then the alphabet and the magic number.
    check_caps(cfg, sum, Some((data.len() as u64 * 3) / 4))?;
    let (len, h) = decode_checked(data, "image_url data")?;
    if sniff_image(&h) != Some(mime.as_str()) {
        return Err(invalid(format!(
            "image_url: the data is not a {mime} image (its content does not match the declared \
             type)."
        )));
    }
    count(sum, Some(len));
    Ok(None)
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let head = s.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| &s[prefix.len()..])
}

/// A remote image URL: https, allowlisted host, default port, no user info.
fn check_remote(raw: &str, cfg: &MediaConfig, sum: &mut MediaSummary) -> Result<(), Rejection> {
    let url = url::Url::parse(raw).map_err(|_| remote_refused())?;
    let host = url.host_str().map(|h| {
        h.trim_start_matches('[')
            .trim_end_matches(']')
            .trim_end_matches('.')
            .to_ascii_lowercase()
    });
    let allowed = url.scheme() == "https"
        && url.username().is_empty()
        && url.password().is_none()
        && url.port().is_none()
        && host.is_some_and(|h| cfg.allowed_url_hosts.contains(&h));
    if !allowed {
        return Err(remote_refused());
    }
    check_caps(cfg, sum, None)?;
    count(sum, None);
    Ok(())
}

/// An `input_audio` part: base64 `data` of a `wav` / `mp3` `format`.
pub(crate) fn check_input_audio(
    data: &str,
    format: &str,
    cfg: &MediaConfig,
    sum: &mut MediaSummary,
) -> Result<(), Rejection> {
    if !cfg.enabled() {
        return Err(unsupported_part());
    }
    let format = format.to_ascii_lowercase();
    if !AUDIO_FORMATS.contains(&format.as_str()) {
        return Err(invalid(format!(
            "input_audio: format must be one of {}.",
            AUDIO_FORMATS.join(", ")
        )));
    }
    check_caps(cfg, sum, Some((data.len() as u64 * 3) / 4))?;
    let (len, h) = decode_checked(data, "input_audio data")?;
    if sniff_audio(&h) != Some(format.as_str()) {
        return Err(invalid(format!(
            "input_audio: the data is not {format} audio."
        )));
    }
    count(sum, Some(len));
    Ok(())
}

/// An Ollama `images[]` entry: raw base64 of a PNG / JPEG / GIF / WebP.
pub(crate) fn check_raw_image(
    b64: &str,
    cfg: &MediaConfig,
    sum: &mut MediaSummary,
    what: &str,
) -> Result<(), Rejection> {
    if !cfg.enabled() {
        return Err(invalid(format!(
            "{what}: images are not accepted by this gateway (inbound.media.max_items is 0)."
        )));
    }
    check_caps(cfg, sum, Some((b64.len() as u64 * 3) / 4))?;
    let (len, h) = decode_checked(b64, what)?;
    if sniff_image(&h).is_none() {
        return Err(invalid(format!(
            "{what}: not a PNG, JPEG, GIF or WebP image (send raw base64 image data)."
        )));
    }
    count(sum, Some(len));
    Ok(())
}

// ------------------------------------------------------------- body limits

fn kib_bytes(kb: usize) -> usize {
    kb.saturating_mul(1024)
}

/// Bytes read at most for a route's body: `inbound.max_body_kb`, or for a
/// route that accepts media (with media enabled) the larger of it and
/// `inbound.media.max_body_kb` (the final limit is applied once the body
/// shows whether it carries media, see [`check_body_size`]).
pub(crate) fn read_limit(ib: &InboundConfig, accepts_media: bool) -> usize {
    if accepts_media && ib.media.enabled() {
        kib_bytes(ib.max_body_kb.max(ib.media.max_body_kb))
    } else {
        kib_bytes(ib.max_body_kb)
    }
}

fn payload_too_large(msg: String) -> ApiError {
    ApiError::new(
        StatusCode::PAYLOAD_TOO_LARGE,
        "invalid_request_error",
        "payload_too_large",
        msg,
    )
}

fn text_limit_message(ib: &InboundConfig) -> String {
    format!(
        "Request body too large: the limit is {} KiB (inbound.max_body_kb).",
        ib.max_body_kb
    )
}

fn media_limit_message(ib: &InboundConfig) -> String {
    format!(
        "Request body too large: the limit is {} KiB for requests with images or audio \
         (inbound.media.max_body_kb)",
        ib.media.max_body_kb
    )
}

/// 413 for a body over [`read_limit`] (before parsing: both limits are
/// named on routes that accept media).
pub(crate) fn body_too_large(ib: &InboundConfig, accepts_media: bool) -> ApiError {
    if accepts_media && ib.media.enabled() {
        payload_too_large(format!(
            "{} and {} KiB otherwise (inbound.max_body_kb).",
            media_limit_message(ib),
            ib.max_body_kb
        ))
    } else {
        payload_too_large(text_limit_message(ib))
    }
}

/// Whether a parsed body has a place where media can be (an `image_url` /
/// `input_audio` content part, or Ollama `images`). Cheap: lets a text-only
/// body over `inbound.max_body_kb` get its 413 before it is prepared.
pub(crate) fn may_carry_media(body: &serde_json::Value) -> bool {
    use serde_json::Value;
    let part = |p: &Value| {
        matches!(
            p.get("type").and_then(Value::as_str),
            Some("image_url" | "input_audio")
        )
    };
    let images = |v: &Value| v.get("images").is_some_and(|i| !i.is_null());
    images(body)
        || body
            .get("messages")
            .and_then(Value::as_array)
            .is_some_and(|msgs| {
                msgs.iter().any(|m| {
                    images(m)
                        || m.get("content")
                            .and_then(Value::as_array)
                            .is_some_and(|parts| parts.iter().any(part))
                })
            })
}

/// The final body limit once the request is parsed: `inbound.max_body_kb`
/// for text-only requests, `inbound.media.max_body_kb` with media.
pub(crate) fn check_body_size(
    len: usize,
    media: &MediaSummary,
    ib: &InboundConfig,
) -> Result<(), ApiError> {
    if media.items > 0 {
        if len > kib_bytes(ib.media.max_body_kb) {
            return Err(payload_too_large(format!("{}.", media_limit_message(ib))));
        }
    } else if len > kib_bytes(ib.max_body_kb) {
        return Err(payload_too_large(text_limit_message(ib)));
    }
    Ok(())
}

// ------------------------------------------------------------- body budget

/// Budget units are KiB (permits are `u32` per acquisition).
const UNIT: usize = 1024;
/// How long a request waits for budget before getting 503.
const BUDGET_WAIT: Duration = Duration::from_secs(2);
/// `Retry-After` of a 503 for an exhausted budget.
const BUDGET_RETRY_AFTER_S: u64 = 2;

/// 503 for an exhausted request-body budget.
pub(crate) fn budget_exhausted() -> ApiError {
    let mut e = ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "server_error",
        "overloaded",
        "Too many large requests are being processed (inbound.max_buffered_request_mb). Retry \
         shortly.",
    );
    e.retry_after_s = Some(BUDGET_RETRY_AFTER_S);
    e
}

/// One request's share of the request-body budget, released on drop.
pub(crate) struct BodyBudget {
    sem: Option<Arc<Semaphore>>,
    held: Arc<Mutex<Option<OwnedSemaphorePermit>>>,
    exhausted: Arc<AtomicBool>,
}

impl BodyBudget {
    pub fn new(sem: Option<Arc<Semaphore>>) -> Self {
        Self {
            sem,
            held: Arc::new(Mutex::new(None)),
            exhausted: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Reserves a declared body length before reading it: waits at most
    /// [`BUDGET_WAIT`] for room (503 after), 413 for a body larger than
    /// the whole budget (`mb` = `inbound.max_buffered_request_mb`).
    pub async fn reserve(&self, bytes: usize, mb: u64) -> Result<(), ApiError> {
        let Some(sem) = &self.sem else {
            return Ok(());
        };
        let need = bytes.div_ceil(UNIT);
        let total = usize::try_from(mb.saturating_mul(1024)).unwrap_or(usize::MAX);
        if need > total {
            return Err(payload_too_large(format!(
                "Request body too large: it exceeds the memory budget for request bodies \
                 ({mb} MiB, inbound.max_buffered_request_mb)."
            )));
        }
        let Ok(n) = u32::try_from(need) else {
            return Err(budget_exhausted());
        };
        if n == 0 {
            return Ok(());
        }
        match tokio::time::timeout(BUDGET_WAIT, sem.clone().acquire_many_owned(n)).await {
            Ok(Ok(p)) => {
                *self.held.lock().unwrap_or_else(|e| e.into_inner()) = Some(p);
                Ok(())
            }
            _ => {
                self.exhausted.store(true, Ordering::Release);
                Err(budget_exhausted())
            }
        }
    }

    /// The body with every byte beyond the reservation charged as it
    /// arrives (no waiting): a refused charge ends the body stream with an
    /// error, and [`BodyBudget::exhausted`] tells it apart from other
    /// failures.
    pub fn wrap(&self, body: Body) -> Body {
        let Some(sem) = self.sem.clone() else {
            return body;
        };
        let held = self.held.clone();
        let exhausted = self.exhausted.clone();
        let mut received = 0usize;
        Body::from_stream(body.into_data_stream().map(move |chunk| {
            let chunk = chunk?;
            received = received.saturating_add(chunk.len());
            let need = received.div_ceil(UNIT);
            let mut held = held.lock().unwrap_or_else(|e| e.into_inner());
            let have = held.as_ref().map_or(0, OwnedSemaphorePermit::num_permits);
            if need > have {
                let more = u32::try_from(need - have).unwrap_or(u32::MAX);
                match sem.clone().try_acquire_many_owned(more) {
                    Ok(p) => match held.as_mut() {
                        Some(h) => h.merge(p),
                        None => *held = Some(p),
                    },
                    Err(_) => {
                        exhausted.store(true, Ordering::Release);
                        return Err(axum::Error::new(std::io::Error::other(
                            "request body budget exhausted",
                        )));
                    }
                }
            }
            Ok(chunk)
        }))
    }

    /// The budget refused this request's body.
    pub fn exhausted(&self) -> bool {
        self.exhausted.load(Ordering::Acquire)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PNG: &[u8] = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR";

    fn b64(b: &[u8]) -> String {
        base64::engine::general_purpose::STANDARD.encode(b)
    }

    fn cfg() -> MediaConfig {
        MediaConfig::default()
    }

    #[test]
    fn base64_lengths() {
        assert_eq!(base64_decoded_len("AAAA"), Some(3));
        assert_eq!(base64_decoded_len("AAAAAA=="), Some(4));
        assert_eq!(base64_decoded_len("AAAAAA"), Some(4));
        assert_eq!(base64_decoded_len("AAAAAAA="), Some(5));
        assert_eq!(base64_decoded_len("AAAAA"), None);
        assert_eq!(base64_decoded_len("AA=A"), None);
        assert_eq!(base64_decoded_len("AA AA"), None);
        assert_eq!(base64_decoded_len(""), None);
        assert_eq!(base64_decoded_len("AAAA="), None);
    }

    #[test]
    fn data_uris() {
        let mut sum = MediaSummary::default();
        let png = format!("data:image/png;base64,{}", b64(PNG));
        assert_eq!(check_image_url(&png, &cfg(), &mut sum).unwrap(), None);
        assert_eq!(sum.items, 1);
        // Declared type must match the content.
        let lie = format!("data:image/jpeg;base64,{}", b64(PNG));
        assert_eq!(
            check_image_url(&lie, &cfg(), &mut sum).unwrap_err().rule_id,
            "invalid_media"
        );
        for bad in [
            "data:image/png;base64,AAAA",
            "data:image/svg+xml;base64,PHN2Zz4=",
            "data:image/png,%89PNG",
            "data:image/png;base64",
            "data:image/png;base64,@@@@",
        ] {
            let e = check_image_url(bad, &cfg(), &mut sum).unwrap_err();
            assert_eq!(e.rule_id, "invalid_media", "{bad}");
        }
    }

    #[test]
    fn caps() {
        let mut c = cfg();
        c.max_items = 1;
        c.max_item_kb = 1;
        let mut sum = MediaSummary::default();
        let png = format!("data:image/png;base64,{}", b64(PNG));
        check_image_url(&png, &c, &mut sum).unwrap();
        let e = check_image_url(&png, &c, &mut sum).unwrap_err();
        assert_eq!(e.rule_id, "media_max_items");
        let big = format!(
            "data:image/png;base64,{}",
            b64(&[PNG, &[0u8; 2048]].concat())
        );
        let e = check_image_url(&big, &c, &mut MediaSummary::default()).unwrap_err();
        assert_eq!(e.code, "payload_too_large");
        assert_eq!(e.into_error().status, StatusCode::PAYLOAD_TOO_LARGE);
        c.max_items = 0;
        let e = check_image_url(&png, &c, &mut MediaSummary::default()).unwrap_err();
        assert_eq!(e.rule_id, "unsupported_content_part");
    }

    #[test]
    fn remote_urls() {
        let mut c = cfg();
        let mut sum = MediaSummary::default();
        for u in [
            "https://img.example.com/a.png",
            "http://169.254.169.254/latest/meta-data",
            "file:///etc/passwd",
            "not a url",
        ] {
            let e = check_image_url(u, &c, &mut sum).unwrap_err();
            assert_eq!(e.rule_id, "media_remote_url", "{u}");
        }
        c.allowed_url_hosts = vec!["img.example.com".into()];
        assert_eq!(
            check_image_url("https://IMG.example.com/a.png", &c, &mut sum).unwrap(),
            Some("https://IMG.example.com/a.png")
        );
        assert_eq!(sum.remote, 1);
        for u in [
            "http://img.example.com/a.png",
            "https://img.example.com:8443/a.png",
            "https://user:pw@img.example.com/a.png",
            "https://img.example.com.evil.test/a.png",
        ] {
            let e = check_image_url(u, &c, &mut sum).unwrap_err();
            assert_eq!(e.rule_id, "media_remote_url", "{u}");
        }
    }

    #[test]
    fn audio_and_raw_images() {
        let mut sum = MediaSummary::default();
        let wav = b64(b"RIFF\x24\0\0\0WAVEfmt ");
        check_input_audio(&wav, "wav", &cfg(), &mut sum).unwrap();
        assert!(check_input_audio(&wav, "mp3", &cfg(), &mut sum).is_err());
        assert!(check_input_audio(&wav, "flac", &cfg(), &mut sum).is_err());
        check_raw_image(&b64(PNG), &cfg(), &mut sum, "images[0]").unwrap();
        assert!(check_raw_image(&b64(b"hello world!!"), &cfg(), &mut sum, "images[0]").is_err());
        assert!(check_raw_image("data:image/png;base64,AAAA", &cfg(), &mut sum, "x").is_err());
        assert_eq!(sum.items, 2);
    }

    #[tokio::test(start_paused = true)]
    async fn budget_reserves_and_refuses() {
        let sem = Arc::new(Semaphore::new(4));
        let a = BodyBudget::new(Some(sem.clone()));
        a.reserve(3 * 1024, 0).await.unwrap_err(); // larger than a 0 MiB budget
        a.reserve(3 * 1024, 1).await.unwrap();
        assert_eq!(sem.available_permits(), 1);
        let b = BodyBudget::new(Some(sem.clone()));
        let e = b.reserve(2 * 1024, 1).await.unwrap_err();
        assert_eq!(e.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(e.retry_after_s, Some(2));
        drop(a);
        assert_eq!(sem.available_permits(), 4);
    }
}
