//! Media items in requests (`inbound.media`): validation and collection,
//! the request-body limits and the request-body memory budget
//! (`inbound.max_buffered_request_mb`).
//!
//! Every image, audio clip and file is inspected inside Shield before the
//! request is forwarded (`crate::media_inspect`, `shield-media`). This
//! module only validates the shapes and collects the items while the
//! request is prepared:
//!
//! * chat `image_url` parts with a base64 `data:` URI (`image/*`), and
//!   Responses `input_image` parts (translated into them);
//! * `input_audio` parts (`{data, format}`, base64; the format is a short
//!   token mapped to a MIME type, the inspection decides what it accepts);
//! * chat `file` parts (`{"file": {"file_data": "data:<type>;base64,...",
//!   "filename": ...}}`) and Responses `input_file` parts; `file_id` /
//!   `file_url` references are refused (Shield cannot inspect them);
//! * Ollama `images` (raw base64).
//!
//! Remote URLs are always refused: Shield would have to fetch them, and the
//! model server must never fetch content Shield did not inspect.
//!
//! Each item counts against `max_items` and `max_item_kb` (413 naming the
//! key, checked from the base64 length before anything is decoded), and a
//! request that carries media may use the larger `inbound.media.max_body_kb`
//! body limit; text-only requests keep `inbound.max_body_kb`.
//!
//! An item is collected as a [`MediaItem`]: its kind, declared type, the
//! message that carried it (the extracted text is inspected in that
//! message's stage) and its location ([`Loc`]), from which the handler
//! reads the payload ([`payload`]) and writes back what was inspected
//! ([`replace`]).
//!
//! The request-body budget bounds the bytes of request bodies held in
//! memory across all requests. Every body is charged as its bytes arrive
//! (503 with `Retry-After` when there is no room); a declared
//! `Content-Length` is only an admission check (waiting briefly for that
//! much room, 413 when it exceeds the whole budget) and holds nothing, so
//! uploads that declare large bodies and send nothing cannot take the
//! budget from other clients.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::http::StatusCode;
use base64::Engine as _;
use futures::StreamExt;
use serde_json::{Map, Value};
use shield_config::{InboundConfig, MediaConfig};
use shield_core::{Category, Stage};
use shield_media::{Forward, MediaKind};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::error::ApiError;
use crate::request::{reject, Rejection};

/// Where an item sits, to read its payload and to replace it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Loc {
    /// `messages[msg].content[part]` of the prepared chat body.
    Chat { msg: usize, part: usize },
    /// The `n`-th media part (`input_image` / `input_audio` / `input_file`)
    /// of a Responses API native body, in conversation order.
    Responses(usize),
    /// `messages[msg].images[idx]` (`msg: None`: the top-level `images`)
    /// of an Ollama native body.
    Ollama { msg: Option<usize>, idx: usize },
}

/// The message that carried an item: the item's text is inspected as part
/// of it (same index, stage and role).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Carrier {
    /// Message index in the prepared (chat) body: the segment index.
    pub index: usize,
    pub stage: Stage,
    pub role: String,
}

/// One media item of a request (validated, not yet inspected).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MediaItem {
    pub kind: MediaKind,
    pub loc: Loc,
    pub carrier: Carrier,
    /// MIME type the client declared (data URI type, audio format).
    pub declared_mime: Option<String>,
    /// File name the client gave (`file` parts).
    pub filename: Option<String>,
    /// Decoded size, from the base64 length.
    pub bytes: u64,
}

/// The media items of a request.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MediaSet {
    pub(crate) items: Vec<MediaItem>,
    /// Decoded bytes of all items.
    pub(crate) bytes: u64,
}

impl MediaSet {
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
}

/// The v0.1.0 answer, kept for `inbound.media.max_items: 0` and unknown
/// part types.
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
            "Too many images / audio / file items in the request: the limit is {max} \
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
            "Media item too large: about {kb} KiB decoded; the limit is {max_kb} KiB per item \
             (inbound.media.max_item_kb)."
        ),
    )
}

fn remote_refused() -> Rejection {
    reject(
        "media_url_not_allowed",
        "media_remote_url",
        Category::ParamPolicy,
        "Remote image URLs are not accepted: every image is inspected by this gateway before \
         the model sees it, and the gateway does not fetch URLs. Send the image inline as a \
         data: URI (data:image/png;base64,...).",
    )
}

/// 400 for `file_id` / `file_url` references.
pub(crate) fn file_reference_refused(what: &str) -> Rejection {
    reject(
        "unsupported_content",
        "media_file_reference",
        Category::ParamPolicy,
        format!(
            "{what} references cannot be inspected by this gateway: send the file inline as \
             file_data (data:<type>;base64,...)."
        ),
    )
}

/// The caps for one more item of `decoded` bytes, checked before the
/// (linear) data validation.
fn check_caps(cfg: &MediaConfig, set: &MediaSet, decoded: u64) -> Result<(), Rejection> {
    if !cfg.enabled() {
        return Err(unsupported_part());
    }
    if set.items.len() >= cfg.max_items {
        return Err(too_many(cfg.max_items));
    }
    let max = u64::try_from(cfg.max_item_kb)
        .unwrap_or(u64::MAX)
        .saturating_mul(1024);
    if decoded > max {
        return Err(item_too_large(decoded.div_ceil(1024), cfg.max_item_kb));
    }
    Ok(())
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

/// Standard alphabet, padding optional (validated by
/// [`base64_decoded_len`] first).
const B64: base64::engine::GeneralPurpose = base64::engine::GeneralPurpose::new(
    &base64::alphabet::STANDARD,
    base64::engine::GeneralPurposeConfig::new()
        .with_decode_padding_mode(base64::engine::DecodePaddingMode::Indifferent)
        .with_decode_allow_trailing_bits(true),
);

/// Decodes a validated payload.
pub(crate) fn decode(b64: &str) -> Option<Vec<u8>> {
    B64.decode(b64.as_bytes()).ok()
}

/// Base64 (padded) of forwarded bytes.
pub(crate) fn encode(data: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(data)
}

/// Caps, then the base64 alphabet. Returns the decoded length.
fn check_payload(
    b64: &str,
    what: &str,
    cfg: &MediaConfig,
    set: &MediaSet,
) -> Result<u64, Rejection> {
    check_caps(cfg, set, (b64.len() as u64 * 3) / 4)?;
    base64_decoded_len(b64).ok_or_else(|| invalid(format!("{what} is not valid base64 data.")))
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let head = s.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| &s[prefix.len()..])
}

/// `data:<type>;base64,<data>`: (lower-case type, data). `None` when `s`
/// is not a `data:` URI; `Err` when it is one but not a base64 one.
fn parse_data_uri<'a>(s: &'a str, what: &str) -> Option<Result<(String, &'a str), Rejection>> {
    let rest = strip_prefix_ci(s, "data:")?;
    let Some((meta, data)) = rest.split_once(',') else {
        return Some(Err(invalid(format!("{what}: malformed data: URI."))));
    };
    let mut params = meta.split(';');
    let mime = params.next().unwrap_or("").trim().to_ascii_lowercase();
    if !params.any(|p| p.trim().eq_ignore_ascii_case("base64")) {
        return Some(Err(invalid(format!(
            "{what}: only base64 data: URIs (data:<type>;base64,...) are accepted."
        ))));
    }
    let token = |c: char| c.is_ascii_alphanumeric() || "/+.-_".contains(c);
    if mime.is_empty() || mime.len() > 127 || !mime.chars().all(token) {
        return Some(Err(invalid(format!(
            "{what}: the data: URI needs a media type (data:<type>;base64,...)."
        ))));
    }
    Some(Ok((mime, data)))
}

fn push(set: &mut MediaSet, item: MediaItem) {
    set.bytes = set.bytes.saturating_add(item.bytes);
    set.items.push(item);
}

/// An `image_url.url` value: a base64 `data:` URI of an `image/*` type.
pub(crate) fn image_url(
    url: &str,
    cfg: &MediaConfig,
    set: &mut MediaSet,
    carrier: &Carrier,
    loc: Loc,
) -> Result<(), Rejection> {
    if !cfg.enabled() {
        return Err(unsupported_part());
    }
    let (mime, data) = match parse_data_uri(url, "image_url") {
        None => return Err(remote_refused()),
        Some(r) => r?,
    };
    if !mime.starts_with("image/") {
        return Err(invalid(format!(
            "image_url: {:?} is not an image type (send images as data:image/<type>;base64,...).",
            mime.chars().take(40).collect::<String>()
        )));
    }
    let bytes = check_payload(data, "image_url data", cfg, set)?;
    push(
        set,
        MediaItem {
            kind: MediaKind::Image,
            loc,
            carrier: carrier.clone(),
            declared_mime: Some(mime),
            filename: None,
            bytes,
        },
    );
    Ok(())
}

/// MIME type for an `input_audio.format` token. shield-media compares it
/// with the sniffed content: `aac` (the codec) also names an M4A file,
/// `flac` also an Ogg FLAC; `opus` names Opus, which is refused with a
/// message that lists the accepted formats.
fn audio_mime(format: &str) -> String {
    match format {
        "wav" | "wave" => "audio/wav".into(),
        "mp3" | "mpeg" => "audio/mpeg".into(),
        "flac" | "fla" => "audio/flac".into(),
        "ogg" | "oga" | "vorbis" => "audio/ogg".into(),
        "m4a" | "mp4" | "m4b" | "m4r" | "3gp" => "audio/mp4".into(),
        "aac" | "adts" => "audio/aac".into(),
        "opus" => "audio/opus".into(),
        other => format!("audio/{other}"),
    }
}

/// `input_audio.format` of forwarded audio of type `mime`.
pub(crate) fn audio_format(mime: &str) -> String {
    match mime {
        "audio/wav" | "audio/x-wav" | "audio/wave" | "audio/vnd.wave" => "wav".into(),
        "audio/mpeg" | "audio/mp3" => "mp3".into(),
        other => other.strip_prefix("audio/").unwrap_or(other).to_string(),
    }
}

/// An `input_audio` part: base64 `data` and a `format` token.
pub(crate) fn input_audio(
    data: &str,
    format: &str,
    cfg: &MediaConfig,
    set: &mut MediaSet,
    carrier: &Carrier,
    loc: Loc,
) -> Result<(), Rejection> {
    if !cfg.enabled() {
        return Err(unsupported_part());
    }
    let format = format.to_ascii_lowercase();
    if format.is_empty() || format.len() > 16 || !format.bytes().all(|c| c.is_ascii_alphanumeric())
    {
        return Err(invalid(
            "input_audio: format must be an audio format name such as wav or mp3.",
        ));
    }
    let bytes = check_payload(data, "input_audio data", cfg, set)?;
    push(
        set,
        MediaItem {
            kind: MediaKind::Audio,
            loc,
            carrier: carrier.clone(),
            declared_mime: Some(audio_mime(&format)),
            filename: None,
            bytes,
        },
    );
    Ok(())
}

/// A file (`file.file_data` / Responses `file_data`): a base64 `data:` URI.
pub(crate) fn file_data(
    uri: &str,
    filename: Option<&str>,
    cfg: &MediaConfig,
    set: &mut MediaSet,
    carrier: &Carrier,
    loc: Loc,
) -> Result<(), Rejection> {
    if !cfg.enabled() {
        return Err(unsupported_part());
    }
    let (mime, data) = match parse_data_uri(uri, "file_data") {
        None => {
            return Err(invalid(
                "file_data must be a base64 data: URI (data:<type>;base64,...).",
            ))
        }
        Some(r) => r?,
    };
    let bytes = check_payload(data, "file_data", cfg, set)?;
    push(
        set,
        MediaItem {
            kind: MediaKind::Document,
            loc,
            carrier: carrier.clone(),
            declared_mime: Some(mime),
            filename: filename.map(str::to_string),
            bytes,
        },
    );
    Ok(())
}

/// An Ollama `images[]` entry: raw base64 image data.
pub(crate) fn raw_image(
    b64: &str,
    cfg: &MediaConfig,
    set: &mut MediaSet,
    what: &str,
    carrier: &Carrier,
    loc: Loc,
) -> Result<(), Rejection> {
    if !cfg.enabled() {
        return Err(invalid(format!(
            "{what}: images are not accepted by this gateway (inbound.media.max_items is 0)."
        )));
    }
    if strip_prefix_ci(b64, "data:").is_some() {
        return Err(invalid(format!(
            "{what}: send raw base64 image data (no data: prefix)."
        )));
    }
    let bytes = check_payload(b64, what, cfg, set)?;
    push(
        set,
        MediaItem {
            kind: MediaKind::Image,
            loc,
            carrier: carrier.clone(),
            declared_mime: None,
            filename: None,
            bytes,
        },
    );
    Ok(())
}

// ------------------------------------------------- payload and replacement

/// The data of a `data:` URI (after the comma).
fn uri_data(uri: &str) -> Option<&str> {
    strip_prefix_ci(uri, "data:")?
        .split_once(',')
        .map(|(_, d)| d)
}

/// The base64 payload of a collected item: a chat part (`image_url`,
/// `input_audio`, `file`), a Responses part (`input_image`, `input_audio`,
/// `input_file`) or an Ollama image (a string).
pub(crate) fn payload(v: &Value) -> Option<&str> {
    let o = match v {
        Value::String(s) => return Some(s),
        Value::Object(o) => o,
        _ => return None,
    };
    match o.get("type")?.as_str()? {
        "image_url" => uri_data(match o.get("image_url")? {
            Value::String(u) => u,
            Value::Object(i) => i.get("url")?.as_str()?,
            _ => return None,
        }),
        "input_image" => uri_data(o.get("image_url")?.as_str()?),
        "input_audio" => o.get("input_audio")?.get("data")?.as_str(),
        "file" => uri_data(o.get("file")?.get("file_data")?.as_str()?),
        "input_file" => uri_data(o.get("file_data")?.as_str()?),
        _ => None,
    }
}

/// Replaces a collected item (see [`payload`]) with what was inspected:
/// re-encoded bytes in the same part shape (`data:` URI, `input_audio`
/// with the new format, raw base64 for Ollama), or for text a part of type
/// `text_type` (`text` on chat, `input_text` on the Responses API). `Err`
/// when the output cannot be expressed in the item's place (text in Ollama
/// `images`).
pub(crate) fn replace(v: &mut Value, fwd: &Forward, text_type: &str) -> Result<(), &'static str> {
    let o = match v {
        Value::String(s) => {
            return match fwd {
                Forward::Bytes { data, .. } => {
                    *s = encode(data);
                    Ok(())
                }
                Forward::Text(_) => Err("text cannot be forwarded in Ollama images"),
            }
        }
        Value::Object(o) => o,
        _ => return Err("not a media part"),
    };
    let ty = o
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let (mime, data) = match fwd {
        Forward::Text(t) => {
            let mut part = Map::new();
            part.insert("type".into(), Value::from(text_type));
            part.insert("text".into(), Value::String(t.clone()));
            *o = part;
            return Ok(());
        }
        Forward::Bytes { mime, data } => (*mime, data),
    };
    let uri = || Value::String(format!("data:{mime};base64,{}", encode(data)));
    match ty.as_str() {
        "image_url" => match o.get_mut("image_url") {
            Some(Value::Object(i)) => {
                i.insert("url".into(), uri());
            }
            Some(slot) => *slot = uri(),
            None => return Err("image_url part without image_url"),
        },
        "input_image" => {
            o.remove("file_id");
            o.insert("image_url".into(), uri());
        }
        "input_audio" => {
            let mut a = Map::new();
            a.insert("data".into(), Value::String(encode(data)));
            a.insert("format".into(), Value::String(audio_format(mime)));
            o.insert("input_audio".into(), Value::Object(a));
        }
        "file" => match o.get_mut("file") {
            Some(Value::Object(f)) => {
                f.remove("file_id");
                f.insert("file_data".into(), uri());
            }
            _ => return Err("file part without file"),
        },
        "input_file" => {
            o.remove("file_id");
            o.remove("file_url");
            o.insert("file_data".into(), uri());
        }
        _ => return Err("not a media part"),
    }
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
        "Request body too large: the limit is {} KiB for requests with images, audio or \
         files (inbound.media.max_body_kb)",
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
/// `input_audio` / `file` content part, a Responses API `input_image` /
/// `input_audio` / `input_file` part, or Ollama `images`). Cheap: lets a
/// text-only body over `inbound.max_body_kb` get its 413 before it is
/// prepared.
pub(crate) fn may_carry_media(body: &serde_json::Value) -> bool {
    use serde_json::Value;
    let part = |p: &Value| {
        matches!(
            p.get("type").and_then(Value::as_str),
            Some("image_url" | "input_audio" | "file" | "input_image" | "input_file")
        )
    };
    let parts = |v: Option<&Value>| {
        v.and_then(Value::as_array)
            .is_some_and(|parts| parts.iter().any(part))
    };
    let images = |v: &Value| v.get("images").is_some_and(|i| !i.is_null());
    let items = |key: &str| {
        body.get(key).and_then(Value::as_array).is_some_and(|msgs| {
            msgs.iter()
                .any(|m| images(m) || parts(m.get("content")) || parts(m.get("output")))
        })
    };
    images(body) || items("messages") || items("input")
}

/// The final body limit once the request is parsed: `inbound.max_body_kb`
/// for text-only requests, `inbound.media.max_body_kb` with media.
pub(crate) fn check_body_size(
    len: usize,
    media: &MediaSet,
    ib: &InboundConfig,
) -> Result<(), ApiError> {
    if !media.is_empty() {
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
/// How often a waiting request looks for room ([`BodyBudget::admit`]).
const ADMIT_POLL: Duration = Duration::from_millis(20);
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

    /// Admits a body of a declared length before it is read: 413 for a
    /// body larger than the whole budget (`mb` =
    /// `inbound.max_buffered_request_mb`), else waits at most
    /// [`BUDGET_WAIT`] until that much room is free (503 after). Nothing
    /// is taken, neither while waiting nor after: only bytes that arrive
    /// are charged ([`BodyBudget::wrap`]), so a length that is declared but
    /// never sent holds nothing.
    pub async fn admit(&self, bytes: usize, mb: u64) -> Result<(), ApiError> {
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
        // Polled, not queued on the semaphore: a queued acquisition takes
        // the free permits at once and keeps them while it waits for the
        // rest, so a declaration that cannot fit would hold the free room
        // (and stall every request behind it) for the whole wait.
        let deadline = tokio::time::Instant::now() + BUDGET_WAIT;
        loop {
            if sem.available_permits() >= need {
                return Ok(());
            }
            if tokio::time::Instant::now() >= deadline {
                self.exhausted.store(true, Ordering::Release);
                return Err(budget_exhausted());
            }
            tokio::time::sleep(ADMIT_POLL).await;
        }
    }

    /// The body with every byte charged as it arrives (no waiting) and held
    /// until this budget is dropped: a refused charge ends the body stream
    /// with an error, and [`BodyBudget::exhausted`] tells it apart from
    /// other failures.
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

    /// Charges `bytes` more (memory the request holds besides its body,
    /// such as the parsed JSON tree) without waiting, held like the body's
    /// share until this budget is dropped. False (and
    /// [`BodyBudget::exhausted`]) when there is no room.
    pub fn charge(&self, bytes: usize) -> bool {
        let Some(sem) = &self.sem else {
            return true;
        };
        let Ok(n) = u32::try_from(bytes.div_ceil(UNIT)) else {
            self.exhausted.store(true, Ordering::Release);
            return false;
        };
        match sem.clone().try_acquire_many_owned(n) {
            Ok(p) => {
                let mut held = self.held.lock().unwrap_or_else(|e| e.into_inner());
                match held.as_mut() {
                    Some(h) => h.merge(p),
                    None => *held = Some(p),
                }
                true
            }
            Err(_) => {
                self.exhausted.store(true, Ordering::Release);
                false
            }
        }
    }

    /// The budget refused this request's body.
    pub fn exhausted(&self) -> bool {
        self.exhausted.load(Ordering::Acquire)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const PNG: &[u8] = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR";

    fn b64(b: &[u8]) -> String {
        base64::engine::general_purpose::STANDARD.encode(b)
    }

    fn cfg() -> MediaConfig {
        MediaConfig::default()
    }

    fn user() -> Carrier {
        Carrier {
            index: 0,
            stage: Stage::RequestPrompt,
            role: "user".into(),
        }
    }

    fn loc() -> Loc {
        Loc::Chat { msg: 0, part: 0 }
    }

    fn img(url: &str, c: &MediaConfig, set: &mut MediaSet) -> Result<(), Rejection> {
        image_url(url, c, set, &user(), loc())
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
        // Unpadded data decodes too.
        assert_eq!(decode("aGk").unwrap(), b"hi");
        assert_eq!(decode("aGk=").unwrap(), b"hi");
    }

    #[test]
    fn data_uris_are_collected() {
        let mut set = MediaSet::default();
        let png = format!("data:image/png;base64,{}", b64(PNG));
        img(&png, &cfg(), &mut set).unwrap();
        assert_eq!(set.items.len(), 1);
        let it = &set.items[0];
        assert_eq!(it.kind, MediaKind::Image);
        assert_eq!(it.declared_mime.as_deref(), Some("image/png"));
        assert_eq!(it.bytes, PNG.len() as u64);
        assert_eq!(it.carrier, user());
        // The type is checked by the inspection (magic bytes), not here.
        let lie = format!("data:image/jpeg;base64,{}", b64(PNG));
        img(&lie, &cfg(), &mut set).unwrap();
        for bad in [
            "data:text/html;base64,PGI+",
            "data:image/png,%89PNG",
            "data:image/png;base64",
            "data:image/png;base64,@@@@",
            "data:;base64,AAAA",
        ] {
            let e = img(bad, &cfg(), &mut set).unwrap_err();
            assert_eq!(e.rule_id, "invalid_media", "{bad}");
        }
        assert_eq!(set.items.len(), 2);
    }

    #[test]
    fn caps() {
        let mut c = cfg();
        c.max_items = 1;
        c.max_item_kb = 1;
        let mut set = MediaSet::default();
        let png = format!("data:image/png;base64,{}", b64(PNG));
        img(&png, &c, &mut set).unwrap();
        let e = img(&png, &c, &mut set).unwrap_err();
        assert_eq!(e.rule_id, "media_max_items");
        let big = format!(
            "data:image/png;base64,{}",
            b64(&[PNG, &[0u8; 2048]].concat())
        );
        let e = img(&big, &c, &mut MediaSet::default()).unwrap_err();
        assert_eq!(e.code, "payload_too_large");
        assert_eq!(e.into_error().status, StatusCode::PAYLOAD_TOO_LARGE);
        c.max_items = 0;
        let e = img(&png, &c, &mut MediaSet::default()).unwrap_err();
        assert_eq!(e.rule_id, "unsupported_content_part");
    }

    /// Remote URLs are always refused, whatever the (ignored) host list.
    #[test]
    fn remote_urls_are_refused() {
        let mut c = cfg();
        c.allowed_url_hosts = vec!["img.example.com".into()];
        let mut set = MediaSet::default();
        for u in [
            "https://img.example.com/a.png",
            "http://169.254.169.254/latest/meta-data",
            "file:///etc/passwd",
            "not a url",
        ] {
            let e = img(u, &c, &mut set).unwrap_err();
            assert_eq!(e.rule_id, "media_remote_url", "{u}");
        }
        assert!(set.is_empty());
    }

    #[test]
    fn audio_files_and_raw_images() {
        let mut set = MediaSet::default();
        let wav = b64(b"RIFF\x24\0\0\0WAVEfmt ");
        input_audio(&wav, "WAV", &cfg(), &mut set, &user(), loc()).unwrap();
        assert_eq!(set.items[0].kind, MediaKind::Audio);
        assert_eq!(set.items[0].declared_mime.as_deref(), Some("audio/wav"));
        input_audio(&wav, "flac", &cfg(), &mut set, &user(), loc()).unwrap();
        assert_eq!(set.items[1].declared_mime.as_deref(), Some("audio/flac"));
        for (format, mime) in [
            ("M4A", "audio/mp4"),
            ("mp4", "audio/mp4"),
            ("aac", "audio/aac"),
            ("ogg", "audio/ogg"),
            ("oga", "audio/ogg"),
            ("opus", "audio/opus"),
        ] {
            let mut set = MediaSet::default();
            input_audio(&wav, format, &cfg(), &mut set, &user(), loc()).unwrap();
            assert_eq!(
                set.items[0].declared_mime.as_deref(),
                Some(mime),
                "{format}"
            );
        }
        assert!(input_audio(&wav, "../x", &cfg(), &mut set, &user(), loc()).is_err());
        assert!(input_audio("@@", "wav", &cfg(), &mut set, &user(), loc()).is_err());

        let pdf = format!("data:application/pdf;base64,{}", b64(b"%PDF-1.4\n"));
        file_data(&pdf, Some("a.pdf"), &cfg(), &mut set, &user(), loc()).unwrap();
        let it = set.items.last().unwrap();
        assert_eq!(it.kind, MediaKind::Document);
        assert_eq!(it.declared_mime.as_deref(), Some("application/pdf"));
        assert_eq!(it.filename.as_deref(), Some("a.pdf"));
        let e = file_data("https://x/a.pdf", None, &cfg(), &mut set, &user(), loc());
        assert_eq!(e.unwrap_err().rule_id, "invalid_media");

        let ol = Loc::Ollama { msg: None, idx: 0 };
        raw_image(&b64(PNG), &cfg(), &mut set, "images[0]", &user(), ol).unwrap();
        assert!(raw_image(
            "data:image/png;base64,AAAA",
            &cfg(),
            &mut set,
            "x",
            &user(),
            ol
        )
        .is_err());
        assert_eq!(set.items.len(), 4);
        assert_eq!(set.items.last().unwrap().declared_mime, None);
    }

    #[test]
    fn payload_and_replacement_per_shape() {
        let png = format!("data:image/png;base64,{}", b64(PNG));
        let jpeg = Forward::Bytes {
            mime: "image/jpeg",
            data: vec![0xff, 0xd8, 0xff, 1],
        };
        let enc = b64(&[0xff, 0xd8, 0xff, 1]);
        // Chat image_url (object and string forms), detail kept.
        let mut v = json!({"type":"image_url","image_url":{"url": png, "detail":"low"}});
        assert_eq!(payload(&v), Some(b64(PNG).as_str()));
        replace(&mut v, &jpeg, "text").unwrap();
        assert_eq!(
            v,
            json!({"type":"image_url","image_url":{"url": format!("data:image/jpeg;base64,{enc}"), "detail":"low"}})
        );
        let mut v = json!({"type":"image_url","image_url": png});
        replace(&mut v, &jpeg, "text").unwrap();
        assert_eq!(v["image_url"], format!("data:image/jpeg;base64,{enc}"));
        // Responses input_image.
        let mut v = json!({"type":"input_image","image_url": png, "detail":"auto"});
        assert_eq!(payload(&v), Some(b64(PNG).as_str()));
        replace(&mut v, &jpeg, "input_text").unwrap();
        assert_eq!(v["image_url"], format!("data:image/jpeg;base64,{enc}"));
        assert_eq!(v["detail"], "auto");
        // Audio: new data and format.
        let wav = Forward::Bytes {
            mime: "audio/wav",
            data: b"RIFF".to_vec(),
        };
        let mut v = json!({"type":"input_audio","input_audio":{"data":"AAAA","format":"mp3"}});
        assert_eq!(payload(&v), Some("AAAA"));
        replace(&mut v, &wav, "text").unwrap();
        assert_eq!(
            v,
            json!({"type":"input_audio","input_audio":{"data": b64(b"RIFF"),"format":"wav"}})
        );
        // Documents become text parts.
        let text = Forward::Text("extracted".into());
        let mut v = json!({"type":"file","file":{"file_data":"data:application/pdf;base64,AAAA","filename":"a.pdf"}});
        assert_eq!(payload(&v), Some("AAAA"));
        replace(&mut v, &text, "text").unwrap();
        assert_eq!(v, json!({"type":"text","text":"extracted"}));
        let mut v = json!({"type":"input_file","file_data":"data:application/pdf;base64,AAAA","filename":"a.pdf"});
        assert_eq!(payload(&v), Some("AAAA"));
        replace(&mut v, &text, "input_text").unwrap();
        assert_eq!(v, json!({"type":"input_text","text":"extracted"}));
        // Ollama: raw base64; text has no place there.
        let mut v = json!(b64(PNG));
        assert_eq!(payload(&v), Some(b64(PNG).as_str()));
        replace(&mut v, &jpeg, "text").unwrap();
        assert_eq!(v, json!(enc));
        assert!(replace(&mut v, &text, "text").is_err());
    }

    #[test]
    fn media_shapes_raise_the_read_limit() {
        for body in [
            json!({"messages":[{"role":"user","content":[{"type":"file","file":{}}]}]}),
            json!({"input":[{"role":"user","content":[{"type":"input_image"}]}]}),
            json!({"input":[{"type":"function_call_output","output":[{"type":"input_file"}]}]}),
            json!({"messages":[{"role":"user","images":["x"]}]}),
            json!({"prompt":"x","images":["x"]}),
        ] {
            assert!(may_carry_media(&body), "{body}");
        }
        assert!(!may_carry_media(
            &json!({"messages":[{"role":"user","content":"hi"}],"input":"x"})
        ));
    }

    /// Admission checks a declared length without keeping room; the bytes
    /// that arrive are charged and held until the budget is dropped, and a
    /// declared length that does not fit waits, then gets 503.
    #[tokio::test(start_paused = true)]
    async fn budget_admits_charges_arrivals_and_refuses() {
        use http_body_util::BodyExt;
        let sem = Arc::new(Semaphore::new(4));
        let a = BodyBudget::new(Some(sem.clone()));
        a.admit(3 * 1024, 0).await.unwrap_err(); // larger than a 0 MiB budget
        a.admit(3 * 1024, 1).await.unwrap();
        assert_eq!(
            sem.available_permits(),
            4,
            "a declared length holds nothing"
        );
        let body = a.wrap(Body::from(vec![0u8; 3 * 1024]));
        assert_eq!(body.collect().await.unwrap().to_bytes().len(), 3 * 1024);
        assert_eq!(sem.available_permits(), 1, "arrived bytes are held");
        let b = BodyBudget::new(Some(sem.clone()));
        let e = b.admit(2 * 1024, 1).await.unwrap_err();
        assert_eq!(e.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(e.retry_after_s, Some(2));
        assert!(b.exhausted());
        // Without a declared length the arrival itself is refused.
        let c = BodyBudget::new(Some(sem.clone()));
        let err = c.wrap(Body::from(vec![0u8; 2 * 1024])).collect().await;
        assert!(err.is_err());
        assert!(c.exhausted());
        drop(a);
        assert_eq!(sem.available_permits(), 4);
    }
}
