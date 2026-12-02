//! Asynchronous response moderation extension point (e.g. a guard model such
//! as Llama Guard). Unlike [`crate::ResponseInspector`], a moderator may call
//! remote services, so the proxy drives it asynchronously:
//!
//! * non-streaming responses: `moderate(final = true)` once, before the
//!   response is sent;
//! * streaming responses: every time at least
//!   [`ResponseModerator::stream_interval_chars`] new characters were produced
//!   (if non-zero) and once more at the end (`final = true`) before the
//!   terminating chunk. With [`ResponseModerator::hold_back`] the proxy
//!   releases text only after it was moderated; otherwise checks run
//!   concurrently and a failing check cuts the stream at the next chunk.
//!
//! Findings are turned into an action by the registry's
//! [`crate::PolicyEngine`] (stage `ResponseChunk` / `ResponseFinal`); a
//! blocking decision ends the response with `content_filter`. Errors and
//! timeouts follow the configured failure policy (closed = block, open =
//! pass) and are reported as `system.degraded`.

use async_trait::async_trait;

use crate::detector::DetectorError;
use crate::types::{Finding, InspectCtx};

#[async_trait]
pub trait ResponseModerator: Send + Sync {
    /// Stable id, e.g. `"guard.llama_guard"`.
    fn id(&self) -> &'static str;

    /// Whether the moderator applies to this request (path, model, ...).
    fn applies(&self, _ctx: &InspectCtx) -> bool {
        true
    }

    /// Streaming: minimum number of new characters between checks
    /// (0 = check only at the end of the response).
    fn stream_interval_chars(&self) -> usize {
        0
    }

    /// Streaming: hold text back until it has been moderated (strict mode;
    /// adds the latency of one moderation call per interval).
    fn hold_back(&self) -> bool {
        false
    }

    /// Judges `response` (the full text produced so far for one choice; the
    /// request prompt is in `ctx.prompt_text`). `final_` is true for the
    /// last call of a response.
    async fn moderate(
        &self,
        ctx: &InspectCtx,
        response: &str,
        final_: bool,
    ) -> Result<Vec<Finding>, DetectorError>;
}
