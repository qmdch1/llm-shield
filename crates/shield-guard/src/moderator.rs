use std::sync::Arc;

use async_trait::async_trait;
use shield_core::{DetectorError, Finding, InspectCtx, ResponseModerator, Stage};

use crate::backend::Backend;
use crate::detector::unsafe_findings;

/// Response moderator backed by Llama Guard (judges prompt + response).
pub struct GuardModerator {
    backend: Arc<Backend>,
}

impl GuardModerator {
    pub fn new(backend: Arc<Backend>) -> Self {
        Self { backend }
    }
}

#[async_trait]
impl ResponseModerator for GuardModerator {
    fn id(&self) -> &'static str {
        "guard.llama_guard.output"
    }

    fn stream_interval_chars(&self) -> usize {
        self.backend.cfg.output.interval_chars
    }

    fn hold_back(&self) -> bool {
        self.backend.cfg.output.hold_back
    }

    async fn moderate(
        &self,
        ctx: &InspectCtx,
        response: &str,
        final_: bool,
    ) -> Result<Vec<Finding>, DetectorError> {
        if response.trim().is_empty() {
            return Ok(Vec::new());
        }
        let v = self
            .backend
            .judge_llama("assistant", ctx.prompt_text.as_deref(), response)
            .await?;
        if !v.unsafe_ {
            return Ok(Vec::new());
        }
        let stage = if final_ {
            Stage::ResponseFinal
        } else {
            Stage::ResponseChunk
        };
        Ok(unsafe_findings(self.id(), "", &v.codes, stage))
    }
}
