//! LLM Shield reverse proxy (axum 0.8 / hyper 1).
//!
//! ```no_run
//! # async fn run() -> std::io::Result<()> {
//! use std::sync::Arc;
//! let config = Arc::new(shield_config::Config::load("shield.yaml").unwrap());
//! let state = shield_proxy::AppState::new(config, shield_core::Registry::new()).unwrap();
//! let listener = tokio::net::TcpListener::bind("127.0.0.1:8443").await?;
//! shield_proxy::serve(listener, state, None, std::future::pending()).await
//! # }
//! ```
#![forbid(unsafe_code)]

mod access;
pub mod auth;
pub mod autonomy;
pub mod client_ip;
pub(crate) mod clock;
mod decode;
pub mod error;
mod event_gate;
mod halt;
mod handler;
mod inspect_cache;
mod inspect_gate;
pub mod integrity;
pub mod jwt;
mod media;
mod media_inspect;
#[allow(dead_code)]
mod moderation;
pub mod mtls;
mod ollama;
pub mod origin;
mod pipeline;
pub mod probe;
mod prompt_dlp;
mod quota;
mod ratelimit;
pub mod reload;
pub mod request;
mod response;
mod responses_api;
mod responses_out;
mod responses_sse;
mod responses_store;
mod risk;
mod server;
pub mod share;
pub mod sse;
mod state;
mod state_file;
#[allow(dead_code)]
mod stream_shape;
pub mod strict_json;
mod tenant;
pub mod tls;
pub mod tool_hygiene;
mod toolguard;

pub use auth::hash_key;
pub use error::{ApiError, BLOCKED_MESSAGE, MODEL_UNAVAILABLE_MESSAGE, RESPONSE_BLOCKED_MESSAGE};
pub use halt::{state_dir as halt_state_dir, AGENTS_HALTED, SERVICE_HALTED, STATE_KEY_FILE};
pub use handler::{ConnInfo, HEALTH_PATH, RULE_KEY_IP_NOT_ALLOWED};
pub use inspect_gate::InspectSlotStats;
pub use media_inspect::{
    inspect_config, media_degraded_reason, MediaReady, FETCH_COMMAND, MEDIA_INSPECTION,
};
pub use reload::LiveState;
pub use server::{
    announce_degraded, serve, serve_live, supervise, OVER_CAP_BUDGET, OVER_CAP_RESPONDERS,
    OVER_CAP_RESPONDERS_PER_IP,
};
pub use state::{integrity_prompts, upstream_headers, AppState, BuildError, INTEGRITY_PROBE};
