//! Egress Guard: forward proxy (HTTP + CONNECT) for all outbound traffic of
//! the LLM host, default-deny with allowlist and request-context binding
//! (docs/02 section 3, D76-D80, D119).
#![forbid(unsafe_code)]
