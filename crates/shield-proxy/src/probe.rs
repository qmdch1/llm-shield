//! Known LLM-server management / native endpoints. Requests to these are
//! classified as `admin_endpoint_probe` (an instant auto-block trigger).

const EXACT: &[&str] = &[
    // Ollama native API
    "/api/pull",
    "/api/push",
    "/api/delete",
    "/api/create",
    "/api/copy",
    "/api/ps",
    "/api/generate",
    "/api/chat",
    "/api/tags",
    "/api/show",
    "/api/embed",
    "/api/embeddings",
    "/api/version",
    "/api/blobs",
    // vLLM / TGI / llama.cpp management
    "/metrics",
    "/health",
    "/ping",
    "/version",
    "/tokenize",
    "/detokenize",
    "/v1/load_lora_adapter",
    "/v1/unload_lora_adapter",
    "/start_profile",
    "/stop_profile",
    "/reset_prefix_cache",
    "/sleep",
    "/wake_up",
    "/is_sleeping",
    "/collective_rpc",
    "/server_info",
    "/info",
    "/slots",
    "/props",
    "/lora-adapters",
    "/generate",
    "/generate_stream",
    "/invocations",
];

const PREFIXES: &[&str] = &["/api/", "/admin", "/debug", "/slots/", "/v1/internal"];

pub fn is_admin_probe(path: &str) -> bool {
    let p = path.trim_end_matches('/');
    let lower = p.to_ascii_lowercase();
    EXACT.contains(&lower.as_str()) || PREFIXES.iter().any(|pre| lower.starts_with(pre))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probes() {
        assert!(is_admin_probe("/api/pull"));
        assert!(is_admin_probe("/API/Delete/"));
        assert!(is_admin_probe("/metrics"));
        assert!(is_admin_probe("/api/blobs/sha256:abc"));
        assert!(!is_admin_probe("/v1/chat/completions"));
        assert!(!is_admin_probe("/favicon.ico"));
    }
}
