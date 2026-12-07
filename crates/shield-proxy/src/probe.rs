//! Classification of request paths outside `inbound.allowed_paths`.
//!
//! Only [`ProbeClass::Probe`] is reported as `admin_endpoint_probe` (a
//! block-list violation, usually an instant auto-block trigger): requests
//! that only an attacker sends — state-changing management endpoints of
//! LLM servers (Ollama `/api/pull`, vLLM `/v1/load_lora_adapter`, ...),
//! admin / debug areas, well-known secret files (`/.env`, `/.git/...`),
//! web-scanner targets (`/wp-admin`, `/phpmyadmin`, ...) and path traversal.
//!
//! Health checks, version / model discovery and the native inference APIs
//! of local LLM servers (`/health`, `/metrics`, `/api/tags`, `/api/version`,
//! `/api/chat`, ...) are [`ProbeClass::Discovery`]: chat front-ends and
//! coding agents configured with an Ollama / TGI / llama.cpp provider poll
//! them all day. They are a plain `path_not_allowed` 404 with no strike, so
//! a misconfigured front-end never gets its (shared) address blocked.
//!
//! With `upstream.flavor: ollama | auto`, Ollama's native inference and
//! discovery routes are served (`crate::ollama`) and never reach this
//! classification; its management routes stay probes whatever the flavor.

/// Read-only discovery / health / native inference endpoints of common
/// local LLM servers: `path_not_allowed`, never a strike.
const DISCOVERY: &[&str] = &[
    // Health / readiness / metrics (vLLM, TGI, llama.cpp, Kubernetes).
    "/health",
    "/healthz",
    "/livez",
    "/readyz",
    "/ping",
    "/version",
    "/metrics",
    "/v1/health",
    // Ollama discovery (OpenWebUI / Continue poll these).
    "/api/tags",
    "/api/version",
    "/api/ps",
    "/api/show",
    // Ollama native inference: a client set to the Ollama provider.
    "/api/chat",
    "/api/generate",
    "/api/embed",
    "/api/embeddings",
    // TGI / llama.cpp / SageMaker native inference and token counting.
    "/info",
    "/generate",
    "/generate_stream",
    "/completion",
    "/tokenize",
    "/detokenize",
    "/invocations",
];

/// Management endpoints of LLM servers (state-changing or dev-only).
const MANAGEMENT: &[&str] = &[
    // Ollama
    "/api/pull",
    "/api/push",
    "/api/delete",
    "/api/create",
    "/api/copy",
    "/api/blobs",
    // vLLM / TGI / llama.cpp management, dev-mode endpoints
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
    "/slots",
    "/props",
    "/lora-adapters",
];

/// Prefixes of management / admin areas.
const MANAGEMENT_PREFIXES: &[&str] =
    &["/api/blobs/", "/admin", "/debug", "/slots/", "/v1/internal"];

/// Path segments only scanners and attackers ask for (case-insensitive,
/// any segment). Dot-files also match with a suffix (`.env.local`).
const SCANNER_SEGMENTS: &[&str] = &[
    ".env",
    ".git",
    ".svn",
    ".hg",
    ".aws",
    ".ssh",
    ".htpasswd",
    ".htaccess",
    ".ds_store",
    "wp-admin",
    "wp-login.php",
    "wp-content",
    "wp-includes",
    "xmlrpc.php",
    "phpmyadmin",
    "pma",
    "cgi-bin",
    "actuator",
    "server-status",
    "phpunit",
    "passwd",
];

/// How a path outside the allowlist is treated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeClass {
    /// Health / discovery / native inference of a local LLM server:
    /// `path_not_allowed`, no strike.
    Discovery,
    /// Only an attacker sends this: `admin_endpoint_probe` (violation).
    Probe,
    /// Anything else: `path_not_allowed`, no strike.
    Other,
}

/// Classifies a raw request path (not percent-decoded).
pub fn classify(path: &str) -> ProbeClass {
    let lower = path.to_ascii_lowercase();
    if has_traversal(&lower) {
        return ProbeClass::Probe;
    }
    let p = lower.trim_end_matches('/');
    if DISCOVERY.contains(&p) {
        return ProbeClass::Discovery;
    }
    if MANAGEMENT.contains(&p)
        || MANAGEMENT_PREFIXES.iter().any(|pre| p.starts_with(pre))
        || p.split('/').any(scanner_segment)
    {
        return ProbeClass::Probe;
    }
    ProbeClass::Other
}

/// `true` for paths reported as `admin_endpoint_probe` (see [`classify`]).
pub fn is_admin_probe(path: &str) -> bool {
    classify(path) == ProbeClass::Probe
}

fn scanner_segment(seg: &str) -> bool {
    SCANNER_SEGMENTS.iter().any(|s| {
        seg == *s
            || (s.starts_with('.')
                && seg
                    .strip_prefix(s)
                    .is_some_and(|rest| rest.starts_with('.')))
    })
}

/// A `..` segment, raw or percent-encoded (`%2e%2e`, `.%2e`, with `%2f` /
/// `%5c` / `\` as separators). An encoded slash alone is not traversal
/// (model ids such as `org%2Fmodel`).
fn has_traversal(lower: &str) -> bool {
    let decoded = lower
        .replace("%2e", ".")
        .replace("%2f", "/")
        .replace("%5c", "/")
        .replace('\\', "/");
    decoded.split('/').any(|s| s == "..")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every Ollama management route is a probe (also with
    /// `upstream.flavor: ollama`, which serves only inference / discovery).
    #[test]
    fn ollama_management_routes_are_probes() {
        for p in [
            "/api/pull",
            "/api/push",
            "/api/delete",
            "/api/create",
            "/api/copy",
            "/api/blobs/sha256:1",
            "/api/blobs",
        ] {
            assert!(is_admin_probe(p), "{p}");
        }
    }

    #[test]
    fn probes() {
        assert!(is_admin_probe("/api/pull"));
        assert!(is_admin_probe("/API/Delete/"));
        assert!(is_admin_probe("/api/blobs/sha256:abc"));
        assert!(!is_admin_probe("/v1/chat/completions"));
        assert!(!is_admin_probe("/favicon.ico"));
    }
}

/// OPS-3: health / discovery paths polled by front-ends are never probes;
/// clearly malicious paths still are.
#[cfg(test)]
mod discovery_tests {
    use super::*;

    #[test]
    fn health_and_discovery_paths_are_not_probes() {
        for p in [
            "/api/tags",
            "/api/version",
            "/health",
            "/version",
            "/metrics",
            "/metrics/",
            "/HEALTH",
            "/api/ps",
            "/api/show",
            "/api/chat",
            "/api/generate",
            "/api/embeddings",
            "/healthz",
            "/ping",
            "/info",
            "/tokenize",
        ] {
            assert_eq!(classify(p), ProbeClass::Discovery, "{p}");
            assert!(!is_admin_probe(p), "{p}");
        }
    }

    #[test]
    fn unknown_paths_are_not_probes() {
        for p in [
            "/",
            "/random",
            "/favicon.ico",
            "/robots.txt",
            "/api/v1/whatever",
            "/api/config",
            "/v2/chat/completions",
            "/environment",
            "/gitlab",
            "/etc",
            "/docs/.well-known",
            "/v1/models/meta-llama%2FLlama-3.1-8B",
            "/.environment",
            "/.github",
        ] {
            assert_eq!(classify(p), ProbeClass::Other, "{p}");
        }
    }

    #[test]
    fn malicious_paths_stay_probes() {
        for p in [
            "/api/pull",
            "/api/push",
            "/api/delete",
            "/api/create",
            "/api/copy",
            "/api/blobs/sha256:x",
            "/v1/load_lora_adapter",
            "/collective_rpc",
            "/admin",
            "/admin/config",
            "/debug/pprof",
            "/v1/internal/x",
            "/.env",
            "/.env.production",
            "/app/.env",
            "/.git/config",
            "/.git/HEAD",
            "/.aws/credentials",
            "/wp-admin/install.php",
            "/wp-login.php",
            "/phpmyadmin/",
            "/cgi-bin/luci",
            "/actuator/env",
            "/server-status",
            "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php",
            "/etc/passwd",
            "/../../etc/hosts",
            "/v1/../admin",
            "/%2e%2e/%2e%2e/x",
            "/.%2e/x",
            "/x/%2e%2e%2fetc%2fpasswd",
            "/a\\..\\b",
        ] {
            assert_eq!(classify(p), ProbeClass::Probe, "{p}");
        }
    }
}
