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

// ------------------------------------------------- browser-shaped probes

/// Whether a probe request may only be what a visitor's browser was made
/// to send by a web page, so its client address earns no strike (the
/// `admin_endpoint_probe` event is still raised, marked as such). A block
/// must follow from what the blocked client chose to do: over plain HTTP
/// a browser sends no `Origin` and no `Sec-Fetch-*` header on a navigation
/// or an `img` / `script` / `fetch` GET, so the origin guard cannot tell
/// such a request from the visitor's own.
///
/// Only on a listener known to be plain HTTP (`tls == Some(false)`)
/// without required authentication: on a TLS listener browsers send
/// `Sec-Fetch-*` (the origin guard applies), and with required
/// authentication the API is not one a browser page talks to. Everything
/// else keeps the strike, also a request whose listener is unknown.
pub(crate) fn strike_exempt(
    tls: Option<bool>,
    auth_required: bool,
    method: &axum::http::Method,
    headers: &axum::http::HeaderMap,
) -> bool {
    tls == Some(false) && !auth_required && browser_shaped(method, headers)
}

/// The shape of a browser's own request, as current Chrome, Firefox and
/// Safari send it to a plain-HTTP origin on a navigation and on `img`,
/// `script`, stylesheet, media and `fetch` subresource requests: all of
///
/// * `GET` or `HEAD` (a cross-site `POST` carries `Origin` even over
///   plain HTTP, and the origin guard judges it);
/// * no `Authorization` (credentials are the client's own choice);
/// * a `User-Agent` that starts with `Mozilla/5.0 (` (all three, and
///   their derivatives);
/// * an `Accept-Language` (every browser sends one on every request;
///   HTTP libraries, SDKs and most scanners do not by default);
/// * an `Accept` in a form browsers send: a navigation's (holds
///   `text/html`), an image's (`image/...`), a stylesheet's
///   (`text/css...`), media (`video/...`, `audio/...`) or a script's /
///   `fetch`'s (`*/*`).
///
/// `Referer` is not required: a page served over HTTPS sends none to a
/// plain-HTTP origin, and a `no-referrer` policy sends none at all.
pub(crate) fn browser_shaped(method: &axum::http::Method, headers: &axum::http::HeaderMap) -> bool {
    use axum::http::{header, Method};
    let text = |name: header::HeaderName| {
        let mut values = headers.get_all(name).iter();
        match (values.next(), values.next()) {
            (Some(v), None) => v.to_str().ok().map(str::trim),
            _ => None,
        }
    };
    if !matches!(*method, Method::GET | Method::HEAD) || headers.contains_key(header::AUTHORIZATION)
    {
        return false;
    }
    let ua = text(header::USER_AGENT).is_some_and(|ua| ua.starts_with("Mozilla/5.0 ("));
    let lang = text(header::ACCEPT_LANGUAGE).is_some_and(|l| !l.is_empty());
    let accept = text(header::ACCEPT).is_some_and(|a| {
        a == "*/*"
            || a.contains("text/html")
            || ["image/", "text/css", "video/", "audio/"]
                .iter()
                .any(|p| a.starts_with(p))
    });
    ua && lang && accept
}

#[cfg(test)]
mod browser_tests {
    use super::*;
    use axum::http::{HeaderMap, HeaderValue, Method};

    const CHROME: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 \
        (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
    const FIREFOX: &str = "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0";
    const SAFARI: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 \
        (KHTML, like Gecko) Version/18.1 Safari/605.1.15";

    fn h(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut m = HeaderMap::new();
        for (k, v) in pairs {
            m.append(*k, HeaderValue::from_str(v).unwrap());
        }
        m
    }

    /// Navigations and subresource requests of the three browsers.
    #[test]
    fn browser_requests_are_recognised() {
        for (ua, accept) in [
            (CHROME, "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7"),
            (CHROME, "image/avif,image/webp,image/apng,image/svg+xml,image/*,*/*;q=0.8"),
            (CHROME, "*/*"),
            (FIREFOX, "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"),
            (FIREFOX, "image/avif,image/webp,image/png,image/svg+xml,image/*;q=0.8,*/*;q=0.5"),
            (FIREFOX, "text/css,*/*;q=0.1"),
            (SAFARI, "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"),
            (SAFARI, "image/webp,image/avif,image/jxl,image/heic,image/heic-sequence,video/*;q=0.8,image/png,image/svg+xml,image/*;q=0.8,*/*;q=0.5"),
            (SAFARI, "*/*"),
        ] {
            let m = h(&[
                ("user-agent", ua),
                ("accept", accept),
                ("accept-language", "en-US,en;q=0.9"),
            ]);
            assert!(browser_shaped(&Method::GET, &m), "{ua} {accept}");
            assert!(browser_shaped(&Method::HEAD, &m));
            assert!(strike_exempt(Some(false), false, &Method::GET, &m));
            // TLS, required authentication or an unknown listener: strike.
            assert!(!strike_exempt(Some(true), false, &Method::GET, &m));
            assert!(!strike_exempt(Some(false), true, &Method::GET, &m));
            assert!(!strike_exempt(None, false, &Method::GET, &m));
        }
    }

    /// Tools, SDKs and requests a browser page cannot make keep the strike.
    #[test]
    fn other_requests_are_not_browser_shaped() {
        let browser = [
            ("user-agent", CHROME),
            ("accept", "*/*"),
            ("accept-language", "en"),
        ];
        assert!(browser_shaped(&Method::GET, &h(&browser)));
        assert!(!browser_shaped(&Method::POST, &h(&browser)));
        assert!(!browser_shaped(&Method::DELETE, &h(&browser)));
        let mut with_auth = browser.to_vec();
        with_auth.push(("authorization", "Bearer x"));
        assert!(!browser_shaped(&Method::GET, &h(&with_auth)));
        for pairs in [
            // curl, python-requests, Go, an OpenAI SDK.
            vec![("user-agent", "curl/8.5.0"), ("accept", "*/*")],
            vec![
                ("user-agent", "python-requests/2.32.3"),
                ("accept", "*/*"),
                ("accept-language", "en"),
            ],
            vec![("user-agent", "Go-http-client/1.1")],
            vec![
                ("user-agent", "OpenAI/Python 1.54.0"),
                ("accept", "application/json"),
            ],
            // A browser User-Agent alone, or without Accept-Language.
            vec![("user-agent", CHROME)],
            vec![("user-agent", CHROME), ("accept", "*/*")],
            // An Accept no browser sends on these requests.
            vec![
                ("user-agent", CHROME),
                ("accept", "application/json"),
                ("accept-language", "en"),
            ],
            // Repeated headers are not a browser's.
            vec![
                ("user-agent", CHROME),
                ("user-agent", CHROME),
                ("accept", "*/*"),
                ("accept-language", "en"),
            ],
            vec![],
        ] {
            assert!(!browser_shaped(&Method::GET, &h(&pairs)), "{pairs:?}");
        }
    }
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
