//! Web console of the admin API (`admin.console`): a static page served by
//! the admin listener itself under `/console/`, which uses the existing
//! `/admin/*` API with the administrator's bearer token. No server-side
//! session, no cookie, no login endpoint, no CORS header: the page is five
//! embedded files plus [`ConsoleSettings`] (`/console/config.json`).
//!
//! # Turning it on
//!
//! [`crate::AdminState::with_console`] with [`ConsoleSettings`], before
//! [`crate::router`] is built, and only on a listener [`serve_check`]
//! accepts (loopback, or `admin.tls`). The router then
//!
//! - mounts the console's routes after the token layer and before the
//!   browser guard: the `Host` allow-list and `admin.allowed_ips` apply to
//!   them, no token is needed and nothing is audited (they hold no data);
//! - lets [`browser_request_allowed`] decide, inside the browser guard,
//!   whether a request with a browser signal is one of the console's own
//!   (the narrow exception to D106 below); everything else with a browser
//!   signal is refused as before. Without the console the guard never
//!   calls it, so nothing changes for such installations;
//! - keeps the console files' own `Content-Type` (HTML, JavaScript, CSS)
//!   and security headers in the outer header layer, which forces a JSON
//!   `Content-Type` on everything else.
//!
//! The console's API calls then go through exactly the same lockout,
//! token, second-factor, role and audit path as any other client.
//!
//! # Requests a browser may make (everything else stays refused)
//!
//! Browsers send Fetch Metadata (`Sec-Fetch-*`) only to secure contexts:
//! HTTPS, or plain HTTP to `localhost` / loopback addresses. A request
//! without `Sec-Fetch-Site` is never allowed, so the console works over
//! TLS or on loopback (an SSH tunnel), and not in browsers without Fetch
//! Metadata (Chrome / Edge before 76, Firefox before 90, Safari before
//! 16.4).
//!
//! 1. Navigation to the page (`/console`, `/console/`): `GET`,
//!    `Sec-Fetch-Mode: navigate`, `Sec-Fetch-Dest: document`,
//!    `Sec-Fetch-Site: none` (typed address, bookmark, reload) or
//!    `same-origin`. A link from another site (`cross-site`, `same-site`)
//!    is refused even though the page itself holds no data: nothing needs
//!    it, and refusing it keeps other sites from opening the console in a
//!    state they chose (framing is refused as well: `Sec-Fetch-Dest:
//!    iframe`, `frame-ancestors 'none'`, `X-Frame-Options: DENY`).
//! 2. The page's scripts and style sheet: `GET`, `Sec-Fetch-Site:
//!    same-origin`, `Sec-Fetch-Dest` `script` / `style` matching the file.
//! 3. API calls of the page: `GET` or `POST` to `/admin/*`, `GET` of
//!    `/console/config.json`; `Sec-Fetch-Site: same-origin`, `Sec-Fetch-Mode` `same-origin`
//!    or `cors`, `Sec-Fetch-Dest: empty`, the header `X-Shield-Console: 1`
//!    (a cross-origin page cannot send it without a CORS preflight, which
//!    is refused), and, when present, an `Origin` naming the request's own
//!    `Host` (host and port; the scheme is not compared).
//!
//! An `Origin` header, when present, must name the request's own host on
//! every kind. Each of these headers must appear at most once. `Cookie` is
//! not looked at (other applications on the same host name may have set
//! cookies; the console never uses them) and does not make a request fail.
//!
//! # Settings, sign-out, idle sign-out and the sign-in notice
//!
//! [`CONFIG_PATH`] serves exactly five values, readable without a token by
//! anyone who can reach the listener: `language`, `version`, `node`,
//! `idle_minutes` (`admin.console.idle_minutes`, 0 = off) and `notice`
//! (`admin.console.notice`, text or null).
//!
//! - Sign-out (the button, and the idle sign-out below) forgets the token,
//!   the one-time code and every answer already loaded, in memory and in
//!   the page, and then sends `POST /admin/session/end` with the token it
//!   just dropped (best effort, at most 3 seconds; the page is signed out
//!   whatever the answer, also when the server cannot be reached). That
//!   ends the token's second-factor session from this address on the
//!   server.
//! - Idle sign-out: after `idle_minutes` without keyboard, pointer, wheel
//!   or touch input the page signs out by itself and says why; a warning
//!   with the remaining seconds and a "stay signed in" button comes one
//!   minute before (half the limit for a one-minute limit). Idleness is
//!   measured with the clock, not by counting timer ticks, so a hidden tab
//!   or a sleeping computer is signed out as soon as it is used again,
//!   before anything is drawn. The page's own refreshes and API answers do
//!   not count as activity. The server enforces the same limit for the
//!   console's requests ([`crate::idle`]): every request carries the
//!   console session id the page drew at sign-in and the seconds since the
//!   last input, and a session idle past the limit is refused (401
//!   `console_idle`) and loses its second-factor session. The server
//!   cannot see input itself, so a page whose scripts were changed can
//!   still report input that never happened; a token used outside the page
//!   has no idle clock. `admin.mfa.session_minutes` and the token's expiry
//!   stay the hard limits.
//! - The notice is shown above the sign-in form as text (the page never
//!   interprets it as markup; line breaks are kept).
//! - After sign-in the page shows the administrator's previous access
//!   (`previous_access` of `GET /admin/whoami`, captured at sign-in).
//!
//! Nothing is written to cookies, `localStorage`, `sessionStorage` or the
//! URL. [`CONTENT_SECURITY_POLICY`] also enforces Trusted Types with no
//! policy, so no string can reach a markup or script sink in browsers that
//! support them.

use std::net::SocketAddr;

use axum::body::{Body, Bytes};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode, Uri};
use axum::response::Response;
use axum::routing::get;
use axum::Router;
use shield_config::{AdminConsoleConfig, MessageLanguage, CONSOLE_NOTICE_MAX_CHARS};
use shield_core::browser::split_authority;

/// Path prefix of the console.
pub const BASE: &str = "/console";

/// Header the console sends with every API call.
pub const CONSOLE_HEADER: &str = "x-shield-console";

/// `Content-Security-Policy` of every console response: no inline script or
/// style, nothing from another origin, no framing, no form submission, and
/// Trusted Types enforced with no policy at all (`require-trusted-types-for
/// 'script'; trusted-types 'none'`): in browsers that support them, a
/// string can never reach a markup, script or script-URL sink, whatever
/// the page's code does (the scripts build the page from elements and text
/// nodes only; `tests/console.rs` and `tests/js/scripts.test.js` scan for
/// the sinks).
pub const CONTENT_SECURITY_POLICY: &str = "default-src 'none'; script-src 'self'; \
     style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; \
     form-action 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'; \
     trusted-types 'none'";

/// One embedded file of the console.
#[derive(Debug, Clone, Copy)]
pub struct Asset {
    /// Request path.
    pub path: &'static str,
    /// `Content-Type` (with charset).
    pub content_type: &'static str,
    /// `Sec-Fetch-Dest` a browser sends when the page loads it (`document`
    /// for the page itself).
    pub dest: &'static str,
    pub body: &'static [u8],
}

const HTML: &str = "text/html; charset=utf-8";
const JS: &str = "text/javascript; charset=utf-8";
const CSS: &str = "text/css; charset=utf-8";
const JSON: &str = "application/json; charset=utf-8";

/// The page (served at `/console` and `/console/`).
pub const INDEX: Asset = Asset {
    path: "/console/",
    content_type: HTML,
    dest: "document",
    body: include_bytes!("../assets/console/index.html"),
};

/// Scripts and the style sheet, in the order the page loads them.
pub const ASSETS: &[Asset] = &[
    Asset {
        path: "/console/app.css",
        content_type: CSS,
        dest: "style",
        body: include_bytes!("../assets/console/app.css"),
    },
    Asset {
        path: "/console/i18n.js",
        content_type: JS,
        dest: "script",
        body: include_bytes!("../assets/console/i18n.js"),
    },
    Asset {
        path: "/console/core.js",
        content_type: JS,
        dest: "script",
        body: include_bytes!("../assets/console/core.js"),
    },
    Asset {
        path: "/console/app.js",
        content_type: JS,
        dest: "script",
        body: include_bytes!("../assets/console/app.js"),
    },
];

/// Path of the non-secret settings the page reads before sign-in.
pub const CONFIG_PATH: &str = "/console/config.json";

/// Non-secret settings of `/console/config.json` (anyone who may reach the
/// listener can read them before signing in: no secret, no path, no
/// configuration value beyond these five: the language, the version, the
/// instance name, `admin.console.idle_minutes` and `admin.console.notice`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsoleSettings {
    language: MessageLanguage,
    version: String,
    node: Option<String>,
    /// Minutes without input before the page signs out by itself (0: off).
    idle_minutes: u32,
    /// Text of the sign-in page (plain text, line breaks kept).
    notice: Option<String>,
}

/// Largest `idle_minutes` (as `admin.console.idle_minutes`).
pub const IDLE_MAX_MINUTES: u32 = 720;

/// `notice` as the page may show it: line breaks as `\n`, no other control
/// or bidi override character (the configuration refuses them; this is the
/// second line of defence for settings built in code), at most
/// [`shield_config::CONSOLE_NOTICE_MAX_CHARS`] characters, `None` when
/// nothing printable is left.
fn clean_notice(notice: &str) -> Option<String> {
    let text: String = notice
        .replace("\r\n", "\n")
        .chars()
        .map(|c| if c == '\r' { '\n' } else { c })
        .filter(|c| {
            !((c.is_control() && !matches!(c, '\n' | '\t'))
                || matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'))
        })
        .take(CONSOLE_NOTICE_MAX_CHARS)
        .collect();
    let text = text.trim_end();
    (!text.trim().is_empty()).then(|| text.to_string())
}

impl ConsoleSettings {
    /// `language`: initial language of the page (the user can switch);
    /// `node`: name of this instance shown in the header (`None` or blank:
    /// not shown). The version shown is this crate's (the workspace
    /// version) unless [`ConsoleSettings::with_version`] replaces it.
    ///
    /// The idle sign-out takes the default of `admin.console.idle_minutes`
    /// (10 minutes) and there is no notice; see
    /// [`ConsoleSettings::with_idle_minutes`] and
    /// [`ConsoleSettings::with_notice`] ([`ConsoleSettings::from_config`]
    /// sets both from the configuration).
    pub fn new(language: MessageLanguage, node: Option<String>) -> Self {
        Self {
            language,
            version: env!("CARGO_PKG_VERSION").to_string(),
            node: node.filter(|n| !n.trim().is_empty()),
            idle_minutes: AdminConsoleConfig::default().idle_minutes,
            notice: None,
        }
    }

    /// Minutes without keyboard, pointer, wheel or touch input after which
    /// the page signs out by itself (0: never; more than
    /// [`IDLE_MAX_MINUTES`] counts as that). The page signs out and the
    /// server refuses the console session's requests ([`crate::idle`]).
    pub fn with_idle_minutes(mut self, minutes: u32) -> Self {
        self.idle_minutes = minutes.min(IDLE_MAX_MINUTES);
        self
    }

    /// Text shown on the sign-in page before anyone signs in (`None` or
    /// blank: none). Plain text: the page never interprets it as markup;
    /// line breaks are kept, other control and bidi override characters
    /// are dropped, and it is cut to
    /// [`shield_config::CONSOLE_NOTICE_MAX_CHARS`] characters. Anyone who
    /// can reach the listener can read it.
    pub fn with_notice(mut self, notice: Option<String>) -> Self {
        self.notice = notice.as_deref().and_then(clean_notice);
        self
    }

    /// The idle sign-out in minutes (0: off).
    pub fn idle_minutes(&self) -> u32 {
        self.idle_minutes
    }

    /// The sign-in page's notice, as served.
    pub fn notice(&self) -> Option<&str> {
        self.notice.as_deref()
    }

    /// The version shown in the page's footer (e.g. the binary's own).
    pub fn with_version(mut self, version: impl Into<String>) -> Self {
        self.version = version.into();
        self
    }

    /// From `admin.console` (its `language`, else `messages.language`;
    /// `idle_minutes`; `notice`) and the instance name the binary resolved
    /// (`cluster.node`, `notify.node` or the host name).
    pub fn from_config(
        console: &AdminConsoleConfig,
        messages_language: MessageLanguage,
        node: Option<String>,
    ) -> Self {
        Self::new(console.language.unwrap_or(messages_language), node)
            .with_idle_minutes(console.idle_minutes)
            .with_notice(console.notice.clone())
    }

    /// `{"language":"ko"|"en","version":"<version>","node":<name or null>,
    /// "idle_minutes":<0..=720>,"notice":<text or null>}`.
    pub fn config_json(&self) -> String {
        serde_json::json!({
            "language": match self.language {
                MessageLanguage::Ko => "ko",
                MessageLanguage::En => "en",
            },
            "version": self.version,
            "node": self.node,
            "idle_minutes": self.idle_minutes,
            "notice": self.notice,
        })
        .to_string()
    }
}

/// Response extension of every response the console's routes produce (see
/// [`is_console_response`]).
#[derive(Debug, Clone, Copy)]
pub(crate) struct ConsoleResponse;

/// The response was produced by one of the console's routes: its
/// `Content-Type` (HTML, JavaScript, CSS, JSON) and security headers are
/// final. The admin API's outer header layer, which forces a JSON
/// `Content-Type` on everything else, must keep them for these.
pub(crate) fn is_console_response(resp: &Response) -> bool {
    resp.extensions().get::<ConsoleResponse>().is_some()
}

/// Sets the console's security headers on `h` (every console response
/// carries them).
pub(crate) fn set_security_headers(h: &mut HeaderMap) {
    for (name, value) in [
        (header::CONTENT_SECURITY_POLICY, CONTENT_SECURITY_POLICY),
        (header::X_FRAME_OPTIONS, "DENY"),
        (header::REFERRER_POLICY, "no-referrer"),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::CACHE_CONTROL, "no-store"),
        // Not loadable by other origins, and no window handle shared with
        // a cross-origin opener.
        (
            header::HeaderName::from_static("cross-origin-resource-policy"),
            "same-origin",
        ),
        (
            header::HeaderName::from_static("cross-origin-opener-policy"),
            "same-origin",
        ),
    ] {
        h.insert(name, HeaderValue::from_static(value));
    }
}

fn respond(content_type: &'static str, body: Body) -> Response {
    let mut resp = Response::new(body);
    *resp.status_mut() = StatusCode::OK;
    let h = resp.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    set_security_headers(h);
    resp.extensions_mut().insert(ConsoleResponse);
    resp
}

/// The console's routes: `/console`, `/console/` (the page), the scripts
/// and style sheet of [`ASSETS`] and [`CONFIG_PATH`]. No token is needed;
/// mount them inside the browser guard and outside the token check (see
/// [`mount`]). `GET` only (axum answers `HEAD` too, and 405 for other
/// methods).
pub(crate) fn routes<S>(settings: ConsoleSettings) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    let config = Bytes::from(settings.config_json());
    let index = || async { respond(INDEX.content_type, Body::from(INDEX.body)) };
    let mut r = Router::new()
        .route(BASE, get(index))
        .route(INDEX.path, get(index))
        .route(
            CONFIG_PATH,
            get(move || {
                let body = config.clone();
                async move { respond(JSON, Body::from(body)) }
            }),
        );
    for a in ASSETS {
        r = r.route(
            a.path,
            get(move || async move { respond(a.content_type, Body::from(a.body)) }),
        );
    }
    r
}

/// `api` with the console's routes added when `settings` is `Some`.
///
/// Call it with the API router after its token layer and before the
/// browser guard. The order of the merge matters: axum keeps the fallback
/// of the router merged in, and both routers have the default one, so the
/// console router must be the receiver; unrouted paths then keep the
/// API's (layered) fallback and its token check.
pub(crate) fn mount<S>(api: Router<S>, settings: Option<ConsoleSettings>) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    match settings {
        Some(s) => routes(s).merge(api),
        None => api,
    }
}

/// Whether a console may be served on a listener at `listen` (`tls`: the
/// listener terminates TLS). `Err` with the reason for a non-loopback
/// address without TLS: the token and one-time codes would cross the
/// network in clear text, and anyone on the path could change the page to
/// capture them. (Browsers also send no Fetch Metadata there, so
/// [`browser_request_allowed`] would refuse every console request anyway.)
pub fn serve_check(listen: SocketAddr, tls: bool) -> Result<(), String> {
    if tls || listen.ip().to_canonical().is_loopback() {
        return Ok(());
    }
    Err(format!(
        "admin.console needs admin.tls on a non-loopback listener ({listen}): \
         the console is not served. Enable admin.tls, or keep listen.admin on \
         loopback and reach it through an SSH tunnel"
    ))
}

/// What a console path is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// The page itself (navigation).
    Page,
    /// A script or style sheet with this `Sec-Fetch-Dest`.
    Asset(&'static str),
    /// `/admin/*` (`post`: true) or [`CONFIG_PATH`] (`GET` only).
    Api {
        post: bool,
    },
    Other,
}

fn kind(path: &str) -> Kind {
    if path == BASE || path == INDEX.path {
        Kind::Page
    } else if path == CONFIG_PATH {
        Kind::Api { post: false }
    } else if path.starts_with("/admin/") {
        Kind::Api { post: true }
    } else if let Some(a) = ASSETS.iter().find(|a| a.path == path) {
        Kind::Asset(a.dest)
    } else {
        Kind::Other
    }
}

/// The value of `name` when it appears exactly once and is visible ASCII.
fn single<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut all = headers.get_all(name).iter();
    let v = all.next()?;
    if all.next().is_some() {
        return None;
    }
    v.to_str().ok()
}

/// `name` is absent, or present once.
fn at_most_once(headers: &HeaderMap, name: &str) -> bool {
    headers.get_all(name).iter().nth(1).is_none()
}

/// The authority the request was sent to: `:authority` (HTTP/2) or the one
/// `Host` header. `None` when missing, repeated or contradictory.
fn request_authority<'a>(uri: &'a Uri, headers: &'a HeaderMap) -> Option<&'a str> {
    let host = match headers.get_all(header::HOST).iter().count() {
        0 => None,
        1 => Some(headers.get(header::HOST)?.to_str().ok()?),
        _ => return None,
    };
    match (uri.authority().map(|a| a.as_str()), host) {
        (Some(a), Some(h)) if !a.eq_ignore_ascii_case(h) => None,
        (Some(a), _) => Some(a),
        (None, h) => h,
    }
}

/// `origin` (`scheme://host[:port]`, nothing after) names the same host
/// and port as `authority`. A missing port means the scheme's default
/// (80 / 443) on both sides; the scheme itself is not compared.
fn same_host(origin: &str, authority: &str) -> bool {
    let (scheme, rest) = match origin.split_once("://") {
        Some(p) => p,
        None => return false,
    };
    let default_port = match scheme.to_ascii_lowercase().as_str() {
        "http" => 80,
        "https" => 443,
        _ => return false,
    };
    if rest.is_empty() || rest.contains(['/', '?', '#', '@']) {
        return false;
    }
    let (Some((oh, op)), Some((ah, ap))) = (split_authority(rest), split_authority(authority))
    else {
        return false;
    };
    oh == ah && op.unwrap_or(default_port) == ap.unwrap_or(default_port)
}

/// True only for a request the console itself makes (see the module docs
/// for the three kinds). The caller (the admin API's browser guard) calls
/// it only when `admin.console.enabled` is true, before a browser signal
/// rejects the request; when it returns false the guard rejects as before.
/// It never relaxes the `Host` allow-list or `admin.allowed_ips`, which the
/// guard checks afterwards for every request, nor the token and role
/// checks behind it.
pub fn browser_request_allowed(method: &Method, uri: &Uri, headers: &HeaderMap) -> bool {
    let Some(site) = single(headers, "sec-fetch-site") else {
        return false;
    };
    let (Some(mode), Some(dest)) = (
        single(headers, "sec-fetch-mode"),
        single(headers, "sec-fetch-dest"),
    ) else {
        return false;
    };
    if !at_most_once(headers, header::ORIGIN.as_str()) {
        return false;
    }
    if let Some(origin) = headers.get(header::ORIGIN) {
        let ok = origin
            .to_str()
            .ok()
            .zip(request_authority(uri, headers))
            .is_some_and(|(o, a)| same_host(o, a));
        if !ok {
            return false;
        }
    }
    match kind(uri.path()) {
        Kind::Page => {
            *method == Method::GET
                && mode == "navigate"
                && dest == "document"
                && matches!(site, "none" | "same-origin")
        }
        Kind::Asset(want) => {
            *method == Method::GET
                && site == "same-origin"
                && dest == want
                && matches!(mode, "no-cors" | "cors" | "same-origin")
        }
        Kind::Api { post } => {
            (*method == Method::GET || (post && *method == Method::POST))
                && site == "same-origin"
                && matches!(mode, "same-origin" | "cors")
                && dest == "empty"
                && single(headers, CONSOLE_HEADER) == Some("1")
        }
        Kind::Other => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST: &str = "10.0.0.5:9000";

    #[derive(Clone, Copy)]
    enum Want {
        Allow,
        Deny,
    }
    use Want::*;

    /// Request headers, in order (repeats allowed).
    type Hdrs = Vec<(&'static str, String)>;
    /// Name, method, path, headers, expected answer.
    type Case = (&'static str, &'static str, &'static str, Hdrs, Want);

    fn check(method: &str, path: &str, hdrs: &[(&str, &str)]) -> bool {
        let uri: Uri = path.parse().unwrap();
        let mut h = HeaderMap::new();
        for (n, v) in hdrs {
            h.append(
                header::HeaderName::from_bytes(n.as_bytes()).unwrap(),
                HeaderValue::from_str(v).unwrap(),
            );
        }
        browser_request_allowed(&Method::from_bytes(method.as_bytes()).unwrap(), &uri, &h)
    }

    /// What Chromium sends for the address typed into the address bar.
    fn nav(site: &str) -> Hdrs {
        vec![
            ("host", HOST.into()),
            ("sec-fetch-site", site.into()),
            ("sec-fetch-mode", "navigate".into()),
            ("sec-fetch-dest", "document".into()),
            ("sec-fetch-user", "?1".into()),
            ("user-agent", "Mozilla/5.0 Chrome/130".into()),
            ("upgrade-insecure-requests", "1".into()),
            ("accept-language", "ko-KR,ko;q=0.9".into()),
        ]
    }

    fn script(site: &str, dest: &str) -> Hdrs {
        vec![
            ("host", HOST.into()),
            ("sec-fetch-site", site.into()),
            ("sec-fetch-mode", "no-cors".into()),
            ("sec-fetch-dest", dest.into()),
            ("user-agent", "Mozilla/5.0 Chrome/130".into()),
        ]
    }

    /// The console's `fetch` (mode `same-origin`).
    fn api(site: &str) -> Hdrs {
        vec![
            ("host", HOST.into()),
            ("sec-fetch-site", site.into()),
            ("sec-fetch-mode", "same-origin".into()),
            ("sec-fetch-dest", "empty".into()),
            ("x-shield-console", "1".into()),
            ("authorization", "Bearer t".into()),
            ("user-agent", "Mozilla/5.0 Chrome/130".into()),
        ]
    }

    fn with(mut base: Hdrs, add: &[(&'static str, &str)]) -> Hdrs {
        for (n, v) in add {
            base.push((n, v.to_string()));
        }
        base
    }

    fn without(base: Hdrs, name: &str) -> Hdrs {
        base.into_iter().filter(|(n, _)| *n != name).collect()
    }

    fn set(base: Hdrs, name: &'static str, v: &str) -> Hdrs {
        let mut b = without(base, name);
        b.push((name, v.to_string()));
        b
    }

    #[test]
    fn table() {
        let cases: Vec<Case> = vec![
            // --- navigation to the page
            ("typed address", "GET", "/console/", nav("none"), Allow),
            ("without slash", "GET", "/console", nav("none"), Allow),
            ("reload", "GET", "/console/", nav("same-origin"), Allow),
            ("query string", "GET", "/console/?x=1", nav("none"), Allow),
            (
                "link from another site",
                "GET",
                "/console/",
                nav("cross-site"),
                Deny,
            ),
            (
                "link from a sibling host",
                "GET",
                "/console/",
                nav("same-site"),
                Deny,
            ),
            (
                "framed",
                "GET",
                "/console/",
                set(nav("same-origin"), "sec-fetch-dest", "iframe"),
                Deny,
            ),
            (
                "not navigate",
                "GET",
                "/console/",
                set(nav("same-origin"), "sec-fetch-mode", "no-cors"),
                Deny,
            ),
            (
                "POST to the page",
                "POST",
                "/console/",
                nav("same-origin"),
                Deny,
            ),
            ("HEAD of the page", "HEAD", "/console/", nav("none"), Deny),
            (
                "navigation to the API",
                "GET",
                "/admin/status",
                nav("none"),
                Deny,
            ),
            (
                "navigation to config.json",
                "GET",
                "/console/config.json",
                nav("none"),
                Deny,
            ),
            (
                "navigation to a script",
                "GET",
                "/console/app.js",
                nav("none"),
                Deny,
            ),
            (
                "unknown console path",
                "GET",
                "/console/index.html",
                nav("none"),
                Deny,
            ),
            ("other path", "GET", "/", nav("none"), Deny),
            (
                "dot segments",
                "GET",
                "/console/../admin/status",
                nav("none"),
                Deny,
            ),
            (
                "cookie of another app",
                "GET",
                "/console/",
                with(nav("none"), &[("cookie", "JSESSIONID=x")]),
                Allow,
            ),
            (
                "referer is not looked at",
                "GET",
                "/console/",
                with(
                    nav("same-origin"),
                    &[("referer", "https://10.0.0.5:9000/console/")],
                ),
                Allow,
            ),
            (
                "no fetch metadata (plain HTTP, old browser)",
                "GET",
                "/console/",
                without(
                    without(without(nav("none"), "sec-fetch-site"), "sec-fetch-mode"),
                    "sec-fetch-dest",
                ),
                Deny,
            ),
            (
                "no Sec-Fetch-Site",
                "GET",
                "/console/",
                without(nav("none"), "sec-fetch-site"),
                Deny,
            ),
            (
                "no Sec-Fetch-Dest",
                "GET",
                "/console/",
                without(nav("none"), "sec-fetch-dest"),
                Deny,
            ),
            (
                "no Sec-Fetch-Mode",
                "GET",
                "/console/",
                without(nav("none"), "sec-fetch-mode"),
                Deny,
            ),
            (
                "Site twice",
                "GET",
                "/console/",
                with(nav("none"), &[("sec-fetch-site", "none")]),
                Deny,
            ),
            (
                "upper case value",
                "GET",
                "/console/",
                set(nav("none"), "sec-fetch-site", "None"),
                Deny,
            ),
            (
                "navigation with a foreign Origin",
                "GET",
                "/console/",
                with(nav("same-origin"), &[("origin", "https://evil.example")]),
                Deny,
            ),
            // --- scripts and style sheet
            (
                "script",
                "GET",
                "/console/app.js",
                script("same-origin", "script"),
                Allow,
            ),
            (
                "core script",
                "GET",
                "/console/core.js",
                script("same-origin", "script"),
                Allow,
            ),
            (
                "i18n script",
                "GET",
                "/console/i18n.js",
                script("same-origin", "script"),
                Allow,
            ),
            (
                "style sheet",
                "GET",
                "/console/app.css",
                script("same-origin", "style"),
                Allow,
            ),
            (
                "script as cors",
                "GET",
                "/console/app.js",
                set(script("same-origin", "script"), "sec-fetch-mode", "cors"),
                Allow,
            ),
            (
                "script from another site",
                "GET",
                "/console/app.js",
                script("cross-site", "script"),
                Deny,
            ),
            (
                "script from a sibling host",
                "GET",
                "/console/app.js",
                script("same-site", "script"),
                Deny,
            ),
            (
                "script with site none",
                "GET",
                "/console/app.js",
                script("none", "script"),
                Deny,
            ),
            (
                "css as script",
                "GET",
                "/console/app.css",
                script("same-origin", "script"),
                Deny,
            ),
            (
                "js as style",
                "GET",
                "/console/app.js",
                script("same-origin", "style"),
                Deny,
            ),
            (
                "script as service worker",
                "GET",
                "/console/app.js",
                script("same-origin", "serviceworker"),
                Deny,
            ),
            (
                "script as image",
                "GET",
                "/console/app.js",
                script("same-origin", "image"),
                Deny,
            ),
            (
                "unknown file",
                "GET",
                "/console/app.js.map",
                script("same-origin", "script"),
                Deny,
            ),
            (
                "favicon",
                "GET",
                "/favicon.ico",
                script("same-origin", "image"),
                Deny,
            ),
            (
                "POST to a script",
                "POST",
                "/console/app.js",
                script("same-origin", "script"),
                Deny,
            ),
            // --- API calls
            (
                "API GET",
                "GET",
                "/admin/events?limit=50",
                api("same-origin"),
                Allow,
            ),
            ("whoami", "GET", "/admin/whoami", api("same-origin"), Allow),
            (
                "config.json",
                "GET",
                "/console/config.json",
                api("same-origin"),
                Allow,
            ),
            (
                "API GET with cors mode",
                "GET",
                "/admin/status",
                set(api("same-origin"), "sec-fetch-mode", "cors"),
                Allow,
            ),
            (
                "API POST with own Origin",
                "POST",
                "/admin/reload",
                with(api("same-origin"), &[("origin", "https://10.0.0.5:9000")]),
                Allow,
            ),
            (
                "own Origin over http",
                "POST",
                "/admin/blocks",
                with(api("same-origin"), &[("origin", "http://10.0.0.5:9000")]),
                Allow,
            ),
            (
                "API with a cookie",
                "GET",
                "/admin/status",
                with(api("same-origin"), &[("cookie", "a=b")]),
                Allow,
            ),
            (
                "cross-site fetch",
                "GET",
                "/admin/status",
                api("cross-site"),
                Deny,
            ),
            (
                "same-site fetch",
                "GET",
                "/admin/status",
                api("same-site"),
                Deny,
            ),
            ("site none", "GET", "/admin/status", api("none"), Deny),
            (
                "foreign Origin",
                "POST",
                "/admin/reload",
                with(
                    api("same-origin"),
                    &[("origin", "https://evil.example:9000")],
                ),
                Deny,
            ),
            (
                "Origin with another port",
                "POST",
                "/admin/reload",
                with(api("same-origin"), &[("origin", "https://10.0.0.5:9001")]),
                Deny,
            ),
            (
                "Origin with default port",
                "POST",
                "/admin/reload",
                with(api("same-origin"), &[("origin", "https://10.0.0.5")]),
                Deny,
            ),
            (
                "Origin null",
                "POST",
                "/admin/reload",
                with(api("same-origin"), &[("origin", "null")]),
                Deny,
            ),
            (
                "Origin with a path",
                "POST",
                "/admin/reload",
                with(api("same-origin"), &[("origin", "https://10.0.0.5:9000/x")]),
                Deny,
            ),
            (
                "Origin twice",
                "POST",
                "/admin/reload",
                with(
                    api("same-origin"),
                    &[
                        ("origin", "https://10.0.0.5:9000"),
                        ("origin", "https://10.0.0.5:9000"),
                    ],
                ),
                Deny,
            ),
            (
                "Origin of another scheme",
                "POST",
                "/admin/reload",
                with(api("same-origin"), &[("origin", "ftp://10.0.0.5:9000")]),
                Deny,
            ),
            (
                "missing custom header",
                "GET",
                "/admin/status",
                without(api("same-origin"), "x-shield-console"),
                Deny,
            ),
            (
                "custom header 0",
                "GET",
                "/admin/status",
                set(api("same-origin"), "x-shield-console", "0"),
                Deny,
            ),
            (
                "custom header twice",
                "GET",
                "/admin/status",
                with(api("same-origin"), &[("x-shield-console", "1")]),
                Deny,
            ),
            (
                "config.json without custom header",
                "GET",
                "/console/config.json",
                without(api("same-origin"), "x-shield-console"),
                Deny,
            ),
            (
                "no-cors fetch (img, form)",
                "GET",
                "/admin/status",
                set(api("same-origin"), "sec-fetch-mode", "no-cors"),
                Deny,
            ),
            (
                "API as image",
                "GET",
                "/admin/status",
                set(api("same-origin"), "sec-fetch-dest", "image"),
                Deny,
            ),
            (
                "websocket",
                "GET",
                "/admin/status",
                set(api("same-origin"), "sec-fetch-mode", "websocket"),
                Deny,
            ),
            (
                "PATCH is not used by the console",
                "PATCH",
                "/admin/notify/targets/x",
                api("same-origin"),
                Deny,
            ),
            (
                "DELETE is not used by the console",
                "DELETE",
                "/admin/blocks/ip:10.0.0.7",
                api("same-origin"),
                Deny,
            ),
            (
                "preflight",
                "OPTIONS",
                "/admin/reload",
                with(api("same-origin"), &[("origin", "https://10.0.0.5:9000")]),
                Deny,
            ),
            (
                "POST to config.json",
                "POST",
                "/console/config.json",
                api("same-origin"),
                Deny,
            ),
            (
                "not under /admin/",
                "GET",
                "/adminx/status",
                api("same-origin"),
                Deny,
            ),
            (
                "encoded slash",
                "GET",
                "/admin%2Fstatus",
                api("same-origin"),
                Deny,
            ),
            (
                "API without Sec-Fetch-Site",
                "GET",
                "/admin/status",
                without(api("same-origin"), "sec-fetch-site"),
                Deny,
            ),
            // --- no browser signal at all: not this function's business
            // (the guard lets such requests through without asking it).
            (
                "curl",
                "GET",
                "/admin/status",
                vec![("host", HOST.into()), ("user-agent", "curl/8".into())],
                Deny,
            ),
        ];
        let mut failures = Vec::new();
        for (name, method, path, hdrs, want) in &cases {
            let pairs: Vec<(&str, &str)> = hdrs.iter().map(|(n, v)| (*n, v.as_str())).collect();
            let got = check(method, path, &pairs);
            let ok = matches!((want, got), (Allow, true) | (Deny, false));
            if !ok {
                failures.push(format!("{name}: {method} {path} -> {got}"));
            }
        }
        assert!(failures.is_empty(), "{failures:#?}");
    }

    #[test]
    fn origin_is_compared_with_the_requests_own_host() {
        let post = |host: &str, origin: &str| {
            let mut h = api("same-origin");
            h.retain(|(n, _)| *n != "host");
            if !host.is_empty() {
                h.push(("host", host.to_string()));
            }
            h.push(("origin", origin.to_string()));
            let pairs: Vec<(&str, &str)> = h.iter().map(|(n, v)| (*n, v.as_str())).collect();
            check("POST", "/admin/reload", &pairs)
        };
        assert!(post("shield.corp.example", "https://shield.corp.example"));
        assert!(post(
            "shield.corp.example:443",
            "https://shield.corp.example"
        ));
        assert!(post("Shield.Corp.Example", "https://shield.corp.example"));
        assert!(post("localhost:9000", "http://localhost:9000"));
        assert!(post("[::1]:9000", "http://[::1]:9000"));
        assert!(post("127.0.0.1:9000", "http://127.0.0.1:9000"));
        assert!(!post("127.0.0.1:9000", "http://localhost:9000"));
        assert!(!post(
            "shield.corp.example",
            "https://shield.corp.example.evil"
        ));
        assert!(!post(
            "shield.corp.example:9000",
            "https://shield.corp.example"
        ));
        assert!(!post("", "https://shield.corp.example"), "no Host at all");
        // Two Host headers: refused.
        let mut h = api("same-origin");
        h.push(("host", "other:9000".into()));
        h.push(("origin", format!("https://{HOST}")));
        let pairs: Vec<(&str, &str)> = h.iter().map(|(n, v)| (*n, v.as_str())).collect();
        assert!(!check("POST", "/admin/reload", &pairs));
    }

    #[test]
    fn http2_authority_is_the_requests_host() {
        let uri: Uri = "https://shield.corp.example:9000/admin/reload"
            .parse()
            .unwrap();
        let mut h = HeaderMap::new();
        for (n, v) in [
            ("sec-fetch-site", "same-origin"),
            ("sec-fetch-mode", "same-origin"),
            ("sec-fetch-dest", "empty"),
            ("x-shield-console", "1"),
            ("origin", "https://shield.corp.example:9000"),
        ] {
            h.insert(
                header::HeaderName::from_static(n),
                HeaderValue::from_static(v),
            );
        }
        assert!(browser_request_allowed(&Method::POST, &uri, &h));
        h.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://evil.example:9000"),
        );
        assert!(!browser_request_allowed(&Method::POST, &uri, &h));
        // :authority and Host disagree.
        h.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://shield.corp.example:9000"),
        );
        h.insert(header::HOST, HeaderValue::from_static("other.example:9000"));
        assert!(!browser_request_allowed(&Method::POST, &uri, &h));
    }

    #[test]
    fn listener_without_tls_on_the_network_is_refused() {
        let a = |s: &str| s.parse::<SocketAddr>().unwrap();
        assert!(serve_check(a("127.0.0.1:9000"), false).is_ok());
        assert!(serve_check(a("[::1]:9000"), false).is_ok());
        assert!(serve_check(a("[::ffff:127.0.0.1]:9000"), false).is_ok());
        assert!(serve_check(a("10.0.9.5:9000"), true).is_ok());
        let e = serve_check(a("10.0.9.5:9000"), false).unwrap_err();
        assert!(
            e.contains("admin.tls") && e.contains("10.0.9.5:9000"),
            "{e}"
        );
        assert!(serve_check(a("0.0.0.0:9000"), false).is_err());
    }

    #[test]
    fn settings() {
        let s = ConsoleSettings::from_config(
            &AdminConsoleConfig {
                enabled: true,
                language: None,
                ..Default::default()
            },
            MessageLanguage::Ko,
            Some(" ".into()),
        );
        let v: serde_json::Value = serde_json::from_str(&s.config_json()).unwrap();
        assert_eq!(v["language"], "ko");
        assert_eq!(v["node"], serde_json::Value::Null);
        assert_eq!(v["version"], env!("CARGO_PKG_VERSION"));
        let s = ConsoleSettings::from_config(
            &AdminConsoleConfig {
                enabled: true,
                language: Some(MessageLanguage::En),
                ..Default::default()
            },
            MessageLanguage::Ko,
            Some("shield-a".into()),
        );
        let v: serde_json::Value = serde_json::from_str(&s.config_json()).unwrap();
        assert_eq!(v["language"], "en");
        assert_eq!(v["node"], "shield-a");
        let v: serde_json::Value =
            serde_json::from_str(&s.with_version("0.2.0+site.1").config_json()).unwrap();
        assert_eq!(v["version"], "0.2.0+site.1");
    }
}
