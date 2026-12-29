//! API key authentication: SHA-256 hashes, constant-time comparison.
//!
//! # Per-key networks (`auth.keys[].allowed_ips`)
//!
//! A key with `allowed_ips` may only be used from a client address inside
//! one of its networks: the address Shield resolved for the request (the
//! TCP peer, or the forwarded address when the peer is one of
//! `auto_block.trusted_proxies`; `Source::client_ip`), canonical (an
//! IPv4-mapped IPv6 address is its IPv4 address) and matched with
//! [`crate::client_ip::net_contains`]. The proxy's own address does not
//! have to be listed. A request whose address is unknown (no connection
//! information: the unspecified address) never matches: fail closed.
//!
//! The check runs at authentication, after the secret, `enabled` and
//! `expires_at`: only a key that is otherwise valid gets
//! [`AuthOutcome::KeyIpNotAllowed`], so a wrong key and a forbidden network
//! never differ in what is computed before the answer. The handler answers
//! it exactly like [`AuthOutcome::Failed`] and records the real reason. A
//! JWT user served under `auth.jwt.key` meets the networks of that key
//! ([`Authenticator::policy_key`]). Keys without networks cost one empty
//! slice check.
//!
//! The networks live in the [`KeyEntry`] of the configuration snapshot, so
//! a reload applies them to the next request (keep-alive connections
//! included: the snapshot is loaded per request).

use std::net::IpAddr;

use axum::http::HeaderMap;
use hmac::{Hmac, KeyInit, Mac};
use ipnet::IpNet;
use sha2::{Digest, Sha256};
use shield_config::AuthConfig;
use shield_core::datetime::UtcDateTime;
use subtle::{ConditionallySelectable, ConstantTimeEq};

#[derive(Debug, Clone)]
pub struct KeyEntry {
    pub id: String,
    hash: [u8; 32],
    pub models: Vec<String>,
    pub enabled: bool,
    pub expires_at: Option<UtcDateTime>,
    /// Allowed tool names (`None` = any).
    pub allow_tools: Option<Vec<String>>,
    pub max_tokens_cap: Option<u64>,
    pub max_n: Option<u64>,
    /// Daily token quota override.
    pub daily_tokens: Option<u64>,
    /// Monthly (UTC calendar month) token quota override.
    pub monthly_tokens: Option<u64>,
    /// Parameters denied for this key on top of `inbound.params.deny`.
    pub deny: Vec<String>,
    /// Per-key cap on estimated input tokens (lowers the global one).
    pub max_input_tokens: Option<u64>,
    /// Per-key client system role policy (overrides the global one).
    pub client_system_role: Option<shield_config::SystemRolePolicy>,
    /// Networks the key may be used from (`auth.keys[].allowed_ips`;
    /// empty = any). See the module docs.
    pub allowed_ips: Vec<IpNet>,
}

impl KeyEntry {
    pub fn allows_tool(&self, name: &str) -> bool {
        self.allow_tools
            .as_ref()
            .is_none_or(|list| list.iter().any(|t| t == name))
    }

    pub fn allows_model(&self, model: &str) -> bool {
        self.models.iter().any(|m| m == "*" || m == model)
    }

    pub fn allows_all_models(&self) -> bool {
        self.models.iter().any(|m| m == "*")
    }

    /// Whether a client at `client` may use this key (`None`: the address
    /// is unknown). A key without `allowed_ips` may be used from anywhere;
    /// one with networks needs a known address inside one of them,
    /// compared in canonical form ([`crate::client_ip::net_contains`]). The
    /// unspecified address (`0.0.0.0`, `::`) is never inside: it is what a
    /// request without connection information resolves to.
    #[inline]
    pub fn allows_client(&self, client: Option<IpAddr>) -> bool {
        self.allowed_ips.is_empty() || client.is_some_and(|ip| self.network_allows(ip))
    }

    #[cold]
    fn network_allows(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        !ip.is_unspecified() && crate::client_ip::in_nets(&ip, &self.allowed_ips)
    }
}

#[derive(Debug, Clone)]
pub struct Authenticator {
    required: bool,
    keys: Vec<KeyEntry>,
    user_secret: Option<Vec<u8>>,
    legacy_user_signature: bool,
}

/// Largest accepted |now - t| of a user signature, seconds.
pub const USER_SIGNATURE_MAX_SKEW_S: u64 = 300;

/// The signed string of a user signature: `"<t>.<key_id or ->.<user>"`.
pub fn user_signature_payload(t: i64, key_id: Option<&str>, user: &str) -> String {
    format!("{t}.{}.{user}", key_id.unwrap_or("-"))
}

/// Builds a `<signed_user_header>-Signature` value (for app servers and
/// tests): `t=<t>,v1=<hex HMAC-SHA256(secret, payload)>`.
pub fn sign_user(secret: &[u8], t: i64, key_id: Option<&str>, user: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(user_signature_payload(t, key_id, user).as_bytes());
    format!("t={t},v1={}", hex::encode(mac.finalize().into_bytes()))
}

/// A principal id (user or key id) is unambiguous inside principal strings
/// (`user:<key>:<user>`, `key:<k>|user:<u>`, block targets): non-empty, at
/// most 128 chars, no `:`, `|`, whitespace at the ends or control chars.
pub fn valid_principal_id(s: &str) -> bool {
    !s.is_empty()
        && s.chars().count() <= 128
        && s.trim() == s
        && !s.chars().any(|c| c == ':' || c == '|' || c.is_control())
}

/// Longest principal id, in characters.
const MAX_PRINCIPAL_CHARS: usize = 128;
/// Hex digits of the digest that stands in for the cut tail of a long id.
const PRINCIPAL_DIGEST_HEX: usize = 16;

/// Escapes an identity that came from a verified source we do not control
/// (JWT claim, certificate SAN) so it is a valid principal id: `%`, `:`,
/// `|` and control chars are percent-encoded. An escaped id longer than
/// 128 chars keeps its first 110 chars followed by `%~` and 16 hex digits
/// of the SHA-256 of the whole escaped id, so identities that share a long
/// prefix stay distinct principals (blocks, rate limits, quotas, stored
/// responses). `%~` never occurs in an id that was not cut (every `%` of
/// the escaped form starts a `%XX` triple), so no short identity can spell
/// a long one's principal.
pub fn escape_principal_id(s: &str) -> String {
    let mut out = String::new();
    for c in s.trim().chars() {
        if c == '%' || c == ':' || c == '|' || c.is_control() {
            let mut buf = [0u8; 4];
            for b in c.encode_utf8(&mut buf).bytes() {
                out.push_str(&format!("%{b:02X}"));
            }
        } else {
            out.push(c);
        }
    }
    if out.chars().count() <= MAX_PRINCIPAL_CHARS {
        return out;
    }
    let digest = hex::encode(Sha256::digest(out.as_bytes()));
    let keep = MAX_PRINCIPAL_CHARS - 2 - PRINCIPAL_DIGEST_HEX;
    let mut cut: String = out.chars().take(keep).collect();
    cut.push_str("%~");
    cut.push_str(&digest[..PRINCIPAL_DIGEST_HEX]);
    cut
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthOutcome {
    Ok(usize),
    /// Auth not required and no key presented.
    Anonymous,
    Failed,
    /// The key (index) is valid (right secret, enabled, not expired) but
    /// the client address is outside its `allowed_ips`, or unknown. Must be
    /// answered exactly like [`AuthOutcome::Failed`] (a thief must not
    /// learn that the key is valid) and counted like it; only what is
    /// recorded differs. See the module docs.
    KeyIpNotAllowed(usize),
}

impl Authenticator {
    pub fn from_config(cfg: &AuthConfig) -> Self {
        let keys = cfg
            .keys
            .iter()
            .filter_map(|k| {
                let hex_hash = k.sha256.as_ref()?;
                let bytes = hex::decode(hex_hash).ok()?;
                let hash: [u8; 32] = bytes.try_into().ok()?;
                Some(KeyEntry {
                    id: k.id.clone(),
                    hash,
                    models: k.models.clone(),
                    enabled: k.enabled,
                    expires_at: k.expires_at,
                    allow_tools: k.allow_tools.clone(),
                    max_tokens_cap: k.max_tokens_cap,
                    max_n: k.max_n,
                    daily_tokens: k.daily_tokens,
                    monthly_tokens: k.monthly_tokens,
                    deny: k.deny.clone(),
                    max_input_tokens: k.max_input_tokens,
                    client_system_role: k.client_system_role,
                    allowed_ips: k.allowed_ips.clone(),
                })
            })
            .collect();
        Self {
            required: cfg.required,
            keys,
            user_secret: cfg
                .signed_user_secret
                .as_ref()
                .map(|s| s.as_bytes().to_vec()),
            legacy_user_signature: cfg.legacy_user_signature,
        }
    }

    pub fn key(&self, idx: usize) -> &KeyEntry {
        &self.keys[idx]
    }

    /// Index of an enabled, unexpired key by id that may be used without a
    /// known client address: a key with `allowed_ips` is `None` here (fail
    /// closed). The request path uses [`Authenticator::policy_key`].
    pub fn usable_key(&self, id: &str) -> Option<usize> {
        match self.policy_key(id, None) {
            AuthOutcome::Ok(idx) => Some(idx),
            _ => None,
        }
    }

    /// The key whose policy serves a JWT user (`auth.jwt.key`), for a
    /// client at `client` (`None`: unknown): [`AuthOutcome::Ok`] when the
    /// key exists, is enabled, unexpired and its `allowed_ips` admit the
    /// client; [`AuthOutcome::KeyIpNotAllowed`] when only the networks
    /// refuse; [`AuthOutcome::Failed`] otherwise.
    pub fn policy_key(&self, id: &str, client: Option<IpAddr>) -> AuthOutcome {
        let Some(idx) = self.keys.iter().position(|k| k.id == id) else {
            return AuthOutcome::Failed;
        };
        self.usable(idx, client)
    }

    /// The outcome for a key whose secret matched.
    #[inline]
    fn usable(&self, idx: usize, client: Option<IpAddr>) -> AuthOutcome {
        let k = &self.keys[idx];
        let expired = k.expires_at.is_some_and(|t| t <= UtcDateTime::now());
        if !k.enabled || expired {
            AuthOutcome::Failed
        } else if k.allows_client(client) {
            AuthOutcome::Ok(idx)
        } else {
            AuthOutcome::KeyIpNotAllowed(idx)
        }
    }

    /// The bearer token of the request, if any.
    pub fn bearer(headers: &HeaderMap) -> Option<&str> {
        headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| {
                let (scheme, rest) = v.split_once(' ')?;
                scheme.eq_ignore_ascii_case("bearer").then(|| rest.trim())
            })
            .filter(|t| !t.is_empty())
    }

    /// [`Authenticator::authenticate_from`] without a known client
    /// address: a key with `allowed_ips` is never accepted here (fail
    /// closed, [`AuthOutcome::KeyIpNotAllowed`]).
    pub fn authenticate(&self, headers: &HeaderMap) -> AuthOutcome {
        self.authenticate_from(headers, None)
    }

    /// Extracts `Authorization: Bearer <key>` and verifies it for a client
    /// at `client` (the resolved client address, `None` when unknown). A
    /// present but invalid (or non-Bearer) `Authorization` header always
    /// fails, whatever `auth.required` says: only a request without
    /// credentials can be anonymous, so a bad key never falls back to
    /// keyless access that skips per-key RBAC (ING-4). A valid key used
    /// from outside its `allowed_ips` is [`AuthOutcome::KeyIpNotAllowed`]
    /// (see the module docs).
    pub fn authenticate_from(&self, headers: &HeaderMap, client: Option<IpAddr>) -> AuthOutcome {
        let Some(token) = Self::bearer(headers) else {
            return if self.required || headers.contains_key(axum::http::header::AUTHORIZATION) {
                AuthOutcome::Failed
            } else {
                AuthOutcome::Anonymous
            };
        };
        match self.lookup(token) {
            Some(idx) => self.usable(idx, client),
            None => AuthOutcome::Failed,
        }
    }

    /// Constant-time lookup over all keys (no early exit).
    fn lookup(&self, token: &str) -> Option<usize> {
        let digest: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        let mut found = u64::MAX;
        for (i, k) in self.keys.iter().enumerate() {
            let eq = k.hash.ct_eq(&digest);
            found.conditional_assign(&(i as u64), eq);
        }
        (found != u64::MAX).then_some(found as usize)
    }

    /// Verifies the end-user signature header
    /// `t=<unix>,v1=<hex HMAC-SHA256(secret, "<t>.<key_id or ->.<user>")>`
    /// at `now` (unix seconds). The timestamp must be within
    /// [`USER_SIGNATURE_MAX_SKEW_S`] of `now`. With `legacy_user_signature`
    /// a bare `hex(HMAC-SHA256(secret, user))` is also accepted. Returns
    /// `None` if no secret is configured.
    pub fn verify_user_signature(
        &self,
        user: &str,
        key_id: Option<&str>,
        header: &str,
        now: i64,
    ) -> Option<bool> {
        let secret = self.user_secret.as_ref()?;
        let header = header.trim();
        let mut t = None;
        let mut sigs = Vec::new();
        let mut structured = false;
        for part in header.split(',') {
            let Some((k, v)) = part.trim().split_once('=') else {
                continue;
            };
            structured = true;
            match k.trim() {
                "t" => t = v.trim().parse::<i64>().ok(),
                "v1" => sigs.push(v.trim()),
                _ => {}
            }
        }
        if !structured {
            if !self.legacy_user_signature {
                return Some(false);
            }
            let Ok(sig) = hex::decode(header) else {
                return Some(false);
            };
            let mut mac = Hmac::<Sha256>::new_from_slice(secret).ok()?;
            mac.update(user.as_bytes());
            return Some(mac.verify_slice(&sig).is_ok());
        }
        let Some(t) = t else { return Some(false) };
        if now.abs_diff(t) > USER_SIGNATURE_MAX_SKEW_S {
            return Some(false);
        }
        let mut ok = false;
        for sig in sigs {
            let Ok(sig) = hex::decode(sig) else { continue };
            let mut mac = Hmac::<Sha256>::new_from_slice(secret).ok()?;
            mac.update(user_signature_payload(t, key_id, user).as_bytes());
            ok |= mac.verify_slice(&sig).is_ok();
        }
        Some(ok)
    }

    pub fn has_user_secret(&self) -> bool {
        self.user_secret.is_some()
    }
}

/// Hex SHA-256 of an API key, as stored in config.
pub fn hash_key(key: &str) -> String {
    hex::encode(Sha256::digest(key.as_bytes()))
}

/// Credentials and proxies of Shield's outbound HTTP clients.
///
/// Server-side clients (upstream, guard model, webhooks, cluster peers)
/// never read `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY`; signing-key
/// fetches use `auth.key_fetch_proxy` only. The CLI's model downloads read
/// them like curl does and say which proxy they use ([`env_proxy_for`]).
/// Errors of these clients are logged with the user info of every URL
/// removed by structure ([`redacted_error_chain`]), never by matching a
/// known value only.
pub mod outbound {
    use std::net::IpAddr;

    use ipnet::IpNet;

    /// The proxy an environment-reading client (curl, an HTTP library's
    /// default) uses for a URL.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct EnvProxy {
        /// The variable it comes from (`HTTPS_PROXY`, `https_proxy`,
        /// `ALL_PROXY`, ...).
        pub var: &'static str,
        /// The proxy URL without its user info (safe to print).
        pub url: String,
    }

    /// The proxy the environment names for `url` ([`env_proxy_with`] on
    /// the process environment).
    pub fn env_proxy_for(url: &str) -> Option<EnvProxy> {
        env_proxy_with(url, |k| std::env::var(k).ok())
    }

    /// The proxy `env` names for `url`, by the rules of reqwest and curl:
    /// `HTTP_PROXY` / `http_proxy` for `http://`, `HTTPS_PROXY` /
    /// `https_proxy` for `https://` (the first one set; an empty value
    /// falls back), then `ALL_PROXY` / `all_proxy`; none when the host is
    /// in `NO_PROXY` / `no_proxy` (`*`, a domain and its subdomains, an
    /// address or a network) or under CGI (`REQUEST_METHOD` set).
    pub fn env_proxy_with(url: &str, env: impl Fn(&str) -> Option<String>) -> Option<EnvProxy> {
        if env("REQUEST_METHOD").is_some() {
            return None;
        }
        let (scheme, rest) = url.split_once("://")?;
        let first = |names: [&'static str; 2]| {
            names
                .into_iter()
                .find_map(|n| env(n).map(|v| (n, v)))
                .filter(|(_, v)| !v.trim().is_empty())
        };
        let named = match scheme.to_ascii_lowercase().as_str() {
            "http" => first(["HTTP_PROXY", "http_proxy"]),
            "https" => first(["HTTPS_PROXY", "https_proxy"]),
            _ => return None,
        };
        let (var, value) = named.or_else(|| first(["ALL_PROXY", "all_proxy"]))?;
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        let host_port = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
        let host = match host_port.strip_prefix('[') {
            Some(v6) => v6.split(']').next().unwrap_or(""),
            None => host_port.split(':').next().unwrap_or(""),
        };
        let no = env("NO_PROXY")
            .or_else(|| env("no_proxy"))
            .unwrap_or_default();
        if no_proxy_matches(&no, host) {
            return None;
        }
        Some(EnvProxy {
            var,
            url: redact_proxy_value(value.trim()),
        })
    }

    /// `host` is in the `NO_PROXY` list `list` (comma-separated: `*`,
    /// addresses, networks, domains with or without a leading dot, each
    /// matching its subdomains).
    fn no_proxy_matches(list: &str, host: &str) -> bool {
        let ip = host.parse::<IpAddr>().ok();
        list.split(',').map(str::trim).any(|entry| {
            if entry.is_empty() {
                return false;
            }
            if entry == "*" {
                return true;
            }
            let bare = entry.trim_start_matches('[').trim_end_matches(']');
            if let Some(ip) = ip {
                return bare.parse::<IpAddr>().is_ok_and(|e| e == ip)
                    || bare.parse::<IpNet>().is_ok_and(|n| n.contains(&ip));
            }
            let domain = entry.strip_prefix('.').unwrap_or(entry);
            !domain.is_empty()
                && (host.eq_ignore_ascii_case(domain)
                    || host.len() > domain.len()
                        && host.as_bytes()[host.len() - domain.len() - 1] == b'.'
                        && host[host.len() - domain.len()..].eq_ignore_ascii_case(domain))
        })
    }

    /// The startup warning (and `shield doctor` note) for a guard model the environment would send
    /// through a proxy: the guard client (like the upstream client) never
    /// reads `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` (it did before), so a
    /// guard host reachable only through that proxy fails its calls
    /// (`guard.failure_policy` applies). `env_proxy` resolves the environment.
    pub fn guard_env_proxy_note(
        config: &shield_config::Config,
        env_proxy: impl Fn(&str) -> Option<EnvProxy>,
    ) -> Option<String> {
        let g = &config.guard;
        if !g.enabled || g.proxy.is_some() {
            return None;
        }
        let p = env_proxy(&g.endpoint)?;
        Some(format!(
            "guard.endpoint is contacted directly: Shield does not send guard calls through the \
             proxy in {} ({}), which earlier versions used for it. The guard model receives every \
             prompt, so it is never reached through an environment proxy; if the guard host is \
             reachable only through that proxy, its calls fail (guard.failure_policy applies): \
             set guard.proxy to that proxy, run the guard model where Shield reaches it \
             directly, or add the guard host to NO_PROXY to silence this note when it is \
             reachable",
            p.var, p.url
        ))
    }

    /// A proxy URL (with or without a scheme) without its user info: the
    /// text up to the last `@` becomes `<redacted>`.
    pub fn redact_proxy_value(value: &str) -> String {
        let (scheme, rest) = match value.find("://") {
            Some(i) => value.split_at(i + 3),
            None => ("", value),
        };
        match rest.rfind('@') {
            Some(at) => format!("{scheme}<redacted>{}", &rest[at..]),
            None => value.to_string(),
        }
    }

    /// `text` with the user info of every URL in it removed: from each
    /// `scheme://` to the next whitespace, everything up to the last `@`
    /// becomes `<redacted>` (whatever the credentials contain: encoded or
    /// raw `@`, `:`, `/`, `#`, `%`, quotes), and the value of any
    /// `Proxy-Authorization` header is replaced. Over-redacts a path
    /// holding `@`; never leaves user info in place.
    pub fn redact_url_userinfo(text: &str) -> String {
        let mut out = String::with_capacity(text.len());
        let mut rest = text;
        while let Some(i) = rest.find("://") {
            let (head, tail) = rest.split_at(i + 3);
            out.push_str(head);
            let end = tail.find(char::is_whitespace).unwrap_or(tail.len());
            let url = &tail[..end];
            match url.rfind('@') {
                Some(at) => {
                    out.push_str("<redacted>");
                    out.push_str(&url[at..]);
                }
                None => out.push_str(url),
            }
            rest = &tail[end..];
        }
        out.push_str(rest);
        redact_proxy_authorization(&out)
    }

    /// Replaces the value of every `Proxy-Authorization` header in `text`
    /// (any case, `name: value`, `"name": "value"`, `name=value`).
    fn redact_proxy_authorization(text: &str) -> String {
        const NAME: &str = "proxy-authorization";
        let lower = text.to_ascii_lowercase();
        let mut out = String::with_capacity(text.len());
        let mut pos = 0;
        while let Some(i) = lower[pos..].find(NAME) {
            let name_end = pos + i + NAME.len();
            out.push_str(&text[pos..name_end]);
            let sep = text[name_end..]
                .find(|c: char| !matches!(c, '"' | '\'' | ':' | '=' | ' ' | '\t'))
                .map_or(text.len(), |n| name_end + n);
            out.push_str(&text[name_end..sep]);
            let value_end = text[sep..]
                .find(['"', '\'', ',', '}', ';', '\n', '\r'])
                .map_or(text.len(), |n| sep + n);
            if value_end > sep {
                out.push_str("<redacted>");
            }
            pos = value_end;
        }
        out.push_str(&text[pos..]);
        out
    }

    /// An error and its sources (`a: b: c`, a source already in the text
    /// is not repeated), with [`redact_url_userinfo`] applied: the way
    /// Shield logs errors of its outbound clients.
    pub fn redacted_error_chain(e: &(dyn std::error::Error + 'static)) -> String {
        let mut text = e.to_string();
        let mut source = e.source();
        while let Some(s) = source {
            let part = s.to_string();
            if !text.contains(&part) {
                text.push_str(": ");
                text.push_str(&part);
            }
            source = s.source();
        }
        redact_url_userinfo(&text)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn env<'a>(vars: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
            move |k| {
                vars.iter()
                    .find(|(n, _)| *n == k)
                    .map(|(_, v)| v.to_string())
            }
        }

        #[test]
        fn env_proxy_follows_scheme_fallback_and_no_proxy() {
            let vars = [
                ("HTTPS_PROXY", "http://u:pw@proxy.example.com:3128"),
                ("http_proxy", "http://plain.example.com:8080"),
                (
                    "NO_PROXY",
                    "internal.example.net, .corp.example.com, 10.0.0.0/8, ::1",
                ),
            ];
            let p = env_proxy_with("https://huggingface.example.com/x", env(&vars)).unwrap();
            assert_eq!(p.var, "HTTPS_PROXY");
            assert_eq!(p.url, "http://<redacted>@proxy.example.com:3128");
            let p = env_proxy_with("http://guard.example.com:8000", env(&vars)).unwrap();
            assert_eq!(
                (p.var, p.url.as_str()),
                ("http_proxy", "http://plain.example.com:8080")
            );
            for direct in [
                "https://internal.example.net/x",
                "https://a.internal.example.net/x",
                "https://corp.example.com",
                "https://b.corp.example.com",
                "http://10.1.2.3:8000",
                "http://[::1]:8000",
            ] {
                assert_eq!(env_proxy_with(direct, env(&vars)), None, "{direct}");
            }
            // Not a subdomain: a longer name with the same ending.
            assert!(env_proxy_with("https://notinternal.example.net", env(&vars)).is_some());
            // ALL_PROXY when the scheme's variable is unset or empty.
            let vars = [
                ("HTTPS_PROXY", ""),
                ("ALL_PROXY", "socks5h://proxy.example.com:1080"),
            ];
            let p = env_proxy_with("https://example.com", env(&vars)).unwrap();
            assert_eq!(p.var, "ALL_PROXY");
            // `*`, CGI, nothing set.
            assert_eq!(
                env_proxy_with(
                    "https://example.com",
                    env(&[("HTTPS_PROXY", "http://p.example.com"), ("no_proxy", "*")])
                ),
                None
            );
            assert_eq!(
                env_proxy_with(
                    "https://example.com",
                    env(&[
                        ("HTTPS_PROXY", "http://p.example.com"),
                        ("REQUEST_METHOD", "GET")
                    ])
                ),
                None
            );
            assert_eq!(env_proxy_with("https://example.com", env(&[])), None);
        }

        /// The guard model is reached directly; the note names the
        /// variable that would have applied, never the proxy's user info.
        #[test]
        fn guard_env_proxy_note_names_the_variable_without_credentials() {
            let cfg = |enabled: bool| {
                shield_config::Config::from_yaml_str_with(
                    &format!(
                        "upstream: {{ url: 'http://127.0.0.1:1' }}\nauth: {{ required: false }}\n\
                         guard: {{ enabled: {enabled}, endpoint: 'http://guard.example.net:8000' }}\n"
                    ),
                    |_| None,
                )
                .unwrap()
            };
            let secret = ["s3", "cr%40t"].concat();
            let proxy = format!("http://u:{secret}@proxy.example.com:3128");
            let vars = [("http_proxy", proxy.as_str())];
            let note = guard_env_proxy_note(&cfg(true), |u| env_proxy_with(u, env(&vars))).unwrap();
            assert!(note.contains("http_proxy"), "{note}");
            assert!(note.contains("<redacted>@proxy.example.com:3128"), "{note}");
            assert!(!note.contains(&secret), "{note}");
            assert_eq!(
                guard_env_proxy_note(&cfg(false), |u| env_proxy_with(u, env(&vars))),
                None
            );
            let vars = [("http_proxy", proxy.as_str()), ("NO_PROXY", "example.net")];
            assert_eq!(
                guard_env_proxy_note(&cfg(true), |u| env_proxy_with(u, env(&vars))),
                None
            );
            // With guard.proxy set, the guard's proxy is the configured one.
            let vars = [("http_proxy", proxy.as_str())];
            let mut with_proxy = cfg(true);
            with_proxy.guard.proxy = Some("http://proxy.example.com:3128".into());
            assert_eq!(
                guard_env_proxy_note(&with_proxy, |u| env_proxy_with(u, env(&vars))),
                None
            );
            assert!(note.contains("guard.proxy"), "{note}");
        }

        /// Credentials with URL-encoded and special characters never
        /// survive, in a URL anywhere in the text or a header value.
        #[test]
        fn userinfo_is_removed_by_structure() {
            let pw_encoded = ["p%40ss", "%3Aw%2F0rd%23", "%25"].concat();
            let pw_raw = ["p@ss:", "w/0rd#!$&'()*+,;=%\"[]"].concat();
            let user = ["fetch", "%40corp"].concat();
            for userinfo in [
                format!("{user}:{pw_encoded}"),
                format!("{user}:{pw_raw}"),
                format!("only-{user}"),
                format!(":{pw_encoded}"),
            ] {
                let text = format!(
                    "error sending request for url (https://keys.example.com/certs): \
                     proxy http://{userinfo}@proxy.example.com:3128 refused; \
                     {{\"proxy-authorization\": \"Basic dXNlcjpwYXNz\"}}"
                );
                let r = redact_url_userinfo(&text);
                for secret in [
                    userinfo.as_str(),
                    &pw_encoded,
                    &pw_raw,
                    "fetch",
                    "dXNlcjpwYXNz",
                ] {
                    assert!(!r.contains(secret), "{secret:?} in {r}");
                }
                assert!(
                    r.contains("http://<redacted>@proxy.example.com:3128"),
                    "{r}"
                );
                assert!(r.contains("https://keys.example.com/certs"), "{r}");
                assert!(r.contains("\"proxy-authorization\": \"<redacted>\""), "{r}");
            }
            assert_eq!(
                redact_url_userinfo("Proxy-Authorization: Basic abc\nnext"),
                "Proxy-Authorization: <redacted>\nnext"
            );
            assert_eq!(redact_url_userinfo("no url here"), "no url here");
            assert_eq!(
                redact_proxy_value("u:p%40w@proxy.example.com:3128"),
                "<redacted>@proxy.example.com:3128"
            );
        }

        #[derive(Debug)]
        struct Chain(&'static str, Option<Box<Chain>>);
        impl std::fmt::Display for Chain {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.0)
            }
        }
        impl std::error::Error for Chain {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                self.1
                    .as_deref()
                    .map(|c| c as &(dyn std::error::Error + 'static))
            }
        }

        #[test]
        fn error_chain_is_joined_and_redacted() {
            let e = Chain(
                "error sending request",
                Some(Box::new(Chain(
                    "tunnel to http://u:s3cr%2Ft@proxy.example.com:3128 failed",
                    Some(Box::new(Chain("connection refused", None))),
                ))),
            );
            assert_eq!(
                redacted_error_chain(&e),
                "error sending request: tunnel to http://<redacted>@proxy.example.com:3128 \
                 failed: connection refused"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use shield_config::ApiKeyConfig;

    fn auth() -> Authenticator {
        Authenticator::from_config(&AuthConfig {
            required: true,
            keys: vec![
                ApiKeyConfig {
                    id: "a".into(),
                    sha256: Some(hash_key("ka")),
                    key: None,
                    models: vec!["*".into()],
                    enabled: true,
                    expires_at: None,
                    allow_tools: None,
                    max_tokens_cap: None,
                    max_n: None,
                    daily_tokens: None,
                    monthly_tokens: None,
                    deny: Vec::new(),
                    max_input_tokens: None,
                    client_system_role: None,
                    allowed_ips: Vec::new(),
                },
                ApiKeyConfig {
                    id: "b".into(),
                    sha256: Some(hash_key("kb")),
                    key: None,
                    models: vec!["m".into()],
                    enabled: false,
                    expires_at: None,
                    allow_tools: None,
                    max_tokens_cap: None,
                    max_n: None,
                    daily_tokens: None,
                    monthly_tokens: None,
                    deny: Vec::new(),
                    max_input_tokens: None,
                    client_system_role: None,
                    allowed_ips: Vec::new(),
                },
            ],
            signed_user_secret: Some("s".into()),
            legacy_user_signature: false,
            jwt: None,
            cloudflare_access: None,
            key_fetch_proxy: None,
            check_before_routing: false,
        })
    }

    fn hdr(v: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert("authorization", v.parse().unwrap());
        h
    }

    #[test]
    fn auth_cases() {
        let a = auth();
        assert_eq!(a.authenticate(&hdr("Bearer ka")), AuthOutcome::Ok(0));
        assert_eq!(a.authenticate(&hdr("bearer ka")), AuthOutcome::Ok(0));
        assert_eq!(a.authenticate(&hdr("Bearer kb")), AuthOutcome::Failed);
        assert_eq!(a.authenticate(&hdr("Bearer nope")), AuthOutcome::Failed);
        assert_eq!(a.authenticate(&hdr("Basic ka")), AuthOutcome::Failed);
        assert_eq!(a.authenticate(&HeaderMap::new()), AuthOutcome::Failed);
    }

    /// ING-4: with `required: false`, a bad or non-Bearer credential must
    /// not degrade to anonymous access.
    #[test]
    fn optional_auth_rejects_bad_credentials() {
        let mut cfg = AuthConfig {
            required: false,
            ..AuthConfig::default()
        };
        cfg.keys.push(ApiKeyConfig {
            id: "a".into(),
            sha256: Some(hash_key("ka")),
            key: None,
            models: vec!["m".into()],
            enabled: true,
            expires_at: None,
            allow_tools: None,
            max_tokens_cap: None,
            max_n: None,
            daily_tokens: None,
            monthly_tokens: None,
            deny: Vec::new(),
            max_input_tokens: None,
            client_system_role: None,
            allowed_ips: Vec::new(),
        });
        let a = Authenticator::from_config(&cfg);
        assert_eq!(a.authenticate(&HeaderMap::new()), AuthOutcome::Anonymous);
        assert_eq!(a.authenticate(&hdr("Bearer ka")), AuthOutcome::Ok(0));
        assert_eq!(a.authenticate(&hdr("Basic ka")), AuthOutcome::Failed);
        assert_eq!(a.authenticate(&hdr("Basic x")), AuthOutcome::Failed);
        assert_eq!(a.authenticate(&hdr("Bearer nope")), AuthOutcome::Failed);
        assert_eq!(a.authenticate(&hdr("Bearer")), AuthOutcome::Failed);
    }

    /// `a` (no networks), `n` (10.1.0.0/16, 192.0.2.7/32, 2001:db8:5::/48,
    /// 2001:db8::9/128), `off` (networks, disabled), `old` (networks,
    /// expired).
    fn net_auth() -> Authenticator {
        let key = |id: &str, nets: &[&str]| ApiKeyConfig {
            id: id.into(),
            sha256: Some(hash_key(&format!("k{id}"))),
            key: None,
            models: vec!["*".into()],
            enabled: true,
            expires_at: None,
            allow_tools: None,
            max_tokens_cap: None,
            max_n: None,
            daily_tokens: None,
            monthly_tokens: None,
            deny: Vec::new(),
            max_input_tokens: None,
            client_system_role: None,
            allowed_ips: nets.iter().map(|n| n.parse().unwrap()).collect(),
        };
        let nets = [
            "10.1.0.0/16",
            "192.0.2.7/32",
            "2001:db8:5::/48",
            "2001:db8::9/128",
        ];
        let mut off = key("off", &nets);
        off.enabled = false;
        let mut old = key("old", &nets);
        old.expires_at = Some(UtcDateTime::from_unix_timestamp(1_600_000_000).unwrap());
        Authenticator::from_config(&AuthConfig {
            required: true,
            keys: vec![key("a", &[]), key("n", &nets), off, old],
            signed_user_secret: None,
            legacy_user_signature: false,
            jwt: None,
            cloudflare_access: None,
            key_fetch_proxy: None,
            check_before_routing: false,
        })
    }

    fn ip(s: &str) -> Option<IpAddr> {
        Some(s.parse().unwrap())
    }

    #[test]
    fn key_networks_match_the_client_address() {
        let a = net_auth();
        let n = a.key(1);
        // IPv4 inside / outside, the /32 exactly.
        for inside in ["10.1.0.1", "10.1.255.254", "192.0.2.7"] {
            assert!(n.allows_client(ip(inside)), "{inside}");
        }
        for outside in ["10.2.0.1", "192.0.2.6", "192.0.2.8", "127.0.0.1"] {
            assert!(!n.allows_client(ip(outside)), "{outside}");
        }
        // IPv6 inside / outside, the /128 exactly.
        for inside in ["2001:db8:5::1", "2001:db8:5:ffff::2", "2001:db8::9"] {
            assert!(n.allows_client(ip(inside)), "{inside}");
        }
        for outside in ["2001:db8:6::1", "2001:db8::8", "2001:db8::a", "::1"] {
            assert!(!n.allows_client(ip(outside)), "{outside}");
        }
        // An IPv4 client of a dual-stack listener (`::ffff:a.b.c.d`) is its
        // IPv4 address; never an IPv6 net that does not map it.
        assert!(n.allows_client(ip("::ffff:10.1.2.3")));
        assert!(n.allows_client(ip("::ffff:192.0.2.7")));
        assert!(!n.allows_client(ip("::ffff:192.0.2.8")));
        // Unknown address (no connection info): fail closed, also for a
        // net that would contain the unspecified address.
        assert!(!n.allows_client(None));
        assert!(!n.allows_client(ip("0.0.0.0")));
        assert!(!n.allows_client(ip("::")));
        let mut any = n.clone();
        any.allowed_ips = vec!["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()];
        assert!(any.allows_client(ip("203.0.113.9")));
        assert!(!any.allows_client(ip("0.0.0.0")));
        assert!(!any.allows_client(ip("::ffff:0.0.0.0")));
        assert!(!any.allows_client(None));
        // Nets written in IPv4-mapped form match IPv4 clients.
        let mut mapped = n.clone();
        mapped.allowed_ips = vec!["::ffff:10.9.0.0/112".parse().unwrap()];
        assert!(mapped.allows_client(ip("10.9.1.1")));
        assert!(!mapped.allows_client(ip("10.8.1.1")));
        // Empty = any address, known or not.
        let open = a.key(0);
        for any in ["203.0.113.9", "2001:db8:6::1", "0.0.0.0"] {
            assert!(open.allows_client(ip(any)), "{any}");
        }
        assert!(open.allows_client(None));
    }

    #[test]
    fn key_networks_at_authentication() {
        let a = net_auth();
        let inside = ip("10.1.0.5");
        let outside = ip("203.0.113.9");
        // Valid key: the networks decide.
        assert_eq!(
            a.authenticate_from(&hdr("Bearer kn"), inside),
            AuthOutcome::Ok(1)
        );
        assert_eq!(
            a.authenticate_from(&hdr("Bearer kn"), ip("::ffff:10.1.0.5")),
            AuthOutcome::Ok(1)
        );
        assert_eq!(
            a.authenticate_from(&hdr("Bearer kn"), outside),
            AuthOutcome::KeyIpNotAllowed(1)
        );
        assert_eq!(
            a.authenticate_from(&hdr("Bearer kn"), None),
            AuthOutcome::KeyIpNotAllowed(1)
        );
        // Without an address: fail closed.
        assert_eq!(
            a.authenticate(&hdr("Bearer kn")),
            AuthOutcome::KeyIpNotAllowed(1)
        );
        // Only an otherwise valid key reaches the networks: a disabled or
        // expired key, a wrong key, no key fail as before, from anywhere.
        for (header, client) in [
            ("Bearer koff", inside),
            ("Bearer koff", outside),
            ("Bearer kold", inside),
            ("Bearer kold", outside),
            ("Bearer nope", inside),
            ("Bearer nope", outside),
            ("Basic kn", inside),
        ] {
            assert_eq!(
                a.authenticate_from(&hdr(header), client),
                AuthOutcome::Failed,
                "{header} {client:?}"
            );
        }
        assert_eq!(
            a.authenticate_from(&HeaderMap::new(), inside),
            AuthOutcome::Failed
        );
        // A key without networks: unchanged, address known or not.
        for client in [inside, outside, None] {
            assert_eq!(
                a.authenticate_from(&hdr("Bearer ka"), client),
                AuthOutcome::Ok(0)
            );
        }
        assert_eq!(a.authenticate(&hdr("Bearer ka")), AuthOutcome::Ok(0));
    }

    /// `auth.jwt.key`: the policy key's networks apply to its JWT users.
    #[test]
    fn jwt_policy_key_meets_its_networks() {
        let a = net_auth();
        assert_eq!(a.policy_key("n", ip("10.1.0.5")), AuthOutcome::Ok(1));
        assert_eq!(
            a.policy_key("n", ip("203.0.113.9")),
            AuthOutcome::KeyIpNotAllowed(1)
        );
        assert_eq!(a.policy_key("n", None), AuthOutcome::KeyIpNotAllowed(1));
        assert_eq!(a.policy_key("a", ip("203.0.113.9")), AuthOutcome::Ok(0));
        assert_eq!(a.policy_key("off", ip("10.1.0.5")), AuthOutcome::Failed);
        assert_eq!(a.policy_key("old", ip("10.1.0.5")), AuthOutcome::Failed);
        assert_eq!(a.policy_key("missing", ip("10.1.0.5")), AuthOutcome::Failed);
        // Without an address only keys without networks are usable.
        assert_eq!(a.usable_key("a"), Some(0));
        assert_eq!(a.usable_key("n"), None);
        assert_eq!(a.usable_key("off"), None);
    }

    #[test]
    fn user_signature() {
        let a = auth();
        let now = 1_700_000_000;
        let sig = sign_user(b"s", now, Some("a"), "kim");
        assert_eq!(
            a.verify_user_signature("kim", Some("a"), &sig, now),
            Some(true)
        );
        assert_eq!(
            a.verify_user_signature("kim", Some("a"), &sig, now + 300),
            Some(true)
        );
        // Bound to user, key and time.
        assert_eq!(
            a.verify_user_signature("lee", Some("a"), &sig, now),
            Some(false)
        );
        assert_eq!(
            a.verify_user_signature("kim", Some("b"), &sig, now),
            Some(false)
        );
        assert_eq!(a.verify_user_signature("kim", None, &sig, now), Some(false));
        assert_eq!(
            a.verify_user_signature("kim", Some("a"), &sig, now + 301),
            Some(false),
            "stale signature"
        );
        assert_eq!(
            a.verify_user_signature("kim", Some("a"), &sig.replace("t=", "t=1"), now),
            Some(false)
        );
        let anon = sign_user(b"s", now, None, "kim");
        assert_eq!(a.verify_user_signature("kim", None, &anon, now), Some(true));
        assert_eq!(
            a.verify_user_signature("kim", None, "garbage", now),
            Some(false)
        );
    }

    #[test]
    fn legacy_user_signature_only_when_enabled() {
        let mut mac = Hmac::<Sha256>::new_from_slice(b"s").unwrap();
        mac.update(b"kim");
        let legacy = hex::encode(mac.finalize().into_bytes());
        let a = auth();
        assert_eq!(
            a.verify_user_signature("kim", None, &legacy, 0),
            Some(false)
        );
        let mut cfg = AuthConfig {
            signed_user_secret: Some("s".into()),
            ..AuthConfig::default()
        };
        cfg.legacy_user_signature = true;
        let a = Authenticator::from_config(&cfg);
        assert_eq!(a.verify_user_signature("kim", None, &legacy, 0), Some(true));
        assert_eq!(
            a.verify_user_signature("lee", None, &legacy, 0),
            Some(false)
        );
        let none = Authenticator::from_config(&AuthConfig::default());
        assert_eq!(none.verify_user_signature("kim", None, &legacy, 0), None);
    }

    #[test]
    fn principal_ids() {
        assert!(valid_principal_id("kim"));
        assert!(valid_principal_id("user@corp.example"));
        for bad in ["", "a:b", "a|b", "a\nb", " a", &"x".repeat(129)] {
            assert!(!valid_principal_id(bad), "{bad:?}");
        }
        assert_eq!(escape_principal_id("spiffe://a|b%"), "spiffe%3A//a%7Cb%25");
        assert!(valid_principal_id(&escape_principal_id("a:b\u{7}|c")));
    }

    /// Two verified identities (JWT claims up to 256 bytes, certificate
    /// SANs) that only differ after 128 escaped characters must not become
    /// the same principal: they would share blocks, rate limits, quotas and
    /// stored responses (`tenant::principal`).
    #[test]
    fn long_identities_stay_distinct() {
        let prefix = format!("spiffe://cluster.local/ns/payments/sa/{}", "w".repeat(120));
        let a = escape_principal_id(&format!("{prefix}-alpha"));
        let b = escape_principal_id(&format!("{prefix}-beta"));
        assert_ne!(a, b, "identities collide after truncation");
        for id in [&a, &b] {
            assert!(valid_principal_id(id), "{id}");
            assert_eq!(id.chars().count(), 128);
        }
        // Deterministic, and identities that fit are unchanged.
        assert_eq!(a, escape_principal_id(&format!("{prefix}-alpha")));
        // An identity that spells a long one's principal does not get it.
        assert_ne!(escape_principal_id(&a), a);
        let short = "x".repeat(128);
        assert_eq!(escape_principal_id(&short), short);
        // A cut that lands on whitespace still yields a valid id.
        let spaced = format!("{} {}", "a".repeat(127), "b".repeat(50));
        assert!(valid_principal_id(&escape_principal_id(&spaced)));
        // Multi-byte characters count as characters.
        let wide = "가".repeat(200);
        let w = escape_principal_id(&wide);
        assert!(valid_principal_id(&w));
        assert_ne!(w, escape_principal_id(&format!("{}나", "가".repeat(199))));
    }
}
