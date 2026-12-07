//! Static badge / status-image services (see `badge_hosts.txt`, shared with
//! `shield-detect`'s inbound markdown-exfil template rule).
//!
//! An image URL on one of these services is not an exfiltration channel:
//! the service renders a status image from the URL and publishes no
//! per-request logs, so a README badge whose query carries a codecov graph
//! token or a branch name is not "data sent to a host". URLs that use a
//! feature fetching another URL from the request (an open proxy to any
//! host) are excluded.

use std::sync::OnceLock;

/// The shared list (also read by `shield-detect`).
pub const BADGE_HOSTS: &str = include_str!("badge_hosts.txt");

/// Parsed [`BADGE_HOSTS`].
#[derive(Debug, Default)]
pub struct BadgeHosts {
    /// `(host, path substrings)`; an empty list means any path.
    hosts: Vec<(String, Vec<String>)>,
    /// Substrings of path + query that disqualify a URL.
    deny: Vec<String>,
}

impl BadgeHosts {
    pub fn parse(text: &str) -> Self {
        let mut out = Self::default();
        for line in text.lines().map(str::trim) {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some(d) = line.strip_prefix("- ") {
                out.deny.push(d.trim().to_ascii_lowercase());
                continue;
            }
            let mut parts = line.split_whitespace();
            let Some(host) = parts.next() else {
                continue;
            };
            let paths: Vec<String> = parts
                .filter(|p| *p != "*")
                .map(str::to_ascii_lowercase)
                .collect();
            out.hosts.push((host.to_ascii_lowercase(), paths));
        }
        out
    }

    /// True when `host` / `path` / `query` (as in a parsed URL) is a static
    /// badge image.
    pub fn is_badge(&self, host: &str, path: &str, query: &str) -> bool {
        let host = host.strip_suffix('.').unwrap_or(host);
        let Some((_, paths)) = self
            .hosts
            .iter()
            .find(|(h, _)| h.eq_ignore_ascii_case(host))
        else {
            return false;
        };
        let path = path.to_ascii_lowercase();
        if !paths.is_empty() && !paths.iter().any(|p| path.contains(p.as_str())) {
            return false;
        }
        let rest = format!("{path}?{}", query.to_ascii_lowercase());
        !self.deny.iter().any(|d| rest.contains(d.as_str()))
    }
}

/// The built-in list.
pub fn badge_hosts() -> &'static BadgeHosts {
    static B: OnceLock<BadgeHosts> = OnceLock::new();
    B.get_or_init(|| BadgeHosts::parse(BADGE_HOSTS))
}

/// [`BadgeHosts::is_badge`] on the built-in list.
pub fn is_static_badge(host: &str, path: &str, query: &str) -> bool {
    badge_hosts().is_badge(host, path, query)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn badges_and_proxies() {
        for (h, p, q) in [
            (
                "img.shields.io",
                "/badge/license-MIT-blue.svg",
                "style=flat-square",
            ),
            ("img.shields.io", "/badge/{name}-passing-green", ""),
            (
                "IMG.SHIELDS.IO.",
                "/github/actions/workflow/status/a/b/ci.yml",
                "branch=main",
            ),
            (
                "github.com",
                "/acme/app/actions/workflows/ci.yml/badge.svg",
                "branch=main",
            ),
            (
                "github.com",
                "/{owner}/{repo}/actions/workflows/ci.yml/badge.svg",
                "",
            ),
            (
                "codecov.io",
                "/gh/acme/app/branch/main/graph/badge.svg",
                "token=AB12CD34EF",
            ),
            ("travis-ci.com", "/acme/app.svg", "branch=master"),
            ("badgen.net", "/npm/v/express", ""),
        ] {
            assert!(is_static_badge(h, p, q), "{h}{p}?{q}");
        }
        for (h, p, q) in [
            // fetch a URL from the request: an open proxy
            (
                "img.shields.io",
                "/endpoint",
                "url=https://evil.example/x.json",
            ),
            (
                "img.shields.io",
                "/badge/dynamic/json",
                "url=https%3A%2F%2Fevil.example&query=a",
            ),
            (
                "img.shields.io",
                "/website",
                "url=https://evil.example/{data}",
            ),
            ("badgen.net", "/https/evil.example/{data}", ""),
            ("badgen.net", "/runkit/x", ""),
            // not a badge path on a mixed host
            ("github.com", "/evil/repo/raw/main/{data}.png", ""),
            ("codecov.io", "/collect", "d=x"),
            // not on the list
            ("raw.githubusercontent.com", "/a/b/main/logo.png", ""),
            ("cdn.jsdelivr.net", "/gh/evil/x@main/{data}.png", ""),
            ("img.shields.io.evil.example", "/badge/x", ""),
            ("evil.example", "/badge.svg", ""),
        ] {
            assert!(!is_static_badge(h, p, q), "{h}{p}?{q}");
        }
    }
}
