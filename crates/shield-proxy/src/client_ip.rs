//! Client IP resolution. `X-Forwarded-For` is honoured only when the TCP
//! peer is a trusted proxy.

use std::net::IpAddr;

use axum::http::HeaderMap;
use ipnet::IpNet;
use shield_core::Source;

pub fn is_trusted(ip: &IpAddr, trusted: &[IpNet]) -> bool {
    trusted.iter().any(|n| n.contains(ip))
}

/// Builds the [`Source`] for a request (no auth info yet).
pub fn resolve_source(peer_ip: IpAddr, headers: &HeaderMap, trusted: &[IpNet]) -> Source {
    let forwarded_chain: Vec<String> = headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .take(32)
        .collect();

    let mut client_ip = peer_ip;
    if is_trusted(&peer_ip, trusted) {
        // Walk right-to-left, skipping trusted hops; the first untrusted
        // (or unparsable -> stop) entry is the client.
        for entry in forwarded_chain.iter().rev() {
            match entry.parse::<IpAddr>() {
                Ok(ip) => {
                    client_ip = ip;
                    if !is_trusted(&ip, trusted) {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    }

    let user_agent = headers
        .get(axum::http::header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.chars().take(256).collect());

    Source {
        peer_ip,
        forwarded_chain,
        client_ip,
        user_id: None,
        key_id: None,
        user_agent,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(xff: &str) -> HeaderMap {
        let mut m = HeaderMap::new();
        m.insert("x-forwarded-for", xff.parse().unwrap());
        m
    }

    #[test]
    fn untrusted_peer_ignores_xff() {
        let s = resolve_source("1.2.3.4".parse().unwrap(), &h("9.9.9.9"), &[]);
        assert_eq!(s.client_ip.to_string(), "1.2.3.4");
        assert_eq!(s.forwarded_chain, vec!["9.9.9.9"]);
    }

    #[test]
    fn trusted_peer_uses_rightmost_untrusted() {
        let trusted: Vec<IpNet> = vec!["10.0.1.0/24".parse().unwrap()];
        let s = resolve_source(
            "10.0.1.5".parse().unwrap(),
            &h("6.6.6.6, 7.7.7.7, 10.0.1.9"),
            &trusted,
        );
        assert_eq!(s.client_ip.to_string(), "7.7.7.7");
    }
}
