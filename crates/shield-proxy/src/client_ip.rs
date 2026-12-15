//! Client IP resolution. `X-Forwarded-For` is honoured only when the TCP
//! peer is a trusted proxy.
//!
//! The chain is walked from the right (the entries appended by our own
//! proxies) to the left (entries the client wrote itself). The first
//! untrusted address is the client. The walk is bounded; if the bound is
//! reached before an untrusted address is found, the last trusted hop is
//! used. A client-written entry is never chosen just because the chain is
//! long.
//!
//! Entries may carry a port (`203.0.113.7:51234`, `[2001:db8::1]:443`, as
//! Azure Application Gateway and some other load balancers append) or be
//! a bracketed IPv6 address without one; the port is ignored. Anything
//! else unparsable stops the walk.
//!
//! Addresses are canonical everywhere: an IPv4-mapped IPv6 address
//! (`::ffff:a.b.c.d`, how a dual-stack `[::]` listener reports IPv4 peers)
//! is folded to IPv4 where it enters (the TCP peer, every parsed
//! `X-Forwarded-For` entry), and IP lists also match nets written in mapped
//! form (`::ffff:10.0.0.0/104` is `10.0.0.0/8`). Otherwise IPv4 lists would
//! silently never match on a dual-stack listener: `ip_deny` bypassed,
//! `ip_allow` rejecting every IPv4 client, trusted proxies ignored.

use std::net::IpAddr;

use axum::http::HeaderMap;
use ipnet::IpNet;
use shield_core::Source;

/// Most `X-Forwarded-For` bytes examined (all header values together).
pub const MAX_XFF_BYTES: usize = 8 * 1024;
/// Most hops walked from the right.
pub const MAX_XFF_HOPS: usize = 64;
/// Rightmost entries kept in `Source::forwarded_chain` (for events).
const KEPT_CHAIN: usize = 32;
/// Start of the entry Shield puts first in `Source::forwarded_chain` when
/// a trusted proxy did not name the client ([`resolve_source_checked`]).
/// It holds a comma, which no `X-Forwarded-For` entry can (entries are
/// split at commas), so a client cannot write it.
pub const UNRESOLVED_MARK: &str = Source::CLIENT_UNKNOWN_MARK;

/// The `forwarded_chain` entry that marks an unresolved client: the
/// address shown as `client_ip` is the trusted proxy's.
fn unresolved_entry(proxy: IpAddr) -> String {
    format!("{UNRESOLVED_MARK}client_ip {proxy} is the trusted proxy's")
}

/// `source` is a client a trusted proxy did not name (marked by
/// [`resolve_source_checked`]): its `client_ip` is the proxy's.
pub fn is_unresolved(source: &Source) -> bool {
    source.client_unknown()
}

/// An unresolved client ([`is_unresolved`]) without an API key or user of
/// its own: its only identity, the proxy's address, is shared by every
/// such client of that proxy. What Shield keeps per client (stored
/// responses, the prefix-cache salt, inspection results, first-seen tool
/// definitions) is not kept under that shared identity.
pub fn is_anonymous_unresolved(source: &Source) -> bool {
    is_unresolved(source) && source.key_id.is_none() && source.user_id.is_none()
}

/// Folds an IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) to IPv4.
#[inline]
pub fn canonical_ip(ip: IpAddr) -> IpAddr {
    ip.to_canonical()
}

/// `net` contains `ip`, with both taken in canonical form: an IPv4-mapped
/// address is IPv4, and an IPv6 net inside `::ffff:0:0/96` is the IPv4 net
/// it maps (`::ffff:10.0.0.0/104` = `10.0.0.0/8`). A wider IPv6 net
/// (`::/0`) matches IPv6 addresses only.
pub fn net_contains(net: &IpNet, ip: &IpAddr) -> bool {
    match (net, ip.to_canonical()) {
        (IpNet::V4(n), IpAddr::V4(a)) => n.contains(&a),
        (IpNet::V6(n), IpAddr::V6(a)) => n.contains(&a),
        // Only a net of prefix >= 96 can lie inside `::ffff:0:0/96`.
        (IpNet::V6(n), IpAddr::V4(a)) => n.prefix_len() >= 96 && n.contains(&a.to_ipv6_mapped()),
        (IpNet::V4(_), IpAddr::V6(_)) => false,
    }
}

/// `ip` is in one of `nets` (see [`net_contains`]).
pub fn in_nets(ip: &IpAddr, nets: &[IpNet]) -> bool {
    nets.iter().any(|n| net_contains(n, ip))
}

pub fn is_trusted(ip: &IpAddr, trusted: &[IpNet]) -> bool {
    in_nets(ip, trusted)
}

/// `X-Forwarded-For` entries right-to-left, bounded by [`MAX_XFF_BYTES`] and
/// [`MAX_XFF_HOPS`]. An entry that is not visible ASCII becomes an empty
/// (unparsable) entry, which stops the walk there. Values are split as
/// bytes: a proxy that appends to the client's own line (nginx
/// `$proxy_add_x_forwarded_for`) passes client bytes through, and one
/// non-ASCII byte to the left must not make the address the proxy appended
/// unreadable (the client would resolve to the trusted proxy: exempt from
/// blocks, inside `ip_allow`, on the proxy's rate-limit bucket).
fn entries_rev(headers: &HeaderMap) -> Vec<String> {
    let mut out = Vec::new();
    let mut bytes = 0usize;
    let values: Vec<_> = headers.get_all("x-forwarded-for").iter().collect();
    for v in values.into_iter().rev() {
        for e in v.as_bytes().rsplit(|&b| b == b',') {
            let e = e.trim_ascii();
            bytes += e.len() + 1;
            if bytes > MAX_XFF_BYTES || out.len() >= MAX_XFF_HOPS {
                return out;
            }
            // Visible ASCII (as `HeaderValue::to_str`); anything else is
            // unparsable and ends the walk at this entry.
            match std::str::from_utf8(e) {
                // An empty item is kept: it is not an address (the walk
                // stops there, see [`resolve_source_checked`]).
                Ok(s) if s.bytes().all(|b| b == b'\t' || (0x20..0x7f).contains(&b)) => {
                    out.push(s.to_string());
                }
                _ => {
                    out.push(String::new());
                    return out;
                }
            }
        }
    }
    out
}

/// One `X-Forwarded-For` entry: an IP address, optionally with a port
/// (`a.b.c.d:port`, `[v6]:port`) or bracketed (`[v6]`). The port must be
/// 1-5 digits; a bare IPv6 address is never split at a colon.
pub fn parse_entry(e: &str) -> Option<IpAddr> {
    if let Ok(ip) = e.parse::<IpAddr>() {
        return Some(ip);
    }
    let valid_port = |p: &str| (1..=5).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit());
    if let Some(rest) = e.strip_prefix('[') {
        let (addr, after) = rest.split_once(']')?;
        let ip = addr.parse::<std::net::Ipv6Addr>().ok()?;
        return match after {
            "" => Some(IpAddr::V6(ip)),
            _ => after
                .strip_prefix(':')
                .filter(|p| valid_port(p))
                .map(|_| IpAddr::V6(ip)),
        };
    }
    let (addr, port) = e.split_once(':')?;
    if !valid_port(port) {
        return None;
    }
    addr.parse::<std::net::Ipv4Addr>().ok().map(IpAddr::V4)
}

/// Builds the [`Source`] for a request (no auth info yet). The peer and
/// the chosen client address are canonical (IPv4-mapped folded to IPv4).
pub fn resolve_source(peer_ip: IpAddr, headers: &HeaderMap, trusted: &[IpNet]) -> Source {
    resolve_source_checked(peer_ip, headers, trusted).0
}

/// [`resolve_source`], and whether the client is *unresolved*: a trusted
/// proxy sent `X-Forwarded-For` and the walk met an entry that is not an
/// address (`unknown`, as Squid writes, an empty item, garbage) before an
/// untrusted address. The client address is then the last trusted hop
/// (usually the proxy itself) as before, so rate limits and records keep
/// a stable identity; but the client behind it is not known, so the
/// caller must not let it pass checks on the proxy's behalf (`ip_allow`,
/// a key's networks). An absent header leaves the request the proxy's
/// own (not unresolved).
///
/// An unresolved source says so where an operator looks: the first entry
/// of its `forwarded_chain` (which every event and the access record of
/// the request carry) is [`UNRESOLVED_MARK`] followed by the address
/// `client_ip` holds ([`is_unresolved`]).
pub fn resolve_source_checked(
    peer_ip: IpAddr,
    headers: &HeaderMap,
    trusted: &[IpNet],
) -> (Source, bool) {
    let peer_ip = peer_ip.to_canonical();
    let rev = entries_rev(headers);

    let mut client_ip = peer_ip;
    let mut unresolved = false;
    if is_trusted(&peer_ip, trusted) {
        // Right-to-left, skipping trusted hops; the first untrusted entry is
        // the client. An unparsable entry (or the end of the bounded walk)
        // leaves the last trusted hop as the client.
        for entry in &rev {
            match parse_entry(entry) {
                Some(ip) => {
                    let ip = ip.to_canonical();
                    client_ip = ip;
                    if !is_trusted(&ip, trusted) {
                        break;
                    }
                }
                None => {
                    unresolved = true;
                    break;
                }
            }
        }
    }

    let mut forwarded_chain: Vec<String> = rev
        .into_iter()
        .filter(|e| !e.is_empty())
        .take(KEPT_CHAIN)
        .map(|e| e.chars().take(64).collect())
        .collect();
    if unresolved {
        forwarded_chain.push(unresolved_entry(client_ip));
    }
    forwarded_chain.reverse();

    let user_agent = headers
        .get(axum::http::header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.chars().take(256).collect());

    (
        Source {
            peer_ip,
            forwarded_chain,
            client_ip,
            user_id: None,
            key_id: None,
            user_agent,
        },
        unresolved,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(xff: &str) -> HeaderMap {
        let mut m = HeaderMap::new();
        m.insert("x-forwarded-for", xff.parse().unwrap());
        m
    }

    /// An entry that is not an address, met before an untrusted one,
    /// leaves the client unresolved (the last trusted hop as its address);
    /// an absent header, an untrusted peer or a readable chain do not.
    #[test]
    fn unreadable_entries_leave_the_client_unresolved() {
        let trusted: Vec<IpNet> = vec!["10.0.1.0/24".parse().unwrap()];
        let peer: IpAddr = "10.0.1.5".parse().unwrap();
        for (xff, client) in [
            ("unknown", "10.0.1.5"),
            ("", "10.0.1.5"),
            ("203.0.113.7, unknown", "10.0.1.5"),
            ("203.0.113.7,", "10.0.1.5"),
            ("unknown, 10.0.1.9", "10.0.1.9"),
            ("1.2.3.4, , 10.0.1.9", "10.0.1.9"),
        ] {
            let (s, unresolved) = resolve_source_checked(peer, &h(xff), &trusted);
            assert!(unresolved, "{xff:?}");
            assert_eq!(s.client_ip.to_string(), client, "{xff:?}");
            assert!(is_unresolved(&s), "{xff:?}");
            assert_eq!(
                s.forwarded_chain[0],
                format!("client address unknown, client_ip {client} is the trusted proxy's")
            );
        }
        for xff in [
            "203.0.113.7",
            "unknown, 203.0.113.7",
            "x, 10.0.1.9, 203.0.113.7",
        ] {
            let (s, unresolved) = resolve_source_checked(peer, &h(xff), &trusted);
            assert!(!unresolved, "{xff:?}");
            assert_eq!(s.client_ip.to_string(), "203.0.113.7", "{xff:?}");
            assert!(!is_unresolved(&s), "{xff:?}");
        }
        let (s, unresolved) = resolve_source_checked(peer, &HeaderMap::new(), &trusted);
        assert!(!unresolved);
        assert_eq!(s.client_ip, peer);
        let (_, unresolved) =
            resolve_source_checked("192.0.2.1".parse().unwrap(), &h("unknown"), &trusted);
        assert!(!unresolved);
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

    /// ING-1: 32+ client-written entries must not push the entry our proxy
    /// appended out of the walk.
    #[test]
    fn long_spoofed_prefix_does_not_hide_real_client() {
        let trusted: Vec<IpNet> = vec!["10.0.1.0/24".parse().unwrap()];
        let fake: Vec<String> = (0..40).map(|i| format!("1.1.1.{i}")).collect();
        let xff = format!("{}, 203.0.113.7", fake.join(", "));
        let s = resolve_source("10.0.1.5".parse().unwrap(), &h(&xff), &trusted);
        assert_eq!(s.client_ip.to_string(), "203.0.113.7");
        assert_eq!(s.forwarded_chain.last().unwrap(), "203.0.113.7");
        assert!(s.forwarded_chain.len() <= KEPT_CHAIN);

        // Multiple header lines: the proxy's own line is the last one.
        let mut m = HeaderMap::new();
        m.append("x-forwarded-for", fake.join(", ").parse().unwrap());
        m.append("x-forwarded-for", "203.0.113.8".parse().unwrap());
        let s = resolve_source("10.0.1.5".parse().unwrap(), &m, &trusted);
        assert_eq!(s.client_ip.to_string(), "203.0.113.8");
    }

    /// Past the bound, the last trusted hop is used, never a client entry.
    #[test]
    fn chain_over_bound_falls_back_to_last_trusted_hop() {
        let trusted: Vec<IpNet> = vec!["10.0.0.0/8".parse().unwrap()];
        let hops: Vec<String> = (0..MAX_XFF_HOPS + 5)
            .map(|i| format!("10.0.{}.{}", i / 250, i % 250 + 1))
            .collect();
        let xff = format!("6.6.6.6, {}", hops.join(", "));
        let s = resolve_source("10.9.9.9".parse().unwrap(), &h(&xff), &trusted);
        assert_ne!(s.client_ip.to_string(), "6.6.6.6");
        assert!(is_trusted(&s.client_ip, &trusted));
    }

    #[test]
    fn mapped_addresses_and_nets_match_ipv4() {
        let v4: IpAddr = "10.0.1.5".parse().unwrap();
        let mapped: IpAddr = "::ffff:10.0.1.5".parse().unwrap();
        assert_eq!(canonical_ip(mapped), v4);
        let v4_net: IpNet = "10.0.0.0/8".parse().unwrap();
        let mapped_net: IpNet = "::ffff:10.0.0.0/104".parse().unwrap();
        for net in [&v4_net, &mapped_net] {
            assert!(net_contains(net, &v4), "{net} / {v4}");
            assert!(net_contains(net, &mapped), "{net} / {mapped}");
            assert!(!net_contains(net, &"11.0.0.1".parse().unwrap()));
            assert!(!net_contains(net, &"::ffff:11.0.0.1".parse().unwrap()));
        }
        // A wide IPv6 net is IPv6 only; IPv6 still matches IPv6.
        let all6: IpNet = "::/0".parse().unwrap();
        assert!(!net_contains(&all6, &v4));
        assert!(!net_contains(&all6, &mapped));
        assert!(net_contains(&all6, &"2001:db8::1".parse().unwrap()));
        assert!(!net_contains(&v4_net, &"2001:db8::1".parse().unwrap()));
        let host: IpNet = "::ffff:10.0.1.5/128".parse().unwrap();
        assert!(net_contains(&host, &v4));
    }

    /// Load balancers that append `ip:port` (Azure Application Gateway)
    /// or `[v6]:port`: the port is ignored instead of collapsing every
    /// client onto the balancer's address.
    #[test]
    fn entries_with_ports_are_parsed() {
        let trusted: Vec<IpNet> = vec!["10.0.1.0/24".parse().unwrap()];
        for (xff, want) in [
            ("203.0.113.7:51234", "203.0.113.7"),
            ("[2001:db8::7]:443", "2001:db8::7"),
            ("[2001:db8::8]", "2001:db8::8"),
            ("6.6.6.6, 203.0.113.9:1, 10.0.1.9:8080", "203.0.113.9"),
            ("[::ffff:7.7.7.7]:80", "7.7.7.7"),
        ] {
            let s = resolve_source("10.0.1.5".parse().unwrap(), &h(xff), &trusted);
            assert_eq!(s.client_ip.to_string(), want, "{xff}");
        }
        for bad in [
            "1.2.3.4:",
            "1.2.3.4:123456",
            "1.2.3.4:80x",
            "[2001:db8::1]:",
            "[2001:db8::1]x",
            "[1.2.3.4]:80",
            "host.example:80",
            "2001:db8::1:99999x",
        ] {
            assert!(parse_entry(bad).is_none(), "{bad}");
            // An unparsable entry stops the walk at the last trusted hop.
            let s = resolve_source("10.0.1.5".parse().unwrap(), &h(bad), &trusted);
            assert_eq!(s.client_ip.to_string(), "10.0.1.5", "{bad}");
        }
        // A bare IPv6 address is never split at its last colon.
        assert_eq!(
            parse_entry("2001:db8::1:80").unwrap().to_string(),
            "2001:db8::1:80"
        );
    }

    /// A proxy that appends to the client's own `X-Forwarded-For` line
    /// (nginx `$proxy_add_x_forwarded_for`) passes client bytes through:
    /// a non-ASCII byte the client wrote must not make the whole line, and
    /// with it the address the proxy appended, unparsable. Otherwise the
    /// client resolves to the trusted proxy (exempt from blocks, its
    /// `ip_allow` entry, its rate-limit bucket).
    #[test]
    fn non_ascii_client_entry_does_not_hide_appended_address() {
        let trusted: Vec<IpNet> = vec!["10.0.1.0/24".parse().unwrap()];
        for raw in [
            &b"\xff, 203.0.113.7"[..],
            b"1.1.1.1\xc3\xa9, 203.0.113.7",
            b"\x80\x80, 6.6.6.6 , 203.0.113.7",
            b"\xff,203.0.113.7:4431",
        ] {
            let mut m = HeaderMap::new();
            m.insert(
                "x-forwarded-for",
                axum::http::HeaderValue::from_bytes(raw).unwrap(),
            );
            let s = resolve_source("10.0.1.5".parse().unwrap(), &m, &trusted);
            assert_eq!(
                s.client_ip.to_string(),
                "203.0.113.7",
                "{}",
                String::from_utf8_lossy(raw)
            );
            assert!(s.forwarded_chain.last().unwrap().starts_with("203.0.113.7"));
        }
        // The non-ASCII entry still stops the walk where it is: a trusted
        // hop to its right is the client then, never an entry to its left.
        let mut m = HeaderMap::new();
        m.insert(
            "x-forwarded-for",
            axum::http::HeaderValue::from_bytes(b"6.6.6.6, \xff, 10.0.1.9").unwrap(),
        );
        let s = resolve_source("10.0.1.5".parse().unwrap(), &m, &trusted);
        assert_eq!(s.client_ip.to_string(), "10.0.1.9");
        // Separate header lines keep working as before.
        let mut m = HeaderMap::new();
        m.append(
            "x-forwarded-for",
            axum::http::HeaderValue::from_bytes(b"\xff").unwrap(),
        );
        m.append("x-forwarded-for", "203.0.113.8".parse().unwrap());
        let s = resolve_source("10.0.1.5".parse().unwrap(), &m, &trusted);
        assert_eq!(s.client_ip.to_string(), "203.0.113.8");
    }

    /// A dual-stack listener reports IPv4 peers as `::ffff:a.b.c.d`; the
    /// trusted-proxy check and the client address must not depend on it.
    #[test]
    fn mapped_peer_and_xff_entries_are_canonical() {
        let trusted: Vec<IpNet> = vec!["10.0.1.0/24".parse().unwrap()];
        let s = resolve_source(
            "::ffff:10.0.1.5".parse().unwrap(),
            &h("6.6.6.6, ::ffff:7.7.7.7"),
            &trusted,
        );
        assert_eq!(s.peer_ip.to_string(), "10.0.1.5");
        assert_eq!(s.client_ip.to_string(), "7.7.7.7");
        // A mapped trusted hop is skipped like its IPv4 form.
        let s = resolve_source(
            "10.0.1.5".parse().unwrap(),
            &h("6.6.6.6, ::ffff:10.0.1.9"),
            &trusted,
        );
        assert_eq!(s.client_ip.to_string(), "6.6.6.6");
        // Trusted proxies written in mapped form.
        let mapped_trusted: Vec<IpNet> = vec!["::ffff:10.0.1.0/120".parse().unwrap()];
        let s = resolve_source("10.0.1.5".parse().unwrap(), &h("7.7.7.7"), &mapped_trusted);
        assert_eq!(s.client_ip.to_string(), "7.7.7.7");
        // Untrusted mapped peer: XFF ignored, the peer is the client.
        let s = resolve_source("::ffff:1.2.3.4".parse().unwrap(), &h("9.9.9.9"), &trusted);
        assert_eq!(s.client_ip.to_string(), "1.2.3.4");
    }
}
