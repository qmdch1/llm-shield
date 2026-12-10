//! Internal-address classification (D119). Mirrors the webhook SSRF guard in
//! `shield-notify`.

use std::net::{IpAddr, Ipv4Addr};

fn v4_internal(v: Ipv4Addr) -> bool {
    let o = v.octets();
    v.is_loopback()
        || v.is_private()
        || v.is_link_local() // 169.254.0.0/16, incl. metadata 169.254.169.254
        || v.is_unspecified()
        || v.is_broadcast()
        || v.is_multicast()
        || v.is_documentation()
        || o[0] == 0 // 0.0.0.0/8
        || (o[0] == 100 && (o[1] & 0xc0) == 64) // 100.64.0.0/10 CGNAT
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24
        || (o[0] == 198 && (o[1] & 0xfe) == 18) // 198.18.0.0/15
        || o[0] >= 240 // 240.0.0.0/4 reserved
}

/// Loopback, private, link-local (incl. cloud metadata), CGNAT, multicast,
/// unspecified, reserved, documentation and the IPv6 equivalents (ULA
/// `fc00::/7` incl. `fd00:ec2::254`, link-local, site-local). IPv4 embedded
/// in IPv6 (mapped, compatible, NAT64 `64:ff9b::/96`, IPv4-translated
/// `::ffff:0:0:0/96`, 6to4) is checked as IPv4; the local-use NAT64 prefix
/// `64:ff9b:1::/48` (RFC 8215) is always internal.
pub fn is_internal_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => v4_internal(v),
        IpAddr::V6(v) => {
            if let Some(v4) = v.to_ipv4_mapped() {
                return v4_internal(v4);
            }
            let seg = v.segments();
            let embedded = |hi: u16, lo: u16| Ipv4Addr::from(((hi as u32) << 16) | lo as u32);
            if seg[..6] == [0, 0, 0, 0, 0, 0] && !v.is_loopback() && !v.is_unspecified() {
                return v4_internal(embedded(seg[6], seg[7]));
            }
            if seg[0] == 0x64 && seg[1] == 0xff9b && seg[2..6] == [0, 0, 0, 0] {
                return v4_internal(embedded(seg[6], seg[7]));
            }
            if seg[0] == 0x64 && seg[1] == 0xff9b && seg[2] == 1 {
                // 64:ff9b:1::/48 local-use NAT64 (RFC 8215): translates into
                // a private network by definition, whatever IPv4 it embeds.
                return true;
            }
            if seg[..4] == [0, 0, 0, 0] && seg[4] == 0xffff && seg[5] == 0 {
                // IPv4-translated ::ffff:0:a.b.c.d (RFC 2765 / SIIT).
                return v4_internal(embedded(seg[6], seg[7]));
            }
            if seg[0] == 0x2002 {
                return v4_internal(embedded(seg[1], seg[2]));
            }
            v.is_loopback()
                || v.is_unspecified()
                || v.is_multicast()
                || (seg[0] & 0xfe00) == 0xfc00 // fc00::/7 unique local
                || (seg[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
                || (seg[0] & 0xffc0) == 0xfec0 // fec0::/10 site-local
                || (seg[0] == 0x2001 && seg[1] == 0x0db8) // documentation
                || (seg[0] == 0x2001 && seg[1] == 0) // Teredo
                || (seg[0] == 0x0100 && seg[1..4] == [0, 0, 0]) // discard
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classification() {
        for ip in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "::1",
            "::",
            "fd00:ec2::254",
            "fe80::1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "64:ff9b::a00:1",
            "2002:7f00:1::",
        ] {
            assert!(is_internal_ip(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["93.184.215.14", "1.1.1.1", "2606:4700::1111"] {
            assert!(!is_internal_ip(ip.parse().unwrap()), "{ip}");
        }
    }

    /// Security round W4: the forms the webhook guard learned in OPS-7
    /// (local-use NAT64, IPv4-translated) were missing here, so an
    /// allowlisted name resolving to them passed the private-address check.
    #[test]
    fn nat64_local_use_and_ipv4_translated_are_internal() {
        for ip in [
            "64:ff9b:1::a00:1",
            "64:ff9b:1::5db8:d70e",
            "64:ff9b:1:ffff::1",
            "::ffff:0:a00:1",
            "::ffff:0:7f00:1",
            "::ffff:0:a9fe:a9fe",
        ] {
            assert!(is_internal_ip(ip.parse().unwrap()), "{ip}");
        }
        // Public IPv4 behind the well-known NAT64 prefix stays public.
        assert!(!is_internal_ip("64:ff9b::5db8:d70e".parse().unwrap()));
        assert!(!is_internal_ip("::ffff:0:5db8:d70e".parse().unwrap()));
    }
}
