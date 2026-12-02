//! Minimal TLS ClientHello inspection (D79): is the first flight TLS, and
//! which SNI does it carry. Handles a ClientHello fragmented over several
//! records. Nothing is decrypted or modified; the bytes are replayed upstream.

/// Upper bound on the bytes buffered while waiting for a full ClientHello.
pub const MAX_HELLO_BYTES: usize = 64 * 1024;

const RECORD_HANDSHAKE: u8 = 0x16;
const HANDSHAKE_CLIENT_HELLO: u8 = 0x01;
const EXT_SERVER_NAME: u16 = 0x0000;

/// Outcome of [`inspect_client_hello`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientHello {
    /// Need more bytes.
    Incomplete,
    /// The stream does not start with a TLS handshake record.
    NotTls,
    /// Starts like TLS but the ClientHello is invalid or too large.
    Malformed,
    /// A complete ClientHello; `sni` is the raw `host_name`, if any.
    Tls { sni: Option<String> },
}

/// Inspects the first bytes a client sent into a CONNECT tunnel.
pub fn inspect_client_hello(buf: &[u8]) -> ClientHello {
    if buf.is_empty() {
        return ClientHello::Incomplete;
    }
    if buf[0] != RECORD_HANDSHAKE || (buf.len() >= 2 && buf[1] != 0x03) {
        return ClientHello::NotTls;
    }
    let mut handshake = Vec::new();
    let mut pos = 0usize;
    loop {
        let Some(header) = buf.get(pos..pos + 5) else {
            return ClientHello::Incomplete;
        };
        if header[0] != RECORD_HANDSHAKE || header[1] != 0x03 {
            return ClientHello::Malformed;
        }
        let len = u16::from_be_bytes([header[3], header[4]]) as usize;
        if len == 0 || len > 16384 + 256 {
            return ClientHello::Malformed;
        }
        let Some(fragment) = buf.get(pos + 5..pos + 5 + len) else {
            return if buf.len() > MAX_HELLO_BYTES {
                ClientHello::Malformed
            } else {
                ClientHello::Incomplete
            };
        };
        handshake.extend_from_slice(fragment);
        pos += 5 + len;
        if handshake.len() >= 4 {
            if handshake[0] != HANDSHAKE_CLIENT_HELLO {
                return ClientHello::Malformed;
            }
            let mlen = u32::from_be_bytes([0, handshake[1], handshake[2], handshake[3]]) as usize;
            if mlen > MAX_HELLO_BYTES {
                return ClientHello::Malformed;
            }
            if handshake.len() >= 4 + mlen {
                return match parse_hello(&handshake[4..4 + mlen]) {
                    Some(sni) => ClientHello::Tls { sni },
                    None => ClientHello::Malformed,
                };
            }
        }
        if pos > MAX_HELLO_BYTES {
            return ClientHello::Malformed;
        }
    }
}

struct Reader<'a> {
    b: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.b.len() < n {
            return None;
        }
        let (h, t) = self.b.split_at(n);
        self.b = t;
        Some(h)
    }
    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }
    fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|b| u16::from_be_bytes([b[0], b[1]]))
    }
    fn vec8(&mut self) -> Option<&'a [u8]> {
        let n = self.u8()? as usize;
        self.take(n)
    }
    fn vec16(&mut self) -> Option<&'a [u8]> {
        let n = self.u16()? as usize;
        self.take(n)
    }
}

/// Parses a ClientHello body; `None` = malformed, `Some(None)` = no SNI.
fn parse_hello(body: &[u8]) -> Option<Option<String>> {
    let mut r = Reader { b: body };
    r.take(2)?; // legacy_version
    r.take(32)?; // random
    r.vec8()?; // session id
    r.vec16()?; // cipher suites
    r.vec8()?; // compression methods
    if r.b.is_empty() {
        return Some(None); // no extensions
    }
    let mut exts = Reader { b: r.vec16()? };
    let mut sni = None;
    while !exts.b.is_empty() {
        let ty = exts.u16()?;
        let data = exts.vec16()?;
        if ty != EXT_SERVER_NAME {
            continue;
        }
        if sni.is_some() {
            return None; // duplicate extension
        }
        let mut list = Reader {
            b: Reader { b: data }.vec16()?,
        };
        while !list.b.is_empty() {
            let name_type = list.u8()?;
            let name = list.vec16()?;
            if name_type == 0 {
                if sni.is_some() || name.is_empty() {
                    return None;
                }
                sni = Some(String::from_utf8(name.to_vec()).ok()?);
            }
        }
    }
    Some(sni)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hello(sni: Option<&str>) -> Vec<u8> {
        let mut body = vec![0x03, 0x03];
        body.extend([0u8; 32]);
        body.push(0); // session id
        body.extend([0, 2, 0x13, 0x01]); // one suite
        body.extend([1, 0]); // null compression
        let mut exts = Vec::new();
        if let Some(name) = sni {
            let n = name.as_bytes();
            let mut list = vec![0u8];
            list.extend((n.len() as u16).to_be_bytes());
            list.extend(n);
            let mut data = (list.len() as u16).to_be_bytes().to_vec();
            data.extend(list);
            exts.extend([0, 0]);
            exts.extend((data.len() as u16).to_be_bytes());
            exts.extend(data);
        }
        body.extend((exts.len() as u16).to_be_bytes());
        body.extend(exts);
        let mut hs = vec![1, 0];
        hs.extend((body.len() as u16).to_be_bytes());
        hs.extend(body);
        let mut rec = vec![0x16, 0x03, 0x01];
        rec.extend((hs.len() as u16).to_be_bytes());
        rec.extend(hs);
        rec
    }

    #[test]
    fn parses_sni() {
        let h = hello(Some("api.example.com"));
        assert_eq!(
            inspect_client_hello(&h),
            ClientHello::Tls {
                sni: Some("api.example.com".into())
            }
        );
        assert_eq!(
            inspect_client_hello(&hello(None)),
            ClientHello::Tls { sni: None }
        );
        assert_eq!(inspect_client_hello(&h[..20]), ClientHello::Incomplete);
        assert_eq!(
            inspect_client_hello(b"GET / HTTP/1.1\r\n"),
            ClientHello::NotTls
        );
        assert_eq!(inspect_client_hello(b"SSH-2.0"), ClientHello::NotTls);
    }

    #[test]
    fn fragmented_records() {
        let h = hello(Some("a.example"));
        let hs = &h[5..];
        let (a, b) = hs.split_at(10);
        let mut two = vec![0x16, 0x03, 0x01];
        two.extend((a.len() as u16).to_be_bytes());
        two.extend(a);
        two.extend([0x16, 0x03, 0x01]);
        two.extend((b.len() as u16).to_be_bytes());
        two.extend(b);
        assert_eq!(inspect_client_hello(&two[..20]), ClientHello::Incomplete);
        assert_eq!(
            inspect_client_hello(&two),
            ClientHello::Tls {
                sni: Some("a.example".into())
            }
        );
    }

    #[test]
    fn malformed() {
        let mut h = hello(Some("a.example"));
        h[5] = 2; // not a ClientHello
        assert_eq!(inspect_client_hello(&h), ClientHello::Malformed);
        assert_eq!(
            inspect_client_hello(&[0x16, 0x03, 0x01, 0, 0]),
            ClientHello::Malformed
        );
    }
}
