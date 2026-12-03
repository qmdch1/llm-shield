//! HTTP/1.x request-head handling for the forward proxy: bounded, timed
//! head reads (slowloris), request-target parsing and canned responses.

use std::time::Duration;

use base64::Engine as _;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const MAX_HEADERS: usize = 64;

/// A parsed request head plus whatever the client sent after it.
#[derive(Debug, Clone)]
pub struct Head {
    pub method: String,
    pub target: String,
    pub headers: Vec<(String, Vec<u8>)>,
    /// Bytes read past the end of the head (body start / early tunnel data).
    pub rest: Vec<u8>,
}

impl Head {
    pub fn header_values(&self, name: &str) -> Vec<&[u8]> {
        self.headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_slice())
            .collect()
    }

    pub fn header_str(&self, name: &str) -> Option<&str> {
        self.header_values(name)
            .first()
            .and_then(|v| std::str::from_utf8(v).ok())
            .map(str::trim)
    }

    /// Egress-token candidates presented by the client:
    /// `X-Shield-Egress-Token: <token>`, `Proxy-Authorization: Bearer
    /// <token>`, or Basic with the token as user name or password (what
    /// `HTTP_PROXY=http://<token>@proxy` produces). Empty when none was
    /// presented. Candidates are opaque; only a table lookup (constant-time)
    /// decides whether one is valid. The request id is never a token.
    pub fn egress_tokens(&self) -> Vec<String> {
        let mut out = Vec::new();
        let mut push = |v: &str| {
            let v = v.trim();
            if !v.is_empty() && v.len() <= 256 {
                out.push(v.to_string());
            }
        };
        if let Some(t) = self.header_str("x-shield-egress-token") {
            push(t);
        }
        let Some(auth) = self.header_str("proxy-authorization") else {
            return out;
        };
        let Some((scheme, value)) = auth.split_once(' ') else {
            return out;
        };
        let value = value.trim();
        if scheme.eq_ignore_ascii_case("bearer") {
            push(value);
        } else if scheme.eq_ignore_ascii_case("basic") {
            if let Some(text) = base64::engine::general_purpose::STANDARD
                .decode(value)
                .ok()
                .and_then(|d| String::from_utf8(d).ok())
            {
                let (user, pass) = text.split_once(':').unwrap_or((&text, ""));
                push(user);
                push(pass);
            }
        }
        out
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeadError {
    /// Peer closed (or failed) before a full head arrived; no response.
    Closed,
    Timeout,
    TooLarge,
    Malformed,
}

impl HeadError {
    pub fn status(self) -> Option<u16> {
        match self {
            HeadError::Closed => None,
            HeadError::Timeout => Some(408),
            HeadError::TooLarge => Some(431),
            HeadError::Malformed => Some(400),
        }
    }
}

/// Reads one request head of at most `max` bytes within `deadline`.
pub async fn read_head<S: AsyncRead + Unpin>(
    s: &mut S,
    max: usize,
    deadline: Duration,
) -> Result<Head, HeadError> {
    let read = async {
        let mut buf: Vec<u8> = Vec::with_capacity(1024);
        let mut chunk = vec![0u8; 4096];
        loop {
            let room = (max + 1).saturating_sub(buf.len()).min(chunk.len());
            if room == 0 {
                return Err(HeadError::TooLarge);
            }
            let n = s
                .read(&mut chunk[..room])
                .await
                .map_err(|_| HeadError::Closed)?;
            if n == 0 {
                return Err(HeadError::Closed);
            }
            buf.extend_from_slice(&chunk[..n]);
            let mut hdrs = [httparse::EMPTY_HEADER; MAX_HEADERS];
            let mut req = httparse::Request::new(&mut hdrs);
            match req.parse(&buf) {
                Ok(httparse::Status::Complete(len)) => {
                    if len > max {
                        return Err(HeadError::TooLarge);
                    }
                    let head = Head {
                        method: req.method.unwrap_or_default().to_string(),
                        target: req.path.unwrap_or_default().to_string(),
                        headers: req
                            .headers
                            .iter()
                            .map(|h| (h.name.to_string(), h.value.to_vec()))
                            .collect(),
                        rest: buf[len..].to_vec(),
                    };
                    return Ok(head);
                }
                Ok(httparse::Status::Partial) => {
                    if buf.len() > max {
                        return Err(HeadError::TooLarge);
                    }
                }
                Err(httparse::Error::TooManyHeaders) => return Err(HeadError::TooLarge),
                Err(_) => return Err(HeadError::Malformed),
            }
        }
    };
    tokio::time::timeout(deadline, read)
        .await
        .map_err(|_| HeadError::Timeout)?
}

/// `host:port` split for CONNECT authorities and URLs (`[v6]:port` too).
/// Returns the raw host (brackets kept for IPv6) and the port.
pub fn split_authority(auth: &str, default_port: Option<u16>) -> Result<(&str, u16), String> {
    if auth.is_empty() || auth.contains('@') {
        return Err("invalid authority".into());
    }
    let (host, port) = if auth.starts_with('[') {
        let end = auth.find(']').ok_or("unterminated '['")?;
        let (h, after) = auth.split_at(end + 1);
        match after {
            "" => (h, None),
            _ => (h, Some(after.strip_prefix(':').ok_or("invalid authority")?)),
        }
    } else {
        match auth.rsplit_once(':') {
            Some((h, p)) if !h.contains(':') => (h, Some(p)),
            Some(_) => return Err("IPv6 addresses must be bracketed".into()),
            None => (auth, None),
        }
    };
    let port = match port {
        Some(p) => match p.parse::<u16>() {
            Ok(n) if n > 0 && p.bytes().all(|b| b.is_ascii_digit()) => n,
            _ => return Err(format!("invalid port {p:?}")),
        },
        None => default_port.ok_or("port required")?,
    };
    if host.is_empty() {
        return Err("empty host".into());
    }
    Ok((host, port))
}

/// Absolute-form `http://authority/path?query` -> (authority, origin-form).
pub fn split_absolute_http(target: &str) -> Result<(&str, String), String> {
    let lower_scheme = target
        .get(..7)
        .map(|s| s.eq_ignore_ascii_case("http://"))
        .unwrap_or(false);
    if !lower_scheme {
        if target.starts_with('/') || target == "*" {
            return Err("not a proxy request (origin-form target)".into());
        }
        return Err("only http:// absolute-form targets are proxied; use CONNECT for TLS".into());
    }
    let rest = &target[7..];
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    let tail = tail.split('#').next().unwrap_or("");
    let path = if tail.is_empty() {
        "/".to_string()
    } else if tail.starts_with('?') {
        format!("/{tail}")
    } else {
        tail.to_string()
    };
    Ok((authority, path))
}

pub fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        405 => "Method Not Allowed",
        407 => "Proxy Authentication Required",
        408 => "Request Timeout",
        411 => "Length Required",
        429 => "Too Many Requests",
        413 => "Content Too Large",
        431 => "Request Header Fields Too Large",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Error",
    }
}

/// Writes a small plain-text error response and closes the write side. The
/// body never names the internal reason (that goes to the event/log).
pub async fn respond<S: AsyncWrite + Unpin>(s: &mut S, status: u16, extra_headers: &str) {
    let body = format!("{status} {}\n", reason_phrase(status));
    let msg = format!(
        "HTTP/1.1 {status} {}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\
         Connection: close\r\nX-Shield-Egress: denied\r\n{extra_headers}\r\n{body}",
        reason_phrase(status),
        body.len()
    );
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        let _ = s.write_all(msg.as_bytes()).await;
        let _ = s.shutdown().await;
    })
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authorities() {
        assert_eq!(split_authority("a.com:443", None).unwrap(), ("a.com", 443));
        assert_eq!(split_authority("a.com", Some(80)).unwrap(), ("a.com", 80));
        assert_eq!(
            split_authority("[::1]:8443", None).unwrap(),
            ("[::1]", 8443)
        );
        assert!(split_authority("a.com", None).is_err());
        assert!(split_authority("u@a.com:443", None).is_err());
        assert!(split_authority("::1:443", None).is_err());
        assert!(split_authority("a.com:+443", None).is_err());
        assert!(split_authority("a.com:0", None).is_err());
    }

    #[test]
    fn absolute_form() {
        assert_eq!(
            split_absolute_http("http://a.com:8080/x?y#z").unwrap(),
            ("a.com:8080", "/x?y".to_string())
        );
        assert_eq!(
            split_absolute_http("HTTP://a.com?q").unwrap(),
            ("a.com", "/?q".to_string())
        );
        assert_eq!(
            split_absolute_http("http://a.com").unwrap(),
            ("a.com", "/".to_string())
        );
        assert!(split_absolute_http("/x").is_err());
        assert!(split_absolute_http("https://a.com/").is_err());
    }

    #[test]
    fn tokens() {
        let tok = "0123456789abcdef0123456789abcdef";
        let mk = |n: &str, v: String| Head {
            method: "CONNECT".into(),
            target: "a:1".into(),
            headers: vec![(n.into(), v.into_bytes())],
            rest: vec![],
        };
        assert_eq!(
            mk("Proxy-Authorization", format!("Bearer {tok}")).egress_tokens(),
            [tok]
        );
        assert_eq!(
            mk("X-Shield-Egress-Token", tok.to_string()).egress_tokens(),
            [tok]
        );
        let basic = base64::engine::general_purpose::STANDARD.encode(format!("{tok}:x"));
        assert_eq!(
            mk("proxy-authorization", format!("Basic {basic}")).egress_tokens(),
            [tok, "x"]
        );
        // The old request-id header is not a credential any more.
        assert!(mk("X-Shield-Request-Id", tok.to_string())
            .egress_tokens()
            .is_empty());
        assert!(mk("Proxy-Authorization", "Bearer".into())
            .egress_tokens()
            .is_empty());
    }
}
