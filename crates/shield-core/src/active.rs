//! Table of in-flight requests, shared with the egress guard for request
//! context binding (docs/02 section 3).
//!
//! Every entry also carries a per-request **egress token**: 128 random bits
//! generated at registration, independent of the request id. The request id
//! is forwarded to the upstream LLM host (`x-request-id`), so it must never
//! work as an egress credential; the token is only handed out through
//! [`ActiveRequestTable::egress_token`] (docs/09-egress-guard.md).

use std::net::IpAddr;
use std::sync::Arc;

use dashmap::DashMap;
use uuid::Uuid;

use crate::datetime::UtcDateTime;

#[derive(Debug, Clone, PartialEq)]
pub struct ActiveRequest {
    pub request_id: Uuid,
    pub started_at: UtcDateTime,
    pub client_ip: IpAddr,
    pub key_id: Option<String>,
    pub user_id: Option<String>,
    pub path: String,
    pub model: Option<String>,
}

/// Header that carries a per-request egress token (to the egress guard, and
/// optionally to the upstream when `egress.token_delivery: upstream_header`).
pub const EGRESS_TOKEN_HEADER: &str = "x-shield-egress-token";

/// Length of an egress token in characters (128 bits, lowercase hex).
pub const EGRESS_TOKEN_LEN: usize = 32;

#[derive(Debug, Clone)]
struct Entry {
    req: ActiveRequest,
    egress_token: String,
}

/// 128-bit secret from the OS-seeded CSPRNG, lowercase hex.
fn new_egress_token() -> String {
    use rand::RngCore as _;
    let mut b = [0u8; EGRESS_TOKEN_LEN / 2];
    rand::rng().fill_bytes(&mut b);
    let mut out = String::with_capacity(EGRESS_TOKEN_LEN);
    for byte in b {
        out.push(char::from(b"0123456789abcdef"[usize::from(byte >> 4)]));
        out.push(char::from(b"0123456789abcdef"[usize::from(byte & 0x0f)]));
    }
    out
}

/// Constant-time byte comparison (time depends only on the lengths).
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let diff = a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y));
    std::hint::black_box(diff) == 0
}

/// Concurrent map of active requests. Cheap to clone (Arc inside).
#[derive(Debug, Default, Clone)]
pub struct ActiveRequestTable {
    inner: Arc<DashMap<Uuid, Entry>>,
}

impl ActiveRequestTable {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a request; it is removed when the guard is dropped.
    pub fn register(&self, req: ActiveRequest) -> ActiveRequestGuard {
        let id = req.request_id;
        let mut egress_token = new_egress_token();
        // Never equal to (or derived from) the id; regenerate on the
        // astronomically unlikely collision with its hex form.
        while ct_eq(egress_token.as_bytes(), id.simple().to_string().as_bytes()) {
            egress_token = new_egress_token();
        }
        self.inner.insert(id, Entry { req, egress_token });
        ActiveRequestGuard {
            table: self.clone(),
            id,
        }
    }

    pub fn contains(&self, id: &Uuid) -> bool {
        self.inner.contains_key(id)
    }

    pub fn get(&self, id: &Uuid) -> Option<ActiveRequest> {
        self.inner.get(id).map(|e| e.req.clone())
    }

    /// The request's egress token, for trusted integrations that start
    /// egress on behalf of the request (e.g. a tool runner in front of the
    /// model). `None` once the request has ended.
    pub fn egress_token(&self, id: &Uuid) -> Option<String> {
        self.inner.get(id).map(|e| e.egress_token.clone())
    }

    /// The in-flight request whose egress token is `token`. Every entry is
    /// compared in constant time; a request id is never accepted.
    pub fn find_by_egress_token(&self, token: &str) -> Option<ActiveRequest> {
        let token = token.trim().as_bytes();
        let mut found = None;
        for e in self.inner.iter() {
            if ct_eq(e.egress_token.as_bytes(), token) {
                found = Some(e.req.clone());
            }
        }
        found
    }

    /// `(header name, token)` to add to the upstream request when the
    /// operator enabled `egress.token_delivery: upstream_header` (`enabled`).
    /// This hands the token to the LLM host; see docs/09-egress-guard.md.
    pub fn upstream_egress_header(
        &self,
        id: &Uuid,
        enabled: bool,
    ) -> Option<(&'static str, String)> {
        if !enabled {
            return None;
        }
        self.egress_token(id).map(|t| (EGRESS_TOKEN_HEADER, t))
    }

    /// Updates a registered request in place (e.g. once the model is known).
    pub fn update(&self, id: &Uuid, f: impl FnOnce(&mut ActiveRequest)) {
        if let Some(mut r) = self.inner.get_mut(id) {
            f(&mut r.req);
        }
    }

    pub fn len(&self) -> usize {
        self.inner.len()
    }

    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    pub fn snapshot(&self) -> Vec<ActiveRequest> {
        self.inner.iter().map(|e| e.value().req.clone()).collect()
    }
}

/// Removes the request from the table on drop (including when a streaming
/// response body is dropped).
#[derive(Debug)]
pub struct ActiveRequestGuard {
    table: ActiveRequestTable,
    id: Uuid,
}

impl ActiveRequestGuard {
    pub fn id(&self) -> Uuid {
        self.id
    }
}

impl Drop for ActiveRequestGuard {
    fn drop(&mut self) {
        self.table.inner.remove(&self.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guard_removes() {
        let t = ActiveRequestTable::new();
        let id = Uuid::now_v7();
        let g = t.register(ActiveRequest {
            request_id: id,
            started_at: UtcDateTime::now(),
            client_ip: "127.0.0.1".parse().unwrap(),
            key_id: None,
            user_id: None,
            path: "/v1/models".into(),
            model: None,
        });
        assert!(t.contains(&id));
        drop(g);
        assert!(t.is_empty());
    }

    fn req(id: Uuid) -> ActiveRequest {
        ActiveRequest {
            request_id: id,
            started_at: UtcDateTime::now(),
            client_ip: "127.0.0.1".parse().unwrap(),
            key_id: None,
            user_id: None,
            path: "/v1/chat/completions".into(),
            model: None,
        }
    }

    #[test]
    fn egress_token_is_random_secret_not_request_id() {
        let t = ActiveRequestTable::new();
        let (a, b) = (Uuid::now_v7(), Uuid::now_v7());
        let ga = t.register(req(a));
        let _gb = t.register(req(b));
        let ta = t.egress_token(&a).unwrap();
        let tb = t.egress_token(&b).unwrap();
        assert_eq!(ta.len(), EGRESS_TOKEN_LEN);
        assert!(ta.bytes().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(ta, tb);
        for form in [a.to_string(), a.simple().to_string()] {
            assert_ne!(ta, form);
            assert!(
                t.find_by_egress_token(&form).is_none(),
                "request id accepted"
            );
        }
        assert_eq!(t.find_by_egress_token(&ta).unwrap().request_id, a);
        assert_eq!(t.find_by_egress_token(&tb).unwrap().request_id, b);
        assert!(t.find_by_egress_token("").is_none());
        assert!(t.find_by_egress_token(&ta[..31]).is_none());
        assert_eq!(
            t.upstream_egress_header(&a, true),
            Some((EGRESS_TOKEN_HEADER, ta.clone()))
        );
        assert_eq!(t.upstream_egress_header(&a, false), None);
        drop(ga);
        assert!(t.egress_token(&a).is_none());
        assert!(t.find_by_egress_token(&ta).is_none());
    }
}
