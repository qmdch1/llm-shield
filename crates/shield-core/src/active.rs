//! Table of in-flight requests, shared with the egress guard for request
//! context binding (docs/02 section 3).

use std::net::IpAddr;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use dashmap::DashMap;
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq)]
pub struct ActiveRequest {
    pub request_id: Uuid,
    pub started_at: DateTime<Utc>,
    pub client_ip: IpAddr,
    pub key_id: Option<String>,
    pub user_id: Option<String>,
    pub path: String,
    pub model: Option<String>,
}

/// Concurrent map of active requests. Cheap to clone (Arc inside).
#[derive(Debug, Default, Clone)]
pub struct ActiveRequestTable {
    inner: Arc<DashMap<Uuid, ActiveRequest>>,
}

impl ActiveRequestTable {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a request; it is removed when the guard is dropped.
    pub fn register(&self, req: ActiveRequest) -> ActiveRequestGuard {
        let id = req.request_id;
        self.inner.insert(id, req);
        ActiveRequestGuard {
            table: self.clone(),
            id,
        }
    }

    pub fn contains(&self, id: &Uuid) -> bool {
        self.inner.contains_key(id)
    }

    pub fn get(&self, id: &Uuid) -> Option<ActiveRequest> {
        self.inner.get(id).map(|r| r.clone())
    }

    /// Updates a registered request in place (e.g. once the model is known).
    pub fn update(&self, id: &Uuid, f: impl FnOnce(&mut ActiveRequest)) {
        if let Some(mut r) = self.inner.get_mut(id) {
            f(&mut r);
        }
    }

    pub fn len(&self) -> usize {
        self.inner.len()
    }

    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    pub fn snapshot(&self) -> Vec<ActiveRequest> {
        self.inner.iter().map(|r| r.value().clone()).collect()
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
            started_at: Utc::now(),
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
}
