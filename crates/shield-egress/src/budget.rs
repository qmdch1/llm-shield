//! Per-request egress budgets (EGR-1): every allowed connection is
//! attributed to exactly one in-flight request, which may hold at most
//! `max_tunnels_per_request` connections at once and upload at most
//! `max_upload_bytes_per_request` bytes over all of them. Without this, one
//! slow request would authorize `max_tunnels x max_upload_bytes` of egress.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use shield_core::{ActiveRequest, ActiveRequestTable};
use uuid::Uuid;

/// Live counters of one request.
#[derive(Debug, Default)]
pub struct Usage {
    tunnels: AtomicUsize,
    upload: AtomicU64,
}

impl Usage {
    pub fn tunnels(&self) -> usize {
        self.tunnels.load(Ordering::Relaxed)
    }

    pub fn uploaded(&self) -> u64 {
        self.upload.load(Ordering::Relaxed)
    }

    /// Adds `n` uploaded bytes unless that would exceed `cap` (atomic over
    /// all connections of the request).
    pub fn try_upload(&self, n: u64, cap: u64) -> bool {
        let mut cur = self.upload.load(Ordering::Acquire);
        loop {
            let Some(next) = cur.checked_add(n).filter(|&next| next <= cap) else {
                return false;
            };
            match self
                .upload
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }
}

/// One connection's claim on a request budget; releases the tunnel slot on
/// drop.
#[derive(Debug)]
pub struct Lease {
    pub usage: Arc<Usage>,
    pub upload_cap: u64,
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.usage.tunnels.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Why no candidate request could take another connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exhausted {
    Tunnels,
    Upload,
    /// The request ended between lookup and attribution.
    Gone,
}

#[derive(Debug)]
pub struct Budgets {
    max_tunnels: usize,
    max_upload: u64,
    map: Mutex<HashMap<Uuid, Arc<Usage>>>,
}

impl Budgets {
    pub fn new(max_tunnels: usize, max_upload: u64) -> Self {
        Self {
            max_tunnels,
            max_upload,
            map: Mutex::new(HashMap::new()),
        }
    }

    /// Attributes a new connection to the candidate with the most remaining
    /// upload budget (ties: fewer open tunnels, then the older request) and
    /// takes one of its tunnel slots.
    pub fn acquire(
        &self,
        table: &ActiveRequestTable,
        candidates: &[ActiveRequest],
    ) -> Result<(ActiveRequest, Lease), Exhausted> {
        let mut map = self.map.lock().unwrap_or_else(|p| p.into_inner());
        // Forget requests that have ended (open leases keep their Arc).
        map.retain(|id, _| table.contains(id));
        let mut best: Option<(&ActiveRequest, Arc<Usage>, u64, usize)> = None;
        let mut saw_tunnel_cap = false;
        let mut saw_upload_cap = false;
        for c in candidates {
            if !table.contains(&c.request_id) {
                continue;
            }
            let usage = map.entry(c.request_id).or_default().clone();
            let tunnels = usage.tunnels();
            let remaining = self.max_upload.saturating_sub(usage.uploaded());
            if tunnels >= self.max_tunnels {
                saw_tunnel_cap = true;
                continue;
            }
            if remaining == 0 {
                saw_upload_cap = true;
                continue;
            }
            let better = match &best {
                None => true,
                Some((b, _, b_rem, b_tun)) => (remaining, std::cmp::Reverse(tunnels))
                    .cmp(&(*b_rem, std::cmp::Reverse(*b_tun)))
                    .then_with(|| b.started_at.cmp(&c.started_at))
                    .is_gt(),
            };
            if better {
                best = Some((c, usage, remaining, tunnels));
            }
        }
        let Some((req, usage, _, _)) = best else {
            return Err(if saw_tunnel_cap {
                Exhausted::Tunnels
            } else if saw_upload_cap {
                Exhausted::Upload
            } else {
                Exhausted::Gone
            });
        };
        usage.tunnels.fetch_add(1, Ordering::AcqRel);
        Ok((
            req.clone(),
            Lease {
                usage,
                upload_cap: self.max_upload,
            },
        ))
    }

    #[cfg(test)]
    fn tracked(&self) -> usize {
        self.map.lock().map(|m| m.len()).unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use shield_core::datetime::{SignedDuration, UtcDateTime};

    fn req(t: &ActiveRequestTable, age_s: i64) -> (ActiveRequest, shield_core::ActiveRequestGuard) {
        let r = ActiveRequest {
            request_id: Uuid::now_v7(),
            started_at: UtcDateTime::now() - SignedDuration::seconds(age_s),
            client_ip: "127.0.0.1".parse().unwrap(),
            key_id: None,
            user_id: None,
            path: "/v1/chat/completions".into(),
            model: None,
        };
        let g = t.register(r.clone());
        (r, g)
    }

    #[test]
    fn tunnel_cap_per_request() {
        let t = ActiveRequestTable::new();
        let b = Budgets::new(2, 100);
        let (a, _ga) = req(&t, 0);
        let one = b.acquire(&t, std::slice::from_ref(&a)).unwrap();
        let two = b.acquire(&t, std::slice::from_ref(&a)).unwrap();
        assert_eq!(
            b.acquire(&t, std::slice::from_ref(&a)).unwrap_err(),
            Exhausted::Tunnels
        );
        drop(one);
        let _three = b.acquire(&t, std::slice::from_ref(&a)).unwrap();
        drop(two);
    }

    #[test]
    fn upload_budget_is_shared_and_atomic() {
        let t = ActiveRequestTable::new();
        let b = Budgets::new(4, 100);
        let (a, _ga) = req(&t, 0);
        let (_, l1) = b.acquire(&t, std::slice::from_ref(&a)).unwrap();
        let (_, l2) = b.acquire(&t, std::slice::from_ref(&a)).unwrap();
        assert!(l1.usage.try_upload(60, l1.upload_cap));
        assert!(!l2.usage.try_upload(41, l2.upload_cap));
        assert!(l2.usage.try_upload(40, l2.upload_cap));
        assert!(!l1.usage.try_upload(1, l1.upload_cap));
        drop((l1, l2));
        assert_eq!(
            b.acquire(&t, std::slice::from_ref(&a)).unwrap_err(),
            Exhausted::Upload
        );
    }

    #[test]
    fn attributes_to_most_remaining_budget() {
        let t = ActiveRequestTable::new();
        let b = Budgets::new(4, 100);
        let (a, _ga) = req(&t, 10);
        let (c, _gc) = req(&t, 0);
        let both = [a.clone(), c.clone()];
        let (first, l1) = b.acquire(&t, &both).unwrap();
        assert_eq!(first.request_id, a.request_id, "tie -> older request");
        assert!(l1.usage.try_upload(50, 100));
        let (second, _l2) = b.acquire(&t, &both).unwrap();
        assert_eq!(second.request_id, c.request_id);
    }

    #[test]
    fn ended_requests_are_forgotten() {
        let t = ActiveRequestTable::new();
        let b = Budgets::new(1, 100);
        let (a, ga) = req(&t, 0);
        let lease = b.acquire(&t, std::slice::from_ref(&a)).unwrap();
        drop(ga);
        assert_eq!(
            b.acquire(&t, std::slice::from_ref(&a)).unwrap_err(),
            Exhausted::Gone
        );
        assert_eq!(b.tracked(), 0);
        drop(lease);
    }
}
