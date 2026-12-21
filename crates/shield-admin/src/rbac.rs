//! Role-based access control of the admin API: which role each route and
//! method needs (see the crate docs for the model).
//!
//! [`PERMISSIONS`] is the one table. It is exhaustive and denies by
//! default: a request whose route and method have no entry needs
//! [`AdminRole::Admin`] (also unrouted paths and methods a route does not
//! serve). Routes are only registered through `Routes::add`, which
//! records them, and a unit test fails when a registered route has no
//! entry, so a route added later cannot silently become reachable by a
//! lower role.

use axum::handler::Handler;
use axum::http::Method;
use axum::routing::{on, MethodFilter};
use axum::Router;
use shield_config::AdminRole;

use crate::AdminState;

/// `(method, route template, minimum role)`. The route template is the
/// path as registered in the router (`{id}` for a path parameter), which
/// is also what `GET /admin/whoami` lists.
pub const PERMISSIONS: &[(&str, &str, AdminRole)] = &[
    // Read-only: auditor.
    ("GET", "/admin/whoami", AdminRole::Auditor),
    ("GET", "/admin/events", AdminRole::Auditor),
    ("GET", "/admin/events/{id}", AdminRole::Auditor),
    ("GET", "/admin/requests", AdminRole::Auditor),
    ("GET", "/admin/stats", AdminRole::Auditor),
    ("GET", "/admin/stats/top-attackers", AdminRole::Auditor),
    ("GET", "/admin/blocks", AdminRole::Auditor),
    ("GET", "/admin/blocks/history", AdminRole::Auditor),
    ("GET", "/admin/halts", AdminRole::Auditor),
    ("GET", "/admin/deliveries", AdminRole::Auditor),
    ("GET", "/admin/audit/verify", AdminRole::Auditor),
    // Verification against a supplied anchor: reads only.
    ("POST", "/admin/audit/verify", AdminRole::Auditor),
    ("GET", "/admin/audit/access-log", AdminRole::Auditor),
    // Report export: the rows of the three reads above, for a time range.
    ("GET", "/admin/export/{dataset}", AdminRole::Auditor),
    ("GET", "/admin/notify/targets", AdminRole::Auditor),
    ("GET", "/admin/metrics", AdminRole::Auditor),
    ("GET", "/admin/status", AdminRole::Auditor),
    // Ends the caller's own second-factor session (sign-out): it only
    // takes access away, from the caller itself.
    ("POST", "/admin/session/end", AdminRole::Auditor),
    // Day-to-day operation: operator.
    ("POST", "/admin/blocks", AdminRole::Operator),
    ("DELETE", "/admin/blocks/{target}", AdminRole::Operator),
    (
        "POST",
        "/admin/blocks/{target}/release",
        AdminRole::Operator,
    ),
    (
        "POST",
        "/admin/blocks/{target}/forgive",
        AdminRole::Operator,
    ),
    // Kill switch: engaging and releasing are both operator actions, like
    // a block and its release (the operator on duty can undo a mistaken
    // halt at once; every call is audited).
    ("POST", "/admin/halts", AdminRole::Operator),
    ("DELETE", "/admin/halts/{target}", AdminRole::Operator),
    ("POST", "/admin/halts/{target}/release", AdminRole::Operator),
    ("POST", "/admin/deliveries/{id}/retry", AdminRole::Operator),
    (
        "POST",
        "/admin/notify/targets/{id}/test",
        AdminRole::Operator,
    ),
    ("POST", "/admin/reload", AdminRole::Operator),
    // Everything else: admin.
    // The stored raw request of an event: what a client sent, which can
    // hold personal data and attack text.
    ("GET", "/admin/events/{id}/raw", AdminRole::Admin),
    ("POST", "/admin/notify/targets", AdminRole::Admin),
    ("PATCH", "/admin/notify/targets/{id}", AdminRole::Admin),
    ("DELETE", "/admin/notify/targets/{id}", AdminRole::Admin),
    ("POST", "/admin/audit/checkpoint", AdminRole::Admin),
    // Token management (`manage`): who may use the admin API and the
    // proxy. The list is admin-only too: it names every credential.
    ("GET", "/admin/tokens", AdminRole::Admin),
    ("POST", "/admin/tokens", AdminRole::Admin),
    ("POST", "/admin/tokens/{kind}/{id}", AdminRole::Admin),
    ("POST", "/admin/tokens/{kind}/{id}/revoke", AdminRole::Admin),
    // Configuration editing (`manage`): the settings of `shield set`. The
    // read is admin-only like the change: it is the preview's starting
    // point and shows the upstream and alert hosts.
    ("GET", "/admin/config", AdminRole::Admin),
    ("POST", "/admin/config", AdminRole::Admin),
];

/// How much a role may do: auditor < operator < admin.
pub fn rank(role: AdminRole) -> u8 {
    match role {
        AdminRole::Auditor => 0,
        AdminRole::Operator => 1,
        AdminRole::Admin => 2,
    }
}

/// `role` may do what `required` allows.
pub fn satisfies(role: AdminRole, required: AdminRole) -> bool {
    rank(role) >= rank(required)
}

/// Explicit table entry for `method` on the route template `route`
/// (`HEAD` counts as `GET`, like the router serves it).
pub fn explicit(method: &Method, route: &str) -> Option<AdminRole> {
    let m = if *method == Method::HEAD {
        "GET"
    } else {
        method.as_str()
    };
    PERMISSIONS
        .iter()
        .find(|(pm, pr, _)| *pm == m && *pr == route)
        .map(|(_, _, r)| *r)
}

/// Minimum role for `method` on `route` (`None`: no route matched).
/// Deny by default: anything without an entry needs admin.
pub fn required_role(method: &Method, route: Option<&str>) -> AdminRole {
    route
        .and_then(|r| explicit(method, r))
        .unwrap_or(AdminRole::Admin)
}

/// The permissions of `role` as `"METHOD /route/template"` strings, in
/// table order (the `permissions` of `GET /admin/whoami`).
pub fn permissions_of(role: AdminRole) -> Vec<String> {
    PERMISSIONS
        .iter()
        .filter(|(_, _, r)| satisfies(role, *r))
        .map(|(m, p, _)| format!("{m} {p}"))
        .collect()
}

/// Router builder that records every `(method, route)` it registers (the
/// exhaustiveness test walks [`Routes::registered`]).
pub(crate) struct Routes {
    router: Router<AdminState>,
    registered: Vec<(Method, &'static str)>,
}

impl Routes {
    pub(crate) fn new() -> Self {
        Self {
            router: Router::new(),
            registered: Vec::new(),
        }
    }

    /// Registers `handler` for `method` on `path` (method routers of one
    /// path are merged by axum).
    pub(crate) fn add<H, T>(mut self, method: Method, path: &'static str, handler: H) -> Self
    where
        H: Handler<T, AdminState>,
        T: 'static,
    {
        let filter = MethodFilter::try_from(method.clone())
            .unwrap_or_else(|_| panic!("unsupported method {method} for {path}"));
        self.router = self.router.route(path, on(filter, handler));
        self.registered.push((method, path));
        self
    }

    #[cfg(test)]
    pub(crate) fn registered(&self) -> &[(Method, &'static str)] {
        &self.registered
    }

    pub(crate) fn into_router(self) -> Router<AdminState> {
        self.router
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_registered_route_has_an_explicit_entry() {
        let routes = crate::routes();
        assert!(!routes.registered().is_empty());
        let mut missing = Vec::new();
        for (m, p) in routes.registered() {
            if explicit(m, p).is_none() {
                missing.push(format!("{m} {p}"));
            }
        }
        assert!(
            missing.is_empty(),
            "routes without an entry in rbac::PERMISSIONS (add one): {missing:?}"
        );
        // And no stale entries: every entry is a registered route.
        for (m, p, _) in PERMISSIONS {
            assert!(
                routes
                    .registered()
                    .iter()
                    .any(|(rm, rp)| rm.as_str() == *m && rp == p),
                "PERMISSIONS entry {m} {p} is not a route"
            );
        }
        // No duplicate entries.
        for (i, (m, p, _)) in PERMISSIONS.iter().enumerate() {
            assert!(
                !PERMISSIONS[i + 1..]
                    .iter()
                    .any(|(m2, p2, _)| m2 == m && p2 == p),
                "duplicate entry {m} {p}"
            );
        }
    }

    #[test]
    fn deny_by_default() {
        assert_eq!(required_role(&Method::GET, None), AdminRole::Admin);
        assert_eq!(
            required_role(&Method::PUT, Some("/admin/events")),
            AdminRole::Admin
        );
        assert_eq!(
            required_role(&Method::GET, Some("/admin/not-in-table")),
            AdminRole::Admin
        );
        assert_eq!(
            required_role(&Method::HEAD, Some("/admin/events")),
            AdminRole::Auditor
        );
    }

    /// Reads are open to auditors, with deliberate exceptions: the stored
    /// raw request of an event is what a client sent (it can hold personal
    /// data), the token list names every credential, and the configuration
    /// read belongs to its editing, so only an admin may read them.
    #[test]
    fn every_get_is_auditor_and_roles_nest() {
        const ADMIN_ONLY_READS: &[&str] =
            &["/admin/events/{id}/raw", "/admin/tokens", "/admin/config"];
        for (m, p, r) in PERMISSIONS {
            if *m == "GET" {
                let want = if ADMIN_ONLY_READS.contains(p) {
                    AdminRole::Admin
                } else {
                    AdminRole::Auditor
                };
                assert_eq!(*r, want, "{m} {p}");
            }
        }
        let a = permissions_of(AdminRole::Auditor);
        let o = permissions_of(AdminRole::Operator);
        let ad = permissions_of(AdminRole::Admin);
        assert!(a.iter().all(|x| o.contains(x)));
        assert!(o.iter().all(|x| ad.contains(x)));
        assert_eq!(ad.len(), PERMISSIONS.len());
        assert!(a.contains(&"POST /admin/audit/verify".to_string()));
        assert!(a.contains(&"POST /admin/session/end".to_string()));
        assert!(!a.contains(&"POST /admin/reload".to_string()));
        assert!(o.contains(&"POST /admin/reload".to_string()));
        assert!(!o.contains(&"POST /admin/audit/checkpoint".to_string()));
    }
}
