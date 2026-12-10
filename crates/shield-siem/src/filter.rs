//! Which messages a target gets: `min_severity` and `types`.

use shield_core::Severity;

#[derive(Debug)]
pub(crate) struct Filter {
    min_severity: Option<Severity>,
    types: Vec<String>,
}

impl Filter {
    pub(crate) fn new(min_severity: Option<Severity>, types: &[String]) -> Self {
        Self {
            min_severity,
            types: types.to_vec(),
        }
    }

    pub(crate) fn accepts(&self, kind: &str, severity: Severity) -> bool {
        self.min_severity.is_none_or(|m| severity >= m)
            && (self.types.is_empty() || self.types.iter().any(|g| glob_match(g, kind)))
    }
}

/// `*` / `?` wildcard match: the semantics of `notify.targets[].types`
/// (`shield_history::glob_match`, repeated here because feature crates do not
/// depend on each other).
fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut mark) = (None::<usize>, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ti;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn filter(min: Option<Severity>, types: &[&str]) -> Filter {
        let types: Vec<String> = types.iter().map(|s| s.to_string()).collect();
        Filter::new(min, &types)
    }

    #[test]
    fn globs() {
        assert!(glob_match("inbound.*", "inbound.blocked"));
        assert!(!glob_match("inbound.*", "response.blocked"));
        assert!(glob_match("*", "admin.audit"));
        assert!(glob_match("*.blocked", "egress.blocked"));
        assert!(glob_match("admin.?udit", "admin.audit"));
        assert!(glob_match("principal.quarantined", "principal.quarantined"));
        assert!(!glob_match("principal", "principal.quarantined"));
        assert!(!glob_match("", "principal.quarantined"));
    }

    #[test]
    fn severity_threshold() {
        let f = filter(Some(Severity::Medium), &[]);
        assert!(!f.accepts("inbound.alert", Severity::Info));
        assert!(!f.accepts("inbound.alert", Severity::Low));
        assert!(f.accepts("inbound.alert", Severity::Medium));
        assert!(f.accepts("inbound.blocked", Severity::Critical));
        assert!(filter(None, &[]).accepts("inbound.alert", Severity::Info));
    }

    #[test]
    fn type_patterns() {
        let f = filter(None, &["inbound.*", "admin.audit"]);
        assert!(f.accepts("inbound.blocked", Severity::Info));
        assert!(f.accepts("admin.audit", Severity::Info));
        assert!(!f.accepts("response.blocked", Severity::Critical));
        // Both conditions must hold.
        let f = filter(Some(Severity::High), &["inbound.*"]);
        assert!(!f.accepts("inbound.blocked", Severity::Medium));
        assert!(!f.accepts("egress.blocked", Severity::High));
        assert!(f.accepts("inbound.blocked", Severity::High));
    }
}
