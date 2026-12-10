//! Process hardening at startup: no core dumps.
//!
//! A request body, a prompt or a key in a core file is a data leak. Before
//! the runtime starts, the core file size limit is set to 0 (soft and hard,
//! so it cannot be raised again; child processes inherit it) and, on Linux,
//! the process is marked not dumpable: that also covers a `core_pattern`
//! that pipes to a handler, which ignores the size limit, and refuses
//! `ptrace` and `/proc/<pid>/mem` from other processes of the same user.
//!
//! `SHIELD_ALLOW_CORE_DUMPS=1` skips both, for debugging. A failure is a
//! warning, never fatal.

use std::ffi::OsStr;

/// Set to `1` to keep core dumps (and debuggers) possible.
pub const ALLOW_CORE_DUMPS_ENV: &str = "SHIELD_ALLOW_CORE_DUMPS";

/// What [`harden`] did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    /// Skipped on request ([`ALLOW_CORE_DUMPS_ENV`]).
    pub allowed: bool,
    /// Protections in place.
    pub applied: Vec<&'static str>,
    /// Protections that could not be applied.
    pub failed: Vec<String>,
}

/// Applies the protections unless `allow` (the value of
/// [`ALLOW_CORE_DUMPS_ENV`]) is `1`.
pub fn harden(allow: Option<&OsStr>) -> Outcome {
    let mut out = Outcome::default();
    if allow.is_some_and(|v| v == "1") {
        out.allowed = true;
        return out;
    }
    #[cfg(unix)]
    {
        use rustix::process::{setrlimit, Resource, Rlimit};
        let none = Rlimit {
            current: Some(0),
            maximum: Some(0),
        };
        match setrlimit(Resource::Core, none) {
            Ok(()) => out.applied.push("core file size limit 0"),
            Err(e) => out.failed.push(format!("core file size limit: {e}")),
        }
    }
    #[cfg(target_os = "linux")]
    {
        use rustix::process::{set_dumpable_behavior, DumpableBehavior};
        match set_dumpable_behavior(DumpableBehavior::NotDumpable) {
            Ok(()) => out.applied.push("process not dumpable"),
            Err(e) => out.failed.push(format!("PR_SET_DUMPABLE: {e}")),
        }
    }
    out
}

/// [`harden`] with the process environment, and logs what happened.
pub fn apply() {
    let out = harden(std::env::var_os(ALLOW_CORE_DUMPS_ENV).as_deref());
    if out.allowed {
        tracing::warn!(
            "{ALLOW_CORE_DUMPS_ENV}=1: core dumps are NOT disabled; a core file would contain \
             prompts and keys (debugging only)"
        );
        return;
    }
    for why in &out.failed {
        tracing::warn!("cannot disable core dumps: {why}");
    }
    if !out.applied.is_empty() {
        tracing::info!("core dumps disabled: {}", out.applied.join(", "));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_environment_value_1_skips_everything() {
        let out = harden(Some(OsStr::new("1")));
        assert_eq!(
            out,
            Outcome {
                allowed: true,
                ..Outcome::default()
            }
        );
    }

    /// Lowering the limits of the test process is irreversible but harmless.
    #[cfg(unix)]
    #[test]
    fn the_core_limit_is_set_to_zero() {
        use rustix::process::{getrlimit, Resource};
        // Any other value does not turn the protection off.
        let out = harden(Some(OsStr::new("0")));
        assert!(!out.allowed);
        assert_eq!(out.failed, Vec::<String>::new());
        let limit = getrlimit(Resource::Core);
        assert_eq!((limit.current, limit.maximum), (Some(0), Some(0)));
        #[cfg(target_os = "linux")]
        {
            use rustix::process::{dumpable_behavior, DumpableBehavior};
            assert_eq!(dumpable_behavior().unwrap(), DumpableBehavior::NotDumpable);
            assert_eq!(out.applied.len(), 2);
        }
        // Idempotent.
        assert_eq!(harden(None).failed, Vec::<String>::new());
    }
}
