//! `shield setup`: its help and its answer where it cannot run (the
//! sequence itself is tested with a fake host in `src/provision.rs`; it
//! needs root and systemd, which these tests never use).

use std::process::{Command, Output};

fn shield(args: &[&str], cwd: &std::path::Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_shield"))
        .args(args)
        .current_dir(cwd)
        .env_remove("SHIELD_CONFIG")
        .env_remove("SHIELD_MODELS_DIR")
        .output()
        .unwrap()
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

/// Root on a Linux host with systemd would really set Shield up: these
/// tests then say so and check nothing.
fn could_really_run() -> bool {
    let root = Command::new("id")
        .arg("-u")
        .output()
        .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).trim() == "0");
    root && cfg!(target_os = "linux") && std::path::Path::new("/run/systemd/system").is_dir()
}

#[test]
fn help_describes_setup() {
    let dir = tempfile::tempdir().unwrap();
    let o = shield(&["setup", "--help"], dir.path());
    assert!(o.status.success());
    let help = stdout(&o);
    for want in [
        "Linux, as root",
        "[ok], [skip] or [FAIL]",
        "running the same command again continues",
        "A running service is not restarted",
        "--upstream <UPSTREAM>",
        "--detect",
        "--profile <PROFILE>",
        "--tls-cert <FILE>",
        "--models <DIR>",
        "--no-start",
        "--restart",
        "--json",
        "Exit status: 0 everything passed",
        "`shield start`",
    ] {
        assert!(help.contains(want), "missing {want:?}:\n{help}");
    }
    let o = shield(&["--help"], dir.path());
    assert!(o.status.success());
    let help = stdout(&o);
    assert!(
        help.contains(
            "Quick start:\n  shield setup --upstream URL       (Linux, as root: configure, start \
             and verify the service)\n  shield start "
        ),
        "{help}"
    );
    assert!(help.contains("setup "), "{help}");
}

#[test]
fn usage_errors_exit_2() {
    let dir = tempfile::tempdir().unwrap();
    // Without --upstream / --detect: valid once a configuration exists;
    // without one the preflight step names the flag to add, exit status
    // 2 (provision.rs tests). Here (not root on a Linux host with
    // systemd) the platform answers first, also with 2.
    if !could_really_run() {
        let o = shield(&["setup"], dir.path());
        assert_eq!(o.status.code(), Some(2), "{}", stderr(&o));
        assert!(stderr(&o).contains("Nothing was changed"), "{}", stderr(&o));
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }
    let o = shield(&["setup", "--restart", "--no-start"], dir.path());
    assert_eq!(o.status.code(), Some(2), "{}", stderr(&o));
    let o = shield(
        &["setup", "--upstream", "http://127.0.0.1:1", "--detect"],
        dir.path(),
    );
    assert_eq!(o.status.code(), Some(2));
    let o = shield(
        &[
            "setup",
            "--upstream",
            "http://127.0.0.1:1",
            "--tls-cert",
            "c.pem",
        ],
        dir.path(),
    );
    assert_eq!(o.status.code(), Some(2));
}

/// Not root (or not Linux, or no systemd): one message naming what to
/// use instead, exit status 2, nothing written.
#[test]
fn unsupported_platform_changes_nothing() {
    if could_really_run() {
        eprintln!("SKIPPED: root on a Linux host with systemd would really run shield setup");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let o = shield(
        &["setup", "--upstream", "http://127.0.0.1:1", "--no-start"],
        dir.path(),
    );
    assert_eq!(o.status.code(), Some(2), "{}", stderr(&o));
    let err = stderr(&o);
    assert!(err.starts_with("shield setup installs and starts the systemd service and needs Linux, root and a running systemd: "), "{err}");
    assert!(err.contains("Nothing was changed"), "{err}");
    assert!(
        err.contains("`shield start`") && err.contains("`shield init`"),
        "{err}"
    );
    assert_eq!(err.lines().count(), 1, "{err}");
    assert_eq!(stdout(&o), "");
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);

    let o = shield(
        &["setup", "--upstream", "http://127.0.0.1:1", "--json"],
        dir.path(),
    );
    assert_eq!(o.status.code(), Some(2));
    let v: serde_json::Value = serde_json::from_str(&stdout(&o)).unwrap();
    assert_eq!(v["ok"], false);
    assert_eq!(v["steps"][0]["name"], "platform");
    assert_eq!(v["steps"][0]["status"], "fail");
    assert_eq!(v["secrets"], serde_json::json!([]));
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
}
