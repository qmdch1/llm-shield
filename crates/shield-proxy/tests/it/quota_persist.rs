//! Quota counters persist next to the history database and survive a
//! (simulated) restart.
use crate::common;

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use common::*;
use serde_json::json;

struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!("shield-quota-it-{}", uuid_like()));
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn uuid_like() -> String {
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    format!(
        "{}-{}",
        std::process::id(),
        N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    )
}

fn config(dir: &Dir, persist: bool) -> impl FnOnce(String) -> String {
    let url = format!("sqlite://{}/history.db", dir.0.display());
    move |y| {
        y.replace("sqlite::memory:", &url).replace(
            "inbound:\n",
            &format!("inbound:\n  quota: {{ per_key_daily_tokens: 12, persist: {persist} }}\n"),
        )
    }
}

fn body() -> serde_json::Value {
    json!({"model":"m","messages":[{"role":"user","content":"hi"}],"max_tokens":10})
}

/// A shield on `dir`; returns it with a handle for flushing state.
async fn shield(dir: &Dir, persist: bool) -> (Shield, shield_proxy::AppState) {
    let slot = Arc::new(Mutex::new(None));
    let slot2 = slot.clone();
    let s = start_with(
        config(dir, persist),
        |r| r,
        |_| {},
        move |st| {
            *slot2.lock().unwrap() = Some(st.clone());
            st
        },
    )
    .await;
    let st = slot.lock().unwrap().take().unwrap();
    (s, st)
}

/// Settlement runs when the response finishes, which can trail the
/// client's view of it: flush until the counters reached the file.
async fn flush_until_written(state: &shield_proxy::AppState, dir: &Dir) {
    for _ in 0..100 {
        state.flush_state();
        let text = std::fs::read_to_string(dir.0.join("quota-state.json")).unwrap_or_default();
        if serde_json::from_str::<serde_json::Value>(&text).is_ok() {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn quota_survives_restart() {
    let dir = Dir::new();
    let (s, state) = shield(&dir, true).await;
    // Each request reserves ~11 tokens (input estimate + max_tokens) and the
    // mock upstream reports 2: a first request fits in 12, a second does not
    // once the 2 are charged.
    assert_eq!(s.chat(body()).await.status(), 200);
    flush_until_written(&state, &dir).await;
    assert!(dir.0.join("quota-state.json").is_file());
    drop(s);

    let (s2, _) = shield(&dir, true).await;
    assert_eq!(
        s2.chat(body()).await.status(),
        429,
        "restart did not reset the day's usage"
    );
}

#[tokio::test]
async fn persist_off_resets_on_restart_and_writes_nothing() {
    let dir = Dir::new();
    let (s, state) = shield(&dir, false).await;
    assert_eq!(s.chat(body()).await.status(), 200);
    let mut status = reqwest::StatusCode::OK;
    for _ in 0..100 {
        status = s.chat(body()).await.status();
        if status == 429 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert_eq!(status, 429, "quota is active");
    state.flush_state();
    assert!(!dir.0.join("quota-state.json").exists());
    let (s2, _) = shield(&dir, false).await;
    assert_eq!(s2.chat(body()).await.status(), 200);
}

#[tokio::test]
async fn corrupt_quota_file_is_tolerated() {
    let dir = Dir::new();
    std::fs::write(dir.0.join("quota-state.json"), b"\x00 not json").unwrap();
    let (s, state) = shield(&dir, true).await;
    assert_eq!(s.chat(body()).await.status(), 200);
    flush_until_written(&state, &dir).await;
    let text = std::fs::read_to_string(dir.0.join("quota-state.json")).unwrap();
    assert!(serde_json::from_str::<serde_json::Value>(&text).is_ok());
}
