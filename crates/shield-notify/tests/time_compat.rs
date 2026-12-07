//! Webhook / admin timestamp text of the notifier (golden values recorded
//! with the chrono 0.4.45 based code).
//!
//! Only the `imp` module below touches the date-time implementation.

use shield_notify::{test_event_body, CircuitState};

mod imp {
    //! Adapter over the implementation under test (`shield_core::datetime`).
    pub type Ts = shield_core::datetime::UtcDateTime;

    pub fn parse(s: &str) -> Ts {
        shield_core::datetime::parse_rfc3339(s).unwrap()
    }
}

#[test]
fn test_event_payload_text() {
    for (now, occurred) in [
        ("2025-12-01T09:12:33.123456789Z", "2025-12-01T09:12:33.123Z"),
        ("2025-12-01T09:12:33Z", "2025-12-01T09:12:33.000Z"),
        ("2025-12-01T18:12:33.9999+09:00", "2025-12-01T09:12:33.999Z"),
    ] {
        assert_eq!(
            test_event_body("evt_test_1", imp::parse(now), "node-1"),
            format!(
                "{{\"action\":\"allow\",\"event_id\":\"evt_test_1\",\"findings\":[],\"node\":\"node-1\",\"occurred_at\":\"{occurred}\",\"severity\":\"info\",\"summary\":\"LLM Shield 테스트 알림\",\"type\":\"system.test\",\"version\":\"1\"}}"
            )
        );
    }
}

#[test]
fn circuit_state_json_text() {
    for (open_until, want) in [
        (
            Some("2025-12-01T09:12:33.120Z"),
            "\"2025-12-01T09:12:33.120Z\"",
        ),
        (
            Some("2025-12-01T09:12:33.000000500Z"),
            "\"2025-12-01T09:12:33.000000500Z\"",
        ),
        (Some("2025-12-01T09:12:33.000Z"), "\"2025-12-01T09:12:33Z\""),
        (None, "null"),
    ] {
        let c = CircuitState {
            target_id: "t1".into(),
            consecutive_failures: 3,
            open_until: open_until.map(imp::parse),
        };
        assert_eq!(
            serde_json::to_string(&c).unwrap(),
            format!("{{\"target_id\":\"t1\",\"consecutive_failures\":3,\"open_until\":{want}}}")
        );
    }
}
