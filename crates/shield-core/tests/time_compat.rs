//! Timestamp compatibility against golden fixtures recorded with the
//! chrono 0.4.45 based code (`tests/fixtures/time/`, see
//! `gen_time_fixtures`): RFC 3339 parsing (accepts / rejects, error text),
//! serde / fixed-width millisecond text, unix milliseconds, dates, range
//! limits, `std::time::Duration` conversion and the SecurityEvent JSON.
//!
//! Only the `imp` module below touches the date-time implementation.

use std::path::PathBuf;

use serde_json::Value;

mod imp {
    //! Adapter over the implementation under test (chrono).
    use chrono::{DateTime, NaiveDate, TimeDelta, TimeZone, Utc};

    pub type Ts = DateTime<Utc>;

    pub fn from_nanos(n: i128) -> Ts {
        let secs = n.div_euclid(1_000_000_000) as i64;
        let nanos = n.rem_euclid(1_000_000_000) as u32;
        DateTime::<Utc>::from_timestamp(secs, nanos).unwrap()
    }

    pub fn nanos(t: &Ts) -> i128 {
        t.timestamp() as i128 * 1_000_000_000 + t.timestamp_subsec_nanos() as i128
    }

    /// Deserialize as the config / admin API do (serde).
    pub fn parse(s: &str) -> Result<Ts, String> {
        s.parse::<DateTime<Utc>>().map_err(|e| e.to_string())
    }

    pub fn rfc3339(t: &Ts) -> String {
        serde_json::to_value(t)
            .unwrap()
            .as_str()
            .unwrap()
            .to_string()
    }

    pub fn millis_fmt(t: &Ts) -> String {
        t.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string()
    }

    pub fn unix_ms(t: &Ts) -> i64 {
        t.timestamp_millis()
    }

    /// `shield_history::clock::from_ms` (invalid -> epoch).
    pub fn from_ms(ms: i64) -> (bool, Ts) {
        let t = Utc.timestamp_millis_opt(ms).single();
        (t.is_some(), t.unwrap_or_default())
    }

    /// `(days since 1970-01-01, serde text)` of a parsed date.
    pub fn parse_date(s: &str) -> Result<(i64, String), String> {
        let d = s.parse::<NaiveDate>().map_err(|e| e.to_string())?;
        let days = (d - NaiveDate::from_ymd_opt(1970, 1, 1).unwrap()).num_days();
        Ok((
            days,
            serde_json::to_value(d).unwrap().as_str().unwrap().into(),
        ))
    }

    pub fn date_of(t: &Ts) -> String {
        serde_json::to_value(t.date_naive())
            .unwrap()
            .as_str()
            .unwrap()
            .into()
    }

    pub fn min() -> Ts {
        DateTime::<Utc>::MIN_UTC
    }

    pub fn max() -> Ts {
        DateTime::<Utc>::MAX_UTC
    }

    pub fn checked_add_1ns(t: Ts) -> Option<Ts> {
        t.checked_add_signed(TimeDelta::nanoseconds(1))
    }

    pub fn checked_sub_1ns(t: Ts) -> Option<Ts> {
        t.checked_sub_signed(TimeDelta::nanoseconds(1))
    }

    /// Duration from `std::time::Duration` as milliseconds, `None` when
    /// out of range.
    pub fn from_std_millis(d: std::time::Duration) -> Option<i128> {
        TimeDelta::from_std(d)
            .ok()
            .map(|d| d.num_milliseconds() as i128)
    }
}

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/time")
        .join(name)
}

fn rows(name: &str) -> Vec<Value> {
    serde_json::from_str(&std::fs::read_to_string(fixture(name)).unwrap()).unwrap()
}

fn s<'a>(r: &'a Value, k: &str) -> &'a str {
    r[k].as_str().unwrap_or_else(|| panic!("{k} in {r}"))
}

fn i128_of(r: &Value, k: &str) -> i128 {
    s(r, k).parse().unwrap()
}

#[test]
fn rfc3339_parsing_matches_chrono() {
    let rows = rows("parse_rfc3339.json");
    assert!(rows.len() > 7000);
    let mut bad = Vec::new();
    for r in &rows {
        let input = s(r, "in");
        match (imp::parse(input), r.get("err")) {
            (Err(e), Some(want)) if e == want.as_str().unwrap() => {}
            (Ok(t), None) => {
                let nanos = i128_of(r, "nanos");
                if imp::nanos(&t) != nanos {
                    bad.push(format!("{input:?}: instant {} != {nanos}", imp::nanos(&t)));
                }
                // chrono kept leap seconds (`:60`) as such; their instant is
                // the start of the next second, which is what is checked.
                if r["leap"] == Value::Bool(false) {
                    if imp::rfc3339(&t) != s(r, "rfc3339") {
                        bad.push(format!("{input:?}: text {}", imp::rfc3339(&t)));
                    }
                    if imp::millis_fmt(&t) != s(r, "millis_fmt") {
                        bad.push(format!("{input:?}: millis {}", imp::millis_fmt(&t)));
                    }
                }
            }
            (got, want) => bad.push(format!("{input:?}: got {got:?}, want {want:?}")),
        }
    }
    assert!(
        bad.is_empty(),
        "{} mismatches:\n{}",
        bad.len(),
        bad.join("\n")
    );
}

#[test]
fn date_parsing_matches_chrono() {
    let mut bad = Vec::new();
    for r in rows("parse_date.json") {
        let input = s(&r, "in");
        match (imp::parse_date(input), r.get("err")) {
            (Err(e), Some(want)) if e == want.as_str().unwrap() => {}
            (Ok((days, text)), None)
                if days == r["days"].as_i64().unwrap() && text == s(&r, "display") => {}
            (got, _) => bad.push(format!("{input:?}: got {got:?}, want {r}")),
        }
    }
    assert!(
        bad.is_empty(),
        "{} mismatches:\n{}",
        bad.len(),
        bad.join("\n")
    );
}

#[test]
fn formatting_matches_chrono() {
    let rows = rows("format.json");
    assert!(rows.len() > 1500);
    for r in rows {
        let n = r["secs"].as_i64().unwrap() as i128 * 1_000_000_000
            + r["nanos"].as_u64().unwrap() as i128;
        let t = imp::from_nanos(n);
        assert_eq!(imp::rfc3339(&t), s(&r, "rfc3339"), "{r}");
        assert_eq!(imp::millis_fmt(&t), s(&r, "millis_fmt"), "{r}");
        assert_eq!(imp::unix_ms(&t), r["unix_ms"].as_i64().unwrap(), "{r}");
        assert_eq!(imp::date_of(&t), s(&r, "date"), "{r}");
        // Text round-trips to the same instant.
        assert_eq!(imp::nanos(&imp::parse(s(&r, "rfc3339")).unwrap()), n, "{r}");
    }
}

#[test]
fn unix_millis_conversion_matches_chrono() {
    for r in rows("from_ms.json") {
        let (valid, t) = imp::from_ms(r["ms"].as_i64().unwrap());
        assert_eq!(valid, r["valid"].as_bool().unwrap(), "{r}");
        assert_eq!(imp::rfc3339(&t), s(&r, "rfc3339"), "{r}");
        assert_eq!(imp::millis_fmt(&t), s(&r, "millis_fmt"), "{r}");
        assert_eq!(imp::unix_ms(&t), r["back_ms"].as_i64().unwrap(), "{r}");
    }
}

#[test]
fn range_limits_and_std_durations_match_chrono() {
    let l: Value =
        serde_json::from_str(&std::fs::read_to_string(fixture("limits.json")).unwrap()).unwrap();
    for (t, k) in [(imp::min(), "min"), (imp::max(), "max")] {
        assert_eq!(imp::nanos(&t), i128_of(&l[k], "nanos"));
        assert_eq!(imp::rfc3339(&t), s(&l[k], "rfc3339"));
        assert_eq!(imp::millis_fmt(&t), s(&l[k], "millis_fmt"));
    }
    assert_eq!(
        imp::checked_add_1ns(imp::max()).is_some(),
        l["max_checked_add_1ns"].as_bool().unwrap()
    );
    assert_eq!(
        imp::checked_sub_1ns(imp::min()).is_some(),
        l["min_checked_sub_1ns"].as_bool().unwrap()
    );
    for r in l["from_std"].as_array().unwrap() {
        let d = std::time::Duration::new(
            s(r, "secs").parse().unwrap(),
            r["nanos"].as_u64().unwrap() as u32,
        );
        let got = imp::from_std_millis(d);
        assert_eq!(got.is_some(), r["ok"].as_bool().unwrap(), "{r}");
        if let Some(ms) = got {
            assert_eq!(ms, i128_of(r, "millis"), "{r}");
        }
    }
}

/// SecurityEvent JSON written by the old code deserializes and serializes
/// back byte for byte (`ts`, `action.detail.until`, `block.until` with 0,
/// 3, 6 and 9 fraction digits, pre-1970 and year 10000).
#[test]
fn security_event_json_round_trips_byte_identical() {
    let text = std::fs::read_to_string(fixture("security_events.jsonl")).unwrap();
    let mut n = 0;
    for line in text.lines() {
        let ev: shield_core::SecurityEvent = serde_json::from_str(line).unwrap();
        assert_eq!(serde_json::to_string(&ev).unwrap(), line);
        n += 1;
    }
    assert_eq!(n, 11);
    // Timestamp fields keep their exact text.
    let first: Value = serde_json::from_str(text.lines().nth(3).unwrap()).unwrap();
    assert_eq!(first["ts"], "2025-12-01T09:12:36.123456789Z");
    let q: Value = serde_json::from_str(text.lines().nth(7).unwrap()).unwrap();
    assert_eq!(q["ts"], "2025-12-01T09:12:33.000005Z");
    assert_eq!(q["action"]["detail"]["until"], "2025-12-01T10:12:33.250Z");
    assert_eq!(q["block"]["until"], "2025-12-01T10:12:33.250Z");
    let far: Value = serde_json::from_str(text.lines().nth(10).unwrap()).unwrap();
    assert_eq!(far["ts"], "9999-12-31T23:59:59.999Z");
    assert_eq!(far["block"]["until"], "+10000-01-01T00:00:00Z");
}

/// Timestamps in SecurityEvent JSON accept what chrono accepted (offsets,
/// `Z`, fractions) and normalize to UTC; rejections carry chrono's error
/// text through serde.
#[test]
fn security_event_json_timestamp_input_forms() {
    let text = std::fs::read_to_string(fixture("security_events.jsonl")).unwrap();
    let line = text.lines().next().unwrap();
    let with_ts = |ts: &str| line.replace("\"2025-12-01T09:12:33Z\"", &format!("\"{ts}\""));
    for (input, want) in [
        ("2025-12-01T18:12:33+09:00", "2025-12-01T09:12:33Z"),
        ("2025-12-01 09:12:33.5z", "2025-12-01T09:12:33.500Z"),
        (
            "2025-12-01T04:12:33.000001-0500",
            "2025-12-01T09:12:33.000001Z",
        ),
        ("2025-12-01T09:12:33UTC", "2025-12-01T09:12:33Z"),
    ] {
        let ev: shield_core::SecurityEvent = serde_json::from_str(&with_ts(input)).unwrap();
        let v: Value = serde_json::to_value(&ev).unwrap();
        assert_eq!(v["ts"], want, "{input}");
    }
    for (input, msg) in [
        ("2025-12-01", "premature end of input"),
        ("2025-13-01T09:12:33Z", "input is out of range"),
        ("2025-12-01T09:12:33", "premature end of input"),
        ("2025-12-01T09:12:33Zx", "trailing input"),
        ("yesterday", "input contains invalid characters"),
    ] {
        let err = serde_json::from_str::<shield_core::SecurityEvent>(&with_ts(input))
            .unwrap_err()
            .to_string();
        assert!(err.starts_with(msg), "{input}: {err}");
    }
    let err = serde_json::from_str::<shield_core::SecurityEvent>(
        &line.replace("\"2025-12-01T09:12:33Z\"", "12"),
    )
    .unwrap_err()
    .to_string();
    assert_eq!(
        err,
        "invalid type: integer `12`, expected an RFC 3339 formatted date and time string at line 1 column 52"
    );
}
