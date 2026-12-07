//! Generator of the golden timestamp fixtures in `tests/fixtures/time/`,
//! run with the chrono 0.4.45 based code (before the migration to `time`):
//!
//!   TIME_FIXTURES_OUT=crates/shield-core/tests/fixtures/time \
//!     cargo test -p shield-core --test gen_time_fixtures
//!
//! Without `TIME_FIXTURES_OUT` the test does nothing. The fixtures record
//! what chrono accepted / rejected (with its error message), the exact text
//! it produced, and the calendar arithmetic of the quota code.
use std::fmt::Write as _;
use std::path::PathBuf;

use chrono::{DateTime, Datelike, NaiveDate, TimeDelta, TimeZone, Utc};
use serde_json::{json, Value};
use shield_core::{
    Action, BlockInfo, Category, EventKind, Finding, Principal, SecurityEvent, Severity, Source,
    Stage,
};

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        // xorshift64*
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn range_i64(&mut self, lo: i64, hi: i64) -> i64 {
        let span = (hi as i128 - lo as i128 + 1) as u128;
        (lo as i128 + (self.next() as u128 % span) as i128) as i64
    }
}

fn write_lines(out: &std::path::Path, name: &str, rows: &[Value]) {
    let mut s = String::from("[\n");
    for (i, r) in rows.iter().enumerate() {
        if i > 0 {
            s.push_str(",\n");
        }
        s.push_str(&serde_json::to_string(r).unwrap());
    }
    s.push_str("\n]\n");
    std::fs::write(out.join(name), s).unwrap();
}

fn total_nanos(t: &DateTime<Utc>) -> i128 {
    t.timestamp() as i128 * 1_000_000_000 + t.timestamp_subsec_nanos() as i128
}

fn serde_str(t: &DateTime<Utc>) -> String {
    serde_json::to_value(t)
        .unwrap()
        .as_str()
        .unwrap()
        .to_string()
}

fn fmt_ms(t: &DateTime<Utc>) -> String {
    // shield_history::clock::fmt_ts
    t.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string()
}

const INTERESTING: &[&str] = &[
    "0",
    "1",
    "2",
    "5",
    "6",
    "9",
    "-",
    "+",
    ":",
    "::",
    ".",
    ",",
    "T",
    "t",
    " ",
    "  ",
    "Z",
    "z",
    "UTC",
    "utc",
    "\t",
    "\n",
    "\u{3000}",
    "\u{a0}",
    "\u{2212}",
    "é",
    "한",
    "_",
    "/",
    "00",
    "60",
    "99",
    "24",
    "12",
    "+09:00",
    "-05:30",
    ".123456789",
    ".1",
    "0000",
];

fn mutate(rng: &mut Rng, seed: &str) -> String {
    let mut s: Vec<char> = seed.chars().collect();
    for _ in 0..1 + rng.below(3) {
        let pos = if s.is_empty() {
            0
        } else {
            rng.below(s.len() + 1)
        };
        match rng.below(5) {
            0 if !s.is_empty() => {
                let p = pos.min(s.len() - 1);
                s.remove(p);
            }
            1 => {
                let ins: Vec<char> = INTERESTING[rng.below(INTERESTING.len())].chars().collect();
                for (i, c) in ins.into_iter().enumerate() {
                    s.insert(pos + i, c);
                }
            }
            2 if !s.is_empty() => {
                let p = pos.min(s.len() - 1);
                let rep: Vec<char> = INTERESTING[rng.below(INTERESTING.len())].chars().collect();
                s.splice(p..p + 1, rep);
            }
            3 if !s.is_empty() => {
                // replace a digit with another digit
                let digits: Vec<usize> = s
                    .iter()
                    .enumerate()
                    .filter(|(_, c)| c.is_ascii_digit())
                    .map(|(i, _)| i)
                    .collect();
                if !digits.is_empty() {
                    let p = digits[rng.below(digits.len())];
                    s[p] = char::from(b'0' + rng.below(10) as u8);
                }
            }
            _ => {
                if !s.is_empty() {
                    let cut = rng.below(s.len() + 1);
                    s.truncate(cut);
                }
            }
        }
    }
    s.into_iter().collect()
}

/// A mostly well-formed RFC 3339-ish string with random field values and
/// syntax variants (exercises value computation, not only rejection).
fn structured(rng: &mut Rng) -> String {
    let ws = |rng: &mut Rng| -> &'static str {
        match rng.below(12) {
            0 => " ",
            1 => "  ",
            _ => "",
        }
    };
    let mut s = String::new();
    match rng.below(10) {
        0 => write!(s, "+{}", rng.range_i64(0, 300_000)).unwrap(),
        1 => write!(s, "-{:04}", rng.range_i64(0, 300_000)).unwrap(),
        2 => write!(s, "{}", rng.range_i64(0, 9999)).unwrap(),
        _ => write!(s, "{:04}", rng.range_i64(1900, 2200)).unwrap(),
    }
    s.push_str(ws(rng));
    let two = |rng: &mut Rng, lo: i64, hi: i64| -> String {
        let v = rng.range_i64(lo, hi);
        if rng.below(8) == 0 {
            v.to_string()
        } else {
            format!("{v:02}")
        }
    };
    write!(s, "-{}", two(rng, 0, 13)).unwrap();
    s.push_str(ws(rng));
    write!(s, "-{}", two(rng, 0, 32)).unwrap();
    s.push(['T', 't', ' ', 'T', 'T'][rng.below(5)]);
    write!(s, "{}", two(rng, 0, 24)).unwrap();
    s.push_str(ws(rng));
    write!(s, ":{}", two(rng, 0, 60)).unwrap();
    s.push_str(ws(rng));
    write!(s, ":{}", two(rng, 0, 61)).unwrap();
    let frac = rng.below(14);
    if frac > 0 && rng.below(3) > 0 {
        s.push('.');
        for _ in 0..frac {
            s.push(char::from(b'0' + rng.below(10) as u8));
        }
    }
    s.push_str(ws(rng));
    match rng.below(10) {
        0 => s.push('Z'),
        1 => s.push('z'),
        2 => s.push_str(["UTC", "utc", "Utc"][rng.below(3)]),
        _ => {
            s.push(['+', '-', '\u{2212}', '+'][rng.below(4)]);
            write!(s, "{:02}", rng.range_i64(0, 25)).unwrap();
            s.push_str([":", "", " ", ":", ": "][rng.below(5)]);
            write!(s, "{:02}", rng.range_i64(0, 61)).unwrap();
        }
    }
    s.push_str(ws(rng));
    s
}

const RFC3339_SEEDS: &[&str] = &[
    "2026-12-01T09:12:33Z",
    "2026-12-01T09:12:33.120Z",
    "2026-12-01T09:12:33.123456+09:00",
    "2026-12-01 09:12:33.123456789-05:30",
    "2024-02-29t23:59:59.999999999z",
    "1970-01-01T00:00:00UTC",
    "2026-12-31T23:59:60Z",
    "+12345-06-07T08:09:10.5+01:00",
    "-0001-01-01T00:00:00Z",
    "2026-1-2T3:4:5+0900",
    " 2026 - 12 - 01T09 : 12 : 33 . 5 Z ",
    "9999-12-31T23:59:59.999999999Z",
];

const HANDPICKED_RFC3339: &[&str] = &[
    "",
    " ",
    "2026",
    "2026-12-01",
    "2026-12-01T",
    "2026-12-01T09",
    "2026-12-01T09:12",
    "2026-12-01T09:12Z",
    "2026-12-01T09:12:33",
    "2026-12-01T09:12:33Z",
    "2026-12-01t09:12:33z",
    "2026-12-01 09:12:33Z",
    "2026-12-01  09:12:33Z",
    "2026-12-01\t09:12:33Z",
    "2026-12-01_09:12:33Z",
    "2026-12-01 T09:12:33Z",
    "2026-12-01T 09:12:33Z",
    "2026-12-01T09:12:33 Z",
    "2026-12-01T09:12:33Z ",
    "2026-12-01T09:12:33Z\n",
    "2026-12-01T09:12:33Z\u{3000}",
    "\u{3000}2026-12-01T09:12:33Z",
    "\u{a0}2026-12-01T09:12:33Z",
    "2026-12-01T09:12:33Zjunk",
    "2026-12-01T09:12:33Z Z",
    "2026-12-01T09:12:33ZZ",
    "2026-12-01T09:12:33UTC",
    "2026-12-01T09:12:33utc",
    "2026-12-01T09:12:33 UTC",
    "2026-12-01T09:12:33UT",
    "2026-12-01T09:12:33GMT",
    "2026-12-01T09:12:33+00:00",
    "2026-12-01T09:12:33-00:00",
    "2026-12-01T09:12:33+0000",
    "2026-12-01T09:12:33+00",
    "2026-12-01T09:12:33+0",
    "2026-12-01T09:12:33+",
    "2026-12-01T09:12:33+09:00",
    "2026-12-01T09:12:33+09:30",
    "2026-12-01T09:12:33-09:30",
    "2026-12-01T09:12:33\u{2212}09:30",
    "2026-12-01T09:12:33+0930",
    "2026-12-01T09:12:33+09 30",
    "2026-12-01T09:12:33+09: 30",
    "2026-12-01T09:12:33+09 :30",
    "2026-12-01T09:12:33+09::30",
    "2026-12-01T09:12:33+09:3",
    "2026-12-01T09:12:33+09:60",
    "2026-12-01T09:12:33+09:59",
    "2026-12-01T09:12:33+09:5x",
    "2026-12-01T09:12:33+9:00",
    "2026-12-01T09:12:33+099:00",
    "2026-12-01T09:12:33+23:59",
    "2026-12-01T09:12:33-23:59",
    "2026-12-01T09:12:33+24:00",
    "2026-12-01T09:12:33-24:00",
    "2026-12-01T09:12:33+99:59",
    "2026-12-01T09:12:33+09:00:00",
    "2026-12-01T09:12:33+09:00 ",
    "2026-12-01T09:12:33+09:00x",
    "2026-12-01T09:12:33.Z",
    "2026-12-01T09:12:33.",
    "2026-12-01T09:12:33,5Z",
    "2026-12-01T09:12:33.1Z",
    "2026-12-01T09:12:33.12Z",
    "2026-12-01T09:12:33.123Z",
    "2026-12-01T09:12:33.1234Z",
    "2026-12-01T09:12:33.12345Z",
    "2026-12-01T09:12:33.123456Z",
    "2026-12-01T09:12:33.1234567Z",
    "2026-12-01T09:12:33.12345678Z",
    "2026-12-01T09:12:33.123456789Z",
    "2026-12-01T09:12:33.1234567891Z",
    "2026-12-01T09:12:33.123456789123456789123Z",
    "2026-12-01T09:12:33.000000001Z",
    "2026-12-01T09:12:33.000000000Z",
    "2026-12-01T09:12:33.100Z",
    "2026-12-01T09:12:33.120000Z",
    "2026-12-01T09:12:33. 5Z",
    "2026-12-01T09:12:33 .5Z",
    "2026-12-01T09:12:33.5 Z",
    "2026-12-01T24:00:00Z",
    "2026-12-01T23:60:00Z",
    "2026-12-01T23:59:60Z",
    "2026-12-31T23:59:60Z",
    "2026-12-31T23:59:60.5Z",
    "2026-12-31T23:59:60.999999999Z",
    "2027-01-01T08:59:60+09:00",
    "2026-12-01T12:30:60Z",
    "2026-12-01T23:59:61Z",
    "2026-12-01T23:59:99Z",
    "2026-12-01T9:2:3Z",
    "2026-12-01T009:12:33Z",
    "2026-12-01T09:012:33Z",
    "2026-12-01T09:12:033Z",
    "2026-12-1T09:12:33Z",
    "2026-1-01T09:12:33Z",
    "26-12-01T09:12:33Z",
    "1-1-1T1:1:1Z",
    "0-1-1T0:0:0Z",
    "0000-01-01T00:00:00Z",
    "20260-12-01T09:12:33Z",
    "+2026-12-01T09:12:33Z",
    "+02026-12-01T09:12:33Z",
    "+10000-01-01T00:00:00Z",
    "+12345-06-07T08:09:10Z",
    "+99999-12-31T23:59:59Z",
    "+262141-12-31T23:59:59.999999999Z",
    "+262142-12-31T23:59:59.999999999Z",
    "+262142-12-31T23:59:59.999999999-01:00",
    "+262142-12-31T23:59:59.999999999+01:00",
    "+262143-01-01T00:00:00Z",
    "+999999-01-01T00:00:00Z",
    "+2147483647-01-01T00:00:00Z",
    "+2147483648-01-01T00:00:00Z",
    "+9223372036854775807-01-01T00:00:00Z",
    "+9223372036854775808-01-01T00:00:00Z",
    "+99999999999999999999-01-01T00:00:00Z",
    "-1-01-01T00:00:00Z",
    "-0001-01-01T00:00:00Z",
    "-9999-12-31T23:59:59Z",
    "-10000-01-01T00:00:00Z",
    "-262143-01-01T00:00:00Z",
    "-262143-01-01T00:00:00+01:00",
    "-262143-01-01T00:00:00-01:00",
    "-262144-12-31T23:59:59Z",
    "-2147483648-01-01T00:00:00Z",
    "-2147483649-01-01T00:00:00Z",
    "--2026-12-01T09:12:33Z",
    "+-2026-12-01T09:12:33Z",
    "-",
    "+",
    "2026-02-28T00:00:00Z",
    "2026-02-29T00:00:00Z",
    "2024-02-29T00:00:00Z",
    "2100-02-29T00:00:00Z",
    "2000-02-29T00:00:00Z",
    "2026-04-31T00:00:00Z",
    "2026-13-01T00:00:00Z",
    "2026-00-01T00:00:00Z",
    "2026-12-32T00:00:00Z",
    "2026-12-00T00:00:00Z",
    "2026-13-01Tgarbage",
    "2026-02-30T00:00:00Zjunk",
    "2026-02-30T25:00:00Z",
    "2026-02-30T00:00:00+24:00",
    "2026 -12-01T09:12:33Z",
    "2026- 12-01T09:12:33Z",
    "2026 - 12 - 01T09 : 12 : 33Z",
    "2026-12-01T09 :12:33Z",
    "2026-12-01T09: 12:33Z",
    "2026/12/01T09:12:33Z",
    "2026-12-01T09.12.33Z",
    "２０２６-12-01T09:12:33Z",
    "2026-12-01T09:12:33é",
    "2026-12-01T09:12:33+é",
    "2026-12-01T09:12:33+0é:00",
    "2026-12-01T09:12:33+09:é",
    "é2026-12-01T09:12:33Z",
    "2026-12-01é09:12:33Z",
    "한2026-12-01T09:12:33Z",
    "2026-12-01T09:12:33.５Z",
    "2026-12-01T09:12:33\u{2212}",
    "2026-12-01T09:12:33\u{2212}0",
    "2026-12-01T09:12:33Zz",
    "1969-12-31T23:59:59.999999999Z",
    "1970-01-01T00:00:00Z",
    "1677-09-21T00:12:43.145224191Z",
    "2262-04-11T23:47:16.854775808Z",
    "9999-12-31T23:59:59.999999999Z",
    "9999-12-31T23:59:59.999999999-23:59",
    "0000-01-01T00:00:00+23:59",
];

const DATE_SEEDS: &[&str] = &[
    "2026-12-01",
    "2024-02-29",
    "+12345-06-07",
    "-0001-01-01",
    " 2026 - 1 - 2 ",
];

const HANDPICKED_DATE: &[&str] = &[
    "",
    "2026",
    "2026-12",
    "2026-12-01",
    "2026-12-01 ",
    " 2026-12-01",
    "2026-12-01\n",
    "2026-12-01T",
    "2026-12-01T00:00:00Z",
    "2026-12-01x",
    "2026-1-1",
    "26-1-1",
    "2026-02-29",
    "2024-02-29",
    "2026-13-01",
    "2026-12-32",
    "2026-00-10",
    "+2026-12-01",
    "+12345-01-01",
    "+262142-12-31",
    "+262143-01-01",
    "-262143-01-01",
    "-262144-12-31",
    "-0001-12-31",
    "0000-01-01",
    "20260-01-01",
    "2026 - 12 - 01",
    "2026/12/01",
    "\u{3000}2026-12-01\u{3000}",
];

fn rfc3339_case(s: &str) -> Value {
    match s.parse::<DateTime<Utc>>() {
        Ok(t) => json!({
            "in": s,
            "nanos": total_nanos(&t).to_string(),
            "rfc3339": serde_str(&t),
            "millis_fmt": fmt_ms(&t),
            "leap": t.timestamp_subsec_nanos() >= 1_000_000_000,
        }),
        Err(e) => json!({ "in": s, "err": e.to_string() }),
    }
}

fn date_case(s: &str) -> Value {
    match s.parse::<NaiveDate>() {
        Ok(d) => json!({
            "in": s,
            "days": (d - NaiveDate::from_ymd_opt(1970, 1, 1).unwrap()).num_days(),
            "display": serde_json::to_value(d).unwrap(),
        }),
        Err(e) => json!({ "in": s, "err": e.to_string() }),
    }
}

fn format_case(secs: i64, nanos: u32) -> Option<Value> {
    let t = DateTime::<Utc>::from_timestamp(secs, nanos)?;
    Some(json!({
        "secs": secs,
        "nanos": nanos,
        "rfc3339": serde_str(&t),
        "millis_fmt": fmt_ms(&t),
        "unix_ms": t.timestamp_millis(),
        "date": serde_json::to_value(t.date_naive()).unwrap(),
    }))
}

/// `ApiError::quota_exceeded` and `quota::today` / `month_of` (chrono code
/// as of commit ef0f06a), evaluated at a fixed instant.
fn calendar_case(secs: i64, nanos: u32) -> Option<Value> {
    let now = DateTime::<Utc>::from_timestamp(secs, nanos)?;
    let today = now.date_naive();
    let month = today.with_day(1).unwrap_or(today);
    let retry = |next_day: Option<NaiveDate>| {
        let next = next_day
            .and_then(|d| d.and_hms_opt(0, 0, 0))
            .map(|t| t.and_utc());
        next.map_or(3600, |t| (t - now).num_seconds().max(1) as u64)
    };
    let daily = retry(today.checked_add_days(chrono::Days::new(1)));
    let monthly = retry(
        today
            .with_day(1)
            .and_then(|d| d.checked_add_months(chrono::Months::new(1))),
    );
    Some(json!({
        "secs": secs,
        "nanos": nanos,
        "today": serde_json::to_value(today).unwrap(),
        "month": serde_json::to_value(month).unwrap(),
        "daily_retry_s": daily,
        "monthly_retry_s": monthly,
    }))
}

fn ts(secs: i64, nanos: u32) -> DateTime<Utc> {
    DateTime::<Utc>::from_timestamp(secs, nanos).unwrap()
}

fn event(i: usize, ts_: DateTime<Utc>, action: Action, block: Option<BlockInfo>) -> SecurityEvent {
    let mut src = Source::from_peer(format!("10.1.2.{i}").parse().unwrap());
    src.key_id = Some("team-a".into());
    src.user_id = i.is_multiple_of(2).then(|| format!("user-{i}"));
    let mut ev = SecurityEvent::new(EventKind::InboundBlocked, src, Stage::RequestPrompt, action)
        .with_severity(Severity::High)
        .with_request(
            uuid::Uuid::from_u128(0x0193_0000_0000_7000_8000_0000_0000_0000 + i as u128),
            "/v1/chat/completions",
        )
        .with_findings(vec![Finding::deterministic(
            "rules.injection",
            "r1",
            Category::PromptInjection,
        )
        .with_evidence("ignore previous")])
        .with_block(block);
    ev.id = uuid::Uuid::from_u128(0x0193_1111_2222_7333_8444_5555_6666_0000 + i as u128);
    ev.ts = ts_;
    ev
}

/// Events covering every serialized timestamp field (`ts`,
/// `action.detail.until`, `block.until`) with 0, 3, 6 and 9 fraction digits.
pub fn golden_events() -> Vec<SecurityEvent> {
    let base = 1_764_580_353; // 2025-12-01T09:12:33Z
    let mut v = Vec::new();
    for (i, nanos) in [
        0u32,
        120_000_000,
        123_456_000,
        123_456_789,
        1,
        100_000_000,
        999_999_999,
    ]
    .into_iter()
    .enumerate()
    {
        v.push(event(
            i,
            ts(base + i as i64, nanos),
            Action::Block { reason: "x".into() },
            None,
        ));
    }
    v.push(event(
        10,
        ts(base, 5_000),
        Action::Quarantine {
            target: Principal::Key("team-a".into()),
            level: 2,
            until: ts(base + 3600, 250_000_000),
        },
        Some(BlockInfo {
            target: Principal::Key("team-a".into()),
            level: 2,
            until: Some(ts(base + 3600, 250_000_000)),
            strike_count: 3,
        }),
    ));
    v.push(event(
        11,
        ts(base, 7),
        Action::Block {
            reason: "blocked by admin".into(),
        },
        Some(BlockInfo {
            target: Principal::Ip("10.9.9.9".parse().unwrap()),
            level: 1,
            until: None,
            strike_count: 0,
        }),
    ));
    // Far past / far future and pre-1970 sub-second values.
    v.push(event(12, ts(-1, 500_000_000), Action::Allow, None));
    v.push(event(
        13,
        ts(253_402_300_799, 999_000_000), // 9999-12-31T23:59:59.999Z
        Action::AllowWithAlert,
        Some(BlockInfo {
            target: Principal::User("u".into()),
            level: 9,
            until: Some(ts(253_402_300_800, 0)), // +10000-01-01
            strike_count: 1,
        }),
    ));
    v
}

#[test]
fn generate() {
    let Ok(out) = std::env::var("TIME_FIXTURES_OUT") else {
        return;
    };
    let out = PathBuf::from(out);
    std::fs::create_dir_all(&out).unwrap();

    // ---- RFC 3339 parsing (serde Deserialize of DateTime<Utc> == FromStr).
    let mut rows: Vec<Value> = HANDPICKED_RFC3339.iter().map(|s| rfc3339_case(s)).collect();
    let mut rng = Rng(0x5eed_0000_c0de_0001);
    for _ in 0..4000 {
        let seed = RFC3339_SEEDS[rng.below(RFC3339_SEEDS.len())];
        rows.push(rfc3339_case(&mutate(&mut rng, seed)));
    }
    for _ in 0..3000 {
        rows.push(rfc3339_case(&structured(&mut rng)));
    }
    write_lines(&out, "parse_rfc3339.json", &rows);

    // ---- NaiveDate parsing (quota-state.json).
    let mut rows: Vec<Value> = HANDPICKED_DATE.iter().map(|s| date_case(s)).collect();
    for _ in 0..1500 {
        let seed = DATE_SEEDS[rng.below(DATE_SEEDS.len())];
        rows.push(date_case(&mutate(&mut rng, seed)));
    }
    write_lines(&out, "parse_date.json", &rows);

    // ---- Formatting (serde / AutoSi, fixed-width millis, unix ms, date).
    let min = DateTime::<Utc>::MIN_UTC;
    let max = DateTime::<Utc>::MAX_UTC;
    let mut rows = Vec::new();
    let nanos_set = [
        0u32,
        1,
        10,
        999,
        1_000,
        1_001,
        10_000,
        999_000,
        1_000_000,
        1_000_001,
        100_000_000,
        120_000_000,
        123_000_000,
        123_400_000,
        123_450_000,
        123_456_000,
        123_456_700,
        123_456_780,
        123_456_789,
        999_999_000,
        999_999_999,
    ];
    let secs_set = [
        0i64,
        -1,
        1,
        86_399,
        -86_400,
        1_764_580_353,
        951_782_400,      // 2000-03-01
        4_102_444_800,    // 2100-01-01
        -62_135_596_800,  // 0001-01-01
        -62_167_219_200,  // 0000-01-01
        -62_167_219_201,  // -0001-12-31T23:59:59
        -30_610_224_000,  // 1000-01-01
        -30_610_224_001,  // 0999-12-31T23:59:59
        253_402_300_799,  // 9999-12-31T23:59:59
        253_402_300_800,  // +10000-01-01
        -377_705_116_800, // -9999-01-01
        -377_705_116_801, // -10000-12-31T23:59:59
        min.timestamp(),
        max.timestamp(),
    ];
    for &s in &secs_set {
        for &n in &nanos_set {
            rows.extend(format_case(s, n));
        }
    }
    for _ in 0..1500 {
        let s = rng.range_i64(min.timestamp(), max.timestamp());
        let n = match rng.below(4) {
            0 => nanos_set[rng.below(nanos_set.len())],
            1 => (rng.below(1000) * 1_000_000) as u32,
            2 => (rng.below(1_000_000) * 1000) as u32,
            _ => rng.below(1_000_000_000) as u32,
        };
        rows.extend(format_case(s, n));
    }
    write_lines(&out, "format.json", &rows);

    // ---- Unix milliseconds -> DateTime (shield_history::clock::from_ms).
    let mut rows = Vec::new();
    let min_ms = min.timestamp_millis();
    let max_ms = max.timestamp_millis();
    let mut ms_set = vec![
        0i64,
        -1,
        1,
        999,
        -999,
        -1000,
        -1001,
        1_764_580_353_120,
        i64::MIN,
        i64::MAX,
        i64::MIN + 1,
        min_ms,
        min_ms - 1,
        min_ms + 1,
        max_ms,
        max_ms - 1,
        max_ms + 1,
    ];
    for _ in 0..500 {
        ms_set.push(rng.range_i64(min_ms - 10, max_ms + 10));
    }
    for ms in ms_set {
        let t = Utc.timestamp_millis_opt(ms).single();
        let d = t.unwrap_or_default();
        rows.push(json!({
            "ms": ms,
            "valid": t.is_some(),
            "rfc3339": serde_str(&d),
            "millis_fmt": fmt_ms(&d),
            "back_ms": d.timestamp_millis(),
        }));
    }
    write_lines(&out, "from_ms.json", &rows);

    // ---- Range limits and std::time::Duration conversion.
    let delta_max = TimeDelta::MAX;
    let mut from_std = Vec::new();
    let max_s = delta_max.num_seconds() as u64;
    for (s, n) in [
        (0u64, 0u32),
        (1, 1),
        (86_400, 0),
        (max_s - 1, 999_999_999),
        (max_s, 0),
        (max_s, 807_000_000),
        (max_s, 807_000_001),
        (max_s, 999_999_999),
        (max_s + 1, 0),
        (i64::MAX as u64, 0),
        (u64::MAX, 999_999_999),
    ] {
        let r = TimeDelta::from_std(std::time::Duration::new(s, n));
        from_std.push(json!({
            "secs": s.to_string(),
            "nanos": n,
            "ok": r.is_ok(),
            "millis": r.ok().map(|d| d.num_milliseconds().to_string()),
        }));
    }
    let limits = json!({
        "min": { "nanos": total_nanos(&min).to_string(), "rfc3339": serde_str(&min), "millis_fmt": fmt_ms(&min) },
        "max": { "nanos": total_nanos(&max).to_string(), "rfc3339": serde_str(&max), "millis_fmt": fmt_ms(&max) },
        "max_checked_add_1ns": max.checked_add_signed(TimeDelta::nanoseconds(1)).is_some(),
        "min_checked_sub_1ns": min.checked_sub_signed(TimeDelta::nanoseconds(1)).is_some(),
        "delta_max_millis": delta_max.num_milliseconds().to_string(),
        "from_std": from_std,
    });
    std::fs::write(
        out.join("limits.json"),
        serde_json::to_string_pretty(&limits).unwrap() + "\n",
    )
    .unwrap();

    // ---- Quota calendar (UTC midnight / first of next month).
    let mut rows = Vec::new();
    let mut cal = vec![
        (1_764_580_353i64, 0u32),
        (1_764_633_599, 999_999_999), // 2025-12-01T23:59:59.999999999
        (1_764_633_599, 500_000_000),
        (1_764_633_599, 0),
        (1_764_633_600, 0),           // 2025-12-02T00:00:00
        (1_767_225_599, 999_999_999), // 2025-12-31T23:59:59.999999999
        (1_767_225_600, 0),           // 2026-01-01
        (1_709_164_800, 0),           // 2024-02-29
        (1_709_251_199, 999_000_000), // 2024-02-29T23:59:59.999
        (1_738_367_999, 0),           // 2025-01-31T23:59:59
        (4_107_456_000, 0),           // 2100-02-28
        (951_782_399, 0),             // 2000-02-29T23:59:59
        (0, 0),
        (-1, 999_999_999),
        (253_402_300_799, 999_999_999), // 9999-12-31T23:59:59.999999999
        (253_400_000_000, 0),
        (max.timestamp(), 999_999_999),
        (max.timestamp() - 86_400 * 20, 0),
        (min.timestamp(), 0),
    ];
    for _ in 0..300 {
        cal.push((
            rng.range_i64(946_684_800, 4_102_444_800),
            rng.below(1_000_000_000) as u32,
        ));
    }
    for (s, n) in cal {
        rows.extend(calendar_case(s, n));
    }
    write_lines(&out, "quota_calendar.json", &rows);

    // ---- SecurityEvent JSON (serde) and BlockInfo / Action fragments.
    let mut s = String::new();
    for ev in golden_events() {
        writeln!(s, "{}", serde_json::to_string(&ev).unwrap()).unwrap();
    }
    std::fs::write(out.join("security_events.jsonl"), s).unwrap();
}
