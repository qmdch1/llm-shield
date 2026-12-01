use std::fmt;
use std::time::Duration;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Parses `30s`, `10m`, `1h`, `7d` (also plain seconds like `45`).
pub fn parse_duration(s: &str) -> Result<Duration, String> {
    let s = s.trim();
    let split = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let (num, unit) = s.split_at(split);
    let n: u64 = num
        .parse()
        .map_err(|_| format!("invalid duration: {s:?}"))?;
    let secs = match unit.trim() {
        "" | "s" => n,
        "m" => n * 60,
        "h" => n * 3600,
        "d" => n * 86400,
        other => return Err(format!("invalid duration unit {other:?} in {s:?}")),
    };
    Ok(Duration::from_secs(secs))
}

/// A duration written as a human string (`10m`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DurationSpec(pub Duration);

impl<'de> Deserialize<'de> for DurationSpec {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        parse_duration(&s)
            .map(DurationSpec)
            .map_err(serde::de::Error::custom)
    }
}

impl Serialize for DurationSpec {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&format!("{}s", self.0.as_secs()))
    }
}

/// One step of the auto-block escalation ladder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EscalationStep {
    For(Duration),
    /// Indefinite; requires manual release.
    Manual,
}

impl fmt::Display for EscalationStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EscalationStep::For(d) => write!(f, "{}s", d.as_secs()),
            EscalationStep::Manual => f.write_str("manual"),
        }
    }
}

impl<'de> Deserialize<'de> for EscalationStep {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        if s == "manual" {
            return Ok(EscalationStep::Manual);
        }
        parse_duration(&s)
            .map(EscalationStep::For)
            .map_err(serde::de::Error::custom)
    }
}

impl Serialize for EscalationStep {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}
