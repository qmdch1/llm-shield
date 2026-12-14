//! UTC timestamps (on top of the `time` crate) with the text formats,
//! parsing rules and value range of the chrono 0.4 based code they replace,
//! so history databases, signed checkpoints, persisted state files,
//! webhooks, the admin API and configuration files keep their exact form.
//!
//! - [`Rfc3339`] / [`serde_rfc3339`]: RFC 3339 in UTC with `Z` and 0, 3, 6
//!   or 9 fraction digits (the fewest that represent the value exactly),
//!   e.g. `2026-12-01T09:12:33Z`, `2026-12-01T09:12:33.120Z`. Years outside
//!   `0..=9999` get an explicit sign (`+10000-01-01T00:00:00Z`).
//! - [`Millis`]: fixed-width text with milliseconds (truncated), e.g.
//!   `2026-12-01T09:12:33.120Z`. History rows, checkpoints and webhook
//!   `occurred_at` use it; for years 1000..=9999 it sorts like the instant.
//! - [`parse_rfc3339`]: the relaxed RFC 3339 grammar chrono's `FromStr` /
//!   serde accepted (`T`, `t` or space separator, `Z` / `z` / `UTC` / any
//!   case, `+09:00`, `+0900`, `+09 00`, U+2212 minus, 1-2 digit fields,
//!   whitespace between fields, trailing whitespace, signed years, up to
//!   nine fraction digits with more ignored), with chrono's error kinds
//!   and messages. A leap second (`:60`) is accepted where chrono accepted
//!   it and becomes the instant chrono's unix timestamp gave it: the start
//!   of the following second plus the fraction.
//! - [`MIN`] ..= [`MAX`]: chrono's range (years -262143 ..= 262142).
//!   Parsing rejects instants outside it, [`from_unix_millis`] returns
//!   `None` for them and the `checked_*` / `saturating_*` helpers stay
//!   inside it, so every value round-trips through unix milliseconds.

use std::fmt;

use serde::de::{self, Deserializer, Visitor};
use serde::{Deserialize, Serialize, Serializer};

pub use time::{Date, Month, SignedDuration, Time, UtcDateTime};

const fn date(year: i32, month: Month, day: u8) -> Date {
    match Date::from_calendar_date(year, month, day) {
        Ok(d) => d,
        Err(_) => panic!("invalid date constant"),
    }
}

/// Earliest supported date (chrono's `NaiveDate::MIN`).
pub const MIN_DATE: Date = date(-262_143, Month::January, 1);
/// Latest supported date (chrono's `NaiveDate::MAX`).
pub const MAX_DATE: Date = date(262_142, Month::December, 31);
/// Earliest supported instant: `-262143-01-01T00:00:00Z`.
pub const MIN: UtcDateTime = UtcDateTime::new(MIN_DATE, Time::MIDNIGHT);
/// Latest supported instant: `+262142-12-31T23:59:59.999999999Z`.
pub const MAX: UtcDateTime = UtcDateTime::new(MAX_DATE, Time::MAX);

/// Longest duration a `std::time::Duration` converts to ([`duration_from_std`]):
/// `i64::MAX` milliseconds, chrono's `TimeDelta::MAX`.
pub const MAX_DURATION: SignedDuration =
    SignedDuration::new(i64::MAX / 1000, (i64::MAX % 1000) as i32 * 1_000_000);

/// True when `d` is inside [`MIN_DATE`] ..= [`MAX_DATE`].
pub fn date_in_range(d: Date) -> bool {
    (MIN_DATE..=MAX_DATE).contains(&d)
}

fn in_range(t: UtcDateTime) -> Option<UtcDateTime> {
    (MIN..=MAX).contains(&t).then_some(t)
}

/// `t + d`, `None` outside [`MIN`] ..= [`MAX`].
pub fn checked_add(t: UtcDateTime, d: SignedDuration) -> Option<UtcDateTime> {
    t.checked_add(d).and_then(in_range)
}

/// `t - d`, `None` outside [`MIN`] ..= [`MAX`].
pub fn checked_sub(t: UtcDateTime, d: SignedDuration) -> Option<UtcDateTime> {
    t.checked_sub(d).and_then(in_range)
}

/// `t + d`, clamped to [`MIN`] ..= [`MAX`] (never panics).
pub fn saturating_add(t: UtcDateTime, d: SignedDuration) -> UtcDateTime {
    t.saturating_add(d).clamp(MIN, MAX)
}

/// `t - d`, clamped to [`MIN`] ..= [`MAX`] (never panics).
pub fn saturating_sub(t: UtcDateTime, d: SignedDuration) -> UtcDateTime {
    t.saturating_sub(d).clamp(MIN, MAX)
}

/// Unix time in milliseconds, rounded down (chrono's `timestamp_millis`).
pub fn unix_millis(t: UtcDateTime) -> i64 {
    t.unix_timestamp_nanos().div_euclid(1_000_000) as i64
}

/// The instant `ms` unix milliseconds after the epoch; `None` outside
/// [`MIN`] ..= [`MAX`].
pub fn from_unix_millis(ms: i64) -> Option<UtcDateTime> {
    UtcDateTime::from_unix_timestamp_nanos(i128::from(ms) * 1_000_000)
        .ok()
        .and_then(in_range)
}

/// A `std::time::Duration` as a signed duration; `None` above
/// [`MAX_DURATION`] (chrono's `TimeDelta::from_std`).
pub fn duration_from_std(d: std::time::Duration) -> Option<SignedDuration> {
    let secs = i64::try_from(d.as_secs()).ok()?;
    let nanos = d.subsec_nanos() as i32;
    let max = MAX_DURATION;
    if secs > max.whole_seconds()
        || (secs == max.whole_seconds() && nanos > max.subsec_nanoseconds())
    {
        return None;
    }
    Some(SignedDuration::new(secs, nanos))
}

/// A signed duration as a `std::time::Duration`; `None` when negative.
pub fn duration_to_std(d: SignedDuration) -> Option<std::time::Duration> {
    std::time::Duration::try_from(d).ok()
}

// ------------------------------------------------------------ formatting

fn write_two(f: &mut fmt::Formatter<'_>, v: u8) -> fmt::Result {
    write!(f, "{v:02}")
}

/// Four digits for years 0..=9999, otherwise an explicit sign and at least
/// four digits (ISO 8601 expanded years).
fn write_year(f: &mut fmt::Formatter<'_>, year: i32) -> fmt::Result {
    if (0..=9999).contains(&year) {
        write!(f, "{year:04}")
    } else {
        write!(f, "{year:+05}")
    }
}

fn write_date(f: &mut fmt::Formatter<'_>, d: Date) -> fmt::Result {
    write_year(f, d.year())?;
    f.write_str("-")?;
    write_two(f, d.month() as u8)?;
    f.write_str("-")?;
    write_two(f, d.day())
}

fn write_date_time(f: &mut fmt::Formatter<'_>, t: UtcDateTime) -> fmt::Result {
    write_date(f, t.date())?;
    f.write_str("T")?;
    write_two(f, t.hour())?;
    f.write_str(":")?;
    write_two(f, t.minute())?;
    f.write_str(":")?;
    write_two(f, t.second())
}

/// RFC 3339 text of an instant (see the module docs); `Display`,
/// `Serialize` and `Deserialize` (with [`parse_rfc3339`]). `Debug` prints
/// the same text (as chrono's `Debug` of `DateTime<Utc>` did, e.g. in log
/// fields).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Rfc3339(pub UtcDateTime);

impl fmt::Display for Rfc3339 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_date_time(f, self.0)?;
        let nano = self.0.nanosecond();
        if nano == 0 {
        } else if nano.is_multiple_of(1_000_000) {
            write!(f, ".{:03}", nano / 1_000_000)?;
        } else if nano.is_multiple_of(1_000) {
            write!(f, ".{:06}", nano / 1_000)?;
        } else {
            write!(f, ".{nano:09}")?;
        }
        f.write_str("Z")
    }
}

/// Fixed-width text with milliseconds (see the module docs).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Millis(pub UtcDateTime);

impl fmt::Display for Millis {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_date_time(f, self.0)?;
        write!(f, ".{:03}Z", self.0.millisecond())
    }
}

/// `YYYY-MM-DD` text of a date (years outside 0..=9999 signed).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DateText(pub Date);

impl fmt::Display for DateText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_date(f, self.0)
    }
}

macro_rules! debug_as_display {
    ($($t:ty),*) => {$(
        impl fmt::Debug for $t {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Display::fmt(self, f)
            }
        }
    )*};
}
debug_as_display!(Rfc3339, Millis, DateText);

/// [`Rfc3339`] text of `t`.
pub fn format_rfc3339(t: UtcDateTime) -> String {
    Rfc3339(t).to_string()
}

/// [`Millis`] text of `t`.
pub fn format_millis(t: UtcDateTime) -> String {
    Millis(t).to_string()
}

// ------------------------------------------------------------ parsing

/// Why a timestamp did not parse; displays chrono's messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParseError(ParseErrorKind);

/// Kind of a [`ParseError`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ParseErrorKind {
    /// A field, the date or the offset is out of range.
    OutOfRange,
    /// The instant is outside [`MIN`] ..= [`MAX`] after applying the offset.
    Impossible,
    /// Invalid characters.
    Invalid,
    /// Input ended early.
    TooShort,
    /// Characters after a complete value.
    TooLong,
}

impl ParseError {
    pub fn kind(&self) -> ParseErrorKind {
        self.0
    }
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.0 {
            ParseErrorKind::OutOfRange => "input is out of range",
            ParseErrorKind::Impossible => "no possible date and time matching input",
            ParseErrorKind::Invalid => "input contains invalid characters",
            ParseErrorKind::TooShort => "premature end of input",
            ParseErrorKind::TooLong => "trailing input",
        })
    }
}

impl std::error::Error for ParseError {}

const OUT_OF_RANGE: ParseError = ParseError(ParseErrorKind::OutOfRange);
const IMPOSSIBLE: ParseError = ParseError(ParseErrorKind::Impossible);
const INVALID: ParseError = ParseError(ParseErrorKind::Invalid);
const TOO_SHORT: ParseError = ParseError(ParseErrorKind::TooShort);
const TOO_LONG: ParseError = ParseError(ParseErrorKind::TooLong);

type PResult<'a, T> = Result<(&'a str, T), ParseError>;

/// A non-negative number of `min..=max` ASCII digits; more digits are left
/// unconsumed; no digit at all is an error; overflowing `i64` is out of
/// range.
fn number(s: &str, min: usize, max: usize) -> PResult<'_, i64> {
    let bytes = s.as_bytes();
    if bytes.len() < min {
        return Err(TOO_SHORT);
    }
    let mut n = 0i64;
    for (i, &c) in bytes.iter().take(max).enumerate() {
        if !c.is_ascii_digit() {
            return if i < min {
                Err(INVALID)
            } else {
                Ok((&s[i..], n))
            };
        }
        n = n
            .checked_mul(10)
            .and_then(|n| n.checked_add(i64::from(c - b'0')))
            .ok_or(OUT_OF_RANGE)?;
    }
    Ok((&s[max.min(bytes.len())..], n))
}

/// A numeric field: leading whitespace skipped; a signed field takes any
/// number of digits after an explicit `+` / `-`, else at most `width`.
fn numeric(s: &str, signed: bool, width: usize) -> PResult<'_, i64> {
    let s = s.trim_start();
    if signed {
        if let Some(rest) = s.strip_prefix('-') {
            let (s, v) = number(rest, 1, usize::MAX)?;
            return Ok((s, 0i64.checked_sub(v).ok_or(OUT_OF_RANGE)?));
        }
        if let Some(rest) = s.strip_prefix('+') {
            return number(rest, 1, usize::MAX);
        }
    }
    number(s, 1, width)
}

fn literal<'a>(s: &'a str, lit: &str) -> Result<&'a str, ParseError> {
    if s.len() < lit.len() {
        return Err(TOO_SHORT);
    }
    s.strip_prefix(lit).ok_or(INVALID)
}

/// One to nine fraction digits as nanoseconds; further digits are skipped.
fn nanosecond(s: &str) -> PResult<'_, u32> {
    let len = s.len();
    let (s, v) = number(s, 1, 9)?;
    const SCALE: [i64; 10] = [
        0,
        100_000_000,
        10_000_000,
        1_000_000,
        100_000,
        10_000,
        1_000,
        100,
        10,
        1,
    ];
    let v = (v * SCALE[len - s.len()]) as u32;
    Ok((s.trim_start_matches(|c: char| c.is_ascii_digit()), v))
}

/// `Z` / `z`, or a sign (`+`, `-`, U+2212) with two hour digits, any run of
/// colons / whitespace and two minute digits (`00..=59`). Seconds east.
fn timezone_offset(mut s: &str) -> PResult<'_, i32> {
    if let Some(b'Z' | b'z') = s.as_bytes().first() {
        return Ok((&s[1..], 0));
    }
    let digits = |s: &str| -> Result<(u8, u8), ParseError> {
        match s.as_bytes() {
            [a, b, ..] => Ok((*a, *b)),
            _ => Err(TOO_SHORT),
        }
    };
    let negative = match s.chars().next() {
        Some('+') => false,
        Some('-') | Some('\u{2212}') => true,
        Some(_) => return Err(INVALID),
        None => return Err(TOO_SHORT),
    };
    s = &s[s.chars().next().map_or(0, char::len_utf8)..];
    let hours = match digits(s)? {
        (h1 @ b'0'..=b'9', h2 @ b'0'..=b'9') => i32::from((h1 - b'0') * 10 + (h2 - b'0')),
        _ => return Err(INVALID),
    };
    s = s[2..].trim_start_matches(|c: char| c == ':' || c.is_whitespace());
    let minutes = match digits(s)? {
        (m1 @ b'0'..=b'5', m2 @ b'0'..=b'9') => i32::from((m1 - b'0') * 10 + (m2 - b'0')),
        (b'6'..=b'9', b'0'..=b'9') => return Err(OUT_OF_RANGE),
        _ => return Err(INVALID),
    };
    let seconds = hours * 3600 + minutes * 60;
    Ok((&s[2..], if negative { -seconds } else { seconds }))
}

/// `year - month - day` (whitespace allowed around the dashes).
fn date_fields(s: &str) -> PResult<'_, (i32, u8, u8)> {
    let (s, year) = numeric(s, true, 4)?;
    let year = i32::try_from(year).map_err(|_| OUT_OF_RANGE)?;
    let s = literal(s.trim_start(), "-")?;
    let (s, month) = numeric(s, false, 2)?;
    if !(1..=12).contains(&month) {
        return Err(OUT_OF_RANGE);
    }
    let s = literal(s.trim_start(), "-")?;
    let (s, day) = numeric(s, false, 2)?;
    if !(1..=31).contains(&day) {
        return Err(OUT_OF_RANGE);
    }
    Ok((s, (year, month as u8, day as u8)))
}

/// `hour : minute : second [.fraction]` plus trailing whitespace. The
/// second may be 60 (leap second).
fn time_fields(s: &str) -> PResult<'_, (u8, u8, u8, u32)> {
    let (s, hour) = numeric(s, false, 2)?;
    if !(0..=23).contains(&hour) {
        return Err(OUT_OF_RANGE);
    }
    let s = literal(s.trim_start(), ":")?;
    let (s, minute) = numeric(s, false, 2)?;
    if !(0..=59).contains(&minute) {
        return Err(OUT_OF_RANGE);
    }
    let s = literal(s.trim_start(), ":")?;
    let (mut s, second) = numeric(s, false, 2)?;
    if !(0..=60).contains(&second) {
        return Err(OUT_OF_RANGE);
    }
    let mut nano = 0;
    if let Some(rest) = s.strip_prefix('.') {
        (s, nano) = nanosecond(rest)?;
    }
    Ok((
        s.trim_start(),
        (hour as u8, minute as u8, second as u8, nano),
    ))
}

/// The calendar date, `OUT_OF_RANGE` when it does not exist or is outside
/// [`MIN_DATE`] ..= [`MAX_DATE`].
fn calendar_date(year: i32, month: u8, day: u8) -> Result<Date, ParseError> {
    let month = Month::try_from(month).map_err(|_| OUT_OF_RANGE)?;
    Date::from_calendar_date(year, month, day)
        .ok()
        .filter(|d| date_in_range(*d))
        .ok_or(OUT_OF_RANGE)
}

/// Parses an RFC 3339 timestamp (relaxed, see the module docs) into UTC.
pub fn parse_rfc3339(s: &str) -> Result<UtcDateTime, ParseError> {
    let (s, (year, month, day)) = date_fields(s)?;
    let s = match s.as_bytes().first() {
        Some(b't' | b'T' | b' ') => &s[1..],
        Some(_) => return Err(INVALID),
        None => return Err(TOO_SHORT),
    };
    let (s, (hour, minute, second, nano)) = time_fields(s)?;
    let s = s.trim_start();
    let (s, offset) = if s.len() >= 3 && s.as_bytes()[..3].eq_ignore_ascii_case(b"UTC") {
        (&s[3..], 0)
    } else {
        timezone_offset(s)?
    };
    if !s.trim_start().is_empty() {
        return Err(TOO_LONG);
    }
    let local_date = calendar_date(year, month, day)?;
    if offset.abs() >= 86_400 {
        return Err(OUT_OF_RANGE);
    }
    // A leap second is second 59 with a fraction of one second or more.
    let (second, frac) = if second == 60 {
        (59, 1_000_000_000 + nano)
    } else {
        (second, nano)
    };
    let local_secs = i32::from(hour) * 3600 + i32::from(minute) * 60 + i32::from(second);
    let utc_secs = local_secs - offset;
    let utc_date = match utc_secs.div_euclid(86_400) {
        -1 => local_date.previous_day(),
        1 => local_date.next_day(),
        _ => Some(local_date),
    }
    .filter(|d| date_in_range(*d))
    .ok_or(IMPOSSIBLE)?;
    let sod = utc_secs.rem_euclid(86_400);
    let time = Time::from_hms((sod / 3600) as u8, (sod / 60 % 60) as u8, (sod % 60) as u8)
        .map_err(|_| OUT_OF_RANGE)?;
    // A leap second on the last supported day would land after `MAX`.
    UtcDateTime::new(utc_date, time)
        .checked_add(SignedDuration::nanoseconds(i64::from(frac)))
        .and_then(in_range)
        .ok_or(IMPOSSIBLE)
}

/// Parses a `year-month-day` date as chrono's `NaiveDate` `FromStr` did
/// (whitespace around the fields allowed, trailing whitespace allowed).
pub fn parse_date(s: &str) -> Result<Date, ParseError> {
    let (s, (year, month, day)) = date_fields(s)?;
    if !s.trim_start().is_empty() {
        return Err(TOO_LONG);
    }
    calendar_date(year, month, day)
}

// ------------------------------------------------------------ serde

struct Rfc3339Visitor;

impl Visitor<'_> for Rfc3339Visitor {
    type Value = UtcDateTime;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an RFC 3339 formatted date and time string")
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<UtcDateTime, E> {
        parse_rfc3339(v).map_err(E::custom)
    }
}

impl Serialize for Rfc3339 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Rfc3339 {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_str(Rfc3339Visitor).map(Rfc3339)
    }
}

struct DateVisitor;

impl Visitor<'_> for DateVisitor {
    type Value = Date;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a formatted date string")
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Date, E> {
        parse_date(v).map_err(E::custom)
    }
}

impl Serialize for DateText {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for DateText {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_str(DateVisitor).map(DateText)
    }
}

/// `#[serde(with = "shield_core::datetime::serde_rfc3339")]` for
/// [`UtcDateTime`] fields ([`Rfc3339`] text).
pub mod serde_rfc3339 {
    use super::{Rfc3339, UtcDateTime};
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(t: &UtcDateTime, s: S) -> Result<S::Ok, S::Error> {
        Rfc3339(*t).serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<UtcDateTime, D::Error> {
        Rfc3339::deserialize(d).map(|t| t.0)
    }

    /// The same for `Option<UtcDateTime>` (`null` = `None`). Add
    /// `#[serde(default)]` so a missing field still means `None`.
    pub mod option {
        use super::{Rfc3339, UtcDateTime};
        use serde::{Deserialize, Deserializer, Serialize, Serializer};

        pub fn serialize<S: Serializer>(t: &Option<UtcDateTime>, s: S) -> Result<S::Ok, S::Error> {
            t.map(Rfc3339).serialize(s)
        }

        pub fn deserialize<'de, D: Deserializer<'de>>(
            d: D,
        ) -> Result<Option<UtcDateTime>, D::Error> {
            Option::<Rfc3339>::deserialize(d).map(|t| t.map(|t| t.0))
        }
    }
}

/// `#[serde(with = "shield_core::datetime::serde_date")]` for [`Date`]
/// fields ([`DateText`] text).
pub mod serde_date {
    use super::{Date, DateText};
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(d: &Date, s: S) -> Result<S::Ok, S::Error> {
        DateText(*d).serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Date, D::Error> {
        DateText::deserialize(d).map(|t| t.0)
    }
}

// `UtcDateTime` / `Date` must not implement serde traits themselves (the
// `time` crate's `serde` feature would give them another text format):
// every serialized field goes through the modules above. These checks fail
// to compile (ambiguous impl) if that feature gets enabled.
#[allow(dead_code)]
trait NoSerdeImpl<A> {
    fn check() {}
}
impl<T: ?Sized> NoSerdeImpl<()> for T {}
#[allow(dead_code)]
struct ViaSerialize;
impl<T: ?Sized + Serialize> NoSerdeImpl<ViaSerialize> for T {}
const _: fn() = || {
    <UtcDateTime as NoSerdeImpl<_>>::check();
    <Date as NoSerdeImpl<_>>::check();
};

#[cfg(test)]
mod tests {
    use super::*;

    fn at(s: &str) -> UtcDateTime {
        parse_rfc3339(s).unwrap()
    }

    #[test]
    fn text_forms() {
        let t = at("2026-12-01T09:12:33.12Z");
        assert_eq!(format_rfc3339(t), "2026-12-01T09:12:33.120Z");
        assert_eq!(format_millis(t), "2026-12-01T09:12:33.120Z");
        let t = at("2026-12-01T18:12:33.000000500+09:00");
        assert_eq!(format_rfc3339(t), "2026-12-01T09:12:33.000000500Z");
        assert_eq!(format_millis(t), "2026-12-01T09:12:33.000Z");
        assert_eq!(format_rfc3339(MIN), "-262143-01-01T00:00:00Z");
        assert_eq!(format_millis(MAX), "+262142-12-31T23:59:59.999Z");
        assert_eq!(
            DateText(at("0042-03-04T00:00:00Z").date()).to_string(),
            "0042-03-04"
        );
        // Debug == Display (log fields keep chrono's `Debug` text).
        assert_eq!(
            format!("{:?}", Some(Rfc3339(at("2026-12-01T09:12:33.5Z")))),
            "Some(2026-12-01T09:12:33.500Z)"
        );
    }

    #[test]
    fn range_and_arithmetic() {
        assert!(checked_add(MAX, SignedDuration::nanoseconds(1)).is_none());
        assert!(checked_sub(MIN, SignedDuration::nanoseconds(1)).is_none());
        assert_eq!(saturating_add(MAX, SignedDuration::MAX), MAX);
        assert_eq!(saturating_sub(MIN, SignedDuration::MAX), MIN);
        assert_eq!(saturating_sub(MAX, SignedDuration::MIN), MAX);
        let t = at("2026-12-01T09:12:33.999999Z");
        assert_eq!(unix_millis(t), 1_796_116_353_999);
        assert_eq!(
            from_unix_millis(unix_millis(MAX)).map(unix_millis),
            Some(unix_millis(MAX))
        );
        assert!(from_unix_millis(unix_millis(MAX) + 1).is_none());
        assert!(from_unix_millis(i64::MIN).is_none());
        assert_eq!(unix_millis(at("1969-12-31T23:59:59.9995Z")), -1);
        assert_eq!(duration_to_std(SignedDuration::seconds(-1)), None);
        assert_eq!(
            duration_to_std(SignedDuration::milliseconds(1500)),
            Some(std::time::Duration::from_millis(1500))
        );
    }

    #[test]
    fn leap_second_is_the_next_second() {
        assert_eq!(at("2026-12-31T23:59:60.5Z"), at("2027-01-01T00:00:00.5Z"));
        assert_eq!(at("2027-01-01T08:59:60+09:00"), at("2027-01-01T00:00:00Z"));
    }

    /// Every parsed instant is inside `MIN ..= MAX`, so it round-trips
    /// through unix milliseconds; a leap second on the last supported day
    /// would land after `MAX`.
    #[test]
    fn parsed_instants_stay_in_range() {
        for s in [
            "+262142-12-31T23:59:60Z",
            "+262142-12-31T23:59:60.5Z",
            "+262143-01-01T08:59:60+09:00",
            "+262142-12-31T23:59:59-00:01",
            "-262144-12-31T23:59:59Z",
        ] {
            assert!(parse_rfc3339(s).is_err(), "{s}");
        }
        for s in [
            "+262142-12-31T23:59:59.999999999Z",
            "+262142-12-31T23:59:59Z",
            "-262143-01-01T00:00:00Z",
            "+262142-12-31T23:59:59+00:30",
        ] {
            let t = at(s);
            assert!((MIN..=MAX).contains(&t), "{s}");
            assert_eq!(
                from_unix_millis(unix_millis(t)).map(unix_millis),
                Some(unix_millis(t)),
                "{s}"
            );
        }
    }

    #[test]
    fn serde_option_and_errors() {
        #[derive(Serialize, Deserialize, PartialEq, Debug)]
        struct S {
            #[serde(with = "serde_rfc3339")]
            a: UtcDateTime,
            #[serde(default, with = "serde_rfc3339::option")]
            b: Option<UtcDateTime>,
            #[serde(with = "serde_date")]
            d: Date,
        }
        let s: S =
            serde_json::from_str(r#"{"a":"2026-12-01 09:12:33+00:00","d":"2026-1-2"}"#).unwrap();
        assert_eq!(s.b, None);
        assert_eq!(
            serde_json::to_string(&s).unwrap(),
            r#"{"a":"2026-12-01T09:12:33Z","b":null,"d":"2026-01-02"}"#
        );
        let e = serde_json::from_str::<S>(r#"{"a":"2026-12-01","d":"2026-01-02"}"#).unwrap_err();
        assert_eq!(e.to_string(), "premature end of input at line 1 column 17");
        let e = serde_json::from_str::<S>(r#"{"a":1,"d":"x"}"#).unwrap_err();
        assert_eq!(
            e.to_string(),
            "invalid type: integer `1`, expected an RFC 3339 formatted date and time string at line 1 column 6"
        );
    }
}
