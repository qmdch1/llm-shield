//! Strict JSON parsing: duplicate keys are rejected, nesting depth limited,
//! trailing data rejected.
//!
//! Request bodies are parsed with [`parse_metered`], which also bounds the
//! memory of the parsed tree: every value costs a fixed-size slot (more
//! than ten times the two bytes `0,` take in the body), so the number of
//! values is capped and the tree is charged to the request-body memory
//! budget while it is built.

use std::cell::{Cell, RefCell};
use std::fmt;

use serde::de::{DeserializeSeed, Error as _, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};

#[derive(Debug, thiserror::Error)]
pub enum StrictJsonError {
    #[error("duplicate key")]
    DuplicateKey,
    #[error("maximum nesting depth exceeded")]
    TooDeep,
    /// More values than [`parse_metered`] allows.
    #[error("too many JSON values")]
    TooManyValues,
    /// The memory charge of the parsed tree was refused
    /// ([`parse_metered`]): answered like an exhausted request budget.
    #[error("request memory budget exhausted")]
    Budget,
    #[error("invalid JSON: {0}")]
    Syntax(String),
}

/// Most JSON values (the top level, every array element and every object
/// member value) of one request body ([`parse_metered`]). Far above what
/// real requests carry (long conversations, tool schemas, embedding
/// batches, an Ollama `context` of a 128k-token window); a parsed value
/// holds at least `size_of::<Value>()` bytes, so this also bounds the
/// tree of one request to some tens of MiB.
pub const MAX_REQUEST_VALUES: usize = 1 << 20;

/// Bytes charged per parsed value: the `Value` slot plus growth slack and
/// map overhead.
pub const VALUE_CHARGE_BYTES: usize = 2 * std::mem::size_of::<Value>();

/// Values parsed between two charges.
const CHARGE_EVERY: usize = 1024;

impl StrictJsonError {
    /// The message returned to the client: says which rule failed (and,
    /// for nesting, the limit and its config key).
    pub fn client_message(&self, max_depth: usize) -> String {
        match self {
            StrictJsonError::DuplicateKey => "Request body has a duplicate key in a JSON object \
                 (rejected: parsers disagree on which value wins)."
                .into(),
            StrictJsonError::TooDeep => format!(
                "Request body is nested too deeply: at most {max_depth} levels of JSON \
                 objects/arrays are accepted (inbound.json_max_depth)."
            ),
            StrictJsonError::TooManyValues => format!(
                "Request body has too many JSON values: at most {MAX_REQUEST_VALUES} values \
                 (array elements and object members) are accepted."
            ),
            StrictJsonError::Budget => "Too many large requests are being processed \
                 (inbound.max_buffered_request_mb). Retry shortly."
                .into(),
            StrictJsonError::Syntax(e) => format!("Request body is not valid JSON: {e}."),
        }
    }

    /// Event rule id of the failure.
    pub fn rule_id(&self) -> &'static str {
        match self {
            StrictJsonError::DuplicateKey => "json_duplicate_key",
            StrictJsonError::TooDeep => "json_too_deep",
            StrictJsonError::TooManyValues => "json_too_many_values",
            StrictJsonError::Budget => "json_budget",
            StrictJsonError::Syntax(_) => "json_syntax",
        }
    }
}

/// Parses `bytes` strictly (no value cap: for small or trusted inputs; a
/// client request body goes through [`parse_metered`]).
pub fn parse(bytes: &[u8], max_depth: usize) -> Result<Value, StrictJsonError> {
    parse_with(bytes, max_depth, None)
}

/// [`parse`] for a client request body: at most `max_values` values
/// ([`StrictJsonError::TooManyValues`]), and `charge(bytes)` is called
/// for every [`CHARGE_EVERY`] values with their memory
/// ([`VALUE_CHARGE_BYTES`] each); when it returns false parsing stops
/// with [`StrictJsonError::Budget`].
pub fn parse_metered(
    bytes: &[u8],
    max_depth: usize,
    max_values: usize,
    charge: &mut dyn FnMut(usize) -> bool,
) -> Result<Value, StrictJsonError> {
    let meter = Meter {
        count: Cell::new(0),
        max: max_values,
        charge: RefCell::new(charge),
    };
    parse_with(bytes, max_depth, Some(&meter))
}

fn parse_with(
    bytes: &[u8],
    max_depth: usize,
    meter: Option<&Meter<'_>>,
) -> Result<Value, StrictJsonError> {
    let mut de = serde_json::Deserializer::from_slice(bytes);
    let v = ValueSeed {
        depth: 0,
        max: max_depth,
        meter,
    }
    .deserialize(&mut de)
    .map_err(classify)?;
    de.end().map_err(classify)?;
    Ok(v)
}

const DUP: &str = "__shield_duplicate_key__";
const DEEP: &str = "__shield_too_deep__";
const MANY: &str = "__shield_too_many_values__";
const BUDGET: &str = "__shield_value_budget__";

fn classify(e: serde_json::Error) -> StrictJsonError {
    let s = e.to_string();
    if s.contains(DUP) {
        StrictJsonError::DuplicateKey
    } else if s.contains(DEEP) || s.contains("recursion limit") {
        StrictJsonError::TooDeep
    } else if s.contains(MANY) {
        StrictJsonError::TooManyValues
    } else if s.contains(BUDGET) {
        StrictJsonError::Budget
    } else {
        StrictJsonError::Syntax(s)
    }
}

/// Value count and memory charge of a metered parse.
struct Meter<'a> {
    count: Cell<usize>,
    max: usize,
    charge: RefCell<&'a mut dyn FnMut(usize) -> bool>,
}

impl Meter<'_> {
    /// Counts one more value: the marker of the failure when it is over
    /// the cap or its charge was refused.
    fn tick(&self) -> Result<(), &'static str> {
        let n = self.count.get() + 1;
        self.count.set(n);
        if n > self.max {
            return Err(MANY);
        }
        if n % CHARGE_EVERY == 1 && !(self.charge.borrow_mut())(CHARGE_EVERY * VALUE_CHARGE_BYTES) {
            return Err(BUDGET);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
struct ValueSeed<'m, 'c> {
    depth: usize,
    max: usize,
    meter: Option<&'m Meter<'c>>,
}

impl<'de> DeserializeSeed<'de> for ValueSeed<'_, '_> {
    type Value = Value;
    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        if let Some(m) = self.meter {
            m.tick().map_err(D::Error::custom)?;
        }
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for ValueSeed<'_, '_> {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }
    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }
    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }
    fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Value, E> {
        Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| E::custom("non-finite number"))
    }
    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.to_owned()))
    }
    fn visit_string<E>(self, v: String) -> Result<Value, E> {
        Ok(Value::String(v))
    }
    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_none<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        if self.depth + 1 > self.max {
            return Err(A::Error::custom(DEEP));
        }
        let mut out = Vec::new();
        while let Some(v) = seq.next_element_seed(ValueSeed {
            depth: self.depth + 1,
            ..self
        })? {
            out.push(v);
        }
        Ok(Value::Array(out))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        if self.depth + 1 > self.max {
            return Err(A::Error::custom(DEEP));
        }
        let mut out = Map::new();
        while let Some(k) = map.next_key::<String>()? {
            if out.contains_key(&k) {
                return Err(A::Error::custom(DUP));
            }
            let v = map.next_value_seed(ValueSeed {
                depth: self.depth + 1,
                ..self
            })?;
            out.insert(k, v);
        }
        Ok(Value::Object(out))
    }
}

#[cfg(test)]
mod message_tests {
    use super::*;

    #[test]
    fn messages_name_the_failure() {
        let dup = parse(br#"{"a":1,"a":2}"#, 8).unwrap_err();
        assert!(dup.client_message(8).contains("duplicate key"));
        let deep = parse(b"[[[[1]]]]", 3).unwrap_err();
        let m = deep.client_message(3);
        assert!(
            m.contains("nested too deeply") && m.contains("3 levels"),
            "{m}"
        );
        assert!(m.contains("inbound.json_max_depth"), "{m}");
        let syn = parse(b"{\"a\":}", 8).unwrap_err();
        let m = syn.client_message(8);
        assert!(m.starts_with("Request body is not valid JSON: "), "{m}");
        assert!(m.contains("line 1"), "{m}");
        assert_eq!(dup.rule_id(), "json_duplicate_key");
        assert_eq!(deep.rule_id(), "json_too_deep");
        assert_eq!(syn.rule_id(), "json_syntax");
    }

    /// 64 levels (the `inbound.json_max_depth` default) admit MCP-style
    /// tool schemas nested 25 levels deep (each schema level costs two:
    /// object + `properties`); the v0.1.0 default of 32 did not.
    #[test]
    fn depth_64_fits_deep_tool_schemas() {
        let mut schema = serde_json::json!({"type":"string"});
        for _ in 0..25 {
            schema = serde_json::json!({"type":"object","properties":{"x":schema}});
        }
        let body = serde_json::json!({"model":"m","messages":[{"role":"user","content":"hi"}],
            "tools":[{"type":"function","function":{"name":"f","parameters":schema}}]});
        let bytes = serde_json::to_vec(&body).unwrap();
        assert!(parse(&bytes, 32).is_err(), "too shallow");
        parse(&bytes, 64).unwrap();
    }
}

#[cfg(test)]
mod metered_tests {
    use super::*;

    fn zeros(n: usize) -> Vec<u8> {
        let mut b = b"{\"pad\":[".to_vec();
        for i in 0..n {
            if i > 0 {
                b.push(b',');
            }
            b.push(b'0');
        }
        b.extend_from_slice(b"]}");
        b
    }

    /// A body of many tiny values is refused past the cap before its tree
    /// is built; the memory of the tree is charged as it grows.
    #[test]
    fn value_count_is_capped_and_charged() {
        let mut charged = 0usize;
        let mut charge = |n: usize| {
            charged += n;
            true
        };
        let v = parse_metered(&zeros(3000), 8, 10_000, &mut charge).unwrap();
        assert_eq!(v["pad"].as_array().unwrap().len(), 3000);
        // 3002 values (object, array, elements): charged in 3 steps.
        assert_eq!(charged, 3 * CHARGE_EVERY * VALUE_CHARGE_BYTES);
        let e = parse_metered(&zeros(20_000), 8, 10_000, &mut |_| true).unwrap_err();
        assert!(matches!(e, StrictJsonError::TooManyValues), "{e:?}");
        assert_eq!(e.rule_id(), "json_too_many_values");
        assert!(e.client_message(8).contains("too many JSON values"));
        // A refused charge stops the parse.
        let mut left = 2;
        let e = parse_metered(&zeros(5000), 8, MAX_REQUEST_VALUES, &mut |_| {
            left -= 1;
            left >= 0
        })
        .unwrap_err();
        assert!(matches!(e, StrictJsonError::Budget), "{e:?}");
        // The other strict rules still apply.
        let dup = parse_metered(br#"{"a":1,"a":2}"#, 8, 100, &mut |_| true).unwrap_err();
        assert!(matches!(dup, StrictJsonError::DuplicateKey));
        let deep = parse_metered(b"[[[[1]]]]", 3, 100, &mut |_| true).unwrap_err();
        assert!(matches!(deep, StrictJsonError::TooDeep));
        // Unmetered parsing is unchanged.
        assert!(parse(&zeros(20_000), 8).is_ok());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_duplicates_anywhere() {
        assert!(matches!(
            parse(br#"{"a":1,"a":2}"#, 8),
            Err(StrictJsonError::DuplicateKey)
        ));
        assert!(matches!(
            parse(br#"{"x":[{"b":1,"b":1}]}"#, 8),
            Err(StrictJsonError::DuplicateKey)
        ));
    }

    #[test]
    fn depth_limit() {
        assert!(parse(br#"[[[1]]]"#, 3).is_ok());
        assert!(matches!(
            parse(br#"[[[[1]]]]"#, 3),
            Err(StrictJsonError::TooDeep)
        ));
        let deep = "[".repeat(1000) + &"]".repeat(1000);
        assert!(matches!(
            parse(deep.as_bytes(), 32),
            Err(StrictJsonError::TooDeep)
        ));
    }

    #[test]
    fn trailing_and_syntax() {
        assert!(matches!(
            parse(br#"{} x"#, 8),
            Err(StrictJsonError::Syntax(_))
        ));
        assert_eq!(
            parse(br#"{"a":[1,2.5,"s",null,true]}"#, 8).unwrap()["a"][1],
            2.5
        );
    }
}
