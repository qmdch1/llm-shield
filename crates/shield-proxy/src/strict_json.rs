//! Strict JSON parsing: duplicate keys are rejected, nesting depth limited,
//! trailing data rejected.

use std::fmt;

use serde::de::{DeserializeSeed, Error as _, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};

#[derive(Debug, thiserror::Error)]
pub enum StrictJsonError {
    #[error("duplicate key")]
    DuplicateKey,
    #[error("maximum nesting depth exceeded")]
    TooDeep,
    #[error("invalid JSON: {0}")]
    Syntax(String),
}

pub fn parse(bytes: &[u8], max_depth: usize) -> Result<Value, StrictJsonError> {
    let mut de = serde_json::Deserializer::from_slice(bytes);
    let v = ValueSeed {
        depth: 0,
        max: max_depth,
    }
    .deserialize(&mut de)
    .map_err(classify)?;
    de.end().map_err(classify)?;
    Ok(v)
}

const DUP: &str = "__shield_duplicate_key__";
const DEEP: &str = "__shield_too_deep__";

fn classify(e: serde_json::Error) -> StrictJsonError {
    let s = e.to_string();
    if s.contains(DUP) {
        StrictJsonError::DuplicateKey
    } else if s.contains(DEEP) || s.contains("recursion limit") {
        StrictJsonError::TooDeep
    } else {
        StrictJsonError::Syntax(s)
    }
}

struct ValueSeed {
    depth: usize,
    max: usize,
}

impl<'de> DeserializeSeed<'de> for ValueSeed {
    type Value = Value;
    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for ValueSeed {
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
            max: self.max,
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
                max: self.max,
            })?;
            out.insert(k, v);
        }
        Ok(Value::Object(out))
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
