//! Deserializers of the secret fields (`deserialize_with`): a value of the
//! wrong type is refused without repeating it. serde's own message would
//! quote it (`invalid type: integer `98765432123`, expected a string`) into
//! the log, the terminal and the reload report, and it does not name the
//! key.

use serde::de::Error as _;
use serde::{Deserialize, Deserializer};
use serde_yaml::Value;

fn optional<'de, D: Deserializer<'de>>(d: D, key: &str) -> Result<Option<String>, D::Error> {
    match Value::deserialize(d)? {
        Value::Null => Ok(None),
        Value::String(s) => Ok(Some(s)),
        Value::Tagged(t) => match t.value {
            Value::String(s) => Ok(Some(s)),
            _ => Err(D::Error::custom(wrong_type(key))),
        },
        _ => Err(D::Error::custom(wrong_type(key))),
    }
}

fn wrong_type(key: &str) -> String {
    format!("{key} must be text: write the value in quotes (the value itself is not repeated here)")
}

pub(crate) fn auth_key<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    optional(d, "auth.keys[].key")
}

pub(crate) fn signed_user_secret<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<Option<String>, D::Error> {
    optional(d, "auth.signed_user_secret")
}

pub(crate) fn upstream_api_key<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<Option<String>, D::Error> {
    optional(d, "upstream.api_key")
}

pub(crate) fn upstream_header_secret<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<Option<String>, D::Error> {
    optional(d, "upstream.headers.*.secret")
}

pub(crate) fn cache_salt_secret<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<Option<String>, D::Error> {
    optional(d, "upstream.cache_salt_secret")
}

pub(crate) fn notify_secret<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    optional(d, "notify.targets[].secret")
}

pub(crate) fn guard_api_key<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    optional(d, "guard.api_key")
}
