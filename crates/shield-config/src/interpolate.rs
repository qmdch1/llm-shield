//! `${VAR}` interpolation. Applied to string *values* after YAML parsing so
//! an environment variable can never inject YAML structure. `$$` escapes `$`.
//!
//! Error messages never quote the string being interpolated: it is often a
//! secret (`key: "${TEAM_KEY}"`, a password with a stray `${`), and the
//! message reaches the log, the terminal and the reload report. They name
//! the key the value is in and, for an unset variable, the variable.

pub fn interpolate_env(
    input: &str,
    lookup: &impl Fn(&str) -> Option<String>,
) -> Result<String, String> {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(pos) = rest.find('$') {
        out.push_str(&rest[..pos]);
        let after = &rest[pos + 1..];
        if let Some(stripped) = after.strip_prefix('$') {
            out.push('$');
            rest = stripped;
        } else if let Some(body) = after.strip_prefix('{') {
            let end = body
                .find('}')
                .ok_or_else(|| "unterminated ${...} (write $$ for a literal $)".to_string())?;
            let name = &body[..end];
            if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                return Err(
                    "invalid variable name in ${...}: use letters, digits and '_' \
                     (write $$ for a literal $)"
                        .to_string(),
                );
            }
            let val =
                lookup(name).ok_or_else(|| format!("environment variable {name} is not set"))?;
            out.push_str(&val);
            rest = &body[end + 1..];
        } else {
            out.push('$');
            rest = after;
        }
    }
    out.push_str(rest);
    Ok(out)
}

/// Interpolates every string value of `v`; an error names the dotted key
/// path of the value (`auth.keys[0].key: ...`).
pub(crate) fn interpolate_value(
    v: &mut serde_yaml::Value,
    lookup: &impl Fn(&str) -> Option<String>,
) -> Result<(), String> {
    walk(v, lookup, &mut String::new())
}

fn walk(
    v: &mut serde_yaml::Value,
    lookup: &impl Fn(&str) -> Option<String>,
    path: &mut String,
) -> Result<(), String> {
    use serde_yaml::Value;
    match v {
        Value::String(s) => {
            if s.contains('$') {
                *s = interpolate_env(s, lookup).map_err(|e| {
                    if path.is_empty() {
                        e
                    } else {
                        format!("{path}: {e}")
                    }
                })?;
            }
        }
        Value::Sequence(seq) => {
            let len = path.len();
            for (i, item) in seq.iter_mut().enumerate() {
                path.push_str(&format!("[{i}]"));
                walk(item, lookup, path)?;
                path.truncate(len);
            }
        }
        Value::Mapping(map) => {
            let len = path.len();
            for (k, item) in map.iter_mut() {
                if !path.is_empty() {
                    path.push('.');
                }
                match k {
                    Value::String(k) => path.push_str(k),
                    Value::Number(n) => path.push_str(&n.to_string()),
                    Value::Bool(b) => path.push_str(if *b { "true" } else { "false" }),
                    _ => path.push('?'),
                }
                walk(item, lookup, path)?;
                path.truncate(len);
            }
        }
        Value::Tagged(t) => walk(&mut t.value, lookup, path)?,
        _ => {}
    }
    Ok(())
}
