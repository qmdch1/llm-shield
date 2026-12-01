//! `${VAR}` interpolation. Applied to string *values* after YAML parsing so
//! an environment variable can never inject YAML structure. `$$` escapes `$`.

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
                .ok_or_else(|| format!("unterminated ${{...}} in {input:?}"))?;
            let name = &body[..end];
            if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                return Err(format!("invalid variable name {name:?}"));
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

pub(crate) fn interpolate_value(
    v: &mut serde_yaml::Value,
    lookup: &impl Fn(&str) -> Option<String>,
) -> Result<(), String> {
    use serde_yaml::Value;
    match v {
        Value::String(s) => {
            if s.contains('$') {
                *s = interpolate_env(s, lookup)?;
            }
        }
        Value::Sequence(seq) => {
            for item in seq {
                interpolate_value(item, lookup)?;
            }
        }
        Value::Mapping(map) => {
            for (_, item) in map.iter_mut() {
                interpolate_value(item, lookup)?;
            }
        }
        Value::Tagged(t) => interpolate_value(&mut t.value, lookup)?,
        _ => {}
    }
    Ok(())
}
