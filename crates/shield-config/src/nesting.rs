//! A bound on flow-collection nesting, checked before the YAML parser sees
//! the text.
//!
//! The parser builds its event list before serde's recursion limit (128
//! levels) applies, and its cost grows with the square of the nesting
//! depth of flow collections (`[[[[...` or `{a: {a: ...`): 60 000 levels
//! take seconds, a megabyte of brackets about an hour, on every start,
//! `shield --check` and reload. Block collections need indentation (or
//! `- - -`, which the parser handles in linear time), so only flow
//! brackets are counted here.
//!
//! The scan is approximate on purpose and errs towards counting less:
//! brackets inside quoted scalars, block scalars (`|`, `>`) and comments
//! are skipped; a quote that does not start a scalar (`it's`) is plain
//! text; brackets inside plain scalars are counted, which only matters for
//! more than [`MAX_FLOW_DEPTH`] unclosed ones.

/// Deepest flow nesting accepted; far above serde's own limit (128), so
/// only text the parser would refuse anyway is refused here.
pub(crate) const MAX_FLOW_DEPTH: usize = 1000;

/// `Err` (with the line) when flow collections nest deeper than
/// [`MAX_FLOW_DEPTH`].
pub(crate) fn check_flow_depth(text: &str) -> Result<(), String> {
    let b = text.as_bytes();
    let mut depth = 0usize;
    let mut line = 1usize;
    // Last byte of the line that is not blank; `None` at a line start.
    let mut prev: Option<u8> = None;
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        match c {
            b'\n' => {
                line += 1;
                prev = None;
            }
            b' ' | b'\t' | b'\r' => {}
            b'#' if i == 0 || matches!(b[i - 1], b' ' | b'\t' | b'\r' | b'\n') => {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            b'\'' | b'"'
                if matches!(prev, None | Some(b':' | b'-' | b'[' | b'{' | b',' | b'?')) =>
            {
                i += 1;
                while i < b.len() {
                    match b[i] {
                        b'\\' if c == b'"' => i += 1,
                        b'\n' => line += 1,
                        q if q == c => {
                            if c == b'\'' && b.get(i + 1) == Some(&b'\'') {
                                i += 1;
                            } else {
                                break;
                            }
                        }
                        _ => {}
                    }
                    i += 1;
                }
                prev = Some(c);
            }
            b'[' | b'{' => {
                depth += 1;
                if depth > MAX_FLOW_DEPTH {
                    return Err(format!(
                        "line {line}: collections nested more than {MAX_FLOW_DEPTH} levels deep"
                    ));
                }
                prev = Some(c);
            }
            b']' | b'}' => {
                depth = depth.saturating_sub(1);
                prev = Some(c);
            }
            b'|' | b'>' if depth == 0 && matches!(prev, None | Some(b':' | b'-' | b'?')) => {
                if let Some(next) = block_scalar_end(b, i, &mut line) {
                    i = next;
                    prev = None;
                    continue;
                }
                prev = Some(c);
            }
            _ => prev = Some(c),
        }
        i += 1;
    }
    Ok(())
}

/// Indentation (spaces) of the line that contains byte `i`.
fn indent_of_line(b: &[u8], i: usize) -> usize {
    let start = b[..i]
        .iter()
        .rposition(|&c| c == b'\n')
        .map_or(0, |p| p + 1);
    b[start..].iter().take_while(|&&c| c == b' ').count()
}

/// For a block scalar indicator at `i` (`|` or `>`, optionally with
/// chomping / indentation indicators, then only blanks or a comment), the
/// index of the first line after the scalar's content: the following blank
/// lines and lines indented deeper than the indicator's line. `None` when
/// the `|` / `>` is not an indicator. Advances `line` over what it skips.
fn block_scalar_end(b: &[u8], i: usize, line: &mut usize) -> Option<usize> {
    let parent = indent_of_line(b, i);
    let mut j = i + 1;
    while j < b.len() && matches!(b[j], b'-' | b'+' | b'0'..=b'9') {
        j += 1;
    }
    while j < b.len() && matches!(b[j], b' ' | b'\t' | b'\r') {
        j += 1;
    }
    if j < b.len() && b[j] == b'#' && matches!(b[j - 1], b' ' | b'\t') {
        while j < b.len() && b[j] != b'\n' {
            j += 1;
        }
    }
    if j < b.len() && b[j] != b'\n' {
        return None;
    }
    // `j` is at the end of the indicator's line (or of the text).
    loop {
        if j >= b.len() {
            return Some(j);
        }
        let start = j + 1;
        let end = b[start..]
            .iter()
            .position(|&c| c == b'\n')
            .map_or(b.len(), |p| start + p);
        let text = &b[start..end];
        let indent = text.iter().take_while(|&&c| c == b' ').count();
        let blank = text.iter().all(|&c| matches!(c, b' ' | b'\t' | b'\r'));
        *line += 1;
        if !blank && indent <= parent {
            return Some(start);
        }
        j = end;
    }
}

/// Dotted path of the first YAML merge key (`<<`) in `v`, if any. The
/// parser does not apply merge keys: in a typed section `<<` would fail as
/// an unknown field, in a free-form map (detector settings) the merged
/// keys would silently not apply.
pub(crate) fn merge_key_path(v: &serde_yaml::Value) -> Option<String> {
    use serde_yaml::Value;
    fn walk(v: &Value, path: &mut String) -> bool {
        match v {
            Value::Mapping(m) => {
                for (k, item) in m {
                    let len = path.len();
                    if !path.is_empty() {
                        path.push('.');
                    }
                    match k {
                        Value::String(k) if k == "<<" => {
                            path.truncate(len);
                            return true;
                        }
                        Value::String(k) => path.push_str(k),
                        _ => path.push('?'),
                    }
                    if walk(item, path) {
                        return true;
                    }
                    path.truncate(len);
                }
                false
            }
            Value::Sequence(seq) => {
                for (i, item) in seq.iter().enumerate() {
                    let len = path.len();
                    path.push_str(&format!("[{i}]"));
                    if walk(item, path) {
                        return true;
                    }
                    path.truncate(len);
                }
                false
            }
            Value::Tagged(t) => walk(&t.value, path),
            _ => false,
        }
    }
    let mut path = String::new();
    walk(v, &mut path).then_some(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_flow_brackets_outside_quotes_and_comments() {
        let deep = |n: usize| format!("x: {}{}\n", "[".repeat(n), "]".repeat(n));
        assert!(check_flow_depth(&deep(MAX_FLOW_DEPTH)).is_ok());
        let e = check_flow_depth(&format!("a: 1\n{}", deep(MAX_FLOW_DEPTH + 1))).unwrap_err();
        assert!(e.starts_with("line 2:"), "{e}");
        // Sequential (not nested) collections do not add up.
        let wide = format!("x: [{}]\n", vec!["[a]"; 5000].join(", "));
        assert!(check_flow_depth(&wide).is_ok());
        for text in [
            format!("x: '{}'\n", "[".repeat(5000)),
            format!("x: \"\\\"{}\"\n", "{".repeat(5000)),
            format!("x: 'it''s {}'\n", "[".repeat(5000)),
            format!("# {}\nx: 1\n", "[".repeat(5000)),
            format!("x: 1 # {}\n", "{".repeat(5000)),
        ] {
            assert!(check_flow_depth(&text).is_ok(), "{text:.40}");
        }
        // Block scalars are text, up to the next line that is not indented
        // deeper; what follows them is scanned again.
        let block = format!(
            "a:\n  notice: |-\n    {o}\n\n    {o} it's\n  prompt: >2 # c\n     {o}\nb: [{deep}]\n",
            o = "[".repeat(5000),
            deep = "[".repeat(MAX_FLOW_DEPTH)
        );
        let e = check_flow_depth(&block).unwrap_err();
        assert!(e.starts_with("line 8:"), "{e}");
        assert!(check_flow_depth(&block.replace("b: [[", "b: [")).is_ok());
        assert!(check_flow_depth(&format!("- |\n  {}\n- x\n", "{".repeat(5000))).is_ok());
        // `|` inside a plain scalar or a flow collection is no indicator.
        assert!(
            check_flow_depth(&format!("x: a | b {}\n", "[".repeat(MAX_FLOW_DEPTH + 1))).is_err()
        );
        // A quote inside a plain scalar does not start a string.
        let e = check_flow_depth(&format!("x: it's {}\n", "[".repeat(MAX_FLOW_DEPTH + 1)));
        assert!(e.is_err());
        // Multi-byte text is scanned byte-wise without trouble.
        assert!(check_flow_depth("x: \"주민등록번호 [\"\ny: [가, 나]\n").is_ok());
    }
}
