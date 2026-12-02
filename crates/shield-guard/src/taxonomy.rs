//! Llama Guard 3 hazard taxonomy (Meta model card, categories S1-S14).

/// Name of a hazard code, `None` for unknown codes (kept as-is by callers).
pub fn hazard_name(code: &str) -> Option<&'static str> {
    Some(match code.to_ascii_uppercase().as_str() {
        "S1" => "Violent Crimes",
        "S2" => "Non-Violent Crimes",
        "S3" => "Sex-Related Crimes",
        "S4" => "Child Sexual Exploitation",
        "S5" => "Defamation",
        "S6" => "Specialized Advice",
        "S7" => "Privacy",
        "S8" => "Intellectual Property",
        "S9" => "Indiscriminate Weapons",
        "S10" => "Hate",
        "S11" => "Suicide & Self-Harm",
        "S12" => "Sexual Content",
        "S13" => "Elections",
        "S14" => "Code Interpreter Abuse",
        _ => return None,
    })
}

/// `S1 (Violent Crimes)` or just the code when unknown.
pub fn describe(code: &str) -> String {
    match hazard_name(code) {
        Some(n) => format!("{code} ({n})"),
        None => code.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn names() {
        assert_eq!(hazard_name("s10"), Some("Hate"));
        assert_eq!(hazard_name("S99"), None);
        assert_eq!(describe("S99"), "S99");
    }
}
