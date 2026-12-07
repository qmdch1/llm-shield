//! Values that look like a secret or card number but are documentation
//! examples, placeholders, test data or references to a secret kept
//! elsewhere. Coding output is full of them (`token =
//! os.environ.get("GITHUB_TOKEN")`, `AKIAIOSFODNN7EXAMPLE`, Stripe's
//! `4242 4242 4242 4242`, `postgres://postgres:postgres@db/app`), and
//! blocking them breaks normal work without protecting anything.

use base64::Engine as _;

/// Substrings that mark a keyword-matched value as a placeholder.
const PLACEHOLDERS: &[&str] = &[
    "example",
    "sample",
    "dummy",
    "fake",
    "test",
    "demo",
    "mock",
    "your",
    "my_",
    "my-",
    "xxx",
    "***",
    "...",
    "changeme",
    "change_me",
    "change-me",
    "placeholder",
    "replace",
    "redacted",
    "todo",
    "<",
    ">",
    "${",
    "{{",
    "%(",
    "secret",
    "password",
    "passwd",
    "token",
    "null",
    "none",
    "true",
    "false",
    "undefined",
    "qwerty",
    "letmein",
    "foobar",
    "localdev",
    "insert",
];

/// A run of 4+ ascending digits / letters or 4+ equal chars (`1234`,
/// `abcd`, `0000`, `xxxx`): typed by a person writing an example.
fn has_typed_run(v: &str) -> bool {
    let b: Vec<u8> = v.bytes().map(|c| c.to_ascii_lowercase()).collect();
    b.windows(4).any(|w| {
        let alnum = w.iter().all(u8::is_ascii_alphanumeric);
        let same = w.iter().all(|&c| c == w[0]);
        let asc = w.windows(2).all(|p| p[1] == p[0] + 1)
            && (w.iter().all(u8::is_ascii_digit) || w.iter().all(u8::is_ascii_lowercase));
        alnum && (same || asc)
    })
}

/// A keyword-matched value that is an example or placeholder.
pub fn placeholder_value(v: &str) -> bool {
    let lower = v.to_lowercase();
    PLACEHOLDERS.iter().any(|p| lower.contains(p)) || has_typed_run(v)
}

/// A keyword-matched value that refers to a secret instead of being one:
/// a dotted path (`settings.OPENAI_API_KEY`, `os.environ.get`), an
/// environment variable name (`GITHUB_TOKEN`), an identifier without
/// digits (`api_key_value`, `hashedPassword`), a template or variable
/// (`$TOKEN`, `%TOKEN%`, `{{ token }}`), or a value followed by a call /
/// index / attribute access (`resp.json()`, `form["password"]`).
pub fn reference_value(v: &str, next: Option<char>) -> bool {
    if matches!(next, Some('(' | '[' | '{' | '.')) {
        return true;
    }
    if v.starts_with(['$', '%', '@', '#', '&', '*']) {
        return true;
    }
    let ident_seg = |s: &str| {
        !s.is_empty()
            && s.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
            && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    };
    let segs: Vec<&str> = v.split('.').collect();
    if segs.len() >= 2 && segs.iter().all(|s| ident_seg(s)) {
        return true;
    }
    // ENV_VAR_NAME
    if v.contains('_')
        && v.starts_with(|c: char| c.is_ascii_uppercase())
        && v.chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
    {
        return true;
    }
    // identifier / slug without digits: snake_case, camelCase, kebab-case
    v.chars()
        .all(|c| c.is_ascii_alphabetic() || c == '_' || c == '-')
}

/// Provider-format credential that is a documented example or an obvious
/// placeholder: `AKIAIOSFODNN7EXAMPLE`, `ghp_xxxxxxxx...`, the jwt.io
/// sample token.
pub fn example_credential(rule: &str, v: &str) -> bool {
    if v.contains("EXAMPLE") || v.to_ascii_lowercase().contains("example") {
        return true;
    }
    let mut distinct: Vec<char> = v.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
    distinct.sort_unstable();
    distinct.dedup();
    if distinct.len() < 8 {
        return true;
    }
    rule == "dlp.secret.jwt" && sample_jwt(v)
}

/// The jwt.io default token (`{"sub":"1234567890","name":"John Doe",...}`).
fn sample_jwt(v: &str) -> bool {
    if v.ends_with("SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c") {
        return true;
    }
    let Some(payload) = v.split('.').nth(1) else {
        return false;
    };
    let Ok(raw) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(payload) else {
        return false;
    };
    let text = String::from_utf8_lossy(&raw);
    text.contains("\"John Doe\"") && text.contains("\"1234567890\"")
}

/// Passwords that ship as defaults or are typed in examples.
const DEFAULT_PASSWORDS: &[&str] = &[
    "postgres",
    "postgresql",
    "mysql",
    "mariadb",
    "root",
    "admin",
    "administrator",
    "pass",
    "guest",
    "user",
    "sa",
    "oracle",
    "redis",
    "mongo",
    "mongodb",
    "rabbitmq",
    "app",
    "dev",
    "local",
    "docker",
    "default",
    "pw",
    "pwd",
    "db",
    "database",
];

/// Hosts of local development setups (docker compose service names,
/// loopback, reserved example domains).
fn dev_host(host: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    const NAMES: &[&str] = &[
        "localhost",
        "db",
        "database",
        "postgres",
        "postgresql",
        "mysql",
        "mariadb",
        "redis",
        "mongo",
        "mongodb",
        "rabbitmq",
        "broker",
        "cache",
        "host.docker.internal",
        "0.0.0.0",
        "::1",
        "[::1]",
    ];
    NAMES.contains(&h.as_str())
        || h.starts_with("127.")
        || h.ends_with(".local")
        || h.ends_with(".localhost")
        || h.ends_with(".test")
        || h.ends_with(".example")
        || h.ends_with(".invalid")
        || ["example.com", "example.org", "example.net"]
            .iter()
            .any(|d| h == *d || h.ends_with(&format!(".{d}")))
}

/// A credential in a connection URL (`scheme://user:pass@host`) that is a
/// local development default or placeholder: the password equals the user
/// or is a well-known default / example value, or the host is local.
pub fn dev_url_credential(user: &str, pass: &str, host: &str) -> bool {
    let p = pass.to_ascii_lowercase();
    p == user.to_ascii_lowercase()
        || DEFAULT_PASSWORDS.contains(&p.as_str())
        || placeholder_value(pass)
        || dev_host(host)
        || pass.starts_with(['$', '%', '{', '<'])
}

/// Card numbers published as test data by payment processors (Stripe,
/// Adyen, Braintree, ...) or built like them.
const TEST_CARDS: &[&str] = &[
    "4242424242424242",
    "4000056655665556",
    "4111111111111111",
    "4012888888881881",
    "4222222222222",
    "4000000000000002",
    "4000000000009995",
    "4000002500003155",
    "4000002760003184",
    "4000000000003220",
    "5555555555554444",
    "2223003122003222",
    "5200828282828210",
    "5105105105105100",
    "5454545454545454",
    "2222400070000005",
    "378282246310005",
    "371449635398431",
    "378734493671000",
    "6011111111111117",
    "6011000990139424",
    "6011981111111113",
    "3056930009020004",
    "36227206271667",
    "30569309025904",
    "38520000023237",
    "3566002020360505",
    "3530111333300000",
    "6200000000000005",
    "6759649826438453",
];

/// A well-known test card number, or one built like the test ranges: 10+
/// equal digits (`4000 0000 0000 0077`) or a short repeated pattern
/// (`4242 4242 ...`).
pub fn test_card(digits: &str) -> bool {
    let d: Vec<u8> = digits.bytes().filter(u8::is_ascii_digit).collect();
    if d.len() < 12 {
        return false;
    }
    let s = String::from_utf8_lossy(&d);
    if TEST_CARDS.contains(&s.as_ref()) {
        return true;
    }
    let mut counts = [0usize; 10];
    for c in &d {
        counts[(c - b'0') as usize] += 1;
    }
    if counts.iter().any(|&n| n >= 10) {
        return true;
    }
    // period 1..=4 repetition over the first 12 digits
    (1..=4).any(|p| (p..12).all(|i| d[i] == d[i - p]))
}

/// Reserved example domains (RFC 2606 / 6761): never a real mailbox.
pub fn example_email(addr: &str) -> bool {
    let Some((_, domain)) = addr.rsplit_once('@') else {
        return false;
    };
    let d = domain.trim_end_matches('.').to_ascii_lowercase();
    ["example.com", "example.org", "example.net"]
        .iter()
        .any(|x| d == *x || d.ends_with(&format!(".{x}")))
        || [".example", ".test", ".invalid", ".localhost"]
            .iter()
            .any(|x| d.ends_with(x))
        || d == "localhost"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn references_and_placeholders() {
        for (v, next) in [
            ("os.environ.get", Some('(')),
            ("request.form.get", Some('(')),
            ("settings.OPENAI_API_KEY", Some(')')),
            ("resp.json", Some('(')),
            ("GITHUB_TOKEN", None),
            ("$OPENAI_API_KEY", None),
            ("api_key_value", None),
            ("hashedPassword", None),
            ("form", Some('[')),
        ] {
            assert!(reference_value(v, next), "{v}");
        }
        for v in ["Xk9mQ2vLp7", "s3cr3t-Pa55!", "AbC12x9PwZrTy0"] {
            assert!(!reference_value(v, Some('"')), "{v}");
            assert!(!placeholder_value(v), "{v}");
        }
        for v in [
            "Abc12345!",
            "your-api-key",
            "changeme",
            "xxxxxxxx",
            "example_pw_2024",
        ] {
            assert!(placeholder_value(v), "{v}");
        }
    }

    #[test]
    fn examples_cards_urls() {
        assert!(example_credential(
            "dlp.secret.aws_access_key",
            "AKIAIOSFODNN7EXAMPLE"
        ));
        assert!(example_credential(
            "dlp.secret.github_token",
            "ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
        ));
        assert!(example_credential("dlp.secret.jwt", "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"));
        assert!(!example_credential(
            "dlp.secret.aws_access_key",
            "AKIA2E3MZQ7XK5PLRT4W"
        ));
        assert!(test_card("4242 4242 4242 4242"));
        assert!(test_card("4000 0000 0000 0077"));
        assert!(test_card("378282246310005"));
        assert!(!test_card("4539 5787 6362 1486"));
        assert!(dev_url_credential("postgres", "postgres", "db"));
        assert!(dev_url_credential("app", "app", "localhost"));
        assert!(dev_url_credential("admin", "Xk9mQ2vLp7", "localhost"));
        assert!(!dev_url_credential(
            "svc",
            "Xk9mQ2vLp7",
            "prod-db.corp.internal"
        ));
        assert!(example_email("user@example.com"));
        assert!(!example_email("hong.gildong@corp.co.kr"));
    }
}
