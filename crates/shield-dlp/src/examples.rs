//! Values that look like a secret or card number but are documentation
//! examples, placeholders, test data or references to a secret kept
//! elsewhere. Coding output is full of them (`token =
//! os.environ.get("GITHUB_TOKEN")`, `AKIAIOSFODNN7EXAMPLE`, Stripe's
//! `4242 4242 4242 4242`, `postgres://postgres:postgres@db/app`), and
//! blocking them breaks normal work without protecting anything.

use base64::Engine as _;

/// Words that a placeholder password is made of (`your_password_here`,
/// `mysecretpassword`, `<api-key>`). A value is a placeholder only when it
/// consists of these words as a whole: a password that merely contains one
/// (`Test2024!x`, `Secret#77Rk`) is a real password.
const PLACEHOLDER_WORDS: &[&str] = &[
    "your",
    "my",
    "the",
    "new",
    "enter",
    "insert",
    "put",
    "here",
    "goes",
    "this",
    "real",
    "actual",
    "some",
    "strong",
    "secure",
    "super",
    "very",
    "long",
    "random",
    "generated",
    "password",
    "passwd",
    "pass",
    "pwd",
    "passphrase",
    "passcode",
    "secret",
    "token",
    "key",
    "api",
    "apikey",
    "access",
    "auth",
    "client",
    "private",
    "db",
    "database",
    "user",
    "username",
    "admin",
    "app",
    "example",
    "sample",
    "dummy",
    "fake",
    "placeholder",
    "replace",
    "redacted",
    "value",
    "string",
    "todo",
    "fixme",
    "changeme",
    "change",
    "me",
    "test",
    "foo",
    "bar",
    "baz",
    "none",
    "null",
    "undefined",
    "default",
    "xxx",
];

/// Words that do not occur in real passwords and mark a value as an example
/// wherever they stand (`example_pw_2024`, `your-api-key-1`). Words that
/// people do put into real passwords (`test`, `secret`, `qwerty`, `pass`,
/// typed runs such as `1234` or `abcd`) are not markers.
const EXAMPLE_MARKERS: &[&str] = &[
    "example",
    "sample",
    "dummy",
    "placeholder",
    "changeme",
    "change_me",
    "change-me",
    "replaceme",
    "replace_me",
    "replace-me",
    "redacted",
    "your_",
    "your-",
];

/// `s` (lowercase ASCII letters) is a concatenation of [`PLACEHOLDER_WORDS`].
fn placeholder_words(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > 128 {
        return false;
    }
    // ok[i]: b[..i] splits into placeholder words
    let mut ok = vec![false; b.len() + 1];
    ok[0] = true;
    for i in 0..b.len() {
        if !ok[i] {
            continue;
        }
        for w in PLACEHOLDER_WORDS {
            if b[i..].starts_with(w.as_bytes()) {
                ok[i + w.len()] = true;
            }
        }
    }
    ok[b.len()]
}

/// A name after a sigil (`$DB_PASSWORD`, `%TOKEN%`, `*db_password`):
/// identifier characters only, and either upper case (an environment
/// variable) or without digits (a variable or YAML alias). `$ecretP4ss`
/// is a password, not a name.
fn sigil_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        && (!s.chars().any(|c| c.is_ascii_lowercase()) || !s.chars().any(|c| c.is_ascii_digit()))
}

/// A template or variable standing for the value as a whole: `${VAR}`,
/// `$(cmd)`, `$VAR`, `{{ var }}`, `{var}`, `<password>`, `[password]`,
/// `%s`, `%(name)s`, `%VAR%`, `__VAR__`.
fn template_value(t: &str) -> bool {
    let wrapped = |open: &str, close: &str| {
        t.len() > open.len() + close.len()
            && t.starts_with(open)
            && t.ends_with(close)
            && !t[open.len()..t.len() - close.len()].contains(close)
    };
    if wrapped("${", "}")
        || wrapped("$(", ")")
        || wrapped("{{", "}}")
        || wrapped("{", "}")
        || wrapped("<", ">")
        || wrapped("[", "]")
        || wrapped("%(", ")s")
        || wrapped("__", "__")
    {
        return true;
    }
    if matches!(t, "%s" | "%v" | "%d" | "?" | "{}") {
        return true;
    }
    if let Some(rest) = t.strip_prefix('%') {
        if let Some(name) = rest.strip_suffix('%') {
            return sigil_name(name);
        }
    }
    t.strip_prefix('$').is_some_and(sigil_name)
}

/// A keyword-matched value that is, as a whole, an example or placeholder:
/// a template or variable (`${DB_PASSWORD}`, `{{ db_password }}`,
/// `<password>`, `%s`), a masked value (`********`, `xxxxxxxx`), or made
/// only of placeholder words (`password`, `changeme`, `your_password_here`,
/// `mysecretpassword`), a value with an [`EXAMPLE_MARKERS`] word, or a
/// published documentation key marked `EXAMPLE`. A value that merely
/// contains another placeholder word or a typed run (`Qwer1234!`,
/// `Test2024!x`, `Secret#77Rk`) is not a placeholder.
pub fn placeholder_value(v: &str) -> bool {
    let t = v.trim_matches(|c| matches!(c, '"' | '\'' | '`'));
    if t.is_empty() {
        return true;
    }
    // published documentation keys mark themselves in capitals
    // (`wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY`)
    if template_value(t) || t.contains("EXAMPLE") {
        return true;
    }
    let lower = t.to_ascii_lowercase();
    if EXAMPLE_MARKERS.iter().any(|m| lower.contains(m)) {
        return true;
    }
    // masked: only mask characters, at least one `x` or `*`
    if t.chars().any(|c| matches!(c, 'x' | 'X' | '*' | '•' | '●'))
        && t.chars()
            .all(|c| matches!(c, 'x' | 'X' | '*' | '•' | '●' | '.' | '#' | '-' | '_'))
    {
        return true;
    }
    if t.chars().any(|c| c.is_ascii_digit()) || !t.is_ascii() {
        return false;
    }
    t.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
        .all(|w| placeholder_words(&w.to_ascii_lowercase()))
        && t.chars().any(|c| c.is_ascii_alphanumeric())
}

/// Words right after a keyword-matched value that present it as an
/// example: `비밀번호는 Abc12345! 처럼 섞어 주세요`, `password: Abc12345!
/// (e.g.)`.
const EXAMPLE_CUES: &[&str] = &[
    "처럼",
    "같이",
    "같은",
    "와 같",
    "과 같",
    "(e.g",
    "(예",
    "(example",
    "(for example",
    "(sample",
    "e.g.",
    "for example",
];

/// Chars after a keyword-matched value that [`example_cue_after`] reads.
pub const EXAMPLE_CUE_WINDOW: usize = 16;

/// `after` (the text right after a keyword-matched value, at most
/// [`EXAMPLE_CUE_WINDOW`] chars) starts, after closing quotes and spaces,
/// with words that present the value as an example.
pub fn example_cue_after(after: &str) -> bool {
    let t = after.trim_start_matches(['"', '\'', '`', ' ', '\t', ',']);
    let lower = t.to_lowercase();
    EXAMPLE_CUES.iter().any(|c| lower.starts_with(c))
}

/// A value shaped like the passwords people write down as examples: it
/// holds a counting run of four digits (`1234`), the start of the alphabet
/// (`abc`) or the start of a keyboard row (`qwer`, `asdf`, `zxcv`). Only
/// together with [`example_cue_after`] does this make a value an example:
/// the words after a value are chosen by whoever writes the text, so on
/// their own they must not exempt a value that looks like a real secret.
pub fn example_shaped(v: &str) -> bool {
    let lower = v.to_ascii_lowercase();
    if ["abc", "qwer", "asdf", "zxcv"]
        .iter()
        .any(|w| lower.contains(w))
    {
        return true;
    }
    let digits: Vec<u8> = v.bytes().map(|b| b.wrapping_sub(b'0')).collect();
    digits
        .windows(4)
        .any(|w| w.iter().all(|d| *d <= 9) && w.windows(2).all(|p| p[1] == p[0] + 1))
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
    // `$VAR`, `%VAR%`, `@var`, `&anchor`, `*alias`: a name after a sigil
    // (`#Secr3tPw`, `@Corp2024!` and `$ecretP4ss` are passwords)
    if let Some(rest) = v.strip_prefix(['$', '%', '@', '&', '*']) {
        if sigil_name(rest.strip_suffix('%').unwrap_or(rest)) || template_value(v) {
            return true;
        }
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

/// Documentation and loopback hosts: names reserved for examples (RFC
/// 2606 / 6761: `example.com` / `.org` / `.net`, `.example`, `.test`,
/// `.invalid`, `localhost`), loopback and unspecified addresses and the
/// documentation address ranges (RFC 5737, RFC 3849). Container service
/// names (`db`, `redis`) and `.local` names (enterprise directory domains
/// such as `corp.local`) are real hosts.
fn dev_host(host: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    let h = h
        .strip_prefix('[')
        .and_then(|x| x.strip_suffix(']'))
        .unwrap_or(&h);
    if let Ok(ip) = h.parse::<std::net::IpAddr>() {
        return match ip {
            std::net::IpAddr::V4(a) => {
                let o = a.octets();
                a.is_loopback()
                    || a.is_unspecified()
                    || matches!(o, [192, 0, 2, _] | [198, 51, 100, _] | [203, 0, 113, _])
            }
            std::net::IpAddr::V6(a) => {
                let s = a.segments();
                a.is_loopback() || a.is_unspecified() || (s[0] == 0x2001 && s[1] == 0x0db8)
            }
        };
    }
    h == "localhost"
        || h.ends_with(".localhost")
        || h.ends_with(".test")
        || h.ends_with(".example")
        || h.ends_with(".invalid")
        || ["example.com", "example.org", "example.net"]
            .iter()
            .any(|d| h == *d || h.ends_with(&format!(".{d}")))
}

/// A credential in a connection URL (`scheme://user:pass@host`) that is an
/// example: the host is a documentation or loopback host, or the password
/// is as a whole a placeholder or a shipped default (`postgres`, `root`,
/// the user name itself).
pub fn dev_url_credential(user: &str, pass: &str, host: &str) -> bool {
    let p = pass.to_ascii_lowercase();
    (!user.is_empty() && p == user.to_ascii_lowercase())
        || DEFAULT_PASSWORDS.contains(&p.as_str())
        || placeholder_value(pass)
        || dev_host(host)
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
    fn example_shapes() {
        for v in [
            "Abc12345!",
            "Qwer5678!",
            "asdf!9",
            "zxcv_1",
            "P1234w",
            "x6789y",
        ] {
            assert!(example_shaped(v), "{v}");
        }
        for v in [
            "Xk9mQ2vLp7w",
            "Tr0ub4dor&3xK",
            "Zq8#mLw2Rt",
            "1357",
            "9876",
            "12 34",
        ] {
            assert!(!example_shaped(v), "{v}");
        }
    }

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
            "your-api-key",
            "changeme",
            "xxxxxxxx",
            "your_password_here",
            "${DB_PASSWORD}",
            "<password>",
        ] {
            assert!(placeholder_value(v), "{v}");
        }
        // a placeholder word or typed run inside a value is not enough
        assert!(placeholder_value("example_pw_2024"));
        for v in ["Abc12345!", "Qwer1234!", "Test2024!x", "Secret#77Rk"] {
            assert!(!placeholder_value(v), "{v}");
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
        assert!(dev_url_credential("admin", "Xk9mQ2vLp7", "[::1]"));
        assert!(!dev_url_credential("admin", "Xk9mQ2vLp7", "erp.corp.local"));
        assert!(!dev_url_credential("admin", "Xk9mQ2vLp7", "db"));
        assert!(!dev_url_credential(
            "svc",
            "Xk9mQ2vLp7",
            "prod-db.corp.internal"
        ));
        assert!(example_email("user@example.com"));
        assert!(!example_email("hong.gildong@corp.co.kr"));
    }
}
