//! Secret / credential detection in responses (docs/05 D58).
//!
//! Provider-format credentials (fixed prefixes / structure) act as
//! configured everywhere, also inside code. Documented examples
//! (`AKIAIOSFODNN7EXAMPLE`, the jwt.io sample) and obvious placeholders
//! (`ghp_xxxx...`) are ignored. Keyword rules (`password = ...`,
//! `api_key: ...`) need a literal value: references to a secret kept
//! elsewhere (`os.environ.get(...)`, `settings.API_KEY`, `$TOKEN`,
//! `GITHUB_TOKEN`) and placeholders are ignored, and a rewrite inside code
//! follows `redact_in_code`. Connection-URL credentials of local
//! development setups (`postgres:postgres@db`, `app:app@localhost`) are
//! ignored (see [`crate::examples`]).

use std::sync::OnceLock;

use regex::Regex;
use shield_config::DlpAction;
use shield_core::{Category, Finding, InspectCtx, Method};

use crate::engine::{Act, CodeRule, Hit, Scan, ScanFactory, Scanner};
use crate::examples;
use crate::util::{
    char_before, drive_regex, entropy, find_ci, trailing_run_start, word_end, word_start,
};

pub const DETECTOR: &str = "dlp.secrets";

struct Rule {
    id: &'static str,
    re: Regex,
    /// Capture group holding the secret (0 = whole match).
    group: usize,
    /// Reject when followed by a word char (fixed-format tokens).
    strict_end: bool,
    prio: u8,
}

fn rule(id: &'static str, pat: &str, group: usize, strict_end: bool, prio: u8) -> Rule {
    Rule {
        id,
        re: crate::util::new_regex(pat).unwrap_or_else(|e| panic!("bad regex for {id}: {e}")),
        group,
        strict_end,
        prio,
    }
}

/// `(rule_id, description)` for every secret rule (docs).
pub const RULE_IDS: &[&str] = &[
    "dlp.secret.aws_access_key",
    "dlp.secret.aws_secret_key",
    "dlp.secret.gcp_service_account",
    "dlp.secret.gcp_api_key",
    "dlp.secret.gcp_oauth_token",
    "dlp.secret.azure_storage_key",
    "dlp.secret.azure_sas_signature",
    "dlp.secret.azure_ad_client_secret",
    "dlp.secret.azure_api_key",
    "dlp.secret.github_token",
    "dlp.secret.gitlab_token",
    "dlp.secret.slack_token",
    "dlp.secret.slack_webhook",
    "dlp.secret.stripe_key",
    "dlp.secret.anthropic_key",
    "dlp.secret.openai_key",
    "dlp.secret.jwt",
    "dlp.secret.private_key",
    "dlp.secret.putty_key",
    "dlp.secret.db_password",
    "dlp.secret.url_credentials",
    "dlp.secret.huggingface_token",
    "dlp.secret.npm_token",
    "dlp.secret.sendgrid_key",
    "dlp.secret.telegram_bot_token",
    "dlp.secret.google_oauth_client_secret",
    "dlp.secret.google_oauth_refresh_token",
    "dlp.secret.vault_token",
    "dlp.secret.digitalocean_token",
    "dlp.secret.generic_high_entropy",
    "dlp.secret.password_phrase",
    "dlp.secret.high_entropy",
];

/// Opt-in keyword-free high-entropy rule (docs/05 D58). Off unless set in
/// `DlpOptions::secrets_high_entropy`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct HighEntropy {
    /// Minimum run length in chars.
    pub min_len: usize,
    /// Minimum Shannon entropy (bits/char) for mixed base64-like runs. Pure
    /// hex runs use `0.8 *` this value because hex tops out at 4 bits.
    pub min_entropy: f64,
    /// Action for this rule; `None` uses the secret scanner's action.
    /// Config sets it from `response_dlp.secrets_high_entropy.action`
    /// (default `alert`: hashes and base64 blobs are common in code).
    pub action: Option<DlpAction>,
}

impl Default for HighEntropy {
    fn default() -> Self {
        Self {
            min_len: 32,
            min_entropy: 4.0,
            action: None,
        }
    }
}

const ENTROPY_RUN_CAP: usize = 1024;

fn entropy_class(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '_' | '=' | '-')
}

fn entropy_run_ok(run: &str, cfg: &HighEntropy) -> bool {
    let n = run.chars().count();
    if n < cfg.min_len || run.starts_with('/') || run.matches('/').count() > 3 {
        return false;
    }
    // word-like slugs (`this-is-a-long-title-2024`)
    let pieces: Vec<&str> = run.split(['-', '_']).collect();
    if pieces.len() >= 4 {
        let wordy = pieces
            .iter()
            .filter(|p| {
                (p.len() >= 2 && p.bytes().all(|b| b.is_ascii_lowercase()))
                    || (!p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
            })
            .count();
        if wordy * 2 > pieces.len() {
            return false;
        }
    }
    let has_digit = run.chars().any(|c| c.is_ascii_digit());
    let has_alpha = run.chars().any(|c| c.is_ascii_alphabetic());
    if !has_digit || !has_alpha {
        return false;
    }
    let ent = entropy(run);
    if run.chars().all(|c| c.is_ascii_hexdigit()) {
        ent >= cfg.min_entropy * 0.8
    } else {
        ent >= cfg.min_entropy
    }
}

fn rules() -> &'static Vec<Rule> {
    static R: OnceLock<Vec<Rule>> = OnceLock::new();
    R.get_or_init(|| {
        vec![
            rule(
                "dlp.secret.aws_access_key",
                r"(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|AIPA)[A-Z0-9]{16}",
                0,
                true,
                80,
            ),
            rule(
                "dlp.secret.aws_secret_key",
                r#"(?i)aws[_\- ]?secret[_\- ]?(?:access[_\- ]?)?key["']?\s{0,3}[:=]\s{0,3}["']?([A-Za-z0-9/+=]{40})"#,
                1,
                true,
                85,
            ),
            rule(
                "dlp.secret.gcp_service_account",
                r#""type"\s{0,8}:\s{0,8}"service_account""#,
                0,
                false,
                85,
            ),
            rule("dlp.secret.gcp_api_key", r"AIza[0-9A-Za-z_-]{35}", 0, true, 80),
            rule("dlp.secret.gcp_oauth_token", r"ya29\.[0-9A-Za-z_-]{20,160}", 0, false, 80),
            rule(
                "dlp.secret.azure_storage_key",
                r"AccountKey=([A-Za-z0-9+/]{86}==)",
                1,
                false,
                85,
            ),
            rule(
                "dlp.secret.azure_sas_signature",
                r"[?&]sig=([A-Za-z0-9%+/]{40,100}={0,2})",
                1,
                false,
                70,
            ),
            rule(
                "dlp.secret.azure_ad_client_secret",
                r"[A-Za-z0-9_~.-]{3}8Q~[A-Za-z0-9_~.-]{34}",
                0,
                true,
                80,
            ),
            rule(
                "dlp.secret.azure_api_key",
                r#"(?i)(?:ocp-apim-subscription-key|azure[_-]?(?:openai[_-]?)?(?:api[_-]?)?key)["']?\s{0,3}[:=]\s{0,3}["']?([0-9a-f]{32})"#,
                1,
                true,
                75,
            ),
            rule(
                "dlp.secret.github_token",
                r"gh[pousr]_[A-Za-z0-9]{36,100}|github_pat_[A-Za-z0-9_]{22,120}",
                0,
                false,
                85,
            ),
            rule(
                "dlp.secret.gitlab_token",
                r"gl(?:pat|ptt|rt|dt|oas|ffct|soat|cbt|imt|agent)-[A-Za-z0-9_-]{20,100}",
                0,
                false,
                85,
            ),
            rule(
                "dlp.secret.slack_token",
                r"xox[abeprs]-[A-Za-z0-9-]{10,120}|xapp-\d-[A-Za-z0-9]{6,20}-\d+-[a-f0-9]{16,80}",
                0,
                false,
                85,
            ),
            rule(
                "dlp.secret.slack_webhook",
                r"https://hooks\.slack\.com/services/T[A-Z0-9]{6,}/B[A-Z0-9]{6,}/[A-Za-z0-9]{16,}",
                0,
                false,
                85,
            ),
            rule(
                "dlp.secret.stripe_key",
                r"(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,99}|whsec_[A-Za-z0-9]{24,99}",
                0,
                false,
                85,
            ),
            rule(
                "dlp.secret.anthropic_key",
                r"sk-ant-[A-Za-z0-9_-]{20,160}",
                0,
                false,
                90,
            ),
            rule(
                "dlp.secret.openai_key",
                r"sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{32,160}",
                0,
                false,
                80,
            ),
            rule(
                "dlp.secret.jwt",
                r"eyJ[A-Za-z0-9_-]{8,2000}\.eyJ[A-Za-z0-9_-]{8,2000}\.[A-Za-z0-9_-]{8,2000}",
                0,
                true,
                80,
            ),
            rule(
                "dlp.secret.putty_key",
                r"PuTTY-User-Key-File-\d:",
                0,
                false,
                85,
            ),
            rule(
                "dlp.secret.db_password",
                r"(?i)(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?|mssql|sqlserver|oracle|jdbc:[a-z0-9]{2,12})://[^\s:/@]{1,32}:([^\s@/]{1,64})@",
                1,
                false,
                85,
            ),
            rule(
                "dlp.secret.url_credentials",
                r"(?i)(?:https?|ftps?|sftp|ssh|git)://[^\s:/@]{1,32}:([^\s@/]{1,64})@",
                1,
                false,
                70,
            ),
            rule(
                "dlp.secret.huggingface_token",
                r"hf_[A-Za-z0-9]{30,64}",
                0,
                false,
                85,
            ),
            rule(
                "dlp.secret.npm_token",
                r"npm_[A-Za-z0-9]{30,64}",
                0,
                false,
                85,
            ),
            rule(
                "dlp.secret.sendgrid_key",
                r"SG\.[A-Za-z0-9_-]{16,32}\.[A-Za-z0-9_-]{32,64}",
                0,
                false,
                85,
            ),
            rule(
                "dlp.secret.telegram_bot_token",
                r"[0-9]{8,10}:A[A-Za-z0-9_-]{34}",
                0,
                true,
                80,
            ),
            rule(
                "dlp.secret.google_oauth_client_secret",
                r"GOCSPX-[A-Za-z0-9_-]{24,40}",
                0,
                false,
                85,
            ),
            rule(
                "dlp.secret.google_oauth_refresh_token",
                r"1//0[A-Za-z0-9_-]{30,200}",
                0,
                false,
                80,
            ),
            rule(
                "dlp.secret.vault_token",
                r"hv[sb]\.[A-Za-z0-9_-]{24,200}",
                0,
                false,
                85,
            ),
            rule(
                "dlp.secret.digitalocean_token",
                r"do[por]_v1_[a-f0-9]{64}",
                0,
                true,
                85,
            ),
            rule(
                "dlp.secret.password_phrase",
                r#"(?i)(?:password|passwd|pwd|passphrase|비밀번호|패스워드)[ \t]{1,3}([A-Za-z0-9_\-+/.!@#$%^&*~]{8,128})"#,
                1,
                false,
                40,
            ),
            rule(
                "dlp.secret.generic_high_entropy",
                r#"(?i)(?:secret|api[_-]?key|apikey|access[_-]?key|access[_-]?token|auth[_-]?token|bearer|token|password|passwd|pwd|passphrase|private[_-]?key|client[_-]?secret|비밀번호|패스워드|암호|시크릿|토큰)["']?(?:\s{0,3}[:=]\s{0,3}|\s{0,3}(?:는|은)\s{0,3}|\s{1,3}is\s{1,3})["']?([A-Za-z0-9_\-+/=.!@#$%^&*~]{8,128})"#,
                1,
                false,
                40,
            ),
        ]
    })
}

// ------------------------------------------------------------------ normalized views

/// High-value prefixed rules that are re-run on normalized views (RSP-8).
const VIEW_RULE_IDS: &[&str] = &[
    "dlp.secret.aws_access_key",
    "dlp.secret.github_token",
    "dlp.secret.gitlab_token",
    "dlp.secret.slack_token",
    "dlp.secret.anthropic_key",
    "dlp.secret.openai_key",
    "dlp.secret.jwt",
    "dlp.secret.huggingface_token",
];

/// Zero-width / format characters dropped by every view.
fn is_format_char(c: char) -> bool {
    matches!(c,
        '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2064}'
        | '\u{2066}'..='\u{2069}' | '\u{FEFF}' | '\u{00AD}' | '\u{180E}' | '\u{034F}'
        | '\u{061C}' | '\u{E0000}'..='\u{E007F}' | '\u{FE00}'..='\u{FE0F}')
}

/// Separators inserted inside a token (`AKIA-IOSF...`, `ghp_ab.cd...`).
fn is_token_separator(c: char) -> bool {
    matches!(
        c,
        '-' | '_' | '.' | ',' | ':' | ';' | '|' | '/' | '\\' | '·' | '•' | '‐'..='―' | '⁃' | '−'
    )
}

/// Fullwidth ASCII (U+FF01..U+FF5E) and the ideographic space folded.
fn fold_width(c: char) -> char {
    match c {
        '\u{FF01}'..='\u{FF5E}' => char::from_u32(c as u32 - 0xFEE0).unwrap_or(c),
        '\u{3000}' => ' ',
        c => c,
    }
}

/// Bytes after a candidate prefix that the normalized views cover.
const VIEW_WINDOW: usize = 512;

/// `buf[from..to]` width-folded with format chars and `drop` chars
/// removed, and the source byte range of every view byte.
fn view(
    buf: &str,
    from: usize,
    to: usize,
    drop: impl Fn(char) -> bool,
) -> (String, Vec<(usize, usize)>) {
    let mut v = String::new();
    let mut map = Vec::new();
    for (i, c) in buf[from..to].char_indices() {
        let f = fold_width(c);
        if is_format_char(c) || drop(f) {
            continue;
        }
        let (s, e) = (from + i, from + i + c.len_utf8());
        let before = v.len();
        v.push(f);
        for _ in before..v.len() {
            map.push((s, e));
        }
    }
    (v, map)
}

/// Separator-free forms of the prefixed rules for the view without
/// in-token separators: `(rule id, regex, prio)`.
fn joined_rules() -> &'static [(&'static str, Regex, u8)] {
    static R: OnceLock<Vec<(&'static str, Regex, u8)>> = OnceLock::new();
    R.get_or_init(|| {
        [
            (
                "dlp.secret.aws_access_key",
                r"(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|AIPA)[A-Z0-9]{16}",
                80,
            ),
            (
                "dlp.secret.github_token",
                r"gh[pousr][A-Za-z0-9]{36,100}|githubpat[A-Za-z0-9]{40,120}",
                85,
            ),
            ("dlp.secret.gitlab_token", r"glpat[A-Za-z0-9]{20,100}", 85),
            (
                "dlp.secret.slack_token",
                r"xox[abeprs][A-Za-z0-9]{10,120}",
                85,
            ),
            ("dlp.secret.anthropic_key", r"skant[A-Za-z0-9]{20,160}", 90),
            (
                "dlp.secret.openai_key",
                r"sk(?:proj|svcacct|admin)?[A-Za-z0-9]{32,160}",
                80,
            ),
            ("dlp.secret.huggingface_token", r"hf[A-Za-z0-9]{30,64}", 85),
        ]
        .into_iter()
        .map(|(id, pat, prio)| (id, crate::util::new_regex(pat).expect("static regex"), prio))
        .collect()
    })
}

/// A prefix of a [`VIEW_RULE_IDS`] token at a word start (lowercase
/// prefixes must be followed by a separator: `sk-`, `ghp_`, `hf_` ...).
/// The reference for [`view_prefix_starts`], which finds the same match
/// starts with a literal search (this regex starts with a char class,
/// which rules one out: on prose it cost as much as every rule together).
#[cfg(test)]
fn view_prefix_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        crate::util::new_regex(
            r"(?:^|[^A-Za-z0-9])(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|AIPA|eyJ|(?:gh[pousr]|github|glpat|xox[abeprs]|sk|hf)[^A-Za-z0-9])",
        )
        .expect("static regex")
    })
}

/// The prefixes of [`view_prefix_re`] without its leading boundary.
fn view_literal_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        crate::util::new_regex(
            r"AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|AIPA|eyJ|(?:gh[pousr]|github|glpat|xox[abeprs]|sk|hf)[^A-Za-z0-9]",
        )
        .expect("static regex")
    })
}

/// The start of every [`view_prefix_re`] match in `text`, in order (the
/// match includes the boundary char before the prefix). A prefix (no two
/// alternatives match at the same place, so its end is the regex's) counts
/// at the start of `text` or after a char other than `[A-Za-z0-9]`, unless
/// that char ends the previous match (non-overlapping matches, like the
/// regex's). A literal occurrence skipped because it overlaps an earlier
/// literal match starts after a letter of it, so it would not count either.
fn view_prefix_starts(text: &str) -> impl Iterator<Item = usize> + '_ {
    let mut last_end = 0;
    view_literal_re().find_iter(text).filter_map(move |m| {
        let start = match text[..m.start()].chars().next_back() {
            None => m.start(),
            Some(c) if !c.is_ascii_alphanumeric() => m.start() - c.len_utf8(),
            Some(_) => return None,
        };
        if start < last_end {
            return None;
        }
        last_end = m.end();
        Some(start)
    })
}

/// Random-looking enough for a token found only in a normalized view
/// (keeps separator-free identifiers and merged words out).
fn view_value_ok(id: &str, val: &str) -> bool {
    let count = |f: fn(&char) -> bool| val.chars().filter(f).count();
    let (up, lo, dg) = (
        count(char::is_ascii_uppercase),
        count(char::is_ascii_lowercase),
        count(char::is_ascii_digit),
    );
    match id {
        "dlp.secret.aws_access_key" => true,
        "dlp.secret.slack_token" => dg >= 6,
        "dlp.secret.jwt" => true,
        _ => dg >= 2 && up >= 2 && lo >= 2,
    }
}

impl SecretScanner {
    /// The high-value prefixed rules on three normalized views of
    /// `buf[from..]`: blanks removed (`AKIA IOSF ODNN ...`, fullwidth,
    /// zero-width), in-token separators removed but blanks kept
    /// (`AKIA-IOSFODNN7...`, `ghp_ab-cd...`), and for AWS keys both removed.
    /// Matches are mapped back to the original span.
    fn scan_views(&self, buf: &str, from: usize, hits: &mut Vec<Hit>) {
        if from >= buf.len() {
            return;
        }
        // Cheap gate: an intact prefix at a word start, or fullwidth /
        // format characters that could hide one.
        let tail = &buf[from..];
        let hidden = !tail.is_ascii()
            && tail
                .chars()
                .any(|c| is_format_char(c) || ('\u{FF01}'..='\u{FF5E}').contains(&c));
        // views only around candidate prefixes (found on the width-folded,
        // format-char-free text when the window has such characters)
        let folded = hidden.then(|| view(buf, from, buf.len(), |_| false));
        let starts: Vec<usize> = match &folded {
            Some((v, map)) => view_prefix_starts(v).map(|s| map[s].0).collect(),
            None => view_prefix_starts(tail).map(|s| from + s).collect(),
        };
        let mut ranges: Vec<(usize, usize)> = Vec::new();
        for s in starts {
            let mut e = (s + VIEW_WINDOW).min(buf.len());
            while !buf.is_char_boundary(e) {
                e += 1;
            }
            match ranges.last_mut() {
                Some(last) if s <= last.1 => last.1 = last.1.max(e),
                _ => ranges.push((s, e)),
            }
        }
        for (s, e) in ranges {
            self.scan_views_in(buf, s, e, hits);
        }
    }

    fn scan_views_in(&self, buf: &str, from: usize, to: usize, hits: &mut Vec<Hit>) {
        let overlaps =
            |hits: &Vec<Hit>, s: usize, e: usize| hits.iter().any(|h| h.start < e && s < h.end);
        // boundaries are checked on the original text (views merge words)
        let bounded = |s: usize, e: usize, strict_end: bool| {
            let alnum = |c: char| fold_width(c).is_ascii_alphanumeric();
            !buf[..s].chars().next_back().is_some_and(alnum)
                && (!strict_end || !buf[e..].chars().next().is_some_and(alnum))
        };

        // 1. blanks removed: the original regexes
        let (v, map) = view(buf, from, to, char::is_whitespace);
        if v.len() != to - from || !buf[from..to].is_ascii() {
            for r in rules().iter().filter(|r| VIEW_RULE_IDS.contains(&r.id)) {
                for m in r.re.find_iter(&v) {
                    let (s, e) = (map[m.start()].0, map[m.end() - 1].1);
                    if !bounded(s, e, r.strict_end)
                        || !view_value_ok(r.id, m.as_str())
                        || examples::example_credential(r.id, m.as_str())
                    {
                        continue;
                    }
                    if !overlaps(hits, s, e) {
                        hits.push(self.hit(r.id, r.prio, s, e, e, m.as_str()));
                    }
                }
            }
        }

        // 2. in-token separators removed (blanks kept), 3. both removed
        let has_sep = buf[from..to].chars().any(is_token_separator);
        if !has_sep {
            return;
        }
        for both in [false, true] {
            let (v, map) = if both {
                view(buf, from, to, |c| {
                    c.is_whitespace() || is_token_separator(c)
                })
            } else {
                view(buf, from, to, is_token_separator)
            };
            for (id, re, prio) in joined_rules() {
                if both && *id != "dlp.secret.aws_access_key" {
                    continue;
                }
                for m in re.find_iter(&v) {
                    let (s, e) = (map[m.start()].0, map[m.end() - 1].1);
                    if !bounded(s, e, true)
                        || !view_value_ok(id, m.as_str())
                        || examples::example_credential(id, m.as_str())
                    {
                        continue;
                    }
                    if !overlaps(hits, s, e) {
                        hits.push(self.hit(id, *prio, s, e, e, m.as_str()));
                    }
                }
            }
        }
    }
}

fn pem_header() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        crate::util::new_regex(r"-----BEGIN (?:[A-Z0-9]{2,12} ){0,3}PRIVATE KEY(?: BLOCK)?-----")
            .unwrap()
    })
}

const PEM_CAP: usize = 16 * 1024;

fn generic_value_ok(val: &str, keyword: &str) -> bool {
    if examples::placeholder_value(val) {
        return false;
    }
    let has_alpha = val.chars().any(|c| c.is_alphabetic());
    let has_digit = val.chars().any(|c| c.is_ascii_digit());
    let has_sym = val.chars().any(|c| !c.is_alphanumeric());
    let ent = entropy(val);
    let n = val.chars().count();
    let kw = keyword.to_lowercase();
    let is_pw = kw.contains("pass")
        || kw.contains("pwd")
        || kw.contains("비밀번호")
        || kw.contains("패스워드")
        || kw.contains("암호");
    if n >= 20 && ent >= 3.5 {
        return true;
    }
    if !has_alpha || !(has_digit || has_sym) {
        return false;
    }
    if is_pw {
        n >= 8 && ent >= 2.8
    } else {
        n >= 12 && ent >= 3.2
    }
}

fn evidence(id: &str, val: &str) -> String {
    let head: String = val.chars().take(4).collect();
    format!(
        "{}: {head}**** (len {})",
        id.trim_start_matches("dlp.secret."),
        val.chars().count()
    )
}

/// Keyword-based and keyword-free guesses are rewritten inside code only
/// as `redact_in_code` says; provider formats always act.
fn code_rule(id: &str) -> CodeRule {
    match id {
        "dlp.secret.generic_high_entropy"
        | "dlp.secret.password_phrase"
        | "dlp.secret.high_entropy" => CodeRule::Content,
        _ => CodeRule::Always,
    }
}

/// `scheme://user:pass@host` credential of a local setup or placeholder.
fn dev_url_credential(buf: &str, whole: regex::Match<'_>, pass: regex::Match<'_>) -> bool {
    let w = whole.as_str();
    let user_start = w.find("://").map_or(0, |i| i + 3);
    let user_end = pass.start().saturating_sub(whole.start() + 1);
    let user = w.get(user_start..user_end).unwrap_or("");
    let rest = &buf[whole.end()..];
    let host_end = rest
        .find(|c: char| c.is_whitespace() || "/:?#\"'`)>,;".contains(c))
        .unwrap_or(rest.len());
    examples::dev_url_credential(user, pass.as_str(), &rest[..host_end])
}

pub struct SecretScanner {
    action: DlpAction,
    entropy: Option<HighEntropy>,
}

impl SecretScanner {
    fn act(&self, id: &str) -> Act {
        let action = match (id, self.entropy) {
            (
                "dlp.secret.high_entropy",
                Some(HighEntropy {
                    action: Some(a), ..
                }),
            ) => a,
            _ => self.action,
        };
        match action {
            DlpAction::Block => Act::Block,
            DlpAction::Alert => Act::Alert,
            DlpAction::Redact => Act::Replace(format!(
                "[REDACTED:{}]",
                id.trim_start_matches("dlp.secret.")
            )),
        }
    }

    fn hit(&self, id: &'static str, prio: u8, s: usize, e: usize, reach: usize, val: &str) -> Hit {
        let f = Finding::new(DETECTOR, id, Category::Secret, Method::Deterministic, 1.0)
            .with_evidence(evidence(id, val));
        Hit::new(s, e, prio, self.act(id), f)
            .with_reach(reach)
            .with_code(code_rule(id))
    }
}

impl Scanner for SecretScanner {
    fn holdback(&self) -> usize {
        200
    }

    fn scan(&mut self, buf: &str, from: usize, final_: bool) -> Scan {
        let mut hits = Vec::new();
        for r in rules() {
            let start_pos = if r.group > 0 {
                // keyword prefixes may live in the look-behind context
                from - crate::util::look_back(buf, from, 48).len()
            } else {
                from
            };
            let mut found: Vec<Hit> = Vec::new();
            drive_regex(
                &r.re,
                buf,
                start_pos,
                |c| {
                    let whole = c.get(0)?;
                    let g = c.get(r.group)?;
                    let (s, mut e) = (g.start(), g.end());
                    if s < from {
                        return None;
                    }
                    if r.group == 0 && !word_start(buf, whole.start()) {
                        return None;
                    }
                    let mut val = g.as_str();
                    let keyword_rule = r.id == "dlp.secret.generic_high_entropy"
                        || r.id == "dlp.secret.password_phrase";
                    if keyword_rule {
                        let kw = whole.as_str();
                        let next = buf[g.end()..].chars().next();
                        let trimmed = val.trim_end_matches(['.', ',', ';', ':', '!']);
                        e -= val.len() - trimmed.len();
                        val = trimmed;
                        if examples::reference_value(val, next) || !generic_value_ok(val, kw) {
                            return None;
                        }
                    } else if r.id == "dlp.secret.db_password"
                        || r.id == "dlp.secret.url_credentials"
                    {
                        if dev_url_credential(buf, whole, g) {
                            return None;
                        }
                    } else if r.id != "dlp.secret.gcp_service_account"
                        && r.id != "dlp.secret.putty_key"
                        && examples::example_credential(r.id, val)
                    {
                        return None;
                    }
                    if r.strict_end && !word_end(buf, whole.end()) {
                        return None;
                    }
                    if r.id == "dlp.secret.gcp_service_account" || r.id == "dlp.secret.putty_key" {
                        val = whole.as_str();
                    }
                    let h = self.hit(r.id, r.prio, s, e, whole.end(), val);
                    Some((whole.end().max(e), h))
                },
                &mut found,
            );
            hits.extend(found);
        }

        self.scan_views(buf, from, &mut hits);

        // opt-in keyword-free high-entropy runs
        if let Some(cfg) = self.entropy {
            let re = entropy_re();
            let start_pos = from - crate::util::look_back(buf, from, 1).len();
            let mut found: Vec<Hit> = Vec::new();
            drive_regex(
                re,
                buf,
                start_pos,
                |c| {
                    let m = c.get(0)?;
                    let (s, e) = (m.start(), m.end());
                    if s < from || char_before(buf, s).is_some_and(entropy_class) {
                        return None;
                    }
                    if buf[..s].ends_with("base64,") || !entropy_run_ok(m.as_str(), &cfg) {
                        return None;
                    }
                    let h = self.hit("dlp.secret.high_entropy", 30, s, e, e, m.as_str());
                    Some((e, h))
                },
                &mut found,
            );
            hits.extend(found);
        }

        // PEM private keys: whole block when the footer is within the cap.
        let mut pos = from;
        let mut open_from = None;
        while let Some(m) = pem_header().find_at(buf, pos) {
            let s = m.start();
            let tail = &buf[m.end()..];
            let limit = tail.len().min(PEM_CAP);
            let limit = (0..=limit)
                .rev()
                .find(|&i| tail.is_char_boundary(i))
                .unwrap_or(0);
            let footer = find_ci(&tail[..limit], "-----end ", 0).and_then(|i| {
                tail[i + 9..limit]
                    .find("-----")
                    .map(|j| m.end() + i + 9 + j + 5)
            });
            match footer {
                Some(end) => {
                    hits.push(self.hit("dlp.secret.private_key", 95, s, end, end, "PRIVATE KEY"));
                    pos = end;
                }
                None => {
                    if !final_ && tail.len() < PEM_CAP {
                        open_from = Some(s);
                        break;
                    }
                    hits.push(self.hit(
                        "dlp.secret.private_key",
                        95,
                        s,
                        m.end(),
                        m.end(),
                        "PRIVATE KEY",
                    ));
                    pos = m.end();
                }
            }
        }

        if !final_ && open_from.is_none() {
            // JWTs have no upper size bound worth a fixed window: hold while an
            // `eyJ...` token is still being written.
            let run = trailing_run_start(buf, 4096, |c| {
                c.is_ascii_alphanumeric() || "_-.".contains(c)
            });
            if let Some(rs) = run {
                if let Some(i) = buf[rs..].find("eyJ") {
                    if word_start(buf, rs + i) {
                        open_from = Some(rs + i);
                    }
                }
            }
        }
        if !final_ && self.entropy.is_some() {
            if let Some(rs) = trailing_run_start(buf, ENTROPY_RUN_CAP, entropy_class) {
                open_from = Some(open_from.map_or(rs, |o: usize| o.min(rs)));
            }
        }
        Scan { hits, open_from }
    }
}

fn entropy_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| crate::util::new_regex(r"[A-Za-z0-9+/_=-]{16,1024}").unwrap())
}

/// Builds the secret inspector factory.
pub fn factory(
    action: DlpAction,
    holdback: usize,
) -> ScanFactory<impl Fn(&InspectCtx) -> Option<Box<dyn Scanner>> + Send + Sync> {
    factory_with(action, holdback, None)
}

/// Like [`factory`], with the optional high-entropy rule.
pub fn factory_with(
    action: DlpAction,
    holdback: usize,
    entropy: Option<HighEntropy>,
) -> ScanFactory<impl Fn(&InspectCtx) -> Option<Box<dyn Scanner>> + Send + Sync> {
    ScanFactory::new("dlp.secrets", holdback, move |_| {
        Some(Box::new(SecretScanner { action, entropy }))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The literal search finds exactly the match starts of the
    /// view-prefix regex.
    #[test]
    fn view_prefix_starts_match_the_regex() {
        let parts = [
            "AKIA", "ASIA", "eyJ", "sk", "sk-", "hf_", "ghp_", "ghx", "github-", "glpat.", "xoxb-",
            "xoxz", "a", "Z9", "-", "_", " ", "\n", "한", "\u{200B}", "k", "ey", "ｓ",
        ];
        let mut seed = 0x2545_F491_4F6C_DD1D_u64;
        let mut matched = 0;
        for _ in 0..50_000 {
            let mut s = String::new();
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            for k in 0..(seed % 8 + 1) {
                let i = (seed >> (7 * k)) as usize % parts.len();
                s.push_str(parts[i]);
            }
            let want: Vec<usize> = view_prefix_re().find_iter(&s).map(|m| m.start()).collect();
            matched += usize::from(!want.is_empty());
            assert_eq!(view_prefix_starts(&s).collect::<Vec<_>>(), want, "{s:?}");
        }
        assert!(matched > 5_000, "{matched}");
        assert_eq!(
            view_prefix_starts("ask the desk about risk, skip; xhf_").count(),
            0
        );
        assert_eq!(
            view_prefix_starts("sk-sk- -sk-").collect::<Vec<_>>(),
            [0, 7]
        );
    }
}
