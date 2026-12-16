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

use aho_corasick::{AhoCorasick, AhoCorasickKind, MatchKind};
use regex::Regex;
use shield_config::DlpAction;
use shield_core::{Category, Finding, InspectCtx, Method};

use crate::decoded::Spread;
use crate::engine::{Act, CodeRule, Hit, Scan, ScanFactory, Scanner};
use crate::examples;
use crate::util::{
    char_before, drive_regex, entropy, trailing_run_start, word_end, word_start, Taken,
};

pub const DETECTOR: &str = "dlp.secrets";

struct Rule {
    id: &'static str,
    re: Regex,
    /// Literals one of which every match contains (ASCII case-insensitive),
    /// starting `back.0..=back.1` bytes after the match start; see
    /// [`Prefilter`].
    lits: &'static [&'static str],
    back: (usize, usize),
    /// Capture group holding the secret (0 = whole match).
    group: usize,
    /// Reject when followed by a word char (fixed-format tokens).
    strict_end: bool,
    prio: u8,
}

fn rule(id: &'static str, pat: &str, group: usize, strict_end: bool, prio: u8) -> Rule {
    let (lits, back) = rule_literals(id);
    Rule {
        id,
        re: crate::util::new_regex(pat).unwrap_or_else(|e| panic!("bad regex for {id}: {e}")),
        lits,
        back,
        group,
        strict_end,
        prio,
    }
}

/// The literals of each rule's pattern (see [`Rule::lits`]): a match can
/// only start at an occurrence of one of them (`back` bytes before it).
/// Keep in sync with the patterns in [`rules`]; `prefilter_matches_full_scan`
/// checks the result against running every regex.
fn rule_literals(id: &str) -> (&'static [&'static str], (usize, usize)) {
    const START: (usize, usize) = (0, 0);
    match id {
        "dlp.secret.aws_access_key" => (
            &[
                "AKIA", "ASIA", "AGPA", "AIDA", "AROA", "ANPA", "ANVA", "AIPA",
            ],
            START,
        ),
        "dlp.secret.aws_secret_key" => (&["aws"], START),
        "dlp.secret.gcp_service_account" => (&["\"type\""], START),
        "dlp.secret.gcp_api_key" => (&["AIza"], START),
        "dlp.secret.gcp_oauth_token" => (&["ya29."], START),
        "dlp.secret.azure_storage_key" => (&["AccountKey="], START),
        "dlp.secret.azure_sas_signature" => (&["?sig=", "&sig="], START),
        // `[A-Za-z0-9_~.-]{3}8Q~`: three single-byte chars before it.
        "dlp.secret.azure_ad_client_secret" => (&["8Q~"], (3, 3)),
        "dlp.secret.azure_api_key" => (&["ocp-apim-", "azure"], START),
        "dlp.secret.github_token" => (
            &["ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"],
            START,
        ),
        "dlp.secret.gitlab_token" => (
            &[
                "glpat-", "glptt-", "glrt-", "gldt-", "gloas-", "glffct-", "glsoat-", "glcbt-",
                "glimt-", "glagent-",
            ],
            START,
        ),
        "dlp.secret.slack_token" => (
            &[
                "xoxa-", "xoxb-", "xoxe-", "xoxp-", "xoxr-", "xoxs-", "xapp-",
            ],
            START,
        ),
        "dlp.secret.slack_webhook" => (&["https://hooks.slack.com/services/T"], START),
        "dlp.secret.stripe_key" => (
            &["sk_live_", "sk_test_", "rk_live_", "rk_test_", "whsec_"],
            START,
        ),
        "dlp.secret.anthropic_key" => (&["sk-ant-"], START),
        "dlp.secret.openai_key" => (&["sk-"], START),
        "dlp.secret.jwt" => (&["eyJ"], START),
        "dlp.secret.putty_key" => (&["PuTTY-User-Key-File-"], START),
        "dlp.secret.db_password" => (
            &[
                "postgres",
                "mysql",
                "mariadb",
                "mongodb",
                "redis",
                "amqp",
                "mssql",
                "sqlserver",
                "oracle",
                "jdbc:",
            ],
            START,
        ),
        "dlp.secret.url_credentials" => (&["http", "ftp", "sftp", "ssh", "git"], START),
        "dlp.secret.huggingface_token" => (&["hf_"], START),
        "dlp.secret.npm_token" => (&["npm_"], START),
        "dlp.secret.sendgrid_key" => (&["SG."], START),
        // `[0-9]{8,10}:A`: 8 to 10 digits before it.
        "dlp.secret.telegram_bot_token" => (&[":A"], (8, 10)),
        "dlp.secret.google_oauth_client_secret" => (&["GOCSPX-"], START),
        "dlp.secret.google_oauth_refresh_token" => (&["1//0"], START),
        "dlp.secret.vault_token" => (&["hvs.", "hvb."], START),
        "dlp.secret.digitalocean_token" => (&["dop_v1_", "doo_v1_", "dor_v1_"], START),
        "dlp.secret.password_phrase" => (
            &[
                "password",
                "passwd",
                "pwd",
                "passphrase",
                "비밀번호",
                "패스워드",
            ],
            START,
        ),
        "dlp.secret.generic_high_entropy" => (
            &[
                "secret",
                "api",
                "access",
                "auth",
                "bearer",
                "token",
                "password",
                "passwd",
                "pwd",
                "passphrase",
                "private",
                "client",
                "비밀번호",
                "비번",
                "패스워드",
                "암호",
                "시크릿",
                "토큰",
            ],
            START,
        ),
        _ => panic!("no literals for secret rule {id}"),
    }
}

/// One pass over the text instead of one search per rule: the literals of
/// every rule ([`rule_literals`]) in one ASCII-case-insensitive
/// Aho-Corasick automaton give, per rule, every position where a match
/// could start. A rule without such a position cannot match and is
/// skipped; the others search from their first candidate and, after each
/// match, resume at the next candidate instead of the next char
/// ([`drive_candidates`]). Every match start is a candidate, so the hits are
/// exactly those of running each regex over the whole text.
///
/// Case-insensitive rules (`(?i)`) use Unicode simple case folding, under
/// which `ſ` (U+017F) matches `s` and the Kelvin sign (U+212A) matches `k`
/// (no other non-ASCII char folds to an ASCII letter); text containing
/// either is scanned rule by rule.
struct Prefilter {
    ac: AhoCorasick,
    /// Per automaton pattern: `(rule index, back.0, back.1)`.
    owners: Vec<Vec<(usize, usize, usize)>>,
}

fn prefilter() -> &'static Prefilter {
    static P: OnceLock<Prefilter> = OnceLock::new();
    P.get_or_init(|| {
        let mut pats: Vec<String> = Vec::new();
        let mut owners: Vec<Vec<(usize, usize, usize)>> = Vec::new();
        for (ri, r) in rules().iter().enumerate() {
            for lit in r.lits {
                let key = lit.to_ascii_lowercase();
                let i = match pats.iter().position(|p| *p == key) {
                    Some(i) => i,
                    None => {
                        pats.push(key);
                        owners.push(Vec::new());
                        pats.len() - 1
                    }
                };
                owners[i].push((ri, r.back.0, r.back.1));
            }
        }

        let ac = AhoCorasick::builder()
            .ascii_case_insensitive(true)
            .match_kind(MatchKind::Standard)
            .kind(Some(AhoCorasickKind::DFA))
            .build(&pats)
            .expect("secret literals");
        Prefilter { ac, owners }
    })
}

/// Chars that match an ASCII letter under Unicode simple case folding.
fn folds_to_ascii(c: char) -> bool {
    matches!(c, '\u{17F}' | '\u{212A}')
}

/// [`drive_regex`] over the match starts in `cands` (sorted): the same
/// matches, found without searching the text between candidates (every
/// match starts at a candidate; the patterns have no look-behind).
fn drive_candidates<T>(
    re: &Regex,
    buf: &str,
    start: usize,
    cands: &[usize],
    mut accept: impl FnMut(&regex::Captures<'_>) -> Option<(usize, T)>,
    out: &mut Vec<T>,
) {
    let mut pos = start;
    let mut i = 0;
    loop {
        while cands.get(i).is_some_and(|&c| c < pos) {
            i += 1;
        }
        let Some(&s) = cands.get(i) else {
            break;
        };
        let Some(caps) = re.captures_at(buf, s) else {
            break;
        };
        let ms = caps.get(0).expect("group 0").start();
        match accept(&caps) {
            Some((end, t)) => {
                pos = end.max(ms + 1);
                out.push(t);
            }
            None => pos = ms + buf[ms..].chars().next().map_or(1, char::len_utf8),
        }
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
                r"(?i)(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?|mssql|sqlserver|oracle|jdbc:[a-z0-9]{2,12})://[^\s:/@]{0,32}:([^\s@/]{1,64})@",
                1,
                false,
                85,
            ),
            rule(
                "dlp.secret.url_credentials",
                r"(?i)(?:https?|ftps?|sftp|ssh|git)://[^\s:/@]{0,32}:([^\s@/]{1,64})@",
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
                r#"(?i)(?:secret|api[_-]?key|apikey|access[_-]?key|access[_-]?token|auth[_-]?token|bearer|token|password|passwd|pwd|passphrase|private[_-]?key|client[_-]?secret|비밀번호|비번|패스워드|암호|시크릿|토큰)["']?(?:\s{0,3}[:=]\s{0,3}|\s{0,3}(?:는|은)\s{0,3}|\s{1,3}is\s{1,3})["']?([A-Za-z0-9_\-+/=.!@#$%^&*~]{8,128})"#,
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

/// Whether `s` contains a UTF-8 lead byte of a format char or of
/// fullwidth ASCII: U+00AD (C2), U+034F (CD), U+061C (D8), U+180E (E1),
/// U+200B..U+2069 (E2), U+FE00..U+FEFF and U+FF01..U+FF5E (EF),
/// U+E0000..U+E007F (F3). A byte test that rules out most non-ASCII text
/// (Hangul is EA..ED) before the char-by-char check.
fn may_hide(s: &str) -> bool {
    !s.is_ascii()
        && crate::util::any_byte(s.as_bytes(), |b| {
            matches!(b, 0xC2 | 0xCD | 0xD8 | 0xE1 | 0xE2 | 0xEF | 0xF3)
        })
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
        // (a DigitalOcean token is 64 lower-case hex digits)
        "dlp.secret.slack_token" | "dlp.secret.digitalocean_token" => dg >= 6,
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
        let hidden = may_hide(tail)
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
        if ranges.is_empty() {
            return;
        }
        let mut taken = Taken::new(hits.iter().map(|h| (h.start, h.end)));
        for (s, e) in ranges {
            self.scan_views_in(buf, s, e, &mut taken, hits);
        }
    }

    fn scan_views_in(
        &self,
        buf: &str,
        from: usize,
        to: usize,
        taken: &mut Taken,
        hits: &mut Vec<Hit>,
    ) {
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
                    if taken.claim(s, e) {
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
                    if taken.claim(s, e) {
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
        crate::util::new_regex(
            r"(?i)-----[ \t]{0,4}BEGIN[ \t]{1,4}(?:[A-Z0-9]{2,12}[ \t]{1,4}){0,3}PRIVATE[ \t]{1,4}KEY(?:[ \t]{1,4}BLOCK)?[ \t]{0,4}-----",
        )
        .unwrap()
    })
}

/// The footer line of a PEM block (`-----END ... -----`), in any case and
/// spacing like the header.
fn pem_footer() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        crate::util::new_regex(r"(?i)-----[ \t]{0,4}END[ \t][^\n-]{0,64}-----").unwrap()
    })
}

const PEM_CAP: usize = 16 * 1024;
/// Longest private key block in an encoded run that is held until its
/// footer, in chars of the run (three chars per char of the key, as in
/// percent-escapes; line breaks and separators count).
const ENCODED_PEM_CAP: usize = 3 * PEM_CAP;

/// `비번` is short for 비밀번호 (password) and also means "off duty": after
/// it only a value with letters and digits that is not a date, a time or a
/// shift note counts (`비번: Qwer1234!`, not `비번: 2024-12-25T09:00`,
/// `비번은 09:00am-06:00pm`, `비번: Night-shift`).
fn off_duty_shape(val: &str) -> bool {
    let lower = val.to_ascii_lowercase();
    // letters a date or time may carry
    let rest = lower.replace("am", "").replace("pm", "");
    let letters = rest
        .chars()
        .filter(|c| c.is_ascii_alphabetic() && !matches!(c, 't' | 'z'))
        .count();
    let digits = val.chars().filter(char::is_ascii_digit).count();
    letters < 2 || digits == 0
}

fn generic_value_ok(val: &str, keyword: &str) -> bool {
    if examples::placeholder_value(val) {
        return false;
    }
    if keyword.contains("비번") && !keyword.contains("비밀번호") && off_duty_shape(val) {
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
        || kw.contains("비번")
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
    // `[::1]:5432`: a bracketed IPv6 literal ends at `]`
    let host_end = match rest.strip_prefix('[') {
        Some(r) => r.find(']').map_or(rest.len(), |i| i + 2),
        None => rest
            .find(|c: char| c.is_whitespace() || "/:?#\"'`)>,;".contains(c))
            .unwrap_or(rest.len()),
    };
    examples::dev_url_credential(user, pass.as_str(), &rest[..host_end])
}

pub struct SecretScanner {
    action: DlpAction,
    entropy: Option<HighEntropy>,
    /// Candidate match starts per rule, reused between scans.
    cands: Vec<Vec<usize>>,
    /// Encoded layers above this scan (0: the original text; see
    /// [`crate::decoded`]).
    depth: u8,
    /// How the text of this scan was written, when `depth > 0`.
    reading: Reading,
    /// Start of a private key whose footer has not arrived yet (of the
    /// last scan).
    pem_open: Option<usize>,
}

/// Which rules read a text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reading {
    /// The original text, or an encoded run that is text as a whole: every
    /// rule, as for a plain text.
    Text,
    /// An encoded run that is text in part only: the rules of a definite
    /// form ([`definite_rule`]).
    Part,
    /// A one-to-one reading of the original text (joined, reversed,
    /// ROT13), which exists for every text: the rules of a definite form,
    /// and a token must look random ([`view_value_ok`]), so that a long
    /// identifier written backwards is not taken for a key.
    Derived,
}

/// Rules of a definite form (a key prefix or structure, a private key, a
/// token, a connection URL with a password). The others judge a value by
/// the keyword before it: they are read in a run that decodes to text as a
/// whole, with the plain text before the run. The opt-in high-entropy rule
/// judges the encoded run itself and is not read in decoded text.
fn definite_rule(id: &str) -> bool {
    !matches!(
        id,
        "dlp.secret.generic_high_entropy"
            | "dlp.secret.password_phrase"
            | "dlp.secret.high_entropy"
    )
}

/// Rules whose value is a random token: in a [`Reading::Derived`] text it
/// must look random ([`view_value_ok`]). Structured matches (a
/// connection URL, a private key, a service account) are judged by their
/// rule.
fn token_rule(id: &str) -> bool {
    !matches!(
        id,
        "dlp.secret.db_password"
            | "dlp.secret.url_credentials"
            | "dlp.secret.private_key"
            | "dlp.secret.gcp_service_account"
            | "dlp.secret.putty_key"
            | "dlp.secret.aws_secret_key"
            | "dlp.secret.azure_storage_key"
            | "dlp.secret.azure_api_key"
            | "dlp.secret.azure_sas_signature"
    )
}

/// A URL credential at `pos` of a URL whose `://` is not escaped: the plain
/// rule read it, and an escape in such a URL is part of the password
/// (`user:p%40ss@host`), not a delimiter.
fn plain_url_credential(id: &str, buf: &str, pos: usize) -> bool {
    matches!(id, "dlp.secret.db_password" | "dlp.secret.url_credentials") && {
        let head = &buf[..pos];
        let start = head
            .rfind(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '='))
            .map_or(0, |i| i + 1);
        head[start..].contains("://")
    }
}

impl SecretScanner {
    fn new(action: DlpAction, entropy: Option<HighEntropy>) -> Self {
        Self {
            action,
            entropy,
            cands: Vec::new(),
            depth: 0,
            reading: Reading::Text,
            pem_open: None,
        }
    }

    /// Secrets in other written forms of `buf[from..]` (see
    /// [`crate::decoded`]): one hit on a whole encoded run, hits on the
    /// chars of the value in a longer run, a text with percent-escapes and
    /// the one-to-one readings. Returns where a private key written in such
    /// a form is still open.
    fn scan_decoded(
        &self,
        buf: &str,
        from: usize,
        final_: bool,
        marks: &crate::decoded::Marks,
        hits: &mut Vec<Hit>,
    ) -> Option<usize> {
        if self.depth >= crate::decoded::MAX_DEPTH {
            return None;
        }
        let top = self.depth == 0;
        let found = crate::decoded::find(
            buf,
            from,
            final_,
            crate::decoded::Forms {
                encoded: true,
                spaced: top,
                reversed: top,
                depth: self.depth,
            },
            marks,
        );
        let mut open_from = found.open_from;
        if found.list.is_empty() {
            return open_from;
        }
        let mut taken = Taken::new(hits.iter().map(|h| (h.start, h.end)));
        let mut spread = Spread::new(hits.iter().map(|h| (h.start, h.end)));
        let plain = hits.len();
        for d in &found.list {
            if d.on_run() && !d.spread && taken.overlaps(d.start, d.end) {
                continue;
            }
            let mut inner = SecretScanner {
                depth: self.depth + 1,
                reading: match (d.encoded(), d.any_whole()) {
                    (true, true) => Reading::Text,
                    (true, false) => Reading::Part,
                    (false, _) => Reading::Derived,
                },
                ..SecretScanner::new(self.action, None)
            };
            let (text, at) = if d.encoded() {
                d.with_context(buf)
            } else {
                (d.text.clone(), 0)
            };
            // a run the stream is still writing: a private key in it is
            // held until its footer
            let writing = !final_ && d.encoded() && d.open;
            let mut inner_hits = inner.scan_impl(&text, at, !writing, true).hits;
            if let Some(p) = inner.pem_open.filter(|_| writing) {
                let s = d.source(p - at, p - at + 1).0.max(from);
                if buf.len() - s < ENCODED_PEM_CAP {
                    open_from = Some(open_from.map_or(s, |o| o.min(s)));
                } else {
                    // as for a plain key without a footer
                    inner_hits = inner.scan_impl(&text, at, true, true).hits;
                }
            }
            // the rules that judge a value by its keyword read whole text
            inner_hits.retain(|h| {
                inner.reading != Reading::Text
                    || definite_rule(&h.finding.rule_id)
                    || d.whole_at(h.start - at, h.end - at)
            });
            inner_hits.sort_by_key(|h| (h.start, std::cmp::Reverse(h.prio)));
            if d.on_run() {
                if let Some(best) = inner_hits.iter().max_by_key(|h| h.prio) {
                    let (mut s, mut e) = (d.start, d.end);
                    if d.spread {
                        match spread.claim(s, e, true) {
                            Some(part) => (s, e) = part,
                            None => continue,
                        }
                    }
                    taken.add(s, e);
                    let reach = d.reach(e, e, buf.len());
                    hits.push(self.decoded_hit(best, d.form, s, e).with_reach(reach));
                }
                continue;
            }
            for ih in &inner_hits {
                let (mut s, mut e) = d.source(ih.start - at, ih.end - at);
                if d.form == crate::decoded::Form::Percent
                    && plain_url_credential(&ih.finding.rule_id, buf, s)
                {
                    continue;
                }
                if s < from {
                    continue;
                }
                if d.spread {
                    match spread.claim(s, e, false) {
                        Some(part) => (s, e) = part,
                        None => continue,
                    }
                    taken.add(s, e);
                } else if !taken.claim(s, e) {
                    continue;
                }
                let reach = d.reach(e, ih.reach.saturating_sub(at), buf.len());
                hits.push(self.decoded_hit(ih, d.form, s, e).with_reach(reach));
            }
        }
        spread.drop_covered(hits, plain, |h| (h.start, h.end));
        open_from
    }

    /// A hit on `s..e` for the hit `inner` found in a decoded reading.
    fn decoded_hit(&self, inner: &Hit, form: crate::decoded::Form, s: usize, e: usize) -> Hit {
        let mut f = inner.finding.clone();
        f.evidence =
            shield_core::truncate_evidence(&format!("{} ({} form)", f.evidence, form.label()));
        Hit::new(s, e, inner.prio, self.act(&f.rule_id), f)
            .with_reach(e)
            .with_code(inner.code)
    }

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
        self.scan_impl(buf, from, final_, true)
    }
}

impl SecretScanner {
    /// Candidate match starts of every rule in `buf[start..]` (see
    /// [`Prefilter`]), or `None` when the text must be scanned rule by rule.
    fn candidates(&mut self, buf: &str, start: usize) -> Option<Vec<Vec<usize>>> {
        let tail = &buf[start..];
        // `ſ` is C5 BF and the Kelvin sign E2 84 AA in UTF-8.
        if !tail.is_ascii()
            && crate::util::any_byte(tail.as_bytes(), |b| b == 0xC5 || b == 0xE2)
            && tail.chars().any(folds_to_ascii)
        {
            return None;
        }
        let pf = prefilter();
        let mut cands = std::mem::take(&mut self.cands);
        cands.resize_with(rules().len(), Vec::new);
        cands.iter_mut().for_each(Vec::clear);
        for m in pf.ac.find_overlapping_iter(tail) {
            let p = start + m.start();
            for &(ri, lo, hi) in &pf.owners[m.pattern().as_usize()] {
                for k in lo..=hi {
                    match p.checked_sub(k) {
                        Some(s) if buf.is_char_boundary(s) => cands[ri].push(s),
                        _ => {}
                    }
                }
            }
        }
        for c in &mut cands {
            if c.len() > 1 {
                c.sort_unstable();
                c.dedup();
            }
        }
        Some(cands)
    }

    /// The scan; `prefilter: false` runs every rule's regex over the whole
    /// text (the reference the prefiltered scan is tested against).
    fn scan_impl(&mut self, buf: &str, from: usize, final_: bool, prefilter: bool) -> Scan {
        let mut hits = Vec::new();
        // keyword prefixes may live in the look-behind context
        let lb_start = from - crate::util::look_back(buf, from, 48).len();
        let cands = if prefilter {
            self.candidates(buf, lb_start)
        } else {
            None
        };
        for (ri, r) in rules().iter().enumerate() {
            let start_pos = if r.group > 0 { lb_start } else { from };
            if self.reading != Reading::Text && !definite_rule(r.id) {
                continue;
            }
            let rule_cands = match &cands {
                Some(c) if c[ri].is_empty() => continue,
                Some(c) => Some(&c[ri][..]),
                None => None,
            };
            let mut found: Vec<Hit> = Vec::new();
            let accept = |c: &regex::Captures<'_>| {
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
                let mut reach = whole.end();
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
                    // the words after the value decide whether it is shown
                    // as an example: keep the hit open until they are in
                    let after = &buf[g.end()..];
                    let window = after
                        .char_indices()
                        .nth(examples::EXAMPLE_CUE_WINDOW)
                        .map_or(after.len(), |(i, _)| i);
                    reach = reach.max(g.end() + window);
                    if examples::example_cue_after(&after[..window])
                        && examples::example_shaped(val)
                    {
                        return None;
                    }
                } else if r.id == "dlp.secret.db_password" || r.id == "dlp.secret.url_credentials" {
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
                let h = self.hit(r.id, r.prio, s, e, reach, val);
                Some((whole.end().max(e), h))
            };
            match rule_cands {
                Some(c) => drive_candidates(&r.re, buf, start_pos, c, accept, &mut found),
                None => drive_regex(&r.re, buf, start_pos, accept, &mut found),
            }
            hits.extend(found);
        }
        if let Some(c) = cands {
            self.cands = c;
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

        if self.reading == Reading::Derived {
            hits.retain(|h| {
                let id = h.finding.rule_id.as_str();
                !token_rule(id)
                    || buf
                        .get(h.start..h.end)
                        .is_some_and(|v| view_value_ok(id, v))
            });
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
            let footer = pem_footer().find(&tail[..limit]).map(|f| m.end() + f.end());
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

        let marks = if self.depth == 0 {
            crate::decoded::marks(buf, from)
        } else {
            crate::decoded::Marks::default()
        };
        let decoded_open = self.scan_decoded(buf, from, final_, &marks, &mut hits);
        if let Some(o) = decoded_open {
            open_from = Some(open_from.map_or(o, |p: usize| p.min(o)));
        }
        self.pem_open = open_from;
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
        if !final_ {
            // an encoded or letter-spaced value may still be written
            if let Some(o) = crate::decoded::hold_from(buf) {
                open_from = Some(open_from.map_or(o, |p: usize| p.min(o)));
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

/// Every secret in a whole text (request-side DLP, [`crate::prompt`]): the
/// rules, exclusions and masked evidence of the response scanner, without
/// the opt-in high-entropy rule and without code-context adjustments (the
/// caller decides the action). Overlapping hits are possible.
pub(crate) fn find_all(text: &str) -> Vec<Hit> {
    let mut s = SecretScanner::new(DlpAction::Alert, None);
    s.scan_impl(text, 0, true, true).hits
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
        Some(Box::new(SecretScanner::new(action, entropy)))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The only non-ASCII chars that match an ASCII letter under `(?i)`
    /// are the ones [`folds_to_ascii`] names (the prefilter's literals are
    /// matched ASCII-case-insensitively).
    #[test]
    fn case_folding_to_ascii_letters() {
        let re = Regex::new(r"(?i)^[a-z]$").unwrap();
        let mut buf = [0u8; 4];
        let odd: Vec<char> = (0x80u32..=0x10FFFF)
            .filter_map(char::from_u32)
            .filter(|c| re.is_match(c.encode_utf8(&mut buf)))
            .collect();
        assert_eq!(odd, ['\u{17F}', '\u{212A}']);
        assert!(odd.iter().all(|&c| folds_to_ascii(c)));
        // Every format / fullwidth char has one of the lead bytes.
        for c in (0x80u32..=0x10FFFF).filter_map(char::from_u32) {
            if is_format_char(c) || ('\u{FF01}'..='\u{FF5E}').contains(&c) {
                assert!(may_hide(c.encode_utf8(&mut buf)), "{c:?}");
            }
        }
    }

    /// Secret-shaped samples per rule for [`prefilter_matches_full_scan`].
    const TEMPLATES: &[&str] = &[
        "AKIA#U16",
        "ASIA#U16",
        "aws_secret_access_key = #B40",
        "AWS SECRET KEY: '#B40'",
        "aws-ſecret-key=#B40",
        "\"type\": \"service_account\"",
        "AIza#W35",
        "ya29.#W30",
        "AccountKey=#S86==",
        "?sig=#B50",
        "&sig=#B44%3D",
        "#C3|8Q~#C34",
        "azure_openai_api_key: #H32",
        "Ocp-Apim-Subscription-Key: #H32",
        "ocp-apim-ſubſcription-\u{212A}ey=#H32",
        "ghp_#A36",
        "github_pat_#W40",
        "glpat-#W20",
        "xoxb-#W20",
        "xapp-1-#A10-123-#H20",
        "https://hooks.slack.com/services/T#U8/B#U8/#A24",
        "sk_live_#A24",
        "whsec_#A30",
        "sk-ant-#W40",
        "sk-proj-#W40",
        "eyJ#W20.eyJ#W20.#W20",
        "-----BEGIN RSA PRIVATE KEY-----\n#B40\n-----END RSA PRIVATE KEY-----",
        "PuTTY-User-Key-File-2:",
        "mysql://root:#A12@db.example.com",
        "MONGODB+SRV://app:#A10@cluster0.example.net",
        "jdbc:postgresql://u:#A9@h",
        "https://user:#A12@example.com",
        "git://ci:#W16@git.corp",
        "hf_#A34",
        "npm_#A36",
        "SG.#W22.#W43",
        "#D9:A#W34",
        "GOCSPX-#W28",
        "1//0#W40",
        "hvs.#W30",
        "dop_v1_#H64",
        "password #A12!x",
        "Passphrase\t#B20",
        "비밀번호 #A10#D2",
        "api_key = #A20",
        "client_secret: \"#B30\"",
        "token is #W24",
        "토큰은 #A16",
        "#B40",
    ];

    fn scanner() -> SecretScanner {
        SecretScanner::new(DlpAction::Redact, Some(HighEntropy::default()))
    }

    fn render(s: &Scan) -> String {
        format!("{:?} {:?}", s.hits, s.open_from)
    }

    /// Randomised differential test: the prefiltered scan finds exactly the
    /// hits of running every rule's regex over the whole text, on 50 000
    /// strings built from rule literals (random case), secret-shaped runs,
    /// keywords, separators, Unicode case-folding traps and other text.
    #[test]
    fn prefilter_matches_full_scan() {
        let mut lits: Vec<&str> = rules()
            .iter()
            .flat_map(|r| r.lits.iter().copied())
            .collect();
        lits.extend([
            "://",
            "@",
            ":",
            "=",
            " = ",
            ": ",
            "\"",
            "'",
            "\t",
            "\n",
            " ",
            " is ",
            "는 ",
            "은 ",
            "_",
            "-",
            ".",
            "/",
            "?",
            "&",
            "~",
            "+",
            "!",
            "#",
            "8Q~",
            ":A",
            "eyJ",
            "-----BEGIN RSA PRIVATE KEY-----",
            "-----END RSA PRIVATE KEY-----",
            "ſ",
            "\u{212A}",
            "ｓｋ",
            "\u{200B}",
            "\u{3000}",
            "\u{A0}",
            "가",
            "한국어",
            "é",
            "postgres://admin:S3cr3tPassw0rd@db.internal:5432/app",
            "AKIAIOSFODNN7EXAMPLE",
            "aws_ſecret_key",
            "paſſword ",
            "Ksecret",
            "api\u{212A}ey",
            "\"type\": \"service_account\"",
            "https://user:hunter2@example.com",
            "PuTTY-User-Key-File-2:",
            "1//0",
            "data:image/png;base64,",
            "xoxb-",
        ]);
        let classes: [&[u8]; 6] = [
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
            b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
            b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-",
            b"0123456789",
            b"0123456789abcdef",
            b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/=%",
        ];
        let mut seed = 0x9E37_79B9_7F4A_7C15_u64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let (mut a, mut b) = (scanner(), scanner());
        let mut with_hits = 0;
        let mut seen = std::collections::HashSet::new();
        for _ in 0..50_000 {
            let mut s = String::new();
            for _ in 0..(next() % 10 + 1) {
                let r = next();
                match r % 5 {
                    4 => {
                        // a secret-shaped sample of one rule: `#Xn` is n
                        // chars of class X, `|` separates
                        let t = TEMPLATES[(r >> 8) as usize % TEMPLATES.len()];
                        let mut it = t.chars().peekable();
                        while let Some(c) = it.next() {
                            if c == '|' {
                                continue;
                            }
                            if c != '#' {
                                s.push(c);
                                continue;
                            }
                            let class: &[u8] = match it.next() {
                                Some('U') => b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
                                Some('A') => b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
                                Some('W') => b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-",
                                Some('B') => b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/=",
                                Some('S') => b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/",
                                Some('C') => b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_~.-",
                                Some('D') => b"0123456789",
                                _ => b"0123456789abcdef",
                            };
                            let mut n = 0usize;
                            while let Some(d) = it.peek().and_then(|d| d.to_digit(10)) {
                                n = n * 10 + d as usize;
                                it.next();
                            }
                            // sometimes one char shorter or longer
                            let n = match next() % 8 {
                                0 => n.saturating_sub(1),
                                1 => n + 1,
                                _ => n,
                            };
                            for k in 0..n {
                                s.push(class[(next() >> (k % 9)) as usize % class.len()] as char);
                            }
                        }
                    }
                    0 | 1 => {
                        let lit = lits[(r >> 8) as usize % lits.len()];
                        // random ASCII case
                        for (i, c) in lit.chars().enumerate() {
                            if (r >> (16 + i % 40)) & 1 == 1 {
                                s.extend(c.to_uppercase());
                            } else {
                                s.extend(c.to_lowercase());
                            }
                        }
                    }
                    2 => {
                        let class = classes[(r >> 8) as usize % classes.len()];
                        let n = [3usize, 8, 10, 16, 20, 24, 32, 34, 35, 36, 40, 64, 86]
                            [(r >> 16) as usize % 13];
                        for k in 0..n {
                            s.push(class[(next() >> (k % 7)) as usize % class.len()] as char);
                        }
                    }
                    _ => {
                        let words = [
                            "the",
                            "token",
                            "secret",
                            "Password",
                            "key",
                            "value",
                            "config",
                            "비밀번호는",
                            "x",
                            "123",
                        ];
                        s.push_str(words[(r >> 8) as usize % words.len()]);
                    }
                }
            }
            let bounds: Vec<usize> = (0..=s.len()).filter(|&i| s.is_char_boundary(i)).collect();
            let from = bounds[next() as usize % bounds.len()];
            let final_ = next() & 1 == 1;
            let want = a.scan_impl(&s, from, final_, false);
            let got = b.scan_impl(&s, from, final_, true);
            with_hits += usize::from(!want.hits.is_empty());
            assert_eq!(render(&got), render(&want), "{s:?} from {from}");
            seen.extend(want.hits.iter().map(|h| h.finding.rule_id.clone()));
        }
        assert!(with_hits > 5_000, "{with_hits}");
        // Every rule (including the ones whose literal is not at the
        // match start) was exercised.
        let missing: Vec<&str> = RULE_IDS
            .iter()
            .copied()
            .filter(|id| !seen.iter().any(|s| s == id))
            .collect();
        assert!(missing.is_empty(), "{missing:?}");
    }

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
