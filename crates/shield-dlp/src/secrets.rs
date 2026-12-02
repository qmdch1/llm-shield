//! Secret / credential detection in responses (docs/05 D58).

use std::sync::OnceLock;

use regex::Regex;
use shield_config::DlpAction;
use shield_core::{Category, Finding, InspectCtx, Method};

use crate::engine::{Act, Hit, Scan, ScanFactory, Scanner};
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
}

impl Default for HighEntropy {
    fn default() -> Self {
        Self {
            min_len: 32,
            min_entropy: 4.0,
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

fn pem_header() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        crate::util::new_regex(r"-----BEGIN (?:[A-Z0-9]{2,12} ){0,3}PRIVATE KEY(?: BLOCK)?-----")
            .unwrap()
    })
}

const PEM_CAP: usize = 16 * 1024;
const PLACEHOLDERS: &[&str] = &[
    "example",
    "your",
    "xxxx",
    "****",
    "changeme",
    "placeholder",
    "<",
    ">",
    "${",
    "{{",
    "redacted",
    "123456789",
    "abcdefgh",
    "password",
    "secret",
    "token",
    "null",
    "none",
    "true",
    "false",
];

fn generic_value_ok(val: &str, keyword: &str) -> bool {
    let lower = val.to_lowercase();
    if PLACEHOLDERS.iter().any(|p| lower.contains(p)) {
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

pub struct SecretScanner {
    action: DlpAction,
    entropy: Option<HighEntropy>,
}

impl SecretScanner {
    fn act(&self, id: &str) -> Act {
        match self.action {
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
        Hit::new(s, e, prio, self.act(id), f).with_reach(reach)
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
                    if r.id == "dlp.secret.generic_high_entropy"
                        || r.id == "dlp.secret.password_phrase"
                    {
                        let kw = whole.as_str();
                        let trimmed = val.trim_end_matches(['.', ',', ';', ':', '!']);
                        e -= val.len() - trimmed.len();
                        val = trimmed;
                        if !generic_value_ok(val, kw) {
                            return None;
                        }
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
