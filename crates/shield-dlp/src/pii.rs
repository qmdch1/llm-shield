//! Korean PII response inspector (docs/05 D57).
//!
//! Kinds: `rrn` (resident / foreigner registration number), `phone`, `card`,
//! `account`, `brn` (business registration number), `passport`,
//! `driver_license`, `email`.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, OnceLock};

use regex::Regex;
use shield_config::DlpAction;
use shield_core::{Category, Finding, InspectCtx, Method};

use crate::engine::{Act, Hit, Scan, ScanFactory, Scanner};
use crate::util::{char_at, char_before, look_back, mask_digits, trailing_run_start};
use crate::validators as v;

pub const DETECTOR: &str = "dlp.pii";
pub const RULE_RRN: &str = "dlp.pii.rrn";
pub const RULE_FRN: &str = "dlp.pii.frn";
pub const RULE_PHONE_MOBILE: &str = "dlp.pii.phone_mobile";
pub const RULE_PHONE_LANDLINE: &str = "dlp.pii.phone_landline";
pub const RULE_CARD: &str = "dlp.pii.card";
pub const RULE_ACCOUNT: &str = "dlp.pii.account";
pub const RULE_BRN: &str = "dlp.pii.brn";
pub const RULE_PASSPORT: &str = "dlp.pii.passport";
pub const RULE_DRIVER_LICENSE: &str = "dlp.pii.driver_license";
pub const RULE_EMAIL: &str = "dlp.pii.email";
pub const RULE_BULK: &str = "dlp.pii.bulk_exposure";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    Rrn,
    Phone,
    Card,
    Account,
    Brn,
    Passport,
    DriverLicense,
    Email,
}

impl Kind {
    pub fn from_key(k: &str) -> Option<Kind> {
        Some(match k {
            "rrn" | "frn" => Kind::Rrn,
            "phone" => Kind::Phone,
            "card" => Kind::Card,
            "account" => Kind::Account,
            "brn" | "business_registration" => Kind::Brn,
            "passport" => Kind::Passport,
            "driver_license" | "license" => Kind::DriverLicense,
            "email" => Kind::Email,
            _ => return None,
        })
    }

    pub fn key(self) -> &'static str {
        match self {
            Kind::Rrn => "rrn",
            Kind::Phone => "phone",
            Kind::Card => "card",
            Kind::Account => "account",
            Kind::Brn => "brn",
            Kind::Passport => "passport",
            Kind::DriverLicense => "driver_license",
            Kind::Email => "email",
        }
    }
}

struct Res {
    rrn: Regex,
    mobile: Regex,
    landline: Regex,
    card: Regex,
    account_fmt: Regex,
    account_plain: Regex,
    brn_dash: Regex,
    brn_plain: Regex,
    passport: Regex,
    license: Regex,
    email: Regex,
}

fn res() -> &'static Res {
    static R: OnceLock<Res> = OnceLock::new();
    R.get_or_init(|| Res {
        rrn: Regex::new(r"\d{6}[- ]?[1-8]\d{6}").unwrap(),
        mobile: Regex::new(r"(?:\+82[- ]?0?|0)1[016789][- ]?\d{3,4}[- ]?\d{4}").unwrap(),
        landline: Regex::new(
            r"(?:\+82[- ]?0?|0)(?:2|3[1-3]|4[1-4]|5[1-5]|6[1-4]|70)[- .]\d{3,4}[- .]\d{4}",
        )
        .unwrap(),
        card: Regex::new(r"\d(?:[ -]?\d){12,18}").unwrap(),
        account_fmt: Regex::new(r"\d{2,6}(?:-\d{2,7}){2,3}").unwrap(),
        account_plain: Regex::new(
            r"(?i)(?:계좌(?:번호)?|account(?: number| no\.?)?)\s{0,3}[:：은는이가]?\s{0,3}(\d{10,14})",
        )
        .unwrap(),
        brn_dash: Regex::new(r"\d{3}-\d{2}-\d{5}").unwrap(),
        brn_plain: Regex::new(r"(?i)사업자(?:등록)?(?:번호)?\s{0,3}[:：은는이가]?\s{0,3}(\d{10})").unwrap(),
        passport: Regex::new(r"[MSROD]\d{8}|[MS]\d{3}[A-Z]\d{4}").unwrap(),
        license: Regex::new(r"(?:1[1-9]|2[0-6]|28)-\d{2}-\d{6}-\d{2}").unwrap(),
        email: Regex::new(
            r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){0,6}\.[A-Za-z]{2,24}",
        )
        .unwrap(),
    })
}

const ACCOUNT_KEYWORDS: &[&str] = &[
    "계좌",
    "입금",
    "송금",
    "이체",
    "은행",
    "뱅크",
    "account",
    "acct",
    "bank",
    "국민",
    "신한",
    "우리",
    "하나",
    "농협",
    "기업",
    "카카오",
    "토스",
    "새마을",
    "우체국",
    "수협",
];
const PASSPORT_KEYWORDS: &[&str] = &["여권", "passport"];

/// Known hyphenated account layouts (digit group lengths).
const ACCOUNT_FORMATS: &[&[usize]] = &[
    &[6, 2, 6],
    &[3, 2, 6],
    &[3, 3, 6],
    &[4, 3, 6],
    &[3, 6, 5],
    &[3, 4, 4, 2],
    &[3, 6, 2, 3],
    &[4, 2, 7],
    &[4, 4, 4],
    &[3, 2, 7],
];

/// A raw candidate before the action is applied.
#[derive(Debug, Clone)]
pub struct Cand {
    pub kind: Kind,
    pub rule: &'static str,
    pub start: usize,
    pub end: usize,
    pub reach: usize,
    pub score: f32,
    pub method: Method,
    pub canon: String,
    pub masked: String,
    pub prio: u8,
    pub low: bool,
}

fn kw_before(buf: &str, pos: usize, kws: &[&str], n: usize) -> bool {
    let w = look_back(buf, pos, n).to_lowercase();
    kws.iter().any(|k| w.contains(k))
}

fn not_digit_before(buf: &str, s: usize) -> bool {
    !char_before(buf, s).is_some_and(|c| c.is_ascii_digit())
}

fn not_digit_after(buf: &str, e: usize) -> bool {
    !char_at(buf, e).is_some_and(|c| c.is_ascii_digit())
}

/// Regex driver: tries every start position at or after `from`; accepted
/// candidates consume their range.
fn drive(
    re: &Regex,
    buf: &str,
    from: usize,
    mut accept: impl FnMut(regex::Captures<'_>) -> Option<Cand>,
    out: &mut Vec<Cand>,
) {
    let mut pos = from;
    while pos <= buf.len() {
        let Some(caps) = re.captures_at(buf, pos) else {
            break;
        };
        let m = caps.get(0).expect("group 0");
        let (ms, me) = (m.start(), m.end());
        match accept(caps) {
            Some(mut c) => {
                c.reach = c.reach.max(me).max(c.end);
                pos = c.end.max(ms + 1);
                out.push(c);
            }
            None => {
                pos = ms + buf[ms..].chars().next().map_or(1, char::len_utf8);
            }
        }
    }
}

/// Byte index `n` chars before `pos` (for patterns whose keyword prefix may lie
/// in already released look-behind text).
fn lb_start(buf: &str, pos: usize, n: usize) -> usize {
    pos - look_back(buf, pos, n).len()
}

fn canon_phone(d: &str) -> String {
    match d.strip_prefix("82") {
        Some(rest) if d.len() >= 10 => {
            if rest.starts_with('0') {
                rest.to_string()
            } else {
                format!("0{rest}")
            }
        }
        _ => d.to_string(),
    }
}

fn digit_str(s: &str) -> String {
    s.chars().filter(char::is_ascii_digit).collect()
}

/// Finds all candidates of the enabled kinds starting at or after `from`.
pub fn find_all(kinds: &HashSet<Kind>, buf: &str, from: usize) -> Vec<Cand> {
    let r = res();
    let mut out = Vec::new();

    if kinds.contains(&Kind::Rrn) {
        drive(
            &r.rrn,
            buf,
            from,
            |c| {
                let m = c.get(0)?;
                let (s, e) = (m.start(), m.end());
                if !not_digit_before(buf, s) || !not_digit_after(buf, e) {
                    return None;
                }
                let d = v::digits(m.as_str());
                let (yy, mm, dd) = (
                    u32::from(d[0]) * 10 + u32::from(d[1]),
                    u32::from(d[2]) * 10 + u32::from(d[3]),
                    u32::from(d[4]) * 10 + u32::from(d[5]),
                );
                if !v::valid_birth_date(d[6], yy, mm, dd) {
                    return None;
                }
                let foreign = d[6] >= 5;
                let ok = if foreign {
                    v::frn_checksum(&d)
                } else {
                    v::rrn_checksum(&d)
                };
                let sep = m.as_str().len() > 13;
                if !ok && !sep {
                    return None;
                }
                Some(Cand {
                    kind: Kind::Rrn,
                    rule: if foreign { RULE_FRN } else { RULE_RRN },
                    start: s,
                    end: e,
                    reach: e,
                    score: if ok { 1.0 } else { 0.5 },
                    method: if ok {
                        Method::Deterministic
                    } else {
                        Method::Probabilistic
                    },
                    canon: digit_str(m.as_str()),
                    masked: mask_digits(m.as_str(), 7, 0),
                    prio: 90,
                    low: !ok,
                })
            },
            &mut out,
        );
    }

    if kinds.contains(&Kind::Phone) {
        for (re, rule, score) in [
            (&r.mobile, RULE_PHONE_MOBILE, 0.9),
            (&r.landline, RULE_PHONE_LANDLINE, 0.7),
        ] {
            drive(
                re,
                buf,
                from,
                |c| {
                    let m = c.get(0)?;
                    let (s, e) = (m.start(), m.end());
                    if !not_digit_before(buf, s) || !not_digit_after(buf, e) {
                        return None;
                    }
                    if char_before(buf, s) == Some('+') && !m.as_str().starts_with('+') {
                        return None;
                    }
                    Some(Cand {
                        kind: Kind::Phone,
                        rule,
                        start: s,
                        end: e,
                        reach: e,
                        score,
                        method: Method::Deterministic,
                        canon: canon_phone(&digit_str(m.as_str())),
                        masked: mask_digits(m.as_str(), 0, 4),
                        prio: 80,
                        low: false,
                    })
                },
                &mut out,
            );
        }
    }

    if kinds.contains(&Kind::Card) {
        drive(
            &r.card,
            buf,
            from,
            |c| {
                let m = c.get(0)?;
                let (s, e) = (m.start(), m.end());
                if !not_digit_before(buf, s) {
                    return None;
                }
                let text = m.as_str();
                // end offset (relative) after the n-th digit
                let ends: Vec<usize> = text
                    .char_indices()
                    .filter(|(_, ch)| ch.is_ascii_digit())
                    .map(|(i, _)| i + 1)
                    .collect();
                for n in [16usize, 15, 14, 13, 19, 18, 17] {
                    if n > ends.len() {
                        continue;
                    }
                    let end_abs = s + ends[n - 1];
                    if !not_digit_after(buf, end_abs) {
                        continue;
                    }
                    let slice = &text[..ends[n - 1]];
                    let d = v::digits(slice);
                    if v::luhn(&d) && v::card_iin_ok(&d) {
                        return Some(Cand {
                            kind: Kind::Card,
                            rule: RULE_CARD,
                            start: s,
                            end: end_abs,
                            reach: e,
                            score: 1.0,
                            method: Method::Deterministic,
                            canon: digit_str(slice),
                            masked: mask_digits(slice, 0, 4),
                            prio: 70,
                            low: false,
                        });
                    }
                }
                None
            },
            &mut out,
        );
    }

    if kinds.contains(&Kind::Account) {
        drive(
            &r.account_fmt,
            buf,
            from,
            |c| {
                let m = c.get(0)?;
                let (s, e) = (m.start(), m.end());
                if !not_digit_before(buf, s) || !not_digit_after(buf, e) {
                    return None;
                }
                if char_before(buf, s) == Some('-') || char_at(buf, e) == Some('-') {
                    return None;
                }
                if !kw_before(buf, s, ACCOUNT_KEYWORDS, 30) {
                    return None;
                }
                let groups: Vec<usize> = m.as_str().split('-').map(str::len).collect();
                let total: usize = groups.iter().sum();
                if !(10..=14).contains(&total) {
                    return None;
                }
                let known = ACCOUNT_FORMATS.contains(&groups.as_slice());
                Some(Cand {
                    kind: Kind::Account,
                    rule: RULE_ACCOUNT,
                    start: s,
                    end: e,
                    reach: e,
                    score: if known { 0.85 } else { 0.7 },
                    method: Method::Probabilistic,
                    canon: digit_str(m.as_str()),
                    masked: mask_digits(m.as_str(), 0, 3),
                    prio: 60,
                    low: false,
                })
            },
            &mut out,
        );
        drive(
            &r.account_plain,
            buf,
            lb_start(buf, from, 24),
            |c| {
                let g = c.get(1)?;
                let (s, e) = (g.start(), g.end());
                if s < from || !not_digit_after(buf, e) {
                    return None;
                }
                Some(Cand {
                    kind: Kind::Account,
                    rule: RULE_ACCOUNT,
                    start: s,
                    end: e,
                    reach: e,
                    score: 0.7,
                    method: Method::Probabilistic,
                    canon: g.as_str().to_string(),
                    masked: mask_digits(g.as_str(), 0, 3),
                    prio: 60,
                    low: false,
                })
            },
            &mut out,
        );
    }

    if kinds.contains(&Kind::Brn) {
        drive(
            &r.brn_dash,
            buf,
            from,
            |c| {
                let m = c.get(0)?;
                let (s, e) = (m.start(), m.end());
                if !not_digit_before(buf, s) || !not_digit_after(buf, e) {
                    return None;
                }
                if char_before(buf, s) == Some('-') || char_at(buf, e) == Some('-') {
                    return None;
                }
                if !v::brn_checksum(&v::digits(m.as_str())) {
                    return None;
                }
                Some(Cand {
                    kind: Kind::Brn,
                    rule: RULE_BRN,
                    start: s,
                    end: e,
                    reach: e,
                    score: 0.9,
                    method: Method::Deterministic,
                    canon: digit_str(m.as_str()),
                    masked: mask_digits(m.as_str(), 3, 0),
                    prio: 65,
                    low: false,
                })
            },
            &mut out,
        );
        drive(
            &r.brn_plain,
            buf,
            lb_start(buf, from, 24),
            |c| {
                let g = c.get(1)?;
                let (s, e) = (g.start(), g.end());
                if s < from || !not_digit_after(buf, e) || !v::brn_checksum(&v::digits(g.as_str()))
                {
                    return None;
                }
                Some(Cand {
                    kind: Kind::Brn,
                    rule: RULE_BRN,
                    start: s,
                    end: e,
                    reach: e,
                    score: 0.9,
                    method: Method::Deterministic,
                    canon: g.as_str().to_string(),
                    masked: mask_digits(g.as_str(), 3, 0),
                    prio: 65,
                    low: false,
                })
            },
            &mut out,
        );
    }

    if kinds.contains(&Kind::Passport) {
        drive(
            &r.passport,
            buf,
            from,
            |c| {
                let m = c.get(0)?;
                let (s, e) = (m.start(), m.end());
                if char_before(buf, s).is_some_and(|c| c.is_ascii_alphanumeric())
                    || char_at(buf, e).is_some_and(|c| c.is_ascii_alphanumeric())
                {
                    return None;
                }
                if !kw_before(buf, s, PASSPORT_KEYWORDS, 30) {
                    return None;
                }
                let t = m.as_str();
                Some(Cand {
                    kind: Kind::Passport,
                    rule: RULE_PASSPORT,
                    start: s,
                    end: e,
                    reach: e,
                    score: 0.7,
                    method: Method::Probabilistic,
                    canon: t.to_string(),
                    masked: format!("{}{}", &t[..1], "*".repeat(t.len() - 1)),
                    prio: 55,
                    low: false,
                })
            },
            &mut out,
        );
    }

    if kinds.contains(&Kind::DriverLicense) {
        drive(
            &r.license,
            buf,
            from,
            |c| {
                let m = c.get(0)?;
                let (s, e) = (m.start(), m.end());
                if !not_digit_before(buf, s) || !not_digit_after(buf, e) {
                    return None;
                }
                if char_before(buf, s) == Some('-') || char_at(buf, e) == Some('-') {
                    return None;
                }
                Some(Cand {
                    kind: Kind::DriverLicense,
                    rule: RULE_DRIVER_LICENSE,
                    start: s,
                    end: e,
                    reach: e,
                    score: 0.85,
                    method: Method::Deterministic,
                    canon: digit_str(m.as_str()),
                    masked: mask_digits(m.as_str(), 2, 0),
                    prio: 62,
                    low: false,
                })
            },
            &mut out,
        );
    }

    if kinds.contains(&Kind::Email) {
        drive(
            &r.email,
            buf,
            from,
            |c| {
                let m = c.get(0)?;
                let (s, e) = (m.start(), m.end());
                let local_char = |ch: char| ch.is_ascii_alphanumeric() || "._%+-".contains(ch);
                if char_before(buf, s).is_some_and(local_char)
                    || char_at(buf, e).is_some_and(|ch| ch.is_ascii_alphanumeric())
                {
                    return None;
                }
                let t = m.as_str();
                let (local, domain) = t.split_once('@')?;
                let first: String = local.chars().take(1).collect();
                Some(Cand {
                    kind: Kind::Email,
                    rule: RULE_EMAIL,
                    start: s,
                    end: e,
                    reach: e,
                    score: 0.9,
                    method: Method::Deterministic,
                    canon: t.to_lowercase(),
                    masked: format!("{first}***@{domain}"),
                    prio: 50,
                    low: false,
                })
            },
            &mut out,
        );
    }
    out
}

/// Request-scoped PII scanner.
pub struct PiiScanner {
    actions: Arc<HashMap<Kind, DlpAction>>,
    kinds: Arc<HashSet<Kind>>,
    /// (kind, canonical value) pairs present in the user's request.
    allowed: HashSet<(Kind, String)>,
    bulk_threshold: usize,
    count: usize,
}

impl PiiScanner {
    fn new(
        actions: Arc<HashMap<Kind, DlpAction>>,
        kinds: Arc<HashSet<Kind>>,
        prompt: Option<&str>,
        bulk_threshold: usize,
    ) -> Self {
        let mut allowed = HashSet::new();
        if let Some(p) = prompt {
            for c in find_all(&kinds, p, 0) {
                allowed.insert((c.kind, c.canon));
            }
        }
        Self {
            actions,
            kinds,
            allowed,
            bulk_threshold,
            count: 0,
        }
    }
}

impl Scanner for PiiScanner {
    fn holdback(&self) -> usize {
        48
    }

    fn scan(&mut self, buf: &str, from: usize, final_: bool) -> Scan {
        let mut hits = Vec::new();
        for c in find_all(&self.kinds, buf, from) {
            if self.allowed.contains(&(c.kind, c.canon.clone())) {
                continue;
            }
            let action = self.actions[&c.kind];
            let act = match action {
                DlpAction::Redact => Act::Replace(c.masked.clone()),
                DlpAction::Block if c.low => Act::Replace(c.masked.clone()),
                DlpAction::Block => Act::Block,
                DlpAction::Alert => Act::Alert,
            };
            let f = Finding::new(
                DETECTOR,
                c.rule,
                Category::Pii(c.kind.key().into()),
                c.method,
                c.score,
            )
            .with_evidence(&c.masked);
            hits.push(Hit::new(c.start, c.end, c.prio, act, f).with_reach(c.reach));
        }
        let open_from = if final_ {
            None
        } else {
            trailing_run_start(buf, 320, |c| !c.is_whitespace())
        };
        Scan { hits, open_from }
    }

    fn on_final(&mut self, hit: &mut Hit) -> Option<Vec<Finding>> {
        self.count += 1;
        if self.bulk_threshold == 0 || self.count < self.bulk_threshold {
            return Some(Vec::new());
        }
        hit.finding.score = hit.finding.score.max(0.95);
        if self.count == self.bulk_threshold {
            let f = Finding::new(
                DETECTOR,
                RULE_BULK,
                Category::Pii("bulk".into()),
                Method::Probabilistic,
                0.95,
            )
            .with_evidence(format!(
                "{} PII values not present in the request",
                self.count
            ));
            return Some(vec![f]);
        }
        Some(Vec::new())
    }
}

/// Builds the PII inspector factory. Returns `None` when no kind is enabled.
#[allow(clippy::type_complexity)]
pub fn factory(
    actions: HashMap<Kind, DlpAction>,
    holdback: usize,
    bulk_threshold: usize,
) -> Option<ScanFactory<impl Fn(&InspectCtx) -> Option<Box<dyn Scanner>> + Send + Sync>> {
    if actions.is_empty() {
        return None;
    }
    let kinds: Arc<HashSet<Kind>> = Arc::new(actions.keys().copied().collect());
    let actions = Arc::new(actions);
    Some(ScanFactory::new("dlp.pii", holdback, move |ctx| {
        Some(Box::new(PiiScanner::new(
            actions.clone(),
            kinds.clone(),
            ctx.prompt_text.as_deref(),
            bulk_threshold,
        )))
    }))
}
