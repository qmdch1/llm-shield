//! Request-side DLP ("prompt DLP", `inbound.dlp`): personal data,
//! credentials and operator keywords in request text.
//!
//! [`PromptDlp`] is a [`PromptInspector`]: it only finds. The proxy decides
//! which messages are judged, refuses or records the request, and rewrites
//! the forwarded body for [`PromptAction::Redact`] matches.
//!
//! * PII: the detectors of the response DLP ([`crate::pii::find_all`]:
//!   strict patterns plus the tolerant digit view, every checksum), with
//!   the same exclusions (published test card numbers, reserved example
//!   e-mail domains) and the same masks ([`PiiMask`]). A candidate that
//!   fails its checksum (an RRN with a wrong check digit, ...) is not
//!   certain enough to refuse a request: under `block` it is redacted
//!   instead, exactly like the response DLP does.
//! * Secrets: the provider-format and keyword rules of
//!   [`crate::secrets`] (the response scanner's whole-text pass, with its
//!   example / placeholder exclusions), replaced by `[REDACTED:<rule>]`.
//! * Keywords: case-insensitive after NFKC, anywhere in the text; spans
//!   are mapped back to the original text, so a replacement cuts exactly
//!   the original characters that produced the match.
//!
//! Overlapping matches keep one winner per region: the stronger action
//! (block > redact > alert), then the longer match, then the earlier one.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use aho_corasick::{AhoCorasick, MatchKind};
use shield_config::{DlpAction, PiiMaskMode, PromptDlpConfig};
use shield_core::{
    Category, Finding, Method, PromptAction, PromptInspector, PromptMatch, Registry,
};
use unicode_normalization::{IsNormalized, UnicodeNormalization};

use crate::pii::{self, Kind, PiiMask};

/// Inspector id.
pub const PROMPT_DLP_ID: &str = "dlp.prompt";
/// Detector id of keyword findings (`rule_id`: `dlp.keyword.<id>`).
pub const KEYWORD_DETECTOR: &str = "dlp.keyword";
/// Kind keys of [`PromptMatch::kind`] besides the PII kinds.
pub const KIND_SECRET: &str = "secret";
pub const KIND_KEYWORD: &str = "keyword";

fn action(a: DlpAction) -> PromptAction {
    match a {
        DlpAction::Alert => PromptAction::Alert,
        DlpAction::Redact => PromptAction::Redact,
        DlpAction::Block => PromptAction::Block,
    }
}

/// Request-side DLP engine. Immutable after construction: pure and
/// thread-safe, no per-request state.
pub struct PromptDlp {
    pii: HashMap<Kind, PromptAction>,
    pii_kinds: HashSet<Kind>,
    mask: PiiMask,
    secrets: Option<PromptAction>,
    keywords: Option<Keywords>,
}

impl std::fmt::Debug for PromptDlp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PromptDlp")
            .field("pii", &self.pii)
            .field("mask", &self.mask)
            .field("secrets", &self.secrets)
            .field(
                "keyword_rules",
                &self.keywords.as_ref().map_or(0, |k| k.rules.len()),
            )
            .finish()
    }
}

/// Compiled keyword lists.
struct Keywords {
    ac: AhoCorasick,
    /// Rule index of each automaton pattern (the strongest rule listing
    /// the term).
    owner: Vec<usize>,
    /// (`dlp.keyword.<id>`, action) per rule.
    rules: Vec<(String, PromptAction)>,
}

impl PromptDlp {
    /// The engine for `cfg`; `None` when `inbound.dlp` is off or has no
    /// check configured.
    pub fn from_config(cfg: &PromptDlpConfig) -> anyhow::Result<Option<Self>> {
        if !cfg.active() {
            return Ok(None);
        }
        let mut pii = HashMap::new();
        for (key, a) in &cfg.pii {
            let kind = Kind::from_key(key)
                .ok_or_else(|| anyhow::anyhow!("inbound.dlp.pii: unknown kind {key:?}"))?;
            pii.insert(kind, action(*a));
        }
        let keywords = Keywords::build(cfg)?;
        Ok(Some(Self {
            pii_kinds: pii.keys().copied().collect(),
            pii,
            mask: match cfg.pii_mask {
                PiiMaskMode::Partial => PiiMask::Partial,
                PiiMaskMode::Full => PiiMask::Full,
            },
            secrets: cfg.secrets.map(action),
            keywords,
        }))
    }

    fn scan_pii(&self, text: &str, out: &mut Vec<Cand>) {
        if self.pii_kinds.is_empty() {
            return;
        }
        for c in pii::find_all(&self.pii_kinds, text, 0) {
            // Published test card numbers and reserved example domains
            // (the response scanner's exclusions).
            let example = match c.kind {
                Kind::Card => crate::examples::test_card(&c.canon),
                Kind::Email => crate::examples::example_email(&c.canon),
                _ => false,
            };
            if example || c.end <= c.start {
                continue;
            }
            let masked = if self.mask == PiiMask::Full {
                pii::mask_fully(c.kind, &c.masked)
            } else {
                c.masked.clone()
            };
            let mut act = self.pii[&c.kind];
            // A failed checksum is a guess: never refuse on it.
            if act == PromptAction::Block && c.low {
                act = PromptAction::Redact;
            }
            let finding = Finding::new(
                pii::DETECTOR,
                c.rule,
                Category::Pii(c.kind.key().into()),
                c.method,
                c.score,
            )
            .with_evidence(&masked);
            out.push(Cand {
                m: PromptMatch {
                    span: c.start..c.end,
                    kind: c.kind.key().to_string(),
                    action: act,
                    replacement: masked,
                    finding,
                },
                prio: c.prio,
            });
        }
    }

    fn scan_secrets(&self, text: &str, out: &mut Vec<Cand>) {
        let Some(act) = self.secrets else { return };
        for h in crate::secrets::find_all(text) {
            if h.end <= h.start {
                continue;
            }
            let short = h
                .finding
                .rule_id
                .trim_start_matches("dlp.secret.")
                .to_string();
            out.push(Cand {
                m: PromptMatch {
                    span: h.start..h.end,
                    kind: KIND_SECRET.to_string(),
                    action: act,
                    replacement: format!("[REDACTED:{short}]"),
                    finding: h.finding,
                },
                prio: h.prio,
            });
        }
    }

    fn scan_keywords(&self, text: &str, out: &mut Vec<Cand>) {
        let Some(kw) = &self.keywords else { return };
        let folded = Folded::new(text);
        for m in kw.ac.find_iter(folded.text.as_str()) {
            let (rule_id, act) = &kw.rules[kw.owner[m.pattern().as_usize()]];
            let span = folded.original(m.start(), m.end());
            let original = &text[span.clone()];
            let n = original.chars().count();
            let finding = Finding::new(
                KEYWORD_DETECTOR,
                rule_id.clone(),
                Category::Other(KIND_KEYWORD.into()),
                Method::Deterministic,
                1.0,
            )
            .with_evidence(format!(
                "{}: {} (len {n})",
                rule_id.trim_start_matches("dlp.keyword."),
                "*".repeat(n.min(16))
            ));
            out.push(Cand {
                m: PromptMatch {
                    span,
                    kind: KIND_KEYWORD.to_string(),
                    action: *act,
                    replacement: "*".repeat(n),
                    finding,
                },
                prio: 50,
            });
        }
    }
}

impl PromptInspector for PromptDlp {
    fn id(&self) -> &'static str {
        PROMPT_DLP_ID
    }

    fn scan(&self, text: &str) -> Vec<PromptMatch> {
        if text.is_empty() {
            return Vec::new();
        }
        let mut cands = Vec::new();
        self.scan_pii(text, &mut cands);
        self.scan_secrets(text, &mut cands);
        self.scan_keywords(text, &mut cands);
        resolve(cands)
    }
}

/// Registers the request-side DLP in `registry` (unchanged when
/// `inbound.dlp` is off).
pub fn register_prompt(registry: Registry, cfg: &PromptDlpConfig) -> anyhow::Result<Registry> {
    Ok(match PromptDlp::from_config(cfg)? {
        Some(p) => registry.with_prompt_inspector(Arc::new(p)),
        None => registry,
    })
}

// ---------------------------------------------------------------- overlaps

struct Cand {
    m: PromptMatch,
    prio: u8,
}

/// One winner per region (stronger action, then longer, then earlier, then
/// the detector's priority), ascending and non-overlapping.
fn resolve(mut cands: Vec<Cand>) -> Vec<PromptMatch> {
    if cands.len() <= 1 {
        return cands.into_iter().map(|c| c.m).collect();
    }
    cands.sort_by(|a, b| {
        let (sa, sb) = (&a.m.span, &b.m.span);
        b.m.action
            .cmp(&a.m.action)
            .then((sb.end - sb.start).cmp(&(sa.end - sa.start)))
            .then(sa.start.cmp(&sb.start))
            .then(b.prio.cmp(&a.prio))
    });
    // Accepted spans, sorted by start (non-overlapping, so also by end).
    let mut kept: Vec<PromptMatch> = Vec::new();
    for c in cands {
        let s = &c.m.span;
        // First kept span ending after `s.start`: the only one that can
        // overlap from the left; spans starting before `s.end` overlap.
        let i = kept.partition_point(|k| k.span.end <= s.start);
        if kept.get(i).is_some_and(|k| k.span.start < s.end) {
            continue;
        }
        kept.insert(i, c.m);
    }
    kept
}

// ---------------------------------------------------------------- keywords

impl Keywords {
    fn build(cfg: &PromptDlpConfig) -> anyhow::Result<Option<Self>> {
        if cfg.keywords.is_empty() {
            return Ok(None);
        }
        let mut rules = Vec::new();
        // Folded term -> rule index (strongest action, then first listed).
        let mut terms: Vec<String> = Vec::new();
        let mut owner: Vec<usize> = Vec::new();
        let mut index: HashMap<String, usize> = HashMap::new();
        for (ri, rule) in cfg.keywords.iter().enumerate() {
            let act = action(rule.action);
            rules.push((format!("dlp.keyword.{}", rule.id), act));
            for t in &rule.terms {
                let folded = fold(t.trim());
                if folded.is_empty() {
                    continue;
                }
                match index.get(&folded) {
                    Some(&pi) => {
                        if act > rules[owner[pi]].1 {
                            owner[pi] = ri;
                        }
                    }
                    None => {
                        index.insert(folded.clone(), terms.len());
                        terms.push(folded);
                        owner.push(ri);
                    }
                }
            }
        }
        if terms.is_empty() {
            return Ok(None);
        }
        let ac = AhoCorasick::builder()
            .match_kind(MatchKind::LeftmostLongest)
            .build(&terms)
            .map_err(|e| anyhow::anyhow!("inbound.dlp.keywords: {e}"))?;
        Ok(Some(Self { ac, owner, rules }))
    }
}

/// NFKC + lowercase of a whole string (keyword terms).
fn fold(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    fold_segment(s, &mut out);
    out
}

fn fold_segment(seg: &str, out: &mut String) {
    let mut chars = seg.chars();
    if let (Some(c), None) = (chars.next(), chars.next()) {
        if c.is_ascii() {
            out.push(c.to_ascii_lowercase());
            return;
        }
        if unicode_normalization::is_nfkc_quick(std::iter::once(c)) == IsNormalized::Yes {
            out.extend(c.to_lowercase());
            return;
        }
    }
    for c in seg.nfkc() {
        out.extend(c.to_lowercase());
    }
}

/// A char before which NFKC never changes anything across the boundary: a
/// starter that does not combine with what precedes it (UAX #15 "boundary
/// before"; conjoining Hangul vowels / finals and combining marks attach
/// to the previous segment).
fn boundary_before(c: char) -> bool {
    c.is_ascii()
        || (unicode_normalization::char::canonical_combining_class(c) == 0
            && unicode_normalization::is_nfkc_quick(std::iter::once(c)) != IsNormalized::Maybe)
}

/// The NFKC + lowercase form of a text with the original byte range of
/// every normalization segment, so a match in the folded text maps back to
/// exactly the original characters that produced it.
struct Folded {
    text: String,
    /// (folded start, original start) per segment, ascending.
    segs: Vec<(usize, usize)>,
    orig_len: usize,
}

impl Folded {
    fn new(text: &str) -> Self {
        let mut out = String::with_capacity(text.len());
        let mut segs = Vec::new();
        let mut seg_start = 0;
        for (j, c) in text.char_indices().skip(1) {
            if boundary_before(c) {
                segs.push((out.len(), seg_start));
                fold_segment(&text[seg_start..j], &mut out);
                seg_start = j;
            }
        }
        if seg_start < text.len() {
            segs.push((out.len(), seg_start));
            fold_segment(&text[seg_start..], &mut out);
        }
        Self {
            text: out,
            segs,
            orig_len: text.len(),
        }
    }

    /// Original byte range of the folded range `fs..fe` (`fs < fe`): from
    /// the start of the segment holding `fs` to the end of the segment
    /// holding `fe - 1`.
    fn original(&self, fs: usize, fe: usize) -> std::ops::Range<usize> {
        let seg_of = |f: usize| self.segs.partition_point(|&(s, _)| s <= f) - 1;
        let a = seg_of(fs);
        let b = seg_of(fe - 1);
        let end = self.segs.get(b + 1).map_or(self.orig_len, |&(_, o)| o);
        self.segs[a].1..end
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn engine(yaml: &str) -> PromptDlp {
        let cfg: PromptDlpConfig = serde_yaml::from_str(yaml).expect("dlp yaml");
        PromptDlp::from_config(&cfg)
            .expect("valid")
            .expect("active")
    }

    fn kinds(ms: &[PromptMatch]) -> Vec<&str> {
        ms.iter().map(|m| m.kind.as_str()).collect()
    }

    const ALL_PII: &str = "enabled: true\nsecrets: null\npii: { rrn: block, phone: redact, card: block, account: alert, brn: alert, passport: redact, driver_license: alert, email: redact }";

    #[test]
    fn off_or_empty_is_none() {
        let cfg = PromptDlpConfig::default();
        assert!(PromptDlp::from_config(&cfg).unwrap().is_none());
        let cfg: PromptDlpConfig =
            serde_yaml::from_str("enabled: true\npii: {}\nsecrets: null").unwrap();
        assert!(PromptDlp::from_config(&cfg).unwrap().is_none());
        let r = register_prompt(Registry::new(), &PromptDlpConfig::default()).unwrap();
        assert!(r.prompt_inspectors.is_empty());
        let r = register_prompt(
            Registry::new(),
            &serde_yaml::from_str("enabled: true").unwrap(),
        )
        .unwrap();
        assert_eq!(r.prompt_inspectors.len(), 1);
        assert_eq!(r.prompt_inspectors[0].id(), "dlp.prompt");
    }

    #[test]
    fn every_pii_kind() {
        let e = engine(ALL_PII);
        let cases: &[(&str, &str, &str, PromptAction)] = &[
            (
                "주민번호 900101-1234568 입니다",
                "rrn",
                "dlp.pii.rrn",
                PromptAction::Block,
            ),
            (
                "call 010-1234-5678 now",
                "phone",
                "dlp.pii.phone_mobile",
                PromptAction::Redact,
            ),
            (
                "card 4539-5787-6362-1486 x",
                "card",
                "dlp.pii.card",
                PromptAction::Block,
            ),
            (
                "국민은행 계좌 123456-12-123456 로",
                "account",
                "dlp.pii.account",
                PromptAction::Alert,
            ),
            (
                "사업자번호 123-45-67891",
                "brn",
                "dlp.pii.brn",
                PromptAction::Alert,
            ),
            (
                "여권번호 M12345678",
                "passport",
                "dlp.pii.passport",
                PromptAction::Redact,
            ),
            (
                "면허 11-23-123456-12 입니다",
                "driver_license",
                "dlp.pii.driver_license",
                PromptAction::Alert,
            ),
            (
                "mail kim.cs@corp-mail.co.kr ok",
                "email",
                "dlp.pii.email",
                PromptAction::Redact,
            ),
        ];
        for (text, kind, rule, act) in cases {
            let ms = e.scan(text);
            let m = ms
                .iter()
                .find(|m| m.kind == *kind)
                .unwrap_or_else(|| panic!("no {kind} in {text:?}: {ms:?}"));
            assert_eq!(m.finding.rule_id, *rule, "{text}");
            assert_eq!(m.action, *act, "{text}");
            assert_eq!(m.finding.category, Category::Pii((*kind).into()));
            let value = &text[m.span.clone()];
            // Neither replacement nor evidence carries the value.
            assert_ne!(m.replacement, value, "{text}");
            assert!(!m.finding.evidence.contains(value), "{text}");
            assert!(text.is_char_boundary(m.span.start) && text.is_char_boundary(m.span.end));
        }
    }

    #[test]
    fn rrn_masks_partial_and_full() {
        let text = "번호 900101-1234568";
        let m = &engine("enabled: true\nsecrets: null\npii: { rrn: redact }").scan(text)[0];
        assert_eq!(&text[m.span.clone()], "900101-1234568");
        assert_eq!(m.replacement, "900101-1******");
        assert_eq!(m.finding.evidence, "900101-1******");
        let m = &engine("enabled: true\nsecrets: null\npii: { rrn: redact }\npii_mask: full")
            .scan(text)[0];
        assert_eq!(m.replacement, "******-*******");
        let m = &engine("enabled: true\nsecrets: null\npii: { email: redact }\npii_mask: full")
            .scan("to kim@corp-mail.co.kr")[0];
        assert_eq!(m.replacement, "***@corp-mail.co.kr");
    }

    #[test]
    fn tolerant_digit_view_and_checksums() {
        let e = engine("enabled: true\nsecrets: null\npii: { rrn: block, card: block }");
        // Fullwidth digits, spaced groups.
        let ms = e.scan("주민 ９００１０１－１２３４５６８");
        assert_eq!(kinds(&ms), ["rrn"]);
        assert_eq!(ms[0].action, PromptAction::Block);
        // A wrong check digit is a guess: redacted, never refused.
        let ms = e.scan("주민 900101-1234567");
        assert!(ms.iter().all(|m| m.action != PromptAction::Block), "{ms:?}");
    }

    #[test]
    fn exclusions_match_the_response_dlp() {
        let e = engine("enabled: true\nsecrets: null\npii: { card: block, email: block }");
        assert!(e.scan("test card 4242 4242 4242 4242").is_empty());
        assert!(e.scan("stripe 4111 1111 1111 1111").is_empty());
        assert!(e
            .scan("write to someone@example.com or a@b.test")
            .is_empty());
        assert_eq!(kinds(&e.scan("write to kim@corp-mail.co.kr")), ["email"]);
    }

    #[test]
    fn secrets_are_found_and_masked() {
        let e = engine("enabled: true\npii: {}\nsecrets: redact");
        let key = "ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8";
        let text = format!("token {key} please");
        let ms = e.scan(&text);
        assert_eq!(kinds(&ms), ["secret"], "{ms:?}");
        let m = &ms[0];
        assert_eq!(&text[m.span.clone()], key);
        assert_eq!(m.action, PromptAction::Redact);
        assert!(m.replacement.starts_with("[REDACTED:"));
        assert!(!m.replacement.contains(key) && !m.finding.evidence.contains(key));
        assert_eq!(m.finding.category, Category::Secret);
        // Documentation examples are not secrets.
        assert!(e.scan("aws key AKIAIOSFODNN7EXAMPLE").is_empty());
        let pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----";
        let ms = e.scan(&format!("key:\n{pem}\n"));
        assert_eq!(kinds(&ms), ["secret"]);
        assert_eq!(ms[0].finding.rule_id, "dlp.secret.private_key");
    }

    #[test]
    fn keywords_korean_mixed_case_and_fullwidth() {
        let e = engine(
            "enabled: true\npii: {}\nsecrets: null\nkeywords:\n  - { id: classification, terms: ['대외비', 'Confidential'], action: block }\n  - { id: project, terms: ['Project Falcon'], action: redact }",
        );
        for (text, value) in [
            ("이 문서는 대외비 입니다", "대외비"),
            ("this is CONFIDENTIAL stuff", "CONFIDENTIAL"),
            ("ｃｏｎｆｉｄｅｎｔｉａｌ memo", "ｃｏｎｆｉｄｅｎｔｉａｌ"),
            ("문서대외비자료", "대외비"),
        ] {
            let ms = e.scan(text);
            assert_eq!(kinds(&ms), ["keyword"], "{text}");
            assert_eq!(&text[ms[0].span.clone()], value, "{text}");
            assert_eq!(ms[0].finding.rule_id, "dlp.keyword.classification");
            assert_eq!(ms[0].action, PromptAction::Block);
            assert!(!ms[0].finding.evidence.contains(value));
        }
        let text = "see PROJECT falcon.";
        let ms = e.scan(text);
        assert_eq!(&text[ms[0].span.clone()], "PROJECT falcon");
        assert_eq!(ms[0].replacement, "**************");
        assert_eq!(ms[0].action, PromptAction::Redact);
        assert!(e.scan("nothing here").is_empty());
    }

    #[test]
    fn keyword_spans_cover_decomposed_hangul_and_combining_marks() {
        let e = engine(
            "enabled: true\npii: {}\nsecrets: null\nkeywords: [ { id: k, terms: ['대외비', 'café'], action: redact } ]",
        );
        // Conjoining jamo (NFD Hangul) compose under NFKC.
        let nfd: String = "대외비".nfd().collect();
        let text = format!("x {nfd} y");
        let ms = e.scan(&text);
        assert_eq!(ms.len(), 1);
        assert_eq!(&text[ms[0].span.clone()], nfd);
        // e + combining acute.
        let text = "a cafe\u{301} b";
        let ms = e.scan(text);
        assert_eq!(&text[ms[0].span.clone()], "cafe\u{301}");
        // Ligature / compatibility forms: the whole original char.
        let e = engine(
            "enabled: true\npii: {}\nsecrets: null\nkeywords: [ { id: k, terms: ['file'], action: alert } ]",
        );
        let text = "the \u{FB01}le";
        let ms = e.scan(text);
        assert_eq!(&text[ms[0].span.clone()], "\u{FB01}le");
    }

    #[test]
    fn duplicate_terms_take_the_strongest_rule() {
        let e = engine(
            "enabled: true\npii: {}\nsecrets: null\nkeywords:\n  - { id: soft, terms: ['falcon'] }\n  - { id: hard, terms: ['FALCON'], action: block }",
        );
        let ms = e.scan("falcon");
        assert_eq!(ms[0].finding.rule_id, "dlp.keyword.hard");
        assert_eq!(ms[0].action, PromptAction::Block);
    }

    #[test]
    fn overlaps_keep_one_winner() {
        // A keyword (block) inside an e-mail (alert): the stronger wins.
        let e = engine(
            "enabled: true\nsecrets: null\npii: { email: alert }\nkeywords: [ { id: k, terms: ['falcon'], action: block } ]",
        );
        let ms = e.scan("mail falcon@corp-mail.co.kr");
        assert_eq!(kinds(&ms), ["keyword"]);
        // Same action: the longer match wins.
        let e = engine(
            "enabled: true\nsecrets: null\npii: { email: alert }\nkeywords: [ { id: k, terms: ['falcon'], action: alert } ]",
        );
        let ms = e.scan("mail falcon@corp-mail.co.kr");
        assert_eq!(kinds(&ms), ["email"]);
        // Disjoint matches all stay, ascending.
        let ms = e.scan("falcon a@corp-mail.co.kr falcon");
        assert_eq!(kinds(&ms), ["keyword", "email", "keyword"]);
        assert!(ms.windows(2).all(|w| w[0].span.end <= w[1].span.start));
    }

    #[test]
    fn resolve_is_ascending_and_disjoint() {
        let mk = |s: usize, e: usize, a: PromptAction| Cand {
            m: PromptMatch {
                span: s..e,
                kind: "k".into(),
                action: a,
                replacement: String::new(),
                finding: Finding::deterministic("t", "t", Category::Secret),
            },
            prio: 0,
        };
        let out = resolve(vec![
            mk(0, 10, PromptAction::Alert),
            mk(5, 7, PromptAction::Block),
            mk(8, 20, PromptAction::Redact),
            mk(20, 22, PromptAction::Alert),
            mk(1, 3, PromptAction::Alert),
        ]);
        let spans: Vec<_> = out.iter().map(|m| m.span.clone()).collect();
        assert_eq!(spans, [1..3, 5..7, 8..20, 20..22]);
    }

    #[test]
    fn large_inputs() {
        let e = engine(
            "enabled: true\npii: { rrn: block, phone: redact, email: alert }\nsecrets: alert\nkeywords: [ { id: k, terms: ['대외비'], action: alert } ]",
        );
        let filler = "일반 텍스트 lorem ipsum 12345 ".repeat(40_000); // ~1.3 MB
        let text = format!("{filler}주민 900101-1234568 {filler}010-1234-5678 끝 대외비");
        let t = std::time::Instant::now();
        let ms = e.scan(&text);
        assert!(t.elapsed() < std::time::Duration::from_secs(30));
        assert_eq!(kinds(&ms), ["rrn", "phone", "keyword"], "{:?}", kinds(&ms));
    }
}
