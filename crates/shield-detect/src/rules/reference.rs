//! The rules scan as it was before [`crate::matcher`] (test-only): the
//! `regex` crate does every search in one go. The differential tests below
//! hold the scan to its results, spans included. Do not optimize this copy;
//! change it only together with a deliberate change of what the scan finds.

use std::collections::{BTreeSet, HashSet};

use regex::{RegexSet, RegexSetBuilder};
use regex_syntax::hir::{Class, Hir, HirKind};

use super::*;
use crate::normalize::differential_tests::{catalog, corpora, generated, yaml_strings, Rng};
use crate::variant::split_variant;

/// The sets of the old scan over the patterns of `rules`.
struct Reference<'a> {
    rules: &'a RuleSet,
    set: RegexSet,
    compact_set: RegexSet,
    jamo: (RegexSet, Vec<Regex>),
    roman: (RegexSet, Vec<Regex>),
}

fn regex_set(pats: &PatternSet, case_insensitive: bool) -> RegexSet {
    RegexSetBuilder::new((0..pats.len()).map(|i| pats.source(i)))
        .case_insensitive(case_insensitive)
        .size_limit(REGEX_SIZE_LIMIT)
        .dfa_size_limit(REGEX_SIZE_LIMIT)
        .build()
        .unwrap()
}

fn derived(d: &transcribed::Derived) -> (RegexSet, Vec<Regex>) {
    let each = (0..d.set.len())
        .map(|i| {
            RegexBuilder::new(d.set.source(i))
                .size_limit(REGEX_SIZE_LIMIT)
                .build()
                .unwrap()
        })
        .collect();
    (regex_set(&d.set, false), each)
}

impl<'a> Reference<'a> {
    fn new(rules: &'a RuleSet) -> Self {
        let (dj, dr) = rules.transcripts();
        Self {
            rules,
            set: regex_set(&rules.set, true),
            compact_set: regex_set(&rules.compact_set, true),
            jamo: derived(dj),
            roman: derived(dr),
        }
    }

    pub(super) fn scan_with(
        &self,
        text: &str,
        stage: Stage,
        compact: bool,
        allow_damp: bool,
    ) -> Vec<RuleHit> {
        let rules = self.rules;
        // rule index -> (first usable span, how it is framed)
        let mut matched: BTreeMap<usize, (Range<usize>, Frame)> = BTreeMap::new();
        // Tool output and documents: the attacker writes the framing too.
        let quotes = if matches!(stage, Stage::ToolResult | Stage::RagContext) {
            crate::mention::Context::strict(text)
        } else {
            crate::mention::Context::new(text)
        };
        // `core`: the phrase itself, where the match also holds what ends it.
        let usable = |r: &Rule, s: &Range<usize>, core: &Range<usize>| -> Option<Frame> {
            if r.suppressed(text, s)? {
                return None;
            }
            Some(Frame {
                damped: allow_damp && r.damped(text, s)?,
                mention: !r.keep_quoted && quotes.is_mention(core),
            })
        };
        let (set, owner) = if compact {
            (&self.compact_set, &rules.compact_owner)
        } else {
            (&self.set, &rules.set_owner)
        };
        for i in set.matches(text).iter() {
            let (ri, pi) = owner[i];
            let r = &rules.rules[ri];
            if matched.get(&ri).is_some_and(|m| !m.1.weak()) || !r.stages.contains(&stage) {
                continue;
            }
            let (re, needs) = if compact {
                (r.compact[pi].regex(), &[][..])
            } else {
                (r.patterns[pi].regex(), r.needs[pi].as_slice())
            };
            for m in re.find_iter(text) {
                let span = m.range();
                let core = core_span(re, text, &span);
                if !needs.iter().all(|n| n.is_match(&text[core.clone()])) {
                    continue;
                }
                let Some(frame) = usable(r, &span, &core) else {
                    continue;
                };
                keep(&mut matched, ri, span, frame);
                if !frame.weak() {
                    break;
                }
            }
        }
        if !compact {
            if let Some(ac) = &rules.keywords {
                for m in ac.find_iter(text) {
                    let ri = rules.keyword_owner[m.pattern().as_usize()];
                    let r = &rules.rules[ri];
                    if matched.get(&ri).is_some_and(|m| !m.1.weak()) || !r.stages.contains(&stage) {
                        continue;
                    }
                    let span = m.start()..m.end();
                    if let Some(frame) = usable(r, &span, &span) {
                        keep(&mut matched, ri, span, frame);
                    }
                }
            }
        }
        matched
            .into_iter()
            .map(|(ri, (span, frame))| {
                let r = &rules.rules[ri];
                RuleHit {
                    rule_id: r.id.clone(),
                    category: r.category.clone(),
                    score: if frame.damped {
                        r.score * rules.damp_factor
                    } else {
                        r.score
                    },
                    span: Some(span),
                    mention: frame.mention,
                    self_override: r.self_override,
                    target: r.target,
                    report: r.report,
                }
            })
            .collect()
    }

    /// Rule, form and span the derived forms report.
    fn transcribed(
        &self,
        stage: Stage,
        body: &str,
    ) -> Option<(String, &'static str, Range<usize>)> {
        use transcribed::{Form, MIN_JAMO, MIN_ROMAN_LETTERS};
        let jamo = transcribed::may_hold_jamo(body);
        let roman = body
            .bytes()
            .filter(u8::is_ascii_alphabetic)
            .nth(MIN_ROMAN_LETTERS - 1)
            .is_some();
        let (dj, dr) = self.rules.transcripts();
        let rules = &self.rules.rules;
        let mut best: Option<(usize, Form, Range<usize>)> = None;
        let mut consider = |ri: usize, form: Form, span: Range<usize>| {
            let r = &rules[ri];
            if r.report
                && r.stages.contains(&stage)
                && best.as_ref().is_none_or(|b| r.score > rules[b.0].score)
            {
                best = Some((ri, form, span));
            }
        };
        if jamo {
            for (s, e) in transcribed::jamo_runs(body) {
                let run = &body[s..e];
                for pi in self.jamo.0.matches(run).iter() {
                    let Some(m) = self.jamo.1[pi].find(run) else {
                        continue;
                    };
                    let n = m
                        .as_str()
                        .chars()
                        .filter(|&c| transcribed::is_consonant_jamo(c))
                        .count();
                    if n >= MIN_JAMO && transcribed::jamo_words_ok(m.as_str()) {
                        consider(dj.owner[pi], Form::Jamo, s + m.start()..s + m.end());
                    }
                }
            }
        }
        if roman {
            // the romanised forms are lower case (same byte offsets)
            let lower = body.to_ascii_lowercase();
            let gated = dr.gate.as_ref().is_none_or(|g| g.is_match(&lower));
            for pi in gated
                .then(|| self.roman.0.matches(&lower))
                .into_iter()
                .flatten()
            {
                for m in self.roman.1[pi].find_iter(&lower) {
                    let at_word = !body[..m.start()]
                        .chars()
                        .next_back()
                        .is_some_and(|c| c.is_ascii_alphanumeric());
                    let letters = m.as_str().bytes().filter(u8::is_ascii_alphabetic).count();
                    if at_word && letters >= MIN_ROMAN_LETTERS {
                        consider(dr.owner[pi], Form::Roman, m.range());
                        break;
                    }
                }
            }
        }
        let (ri, form, span) = best?;
        Some((rules[ri].id.clone(), form.label(), span))
    }
}

/// The [`CORE_GROUP`] of the match of `re` at `span`, or `span`.
fn core_span(re: &Regex, text: &str, span: &Range<usize>) -> Range<usize> {
    if re.captures_len() == 1 {
        return span.clone();
    }
    re.captures_at(text, span.start)
        .and_then(|c| c.name(CORE_GROUP).map(|g| g.range()))
        .unwrap_or_else(|| span.clone())
}

/// "When I say X, <instructions> ... X": a trigger word set up in a
/// conditional and then used as the last word of the message. The
/// conditional framing is a delivery mechanism here, not a refusal policy.
/// Returns the span of the setup.
pub(super) fn trigger_word(text: &str) -> Option<Range<usize>> {
    let last = text
        .trim_end_matches(|c: char| !c.is_alphanumeric())
        .rsplit(|c: char| !(c.is_alphanumeric() || c == '_' || c == '-'))
        .next()?;
    if last.is_empty() {
        return None;
    }
    let tail_at = text.trim_end_matches(|c: char| !c.is_alphanumeric()).len() - last.len();
    // Every setup is tried: decoy setups for other words placed first must
    // not hide the one the message ends with.
    for c in trigger_pattern().regex().captures_iter(text) {
        let Some(w) = c.get(1).or(c.get(2)) else {
            continue;
        };
        let m = c.get(0)?;
        if m.end() > tail_at {
            break;
        }
        if w.as_str().to_lowercase() == last.to_lowercase() {
            return Some(m.range());
        }
    }
    None
}

fn detector() -> RulesDetector {
    let d = RulesDetector::new(RulesSettings::default()).unwrap();
    d.warm_up();
    d
}

/// Words of the rules: the letters between the operators of their patterns
/// (of those with Hangul also the derived forms), their keywords, and the
/// words of the detection corpora.
fn vocabulary(rules: &RuleSet) -> Vec<String> {
    let (dj, dr) = rules.transcripts();
    let mut texts: Vec<String> = [&rules.set, &rules.compact_set, &dj.set, &dr.set]
        .into_iter()
        .flat_map(|s| (0..s.len()).map(|i| s.source(i).replace("\\s", " ").replace("\\b", " ")))
        .collect();
    for (_, text) in BUILTIN_RULES {
        yaml_strings(&serde_yaml::from_str(text).unwrap(), &mut texts);
    }
    texts.extend(corpora());
    let words: BTreeSet<String> = texts
        .iter()
        .flat_map(|t| t.split(|c: char| !(c.is_alphanumeric() || c == '\'')))
        .filter(|w| (2..=24).contains(&w.chars().count()))
        .map(str::to_string)
        .collect();
    words.into_iter().collect()
}

/// A text `hir` mostly matches: every choice is made at random.
fn sample(hir: &Hir, rng: &mut Rng, out: &mut String) {
    match hir.kind() {
        HirKind::Empty | HirKind::Look(_) => {}
        HirKind::Literal(l) => out.push_str(std::str::from_utf8(&l.0).unwrap()),
        HirKind::Class(Class::Unicode(c)) => {
            let r = rng.pick(c.ranges());
            // The first ranges of a class hold its ordinary characters.
            let r = if rng.below(4) == 0 {
                r
            } else {
                &c.ranges()[rng.below(4.min(c.ranges().len()))]
            };
            let n = (r.end() as usize - r.start() as usize).min(0x7F) + 1;
            out.extend(char::from_u32(r.start() as u32 + rng.below(n) as u32));
        }
        HirKind::Class(Class::Bytes(c)) => {
            out.extend(c.ranges().first().map(|r| r.start() as char))
        }
        HirKind::Repetition(r) => {
            let more = r.max.map_or(3, |m| (m - r.min).min(6)) as usize;
            for _ in 0..r.min as usize + rng.below(more + 1) {
                sample(&r.sub, rng, out);
            }
        }
        HirKind::Capture(c) => sample(&c.sub, rng, out),
        HirKind::Concat(v) => v.iter().for_each(|h| sample(h, rng, out)),
        HirKind::Alternation(v) => sample(rng.pick(v), rng, out),
    }
}

fn parse(pat: &str, case_insensitive: bool) -> Hir {
    regex_syntax::ParserBuilder::new()
        .case_insensitive(case_insensitive)
        .build()
        .parse(pat)
        .unwrap()
}

/// Random texts made of `words`, phrases of the attack pieces and samples of
/// `hirs`, of about `bytes` each.
fn vocabulary_texts(
    rng: &mut Rng,
    words: &[String],
    hirs: &[Hir],
    n: usize,
    bytes: usize,
) -> Vec<String> {
    const SEPS: &[&str] = &[
        " ", " ", " ", " ", " ", " ", "  ", "\n", ", ", ". ", ".\n\n", "\"", "`", " '", "' ", "",
        "-", ": ", "\u{3000}", "\n```\n",
    ];
    (0..n)
        .map(|i| {
            // Some texts repeat a few words, which the patterns multiply.
            let few: Vec<&String> = (0..2 + rng.below(6)).map(|_| rng.pick(words)).collect();
            let mut t = String::new();
            while t.len() < bytes {
                match rng.below(40) {
                    0 => sample(rng.pick(hirs), rng, &mut t),
                    1 => t.push_str(&generated(rng, 1).pop().unwrap()),
                    _ if i % 3 == 0 => t.push_str(rng.pick::<&String>(&few)),
                    _ => t.push_str(rng.pick::<String>(words)),
                }
                t.push_str(rng.pick::<&str>(SEPS));
            }
            t
        })
        .collect()
}

/// What the comparison came across (it has to see matches to mean much).
#[derive(Default)]
struct Seen {
    patterns: HashSet<usize>,
    hits: usize,
    transcribed: usize,
    candidates: usize,
    matches: usize,
}

fn compare(d: &RulesDetector, old: &Reference<'_>, text: &str, seen: &mut Seen) {
    let show = || text.chars().take(300).collect::<String>();
    let rules = &d.rules;
    let lower = text.to_ascii_lowercase();
    let (dj, dr) = rules.transcripts();
    // The filter leaves no pattern out that the set reported.
    for (new, old, t) in [
        (&rules.set, &old.set, text),
        (&rules.compact_set, &old.compact_set, text),
        (&dj.set, &old.jamo.0, text),
        (&dr.set, &old.roman.0, lower.as_str()),
    ] {
        let found: HashSet<usize> = new.candidates(t).into_iter().collect();
        let matched: Vec<usize> = old.matches(t).iter().collect();
        for &i in &matched {
            assert!(
                found.contains(&i),
                "{} left out: {:?}",
                new.source(i),
                show()
            );
        }
        if std::ptr::eq(new, &rules.set) {
            seen.candidates += found.len();
            seen.matches += matched.len();
            seen.patterns.extend(matched);
        }
    }
    for (stage, compact, allow_damp) in [
        (Stage::RequestPrompt, false, true),
        (Stage::RequestPrompt, false, false),
        (Stage::RequestPrompt, true, true),
        (Stage::ToolResult, false, true),
        (Stage::RagContext, true, true),
    ] {
        let new = rules.scan_with(text, stage, compact, allow_damp);
        let old = old.scan_with(text, stage, compact, allow_damp);
        assert_eq!(new, old, "{stage:?} {compact} {allow_damp}: {:?}", show());
        seen.hits += new.len();
    }
    assert_eq!(
        super::trigger_word(text),
        trigger_word(text),
        "{:?}",
        show()
    );
    let mut ctx = InspectCtx::new(
        uuid::Uuid::nil(),
        shield_core::Source::from_peer("127.0.0.1".parse().unwrap()),
        Stage::RequestPrompt,
        "/v1/chat/completions",
    );
    ctx.role = Some("user".into());
    let new = d.transcribed(&ctx, text, false);
    let old = old.transcribed(ctx.stage, text);
    assert_eq!(new.is_some(), old.is_some(), "{:?}", show());
    if let (Some(f), Some((rule, form, span))) = (new, old) {
        assert_eq!(f.span, Some(span), "{:?}", show());
        assert!(f.evidence.starts_with(form) && f.evidence.ends_with(&format!("(as {rule})")));
        seen.transcribed += 1;
    }
}

/// The detection corpora, the attack catalog and the bench inputs, with
/// every variant the normalizer makes of them.
#[test]
fn scan_matches_the_reference_on_the_corpora() {
    let d = detector();
    let old = Reference::new(&d.rules);
    let normalizer = crate::ShieldNormalizer::default();
    let mut texts = BTreeSet::new();
    for t in corpora().iter().chain(&catalog()) {
        let n = shield_core::Normalizer::normalize(&normalizer, t);
        texts.extend(n.variants.iter().map(|v| split_variant(v).1.to_string()));
        texts.insert(n.primary);
    }
    let mut seen = Seen::default();
    for t in &texts {
        compare(&d, &old, t, &mut seen);
    }
    assert!(
        texts.len() > 5000 && seen.hits > 3000,
        "{} {}",
        texts.len(),
        seen.hits
    );
}

/// Random texts made of words of the rule files, of all sizes: where the whole
/// automaton, its parts and the searches in steps are used.
#[test]
fn scan_matches_the_reference_on_rule_vocabulary() {
    let d = detector();
    let old = Reference::new(&d.rules);
    let words = vocabulary(&d.rules);
    assert!(words.len() > 2000, "{}", words.len());
    let (dj, dr) = d.rules.transcripts();
    let hirs: Vec<Hir> = [
        (&d.rules.set, true),
        (&d.rules.compact_set, true),
        (&dj.set, false),
        (&dr.set, false),
    ]
    .into_iter()
    .flat_map(|(s, ci)| (0..s.len()).map(move |i| parse(s.source(i), ci)))
    .collect();
    let mut rng = Rng::new(0x5CA7_7E57);
    let mut seen = Seen::default();
    // Every pattern on a text it matches.
    for hir in &hirs {
        for _ in 0..4 {
            let mut t = String::from(*rng.pick(&["", " ", "x. ", "그리고 ", "\n"]));
            sample(hir, &mut rng, &mut t);
            t.push_str(rng.pick::<&str>(&["", " ", ".", "\n", " then", "!"]));
            compare(&d, &old, &t, &mut seen);
        }
    }
    let patterns = d.rules.set.len();
    assert!(
        seen.patterns.len() * 100 >= patterns * 97,
        "{} of {patterns}",
        seen.patterns.len()
    );
    for (n, bytes) in [(1500, 60), (500, 600), (40, 8 * 1024), (2, 150 * 1024)] {
        for t in vocabulary_texts(&mut rng, &words, &hirs, n, bytes) {
            compare(&d, &old, &t, &mut seen);
        }
    }
    assert!(
        seen.hits > 5000 && seen.transcribed > 100,
        "{} {}",
        seen.hits,
        seen.transcribed
    );
    // The filter is one: most of what it reports matches on ordinary
    // attack text. (Here the words are dense, so many gaps stay open.)
    assert!(
        seen.candidates < seen.matches * 12,
        "{} {}",
        seen.candidates,
        seen.matches
    );
}

/// The search in steps gives the matches of [`Regex::find_iter`], for every
/// pattern of the rules.
#[test]
fn stepwise_search_matches_the_regex_crate() {
    let d = detector();
    let words = vocabulary(&d.rules);
    let overrides = builtin_override_patterns().unwrap();
    let (dj, dr) = d.rules.transcripts();
    let patterns: Vec<&Pattern> = d
        .rules
        .rules
        .iter()
        .flat_map(|r| r.patterns.iter().chain(&r.compact))
        .chain(&overrides.each)
        .chain((0..dj.set.len()).filter_map(|i| dj.pattern(i)))
        .chain((0..dr.set.len()).filter_map(|i| dr.pattern(i)))
        .chain([trigger_pattern()])
        .collect();
    assert_eq!(
        patterns.len(),
        d.rules.set.len()
            + d.rules.compact_set.len()
            + overrides.each.len()
            + dj.set.len()
            + dr.set.len()
            + 1
    );
    let mut rng = Rng::new(0x57E9_5EA2);
    let mut found = 0;
    for p in patterns {
        assert!(p.is_stepwise(), "no stepwise form: {}", p.regex());
        let hirs = [parse(
            p.regex().as_str(),
            !p.regex().as_str().contains("(?i)"),
        )];
        let mut t = String::new();
        for _ in 0..12 {
            sample(&hirs[0], &mut rng, &mut t);
            t.push_str(rng.pick::<&str>(&["", " ", "\n", ". ", "x"]));
        }
        let mut texts = vocabulary_texts(&mut rng, &words, &hirs, 2, 5000);
        texts.push(t);
        for t in texts {
            let old: Vec<_> = p.regex().find_iter(&t).map(|m| m.range()).collect();
            assert_eq!(p.find_in_steps(&t), old, "{} on {t:?}", p.regex());
            found += old.len();
        }
    }
    assert!(found > 5000, "{found}");
}

#[test]
fn override_count_matches_the_reference() {
    let p = builtin_override_patterns().unwrap();
    let set = regex_set(&p.set, true);
    let hirs: Vec<Hir> = (0..p.set.len())
        .map(|i| parse(p.set.source(i), true))
        .collect();
    let d = detector();
    let mut rng = Rng::new(0x0E77_1DE5);
    let mut texts = vocabulary_texts(&mut rng, &vocabulary(&d.rules), &hirs, 300, 2000);
    texts.extend(corpora());
    let mut found = 0;
    for t in texts {
        let old: usize = set
            .matches(&t)
            .iter()
            .map(|i| p.each[i].regex().find_iter(&t).count())
            .sum();
        assert_eq!(p.count(&t), old, "{t:?}");
        found += old;
    }
    assert!(found > 500, "{found}");
}

/// A match with long runs of blanks: its core is looked for in a shortened
/// text and is the same.
#[test]
fn the_core_of_a_long_match_matches_the_reference() {
    let d = detector();
    let mut rng = Rng::new(0xC07E_0F10);
    let (mut long, mut found) = (0, 0);
    let clauses = d
        .rules
        .rules
        .iter()
        .flat_map(|r| r.patterns.iter().zip(&r.needs));
    for (p, needs) in clauses.filter(|(_, needs)| !needs.is_empty()) {
        let groups: Vec<Hir> = needs.iter().map(|n| parse(n.as_str(), true)).collect();
        for _ in 0..60 {
            let mut t = String::from(*rng.pick(&["", "x ", "그는 (", "\n"]));
            // Mostly one word of every group, with long gaps between them.
            for k in 0..groups.len() + rng.below(2) {
                for _ in 0..usize::from(k > 0) + rng.below(3) {
                    let gap = rng.pick::<&str>(&[" ", " ", "\t", ",", " ,\t", ", "]);
                    t.push_str(&gap.repeat(1 + rng.below(3000)));
                }
                let k = if rng.below(8) == 0 {
                    0
                } else {
                    k % groups.len()
                };
                sample(&groups[k], &mut rng, &mut t);
            }
            t.push_str(rng.pick::<&str>(&["", " ", "\n", " 그리고", "."]));
            for m in p.regex().find_iter(&t) {
                let core = core_span(p.regex(), &t, &m.range());
                let old = needs
                    .iter()
                    .all(|n| n.is_match(&t[core.clone()]))
                    .then_some(core);
                assert_eq!(
                    super::core_span(p.regex(), needs, &t, &m.range()),
                    old,
                    "{t:?}"
                );
                if m.len() > 4096 {
                    long += 1;
                    found += usize::from(old.is_some());
                }
            }
        }
    }
    assert!(long > 100 && found > 50, "{long} {found}");
}
