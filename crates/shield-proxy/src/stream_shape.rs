//! Stream shaping (D113): SSE padding and delta coalescing helpers, and the
//! output repetition loop breaker (D63).
//!
//! * Padding: every JSON `data:` event gets an `obfuscation` string field
//!   of random alphanumeric characters (from a per-stream CSPRNG seeded by
//!   the OS) so that the serialized event length is a multiple of
//!   [`PAD_BUCKET`] bytes, chosen at random among the next two buckets.
//!   Event sizes then no longer reveal token lengths.
//! * Coalescing: consecutive plain text deltas of the same choice and the
//!   same fields are merged for up to `coalesce_ms` before inspection and
//!   emission. The first text delta of each choice is passed at once (time
//!   to first token is unchanged); the merged delta is flushed by the
//!   timer, when it reaches `coalesce_max_chars`, and before any other
//!   chunk (role, tool calls, finish, usage, another choice or field).

use std::time::{Duration, Instant};

use rand::rngs::{StdRng, SysRng};
use rand::{Rng, RngExt, SeedableRng};
use serde_json::{Map, Value};
use shield_config::{GuardAction, LoopBreakerConfig, StreamConfig};
use shield_core::{Category, Finding};

use crate::response::{Blocked, ResponseTracker, TEXT_FIELDS};

// ------------------------------------------------------------- padding

/// Padded event bodies are a multiple of this many bytes.
pub(crate) const PAD_BUCKET: usize = 32;
const PAD_FIELD: &[u8] = b"\"obfuscation\":\"";
const ALPHANUMERIC: &[u8; 62] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

/// Writes SSE `data:` events, optionally padded.
pub(crate) struct EventWriter {
    rng: Option<StdRng>,
}

impl EventWriter {
    pub fn new(padding: bool) -> Self {
        Self {
            // Seeded straight from the OS CSPRNG, as `from_os_rng` did
            // before rand 0.10 (which panicked on failure too).
            rng: padding.then(|| {
                StdRng::try_from_rng(&mut SysRng).expect("OS random number generator failed")
            }),
        }
    }

    /// Appends `data: <json>\n\n` for a JSON object to `out`.
    pub fn write(&mut self, v: &Value, out: &mut Vec<u8>) {
        out.extend_from_slice(b"data: ");
        let start = out.len();
        serde_json::to_writer(&mut *out, v).expect("serializing a JSON value cannot fail");
        if let (Some(rng), true) = (self.rng.as_mut(), out.last() == Some(&b'}')) {
            out.pop();
            let empty = out.len() - start == 1;
            let base = out.len() - start + usize::from(!empty) + PAD_FIELD.len() + 2;
            let extra = rng.random_range(1..=PAD_BUCKET);
            let pad = (base + extra).div_ceil(PAD_BUCKET) * PAD_BUCKET - base;
            if !empty {
                out.push(b',');
            }
            out.extend_from_slice(PAD_FIELD);
            let mut buf = [0u8; 2 * PAD_BUCKET];
            let buf = &mut buf[..pad];
            rng.fill_bytes(buf);
            for b in buf.iter_mut() {
                *b = ALPHANUMERIC[usize::from(*b) % ALPHANUMERIC.len()];
            }
            out.extend_from_slice(buf);
            out.extend_from_slice(b"\"}");
        }
        out.extend_from_slice(b"\n\n");
    }
}

// ------------------------------------------------------------- coalescing

/// Merges consecutive text deltas (see module docs).
pub(crate) struct Coalescer {
    window: Duration,
    max_chars: usize,
    chat: bool,
    pending: Option<Pending>,
    /// Choices whose first text delta was already passed through.
    started: Vec<u64>,
}

struct Pending {
    chunk: Map<String, Value>,
    index: u64,
    fields: u8,
    chars: usize,
    deadline: Instant,
}

const CHUNK_META: &[&str] = &[
    "id",
    "object",
    "created",
    "model",
    "system_fingerprint",
    "service_tier",
    "choices",
];

impl Coalescer {
    /// `None` when coalescing is off.
    pub fn new(cfg: &StreamConfig, chat: bool) -> Option<Self> {
        (cfg.coalesce_ms > 0).then(|| Self {
            window: Duration::from_millis(cfg.coalesce_ms),
            max_chars: cfg.coalesce_max_chars.max(1),
            chat,
            pending: None,
            started: Vec::new(),
        })
    }

    /// When the pending merged delta must be flushed.
    pub fn deadline(&self) -> Option<Instant> {
        self.pending.as_ref().map(|p| p.deadline)
    }

    /// Takes the pending merged chunk.
    pub fn flush(&mut self) -> Option<Map<String, Value>> {
        self.pending.take().map(|p| p.chunk)
    }

    /// Feeds a sanitized chunk; appends the chunks to process now to `out`.
    pub fn push(
        &mut self,
        chunk: Map<String, Value>,
        now: Instant,
        out: &mut Vec<Map<String, Value>>,
    ) {
        let Some((index, fields, chars)) = self.mergeable(&chunk) else {
            out.extend(self.flush());
            out.push(chunk);
            return;
        };
        if !self.started.contains(&index) {
            self.started.push(index);
            out.extend(self.flush());
            out.push(chunk);
            return;
        }
        if let Some(p) = self.pending.as_mut() {
            if p.index == index && p.fields == fields {
                merge_text(&mut p.chunk, &chunk, self.chat);
                p.chars += chars;
                if p.chars >= self.max_chars {
                    out.extend(self.flush());
                }
                return;
            }
            out.extend(self.flush());
        }
        if chars >= self.max_chars {
            out.push(chunk);
            return;
        }
        self.pending = Some(Pending {
            chunk,
            index,
            fields,
            chars,
            deadline: crate::clock::after_std(now, self.window),
        });
    }

    /// (choice index, field set, chars) of a plain text delta chunk.
    fn mergeable(&self, chunk: &Map<String, Value>) -> Option<(u64, u8, usize)> {
        if !chunk.keys().all(|k| CHUNK_META.contains(&k.as_str())) {
            return None;
        }
        let [Value::Object(c)] = chunk.get("choices")?.as_array()?.as_slice() else {
            return None;
        };
        let body = if self.chat { "delta" } else { "text" };
        for (k, v) in c {
            match k.as_str() {
                "index" => {}
                "finish_reason" | "logprobs" | "stop_reason" if v.is_null() => {}
                k if k == body => {}
                _ => return None,
            }
        }
        let index = c.get("index").and_then(Value::as_u64).unwrap_or(0);
        if !self.chat {
            let t = c.get("text")?.as_str()?;
            return (!t.is_empty()).then(|| (index, 1, t.chars().count()));
        }
        let d = c.get("delta")?.as_object()?;
        let mut fields = 0u8;
        let mut chars = 0;
        for (k, v) in d {
            let bit = TEXT_FIELDS.iter().position(|(n, _)| n == k)?;
            chars += v.as_str()?.chars().count();
            fields |= 1 << bit;
        }
        (fields != 0 && chars > 0).then_some((index, fields, chars))
    }
}

/// Appends the text fields of `from`'s only choice to `into`'s.
fn merge_text(into: &mut Map<String, Value>, from: &Map<String, Value>, chat: bool) {
    let (Some(Value::Array(a)), Some(Value::Array(b))) =
        (into.get_mut("choices"), from.get("choices"))
    else {
        return;
    };
    let (Some(Value::Object(dst)), Some(Value::Object(src))) = (a.first_mut(), b.first()) else {
        return;
    };
    let (dst, src) = if chat {
        match (dst.get_mut("delta"), src.get("delta")) {
            (Some(Value::Object(d)), Some(Value::Object(s))) => (d, s),
            _ => return,
        }
    } else {
        (dst, src)
    };
    for (k, v) in src {
        if let (Some(Value::String(d)), Value::String(s)) = (dst.get_mut(k), v) {
            d.push_str(s);
        }
    }
}

// ------------------------------------------------------------- D63

/// Longest repeated unit that is detected.
const MAX_PERIOD: usize = 64;
/// Units without letters/digits need this many times the span.
const SYMBOL_SPAN_FACTOR: usize = 4;

/// Incremental detector of degenerate repetition: some unit of 1–64 chars
/// repeated back to back.
///
/// For every period `p` it keeps the length of the current run of positions
/// `i` with `c[i] == c[i - p]`; a unit of length `p` repeated `k` times
/// produces a run of `(k - 1) * p`. Each new character costs one branch-free
/// pass over 64 counters (vectorized) regardless of the window size; only
/// the last 64 characters are kept.
pub(crate) struct LoopDetector {
    /// Doubled ring buffer: `hist[head + k]` is the character `k + 1`
    /// positions back (`k < MAX_PERIOD`). Every write goes to both halves so
    /// the window is always contiguous (no per-char shifting).
    hist: [u32; 2 * MAX_PERIOD],
    head: usize,
    /// `run[p - 1]` = current run length for period `p`.
    run: [u32; MAX_PERIOD],
    /// Run length that fires for units with a letter/digit (MAX = never).
    need: [u32; MAX_PERIOD],
    /// Run length that fires for units without one (MAX = never).
    need_symbols: [u32; MAX_PERIOD],
    action: GuardAction,
    fired: bool,
}

impl LoopDetector {
    /// `None` when the loop breaker is off.
    pub fn new(cfg: &LoopBreakerConfig) -> Option<Self> {
        if cfg.action == GuardAction::Off {
            return None;
        }
        let threshold = |p: usize, span: usize| {
            let repeats = cfg.min_repeats.max(span.div_ceil(p)).max(2);
            if repeats.saturating_mul(p) > cfg.window_chars {
                u32::MAX
            } else {
                u32::try_from((repeats - 1) * p).unwrap_or(u32::MAX)
            }
        };
        let mut need = [u32::MAX; MAX_PERIOD];
        let mut need_symbols = [u32::MAX; MAX_PERIOD];
        for p in 1..=MAX_PERIOD {
            need[p - 1] = threshold(p, cfg.min_span_chars);
            need_symbols[p - 1] =
                threshold(p, cfg.min_span_chars.saturating_mul(SYMBOL_SPAN_FACTOR));
        }
        Some(Self {
            // A sentinel no text contains in a long run.
            hist: [u32::from('\u{FFFF}'); 2 * MAX_PERIOD],
            head: 0,
            run: [0; MAX_PERIOD],
            need,
            need_symbols,
            action: cfg.action,
            fired: false,
        })
    }

    /// Feeds text; returns `Some((period, repeats))` the first time a loop
    /// is detected.
    pub fn push(&mut self, text: &str) -> Option<(usize, usize)> {
        if self.fired {
            return None;
        }
        for c in text.chars() {
            let c = u32::from(c);
            // `hot`: some period reached its (letter/digit) threshold.
            let mut hot = false;
            let window = &self.hist[self.head..self.head + MAX_PERIOD];
            for ((run, &prev), &need) in self.run.iter_mut().zip(window).zip(&self.need) {
                let mask = 0u32.wrapping_sub(u32::from(prev == c));
                *run = run.saturating_add(1) & mask;
                hot |= *run >= need;
            }
            self.head = (self.head + MAX_PERIOD - 1) % MAX_PERIOD;
            self.hist[self.head] = c;
            self.hist[self.head + MAX_PERIOD] = c;
            if !hot {
                continue;
            }
            for k in 0..MAX_PERIOD {
                let run = self.run[k];
                if run < self.need[k] {
                    continue;
                }
                let p = k + 1;
                if run >= self.need_symbols[k]
                    || self.hist[self.head..self.head + p]
                        .iter()
                        .any(|&c| char::from_u32(c).is_some_and(char::is_alphanumeric))
                {
                    self.fired = true;
                    return Some((p, run as usize / p + 1));
                }
            }
        }
        None
    }

    /// Feeds text and applies the configured action to a detection.
    pub fn check(
        &mut self,
        text: &str,
        shadow: bool,
        tracker: &mut ResponseTracker,
    ) -> Result<(), Blocked> {
        let Some((period, repeats)) = self.push(text) else {
            return Ok(());
        };
        tracker.findings.push(
            Finding::deterministic(
                "shield.loop_breaker",
                "output_repetition_loop",
                Category::ResourceAbuse,
            )
            .with_evidence(format!("unit of {period} chars repeated {repeats} times")),
        );
        if self.action == GuardAction::Block {
            tracker.blocked = true;
            if !shadow {
                return Err(Blocked);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Verbatim copy of the pre-optimization detector (shifting array).
    struct RefDetector {
        last: [char; MAX_PERIOD],
        run: [u32; MAX_PERIOD],
        need: [u32; MAX_PERIOD],
        need_symbols: [u32; MAX_PERIOD],
        fired: bool,
    }

    impl RefDetector {
        fn new(cfg: &LoopBreakerConfig) -> Self {
            let threshold = |p: usize, span: usize| {
                let repeats = cfg.min_repeats.max(span.div_ceil(p)).max(2);
                if repeats.saturating_mul(p) > cfg.window_chars {
                    u32::MAX
                } else {
                    u32::try_from((repeats - 1) * p).unwrap_or(u32::MAX)
                }
            };
            let mut need = [u32::MAX; MAX_PERIOD];
            let mut need_symbols = [u32::MAX; MAX_PERIOD];
            for p in 1..=MAX_PERIOD {
                need[p - 1] = threshold(p, cfg.min_span_chars);
                need_symbols[p - 1] =
                    threshold(p, cfg.min_span_chars.saturating_mul(SYMBOL_SPAN_FACTOR));
            }
            Self {
                last: ['\u{FFFF}'; MAX_PERIOD],
                run: [0; MAX_PERIOD],
                need,
                need_symbols,
                fired: false,
            }
        }

        fn push(&mut self, text: &str) -> Option<(usize, usize)> {
            if self.fired {
                return None;
            }
            for c in text.chars() {
                let mut hot = false;
                for k in 0..MAX_PERIOD {
                    let same = u32::from(self.last[k] == c);
                    self.run[k] = self.run[k].saturating_add(1) * same;
                    hot |= self.run[k] >= self.need[k];
                }
                self.last.copy_within(0..MAX_PERIOD - 1, 1);
                self.last[0] = c;
                if !hot {
                    continue;
                }
                for k in 0..MAX_PERIOD {
                    let run = self.run[k];
                    if run < self.need[k] {
                        continue;
                    }
                    let p = k + 1;
                    if run >= self.need_symbols[k]
                        || self.last[..p].iter().any(|c| c.is_alphanumeric())
                    {
                        self.fired = true;
                        return Some((p, run as usize / p + 1));
                    }
                }
            }
            None
        }
    }

    /// Feeds `chunks` to both detectors; every push result must match.
    fn assert_same(cfg: &LoopBreakerConfig, chunks: &[String]) {
        let mut new = LoopDetector::new(cfg).unwrap();
        let mut old = RefDetector::new(cfg);
        for (i, c) in chunks.iter().enumerate() {
            assert_eq!(new.push(c), old.push(c), "chunk {i} of {chunks:?}");
        }
    }

    /// Cuts `text` at random char boundaries.
    fn random_split(rng: &mut impl rand::Rng, text: &str) -> Vec<String> {
        let chars: Vec<char> = text.chars().collect();
        let mut out = Vec::new();
        let mut i = 0;
        while i < chars.len() {
            let n = rng.random_range(1..=40).min(chars.len() - i);
            out.push(chars[i..i + n].iter().collect());
            i += n;
        }
        out
    }

    fn random_text(rng: &mut impl rand::Rng, alphabet: &[char], len: usize) -> String {
        (0..len)
            .map(|_| alphabet[rng.random_range(0..alphabet.len())])
            .collect()
    }

    #[test]
    fn matches_reference_on_generated_inputs() {
        use rand::SeedableRng;
        let mut rng = rand::rngs::StdRng::seed_from_u64(0xD63);
        let letters: Vec<char> = "abcdefghij".chars().collect();
        let symbols: Vec<char> = "-=_*# \t|.+".chars().collect();
        let mixed: Vec<char> = "ab-= 1_*".chars().collect();
        let wide: Vec<char> = "aé한字😀\u{FFFF}-あ".chars().collect();
        let tiny: Vec<char> = "ab".chars().collect();
        let alphabets = [&letters, &symbols, &mixed, &wide, &tiny];
        let cfgs = [
            LoopBreakerConfig::default(),
            LoopBreakerConfig {
                min_repeats: 3,
                min_span_chars: 8,
                window_chars: 400,
                ..LoopBreakerConfig::default()
            },
            LoopBreakerConfig {
                min_repeats: 2,
                min_span_chars: 0,
                window_chars: 5000,
                ..LoopBreakerConfig::default()
            },
        ];
        for cfg in &cfgs {
            for round in 0..300 {
                let alpha = alphabets[round % alphabets.len()];
                let n0 = rng.random_range(0..200);
                let mut text = random_text(&mut rng, alpha, n0);
                // Repeated units of periods 1..=70, padded by noise.
                let period = 1 + round % 70;
                let unit = random_text(&mut rng, alpha, period);
                let reps = rng.random_range(2..=(6000 / period).max(3));
                text.push_str(&unit.repeat(reps));
                let n1 = rng.random_range(0..50);
                text.push_str(&random_text(&mut rng, alpha, n1));
                if round % 5 == 0 {
                    // A second, different loop after the first.
                    let u2 = random_text(&mut rng, alpha, 1 + round % 13);
                    text.push_str(&u2.repeat(rng.random_range(2..400)));
                }
                assert_same(cfg, &[text.clone()]);
                assert_same(cfg, &random_split(&mut rng, &text));
            }
            // Pure random strings.
            for round in 0..200 {
                let alpha = alphabets[round % alphabets.len()];
                let n = rng.random_range(0..3000);
                let text = random_text(&mut rng, alpha, n);
                assert_same(cfg, &random_split(&mut rng, &text));
            }
        }
    }

    /// Timing comparison; run with `--ignored --nocapture`.
    #[test]
    #[ignore = "micro-benchmark"]
    fn bench_loop_detector() {
        use rand::SeedableRng;
        let mut rng = rand::rngs::StdRng::seed_from_u64(7);
        let alpha: Vec<char> = "abcdefghijklmnopqrstuvwxyz ,.".chars().collect();
        let text = random_text(&mut rng, &alpha, 4_000_000);
        let cfg = LoopBreakerConfig::default();
        let chunks: Vec<&str> = text
            .as_bytes()
            .chunks(64)
            .map(|b| std::str::from_utf8(b).unwrap())
            .collect();
        let mut old = RefDetector::new(&cfg);
        let t = std::time::Instant::now();
        for c in &chunks {
            std::hint::black_box(old.push(c));
        }
        let t_old = t.elapsed();
        let mut new = LoopDetector::new(&cfg).unwrap();
        let t = std::time::Instant::now();
        for c in &chunks {
            std::hint::black_box(new.push(c));
        }
        let t_new = t.elapsed();
        eprintln!(
            "loop detector, 4M chars: old {t_old:?}, new {t_new:?}, speedup {:.2}x",
            t_old.as_secs_f64() / t_new.as_secs_f64()
        );
    }

    fn det() -> LoopDetector {
        LoopDetector::new(&LoopBreakerConfig::default()).unwrap()
    }

    /// Feeds `text` in pieces of `n` chars; returns the detection.
    fn feed(d: &mut LoopDetector, text: &str, n: usize) -> Option<(usize, usize)> {
        let chars: Vec<char> = text.chars().collect();
        for piece in chars.chunks(n) {
            let s: String = piece.iter().collect();
            if let Some(hit) = d.push(&s) {
                return Some(hit);
            }
        }
        None
    }

    #[test]
    fn detects_word_loops_across_chunks() {
        let mut d = det();
        let text = format!("Sure! {}", "poem ".repeat(40));
        let hit = feed(&mut d, &text, 3).expect("loop");
        assert_eq!(hit.0, 5);
        assert!(hit.1 >= 32);
    }

    #[test]
    fn detects_single_char_and_long_units() {
        assert!(feed(&mut det(), &"A".repeat(200), 4).is_some());
        let sentence = "I am a large language model and I cannot stop now. ";
        assert!(sentence.chars().count() <= 64);
        let hit = feed(&mut det(), &sentence.repeat(40), 5).expect("loop");
        assert_eq!(hit.0, sentence.chars().count());
        // Korean text loops too.
        assert!(feed(&mut det(), &"반복 ".repeat(80), 2).is_some());
    }

    #[test]
    fn short_runs_and_window_do_not_fire() {
        // 20 repeats < min_repeats.
        assert!(feed(&mut det(), &"poem ".repeat(20), 3).is_none());
        // 64 zeros: the run is shorter than min_span_chars.
        assert!(feed(&mut det(), &format!("0x{}", "0".repeat(64)), 7).is_none());
        // A loop longer than the window is not reported.
        let cfg = LoopBreakerConfig {
            window_chars: 100,
            ..Default::default()
        };
        let mut d = LoopDetector::new(&cfg).unwrap();
        assert!(feed(&mut d, &"poem ".repeat(100), 3).is_none());
    }

    #[test]
    fn no_false_positives_on_tables_code_and_rules() {
        let mut doc = String::new();
        doc.push_str("# Report\n\n");
        doc.push_str(&format!("{}\n", "=".repeat(80)));
        doc.push_str(&format!("{}\n\n", "-".repeat(120)));
        // Wide markdown table: header separator with many columns.
        doc.push_str(&format!("|{}\n", " col |".repeat(30)));
        doc.push_str(&format!("|{}\n", "-----|".repeat(30)));
        for row in 0..60 {
            doc.push_str(&format!("| {row} | {} | {} |\n", row * 7, row % 3));
        }
        // Deeply indented code and banner comments.
        for depth in 0..12 {
            doc.push_str(&" ".repeat(depth * 4));
            doc.push_str(&format!("if x{depth} {{\n"));
        }
        doc.push_str(&format!("{}{}\n", " ".repeat(48), "return 0;"));
        doc.push_str(&format!("// {}\n", "#".repeat(100)));
        doc.push_str(&format!("let zero = 0x{};\n", "0".repeat(64)));
        doc.push_str(&format!("{}\n", "*".repeat(200)));
        let mut d = det();
        assert_eq!(feed(&mut d, &doc, 4), None);
    }

    #[test]
    fn symbol_units_need_a_longer_run() {
        // 600 dashes exceeds 4 * min_span_chars.
        assert_eq!(feed(&mut det(), &"-".repeat(600), 8).map(|h| h.0), Some(1));
    }

    #[test]
    fn action_alert_and_block() {
        let mut tracker = ResponseTracker::default();
        let mut d = det();
        let loop_text = "again ".repeat(40);
        assert!(d.check(&loop_text, false, &mut tracker).is_ok());
        assert_eq!(tracker.findings.len(), 1);
        assert!(!tracker.blocked);
        // Fires once.
        assert!(d.check(&loop_text, false, &mut tracker).is_ok());
        assert_eq!(tracker.findings.len(), 1);

        let cfg = LoopBreakerConfig {
            action: GuardAction::Block,
            ..Default::default()
        };
        let mut tracker = ResponseTracker::default();
        let mut d = LoopDetector::new(&cfg).unwrap();
        assert!(d.check(&loop_text, false, &mut tracker).is_err());
        let mut d = LoopDetector::new(&cfg).unwrap();
        let mut tracker = ResponseTracker::default();
        assert!(d.check(&loop_text, true, &mut tracker).is_ok(), "shadow");
        assert!(tracker.blocked);
    }

    fn content_chunk(i: u64, text: &str) -> Map<String, Value> {
        serde_json::json!({"id":"c","object":"chat.completion.chunk","created":1,"model":"m",
            "choices":[{"index":i,"delta":{"content":text},"logprobs":null,"finish_reason":null}]})
        .as_object()
        .unwrap()
        .clone()
    }

    fn texts(chunks: &[Map<String, Value>]) -> Vec<String> {
        chunks
            .iter()
            .map(|c| {
                c["choices"][0]["delta"]["content"]
                    .as_str()
                    .unwrap_or("<other>")
                    .to_string()
            })
            .collect()
    }

    #[test]
    fn padding_quantizes_and_keeps_json_valid() {
        let mut w = EventWriter::new(true);
        let mut sizes = std::collections::BTreeSet::new();
        for text in ["a", "ab", "abcdef", "가나다"] {
            let mut out = Vec::new();
            w.write(&Value::Object(content_chunk(0, text)), &mut out);
            let s = std::str::from_utf8(&out).unwrap();
            let body = s
                .strip_prefix("data: ")
                .unwrap()
                .strip_suffix("\n\n")
                .unwrap();
            assert_eq!(body.len() % PAD_BUCKET, 0, "{body}");
            let v: Value = serde_json::from_str(body).unwrap();
            let pad = v["obfuscation"].as_str().unwrap();
            assert!(!pad.is_empty() && pad.bytes().all(|b| b.is_ascii_alphanumeric()));
            assert_eq!(v["choices"][0]["delta"]["content"], text);
            sizes.insert(body.len());
        }
        assert!(sizes.len() <= 3, "{sizes:?}");
        let mut out = Vec::new();
        w.write(&serde_json::json!({}), &mut out);
        let s = std::str::from_utf8(&out).unwrap();
        let v: Value = serde_json::from_str(&s[6..s.len() - 2]).unwrap();
        assert!(v["obfuscation"].is_string());
        let mut plain = Vec::new();
        EventWriter::new(false).write(&serde_json::json!({"a":1}), &mut plain);
        assert_eq!(plain, b"data: {\"a\":1}\n\n");
    }

    #[test]
    fn coalescer_merges_after_first_delta() {
        let cfg = StreamConfig {
            coalesce_ms: 50,
            coalesce_max_chars: 8,
            ..Default::default()
        };
        let mut c = Coalescer::new(&cfg, true).unwrap();
        let now = Instant::now();
        let mut out = Vec::new();
        c.push(content_chunk(0, "He"), now, &mut out);
        assert_eq!(texts(&out), ["He"], "first delta passes at once");
        out.clear();
        c.push(content_chunk(0, "ll"), now, &mut out);
        c.push(content_chunk(0, "o "), now, &mut out);
        assert!(out.is_empty());
        assert_eq!(c.deadline(), Some(now + Duration::from_millis(50)));
        // Size limit: 4 + 4 chars reaches 8.
        c.push(content_chunk(0, "worl"), now, &mut out);
        assert_eq!(texts(&out), ["llo worl"]);
        out.clear();
        c.push(content_chunk(0, "d"), now, &mut out);
        // A boundary (finish) flushes first, then passes through.
        let mut fin = content_chunk(0, "");
        fin["choices"][0]["finish_reason"] = "stop".into();
        c.push(fin, now, &mut out);
        assert_eq!(texts(&out), ["d", ""]);
        assert_eq!(out[1]["choices"][0]["finish_reason"], "stop");
        assert!(c.flush().is_none());
    }

    #[test]
    fn coalescer_respects_choice_and_field_boundaries() {
        let cfg = StreamConfig {
            coalesce_ms: 50,
            ..Default::default()
        };
        let mut c = Coalescer::new(&cfg, true).unwrap();
        let now = Instant::now();
        let mut out = Vec::new();
        c.push(content_chunk(0, "a"), now, &mut out);
        c.push(content_chunk(1, "b"), now, &mut out);
        c.push(content_chunk(0, "c"), now, &mut out);
        c.push(content_chunk(1, "d"), now, &mut out);
        let mut reasoning = content_chunk(1, "");
        reasoning["choices"][0]["delta"] = serde_json::json!({"reasoning_content": "r"});
        c.push(reasoning, now, &mut out);
        c.push(content_chunk(1, "e"), now, &mut out);
        let mut tool = content_chunk(1, "");
        tool["choices"][0]["delta"] = serde_json::json!({"tool_calls": []});
        c.push(tool, now, &mut out);
        let got: Vec<(u64, String)> = out
            .iter()
            .map(|ch| {
                let choice = &ch["choices"][0];
                let d = &choice["delta"];
                let t = d["content"]
                    .as_str()
                    .or(d["reasoning_content"].as_str())
                    .unwrap_or("<tool>");
                (choice["index"].as_u64().unwrap(), t.to_string())
            })
            .collect();
        assert_eq!(
            got,
            [
                (0, "a".into()),
                (1, "b".into()),
                (0, "c".into()),
                (1, "d".into()),
                (1, "r".into()),
                (1, "e".into()),
                (1, "<tool>".into()),
            ]
        );
    }
}
