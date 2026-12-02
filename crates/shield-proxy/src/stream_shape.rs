//! Stream shaping (D113): SSE padding and delta coalescing helpers, and the
//! output repetition loop breaker (D63).

use shield_config::{GuardAction, LoopBreakerConfig};
use shield_core::{Category, Finding};

use crate::response::{Blocked, ResponseTracker};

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
/// produces a run of `(k - 1) * p`. Each new character costs `O(64)`
/// regardless of the window size; only the last 64 characters are kept.
pub(crate) struct LoopDetector {
    ring: [char; MAX_PERIOD],
    seen: usize,
    run: [usize; MAX_PERIOD + 1],
    /// Run length that fires for units with a letter/digit (0 = never).
    need: [usize; MAX_PERIOD + 1],
    /// Run length that fires for units without one (0 = never).
    need_symbols: [usize; MAX_PERIOD + 1],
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
                0
            } else {
                (repeats - 1) * p
            }
        };
        let mut need = [0; MAX_PERIOD + 1];
        let mut need_symbols = [0; MAX_PERIOD + 1];
        for p in 1..=MAX_PERIOD {
            need[p] = threshold(p, cfg.min_span_chars);
            need_symbols[p] = threshold(p, cfg.min_span_chars.saturating_mul(SYMBOL_SPAN_FACTOR));
        }
        Some(Self {
            ring: ['\0'; MAX_PERIOD],
            seen: 0,
            run: [0; MAX_PERIOD + 1],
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
            let n = self.seen;
            let max_p = MAX_PERIOD.min(n);
            for p in 1..=max_p {
                if self.ring[(n - p) % MAX_PERIOD] == c {
                    self.run[p] += 1;
                } else {
                    self.run[p] = 0;
                }
            }
            self.ring[n % MAX_PERIOD] = c;
            self.seen += 1;
            for p in 1..=max_p {
                let run = self.run[p];
                let need = self.need[p];
                if need == 0 || run < need {
                    continue;
                }
                let need_sym = self.need_symbols[p];
                if (need_sym != 0 && run >= need_sym) || self.unit_has_alnum(p) {
                    self.fired = true;
                    return Some((p, run / p + 1));
                }
            }
        }
        None
    }

    /// Whether the last `p` characters (the repeated unit) contain a letter
    /// or digit.
    fn unit_has_alnum(&self, p: usize) -> bool {
        (1..=p).any(|k| self.ring[(self.seen - k) % MAX_PERIOD].is_alphanumeric())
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
}
