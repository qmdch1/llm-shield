//! Pure Rust Whisper speech recogniser (inference only, CPU, f32).
//!
//! Written for Shield instead of using `candle`: every `candle` release
//! depends on `gemm`, which depends on the unmaintained `paste` crate
//! (RUSTSEC-2024-0436, fails `cargo audit --deny warnings`), and recent
//! releases pull in the `tokenizers` crate. Whisper needs only a handful
//! of dense kernels ([`ops`]), which run on `ndarray`/`matrixmultiply`
//! (already in Shield's dependency tree through `tract`).
//!
//! Decoding is greedy (temperature 0, no fallback), with timestamps, one
//! 30 s window at a time (the caller chooses the windows). Per window:
//!
//! 1. log-mel features ([`mel`]), encoder;
//! 2. `<|startoftranscript|>` -> no-speech probability and language
//!    scores;
//! 3. `<|lang|><|transcribe|>`, then one token at a time under Whisper's
//!    timestamp rules (segments open and close with non-decreasing
//!    timestamps) until `<|endoftext|>`, the context limit, or a repetition
//!    loop (hallucination guard: the repeated tail is cut). The segments'
//!    timestamps tell the caller how far the transcript got, so that speech
//!    after an early `<|endoftext|>` can be transcribed in another window.

pub(crate) mod mel;
mod model;
pub(crate) mod ops;
pub(crate) mod safetensors;
mod team;
mod tokenizer;

use crate::deadline::Deadline;
use crate::MediaError;

use mel::MelFrontEnd;
use model::{Dims, Model, Seq};
use team::Team;
use tokenizer::Tokenizer;

/// A loaded Whisper model with its tokenizer and front end.
#[derive(Debug)]
pub(crate) struct Whisper {
    model: Model,
    tok: Tokenizer,
    mel: MelFrontEnd,
    /// Logit mask for every decoding step (`true` = never emitted).
    suppress: Vec<bool>,
    /// Additionally suppressed at the first sampled token.
    begin_suppress: Vec<u32>,
}

/// Why decoding of a window stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stop {
    /// `<|endoftext|>`.
    End,
    /// The token budget of the window ran out.
    Length,
    /// A repetition loop was detected and cut.
    Repetition,
}

/// A transcribed segment (times relative to the window start).
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Segment {
    pub start_s: f32,
    pub end_s: f32,
    pub text: String,
    /// Mean log-probability of the segment's tokens.
    pub avg_logprob: f32,
}

/// Transcript of one window in one language.
#[derive(Debug, Clone)]
pub(crate) struct WindowText {
    pub segments: Vec<Segment>,
    pub language: String,
    /// Probability of `<|nospeech|>` at the start of the window.
    pub no_speech_prob: f32,
    pub stop: Stop,
}

impl WindowText {
    /// End of the last segment (seconds into the window), 0 without any.
    pub fn covered_until(&self) -> f32 {
        self.segments.iter().map(|s| s.end_s).fold(0.0, f32::max)
    }
}

/// Seconds per timestamp token.
const TIME_PRECISION: f32 = 0.02;
/// Latest first timestamp (1 s), as in Whisper's `max_initial_timestamp`.
const MAX_INITIAL_TIMESTAMP: u32 = 50;

impl Whisper {
    /// Builds the model from the verified config and tokenizer contents and
    /// the verified weights (read with [`safetensors::Tensors::read`]).
    pub fn load(
        config: &[u8],
        tokenizer: &[u8],
        tensors: safetensors::Tensors,
    ) -> Result<Self, String> {
        let dims = Dims::from_config(config)?;
        let tok = Tokenizer::from_json(tokenizer, dims.vocab)?;
        let mut suppress = vec![false; dims.vocab];
        for &t in &dims.suppress_tokens {
            if let Some(s) = suppress.get_mut(t as usize) {
                *s = true;
            }
        }
        // Every special token but <|endoftext|> and the timestamps is
        // suppressed (SOT, languages, tasks, no-speech, no-timestamps).
        let s = tok.specials;
        for (id, flag) in suppress.iter_mut().enumerate() {
            let id = id as u32;
            if tok.is_special(id) && id != s.eot && id < s.timestamp_begin {
                *flag = true;
            }
        }
        let begin_suppress = dims.begin_suppress_tokens.clone();
        let mel = MelFrontEnd::new(dims.n_mels);
        let model = Model::load(dims, &tensors)?;
        Ok(Self {
            model,
            tok,
            mel,
            suppress,
            begin_suppress,
        })
    }

    /// Language token for an ISO 639-1 code (as Whisper names it).
    pub fn language_token(&self, code: &str) -> Option<u32> {
        self.tok.language_token(code)
    }

    pub fn language_code(&self, id: u32) -> &str {
        self.tok.language_code(id).unwrap_or("?")
    }

    /// Front end + encoder for up to 30 s of 16 kHz mono audio, and the
    /// decoder's first step (`<|startoftranscript|>`): no-speech probability
    /// and language scores.
    pub fn prepare(
        &self,
        samples: &[f32],
        threads: usize,
        deadline: Deadline,
    ) -> Result<Prepared, MediaError> {
        let threads = threads.max(1);
        deadline.check("audio:mel")?;
        let mel = self.mel.compute(samples, threads);
        deadline.check("audio:encoder")?;
        let audio = self.model.encode(&mel, threads, deadline)?;
        drop(mel);
        deadline.check("audio:decoder")?;
        let cross = self.model.cross(&audio, threads);
        drop(audio);
        let s = self.tok.specials;
        let mut state = self.model.new_state();
        let logits0 = self
            .model
            .decode(&[s.sot], &cross, &mut state, &[0], threads)
            .pop()
            .unwrap_or_default();
        let no_speech_prob = softmax_at(&logits0, s.no_speech as usize);
        Ok(Prepared {
            cross,
            logits0,
            no_speech_prob,
        })
    }

    /// The most likely language token among `candidates` (all of Whisper's
    /// languages when empty).
    pub fn detect_language(&self, p: &Prepared, candidates: &[u32]) -> u32 {
        let all: Vec<u32>;
        let candidates = if candidates.is_empty() {
            all = self.tok.languages.iter().map(|(_, id)| *id).collect();
            &all
        } else {
            candidates
        };
        candidates
            .iter()
            .copied()
            .filter(|&id| (id as usize) < p.logits0.len())
            .max_by(|&a, &b| p.logits0[a as usize].total_cmp(&p.logits0[b as usize]))
            .unwrap_or(self.tok.specials.sot + 1)
    }

    /// Greedy transcription (with timestamps) of a prepared window of
    /// `window_s` seconds in each language of `langs` (results in that
    /// order). The decodings run in lockstep: each step feeds the next
    /// token of every unfinished decoding through the decoder together
    /// ([`Model::decode_batch`]) on a team of `threads` threads, so the
    /// weights and the window's cross-attention keys / values are read
    /// once per step for all languages. Every decoding is the same as on
    /// its own.
    pub fn decode_langs(
        &self,
        p: &Prepared,
        langs: &[u32],
        window_s: f32,
        threads: usize,
        deadline: Deadline,
    ) -> Result<Vec<WindowText>, MediaError> {
        let team = Team::new(threads);
        std::thread::scope(|sc| {
            for i in 1..=team.helpers() {
                let team = &team;
                sc.spawn(move || team.helper(i));
            }
            let _stop = team.stop_on_drop();
            self.decode_on(&team, p, langs, window_s, deadline)
        })
    }

    fn decode_on<'m>(
        &'m self,
        team: &Team<'m>,
        p: &'m Prepared,
        langs: &[u32],
        window_s: f32,
        deadline: Deadline,
    ) -> Result<Vec<WindowText>, MediaError> {
        let s = self.tok.specials;
        let mut gs: Vec<Greedy> = langs
            .iter()
            .map(|&lang| Greedy {
                lang,
                state: self.model.new_state(),
                out: Vec::new(),
                text_tokens: Vec::new(),
                stop: Stop::Length,
                max_new: 0,
                logits: Vec::new(),
                done: false,
            })
            .collect();
        let prompts: Vec<[u32; 3]> = langs.iter().map(|&l| [s.sot, l, s.transcribe]).collect();
        let mut seqs: Vec<Seq<'_>> = gs
            .iter_mut()
            .zip(&prompts)
            .map(|(g, pr)| Seq {
                tokens: pr,
                state: &mut g.state,
            })
            .collect();
        let logits = self.model.decode_batch(team, &mut seqs, &p.cross);
        drop(seqs);
        for (g, l) in gs.iter_mut().zip(logits) {
            g.logits = l;
            // Context limit, and at most 16 tokens per second of audio
            // (fast speech with timestamps needs ~10): beyond that the
            // decoder is looping or hallucinating.
            g.max_new = self
                .model
                .dims
                .n_text_ctx
                .saturating_sub(g.state.len + 1)
                .min(32 + (16.0 * window_s) as usize);
        }
        loop {
            let mut feed: Vec<(usize, [u32; 1])> = Vec::new();
            for (i, g) in gs.iter_mut().enumerate() {
                if g.done {
                    continue;
                }
                if g.out.len() < g.max_new {
                    deadline.check("audio:decoder")?;
                }
                if let Some(t) = self.greedy_step(g) {
                    feed.push((i, [t]));
                }
            }
            if feed.is_empty() {
                break;
            }
            let mut seqs: Vec<Seq<'_>> = Vec::with_capacity(feed.len());
            let mut it = feed.iter();
            let mut next = it.next();
            for (i, g) in gs.iter_mut().enumerate() {
                if let Some((fi, tok)) = next {
                    if *fi == i {
                        seqs.push(Seq {
                            tokens: tok,
                            state: &mut g.state,
                        });
                        next = it.next();
                    }
                }
            }
            let logits = self.model.decode_batch(team, &mut seqs, &p.cross);
            drop(seqs);
            for ((i, _), l) in feed.iter().zip(logits) {
                gs[*i].logits = l;
            }
        }
        Ok(gs
            .into_iter()
            .map(|g| WindowText {
                segments: self.segments(&g.out, window_s, g.stop == Stop::End),
                language: self.language_code(g.lang).to_string(),
                no_speech_prob: p.no_speech_prob,
                stop: g.stop,
            })
            .collect())
    }

    /// One greedy step of `g` on its current logits: the token to feed
    /// next, or `None` when the decoding has ended (`g.done`).
    fn greedy_step(&self, g: &mut Greedy) -> Option<u32> {
        let s = self.tok.specials;
        if g.out.len() >= g.max_new {
            g.done = true;
            return None;
        }
        self.filter(&mut g.logits, &g.out);
        let (next, lp) = argmax_logprob(&g.logits);
        if next == s.eot || !lp.is_finite() {
            g.stop = Stop::End;
            g.done = true;
            return None;
        }
        g.out.push((next, lp));
        if next < s.eot {
            g.text_tokens.push(next);
            if let Some(cut) = repetition_cut(&g.text_tokens) {
                // Drop the repeated tail (keep one copy).
                let mut drop_text = g.text_tokens.len() - cut;
                while drop_text > 0 {
                    match g.out.pop() {
                        Some((t, _)) if t < s.eot => drop_text -= 1,
                        Some(_) => {}
                        None => break,
                    }
                }
                g.stop = Stop::Repetition;
                g.done = true;
                return None;
            }
        }
        if g.out.len() >= g.max_new {
            g.done = true;
            return None;
        }
        Some(next)
    }

    /// Logit filters of one greedy step: suppressed tokens, blank start,
    /// and Whisper's timestamp rules (`ApplyTimestampRules`).
    fn filter(&self, logits: &mut [f32], out: &[(u32, f32)]) {
        let s = self.tok.specials;
        let tb = s.timestamp_begin as usize;
        for (v, &sup) in logits.iter_mut().zip(&self.suppress) {
            if sup {
                *v = f32::NEG_INFINITY;
            }
        }
        let is_ts = |t: u32| t >= s.timestamp_begin;
        if out.is_empty() {
            for &t in &self.begin_suppress {
                if let Some(v) = logits.get_mut(t as usize) {
                    *v = f32::NEG_INFINITY;
                }
            }
            // Start with a timestamp no later than 1 s.
            for v in logits.iter_mut().take(tb) {
                *v = f32::NEG_INFINITY;
            }
            for v in logits
                .iter_mut()
                .skip(tb + MAX_INITIAL_TIMESTAMP as usize + 1)
            {
                *v = f32::NEG_INFINITY;
            }
            return;
        }
        let n = out.len();
        let last_ts = is_ts(out[n - 1].0);
        let penultimate_ts = n < 2 || is_ts(out[n - 2].0);
        if last_ts {
            if penultimate_ts {
                // A segment was just opened: text must follow.
                for v in logits.iter_mut().skip(tb) {
                    *v = f32::NEG_INFINITY;
                }
            } else {
                // A segment was just closed: a timestamp or the end.
                for v in logits.iter_mut().take(s.eot as usize) {
                    *v = f32::NEG_INFINITY;
                }
            }
        }
        if let Some(&(last, _)) = out.iter().rev().find(|(t, _)| is_ts(*t)) {
            // Non-decreasing timestamps; segments of non-zero length.
            let min = if last_ts && !penultimate_ts {
                last
            } else {
                last + 1
            };
            for v in logits.iter_mut().take(min as usize).skip(tb) {
                *v = f32::NEG_INFINITY;
            }
        }
        // If the timestamps together are more likely than any text token,
        // emit a timestamp.
        let max = logits.iter().copied().fold(f32::NEG_INFINITY, f32::max);
        if max.is_finite() {
            let ts_sum: f64 = logits[tb..]
                .iter()
                .map(|&v| f64::from((v - max).exp()))
                .sum();
            let text_max = logits[..tb]
                .iter()
                .copied()
                .fold(f32::NEG_INFINITY, f32::max);
            if ts_sum > 0.0 && ts_sum.ln() > f64::from(text_max - max) {
                for v in logits.iter_mut().take(tb) {
                    *v = f32::NEG_INFINITY;
                }
            }
        }
    }

    /// Splits sampled tokens into timestamped segments. `finished`: the
    /// model ended the window itself (`<|endoftext|>`).
    fn segments(&self, out: &[(u32, f32)], window_s: f32, finished: bool) -> Vec<Segment> {
        let s = self.tok.specials;
        let time = |t: u32| (t - s.timestamp_begin) as f32 * TIME_PRECISION;
        let mut segs = Vec::new();
        let mut start: Option<f32> = None;
        let mut text: Vec<u32> = Vec::new();
        let mut lp = 0f64;
        let flush = |segs: &mut Vec<Segment>, a: f32, b: f32, text: &mut Vec<u32>, lp: &mut f64| {
            let t = self.tok.decode(text).trim().to_string();
            if !t.is_empty() {
                segs.push(Segment {
                    start_s: a,
                    end_s: b.max(a),
                    text: t,
                    avg_logprob: (*lp / text.len().max(1) as f64) as f32,
                });
            }
            text.clear();
            *lp = 0.0;
        };
        for &(t, l) in out {
            if t >= s.timestamp_begin {
                let ts = time(t);
                if text.is_empty() {
                    start = Some(ts);
                } else {
                    flush(&mut segs, start.unwrap_or(ts), ts, &mut text, &mut lp);
                    start = None;
                }
            } else if t < s.eot {
                text.push(t);
                lp += f64::from(l);
            }
        }
        if !text.is_empty() {
            // Unterminated last segment: when the model ended the window it
            // runs to the end; when decoding was cut (token limit,
            // repetition) its extent is unknown, so it covers only its
            // start (the caller then transcribes from there again).
            let a = start.unwrap_or(0.0);
            let b = if finished { window_s } else { a };
            flush(&mut segs, a, b, &mut text, &mut lp);
        }
        segs
    }
}

/// State of one greedy decoding ([`Whisper::decode_langs`]).
struct Greedy {
    lang: u32,
    state: model::DecoderState,
    /// Sampled tokens and their log-probabilities.
    out: Vec<(u32, f32)>,
    text_tokens: Vec<u32>,
    stop: Stop,
    max_new: usize,
    /// Logits for the next token.
    logits: Vec<f32>,
    done: bool,
}

/// Encoder output of one window, ready for decoding.
#[derive(Debug)]
pub(crate) struct Prepared {
    cross: model::Cross,
    /// Logits after `<|startoftranscript|>`.
    logits0: Vec<f32>,
    /// Probability of `<|nospeech|>` at the start of the window.
    pub no_speech_prob: f32,
}

/// softmax(logits)[i].
fn softmax_at(logits: &[f32], i: usize) -> f32 {
    let Some(&x) = logits.get(i) else {
        return 0.0;
    };
    let max = logits.iter().copied().fold(f32::NEG_INFINITY, f32::max);
    let sum: f64 = logits.iter().map(|&v| f64::from((v - max).exp())).sum();
    (f64::from((x - max).exp()) / sum) as f32
}

/// Index of the largest logit and its log-probability.
fn argmax_logprob(logits: &[f32]) -> (u32, f32) {
    let mut best = 0usize;
    let mut max = f32::NEG_INFINITY;
    for (i, &v) in logits.iter().enumerate() {
        if v > max {
            max = v;
            best = i;
        }
    }
    if !max.is_finite() {
        return (0, f32::NEG_INFINITY);
    }
    let sum: f64 = logits
        .iter()
        .filter(|v| v.is_finite())
        .map(|&v| f64::from((v - max).exp()))
        .sum();
    (best as u32, -(sum.ln() as f32))
}

/// Hallucination-loop guard: when the tail of `tokens` is one block of
/// `p` tokens repeated, returns the length that keeps a single copy.
///
/// Thresholds: a single token repeated 12 times, a block of 2..=7 tokens
/// repeated 4 times, or a block of 8..=48 tokens repeated 3 times. Genuine
/// speech rarely repeats like that; Whisper's failure mode (the same
/// phrase until the context is full) always does.
pub(crate) fn repetition_cut(tokens: &[u32]) -> Option<usize> {
    let n = tokens.len();
    for p in 1..=48usize.min(n / 3) {
        let need = match p {
            1 => 12,
            2..=7 => 4,
            _ => 3,
        };
        if n < need * p {
            continue;
        }
        let tail = &tokens[n - p..];
        // A block that is itself a repetition of a shorter one is judged
        // by that shorter period's threshold.
        if (1..p).any(|d| p.is_multiple_of(d) && tail.chunks(d).all(|c| c == &tail[..d])) {
            continue;
        }
        let reps = (1..=n / p)
            .take_while(|r| &tokens[n - r * p..n - (r - 1) * p] == tail)
            .count();
        if reps >= need {
            return Some(n - (reps - 1) * p);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repetition_guard() {
        assert_eq!(repetition_cut(&[1, 2, 3, 4, 5]), None);
        let mut t = vec![9, 8];
        for _ in 0..4 {
            t.extend_from_slice(&[1, 2, 3]);
        }
        assert_eq!(repetition_cut(&t), Some(5));
        let mut t = vec![7];
        t.extend(std::iter::repeat_n(5, 11));
        assert_eq!(repetition_cut(&t), None);
        t.push(5);
        assert_eq!(repetition_cut(&t), Some(2));
        let block: Vec<u32> = (100..110).collect();
        let mut t = vec![1];
        for _ in 0..3 {
            t.extend_from_slice(&block);
        }
        assert_eq!(repetition_cut(&t), Some(11));
        // Two copies of a phrase are normal speech.
        let mut t = block.clone();
        t.extend_from_slice(&block);
        assert_eq!(repetition_cut(&t), None);
    }

    #[test]
    fn argmax_and_softmax() {
        let l = [0.0f32, 2.0, f32::NEG_INFINITY, 1.0];
        let (i, lp) = argmax_logprob(&l);
        assert_eq!(i, 1);
        let p = 1.0 / (1.0 + (-2.0f32).exp() + (-1.0f32).exp());
        assert!((lp - p.ln()).abs() < 1e-6);
        assert!((softmax_at(&l, 1) - p).abs() < 1e-6);
    }
}
