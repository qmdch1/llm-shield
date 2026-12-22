//! Encoder for the classifier's `tokenizer.json` (the Hugging Face
//! `tokenizers` file format), so the model's text gets exactly the token
//! ids it was trained on without the `tokenizers` crate.
//!
//! Only what the pinned models use is implemented, and loading refuses
//! every other component, so a file this code would encode differently
//! never runs: the normalizers `Sequence`, `Replace` (string or regex),
//! `NFC` and `NFKC`; the `Metaspace` pre-tokenizer; the `BPE` model with
//! byte fallback and fused unknown tokens; added tokens matched in the raw
//! text. Each step follows the reference implementation (tokenizers 0.23):
//! the unit tests compare with ids it produced.
//!
//! Special tokens (`<bos>`, `<eos>`, `<pad>`, ...) written in the input are
//! encoded as the plain text they are (the reference's
//! `encode_special_tokens`): only the window builder places the real
//! ones. The other added tokens (`<unused0>`, runs of tabs) are matched in
//! the text like the reference does.

use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap};

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use regex::{NoExpand, Regex};
use serde::Deserialize;
use serde_json::Value;
use unicode_normalization::{is_nfc_quick, is_nfkc_quick, IsNormalized, UnicodeNormalization};

/// A loaded tokenizer (immutable, shared by every request).
pub struct Tokenizer {
    normalizers: Vec<Norm>,
    metaspace: Option<Metaspace>,
    vocab: HashMap<String, u32>,
    /// `(left, right)` -> `(rank, merged)`.
    merges: HashMap<(u32, u32), (u32, u32)>,
    /// Id of `<0xXX>` per byte (byte fallback).
    bytes: Vec<Option<u32>>,
    byte_fallback: bool,
    fuse_unk: bool,
    ignore_merges: bool,
    unk: Option<u32>,
    added: Option<AddedTokens>,
}

/// Added tokens matched in the raw text: the automaton over every added
/// token, and per pattern the id to emit (`None`: a special token, kept as
/// text).
type AddedTokens = (AhoCorasick, Vec<Option<u32>>);

enum Norm {
    /// Single characters replaced in one pass (a run of `Replace`
    /// normalizers with one-character patterns, merged at load).
    Chars(HashMap<char, String>),
    Literal(String, String),
    Regex(Regex, String),
    Nfc,
    Nfkc,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Prepend {
    Always,
    First,
    Never,
}

struct Metaspace {
    replacement: char,
    prepend: Prepend,
    split: bool,
}

#[derive(Deserialize)]
struct FileJson {
    #[serde(default)]
    added_tokens: Vec<AddedToken>,
    #[serde(default)]
    normalizer: Option<Value>,
    #[serde(default)]
    pre_tokenizer: Option<Value>,
    model: ModelJson,
}

#[derive(Deserialize)]
struct AddedToken {
    id: u32,
    content: String,
    #[serde(default)]
    single_word: bool,
    #[serde(default)]
    lstrip: bool,
    #[serde(default)]
    rstrip: bool,
    #[serde(default)]
    normalized: bool,
    #[serde(default)]
    special: bool,
}

#[derive(Deserialize)]
struct ModelJson {
    #[serde(rename = "type", default)]
    kind: Option<String>,
    #[serde(default)]
    dropout: Option<f32>,
    #[serde(default)]
    unk_token: Option<String>,
    #[serde(default)]
    continuing_subword_prefix: Option<String>,
    #[serde(default)]
    end_of_word_suffix: Option<String>,
    #[serde(default)]
    fuse_unk: bool,
    #[serde(default)]
    byte_fallback: bool,
    #[serde(default)]
    ignore_merges: bool,
    vocab: HashMap<String, u32>,
    merges: Vec<MergeJson>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum MergeJson {
    Pair(String, String),
    Line(String),
}

impl Tokenizer {
    /// Parses `tokenizer.json`. `Err`: malformed, or a component this
    /// encoder does not implement.
    pub fn from_json(json: &[u8]) -> Result<Self, String> {
        let f: FileJson =
            serde_json::from_slice(json).map_err(|e| format!("tokenizer.json: {e}"))?;
        let mut normalizers = Vec::new();
        if let Some(n) = f.normalizer.as_ref().filter(|v| !v.is_null()) {
            parse_normalizer(n, &mut normalizers)?;
        }
        let normalizers = merge_char_replacements(normalizers);
        let metaspace = match f.pre_tokenizer.as_ref().filter(|v| !v.is_null()) {
            None => None,
            Some(p) => Some(parse_metaspace(p)?),
        };
        let m = f.model;
        if m.kind.as_deref().is_some_and(|k| k != "BPE") {
            return Err(format!("unsupported tokenizer model {:?}", m.kind));
        }
        if m.dropout.is_some_and(|d| d > 0.0) {
            return Err("BPE dropout is not supported".into());
        }
        if m.continuing_subword_prefix
            .as_deref()
            .is_some_and(|s| !s.is_empty())
            || m.end_of_word_suffix
                .as_deref()
                .is_some_and(|s| !s.is_empty())
        {
            return Err("BPE subword prefixes / suffixes are not supported".into());
        }
        let vocab = m.vocab;
        let mut merges = HashMap::with_capacity(m.merges.len());
        for (rank, mj) in m.merges.into_iter().enumerate() {
            let (a, b) = match mj {
                MergeJson::Pair(a, b) => (a, b),
                MergeJson::Line(l) => {
                    let mut it = l.split(' ');
                    match (it.next(), it.next(), it.next()) {
                        (Some(a), Some(b), None) => (a.to_string(), b.to_string()),
                        _ => return Err(format!("merge {rank}: not two tokens")),
                    }
                }
            };
            let id = |t: &str| {
                vocab
                    .get(t)
                    .copied()
                    .ok_or_else(|| format!("merge {rank}: {t:?} is not in the vocabulary"))
            };
            let merged = id(&format!("{a}{b}"))?;
            let rank = u32::try_from(rank).map_err(|_| "too many merges".to_string())?;
            // A repeated pair keeps its last rank, like the reference.
            merges.insert((id(&a)?, id(&b)?), (rank, merged));
        }
        let bytes = (0..=255u8)
            .map(|b| vocab.get(&format!("<0x{b:02X}>")).copied())
            .collect();
        let unk = match &m.unk_token {
            Some(t) => Some(
                vocab
                    .get(t)
                    .copied()
                    .ok_or_else(|| format!("unknown token {t:?} is not in the vocabulary"))?,
            ),
            None => None,
        };
        let added = added_tokens(&f.added_tokens)?;
        Ok(Self {
            normalizers,
            metaspace,
            vocab,
            merges,
            bytes,
            byte_fallback: m.byte_fallback,
            fuse_unk: m.fuse_unk,
            ignore_merges: m.ignore_merges,
            unk,
            added,
        })
    }

    /// Id of a token of the vocabulary (`<bos>`, `<pad>`, ...).
    pub fn token_id(&self, token: &str) -> Option<u32> {
        self.vocab.get(token).copied()
    }

    /// Token ids of `text`, without special tokens around it.
    pub fn encode(&self, text: &str) -> Vec<u32> {
        let mut ids = Vec::with_capacity(text.len() / 3 + 4);
        let mut start = 0;
        if let Some((ac, out)) = &self.added {
            for m in ac.find_iter(text) {
                // A special token is kept as text (it stays in the piece).
                let Some(id) = out[m.pattern().as_usize()] else {
                    continue;
                };
                if start < m.start() {
                    self.encode_piece(&text[start..m.start()], start == 0, &mut ids);
                }
                ids.push(id);
                start = m.end();
            }
        }
        if start < text.len() {
            self.encode_piece(&text[start..], start == 0, &mut ids);
        }
        ids
    }

    /// Normalizes, pre-tokenizes and encodes text between added tokens.
    /// `first`: the piece starts the input (Metaspace `first`).
    fn encode_piece(&self, piece: &str, first: bool, ids: &mut Vec<u32>) {
        let mut text = Cow::Borrowed(piece);
        for n in &self.normalizers {
            text = n.apply(text);
        }
        if text.is_empty() {
            return;
        }
        let Some(ms) = &self.metaspace else {
            self.bpe(&text, ids);
            return;
        };
        let mut s = String::with_capacity(text.len() + ms.replacement.len_utf8());
        let prepend = match ms.prepend {
            Prepend::Always => true,
            Prepend::First => first,
            Prepend::Never => false,
        };
        // Spaces become the replacement first, then it is prepended unless
        // the text already starts with one.
        if prepend && !text.starts_with([ms.replacement, ' ']) {
            s.push(ms.replacement);
        }
        for c in text.chars() {
            s.push(if c == ' ' { ms.replacement } else { c });
        }
        if !ms.split {
            self.bpe(&s, ids);
            return;
        }
        // Every replacement character starts a word (a run of them gives
        // one word per character, the last one leading the next word).
        let mut word_start = 0;
        for (i, c) in s.char_indices() {
            if c == ms.replacement && i > word_start {
                self.bpe(&s[word_start..i], ids);
                word_start = i;
            }
        }
        self.bpe(&s[word_start..], ids);
    }

    /// BPE of one pre-tokenized word.
    fn bpe(&self, word: &str, ids: &mut Vec<u32>) {
        if word.is_empty() {
            return;
        }
        if self.ignore_merges {
            if let Some(&id) = self.vocab.get(word) {
                ids.push(id);
                return;
            }
        }
        let mut w = Word::with_capacity(word.len());
        // Pending unknown token (fused over consecutive unknown chars).
        let mut unk: Option<u32> = None;
        for (i, c) in word.char_indices() {
            let s = &word[i..i + c.len_utf8()];
            if let Some(&id) = self.vocab.get(s) {
                if let Some(u) = unk.take() {
                    w.add(u);
                }
                w.add(id);
                continue;
            }
            if self.byte_fallback {
                let fallback: Option<Vec<u32>> =
                    s.bytes().map(|b| self.bytes[usize::from(b)]).collect();
                if let Some(fallback) = fallback {
                    // Like the reference, a pending unknown token is not
                    // flushed before byte tokens.
                    for id in fallback {
                        w.add(id);
                    }
                    continue;
                }
            }
            if let Some(u) = self.unk {
                match unk {
                    Some(_) if self.fuse_unk => {}
                    Some(prev) => {
                        w.add(prev);
                        unk = Some(u);
                    }
                    None => unk = Some(u),
                }
            }
        }
        if let Some(u) = unk {
            w.add(u);
        }
        w.merge_all(&self.merges);
        ids.extend(w.symbols.iter().filter(|s| s.live).map(|s| s.id));
    }
}

impl Norm {
    fn apply<'a>(&self, text: Cow<'a, str>) -> Cow<'a, str> {
        match self {
            Norm::Chars(map) => {
                if !text.chars().any(|c| map.contains_key(&c)) {
                    return text;
                }
                let mut out = String::with_capacity(text.len());
                for c in text.chars() {
                    match map.get(&c) {
                        Some(r) => out.push_str(r),
                        None => out.push(c),
                    }
                }
                Cow::Owned(out)
            }
            Norm::Literal(from, to) => {
                if text.contains(from.as_str()) {
                    Cow::Owned(text.replace(from.as_str(), to))
                } else {
                    text
                }
            }
            Norm::Regex(re, to) => match re.replace_all(&text, NoExpand(to)) {
                Cow::Borrowed(_) => text,
                Cow::Owned(s) => Cow::Owned(s),
            },
            Norm::Nfc => {
                if is_nfc_quick(text.chars()) == IsNormalized::Yes {
                    text
                } else {
                    Cow::Owned(text.nfc().collect())
                }
            }
            Norm::Nfkc => {
                if is_nfkc_quick(text.chars()) == IsNormalized::Yes {
                    text
                } else {
                    Cow::Owned(text.nfkc().collect())
                }
            }
        }
    }
}

fn parse_normalizer(v: &Value, out: &mut Vec<Norm>) -> Result<(), String> {
    let kind = v.get("type").and_then(Value::as_str).unwrap_or_default();
    match kind {
        "Sequence" => {
            let list = v
                .get("normalizers")
                .and_then(Value::as_array)
                .ok_or("normalizer Sequence without a list")?;
            for n in list {
                parse_normalizer(n, out)?;
            }
        }
        "Replace" => {
            let to = v
                .get("content")
                .and_then(Value::as_str)
                .ok_or("Replace normalizer without content")?
                .to_string();
            let pattern = v
                .get("pattern")
                .ok_or("Replace normalizer without pattern")?;
            if let Some(from) = pattern.get("String").and_then(Value::as_str) {
                if from.is_empty() {
                    return Err("Replace normalizer with an empty pattern".into());
                }
                out.push(Norm::Literal(from.to_string(), to));
            } else if let Some(re) = pattern.get("Regex").and_then(Value::as_str) {
                let re = Regex::new(re).map_err(|e| format!("Replace normalizer regex: {e}"))?;
                out.push(Norm::Regex(re, to));
            } else {
                return Err("Replace normalizer pattern is neither String nor Regex".into());
            }
        }
        "NFC" => out.push(Norm::Nfc),
        "NFKC" => out.push(Norm::Nfkc),
        other => return Err(format!("unsupported normalizer {other:?}")),
    }
    Ok(())
}

/// Merges each run of one-character literal replacements into one pass.
/// Applied one after the other, a replacement also rewrites what an
/// earlier one inserted; in one pass it would not, so a run is only
/// merged while no inserted text holds a later pattern.
fn merge_char_replacements(list: Vec<Norm>) -> Vec<Norm> {
    let mut out: Vec<Norm> = Vec::with_capacity(list.len());
    let mut run: Vec<(char, String)> = Vec::new();
    let flush = |run: &mut Vec<(char, String)>, out: &mut Vec<Norm>| {
        if run.is_empty() {
            return;
        }
        let mut map = HashMap::with_capacity(run.len());
        for (c, r) in run.drain(..) {
            // A repeated pattern was already replaced by the first one.
            map.entry(c).or_insert(r);
        }
        out.push(Norm::Chars(map));
    };
    for n in list {
        let single = match &n {
            Norm::Literal(from, to) => {
                let mut cs = from.chars();
                match (cs.next(), cs.next()) {
                    (Some(c), None) => Some((c, to.clone())),
                    _ => None,
                }
            }
            _ => None,
        };
        match single {
            Some((c, to)) if !run.iter().any(|(_, r)| r.contains(c)) => run.push((c, to)),
            Some((c, to)) => {
                flush(&mut run, &mut out);
                run.push((c, to));
            }
            None => {
                flush(&mut run, &mut out);
                out.push(n);
            }
        }
    }
    flush(&mut run, &mut out);
    out
}

fn parse_metaspace(v: &Value) -> Result<Metaspace, String> {
    let kind = v.get("type").and_then(Value::as_str).unwrap_or_default();
    if kind != "Metaspace" {
        return Err(format!("unsupported pre-tokenizer {kind:?}"));
    }
    let rep = v
        .get("replacement")
        .and_then(Value::as_str)
        .ok_or("Metaspace without replacement")?;
    let mut cs = rep.chars();
    let replacement = match (cs.next(), cs.next()) {
        (Some(c), None) => c,
        _ => return Err("Metaspace replacement must be one character".into()),
    };
    let prepend = match v.get("prepend_scheme").and_then(Value::as_str) {
        Some("always") => Prepend::Always,
        Some("first") => Prepend::First,
        Some("never") => Prepend::Never,
        Some(o) => return Err(format!("unsupported Metaspace prepend_scheme {o:?}")),
        // Older files: `add_prefix_space`.
        None => match v.get("add_prefix_space").and_then(Value::as_bool) {
            Some(false) => Prepend::Never,
            _ => Prepend::Always,
        },
    };
    let split = v.get("split").and_then(Value::as_bool).unwrap_or(true);
    Ok(Metaspace {
        replacement,
        prepend,
        split,
    })
}

fn added_tokens(list: &[AddedToken]) -> Result<Option<AddedTokens>, String> {
    let mut patterns = Vec::new();
    let mut out = Vec::new();
    for t in list {
        if t.content.is_empty() {
            continue;
        }
        if t.special {
            // Kept as text either way; one matched after normalization
            // (`normalized`) is not in the raw-text automaton.
            if t.normalized {
                continue;
            }
        } else if t.single_word || t.lstrip || t.rstrip || t.normalized {
            return Err(format!(
                "added token {:?}: single_word / lstrip / rstrip / normalized are not supported",
                t.content
            ));
        }
        patterns.push(t.content.as_str());
        out.push((!t.special).then_some(t.id));
    }
    if patterns.is_empty() {
        return Ok(None);
    }
    let ac = AhoCorasickBuilder::new()
        .match_kind(MatchKind::LeftmostLongest)
        .build(&patterns)
        .map_err(|e| format!("added tokens: {e}"))?;
    Ok(Some((ac, out)))
}

/// A word during BPE: symbols in a list, merged by rank (the reference's
/// `Word::merge_all` without dropout).
struct Word {
    symbols: Vec<Symbol>,
}

#[derive(Clone, Copy)]
struct Symbol {
    id: u32,
    prev: Option<usize>,
    next: Option<usize>,
    live: bool,
}

#[derive(PartialEq, Eq)]
struct Merge {
    pos: usize,
    rank: u32,
    id: u32,
}

impl Ord for Merge {
    /// Lowest rank first, then the leftmost position (`BinaryHeap` is a
    /// max-heap).
    fn cmp(&self, other: &Self) -> Ordering {
        other
            .rank
            .cmp(&self.rank)
            .then_with(|| other.pos.cmp(&self.pos))
    }
}

impl PartialOrd for Merge {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Word {
    fn with_capacity(n: usize) -> Self {
        Self {
            symbols: Vec::with_capacity(n),
        }
    }

    fn add(&mut self, id: u32) {
        let pos = self.symbols.len();
        if let Some(last) = self.symbols.last_mut() {
            last.next = Some(pos);
        }
        self.symbols.push(Symbol {
            id,
            prev: pos.checked_sub(1),
            next: None,
            live: true,
        });
    }

    fn merge_all(&mut self, merges: &HashMap<(u32, u32), (u32, u32)>) {
        let mut queue: BinaryHeap<Merge> = self
            .symbols
            .windows(2)
            .enumerate()
            .filter_map(|(pos, w)| {
                merges
                    .get(&(w[0].id, w[1].id))
                    .map(|&(rank, id)| Merge { pos, rank, id })
            })
            .collect();
        while let Some(top) = queue.pop() {
            let cur = self.symbols[top.pos];
            let Some(next_pos) = cur.next.filter(|_| cur.live) else {
                continue;
            };
            let right = self.symbols[next_pos];
            // Skip entries made stale by an earlier merge.
            if merges.get(&(cur.id, right.id)).map(|m| m.1) != Some(top.id) {
                continue;
            }
            self.symbols[top.pos].id = top.id;
            self.symbols[top.pos].next = right.next;
            self.symbols[next_pos].live = false;
            if let Some(n) = right.next {
                self.symbols[n].prev = Some(top.pos);
            }
            let cur = self.symbols[top.pos];
            if let Some(p) = cur.prev {
                if let Some(&(rank, id)) = merges.get(&(self.symbols[p].id, cur.id)) {
                    queue.push(Merge { pos: p, rank, id });
                }
            }
            if let Some(n) = cur.next {
                if let Some(&(rank, id)) = merges.get(&(cur.id, self.symbols[n].id)) {
                    queue.push(Merge {
                        pos: top.pos,
                        rank,
                        id,
                    });
                }
            }
        }
    }
}

#[cfg(test)]
#[path = "tokenizer_tests.rs"]
mod tests;
