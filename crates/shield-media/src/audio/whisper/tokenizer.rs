//! Token-id -> text for Whisper (GPT-2 style byte-level BPE).
//!
//! Decoding needs only the vocabulary: every token string is a sequence
//! of "byte characters" (GPT-2's `bytes_to_unicode` table maps each byte
//! to a printable code point), so a token sequence is turned back into
//! bytes and then UTF-8. No merges, regexes or normalisers are needed, so
//! the heavy `tokenizers` crate is not used. The special tokens
//! (`<|startoftranscript|>`, languages, tasks, timestamps) come from the
//! `added_tokens` list of `tokenizer.json` and are looked up by name.

use std::collections::HashMap;

/// GPT-2 `bytes_to_unicode`: byte -> code point.
fn byte_chars() -> [char; 256] {
    let mut table = ['\0'; 256];
    let mut n = 0u32;
    for b in 0..=255u8 {
        let printable = matches!(b, b'!'..=b'~' | 0xA1..=0xAC | 0xAE..=0xFF);
        table[usize::from(b)] = if printable {
            char::from(b)
        } else {
            let c = char::from_u32(256 + n).unwrap_or('\0');
            n += 1;
            c
        };
    }
    table
}

/// Special token ids of a multilingual Whisper vocabulary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Specials {
    pub eot: u32,
    pub sot: u32,
    pub translate: u32,
    pub transcribe: u32,
    pub sot_lm: u32,
    pub sot_prev: u32,
    pub no_speech: u32,
    pub no_timestamps: u32,
    /// First timestamp token (`<|0.00|>`); every id from here on is a
    /// timestamp.
    pub timestamp_begin: u32,
}

#[derive(Debug)]
pub(crate) struct Tokenizer {
    /// Bytes of each ordinary token (empty for special tokens).
    pieces: Vec<Vec<u8>>,
    /// First id of the special tokens (`<|endoftext|>`); ids >= it are
    /// never text.
    first_special: u32,
    pub specials: Specials,
    /// Language code (`"en"`, `"ko"`, ...) and token id, in id order.
    pub languages: Vec<(String, u32)>,
}

impl Tokenizer {
    /// Parses `tokenizer.json` (Hugging Face format). `vocab_size` is the
    /// model's output size; every id below it must be known.
    pub fn from_json(json: &[u8], vocab_size: usize) -> Result<Self, String> {
        let v: serde_json::Value =
            serde_json::from_slice(json).map_err(|e| format!("tokenizer.json: {e}"))?;
        let vocab = v["model"]["vocab"]
            .as_object()
            .ok_or("tokenizer.json: model.vocab missing")?;
        let mut inverse: HashMap<char, u8> = HashMap::with_capacity(256);
        for (b, c) in byte_chars().into_iter().enumerate() {
            inverse.insert(c, u8::try_from(b).unwrap_or(0));
        }
        let mut pieces: Vec<Vec<u8>> = vec![Vec::new(); vocab_size];
        let mut known = vec![false; vocab_size];
        for (tok, id) in vocab {
            let id = id
                .as_u64()
                .and_then(|i| usize::try_from(i).ok())
                .ok_or("tokenizer.json: bad vocab id")?;
            if id >= vocab_size {
                return Err(format!("tokenizer.json: id {id} >= vocab size"));
            }
            // Tokens that are not byte strings (none in Whisper's vocab
            // besides added tokens) decode to nothing.
            if let Some(bytes) = tok
                .chars()
                .map(|c| inverse.get(&c).copied())
                .collect::<Option<Vec<u8>>>()
            {
                pieces[id] = bytes;
            }
            known[id] = true;
        }
        let mut by_name: HashMap<String, u32> = HashMap::new();
        for a in v["added_tokens"]
            .as_array()
            .ok_or("tokenizer.json: added_tokens missing")?
        {
            let (Some(id), Some(content)) = (a["id"].as_u64(), a["content"].as_str()) else {
                return Err("tokenizer.json: bad added token".into());
            };
            let id = u32::try_from(id).map_err(|_| "tokenizer.json: bad added token id")?;
            if (id as usize) < vocab_size {
                known[id as usize] = true;
                pieces[id as usize].clear();
            }
            by_name.insert(content.to_string(), id);
        }
        if let Some(missing) = known.iter().position(|k| !k) {
            return Err(format!("tokenizer.json: token id {missing} is not defined"));
        }
        let get = |names: &[&str]| -> Result<u32, String> {
            names
                .iter()
                .find_map(|n| by_name.get(*n).copied())
                .ok_or_else(|| format!("tokenizer.json: special token {} missing", names[0]))
        };
        let specials = Specials {
            eot: get(&["<|endoftext|>"])?,
            sot: get(&["<|startoftranscript|>"])?,
            translate: get(&["<|translate|>"])?,
            transcribe: get(&["<|transcribe|>"])?,
            sot_lm: get(&["<|startoflm|>"])?,
            sot_prev: get(&["<|startofprev|>"])?,
            no_speech: get(&["<|nospeech|>", "<|nocaptions|>"])?,
            no_timestamps: get(&["<|notimestamps|>"])?,
            timestamp_begin: get(&["<|0.00|>"])?,
        };
        let s = specials;
        if !(s.eot < s.sot && s.sot < s.translate && s.no_timestamps < s.timestamp_begin)
            || s.timestamp_begin as usize >= vocab_size
        {
            return Err("tokenizer.json: unexpected special token layout".into());
        }
        let mut languages: Vec<(String, u32)> = by_name
            .iter()
            .filter(|(_, &id)| id > s.sot && id < s.translate)
            .filter_map(|(name, &id)| {
                let code = name.strip_prefix("<|")?.strip_suffix("|>")?;
                (!code.is_empty()
                    && code.len() <= 8
                    && code.bytes().all(|c| c.is_ascii_lowercase()))
                .then(|| (code.to_string(), id))
            })
            .collect();
        languages.sort_by_key(|(_, id)| *id);
        if languages.len() != (s.translate - s.sot - 1) as usize {
            return Err("tokenizer.json: language tokens are not contiguous".into());
        }
        Ok(Self {
            pieces,
            first_special: s.eot,
            specials,
            languages,
        })
    }

    /// Text of a token sequence; special tokens are skipped, invalid UTF-8
    /// becomes U+FFFD.
    pub fn decode(&self, ids: &[u32]) -> String {
        let mut bytes = Vec::new();
        for &id in ids {
            if id < self.first_special {
                if let Some(p) = self.pieces.get(id as usize) {
                    bytes.extend_from_slice(p);
                }
            }
        }
        String::from_utf8_lossy(&bytes).into_owned()
    }

    /// Whether `id` is a special (non-text) token.
    pub fn is_special(&self, id: u32) -> bool {
        id >= self.first_special
    }

    pub fn language_token(&self, code: &str) -> Option<u32> {
        self.languages
            .iter()
            .find(|(c, _)| c == code)
            .map(|(_, id)| *id)
    }

    pub fn language_code(&self, id: u32) -> Option<&str> {
        self.languages
            .iter()
            .find(|(_, i)| *i == id)
            .map(|(c, _)| c.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn byte_table_is_a_bijection() {
        let t = byte_chars();
        let mut seen = std::collections::HashSet::new();
        for c in t {
            assert!(seen.insert(c));
        }
        assert_eq!(t[usize::from(b'A')], 'A');
        assert_eq!(t[usize::from(b' ')], '\u{120}'); // "Ġ"
        assert_eq!(t[0], '\u{100}');
    }

    #[test]
    fn decodes_a_tiny_vocabulary() {
        // "Ġ" = space; Korean "가" = EA B0 80 split over two tokens.
        let t = byte_chars();
        let ga: String = [0xEAu8, 0xB0].iter().map(|&b| t[usize::from(b)]).collect();
        let ga2: String = [0x80u8].iter().map(|&b| t[usize::from(b)]).collect();
        let json = format!(
            r#"{{"model":{{"vocab":{{"Hi":0,"Ġthere":1,"{ga}":2,"{ga2}":3}}}},
               "added_tokens":[
                {{"id":4,"content":"<|endoftext|>"}},{{"id":5,"content":"<|startoftranscript|>"}},
                {{"id":6,"content":"<|en|>"}},{{"id":7,"content":"<|ko|>"}},
                {{"id":8,"content":"<|translate|>"}},{{"id":9,"content":"<|transcribe|>"}},
                {{"id":10,"content":"<|startoflm|>"}},{{"id":11,"content":"<|startofprev|>"}},
                {{"id":12,"content":"<|nocaptions|>"}},{{"id":13,"content":"<|notimestamps|>"}},
                {{"id":14,"content":"<|0.00|>"}}]}}"#
        );
        let tok = Tokenizer::from_json(json.as_bytes(), 15).unwrap();
        assert_eq!(tok.decode(&[5, 0, 1, 4]), "Hi there");
        assert_eq!(tok.decode(&[2, 3]), "가");
        assert_eq!(tok.decode(&[2]), "\u{fffd}");
        assert_eq!(tok.language_token("ko"), Some(7));
        assert_eq!(tok.language_code(6), Some("en"));
        assert_eq!(tok.specials.no_speech, 12);
        assert!(tok.is_special(14) && !tok.is_special(3));
    }
}
