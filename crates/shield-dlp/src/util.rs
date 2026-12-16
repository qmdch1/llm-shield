//! Small text helpers.

/// The parts of a text that chosen hits cover. Adding a span and asking
/// whether one overlaps take O(log n), so choosing among n hits takes
/// O(n log n).
#[derive(Default)]
pub struct Taken {
    /// Start and end of each part. Parts do not overlap (overlapping spans
    /// are merged), so their ends ascend with their starts.
    parts: std::collections::BTreeMap<usize, usize>,
}

impl Taken {
    pub fn new(spans: impl IntoIterator<Item = (usize, usize)>) -> Self {
        let mut t = Self::default();
        spans.into_iter().for_each(|(s, e)| t.add(s, e));
        t
    }

    /// Whether a span added before has a char in `start..end`.
    pub fn overlaps(&self, start: usize, end: usize) -> bool {
        self.parts
            .range(..end)
            .next_back()
            .is_some_and(|(_, &e)| start < e)
    }

    pub fn add(&mut self, mut start: usize, mut end: usize) {
        if start >= end {
            return;
        }
        // each part is removed once at most
        while let Some((&s, &e)) = self.parts.range(..end).next_back() {
            if e <= start {
                break;
            }
            self.parts.remove(&s);
            start = start.min(s);
            end = end.max(e);
        }
        self.parts.insert(start, end);
    }

    /// Adds `start..end` unless it overlaps; whether it was added.
    pub fn claim(&mut self, start: usize, end: usize) -> bool {
        let free = !self.overlaps(start, end);
        if free {
            self.add(start, end);
        }
        free
    }
}

/// Last `n` chars of `s[..pos]`.
pub fn look_back(s: &str, pos: usize, n: usize) -> &str {
    let head = &s[..pos];
    match head.char_indices().rev().nth(n.saturating_sub(1)) {
        Some((i, _)) if n > 0 => &head[i..],
        _ if n == 0 => "",
        _ => head,
    }
}

pub fn char_before(s: &str, pos: usize) -> Option<char> {
    s[..pos].chars().next_back()
}

pub fn char_at(s: &str, pos: usize) -> Option<char> {
    s[pos..].chars().next()
}

/// Case-insensitive (ASCII) search for a lower-case ASCII needle.
pub fn find_ci(hay: &str, needle_lower: &str, from: usize) -> Option<usize> {
    let h = hay.as_bytes();
    let n = needle_lower.as_bytes();
    if n.is_empty() || h.len() < n.len() || from > h.len() - n.len() {
        return None;
    }
    (from..=h.len() - n.len()).find(|&i| {
        h[i..i + n.len()]
            .iter()
            .zip(n)
            .all(|(a, b)| a.to_ascii_lowercase() == *b)
    })
}

/// Start of the trailing run of chars satisfying `pred`, if the run is at
/// most `cap` chars long.
pub fn trailing_run_start(s: &str, cap: usize, pred: impl Fn(char) -> bool) -> Option<usize> {
    let mut start = s.len();
    let mut n = 0;
    for (i, c) in s.char_indices().rev() {
        if !pred(c) {
            break;
        }
        start = i;
        n += 1;
        if n > cap {
            return None;
        }
    }
    (start < s.len()).then_some(start)
}

/// Keeps `keep_prefix` leading and `keep_suffix` trailing digits and masks
/// the other digits with `*`, preserving separators.
pub fn mask_digits(s: &str, keep_prefix: usize, keep_suffix: usize) -> String {
    let total = s.chars().filter(char::is_ascii_digit).count();
    let mut seen = 0;
    s.chars()
        .map(|c| {
            if c.is_ascii_digit() {
                seen += 1;
                if seen <= keep_prefix || seen > total.saturating_sub(keep_suffix) {
                    c
                } else {
                    '*'
                }
            } else {
                c
            }
        })
        .collect()
}

/// Named character references decoded by [`decode_entities`] (the ones
/// that matter for URLs and tokens; names are matched case-insensitively).
fn named_entity(name: &str) -> Option<char> {
    Some(match name.to_ascii_lowercase().as_str() {
        "colon" => ':',
        "sol" => '/',
        "bsol" => '\\',
        "tab" => '\t',
        "newline" => '\n',
        "period" => '.',
        "lpar" => '(',
        "rpar" => ')',
        "amp" => '&',
        "quot" => '"',
        "apos" => '\'',
        "lt" => '<',
        "gt" => '>',
        "nbsp" => '\u{A0}',
        "num" => '#',
        "quest" => '?',
        "equals" => '=',
        "percnt" => '%',
        "commat" => '@',
        "lowbar" | "underbar" => '_',
        "excl" => '!',
        "plus" => '+',
        "comma" => ',',
        "semi" => ';',
        "ast" | "midast" => '*',
        "dollar" => '$',
        "hyphen" | "dash" => '\u{2010}',
        "minus" => '\u{2212}',
        _ => return None,
    })
}

/// The HTML character reference starting at byte `i` of `s` (which must
/// be `&`): the decoded char and the end offset (after an optional `;`).
pub fn entity_at(s: &str, i: usize) -> Option<(char, usize)> {
    let b = s.as_bytes();
    if b.get(i) != Some(&b'&') {
        return None;
    }
    let mut j = i + 1;
    let ch = if b.get(j) == Some(&b'#') {
        j += 1;
        let hex = matches!(b.get(j), Some(b'x' | b'X'));
        if hex {
            j += 1;
        }
        let st = j;
        while j < b.len()
            && j - st < 8
            && (if hex {
                b[j].is_ascii_hexdigit()
            } else {
                b[j].is_ascii_digit()
            })
        {
            j += 1;
        }
        if j == st {
            return None;
        }
        let v = u32::from_str_radix(&s[st..j], if hex { 16 } else { 10 }).unwrap_or(0);
        char::from_u32(v)
            .filter(|&c| c != '\0')
            .unwrap_or('\u{FFFD}')
    } else {
        let st = j;
        while j < b.len() && j - st < 10 && b[j].is_ascii_alphabetic() {
            j += 1;
        }
        named_entity(&s[st..j])?
    };
    if b.get(j) == Some(&b';') {
        j += 1;
    }
    Some((ch, j))
}

/// [`entity_at`] as a browser reads it in a URL: a number may have any
/// number of leading zeros.
pub fn char_ref_at(s: &str, i: usize) -> Option<(char, usize)> {
    let b = s.as_bytes();
    if b.get(i) != Some(&b'&') || b.get(i + 1) != Some(&b'#') {
        return entity_at(s, i);
    }
    let hex = matches!(b.get(i + 2), Some(b'x' | b'X'));
    let digits = i + 2 + usize::from(hex);
    let zeros = b[digits..].iter().take_while(|&&c| c == b'0').count();
    let first = digits + zeros;
    let radix = if hex { 16 } else { 10 };
    let n = b[first..].iter().take(8);
    let n = n.take_while(|&&c| (c as char).is_digit(radix)).count();
    if zeros + n == 0 {
        return None;
    }
    let v = u32::from_str_radix(&s[first..first + n], radix).unwrap_or(0);
    let c = char::from_u32(v).filter(|&c| c != '\0');
    let end = first + n;
    let end = end + usize::from(b.get(end) == Some(&b';'));
    Some((c.unwrap_or('\u{FFFD}'), end))
}

/// True when `tail` (the end of a buffer, starting at `&` or `%`) could
/// still grow into a character reference / percent escape.
pub fn partial_escape(tail: &str) -> bool {
    let b = tail.as_bytes();
    match b.first() {
        Some(b'%') => b.len() < 3 && b[1..].iter().all(u8::is_ascii_hexdigit),
        Some(b'&') => {
            b.len() <= 12
                && b[1..].iter().enumerate().all(|(k, c)| {
                    c.is_ascii_alphanumeric()
                        || (k == 0 && *c == b'#')
                        || (k == 1 && (*c == b'x' || *c == b'X'))
                })
        }
        _ => false,
    }
}

/// Decodes HTML character references (`&#104;`, `&#x2F;`, `&colon;` ...,
/// with or without the trailing `;`) once. Returns `None` when `s` has none.
pub fn decode_entities(s: &str) -> Option<String> {
    if !s.contains('&') {
        return None;
    }
    let mut out = String::with_capacity(s.len());
    let mut last = 0;
    let mut i = 0;
    while let Some(k) = s[i..].find('&') {
        let at = i + k;
        match char_ref_at(s, at) {
            Some((c, end)) => {
                out.push_str(&s[last..at]);
                out.push(c);
                last = end;
                i = end;
            }
            None => i = at + 1,
        }
    }
    if last == 0 {
        return None;
    }
    out.push_str(&s[last..]);
    Some(out)
}

/// Shannon entropy in bits per char.
pub fn entropy(s: &str) -> f64 {
    let mut counts = std::collections::HashMap::new();
    let mut n = 0usize;
    for c in s.chars() {
        *counts.entry(c).or_insert(0usize) += 1;
        n += 1;
    }
    if n == 0 {
        return 0.0;
    }
    counts
        .values()
        .map(|&c| {
            let p = c as f64 / n as f64;
            -p * p.log2()
        })
        .sum()
}

/// Regex driver: tries every start position at or after `pos`. `accept`
/// returns the consumed end offset and a value; rejected matches advance by
/// one char so overlapping candidates are still tried.
pub fn drive_regex<T>(
    re: &regex::Regex,
    buf: &str,
    mut pos: usize,
    mut accept: impl FnMut(&regex::Captures<'_>) -> Option<(usize, T)>,
    out: &mut Vec<T>,
) {
    while pos <= buf.len() {
        let Some(caps) = re.captures_at(buf, pos) else {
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

/// Whether some byte of `s` satisfies `pred`. Blocks of 32 bytes are
/// tested without an early exit, which lets the compiler vectorise simple
/// predicates (byte comparisons): a fast gate before char-by-char checks.
#[inline]
pub fn any_byte(s: &[u8], pred: impl Fn(u8) -> bool) -> bool {
    let (blocks, rest) = s.as_chunks::<32>();
    blocks
        .iter()
        .any(|b| b.iter().fold(false, |acc, &x| acc | pred(x)))
        || rest.iter().any(|&x| pred(x))
}

/// Char before `pos` is not `[A-Za-z0-9_]`.
pub fn word_start(buf: &str, pos: usize) -> bool {
    !char_before(buf, pos).is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Char at `pos` is not `[A-Za-z0-9_]`.
pub fn word_end(buf: &str, pos: usize) -> bool {
    !char_at(buf, pos).is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Lazy-DFA cache cap for the DLP regexes (the regex crate default is
/// 2 MiB). Patterns with long bounded repetitions of Unicode classes
/// (`[^\s>]{1,2048}`, `(?:...){0,2048}`) compile to NFAs too large for the
/// default cache, so the regex crate silently skips its lazy DFA and runs
/// every search on the PikeVM (5-10x slower). The cache only grows as states
/// are actually built; matching semantics are unaffected.
pub const REGEX_DFA_SIZE_LIMIT: usize = 8 << 20;

/// `Regex::new` with [`REGEX_DFA_SIZE_LIMIT`].
pub fn new_regex(pat: &str) -> Result<regex::Regex, regex::Error> {
    regex::RegexBuilder::new(pat)
        .dfa_size_limit(REGEX_DFA_SIZE_LIMIT)
        .build()
}

// ------------------------------------------------------ block quote markers

/// Where a line stands in front of its text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LineStart {
    /// Blanks, quote markers and list markers so far.
    Markers,
    /// After a `-`, `+` or `*`, or the `.` or `)` of a number: a list
    /// marker if a blank follows.
    Bullet,
    Digits,
    Text,
}

/// The block quote a paragraph is in, read byte by byte. A renderer takes
/// the quote markers (`>`) of the lines that continue a paragraph away
/// before it reads tags, so such a `>` closes none.
#[derive(Debug, Clone, Copy)]
pub struct QuoteLines {
    /// Markers of the earlier lines of the paragraph (the most on a line:
    /// a continued line may leave them out).
    depth: usize,
    /// Markers on this line so far.
    count: usize,
    at: LineStart,
    /// The line holds more than blanks and quote markers.
    text: bool,
    /// The last byte was a carriage return.
    cr: bool,
}

impl Default for QuoteLines {
    fn default() -> Self {
        Self {
            depth: 0,
            count: 0,
            at: LineStart::Markers,
            text: false,
            cr: false,
        }
    }
}

impl QuoteLines {
    /// Reads one byte; whether it repeats a marker of the lines before.
    pub fn step(&mut self, c: u8) -> bool {
        let cr = std::mem::replace(&mut self.cr, c == b'\r');
        match c {
            b'\n' if cr => {}
            b'\n' | b'\r' => {
                // a line without text ends the paragraph
                let depth = if self.text {
                    self.depth.max(self.count)
                } else {
                    0
                };
                *self = Self {
                    depth,
                    cr: self.cr,
                    ..Self::default()
                };
            }
            _ if self.at == LineStart::Text => {}
            b' ' | b'\t' if self.at != LineStart::Digits => self.at = LineStart::Markers,
            b'>' if self.at == LineStart::Markers => {
                self.count += 1;
                return self.count <= self.depth;
            }
            _ => {
                self.at = match (c, self.at) {
                    (b'-' | b'+' | b'*', LineStart::Markers) => LineStart::Bullet,
                    (b'0'..=b'9', LineStart::Markers | LineStart::Digits) => LineStart::Digits,
                    (b'.' | b')', LineStart::Digits) => LineStart::Bullet,
                    _ => LineStart::Text,
                };
                self.text = true;
            }
        }
        false
    }

    /// Reads a text.
    pub fn feed(&mut self, text: &str) {
        let b = text.as_bytes();
        let mut i = 0;
        while i < b.len() {
            self.step(b[i]);
            i = self.next(b, i + 1);
        }
    }

    /// The next byte at or after `i` that [`QuoteLines::step`] has to read.
    fn next(&self, b: &[u8], i: usize) -> usize {
        if self.at != LineStart::Text {
            return i;
        }
        let end = b[i..].iter().position(|c| matches!(c, b'\n' | b'\r'));
        end.map_or(b.len(), |k| i + k)
    }
}

/// Most blanks and markers after a marker that are looked through for the
/// text of its line; where there are more, text is taken to follow.
pub const MARKER_GAP: usize = 64;

/// The quote markers of continued lines in a text (see [`QuoteLines`]).
#[derive(Debug, Default)]
pub struct QuoteMarkers {
    at: Vec<usize>,
    /// From this `>` on it is not known yet: the line has no text so far.
    open: Option<usize>,
}

impl QuoteMarkers {
    /// Reads `buf` from `from` on, where the state is `lines`; `last` when
    /// no text follows. A line that has markers only is no continued line:
    /// its first `>` counts as one that closes a tag.
    pub fn new(buf: &str, from: usize, mut lines: QuoteLines, last: bool) -> Self {
        let b = buf.as_bytes();
        let mut m = Self::default();
        // Where the markers of the current line end, and whether text follows.
        let mut line: Option<(usize, bool)> = None;
        let mut i = from;
        while i < b.len() {
            if lines.step(b[i]) {
                let text = match line {
                    Some((end, text)) if i < end => text,
                    _ => {
                        let blank = |c: &&u8| matches!(c, b' ' | b'\t' | b'>');
                        let gap = b[i..].iter().take(MARKER_GAP).take_while(blank).count();
                        let k = i + gap;
                        if k == b.len() && gap < MARKER_GAP && !last {
                            m.open = Some(i);
                            return m;
                        }
                        let text = b.get(k).is_some_and(|c| !matches!(c, b'\n' | b'\r'));
                        let text = text || gap == MARKER_GAP;
                        line = Some((k, text));
                        text
                    }
                };
                if text {
                    m.at.push(i);
                }
            }
            i = lines.next(b, i + 1);
        }
        m
    }

    /// The `>` at `i` is the marker of a continued line.
    pub fn has(&self, i: usize) -> bool {
        self.at.binary_search(&i).is_ok()
    }

    pub fn positions(&self) -> &[usize] {
        &self.at
    }

    /// Text after the buffer decides on the `>` at `i`.
    pub fn unknown(&self, i: usize) -> bool {
        self.open.is_some_and(|o| i >= o)
    }

    /// Text after the buffer decides on a `>` before `i`.
    pub fn unknown_before(&self, i: usize) -> bool {
        self.open.is_some_and(|o| o < i)
    }

    /// The `>` at `i` is one, or may turn out to be one.
    pub fn may_have(&self, i: usize) -> bool {
        self.unknown(i) || self.has(i)
    }

    pub fn any_in(&self, r: &std::ops::Range<usize>) -> bool {
        let k = self.at.partition_point(|&i| i < r.start);
        self.at.get(k).is_some_and(|&i| i < r.end)
    }

    /// `buf[r]` with the markers in it written as blanks.
    pub fn blanked<'a>(
        &self,
        buf: &'a str,
        r: std::ops::Range<usize>,
    ) -> std::borrow::Cow<'a, str> {
        let text = &buf[r.clone()];
        if !self.any_in(&r) {
            return text.into();
        }
        let mut out = String::with_capacity(text.len());
        let mut done = r.start;
        let k = self.at.partition_point(|&i| i < r.start);
        for &i in self.at[k..].iter().take_while(|&&i| i < r.end) {
            out.push_str(&buf[done..i]);
            out.push(' ');
            done = i + 1;
        }
        out.push_str(&buf[done..r.end]);
        out.into()
    }
}

// ---------------------------------------------------------------- HTML tags

/// Most attribute units (a character outside quotes, or a whole quoted
/// value) between a tag's name and its `>`.
pub const MAX_TAG_UNITS: u32 = 2048;

/// A tag `<name attrs>` (byte offsets into the scanned text).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tag {
    pub start: usize,
    pub end: usize,
    pub name: std::ops::Range<usize>,
    pub attrs: std::ops::Range<usize>,
}

/// What is known about the attribute walk from a position (outside quotes).
#[derive(Debug, Clone, Copy)]
enum Walk {
    /// The tag closes at the `>` at this offset, this many units later.
    End(usize, u32),
    /// No `>` follows (end of text, or a quote that is never closed).
    Fail,
    /// After `units` units the walk is at `at` (nothing known past it).
    Cut { at: usize, units: u32 },
}

/// Finds tags exactly as the regex
/// `<([A-Za-z][A-Za-z0-9:-]{0,31})((?:[^>"']|"[^"]*"|'[^']*'){0,2048})>`
/// matches them at each start, in time (near) linear in the text for all
/// starts together.
///
/// The regex's counted repetition defeats the lazy DFA on text with many
/// `<` (every start is a thread with its own count), so each search ran
/// on the PikeVM at thousands of steps per byte. The walk over the
/// attributes is deterministic (the next `>` outside quotes; a quote
/// spans to the next equal quote), and walks from different starts merge
/// once they reach the same position: results are memoized per position
/// (with path compression), and only the cap on units depends on the
/// start.
///
/// A `>` that is the quote marker of a continued line ([`QuoteMarkers`]) is
/// read like any other character.
pub struct TagFinder<'a> {
    buf: &'a str,
    markers: Option<&'a QuoteMarkers>,
    /// The last `>`: no tag starts after it.
    last_gt: Option<usize>,
    memo: std::collections::HashMap<usize, Walk>,
}

impl<'a> TagFinder<'a> {
    pub fn new(buf: &'a str) -> Self {
        Self {
            buf,
            markers: None,
            last_gt: buf.rfind('>'),
            memo: std::collections::HashMap::new(),
        }
    }

    pub fn with_markers(buf: &'a str, markers: &'a QuoteMarkers) -> Self {
        Self {
            markers: Some(markers),
            ..Self::new(buf)
        }
    }

    /// The tag starting at byte `s`, if the regex matches there.
    pub fn at(&mut self, s: usize) -> Option<Tag> {
        let b = self.buf.as_bytes();
        if b.get(s) != Some(&b'<')
            || !b.get(s + 1).is_some_and(u8::is_ascii_alphabetic)
            || self.last_gt.is_none_or(|g| g < s)
        {
            return None;
        }
        let name_len = 1 + b[s + 2..]
            .iter()
            .take(31)
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, b':' | b'-'))
            .count();
        let a = s + 1 + name_len;
        match self.walk(a) {
            Walk::End(g, units) if units <= MAX_TAG_UNITS => Some(Tag {
                start: s,
                end: g + 1,
                name: s + 1..a,
                attrs: a..g,
            }),
            _ => None,
        }
    }

    /// The first tag starting at or after byte `pos`.
    pub fn next_from(&mut self, mut pos: usize) -> Option<Tag> {
        while self.last_gt.is_some_and(|g| pos < g) {
            let s = pos + self.buf.as_bytes()[pos..].iter().position(|&c| c == b'<')?;
            if let Some(t) = self.at(s) {
                return Some(t);
            }
            pos = s + 1;
        }
        None
    }

    /// Walks the attributes from `a` (at most past [`MAX_TAG_UNITS`]).
    fn walk(&mut self, a: usize) -> Walk {
        let b = self.buf.as_bytes();
        let mut i = a;
        let mut used: u32 = 0;
        // Positions passed, with the units used up to them.
        let mut path: Vec<(usize, u32)> = Vec::new();
        let outcome = loop {
            if used > MAX_TAG_UNITS {
                break Walk::Cut { at: i, units: used };
            }
            if let Some(w) = self.memo.get(&i).copied() {
                match w {
                    Walk::End(g, u) => break Walk::End(g, used + u),
                    Walk::Fail => break Walk::Fail,
                    Walk::Cut { at, units } => {
                        path.push((i, used));
                        used += units;
                        i = at;
                        continue;
                    }
                }
            }
            path.push((i, used));
            match b.get(i) {
                None => break Walk::Fail,
                Some(b'>') if !self.markers.is_some_and(|m| m.may_have(i)) => {
                    break Walk::End(i, used)
                }
                Some(&q @ (b'"' | b'\'')) => match b[i + 1..].iter().position(|&c| c == q) {
                    Some(k) => {
                        used += 1;
                        i += k + 2;
                    }
                    None => break Walk::Fail,
                },
                Some(_) => {
                    used += 1;
                    i += self.buf[i..].chars().next().map_or(1, char::len_utf8);
                }
            }
        };
        for (pos, u) in path {
            let w = match outcome {
                Walk::End(g, total) => Walk::End(g, total - u),
                Walk::Fail => Walk::Fail,
                Walk::Cut { at, units } => Walk::Cut {
                    at,
                    units: units - u,
                },
            };
            self.memo.insert(pos, w);
        }
        outcome
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// [`Taken`] answers what a comparison with every span does.
    #[test]
    fn taken_agrees_with_a_list_of_spans() {
        let mut x = 7u64;
        let mut below = |n: usize| {
            x = x
                .wrapping_mul(0x5851_F42D_4C95_7F2D)
                .wrapping_add(0x1405_7B7E);
            (x >> 33) as usize % n
        };
        for round in 0..3000 {
            let len = [12, 60, 400][round % 3];
            let (mut taken, mut list) = (Taken::default(), Vec::new());
            for _ in 0..40 {
                let s = below(len);
                let e = s + 1 + below(len / 6);
                let hit = list.iter().any(|&(a, b)| a < e && s < b);
                assert_eq!(taken.overlaps(s, e), hit, "{list:?} {s}..{e}");
                // (overlapping spans are added too)
                if below(3) == 0 {
                    taken.add(s, e);
                    list.push((s, e));
                } else if taken.claim(s, e) {
                    assert!(!hit);
                    list.push((s, e));
                }
            }
        }
    }

    #[test]
    fn masks() {
        assert_eq!(mask_digits("900101-1234567", 7, 0), "900101-1******");
        assert_eq!(mask_digits("010-1234-5678", 0, 4), "***-****-5678");
    }

    #[test]
    fn look_back_unicode() {
        assert_eq!(look_back("가나다라", "가나다".len(), 2), "나다");
        assert_eq!(look_back("ab", 2, 10), "ab");
    }

    #[test]
    fn entities() {
        assert_eq!(
            decode_entities("&#104;ttps&colon;//a&#x2F;b&sol;c&amp;").unwrap(),
            "https://a/b/c&"
        );
        assert_eq!(decode_entities("&#45&#x2d;").unwrap(), "--");
        assert_eq!(
            decode_entities("&#00000000000104;&#x000000000074;").unwrap(),
            "ht"
        );
        assert_eq!(decode_entities("a & b &unknown; &#;"), None);
        assert_eq!(decode_entities("plain"), None);
    }

    #[test]
    fn any_byte_finds_in_blocks_and_tail() {
        let mut v = vec![b'a'; 100];
        assert!(!any_byte(&v, |b| b == b'x'));
        for i in [0, 31, 32, 63, 64, 95, 96, 99] {
            v[i] = b'x';
            assert!(any_byte(&v, |b| b == b'x'), "{i}");
            v[i] = b'a';
        }
        assert!(!any_byte(&[], |_| true));
    }

    #[test]
    fn ci_find() {
        assert_eq!(find_ci("xx</ScRiPt>", "</script", 0), Some(2));
        assert_eq!(find_ci("abc", "abcd", 0), None);
    }

    /// The quote markers of continued lines, and no other `>`.
    #[test]
    fn quote_markers() {
        let at = |s: &str, last: bool| {
            let m = QuoteMarkers::new(s, 0, QuoteLines::default(), last);
            (m.at, m.open)
        };
        // the first line of a quote has none
        assert_eq!(at("> a\n> b\n", false), (vec![4], None));
        assert_eq!(at("> a\r\n  > b", false), (vec![7], None));
        assert_eq!(at("> > a\n> > b > c", false), (vec![6, 8], None));
        // more markers than the lines before: another quote starts
        assert_eq!(at("> a\n> > b\n> > c", false), (vec![4, 10, 12], None));
        assert_eq!(at("a\n> b", false), (vec![], None));
        assert_eq!(at("a > b\n> c", false), (vec![], None));
        // lines may leave the markers out; a blank line ends the paragraph
        assert_eq!(at("> a\nb\n> c", false), (vec![6], None));
        assert_eq!(at("> a\n\n> c", false), (vec![], None));
        assert_eq!(at("> a\n>\n> c", false), (vec![], None));
        // inside list items
        assert_eq!(at("- > a\n  > b", false), (vec![8], None));
        assert_eq!(at("12. > a\n  > b", false), (vec![10], None));
        assert_eq!(at("-> a\n> b\n", false), (vec![], None));
        // not known until the line has text
        assert_eq!(at("> a\n> ", false), (vec![], Some(4)));
        assert_eq!(at("> a\n> ", true), (vec![], None));
    }

    /// The tag finder gives the regex's matches, start by start.
    #[test]
    fn tag_finder_matches_the_regex() {
        let re = regex::Regex::new(
            r#"^<([A-Za-z][A-Za-z0-9:-]{0,31})((?:[^>"']|"[^"]*"|'[^']*'){0,2048})>"#,
        )
        .unwrap();
        let pieces = [
            "<", ">", "\"", "'", "a", "img", " ", "=", "src", "on", "x", "é", "\n", "<a ",
            "<script", "</", "-", ":", "9",
        ];
        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let mut texts: Vec<String> = vec![
            "<a href=\"x>y\" b='c'>".into(),
            format!("<a {}>", "x".repeat(2048)),
            format!("<a {}>", "x".repeat(2047)),
            format!("<a {}>", "x".repeat(2046)),
            format!("{}>", "<a ".repeat(1500)),
            format!("<{}x>", "a".repeat(40)),
            "<a \"unclosed> <b>".into(),
        ];
        for _ in 0..400 {
            let n = (next() % 60) as usize;
            texts.push(
                (0..n)
                    .map(|_| pieces[(next() % pieces.len() as u64) as usize])
                    .collect(),
            );
        }
        for t in &texts {
            // Memoized walks must not depend on the order of the starts.
            let forward: Vec<usize> = t.char_indices().map(|(i, _)| i).collect();
            let backward: Vec<usize> = forward.iter().rev().copied().collect();
            for order in [forward, backward] {
                let mut f = TagFinder::new(t);
                for s in order {
                    let want = re.captures(&t[s..]).map(|c| Tag {
                        start: s,
                        end: s + c.get(0).unwrap().end(),
                        name: s + c.get(1).unwrap().start()..s + c.get(1).unwrap().end(),
                        attrs: s + c.get(2).unwrap().start()..s + c.get(2).unwrap().end(),
                    });
                    assert_eq!(f.at(s), want, "{t:?} at {s}");
                }
            }
        }
    }
}
