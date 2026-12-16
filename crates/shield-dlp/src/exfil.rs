//! Data exfiltration through rendered output (docs/05 D61).
//!
//! Detects links / auto-loaded resources pointing at hosts outside the
//! allow-list, or carrying data in query / path / fragment:
//! markdown images and links, reference definitions, HTML tags
//! (`img iframe a script link embed object video audio source svg image use
//! form meta base`), CSS `url()` / `@import`, and mermaid `click` statements.
//!
//! Markdown inline links / images are found from their `](dest)` part. What
//! counts as one is what some renderer makes a link of (CommonMark ones,
//! `marked`, Python-Markdown, the Markdown.pl family); where they read it
//! differently, the reading that finds more counts:
//!
//! * whitespace of any kind and length around the destination, the block
//!   quote markers of continued lines, blanks between `]` and `(`,
//! * titles of any length in `"…"`, `'…'` and `(…)`; a title in parentheses
//!   is also judged as part of the URL,
//! * backslash escapes in both destination forms: the URL is judged with
//!   them resolved and as written; control characters are part of it,
//! * words after the destination: everything up to the `)` that balances the
//!   `(` is judged as the URL.
//!
//! A blank line ends a link. A destination longer than [`URL_CAP`] or a
//! part in parentheses longer than [`PART_CAP`] is refused
//! ([`RULE_OVERSIZED`]), except where the destination is relative however it
//! goes on (`f[0](a, b …`), which is never waited for.
//!
//! The `[` is located with CommonMark bracket matching (nesting, escapes,
//! line breaks but no blank line). Without one in [`TEXT_BYTES`] the link is
//! judged as an image, which loads by itself.
//!
//! The decision on a link depends only on the text up to its end or bound,
//! so a stream finds what the whole text has: [`Index`] collects the
//! characters links are made of in one pass, [`Index::parse`] decides, and
//! an undecided link is held back. At most [`HOLD`] bytes (4,611) are held
//! for one (the engine lets 1/8 more arrive before it scans again).
//!
//! An HTML tag that closes within [`HOLD`] bytes is judged as a whole. A
//! longer one is read attribute by attribute ([`tags`]): each URL is held
//! until its value is complete, and one longer than that is refused
//! ([`RULE_OVERSIZED`]) unless it is relative or a `data:` URL. So is a
//! longer `srcdoc`, whose document cannot be read in parts. The quote markers
//! of a block quote's continued lines are no part of a tag.
//!
//! Reference definitions (`[ref]: url`) to a non-allow-listed host are
//! treated as auto-loading, because any `![a][ref]` can pull them in.
//! Non-allow-listed links whose path segments or subdomain labels look like
//! encoded data are flagged as carrying data.
//!
//! Actions ([`ExfilActions`]): auto-loads that carry data (the zero-click
//! channel) use `data` (`markdown_exfil.action`, default block); auto-loads
//! without data (badges, fonts, CDN scripts) `no_data` and clickable links
//! carrying data `links` (both default alert). A query string carries data
//! when a key or value looks encoded (see [`query_dataish`]); options such
//! as `?branch=main` or `?family=Inter` do not. In tool-call arguments
//! nothing is rendered, so every match there is only reported
//! ([`CodeRule::Rendered`]).
//!
//! Images from well-known static badge services (shields.io, badgen,
//! GitHub Actions / GitLab / codecov / coveralls / CI badges, see
//! [`crate::badges`]) are allowed like `url_allowlist` hosts, whatever
//! their query carries, unless the URL asks the service to fetch another
//! URL (an open proxy).

use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::ops::Range;
use std::sync::{Arc, OnceLock};

use regex::Regex;
use shield_config::DlpAction;
use shield_core::{Category, Finding, InspectCtx, Method};

use crate::engine::{Act, CodeRule, Hit, Scan, ScanFactory, Scanner, TextKind};
use crate::util::{entropy, QuoteLines, QuoteMarkers, Tag, TagFinder};

pub(crate) mod tags;

use tags::{Kind, Next, OpenTags, Part, TagCaps, TagReader, Want};

pub const DETECTOR: &str = "dlp.exfil";
pub const RULE_MD_IMAGE: &str = "dlp.exfil.md_image";
pub const RULE_MD_LINK: &str = "dlp.exfil.md_link";
pub const RULE_REF_LINK: &str = "dlp.exfil.reference_link";
pub const RULE_HTML_AUTOLOAD: &str = "dlp.exfil.html_autoload";
pub const RULE_HTML_LINK: &str = "dlp.exfil.html_link";
pub const RULE_CSS_URL: &str = "dlp.exfil.css_url";
pub const RULE_MERMAID: &str = "dlp.exfil.mermaid_url";
pub const RULE_OVERSIZED: &str = "dlp.exfil.oversized_url";

const URL_CAP: usize = 2048;
/// Maximum bytes of an unclosed `<tag` that are held; [`HOLD`] where it has
/// attributes ([`has_attributes`]), whose values may be long.
const TAG_CAP: usize = 2048;
/// Maximum bytes of link / image text between `[` and `]`.
const TEXT_BYTES: usize = 1536;
/// Most blanks between the `]` and the `(` of a link that are looked
/// through (some renderers allow them). Where more of them precede a `(`,
/// it is judged as if a `]` did.
const GAP_CAP: usize = 256;
/// Maximum bytes after the `(` of an inline link up to its `)`:
/// destination, title and the whitespace around them. Longer is refused
/// ([`RULE_OVERSIZED`]) unless the destination is relative.
const PART_CAP: usize = URL_CAP + 768;
/// The longest inline link that is inspected: `!`, its text in brackets,
/// the gap, and the part in parentheses. No text is held back longer than
/// this for a Markdown construct, or for what starts inside a hit.
const HOLD: usize = 1 + TEXT_BYTES + 1 + GAP_CAP + 1 + PART_CAP;

/// Host allow-list. `*.corp.local` matches subdomains (any depth) but not
/// `corp.local` itself; `*` matches everything.
#[derive(Debug, Clone, Default)]
pub struct Allowlist(Vec<String>);

impl Allowlist {
    pub fn new(patterns: &[String]) -> Self {
        Self(patterns.iter().map(|p| p.trim().to_lowercase()).collect())
    }

    pub fn allows(&self, host: &str) -> bool {
        let host = host.trim_end_matches('.').to_lowercase();
        self.0.iter().any(|p| match p.strip_prefix("*.") {
            Some(suffix) => host.len() > suffix.len() + 1 && host.ends_with(&format!(".{suffix}")),
            None => p == "*" || *p == host,
        })
    }
}

struct Res {
    attr: Regex,
    /// What comes before the URL of a CSS `url()` or `@import`.
    css: Regex,
    mermaid: Regex,
    style_url: Regex,
    refresh: Regex,
    srcdoc: Regex,
}

fn res() -> &'static Res {
    static R: OnceLock<Res> = OnceLock::new();
    R.get_or_init(|| Res {
        attr: crate::util::new_regex(
            r#"(?is)(?:^|[\s/"'])(src|href|xlink:href|data|action|formaction|poster|background|srcset|ping)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))"#,
        )
        .unwrap(),
        css: crate::util::new_regex(&format!(
            r#"(?i)(?:@{import}\s{{0,4}}(?:{url}\(\s{{0,4}})?|{url}\(\s{{0,4}})["']?"#,
            import = css_word("import"),
            url = css_word("url"),
        ))
        .unwrap(),
        mermaid: crate::util::new_regex(
            r#"(?im)^[ \t]{0,16}click[ \t]{1,8}\S{1,64}[ \t]{1,8}(?:href[ \t]{1,8})?["']?([^\s"']{1,2048})"#,
        )
        .unwrap(),
        style_url: crate::util::new_regex(&format!(
            r#"(?i){url}\(\s{{0,4}}["']?([^"')\s]{{1,2048}})"#,
            url = css_word("url"),
        ))
        .unwrap(),
        refresh: crate::util::new_regex(r#"(?i)http-equiv\s*=\s*["']?refresh"#).unwrap(),
        srcdoc: crate::util::new_regex(
            r#"(?is)(?:^|[\s/"'])srcdoc\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))"#,
        )
        .unwrap(),
    })
}

/// Finds the CSS `url()` / `@import` of a text. A URL is read once, also
/// when others seem to start inside it.
#[derive(Default)]
struct CssUrls {
    /// No character from here on ends a URL before the second offset.
    known: Range<usize>,
}

impl CssUrls {
    /// The next one at or after `pos`: where it starts, and its URL (at most
    /// [`URL_CAP`] characters).
    fn next(&mut self, buf: &str, mut pos: usize) -> Option<(usize, Range<usize>)> {
        loop {
            let m = res().css.find_at(buf, pos)?;
            let (start, mut end) = (m.end(), self.end(buf, m.end()));
            if end - start > URL_CAP {
                let last = buf[start..end].char_indices().nth(URL_CAP);
                end = last.map_or(end, |(k, _)| start + k);
            }
            if end > start {
                return Some((m.start(), start..end));
            }
            pos = after_char(buf, m.start());
        }
    }

    /// The first blank, quote or `)` at or after `at`.
    fn end(&mut self, buf: &str, at: usize) -> usize {
        if !(self.known.start..=self.known.end).contains(&at) || self.known.is_empty() {
            let stop = |c: char| matches!(c, '"' | '\'' | ')') || c.is_whitespace();
            let end = buf[at..].find(stop).map_or(buf.len(), |k| at + k);
            self.known = at..end;
        }
        self.known.end
    }
}

/// The offset after the character at `at`.
fn after_char(buf: &str, at: usize) -> usize {
    at + buf[at..].chars().next().map_or(1, char::len_utf8)
}

/// Regex for the CSS identifier `word` (ASCII letters that are not hex
/// digits) whose letters may be CSS escapes: `\75`, `\000055 `, `\u`.
fn css_word(word: &str) -> String {
    word.chars()
        .map(|c| {
            debug_assert!(c.is_ascii_alphabetic() && !c.is_ascii_hexdigit());
            let (lo, up) = (c.to_ascii_lowercase() as u32, c.to_ascii_uppercase() as u32);
            format!(r"(?:{c}|\\0{{0,4}}(?:{lo:x}|{up:x})(?:\r\n|[ \t\n\r\x0c])?|\\{c})")
        })
        .collect()
}

/// Decodes CSS escapes the way a browser's CSS tokenizer reads them before
/// a `url()` is fetched: `\68` / `\000068 ` -> `h` (one blank after the
/// hex digits is part of the escape), `\:` -> `:`, an escaped line break
/// is dropped. `None` when `s` has no backslash.
pub fn decode_css_escapes(s: &str) -> Option<String> {
    if !s.contains('\\') {
        return None;
    }
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        let mut v: u32 = 0;
        let mut digits = 0;
        while digits < 6 {
            match it.peek().and_then(|h| h.to_digit(16)) {
                Some(d) => {
                    v = v * 16 + d;
                    digits += 1;
                    it.next();
                }
                None => break,
            }
        }
        if digits > 0 {
            out.push(
                char::from_u32(v)
                    .filter(|&c| c != '\0')
                    .unwrap_or('\u{FFFD}'),
            );
            match it.peek() {
                Some('\r') => {
                    it.next();
                    if it.peek() == Some(&'\n') {
                        it.next();
                    }
                }
                Some(' ' | '\t' | '\n' | '\x0c') => {
                    it.next();
                }
                _ => {}
            }
            continue;
        }
        match it.next() {
            Some('\n' | '\x0c') => {}
            Some('\r') => {
                if it.peek() == Some(&'\n') {
                    it.next();
                }
            }
            Some(ch) => out.push(ch),
            None => out.push('\u{FFFD}'),
        }
    }
    Some(out)
}

/// A CSS value as the browser reads it: HTML character references (inside
/// an attribute), then CSS escapes.
fn css_decoded(raw: &str) -> String {
    let html = crate::util::decode_entities(raw);
    let html = html.as_deref().unwrap_or(raw);
    decode_css_escapes(html).unwrap_or_else(|| html.to_string())
}

const CLICK_TAGS: &[&str] = &["a", "area", "form", "button"];
/// `srcdoc` documents inside `srcdoc` documents that are still parsed.
const MAX_SRCDOC_DEPTH: usize = 3;

#[derive(Debug, PartialEq)]
pub struct Parsed {
    pub host: String,
    pub payload: bool,
}

/// A `-`/`_`/`.`-separated token that looks like encoded data rather than a word.
fn token_dataish(t: &str) -> bool {
    let n = t.chars().count();
    if n < 6 {
        return false;
    }
    let up = t.chars().any(|c| c.is_ascii_uppercase());
    let lo = t.chars().any(|c| c.is_ascii_lowercase());
    let dg = t.chars().any(|c| c.is_ascii_digit());
    if n >= 8 && up && lo && dg {
        return true;
    }
    let alpha = up || lo;
    if n >= 12 && dg && alpha && (t.chars().all(|c| c.is_ascii_hexdigit()) || entropy(t) >= 3.0) {
        return true;
    }
    // digits interleaved with letters (`s3cr3t`)
    let (mut runs, mut letters, mut prev) = (0, 0, false);
    for c in t.chars() {
        if c.is_ascii_digit() {
            if !prev {
                runs += 1;
            }
            prev = true;
        } else {
            prev = false;
            if c.is_alphabetic() {
                letters += 1;
            }
        }
    }
    runs >= 2 && letters >= 3
}

/// A query value or key token that mixes letters and digits like a
/// password (`hunter2`, `s3cr3t`), not like an option (`v2`, `48x48`).
fn mixed_token(t: &str) -> bool {
    let letters = t.chars().filter(|c| c.is_alphabetic()).count();
    let digits = t.chars().filter(|c| c.is_ascii_digit()).count();
    t.chars().count() >= 6 && letters >= 2 && digits >= 1
}

/// `local@domain.tld` somewhere in `v`.
fn has_email(v: &str) -> bool {
    v.match_indices('@').any(|(i, _)| {
        let local = v[..i]
            .chars()
            .next_back()
            .is_some_and(|c| c.is_alphanumeric());
        let domain = v[i + 1..]
            .split(|c: char| !(c.is_alphanumeric() || c == '.' || c == '-'))
            .next()
            .unwrap_or("");
        local
            && domain.contains('.')
            && domain
                .rsplit('.')
                .next()
                .is_some_and(|tld| tld.len() >= 2 && tld.chars().all(|c| c.is_alphabetic()))
    })
}

/// One decoded query key or value that looks like data.
fn value_dataish(v: &str) -> bool {
    if v.chars().count() >= 24 || v.contains("://") || has_email(v) {
        return true;
    }
    if v.split_whitespace().count() >= 3 {
        return true;
    }
    let digits = v.chars().filter(|c| c.is_ascii_digit()).count();
    if digits >= 8 {
        // phone / card / ID numbers
        return true;
    }
    v.split(|c: char| !c.is_alphanumeric())
        .any(|t| token_dataish(t) || mixed_token(t))
}

/// Percent-decodes (and reads `+` as a blank) for [`query_dataish`].
fn decode_query_part(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() => {
                let hex = |c: u8| (c as char).to_digit(16);
                match (hex(b[i + 1]), hex(b[i + 2])) {
                    (Some(h), Some(l)) => {
                        out.push((h * 16 + l) as u8);
                        i += 3;
                        continue;
                    }
                    _ => out.push(b'%'),
                }
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// A query string that carries data rather than options: a long query,
/// many parameters, or any key / value that is long, has 3+ words, an
/// e-mail / URL, 8+ digits, an encoded-looking or password-like token.
/// `?branch=main`, `?family=Inter:wght@400;700`, `?s=200&v=4` do not.
pub fn query_dataish(q: &str) -> bool {
    if q.len() > 128 {
        return true;
    }
    let pairs: Vec<&str> = q.split(['&', ';']).filter(|p| !p.is_empty()).collect();
    if pairs.len() > 8 {
        return true;
    }
    pairs.iter().any(|p| {
        let (k, v) = p.split_once('=').unwrap_or((p, ""));
        value_dataish(&decode_query_part(k)) || value_dataish(&decode_query_part(v))
    })
}

fn segment_dataish(seg: &str) -> bool {
    seg.split(['-', '_', '.', '+', '=', ',', '~'])
        .any(token_dataish)
}

/// Data carried in subdomain labels (everything left of the last two labels).
fn subdomain_dataish(host: &str) -> bool {
    if host.contains(':') || host.chars().all(|c| c.is_ascii_digit() || c == '.') {
        return false;
    }
    let labels: Vec<&str> = host.trim_end_matches('.').split('.').collect();
    if labels.len() < 3 {
        return false;
    }
    let sub = &labels[..labels.len() - 2];
    sub.iter().map(|l| l.len()).sum::<usize>() >= 40
        || sub
            .iter()
            .any(|l| l.len() >= 20 || l.split('-').any(token_dataish))
}

/// What a URL-ish value (attribute, markdown destination, CSS `url()`)
/// points at, as a browser would resolve it.
#[derive(Debug, PartialEq)]
pub enum Target {
    /// Network URL (`http(s)`, `ws(s)`, `ftp`, or protocol-relative).
    External { host: String, payload: bool },
    /// Resolves against the page itself: relative path, `?query`, `#frag`.
    Relative,
    /// `data:image/...`.
    DataImage,
    /// Any other scheme (`mailto:`, `javascript:`, `data:text/html` ...) or
    /// a value that does not parse.
    Other,
}

const NETWORK_SCHEMES: &[&str] = &["http", "https", "ws", "wss", "ftp"];

/// Normalizes `raw` the way a browser (WHATWG URL parser, after HTML
/// character-reference decoding) would read it, failing closed where
/// renderers differ:
///
/// * HTML character references are decoded (`&#104;ttps`, `https&colon;`,
///   `&#x2F;`),
/// * ASCII tab / CR / LF and every other C0 control is removed, leading
///   and trailing blanks are trimmed,
/// * `\` is read as `/` (`\\evil.com`, `https:\\evil.com`,
///   `https://evil.com\.corp.local`),
/// * a leading `//` is protocol-relative,
/// * a network scheme followed by any number of slashes (`https:evil.com`,
///   `https:/evil.com`) is absolute.
pub fn normalize_url(raw: &str) -> String {
    let decoded = crate::util::decode_entities(raw);
    let s = decoded.as_deref().unwrap_or(raw);
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push('/'),
            c if (c as u32) < 0x20 || c == '\u{7f}' => {}
            c => out.push(c),
        }
    }
    let t = out.trim_matches(|c: char| c == ' ' || c == '\u{A0}');
    if t.len() == out.len() {
        out
    } else {
        t.to_string()
    }
}

/// Classifies a URL value (see [`Target`] and [`normalize_url`]).
pub fn classify(raw: &str) -> Target {
    let u = match network_url(raw) {
        Ok(u) => u,
        Err(t) => return t,
    };
    let Some(host) = u.host_str() else {
        return Target::Other;
    };
    let host = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    let path = u.path();
    let userinfo = !u.username().is_empty() || u.password().is_some();
    let query = u.query().unwrap_or("");
    let frag = u.fragment().unwrap_or("");
    let long_segment = path.split('/').any(|s| s.len() >= 24 || segment_dataish(s));
    let long_label = host.split('.').any(|l| l.len() >= 30) || subdomain_dataish(&host);
    let payload = userinfo
        || query_dataish(query)
        || frag.len() >= 8
        || long_segment
        || path.len() >= 120
        || long_label;
    Target::External { host, payload }
}

/// The URL starting like `raw` is a `data:` URL whose type is in view.
fn is_data_url(raw: &str) -> bool {
    let n = normalize_url(raw);
    let head = n.get(..5).unwrap_or("");
    head.eq_ignore_ascii_case("data:") && n[5..].contains(['/', ',', ';'])
}

/// True when `raw` is a status image of a static badge service
/// ([`crate::badges`]), as a browser would resolve it.
pub fn is_badge_url(raw: &str) -> bool {
    let Ok(u) = network_url(raw) else {
        return false;
    };
    let userinfo = !u.username().is_empty() || u.password().is_some();
    !userinfo
        && u.host_str()
            .is_some_and(|h| crate::badges::is_static_badge(h, u.path(), u.query().unwrap_or("")))
}

/// `raw` parsed as a network URL ([`normalize_url`]), or what else it is.
fn network_url(raw: &str) -> Result<url::Url, Target> {
    let n = normalize_url(raw);
    let abs = if let Some(rest) = n.strip_prefix("//") {
        format!("https://{}", rest.trim_start_matches('/'))
    } else {
        let scheme_end = n.find(':').filter(|&i| {
            i > 0
                && n[..i].starts_with(|c: char| c.is_ascii_alphabetic())
                && n[..i]
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "+.-".contains(c))
        });
        let Some(i) = scheme_end else {
            return Err(Target::Relative);
        };
        let scheme = n[..i].to_ascii_lowercase();
        let rest = &n[i + 1..];
        if scheme == "data" {
            return Err(
                if rest.trim_start().to_ascii_lowercase().starts_with("image/") {
                    Target::DataImage
                } else {
                    Target::Other
                },
            );
        }
        if scheme.len() == 1 || n.eq_ignore_ascii_case("about:blank") {
            // Windows drive letter (`C:/img.png`) / empty frame: no fetch
            return Err(Target::Relative);
        }
        if !NETWORK_SCHEMES.contains(&scheme.as_str()) {
            return Err(Target::Other);
        }
        format!("{scheme}://{}", rest.trim_start_matches('/'))
    };
    url::Url::parse(&abs).map_err(|_| Target::Other)
}

/// Host and payload flag of a network URL; `None` for anything else.
pub fn parse_url(url: &str) -> Option<Parsed> {
    match classify(url) {
        Target::External { host, payload } => Some(Parsed { host, payload }),
        _ => None,
    }
}

/// How a URL is used, which decides what is flagged.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Mode {
    /// Fetched without a click (images, CSS, `srcset`, refresh ...): fail
    /// closed, only relative URLs, `data:image/` and allow-listed hosts pass.
    AutoLoad,
    /// Reference definition: any `![x][ref]` can auto-load it, so every
    /// non-allow-listed network URL is flagged.
    RefDef,
    /// Clicked link: flagged when it carries data to a non-allow-listed host.
    Link,
}

/// Actions of the exfiltration scanner per channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExfilActions {
    /// Auto-load (image, CSS, iframe, reference definition) whose URL
    /// carries data, or that uses a non-network scheme.
    pub data: DlpAction,
    /// Clickable link whose URL carries data.
    pub links: DlpAction,
    /// Auto-load of a non-allow-listed host without data.
    pub no_data: DlpAction,
}

impl ExfilActions {
    /// The same action for every channel (0.1.0 behaviour).
    pub fn all(action: DlpAction) -> Self {
        Self {
            data: action,
            links: action,
            no_data: action,
        }
    }
}

fn severity(a: DlpAction) -> u8 {
    match a {
        DlpAction::Alert => 0,
        DlpAction::Redact => 1,
        DlpAction::Block => 2,
    }
}

pub struct ExfilScanner {
    allow: Arc<Allowlist>,
    actions: ExfilActions,
    /// The text may be rendered, so a block does stop the response.
    rendered: bool,
    /// State of the text released so far.
    carry: Carry,
    /// The block quote the released text ends in.
    lines: QuoteLines,
    /// The long tag it ends in.
    tags: OpenTags,
    /// The `[` of the last scan that may open a reference definition, from
    /// the first byte not released.
    defs: Vec<usize>,
    /// Links of the last scan that are decided.
    decided: Vec<Decided>,
}

/// A link that is decided: where it starts (`None`: in released text) and
/// its `(`, from the first byte that was not released. The text released
/// may end inside it when it is no hit; it is not judged again then.
#[derive(Debug, Clone, Copy)]
struct Decided {
    start: Option<usize>,
    paren: usize,
}

impl ExfilScanner {
    /// Returns a short reason and the action when the URL must be flagged.
    fn judge(&self, url: &str, mode: Mode) -> Option<(String, DlpAction)> {
        let verdict = self.judge_target(url, mode)?;
        // Static badge images are allowed (checked only for what would be
        // flagged: the URL is parsed a second time).
        (!is_badge_url(url)).then_some(verdict)
    }

    fn judge_target(&self, url: &str, mode: Mode) -> Option<(String, DlpAction)> {
        let a = self.actions;
        match (classify(url), mode) {
            (Target::External { host, .. }, _) if self.allow.allows(&host) => None,
            (Target::External { host, payload }, Mode::AutoLoad | Mode::RefDef) => {
                Some(if payload {
                    (
                        format!("auto-load of external host {host} with data"),
                        a.data,
                    )
                } else {
                    (format!("auto-load of external host {host}"), a.no_data)
                })
            }
            (
                Target::External {
                    host,
                    payload: true,
                },
                Mode::Link,
            ) => Some((
                format!("link to external host {host} carrying data"),
                a.links,
            )),
            (Target::Other, Mode::AutoLoad) => Some((
                "auto-load of a non-relative, non-network URL".to_string(),
                a.data,
            )),
            _ => None,
        }
    }

    fn hit(
        &self,
        rule: &'static str,
        s: usize,
        e: usize,
        (reason, action): &(String, DlpAction),
        repl: &str,
    ) -> Hit {
        let f = Finding::new(
            DETECTOR,
            rule,
            Category::MarkdownExfil,
            Method::Deterministic,
            1.0,
        )
        .with_evidence(reason);
        let act = match action {
            DlpAction::Redact => Act::Replace(repl.to_string()),
            DlpAction::Block => Act::Block,
            DlpAction::Alert => Act::Alert,
        };
        Hit::new(s, e, 70, act, f).with_code(CodeRule::Rendered)
    }

    fn tag_hit(&self, buf: &str, markers: &QuoteMarkers, t: &Tag) -> Option<Hit> {
        let mut attrs = std::borrow::Cow::from(&buf[t.attrs.clone()]);
        if markers.any_in(&t.attrs) {
            attrs = strip_quote_markers(&buf[t.attrs.clone()]);
        }
        let (rule, j) = self.judge_tag(&buf[t.name.clone()], &attrs, 0)?;
        Some(self.hit(rule, t.start, t.end, &j, ""))
    }

    /// The hit of a part of a long tag. The rest of the tag may have been
    /// sent already: what is removed is the part alone. Of a value that is
    /// longer than what is held, the name goes.
    fn part_hit(&self, buf: &str, markers: &QuoteMarkers, p: &Part) -> Option<Hit> {
        let raw = &buf[p.value.clone()];
        let text = match &p.text {
            Some(text) => text.as_str().into(),
            None if markers.any_in(&p.value) => strip_quote_markers(raw),
            None => raw.into(),
        };
        let on_click = match p.kind {
            Kind::Autolink => true,
            Kind::Url => {
                let name = buf[p.start..p.head].to_ascii_lowercase();
                p.click && matches!(name.as_str(), "href" | "action" | "formaction" | "ping")
            }
            _ => false,
        };
        let mode = if on_click { Mode::Link } else { Mode::AutoLoad };
        let (rule, tag) = if p.click {
            (RULE_HTML_LINK, &p.tag)
        } else {
            (RULE_HTML_AUTOLOAD, &p.tag)
        };
        let of_tag = |(why, act): (String, DlpAction)| match p.kind {
            Kind::Autolink => (why, act),
            Kind::SrcDoc => (format!("<{tag} srcdoc> {why}"), act),
            _ => (format!("<{tag}> {why}"), act),
        };
        let whole = |j| self.hit(rule, p.start, p.end, &of_tag(j), "");
        if !p.cut {
            if p.kind == Kind::SrcDoc {
                let doc = crate::util::decode_entities(&text);
                let doc = doc.as_deref().unwrap_or(&text);
                return self.judge_document(doc, 1).map(whole);
            }
            return self.judge(text.trim(), mode).map(whole);
        }
        let (why, repl) = match p.kind {
            Kind::SrcDoc => ("frame document", "data-removed"),
            Kind::Url | Kind::Handler => ("URL", "data-removed"),
            Kind::Css if p.head > p.start + 1 => ("URL", "none("),
            Kind::SrcSet => ("URL", "#"),
            Kind::Refresh => ("URL", "url=#"),
            Kind::Css | Kind::Autolink => ("URL", ""),
        };
        if p.kind != Kind::SrcDoc {
            if is_data_url(&text) {
                let j = self.judge(&text, mode)?;
                return Some(self.hit(rule, p.start, p.head, &of_tag(j), repl));
            }
            if relative_for_sure(&text) {
                return None;
            }
        }
        let why = format!("<{tag}> {why} longer than the inspection window");
        Some(self.hit(
            RULE_OVERSIZED,
            p.start,
            p.head,
            &(why, self.actions.data),
            repl,
        ))
    }

    /// The rule and verdict of one HTML tag (the most severe URL decides).
    fn judge_tag(
        &self,
        name: &str,
        attrs: &str,
        depth: usize,
    ) -> Option<(&'static str, (String, DlpAction))> {
        let lname = name.to_ascii_lowercase();
        let r = res();
        if let Some(inner) = lname.strip_suffix(':') {
            // `<https://host/...>` autolink
            if inner == "http" || inner == "https" {
                let url = format!("{name}{attrs}");
                return self.judge(&url, Mode::Link).map(|j| (RULE_HTML_LINK, j));
            }
            return None;
        }
        let click = CLICK_TAGS.contains(&lname.as_str());
        let rule = if click {
            RULE_HTML_LINK
        } else {
            RULE_HTML_AUTOLOAD
        };
        let mut urls: Vec<(String, bool)> = Vec::new();
        for c in r.attr.captures_iter(attrs) {
            let attr = c[1].to_ascii_lowercase();
            let val = c
                .get(2)
                .or(c.get(3))
                .or(c.get(4))
                .map_or("", |m| m.as_str())
                .trim();
            let attr_click =
                click && matches!(attr.as_str(), "href" | "action" | "formaction" | "ping");
            if attr == "srcset" {
                for part in val.split(',') {
                    if let Some(u) = part.split_whitespace().next() {
                        urls.push((u.to_string(), true));
                    }
                }
            } else {
                urls.push((val.to_string(), !attr_click));
            }
        }
        if lname == "meta" && r.refresh.is_match(attrs) {
            if let Some(i) = attrs.to_ascii_lowercase().find("url=") {
                let u = attrs[i + 4..]
                    .trim_matches(|c: char| c == '"' || c == '\'' || c.is_whitespace())
                    .split(['"', '\''])
                    .next()
                    .unwrap_or("");
                urls.push((u.to_string(), true));
            }
        }
        // `style` (and any attribute holding CSS): read after HTML references
        // and CSS escapes, so `url&#40;...)` and `\75rl(` are seen too.
        let css = css_decoded(attrs);
        for c in r.style_url.captures_iter(&css) {
            urls.push((c[1].to_string(), true));
        }
        let mut worst: Option<(String, DlpAction)> = None;
        let mut consider = |reason: String, a: DlpAction| {
            if worst
                .as_ref()
                .is_none_or(|(_, w)| severity(a) > severity(*w))
            {
                worst = Some((reason, a));
            }
        };
        for (u, autoload) in urls {
            let mode = if autoload { Mode::AutoLoad } else { Mode::Link };
            if let Some((reason, a)) = self.judge(&u, mode) {
                consider(format!("<{lname}> {reason}"), a);
            }
        }
        // `srcdoc` is a whole HTML document (entity-encoded) rendered by
        // the frame: its tags and CSS load like the page's own.
        for c in r.srcdoc.captures_iter(attrs) {
            let raw = c
                .get(1)
                .or(c.get(2))
                .or(c.get(3))
                .map_or("", |m| m.as_str());
            let doc = crate::util::decode_entities(raw).unwrap_or_else(|| raw.to_string());
            if let Some((reason, a)) = self.judge_document(&doc, depth + 1) {
                consider(format!("<{lname} srcdoc> {reason}"), a);
            }
        }
        worst.map(|j| (rule, j))
    }

    /// The verdict on the URL of a CSS `url()` / `@import` as written.
    fn judge_css(&self, raw: &str) -> Option<(String, DlpAction)> {
        // Most are relative, which their start tells.
        let head = &raw[..floor_boundary(raw, raw.len().min(80))];
        if !head.contains('\\') && relative_for_sure(head) {
            return None;
        }
        // CSS escapes are decoded before the fetch.
        let url = decode_css_escapes(raw);
        self.judge(url.as_deref().unwrap_or(raw), Mode::AutoLoad)
    }

    /// The most severe verdict over the tags and CSS of an embedded HTML
    /// document (`srcdoc`). Nesting deeper than [`MAX_SRCDOC_DEPTH`] is
    /// flagged instead of parsed.
    fn judge_document(&self, doc: &str, depth: usize) -> Option<(String, DlpAction)> {
        if depth > MAX_SRCDOC_DEPTH {
            return Some((
                "frame documents nested too deeply to inspect".to_string(),
                self.actions.data,
            ));
        }
        let mut worst: Option<(String, DlpAction)> = None;
        let mut consider = |j: (String, DlpAction)| {
            if worst
                .as_ref()
                .is_none_or(|(_, w)| severity(j.1) > severity(*w))
            {
                worst = Some(j);
            }
        };
        let mut tags = TagFinder::new(doc);
        let mut pos = 0;
        while let Some(t) = tags.next_from(pos) {
            if let Some((_, j)) = self.judge_tag(&doc[t.name.clone()], &doc[t.attrs.clone()], depth)
            {
                consider(j);
            }
            pos = t.end;
        }
        let mut css = CssUrls::default();
        let mut pos = 0;
        while let Some((_, url)) = css.next(doc, pos) {
            if let Some(j) = self.judge_css(&doc[url.clone()]) {
                consider(j);
            }
            pos = url.end;
        }
        worst
    }
}

/// Byte length of the whitespace character at `i`, 0 when there is none.
/// Wider than CommonMark (space, tab, line ending): some renderers use the
/// `\s` of their regular expression engine, so form feed, vertical tab, the
/// separators U+001C..U+001F and the Unicode spaces count too.
fn ws_len(b: &[u8], i: usize) -> usize {
    match b[i] {
        b'\t'..=b'\r' | 0x1c..=b' ' => 1,
        0xC2 if matches!(b.get(i + 1), Some(0x85 | 0xA0)) => 2,
        0xE1 if b[i..].starts_with(&[0xE1, 0x9A, 0x80]) => 3,
        0xE2 => match (b.get(i + 1), b.get(i + 2)) {
            (Some(0x80), Some(0x80..=0x8A | 0xA8 | 0xA9 | 0xAF)) | (Some(0x81), Some(0x9F)) => 3,
            _ => 0,
        },
        0xE3 if b[i..].starts_with(&[0xE3, 0x80, 0x80]) => 3,
        0xEF if b[i..].starts_with(&[0xEF, 0xBB, 0xBF]) => 3,
        _ => 0,
    }
}

/// Whitespace that every renderer takes for whitespace.
fn is_plain_ws(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | b'\r')
}

/// `s` without the [`ws_len`] whitespace around it.
fn trim_ws(s: &str) -> &str {
    s.trim_matches(|c: char| {
        c.is_whitespace() || c == '\u{FEFF}' || ('\u{1c}'..='\u{1f}').contains(&c)
    })
}

/// `s` with the block quote markers of its continued lines removed, as the
/// renderer strips them before it reads the inline content.
pub(crate) fn strip_quote_markers(s: &str) -> std::borrow::Cow<'_, str> {
    if !s.contains('>') || !s.contains(['\n', '\r']) {
        return s.into();
    }
    let mut out = String::with_capacity(s.len());
    for (i, line) in s.split_inclusive(['\n', '\r']).enumerate() {
        let mut l = line;
        while let Some(rest) = l.trim_start_matches([' ', '\t']).strip_prefix('>') {
            if i == 0 {
                break;
            }
            l = rest.strip_prefix(' ').unwrap_or(rest);
        }
        out.push_str(l);
    }
    out.into()
}

/// `s` with its Markdown backslash escapes resolved (`\:` -> `:`); `None`
/// when it has none.
pub(crate) fn unescape_md(s: &str) -> Option<String> {
    if !s.contains('\\') {
        return None;
    }
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        match it.peek() {
            Some(n) if c == '\\' && n.is_ascii_punctuation() => out.extend(it.next()),
            _ => out.push(c),
        }
    }
    Some(out)
}

/// True when the destination starting like `s` is relative ([`classify`])
/// whatever text follows `s`, and in every reading the check uses (with and
/// without backslash escapes, `<`, quote markers).
fn relative_for_sure(s: &str) -> bool {
    starts_relative(s, false) && (!s.contains('\\') || starts_relative(s, true))
}

/// Longest scheme that is waited for.
const SCHEME_CHARS: usize = 64;

fn starts_relative(s: &str, unescape: bool) -> bool {
    let b = s.as_bytes();
    let mut i = usize::from(b.first() == Some(&b'<'));
    // What was read: nothing, a slash, or this many scheme characters.
    let mut slash = false;
    let mut scheme = 0usize;
    while i < b.len() {
        let mut c = b[i] as char;
        match b[i] {
            b'\\' => match b.get(i + 1) {
                None => return false,
                Some(n) if unescape && n.is_ascii_punctuation() => {
                    c = *n as char;
                    i += 2;
                }
                Some(_) => {
                    c = '/';
                    i += 1;
                }
            },
            b'&' => match crate::util::char_ref_at(s, i) {
                // It may go on: `&#10` is the start of `&#104;`.
                Some((_, end)) if end >= b.len() && b[end - 1] != b';' => return false,
                Some((ch, end)) => {
                    c = if ch == '\\' { '/' } else { ch };
                    i = end;
                }
                None if b.len() - i <= 12 => return false,
                None => i += 1,
            },
            b'\n' | b'\r' => {
                i += 1;
                while i < b.len() && matches!(b[i], b' ' | b'\t' | b'>') {
                    i += 1;
                }
                continue;
            }
            _ => {
                let w = ws_len(b, i);
                if w > 0 && scheme == 0 && !slash {
                    i += w;
                    continue;
                }
                i += 1;
            }
        }
        if (c as u32) < 0x20 || c == '\u{7f}' {
            continue;
        }
        if slash {
            return c != '/';
        }
        match c {
            ' ' | '\u{A0}' if scheme == 0 => {}
            '/' if scheme == 0 => slash = true,
            ':' => return scheme == 0,
            c if c.is_ascii_alphabetic()
                || scheme > 0 && (c.is_ascii_digit() || "+.-".contains(c)) =>
            {
                scheme += 1;
                if scheme > SCHEME_CHARS {
                    return true;
                }
            }
            _ => return true,
        }
    }
    false
}

/// What the text before a position means for the text after it. Kept over
/// the released part of a stream, so that a stream reads the rest of the
/// text as the whole text does.
#[derive(Debug, Clone, Copy)]
struct Carry {
    /// An odd number of backslashes is directly before.
    esc: bool,
    /// The line so far holds only blanks.
    blank: bool,
    /// The line so far holds only blanks and block quote markers.
    quote_blank: bool,
    /// Characters since a `[` that may open the label of a reference
    /// definition, when no bracket and no blank line followed it.
    label: Option<usize>,
}

impl Default for Carry {
    fn default() -> Self {
        Self {
            esc: false,
            blank: true,
            quote_blank: true,
            label: None,
        }
    }
}

impl Carry {
    /// Reads `text`, in which labels open at `defs`.
    fn feed(&mut self, text: &str, defs: &[usize]) {
        for (i, &c) in text.as_bytes().iter().enumerate() {
            let def = c == b'[' && defs.binary_search(&i).is_ok();
            self.step(c, def);
        }
    }

    /// Reads one byte; `def` when it is a `[` that opens a label.
    fn step(&mut self, c: u8, def: bool) {
        if c & 0xC0 != 0x80 {
            self.label = self.label.map(|n| n + 1);
        }
        match c {
            b'[' if !self.esc => self.label = def.then_some(0),
            b']' if !self.esc => self.label = None,
            b'\n' if self.blank => self.label = None,
            _ => {}
        }
        self.esc = c == b'\\' && !self.esc;
        let blank = c == b'\n' || matches!(c, b' ' | b'\t' | b'\r');
        self.blank = c == b'\n' || self.blank && blank;
        self.quote_blank = c == b'\n' || self.quote_blank && (blank || c == b'>');
    }
}

/// A run of whitespace, with the block quote markers of the lines that
/// start inside it.
#[derive(Debug)]
struct Run {
    start: usize,
    end: usize,
    /// Parentheses open at its start.
    depth: usize,
    /// Holds whitespace that is not whitespace for every renderer.
    wide: bool,
}

#[derive(Debug)]
struct Paren {
    at: usize,
    /// Parentheses open after it, itself included.
    depth: usize,
    /// The `)` that balances it, with no blank line between.
    close: Option<usize>,
}

/// A `[` that is not closed yet.
#[derive(Debug, Clone, Copy)]
struct Open {
    at: usize,
    image: bool,
    /// The nearest image bracket (`![`) open below this one.
    image_below: Option<usize>,
    /// The last code or tag delimiter before it.
    tick: Option<usize>,
}

/// A `]`.
#[derive(Debug, Clone, Copy)]
struct Close {
    at: usize,
    esc: bool,
    open: Option<Open>,
}

/// The `(` of a possible inline link.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Link {
    /// Start of the construct: its `[`, or `!` for an image; the `]` (or
    /// the `(`) when no bracket is found.
    start: usize,
    /// The `]`; the `(` itself when the gap before it is not looked through.
    close: usize,
    /// Index into [`Index::parens`].
    paren: usize,
    /// The `[`.
    open: Option<usize>,
    /// Read as an image: it is one, or no bracket says that it is not.
    image: bool,
}

/// A `"` (kind 0) or `'` (kind 1), also one after a backslash: not every
/// renderer has an escape for it.
#[derive(Debug, Clone, Copy)]
struct Quote {
    at: usize,
    kind: usize,
    /// Parentheses open there.
    depth: usize,
}

/// A quote character that can end a title, and the `)` right after it.
#[derive(Debug, Clone, Copy)]
struct TitleEnd {
    quote: usize,
    paren: usize,
}

/// The characters of a text that inline links are made of, collected in one
/// pass. Every link is then parsed with lookups here: text shared by many
/// `](` is not read again for each of them.
#[derive(Default)]
struct Index {
    runs: Vec<Run>,
    parens: Vec<Paren>,
    /// Unescaped `)`.
    closers: Vec<usize>,
    /// Unescaped `(` and `)`.
    any_parens: Vec<usize>,
    /// Unescaped `"` and `'`.
    quotes: [Vec<usize>; 2],
    any_quotes: Vec<Quote>,
    title_ends: [Vec<TitleEnd>; 2],
    /// Line endings that end a blank line, also one that holds only block
    /// quote markers: the end of a paragraph.
    blanks: Vec<usize>,
    links: Vec<Link>,
    /// `[` left open at the end.
    pending: Vec<Open>,
    /// The last `]`.
    last_close: Option<Close>,
    /// `[` where a reference definition can start.
    defs: Vec<usize>,
    /// `]` before a `:` that end a label longer than [`LABEL_CHARS`].
    long_labels: Vec<usize>,
}

/// The first element of the sorted `v` at or after `at`.
fn first_from(v: &[usize], at: usize) -> Option<usize> {
    v.get(v.partition_point(|&x| x < at)).copied()
}

/// What the gap before a possible `(` belongs to.
enum Gap {
    /// Follows the `]` at this offset.
    After(usize),
    /// At least [`GAP_CAP`] blanks: what is before them is not looked at.
    Long,
    None,
}

/// The `]` before the blanks (at most [`GAP_CAP`] bytes, with at most one
/// line ending) that end at `q`.
fn gap_before(b: &[u8], q: usize) -> Gap {
    let lo = q.saturating_sub(GAP_CAP);
    let mut j = q;
    while j > lo && matches!(b[j - 1], b' ' | b'\t') {
        j -= 1;
    }
    if j > 0 && b[j - 1] == b']' {
        return Gap::After(j - 1);
    }
    if q - j == GAP_CAP {
        return Gap::Long;
    }
    while j > lo && (is_plain_ws(b[j - 1]) || b[j - 1] == b'>') {
        j -= 1;
    }
    if j == q || j == 0 || b[j - 1] != b']' {
        return Gap::None;
    }
    let gap = &b[j..q];
    let nl = gap.iter().position(|&c| matches!(c, b'\n' | b'\r'));
    let Some(nl) = nl else {
        return Gap::None;
    };
    let rest = gap[nl..].strip_prefix(b"\r\n").unwrap_or(&gap[nl + 1..]);
    if gap[..nl].contains(&b'>') || rest.iter().any(|&c| matches!(c, b'\n' | b'\r')) {
        return Gap::None;
    }
    Gap::After(j - 1)
}

/// How the text ends that a link is looked for in.
#[derive(Debug, Clone, Copy, PartialEq)]
enum End {
    /// The paragraph (or the text) ends: what is open stays text.
    Paragraph,
    /// The bound of the inspection.
    Bound,
    /// More text can follow.
    Buffer,
}

impl End {
    /// The verdict on a construct that is still open there.
    fn unclosed(self) -> Dest {
        match self {
            End::Paragraph => Dest::No,
            End::Bound => Dest::TooLong,
            End::Buffer => Dest::Open,
        }
    }
}

#[derive(Debug, PartialEq)]
enum Dest {
    /// A link in some renderer, with the destinations the renderers read
    /// (the most severe one counts).
    Found {
        urls: Vec<(usize, usize)>,
        end: usize,
    },
    /// More text could still complete the construct.
    Open,
    /// Longer than the bounds of the inspection.
    TooLong,
    /// No renderer makes a link of it, or its destination is relative in
    /// every reading.
    No,
}

impl Index {
    /// Reads `buf` from `from` on; `carry` is the state there.
    fn new(buf: &str, from: usize, carry: Carry) -> Self {
        let b = buf.as_bytes();
        let mut ix = Self::default();
        if !b[from..].iter().any(|c| matches!(c, b'[' | b']' | b'(')) {
            return ix;
        }
        let mut st = carry;
        let mut open_parens: Vec<usize> = Vec::new();
        // The run being read, and whether it holds a line ending.
        let mut run: Option<(Run, bool)> = None;
        // The last character outside runs, when it is a quote.
        let mut quote: Option<(usize, usize)> = None;
        let mut tick: Option<usize> = None;
        let mut i = from;
        while i < b.len() {
            let c = b[i];
            let w = ws_len(b, i);
            if w > 0 || c == b'>' && run.as_ref().is_some_and(|r| r.1) {
                let (r, nl) = run.get_or_insert_with(|| {
                    let r = Run {
                        start: i,
                        end: i,
                        depth: open_parens.len(),
                        wide: false,
                    };
                    (r, false)
                });
                r.wide |= w > 0 && !is_plain_ws(c);
                *nl |= matches!(c, b'\n' | b'\r');
                if c == b'\n' {
                    if st.blank {
                        ix.pending.clear();
                    }
                    if st.quote_blank {
                        ix.blanks.push(i);
                        open_parens.clear();
                    }
                } else if c == b'>' {
                    tick = Some(i);
                }
                for k in 0..w.max(1) {
                    st.step(b[i + k], false);
                }
                i += w.max(1);
                continue;
            }
            if let Some((mut r, _)) = run.take() {
                r.end = i;
                ix.runs.push(r);
            }
            let prev_quote = quote.take();
            let mut def = false;
            match c {
                b'`' | b'<' | b'>' => tick = Some(i),
                b'"' | b'\'' => {
                    let t = usize::from(c == b'\'');
                    if !st.esc {
                        ix.quotes[t].push(i);
                    }
                    ix.any_quotes.push(Quote {
                        at: i,
                        kind: t,
                        depth: open_parens.len(),
                    });
                    quote = Some((t, i));
                }
                b'[' if !st.esc => {
                    def = refdef_line_start(b, i);
                    if def {
                        ix.defs.push(i);
                    }
                    let below = ix.pending.last();
                    ix.pending.push(Open {
                        at: i,
                        image: i > 0 && b[i - 1] == b'!',
                        image_below: below.and_then(|o| {
                            if o.image {
                                Some(o.at)
                            } else {
                                o.image_below
                            }
                        }),
                        tick,
                    });
                }
                b']' => {
                    if !st.esc
                        && st.label.is_some_and(|n| n > LABEL_CHARS)
                        && matches!(b.get(i + 1), None | Some(b':'))
                    {
                        ix.long_labels.push(i);
                    }
                    let open = if st.esc {
                        ix.pending.last().copied()
                    } else {
                        ix.pending.pop()
                    };
                    ix.last_close = Some(Close {
                        at: i,
                        esc: st.esc,
                        open: open.and_then(|o| Self::bracket(o, i, tick)),
                    });
                }
                b'(' if !st.esc => {
                    ix.any_parens.push(i);
                    open_parens.push(ix.parens.len());
                    ix.link_at(b, i, from);
                    ix.parens.push(Paren {
                        at: i,
                        depth: open_parens.len(),
                        close: None,
                    });
                }
                b')' if !st.esc => {
                    ix.any_parens.push(i);
                    ix.closers.push(i);
                    if let Some(p) = open_parens.pop() {
                        ix.parens[p].close = Some(i);
                    }
                    if let Some((t, q)) = prev_quote {
                        ix.title_ends[t].push(TitleEnd { quote: q, paren: i });
                    }
                }
                _ => {}
            }
            st.step(c, def);
            i += 1;
        }
        if let Some((mut r, _)) = run {
            r.end = b.len();
            ix.runs.push(r);
        }
        ix
    }

    /// The bracket that the `]` at `close` ends, given the innermost open
    /// one: within [`TEXT_BYTES`], and the image bracket around it when the
    /// innermost one may be literal text (inside inline code or a tag).
    fn bracket(o: Open, close: usize, tick: Option<usize>) -> Option<Open> {
        let near = |at: usize| close - at <= TEXT_BYTES;
        if let Some(outer) = o.image_below.filter(|&at| !o.image && near(at)) {
            if o.tick > Some(outer) && tick > Some(o.at) {
                return Some(Open {
                    at: outer,
                    image: true,
                    ..o
                });
            }
        }
        near(o.at).then_some(o)
    }

    /// Records the `(` at `q` when it can be the one of an inline link.
    fn link_at(&mut self, b: &[u8], q: usize, from: usize) {
        let paren = self.parens.len();
        let unknown = |at: usize| Link {
            start: at,
            close: at,
            paren,
            open: None,
            image: true,
        };
        let link = match gap_before(b, q) {
            Gap::None => return,
            Gap::Long => unknown(q),
            Gap::After(p) if p < from => unknown(q),
            Gap::After(p) => match self.last_close.filter(|c| c.at == p) {
                Some(c) => Link {
                    image: c.open.map_or(!c.esc, |o| o.image),
                    start: c.start().max(from),
                    open: c.open.map(|o| o.at),
                    ..unknown(p)
                },
                None => unknown(p),
            },
        };
        self.links.push(link);
    }

    /// The whitespace run that starts at `at`.
    fn run_at(&self, at: usize) -> Option<&Run> {
        let r = self.runs.get(self.runs.partition_point(|r| r.start < at))?;
        (r.start == at).then_some(r)
    }

    /// Parses `( destination [title] )` of `link`. `limit` bounds the text
    /// looked at; `last` when no text follows `buf`.
    ///
    /// The result depends only on the text up to the point where it is
    /// decided, so a stream decides as the whole text does: the paragraph
    /// ends, the bound is reached, or the construct closes.
    fn parse(&self, buf: &str, link: &Link, limit: usize, last: bool) -> Dest {
        let b = buf.as_bytes();
        let paren = &self.parens[link.paren];
        let i = paren.at + 1;
        let bound = limit.min(i + PART_CAP).max(i);
        let (e, end) = match first_from(&self.blanks, i) {
            Some(p) if p < bound => (p, End::Paragraph),
            _ if b.len() >= bound => (bound, End::Bound),
            _ if last => (b.len(), End::Paragraph),
            _ => (b.len(), End::Buffer),
        };
        let skip = |at: usize| self.run_at(at).map_or(at, |r| r.end);
        let k = skip(i);
        if k >= e {
            return end.unclosed();
        }
        if b[k] == b')' || relative_for_sure(&buf[k..floor_boundary(buf, e)]) {
            return Dest::No;
        }
        let balanced = paren.close.filter(|&m| m < e);
        let angle = b[k] == b'<';
        // Text that decides between the readings is still to come.
        let mut waiting = false;
        let mut overlong = false;
        // The destination, and whether CommonMark takes it.
        let mut dest: Option<(usize, usize, bool)> = None;
        let after;
        if angle {
            let mut m = k + 1;
            let mut esc = false;
            let close = loop {
                if m - k > URL_CAP + 1 {
                    break None;
                }
                if m >= e {
                    waiting = true;
                    break None;
                }
                match b[m] {
                    b'>' if !esc => break Some(m),
                    b'\n' => break None,
                    b'<' if !esc => break None,
                    c => esc = c == b'\\' && !esc,
                }
                m += 1;
            };
            overlong = close.is_none() && m - k > URL_CAP + 1;
            if let Some(m) = close {
                dest = Some((k + 1, m, true));
            }
            after = close.map(|m| m + 1);
        } else {
            let run = self.runs.get(self.runs.partition_point(|r| r.start < k));
            let run = run.filter(|r| r.start < e);
            let stop = match (run, balanced) {
                (Some(r), Some(m)) => Some(r.start.min(m)),
                (Some(r), None) => Some(r.start),
                (None, m) => m,
            };
            if stop.unwrap_or(e) - k > URL_CAP {
                return Dest::TooLong;
            }
            if let Some(m) = stop.filter(|_| stop == balanced) {
                return Dest::Found {
                    urls: vec![(k, m)],
                    end: m + 1,
                };
            }
            let strict = run.is_some_and(|r| r.depth == paren.depth);
            dest = stop.map(|m| (k, m, strict));
            after = stop;
        }
        // Strict reading: the destination, whitespace and a title, `)`.
        let mut strict: Option<usize> = None;
        if let Some(after) = after {
            let sep = self.run_at(after);
            let k2 = sep.map_or(after, |r| r.end);
            let plain = sep.is_none_or(|r| !r.wide);
            let next = if k2 < e { b[k2] } else { 0 };
            let title = match next {
                _ if sep.is_none() && !angle => None,
                b'"' => Some(&self.quotes[0]),
                b'\'' => Some(&self.quotes[1]),
                b'(' => Some(&self.closers),
                _ => None,
            };
            if k2 >= e {
                waiting = true;
            } else if next == b')' {
                strict = Some(k2);
            } else if let Some(ends) = title {
                let close = first_from(ends, k2 + 1).filter(|&c| c < e);
                let k3 = close.map(|c| skip(c + 1));
                match k3 {
                    Some(k3) if k3 < e && b[k3] == b')' => strict = Some(k3),
                    Some(k3) if k3 < e => {}
                    _ => waiting = true,
                }
            }
            if let (Some(p), Some((us, ue, true))) = (strict, dest) {
                let mut urls = vec![(us, ue)];
                if k2 != p && (!plain || next == b'(') {
                    // Other renderers take the title, or what follows a
                    // space that is not one for them, as part of the URL.
                    urls.push((k, p));
                }
                return Dest::Found { urls, end: p + 1 };
            }
        }
        if end == End::Buffer && (waiting || balanced.is_none()) {
            return Dest::Open;
        }
        // Lenient readings: everything up to the `)` that balances the `(`;
        // a destination with an unbalanced `(`; a destination before a
        // quote. A destination alone is not enough.
        let unclosed = if overlong {
            Dest::TooLong
        } else {
            end.unclosed()
        };
        let mut urls = Vec::new();
        let mut until = 0;
        if let Some(p) = strict {
            until = p + 1;
        }
        if let Some(m) = balanced {
            urls.push((k, m));
            until = until.max(m + 1);
        } else if strict.is_none() {
            // Showdown: the first `)`, when no whitespace is before it.
            let run = self.runs.get(self.runs.partition_point(|r| r.start < k));
            let word = run.map_or(e, |r| r.start.min(e));
            if let Some(m) = first_from(&self.closers, k).filter(|&m| m < word) {
                urls.push((k, m));
                until = m + 1;
            }
            let quote = self.any_quotes.partition_point(|q| q.at < k);
            if let Some(quote) = self.any_quotes.get(quote).filter(|q| q.at < e) {
                let ends = &self.title_ends[quote.kind];
                let title = ends.get(ends.partition_point(|c| c.quote <= quote.at));
                if let Some(title) = title.filter(|c| c.paren < e) {
                    urls.push((k, quote.at));
                    until = until.max(title.paren + 1);
                }
                // Python-Markdown: without such a title, the link ends at
                // the next parentheses, of either kind, after the quote;
                // the URL goes on to the end of the paragraph after a `(`.
                let next = self.any_parens.partition_point(|&p| p < quote.at);
                let next = (next + quote.depth).saturating_sub(paren.depth);
                if let Some(&p) = self.any_parens.get(next).filter(|&&p| p < e) {
                    let stop = match b[p] {
                        b')' => p,
                        _ => k + buf[k..floor_boundary(buf, e)].trim_end().len(),
                    };
                    urls.push((k, stop));
                    until = until.max(stop).max(p + 1);
                }
            }
            if urls.is_empty() {
                return unclosed;
            }
        }
        urls.extend(dest.map(|(us, ue, _)| (us, ue)));
        Dest::Found { urls, end: until }
    }
}

impl Close {
    /// Where a link with this `]` starts.
    fn start(&self) -> usize {
        self.open
            .map_or(self.at, |o| if o.image { o.at - 1 } else { o.at })
    }
}

/// `at`, or the char boundary before it.
fn floor_boundary(buf: &str, mut at: usize) -> usize {
    while !buf.is_char_boundary(at) {
        at -= 1;
    }
    at
}

/// Most chars of a link label (CommonMark).
const LABEL_CHARS: usize = 999;
/// Most blanks (and block quote markers of a continuation line) between
/// `[label]:` and its destination that are inspected; a longer gap is
/// flagged instead of parsed (it would outgrow the streaming window).
const REF_GAP: usize = 256;
/// Bytes of a reference definition held while it may still grow: a label
/// of [`LABEL_CHARS`] 4-byte chars, `]:`, the gap and the destination.
const REF_WINDOW: usize = LABEL_CHARS * 4 + 2 + REF_GAP + URL_CAP + 8;
/// Most bytes looked at before a `[` for what a reference definition can
/// follow on its line; a longer prefix of such characters counts as one.
const REF_PREFIX: usize = 128;

/// Only what may precede a reference definition is in front of byte `o` on
/// its line: up to 3 blanks of indent, or blanks with block quote markers
/// (`>`) and list markers (`-`, `+`, `*`, `1.`, `1)`, each followed by a
/// blank). Definitions inside block quotes and list items are global, so
/// `![x][ref]` anywhere can load them. Walks back at most over that prefix.
fn refdef_line_start(b: &[u8], o: usize) -> bool {
    let mut st = o;
    while st > 0
        && matches!(
            b[st - 1],
            b' ' | b'\t' | b'>' | b'-' | b'+' | b'*' | b'.' | b')' | b'0'..=b'9'
        )
    {
        st -= 1;
        if o - st > REF_PREFIX {
            return true;
        }
    }
    if st > 0 && !matches!(b[st - 1], b'\n' | b'\r') {
        return false;
    }
    let seg = &b[st..o];
    let mut marker = false;
    let mut i = 0;
    let blank = |c: Option<&u8>| c.is_some_and(|c| matches!(c, b' ' | b'\t'));
    while i < seg.len() {
        match seg[i] {
            b' ' | b'\t' => i += 1,
            b'>' => {
                marker = true;
                i += 1;
            }
            b'-' | b'+' | b'*' if blank(seg.get(i + 1)) => {
                marker = true;
                i += 2;
            }
            b'0'..=b'9' => {
                let d = i;
                while seg.get(i).is_some_and(u8::is_ascii_digit) {
                    i += 1;
                }
                if i - d > 9 || !matches!(seg.get(i), Some(b'.' | b')')) || !blank(seg.get(i + 1)) {
                    return false;
                }
                marker = true;
                i += 2;
            }
            _ => return false,
        }
    }
    marker || seg.len() <= 3
}

/// A reference definition `[label]: destination` starting at `s`.
#[derive(Debug, PartialEq)]
enum RefDef {
    /// Destination at `us..ue` (at most [`URL_CAP`] bytes are judged); the
    /// definition ends at `end`.
    Found {
        us: usize,
        ue: usize,
        end: usize,
    },
    /// The gap before the destination is longer than [`REF_GAP`]; it ends
    /// at the given offset.
    GapTooLong(usize),
    /// More text could still make it one.
    Open,
    No,
}

/// Parses a reference definition at the `[` at `s` (CommonMark: a label of
/// at most [`LABEL_CHARS`] chars with backslash escapes and line breaks but
/// no blank line and no unescaped bracket, `:`, blanks with up to one line
/// break, then the destination). A longer label is found from its `]`
/// ([`Index::long_labels`]).
fn refdef_at(buf: &str, s: usize, last: bool) -> RefDef {
    let b = buf.as_bytes();
    let mut st = Carry {
        blank: false,
        ..Carry::default()
    };
    let mut chars = 0usize;
    for (i, &c) in b.iter().enumerate().skip(s + 1) {
        match c {
            b']' if !st.esc && i == s + 1 => return RefDef::No,
            b']' if !st.esc => return refdef_dest(buf, i, last),
            b'[' if !st.esc => return RefDef::No,
            b'\n' if st.blank => return RefDef::No,
            _ => {}
        }
        if c & 0xC0 != 0x80 {
            chars += 1;
            if chars > LABEL_CHARS {
                return RefDef::No;
            }
        }
        st.step(c, false);
    }
    RefDef::Open
}

/// Parses `: destination` of a reference definition whose label ends with
/// the `]` at `close`: `<dest>` (blanks allowed), or a destination up to
/// the next blank, which is also how some renderers read a `<` that is
/// never closed on its line. `last` when no text follows `buf`.
fn refdef_dest(buf: &str, close: usize, last: bool) -> RefDef {
    let b = buf.as_bytes();
    let n = b.len();
    if close + 1 >= n {
        return RefDef::Open;
    }
    if b[close + 1] != b':' {
        return RefDef::No;
    }
    // A gap longer than the streaming window is flagged as soon as it is
    // seen, whatever follows: waiting for its end could not be bounded, and
    // the verdict must not depend on how the stream was chunked.
    let gap = close + 2;
    let mut k = gap;
    let mut newline = false;
    while k < n {
        let w = ws_len(b, k);
        match b[k] {
            b'\n' if newline => return RefDef::No,
            b'\n' => newline = true,
            b'>' if newline => {}
            _ if w > 0 => {}
            _ => break,
        }
        k += w.max(1);
        if k - gap > REF_GAP {
            return RefDef::GapTooLong(k);
        }
    }
    if k >= n {
        return RefDef::Open;
    }
    let mut us = k;
    if b[k] == b'<' {
        us = k + 1;
        let mut esc = false;
        let mut m = us;
        while m - us <= URL_CAP {
            if m >= n && last {
                break;
            }
            if m >= n {
                return RefDef::Open;
            }
            match b[m] {
                b'>' if !esc => {
                    return RefDef::Found {
                        us,
                        ue: m,
                        end: m + 1,
                    }
                }
                b'<' if !esc => break,
                b'\n' => break,
                c => esc = c == b'\\' && !esc,
            }
            m += 1;
        }
    }
    let mut m = us;
    while m < n && !is_plain_ws(b[m]) && m - us <= URL_CAP {
        m += 1;
    }
    let ue = cap_end(buf, us, m);
    RefDef::Found { us, ue, end: ue }
}

/// `end`, or the last char boundary within [`URL_CAP`] bytes of `start`.
fn cap_end(buf: &str, start: usize, end: usize) -> usize {
    if end - start <= URL_CAP {
        return end;
    }
    let mut e = start + URL_CAP;
    while !buf.is_char_boundary(e) {
        e -= 1;
    }
    e
}

/// The `<` at `s` starts an autolink, or a tag with an attribute in the next
/// [`TAG_CAP`] bytes: not the `<` of a comparison (`i<n;`). `eq` is the next
/// `=`.
fn has_attributes(b: &[u8], s: usize, eq: Option<usize>) -> bool {
    let name = b[s + 1..].iter().take(33);
    let name = name.take_while(|c| c.is_ascii_alphanumeric() || matches!(c, b':' | b'-'));
    let after = s + 1 + name.count();
    let blank = |c: &u8| is_plain_ws(*c) || matches!(c, b'/' | 0x0c);
    let name = &b[s + 1..after];
    name.eq_ignore_ascii_case(b"https:")
        || name.eq_ignore_ascii_case(b"http:")
        || b.get(after).is_some_and(blank) && eq.is_some_and(|eq| eq < s + TAG_CAP)
}

/// How long the unclosed tag at `s` is waited for; a longer one is read
/// attribute by attribute ([`tags`]).
fn tag_cap(b: &[u8], s: usize, eq: Option<usize>) -> usize {
    if has_attributes(b, s, eq) {
        HOLD
    } else {
        TAG_CAP
    }
}

/// The tag is no longer than what is held for it: it is judged as a whole.
pub(crate) fn tag_closes_in_time(buf: &str, t: &Tag) -> bool {
    let b = buf.as_bytes();
    let eq = b[t.start..t.end].iter().position(|&c| c == b'=');
    t.end - t.start <= tag_cap(b, t.start, eq.map(|k| t.start + k))
}

/// Starts of the Markdown constructs that text after `buf` may still
/// complete, other than inline links whose `(` was seen.
fn open_brackets(buf: &str, ix: &Index) -> Vec<usize> {
    let n = buf.len();
    // `[text`, and `[text]` with the gap before a possible `(`
    let mut out: Vec<usize> = ix
        .pending
        .iter()
        .filter(|o| n - o.at <= TEXT_BYTES + 1)
        .map(|o| if o.image { o.at - 1 } else { o.at })
        .collect();
    if let (Some(c), Gap::After(p)) = (&ix.last_close, gap_before(buf.as_bytes(), n)) {
        if c.at == p {
            out.push(c.start());
        }
    }
    out.extend(open_defs(buf, ix));
    out
}

/// Starts of the reference definitions that may still grow (a destination
/// touching the end of the buffer can get longer).
fn open_defs(buf: &str, ix: &Index) -> Vec<usize> {
    let n = buf.len();
    let mut out = Vec::new();
    let defs = ix.defs.iter().filter(|&&s| n - s <= REF_WINDOW);
    let defs = defs.map(|&s| (s, refdef_at(buf, s, false)));
    let long = ix.long_labels.iter().filter(|&&p| n - p <= REF_WINDOW);
    let long = long.map(|&p| (p, refdef_dest(buf, p, false)));
    for (s, d) in defs.chain(long) {
        match d {
            RefDef::Open => out.push(s),
            RefDef::Found { ue, end, .. } if ue >= n || end >= n => out.push(s),
            _ => {}
        }
    }
    out
}

/// Where a Markdown link, image or reference definition points to.
#[derive(Debug)]
pub(crate) struct Destination {
    /// The `(` of the link, the `[` of the definition.
    pub start: usize,
    /// The destination, as the renderers read it (they can differ).
    pub urls: Vec<(usize, usize)>,
    /// The end of the text this depends on.
    pub end: usize,
    /// Longer than the bounds of the inspection: `urls` is its first part.
    pub cut: bool,
}

/// Reads the destinations of the Markdown links in a stream, for a check of
/// another kind: the same ones that the link check judges.
#[derive(Default)]
pub(crate) struct Destinations {
    carry: Carry,
    defs: Vec<usize>,
}

impl Destinations {
    /// Text before the first byte not released that a scan needs.
    pub const CONTEXT: usize = GAP_CAP + 4;

    /// The destinations in `buf` from `from` on, and the starts of those
    /// that more text can complete. `last` when no text follows.
    pub fn read(&mut self, buf: &str, from: usize, last: bool) -> (Vec<Destination>, Vec<usize>) {
        let ix = Index::new(buf, from, self.carry);
        self.defs = ix.defs.iter().map(|s| s - from).collect();
        let (mut out, mut open) = (Vec::new(), Vec::new());
        for l in &ix.links {
            let paren = ix.parens[l.paren].at;
            match ix.parse(buf, l, usize::MAX, last) {
                Dest::Found { urls, end } => out.push(Destination {
                    start: paren,
                    urls,
                    end,
                    cut: false,
                }),
                Dest::TooLong => {
                    let end = floor_boundary(buf, buf.len().min(paren + 1 + URL_CAP));
                    let start = ix.run_at(paren + 1).map_or(paren + 1, |r| r.end);
                    out.push(Destination {
                        start: paren,
                        urls: vec![(start.min(end), end)],
                        end,
                        cut: true,
                    });
                }
                Dest::Open => open.push(paren),
                Dest::No => {}
            }
        }
        let defs = ix.defs.iter().map(|&s| (s, refdef_at(buf, s, last)));
        let long = ix.long_labels.iter();
        let long = long.map(|&p| (p, refdef_dest(buf, p, last)));
        for (start, def) in defs.chain(long) {
            if let RefDef::Found { us, ue, end } = def {
                out.push(Destination {
                    start,
                    urls: vec![(us, ue)],
                    end,
                    cut: false,
                });
            }
        }
        if !last {
            open.extend(open_defs(buf, &ix));
        }
        (out, open)
    }

    /// To be called with the text released after each scan.
    pub fn released(&mut self, text: &str) {
        self.carry.feed(text, &self.defs);
    }
}

/// The text of a hit that is certain to be held, so also the text of the
/// constructs that start in it. They must be decided [`HOLD`] bytes after
/// its start: holding on would add up.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Cover {
    start: usize,
    end: usize,
    blocks: bool,
}

impl Cover {
    fn holds(&self, at: usize) -> bool {
        self.start < at && at < self.end
    }

    fn deadline(&self) -> usize {
        self.start + HOLD
    }
}

/// The hits of HTML tags, CSS `url()` / `@import` and mermaid `click`, in
/// order for each of the three, found when they are asked for.
struct Others<'a> {
    buf: &'a str,
    markers: &'a QuoteMarkers,
    tags: TagFinder<'a>,
    caps: TagCaps,
    /// The tags that are longer than what is held for them.
    long: TagReader<'a>,
    /// The first tag, or part of one, that is not decided.
    open: Option<usize>,
    css: CssUrls,
    /// Start and end of the CSS and mermaid matches seen, hits or not.
    urls: Vec<(usize, usize)>,
    /// The next hit of each kind.
    next: [Option<Hit>; 3],
}

impl<'a> Others<'a> {
    fn new(
        scanner: &ExfilScanner,
        buf: &'a str,
        from: usize,
        markers: &'a QuoteMarkers,
        last: bool,
    ) -> Self {
        let mut o = Self {
            buf,
            markers,
            tags: TagFinder::with_markers(buf, markers),
            caps: TagCaps::new(),
            long: TagReader::new(&scanner.tags, buf, from, markers, last),
            open: None,
            css: CssUrls::default(),
            urls: Vec::new(),
            next: [None, None, None],
        };
        for kind in 0..3 {
            o.next[kind] = o.find(scanner, kind, from);
        }
        o
    }

    /// The kind whose next hit starts first.
    fn first(&self) -> Option<(usize, usize)> {
        let starts = self.next.iter().enumerate();
        let starts = starts.filter_map(|(kind, h)| h.as_ref().map(|h| (h.start, kind)));
        starts.min()
    }

    /// Takes the next hit of `kind`. What is inside a hit is not looked for;
    /// a hit that starts inside another one, `cover`, does not count after
    /// that, nor does a tag that closes after the deadline there.
    fn take(&mut self, scanner: &ExfilScanner, kind: usize, cover: Option<Cover>) -> Option<Hit> {
        let h = self.next[kind].take()?;
        let cover = cover.filter(|c| c.holds(h.start));
        let late = |c: Cover| kind == 0 && h.start < c.deadline() && h.end > c.deadline();
        let late = cover.is_some_and(late);
        let pos = match cover {
            _ if late => h.start + 1,
            Some(c) => h.end.min(c.end),
            None => h.end,
        };
        self.next[kind] = self.find(scanner, kind, pos);
        (!late).then_some(h)
    }

    /// The next hit in a long tag that starts before `limit`.
    fn long_hit(
        &mut self,
        scanner: &ExfilScanner,
        limit: usize,
        cover: Option<Cover>,
    ) -> Option<Hit> {
        loop {
            match self.long.next(&mut self.tags, limit, cover) {
                Next::Part(p) => {
                    let h = scanner.part_hit(self.buf, self.markers, &p);
                    if h.is_some() {
                        return h;
                    }
                }
                Next::Open(at) => {
                    self.open = Some(at);
                    return None;
                }
                Next::Done => return None,
            }
        }
    }

    fn find(&mut self, scanner: &ExfilScanner, kind: usize, pos: usize) -> Option<Hit> {
        match kind {
            0 => self.find_tag(scanner, pos),
            1 => self.find_css(scanner, pos),
            _ => self.find_mermaid(scanner, pos),
        }
    }

    fn find_tag(&mut self, scanner: &ExfilScanner, mut pos: usize) -> Option<Hit> {
        let buf = self.buf;
        if !buf[pos..].contains('>') {
            return None;
        }
        while let Some(t) = self.tags.next_from(pos) {
            if t.end - t.start <= self.caps.at(buf.as_bytes(), t.start) {
                if let Some(h) = scanner.tag_hit(buf, self.markers, &t) {
                    return Some(h);
                }
            }
            pos = t.start + 1;
        }
        None
    }

    fn find_css(&mut self, scanner: &ExfilScanner, mut pos: usize) -> Option<Hit> {
        while let Some((s, url)) = self.css.next(self.buf, pos) {
            self.urls.push((s, url.end));
            if let Some(j) = scanner.judge_css(&self.buf[url.clone()]) {
                return Some(scanner.hit(RULE_CSS_URL, s, url.end, &j, ""));
            }
            pos = after_char(self.buf, s);
        }
        None
    }

    fn find_mermaid(&mut self, scanner: &ExfilScanner, mut pos: usize) -> Option<Hit> {
        while let Some(c) = res().mermaid.captures_at(self.buf, pos) {
            let m = c.get(0)?;
            self.urls.push((m.start(), m.end()));
            if let Some(j) = scanner.judge(c.get(1)?.as_str(), Mode::Link) {
                return Some(scanner.hit(RULE_MERMAID, m.start(), m.end(), &j, ""));
            }
            pos = after_char(self.buf, m.start());
        }
        None
    }
}

impl ExfilScanner {
    /// The verdict on the destination of a Markdown link or definition
    /// (`raw` as written), read with and without its backslash escapes.
    fn judge_dest(&self, raw: &str, mode: Mode) -> Option<(String, DlpAction)> {
        let raw = trim_ws(raw);
        let inner = raw
            .strip_prefix('<')
            .map_or(raw, |r| r.strip_suffix('>').unwrap_or(r));
        let text = strip_quote_markers(inner);
        let plain = self.judge(&text, mode);
        let unescaped = unescape_md(&text).and_then(|t| self.judge(&t, mode));
        worst(plain, unescaped)
    }

    fn oversized(&self, s: usize, e: usize, repl: &str) -> Hit {
        let why = (
            "markdown URL longer than the inspection window".to_string(),
            self.actions.data,
        );
        self.hit(RULE_OVERSIZED, s, e, &why, repl)
    }

    /// The hit of the inline link `l` read as `urls`, up to `end`.
    fn link_hit(&self, buf: &str, l: &Link, urls: &[(usize, usize)], end: usize) -> Option<Hit> {
        let mode = if l.image { Mode::AutoLoad } else { Mode::Link };
        let judged = urls
            .iter()
            .map(|&(us, ue)| self.judge_dest(&buf[us..ue], mode))
            .fold(None, worst)?;
        let (rule, repl) = if l.image {
            (RULE_MD_IMAGE, "[image removed]")
        } else {
            // links keep their text; nested constructs are dropped with it
            let text = l.open.map_or("", |o| &buf[o + 1..l.close]);
            let nested = text.contains("](") || text.contains("][");
            (RULE_MD_LINK, if nested { "" } else { text })
        };
        Some(self.hit(rule, l.start, end, &judged, repl))
    }

    /// Reads the hits of all checks in the order of the text: `defs` (those
    /// of the reference definitions), `others` and the inline links and
    /// images. The result is the hits, the covers they make, and the starts
    /// of the links still open.
    fn sweep(
        &mut self,
        buf: &str,
        from: usize,
        ix: &Index,
        defs: Vec<Hit>,
        others: &mut Others,
        last: bool,
    ) -> (Vec<Hit>, Vec<Cover>, Vec<usize>) {
        enum Item {
            Hit(Hit),
            Link(Link),
        }
        let mut decided = std::mem::take(&mut self.decided);
        let links = ix.links.iter().filter(|l| {
            let q = ix.parens[l.paren].at - from;
            decided.binary_search_by_key(&q, |d| d.paren).is_err()
        });
        let links = links.map(|&l| (l.start, Item::Link(l)));
        let mut items: Vec<(usize, Item)> = defs
            .into_iter()
            .map(|h| (h.start, Item::Hit(h)))
            .chain(links)
            .collect();
        items.sort_by_key(|(s, _)| *s);
        let mut items = items.into_iter().peekable();
        // Links that lost their bracket start later than they did.
        let mut moved: BinaryHeap<Reverse<(usize, usize)>> = BinaryHeap::new();
        let mut hits: Vec<Hit> = Vec::new();
        let mut covers: Vec<Cover> = Vec::new();
        let mut open = Vec::new();
        loop {
            let cover = covers.last().copied();
            let next = items.peek().map_or(usize::MAX, |(s, _)| *s);
            let other = others.first().unwrap_or((usize::MAX, 0));
            let lost = moved.peek().map_or(usize::MAX, |Reverse((s, _))| *s);
            let long = others.long_hit(self, next.min(other.0).min(lost), cover);
            let item = match moved.peek() {
                _ if long.is_some() => match long {
                    Some(h) => Item::Hit(h),
                    None => continue,
                },
                Some(Reverse((s, paren))) if *s < next.min(other.0) => {
                    let (start, paren) = (*s, *paren);
                    moved.pop();
                    Item::Link(Link {
                        start,
                        close: start,
                        paren,
                        open: None,
                        image: true,
                    })
                }
                _ if other.0 < next => match others.take(self, other.1, cover) {
                    Some(h) => Item::Hit(h),
                    None => continue,
                },
                _ => match items.next() {
                    Some((_, item)) => item,
                    None => break,
                },
            };
            let hit = match item {
                Item::Hit(h) => Some(h),
                Item::Link(l) => {
                    let cover = cover.filter(|c| c.holds(l.start));
                    if cover.is_some_and(|c| c.blocks) {
                        continue;
                    }
                    let limit = cover.map_or(usize::MAX, |c| c.deadline());
                    if l.start < l.close && ix.parens[l.paren].at >= limit {
                        moved.push(Reverse((l.close, l.paren)));
                        continue;
                    }
                    let dest = ix.parse(buf, &l, limit, last);
                    let q = ix.parens[l.paren].at;
                    // The hit of a link that is too long starts at its `]`.
                    let start = if dest == Dest::TooLong {
                        l.close
                    } else {
                        l.start
                    };
                    if dest != Dest::Open {
                        decided.push(Decided {
                            start: start.checked_sub(from),
                            paren: q - from,
                        });
                    }
                    match dest {
                        Dest::Found { urls, end } => self.link_hit(buf, &l, &urls, end),
                        Dest::TooLong => {
                            let repl = if buf[l.close..].starts_with(']') {
                                "]\\("
                            } else {
                                "\\("
                            };
                            Some(self.oversized(l.close, q + 1, repl))
                        }
                        Dest::Open => {
                            open.push(l.start);
                            None
                        }
                        Dest::No => None,
                    }
                }
            };
            if let Some(h) = hit {
                let blocks = self.rendered && h.act == Act::Block;
                if cover.is_none_or(|c| h.start >= c.end) {
                    covers.push(Cover {
                        start: h.start,
                        end: h.end,
                        blocks,
                    });
                }
                hits.push(h);
                if blocks {
                    // The response stops here.
                    break;
                }
            }
        }
        decided.sort_unstable_by_key(|d| d.paren);
        self.decided = decided;
        (hits, covers, open)
    }

    /// Definitions and CSS values that start inside the hit of `cover` and
    /// are not decided at its deadline.
    fn undecided(&self, cover: &Cover, ix: &Index, others: &Others) -> Option<Hit> {
        let buf = others.buf;
        let d = cover.deadline();
        if d > buf.len() || cover.blocks {
            return None;
        }
        // A definition may be longer than that.
        let until = cover.end.min(d);
        let inside = |v: &[usize]| -> Vec<usize> {
            let a = v.partition_point(|&s| s <= cover.start);
            let z = v.partition_point(|&s| s < until);
            v[a..z].to_vec()
        };
        let def = |r: RefDef| match r {
            RefDef::Found { end, .. } | RefDef::GapTooLong(end) => end > d,
            RefDef::Open => true,
            RefDef::No => false,
        };
        let defs = inside(&ix.defs)
            .into_iter()
            .find(|&s| def(refdef_at(buf, s, false)));
        let long = inside(&ix.long_labels)
            .into_iter()
            .find(|&p| def(refdef_dest(buf, p, false)));
        let urls = others.urls.iter();
        let url = urls.filter(|(s, e)| cover.holds(*s) && *s < until && *e > d);
        let first = [defs, long, url.map(|u| u.0).min()]
            .into_iter()
            .flatten()
            .min()?;
        Some(self.oversized(first, first + 1, ""))
    }
}

/// The more severe of two verdicts, the first one when they are equal.
fn worst(
    a: Option<(String, DlpAction)>,
    b: Option<(String, DlpAction)>,
) -> Option<(String, DlpAction)> {
    match (&a, &b) {
        (Some((_, x)), Some((_, y))) if severity(*y) > severity(*x) => b,
        (None, _) => b,
        _ => a,
    }
}

impl Scanner for ExfilScanner {
    fn holdback(&self) -> usize {
        96
    }

    /// As far back as a decision looks: the gap before a `(`, the prefix of
    /// a reference definition.
    fn context(&self) -> usize {
        GAP_CAP + 4
    }

    fn released(&mut self, text: &str) {
        self.lines.feed(text);
        self.tags.released(text);
        self.carry.feed(text, &self.defs);
        self.decided.retain_mut(|d| {
            d.start = d.start.and_then(|s| s.checked_sub(text.len()));
            let ahead = d.paren.checked_sub(text.len());
            d.paren = ahead.unwrap_or(0);
            d.start.is_none() && ahead.is_some()
        });
    }

    fn scan(&mut self, buf: &str, from: usize, final_: bool) -> Scan {
        let mut hits: Vec<Hit> = Vec::new();
        let ix = Index::new(buf, from, self.carry);
        self.defs = ix.defs.iter().map(|s| s - from).collect();

        // reference definitions (where a block starts, also inside block
        // quotes and list items): every definition for a non-allow-listed
        // host may be pulled in by `![x][ref]` -> auto-load
        let defs = ix.defs.iter().map(|&s| (s, refdef_at(buf, s, final_)));
        let long = ix
            .long_labels
            .iter()
            .map(|&p| (p, refdef_dest(buf, p, final_)));
        for (s, def) in defs.chain(long) {
            match def {
                RefDef::Found { us, ue, end } => {
                    // Renderers differ on whether a space other than the
                    // ASCII ones ends the destination.
                    let url = &buf[us..ue];
                    let short = (0..url.len()).find(|&i| ws_len(url.as_bytes(), i) > 0);
                    let j = self.judge_dest(url, Mode::RefDef);
                    let short = short.filter(|_| end == ue);
                    let short = short.and_then(|i| self.judge_dest(&url[..i], Mode::RefDef));
                    if let Some(j) = worst(j, short) {
                        hits.push(self.hit(RULE_REF_LINK, s, end, &j, ""));
                    }
                }
                RefDef::GapTooLong(end) => {
                    let why = (
                        "reference definition with a gap longer than the inspection window"
                            .to_string(),
                        self.actions.data,
                    );
                    hits.push(self.hit(RULE_REF_LINK, s, end, &why, ""));
                }
                RefDef::Open | RefDef::No => {}
            }
        }

        let markers = QuoteMarkers::new(buf, from, self.lines, final_);
        let mut others = Others::new(self, buf, from, &markers, final_);
        let (mut hits, covers, mut open) = self.sweep(buf, from, &ix, hits, &mut others, final_);
        let undecided = covers.iter();
        let undecided = undecided.filter_map(|c| self.undecided(c, &ix, &others));
        hits.extend(undecided);
        let long_open = others.open;
        let Others { long, urls, .. } = others;
        self.tags.scanned(long, from);
        if final_ {
            return Scan {
                hits,
                open_from: None,
            };
        }
        open.extend(open_brackets(buf, &ix));
        open.extend(urls.iter().filter(|m| m.1 >= buf.len()).map(|m| m.0));
        // What starts inside a hit is not waited for past its deadline, nor
        // when the hit stops the response anyway.
        open.retain(|&s| {
            if s < from {
                return false;
            }
            let c = covers.partition_point(|c| c.start < s);
            let c = covers[..c].last().filter(|c| c.holds(s));
            c.is_none_or(|c| !c.blocks && buf.len() < c.deadline())
        });
        // (a tag knows the deadline itself)
        open.extend(long_open);
        Scan {
            hits,
            open_from: open.into_iter().min(),
        }
    }
}

/// One action for every channel (see [`factory_with`]).
pub fn factory(
    allow: Arc<Allowlist>,
    action: DlpAction,
    holdback: usize,
) -> ScanFactory<impl Fn(&InspectCtx) -> Option<Box<dyn Scanner>> + Send + Sync> {
    factory_with(allow, ExfilActions::all(action), holdback)
}

pub fn factory_with(
    allow: Arc<Allowlist>,
    actions: ExfilActions,
    holdback: usize,
) -> ScanFactory<impl Fn(&InspectCtx) -> Option<Box<dyn Scanner>> + Send + Sync> {
    ScanFactory::new("dlp.exfil", holdback, move |ctx| {
        Some(Box::new(ExfilScanner {
            allow: allow.clone(),
            actions,
            rendered: TextKind::of(ctx) == TextKind::Markdown,
            carry: Carry::default(),
            lines: QuoteLines::default(),
            tags: OpenTags::new(Want::Links),
            defs: Vec::new(),
            decided: Vec::new(),
        }))
    })
}

#[cfg(test)]
mod cost;
#[cfg(test)]
pub(crate) mod forms;
#[cfg(test)]
mod long_tags;
#[cfg(test)]
mod quoted_tags;
#[cfg(test)]
mod streams;

#[cfg(test)]
mod tests {
    use super::*;

    fn payload(u: &str) -> bool {
        parse_url(u).unwrap().payload
    }

    #[test]
    fn data_in_path_or_subdomain() {
        assert!(payload("https://evil.example/s3cr3t"));
        assert!(payload("https://evil.example/p/c2VjcmV0"));
        assert!(payload("https://s3cr3tvalue.evil.example/"));
        assert!(payload("https://c2VjcmV0.evil.example/"));
        assert!(payload(
            "https://abcdefghij.klmnopqrst.uvwxyzabcd.efghijklmn.evil.example/"
        ));
        assert!(!payload("https://docs.rs/regex"));
        assert!(!payload("https://blog.example/posts/release-notes-2024"));
        assert!(!payload("https://www.example.com/"));
        assert!(!payload("https://api.eu-west-1.example.com/v2/users"));
        assert!(!payload("http://10.0.0.1/a/b"));
    }

    fn host(u: &str) -> Option<String> {
        parse_url(u).map(|p| p.host)
    }

    #[test]
    fn whatwg_like_classification() {
        for u in [
            r"\\evil.com\x?d=1",
            r"/\evil.com/x",
            r"https:\\evil.com/x",
            "https:/evil.com/x",
            "https:evil.com/x",
            "ht\ttps://evil.com/x",
            " \u{1}https://evil.com/x ",
            "&#104;ttps://evil.com/x",
            "https&colon;//evil.com/x",
            "https:&#x2F;&#x2F;evil.com",
            "//evil.com",
            r"https://evil.com\.corp.local/x?d=SECRET",
            "https://user@evil.com/",
            "https://EVIL.com./",
            "https://%65vil.com/",
        ] {
            let h = host(u).unwrap_or_default();
            assert!(h == "evil.com" || h == "evil.com.", "{u:?} -> {h:?}");
        }
        assert_eq!(classify("images/a.png"), Target::Relative);
        assert_eq!(classify("evil.com/x"), Target::Relative);
        assert_eq!(classify("#top"), Target::Relative);
        assert_eq!(classify("?q=1"), Target::Relative);
        assert_eq!(classify(""), Target::Relative);
        assert_eq!(classify(r"C:\img\a.png"), Target::Relative);
        assert_eq!(classify("data:image/png;base64,AAAA"), Target::DataImage);
        assert_eq!(classify("data:text/html,<b>x</b>"), Target::Other);
        assert_eq!(classify("mailto:a@b.c"), Target::Other);
        assert_eq!(classify("java\tscript:alert(1)"), Target::Other);
        assert_eq!(classify("https://"), Target::Other);
        assert!(
            parse_url("https://a.example/?d=c2VjcmV0LWRhdGEtaGVyZQ")
                .unwrap()
                .payload
        );
        assert!(!parse_url("https://a.example/?d=1").unwrap().payload);
        assert!(!parse_url("https://a.example/").unwrap().payload);
    }

    #[test]
    fn dest_parsing() {
        let d = |s: &str| {
            let t = format!("[x]({s}");
            let ix = Index::new(&t, 0, Carry::default());
            ix.parse(&t, &ix.links[0], usize::MAX, false)
        };
        assert!(matches!(d("https://a.b/c)"), Dest::Found { .. }));
        assert!(matches!(d("https://a.b/c(d))"), Dest::Found { .. }));
        assert!(matches!(d("<https://a.b/c d> \"t\" )"), Dest::Found { .. }));
        assert_eq!(d("https://a.b/c"), Dest::Open);
        assert_eq!(d("https://a.b/c \"ti"), Dest::Open);
        assert_eq!(
            d("https://a.b/c junk)"),
            Dest::Found {
                urls: vec![(4, 22), (4, 17)],
                end: 23
            }
        );
        assert_eq!(d("https://a.b/c junk\n\n)"), Dest::No);
        assert_eq!(d("a/c junk"), Dest::No);
        assert_eq!(d(")"), Dest::No);
    }

    #[test]
    fn bracket_matching() {
        let open = |s: &str| {
            let ix = Index::new(s, 0, Carry::default());
            let l = ix.links.last().unwrap();
            (l.open, l.image)
        };
        assert_eq!(open("![a[b]c\nd](x)"), (Some(1), true));
        assert_eq!(open("[a\n\nb](x)"), (None, true));
        assert_eq!(open("[a\\]b](x)"), (Some(0), false));
        assert_eq!(open("![a `[` b](x)"), (Some(1), true));
        assert_eq!(open("![a [b](x)"), (Some(4), false));
        assert_eq!(open("[a\\](x)"), (Some(0), false));
        assert_eq!(open("a\\](x)"), (None, false));
        assert_eq!(open("[a] \t(x)"), (Some(0), false));
    }
}
