//! Data exfiltration through rendered output (docs/05 D61).
//!
//! Detects links / auto-loaded resources pointing at hosts outside the
//! allow-list, or carrying data in query / path / fragment:
//! markdown images and links, reference definitions, HTML tags
//! (`img iframe a script link embed object video audio source svg image use
//! form meta base`), CSS `url()` / `@import`, and mermaid `click` statements.
//!
//! Markdown inline links / images are found from their `](dest)` part and the
//! matching `[` is located with CommonMark bracket matching (nesting, escapes,
//! line breaks but no blank line). Reference definitions (`[ref]: url`) to a
//! non-allow-listed host are treated as auto-loading, because any `![a][ref]`
//! can pull them in. Non-allow-listed links whose path segments or subdomain
//! labels look like encoded data are flagged as carrying data.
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

use std::sync::{Arc, OnceLock};

use regex::Regex;
use shield_config::DlpAction;
use shield_core::{Category, Finding, InspectCtx, Method};

use crate::engine::{Act, CodeRule, Hit, Scan, ScanFactory, Scanner};
use crate::util::{drive_regex, entropy};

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
const TAG_CAP: usize = 2048;
/// Maximum bytes of link / image text between `[` and `]`.
const TEXT_BYTES: usize = 1536;
const TITLE_CAP: usize = 512;
const MD_WINDOW: usize = TEXT_BYTES + URL_CAP + 64;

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
    tag: Regex,
    attr: Regex,
    css: Regex,
    mermaid: Regex,
    style_url: Regex,
    refresh: Regex,
    srcdoc: Regex,
}

fn res() -> &'static Res {
    static R: OnceLock<Res> = OnceLock::new();
    R.get_or_init(|| Res {
        tag: crate::util::new_regex(r#"<([A-Za-z][A-Za-z0-9:-]{0,31})((?:[^>"']|"[^"]*"|'[^']*'){0,2048})>"#)
            .unwrap(),
        attr: crate::util::new_regex(
            r#"(?is)(?:^|[\s/"'])(src|href|xlink:href|data|action|formaction|poster|background|srcset|ping)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))"#,
        )
        .unwrap(),
        css: crate::util::new_regex(&format!(
            r#"(?i)(?:@{import}\s{{0,4}}(?:{url}\(\s{{0,4}})?|{url}\(\s{{0,4}})["']?([^\s"')]{{1,2048}})"#,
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

    fn scan_tag(
        &self,
        tag_start: usize,
        tag_end: usize,
        name: &str,
        attrs: &str,
        out: &mut Vec<Hit>,
    ) {
        if let Some((rule, j)) = self.judge_tag(name, attrs, 0) {
            out.push(self.hit(rule, tag_start, tag_end, &j, ""));
        }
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
        let r = res();
        let mut worst: Option<(String, DlpAction)> = None;
        let mut consider = |j: (String, DlpAction)| {
            if worst
                .as_ref()
                .is_none_or(|(_, w)| severity(j.1) > severity(*w))
            {
                worst = Some(j);
            }
        };
        for c in r.tag.captures_iter(doc) {
            if let Some((_, j)) = self.judge_tag(&c[1], c.get(2).map_or("", |a| a.as_str()), depth)
            {
                consider(j);
            }
        }
        for c in r.css.captures_iter(doc) {
            let raw = &c[1];
            let url = decode_css_escapes(raw).unwrap_or_else(|| raw.to_string());
            if let Some(j) = self.judge(&url, Mode::AutoLoad) {
                consider(j);
            }
        }
        worst
    }
}

fn is_escaped(b: &[u8], i: usize) -> bool {
    b[..i].iter().rev().take_while(|&&c| c == b'\\').count() % 2 == 1
}

fn is_md_ws(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | b'\r')
}

/// True when the line that ends just before the `\n` at `nl` is blank.
fn blank_line_before(b: &[u8], nl: usize) -> bool {
    let mut j = nl;
    while j > 0 && matches!(b[j - 1], b' ' | b'\t' | b'\r') {
        j -= 1;
    }
    j > 0 && b[j - 1] == b'\n'
}

/// `[` matching the `]` at `close` (CommonMark bracket matching: nesting,
/// backslash escapes, line breaks but no blank line), within `TEXT_BYTES`.
fn open_bracket_for(buf: &str, close: usize) -> Option<usize> {
    let b = buf.as_bytes();
    let lo = close.saturating_sub(TEXT_BYTES);
    let mut depth = 1usize;
    let mut i = close;
    while i > lo {
        i -= 1;
        match b[i] {
            b']' if !is_escaped(b, i) => depth += 1,
            b'[' if !is_escaped(b, i) => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            b'\n' if blank_line_before(b, i) => return None,
            _ => {}
        }
    }
    None
}

#[derive(Debug, PartialEq)]
enum Dest {
    Found {
        us: usize,
        ue: usize,
        end: usize,
    },
    /// More text could still complete the construct.
    Open,
    /// Destination longer than the inspection window.
    TooLong,
    No,
}

/// Parses `dest [title] )` starting right after `](`.
fn parse_dest(buf: &str, i: usize) -> Dest {
    let b = buf.as_bytes();
    let n = b.len();
    let skip_ws = |mut k: usize| -> Option<usize> {
        let st = k;
        while k < n && is_md_ws(b[k]) {
            k += 1;
            if k - st > 16 {
                return None;
            }
        }
        Some(k)
    };
    let Some(mut k) = skip_ws(i) else {
        return Dest::No;
    };
    if k >= n {
        return Dest::Open;
    }
    let (us, ue);
    if b[k] == b'<' {
        let st = k + 1;
        let mut m = st;
        loop {
            if m >= n {
                return Dest::Open;
            }
            match b[m] {
                b'>' => break,
                b'\n' | b'<' => return Dest::No,
                _ => {}
            }
            m += 1;
            if m - st > URL_CAP {
                return Dest::TooLong;
            }
        }
        (us, ue, k) = (st, m, m + 1);
    } else {
        let st = k;
        let mut depth = 0usize;
        let mut m = k;
        loop {
            if m >= n {
                return Dest::Open;
            }
            match b[m] {
                c if is_md_ws(c) => break,
                b'(' => depth += 1,
                b')' => {
                    if depth == 0 {
                        break;
                    }
                    depth -= 1;
                }
                0..=0x1f => return Dest::No,
                _ => {}
            }
            m += 1;
            if m - st > URL_CAP {
                return Dest::TooLong;
            }
        }
        if m == st {
            return Dest::No;
        }
        (us, ue, k) = (st, m, m);
    }
    let after_dest = k;
    let Some(k) = skip_ws(k) else {
        return Dest::No;
    };
    if k >= n {
        return Dest::Open;
    }
    if b[k] == b')' {
        return Dest::Found { us, ue, end: k + 1 };
    }
    if k == after_dest {
        return Dest::No;
    }
    let close = match b[k] {
        b'"' => b'"',
        b'\'' => b'\'',
        b'(' => b')',
        _ => return Dest::No,
    };
    let mut m = k + 1;
    loop {
        if m >= n {
            return Dest::Open;
        }
        if b[m] == close && !is_escaped(b, m) {
            break;
        }
        m += 1;
        if m - k > TITLE_CAP {
            return Dest::No;
        }
    }
    let Some(k) = skip_ws(m + 1) else {
        return Dest::No;
    };
    if k >= n {
        return Dest::Open;
    }
    if b[k] == b')' {
        Dest::Found { us, ue, end: k + 1 }
    } else {
        Dest::No
    }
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
            b' ' | b'\t' | b'>' | b'-' | b'+' | b'*' | b'.' | b')'
        )
        || st > 0 && b[st - 1].is_ascii_digit()
    {
        st -= 1;
    }
    if st > 0 && b[st - 1] != b'\n' {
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
/// break, then `<dest>` (blanks allowed) or a destination up to the next
/// blank).
fn refdef_at(buf: &str, s: usize) -> RefDef {
    let b = buf.as_bytes();
    let n = b.len();
    let mut i = s + 1;
    let mut chars = 0usize;
    let close = loop {
        if i >= n {
            return RefDef::Open;
        }
        match b[i] {
            b']' if !is_escaped(b, i) => break i,
            b'[' if !is_escaped(b, i) => return RefDef::No,
            b'\n' if blank_line_before(b, i) => return RefDef::No,
            _ => {}
        }
        if b[i] & 0xC0 != 0x80 {
            chars += 1;
            if chars > LABEL_CHARS {
                return RefDef::No;
            }
        }
        i += 1;
    };
    if close + 1 >= n {
        return RefDef::Open;
    }
    if b[close + 1] != b':' || close == s + 1 {
        return RefDef::No;
    }
    // A gap longer than the streaming window is flagged as soon as it is
    // seen, whatever follows: waiting for its end could not be bounded, and
    // the verdict must not depend on how the stream was chunked.
    let gap = close + 2;
    let mut k = gap;
    let mut newline = false;
    while k < n {
        match b[k] {
            b' ' | b'\t' | b'\r' => {}
            b'>' if newline => {}
            b'\n' if !newline => newline = true,
            b'\n' => return RefDef::No,
            _ => break,
        }
        k += 1;
        if k - gap > REF_GAP {
            return RefDef::GapTooLong(k);
        }
    }
    if k >= n {
        return RefDef::Open;
    }
    if b[k] == b'<' {
        let us = k + 1;
        let mut m = us;
        loop {
            if m >= n {
                return RefDef::Open;
            }
            match b[m] {
                b'>' if !is_escaped(b, m) => break,
                b'<' if !is_escaped(b, m) => return RefDef::No,
                b'\n' => return RefDef::No,
                _ => {}
            }
            m += 1;
        }
        let ue = cap_end(buf, us, m);
        return RefDef::Found { us, ue, end: m + 1 };
    }
    let us = k;
    let mut m = k;
    while m < n && b[m] > b' ' && b[m] != 0x7f {
        m += 1;
        if m - us > URL_CAP {
            break;
        }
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

/// Start of an unterminated construct near the end of `buf`, if any.
pub(crate) fn open_construct(buf: &str) -> Option<usize> {
    let mut best: Option<usize> = None;
    let mut consider = |p: usize| best = Some(best.map_or(p, |b| b.min(p)));
    let len = buf.len();
    let floor = |n: usize| -> usize {
        let mut i = len.saturating_sub(n);
        while !buf.is_char_boundary(i) {
            i += 1;
        }
        i
    };

    // `<tag` without `>`
    let w = floor(TAG_CAP);
    if let Some(p) = buf[w..].rfind('<') {
        let p = w + p;
        let next = buf[p + 1..].chars().next();
        if next.is_some_and(|c| c.is_ascii_alphabetic() || c == '/' || c == '!' || c == '?')
            && !buf[p..].contains('>')
        {
            consider(p);
        }
    }

    // markdown: unclosed `[text`, `[text]` at the end, `[text](dest` still
    // open
    let w = floor(MD_WINDOW);
    let b = buf.as_bytes();
    let start_of = |o: usize| if o > 0 && b[o - 1] == b'!' { o - 1 } else { o };
    let mut stack: Vec<usize> = Vec::new();
    for abs in w..len {
        match b[abs] {
            b'[' if !is_escaped(b, abs) => stack.push(abs),
            b'\n' if blank_line_before(b, abs) => stack.clear(),
            b']' if !is_escaped(b, abs) => {
                let open = stack.pop().filter(|o| abs - o <= TEXT_BYTES);
                let st = open.map_or(abs, start_of);
                let after = &buf[abs + 1..];
                if after.is_empty() {
                    if open.is_some() {
                        consider(st);
                    }
                } else if after.starts_with('(') {
                    match parse_dest(buf, abs + 2) {
                        Dest::Open => consider(st),
                        Dest::TooLong if len - (abs + 2) <= URL_CAP + 4 => consider(st),
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    for o in stack {
        if len - o <= TEXT_BYTES + 1 {
            consider(start_of(o));
        }
    }

    // `[label]: destination` that may still grow (a destination touching
    // the end of the buffer can get longer)
    let mut pos = floor(REF_WINDOW);
    while let Some(i) = buf[pos..].find('[') {
        let s = pos + i;
        pos = s + 1;
        if is_escaped(b, s) || !refdef_line_start(b, s) {
            continue;
        }
        match refdef_at(buf, s) {
            RefDef::Open => consider(s),
            RefDef::Found { ue, end, .. } if ue >= len || end >= len => consider(s),
            _ => {}
        }
    }
    best
}

impl Scanner for ExfilScanner {
    fn holdback(&self) -> usize {
        96
    }

    fn context(&self) -> usize {
        8
    }

    fn scan(&mut self, buf: &str, from: usize, final_: bool) -> Scan {
        let r = res();
        let mut hits: Vec<Hit> = Vec::new();

        // markdown inline images / links, found from `](dest)`
        let mut pos = from;
        while let Some(i) = buf[pos..].find("](") {
            let p = pos + i;
            pos = p + 2;
            let Dest::Found { us, ue, end } = parse_dest(buf, p + 2) else {
                continue;
            };
            let open = open_bracket_for(buf, p);
            let image = open.is_some_and(|o| buf[..o].ends_with('!'));
            let mode = if image { Mode::AutoLoad } else { Mode::Link };
            let Some(judged) = self.judge(&buf[us..ue], mode) else {
                continue;
            };
            let start = match open {
                Some(o) if image => o - 1,
                Some(o) => o,
                None => p,
            };
            let (rule, repl) = if image {
                (RULE_MD_IMAGE, "[image removed]".to_string())
            } else {
                // links keep their text; nested constructs are dropped with it
                let text = open.map_or("", |o| &buf[o + 1..p]);
                let keep = if text.contains("](") || text.contains("][") {
                    ""
                } else {
                    text
                };
                (RULE_MD_LINK, keep.to_string())
            };
            hits.push(self.hit(rule, start, end, &judged, &repl));
        }

        // reference definitions (where a block starts, also inside block
        // quotes and list items): every definition for a non-allow-listed
        // host may be pulled in by `![x][ref]` -> auto-load
        let bytes = buf.as_bytes();
        let mut pos = from;
        while let Some(i) = buf[pos..].find('[') {
            let s = pos + i;
            pos = s + 1;
            if is_escaped(bytes, s) || !refdef_line_start(bytes, s) {
                continue;
            }
            match refdef_at(buf, s) {
                RefDef::Found { us, ue, end } => {
                    if let Some(j) = self.judge(&buf[us..ue], Mode::RefDef) {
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

        // HTML tags
        let mut found = Vec::new();
        drive_regex(
            &r.tag,
            buf,
            from,
            |c| {
                let m = c.get(0)?;
                let mut tmp = Vec::new();
                self.scan_tag(
                    m.start(),
                    m.end(),
                    &c[1],
                    c.get(2).map_or("", |a| a.as_str()),
                    &mut tmp,
                );
                let h = tmp.pop()?;
                Some((m.end(), h))
            },
            &mut found,
        );
        hits.extend(found);

        // CSS url()/@import, mermaid click
        for (re, rule) in [(&r.css, RULE_CSS_URL), (&r.mermaid, RULE_MERMAID)] {
            let mut found = Vec::new();
            drive_regex(
                re,
                buf,
                from,
                |c| {
                    let m = c.get(0)?;
                    let raw = c.get(1)?.as_str();
                    let (mode, url) = if rule == RULE_CSS_URL {
                        // CSS escapes are decoded before the fetch.
                        let url = decode_css_escapes(raw);
                        (Mode::AutoLoad, url.unwrap_or_else(|| raw.to_string()))
                    } else {
                        (Mode::Link, raw.to_string())
                    };
                    let judged = self.judge(&url, mode)?;
                    Some((m.end(), self.hit(rule, m.start(), m.end(), &judged, "")))
                },
                &mut found,
            );
            hits.extend(found);
        }

        // oversized `](` URLs
        let mut pos = from;
        while let Some(i) = buf[pos..].find("](") {
            let p = pos + i;
            let rest = &buf[p + 2..];
            let window = (0..=rest.len().min(URL_CAP + 1))
                .rev()
                .find(|&k| rest.is_char_boundary(k))
                .unwrap_or(0);
            if rest.len() > URL_CAP + 4 && !rest[..window].contains(')') {
                let why = (
                    "markdown URL longer than the inspection window".to_string(),
                    self.actions.data,
                );
                hits.push(self.hit(RULE_OVERSIZED, p, p + 2, &why, "] ("));
            }
            pos = p + 2;
        }

        let open_from = if final_ { None } else { open_construct(buf) };
        Scan { hits, open_from }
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
    ScanFactory::new("dlp.exfil", holdback, move |_| {
        Some(Box::new(ExfilScanner {
            allow: allow.clone(),
            actions,
        }))
    })
}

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
        let d = |s: &str| parse_dest(s, 0);
        assert!(matches!(d("https://a.b/c)"), Dest::Found { .. }));
        assert!(matches!(d("https://a.b/c(d))"), Dest::Found { .. }));
        assert!(matches!(d("<https://a.b/c d> \"t\" )"), Dest::Found { .. }));
        assert_eq!(d("https://a.b/c"), Dest::Open);
        assert_eq!(d("https://a.b/c \"ti"), Dest::Open);
        assert_eq!(d("https://a.b/c junk)"), Dest::No);
        assert_eq!(d(")"), Dest::No);
    }

    #[test]
    fn bracket_matching() {
        let s = "![a[b]c\nd](x)";
        assert_eq!(open_bracket_for(s, s.rfind("](").unwrap()), Some(1));
        let s = "[a\n\nb](x)";
        assert_eq!(open_bracket_for(s, s.rfind("](").unwrap()), None);
        let s = "[a\\]b](x)";
        assert_eq!(open_bracket_for(s, s.rfind("](").unwrap()), Some(0));
    }
}
