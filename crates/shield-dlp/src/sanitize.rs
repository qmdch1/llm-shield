//! HTML / script sanitising of model output (docs/05 D62).
//!
//! Neutralises `<script>` elements, `on*` event handler attributes and
//! `javascript:` / `vbscript:` / `data:text/html` URLs, in HTML attributes
//! and in Markdown links, images, reference definitions and autolinks. The
//! Markdown destinations are the ones the link check reads
//! ([`Destinations`]). A scheme is read the way a renderer and a browser do:
//! character references and backslash escapes are resolved, blanks, line
//! breaks and control characters dropped.
//!
//! The attributes of a tag that does not close within the text held for it
//! are judged one by one ([`crate::exfil::tags`]); of a value that is longer
//! than what is held, the attribute's name is replaced. Pair with a
//! Content-Security-Policy on the rendering client.

use std::sync::OnceLock;

use regex::Regex;
use shield_config::DlpAction;
use shield_core::{Category, Finding, InspectCtx, Method};

use crate::engine::{Act, CodeRule, Hit, Scan, ScanFactory, Scanner};
use crate::exfil::tags::{Kind, Next, OpenTags, Part, TagReader, Want};
use crate::exfil::{tag_closes_in_time, Destinations};
use crate::util::{char_ref_at, drive_regex, find_ci, QuoteLines, QuoteMarkers, TagFinder};

pub const DETECTOR: &str = "dlp.sanitize";
pub const RULE_SCRIPT: &str = "dlp.sanitize.script";
pub const RULE_EVENT_HANDLER: &str = "dlp.sanitize.event_handler";
pub const RULE_JS_URL: &str = "dlp.sanitize.js_url";

const SCRIPT_CAP: usize = 16 * 1024;

/// Longest autolink that is waited for; of a longer one the scheme counts.
const AUTOLINK_CAP: usize = 2048;

/// What a URL that runs a script starts with.
const SCRIPT_URLS: [&str; 3] = ["javascript:", "vbscript:", "data:text/html"];

/// The URL `s`, as written, runs a script. `escapes`: a backslash before a
/// punctuation character is a Markdown escape. Reads only as far as the
/// text can be such a URL.
fn runs_script(s: &str, escapes: bool) -> bool {
    let b = s.as_bytes();
    let mut head = [0u8; 14];
    let (mut i, mut n) = (0, 0);
    while let Some(c) = s[i..].chars().next() {
        let (c, end) = char_ref_at(s, i).unwrap_or((c, i + c.len_utf8()));
        let from = std::mem::replace(&mut i, end);
        if matches!(b[from], b'\n' | b'\r') {
            // with the quote markers of the continued line
            let marker = |c: &&u8| matches!(c, b' ' | b'\t' | b'>');
            i += b[i..].iter().take_while(marker).count();
        }
        if c.is_whitespace() || c.is_control() || c == '\u{FEFF}' {
            continue;
        }
        if escapes && b[from] == b'\\' && b.get(i).is_some_and(u8::is_ascii_punctuation) {
            continue;
        }
        if !c.is_ascii() {
            return false;
        }
        head[n] = c.to_ascii_lowercase() as u8;
        n += 1;
        let head = &head[..n];
        let mut urls = SCRIPT_URLS.iter().map(|u| u.as_bytes());
        if urls.clone().any(|u| head.starts_with(u)) {
            return true;
        }
        if !urls.any(|u| u.starts_with(head)) {
            return false;
        }
    }
    false
}

/// [`runs_script`] for a Markdown destination as written.
fn is_script_dest(s: &str) -> bool {
    let s = s.trim_start();
    let s = s.strip_prefix('<').unwrap_or(s);
    runs_script(s, false) || runs_script(s, true)
}

/// What the `<` at a position is.
enum Autolink {
    /// `<scheme:…>` with the `>` at this offset.
    Closed(usize),
    /// More text decides.
    Open,
    TooLong,
    No,
}

/// Reads the `<` at `s` as an autolink (no blanks, no `<`).
fn autolink_at(b: &[u8], s: usize, last: bool) -> Autolink {
    let stop = |c: &u8| matches!(c, b'<' | b'>') || c.is_ascii_whitespace();
    let text = &b[s + 1..b.len().min(s + 1 + AUTOLINK_CAP)];
    match text.iter().position(stop) {
        Some(k) if text[k] == b'>' => Autolink::Closed(s + 1 + k),
        Some(_) => Autolink::No,
        None if text.len() == AUTOLINK_CAP => Autolink::TooLong,
        None if last => Autolink::No,
        None => Autolink::Open,
    }
}

struct Res {
    script_open: Regex,
    on_attr: Regex,
    url_attr: Regex,
    script_autolink: Regex,
}

fn res() -> &'static Res {
    static R: OnceLock<Res> = OnceLock::new();
    R.get_or_init(|| Res {
        script_open: crate::util::new_regex(r"(?i)<script\b").unwrap(),
        on_attr: crate::util::new_regex(
            r#"(?is)[\s/"']((?:on[a-z]{2,30})\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+))"#,
        )
        .unwrap(),
        url_attr: crate::util::new_regex(
            r#"(?is)[\s/"']((href|src|action|formaction|xlink:href|data|poster)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>"'][^\s>]*)))"#,
        )
        .unwrap(),
        script_autolink: crate::util::new_regex(r"(?i)<(?:(?:java|vb)script:|data:text/html)")
            .unwrap(),
    })
}

pub struct SanitizeScanner {
    action: DlpAction,
    /// The block quote the released text ends in.
    lines: QuoteLines,
    links: Destinations,
    /// The long tag it ends in.
    tags: OpenTags,
    /// The hits inside tags and links of the last scan, from the first byte
    /// not released, each with the start of its tag (or the `(` of its
    /// link; `None`: released). The text released can end between the two:
    /// the hit stands.
    decided: Vec<(Option<usize>, Hit)>,
    /// The tags of the last scan that were read: start, end, and whether
    /// there was a hit. What starts inside one that ends in the same place,
    /// or that had a hit, is not read again.
    read: Vec<(usize, usize, bool)>,
    /// The same of the tags that start in released text: no tag is read
    /// before the first offset, nor one that ends at the second.
    done: (usize, usize),
}

/// The end of a `javascript:`-like scheme at the start of `s` (its `:`
/// included), or the first character.
fn scheme_end(s: &str) -> usize {
    let colon = s.find([':', ';']).map(|i| i + 1);
    colon.unwrap_or_else(|| s.chars().next().map_or(0, char::len_utf8))
}

impl SanitizeScanner {
    fn hit(&self, rule: &'static str, s: usize, e: usize, repl: &str, what: &str) -> Hit {
        let act = match self.action {
            DlpAction::Redact => Act::Replace(repl.to_string()),
            DlpAction::Block => Act::Block,
            DlpAction::Alert => Act::Alert,
        };
        let f = Finding::new(
            DETECTOR,
            rule,
            Category::Other("xss".into()),
            Method::Deterministic,
            1.0,
        )
        .with_evidence(what);
        Hit::new(s, e, 75, act, f).with_code(CodeRule::Markup)
    }

    /// The hit of an attribute of a long tag. Of a value that is longer than
    /// what is held, the name goes.
    fn part_hit(&self, buf: &str, markers: &QuoteMarkers, p: &Part) -> Option<Hit> {
        let name = &buf[p.start..p.head];
        let (rule, why) = match p.kind {
            Kind::Handler => (RULE_EVENT_HANDLER, "inline event handler"),
            _ => (RULE_JS_URL, "script URL in attribute"),
        };
        let script = || runs_script(&markers.blanked(buf, p.value.clone()), false);
        if p.kind != Kind::Handler && !script() {
            return None;
        }
        Some(match p.kind {
            _ if p.cut => self.hit(rule, p.start, p.head, "data-removed", why),
            Kind::Handler => self.hit(rule, p.start, p.end, "", why),
            _ => self.hit(rule, p.start, p.end, &format!("{name}=\"#\""), why),
        })
    }
}

impl Scanner for SanitizeScanner {
    fn holdback(&self) -> usize {
        64
    }

    fn context(&self) -> usize {
        Destinations::CONTEXT
    }

    fn released(&mut self, text: &str) {
        self.lines.feed(text);
        self.links.released(text);
        self.tags.released(text);
        let n = text.len();
        self.decided.retain_mut(|(needs, hit)| {
            let keep = hit.start >= n && needs.is_none_or(|at| at < n);
            if keep {
                *needs = None;
                *hit = moved(hit, |at| at - n);
            }
            keep
        });
        for &(_, end, hit) in self.read.iter().filter(|t| t.0 < n) {
            if hit {
                self.done.0 = self.done.0.max(end);
            } else {
                self.done.1 = end;
            }
        }
        self.read.clear();
        self.done = (self.done.0.saturating_sub(n), self.done.1.saturating_sub(n));
    }

    fn scan(&mut self, buf: &str, from: usize, final_: bool) -> Scan {
        let r = res();
        let mut hits = Vec::new();
        let mut open_from = None;
        // Hits that depend on text before them, with the start of it.
        let mut inner: Vec<(usize, Hit)> = Vec::new();

        // <script> elements. The closing tags and `>` after the first
        // opening tag are located once per scan: many opening tags must not
        // each search the next 16 KiB again.
        let mut pos = from;
        let mut marks: Option<(Vec<usize>, Vec<usize>)> = None;
        while let Some(m) = r.script_open.find_at(buf, pos) {
            let s = m.start();
            let rest = &buf[s..];
            let cap_end = (0..=rest.len().min(SCRIPT_CAP))
                .rev()
                .find(|&k| rest.is_char_boundary(k))
                .unwrap_or(0);
            let (closes, gts) = marks.get_or_insert_with(|| script_marks(buf, s));
            let next_gt = |at: usize| gts.get(gts.partition_point(|&g| g < at)).copied();
            // First `</script` that fits in the cap, then its `>` in the cap.
            let close = closes
                .get(closes.partition_point(|&c| c < s))
                .copied()
                .filter(|&c| c + "</script".len() <= s + cap_end)
                .and_then(next_gt)
                .filter(|&g| g < s + cap_end)
                .map(|g| g + 1);
            match close {
                Some(end) => {
                    hits.push(self.hit(RULE_SCRIPT, s, end, "", "<script> element"));
                    pos = end;
                }
                None => {
                    if !final_ && rest.len() < SCRIPT_CAP {
                        open_from = Some(s);
                        break;
                    }
                    // no closing tag in range: disarm only the opening tag
                    let tag_end = next_gt(s).map_or(m.end(), |g| g + 1);
                    hits.push(self.hit(RULE_SCRIPT, s, tag_end, "", "unterminated <script> tag"));
                    pos = tag_end;
                }
            }
        }

        // event handlers / javascript: URLs inside tags. A tag without
        // either rules out every later tag inside its attributes that closes
        // at the same `>`: their attributes are a suffix of its own.
        let markers = QuoteMarkers::new(buf, from, self.lines, final_);
        let mut tags = TagFinder::with_markers(buf, &markers);
        self.read.clear();
        let mut clean_to = Some(self.done.1).filter(|&e| e > 0).map(|e| from + e);
        let mut pos = from + self.done.0;
        while let Some(t) = tags.next_from(pos) {
            if clean_to == Some(t.end) || !tag_closes_in_time(buf, &t) {
                pos = t.start + 1;
                continue;
            }
            let attrs = &*markers.blanked(buf, t.attrs.clone());
            let base = t.attrs.start;
            let mut local = Vec::new();
            for a in r.on_attr.captures_iter(attrs) {
                if let Some(g) = a.get(1) {
                    local.push(self.hit(
                        RULE_EVENT_HANDLER,
                        base + g.start(),
                        base + g.end(),
                        "",
                        "inline event handler",
                    ));
                }
            }
            drive_regex(
                &r.url_attr,
                attrs,
                0,
                |a| {
                    let (g, name) = (a.get(1)?, a.get(2)?);
                    let value = a.get(3).or(a.get(4)).or(a.get(5))?;
                    runs_script(value.as_str(), false).then(|| {
                        let hit = self.hit(
                            RULE_JS_URL,
                            base + g.start(),
                            base + g.end(),
                            &format!("{}=\"#\"", name.as_str()),
                            "script URL in attribute",
                        );
                        (g.end(), hit)
                    })
                },
                &mut local,
            );
            if local.is_empty() {
                self.read.push((t.start - from, t.end - from, false));
                clean_to = Some(t.end);
                pos = t.start + 1;
            } else {
                self.read.push((t.start - from, t.end - from, true));
                inner.extend(local.into_iter().map(|h| (t.start, h)));
                pos = t.end;
            }
        }

        // the attributes of tags that are longer than what is held
        let mut long = TagReader::new(&self.tags, buf, from, &markers, final_);
        let long_open = loop {
            match long.next(&mut tags, usize::MAX, None) {
                Next::Part(p) => hits.extend(self.part_hit(buf, &markers, &p)),
                Next::Open(at) => break Some(at),
                Next::Done => break None,
            }
        };
        self.tags.scanned(long, from);

        // Markdown links and definitions with script URLs
        let (dests, mut open) = self.links.read(buf, from, final_);
        open.extend(long_open);
        for d in dests {
            let script = |&&(s, e): &&(usize, usize)| is_script_dest(&buf[s..e]);
            let Some(&(s, e)) = d.urls.iter().find(script) else {
                continue;
            };
            // Of a destination that is too long only the scheme is in view.
            let e = if d.cut { s + scheme_end(&buf[s..e]) } else { e };
            let hit = self.hit(RULE_JS_URL, s, e, "#", "script URL in markdown link");
            inner.push((d.start, hit.with_reach(d.end)));
        }
        let mut pos = from;
        while let Some(m) = r.script_autolink.find_at(buf, pos) {
            let s = m.start() + 1;
            let e = match autolink_at(buf.as_bytes(), m.start(), final_) {
                Autolink::Closed(e) => Some(e),
                Autolink::TooLong => Some(m.end()),
                Autolink::Open => {
                    open.push(m.start());
                    None
                }
                Autolink::No => None,
            };
            let hit = e.map(|e| self.hit(RULE_JS_URL, s, e, "#", "script URL in autolink"));
            inner.extend(hit.map(|h| (m.start(), h)));
            pos = m.end();
        }

        self.decided.extend(
            inner
                .iter()
                .map(|(needs, h)| (Some(needs - from), moved(h, |at| at - from))),
        );
        hits.extend(self.decided.iter().map(|(_, h)| moved(h, |at| at + from)));

        if !final_ {
            open_from = open.into_iter().chain(open_from).min();
        }
        Scan { hits, open_from }
    }
}

/// `hit` with its offsets changed by `to`.
fn moved(hit: &Hit, to: impl Fn(usize) -> usize) -> Hit {
    Hit {
        start: to(hit.start),
        end: to(hit.end),
        reach: to(hit.reach),
        ..hit.clone()
    }
}

/// Byte offsets, at or after `start`, of every `</script` (any case) and of
/// every `>` in `buf`, in order.
fn script_marks(buf: &str, start: usize) -> (Vec<usize>, Vec<usize>) {
    let mut closes = Vec::new();
    let mut at = start;
    while let Some(i) = find_ci(buf, "</script", at) {
        closes.push(i);
        at = i + 1;
    }
    let gts = buf.as_bytes()[start..]
        .iter()
        .enumerate()
        .filter(|&(_, &b)| b == b'>')
        .map(|(i, _)| start + i)
        .collect();
    (closes, gts)
}

pub fn factory(
    action: DlpAction,
    holdback: usize,
) -> ScanFactory<impl Fn(&InspectCtx) -> Option<Box<dyn Scanner>> + Send + Sync> {
    ScanFactory::new("dlp.sanitize", holdback, move |_| {
        Some(Box::new(SanitizeScanner {
            action,
            lines: QuoteLines::default(),
            links: Destinations::default(),
            tags: OpenTags::new(Want::Scripts),
            decided: Vec::new(),
            read: Vec::new(),
            done: (0, 0),
        }))
    })
}

#[cfg(test)]
mod tests {
    use crate::exfil::forms::{dlp, verdict_for, Verdict};

    fn sanitized(text: &str) -> Verdict {
        verdict_for(&dlp("{ sanitize: redact }"), text, &[super::DETECTOR])
    }

    /// `text` becomes `want`, with one finding.
    #[track_caller]
    fn neutralised(text: &str, want: &str) {
        let v = sanitized(text);
        assert_eq!(v.text, want, "{text:?}");
        assert_eq!(v.rules(), [super::RULE_JS_URL], "{text:?}");
    }

    #[track_caller]
    fn untouched(text: &str) {
        let v = sanitized(text);
        assert!(v.findings.is_empty() && v.text == text, "{text:?} {v:?}");
    }

    const URLS: [&str; 4] = [
        "javascript:alert(1)",
        "VBScript:run(1)",
        "data:text/html,hello",
        "javascript&colon;alert(1)",
    ];

    /// The script URL in every form of a Markdown link.
    #[test]
    fn script_urls_in_links() {
        for url in URLS {
            for (a, b) in [
                ("[x](", ")"),
                ("![x](", ")"),
                ("[x](\n", ")"),
                ("[x](    ", ")"),
                ("[x](\t\n   ", "  )"),
                ("[x](<", ">)"),
                ("[x](  <", "> \"title\")"),
                ("[x] (", ")"),
                ("[x]\n(", ")"),
                ("[x](", " \"title\")"),
                ("[x](", "\n'title')"),
                ("> [x](\n> ", ")"),
                ("[x][r]\n\n[r]: ", "\n"),
                ("[x][r]\n\n[r]: <", ">\n"),
                ("[x][r]\n\n> [r]:\n> ", " \"title\"\n"),
            ] {
                neutralised(&format!("a {a}{url}{b} c"), &format!("a {a}#{b} c"));
            }
        }
        neutralised("[x](java\tscript:run)", "[x](#)");
        neutralised("[x](<java\tscript:run(1)>)", "[x](<#>)");
        neutralised("[x](javascript\\:run)", "[x](#)");
        neutralised("[x](javascript:run(1) and more)", "[x](#)");
    }

    #[test]
    fn script_urls_in_autolinks() {
        neutralised("a <javascript:alert(1)> b", "a <#> b");
        neutralised("a <VBSCRIPT:run> b", "a <#> b");
        neutralised("a <data:text/html,hello> b", "a <#> b");
        untouched("a <javascript:alert (1)> b");
        untouched("a <javascript: b");
        untouched("a <javascript.md> b");
        untouched("<https://docs.corp.example/javascript:void>");
    }

    /// A destination longer than what is held: the scheme goes.
    #[test]
    fn long_script_urls() {
        let code = "a".repeat(9000);
        neutralised(&format!("[x](javascript:{code})"), &format!("[x](#{code})"));
        neutralised(&format!("<javascript:{code}>"), &format!("<#{code}>"));
    }

    /// Character references in the scheme.
    #[test]
    fn references_in_the_scheme() {
        for url in [
            "&#106;avascript:alert(1)",
            "&#x6A;avascript:alert(1)",
            "&#106avascript:alert(1)",
            "&#0000000000106;avascript:alert(1)",
            "java&Tab;script:alert(1)",
            "java&NewLine;script:alert(1)",
            "&#9;javascript&#58;alert(1)",
            "&#1;javascript:alert(1)",
        ] {
            neutralised(&format!("[x]({url})"), "[x](#)");
            neutralised(&format!("[x](<{url}>)"), "[x](<#>)");
            neutralised(&format!("[r]: {url}\n"), "[r]: #\n");
            neutralised(&format!("<a href=\"{url}\">x</a>"), "<a href=\"#\">x</a>");
            neutralised(&format!("<a href={url}>x</a>"), "<a href=\"#\">x</a>");
        }
    }

    /// What only looks like a script URL.
    #[test]
    fn other_destinations() {
        for url in [
            "javascript.md",
            "javascript/intro.md",
            "docs/javascript:x",
            "#javascript:x",
            "vbscript",
            "data:text/plain,hello",
            "images/&#106;avascript:",
            "java&amp;script:x",
        ] {
            for (a, b) in [("[x](", ")"), ("[x](<", ">)"), ("[r]: ", "\n")] {
                untouched(&format!("{a}{url}{b} c"));
            }
            untouched(&format!("<a href=\"{url}\">x</a>"));
        }
        untouched("[x](docs/a.md\n\njavascript:alert(1))");
        untouched("the javascript: scheme (javascript:alert(1)) in a text");
    }

    /// A hit is the same when what comes before it in its tag or link is
    /// sent on first.
    #[test]
    fn hits_far_from_the_start_of_their_tag() {
        let f = dlp("{ sanitize: redact }");
        let code = "run(1);".repeat(40);
        let tail = "word ".repeat(40);
        for (text, n) in [
            (format!("<p onclick=\"{code}\">x</p> {tail}"), 1),
            (
                format!("<p a='1' onclick=\"{code}\" onload='{code}'>x</p> {tail}"),
                2,
            ),
            (
                format!("<a title=\"{tail}\" href=\"javascript:{code}\">x</a> {tail}"),
                1,
            ),
            (format!("[x](javascript:{code}) {tail}"), 1),
            (format!("<javascript:{code}> {tail}"), 1),
        ] {
            let v = verdict_for(&f, &text, &[super::DETECTOR]);
            assert_eq!(v.findings.len(), n, "{text}");
            assert!(!v.text.contains("run(1)"), "{}", v.text);
        }
    }

    /// Tags inside a tag with a hit are not read on their own, also when its
    /// start is sent before its end.
    #[test]
    fn tags_inside_a_flagged_tag() {
        let words = "word ".repeat(40);
        // (the inner tag would end later)
        let text = format!("<p title=\"{words}<i onclick=\")run(1)\n> <b title=\"x> {words}");
        assert_eq!(sanitized(&text).findings.len(), 1);
    }

    /// An attribute that holds the start of another one.
    #[test]
    fn script_urls_after_a_quoted_attribute_name() {
        neutralised(
            "<a title=' src=\"' href=\"javascript:run\">x</a>",
            "<a title=' src=\"' href=\"#\">x</a>",
        );
    }
}
