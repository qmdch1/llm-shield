//! HTML / script sanitising of model output (docs/05 D62).
//!
//! Neutralises `<script>` elements, `on*` event handler attributes and
//! `javascript:` / `vbscript:` / `data:text/html` URLs (HTML attributes and
//! markdown links). Obfuscated schemes using HTML entities are out of scope;
//! pair with a Content-Security-Policy on the rendering client.

use std::sync::OnceLock;

use regex::Regex;
use shield_config::DlpAction;
use shield_core::{Category, Finding, InspectCtx, Method};

use crate::engine::{Act, CodeRule, Hit, Scan, ScanFactory, Scanner};
use crate::exfil::open_construct;
use crate::util::{drive_regex, find_ci, QuoteLines, QuoteMarkers, TagFinder};

pub const DETECTOR: &str = "dlp.sanitize";
pub const RULE_SCRIPT: &str = "dlp.sanitize.script";
pub const RULE_EVENT_HANDLER: &str = "dlp.sanitize.event_handler";
pub const RULE_JS_URL: &str = "dlp.sanitize.js_url";

const SCRIPT_CAP: usize = 16 * 1024;

const JS_SCHEME: &str =
    r"(?:j\s*a\s*v\s*a\s*s\s*c\s*r\s*i\s*p\s*t|v\s*b\s*s\s*c\s*r\s*i\s*p\s*t|data\s*:\s*text/html)";

struct Res {
    script_open: Regex,
    on_attr: Regex,
    js_attr: Regex,
    md_js: Regex,
}

fn res() -> &'static Res {
    static R: OnceLock<Res> = OnceLock::new();
    R.get_or_init(|| Res {
        script_open: crate::util::new_regex(r"(?i)<script\b").unwrap(),
        on_attr: crate::util::new_regex(
            r#"(?is)[\s/"']((?:on[a-z]{2,30})\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+))"#,
        )
        .unwrap(),
        js_attr: crate::util::new_regex(&format!(
            r#"(?is)[\s/"']((href|src|action|formaction|xlink:href|data|poster)\s*=\s*(?:"\s*{JS_SCHEME}[^"]*"|'\s*{JS_SCHEME}[^']*'|{JS_SCHEME}[^\s>]*))"#
        ))
        .unwrap(),
        md_js: crate::util::new_regex(&format!(r"(?i)\]\(\s{{0,3}}({JS_SCHEME}[^)\s]{{0,2048}})")).unwrap(),
    })
}

pub struct SanitizeScanner {
    action: DlpAction,
    /// The block quote the released text ends in.
    lines: QuoteLines,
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
}

impl Scanner for SanitizeScanner {
    fn holdback(&self) -> usize {
        64
    }

    fn context(&self) -> usize {
        8
    }

    fn released(&mut self, text: &str) {
        self.lines.feed(text);
    }

    fn scan(&mut self, buf: &str, from: usize, final_: bool) -> Scan {
        let r = res();
        let mut hits = Vec::new();
        let mut open_from = None;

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
        let mut clean_to: Option<usize> = None;
        let mut pos = from;
        while let Some(t) = tags.next_from(pos) {
            if clean_to == Some(t.end) {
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
            for a in r.js_attr.captures_iter(attrs) {
                if let (Some(g), Some(name)) = (a.get(1), a.get(2)) {
                    local.push(self.hit(
                        RULE_JS_URL,
                        base + g.start(),
                        base + g.end(),
                        &format!("{}=\"#\"", name.as_str()),
                        "script URL in attribute",
                    ));
                }
            }
            if local.is_empty() {
                clean_to = Some(t.end);
                pos = t.start + 1;
            } else {
                hits.extend(local);
                pos = t.end;
            }
        }

        // markdown links with script URLs
        let mut found = Vec::new();
        drive_regex(
            &r.md_js,
            buf,
            from,
            |c| {
                let g = c.get(1)?;
                Some((
                    g.end(),
                    self.hit(
                        RULE_JS_URL,
                        g.start(),
                        g.end(),
                        "#",
                        "script URL in markdown link",
                    ),
                ))
            },
            &mut found,
        );
        hits.extend(found);

        if open_from.is_none() && !final_ {
            open_from = open_construct(buf, &markers);
        }
        Scan { hits, open_from }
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
        }))
    })
}
