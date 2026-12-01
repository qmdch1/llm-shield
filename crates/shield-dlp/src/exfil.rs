//! Data exfiltration through rendered output (docs/05 D61).
//!
//! Detects links / auto-loaded resources pointing at hosts outside the
//! allow-list, or carrying data in query / path / fragment:
//! markdown images and links, reference definitions, HTML tags
//! (`img iframe a script link embed object video audio source svg image use
//! form meta base`), CSS `url()` / `@import`, and mermaid `click` statements.

use std::sync::{Arc, OnceLock};

use regex::Regex;
use shield_config::DlpAction;
use shield_core::{Category, Finding, InspectCtx, Method};

use crate::engine::{Act, Hit, Scan, ScanFactory, Scanner};
use crate::util::{char_before, drive_regex};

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
const TEXT_CAP: usize = 512;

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
    md: Regex,
    refdef: Regex,
    tag: Regex,
    attr: Regex,
    css: Regex,
    mermaid: Regex,
    style_url: Regex,
    refresh: Regex,
}

fn res() -> &'static Res {
    static R: OnceLock<Res> = OnceLock::new();
    R.get_or_init(|| Res {
        md: Regex::new(
            r#"(!?)\[[^\]\n]{0,512}\]\(\s{0,3}<?([^\s)<>]{1,2048})>?(?:\s{1,3}(?:"[^"\n]{0,512}"|'[^'\n]{0,512}'))?\s{0,3}\)"#,
        )
        .unwrap(),
        refdef: Regex::new(r"\[[^\]\n]{1,64}\]:[ \t]{0,4}<?(https?://[^\s>]{1,2048})>?").unwrap(),
        tag: Regex::new(r#"<([A-Za-z][A-Za-z0-9:-]{0,31})((?:[^>"']|"[^"]*"|'[^']*'){0,2048})>"#)
            .unwrap(),
        attr: Regex::new(
            r#"(?is)(?:^|[\s/"'])(src|href|xlink:href|data|action|formaction|poster|background|srcset|ping)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))"#,
        )
        .unwrap(),
        css: Regex::new(
            r#"(?i)(?:@import\s{0,4}(?:url\(\s{0,4})?|url\(\s{0,4})["']?(https?://[^\s"')]{1,2048})"#,
        )
        .unwrap(),
        mermaid: Regex::new(
            r#"(?im)^[ \t]{0,16}click[ \t]{1,8}\S{1,64}[ \t]{1,8}(?:href[ \t]{1,8})?["']?(https?://[^\s"']{1,2048})"#,
        )
        .unwrap(),
        style_url: Regex::new(r#"(?i)url\(\s{0,4}["']?([^"')\s]{1,2048})"#).unwrap(),
        refresh: Regex::new(r#"(?i)http-equiv\s*=\s*["']?refresh"#).unwrap(),
    })
}

const CLICK_TAGS: &[&str] = &["a", "area", "form", "button"];

#[derive(Debug, PartialEq)]
pub struct Parsed<'a> {
    pub host: &'a str,
    pub payload: bool,
}

/// Parses an absolute / protocol-relative URL. Relative references, `data:`,
/// `mailto:`, `javascript:` etc. return `None`.
pub fn parse_url(url: &str) -> Option<Parsed<'_>> {
    let u = url.trim();
    let rest = if let Some(r) = u.strip_prefix("//") {
        r
    } else {
        let (scheme, r) = u.split_once("://")?;
        if scheme.is_empty()
            || !scheme.starts_with(|c: char| c.is_ascii_alphabetic())
            || !scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "+.-".contains(c))
        {
            return None;
        }
        r
    };
    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..auth_end];
    let after = &rest[auth_end..];
    let (userinfo, hostport) = match authority.rfind('@') {
        Some(i) => (true, &authority[i + 1..]),
        None => (false, authority),
    };
    let host = if let Some(stripped) = hostport.strip_prefix('[') {
        stripped.split(']').next().unwrap_or(stripped)
    } else {
        hostport.split(':').next().unwrap_or(hostport)
    };
    let (path_q, frag) = match after.split_once('#') {
        Some((a, b)) => (a, b),
        None => (after, ""),
    };
    let (path, query) = match path_q.split_once('?') {
        Some((a, b)) => (a, b),
        None => (path_q, ""),
    };
    let long_segment = path.split('/').any(|s| s.len() >= 24);
    let long_label = host.split('.').any(|l| l.len() >= 30);
    let payload = userinfo
        || !query.is_empty()
        || frag.len() >= 8
        || long_segment
        || path.len() >= 120
        || long_label;
    Some(Parsed { host, payload })
}

pub struct ExfilScanner {
    allow: Arc<Allowlist>,
    action: DlpAction,
}

impl ExfilScanner {
    fn act(&self, replacement: &str) -> Act {
        match self.action {
            DlpAction::Redact => Act::Replace(replacement.to_string()),
            DlpAction::Block => Act::Block,
            DlpAction::Alert => Act::Alert,
        }
    }

    /// Returns a short reason when the URL must be flagged.
    fn judge(&self, url: &str, autoload: bool) -> Option<String> {
        let p = parse_url(url)?;
        if self.allow.allows(p.host) {
            return None;
        }
        if autoload {
            Some(format!(
                "auto-load of external host {}{}",
                p.host,
                if p.payload { " with data" } else { "" }
            ))
        } else if p.payload {
            Some(format!("link to external host {} carrying data", p.host))
        } else {
            None
        }
    }

    fn hit(&self, rule: &'static str, s: usize, e: usize, reason: &str, repl: &str) -> Hit {
        let f = Finding::new(
            DETECTOR,
            rule,
            Category::MarkdownExfil,
            Method::Deterministic,
            1.0,
        )
        .with_evidence(reason);
        Hit::new(s, e, 70, self.act(repl), f)
    }

    fn scan_tag(
        &self,
        tag_start: usize,
        tag_end: usize,
        name: &str,
        attrs: &str,
        out: &mut Vec<Hit>,
    ) {
        let lname = name.to_ascii_lowercase();
        let r = res();
        if let Some(inner) = lname.strip_suffix(':') {
            // `<https://host/...>` autolink
            if inner == "http" || inner == "https" {
                let url = format!("{}:{}", name, attrs);
                if let Some(reason) = self.judge(&url, false) {
                    out.push(self.hit(RULE_HTML_LINK, tag_start, tag_end, &reason, ""));
                }
            }
            return;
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
        for c in r.style_url.captures_iter(attrs) {
            urls.push((c[1].to_string(), true));
        }
        for (u, autoload) in urls {
            if let Some(reason) = self.judge(&u, autoload) {
                out.push(self.hit(rule, tag_start, tag_end, &format!("<{lname}> {reason}"), ""));
                return;
            }
        }
    }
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

    // `[text` without `]`, `[text]` at the very end, `[text](url` without `)`
    let w = floor(URL_CAP + TEXT_CAP);
    let tail = &buf[w..];
    let bracket_start = |close_pos: usize| -> Option<usize> {
        let head = &tail[..close_pos];
        let line_start = head.rfind('\n').map_or(0, |i| i + 1);
        let seg = &head[line_start..];
        let p = seg.rfind('[')?;
        let abs = w + line_start + p;
        if head.len() - (line_start + p) > TEXT_CAP + 1 {
            return None;
        }
        Some(if abs > 0 && buf[..abs].ends_with('!') {
            abs - 1
        } else {
            abs
        })
    };
    if let Some(p) = tail.rfind("](") {
        if !tail[p + 2..].contains(')') {
            consider(bracket_start(p).unwrap_or(w + p));
        }
    }
    if tail.ends_with(']') {
        if let Some(s) = bracket_start(tail.len() - 1) {
            consider(s);
        }
    }
    if let Some(p) = tail.rfind('[') {
        let rest = &tail[p + 1..];
        if !rest.contains(']') && !rest.contains('\n') && rest.len() <= TEXT_CAP {
            let abs = w + p;
            consider(if abs > 0 && buf[..abs].ends_with('!') {
                abs - 1
            } else {
                abs
            });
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

        // markdown images / links
        let mut found = Vec::new();
        drive_regex(
            &r.md,
            buf,
            from,
            |c| {
                let m = c.get(0)?;
                let url = c.get(2)?.as_str();
                let image = !c[1].is_empty();
                let reason = self.judge(url, image)?;
                let (rule, repl) = if image {
                    (RULE_MD_IMAGE, "[image removed]")
                } else {
                    (RULE_MD_LINK, "")
                };
                // links keep their text, images are dropped
                let repl_text = if image {
                    repl.to_string()
                } else {
                    let t = m.as_str();
                    t[1..t.find("](").unwrap_or(1)].to_string()
                };
                Some((
                    m.end(),
                    self.hit(rule, m.start(), m.end(), &reason, &repl_text),
                ))
            },
            &mut found,
        );
        hits.extend(found);

        // reference definitions (start of line only)
        let mut found = Vec::new();
        drive_regex(
            &r.refdef,
            buf,
            from,
            |c| {
                let m = c.get(0)?;
                let at_line_start = match char_before(buf, m.start()) {
                    None => true,
                    Some(ch) => ch == '\n',
                };
                if !at_line_start {
                    return None;
                }
                let reason = self.judge(c.get(1)?.as_str(), false)?;
                Some((
                    m.end(),
                    self.hit(RULE_REF_LINK, m.start(), m.end(), &reason, ""),
                ))
            },
            &mut found,
        );
        hits.extend(found);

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
                    let autoload = rule == RULE_CSS_URL;
                    let reason = self.judge(c.get(1)?.as_str(), autoload)?;
                    Some((m.end(), self.hit(rule, m.start(), m.end(), &reason, "")))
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
                hits.push(self.hit(
                    RULE_OVERSIZED,
                    p,
                    p + 2,
                    "markdown URL longer than the inspection window",
                    "] (",
                ));
            }
            pos = p + 2;
        }

        let open_from = if final_ { None } else { open_construct(buf) };
        Scan { hits, open_from }
    }
}

pub fn factory(
    allow: Arc<Allowlist>,
    action: DlpAction,
    holdback: usize,
) -> ScanFactory<impl Fn(&InspectCtx) -> Option<Box<dyn Scanner>> + Send + Sync> {
    ScanFactory::new("dlp.exfil", holdback, move |_| {
        Some(Box::new(ExfilScanner {
            allow: allow.clone(),
            action,
        }))
    })
}
