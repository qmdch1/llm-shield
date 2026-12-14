//! E-mail messages: Outlook `.msg` (MS-OXMSG, an OLE compound file; see
//! [`msg`]) and RFC 5322 / MIME `.eml` (see [`mime`]). Both are parsed
//! into one [`Message`] model and forwarded as extracted text like every
//! other document:
//!
//! ```text
//! [document: mail.msg (MSG, 2 attachments)]
//! --- message ---
//! From: ... / To: ... / Cc: ... / Date: ... / Subject: ...
//! --- message body ---
//! --- attachments ---
//! 1. report.pdf (application/pdf, 48211 bytes)
//! --- attachment 1: report.pdf ---
//! [document: report.pdf (PDF, 3 pages)]
//! ...
//! ```
//!
//! * **Bodies**: plain text, HTML (its text: tags, entities, hidden
//!   elements as for HTML documents; `<style>` sheets dropped) and RTF
//!   (MSG compressed RTF, through the RTF extractor). Outlook keeps the
//!   same body in two or three representations; one that adds less than
//!   10 % new words to the bodies already forwarded is inspected only, so
//!   a payload that exists in one representation alone is still read and
//!   forwarded.
//! * **Attachments** are inspected as their own items, recursively
//!   ([`Ctx::inspect_nested`], sharing the message's budgets; at most
//!   [`MAX_ATTACHMENTS`] per message, [`MAX_NESTED_DEPTH`] levels):
//!   documents (their forwarded text becomes a section), pictures (OCR /
//!   metafile text like pictures inside documents), attached messages
//!   (`.msg` embedded messages, `message/rfc822` parts) in place. Content
//!   that cannot be inspected follows the policy for embedded objects:
//!   `doc.embedded_object` (High), never forwarded — formats Shield does
//!   not read (archives, executables, audio, ...), encrypted or corrupt
//!   files, attachments over a limit or nested too deeply, OLE object
//!   attachments. Attachments by reference (links to files) are
//!   `doc.external_reference` (High for local / network paths, otherwise
//!   Medium). A picture that cannot be read is `doc.image_not_inspected`.
//! * Signals of attachments keep their id and severity, prefixed with the
//!   attachment's location.

pub(crate) mod lzfu;
pub(crate) mod mime;
pub(crate) mod msg;

use super::{picture, text_overlap, Ctx, Section};
use crate::{MediaError, MediaInput, MediaKind, Severity, TextSource};

/// Most attachments inspected per message (all nesting levels count
/// separately); more are `doc.embedded_object`.
pub(crate) const MAX_ATTACHMENTS: usize = 64;

/// A parsed message.
#[derive(Debug, Default)]
pub(crate) struct Message {
    /// Display headers in order (`From`, `To`, `Cc`, `Bcc`, `Date`,
    /// `Subject`).
    pub headers: Vec<(&'static str, String)>,
    pub plain: Option<String>,
    /// HTML source (decoded to UTF-8).
    pub html: Option<String>,
    /// Decompressed RTF.
    pub rtf: Option<Vec<u8>>,
    pub attachments: Vec<Attachment>,
    /// Body representations that could not be read.
    pub problems: Vec<String>,
}

#[derive(Debug)]
pub(crate) struct Attachment {
    pub name: String,
    pub mime: Option<String>,
    pub content: Content,
}

#[derive(Debug)]
pub(crate) enum Content {
    Bytes(Vec<u8>),
    Message(Box<Message>),
    /// Attached by reference: the path / URL.
    Link(String),
    /// Not inspectable (the reason).
    Unreadable(String),
}

/// Display name of an attachment: no path, no control characters,
/// bounded.
pub(crate) fn clean_name(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
    let n: String = base.chars().filter(|c| !c.is_control()).take(120).collect();
    n.trim().to_string()
}

/// The text of an HTML body: `<style>` sheets dropped, the rest as for
/// HTML documents (hidden elements reported).
fn html_body_text(html: &str, cx: &mut Ctx<'_>) -> Result<String, MediaError> {
    let lower = html.to_ascii_lowercase();
    let mut s = String::with_capacity(html.len());
    let mut i = 0usize;
    while let Some(j) = lower[i..].find("<style") {
        let start = i + j;
        s.push_str(&html[i..start]);
        let end = lower[start..]
            .find("</style")
            .map_or(html.len(), |k| start + k);
        i = lower[end..].find('>').map_or(html.len(), |k| end + k + 1);
    }
    s.push_str(&html[i..]);
    super::plain::html_text(&s, cx)
}

/// Adds the sections of `m` (titles prefixed with `prefix`). Attachments
/// are inspected here.
pub(crate) fn render(
    cx: &mut Ctx<'_>,
    m: &Message,
    prefix: &str,
    sections: &mut Vec<Section>,
) -> Result<(), MediaError> {
    let part = |what: &str| TextSource::Embedded {
        page: None,
        part: format!("{prefix}{what}"),
    };
    let mut head = String::new();
    for (k, v) in &m.headers {
        if !v.trim().is_empty() {
            head.push_str(&format!("{k}: {}\n", v.trim()));
        }
    }
    sections.push(Section::text(
        format!("{prefix}message"),
        head,
        part("headers"),
    ));

    // Bodies, de-duplicated across representations.
    let mut bodies: Vec<(String, String, Vec<Section>)> = Vec::new();
    if let Some(p) = &m.plain {
        bodies.push(("message body".into(), p.clone(), Vec::new()));
    }
    let other_body = |m: &Message| m.plain.as_deref().is_some_and(|p| !p.trim().is_empty());
    if let Some(h) = &m.html {
        match html_body_text(h, cx) {
            Ok(t) => bodies.push(("message body (HTML)".into(), t, Vec::new())),
            Err(e @ MediaError::DeadlineExceeded { .. }) => return Err(e),
            Err(e) => body_problem(cx, prefix, "HTML", &e, other_body(m))?,
        }
    }
    if let Some(r) = &m.rtf {
        let has_other = other_body(m) || m.html.is_some();
        match super::rtf::extract(cx, r) {
            Ok(doc) => {
                let mut extra = Vec::new();
                let mut text = String::new();
                for (k, s) in doc.sections.into_iter().enumerate() {
                    if k == 0 {
                        text = s
                            .chunks
                            .iter()
                            .map(|c| c.text.as_str())
                            .collect::<Vec<_>>()
                            .join("\n");
                    } else if s.title != "metadata" {
                        let mut s = s;
                        s.title = format!("{prefix}message RTF {}", s.title);
                        extra.push(s);
                    }
                }
                bodies.push(("message body (RTF)".into(), text, extra));
            }
            Err(e @ (MediaError::DeadlineExceeded { .. } | MediaError::ModelsMissing { .. })) => {
                return Err(e)
            }
            Err(e) => body_problem(cx, prefix, "RTF", &e, has_other)?,
        }
    }
    for p in &m.problems {
        cx.signal(
            "doc.email_body_not_inspected",
            Severity::Low,
            format!("{prefix}message: {p}"),
        );
    }
    let mut forwarded: Vec<String> = Vec::new();
    for (title, text, extra) in bodies {
        let dup =
            !text.trim().is_empty() && forwarded.iter().any(|f| text_overlap(&text, f) >= 0.9);
        let mut s = Section::text(format!("{prefix}{title}"), text.clone(), part(&title));
        s.forward = !dup;
        sections.push(s);
        if !dup && !text.trim().is_empty() {
            forwarded.push(text);
        }
        sections.extend(extra);
    }

    // Attachments.
    if m.attachments.is_empty() {
        return Ok(());
    }
    let mut list = String::new();
    for (n, a) in m.attachments.iter().enumerate() {
        let what = match &a.content {
            Content::Bytes(b) => format!(
                "{}, {} bytes",
                a.mime.as_deref().unwrap_or("application/octet-stream"),
                b.len()
            ),
            Content::Message(_) => "attached message".into(),
            Content::Link(t) => format!("link to {}", super::zip::short(t)),
            Content::Unreadable(_) => "not inspected".into(),
        };
        list.push_str(&format!("{}. {} ({what})\n", n + 1, a.name));
    }
    sections.push(Section::text(
        format!("{prefix}attachments"),
        list,
        part("attachments"),
    ));
    for (n, a) in m.attachments.iter().enumerate() {
        cx.tick("document:attachments")?;
        let loc = format!("{prefix}attachment {}: {}", n + 1, a.name);
        if n >= MAX_ATTACHMENTS {
            not_inspected(
                cx,
                &loc,
                &format!("more than {MAX_ATTACHMENTS} attachments"),
            );
            continue;
        }
        match &a.content {
            Content::Unreadable(why) => not_inspected(cx, &loc, why),
            Content::Link(target) => {
                let sev = if super::ole::local_path(target) {
                    Severity::High
                } else {
                    Severity::Medium
                };
                cx.signal(
                    "doc.external_reference",
                    sev,
                    format!(
                        "{loc}: attachment by reference to {}",
                        super::zip::short(target)
                    ),
                );
            }
            Content::Message(inner) => {
                // Parsing already bounded the nesting (MAX_NESTED_DEPTH).
                cx.depth += 1;
                let r = render(cx, inner, &format!("{loc}: "), sections);
                cx.depth -= 1;
                r?;
            }
            Content::Bytes(b) => attachment_bytes(cx, b, a, &loc, sections)?,
        }
    }
    Ok(())
}

fn body_problem(
    cx: &mut Ctx<'_>,
    prefix: &str,
    what: &str,
    e: &MediaError,
    has_other: bool,
) -> Result<(), MediaError> {
    if !has_other {
        return Err(MediaError::UnsupportedFormat {
            kind: MediaKind::Document,
            detected: Some("application/vnd.ms-outlook"),
            reason: format!(
                "the {what} body of the message cannot be read ({})",
                e.code()
            ),
        });
    }
    cx.signal(
        "doc.email_body_not_inspected",
        Severity::Low,
        format!("{prefix}message: {what} body not read ({e})"),
    );
    Ok(())
}

/// An attachment that cannot be inspected: never forwarded, reported like
/// an embedded object.
fn not_inspected(cx: &mut Ctx<'_>, loc: &str, why: &str) {
    cx.signal(
        "doc.embedded_object",
        Severity::High,
        format!("{loc}: not inspected, not forwarded ({why})"),
    );
}

fn attachment_bytes(
    cx: &mut Ctx<'_>,
    b: &[u8],
    a: &Attachment,
    loc: &str,
    sections: &mut Vec<Section>,
) -> Result<(), MediaError> {
    if b.is_empty() {
        return Ok(());
    }
    if !matches!(picture::classify(b), picture::Kind::Other(_)) {
        picture::inspect(cx, b, loc, false, sections)?;
        return Ok(());
    }
    let input = MediaInput {
        kind: MediaKind::Document,
        // The declared type of an attachment is the sender's claim and
        // often generic: the content decides.
        declared_mime: None,
        filename: Some(a.name.clone()),
        bytes: b.to_vec(),
    };
    match cx.inspect_nested(&input) {
        Ok(r) => {
            let fwd = match &r.forward {
                crate::Forward::Text(t) => t.clone(),
                crate::Forward::Bytes { .. } => String::new(),
            };
            sections.push(Section::text(
                loc.to_string(),
                fwd.clone(),
                TextSource::Embedded {
                    page: None,
                    part: loc.to_string(),
                },
            ));
            // Text the attachment inspected but did not forward (decoded
            // markup, metadata of its pictures): inspected only here too.
            let mut extra = Section::new(format!("{loc} (inspected only)"));
            extra.forward = false;
            // Forwarded chunks come first and in order: one cursor through
            // the forwarded text finds them in linear time.
            let mut pos = 0usize;
            for c in r.extracted_text {
                cx.tick("document:attachments")?;
                let t = c.text.trim();
                match fwd.get(pos..).and_then(|rest| rest.find(t)) {
                    Some(at) if !t.is_empty() => pos += at + t.len(),
                    _ => extra.chunks.push(c),
                }
            }
            sections.push(extra);
            for s in r.signals {
                if s.severity == Severity::Info {
                    continue;
                }
                cx.signal(s.rule_id, s.severity, format!("{loc}: {}", s.detail));
            }
            Ok(())
        }
        // The message's own budgets and engines: the whole message fails.
        Err(
            e @ (MediaError::DeadlineExceeded { .. }
            | MediaError::ModelsMissing { .. }
            | MediaError::Internal(_)),
        ) => Err(e),
        Err(
            e @ MediaError::TooLarge {
                what: "decompressed_bytes",
                ..
            },
        ) => Err(e),
        Err(e) => {
            not_inspected(cx, loc, &format!("{}: {e}", e.code()));
            Ok(())
        }
    }
}

#[cfg(test)]
pub(super) mod tests;
