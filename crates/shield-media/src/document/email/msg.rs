//! Outlook messages (MS-OXMSG): an OLE compound file of property streams.
//!
//! * Message properties: subject (`0037`), sender (`0C1A` name, `5D01` /
//!   `0C1F` address), recipients (`__recip_version1.0_#*` storages: `3001`
//!   name, `39FE` / `3003` address, `0C15` type; `0E04` / `0E03` / `0E02`
//!   display lists as a fallback), submit / delivery time (`0039` /
//!   `0E06`), bodies: plain `1000`, HTML `1013`, compressed RTF `1009`
//!   ([`super::lzfu`], then the RTF extractor). String properties are
//!   `001F` (UTF-16) or `001E` (8-bit, in the message code page `3FFD` /
//!   `3FDE`, default windows-1252).
//! * Attachments (`__attach_version1.0_#*`, in order): file name `3707` /
//!   `3704` / `3001`, MIME type `370E`, method `3705` (1 by value, 2-4 by
//!   reference, 5 embedded message, 6 OLE object), data `3701` (binary) or
//!   the `3701000D` storage (an embedded message: read recursively, at
//!   most [`MAX_NESTED_DEPTH`] levels; any other storage is an OLE object
//!   that is not opened).
//!
//! Only the storages the format defines are listed (bounded by the OLE
//! reader's per-storage limit); every stream read is charged to the
//! document budget.

use encoding_rs::Encoding;

use super::{clean_name, Attachment, Content, Message};
use crate::document::ole::{u32_at, utf16le, Ole};
use crate::document::{Ctx, Doc, MAX_NESTED_DEPTH};
use crate::MediaError;

const MIME: &str = "application/vnd.ms-outlook";

/// Fixed-size properties of a `__properties_version1.0` stream:
/// `(property id, type, 8 value bytes)`.
fn fixed_props(b: &[u8], header: usize) -> Vec<(u16, u16, [u8; 8])> {
    let mut out = Vec::new();
    let mut at = header;
    while at + 16 <= b.len() && out.len() < 4096 {
        let tag = u32_at(b, at).unwrap_or(0);
        let mut v = [0u8; 8];
        v.copy_from_slice(&b[at + 8..at + 16]);
        out.push(((tag >> 16) as u16, tag as u16, v));
        at += 16;
    }
    out
}

fn int_prop(props: &[(u16, u16, [u8; 8])], id: u16) -> Option<u32> {
    props
        .iter()
        .find(|(i, t, _)| *i == id && *t == 0x0003)
        .map(|(_, _, v)| u32::from_le_bytes([v[0], v[1], v[2], v[3]]))
}

fn time_prop(props: &[(u16, u16, [u8; 8])], id: u16) -> Option<String> {
    let (_, _, v) = props.iter().find(|(i, t, _)| *i == id && *t == 0x0040)?;
    filetime(u64::from_le_bytes(*v))
}

/// FILETIME (100 ns since 1601-01-01 UTC) as `YYYY-MM-DD HH:MM:SS UTC`.
fn filetime(ft: u64) -> Option<String> {
    let secs = ft / 10_000_000;
    let unix = secs.checked_sub(11_644_473_600)?;
    let days = i64::try_from(unix / 86_400).ok()?;
    let rem = unix % 86_400;
    // Civil date from days since 1970-01-01 (H. Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    Some(format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02} UTC",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    ))
}

/// One message (the root, or an embedded message storage).
struct Reader<'o, 'b> {
    ole: &'o mut Ole<'b>,
    /// Storage path of the message (`""` = root), no trailing slash.
    base: String,
    enc: &'static Encoding,
}

impl Reader<'_, '_> {
    fn path(&self, name: &str) -> String {
        if self.base.is_empty() {
            name.to_string()
        } else {
            format!("{}/{name}", self.base)
        }
    }

    fn stream(
        &mut self,
        storage: &str,
        name: &str,
        cx: &mut Ctx<'_>,
    ) -> Result<Option<Vec<u8>>, MediaError> {
        let p = if storage.is_empty() {
            self.path(name)
        } else {
            self.path(&format!("{storage}/{name}"))
        };
        self.ole.read_opt(&p, cx)
    }

    /// A string property of `storage` (`""` = the message itself).
    fn string(
        &mut self,
        storage: &str,
        id: u16,
        cx: &mut Ctx<'_>,
    ) -> Result<Option<String>, MediaError> {
        if let Some(b) = self.stream(storage, &format!("__substg1.0_{id:04X}001F"), cx)? {
            return Ok(Some(utf16le(&b).trim_end_matches('\0').to_string()));
        }
        if let Some(b) = self.stream(storage, &format!("__substg1.0_{id:04X}001E"), cx)? {
            let b = b.strip_suffix(&[0]).unwrap_or(&b);
            return Ok(Some(
                self.enc
                    .decode_without_bom_handling(b)
                    .0
                    .trim_end_matches('\0')
                    .to_string(),
            ));
        }
        Ok(None)
    }

    fn props(
        &mut self,
        storage: &str,
        header: usize,
        cx: &mut Ctx<'_>,
    ) -> Result<Vec<(u16, u16, [u8; 8])>, MediaError> {
        Ok(self
            .stream(storage, "__properties_version1.0", cx)?
            .map(|b| fixed_props(&b, header))
            .unwrap_or_default())
    }

    fn storages(&self, prefix: &str) -> Vec<String> {
        let mut v: Vec<String> = self
            .ole
            .list(&self.base)
            .into_iter()
            .filter(|e| !e.stream && e.name.starts_with(prefix))
            .map(|e| e.name)
            .collect();
        v.sort();
        v
    }
}

/// Reads the message stored at `base`.
fn read(
    cx: &mut Ctx<'_>,
    ole: &mut Ole<'_>,
    base: &str,
    depth: u32,
) -> Result<Message, MediaError> {
    cx.deadline.check("document:msg")?;
    let mut r = Reader {
        ole,
        base: base.to_string(),
        enc: encoding_rs::WINDOWS_1252,
    };
    // The top-level property stream has a 32-byte header, embedded
    // messages 24.
    let props = r.props("", if base.is_empty() { 32 } else { 24 }, cx)?;
    if let Some(e) = int_prop(&props, 0x3FFD)
        .or_else(|| int_prop(&props, 0x3FDE))
        .and_then(|cp| crate::document::encoding::for_codepage(i64::from(cp)))
    {
        if e != encoding_rs::UTF_8 {
            r.enc = e;
        }
    }
    let mut m = Message::default();
    let sender_name = r.string("", 0x0C1A, cx)?.unwrap_or_default();
    let sender_addr = match r.string("", 0x5D01, cx)? {
        Some(a) => a,
        None => r.string("", 0x0C1F, cx)?.unwrap_or_default(),
    };
    let from = match (sender_name.trim(), sender_addr.trim()) {
        ("", a) => a.to_string(),
        (n, "") => n.to_string(),
        (n, a) if n == a => n.to_string(),
        (n, a) => format!("{n} <{a}>"),
    };
    m.headers.push(("From", from));
    // Recipients by type.
    let mut lists: [Vec<String>; 3] = Default::default();
    for (k, rs) in r.storages("__recip_version1.0_#").into_iter().enumerate() {
        if k >= 4096 {
            break;
        }
        cx.tick("document:msg")?;
        let name = r.string(&rs, 0x3001, cx)?.unwrap_or_default();
        let addr = match r.string(&rs, 0x39FE, cx)? {
            Some(a) => a,
            None => r.string(&rs, 0x3003, cx)?.unwrap_or_default(),
        };
        let rp = r.props(&rs, 8, cx)?;
        let kind = int_prop(&rp, 0x0C15).unwrap_or(1).clamp(1, 3) as usize - 1;
        let shown = match (name.trim(), addr.trim()) {
            ("", a) => a.to_string(),
            (n, "") => n.to_string(),
            (n, a) if n == a => n.to_string(),
            (n, a) => format!("{n} <{a}>"),
        };
        if !shown.is_empty() && lists[kind].len() < 1000 {
            lists[kind].push(shown);
        }
    }
    for (k, (label, id)) in [("To", 0x0E04u16), ("Cc", 0x0E03), ("Bcc", 0x0E02)]
        .into_iter()
        .enumerate()
    {
        let v = if lists[k].is_empty() {
            r.string("", id, cx)?.unwrap_or_default()
        } else {
            lists[k].join(", ")
        };
        m.headers.push((label, v));
    }
    if let Some(t) = time_prop(&props, 0x0039).or_else(|| time_prop(&props, 0x0E06)) {
        m.headers.push(("Date", t));
    }
    m.headers
        .push(("Subject", r.string("", 0x0037, cx)?.unwrap_or_default()));

    // Bodies.
    m.plain = r.string("", 0x1000, cx)?;
    m.html = match r.stream("", "__substg1.0_10130102", cx)? {
        Some(b) => Some(html_bytes(&b, r.enc)),
        None => r.string("", 0x1013, cx)?,
    };
    if let Some(z) = r.stream("", "__substg1.0_10090102", cx)? {
        let max = usize::try_from(cx.stream_budget()).unwrap_or(usize::MAX);
        match super::lzfu::decompress(&z, max) {
            Ok(rtf) => {
                cx.charge(rtf.len() as u64)?;
                m.rtf = Some(rtf);
            }
            Err(super::lzfu::LzfuError::TooLarge(n)) => {
                return Err(MediaError::too_large(
                    "decompressed_bytes",
                    cx.cfg.max_stream_bytes,
                    n,
                ))
            }
            Err(super::lzfu::LzfuError::Malformed(why)) => {
                m.problems
                    .push(format!("compressed RTF body not read ({why})"));
            }
        }
    }

    // Attachments.
    for (k, a) in r.storages("__attach_version1.0_#").into_iter().enumerate() {
        cx.tick("document:msg")?;
        if k >= super::MAX_ATTACHMENTS {
            m.attachments.push(Attachment {
                name: format!("attachment {}", k + 1),
                mime: None,
                content: Content::Unreadable(format!(
                    "more than {} attachments",
                    super::MAX_ATTACHMENTS
                )),
            });
            break;
        }
        let ap = r.props(&a, 8, cx)?;
        let method = int_prop(&ap, 0x3705).unwrap_or(1);
        let name = match r.string(&a, 0x3707, cx)? {
            Some(n) if !n.trim().is_empty() => n,
            _ => match r.string(&a, 0x3704, cx)? {
                Some(n) if !n.trim().is_empty() => n,
                _ => r
                    .string(&a, 0x3001, cx)?
                    .unwrap_or_else(|| format!("attachment {}", k + 1)),
            },
        };
        let name = clean_name(&name);
        let mime = r.string(&a, 0x370E, cx)?.filter(|s| !s.trim().is_empty());
        let inner = r.path(&format!("{a}/__substg1.0_3701000D"));
        let content = if r.ole.is_storage(&inner) {
            let looks_like_message =
                r.ole.list(&inner).iter().any(|e| {
                    e.name.starts_with("__substg1.0_") || e.name == "__properties_version1.0"
                });
            if method == 6 || !looks_like_message {
                Content::Unreadable("OLE object attachment (not opened)".into())
            } else if depth + 1 > MAX_NESTED_DEPTH {
                Content::Unreadable("attached messages nested too deeply".into())
            } else {
                Content::Message(Box::new(read(cx, r.ole, &inner, depth + 1)?))
            }
        } else if (2..=4).contains(&method) {
            let target = match r.string(&a, 0x370D, cx)? {
                Some(t) if !t.trim().is_empty() => t,
                _ => r.string(&a, 0x3708, cx)?.unwrap_or_else(|| name.clone()),
            };
            Content::Link(target)
        } else if let Some(data) = r.stream(&a, "__substg1.0_37010102", cx)? {
            Content::Bytes(data)
        } else if method == 6 {
            Content::Unreadable("OLE object attachment (not opened)".into())
        } else {
            Content::Unreadable("attachment without data".into())
        };
        m.attachments.push(Attachment {
            name,
            mime,
            content,
        });
    }
    Ok(m)
}

/// An HTML body stored as bytes: UTF-8 if valid, else the charset its
/// `<meta>` declares, else the message code page.
fn html_bytes(b: &[u8], enc: &'static Encoding) -> String {
    if let Ok(s) = std::str::from_utf8(b) {
        return s.trim_end_matches('\0').to_string();
    }
    let lower: String = b[..b.len().min(4096)]
        .iter()
        .map(|&c| char::from(c).to_ascii_lowercase())
        .collect();
    let declared = lower.find("charset=").and_then(|i| {
        let v = lower[i + 8..].trim_start_matches(['"', '\'']);
        let end = v
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
            .unwrap_or(v.len());
        Encoding::for_label(&v.as_bytes()[..end])
    });
    declared
        .unwrap_or(enc)
        .decode_without_bom_handling(b)
        .0
        .trim_end_matches('\0')
        .to_string()
}

/// Extracts an Outlook message.
pub(crate) fn extract(cx: &mut Ctx<'_>, ole: &mut Ole<'_>) -> Result<Doc, MediaError> {
    let depth = cx.depth;
    let m = read(cx, ole, "", depth)?;
    let mut sections = Vec::new();
    super::render(cx, &m, "", &mut sections)?;
    Ok(Doc {
        label: "MSG".into(),
        mime: MIME,
        units: Some((m.attachments.len(), "attachments")),
        sections,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filetimes() {
        // 2024-03-01 12:34:56 UTC.
        let unix = 1_709_296_496u64;
        let ft = (unix + 11_644_473_600) * 10_000_000;
        assert_eq!(filetime(ft).as_deref(), Some("2024-03-01 12:34:56 UTC"));
        assert_eq!(filetime(0), None);
        assert!(filetime(u64::MAX).is_some());
    }
}
