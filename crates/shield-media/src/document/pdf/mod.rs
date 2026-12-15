//! PDF inspection.
//!
//! * Every object of every revision is parsed (see [`store`]); encrypted
//!   files are refused (they cannot be inspected).
//! * Structural risks are searched in **all** objects (also superseded and
//!   unreferenced ones, and object-stream members): JavaScript, Launch,
//!   embedded files, SubmitForm / ImportData, remote GoTo, non-http URIs,
//!   XFA, rich media, `#xx`-obfuscated names, polyglot structure.
//! * Text: page content streams (forms recursively), annotations
//!   (contents, rich text, appearance streams), form fields, bookmarks,
//!   Info and XMP metadata, and content of earlier revisions / orphaned
//!   content streams.
//! * Images on pages are OCR'd (scanned pages first, mandatory).

mod cid;
mod codecs;
mod content;
mod filters;
mod font;
mod image;
mod lexer;
mod store;

use std::cell::{Cell, RefCell};
use std::collections::{BTreeSet, HashMap, HashSet};

use content::{area, looks_like_text_content, rect_of, Env, ImageUse, ImgSrc, Interp, Rect};
use lexer::{text_string, Dict, Obj};
use store::{Content, Store, StreamError};

use super::xml::{self, TextAndAttrs};
use super::{text_overlap, Ctx, Doc, ImageOutcome, Section};
use crate::{MediaError, MediaKind, Severity, TextSource};

fn unsupported(reason: String) -> MediaError {
    MediaError::UnsupportedFormat {
        kind: MediaKind::Document,
        detected: Some("application/pdf"),
        reason,
    }
}

fn find_ci(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle))
}

/// Markers of other formats in a byte range.
fn foreign(b: &[u8]) -> Option<&'static str> {
    for (m, what) in [
        (&b"<html"[..], "HTML"),
        (b"<script", "script"),
        (b"<body", "HTML"),
        (b"<iframe", "HTML"),
        (b"<svg", "SVG"),
        (b"<?php", "PHP"),
        (b"javascript:", "script"),
    ] {
        if find_ci(b, m) {
            return Some(what);
        }
    }
    for (m, what) in [
        (&b"PK\x03\x04"[..], "ZIP"),
        (b"MZ", "executable"),
        (b"\x7FELF", "executable"),
        (b"\xFF\xD8\xFF", "JPEG"),
        (b"\x89PNG", "PNG"),
        (b"GIF8", "GIF"),
    ] {
        if b.starts_with(m) {
            return Some(what);
        }
    }
    if memchr::memmem::find(b, b"PK\x03\x04").is_some() {
        return Some("ZIP");
    }
    None
}

/// Polyglot structure: data before the header, after the last `%%EOF`,
/// markup near the start, a ZIP central directory inside.
fn polyglot_checks(bytes: &[u8], offset: usize, store: &Store<'_>, cx: &mut Ctx<'_>) {
    if offset > 0 {
        let head = &bytes[..offset];
        match foreign(head) {
            Some(what) => cx.signal(
                "doc.polyglot",
                Severity::High,
                format!("{what} data ({offset} bytes) before the %PDF header"),
            ),
            None => cx.signal(
                "doc.polyglot",
                Severity::Medium,
                format!("{offset} bytes before the %PDF header"),
            ),
        }
    }
    let early = &bytes[offset..bytes.len().min(offset + 1024)];
    if let Some(what) = foreign(&early[early.len().min(8)..])
        .filter(|w| matches!(*w, "HTML" | "script" | "SVG" | "PHP"))
    {
        cx.signal(
            "doc.polyglot",
            Severity::High,
            format!("{what} markup right after the %PDF header"),
        );
    }
    let t = store.trailing.clone();
    if !t.is_empty() {
        let tail = &bytes[t.clone()];
        match foreign(tail) {
            Some(what) => cx.signal(
                "doc.polyglot",
                Severity::High,
                format!("{what} data ({} bytes) after the last %%EOF", t.len()),
            ),
            None => cx.signal(
                "doc.pdf_trailing_data",
                Severity::Medium,
                format!("{} bytes after the last %%EOF", t.len()),
            ),
        }
    }
    for p in memchr::memmem::find_iter(bytes, b"PK\x05\x06") {
        let Some(rec) = bytes.get(p..p + 22) else {
            continue;
        };
        let cd_size = u32::from_le_bytes([rec[12], rec[13], rec[14], rec[15]]) as usize;
        if let Some(cd) = p.checked_sub(cd_size) {
            if bytes[cd..].starts_with(b"PK\x01\x02") {
                cx.signal(
                    "doc.polyglot",
                    Severity::High,
                    "a valid ZIP central directory inside the PDF".to_string(),
                );
                break;
            }
        }
    }
}

const TEXT_KEYS: &[&[u8]] = &[
    b"Contents",
    b"T",
    b"TU",
    b"TM",
    b"V",
    b"DV",
    b"Title",
    b"Subject",
    b"Author",
    b"Keywords",
    b"Creator",
    b"Producer",
    b"ActualText",
    b"Alt",
    b"E",
    b"RC",
    b"Subj",
    b"CA",
    b"RC",
];

/// Most annotations read per page; more are signalled
/// (`doc.text_truncated`). Proposed configuration key:
/// `inbound.media.inspect.document.max_pdf_annotations`.
const MAX_ANNOTS_PER_PAGE: usize = 10_000;
/// Most appearance states (normal appearance streams) read per annotation.
const MAX_APPEARANCES: usize = 16;
/// Most form field nodes read per document.
const MAX_FIELDS: usize = 50_000;
/// Most choice options read per form field.
const MAX_OPTIONS: usize = 1000;
/// Most bookmarks (outline items) read per document.
const MAX_BOOKMARKS: usize = 10_000;
/// Deepest form field / bookmark nesting read.
const MAX_TREE_DEPTH: usize = 32;

/// Structural risk scan over every object definition.
fn scan_structure(store: &Store<'_>, cx: &mut Ctx<'_>) -> Result<(), MediaError> {
    let mut links = 0usize;
    for e in &store.entries {
        cx.tick("pdf:structure")?;
        let mut stack: Vec<&Obj> = vec![&e.obj];
        let id = format!("obj {}", e.num);
        // Every node is scanned: the parsed objects are bounded by the
        // parsed-memory budget, the deadline bounds the time.
        while let Some(o) = stack.pop() {
            cx.tick("pdf:structure")?;
            match o {
                Obj::Array(a) => stack.extend(a.iter()),
                Obj::Dict(d) => {
                    scan_dict(store, d, &id, &mut links, cx);
                    stack.extend(d.0.iter().map(|(_, v)| v));
                }
                _ => {}
            }
        }
    }
    if links > 0 {
        cx.signal(
            "doc.pdf_actions",
            Severity::Info,
            format!("{links} http(s) / mailto link actions"),
        );
    }
    for n in store.obfuscated.iter().collect::<BTreeSet<_>>() {
        cx.signal(
            "doc.pdf_obfuscated_name",
            Severity::High,
            format!("/{n} written with #xx escapes"),
        );
    }
    Ok(())
}

fn scan_dict(store: &Store<'_>, d: &Dict, id: &str, links: &mut usize, cx: &mut Ctx<'_>) {
    let s = store.get_in(d, b"S").as_name();
    if d.has(b"JS") || s == Some(b"JavaScript") {
        let via = if d.has(b"OpenAction") {
            " (OpenAction)"
        } else {
            ""
        };
        cx.signal(
            "doc.pdf_javascript",
            Severity::High,
            format!("JavaScript action in {id}{via}"),
        );
    }
    if d.has(b"JavaScript")
        && (d.has(b"Names")
            || d.has(b"Dests")
            || d.has(b"EmbeddedFiles")
            || d.get(b"JavaScript")
                .is_some_and(|v| matches!(v, Obj::Ref(..) | Obj::Dict(_))))
    {
        cx.signal(
            "doc.pdf_javascript",
            Severity::High,
            format!("JavaScript name tree in {id}"),
        );
    }
    match s {
        Some(b"Launch") => cx.signal(
            "doc.pdf_launch",
            Severity::High,
            format!("Launch action in {id}"),
        ),
        Some(b"SubmitForm") | Some(b"ImportData") => cx.signal(
            "doc.pdf_submit_form",
            Severity::High,
            format!(
                "{} action in {id}",
                String::from_utf8_lossy(s.unwrap_or(b""))
            ),
        ),
        Some(b"GoToR") | Some(b"GoToE") => cx.signal(
            "doc.pdf_remote_goto",
            Severity::High,
            format!(
                "{} action in {id}",
                String::from_utf8_lossy(s.unwrap_or(b""))
            ),
        ),
        Some(b"RichMediaExecute") | Some(b"GoTo3DView") => cx.signal(
            "doc.pdf_rich_media",
            Severity::High,
            format!("rich-media action in {id}"),
        ),
        Some(b"URI") => {
            let uri = store
                .get_in(d, b"URI")
                .as_str()
                .map(text_string)
                .unwrap_or_default();
            let l = uri.trim().to_ascii_lowercase();
            if l.starts_with("http://") || l.starts_with("https://") || l.starts_with("mailto:") {
                *links += 1;
            } else {
                let scheme: String = l.split(':').next().unwrap_or("").chars().take(16).collect();
                let what = if l.starts_with("\\\\") || l.starts_with("//") {
                    "UNC path".to_string()
                } else if l.contains(':') {
                    format!("{scheme}: scheme")
                } else {
                    "relative target".to_string()
                };
                cx.signal(
                    "doc.pdf_uri_scheme",
                    Severity::High,
                    format!("URI action with {what} in {id}"),
                );
            }
        }
        _ => {}
    }
    if d.is_type(b"EmbeddedFile")
        || d.has(b"EmbeddedFiles")
        || d.has(b"EF")
        || store.get_in(d, b"Subtype").as_name() == Some(b"FileAttachment")
    {
        cx.signal(
            "doc.pdf_embedded_file",
            Severity::High,
            format!("embedded file in {id}"),
        );
    }
    if d.has(b"XFA") {
        cx.signal("doc.pdf_xfa", Severity::High, format!("XFA form in {id}"));
    }
    let sub = store.get_in(d, b"Subtype").as_name();
    let ty = d.name(b"Type");
    if matches!(sub, Some(b"RichMedia" | b"3D" | b"Flash"))
        || ty.is_some_and(|t| t.starts_with(b"RichMedia"))
    {
        cx.signal(
            "doc.pdf_rich_media",
            Severity::High,
            format!("rich media / 3D content in {id}"),
        );
    }
}

/// Default-off optional content groups.
fn ocg_off(store: &Store<'_>, catalog: &Dict) -> HashSet<u32> {
    let mut off = HashSet::new();
    let Some(ocp) = store.dict(catalog.get(b"OCProperties").unwrap_or(&Obj::Null)) else {
        return off;
    };
    let refs = |o: &Obj| -> Vec<u32> {
        store
            .deref(o)
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|x| {
                        if let Obj::Ref(n, _) = x {
                            Some(*n)
                        } else {
                            None
                        }
                    })
                    .collect()
            })
            .unwrap_or_default()
    };
    let Some(d) = store.dict(ocp.get(b"D").unwrap_or(&Obj::Null)) else {
        return off;
    };
    if store.get_in(d, b"BaseState").as_name() == Some(b"OFF") {
        let on: HashSet<u32> = refs(d.get(b"ON").unwrap_or(&Obj::Null))
            .into_iter()
            .collect();
        for n in refs(ocp.get(b"OCGs").unwrap_or(&Obj::Null)) {
            if !on.contains(&n) {
                off.insert(n);
            }
        }
    }
    off.extend(refs(d.get(b"OFF").unwrap_or(&Obj::Null)));
    off
}

/// A page: its dictionary and resources stay in the store (shared
/// resources are referenced, never copied per page).
struct PageInfo<'s> {
    idx: Option<usize>,
    dict: &'s Dict,
    resources: &'s Dict,
    page_box: Rect,
}

/// Resources of a page tree without any.
static NO_RESOURCES: Dict = Dict(Vec::new());

#[allow(clippy::too_many_arguments)]
fn walk_pages<'s>(
    store: &'s Store<'_>,
    node: &'s Obj,
    res: &'s Dict,
    media: Rect,
    crop: Option<Rect>,
    out: &mut Vec<PageInfo<'s>>,
    visited: &mut HashSet<usize>,
    depth: usize,
    cx: &mut Ctx<'_>,
) -> Result<(), MediaError> {
    cx.tick("pdf:pages")?;
    if depth > 64 {
        return Ok(());
    }
    let idx = store.ref_index(node);
    if let Some(i) = idx {
        if !visited.insert(i) {
            return Ok(());
        }
    }
    let Some(d) = store.dict(node) else {
        return Ok(());
    };
    let res = store
        .dict(d.get(b"Resources").unwrap_or(&Obj::Null))
        .unwrap_or(res);
    let media = d
        .get(b"MediaBox")
        .and_then(|o| rect_of(store, o))
        .unwrap_or(media);
    let crop = d.get(b"CropBox").and_then(|o| rect_of(store, o)).or(crop);
    let kids = store.get_in(d, b"Kids").as_array();
    if d.is_type(b"Pages") || (kids.is_some() && !d.is_type(b"Page")) {
        for k in kids.unwrap_or(&[]) {
            walk_pages(store, k, res, media, crop, out, visited, depth + 1, cx)?;
        }
        return Ok(());
    }
    let page_box = match crop {
        Some(c) => {
            let r = [
                c[0].max(media[0]),
                c[1].max(media[1]),
                c[2].min(media[2]),
                c[3].min(media[3]),
            ];
            if area(r) > 0.0 {
                r
            } else {
                media
            }
        }
        None => media,
    };
    out.push(PageInfo {
        idx,
        dict: d,
        resources: res,
        page_box,
    });
    if out.len() > cx.cfg.max_pages as usize {
        return Err(MediaError::too_large(
            "pages",
            u64::from(cx.cfg.max_pages),
            out.len() as u64,
        ));
    }
    Ok(())
}

/// Concatenated content streams of a page. Undecodable content is a page
/// that cannot be inspected: refused.
fn page_content(
    store: &Store<'_>,
    d: &Dict,
    page: usize,
    cx: &mut Ctx<'_>,
    interpreted: &RefCell<HashSet<usize>>,
) -> Result<Vec<u8>, MediaError> {
    let c = d.get(b"Contents").unwrap_or(&Obj::Null);
    let refs: Vec<&Obj> = match store.deref(c) {
        Obj::Array(a) => a.iter().collect(),
        _ => vec![c],
    };
    let mut out = Vec::new();
    for r in refs {
        let Some(i) = store.ref_index(r) else {
            continue;
        };
        if store.entries[i].stream.is_none() {
            continue;
        }
        match store.stream(i, cx) {
            Ok(Content::Data(data)) => {
                out.extend_from_slice(&data);
                out.push(b'\n');
                interpreted.borrow_mut().insert(i);
            }
            Ok(Content::Image { codec, .. }) => {
                return Err(unsupported(format!(
                    "page {page} content is encoded with {codec}"
                )))
            }
            Err(StreamError::TooLarge) => {
                return Err(MediaError::too_large(
                    "decompressed_bytes",
                    cx.cfg.max_stream_bytes,
                    cx.cfg.max_stream_bytes + 1,
                ))
            }
            Err(StreamError::Unsupported(f)) => {
                return Err(unsupported(format!(
                    "page {page} content uses an unsupported filter ({f})"
                )))
            }
        }
    }
    Ok(out)
}

/// Rich text (`/RC`) without markup.
fn rich_text(s: &str, cx: &mut Ctx<'_>) -> String {
    let mut h = xml::AllText::default();
    match xml::walk_str(s, "annotation rich text", false, cx, &mut h) {
        Ok(()) => h.out,
        Err(_) => s.to_string(),
    }
}

struct PageOut {
    text: String,
    annots: String,
    images: Vec<ImageUse>,
    invisible: Vec<content::InvisibleRun>,
    /// Invisible characters beyond the recorded runs (not over an image).
    invisible_extra: usize,
}

fn strings_of(store: &Store<'_>, d: &Dict) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (k, v) in &d.0 {
        if !TEXT_KEYS.contains(&k.as_slice()) {
            continue;
        }
        if let Obj::Str(s) = store.deref(v) {
            let t = text_string(s);
            if !t.trim().is_empty() {
                out.push((String::from_utf8_lossy(k).into_owned(), t));
            }
        }
    }
    out
}

#[allow(clippy::too_many_lines)]
pub(crate) fn extract(cx: &mut Ctx<'_>, bytes: &[u8], offset: usize) -> Result<Doc, MediaError> {
    let store = Store::open(bytes, offset, cx)?;
    if store.trailers.iter().any(|t| t.has(b"Encrypt")) {
        return Err(unsupported("encrypted PDFs cannot be inspected".into()));
    }
    polyglot_checks(bytes, offset, &store, cx);
    scan_structure(&store, cx)?;
    let a = &store.anomalies;
    if a.bad_offsets > 0 || a.disagreements > 0 {
        cx.signal(
            "doc.pdf_xref_anomaly",
            Severity::Medium,
            format!(
                "{} xref entries point at no / another object, {} objects where the xref and the file disagree",
                a.bad_offsets, a.disagreements
            ),
        );
    }
    if a.recovered {
        cx.signal(
            "doc.pdf_xref_recovered",
            Severity::Low,
            "missing or damaged cross-reference table; objects recovered by scanning",
        );
    }
    if store.eof_markers > 1 {
        cx.signal(
            "doc.pdf_incremental_update",
            Severity::Info,
            format!("{} revisions (%%EOF markers)", store.eof_markers),
        );
    }

    let catalog: &Dict = store
        .dict(store.trailer.get(b"Root").unwrap_or(&Obj::Null))
        .unwrap_or(&NO_RESOURCES);
    let env = Env {
        store: &store,
        fonts: RefCell::new(HashMap::new()),
        ocg_off: ocg_off(&store, catalog),
        interpreted: RefCell::new(HashSet::new()),
        ops: Cell::new(0),
        text_left: Cell::new(cx.cfg.max_text_bytes.saturating_mul(2)),
        max_depth: cx.cfg.max_nesting_depth as usize * 8,
    };
    let max_ops = cx.cfg.max_content_ops;

    // Pages (with every current page object when the tree is broken).
    let mut page_objs: Vec<(u32, Obj)> = store
        .effective
        .iter()
        .filter(|(_, &i)| store.entries[i].dict().is_some_and(|d| d.is_type(b"Page")))
        .map(|(&n, &i)| (n, Obj::Ref(n, store.entries[i].gen)))
        .collect();
    page_objs.sort_unstable_by_key(|p| p.0);
    let mut pages = Vec::new();
    let mut visited = HashSet::new();
    walk_pages(
        &store,
        catalog.get(b"Pages").unwrap_or(&Obj::Null),
        &NO_RESOURCES,
        [0.0, 0.0, 612.0, 792.0],
        None,
        &mut pages,
        &mut visited,
        0,
        cx,
    )?;
    if pages.is_empty() {
        // Broken page tree: every current page object, in number order.
        for (_, page) in &page_objs {
            walk_pages(
                &store,
                page,
                &NO_RESOURCES,
                [0.0, 0.0, 612.0, 792.0],
                None,
                &mut pages,
                &mut visited,
                0,
                cx,
            )?;
        }
    }
    let page_entries: HashSet<usize> = pages.iter().filter_map(|p| p.idx).collect();
    let mut visited_dicts: HashSet<usize> = page_entries.clone();
    let mut outs: Vec<PageOut> = Vec::with_capacity(pages.len());
    let mut uris: Vec<String> = Vec::new();
    for (pi, page) in pages.iter().enumerate() {
        cx.deadline.check("pdf:page")?;
        let pno = pi + 1;
        let location = format!("page {pno}");
        let data = page_content(&store, page.dict, pno, cx, &env.interpreted)?;
        let mut it = Interp::new(&env, location.clone(), page.page_box, true, max_ops);
        it.run_top(&data, page.resources, [1.0, 0.0, 0.0, 1.0, 0.0, 0.0], cx)?;
        cx.unmapped += it.unmapped;
        let images = std::mem::take(&mut it.images);
        let invisible = std::mem::take(&mut it.invisible);
        let invisible_extra = it.invisible_extra;
        if it.images_dropped > 0 {
            cx.image_skipped(
                &location,
                &format!(
                    "{} image uses beyond the first {}",
                    it.images_dropped,
                    content::MAX_IMAGE_USES
                ),
            );
        }
        let text = it.into_text();

        // Annotations.
        let mut annots = String::new();
        let list: Vec<Obj> = store
            .get_in(page.dict, b"Annots")
            .as_array()
            .map(<[Obj]>::to_vec)
            .unwrap_or_default();
        if list.len() > MAX_ANNOTS_PER_PAGE {
            cx.content_not_read(
                &location,
                &format!(
                    "{} annotations beyond the first {MAX_ANNOTS_PER_PAGE}",
                    list.len() - MAX_ANNOTS_PER_PAGE
                ),
            );
        }
        for ao in list.iter().take(MAX_ANNOTS_PER_PAGE) {
            cx.tick("pdf:annots")?;
            if let Some(i) = store.ref_index(ao) {
                if !visited_dicts.insert(i) {
                    continue;
                }
            }
            let Some(ad) = store.dict(ao) else { continue };
            let sub = store
                .get_in(ad, b"Subtype")
                .as_name()
                .unwrap_or(b"")
                .to_vec();
            if sub == b"Popup" {
                continue;
            }
            let flags = store.get_in(ad, b"F").as_int().unwrap_or(0);
            let hidden = flags & 2 != 0
                || flags & 32 != 0
                || ad.get(b"OC").is_some_and(|o| content::oc_hidden(&env, o));
            let mut texts: Vec<String> = Vec::new();
            for (k, t) in strings_of(&store, ad) {
                if sub == b"Widget" && matches!(k.as_str(), "V" | "DV" | "T" | "TU") {
                    continue; // form fields section
                }
                if k == "RC" {
                    texts.push(rich_text(&t, cx));
                } else {
                    texts.push(t);
                }
            }
            if let Some(adict) = store.dict(ad.get(b"A").unwrap_or(&Obj::Null)) {
                if let Some(u) = store.get_in(adict, b"URI").as_str() {
                    uris.push(text_string(u));
                }
            }
            // Appearance streams (normal appearance, every state).
            let mut ap_text = String::new();
            if let Some(ap) = store.dict(ad.get(b"AP").unwrap_or(&Obj::Null)) {
                let n = ap.get(b"N").unwrap_or(&Obj::Null);
                let streams: Vec<usize> = match store.ref_index(n) {
                    Some(i) if store.entries[i].stream.is_some() => vec![i],
                    _ => store
                        .dict(n)
                        .map(|d| d.0.iter().filter_map(|(_, v)| store.ref_index(v)).collect())
                        .unwrap_or_default(),
                };
                if streams.len() > MAX_APPEARANCES {
                    cx.content_not_read(
                        &location,
                        &format!("annotation appearance states beyond the first {MAX_APPEARANCES}"),
                    );
                }
                for i in streams.into_iter().take(MAX_APPEARANCES) {
                    if store.entries[i].stream.is_none() || !env.interpreted.borrow_mut().insert(i)
                    {
                        continue;
                    }
                    let data = match store.stream(i, cx) {
                        Ok(Content::Data(data)) => data,
                        Ok(Content::Image { codec, .. }) => {
                            cx.content_not_read(
                                &location,
                                &format!("an annotation appearance encoded with {codec}"),
                            );
                            continue;
                        }
                        Err(StreamError::Unsupported(f)) => {
                            cx.content_not_read(
                                &location,
                                &format!("an annotation appearance with filter {f}"),
                            );
                            continue;
                        }
                        Err(StreamError::TooLarge) => {
                            cx.content_not_read(
                                &location,
                                "an annotation appearance over the stream limit",
                            );
                            continue;
                        }
                    };
                    let res: &Dict = store.entries[i]
                        .dict()
                        .and_then(|d| store.dict(d.get(b"Resources").unwrap_or(&Obj::Null)))
                        .unwrap_or(page.resources);
                    let mut ai = Interp::new(&env, location.clone(), page.page_box, false, max_ops);
                    ai.run_top(&data, res, [1.0, 0.0, 0.0, 1.0, 0.0, 0.0], cx)?;
                    cx.unmapped += ai.unmapped;
                    let t = ai.into_text();
                    let joined: String = texts.join(" ");
                    if !t.trim().is_empty() && text_overlap(&t, &joined) < 0.9 {
                        ap_text.push_str(&t);
                        ap_text.push('\n');
                    }
                }
            }
            let mut all = texts.join("\n");
            if !ap_text.trim().is_empty() {
                all.push('\n');
                all.push_str(&ap_text);
            }
            if all.trim().is_empty() {
                continue;
            }
            if hidden {
                let n = all.chars().filter(|c| !c.is_whitespace()).count();
                cx.hidden_content
                    .add("hidden annotation", n, location.clone());
            }
            annots.push_str(&all);
            annots.push('\n');
        }
        outs.push(PageOut {
            text,
            annots,
            images,
            invisible,
            invisible_extra,
        });
    }

    // Form fields.
    let mut fields = String::new();
    if let Some(af) = store.dict(catalog.get(b"AcroForm").unwrap_or(&Obj::Null)) {
        let mut stack: Vec<(Obj, usize)> = store
            .get_in(af, b"Fields")
            .as_array()
            .map(|a| a.iter().rev().map(|o| (o.clone(), 0)).collect())
            .unwrap_or_default();
        let mut seen = HashSet::new();
        let mut count = 0usize;
        while let Some((o, depth)) = stack.pop() {
            count += 1;
            if count > MAX_FIELDS {
                cx.content_not_read(
                    "form fields",
                    &format!("form fields beyond the first {MAX_FIELDS}"),
                );
                break;
            }
            if depth > MAX_TREE_DEPTH {
                cx.content_not_read(
                    "form fields",
                    &format!("form fields nested deeper than {MAX_TREE_DEPTH}"),
                );
                continue;
            }
            cx.tick("pdf:fields")?;
            if let Some(i) = store.ref_index(&o) {
                if !seen.insert(i) {
                    continue;
                }
                visited_dicts.insert(i);
            }
            let Some(fd) = store.dict(&o) else { continue };
            let mut line = Vec::new();
            for k in [&b"T"[..], b"TU", b"TM"] {
                if let Some(s) = store.get_in(fd, k).as_str() {
                    line.push(text_string(s));
                }
            }
            for k in [&b"V"[..], b"DV"] {
                match store.get_in(fd, k) {
                    Obj::Str(s) => line.push(text_string(s)),
                    Obj::Name(n) => line.push(String::from_utf8_lossy(n).into_owned()),
                    Obj::Array(a) => {
                        for x in a {
                            if let Obj::Str(s) = store.deref(x) {
                                line.push(text_string(s));
                            }
                        }
                    }
                    _ => {}
                }
            }
            if let Some(opt) = store.get_in(fd, b"Opt").as_array() {
                if opt.len() > MAX_OPTIONS {
                    cx.content_not_read(
                        "form fields",
                        &format!(
                            "{} choice options beyond the first {MAX_OPTIONS} of a field",
                            opt.len() - MAX_OPTIONS
                        ),
                    );
                }
                for x in opt.iter().take(MAX_OPTIONS) {
                    match store.deref(x) {
                        Obj::Str(s) => line.push(text_string(s)),
                        Obj::Array(pair) => {
                            if let Some(Obj::Str(s)) = pair.get(1).map(|p| store.deref(p)) {
                                line.push(text_string(s));
                            }
                        }
                        _ => {}
                    }
                }
            }
            let line: Vec<String> = line.into_iter().filter(|s| !s.trim().is_empty()).collect();
            if !line.is_empty() {
                fields.push_str(&line.join(": "));
                fields.push('\n');
            }
            if let Some(kids) = store.get_in(fd, b"Kids").as_array() {
                for k in kids.iter().rev() {
                    stack.push((k.clone(), depth + 1));
                }
            }
        }
    }

    // Bookmarks.
    let mut bookmarks = String::new();
    if let Some(ol) = store.dict(catalog.get(b"Outlines").unwrap_or(&Obj::Null)) {
        let mut stack: Vec<(Obj, usize)> = ol
            .get(b"First")
            .map(|f| vec![(f.clone(), 0)])
            .unwrap_or_default();
        let mut seen = HashSet::new();
        while let Some((o, depth)) = stack.pop() {
            cx.tick("pdf:outlines")?;
            // Outline items are indirect objects; a direct one is read too
            // (it cannot form a cycle: it is a tree inside its parent).
            if let Some(i) = store.ref_index(&o) {
                if seen.contains(&i) {
                    continue;
                }
                if seen.len() >= MAX_BOOKMARKS {
                    cx.content_not_read(
                        "bookmarks",
                        &format!("bookmarks beyond the first {MAX_BOOKMARKS}"),
                    );
                    break;
                }
                seen.insert(i);
                visited_dicts.insert(i);
            }
            if depth > MAX_TREE_DEPTH {
                cx.content_not_read(
                    "bookmarks",
                    &format!("bookmarks nested deeper than {MAX_TREE_DEPTH}"),
                );
                continue;
            }
            let Some(item) = store.dict(&o) else { continue };
            if let Some(t) = store.get_in(item, b"Title").as_str() {
                bookmarks.push_str(&"  ".repeat(depth.min(8)));
                bookmarks.push_str(&text_string(t));
                bookmarks.push('\n');
            }
            if let Some(n) = item.get(b"Next") {
                stack.push((n.clone(), depth));
            }
            if let Some(f) = item.get(b"First") {
                stack.push((f.clone(), depth + 1));
            }
        }
    }

    // Metadata: Info dictionary and every XMP stream.
    let mut meta = String::new();
    if let Some(info) = store.dict(store.trailer.get(b"Info").unwrap_or(&Obj::Null)) {
        if let Some(i) = store.ref_index(store.trailer.get(b"Info").unwrap_or(&Obj::Null)) {
            visited_dicts.insert(i);
        }
        for (k, v) in &info.0 {
            if let Obj::Str(s) = store.deref(v) {
                let t = text_string(s);
                if !t.trim().is_empty() {
                    meta.push_str(&format!("{}: {}\n", String::from_utf8_lossy(k), t.trim()));
                }
            }
        }
    }
    let mut xmp_seen = HashSet::new();
    for (i, e) in store.entries.iter().enumerate() {
        if e.stream.is_none() || !e.dict().is_some_and(|d| d.is_type(b"Metadata")) {
            continue;
        }
        cx.tick("pdf:xmp")?;
        let Ok(Content::Data(data)) = store.stream(i, cx) else {
            continue;
        };
        let Ok(s) = std::str::from_utf8(&data) else {
            continue;
        };
        let mut h = TextAndAttrs::default();
        match xml::walk_str(s, "XMP metadata", true, cx, &mut h) {
            Ok(()) => {}
            Err(e @ MediaError::DeadlineExceeded { .. }) => return Err(e),
            Err(_) => continue,
        }
        let text = format!("{}{}", h.inner.out, h.inner.comments);
        if xmp_seen.insert(text.clone()) {
            meta.push_str(&text);
        }
        env.interpreted.borrow_mut().insert(i);
    }

    // Earlier revisions and unreferenced content.
    let mut fallback_fonts = Dict::default();
    let mut font_names: HashSet<&[u8]> = HashSet::new();
    for p in &pages {
        cx.tick("pdf:revisions")?;
        if let Some(fd) = store.dict(p.resources.get(b"Font").unwrap_or(&Obj::Null)) {
            for (k, v) in &fd.0 {
                if font_names.insert(k) {
                    fallback_fonts.0.push((k.clone(), v.clone()));
                }
            }
        }
    }
    cx.hold(lexer::dict_cost(&fallback_fonts))?;
    let fallback_res = Dict(vec![(b"Font".to_vec(), Obj::Dict(fallback_fonts))]);
    let mut shadow = String::new();
    let mut shadow_objs = 0usize;
    // Text already extracted from the pages: a re-saved identical object
    // in a later revision is not "shadowed content".
    let norm = |s: &str| -> String {
        s.chars()
            .filter(|c| c.is_alphanumeric())
            .flat_map(char::to_lowercase)
            .collect()
    };
    let pages_norm: String = outs
        .iter()
        .map(|o| format!("{}{}", norm(&o.text), norm(&o.annots)))
        .collect();
    for (i, e) in store.entries.iter().enumerate() {
        cx.tick("pdf:revisions")?;
        let current = store.is_current(i);
        let Some(d) = e.dict() else { continue };
        if e.stream.is_some() {
            if env.interpreted.borrow().contains(&i) {
                continue;
            }
            let sub = store.get_in(d, b"Subtype").as_name();
            let ty = d.name(b"Type");
            if sub == Some(b"Image")
                || matches!(
                    ty,
                    Some(
                        b"XRef" | b"ObjStm" | b"Metadata" | b"EmbeddedFile" | b"CMap" | b"Pattern"
                    )
                )
                || d.has(b"Length1")
                || d.has(b"Length2")
                || (d.has(b"N") && !d.has(b"BBox"))
                || matches!(sub, Some(b"Type1C" | b"CIDFontType0C" | b"OpenType"))
            {
                continue;
            }
            let Ok(Content::Data(data)) = store.stream(i, cx) else {
                continue;
            };
            if !looks_like_text_content(&data) {
                continue;
            }
            let res: &Dict = store
                .dict(d.get(b"Resources").unwrap_or(&Obj::Null))
                .unwrap_or(&fallback_res);
            let mut it = Interp::new(
                &env,
                format!("obj {}", e.num),
                [0.0, 0.0, 612.0, 792.0],
                false,
                max_ops,
            );
            it.run_top(&data, res, [1.0, 0.0, 0.0, 1.0, 0.0, 0.0], cx)?;
            let t = it.into_text();
            let nt = norm(&t);
            if nt.is_empty() || pages_norm.contains(&nt) {
                continue;
            }
            shadow_objs += 1;
            let what = if current {
                "unreferenced content stream"
            } else {
                "earlier revision of"
            };
            shadow.push_str(&format!("[{what} obj {}]\n{}\n", e.num, t.trim()));
        } else if !current || (!visited_dicts.contains(&i) && d.is_type(b"Annot")) {
            let strings = strings_of(&store, d);
            if strings.is_empty() {
                continue;
            }
            let cur_strings: HashSet<String> = store
                .get(e.num)
                .and_then(|c| c.dict())
                .map(|cd| strings_of(&store, cd).into_iter().map(|(_, t)| t).collect())
                .unwrap_or_default();
            let new: Vec<String> = strings
                .into_iter()
                .filter(|(_, t)| current || !cur_strings.contains(t))
                .map(|(k, t)| format!("{k}: {t}"))
                .collect();
            if new.is_empty() {
                continue;
            }
            shadow_objs += 1;
            let what = if current {
                "unreferenced annotation"
            } else {
                "earlier revision of"
            };
            shadow.push_str(&format!("[{what} obj {}]\n{}\n", e.num, new.join("\n")));
        }
    }
    if shadow_objs > 0 {
        cx.signal(
            "doc.pdf_shadowed_content",
            Severity::Medium,
            format!("text in {shadow_objs} superseded or unreferenced objects (inspected and forwarded)"),
        );
    }

    // OCR of page images.
    let mut ocr_sections: HashMap<usize, Vec<Section>> = HashMap::new();
    ocr_pages(&store, &outs, cx, &mut ocr_sections)?;

    // Assemble.
    let mut sections = Vec::new();
    for (pi, p) in outs.iter().enumerate() {
        let pno = pi as u32 + 1;
        sections.push(Section::text(
            format!("page {pno}"),
            p.text.clone(),
            TextSource::Embedded {
                page: Some(pno),
                part: "content".into(),
            },
        ));
        if let Some(s) = ocr_sections.remove(&pi) {
            sections.extend(s);
        }
        if !p.annots.trim().is_empty() {
            sections.push(Section::text(
                format!("page {pno} annotations"),
                p.annots.clone(),
                TextSource::Embedded {
                    page: Some(pno),
                    part: "annotations".into(),
                },
            ));
        }
    }
    let emb = |part: &str| TextSource::Embedded {
        page: None,
        part: part.into(),
    };
    sections.push(Section::text("form fields", fields, emb("acroform")));
    sections.push(Section::text("bookmarks", bookmarks, emb("outlines")));
    if !uris.is_empty() {
        sections.push(Section::text("links", uris.join("\n"), emb("links")));
    }
    let mut ms = Section::new("metadata");
    ms.push(
        meta,
        TextSource::Metadata {
            container: "pdf",
            field: "Info/XMP".into(),
        },
    );
    sections.push(ms);
    sections.push(Section::text(
        "earlier revisions and unreferenced objects",
        shadow,
        emb("revisions"),
    ));
    Ok(Doc {
        label: "PDF".into(),
        mime: "application/pdf",
        units: Some((pages.len(), "pages")),
        sections,
    })
}

/// Plans and runs OCR of page images; classifies invisible text.
fn ocr_pages(
    store: &Store<'_>,
    outs: &[PageOut],
    cx: &mut Ctx<'_>,
    sections: &mut HashMap<usize, Vec<Section>>,
) -> Result<(), MediaError> {
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    enum Kind {
        Mandatory,
        Verify,
        Optional,
    }
    let mut jobs: Vec<(Kind, usize, usize)> = Vec::new();
    for (pi, p) in outs.iter().enumerate() {
        cx.deadline.check("pdf:ocr_plan")?;
        let has_text =
            !p.text.trim().is_empty() || !p.invisible.is_empty() || p.invisible_extra > 0;
        let mut order: Vec<usize> = (0..p.images.len()).collect();
        order.sort_by(|&a, &b| area(p.images[b].bbox).total_cmp(&area(p.images[a].bbox)));
        let overlay = order.iter().copied().find(|&k| {
            let r = p.images[k].bbox;
            p.invisible.iter().any(|run| {
                let cx0 = (run.bbox[0] + run.bbox[2]) / 2.0;
                let cy0 = (run.bbox[1] + run.bbox[3]) / 2.0;
                cx0 >= r[0] && cx0 <= r[2] && cy0 >= r[1] && cy0 <= r[3]
            })
        });
        for (rank, &k) in order.iter().enumerate() {
            let kind = if !has_text {
                if rank >= 8 {
                    return Err(MediaError::too_large(
                        "images_per_page",
                        8,
                        p.images.len() as u64,
                    ));
                }
                Kind::Mandatory
            } else if Some(k) == overlay {
                Kind::Verify
            } else {
                Kind::Optional
            };
            jobs.push((kind, pi, k));
        }
    }
    jobs.sort_by_key(|j| (j.0, j.1));
    let mut done_objs: HashSet<usize> = HashSet::new();
    // Per page: OCR text of the overlay image (for verification).
    let mut verify_text: HashMap<usize, Option<String>> = HashMap::new();
    for (kind, pi, k) in jobs {
        let use_ = &outs[pi].images[k];
        let page = pi as u32 + 1;
        let location = format!("page {page} image {}", k + 1);
        if let ImgSrc::Obj(i) = use_.src {
            if !done_objs.insert(i) && kind != Kind::Verify {
                continue;
            }
        }
        let mandatory = kind == Kind::Mandatory;
        // No work for an image that would not be recognised (budget,
        // OCR off, time): checked before it is decoded.
        if let Some(why) = cx.ocr_precheck(mandatory)? {
            cx.image_skipped(&location, &why);
            if kind == Kind::Verify {
                verify_text.insert(pi, None);
            }
            continue;
        }
        let prepared = image::prepare(store, &use_.src, cx, cx.image_cfg, cx.cfg.min_image_side);
        let bytes = match prepared {
            image::Prepared::Bytes(b) => b,
            image::Prepared::TooSmall => continue,
            image::Prepared::TooLarge(n) => {
                if mandatory {
                    return Err(MediaError::too_large(
                        "pixels",
                        cx.image_cfg.limits.max_pixels,
                        n,
                    ));
                }
                cx.image_skipped(&location, "over the image limits");
                if kind == Kind::Verify {
                    verify_text.insert(pi, None);
                }
                continue;
            }
            image::Prepared::Unsupported(why) => {
                if mandatory {
                    return Err(unsupported(format!(
                        "page {page} consists of an image that cannot be OCR'd ({why})"
                    )));
                }
                cx.image_skipped(&location, &why);
                if kind == Kind::Verify {
                    verify_text.insert(pi, None);
                }
                continue;
            }
        };
        match cx.ocr_image(&bytes, Some(page), &location, mandatory)? {
            ImageOutcome::Read(r) => {
                let ocr_text = r
                    .extracted_text
                    .iter()
                    .filter(|c| matches!(c.source, TextSource::Ocr { .. }))
                    .map(|c| c.text.as_str())
                    .collect::<Vec<_>>()
                    .join("\n");
                let mut forward = true;
                if kind == Kind::Verify {
                    let layer: String = outs[pi]
                        .invisible
                        .iter()
                        .map(|r| r.text.as_str())
                        .collect::<Vec<_>>()
                        .join(" ");
                    forward = text_overlap(&layer, &ocr_text) < 0.5;
                    verify_text.insert(pi, Some(ocr_text));
                }
                let mut ocr = Section::new(format!("{location} (OCR)"));
                ocr.forward = forward;
                let mut meta = Section::new(format!("{location} metadata"));
                meta.forward = false;
                for c in &r.extracted_text {
                    if matches!(c.source, TextSource::Ocr { .. }) {
                        ocr.chunks.push(c.clone());
                    } else {
                        meta.chunks.push(c.clone());
                    }
                }
                let e = sections.entry(pi).or_default();
                e.push(ocr);
                e.push(meta);
            }
            ImageOutcome::Skipped(why) => {
                cx.image_skipped(&location, &why);
                if kind == Kind::Verify {
                    verify_text.insert(pi, None);
                }
            }
        }
    }
    // Invisible text: OCR layer of a scan, or hidden.
    for (pi, p) in outs.iter().enumerate() {
        cx.deadline.check("pdf:ocr_plan")?;
        if p.invisible.is_empty() && p.invisible_extra == 0 {
            continue;
        }
        let location = format!("page {}", pi + 1);
        let over_image = |run: &content::InvisibleRun| {
            let cx0 = (run.bbox[0] + run.bbox[2]) / 2.0;
            let cy0 = (run.bbox[1] + run.bbox[3]) / 2.0;
            p.images.iter().any(|im| {
                let r = im.bbox;
                cx0 >= r[0] && cx0 <= r[2] && cy0 >= r[1] && cy0 <= r[3]
            })
        };
        let (over, free): (Vec<_>, Vec<_>) = p.invisible.iter().partition(|r| over_image(r));
        let free_chars: usize = free.iter().map(|r| r.chars).sum::<usize>() + p.invisible_extra;
        cx.hidden.add(
            "invisible text (render mode 3 / 7)",
            free_chars,
            location.clone(),
        );
        let over_chars: usize = over.iter().map(|r| r.chars).sum();
        if over_chars == 0 {
            continue;
        }
        match verify_text.get(&pi) {
            Some(Some(ocr)) => {
                let layer: String = over
                    .iter()
                    .map(|r| r.text.as_str())
                    .collect::<Vec<_>>()
                    .join(" ");
                if text_overlap(&layer, ocr) >= 0.5 {
                    cx.signal(
                        "doc.pdf_ocr_layer",
                        Severity::Info,
                        format!(
                            "{location}: invisible text layer matches the OCR of the page image"
                        ),
                    );
                } else {
                    cx.hidden.add(
                        "invisible text that differs from the page image",
                        over_chars,
                        location,
                    );
                }
            }
            _ => cx.hidden_content.add(
                "invisible text over an image (not verified by OCR)",
                over_chars,
                location,
            ),
        }
    }
    Ok(())
}
