//! Document inspection: PDF, Office Open XML (DOCX / XLSX / PPTX),
//! OpenDocument (ODT / ODS / ODP), Hancom HWP 5 / HWPX, legacy binary
//! Office (DOC incl. Word 6 / 95, XLS incl. Excel 5 / 95, PPT), RTF,
//! e-mail (Outlook MSG, RFC 5322 / MIME `.eml`, attachments inspected as
//! nested items) and plain-text formats.
//!
//! Every document is parsed **inside Shield** by pure-Rust code written for
//! hostile input; the original bytes are never forwarded. The extracted
//! text — *including hidden text* — replaces the document
//! ([`Forward::Text`]), so the model reads exactly what the detectors read.
//!
//! # Pipeline
//!
//! 1. **Sniff** the content (magic bytes / structure; the declared MIME
//!    type and file name are only compared against it). A declared type of
//!    another format is refused ([`MediaError::MimeMismatch`]).
//!    Refused outright ([`MediaError::UnsupportedFormat`]): encrypted
//!    documents (password-protected OOXML / HWP / HWPX / DOC / XLS / PPT,
//!    distribution-protected HWP, DRM), HWP 3.x, Word 2, PowerPoint 95,
//!    other OLE compound files (Visio, MSI, ...), macro-enabled OOXML
//!    (DOCM, XLSM, XLSB, PPTM, add-ins and templates), archives (ZIP, 7z,
//!    RAR, gzip, tar, ...), executables, images (send them as image parts),
//!    PostScript/EPS, EPUB, text containing NUL and text whose legacy
//!    encoding cannot be determined reliably. Text that is not UTF-8 / UTF-16-with-BOM is decoded from a
//!    declared charset (MIME parameter, HTML meta, XML declaration) or a
//!    detected encoding (EUC-KR / CP949, Shift_JIS, EUC-JP, ISO-2022-JP,
//!    GBK, Big5 by structural tests; other single-byte code pages —
//!    Cyrillic, Greek, Hebrew, Arabic, Thai, Central European, Turkish,
//!    Baltic, Vietnamese, Western — by `chardetng` with script checks; see
//!    `encoding.rs`) and forwarded as UTF-8.
//! 2. **Parse with limits** (see [`DocumentConfig`]): ZIP entries, total
//!    and per-entry decompressed size and ratio, PDF objects, decoded
//!    stream bytes, pages, nesting depth of forms / XObjects / XML,
//!    content-stream operations. The deadline is checked inside every loop.
//! 3. **Extract all text**: PDF text-showing operators whatever the render
//!    mode, colour, size or position, annotations, form fields, bookmarks,
//!    Info / XMP metadata, hidden optional-content layers, earlier
//!    revisions and unreferenced content streams (the whole file is
//!    scanned for objects, not only the latest cross-reference view);
//!    every XML part of an OOXML / ODF package (body, headers / footers,
//!    foot- / endnotes, comments, text boxes, `w:vanish` text, tracked
//!    deletions, field codes, alt text, hyperlink tooltips, document
//!    variables, slide notes, cells incl. shared strings and hidden
//!    sheets / rows / columns, pivot cache values that are not cell text,
//!    defined names, document properties); RTF text incl. `\v` hidden text and field codes; every
//!    HWP 5 paragraph record (`BodyText/Section*`, whatever control holds
//!    it) and every HWPX section / master page part, incl. memos, hidden
//!    comments, form objects and equations (see `ole/hwp.rs`, `hwpx.rs`);
//!    the whole DOC piece table (body, foot- / endnotes, headers /
//!    footers, comments, text boxes, field codes; Word 6 / 95 8-bit text
//!    in the code page of its language, fast-saved or not; comment
//!    authors), the descriptions (alternative text) of pictures and
//!    drawing objects (DOC, XLS and PPT OfficeArt shapes, HWP 5 controls),
//!    XLS shared strings (BIFF5: 8-bit cells in the `CODEPAGE` code page),
//!    cells of every sheet, headers / footers, comments / text boxes,
//!    defined names, and every PPT text atom (slides, notes, masters,
//!    comments); OLE summary-information properties; e-mail headers
//!    (from, to, cc, bcc, date, subject), plain / HTML / RTF bodies and
//!    every attachment (documents, pictures, attached messages; see
//!    `email.rs`).
//! 4. **Classify** hidden-text techniques and structural risks into
//!    [`Signal`]s (table below).
//! 5. **OCR** images: image-only (scanned) pages first — a page with no
//!    text whose image cannot be OCR'd is refused (without the OCR models:
//!    [`MediaError::ModelsMissing`]; text-based documents need no model) —
//!    then other embedded pictures (PNG, JPEG, GIF, WebP, BMP, TIFF and
//!    bare DIBs), through the full image pipeline
//!    ([`MediaInspector::inspect_embedded_image`]); at most
//!    [`DocumentConfig::max_images`] per document. WMF / EMF / EMF+
//!    pictures are read structurally (`metafile.rs`): their text records
//!    become document text at the picture's location and their bitmaps
//!    are OCR'd within the same budget. Pictures are never forwarded, only
//!    the text read from them.
//! 6. **Forward** the text in a deterministic layout:
//!
//!    ```text
//!    [document: report.pdf (PDF, 3 pages)]
//!    --- page 1 ---
//!    ...
//!    --- page 1 annotations ---
//!    --- metadata ---
//!    ```
//!
//!    Hidden text is **included** in the forwarded text: "the model sees
//!    what Shield inspected" stays literal (a High hidden-text signal makes
//!    the proxy block anyway; in alert / shadow mode the model must not
//!    receive anything uninspected, and dropping it would also drop
//!    legitimate OCR text layers of scanned PDFs). Text beyond
//!    [`DocumentConfig::max_text_bytes`] is cut — the forwarded text *is*
//!    the truncated text, so nothing the detectors did not see is sent
//!    (`doc.text_truncated`). Plain-text formats are forwarded verbatim
//!    (after the header line); for HTML / XML / JSON an entity- /
//!    escape-decoded copy is added to [`Inspected::extracted_text`] for the
//!    detectors only.
//!
//! # Signals
//!
//! High = the proxy blocks: only emitted for constructs that make no sense
//! in a document except to attack (hide text from human reviewers, run code,
//! fetch remote content, smuggle files) or that hide content Shield cannot
//! inspect.
//!
//! | id | severity | meaning |
//! |---|---|---|
//! | `doc.hidden_text` | High | text a reader cannot see: PDF render mode 3/7, fill alpha 0, colour ≈ background, effective size < 1 pt, horizontal scale < 5 %, outside the page / clip, hidden optional-content layer; DOCX / DOC `w:vanish` (`sprmCFVanish`) / < 2 pt / text coloured like what is under it (page, paragraph, run, cell, table style, text box; theme colours, colour names and colour transforms resolved, a colour the text only inherits followed through its styles) / transparent letters; PPTX < 2 pt, transparent letters, text in merged-away table cells, text coloured like its highlight, its shape (a group's fill and pattern fills included), its table cell or the table's background, or like the slide background (own, layout's or master's; colours resolved as for DOCX, and the colour of text that has none of its own taken from the placeholder, the master's text styles and the theme) on a slide where nothing else is drawn; XLSX / XLS very-hidden sheets, `;;;` formats, white cells; RTF `\v` / white / tiny; ODF hidden text / paragraphs / sections; HWP / HWPX < 2 pt, < 10 % width, white without a dark fill; WMF / EMF pictures: white text with nothing dark drawn below, text in its opaque background colour, text lower than 1/150 of the picture, text outside the picture frame, fully transparent EMF+ text |
//! | `doc.hidden_content` | Medium | routinely hidden but legitimate containers that hold text: hidden sheets / rows / columns, hidden slides or shapes, off-slide shapes, hidden annotations, HTML hidden elements, invisible PDF text over an image that OCR could not verify, HWP hidden comments (숨은 설명), HWP / HWPX white text whose background (picture, shape, cell) is unknown, PPTX text coloured like the slide background on a slide (or layout / master) that draws pictures or filled shapes, or like its translucent shape over one, DOCX text coloured like the page in an unfilled text box where the story draws something else, DOCX text hidden only by stored colours that contradict the theme colours, DOCX / PPTX text coloured like what is under it whose letters a shadow or glow of another colour may still show (blurred by at most 20 pt, at most 100 pt away, not nearly transparent), text of Word building blocks (glossary part) coloured like an empty page, white WMF / EMF text over a drawn shape or bitmap |
//! | `doc.pdf_ocr_layer` | Info | invisible PDF text over a scanned image that matches its OCR (searchable scan) |
//! | `doc.pdf_javascript` | High | `/JS`, `/S /JavaScript`, JavaScript name tree (incl. via OpenAction / AA) |
//! | `doc.pdf_launch` | High | `/Launch` action |
//! | `doc.pdf_embedded_file` | High | `/EmbeddedFile(s)`, file attachment annotations (not inspected) |
//! | `doc.pdf_submit_form` | High | `/SubmitForm`, `/ImportData` |
//! | `doc.pdf_remote_goto` | High | `/GoToR`, `/GoToE` |
//! | `doc.pdf_uri_scheme` | High | URI action with a scheme other than http(s) / mailto (file:, javascript:, smb:, UNC, ...) |
//! | `doc.pdf_xfa` | High | XFA form |
//! | `doc.pdf_rich_media` | High | `/RichMedia*`, Flash, 3D, `/Rendition` with JS |
//! | `doc.pdf_obfuscated_name` | High | security-relevant name written with `#xx` escapes |
//! | `doc.polyglot` | High | the file is also another format (ZIP central directory, HTML/script, executable before / after the PDF, data before a ZIP) |
//! | `doc.pdf_shadowed_content` | Medium | text in superseded revisions or in unreferenced content streams (inspected and forwarded in its own section) |
//! | `doc.pdf_xref_anomaly` | Medium | xref offsets that do not match the objects, xref view and file contents disagree |
//! | `doc.pdf_trailing_data` | Medium | data after the last `%%EOF` |
//! | `doc.pdf_xref_recovered` | Low | missing / damaged xref, objects recovered by scanning |
//! | `doc.pdf_incremental_update` | Info | number of revisions |
//! | `doc.pdf_actions` | Info | count of http(s) / mailto link actions |
//! | `doc.ooxml_macro` | High | `vbaProject.bin`, macro sheets, VBA content types in a macro-free package |
//! | `doc.ole_macro` | High / Low | legacy Office (DOC / XLS / PPT): VBA project with code, Excel 4.0 macro sheets, PPT `VBAInfo` with macros; Low: VBA project whose modules hold only `Attribute` / `Option` lines |
//! | `doc.ooxml_external_template` | High | external `attachedTemplate` (remote template injection) |
//! | `doc.external_reference` | High / Medium | High: external OLE, frame, subDocument, mail-merge source, any `file:` / UNC target (also HWP / HWPX hyperlinks, linked OLE / binary data, e-mail attachments by reference to local / network paths); Medium: other external targets (images, workbook links, other attachments by reference) |
//! | `doc.embedded_object` | High | OLE objects, ActiveX, executables in a package (also HWP `BinData` / HWPX OLE objects); RTF `\object` / `\objdata` / auto-updating links; e-mail attachments that cannot be inspected (unsupported format, encrypted, corrupt, over a limit, nested too deeply, OLE object attachments) — not forwarded |
//! | `doc.dde` | High | DDE / DDEAUTO field codes (DOCX, DOC, RTF), DDE formulas and `ddeLink` (XLSX), DDE links (XLS `SUPBOOK`), ODF DDE connections |
//! | `doc.xml_doctype` | High / Low | DOCTYPE in a package XML part: High with entity declarations or a remote / absolute DTD (XXE), Low for a bare DOCTYPE (some ODF writers) |
//! | `doc.script` | High | script in customXml / SVG parts, ODF macros (`Basic/`, `Scripts/`) and event listeners, HWP / HWPX scripts with code (beyond Hancom's empty template) |
//! | `doc.external_field` | Medium | INCLUDETEXT / INCLUDEPICTURE / LINK fields with remote paths |
//! | `doc.alternate_content_differs` | Medium | `mc:Fallback` text differs from `mc:Choice` text |
//! | `doc.ooxml_embedded_package` | Low | embedded OOXML package (chart data), not opened, not forwarded |
//! | `doc.embedded_chart` | Low | embedded chart object (Hancom chart OLE object in HWP / HWPX), not opened, not forwarded |
//! | `doc.image_not_inspected` | Low | picture skipped on a part that has text: codec, budget, disabled OCR, a WMF / EMF that only draws shapes (text as outlines) or glyph indices, DIBs with palette indices, PICT / SVM / unknown formats (also HWPX `BinData` and ODF `ObjectReplacements` entries, which are classified by content), metafile records cut at a limit |
//! | `doc.unmapped_text` | Low | glyphs without a Unicode mapping (forwarded as U+FFFD) |
//! | `doc.text_encoding` | Info / Low | text decoded from a legacy encoding (which one, declared or detected); Low: invalid UTF-8 sequences replaced with U+FFFD |
//! | `doc.text_truncated` | Low | forwarded text cut at `max_text_bytes`, or content not read (and so not forwarded): a PDF object stream that cannot be decoded or is damaged, PDF annotations / form fields / choice options / bookmarks / appearance states beyond their counts or nesting depth |
//! | `doc.email_body_not_inspected` | Low | an e-mail body representation (HTML, compressed RTF) could not be read while another one was (the unreadable one is not forwarded; with no readable body the message is refused) |
//! | `doc.tracked_deletions` | Low | deleted text kept in tracked changes (extracted) |
//! | `doc.filename_mismatch` | Low | file extension contradicts the content |
//! | `media.*` | as for images | signals of embedded images (prefixed with their location) |
//!
//! Signals of e-mail attachments keep their id and severity, with the
//! attachment's location in the detail.
//!
//! # Wiring (proxy side)
//!
//! Build the input with `MediaInput { kind: MediaKind::Document,
//! declared_mime, filename, bytes }` (decoded bytes of a `file` part /
//! multipart upload; `declared_mime` and `filename` as the client sent
//! them), call [`MediaInspector::inspect`] with
//! `deadline_for(MediaKind::Document)` (default 30 s) inside
//! `spawn_blocking`, run the text detectors over
//! [`Inspected::text_for_detection`], apply the policy to the signals
//! (High -> block), then replace the file part with a text part carrying
//! `Forward::Text`. Settings: [`DocumentConfig`] (all fields have safe
//! defaults; `MediaInspector::new` validates them).
//!
//! # Stats
//!
//! [`Stats`] is shared with images: `frames` = pages / slides / sheets /
//! parts, `frames_inspected` = images OCR'd, `decode` = parsing and text
//! extraction, `ocr` / `passes` = embedded-image OCR.
//!
//! # Known limitations
//!
//! * JPX (JPEG 2000), JBIG2 and CCITT G3 / G4 images are decoded by the
//!   pure-Rust hayro decoders (cancelled at the deadline, JBIG2 memory
//!   limited, JPEG 2000 over 16 MP decoded at a reduced resolution level);
//!   corrupt or over-limit codec data on an image-only page refuses the
//!   document, on pages with text the image is skipped
//!   (`doc.image_not_inspected`).
//! * CID fonts without a ToUnicode CMap are decoded for Identity-H/V over
//!   Adobe-Korea1 / Japan1 / GB1 / CNS1 (built-in tables from Adobe's
//!   cmap-resources, 97 KB), the `Uni*` (UCS-2 / UTF-16 / UTF-8)
//!   predefined CMaps and the legacy byte CMaps (`90ms-RKSJ-H`, `EUC-H`,
//!   `GBK-EUC-H`, `GBK2K-H`, `ETen-B5-H`, `KSCms-UHC-H`, ...); `Identity`
//!   orderings, `CNS-EUC-*`, the JIS row-cell `H` / `V` CMaps and embedded
//!   encoding CMaps without ToUnicode yield U+FFFD (`doc.unmapped_text`;
//!   the model never sees the glyphs either).
//! * Undeclared single-byte text is detected only with confidence (at
//!   least 8 characters of the encoding's script, >= 95 % of the non-ASCII
//!   characters letters of that script or common punctuation, no decoding
//!   error); short, mixed or ambiguous legacy text needs a `charset`
//!   parameter and is refused without one. RTF
//!   `\'hh` follows `\fcharset` / `\ansicpg` (Johab and Symbol give
//!   U+FFFD).
//! * Text drawn as vector outlines or inside tiling patterns / Type 3
//!   glyph procedures is not extracted (it is not forwarded either).
//! * Embedded files (PDF attachments, embedded Office packages) are not
//!   opened: attachments are High signals, chart workbooks Low.
//! * Legacy Office: Word 2, PowerPoint 95 and Excel 4 and older are
//!   refused; DOC character styles are not resolved (direct formatting
//!   only) and table cell shading is not read (white text in cells is
//!   Medium); Word 6 / 95 pictures (PICF data) are not read and Word 95
//!   highlighting is not known (white text on a highlight counts as
//!   hidden); PPT hidden slides are not reported; text beyond 2-4x
//!   `max_text_bytes` is not read (it could not be forwarded anyway,
//!   `doc.text_truncated`).
//! * Encrypted documents are refused. HWP 5 / HWPX hidden-text checks know
//!   character shapes and (HWPX) cell / shape fills, not page layout:
//!   white text on a picture or an unknown fill is Medium, not High.
//! * WMF / EMF pictures are not rasterised: text drawn as outlines / paths
//!   cannot be read (reported, refused when it is the only content),
//!   device-dependent bitmaps (`META_BITBLT`) and DIBs with palette
//!   indices are not decoded, clipping regions are not followed, and EMF+
//!   text gets colour / transparency checks only (EMF+ keeps its own
//!   transforms). PICT (Mac) and SVM (StarOffice) pictures are not read.
//! * Background colour for white-text checks is estimated from filled
//!   rectangles / paths and images painted earlier on the PDF page, and
//!   from run / paragraph / cell shading in DOCX.

mod drawing;
mod email;
mod encoding;
mod hwpx;
mod metafile;
mod odf;
mod ole;
mod ooxml;
mod pdf;
mod picture;
mod plain;
mod rtf;
mod sniff;
mod xml;
mod zip;

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use crate::config::ImageConfig;
use crate::deadline::Deadline;
use crate::{
    Forward, InspectConfig, Inspected, MediaError, MediaInput, MediaInspector, MediaKind, PassStat,
    Severity, Signal, Stats, TextChunk, TextSource,
};

/// Document settings. Reachable as
/// [`InspectConfig::document`](crate::InspectConfig::document); validated
/// by [`MediaInspector::new`](crate::MediaInspector::new).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DocumentConfig {
    /// Which formats are accepted at all. Default: all.
    pub formats: DocumentFormats,
    /// Largest accepted document in bytes (also bounded by
    /// [`InspectConfig::max_input_bytes`](crate::InspectConfig::max_input_bytes),
    /// which is checked first). Default 20 MiB.
    pub max_input_bytes: u64,
    /// Refuse a document whose declared MIME type names another format.
    /// Default true.
    pub strict_mime: bool,
    /// Most bytes of forwarded text (header and section titles included).
    /// Longer text is cut; the forwarded text and the inspected text are
    /// the same truncated text (`doc.text_truncated`). Default 1 MiB.
    pub max_text_bytes: usize,
    /// Most pages (PDF), slides (PPTX) or sheets (XLSX). More is refused
    /// ([`MediaError::TooLarge`] `pages`). Default 500.
    pub max_pages: u32,
    /// Most PDF objects (all revisions and object streams). More is refused
    /// (`pdf_objects`). Default 200 000.
    pub max_objects: usize,
    /// Largest single decoded PDF stream or ZIP entry. Default 64 MiB.
    pub max_stream_bytes: u64,
    /// Most bytes decompressed / decoded for one document in total (all
    /// streams, all ZIP entries). Default 256 MiB.
    pub max_decompressed_bytes: u64,
    /// Deepest nesting of PDF form XObjects / annotation appearances and of
    /// PDF objects (arrays / dictionaries), XML elements and RTF groups.
    /// Deeper is refused. Default 32 (XML, RTF and PDF objects get 8x).
    pub max_nesting_depth: u32,
    /// Most content-stream operators interpreted for one PDF (all pages,
    /// forms and annotations). Default 20 000 000.
    pub max_content_ops: u64,
    /// Most entries in a ZIP package. Default 10 000.
    pub max_zip_entries: usize,
    /// Highest compression ratio of a ZIP entry that inflates to more than
    /// 1 MiB. Default 200 (deflate tops out near 1032).
    pub max_zip_ratio: u32,
    /// OCR images found in documents (scanned pages, pictures). When off,
    /// image-only pages are refused and other images are skipped.
    /// Default true.
    pub ocr_images: bool,
    /// Most images OCR'd per document (duplicates count once). Scanned
    /// pages are taken first; a scanned page beyond the limit makes the
    /// document refused (`images`), other images beyond it are skipped.
    /// Default 16.
    pub max_images: u32,
    /// Images smaller than this (either side, in pixels) are not OCR'd.
    /// Default 24.
    pub min_image_side: u32,
}

impl Default for DocumentConfig {
    fn default() -> Self {
        Self {
            formats: DocumentFormats::default(),
            max_input_bytes: 20 * 1024 * 1024,
            strict_mime: true,
            max_text_bytes: 1024 * 1024,
            max_pages: 500,
            max_objects: 200_000,
            max_stream_bytes: 64 * 1024 * 1024,
            max_decompressed_bytes: 256 * 1024 * 1024,
            max_nesting_depth: 32,
            max_content_ops: 20_000_000,
            max_zip_entries: 10_000,
            max_zip_ratio: 200,
            ocr_images: true,
            max_images: 16,
            min_image_side: 24,
        }
    }
}

impl DocumentConfig {
    /// Checks value ranges. Returns every problem, `; `-separated.
    pub fn validate(&self) -> Result<(), String> {
        let mut errs = Vec::new();
        let positive: [(&str, u64); 9] = [
            ("document.max_input_bytes", self.max_input_bytes),
            ("document.max_text_bytes", self.max_text_bytes as u64),
            ("document.max_pages", u64::from(self.max_pages)),
            ("document.max_objects", self.max_objects as u64),
            ("document.max_stream_bytes", self.max_stream_bytes),
            (
                "document.max_decompressed_bytes",
                self.max_decompressed_bytes,
            ),
            ("document.max_content_ops", self.max_content_ops),
            ("document.max_zip_entries", self.max_zip_entries as u64),
            ("document.max_zip_ratio", u64::from(self.max_zip_ratio)),
        ];
        for (name, v) in positive {
            if v == 0 {
                errs.push(format!("{name} must be > 0"));
            }
        }
        if self.max_text_bytes < 1024 {
            errs.push("document.max_text_bytes must be >= 1024".into());
        }
        if !(2..=256).contains(&self.max_nesting_depth) {
            errs.push(format!(
                "document.max_nesting_depth must be 2..=256 (got {})",
                self.max_nesting_depth
            ));
        }
        if self.max_images > 1000 {
            errs.push(format!(
                "document.max_images must be <= 1000 (got {})",
                self.max_images
            ));
        }
        if self.max_stream_bytes > self.max_decompressed_bytes {
            errs.push("document.max_stream_bytes must be <= max_decompressed_bytes".into());
        }
        if errs.is_empty() {
            Ok(())
        } else {
            Err(errs.join("; "))
        }
    }
}

/// Accepted document formats (all on by default). A disabled format is
/// refused with [`MediaError::UnsupportedFormat`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct DocumentFormats {
    pub pdf: bool,
    /// DOCX, XLSX, PPTX (and their macro-free templates / slide shows).
    pub ooxml: bool,
    /// ODT, ODS, ODP.
    pub odf: bool,
    pub rtf: bool,
    /// Hancom HWP 5 and HWPX.
    pub hwp: bool,
    /// Legacy binary Office: DOC (Word 97+ and Word 6 / 95), XLS (BIFF8
    /// and BIFF5), PPT.
    pub legacy_office: bool,
    /// Text (UTF-8 / UTF-16, legacy encodings): plain, Markdown, CSV /
    /// TSV, JSON, XML, YAML, source code, ...
    pub text: bool,
    /// HTML (forwarded as source text). Needs `text` too.
    pub html: bool,
    /// E-mail messages: Outlook MSG and RFC 5322 / MIME (`.eml`), with
    /// their attachments inspected as nested items.
    pub email: bool,
}

impl Default for DocumentFormats {
    fn default() -> Self {
        Self {
            pdf: true,
            ooxml: true,
            odf: true,
            rtf: true,
            hwp: true,
            legacy_office: true,
            text: true,
            html: true,
            email: true,
        }
    }
}

/// Deepest nesting of files inside documents (e-mail attachments,
/// attached messages and their attachments).
pub(crate) const MAX_NESTED_DEPTH: u32 = 3;

/// Most memory, estimated, that the parsed structures of one document may
/// hold at once (PDF objects of every revision and object stream, PDF
/// fonts with their ToUnicode maps, ...). Decompressed bytes are bounded
/// separately ([`DocumentConfig::max_decompressed_bytes`]); this bounds
/// what parsing them builds, which can be 16-64 times their size (one
/// byte of PDF object data can become a 32-byte object). Over it the
/// document is refused ([`MediaError::TooLarge`] `parsed_bytes`).
/// 100 000 ordinary objects (link annotations) hold under three quarters
/// of it. Proposed configuration key:
/// `inbound.media.inspect.document.max_parsed_mb`.
pub(crate) const MAX_PARSED_BYTES: u64 = 128 * 1024 * 1024;

/// Text one document collects from its parts, as a multiple of
/// [`DocumentConfig::max_text_bytes`]: the forwarded text is at most
/// `max_text_bytes` (sections in document order), so text far beyond it
/// could never be forwarded or inspected, and holding it (256 MiB of XML
/// is 256 MiB of text) is what made one inspection need hundreds of
/// megabytes. Text past the budget is still classified (hidden text,
/// signals); it is not kept. Inspected-only text is bounded at
/// `max_text_bytes` in [`Ctx::finish`].
const COLLECTED_TEXT_FACTOR: usize = 4;

/// Document inspection state.
#[derive(Debug)]
pub(crate) struct DocumentEngine {
    cfg: DocumentConfig,
}

impl DocumentEngine {
    pub(crate) fn new(cfg: &InspectConfig) -> Result<Self, MediaError> {
        cfg.document.validate().map_err(MediaError::InvalidConfig)?;
        Ok(Self {
            cfg: cfg.document.clone(),
        })
    }

    pub(crate) fn inspect(
        &self,
        inspector: &MediaInspector,
        input: &MediaInput,
        deadline: Deadline,
    ) -> Result<Inspected, MediaError> {
        let ocr = |bytes: &[u8], page: Option<u32>, d: Deadline| {
            inspector.inspect_embedded_image(bytes, page, d.instant())
        };
        inspect_with(&self.cfg, &inspector.config().image, input, deadline, &ocr)
    }
}

/// OCR of one embedded image (the image pipeline in production, a fake in
/// unit tests).
pub(crate) type OcrFn<'a> =
    dyn Fn(&[u8], Option<u32>, Deadline) -> Result<Inspected, MediaError> + 'a;

/// The whole document pipeline with an injectable OCR function.
pub(crate) fn inspect_with(
    cfg: &DocumentConfig,
    image_cfg: &ImageConfig,
    input: &MediaInput,
    deadline: Deadline,
    ocr: &OcrFn<'_>,
) -> Result<Inspected, MediaError> {
    let t0 = Instant::now();
    deadline.check("document")?;
    let bytes = &input.bytes[..];
    let len = bytes.len() as u64;
    if len > cfg.max_input_bytes {
        return Err(MediaError::too_large("bytes", cfg.max_input_bytes, len));
    }
    if bytes.is_empty() {
        return Err(MediaError::decode(MediaKind::Document, "empty document"));
    }
    let mut cx = Ctx::new(cfg, image_cfg, deadline, t0, ocr);
    let doc = dispatch(&mut cx, input)?;
    Ok(cx.finish(doc, input))
}

/// Sniffs `input` and runs the extractor of its format.
fn dispatch(cx: &mut Ctx<'_>, input: &MediaInput) -> Result<Doc, MediaError> {
    let cfg = cx.cfg;
    let bytes = &input.bytes[..];
    let detected = sniff::detect(bytes);
    let declared = input
        .declared_mime
        .as_deref()
        .and_then(crate::sniff::normalize_mime);
    let cx = &mut *cx;
    let doc = match detected {
        sniff::Detected::Refused { mime, reason } => {
            return Err(sniff::refusal(declared.as_deref(), cfg, mime, reason));
        }
        sniff::Detected::Pdf { offset } => {
            sniff::check_declared(
                declared.as_deref(),
                cfg,
                sniff::Family::Pdf,
                "application/pdf",
            )?;
            sniff::require_enabled(cfg.formats.pdf, "PDF")?;
            if let Some(name) = input.filename.as_deref() {
                cx.filename_check(name, &["pdf"], "application/pdf");
            }
            pdf::extract(cx, bytes, offset)?
        }
        sniff::Detected::Zip => {
            sniff::check_declared(
                declared.as_deref(),
                cfg,
                sniff::Family::Zip,
                "application/zip",
            )?;
            let archive = zip::Archive::open(bytes, cx)?;
            match sniff::classify_package(&archive, cx)? {
                sniff::Package::Ooxml(kind) => {
                    sniff::check_declared(
                        declared.as_deref(),
                        cfg,
                        sniff::Family::Ooxml(kind),
                        kind.mime(),
                    )?;
                    sniff::require_enabled(cfg.formats.ooxml, kind.label())?;
                    if let Some(name) = input.filename.as_deref() {
                        cx.filename_check(name, kind.extensions(), kind.mime());
                    }
                    ooxml::extract(cx, &archive, kind)?
                }
                sniff::Package::Hwpx => {
                    sniff::check_declared(
                        declared.as_deref(),
                        cfg,
                        sniff::Family::Hwpx,
                        sniff::HWPX_MIME,
                    )?;
                    sniff::require_enabled(cfg.formats.hwp, "HWPX")?;
                    if let Some(name) = input.filename.as_deref() {
                        cx.filename_check(name, &["hwpx", "hwtx"], sniff::HWPX_MIME);
                    }
                    hwpx::extract(cx, &archive)?
                }
                sniff::Package::Odf(kind) => {
                    sniff::check_declared(
                        declared.as_deref(),
                        cfg,
                        sniff::Family::Odf(kind),
                        kind.mime(),
                    )?;
                    sniff::require_enabled(cfg.formats.odf, kind.label())?;
                    if let Some(name) = input.filename.as_deref() {
                        cx.filename_check(name, kind.extensions(), kind.mime());
                    }
                    odf::extract(cx, &archive, kind)?
                }
            }
        }
        sniff::Detected::Ole => {
            sniff::check_declared(
                declared.as_deref(),
                cfg,
                sniff::Family::OleAny,
                "application/x-ole-storage",
            )?;
            let mut file = ole::Ole::open(bytes, cx)?;
            let kind = ole::classify(&mut file, cx)?;
            sniff::check_declared(
                declared.as_deref(),
                cfg,
                sniff::Family::Ole(kind),
                kind.mime(),
            )?;
            match kind {
                sniff::OleKind::Hwp => sniff::require_enabled(cfg.formats.hwp, "HWP")?,
                sniff::OleKind::Msg => sniff::require_enabled(cfg.formats.email, "MSG")?,
                _ => sniff::require_enabled(cfg.formats.legacy_office, kind.label())?,
            }
            if let Some(name) = input.filename.as_deref() {
                cx.filename_check(name, kind.extensions(), kind.mime());
            }
            ole::extract(cx, &mut file, kind)?
        }
        sniff::Detected::Rtf => {
            sniff::check_declared(
                declared.as_deref(),
                cfg,
                sniff::Family::Rtf,
                "application/rtf",
            )?;
            sniff::require_enabled(cfg.formats.rtf, "RTF")?;
            if let Some(name) = input.filename.as_deref() {
                cx.filename_check(name, &["rtf", "doc"], "application/rtf");
            }
            rtf::extract(cx, bytes)?
        }
        sniff::Detected::Text(_) if email::mime::looks_like_eml(bytes) => {
            sniff::check_declared(
                declared.as_deref(),
                cfg,
                sniff::Family::Text,
                email::mime::MIME,
            )?;
            sniff::require_enabled(cfg.formats.email, "e-mail (EML)")?;
            if let Some(name) = input.filename.as_deref() {
                cx.filename_check(name, &["eml", "mht", "mhtml", "txt"], email::mime::MIME);
            }
            email::mime::extract(cx, bytes)?
        }
        sniff::Detected::Text(enc) => {
            sniff::check_declared(declared.as_deref(), cfg, sniff::Family::Text, "text/plain")?;
            sniff::require_enabled(cfg.formats.text, "text")?;
            plain::extract(
                cx,
                bytes,
                enc,
                declared.as_deref(),
                input.declared_mime.as_deref(),
                input.filename.as_deref(),
            )?
        }
    };
    Ok(doc)
}

// ---------------------------------------------------------------------------
// Shared extraction context and output assembly.

/// A section of the forwarded text.
#[derive(Debug, Clone)]
pub(crate) struct Section {
    /// Title line (`--- {title} ---`).
    pub title: String,
    pub chunks: Vec<TextChunk>,
    /// Part of the forwarded text (false: inspected only, e.g. metadata of
    /// embedded images, decoded copies of markup).
    pub forward: bool,
}

impl Section {
    pub(crate) fn new(title: impl Into<String>) -> Self {
        Self {
            title: title.into(),
            chunks: Vec::new(),
            forward: true,
        }
    }

    /// A section with one chunk of document text.
    pub(crate) fn text(title: impl Into<String>, text: String, source: TextSource) -> Self {
        let mut s = Self::new(title);
        s.push(text, source);
        s
    }

    pub(crate) fn push(&mut self, text: String, source: TextSource) {
        let text = clean_text(&text);
        if text.trim().is_empty() {
            return;
        }
        self.chunks.push(TextChunk {
            text,
            source,
            confidence: 1.0,
        });
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.chunks.iter().all(|c| c.text.trim().is_empty())
    }
}

/// What an extractor produced.
#[derive(Debug, Clone)]
pub(crate) struct Doc {
    /// Format label for the header (`PDF`, `DOCX`, `text/csv`, ...).
    pub label: String,
    pub mime: &'static str,
    /// Counted units for the header: `(3, "pages")`.
    pub units: Option<(usize, &'static str)>,
    pub sections: Vec<Section>,
}

/// Per-technique character counts and locations, for one aggregated signal.
#[derive(Debug, Default)]
pub(crate) struct Tally {
    items: BTreeMap<&'static str, (usize, BTreeSet<String>)>,
}

impl Tally {
    pub(crate) fn add(&mut self, technique: &'static str, chars: usize, location: String) {
        if chars == 0 {
            return;
        }
        let e = self.items.entry(technique).or_default();
        e.0 += chars;
        if e.1.len() < 8 {
            e.1.insert(location);
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    fn detail(&self) -> String {
        self.items
            .iter()
            .map(|(t, (n, locs))| {
                let l: Vec<&str> = locs.iter().map(String::as_str).collect();
                format!("{t}: {n} chars [{}]", l.join(", "))
            })
            .collect::<Vec<_>>()
            .join("; ")
    }
}

#[derive(Debug)]
struct SignalAcc {
    id: &'static str,
    severity: Severity,
    count: usize,
    details: Vec<String>,
}

/// Extraction context shared by all formats.
pub(crate) struct Ctx<'a> {
    pub cfg: &'a DocumentConfig,
    pub image_cfg: &'a ImageConfig,
    pub deadline: Deadline,
    t0: Instant,
    signals: Vec<SignalAcc>,
    /// Hidden text (High).
    pub hidden: Tally,
    /// Hidden containers (Medium).
    pub hidden_content: Tally,
    /// Bytes decompressed / decoded so far.
    inflated: u64,
    /// Estimated bytes of parsed structures held ([`MAX_PARSED_BYTES`]).
    parsed: u64,
    /// Bytes of part text still collected ([`COLLECTED_TEXT_FACTOR`]).
    text_left: usize,
    ocr: &'a OcrFn<'a>,
    ocr_time: Duration,
    ocr_passes: Vec<PassStat>,
    images_ocrd: u32,
    ticks: u32,
    /// Glyphs / characters that could not be mapped to Unicode.
    pub unmapped: usize,
    /// Code page of the document's 8-bit text where the format says (HWP:
    /// CP949, RTF `\ansicpg`, DOC language), for 8-bit text in embedded
    /// metafiles whose font names no character set. `None`: windows-1252.
    pub codepage: Option<&'static encoding_rs::Encoding>,
    /// Nesting level of the item (0 = the uploaded document; e-mail
    /// attachments are 1, attachments of attached messages 2, ...).
    pub depth: u32,
}

/// Outcome of [`Ctx::ocr_image`].
pub(crate) enum ImageOutcome {
    Read(Box<Inspected>),
    /// Not OCR'd: the reason (for `doc.image_not_inspected`).
    Skipped(String),
}

impl<'a> Ctx<'a> {
    fn new(
        cfg: &'a DocumentConfig,
        image_cfg: &'a ImageConfig,
        deadline: Deadline,
        t0: Instant,
        ocr: &'a OcrFn<'a>,
    ) -> Self {
        Self {
            cfg,
            image_cfg,
            deadline,
            t0,
            signals: Vec::new(),
            hidden: Tally::default(),
            hidden_content: Tally::default(),
            inflated: 0,
            parsed: 0,
            text_left: cfg.max_text_bytes.saturating_mul(COLLECTED_TEXT_FACTOR),
            ocr,
            ocr_time: Duration::ZERO,
            ocr_passes: Vec::new(),
            images_ocrd: 0,
            ticks: 0,
            unmapped: 0,
            codepage: None,
            depth: 0,
        }
    }

    /// Cheap periodic deadline check for inner loops.
    pub(crate) fn tick(&mut self, stage: &'static str) -> Result<(), MediaError> {
        self.ticks = self.ticks.wrapping_add(1);
        if self.ticks.is_multiple_of(512) {
            self.deadline.check(stage)
        } else {
            Ok(())
        }
    }

    /// Accounts `bytes` of decompressed output against the document budget.
    pub(crate) fn charge(&mut self, bytes: u64) -> Result<(), MediaError> {
        self.inflated = self.inflated.saturating_add(bytes);
        if self.inflated > self.cfg.max_decompressed_bytes {
            return Err(MediaError::too_large(
                "decompressed_bytes",
                self.cfg.max_decompressed_bytes,
                self.inflated,
            ));
        }
        Ok(())
    }

    /// Accounts `bytes` (estimated) of parsed structures that stay in
    /// memory while the document is inspected; over [`MAX_PARSED_BYTES`]
    /// the document is refused.
    pub(crate) fn hold(&mut self, bytes: usize) -> Result<(), MediaError> {
        self.parsed = self.parsed.saturating_add(bytes as u64);
        if self.parsed > MAX_PARSED_BYTES {
            return Err(MediaError::too_large(
                "parsed_bytes",
                MAX_PARSED_BYTES,
                self.parsed,
            ));
        }
        Ok(())
    }

    /// Bytes of part text the document may still collect (see
    /// [`COLLECTED_TEXT_FACTOR`]); extractors stop building text at it.
    pub(crate) fn text_room(&self) -> usize {
        self.text_left
    }

    /// Accounts `n` bytes of collected part text.
    pub(crate) fn use_text(&mut self, n: usize) {
        self.text_left = self.text_left.saturating_sub(n);
    }

    /// Estimated bytes of parsed structures held so far.
    #[cfg(test)]
    pub(crate) fn parsed_bytes(&self) -> u64 {
        self.parsed
    }

    /// Estimated bytes of parsed structures still allowed.
    pub(crate) fn parsed_left(&self) -> usize {
        usize::try_from(MAX_PARSED_BYTES.saturating_sub(self.parsed)).unwrap_or(usize::MAX)
    }

    /// Bytes still allowed for one decoded stream / entry.
    pub(crate) fn stream_budget(&self) -> u64 {
        self.cfg.max_stream_bytes.min(
            self.cfg
                .max_decompressed_bytes
                .saturating_sub(self.inflated),
        )
    }

    /// Records a signal; repeated ids are merged (count, first details).
    pub(crate) fn signal(
        &mut self,
        id: &'static str,
        severity: Severity,
        detail: impl Into<String>,
    ) {
        // Details may quote names / targets from the document (part names,
        // URLs): no control characters, bounded length.
        let detail: String = detail
            .into()
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .take(300)
            .collect();
        if let Some(acc) = self.signals.iter_mut().find(|a| a.id == id) {
            acc.count += 1;
            acc.severity = acc.severity.max(severity);
            if acc.details.len() < 4 && !acc.details.contains(&detail) {
                acc.details.push(detail);
            }
            return;
        }
        self.signals.push(SignalAcc {
            id,
            severity,
            count: 1,
            details: vec![detail],
        });
    }

    fn filename_check(&mut self, filename: &str, exts: &[&str], mime: &str) {
        let Some((_, ext)) = filename.rsplit_once('.') else {
            return;
        };
        let ext = ext.to_ascii_lowercase();
        if ext.is_empty() || ext.len() > 8 || exts.contains(&ext.as_str()) {
            return;
        }
        let ext: String = ext.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
        self.signal(
            "doc.filename_mismatch",
            Severity::Low,
            format!("file extension .{ext} but the content is {mime}"),
        );
    }

    /// Whether optional work (OCR of images that are not the only content
    /// of a page) may still start: at least half of the total budget left.
    fn optional_time_left(&self) -> bool {
        // remaining >= (elapsed + remaining) / 2
        self.deadline.remaining() >= self.t0.elapsed()
    }

    /// Whether an image would be OCR'd now, checked before it is decoded:
    /// `Ok(Some(reason))` when it would be skipped, an error when a
    /// `mandatory` image cannot be read (see [`Ctx::ocr_image`], which
    /// checks the same).
    pub(crate) fn ocr_precheck(&self, mandatory: bool) -> Result<Option<String>, MediaError> {
        if !self.cfg.ocr_images {
            if mandatory {
                return Err(MediaError::Unsupported {
                    kind: MediaKind::Document,
                    reason:
                        "a page consists only of an image and OCR of document images is disabled",
                });
            }
            return Ok(Some("OCR of document images disabled".into()));
        }
        if self.images_ocrd >= self.cfg.max_images {
            if mandatory {
                return Err(MediaError::too_large(
                    "images",
                    u64::from(self.cfg.max_images),
                    u64::from(self.images_ocrd) + 1,
                ));
            }
            return Ok(Some(format!(
                "more than max_images ({})",
                self.cfg.max_images
            )));
        }
        if !mandatory && !self.optional_time_left() {
            return Ok(Some("time budget".into()));
        }
        Ok(None)
    }

    /// OCRs an embedded image. `mandatory`: the image is the only content
    /// of its page, so failing to read it refuses the document.
    pub(crate) fn ocr_image(
        &mut self,
        bytes: &[u8],
        page: Option<u32>,
        location: &str,
        mandatory: bool,
    ) -> Result<ImageOutcome, MediaError> {
        if !self.cfg.ocr_images {
            if mandatory {
                return Err(MediaError::Unsupported {
                    kind: MediaKind::Document,
                    reason:
                        "a page consists only of an image and OCR of document images is disabled",
                });
            }
            return Ok(ImageOutcome::Skipped(
                "OCR of document images disabled".into(),
            ));
        }
        if self.images_ocrd >= self.cfg.max_images {
            if mandatory {
                return Err(MediaError::too_large(
                    "images",
                    u64::from(self.cfg.max_images),
                    u64::from(self.images_ocrd) + 1,
                ));
            }
            return Ok(ImageOutcome::Skipped(format!(
                "more than max_images ({})",
                self.cfg.max_images
            )));
        }
        if !mandatory && !self.optional_time_left() {
            return Ok(ImageOutcome::Skipped("time budget".into()));
        }
        self.deadline.check("document:ocr")?;
        match (self.ocr)(bytes, page, self.deadline) {
            Ok(r) => {
                self.images_ocrd += 1;
                self.ocr_time += r.stats.total;
                self.ocr_passes.extend(r.stats.passes.iter().cloned());
                for s in &r.signals {
                    // Image-level information (metadata present, animation)
                    // is noise inside a document.
                    if s.severity == Severity::Info {
                        continue;
                    }
                    self.signal(s.rule_id, s.severity, format!("{location}: {}", s.detail));
                }
                Ok(ImageOutcome::Read(Box::new(r)))
            }
            Err(e @ MediaError::DeadlineExceeded { .. }) => Err(e),
            // An image-only page that cannot be read: the document cannot
            // be inspected (without OCR models: 503, the operator can fix
            // it; text-based documents still work).
            Err(e) if mandatory => Err(e),
            Err(MediaError::ModelsMissing { .. }) => {
                Ok(ImageOutcome::Skipped("OCR models not installed".into()))
            }
            Err(e) => Ok(ImageOutcome::Skipped(e.code().to_string())),
        }
    }

    /// Inspects a file found inside the document (an e-mail attachment)
    /// as a document of its own, sharing this document's budgets (bytes
    /// decompressed, images OCR'd, deadline, optional-OCR time) and nested
    /// at most [`MAX_NESTED_DEPTH`] levels.
    pub(crate) fn inspect_nested(&mut self, input: &MediaInput) -> Result<Inspected, MediaError> {
        self.deadline.check("document:nested")?;
        if self.depth + 1 > MAX_NESTED_DEPTH {
            return Err(MediaError::Unsupported {
                kind: MediaKind::Document,
                reason: "attachments nested too deeply",
            });
        }
        let len = input.bytes.len() as u64;
        if len > self.cfg.max_input_bytes {
            return Err(MediaError::too_large(
                "bytes",
                self.cfg.max_input_bytes,
                len,
            ));
        }
        if input.bytes.is_empty() {
            return Err(MediaError::decode(MediaKind::Document, "empty attachment"));
        }
        let mut child = Ctx::new(self.cfg, self.image_cfg, self.deadline, self.t0, self.ocr);
        child.depth = self.depth + 1;
        child.inflated = self.inflated;
        // What this document holds stays held while the attachment is
        // inspected; the attachment's own structures are freed with it.
        child.parsed = self.parsed;
        child.images_ocrd = self.images_ocrd;
        child.ticks = self.ticks;
        let r = dispatch(&mut child, input);
        self.inflated = child.inflated;
        self.images_ocrd = child.images_ocrd;
        self.ticks = child.ticks;
        self.ocr_time += child.ocr_time;
        self.ocr_passes.extend(child.ocr_passes.iter().cloned());
        let doc = r?;
        Ok(child.finish(doc, input))
    }

    /// Records document content that was not read (a part over a count
    /// limit, a stream that cannot be decoded, a damaged structure): the
    /// forwarded text is incomplete (`doc.text_truncated`, Low; what was
    /// not read is not forwarded either).
    pub(crate) fn content_not_read(&mut self, location: &str, what: &str) {
        self.signal(
            "doc.text_truncated",
            Severity::Low,
            format!("{location}: {what} not read"),
        );
    }

    /// Records an image that was not OCR'd on a part that has other text.
    pub(crate) fn image_skipped(&mut self, location: &str, reason: &str) {
        self.signal(
            "doc.image_not_inspected",
            Severity::Low,
            format!("{location}: {reason}"),
        );
    }

    fn finish(mut self, doc: Doc, input: &MediaInput) -> Inspected {
        let max = self.cfg.max_text_bytes;
        let mut desc = doc.label.clone();
        if let Some((n, unit)) = doc.units {
            desc.push_str(&format!(", {n} {unit}"));
        }
        let header = match input.filename.as_deref().map(display_name) {
            Some(name) if !name.is_empty() => format!("[document: {name} ({desc})]"),
            _ => format!("[document: {desc}]"),
        };

        let mut forward = header;
        let mut extracted = Vec::new();
        let mut inspected_only = Vec::new();
        let mut inspected_only_bytes = 0usize;
        let mut inspected_dropped = 0usize;
        let mut truncated_at: Option<usize> = None;
        let mut dropped = 0usize;
        let mut sections = 0usize;
        for section in doc.sections {
            if section.is_empty() {
                continue;
            }
            if !section.forward {
                // Inspected, never forwarded: bounded like the forwarded
                // text (the detectors read all of it).
                for mut c in section.chunks {
                    let room = max.saturating_sub(inspected_only_bytes);
                    if c.text.len() > room {
                        let cut = floor_char_boundary(&c.text, room);
                        inspected_dropped += c.text.len() - cut;
                        c.text.truncate(cut);
                    }
                    if c.text.trim().is_empty() {
                        continue;
                    }
                    inspected_only_bytes += c.text.len();
                    inspected_only.push(c);
                }
                continue;
            }
            sections += 1;
            if truncated_at.is_some() {
                dropped += section.chunks.iter().map(|c| c.text.len()).sum::<usize>();
                continue;
            }
            let title = format!("\n--- {} ---", section.title);
            if forward.len() + title.len() + 2 > max {
                truncated_at = Some(forward.len());
                dropped += section.chunks.iter().map(|c| c.text.len()).sum::<usize>();
                continue;
            }
            forward.push_str(&title);
            for mut c in section.chunks {
                if truncated_at.is_some() {
                    dropped += c.text.len();
                    continue;
                }
                let room = max.saturating_sub(forward.len() + 1);
                if c.text.len() > room {
                    let cut = floor_char_boundary(&c.text, room);
                    dropped += c.text.len() - cut;
                    c.text.truncate(cut);
                    truncated_at = Some(forward.len() + 1 + cut);
                    if c.text.trim().is_empty() {
                        continue;
                    }
                }
                forward.push('\n');
                forward.push_str(&c.text);
                extracted.push(c);
            }
        }
        forward.push('\n');
        if let Some(at) = truncated_at {
            self.signal(
                "doc.text_truncated",
                Severity::Low,
                format!(
                    "forwarded text cut at {at} bytes (max_text_bytes {max}); {dropped} bytes of extracted text dropped"
                ),
            );
        }
        if inspected_dropped > 0 {
            self.signal(
                "doc.text_truncated",
                Severity::Low,
                format!(
                    "inspected-only text (never forwarded) cut at {max} bytes; {inspected_dropped} bytes dropped"
                ),
            );
        }

        if !self.hidden.is_empty() {
            let d = self.hidden.detail();
            self.signal("doc.hidden_text", Severity::High, d);
        }
        if !self.hidden_content.is_empty() {
            let d = self.hidden_content.detail();
            self.signal("doc.hidden_content", Severity::Medium, d);
        }
        if self.unmapped > 0 {
            let n = self.unmapped;
            self.signal(
                "doc.unmapped_text",
                Severity::Low,
                format!("{n} glyphs without a Unicode mapping (forwarded as U+FFFD)"),
            );
        }
        extracted.extend(inspected_only);
        let signals = self
            .signals
            .into_iter()
            .map(|a| {
                let mut detail = a.details.join(" | ");
                if a.count > a.details.len() {
                    detail.push_str(&format!(" (x{})", a.count));
                }
                Signal::new(a.id, a.severity, detail)
            })
            .collect();
        let frames = doc.units.map_or(sections, |(n, _)| n) as u32;
        let total = self.t0.elapsed();
        let stats = Stats {
            input_bytes: input.bytes.len(),
            output_bytes: forward.len(),
            detected_mime: Some(doc.mime),
            frames,
            frames_inspected: self.images_ocrd,
            decode: total.saturating_sub(self.ocr_time),
            ocr: self.ocr_time,
            total,
            passes: self.ocr_passes,
            ..Stats::default()
        };
        Inspected {
            kind: MediaKind::Document,
            extracted_text: extracted,
            forward: Forward::Text(forward),
            signals,
            stats,
        }
    }
}

/// File name for the header: no path, no control characters, <= 100 chars.
fn display_name(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
    base.chars()
        .filter(|c| !c.is_control() && !matches!(c, '[' | ']'))
        .take(100)
        .collect::<String>()
        .trim()
        .to_string()
}

/// Largest char boundary <= `i`.
pub(crate) fn floor_char_boundary(s: &str, i: usize) -> usize {
    if i >= s.len() {
        return s.len();
    }
    let mut i = i;
    while !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

/// Normalises extracted text: CR / CRLF to LF, C0 / C1 controls (other
/// than tab and newline) and NUL removed.
pub(crate) fn clean_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\r' => {
                if chars.peek() != Some(&'\n') {
                    out.push('\n');
                }
            }
            '\n' | '\t' => out.push(c),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

/// Fraction (0..=1) of the letters / digits of `layer` that also occur, in
/// order-insensitive word terms, in `ocr`. Used to verify OCR text layers.
pub(crate) fn text_overlap(layer: &str, ocr: &str) -> f32 {
    let words = |s: &str| -> Vec<String> {
        s.split(|c: char| !c.is_alphanumeric())
            .filter(|w| w.chars().count() >= 2)
            .map(str::to_lowercase)
            .collect()
    };
    let lw = words(layer);
    if lw.is_empty() {
        return 1.0;
    }
    let ow: BTreeSet<String> = words(ocr).into_iter().collect();
    let hit = lw.iter().filter(|w| ow.contains(*w)).count();
    hit as f32 / lw.len() as f32
}

/// Runs `f` with a fresh context (default settings, a fake OCR that
/// reads "FAKE OCR TEXT" from every accepted image).
#[cfg(test)]
pub(crate) fn test_ctx<R>(f: impl FnOnce(&mut Ctx<'_>) -> R) -> R {
    test_ctx_deadline(Deadline::after(Duration::from_secs(60)), f)
}

/// [`test_ctx`] with a given deadline.
#[cfg(test)]
pub(crate) fn test_ctx_deadline<R>(deadline: Deadline, f: impl FnOnce(&mut Ctx<'_>) -> R) -> R {
    let cfg = DocumentConfig::default();
    let img = ImageConfig::default();
    let ocr = |b: &[u8], page: Option<u32>, _d: Deadline| -> Result<Inspected, MediaError> {
        crate::sniff::require_image(b)?;
        Ok(Inspected {
            kind: MediaKind::Image,
            extracted_text: vec![TextChunk {
                text: "FAKE OCR TEXT".into(),
                source: TextSource::Ocr {
                    pass: crate::OcrPass::Base,
                    frame: 0,
                    page,
                    background: crate::Background::White,
                    bbox: [0, 0, 1, 1],
                },
                confidence: 0.9,
            }],
            forward: Forward::Bytes {
                mime: "image/png",
                data: Vec::new(),
            },
            signals: Vec::new(),
            stats: Stats::default(),
        })
    };
    let mut cx = Ctx::new(&cfg, &img, deadline, Instant::now(), &ocr);
    f(&mut cx)
}

#[cfg(test)]
mod mutation_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_audit;
#[cfg(test)]
mod tests_drawing;
#[cfg(test)]
mod tests_legacy;
#[cfg(test)]
mod tests_pictures;
#[cfg(test)]
mod tests_residual;
