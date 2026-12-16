//! Names in table columns whose header cell says it holds persons' names
//! (`Kind::Name`).
//!
//! A Markdown table as GFM reads it (a header row, a delimiter row of
//! `---` / `:--:` cells, rows with or without the outer pipes, `\|` inside a
//! cell, quoted with `>`) or an HTML table (`<tr>` rows of `<th>` and `<td>`
//! cells) whose header cell is one of [`crate::names::column_of`] makes the
//! cells of that column names. A cell is judged on the text a reader sees:
//! emphasis, code marks, link targets and inline tags are not part of it,
//! `<br>` and block tags start a new line, and each line is read like the
//! value behind `성명:` (2 to 4 syllables from a common family name, not a
//! stop word, ...). Under a header that says "name of a person" (`성명`,
//! `Full name`, ...) a line that is a full name in Latin script is one too.
//! Only the name is replaced, within one run of text, so the markup around it
//! stays well formed.
//!
//! A Markdown table ends at a blank line, a heading, a list, a code fence, a
//! rule or another quote level. A line without `|` inside it is a row of one
//! cell, as GFM has it; since that is often prose, only a cell that is
//! nothing but a name (with a title) counts there.
//!
//! [`Tables`] reads text in order and keeps its state between pieces, so a
//! streamed table is followed after its header has been released; a cell
//! of a name column is held until it ends ([`Tables::open_cell`]). A cell
//! still open at the end of the text read is judged as it stands.
//!
//! Bounds: the work is linear in the text. A Korean name is read in a line of
//! at most [`MAX_CELL`] chars, a Latin one of at most [`MAX_LATIN`]; a cell
//! shows at most [`MAX_SHOWN`] chars, a Markdown cell is at most
//! [`MAX_SOURCE`] chars of source, and [`MAX_COLS`] columns are tracked.

use crate::address::is_hangul;
use crate::names::Column;
use crate::pii::Cand;

/// Longest line of a cell (chars) read as a Korean name.
pub(crate) const MAX_CELL: usize = 32;
/// Longest line of a cell (chars) read as a Latin full name.
pub(crate) const MAX_LATIN: usize = 64;
/// Most chars a cell shows before it is given up.
const MAX_SHOWN: usize = 128;
/// Longest source of a Markdown cell (chars), markup included.
const MAX_SOURCE: usize = 512;
/// Columns tracked per row.
pub(crate) const MAX_COLS: usize = 64;
/// Longest tag name read (`<tr`, `</td`, ...).
const MAX_TAG: usize = 8;
/// Tags that start a new line inside a cell.
const BREAKS: &[&str] = &["br", "p", "div", "li", "ul", "ol"];

// Offsets kept between pieces are stream offsets (bytes read so far), as the
// buffer a later piece lies in may start anywhere; [`Origin`] turns them into
// offsets of the piece being read.

/// Where the piece being read starts: in the caller's offsets and in the
/// stream.
#[derive(Debug, Clone, Copy, Default)]
struct Origin {
    base: usize,
    stream: usize,
}

impl Origin {
    /// The caller's offset of a stream offset; `None` before the caller's
    /// offset 0.
    fn local(self, stream: usize) -> Option<usize> {
        (stream + self.base).checked_sub(self.stream)
    }
}

/// A run of the visible text that is contiguous in the source.
#[derive(Debug, Clone)]
struct Piece {
    /// Byte offset in the visible text.
    at: usize,
    /// Stream offset of that byte.
    src: usize,
}

/// The visible text of a cell.
#[derive(Debug, Clone, Default)]
struct Cell {
    text: String,
    shown: usize,
    pieces: Vec<Piece>,
    /// Stream offset right after the tag that opened the cell (HTML).
    opened: usize,
    /// Longer than [`MAX_SHOWN`].
    spoiled: bool,
}

impl Cell {
    fn push(&mut self, c: char, src: usize) {
        // leading blanks and runs of blanks count once
        if self.spoiled
            || (c.is_whitespace()
                && self
                    .text
                    .chars()
                    .next_back()
                    .is_none_or(char::is_whitespace))
        {
            return;
        }
        self.shown += 1;
        if self.shown > MAX_SHOWN {
            self.spoiled = true;
            return;
        }
        let contiguous = self
            .pieces
            .last()
            .is_some_and(|p| p.src + (self.text.len() - p.at) == src);
        if !contiguous {
            self.pieces.push(Piece {
                at: self.text.len(),
                src,
            });
        }
        // only `line_break` starts a line
        self.text
            .push(if matches!(c, '\n' | '\r') { ' ' } else { c });
    }

    fn line_break(&mut self) {
        if !self.spoiled && !self.text.is_empty() && !self.text.ends_with('\n') {
            self.shown += 1;
            self.text.push('\n');
        }
    }

    /// Stream offset of `text[start..end]`, if it is contiguous there.
    fn source(&self, start: usize, end: usize) -> Option<usize> {
        let i = self.pieces.iter().rposition(|p| p.at <= start)?;
        let piece_end = self.pieces.get(i + 1).map_or(self.text.len(), |p| p.at);
        let p = &self.pieces[i];
        (end <= piece_end).then(|| p.src + (start - p.at))
    }

    /// What the column under this header cell is read as.
    fn column(&self) -> Column {
        if self.spoiled {
            Column::Other
        } else {
            crate::names::column_of(&self.text)
        }
    }
}

/// The source of a Markdown cell.
#[derive(Debug, Clone, Default)]
struct Source {
    raw: String,
    chars: usize,
    /// Stream offset of `raw`.
    start: usize,
    /// Longer than [`MAX_SOURCE`].
    spoiled: bool,
}

impl Source {
    fn at(start: usize) -> Self {
        Self {
            start,
            ..Self::default()
        }
    }

    fn push(&mut self, c: char) {
        if self.chars >= MAX_SOURCE {
            self.spoiled = true;
        } else {
            self.chars += 1;
            self.raw.push(c);
        }
    }

    /// The text a reader sees: without inline tags and link targets.
    fn visible(&self) -> Cell {
        let raw = self.raw.as_str();
        let mut cell = Cell {
            spoiled: self.spoiled,
            ..Cell::default()
        };
        // a `<` with no `>` behind it opens no tag
        let last_gt = raw.rfind('>');
        let mut chars = raw.char_indices().peekable();
        while let Some((i, c)) = chars.next() {
            let tag = c == '<'
                && last_gt.is_some_and(|g| g > i)
                && chars
                    .peek()
                    .is_some_and(|&(_, n)| n.is_ascii_alphabetic() || matches!(n, '/' | '!'));
            if tag {
                let mut name = String::new();
                let mut named = false;
                for (_, c) in chars.by_ref() {
                    if c == '>' {
                        break;
                    }
                    named |= c.is_whitespace();
                    if !named && c != '/' && name.len() <= MAX_TAG {
                        name.push(c.to_ascii_lowercase());
                    }
                }
                if BREAKS.contains(&name.as_str()) {
                    cell.line_break();
                }
            } else if c == '(' && raw[..i].ends_with(']') {
                // a link target
                let mut depth = 1;
                for (_, c) in chars.by_ref() {
                    match c {
                        '(' => depth += 1,
                        ')' => depth -= 1,
                        _ => {}
                    }
                    if depth == 0 {
                        break;
                    }
                }
            } else {
                cell.push(c, self.start + i);
            }
        }
        cell
    }

    /// A delimiter cell: `---`, `:--`, `:-:`.
    fn is_delimiter(&self) -> bool {
        let t = self.raw.trim();
        let core = t.strip_prefix(':').unwrap_or(t);
        let core = core.strip_suffix(':').unwrap_or(core);
        !core.is_empty() && core.chars().all(|c| c == '-')
    }

    /// A line that starts another block and so ends a table.
    fn starts_block(&self) -> bool {
        let t = self.raw.trim();
        let digits = t.len() - t.trim_start_matches(|c: char| c.is_ascii_digit()).len();
        let rule = t.chars().next().is_some_and(|first| {
            "-*_".contains(first)
                && t.chars().all(|c| c == first || c == ' ')
                && t.matches(first).count() >= 3
        });
        ["# ", "##", "- ", "* ", "+ ", "```", "~~~"]
            .iter()
            .any(|m| t.starts_with(m))
            || (digits > 0 && (t[digits..].starts_with(". ") || t[digits..].starts_with(") ")))
            || rule
    }
}

/// Appends the names of a cell of a name column. `alone`: only a line that is
/// nothing but the name counts. `reach`: set for a cell that is still open.
fn judge(
    cell: &Cell,
    column: Column,
    alone: bool,
    reach: Option<usize>,
    origin: Origin,
    out: &mut Vec<Cand>,
) {
    if column == Column::Other || cell.spoiled {
        return;
    }
    let markup = |c: char| c.is_whitespace() || "*_`~[]".contains(c);
    let mut next = 0;
    for line in cell.text.split('\n') {
        let from = next;
        next += line.len() + 1;
        let mut value = line;
        loop {
            let t = value.trim_start_matches(markup);
            let t = t.strip_prefix("&nbsp;").unwrap_or(t);
            if t.len() == value.len() {
                break;
            }
            value = t;
        }
        let lead = from + (line.len() - value.len());
        let chars = line.trim_end().chars().count();
        let found = if value.chars().next().is_some_and(is_hangul) {
            (chars <= MAX_CELL)
                .then(|| crate::names::parse_cell(value))
                .flatten()
                .filter(|c| !alone || crate::names::name_alone(&value[c.end..]))
        } else if column == Column::KoreanOrLatin && !alone && chars <= MAX_LATIN {
            crate::names::parse_latin(value.trim_end_matches(markup))
        } else {
            None
        };
        let Some(mut c) = found else {
            continue;
        };
        let Some(start) = cell
            .source(lead + c.start, lead + c.end)
            .and_then(|s| origin.local(s))
        else {
            continue;
        };
        c.end = start + (c.end - c.start);
        c.start = start;
        c.reach = reach.unwrap_or(c.end);
        out.push(c);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Md {
    /// At the start of a line (only blanks and `>` so far).
    #[default]
    LineStart,
    /// Inside a line: a header, a delimiter row, a row or other text.
    Line,
}

/// The row that is a table's header if a delimiter row follows it.
#[derive(Debug, Clone)]
struct Header {
    columns: Vec<Column>,
    /// The row started with `|`.
    leading: bool,
}

/// Table state (see the module docs).
#[derive(Debug, Clone, Default)]
pub(crate) struct Tables {
    /// Bytes read so far, and where the last piece started.
    read: usize,
    origin: Origin,
    // --- Markdown
    md: Md,
    md_col: usize,
    md_cell: Source,
    /// What the cells of the current line head; whether every one so far is
    /// a delimiter cell.
    md_columns: Vec<Column>,
    md_delimiters: bool,
    /// The current line holds a `|`; it started with one.
    md_pipes: bool,
    md_leading: bool,
    md_escape: bool,
    /// `>` in front of the current line, and of the table's lines.
    md_quote: u8,
    md_table_quote: u8,
    md_header: Option<Header>,
    /// Name columns of the current table.
    md_names: Option<Vec<Column>>,
    /// A line without `|` was read in the table: another may start here.
    md_prose: bool,
    // --- HTML
    tag: Option<String>,
    tag_at: usize,
    in_tag_body: bool,
    html_col: usize,
    html_cell: Option<(bool, Cell)>,
    html_columns: Vec<Column>,
    html_row_th: bool,
    html_names: Option<Vec<Column>>,
}

fn column_at(names: &Option<Vec<Column>>, col: usize) -> Column {
    names
        .as_ref()
        .and_then(|n| n.get(col).copied())
        .unwrap_or_default()
}

fn any_named(columns: &[Column]) -> bool {
    columns.iter().any(|&c| c != Column::Other)
}

impl Tables {
    /// Whether any table or cell is open (text without `|` / `<` can still
    /// change the state then).
    fn busy(&self) -> bool {
        self.md_names.is_some()
            || self.md_header.is_some()
            || self.tag.is_some()
            || self.html_cell.is_some()
            || self.html_names.is_some()
            // the line being read may still be a header
            || (self.md == Md::Line && self.md_pipes)
    }

    /// The name column of the open Markdown cell.
    fn md_column(&self) -> Column {
        if self.md == Md::Line {
            column_at(&self.md_names, self.md_col)
        } else {
            Column::Other
        }
    }

    /// Start of the name cell still open at the end of the text read (the
    /// text from there on decides it).
    pub(crate) fn open_cell(&self) -> Option<usize> {
        let md = (self.md_column() != Column::Other && !self.md_cell.spoiled)
            .then_some(self.md_cell.start);
        let html = self
            .html_cell
            .as_ref()
            .filter(|(th, c)| {
                !th && !c.spoiled && column_at(&self.html_names, self.html_col) != Column::Other
            })
            .map(|(_, c)| c.opened);
        // a tag being read may open a name cell
        let tag = self.tag.as_ref().map(|_| self.tag_at);
        [md, html, tag]
            .into_iter()
            .flatten()
            .min()
            .map(|s| self.origin.local(s).unwrap_or(0))
    }

    /// Reads `text`, which starts at absolute offset `base` and follows the
    /// text read before; names found in name columns are appended to `out`
    /// (`None`: only the state moves).
    pub(crate) fn feed(&mut self, text: &str, base: usize, mut out: Option<&mut Vec<Cand>>) {
        let stream = self.read;
        self.read += text.len();
        self.origin = Origin { base, stream };
        let mut skip = 0;
        if !self.busy() && !text.contains(['|', '<']) {
            // only the last line matters: it may become a row
            if let Some(i) = text.rfind('\n') {
                skip = i + 1;
                self.md = Md::LineStart;
                self.md_quote = 0;
            }
        }
        for (i, ch) in text[skip..].char_indices() {
            let at = stream + skip + i;
            let next = at + ch.len_utf8();
            self.html_char(ch, at, next, &mut out);
            self.md_char(ch, at, next, &mut out);
        }
        // a cell that is still open, judged as it stands: the text may end
        // here (in a stream it is held and judged again)
        if let Some(out) = out {
            let end = Some(base + text.len());
            let column = self.md_column();
            if column != Column::Other && (self.md_pipes || !self.md_cell.starts_block()) {
                let cell = self.md_cell.visible();
                judge(&cell, column, !self.md_pipes, end, self.origin, out);
            }
            if let Some((false, c)) = &self.html_cell {
                let column = column_at(&self.html_names, self.html_col);
                judge(c, column, false, end, self.origin, out);
            }
        }
    }

    fn md_char(&mut self, ch: char, at: usize, next: usize, out: &mut Option<&mut Vec<Cand>>) {
        if self.md == Md::LineStart {
            match ch {
                ' ' | '\t' | '\r' => return,
                '>' => {
                    self.md_quote = self.md_quote.saturating_add(1);
                    return;
                }
                '\n' => {
                    self.md_end_table();
                    self.md_quote = 0;
                    return;
                }
                _ => {}
            }
            if self.md_quote != self.md_table_quote {
                self.md_end_table();
            }
            self.md = Md::Line;
            self.md_col = 0;
            self.md_columns.clear();
            self.md_delimiters = true;
            self.md_pipes = false;
            self.md_leading = ch == '|';
            self.md_escape = false;
            self.md_cell = Source::at(at);
        }
        if std::mem::take(&mut self.md_escape) && ch != '\n' {
            self.md_cell.push(ch);
            return;
        }
        match ch {
            '\\' => {
                self.md_escape = true;
                self.md_cell.push(ch);
            }
            '|' => {
                // nothing stands in front of a leading pipe
                if self.md_pipes || !self.md_leading {
                    self.md_close_cell(out);
                }
                self.md_pipes = true;
                self.md_cell = Source::at(next);
            }
            '\n' => {
                self.md_end_row(out);
                self.md = Md::LineStart;
                self.md_quote = 0;
                self.md_cell = Source::default();
            }
            _ => self.md_cell.push(ch),
        }
    }

    fn md_close_cell(&mut self, out: &mut Option<&mut Vec<Cand>>) {
        let cell = std::mem::take(&mut self.md_cell);
        // `- item | more` is a list, not a row
        if self.md_col == 0 && !self.md_leading && !cell.is_delimiter() && cell.starts_block() {
            self.md_end_table();
        }
        let column = column_at(&self.md_names, self.md_col);
        // only a row that may be a header needs its cells' text
        let heads = self.md_names.is_none() || self.md_prose;
        let visible = (heads || column != Column::Other).then(|| cell.visible());
        if self.md_columns.len() < MAX_COLS {
            let label = visible.as_ref().filter(|_| heads);
            self.md_columns
                .push(label.map_or(Column::Other, Cell::column));
        }
        self.md_delimiters &= cell.is_delimiter();
        if let (Some(visible), Some(out)) = (visible, out.as_deref_mut()) {
            judge(&visible, column, false, None, self.origin, out);
        }
        self.md_col += 1;
    }

    fn md_end_row(&mut self, out: &mut Option<&mut Vec<Cand>>) {
        if !self.md_pipes {
            // GFM: such a line is a one-cell row of the table it follows
            if self.md_names.is_none() || self.md_cell.starts_block() {
                self.md_end_table();
                return;
            }
            if let Some(out) = out.as_deref_mut() {
                let column = column_at(&self.md_names, 0);
                let cell = self.md_cell.visible();
                judge(&cell, column, true, None, self.origin, out);
            }
            self.md_header = None;
            self.md_prose = true;
            return;
        }
        // the blank behind a trailing pipe is no cell
        if !self.md_cell.raw.trim().is_empty() {
            self.md_close_cell(out);
        }
        if self.md_columns.is_empty() {
            return;
        }
        if self.md_delimiters {
            // the row before it is the header, if the cell counts agree (a
            // table written with leading pipes is read even if they do not)
            if let Some(h) = self.md_header.take() {
                if (h.leading && self.md_leading) || h.columns.len() == self.md_columns.len() {
                    self.md_names = any_named(&h.columns).then_some(h.columns);
                    self.md_prose = false;
                }
            }
        } else if self.md_names.is_none() || self.md_prose {
            self.md_header = Some(Header {
                columns: std::mem::take(&mut self.md_columns),
                leading: self.md_leading,
            });
            self.md_table_quote = self.md_quote;
        } else {
            self.md_header = None;
        }
    }

    fn md_end_table(&mut self) {
        self.md_header = None;
        self.md_names = None;
        self.md_prose = false;
    }

    fn html_char(&mut self, ch: char, at: usize, next: usize, out: &mut Option<&mut Vec<Cand>>) {
        if let Some(tag) = &mut self.tag {
            if ch == '>' || (!self.in_tag_body && ch.is_whitespace()) {
                if !self.in_tag_body {
                    let name = std::mem::take(tag);
                    self.in_tag_body = true;
                    self.html_tag(&name, out);
                }
                if ch == '>' {
                    self.tag = None;
                    self.in_tag_body = false;
                    if let Some((_, c)) = &mut self.html_cell {
                        if c.text.is_empty() {
                            c.opened = next;
                        }
                    }
                }
            } else if !self.in_tag_body {
                if tag.chars().count() >= MAX_TAG || !(ch.is_ascii_alphanumeric() || ch == '/') {
                    // not a tag name: the `<` was text
                    self.tag = None;
                } else {
                    tag.push(ch.to_ascii_lowercase());
                }
            }
            return;
        }
        if ch == '<' {
            self.tag = Some(String::new());
            self.tag_at = at;
            self.in_tag_body = false;
            return;
        }
        if let Some((_, c)) = &mut self.html_cell {
            c.push(ch, at);
        }
    }

    fn html_close_cell(&mut self, out: &mut Option<&mut Vec<Cand>>) {
        let Some((th, cell)) = self.html_cell.take() else {
            return;
        };
        if th {
            self.html_row_th = true;
            if self.html_columns.len() < MAX_COLS {
                self.html_columns.push(cell.column());
            }
        } else {
            if self.html_columns.len() < MAX_COLS {
                self.html_columns.push(Column::Other);
            }
            if let Some(out) = out.as_deref_mut() {
                let column = column_at(&self.html_names, self.html_col);
                judge(&cell, column, false, None, self.origin, out);
            }
        }
        self.html_col += 1;
    }

    fn html_tag(&mut self, name: &str, out: &mut Option<&mut Vec<Cand>>) {
        match name {
            "tr" | "/tr" | "/table" | "table" => {
                self.html_close_cell(out);
                if self.html_row_th {
                    let columns = std::mem::take(&mut self.html_columns);
                    if any_named(&columns) {
                        self.html_names = Some(columns);
                    }
                }
                self.html_columns.clear();
                self.html_row_th = false;
                self.html_col = 0;
                if name.ends_with("table") {
                    self.html_names = None;
                }
            }
            "td" | "th" => {
                self.html_close_cell(out);
                self.html_cell = Some((name == "th", Cell::default()));
            }
            "/td" | "/th" => self.html_close_cell(out),
            _ => {
                if BREAKS.contains(&name.trim_matches('/')) {
                    if let Some((_, c)) = &mut self.html_cell {
                        c.line_break();
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(text: &str) -> Vec<String> {
        let mut out = Vec::new();
        Tables::default().feed(text, 0, Some(&mut out));
        out.iter()
            .map(|c| text[c.start..c.end].to_string())
            .collect()
    }

    #[test]
    fn markdown_and_html_name_columns() {
        let md =
            "| 성명 | 부서 |\n|---|:---:|\n| 홍길동 | 영업 |\n| 김영희 | 재무 |\n\n| 홍길동 |\n";
        assert_eq!(names(md), ["홍길동", "김영희"]);
        let html =
            "<table><tr><th>No</th><th>이름</th></tr><tr><td>1</td><td>박철수</td></tr></table>";
        assert_eq!(names(html), ["박철수"]);
        // fed in pieces: the header is read once and remembered
        let mut t = Tables::default();
        let mut out = Vec::new();
        let mut base = 0;
        for piece in md.split_inclusive('\n') {
            t.feed(piece, base, Some(&mut out));
            base += piece.len();
        }
        assert_eq!(out.len(), 2);
    }

    /// The names `feed` finds in the text from `cut` on, after the text in
    /// front of `cut` was read in pieces of `step` chars (as released text
    /// is), with the caller's offsets starting anew at `cut`.
    fn names_after(text: &str, cut: usize, step: usize) -> Vec<String> {
        let mut t = Tables::default();
        let chars: Vec<char> = text[..cut].chars().collect();
        for piece in chars.chunks(step) {
            t.feed(&piece.iter().collect::<String>(), 0, None);
        }
        let mut out = Vec::new();
        t.feed(&text[cut..], 0, Some(&mut out));
        out.iter()
            .map(|c| text[cut..][c.start..c.end].to_string())
            .collect()
    }

    #[test]
    fn a_name_is_found_wherever_the_read_text_was_cut() {
        for text in [
            "성명 | 부서\n---|---\n**홍길동** | 영업\n",
            "| 성명 |\n|---|\n|  [홍길동](#a) |\n",
            "| 성명 |\n|---|\n| 영업1팀<br>홍길동 |\n",
            "| Full Name |\n|---|\n| Dr. Jane Doe |\n",
            "> 성명 | 부서\n> ---|---\n> 홍길동 | -\n",
            "<table><tr><th>성명</th></tr><tr><td> <b>영업1팀</b><br>홍길동</td></tr></table>",
        ] {
            let name = if text.contains("Jane") {
                "Jane Doe"
            } else {
                "홍길동"
            };
            let at = text.find(name).unwrap();
            for cut in (0..=at).filter(|&c| text.is_char_boundary(c)) {
                for step in [1, 2, 7, 1000] {
                    assert_eq!(
                        names_after(text, cut, step),
                        [name],
                        "{text:?}: cut {cut}, step {step}"
                    );
                }
            }
        }
    }

    #[test]
    fn other_tables_are_not_read() {
        assert!(names("| 지역 | 담당 |\n|---|---|\n| 홍길동 | 서울 |\n").is_empty());
        // a header without its separator row is no header
        assert!(names("| 성명 |\n| 홍길동 |\n").is_empty());
        assert!(names("| 성명 | 비고 |\n|---|---|\n| 미정 | - |\n| 홍보팀 | 공석 |\n").is_empty());
    }
}
