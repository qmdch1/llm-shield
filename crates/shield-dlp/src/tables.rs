//! Names in table columns whose header cell is a name label (`Kind::Name`).
//!
//! A Markdown table (rows start with `|`; the header row is followed by a
//! separator row of `---` cells) or an HTML table (`<tr>` rows of `<th>`
//! and `<td>` cells) whose header cell is one of the name labels
//! (`성명`, `이름`, `담당자`, ... as for labelled names) makes the cells
//! of that column names: each is read like the value behind `성명:`, so
//! the same checks apply (2 to 4 syllables from a common family name, not
//! a stop word, ...).
//!
//! [`Tables`] reads text in order and keeps its state between pieces, so a
//! streamed table is followed after its header has been released; a cell
//! of a name column is held until it ends ([`Tables::open_cell`]). Not
//! read: Markdown rows without a leading `|`, cells that mix text with
//! other markup (`<td><b>홍</b>길동</td>`), cells longer than
//! [`MAX_CELL`] chars, tables wider than [`MAX_COLS`] columns.

use crate::address::is_hangul;
use crate::pii::Cand;

/// Longest cell (chars) read as a possible name.
pub(crate) const MAX_CELL: usize = 32;
/// Columns tracked per row.
pub(crate) const MAX_COLS: usize = 64;
/// Longest tag name read (`<tr`, `</td`, ...).
const MAX_TAG: usize = 8;

/// Header cell text that names its column: the labels of labelled names.
fn is_name_label(cell: &str) -> bool {
    let t = cell
        .trim()
        .trim_matches(|c| matches!(c, '*' | '_' | ':' | '：'));
    crate::names::LABELS.contains(&t.trim())
}

/// The cell being read.
#[derive(Debug, Clone, Default)]
struct Cell {
    /// Text of the cell outside tags (capped at [`MAX_CELL`] chars).
    text: String,
    chars: usize,
    /// Absolute offset of the first char of `text`, when it was read in
    /// the current piece (unknown after a [`Tables::feed`] boundary).
    start: Option<usize>,
    /// Absolute offset right after the delimiter that opened the cell.
    opened: Option<usize>,
    /// Text continued after markup inside the cell, or overflowed.
    spoiled: bool,
    /// A tag was seen after the text started.
    tag_after_text: bool,
}

impl Cell {
    fn push(&mut self, c: char, at: usize) {
        if self.text.is_empty() && c.is_whitespace() {
            return;
        }
        if self.tag_after_text && !c.is_whitespace() {
            self.spoiled = true;
        }
        if self.text.is_empty() {
            self.start = Some(at);
        }
        self.chars += 1;
        if self.chars > MAX_CELL {
            self.spoiled = true;
            return;
        }
        self.text.push(c);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Md {
    /// At the start of a line (only blanks so far).
    #[default]
    LineStart,
    /// Inside a line that is not a table row.
    Other,
    /// Inside a table row.
    Row,
}

/// Table state (see the module docs).
#[derive(Debug, Clone, Default)]
pub(crate) struct Tables {
    // --- Markdown
    md: Md,
    md_col: usize,
    md_cell: Cell,
    /// Label flags of the cells of the current row; whether every cell so
    /// far is a separator cell (`---`, `:--:`).
    md_flags: Vec<bool>,
    md_sep_row: bool,
    md_escape: bool,
    /// Flags of the previous row (a header if a separator row follows).
    md_header: Option<Vec<bool>>,
    /// Name columns of the current table.
    md_names: Option<Vec<bool>>,
    // --- HTML
    tag: Option<String>,
    tag_at: usize,
    in_tag_body: bool,
    html_col: usize,
    html_cell: Option<(bool, Cell)>,
    html_flags: Vec<bool>,
    html_row_th: bool,
    html_names: Option<Vec<bool>>,
}

fn sep_cell(t: &str) -> bool {
    let t = t.trim();
    let core = t.trim_start_matches(':').trim_end_matches(':');
    !core.is_empty() && core.chars().all(|c| c == '-')
}

impl Tables {
    /// Whether any table or cell is open (text without `|` / `<` can still
    /// change the state then).
    fn busy(&self) -> bool {
        self.md == Md::Row
            || self.md_names.is_some()
            || self.md_header.is_some()
            || self.tag.is_some()
            || self.html_cell.is_some()
            || self.html_names.is_some()
    }

    /// Start of the name cell still open at the end of the text read (the
    /// text from there on decides it).
    pub(crate) fn open_cell(&self) -> Option<usize> {
        let md = (self.md == Md::Row && self.md_names_col(self.md_col))
            .then_some(&self.md_cell)
            .filter(|c| !c.spoiled);
        let html = self
            .html_cell
            .as_ref()
            .filter(|(th, c)| !th && !c.spoiled && self.html_name_col(self.html_col))
            .map(|(_, c)| c);
        // a tag being read may open a name cell
        let tag = self.tag.as_ref().map(|_| self.tag_at);
        [md, html]
            .into_iter()
            .flatten()
            .filter_map(|c| c.opened.or(c.start))
            .chain(tag)
            .min()
    }

    fn md_names_col(&self, col: usize) -> bool {
        self.md_names
            .as_ref()
            .is_some_and(|n| n.get(col).copied().unwrap_or(false))
    }

    fn html_name_col(&self, col: usize) -> bool {
        self.html_names
            .as_ref()
            .is_some_and(|n| n.get(col).copied().unwrap_or(false))
    }

    /// Reads `text`, which starts at absolute offset `base`; names found in
    /// name columns are appended to `out` (`None`: only the state moves).
    pub(crate) fn feed(&mut self, text: &str, base: usize, mut out: Option<&mut Vec<Cand>>) {
        if !self.busy() && !text.contains(['|', '<']) {
            // only the line start matters
            match text.trim_end_matches([' ', '\t']).chars().next_back() {
                Some('\n') => self.md = Md::LineStart,
                Some(_) => self.md = Md::Other,
                None => {}
            }
            return;
        }
        // a tag or cell open at the boundary started before this piece
        if self.tag.is_some() {
            self.tag_at = base;
        }
        for c in [&mut self.md_cell]
            .into_iter()
            .chain(self.html_cell.as_mut().map(|(_, c)| c))
        {
            if c.text.is_empty() {
                c.opened = Some(base);
                c.start = None;
            } else if c.start.is_some() {
                c.start = None;
            }
        }
        for (i, ch) in text.char_indices() {
            let at = base + i;
            let next = at + ch.len_utf8();
            self.html_char(ch, at, next, &mut out);
            self.md_char(ch, at, next, &mut out);
        }
    }

    fn md_char(&mut self, ch: char, at: usize, next: usize, out: &mut Option<&mut Vec<Cand>>) {
        match self.md {
            Md::LineStart => match ch {
                ' ' | '\t' => {}
                '|' => {
                    self.md = Md::Row;
                    self.md_col = 0;
                    self.md_flags.clear();
                    self.md_sep_row = true;
                    self.md_cell = Cell {
                        opened: Some(next),
                        ..Cell::default()
                    };
                }
                '\n' => self.md_end_table(),
                _ => {
                    self.md = Md::Other;
                    self.md_end_table();
                }
            },
            Md::Other => {
                if ch == '\n' {
                    self.md = Md::LineStart;
                }
            }
            Md::Row => {
                if self.md_escape {
                    self.md_escape = false;
                    self.md_cell.push(ch, at);
                    return;
                }
                match ch {
                    '\\' => {
                        self.md_escape = true;
                        self.md_cell.push(ch, at);
                    }
                    '|' => {
                        self.md_close_cell(out);
                        self.md_col += 1;
                        self.md_cell = Cell {
                            opened: Some(next),
                            ..Cell::default()
                        };
                    }
                    '\n' => {
                        // the text after the last `|` is no cell
                        self.md_end_row();
                        self.md = Md::LineStart;
                    }
                    '\r' => {}
                    _ => self.md_cell.push(ch, at),
                }
            }
        }
    }

    fn md_close_cell(&mut self, out: &mut Option<&mut Vec<Cand>>) {
        let cell = std::mem::take(&mut self.md_cell);
        if self.md_flags.len() < MAX_COLS {
            self.md_flags.push(is_name_label(&cell.text));
        }
        if !sep_cell(&cell.text) {
            self.md_sep_row = false;
        }
        if self.md_names_col(self.md_col) {
            emit(&cell, out);
        }
    }

    fn md_end_row(&mut self) {
        if self.md_sep_row && !self.md_flags.is_empty() {
            // `|---|---|`: the row before it is the header
            if let Some(h) = self.md_header.take() {
                self.md_names = h.iter().any(|&f| f).then_some(h);
            }
        } else if self.md_names.is_none() {
            self.md_header = Some(std::mem::take(&mut self.md_flags));
        }
        self.md_flags.clear();
        self.md_cell = Cell::default();
    }

    fn md_end_table(&mut self) {
        self.md_header = None;
        self.md_names = None;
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
                            c.opened = Some(next);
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
            if let Some((_, c)) = &mut self.html_cell {
                if !c.text.is_empty() {
                    c.tag_after_text = true;
                }
            }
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
            if self.html_flags.len() < MAX_COLS {
                self.html_flags.push(is_name_label(&cell.text));
            }
        } else {
            if self.html_flags.len() < MAX_COLS {
                self.html_flags.push(false);
            }
            if self.html_name_col(self.html_col) {
                emit(&cell, out);
            }
        }
        self.html_col += 1;
    }

    fn html_tag(&mut self, name: &str, out: &mut Option<&mut Vec<Cand>>) {
        match name {
            "tr" | "/tr" | "/table" | "table" => {
                self.html_close_cell(out);
                if self.html_row_th {
                    let flags = std::mem::take(&mut self.html_flags);
                    if flags.iter().any(|&f| f) {
                        self.html_names = Some(flags);
                    }
                }
                self.html_flags.clear();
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
            _ => {}
        }
    }
}

/// The name of a cell of a name column, if it reads as one.
fn emit(cell: &Cell, out: &mut Option<&mut Vec<Cand>>) {
    let (Some(out), Some(start)) = (out.as_deref_mut(), cell.start) else {
        return;
    };
    if cell.spoiled || !cell.text.chars().next().is_some_and(is_hangul) {
        return;
    }
    let text = cell.text.trim_end();
    if let Some(mut c) = crate::names::parse_value(text) {
        c.start += start;
        c.end += start;
        c.reach = c.end;
        out.push(c);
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

    #[test]
    fn other_tables_are_not_read() {
        assert!(names("| 지역 | 담당 |\n|---|---|\n| 홍길동 | 서울 |\n").is_empty());
        // a header without its separator row is no header
        assert!(names("| 성명 |\n| 홍길동 |\n").is_empty());
        assert!(names("| 성명 | 비고 |\n|---|---|\n| 미정 | - |\n| 홍보팀 | 공석 |\n").is_empty());
    }
}
