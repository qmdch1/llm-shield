//! Names in table columns whose header cell says it holds persons' names
//! (`Kind::Name`).
//!
//! A Markdown table as GFM reads it (a header row, a delimiter row of
//! `---` / `:--:` cells, rows with or without the outer pipes, `\|` inside a
//! cell, quoted with `>`, in a list item) or an HTML table (`<tr>` rows of `<th>` and `<td>`
//! cells) whose header cell is one of [`crate::names::column_of`] makes the
//! cells of that column names. The first row of an HTML table (a title over it
//! aside) and the rows inside `<thead>` are header rows also when their cells
//! are `<td>`, unless a value stands right of the label, as in a form
//! (`성명 | 홍길동`); every other row of `<td>` cells is data, also one that
//! repeats the header. A cell is judged on the text a reader sees:
//! emphasis, code marks, link targets and inline tags are not part of it,
//! `<br>` and block tags start a new line, and each line is read like the
//! value behind `성명:` (2 to 4 syllables from a common family name, not a
//! stop word, ...). Under a header that says "name of a person" (`성명`,
//! `Full name`, ...) a full name in Latin script is one too, alone or in front
//! of a degree, a parenthesis or a dash (`John Smith (manager)`). A line that
//! is nothing but a list of names (`홍길동 과장, 김철수 및 이영희`) gives each of
//! them, see [`crate::names::names_in`].
//! Only the name is replaced, within one run of text, so the markup around it
//! stays well formed.
//!
//! A Markdown table ends at a blank line, a heading, a list, a code fence, a
//! rule or another quote level. A line without `|` inside it is a row of one
//! cell, as GFM has it; since that is often prose, only a cell that is
//! nothing but a name (with a title) counts there.
//!
//! The cell behind a label is a name cell too, in the rows of forms
//! (`| 성명 | 홍길동 |`, `<th>성명</th><td>홍길동</td>`, `<dt>` and `<dd>`):
//! each pair of a row is read ([`Line::Form`]). A row is a header or a row of
//! a form, not both:
//!
//! * A Markdown row that a delimiter row follows is a header, unless a clear
//!   name ([`crate::names::is_person`]) stands behind the label and none below
//!   it (tables without a header are written with their first row in its
//!   place). The names of a row are held until that is known ([`FormRow`]).
//! * The first row of a table without a delimiter row, and an HTML row of
//!   `<td>` cells in the place of the header, may be headers: there only a
//!   clear name is read.
//! * In a table with name columns, the columns go first: a label inside a name
//!   column says nothing about the next cell.
//!
//! Consecutive lines with as many comma- or tab-separated fields (quoted as
//! RFC 4180 has it, but not across lines) as the line of short labels in
//! front of them are a table too ([`Delimited`]). Lines of prose hold commas
//! as well, so a Korean name stands alone in its field, a line with another
//! number of fields ends the table, and a line gives its names when it ends.
//!
//! [`Tables`] reads text in order and keeps its state between pieces, so a
//! streamed table is followed after its header has been released; a cell
//! of a name column is held until it ends ([`Tables::open_cell`]). A cell
//! still open at the end of the text read is judged as it stands. Nothing
//! else is held: not a tag being read, since a name can only follow its `>`.
//!
//! Bounds: the work is linear in the text. A Korean name is read in a line of
//! at most [`MAX_CELL`] chars (a list of names in any line that is read), a
//! Latin name has at most [`MAX_LATIN`], and
//! [`MAX_COLS`] columns are tracked. A cell is held for at most
//! [`MAX_CELL_SOURCE`] chars of the text: a Markdown cell of more than
//! [`MAX_SOURCE`] is not read, and a cell that shows more than [`MAX_SHOWN`]
//! chars is not read. An HTML cell that goes on past [`MAX_CELL_SOURCE`] is
//! judged on what it showed up to there and not looked at again; one that has
//! shown nothing yet is read on, and held from there. A tag longer than
//! [`MAX_TAG_BODY`] is text from there on. A line of delimited text is held
//! from its first name on, at most [`MAX_LINE`] chars; a longer one ends the
//! table.

use std::ops::Range;

use crate::names::{Column, Line};
use crate::pii::Cand;

/// Longest line of a cell (chars) read for one Korean name.
pub(crate) const MAX_CELL: usize = 32;
/// Longest Latin full name (chars).
pub(crate) const MAX_LATIN: usize = 64;
/// Most chars a cell shows before it is given up.
const MAX_SHOWN: usize = 128;
/// Longest source of a Markdown cell (chars), markup included.
const MAX_SOURCE: usize = 512;
/// Longest source of an HTML cell (chars) behind its opening tag, markup
/// included: the most the table reader holds back of a stream.
const MAX_CELL_SOURCE: usize = 2048;
/// Longest tag (chars behind its name): attributes as pasted documents
/// write them.
const MAX_TAG_BODY: usize = 1024;
/// The tags read outside a cell. Inside a cell every tag is markup.
const TABLE_TAGS: &[&str] = &[
    "dl", "/dl", "dt", "/dt", "dd", "/dd", "table", "/table", "thead", "/thead", "tbody", "/tbody",
    "tfoot", "/tfoot", "tr", "/tr", "td", "/td", "th", "/th",
];
/// Longest line of delimited text (chars), the most held back for it, and
/// longest header line.
const MAX_LINE: usize = 1024;
const MAX_HEADER_LINE: usize = 256;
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
    /// Stream offset right after the tag that opened the cell (HTML); `None`
    /// while that tag is being read.
    opened: Option<usize>,
    /// Longer than [`MAX_SHOWN`].
    spoiled: bool,
    /// Chars of source read behind the opening tag (HTML).
    source: usize,
    /// Judged because it went on too long: nothing more is added.
    done: bool,
}

impl Cell {
    fn push(&mut self, c: char, src: usize) {
        // leading blanks and runs of blanks count once
        if self.spoiled
            || self.done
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
        if !self.spoiled && !self.done && !self.text.is_empty() && !self.text.ends_with('\n') {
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

    /// Starts with a clear name ([`crate::names::is_person`]).
    fn is_person(&self) -> bool {
        !self.spoiled && !self.done && crate::names::is_person(&self.text)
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

    /// `-`, `*`, `+`, `1.` or `1)`.
    fn is_list_marker(&self) -> bool {
        let t = self.raw.trim();
        let number = t.strip_suffix(['.', ')']).unwrap_or_default();
        ["-", "*", "+"].contains(&t)
            || (1..=9).contains(&number.len()) && number.bytes().all(|b| b.is_ascii_digit())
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

/// The names of a cell read as `column`, at their stream offsets.
fn cell_names(cell: &Cell, column: Column, kind: Line) -> Vec<Cand> {
    let mut names = Vec::new();
    if column == Column::Other || cell.spoiled || cell.done {
        return names;
    }
    let mut next = 0;
    for line in cell.text.split('\n') {
        let from = next;
        next += line.len() + 1;
        for mut c in crate::names::names_in(line, column, kind) {
            if let Some(start) = cell.source(from + c.start, from + c.end) {
                c.end = start + (c.end - c.start);
                c.start = start;
                names.push(c);
            }
        }
    }
    names
}

/// Appends names at stream offsets to `out`, with the caller's offsets.
/// `reach`: set for names that the text behind them may still undo.
fn report(names: Vec<Cand>, reach: Option<usize>, origin: Origin, out: &mut Vec<Cand>) {
    for mut c in names {
        let Some(start) = origin.local(c.start) else {
            continue;
        };
        c.end = start + (c.end - c.start);
        c.start = start;
        c.reach = reach.unwrap_or(c.end);
        out.push(c);
    }
}

/// How a cell is read: its column (or the label in front of it), as what, and
/// whether only a clear name counts ([`crate::names::is_person`]) because
/// the cell may also be a label of a header row.
#[derive(Debug, Clone, Copy, Default)]
struct Reading {
    column: Column,
    kind: Line,
    clear: bool,
}

impl Reading {
    fn names(self, cell: &Cell) -> Vec<Cand> {
        if self.column == Column::Other || self.clear && !cell.is_person() {
            return Vec::new();
        }
        cell_names(cell, self.column, self.kind)
    }
}

/// Names behind labels in a Markdown row that is a header if a delimiter row
/// follows.
#[derive(Debug, Clone)]
struct FormRow {
    /// At stream offsets.
    names: Vec<Cand>,
    /// Stream offset of the first cell with a name, and the chars read since.
    start: usize,
    read: usize,
    /// Place and column of the first label in front of a clear name.
    label: Option<(usize, Column)>,
    stage: Stage,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    /// The row itself is being read.
    Row,
    /// The line behind it: a delimiter row?
    Next,
    /// The first row behind the delimiter row. Tables without a header are
    /// written with their first row in its place (`성명 | 홍길동`); it is the
    /// header if a name stands below the label.
    Below,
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
    /// Only a list marker stood in front of its first `|`.
    marker: bool,
}

/// A header line of delimited text.
#[derive(Debug, Clone)]
struct FieldHeader {
    separator: char,
    columns: Vec<Column>,
    /// A line with as many fields followed.
    confirmed: bool,
}

/// The field of `line` at byte `at`, without its quotes (RFC 4180), and where
/// the next one starts.
fn field(line: &str, at: usize, separator: char) -> (Range<usize>, Option<usize>) {
    let rest = &line[at..];
    let behind = |from: usize| line[from..].find(separator).map(|i| from + i);
    let blanks = rest.len() - rest.trim_start_matches(' ').len();
    if !rest[blanks..].starts_with('"') {
        let end = behind(at);
        return (at..end.unwrap_or(line.len()), end.map(|e| e + 1));
    }
    let open = at + blanks + 1;
    let mut close = open;
    while let Some(i) = line[close..].find('"') {
        close += i;
        if line[close + 1..].starts_with('"') {
            // `""` is a quote inside the field
            close += 2;
        } else {
            return (open..close, behind(close + 1).map(|e| e + 1));
        }
    }
    // the quotes are still open
    (open..line.len(), None)
}

/// The fields of a line, one more than `most` at most.
fn fields(line: &str, separator: char, most: usize) -> Vec<Range<usize>> {
    let mut out = Vec::new();
    let mut next = Some(0);
    while let Some(at) = next.filter(|_| out.len() <= most) {
        let (range, n) = field(line, at, separator);
        out.push(range);
        next = n;
    }
    out
}

/// Delimited text: lines of as many fields as the line of labels that heads
/// them.
#[derive(Debug, Clone, Default)]
struct Delimited {
    /// The line being read, its length in chars and its stream offset.
    line: String,
    chars: usize,
    start: usize,
    /// Longer than [`MAX_LINE`] (a header: [`MAX_HEADER_LINE`]): not read.
    long: bool,
    header: Option<FieldHeader>,
}

impl Delimited {
    fn feed(&mut self, text: &str, origin: Origin, out: &mut Option<&mut Vec<Cand>>) {
        let mut at = 0;
        while let Some(i) = text[at..].find('\n') {
            self.push(&text[at..at + i]);
            self.end_line(origin, out);
            at += i + 1;
            self.start = origin.stream + at;
        }
        self.push(&text[at..]);
        // the text may end here
        if let Some(out) = out {
            self.judge(Some(origin.base + text.len()), origin, out);
        }
    }

    fn push(&mut self, text: &str) {
        if self.long {
            return;
        }
        let most = if self.header.is_some() {
            MAX_LINE
        } else {
            MAX_HEADER_LINE
        };
        self.chars += text.chars().count();
        if self.chars > most {
            self.long = true;
            self.line.clear();
        } else {
            self.line.push_str(text);
        }
    }

    fn end_line(&mut self, origin: Origin, out: &mut Option<&mut Vec<Cand>>) {
        let data = self
            .row()
            .is_some_and(|(h, row)| row.len() == h.columns.len());
        if data {
            if let Some(out) = out.as_deref_mut() {
                self.judge(None, origin, out);
            }
            if let Some(h) = &mut self.header {
                h.confirmed = true;
            }
        } else {
            self.header = (!self.long && self.chars <= MAX_HEADER_LINE)
                .then(|| header_line(&self.line))
                .flatten();
        }
        self.line.clear();
        self.chars = 0;
        self.long = false;
    }

    /// The header and the fields of the line being read, if it can be data.
    fn row(&self) -> Option<(&FieldHeader, Vec<Range<usize>>)> {
        let h = self.header.as_ref()?;
        if self.long || self.line.trim().is_empty() {
            return None;
        }
        let row = fields(&self.line, h.separator, h.columns.len());
        (row.len() <= h.columns.len()).then_some((h, row))
    }

    /// The names of the line. `reach`: set for a line that is still open; the
    /// last line of a text that breaks off may lack fields.
    fn judge(&self, reach: Option<usize>, origin: Origin, out: &mut Vec<Cand>) {
        let Some((h, row)) = self.row() else {
            return;
        };
        if row.len() < h.columns.len() && !h.confirmed {
            return;
        }
        for (range, &column) in row.into_iter().zip(&h.columns) {
            for mut c in field_names(&self.line[range.clone()], column) {
                let Some(start) = origin.local(self.start + range.start + c.start) else {
                    continue;
                };
                c.end = start + (c.end - c.start);
                c.start = start;
                c.reach = reach.unwrap_or(c.end);
                out.push(c);
            }
        }
    }

    /// Stream offset of the first field of the open line that is a name or
    /// may become one: whether it is one shows when the line ends.
    fn open(&self) -> Option<usize> {
        let (h, row) = self.row()?;
        let last = row.len() - 1;
        row.into_iter()
            .zip(&h.columns)
            .enumerate()
            .filter(|(_, (_, &column))| column != Column::Other)
            .find(|(i, (range, &column))| {
                *i == last || !field_names(&self.line[range.clone()], column).is_empty()
            })
            .map(|(_, (range, _))| self.start + range.start)
    }
}

fn field_names(text: &str, column: Column) -> Vec<Cand> {
    if column == Column::Other || text.chars().count() > MAX_SHOWN {
        return Vec::new();
    }
    crate::names::names_in(text, column, Line::Field)
}

/// `line` as the header of delimited text: two or more short labels, one of
/// them a label of a column of names.
fn header_line(line: &str) -> Option<FieldHeader> {
    let separator = ['\t', ','].into_iter().find(|&c| line.contains(c))?;
    let mut columns = Vec::new();
    let mut cells = Vec::new();
    let mut next = Some(0);
    while let Some(at) = next {
        let (range, n) = field(line, at, separator);
        let text = &line[range];
        if !crate::names::is_label(text) || columns.len() == MAX_COLS {
            return None;
        }
        let column = crate::names::column_of(text);
        columns.push(column);
        // only the cell right of a label is asked
        let behind = cells
            .last()
            .is_some_and(|c: &(Column, bool)| c.0 != Column::Other);
        cells.push((column, behind && crate::names::is_value(text)));
        next = n;
    }
    (columns.len() > 1 && crate::names::heads(&cells)).then_some(FieldHeader {
        separator,
        columns,
        confirmed: false,
    })
}

/// A cell of an HTML row, as the header cell it may be.
#[derive(Debug, Clone, Copy)]
struct HeadCell {
    th: bool,
    column: Column,
    /// See [`crate::names::is_value`].
    value: bool,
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
    md_marker: bool,
    md_escape: bool,
    /// `>` in front of the current line, and of the table's lines.
    md_quote: u8,
    md_table_quote: u8,
    md_header: Option<Header>,
    /// Name columns of the current table.
    md_names: Option<Vec<Column>>,
    /// A line without `|` was read in the table: another may start here.
    md_prose: bool,
    /// The line before is a row: this one is not the first of a table.
    md_rows: bool,
    /// What the cell in front of the current one is a label of.
    md_label: Column,
    md_form: Option<FormRow>,
    // --- HTML
    /// Name of the tag being read; chars read behind it.
    tag: Option<String>,
    tag_body: usize,
    in_tag_body: bool,
    html_col: usize,
    html_cell: Option<(bool, Cell)>,
    html_row: Vec<HeadCell>,
    /// The row is a term of a definition list with what describes it.
    html_list: bool,
    /// No row of the table was read yet, but for a title; inside `<thead>`.
    html_first: bool,
    html_thead: bool,
    html_names: Option<Vec<Column>>,
    // --- comma- and tab-separated lines
    delimited: Delimited,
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
            || self.md_form.is_some()
            || self.tag.is_some()
            || self.html_cell.is_some()
            || self.html_names.is_some()
            // the line being read may still be a header
            || (self.md == Md::Line && self.md_pipes)
    }

    /// A row of the Markdown table being read may be a header.
    fn md_heads(&self) -> bool {
        self.md_names.is_none() || self.md_prose
    }

    /// How the open Markdown cell is read: as its column says, otherwise as
    /// the label in front of it says.
    fn md_reading(&self) -> Reading {
        if self.md != Md::Line {
            return Reading::default();
        }
        let column = column_at(&self.md_names, self.md_col);
        if column == Column::Other {
            return Reading {
                column: self.md_label,
                kind: Line::Form,
                clear: self.md_heads() && !self.md_rows,
            };
        }
        Reading {
            column,
            kind: if self.md_pipes { Line::Cell } else { Line::Row },
            clear: false,
        }
    }

    /// [`Tables::md_reading`] for the open HTML cell.
    fn html_reading(&self) -> Reading {
        let column = column_at(&self.html_names, self.html_col);
        if column != Column::Other {
            return Reading {
                column,
                kind: Line::Cell,
                clear: false,
            };
        }
        let label = self.html_row.last().filter(|_| {
            self.html_row.len() == self.html_col
                && column_at(&self.html_names, self.html_col - 1) == Column::Other
        });
        label.map_or(Reading::default(), |l| Reading {
            column: l.column,
            kind: Line::Form,
            clear: !l.th && (self.html_first || self.html_thead),
        })
    }

    /// Start of the first cell still open at the end of the text read (the
    /// text from there on decides it).
    pub(crate) fn open_cell(&self) -> Option<usize> {
        let md = (self.md_reading().column != Column::Other && !self.md_cell.spoiled)
            .then_some(self.md_cell.start);
        let form = self.md_form.as_ref().map(|f| f.start);
        let html = self
            .html_cell
            .as_ref()
            .filter(|(th, c)| {
                !th && !c.spoiled && !c.done && self.html_reading().column != Column::Other
            })
            .and_then(|(_, c)| c.opened);
        [md, form, html, self.delimited.open()]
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
        self.delimited.feed(text, self.origin, &mut out);
        let mut skip = 0;
        if !self.busy() && !text.contains(['|', '<']) {
            // only the last line matters: it may become a row
            if let Some(i) = text.rfind('\n') {
                skip = i + 1;
                self.md = Md::LineStart;
                self.md_quote = 0;
                self.md_rows = false;
            }
        }
        for (i, ch) in text[skip..].char_indices() {
            let at = stream + skip + i;
            let next = at + ch.len_utf8();
            self.html_char(ch, next, &mut out);
            self.md_char(ch, at, next, &mut out);
        }
        // a cell that is still open, judged as it stands: the text may end
        // here (in a stream it is held and judged again)
        if let Some(out) = out {
            let end = Some(base + text.len());
            let reading = self.md_reading();
            let mut cell = None;
            if reading.column != Column::Other && (self.md_pipes || !self.md_cell.starts_block()) {
                cell = Some(self.md_cell.visible());
            }
            if let Some(f) = &self.md_form {
                match &cell {
                    Some(c) if self.md_below_label() => {
                        if !c.is_person() {
                            report(f.names.clone(), end, self.origin, out);
                            cell = None;
                        }
                    }
                    _ => report(f.names.clone(), end, self.origin, out),
                }
            }
            if let Some(c) = &cell {
                report(reading.names(c), end, self.origin, out);
            }
            if let Some((false, c)) = &self.html_cell {
                report(self.html_reading().names(c), end, self.origin, out);
            }
        }
    }

    /// The open cell stands below the label of a [`FormRow`] and decides
    /// whether that is a header.
    fn md_below_label(&self) -> bool {
        self.md == Md::Line
            && self.md_form.as_ref().is_some_and(|f| {
                f.stage == Stage::Below && f.label.is_some_and(|(col, _)| col == self.md_col)
            })
    }

    /// Ends the open [`FormRow`]: `form` says it is one and no header.
    fn md_settle(&mut self, form: bool, out: &mut Option<&mut Vec<Cand>>) {
        let Some(f) = self.md_form.take() else {
            return;
        };
        if form {
            if f.stage == Stage::Below {
                self.md_names = None;
            }
            if let Some(out) = out.as_deref_mut() {
                report(f.names, None, self.origin, out);
            }
        }
    }

    fn md_char(&mut self, ch: char, at: usize, next: usize, out: &mut Option<&mut Vec<Cand>>) {
        if let Some(f) = &mut self.md_form {
            f.read += 1;
            if f.read > MAX_CELL_SOURCE {
                // too long to wait for what follows
                self.md_settle(true, out);
            }
        }
        if self.md == Md::LineStart {
            match ch {
                ' ' | '\t' | '\r' => return,
                '>' => {
                    self.md_quote = self.md_quote.saturating_add(1);
                    return;
                }
                '\n' => {
                    self.md_end_table(out);
                    self.md_quote = 0;
                    return;
                }
                _ => {}
            }
            if self.md_quote != self.md_table_quote {
                self.md_end_table(out);
            }
            self.md = Md::Line;
            self.md_col = 0;
            self.md_columns.clear();
            self.md_delimiters = true;
            self.md_pipes = false;
            self.md_leading = ch == '|';
            self.md_marker = false;
            self.md_label = Column::Other;
            self.md_escape = false;
            self.md_cell = Source::at(at);
        }
        // no delimiter row holds another char
        if !matches!(ch, '|' | '-' | ':' | ' ' | '\t' | '\r' | '\n')
            && self
                .md_form
                .as_ref()
                .is_some_and(|f| f.stage == Stage::Next)
        {
            self.md_settle(true, out);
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
            self.md_end_table(out);
        }
        if self.md_col == 0 && !self.md_leading {
            self.md_marker = cell.is_list_marker();
        }
        let visible = cell.visible();
        if self.md_below_label() {
            self.md_settle(!visible.is_person(), out);
        }
        let heads = self.md_heads();
        let mut reading = self.md_reading();
        if reading.kind == Line::Row {
            // a `|` stands behind it
            reading.kind = Line::Cell;
        }
        let column = visible.column();
        let pending = heads && reading.kind == Line::Form;
        // (`out` is `None` for text that was judged before)
        let names = if pending || out.is_some() {
            reading.names(&visible)
        } else {
            Vec::new()
        };
        if !pending {
            if let Some(out) = out.as_deref_mut() {
                report(names, None, self.origin, out);
            }
        } else if !names.is_empty() {
            // a header, if a delimiter row follows
            let label = visible
                .is_person()
                .then(|| (self.md_col - 1, reading.column));
            let f = self.md_form.get_or_insert_with(|| FormRow {
                names: Vec::new(),
                start: cell.start,
                read: cell.chars,
                label: None,
                stage: Stage::Row,
            });
            f.names.extend(names);
            f.label = f.label.or(label);
        }
        if self.md_columns.len() < MAX_COLS {
            self.md_columns
                .push(if heads { column } else { Column::Other });
        }
        self.md_delimiters &= cell.is_delimiter();
        // in a column of names a label is no label of the next cell
        let free = column_at(&self.md_names, self.md_col) == Column::Other;
        self.md_label = if free { column } else { Column::Other };
        self.md_col += 1;
    }

    fn md_end_row(&mut self, out: &mut Option<&mut Vec<Cand>>) {
        if !self.md_pipes {
            self.md_settle(true, out);
            // GFM: such a line is a one-cell row of the table it follows
            if self.md_names.is_none() || self.md_cell.starts_block() {
                self.md_end_table(out);
                return;
            }
            if let Some(out) = out.as_deref_mut() {
                let names = self.md_reading().names(&self.md_cell.visible());
                report(names, None, self.origin, out);
            }
            self.md_header = None;
            self.md_prose = true;
            self.md_rows = false;
            return;
        }
        // the blank behind a trailing pipe is no cell
        if !self.md_cell.raw.trim().is_empty() {
            self.md_close_cell(out);
        }
        let delimiters = self.md_delimiters && !self.md_columns.is_empty();
        match self.md_form.as_ref().map(|f| f.stage) {
            Some(Stage::Next) if !delimiters => self.md_settle(true, out),
            // no cell stands below the label
            Some(Stage::Below) => self.md_settle(true, out),
            _ => {}
        }
        self.md_rows = true;
        if self.md_columns.is_empty() {
            return;
        }
        if self.md_delimiters {
            let mut head = false;
            // the row before it is the header, if the cell counts agree (a
            // table written with leading pipes is read even if they do not)
            if let Some(mut h) = self.md_header.take() {
                if h.marker && self.md_leading {
                    // `- | a | b |`: the table starts behind the marker
                    h.columns.remove(0);
                    h.leading = true;
                }
                if (h.leading && self.md_leading) || h.columns.len() == self.md_columns.len() {
                    self.md_names = any_named(&h.columns).then_some(h.columns);
                    self.md_prose = false;
                    head = true;
                }
                let behind = usize::from(h.marker && self.md_leading);
                match &mut self.md_form {
                    Some(FormRow {
                        label: Some((col, _)),
                        stage,
                        ..
                    }) if head => {
                        *col -= behind;
                        *stage = Stage::Below;
                    }
                    _ => self.md_settle(!head, out),
                }
            }
        } else if self.md_names.is_none() || self.md_prose {
            self.md_header = Some(Header {
                columns: std::mem::take(&mut self.md_columns),
                leading: self.md_leading,
                marker: self.md_marker,
            });
            self.md_table_quote = self.md_quote;
            if let Some(f) = &mut self.md_form {
                f.stage = Stage::Next;
            }
        } else {
            self.md_header = None;
        }
    }

    fn md_end_table(&mut self, out: &mut Option<&mut Vec<Cand>>) {
        self.md_settle(true, out);
        self.md_header = None;
        self.md_names = None;
        self.md_prose = false;
        self.md_rows = false;
    }

    fn html_char(&mut self, ch: char, next: usize, out: &mut Option<&mut Vec<Cand>>) {
        if let Some((false, c)) = &mut self.html_cell {
            if c.opened.is_some() && !c.done {
                c.source += 1;
                if c.source > MAX_CELL_SOURCE {
                    if c.text.is_empty() {
                        // nothing shown yet: a name can only start from here
                        c.opened = Some(next - ch.len_utf8());
                        c.source = 0;
                    } else {
                        self.html_give_up(out);
                    }
                }
            }
        }
        if self.in_tag_body {
            if ch == '>' {
                self.html_tag_end(next);
            } else {
                self.tag_body += 1;
                if self.tag_body > MAX_TAG_BODY {
                    // no tag after all: text from here on
                    self.tag = None;
                    self.in_tag_body = false;
                    self.html_give_up(out);
                }
            }
            return;
        }
        if let Some(tag) = &mut self.tag {
            if ch == '>' || ch.is_whitespace() {
                let name = std::mem::take(tag);
                if name.is_empty() && ch != '>' {
                    // `a < b`
                    self.tag = None;
                } else if !self.reads_cell() && !TABLE_TAGS.contains(&name.as_str()) {
                    self.tag = None;
                    return;
                } else {
                    self.in_tag_body = true;
                    self.tag_body = 0;
                    self.html_tag(&name, out);
                    if ch == '>' {
                        self.html_tag_end(next);
                    }
                    return;
                }
            } else {
                if tag.chars().count() >= MAX_TAG || !(ch.is_ascii_alphanumeric() || ch == '/') {
                    // not a tag name: the `<` was text
                    self.tag = None;
                } else {
                    tag.push(ch.to_ascii_lowercase());
                }
                return;
            }
        }
        if ch == '<' {
            self.tag = Some(String::new());
            return;
        }
        if let Some((_, c)) = &mut self.html_cell {
            c.push(ch, next - ch.len_utf8());
        }
    }

    /// Whether an HTML cell is open whose text is still taken.
    fn reads_cell(&self) -> bool {
        self.html_cell
            .as_ref()
            .is_some_and(|(_, c)| !c.done && !c.spoiled)
    }

    fn html_tag_end(&mut self, next: usize) {
        self.tag = None;
        self.in_tag_body = false;
        if let Some((_, c)) = &mut self.html_cell {
            if c.text.is_empty() {
                c.opened = Some(next);
            }
        }
    }

    /// Judges the open cell on what it has shown, and leaves it at that.
    fn html_give_up(&mut self, out: &mut Option<&mut Vec<Cand>>) {
        let reading = self.html_reading();
        let Some((th, cell)) = &mut self.html_cell else {
            return;
        };
        if let (false, Some(out)) = (*th, out.as_deref_mut()) {
            report(reading.names(cell), None, self.origin, out);
        }
        cell.done = true;
    }

    fn html_close_cell(&mut self, out: &mut Option<&mut Vec<Cand>>) {
        let Some((th, cell)) = self.html_cell.take() else {
            return;
        };
        if let (false, Some(out)) = (th, out.as_deref_mut()) {
            report(self.html_reading().names(&cell), None, self.origin, out);
        }
        if self.html_row.len() < MAX_COLS {
            let may_head = self.html_first || self.html_thead;
            // only the cell right of a label is asked
            let value = self.html_row.last().is_some_and(|l| {
                l.column != Column::Other
                    && (may_head || l.th && !th)
                    && (cell.spoiled || crate::names::is_value(&cell.text))
            });
            self.html_row.push(HeadCell {
                th,
                column: cell.column(),
                value,
            });
        }
        self.html_col += 1;
    }

    /// A row of `<th>` cells is a header, and one of `<td>` cells where the
    /// header stands: the first of a table or inside `<thead>`.
    fn html_end_row(&mut self, out: &mut Option<&mut Vec<Cand>>) {
        self.html_close_cell(out);
        self.html_col = 0;
        let row = std::mem::take(&mut self.html_row);
        if std::mem::take(&mut self.html_list) || row.is_empty() {
            return;
        }
        let cells: Vec<(Column, bool)> = row.iter().map(|c| (c.column, c.value)).collect();
        let placed = (self.html_first || self.html_thead) && crate::names::heads(&cells);
        // `<th>성명</th><td>홍길동</td>` is a row of a form
        let form = row
            .windows(2)
            .any(|w| w[0].th && w[0].column != Column::Other && !w[1].th && w[1].value);
        let columns: Vec<Column> = row
            .iter()
            .map(|c| {
                if c.th && !form || placed {
                    c.column
                } else {
                    Column::Other
                }
            })
            .collect();
        // a title over the whole table is no header
        self.html_first &= row.len() == 1 && !any_named(&columns);
        if any_named(&columns) {
            self.html_names = Some(columns);
        }
    }

    fn html_tag(&mut self, name: &str, out: &mut Option<&mut Vec<Cand>>) {
        match name {
            "tr" | "/tr" | "/table" | "table" => {
                self.html_end_row(out);
                if name.ends_with("table") {
                    self.html_names = None;
                    self.html_first = name == "table";
                    self.html_thead = false;
                }
            }
            "thead" | "/thead" | "tbody" | "/tbody" | "tfoot" | "/tfoot" => {
                self.html_end_row(out);
                self.html_thead = name == "thead";
            }
            // a list inside a cell of a table is text of the cell
            "dl" | "/dl" | "dt" | "/dt" | "dd" | "/dd"
                if self.html_cell.is_some() && !self.html_list => {}
            "dl" | "/dl" => self.html_end_row(out),
            "dt" | "dd" => {
                // `<dt>성명</dt><dd>홍길동</dd>` reads like a row of a form
                if name == "dt" {
                    self.html_end_row(out);
                } else {
                    self.html_close_cell(out);
                }
                self.html_list = true;
                self.html_cell = Some((name == "dt", Cell::default()));
            }
            "/dt" | "/dd" => self.html_close_cell(out),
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
    fn the_reader_holds_at_most_its_longest_cell() {
        let prose = "그리고 설명이 이어집니다. ".repeat(400);
        let head = "<table><tr><th>성명</th></tr><tr><td>";
        for text in [
            format!("a<b {prose}"),
            format!("<td title=\"{prose}"),
            format!("{head}<span {prose}"),
            format!("{head}홍길동{}", "<b></b>".repeat(1000)),
            format!("{head}{}", " ".repeat(8000)),
            format!("{head}{}홍길동", "<b></b>".repeat(1000)),
            format!("{head}{}", "<".repeat(8000)),
            format!("| 성명 |\n|---|\n| {}", " ".repeat(8000)),
        ] {
            let mut t = Tables::default();
            let (mut read, mut worst) = (0, 0);
            for c in text.chars() {
                t.feed(c.encode_utf8(&mut [0; 4]), read, None);
                read += c.len_utf8();
                if let Some(open) = t.open_cell() {
                    worst = worst.max(text[open..read].chars().count());
                }
            }
            let start: String = text.chars().take(60).collect();
            assert!(worst <= MAX_CELL_SOURCE + 1, "{worst}: {start:?}");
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
