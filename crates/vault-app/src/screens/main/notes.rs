//! Notes fields in read mode (owner-approved 2026-10-31): the stored text rendered as GFM
//! Markdown with gpui-component's `TextView`. The editor keeps the raw text, and the
//! notes row's Copy button copies it unchanged.
//!
//! Safety rules (a note comes from the vault, which may come from anywhere):
//! - **Images never load.** Every image (`![alt](url)`, reference images) renders as its
//!   alt text, and the view's image resolver returns a source that never loads, so no
//!   `http(s)`, `file://` or relative path is ever fetched or read.
//! - **Raw HTML is never interpreted.** A block holding any raw HTML renders as its
//!   literal Markdown source. The renderer would otherwise turn `<b>x</b>` into bold
//!   before any plugin sees it, and parse block HTML.
//! - **Links** to `http`/`https` render as link-coloured text with the target in a
//!   tooltip; a click goes through `AppState::open_link`, the Website field's "Open in
//!   browser" path. Any other scheme (`javascript:`, `data:`, `file:`, relative) renders
//!   as plain text and does nothing.
//!
//! Single newlines inside paragraphs stay line breaks, as in GitHub comments
//! ([`hard_breaks`], rendering only).
//!
//! Reference links (`[text][ref]`, `[text][]`, `[text]` with a `[ref]: url` line) to
//! `http`/`https` are rewritten to inline links in the rendering copy
//! ([`resolve_references`]), since the renderer resolves references only while
//! painting, out of the plugin's reach. Other references stay plain text.
//!
//! Note text uses the theme foreground, not the muted colour of other field values: the
//! TextView's style has no colour override, and inheriting the row's colour is a switch
//! for every TextView in the app (owner accepted, 2026-10-31).
//!
//! Selection stays on with `SelectionFormat::Source`, so select-all copies the Markdown.
//! The view does not scroll on its own (the detail column scrolls) and inherits the
//! row's text style, so the app's text-size setting applies (`TextViewStyle` has no
//! font size of its own).

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};

use gpui::{
    AnyElement, App, Entity, InteractiveElement as _, IntoElement, ParentElement as _,
    SharedString, StatefulInteractiveElement as _, Styled as _, Window, div, px,
};
use gpui_component::ActiveTheme as _;
use gpui_component::text::{
    MarkdownNode, MarkdownParseContext, MarkdownPlugin, SelectionFormat, TextView, markdown_ast,
};
use vault_core::{ExposeSecret as _, Field, Uuid};

use crate::state::AppState;
use crate::ui;
use crate::ui::Clickable as _;

/// Name of the inline plugin's nodes (images as alt text, links).
const INLINE: &str = "vault-note-inline";
/// Name of blocks shown as their literal source (they hold raw HTML).
const LITERAL: &str = "vault-note-literal";

#[cfg(test)]
thread_local! {
    /// Parses [`layout_cost`] ran on this thread (tests: the pre-scan keeps hostile notes
    /// from the parser).
    pub static PARSES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Times the image resolver was asked for a source. It never should be: every image is
/// replaced by its alt text before rendering. Tests assert it stays 0.
pub static IMAGE_RESOLVES: AtomicUsize = AtomicUsize::new(0);

/// The limits of a formatted note (security scan 2026-12-05, finding 17, and its review),
/// defined together here: a note over the size cap or the layout-cost budget is plain text
/// ("too large to format", or cut past [`MAX_PLAIN_SHOWN`]). The toolkit lays the whole
/// formatted document out on every redraw (once a second while a code shows, on scroll and
/// hover); its cost grows with blocks and inline elements, faster than linearly, not with
/// bytes. See [`cost`] for the weights and the release measurements behind them.
pub const MAX_FORMATTED_NOTE: usize = 24 * 1024;

/// Layout-cost weights of a formatted note, in tenths of a "unit" (about 25 µs of layout
/// per redraw in a release build on the development Mac), and the budget. Every node the
/// renderer lays out as its own block or element is weighed; text runs inside a block
/// (emphasis, strong, inline code, line breaks) are not.
///
/// Release measurements (headless, 2026-12-06), each shape grown to the most that fits the
/// budget, the pre-scan and [`super::MAX_FORMATTED_NOTE`], ms per redraw: plain list 799
/// items 7.6, list nested to depth 32 1.5, quote at depth 32 0.7, table of 3 / 8 / 31
/// columns 3.6 / 5.4 / 6.4, 399 links in one 24 KiB paragraph 8.7, 125 code spans 4.7,
/// 1 000 short paragraphs 3.3. One paragraph of 32 KiB holding 300 links took 11.6 ms,
/// so the size cap stays at 24 KiB. The parse behind the weighing runs once per note
/// version (`prepare`, cached), never per frame, and only on a note the pre-scan passed.
pub mod cost {
    /// Most a formatted note may weigh ([`super::layout_cost`]).
    pub const BUDGET: u32 = 4_000;
    pub const PARAGRAPH: u32 = 4;
    pub const HEADING: u32 = 4;
    pub const LIST: u32 = 1;
    /// Its paragraph (4) comes on top: a plain list item weighs 5.
    pub const LIST_ITEM: u32 = 1;
    pub const TABLE: u32 = 2;
    pub const TABLE_ROW: u32 = 9;
    /// Each cell is its own element on top of its row (a 64-column table at the old
    /// weights laid out in 22.5 ms).
    pub const TABLE_CELL: u32 = 3;
    /// Added to every block node per level of quote or list nesting around it beyond
    /// the first.
    pub const NESTING: u32 = 1;
    pub const BLOCKQUOTE: u32 = 2;
    pub const CODE_BLOCK: u32 = 2;
    pub const MATH_BLOCK: u32 = 10;
    /// A raw HTML block: shown as one literal block (`LITERAL`).
    pub const HTML_BLOCK: u32 = 2;
    pub const RULE: u32 = 1;
    pub const FOOTNOTE_DEFINITION: u32 = 2;
    /// Each its own element: links (web or not, autolinks and bare URLs and e-mail
    /// addresses included), link and image references, images (drawn as alt text) by the
    /// inline plugin, inline math and footnote references by the toolkit.
    pub const INLINE_ELEMENT: u32 = 10;
    /// An inline code span: drawn as its own box (measured: far dearer than a link).
    pub const INLINE_CODE: u32 = 30;
    /// Emphasis, strong and strike-through spans.
    pub const SPAN: u32 = 1;
}

/// Limits of the pre-scan ([`prescan`]) that every formatted note passes before it is
/// parsed (review of finding 17's fix: the parser is quadratic in nesting depth, in the
/// emphasis delimiters and brackets of one paragraph and in the cells of one table row,
/// and it runs on the main thread). A note over any of them is plain text, never parsed.
/// Release measurements (2026-12-06, the view's parser and options), worst accepted
/// inputs at these limits and the cost budget: parse at most 5.0 ms (8 paragraphs of 499
/// nested brackets; a 31-column table at the budget 4.9 ms; 1 000 short paragraphs 3.1
/// ms; 16 paragraphs of 250 delimiters 3.2 ms; quote or list at depth 32 under 1 ms).
pub mod scan {
    /// Deepest block nesting: quote markers and list markers on a line, plus its
    /// indentation in columns (tab = up to 4) halved, so nesting by indentation alone
    /// counts. 24 KiB of lines at depth 32 parses in 4.9 ms (quotes) and 8.2 ms (lists).
    pub const MAX_DEPTH: usize = 32;
    /// Most emphasis, strike and code delimiter characters (`*`, `_`, `~`, backtick) in
    /// one paragraph (a run of non-blank lines): 1 000 alternating `*a` parse in 3.0 ms,
    /// 2 000 in 9.5 ms, 4 000 in 33 ms; nested `*_` 1 000 in 4.6 ms.
    pub const PARAGRAPH_DELIMITERS: usize = 250;
    /// Most of them in the whole note (each costs about 1 µs to parse).
    pub const NOTE_DELIMITERS: usize = 2_000;
    /// Most `[` in one paragraph: 1 000 unmatched 0.4 ms, 1 000 nested 0.7 ms, 4 000
    /// nested 7.9 ms.
    pub const PARAGRAPH_BRACKETS: usize = 1_000;
    /// Most `[` in the whole note.
    pub const NOTE_BRACKETS: usize = 4_000;
    /// Most `|` on one line (a table row's cells): 500 cells a row parse in 4.6 ms for
    /// three rows, 2 000 in 69 ms.
    pub const ROW_PIPES: usize = 32;
}

/// The cheap check every formatted note passes before the parse: one pass over the
/// lines, no allocation. `false` (plain text) when a [`scan`] limit is passed, or when the
/// note surely weighs more than the budget (each quote or list marker weighs at least
/// [`cost::RULE`]·3 in practice and each table line a row): conservative both ways, it may
/// send a harmless note to plain text, never a quadratic one to the parser.
pub fn prescan(markdown: &str) -> Option<Scan> {
    let mut scan_result = Scan::default();
    let (mut delimiters, mut brackets) = (0usize, 0usize);
    let (mut all_delimiters, mut all_brackets) = (0usize, 0usize);
    let (mut markers_total, mut table_lines) = (0usize, 0usize);
    // Fenced code is parsed linearly: its delimiters and brackets are text. (Indented
    // code is not skipped: an indented line can be a list item's paragraph.)
    let mut code = CodeState::new();
    for line in markdown.split('\n') {
        let was_fenced = code.fence.is_some();
        let in_fence = code.step(line) && (was_fenced || code.fence.is_some());
        let b = line.as_bytes();
        // Leading containers: indentation, `>` and list markers, in any mix.
        // `indent`: whitespace columns, the one separating a marker from what follows
        // excepted, so "> > >" is depth 3 and "    - x" (indentation alone) depth 3.
        let (mut i, mut column, mut indent, mut markers) = (0usize, 0usize, 0usize, 0usize);
        // List markers (not `>`): each item starts its own inline content.
        let mut items = 0usize;
        let mut after_marker = false;
        while i < b.len() {
            match b[i] {
                b' ' | b'\t' => {
                    let width = if b[i] == b' ' { 1 } else { 4 - column % 4 };
                    column += width;
                    indent += width - usize::from(after_marker);
                    after_marker = false;
                    i += 1;
                    continue;
                }
                b'>' => markers += 1,
                // A footnote definition (`[^label]:`) is a container to the parser.
                b'[' if b.get(i + 1) == Some(&b'^') => {
                    let close = b[i + 2..].iter().position(|c| *c == b']');
                    match close {
                        Some(c) if b.get(i + 2 + c + 1) == Some(&b':') => {
                            markers += 1;
                            column += c + 4;
                            after_marker = true;
                            i += c + 4;
                            continue;
                        }
                        _ => break,
                    }
                }
                b'-' | b'*' | b'+' if b.get(i + 1).is_none_or(|c| matches!(c, b' ' | b'\t')) => {
                    markers += 1;
                    items += 1;
                }
                b'0'..=b'9' => {
                    let digits = b[i..].iter().take_while(|c| c.is_ascii_digit()).count();
                    let after = i + digits;
                    if digits <= 9
                        && matches!(b.get(after), Some(b'.' | b')'))
                        && b.get(after + 1).is_none_or(|c| matches!(c, b' ' | b'\t'))
                    {
                        markers += 1;
                        items += 1;
                        column += digits + 1;
                        after_marker = true;
                        i = after + 1;
                        continue;
                    }
                    break;
                }
                _ => break,
            }
            column += 1;
            after_marker = true;
            i += 1;
        }
        let depth = markers + indent / 2;
        if depth > scan::MAX_DEPTH {
            return None;
        }
        scan_result.depth = scan_result.depth.max(depth);
        markers_total += markers;
        let rest = &b[i..];
        if rest.is_empty() {
            delimiters = 0;
            brackets = 0;
            continue;
        }
        if in_fence {
            continue;
        }
        // A list item, a heading and a table row each hold their own inline content, so
        // the per-paragraph counts start again there (the parser's quadratic cases are
        // within one inline run).
        if items > 0 || rest.first() == Some(&b'#') || rest.contains(&b'|') {
            delimiters = 0;
            brackets = 0;
        }
        let mut pipes = 0usize;
        for c in rest {
            match c {
                b'*' | b'_' | b'~' | b'`' => {
                    delimiters += 1;
                    all_delimiters += 1;
                }
                b'[' => {
                    brackets += 1;
                    all_brackets += 1;
                }
                b'|' => pipes += 1,
                _ => {}
            }
        }
        if pipes > scan::ROW_PIPES
            || delimiters > scan::PARAGRAPH_DELIMITERS
            || brackets > scan::PARAGRAPH_BRACKETS
            || all_delimiters > scan::NOTE_DELIMITERS
            || all_brackets > scan::NOTE_BRACKETS
        {
            return None;
        }
        scan_result.lines += 1;
        scan_result.delimiters = scan_result.delimiters.max(delimiters);
        scan_result.brackets = scan_result.brackets.max(brackets);
        scan_result.pipes = scan_result.pipes.max(pipes);
        table_lines += usize::from(pipes > 0);
    }
    // Lower bounds of the weight: a list item weighs `LIST_ITEM` and more, a table row
    // `TABLE_ROW`. Beyond the budget the parse is not needed.
    let floor =
        markers_total * cost::LIST_ITEM as usize / 2 + table_lines * cost::TABLE_ROW as usize;
    scan_result.all_delimiters = all_delimiters;
    scan_result.table_lines = table_lines;
    scan_result.all_brackets = all_brackets;
    (floor <= cost::BUDGET as usize).then_some(scan_result)
}

/// What [`prescan`] saw of a note that passed it: the deepest nesting, and the most
/// delimiters and brackets in one paragraph and pipes on one line.
#[derive(Debug, Default, Clone, Copy)]
pub struct Scan {
    /// Non-blank lines outside fenced code.
    pub lines: usize,
    pub depth: usize,
    pub delimiters: usize,
    pub brackets: usize,
    pub pipes: usize,
    /// Lines holding a `|` (table rows, at most).
    pub table_lines: usize,
    /// Delimiters and brackets in the whole note.
    pub all_delimiters: usize,
    pub all_brackets: usize,
}

impl Scan {
    /// Small and trivially safe: parsed and weighed on the main thread at once, so short
    /// notes never show as plain text first ([`fast`] limits, measured in release).
    fn fast(&self, len: usize) -> bool {
        len <= fast::MAX_BYTES
            && self.lines <= fast::MAX_LINES
            && self.depth <= fast::MAX_DEPTH
            && self.delimiters <= fast::MAX_DELIMITERS
            && self.brackets <= fast::MAX_BRACKETS
            && self.pipes <= fast::MAX_PIPES
            && self.table_lines <= fast::MAX_TABLE_LINES
            && self.all_delimiters <= fast::MAX_ALL_DELIMITERS
            && self.all_brackets <= fast::MAX_ALL_BRACKETS
    }
}

/// The synchronous fast path's limits (see [`Scan::fast`]).
///
/// Release measurements (2026-12-06), parse and weighing of the worst notes they accept
/// (about 1 ms at most): 128 list items in 3 KiB 0.5 to 0.7 ms, a list at depth 4 over 128
/// lines 0.4 to 0.8 ms, a 5-column table of 22 rows with 100 more lines 0.5 ms, 256
/// delimiters in 8 paragraphs 0.4 ms, 4 KiB of words or bare URLs 0.3 to 0.4 ms. Tables
/// are the dearest per line (7 columns by 62 rows took 1.1 ms), hence their own caps.
pub mod fast {
    pub const MAX_BYTES: usize = 4 * 1024;
    pub const MAX_LINES: usize = 128;
    pub const MAX_TABLE_LINES: usize = 24;
    pub const MAX_DEPTH: usize = 4;
    pub const MAX_DELIMITERS: usize = 32;
    pub const MAX_BRACKETS: usize = 32;
    pub const MAX_PIPES: usize = 6;
    pub const MAX_ALL_DELIMITERS: usize = 256;
    pub const MAX_ALL_BRACKETS: usize = 256;
}

/// gpui-base 0.8.1's `MAX_SYNC_FULL_REPLACE_BYTES` (private there, `text/state.rs`): the
/// view parses text of at most this many bytes on the main thread, longer text in the
/// background. `view_parse_threshold_is_gpui_base_0_8_1s` notices a gpui-base update.
pub const VIEW_SYNC_PARSE_MAX: usize = 4 * 1024;

/// The longest a note's parse may take on its worker before the note is plain text with
/// the notice, whatever its weight ([`parse_budget`]). A slow parse predicts a slow
/// re-parse by the view, which for text up to [`VIEW_SYNC_PARSE_MAX`] runs on the main
/// thread: there the budget is tight; above it the view parses in the background and
/// the weight budget already guards the layout, so the budget only catches a runaway.
/// (Ordinary notes parse and weigh in 0.7 ms at 2 KiB, 1.4 ms at 4 KiB, 4.4 ms at 10 KiB,
/// 14.6 ms at 24 KiB, release.)
pub const SYNC_PARSE_BUDGET: std::time::Duration = std::time::Duration::from_millis(5);
pub const BACKGROUND_PARSE_BUDGET: std::time::Duration = std::time::Duration::from_millis(60);

/// The parse-time budget for rewritten text `len` bytes long.
pub fn parse_budget(len: usize) -> std::time::Duration {
    if len <= VIEW_SYNC_PARSE_MAX {
        SYNC_PARSE_BUDGET
    } else {
        BACKGROUND_PARSE_BUDGET
    }
}

/// The parse time [`weigh`] judges by: the clock's.
#[cfg(not(test))]
fn parse_time(measured: std::time::Duration) -> std::time::Duration {
    measured
}

/// Tests never read the clock here (a debug build parses far slower): the injected time,
/// zero unless a test sets one.
#[cfg(test)]
fn parse_time(_measured: std::time::Duration) -> std::time::Duration {
    FAKE_PARSE_TIME
        .with(std::cell::Cell::get)
        .unwrap_or_default()
}

#[cfg(test)]
thread_local! {
    /// Tests: the parse time the weighing reports instead of the clock's.
    pub static FAKE_PARSE_TIME: std::cell::Cell<Option<std::time::Duration>> =
        const { std::cell::Cell::new(None) };
}

/// Line endings as the parser reads them (`\r\n` and a lone `\r` are line breaks; no
/// other character is), normalised to `\n` once, before every pass: the pre-scan, the
/// rewrite, the parse and the view all see the same lines.
pub fn normalize_lines(source: &str) -> std::borrow::Cow<'_, str> {
    if source.contains('\r') {
        source.replace("\r\n", "\n").replace('\r', "\n").into()
    } else {
        source.into()
    }
}

/// The worker's half of [`prepare`]: parse and weigh `markdown`, timing the parse. Over
/// the weight budget or over [`parse_budget`]: the plain text (`text`, `cut`) with its
/// notice.
pub fn weigh(markdown: String, text: SharedString, cut: bool) -> Prepared {
    let started = std::time::Instant::now();
    let cost = layout_cost(&markdown);
    let took = parse_time(started.elapsed());
    if cost <= cost::BUDGET && took <= parse_budget(markdown.len()) {
        Prepared::Markdown(markdown.into())
    } else {
        Prepared::Plain { text, cut }
    }
}

/// The parse options of the toolkit's TextView (gpui-base 0.8.1 `MarkdownExtensions::
/// parse_options` with its defaults: GFM, inline and block math, no frontmatter, no MDX).
/// `parse_options_match_the_view` checks the constructs they recognise.
fn parse_options() -> markdown::ParseOptions {
    let mut options = markdown::ParseOptions::gfm();
    options.constructs.math_text = true;
    options.constructs.math_flow = true;
    options
}

/// The layout cost of a formatted note's Markdown ([`cost`]): one parse with the view's
/// options and one walk, stopping as soon as the budget is passed. Runs once per note
/// version (`prepare`, cached), on at most [`MAX_REWRITE_OUTPUT`] bytes.
pub fn layout_cost(markdown: &str) -> u32 {
    use markdown::mdast::Node;
    #[cfg(test)]
    PARSES.with(|n| n.set(n.get() + 1));
    let Ok(root) = markdown::to_mdast(markdown, &parse_options()) else {
        return u32::MAX;
    };
    let mut total = 0u32;
    // Each node with the quote and list levels around it.
    let mut stack: Vec<(&Node, u32)> = vec![(&root, 0)];
    while let Some((node, depth)) = stack.pop() {
        let block = matches!(
            node,
            Node::Paragraph(_)
                | Node::Heading(_)
                | Node::List(_)
                | Node::ListItem(_)
                | Node::Table(_)
                | Node::Blockquote(_)
                | Node::Code(_)
                | Node::Math(_)
                | Node::Html(_)
                | Node::ThematicBreak(_)
                | Node::FootnoteDefinition(_)
        );
        // The first level (a plain list or quote) is in the base weights.
        if block && depth > 1 {
            total = total.saturating_add((depth - 1).saturating_mul(cost::NESTING));
        }
        total += match node {
            Node::Paragraph(_) => cost::PARAGRAPH,
            Node::Heading(_) => cost::HEADING,
            Node::List(_) => cost::LIST,
            Node::ListItem(_) => cost::LIST_ITEM,
            Node::Table(_) => cost::TABLE,
            Node::TableRow(_) => cost::TABLE_ROW,
            Node::TableCell(_) => cost::TABLE_CELL,
            Node::Blockquote(_) => cost::BLOCKQUOTE,
            Node::Code(_) => cost::CODE_BLOCK,
            Node::Math(_) => cost::MATH_BLOCK,
            Node::Html(_) => cost::HTML_BLOCK,
            Node::ThematicBreak(_) => cost::RULE,
            Node::FootnoteDefinition(_) => cost::FOOTNOTE_DEFINITION,
            Node::Link(_)
            | Node::LinkReference(_)
            | Node::Image(_)
            | Node::ImageReference(_)
            | Node::InlineMath(_)
            | Node::FootnoteReference(_) => cost::INLINE_ELEMENT,
            Node::InlineCode(_) => cost::INLINE_CODE,
            Node::Emphasis(_) | Node::Strong(_) | Node::Delete(_) => cost::SPAN,
            _ => 0,
        };
        if total > cost::BUDGET {
            return total;
        }
        if let Some(children) = node.children() {
            let inner = depth + u32::from(matches!(node, Node::Blockquote(_) | Node::List(_)));
            stack.extend(children.iter().map(|c| (c, inner)));
        }
    }
    total
}

/// Most the reference rewrite may produce, in bytes: a crafted note with one long web
/// URL and many references to it would otherwise expand to gigabytes. Twice the largest
/// formatted note, room for every real use of references.
pub const MAX_REWRITE_OUTPUT: usize = 2 * MAX_FORMATTED_NOTE;
/// The rewrite's output is also kept within this multiple of its input (plus a small
/// floor for short notes): an ordinary note grows by a few short URLs at most.
const REWRITE_MULTIPLE: usize = 8;
const REWRITE_FLOOR: usize = 4 * 1024;

/// The line shown above a note that is too large to format, shown whole.
pub const TOO_LARGE_TO_FORMAT: &str = "This note is too large to format. Shown as plain text.";
/// The line shown above a note cut to [`MAX_PLAIN_SHOWN`].
pub const TOO_LARGE_TO_SHOW: &str = "This note is too large to show in full. The beginning is \
     shown as plain text; Copy copies all of it.";

/// Most of a plain-text note shown, in bytes (orchestrator decision 2026-12-06): laying
/// out plain text costs about 12 ms per MiB on every redraw, so a longer note shows its
/// beginning. Copy copies the whole note; storage is untouched.
pub const MAX_PLAIN_SHOWN: usize = 256 * 1024;
/// The cut prefers the last line break within this many bytes before the limit.
const LINE_BREAK_SEARCH: usize = 4 * 1024;

/// The part of `source` the plain-text view shows, and whether it was cut: at most
/// [`MAX_PLAIN_SHOWN`] bytes, ending on a character boundary, at the last line break in
/// the window's final [`LINE_BREAK_SEARCH`] bytes when there is one. Reads only that
/// window of `source`.
pub fn plain_window(source: &str) -> (&str, bool) {
    if source.len() <= MAX_PLAIN_SHOWN {
        return (source, false);
    }
    let mut end = MAX_PLAIN_SHOWN;
    while !source.is_char_boundary(end) {
        end -= 1;
    }
    let from = end.saturating_sub(LINE_BREAK_SEARCH);
    // `\n` is one byte that never occurs inside a multi-byte character.
    if let Some(at) = source.as_bytes()[from..end]
        .iter()
        .rposition(|b| *b == b'\n')
    {
        end = from + at;
    }
    let shown = &source[..end];
    (shown.strip_suffix('\r').unwrap_or(shown), true)
}

/// The plain-text form of `source`: its bounded window, copied once.
fn plain(source: &str) -> Prepared {
    let (shown, cut) = plain_window(source);
    Prepared::Plain {
        text: shown.to_owned().into(),
        cut,
    }
}

/// The rewrite's output budget for an input `len` bytes long.
fn rewrite_budget(len: usize) -> usize {
    len.saturating_mul(REWRITE_MULTIPLE)
        .clamp(REWRITE_FLOOR, MAX_REWRITE_OUTPUT)
}

pub use crate::state::NotePrep;
/// What a note renders as, decided once per note version ([`field_notes`]):
/// `Markdown` holds the rewritten source ([`hard_breaks`], then
/// [`resolve_references`]); `Plain` the beginning of the stored text ([`plain_window`]),
/// when the note is over [`MAX_FORMATTED_NOTE`] or its rewrite would pass its budget.
pub use crate::state::PreparedNote as Prepared;

/// Decides how `source` renders, on the main thread with linear work only: the size
/// check, line-ending normalisation, the rewrite and the pre-scan. A note that fails them
/// is plain text with the notice; a small, trivially safe one is weighed at once; any other
/// is pending: shown as plain text without a notice while [`weigh`] parses it on the
/// session's background note parser (`state::session`).
pub fn prepare(source: &str) -> NotePrep {
    if source.len() > MAX_FORMATTED_NOTE {
        return NotePrep::Ready(plain(source));
    }
    let text = normalize_lines(source);
    let Some(markdown) = resolve_references(&hard_breaks(&text)) else {
        return NotePrep::Ready(plain(&text));
    };
    let Some(scan) = prescan(&markdown) else {
        return NotePrep::Ready(plain(&text));
    };
    let (window, cut) = plain_window(&text);
    let window: SharedString = window.to_owned().into();
    if scan.fast(markdown.len()) {
        return NotePrep::Ready(weigh(markdown, window, cut));
    }
    NotePrep::Parse {
        pending: Prepared::Pending {
            text: window.clone(),
        },
        job: Box::new(move || weigh(markdown, window, cut)),
    }
}

/// [`prepare`] carried out at once, the parse included: the final form (tests).
#[cfg(test)]
pub fn prepare_now(source: &str) -> Prepared {
    match prepare(source) {
        NotePrep::Ready(note) => note,
        NotePrep::Parse { job, .. } => job(),
    }
}

/// A notes field in read mode, shared by the detail column, item windows and the backup
/// viewer: the formatted note, or (too large to format) the muted notice line above the
/// note as selectable plain text, at most [`MAX_PLAIN_SHOWN`] of it. The decision and
/// the text shown are cached per field version, so a redraw (every second while a code
/// shows) works on at most that window, whatever the note's size.
/// `cache` is false while the session is locked (nothing may outlive it).
pub fn field_notes(
    ix: usize,
    item: Uuid,
    field: &Field,
    state: &Entity<AppState>,
    cache: bool,
    cx: &App,
) -> AnyElement {
    let prepared = if cache {
        crate::state::cached_note(item, field, prepare, cx)
    } else {
        // Locked (no note is drawn then): plain until the session is open again.
        match prepare(field.value.expose_secret()) {
            NotePrep::Ready(note) => note,
            NotePrep::Parse { pending, .. } => pending,
        }
    };
    match prepared {
        Prepared::Markdown(markdown) => {
            markdown_view(("notes", ix), markdown, state).into_any_element()
        }
        Prepared::Plain { text, cut } => {
            let (notice, form) = if cut {
                (TOO_LARGE_TO_SHOW, "cut")
            } else {
                (TOO_LARGE_TO_FORMAT, "whole")
            };
            let selector = format!("note-plain {ix} {}", text.len());
            ui::v_flex()
                .w_full()
                .min_w_0()
                .gap(px(4.))
                .child(
                    ui::muted(notice, cx)
                        .text_xs()
                        .debug_selector(move || format!("note-too-large {ix} {form}")),
                )
                .child(
                    // The theme foreground, as a formatted note's text.
                    div()
                        .debug_selector(move || selector.clone())
                        .w_full()
                        .min_w_0()
                        .whitespace_normal()
                        .text_color(cx.theme().foreground)
                        // Selectable like a formatted note; a selection copies what is
                        // shown, the row's Copy button the whole note.
                        .child(gpui_base::SelectableText::new(("note-plain", ix), text)),
                )
                .into_any_element()
        }
        // Waiting for its background parse: the same plain text, without a notice.
        Prepared::Pending { text } => {
            let selector = format!("note-pending {ix} {}", text.len());
            div()
                .debug_selector(move || selector.clone())
                .w_full()
                .min_w_0()
                .whitespace_normal()
                .text_color(cx.theme().foreground)
                .child(gpui_base::SelectableText::new(("note-plain", ix), text))
                .into_any_element()
        }
    }
}

/// The Markdown view of trusted text (the help page). Vault notes go through
/// [`field_notes`], which bounds the work and caches it.
pub fn notes_view(
    id: impl Into<gpui::ElementId>,
    source: &str,
    state: &Entity<AppState>,
) -> TextView {
    // Our own help text: rewritten and formatted at once.
    let text = normalize_lines(source);
    let rendered = resolve_references(&hard_breaks(&text)).unwrap_or_else(|| text.into_owned());
    markdown_view(id, rendered.into(), state)
}

/// The TextView of a rewritten Markdown source, with the safety rules above.
fn markdown_view(
    id: impl Into<gpui::ElementId>,
    markdown: SharedString,
    state: &Entity<AppState>,
) -> TextView {
    let link_state = state.clone();
    TextView::markdown(id, markdown)
        .selectable(true)
        .selection_format(SelectionFormat::Source)
        .scrollable(false)
        // Defence in depth: nothing ever loads, whatever reaches the resolver.
        .image_source(|_uri| {
            IMAGE_RESOLVES.fetch_add(1, Ordering::SeqCst);
            gpui::ImageSource::Custom(std::sync::Arc::new(|_, _| None))
        })
        .markdown_block_parser(|node, cx| {
            contains_html(node).then(|| {
                let source = cx.node_source(node).unwrap_or_default().to_owned();
                MarkdownNode::new(LITERAL, ()).text(source)
            })
        })
        .markdown_block_renderer(LITERAL, |node, _, _| {
            let text = node.as_text().to_owned();
            let selector = format!("note-literal {text}");
            div()
                .debug_selector(move || selector.clone())
                .whitespace_normal()
                .child(text)
        })
        .plugin(Inline {
            state: state.clone(),
        })
        // Links the plugin does not claim (none expected): the same rules.
        .on_link_click(move |href, _, _, cx| {
            if is_web_link(href) {
                let href = href.to_string();
                link_state.update(cx, |s, cx| s.open_link(&href, cx));
            }
        })
}

/// The source to render: every single newline inside paragraph text becomes a hard line
/// break (two trailing spaces), as GitHub comments do, so a note written as lines keeps
/// its lines ("PIN 1234\nDoor 5678" is two lines, not one). Code (fenced or indented),
/// table rows, headings, blank lines, and lines followed by the start of another block
/// (list item, heading, quote, fence, table, rule) are left alone, so lists, tables and
/// paragraph breaks parse as before.
///
/// Rendering only: the stored text and the Copy button are unchanged. Select-all in the
/// rendered note (`SelectionFormat::Source`) copies this source, which differs from the
/// stored text only by those invisible trailing spaces. Accepted (owner, 2026-10-31).
pub fn hard_breaks(source: &str) -> String {
    // CRLF and lone CR become LF first (rendering copy only): otherwise the added spaces
    // would land after the CR and every line would render as its own paragraph.
    let source = source.replace("\r\n", "\n").replace('\r', "\n");
    let lines: Vec<&str> = source.split('\n').collect();
    let code = code_lines(&lines);
    let mut out = String::with_capacity(source.len() + source.len() / 8);
    for (i, line) in lines.iter().enumerate() {
        let trimmed = line.trim_start();
        let blank = trimmed.is_empty();
        let in_code = code[i];
        out.push_str(line);
        let next = lines.get(i + 1).copied();
        let breaks = !in_code
            && !blank
            && !is_table_row(trimmed)
            && !trimmed.starts_with('#')
            && !line.ends_with("  ")
            && !line.ends_with('\\')
            && next.is_some_and(|next| continues_paragraph(trimmed, next));
        if breaks {
            out.push_str("  ");
        }
        if i + 1 < lines.len() {
            out.push('\n');
        }
    }
    out
}

/// For each line, whether it is code: inside a fence (fence lines included) or an
/// indented code block.
fn code_lines(lines: &[&str]) -> Vec<bool> {
    let mut code = CodeState::new();
    lines.iter().map(|line| code.step(line)).collect()
}

/// Fence and indented-code state, one line at a time.
struct CodeState {
    fence: Option<(char, usize)>,
    indented_code: bool,
    previous_blank: bool,
}

impl CodeState {
    fn new() -> Self {
        Self {
            fence: None,
            indented_code: false,
            previous_blank: true,
        }
    }

    /// Whether `line` is code, advancing the state past it.
    fn step(&mut self, line: &str) -> bool {
        let blank = line.trim_start().is_empty();
        let opens = fence_marker(line);
        let in_code = if let Some((ch, len)) = self.fence {
            // Inside a fence until a closing fence of the same character, as long.
            if opens.is_some_and(|(c, l)| {
                c == ch && l >= len && line.trim_end().trim_start().chars().all(|x| x == ch)
            }) {
                self.fence = None;
            }
            true
        } else if let Some(open) = opens {
            self.fence = Some(open);
            true
        } else {
            // An indented code block starts after a blank line and runs while lines
            // stay indented (or blank).
            let indented = line.starts_with("    ") || line.starts_with('\t');
            self.indented_code = indented && (self.previous_blank || self.indented_code)
                || self.indented_code && blank;
            self.indented_code
        };
        self.previous_blank = blank;
        in_code
    }

    /// Passes over a line that belongs to an HTML block: no fence opens or closes in it.
    fn skip(&mut self, line: &str) {
        self.indented_code = false;
        self.previous_blank = line.trim_start().is_empty();
    }
}

/// The source to render with every reference link whose definition targets `http(s)`
/// rewritten to an inline link: `[text][ref]`, `[text][]` and `[text]` become
/// `[text](url)`, so the inline plugin shows them as web links.
///
/// Definitions are `[label]: url` lines (optional title) outside code and HTML blocks,
/// where CommonMark allows one: at the start of the note or after a blank line, another
/// definition, code, a heading or a rule (a line inside a paragraph is not one). The
/// first definition of a label wins. Labels match after trimming, collapsing whitespace
/// and lower-casing. Everything else is left exactly as written: references to other
/// schemes or to no definition (plain text through the plugin), image references
/// (never loaded), code spans (across lines too) and code blocks, inline link
/// destinations and titles, autolinks, escaped brackets, the definition lines (the
/// parser hides them), and every paragraph holding raw HTML (shown as its literal
/// source).
///
/// Linear in the note's length, and bounded in output: `None` (show the note as plain
/// text) the moment the output would pass [`rewrite_budget`], before it is built.
pub fn resolve_references(source: &str) -> Option<String> {
    // Bytes the output may still grow by: every rewrite is counted here before it is
    // copied, so the output never passes the budget (rewrites a list later discards are
    // counted too, an upper bound).
    let mut room = rewrite_budget(source.len()).saturating_sub(source.len());
    let lines: Vec<&str> = source.split('\n').collect();
    let kinds = line_kinds(&lines);
    let mut definitions: HashMap<String, &str> = HashMap::new();
    for (line, kind) in lines.iter().zip(&kinds) {
        if *kind == LineKind::Definition
            && let Some((label, destination)) = parse_definition(line)
        {
            definitions.entry(label).or_insert(destination);
        }
    }
    definitions.retain(|_, d| is_web_link(d.trim_start_matches('<')));
    if definitions.is_empty() {
        return Some(source.to_owned());
    }
    let mut out = String::with_capacity(source.len() + source.len() / 4);
    // Byte offset of each line's start.
    let mut starts = Vec::with_capacity(lines.len() + 1);
    let mut at = 0;
    for line in &lines {
        starts.push(at);
        at += line.len() + 1;
    }
    starts.push(at);
    let lists = list_units(&lines);
    // Chunks: the lines of one paragraph-like block (text, or text and HTML), with
    // their rewrite (`None` when they hold HTML) and the list they belong to.
    let mut chunks: Vec<(usize, usize, Option<String>, Option<usize>)> = Vec::new();
    let mut html_lists = HashSet::new();
    let mut i = 0;
    while i < lines.len() {
        let mut j = i;
        while j < lines.len() {
            match kinds[j] {
                LineKind::Text | LineKind::Html => j += 1,
                LineKind::HtmlClosed => {
                    j += 1;
                    break;
                }
                _ => break,
            }
        }
        if j == i {
            i += 1;
            continue;
        }
        let chunk = &source[starts[i]..starts[j] - 1];
        let html = kinds[i..j]
            .iter()
            .any(|k| matches!(k, LineKind::Html | LineKind::HtmlClosed));
        let table = lines[i..j].iter().any(|l| is_table_row(l));
        let rewritten = if html {
            None
        } else {
            match rewrite_chunk(chunk, table, &definitions, &mut room) {
                Rewrite::Done(out) => Some(out),
                Rewrite::Html => None,
                Rewrite::TooLarge => return None,
            }
        };
        let list = lists[i..j].iter().find_map(|l| *l);
        if let Some(list) = list
            && rewritten.is_none()
        {
            html_lists.insert(list);
        }
        chunks.push((i, j, rewritten, list));
        i = j;
    }
    // The block parser sees a whole list at once: one item with HTML shows the whole
    // list as its source, so every chunk of that list stays as written.
    let mut next = 0;
    for (i, j, rewritten, list) in chunks {
        out.push_str(&source[starts[next].min(source.len())..starts[i]]);
        let chunk = &source[starts[i]..starts[j] - 1];
        match rewritten {
            Some(r) if !list.is_some_and(|l| html_lists.contains(&l)) => out.push_str(&r),
            _ => out.push_str(chunk),
        }
        next = j;
        if j < lines.len() {
            out.push('\n');
        }
    }
    if next < lines.len() {
        out.push_str(&source[starts[next]..]);
    }
    #[cfg(test)]
    budget_probe::output(out.len());
    Some(out)
}

/// What [`rewrite_chunk`] made of a chunk.
enum Rewrite {
    /// The chunk with its web references rewritten.
    Done(String),
    /// It holds inline HTML: keep it as written.
    Html,
    /// Rewriting it would pass the output budget.
    TooLarge,
}

/// Test probes of the rewrite's budget: the longest output built and the destinations
/// copied, so a test asserts the work done without a clock.
#[cfg(test)]
pub(crate) mod budget_probe {
    use std::cell::Cell;

    thread_local! {
        static PEAK: Cell<usize> = const { Cell::new(0) };
        static COPIES: Cell<usize> = const { Cell::new(0) };
        static SCANNED: Cell<usize> = const { Cell::new(0) };
    }

    /// `n` more bytes or characters looked at by the chunk scan.
    pub fn scanned(n: usize) {
        SCANNED.with(|s| s.set(s.get() + n));
    }

    /// Bytes or characters looked at since the last call, reset.
    pub fn take_scanned() -> usize {
        SCANNED.with(|s| s.replace(0))
    }

    pub fn output(len: usize) {
        PEAK.with(|p| p.set(p.get().max(len)));
    }
    pub fn copied() {
        COPIES.with(|c| c.set(c.get() + 1));
    }
    /// (longest output, destinations copied) since the last call, reset.
    pub fn take() -> (usize, usize) {
        (PEAK.with(|p| p.replace(0)), COPIES.with(|c| c.replace(0)))
    }
}

/// For each line, the list it belongs to: a list runs from an item line through
/// further items, indented continuation lines, lazy continuation lines and the blank
/// lines between them, to a non-indented, non-item line after a blank line.
fn list_units(lines: &[&str]) -> Vec<Option<usize>> {
    let mut current: Option<usize> = None;
    let mut count = 0;
    let mut previous_blank = true;
    lines
        .iter()
        .map(|line| {
            let blank = line.trim().is_empty();
            let indent = line.len() - line.trim_start_matches(' ').len();
            let item = indent <= 3 && is_list_item(line.trim_start());
            if current.is_some()
                && !(blank || item || !previous_blank || line.starts_with([' ', '\t']))
            {
                current = None;
            }
            if current.is_none() && item {
                count += 1;
                current = Some(count);
            }
            previous_blank = blank;
            current
        })
        .collect()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LineKind {
    Blank,
    Code,
    Html,
    /// The line ending an HTML block of kinds 1-5: the next line starts a new block.
    HtmlClosed,
    Definition,
    Text,
}

/// What each line is, for finding definitions and the chunks to rewrite.
fn line_kinds(lines: &[&str]) -> Vec<LineKind> {
    // Fences are tracked here, not with `code_lines`: a fence marker inside an HTML
    // block is HTML, not a fence.
    let mut code = CodeState::new();
    // The open HTML block's end: `None` outside one.
    let mut in_html: Option<HtmlEnd> = None;
    // Whether a definition may start here (no paragraph to continue).
    let mut may_start = true;
    // Whether the previous line was paragraph text (a `===` under it is an underline).
    let mut previous_text = false;
    let mut kinds = Vec::with_capacity(lines.len());
    for line in lines {
        let t = line.trim();
        let kind = if let Some(end) = in_html {
            code.skip(line);
            if end == HtmlEnd::BlankLine {
                // Kinds 6 and 7 run to a blank line.
                if t.is_empty() {
                    in_html = None;
                    LineKind::Blank
                } else {
                    LineKind::Html
                }
            } else if end.found_in(line) {
                // Kinds 1-5 run to their end marker, blank lines and fences included.
                in_html = None;
                LineKind::HtmlClosed
            } else {
                LineKind::Html
            }
        } else if code.step(line) {
            LineKind::Code
        } else if t.is_empty() {
            LineKind::Blank
        } else if let Some((end, rest)) = html_block_start(line) {
            if end.found_in(rest) {
                LineKind::HtmlClosed
            } else {
                in_html = Some(end);
                LineKind::Html
            }
        } else if may_start && parse_definition(line).is_some() {
            LineKind::Definition
        } else {
            LineKind::Text
        };
        let ends_block =
            is_atx_heading(t) || is_rule_or_underline(t) && (!t.starts_with('=') || previous_text);
        may_start = match kind {
            LineKind::Blank | LineKind::Code | LineKind::Definition | LineKind::HtmlClosed => true,
            LineKind::Html => false,
            LineKind::Text => ends_block,
        };
        previous_text = kind == LineKind::Text && !ends_block;
        kinds.push(kind);
    }
    kinds
}

/// Where an HTML block ends (CommonMark kinds 1-5 end at a marker, 6-7 at a blank line).
#[derive(Clone, Copy, PartialEq, Eq)]
enum HtmlEnd {
    /// 1: `</pre>`, `</script>`, `</style>` or `</textarea>`, any case.
    RawTag,
    /// 2: `-->`.
    Comment,
    /// 3: `?>`.
    Instruction,
    /// 4: `>`.
    Declaration,
    /// 5: `]]>`.
    Cdata,
    /// 6 and 7: a blank line.
    BlankLine,
}

impl HtmlEnd {
    fn found_in(self, line: &str) -> bool {
        match self {
            HtmlEnd::RawTag => {
                let lower = line.to_ascii_lowercase();
                ["</pre>", "</script>", "</style>", "</textarea>"]
                    .iter()
                    .any(|t| lower.contains(t))
            }
            HtmlEnd::Comment => line.contains("-->"),
            HtmlEnd::Instruction => line.contains("?>"),
            HtmlEnd::Declaration => line.contains('>'),
            HtmlEnd::Cdata => line.contains("]]>"),
            HtmlEnd::BlankLine => false,
        }
    }
}

/// An HTML block start (up to three spaces, then `<` and a tag, `</tag`, `<!` or
/// `<?`): how it ends, and the rest of the line after the opener, where a kind 1-5
/// block may already end.
fn html_block_start(line: &str) -> Option<(HtmlEnd, &str)> {
    let indent = line.len() - line.trim_start_matches(' ').len();
    let after = line.get(indent..)?.strip_prefix('<')?;
    if indent > 3 || !is_tag_start(after) {
        return None;
    }
    // The first characters, lower-cased (a byte prefix could split a character).
    let lower = after
        .chars()
        .take(9)
        .collect::<String>()
        .to_ascii_lowercase();
    let raw = ["pre", "script", "style", "textarea"].iter().find(|t| {
        lower.starts_with(*t)
            && after[t.len()..]
                .chars()
                .next()
                .is_none_or(|c| c.is_whitespace() || c == '>')
    });
    let (end, opener) = if let Some(t) = raw {
        (HtmlEnd::RawTag, t.len())
    } else if after.starts_with("!--") {
        (HtmlEnd::Comment, 3)
    } else if after.starts_with('?') {
        (HtmlEnd::Instruction, 1)
    } else if after.starts_with("![CDATA[") {
        (HtmlEnd::Cdata, 8)
    } else if after.starts_with('!') && after[1..].starts_with(|c: char| c.is_ascii_alphabetic()) {
        (HtmlEnd::Declaration, 1)
    } else {
        (HtmlEnd::BlankLine, 0)
    };
    Some((end, &after[opener..]))
}

/// Whether `s`, the text after a `<`, starts a tag (`a`, `/a`, followed by a space,
/// `>`, `/` or the end), a comment or declaration (`!`), or a processing
/// instruction (`?`). Autolinks (`<https://…>`, `<a@b.c>`) are not tags.
fn is_tag_start(s: &str) -> bool {
    let s = s.strip_prefix('/').unwrap_or(s);
    if s.starts_with(['!', '?']) {
        return true;
    }
    let mut chars = s.chars();
    if !chars.next().is_some_and(|c| c.is_ascii_alphabetic()) {
        return false;
    }
    let rest = chars.as_str();
    let name = rest
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
        .unwrap_or(rest.len());
    rest[name..]
        .chars()
        .next()
        .is_none_or(|c| c.is_whitespace() || c == '>' || c == '/')
}

/// `# Heading` (one to six `#`, then a space or the end of the line).
fn is_atx_heading(t: &str) -> bool {
    let hashes = t.chars().take_while(|c| *c == '#').count();
    (1..=6).contains(&hashes) && t[hashes..].chars().next().is_none_or(char::is_whitespace)
}

/// `[label]: destination ["title"]` on one line, up to three spaces indent: the
/// normalised label and the destination as written (`<...>` form included).
fn parse_definition(line: &str) -> Option<(String, &str)> {
    let indent = line.len() - line.trim_start_matches(' ').len();
    if indent > 3 {
        return None;
    }
    let rest = line[indent..].strip_prefix('[')?;
    let close = label_end(rest)?;
    let label = normalize_label(&rest[..close])?;
    let rest = rest[close + 1..].strip_prefix(':')?.trim_start();
    let (destination, after) = if rest.starts_with('<') {
        let end = rest.find('>')? + 1;
        (&rest[..end], &rest[end..])
    } else {
        let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
        (&rest[..end], &rest[end..])
    };
    if destination.is_empty() {
        return None;
    }
    let title = after.trim();
    let title_ok = title.is_empty()
        || after.starts_with(char::is_whitespace)
            && title.len() >= 2
            && matches!(
                (title.chars().next(), title.chars().last()),
                (Some('"'), Some('"')) | (Some('\''), Some('\'')) | (Some('('), Some(')'))
            );
    title_ok.then_some((label, destination))
}

/// Longest link label, in bytes (CommonMark: 999 characters).
const MAX_LABEL: usize = 999;

/// Index of the `]` closing a label that starts right after a `[`: no unescaped
/// brackets inside, at most [`MAX_LABEL`] bytes. Stops at the first bracket, so a
/// scan never passes the next one.
fn label_end(s: &str) -> Option<usize> {
    let mut escaped = false;
    for (i, c) in s.char_indices() {
        #[cfg(test)]
        budget_probe::scanned(1);
        if i > MAX_LABEL {
            return None;
        }
        match c {
            _ if escaped => escaped = false,
            '\\' => escaped = true,
            '[' => return None,
            ']' => return Some(i),
            _ => {}
        }
    }
    None
}

/// CommonMark label matching: trimmed, inner whitespace collapsed, case-folded. `None`
/// for a blank label.
fn normalize_label(label: &str) -> Option<String> {
    let words: Vec<&str> = label.split_whitespace().collect();
    (!words.is_empty()).then(|| words.join(" ").to_lowercase())
}

/// An open `[` (or the `[` of `![`) waiting for its `]`.
struct Opener {
    at: usize,
    image: bool,
    /// Another `[` opened inside it: its text is no valid label.
    nested: bool,
}

/// `chunk` (one paragraph-like block, newlines included) with web reference links
/// rewritten, [`Rewrite::Html`] to keep it as written (it holds inline HTML), or
/// [`Rewrite::TooLarge`] when a rewrite would grow the output by more than `room`
/// bytes (`room` shrinks by what each rewrite adds). One left-to-right pass: brackets go
/// on a stack, code spans and inline link destinations are skipped through tables built
/// once, so no byte is scanned more than a bounded number of times.
fn rewrite_chunk(
    chunk: &str,
    table: bool,
    definitions: &HashMap<String, &str>,
    room: &mut usize,
) -> Rewrite {
    let b = chunk.as_bytes();
    #[cfg(test)]
    budget_probe::scanned(2 * b.len());
    let runs = BacktickRuns::new(b);
    let parens = Parens::new(b);
    let last_gt = chunk.rfind('>');
    let lookup = |label: &str| {
        let d = *definitions.get(&normalize_label(label)?)?;
        // A `|` would split a table cell: such a link stays as written.
        (!(table && d.contains('|'))).then_some(d)
    };
    let mut out = String::new();
    let mut copied = 0;
    let mut stack: Vec<Opener> = Vec::new();
    // Link openers below this depth are inactive: links do not nest.
    let mut floor = 0;
    let mut i = 0;
    while i < b.len() {
        #[cfg(test)]
        budget_probe::scanned(1);
        match b[i] {
            b'\\' if b.get(i + 1).is_some_and(u8::is_ascii_punctuation) => {
                // An escaped backtick is literal, but the rest of its run can still
                // open a code span: the run is left to the backtick arm.
                i += if b[i + 1] == b'`' { 1 } else { 2 };
            }
            b'`' => i = runs.skip(i),
            b'<' => {
                if is_tag_start(&chunk[i + 1..]) && last_gt.is_some_and(|g| g > i) {
                    return Rewrite::Html;
                }
                // An autolink: skip to its `>`. The scan stops at the next `<`, `>`
                // or space, so these scans never overlap.
                let end = b[i + 1..]
                    .iter()
                    .position(|c| matches!(c, b'<' | b'>') || c.is_ascii_whitespace())
                    .map(|p| i + 1 + p);
                #[cfg(test)]
                budget_probe::scanned(end.map_or(b.len() - i, |e| e - i));
                i = match end {
                    Some(e) if b[e] == b'>' && chunk[i + 1..e].contains([':', '@']) => e + 1,
                    _ => i + 1,
                };
            }
            b'[' => {
                let image = i > 0 && b[i - 1] == b'!' && !escaped_at(b, i - 1);
                if let Some(top) = stack.last_mut() {
                    top.nested = true;
                }
                stack.push(Opener {
                    at: i,
                    image,
                    nested: false,
                });
                i += 1;
            }
            b']' => {
                let Some(opener) = stack.pop() else {
                    i += 1;
                    continue;
                };
                // Its depth is `stack.len()` now: below the floor, it is inactive.
                let inactive = !opener.image && stack.len() < floor;
                floor = floor.min(stack.len());
                let after = i + 1;
                if b.get(after) == Some(&b'(') {
                    // An inline link or image: skip its destination and title.
                    i = parens.close_of(after).map_or(after, |c| c + 1);
                    if !opener.image {
                        floor = stack.len();
                    }
                    continue;
                }
                if opener.image || inactive {
                    // An image's label is skipped too (it never loads); an inactive
                    // opener inside a link is plain text.
                    i = after;
                    if opener.image && b.get(after) == Some(&b'[') {
                        i = label_end(&chunk[after + 1..]).map_or(after, |e| after + 2 + e);
                    }
                    continue;
                }
                let text = &chunk[opener.at + 1..i];
                let shortcut = (!opener.nested && text.len() <= MAX_LABEL).then_some(text);
                let (label, end) = match b.get(after) {
                    Some(b'[') => match label_end(&chunk[after + 1..]) {
                        Some(0) => (shortcut, after + 2),
                        Some(len) => (Some(&chunk[after + 1..after + 1 + len]), after + 2 + len),
                        None => (shortcut, after),
                    },
                    _ => (shortcut, after),
                };
                if let Some(destination) = label.and_then(lookup) {
                    // `chunk[after..end]` (the `[ref]` or `[]`) gives way to `(url)`.
                    let (added, dropped) = (destination.len() + 2, end - after);
                    if added > dropped {
                        let grow = added - dropped;
                        if grow > *room {
                            return Rewrite::TooLarge;
                        }
                        *room -= grow;
                    } else {
                        *room += dropped - added;
                    }
                    #[cfg(test)]
                    budget_probe::copied();
                    out.push_str(&chunk[copied..after]);
                    out.push('(');
                    out.push_str(destination);
                    out.push(')');
                    #[cfg(test)]
                    budget_probe::output(out.len());
                    copied = end;
                    floor = stack.len();
                }
                i = end;
            }
            _ => i += 1,
        }
    }
    out.push_str(&chunk[copied..]);
    #[cfg(test)]
    budget_probe::output(out.len());
    Rewrite::Done(out)
}

/// Whether the byte at `at` is backslash-escaped. Counts the run of backslashes
/// right before it; callers ask at most once per backtick run or `![`, so each run of
/// backslashes is counted at most twice.
fn escaped_at(b: &[u8], at: usize) -> bool {
    let run = b[..at].iter().rev().take_while(|c| **c == b'\\').count();
    #[cfg(test)]
    budget_probe::scanned(run + 1);
    run % 2 == 1
}

/// The backtick runs of a chunk and, for each, the next run that closes a code span it
/// opens, built in one pass from the right. A run whose first backtick is escaped opens
/// with the rest of its run only (it still closes with all of it: inside a code span a
/// backslash is literal).
struct BacktickRuns {
    runs: Vec<Run>,
}

struct Run {
    start: usize,
    len: usize,
    escaped: bool,
    /// Index of the run closing the code span this one opens.
    close: Option<usize>,
}

impl Run {
    /// Length of the run as an opener.
    fn open_len(&self) -> usize {
        self.len - usize::from(self.escaped)
    }
}

impl BacktickRuns {
    fn new(b: &[u8]) -> Self {
        let mut runs = Vec::new();
        let mut i = 0;
        while i < b.len() {
            if b[i] == b'`' {
                let len = b[i..].iter().take_while(|c| **c == b'`').count();
                runs.push(Run {
                    start: i,
                    len,
                    escaped: escaped_at(b, i),
                    close: None,
                });
                i += len;
            } else {
                i += 1;
            }
        }
        // Closers by length: the nearest run to the right with exactly that length.
        let mut next: HashMap<usize, usize> = HashMap::new();
        for k in (0..runs.len()).rev() {
            let open_len = runs[k].open_len();
            runs[k].close = (open_len > 0)
                .then(|| next.get(&open_len).copied())
                .flatten();
            next.insert(runs[k].len, k);
        }
        Self { runs }
    }

    /// Where scanning resumes after the backtick run at `at`: past the code span it
    /// opens, or past the run itself when nothing closes it.
    fn skip(&self, at: usize) -> usize {
        let Ok(k) = self.runs.binary_search_by_key(&at, |r| r.start) else {
            return at + 1;
        };
        let run = &self.runs[k];
        match run.close {
            Some(close) => self.runs[close].start + self.runs[close].len,
            None => at + run.len,
        }
    }
}

/// Matching parentheses of a chunk (escaped ones ignored), built in one pass.
struct Parens {
    /// (open, close) pairs, sorted by open.
    pairs: Vec<(usize, usize)>,
    /// Unescaped `)` positions, sorted.
    closes: Vec<usize>,
}

impl Parens {
    fn new(b: &[u8]) -> Self {
        let (mut pairs, mut closes, mut open) = (Vec::new(), Vec::new(), Vec::new());
        let mut i = 0;
        while i < b.len() {
            match b[i] {
                b'\\' => i += 1,
                b'(' => open.push(i),
                b')' => {
                    closes.push(i);
                    if let Some(o) = open.pop() {
                        pairs.push((o, i));
                    }
                }
                _ => {}
            }
            i += 1;
        }
        pairs.sort_unstable();
        Self { pairs, closes }
    }

    /// The `)` ending the inline link whose `(` is at `open`: its match, or the next
    /// `)` when it has none (an unbalanced destination or title).
    fn close_of(&self, open: usize) -> Option<usize> {
        if let Ok(k) = self.pairs.binary_search_by_key(&open, |p| p.0) {
            return Some(self.pairs[k].1);
        }
        let k = self.closes.partition_point(|c| *c < open);
        self.closes.get(k).copied()
    }
}

/// A fence opener or closer (``` or ~~~, at least three, up to three spaces indent):
/// its character and length.
fn fence_marker(line: &str) -> Option<(char, usize)> {
    let indent = line.len() - line.trim_start_matches(' ').len();
    if indent > 3 {
        return None;
    }
    let t = &line[indent..];
    let ch = t.chars().next().filter(|c| *c == '`' || *c == '~')?;
    let len = t.chars().take_while(|c| *c == ch).count();
    (len >= 3).then_some((ch, len))
}

fn is_table_row(trimmed: &str) -> bool {
    trimmed.contains('|')
}

/// Whether `next` continues the paragraph `current` belongs to (so a break between
/// them is a soft one to harden), rather than starting another block.
fn continues_paragraph(current: &str, next: &str) -> bool {
    let n = next.trim_start();
    if n.is_empty() || next.starts_with("    ") || next.starts_with('\t') {
        return false;
    }
    // Raw HTML (shown as its literal source anyway) is left exactly as written.
    if current.starts_with('<') || n.starts_with('<') {
        return false;
    }
    // A quote line continuing a quote keeps its line break too.
    if n.starts_with('>') {
        return current.starts_with('>');
    }
    let starts_block = n.starts_with('#')
        || n.starts_with("```")
        || n.starts_with("~~~")
        || is_table_row(n)
        || is_list_item(n)
        || is_rule_or_underline(n);
    !starts_block
}

/// `- x`, `* x`, `+ x`, `1. x`, `1) x`.
fn is_list_item(t: &str) -> bool {
    let mut chars = t.chars();
    match chars.next() {
        Some('-' | '*' | '+') => matches!(chars.next(), Some(' ' | '\t') | None),
        Some(c) if c.is_ascii_digit() => {
            let rest = t.trim_start_matches(|c: char| c.is_ascii_digit());
            (rest.starts_with(". ") || rest.starts_with(") ")) && t.len() - rest.len() <= 9
        }
        _ => false,
    }
}

/// A thematic break (`---`, `***`, `___`) or setext underline (`===`, `---`).
fn is_rule_or_underline(t: &str) -> bool {
    let t = t.trim_end();
    let Some(c) = t.chars().next() else {
        return false;
    };
    matches!(c, '-' | '*' | '_' | '=')
        && t.chars().filter(|x| !x.is_whitespace()).all(|x| x == c)
        && t.chars().filter(|x| *x == c).count() >= if c == '=' { 1 } else { 3 }
}

/// True when `node` or anything below it is raw HTML.
fn contains_html(node: &markdown_ast::Node) -> bool {
    matches!(node, markdown_ast::Node::Html(_))
        || node
            .children()
            .is_some_and(|children| children.iter().any(contains_html))
}

/// An explicit `http://` or `https://` URL (ASCII case-insensitive scheme).
pub fn is_web_link(href: &str) -> bool {
    let href = href.trim();
    let lower = href.get(..8).unwrap_or(href).to_ascii_lowercase();
    lower.starts_with("http://") || lower.starts_with("https://")
}

/// What an inline node the plugin claimed renders as.
enum Shown {
    /// Plain text: an image's alt text, or a link that will not be opened.
    Text,
    /// A web link to this URL.
    Link(SharedString),
}

struct Inline {
    state: Entity<AppState>,
}

impl MarkdownPlugin for Inline {
    fn name(&self) -> &str {
        INLINE
    }

    fn parse(
        &self,
        node: &markdown_ast::Node,
        _: &MarkdownParseContext<'_>,
    ) -> Option<MarkdownNode> {
        use markdown_ast::Node;
        let (shown, text) = match node {
            Node::Image(i) => (Shown::Text, i.alt.clone()),
            Node::ImageReference(i) => (Shown::Text, i.alt.clone()),
            Node::Link(l) if is_web_link(&l.url) => {
                (Shown::Link(l.url.clone().into()), node.to_string())
            }
            Node::Link(_) | Node::LinkReference(_) => (Shown::Text, node.to_string()),
            _ => return None,
        };
        // An empty text would be replaced by the node's source; a space shows nothing.
        let text = if text.is_empty() {
            " ".to_owned()
        } else {
            text
        };
        Some(MarkdownNode::new(INLINE, shown).text(text))
    }

    fn render(&self, node: &MarkdownNode, _: &mut Window, cx: &mut App) -> impl IntoElement {
        let text = node.as_text().to_owned();
        match node.data::<Shown>() {
            Some(Shown::Link(url)) => {
                let (url, state) = (url.clone(), self.state.clone());
                // L-68: the host first, then the URL drawn safe.
                let tip = SharedString::from(crate::text::link_tooltip(&url));
                let selector = format!("note-link {url}");
                // The same URL can appear twice: its source offset keeps ids unique.
                let at = node.source_range().map_or(0, |r| r.start);
                let id = SharedString::from(format!("note-link-{at}-{url}"));
                div()
                    .id(id)
                    .debug_selector(move || selector.clone())
                    .text_color(cx.theme().link)
                    .clickable()
                    .tooltip(move |window, cx| {
                        gpui_component::tooltip::Tooltip::new(tip.clone()).build(window, cx)
                    })
                    .on_click(move |_, _, cx| {
                        state.update(cx, |s, cx| s.open_link(&url, cx));
                    })
                    .child(text)
                    .into_any_element()
            }
            _ => {
                let selector = format!("note-text {text}");
                div()
                    .debug_selector(move || selector.clone())
                    .child(text)
                    .into_any_element()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        MAX_FORMATTED_NOTE, MAX_REWRITE_OUTPUT, Prepared, budget_probe, hard_breaks, prepare_now,
        resolve_references,
    };

    /// The rewrite of `note`, which must fit its budget.
    fn resolve(note: &str) -> String {
        resolve_references(note).expect("within the rewrite budget")
    }

    const DEFS: &str =
        "\n\n[ref]: https://example.org\n[Mail]: mailto:a@b.c\n[img]: https://x.invalid/p.png";

    /// `note` with the definitions appended, resolved, and the definitions cut off again.
    fn body(note: &str) -> String {
        let out = resolve(&format!("{note}{DEFS}"));
        out.strip_suffix(DEFS)
            .expect("definitions untouched")
            .to_owned()
    }

    #[test]
    fn web_references_become_inline_links() {
        assert_eq!(body("[text][ref]"), "[text](https://example.org)");
        assert_eq!(body("[ref][]"), "[ref](https://example.org)");
        assert_eq!(
            body("see [ref] here"),
            "see [ref](https://example.org) here"
        );
        // Labels match case-insensitively, with whitespace collapsed.
        assert_eq!(body("[t][ REF ]"), "[t](https://example.org)");
        assert_eq!(body("[REF]"), "[REF](https://example.org)");
        let spaced = resolve("[a b]\n\n[A   b]: <https://x.y/a b>");
        assert_eq!(
            spaced,
            "[a b](<https://x.y/a b>)\n\n[A   b]: <https://x.y/a b>"
        );
        // A title is allowed and the first definition wins.
        let titled = "[x]\n\n[x]: https://one.org \"One\"\n[x]: https://two.org";
        assert_eq!(
            resolve(titled),
            titled.replacen("[x]\n", "[x](https://one.org)\n", 1)
        );
        // An unclosed backtick is literal, so the reference after it is real.
        assert_eq!(
            body("unclosed ` [ref]"),
            "unclosed ` [ref](https://example.org)"
        );
        // Several on one line, around inline links.
        assert_eq!(
            body("[a](https://i.org) [b][ref] [ref]"),
            "[a](https://i.org) [b](https://example.org) [ref](https://example.org)"
        );
    }

    #[test]
    fn other_references_stay_as_written() {
        for note in [
            "[mail][mail]",    // mailto: target
            "[Mail]",          // shortcut to mailto:
            "[text]",          // undefined shortcut: ordinary brackets
            "[text][nope]",    // undefined label
            "![logo][img]",    // image reference: never loads
            "![img]",          // shortcut image
            "![alt][ref]",     // image to a web URL
            "`[text][ref]`",   // code span
            "``a ` [ref] b``", // code span with a backtick inside
            "\\[ref]",         // escaped bracket
        ] {
            assert_eq!(body(note), note, "{note}");
        }
        // Fenced and indented code.
        let fenced = "```\n[ref]\n```";
        assert_eq!(body(fenced), fenced);
        let indented = "text\n\n    [ref]";
        assert_eq!(body(indented), indented);
        // A definition line inside a paragraph is not a definition.
        let inside = "[x]\ntext\n[x]: https://example.org";
        assert_eq!(resolve(inside), inside);
        // Inside code, a definition is not one either.
        let code_def = "[x]\n\n```\n[x]: https://example.org\n```";
        assert_eq!(resolve(code_def), code_def);
        // No definitions at all: the source as is.
        assert_eq!(resolve("[a] [b][c]"), "[a] [b][c]");
    }

    #[test]
    fn html_code_spans_destinations_and_autolinks_stay_as_written() {
        for note in [
            // HTML blocks and paragraphs holding inline HTML render as their source.
            "<div>\n[ref]\n</div>",
            "<!-- [ref] -->",
            "see <span>[ref]</span>",
            "[ref] and\n<b>bold</b>",
            // A code span running over several lines.
            "a `code\n[ref]` b",
            "a ``x ` [ref]\n[ref]`` b",
            // Inline link destinations and titles, autolinks.
            "[a](https://x.org/[ref])",
            "[a](https://x.org/(p)[ref])",
            "[a](https://x.org \"[ref]\")",
            "![a](https://x.org/[ref].png)",
            "<https://x.org/[ref]>",
        ] {
            assert_eq!(body(note), note, "{note}");
        }
        // Text around HTML-free autolinks and comparisons is still rewritten.
        assert_eq!(
            body("<https://y.org> [ref] a < b"),
            "<https://y.org> [ref](https://example.org) a < b"
        );
        assert_eq!(
            body("`x`\n[ref]"),
            "`x`\n[ref](https://example.org)",
            "a closed code span ends where it closes"
        );
        // Links do not nest: the outer brackets stay text, so `[ref]` is a shortcut.
        assert_eq!(
            body("[a [b](https://x.org) c][ref]"),
            "[a [b](https://x.org) c][ref](https://example.org)"
        );
        // The paragraph after an HTML block is rewritten again.
        assert_eq!(
            body("<div>\n[ref]\n</div>\n\n[ref]"),
            "<div>\n[ref]\n</div>\n\n[ref](https://example.org)"
        );
    }

    #[test]
    fn an_escape_covers_one_backtick_only() {
        // The rest of the run still opens a code span.
        let note = "\\``x [ref] `";
        assert_eq!(body(note), note);
        // Here the rest (one backtick) has no closer: both references are real.
        assert_eq!(
            body("\\`` [ref] `` [ref]"),
            "\\`` [ref](https://example.org) `` [ref](https://example.org)"
        );
    }

    #[test]
    fn html_blocks_run_to_their_end_marker() {
        for note in [
            "<!--\n\n[ref]\n-->",
            "<?\n\n[ref]\n?>",
            "<!DOCTYPE\n\n[ref]\n>",
            "<![CDATA[\n\n[ref]\n]]>",
            "<SCRIPT>\n\n[ref]\n</script>",
            "<textarea>\n```\n\n[ref]\n</textarea>",
        ] {
            assert_eq!(body(note), note, "{note}");
        }
        // After the end marker (same line or later), Markdown resumes.
        assert_eq!(
            body("<pre>\n[ref]\n\n[ref]\n</pre>\n\n[ref]"),
            "<pre>\n[ref]\n\n[ref]\n</pre>\n\n[ref](https://example.org)"
        );
        assert_eq!(
            body("<!-- c -->\n[ref]"),
            "<!-- c -->\n[ref](https://example.org)"
        );
        // A fence marker inside an HTML block is HTML: the real fence after it holds.
        // (The definition comes first: a fence left open must not swallow it.)
        for html in ["<!--\n```\n-->", "<div>\n```\n"] {
            let fenced = format!("[ref]: https://example.org\n\n{html}\n```\n[ref]\n```\n\n[ref]");
            let expected = format!("{}(https://example.org)", fenced);
            assert_eq!(resolve(&fenced), expected, "{html}");
        }
        // A multi-byte character near the tag name does not hide the block.
        let accented = "<div     é\n[ref]";
        assert_eq!(body(accented), accented);
        // Kinds 6 and 7 still end at a blank line.
        assert_eq!(
            body("<div>\n[ref]\n\n[ref]"),
            "<div>\n[ref]\n\n[ref](https://example.org)"
        );
    }

    #[test]
    fn a_list_with_html_in_any_item_stays_as_written() {
        for note in [
            "- [ref]\n\n- <b>x</b>",
            "1. [ref]\n\n   more\n\n2. <b>x</b>",
            "- [ref]\nlazy\n\n  <i>y</i>",
        ] {
            assert_eq!(body(note), note, "{note}");
        }
        assert_eq!(
            body("- [ref]\n\n- b"),
            "- [ref](https://example.org)\n\n- b"
        );
        // The paragraph after the list is its own block.
        assert_eq!(
            body("- <b>x</b>\n\n[ref]"),
            "- <b>x</b>\n\n[ref](https://example.org)"
        );
    }

    #[test]
    fn a_lone_equals_line_does_not_end_a_paragraph() {
        // After a blank line, `=` is paragraph text, so the next line is no definition.
        let note = "[x]\n\n=\n[x]: https://h.org";
        assert_eq!(resolve(note), note);
        // Under paragraph text it is a setext underline, which ends the heading.
        let setext = "[x]\n\nTitle\n=\n[x]: https://h.org";
        assert!(resolve(setext).starts_with("[x](https://h.org)\n"));
    }

    /// The rewrite must stay linear on hostile input (a quadratic pass once took 3.5 s on
    /// the first case). Checked by work count, not the clock: the chunk scan looks at no
    /// more than a small multiple of the note's bytes.
    #[test]
    fn the_rewrite_is_linear() {
        let unit = |s: &str| s.repeat(1_000_000 / s.len());
        let cases = [
            unit(&format!("[{}", "x".repeat(99))),
            unit("[a]("),
            unit("![a]["),
            unit("[a][b"),
            unit("<a:"),
            unit("` [ref] "),
            format!("{}{}", "[".repeat(500_000), "]".repeat(500_000)),
            (1..1400).map(|n| "`".repeat(n) + " ").collect(),
        ];
        for case in cases {
            let note = format!("{case}{DEFS}");
            budget_probe::take_scanned();
            // Within its budget the output is the note and more; past it, plain text.
            let out = resolve_references(&note);
            let scanned = budget_probe::take_scanned();
            assert!(out.is_none_or(|out| out.len() >= note.len()));
            assert!(scanned <= 8 * note.len(), "{scanned} for {}", &case[..20]);
        }
    }

    #[test]
    fn many_definitions_and_references_stay_linear() {
        let refs: String = (0..500).map(|n| format!("[t][d{n}] ")).collect();
        let defs: String = (0..500)
            .map(|n| format!("\n[D{n}]: https://e.org/{n}"))
            .collect();
        let note = format!("{refs}\n{defs}");
        budget_probe::take_scanned();
        let out = resolve(&note);
        let scanned = budget_probe::take_scanned();
        assert!(out.starts_with("[t](https://e.org/0) [t](https://e.org/1) "));
        assert!(out.contains("[t](https://e.org/499) "));
        assert!(scanned <= 8 * note.len(), "{scanned}");
    }

    #[test]
    fn definitions_after_headings_and_hard_breaks_still_count() {
        let note = "# Links\n[x]: https://h.org\n[y]: https://i.org\n[x] [y]";
        let out = resolve(&hard_breaks(note));
        assert!(
            out.ends_with("[x](https://h.org) [y](https://i.org)"),
            "{out}"
        );
        // The definition lines (with hard_breaks' trailing spaces) are kept.
        assert!(
            out.contains("[x]: https://h.org  \n[y]: https://i.org"),
            "{out}"
        );
    }

    #[test]
    fn single_newlines_become_hard_breaks_in_paragraphs() {
        assert_eq!(hard_breaks("PIN 1234\nDoor 5678"), "PIN 1234  \nDoor 5678");
        // Paragraph breaks and the last line are untouched.
        assert_eq!(hard_breaks("a\n\nb"), "a\n\nb");
        assert_eq!(hard_breaks("a\nb\n"), "a  \nb\n");
        // Already hard: unchanged.
        assert_eq!(hard_breaks("a  \nb"), "a  \nb");
        assert_eq!(hard_breaks("a\\\nb"), "a\\\nb");
        // Quotes keep their lines.
        assert_eq!(hard_breaks("> a\n> b"), "> a  \n> b");
    }

    #[test]
    fn code_tables_lists_and_headings_are_untouched() {
        let fenced = "```\nline one\nline two\n```\nafter";
        assert_eq!(hard_breaks(fenced), fenced);
        let tilde = "~~~~\nx\n~~~\ny\n~~~~";
        assert_eq!(hard_breaks(tilde), tilde, "a shorter fence does not close");
        let indented = "text\n\n    code one\n    code two\n\nmore";
        assert_eq!(hard_breaks(indented), indented);
        let table = "| a | b |\n|---|---|\n| 1 | 2 |";
        assert_eq!(hard_breaks(table), table);
        let list = "- one\n- two\n1. three\n2) four";
        assert_eq!(hard_breaks(list), list);
        // A line before a new block is not given a break.
        assert_eq!(hard_breaks("intro\n- item"), "intro\n- item");
        assert_eq!(hard_breaks("Title\n==="), "Title\n===");
        assert_eq!(hard_breaks("# H\ntext"), "# H\ntext");
        assert_eq!(hard_breaks("text\n---"), "text\n---");
        // CRLF and lone CR are normalised; a CRLF fence stays untouched otherwise.
        assert_eq!(
            hard_breaks("PIN 1234\r\nDoor 5678"),
            "PIN 1234  \nDoor 5678"
        );
        assert_eq!(hard_breaks("a\rb"), "a  \nb");
        assert_eq!(hard_breaks("```\r\nx\r\ny\r\n```"), "```\nx\ny\n```");
        // Raw HTML lines are left as written.
        let html = "<div>\nhi\n</div>";
        assert_eq!(hard_breaks(html), html);
        // A list item's continuation line keeps its break.
        assert_eq!(hard_breaks("- one\n  more"), "- one  \n  more");
    }

    /// Finding 17: one 10 KiB web URL and 2 000 references to it would expand to about
    /// 20 MB. The rewrite stops at its budget: it never builds more than
    /// `MAX_REWRITE_OUTPUT` bytes and copies the URL only as often as fits.
    #[test]
    fn a_crafted_expansion_stops_at_the_budget() {
        let url = format!("https://e.org/{}", "u".repeat(10 * 1024));
        let note = format!("{}\n\n[a]: {url}", "[a] ".repeat(2_000));
        assert!(note.len() <= MAX_FORMATTED_NOTE);
        budget_probe::take();
        assert!(resolve_references(&note).is_none());
        let (peak, copies) = budget_probe::take();
        assert!(peak <= MAX_REWRITE_OUTPUT, "peak output {peak}");
        // The work done is bounded by construction: each copy costs the URL's length.
        assert!(
            copies <= MAX_REWRITE_OUTPUT / url.len() + 1,
            "{copies} copies"
        );
        // Plain text, shown whole (it fits the plain window).
        assert!(
            matches!(prepare_now(&note), Prepared::Plain { text, cut: false }
            if text.as_ref() == note)
        );
        // Within the input multiple too: a short note with a few long URLs is fine, a
        // short one with very many is plain text.
        let long = format!("https://e.org/{}", "v".repeat(2_000));
        let few = format!("[b] [b]\n\n[b]: {long}");
        assert!(resolve_references(&few).is_some());
        let many = format!("{}\n\n[b]: {long}", "[b] ".repeat(500));
        assert!(resolve_references(&many).is_none());
    }

    /// A note over `MAX_FORMATTED_NOTE` is plain text without being scanned.
    #[test]
    fn an_oversized_note_is_plain_text() {
        let note = "[a]\n\n[a]: https://e.org\n".repeat(MAX_FORMATTED_NOTE / 20);
        assert!(note.len() > MAX_FORMATTED_NOTE);
        budget_probe::take();
        let Prepared::Plain { text, cut } = prepare_now(&note) else {
            panic!("formatted");
        };
        assert_eq!(budget_probe::take(), (0, 0), "not rewritten");
        // Under the plain window: shown whole ("too large to format").
        assert!(!cut && text.as_ref() == note);
        let huge = note.repeat(super::MAX_PLAIN_SHOWN / note.len() + 1);
        let Prepared::Plain { text, cut } = prepare_now(&huge) else {
            panic!("formatted");
        };
        assert!(cut && text.len() <= super::MAX_PLAIN_SHOWN);
        assert!(huge.starts_with(text.as_ref()));
    }

    /// The formatted-note limits, by size: a note of exactly `MAX_FORMATTED_NOTE` bytes
    /// (one unit) is formatted, one byte more is plain text shown whole.
    #[test]
    fn the_formatted_limit_by_size() {
        use super::MAX_FORMATTED_NOTE as MAX;
        let at = "word ".repeat(MAX / 5) + &"x".repeat(MAX % 5);
        assert_eq!(at.len(), MAX);
        assert_eq!(super::layout_cost(&at), super::cost::PARAGRAPH);
        assert!(matches!(prepare_now(&at), Prepared::Markdown(_)));
        let over = format!("{at}y");
        assert!(matches!(
            prepare_now(&over),
            Prepared::Plain { cut: false, .. }
        ));
    }

    /// The formatted-note limit by layout cost, for each worst shape: a note weighing
    /// exactly `cost::BUDGET` is formatted, one tenth more is plain text, all well under
    /// the size cap. The cost is a parse and a walk (no clock).
    #[test]
    fn the_formatted_limit_by_cost() {
        use super::{MAX_FORMATTED_NOTE, cost, layout_cost};
        type Shape = (&'static str, fn(usize) -> String);
        let shapes: [Shape; 10] = [
            ("list", |n| "- item\n".repeat(n)),
            ("nested list", |n| {
                (0..n)
                    .map(|i| format!("{}- item\n", "  ".repeat(i % 6)))
                    .collect()
            }),
            ("table", |n| {
                format!("| a | b |\n|---|---|\n{}", "| 1 | 2 |\n".repeat(n))
            }),
            ("paragraphs", |n| "text\n\n".repeat(n)),
            ("links", |n| {
                format!("{}\n", "[x](https://e.org) ".repeat(n))
            }),
            ("bare URLs", |n| format!("{}\n", "https://e.org ".repeat(n))),
            ("headings", |n| "## h\n".repeat(n)),
            ("quotes", |n| "> q\n\n".repeat(n)),
            ("images", |n| {
                format!("{}\n", "![a](https://e.org/i.png) ".repeat(n))
            }),
            ("inline math", |n| format!("{}\n", "$x$ ".repeat(n))),
        ];
        let rendered = |s: &str| resolve_references(&hard_breaks(s)).unwrap();
        for (name, make) in shapes {
            // The most of the shape that fits, then rules (1 tenth each) up to the budget.
            let fits = |n: usize| layout_cost(&rendered(&make(n))) <= cost::BUDGET;
            let (mut n, mut hi) = (1, 2);
            while fits(hi) {
                n = hi;
                hi *= 2;
            }
            while hi - n > 1 {
                let mid = (n + hi) / 2;
                if fits(mid) {
                    n = mid;
                } else {
                    hi = mid;
                }
            }
            let base = make(n);
            let gap = cost::BUDGET - layout_cost(&rendered(&base));
            let at = format!("{base}\n\n{}", "***\n\n".repeat(gap as usize));
            let over = format!("{at}***\n");
            assert!(
                over.len() <= MAX_FORMATTED_NOTE,
                "{name}: under the size cap"
            );
            assert_eq!(layout_cost(&rendered(&at)), cost::BUDGET, "{name}");
            assert!(layout_cost(&rendered(&over)) > cost::BUDGET, "{name}");
            assert!(matches!(prepare_now(&at), Prepared::Markdown(_)), "{name}");
            assert!(
                matches!(prepare_now(&over), Prepared::Plain { cut: false, .. }),
                "{name}"
            );
        }
        // Text runs and line breaks inside a block weigh nothing; spans and code a little
        // and a lot.
        assert_eq!(
            layout_cost("a b\nc d  \ne\n"),
            cost::PARAGRAPH,
            "one paragraph"
        );
        assert_eq!(
            layout_cost("a *b* `c`\nd **e**\n"),
            cost::PARAGRAPH + 2 * cost::SPAN + cost::INLINE_CODE
        );
    }

    /// The shapes the first counter missed (review of package 2) are each weighed as an
    /// element: bare URLs and e-mail addresses (GFM autolinks), `<mailto:…>` autolinks,
    /// reference links and images whose definition is no web link (the rewrite leaves them
    /// as written), inline math, footnote references.
    #[test]
    fn every_element_the_renderer_draws_is_weighed() {
        use super::{cost, layout_cost};
        let element = cost::INLINE_ELEMENT;
        let p = cost::PARAGRAPH;
        for (case, note, extra) in [
            ("bare URL", "see https://e.org now", 0),
            ("e-mail", "write a@b.co now", 0),
            ("mailto autolink", "write <mailto:a@b.co> now", 0),
            // Its definition line is no paragraph (the parser hides it).
            ("non-web reference link", "[a][r]\n\n[r]: mailto:a@b.co", 0),
            (
                "non-web reference image",
                "![a][r]\n\n[r]: file:///x.png",
                0,
            ),
            ("inline math", "the $x^2$ term", 0),
            // The definition is a block of its own with its paragraph.
            (
                "footnote reference",
                "text[^1]\n\n[^1]: note",
                cost::FOOTNOTE_DEFINITION + p,
            ),
        ] {
            let rendered = resolve_references(&hard_breaks(note)).unwrap();
            assert_eq!(layout_cost(&rendered), p + element + extra, "{case}");
        }
        // 1 750 bare URLs in one paragraph (24 KiB): far over the budget, plain text.
        let urls = "https://e.org ".repeat(1_750);
        assert!(urls.len() <= super::MAX_FORMATTED_NOTE);
        assert!(matches!(
            prepare_now(&urls),
            Prepared::Plain { cut: false, .. }
        ));
    }

    /// Whether `note` takes the plain path, and how many parses that took.
    fn plain_and_parses(note: &str) -> (bool, usize) {
        let before = super::PARSES.with(std::cell::Cell::get);
        let plain = matches!(prepare_now(note), Prepared::Plain { .. });
        (plain, super::PARSES.with(std::cell::Cell::get) - before)
    }

    /// Review of the note-cost fix: nesting past `scan::MAX_DEPTH` goes plain WITHOUT the
    /// parser (quotes, lists by marker and indentation, mixes, indentation alone, tabs);
    /// at the limit it formats. The reviewer's hostile shapes (24 000-deep quote, 12 000
    /// nested list items) included.
    #[test]
    fn deep_nesting_goes_plain_without_parsing() {
        use super::scan::MAX_DEPTH as D;
        let quote = |d: usize| format!("{}x\n", "> ".repeat(d));
        let tight_quote = |d: usize| format!("{}x\n", ">".repeat(d));
        let list =
            |d: usize| -> String { (0..d).map(|i| format!("{}- x\n", "  ".repeat(i))).collect() };
        let mixed = |d: usize| format!("{}x\n", "> - ".repeat(d / 2));
        let indented = |d: usize| format!("- a\n\n{}b\n", " ".repeat(2 * d));
        let tabs = |d: usize| format!("- a\n\n{}b\n", "\t".repeat(d / 2));
        type Shape = (&'static str, fn(usize) -> String);
        let shapes: [Shape; 6] = [
            ("quote", quote),
            ("quote without spaces", tight_quote),
            ("list", list),
            ("mixed", mixed),
            ("indentation only", indented),
            ("tabs", tabs),
        ];
        for (name, make) in shapes {
            let (plain, parses) = plain_and_parses(&make(D + 2));
            assert!(plain && parses == 0, "{name}: over the limit, never parsed");
            let (plain, _) = plain_and_parses(&make(D));
            assert!(!plain, "{name}: at the limit, formatted");
        }
        for hostile in [quote(24_000), list(2_000), "- ".repeat(12_000)] {
            assert_eq!(plain_and_parses(&hostile), (true, 0));
        }
        // An ordinary note with a three-level list and a quote still formats.
        let ordinary = "- a\n  - b\n    - c\n\n> quoted *text*\n\nend";
        assert!(matches!(prepare_now(ordinary), Prepared::Markdown(_)));
    }

    /// Delimiter runs, brackets and wide rows past the `scan` limits go plain without the
    /// parser; at the limits they are parsed (and format).
    #[test]
    fn delimiters_brackets_and_wide_rows_go_plain_without_parsing() {
        use super::scan;
        for (name, over) in [
            ("12 000-long * run", "*".repeat(12_000)),
            (
                "delimiters in a paragraph",
                "*a".repeat(scan::PARAGRAPH_DELIMITERS + 1),
            ),
            (
                "delimiters in the note",
                format!("{}\n\n", "_a".repeat(100)).repeat(scan::NOTE_DELIMITERS / 100 + 1),
            ),
            ("backticks", "`a".repeat(scan::PARAGRAPH_DELIMITERS + 1)),
            (
                "brackets in a paragraph",
                "[".repeat(scan::PARAGRAPH_BRACKETS + 1),
            ),
            (
                "brackets in the note",
                format!("{}\n\n", "[".repeat(500)).repeat(scan::NOTE_BRACKETS / 500 + 1),
            ),
            ("a wide row", format!("{}|", "| a ".repeat(scan::ROW_PIPES))),
        ] {
            assert_eq!(plain_and_parses(&over), (true, 0), "{name}");
        }
        for (name, at) in [
            ("delimiters", "*a".repeat(scan::PARAGRAPH_DELIMITERS)),
            ("brackets", "[".repeat(scan::PARAGRAPH_BRACKETS)),
            ("row", "| a ".repeat(scan::ROW_PIPES)),
        ] {
            assert_eq!(plain_and_parses(&at), (false, 1), "{name}");
        }
        // Fenced code is text to the parser: its delimiters do not count.
        let code = format!("```\n{}\n```\n", "snake_case_name ".repeat(400));
        assert!(matches!(prepare_now(&code), Prepared::Markdown(_)));
    }

    /// Cells and nesting are weighed: a row by its cells, a block by its depth; a wide
    /// table of plain cells over the budget goes plain.
    #[test]
    fn cells_and_nesting_are_weighed() {
        use super::{cost, layout_cost};
        let row = |cells: usize| {
            layout_cost(&format!(
                "{}|\n{}|",
                "| a ".repeat(cells),
                "|---".repeat(cells)
            ))
        };
        // Header row: TABLE + TABLE_ROW + cells.
        assert_eq!(row(4), cost::TABLE + cost::TABLE_ROW + 4 * cost::TABLE_CELL);
        assert_eq!(row(30) - row(4), 26 * cost::TABLE_CELL);
        let deep = |d: usize| layout_cost(&format!("{}x\n", "> ".repeat(d)));
        assert!(
            deep(10) > deep(1) + 9 * 9 * cost::NESTING / 2,
            "nesting weighs"
        );
        // 31 plain cells a row, rows until past the budget.
        let rows = cost::BUDGET as usize / (cost::TABLE_ROW + 31 * cost::TABLE_CELL) as usize + 1;
        let wide = format!(
            "{}|\n{}|\n{}",
            "| a ".repeat(31),
            "|---".repeat(31),
            format!("{}|\n", "| 1 ".repeat(31)).repeat(rows)
        );
        assert!(wide.len() <= super::MAX_FORMATTED_NOTE);
        assert!(matches!(
            prepare_now(&wide),
            Prepared::Plain { cut: false, .. }
        ));
    }

    /// The main-thread half of `prepare` for `note`: whether it is final plain text, and the
    /// parses it ran.
    fn ready_plain(note: &str) -> (bool, usize) {
        let before = super::PARSES.with(std::cell::Cell::get);
        let plain = matches!(
            super::prepare(note),
            super::NotePrep::Ready(Prepared::Plain { .. })
        );
        (plain, super::PARSES.with(std::cell::Cell::get) - before)
    }

    /// Review 3: CR-only line endings and nested footnote definitions no longer pass the
    /// pre-scan: lines are normalised once before every pass (the parser breaks lines on
    /// `\r\n` and a lone `\r`, nothing else), and `[^x]:` counts as a container.
    #[test]
    fn cr_lines_and_footnote_nesting_go_plain_without_parsing() {
        for (name, note) in [
            ("CR deep quote", format!("x\r{}y\r", ">".repeat(24_000))),
            ("CR deep list", format!("x\r{}y\r", "- ".repeat(12_000))),
            ("CRLF deep quote", format!("x\r\n{}y\r\n", "> ".repeat(40))),
            (
                "nested footnotes",
                format!("{}x\n\n", "[^a]: ".repeat(999)).repeat(4),
            ),
            (
                "footnotes at depth 33",
                format!("{}x\n", "[^a]: ".repeat(33)),
            ),
        ] {
            assert_eq!(ready_plain(&note), (true, 0), "{name}");
        }
        // At the depth limit, footnotes are parsed (and format).
        let at = format!("{}x\n", "[^a]: ".repeat(super::scan::MAX_DEPTH));
        assert_eq!(
            super::prescan(&at).map(|s| s.depth),
            Some(super::scan::MAX_DEPTH)
        );
        // The view and Copy: the normalised text is what is shown; the stored note is
        // untouched (Copy reads the field).
        assert_eq!(super::normalize_lines("a\rb\r\nc"), "a\nb\nc");
    }

    /// A note whose (injected) parse time passes its budget is plain text with the notice,
    /// even under the weight budget: 5 ms for text the view parses on the main thread (at
    /// most `VIEW_SYNC_PARSE_MAX` bytes), 60 ms above it.
    #[test]
    fn a_slow_parse_ends_plain_with_the_notice() {
        use super::{BACKGROUND_PARSE_BUDGET, SYNC_PARSE_BUDGET, VIEW_SYNC_PARSE_MAX};
        use std::time::Duration;
        let with_time = |note: &str, took: Duration| {
            super::FAKE_PARSE_TIME.with(|t| t.set(Some(took)));
            let shown = prepare_now(note);
            super::FAKE_PARSE_TIME.with(|t| t.set(None));
            shown
        };
        let ms = Duration::from_millis(1);
        let small = "- item with *some* text\n".repeat(100);
        let large = "- item with *some* text\n".repeat(400);
        let len = |n: &str| resolve_references(&hard_breaks(n)).unwrap().len();
        assert!(len(&small) <= VIEW_SYNC_PARSE_MAX && len(&large) > VIEW_SYNC_PARSE_MAX);
        for (note, budget) in [
            (&small, SYNC_PARSE_BUDGET),
            (&large, BACKGROUND_PARSE_BUDGET),
        ] {
            assert!(matches!(with_time(note, budget), Prepared::Markdown(_)));
            assert!(matches!(
                with_time(note, budget + ms),
                Prepared::Plain { cut: false, .. }
            ));
        }
    }

    /// `VIEW_SYNC_PARSE_MAX` mirrors a private constant of gpui-base 0.8.1: this fails when
    /// gpui-base is updated, so the mirror is checked against the new source.
    #[test]
    fn view_parse_threshold_is_gpui_base_0_8_1s() {
        let lock =
            std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.lock"))
                .expect("the workspace Cargo.lock");
        let entry = lock
            .split("[[package]]")
            .find(|p| p.contains("name = \"gpui-base\""))
            .expect("gpui-base in Cargo.lock");
        assert!(
            entry.contains("version = \"0.8.1\""),
            "gpui-base changed: re-check MAX_SYNC_FULL_REPLACE_BYTES in its text/state.rs"
        );
        assert_eq!(super::VIEW_SYNC_PARSE_MAX, 4 * 1024);
    }

    /// The fast path's limits: each just over its limit goes to the background (pending),
    /// at the limit it is formatted at once.
    #[test]
    fn the_fast_path_limits() {
        use super::{NotePrep, fast, prepare};
        let at_once = |note: &str| matches!(prepare(note), NotePrep::Ready(Prepared::Markdown(_)));
        let row = |cells: usize| format!("{}|\n", "| a ".repeat(cells));
        type Case = (&'static str, String, String);
        let cases: [Case; 5] = [
            (
                "lines",
                "- item\n".repeat(fast::MAX_LINES),
                "- item\n".repeat(fast::MAX_LINES + 1),
            ),
            (
                "table lines",
                row(3).repeat(fast::MAX_TABLE_LINES),
                row(3).repeat(fast::MAX_TABLE_LINES + 1),
            ),
            ("pipes", row(fast::MAX_PIPES - 1), row(fast::MAX_PIPES)),
            (
                "delimiters in the note",
                format!("{}\n\n", "*a".repeat(16)).repeat(fast::MAX_ALL_DELIMITERS / 16),
                format!("{}\n\n", "*a".repeat(16)).repeat(fast::MAX_ALL_DELIMITERS / 16 + 1),
            ),
            (
                "bytes",
                "word ".repeat(fast::MAX_BYTES / 5),
                "word ".repeat(fast::MAX_BYTES / 5 + 1),
            ),
        ];
        for (name, at, over) in cases {
            assert!(at_once(&at), "{name}: at the limit, at once");
            assert!(!at_once(&over), "{name}: over it, not at once");
        }
    }

    /// The background note parser (owner decision on review 3): one parse at a time,
    /// newest waiting note next, results dropped after a lock, small notes at once.
    mod background {
        use gpui::TestAppContext;
        use vault_core::{Field, FieldKind, SecretString, Uuid};

        use super::super::{PARSES, prepare};
        use crate::state::{PreparedNote, cached_note, field_cache_test as caches};

        fn note(text: String) -> (Uuid, Field) {
            (
                Uuid::new_v4(),
                Field::new("notes", FieldKind::Notes, SecretString::new(text), 1),
            )
        }

        fn shown(item: Uuid, field: &Field, cx: &mut TestAppContext) -> PreparedNote {
            cx.update(|cx| cached_note(item, field, prepare, cx))
        }

        /// Prose with some emphasis and short lists, under the weight budget.
        fn ordinary(kib: usize) -> String {
            let unit = "A paragraph of ordinary note text with **bold** words in it.\n\n\
                        - first item\n- second item\n\n";
            let note = unit.repeat(kib * 1024 / unit.len());
            assert!(super::super::layout_cost(&note) <= super::super::cost::BUDGET);
            note
        }

        /// An ordinary 10 KiB note: pending (plain, no notice) at first, formatted once
        /// its background parse returned; nothing parsed on the main thread.
        #[gpui::test]
        fn an_ordinary_note_is_pending_then_formatted(cx: &mut TestAppContext) {
            let (item, field) = note(ordinary(10));
            let before = PARSES.with(std::cell::Cell::get);
            assert!(matches!(
                shown(item, &field, cx),
                PreparedNote::Pending { .. }
            ));
            assert_eq!(
                PARSES.with(std::cell::Cell::get),
                before,
                "not on the main thread"
            );
            assert_eq!(caches::note_parser(), (true, 0));
            cx.run_until_parked();
            assert!(matches!(shown(item, &field, cx), PreparedNote::Markdown(_)));
            assert_eq!(caches::note_parser(), (false, 0));
        }

        /// A small, trivially safe note is formatted at once, never pending.
        #[gpui::test]
        fn a_small_note_formats_synchronously(cx: &mut TestAppContext) {
            let (item, field) = note("Door code\n\n- front\n- back\n".into());
            assert!(matches!(shown(item, &field, cx), PreparedNote::Markdown(_)));
            assert_eq!(caches::note_parser(), (false, 0));
        }

        /// While one parse runs (a runaway, say), the next note waits; it is parsed when
        /// the worker is free, the newest waiting note first.
        #[gpui::test]
        fn a_second_note_waits_for_the_running_parse(cx: &mut TestAppContext) {
            let (a, fa) = note(ordinary(10));
            let (b, fb) = note(ordinary(12));
            let (c, fc) = note(ordinary(14));
            assert!(matches!(shown(a, &fa, cx), PreparedNote::Pending { .. }));
            assert!(matches!(shown(b, &fb, cx), PreparedNote::Pending { .. }));
            assert!(matches!(shown(c, &fc, cx), PreparedNote::Pending { .. }));
            assert_eq!(caches::note_parser(), (true, 2), "one running, two waiting");
            cx.run_until_parked();
            for (item, field) in [(a, &fa), (b, &fb), (c, &fc)] {
                assert!(matches!(shown(item, field, cx), PreparedNote::Markdown(_)));
            }
            assert_eq!(caches::note_parser(), (false, 0));
        }

        /// A pending note edited twice quickly (while another parse holds the worker):
        /// only its final version is parsed, the earlier ones' waiting jobs and entries go,
        /// and nothing is queued afterwards.
        #[gpui::test]
        fn only_the_final_version_of_an_edited_note_is_parsed(cx: &mut TestAppContext) {
            let (busy, fbusy) = note(ordinary(10));
            shown(busy, &fbusy, cx);
            assert_eq!(caches::note_parser(), (true, 0), "the worker is busy");
            let (item, mut field) = note(ordinary(10));
            shown(item, &field, cx);
            for edit in 0..2u64 {
                field.value = SecretString::new(ordinary(11 + edit as usize));
                field.modified_at += 1;
                shown(item, &field, cx);
            }
            assert_eq!(
                caches::note_parser(),
                (true, 1),
                "only the final version waits"
            );
            let before = PARSES.with(std::cell::Cell::get);
            cx.run_until_parked();
            assert_eq!(
                PARSES.with(std::cell::Cell::get) - before,
                2,
                "the busy note's parse and the final version's, nothing else"
            );
            assert_eq!(caches::note_parser(), (false, 0));
            assert!(matches!(shown(item, &field, cx), PreparedNote::Markdown(_)));
            assert_eq!(
                caches::cached_notes(),
                2,
                "the busy note and the final version"
            );
        }

        /// A lock while a parse is pending: nothing stays cached or queued, and the
        /// worker's late result is dropped.
        #[gpui::test]
        fn a_lock_drops_pending_notes_and_late_results(cx: &mut TestAppContext) {
            let (a, fa) = note(ordinary(10));
            let (b, fb) = note(ordinary(12));
            shown(a, &fa, cx);
            shown(b, &fb, cx);
            assert_eq!(caches::note_parser(), (true, 1));
            caches::clear();
            assert_eq!(caches::cached_notes(), 0);
            assert_eq!(
                caches::note_parser(),
                (true, 0),
                "the running parse finishes alone"
            );
            cx.run_until_parked();
            assert_eq!(caches::cached_notes(), 0, "its result was dropped");
            assert_eq!(caches::note_parser(), (false, 0));
        }
    }

    /// The options the cost is parsed with recognise what the view's parser does (gpui-base
    /// 0.8.1: GFM, inline and block math, no frontmatter, no MDX): each construct yields
    /// its node kind, so an upstream change of options shows up here.
    #[test]
    fn parse_options_match_the_view() {
        use markdown::mdast::Node;
        let doc = "| a |\n|---|\n| 1 |\n\n~~gone~~ https://e.org a@b.co\n\n- [x] task\n\n\
                   text[^1] and $x$\n\n$$\ny\n$$\n\n[^1]: note\n\n---\ntitle: no\n---\n";
        let root = markdown::to_mdast(doc, &super::parse_options()).unwrap();
        let mut kinds = Vec::new();
        let mut stack = vec![&root];
        while let Some(node) = stack.pop() {
            kinds.push(match node {
                Node::Table(_) => "table",
                Node::Delete(_) => "delete",
                Node::Link(_) => "link",
                Node::ListItem(l) if l.checked.is_some() => "task",
                Node::FootnoteReference(_) => "footnote reference",
                Node::FootnoteDefinition(_) => "footnote definition",
                Node::InlineMath(_) => "inline math",
                Node::Math(_) => "math",
                Node::Yaml(_) => "frontmatter",
                _ => "",
            });
            stack.extend(node.children().into_iter().flatten());
        }
        for kind in [
            "table",
            "delete",
            "link",
            "task",
            "footnote reference",
            "footnote definition",
            "inline math",
            "math",
        ] {
            assert!(kinds.contains(&kind), "{kind}");
        }
        assert_eq!(
            kinds.iter().filter(|k| **k == "link").count(),
            2,
            "a bare URL and an e-mail address"
        );
        assert!(!kinds.contains(&"frontmatter"), "no frontmatter");
    }

    /// The plain window: whole when short; cut on a character boundary (a 4-byte
    /// character straddling the limit is left out whole), at the last line break in the
    /// final 4 KiB when there is one.
    #[test]
    fn the_plain_window_cuts_on_a_character_boundary_or_a_line_break() {
        use super::{MAX_PLAIN_SHOWN as MAX, plain_window};
        assert_eq!(plain_window("short"), ("short", false));
        let exact = "a".repeat(MAX);
        assert_eq!(plain_window(&exact), (exact.as_str(), false));
        // "😀" (4 bytes) starts 2 bytes before the limit: no line break anywhere.
        let straddle = format!("{}😀{}", "a".repeat(MAX - 2), "b".repeat(100));
        let (shown, cut) = plain_window(&straddle);
        assert!(cut);
        assert_eq!(shown.len(), MAX - 2);
        assert!(shown.bytes().all(|b| b == b'a'));
        // A line break 1 000 bytes before the limit is preferred (CR of CRLF dropped).
        let lines = format!("{}\r\n{}", "x".repeat(MAX - 1_000), "y".repeat(5_000));
        assert_eq!(
            plain_window(&lines),
            ("x".repeat(MAX - 1_000).as_str(), true)
        );
        // One further back than 4 KiB is not: the cut is at the limit.
        let far = format!("{}\n{}", "x".repeat(MAX - 5_000), "y".repeat(10_000));
        assert_eq!(plain_window(&far).0.len(), MAX);
    }

    /// An ordinary note renders exactly as before: the hard breaks, then the rewrite.
    #[test]
    fn a_normal_note_is_formatted_as_before() {
        let note = "PIN 1234\nDoor 5678\n\nSee [docs] and [the site][s].\n\n\
                    [docs]: https://docs.example.org\n[s]: https://example.org \"Site\"";
        let Prepared::Markdown(m) = prepare_now(note) else {
            panic!("plain");
        };
        assert_eq!(
            m.as_ref(),
            "PIN 1234  \nDoor 5678\n\nSee [docs](https://docs.example.org) and \
             [the site](https://example.org).\n\n\
             [docs]: https://docs.example.org  \n[s]: https://example.org \"Site\""
        );
    }
}
