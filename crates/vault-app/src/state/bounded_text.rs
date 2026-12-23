//! Display text bounded for the UI: file names from disk and error text cleaned of control,
//! bidi and invisible characters, absolute paths cut to their final component, and length
//! caps (security review L-11, L-36, L-53, I-17).

use std::path::Path;

use crate::text;

/// Longest disk-derived file name shown in a toast or title, in characters.
pub const DISK_NAME_MAX: usize = 60;

/// A file name from disk (backup, export target) made safe for a toast or a
/// window title: the final path component only, never the full path, with control, bidi
/// and invisible format characters replaced and cut to [`DISK_NAME_MAX`] (security review
/// 2026-11-26 L-11). Every disk-derived name in UI text goes through this.
pub fn disk_name(path: &Path) -> String {
    path.file_name().map_or_else(
        || "unnamed".into(),
        |n| text::sanitize_line(&n.to_string_lossy(), DISK_NAME_MAX),
    )
}

/// Longest error text shown in a toast, a strip or the status line, in characters.
pub const ERROR_TEXT_MAX: usize = 200;

/// Longest free error text in a toast that can name a file from disk anywhere in it (a
/// sync error, the save error in the lock toast), in characters: [`DISK_NAME_MAX`]
/// (security review 2026-12-04 L-53). The status line keeps [`ERROR_TEXT_MAX`].
pub const TOAST_DETAIL_MAX: usize = DISK_NAME_MAX;

/// [`error_text`] output cut to [`TOAST_DETAIL_MAX`] for a toast.
pub fn toast_detail(clean: &str) -> String {
    text::truncate(clean, TOAST_DETAIL_MAX)
}

/// Bytes of an error's `Display` output read at most before it is cleaned and cut: a
/// `Malformed` error can be megabytes long (security review 2026-11-28 I-17).
const ERROR_READ_MAX: usize = 4096;

/// Error text from vault-core, vault-sync or the system made safe for a toast, a strip,
/// the status line or an inline error (security review 2026-11-28 L-36): such text can
/// carry file names an attacker chose (any `vault*.bin` in the package) and data from a
/// malformed file. Control, bidi and invisible format characters are replaced as
/// [`disk_name`] does, every absolute path is cut to its final component, and the whole
/// is cut to [`ERROR_TEXT_MAX`] characters with an ellipsis. Every error-derived text in
/// UI goes through this; text built from a known path uses [`disk_name`].
pub fn error_text(error: impl std::fmt::Display) -> String {
    use std::fmt::Write as _;
    let mut raw = BoundedText(String::new());
    // Err only when the cap is reached: the text read so far is kept.
    let _ = write!(raw, "{error}");
    let clean = text::sanitize_line(&raw.0, usize::MAX);
    text::truncate(&final_components(&clean), ERROR_TEXT_MAX)
}

/// A `fmt::Write` sink that keeps the first [`ERROR_READ_MAX`] bytes (whole characters)
/// and then refuses more, which stops the formatting.
struct BoundedText(String);

impl std::fmt::Write for BoundedText {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        let room = ERROR_READ_MAX - self.0.len();
        if s.len() <= room {
            self.0.push_str(s);
            return Ok(());
        }
        let mut end = room;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        self.0.push_str(&s[..end]);
        Err(std::fmt::Error)
    }
}

/// `s` with every absolute path cut to its final component. A path is a `/`, a `~/` or a
/// `file:///` URL at the start of the text or after a space, quote, bracket, `=` or
/// replaced character. It ends at [`path_end`]; within that span the prefix and every
/// folder go, and the text after it is kept as it is, so an error's cause stays readable
/// (`Input/output error`, `read/write`, dates). A folder name holding `": "` or a dotted
/// word followed by a space ends the span early, so its tail can show: never more than
/// the final component of the recognised path, and the overall cap bounds it.
fn final_components(s: &str) -> String {
    let opens = |i: usize| {
        s[..i]
            .chars()
            .next_back()
            .is_none_or(|p| p.is_whitespace() || "\"'([<=\u{201c}\u{2018}\u{fffd}".contains(p))
    };
    // (where the removed prefix starts, the path's root `/`)
    let starts: Vec<(usize, usize)> = s
        .char_indices()
        .filter_map(|(i, c)| {
            let rest = &s[i..];
            let root = match c {
                '/' => i,
                '~' if rest.starts_with("~/") => i + 1,
                'f' | 'F'
                    if rest
                        .get(..8)
                        .is_some_and(|p| p.eq_ignore_ascii_case("file:///")) =>
                {
                    i + 7
                }
                _ => return None,
            };
            opens(i).then_some((i, root))
        })
        .collect();
    let mut out = String::with_capacity(s.len());
    let mut copied = 0;
    for (k, &(from, root)) in starts.iter().enumerate() {
        let limit = starts.get(k + 1).map_or(s.len(), |&(next, _)| next);
        let path = &s[root..path_end(s, root, limit)];
        let Some(mut cut) = path.rfind('/') else {
            continue;
        };
        // A trailing slash names the folder before it.
        if path[cut + 1..]
            .chars()
            .next()
            .is_none_or(|c| c.is_whitespace() || ":\"')]>\u{201d}\u{2019}".contains(c))
        {
            match path[..cut].rfind('/') {
                Some(prev) => cut = prev,
                None if root > from => {}
                None => continue,
            }
        }
        out.push_str(&s[copied..from]);
        copied = root + cut + 1;
    }
    out.push_str(&s[copied..]);
    out
}

/// Where the path starting at `root` ends, at most `limit`: the first `": "` (the usual
/// separator before an error's cause), or the first whitespace after a component that
/// holds a `.` (a file name: `vault 2.bin is too large`), whichever comes first.
fn path_end(s: &str, root: usize, limit: usize) -> usize {
    let span = &s[root..limit];
    let mut dotted = false;
    for (i, c) in span.char_indices() {
        match c {
            ':' if span[i + 1..].starts_with(' ') => return root + i,
            '/' => dotted = false,
            '.' => dotted = true,
            c if c.is_whitespace() && dotted => return root + i,
            _ => {}
        }
    }
    limit
}
