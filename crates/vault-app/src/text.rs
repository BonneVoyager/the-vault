//! Display formatting: relative times, dates, TOTP grouping, card masking.

use std::time::{SystemTime, UNIX_EPOCH};

/// Wall-clock now in Unix milliseconds (the core never reads a clock).
pub fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// "just now", "5m ago", "2h ago", "3d ago", else the UTC date.
pub fn relative(now_ms: u64, then_ms: u64) -> String {
    let secs = now_ms.saturating_sub(then_ms) / 1000;
    match secs {
        0..60 => "just now".to_owned(),
        60..3600 => format!("{}m ago", secs / 60),
        3600..86_400 => format!("{}h ago", secs / 3600),
        86_400..2_592_000 => format!("{}d ago", secs / 86_400),
        _ => date(then_ms),
    }
}

/// `YYYY-MM-DD` (UTC) for Unix milliseconds.
pub fn date(ms: u64) -> String {
    // Howard Hinnant's civil_from_days.
    let days = i64::try_from(ms / 86_400_000).unwrap_or(0);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

/// Last path component for messages, or the whole path if there is none.
pub fn file_name(path: &std::path::Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string())
}

/// `YYYY-MM-DD HH:MM UTC` for a `SystemTime` (backup list, last saved).
pub fn date_time(t: SystemTime) -> String {
    format!("{} UTC", date_time_short(t))
}

/// [`date_time`] without the " UTC" (the unlock card's restore list, whose heading says
/// the times are UTC).
pub fn date_time_short(t: SystemTime) -> String {
    let ms = t
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    let mins = (ms / 60_000) % (24 * 60);
    format!("{} {:02}:{:02}", date(ms), mins / 60, mins % 60)
}

/// "512 B", "12.3 KB", "4.1 MB" (decimal units, like Finder).
pub fn file_size(bytes: u64) -> String {
    match bytes {
        0..1000 => format!("{bytes} B"),
        1000..1_000_000 => format!("{:.1} KB", bytes as f64 / 1e3),
        _ => format!("{:.1} MB", bytes as f64 / 1e6),
    }
}

/// "482193" → "482 193"; 8 digits → "1234 5678"; 7 → "123 4567".
pub fn group_code(code: &str) -> String {
    let split = code.len() / 2;
    if code.len() < 6 || !code.is_char_boundary(split) {
        return code.to_owned();
    }
    format!("{} {}", &code[..split], &code[split..])
}

/// Last four digits of a card number, ignoring spaces and dashes.
pub fn last4(number: &str) -> Option<String> {
    // Only the tail is read: a crafted multi-MiB value costs no more than a real number.
    let mut from = number.len().saturating_sub(LAST4_TAIL);
    while !number.is_char_boundary(from) {
        from += 1;
    }
    let digits: Vec<char> = number[from..]
        .chars()
        .filter(char::is_ascii_digit)
        .collect();
    (digits.len() >= 4).then(|| digits[digits.len() - 4..].iter().collect())
}

/// Bytes at the end of a card number [`last4`] reads.
const LAST4_TAIL: usize = 1024;

/// `•••• •••• •••• 4242`, or plain dots if the number is too short.
pub fn mask_card(number: &str) -> String {
    match last4(number) {
        Some(l) => format!("•••• •••• •••• {l}"),
        None => DOTS.to_owned(),
    }
}

/// Fixed-length mask so the dots do not leak a password's length.
pub const DOTS: &str = "••••••••••";

/// `s` with its first character upper-cased ("username" → "Username"); the rest is
/// untouched ("first name" → "First name", "iCloud" → "ICloud"). For field-name display
/// and template names; stored names are never rewritten with it.
pub fn capitalize_first(s: &str) -> String {
    let mut chars = s.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => String::new(),
    }
}

/// At most `max` characters, with an ellipsis when cut.
pub fn truncate(s: &str, max: usize) -> String {
    match s.char_indices().nth(max) {
        Some((i, _)) => format!("{}…", &s[..i]),
        None => s.to_owned(),
    }
}

/// An untrusted name (a file name from disk) made safe for one line of UI text: control,
/// bidi and invisible format characters (the CLI's `sanitize_line` set) become U+FFFD, then
/// at most `max` characters with an ellipsis when cut.
pub fn sanitize_line(s: &str, max: usize) -> String {
    sanitize(s, max, false)
}

/// An item title for display (security review 2026-12-22 L-68): [`sanitize_label`] with
/// no cut of its own (the rows and the header cut at their width). Display only: the
/// editor, search and copies use the stored title.
pub fn item_title(title: &str) -> String {
    sanitize_label(title, usize::MAX)
}

/// A tag for display, `#` and the tag (security review 2026-12-23 L-75): [`sanitize_label`],
/// cut at `max` characters, so a tag holding bidi, control or invisible characters can
/// neither reorder, hide nor break its text and two tags that differ only by one stay
/// distinguishable. Display only: filtering, matching and saving use the stored tag.
pub fn tag_label(tag: &str, max: usize) -> String {
    format!("#{}", sanitize_label(tag, max))
}

/// A stored attachment name (or the file name of one being added) for display (security
/// review 2026-12-11 I-41): [`sanitize_line`] with no cut of its own; the rows cut with an
/// ellipsis at their width.
pub fn attachment_name(name: &str) -> String {
    sanitize_line(name, usize::MAX)
}

/// [`sanitize_line`] for a field or section label: the same set becomes U+FFFD except
/// the zero-width non-joiner and joiner (U+200C, U+200D), shaping characters that
/// Persian, Indic and emoji names need and that cannot reorder or hide text.
pub fn sanitize_label(s: &str, max: usize) -> String {
    sanitize(s, max, true)
}

fn sanitize(s: &str, max: usize, keep_joiners: bool) -> String {
    let clean: String = s
        .chars()
        .map(|c| match c {
            '\u{200c}' | '\u{200d}' if keep_joiners => c,
            c if unsafe_in_line(c) => '\u{fffd}',
            c => c,
        })
        .collect();
    truncate(&clean, max)
}

/// Control, bidi and invisible format characters: the CLI's `sanitize_line` set.
fn unsafe_in_line(c: char) -> bool {
    matches!(c,
        '\u{0}'..='\u{1f}'
        | '\u{7f}'
        | '\u{80}'..='\u{9f}'
        | '\u{61c}'
        | '\u{180e}'
        | '\u{200b}'..='\u{200f}'
        | '\u{2028}'..='\u{202e}'
        | '\u{2060}'..='\u{2064}'
        | '\u{2066}'..='\u{2069}'
        | '\u{206a}'..='\u{206f}'
        | '\u{feff}'
        | '\u{fff9}'..='\u{fffb}')
}

/// The other format characters (Unicode general category Cf) [`unsafe_in_line`] leaves,
/// and U+FFFD itself: none belongs in a file name.
fn unsafe_in_file_name(c: char) -> bool {
    unsafe_in_line(c)
        || matches!(c,
            '\u{ad}'
            | '\u{600}'..='\u{605}'
            | '\u{6dd}'
            | '\u{70f}'
            | '\u{890}'..='\u{891}'
            | '\u{8e2}'
            | '\u{fffd}'
            | '\u{110bd}'
            | '\u{110cd}'
            | '\u{13430}'..='\u{1343f}'
            | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}'
            | '\u{e0001}'
            | '\u{e0020}'..='\u{e007f}')
}

/// Code points that render blank or not at all (security review 2026-12-11 L-61): a run of
/// them can push a name's real extension out of view in the save panel. Every
/// `Default_Ignorable_Code_Point` range of Unicode 15.1 (`DerivedCoreProperties.txt`:
/// 00AD, 034F, 061C, 115F..1160, 17B4..17B5, 180B..180F, 200B..200F, 202A..202E,
/// 2060..206F, 3164, FE00..FE0F, FEFF, FFA0, FFF0..FFF8, 1BCA0..1BCA3, 1D173..1D17A,
/// E0000..E0FFF, which covers the tag characters E0000..E007F and the variation selectors
/// E0100..E01EF), plus U+2800 BRAILLE PATTERN BLANK, which is not default-ignorable but
/// draws as an empty cell. Whitespace is collapsed separately.
fn blank_in_file_name(c: char) -> bool {
    matches!(c,
        '\u{ad}'
        | '\u{34f}'
        | '\u{61c}'
        | '\u{115f}'..='\u{1160}'
        | '\u{17b4}'..='\u{17b5}'
        | '\u{180b}'..='\u{180f}'
        | '\u{200b}'..='\u{200f}'
        | '\u{202a}'..='\u{202e}'
        | '\u{2060}'..='\u{206f}'
        | '\u{2800}'
        | '\u{3164}'
        | '\u{fe00}'..='\u{fe0f}'
        | '\u{feff}'
        | '\u{ffa0}'
        | '\u{fff0}'..='\u{fff8}'
        | '\u{1bca0}'..='\u{1bca3}'
        | '\u{1d173}'..='\u{1d17a}'
        | '\u{e0000}'..='\u{e0fff}')
}

/// Longest file name macOS takes, in UTF-8 bytes.
pub const FILE_NAME_MAX_BYTES: usize = 255;

/// Used when nothing of a suggested file name is left.
pub const FILE_NAME_FALLBACK: &str = "attachment";

/// An untrusted name (an attachment's, a vault's) as the name a save panel suggests
/// (04 §3b caller duties, finding 54): the part after the last `/`, without control, NUL,
/// bidi and other format characters, and without the code points that render blank
/// ([`blank_in_file_name`]; stripped, never replaced; the zero-width joiners go too, as
/// before: a file name needs no shaping hint and an emoji sequence stays visible as its
/// parts); every run of whitespace of any Unicode kind becomes one ASCII space, and the
/// ends are trimmed, so no padding can push the extension out of view; `.` and `..` read
/// as empty; at most [`FILE_NAME_MAX_BYTES`] bytes, cut on a character boundary and keeping
/// a short extension when there is one; [`FILE_NAME_FALLBACK`] when empty.
pub fn suggested_file_name(name: &str) -> String {
    let leaf = name.rsplit('/').next().unwrap_or("");
    let mut clean = String::with_capacity(leaf.len());
    for c in leaf
        .chars()
        .filter(|&c| !unsafe_in_file_name(c) && !blank_in_file_name(c))
    {
        if c.is_whitespace() {
            if !clean.ends_with(' ') {
                clean.push(' ');
            }
        } else {
            clean.push(c);
        }
    }
    let clean = clean.trim();
    if clean.is_empty() || clean == "." || clean == ".." {
        return FILE_NAME_FALLBACK.to_owned();
    }
    // Only an extension left (".terminal"): not a hidden dot-file, the fallback stem with
    // the extension kept.
    if let Some(ext) = clean.strip_prefix('.')
        && !ext.is_empty()
        && !ext.contains('.')
    {
        return suggested_file_name(&format!("{FILE_NAME_FALLBACK}.{ext}"));
    }
    if clean.len() <= FILE_NAME_MAX_BYTES {
        return clean.to_owned();
    }
    let cut = |s: &str, max: usize| -> String {
        let mut end = max.min(s.len());
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s[..end].to_owned()
    };
    match clean.rsplit_once('.') {
        // An extension of up to 16 bytes after a non-empty stem is kept whole.
        Some((stem, ext)) if !stem.is_empty() && !ext.is_empty() && ext.len() <= 16 => {
            let stem = cut(stem, FILE_NAME_MAX_BYTES - ext.len() - 1);
            format!("{}.{ext}", stem.trim_end())
        }
        _ => cut(clean, FILE_NAME_MAX_BYTES),
    }
}

/// First 8 hex digits of a device id.
pub fn short_id(id: vault_core::Uuid) -> String {
    id.simple().to_string()[..8].to_owned()
}

/// A URL the browser may open: `http`/`https` as-is, no scheme gets `https://`.
///
/// Every other scheme (`file:`, `smb:`, `javascript:`, app deep links) returns `None`,
/// so a crafted item cannot launch local files or other apps.
pub fn browser_url(raw: &str) -> Option<String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    match scheme_of(raw) {
        Some(s) if s.eq_ignore_ascii_case("http") || s.eq_ignore_ascii_case("https") => {
            openable(raw)
        }
        Some(_) => None,
        None => openable(&format!("https://{raw}")),
    }
}

/// Security review 2026-12-22 L-69: `url` (http or https) only in a form macOS's URL
/// parser accepts, since gpui logs a URL it cannot parse whole. Conservative, by hand:
/// `scheme://`, then an authority of optional user info (unreserved, sub-delims, `:`,
/// `%XX`), a non-empty host (ASCII letters, digits, `-._~`, or a bracketed IPv6 literal
/// of hex digits, `:` and `.`) and an optional port of 1–5 digits. Anywhere: no
/// whitespace, control, bidi or invisible format character, and every `%` starts a valid
/// escape. In the path, query and fragment, other characters RFC 3986 does not allow
/// there (non-ASCII, `"<>\^`{|}[]`, a second `#`) are percent-encoded as UTF-8.
fn openable(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once(':')?;
    let rest = rest.strip_prefix("//")?;
    let (authority, tail) = rest.split_at(rest.find(['/', '?', '#']).unwrap_or(rest.len()));
    if !valid_authority(authority) {
        return None;
    }
    let mut out = format!("{scheme}://{authority}");
    let (mut fragment, mut chars) = (false, tail.chars());
    while let Some(c) = chars.next() {
        match c {
            c if c.is_whitespace() || unsafe_in_line(c) => return None,
            '%' => {
                let hex: String = chars.by_ref().take(2).collect();
                if hex.len() != 2 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return None;
                }
                out.push('%');
                out.push_str(&hex);
            }
            '#' if !fragment => {
                fragment = true;
                out.push('#');
            }
            c if c != '#' && c.is_ascii() && (url_plain(c as u8) || "/?:@".contains(c)) => {
                out.push(c);
            }
            c => {
                for b in c.encode_utf8(&mut [0; 4]).bytes() {
                    out.push_str(&format!("%{b:02X}"));
                }
            }
        }
    }
    Some(out)
}

/// RFC 3986 unreserved and sub-delims characters.
fn url_plain(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=".contains(&b)
}

/// See [`openable`].
fn valid_authority(authority: &str) -> bool {
    let (user, host_port) = match authority.rsplit_once('@') {
        Some((user, rest)) => (user, rest),
        None => ("", authority),
    };
    let mut user_bytes = user.bytes();
    while let Some(b) = user_bytes.next() {
        let ok = match b {
            b'%' => {
                user_bytes
                    .by_ref()
                    .take(2)
                    .filter(u8::is_ascii_hexdigit)
                    .count()
                    == 2
            }
            b => url_plain(b) || b == b':',
        };
        if !ok {
            return false;
        }
    }
    let (host_ok, port) = match host_port.strip_prefix('[') {
        Some(v6) => match v6.split_once(']') {
            Some((addr, port)) => (
                addr.contains(':')
                    && addr
                        .bytes()
                        .all(|b| b.is_ascii_hexdigit() || b":.".contains(&b)),
                port,
            ),
            None => return false,
        },
        None => {
            let (host, port) = host_port
                .find(':')
                .map_or((host_port, ""), |i| host_port.split_at(i));
            let ok = !host.is_empty()
                && host
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b));
            (ok, port)
        }
    };
    let port_ok = port.is_empty()
        || port
            .strip_prefix(':')
            .is_some_and(|p| (1..=5).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit()));
    host_ok && port_ok
}

/// The host a link opens, for its tooltip (L-68): `None` when it cannot be opened.
fn link_host(raw: &str) -> Option<String> {
    let url = browser_url(raw)?;
    let authority = url.split_once("://")?.1;
    let authority = &authority[..authority.find(['/', '?', '#']).unwrap_or(authority.len())];
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let host = match host_port.strip_prefix('[') {
        Some(v6) => &host_port[..v6.find(']')? + 2],
        None => host_port.split(':').next()?,
    };
    Some(host.to_ascii_lowercase())
}

/// Longest URL a link's tooltip shows, in characters.
const LINK_TIP_MAX: usize = 200;

/// A note link's tooltip (security review 2026-12-22 L-68): the host it opens, then the
/// URL through [`sanitize_line`]; a link that cannot be opened shows the URL alone.
pub fn link_tooltip(raw: &str) -> String {
    let url = sanitize_line(raw.trim(), LINK_TIP_MAX);
    match link_host(raw) {
        Some(host) => format!("{host} \u{2014} {url}"),
        None => url,
    }
}

/// The URI scheme of `raw`, if it has one. `host:8080/...` is a host and port, not a scheme.
fn scheme_of(raw: &str) -> Option<&str> {
    let (head, rest) = raw.split_once(':')?;
    let mut chars = head.chars();
    let scheme_like = chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
    let is_port = rest.starts_with(|c: char| c.is_ascii_digit());
    (scheme_like && !is_port).then_some(head)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_backup_times_and_sizes() {
        let t = UNIX_EPOCH + std::time::Duration::from_secs(1_761_745_380);
        assert_eq!(date_time(t), "2025-10-29 13:43 UTC");
        assert_eq!(file_size(999), "999 B");
        assert_eq!(file_size(12_345), "12.3 KB");
        assert_eq!(file_size(4_100_000), "4.1 MB");
    }

    #[test]
    fn relative_times() {
        let now = 1_000_000_000_000;
        assert_eq!(relative(now, now), "just now");
        assert_eq!(relative(now, now - 5 * 60_000), "5m ago");
        assert_eq!(relative(now, now - 2 * 3_600_000), "2h ago");
        assert_eq!(relative(now, now - 3 * 86_400_000), "3d ago");
        assert_eq!(relative(now, 0), "1970-01-01");
        assert_eq!(
            relative(0, now),
            "just now",
            "future times do not underflow"
        );
    }

    #[test]
    fn dates() {
        assert_eq!(date(0), "1970-01-01");
        // 2026-10-29T12:00:00Z
        assert_eq!(date(1_793_275_200_000), "2026-10-29");
        // 2024-02-29 (leap day)
        assert_eq!(date(1_709_164_800_000), "2024-02-29");
    }

    #[test]
    fn codes_and_cards() {
        assert_eq!(group_code("482193"), "482 193");
        assert_eq!(group_code("12345678"), "1234 5678");
        assert_eq!(group_code("1234567"), "123 4567");
        assert_eq!(mask_card("4242-4242-4242-4242"), "•••• •••• •••• 4242");
        assert_eq!(mask_card("12"), DOTS);
        assert_eq!(truncate("abcdef", 3), "abc…");
        assert_eq!(truncate("abc", 3), "abc");
    }

    /// L-75: a tag shows on one line, unreordered, every hidden character visible; two tags
    /// that differ only by an invisible character no longer look alike; joiners stay.
    #[test]
    fn tag_label_is_sanitised() {
        assert_eq!(
            tag_label("a\u{202e}b\u{200b}c\nd", usize::MAX),
            "#a\u{fffd}b\u{fffd}c\u{fffd}d"
        );
        assert_ne!(
            tag_label("work", usize::MAX),
            tag_label("wo\u{200b}rk", usize::MAX)
        );
        assert_eq!(tag_label("a\u{200d}b", usize::MAX), "#a\u{200d}b");
        assert_eq!(tag_label("abcdef", 3), "#abc…");
    }

    /// Finding 54: the save panel's suggested name.
    #[test]
    fn suggested_file_name_is_a_clean_leaf() {
        assert_eq!(suggested_file_name("report.pdf"), "report.pdf");
        assert_eq!(suggested_file_name("../../etc/passwd"), "passwd");
        assert_eq!(suggested_file_name("dir/"), FILE_NAME_FALLBACK);
        assert_eq!(suggested_file_name(".."), FILE_NAME_FALLBACK);
        assert_eq!(suggested_file_name("."), FILE_NAME_FALLBACK);
        assert_eq!(suggested_file_name(""), FILE_NAME_FALLBACK);
        assert_eq!(suggested_file_name(" \u{202e}\u{0} "), FILE_NAME_FALLBACK);
        // A direction override that would disguise the extension: stripped, not replaced.
        assert_eq!(
            suggested_file_name("invoice\u{202e}fdp.exe"),
            "invoicefdp.exe"
        );
        assert_eq!(
            suggested_file_name("a\nb\tc\u{0}d\u{7f}\u{ad}\u{fffd}\u{feff}\u{e0041}.txt"),
            "abcd.txt"
        );
        assert_eq!(
            suggested_file_name("caf\u{e9} \u{1f600}.png"),
            "caf\u{e9} \u{1f600}.png"
        );
        // 300 bytes: cut to 255 on a character boundary, the extension kept.
        let long = format!("{}.docx", "\u{e9}".repeat(150));
        assert_eq!(long.len(), 305);
        let short = suggested_file_name(&long);
        assert!(short.len() <= FILE_NAME_MAX_BYTES, "{}", short.len());
        assert!(short.ends_with(".docx"), "{short}");
        assert_eq!(short, format!("{}.docx", "\u{e9}".repeat(125)));
        // No extension: cut on a boundary.
        let plain = "\u{e9}".repeat(150);
        assert_eq!(suggested_file_name(&plain), "\u{e9}".repeat(127));
    }

    /// L-61 (security review 2026-12-11): letters that render blank and padding of any
    /// whitespace kind cannot push the real extension out of view.
    #[test]
    fn suggested_file_name_strips_blank_characters() {
        let hidden = format!("invoice.pdf{}.terminal", "\u{3164}".repeat(8));
        assert_eq!(suggested_file_name(&hidden), "invoice.pdf.terminal");
        let listed = [
            '\u{3164}',
            '\u{115f}',
            '\u{1160}',
            '\u{ffa0}',
            '\u{2800}',
            '\u{34f}',
            '\u{17b4}',
            '\u{17b5}',
            '\u{180b}',
            '\u{180c}',
            '\u{180d}',
            '\u{180e}',
            '\u{180f}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
            '\u{e0000}',
            '\u{e0001}',
            '\u{e0041}',
            '\u{e007f}',
            '\u{ad}',
            '\u{61c}',
            '\u{200b}',
            '\u{200d}',
            '\u{2065}',
            '\u{fff0}',
            '\u{fff8}',
            '\u{1bca0}',
            '\u{1d173}',
            '\u{e0080}',
            '\u{e0fff}',
        ];
        for c in listed {
            assert_eq!(
                suggested_file_name(&format!("a{c}b.txt")),
                "ab.txt",
                "{c:?}"
            );
        }
        // Whitespace of every kind: one ASCII space per run, the ends trimmed.
        assert_eq!(
            suggested_file_name("\u{3000}a\u{a0}\u{2000}\u{200a} \u{3164} b\u{2003}.pdf\u{3000}"),
            "a b .pdf"
        );
        let padded = format!("invoice.pdf{}.app", "\u{2003}".repeat(40));
        assert_eq!(suggested_file_name(&padded), "invoice.pdf .app");
        // An emoji with a presentation selector: the selector goes, the emoji stays.
        assert_eq!(
            suggested_file_name("\u{2764}\u{fe0f} notes.txt"),
            "\u{2764} notes.txt"
        );
        // Only an extension survives: the fallback stem keeps it, never a hidden dot-file.
        assert_eq!(
            suggested_file_name("\u{3164}\u{3164}.terminal"),
            "attachment.terminal"
        );
        assert_eq!(suggested_file_name(".command"), "attachment.command");
        // Only blank-rendering characters: the fallback.
        assert_eq!(
            suggested_file_name("\u{3164}\u{115f}\u{2800}\u{3000}\u{fe0f}"),
            FILE_NAME_FALLBACK
        );
    }

    #[test]
    fn sanitize_line_replaces_controls_and_truncates() {
        assert_eq!(
            sanitize_line("a\nb\tc\r", 60),
            "a\u{fffd}b\u{fffd}c\u{fffd}"
        );
        assert_eq!(sanitize_line("\u{1b}[2J", 60), "\u{fffd}[2J");
        assert_eq!(
            sanitize_line("\u{85}x\u{202e}y\u{feff}", 60),
            "\u{fffd}x\u{fffd}y\u{fffd}"
        );
        assert_eq!(
            sanitize_line("Plain \u{e9} 2.bin", 60),
            "Plain \u{e9} 2.bin"
        );
        assert_eq!(
            sanitize_line(&"x".repeat(200), 60),
            format!("{}…", "x".repeat(60))
        );
        assert!(browser_url("  ").is_none());
    }

    #[test]
    fn sanitize_label_keeps_only_the_joiners() {
        assert_eq!(
            sanitize_label("a\u{200c}b\u{200d}c", 60),
            "a\u{200c}b\u{200d}c"
        );
        assert_eq!(
            sanitize_line("a\u{200c}b\u{200d}c", 60),
            "a\u{fffd}b\u{fffd}c"
        );
        assert_eq!(
            sanitize_label("a\u{200b}b\u{202e}c\u{7}\u{2066}", 60),
            "a\u{fffd}b\u{fffd}c\u{fffd}\u{fffd}"
        );
    }

    #[test]
    fn browser_url_allows_only_http_and_https() {
        assert_eq!(browser_url("github.com").unwrap(), "https://github.com");
        assert_eq!(
            browser_url(" console.hetzner.cloud/x ").unwrap(),
            "https://console.hetzner.cloud/x"
        );
        assert_eq!(
            browser_url("localhost:8080/a").unwrap(),
            "https://localhost:8080/a"
        );
        assert_eq!(browser_url("http://x").unwrap(), "http://x");
        assert_eq!(browser_url("HTTPS://x").unwrap(), "HTTPS://x");
        for bad in [
            "file:///etc/passwd",
            "smb://server/share",
            "javascript:alert(1)",
            "mailto:a@b.c",
            "slack://open",
            "vault+x://y",
        ] {
            assert!(browser_url(bad).is_none(), "{bad} must be rejected");
        }
    }

    /// L-69: only a URL macOS's parser accepts reaches `open_url`.
    #[test]
    fn browser_url_refuses_what_macos_cannot_parse() {
        for bad in [
            "https://exa mple.com/a b",
            "https://user:tok@[zz/x",
            "http://%zz",
            "https://example.com/a%2",
            "https://example.com/a\tb",
            "https://evil.example/\u{202e}moc.knab",
            "https://",
            "http:example.com",
            "https://b\u{fc}cher.de/",
            "https://host:/",
            "https://host:123456/",
            "https://u%zz@host/",
            "https://[::1/",
            "https://[]/",
        ] {
            assert!(browser_url(bad).is_none(), "{bad:?} must be refused");
        }
        for (raw, url) in [
            ("https://[::1]:8080/x", "https://[::1]:8080/x"),
            (
                "https://u:p%40ss@example.com/",
                "https://u:p%40ss@example.com/",
            ),
            ("example.com/a?q=1#f", "https://example.com/a?q=1#f"),
            (
                "https://example.com/caf\u{e9}?q=a|b#x#y",
                "https://example.com/caf%C3%A9?q=a%7Cb#x%23y",
            ),
        ] {
            assert_eq!(browser_url(raw).as_deref(), Some(url), "{raw:?}");
        }
    }

    /// L-68: a link's tooltip names the host it opens, then the URL drawn safe; a title
    /// keeps Hebrew, Arabic and Persian (ZWNJ) and emoji joiners.
    #[test]
    fn link_tooltip_shows_the_host_first() {
        for kept in [
            "\u{5e9}\u{5dc}\u{5d5}\u{5dd}",
            "\u{645}\u{6cc}\u{200c}\u{62e}",
            "\u{1f468}\u{200d}\u{1f467}",
        ] {
            assert_eq!(item_title(kept), kept);
        }
        assert_eq!(item_title("a\u{2066}b\u{feff}"), "a\u{fffd}b\u{fffd}");
        assert_eq!(
            link_tooltip("https://bank.example@Evil.example:8443/x"),
            "evil.example \u{2014} https://bank.example@Evil.example:8443/x"
        );
        assert_eq!(
            link_tooltip("https://[::1]/a"),
            "[::1] \u{2014} https://[::1]/a"
        );
        assert_eq!(
            link_tooltip("https://evil.example/\u{202e}moc.knab"),
            "https://evil.example/\u{fffd}moc.knab",
            "cannot be opened: the URL alone"
        );
    }
}
