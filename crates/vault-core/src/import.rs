//! CSV and 1PUX import (`02-core-api.md` "import / export").

mod model;

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};

use secrecy::{ExposeSecret, SecretString};
use thiserror::Error;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::item::{Field, FieldKind, HistoryEntry, Item, Millis};

#[derive(Debug, Error)]
pub enum ImportError {
    #[error("CSV error: {0}")]
    Csv(String),
    #[error("missing CSV column: {0}")]
    MissingColumn(String),
    /// Unreadable archive or JSON. Never contains secret values.
    #[error("malformed import: {0}")]
    Malformed(String),
    /// The input, or the part of it the importer would have to hold in memory, is over a
    /// size bound (1PUX: the declared or inflated size of `export.data`, bug hunt 2026-11-06
    /// M2). The payload names the bound, never any content.
    #[error("import too large: {0}")]
    TooLarge(String),
}

/// Column names (matched case-insensitively against the header) for each item part.
///
/// An empty name means "not mapped". `title` must be mapped. With `has_header == false` the
/// names are zero-based column indices such as `"0"`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CsvMapping {
    pub title: String,
    pub username: String,
    pub password: String,
    pub url: String,
    pub notes: String,
    pub totp: Option<String>,
    pub has_header: bool,
}

impl Default for CsvMapping {
    fn default() -> Self {
        Self {
            title: "title".to_owned(),
            username: "username".to_owned(),
            password: "password".to_owned(),
            url: "url".to_owned(),
            notes: "notes".to_owned(),
            totp: Some("totp".to_owned()),
            has_header: true,
        }
    }
}

fn resolve(name: &str, headers: Option<&csv::StringRecord>) -> Result<Option<usize>, ImportError> {
    if name.is_empty() {
        return Ok(None);
    }
    let missing = || ImportError::MissingColumn(name.to_owned());
    match headers {
        Some(h) => h
            .iter()
            .position(|c| c.trim().eq_ignore_ascii_case(name.trim()))
            .map(Some)
            .ok_or_else(missing),
        None => name
            .trim()
            .parse::<usize>()
            .map(Some)
            .map_err(|_| missing()),
    }
}

/// Template tags that replace the item categories removed on 2026-10-30. Importers attach the
/// one matching the source's category so the app can apply the right template.
pub(crate) const TAG_LOGIN: &str = "login";
pub(crate) const TAG_NOTE: &str = "note";
pub(crate) const TAG_CARD: &str = "card";
pub(crate) const TAG_IDENTITY: &str = "identity";

/// Prepends `tag` to `item.tags` unless the item already carries it under any casing (the
/// source's own spelling and position win). Used by every importer in place of the removed
/// item kind.
pub(crate) fn add_template_tag(item: &mut Item, tag: &str) {
    let dup = item.tags.iter().any(|t| t.to_lowercase() == tag);
    if !dup {
        item.tags.insert(0, tag.to_owned());
    }
}

/// Most items one CSV or 1PUX import may produce (security review 2026-11-26 L-16).
const MAX_IMPORT_ITEMS: usize = 100_000;
/// Most bytes of titles, tags, field names, field values and history values one CSV or 1PUX
/// import may produce: the 64 MiB vault file cap, which a larger import could never be saved
/// under anyway (L-16).
const MAX_IMPORT_BYTES: usize = 64 * 1024 * 1024;

/// Most fields one imported item may hold. A real item has a dozen; the reviewer's hostile
/// shapes held hundreds of thousands. Second line behind the byte budget (M-07).
pub(crate) const MAX_FIELDS_PER_ITEM: usize = 10_000;
/// Most tags one imported item may hold; a real item has a handful.
pub(crate) const MAX_TAGS_PER_ITEM: usize = 1_000;
// Fixed in-memory cost charged per element on top of its text, so that many tiny elements
// cannot be free: the element's struct plus a rounded allocator header for each of its heap
// strings.
/// Per item: the `Item` struct and its two vectors' first allocations.
const ITEM_OVERHEAD: usize = std::mem::size_of::<Item>() + 64;
/// Per field: the `Field` struct, two string allocations and the de-duplication set entry.
const FIELD_OVERHEAD: usize = std::mem::size_of::<Field>() + 64;
/// Longest imported tag in raw UTF-8 bytes, padding included (stored as given); a longer one is dropped (not cut, not
/// an error). A real tag is a few words; the app compares tags on every redraw.
pub const MAX_IMPORTED_TAG_LEN: usize = crate::item::MAX_TAG_LEN;
/// Per tag: the `String` and its allocation.
const TAG_OVERHEAD: usize = std::mem::size_of::<String>() + 16;
/// Per history entry.
const HISTORY_OVERHEAD: usize = std::mem::size_of::<HistoryEntry>() + 16;

/// Most columns one CSV record may have. The mapping uses a handful; a record is built in full
/// by the reader before any cell is charged, so the width is bounded on the raw bytes first.
const MAX_CSV_COLUMNS: usize = 1_000;

/// The UTF-8 byte order mark the csv reader drops from the start of its input.
const UTF8_BOM: &[u8] = b"\xEF\xBB\xBF";

/// The one csv reader configuration the importer uses. [`scan_csv_records`] mirrors exactly
/// these settings; change both together (the differential test in `csv_scan_tests` checks
/// them against each other).
fn csv_reader(bytes: &[u8], has_headers: bool) -> csv::Reader<&[u8]> {
    csv::ReaderBuilder::new()
        .has_headers(has_headers)
        .flexible(true)
        .from_reader(bytes)
}

/// Where [`scan_csv_records`] stands, named after the csv-core NFA states it mirrors.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Scan {
    /// Between records: `\r` and `\n` are skipped (blank lines, the `\n` of `\r\n`).
    StartRecord,
    StartField,
    /// In an unquoted field, or in a quoted field after its closing quote; quotes are literal.
    InField,
    InQuoted,
    /// A quote inside a quoted field: `""` is a literal quote, anything else closes the field.
    QuoteInQuoted,
}

/// Split `bytes` into records with the rules of [`csv_reader`] and report each record's width
/// to `record`, without allocating. Fails with the column-cap `TooLarge` as soon as a record
/// passes `max_columns`, so a hostile record is refused before the reader builds it.
///
/// Mirrors csv 1.4 / csv-core 0.1 as configured in [`csv_reader`]: a UTF-8 BOM at offset 0 is
/// skipped (csv-core `strip_utf8_bom`); delimiter `,`; quote `"` with quoting on; a quote opens
/// a quoted field only at the start of a field; `""` inside quotes is a literal quote
/// (`double_quote`); no escape byte; no comment byte; terminator CRLF, meaning `\r`, `\n` and
/// `\r\n` each end a record and empty lines produce none; quoted fields may hold either; a
/// final record without a terminator, or cut off inside quotes, is still a record.
/// `flexible` and `has_headers` do not change how records split.
fn scan_csv_records(
    bytes: &[u8],
    max_columns: usize,
    mut record: impl FnMut(usize),
) -> Result<(), ImportError> {
    let bytes = bytes.strip_prefix(UTF8_BOM).unwrap_or(bytes);
    let (mut state, mut width) = (Scan::StartRecord, 0usize);
    for &b in bytes {
        let term = b == b'\r' || b == b'\n';
        if state == Scan::StartRecord {
            if term {
                continue;
            }
            (state, width) = (Scan::StartField, 1);
        }
        state = match (state, b) {
            (Scan::InQuoted, b'"') => Scan::QuoteInQuoted,
            (Scan::InQuoted, _) => Scan::InQuoted,
            (Scan::StartField, b'"') | (Scan::QuoteInQuoted, b'"') => Scan::InQuoted,
            (_, b',') => {
                width += 1;
                if width > max_columns {
                    return Err(too_large(&format!(
                        "a CSV row has more than {MAX_CSV_COLUMNS} columns"
                    )));
                }
                Scan::StartField
            }
            _ if term => {
                record(width);
                Scan::StartRecord
            }
            _ => Scan::InField,
        };
    }
    if state != Scan::StartRecord {
        record(width);
    }
    Ok(())
}

#[cfg(test)]
mod csv_scan_tests {
    use super::*;

    /// Record widths as the scan reports them.
    fn scanned(bytes: &[u8]) -> Vec<usize> {
        let mut widths = Vec::new();
        scan_csv_records(bytes, usize::MAX, |w| widths.push(w)).unwrap();
        widths
    }

    /// Record widths as the importer's reader builds them, header row first.
    fn read(bytes: &[u8], has_headers: bool) -> Vec<usize> {
        let mut rdr = csv_reader(bytes, has_headers);
        let mut widths = Vec::new();
        if has_headers {
            let h = rdr.byte_headers().unwrap().len();
            // The reader reports an empty header record (no field at all) for an input with no
            // record; a real record has at least one field.
            if h > 0 {
                widths.push(h);
            }
        }
        widths.extend(rdr.byte_records().map(|r| r.unwrap().len()));
        widths
    }

    struct Rng(u64);
    impl Rng {
        fn below(&mut self, n: u64) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0 % n
        }
    }

    /// Security review 2026-11-28 follow-up: the scan and the reader split every input into
    /// the same records of the same widths, so the scan never under-counts. Random inputs over
    /// comma, quote, CR, LF, BOM, a letter and a space, with and without a leading BOM, in
    /// both header modes.
    #[test]
    fn scan_agrees_with_the_reader_on_random_inputs() {
        let alphabet: [&[u8]; 7] = [b",", b"\"", b"\r", b"\n", UTF8_BOM, b"a", b" "];
        let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
        let mut data = Vec::new();
        for case in 0..300_000u32 {
            data.clear();
            if rng.below(4) == 0 {
                data.extend_from_slice(UTF8_BOM);
            }
            for _ in 0..rng.below(25) {
                data.extend_from_slice(alphabet[rng.below(7) as usize]);
            }
            let scan = scanned(&data);
            let has_headers = case % 2 == 0;
            assert_eq!(
                scan,
                read(&data, has_headers),
                "{:?}",
                String::from_utf8_lossy(&data)
            );
        }
    }

    #[test]
    fn a_leading_bom_is_skipped_like_the_reader_does() {
        for (input, widths) in [
            // The reviewer's shape: the quote right after the BOM opens a quoted field.
            (&b"\xEF\xBB\xBF\",\",a,b"[..], vec![3]),
            (b"\xEF\xBB\xBF\"x,y\"\n1,2\n", vec![1, 2]),
            (b"\xEF\xBB\xBFa,b", vec![2]),
            (b"\xEF\xBB\xBF", vec![]),
            // A BOM anywhere else, or a partial one, is field content.
            (b"a,\xEF\xBB\xBF\",\",b", vec![3]),
            (b"\xEF\xBB\xBF\xEF\xBB\xBF\",\"", vec![2]),
            (b"\xEF\xBB\",\"", vec![2]),
        ] {
            assert_eq!(
                scanned(input),
                widths,
                "{:?}",
                String::from_utf8_lossy(input)
            );
            assert_eq!(read(input, false), widths);
        }
    }

    #[test]
    fn bom_then_quote_cannot_hide_a_wide_record() {
        for has_header in [true, false] {
            let csv = format!("\u{feff}\",\"{}\ntitle\n", ",".repeat(5_000));
            let mapping = CsvMapping {
                has_header,
                title: if has_header {
                    "title".into()
                } else {
                    "0".into()
                },
                ..CsvMapping::default()
            };
            assert!(matches!(
                import_csv(csv.as_bytes(), &mapping, Uuid::nil(), 1),
                Err(ImportError::TooLarge(m)) if m == "a CSV row has more than 1000 columns"
            ));
        }
    }
}

/// Running item count and size of an import, charged string by string as items are built so
/// an oversized input fails while it is converted instead of after every item is in memory
/// (L-16, M-07, M-08). Shared by CSV and 1PUX.
struct ImportBudget {
    items: usize,
    bytes: usize,
    max_items: usize,
    max_bytes: usize,
}

impl ImportBudget {
    fn new(max_items: usize, max_bytes: usize) -> Self {
        Self {
            items: 0,
            bytes: 0,
            max_items,
            max_bytes,
        }
    }

    /// Refuse one more item when the count is already at the cap, and charge the fixed cost
    /// of the item itself.
    fn reserve_item(&mut self) -> Result<(), ImportError> {
        if self.items >= self.max_items {
            return Err(too_large(&format!(
                "import holds more than {} items",
                self.max_items
            )));
        }
        self.items += 1;
        self.charge_bytes(ITEM_OVERHEAD)
    }

    /// Add `n` bytes of text to the running size. Callers charge *before* they copy or build
    /// the text, so an oversized input fails at the first string past the budget instead of
    /// after the item (or the whole import) is in memory (L-16, M-07, M-08).
    fn charge_bytes(&mut self, n: usize) -> Result<(), ImportError> {
        self.bytes = self.bytes.saturating_add(n);
        if self.bytes > self.max_bytes {
            return Err(too_large(&over_budget_text(self.max_bytes, self.items)));
        }
        Ok(())
    }

    /// Bytes left before the budget is passed.
    fn room(&self) -> usize {
        self.max_bytes.saturating_sub(self.bytes)
    }

    /// Item text that is not a tag or field (title).
    fn charge(&mut self, text: &str) -> Result<(), ImportError> {
        self.charge_bytes(text.len())
    }

    /// One tag about to be added to an item that holds `have` tags: its text and the fixed
    /// cost of the element, after the per-item cap.
    fn charge_tag(&mut self, tag: &str, have: usize) -> Result<(), ImportError> {
        if have >= MAX_TAGS_PER_ITEM {
            return Err(too_large(&format!(
                "an item holds more than {MAX_TAGS_PER_ITEM} tags"
            )));
        }
        self.charge_bytes(tag.len().saturating_add(TAG_OVERHEAD))
    }

    /// One field about to be added to an item that holds `have` fields: name, value, section
    /// title and the fixed cost of the element, after the per-item cap.
    fn charge_field(
        &mut self,
        name: &str,
        value: &str,
        section: Option<&str>,
        have: usize,
    ) -> Result<(), ImportError> {
        if have >= MAX_FIELDS_PER_ITEM {
            return Err(too_large(&format!(
                "an item holds more than {MAX_FIELDS_PER_ITEM} fields"
            )));
        }
        self.charge_bytes(FIELD_OVERHEAD.saturating_add(name.len()))?;
        self.charge_bytes(value.len())?;
        self.charge_bytes(section.map_or(0, str::len))
    }

    /// One history value about to be kept.
    fn charge_history(&mut self, value: &str) -> Result<(), ImportError> {
        self.charge_bytes(HISTORY_OVERHEAD.saturating_add(value.len()))
    }
}

/// The `TooLarge` text for a passed byte budget (shared with the 1PUX reader's own charges).
fn over_budget_text(max_bytes: usize, items: usize) -> String {
    format!(
        "the import is over its size budget of {} MiB for the imported vault content \
         (reached after {items} items)",
        max_bytes / (1024 * 1024)
    )
}

/// Whether a field name marks an OTP or recovery secret: such a value is a secret whatever
/// type the source gave it (L-42). The name is lowercased and split into words at every
/// non-alphanumeric character; it matches when
///
/// 1. it contains `otp` together with `secret` or `seed` (`TimeOtp-Secret-Hex`,
///    `HmacOtp-Secret-Base32`, `TOTP Seed`, `OtpSecret`), or
/// 2. it is exactly `otp`, or one word ends in `otp` (`totp`, `hotp`, `timeotp`, `hmacotp`)
///    and another word is `key` (`otp key`), or
/// 3. one word is `totp`, `hotp`, `2fa`, `mfa` or `authenticator` (`TOTP`, `2FA code`, `MFA`,
///    `Authenticator`), or
/// 4. the words `tfa`, `two factor` or `2 factor` (`two-factor`, `2-factor`) occur with a word
///    `secret`, `seed`, `key`, `code` or `codes`, or
/// 5. the words `recovery` or `backup` are followed by `code` or `codes`.
///
/// Everything else keeps its kind; in particular `hotpot`, `desktop key`, `Keyboard`, `Hotel`,
/// `TimeOtp-Period`, `TimeOtp-Length`, `TimeOtp-Algorithm` and `HmacOtp-Counter` stay plain.
pub(crate) fn is_otp_secret_name(name: &str) -> bool {
    let lower = name.to_lowercase();
    if lower.contains("otp") && (lower.contains("secret") || lower.contains("seed")) {
        return true;
    }
    let words: Vec<&str> = lower
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .collect();
    let has = |w: &str| words.contains(&w);
    let pair = |a: &[&str], b: &[&str]| {
        words
            .windows(2)
            .any(|p| a.contains(&p[0]) && b.contains(&p[1]))
    };
    let two_factor = has("tfa") || pair(&["two", "2"], &["factor"]);
    words == ["otp"]
        || (words.iter().any(|w| w.ends_with("otp")) && has("key"))
        || words
            .iter()
            .any(|w| matches!(*w, "totp" | "hotp" | "2fa" | "mfa" | "authenticator"))
        || (two_factor
            && ["secret", "seed", "key", "code", "codes"]
                .iter()
                .any(|w| has(w)))
        || pair(&["recovery", "backup"], &["code", "codes"])
}

/// A field of any kind but `Notes` (plain by design), `Totp` and `Password` becomes `Password`
/// when its value is an `otpauth://` URI (any casing, leading blanks allowed) or its name marks
/// an OTP secret ([`is_otp_secret_name`]). A TOTP secret that no importer folded into a TOTP
/// field stays masked (L-42).
pub(crate) fn mask_secret(kind: FieldKind, name: &str, value: &str) -> FieldKind {
    if matches!(
        kind,
        FieldKind::Notes | FieldKind::Totp | FieldKind::Password
    ) {
        return kind;
    }
    let is_uri = value
        .trim_start()
        .get(..10)
        .is_some_and(|p| p.eq_ignore_ascii_case("otpauth://"));
    if is_uri || is_otp_secret_name(name) {
        FieldKind::Password
    } else {
        kind
    }
}

/// Undo the CSV-injection guard of [`crate::export::export_csv`]: one leading `'` is dropped
/// when (and only when) what follows it is a formula trigger (`=`, `+`, `-`, `@`, tab,
/// carriage return) behind zero or more further `'`. So `'=x` -> `=x`, `''=x` -> `'=x` (what
/// our export writes for an original `'=x`), while `'y`, a bare `'` and `''` are kept
/// verbatim. One quote only, which makes export and import exact inverses.
fn strip_formula_guard(cell: &str) -> &str {
    match cell.strip_prefix('\'') {
        Some(rest) if crate::export::trigger_behind_quotes(rest) => rest,
        _ => cell,
    }
}

/// Each row becomes a `login` item with a fresh id. Only non-empty mapped cells become fields.
///
/// One leading `'` before a formula trigger (`=`, `+`, `-`, `@`, tab, carriage return) is
/// stripped from every non-secret cell (title, username, url, notes), so our own exports (and
/// other managers that follow the same OWASP guidance) round-trip to the original values. A
/// value that genuinely starts with `'=` and comes from a source that did *not* escape it
/// loses that quote; accepted. Password and TOTP cells are taken verbatim, matching
/// [`crate::export::export_csv`], which never guards them (security review 2026-11-26 L-17).
///
/// More than 100 000 rows, or more than 64 MiB of imported text, is
/// [`ImportError::TooLarge`] (L-16).
pub fn import_csv(
    bytes: &[u8],
    mapping: &CsvMapping,
    device_id: Uuid,
    now: Millis,
) -> Result<Vec<Item>, ImportError> {
    import_csv_within(
        bytes,
        mapping,
        device_id,
        now,
        ImportBudget::new(MAX_IMPORT_ITEMS, MAX_IMPORT_BYTES),
    )
}

fn import_csv_within(
    bytes: &[u8],
    mapping: &CsvMapping,
    device_id: Uuid,
    now: Millis,
    mut budget: ImportBudget,
) -> Result<Vec<Item>, ImportError> {
    scan_csv_records(bytes, MAX_CSV_COLUMNS, |_| ())?;
    let mut rdr = csv_reader(bytes, mapping.has_header);
    let headers = if mapping.has_header {
        Some(
            rdr.headers()
                .map_err(|e| ImportError::Csv(e.to_string()))?
                .clone(),
        )
    } else {
        None
    };
    let h = headers.as_ref();
    let title_col = resolve(&mapping.title, h)?
        .ok_or_else(|| ImportError::MissingColumn("title".to_owned()))?;
    let parts = [
        ("username", FieldKind::Text, resolve(&mapping.username, h)?),
        (
            "password",
            FieldKind::Password,
            resolve(&mapping.password, h)?,
        ),
        ("url", FieldKind::Url, resolve(&mapping.url, h)?),
        ("notes", FieldKind::Notes, resolve(&mapping.notes, h)?),
        (
            "totp",
            FieldKind::Totp,
            match &mapping.totp {
                Some(n) => resolve(n, h)?,
                None => None,
            },
        ),
    ];

    let mut items = Vec::new();
    // One record buffer, reused: `records()` would clone the record for every row, holding a
    // second copy of a large row while it is converted.
    let mut rec = csv::StringRecord::new();
    while rdr
        .read_record(&mut rec)
        .map_err(|e| ImportError::Csv(e.to_string()))?
    {
        // Second line behind `scan_csv_records` should the two ever disagree.
        if rec.len() > MAX_CSV_COLUMNS {
            return Err(too_large(&format!(
                "a CSV row has more than {MAX_CSV_COLUMNS} columns"
            )));
        }
        budget.reserve_item()?;
        let title = strip_formula_guard(rec.get(title_col).unwrap_or(""));
        budget.charge(title)?;
        budget.charge_tag(TAG_LOGIN, 0)?;
        let mut item = Item::new(title, device_id, now);
        add_template_tag(&mut item, TAG_LOGIN);
        for (name, kind, col) in &parts {
            let cell = col.and_then(|c| rec.get(c)).unwrap_or("");
            let value = if crate::export::is_secret_kind(*kind) {
                cell
            } else {
                strip_formula_guard(cell)
            };
            if !value.is_empty() {
                let kind = mask_secret(*kind, name, value);
                budget.charge_field(name, value, None, item.fields.len())?;
                item.fields.push(Field::new(
                    *name,
                    kind,
                    SecretString::new(value.to_owned()),
                    now,
                ));
            }
        }
        items.push(item);
    }
    Ok(items)
}

// ---------------------------------------------------------------------------------------------
// 1PUX
// ---------------------------------------------------------------------------------------------

const MAX_HISTORY: usize = 10;
/// Upper bound on the decompressed size of `export.data` (zip-bomb guard). 16 MiB, down from
/// 64 MiB (security review 2026-11-26 L-16, owner decision). It bounds the inflated JSON
/// held in memory while it is parsed. The parse itself no longer multiplies that: the JSON
/// is read into the typed model of `import::model`, one item at a time and under per-item
/// caps, not into a `serde_json::Value` tree (which is what the figure was first sized
/// for). A real export's `export.data` is a few MB for thousands of items; attachments are
/// separate entries.
const MAX_EXPORT_DATA: u64 = 16 * 1024 * 1024;

fn malformed(msg: &str) -> ImportError {
    ImportError::Malformed(msg.to_owned())
}

fn too_large(msg: &str) -> ImportError {
    ImportError::TooLarge(msg.to_owned())
}

/// Upper bound on the number of entries a 1PUX archive may declare (security review
/// 2026-11-06). `ZipArchive::new` materialises one record per declared entry before any
/// per-entry bound applies, and the app reads 1PUX files up to 1 GiB, so the count is
/// checked from the End of Central Directory record first. A real export holds
/// `export.data`, `export.attributes` and one `files/` entry per document attachment.
const MAX_ZIP_ENTRIES: u64 = 10_000;
/// The fixed part of the EOCD record; a comment of up to `u16::MAX` bytes may follow it.
const EOCD_LEN: usize = 22;
const EOCD_SIGNATURE: [u8; 4] = [0x50, 0x4b, 0x05, 0x06];
/// How far back from the end zip 9.6.1 looks for the EOCD signature (`get_metadata`:
/// `size_of::<Zip32CentralDirectoryEnd>() + size_of::<Magic>() + (1 << 16)`). The struct
/// size is the *in-memory* one, 16 bytes of fields plus a 16-byte `Box<[u8]>` for the
/// comment = 32, not the 22-byte on-disk record, so zip's window is 65 572 bytes.
const ZIP_EOCD_SEARCH_WINDOW: usize = 32 + 4 + (1 << 16);
/// The window this guard scans. It must never be narrower than zip's, or a record zip
/// falls back to after a decoy fails can escape the count check: the 2026-11-06 guard used
/// the on-disk size (65 562 bytes) and a real EOCD in the 10-byte gap behind a decoy
/// placed inside its comment went unchecked (security review 2026-11-26 L-14). A 1 KiB
/// margin absorbs a future change of zip's constant; the post-open check in
/// [`import_1pux`] catches whatever this scan cannot see.
const EOCD_SEARCH_WINDOW: usize = ZIP_EOCD_SEARCH_WINDOW + 1024;
// The two numbers the L-14 fix rests on: zip 9.6.1's window is 65 572 bytes (bump
// `ZIP_EOCD_SEARCH_WINDOW` when zip changes it) and this scan always reaches past it.
const _: () = assert!(ZIP_EOCD_SEARCH_WINDOW == 65_572);
const _: () = assert!(EOCD_SEARCH_WINDOW >= ZIP_EOCD_SEARCH_WINDOW + 1024);

/// Refuse an archive whose End of Central Directory record declares more than
/// [`MAX_ZIP_ENTRIES`] entries, before the zip reader builds its directory.
///
/// Mirrors how zip 9.6 finds the record: the signature is searched backwards from the end
/// over the last [`EOCD_SEARCH_WINDOW`] bytes (zip's own bound plus a margin; see
/// [`ZIP_EOCD_SEARCH_WINDOW`]). Every candidate whose comment fits in the file is checked,
/// not just the last, so a fake record appended behind a real one cannot hide the real
/// count, and a real record hidden behind a decoy placed inside its own comment is checked
/// too, as long as it lies within the window. This is the cheap first line; the count zip
/// actually built is checked again in [`import_1pux`] once the archive is open;
/// zip 9.6 reads the zip32 count from the "entries on this disk" field, so both count fields
/// are bounded.
/// An EOCD with any of the three ZIP64 markers zip 9.6's `may_be_zip64` checks (`u16::MAX`
/// entries, a `u32::MAX` directory size or a `u32::MAX` directory offset) is refused too:
/// the reader would take the real values from a ZIP64 record, and no 1PUX
/// the app can read (1 GiB) needs one. With no plausible record in the window the archive
/// is `Malformed` (zip would keep scanning through trailing junk; a 1PUX has none). The
/// messages are fixed strings and never echo bytes from the file.
fn check_zip_entry_count(bytes: &[u8]) -> Result<(), ImportError> {
    let len = bytes.len();
    if len < EOCD_LEN {
        return Err(malformed("not a valid zip archive"));
    }
    let window_start = len.saturating_sub(EOCD_SEARCH_WINDOW);
    let mut found = false;
    for pos in (window_start..=len - EOCD_LEN).rev() {
        let record = &bytes[pos..pos + EOCD_LEN];
        if record[..4] != EOCD_SIGNATURE {
            continue;
        }
        let u16_at = |at: usize| u16::from_le_bytes([record[at], record[at + 1]]);
        let comment_len = usize::from(u16_at(20));
        if pos + EOCD_LEN + comment_len > len {
            continue;
        }
        found = true;
        let on_this_disk = u16_at(8);
        let total = u16_at(10);
        let u32_at = |at: usize| {
            u32::from_le_bytes([record[at], record[at + 1], record[at + 2], record[at + 3]])
        };
        let directory_size = u32_at(12);
        let directory_offset = u32_at(16);
        if total == u16::MAX || directory_size == u32::MAX || directory_offset == u32::MAX {
            return Err(too_large("1PUX archive declares a ZIP64 central directory"));
        }
        if u64::from(on_this_disk.max(total)) > MAX_ZIP_ENTRIES {
            return Err(too_large("1PUX archive declares more than 10000 entries"));
        }
    }
    if !found {
        return Err(malformed("not a valid zip archive"));
    }
    Ok(())
}

/// Second line behind [`check_zip_entry_count`] (security review 2026-11-26 L-14): the
/// number of entries the zip reader actually resolved is the authoritative count. The
/// pre-open scan is the cheap guard that stops the reader materialising a huge directory in
/// the first place; this catches an archive whose real record that scan could not see (a
/// zip search window wider than the one mirrored there). Same bound, same error kind.
fn check_opened_entry_count(entries: usize) -> Result<(), ImportError> {
    if u64::try_from(entries).unwrap_or(u64::MAX) > MAX_ZIP_ENTRIES {
        return Err(too_large("1PUX archive holds more than 10000 entries"));
    }
    Ok(())
}

#[cfg(test)]
mod entry_count_tests {
    use super::*;

    /// L-16: the running size is checked per row with the real bound's wording; the real
    /// 64 MiB bound would need a 64 MiB input, so a small one stands in.
    #[test]
    fn csv_running_size_is_bounded() {
        let csv = b"title,username,password,url,notes,totp\na,,0123456789,,,\nb,,0123456789,,,\nc,,0123456789,,,\n";
        let run = |max_bytes| {
            import_csv_within(
                csv,
                &CsvMapping::default(),
                Uuid::nil(),
                1,
                ImportBudget::new(10, max_bytes),
            )
        };
        // Per row: item overhead + title 1 + "login" tag 5 + tag overhead + "password" 8 +
        // value 10 + field overhead.
        let row = ITEM_OVERHEAD + 1 + 5 + TAG_OVERHEAD + 8 + 10 + FIELD_OVERHEAD;
        assert_eq!(run(row * 3).unwrap().len(), 3);
        assert!(matches!(
            run(row * 3 - 1),
            Err(ImportError::TooLarge(m)) if m.starts_with("the import is over its size budget of 0 MiB")
        ));
    }

    #[test]
    fn opened_entry_count_is_bounded_at_the_same_cap() {
        assert!(check_opened_entry_count(0).is_ok());
        assert!(check_opened_entry_count(10_000).is_ok());
        assert!(matches!(
            check_opened_entry_count(10_001),
            Err(ImportError::TooLarge(m)) if m.contains("more than 10000 entries")
        ));
        assert!(matches!(
            check_opened_entry_count(usize::MAX),
            Err(ImportError::TooLarge(_))
        ));
    }
}

/// Field names already used on one item, plus the next suffix to try per base name, so that
/// de-duplication is linear in the number of fields.
#[derive(Default)]
struct UsedNames {
    used: HashSet<String>,
    next_suffix: HashMap<String, u32>,
}

impl UsedNames {
    /// Makes `name` unique by suffixing ` (2)`, ` (3)`, ... and records the result.
    fn claim(&mut self, name: &str) -> String {
        if self.used.insert(name.to_owned()) {
            return name.to_owned();
        }
        let n = self.next_suffix.entry(name.to_owned()).or_insert(2);
        loop {
            let candidate = format!("{name} ({n})");
            *n += 1;
            if self.used.insert(candidate.clone()) {
                return candidate;
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn push_field(
    item: &mut Item,
    names: &mut UsedNames,
    budget: &mut ImportBudget,
    name: &str,
    kind: FieldKind,
    value: &str,
    section: Option<&str>,
    now: Millis,
) -> Result<(), ImportError> {
    let section = section.filter(|s| !s.is_empty());
    // Charged before `claim` and the copies below allocate anything (M-08): the section title
    // is copied into every field of its section, so it counts once per field.
    budget.charge_field(name, value, section, item.fields.len())?;
    let kind = mask_secret(kind, name, value);
    let name = names.claim(name);
    let mut f = Field::new(name, kind, SecretString::new(value.to_owned()), now);
    f.section = section.map(str::to_owned);
    item.fields.push(f);
    Ok(())
}

/// `202912` -> `12/2029`. Anything unparseable is kept as given.
fn format_month_year(v: &model::FieldVal) -> Option<String> {
    let n = v
        .as_i64()
        .or_else(|| v.as_str().and_then(|s| s.trim().parse().ok()))?;
    let (year, month) = (n / 100, n % 100);
    if (1..=12).contains(&month) && year > 0 {
        Some(format!("{month:02}/{year:04}"))
    } else {
        Some(n.to_string())
    }
}

/// Unix seconds -> `YYYY-MM-DD` (proleptic Gregorian, UTC).
fn format_date(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}")
}

/// Maps a 1PUX section value object (`{"concealed": "..."}`) to a kind and string.
fn section_value(
    value: &model::FieldValue,
    name: &str,
) -> Option<(String, FieldKind, Zeroizing<String>, bool)> {
    let (key, v) = value.0.as_ref()?;
    let text = |v: &model::FieldVal| {
        Zeroizing::new(match v {
            model::FieldVal::Str(s) => s.expose_secret().clone(),
            model::FieldVal::Bool(b) => b.to_string(),
            model::FieldVal::Number(n) => n.expose_secret().clone(),
        })
    };
    let (name, kind, val) = match key.as_str() {
        "concealed" => (name.to_owned(), FieldKind::Password, text(v)),
        "totp" => (name.to_owned(), FieldKind::Totp, text(v)),
        "url" => (name.to_owned(), FieldKind::Url, text(v)),
        "email" => (name.to_owned(), FieldKind::Email, text(v)),
        "monthYear" => (
            name.to_owned(),
            FieldKind::MonthYear,
            Zeroizing::new(format_month_year(v)?),
        ),
        "date" => (
            name.to_owned(),
            FieldKind::Date,
            Zeroizing::new(format_date(
                v.as_i64().or_else(|| v.as_f64().map(|f| f as i64))?,
            )),
        ),
        "creditCardNumber" => ("number".to_owned(), FieldKind::Text, text(v)),
        // A private key (L-42): masked like every other secret.
        "sshKey" => (name.to_owned(), FieldKind::Password, text(v)),
        _ => (name.to_owned(), FieldKind::Text, text(v)),
    };
    if val.is_empty() {
        None
    } else {
        // The flag: the value came from a typed card-number field (`creditCardNumber`).
        Some((name, kind, val, key == "creditCardNumber"))
    }
}

fn convert_1pux_item(
    src: &model::PItem,
    device_id: Uuid,
    now: Millis,
    budget: &mut ImportBudget,
) -> Result<Item, ImportError> {
    let overview = &src.overview.0;
    let details = &src.details.0;
    // 1Password category -> template tag (item kinds were removed on 2026-10-30).
    let template = match src.category_uuid.as_str() {
        "003" => TAG_NOTE,
        "002" => TAG_CARD,
        "004" => TAG_IDENTITY,
        _ => TAG_LOGIN,
    };
    let title = match overview.title.as_str().trim() {
        "" => "Untitled",
        t => t,
    };
    budget.charge(title)?;
    let mut item = Item::new(title, device_id, now);
    // 1PUX `createdAt` is unix seconds; keep it as the creation time when present, else
    // `Item::new`'s `now`. A zero or missing value means "unknown".
    // No source-derived stamp may lie after the import (`now`): an overflowing value is `now`
    // too, never `u64::MAX` (a stamp restore could not go past, security scan 2026-12-05 #6).
    if let Some(created) = src.created_at.0.filter(|s| *s > 0) {
        item.created_at = Some(created.checked_mul(1000).map_or(now, |ms| ms.min(now)));
    }
    item.favorite = src.fav_index.0.unwrap_or(0) > 0;
    for tag in overview.tags.0.iter().map(String::as_str) {
        budget.charge_tag(tag, item.tags.len())?;
        item.tags.push(tag.to_owned());
    }
    budget.charge_tag(template, item.tags.len())?;
    add_template_tag(&mut item, template);
    let mut names = UsedNames::default();

    for lf in &details.login_fields.0 {
        let value = lf.value.as_str();
        if value.is_empty() {
            continue;
        }
        let (name, kind) = match lf.designation.as_str() {
            // A password-typed field designated as the username is still a secret (L-42).
            "username" if lf.field_type.as_str().trim().eq_ignore_ascii_case("p") => {
                ("username", FieldKind::Password)
            }
            "username" => ("username", FieldKind::Text),
            "password" => ("password", FieldKind::Password),
            _ => continue,
        };
        push_field(&mut item, &mut names, budget, name, kind, value, None, now)?;
    }
    // A Password-category item keeps its secret in `details.password`, not in a login field
    // (L-42). Read only when no login field already supplied the password.
    let password = details.password.as_str();
    if !password.is_empty() && !names.used.contains("password") {
        push_field(
            &mut item,
            &mut names,
            budget,
            "password",
            FieldKind::Password,
            password,
            None,
            now,
        )?;
    }
    for (name, kind, value) in [
        ("url", FieldKind::Url, overview.url.as_str()),
        ("notes", FieldKind::Notes, details.notes_plain.as_str()),
    ] {
        if !value.is_empty() {
            push_field(&mut item, &mut names, budget, name, kind, value, None, now)?;
        }
    }

    for section in &details.sections.0 {
        let title = section.title.as_str();
        for f in &section.fields.0 {
            let name = match f.title.as_str() {
                "" => f.id.as_str(),
                t => t,
            };
            let name = if name.is_empty() { "field" } else { name };
            if let Some((name, kind, val, typed_number)) = section_value(&f.value, name) {
                push_field(
                    &mut item,
                    &mut names,
                    budget,
                    &name,
                    kind,
                    &val,
                    Some(title),
                    now,
                )?;
                // A typed card number outside the card rule would show in full (security scan
                // 2026-12-05 finding 32): the tags and the claimed name are final here, so the
                // rule is asked of the finished item and anything it does not cover is a Pin.
                if typed_number {
                    let last = item.fields.len() - 1;
                    if !item.fields[last].kind.is_sensitive()
                        && !item.is_card_number(&item.fields[last])
                    {
                        item.fields[last].kind = FieldKind::Pin;
                    }
                }
            }
        }
    }

    // `Hist` already holds only the ten newest values, newest first. Entries dated after `now`
    // (or saturated) cannot keep that stamp, and history deletion is keyed by stamp, so they get
    // distinct ones in their order: `now`, `now - 1`, ... stepping past any stamp another entry
    // of the item already uses. In-range entries (and 0 = unknown) keep their stamp.
    let mut used: std::collections::HashSet<Millis> = details
        .password_history
        .0
        .iter()
        .map(|(t, _)| *t)
        .filter(|t| *t <= now)
        .collect();
    let mut next = now;
    for (replaced_at, v) in &details.password_history.0 {
        budget.charge_history(v.expose_secret())?;
        let at = if *replaced_at > now {
            while used.contains(&next) && next > 1 {
                next -= 1;
            }
            used.insert(next);
            next
        } else {
            *replaced_at
        };
        item.history.push(HistoryEntry {
            value: SecretString::new(v.expose_secret().clone()),
            replaced_at: at,
            // Imported history is not tied to a field id (lead decision: importers only
            // gain ids through `Field::new`, nothing else changes).
            field_id: None,
            rev: None,
        });
    }
    // The normal form every other writer keeps: sorted, no duplicate (value, stamp).
    crate::vault::merge::normalize_history(&mut item.history);
    Ok(item)
}

/// State of one running 1PUX import, reached from [`model::Items`] while the JSON streams
/// past (serde's visitors cannot carry it any other way).
struct Sink {
    budget: ImportBudget,
    items: Vec<Item>,
    error: Option<ImportError>,
    device_id: Uuid,
    now: Millis,
}

thread_local! {
    static SINK: RefCell<Option<Sink>> = const { RefCell::new(None) };
}

impl Sink {
    /// Tell the reader how much of the budget the next item's strings may take.
    fn publish_room(&self) {
        model::set_room(self.budget.room(), self.budget.max_bytes, self.budget.items);
    }
}

/// Map one finished 1PUX item into the running import. `Err` stops the parse; the reason is
/// kept in the sink.
fn sink_item(src: model::PItem) -> Result<(), ()> {
    SINK.with(|cell| {
        let mut guard = cell.borrow_mut();
        let sink = guard.as_mut().ok_or(())?;
        if src.state.as_str() != "active" {
            return Ok(());
        }
        // The tree's strings stay alive while they are copied into the item, so they are
        // charged alongside the copies until the item is built: the converted items, the tree
        // and the item being built never together pass the budget.
        let loan = model::tree_text();
        sink.budget.bytes = sink.budget.bytes.saturating_add(loan);
        let step = sink
            .budget
            .reserve_item()
            .and_then(|()| convert_1pux_item(&src, sink.device_id, sink.now, &mut sink.budget));
        sink.budget.bytes = sink.budget.bytes.saturating_sub(loan);
        match step {
            Ok(item) => {
                sink.items.push(item);
                sink.publish_room();
                Ok(())
            }
            Err(e) => {
                sink.error = Some(e);
                Err(())
            }
        }
    })
}

/// Where the running import stood: items converted and budget spent.
#[derive(Clone, Copy, Default)]
struct SinkMark {
    items: usize,
    budget_items: usize,
    budget_bytes: usize,
}

fn sink_mark() -> SinkMark {
    SINK.with(|cell| {
        cell.borrow()
            .as_ref()
            .map_or_else(SinkMark::default, |s| SinkMark {
                items: s.items.len(),
                budget_items: s.budget.items,
                budget_bytes: s.budget.bytes,
            })
    })
}

/// Undo every item converted since `mark`, and its charges: a repeated `items`, `vaults` or
/// `accounts` key replaces the earlier list (last wins, as in the value tree this reader
/// replaced). A no-op when nothing was converted since.
fn sink_rollback(mark: SinkMark) {
    SINK.with(|cell| {
        if let Some(sink) = cell.borrow_mut().as_mut()
            && sink.items.len() > mark.items
        {
            sink.items.truncate(mark.items);
            // A replaced list of many items must not leave its capacity behind.
            sink.items.shrink_to_fit();
            sink.budget.items = mark.budget_items;
            sink.budget.bytes = mark.budget_bytes;
            sink.publish_room();
        }
    });
}

/// Clears [`SINK`] when the import ends, whatever the path.
struct SinkGuard;

impl Drop for SinkGuard {
    fn drop(&mut self) {
        SINK.with(|cell| cell.borrow_mut().take());
        model::reset();
    }
}

/// Imports a 1Password `.1pux` archive (zip containing `export.data` JSON).
///
/// Archived items (`state != "active"`) are skipped. Imported items get fresh ids and
/// `modified_at = now` on the item and every field; `created_at` is the source's `createdAt`
/// (seconds, converted to millis, at most `now`) when present, else `now`; password-history
/// times are likewise at most `now`. Unknown keys are ignored. Errors
/// never contain item values. More than 100 000 active items, or more than 64 MiB of imported
/// text, is [`ImportError::TooLarge`] (security review 2026-11-26 L-16).
pub fn import_1pux(bytes: &[u8], device_id: Uuid, now: Millis) -> Result<Vec<Item>, ImportError> {
    use std::io::Read;

    check_zip_entry_count(bytes)?;
    let mut zip = zip::ZipArchive::new(std::io::Cursor::new(bytes))
        .map_err(|_| malformed("not a valid zip archive"))?;
    check_opened_entry_count(zip.len())?;
    let index = zip
        .index_for_name("export.data")
        .ok_or_else(|| malformed("missing export.data"))?;
    // Bound `export.data` from the central directory *before* any inflation (bug hunt
    // 2026-11-06 M2): `by_index_raw` hands back the entry's metadata without building a
    // decompressor, and `size()` is the uncompressed size the archive declares. The archive
    // as a whole is not bounded here (a real 1PUX carries document attachments under
    // `files/`, which this importer never opens), so this is the only bound on the JSON the
    // caller ends up holding. The declared size can lie, so the inflate path below keeps its
    // own `take(MAX + 1)` backstop; together they refuse both an honest oversize entry (before
    // reading a byte of it) and a zip bomb that declares itself small. (zip 9 also stops one
    // byte past the declared size and fails the read, which surfaces as `Malformed`; the
    // backstop does not depend on that.)
    let declared = zip
        .by_index_raw(index)
        .map_err(|_| malformed("cannot read export.data"))?
        .size();
    if declared > MAX_EXPORT_DATA {
        return Err(too_large("export.data is larger than 16 MiB"));
    }
    let file = zip
        .by_index(index)
        .map_err(|_| malformed("cannot read export.data"))?;
    // Sized up front from the (already bounded) declared size, so reading does not grow the
    // buffer by reallocation and leave unwiped, freed copies of the JSON behind.
    let mut data = Zeroizing::new(Vec::with_capacity(declared as usize));
    file.take(MAX_EXPORT_DATA + 1)
        .read_to_end(&mut data)
        .map_err(|_| malformed("cannot read export.data"))?;
    if data.len() as u64 > MAX_EXPORT_DATA {
        return Err(too_large("export.data inflates past 16 MiB"));
    }
    // The JSON is read into typed structs that name only the keys used (see `model`), item by
    // item: nothing the importer does not read is built, one item's tree is alive at a time,
    // and that tree is bounded while it is read by the per-item caps and the budget's room.
    // Text the item model keeps secret is held in `SecretString`s from the moment it leaves
    // the parser, and the raw buffer is wiped. serde_json's own scratch buffer for strings
    // with escapes is not (see the security note on `model`).
    SINK.with(|cell| {
        let sink = Sink {
            budget: ImportBudget::new(MAX_IMPORT_ITEMS, MAX_IMPORT_BYTES),
            items: Vec::new(),
            error: None,
            device_id,
            now,
        };
        model::reset();
        sink.publish_room();
        *cell.borrow_mut() = Some(sink);
    });
    let _guard = SinkGuard;
    let parsed = serde_json::from_slice::<model::LStruct<model::PRoot>>(&data);
    let mut sink = SINK
        .with(|cell| cell.borrow_mut().take())
        .ok_or_else(|| malformed("export.data is not valid JSON"))?;
    if let Some(e) = sink.error.take() {
        return Err(e);
    }
    if let Err(e) = parsed {
        // A cap hit while reading is a serde error with a marked message.
        return Err(match e.to_string().strip_prefix(model::LIMIT_PREFIX) {
            Some(text) => too_large(text.split(" at line ").next().unwrap_or(text)),
            None => malformed("export.data is not valid JSON"),
        });
    }
    Ok(sink.items)
}
