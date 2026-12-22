//! Edit mode, new items, delete and the unsaved-changes guard (specs/05-ui.md §2.3, §3).
//!
//! The `EditBuffer` lives in `AppState::mode` and is the single source of truth while
//! editing: the editor view writes every keystroke into it as a `SecretString`, and the
//! global ⌘S handler saves it without needing the view. Field values never leave
//! `SecretString` here.

use gpui::{Context, SharedString};
use vault_core::{
    ExposeSecret, Field, FieldKind, HistoryEntry, Item, Millis, SecretString, Totp, UnlockedVault,
    Uuid, VaultError,
};

use super::{AppState, ChooseIntent, DeletedElsewhere, Filter, FocusTarget, Mode};
use crate::icon::{self, Move, PickerCell, PickerCursor};
use crate::templates::Template;
use crate::text;

/// A password-history removal staged in the editor and applied on Save.
///
/// At format 5 an entry is named by its id ([`HistoryEntry::rev`]): one row, one record,
/// even when another field's entry shares its stamp (both set in one save). Below 5 (a
/// Touch ID session not yet upgraded) entries have no id and core deletes by stamp, so a
/// removal names every entry at that stamp, exactly as before format 5. The id is only held
/// and compared: `Debug` prints no byte of it.
#[derive(Clone, PartialEq, Eq)]
pub enum HistoryRemoval {
    /// The entry with this id (format 5).
    Entry(vault_core::item::Rev),
    /// Every entry with this `replaced_at` (below format 5).
    Stamp(Millis),
}

impl HistoryRemoval {
    /// The removal that names `h`: by its id when it has one, else by its stamp.
    pub fn of(h: &HistoryEntry) -> Self {
        match &h.rev {
            Some(rev) => Self::Entry(rev.clone()),
            None => Self::Stamp(h.replaced_at),
        }
    }

    /// Whether this removal takes `h`.
    pub fn names(&self, h: &HistoryEntry) -> bool {
        match self {
            Self::Entry(rev) => h.rev.as_ref() == Some(rev),
            Self::Stamp(at) => h.replaced_at == *at,
        }
    }
}

impl std::fmt::Debug for HistoryRemoval {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Entry(_) => f.write_str("Entry(..)"),
            Self::Stamp(at) => f.debug_tuple("Stamp").field(at).finish(),
        }
    }
}

/// A plain clone of the item being edited, plus what the editor needs to track rows.
#[derive(Debug, Clone)]
pub struct EditBuffer {
    /// Title and fields are edited in place; everything else is carried through.
    pub item: Item,
    /// The item as it was when editing began (the template for a new item).
    original: Item,
    /// Stable per-row keys, parallel to `item.fields`; the view keys its inputs by them.
    pub keys: Vec<u64>,
    next_key: u64,
    /// Inline validation or save error ("Title required").
    pub error: Option<SharedString>,
    /// Rows whose value was set from outside the editor (generator "Use"); the view
    /// copies these into its inputs and clears the list.
    pub pushed: Vec<u64>,
    /// Rows the user touched that also changed on another device ("changed remotely").
    pub remote_fields: Vec<u64>,
    /// Same for the title.
    pub remote_title: bool,
    /// Text in the tag input not yet committed with Enter or a comma; Save commits it.
    pub tag_draft: String,
    /// Password-history entries the user removed in this edit (by id at format 5, by
    /// stamp below). Applied on Save ([`remove_history`]), dropped on Cancel.
    pub removed_history: Vec<HistoryRemoval>,
    /// The icon picker popover: `Some(cursor)` while open. `item.icon` holds the choice.
    pub icon_picker: Option<PickerCursor>,
    /// Image icons sealed during this edit: their references are already on the stored
    /// item (hidden). Save keeps the one `item.icon` names; Cancel removes them all.
    pub icon_added: Vec<Uuid>,
    /// A chosen image is being checked, scaled and sealed.
    pub icon_loading: bool,
    /// The last title input was cut to [`Self::FIELD_LIMIT_BYTES`].
    pub limited_title: bool,
    /// Rows whose last name input was cut to [`Self::FIELD_LIMIT_BYTES`].
    pub limited_names: Vec<u64>,
    /// Rows whose last value input (typed, generated or scanned) was cut likewise.
    pub limited_values: Vec<u64>,
    /// The last tag input was cut: the note to show, [`Self::TAG_LIMIT_MESSAGE`] (the tag
    /// past [`vault_core::item::MAX_TAG_LEN`]) or [`Self::FIELD_LIMIT_MESSAGE`] (the whole
    /// input past [`Self::FIELD_LIMIT_BYTES`]).
    pub limited_tag: Option<&'static str>,
    /// Row just added from "Add field": the editor focuses and reveals it once its
    /// inputs exist (05 §2.5, owner 2026-11-12). Dropped with the buffer on Cancel.
    pub focus_row: Option<u64>,
    /// [`Self::rev`].
    rev: u64,
}

/// Source of [`EditBuffer::rev`] values, process-wide so no two buffers ever share one.
static NEXT_REV: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

fn next_rev() -> u64 {
    NEXT_REV.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

/// The first [`EditBuffer::FIELD_LIMIT_BYTES`] of `text`, ending on a character
/// boundary, when `text` is longer; `None` when it fits.
fn capped(text: &str) -> Option<&str> {
    let limit = EditBuffer::FIELD_LIMIT_BYTES;
    (text.len() > limit).then(|| &text[..text.floor_char_boundary(limit)])
}

/// The tag input's text cut so the tag it commits (trimmed, leading `#` stripped, as
/// [`normalize_tag`]) is at most [`vault_core::item::MAX_TAG_LEN`] bytes, ending on a
/// character boundary (owner decision 2026-12-12); `None` when it fits. The leading spaces
/// and `#` are kept, so the input shows the typed text up to the cut.
fn capped_tag(raw: &str) -> Option<&str> {
    let body = raw.trim_start().trim_start_matches('#').trim_start();
    let start = raw.len() - body.len();
    let body = body.trim_end();
    let limit = vault_core::item::MAX_TAG_LEN;
    (body.len() > limit).then(|| &raw[..start + body.floor_char_boundary(limit)])
}

/// Puts `key` in `keys` when `limited`, else takes it out.
fn mark_limited(keys: &mut Vec<u64>, key: u64, limited: bool) {
    keys.retain(|k| *k != key);
    if limited {
        keys.push(key);
    }
}

/// `value` cut like [`capped`], or `None` when it fits.
fn capped_secret(value: &SecretString) -> Option<SecretString> {
    capped(value.expose_secret()).map(|c| SecretString::new(c.to_owned()))
}

impl EditBuffer {
    /// Largest text one field may hold, in UTF-8 bytes: the title, a field's name or
    /// value, a tag. Input past it is cut (owner decision 2026-11-06), far below the
    /// vault's 64 MiB read cap.
    pub const FIELD_LIMIT_BYTES: usize = 1024 * 1024;

    /// Inline note next to a field whose input was cut to [`Self::FIELD_LIMIT_BYTES`].
    pub const FIELD_LIMIT_MESSAGE: &str = "Field limited to 1 MiB";

    /// The same note under the tag input when a tag was cut to
    /// [`vault_core::item::MAX_TAG_LEN`] bytes.
    pub const TAG_LIMIT_MESSAGE: &str = "Tag limited to 256 bytes";

    pub fn new(item: Item) -> Self {
        let keys = (0..item.fields.len() as u64).collect();
        Self {
            next_key: item.fields.len() as u64,
            original: item.clone(),
            item,
            keys,
            error: None,
            pushed: Vec::new(),
            remote_fields: Vec::new(),
            remote_title: false,
            tag_draft: String::new(),
            removed_history: Vec::new(),
            icon_picker: None,
            icon_added: Vec::new(),
            icon_loading: false,
            limited_title: false,
            limited_names: Vec::new(),
            limited_values: Vec::new(),
            limited_tag: None,
            focus_row: None,
            rev: next_rev(),
        }
    }

    /// Changes whenever the buffer may have changed (security review 2026-12-11 I-41): set
    /// fresh at creation and by [`Self::touch`], which every mutable borrow of the buffer
    /// in `AppState` calls. Equal revisions mean equal contents, so the editor's per-frame
    /// notice refresh can skip a frame in which neither it nor the vault moved.
    pub fn rev(&self) -> u64 {
        self.rev
    }

    /// Marks the buffer changed (see [`Self::rev`]).
    pub fn touch(&mut self) {
        self.rev = next_rev();
    }

    /// The row to focus after an add, once; see [`Self::focus_row`].
    pub fn take_focus_row(&mut self) -> Option<u64> {
        self.focus_row.take()
    }

    /// Sets the title, cut to [`Self::FIELD_LIMIT_BYTES`]. Returns the kept text when it was cut
    /// (the title input should then show just that).
    pub fn set_title(&mut self, title: String) -> Option<String> {
        let cut = capped(&title).map(str::to_owned);
        self.limited_title = cut.is_some();
        self.item.title = cut.clone().unwrap_or(title);
        cut
    }

    /// Sets row `key`'s name, cut like [`Self::set_title`].
    pub fn set_name(&mut self, key: u64, name: String) -> Option<String> {
        let cut = capped(&name).map(str::to_owned);
        mark_limited(&mut self.limited_names, key, cut.is_some());
        if let Some(f) = self.field_mut(key) {
            f.name = cut.clone().unwrap_or(name);
        }
        cut
    }

    /// Sets row `key`'s value, cut to [`Self::FIELD_LIMIT_BYTES`]. A cut value is pushed back
    /// to the row's input (`pushed`) so the input holds what will be saved.
    pub fn set_value(&mut self, key: u64, value: SecretString) {
        let cut = capped_secret(&value);
        let limited = cut.is_some();
        mark_limited(&mut self.limited_values, key, limited);
        if let Some(f) = self.field_mut(key) {
            f.value = cut.unwrap_or(value);
            if limited {
                self.push_to_input(key);
            }
        }
    }

    /// Sets row `key`'s value from outside the editor (generator "Use", QR scan): capped
    /// like [`Self::set_value`], and always pushed to the row's input. Returns false when
    /// there is no such row.
    pub fn fill_value(&mut self, key: u64, value: SecretString) -> bool {
        if self.index(key).is_none() {
            return false;
        }
        self.set_value(key, value);
        self.push_to_input(key);
        true
    }

    fn push_to_input(&mut self, key: u64) {
        if !self.pushed.contains(&key) {
            self.pushed.push(key);
        }
    }

    /// Sets row `key`'s icon (`None`: "No icon"). Section rows carry none (05 "Field icons").
    pub fn set_field_icon(&mut self, key: u64, icon: Option<String>) {
        if let Some(f) = self.field_mut(key).filter(|f| f.kind != FieldKind::Section) {
            f.icon = icon;
        }
    }

    /// True when row `key`'s name or value was cut: the row shows the limit note.
    pub fn row_limited(&self, key: u64) -> bool {
        self.limited_names.contains(&key) || self.limited_values.contains(&key)
    }

    /// Image attachments Save removes: the image the item had when editing began and the
    /// images added in this edit, minus the one `item.icon` names now. So a replaced
    /// image, and an image given up for Automatic, a symbol or a colour, lose their
    /// reference in the same vault edit that writes the icon.
    pub fn icon_refs_dropped_on_save(&self) -> Vec<Uuid> {
        let original = self.original.icon.as_ref().and_then(icon::image_attachment);
        let kept = self.item.icon.as_ref().and_then(icon::image_attachment);
        super::icon_images::minus(
            original.into_iter().chain(self.icon_added.iter().copied()),
            kept,
        )
    }

    /// Whether `h` is the value its field holds now (format 5), asked of the item as it
    /// was stored when editing began, never of the buffer (which may hold an unsaved new
    /// value). Such an entry is not a previous value: it is not listed and not removable.
    pub fn is_current_value(&self, h: &HistoryEntry) -> bool {
        // No id, no current value (every entry below 5): skips the field lookup.
        h.rev.is_some() && self.original.is_current_value(h)
    }

    /// Whether a staged removal takes `h`.
    pub fn is_removed(&self, h: &HistoryEntry) -> bool {
        self.removed_history.iter().any(|r| r.names(h))
    }

    /// Password-history entries still shown: the item's previous values (no current-value
    /// entry) minus pending removals.
    pub fn history(&self) -> impl Iterator<Item = &HistoryEntry> {
        self.item
            .history
            .iter()
            .filter(|h| !self.is_current_value(h) && !self.is_removed(h))
    }

    /// Trash button on a history entry: marks the entry `removal` names for removal.
    pub fn remove_history(&mut self, removal: HistoryRemoval) {
        let known = self.history().any(|h| removal.names(h));
        if known && !self.removed_history.contains(&removal) {
            self.removed_history.push(removal);
        }
    }

    /// "Clear history": marks every entry shown when editing began that `only` selects
    /// (one disclosure's entries) for removal. Entries another device adds meanwhile are
    /// not touched.
    pub fn clear_history(&mut self, only: impl Fn(&HistoryEntry) -> bool) {
        let mut add: Vec<HistoryRemoval> = Vec::new();
        for h in self.history().filter(|h| only(h)) {
            // Below 5 two merged entries can share a stamp; core removes them together.
            let r = HistoryRemoval::of(h);
            if !add.contains(&r) {
                add.push(r);
            }
        }
        self.removed_history.extend(add);
    }

    /// The field row `field` started as when editing began (same field id), if any. A row
    /// added in this edit has a fresh id and no original.
    fn original_of(&self, field: &Field) -> Option<&Field> {
        self.original.field_by_id(field.id)
    }

    /// Recomputes the "changed remotely" marks against `stored`, the item as it is in the
    /// vault after a merge. A row is marked when the user changed it here and the stored
    /// field with the same id no longer matches `original` (or is gone).
    pub fn mark_remote(&mut self, stored: &Item) {
        self.remote_fields = self
            .keys
            .iter()
            .zip(&self.item.fields)
            .filter_map(|(key, field)| {
                let of = self.original_of(field)?;
                let touched = !same_field(field, of);
                let remote = stored
                    .field_by_id(of.id)
                    .is_none_or(|sf| !same_field(sf, of));
                (touched && remote).then_some(*key)
            })
            .collect();
        let original = &self.original;
        self.remote_title = self.item.title != original.title && stored.title != original.title;
    }

    /// Index of the row with `key`.
    pub fn index(&self, key: u64) -> Option<usize> {
        self.keys.iter().position(|k| *k == key)
    }

    pub fn field(&self, key: u64) -> Option<&Field> {
        self.index(key).map(|i| &self.item.fields[i])
    }

    fn field_mut(&mut self, key: u64) -> Option<&mut Field> {
        self.index(key).map(|i| &mut self.item.fields[i])
    }

    /// True when title, tags or fields differ from where editing started.
    pub fn has_changes(&self) -> bool {
        self.item.title != self.original.title
            || self.item.tags != self.original.tags
            || self.item.icon != self.original.icon
            || self.draft_adds_tag()
            || !self.removed_history.is_empty()
            || self.item.fields.len() != self.original.fields.len()
            || self
                .item
                .fields
                .iter()
                .zip(&self.original.fields)
                .any(|(a, b)| !same_field(a, b))
    }

    /// Appends a field of `kind` with a unique default name; returns its key.
    pub fn add_field(&mut self, kind: FieldKind) -> u64 {
        // A field added here starts with a capital, as its name will be typed (owner
        // 2026-10-31): the kind's label ("Text", "URL", "One-time code"). Template and
        // existing names keep their own spelling. "Text" next to an existing "text"
        // counts as taken, so the new one is numbered.
        let base = kind_name(kind).to_owned();
        let mut name = base.clone();
        let mut n = 2;
        while self
            .item
            .fields
            .iter()
            .any(|f| f.name.to_lowercase() == name.to_lowercase())
        {
            name = format!("{base} {n}");
            n += 1;
        }
        let key = self.next_key;
        self.next_key += 1;
        // modified_at 0 = "new"; the save stamps it.
        self.item
            .fields
            .push(Field::new(name, kind, SecretString::new(String::new()), 0));
        self.keys.push(key);
        key
    }

    pub fn remove_field(&mut self, key: u64) {
        if let Some(i) = self.index(key) {
            self.item.fields.remove(i);
            self.keys.remove(i);
        }
    }

    /// Moves the row `key` to position `to` (clamped).
    pub fn move_field(&mut self, key: u64, to: usize) {
        let Some(from) = self.index(key) else {
            return;
        };
        let to = to.min(self.keys.len() - 1);
        let field = self.item.fields.remove(from);
        let k = self.keys.remove(from);
        self.item.fields.insert(to, field);
        self.keys.insert(to, k);
    }

    /// Adds a tag typed by the user: trimmed, leading `#` stripped. Blank tags and
    /// case-insensitive duplicates are ignored. Returns true if the tag was added.
    pub fn add_tag(&mut self, raw: &str) -> bool {
        push_tag(&mut self.item.tags, raw)
    }

    pub fn remove_tag(&mut self, ix: usize) {
        if ix < self.item.tags.len() {
            self.item.tags.remove(ix);
        }
    }

    /// Takes the tag input's text as the draft. Every comma-terminated part is committed
    /// as a tag; returns the text after the last comma when there was one (the input
    /// should then show just that).
    /// Text past [`Self::FIELD_LIMIT_BYTES`] is cut first; then each tag (committed parts
    /// and the draft) is cut by [`capped_tag`], and the kept text returned.
    pub fn type_tags(&mut self, text: &str) -> Option<String> {
        let cut = capped(text);
        let mut limited = cut.map(|_| Self::FIELD_LIMIT_MESSAGE);
        let text = cut.unwrap_or(text);
        let (done, rest) = match text.rsplit_once(',') {
            Some((done, rest)) => (Some(done), rest),
            None => (None, text),
        };
        for part in done.into_iter().flat_map(|d| d.split(',')) {
            let part_cut = capped_tag(part);
            if part_cut.is_some() {
                limited = Some(Self::TAG_LIMIT_MESSAGE);
            }
            self.add_tag(part_cut.unwrap_or(part));
        }
        let rest_cut = capped_tag(rest);
        if rest_cut.is_some() {
            limited = Some(Self::TAG_LIMIT_MESSAGE);
        }
        let rest = rest_cut.unwrap_or(rest);
        self.limited_tag = limited;
        self.tag_draft = rest.to_owned();
        (done.is_some() || cut.is_some() || rest_cut.is_some()).then(|| rest.to_owned())
    }

    /// True when committing the draft would add a tag (not blank, not a duplicate).
    fn draft_adds_tag(&self) -> bool {
        normalize_tag(&self.tag_draft)
            .is_some_and(|d| !crate::templates::has_tag(&self.item.tags, &d))
    }

    /// Enter in the tag input: commits the draft. The input is then cleared (without a
    /// Change event), so the limit note goes too.
    pub fn commit_tag_draft(&mut self) {
        self.limited_tag = None;
        let draft = std::mem::take(&mut self.tag_draft);
        self.add_tag(&draft);
    }

    /// Parse status shown under one-time-code row `key`: `(valid, message)`. `None` for
    /// other rows and for an empty value.
    pub fn totp_hint(&self, key: u64) -> Option<(bool, &'static str)> {
        let field = self.field(key).filter(|f| f.kind == FieldKind::Totp)?;
        let raw = field.value.expose_secret().trim();
        if raw.is_empty() {
            return None;
        }
        Some(if Totp::parse_uri(raw).is_ok() {
            (true, TOTP_VALID)
        } else if !looks_like_uri(raw) && Totp::from_secret_base32(raw).is_ok() {
            (true, TOTP_VALID_SECRET)
        } else {
            (false, TOTP_INVALID)
        })
    }

    /// Validates and returns the item to write: trimmed title, names and tags, a pending
    /// tag committed, and one-time-code values stored as `otpauth://` URIs (01 §4).
    fn finished(&self) -> Result<Item, SharedString> {
        let mut item = self.item.clone();
        item.title = item.title.trim().to_owned();
        if item.title.is_empty() {
            return Err("Title required".into());
        }
        push_tag(&mut item.tags, &self.tag_draft);
        // Only rows the user added or changed: an untouched field must stay byte-identical,
        // or `apply_edit` would see a change and overwrite a value merged in meanwhile.
        for f in item.fields.iter_mut() {
            let untouched = self
                .original
                .field_by_id(f.id)
                .is_some_and(|of| same_field(f, of));
            if f.kind != FieldKind::Totp || untouched {
                continue;
            }
            f.value = normalize_totp(&f.value, &item.title);
        }
        // Names are labels (01 §4, field ids 2026-10-31): two fields may share one and a
        // name may be empty. Only surrounding spaces are trimmed, and only on rows whose
        // name changed, so an untouched field stays byte-identical.
        for f in item.fields.iter_mut() {
            let changed = self
                .original
                .field_by_id(f.id)
                .is_none_or(|of| of.name != f.name);
            if changed {
                f.name = f.name.trim().to_owned();
            }
        }
        Ok(item)
    }
}

/// Status lines under a one-time-code field in the editor.
const TOTP_VALID: &str = "Valid one-time code";
const TOTP_VALID_SECRET: &str = "Valid one-time code secret (saved as an otpauth:// URI)";
const TOTP_INVALID: &str = "Not a valid otpauth URI or base32 secret";

/// A typed tag, trimmed and without leading `#`; `None` when nothing is left.
fn normalize_tag(raw: &str) -> Option<String> {
    let tag = raw.trim().trim_start_matches('#').trim();
    (!tag.is_empty()).then(|| tag.to_owned())
}

/// Appends `raw` to `tags` unless it is blank or already there (case-insensitively).
fn push_tag(tags: &mut Vec<String>, raw: &str) -> bool {
    let Some(tag) = normalize_tag(raw) else {
        return false;
    };
    if crate::templates::has_tag(tags, &tag) {
        return false;
    }
    tags.push(tag);
    true
}

/// True when `s` starts like a URI (`scheme:`), so it is never taken for a bare secret.
fn looks_like_uri(s: &str) -> bool {
    s.split_once(':').is_some_and(|(scheme, _)| {
        !scheme.is_empty()
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c))
    })
}

/// The value to store for a one-time-code field: trimmed; a bare base32 secret becomes
/// `otpauth://totp/<title>?secret=…`. Anything else (a URI, or text that parses as
/// neither) is stored trimmed as typed; the editor flags it.
fn normalize_totp(value: &SecretString, title: &str) -> SecretString {
    let raw = value.expose_secret().trim();
    if looks_like_uri(raw) || raw.is_empty() {
        return SecretString::new(raw.to_owned());
    }
    let Ok(totp) = Totp::from_secret_base32(raw) else {
        return SecretString::new(raw.to_owned());
    };
    // `to_uri` has an empty label for a bare secret; put the item title there.
    let uri = totp.to_uri();
    let query = uri.expose_secret().split_once('?').map_or("", |(_, q)| q);
    let label = percent_encode(title);
    let mut out = String::with_capacity(16 + label.len() + query.len());
    out.push_str("otpauth://totp/");
    out.push_str(&label);
    out.push('?');
    out.push_str(query);
    SecretString::new(out)
}

/// Percent-encodes everything but RFC 3986 unreserved characters (for the URI label).
fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

pub(super) fn same_field(a: &Field, b: &Field) -> bool {
    a.name == b.name
        && a.kind == b.kind
        && a.icon_name() == b.icon_name()
        && a.value.expose_secret() == b.value.expose_secret()
}

/// User-facing label of a field kind ("Add field" menu and the chip next to a field).
pub fn kind_name(kind: FieldKind) -> &'static str {
    match kind {
        FieldKind::Text => "Text",
        FieldKind::Password => "Password",
        FieldKind::Pin => "PIN",
        FieldKind::Totp => "One-time code",
        FieldKind::Url => "URL",
        FieldKind::Notes => "Notes",
        FieldKind::Email => "Email",
        FieldKind::Date => "Date",
        FieldKind::MonthYear => "Month/year",
        FieldKind::Section => "Section",
        FieldKind::Other => FieldKind::Other.as_str(),
    }
}

/// The kinds the "Add field" menu offers, in menu order. Unknown kinds are never offered.
pub const ADDABLE_KINDS: [FieldKind; 10] = [
    FieldKind::Text,
    FieldKind::Password,
    FieldKind::Pin,
    FieldKind::Totp,
    FieldKind::Url,
    FieldKind::Notes,
    FieldKind::Email,
    FieldKind::Date,
    FieldKind::MonthYear,
    // A heading row (01 §4 `"section"`): a name and no value.
    FieldKind::Section,
];

/// Where the user was going when the unsaved-changes guard stopped them.
#[derive(Debug, Clone, PartialEq)]
pub enum Navigation {
    Select(Uuid),
    Offset(isize),
    Filter(Filter),
    New(Template, String),
    Edit,
    SwitchVault(ChooseIntent),
    /// "Restore…" in Settings ▸ Sync & Backup.
    Restore(std::path::PathBuf),
    /// A Settings ▸ Security operation; "Discard" reopens that tab.
    Security,
}

/// Writes an edit over the stored item, touching only what the user changed.
///
/// Rows map to stored fields by field id (01 §4): a row whose id was in `original` is
/// that field, a row with a fresh id is new. Untouched fields keep whatever the stored
/// item has now, so a change merged in while editing survives. A changed field starts
/// from the stored field with its id (keeping its stamp and extras) and takes the name,
/// kind and value from the row; core's `update` bumps it, so a rename is an edit, not a
/// delete and add. A field the user removed is left out, and `update` writes its
/// `removed_fields` marker. Fields added to the stored item meanwhile are kept.
///
/// A changed password or PIN goes through `set_field` first, by id, so the old value lands
/// in the history (with its `field_id`) even when the field was also renamed.
fn apply_edit(
    v: &mut UnlockedVault,
    item: Item,
    original: &Item,
    now: u64,
) -> Result<Uuid, VaultError> {
    let id = item.id;
    for f in &item.fields {
        let Some(of) = original.field_by_id(f.id) else {
            continue;
        };
        // The kinds core keeps history for (`merge::keeps_history`, crate-private):
        // password and, since 2026-11-15, PIN.
        let keeps = |k: FieldKind| matches!(k, FieldKind::Password | FieldKind::Pin);
        let changed_password = keeps(of.kind)
            && f.kind == of.kind
            && of.value.expose_secret() != f.value.expose_secret();
        let stored_password = v
            .get(id)
            .and_then(|it| it.field_by_id(f.id))
            .is_some_and(|s| s.kind == of.kind);
        if changed_password && stored_password {
            v.set_field(id, f.id, f.value.clone(), now)?;
        }
    }
    let title_changed = item.title != original.title;
    let tags_changed = item.tags != original.tags;
    let icon_changed = item.icon != original.icon;
    v.update(id, now, |it| {
        if title_changed {
            it.title = item.title;
        }
        if tags_changed {
            it.tags = item.tags;
        }
        if icon_changed {
            it.icon = item.icon;
        }
        let mut stored = std::mem::take(&mut it.fields);
        let mut fields = Vec::with_capacity(item.fields.len());
        for bf in item.fields {
            let take = |stored: &mut Vec<Field>| {
                stored
                    .iter()
                    .position(|s| s.id == bf.id)
                    .map(|p| stored.remove(p))
            };
            let Some(of) = original.field_by_id(bf.id) else {
                // Added in this edit (a fresh id): new; the save stamps it.
                fields.push(Field {
                    modified_at: 0,
                    ..bf
                });
                continue;
            };
            let sf = take(&mut stored);
            if same_field(&bf, of) {
                // Untouched: whatever is stored now (removed remotely: stays removed).
                fields.extend(sf);
                continue;
            }
            fields.push(match sf {
                // Same id, same stamp: `update` sees the change and bumps it.
                Some(s) => Field {
                    name: bf.name,
                    kind: bf.kind,
                    value: bf.value,
                    icon: bf.icon,
                    ..s
                },
                // Removed remotely but edited here: back, stamped past the marker.
                None => Field {
                    modified_at: 0,
                    ..bf
                },
            });
        }
        // Added to the stored item meanwhile (not in the original): keep.
        fields.extend(
            stored
                .into_iter()
                .filter(|s| original.field_by_id(s.id).is_none()),
        );
        it.fields = fields;
    })?;
    Ok(id)
}

/// Applies the staged history removals `removed` to item `id`, one core call each.
///
/// By id (format 5): `remove_history_entry_by_rev`. Its two refusals besides an unknown
/// item are checked here first, against the stored item, and skipped as benign: no entry
/// with that id any more (a merge took it meanwhile: already gone), or the entry now holds
/// its field's current value (not a previous value: it is no longer listed, and a marker
/// would name the value in use). Any error that is left is real and fails the Save.
///
/// By stamp (below 5): `remove_history_entry` as before format 5, skipped when no entry has
/// the stamp any more. If the session was upgraded to 5 after the removal was staged, each
/// stored entry at that stamp that is not a current value is removed by its id instead, so
/// the stamp call's "current value" refusal cannot abort the Save.
fn remove_history(
    v: &mut UnlockedVault,
    id: Uuid,
    removed: &[HistoryRemoval],
    now: u64,
) -> Result<(), VaultError> {
    for removal in removed {
        let at_5 = v.header().format_version >= vault_core::format::VALUE_ID_VERSION;
        let Some(item) = v.get(id) else {
            return Ok(());
        };
        let targets: Vec<_> = item
            .history
            .iter()
            .filter(|h| removal.names(h) && !item.is_current_value(h))
            .filter_map(|h| h.rev.clone())
            .collect();
        match removal {
            HistoryRemoval::Stamp(stamp) if !at_5 => {
                if item.history.iter().any(|h| h.replaced_at == *stamp) {
                    v.remove_history_entry(id, *stamp, now)?;
                }
            }
            _ => {
                for rev in &targets {
                    v.remove_history_entry_by_rev(id, rev, now)?;
                }
            }
        }
    }
    Ok(())
}

/// Removes the image-icon attachment references `ids` from item `id` (Save, see
/// [`EditBuffer::icon_refs_dropped_on_save`]). One already gone (a merge removed it) is
/// skipped. The blobs go with orphan cleanup.
fn drop_icon_attachments(
    v: &mut UnlockedVault,
    id: Uuid,
    ids: &[Uuid],
    now: u64,
) -> Result<(), VaultError> {
    for a in ids {
        if v.get(id).is_some_and(|it| it.attachment(*a).is_some()) {
            v.remove_attachment_ref(id, *a, now)?;
        }
    }
    Ok(())
}

/// Save: when item `id`'s icon is an image whose attachment reference is gone (removed
/// on another device between the add and Save, say), clears the icon rather than write
/// a dangling one.
fn clear_dangling_image_icon(v: &mut UnlockedVault, id: Uuid, now: u64) -> Result<(), VaultError> {
    let dangling = v.get(id).is_some_and(|it| {
        it.icon
            .as_ref()
            .and_then(icon::image_attachment)
            .is_some_and(|a| it.attachment(a).is_none())
    });
    if dangling {
        v.update(id, now, |it| it.icon = None)?;
    }
    Ok(())
}

/// Flattens `SyncedVault::edit(|v| core_call)` into one error message.
pub(super) fn edit_result<T>(
    r: Result<Result<T, VaultError>, vault_sync::SyncError>,
) -> Result<T, String> {
    match r {
        Ok(Ok(t)) => Ok(t),
        Ok(Err(e)) => Err(super::error_text(&e)),
        Err(e) => Err(super::error_text(&e)),
    }
}

impl AppState {
    pub fn is_editing(&self) -> bool {
        !matches!(self.mode, Mode::View)
    }

    pub fn edit_buffer(&self) -> Option<&EditBuffer> {
        match &self.mode {
            Mode::View => None,
            Mode::Edit(b) | Mode::New(_, b) => Some(b),
        }
    }

    /// The buffer to change: its revision moves ([`EditBuffer::rev`]).
    pub fn edit_buffer_mut(&mut self) -> Option<&mut EditBuffer> {
        match &mut self.mode {
            Mode::View => None,
            Mode::Edit(b) | Mode::New(_, b) => {
                b.touch();
                Some(b)
            }
        }
    }

    /// Applies `f` to the edit buffer and re-renders. No-op outside edit mode.
    pub fn edit(&mut self, cx: &mut Context<Self>, f: impl FnOnce(&mut EditBuffer)) {
        if let Some(b) = self.edit_buffer_mut() {
            f(b);
            b.error = None;
            // Removing a row (Delete, ⌫ on selected rows) closes its open icon picker.
            self.field_icon_picker = self.field_icon_picker();
            cx.notify();
        }
    }

    /// Returns the kept title when it was cut to [`EditBuffer::FIELD_LIMIT_BYTES`].
    pub fn set_edit_title(&mut self, title: String, cx: &mut Context<Self>) -> Option<String> {
        let mut cut = None;
        self.edit(cx, |b| cut = b.set_title(title));
        cut
    }

    /// Returns the kept name when it was cut to [`EditBuffer::FIELD_LIMIT_BYTES`].
    pub fn set_edit_name(
        &mut self,
        key: u64,
        name: String,
        cx: &mut Context<Self>,
    ) -> Option<String> {
        let mut cut = None;
        self.edit(cx, |b| cut = b.set_name(key, name));
        cut
    }

    /// A value past [`EditBuffer::FIELD_LIMIT_BYTES`] is cut and pushed back to its input.
    pub fn set_edit_value(&mut self, key: u64, value: SecretString, cx: &mut Context<Self>) {
        self.edit(cx, |b| b.set_value(key, value));
    }

    /// Opens (on the current choice) or closes the icon picker. Not an edit by itself.
    pub fn set_icon_picker(&mut self, open: bool, cx: &mut Context<Self>) {
        self.icon_search = Default::default();
        if let Some(b) = self.edit_buffer_mut() {
            b.icon_picker = open.then(|| PickerCursor::for_icon(b.item.icon.as_ref()));
            cx.notify();
        }
    }

    /// The open picker's search field changed: the results are computed here, once.
    pub fn set_icon_query(&mut self, query: String, cx: &mut Context<Self>) {
        if self.icon_search.set_query(query) {
            cx.notify();
        }
    }

    /// The open picker's keyboard cursor as a grid cell index (search result or curated
    /// symbol), for scrolling it into view.
    pub fn icon_picker_cursor_index(&self) -> Option<usize> {
        if self.icon_search.active() {
            return self.icon_search.hit();
        }
        let cursor = self
            .field_icon_picker()
            .map(|(_, c)| c)
            .or_else(|| self.edit_buffer().and_then(|b| b.icon_picker))?;
        match cursor.cell() {
            PickerCell::Symbol(i) => Some(i),
            _ => None,
        }
    }

    /// Arrow key in the open icon picker. With a search query the cursor walks the
    /// results (see `icon::PickerSearch::step`).
    pub fn icon_picker_move(&mut self, m: Move, cx: &mut Context<Self>) {
        if self.edit_buffer().and_then(|b| b.icon_picker).is_none() {
            return;
        }
        if self.icon_search.active() {
            self.icon_search.step(m);
        } else if let Some(cursor) = self.edit_buffer_mut().and_then(|b| b.icon_picker.as_mut()) {
            *cursor = cursor.step(m);
        }
        cx.notify();
    }

    /// Enter in the open icon picker: choose the cell under the cursor (with a search
    /// query, the result under the cursor, else the first result).
    pub fn icon_picker_choose(&mut self, cx: &mut Context<Self>) {
        let Some(cursor) = self.edit_buffer().and_then(|b| b.icon_picker) else {
            return;
        };
        let cell = if self.icon_search.active() {
            self.icon_search.chosen()
        } else {
            Some(cursor.cell())
        };
        if let Some(cell) = cell {
            self.choose_icon(cell, cx);
        }
    }

    /// A click or Enter on a picker cell: Automatic clears the icon, a symbol (curated or
    /// any catalog icon) sets kind `symbol` (keeping a chosen colour), a colour recolours a
    /// symbol or tints the letter.
    /// Part of the edit: saved or discarded with it. The picker stays open.
    pub fn choose_icon(&mut self, cell: PickerCell, cx: &mut Context<Self>) {
        if cell == PickerCell::Image {
            // "Drop or choose image…": the open panel; the icon changes once the image is sealed.
            if let Some(cursor) = self.edit_buffer_mut().and_then(|b| b.icon_picker.as_mut()) {
                *cursor = PickerCursor::at(cell);
            }
            self.pick_icon_image(cx);
            cx.notify();
            return;
        }
        let searching = self.icon_search.active();
        self.edit(cx, |b| {
            let current = b.item.icon.as_ref();
            b.item.icon = match cell {
                PickerCell::Automatic => icon::choose_automatic(current),
                PickerCell::Symbol(_) | PickerCell::Icon(_) => match icon::cell_icon(cell) {
                    Some(name) => icon::choose_symbol(current, name),
                    None => current.cloned(),
                },
                PickerCell::Color(i) => match icon::PALETTE.get(i) {
                    Some(c) => icon::choose_color(current, *c, icon::palette_color(&b.item)),
                    None => current.cloned(),
                },
                PickerCell::Image => current.cloned(),
            };
            if let Some(cursor) = b.icon_picker.as_mut().filter(|_| !searching) {
                *cursor = PickerCursor::at(cell);
            }
        });
    }

    /// The open field icon picker: its row key and keyboard cursor. `None` when its row
    /// left the buffer (removed, or replaced by a merge rebuild) since it opened.
    pub fn field_icon_picker(&self) -> Option<(u64, PickerCursor)> {
        self.field_icon_picker
            .filter(|(k, _)| self.edit_buffer().is_some_and(|b| b.index(*k).is_some()))
    }

    /// Opens (on the field's current symbol) or closes row `key`'s icon picker. Not an
    /// edit by itself; section rows have no picker.
    pub fn set_field_icon_picker(&mut self, key: u64, open: bool, cx: &mut Context<Self>) {
        if open {
            let Some(f) = self.edit_buffer().and_then(|b| b.field(key)) else {
                return;
            };
            if f.kind == FieldKind::Section {
                return;
            }
            self.field_icon_picker = Some((key, PickerCursor::for_field_icon(f.icon_name())));
            self.icon_search = Default::default();
        } else if self.field_icon_picker.is_some_and(|(k, _)| k == key) {
            self.field_icon_picker = None;
            self.icon_search = Default::default();
        }
        cx.notify();
    }

    /// Arrow key in the open field icon picker (over the search results while there is
    /// a query).
    pub fn field_icon_picker_move(&mut self, m: Move, cx: &mut Context<Self>) {
        if let Some((key, cursor)) = self.field_icon_picker() {
            if self.icon_search.active() {
                self.icon_search.step(m);
            } else {
                self.field_icon_picker = Some((key, cursor.step_symbols(m)));
            }
            cx.notify();
        }
    }

    /// Enter in the open field icon picker: choose the cell under the cursor (with a
    /// query, the result under the cursor, else the first result).
    pub fn field_icon_picker_choose(&mut self, cx: &mut Context<Self>) {
        if let Some((key, cursor)) = self.field_icon_picker() {
            let cell = if self.icon_search.active() {
                self.icon_search.chosen()
            } else {
                Some(cursor.cell())
            };
            if let Some(cell) = cell {
                self.choose_field_icon(key, cell, cx);
            }
        }
    }

    /// "No icon" (`PickerCell::Automatic`) or a catalog icon for row `key`, then the
    /// picker closes. Part of the edit: saved or discarded with it.
    pub fn choose_field_icon(&mut self, key: u64, cell: PickerCell, cx: &mut Context<Self>) {
        let icon = match cell {
            PickerCell::Automatic => None,
            PickerCell::Symbol(_) | PickerCell::Icon(_) => {
                match icon::cell_icon(cell).and_then(icon::symbol_name) {
                    Some(name) => Some(name.to_owned()),
                    None => return,
                }
            }
            PickerCell::Color(_) | PickerCell::Image => return,
        };
        self.field_icon_picker = None;
        self.icon_search = Default::default();
        self.edit(cx, |b| b.set_field_icon(key, icon));
    }

    /// The guard (§2.3): returns true if `nav` may proceed now. Leaving an edit with no
    /// changes just ends it; with changes, the inline "Discard changes?" prompt appears and
    /// the navigation waits for [`Self::discard_changes`].
    pub(super) fn guard(&mut self, nav: Navigation, cx: &mut Context<Self>) -> bool {
        match self.edit_buffer() {
            None => true,
            Some(b) if !b.has_changes() => {
                self.end_edit(cx);
                true
            }
            Some(_) => {
                self.discard_prompt = Some(nav);
                self.arm_confirm(cx);
                cx.notify();
                false
            }
        }
    }

    /// "Discard" in the prompt: drop the edit and carry on where the user was going.
    pub fn discard_changes(&mut self, cx: &mut Context<Self>) {
        // Ignored for a moment after the prompt appears (I-21); the prompt stays up.
        if !self.confirm_settled(cx) {
            return;
        }
        let Some(nav) = self.discard_prompt.take() else {
            return;
        };
        self.end_edit(cx);
        match nav {
            Navigation::Select(id) => self.select(id, cx),
            Navigation::Offset(d) => self.select_offset(d, cx),
            Navigation::Filter(f) => self.set_filter(f, cx),
            Navigation::New(kind, title) => self.begin_new(kind, title, cx),
            Navigation::Edit => self.begin_edit(cx),
            Navigation::SwitchVault(intent) => self.switch_vault(intent, cx),
            Navigation::Restore(backup) => self.request_restore(backup, cx),
            Navigation::Security => {
                self.settings_tab = super::SECURITY_TAB;
                self.settings_open = true;
            }
        }
        cx.notify();
    }

    /// "Keep editing" in the prompt.
    pub fn keep_editing(&mut self, cx: &mut Context<Self>) {
        self.discard_prompt = None;
        cx.notify();
    }

    /// ⌘E / Edit button: edit the selected item.
    pub fn begin_edit(&mut self, cx: &mut Context<Self>) {
        if self.refuse_while_replacing(cx) {
            return;
        }
        if !self.main_active() {
            return;
        }
        if let Mode::New(..) = self.mode
            && !self.guard(Navigation::Edit, cx)
        {
            return;
        }
        if self.is_editing() {
            return;
        }
        let Some(item) = self.selected_item().cloned() else {
            return;
        };
        self.start(Mode::Edit(EditBuffer::new(item)), cx);
    }

    /// ⌘N, the New button and the empty-state buttons: show the Templates menu, pre-filling
    /// `title` into the new item ("Create '<query>'").
    pub fn open_template_picker(&mut self, title: String, cx: &mut Context<Self>) {
        if self.refuse_while_replacing(cx) {
            return;
        }
        // Frozen view: a new item would need the vault and move the selection.
        if self.is_frozen() {
            return;
        }
        if self.main_active() {
            self.template_picker = Some(title);
            cx.notify();
        }
    }

    pub fn close_template_picker(&mut self, cx: &mut Context<Self>) {
        if self.template_picker.take().is_some() {
            cx.notify();
        }
    }

    pub fn open_sort_menu(&mut self, cx: &mut Context<Self>) {
        if self.main_active() {
            self.sort_menu_open = true;
            cx.notify();
        }
    }

    pub fn close_sort_menu(&mut self, cx: &mut Context<Self>) {
        if std::mem::take(&mut self.sort_menu_open) {
            cx.notify();
        }
    }

    pub fn open_add_field_menu(&mut self, cx: &mut Context<Self>) {
        if self.is_editing() {
            self.add_field_menu_open = true;
            cx.notify();
        }
    }

    pub fn close_add_field_menu(&mut self, cx: &mut Context<Self>) {
        if std::mem::take(&mut self.add_field_menu_open) {
            cx.notify();
        }
    }

    /// ⌘N picker result, or "Create '<query>'": a new item of `kind` in edit mode.
    pub fn begin_new(&mut self, template: Template, title: String, cx: &mut Context<Self>) {
        if self.refuse_while_replacing(cx) {
            return;
        }
        // Frozen view: a new item would need the vault and move the selection.
        if self.is_frozen() {
            return;
        }
        self.template_picker = None;
        if !self.main_active() || !self.guard(Navigation::New(template, title.clone()), cx) {
            return;
        }
        let now = text::now_millis();
        // "Create '<query>'" carries the search text: the same cap as a typed title.
        let cut = capped(&title).map(str::to_owned);
        let limited = cut.is_some();
        let item = template.new_item(cut.unwrap_or(title), self.device_id, now);
        let mut buffer = EditBuffer::new(item);
        buffer.limited_title = limited;
        self.start(Mode::New(template, buffer), cx);
    }

    fn start(&mut self, mode: Mode, cx: &mut Context<Self>) {
        self.mode = mode;
        self.edit_session = self.edit_session.wrapping_add(1);
        self.add_field_menu_open = false;
        self.field_icon_picker = None;
        self.icon_search = Default::default();
        self.delete_confirm = None;
        self.discard_prompt = None;
        self.generator_target = None;
        cx.notify();
    }

    /// Esc / Cancel: drop the edit buffer without saving.
    pub fn cancel_edit(&mut self, cx: &mut Context<Self>) {
        if self.discard_prompt.take().is_some() {
            // Esc on the prompt means "keep editing".
            cx.notify();
            return;
        }
        if self.delete_confirm.take().is_some() {
            cx.notify();
            return;
        }
        if self.is_editing() {
            // Deleted elsewhere: nothing is written and the item stays deleted; the list
            // then selects as when a shown item is deleted by a merge (`refresh`).
            let gone = self.edit_deleted_elsewhere().is_some();
            self.end_edit(cx);
            if gone {
                self.refresh();
            }
            self.generator_target = None;
            self.request_focus(FocusTarget::Detail, cx);
            cx.notify();
        }
    }

    /// Ends the edit without saving. Image icons it added lose their references again
    /// (see `icon_images`: the blobs go with orphan cleanup).
    pub(super) fn end_edit(&mut self, cx: &mut Context<Self>) {
        self.abandon_icon_adds(cx);
        self.leave_edit_mode();
        self.icon_images.invalidate();
    }

    /// Back to read mode, with the edit-only UI (Add field menu) closed. Every path that
    /// ends an edit goes through here: save, cancel, delete, restore, recover, lock.
    pub(super) fn leave_edit_mode(&mut self) {
        self.mode = Mode::View;
        self.add_field_menu_open = false;
        self.field_icon_picker = None;
        self.icon_search = Default::default();
    }

    /// Removes the references of image icons the edit in progress added (Cancel, lock).
    pub(super) fn abandon_icon_adds(&mut self, cx: &mut Context<Self>) {
        let Some(b) = self.edit_buffer_mut() else {
            return;
        };
        let (item, added) = (b.item.id, std::mem::take(&mut b.icon_added));
        self.drop_icon_refs(item, added, cx);
    }

    /// ⌘S / Save: validate, write through core, mark dirty and schedule the autosave.
    pub fn save_edit(&mut self, cx: &mut Context<Self>) {
        if !self.main_active() {
            return;
        }
        let is_new = matches!(self.mode, Mode::New(..));
        // Deleted on another device meanwhile: Save brings it back (see `deleted_edit`).
        let deleted = self.edit_deleted_elsewhere();
        let device_id = self.device_id;
        let Some(buffer) = self.edit_buffer_mut() else {
            return;
        };
        let original = buffer.original.clone();
        let removed = buffer.removed_history.clone();
        let icon_drops = buffer.icon_refs_dropped_on_save();
        let mut item = match buffer.finished() {
            Ok(item) => item,
            Err(e) => {
                buffer.error = Some(e);
                cx.notify();
                return;
            }
        };
        let now = text::now_millis();
        let Some(vault) = self.vault.as_mut() else {
            return;
        };
        let result = if is_new {
            for f in &mut item.fields {
                f.modified_at = now;
            }
            vault.edit(|v| v.try_insert(item, now))
        } else if deleted == Some(DeletedElsewhere::Purged) {
            let new = super::deleted_edit::as_new_item(item, device_id, now);
            vault.edit(|v| v.try_insert(new, now))
        } else {
            vault.edit(|v| {
                // In Recently Deleted elsewhere: the recovery and the edit are one write,
                // so no merge can see one without the other.
                if deleted == Some(DeletedElsewhere::Trashed) {
                    v.recover(item.id, now)?;
                }
                // History removals first, so `apply_edit`'s field diff (and a changed
                // password's new history entry) runs on the trimmed history.
                remove_history(v, item.id, &removed, now)?;
                let id = apply_edit(v, item, &original, now)?;
                drop_icon_attachments(v, id, &icon_drops, now)?;
                clear_dangling_image_icon(v, id, now)?;
                Ok(id)
            })
        };
        let id = match edit_result(result) {
            Ok(id) => id,
            Err(e) => return self.edit_failed(e, cx),
        };
        self.leave_edit_mode();
        self.discard_prompt = None;
        self.generator_target = None;
        // A recovered (or re-created) item shows in All Items, as after Recover.
        if deleted.is_some() {
            self.filter = Filter::All;
        }
        self.vault_changed();
        if is_new || deleted.is_some() {
            self.reveal_new(id);
        }
        self.schedule_autosave(cx);
        self.request_focus(FocusTarget::Detail, cx);
        cx.notify();
    }

    fn edit_failed(&mut self, message: String, cx: &mut Context<Self>) {
        // Set directly: `edit` clears `error` after its closure (a keystroke hides it).
        if let Some(b) = self.edit_buffer_mut() {
            b.error = Some(format!("Could not save: {message}").into());
            cx.notify();
        }
    }

    /// Selects a just-created item, widening the filter or clearing the search if they
    /// would hide it.
    pub(super) fn reveal_new(&mut self, id: Uuid) {
        if !self.listing.items.contains(&id) && self.filter != Filter::All {
            self.filter = Filter::All;
            self.refresh();
        }
        if !self.listing.items.contains(&id) && !self.query.is_empty() {
            self.query.clear();
            self.clear_search = true;
            self.refresh();
        }
        if self.listing.items.contains(&id) {
            self.set_selection(Some(id));
        }
    }

    /// ⌘⌫ / Item ▸ Delete: show the inline confirm for the selected item. Read mode only:
    /// the confirm lives in the read-mode header, and an edit must be saved or cancelled first.
    pub fn request_delete(&mut self, cx: &mut Context<Self>) {
        if self.refuse_while_replacing(cx) {
            return;
        }
        if !self.main_active() || self.is_editing() {
            return;
        }
        // In Recently Deleted the same confirm deletes permanently (`confirm_delete`).
        if let Some(id) = self.viewed_item().map(|i| i.id) {
            self.delete_confirm = Some(id);
            self.arm_confirm(cx);
            cx.notify();
        }
    }

    pub fn cancel_delete(&mut self, cx: &mut Context<Self>) {
        self.delete_confirm = None;
        cx.notify();
    }

    /// "Delete" in the confirm: tombstone the item, then select the next one.
    pub fn confirm_delete(&mut self, cx: &mut Context<Self>) {
        // Ignored for a moment after the confirm appears (I-21); the confirm stays up.
        if !self.confirm_settled(cx) {
            return;
        }
        let Some(id) = self.delete_confirm.take() else {
            return;
        };
        if !self.main_active() || self.selection != Some(id) {
            cx.notify();
            return;
        }
        if self.trashed_item().is_some_and(|i| i.id == id) {
            return self.purge(id, cx);
        }
        let at = self.listing.items.iter().position(|i| *i == id);
        let now = text::now_millis();
        let Some(vault) = self.vault.as_mut() else {
            return;
        };
        if let Err(e) = edit_result(vault.edit(|v| v.delete(id, now))) {
            return self.show_toast(format!("Could not delete: {}", super::error_text(&e)), cx);
        }
        self.leave_edit_mode();
        self.vault_changed();
        // The item that slid into the deleted one's place, else the one before it.
        let items = &self.listing.items;
        let next = at.and_then(|i| items.get(i).or_else(|| items.last()).copied());
        self.set_selection(next);
        self.schedule_autosave(cx);
        cx.notify();
    }
}

#[cfg(test)]
#[path = "edit_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "history5_tests.rs"]
mod history5_tests;
