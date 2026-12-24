//! Main-screen session logic on `AppState` (specs/05-ui.md §2.3, §3, §4): the cached
//! listing, selection, favourites with debounced autosave, copy with auto-clear,
//! reveal, and focus requests. Views only render this state and call these methods.

use std::rc::Rc;
use std::time::Duration;

use gpui::Context;
use vault_core::totp::Totp;
use vault_core::{
    ExposeSecret, Field, FieldKind, HistoryEntry, Item, SecretString, UnlockedVault, Uuid,
};
use vault_sync::SyncedVault;

use super::edit::edit_result;
use super::{AppState, Filter, Mode, Navigation, Screen, Sort, ToastPlace};
use crate::listing::{self, username_field};
use crate::text;

/// 03 §8: save this long after the last edit.
pub const AUTOSAVE_DEBOUNCE: Duration = Duration::from_secs(2);
/// The "Copied" pill.
pub const COPIED_TTL: Duration = Duration::from_secs(2);

/// Focus moves requested by global actions (⌘F, ⏎).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FocusTarget {
    Search,
    Detail,
}

/// What a copy action copies from the selected item.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopyTarget {
    Username,
    Password,
    Totp,
    /// The field with this id (01 §4: names are not unique); a TOTP field copies its
    /// current code, a section copies nothing.
    Field(Uuid),
    /// The history entry `key` names.
    History(HistoryKey),
}

/// One password-history entry of an item, by `(replaced_at, field_id)` and its rank
/// among the entries sharing both. Stamp and field alone are not unique: a 1PUX import
/// stamps by the whole second (no time at all is 0) and a merge unions same-stamp values
/// (01 §4 union key `(value, replaced_at)`), so the first match is not always the entry
/// shown. Entries of one key all sit in one disclosure, in `item.history` order.
///
/// `len` (the value's length in bytes, no hash) guards a merge landing between render and
/// click: if it inserts an earlier entry of the same stamp and field, `nth` names another
/// entry, whose length most likely differs, and the key then names nothing (no copy, no
/// reveal) rather than the wrong entry. `Debug` leaves the length out.
///
/// `rev` is [`history_rev`] of the item's whole history when the key was made (security
/// scan 2026-12-05 finding 43): a merge that reorders same-stamp, same-field entries of
/// equal length keeps `nth` and `len` but changes `rev`, so a reveal or a copy made for
/// the old order names nothing afterwards. `Debug` leaves it out too.
///
/// At format 5 an entry has an id ([`HistoryEntry::rev`]) and the key names it by that:
/// `entry` is an opaque tag of the id (a keyed hash under the same per-process random key,
/// never stored, shown or logged; `Debug` leaves it out) and `nth` is 0, so two entries with
/// equal stamps (two fields set in one save) are two keys, and a list that hides
/// current-value entries cannot shift a rank. `entry` is `None` only for an entry without
/// an id, which a vault at 5 does not hold (the files of formats 1 to 4 had none); the key
/// then ranks by `nth` as above.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct HistoryKey {
    pub replaced_at: u64,
    pub field_id: Option<Uuid>,
    pub nth: usize,
    pub len: usize,
    pub rev: u64,
    pub entry: Option<u64>,
}

/// The revision of an item's history as a window sees it: a keyed hash (a per-process
/// random SipHash key, never stored) of its `(value, replaced_at, field_id)` sequence.
/// Equal histories give equal revisions; any change, a reorder included, almost surely a
/// different one. Holds no plaintext.
///
/// Hashed fresh on every call: views do not call it per frame but read the revision
/// stored beside the item they draw ([`AppState::shown_history_rev`], each item window's
/// own, the backup viewer's per item), recomputed when [`AppState::history_gen`] moves.
/// `find` always hashes (one click, a few entries).
pub fn history_rev(history: &[HistoryEntry]) -> u64 {
    hash_history(history)
}

#[cfg(test)]
thread_local! {
    /// Histories hashed (tests count them).
    pub(crate) static HISTORY_HASHES: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

/// The per-process random SipHash key of [`history_rev`] and [`entry_tag`].
fn keyed_hasher() -> std::hash::DefaultHasher {
    use std::hash::BuildHasher as _;
    static KEY: std::sync::OnceLock<std::hash::RandomState> = std::sync::OnceLock::new();
    KEY.get_or_init(std::hash::RandomState::new).build_hasher()
}

/// The opaque tag a [`HistoryKey`] holds for a format 5 entry id: a keyed hash, so the
/// key stays `Copy` and holds no byte of the id.
fn entry_tag(rev: &vault_core::item::Rev) -> u64 {
    use std::hash::{Hash as _, Hasher as _};
    let mut h = keyed_hasher();
    h.write_u8(0xE5);
    rev.hash(&mut h);
    h.finish()
}

fn hash_history(history: &[HistoryEntry]) -> u64 {
    use std::hash::Hasher as _;
    #[cfg(test)]
    HISTORY_HASHES.with(|n| n.set(n.get() + 1));
    let mut h = keyed_hasher();
    h.write_usize(history.len());
    for e in history {
        let value = e.value.expose_secret().as_bytes();
        h.write_usize(value.len());
        h.write(value);
        h.write_u64(e.replaced_at);
        h.write(e.field_id.map_or([0; 16], |id| *id.as_bytes()).as_slice());
        h.write_u8(u8::from(e.field_id.is_some()));
    }
    h.finish()
}

impl std::fmt::Debug for HistoryKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HistoryKey")
            .field("replaced_at", &self.replaced_at)
            .field("field_id", &self.field_id)
            .field("nth", &self.nth)
            .finish_non_exhaustive()
    }
}

impl HistoryKey {
    /// The key of `entries[i]`, ranked among the earlier entries of `entries` (the whole
    /// history, or one disclosure's entries in history order), for the item history whose
    /// [`history_rev`] is `rev`.
    pub fn of(entries: &[&HistoryEntry], i: usize, rev: u64) -> Option<Self> {
        let h = entries.get(i)?;
        let same = |e: &&&HistoryEntry| e.replaced_at == h.replaced_at && e.field_id == h.field_id;
        let entry = h.rev.as_ref().map(entry_tag);
        Some(Self {
            replaced_at: h.replaced_at,
            field_id: h.field_id,
            nth: match entry {
                Some(_) => 0,
                None => entries[..i].iter().filter(same).count(),
            },
            len: h.value.expose_secret().len(),
            rev,
            entry,
        })
    }

    /// The entry this key names in `history`, if it is still there and `history` is the
    /// one the key was made for (its revision).
    pub fn find(self, history: &[HistoryEntry]) -> Option<&HistoryEntry> {
        if history_rev(history) != self.rev {
            return None;
        }
        let mut same = history
            .iter()
            .filter(|h| h.replaced_at == self.replaced_at && h.field_id == self.field_id);
        match self.entry {
            Some(tag) => same.find(|h| h.rev.as_ref().map(entry_tag) == Some(tag)),
            None => same.nth(self.nth),
        }
        .filter(|h| h.value.expose_secret().len() == self.len)
    }
}

/// Longest TOTP field value parsed, in bytes (security scan 2026-12-05, finding 48). A
/// real `otpauth://` URI is a few hundred bytes; a CSV cell can be tens of MiB. A longer
/// value is "not a valid one-time code" without being read.
pub const MAX_TOTP_VALUE: usize = 4 * 1024;

/// Parses a TOTP field value: an `otpauth://` URI, or a bare base32 secret. `None` for
/// a value over [`MAX_TOTP_VALUE`].
pub fn parse_totp(value: &SecretString) -> Option<Totp> {
    let raw = value.expose_secret();
    if raw.len() > MAX_TOTP_VALUE {
        return None;
    }
    #[cfg(test)]
    field_cache::PARSES.with(|n| n.set(n.get() + 1));
    Totp::parse_uri(raw)
        .or_else(|_| Totp::from_secret_base32(raw))
        .ok()
}

/// The parsed TOTP of `field` of item `item`, parsed once per field version: the
/// detail column, item windows and the backup viewer redraw every second while a code
/// shows, and a tick then only computes the code. `None` for an invalid (or oversized)
/// value, also cached.
pub fn cached_totp(item: Uuid, field: &Field) -> Option<Rc<Totp>> {
    field_cache::TOTP.with(|c| c.get(item, field, |f| parse_totp(&f.value).map(Rc::new)))
}

/// How a notes field renders (`screens::main::notes::prepare`), decided once per note
/// version.
#[derive(Clone)]
pub enum PreparedNote {
    /// The rewritten Markdown source.
    Markdown(gpui::SharedString),
    /// Too large to format: the beginning of the stored text (at most
    /// `notes::MAX_PLAIN_SHOWN` bytes, never a copy of the whole of a huge note), and
    /// whether it was cut.
    Plain { text: gpui::SharedString, cut: bool },
    /// Passed the main thread's checks; its parse and weighing run in the background
    /// ([`NotePrep::Parse`]). Shown as plain text without a notice until it is decided.
    Pending { text: gpui::SharedString },
}

/// What the main thread's `prepare` decided for a note: final, or pending a background
/// job that parses and weighs it (`screens::main::notes`, owner decision on the review of
/// finding 17: a shape the cheap checks miss can no longer freeze the window).
pub enum NotePrep {
    Ready(PreparedNote),
    Parse {
        pending: PreparedNote,
        /// Owns its copy of the note's text (vault content): dropped when cancelled.
        job: Box<dyn FnOnce() -> PreparedNote + Send>,
    },
}

/// `prepare(note)` for notes field `field` of item `item`, computed once per field
/// version (security scan 2026-12-05, finding 17). A pending note's job is queued on the
/// session's note parser; the cache entry becomes final when it returns.
pub fn cached_note(
    item: Uuid,
    field: &Field,
    prepare: fn(&str) -> NotePrep,
    cx: &gpui::App,
) -> PreparedNote {
    let mut job = None;
    let mut new_version = false;
    let note = field_cache::NOTES.with(|c| {
        c.get(item, field, |f| {
            new_version = true;
            #[cfg(test)]
            field_cache::PREPARES.with(|n| n.set(n.get() + 1));
            match prepare(f.value.expose_secret()) {
                NotePrep::Ready(note) => note,
                NotePrep::Parse { pending, job: j } => {
                    job = Some(j);
                    pending
                }
            }
        })
    });
    let key = field_cache::key_of(item, field);
    if new_version {
        // An edit or a merge made a new version: the old ones' entries and waiting jobs go,
        // so only the current version is ever parsed (a running one's result is dropped:
        // its entry is gone).
        field_cache::NOTES.with(|c| c.forget_other_versions(&key));
        note_parser::forget_other_versions(&key);
    }
    if let Some(job) = job {
        note_parser::enqueue(key, job, cx);
    }
    note
}

/// The session's background note parser: at most ONE parse in flight (the parser cannot
/// be interrupted: a runaway keeps its worker until it returns, as the QR decoder, 05
/// §2.3); further notes wait, newest first. A result is kept only for the session it was
/// started in and only while its note is still pending (lock, vault switch and a new note
/// version drop it); views are redrawn when one lands.
mod note_parser {
    use std::cell::RefCell;

    use super::PreparedNote;
    use super::field_cache::{Key, NOTES};

    type Job = Box<dyn FnOnce() -> PreparedNote + Send>;

    #[derive(Default)]
    struct Parser {
        in_flight: bool,
        /// Waiting jobs, the newest last.
        queue: Vec<(Key, Job)>,
        /// Bumped by `clear`: results of an older session are dropped.
        session: u64,
    }

    thread_local! {
        static PARSER: RefCell<Parser> = RefCell::new(Parser::default());
    }

    pub fn enqueue(key: Key, job: Job, cx: &gpui::App) {
        let start = PARSER.with(|p| {
            let mut p = p.borrow_mut();
            if p.in_flight {
                p.queue.retain(|(k, _)| *k != key);
                p.queue.push((key, job));
                None
            } else {
                p.in_flight = true;
                Some((job, p.session))
            }
        });
        if let Some((job, session)) = start {
            run(key, job, session, cx);
        }
    }

    fn run(key: Key, job: Job, session: u64, cx: &gpui::App) {
        cx.spawn(async move |cx| {
            let result = cx.background_executor().spawn(async move { job() }).await;
            cx.update(|cx| finished(key, session, result, cx));
        })
        .detach();
    }

    fn finished(key: Key, session: u64, result: PreparedNote, cx: &mut gpui::App) {
        let current = PARSER.with(|p| p.borrow().session);
        if session == current {
            NOTES.with(|c| c.replace_pending(&key, result));
        }
        // The next job: the newest whose note is still pending.
        let next = PARSER.with(|p| {
            let mut p = p.borrow_mut();
            p.in_flight = false;
            while let Some((key, job)) = p.queue.pop() {
                if NOTES.with(|c| c.is_pending(&key)) {
                    p.in_flight = true;
                    return Some((key, job, p.session));
                }
            }
            None
        });
        if let Some((key, job, session)) = next {
            run(key, job, session, cx);
        }
        cx.refresh_windows();
    }

    /// Waiting jobs for other versions of `key`'s field go (with their copies of the text).
    pub fn forget_other_versions(key: &Key) {
        let old = PARSER.with(|p| {
            let mut p = p.borrow_mut();
            let (gone, kept): (Vec<_>, Vec<_>) = std::mem::take(&mut p.queue)
                .into_iter()
                .partition(|(k, _)| k.0 == key.0 && k.1 == key.1 && k != key);
            p.queue = kept;
            gone
        });
        drop(old);
    }

    /// Lock, vault close, switch: waiting jobs (and their copies of note text) go; a
    /// running parse finishes on its own and its result is dropped.
    pub fn clear() {
        let old = PARSER.with(|p| {
            let mut p = p.borrow_mut();
            p.session = p.session.wrapping_add(1);
            std::mem::take(&mut p.queue)
        });
        drop(old);
    }

    #[cfg(test)]
    pub fn state() -> (bool, usize) {
        PARSER.with(|p| {
            let p = p.borrow();
            (p.in_flight, p.queue.len())
        })
    }
}

/// Per-field-version caches of what views derive from a field (findings 48 and 17): the
/// parsed TOTP configurations (secret material: `Totp` zeroizes its secret on drop) and
/// the prepared notes. Emptied by `clear_session` (lock, vault close, vault switch);
/// never logged. Thread-locals, not `AppState` fields, because views fill them while
/// rendering with `&App`; gpui renders on the main thread only.
mod field_cache {
    use std::cell::RefCell;
    use std::collections::HashMap;
    use std::rc::Rc;

    use vault_core::totp::Totp;
    use vault_core::{ExposeSecret, Field, Uuid};

    use super::PreparedNote;

    /// (item id, field id, field `modified_at`, value length): the length guards a
    /// rewrite that kept the stamp (an import, a backup's copy of the item).
    pub type Key = (Uuid, Uuid, u64, usize);

    pub fn key_of(item: Uuid, field: &Field) -> Key {
        (
            item,
            field.id,
            field.modified_at,
            field.value.expose_secret().len(),
        )
    }

    /// Entries kept before a cache starts over: above the most fields one item can hold
    /// (02 import caps: 10 000), so one item never thrashes it, and a bound on a crafted
    /// vault.
    const MAX_ENTRIES: usize = 16_384;

    pub struct Cache<V>(RefCell<HashMap<Key, V>>);

    impl<V: Clone> Cache<V> {
        fn new() -> Self {
            Self(RefCell::new(HashMap::new()))
        }

        /// The cached value of `field`, or `make(field)` stored for next time.
        pub fn get(&self, item: Uuid, field: &Field, make: impl FnOnce(&Field) -> V) -> V {
            let key = key_of(item, field);
            if let Some(hit) = self.0.borrow().get(&key).cloned() {
                return hit;
            }
            let value = make(field);
            let mut map = self.0.borrow_mut();
            if map.len() >= MAX_ENTRIES {
                map.clear();
            }
            map.insert(key, value.clone());
            value
        }

        pub fn clear(&self) {
            // Taken out first, so the borrow ends before anything is dropped.
            let old = std::mem::take(&mut *self.0.borrow_mut());
            drop(old);
        }

        #[cfg(test)]
        pub fn len(&self) -> usize {
            self.0.borrow().len()
        }
    }

    impl Cache<PreparedNote> {
        /// Drops the entries of other versions of `key`'s field (same item and field).
        pub fn forget_other_versions(&self, key: &Key) {
            let old: Vec<_> = {
                let mut map = self.0.borrow_mut();
                let stale: Vec<Key> = map
                    .keys()
                    .filter(|k| k.0 == key.0 && k.1 == key.1 && *k != key)
                    .copied()
                    .collect();
                stale.into_iter().filter_map(|k| map.remove(&k)).collect()
            };
            drop(old);
        }

        /// Whether `key`'s note is still waiting for its background parse.
        pub fn is_pending(&self, key: &Key) -> bool {
            matches!(self.0.borrow().get(key), Some(PreparedNote::Pending { .. }))
        }

        /// The background result for `key`, kept only if the note is still pending (not
        /// cleared, not replaced by a newer version's entry).
        pub fn replace_pending(&self, key: &Key, result: PreparedNote) {
            let mut map = self.0.borrow_mut();
            if let Some(entry @ PreparedNote::Pending { .. }) = map.get_mut(key) {
                *entry = result;
            }
        }
    }

    thread_local! {
        pub static TOTP: Cache<Option<Rc<Totp>>> = Cache::new();
        pub static NOTES: Cache<PreparedNote> = Cache::new();
    }

    pub fn clear() {
        TOTP.with(Cache::clear);
        NOTES.with(Cache::clear);
        super::note_parser::clear();
    }

    #[cfg(test)]
    thread_local! {
        /// Calls of `parse_totp` that got past the size cap (tests).
        pub static PARSES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
        /// Notes prepared through the cache (tests).
        pub static PREPARES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }
}

/// Test views of the field caches on this thread.
#[cfg(test)]
pub(crate) mod field_cache_test {
    pub use super::MAX_TOTP_VALUE;
    use super::field_cache::{NOTES, PARSES, PREPARES, TOTP};

    /// Calls of `parse_totp` that parsed (past the size cap).
    pub fn parses() -> usize {
        PARSES.with(std::cell::Cell::get)
    }
    /// Entries in the TOTP cache.
    pub fn cached_totps() -> usize {
        TOTP.with(|c| c.len())
    }
    /// Notes prepared through the cache.
    pub fn prepares() -> usize {
        PREPARES.with(std::cell::Cell::get)
    }
    /// Entries in the notes cache.
    pub fn cached_notes() -> usize {
        NOTES.with(|c| c.len())
    }
    /// The note parser: whether a parse is in flight, and how many wait.
    pub fn note_parser() -> (bool, usize) {
        super::note_parser::state()
    }
    /// What a lock does to the caches (`clear_session`).
    pub fn clear() {
        super::field_cache::clear();
    }
}

fn first_of(item: &Item, kind: FieldKind) -> Option<&Field> {
    item.fields.iter().find(|f| f.kind == kind)
}

fn totp_code(field: &Field) -> Option<SecretString> {
    let totp = parse_totp(&field.value)?;
    Some(SecretString::new(totp.code(text::now_millis() / 1000)))
}

impl AppState {
    /// Resets everything tied to the unlocked session (lock, vault switch).
    pub(super) fn clear_session(&mut self) {
        // The frozen view's copies are zeroized with it.
        self.frozen = None;
        self.bump_history_gen();
        self.shown_history_rev.set(None);
        self.selection = None;
        self.leave_edit_mode();
        self.revealed.clear();
        self.revealed_history.clear();
        self.option_reveal = false;
        self.history_open = false;
        self.query.clear();
        // A tag name is encrypted metadata: it must not outlive the session or become the
        // next vault's list heading (security review 2026-11-26 L-10).
        self.filter = Filter::All;
        self.listing = listing::Listing::default();
        self.counts = listing::Counts::default();
        self.listing_version = self.listing_version.wrapping_add(1);
        self.focus_request = None;
        self.discard_prompt = None;
        self.delete_confirm = None;
        self.template_picker = None;
        self.sort_menu_open = false;
        self.generator_target = None;
        // The preview is often the newest saved password; it must not outlive the
        // session. `open_generator` regenerates, so this costs no UX.
        self.generator.clear_preview();
        // Parsed one-time-code secrets and formatted notes (findings 48, 17).
        field_cache::clear();
        // The password scores and their key; a running scorer stops (finding 11).
        self.reset_audit();
    }

    /// The decrypted vault, only while the session is unlocked.
    pub fn unlocked_vault(&self) -> Option<&UnlockedVault> {
        if self.locked {
            return None;
        }
        self.vault.as_ref().and_then(SyncedVault::vault)
    }

    /// The selected live item. Tombstones are never returned.
    pub fn selected_item(&self) -> Option<&Item> {
        let id = self.selection?;
        self.unlocked_vault()?
            .get(id)
            .filter(|item| !item.is_deleted())
    }

    /// True when the main screen is up and item actions apply.
    pub fn main_active(&self) -> bool {
        self.screen == Screen::Main && !self.locked
    }

    /// The vault's contents changed (unlock, edit): recompute the sidebar counts and the
    /// listing. Query, filter and sort changes only need [`Self::refresh`].
    pub fn vault_changed(&mut self) {
        // Before the frozen return: the views' stored history revisions recompute either
        // way (finding 43).
        self.bump_history_gen();
        if self.defer_while_frozen() {
            return;
        }
        self.content_version = self.content_version.wrapping_add(1);
        self.icon_images.invalidate();
        self.counts = self
            .unlocked_vault()
            .map(listing::counts)
            .unwrap_or_default();
        // The trash emptied (recovered, purged, swept, merged): back to All Items.
        if self.filter == Filter::RecentlyDeleted && self.counts.deleted == 0 {
            self.filter = Filter::All;
        }
        // Password warnings depend only on the contents, so audit here, not per refresh:
        // reuse at once, strength from the cache; unscored values are scored off the main
        // thread (finding 11, `audit_run.rs`).
        self.listing.issues = Rc::new(self.audit_issues());
        // Row titles and subtitles likewise: never derived per frame (05 §3).
        self.listing.texts = Rc::new(
            self.unlocked_vault()
                .map(listing::row_texts)
                .unwrap_or_default(),
        );
        // The search index: only the items whose content changed are folded again, so a
        // keystroke or a sort change after this folds nothing (M-14).
        let mut index = std::mem::take(&mut self.listing.index);
        match self.unlocked_vault() {
            Some(vault) => index.update(vault),
            None => index = listing::SearchCache::default(),
        }
        self.listing.index = index;
        self.refresh();
    }

    /// Recomputes the listing. Keeps the selection if it is still visible (or being
    /// edited, so a search never yanks the editor away), else selects the first visible item.
    pub fn refresh(&mut self) {
        if self.defer_while_frozen() {
            return;
        }
        let Some(vault) = self.unlocked_vault() else {
            self.listing = listing::Listing::default();
            self.listing_version = self.listing_version.wrapping_add(1);
            self.set_selection(None);
            return;
        };
        let issues = self.listing.issues.clone();
        let mut new_listing = listing::compute_with(
            vault,
            &self.listing.index,
            &self.query,
            &self.filter,
            self.sort,
            issues,
        );
        new_listing.texts = self.listing.texts.clone();
        self.listing = new_listing;
        self.listing_version = self.listing_version.wrapping_add(1);
        let keep = self
            .selection
            .is_some_and(|id| self.listing.items.contains(&id) || self.is_editing());
        if !keep {
            self.set_selection(self.listing.items.first().copied());
        }
        self.prune_revealed_history();
    }

    /// Finding 43: the shown item's history changed (a merge, a restore): reveals made
    /// for its previous revision go. An unchanged history keeps them.
    fn prune_revealed_history(&mut self) {
        let rev = self.shown_history_rev();
        self.revealed_history.retain(|k| Some(k.rev) == rev);
    }

    /// The generation the views key their stored history revisions on: bumped by every
    /// `vault_changed` (also while frozen), by `take_vault` (a task may change the vault
    /// it takes) and by `clear_session`; plus whether a frozen snapshot is drawn, so the
    /// snapshot's items and the live items after the thaw never share a revision.
    pub fn history_gen(&self) -> (u64, bool) {
        (self.history_gen, self.frozen.is_some())
    }

    /// Invariant: any in-memory merge or save that can change an item's history (autosave
    /// completion, `backup_now`, a draining `poll`, `take_vault`, `vault_changed`,
    /// `clear_session`) must bump this before the next render, or a revealed history entry
    /// can show another entry's value (security scan 2026-12-05 finding 43).
    pub(super) fn bump_history_gen(&mut self) {
        self.history_gen = self.history_gen.wrapping_add(1);
    }

    /// [`history_rev`] of the shown item (main detail and editor), hashed once per item
    /// and [`Self::history_gen`], not per frame.
    pub fn shown_history_rev(&self) -> Option<u64> {
        let item = self.shown_item()?;
        let key = (self.history_gen(), item.id);
        if let Some((k, rev)) = self.shown_history_rev.get()
            && k == key
        {
            return Some(rev);
        }
        let rev = history_rev(&item.history);
        self.shown_history_rev.set(Some((key, rev)));
        Some(rev)
    }

    pub(super) fn set_selection(&mut self, id: Option<Uuid>) {
        if self.selection != id {
            self.selection = id;
            self.revealed.clear();
            self.revealed_history.clear();
            self.option_reveal = false;
            self.history_open = false;
            self.delete_confirm = None;
        }
    }

    pub fn set_query(&mut self, query: String, cx: &mut Context<Self>) {
        if self.query != query {
            self.query = query;
            self.refresh();
            cx.notify();
        }
    }

    pub fn set_filter(&mut self, filter: Filter, cx: &mut Context<Self>) {
        // Frozen: the snapshot has no rows for another filter.
        if self.selection_frozen() {
            return;
        }
        if self.filter != filter && self.guard(Navigation::Filter(filter.clone()), cx) {
            self.filter = filter;
            self.refresh();
            cx.notify();
        }
    }

    pub fn set_sort(&mut self, sort: Sort, cx: &mut Context<Self>) {
        if self.sort != sort {
            self.sort = sort;
            self.refresh();
            cx.notify();
        }
    }

    pub fn select(&mut self, id: Uuid, cx: &mut Context<Self>) {
        // Re-clicking the item being edited is not navigation. In New mode the highlighted
        // row is someone else's item, so it goes through the guard like any other.
        if self.selection == Some(id) && matches!(self.mode, Mode::Edit(_)) {
            return;
        }
        // Frozen: only the shown item is held in full.
        if self.selection_frozen() {
            return;
        }
        if self.listing.items.contains(&id) && self.guard(Navigation::Select(id), cx) {
            self.set_selection(Some(id));
            cx.notify();
        }
    }

    /// ↓ / ↑: move the selection by `delta` within the visible items, clamped.
    pub fn select_offset(&mut self, delta: isize, cx: &mut Context<Self>) {
        if self.selection_frozen() {
            return;
        }
        if self.listing.items.is_empty() || !self.guard(Navigation::Offset(delta), cx) {
            return;
        }
        let items = &self.listing.items;
        let next = match self
            .selection
            .and_then(|id| items.iter().position(|i| *i == id))
        {
            Some(ix) => ix.saturating_add_signed(delta).min(items.len() - 1),
            None => 0,
        };
        self.set_selection(Some(items[next]));
        cx.notify();
    }

    /// ⌘D: flips `favorite` on the selected item, then autosaves after the debounce.
    pub fn toggle_favorite(&mut self, cx: &mut Context<Self>) {
        if self.refuse_while_replacing(cx) {
            return;
        }
        if !self.main_active() {
            return;
        }
        let Some(id) = self.selected_item().map(|i| i.id) else {
            return;
        };
        let now = text::now_millis();
        let Some(vault) = self.vault.as_mut() else {
            return;
        };
        match edit_result(vault.edit(|v| v.update(id, now, |it| it.favorite = !it.favorite))) {
            Ok(()) => {
                self.vault_changed();
                self.schedule_autosave(cx);
            }
            Err(e) => self.show_toast(
                format!("Could not update item: {}", super::error_text(&e)),
                cx,
            ),
        }
        cx.notify();
    }

    /// Restarts the autosave timer; the save runs `AUTOSAVE_DEBOUNCE` after the last edit.
    pub fn schedule_autosave(&mut self, cx: &mut Context<Self>) {
        // Every edit comes through here: its new passwords are scored now, off the main
        // thread (finding 11).
        self.kick_audit(cx);
        self.autosave_pending = true;
        self.autosave = Some(cx.spawn(async move |this, cx| {
            cx.background_executor().timer(AUTOSAVE_DEBOUNCE).await;
            this.update(cx, |this, cx| this.save_if_dirty(cx)).ok();
        }));
    }

    fn save_if_dirty(&mut self, cx: &mut Context<Self>) {
        self.autosave_pending = false;
        if !self.locked {
            self.save_now(cx);
        }
    }

    /// Copies a value of the selected item and schedules the clipboard clear.
    pub fn copy(&mut self, target: CopyTarget, cx: &mut Context<Self>) {
        if !self.main_active() {
            return;
        }
        let Some(item) = self.shown_item() else {
            return;
        };
        let (value, what) = match target {
            CopyTarget::Username => (username_field(item).map(|f| f.value.clone()), "username"),
            CopyTarget::Password => (
                first_of(item, FieldKind::Password).map(|f| f.value.clone()),
                "password",
            ),
            CopyTarget::Totp => (
                first_of(item, FieldKind::Totp).and_then(totp_code),
                "one-time code",
            ),
            CopyTarget::Field(field) => (
                item.field_by_id(field).and_then(|f| match f.kind {
                    FieldKind::Totp => totp_code(f),
                    // A heading has nothing to copy.
                    FieldKind::Section => None,
                    _ => Some(f.value.clone()),
                }),
                "value",
            ),
            CopyTarget::History(key) => match key.find(&item.history) {
                Some(h) => (Some(h.value.clone()), "value"),
                // Made for another revision of the history (finding 43), or the entry is
                // gone: nothing at all, no pill, no toast.
                None => return,
            },
        };
        match value {
            Some(value) => self.copy_secret(value, cx),
            None => self.show_toast(format!("This item has no {what}"), cx),
        }
    }

    /// Copies `value` with auto-clear and the "Copied" toast in the detail pane.
    pub(crate) fn copy_secret(&mut self, value: SecretString, cx: &mut Context<Self>) {
        let Some(secs) = self.copy_value_for_window(value, cx) else {
            return;
        };
        self.toast_at(
            format!("Copied — clears in {secs} s"),
            ToastPlace::Detail,
            COPIED_TTL,
            cx,
        );
    }

    /// Shared clipboard and expiry behavior; the calling window supplies its feedback.
    pub fn copy_value_for_window(
        &mut self,
        value: SecretString,
        cx: &mut Context<Self>,
    ) -> Option<u32> {
        // Nothing reaches the clipboard once locked, whichever window asks.
        if self.locked {
            return None;
        }
        let generation = self.clipboard.copy(&value);
        drop(value);
        let Some(generation) = generation else {
            self.show_toast("Could not copy to the clipboard", cx);
            return None;
        };
        let secs = self.settings.clipboard_clear_secs;
        let ttl = Duration::from_secs(u64::from(secs));
        // The timer clears on time while awake; the deadline catches a sleep (L-13).
        self.set_clipboard_deadline(generation, ttl);
        self.clipboard_clear = Some(cx.spawn(async move |this, cx| {
            cx.background_executor().timer(ttl).await;
            this.update(cx, |this, _| this.clipboard_timer_fired(generation))
                .ok();
        }));
        Some(secs)
    }

    /// Opens a URL field of the selected item in the default browser: `fields[ix]`, or
    /// the first URL field for ⌘⇧O. Only http/https are opened (see `text::browser_url`).
    pub fn open_url(&mut self, ix: Option<usize>, cx: &mut Context<Self>) {
        if !self.main_active() {
            return;
        }
        let raw = self.shown_item().and_then(|item| match ix {
            Some(i) => item.fields.get(i).filter(|f| f.kind == FieldKind::Url),
            None => first_of(item, FieldKind::Url),
        });
        let Some(raw) = raw.map(|f| f.value.expose_secret().to_string()) else {
            self.show_toast("This item has no website", cx);
            return;
        };
        self.open_link(&raw, cx);
    }

    /// Opens `raw` in the browser: the one path for "Open in browser" and links in notes.
    pub fn open_link(&mut self, raw: &str, cx: &mut Context<Self>) {
        match text::browser_url(raw) {
            Some(url) => cx.open_url(&url),
            None => self.show_toast("Can't open this link", cx),
        }
    }

    /// Reveal toggle for one field (password, card number), by field id.
    pub fn toggle_reveal(&mut self, field: Uuid, cx: &mut Context<Self>) {
        if !self.revealed.remove(&field) {
            self.revealed.insert(field);
        }
        cx.notify();
    }

    /// Follows the ⌥ key in the main window (05 §2.3 "Hold ⌥ to reveal"). Changes
    /// nothing in `revealed`; re-renders only when the flag flips.
    pub fn set_option_reveal(&mut self, held: bool, cx: &mut Context<Self>) {
        if self.option_reveal != held {
            self.option_reveal = held;
            cx.notify();
        }
    }

    /// ⌘⇧R: toggles the first password field of the selected item.
    pub fn toggle_reveal_password(&mut self, cx: &mut Context<Self>) {
        if !self.main_active() {
            return;
        }
        let field = self
            .shown_item()
            .and_then(|item| first_of(item, FieldKind::Password))
            .map(|f| f.id);
        if let Some(field) = field {
            self.toggle_reveal(field, cx);
        }
    }

    /// Reveal toggle for one history entry; like a field's, transient (cleared with
    /// `revealed`, and when the disclosure closes).
    pub fn toggle_reveal_history(&mut self, key: HistoryKey, cx: &mut Context<Self>) {
        // A toggle made for another revision of the history does nothing (finding 43).
        self.prune_revealed_history();
        if self.shown_history_rev() != Some(key.rev) {
            return;
        }
        if !self.revealed_history.remove(&key) {
            self.revealed_history.insert(key);
        }
        cx.notify();
    }

    pub fn toggle_history(&mut self, cx: &mut Context<Self>) {
        self.history_open = !self.history_open;
        if !self.history_open {
            self.revealed_history.clear();
        }
        cx.notify();
    }

    /// The filter of the `n`th sidebar row (1-based, ⌘1 … ⌘9) in display order: All
    /// Items, Favorites, Recently Deleted while it is shown (trash not empty), then the
    /// tags while the Tags section is expanded. `None` past the last row (05 §2.3).
    pub fn sidebar_row_filter(&self, n: usize) -> Option<Filter> {
        let mut fixed = vec![Filter::All, Filter::Favorites];
        if self.counts.deleted > 0 {
            fixed.push(Filter::RecentlyDeleted);
        }
        let tags = self
            .counts
            .tags
            .iter()
            .filter(|_| self.tags_open)
            .map(|(tag, _)| Filter::Tag(tag.clone()));
        fixed.into_iter().chain(tags).nth(n.checked_sub(1)?)
    }

    pub fn toggle_tags(&mut self, cx: &mut Context<Self>) {
        self.tags_open = !self.tags_open;
        cx.notify();
    }

    /// Whether the main window shows its sidebar (persisted in `settings.json`).
    pub fn sidebar_visible(&self) -> bool {
        !self.settings.sidebar_hidden
    }

    /// ⌃⌘S, View ▸ Hide/Show Sidebar and the list's sidebar button. Keeps the filter,
    /// selection and focus; persists through `update_settings`; updates the window
    /// minimum (narrower while collapsed).
    pub fn toggle_sidebar(&mut self, cx: &mut Context<Self>) {
        self.sidebar_toggles = self.sidebar_toggles.wrapping_add(1);
        self.update_settings(cx, |s| s.sidebar_hidden = !s.sidebar_hidden);
        crate::ui::apply_main_min_size(self.sidebar_visible());
    }

    pub fn request_focus(&mut self, target: FocusTarget, cx: &mut Context<Self>) {
        if self.main_active() {
            self.focus_request = Some(target);
            cx.notify();
        }
    }

    #[cfg(test)]
    pub fn set_pasteboard(&mut self, board: Box<dyn crate::clipboard::Pasteboard>) {
        self.clipboard = crate::clipboard::Clipboard::new(board);
    }

    /// [`Self::set_pasteboard`] plus the ownership mark at `mark` (scan 2026-12-05, 55).
    #[cfg(test)]
    pub fn set_pasteboard_with_mark(
        &mut self,
        board: Box<dyn crate::clipboard::Pasteboard>,
        mark: crate::clipboard::ClipboardMark,
    ) {
        self.clipboard = crate::clipboard::Clipboard::new(board).with_mark(Some(mark));
    }
}

#[cfg(test)]
#[path = "search_index_tests.rs"]
mod search_index_tests;

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::Arc;

    use gpui::{AppContext as _, Entity, TestAppContext};
    use vault_core::KdfParams;
    use vault_sync::NoopHooks;

    use super::*;
    use crate::clipboard::fake::FakePasteboard;

    /// An unlocked state over a fresh vault with three items.
    fn state_with_items(dir: &Path, cx: &mut TestAppContext) -> (Entity<AppState>, [Uuid; 3]) {
        let mut vault = SyncedVault::create(
            &dir.join("t.vault"),
            &SecretString::new("pw".into()),
            KdfParams::for_tests(),
            Uuid::new_v4(),
            Arc::new(NoopHooks),
        )
        .unwrap();
        let device = vault.device_id();
        let ids = vault
            .edit(|v| {
                let mut gh = crate::templates::tagged(
                    crate::templates::Template::Login,
                    "GitHub",
                    device,
                    10,
                );
                gh.fields.push(Field::new(
                    "username",
                    FieldKind::Text,
                    SecretString::new("chris".into()),
                    10,
                ));
                gh.fields.push(Field::new(
                    "password",
                    FieldKind::Password,
                    SecretString::new("hunter2".into()),
                    10,
                ));
                gh.fields.push(Field::new(
                    "totp",
                    FieldKind::Totp,
                    SecretString::new(TOTP_URI.into()),
                    10,
                ));
                let note = Item::new("Alarm code", device, 30);
                let card =
                    crate::templates::tagged(crate::templates::Template::Card, "Visa", device, 20);
                [v.insert(gh, 10), v.insert(note, 30), v.insert(card, 20)]
            })
            .unwrap();
        vault.save().unwrap();
        let state = cx.new(|_| AppState::new(Uuid::new_v4(), Vec::new(), false));
        state.update(cx, |s, _| {
            s.install(vault, false);
            s.unlocked();
        });
        (state, ids)
    }

    const TOTP_SECRET: &str = "JBSWY3DPEHPK3PXP";
    const TOTP_URI: &str = "otpauth://totp/GitHub:chris?secret=JBSWY3DPEHPK3PXP&issuer=GitHub";

    #[gpui::test]
    fn totp_copy_puts_only_the_code_on_the_pasteboard(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, [gh, ..]) = state_with_items(dir.path(), cx);
        let board = FakePasteboard::default();
        let totp_ix = state.update(cx, |s, cx| {
            s.set_pasteboard(Box::new(board.clone()));
            s.select(gh, cx);
            s.selected_item()
                .unwrap()
                .fields
                .iter()
                .position(|f| f.kind == FieldKind::Totp)
                .unwrap()
        });
        let expected = parse_totp(&SecretString::new(TOTP_URI.into())).unwrap();
        let totp_id = state.read_with(cx, |s, _| s.selected_item().unwrap().fields[totp_ix].id);
        for target in [CopyTarget::Totp, CopyTarget::Field(totp_id)] {
            board.set("");
            state.update(cx, |s, cx| s.copy(target, cx));
            let copied = board.contents().unwrap();
            assert_eq!(copied.len(), 6, "{target:?}");
            assert!(copied.chars().all(|c| c.is_ascii_digit()), "{target:?}");
            assert!(!copied.contains("otpauth") && !copied.contains(TOTP_SECRET));
            // The code for now (or the step that just started, if the test straddled one).
            let now = text::now_millis() / 1000;
            assert!(
                copied == expected.code(now) || copied == expected.code(now.saturating_sub(1)),
                "{target:?}"
            );
        }
    }

    /// L-10: a tag filter (encrypted metadata) is dropped on lock and on vault switch, so
    /// it never becomes the next vault's list heading.
    #[gpui::test]
    fn tag_filter_resets_on_lock_and_vault_switch(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, _) = state_with_items(dir.path(), cx);
        let secret_tag = || Filter::Tag("secret-project".into());
        state.update(cx, |s, cx| {
            s.set_filter(secret_tag(), cx);
            assert_eq!(s.filter, secret_tag());
            s.lock(cx);
            assert_eq!(s.filter, Filter::All, "lock drops the tag filter");
        });
        state.update(cx, |s, cx| s.unlock(SecretString::new("pw".into()), cx));
        cx.run_until_parked();
        state.update(cx, |s, cx| {
            assert!(!s.locked);
            assert_eq!(s.filter, Filter::All);
            s.set_filter(secret_tag(), cx);
            s.close_vault(cx);
            assert_eq!(s.filter, Filter::All, "closing the vault drops it");
        });
        // A vault installed while a tag filter is somehow set starts at All Items.
        let other = SyncedVault::create(
            &dir.path().join("other.vault"),
            &SecretString::new("pw".into()),
            KdfParams::for_tests(),
            Uuid::new_v4(),
            Arc::new(NoopHooks),
        )
        .unwrap();
        state.update(cx, |s, _| {
            s.filter = secret_tag();
            s.install(other, false);
            assert_eq!(s.filter, Filter::All, "a vault switch drops it");
        });
    }

    #[gpui::test]
    fn reveal_resets_on_selection_change_and_lock(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, [gh, note, _]) = state_with_items(dir.path(), cx);
        state.update(cx, |s, cx| {
            s.select(gh, cx);
            s.toggle_reveal_password(cx);
            s.toggle_history(cx);
            let pw = s.selected_item().unwrap().field("password").unwrap().id;
            assert!(s.revealed.contains(&pw));
            assert!(s.history_open);
            s.select(note, cx);
            assert!(s.revealed.is_empty(), "selection change hides secrets");
            assert!(!s.history_open);

            s.select(gh, cx);
            s.toggle_reveal_password(cx);
            let pw = s.selected_item().unwrap().field("password").unwrap().id;
            assert!(s.revealed.contains(&pw));
            s.lock(cx);
            assert!(s.revealed.is_empty(), "lock hides secrets");
        });
        // After unlocking again nothing is revealed.
        state.update(cx, |s, cx| s.unlock(SecretString::new("pw".into()), cx));
        cx.run_until_parked();
        state.read_with(cx, |s, _| {
            assert!(!s.locked);
            assert!(s.revealed.is_empty());
        });
    }

    #[gpui::test]
    fn non_web_links_are_not_opened(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, [gh, ..]) = state_with_items(dir.path(), cx);
        // A scheme other than http(s), and (L-69) URLs macOS cannot parse.
        let bad = [
            "file:///etc/passwd",
            "https://exa mple.com/a b",
            "https://user:tok@[zz/x",
            "http://%zz",
        ];
        for url in bad {
            state.update(cx, |s, cx| {
                let now = text::now_millis();
                let vault = s.vault.as_mut().unwrap();
                vault
                    .edit(|v| {
                        v.update(gh, now, |it| {
                            it.fields.retain(|f| f.kind != FieldKind::Url);
                            it.fields.push(Field::new(
                                "website",
                                FieldKind::Url,
                                SecretString::new(url.into()),
                                0,
                            ));
                        })
                    })
                    .unwrap()
                    .unwrap();
                s.vault_changed();
                s.select(gh, cx);
                s.toast = None;
                s.open_url(None, cx);
                assert_eq!(
                    s.toast.as_ref().unwrap().message.as_ref(),
                    "Can't open this link",
                    "{url}"
                );
            });
        }
    }

    #[gpui::test]
    fn listing_follows_query_filter_and_sort(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, [gh, note, card]) = state_with_items(dir.path(), cx);
        state.update(cx, |s, cx| {
            assert_eq!(s.listing.items, [note, gh, card], "A–Z by default");
            assert_eq!(s.selection, Some(note), "first item selected on unlock");
            assert_eq!(s.counts.all, 3);

            let v0 = s.listing_version;
            s.set_sort(Sort::RecentlyModified, cx);
            assert_eq!(s.listing.items, [note, card, gh]);
            assert_ne!(s.listing_version, v0);

            s.select(gh, cx);
            s.set_query("git".into(), cx);
            assert_eq!(s.listing.items, [gh]);
            assert_eq!(s.selection, Some(gh));

            s.set_query("visa".into(), cx);
            assert_eq!(
                s.selection,
                Some(card),
                "hidden selection moves to first hit"
            );
            s.set_query("nothing matches".into(), cx);
            assert!(s.listing.items.is_empty());
            assert_eq!(s.selection, None);

            s.set_query(String::new(), cx);
            s.set_filter(Filter::Tag("login".into()), cx);
            assert_eq!(s.listing.items, [gh]);
            s.set_filter(Filter::Favorites, cx);
            assert!(s.listing.items.is_empty());
        });
    }

    #[gpui::test]
    fn arrows_clamp_at_the_ends(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, [gh, note, card]) = state_with_items(dir.path(), cx);
        state.update(cx, |s, cx| {
            s.select_offset(-1, cx);
            assert_eq!(s.selection, Some(note));
            s.select_offset(1, cx);
            assert_eq!(s.selection, Some(gh));
            s.select_offset(5, cx);
            assert_eq!(s.selection, Some(card));
        });
    }

    #[gpui::test]
    fn favorite_marks_dirty_and_autosaves_after_debounce(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, [gh, ..]) = state_with_items(dir.path(), cx);
        state.update(cx, |s, cx| {
            s.select(gh, cx);
            s.toggle_favorite(cx);
            assert!(s.vault.as_ref().unwrap().is_dirty());
            assert_eq!(s.counts.favorites, 1);
            assert!(s.selected_item().unwrap().favorite);
        });
        cx.executor().advance_clock(Duration::from_millis(1500));
        cx.run_until_parked();
        state.read_with(cx, |s, _| {
            assert!(s.vault.as_ref().unwrap().is_dirty(), "not before 2 s");
        });
        // A second edit restarts the debounce.
        state.update(cx, |s, cx| s.toggle_favorite(cx));
        cx.executor().advance_clock(Duration::from_millis(1500));
        cx.run_until_parked();
        state.read_with(cx, |s, _| assert!(s.vault.as_ref().unwrap().is_dirty()));
        cx.executor().advance_clock(Duration::from_millis(600));
        cx.run_until_parked();
        state.read_with(cx, |s, _| {
            assert!(
                !s.vault.as_ref().unwrap().is_dirty(),
                "saved after debounce"
            );
            assert!(!s.selected_item().unwrap().favorite);
        });
    }

    /// ⌘⇧U and the list subtitle find the username in any case: an imported or
    /// CLI-created lowercase "username" and a template's "Username" behave the same.
    #[gpui::test]
    fn copy_username_ignores_the_name_case(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, _) = state_with_items(dir.path(), cx);
        let board = FakePasteboard::default();
        let ids = state.update(cx, |s, cx| {
            s.set_pasteboard(Box::new(board.clone()));
            let device = s.device_id();
            let ids = s
                .vault
                .as_mut()
                .unwrap()
                .edit(|v| {
                    let mut imported = Item::new("Imported", device, 40);
                    imported.fields = vec![Field::new(
                        "username",
                        FieldKind::Text,
                        SecretString::new("lower".into()),
                        40,
                    )];
                    let mut templ = crate::templates::Template::Login.new_item("Templ", device, 40);
                    templ.fields[0].value = SecretString::new("upper".into());
                    [v.insert(imported, 40), v.insert(templ, 40)]
                })
                .unwrap();
            s.vault_changed();
            cx.notify();
            ids
        });
        for (id, want) in ids.into_iter().zip(["lower", "upper"]) {
            state.update(cx, |s, cx| {
                s.select(id, cx);
                let item = s.selected_item().unwrap();
                assert_eq!(crate::listing::subtitle(item), want, "subtitle");
                s.copy(CopyTarget::Username, cx);
            });
            assert_eq!(board.contents().as_deref(), Some(want), "⌘⇧U");
        }
    }

    #[gpui::test]
    fn clipboard_clears_only_when_unchanged(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, [gh, ..]) = state_with_items(dir.path(), cx);
        let board = FakePasteboard::default();
        state.update(cx, |s, cx| {
            s.set_pasteboard(Box::new(board.clone()));
            s.settings.clipboard_clear_secs = 30;
            s.select(gh, cx);
            s.copy(CopyTarget::Password, cx);
            assert!(s.toast.as_ref().unwrap().message.contains("clears in 30 s"));
        });
        assert_eq!(board.contents().as_deref(), Some("hunter2"));
        cx.executor().advance_clock(Duration::from_secs(31));
        cx.run_until_parked();
        assert_eq!(board.contents(), None, "cleared after the timeout");
        state.read_with(cx, |s, _| assert!(s.toast.is_none(), "pill dismissed"));

        // The user copies something else meanwhile: leave it alone.
        state.update(cx, |s, cx| s.copy(CopyTarget::Username, cx));
        assert_eq!(board.contents().as_deref(), Some("chris"));
        board.set("from another app");
        cx.executor().advance_clock(Duration::from_secs(31));
        cx.run_until_parked();
        assert_eq!(board.contents().as_deref(), Some("from another app"));

        // Lock clears our copy immediately, guarded by the change count of our write.
        state.update(cx, |s, cx| s.copy(CopyTarget::Password, cx));
        let ours = board.change_count();
        state.update(cx, |s, cx| s.lock(cx));
        assert_eq!(board.clear_calls().last(), Some(&ours));
        assert_eq!(board.contents(), None);
        state.read_with(cx, |s, _| {
            assert!(s.listing.items.is_empty());
            assert!(s.selected_item().is_none());
        });
    }

    /// The clear timer runs on monotonic time, which stops during sleep: a deadline that
    /// passed while the Mac slept clears on the first tick after wake (L-13).
    #[gpui::test]
    fn clipboard_deadline_passed_during_sleep_clears_on_wake(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, [gh, ..]) = state_with_items(dir.path(), cx);
        let board = FakePasteboard::default();
        state.update(cx, |s, cx| {
            s.set_pasteboard(Box::new(board.clone()));
            s.settings.clipboard_clear_secs = 30;
            s.settings.auto_lock_minutes = None;
            s.select(gh, cx);
            s.copy(CopyTarget::Password, cx);
            s.tick(0.0, cx);
        });
        assert_eq!(board.contents().as_deref(), Some("hunter2"));
        state.update(cx, |s, cx| {
            s.clock.sleep(Duration::from_secs(20));
            s.tick(0.0, cx);
        });
        assert_eq!(board.contents().as_deref(), Some("hunter2"), "20 of 30 s");
        state.update(cx, |s, cx| {
            s.clock.sleep(Duration::from_secs(20));
            s.tick(0.0, cx);
            assert!(!s.locked, "auto-lock off: only the clipboard clears");
        });
        assert_eq!(board.contents(), None, "cleared on wake");
    }

    #[gpui::test]
    fn lock_leaves_a_later_copy_from_another_app(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, [gh, ..]) = state_with_items(dir.path(), cx);
        let board = FakePasteboard::default();
        state.update(cx, |s, cx| {
            s.set_pasteboard(Box::new(board.clone()));
            s.select(gh, cx);
            s.copy(CopyTarget::Password, cx);
        });
        let ours = board.change_count();
        board.set("from another app");
        state.update(cx, |s, cx| s.lock(cx));
        assert_eq!(
            board.clear_calls(),
            vec![ours],
            "cleared with our count, once"
        );
        assert_eq!(board.contents().as_deref(), Some("from another app"));
        // A second lock has nothing of ours left to clear.
        state.update(cx, |s, cx| s.lock(cx));
        assert_eq!(board.clear_calls().len(), 1);
    }

    /// Scan 2026-12-05 (55): the ownership mark lives exactly as long as our entry, through
    /// the app's timer, lock and quit paths.
    #[gpui::test]
    fn clipboard_mark_follows_timer_lock_and_quit(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, [gh, ..]) = state_with_items(dir.path(), cx);
        let board = FakePasteboard::default();
        let path = dir.path().join(crate::persist::CLIPBOARD_FILE);
        let boot = std::time::UNIX_EPOCH + Duration::from_secs(1_765_000_000);
        state.update(cx, |s, cx| {
            let mark = crate::clipboard::ClipboardMark::new(path.clone(), boot);
            s.set_pasteboard_with_mark(Box::new(board.clone()), mark);
            s.settings.clipboard_clear_secs = 30;
            s.select(gh, cx);
            s.copy(CopyTarget::Password, cx);
        });
        assert!(path.exists(), "recorded on copy");
        cx.executor().advance_clock(Duration::from_secs(31));
        cx.run_until_parked();
        assert!(!path.exists(), "timer");

        state.update(cx, |s, cx| s.copy(CopyTarget::Password, cx));
        assert!(path.exists());
        state.update(cx, |s, cx| s.lock(cx));
        assert!(!path.exists(), "lock");
        assert_eq!(board.contents(), None);

        state.update(cx, |s, cx| {
            s.unlock(SecretString::new("pw".into()), cx);
        });
        cx.run_until_parked();
        state.update(cx, |s, cx| {
            assert!(!s.locked);
            s.select(gh, cx);
            s.copy(CopyTarget::Password, cx);
        });
        assert!(path.exists());
        state.update(cx, |s, cx| s.quit(cx));
        assert!(!path.exists(), "quit");
        assert_eq!(board.contents(), None);
    }

    /// The generator's preview is often the newest saved password: lock drops it.
    #[gpui::test]
    fn lock_drops_the_generator_preview(cx: &mut TestAppContext) {
        use crate::state::GeneratorTarget;
        let dir = tempfile::tempdir().unwrap();
        let (state, _) = state_with_items(dir.path(), cx);
        state.update(cx, |s, cx| {
            s.open_generator(GeneratorTarget::Global, cx);
            assert!(!s.generator.preview().expose_secret().is_empty());
            s.lock(cx);
            assert!(s.generator_target.is_none());
            let after = s.generator.preview().expose_secret();
            assert!(after.is_empty(), "preview cleared on lock");
        });
    }

    #[gpui::test]
    fn actions_are_inert_while_locked(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, _) = state_with_items(dir.path(), cx);
        let board = FakePasteboard::default();
        state.update(cx, |s, cx| {
            s.set_pasteboard(Box::new(board.clone()));
            s.lock(cx);
            s.copy(CopyTarget::Password, cx);
            s.toggle_favorite(cx);
            s.select_offset(1, cx);
            s.toggle_reveal_password(cx);
            s.request_focus(FocusTarget::Search, cx);
            assert!(s.focus_request.is_none());
            assert!(s.selection.is_none());
        });
        assert_eq!(board.contents(), None);
    }
}
