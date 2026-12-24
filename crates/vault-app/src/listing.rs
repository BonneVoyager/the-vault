//! Derived list data (specs/05-ui.md §3): the filtered, sorted item ids shown in the
//! item list, their A–Z group rows, and the sidebar counts.
//!
//! Pure functions over an `UnlockedVault`; `AppState` caches the results and recomputes
//! them only when the query, filter, sort or vault contents change.

use std::borrow::Cow;
use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::rc::Rc;

use gpui::SharedString;
use vault_core::search::{Query, SearchIndex};
use vault_core::{ExposeSecret, Field, FieldKind, Item, UnlockedVault, Uuid};

use crate::audit::{FieldIssue, Issues};
use crate::state::{Filter, Sort};
use crate::text;

/// One row of the item list: an A–Z group header or an item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Row {
    Header(SharedString),
    Item(Uuid),
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Listing {
    /// Visible items in display order. Selection moves through this.
    pub items: Vec<Uuid>,
    /// `items` plus group headers. Shared with the list element's render closure.
    pub rows: Rc<Vec<Row>>,
    /// Weak / reused password warnings for every live item (not just the visible ones).
    /// Computed once per vault change (`AppState::vault_changed`) and shared across the
    /// query / filter / sort refreshes in between, so a search keystroke never re-audits.
    pub issues: Rc<Issues>,
    /// What each row shows (title and subtitle, bounded), for every item, live and
    /// trashed. Built once per vault change like `issues` (05 §3), so a frame never
    /// derives a row's text from the item's values.
    pub texts: Rc<RowTexts>,
    /// The folded search texts and sort keys of every item (M-14), brought up to date once
    /// per vault change (`AppState::vault_changed`) and shared by the refreshes in between,
    /// so a keystroke or a sort change folds nothing. Goes with the listing at lock, close
    /// and switch (`clear_session`).
    pub index: SearchCache,
}

/// The session's [`SearchIndex`], held by the listing. Equal only to itself (a clone).
#[derive(Clone, Default)]
pub struct SearchCache(Rc<SearchIndex>);

impl SearchCache {
    /// The index of `vault`'s items.
    pub fn build(vault: &UnlockedVault) -> Self {
        Self(Rc::new(SearchIndex::build(vault)))
    }

    /// Brings the index up to `vault`, folding only the items whose content changed. The
    /// listing holds the only handle between refreshes; were another held, this one starts
    /// over rather than change what the other sees.
    pub fn update(&mut self, vault: &UnlockedVault) {
        match Rc::get_mut(&mut self.0) {
            Some(index) => {
                index.update(vault);
            }
            None => *self = Self::build(vault),
        }
    }

    pub fn index(&self) -> &SearchIndex {
        &self.0
    }

    /// Items held (tests).
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// A handle that does not keep the index alive (tests: a lock drops it).
    #[cfg(test)]
    pub fn weak(&self) -> std::rc::Weak<SearchIndex> {
        Rc::downgrade(&self.0)
    }
}

impl PartialEq for SearchCache {
    fn eq(&self, other: &Self) -> bool {
        Rc::ptr_eq(&self.0, &other.0)
    }
}

impl fmt::Debug for SearchCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl Listing {
    /// Index into `rows` of the item `id`.
    pub fn row_of(&self, id: Uuid) -> Option<usize> {
        self.rows.iter().position(|r| *r == Row::Item(id))
    }

    /// Per-field password warnings for `id`; empty when it has none.
    pub fn issues(&self, id: Uuid) -> &[FieldIssue] {
        self.issues.get(&id).map_or(&[], Vec::as_slice)
    }

    /// The row text of `item`: the cached one, or (an item the cache has not seen yet)
    /// built now, with the same bounded work.
    pub fn row_text(&self, item: &Item) -> RowText {
        self.texts
            .get(&item.id)
            .cloned()
            .unwrap_or_else(|| row_text(item))
    }
}

/// Most characters of a title, subtitle or tag that a list or sidebar row lays out (they
/// cut at the row's width long before): an import can hold multi-MiB values, and laying
/// one out costs time on every frame. Display only; the stored values are unchanged.
pub const ROW_TEXT_CHARS: usize = 256;
/// Bytes of a note searched for its first non-empty line (the subtitle).
const NOTE_LINE_SCAN: usize = 4 * 1024;

/// The first `chars` characters of `s`. Reads at most that many.
pub fn prefix(s: &str, chars: usize) -> &str {
    match s.char_indices().nth(chars) {
        Some((i, _)) => &s[..i],
        None => s,
    }
}

/// The first `bytes` bytes of `s`, shortened to a character boundary.
fn byte_prefix(s: &str, bytes: usize) -> &str {
    let mut end = bytes.min(s.len());
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// What an item row shows: the title ("Untitled" when blank) and the subtitle, each at
/// most [`ROW_TEXT_CHARS`] characters.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RowText {
    pub title: SharedString,
    pub subtitle: SharedString,
}

/// Row texts by item id.
pub type RowTexts = HashMap<Uuid, RowText>;

/// Calls of [`row_text`] on this thread (tests: no frame derives a row's text).
#[cfg(test)]
pub(crate) mod probe {
    thread_local! {
        pub static ROW_TEXTS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    pub fn row_texts() -> usize {
        ROW_TEXTS.with(std::cell::Cell::get)
    }
}

/// The row text of `item`. Bounded work whatever the item's values.
pub fn row_text(item: &Item) -> RowText {
    #[cfg(test)]
    probe::ROW_TEXTS.with(|n| n.set(n.get() + 1));
    let title = if item.title.trim().is_empty() {
        "Untitled"
    } else {
        prefix(&item.title, ROW_TEXT_CHARS)
    };
    RowText {
        title: text::item_title(title).into(),
        subtitle: subtitle(item).into(),
    }
}

/// The row texts of every item, live and trashed (`AppState::vault_changed`, the backup
/// viewer's open).
pub fn row_texts(vault: &UnlockedVault) -> RowTexts {
    vault
        .items()
        .chain(vault.deleted_items())
        .map(|item| (item.id, row_text(item)))
        .collect()
}

/// Per-section item counts for the sidebar.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Counts {
    pub all: usize,
    pub favorites: usize,
    /// Items in Recently Deleted (`deleted_items`); counted in nothing else.
    pub deleted: usize,
    /// Tags case-insensitively merged, sorted alphabetically, with their item counts.
    pub tags: Vec<(String, usize)>,
}

/// The sidebar counts. Linear in the number of tags (security scan 2026-12-05, finding
/// 45: an import may hold about 1.5 million distinct tags): one map keyed by the
/// lower-cased tag, and per item a set of the keys already counted.
pub fn counts(vault: &UnlockedVault) -> Counts {
    let mut counts = Counts::default();
    // lowercase key -> (display spelling as first seen, count)
    let mut tags: HashMap<String, (String, usize)> = HashMap::new();
    let mut seen: HashSet<String> = HashSet::new();
    for item in vault.items() {
        counts.all += 1;
        counts.favorites += usize::from(item.favorite);
        seen.clear();
        for tag in &item.tags {
            let key = tag.to_lowercase();
            if seen.contains(&key) {
                continue;
            }
            match tags.get_mut(&key) {
                Some(t) => t.1 += 1,
                None => {
                    tags.insert(key.clone(), (tag.clone(), 1));
                }
            }
            seen.insert(key);
        }
    }
    let mut tags: Vec<(String, (String, usize))> = tags.into_iter().collect();
    // Keys are distinct, so this order is total: the same as the stable sort before.
    tags.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    counts.deleted = vault.deleted_items().count();
    counts.tags = tags.into_iter().map(|(_, (name, n))| (name, n)).collect();
    counts
}

/// Group label for A–Z sorting: the uppercased first letter, or `#` for anything else.
pub fn group_label(title: &str) -> String {
    match title.trim_start().chars().next() {
        Some(c) if c.is_alphabetic() => c.to_uppercase().collect(),
        _ => "#".to_owned(),
    }
}

/// Filter, rank and sort the vault's live items (tests): through both paths of
/// [`compute_with`], an index built for `vault` (the app's) and an empty one (items folded
/// per call), which must give the same items and rows. Returns the indexed listing.
#[cfg(test)]
pub fn compute(
    vault: &UnlockedVault,
    query: &str,
    filter: &Filter,
    sort: Sort,
    issues: Rc<Issues>,
) -> Listing {
    let unseen = compute_with(
        vault,
        &SearchCache::default(),
        query,
        filter,
        sort,
        issues.clone(),
    );
    let indexed = compute_with(
        vault,
        &SearchCache::build(vault),
        query,
        filter,
        sort,
        issues,
    );
    assert_eq!(
        indexed.items, unseen.items,
        "index path vs per-call path, query {query:?}"
    );
    assert_eq!(
        indexed.rows, unseen.rows,
        "index path vs per-call path, query {query:?}"
    );
    indexed
}

/// The lowercased title of `item`, the title part of every list order: the index's,
/// or (an item the index has not seen) computed now.
fn title_key<'a>(index: &'a SearchIndex, item: &'a Item) -> Cow<'a, str> {
    index
        .title_key(item.id)
        .map_or_else(|| Cow::Owned(item.title.to_lowercase()), Cow::Borrowed)
}

/// Filter, rank and sort the vault's live items. `issues` is the vault's current
/// password audit result (`state/audit_run.rs`), carried into the listing unchanged;
/// `index` the session's search index (up to date with `vault`), carried likewise.
///
/// With a search query the order is the core's relevance ranking and there are no group
/// headers. Without one, `sort` applies and A–Z adds a header row per first letter.
/// "Recently created" uses `created_at`, or `modified_at` for items written before it.
/// The sorts are stable over the ranking's order and read each item's key once
/// (`sort_by_cached_key`), the lowercased title from the index.
pub fn compute_with(
    vault: &UnlockedVault,
    index: &SearchCache,
    query: &str,
    filter: &Filter,
    sort: Sort,
    issues: Rc<Issues>,
) -> Listing {
    if *filter == Filter::RecentlyDeleted {
        return trash(vault, index, query, issues);
    }
    let q = Query {
        text: query,
        tag: match filter {
            Filter::Tag(t) => Some(t.as_str()),
            _ => None,
        },
        favorites_only: *filter == Filter::Favorites,
    };
    let idx = index.index();
    let mut hits = idx.search(vault, &q);
    let searching = !query.trim().is_empty();
    if !searching {
        match sort {
            Sort::Alphabetical => hits.sort_by_cached_key(|i| {
                let label = group_label(&i.title);
                (label != "#", label, title_key(idx, i), i.id)
            }),
            Sort::RecentlyModified => {
                hits.sort_by_cached_key(|i| (Reverse(i.modified_at), title_key(idx, i)));
            }
            Sort::RecentlyCreated => hits.sort_by_cached_key(|i| {
                (
                    Reverse(i.created_at.unwrap_or(i.modified_at)),
                    title_key(idx, i),
                )
            }),
        }
    }

    let grouped = !searching && sort == Sort::Alphabetical;
    let mut rows = Vec::with_capacity(hits.len() + 27);
    let mut current: Option<String> = None;
    for item in &hits {
        if grouped {
            let label = group_label(&item.title);
            if current.as_deref() != Some(label.as_str()) {
                rows.push(Row::Header(label.clone().into()));
                current = Some(label);
            }
        }
        rows.push(Row::Item(item.id));
    }
    Listing {
        items: hits.iter().map(|i| i.id).collect(),
        rows: Rc::new(rows),
        issues,
        texts: Rc::default(),
        index: index.clone(),
    }
}

/// Recently Deleted: the trashed items, most recently deleted first, no group headers.
/// The core search only ranks live items, so the query here matches title and tags
/// (case-insensitive substring); secret field values are not searched in the trash.
fn trash(vault: &UnlockedVault, index: &SearchCache, query: &str, issues: Rc<Issues>) -> Listing {
    let idx = index.index();
    let q = query.trim().to_lowercase();
    let matches = |i: &Item| {
        if q.is_empty() || title_key(idx, i).contains(&q) {
            return true;
        }
        match idx.tag_keys(i.id) {
            Some(mut tags) => tags.any(|t| t.contains(&q)),
            None => i.tags.iter().any(|t| t.to_lowercase().contains(&q)),
        }
    };
    let mut hits: Vec<&Item> = vault.deleted_items().filter(|i| matches(i)).collect();
    hits.sort_by_cached_key(|i| (Reverse(i.deleted_at), title_key(idx, i), i.id));
    let items: Vec<Uuid> = hits.iter().map(|i| i.id).collect();
    Listing {
        rows: Rc::new(items.iter().copied().map(Row::Item).collect()),
        items,
        issues,
        texts: Rc::default(),
        index: index.clone(),
    }
}

/// Second line of a list row: the username when it is not sensitive, else a
/// `card`-tagged item's number as `•••• 4242`, else the first line of the notes. Bounded:
/// at most [`ROW_TEXT_CHARS`] characters of the username, the first
/// [`NOTE_LINE_SCAN`] bytes of the note (`text::last4` reads only the number's tail).
pub fn subtitle(item: &Item) -> String {
    if let Some(f) = username_field(item) {
        // Drawn safe like the title (review 2026-12-22 of the fix set; L-68).
        return text::sanitize_label(prefix(f.value.expose_secret(), ROW_TEXT_CHARS), usize::MAX);
    }
    if let Some(last4) = item
        .fields
        .iter()
        .find(|f| is_card_number(item, f))
        .and_then(|f| text::last4(f.value.expose_secret()))
    {
        return format!("•••• {last4}");
    }
    item.fields
        .iter()
        .find(|f| f.kind == FieldKind::Notes)
        .and_then(|f| {
            byte_prefix(f.value.expose_secret(), NOTE_LINE_SCAN)
                .lines()
                .map(str::trim)
                .find(|l| !l.is_empty())
                .map(|l| text::truncate(l, 80))
        })
        .unwrap_or_default()
}

/// A card's number field (05 §2.3, owner decision on finding 29, refined 2026-12-06): a
/// field of any **non-sensitive** kind other than Section (Text, Url, Email, Notes, Date,
/// MonthYear: nothing less masked than before) named `number` (any case) of an item
/// tagged `card` or carrying the legacy `kind: card` extra,
/// masked as `•••• 4242` until revealed, copied as "Copy card number" through the
/// protected path, and the list subtitle `•••• 4242`. Every caller (detail, item windows,
/// the backup viewer, ⌥ reveal, the list, the editor's copy) asks this one predicate. A
/// password, PIN, TOTP or unknown-kind field named "Number" keeps its own kind's rule.
///
/// The rule lives in vault-core ([`Item::is_card_number`]); this is the app's name for it, so
/// the call sites read the same.
pub fn is_card_number(item: &Item, field: &Field) -> bool {
    item.is_card_number(field)
}

/// The field ⌘⇧U copies and the list subtitle shows: the first field named `username`
/// in any case (templates write "Username", imports and the CLI often "username"), else
/// the first email. A sensitive field (password, TOTP, unknown kind) named "username" is
/// never used, so its value cannot leak into the always-visible subtitle.
pub fn username_field(item: &Item) -> Option<&Field> {
    item.fields
        .iter()
        // A section heading named "Username" is a heading, not the username.
        .find(|f| f.kind != FieldKind::Section && f.name.eq_ignore_ascii_case("username"))
        .filter(|f| !f.kind.is_sensitive())
        .or_else(|| item.fields.iter().find(|f| f.kind == FieldKind::Email))
}

/// Deterministic palette index for an item's letter avatar.
pub fn avatar_slot(id: Uuid, palette_len: usize) -> usize {
    let h = id.as_u128();
    let folded = (h as u64) ^ ((h >> 64) as u64);
    (folded % palette_len.max(1) as u64) as usize
}

/// First letter of the title for the avatar, `?` when the title is blank.
pub fn avatar_letter(title: &str) -> String {
    title
        .trim_start()
        .chars()
        .next()
        .map_or_else(|| "?".to_owned(), |c| c.to_uppercase().collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::Issue;
    use vault_core::{KdfParams, SecretString};

    fn vault() -> UnlockedVault {
        let pw = SecretString::new("pw".into());
        UnlockedVault::create(&pw, KdfParams::for_tests(), Uuid::new_v4())
    }

    fn add(v: &mut UnlockedVault, title: &str, now: u64) -> Uuid {
        let item = Item::new(title, v.device_id(), now);
        v.insert(item, now)
    }

    #[test]
    fn name_lookups_ignore_case() {
        let d = Uuid::new_v4();
        let field = |name: &str, kind, value: &str| {
            Field::new(name, kind, vault_core::SecretString::new(value.into()), 1)
        };
        // Imported / CLI lowercase, template capitalised, shouting: all the username.
        for name in ["username", "Username", "USERNAME"] {
            let mut item = Item::new("x", d, 1);
            item.fields = vec![
                field("Email", FieldKind::Email, "a@b.c"),
                field(name, FieldKind::Text, "chris"),
            ];
            assert_eq!(subtitle(&item), "chris", "{name}");
            assert_eq!(
                username_field(&item).map(|f| f.name.as_str()),
                Some(name),
                "{name}"
            );
        }
        // A section heading named "Username" is not the username (⌘⇧U, subtitle).
        let mut item = Item::new("x", d, 1);
        item.fields = vec![
            field("Username", FieldKind::Section, ""),
            field("mail", FieldKind::Email, "a@b.c"),
        ];
        assert_eq!(subtitle(&item), "a@b.c");
        // A sensitive "Username" still never leaks; the email is used instead.
        let mut item = Item::new("x", d, 1);
        item.fields = vec![
            field("Username", FieldKind::Password, "secret"),
            field("mail", FieldKind::Email, "a@b.c"),
        ];
        assert_eq!(subtitle(&item), "a@b.c");
        // The card number, whatever its case.
        for name in ["number", "Number"] {
            let mut card = crate::templates::tagged(crate::templates::Template::Card, "V", d, 1);
            card.fields = vec![field(name, FieldKind::Text, "4242424242424242")];
            assert!(is_card_number(&card, &card.fields[0]), "{name}");
            assert_eq!(
                subtitle(&card),
                "\u{2022}\u{2022}\u{2022}\u{2022} 4242",
                "{name}"
            );
        }
    }

    #[test]
    fn groups_alphabetically_with_hash_first() {
        let mut v = vault();
        add(&mut v, "beta", 1);
        add(&mut v, "Alpha", 2);
        add(&mut v, "1Password import", 3);
        add(&mut v, "_hidden", 4);
        add(&mut v, "Apple", 5);
        let l = compute(&v, "", &Filter::All, Sort::Alphabetical, Rc::default());
        let headers: Vec<_> = l
            .rows
            .iter()
            .filter_map(|r| match r {
                Row::Header(h) => Some(h.to_string()),
                Row::Item(_) => None,
            })
            .collect();
        assert_eq!(headers, ["#", "A", "B"]);
        assert_eq!(l.items.len(), 5);
        assert_eq!(l.rows.len(), 8);
    }

    #[test]
    fn recent_sort_and_search_have_no_headers() {
        let mut v = vault();
        let old = add(&mut v, "Old", 10);
        let new = add(&mut v, "New", 20);
        let l = compute(&v, "", &Filter::All, Sort::RecentlyModified, Rc::default());
        assert_eq!(l.items, [new, old]);
        assert!(l.rows.iter().all(|r| matches!(r, Row::Item(_))));
        let l = compute(&v, "ol", &Filter::All, Sort::Alphabetical, Rc::default());
        assert_eq!(l.items, [old]);
        assert_eq!(*l.rows, [Row::Item(old)]);
    }

    #[test]
    fn recently_created_falls_back_to_modified() {
        let mut v = vault();
        let mut add_created = |title: &str, created: Option<u64>, modified: u64| {
            let mut item = Item::new(title, v.device_id(), modified);
            item.created_at = created;
            v.insert(item, modified)
        };
        // `None` (written before created_at existed) reads its modified_at.
        let a = add_created("a", Some(50), 60);
        let b = add_created("b", None, 40);
        let c = add_created("c", Some(5), 70);
        let d = add_created("D", None, 30);
        let e = add_created("e", Some(30), 90); // ties with D: title order
        let l = compute(&v, "", &Filter::All, Sort::RecentlyCreated, Rc::default());
        assert_eq!(l.items, [a, b, d, e, c]);
        assert!(l.rows.iter().all(|r| matches!(r, Row::Item(_))));
    }

    #[test]
    fn filters_and_counts() {
        let mut v = vault();
        let gh = add(&mut v, "GitHub", 1);
        add(&mut v, "Wifi", 2);
        let card = add(&mut v, "Visa", 3);
        v.update(gh, 4, |it| {
            it.favorite = true;
            it.tags = vec!["Infra".into(), "work".into()];
        })
        .unwrap();
        v.update(card, 5, |it| it.tags = vec!["infra".into()])
            .unwrap();
        // No category filter any more: a text search spans every item.
        let search_all = compute(&v, "i", &Filter::All, Sort::Alphabetical, Rc::default());
        assert_eq!(search_all.items.len(), 3);

        let fav = compute(
            &v,
            "",
            &Filter::Favorites,
            Sort::Alphabetical,
            Rc::default(),
        );
        assert_eq!(fav.items, [gh]);
        let infra = compute(
            &v,
            "",
            &Filter::Tag("infra".into()),
            Sort::Alphabetical,
            Rc::default(),
        );
        assert_eq!(infra.items.len(), 2);

        let c = counts(&v);
        assert_eq!((c.all, c.favorites), (3, 1));
        assert_eq!(c.tags.len(), 2);
        assert_eq!(c.tags[0].0.to_lowercase(), "infra");
        assert_eq!(c.tags[0].1, 2);
        assert_eq!(c.tags[1], ("work".to_owned(), 1));
    }

    /// The app's `is_card_number` is vault-core's `Item::is_card_number` (the truth table
    /// lives in vault-core's `tests/card_rule.rs`); a local re-implementation would show here.
    #[test]
    fn card_number_rule_agrees_with_core() {
        // (tag, legacy `kind: card` extra): card through the tag, a padded tag, any case, the
        // legacy extra alone, and the non-cards.
        let items = [
            (Some("Card"), false),
            (Some(" card "), false),
            (Some("CARD"), false),
            (None, true),
            (Some("cards"), false),
            (None, false),
        ];
        for (tag, legacy) in items {
            for kind in [FieldKind::Text, FieldKind::Pin, FieldKind::Section] {
                for name in ["number", "Number", "other"] {
                    let mut item = Item::new("V", Uuid::new_v4(), 1);
                    item.tags.extend(tag.map(str::to_owned));
                    if legacy {
                        item.extras.push(("kind".into(), "card".into()));
                    }
                    let f = Field::new(name, kind, SecretString::new("1234".into()), 1);
                    assert_eq!(
                        is_card_number(&item, &f),
                        item.is_card_number(&f),
                        "{tag:?} {legacy} {kind:?} {name}"
                    );
                    if name == "number" && kind == FieldKind::Text {
                        let card =
                            (tag.is_some_and(|t| t.trim().eq_ignore_ascii_case("card"))) || legacy;
                        assert_eq!(is_card_number(&item, &f), card, "{tag:?} {legacy}");
                    }
                    if kind == FieldKind::Pin {
                        assert!(!is_card_number(&item, &f), "a PIN is never a card number");
                    }
                }
            }
        }
    }

    /// A PIN or TOTP named "Number" on a card is not a card number: the subtitle never
    /// shows its last four.
    #[test]
    fn a_pin_named_number_on_a_card_has_no_last_four_subtitle() {
        for kind in [FieldKind::Pin, FieldKind::Password, FieldKind::Totp] {
            let mut card =
                crate::templates::tagged(crate::templates::Template::Card, "V", Uuid::new_v4(), 1);
            card.fields = vec![Field::new(
                "Number",
                kind,
                SecretString::new("4821".into()),
                1,
            )];
            assert_eq!(subtitle(&card), "", "{kind:?}");
        }
    }

    /// The unbounded subtitle this replaced (review of wave A), kept as the oracle.
    fn old_subtitle(item: &Item) -> String {
        if let Some(f) = username_field(item) {
            return f.value.expose_secret().to_string();
        }
        let digits = |n: &str| -> Option<String> {
            let d: Vec<char> = n.chars().filter(char::is_ascii_digit).collect();
            (d.len() >= 4).then(|| d[d.len() - 4..].iter().collect())
        };
        if let Some(last4) = item
            .fields
            .iter()
            .find(|f| is_card_number(item, f))
            .and_then(|f| digits(f.value.expose_secret()))
        {
            return format!("•••• {last4}");
        }
        item.fields
            .iter()
            .find(|f| f.kind == FieldKind::Notes)
            .and_then(|f| {
                f.value
                    .expose_secret()
                    .lines()
                    .map(str::trim)
                    .find(|l| !l.is_empty())
                    .map(|l| text::truncate(l, 80))
            })
            .unwrap_or_default()
    }

    fn with_field(title: &str, name: &str, kind: FieldKind, value: &str) -> Item {
        let mut item = Item::new(title, Uuid::new_v4(), 1);
        item.fields
            .push(Field::new(name, kind, SecretString::new(value.into()), 1));
        item
    }

    /// Ordinary items: the same subtitle as before, the title as stored ("Untitled" when
    /// blank).
    #[test]
    fn row_text_matches_the_old_subtitle_for_ordinary_items() {
        let mut card =
            crate::templates::tagged(crate::templates::Template::Card, "Visa", Uuid::new_v4(), 1);
        card.fields.push(Field::new(
            "number",
            FieldKind::Text,
            SecretString::new("4242 4242 4242 4242".into()),
            1,
        ));
        let items = [
            with_field("GitHub", "username", FieldKind::Text, "chris"),
            with_field("Mail", "email", FieldKind::Email, "a@b.c"),
            with_field(
                "Note",
                "notes",
                FieldKind::Notes,
                "\n\n  First line  \nsecond",
            ),
            with_field("Long", "notes", FieldKind::Notes, &"word ".repeat(40)),
            with_field("  ", "password", FieldKind::Password, "x"),
            card,
            Item::new("Bare", Uuid::new_v4(), 1),
        ];
        for item in &items {
            let text = row_text(item);
            assert_eq!(text.subtitle.as_ref(), old_subtitle(item), "{}", item.title);
            let title = if item.title.trim().is_empty() {
                "Untitled"
            } else {
                &item.title
            };
            assert_eq!(text.title.as_ref(), title);
        }
        // L-68: the list (and search results, the backup viewer) draw the title safe.
        let item = Item::new("a\u{202e}b\u{200c}c", Uuid::new_v4(), 1);
        assert_eq!(row_text(&item).title.as_ref(), "a\u{fffd}b\u{200c}c");
        // And the username subtitle (review of the fix set, 2026-12-22).
        let mut item = Item::new("t", Uuid::new_v4(), 1);
        let value = SecretString::new("u\u{202e}v\u{7}w\u{200d}x".into());
        item.fields
            .push(Field::new("username", FieldKind::Text, value, 1));
        assert_eq!(
            row_text(&item).subtitle.as_ref(),
            "u\u{fffd}v\u{fffd}w\u{200d}x"
        );
    }

    /// Multi-MiB values: every row text is at most `ROW_TEXT_CHARS` characters, cut on a
    /// character boundary, and starts like the value.
    #[test]
    fn row_text_is_bounded_for_huge_values() {
        let huge = "é".repeat(2 * 1024 * 1024);
        let mut item = with_field(&huge, "username", FieldKind::Text, &huge);
        let text = row_text(&item);
        assert_eq!(text.title.chars().count(), ROW_TEXT_CHARS);
        assert_eq!(text.subtitle.chars().count(), ROW_TEXT_CHARS);
        assert!(huge.starts_with(text.subtitle.as_ref()));
        // A note whose first line is huge: the 80-character cut, from a 4 KiB window.
        item.fields = vec![Field::new(
            "notes",
            FieldKind::Notes,
            SecretString::new(format!("\n{huge}")),
            1,
        )];
        assert_eq!(row_text(&item).subtitle.as_ref(), text::truncate(&huge, 80));
        // A note that is only blank lines for its first 4 KiB shows no subtitle.
        item.fields[0].value = SecretString::new(format!("{}x", "\n".repeat(8 * 1024)));
        assert_eq!(row_text(&item).subtitle.as_ref(), "");
    }

    /// The quadratic tag count this replaced (finding 45), kept as the oracle.
    fn old_tag_counts(vault: &UnlockedVault) -> Vec<(String, usize)> {
        let mut tags: Vec<(String, String, usize)> = Vec::new();
        for item in vault.items() {
            let mut seen: Vec<String> = Vec::new();
            for tag in &item.tags {
                let key = tag.to_lowercase();
                if seen.contains(&key) {
                    continue;
                }
                match tags.iter_mut().find(|t| t.0 == key) {
                    Some(t) => t.2 += 1,
                    None => tags.push((key.clone(), tag.clone(), 1)),
                }
                seen.push(key);
            }
        }
        tags.sort_by(|a, b| a.0.cmp(&b.0));
        tags.into_iter().map(|(_, name, n)| (name, n)).collect()
    }

    /// Same output as the old count on pseudo-random tags: mixed case, duplicates
    /// within an item, shared across items, first-seen spelling kept.
    #[test]
    fn tag_counts_match_the_old_count() {
        let spellings = [
            "a", "A", "b", "B", "ä", "Ä", "c d", "C D", "x", "Straße", "STRASSE",
        ];
        let mut seed: u64 = 0x2545_f491_4f6c_dd1d;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for round in 0..20 {
            let mut v = vault();
            for n in 0..(next() % 12) {
                let mut item = Item::new(format!("i{round}-{n}"), v.device_id(), 1);
                item.tags = (0..next() % 8)
                    .map(|_| spellings[(next() % spellings.len() as u64) as usize].to_owned())
                    .collect();
                v.insert(item, 1);
            }
            assert_eq!(counts(&v).tags, old_tag_counts(&v), "round {round}");
        }
    }

    /// 200 000 distinct tags (finding 45): the old count did about 2e10 comparisons
    /// here; the new one is linear. No wall-clock bound: the test finishing is the check.
    #[test]
    fn many_distinct_tags_count_linearly() {
        let mut v = vault();
        for n in 0..1_000 {
            let mut item = Item::new(format!("i{n}"), v.device_id(), 1);
            item.tags = (0..200).map(|t| format!("T{n}-{t}")).collect();
            // A case-folded duplicate within the item counts once.
            item.tags.push(format!("t{n}-0"));
            v.insert(item, 1);
        }
        let c = counts(&v);
        assert_eq!(c.tags.len(), 200_000);
        assert!(c.tags.iter().all(|(_, n)| *n == 1));
        assert_eq!(c.tags[0].0, "T0-0", "first-seen spelling");
    }

    /// Recently Deleted lists the trashed items newest-deleted first, search applies, and
    /// stripped tombstones are not listed.
    #[test]
    fn trash_lists_deleted_items_newest_first() {
        let mut v = vault();
        // Only a tombstone with content is in the trash: give each item a field.
        let mut add = |title: &str| {
            let mut item = Item::new(title, v.device_id(), 1);
            item.fields.push(Field::new(
                "notes",
                FieldKind::Notes,
                SecretString::new("n".into()),
                1,
            ));
            v.insert(item, 1)
        };
        let (a, b, gone) = (add("Alpha"), add("Beta"), add("Gone"));
        add("Live");
        v.delete(b, 100).unwrap();
        v.delete(a, 200).unwrap();
        v.delete(gone, 50).unwrap();
        v.delete_permanently(gone, 300).unwrap();
        let all = |q: &str| {
            compute(
                &v,
                q,
                &Filter::RecentlyDeleted,
                Sort::Alphabetical,
                Rc::default(),
            )
        };
        let l = all("");
        assert_eq!(l.items, [a, b]);
        assert_eq!(*l.rows, [Row::Item(a), Row::Item(b)]);
        assert_eq!(all("BET").items, [b]);
        assert!(all("live").items.is_empty());
        assert_eq!(counts(&v).deleted, 2);
    }

    /// A trashed item shows up only under Recently Deleted: not in All Items, Favorites,
    /// its tags, a search, the counts or the password audit.
    #[test]
    fn trashed_item_appears_nowhere_else() {
        let mut v = vault();
        let pw = SecretString::new("hunter2".into());
        let mut ids = Vec::new();
        for title in ["Twin", "Trashed"] {
            let mut item = Item::new(title, v.device_id(), 1);
            item.favorite = true;
            item.tags = vec!["work".into()];
            item.fields
                .push(Field::new("password", FieldKind::Password, pw.clone(), 1));
            ids.push(v.insert(item, 1));
        }
        let (twin, trashed) = (ids[0], ids[1]);
        assert!(
            crate::audit::audit(&v).contains_key(&trashed),
            "reused before"
        );
        v.delete(trashed, 10).unwrap();
        for filter in [Filter::All, Filter::Favorites, Filter::Tag("work".into())] {
            for q in ["", "tras"] {
                let l = compute(&v, q, &filter, Sort::Alphabetical, Rc::default());
                assert!(!l.items.contains(&trashed), "{filter:?} {q:?}");
            }
        }
        let c = counts(&v);
        assert_eq!((c.all, c.favorites, c.deleted), (1, 1, 1));
        assert_eq!(c.tags, [("work".to_owned(), 1)]);
        let issues = crate::audit::audit(&v);
        assert!(!issues.contains_key(&trashed));
        assert!(
            issues
                .get(&twin)
                .is_none_or(|i| !i.iter().any(|x| matches!(x.issue, Issue::Reused { .. }))),
            "the live twin no longer counts as reused"
        );
    }

    /// A Server shows its Username as the subtitle like a Login (05 §2.3); a License has
    /// no rule of its own, so its masked key never shows.
    #[test]
    fn server_subtitle_is_its_username_and_license_has_none() {
        use crate::templates::Template;
        let mut server = Template::Server.new_item("db1", Uuid::new_v4(), 1);
        server.fields[0].value = SecretString::new("ssh://db1.example.com".into());
        server.fields[1].value = SecretString::new("root".into());
        server.fields[2].value = SecretString::new("hunter2".into());
        assert_eq!(subtitle(&server), "root");
        assert_eq!(
            username_field(&server).map(|f| f.name.as_str()),
            Some("Username")
        );
        let mut license = Template::License.new_item("App", Uuid::new_v4(), 1);
        license.fields[0].value = SecretString::new("2.1".into());
        license.fields[1].value = SecretString::new("ABCD-EFGH".into());
        assert!(!subtitle(&license).contains("ABCD"));
    }

    #[test]
    fn subtitles() {
        let mut card =
            crate::templates::tagged(crate::templates::Template::Card, "Visa", Uuid::new_v4(), 1);
        card.fields.push(Field::new(
            "number",
            FieldKind::Text,
            SecretString::new("4242 4242 4242 4242".into()),
            1,
        ));
        assert_eq!(subtitle(&card), "•••• 4242");
        let mut note = Item::new("n", Uuid::new_v4(), 1);
        note.fields.push(Field::new(
            "notes",
            FieldKind::Notes,
            SecretString::new("\n  first line\nsecond".into()),
            1,
        ));
        assert_eq!(subtitle(&note), "first line");
        let mut login = Item::new("l", Uuid::new_v4(), 1);
        login.fields.push(Field::new(
            "username",
            FieldKind::Text,
            SecretString::new("chris".into()),
            1,
        ));
        assert_eq!(subtitle(&login), "chris");
        // An untagged item's `number` is not a card number: no last-4 subtitle.
        let mut plain = Item::new("p", Uuid::new_v4(), 1);
        plain.fields.push(Field::new(
            "number",
            FieldKind::Text,
            SecretString::new("4242 4242 4242 4242".into()),
            1,
        ));
        assert_eq!(subtitle(&plain), "");
        assert!(!is_card_number(&plain, &plain.fields[0]));
        assert!(is_card_number(&card, &card.fields[0]));
    }

    #[test]
    fn sensitive_username_field_never_reaches_the_subtitle() {
        for kind in [FieldKind::Other, FieldKind::Password, FieldKind::Totp] {
            for tags in [vec![], vec!["login".to_owned()]] {
                let mut item = Item::new("l", Uuid::new_v4(), 1);
                item.tags = tags.clone();
                let mut field = Field::new(
                    "username",
                    kind,
                    SecretString::new("hunter2-secret".into()),
                    1,
                );
                if kind == FieldKind::Other {
                    field.kind_raw = Some("future-secret".into());
                }
                item.fields.push(field);
                assert_eq!(subtitle(&item), "", "{kind:?} with {tags:?}");
                assert!(username_field(&item).is_none());
            }
        }
        // A sensitive "username" falls back to the first email field.
        let mut item = Item::new("l", Uuid::new_v4(), 1);
        item.fields.push(Field::new(
            "username",
            FieldKind::Other,
            SecretString::new("hunter2-secret".into()),
            1,
        ));
        item.fields.push(Field::new(
            "email",
            FieldKind::Email,
            SecretString::new("a@b.c".into()),
            1,
        ));
        assert_eq!(subtitle(&item), "a@b.c");
    }

    /// Items with fixed ids (so equal keys fall back to a known order), all at stamp 5, with
    /// titles that differ only in case or fold the same under NFKC but not under lowercase.
    /// `(id, title, created_at)`.
    const PINNED: [(u128, &str, Option<u64>); 11] = [
        (1, "b", Some(5)),
        (2, "B", None),
        (3, "A", Some(5)),
        (4, "a", None),
        (5, "Fi", Some(5)),
        (6, "fi", None),
        (7, "\u{3c3}", Some(5)),
        (8, "\u{3a3}", None),
        (9, "\u{fb01}", Some(5)),
        (10, "", None),
        (11, "_x", Some(5)),
    ];

    fn pinned_vault() -> UnlockedVault {
        let mut v = vault();
        for (id, title, created) in PINNED {
            let mut item = Item::new(title, v.device_id(), 5);
            item.id = Uuid::from_u128(id);
            item.created_at = created;
            // Content, so a deleted one stays in the trash.
            item.fields.push(Field::new(
                "notes",
                FieldKind::Notes,
                SecretString::new("n".into()),
                5,
            ));
            v.insert(item, 5);
        }
        v
    }

    fn ids(n: &[u128]) -> Vec<Uuid> {
        n.iter().copied().map(Uuid::from_u128).collect()
    }

    /// M-14: the three sorts with equal stamps, pinned to the order of the comparators
    /// that lowercased inside the comparator: lowercase title, then the search's order
    /// (NFKC-folded title, then id). U+FB01 folds to "fi" but lowercases to itself.
    #[test]
    fn sorts_with_equal_stamps_keep_their_order() {
        let v = pinned_vault();
        let order = |sort| compute(&v, "", &Filter::All, sort, Rc::default()).items;
        let recent = ids(&[10, 11, 3, 4, 1, 2, 5, 6, 7, 8, 9]);
        assert_eq!(order(Sort::RecentlyModified), recent);
        assert_eq!(order(Sort::RecentlyCreated), recent);
        // A–Z: "#" first ("" then "_x"), then by label: A, B, F, FI (U+FB01), Σ.
        assert_eq!(
            order(Sort::Alphabetical),
            ids(&[10, 11, 3, 4, 1, 2, 5, 6, 9, 7, 8])
        );
        // A search keeps the core's relevance order: all titles rank 0 for "", and "f"
        // prefixes "Fi", "fi" and U+FB01 (folded "fi"): folded title, then id.
        assert_eq!(
            compute(&v, "F", &Filter::All, Sort::RecentlyModified, Rc::default()).items,
            ids(&[5, 6, 9])
        );
    }

    /// M-14: the trash with equal deletion stamps: lowercase title, then id; its query is
    /// a lowercase (not NFKC) substring of the title or a tag.
    #[test]
    fn trash_with_equal_stamps_keeps_its_order() {
        let mut v = pinned_vault();
        v.update(Uuid::from_u128(11), 6, |it| it.tags = vec!["FIRST".into()])
            .unwrap();
        for (id, _, _) in PINNED {
            v.delete(Uuid::from_u128(id), 100).unwrap();
        }
        let trash = |q: &str| {
            compute(
                &v,
                q,
                &Filter::RecentlyDeleted,
                Sort::Alphabetical,
                Rc::default(),
            )
            .items
        };
        assert_eq!(trash(""), ids(&[10, 11, 3, 4, 1, 2, 5, 6, 7, 8, 9]));
        // "FI" lowercases to "fi": "Fi", "fi" and the tag FIRST, not U+FB01.
        assert_eq!(trash("FI"), ids(&[11, 5, 6]));
        assert_eq!(trash(" \u{3a3} "), ids(&[7, 8]));
    }

    /// Timing probe of the list sorts (security review 2026-12-23 M-14): every item of one
    /// import shares its stamp. Prints, asserts nothing. Run optimised:
    /// `cargo test -p vault-app --release -- --ignored --nocapture listing::tests::sort_timings`
    #[test]
    #[ignore = "timing probe; run in release with --ignored --nocapture"]
    fn sort_timings() {
        type Title<'a> = &'a dyn Fn(usize) -> String;
        let cases: [(&str, usize, Title); 2] = [
            ("1,000 titles of 60 KiB", 1_000, &|i| {
                format!("{}{i}", "\u{3a3}".repeat(30 * 1024))
            }),
            ("100,000 titles of 64 bytes", 100_000, &|i| {
                format!("{}{i:08}", "T".repeat(56))
            }),
        ];
        for (label, n, title) in cases {
            let mut v = vault();
            for i in 0..n {
                let item = Item::new(title(i), v.device_id(), 7);
                v.insert(item, 7);
            }
            let t = std::time::Instant::now();
            let index = SearchCache::build(&v);
            println!("index build {label}: {:?}", t.elapsed());
            for sort in [Sort::RecentlyModified, Sort::Alphabetical] {
                let t = std::time::Instant::now();
                let l = compute_with(
                    &v,
                    &SearchCache::default(),
                    "",
                    &Filter::All,
                    sort,
                    Rc::default(),
                );
                println!(
                    "listing::compute (one-shot) {label} {sort:?}: {} items, {:?}",
                    l.items.len(),
                    t.elapsed()
                );
                for (round, query) in ["", "", "x"].into_iter().enumerate() {
                    let t = std::time::Instant::now();
                    let l = compute_with(&v, &index, query, &Filter::All, sort, Rc::default());
                    println!(
                        "listing::compute_with {label} {sort:?} query {query:?} round {round}: {} items, {:?}",
                        l.items.len(),
                        t.elapsed()
                    );
                }
            }
        }
    }

    #[test]
    fn avatar_is_deterministic() {
        let id = Uuid::new_v4();
        assert_eq!(avatar_slot(id, 8), avatar_slot(id, 8));
        assert!(avatar_slot(id, 8) < 8);
        assert_eq!(avatar_letter("  github"), "G");
        assert_eq!(avatar_letter(""), "?");
    }
}
