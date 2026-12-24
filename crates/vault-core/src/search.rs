//! In-memory ranked search over unlocked items (`02-core-api.md` "search").
//!
//! [`SearchIndex`] keeps, per item, the folded texts the ranking reads, so a search does
//! substring checks only; [`search`] is the one-shot form with the same results.

use std::cell::OnceCell;
use std::collections::HashMap;
use std::collections::hash_map::RandomState;
use std::fmt;
use std::hash::{BuildHasher, Hasher};

use secrecy::ExposeSecret;
use unicode_normalization::{UnicodeNormalization, is_nfkc};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::item::{FieldKind, Item};
use crate::vault::UnlockedVault;

/// Search filters. There is no category filter: item kinds were removed on 2026-10-30, and
/// template tags (`login`, `note`, ...) are matched through `tag` like any other tag.
pub struct Query<'a> {
    pub text: &'a str,
    pub tag: Option<&'a str>,
    pub favorites_only: bool,
}

/// NFKC + lowercase. Returns a zeroizing buffer because callers fold url / username / notes
/// field values, which are secrets; the NFKC intermediate is zeroized too. A text already
/// in NFKC skips the copy (its NFKC form is itself).
fn fold(s: &str) -> Zeroizing<String> {
    if is_nfkc(s) {
        return Zeroizing::new(s.to_lowercase());
    }
    let nfkc: Zeroizing<String> = Zeroizing::new(s.nfkc().collect());
    Zeroizing::new(nfkc.to_lowercase())
}

/// [`fold`] and `str::to_lowercase` of the same text; the second only when it differs
/// from the first (the text is not in NFKC and its NFKC form lowercases differently).
fn fold_and_lower(s: &str) -> (Zeroizing<String>, Option<Zeroizing<String>>) {
    if is_nfkc(s) {
        return (Zeroizing::new(s.to_lowercase()), None);
    }
    let folded = fold(s);
    let lower = Zeroizing::new(s.to_lowercase());
    let lower = (*lower != *folded).then_some(lower);
    (folded, lower)
}

/// Host part of a URL-ish string: scheme, userinfo, port, path and leading `www.` stripped.
fn host_of(url: &str) -> Zeroizing<String> {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let authority = authority.rsplit('@').next().unwrap_or("");
    let host = authority.split(':').next().unwrap_or("");
    let host = fold(host);
    Zeroizing::new(host.strip_prefix("www.").unwrap_or(&host).to_owned())
}

/// The items whose texts were folded on this thread, one entry per fold of an item's
/// title-and-tags part or of its secret part (tests: nothing is folded twice).
#[cfg(test)]
pub(crate) mod probe {
    use std::cell::RefCell;

    use uuid::Uuid;

    thread_local! {
        static FOLDED: RefCell<Vec<Uuid>> = const { RefCell::new(Vec::new()) };
    }

    pub(super) fn note(id: Uuid) {
        FOLDED.with(|f| f.borrow_mut().push(id));
    }

    /// The folds since the last call, emptied.
    pub fn take() -> Vec<Uuid> {
        FOLDED.with(|f| std::mem::take(&mut *f.borrow_mut()))
    }
}

/// The folded secret texts of one item: URL hosts, user name and e-mail values, notes.
/// Built on the first query that reads past the title.
struct Secrets {
    hosts: Vec<Zeroizing<String>>,
    users: Vec<Zeroizing<String>>,
    notes: Vec<Zeroizing<String>>,
}

impl Secrets {
    /// Section headings ([`FieldKind::Section`]) are not searched: neither their name nor
    /// their (ignored) value takes part, even when the heading is named `username`.
    fn of(item: &Item) -> Self {
        #[cfg(test)]
        probe::note(item.id);
        let fields = || item.fields.iter().filter(|f| f.kind != FieldKind::Section);
        let value = |f: &crate::item::Field| fold(f.value.expose_secret());
        Self {
            hosts: fields()
                .filter(|f| f.kind == FieldKind::Url)
                .map(|f| host_of(f.value.expose_secret()))
                .collect(),
            users: fields()
                .filter(|f| f.name.eq_ignore_ascii_case("username") || f.kind == FieldKind::Email)
                .map(value)
                .collect(),
            notes: fields()
                .filter(|f| f.kind == FieldKind::Notes)
                .map(value)
                .collect(),
        }
    }
}

/// What the index holds for one item. No `Debug`: every member is the item's text.
struct Entry {
    /// [`content_digest`] of the item text the entry was folded from.
    digest: u64,
    title: Zeroizing<String>,
    /// `str::to_lowercase` of the title when it differs from `title`.
    title_lower: Option<Zeroizing<String>>,
    tags: Vec<Zeroizing<String>>,
    /// `str::to_lowercase` of every tag, when one of them differs from its fold.
    tags_lower: Option<Vec<Zeroizing<String>>>,
    secrets: OnceCell<Secrets>,
}

impl Entry {
    fn new(item: &Item, digest: u64) -> Self {
        #[cfg(test)]
        probe::note(item.id);
        let (title, title_lower) = fold_and_lower(&item.title);
        let (tags, lower): (Vec<_>, Vec<_>) = item.tags.iter().map(|t| fold_and_lower(t)).unzip();
        let tags_lower = lower.iter().any(Option::is_some).then(|| {
            lower
                .into_iter()
                .zip(&tags)
                .map(|(l, f)| l.unwrap_or_else(|| f.clone()))
                .collect()
        });
        Self {
            digest,
            title,
            title_lower,
            tags,
            tags_lower,
            secrets: OnceCell::new(),
        }
    }

    fn secrets(&self, item: &Item) -> &Secrets {
        self.secrets.get_or_init(|| Secrets::of(item))
    }

    /// The rank of the item for the folded query `q` (lower is better), `None` for no match.
    fn rank(&self, item: &Item, q: &str) -> Option<u8> {
        if q.is_empty() {
            return Some(0);
        }
        if self.title.starts_with(q) {
            return Some(0);
        }
        if self.title.contains(q) {
            return Some(1);
        }
        let s = self.secrets(item);
        if s.hosts.iter().any(|h| h.contains(q)) {
            return Some(2);
        }
        if s.users.iter().any(|u| u.contains(q)) {
            return Some(3);
        }
        if self.tags.iter().any(|t| t.contains(q)) {
            return Some(4);
        }
        if s.notes.iter().any(|n| n.contains(q)) {
            return Some(5);
        }
        None
    }
}

/// Keyed SipHash (the standard library's, under the index's random key) over the item text
/// an [`Entry`] is derived from, each part length-prefixed: the title, the tags, and per
/// field its kind, name and value. Two contents with one digest are a 2^-64 chance that no
/// one without the key can aim at. Eight zero bytes go in last, so the hasher's tail
/// buffer holds no value byte when it is dropped (stated limit: the standard library does
/// not wipe its state).
fn content_digest(key: &RandomState, item: &Item) -> u64 {
    let mut h = key.build_hasher();
    let mut part = |bytes: &[u8]| {
        h.write_u64(bytes.len() as u64);
        h.write(bytes);
    };
    part(item.title.as_bytes());
    part(&(item.tags.len() as u64).to_be_bytes());
    for tag in &item.tags {
        part(tag.as_bytes());
    }
    part(&(item.fields.len() as u64).to_be_bytes());
    for f in &item.fields {
        part(f.kind.as_str().as_bytes());
        part(f.name.as_bytes());
        part(f.value.expose_secret().as_bytes());
    }
    h.write_u64(0);
    h.finish()
}

/// The folded texts of every live and trashed item, kept between searches (02 "search"):
/// a search through it gives exactly what [`search`] gives, with substring checks only.
///
/// [`SearchIndex::update`] after every change of the vault folds again only the items
/// whose content changed (by a keyed digest of their text). The title and tags are folded at
/// the update; URL hosts, user names, e-mail values and notes on the first query that
/// reads past an item's title, then kept. Every text is zeroized when the index, or its
/// entry, is dropped. An item the index has not seen is folded for that call only.
#[derive(Default)]
pub struct SearchIndex {
    entries: HashMap<Uuid, Entry>,
    /// The key of [`content_digest`], random per index.
    key: RandomState,
}

impl fmt::Debug for SearchIndex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SearchIndex")
            .field("items", &self.entries.len())
            .finish_non_exhaustive()
    }
}

impl SearchIndex {
    /// An empty index.
    pub fn new() -> Self {
        Self::default()
    }

    /// The index of `vault`'s live and trashed items.
    pub fn build(vault: &UnlockedVault) -> Self {
        let mut index = Self::new();
        index.update(vault);
        index
    }

    /// Brings the index up to `vault`: an item whose content digest is unchanged keeps its
    /// entry (and its folded secret texts); a new or changed one is folded again; the
    /// entries of items no longer live or in the trash are dropped. Returns how many items
    /// were folded. Reads every item's text once (the digest), folds only what changed.
    pub fn update(&mut self, vault: &UnlockedVault) -> usize {
        let mut old = std::mem::take(&mut self.entries);
        let mut folded = 0;
        for item in vault.items().chain(vault.deleted_items()) {
            let digest = content_digest(&self.key, item);
            let entry = match old.remove(&item.id) {
                Some(e) if e.digest == digest => e,
                _ => {
                    folded += 1;
                    Entry::new(item, digest)
                }
            };
            self.entries.insert(item.id, entry);
        }
        // `old` now holds the entries of items that left; dropped (zeroized) here.
        folded
    }

    /// Drops every entry (zeroized).
    pub fn clear(&mut self) {
        self.entries = HashMap::new();
    }

    /// Items held.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// `str::to_lowercase` of the title of item `id` (no NFKC: the key the app's list
    /// orders and its trash filter use), if the index holds the item.
    pub fn title_key(&self, id: Uuid) -> Option<&str> {
        let e = self.entries.get(&id)?;
        Some(e.title_lower.as_deref().unwrap_or(&e.title))
    }

    /// `str::to_lowercase` of each tag of item `id`, in the item's order, if the index
    /// holds the item.
    pub fn tag_keys(&self, id: Uuid) -> Option<impl Iterator<Item = &str>> {
        let e = self.entries.get(&id)?;
        Some(
            e.tags_lower
                .as_ref()
                .unwrap_or(&e.tags)
                .iter()
                .map(|t| t.as_str()),
        )
    }

    /// Filter by tag / favourite, then rank by text. Ties break by the folded title, then
    /// by item id (the vault's order). Exactly [`search`]'s result when the index was
    /// updated since the vault last changed.
    pub fn search<'a>(&self, vault: &'a UnlockedVault, q: &Query) -> Vec<&'a Item> {
        let candidates = || vault.items().filter(|i| !q.favorites_only || i.favorite);
        // Items this index has not seen: folded for this call only.
        let extra: HashMap<Uuid, Entry> = candidates()
            .filter(|i| !self.entries.contains_key(&i.id))
            .map(|i| (i.id, Entry::new(i, 0)))
            .collect();
        let text = fold(q.text.trim());
        let tag = q.tag.map(fold);
        let mut hits: Vec<(u8, &str, &'a Item)> = Vec::new();
        for item in candidates() {
            let Some(e) = self.entries.get(&item.id).or_else(|| extra.get(&item.id)) else {
                continue;
            };
            if tag
                .as_ref()
                .is_some_and(|t| !e.tags.iter().any(|x| x.as_str() == t.as_str()))
            {
                continue;
            }
            if let Some(r) = e.rank(item, &text) {
                hits.push((r, e.title.as_str(), item));
            }
        }
        hits.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(b.1)));
        hits.into_iter().map(|(_, _, i)| i).collect()
    }
}

/// Filter by tag / favourite, then rank by text. Ties break by title. One-shot: folds what
/// this call reads and keeps nothing; [`SearchIndex::search`] gives the same result.
pub fn search<'a>(vault: &'a UnlockedVault, q: &Query) -> Vec<&'a Item> {
    SearchIndex::new().search(vault, q)
}

#[cfg(test)]
mod tests;
