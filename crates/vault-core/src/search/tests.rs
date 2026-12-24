//! Tests of the search and its index (02 "search"). The one-shot search this index
//! replaced is kept below as the oracle: every result through the index must equal it.

use super::*;
use crate::item::Field;
use crate::kdf::KdfParams;
use crate::vault::{LockedVault, RestoreSource};
use proptest::prelude::*;
use secrecy::SecretString;

/// The search before the index (security review 2026-12-23 M-14), unchanged: the oracle.
mod oracle {
    use secrecy::ExposeSecret;
    use unicode_normalization::UnicodeNormalization;
    use zeroize::Zeroizing;

    use super::super::Query;
    use crate::item::{FieldKind, Item};
    use crate::vault::UnlockedVault;

    fn fold(s: &str) -> Zeroizing<String> {
        let nfkc: Zeroizing<String> = Zeroizing::new(s.nfkc().collect());
        Zeroizing::new(nfkc.to_lowercase())
    }

    fn host_of(url: &str) -> Zeroizing<String> {
        let rest = url.split_once("://").map_or(url, |(_, r)| r);
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        let authority = authority.rsplit('@').next().unwrap_or("");
        let host = authority.split(':').next().unwrap_or("");
        let host = fold(host);
        Zeroizing::new(host.strip_prefix("www.").unwrap_or(&host).to_owned())
    }

    pub fn rank(item: &Item, q: &str) -> Option<u8> {
        if q.is_empty() {
            return Some(0);
        }
        let title = fold(&item.title);
        if title.starts_with(q) {
            return Some(0);
        }
        if title.contains(q) {
            return Some(1);
        }
        let fields = || item.fields.iter().filter(|f| f.kind != FieldKind::Section);
        if fields()
            .any(|f| f.kind == FieldKind::Url && host_of(f.value.expose_secret()).contains(q))
        {
            return Some(2);
        }
        if fields().any(|f| {
            (f.name.eq_ignore_ascii_case("username") || f.kind == FieldKind::Email)
                && fold(f.value.expose_secret()).contains(q)
        }) {
            return Some(3);
        }
        if item.tags.iter().any(|t| fold(t).contains(q)) {
            return Some(4);
        }
        if fields().any(|f| f.kind == FieldKind::Notes && fold(f.value.expose_secret()).contains(q))
        {
            return Some(5);
        }
        None
    }

    pub fn search<'a>(vault: &'a UnlockedVault, q: &Query) -> Vec<&'a Item> {
        let text = fold(q.text.trim());
        let tag = q.tag.map(fold);
        let mut hits: Vec<(u8, Zeroizing<String>, &'a Item)> = vault
            .items()
            .filter(|i| !q.favorites_only || i.favorite)
            .filter(|i| {
                tag.as_ref()
                    .is_none_or(|t| i.tags.iter().any(|x| fold(x).as_str() == t.as_str()))
            })
            .filter_map(|i| rank(i, &text).map(|r| (r, fold(&i.title), i)))
            .collect();
        hits.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.as_str().cmp(b.1.as_str())));
        hits.into_iter().map(|(_, _, i)| i).collect()
    }

    /// `str::to_lowercase`, as the app's list orders lowercased before the index.
    pub fn lower(s: &str) -> String {
        s.to_lowercase()
    }
}

fn pw() -> SecretString {
    SecretString::new("pw".into())
}

fn new_vault() -> UnlockedVault {
    UnlockedVault::create(&pw(), KdfParams::for_tests(), Uuid::new_v4())
}

fn with(name: &str, kind: FieldKind, v: &str) -> Item {
    let mut i = Item::new("T", Uuid::nil(), 1);
    i.fields
        .push(Field::new(name, kind, SecretString::new(v.to_owned()), 1));
    i
}

/// The rank of one item through an index entry.
fn index_rank(item: &Item, q: &str) -> Option<u8> {
    Entry::new(item, 0).rank(item, q)
}

#[test]
fn username_field_name_is_case_insensitive() {
    for rank in [oracle::rank, index_rank] {
        for name in ["username", "Username", "USERNAME"] {
            assert_eq!(
                rank(&with(name, FieldKind::Text, "zed@x.org"), "zed"),
                Some(3)
            );
        }
        // Other ranks are unchanged.
        assert_eq!(rank(&with("other", FieldKind::Text, "zed"), "zed"), None);
        assert_eq!(
            rank(&with("e", FieldKind::Email, "zed@x.org"), "zed"),
            Some(3)
        );
        assert_eq!(rank(&with("n", FieldKind::Notes, "zed"), "zed"), Some(5));
        assert_eq!(
            rank(&with("url", FieldKind::Url, "https://zed.dev"), "zed"),
            Some(2)
        );
    }
}

// ---------------------------------------------------------------------------------------
// Differential: the index against the oracle
// ---------------------------------------------------------------------------------------

/// Pieces of text: ASCII, URL syntax, and Unicode that changes length or form under NFKC
/// or lowercase (U+0130 lowercases to two chars, U+FB01 and U+2460 change under NFKC
/// only, U+212B and U+212A are not NFC, final sigma, a combining accent, full-width w).
const PIECES: &[&str] = &[
    "a", "b", "Z", "x", "www.", "://", "@", ":", "/", "?", "\u{df}", "\u{1e9e}", "\u{130}",
    "\u{3a3}", "\u{3c3}", "\u{3c2}", "\u{fb01}", "fi", "\u{212b}", "\u{212a}", "\u{2460}",
    "\u{ff57}", "e\u{301}", "\u{e9}", "\u{1c5}", " ",
];

/// Up to 4 pieces mostly, up to 15 in one case of seven.
fn text() -> impl Strategy<Value = String> {
    let pieces = |n| prop::collection::vec(prop::sample::select(PIECES), n);
    prop_oneof![6 => pieces(0..5), 1 => pieces(5..16)].prop_map(|p| p.concat())
}

const NAMES: &[&str] = &["username", "Username", "USERNAME", "url", "notes", "e", ""];
const KINDS: &[FieldKind] = &[
    FieldKind::Text,
    FieldKind::Url,
    FieldKind::Email,
    FieldKind::Notes,
    FieldKind::Section,
    FieldKind::Password,
    FieldKind::Other,
];

#[derive(Debug, Clone)]
struct Spec {
    title: String,
    tags: Vec<String>,
    favorite: bool,
    fields: Vec<(&'static str, FieldKind, String)>,
}

fn spec() -> impl Strategy<Value = Spec> {
    let field = (
        prop::sample::select(NAMES),
        prop::sample::select(KINDS),
        text(),
    );
    (
        text(),
        prop::collection::vec(text(), 0..3),
        any::<bool>(),
        prop::collection::vec(field, 0..4),
    )
        .prop_map(|(title, tags, favorite, fields)| Spec {
            title,
            tags,
            favorite,
            fields,
        })
}

fn item_of(s: &Spec, dev: Uuid) -> Item {
    let mut item = Item::new(s.title.clone(), dev, 1);
    item.tags.clone_from(&s.tags);
    item.favorite = s.favorite;
    for (name, kind, value) in &s.fields {
        let value = if *kind == FieldKind::Section {
            String::new()
        } else {
            value.clone()
        };
        item.fields
            .push(Field::new(*name, *kind, SecretString::new(value), 1));
    }
    item
}

#[derive(Debug, Clone)]
struct Q {
    text: String,
    tag: Option<String>,
    favorites_only: bool,
}

fn query() -> impl Strategy<Value = Q> {
    let pad = prop::sample::select(&["", " ", "\t", " \n "][..]);
    (
        pad.clone(),
        text(),
        pad,
        prop::option::of(text()),
        any::<bool>(),
    )
        .prop_map(|(a, t, b, tag, favorites_only)| Q {
            text: format!("{a}{t}{b}"),
            tag,
            favorites_only,
        })
}

#[derive(Debug, Clone)]
enum Edit {
    Title(usize, String),
    Value(usize, String),
    Tags(usize, Vec<String>),
    Add(Spec),
    Delete(usize),
    Recover(usize),
    /// Item, field, new kind: only the kind changes.
    Kind(usize, usize, FieldKind),
    /// Item, field, new name: only the name changes (a `username` renamed or named).
    Name(usize, usize, &'static str),
    /// Delete, then strip: the item leaves the trash and the index's view.
    Purge(usize),
}

impl Edit {
    /// Whether the edit leaves every indexed item's text as it was (it adds an item the
    /// index has not seen, or moves or strips one), so an index not yet updated still
    /// gives the oracle's results: its entries for gone items are never read and new
    /// items are folded per call.
    fn keeps_indexed_text(&self) -> bool {
        matches!(
            self,
            Edit::Add(_) | Edit::Delete(_) | Edit::Recover(_) | Edit::Purge(_)
        )
    }
}

fn edit() -> impl Strategy<Value = Edit> {
    prop_oneof![
        (any::<usize>(), text()).prop_map(|(i, t)| Edit::Title(i, t)),
        (any::<usize>(), text()).prop_map(|(i, t)| Edit::Value(i, t)),
        (any::<usize>(), prop::collection::vec(text(), 0..3)).prop_map(|(i, t)| Edit::Tags(i, t)),
        spec().prop_map(Edit::Add),
        any::<usize>().prop_map(Edit::Delete),
        any::<usize>().prop_map(Edit::Recover),
        (any::<usize>(), any::<usize>(), prop::sample::select(KINDS))
            .prop_map(|(i, f, k)| Edit::Kind(i, f, k)),
        (any::<usize>(), any::<usize>(), prop::sample::select(NAMES))
            .prop_map(|(i, f, n)| Edit::Name(i, f, n)),
        any::<usize>().prop_map(Edit::Purge),
    ]
}

fn apply(v: &mut UnlockedVault, e: &Edit, now: u64) {
    let ids: Vec<Uuid> = v.items_including_deleted().map(|i| i.id).collect();
    let pick = |n: usize| ids.get(n % ids.len().max(1)).copied();
    match e {
        Edit::Title(n, t) => {
            if let Some(id) = pick(*n) {
                let _ = v.update(id, now, |it| it.title.clone_from(t));
            }
        }
        Edit::Value(n, t) => {
            if let Some(id) = pick(*n) {
                let _ = v.update(id, now, |it| {
                    if let Some(f) = it.fields.iter_mut().find(|f| f.kind != FieldKind::Section) {
                        f.value = SecretString::new(t.clone());
                    }
                });
            }
        }
        Edit::Tags(n, t) => {
            if let Some(id) = pick(*n) {
                let _ = v.update(id, now, |it| it.tags.clone_from(t));
            }
        }
        Edit::Add(s) => {
            v.insert(item_of(s, v.device_id()), now);
        }
        Edit::Delete(n) => {
            if let Some(id) = pick(*n) {
                let _ = v.delete(id, now);
            }
        }
        Edit::Recover(n) => {
            if let Some(id) = pick(*n) {
                let _ = v.recover(id, now);
            }
        }
        Edit::Kind(n, f, kind) => {
            if let Some(id) = pick(*n) {
                let _ = v.update(id, now, |it| {
                    let len = it.fields.len();
                    if let Some(field) = it.fields.get_mut(f % len.max(1)) {
                        field.kind = *kind;
                    }
                });
            }
        }
        Edit::Name(n, f, name) => {
            if let Some(id) = pick(*n) {
                let _ = v.update(id, now, |it| {
                    let len = it.fields.len();
                    if let Some(field) = it.fields.get_mut(f % len.max(1)) {
                        field.name = (*name).to_owned();
                    }
                });
            }
        }
        Edit::Purge(n) => {
            if let Some(id) = pick(*n) {
                let _ = v.delete(id, now);
                let _ = v.delete_permanently(id, now);
            }
        }
    }
}

fn ids(items: &[&Item]) -> Vec<Uuid> {
    items.iter().map(|i| i.id).collect()
}

/// Every query through `index` gives the oracle's result (the search only: `index` may
/// hold entries of items gone and lack new ones).
fn same_search(v: &UnlockedVault, index: &SearchIndex, queries: &[Q]) -> Result<(), TestCaseError> {
    for q in queries {
        let query = Query {
            text: &q.text,
            tag: q.tag.as_deref(),
            favorites_only: q.favorites_only,
        };
        let want = ids(&oracle::search(v, &query));
        prop_assert_eq!(
            &ids(&index.search(v, &query)),
            &want,
            "not updated: {:?}",
            q
        );
    }
    Ok(())
}

/// Every query through `index` gives the oracle's result, and the one-shot `search` too;
/// the lowercase keys are `str::to_lowercase` of the title and tags.
fn same_results(
    v: &UnlockedVault,
    index: &SearchIndex,
    queries: &[Q],
) -> Result<(), TestCaseError> {
    for q in queries {
        let query = Query {
            text: &q.text,
            tag: q.tag.as_deref(),
            favorites_only: q.favorites_only,
        };
        let want = ids(&oracle::search(v, &query));
        prop_assert_eq!(&ids(&index.search(v, &query)), &want, "{:?}", q);
        prop_assert_eq!(&ids(&search(v, &query)), &want, "one-shot {:?}", q);
    }
    for item in v.items().chain(v.deleted_items()) {
        let title = oracle::lower(&item.title);
        prop_assert_eq!(index.title_key(item.id), Some(title.as_str()));
        let tags: Vec<String> = item.tags.iter().map(|t| oracle::lower(t)).collect();
        let keys: Vec<&str> = index.tag_keys(item.id).unwrap().collect();
        prop_assert_eq!(keys, tags);
    }
    Ok(())
}

/// `VAULT_PROPTEST_CASES` overrides the default, as in the merge property tests.
fn cases(default: u32) -> ProptestConfig {
    let set = std::env::var("VAULT_PROPTEST_CASES").ok();
    ProptestConfig::with_cases(set.and_then(|n| n.parse().ok()).unwrap_or(default))
}

proptest! {
    #![proptest_config(cases(256))]

    /// The index gives exactly the oracle's results (same items, same order) on generated
    /// vaults and queries, built at once and then updated through random edits.
    #[test]
    fn index_search_equals_the_plain_search(
        specs in prop_oneof![
            5 => prop::collection::vec(spec(), 0..8),
            1 => prop::collection::vec(spec(), 8..24),
        ],
        queries in prop::collection::vec(query(), 1..6),
        edits in prop::collection::vec(edit(), 0..6),
    ) {
        let mut v = new_vault();
        for s in &specs {
            v.insert(item_of(s, v.device_id()), 1);
        }
        // Queries for every item's own title and tags too, so most queries hit something.
        let mut queries = queries;
        for s in specs.iter().take(2) {
            queries.push(Q { text: s.title.clone(), tag: s.tags.first().cloned(), favorites_only: false });
        }
        let mut index = SearchIndex::build(&v);
        same_results(&v, &index, &queries)?;
        for (n, e) in edits.iter().enumerate() {
            apply(&mut v, e, 10 + n as u64);
            // Before the update: indexed, unseen and gone items in one search.
            if e.keeps_indexed_text() {
                same_search(&v, &index, &queries)?;
            }
            index.update(&v);
            same_results(&v, &index, &queries)?;
        }
        // An index that has not seen the vault at all folds per call: the same results.
        let empty = SearchIndex::new();
        for q in &queries {
            let query = Query { text: &q.text, tag: q.tag.as_deref(), favorites_only: q.favorites_only };
            prop_assert_eq!(ids(&empty.search(&v, &query)), ids(&oracle::search(&v, &query)));
        }
    }
}

// ---------------------------------------------------------------------------------------
// Nothing folded twice, never stale
// ---------------------------------------------------------------------------------------

fn q(text: &str) -> Query<'_> {
    Query {
        text,
        tag: None,
        favorites_only: false,
    }
}

fn titles(v: &[&Item]) -> Vec<String> {
    v.iter().map(|i| i.title.clone()).collect()
}

fn noted(v: &mut UnlockedVault, title: &str, note: &str) -> Uuid {
    let mut item = Item::new(title, v.device_id(), 1);
    item.fields.push(Field::new(
        "notes",
        FieldKind::Notes,
        SecretString::new(note.into()),
        1,
    ));
    item.fields.push(Field::new(
        "url",
        FieldKind::Url,
        SecretString::new(format!("https://{title}.example")),
        1,
    ));
    v.insert(item, 1)
}

#[test]
fn nothing_is_folded_twice_and_only_an_edited_item_again() {
    let mut v = new_vault();
    let a = noted(&mut v, "alpha", "first note");
    let b = noted(&mut v, "beta", "second note");
    probe::take();
    let mut index = SearchIndex::build(&v);
    // The title and tags of each item at the build; nothing secret yet.
    let mut built = probe::take();
    built.sort();
    let mut both = vec![a, b];
    both.sort();
    assert_eq!(built, both);
    // The first query past the titles folds each item's secret texts once.
    assert!(index.search(&v, &q("note")).len() == 2);
    assert_eq!(probe::take().len(), 2);
    // A second search, an update of the unchanged vault, more queries: nothing folds.
    assert_eq!(index.update(&v), 0);
    for text in ["note", "", "first", "example", "zz"] {
        index.search(&v, &q(text));
    }
    assert_eq!(probe::take(), Vec::<Uuid>::new());
    // One field value edited: that item, and only it, is folded again.
    v.set_field_named(a, "notes", SecretString::new("third".into()), 2)
        .unwrap();
    assert_eq!(index.update(&v), 1);
    assert_eq!(titles(&index.search(&v, &q("third"))), ["alpha"]);
    assert!(index.search(&v, &q("first")).is_empty());
    assert_eq!(probe::take(), [a, a]);
    // A trash and a recovery change no text: nothing folds.
    v.delete(b, 3).unwrap();
    assert_eq!(index.update(&v), 0);
    assert!(index.search(&v, &q("second")).is_empty());
    assert_eq!(index.title_key(b), Some("beta"));
    v.recover(b, 4).unwrap();
    assert_eq!(index.update(&v), 0);
    assert_eq!(titles(&index.search(&v, &q("second"))), ["beta"]);
    assert_eq!(probe::take(), Vec::<Uuid>::new());
    // A stripped tombstone leaves the index.
    v.delete(b, 5).unwrap();
    v.delete_permanently(b, 6).unwrap();
    index.update(&v);
    assert_eq!(index.len(), 1);
    assert_eq!(index.title_key(b), None);
    index.clear();
    assert!(index.is_empty());
}

/// A merge that replaces an item, a restore and an import: the index serves the new text
/// and not the old.
#[test]
fn merge_restore_and_import_are_never_stale() {
    let mut v = new_vault();
    let a = noted(&mut v, "alpha", "old words");
    let backup = LockedVault::parse(&v.serialize())
        .unwrap()
        .unlock(&pw())
        .unwrap();
    let mut index = SearchIndex::build(&v);
    assert_eq!(titles(&index.search(&v, &q("old"))), ["alpha"]);

    // Merge: another copy edits the note later.
    let mut peer = LockedVault::parse(&v.serialize())
        .unwrap()
        .unlock(&pw())
        .unwrap();
    peer.set_device_id(Uuid::new_v4());
    peer.set_field_named(a, "notes", SecretString::new("merged words".into()), 50)
        .unwrap();
    v.merge_from(&peer).unwrap();
    index.update(&v);
    assert_eq!(titles(&index.search(&v, &q("merged"))), ["alpha"]);
    assert!(index.search(&v, &q("old")).is_empty());

    // Restore of the backup taken before: the old note again.
    v.restore_content_from(&backup, RestoreSource::SameKey, 100)
        .unwrap();
    index.update(&v);
    assert_eq!(titles(&index.search(&v, &q("old"))), ["alpha"]);
    assert!(index.search(&v, &q("merged")).is_empty());

    // Import: new items are found after the update, and before it (folded per call).
    let csv =
        "title,username,password,url,notes,totp\nimported,ivy,pw,https://ivy.example,fresh,\n";
    let items = crate::import::import_csv(
        csv.as_bytes(),
        &crate::import::CsvMapping::default(),
        v.device_id(),
        200,
    )
    .unwrap();
    for item in items {
        v.insert(item, 200);
    }
    assert_eq!(titles(&index.search(&v, &q("fresh"))), ["imported"]);
    index.update(&v);
    assert_eq!(titles(&index.search(&v, &q("ivy"))), ["imported"]);
}

/// Edits that change only a field's name or only its kind change what is searched (a
/// `username` renamed, a text field turned into notes or e-mail): after `update` the index
/// gives the oracle's result. Also a search mixing an unseen item and a gone one.
#[test]
fn a_kind_or_name_edit_alone_is_searched_anew() {
    let mut v = new_vault();
    let mut item = Item::new("T", v.device_id(), 1);
    item.fields.push(Field::new(
        "username",
        FieldKind::Text,
        SecretString::new("zed@x.org".into()),
        1,
    ));
    let id = v.insert(item, 1);
    let other = noted(&mut v, "other", "nothing");
    let mut index = SearchIndex::build(&v);
    let check = |v: &UnlockedVault, index: &SearchIndex, want: &[Uuid]| {
        assert_eq!(ids(&index.search(v, &q("zed"))), want);
        assert_eq!(ids(&oracle::search(v, &q("zed"))), want);
    };
    check(&v, &index, &[id]);
    let set = |v: &mut UnlockedVault, now, name: &str, kind| {
        v.update(id, now, |it| {
            it.fields[0].name = name.into();
            it.fields[0].kind = kind;
        })
        .unwrap();
    };
    // Renamed: no longer a user name, a plain text field (not searched).
    set(&mut v, 2, "login", FieldKind::Text);
    assert_eq!(index.update(&v), 1);
    check(&v, &index, &[]);
    // Kind only: text to notes, then to e-mail; both searched.
    set(&mut v, 3, "login", FieldKind::Notes);
    assert_eq!(index.update(&v), 1);
    check(&v, &index, &[id]);
    set(&mut v, 4, "login", FieldKind::Email);
    assert_eq!(index.update(&v), 1);
    check(&v, &index, &[id]);
    // Kind only: to a section heading, never searched.
    set(&mut v, 5, "login", FieldKind::Section);
    index.update(&v);
    check(&v, &index, &[]);
    // Name only, back to `USERNAME` on a text field: searched again.
    set(&mut v, 6, "USERNAME", FieldKind::Text);
    assert_eq!(index.update(&v), 1);
    check(&v, &index, &[id]);

    // Not updated: a new item (unseen), one stripped (its entry gone stale) and the
    // indexed one, in one search.
    let fresh = noted(&mut v, "zed fresh", "n");
    v.delete(other, 7).unwrap();
    v.delete_permanently(other, 8).unwrap();
    assert_eq!(ids(&index.search(&v, &q("zed"))), [fresh, id]);
    assert_eq!(ids(&oracle::search(&v, &q("zed"))), [fresh, id]);
    assert!(index.search(&v, &q("nothing")).is_empty());
}

/// A match anywhere in a long note is found: the index cuts nothing.
#[test]
fn a_match_at_the_end_of_a_long_note_is_found() {
    let mut v = new_vault();
    noted(&mut v, "t", &format!("{}needle", "\u{3a3}".repeat(300_000)));
    let index = SearchIndex::build(&v);
    assert_eq!(index.search(&v, &q("NEEDLE")).len(), 1);
}

/// `Debug` prints the count only.
#[test]
fn debug_prints_no_text() {
    let mut v = new_vault();
    noted(&mut v, "secret-title", "secret-note");
    let index = SearchIndex::build(&v);
    index.search(&v, &q("zz"));
    let shown = format!("{index:?}");
    assert!(!shown.contains("secret"), "{shown}");
    assert!(shown.contains("items: 1"), "{shown}");
}
