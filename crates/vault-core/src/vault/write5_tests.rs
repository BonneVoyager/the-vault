//! The format 5 write rules (design §4 "Writes", "Deletion", §6) of the calls opened so
//! far: `insert`, `update`, `set_field`, `set_field_named`, `remove_field`, the history
//! deletions, `delete`, `recover`, the strip and the purge. In-crate, because the tests read
//! ids and the normal form. An id is compared, never printed: `assert!`, not `assert_eq!`,
//! wherever one is.

use std::sync::LazyLock;

use ciborium::Value;
use proptest::prelude::*;
use secrecy::ExposeSecret;

use super::format5_tests::{open, pw, secret, state, titled};
use super::lineage::tests::same;
use super::*;
use crate::format::FORMAT_VERSION as V5;
use crate::item::{Field, FieldKind, HistoryTombstone, Rev};

/// The built vault of `format5_tests`, saved at 5: `login` holds a password (`p3`, entries
/// `p2` and `p1`, one legacy stamp) and a text field; two more items are tombstones. The
/// committed `v5-rich.vault` since 2026-12-22 (removal of formats 1 to 4, package 4d; until
/// then `upgraded(&RICH, 10_000).serialize()` per process; `format5_tests` shows the two
/// hold the same vault while the upgrade exists).
static BASE: &[u8] = include_bytes!("../../tests/fixtures/v5-rich.vault");

/// That vault with the ids of `login`, of its password and of its text field.
pub(super) fn five() -> (UnlockedVault, Uuid, Uuid, Uuid) {
    let v = open(BASE);
    let login = titled(&v, "login");
    let ids = (login.id, login.fields[0].id, login.fields[1].id);
    (v, ids.0, ids.1, ids.2)
}

/// A vault made at 5 by `create`, with no past below 5 (2026-12-22, removal of formats 1 to
/// 4, package 4a), saved: `login` holds a password set four times (`p3`, entries `p2`,
/// `p1` and `p0`, every id a random one) and a text field. Nothing deleted, so no marker.
static CREATED: LazyLock<Vec<u8>> = LazyLock::new(|| {
    let mut v = UnlockedVault::create(&pw(), KdfParams::for_tests(), Uuid::from_u128(0xD));
    let mut login = Item::new("login", Uuid::nil(), 1_000);
    let field = |name: &str, kind, value| Field::new(name, kind, secret(value), 1_000);
    login.fields = vec![
        field("password", FieldKind::Password, "p0"),
        field("user", FieldKind::Text, "u"),
    ];
    let id = v.insert(login, 1_000);
    for (now, value) in [(2_000, "p1"), (2_001, "p2"), (2_002, "p3")] {
        v.set_field_named(id, "password", secret(value), now)
            .unwrap();
    }
    assert!(v.header.format_version == V5 && v.items[&id].removed_history_ids.is_empty());
    v.serialize()
});

/// [`five`] on the vault of [`CREATED`]: the ids of `login`, of its password and of its
/// text field.
pub(super) fn created() -> (UnlockedVault, Uuid, Uuid, Uuid) {
    let v = open(&CREATED);
    let login = titled(&v, "login");
    let ids = (login.id, login.fields[0].id, login.fields[1].id);
    (v, ids.0, ids.1, ids.2)
}

pub(super) fn field(v: &UnlockedVault, id: Uuid, field: Uuid) -> Field {
    v.items[&id].field_by_id(field).unwrap().clone()
}

pub(super) fn rev(f: &Field) -> Rev {
    f.rev.clone().unwrap()
}

/// An id no vault ever made, for a caller that carries one in.
pub(super) fn forged() -> Rev {
    Rev::from_bytes([9; 16])
}

/// Whether `rev` is one this vault made for a new value: random, and not the caller's.
pub(super) fn fresh(rev: &Option<Rev>) -> bool {
    rev.as_ref()
        .is_some_and(|r| *r != forged() && !r.is_derived())
}

/// The history of one field as held, newest first: `(value, replaced_at, rev)`.
pub(super) fn history(v: &UnlockedVault, id: Uuid, field: Uuid) -> Vec<(String, Millis, Rev)> {
    let of = |h: &&HistoryEntry| h.field_id == Some(field);
    let entry = |h: &HistoryEntry| {
        let value = h.value.expose_secret().clone();
        (value, h.replaced_at, h.rev.clone().unwrap())
    };
    v.items[&id].history.iter().filter(of).map(entry).collect()
}

pub(super) fn values(v: &UnlockedVault, id: Uuid, field: Uuid) -> Vec<String> {
    history(v, id, field).into_iter().map(|h| h.0).collect()
}

/// What every write at 5 leaves: each item in the normal form, with every id, no entry
/// ahead of its item. Never prints an item.
pub(super) fn settled(v: &UnlockedVault) -> bool {
    v.items.values().all(|item| {
        let mut again = item.clone();
        lineage::normalize(&mut again);
        let behind = |h: &HistoryEntry| h.replaced_at <= item.modified_at;
        same(&again, item) && lineage::has_ids(item) && item.history.iter().all(behind)
    })
}

/// [`settled`], and the saved file (written under the debug assertions of `serialize`)
/// reads back as the vault held in memory and is written again to the same payloads.
pub(super) fn check(v: &UnlockedVault) -> UnlockedVault {
    assert!(settled(v));
    let back = open(&v.serialize());
    assert!(
        v.items
            .values()
            .zip(back.items.values())
            .all(|(a, b)| same(a, b))
    );
    assert!(state(&back) == state(v) && state(&open(&back.serialize())) == state(v));
    back
}

#[test]
fn a_changed_value_gets_a_rev_and_anything_else_keeps_it() {
    let (mut v, id, pass, _) = five();
    let old = field(&v, id, pass);
    v.set_field_named(id, "password", secret("p4"), 20_000)
        .unwrap();
    let new = field(&v, id, pass);
    assert!(new.rev != old.rev && fresh(&new.rev) && new.modified_at == 20_000);
    assert!(new.prior == [(rev(&old), old.modified_at)]);
    assert!(history(&v, id, pass)[0] == ("p3".into(), 20_000, rev(&old)));
    // Through `update` it is the same rule, at the stamp the field gets.
    v.update(id, 20_000, |i| i.fields[0].value = secret("p5"))
        .unwrap();
    let newer = field(&v, id, pass);
    assert!(newer.rev != new.rev && fresh(&newer.rev) && newer.modified_at == 20_001);
    assert!(newer.prior == [(rev(&new), 20_000), (rev(&old), old.modified_at)]);
    assert!(history(&v, id, pass)[0] == ("p4".into(), 20_001, rev(&new)));
    assert_eq!(values(&v, id, pass), ["p4", "p3", "p2", "p1"]);
    // The value it already has: restamped, the same value id, nothing recorded.
    v.set_field(id, pass, secret("p5"), 30_000).unwrap();
    let again = field(&v, id, pass);
    assert!(again.modified_at == 30_000 && again.rev == newer.rev && again.prior == newer.prior);
    // Name, icon, section and kind: restamped, the same value id and lineage.
    v.update(id, 40_000, |i| {
        let f = &mut i.fields[0];
        (f.name, f.kind) = ("secret".into(), FieldKind::Text);
        (f.icon, f.section) = (Some("key".into()), Some("s".into()));
    })
    .unwrap();
    let last = field(&v, id, pass);
    assert!(last.modified_at == 40_000 && last.rev == newer.rev && last.prior == newer.prior);
    assert_eq!(values(&v, id, pass), ["p4", "p3", "p2", "p1"]);
    check(&v);
}

#[test]
fn the_kind_before_the_write_decides_whether_the_old_value_is_recorded() {
    let (mut v, id, pass, user) = five();
    v.update(id, 2_500, |i| {
        for f in &mut i.fields {
            let other = match f.kind {
                FieldKind::Password => FieldKind::Text,
                _ => FieldKind::Password,
            };
            (f.kind, f.value) = (other, secret("changed"));
        }
    })
    .unwrap();
    // The password that became text is recorded, the text that became a password is not;
    // both lineages moved.
    assert_eq!(values(&v, id, pass), ["p3", "p2", "p1"]);
    assert!(values(&v, id, user).is_empty());
    assert!(v.items[&id].fields.iter().all(|f| f.prior.len() == 1));
    // Recorded at the field's new stamp, which a clock behind the item leaves below the
    // item's.
    assert!(history(&v, id, pass)[0].1 == 2_500 && v.items[&id].modified_at == 3_001);
    check(&v);
}

#[test]
fn a_value_replaced_under_a_marker_or_a_taken_rev_is_recorded_under_a_fresh_one() {
    let (mut v, id, pass, _) = five();
    v.set_field(id, pass, secret("p4"), 15_000).unwrap();
    let old = rev(&field(&v, id, pass));
    // A marker on the value in use, as a merge can leave it; the field has a lineage.
    let item = v.items.get_mut(&id).unwrap();
    item.removed_history_ids.push(HistoryTombstone {
        rev: old.clone(),
        removed_at: item.modified_at,
    });
    v.set_field(id, pass, secret("p5"), 20_000).unwrap();
    let now = field(&v, id, pass);
    let (value, at, recorded) = history(&v, id, pass).remove(0);
    assert!(value == "p4" && at == 20_000 && fresh(&Some(recorded.clone())));
    assert!(recorded != old && recorded != rev(&now) && now.prior[0].0 == old);
    assert!(marked(&v, id).len() == 1);
    // The marker does not take it on the next read either.
    assert_eq!(values(&check(&v), id, pass), ["p4", "p3", "p2", "p1"]);
    // An entry that holds the rev of the value in use with ANOTHER value, at a later stamp
    // than the write's (a damaged file): one rev names one entry, and it would win.
    v.update(id, 30_000, |i| i.title.push('x')).unwrap();
    let item = v.items.get_mut(&id).unwrap();
    let mut other = HistoryEntry::new(secret("other"), 30_000, Some(pass));
    other.rev = item.fields[0].rev.clone();
    item.history.push(other);
    v.set_field(id, pass, secret("p6"), 25_000).unwrap();
    assert_eq!(
        values(&check(&v), id, pass),
        ["other", "p5", "p4", "p3", "p2", "p1"]
    );
}

#[test]
fn update_takes_no_id_from_the_closure_and_a_new_field_starts_a_lineage() {
    let (mut v, id, pass, _) = five();
    v.set_field(id, pass, secret("p4"), 20_000).unwrap();
    let before = v.items[&id].clone();
    let marker = HistoryTombstone {
        rev: before.history[1].rev.clone().unwrap(),
        removed_at: 1,
    };
    v.update(id, 30_000, |i| {
        i.fields
            .push(Field::new("note", FieldKind::Pin, secret("n"), 0));
        for f in &mut i.fields {
            (f.rev, f.prior) = (Some(forged()), vec![(forged(), 1)]);
        }
        // An entry under another id, another value under a kept id, a planted entry, a
        // marker, a legacy stamp and the names format 5 owns as unknown keys.
        i.history[0].rev = Some(forged());
        i.history[2].value = secret("p1 altered");
        let reserved = |name: &str| (Value::Text(name.into()), Value::Null);
        i.fields[2].extras = vec![reserved("rev"), reserved("prior")];
        i.extras.push(reserved("removed_history_ids"));
        let mut planted = HistoryEntry::new(secret("planted"), u64::MAX, Some(pass));
        planted.rev = Some(forged());
        i.history.push(planted);
        i.removed_history_ids.push(marker);
        i.removed_history.push(7);
    })
    .unwrap();
    let after = &v.items[&id];
    for (a, b) in after.fields.iter().zip(&before.fields) {
        assert!(a.rev == b.rev && a.prior == b.prior && a.modified_at == b.modified_at);
    }
    assert!(fresh(&after.fields[2].rev) && after.fields[2].prior.is_empty());
    assert!(after.fields[2].extras.is_empty() && after.extras.is_empty());
    assert!(
        after.removed_history_ids.is_empty() && after.removed_history == before.removed_history
    );
    // Every value is still there, the caller's three under ids of the vault's making; the
    // entry it left alone keeps its id, and the planted stamp is behind the item's.
    assert_eq!(values(&v, id, pass), ["planted", "p3", "p2", "p1 altered"]);
    let (now, was) = (history(&v, id, pass), &before.history);
    assert!(fresh(&Some(now[0].2.clone())) && now[0].1 == after.modified_at);
    assert!(fresh(&Some(now[1].2.clone())) && Some(&now[1].2) != was[0].rev.as_ref());
    assert!(Some(&now[2].2) == was[1].rev.as_ref() && fresh(&Some(now[3].2.clone())));
    check(&v);
}

/// An item whose field, history entry and markers all carry ids from somewhere else.
fn carried() -> Item {
    let mut item = Item::new("carried", Uuid::nil(), 1_000);
    let mut field = Field::new("pin", FieldKind::Pin, secret("1234"), 1_000);
    (field.rev, field.prior) = (Some(forged()), vec![(forged(), 900)]);
    let mut entry = HistoryEntry::new(secret("0000"), 900, Some(field.id));
    entry.rev = Some(forged());
    item.removed_history_ids = vec![HistoryTombstone {
        rev: forged(),
        removed_at: 950,
    }];
    (item.fields, item.history, item.removed_history) = (vec![field], vec![entry], vec![900]);
    item
}

/// On a vault made at 5 ([`created`]) since 2026-12-22; until then on [`five`].
#[test]
fn the_lineage_keeps_the_32_newest_and_the_history_ten_of_a_field() {
    let (mut v, id, pass, _) = created();
    let name = |n: u64| format!("n{n}");
    let mut revs = Vec::new();
    for n in 0..33 {
        revs.push(rev(&field(&v, id, pass)));
        v.set_field(id, pass, secret(&name(n)), 20_000 + n).unwrap();
        if n == 10 {
            // Eleven changes: fourteen values were replaced, the ten newest stay.
            let newest: Vec<String> = (0..10).rev().map(name).collect();
            assert_eq!(values(&v, id, pass), newest);
        }
    }
    // 33 values were replaced: the first is past the window, the rest newest first.
    let prior = field(&v, id, pass).prior;
    assert!(prior.len() == LINEAGE_CAP && prior.iter().map(|p| &p.0).rev().eq(&revs[1..]));
    assert!(prior[0].1 == 20_031 && prior[31].1 == 20_000);
    let newest: Vec<String> = (22..32).rev().map(name).collect();
    assert_eq!(values(&v, id, pass), newest);
    check(&v);
}

/// The deletion markers of an item as held: `(rev, removed_at)`.
pub(super) fn marked(v: &UnlockedVault, id: Uuid) -> Vec<(Rev, Millis)> {
    let pair = |m: &HistoryTombstone| (m.rev.clone(), m.removed_at);
    v.items[&id].removed_history_ids.iter().map(pair).collect()
}

/// Whether a call was refused as a precondition failure whose message holds `what`.
fn refused<T>(result: Result<T, VaultError>, what: &str) -> bool {
    matches!(result, Err(VaultError::Malformed(m)) if m.contains(what))
}

const CURRENT: &str = "is the current value";
/// The refusal of a stamp or an id that no entry of the item has (`vault.rs`).
const UNKNOWN: &str = "unknown history entry";

#[test]
fn a_removed_field_leaves_its_entries_to_the_shared_group_of_ten() {
    let (mut v, id, pass, _) = five();
    for n in 0..9 {
        v.set_field(id, pass, secret(&format!("n{n}")), 20_000 + n)
            .unwrap();
    }
    let unnamed = |n| HistoryEntry::new(secret("old"), n, None);
    v.update(id, 21_000, |i| i.history.extend((0..3).map(unnamed)))
        .unwrap();
    assert_eq!(v.items[&id].history.len(), 13);
    v.remove_field(id, pass, 22_000).unwrap();
    // One group now, the ten newest of it: the three old entries without a field went.
    let item = &v.items[&id];
    assert!(item.field_by_id(pass).is_none() && item.removed_history_ids.is_empty());
    assert!(item.history.len() == HISTORY_CAP && values(&v, id, pass).len() == HISTORY_CAP);
    // A field that is gone holds no value, so the field form of a deleted derived entry
    // is marked: the field can come back from a pre-upgrade file with that value.
    v.remove_history_entry(id, 2_002, 23_000).unwrap();
    let field_form = (Rev::for_value(pass, "p2"), 23_000);
    assert!(marked(&v, id).len() == 2 && marked(&v, id).contains(&field_form));
    check(&v);
}

#[test]
fn delete_and_recover_keep_everything_and_a_strip_leaves_no_marker() {
    let (mut v, id, pass, _) = five();
    // A deletion under a clock behind the item still advances it, and the markers with it.
    v.remove_history_entry(id, 2_001, 1).unwrap();
    assert!(v.items[&id].modified_at == 3_001 && marked(&v, id).iter().all(|m| m.1 == 3_001));
    let lists = |v: &UnlockedVault| {
        let item = &v.items[&id];
        (
            item.fields.len(),
            values(v, id, pass),
            marked(v, id),
            item.removed_history.clone(),
        )
    };
    let before = lists(&v);
    v.delete(id, 30_000).unwrap();
    assert!(v.items[&id].is_trashed() && lists(&v) == before);
    v.recover(id, 40_000).unwrap();
    assert!(!v.items[&id].is_deleted() && lists(&v) == before && settled(&v));
    // Markers are content: a tombstone holding nothing else is still in the trash, so a
    // strip reaches it, and the strip leaves none (a derived id is a hash of the value).
    let mut only = Item::new("only markers", Uuid::nil(), 1);
    assert!(!only.has_content());
    only.removed_history_ids = v.items[&id].removed_history_ids.clone();
    assert!(only.has_content());
    v.delete(id, 50_000).unwrap();
    v.delete_permanently(id, 60_000).unwrap();
    let shell = &v.items[&id];
    assert!(shell.removed_history_ids.is_empty() && !shell.has_content() && !shell.is_trashed());
    // The base's item in the trash since 4000 is stripped by age.
    assert_eq!(v.expire_deleted(4_001, 70_000), 1);
    assert!(v.deleted_items().count() == 0);
    check(&v);
}

#[test]
fn the_purge_drops_markers_older_than_the_cutoff_by_removed_at() {
    let (mut v, id, _, _) = five();
    v.remove_history_entry(id, 2_001, 20_000).unwrap();
    v.remove_history_entry(id, 2_002, 30_000).unwrap();
    assert_eq!(marked(&v, id).len(), 4);
    // Both tombstones of the base go, and of the markers the two written at 20 000; the
    // legacy stamp 2000 goes as at 4. The item is not restamped.
    assert_eq!(v.purge_tombstones_older_than(30_000), 2);
    let item = &v.items[&id];
    assert!(marked(&v, id).len() == 2 && marked(&v, id).iter().all(|m| m.1 == 30_000));
    assert!(item.removed_history.is_empty() && item.modified_at == 30_000 && v.items.len() == 1);
    check(&v);
}

/// One call: `(which, item, field, value, bits, clock step)`.
pub(super) type Op = (u8, usize, usize, usize, u8, u64);

/// Run one of the opened calls, or (4) put a marker on a value in use, as a merge can
/// leave it and no call here does. Errors a call may return (no such name, two of them,
/// a duplicate field id, a current value, not deleted, a vault the purge emptied) are part
/// of the walk.
pub(super) fn apply(
    v: &mut UnlockedVault,
    (which, item, field, value, bits, step): Op,
    now: &mut Millis,
) {
    *now += step;
    let nth = item % v.items.len().max(1);
    let id = v.items.keys().nth(nth).copied().unwrap_or(Uuid::nil());
    let (fields, entries) = v
        .items
        .get(&id)
        .map_or((&[][..], &[][..]), |i| (&i.fields, &i.history));
    let pick = |len: usize| (len > 0).then(|| field % len);
    let field_id = pick(fields.len()).map(|at| fields[at].id);
    // Below format 5 an entry has no id (the fleet of `fleet5` walks devices at 4 too).
    let old = pick(entries.len()).map(|at| (entries[at].replaced_at, entries[at].rev.clone()));
    let cutoff = [4_500, *now, u64::MAX][usize::from(bits % 3)];
    let value = secret(["a", "b", ""][value]);
    let bit = |n: u8| bits & (1 << n) != 0;
    let kind = [FieldKind::Password, FieldKind::Pin, FieldKind::Text][usize::from(bits % 3)];
    // Values of several lengths at one stamp: which of them the limit keeps shows in the size.
    let entry = |n: u64, at: Millis, field_id: Option<Uuid>| {
        let mut entry = HistoryEntry::new(secret(&"h".repeat(n as usize % 7)), at, field_id);
        entry.rev = bit(0).then(forged);
        entry
    };
    match which {
        0 => {
            let mut new = Item::new("new", Uuid::nil(), *now);
            new.id = if bit(7) { id } else { new.id };
            new.fields = (0..bits % 4)
                .map(|_| Field::new("f", kind, value.clone(), *now))
                .collect();
            new.fields
                .iter_mut()
                .for_each(|f| (f.rev, f.prior) = (Some(forged()), vec![(forged(), 3)]));
            let stamp = |n: u64| if bit(1) { u64::MAX - n } else { n / 6 };
            let entries =
                (0..u64::from(bits % 16)).map(|n| entry(n, stamp(n), field_id.filter(|_| bit(2))));
            new.history = entries.collect();
            // The size of the save is known before the insert, random ids or not, and an
            // id the vault holds is refused by both (at 5; below it the insert replaces).
            let held = v.items.contains_key(&new.id) && v.header.format_version >= V5;
            let predicted = v.serialized_len_with(std::slice::from_ref(&new), *now);
            let stored = v.try_insert(new, *now).map(|_| v.serialized_len());
            assert!(predicted == stored && stored.is_ok() != held);
        }
        1 => field_id.map_or((), |f| v.set_field(id, f, value, *now).unwrap()),
        2 => drop(v.set_field_named(id, "f", value, *now)),
        3 => drop(v.update(id, *now, |i| {
            if let Some(f) = pick(i.fields.len()).map(|at| &mut i.fields[at]) {
                f.value = if bit(1) { value } else { f.value.clone() };
                f.name = if bit(2) { "f".into() } else { f.name.clone() };
                f.kind = if bit(3) { kind } else { f.kind };
                (f.rev, f.prior) = (bit(0).then(forged), vec![(forged(), u64::MAX)]);
            }
            if bit(4) {
                i.fields.push(Field::new("f", kind, secret("new"), 0));
            } else if bit(5) && !i.fields.is_empty() {
                i.fields.remove(field % i.fields.len());
            }
            if bit(6) {
                i.history.truncate(i.history.len() / 2);
                i.history.push(entry(1, u64::MAX, field_id));
                i.removed_history_ids.clear();
            } else if bit(7) {
                i.history.iter_mut().for_each(|h| h.rev = Some(forged()));
            }
        })),
        4 => {
            if let Some(item) = v.items.get_mut(&id) {
                let removed_at = item.modified_at;
                let rev = pick(item.fields.len()).and_then(|at| item.fields[at].rev.clone());
                item.removed_history_ids
                    .extend(rev.map(|rev| HistoryTombstone { rev, removed_at }));
                lineage::normalize(item);
            }
        }
        5 => drop(field_id.map(|f| v.remove_field(id, f, *now))),
        6 => drop(old.map(|(at, _)| v.remove_history_entry(id, at, *now))),
        7 => drop(
            old.and_then(|o| o.1)
                .map(|rev| v.remove_history_entry_by_rev(id, &rev, *now)),
        ),
        8 => drop(v.clear_history(id, *now)),
        9 => drop(if bit(0) {
            v.delete(id, *now)
        } else {
            v.recover(id, *now)
        }),
        10 => drop(v.delete_permanently(id, *now)),
        11 => drop(v.expire_deleted(cutoff, *now)),
        _ => drop(v.purge_tombstones_older_than(cutoff)),
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(96))]
    #[test]
    fn any_walk_of_the_opened_calls_leaves_every_item_settled_and_the_file_a_fixpoint(
        ops in prop::collection::vec((0u8..13, 0usize..8, 0usize..4, 0usize..3, any::<u8>(), 0u64..3), 1..40),
    ) {
        let (mut v, ..) = five();
        let mut now = 9_999;
        for op in ops {
            apply(&mut v, op, &mut now);
            prop_assert!(settled(&v));
        }
        check(&v);
    }
}

// Package 4d (2026-12-22): siblings at 5 of the tests above that wrote at 4 before they
// upgraded, or read the format 4 build, where the rule holds at 5. A record a test wrote at
// 4 is planted at 5 with the id the upgrade gives it ([`as_pre_upgrade`]);
// `format5_tests::the_siblings_at_5_start_where_their_originals_stood` shows the start
// states equal while the upgrade exists. The originals die with formats 1 to 4.

/// What a record written below 5 is in a file at 5 (design §6): every entry of `id`
/// holding `value` at `at` for a pair of `records` gets the history form of its field, or
/// of the item for an entry of no field.
pub(super) fn as_pre_upgrade(v: &mut UnlockedVault, id: Uuid, records: &[(&str, Millis)]) {
    let item = v.items.get_mut(&id).unwrap();
    for h in &mut item.history {
        let value = h.value.expose_secret().clone();
        if records.contains(&(value.as_str(), h.replaced_at)) {
            let owner = h.field_id.unwrap_or(id);
            h.rev = Some(Rev::for_entry(owner, h.replaced_at, &value));
        }
    }
    lineage::normalize(item);
}

/// [`five`] after the password was set to the value it holds at 6,000 at format 4, which
/// left a record of the value in use (a write at 5 records nothing): planted.
pub(super) fn five_with_p3_set_again() -> (UnlockedVault, Uuid, Uuid, Uuid) {
    let (mut v, id, pass, user) = five();
    v.set_field(id, pass, secret("p3"), 6_000).unwrap();
    let item = v.items.get_mut(&id).unwrap();
    item.history
        .push(HistoryEntry::new(secret("p3"), 6_000, Some(pass)));
    as_pre_upgrade(&mut v, id, &[("p3", 6_000)]);
    (v, id, pass, user)
}

/// [`five`] after two entries of no field (from before field ids) were added by an `update`
/// at 6,000 at format 4: an old value at 500 and the current one at 600.
pub(super) fn five_with_entries_of_no_field() -> (UnlockedVault, Uuid, Uuid, Uuid) {
    let (mut v, id, pass, user) = five();
    let era = |value: &str, at| HistoryEntry::new(secret(value), at, None);
    v.update(id, 6_000, |i| {
        i.history.extend([era("old", 500), era("p3", 600)])
    })
    .unwrap();
    as_pre_upgrade(&mut v, id, &[("old", 500), ("p3", 600)]);
    (v, id, pass, user)
}

/// [`insert_trusts_no_carried_id_and_below_5_no_id_is_state`], its part at 5.
#[test]
fn at_5_insert_trusts_no_carried_id() {
    let (mut v, login, pass, _) = five();
    let id = v.insert(carried(), 20_000);
    let item = v.items[&id].clone();
    assert!(fresh(&item.fields[0].rev) && item.fields[0].prior.is_empty());
    assert!(item.history.len() == 1 && fresh(&item.history[0].rev));
    assert!(item.history[0].value.expose_secret() == "0000" && item.history[0].replaced_at == 900);
    assert!(item.removed_history_ids.is_empty() && item.removed_history.is_empty());
    let stale = v.items[&login].clone();
    v.remove_history_entry(login, 2_001, 21_000).unwrap();
    let before = state(&v);
    let held = "is already in the vault";
    let shell = Item {
        id: titled(&v, "stripped").id,
        ..carried()
    };
    assert!(refused(v.try_insert(stale.clone(), 22_000), held));
    assert!(refused(v.try_insert(shell, 22_000), held));
    assert!(refused(v.serialized_len_with(&[stale], 22_000), held));
    let twice = carried();
    assert!(refused(
        v.serialized_len_with(&[twice.clone(), twice], 22_000),
        held
    ));
    assert!(state(&v) == before && marked(&v, login).len() == 2);
    assert_eq!(values(&check(&v), login, pass), ["p2"]);
}

/// [`a_deleted_entry_is_marked_by_id_and_a_derived_one_by_the_field_form_too`] without its
/// one call on the format 4 build.
#[test]
fn at_5_a_deleted_entry_is_marked_by_id_and_a_derived_one_by_the_field_form_too() {
    let (mut v, id, pass, _) = five();
    let (p2, p1) = (
        history(&v, id, pass)[0].2.clone(),
        history(&v, id, pass)[1].2.clone(),
    );
    v.remove_history_entry(id, 2_001, 20_000).unwrap();
    let marks = marked(&v, id);
    assert!(marks.len() == 2 && marks.contains(&(p1.clone(), 20_000)));
    assert!(marks.contains(&(Rev::for_value(pass, "p1"), 20_000)));
    assert!(v.items[&id].modified_at == 20_000);
    assert_eq!(values(&v, id, pass), ["p2"]);
    assert!(
        v.remove_history_entry_by_rev(id, &forged(), 30_000)
            .is_err()
    );
    assert!(v.remove_history_entry_by_rev(id, &p1, 30_000).is_err());
    v.remove_history_entry_by_rev(id, &p2, 30_000).unwrap();
    assert!(marked(&v, id).len() == 4 && values(&check(&v), id, pass).is_empty());
    v.set_field(id, pass, secret("p1"), 40_000).unwrap();
    v.set_field(id, pass, secret("p9"), 50_000).unwrap();
    let now = history(&v, id, pass);
    assert_eq!(values(&v, id, pass), ["p1", "p3"]);
    assert!(now[0].1 == 50_000 && fresh(&Some(now[0].2.clone())) && marked(&v, id).len() == 4);
    assert_eq!(values(&check(&v), id, pass), ["p1", "p3"]);
}

/// [`the_value_in_use_is_never_marked_and_its_own_entry_cannot_be_deleted`] from
/// [`five_with_p3_set_again`].
#[test]
fn at_5_the_value_in_use_is_never_marked_and_its_own_entry_cannot_be_deleted() {
    let (mut v, id, pass, _) = five_with_p3_set_again();
    let in_use = rev(&field(&v, id, pass));
    v.remove_history_entry(id, 6_000, 20_000).unwrap();
    assert!(marked(&v, id).len() == 1 && marked(&v, id)[0].0 != in_use);
    assert_eq!(values(&v, id, pass), ["p2", "p1"]);
    v.set_field(id, pass, secret("p4"), 30_000).unwrap();
    assert!(history(&v, id, pass)[0] == ("p3".into(), 30_000, in_use));
    let item = v.items.get_mut(&id).unwrap();
    let mut twin = HistoryEntry::new(secret("p4"), 30_000, Some(pass));
    twin.rev = item.fields[0].rev.clone();
    item.history.push(twin.clone());
    lineage::normalize(item);
    v.remove_history_entry(id, 30_000, 40_000).unwrap();
    assert_eq!(values(&v, id, pass), ["p4", "p2", "p1"]);
    let before = state(&v);
    assert!(refused(v.remove_history_entry(id, 30_000, 41_000), CURRENT));
    let by_rev = v.remove_history_entry_by_rev(id, twin.rev.as_ref().unwrap(), 41_000);
    assert!(refused(by_rev, CURRENT) && state(&v) == before);
    // A stamp no entry carries and an id no entry has are refused as unknown, not by the
    // current-value refusal a call with nothing to delete would reach.
    assert!(!v.items[&id].history.iter().any(|h| h.replaced_at == 31_000));
    assert!(refused(v.remove_history_entry(id, 31_000, 41_000), UNKNOWN));
    assert!(!v.items[&id].history.iter().any(|h| h.rev == Some(forged())));
    let by_rev = v.remove_history_entry_by_rev(id, &forged(), 41_000);
    assert!(refused(by_rev, UNKNOWN) && state(&v) == before);
    v.clear_history(id, 42_000).unwrap();
    assert_eq!(values(&v, id, pass), ["p4"]);
    assert!(marked(&v, id).len() == 6 && v.items[&id].modified_at == 42_000);
    let before = state(&check(&v));
    v.clear_history(id, 50_000).unwrap();
    assert!(state(&v) == before);
    v.set_field(id, pass, secret("p5"), 60_000).unwrap();
    v.remove_history_entry(id, 60_000, 70_000).unwrap();
    assert!(marked(&v, id).len() == 7 && values(&check(&v), id, pass).is_empty());
    let item = v.items.get_mut(&id).unwrap();
    let mut borrowed = HistoryEntry::new(secret("other"), 65_000, Some(pass));
    borrowed.rev = item.fields[0].rev.clone();
    item.history.push(borrowed);
    v.remove_history_entry(id, 65_000, 80_000).unwrap();
    assert!(values(&check(&v), id, pass).is_empty());
}

/// The committed `v5-history.vault`: its login (`0x1D..`) holds a record imported without
/// a `field_id` among the entries of its password and PIN, none of them a current value.
static HISTORY: &[u8] = include_bytes!("../../tests/fixtures/v5-history.vault");

/// `clear_history` deletes every entry except one that is the current value of its live
/// field; a record that names no field is never one, so the imported record goes with the
/// rest, by a marker, and stays gone through a save and a reopen.
#[test]
fn clear_history_deletes_an_entry_without_a_field_id_too() {
    let mut v = open(HISTORY);
    let id = Uuid::from_bytes([0x1D; 16]);
    let unnamed = |item: &Item| item.history.iter().filter(|h| h.field_id.is_none()).count();
    let current = |item: &Item| {
        item.history
            .iter()
            .filter(|h| item.is_current_value(h))
            .count()
    };
    let item = &v.items[&id];
    assert!(item.history.len() == 4 && unnamed(item) == 1 && current(item) == 0);
    let marks = marked(&v, id).len();

    v.clear_history(id, 50_000).unwrap();
    // Nothing is the current value of a live field, so nothing may stay.
    let item = &v.items[&id];
    assert!(item.history.is_empty() && marked(&v, id).len() > marks);
    let back = check(&v);
    let item = &back.items[&id];
    assert!(item.history.is_empty() && unnamed(item) == 0);
    assert!(marked(&back, id) == marked(&v, id));
}

/// [`the_public_query_is_true_for_exactly_the_entries_a_deletion_refuses`] from
/// [`five_with_p3_set_again`] (the assertion the original made at 4 is made there).
#[test]
fn at_5_the_public_query_is_true_for_exactly_the_entries_a_deletion_refuses() {
    let (mut v, id, pass, user) = five_with_p3_set_again();
    let current = |v: &UnlockedVault| -> usize {
        let is = |h: &&HistoryEntry| v.items[&id].is_current_value(h);
        v.items[&id].history.iter().filter(is).count()
    };
    assert!(current(&v) == 0 && v.items[&id].history.len() == 3);
    v.set_field(id, pass, secret("p4"), 30_000).unwrap();
    assert!(current(&v) == 0 && v.items[&id].history.len() == 4);
    let own = v.items[&id].fields[0].rev.clone();
    let with = |value: &str, field, rev: &Option<Rev>| HistoryEntry {
        rev: rev.clone(),
        ..HistoryEntry::new(secret(value), 29_000, field)
    };
    let (twin, other) = (with("p4", Some(pass), &own), Some(Rev::random()));
    let not = [
        with("other", Some(pass), &own),
        with("p4", Some(pass), &other),
        with("p4", Some(pass), &None),
        with("p4", Some(user), &own),
        with("p4", Some(Uuid::from_u128(1)), &own),
        with("p4", None, &own),
    ];
    let item = v.items.get_mut(&id).unwrap();
    assert!(item.is_current_value(&twin) && !not.iter().any(|h| item.is_current_value(h)));
    item.history.push(twin);
    lineage::normalize(item);
    assert!(current(&v) == 1 && v.items[&id].history.len() == 5);
    for entry in v.items[&id].history.clone() {
        let mut copy = open(&v.serialize());
        let deleted = copy.remove_history_entry_by_rev(id, entry.rev.as_ref().unwrap(), 40_000);
        assert!(refused(deleted, CURRENT) == v.items[&id].is_current_value(&entry));
    }
    v.set_field(id, pass, secret("p5"), 50_000).unwrap();
    assert_eq!(current(&check(&v)), 0);
}

/// [`a_derived_entry_without_a_field_is_marked_under_every_field_it_could_have_been_in`]
/// from [`five_with_entries_of_no_field`].
#[test]
fn at_5_a_derived_entry_without_a_field_is_marked_under_every_field_it_could_have_been_in() {
    let (mut v, id, pass, user) = five_with_entries_of_no_field();
    let own = Rev::for_entry(id, 500, "old");
    v.remove_history_entry(id, 500, 20_000).unwrap();
    let marks: Vec<Rev> = marked(&v, id).into_iter().map(|m| m.0).collect();
    assert!(
        marks.len() == 2 && marks.contains(&own) && marks.contains(&Rev::for_value(pass, "old"))
    );
    assert!(!marks.contains(&Rev::for_value(user, "old")));
    v.remove_history_entry(id, 600, 30_000).unwrap();
    assert!(
        marked(&v, id).len() == 3
            && !marked(&v, id)
                .iter()
                .any(|m| Some(&m.0) == field(&v, id, pass).rev.as_ref())
    );
    assert_eq!(values(&check(&v), id, pass), ["p2", "p1"]);
}

/// `format5_tests::a_file_at_5_with_a_broken_invariant_is_repaired_on_read_not_refused`
/// on the committed base instead of its upgrade made in the test (package 4d).
#[test]
fn at_5_a_file_with_a_broken_invariant_is_repaired_on_read_not_refused() {
    let (mut v, ..) = five();
    let login = v.items.values_mut().find(|i| i.title == "login").unwrap();
    let (at, field_at) = (login.modified_at, login.fields[0].modified_at);
    login.history[0].replaced_at = u64::MAX;
    login.fields[0].prior.push((Rev::random(), u64::MAX));
    let marker = HistoryTombstone {
        rev: Rev::random(),
        removed_at: u64::MAX,
    };
    login.removed_history_ids.push(marker);
    let back = open(&v.serialize());
    let login = titled(&back, "login");
    assert!(login.history.len() == 2 && login.history.iter().all(|h| h.replaced_at <= at));
    assert!(login.history[0].replaced_at == at && login.fields[0].prior[0].1 == field_at);
    assert!(login.removed_history_ids[0].removed_at == at);
}
