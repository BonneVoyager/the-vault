//! Fixes for the independent bug hunt of 2026-10-31 (`docs/qa/bug-hunt-2026-10-31.md`):
//! H1 (the header merge must adopt the format version with the slots and never lower it;
//! its tests went with formats 1 to 4, package 5a), M1 (a same-stamp field edit must converge: symmetric tie-break by canonical bytes), and
//! L1 (the field-marker cap must not resurrect removed fields on merge).

mod common;

use common::*;
use vault_core::vault::FIELD_TOMBSTONE_CAP;
use vault_core::{ExposeSecret, Field, FieldKind, Item, UnlockedVault, Uuid};

fn dev_a() -> Uuid {
    Uuid::from_u128(0xAAAA_AAAA_AAAA_AAAA_AAAA_AAAA_AAAA_AAAA)
}

fn dev_b() -> Uuid {
    Uuid::from_u128(0xBBBB_BBBB_BBBB_BBBB_BBBB_BBBB_BBBB_BBBB)
}

// -------------------------------------------------------------------------------------------
// M1: symmetric tie-break
// -------------------------------------------------------------------------------------------

/// Two devices with the same vault; A's device id bytes are smaller than B's.
fn two_devices() -> (UnlockedVault, UnlockedVault, Uuid) {
    let mut a = new_vault();
    a.set_device_id(dev_a());
    let id = a.insert(sample_item(0, 1_000), 1_000);
    let mut b = unlock(&a.serialize()).unwrap();
    b.set_device_id(dev_b());
    (a, b, id)
}

#[test]
fn same_stamp_field_edits_converge_in_one_round_both_ways() {
    // The hunt's mi10: A and B edit the same field with the same stamp; B also edits the
    // title later, so after one merge both items carry B's device id and the old tie-break
    // fell to "ours" on each side forever.
    let (mut a, mut b, id) = two_devices();
    let username = a.get(id).unwrap().field("username").unwrap().id;
    a.set_field(id, username, secret("from-A"), 5_000).unwrap();
    b.set_field(id, username, secret("from-B"), 5_000).unwrap();
    b.update(id, 6_000, |i| i.title = "B title".into()).unwrap();

    let a_snap = unlock(&a.serialize()).unwrap();
    let b_snap = unlock(&b.serialize()).unwrap();
    a.merge_from(&b_snap).unwrap();
    b.merge_from(&a_snap).unwrap();
    let va = a
        .get(id)
        .unwrap()
        .field_by_id(username)
        .unwrap()
        .value
        .expose_secret()
        .clone();
    let vb = b
        .get(id)
        .unwrap()
        .field_by_id(username)
        .unwrap()
        .value
        .expose_secret()
        .clone();
    assert_eq!(va, vb, "one round: both sides hold the same value");
    assert!(va == "from-A" || va == "from-B");
    assert_eq!(a.get(id).unwrap().title, "B title");
    assert_eq!(b.get(id).unwrap().title, "B title");
    // Further rounds change nothing but the +1 stamp catch-up.
    let a_snap = unlock(&a.serialize()).unwrap();
    let b_snap = unlock(&b.serialize()).unwrap();
    a.merge_from(&b_snap).unwrap();
    b.merge_from(&a_snap).unwrap();
    assert_vaults_eq(&a, &b);
    assert!(!a.merge_from(&b_snap).unwrap().changed());
    assert!(!b.merge_from(&a_snap).unwrap().changed());
}

/// The pure-function check of the test above at 5 (2026-12-22, removal of formats 1 to 4,
/// package 4b), on two copies merged by `merge_from`: with equal stamps and equal device ids
/// the pick is symmetric. Which value wins is not the greater bytes at 5 but the greater
/// value id, which is random (`docs/format-5-design.md` §4 "Field merge", §8 "Who wins an
/// exact tie changes"), so "greater bytes win" stays with the frozen merge above.
#[test]
fn same_stamp_field_edits_pick_the_same_value_in_both_orders_at_5() {
    let (mut x, mut y, id) = two_copies_as_one_device();
    x.update(id, 2_000, |i| i.fields[0].value = secret("aaa"))
        .unwrap();
    y.update(id, 2_000, |i| i.fields[0].value = secret("zzz"))
        .unwrap();
    let (fx, fy) = (&x.get(id).unwrap().fields[0], &y.get(id).unwrap().fields[0]);
    assert_eq!(fx.modified_at, fy.modified_at);
    let xy = merged(&x, &y, id);
    let yx = merged(&y, &x, id);
    assert_eq!(
        xy.fields[0].value.expose_secret(),
        yx.fields[0].value.expose_secret()
    );
    assert!(["aaa", "zzz"].contains(&xy.fields[0].value.expose_secret().as_str()));
}

/// Two copies at 5 of one vault holding one item, both as device A (so every record they
/// write carries one device id).
fn two_copies_as_one_device() -> (UnlockedVault, UnlockedVault, Uuid) {
    let (a, _, id) = two_devices();
    let mut x = unlock(&a.serialize()).unwrap();
    x.set_device_id(dev_a());
    let mut y = unlock(&a.serialize()).unwrap();
    y.set_device_id(dev_a());
    assert_eq!(x.header().format_version, 5);
    (x, y, id)
}

/// Item `id` of a copy of `ours` after `merge_from(theirs)`: what the frozen
/// `merge_items(ours, theirs)` gave below 5.
fn merged(ours: &UnlockedVault, theirs: &UnlockedVault, id: Uuid) -> Item {
    let mut copy = unlock(&ours.serialize()).unwrap();
    copy.set_device_id(ours.device_id());
    copy.merge_from(theirs).unwrap();
    copy.get(id).unwrap().clone()
}

/// (The two items of this test were merged with the frozen `merge_items` until 2026-12-22;
/// since then they are two copies at 5 merged by `merge_from`, removal of formats 1 to 4,
/// package 4b.)
#[test]
fn same_stamp_same_device_metadata_and_tombstones_pick_the_same_side() {
    // Both tombstones, equal (modified_at, device_id), different titles: both orders agree.
    let (mut x, mut y, id) = two_copies_as_one_device();
    x.update(id, 2_000, |i| i.title = "alpha".into()).unwrap();
    y.update(id, 2_000, |i| i.title = "omega".into()).unwrap();
    x.delete(id, 3_000).unwrap();
    y.delete(id, 3_000).unwrap();
    let (ix, iy) = (x.get(id).unwrap(), y.get(id).unwrap());
    assert_eq!(
        (ix.modified_at, ix.deleted_at),
        (iy.modified_at, iy.deleted_at)
    );
    assert_eq!(ix.device_id, iy.device_id);
    assert_eq!(merged(&x, &y, id).title, merged(&y, &x, id).title);
    // Both live, equal stamps and device id, different metadata and field order.
    let (mut x, mut y, id) = two_copies_as_one_device();
    x.update(id, 2_000, |i| i.title = "alpha".into()).unwrap();
    y.update(id, 2_000, |i| {
        i.title = "omega".into();
        i.fields.reverse();
        i.favorite = !i.favorite;
    })
    .unwrap();
    assert_eq!(
        x.get(id).unwrap().modified_at,
        y.get(id).unwrap().modified_at
    );
    let xy = merged(&x, &y, id);
    let yx = merged(&y, &x, id);
    assert_eq!(xy.title, yx.title);
    assert_eq!(xy.favorite, yx.favorite);
    assert_eq!(
        xy.fields.iter().map(|f| f.id).collect::<Vec<_>>(),
        yx.fields.iter().map(|f| f.id).collect::<Vec<_>>(),
        "field order agrees too"
    );
    // Through the vault: two devices whose items already share a device id (after an
    // earlier merge) make a same-stamp metadata edit; one round converges.
    let (mut a, mut b, id) = two_devices();
    b.update(id, 2_000, |i| i.tags.push("b".into())).unwrap();
    let b_snap = unlock(&b.serialize()).unwrap();
    a.merge_from(&b_snap).unwrap();
    assert_eq!(a.get(id).unwrap().device_id, dev_b());
    a.update(id, 3_000, |i| i.title = "A says".into()).unwrap();
    b.update(id, 3_000, |i| i.title = "B says".into()).unwrap();
    // Same stamp; A's item was stamped by A, B's by B, so device ids differ here and B
    // wins; force the hunt's shape by giving both the same device id.
    a.set_device_id(dev_b());
    a.update(id, 3_000, |i| i.title = "A says".into()).unwrap();
    b.update(id, 3_000, |i| i.title = "B says".into()).unwrap();
    assert_eq!(
        a.get(id).unwrap().modified_at,
        b.get(id).unwrap().modified_at
    );
    assert_eq!(a.get(id).unwrap().device_id, b.get(id).unwrap().device_id);
    let a_snap = unlock(&a.serialize()).unwrap();
    let b_snap = unlock(&b.serialize()).unwrap();
    a.merge_from(&b_snap).unwrap();
    b.merge_from(&a_snap).unwrap();
    assert_eq!(a.get(id).unwrap().title, b.get(id).unwrap().title);
}

// -------------------------------------------------------------------------------------------
// L1: marker cap on merge
// -------------------------------------------------------------------------------------------

fn many_fields(n: usize) -> (Item, Vec<Uuid>) {
    let mut item = Item::new("Many", device(), 10);
    for i in 0..n {
        item.fields.push(Field::new(
            format!("f{i}"),
            FieldKind::Text,
            secret("x"),
            10,
        ));
    }
    let ids = item.fields.iter().map(|f| f.id).collect();
    (item, ids)
}

#[test]
fn seventy_removals_on_one_device_survive_the_merge_with_an_offline_peer() {
    let (item, ids) = many_fields(FIELD_TOMBSTONE_CAP + 6);
    let mut a = new_vault();
    a.set_device_id(dev_a());
    let id = a.insert(item, 10);
    let mut b = unlock(&a.serialize()).unwrap();
    b.set_device_id(dev_b());
    for (i, f) in ids.iter().enumerate() {
        a.remove_field(id, *f, 100 + i as u64).unwrap();
    }
    assert_eq!(a.get(id).unwrap().removed_fields.len(), 70);

    // B (offline, untouched) merges A: nothing comes back, every marker kept because B
    // still carried the fields at merge time.
    let a_snap = unlock(&a.serialize()).unwrap();
    b.merge_from(&a_snap).unwrap();
    assert!(b.get(id).unwrap().fields.is_empty(), "no resurrection");
    assert_eq!(
        b.get(id).unwrap().removed_fields.len(),
        70,
        "over the cap, on purpose"
    );
    // A merges B's new state: both sides now lack every field, so the cap applies.
    let b_snap = unlock(&b.serialize()).unwrap();
    a.merge_from(&b_snap).unwrap();
    assert!(a.get(id).unwrap().fields.is_empty());
    assert_eq!(a.get(id).unwrap().removed_fields.len(), FIELD_TOMBSTONE_CAP);
    assert_eq!(
        a.get(id).unwrap().removed_fields.last().unwrap().removed_at,
        106,
        "the oldest six went"
    );
    let a_snap = unlock(&a.serialize()).unwrap();
    b.merge_from(&a_snap).unwrap();
    assert_vaults_eq(&a, &b);
    assert!(
        !a.merge_from(&unlock(&b.serialize()).unwrap())
            .unwrap()
            .changed()
    );

    // Two-sided: 40 removals per device of disjoint fields, both offline.
    let (item, ids) = many_fields(80);
    let mut a = new_vault();
    a.set_device_id(dev_a());
    let id = a.insert(item, 10);
    let mut b = unlock(&a.serialize()).unwrap();
    b.set_device_id(dev_b());
    for (i, f) in ids[..40].iter().enumerate() {
        a.remove_field(id, *f, 100 + i as u64).unwrap();
    }
    for (i, f) in ids[40..].iter().enumerate() {
        b.remove_field(id, *f, 200 + i as u64).unwrap();
    }
    let a_snap = unlock(&a.serialize()).unwrap();
    let b_snap = unlock(&b.serialize()).unwrap();
    a.merge_from(&b_snap).unwrap();
    b.merge_from(&a_snap).unwrap();
    for v in [&a, &b] {
        assert!(v.get(id).unwrap().fields.is_empty(), "nothing comes back");
        assert_eq!(v.get(id).unwrap().removed_fields.len(), 80);
    }
    let a_snap = unlock(&a.serialize()).unwrap();
    let b_snap = unlock(&b.serialize()).unwrap();
    a.merge_from(&b_snap).unwrap();
    b.merge_from(&a_snap).unwrap();
    for v in [&a, &b] {
        assert!(v.get(id).unwrap().fields.is_empty());
        assert_eq!(v.get(id).unwrap().removed_fields.len(), FIELD_TOMBSTONE_CAP);
    }
    // One more round carries the `+1` stamp bump of the cap round across (merge docs).
    let a_snap = unlock(&a.serialize()).unwrap();
    let b_snap = unlock(&b.serialize()).unwrap();
    a.merge_from(&b_snap).unwrap();
    b.merge_from(&a_snap).unwrap();
    assert_vaults_eq(&a, &b);
    assert!(!a.merge_from(&b_snap).unwrap().changed());
}
