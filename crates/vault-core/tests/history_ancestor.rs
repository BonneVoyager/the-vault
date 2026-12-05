//! A deleted history entry must not come back as a merge "conflict loser" (03 §5; security
//! scan 2026-12-05 finding 46).
//!
//! The defect: device A changes a password (the old value V0 goes to `history` under the new
//! field stamp) and deletes that entry (`removed_history` gains the stamp). Device B, or any
//! old copy of the file, still holds the field at V0 under its older stamp. The merge took
//! B's field for the loser of a conflict and pushed V0 back into history under B's field
//! stamp, which no marker covers. B's copy is not a conflict: it is an ancestor of A's.
//!
//! The rule under test (owner decision 2026-12-05: record unless ancestry is shown): a
//! losing copy is not recorded only when the side that supplied the kept field carries a
//! `removed_history` stamp after the loser's field stamp and up to the kept field's stamp,
//! AND the loser is shown to be an ancestor: either its side's newest history entry for the
//! field is stamped exactly the loser's field stamp and the kept side holds that entry (B1),
//! or its side has no entry for the field and the field stamp is not above any of the eight
//! title, favorite, tags and icon stamps of the two sides (B2: unwritten since the item was
//! created). Everything else is recorded as before, so a true conflict loser is kept.

mod common;

use common::*;
use vault_core::vault::HISTORY_CAP;
use vault_core::vault::merge::item_eq;
use vault_core::{
    ExposeSecret, Field, FieldKind, Item, ItemIcon, RestoreSource, UnlockedVault, Uuid,
};

const V0: &str = "V0-old-password";
const PIN0: &str = "0000";

/// One item with a password field (V0) and a pin field (PIN0), both stamped 999, and no
/// history. Returns the saved vault, the item id, the password field id and the pin field id.
fn base() -> (UnlockedVault, Uuid, Uuid, Uuid) {
    let mut v = new_vault();
    let mut item = Item::new("Login", Uuid::nil(), 1_000);
    let password = Field::new("password", FieldKind::Password, secret(V0), 999);
    let pin = Field::new("pin", FieldKind::Pin, secret(PIN0), 999);
    let (password_id, pin_id) = (password.id, pin.id);
    item.fields.push(password);
    item.fields.push(pin);
    let id = v.insert(item, 1_000);
    let stored = v.get(id).unwrap();
    assert_eq!(stored.field_by_id(password_id).unwrap().modified_at, 999);
    assert_eq!(stored.field_by_id(pin_id).unwrap().modified_at, 999);
    assert!(stored.history.is_empty());
    (v, id, password_id, pin_id)
}

/// `n` devices opened from the same saved file, with device ids 0xA, 0xB, ...
fn devices<const N: usize>(v: &UnlockedVault) -> [UnlockedVault; N] {
    let bytes = v.serialize();
    std::array::from_fn(|d| {
        let mut copy = unlock(&bytes).unwrap();
        copy.set_device_id(Uuid::from_u128(0xA + d as u128));
        copy
    })
}

fn history(v: &UnlockedVault, id: Uuid) -> Vec<(String, u64)> {
    v.get(id)
        .unwrap()
        .history
        .iter()
        .map(|h| (h.value.expose_secret().clone(), h.replaced_at))
        .collect()
}

fn entry(value: &str, replaced_at: u64) -> (String, u64) {
    (value.to_owned(), replaced_at)
}

fn value_of(v: &UnlockedVault, id: Uuid, field: Uuid) -> String {
    let item = v.get(id).unwrap();
    item.field_by_id(field)
        .unwrap()
        .value
        .expose_secret()
        .clone()
}

/// The device changes `field` to `value` at `at` and deletes the history entry that change
/// made, as the user does in the app.
fn change_and_delete_entry(v: &mut UnlockedVault, id: Uuid, field: Uuid, value: &str, at: u64) {
    v.set_field(id, field, secret(value), at).unwrap();
    assert_eq!(
        v.get(id).unwrap().field_by_id(field).unwrap().modified_at,
        at
    );
    v.remove_history_entry(id, at, at + 100).unwrap();
}

/// Both devices hold the same record and neither gains anything from the other.
fn assert_settled(a: &mut UnlockedVault, b: &mut UnlockedVault, id: Uuid) {
    assert!(item_eq(a.get(id).unwrap(), b.get(id).unwrap()));
    assert_eq!(
        a.get(id).unwrap().modified_at,
        b.get(id).unwrap().modified_at
    );
    assert!(!a.merge_from(b).unwrap().changed());
    assert!(!b.merge_from(a).unwrap().changed());
}

#[test]
fn deleted_entry_does_not_return_when_the_editing_device_merges_the_stale_one() {
    let (v, id, password, _) = base();
    let [mut a, mut b] = devices(&v);
    change_and_delete_entry(&mut a, id, password, "V1", 5_000);
    assert!(history(&a, id).is_empty());
    assert_eq!(a.get(id).unwrap().removed_history, vec![5_000]);
    let a_stamp = a.get(id).unwrap().modified_at;

    // A merges B first: B has nothing A lacks, so A's record does not move at all.
    let report = a.merge_from(&b).unwrap();
    assert!(!report.changed(), "{report:?}");
    assert!(history(&a, id).is_empty(), "{:?}", history(&a, id));
    assert_eq!(a.get(id).unwrap().modified_at, a_stamp);

    // B then takes A's record as it is.
    let report = b.merge_from(&a).unwrap();
    assert_eq!(report.updated, 1);
    assert!(history(&b, id).is_empty(), "{:?}", history(&b, id));
    assert_eq!(value_of(&b, id, password), "V1");
    assert_eq!(b.get(id).unwrap().removed_history, vec![5_000]);
    assert_eq!(b.get(id).unwrap().modified_at, a_stamp, "adopted verbatim");
    assert_settled(&mut a, &mut b, id);
}

#[test]
fn deleted_entry_does_not_return_when_the_stale_device_merges_the_editing_one() {
    let (v, id, password, _) = base();
    let [mut a, mut b] = devices(&v);
    change_and_delete_entry(&mut a, id, password, "V1", 5_000);
    let a_stamp = a.get(id).unwrap().modified_at;

    let report = b.merge_from(&a).unwrap();
    assert_eq!(report.updated, 1);
    assert!(history(&b, id).is_empty(), "{:?}", history(&b, id));
    assert_eq!(value_of(&b, id, password), "V1");
    assert_eq!(b.get(id).unwrap().modified_at, a_stamp, "adopted verbatim");

    let report = a.merge_from(&b).unwrap();
    assert!(!report.changed(), "{report:?}");
    assert!(history(&a, id).is_empty(), "{:?}", history(&a, id));
    assert_settled(&mut a, &mut b, id);
}

#[test]
fn deleted_entry_does_not_return_from_a_third_device_joining_later() {
    let (v, id, password, _) = base();
    let [mut a, mut b, mut c] = devices(&v);
    change_and_delete_entry(&mut a, id, password, "V1", 5_000);
    a.merge_from(&b).unwrap();
    b.merge_from(&a).unwrap();
    assert_settled(&mut a, &mut b, id);

    // C was offline all along and still holds V0 at 999. B, which only learnt the marker
    // from A, merges it; then C merges B; then A hears from C.
    assert_eq!(value_of(&c, id, password), V0);
    let report = b.merge_from(&c).unwrap();
    assert!(!report.changed(), "{report:?}");
    assert!(history(&b, id).is_empty(), "{:?}", history(&b, id));
    c.merge_from(&b).unwrap();
    assert!(history(&c, id).is_empty(), "{:?}", history(&c, id));
    assert_eq!(value_of(&c, id, password), "V1");
    assert!(!a.merge_from(&c).unwrap().changed());
    assert_settled(&mut a, &mut c, id);
    assert_settled(&mut b, &mut c, id);

    // The same with further changes in between: A changes the password again (that entry
    // stays), and a fourth copy of the original file turns up in the sync folder.
    let [mut old] = devices(&v);
    a.set_field(id, password, secret("V2"), 6_000).unwrap();
    assert_eq!(history(&a, id), vec![entry("V1", 6_000)]);
    let before = a.get(id).unwrap().modified_at;
    assert!(!a.merge_from(&old).unwrap().changed());
    assert_eq!(a.get(id).unwrap().modified_at, before);
    old.merge_from(&a).unwrap();
    assert_eq!(history(&old, id), vec![entry("V1", 6_000)]);
    assert_eq!(old.get(id).unwrap().removed_history, vec![5_000]);
    assert_settled(&mut a, &mut old, id);
}

#[test]
fn deleting_an_older_entry_of_a_chain_survives_a_stale_copy() {
    // 999 (V0) -> 5_000 (V1) -> 6_000 (V2); the user deletes only the V0 entry.
    let (v, id, password, _) = base();
    for stale_merges_first in [false, true] {
        let [mut a, mut b] = devices(&v);
        a.set_field(id, password, secret("V1"), 5_000).unwrap();
        a.set_field(id, password, secret("V2"), 6_000).unwrap();
        a.remove_history_entry(id, 5_000, 7_000).unwrap();
        assert_eq!(history(&a, id), vec![entry("V1", 6_000)]);
        if stale_merges_first {
            b.merge_from(&a).unwrap();
            a.merge_from(&b).unwrap();
        } else {
            a.merge_from(&b).unwrap();
            b.merge_from(&a).unwrap();
        }
        for dev in [&a, &b] {
            assert_eq!(history(dev, id), vec![entry("V1", 6_000)]);
            assert_eq!(value_of(dev, id, password), "V2");
        }
        assert_settled(&mut a, &mut b, id);
    }
}

#[test]
fn cleared_history_survives_a_stale_copy() {
    let (v, id, password, pin) = base();
    let [mut a, mut b] = devices(&v);
    a.set_field(id, password, secret("V1"), 5_000).unwrap();
    a.set_field(id, pin, secret("1111"), 5_500).unwrap();
    a.set_field(id, password, secret("V2"), 6_000).unwrap();
    a.clear_history(id, 7_000).unwrap();
    assert_eq!(
        a.get(id).unwrap().removed_history,
        vec![6_000, 5_500, 5_000]
    );
    b.merge_from(&a).unwrap();
    a.merge_from(&b).unwrap();
    for dev in [&a, &b] {
        assert!(history(dev, id).is_empty(), "{:?}", history(dev, id));
    }
    assert_settled(&mut a, &mut b, id);
}

#[test]
fn stale_copy_without_a_deletion_merges_as_before() {
    // No deletion: the entry the change made already holds the stale value, so nothing is
    // recorded a second time under the stale stamp. This was so before the fix as well.
    let (v, id, password, _) = base();
    for stale_merges_first in [false, true] {
        let [mut a, mut b] = devices(&v);
        a.set_field(id, password, secret("V1"), 5_000).unwrap();
        let a_stamp = a.get(id).unwrap().modified_at;
        if stale_merges_first {
            assert_eq!(b.merge_from(&a).unwrap().updated, 1);
            assert!(!a.merge_from(&b).unwrap().changed());
        } else {
            assert!(!a.merge_from(&b).unwrap().changed());
            assert_eq!(b.merge_from(&a).unwrap().updated, 1);
        }
        for dev in [&a, &b] {
            assert_eq!(history(dev, id), vec![entry(V0, 5_000)]);
            assert_eq!(dev.get(id).unwrap().modified_at, a_stamp);
        }
        assert_settled(&mut a, &mut b, id);
    }
}

#[test]
fn concurrent_password_conflict_still_records_the_loser() {
    // Both devices change the password from the common base before they sync.
    let (v, id, password, _) = base();
    for loser_merges_first in [false, true] {
        let [mut a, mut b] = devices(&v);
        a.set_field(id, password, secret("from-A"), 5_000).unwrap();
        b.set_field(id, password, secret("from-B"), 4_000).unwrap();
        if loser_merges_first {
            b.merge_from(&a).unwrap();
            a.merge_from(&b).unwrap();
        } else {
            a.merge_from(&b).unwrap();
            b.merge_from(&a).unwrap();
        }
        for dev in [&a, &b] {
            assert_eq!(value_of(dev, id, password), "from-A");
            assert_eq!(
                history(dev, id),
                vec![entry(V0, 5_000), entry(V0, 4_000), entry("from-B", 4_000)],
                "the losing value is kept under the loser's field stamp"
            );
            let loser = &dev.get(id).unwrap().history[2];
            assert_eq!(loser.field_id, Some(password));
        }
        assert_settled(&mut a, &mut b, id);
    }
}

#[test]
fn concurrent_conflict_keeps_the_loser_even_when_the_winner_deleted_an_entry() {
    // A deleted the entry its own change made; B changed the same password concurrently.
    // B's value was never part of A's line (B's history shows a change at B's field stamp
    // that A has not seen), so it is a conflict loser and is kept. V0 is also back, under
    // B's own stamp 4_000: B recorded it itself, and markers hold stamps, not values.
    let (v, id, password, _) = base();
    for loser_merges_first in [false, true] {
        let [mut a, mut b] = devices(&v);
        change_and_delete_entry(&mut a, id, password, "from-A", 5_000);
        b.set_field(id, password, secret("from-B"), 4_000).unwrap();
        if loser_merges_first {
            b.merge_from(&a).unwrap();
            a.merge_from(&b).unwrap();
        } else {
            a.merge_from(&b).unwrap();
            b.merge_from(&a).unwrap();
        }
        for dev in [&a, &b] {
            assert_eq!(value_of(dev, id, password), "from-A");
            assert_eq!(
                history(dev, id),
                vec![entry(V0, 4_000), entry("from-B", 4_000)]
            );
            assert_eq!(dev.get(id).unwrap().removed_history, vec![5_000]);
        }
        // One more exchange settles the one-sided stamp; a late stale copy adds nothing.
        a.merge_from(&b).unwrap();
        b.merge_from(&a).unwrap();
        assert_settled(&mut a, &mut b, id);
        let [stale] = devices(&v);
        assert!(!a.merge_from(&stale).unwrap().changed());
    }
}

#[test]
fn stale_copy_last_written_by_set_field_is_an_ancestor_while_the_winner_holds_that_entry() {
    // B1: the stale copy's value V1 was itself written by `set_field` (entry at 2_000, which
    // both devices hold). A changes it again and deletes the entry holding V1.
    let (mut v, id, password, _) = base();
    v.set_field(id, password, secret("V1"), 2_000).unwrap();
    for stale_merges_first in [false, true] {
        let [mut a, mut b] = devices(&v);
        change_and_delete_entry(&mut a, id, password, "V2", 5_000);
        if stale_merges_first {
            b.merge_from(&a).unwrap();
            assert!(!a.merge_from(&b).unwrap().changed());
        } else {
            assert!(!a.merge_from(&b).unwrap().changed());
            b.merge_from(&a).unwrap();
        }
        for dev in [&a, &b] {
            assert_eq!(history(dev, id), vec![entry(V0, 2_000)], "V1 stays deleted");
            assert_eq!(value_of(dev, id, password), "V2");
        }
        assert_settled(&mut a, &mut b, id);
    }
}

#[test]
fn a_capped_entry_is_no_proof_of_ancestry_and_the_deleted_value_returns() {
    // Accepted limit, 03 §5 (owner decision 2026-12-05: a capped entry is no proof, the
    // value returns rather than risk a true loser). As above, but A changes the password
    // ten more times, so the 2_000 entry that B1 looks for falls off A's history cap, and
    // then deletes two entries, one of them holding V1. A can no longer show that it ever
    // took in the write that made B's copy, so B's V1 is recorded as a conflict loser under
    // B's field stamp. The capped entry itself (V0 at 2_000, never deleted by the user)
    // returns by the union, as it always did when room was freed.
    let (mut v, id, password, _) = base();
    v.set_field(id, password, secret("V1"), 2_000).unwrap();
    for stale_merges_first in [false, true] {
        let [mut a, mut b] = devices(&v);
        for i in 0..10u64 {
            a.set_field(id, password, secret(format!("W{i}")), 3_000 + i)
                .unwrap();
        }
        assert_eq!(a.get(id).unwrap().history.len(), HISTORY_CAP);
        assert!(!history(&a, id).contains(&entry(V0, 2_000)), "capped out");
        assert!(history(&a, id).contains(&entry("V1", 3_000)));
        a.remove_history_entry(id, 3_000, 4_000).unwrap();
        a.remove_history_entry(id, 3_001, 4_001).unwrap();
        let mut expected = history(&a, id);
        assert_eq!(expected.len(), HISTORY_CAP - 2);
        expected.push(entry(V0, 2_000));
        expected.push(entry("V1", 2_000));
        if stale_merges_first {
            b.merge_from(&a).unwrap();
            a.merge_from(&b).unwrap();
        } else {
            a.merge_from(&b).unwrap();
            b.merge_from(&a).unwrap();
        }
        for dev in [&a, &b] {
            assert_eq!(history(dev, id), expected, "V1 is back under B's stamp");
            assert_eq!(dev.get(id).unwrap().removed_history, vec![3_001, 3_000]);
        }
        assert_settled(&mut a, &mut b, id);
    }
}

#[test]
fn deleted_pin_entry_does_not_return_and_a_pin_conflict_still_records_the_loser() {
    // A PIN keeps history like a password (03 §5, 2026-11-15): same rule.
    let (v, id, _, pin) = base();
    for stale_merges_first in [false, true] {
        let [mut a, mut b, mut c] = devices(&v);
        change_and_delete_entry(&mut a, id, pin, "1111", 5_000);
        if stale_merges_first {
            b.merge_from(&a).unwrap();
            assert!(!a.merge_from(&b).unwrap().changed());
        } else {
            assert!(!a.merge_from(&b).unwrap().changed());
            b.merge_from(&a).unwrap();
        }
        assert!(!b.merge_from(&c).unwrap().changed());
        c.merge_from(&a).unwrap();
        for dev in [&a, &b, &c] {
            assert!(history(dev, id).is_empty(), "{:?}", history(dev, id));
            assert_eq!(value_of(dev, id, pin), "1111");
            assert_eq!(dev.get(id).unwrap().removed_history, vec![5_000]);
        }
        assert_settled(&mut a, &mut b, id);
        assert_settled(&mut a, &mut c, id);
    }

    let [mut a, mut b] = devices(&v);
    a.set_field(id, pin, secret("1111"), 5_000).unwrap();
    b.set_field(id, pin, secret("2222"), 4_000).unwrap();
    a.merge_from(&b).unwrap();
    b.merge_from(&a).unwrap();
    for dev in [&a, &b] {
        assert_eq!(value_of(dev, id, pin), "1111");
        assert_eq!(
            history(dev, id),
            vec![entry(PIN0, 5_000), entry(PIN0, 4_000), entry("2222", 4_000)]
        );
    }
    assert_settled(&mut a, &mut b, id);
}

#[test]
fn a_deletion_on_another_field_does_not_hide_a_conflict_loser() {
    // The marker is for the PIN's entry, on the device that LOSES the password conflict;
    // only markers of the side that supplied the kept field count, so the losing password
    // is recorded as before.
    let (v, id, password, pin) = base();
    let [mut a, mut b] = devices(&v);
    a.set_field(id, password, secret("from-A"), 5_000).unwrap();
    b.update(id, 4_000, |item| {
        let f = item.fields.iter_mut().find(|f| f.id == password).unwrap();
        f.value = secret("from-B");
    })
    .unwrap();
    change_and_delete_entry(&mut b, id, pin, "1111", 4_500);
    a.merge_from(&b).unwrap();
    b.merge_from(&a).unwrap();
    for dev in [&a, &b] {
        assert_eq!(value_of(dev, id, password), "from-A");
        assert_eq!(value_of(dev, id, pin), "1111");
        assert_eq!(
            history(dev, id),
            vec![entry(V0, 5_000), entry("from-B", 4_000)]
        );
    }
    assert_settled(&mut a, &mut b, id);
}

#[test]
fn restamp_still_sees_a_merge_that_changes_the_record() {
    // 02 guarantee 6: the fix makes the stale merge a no-op, but a merge that still changes
    // the record (B also renamed the item) is stamped past both inputs on both sides.
    let (v, id, password, _) = base();
    let [mut a, mut b] = devices(&v);
    change_and_delete_entry(&mut a, id, password, "V1", 5_000);
    b.update(id, 4_000, |item| item.title = "Renamed on B".into())
        .unwrap();
    let top = a
        .get(id)
        .unwrap()
        .modified_at
        .max(b.get(id).unwrap().modified_at);
    a.merge_from(&b).unwrap();
    b.merge_from(&a).unwrap();
    for dev in [&a, &b] {
        let item = dev.get(id).unwrap();
        assert_eq!(item.title, "Renamed on B");
        assert_eq!(value_of(dev, id, password), "V1");
        assert!(item.history.is_empty(), "{:?}", history(dev, id));
        assert_eq!(item.modified_at, top + 1);
    }
    assert_settled(&mut a, &mut b, id);
}

// ---------------------------------------------------------------------------------------
// The other direction: a true conflict loser is KEPT (security review of the first fix,
// 2026-12-05). In each case A changes the password at 5_000 and deletes the entry that
// change made, so A carries a marker in the window; without proof of ancestry that marker
// alone must not cost the other device's value.
// ---------------------------------------------------------------------------------------

/// Merge the two in the given order, then once more each way so both hold the same record.
fn exchange(a: &mut UnlockedVault, b: &mut UnlockedVault, b_first: bool, id: Uuid) {
    if b_first {
        b.merge_from(a).unwrap();
        a.merge_from(b).unwrap();
    } else {
        a.merge_from(b).unwrap();
        b.merge_from(a).unwrap();
    }
    a.merge_from(b).unwrap();
    b.merge_from(a).unwrap();
    assert_settled(a, b, id);
}

fn edit_field(v: &mut UnlockedVault, id: Uuid, field: Uuid, now: u64, f: impl FnOnce(&mut Field)) {
    v.update(id, now, |item| {
        f(item.fields.iter_mut().find(|x| x.id == field).unwrap());
    })
    .unwrap();
}

fn stamp_of(v: &UnlockedVault, id: Uuid, field: Uuid) -> u64 {
    v.get(id).unwrap().field_by_id(field).unwrap().modified_at
}

#[test]
fn password_change_saved_with_a_rename_is_a_conflict_loser_and_is_kept() {
    // The app's editor saves a changed password through `set_field` (entry and field at
    // 4_000) and the rename through `update`, which bumps the field to 4_001: the entry is
    // no longer at the field's stamp.
    let (v, id, password, _) = base();
    for b_first in [false, true] {
        let [mut a, mut b] = devices(&v);
        change_and_delete_entry(&mut a, id, password, "from-A", 5_000);
        b.set_field(id, password, secret("from-B"), 4_000).unwrap();
        edit_field(&mut b, id, password, 4_000, |f| f.name = "pass".into());
        assert_eq!(stamp_of(&b, id, password), 4_001);
        assert_eq!(history(&b, id), vec![entry(V0, 4_000)]);
        exchange(&mut a, &mut b, b_first, id);
        for dev in [&a, &b] {
            assert_eq!(value_of(dev, id, password), "from-A");
            assert_eq!(
                history(dev, id),
                vec![entry("from-B", 4_001), entry(V0, 4_000)],
                "the losing value is kept under the loser's field stamp"
            );
        }
    }
}

#[test]
fn a_later_rename_or_section_move_does_not_cost_the_conflict_loser() {
    let (v, id, password, _) = base();
    for section_move in [false, true] {
        for b_first in [false, true] {
            let [mut a, mut b] = devices(&v);
            change_and_delete_entry(&mut a, id, password, "from-A", 5_000);
            b.set_field(id, password, secret("from-B"), 4_000).unwrap();
            edit_field(&mut b, id, password, 4_500, |f| {
                if section_move {
                    f.section = Some("Work".into());
                } else {
                    f.name = "pass".into();
                }
            });
            assert_eq!(stamp_of(&b, id, password), 4_500);
            exchange(&mut a, &mut b, b_first, id);
            for dev in [&a, &b] {
                assert_eq!(value_of(dev, id, password), "from-A");
                assert_eq!(
                    history(dev, id),
                    vec![entry("from-B", 4_500), entry(V0, 4_000)]
                );
            }
        }
    }
}

#[test]
fn a_loser_written_through_update_is_kept_when_the_winner_deleted_an_entry() {
    // An editor save that changes a field's kind and value goes through `update` only: no
    // history entry on B. The field was written after the item was created, so it is above
    // the attribute stamps and nothing shows it to be an ancestor.
    let (v, id, password, _) = base();
    for with_kind in [false, true] {
        for b_first in [false, true] {
            let [mut a, mut b] = devices(&v);
            change_and_delete_entry(&mut a, id, password, "from-A", 5_000);
            edit_field(&mut b, id, password, 4_000, |f| {
                f.value = secret("from-B");
                if with_kind {
                    f.kind = FieldKind::Pin;
                }
            });
            assert!(history(&b, id).is_empty());
            exchange(&mut a, &mut b, b_first, id);
            for dev in [&a, &b] {
                let item = dev.get(id).unwrap();
                assert_eq!(value_of(dev, id, password), "from-A");
                assert_eq!(
                    item.field_by_id(password).unwrap().kind,
                    FieldKind::Password
                );
                assert_eq!(history(dev, id), vec![entry("from-B", 4_000)]);
                assert_eq!(item.history[0].field_id, Some(password));
                assert_eq!(item.removed_history, vec![5_000]);
            }
        }
    }
}

#[test]
fn a_marker_learnt_from_a_third_device_does_not_cost_the_conflict_loser() {
    // A changes the password and deletes nothing. B deletes an unrelated PIN entry stamped
    // inside the window. C changes the password through `update`. Whether A hears from C
    // directly or C's copy reaches A through B (where B's marker is "the kept side's own"
    // once B took A's field), "from-C" is kept on all three.
    let (v, id, password, pin) = base();
    for through_b in [false, true] {
        let [mut a, mut b, mut c] = devices(&v);
        a.set_field(id, password, secret("from-A"), 5_000).unwrap();
        change_and_delete_entry(&mut b, id, pin, "1111", 4_500);
        edit_field(&mut c, id, password, 4_000, |f| f.value = secret("from-C"));
        if through_b {
            b.merge_from(&a).unwrap();
            b.merge_from(&c).unwrap();
            a.merge_from(&b).unwrap();
        } else {
            a.merge_from(&c).unwrap();
            a.merge_from(&b).unwrap();
        }
        for _ in 0..3 {
            b.merge_from(&a).unwrap();
            c.merge_from(&b).unwrap();
            a.merge_from(&c).unwrap();
        }
        for dev in [&a, &b, &c] {
            assert_eq!(value_of(dev, id, password), "from-A");
            assert_eq!(value_of(dev, id, pin), "1111");
            assert_eq!(
                history(dev, id),
                vec![entry(V0, 5_000), entry("from-C", 4_000)]
            );
            assert_eq!(dev.get(id).unwrap().removed_history, vec![4_500]);
        }
        assert_settled(&mut a, &mut b, id);
        assert_settled(&mut b, &mut c, id);
    }
}

#[test]
fn values_a_restore_brought_back_are_kept_as_conflict_losers() {
    // B restores an earlier backup of its own: the restore stamps every field of the item
    // `t` and records the values it replaced at `t`, `t + 1`, .. A never saw any of it and
    // meanwhile changed both fields and deleted the entries those changes made.
    let (v, id, password, pin) = base();
    for b_first in [false, true] {
        let [mut a, mut b] = devices(&v);
        b.set_field(id, password, secret("B-backup"), 2_000)
            .unwrap();
        b.set_field(id, pin, secret("1111"), 2_100).unwrap();
        let [backup] = devices(&b);
        // Changed through `update`, so B's history does not already hold the backup's
        // values and the merge has to record them as losers.
        edit_field(&mut b, id, password, 3_000, |f| f.value = secret("B-later"));
        edit_field(&mut b, id, pin, 3_100, |f| f.value = secret("2222"));
        b.restore_content_from(&backup, RestoreSource::SameKey, 4_000)
            .unwrap();
        let t = stamp_of(&b, id, password);
        assert_eq!(stamp_of(&b, id, pin), t);
        assert_eq!(value_of(&b, id, password), "B-backup");
        assert_eq!(value_of(&b, id, pin), "1111");
        let restored: Vec<u64> = history(&b, id)
            .iter()
            .filter(|(value, _)| value == "B-later" || value == "2222")
            .map(|(_, at)| *at)
            .collect();
        assert_eq!(restored, vec![t + 1, t], "{:?}", history(&b, id));

        change_and_delete_entry(&mut a, id, password, "from-A", t + 1_000);
        change_and_delete_entry(&mut a, id, pin, "9999", t + 2_000);
        exchange(&mut a, &mut b, b_first, id);
        for dev in [&a, &b] {
            assert_eq!(value_of(dev, id, password), "from-A");
            assert_eq!(value_of(dev, id, pin), "9999");
            let kept = history(dev, id);
            assert!(kept.contains(&entry("B-backup", t)), "{kept:?}");
            assert!(kept.contains(&entry("1111", t)), "{kept:?}");
        }
    }
}

#[test]
fn a_loser_landing_on_a_removed_stamp_does_not_hide_another_fields_loser() {
    // Two fields lose in one merge with the same value. The password's loser lands on a
    // stamp B's user removed (finding 46b, pinned below) and is not recorded; the PIN's
    // loser must not count as "already present by value" because of it (found by
    // `no_current_secret_value_is_lost`; before, "same" was recorded for neither field).
    let (v, id, password, pin) = base();
    for b_first in [false, true] {
        let [mut a, mut b] = devices(&v);
        change_and_delete_entry(&mut b, id, password, "same", 4_000);
        b.set_field(id, pin, secret("same"), 4_100).unwrap();
        a.set_field(id, password, secret("A-password"), 5_000)
            .unwrap();
        a.set_field(id, pin, secret("A-pin"), 5_100).unwrap();
        exchange(&mut a, &mut b, b_first, id);
        for dev in [&a, &b] {
            assert_eq!(value_of(dev, id, password), "A-password");
            assert_eq!(value_of(dev, id, pin), "A-pin");
            let kept = history(dev, id);
            assert!(kept.contains(&entry("same", 4_100)), "{kept:?}");
            assert!(!kept.contains(&entry("same", 4_000)), "{kept:?}");
        }
    }
}

// ---------------------------------------------------------------------------------------
// Known behaviour, pinned so that a change which fixes or widens it is noticed.
// ---------------------------------------------------------------------------------------

#[test]
fn accepted_residual_same_millisecond_set_field_from_the_same_base_loses_the_loser() {
    // accepted residual, 03 §5: A and B change the same password in the same millisecond
    // from the same base, so both mint the identical entry (V0, 4_000). A then changes it
    // again and deletes that second entry. B's newest entry for the field sits at B's field
    // stamp and A "holds" it (its own twin), which reads as proof that A took in B's write.
    // "from-B" is recorded nowhere.
    let (v, id, password, _) = base();
    for b_first in [false, true] {
        let [mut a, mut b] = devices(&v);
        a.set_field(id, password, secret("from-A"), 4_000).unwrap();
        b.set_field(id, password, secret("from-B"), 4_000).unwrap();
        change_and_delete_entry(&mut a, id, password, "A-again", 5_000);
        exchange(&mut a, &mut b, b_first, id);
        for dev in [&a, &b] {
            assert_eq!(value_of(dev, id, password), "A-again");
            assert_eq!(history(dev, id), vec![entry(V0, 4_000)]);
        }
    }
}

#[test]
fn accepted_residual_update_write_below_all_attribute_stamps_loses_the_loser() {
    // accepted residual, 03 §5: B writes the password through `update` (no history entry)
    // in a save that also changes title, favorite, tags and icon, and A changes all four
    // later as well. B's field stamp is then not above any of the eight attribute stamps,
    // which is what a field untouched since the item was created looks like. "from-B" is
    // recorded nowhere. With any one of the eight stamps older (the usual case) it is
    // kept: see `a_loser_written_through_update_is_kept_when_the_winner_deleted_an_entry`.
    let (v, id, password, _) = base();
    let change_all = |item: &mut Item, n: u8| {
        item.title = format!("Title {n}");
        item.favorite = !item.favorite;
        item.tags = vec![format!("tag{n}")];
        item.icon = Some(ItemIcon::new("symbol", format!("icon{n}")));
    };
    for b_first in [false, true] {
        let [mut a, mut b] = devices(&v);
        b.update(id, 4_000, |item| {
            change_all(item, 1);
            let f = item.fields.iter_mut().find(|f| f.id == password).unwrap();
            f.value = secret("from-B");
        })
        .unwrap();
        assert_eq!(stamp_of(&b, id, password), 4_000);
        change_and_delete_entry(&mut a, id, password, "from-A", 5_000);
        a.update(id, 5_200, |item| change_all(item, 2)).unwrap();
        exchange(&mut a, &mut b, b_first, id);
        for dev in [&a, &b] {
            assert_eq!(value_of(dev, id, password), "from-A");
            assert!(history(dev, id).is_empty(), "{:?}", history(dev, id));
        }
    }
}

#[test]
fn finding_46b_a_loser_pushed_onto_the_stamp_of_its_own_deleted_entry_is_dropped() {
    // pre-existing, scan 2026-12-05 finding 46b, owner decision pending. B changes the
    // password at 4_000 and deletes the entry that change made (V0 at 4_000), so B carries
    // the marker 4_000. A's concurrent change at 5_000 wins. The merge records B's value
    // under B's field stamp, 4_000, and the marker for that same stamp removes it:
    // "from-B" is recorded nowhere. The ancestor rule plays no part (A carries no marker).
    let (v, id, password, _) = base();
    for b_first in [false, true] {
        let [mut a, mut b] = devices(&v);
        a.set_field(id, password, secret("from-A"), 5_000).unwrap();
        change_and_delete_entry(&mut b, id, password, "from-B", 4_000);
        exchange(&mut a, &mut b, b_first, id);
        for dev in [&a, &b] {
            assert_eq!(value_of(dev, id, password), "from-A");
            assert_eq!(history(dev, id), vec![entry(V0, 5_000)]);
            assert_eq!(dev.get(id).unwrap().removed_history, vec![4_000]);
        }
    }
}
