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
///
/// The vault is at format 4: everything in this file is the rule of the format 4 merge,
/// which two copies below 5 still merge by (frozen; `docs/format-5-design.md` §6). Format
/// 5 replaces it with a lookup in `prior` (the in-crate `merge5_tests`, `probes5_tests`).
fn base() -> (UnlockedVault, Uuid, Uuid, Uuid) {
    let mut v = v4_vault();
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
                vec![entry(V0, 5_000), entry("from-B", 4_001), entry(V0, 4_000)],
                "the losing value is kept one past the loser's field stamp, which the \
                 entry of B's own change uses"
            );
            let loser = &dev.get(id).unwrap().history[1];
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
                vec![entry("from-B", 4_001), entry(V0, 4_000)]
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
        expected.push(entry("V1", 2_001));
        expected.push(entry(V0, 2_000));
        if stale_merges_first {
            b.merge_from(&a).unwrap();
            a.merge_from(&b).unwrap();
        } else {
            a.merge_from(&b).unwrap();
            b.merge_from(&a).unwrap();
        }
        for dev in [&a, &b] {
            assert_eq!(
                history(dev, id),
                expected,
                "V1 is back, one past B's field stamp"
            );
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
            vec![entry(PIN0, 5_000), entry("2222", 4_001), entry(PIN0, 4_000)]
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
            // `t` and `t + 1` are used by the entries the restore made: the next free.
            assert!(kept.contains(&entry("B-backup", t + 2)), "{kept:?}");
            assert!(kept.contains(&entry("1111", t + 3)), "{kept:?}");
        }
    }
}

#[test]
fn two_fields_losing_the_same_value_are_each_recorded() {
    // Two fields lose in one merge with the same value, and B's user had deleted the entry
    // B's password change made (marker 4_000, the password's own field stamp). Each loser
    // is recorded for its own field under the first free stamp: 4_001 for the password
    // (4_000 is removed), 4_101 for the PIN (4_100 is used by the entry of B's PIN change).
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
            assert_eq!(
                history(dev, id),
                vec![
                    entry(PIN0, 5_100),
                    entry(V0, 5_000),
                    entry("same", 4_101),
                    entry(PIN0, 4_100),
                    entry("same", 4_001)
                ]
            );
            let item = dev.get(id).unwrap();
            assert_eq!(item.history[2].field_id, Some(pin));
            assert_eq!(item.history[4].field_id, Some(password));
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

// ---------------------------------------------------------------------------------------
// Finding 46b (owner decision 2026-12-06): a conflict loser is never swallowed by a removal
// marker that was placed for another value. It is recorded under the first free stamp from
// its own field stamp: not in the merged removed set, not used by another entry.
// ---------------------------------------------------------------------------------------

#[test]
fn finding_46b_a_loser_whose_own_entry_was_deleted_is_recorded() {
    // B changes the password (or the PIN) at 4_000 and deletes the entry that change made
    // (the old value at 4_000), so B carries the marker 4_000. A's concurrent change at
    // 5_000 wins. B's value used to be recorded under B's field stamp, 4_000, and removed
    // by that marker. It is recorded at 4_001; the old value B's user deleted stays deleted.
    let (v, id, password, pin) = base();
    for (field, old) in [(password, V0), (pin, PIN0)] {
        for b_first in [false, true] {
            let [mut a, mut b, mut late] = devices(&v);
            a.set_field(id, field, secret("from-A"), 5_000).unwrap();
            change_and_delete_entry(&mut b, id, field, "from-B", 4_000);
            // A third device still holds B's losing state and joins after the two settled.
            late.merge_from(&b).unwrap();
            exchange(&mut a, &mut b, b_first, id);
            let expected = vec![entry(old, 5_000), entry("from-B", 4_001)];
            for dev in [&a, &b] {
                assert_eq!(value_of(dev, id, field), "from-A");
                assert_eq!(history(dev, id), expected);
                assert_eq!(dev.get(id).unwrap().history[1].field_id, Some(field));
                assert_eq!(dev.get(id).unwrap().removed_history, vec![4_000]);
            }
            assert_eq!(value_of(&late, id, field), "from-B");
            assert!(!a.merge_from(&late).unwrap().changed(), "no second record");
            late.merge_from(&a).unwrap();
            assert_eq!(history(&late, id), expected);
            assert_settled(&mut a, &mut late, id);

            // The user deletes the recorded loser: an old copy of B's file does not bring
            // it back (A holds the marker for B's field stamp and the one just placed).
            let [old_b] = devices(&b);
            let [mut stale] = devices(&v);
            change_and_delete_entry(&mut stale, id, field, "from-B", 4_000);
            a.remove_history_entry(id, 4_001, 6_000).unwrap();
            assert!(!a.merge_from(&stale).unwrap().changed());
            a.merge_from(&old_b).unwrap();
            assert_eq!(history(&a, id), vec![entry(old, 5_000)]);
        }
    }
}

#[test]
fn finding_46b_a_later_rename_no_longer_loses_the_new_password() {
    // A changes the password to V1 at 5_000 and deletes the entry that change made (V0 at
    // 5_000). B, not having seen it, only renames the field at 6_000. B's copy is the newer
    // one and wins whole (03 §5: a rename is an edit), so the current value is V0 again;
    // that is unchanged. A's V1 is the loser. It used to be recorded under A's field stamp
    // 5_000 and removed by A's own marker for that stamp, so V1 was recorded nowhere. It
    // is recorded at 5_001.
    let (v, id, password, _) = base();
    for b_first in [false, true] {
        let [mut a, mut b, mut late] = devices(&v);
        change_and_delete_entry(&mut a, id, password, "V1", 5_000);
        late.merge_from(&a).unwrap();
        edit_field(&mut b, id, password, 6_000, |f| f.name = "pass".into());
        exchange(&mut a, &mut b, b_first, id);
        for dev in [&a, &b] {
            let field = dev.get(id).unwrap().field_by_id(password).unwrap();
            assert_eq!(field.name, "pass");
            assert_eq!(field.value.expose_secret(), V0, "the rename won the field");
            assert_eq!(history(dev, id), vec![entry("V1", 5_001)]);
            assert_eq!(dev.get(id).unwrap().removed_history, vec![5_000]);
        }
        // A device still on A's state joins later: the same single record.
        assert_eq!(value_of(&late, id, password), "V1");
        assert!(!b.merge_from(&late).unwrap().changed());
        late.merge_from(&b).unwrap();
        assert_eq!(history(&late, id), vec![entry("V1", 5_001)]);
        assert_settled(&mut b, &mut late, id);
    }
}

#[test]
fn finding_46b_a_loser_is_recorded_past_a_crowded_run_of_stamps() {
    // B's password loses with field stamp 4_000. On B, 4_000 is used (the entry of B's own
    // change), 4_001 and 4_003 are removed (deleted PIN entries) and 4_002 is used (a PIN
    // entry B kept): the loser is recorded at 4_004.
    let (v, id, password, pin) = base();
    for b_first in [false, true] {
        let [mut a, mut b] = devices(&v);
        a.set_field(id, password, secret("from-A"), 5_000).unwrap();
        b.set_field(id, password, secret("from-B"), 4_000).unwrap();
        for (i, value) in ["p1", "p2", "p3"].into_iter().enumerate() {
            b.set_field(id, pin, secret(value), 4_000).unwrap();
            assert_eq!(stamp_of(&b, id, pin), 4_001 + i as u64);
        }
        b.remove_history_entry(id, 4_001, 4_500).unwrap();
        b.remove_history_entry(id, 4_003, 4_500).unwrap();
        assert_eq!(history(&b, id), vec![entry("p1", 4_002), entry(V0, 4_000)]);
        exchange(&mut a, &mut b, b_first, id);
        for dev in [&a, &b] {
            assert_eq!(value_of(dev, id, password), "from-A");
            assert_eq!(value_of(dev, id, pin), "p3");
            assert_eq!(
                history(dev, id),
                vec![
                    entry(V0, 5_000),
                    entry("from-B", 4_004),
                    entry("p1", 4_002),
                    entry(V0, 4_000)
                ]
            );
            assert_eq!(dev.get(id).unwrap().removed_history, vec![4_003, 4_001]);
        }
    }
}

#[test]
fn finding_46b_a_loser_at_the_last_stamp_is_not_recorded_and_nothing_spins() {
    // Both devices carry the password at `u64::MAX` (a peer file may hold such stamps) with
    // different values, and that stamp is used by an entry. There is no later stamp to
    // record the loser under: it is left out, and the merge returns.
    let (v, id, password, _) = base();
    let [mut a, mut b] = devices(&v);
    for (dev, value) in [(&mut a, "from-A"), (&mut b, "from-B")] {
        dev.update(id, 2_000, |item| {
            let f = item.fields.iter_mut().find(|f| f.id == password).unwrap();
            f.value = secret(value);
            f.modified_at = u64::MAX;
            item.history.push(vault_core::HistoryEntry {
                value: secret(V0),
                replaced_at: u64::MAX,
                field_id: Some(password),
                rev: None,
            });
        })
        .unwrap();
    }
    a.merge_from(&b).unwrap();
    b.merge_from(&a).unwrap();
    for dev in [&a, &b] {
        // The greater device id wins the tie.
        assert_eq!(value_of(dev, id, password), "from-B");
        assert_eq!(history(dev, id), vec![entry(V0, u64::MAX)]);
    }
    assert!(!a.merge_from(&b).unwrap().changed());
}

#[test]
fn a_deleted_entry_at_the_losers_stamp_is_no_proof_that_the_field_is_unwritten() {
    // Found 2026-12-06 by `no_current_secret_value_is_lost` once its 46b exemption was
    // gone (seed `cc 6aefadf9..`). B changes the password through `set_field` at 4_000 and
    // deletes the entry that change made; both devices later change title, favorite, tags
    // and icon. B then holds no entry for the field and its stamp is below all eight
    // attribute stamps, which read as "unwritten since the item was created" (B2), and
    // "from-B" was recorded nowhere. B's own marker for exactly that stamp says the field
    // was written: the value is recorded, one past the removed stamp.
    let (v, id, password, _) = base();
    let change_all = |item: &mut Item, n: u8| {
        item.title = format!("Title {n}");
        item.favorite = !item.favorite;
        item.tags = vec![format!("tag{n}")];
        item.icon = Some(ItemIcon::new("symbol", format!("icon{n}")));
    };
    // The same when B renamed the field afterwards, so the marker is no longer at the
    // field's stamp (seed `cc 18fa3c4b..`): a marker of B's stamped after its oldest field
    // and up to the field's stamp is enough.
    for renamed in [false, true] {
        for b_first in [false, true] {
            let [mut a, mut b] = devices(&v);
            change_and_delete_entry(&mut b, id, password, "from-B", 4_000);
            if renamed {
                edit_field(&mut b, id, password, 4_200, |f| f.name = "pass".into());
            }
            b.update(id, 4_500, |item| change_all(item, 1)).unwrap();
            change_and_delete_entry(&mut a, id, password, "from-A", 5_000);
            a.update(id, 5_200, |item| change_all(item, 2)).unwrap();
            exchange(&mut a, &mut b, b_first, id);
            let at = if renamed { 4_200 } else { 4_001 };
            for dev in [&a, &b] {
                assert_eq!(value_of(dev, id, password), "from-A");
                assert_eq!(history(dev, id), vec![entry("from-B", at)]);
                assert_eq!(dev.get(id).unwrap().removed_history, vec![5_000, 4_000]);
            }
        }
    }

    // And when the password is the item's only field: its stamp is then also the oldest
    // field stamp of B's copy, no stamp lies "after the oldest field and up to it", and
    // only the marker at exactly the field's stamp says that it was written.
    let (mut v, id, password, pin) = base();
    v.remove_field(id, pin, 1_500).unwrap();
    assert_eq!(v.get(id).unwrap().fields.len(), 1);
    for b_first in [false, true] {
        let [mut a, mut b] = devices(&v);
        change_and_delete_entry(&mut b, id, password, "from-B", 4_000);
        b.update(id, 4_500, |item| change_all(item, 1)).unwrap();
        change_and_delete_entry(&mut a, id, password, "from-A", 5_000);
        a.update(id, 5_200, |item| change_all(item, 2)).unwrap();
        exchange(&mut a, &mut b, b_first, id);
        for dev in [&a, &b] {
            assert_eq!(value_of(dev, id, password), "from-A");
            assert_eq!(history(dev, id), vec![entry("from-B", 4_001)]);
        }
    }
}

#[test]
fn accepted_residual_a_loser_record_matches_the_losing_devices_next_write() {
    // accepted residual, 03 §5 (found 2026-12-06 by `no_current_secret_value_is_lost`,
    // seed `cc d4c9c3e3..`). A deleted an entry in the window. B's first change loses and A
    // records it one past B's field stamp: ("B1", 4_001). B, whose clock has not moved past
    // its own stamp, changes the password again: the field gets 4_001 and the entry of the
    // value it replaced is ("B1", 4_001) as well. A holds that very entry, which reads as
    // "A has taken in the write that made B's copy" (B1): "B2" is recorded nowhere.
    let (v, id, password, _) = base();
    for clock_moved in [false, true] {
        let [mut a, mut b] = devices(&v);
        change_and_delete_entry(&mut a, id, password, "from-A", 5_000);
        b.set_field(id, password, secret("B1"), 4_000).unwrap();
        a.merge_from(&b).unwrap();
        assert_eq!(history(&a, id), vec![entry("B1", 4_001), entry(V0, 4_000)]);
        let now = if clock_moved { 4_500 } else { 4_000 };
        b.set_field(id, password, secret("B2"), now).unwrap();
        assert_eq!(stamp_of(&b, id, password), now.max(4_001));
        exchange(&mut a, &mut b, false, id);
        for dev in [&a, &b] {
            assert_eq!(value_of(dev, id, password), "from-A");
            let kept = history(dev, id);
            if clock_moved {
                // The usual case: B's second entry is its own, and "B2" is kept.
                assert_eq!(
                    kept,
                    vec![
                        entry("B2", 4_501),
                        entry("B1", 4_500),
                        entry("B1", 4_001),
                        entry(V0, 4_000)
                    ]
                );
            } else {
                assert_eq!(kept, vec![entry("B1", 4_001), entry(V0, 4_000)]);
            }
        }
    }
}

#[test]
fn a_window_marker_the_merged_cap_drops_is_no_evidence_and_the_value_returns() {
    // 03 §5 limit, and the reason only markers still in the merged set count. A changed the
    // password and deleted the old entry: marker 5_000, in the window for B's stale copy.
    // B meanwhile deleted ten newer PIN entries. The merged `removed_history` keeps the ten
    // newest stamps, so A's marker falls off, and with it the evidence: B's V0 is recorded.
    // Were the dropped marker counted, this merge would leave V0 out and the next merge of
    // the same peer, which finds no such marker on the merged item, would record it: the
    // merge would not be idempotent.
    let (v, id, password, pin) = base();
    for b_first in [false, true] {
        let [mut a, mut b] = devices(&v);
        change_and_delete_entry(&mut a, id, password, "V1", 5_000);
        for i in 1..=HISTORY_CAP as u64 {
            change_and_delete_entry(&mut b, id, pin, &format!("pin{i}"), 6_000 + i);
        }
        let ten: Vec<u64> = (1..=HISTORY_CAP as u64).rev().map(|i| 6_000 + i).collect();
        assert_eq!(b.get(id).unwrap().removed_history, ten);
        let (first, second) = if b_first {
            (&mut b, &mut a)
        } else {
            (&mut a, &mut b)
        };
        first.merge_from(second).unwrap();
        let once = history(first, id);
        assert!(
            !first.merge_from(second).unwrap().changed(),
            "a second merge of the same peer changes nothing"
        );
        second.merge_from(first).unwrap();
        for dev in [&a, &b] {
            assert_eq!(value_of(dev, id, password), "V1");
            assert_eq!(history(dev, id), vec![entry(V0, 999)], "V0 is back");
            assert_eq!(history(dev, id), once);
            assert_eq!(dev.get(id).unwrap().removed_history, ten);
        }
        assert_settled(&mut a, &mut b, id);
    }
}

#[test]
fn a_second_change_with_every_entry_deleted_stays_deleted() {
    // The user deletes the old entry after every change. A changes to V1 and deletes; that
    // syncs; A changes to V2 and deletes again. B still holds V1, at the stamp of a deleted
    // entry and with no entry of its own left, so neither B1 nor B2 can show it to be an
    // ancestor. A holds the marker for that very stamp, which can: B3. (Before finding
    // 46b was fixed, V1 was recorded under 2_000 and removed by the marker; with the next
    // free stamp and without B3 it would return at 2_001.)
    let (mut v, id, password, _) = base();
    change_and_delete_entry(&mut v, id, password, "V1", 2_000);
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
            assert_eq!(value_of(dev, id, password), "V2");
            assert!(history(dev, id).is_empty(), "{:?}", history(dev, id));
            assert_eq!(dev.get(id).unwrap().removed_history, vec![5_000, 2_000]);
        }
        assert_settled(&mut a, &mut b, id);
    }
}

#[test]
fn each_field_keeps_its_own_loser_when_two_fields_lose_the_same_value() {
    // Found 2026-12-06 by a seed of `no_current_secret_value_is_lost` (the security
    // reviewer's run); c2e9aaa~1 lost the value in both orders below, c2e9aaa in the first.
    // C holds "same" in the password (B's change at 3_000, merged) and sets its PIN to
    // "same" as well. A changes both fields later and wins both. B's user deletes the entry
    // B's change made, so B carries the marker 3_000.
    //
    // A loser used to count as recorded when its value was anywhere in the item's history.
    // With A and C merging first, the password's loser was recorded as ("same", 3_000), the
    // PIN's loser counted as present, and B's marker then removed every entry stamped 3_000
    // (finding 46b) and with it the only record of the PIN's old value, which nobody
    // deleted. Now only an entry of the same field (or one without `field_id`) counts, and
    // since the fix of 46b the password's loser is recorded too, one past the removed stamp.
    let (v, id, password, pin) = base();
    for marker_first in [false, true] {
        let [mut a, mut b, mut c] = devices(&v);
        b.set_field(id, password, secret("same"), 3_000).unwrap();
        c.merge_from(&b).unwrap();
        c.set_field(id, pin, secret("same"), 4_000).unwrap();
        a.set_field(id, password, secret("A-password"), 5_000)
            .unwrap();
        a.set_field(id, pin, secret("A-pin"), 5_100).unwrap();
        b.remove_history_entry(id, 3_000, 3_100).unwrap();
        if marker_first {
            a.merge_from(&b).unwrap();
            c.merge_from(&b).unwrap();
        } else {
            a.merge_from(&c).unwrap();
            c.merge_from(&a).unwrap();
            let both = history(&a, id);
            assert!(both.contains(&entry("same", 3_001)), "{both:?}");
            assert!(both.contains(&entry("same", 4_001)), "{both:?}");
        }
        for _ in 0..3 {
            a.merge_from(&b).unwrap();
            c.merge_from(&a).unwrap();
            b.merge_from(&c).unwrap();
        }
        for dev in [&a, &b, &c] {
            assert_eq!(value_of(dev, id, pin), "A-pin");
            assert_eq!(
                history(dev, id),
                vec![
                    entry(PIN0, 5_100),
                    entry(V0, 5_000),
                    entry("same", 4_001),
                    entry(PIN0, 4_000),
                    entry("same", 3_001)
                ],
                "both old values are kept, each for its own field; the entry B's user \
                 deleted (V0 at 3_000) stays deleted"
            );
            let item = dev.get(id).unwrap();
            assert_eq!(item.history[2].field_id, Some(pin));
            assert_eq!(item.history[4].field_id, Some(password));
        }
        assert_settled(&mut a, &mut b, id);
        assert_settled(&mut b, &mut c, id);
    }
}

/// The base item as a file from before per-attribute stamps holds it: no attribute stamps,
/// the item stamped 5_000 (its title was edited then), the fields still at 999. The first
/// mutation by this build pins the four stamps at 5_000 (01 §4), above any field written
/// until then.
fn legacy_base(with_created_at: bool) -> (UnlockedVault, Uuid, Uuid, Uuid) {
    let (mut v, id, password, pin) = base();
    v.update(id, 5_000, |item| {
        item.title = "Legacy login".into();
        item.title_modified_at = None;
        item.favorite_modified_at = None;
        item.tags_modified_at = None;
        item.icon_modified_at = None;
        if !with_created_at {
            item.created_at = None;
        }
    })
    .unwrap();
    let item = v.get(id).unwrap();
    assert_eq!(item.modified_at, 5_000);
    assert_eq!(item.title_modified_at, None);
    assert_eq!(item.icon_modified_at, None);
    assert_eq!(item.created_at.is_some(), with_created_at);
    (v, id, password, pin)
}

#[test]
fn a_version_1_entry_at_the_losers_stamp_is_no_proof_that_the_field_is_unwritten() {
    // Security review 2026-12-06. B changed the password in the version 1 era: the field
    // is stamped 3_000 and the entry of the replaced value carries no `field_id`. Both
    // devices then pin their attribute stamps at 5_000, so B's field stamp is below all
    // eight, and B has "no entry for this field". The entry at exactly the field's stamp
    // says otherwise: the value is kept (c2e9aaa lost it).
    let (v, id, password, _) = legacy_base(true);
    for b_first in [false, true] {
        let [mut a, mut b] = devices(&v);
        b.update(id, 3_000, |item| {
            let f = item.fields.iter_mut().find(|f| f.id == password).unwrap();
            f.value = secret("from-B");
            f.modified_at = 3_000;
            item.history.push(vault_core::HistoryEntry {
                value: secret(V0),
                replaced_at: 3_000,
                field_id: None,
                rev: None,
            });
        })
        .unwrap();
        assert_eq!(stamp_of(&b, id, password), 3_000);
        assert_eq!(b.get(id).unwrap().title_modified_at, Some(5_000));
        change_and_delete_entry(&mut a, id, password, "from-A", 6_000);
        assert_eq!(a.get(id).unwrap().title_modified_at, Some(5_000));
        exchange(&mut a, &mut b, b_first, id);
        for dev in [&a, &b] {
            assert_eq!(value_of(dev, id, password), "from-A");
            assert_eq!(
                history(dev, id),
                vec![entry("from-B", 3_001), entry(V0, 3_000)]
            );
        }
    }
}

#[test]
fn an_item_without_created_at_gives_no_proof_that_a_field_is_unwritten() {
    // Security review 2026-12-06. A legacy item: its attribute stamps were pinned at the
    // item's stamp on the first mutation by this build, above B's `update`-path write. An
    // item from that era carries no `created_at`, and without it B2 does not apply: kept.
    let (v, id, password, _) = legacy_base(false);
    for b_first in [false, true] {
        let [mut a, mut b] = devices(&v);
        edit_field(&mut b, id, password, 3_000, |f| f.value = secret("from-B"));
        assert_eq!(stamp_of(&b, id, password), 3_000);
        assert_eq!(b.get(id).unwrap().title_modified_at, Some(5_000));
        change_and_delete_entry(&mut a, id, password, "from-A", 6_000);
        exchange(&mut a, &mut b, b_first, id);
        for dev in [&a, &b] {
            assert_eq!(value_of(dev, id, password), "from-A");
            assert_eq!(history(dev, id), vec![entry("from-B", 3_000)]);
        }
    }
}

#[test]
fn accepted_residual_attribute_stamps_pinned_late_lose_an_update_path_loser() {
    // accepted residual, 03 §5: as above, but the item does carry `created_at` (written
    // after it existed and before per-attribute stamps did). Its stamps are pinned at
    // 5_000 on both devices, B's `update`-path write at 3_000 is below all eight and left
    // no entry: it reads as unwritten since creation. "from-B" is recorded nowhere.
    let (v, id, password, _) = legacy_base(true);
    for b_first in [false, true] {
        let [mut a, mut b] = devices(&v);
        edit_field(&mut b, id, password, 3_000, |f| f.value = secret("from-B"));
        change_and_delete_entry(&mut a, id, password, "from-A", 6_000);
        exchange(&mut a, &mut b, b_first, id);
        for dev in [&a, &b] {
            assert_eq!(value_of(dev, id, password), "from-A");
            assert!(history(dev, id).is_empty(), "{:?}", history(dev, id));
        }
    }
}

#[test]
fn accepted_residual_attribute_stamps_from_a_third_device_lose_an_update_path_loser() {
    // accepted residual, 03 §5: neither A nor B changes an attribute. A third device E
    // changes title, favorite, tags and icon at 4_500 and both merge that. B's
    // `update`-path write at 4_000 is then below all eight stamps on both sides.
    // "from-B" is recorded nowhere. It takes an unrelated marker on B as well (the deleted
    // PIN entry at 3_000): without it B's merge of E records E's stale V0 as a loser, and
    // that entry of the field is enough to void B2 later.
    let (v, id, password, pin) = base();
    for b_first in [false, true] {
        let [mut a, mut b, mut e] = devices(&v);
        change_and_delete_entry(&mut b, id, pin, "1111", 3_000);
        edit_field(&mut b, id, password, 4_000, |f| f.value = secret("from-B"));
        e.update(id, 4_500, |item| {
            item.title = "E".into();
            item.favorite = !item.favorite;
            item.tags = vec!["e".into()];
            item.icon = Some(ItemIcon::new("symbol", "e"));
        })
        .unwrap();
        a.merge_from(&e).unwrap();
        b.merge_from(&e).unwrap();
        assert_eq!(value_of(&b, id, password), "from-B");
        assert!(history(&b, id).is_empty());
        change_and_delete_entry(&mut a, id, password, "from-A", 5_000);
        exchange(&mut a, &mut b, b_first, id);
        for dev in [&a, &b] {
            assert_eq!(value_of(dev, id, password), "from-A");
            assert!(history(dev, id).is_empty(), "{:?}", history(dev, id));
        }
    }
}

#[test]
fn pre_existing_same_stamp_tie_lets_a_second_merge_of_the_same_peer_change_the_field() {
    // pre-existing (identical on c2e9aaa~1), found 2026-12-06 by the same pinned seed, a
    // separate finding with owner decision pending; nothing to do with history. 03 §5
    // breaks a same-stamp tie between two copies of a field by the owning items'
    // `device_id`, then by the fields' canonical bytes. The merged item takes the item
    // winner's `device_id`, so after one merge the two ids can be equal and the second
    // merge of the SAME peer falls through to the bytes and picks the other copy: the
    // merge is not idempotent here (it settles at the third). Such ties are systematic:
    // two devices whose clocks are behind a field's stamp both write it at `stamp + 1`.
    let (v, id, password, _) = base();
    let [_, mut y, mut x] = devices(&v);
    assert!(x.device_id() > y.device_id());
    edit_field(&mut x, id, password, 4_000, |f| f.name = "aaa".into());
    edit_field(&mut y, id, password, 4_000, |f| f.name = "zzz".into());
    assert_eq!(stamp_of(&x, id, password), stamp_of(&y, id, password));
    // Y's item is the newer one, so the merged item carries Y's device id.
    y.update(id, 4_500, |item| item.title = "Y".into()).unwrap();
    let name = |v: &UnlockedVault| {
        v.get(id)
            .unwrap()
            .field_by_id(password)
            .unwrap()
            .name
            .clone()
    };

    assert!(x.merge_from(&y).unwrap().changed());
    assert_eq!(
        name(&x),
        "aaa",
        "first merge: the greater device id wins the tie"
    );
    assert!(
        x.merge_from(&y).unwrap().changed(),
        "second merge of the same peer changes the record again"
    );
    assert_eq!(
        name(&x),
        "zzz",
        "second merge: equal ids, the greater bytes win"
    );
    assert!(!x.merge_from(&y).unwrap().changed());
}

/// Security review 2026-12-11 L-58, OPEN (pinned as it behaves today; invert the two
/// `assert!(!..)` when it is fixed). A conflict loser is recorded under the first free
/// stamp from its own field stamp, i.e. ranked by when it was written, and the history
/// cap then keeps the ten newest entries: when the device that keeps its field made ten
/// later history entries on the item, the losing password is cut in the merge that
/// records it and is kept on no device. Appendix A.3 of the review, both schedules: A
/// changes the PIN ten times and then (1) changes the password, (2) only renames the
/// password field, so the field shows the old password again.
///
/// A fix has to hold in every merge order, not only in the exchange below: when the losing
/// device merges first and the other device then merges that result, the other device
/// still holds the entry the loser displaced and sees the loser's record as ordinary
/// history; and a second merge of the same peer must change nothing.
#[test]
fn open_l58_a_loser_written_before_ten_later_entries_is_cut_by_the_cap() {
    for rename in [false, true] {
        let (v, id, password, pin) = base();
        let [mut a, mut b] = devices(&v);
        b.set_field(id, password, secret("B-NEW"), 2_000).unwrap();
        for i in 0..10u64 {
            a.set_field(id, pin, secret(format!("{:04}", i + 1)), 3_000 + i)
                .unwrap();
        }
        if rename {
            a.update(id, 4_000, |item| {
                let field = item.fields.iter_mut().find(|f| f.id == password).unwrap();
                field.name = "Password (bank)".into();
            })
            .unwrap();
        } else {
            a.set_field(id, password, secret("A-NEW"), 4_000).unwrap();
        }
        assert_eq!(history(&a, id).len(), HISTORY_CAP);

        let [a0, b0] = [devices::<1>(&a), devices::<1>(&b)].map(|[copy]| copy);
        a.merge_from(&b0).unwrap();
        b.merge_from(&a0).unwrap();
        assert_settled(&mut a, &mut b, id);
        let kept = if rename { V0 } else { "A-NEW" };
        for device in [&a, &b] {
            assert_eq!(value_of(device, id, password), kept, "rename: {rename}");
            assert!(
                !history(device, id)
                    .iter()
                    .any(|(value, _)| value == "B-NEW"),
                "L-58 as it stands: the losing password is in no history (rename: {rename})"
            );
        }
    }
}
