//! `merge_from` as soon as either vault is at format 5 (`docs/format-5-design.md` §4
//! "Restamp", §5 the upgrade laws, §6 "rules by version"). In-crate, because the tests
//! read ids and lineages, which the public API never shows. An id is compared, never printed.

use super::fleet5::copy;
use super::format5_tests::{open, pw, secret, state, titled};
use super::merge::item_eq;
use super::write5_tests::five;
use super::*;
use crate::format::VALUE_ID_VERSION as V5;
use crate::item::{Extras, Field, FieldKind};
use crate::kdf::KdfParams;

/// One unknown key, for a header, a KDF map or a record.
fn key(value: &str) -> Extras {
    let text = |s: &str| ciborium::Value::Text(s.into());
    vec![(text("k"), text(value))]
}

/// The vault in `bytes` as one device holds it.
fn device(bytes: &[u8], n: u128) -> UnlockedVault {
    let mut v = open(bytes);
    v.set_device_id(Uuid::from_u128(n));
    v
}

fn change_and_rotate(v: &mut UnlockedVault, now: Millis) {
    let (new, kdf) = (secret("new"), KdfParams::for_tests());
    v.change_password_and_rotate(&pw(), &new, kdf, now).unwrap();
}

/// Security review 2026-12-18 W4: past `u64::MAX` (a hand-made stamp) there is no later
/// stamp for two records that differ. The side whose record wins the tie holds what it
/// held and reports nothing, however often the other record comes in; the other side
/// takes the winner once.
#[test]
fn at_the_last_stamp_the_side_whose_record_wins_a_tie_reports_no_change() {
    let (mut a, id, ..) = five();
    let mut b = copy(&a);
    for (v, title) in [(&mut a, "a"), (&mut b, "b")] {
        let item = v.items.get_mut(&id).unwrap();
        (item.title, item.modified_at) = (title.into(), u64::MAX);
    }
    let (a_was, b_was) = (copy(&a), copy(&b));
    let changed = |v: &mut UnlockedVault, peer| v.merge_from(peer).unwrap().changed();
    assert!(changed(&mut a, &b_was) && !changed(&mut b, &a_was) && state(&a) == state(&b));
    assert!(!changed(&mut a, &b_was) && !changed(&mut b, &a_was) && a.items[&id].title == "b");
}

// Package 4d (2026-12-22): siblings at 5 of the tests above whose base was the format 4
// file upgraded or that ran a case at 4 first, where the rule holds between two vaults at
// 5; on `write5_tests::five` (the committed `v5-rich.vault`), every assertion of the case
// kept. The originals die with formats 1 to 4; these stay.

/// [`two_format_5_devices_write_the_same_records_whoever_merges_first`] on the committed
/// base instead of its upgrade made in the test.
#[test]
fn at_5_two_devices_write_the_same_records_whoever_merges_first() {
    let mut base = five().0;
    let login = titled(&base, "login").id;
    let tie = base.insert(Item::new("tie", Uuid::nil(), 11_000), 11_000);
    let later = base.insert(Item::new("later", Uuid::nil(), 11_000), 11_000);
    let old = base.insert(Item::new("old", Uuid::nil(), 11_000), 11_000);
    let bytes = base.serialize();
    let (mut a, mut b) = (device(&bytes, 0xA), device(&bytes, 0xB));
    a.set_field_named(login, "password", secret("left"), 20_000)
        .unwrap();
    b.update(login, 21_000, |i| i.title = "renamed".into())
        .unwrap();
    a.update(tie, 20_000, |i| i.title = "tie a".into()).unwrap();
    b.update(tie, 20_000, |i| i.title = "tie b".into()).unwrap();
    b.update(later, 20_000, |i| i.favorite = true).unwrap();
    let key = vec![(
        ciborium::Value::Text("k".into()),
        ciborium::Value::Bool(true),
    )];
    b.record_extras.insert(later, key.clone());
    for v in [&mut a, &mut b] {
        v.items.get_mut(&old).unwrap().title_modified_at = None;
    }
    b.items.get_mut(&old).unwrap().favorite = true;
    let (a0, b0) = (device(&a.serialize(), 0xA), device(&b.serialize(), 0xB));
    let (to_a, to_b) = (a.merge_from(&b0).unwrap(), b.merge_from(&a0).unwrap());
    assert!(state(&a) == state(&b) && !to_a.header_updated);
    assert!((to_a.updated, to_a.unchanged) == (4, 2) && (to_b.updated, to_b.unchanged) == (3, 3));
    let stamp = |v: &UnlockedVault, id| (v.items[&id].modified_at, v.items[&id].device_id);
    assert!(stamp(&a, login).0 == 21_001 && stamp(&a, tie).0 == 20_001);
    assert!(a.items[&tie].title == "tie b" && stamp(&a, later) == (20_000, b0.device_id()));
    assert!(a.record_extras.get(&later) == Some(&key) && b.record_extras.len() == 1);
    assert!(stamp(&a, old).0 == 11_001 && a.items[&old].title_modified_at == Some(11_000));
    assert!(!a.merge_from(&b0).unwrap().changed() && !a.merge_from(&b).unwrap().changed());
    assert!(!b.merge_from(&a0).unwrap().changed() && state(&open(&a.serialize())) == state(&a));
    let (mut first, mut second) = (device(&a0.serialize(), 0xA), device(&b0.serialize(), 0xB));
    first.merge_from(&second).unwrap();
    assert!(second.merge_from(&first).unwrap().changed());
    assert!(state(&first) == state(&second) && state(&first) == state(&a));
    assert!(!first.merge_from(&second).unwrap().changed());
}

/// The former test `an_older_vault_refuses_a_format_5_peer_whose_header_has_no_stamp` (removed with formats 1 to 4), its part between
/// two vaults at 5: ours keeps its header and takes the items; another vault (one made at
/// 5, `write5_tests::created`) is refused as ever.
#[test]
fn at_5_a_peer_whose_header_has_no_stamp_gives_its_items_and_not_its_header() {
    let (mut five, mut peer) = (five().0, five().0);
    let id = titled(&peer, "login").id;
    peer.update(id, 20_000, |i| i.title = "theirs".into())
        .unwrap();
    peer.header.slots_modified_at = None;
    let header = state(&five).0;
    let report = five.merge_from(&peer).unwrap();
    assert!(!report.header_updated && report.updated == 1 && state(&five).0 == header);
    assert!(five.items[&id].title == "theirs" && five.items[&id].modified_at == 20_000);
    let other = super::write5_tests::created().0;
    let before = state(&five);
    let refused = five.merge_from(&other);
    assert!(matches!(refused, Err(VaultError::Malformed(_))) && state(&five) == before);
}

/// [`parted`] on the committed base: the same writes, made at 5.
fn parted_at_5() -> (Vec<u8>, Vec<u8>) {
    let bytes = five().0.serialize();
    let (mut one, mut two) = (device(&bytes, 0xA), device(&bytes, 0xB));
    let id = titled(&one, "login").id;
    one.set_field_named(id, "password", secret("left"), 20_000)
        .unwrap();
    one.remove_history_entry(id, 2_001, 21_000).unwrap();
    one.insert(Item::new("only one", Uuid::nil(), 22_000), 22_000);
    two.set_field_named(id, "password", secret("right"), 20_500)
        .unwrap();
    two.update(id, 23_000, |i| i.title = "renamed".into())
        .unwrap();
    let mut other = Item::new("only two", Uuid::nil(), 22_000);
    let pin = Field::new("pin", FieldKind::Pin, secret("1"), 22_000);
    other.fields.push(pin);
    two.insert(other, 22_000);
    (one.serialize(), two.serialize())
}

/// The former test `merged_item_is_what_merge_from_leaves_whatever_the_two_versions` (removed with formats 1 to 4), its case of two
/// vaults at 5, parted at 5.
#[test]
fn at_5_merged_item_is_what_merge_from_leaves() {
    let (one, two) = parted_at_5();
    let (mut a, b) = (device(&one, 0xA), device(&two, 0xB));
    assert!(a.header.format_version == V5 && b.header.format_version == V5);
    let ids: Vec<Uuid> = a.items.keys().chain(b.items.keys()).copied().collect();
    let predicted = ids.iter().map(|id| a.merged_item(&b, *id).unwrap());
    let predicted: Vec<Item> = predicted.collect();
    assert!(a.merged_item(&b, Uuid::nil()).is_none() && ids.len() == 8);
    a.merge_from(&b).unwrap();
    for mut item in predicted {
        let saved = &a.items[&item.id];
        assert!(saved.modified_at - item.modified_at <= 1);
        item.modified_at = saved.modified_at;
        let same = item_eq(&item, saved) && item.created_at == saved.created_at;
        assert!(same);
    }
}

/// The former test `at_one_version_two_keys_at_equal_epochs_still_fall_to_the_later_stamp` (removed with formats 1 to 4), its case at 5.
#[test]
fn at_5_two_keys_at_equal_epochs_still_fall_to_the_later_stamp() {
    let bytes = five().0.serialize();
    let (mut a, mut b) = (device(&bytes, 0xA), device(&bytes, 0xB));
    b.rotate_vault_key(&pw(), 20_000).unwrap();
    change_and_rotate(&mut a, 50_000);
    let changed = a.local_state_tag();
    assert!(a.header.format_version == V5 && b.header.format_version == V5);
    assert!((a.key_epoch(), b.key_epoch()) == (1, 1) && b.local_state_tag() != changed);
    assert!(!a.merge_from(&b).unwrap().changed());
    assert!(b.merge_from(&a).unwrap().header_updated);
    assert!(state(&b) == state(&a) && b.local_state_tag() == changed);
}

/// The former test `record_keys_and_the_report_follow_the_rules_of_the_frozen_path` (removed with formats 1 to 4), its part between
/// two vaults at 5, on the committed base (`login` live, an item only ours holds with a
/// record-level key of ours on `login`, as the first part leaves them).
#[test]
fn at_5_record_keys_go_with_the_item_winner_and_the_report_counts_as_the_frozen_path() {
    const T: Millis = 9_100_000_000_000;
    let mut ours = five().0;
    let x = titled(&ours, "login").id;
    let z = ours.insert(Item::new("ours alone", Uuid::nil(), T), T);
    ours.record_extras.insert(x, key("ours"));
    let (mut a, mut b) = (copy(&ours), copy(&ours));
    a.record_extras.insert(z, key("a"));
    b.record_extras.insert(z, key("b"));
    b.delete(x, T + 1).unwrap();
    b.delete_permanently(x, T + 2).unwrap();
    let n = b.insert(Item::new("new", Uuid::nil(), T), T);
    b.record_extras.insert(n, key("new"));
    let (a_was, b_was) = (copy(&a), copy(&b));
    let (to_a, to_b) = (a.merge_from(&b_was).unwrap(), b.merge_from(&a_was).unwrap());
    assert!((to_a.added, to_a.updated, to_a.deleted) == (1, 1, 1));
    assert!((to_b.added, to_b.updated, to_b.deleted) == (0, 1, 0));
    assert!(state(&a) == state(&b) && a.record_extras == b.record_extras);
    assert!(a.record_extras[&z] == key("b") && a.items[&z].modified_at == T + 1);
    assert!(a.record_extras[&n] == key("new") && !a.record_extras.contains_key(&x));
}
