//! Rules of the format 5 merge and restore that the security review of 2026-12-23 (removal
//! of formats 1 to 4, packages 11a to 11c) found held by no test: each test here fails
//! under the mutant it names (record at the review, mutants M3, M8, M30, M31). No id, key
//! or value is printed.

use super::format5_tests::{pw, secret, state};
use super::merge::five::merge_items;
use super::write5_tests::five;
use super::*;
use crate::kdf::KdfParams;
use secrecy::ExposeSecret;

fn device(n: u128) -> UnlockedVault {
    let bytes = five().0.serialize();
    let mut v = super::format5_tests::open(&bytes);
    v.set_device_id(Uuid::from_u128(n));
    v
}

fn strip_stamp(v: &mut UnlockedVault) {
    v.header.slots_modified_at = None;
    v.header.slots_device_id = None;
}

/// Aimed at M3. A peer whose header carries NO stamp but outranks ours otherwise (it
/// rotated: key_epoch 1 against 0, another vault key).
#[test]
fn an_unstamped_peer_header_at_a_greater_epoch_is_not_adopted() {
    let (mut a, mut b) = (device(0xA), device(0xB));
    b.rotate_vault_key(&pw(), 20_000).unwrap();
    strip_stamp(&mut b);
    assert!((a.key_epoch(), b.key_epoch()) == (0, 1));
    assert!(a.local_state_tag() != b.local_state_tag());
    let (header, tag) = (state(&a).0, a.local_state_tag());
    let report = a.merge_from(&b).unwrap();
    assert!(!report.header_updated, "the unstamped header was adopted");
    assert!(state(&a).0 == header && a.local_state_tag() == tag && a.key_epoch() == 0);
}

/// Aimed at M3. Two never-stamped headers that differ in their slot sets at one epoch:
/// each side keeps its own, in both directions.
#[test]
fn two_unstamped_headers_each_keep_their_own() {
    let (mut a, mut b) = (device(0xA), device(0xB));
    b.change_password(&pw(), &secret("new"), KdfParams::for_tests(), 20_000)
        .unwrap();
    strip_stamp(&mut a);
    strip_stamp(&mut b);
    let (ha, hb) = (state(&a).0, state(&b).0);
    assert!(ha != hb);
    let (mut a2, mut b2) = (device(0xA), device(0xB));
    b2.header = b.header.clone();
    a2.header = a.header.clone();
    assert!(
        !a.merge_from(&b).unwrap().header_updated,
        "a adopted an unstamped header"
    );
    assert!(
        !b2.merge_from(&a2).unwrap().header_updated,
        "b adopted an unstamped header"
    );
    assert!(state(&a).0 == ha && state(&b2).0 == hb);
}

/// Aimed at M3, the other direction of the rule: ours unstamped, the peer stamped at the
/// same epoch wins (its stamp is at least 1, ours reads as 0).
#[test]
fn an_unstamped_ours_takes_a_stamped_peer_header() {
    let (mut a, b) = (device(0xA), device(0xB));
    strip_stamp(&mut a);
    assert!(a.merge_from(&b).unwrap().header_updated);
    assert!(state(&a).0 == state(&b).0);
}

/// Aimed at M8. Two copies of one item without ids (no vault holds such an item): the
/// backstop converts both, so the dropped password is recorded and the result has ids.
#[test]
fn two_copies_without_ids_are_converted_before_they_merge() {
    let (v, id, pass, _) = five();
    let mut x = v.items[&id].clone();
    // Every id off, as no file and no write leaves an item.
    for field in &mut x.fields {
        (field.rev, field.prior) = (None, Vec::new());
    }
    x.history.iter_mut().for_each(|entry| entry.rev = None);
    x.removed_history_ids.clear();
    let mut y = x.clone();
    let at = y.modified_at + 10;
    let field = y.fields.iter_mut().find(|f| f.id == pass).unwrap();
    field.value = secret("never seen before");
    field.modified_at = at;
    y.modified_at = at;
    let old = x.field_by_id(pass).unwrap().value.expose_secret().clone();
    assert!(!x.history.iter().any(|h| *h.value.expose_secret() == old));
    for m in [merge_items(&x, &y), merge_items(&y, &x)] {
        assert!(lineage::has_ids(&m), "the merged item lacks ids");
        let kept = m.field_by_id(pass).unwrap().value.expose_secret() == "never seen before";
        let recorded = m.history.iter().any(|h| *h.value.expose_secret() == old);
        assert!(kept && recorded, "the dropped value is recorded nowhere");
    }
}

/// Q3, proved by a run: what `merge_from` does between two vaults at 5 where the removed
/// lines refused across versions. (a) different keys at EQUAL epochs: no refusal, the later
/// stamp wins with its key, in both directions. (b) a peer at a LOWER epoch with a later
/// stamp: nothing of its header. (c) a peer at a HIGHER epoch with an earlier stamp: adopted
/// with its key.
#[test]
fn no_refusal_between_two_vaults_at_5() {
    // (a)
    let (mut a, mut b) = (device(0xA), device(0xB));
    a.rotate_vault_key(&pw(), 20_000).unwrap();
    b.rotate_vault_key(&pw(), 30_000).unwrap();
    assert!(a.key_epoch() == b.key_epoch() && a.local_state_tag() != b.local_state_tag());
    let later = b.local_state_tag();
    assert!(a.merge_from(&b).unwrap().header_updated && a.local_state_tag() == later);
    let (mut a, mut b) = (device(0xA), device(0xB));
    a.rotate_vault_key(&pw(), 20_000).unwrap();
    b.rotate_vault_key(&pw(), 30_000).unwrap();
    let later = b.local_state_tag();
    assert!(!b.merge_from(&a).unwrap().header_updated && b.local_state_tag() == later);
    // (b) and (c)
    let (mut rotated, mut stale) = (device(0xA), device(0xB));
    rotated.rotate_vault_key(&pw(), 20_000).unwrap();
    stale
        .change_password(&pw(), &secret("new"), KdfParams::for_tests(), 90_000)
        .unwrap();
    let key = rotated.local_state_tag();
    let mut r = rotated;
    assert!(!r.merge_from(&stale).unwrap().header_updated && r.local_state_tag() == key);
    assert!(stale.merge_from(&r).unwrap().header_updated && stale.local_state_tag() == key);
    assert!(stale.key_epoch() == 1);
}

/// Aimed at M30 / M31: a stripped shell only the backup holds is carried over with the
/// backup's stamps; its record-level keys come along under the same key and never under
/// another one.
#[test]
fn a_backup_only_shell_brings_its_record_keys_only_under_the_same_key() {
    let text = |s: &str| ciborium::Value::Text(s.into());
    let (mut same, mut other, mut backup) = (device(0xA), device(0xA), device(0xB));
    let shell = backup.insert(Item::new("gone", Uuid::nil(), 20_000), 20_000);
    backup.delete(shell, 21_000).unwrap();
    backup.delete_permanently(shell, 22_000).unwrap();
    let held = &backup.items[&shell];
    assert!(held.is_deleted() && !held.is_trashed());
    backup
        .record_extras
        .insert(shell, vec![(text("k"), text("v"))]);
    other.rotate_vault_key(&pw(), 30_000).unwrap();
    same.restore_content_from(&backup, RestoreSource::SameKey, 40_000)
        .unwrap();
    other
        .restore_content_from(&backup, RestoreSource::OtherKey, 40_000)
        .unwrap();
    assert!(same.items.contains_key(&shell) && other.items.contains_key(&shell));
    assert!(
        same.record_extras.contains_key(&shell),
        "same key: keys not carried"
    );
    assert!(
        !other.record_extras.contains_key(&shell),
        "other key: keys taken"
    );
}
