//! Record-level unknown keys in a merge and an upgrade (bug hunt 2026-11-27 N10, its
//! security review, and the owner decision of the same day; 01 §4 and §9, 03 §5).
//!
//! The plaintext unknown keys of an `ItemRecord` carry no stamp. Between two version 3
//! vaults (the manifest vouches for them) they travel whole with the item winner, like the
//! unknown keys inside the item, and are part of the "equal to ours / equal to theirs"
//! comparison that decides the restamp (02 guarantee 6). Below version 3 nothing
//! authenticates them, so no version 3 manifest may ever vouch for a key a pre-3 file
//! carried. Since 2026-11-28 (security review L-26/L-27) that holds at the earliest point:
//! an unlock of a file below version 3 drops them, so an open pre-3 vault holds none, a
//! plain save writes none and a merge is never offered any. The merge gate ("a peer below
//! 3: its keys are not read") and the drop in `upgrade_format` remain behind it; the tests
//! of the gate below now show the same outcomes with the key gone one step earlier, and
//! the gate itself is exercised on a hand-built peer in `vault.rs`'s unit tests.
//!
//! `file_with_record_keys` plants keys: a plain edit below version 3, the work of a newer
//! writer holding the vault key from 3 on. `with_record_keys` reopens that file.

mod common;

use common::*;
use vault_core::format::VaultFile;
use vault_core::{FORMAT_VERSION, MergeReport, TamperKind, UnlockedVault, Uuid, VaultError};

/// `v3-meta` upgraded to 5 (`tests/fixtures_v5.rs`): its item record carries one bound key.
const V5_FROM_V3_META: &[u8] = include_bytes!("fixtures/v5-from-v3-meta.vault");

fn dev_o() -> Uuid {
    Uuid::from_u128(0x0A)
}

fn dev_t() -> Uuid {
    Uuid::from_u128(0x0B)
}

/// [`base`] at 5: a vault created at 5 (`new_vault`), written by device O with the same
/// login at the same stamp. The tests of the rules format 5 inherits from 3 run on this
/// one since 2026-12-22 (removal of formats 1 to 4, package 4a); until then they ran on
/// [`base`] moved to 5 by `upgrade_format` ([`v3`]).
fn base5() -> (UnlockedVault, Uuid, u64) {
    let mut v = new_vault();
    v.set_device_id(dev_o());
    let id = v.insert(sample_item(1, 1_000), 1_000);
    let stamp = v.get(id).unwrap().modified_at;
    assert_eq!(version(&v), 5);
    (v, id, stamp)
}

/// [`v3`] without the upgrade: `base` (at 5) opened as `device` with `keys` on the record
/// of `id`, written by a (test-side) holder of the vault key, so the manifest vouches for
/// them.
fn v5(base: &UnlockedVault, id: Uuid, keys: &[(&str, u64)], device: Uuid) -> UnlockedVault {
    assert_eq!(version(base), 5);
    with_record_keys(base, id, keys, device)
}

/// The peer as vault-sync sees it: read back from its file.
fn on_disk(v: &UnlockedVault) -> UnlockedVault {
    unlock(&v.serialize()).unwrap()
}

fn keys(pairs: &[(&str, u64)]) -> Vec<(String, u64)> {
    pairs.iter().map(|(k, n)| ((*k).to_owned(), *n)).collect()
}

/// Item records the merge changed (independently upgraded devices differ in their header,
/// so `changed()` would also count the header adoption).
fn items_changed(report: &MergeReport) -> usize {
    report.added + report.updated + report.deleted
}

fn version(v: &UnlockedVault) -> u16 {
    v.header().format_version
}

/// Same items, same stamps, same record-level keys.
fn assert_converged(a: &UnlockedVault, b: &UnlockedVault, id: Uuid) {
    assert_vaults_eq(a, b);
    assert_eq!(record_keys(a, id), record_keys(b, id));
}

// ---------------------------------------------------------------------------------------
// Version 3 peer: the keys travel with the item winner
// ---------------------------------------------------------------------------------------

/// The N10 case: the peer's record wins and carries a key ours lacks. Both files are
/// version 3, so the adopted key is digest-bound in the file we save.
#[test]
fn a_winning_peer_record_brings_its_record_level_key() {
    let (base, id, _) = base5();
    let mut o = v5(&base, id, &[], dev_o());
    let mut t = v5(&base, id, &[("zz_shared", 7)], dev_t());
    t.set_field_named(id, "username", secret("newer"), 2_000)
        .unwrap();
    let file_t = t.serialize();
    assert_eq!(&file_t[4..6], &FORMAT_VERSION.to_be_bytes());
    assert!(record_keys(&o, id).is_empty());

    let report = o.merge_from(&unlock(&file_t).unwrap()).unwrap();
    assert_eq!((report.updated, report.unchanged), (1, 0));
    assert_eq!(
        o.get(id).unwrap().modified_at,
        2_000,
        "theirs' record at a greater stamp is adopted verbatim"
    );
    let expected = keys(&[("zz_shared", 7)]);
    assert_eq!(record_keys(&o, id), expected);

    // The saved file binds the key (01 §4) and opens on both paths.
    let saved = o.serialize();
    let without = rewrite(&saved, |f| f.items[0].extras.clear());
    assert_eq!(
        unlock(&without).unwrap_err(),
        VaultError::Tampered(TamperKind::Item(id))
    );
    let by_password = unlock(&saved).unwrap();
    assert_vaults_eq(&by_password, &o);
    #[cfg(feature = "sync")]
    {
        let by_key = vault_core::LockedVault::parse(&saved)
            .unwrap()
            .unlock_with_key(&o.export_vault_key(), dev_o())
            .unwrap();
        assert_eq!(record_keys(&by_key, id), expected);
    }
    // ... and the key survives a second save.
    let again = unlock(&by_password.serialize()).unwrap();
    assert_eq!(record_keys(&again, id), expected);
    assert!(!o.merge_from(&again).unwrap().changed());
}

/// The mirror: ours wins, the peer holds a different key. Ours is kept, the peer's is
/// dropped with the losing record, and the peer converges on ours when it merges back.
#[test]
fn our_winning_record_keeps_its_key_and_the_peer_converges_on_it() {
    let (base, id, _) = base5();
    let mut o = v5(&base, id, &[("x_ours", 1)], dev_o());
    let mut t = v5(&base, id, &[("x_theirs", 2)], dev_t());
    o.set_field_named(id, "username", secret("newer"), 3_000)
        .unwrap();

    let report = o.merge_from(&on_disk(&t)).unwrap();
    assert_eq!((items_changed(&report), report.unchanged), (0, 1));
    assert_eq!(record_keys(&o, id), keys(&[("x_ours", 1)]));

    let report = t.merge_from(&on_disk(&o)).unwrap();
    assert_eq!(report.updated, 1);
    assert_eq!(t.get(id).unwrap().modified_at, 3_000);
    assert_eq!(record_keys(&t, id), keys(&[("x_ours", 1)]));
    assert_converged(&o, &t, id);
    assert!(!o.merge_from(&on_disk(&t)).unwrap().changed());
    assert!(!t.merge_from(&on_disk(&o)).unwrap().changed());
}

/// Two copies of the same item that differ in nothing but the record-level keys.
#[test]
fn a_record_level_key_difference_alone_is_a_change_stamped_by_the_symmetric_rule() {
    let (base, id, stamp) = base5();

    // Equal stamps: the items tie completely, the greater canonical bytes of the keys win
    // on both sides. They are two different records at one stamp, so at format 5 BOTH
    // sides stamp the result `max + 1` (design §4 "Restamp"): the two directions end on
    // the same record and rest.
    let mut o = v5(&base, id, &[("x", 1)], dev_o());
    let mut t = v5(&base, id, &[("x", 2)], dev_t());
    let (o_before, t_before) = (on_disk(&o), on_disk(&t));
    for (ours, theirs) in [(&mut t, &o_before), (&mut o, &t_before)] {
        let report = ours.merge_from(theirs).unwrap();
        assert_eq!((report.updated, report.unchanged), (1, 0));
        assert_eq!(ours.get(id).unwrap().modified_at, stamp + 1);
        assert_eq!(record_keys(ours, id), keys(&[("x", 2)]));
    }
    assert_converged(&o, &t, id);
    assert!(!o.merge_from(&on_disk(&t)).unwrap().changed());
    assert!(!t.merge_from(&on_disk(&o)).unwrap().changed());

    // Theirs at a strictly greater stamp (a content-free restamp): the stamp decides, not
    // the bytes, and theirs' record is adopted verbatim with its keys.
    let mut o = v5(&base, id, &[("x", 9)], dev_o());
    let mut t = v5(&base, id, &[("x", 2)], dev_t());
    t.update(id, 2_000, |_| {}).unwrap();
    let report = o.merge_from(&on_disk(&t)).unwrap();
    assert_eq!((report.updated, report.unchanged), (1, 0));
    assert_eq!(o.get(id).unwrap().modified_at, 2_000);
    assert_eq!(record_keys(&o, id), keys(&[("x", 2)]));
    assert_converged(&o, &t, id);

    // A true field-level merge: a record neither side wrote, stamped past both on both
    // sides, with the keys of the item winner (the later edit).
    let mut o = v5(&base, id, &[("a", 1)], dev_o());
    let mut t = v5(&base, id, &[("b", 2)], dev_t());
    o.set_field_named(id, "username", secret("o-user"), 2_000)
        .unwrap();
    t.set_field_named(id, "url", secret("https://t.example"), 3_000)
        .unwrap();
    let (o_before, t_before) = (on_disk(&o), on_disk(&t));
    assert_eq!(o.merge_from(&t_before).unwrap().updated, 1);
    assert_eq!(t.merge_from(&o_before).unwrap().updated, 1);
    assert_eq!(o.get(id).unwrap().modified_at, 3_001);
    assert_eq!(record_keys(&o, id), keys(&[("b", 2)]));
    assert_converged(&o, &t, id);
    assert!(!o.merge_from(&on_disk(&t)).unwrap().changed());
}

/// With a tombstone involved one whole item wins; the record-level keys are that side's. A
/// strip drops them (as before), and the stripped tombstone takes them off the peer too.
#[test]
fn record_level_keys_follow_the_tombstone_winner_and_a_strip_removes_them() {
    let (base, id, _) = base5();
    let mut o = v5(&base, id, &[("a", 1)], dev_o());
    let mut t = v5(&base, id, &[("b", 2)], dev_t());
    o.delete(id, 5_000).unwrap();
    assert_eq!(record_keys(&o, id), keys(&[("a", 1)]), "delete keeps them");

    // Tombstone beats the older live copy, on both sides.
    assert_eq!(items_changed(&o.merge_from(&on_disk(&t)).unwrap()), 0);
    assert_eq!(record_keys(&o, id), keys(&[("a", 1)]));
    assert_eq!(t.merge_from(&on_disk(&o)).unwrap().deleted, 1);
    assert_eq!(t.get(id).unwrap().modified_at, 5_000);
    assert_converged(&o, &t, id);

    // Strip on O: its record-level keys go with the content, and T, merging the stripped
    // (newer) tombstone, drops its copy of them as well.
    o.delete_permanently(id, 7_000).unwrap();
    assert!(record_keys(&o, id).is_empty());
    assert_eq!(t.merge_from(&on_disk(&o)).unwrap().updated, 1);
    assert!(record_keys(&t, id).is_empty());
    assert_converged(&o, &t, id);
}

/// (c) Both sides are tombstones with different keys: the newer tombstone's keys win.
#[test]
fn two_tombstones_with_different_keys_converge_on_the_newer_one() {
    let (base, id, _) = base5();
    let mut o = v5(&base, id, &[("a", 1)], dev_o());
    let mut t = v5(&base, id, &[("b", 2)], dev_t());
    o.delete(id, 2_000).unwrap();
    t.delete(id, 3_000).unwrap();
    let (o_before, t_before) = (on_disk(&o), on_disk(&t));
    assert_eq!(items_changed(&t.merge_from(&o_before).unwrap()), 0);
    let report = o.merge_from(&t_before).unwrap();
    assert_eq!((report.updated, report.deleted), (1, 0));
    assert_eq!(o.get(id).unwrap().modified_at, 3_000, "adopted verbatim");
    assert_eq!(record_keys(&o, id), keys(&[("b", 2)]));
    assert_converged(&o, &t, id);
}

/// (d) A later edit resurrects the item over the peer's stripped tombstone (which has a
/// higher stamp and no keys): the live side is the item winner, so its keys survive on
/// both sides, under a stamp past both inputs.
#[test]
fn resurrection_over_a_stripped_tombstone_keeps_the_live_side_keys() {
    let (base, id, _) = base5();
    let mut o = v5(&base, id, &[("a", 1)], dev_o());
    let mut t = v5(&base, id, &[("b", 2)], dev_t());
    o.set_field_named(id, "username", secret("later"), 10_000)
        .unwrap();
    t.delete(id, 5_000).unwrap();
    t.delete_permanently(id, 20_000).unwrap();
    assert!(record_keys(&t, id).is_empty());
    let (o_before, t_before) = (on_disk(&o), on_disk(&t));
    assert_eq!(o.merge_from(&t_before).unwrap().updated, 1);
    assert_eq!(t.merge_from(&o_before).unwrap().updated, 1);
    for v in [&o, &t] {
        let item = v.get(id).unwrap();
        assert!(!item.is_deleted());
        assert_eq!(item.modified_at, 20_001);
        assert_eq!(record_keys(v, id), keys(&[("a", 1)]));
    }
    assert_converged(&o, &t, id);
}

/// (e) A `created_at` carry together with a keys difference: T's copy has the earlier
/// creation time and other keys at the base stamp, O's copy was restamped later. O is the
/// item winner, so O's keys stay; the minimum `created_at` is carried, which makes a
/// record neither side wrote and stamps it past both, identically on both sides.
#[test]
fn a_created_at_carry_with_a_keys_difference_converges_on_the_winner_keys() {
    let (base, id, stamp) = base5();
    // T's copy: the base record re-inserted into an emptied twin with `created_at = 0`.
    let mut twin = with_record_keys(&base, id, &[], dev_o());
    let mut copy = twin.get(id).unwrap().clone();
    assert!(copy.created_at > Some(0));
    copy.created_at = Some(0);
    twin.delete(id, stamp).unwrap();
    twin.purge_tombstones_older_than(u64::MAX);
    twin.set_device_id(copy.device_id);
    twin.insert(copy, stamp);
    assert_eq!(twin.get(id).unwrap().modified_at, stamp);
    let mut t = v5(&twin, id, &[("x", 2)], dev_t());
    let mut o = v5(&base, id, &[("x", 9)], dev_o());
    o.update(id, 8_000, |_| {}).unwrap();

    let (o_before, t_before) = (on_disk(&o), on_disk(&t));
    assert_eq!(o.merge_from(&t_before).unwrap().updated, 1);
    assert_eq!(t.merge_from(&o_before).unwrap().updated, 1);
    for v in [&o, &t] {
        let item = v.get(id).unwrap();
        assert_eq!((item.created_at, item.modified_at), (Some(0), 8_001));
        assert_eq!(record_keys(v, id), keys(&[("x", 9)]));
    }
    assert_converged(&o, &t, id);
    assert_eq!(items_changed(&o.merge_from(&on_disk(&t)).unwrap()), 0);
}

/// (g) Two version 3 files that share `(id, stamp)` and differ only in the record-level
/// keys: the manifest entry's digest tells the two records apart, in both directions.
///
/// Runs on genuine version 3 files (the `v3-basic` fixture) since 2026-11-30. Under
/// version 4 the same splice is caught one step earlier and reported as
/// `Tampered(Manifest)`: the two records differ in their nonce and ciphertext as well, and
/// the entry's `record_hash` is compared before the digest of the keys (01 §4). Changing
/// the keys of a record *in place* is `Tampered(Item(id))` under both.
#[test]
fn splicing_a_record_with_other_keys_at_the_same_pair_is_tampered_item() {
    let (base, id, _) = base5();
    let o = v5(&base, id, &[("x", 1)], dev_o());
    let t = v5(&base, id, &[("x", 2)], dev_t());
    let (file_o, file_t) = (o.serialize(), t.serialize());
    assert_eq!(&file_o[4..6], &FORMAT_VERSION.to_be_bytes());
    for (file, donor) in [(&file_o, &file_t), (&file_t, &file_o)] {
        assert_eq!(
            unlock(&splice(file, donor, id)).unwrap_err(),
            VaultError::Tampered(TamperKind::Manifest),
            "version 4: another record under the same pair"
        );
        // The keys alone, on the record the manifest hashed: still the item.
        let donor_keys = VaultFile::parse(donor).unwrap().items[0].extras.clone();
        let in_place = rewrite(file, |f| f.items[0].extras = donor_keys);
        assert_eq!(
            unlock(&in_place).unwrap_err(),
            VaultError::Tampered(TamperKind::Item(id))
        );
    }
}

// ---------------------------------------------------------------------------------------
// Self-merge
// ---------------------------------------------------------------------------------------

/// Merging a vault with its own copy changes nothing, record-level keys included. The two
/// fixtures that carry such a key still open; the one at 5 still writes it, the
/// version 1 one no longer does (dropped at unlock, 2026-11-28). (The file at 5 is
/// `v5-from-v3-meta` since 2026-12-22; until then it was `v3-meta` itself.)
#[test]
fn self_merge_is_a_no_op_with_record_level_keys() {
    for (name, bytes) in [("v5-from-v3-meta", V5_FROM_V3_META)] {
        let committed = VaultFile::parse(bytes).unwrap();
        assert!(
            committed.items.iter().any(|r| !r.extras.is_empty()),
            "{name}: the fixture carries a record-level key"
        );
        let mut v = unlock(bytes).unwrap();
        v.set_device_id(device());
        let before = VaultFile::parse(&v.serialize()).unwrap();
        let bound = committed.header.format_version >= 3;
        assert_eq!(
            before.items.iter().any(|r| !r.extras.is_empty()),
            bound,
            "{name}: a save writes the key iff the file's version binds it"
        );
        let report = v.merge_from(&unlock(bytes).unwrap()).unwrap();
        assert!(!report.changed(), "{name}");
        assert_eq!(report.unchanged, before.items.len(), "{name}");
        let saved = v.serialize();
        let after = VaultFile::parse(&saved).unwrap();
        for (b, a) in before.items.iter().zip(&after.items) {
            assert_eq!(
                (b.id, b.modified_at, &b.extras),
                (a.id, a.modified_at, &a.extras),
                "{name}"
            );
        }
        assert!(unlock(&saved).is_ok(), "{name}");
    }
}
