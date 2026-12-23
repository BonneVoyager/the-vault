//! `key_epoch` (01 §2, 03 §5 "Key epoch"; owner decision 2026-11-30): the header of a
//! version 4 file counts how often the vault key has been replaced, and the header merge
//! ranks that count right after the format version, so a rotation is a ratchet.
//!
//! - Version 4 only: read and written only there, absent reads as 0, 0 is written as
//!   absent. Below 4 a header key of that name is an unknown key like any other (dropped
//!   at unlock below 3, preserved and digest-bound at 3), never interpreted.
//! - Every rotation adds 1, saturating, and a rotation of a vault below version 4 moves
//!   it to version 4 first, so every rotation this build makes is counted; nothing else
//!   moves the epoch (not a password change, a slot change, or an upgrade, which starts
//!   at 0).
//! - It is part of the header the version 4 manifest binds.
//!
//! The merge side (a pre-rotation header never wins again) is in
//! `rotate_with_password.rs` next to the version 3 test it mirrors; concurrent rotations
//! and saturation are here.

mod common;

use ciborium::Value;
use common::*;
use vault_core::format::VaultFile;
use vault_core::{
    KdfParams, LockedVault, SecretString, SecretVec, TamperKind, UnlockedVault, Uuid, VaultError,
};

const T_NOW: u64 = 1_800_000_000_000;

fn dev_b() -> Uuid {
    Uuid::from_u128(0x0B)
}

fn other_pw() -> SecretString {
    secret("another password entirely")
}

fn fresh_kdf(salt: u8) -> KdfParams {
    let mut kdf = KdfParams::for_tests();
    kdf.salt = [salt; 32];
    kdf
}

fn kek() -> SecretVec<u8> {
    SecretVec::new(vec![0x3C; 32])
}

fn manifest() -> VaultError {
    VaultError::Tampered(TamperKind::Manifest)
}

fn unlock_with(bytes: &[u8], password: &SecretString) -> Result<UnlockedVault, VaultError> {
    LockedVault::parse(bytes)?.unlock(password)
}

/// The `key_epoch` entry of the header as it lies in the file (decoded with `ciborium`
/// directly, not through the crate's header reader).
fn raw_epoch(bytes: &[u8]) -> Option<Value> {
    RawFile::read(bytes)
        .header
        .into_iter()
        .find(|(k, _)| k.as_text() == Some("key_epoch"))
        .map(|(_, v)| v)
}

fn int(n: u64) -> Value {
    Value::Integer(n.into())
}

fn epoch_key(n: u64) -> (Value, Value) {
    (Value::Text("key_epoch".into()), int(n))
}

/// Every unlock path agrees on the error (password, and the vault key with `sync`).
fn assert_refused(bytes: &[u8], holder: &UnlockedVault, expected: VaultError, what: &str) {
    assert_eq!(unlock(bytes).unwrap_err(), expected, "{what}: password");
    #[cfg(feature = "sync")]
    assert_eq!(
        LockedVault::parse(bytes)
            .and_then(|l| l.unlock_with_key(&holder.export_vault_key(), device()))
            .unwrap_err(),
        expected,
        "{what}: key"
    );
    let _ = holder;
}

#[test]
fn a_new_vault_is_at_epoch_0_and_writes_no_key() {
    let mut v = new_vault();
    populate(&mut v, 1);
    assert_eq!(v.header().format_version, vault_core::FORMAT_VERSION);
    assert_eq!(v.key_epoch(), 0);
    let bytes = v.serialize();
    assert_eq!(raw_epoch(&bytes), None, "0 is written as absent");
    let reopened = unlock(&bytes).unwrap();
    assert_eq!(reopened.key_epoch(), 0);
    assert_eq!(reopened.header(), v.header());
    // The committed files at 5 since 2026-12-22 (removal of formats 1 to 4, package 4b):
    // made at 5, and the two version 4 fixtures upgraded.
    for fixture in [
        &include_bytes!("fixtures/v5-basic.vault")[..],
        include_bytes!("fixtures/v5-meta.vault"),
        include_bytes!("fixtures/v5-from-v4-basic.vault"),
        include_bytes!("fixtures/v5-from-v4-meta.vault"),
    ] {
        assert_eq!(raw_epoch(fixture), None);
        assert_eq!(unlock(fixture).unwrap().key_epoch(), 0);
    }
}

#[test]
fn every_rotation_adds_one_and_nothing_else_moves_the_epoch() {
    let mut v = new_vault();
    populate(&mut v, 2);
    let saved_epoch = |v: &UnlockedVault, password: &SecretString| {
        let bytes = v.serialize();
        let reopened = unlock_with(&bytes, password).expect("the current password opens");
        assert_eq!(reopened.header(), v.header(), "the header survives a save");
        #[cfg(feature = "sync")]
        assert_eq!(
            LockedVault::parse(&bytes)
                .unwrap()
                .unlock_with_key(&v.export_vault_key(), device())
                .unwrap()
                .key_epoch(),
            reopened.key_epoch(),
            "key path"
        );
        (reopened.key_epoch(), raw_epoch(&bytes))
    };

    // What is not a rotation: a password change, slot changes, and a rotation that fails.
    v.change_password(&pw(), &other_pw(), fresh_kdf(1), T_NOW)
        .unwrap();
    let slot = v.add_enclave_slot(&kek(), T_NOW + 1);
    v.remove_slot(slot, T_NOW + 2).unwrap();
    assert_eq!(
        v.rotate_vault_key(&pw(), T_NOW + 4).unwrap_err(),
        VaultError::WrongPassword
    );
    assert!(
        v.change_password_and_rotate(&other_pw(), &pw(), fresh_kdf(1), T_NOW + 5)
            .is_err(),
        "stale salt"
    );
    assert!(
        v.replace_attachment_refs_and_rotate(&[], &other_pw(), Some(&pw()), None, T_NOW + 6)
            .is_err(),
        "a new password without kdf params"
    );
    assert_eq!(v.key_epoch(), 0);
    assert_eq!(saved_epoch(&v, &other_pw()), (0, None));

    // The three rotation entry points, in each of their forms.
    v.rotate_vault_key(&other_pw(), T_NOW + 10).unwrap();
    assert_eq!(v.key_epoch(), 1);
    assert_eq!(saved_epoch(&v, &other_pw()), (1, Some(int(1))));

    v.change_password_and_rotate(&other_pw(), &pw(), fresh_kdf(2), T_NOW + 11)
        .unwrap();
    assert_eq!(saved_epoch(&v, &pw()), (2, Some(int(2))));

    v.replace_attachment_refs_and_rotate(&[], &pw(), None, None, T_NOW + 12)
        .unwrap();
    assert_eq!(saved_epoch(&v, &pw()), (3, Some(int(3))));

    v.replace_attachment_refs_and_rotate(
        &[],
        &pw(),
        Some(&other_pw()),
        Some(fresh_kdf(3)),
        T_NOW + 13,
    )
    .unwrap();
    assert_eq!(saved_epoch(&v, &other_pw()), (4, Some(int(4))));

    // And again nothing else: a password change and a slot change after rotations.
    v.change_password(&other_pw(), &pw(), fresh_kdf(4), T_NOW + 14)
        .unwrap();
    v.add_enclave_slot(&kek(), T_NOW + 15);
    assert_eq!(saved_epoch(&v, &pw()), (4, Some(int(4))));
    // A merge with its own copy changes nothing.
    let copy = unlock(&v.serialize()).unwrap();
    assert!(!v.merge_from(&copy).unwrap().changed());
    assert_eq!(v.key_epoch(), 4);
}

/// The epoch is part of the header, and the version 4 manifest binds the whole header:
/// raising, lowering, removing or adding it in the file is `Tampered(Manifest)` on every
/// unlock path. The slot does not notice (its AAD does not cover the epoch), which is why
/// the password path gets as far as the manifest.
#[test]
fn the_epoch_is_bound_by_the_v4_header_digest() {
    let mut rotated = new_vault();
    populate(&mut rotated, 2);
    rotated.rotate_vault_key(&pw(), T_NOW).unwrap();
    rotated.rotate_vault_key(&pw(), T_NOW + 1).unwrap();
    let bytes = rotated.serialize();
    assert_eq!(raw_epoch(&bytes), Some(int(2)));
    for edit in [3, 1, 0, u64::MAX] {
        let tampered = rewrite(&bytes, |f| f.header.key_epoch = edit);
        let expected = (edit != 0).then(|| int(edit));
        assert_eq!(raw_epoch(&tampered), expected, "the edit is in the file");
        assert_refused(&tampered, &rotated, manifest(), &format!("2 -> {edit}"));
    }

    let mut fresh = new_vault();
    populate(&mut fresh, 2);
    let bytes = fresh.serialize();
    for edit in [1, 7, u64::MAX] {
        let tampered = rewrite(&bytes, |f| f.header.key_epoch = edit);
        assert_eq!(raw_epoch(&tampered), Some(int(edit)));
        assert_refused(&tampered, &fresh, manifest(), &format!("0 -> {edit}"));
    }
}

/// In a version 4 header the key is a `u64` greater than 0 or it is not there. Absence is
/// the only spelling of 0 (01 §2 "writers omit it while it is 0", read strictly): an
/// explicit 0 would be a second spelling of the same header, which the digest of the
/// re-encoded header could not tell apart. Anything that is not a `u64`, and a second
/// `key_epoch` key, is `Malformed` like for every known header key.
#[test]
fn a_v4_header_spells_epoch_0_only_as_absent() {
    let mut v = new_vault();
    populate(&mut v, 1);
    let at_0 = v.serialize();
    v.rotate_vault_key(&pw(), T_NOW).unwrap();
    let at_1 = v.serialize();
    let key = || Value::Text("key_epoch".into());
    let bad = [
        ("explicit 0", int(0)),
        ("null", Value::Null),
        ("text", Value::Text("1".into())),
        ("negative", Value::Integer((-1).into())),
        ("bytes", Value::Bytes(vec![1])),
        ("float", Value::Float(1.0)),
    ];
    for (what, value) in bad {
        let planted = plant_raw(&at_0, RawSite::Header, &[(key(), value.clone())]);
        assert!(
            matches!(LockedVault::parse(&planted), Err(VaultError::Malformed(_))),
            "{what} added"
        );
        let replaced = rewrite_raw(&at_1, |header, _| {
            let entry = header.iter_mut().find(|(k, _)| *k == key()).unwrap();
            entry.1 = value;
        });
        assert!(
            matches!(LockedVault::parse(&replaced), Err(VaultError::Malformed(_))),
            "{what} in place of 1"
        );
    }
    let twice = plant_raw(&at_1, RawSite::Header, &[epoch_key(1)]);
    assert!(matches!(
        LockedVault::parse(&twice),
        Err(VaultError::Malformed(m)) if m.contains("duplicate")
    ));
    // A key holder cannot make an explicit 0 acceptable either.
    let sealed = RawFile::read(&plant_raw(&at_0, RawSite::Header, &[epoch_key(0)]))
        .sealed_spelled(&manifest_key(&at_0), 1);
    assert_eq!(sealed, None, "does not parse, so there is nothing to seal");
}

/// From version 4 on the name belongs to the known key, also while the epoch is 0 and the
/// key is not written: an unknown header entry of that name (the only way to hold one is
/// `header_extras_mut`) is never emitted, so it cannot be read back as an epoch.
#[test]
fn an_unknown_entry_named_key_epoch_is_never_written_in_a_v4_header() {
    let mut v = new_vault();
    populate(&mut v, 1);
    v.header_extras_mut().push(epoch_key(5));
    v.header_extras_mut()
        .push((Value::Text("x_other".into()), int(1)));
    let bytes = v.serialize();
    assert_eq!(raw_epoch(&bytes), None);
    let reopened = unlock(&bytes).unwrap();
    assert_eq!(reopened.key_epoch(), 0);
    assert_eq!(
        reopened.header().extras,
        vec![(Value::Text("x_other".into()), int(1))],
        "other unknown keys are written as ever"
    );

    v.rotate_vault_key(&pw(), T_NOW).unwrap();
    let bytes = v.serialize();
    assert_eq!(raw_epoch(&bytes), Some(int(1)), "the count, not the entry");
    assert_eq!(unlock(&bytes).unwrap().key_epoch(), 1);
}

/// Two devices rotate without having seen each other. Both reach epoch 1, so the epoch
/// does not decide and the tuple falls through to the stamp, then the device id (03 §5):
/// one header and one key win, on both devices, whichever merges first.
#[test]
fn two_concurrent_rotations_converge_on_one_key() {
    // (A's rotation stamp, B's): B later, A later, and an exact tie (B's device id,
    // `0x0B..`, is below A's `0xD0..`, so A wins that one).
    for (at_a, at_b, winner) in [
        (T_NOW, T_NOW + 10, "B"),
        (T_NOW + 10, T_NOW, "A"),
        (T_NOW, T_NOW, "A"),
    ] {
        let ctx = format!("A at {at_a}, B at {at_b}");
        let mut a = new_vault();
        populate(&mut a, 2);
        let mut b = unlock(&a.serialize()).unwrap();
        b.set_device_id(dev_b());
        // A changes the password as it rotates, B keeps it.
        a.change_password_and_rotate(&pw(), &other_pw(), fresh_kdf(1), at_a)
            .unwrap();
        b.rotate_vault_key(&pw(), at_b).unwrap();
        assert_eq!((a.key_epoch(), b.key_epoch()), (1, 1));
        let (a_file, b_file) = (a.serialize(), b.serialize());
        let (winning, good, bad) = match winner {
            "A" => (a.header().clone(), other_pw(), pw()),
            _ => (b.header().clone(), pw(), other_pw()),
        };

        let from_b = unlock_with(&b_file, &pw()).unwrap();
        let from_a = unlock_with(&a_file, &other_pw()).unwrap();
        let report_a = a.merge_from(&from_b).unwrap();
        let report_b = b.merge_from(&from_a).unwrap();
        assert_eq!(report_a.header_updated, winner == "B", "{ctx}");
        assert_eq!(report_b.header_updated, winner == "A", "{ctx}");
        for (who, v) in [("A", &a), ("B", &b)] {
            assert_eq!(v.header(), &winning, "{ctx}: {who}");
            assert_eq!(v.key_epoch(), 1, "{ctx}: {who}");
            let saved = v.serialize();
            assert!(unlock_with(&saved, &good).is_ok(), "{ctx}: {who}");
            assert_eq!(
                unlock_with(&saved, &bad).unwrap_err(),
                VaultError::WrongPassword,
                "{ctx}: {who}"
            );
        }
        // One key: each side's records authenticate under the other's (the manifest of the
        // file they are put into is what refuses them, not their own tags).
        let records = VaultFile::parse(&b.serialize()).unwrap().items;
        let swapped = rewrite(&a.serialize(), |f| f.items = records);
        assert_eq!(unlock_with(&swapped, &good).unwrap_err(), manifest());
        assert!(!a.merge_from(&b).unwrap().changed(), "{ctx}");
        assert!(!b.merge_from(&a).unwrap().changed(), "{ctx}");
    }
}

/// More rotations beat a later stamp: epoch 2 against epoch 1 wins on both sides although
/// the epoch 1 header was stamped long after.
#[test]
fn the_greater_epoch_wins_whatever_the_stamps() {
    let mut a = new_vault();
    populate(&mut a, 1);
    let mut b = unlock(&a.serialize()).unwrap();
    b.set_device_id(dev_b());
    a.rotate_vault_key(&pw(), T_NOW).unwrap();
    a.rotate_vault_key(&pw(), T_NOW + 1).unwrap();
    b.change_password_and_rotate(&pw(), &other_pw(), fresh_kdf(1), T_NOW + 1_000_000)
        .unwrap();
    assert_eq!((a.key_epoch(), b.key_epoch()), (2, 1));
    let winning = a.header().clone();
    let from_b = unlock_with(&b.serialize(), &other_pw()).unwrap();
    assert!(!a.merge_from(&from_b).unwrap().header_updated);
    let from_a = unlock(&a.serialize()).unwrap();
    assert!(b.merge_from(&from_a).unwrap().header_updated);
    assert_eq!((a.header(), b.header()), (&winning, &winning));
    assert_eq!(b.key_epoch(), 2);
    assert!(unlock(&b.serialize()).is_ok());
    assert_eq!(
        unlock_with(&b.serialize(), &other_pw()).unwrap_err(),
        VaultError::WrongPassword
    );
}

/// The epoch saturates at `u64::MAX`: a rotation there keeps it (no wrap to 0, which would
/// hand every older header the win, and no panic), and two headers at the maximum fall
/// through to the stamp like any two headers of one epoch. The starting file is written by
/// a holder of the vault key on the test side (nobody rotates 2^64 times).
#[test]
fn the_epoch_saturates_at_u64_max() {
    let mut v = new_vault();
    populate(&mut v, 1);
    let almost = rewrite_with_key(&v.serialize(), |f| f.header.key_epoch = u64::MAX - 1);
    assert_eq!(raw_epoch(&almost), Some(int(u64::MAX - 1)));
    let mut a = unlock(&almost).unwrap();
    a.set_device_id(device());
    assert_eq!(a.key_epoch(), u64::MAX - 1);
    let mut b = unlock(&almost).unwrap();
    b.set_device_id(dev_b());

    a.rotate_vault_key(&pw(), T_NOW).unwrap();
    assert_eq!(a.key_epoch(), u64::MAX);
    let at_max = a.serialize();
    assert_eq!(raw_epoch(&at_max), Some(int(u64::MAX)));
    assert_eq!(unlock(&at_max).unwrap().key_epoch(), u64::MAX);
    // `u64::MAX - 1` with a far later stamp still loses to `u64::MAX`.
    b.add_enclave_slot(&kek(), T_NOW + 1_000_000);
    assert!(!a.merge_from(&b).unwrap().header_updated);

    // One more rotation on each of two copies: both stay at the maximum, and the later
    // stamp decides between them.
    let mut c = unlock(&at_max).unwrap();
    c.set_device_id(dev_b());
    a.rotate_vault_key(&pw(), T_NOW + 10).unwrap();
    c.rotate_vault_key(&pw(), T_NOW + 20).unwrap();
    assert_eq!((a.key_epoch(), c.key_epoch()), (u64::MAX, u64::MAX));
    let later = c.header().clone();
    assert!(a.merge_from(&c).unwrap().header_updated);
    assert_eq!(a.header(), &later);
    assert!(unlock(&a.serialize()).is_ok());
    assert_eq!(unlock(&a.serialize()).unwrap().key_epoch(), u64::MAX);
}

/// What the epoch does **not** protect against (03 §5; security review of format 4, W2):
/// someone who holds the old password and a file from before a rotation. They can write
/// that file again with any epoch and any stamp; here both are `u64::MAX`. The epoch is
/// authenticated only by the key of the file it is in, so the minted header verifies under
/// the OLD key, and each side does this:
///
/// - The rotated device (new key, new password) cannot open the file with anything it
///   holds, on either path, so it never merges it on its own.
/// - If a user unlocks the minted file there with the OLD password and it is merged, the
///   device adopts it: the rotation is undone.
/// - A device still on the old key opens the minted file with its cached key and adopts
///   the header silently. From then on it refuses the genuine rotated header, whose epoch
///   is lower.
/// - Saturation: after that nothing advances. A new rotation keeps epoch `u64::MAX` and
///   stamp `u64::MAX` (both saturate), so the rotated header and the minted one tie on
///   both, and the device id, then the slot-set bytes, decide: a minted file carrying the
///   greatest device id wins again, one carrying a lower id than the rotating device loses.
///
/// Pinned as the documented limit of the rule: it settles what honest devices do; it is
/// not revocation.
#[test]
fn a_minted_epoch_from_the_old_key_wins_wherever_the_old_credentials_open_it() {
    let mut a = new_vault();
    populate(&mut a, 2);
    let old_file = a.serialize();
    let mut b = unlock(&old_file).unwrap();
    b.set_device_id(dev_b());
    a.change_password_and_rotate(&pw(), &other_pw(), fresh_kdf(1), T_NOW)
        .unwrap();
    assert_eq!(a.key_epoch(), 1);
    let rotated_file = a.serialize();

    // The attacker's file: the old one, sealed again under the old key (which the old
    // password yields), at the greatest epoch and stamp.
    let mint = |device_id: Uuid| {
        rewrite_with_key(&old_file, |f| {
            f.header.key_epoch = u64::MAX;
            f.header.slots_modified_at = Some(u64::MAX);
            f.header.slots_device_id = Some(device_id);
        })
    };
    let minted = mint(Uuid::from_u128(u128::MAX));
    assert_eq!(raw_epoch(&minted), Some(int(u64::MAX)));

    // The rotated device: nothing it holds opens the minted file.
    assert_eq!(
        unlock_with(&minted, &other_pw()).unwrap_err(),
        VaultError::WrongPassword
    );
    #[cfg(feature = "sync")]
    assert_eq!(
        LockedVault::parse(&minted)
            .unwrap()
            .unlock_with_key(&a.export_vault_key(), device())
            .unwrap_err(),
        VaultError::WrongPassword
    );

    // The stale device: its cached key opens it, and the merge adopts the header (same
    // key, so nothing else changes). The genuine rotated header then loses there.
    #[cfg(feature = "sync")]
    assert!(
        LockedVault::parse(&minted)
            .unwrap()
            .unlock_with_key(&b.export_vault_key(), dev_b())
            .is_ok()
    );
    let from_minted = unlock(&minted).unwrap();
    assert!(b.merge_from(&from_minted).unwrap().header_updated);
    assert_eq!(b.key_epoch(), u64::MAX);
    let genuine = unlock_with(&rotated_file, &other_pw()).unwrap();
    assert!(!b.merge_from(&genuine).unwrap().header_updated);
    assert!(unlock(&b.serialize()).is_ok(), "B stays on the old key");

    // The rotated device, once the minted file is unlocked there with the OLD password
    // and merged: the rotation is undone.
    assert!(a.merge_from(&from_minted).unwrap().header_updated);
    assert_eq!(a.key_epoch(), u64::MAX);
    let undone = a.serialize();
    assert!(unlock(&undone).is_ok(), "the old password opens A's save");
    assert_eq!(
        unlock_with(&undone, &other_pw()).unwrap_err(),
        VaultError::WrongPassword
    );

    // Saturation. A rotates again: neither the epoch nor the stamp can move.
    a.change_password_and_rotate(&pw(), &other_pw(), fresh_kdf(2), T_NOW + 100)
        .unwrap();
    assert_eq!(a.key_epoch(), u64::MAX);
    assert_eq!(a.header().slots_modified_at, Some(u64::MAX));
    assert_eq!(a.header().slots_device_id, Some(device()));
    let again = a.header().clone();
    // The device id decides. A minted file with a lower one than A's loses ...
    let lower = unlock(&mint(Uuid::from_u128(1))).unwrap();
    assert!(!a.merge_from(&lower).unwrap().header_updated);
    assert_eq!(a.header(), &again);
    assert!(unlock_with(&a.serialize(), &other_pw()).is_ok());
    // ... and the one with the greatest id wins once more.
    assert!(a.merge_from(&from_minted).unwrap().header_updated);
    assert!(unlock(&a.serialize()).is_ok(), "the old password again");
    assert_eq!(
        unlock_with(&a.serialize(), &other_pw()).unwrap_err(),
        VaultError::WrongPassword
    );
}

/// The plaintext header of a locked file is unauthenticated: an epoch anyone wrote into it
/// shows in `LockedVault::header()` and means nothing until an unlock has verified the
/// manifest, which it then fails.
#[test]
fn the_epoch_of_a_locked_file_is_whatever_the_file_says() {
    let mut v = new_vault();
    populate(&mut v, 1);
    let forged = rewrite(&v.serialize(), |f| f.header.key_epoch = u64::MAX);
    let locked = LockedVault::parse(&forged).unwrap();
    assert_eq!(
        locked.header().key_epoch,
        u64::MAX,
        "shown, not vouched for"
    );
    assert_refused(&forged, &v, manifest(), "forged epoch");
}
