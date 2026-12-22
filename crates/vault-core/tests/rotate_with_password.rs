//! `change_password_and_rotate` (02 "keys", 01 §3; security review 2026-11-28 L-29): the
//! password change and the key rotation as one step, so that no file ever holds the new key
//! under the old password.

mod common;

use common::*;
use rand::RngCore;
use rand::rngs::OsRng;
use vault_core::FORMAT_VERSION;
use vault_core::format::{VaultFile, encode_item_plain_for};
use vault_core::{
    Header, KdfParams, LockedVault, OpaqueSlot, SecretString, SecretVec, Slot, SlotKind,
    TamperKind, UnlockedVault, Uuid, VaultError,
};

const T_NOW: u64 = 1_700_000_000_000;

const NEW_PASSWORD: &str = "a new password nobody has seen";

fn new_pw() -> SecretString {
    secret(NEW_PASSWORD)
}

fn random_kek() -> SecretVec<u8> {
    let mut bytes = vec![0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    SecretVec::new(bytes)
}

/// Fresh KDF params with their own salt, as the app passes on a password change.
fn fresh_kdf(salt: u8) -> KdfParams {
    let mut kdf = KdfParams::for_tests();
    kdf.salt = [salt; 32];
    kdf
}

fn vault_with_enclave() -> (UnlockedVault, Uuid, SecretVec<u8>) {
    let mut v = new_vault();
    populate(&mut v, 5);
    let kek = random_kek();
    let slot = v.add_enclave_slot(&kek, T_NOW);
    (v, slot, kek)
}

fn kinds(v: &UnlockedVault) -> Vec<SlotKind> {
    v.slots().map(|(_, k)| k).collect()
}

/// Everything a failed call must leave alone, independent of `serialize`'s fresh nonces: the
/// header and each item's `(id, modified_at, canonical plaintext)`.
fn snapshot(v: &UnlockedVault) -> (Header, Vec<(Uuid, u64, Vec<u8>)>) {
    let version = v.header().format_version;
    let items = v
        .items_including_deleted()
        .map(|i| {
            (
                i.id,
                i.modified_at,
                encode_item_plain_for(version, i).to_vec(),
            )
        })
        .collect();
    (v.header().clone(), items)
}

fn unlock_with(bytes: &[u8], password: &SecretString) -> Result<UnlockedVault, VaultError> {
    LockedVault::parse(bytes)?.unlock(password)
}

/// `current` with the slot set and KDF params of `earlier`: what someone holding an earlier
/// copy of the file and its password can assemble without any key.
fn with_header_of(current: &[u8], earlier: &[u8]) -> Vec<u8> {
    let earlier = VaultFile::parse(earlier).unwrap().header;
    rewrite(current, |f| {
        f.header.slots = earlier.slots;
        f.header.kdf = earlier.kdf;
        f.header.kdf_extras = earlier.kdf_extras;
        f.header.slots_modified_at = earlier.slots_modified_at;
        f.header.slots_device_id = earlier.slots_device_id;
    })
}

#[test]
fn opens_only_with_the_new_password_and_the_enclave_slot_is_gone() {
    let (mut v, slot, kek) = vault_with_enclave();
    let before = v.serialize();
    let stamp_before = v.header().slots_stamp();
    let old_slot = v.header().slots[0].as_key().unwrap().clone();

    let kdf = fresh_kdf(0x5a);
    v.change_password_and_rotate(&pw(), &new_pw(), kdf.clone(), T_NOW + 5)
        .unwrap();

    assert_eq!(
        kinds(&v),
        [SlotKind::Password],
        "enclave dropped as by a rotation"
    );
    let header = v.header();
    let fresh = header.slots[0].as_key().unwrap();
    assert_ne!(fresh.id, old_slot.id);
    assert_ne!(fresh.nonce, old_slot.nonce);
    assert_ne!(fresh.wrapped_key, old_slot.wrapped_key);
    assert_eq!(fresh.created_at, old_slot.created_at);
    assert_eq!(header.kdf, kdf);
    assert_eq!(header.slots_modified_at, Some(T_NOW + 5), "stamped once");
    assert!(header.slots_stamp() > stamp_before);
    assert_eq!(header.slots_device_id, Some(device()));

    let after = v.serialize();
    assert_vaults_eq(&v, &unlock_with(&after, &new_pw()).unwrap());
    assert_eq!(
        unlock_with(&after, &pw()).unwrap_err(),
        VaultError::WrongPassword
    );
    let locked = LockedVault::parse(&after).unwrap();
    assert!(
        matches!(locked.unlock_with_kek(slot, &kek), Err(VaultError::Malformed(m)) if m.contains("no such slot"))
    );

    // The enclave KEK no longer wraps the key: with its old slot put back by hand it unwraps
    // the OLD vault key, under which no record of the new file authenticates.
    let enclave = VaultFile::parse(&before).unwrap().header.slots[1].clone();
    assert_eq!(enclave.id(), slot);
    let replanted = rewrite(&after, |f| f.header.slots.push(enclave));
    let err = LockedVault::parse(&replanted)
        .unwrap()
        .unlock_with_kek(slot, &kek)
        .unwrap_err();
    assert!(
        matches!(err, VaultError::Tampered(TamperKind::Item(_))),
        "{err:?}"
    );

    // The earlier file is still its own vault under the old credentials (01 §3: rotation
    // cannot reach copies that already exist).
    assert!(unlock_with(&before, &pw()).is_ok());
}

/// The reviewer's reproduction, inverted: the old password plus ANY earlier file gives no
/// way into the file written after the call. The earlier header (old slots, old KDF) on the
/// current body opens nothing, because the key those slots wrap sealed none of it.
#[test]
fn old_password_and_an_earlier_file_do_not_open_the_current_file() {
    let (mut v, _, _) = vault_with_enclave();
    let earlier = v.serialize();
    v.change_password_and_rotate(&pw(), &new_pw(), fresh_kdf(1), T_NOW + 5)
        .unwrap();
    let current = v.serialize();

    let grafted = with_header_of(&current, &earlier);
    let err = unlock_with(&grafted, &pw()).unwrap_err();
    assert!(
        matches!(err, VaultError::Tampered(TamperKind::Item(_))),
        "{err:?}"
    );
    assert_eq!(
        unlock_with(&grafted, &new_pw()).unwrap_err(),
        VaultError::WrongPassword
    );
}

/// The same reproduction through the vault key itself (what the review printed as
/// `Some(2)` / `None`): the key the old password yields from an earlier file is tried on the
/// current file. One atomic call: `None`. Rotate first and change the password afterwards:
/// the intermediate file hands the old password the current key, which is why the two calls
/// must not be made in that order and why the combined call exists.
#[cfg(feature = "sync")]
#[test]
fn key_from_an_earlier_file_opens_the_current_file_only_in_the_unsafe_two_call_order() {
    let opens = |earlier: &[u8], current: &[u8]| {
        let key = unlock_with(earlier, &pw()).unwrap().export_vault_key();
        LockedVault::parse(current)
            .unwrap()
            .unlock_with_key(&key, device())
            .ok()
            .map(|v| v.items().count())
    };

    let mut v = new_vault();
    populate(&mut v, 2);
    let earlier = v.serialize();
    v.change_password_and_rotate(&pw(), &new_pw(), fresh_kdf(2), T_NOW)
        .unwrap();
    assert_eq!(opens(&earlier, &v.serialize()), None);

    let mut unsafe_order = new_vault();
    populate(&mut unsafe_order, 2);
    unsafe_order.rotate_vault_key(&pw(), T_NOW).unwrap();
    let intermediate = unsafe_order.serialize();
    unsafe_order
        .change_password(&pw(), &new_pw(), fresh_kdf(3), T_NOW + 1)
        .unwrap();
    assert_eq!(opens(&intermediate, &unsafe_order.serialize()), Some(2));
}

#[test]
fn wrong_old_password_fails_like_change_password_and_changes_nothing() {
    let (mut v, slot, kek) = vault_with_enclave();
    let before = snapshot(&v);
    let wrong = secret("not the password");

    let expected = v
        .change_password(&wrong, &new_pw(), fresh_kdf(4), T_NOW + 5)
        .unwrap_err();
    assert_eq!(expected, VaultError::WrongPassword);
    assert_eq!(
        v.change_password_and_rotate(&wrong, &new_pw(), fresh_kdf(4), T_NOW + 5)
            .unwrap_err(),
        expected
    );
    assert_eq!(snapshot(&v), before);

    // Unusable new KDF params: rejected after `old` verified, still before any write.
    let mut bad = fresh_kdf(5);
    bad.t_cost = 0;
    let expected = v
        .change_password(&pw(), &new_pw(), bad.clone(), T_NOW + 5)
        .unwrap_err();
    assert!(matches!(expected, VaultError::Malformed(_)));
    assert_eq!(
        v.change_password_and_rotate(&pw(), &new_pw(), bad, T_NOW + 5)
            .unwrap_err(),
        expected
    );
    assert_eq!(snapshot(&v), before);

    // The key did not move either: the old password and the enclave KEK still open a fresh
    // serialisation, the new password does not.
    let bytes = v.serialize();
    assert_vaults_eq(&v, &unlock_with(&bytes, &pw()).unwrap());
    let locked = LockedVault::parse(&bytes).unwrap();
    assert_vaults_eq(&v, &locked.unlock_with_kek(slot, &kek).unwrap());
    assert_eq!(
        locked.unlock(&new_pw()).unwrap_err(),
        VaultError::WrongPassword
    );
}

/// Equal to `change_password` followed by `rotate_vault_key` up to randomness: same slot
/// kinds, fresh password slot with the carried `created_at`, same KDF params, same version,
/// same device on the stamp, same items. The one deliberate difference is the header stamp:
/// one bump instead of two.
#[test]
fn equals_the_two_call_sequence_up_to_randomness() {
    let (base, _, _) = vault_with_enclave();
    let bytes = base.serialize();
    let reopen = || {
        let mut v = unlock(&bytes).unwrap();
        v.set_device_id(device());
        v
    };
    let (mut two, mut one) = (reopen(), reopen());
    let previous = base.header().slots_stamp();
    // A clock behind the header stamp makes every bump visible as `previous + 1`.
    let now = previous - 10;
    let kdf = fresh_kdf(6);

    two.change_password(&pw(), &new_pw(), kdf.clone(), now)
        .unwrap();
    two.rotate_vault_key(&new_pw(), now).unwrap();
    one.change_password_and_rotate(&pw(), &new_pw(), kdf, now)
        .unwrap();

    let (h2, h1) = (two.header(), one.header());
    assert_eq!(kinds(&two), kinds(&one));
    assert_eq!(kinds(&one), [SlotKind::Password]);
    assert_eq!(h1.kdf, h2.kdf);
    assert_eq!(h1.format_version, h2.format_version);
    assert_eq!(h1.vault_id, h2.vault_id);
    assert_eq!(h1.created_at, h2.created_at);
    assert_eq!(h1.extras, h2.extras);
    assert_eq!(h1.slots_device_id, h2.slots_device_id);
    let (s2, s1) = (h2.slots[0].as_key().unwrap(), h1.slots[0].as_key().unwrap());
    let original = base.header().slots[0].as_key().unwrap();
    assert_eq!(s1.created_at, s2.created_at);
    assert_eq!(s1.extras, s2.extras);
    assert!(s1.id != original.id && s2.id != original.id);
    assert_eq!(h2.slots_modified_at, Some(previous + 2), "two bumps");
    assert_eq!(h1.slots_modified_at, Some(previous + 1), "one bump");
    assert_vaults_eq(&two, &one);

    for v in [&two, &one] {
        let out = v.serialize();
        assert_vaults_eq(v, &unlock_with(&out, &new_pw()).unwrap());
        assert_eq!(
            unlock_with(&out, &pw()).unwrap_err(),
            VaultError::WrongPassword
        );
    }
    // Independent random keys: neither result opens the other's records.
    let crossed = with_header_of(&one.serialize(), &two.serialize());
    assert!(unlock_with(&crossed, &new_pw()).is_err());
}

/// `new == old` is a plain rotation under fresh KDF params: the password still opens the
/// new file, but through a new slot and a new key.
#[test]
fn same_password_is_a_rotation_with_a_fresh_salt() {
    let (mut v, _, _) = vault_with_enclave();
    let earlier = v.serialize();
    let kdf = fresh_kdf(7);
    v.change_password_and_rotate(&pw(), &pw(), kdf.clone(), T_NOW + 5)
        .unwrap();
    assert_eq!(kinds(&v), [SlotKind::Password]);
    assert_eq!(v.header().kdf, kdf);

    let current = v.serialize();
    assert_vaults_eq(&v, &unlock_with(&current, &pw()).unwrap());
    let grafted = with_header_of(&current, &earlier);
    let err = unlock_with(&grafted, &pw()).unwrap_err();
    assert!(
        matches!(err, VaultError::Tampered(TamperKind::Item(_))),
        "{err:?}"
    );
}

/// A vault below format version 4 is moved to the current version (5 since 2026-12-19; it
/// was 4) by a rotation, in the same step (security review of format 4, W1: the rotation
/// must be counted, and `key_epoch` exists from version 4 on); a version 4 vault keeps its
/// version, and so does one at 5 (the in-crate `mutators5_tests`). The move to 5 gives
/// every value its id and changes no content, so the items are compared without ids. Until 2026-11-30 this test was
/// `keeps_the_format_version_of_v1_v2_and_v3_files` and expected the version to stay,
/// which is what left a rotated vault at epoch 0. Everything else it checked still holds:
/// one password slot, one header bump, the items untouched, the new password alone opens
/// the file, and the old header does not fit the new body.
#[test]
fn moves_v1_v2_and_v3_files_to_the_current_version_and_keeps_the_version_of_a_v4_file() {
    let fixtures: [(&[u8], u16); 7] = [
        (include_bytes!("fixtures/v1-basic.vault"), 1),
        (include_bytes!("fixtures/v1-stamped.vault"), 1),
        (include_bytes!("fixtures/v2-basic.vault"), 2),
        (include_bytes!("fixtures/v3-basic.vault"), 3),
        (include_bytes!("fixtures/v4-basic.vault"), 4),
        (include_bytes!("fixtures/v5-basic.vault"), 5),
        (include_bytes!("fixtures/v5-history.vault"), 5),
    ];
    for (bytes, version) in fixtures {
        let original = unlock(bytes).unwrap();
        assert_eq!(original.header().format_version, version);
        let after = if version < 4 { FORMAT_VERSION } else { version };
        assert_eq!(FORMAT_VERSION, 5);

        let mut rotated = unlock(bytes).unwrap();
        rotated.rotate_vault_key(&pw(), T_NOW).unwrap();
        assert_eq!(rotated.header().format_version, after, "v{version}");
        assert_eq!(rotated.key_epoch(), 1, "v{version}");
        assert_eq!(rotated.serialize()[4..6], after.to_be_bytes());
        assert_vault_content_eq(&unlock(&rotated.serialize()).unwrap(), &original);

        let mut v = unlock(bytes).unwrap();
        v.set_device_id(device());
        v.change_password_and_rotate(&pw(), &new_pw(), fresh_kdf(8), T_NOW)
            .unwrap();
        assert_eq!(v.header().format_version, after, "v{version}");
        assert_eq!(v.key_epoch(), 1, "v{version}");
        assert_eq!(kinds(&v), [SlotKind::Password], "v{version}");
        // One bump, `max(now, previous + 1)` (the stamped fixtures sit past `T_NOW`), for
        // the upgrade and the rotation together.
        let bumped = T_NOW.max(original.header().slots_stamp() + 1);
        assert_eq!(v.header().slots_modified_at, Some(bumped), "v{version}");
        assert_vault_content_eq(&v, &original);

        let out = v.serialize();
        assert_eq!(out[4..6], after.to_be_bytes(), "v{version}");
        let reopened = unlock_with(&out, &new_pw()).unwrap();
        assert_vault_content_eq(&original, &reopened);
        // The file holds exactly what the session holds, ids included.
        assert_vaults_eq(&v, &reopened);
        assert_eq!(reopened.header(), v.header(), "v{version}");
        assert_eq!(
            unlock_with(&out, &pw()).unwrap_err(),
            VaultError::WrongPassword
        );
        let grafted = with_header_of(&out, bytes);
        assert!(unlock_with(&grafted, &pw()).is_err(), "v{version}");
    }
}

/// The same password under the header's OWN salt and params is the same KEK, so a "rotation
/// under a fresh salt" given the current salt would wrap the new key for whoever holds the
/// old KEK. Both new entry points refuse a `kdf` whose salt is the header's, before any
/// Argon2 run (it wins over a wrong password), and change nothing. `change_password` is
/// unchanged and still accepts it (it keeps the key; there is nothing to revoke).
#[test]
fn stale_salt_is_refused_before_any_derivation() {
    let (mut v, _, _) = vault_with_enclave();
    let before = snapshot(&v);
    let stale = v.header().kdf.clone();
    // Other costs do not make it fresh: the salt is what must change.
    let mut stale_other_costs = stale.clone();
    stale_other_costs.t_cost += 1;
    let wrong = secret("not the password");
    let salt_error = VaultError::Malformed("kdf salt must be fresh".into());

    for kdf in [&stale, &stale_other_costs] {
        for (old, new) in [(pw(), pw()), (pw(), new_pw()), (wrong.clone(), new_pw())] {
            assert_eq!(
                v.change_password_and_rotate(&old, &new, kdf.clone(), T_NOW + 5)
                    .unwrap_err(),
                salt_error
            );
            assert_eq!(
                v.replace_attachment_refs_and_rotate(
                    &[],
                    &old,
                    Some(&new),
                    Some(kdf.clone()),
                    T_NOW + 5
                )
                .unwrap_err(),
                salt_error
            );
            assert_eq!(snapshot(&v), before);
        }
    }
    // A fresh salt with otherwise identical params is fine, same password included.
    let mut fresh = stale.clone();
    fresh.salt = [0x77; 32];
    v.change_password_and_rotate(&pw(), &pw(), fresh.clone(), T_NOW + 5)
        .unwrap();
    assert_eq!(v.header().kdf, fresh);

    // `change_password` (no rotation) still takes the header's own params.
    let (mut plain, _, _) = vault_with_enclave();
    let own = plain.header().kdf.clone();
    plain
        .change_password(&pw(), &new_pw(), own.clone(), T_NOW + 5)
        .unwrap();
    assert_eq!(plain.header().kdf, own);
}

fn unknown_slot_key() -> vault_core::Extras {
    vec![(
        ciborium::Value::Text("x_hint".into()),
        ciborium::Value::Integer(3.into()),
    )]
}

/// A fresh vault (whole-header digest, versions 3 and up) whose password slot carries an
/// unknown key, written by a holder of the
/// vault key (the manifest vouches for the header, so the unlock keeps it).
fn vault_with_slot_key() -> UnlockedVault {
    let mut v = new_vault();
    populate(&mut v, 2);
    let bytes = rewrite_with_key(&v.serialize(), |f| {
        f.header.slots[0].as_key_mut().unwrap().extras = unknown_slot_key();
    });
    let mut v = unlock(&bytes).unwrap();
    v.set_device_id(device());
    assert_eq!(v.header().format_version, FORMAT_VERSION);
    assert_eq!(
        v.header().slots[0].as_key().unwrap().extras,
        unknown_slot_key()
    );
    v
}

/// 01 §9 through a rotation: the slot that replaces a password slot carries its unknown
/// keys, in every mode, in memory and in the file.
#[test]
fn password_slot_unknown_keys_are_carried_into_the_new_slot() {
    type Rotate = fn(&mut UnlockedVault) -> SecretString;
    let modes: [(&str, Rotate); 4] = [
        ("change_password_and_rotate", |v| {
            v.change_password_and_rotate(&pw(), &new_pw(), fresh_kdf(0x11), T_NOW)
                .unwrap();
            new_pw()
        }),
        ("combined, password changed", |v| {
            v.replace_attachment_refs_and_rotate(
                &[],
                &pw(),
                Some(&new_pw()),
                Some(fresh_kdf(0x12)),
                T_NOW,
            )
            .unwrap();
            new_pw()
        }),
        ("combined, password kept", |v| {
            v.replace_attachment_refs_and_rotate(&[], &pw(), None, None, T_NOW)
                .unwrap();
            pw()
        }),
        ("rotate_vault_key", |v| {
            v.rotate_vault_key(&pw(), T_NOW).unwrap();
            pw()
        }),
    ];
    for (name, rotate) in modes {
        let mut v = vault_with_slot_key();
        let password = rotate(&mut v);
        let slot = v.header().slots[0].as_key().unwrap();
        assert_eq!(slot.kind, SlotKind::Password);
        assert_eq!(slot.extras, unknown_slot_key(), "{name}");
        let reopened = unlock_with(&v.serialize(), &password).unwrap();
        let slot = reopened.header().slots[0].as_key().unwrap();
        assert_eq!(slot.extras, unknown_slot_key(), "{name}, after a save");
    }
}

/// A version 3 vault with TWO password slots (the format allows it; no API adds one): the
/// second is the slot a copy of the vault gets from `change_password` to `second` under the
/// header's own KDF params, put into the header by a key holder. Returns the vault, opened
/// with the first password, and the second password.
fn vault_with_two_password_slots() -> (UnlockedVault, SecretString) {
    let second = secret("the other password that also opens it");
    let mut v = new_vault();
    populate(&mut v, 3);
    let saved = v.serialize();
    let mut copy = unlock(&saved).unwrap();
    copy.change_password(&pw(), &second, v.header().kdf.clone(), 5)
        .unwrap();
    let slot = copy.header().slots[0].clone();
    let bytes = rewrite_with_key(&saved, |f| f.header.slots.push(slot));
    assert_vaults_eq(&v, &unlock_with(&bytes, &second).unwrap());
    let mut two = unlock(&bytes).unwrap();
    two.set_device_id(device());
    assert_eq!(kinds(&two), [SlotKind::Password, SlotKind::Password]);
    (two, second)
}

/// Every password slot becomes a slot for the new password (the KDF params are header-wide),
/// each with its own fresh id, so every old password is refused afterwards, whichever of
/// them authorised the call.
#[test]
fn several_password_slots_all_become_slots_for_the_new_password() {
    type Rotate = fn(&mut UnlockedVault, &SecretString);
    let modes: [(&str, Rotate); 2] = [
        ("change_password_and_rotate", |v, old| {
            v.change_password_and_rotate(old, &new_pw(), fresh_kdf(0x21), T_NOW)
                .unwrap();
        }),
        ("replace_attachment_refs_and_rotate", |v, old| {
            v.replace_attachment_refs_and_rotate(
                &[],
                old,
                Some(&new_pw()),
                Some(fresh_kdf(0x22)),
                T_NOW,
            )
            .unwrap();
        }),
    ];
    for (name, rotate) in modes {
        // Authorised by the first password, then by the second.
        for by_second in [false, true] {
            let (mut v, second) = vault_with_two_password_slots();
            let old_ids: Vec<Uuid> = v.slots().map(|(id, _)| id).collect();
            let first = pw();
            rotate(&mut v, if by_second { &second } else { &first });

            assert_eq!(
                kinds(&v),
                [SlotKind::Password, SlotKind::Password],
                "{name}"
            );
            let ids: Vec<Uuid> = v.slots().map(|(id, _)| id).collect();
            assert_ne!(ids[0], ids[1], "distinct ids");
            assert!(ids.iter().all(|id| !old_ids.contains(id)), "fresh ids");
            let bytes = v.serialize();
            assert_vaults_eq(&v, &unlock_with(&bytes, &new_pw()).unwrap());
            for refused in [pw(), second] {
                assert_eq!(
                    unlock_with(&bytes, &refused).unwrap_err(),
                    VaultError::WrongPassword,
                    "{name}"
                );
            }
            // Each slot on its own opens for the new password: drop the other one and save.
            for keep in 0..2 {
                let mut alone = unlock_with(&bytes, &new_pw()).unwrap();
                alone.remove_slot(ids[1 - keep], T_NOW + 1).unwrap();
                assert_eq!(
                    alone.slots().map(|(id, _)| id).collect::<Vec<_>>(),
                    [ids[keep]]
                );
                let out = alone.serialize();
                assert!(unlock_with(&out, &new_pw()).is_ok(), "{name}, slot {keep}");
            }
        }
    }

    // Keeping the password: both slots keep their ids and are re-wrapped under the KEK of
    // the password that authorised the rotation, so the other password is refused too.
    let (mut v, second) = vault_with_two_password_slots();
    let old_ids: Vec<Uuid> = v.slots().map(|(id, _)| id).collect();
    v.replace_attachment_refs_and_rotate(&[], &pw(), None, None, T_NOW)
        .unwrap();
    assert_eq!(v.slots().map(|(id, _)| id).collect::<Vec<_>>(), old_ids);
    let bytes = v.serialize();
    assert!(unlock_with(&bytes, &pw()).is_ok());
    assert_eq!(
        unlock_with(&bytes, &second).unwrap_err(),
        VaultError::WrongPassword
    );
}

/// On a fresh vault (version 3 and up: whole-header digest) an opaque slot (a kind this build does not know, written by a key
/// holder) and an enclave slot are both dropped by the two new entry points, as by a
/// rotation: neither can be re-wrapped, and the file that comes out has the password slot
/// alone.
#[test]
fn opaque_and_enclave_slots_are_dropped_by_both_new_entry_points() {
    type Rotate = fn(&mut UnlockedVault) -> SecretString;
    let modes: [(&str, Rotate); 3] = [
        ("change_password_and_rotate", |v| {
            v.change_password_and_rotate(&pw(), &new_pw(), fresh_kdf(0x41), T_NOW)
                .unwrap();
            new_pw()
        }),
        ("combined, password changed", |v| {
            v.replace_attachment_refs_and_rotate(
                &[],
                &pw(),
                Some(&new_pw()),
                Some(fresh_kdf(0x42)),
                T_NOW,
            )
            .unwrap();
            new_pw()
        }),
        ("combined, password kept", |v| {
            v.replace_attachment_refs_and_rotate(&[], &pw(), None, None, T_NOW)
                .unwrap();
            pw()
        }),
    ];
    let opaque = || {
        let payload = vec![(
            ciborium::Value::Text("payload".into()),
            ciborium::Value::Bytes(vec![7; 12]),
        )];
        OpaqueSlot::new(Uuid::from_u128(0x55), "future-kind", payload).unwrap()
    };
    for (name, rotate) in modes {
        let mut v = new_vault();
        populate(&mut v, 2);
        let bytes = rewrite_with_key(&v.serialize(), |f| {
            f.header.slots.insert(0, Slot::Opaque(opaque()));
        });
        let mut v = unlock(&bytes).unwrap();
        v.set_device_id(device());
        let kek = random_kek();
        let enclave = v.add_enclave_slot(&kek, T_NOW);
        assert_eq!(v.header().format_version, FORMAT_VERSION);
        assert_eq!(
            v.header().slots[0],
            Slot::Opaque(opaque()),
            "kept by the unlock"
        );
        assert_eq!(v.slots().count(), 3, "opaque, password, enclave");

        let password = rotate(&mut v);

        assert_eq!(kinds(&v), [SlotKind::Password], "{name}");
        let out = v.serialize();
        let locked = LockedVault::parse(&out).unwrap();
        let left: Vec<_> = locked.slots().collect();
        assert_eq!(left.len(), 1, "{name}");
        assert!(
            left.iter()
                .all(|(id, _)| *id != enclave && *id != Uuid::from_u128(0x55))
        );
        assert_vaults_eq(&v, &locked.unlock(&password).unwrap());
        assert!(matches!(
            locked.unlock_with_kek(enclave, &kek),
            Err(VaultError::Malformed(m)) if m.contains("no such slot")
        ));
    }
}

/// Between two headers below format version 4 a rotation is last-writer-wins (03 §5): a
/// vault from before the rotation whose header carries a LATER stamp, merged in
/// afterwards, brings the old slots and the old key back, and the old password opens the
/// next save again. (Until 2026-11-30 this test ran on a fresh vault, then version 3, under
/// the name `a_pre_rotation_header_with_a_later_stamp_undoes_the_rotation_in_a_merge`.)
///
/// The rotation here is an **older build's** (`rotated_by_an_older_build`). This build's
/// own rotation moves a version 3 vault to version 4 and counts it, after which the
/// opposite holds: the two tests after this one.
#[test]
fn below_version_4_a_pre_rotation_header_with_a_later_stamp_undoes_the_rotation_in_a_merge() {
    let mut base = v3_vault();
    populate(&mut base, 2);
    let base = base.serialize();
    let mut b = unlock(&base).unwrap();
    b.set_device_id(Uuid::from_u128(0xB));
    let rotated =
        rotated_by_an_older_build(&base, &pw(), NEW_PASSWORD, fresh_kdf(0x51), T_NOW, device());
    let mut a = unlock_with(&rotated, &new_pw()).unwrap();
    a.set_device_id(device());
    assert_eq!((a.header().format_version, a.key_epoch()), (3, 0));
    assert_eq!(
        unlock_with(&rotated, &pw()).unwrap_err(),
        VaultError::WrongPassword,
        "the rotated file is another key under another password"
    );
    // B never saw the rotation and changes its own slot set later.
    b.add_enclave_slot(&random_kek(), T_NOW + 10);

    let report = a.merge_from(&b).unwrap();
    assert!(report.header_updated);
    assert_eq!(a.header().slots, b.header().slots);
    let bytes = a.serialize();
    assert_eq!(&bytes[4..6], &[0, 3]);
    assert!(
        unlock_with(&bytes, &pw()).is_ok(),
        "the old password is back"
    );
    assert_eq!(
        unlock_with(&bytes, &new_pw()).unwrap_err(),
        VaultError::WrongPassword
    );
}

/// The same older build's rotation against a pre-rotation copy that has been UPGRADED
/// since (security review W2, owner decision 2026-12-21): versions 3 and 5, both at epoch
/// 0 because the older build counted nothing, and two keys. Until then the version
/// decided and the old key and password came back whatever the stamps. The pair is now
/// refused in both directions with nothing touched; the rotated vault upgrades itself and
/// the two merge as vaults at one version do. Its header stamp, one past the rotation's,
/// is the later one whatever the two upgrade clocks (2026-12-21), so its key stays on
/// both devices (against a later real slot change of the stale copy it would still lose:
/// an uncounted rotation is last-writer-wins).
#[test]
fn an_uncounted_rotation_below_4_meets_a_stale_copy_upgraded_to_5_only_after_its_own_upgrade() {
    let mut base = v3_vault();
    populate(&mut base, 2);
    let base = base.serialize();
    let mut b = unlock(&base).unwrap();
    b.set_device_id(Uuid::from_u128(0xB));
    let rotated =
        rotated_by_an_older_build(&base, &pw(), NEW_PASSWORD, fresh_kdf(0x51), T_NOW, device());
    let mut a = unlock_with(&rotated, &new_pw()).unwrap();
    a.set_device_id(device());
    b.upgrade_format(&pw(), T_NOW + 10).unwrap();
    assert_eq!((a.header().format_version, a.key_epoch()), (3, 0));
    assert_eq!(
        (b.header().format_version, b.key_epoch()),
        (FORMAT_VERSION, 0)
    );
    let (key, header_a, header_b) = (a.local_state_tag(), a.header().clone(), b.header().clone());
    assert_eq!(a.merge_from(&b).unwrap_err(), VaultError::StaleKeyEpoch);
    assert_eq!(b.merge_from(&a).unwrap_err(), VaultError::StaleKeyEpoch);
    assert!(a.header() == &header_a && b.header() == &header_b && a.local_state_tag() == key);

    a.upgrade_format(&new_pw(), T_NOW + 20).unwrap();
    assert!(!a.merge_from(&b).unwrap().header_updated);
    assert!(b.merge_from(&a).unwrap().header_updated);
    assert!(b.header() == a.header() && b.local_state_tag() == key);
    let bytes = b.serialize();
    assert!(unlock_with(&bytes, &new_pw()).is_ok());
    assert_eq!(
        unlock_with(&bytes, &pw()).unwrap_err(),
        VaultError::WrongPassword
    );
}

/// The reviewer's scenario (security review of format 4, W1). A changes the password and
/// rotates a version 3 vault; B still holds the pre-rotation copy and upgrades it with
/// the OLD password, later. Before the fix A's rotation left (3, epoch 0), or (4, 0) once
/// A upgraded, and B's (4, 0, later stamp) won either way: the old password opened the
/// merged file and the new one did not. A rotation below version 4 is now also the upgrade
/// and is counted, so A is at (4, 1) and B's later upgrade loses on both devices, in both
/// orders: whether A does nothing more before B upgrades, or A runs `upgrade_format`
/// itself first (now a no-op).
#[test]
fn a_rotation_below_version_4_upgrades_and_beats_a_stale_copy_upgraded_later() {
    for a_upgrades_too in [false, true] {
        let ctx = format!("A upgrades explicitly: {a_upgrades_too}");
        let mut a = v3_vault();
        populate(&mut a, 2);
        let item = a.items().next().unwrap().id;
        let mut b = unlock(&a.serialize()).unwrap();
        b.set_device_id(Uuid::from_u128(0xB));

        a.change_password_and_rotate(&pw(), &new_pw(), fresh_kdf(0x51), T_NOW)
            .unwrap();
        assert_eq!(
            (a.header().format_version, a.key_epoch()),
            (FORMAT_VERSION, 1),
            "{ctx}"
        );
        if a_upgrades_too {
            let before = a.header().clone();
            a.upgrade_format(&new_pw(), T_NOW + 1).unwrap();
            assert_eq!(a.header(), &before, "{ctx}: nothing left to upgrade");
        }
        // B, on the old key and the old password, upgrades later, enrolls Touch ID (the
        // upgrade alone leaves its stamp one past the old one since 2026-12-21, so a real
        // slot change gives B the later stamp the epoch has to beat) and edits an item.
        b.upgrade_format(&pw(), T_NOW + 1_000).unwrap();
        b.add_enclave_slot(&random_kek(), T_NOW + 1_000);
        b.update(item, T_NOW + 1_001, |i| i.title = "edited on B".into())
            .unwrap();
        assert_eq!(
            (b.header().format_version, b.key_epoch()),
            (FORMAT_VERSION, 0),
            "{ctx}"
        );
        assert!(b.header().slots_stamp() > a.header().slots_stamp(), "{ctx}");

        let rotated = a.header().clone();
        let b_file = b.serialize();
        assert!(unlock_with(&b_file, &pw()).is_ok(), "{ctx}: B's own file");
        let report = a.merge_from(&unlock_with(&b_file, &pw()).unwrap()).unwrap();
        assert!(!report.header_updated, "{ctx}");
        assert_eq!(a.header(), &rotated, "{ctx}");
        let a_file = a.serialize();
        let report = b
            .merge_from(&unlock_with(&a_file, &new_pw()).unwrap())
            .unwrap();
        assert!(report.header_updated, "{ctx}");
        assert_eq!(b.header(), &rotated, "{ctx}");

        for (who, v) in [("A", &a), ("B", &b)] {
            let saved = v.serialize();
            let opened = unlock_with(&saved, &new_pw())
                .unwrap_or_else(|e| panic!("{ctx}: {who}: the new password: {e}"));
            assert_eq!(opened.key_epoch(), 1, "{ctx}: {who}");
            assert_eq!(opened.get(item).unwrap().title, "edited on B", "{ctx}");
            assert_eq!(
                unlock_with(&saved, &pw()).unwrap_err(),
                VaultError::WrongPassword,
                "{ctx}: {who}: the old password"
            );
        }
        assert_vaults_eq(&a, &b);
    }
}

/// A rotation made by a build from before format version 4 was never counted: that vault
/// is at epoch 0 when it later upgrades. Until 2026-12-21 a device still holding the
/// pre-rotation copy that merely UPGRADED later won the header merge by its clock, and the
/// old key and the old password were back (security review of format 4, W1, then a
/// documented residual). An upgrade now stamps one past the header's own stamp, so the
/// rotated vault, upgraded, stays the later header in both directions.
///
/// **Residual, narrowed.** At epoch 0 on both sides the later REAL slot change still wins
/// (03 §5, last writer): a stale copy that enrolls Touch ID after the rotation takes the
/// header back. The remedy is the caller's: rotate once more after every device is on
/// this build. (The last lines show that a counted rotation is not undone by that copy.)
#[test]
fn a_rotation_by_an_older_build_at_version_3_beats_a_stale_copy_upgraded_later() {
    let mut base = v3_vault();
    populate(&mut base, 2);
    let base = base.serialize();
    let rotated =
        rotated_by_an_older_build(&base, &pw(), NEW_PASSWORD, fresh_kdf(0x51), T_NOW, device());
    let mut a = unlock_with(&rotated, &new_pw()).unwrap();
    a.set_device_id(device());
    a.upgrade_format(&new_pw(), T_NOW + 1).unwrap();
    assert_eq!(
        (a.header().format_version, a.key_epoch()),
        (FORMAT_VERSION, 0)
    );

    let stale = |enrolls: bool| {
        let mut b = unlock(&base).unwrap();
        b.set_device_id(Uuid::from_u128(0xB));
        b.upgrade_format(&pw(), T_NOW + 1_000).unwrap();
        if enrolls {
            b.add_enclave_slot(&random_kek(), T_NOW + 1_000);
        }
        assert_eq!(
            (b.header().format_version, b.key_epoch()),
            (FORMAT_VERSION, 0)
        );
        b
    };
    // The stale copy's upgrade, at a later clock, changes nothing on A and B takes A's
    // header: the new password opens both and the old one neither.
    let mut b = stale(false);
    assert!(!a.merge_from(&b).unwrap().header_updated);
    assert!(b.merge_from(&a).unwrap().header_updated);
    for bytes in [a.serialize(), b.serialize()] {
        assert!(unlock_with(&bytes, &new_pw()).is_ok());
        assert_eq!(
            unlock_with(&bytes, &pw()).unwrap_err(),
            VaultError::WrongPassword
        );
    }

    let report = a.merge_from(&stale(true)).unwrap();
    assert!(
        report.header_updated,
        "the residual: a later slot change on the old key wins"
    );
    let bytes = a.serialize();
    assert!(unlock_with(&bytes, &pw()).is_ok(), "the old password opens");
    assert_eq!(
        unlock_with(&bytes, &new_pw()).unwrap_err(),
        VaultError::WrongPassword
    );

    // The remedy: one more rotation on version 4 is counted, and the same stale copy
    // (and its later stamp) no longer wins.
    a.change_password_and_rotate(&pw(), &new_pw(), fresh_kdf(0x52), T_NOW + 2)
        .unwrap();
    assert_eq!(a.key_epoch(), 1);
    assert!(!a.merge_from(&stale(true)).unwrap().header_updated);
    assert_eq!(
        unlock_with(&a.serialize(), &pw()).unwrap_err(),
        VaultError::WrongPassword
    );
}

/// All or nothing, with the upgrade inside: a rotation below version 4 that fails (a wrong
/// password, a stale salt, an unusable KDF, a refused argument combination, a bad swap)
/// leaves the vault exactly as it was, at its OLD version and epoch 0, and what it saves
/// is still a file of that version that the old password opens.
#[test]
fn a_failed_rotation_below_version_4_leaves_the_vault_at_its_old_version() {
    let v2 = include_bytes!("fixtures/v2-basic.vault");
    for (version, bytes) in [
        (1u16, stamped_v1_bytes()),
        (2, v2.to_vec()),
        (3, v3_vault().serialize()),
    ] {
        let mut v = unlock(&bytes).unwrap();
        v.set_device_id(device());
        populate(&mut v, 2);
        let item = v.items().next().unwrap().id;
        let before = snapshot(&v);
        let wrong = secret("not the password");
        let stale_salt = v.header().kdf.clone();
        let mut bad_kdf = fresh_kdf(9);
        bad_kdf.m_cost_kib = 1;
        let unknown_ref = vault_core::attachment::new_ref("a.txt", 3, T_NOW).unwrap();
        let bad_swap = [(item, Uuid::from_u128(0xDEAD), unknown_ref)];

        let failures: Vec<(&str, Result<(), VaultError>)> = vec![
            ("wrong password", v.rotate_vault_key(&wrong, T_NOW)),
            (
                "wrong old password",
                v.change_password_and_rotate(&wrong, &new_pw(), fresh_kdf(1), T_NOW),
            ),
            (
                "stale salt",
                v.change_password_and_rotate(&pw(), &new_pw(), stale_salt, T_NOW),
            ),
            (
                "unusable kdf",
                v.change_password_and_rotate(&pw(), &new_pw(), bad_kdf, T_NOW),
            ),
            (
                "password without kdf",
                v.replace_attachment_refs_and_rotate(&[], &pw(), Some(&new_pw()), None, T_NOW),
            ),
            (
                "bad swap",
                v.replace_attachment_refs_and_rotate(&bad_swap, &pw(), None, None, T_NOW),
            ),
            (
                "good swap list, wrong password",
                v.replace_attachment_refs_and_rotate(&[], &wrong, None, None, T_NOW),
            ),
        ];
        for (what, result) in failures {
            assert!(result.is_err(), "version {version}: {what}");
        }
        assert_eq!(snapshot(&v), before, "version {version}: nothing changed");
        assert_eq!((v.header().format_version, v.key_epoch()), (version, 0));
        let saved = v.serialize();
        assert_eq!(&saved[4..6], &version.to_be_bytes());
        assert!(unlock(&saved).is_ok(), "version {version}");

        // And the same call with the right arguments does both at once.
        v.replace_attachment_refs_and_rotate(&[], &pw(), None, None, T_NOW)
            .unwrap();
        assert_eq!(
            (v.header().format_version, v.key_epoch()),
            (FORMAT_VERSION, 1)
        );
    }
}

/// A rotation of a version 1, 2 or 3 vault leaves what `upgrade_format` followed by the
/// same rotation leaves (the upgrade's drops included), with one header stamp instead of
/// two: version 4, epoch 1, password slots only, no unknown plaintext key that the old
/// version did not bind, and every one that version 3 did bind except a header key named
/// `key_epoch`. The file hashes its records and opens on both paths.
#[test]
fn a_rotation_below_version_4_applies_exactly_what_upgrade_format_applies() {
    let t = |s: &str| ciborium::Value::Text(s.to_owned());
    let unbound = (t("x_unbound"), ciborium::Value::Null);
    let v3_keys = |f: &mut VaultFile| {
        f.header.extras = vec![
            (t("key_epoch"), ciborium::Value::Integer(9.into())),
            (t("x_bound"), ciborium::Value::Null),
        ];
        f.header.kdf_extras = vec![(t("x_kdf"), ciborium::Value::Null)];
        f.header.slots[0].as_key_mut().unwrap().extras = vec![(t("x_slot"), t("kept"))];
        f.items[0].extras = vec![(t("x_record"), ciborium::Value::Null)];
        f.manifest.extras = vec![(t("x_manifest"), ciborium::Value::Null)];
    };
    let v3_with_keys = rewrite_with_key(&v3_vault().serialize(), v3_keys);
    let files: [(&str, Vec<u8>); 4] = [
        (
            "v1-forward",
            include_bytes!("fixtures/v1-forward.vault").to_vec(),
        ),
        (
            "v2-basic",
            include_bytes!("fixtures/v2-basic.vault").to_vec(),
        ),
        ("v3-meta", include_bytes!("fixtures/v3-meta.vault").to_vec()),
        ("v3 with keys", v3_with_keys),
    ];
    type Rotate = fn(&mut UnlockedVault, u64) -> SecretString;
    let rotations: [(&str, Rotate); 3] = [
        ("rotate_vault_key", |v, now| {
            v.rotate_vault_key(&pw(), now).unwrap();
            pw()
        }),
        ("change_password_and_rotate", |v, now| {
            v.change_password_and_rotate(&pw(), &new_pw(), fresh_kdf(0x61), now)
                .unwrap();
            new_pw()
        }),
        ("replace_attachment_refs_and_rotate", |v, now| {
            v.replace_attachment_refs_and_rotate(&[], &pw(), None, None, now)
                .unwrap();
            pw()
        }),
    ];
    for (name, bytes) in &files {
        let from = VaultFile::parse(bytes).unwrap().header.format_version;
        for (how, rotate) in rotations {
            let ctx = format!("{name}, {how}");
            let open = || {
                let mut v = unlock(bytes).unwrap();
                v.set_device_id(device());
                // An unknown header key held in memory by a vault below version 3 (the
                // unlock dropped the file's; this one stands for any that got in since).
                if from < 3 {
                    v.header_extras_mut().push(unbound.clone());
                }
                v.add_enclave_slot(&random_kek(), T_NOW);
                v
            };
            let mut direct = open();
            let stamp_before = direct.header().slots_stamp();
            let password = rotate(&mut direct, T_NOW + 10);
            let mut two_step = open();
            two_step.upgrade_format(&pw(), T_NOW + 5).unwrap();
            assert_eq!(two_step.key_epoch(), 0, "{ctx}");
            rotate(&mut two_step, T_NOW + 10);

            let (d, t2) = (direct.header(), two_step.header());
            assert_eq!(
                (d.format_version, d.key_epoch),
                (FORMAT_VERSION, 1),
                "{ctx}"
            );
            assert_eq!(
                (t2.format_version, t2.key_epoch),
                (FORMAT_VERSION, 1),
                "{ctx}"
            );
            // The ids both ways are the derived ones: the same items to the last member.
            assert_vaults_eq(&direct, &two_step);
            assert_eq!(d.extras, t2.extras, "{ctx}: header keys");
            assert_eq!(d.kdf_extras, t2.kdf_extras, "{ctx}: kdf keys");
            assert_eq!(kinds(&direct), [SlotKind::Password], "{ctx}");
            assert_eq!(kinds(&direct), kinds(&two_step), "{ctx}");
            let slot_keys = |h: &Header| h.slots[0].as_key().unwrap().extras.clone();
            assert_eq!(slot_keys(d), slot_keys(t2), "{ctx}: slot keys");
            // One header bump for the upgrade and the rotation together.
            let bumped = (T_NOW + 10).max(stamp_before + 1);
            assert_eq!(d.slots_modified_at, Some(bumped), "{ctx}: one stamp");
            let (saved, saved2) = (direct.serialize(), two_step.serialize());
            let (f, f2) = (
                VaultFile::parse(&saved).unwrap(),
                VaultFile::parse(&saved2).unwrap(),
            );
            let record_keys =
                |f: &VaultFile| f.items.iter().map(|r| r.extras.clone()).collect::<Vec<_>>();
            assert_eq!(record_keys(&f), record_keys(&f2), "{ctx}: record keys");
            assert_eq!(f.manifest.extras, f2.manifest.extras, "{ctx}");
            assert_eq!(&saved[4..6], &FORMAT_VERSION.to_be_bytes(), "{ctx}");

            // What that common result is.
            let has =
                |keys: &vault_core::Extras, name: &str| keys.iter().any(|(k, _)| *k == t(name));
            assert!(!has(&d.extras, "key_epoch"), "{ctx}");
            assert!(!has(&d.extras, "x_unbound"), "{ctx}");
            if *name == "v3 with keys" {
                assert!(has(&d.extras, "x_bound"), "{ctx}");
                assert!(has(&d.kdf_extras, "x_kdf"), "{ctx}");
                assert!(has(&slot_keys(d), "x_slot"), "{ctx}");
                assert!(has(&f.items[0].extras, "x_record"), "{ctx}");
                assert!(has(&f.manifest.extras, "x_manifest"), "{ctx}");
            }
            if from < 3 {
                assert!(d.extras.is_empty() && d.kdf_extras.is_empty(), "{ctx}");
                assert!(slot_keys(d).is_empty() && f.manifest.extras.is_empty());
                assert!(record_keys(&f).iter().all(Vec::is_empty), "{ctx}");
            }
            let reopened = unlock_with(&saved, &password).unwrap();
            assert_vault_content_eq(&reopened, &unlock(bytes).unwrap());
            assert_eq!(reopened.header(), d, "{ctx}");
            #[cfg(feature = "sync")]
            assert!(
                LockedVault::parse(&saved)
                    .unwrap()
                    .unlock_with_key(&direct.export_vault_key(), device())
                    .is_ok(),
                "{ctx}: key path"
            );
            assert!(unlock_with(bytes, &pw()).is_ok(), "{ctx}: the old file");
        }
    }
}

/// From format version 4 on a rotation is a ratchet (01 §2 `key_epoch`, 03 §5 "Key
/// epoch"): the same script as above ends the other way round. The device that never saw
/// the rotation changes its slot set later (it enrols Touch ID, or changes its password);
/// that header has the later stamp and the lower epoch, so it loses on both sides. Its slot
/// change is dropped, it takes the rotated header and key, and neither the old password
/// nor anything the stale device set up opens the merged file from either side. Item edits
/// made on the stale device are merged as ever.
#[test]
fn from_version_4_a_pre_rotation_header_with_a_later_stamp_loses_to_the_rotated_one() {
    pre_rotation_header_with_a_later_stamp_loses(new_vault, FORMAT_VERSION);
}

/// The twin at format 4 (review N3 of package 4): the frozen header rule "key epoch before
/// stamp" between two vaults at 4, which the test above covered before the bump.
#[test]
fn at_version_4_a_pre_rotation_header_with_a_later_stamp_loses_to_the_rotated_one() {
    pre_rotation_header_with_a_later_stamp_loses(v4_vault, 4);
}

fn pre_rotation_header_with_a_later_stamp_loses(start: fn() -> UnlockedVault, version: u16) {
    for stale_change in ["touch id", "password"] {
        let mut a = start();
        populate(&mut a, 2);
        let item = a.items().next().unwrap().id;
        let mut b = unlock(&a.serialize()).unwrap();
        b.set_device_id(Uuid::from_u128(0xB));
        a.change_password_and_rotate(&pw(), &new_pw(), fresh_kdf(0x51), T_NOW)
            .unwrap();
        assert_eq!((a.header().format_version, a.key_epoch()), (version, 1));
        assert_eq!(b.header().format_version, version);

        // B never saw the rotation, changes its own slot set later and edits an item.
        let kek = random_kek();
        let b_password = secret("what the stale device chose");
        let enclave = match stale_change {
            "touch id" => Some(b.add_enclave_slot(&kek, T_NOW + 10)),
            _ => {
                b.change_password(&pw(), &b_password, fresh_kdf(0x52), T_NOW + 10)
                    .unwrap();
                None
            }
        };
        b.update(item, T_NOW + 20, |i| i.title = "edited on B".into())
            .unwrap();
        assert_eq!(b.key_epoch(), 0);
        assert!(b.header().slots_stamp() > a.header().slots_stamp());

        // No credential of the old key opens a file written under the rotated header.
        let assert_rotated = |bytes: &[u8], who: &str| {
            let ctx = format!("{stale_change}: {who}");
            let opened = unlock_with(bytes, &new_pw()).unwrap_or_else(|e| panic!("{ctx}: {e}"));
            assert_eq!(opened.key_epoch(), 1, "{ctx}");
            assert_eq!(opened.get(item).unwrap().title, "edited on B", "{ctx}");
            for old in [pw(), b_password.clone()] {
                assert_eq!(
                    unlock_with(bytes, &old).unwrap_err(),
                    VaultError::WrongPassword,
                    "{ctx}"
                );
            }
            if let Some(slot) = enclave {
                assert!(matches!(
                    LockedVault::parse(bytes).unwrap().unlock_with_kek(slot, &kek),
                    Err(VaultError::Malformed(m)) if m.contains("no such slot")
                ));
            }
        };

        // A merges the stale device: the rotated header stays, B's slot change is dropped.
        let rotated = a.header().clone();
        let report = a.merge_from(&b).unwrap();
        assert!(!report.header_updated, "{stale_change}");
        assert_eq!(report.updated, 1, "{stale_change}: the item edit arrives");
        assert_eq!(a.header(), &rotated, "{stale_change}");
        let a_file = a.serialize();
        assert_rotated(&a_file, "A's file");

        // B re-unlocks A's file with the current password (`KeyRotatedOnDisk` in
        // vault-sync) and merges it: it takes the rotated header and the key with it.
        let on_disk = unlock_with(&a_file, &new_pw()).unwrap();
        let report = b.merge_from(&on_disk).unwrap();
        assert!(report.header_updated, "{stale_change}");
        assert_eq!(b.header(), &rotated, "{stale_change}");
        assert_eq!(b.key_epoch(), 1);
        let b_file = b.serialize();
        assert_rotated(&b_file, "B's file");
        assert_vaults_eq(&a, &b);
        // One key on both: A reads B's file with what it holds, and nothing moves again.
        let b_on_disk = unlock_with(&b_file, &new_pw()).unwrap();
        assert!(!a.merge_from(&b_on_disk).unwrap().changed());
        let rotated_records = VaultFile::parse(&b_file).unwrap();
        let spliced = rewrite(&a_file, |f| f.items = rotated_records.items.clone());
        assert_eq!(
            unlock_with(&spliced, &new_pw()).unwrap_err(),
            VaultError::Tampered(TamperKind::Manifest),
            "{stale_change}: B's records authenticate under A's key (and are not A's file's)"
        );
    }
}
