//! `UnlockedVault::local_state_tag` (01 §3, 02; security review 2026-11-28 L-39):
//! `HKDF-SHA256(ikm = vault_key, salt = vault_id, info = "vault/local-state/v1")`, a value
//! an application stores beside its per-vault state to tell this vault from another file
//! that carries the same plaintext `vault_id`.
//!
//! - It is that HKDF output, for every format version (computed here with the `hkdf` crate
//!   directly from a vault key the test obtains through an enclave slot).
//! - It stays the same for as long as the vault key does: saves, reloads on every unlock
//!   path, edits, a password change without rotation, slot changes, an upgrade, merges.
//! - It changes with the vault key: after each kind of rotation, and on a device that
//!   adopts a rotated header and key in a merge.
//! - A different vault key under the same `vault_id` (an impostor file, built here by a
//!   test-side writer) gives a different tag.
//!
//! The fixed known-answer vector and the comparison with the three subkeys are unit tests
//! in `src/crypto.rs` (the subkeys are not reachable from here).

mod common;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use common::*;
use vault_core::format::{self, VaultFile};
use vault_core::{
    KdfParams, KeySlot, LockedVault, SecretString, SecretVec, Slot, SlotKind, UnlockedVault, Uuid,
    VaultError,
};

const T_NOW: u64 = 1_800_000_000_000;
const INFO: &[u8] = b"vault/local-state/v1";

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

fn unlock_with(bytes: &[u8], password: &SecretString) -> Result<UnlockedVault, VaultError> {
    LockedVault::parse(bytes)?.unlock(password)
}

/// What 01 §3 says the tag of the file in `bytes` is: HKDF of its vault key (taken out of
/// an enclave slot on a throwaway copy) with the vault id as salt, under the tag's label.
fn expected_tag(bytes: &[u8], password: &SecretString) -> [u8; 32] {
    let vault_id = VaultFile::parse(bytes).unwrap().header.vault_id;
    *hkdf_of(&vault_key_with(bytes, password), vault_id, INFO)
}

#[test]
fn the_tag_is_hkdf_of_the_vault_key_under_its_own_label_in_every_version() {
    let mut fresh = new_vault();
    populate(&mut fresh, 2);
    let files: Vec<(&str, Vec<u8>)> = vec![
        ("fresh", fresh.serialize()),
        (
            "v1-basic",
            include_bytes!("fixtures/v1-basic.vault").to_vec(),
        ),
        (
            "v1-forward",
            include_bytes!("fixtures/v1-forward.vault").to_vec(),
        ),
        (
            "v2-basic",
            include_bytes!("fixtures/v2-basic.vault").to_vec(),
        ),
        (
            "v3-basic",
            include_bytes!("fixtures/v3-basic.vault").to_vec(),
        ),
        ("v3-meta", include_bytes!("fixtures/v3-meta.vault").to_vec()),
        (
            "v4-basic",
            include_bytes!("fixtures/v4-basic.vault").to_vec(),
        ),
        ("v4-meta", include_bytes!("fixtures/v4-meta.vault").to_vec()),
        (
            "v4-epoch",
            include_bytes!("fixtures/v4-epoch.vault").to_vec(),
        ),
    ];
    let mut seen = std::collections::BTreeMap::new();
    for (name, bytes) in &files {
        let v = unlock(bytes).unwrap();
        let tag = v.local_state_tag();
        assert_eq!(tag, expected_tag(bytes, &pw()), "{name}");
        assert_eq!(tag, v.local_state_tag(), "{name}: the same on every call");
        // Its own label: not what the same key and id give under any of the other three,
        // and not the vault key itself.
        let vault_key = vault_key_with(bytes, &pw());
        assert_ne!(&tag, &*vault_key, "{name}");
        for other in [
            &b"vault/item/v1"[..],
            b"vault/manifest/v1",
            b"vault/attachment/v1",
        ] {
            assert_ne!(tag, *hkdf_of(&vault_key, v.vault_id(), other), "{name}");
        }
        assert_ne!(tag, *manifest_key(bytes), "{name}");
        // Every vault key has its own tag. Two of the fixtures are one vault: `v3-meta`
        // is `v1-forward` upgraded (the same id and key, committed years of builds apart),
        // and so they share theirs.
        match seen.insert(tag, *name) {
            None => {}
            Some(first) => assert_eq!((first, *name), ("v1-forward", "v3-meta")),
        }
    }
    assert_eq!(seen.len(), files.len() - 1);
}

#[test]
fn the_tag_is_stable_for_as_long_as_the_vault_key_is() {
    let mut v = new_vault();
    populate(&mut v, 3);
    let tag = v.local_state_tag();
    let id = v.items().next().unwrap().id;

    // Save and reload, on every unlock path.
    let bytes = v.serialize();
    assert_eq!(unlock(&bytes).unwrap().local_state_tag(), tag);
    assert_eq!(unlock(&v.serialize()).unwrap().local_state_tag(), tag);
    #[cfg(feature = "sync")]
    assert_eq!(
        LockedVault::parse(&bytes)
            .unwrap()
            .unlock_with_key(&v.export_vault_key(), device())
            .unwrap()
            .local_state_tag(),
        tag,
        "key path"
    );

    // Everything that is not a rotation.
    v.set_device_id(Uuid::from_u128(0xB));
    v.set_field_named(id, "username", secret("edited"), T_NOW)
        .unwrap();
    v.delete(id, T_NOW + 1).unwrap();
    assert_eq!(v.local_state_tag(), tag, "edits");
    let slot = v.add_enclave_slot(&kek(), T_NOW + 2);
    assert_eq!(v.local_state_tag(), tag, "enclave slot added");
    let by_kek = LockedVault::parse(&v.serialize())
        .unwrap()
        .unlock_with_kek(slot, &kek())
        .unwrap();
    assert_eq!(by_kek.local_state_tag(), tag, "kek path");
    v.remove_slot(slot, T_NOW + 3).unwrap();
    assert_eq!(v.local_state_tag(), tag, "slot removed");

    // A password change without rotation: other password, other salt, the same key.
    v.change_password(&pw(), &other_pw(), fresh_kdf(1), T_NOW + 4)
        .unwrap();
    assert_eq!(v.local_state_tag(), tag, "password changed");
    let changed = v.serialize();
    assert_eq!(
        unlock_with(&changed, &other_pw())
            .unwrap()
            .local_state_tag(),
        tag
    );
    assert_eq!(expected_tag(&changed, &other_pw()), tag);
    // A failed rotation leaves it too.
    assert!(v.rotate_vault_key(&pw(), T_NOW + 5).is_err());
    assert_eq!(v.local_state_tag(), tag);

    // A merge that adopts a newer header of the same key (the password change above).
    let mut stale = unlock(&bytes).unwrap();
    let report = stale.merge_from(&v).unwrap();
    assert!(report.header_updated);
    assert_eq!(stale.local_state_tag(), tag, "merge, same key");
}

/// The tag needs no format version (01 §3): an upgrade re-wraps the same vault key, so it
/// does not move, from any older version.
#[test]
fn an_upgrade_keeps_the_tag() {
    for (name, bytes) in [
        ("v1-basic", &include_bytes!("fixtures/v1-basic.vault")[..]),
        ("v2-basic", include_bytes!("fixtures/v2-basic.vault")),
        ("v3-basic", include_bytes!("fixtures/v3-basic.vault")),
        ("v3-meta", include_bytes!("fixtures/v3-meta.vault")),
    ] {
        let mut v = unlock(bytes).unwrap();
        v.set_device_id(device());
        let tag = v.local_state_tag();
        v.upgrade_format(&pw(), T_NOW).unwrap();
        assert_eq!(
            v.header().format_version,
            vault_core::FORMAT_VERSION,
            "{name}"
        );
        assert_eq!(v.local_state_tag(), tag, "{name}");
        let saved = v.serialize();
        assert_eq!(unlock(&saved).unwrap().local_state_tag(), tag, "{name}");
        assert_eq!(expected_tag(&saved, &pw()), tag, "{name}");
    }
}

/// Each of the rotation entry points replaces the vault key, so each gives a tag no
/// earlier key had; the new tag is the HKDF of the new key and survives a save and reload
/// with the then-current password. Below version 4 as well: the tag follows the key, not
/// the epoch.
#[test]
fn every_kind_of_rotation_changes_the_tag() {
    let versions = [
        (vault_core::FORMAT_VERSION, new_vault()),
        (4, v4_vault()),
        (3, v3_vault()),
    ];
    for (version, mut v) in versions {
        populate(&mut v, 2);
        assert_eq!(v.header().format_version, version);
        let mut tags = vec![v.local_state_tag()];
        let mut check = |v: &UnlockedVault, password: &SecretString, what: &str| {
            let tag = v.local_state_tag();
            assert!(
                !tags.contains(&tag),
                "version {version}, {what}: a tag an earlier key had"
            );
            let bytes = v.serialize();
            assert_eq!(
                unlock_with(&bytes, password).unwrap().local_state_tag(),
                tag,
                "version {version}, {what}: reload"
            );
            assert_eq!(expected_tag(&bytes, password), tag, "{what}");
            tags.push(tag);
        };

        v.rotate_vault_key(&pw(), T_NOW).unwrap();
        check(&v, &pw(), "rotate_vault_key");
        v.change_password_and_rotate(&pw(), &other_pw(), fresh_kdf(1), T_NOW + 1)
            .unwrap();
        check(&v, &other_pw(), "change_password_and_rotate");
        v.replace_attachment_refs_and_rotate(&[], &other_pw(), None, None, T_NOW + 2)
            .unwrap();
        check(&v, &other_pw(), "replace_attachment_refs_and_rotate");
        v.replace_attachment_refs_and_rotate(
            &[],
            &other_pw(),
            Some(&pw()),
            Some(fresh_kdf(2)),
            T_NOW + 3,
        )
        .unwrap();
        check(
            &v,
            &pw(),
            "replace_attachment_refs_and_rotate with a password",
        );
        assert_eq!(tags.len(), 5);
    }
}

/// The tag travels with the key in a merge: a device that adopts a rotated header and key
/// has the rotating device's tag afterwards, and an old file still has the old one.
#[test]
fn a_merge_that_adopts_a_rotated_key_adopts_its_tag() {
    let mut a = new_vault();
    populate(&mut a, 2);
    let old_file = a.serialize();
    let mut b = unlock(&old_file).unwrap();
    b.set_device_id(Uuid::from_u128(0xB));
    let old = a.local_state_tag();
    assert_eq!(b.local_state_tag(), old);

    a.rotate_vault_key(&pw(), T_NOW).unwrap();
    let new = a.local_state_tag();
    assert_ne!(new, old);
    assert_eq!(b.local_state_tag(), old, "B has not merged yet");

    let rotated = unlock(&a.serialize()).unwrap();
    assert!(b.merge_from(&rotated).unwrap().header_updated);
    assert_eq!(b.local_state_tag(), new);
    assert_eq!(unlock(&b.serialize()).unwrap().local_state_tag(), new);
    assert_eq!(
        unlock(&old_file).unwrap().local_state_tag(),
        old,
        "a file from before the rotation is another key"
    );
}

/// L-39's impostor: a different file that carries this vault's plaintext `vault_id`. It is
/// built by a test-side writer from the 01 constructions, with the RustCrypto crates
/// directly: a vault key of the attacker's choosing, wrapped into a `password` slot under
/// the KEK that Argon2id derives from the same password and the header's KDF parameters
/// (so the user's own password opens it) and into an `enclave` slot, with an empty body
/// whose manifest is sealed under the manifest key of that vault key and id. Everything an
/// application can read without the key is the victim's: the id, the KDF parameters, the
/// version. The tag is not.
#[test]
fn an_impostor_file_with_the_same_vault_id_has_another_tag() {
    let victim_bytes = &include_bytes!("fixtures/v4-basic.vault")[..];
    let victim = unlock(victim_bytes).unwrap();
    let header = victim.header().clone();
    let vault_id = header.vault_id;

    let impostor_key = [0x42u8; 32];
    assert_ne!(&impostor_key, &*vault_key_with(victim_bytes, &pw()));
    let wrap = |kek: &[u8; 32], id: Uuid, kind: SlotKind| -> Slot {
        // 01 §2: magic || format_version || vault_id || slot.id || slot.kind.
        let mut aad = b"RVLT".to_vec();
        aad.extend_from_slice(&header.format_version.to_be_bytes());
        aad.extend_from_slice(vault_id.as_bytes());
        aad.extend_from_slice(id.as_bytes());
        aad.extend_from_slice(kind.as_str().as_bytes());
        assert_eq!(
            aad,
            format::slot_aad(header.format_version, vault_id, id, &kind)
        );
        let nonce = [0x17u8; 24];
        let wrapped = chacha20poly1305::XChaCha20Poly1305::new_from_slice(kek)
            .unwrap()
            .encrypt(
                chacha20poly1305::XNonce::from_slice(&nonce),
                Payload {
                    msg: &impostor_key,
                    aad: &aad,
                },
            )
            .unwrap();
        Slot::Key(KeySlot {
            id,
            kind,
            nonce,
            wrapped_key: wrapped.try_into().unwrap(),
            created_at: 0,
            extras: Vec::new(),
        })
    };
    // 01 §2: Argon2id(NFC(password), salt, m, t, p) -> 32 bytes (the password is ASCII).
    let mut password_kek = [0u8; 32];
    let kdf = &header.kdf;
    let params = argon2::Params::new(kdf.m_cost_kib, kdf.t_cost, kdf.p_cost, Some(32)).unwrap();
    argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
        .hash_password_into(PASSWORD.as_bytes(), &kdf.salt, &mut password_kek)
        .unwrap();
    let enclave_kek = [0x24u8; 32];
    let (password_slot, enclave_slot) = (Uuid::from_u128(0x51), Uuid::from_u128(0x52));
    let slots = vec![
        wrap(&password_kek, password_slot, SlotKind::Password),
        wrap(&enclave_kek, enclave_slot, SlotKind::Enclave),
    ];
    let manifest_key = hkdf_of(&impostor_key, vault_id, b"vault/manifest/v1");
    let impostor_bytes = reseal(&manifest_key, victim_bytes, |f| {
        f.items.clear();
        f.header.slots = slots;
    });

    // What is readable without a key is the victim's.
    let locked = LockedVault::parse(&impostor_bytes).unwrap();
    assert_eq!(locked.vault_id(), victim.vault_id());
    assert_eq!(locked.kdf_params(), &header.kdf);
    assert_eq!(locked.header().format_version, header.format_version);

    // It opens, with the user's password and with the attacker's KEK, as an empty vault of
    // that id, and its tag is the HKDF of the attacker's key: not the victim's tag.
    let expected = *hkdf_of(&impostor_key, vault_id, INFO);
    let by_password = locked.unlock(&pw()).expect("the same password opens it");
    let by_kek = locked
        .unlock_with_kek(enclave_slot, &SecretVec::new(enclave_kek.to_vec()))
        .unwrap();
    for impostor in [&by_password, &by_kek] {
        assert_eq!(impostor.vault_id(), victim.vault_id());
        assert_eq!(impostor.items_including_deleted().count(), 0);
        assert_eq!(impostor.local_state_tag(), expected);
        assert_ne!(impostor.local_state_tag(), victim.local_state_tag());
    }
    // The victim's own key does not open it (vault-sync's cached-key path).
    #[cfg(feature = "sync")]
    assert_eq!(
        locked
            .unlock_with_key(&victim.export_vault_key(), device())
            .unwrap_err(),
        VaultError::WrongPassword
    );
}
