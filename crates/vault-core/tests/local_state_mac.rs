//! `UnlockedVault::local_state_mac` / `verify_local_state_mac` (01 §3, owner decision
//! 2026-12-04; security review 2026-11-26 M-03, 2026-12-04 I-28): HMAC-SHA256 under
//! `local_state_mac_key`, a subkey of the vault key that never leaves the crate. The
//! message is opaque bytes to the core.
//!
//! The key cannot be read through the API, so the known answer is built from the other
//! end: the test takes the vault key out of an enclave slot it added itself (the API's own
//! way for a KEK holder), derives the MAC key with the `hkdf` crate and computes the MAC
//! with the `hmac` crate, and the wrapper must agree. Fixed-key vectors pinned from a
//! second implementation are in the unit tests of `crypto.rs`.

mod common;

use common::*;
use hmac::Mac;
use vault_core::{KdfParams, LockedVault, SecretVec, UnlockedVault, Uuid};

const MSG: &[u8] = b"vault/touch-policy/v1 \x00\x01\x02 any bytes at all";
const NOW: u64 = 1_800_000_000_000;

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut mac = <hmac::Hmac<sha2::Sha256> as Mac>::new_from_slice(key).unwrap();
    mac.update(msg);
    mac.finalize().into_bytes().into()
}

/// 01 §3 computed outside the crate for the vault saved in `bytes`:
/// `HMAC-SHA256(HKDF-SHA256(vault_key, vault_id, "vault/local-state-mac/v1"), msg)`.
fn expected(bytes: &[u8], msg: &[u8]) -> [u8; 32] {
    let vault_id = LockedVault::parse(bytes).unwrap().vault_id();
    let vault_key = vault_key_with(bytes, &pw());
    let key = hkdf_of(&vault_key, vault_id, b"vault/local-state-mac/v1");
    hmac_sha256(key.as_ref(), msg)
}

fn fresh_kdf(salt: u8) -> KdfParams {
    let mut kdf = KdfParams::for_tests();
    kdf.salt = [salt; 32];
    kdf
}

/// The wrapper computes exactly the construction of 01 §3, for a new vault and for every
/// format version's fixture, for several messages including the empty one, and it is
/// deterministic. `verify` accepts what `compute` returns.
#[test]
fn the_mac_is_hmac_sha256_under_the_hkdf_subkey_with_its_own_label() {
    let mut fresh = new_vault();
    populate(&mut fresh, 2);
    // The `v5-from-*` rows: committed files at 5, one with a twice-rotated key (2026-12-22,
    // removal of formats 1 to 4, package 4c).
    let files: [(&str, Vec<u8>); 3] = [
        ("new", fresh.serialize()),
        (
            "v5-from-v1-basic",
            include_bytes!("fixtures/v5-from-v1-basic.vault").to_vec(),
        ),
        (
            "v5-from-v4-epoch",
            include_bytes!("fixtures/v5-from-v4-epoch.vault").to_vec(),
        ),
    ];
    let long = vec![0xA7u8; 100_000];
    for (name, bytes) in &files {
        let v = unlock(bytes).unwrap();
        for msg in [MSG, b"", b"\x00", &long[..]] {
            let mac = v.local_state_mac(msg);
            assert_eq!(mac, expected(bytes, msg), "{name}");
            assert_eq!(mac, v.local_state_mac(msg), "{name}: deterministic");
            assert!(v.verify_local_state_mac(msg, &mac), "{name}");
        }
    }
}

/// Domain separation by the HKDF `info`: the MAC is keyed with none of the other values
/// derived from the vault key (nor with the vault key itself), and the MAC key is none of
/// them. In particular the public `local_state_tag` is neither the key nor a MAC.
#[test]
fn the_mac_key_is_separate_from_the_tag_and_from_every_subkey() {
    let v = new_vault();
    let bytes = v.serialize();
    let vault_key = vault_key_with(&bytes, &pw());
    let mac_key = hkdf_of(&vault_key, v.vault_id(), b"vault/local-state-mac/v1");
    let mac = v.local_state_mac(MSG);
    assert_eq!(mac, hmac_sha256(mac_key.as_ref(), MSG));
    let labels: [&[u8]; 4] = [
        b"vault/local-state/v1",
        b"vault/item/v1",
        b"vault/manifest/v1",
        b"vault/attachment/v1",
    ];
    for info in labels {
        let other = hkdf_of(&vault_key, v.vault_id(), info);
        assert_ne!(other.as_ref(), mac_key.as_ref());
        assert_ne!(hmac_sha256(other.as_ref(), MSG), mac);
    }
    assert_eq!(
        hkdf_of(&vault_key, v.vault_id(), b"vault/local-state/v1").as_ref(),
        &v.local_state_tag()
    );
    assert_ne!(hmac_sha256(&v.local_state_tag(), MSG), mac);
    assert_ne!(hmac_sha256(vault_key.as_ref(), MSG), mac);
    assert_ne!(mac, v.local_state_tag());
}

/// Different messages give different MACs; different vaults (another key and another id)
/// give different MACs for one message and do not verify each other's.
#[test]
fn another_message_or_another_vault_gives_another_mac() {
    let a = new_vault();
    let b = new_vault();
    assert_ne!(a.vault_id(), b.vault_id());
    let mac = a.local_state_mac(MSG);
    assert_ne!(mac, b.local_state_mac(MSG));
    assert!(!b.verify_local_state_mac(MSG, &mac));
    assert!(!a.verify_local_state_mac(MSG, &b.local_state_mac(MSG)));

    let mut seen = std::collections::BTreeSet::new();
    let mut msg = MSG.to_vec();
    for i in 0..64u8 {
        assert!(seen.insert(a.local_state_mac(&msg)), "message {i}");
        msg.push(i);
    }
    // A label is part of the message: the same payload under two labels is two MACs.
    assert_ne!(
        a.local_state_mac(b"vault/touch-policy/v1\x00payload"),
        a.local_state_mac(b"vault/touch-policy/v2\x00payload")
    );
}

/// `verify` accepts the right MAC and refuses every one-bit change of the MAC, every
/// one-bit change of the message, a truncated MAC of every length, the empty MAC and a
/// MAC with a byte appended.
#[test]
fn verify_accepts_the_mac_and_refuses_any_bit_flip_or_truncation() {
    let v = new_vault();
    let mac = v.local_state_mac(MSG);
    assert!(v.verify_local_state_mac(MSG, &mac));
    for bit in 0..256 {
        let mut bad = mac;
        bad[bit / 8] ^= 1 << (bit % 8);
        assert!(!v.verify_local_state_mac(MSG, &bad), "mac bit {bit}");
    }
    for bit in 0..MSG.len() * 8 {
        let mut bad = MSG.to_vec();
        bad[bit / 8] ^= 1 << (bit % 8);
        assert!(!v.verify_local_state_mac(&bad, &mac), "message bit {bit}");
    }
    for len in 0..32 {
        assert!(!v.verify_local_state_mac(MSG, &mac[..len]), "{len} bytes");
    }
    let mut longer = mac.to_vec();
    longer.push(0);
    assert!(!v.verify_local_state_mac(MSG, &longer));
    assert!(!v.verify_local_state_mac(&MSG[..MSG.len() - 1], &mac));
    let mut extended = MSG.to_vec();
    extended.push(0);
    assert!(!v.verify_local_state_mac(&extended, &mac));
    assert!(!v.verify_local_state_mac(b"", &mac));
    assert!(!v.verify_local_state_mac(MSG, &[0u8; 32]));
}

/// Available on every vault however it was opened, with the same result for the same key:
/// after `create`, `unlock`, `unlock_with_kek` and (feature `sync`) `unlock_with_key`.
#[test]
fn the_mac_is_available_after_create_unlock_and_unlock_with_kek() {
    let mut created = new_vault();
    populate(&mut created, 1);
    let mac = created.local_state_mac(MSG);
    let kek = SecretVec::new(vec![0x5E; 32]);
    let slot = created.add_enclave_slot(&kek, NOW);
    assert_eq!(
        created.local_state_mac(MSG),
        mac,
        "a slot change keeps the key"
    );
    let bytes = created.serialize();
    assert_eq!(mac, expected(&bytes, MSG));

    let locked = LockedVault::parse(&bytes).unwrap();
    let by_password = locked.unlock(&pw()).unwrap();
    let by_kek = locked.unlock_with_kek(slot, &kek).unwrap();
    for (how, v) in [("unlock", &by_password), ("unlock_with_kek", &by_kek)] {
        assert_eq!(v.local_state_mac(MSG), mac, "{how}");
        assert!(v.verify_local_state_mac(MSG, &mac), "{how}");
        assert!(created.verify_local_state_mac(MSG, &v.local_state_mac(MSG)));
    }
    #[cfg(feature = "sync")]
    {
        let handle = created.export_vault_key();
        let by_key = locked.unlock_with_key(&handle, device()).unwrap();
        assert_eq!(by_key.local_state_mac(MSG), mac, "unlock_with_key");
        assert!(by_key.verify_local_state_mac(MSG, &mac));
    }
}

/// The test above on a committed file at 5 (`v5-from-v4-basic`), with every step but the
/// upgrade (2026-12-22, removal of formats 1 to 4, package 4c).
#[test]
fn the_mac_changes_with_the_vault_key_and_with_nothing_else_at_5() {
    let mut v = unlock(include_bytes!("fixtures/v5-from-v4-basic.vault")).unwrap();
    v.set_device_id(device());
    assert_eq!(v.header().format_version, vault_core::FORMAT_VERSION);
    the_mac_follows_the_vault_key(v);
}

/// The MAC follows the vault key: unchanged by saves, a password change and slot changes;
/// changed by each of the three key replacements, after which the old MAC no longer
/// verifies and the new one does, also on the reopened file; and adopted with the key by a
/// merge that takes a rotated header. (Until package 5a also on a version 3 vault, with an
/// `upgrade_format` step.)
fn the_mac_follows_the_vault_key(mut v: UnlockedVault) {
    let mac = v.local_state_mac(MSG);
    let same = |v: &UnlockedVault, what: &str| {
        assert_eq!(v.local_state_mac(MSG), mac, "{what}");
        assert!(v.verify_local_state_mac(MSG, &mac), "{what}");
    };
    same(&unlock(&v.serialize()).unwrap(), "save and reopen");
    v.change_password(&pw(), &secret("another"), fresh_kdf(0x71), NOW)
        .unwrap();
    same(&v, "change_password");
    v.change_password(&secret("another"), &pw(), fresh_kdf(0x72), NOW + 1)
        .unwrap();
    let id = v.insert(sample_item(9, NOW), NOW);
    v.delete(id, NOW + 3).unwrap();
    same(&v, "item changes");
    let stale = v.serialize();

    type Rotate = fn(&mut UnlockedVault);
    let rotations: [(&str, Rotate); 3] = [
        ("rotate_vault_key", |v| {
            v.rotate_vault_key(&pw(), NOW + 10).unwrap();
        }),
        ("change_password_and_rotate", |v| {
            v.change_password_and_rotate(&pw(), &pw(), fresh_kdf(0x73), NOW + 10)
                .unwrap();
        }),
        ("replace_attachment_refs_and_rotate", |v| {
            v.replace_attachment_refs_and_rotate(&[], &pw(), None, None, NOW + 10)
                .unwrap();
        }),
    ];
    let mut seen = vec![mac];
    for (name, rotate) in rotations {
        let mut rotated = unlock(&stale).unwrap();
        rotated.set_device_id(device());
        rotate(&mut rotated);
        let new = rotated.local_state_mac(MSG);
        assert!(!seen.contains(&new), "{name}: a new key, a new MAC");
        assert!(
            !rotated.verify_local_state_mac(MSG, &mac),
            "{name}: the old MAC"
        );
        assert!(rotated.verify_local_state_mac(MSG, &new), "{name}");
        let bytes = rotated.serialize();
        assert_eq!(new, expected(&bytes, MSG), "{name}");
        assert_eq!(unlock(&bytes).unwrap().local_state_mac(MSG), new, "{name}");
        seen.push(new);

        // A device still on the old key takes the rotated header and key in a merge, and
        // its MAC with them.
        let mut behind = unlock(&stale).unwrap();
        behind.set_device_id(Uuid::from_u128(0xBE));
        assert!(behind.merge_from(&rotated).unwrap().header_updated);
        assert_eq!(behind.local_state_mac(MSG), new, "{name}: after the merge");
        assert!(!behind.verify_local_state_mac(MSG, &mac), "{name}");
    }
}
