//! Security review 2026-12-04 L-52: `password` slots that anyone able to write a file
//! below format version 3 can add to its header (nothing there binds the slot set to a key
//! holder's choice) are never carried into a header that is. Only the slots that the
//! password actually used verifies stay: the KEK derived from it unwraps them, to the vault
//! key the session runs on.
//!
//! - a never-stamped file: dropped at every unlock that opened a password slot;
//! - every file below 3, stamped or not: dropped by `upgrade_format`, `change_password` and
//!   the three rotations;
//! - a session opened through a key slot keeps them (it can verify none and must not drop
//!   the genuine one) and cannot move them into a version 3 or 4 header;
//! - version 3 and 4 headers, which the manifest binds whole, keep every password slot.
//!
//! Security scan 2026-12-05 finding 25 (owner decision 2026-12-07): the same unlock, one
//! that opened a password slot of a never-stamped file below version 3, also drops every
//! slot of another known kind (`enclave`, `recovery`). A password verifies none of them,
//! and the first save used to stamp the header and bind them (255 planted ones: a 36 KiB
//! header no slot could be added to). An unlock through a key slot or with the vault key
//! keeps them, a stamped header keeps them, version 3 and 4 keep them.

mod common;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use common::*;
use rand::RngCore;
use vault_core::format::{VaultFile, slot_aad};
use vault_core::{
    KdfParams, KeySlot, LockedVault, SecretString, SecretVec, Slot, SlotKind, UnlockedVault, Uuid,
    VaultError,
};
use zeroize::Zeroizing;

/// `v4-basic` upgraded to 5 (`tests/fixtures_v5.rs`): a committed file at 5 with two items.
const V5_FROM_V4_BASIC: &[u8] = include_bytes!("fixtures/v5-from-v4-basic.vault");

const NOW: u64 = 1_800_000_000_000;

fn new_pw() -> SecretString {
    secret("a new password nobody has seen")
}

fn fresh_kdf(salt: u8) -> KdfParams {
    let mut kdf = KdfParams::for_tests();
    kdf.salt = [salt; 32];
    kdf
}

fn header_of(bytes: &[u8]) -> vault_core::Header {
    VaultFile::parse(bytes).unwrap().header
}

fn random<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    rand::rngs::OsRng.fill_bytes(&mut out);
    out
}

/// `Argon2id(password, kdf)` with the `argon2` crate directly (01 §2; ASCII passwords, so
/// NFC is the identity): what anyone can compute for a password of their own.
fn kek_of(password: &str, kdf: &KdfParams) -> Zeroizing<[u8; 32]> {
    assert!(password.is_ascii());
    let params = argon2::Params::new(kdf.m_cost_kib, kdf.t_cost, kdf.p_cost, Some(32)).unwrap();
    let mut kek = Zeroizing::new([0u8; 32]);
    argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
        .hash_password_into(password.as_bytes(), &kdf.salt, kek.as_mut())
        .unwrap();
    kek
}

/// A well-formed slot of `kind` for the file in `bytes`, wrapping `key` under `kek` with the
/// slot AAD of 01 §2: a slot that opens for whoever holds `kek`.
fn slot_wrapping(bytes: &[u8], id: u128, kind: SlotKind, kek: &[u8; 32], key: &[u8; 32]) -> Slot {
    let header = header_of(bytes);
    let id = Uuid::from_u128(id);
    let nonce: [u8; 24] = random();
    let aad = slot_aad(header.format_version, header.vault_id, id, &kind);
    let ct = chacha20poly1305::XChaCha20Poly1305::new_from_slice(kek)
        .unwrap()
        .encrypt(
            chacha20poly1305::XNonce::from_slice(&nonce),
            Payload {
                msg: key,
                aad: &aad,
            },
        )
        .unwrap();
    Slot::Key(KeySlot {
        id,
        kind,
        nonce,
        wrapped_key: ct.try_into().unwrap(),
        created_at: 7,
        extras: Vec::new(),
    })
}

/// A well-formed `password` slot with a random nonce and a random wrapped key: it opens
/// for nobody.
fn random_slot(id: u128) -> Slot {
    Slot::Key(KeySlot {
        id: Uuid::from_u128(id),
        kind: SlotKind::Password,
        nonce: random(),
        wrapped_key: random(),
        created_at: 0,
        extras: Vec::new(),
    })
}

fn password_ids(header: &vault_core::Header) -> Vec<Uuid> {
    header
        .slots
        .iter()
        .filter(|s| s.is_key_of(SlotKind::Password))
        .map(Slot::id)
        .collect()
}

/// The id of the one password slot the fixture came with.
fn genuine_id(bytes: &[u8]) -> Uuid {
    let ids = password_ids(&header_of(bytes));
    assert_eq!(ids.len(), 1, "the fixture has one password slot");
    ids[0]
}

fn open(bytes: &[u8], password: &SecretString) -> Result<UnlockedVault, VaultError> {
    let mut v = LockedVault::parse(bytes)?.unlock(password)?;
    v.set_device_id(device());
    Ok(v)
}

fn slot_ids(v: &UnlockedVault) -> Vec<Uuid> {
    v.slots().map(|(id, _)| id).collect()
}

/// The calls that verify a password and rewrite the password slots. Each returns the
/// password that opens the vault afterwards and whether the call ends at the current
/// format version.
type Rewrite = fn(&mut UnlockedVault, &SecretString) -> Result<SecretString, VaultError>;

fn rewrites() -> [(&'static str, bool, Rewrite); 5] {
    [
        ("change_password", false, |v, old| {
            v.change_password(old, &new_pw(), fresh_kdf(0x61), NOW)
                .map(|()| new_pw())
        }),
        ("rotate_vault_key", true, |v, old| {
            v.rotate_vault_key(old, NOW).map(|()| old.clone())
        }),
        ("change_password_and_rotate", true, |v, old| {
            v.change_password_and_rotate(old, &new_pw(), fresh_kdf(0x62), NOW)
                .map(|()| new_pw())
        }),
        ("replace_attachment_refs_and_rotate", true, |v, old| {
            let swaps = complete_swaps(v);
            v.replace_attachment_refs_and_rotate(&swaps, old, None, None, NOW)
                .map(|()| old.clone())
        }),
        (
            "replace_attachment_refs_and_rotate, new password",
            true,
            |v, old| {
                let swaps = complete_swaps(v);
                let (new, kdf) = (new_pw(), fresh_kdf(0x63));
                v.replace_attachment_refs_and_rotate(&swaps, old, Some(&new), Some(kdf), NOW)
                    .map(|()| new_pw())
            },
        ),
    ]
}

/// [`rewrites`] without `upgrade_format`: the calls a vault at 5 has (the upgrade is a
/// no-op there and goes with formats 1 to 4).
fn rewrites_at_5() -> Vec<(&'static str, bool, Rewrite)> {
    let calls = rewrites().into_iter();
    calls
        .filter(|(call, ..)| *call != "upgrade_format")
        .collect()
}

/// A swap for every reference the vault holds (I-35: a rotation's swap set is complete).
fn complete_swaps(v: &UnlockedVault) -> Vec<(Uuid, Uuid, vault_core::AttachmentRef)> {
    v.attachment_refs()
        .map(|(item, r)| {
            let new = vault_core::attachment::new_ref(&r.name, r.size, r.added_at).unwrap();
            (item, r.id, new)
        })
        .collect()
}

trait Expose {
    fn expose(&self) -> &str;
}

impl Expose for SecretString {
    fn expose(&self) -> &str {
        vault_core::ExposeSecret::expose_secret(self)
    }
}

// ---------------------------------------------------------------------------------------
// Authenticated headers keep every password slot
// ---------------------------------------------------------------------------------------

/// A version 3 or 4 vault with two password slots under two passwords, the second put into
/// the header by a key holder (the format allows several; no call adds one).
fn two_password_slots(bytes: &[u8]) -> (Vec<u8>, SecretString) {
    let second = secret("the other password that also opens it");
    let kdf = header_of(bytes).kdf;
    let slot = slot_wrapping(
        bytes,
        0x7B01,
        SlotKind::Password,
        &kek_of(second.expose(), &kdf),
        &vault_key_with(bytes, &pw()),
    );
    let out = rewrite_with_key(bytes, |f| f.header.slots.push(slot));
    (out, second)
}

/// From version 3 on the manifest binds the whole header, so every slot in it was written
/// by a key holder: both password slots stay through the unlock, a save, a password
/// change and every rotation, whichever password authorised the call, including a
/// password slot that opens for nobody. On a vault created at 5 and on a committed file at
/// 5 with a past (`v5-from-v4-basic`). (Until 2026-12-22 `version_3_and_4_headers_...`,
/// on `v3-basic` and a fresh vault, with the upgrade from 3 among the calls and its no-op
/// on the fresh vault pinned; both go with formats 1 to 4.)
#[test]
fn version_5_headers_keep_every_password_slot() {
    let mut fresh = new_vault();
    populate(&mut fresh, 2);
    for (name, bytes) in [
        ("v5-from-v4-basic", V5_FROM_V4_BASIC.to_vec()),
        ("fresh", fresh.serialize()),
    ] {
        let (file, second) = two_password_slots(&bytes);
        let ids = password_ids(&header_of(&file));
        assert_eq!(ids.len(), 2);
        for by in [pw(), second.clone()] {
            let v = open(&file, &by).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(slot_ids(&v), ids, "{name}: unlock");
            assert_eq!(
                password_ids(&header_of(&v.serialize())),
                ids,
                "{name}: save"
            );
            for (call, _, rewrite) in rewrites_at_5() {
                let what = format!("{name}: {call}");
                let mut v = open(&file, &by).unwrap();
                let password = rewrite(&mut v, &by).unwrap_or_else(|e| panic!("{what}: {e}"));
                let saved = v.serialize();
                let header = header_of(&saved);
                assert_eq!(password_ids(&header).len(), 2, "{what}");
                assert_eq!(header.slots.len(), 2, "{what}");
                assert_vaults_eq(&v, &open(&saved, &password).unwrap());
                // Both slots open for the resulting password (the old rule, unchanged).
                let slots = password_ids(&header);
                for keep in 0..2 {
                    let mut alone = open(&saved, &password).unwrap();
                    alone.remove_slot(slots[1 - keep], NOW + 5).unwrap();
                    open(&alone.serialize(), &password)
                        .unwrap_or_else(|e| panic!("{what}, slot {keep}: {e}"));
                }
            }
        }

        // A password slot nobody can open, written by a key holder: bound, so kept.
        let dead = rewrite_with_key(&bytes, |f| f.header.slots.push(random_slot(0x7C01)));
        let v = open(&dead, &pw()).unwrap();
        assert_eq!(v.slots().count(), 2, "{name}");
        for (call, _, rewrite) in rewrites_at_5() {
            let mut v = open(&dead, &pw()).unwrap();
            rewrite(&mut v, &pw()).unwrap();
            assert_eq!(v.slots().count(), 2, "{name}: {call}");
        }
    }
}

// ---------------------------------------------------------------------------------------
// Other known slot kinds (security scan 2026-12-05 finding 25)
// ---------------------------------------------------------------------------------------

/// A well-formed slot of `kind` with a random nonce and a random wrapped key: what anyone
/// can write, and what an `enclave` slot whose KEK sits in someone's Keychain looks like.
fn random_slot_of(id: u128, kind: SlotKind) -> Slot {
    let Slot::Key(mut slot) = random_slot(id) else {
        unreachable!()
    };
    slot.kind = kind;
    Slot::Key(slot)
}

fn enclave_kek() -> SecretVec<u8> {
    SecretVec::new(vec![0x3E; 32])
}

/// Headers from version 3 on are bound whole by the manifest: every slot of every kind a
/// key holder wrote stays through a password unlock and a save. On the files at 5 of
/// [`version_5_headers_keep_every_password_slot`]. (Until 2026-12-22
/// `version_3_and_4_headers_...`, on `v3-basic` and a fresh vault.)
#[test]
fn version_5_headers_keep_every_enclave_and_recovery_slot() {
    let mut fresh = new_vault();
    populate(&mut fresh, 2);
    for (name, bytes) in [
        ("v5-from-v4-basic", V5_FROM_V4_BASIC.to_vec()),
        ("fresh", fresh.serialize()),
    ] {
        let genuine = genuine_id(&bytes);
        let mut v = open(&bytes, &pw()).unwrap();
        let enclave = v.add_enclave_slot(&enclave_kek(), NOW);
        let file = rewrite_with_key(&v.serialize(), |f| {
            for i in 0..20 {
                let kind = if i % 2 == 0 {
                    SlotKind::Enclave
                } else {
                    SlotKind::Recovery
                };
                f.header.slots.push(random_slot_of(0x9600 + i, kind));
            }
        });
        let v = open(&file, &pw()).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(v.slots().count(), 22, "{name}: unlock");
        assert_eq!(slot_ids(&v)[..2], [genuine, enclave], "{name}");
        let saved = v.serialize();
        assert_eq!(header_of(&saved).slots.len(), 22, "{name}: save");
        let locked = LockedVault::parse(&saved).unwrap();
        locked.unlock_with_kek(enclave, &enclave_kek()).unwrap();
    }
}
