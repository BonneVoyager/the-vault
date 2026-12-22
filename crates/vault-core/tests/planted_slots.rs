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
    FORMAT_VERSION, KdfParams, KeySlot, LockedVault, SecretString, SecretVec, Slot, SlotKind,
    UnlockedVault, Uuid, VaultError,
};
use zeroize::Zeroizing;

const V1_BASIC: &[u8] = include_bytes!("fixtures/v1-basic.vault");
const V1_EMPTY: &[u8] = include_bytes!("fixtures/v1-empty.vault");
const V1_ATTACH: &[u8] = include_bytes!("fixtures/v1-attach.vault");
const V1_FORWARD: &[u8] = include_bytes!("fixtures/v1-forward.vault");
const V2_BASIC: &[u8] = include_bytes!("fixtures/v2-basic.vault");
const V3_BASIC: &[u8] = include_bytes!("fixtures/v3-basic.vault");

const NOW: u64 = 1_800_000_000_000;
/// A password the planter chose: they can derive its KEK (salt and costs are plaintext).
const PLANTERS: &str = "the planter's own password";

fn planters_pw() -> SecretString {
    secret(PLANTERS)
}

fn new_pw() -> SecretString {
    secret("a new password nobody has seen")
}

fn fresh_kdf(salt: u8) -> KdfParams {
    let mut kdf = KdfParams::for_tests();
    kdf.salt = [salt; 32];
    kdf
}

fn header_len(bytes: &[u8]) -> usize {
    u32::from_be_bytes(bytes[6..10].try_into().unwrap()) as usize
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

/// How many password slots [`plant`] adds.
const PLANTED: usize = 12;

/// What a writer WITHOUT the vault key or the password can add to the header of `bytes`,
/// every slot well-formed and of kind `password`:
///
/// - eight slots with random wrapped keys;
/// - two copies of the genuine slot (same nonce, wrapped key and `created_at`) under other
///   ids, one before the genuine slot and one after it;
/// - a slot under a password of the planter's own, wrapping a key of the planter's own
///   with the correct AAD (it opens for that password);
/// - one more random slot at the very front.
///
/// The genuine slot ends up in the middle. Returns the edited header's slots; the caller
/// decides how they get into a file (a plain `rewrite` for a never-stamped file, a key
/// holder's blind save for a stamped one).
fn plant(bytes: &[u8]) -> impl FnOnce(&mut VaultFile) + use<> {
    let header = header_of(bytes);
    let genuine = genuine_id(bytes);
    let planters_kek = kek_of(PLANTERS, &header.kdf);
    let own = slot_wrapping(bytes, 0x9100, SlotKind::Password, &planters_kek, &random());
    move |f: &mut VaultFile| {
        let at = f.header.slots.iter().position(|s| s.id() == genuine);
        let at = at.unwrap();
        let copy = |id: u128| {
            let mut slot = f.header.slots[at].as_key().unwrap().clone();
            slot.id = Uuid::from_u128(id);
            Slot::Key(slot)
        };
        let (before, after) = (copy(0x9200), copy(0x9201));
        f.header.slots.insert(at, before);
        f.header.slots.insert(0, random_slot(0x9300));
        f.header.slots.push(after);
        f.header.slots.push(own);
        for i in 0..8 {
            f.header.slots.push(random_slot(0x9400 + i));
        }
    }
}

/// `bytes` (never stamped) with [`plant`]'s slots: a plain edit, no key.
fn planted(bytes: &[u8]) -> Vec<u8> {
    let h = header_of(bytes);
    assert!(h.format_version < 3 && h.slots_modified_at.is_none());
    let out = rewrite(bytes, plant(bytes));
    assert_eq!(
        password_ids(&header_of(&out)).len(),
        1 + PLANTED,
        "all planted slots parse"
    );
    out
}

/// A STAMPED file below version 3 holding [`plant`]'s slots under its v1.1 digest: what the
/// blind first save of a planted never-stamped file leaves (L-02), by a build from before
/// this fix or by a session that could verify no password slot.
fn planted_and_stamped(bytes: &[u8]) -> Vec<u8> {
    let h = header_of(bytes);
    assert!(h.format_version < 3 && h.slots_modified_at.is_some());
    rewrite_with_key(bytes, plant(bytes))
}

fn open(bytes: &[u8], password: &SecretString) -> Result<UnlockedVault, VaultError> {
    let mut v = LockedVault::parse(bytes)?.unlock(password)?;
    v.set_device_id(device());
    Ok(v)
}

fn slot_ids(v: &UnlockedVault) -> Vec<Uuid> {
    v.slots().map(|(id, _)| id).collect()
}

fn is_planted(id: Uuid) -> bool {
    (0x9100..0x9500).contains(&id.as_u128())
}

/// The file `v` saves holds exactly one password slot and no planted one, opens with
/// `password` to the same items, refuses the planter's password, and its header is as
/// small as a one-password-slot header is.
fn assert_clean(v: &UnlockedVault, password: &SecretString, what: &str) -> Vec<u8> {
    let saved = v.serialize();
    let header = header_of(&saved);
    assert_eq!(password_ids(&header).len(), 1, "{what}: one password slot");
    assert!(
        header.slots.iter().all(|s| !is_planted(s.id())),
        "{what}: no planted slot"
    );
    let reopened = open(&saved, password).unwrap_or_else(|e| panic!("{what}: {e}"));
    assert_vaults_eq(v, &reopened);
    assert_eq!(
        open(&saved, &planters_pw()).unwrap_err(),
        VaultError::WrongPassword,
        "{what}: the planter's password"
    );
    saved
}

/// The calls that verify a password and rewrite the password slots. Each returns the
/// password that opens the vault afterwards and whether the call ends at the current
/// format version.
type Rewrite = fn(&mut UnlockedVault, &SecretString) -> Result<SecretString, VaultError>;

fn rewrites() -> [(&'static str, bool, Rewrite); 6] {
    [
        ("upgrade_format", true, |v, old| {
            v.upgrade_format(old, NOW).map(|()| old.clone())
        }),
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

/// A swap for every reference the vault holds (I-35: a rotation's swap set is complete).
fn complete_swaps(v: &UnlockedVault) -> Vec<(Uuid, Uuid, vault_core::AttachmentRef)> {
    v.attachment_refs()
        .map(|(item, r)| {
            let new = vault_core::attachment::new_ref(&r.name, r.size, r.added_at).unwrap();
            (item, r.id, new)
        })
        .collect()
}

// ---------------------------------------------------------------------------------------
// A never-stamped file, opened with the password
// ---------------------------------------------------------------------------------------

/// The reviewer's shape on every never-stamped fixture: the locked vault still shows the
/// file as it is, the password opens it, and the open vault holds the genuine slot alone,
/// in a header that a save writes at a few hundred bytes instead of carrying every planted
/// slot along. Three saves do not bring anything back.
#[test]
fn a_password_unlock_of_a_never_stamped_file_keeps_only_the_slot_the_password_opened() {
    for (name, fixture) in [
        ("v1-basic", V1_BASIC),
        ("v1-empty", V1_EMPTY),
        ("v1-attach", V1_ATTACH),
    ] {
        let genuine = genuine_id(fixture);
        let file = planted(fixture);
        let locked = LockedVault::parse(&file).unwrap();
        assert_eq!(locked.slots().count(), 1 + PLANTED, "{name}: as on disk");
        // The planter's password opens the planter's slot, to a key that opens nothing.
        assert!(
            matches!(
                locked.unlock(&planters_pw()),
                Err(VaultError::Tampered(_) | VaultError::WrongPassword)
            ),
            "{name}"
        );

        let v = open(&file, &pw()).unwrap();
        assert_eq!(slot_ids(&v), [genuine], "{name}");
        assert_vaults_eq(&v, &open(fixture, &pw()).unwrap());
        let mut bytes = assert_clean(&v, &pw(), name);
        assert!(
            header_len(&bytes) < header_len(fixture) + 64,
            "{name}: {} bytes, the fixture's own header plus the first stamp",
            header_len(&bytes)
        );
        assert!(header_len(&file) > 1_800, "{name}: the planted header");
        for save in 0..3 {
            let v = open(&bytes, &pw()).unwrap();
            assert_eq!(slot_ids(&v), [genuine], "{name}, save {save}");
            bytes = v.serialize();
        }
        assert_eq!(
            header_of(&bytes).format_version,
            1,
            "{name}: a save never upgrades"
        );
    }
}

/// The review's own file: 255 copies of the genuine slot under other ids fill the header
/// to the slot cap (37 KiB). The password opens it to one slot, and the upgrade writes a
/// version 4 header of a few hundred bytes with that one slot.
#[test]
fn the_reviewers_255_copied_slots_do_not_reach_the_version_4_header() {
    for (name, fixture) in [("v1-empty", V1_EMPTY), ("v1-basic", V1_BASIC)] {
        let genuine = genuine_id(fixture);
        let file = rewrite(fixture, |f| {
            for i in 0..255u128 {
                let mut slot = f.header.slots[0].as_key().unwrap().clone();
                slot.id = Uuid::from_u128(0x9500 + i);
                f.header.slots.push(Slot::Key(slot));
            }
        });
        assert!(header_len(&file) > 37_000, "{name}: {}", header_len(&file));
        let mut v = open(&file, &pw()).unwrap();
        assert_eq!(slot_ids(&v), [genuine], "{name}");
        for _ in 0..3 {
            let saved = v.serialize();
            assert!(header_len(&saved) < 400, "{name}: {}", header_len(&saved));
            v = open(&saved, &pw()).unwrap();
        }
        v.upgrade_format(&pw(), NOW).unwrap();
        let upgraded = v.serialize();
        let header = header_of(&upgraded);
        assert_eq!(header.format_version, FORMAT_VERSION);
        assert_eq!(password_ids(&header), [genuine], "{name}");
        assert_eq!(header.slots.len(), 1, "{name}");
        assert!(
            header_len(&upgraded) < 400,
            "{name}: {}",
            header_len(&upgraded)
        );
        assert_vaults_eq(&v, &open(&upgraded, &pw()).unwrap());
    }
}

/// `v1-forward.vault` (never stamped, with an opaque slot by design): the planted
/// password slots go with the opaque one, the genuine slot stays.
#[test]
fn the_forward_fixture_keeps_its_one_genuine_password_slot() {
    let genuine = genuine_id(V1_FORWARD);
    assert_eq!(header_of(V1_FORWARD).slots.len(), 2, "password + opaque");
    let file = planted(V1_FORWARD);
    let v = open(&file, &pw()).unwrap();
    assert_eq!(slot_ids(&v), [genuine]);
    assert_clean(&v, &pw(), "v1-forward");
}

/// Every call that rewrites the password slots, on a never-stamped planted file opened
/// with the password: one password slot afterwards, the file opens with the resulting
/// password only, and the calls that end at version 4 bind a header of one slot.
#[test]
fn every_slot_rewrite_after_a_password_unlock_leaves_one_password_slot() {
    for (name, fixture) in [("v1-basic", V1_BASIC), ("v1-attach", V1_ATTACH)] {
        let genuine = genuine_id(fixture);
        let file = planted(fixture);
        for (call, upgrades, rewrite) in rewrites() {
            let what = format!("{name}: {call}");
            let mut v = open(&file, &pw()).unwrap();
            let password = rewrite(&mut v, &pw()).unwrap_or_else(|e| panic!("{what}: {e}"));
            let saved = assert_clean(&v, &password, &what);
            let header = header_of(&saved);
            assert_eq!(header.format_version == FORMAT_VERSION, upgrades, "{what}");
            assert_eq!(header.slots.len(), 1, "{what}");
            assert!(header_len(&saved) < 400, "{what}: {}", header_len(&saved));
            // The calls that keep the password keep the slot's id; the others replace it.
            let kept_id = password.expose() == PASSWORD;
            assert_eq!(password_ids(&header) == [genuine], kept_id, "{what}");
        }
    }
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
// A stamped file below version 3 (the blind first save of a planted file)
// ---------------------------------------------------------------------------------------

/// A stamp below version 3 keeps the slots at unlock (the slot set is under the v1.1
/// digest, and two devices must not hold different sets under one stamp), exactly as it
/// keeps opaque slots. It does not carry them through a rewrite of the password slots:
/// each such call leaves one password slot, so none of them is bound by a version 4
/// manifest or comes out of a password change wrapped like a genuine one.
#[test]
fn a_stamped_header_below_3_keeps_planted_slots_at_unlock_and_loses_them_at_every_rewrite() {
    let stamped_v1 = stamped_v1_bytes();
    for (name, fixture) in [("v1 stamped", &stamped_v1[..]), ("v2-basic", V2_BASIC)] {
        let genuine = genuine_id(fixture);
        let file = planted_and_stamped(fixture);
        let v = open(&file, &pw()).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(v.slots().count(), 1 + PLANTED, "{name}: kept at unlock");
        let saved = v.serialize();
        assert_eq!(
            header_of(&saved).slots.len(),
            1 + PLANTED,
            "{name}: and at a save"
        );
        // The file-writer's edit of a stamped header is still what it always was.
        let by_hand = rewrite(fixture, plant(fixture));
        assert!(
            matches!(open(&by_hand, &pw()), Err(VaultError::Tampered(_))),
            "{name}: planted without the key"
        );

        for (call, upgrades, rewrite) in rewrites() {
            let what = format!("{name}: {call}");
            let mut v = open(&file, &pw()).unwrap();
            let password = rewrite(&mut v, &pw()).unwrap_or_else(|e| panic!("{what}: {e}"));
            let saved = assert_clean(&v, &password, &what);
            let header = header_of(&saved);
            assert_eq!(header.format_version == FORMAT_VERSION, upgrades, "{what}");
            assert_eq!(header.slots.len(), 1, "{what}");
            let kept_id = password.expose() == PASSWORD;
            assert_eq!(password_ids(&header) == [genuine], kept_id, "{what}");
        }
    }
}

/// Why the rewrites cover stamped headers. Device A opened the planted never-stamped file
/// with the password and holds one slot; device B's file is the blind save of the same
/// planted file, stamped 1 under a greater device id. The header merge takes B's header
/// (equal stamps, greater device id), planted slots included: a stamped peer header is
/// adopted whole. A's upgrade then drops them again.
#[test]
fn planted_slots_adopted_from_a_peers_blind_save_are_dropped_by_the_upgrade() {
    let genuine = genuine_id(V1_BASIC);
    let file = planted(V1_BASIC);
    let mut a = open(&file, &pw()).unwrap();
    a.set_device_id(Uuid::from_u128(1));
    assert_eq!(slot_ids(&a), [genuine]);

    // B: the same planted file saved blind (stamp 1, B's device id) by a key holder that
    // kept every slot, which is what a build from before this fix wrote.
    let b_device = Uuid::from_u128(u128::MAX);
    let mut blind = open(&file, &pw()).unwrap();
    blind.set_device_id(b_device);
    let blind_saved = blind.serialize();
    let planted_header = header_of(&file);
    let b_file = rewrite_with_key(&blind_saved, |f| f.header.slots = planted_header.slots);
    let b = open(&b_file, &pw()).unwrap();
    assert_eq!(b.slots().count(), 1 + PLANTED);
    assert_eq!(b.header().slots_device_id, Some(b_device));

    // A saved too (stamp 1, device 1) and merges B's file.
    let mut a = open(&a.serialize(), &pw()).unwrap();
    a.set_device_id(Uuid::from_u128(1));
    let report = a.merge_from(&b).unwrap();
    assert!(report.header_updated);
    assert_eq!(
        a.slots().count(),
        1 + PLANTED,
        "the stamped peer header came whole"
    );

    a.upgrade_format(&pw(), NOW).unwrap();
    assert_eq!(slot_ids(&a), [genuine]);
    assert_clean(&a, &pw(), "after the merge and the upgrade");
}

// ---------------------------------------------------------------------------------------
// A session opened through a key slot
// ---------------------------------------------------------------------------------------

/// A never-stamped planted file that also holds a genuine `enclave` slot (written by a
/// build from before the header stamp existed), and the KEK of that slot.
fn planted_with_enclave(fixture: &[u8]) -> (Vec<u8>, Uuid, SecretVec<u8>) {
    let kek = [0x3Eu8; 32];
    let vault_key = vault_key_with(fixture, &pw());
    let enclave = slot_wrapping(fixture, 0xE0C1, SlotKind::Enclave, &kek, &vault_key);
    let id = enclave.id();
    let with_enclave = rewrite(fixture, |f| f.header.slots.push(enclave));
    let out = rewrite(&with_enclave, plant(fixture));
    (out, id, SecretVec::new(kek.to_vec()))
}

/// A Touch ID session on a never-stamped file cannot verify any password slot and must
/// not drop the genuine one, so it keeps them all and a save writes them back (as it
/// writes the enclave slots back). What it cannot do is move them into a version 3 or 4
/// header: the version moves only through calls that take the password, and
///
/// - the planter's password is refused by every one of them, although its KEK opens the
///   planter's slot (that slot does not hold this vault's key), and nothing changes;
/// - the real password leaves one password slot.
#[test]
fn a_key_slot_session_keeps_unverified_password_slots_and_cannot_bind_them() {
    let genuine = genuine_id(V1_BASIC);
    let (file, enclave, kek) = planted_with_enclave(V1_BASIC);
    let session = || {
        let locked = LockedVault::parse(&file).unwrap();
        let mut v = locked.unlock_with_kek(enclave, &kek).unwrap();
        v.set_device_id(device());
        v
    };
    let v = session();
    assert_eq!(v.header().slots_modified_at, None);
    assert_eq!(
        v.slots().count(),
        2 + PLANTED,
        "every slot of a known kind is kept"
    );
    let saved = v.serialize();
    let header = header_of(&saved);
    assert_eq!(header.format_version, 1, "a save never upgrades");
    assert_eq!(
        header.slots.len(),
        2 + PLANTED,
        "and a save writes them back"
    );
    // The saved file is stamped now; the password and the enclave KEK still open it.
    open(&saved, &pw()).unwrap();
    let locked = LockedVault::parse(&saved).unwrap();
    locked.unlock_with_kek(enclave, &kek).unwrap();

    for (call, upgrades, rewrite) in rewrites() {
        let mut v = session();
        let before = (v.header().clone(), v.local_state_tag());
        assert_eq!(
            rewrite(&mut v, &planters_pw()).unwrap_err(),
            VaultError::WrongPassword,
            "{call}: the planter's password"
        );
        assert_eq!((v.header().clone(), v.local_state_tag()), before, "{call}");
        assert_eq!(v.header().format_version, 1, "{call}");

        let password = rewrite(&mut v, &pw()).unwrap_or_else(|e| panic!("{call}: {e}"));
        let saved = assert_clean(&v, &password, call);
        let header = header_of(&saved);
        assert_eq!(header.format_version == FORMAT_VERSION, upgrades, "{call}");
        let kept_id = password.expose() == PASSWORD;
        assert_eq!(password_ids(&header) == [genuine], kept_id, "{call}");
        // `change_password` leaves the other kinds alone, the rest drop them as always.
        let kinds: Vec<SlotKind> = header.slots.iter().map(Slot::kind).collect();
        match upgrades {
            true => assert_eq!(kinds, [SlotKind::Password], "{call}"),
            false => assert_eq!(kinds, [SlotKind::Password, SlotKind::Enclave], "{call}"),
        }
    }
}

/// `unlock_with_kek` pointed at a `password` slot with that slot's KEK is a password
/// unlock by another door: the same slots are verified and the same ones dropped.
#[test]
fn unlock_with_kek_on_the_password_slot_drops_like_a_password_unlock() {
    let genuine = genuine_id(V1_BASIC);
    let file = planted(V1_BASIC);
    let kek = kek_of(PASSWORD, &header_of(&file).kdf);
    let locked = LockedVault::parse(&file).unwrap();
    let v = locked
        .unlock_with_kek(genuine, &SecretVec::new(kek.to_vec()))
        .unwrap();
    assert_eq!(slot_ids(&v), [genuine]);
    // The copies of the genuine slot under other ids do not open with its KEK.
    for copy in [0x9200, 0x9201] {
        assert_eq!(
            locked
                .unlock_with_kek(Uuid::from_u128(copy), &SecretVec::new(kek.to_vec()))
                .unwrap_err(),
            VaultError::WrongPassword
        );
    }
}

/// The vault-key path (`vault-sync` re-reading the file with the cached key) opens no slot
/// at all: every password slot is kept, and the rewrites drop the unverified ones.
#[cfg(feature = "sync")]
#[test]
fn the_vault_key_path_keeps_unverified_password_slots_and_the_rewrites_drop_them() {
    let genuine = genuine_id(V1_BASIC);
    let file = planted(V1_BASIC);
    let handle = open(&file, &pw()).unwrap().export_vault_key();
    let session = || {
        let locked = LockedVault::parse(&file).unwrap();
        locked.unlock_with_key(&handle, device()).unwrap()
    };
    assert_eq!(session().slots().count(), 1 + PLANTED);
    for (call, _, rewrite) in rewrites() {
        let mut v = session();
        assert_eq!(
            rewrite(&mut v, &planters_pw()).unwrap_err(),
            VaultError::WrongPassword,
            "{call}"
        );
        let password = rewrite(&mut v, &pw()).unwrap_or_else(|e| panic!("{call}: {e}"));
        let saved = assert_clean(&v, &password, call);
        let kept_id = password.expose() == PASSWORD;
        assert_eq!(
            password_ids(&header_of(&saved)) == [genuine],
            kept_id,
            "{call}"
        );
    }
    // A merge never takes the never-stamped header of the file on disk: the password
    // session keeps its one slot whatever the watcher read.
    let mut ours = open(&file, &pw()).unwrap();
    let report = ours.merge_from(&session()).unwrap();
    assert!(!report.header_updated);
    assert_eq!(slot_ids(&ours), [genuine]);
}

// ---------------------------------------------------------------------------------------
// What "verified" means
// ---------------------------------------------------------------------------------------

/// Two genuine password slots in a never-stamped file.
///
/// - Under the SAME password (same KEK, both wrap the vault key): both are verified by one
///   unlock, both stay, and both come through the upgrade.
/// - Under DIFFERENT passwords: an unlock verifies only the one its password opens. The
///   other is dropped, whichever password was used: nothing in such a file tells it from
///   a planted one. (Every rewrite left all password slots under one password before
///   this rule too, so the second password never survived an upgrade or a rotation.)
#[test]
fn of_two_genuine_slots_in_a_never_stamped_file_an_unlock_keeps_those_its_password_opens() {
    let vault_key = vault_key_with(V1_BASIC, &pw());
    let genuine = genuine_id(V1_BASIC);
    let kdf = header_of(V1_BASIC).kdf;
    let second = secret("the other password that also opens it");

    let twin = slot_wrapping(
        V1_BASIC,
        0x7A01,
        SlotKind::Password,
        &kek_of(PASSWORD, &kdf),
        &vault_key,
    );
    let twin_id = twin.id();
    let same = rewrite(&planted(V1_BASIC), |f| f.header.slots.insert(2, twin));
    let mut v = open(&same, &pw()).unwrap();
    assert_eq!(slot_ids(&v), [twin_id, genuine], "header order kept");
    for (call, _, rewrite) in rewrites() {
        let mut v = open(&same, &pw()).unwrap();
        rewrite(&mut v, &pw()).unwrap();
        assert_eq!(v.slots().count(), 2, "{call}: both verified slots");
    }
    v.upgrade_format(&pw(), NOW).unwrap();
    assert_eq!(slot_ids(&v), [twin_id, genuine]);
    // Each of the two opens the upgraded file on its own.
    for keep in [twin_id, genuine] {
        let mut alone = open(&v.serialize(), &pw()).unwrap();
        let other = if keep == genuine { twin_id } else { genuine };
        alone.remove_slot(other, NOW + 1).unwrap();
        open(&alone.serialize(), &pw()).unwrap();
    }

    let other = slot_wrapping(
        V1_BASIC,
        0x7A02,
        SlotKind::Password,
        &kek_of(second.expose(), &kdf),
        &vault_key,
    );
    let other_id = other.id();
    let different = rewrite(&planted(V1_BASIC), |f| f.header.slots.push(other));
    for (password, kept) in [(pw(), genuine), (second.clone(), other_id)] {
        let v = open(&different, &password).unwrap();
        assert_eq!(slot_ids(&v), [kept]);
        let saved = v.serialize();
        open(&saved, &password).unwrap();
        let dropped = if kept == genuine {
            second.clone()
        } else {
            pw()
        };
        assert_eq!(
            open(&saved, &dropped).unwrap_err(),
            VaultError::WrongPassword
        );
    }
}

/// A slot that opens under the real password's KEK but holds ANOTHER key is not verified
/// either (only someone who knows the password can make one): standing after the genuine
/// slot it is dropped at unlock of a never-stamped file and by every rewrite below 3.
#[test]
fn a_slot_under_the_real_kek_that_holds_another_key_is_not_verified() {
    let genuine = genuine_id(V1_BASIC);
    let kek = kek_of(PASSWORD, &header_of(V1_BASIC).kdf);
    let foreign = || slot_wrapping(V1_BASIC, 0x9110, SlotKind::Password, &kek, &random());
    let file = rewrite(V1_BASIC, |f| f.header.slots.push(foreign()));
    let v = open(&file, &pw()).unwrap();
    assert_eq!(slot_ids(&v), [genuine]);

    let stamped = stamped_v1_bytes();
    let foreign = slot_wrapping(&stamped, 0x9110, SlotKind::Password, &kek, &random());
    let file = rewrite_with_key(&stamped, |f| f.header.slots.push(foreign));
    assert_eq!(
        open(&file, &pw()).unwrap().slots().count(),
        2,
        "stamped: kept at unlock"
    );
    for (call, _, rewrite) in rewrites() {
        let mut v = open(&file, &pw()).unwrap();
        let password = rewrite(&mut v, &pw()).unwrap();
        assert_clean(&v, &password, call);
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
/// change, the upgrade from 3 and every rotation, whichever password authorised the call,
/// including a password slot that opens for nobody.
#[test]
fn version_3_and_4_headers_keep_every_password_slot() {
    let mut fresh = new_vault();
    populate(&mut fresh, 2);
    for (name, bytes) in [("v3", V3_BASIC.to_vec()), ("v4", fresh.serialize())] {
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
            for (call, _, rewrite) in rewrites() {
                let what = format!("{name}: {call}");
                let mut v = open(&file, &by).unwrap();
                let password = rewrite(&mut v, &by).unwrap_or_else(|e| panic!("{what}: {e}"));
                let saved = v.serialize();
                let header = header_of(&saved);
                assert_eq!(password_ids(&header).len(), 2, "{what}");
                assert_eq!(header.slots.len(), 2, "{what}");
                assert_vaults_eq(&v, &open(&saved, &password).unwrap());
                // Both slots open for the resulting password (the old rule, unchanged).
                // The upgrade of a vault already at the current version is a no-op: each
                // slot stays under its own password.
                if call == "upgrade_format" && name == "v4" {
                    assert_eq!(password_ids(&header), ids, "{what}");
                    open(&saved, &pw()).unwrap();
                    open(&saved, &second).unwrap();
                    continue;
                }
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
        for (call, _, rewrite) in rewrites() {
            let mut v = open(&dead, &pw()).unwrap();
            rewrite(&mut v, &pw()).unwrap();
            assert_eq!(v.slots().count(), 2, "{name}: {call}");
        }
    }
}

// ---------------------------------------------------------------------------------------
// Other known slot kinds (security scan 2026-12-05 finding 25)
// ---------------------------------------------------------------------------------------

const V1_STAMPED: &[u8] = include_bytes!("fixtures/v1-stamped.vault");

/// A well-formed slot of `kind` with a random nonce and a random wrapped key: what anyone
/// can write, and what an `enclave` slot whose KEK sits in someone's Keychain looks like.
fn random_slot_of(id: u128, kind: SlotKind) -> Slot {
    let Slot::Key(mut slot) = random_slot(id) else {
        unreachable!()
    };
    slot.kind = kind;
    Slot::Key(slot)
}

/// `bytes` (never stamped) with `n` slots appended to its header, `enclave` and `recovery`
/// in turn, ids from `0x9600`: a plain edit, no key.
fn with_planted_key_slots(bytes: &[u8], n: u128) -> Vec<u8> {
    let h = header_of(bytes);
    assert!(h.format_version < 3 && h.slots_modified_at.is_none());
    rewrite(bytes, |f| {
        for i in 0..n {
            let kind = if i % 2 == 0 {
                SlotKind::Enclave
            } else {
                SlotKind::Recovery
            };
            f.header.slots.push(random_slot_of(0x9600 + i, kind));
        }
    })
}

fn kinds(header: &vault_core::Header) -> Vec<SlotKind> {
    header.slots.iter().map(Slot::kind).collect()
}

fn enclave_kek() -> SecretVec<u8> {
    SecretVec::new(vec![0x3E; 32])
}

/// The scan's reproduction, with 100 and with 255 planted slots (255 fill the header to
/// the slot cap: 36 KiB). The locked vault shows the file as it is. The password opens it
/// to the one slot the password verified; the save is a header of a few hundred bytes
/// that parses, carries the first stamp over that one slot and opens with the password
/// again; `try_add_enclave_slot` then has room, and the slot it adds opens the next save.
/// An opaque slot planted beside them goes as before. Before this rule the unlock kept
/// every planted slot, the save bound them, and at 255 the add failed at the cap.
#[test]
fn planted_enclave_and_recovery_slots_go_at_a_password_unlock_of_a_never_stamped_file() {
    let genuine = genuine_id(V1_BASIC);
    let clean = open(V1_BASIC, &pw()).unwrap();
    for n in [100u128, 255] {
        let mut file = with_planted_key_slots(V1_BASIC, n);
        if n < 255 {
            file = rewrite(&file, |f| {
                let id = Uuid::from_u128(0x9700);
                let opaque = vault_core::OpaqueSlot::new(id, "future-kind", vec![]).unwrap();
                f.header.slots.push(Slot::Opaque(opaque));
            });
        }
        let on_disk = 1 + n as usize + usize::from(n < 255);
        let locked = LockedVault::parse(&file).unwrap();
        assert_eq!(locked.slots().count(), on_disk, "{n}: as on disk");
        assert_eq!(locked.header().slots_modified_at, None, "{n}");
        assert!(
            header_len(&file) > if n == 255 { 36_000 } else { 14_000 },
            "{n}: the planted header is {} bytes",
            header_len(&file)
        );
        // Decided from the file as it is: a planted slot is there, and no KEK opens it.
        assert_eq!(
            locked
                .unlock_with_kek(Uuid::from_u128(0x9600), &enclave_kek())
                .unwrap_err(),
            VaultError::WrongPassword,
            "{n}"
        );

        let mut v = open(&file, &pw()).unwrap();
        assert_eq!(slot_ids(&v), [genuine], "{n}: the verified password slot");
        assert_eq!(
            v.header().slots_modified_at,
            None,
            "{n}: not stamped in memory"
        );
        assert_vaults_eq(&v, &clean);
        assert_eq!(
            locked.slots().count(),
            on_disk,
            "{n}: LockedVault unchanged"
        );

        let saved = assert_clean(&v, &pw(), &format!("{n} planted"));
        assert!(header_len(&saved) < 400, "{n}: {}", header_len(&saved));
        let header = header_of(&saved);
        assert_eq!(header.format_version, 1, "{n}: a save never upgrades");
        assert_eq!(header.slots_modified_at, Some(1), "{n}: the first stamp");
        assert_eq!(kinds(&header), [SlotKind::Password], "{n}");
        // No planted id is known to the saved file.
        let relocked = LockedVault::parse(&saved).unwrap();
        assert!(
            matches!(
                relocked.unlock_with_kek(Uuid::from_u128(0x9600), &enclave_kek()),
                Err(VaultError::Malformed(m)) if m.contains("no such slot")
            ),
            "{n}"
        );
        // Three more saves bring nothing back.
        let mut bytes = saved;
        for save in 0..3 {
            let v = open(&bytes, &pw()).unwrap();
            assert_eq!(slot_ids(&v), [genuine], "{n}, save {save}");
            bytes = v.serialize();
            assert!(header_len(&bytes) < 400, "{n}, save {save}");
        }

        // Room for a Touch ID enrolment, straight after the unlock of the planted file.
        let enclave = v
            .try_add_enclave_slot(&enclave_kek(), NOW)
            .unwrap_or_else(|e| panic!("{n}: {e}"));
        let enrolled = v.serialize();
        let header = header_of(&enrolled);
        assert_eq!(kinds(&header), [SlotKind::Password, SlotKind::Enclave]);
        assert_eq!(header.slots_modified_at, Some(NOW), "{n}");
        assert!(
            header_len(&enrolled) < 600,
            "{n}: {}",
            header_len(&enrolled)
        );
        let relocked = LockedVault::parse(&enrolled).unwrap();
        let by_kek = relocked.unlock_with_kek(enclave, &enclave_kek()).unwrap();
        assert_vaults_eq(&by_kek, &clean);
        // The enrolment is under a stamp now: the next password unlock keeps it.
        assert_eq!(
            slot_ids(&open(&enrolled, &pw()).unwrap()),
            [genuine, enclave]
        );

        // And the upgrade from the planted file ends with the one slot as well.
        let mut v = open(&file, &pw()).unwrap();
        v.upgrade_format(&pw(), NOW).unwrap();
        assert_eq!(slot_ids(&v), [genuine], "{n}");
        assert!(header_len(&v.serialize()) < 400, "{n}");
    }
}

/// The same on every never-stamped fixture, and with planted `password` slots beside the
/// planted `enclave` and `recovery` ones: one slot is left, whatever the mix.
#[test]
fn every_never_stamped_fixture_opens_with_the_password_to_its_one_verified_slot() {
    for (name, fixture) in [
        ("v1-basic", V1_BASIC),
        ("v1-empty", V1_EMPTY),
        ("v1-attach", V1_ATTACH),
        ("v1-forward", V1_FORWARD),
    ] {
        let genuine = genuine_id(fixture);
        let file = with_planted_key_slots(&planted(fixture), 40);
        let v = open(&file, &pw()).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(slot_ids(&v), [genuine], "{name}");
        assert_vaults_eq(&v, &open(fixture, &pw()).unwrap());
        let saved = assert_clean(&v, &pw(), name);
        assert_eq!(header_of(&saved).slots.len(), 1, "{name}");
        assert!(header_len(&saved) < 400, "{name}: {}", header_len(&saved));
    }
}

/// `unlock_with_kek` pointed at the `password` slot with that slot's KEK is a password
/// unlock by another door, here too: the planted `enclave` and `recovery` slots go.
#[test]
fn unlock_with_kek_on_the_password_slot_drops_the_other_kinds_like_a_password_unlock() {
    let genuine = genuine_id(V1_BASIC);
    let file = with_planted_key_slots(V1_BASIC, 100);
    let kek = kek_of(PASSWORD, &header_of(&file).kdf);
    let locked = LockedVault::parse(&file).unwrap();
    let v = locked
        .unlock_with_kek(genuine, &SecretVec::new(kek.to_vec()))
        .unwrap();
    assert_eq!(slot_ids(&v), [genuine]);
    assert!(header_len(&v.serialize()) < 400);
}

/// A session that came in through a key slot of a never-stamped file keeps every slot of
/// a known kind, planted or not: it verified no password slot, one of the `enclave` slots
/// is the one it used, and it cannot tell the others from it. Its save writes them all
/// back, and that stamped file keeps them at a password unlock too (the residual the
/// rewrites close: `upgrade_format` and the rotations leave one password slot).
///
/// The accepted cost of the rule, pinned: a password unlock of the never-stamped file
/// itself drops the genuine enclave slot with the planted ones. The slot stops opening the
/// file at that session's first save and is enrolled again.
#[test]
fn a_key_slot_session_keeps_planted_key_slots_and_a_password_unlock_loses_the_genuine_one() {
    let genuine = genuine_id(V1_BASIC);
    let kek = [0x3Eu8; 32];
    let vault_key = vault_key_with(V1_BASIC, &pw());
    let slot = slot_wrapping(V1_BASIC, 0xE0C1, SlotKind::Enclave, &kek, &vault_key);
    let enclave = slot.id();
    let file = with_planted_key_slots(&rewrite(V1_BASIC, |f| f.header.slots.push(slot)), 100);

    let locked = LockedVault::parse(&file).unwrap();
    let mut session = locked.unlock_with_kek(enclave, &enclave_kek()).unwrap();
    session.set_device_id(device());
    assert_eq!(session.header().slots_modified_at, None);
    assert_eq!(session.slots().count(), 102, "every slot of a known kind");
    let saved = session.serialize();
    assert_eq!(
        header_of(&saved).slots.len(),
        102,
        "and a save writes them back"
    );
    assert_eq!(header_of(&saved).slots_modified_at, Some(1));
    let relocked = LockedVault::parse(&saved).unwrap();
    relocked.unlock_with_kek(enclave, &enclave_kek()).unwrap();
    assert_eq!(
        open(&saved, &pw()).unwrap().slots().count(),
        102,
        "under the stamp of that save a password unlock keeps them"
    );
    for (call, upgrades, rewrite) in rewrites() {
        let mut v = open(&saved, &pw()).unwrap();
        rewrite(&mut v, &pw()).unwrap_or_else(|e| panic!("{call}: {e}"));
        // `change_password` leaves the other kinds alone in every version (guarantee 8).
        let left = if upgrades { 1 } else { 102 };
        assert_eq!(v.slots().count(), left, "{call}");
    }

    // The password unlock of the never-stamped file: the password slot alone.
    let v = open(&file, &pw()).unwrap();
    assert_eq!(slot_ids(&v), [genuine]);
    let saved = assert_clean(&v, &pw(), "password unlock");
    let relocked = LockedVault::parse(&saved).unwrap();
    assert!(matches!(
        relocked.unlock_with_kek(enclave, &enclave_kek()),
        Err(VaultError::Malformed(m)) if m.contains("no such slot")
    ));
    // A merge never takes the never-stamped header the key-slot session holds.
    let mut ours = open(&file, &pw()).unwrap();
    assert!(!ours.merge_from(&session).unwrap().header_updated);
    assert_eq!(slot_ids(&ours), [genuine]);
}

/// The vault-key path (`vault-sync` re-reading the file with the cached key) opens no slot
/// at all and keeps the planted `enclave` and `recovery` slots, all 255 of them; a merge
/// of that vault into the password session changes no slot.
#[cfg(feature = "sync")]
#[test]
fn the_vault_key_path_keeps_planted_key_slots() {
    let genuine = genuine_id(V1_BASIC);
    for n in [100u128, 255] {
        let file = with_planted_key_slots(V1_BASIC, n);
        let mut ours = open(&file, &pw()).unwrap();
        assert_eq!(slot_ids(&ours), [genuine], "{n}");
        let locked = LockedVault::parse(&file).unwrap();
        let by_key = locked
            .unlock_with_key(&ours.export_vault_key(), device())
            .unwrap();
        assert_eq!(by_key.slots().count(), 1 + n as usize, "{n}: all kept");
        assert_eq!(by_key.header().slots_modified_at, None, "{n}");
        let report = ours.merge_from(&by_key).unwrap();
        assert!(!report.header_updated, "{n}");
        assert_eq!(slot_ids(&ours), [genuine], "{n}");
        assert!(header_len(&ours.serialize()) < 400, "{n}");
    }
}

/// A stamped header below version 3 keeps its `enclave` slot at a password unlock: the
/// slot set is under the v1.1 digest. `v1-stamped.vault` and `v2-basic.vault` with a
/// Touch ID enrolment made through the API, opened with the password, saved and opened
/// again, three times over: the slot is there each time and its KEK opens every save.
/// The same enrolment on a NEVER-stamped file is kept as well, because the call that
/// adds the slot stamps the header: what the unlock drops is only what a file carries
/// without any stamp.
#[test]
fn a_stamped_header_below_3_keeps_a_genuine_enclave_slot_across_password_unlocks() {
    for (name, fixture, stamped) in [
        ("v1-stamped", V1_STAMPED, true),
        ("v2-basic", V2_BASIC, true),
        ("v1-basic", V1_BASIC, false),
    ] {
        let genuine = genuine_id(fixture);
        let version = header_of(fixture).format_version;
        assert!(version < 3, "{name}");
        assert_eq!(
            header_of(fixture).slots_modified_at.is_some(),
            stamped,
            "{name}"
        );
        let mut v = open(fixture, &pw()).unwrap();
        let enclave = v.add_enclave_slot(&enclave_kek(), NOW);
        let mut bytes = v.serialize();
        for round in 0..3 {
            let what = format!("{name}, round {round}");
            let header = header_of(&bytes);
            assert_eq!(header.format_version, version, "{what}");
            assert_eq!(header.slots_modified_at, Some(NOW), "{what}");
            let v = open(&bytes, &pw()).unwrap_or_else(|e| panic!("{what}: {e}"));
            assert_eq!(slot_ids(&v), [genuine, enclave], "{what}");
            assert_eq!(
                kinds(v.header()),
                [SlotKind::Password, SlotKind::Enclave],
                "{what}"
            );
            let locked = LockedVault::parse(&bytes).unwrap();
            let by_kek = locked.unlock_with_kek(enclave, &enclave_kek());
            assert_vaults_eq(&by_kek.unwrap_or_else(|e| panic!("{what}: {e}")), &v);
            bytes = v.serialize();
        }
        // The by-hand edit of the stamped file is what it always was.
        let by_hand = rewrite(&bytes, |f| {
            f.header
                .slots
                .push(random_slot_of(0x9600, SlotKind::Enclave));
        });
        assert!(
            matches!(open(&by_hand, &pw()), Err(VaultError::Tampered(_))),
            "{name}: planted without the key"
        );
        // A key holder's worthless enclave and recovery slots under the stamp are kept at
        // unlock too (two devices must not hold different sets under one stamp); the
        // upgrade drops them, as it drops every non-password slot.
        let bound = rewrite_with_key(&bytes, |f| {
            f.header
                .slots
                .push(random_slot_of(0x9600, SlotKind::Enclave));
            f.header
                .slots
                .push(random_slot_of(0x9601, SlotKind::Recovery));
        });
        let mut v = open(&bound, &pw()).unwrap();
        assert_eq!(v.slots().count(), 4, "{name}: kept under the stamp");
        v.upgrade_format(&pw(), NOW + 1).unwrap();
        assert_eq!(slot_ids(&v), [genuine], "{name}");
    }
}

/// Version 3 and 4 headers are bound whole by the manifest: every slot of every kind a
/// key holder wrote stays through a password unlock and a save.
#[test]
fn version_3_and_4_headers_keep_every_enclave_and_recovery_slot() {
    let mut fresh = new_vault();
    populate(&mut fresh, 2);
    for (name, bytes) in [("v3", V3_BASIC.to_vec()), ("v4", fresh.serialize())] {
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

/// The header a file from below version 3 has after the upgrade or a rotation, measured:
/// known keys only and one password slot. The numbers the `vault-sync` snapshot cap
/// (16 KiB) can be compared against; a version 3 or 4 header that a key holder filled
/// with slots or unknown keys is NOT bounded by this (01 §1: up to 1,023,482 bytes).
#[test]
fn the_header_a_planted_file_ends_with_is_a_few_hundred_bytes() {
    let file = planted(V1_BASIC);
    let mut sizes = Vec::new();
    for (call, upgrades, rewrite) in rewrites() {
        let mut v = open(&file, &pw()).unwrap();
        rewrite(&mut v, &pw()).unwrap();
        let len = header_len(&v.serialize());
        sizes.push((call, upgrades, len));
    }
    for (call, upgrades, len) in &sizes {
        // One password slot and the stamp: 338 bytes; 349 with `key_epoch` 1 after a
        // rotation; 330 after the upgrade, which stamps this never-stamped header 1, a
        // one-byte integer, where the others write their clock in nine (2026-12-21).
        let expected = match *call {
            "upgrade_format" => 330,
            _ if *upgrades => 349,
            _ => 338,
        };
        assert_eq!(*len, expected, "{call}");
    }
}
