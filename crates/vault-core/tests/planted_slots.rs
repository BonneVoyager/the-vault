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
// Other slot kinds: the existing rule, unchanged
// ---------------------------------------------------------------------------------------

/// What this fix does NOT change, pinned: slots of the other known kinds (`enclave`,
/// `recovery`) planted into a never-stamped file are kept by the unlock and written back
/// by a save, because no credential offered here can verify them and a genuine Touch ID
/// enrolment looks the same. They leave at the upgrade and at every rotation, which drop
/// every non-password slot. Opaque slots (an unknown kind) of such a file are dropped at
/// unlock, as before.
#[test]
fn planted_enclave_slots_stay_until_the_upgrade_and_opaque_ones_go_at_unlock() {
    let genuine = genuine_id(V1_BASIC);
    let file = rewrite(V1_BASIC, |f| {
        for i in 0..100u128 {
            let kind = if i % 2 == 0 {
                SlotKind::Enclave
            } else {
                SlotKind::Recovery
            };
            let Slot::Key(mut slot) = random_slot(0x9600 + i) else {
                unreachable!()
            };
            slot.kind = kind;
            f.header.slots.push(Slot::Key(slot));
        }
        let opaque = vault_core::OpaqueSlot::new(Uuid::from_u128(0x9700), "future-kind", vec![]);
        f.header.slots.push(Slot::Opaque(opaque.unwrap()));
    });
    let mut v = open(&file, &pw()).unwrap();
    assert_eq!(
        v.slots().count(),
        101,
        "100 of a known kind, the opaque one gone"
    );
    let saved = v.serialize();
    assert_eq!(header_of(&saved).slots.len(), 101);
    assert!(header_len(&saved) > 14_000, "{}", header_len(&saved));
    v.upgrade_format(&pw(), NOW).unwrap();
    assert_eq!(slot_ids(&v), [genuine]);
    assert!(header_len(&v.serialize()) < 400);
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
        // rotation.
        let rotated = *upgrades && *call != "upgrade_format";
        assert_eq!(*len, if rotated { 349 } else { 338 }, "{call}");
    }
}
