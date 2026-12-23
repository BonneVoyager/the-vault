//! A header at format 5 that was never stamped (no `slots_modified_at`, no
//! `slots_device_id`): `tests/fixtures/v5-unstamped.vault` (2026-12-23).
//!
//! No call of this build writes such a file: the upgrade stamps the header and every save
//! stamps an unstamped one ([`UnlockedVault::serialize`]). The reader accepts it all the
//! same, at every version, because both keys are optional (01 §2), and from version 3 on
//! the manifest binds the whole header with or without them (01 §4), so the only one who
//! can produce it is a writer that holds the vault key. The file is that writer's output:
//! `v5-basic.vault` unlocked, an `enclave` slot added under the test KEK [`kek`] (so a
//! key-slot session can be opened on it: `vault-sync`'s `PasswordUnlockRequired` block,
//! 03 §3, is about exactly that session), saved, the two stamp keys removed and the
//! manifest sealed again over the result ([`common::reseal`]). Items, KDF, vault id and key
//! are `v5-basic`'s.
//!
//! [`generate_v5_unstamped`] made it and refuses to overwrite it. The tests below pin what
//! the reader and the first save do with it; the `vault-sync` side is
//! `crates/vault-sync/tests/finding_25_residual.rs`. Reads no fixture below 5 and calls no
//! `upgrade_format`.

mod common;

use std::io::Write;

use common::*;
use vault_core::format::VaultFile;
use vault_core::{
    KdfParams, LockedVault, SecretVec, SlotKind, TamperKind, UnlockedVault, Uuid, VaultError,
};

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
const BASE: &[u8] = include_bytes!("fixtures/v5-basic.vault");
/// The device that saves in these tests.
const DEV: Uuid = Uuid::from_u128(0xD5);

/// The test KEK of the file's `enclave` slot (the value `vault-sync`'s tests use).
fn kek() -> SecretVec<u8> {
    SecretVec::new(vec![0x5a; 32])
}

/// The file as a key holder writes it (module docs). Random slot id and nonces, so two
/// builds differ in those bytes only.
fn build() -> Vec<u8> {
    let mut v = LockedVault::parse(BASE).unwrap().unlock(&pw()).unwrap();
    v.set_device_id(Uuid::from_u128(0x5E));
    v.add_enclave_slot(&kek(), 1_700_000_500_000);
    let stamped = v.serialize();
    reseal(&manifest_key(&stamped), &stamped, |f: &mut VaultFile| {
        f.header.slots_modified_at = None;
        f.header.slots_device_id = None;
    })
}

#[test]
#[ignore = "writes tests/fixtures/v5-unstamped.vault once; refuses to overwrite it"]
fn generate_v5_unstamped() {
    let path = format!("{DIR}/v5-unstamped.vault");
    let mut out = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .unwrap_or_else(|e| panic!("{path}: {e} (the file exists: it is frozen)"));
    out.write_all(&build()).unwrap();
}

/// The committed file (read at run time, so the generator builds before it exists).
fn file() -> Vec<u8> {
    std::fs::read(format!("{DIR}/v5-unstamped.vault")).unwrap()
}

/// The `enclave` slot's id (the file holds one).
fn enclave() -> Uuid {
    let header = LockedVault::parse(&file()).unwrap().header().clone();
    let mut ids = header
        .slots
        .iter()
        .filter(|s| s.kind() == SlotKind::Enclave)
        .map(|s| s.id());
    let id = ids.next().expect("an enclave slot");
    assert!(ids.next().is_none());
    id
}

fn open(bytes: &[u8]) -> Result<UnlockedVault, VaultError> {
    LockedVault::parse(bytes).and_then(|l| l.unlock(&pw()))
}

/// The header map's top-level keys as they lie in the file, without the crate's reader.
fn raw_header_keys(bytes: &[u8]) -> Vec<String> {
    let len = u32::from_be_bytes(bytes[6..10].try_into().unwrap()) as usize;
    let Ok(ciborium::Value::Map(map)) = ciborium::from_reader(&bytes[10..10 + len]) else {
        panic!("header map");
    };
    map.iter()
        .map(|(k, _)| k.as_text().expect("text key").to_owned())
        .collect()
}

/// The file is `v5-basic` with one `enclave` slot appended and no stamp: what the
/// generator says, checked on the committed bytes.
#[test]
fn the_file_is_v5_basic_with_an_enclave_slot_and_without_the_stamp() {
    let bytes = file();
    assert_eq!(&bytes[4..6], &[0, 5]);
    assert_eq!(
        raw_header_keys(&bytes),
        ["kdf", "slots", "vault_id", "created_at"],
        "no slots_modified_at, no slots_device_id, nothing else"
    );
    let (parsed, base) = (
        VaultFile::parse(&bytes).unwrap(),
        VaultFile::parse(BASE).unwrap(),
    );
    let (h, b) = (&parsed.header, &base.header);
    assert_eq!((h.slots_modified_at, h.slots_device_id), (None, None));
    assert!(b.slots_modified_at.is_some() && b.slots_device_id.is_some());
    assert_eq!(h.slots.len(), 2);
    assert_eq!(h.slots[1].kind(), SlotKind::Enclave);
    let mut expected = b.clone();
    expected.slots_modified_at = None;
    expected.slots_device_id = None;
    expected.slots.push(h.slots[1].clone());
    assert_eq!(h.to_bytes(), expected.to_bytes(), "the rest is v5-basic's");
    assert_vaults_eq(&open(&bytes).unwrap(), &open(BASE).unwrap());
}

/// The reader accepts the file on every unlock path, keeps both slots (from version 3 on
/// nothing is dropped from a header, stamped or not, 01 §2) and leaves the header in
/// memory unstamped.
#[test]
fn a_never_stamped_header_at_5_opens_on_every_path_with_every_slot() {
    let locked = LockedVault::parse(&file()).unwrap();
    let base = open(BASE).unwrap();
    #[allow(unused_mut)]
    let mut opened = vec![
        ("password", locked.unlock(&pw()).unwrap()),
        (
            "enclave",
            locked.unlock_with_kek(enclave(), &kek()).unwrap(),
        ),
    ];
    #[cfg(feature = "sync")]
    opened.push((
        "vault key",
        locked
            .unlock_with_key(&base.export_vault_key(), DEV)
            .unwrap(),
    ));
    for (path, v) in &opened {
        let h = v.header();
        assert_eq!(h.format_version, 5, "{path}");
        assert_eq!(
            (h.slots_modified_at, h.slots_device_id),
            (None, None),
            "{path}"
        );
        let kinds: Vec<SlotKind> = v.slots().map(|(_, k)| k).collect();
        assert_eq!(kinds, [SlotKind::Password, SlotKind::Enclave], "{path}");
        assert_eq!(h.to_bytes(), locked.header().to_bytes(), "{path}");
        assert_vaults_eq(v, &base);
    }
    assert!(locked.unlock(&secret("not the password")).err() == Some(VaultError::WrongPassword));
}

/// Why only a key holder can write the shape: the manifest binds the header without the
/// stamp exactly as with it. Without the key, stripping a stamp, adding one, or removing a
/// slot of the unstamped header each fail the manifest.
#[test]
fn without_the_key_the_stamp_can_be_neither_removed_nor_added() {
    let strip = rewrite(BASE, |f| {
        f.header.slots_modified_at = None;
        f.header.slots_device_id = None;
    });
    let stamp = rewrite(&file(), |f| {
        f.header.slots_modified_at = Some(1);
        f.header.slots_device_id = Some(DEV);
    });
    let unslot = rewrite(&file(), |f| {
        f.header.slots.pop();
    });
    for (what, bytes) in [("strip", strip), ("stamp", stamp), ("unslot", unslot)] {
        let err = open(&bytes).err();
        assert!(
            err == Some(VaultError::Tampered(TamperKind::Manifest)),
            "{what}: {err:?}"
        );
    }
}

/// The first save stamps the header at 1 (the smallest stamp; core has no clock) by the
/// saving device and changes nothing else in it; the open vault keeps its header unstamped
/// until it is reopened; a save of the reopened file keeps the stamp. A session opened
/// through the enclave slot saves the same way: core refuses nothing here (the refusal is
/// `vault-sync`'s, 03 §3).
#[test]
fn the_first_save_stamps_the_header_at_1_and_changes_nothing_else() {
    let file = file();
    let locked = LockedVault::parse(&file).unwrap();
    let sessions = [
        locked.unlock(&pw()).unwrap(),
        locked.unlock_with_kek(enclave(), &kek()).unwrap(),
    ];
    for mut v in sessions {
        v.set_device_id(DEV);
        // The two keys: text heads and names, a small integer, a 16-byte string.
        assert_eq!(
            v.serialized_len(),
            file.len() + (1 + 17) + 1 + (1 + 15) + (1 + 16)
        );
        let saved = v.serialize();
        assert_eq!(saved.len(), v.serialized_len());
        assert_eq!(
            v.header().slots_modified_at,
            None,
            "memory keeps it unstamped"
        );
        let header = VaultFile::parse(&saved).unwrap().header;
        assert_eq!(
            (header.slots_modified_at, header.slots_device_id),
            (Some(1), Some(DEV))
        );
        let mut unstamped = header.clone();
        unstamped.slots_modified_at = None;
        unstamped.slots_device_id = None;
        assert_eq!(unstamped.to_bytes(), locked.header().to_bytes());

        let mut reopened = open(&saved).unwrap();
        assert_eq!(reopened.header().to_bytes(), header.to_bytes());
        assert_vaults_eq(&reopened, &v);
        reopened.set_device_id(Uuid::from_u128(0xE1));
        let again = VaultFile::parse(&reopened.serialize()).unwrap().header;
        assert_eq!(
            again.to_bytes(),
            header.to_bytes(),
            "a stamped header stays"
        );
        let by_kek = LockedVault::parse(&saved)
            .and_then(|l| l.unlock_with_kek(enclave(), &kek()))
            .unwrap();
        assert_eq!(by_kek.slots().count(), 2);
    }
}

/// Header merge (03 §5): a peer's unstamped header is never adopted, and a stamped peer's
/// header wins over the unstamped one (its slot set replaces ours: the enclave slot goes).
#[test]
fn a_merge_adopts_a_stamped_header_and_never_the_unstamped_one() {
    let mut stamped = open(BASE).unwrap();
    stamped.set_device_id(DEV);
    let report = stamped.merge_from(&open(&file()).unwrap()).unwrap();
    assert!(!report.changed(), "{report:?}");
    assert_eq!(
        stamped.header().to_bytes(),
        open(BASE).unwrap().header().to_bytes()
    );

    let mut unstamped = open(&file()).unwrap();
    unstamped.set_device_id(DEV);
    let report = unstamped.merge_from(&open(BASE).unwrap()).unwrap();
    assert!(report.header_updated && report.updated + report.added + report.deleted == 0);
    assert_eq!(
        unstamped.header().to_bytes(),
        open(BASE).unwrap().header().to_bytes()
    );
}

/// A slot change stamps the header from `now` like on any header (01 §2).
#[test]
fn slot_changes_stamp_it_from_now() {
    let mut v = open(&file()).unwrap();
    v.set_device_id(DEV);
    v.remove_slot(enclave(), 5).unwrap();
    assert_eq!(v.header().slots_modified_at, Some(5));
    assert_eq!(v.header().slots_device_id, Some(DEV));

    let mut v = open(&file()).unwrap();
    v.set_device_id(DEV);
    v.change_password(&pw(), &secret("another"), KdfParams::for_tests(), 7)
        .unwrap();
    assert_eq!(v.header().slots_modified_at, Some(7));
    assert_eq!(v.slots().count(), 2, "the enclave slot stays");
}
