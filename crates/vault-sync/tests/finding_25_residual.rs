//! Security scan 2026-12-05 finding 25, second residual (owner decision 2026-12-12: fix; the
//! session's own enclave slot is dropped, the cost already accepted for the main fix). A
//! session opened through a key slot on a never-stamped file below version 3 keeps every slot
//! (nothing verifies them) and is blocked from saving (`PasswordUnlockRequired`). Verifying the
//! password in that session used to lift the block and keep the unfiltered header, so the next
//! save stamped and bound every planted slot. Now the session takes the password-opened copy
//! (only the slots the password verifies) with its own items folded in.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use tempfile::TempDir;
use vault_core::format::VaultFile;
use vault_core::{
    Item, KdfParams, KeySlot, LockedVault, SecretString, SecretVec, Slot, SlotKind, Uuid,
    VaultError,
};
use vault_sync::{
    NoopHooks, ResealControl, RestoreOutcome, RotateOutcome, SaveBlocked, SyncError, SyncedVault,
    VAULT_FILE_NAME,
};

/// v1.0-era fixture: never-stamped header, one password slot.
const V1_BASIC: &[u8] = include_bytes!("../../vault-core/tests/fixtures/v1-basic.vault");
const DEV: Uuid = Uuid::from_u128(0xD1);

fn pw() -> SecretString {
    SecretString::new("correct horse battery staple".to_owned())
}

fn kek() -> SecretVec<u8> {
    SecretVec::new(vec![0x5a; 32])
}

/// A well-formed slot of `kind` that opens for nobody.
fn junk_slot(id: u128, kind: SlotKind) -> Slot {
    Slot::Key(KeySlot {
        id: Uuid::from_u128(id),
        kind,
        nonce: [id as u8; 24],
        wrapped_key: [0x33; 48],
        created_at: 0,
        extras: Vec::new(),
    })
}

/// The fixture with planted slots, still never stamped: an enclave slot that opens with
/// [`kek`] (made through core's API on a scratch copy, then moved into the unstamped header;
/// the slot AAD binds version, vault id, slot id and kind, not the stamp), plus a password,
/// an enclave and a recovery slot that open for nobody. Returns the bytes and the good
/// enclave slot's id.
fn planted() -> (Vec<u8>, Uuid) {
    let mut scratch = LockedVault::parse(V1_BASIC).unwrap().unlock(&pw()).unwrap();
    let enclave = scratch.add_enclave_slot(&kek(), 1_000);
    let stamped = VaultFile::parse(&scratch.serialize()).unwrap();
    let slot = stamped
        .header
        .slots
        .iter()
        .find(|s| s.id() == enclave)
        .unwrap()
        .clone();
    let mut file = VaultFile::parse(V1_BASIC).unwrap();
    assert!(file.header.slots_modified_at.is_none());
    file.header.slots.push(slot);
    file.header.slots.push(junk_slot(0x71, SlotKind::Password));
    file.header.slots.push(junk_slot(0x72, SlotKind::Enclave));
    file.header.slots.push(junk_slot(0x73, SlotKind::Recovery));
    (file.to_bytes(), enclave)
}

fn package(dir: &TempDir, bytes: &[u8]) -> PathBuf {
    let path = dir.path().join("legacy.vault");
    fs::create_dir(&path).unwrap();
    fs::write(path.join(VAULT_FILE_NAME), bytes).unwrap();
    path
}

fn open(path: &Path, dir: &TempDir) -> SyncedVault {
    let mut v = SyncedVault::open(path, DEV, Arc::new(NoopHooks)).unwrap();
    v.set_backups_dir(Some(dir.path().join("local")));
    v
}

fn on_disk(path: &Path) -> vault_core::Header {
    VaultFile::parse(&fs::read(path.join(VAULT_FILE_NAME)).unwrap())
        .unwrap()
        .header
}

fn kinds(header: &vault_core::Header) -> Vec<SlotKind> {
    header.slots.iter().map(Slot::kind).collect()
}

fn add_item(v: &mut SyncedVault, title: &str) {
    v.edit(|vault| vault.insert(Item::new(title, Uuid::nil(), 1), 1))
        .unwrap();
}

fn has_item(v: &SyncedVault, title: &str) -> bool {
    v.vault().unwrap().items().any(|i| i.title == title)
}

/// The owner's case: Touch ID session, an edit, the password, a save. The file carries
/// exactly the verified password slot under the first stamp, the edit survives, and the slot
/// the session came in through is gone.
#[test]
fn password_after_key_slot_open_saves_only_verified_slots() {
    let dir = tempfile::tempdir().unwrap();
    let (bytes, enclave) = planted();
    let path = package(&dir, &bytes);
    let mut v = open(&path, &dir);
    v.unlock_with_kek(enclave, &kek()).unwrap();
    assert_eq!(v.vault().unwrap().slots().count(), 5, "unfiltered");
    assert_eq!(v.save_blocked(), Some(SaveBlocked::PasswordUnlockRequired));
    add_item(&mut v, "edited under Touch ID");

    v.unlock(&pw()).unwrap();
    assert_eq!(v.save_blocked(), None);
    assert!(v.is_dirty());
    assert!(has_item(&v, "edited under Touch ID"), "edit kept in memory");
    assert_eq!(v.vault().unwrap().slots().count(), 1, "filtered in memory");
    v.save().unwrap();

    let header = on_disk(&path);
    assert_eq!(kinds(&header), [SlotKind::Password]);
    assert_eq!(header.slots_modified_at, Some(1));
    assert!(!header.slots.iter().any(|s| s.id() == enclave));
    let _ = v.lock();

    let mut fresh = open(&path, &dir);
    let err = fresh.unlock_with_kek(enclave, &kek()).unwrap_err();
    assert!(
        matches!(&err, SyncError::Vault(VaultError::Malformed(m)) if m.contains("no such slot")),
        "{err:?}"
    );
    fresh.unlock(&pw()).unwrap();
    assert!(
        has_item(&fresh, "edited under Touch ID"),
        "the edit was saved"
    );
}

/// Without an edit the adoption changes nothing the session must write.
#[test]
fn password_without_edit_leaves_the_session_clean() {
    let dir = tempfile::tempdir().unwrap();
    let (bytes, enclave) = planted();
    let path = package(&dir, &bytes);
    let mut v = open(&path, &dir);
    v.unlock_with_kek(enclave, &kek()).unwrap();
    v.unlock(&pw()).unwrap();
    assert!(!v.is_dirty());
    assert_eq!(v.save_blocked(), None);
    assert_eq!(v.vault().unwrap().slots().count(), 1);
    v.save().unwrap();
    assert_eq!(
        fs::read(path.join(VAULT_FILE_NAME)).unwrap(),
        bytes,
        "nothing written"
    );
}

/// A wrong password changes nothing: still blocked, still unfiltered, the edit still there.
#[test]
fn wrong_password_leaves_the_key_slot_session_as_it_was() {
    let dir = tempfile::tempdir().unwrap();
    let (bytes, enclave) = planted();
    let path = package(&dir, &bytes);
    let mut v = open(&path, &dir);
    v.unlock_with_kek(enclave, &kek()).unwrap();
    add_item(&mut v, "edit");
    let err = v
        .unlock(&SecretString::new("not the password".to_owned()))
        .unwrap_err();
    assert!(
        matches!(err, SyncError::Vault(VaultError::WrongPassword)),
        "{err:?}"
    );
    assert_eq!(v.save_blocked(), Some(SaveBlocked::PasswordUnlockRequired));
    assert_eq!(v.vault().unwrap().slots().count(), 5);
    assert!(v.is_dirty());
    assert!(has_item(&v, "edit"));
    assert!(v.save().is_err());
    assert_eq!(fs::read(path.join(VAULT_FILE_NAME)).unwrap(), bytes);
}

/// A stamped header (here a v1 file whose Touch ID enrolment was saved by this build) never
/// sets the block, and the password keeps the session's slots, the enclave slot included.
#[test]
fn stamped_file_keeps_its_slots() {
    let dir = tempfile::tempdir().unwrap();
    let path = package(&dir, V1_BASIC);
    let mut v = open(&path, &dir);
    v.unlock(&pw()).unwrap();
    let enclave = v
        .edit(|vault| vault.add_enclave_slot(&kek(), 1_000))
        .unwrap();
    v.save().unwrap();
    assert!(on_disk(&path).slots_modified_at.is_some());
    let _ = v.lock();

    v.unlock_with_kek(enclave, &kek()).unwrap();
    assert_eq!(v.save_blocked(), None);
    add_item(&mut v, "edit");
    v.unlock(&pw()).unwrap();
    v.save().unwrap();
    assert_eq!(
        kinds(&on_disk(&path)),
        [SlotKind::Password, SlotKind::Enclave]
    );
    let _ = v.lock();
    v.unlock_with_kek(enclave, &kek()).unwrap();
    assert!(has_item(&v, "edit"));
}

/// Version 4 (a vault this build creates): the same, untouched.
#[test]
fn current_format_keeps_its_slots() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("new.vault");
    let mut v = SyncedVault::create(
        &path,
        &pw(),
        KdfParams::for_tests(),
        DEV,
        Arc::new(NoopHooks),
    )
    .unwrap();
    v.set_backups_dir(Some(dir.path().join("local")));
    let enclave = v
        .edit(|vault| vault.add_enclave_slot(&kek(), 1_000))
        .unwrap();
    v.save().unwrap();
    let _ = v.lock();
    v.unlock_with_kek(enclave, &kek()).unwrap();
    assert_eq!(v.save_blocked(), None);
    v.unlock(&pw()).unwrap();
    assert!(!v.is_dirty());
    assert_eq!(v.vault().unwrap().slots().count(), 2);
}

fn wall_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

/// Review of S1: `rotate_key` verifies the password itself (phase 1) and saves before the
/// re-seal. In a key-slot session it switches to the filtered vault first, so a rotation
/// cancelled after that save leaves only the verified password slot stamped, and the
/// session keeps working.
#[test]
fn cancelled_rotation_in_a_key_slot_session_saves_only_verified_slots() {
    let dir = tempfile::tempdir().unwrap();
    let (bytes, enclave) = planted();
    let path = package(&dir, &bytes);
    let mut v = open(&path, &dir);
    v.unlock_with_kek(enclave, &kek()).unwrap();
    add_item(&mut v, "edit");
    let outcome = v
        .rotate_key(&pw(), None, None, wall_ms(), &mut |_| ResealControl::Cancel)
        .unwrap();
    assert_eq!(outcome, RotateOutcome::Cancelled);
    let header = on_disk(&path);
    assert_eq!(kinds(&header), [SlotKind::Password], "phase 1 saved");
    assert!(header.slots_modified_at.is_some());
    assert_eq!(v.save_blocked(), None);
    add_item(&mut v, "after");
    v.save().unwrap();
    assert_eq!(kinds(&on_disk(&path)), [SlotKind::Password]);
    assert!(has_item(&v, "edit") && has_item(&v, "after"));
}

/// A completed rotation from such a session ends as before: the current version (the
/// rotation of a vault below 4 is also its upgrade), epoch 1, one password slot.
#[test]
fn completed_rotation_in_a_key_slot_session() {
    let dir = tempfile::tempdir().unwrap();
    let (bytes, enclave) = planted();
    let path = package(&dir, &bytes);
    let mut v = open(&path, &dir);
    v.unlock_with_kek(enclave, &kek()).unwrap();
    add_item(&mut v, "edit");
    let outcome = v
        .rotate_key(&pw(), None, None, wall_ms(), &mut |_| {
            ResealControl::Continue
        })
        .unwrap();
    assert!(
        matches!(outcome, RotateOutcome::Rotated { .. }),
        "{outcome:?}"
    );
    let header = on_disk(&path);
    assert_eq!(header.format_version, vault_core::FORMAT_VERSION);
    assert_eq!(header.key_epoch, 1);
    assert_eq!(kinds(&header), [SlotKind::Password]);
    let _ = v.lock();
    v.unlock(&pw()).unwrap();
    assert!(has_item(&v, "edit"));
}

/// Review of S1: a restore in a key-slot session verifies the password through `unlock`
/// (`restore_path`), which takes the filtered vault too; the restore's save stamps only the
/// verified password slot.
#[test]
fn restore_in_a_key_slot_session_saves_only_verified_slots() {
    let dir = tempfile::tempdir().unwrap();
    let (bytes, enclave) = planted();
    let path = package(&dir, &bytes);
    let mut v = open(&path, &dir);
    v.unlock_with_kek(enclave, &kek()).unwrap();
    let snap = v.backup_now().unwrap();
    add_item(&mut v, "after the backup");
    let outcome = v.restore_from(&snap, &pw()).unwrap();
    assert!(
        matches!(outcome, RestoreOutcome::Restamped { saved: true, .. }),
        "{outcome:?}"
    );
    let header = on_disk(&path);
    assert_eq!(kinds(&header), [SlotKind::Password]);
    assert_eq!(header.slots_modified_at, Some(1));
    assert_eq!(v.save_blocked(), None);
    assert_eq!(v.vault().unwrap().slots().count(), 1);
}
