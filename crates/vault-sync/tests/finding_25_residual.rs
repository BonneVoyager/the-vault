//! Security scan 2026-12-05 finding 25, second residual (owner decision 2026-12-12: fix; the
//! session's own enclave slot is dropped, the cost already accepted for the main fix). A
//! session opened through a key slot on a never-stamped file below version 3 keeps every slot
//! (nothing verifies them) and is blocked from saving (`PasswordUnlockRequired`). Verifying the
//! password in that session used to lift the block and keep the unfiltered header, so the next
//! save stamped and bound every planted slot. Now the session takes the password-opened copy
//! (only the slots the password verifies) with its own items folded in.
//!
//! At format 5 (2026-12-23): no build writes a never-stamped header at 5, but the reader
//! accepts one, and a key holder can write it: `v5-unstamped.vault` (`v5-basic`'s items, an
//! enclave slot under [`kek`], no `slots_modified_at` / `slots_device_id`; made and pinned by
//! `crates/vault-core/tests/unstamped_v5.rs`). The tests `*_at_5` below open it. The block
//! (`PasswordUnlockRequired`) and its lifting hold at 5 as before. The filter does not: from
//! version 3 on the manifest binds the header whole, stamp or not, so core keeps every slot
//! on a password unlock (01 §2) and the password-opened copy the session takes holds the
//! enclave slot too: the session keeps its Touch ID slot and the save stamps both slots.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use tempfile::TempDir;
use vault_core::format::VaultFile;
use vault_core::{Item, KdfParams, SecretString, SecretVec, Slot, SlotKind, Uuid, VaultError};
use vault_sync::{
    BackupKind, LockOutcome, NoopHooks, ResealControl, SaveBlocked, SyncError, SyncEvent,
    SyncedVault, VAULT_FILE_NAME,
};

/// The v1.0-era fixture `v1-basic.vault` upgraded to 5 (stamped, one password slot).
const V5_FROM_V1_BASIC: &[u8] =
    include_bytes!("../../vault-core/tests/fixtures/v5-from-v1-basic.vault");
/// A header at 5 a key holder wrote without the stamp: a password slot and an enclave slot
/// that opens with [`kek`].
const V5_UNSTAMPED: &[u8] = include_bytes!("../../vault-core/tests/fixtures/v5-unstamped.vault");
const DEV: Uuid = Uuid::from_u128(0xD1);

fn pw() -> SecretString {
    SecretString::new("correct horse battery staple".to_owned())
}

fn kek() -> SecretVec<u8> {
    SecretVec::new(vec![0x5a; 32])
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

/// A stamped header (here the v1 fixture as upgraded to 5, whose Touch ID enrolment was
/// saved by this build; package 4e, was the v1 file itself) never sets the block, and the
/// password keeps the session's slots, the enclave slot included.
#[test]
fn stamped_file_keeps_its_slots() {
    let dir = tempfile::tempdir().unwrap();
    let path = package(&dir, V5_FROM_V1_BASIC);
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

/// Version 5 (a vault this build creates): the same, untouched.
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

// ---------------------------------------------------------------------------------------
// A never-stamped header at 5 (`v5-unstamped.vault`, 2026-12-23).
// ---------------------------------------------------------------------------------------

const BLOCKED: SaveBlocked = SaveBlocked::PasswordUnlockRequired;

/// The fixture's enclave slot (it holds one), and the package holding the fixture.
fn unstamped(dir: &TempDir) -> (PathBuf, Uuid) {
    let header = VaultFile::parse(V5_UNSTAMPED).unwrap().header;
    assert_eq!(header.format_version, 5);
    assert_eq!(
        (header.slots_modified_at, header.slots_device_id),
        (None, None)
    );
    let enclave = header.slots.iter().find(|s| s.kind() == SlotKind::Enclave);
    (package(dir, V5_UNSTAMPED), enclave.unwrap().id())
}

fn on_disk_bytes(path: &Path) -> Vec<u8> {
    fs::read(path.join(VAULT_FILE_NAME)).unwrap()
}

/// What a save stamps: the first stamp there is, by this device.
fn assert_stamped_by_us(path: &Path) {
    let header = on_disk(path);
    assert_eq!(header.format_version, 5);
    assert_eq!(
        (header.slots_modified_at, header.slots_device_id),
        (Some(1), Some(DEV))
    );
}

/// L-02 at 5: the key-slot (Touch ID) path over a never-stamped header announces the block
/// and refuses every save until a password unlock; nothing is written; lock keeps the edit
/// as an Unsaved backup; a password unlock lifts it and the next save stamps the header.
#[test]
fn key_slot_open_of_a_never_stamped_file_blocks_saving_at_5() {
    let dir = tempfile::tempdir().unwrap();
    let (path, enclave) = unstamped(&dir);
    let mut v = open(&path, &dir);
    let events = v.subscribe();
    v.unlock_with_kek(enclave, &kek()).unwrap();
    assert!(
        events
            .try_iter()
            .any(|e| e == SyncEvent::SaveBlocked(BLOCKED))
    );
    assert_eq!(v.save_blocked(), Some(BLOCKED));
    add_item(&mut v, "edited under Touch ID");
    let err = v.save().unwrap_err();
    assert!(
        matches!(err, SyncError::SaveBlocked(b) if b == BLOCKED),
        "{err:?}"
    );
    assert_eq!(on_disk_bytes(&path), V5_UNSTAMPED, "nothing written");
    assert!(matches!(v.lock(), LockOutcome::Snapshotted(_)));

    v.unlock(&pw()).unwrap();
    assert_eq!(v.save_blocked(), None);
    add_item(&mut v, "after the password");
    v.save().unwrap();
    assert_stamped_by_us(&path);
}

/// The password path never sets the block; its first save stamps the header.
#[test]
fn password_open_of_a_never_stamped_file_saves_stamped_at_5() {
    let dir = tempfile::tempdir().unwrap();
    let (path, _) = unstamped(&dir);
    let mut v = open(&path, &dir);
    v.unlock(&pw()).unwrap();
    assert_eq!(v.save_blocked(), None);
    add_item(&mut v, "edit");
    v.save().unwrap();
    assert_stamped_by_us(&path);
}

/// The owner's case of finding 25 at 5: Touch ID session, an edit, the password, a save.
/// The password verification takes the password-opened copy (`adopt_password_filtered`)
/// with the edit folded in; at 5 that copy holds every slot, so the session keeps its
/// enclave slot and the file is stamped over both. The edit is saved.
#[test]
fn password_after_key_slot_open_keeps_every_slot_at_5() {
    let dir = tempfile::tempdir().unwrap();
    let (path, enclave) = unstamped(&dir);
    let mut v = open(&path, &dir);
    v.unlock_with_kek(enclave, &kek()).unwrap();
    assert_eq!(v.vault().unwrap().slots().count(), 2);
    assert_eq!(v.save_blocked(), Some(BLOCKED));
    add_item(&mut v, "edited under Touch ID");

    v.unlock(&pw()).unwrap();
    assert_eq!(v.save_blocked(), None);
    assert!(v.is_dirty());
    assert!(has_item(&v, "edited under Touch ID"), "edit kept in memory");
    assert_eq!(
        v.vault().unwrap().slots().count(),
        2,
        "nothing to filter at 5"
    );
    v.save().unwrap();

    assert_stamped_by_us(&path);
    assert_eq!(
        kinds(&on_disk(&path)),
        [SlotKind::Password, SlotKind::Enclave]
    );
    let _ = v.lock();
    let mut fresh = open(&path, &dir);
    fresh.unlock_with_kek(enclave, &kek()).unwrap();
    assert_eq!(fresh.save_blocked(), None, "the file is stamped now");
    assert!(
        has_item(&fresh, "edited under Touch ID"),
        "the edit was saved"
    );
}

/// Without an edit the password verification changes nothing the session must write.
#[test]
fn password_without_edit_leaves_the_key_slot_session_clean_at_5() {
    let dir = tempfile::tempdir().unwrap();
    let (path, enclave) = unstamped(&dir);
    let mut v = open(&path, &dir);
    v.unlock_with_kek(enclave, &kek()).unwrap();
    v.unlock(&pw()).unwrap();
    assert!(!v.is_dirty());
    assert_eq!(v.save_blocked(), None);
    v.save().unwrap();
    assert_eq!(on_disk_bytes(&path), V5_UNSTAMPED, "nothing written");
}

/// A wrong password changes nothing: still blocked, the edit still there, nothing saved.
#[test]
fn wrong_password_leaves_the_key_slot_session_as_it_was_at_5() {
    let dir = tempfile::tempdir().unwrap();
    let (path, enclave) = unstamped(&dir);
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
    assert_eq!(v.save_blocked(), Some(BLOCKED));
    assert!(v.is_dirty());
    assert!(has_item(&v, "edit"));
    assert!(v.save().is_err());
    assert_eq!(on_disk_bytes(&path), V5_UNSTAMPED);
}

/// `rotate_key` verifies the password itself (phase 1) and saves before the re-seal; in a
/// key-slot session it takes the password-opened copy first, so that save is allowed. The
/// fixture's attachment reference has no blob in the package (`v5-basic` ships none), so the
/// rotation then stops with `AttachmentsUnavailable`, after phase 1's save: the file is
/// stamped over both slots, the edit is in it and the block is lifted.
#[test]
fn rotation_phase_1_in_a_key_slot_session_saves_stamped_at_5() {
    let dir = tempfile::tempdir().unwrap();
    let (path, enclave) = unstamped(&dir);
    let mut v = open(&path, &dir);
    v.unlock_with_kek(enclave, &kek()).unwrap();
    add_item(&mut v, "edit");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let err = v
        .rotate_key(&pw(), None, None, now, &mut |_| ResealControl::Continue)
        .unwrap_err();
    assert!(
        matches!(&err, SyncError::AttachmentsUnavailable(missing) if missing.len() == 1),
        "{err:?}"
    );
    assert_stamped_by_us(&path);
    assert_eq!(
        kinds(&on_disk(&path)),
        [SlotKind::Password, SlotKind::Enclave]
    );
    assert_eq!(v.save_blocked(), None);
    assert!(!v.is_dirty());
    let _ = v.lock();
    let mut fresh = open(&path, &dir);
    fresh.unlock(&pw()).unwrap();
    assert!(has_item(&fresh, "edit"), "phase 1 saved the edit");
}

/// Review 2026-12-23 W2: `PasswordUnlockRequired` does not stop `add_attachment` (unlike the
/// two version blocks): a password unlock lifts it and the next save references the blob.
#[test]
fn an_attachment_added_before_the_password_is_saved_at_5() {
    let dir = tempfile::tempdir().unwrap();
    let (path, enclave) = unstamped(&dir);
    let mut v = open(&path, &dir);
    v.unlock_with_kek(enclave, &kek()).unwrap();
    assert_eq!(v.save_blocked(), Some(BLOCKED));
    let item = v.vault().unwrap().items().next().unwrap().id;
    let id = v
        .add_attachment(item, "a.txt", &b"bytes"[..], 5, 1)
        .unwrap();
    let blob = vault_core::attachment::blob_file_name(id);
    assert!(path.join("attachments").join(blob).exists());
    v.unlock(&pw()).unwrap();
    v.save().unwrap();
    let _ = v.lock();
    let mut fresh = open(&path, &dir);
    fresh.unlock(&pw()).unwrap();
    assert!(fresh.vault().unwrap().attachment_ids().any(|a| a == id));
}

/// 03 §2 "Unstamped header": a restore lifts the block as a password unlock does (it verifies
/// the header with the password), and the next save stamps the file.
#[test]
fn a_restore_lifts_the_block_at_5() {
    let dir = tempfile::tempdir().unwrap();
    let (path, enclave) = unstamped(&dir);
    let mut v = open(&path, &dir);
    v.unlock(&pw()).unwrap();
    let snap = v
        .backups()
        .unwrap()
        .into_iter()
        .find(|b| b.kind == BackupKind::Snapshot);
    let snap = snap.expect("the first snapshot at unlock").path;
    let _ = v.lock();
    v.unlock_with_kek(enclave, &kek()).unwrap();
    assert_eq!(v.save_blocked(), Some(BLOCKED));

    v.restore_from(&snap, &pw()).unwrap();
    assert_eq!(v.save_blocked(), None);
    add_item(&mut v, "after the restore");
    v.save().unwrap();
    assert_stamped_by_us(&path);
}
