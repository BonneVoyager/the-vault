//! Refusing to overwrite what must not be overwritten, and never losing in-memory state:
//! save blocks (newer format, foreign vault), key mismatch on lock, a tampered first record
//! (corruption, not a key change), tampered changes while locked, and reconciling on save/unlock without a
//! watcher.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use crossbeam_channel::Receiver;
use tempfile::TempDir;
use vault_core::format::VaultFile;
use vault_core::{
    FORMAT_VERSION, Item, KdfParams, LockedVault, SecretString, SecretVec, UnlockedVault, Uuid,
};
use vault_sync::{
    BackupKind, CloudError, CloudHooks, NoopHooks, SaveBlocked, SyncError, SyncEvent, SyncedVault,
    VAULT_FILE_NAME,
};

const T0: u64 = 1_700_000_000_000;
const DEV_A: Uuid = Uuid::from_u128(0xA);
const DEV_B: Uuid = Uuid::from_u128(0xB);

/// Wall-clock milliseconds, for core calls that stamp the header (`now`), so the stamp is
/// newer than the one `create` set.
fn wall_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

fn pw() -> SecretString {
    SecretString::new("correct horse battery staple".to_owned())
}

/// A creates the vault with one item and saves; B opens and unlocks the same package. No
/// watchers. The returned path is the package's `vault.bin` (see [`pkg`]).
fn two_devices() -> (TempDir, PathBuf, SyncedVault, SyncedVault) {
    let dir = tempfile::tempdir().unwrap();
    let package = dir.path().join("test.vault");
    let mut a = SyncedVault::create(
        &package,
        &pw(),
        KdfParams::for_tests(),
        DEV_A,
        Arc::new(NoopHooks),
    )
    .unwrap();
    a.set_backups_dir(Some(local(&package, "a")));
    insert(&mut a, "mail");
    a.save().unwrap();
    let mut b = SyncedVault::open(&package, DEV_B, Arc::new(NoopHooks)).unwrap();
    b.set_backups_dir(Some(local(&package, "b")));
    b.unlock(&pw()).unwrap();
    (dir, package.join(VAULT_FILE_NAME), a, b)
}

/// Device `who`'s local backups root, next to the package (each Mac has its own).
fn local(package: &Path, who: &str) -> PathBuf {
    package.parent().unwrap().join(format!("local-{who}"))
}

/// The package directory holding the vault file `file`.
fn pkg(file: &Path) -> &Path {
    file.parent().unwrap()
}

fn insert(v: &mut SyncedVault, title: &str) {
    v.edit(|vault| vault.insert(Item::new(title, Uuid::nil(), T0), T0))
        .unwrap();
}

fn titles_of(v: &UnlockedVault) -> Vec<String> {
    let mut t: Vec<String> = v.items().map(|i| i.title.clone()).collect();
    t.sort();
    t
}

fn titles(v: &SyncedVault) -> Vec<String> {
    titles_of(v.vault().unwrap())
}

fn disk_titles(path: &Path) -> Vec<String> {
    titles_of(
        &LockedVault::parse(&fs::read(path).unwrap())
            .unwrap()
            .unlock(&pw())
            .unwrap(),
    )
}

/// Replace `dst` atomically (tmp + rename), as a sync client would.
fn plant(dst: &Path, bytes: &[u8]) {
    let tmp = dst.with_file_name(".planting.tmp");
    fs::write(&tmp, bytes).unwrap();
    fs::rename(&tmp, dst).unwrap();
}

/// `bytes` with the format version in the prefix raised beyond what this build reads.
fn newer_version(bytes: &[u8]) -> Vec<u8> {
    with_version(bytes, 0xFFFF)
}

/// `bytes` with the big-endian u16 format version after the 4-byte magic set to `v` (01 §1).
fn with_version(bytes: &[u8], v: u16) -> Vec<u8> {
    let mut b = bytes.to_vec();
    b[4..6].copy_from_slice(&v.to_be_bytes());
    b
}

/// `bytes` with one bit of the first item record's ciphertext flipped: parses, same vault id,
/// fails its first AEAD tag (which `unlock_with_key` reports as `Tampered(Item(id))`, since
/// the manifest still opens with the same key).
fn tamper_first_item(bytes: &[u8]) -> Vec<u8> {
    let mut f = VaultFile::parse(bytes).unwrap();
    f.items[0].ct[0] ^= 0x01;
    f.to_bytes()
}

fn foreign_vault_bytes() -> Vec<u8> {
    UnlockedVault::create(&pw(), KdfParams::for_tests(), DEV_B).serialize()
}

fn events(rx: &Receiver<SyncEvent>) -> Vec<SyncEvent> {
    rx.try_iter().collect()
}

#[test]
fn newer_format_on_disk_blocks_save_until_a_valid_file_returns() {
    let (_dir, path, mut a, _b) = two_devices();
    let valid = fs::read(&path).unwrap();
    let newer = newer_version(&valid);
    plant(&path, &newer);

    insert(&mut a, "from a");
    let rx = a.subscribe();
    assert!(matches!(
        a.save(),
        Err(SyncError::SaveBlocked(SaveBlocked::NewerVersion(0xFFFF)))
    ));
    assert_eq!(
        fs::read(&path).unwrap(),
        newer,
        "newer file was overwritten"
    );
    // Reported as the 03 §3 event, once, and not as a generic error.
    let blocked = SyncEvent::SaveBlocked(SaveBlocked::NewerVersion(0xFFFF));
    let seen = events(&rx);
    assert_eq!(
        seen.iter().filter(|e| **e == blocked).count(),
        1,
        "{seen:?}"
    );
    assert!(!seen.iter().any(|e| matches!(e, SyncEvent::Error(_))));
    // Still blocked on retry, and each refused save is reported.
    assert!(matches!(a.save(), Err(SyncError::SaveBlocked(_))));
    assert_eq!(events(&rx), [blocked]);

    // A valid file of this vault comes back: the block lifts and the save merges into it.
    plant(&path, &valid);
    a.save().unwrap();
    assert_eq!(disk_titles(&path), ["from a", "mail"]);
}

/// Version 0 is damage, not "newer" (01 §1): the save treats it like any unreadable primary
/// (`CorruptOnDisk`, ours rewrites it), while `FORMAT_VERSION + 1` still blocks the save.
#[test]
fn version_zero_on_disk_is_corruption_but_next_version_blocks_save() {
    let (_dir, path, mut a, _b) = two_devices();
    let valid = fs::read(&path).unwrap();
    let zero = with_version(&valid, 0);
    plant(&path, &zero);

    insert(&mut a, "from a");
    let rx = a.subscribe();
    a.save().unwrap();
    let seen = events(&rx);
    assert!(seen.contains(&SyncEvent::CorruptOnDisk), "{seen:?}");
    assert!(
        !seen.iter().any(|e| matches!(e, SyncEvent::SaveBlocked(_))),
        "{seen:?}"
    );
    assert_ne!(fs::read(&path).unwrap(), zero);
    assert_eq!(disk_titles(&path), ["from a", "mail"]);

    let next = FORMAT_VERSION + 1;
    let newer = with_version(&fs::read(&path).unwrap(), next);
    plant(&path, &newer);
    insert(&mut a, "later");
    assert!(matches!(
        a.save(),
        Err(SyncError::SaveBlocked(SaveBlocked::NewerVersion(v))) if v == next
    ));
    assert!(events(&rx).contains(&SyncEvent::SaveBlocked(SaveBlocked::NewerVersion(next))));
    assert_eq!(fs::read(&path).unwrap(), newer);
}

#[test]
fn foreign_vault_on_disk_blocks_save_and_lock_preserves_edits() {
    let (dir, path, mut a, _b) = two_devices();
    let foreign = foreign_vault_bytes();
    plant(&path, &foreign);

    insert(&mut a, "from a");
    let rx = a.subscribe();
    assert!(matches!(
        a.save(),
        Err(SyncError::SaveBlocked(SaveBlocked::ForeignVault))
    ));
    assert_eq!(fs::read(&path).unwrap(), foreign);
    let blocked = SyncEvent::SaveBlocked(SaveBlocked::ForeignVault);
    let seen = events(&rx);
    assert!(seen.contains(&SyncEvent::ForeignVault));
    assert_eq!(
        seen.iter().filter(|e| **e == blocked).count(),
        1,
        "{seen:?}"
    );
    // A clean retry (no pre-write read) still reports the refusal.
    assert!(matches!(
        a.save(),
        Err(SyncError::SaveBlocked(SaveBlocked::ForeignVault))
    ));
    assert_eq!(events(&rx), [blocked]);

    // Locking cannot save, so the dirty vault is preserved in the backups directory.
    let _ = a.lock();
    let unsaved = a
        .backups()
        .unwrap()
        .into_iter()
        .find(|b| b.kind == BackupKind::Unsaved)
        .expect("unsaved snapshot");
    assert!(events(&rx).contains(&SyncEvent::BackupTaken(unsaved.path.clone())));
    assert!(unsaved.path.starts_with(dir.path().join("local-a")));
    let preserved = LockedVault::parse(&fs::read(&unsaved.path).unwrap())
        .unwrap()
        .unlock(&pw())
        .unwrap();
    assert_eq!(titles_of(&preserved), ["from a", "mail"]);
    assert_eq!(fs::read(&path).unwrap(), foreign);
}

#[test]
fn newer_format_seen_while_locked_still_blocks_after_unlock() {
    let (_dir, path, mut a, _b) = two_devices();
    let _ = a.lock();
    let newer = newer_version(&fs::read(&path).unwrap());
    plant(&path, &newer);

    // Unlock opens the last good copy (the newer file cannot be read).
    a.unlock(&pw()).unwrap();
    assert_eq!(titles(&a), ["mail"]);
    insert(&mut a, "from a");
    assert!(matches!(
        a.save(),
        Err(SyncError::SaveBlocked(SaveBlocked::NewerVersion(_)))
    ));
    assert_eq!(fs::read(&path).unwrap(), newer);
}

#[test]
fn key_mismatch_refuses_clean_save_kek_unlock_and_preserves_on_lock() {
    let (_dir, path, mut a, mut b) = two_devices();
    let mut c = SyncedVault::open(pkg(&path), Uuid::from_u128(0xC), Arc::new(NoopHooks)).unwrap();
    c.set_backups_dir(Some(local(pkg(&path), "c")));
    c.unlock(&pw()).unwrap();
    c.start_watching().unwrap();
    let rx_c = c.subscribe();

    b.edit(|v| v.rotate_vault_key(&pw(), wall_ms()))
        .unwrap()
        .unwrap();
    insert(&mut b, "from b");
    b.save().unwrap();
    let rotated = fs::read(&path).unwrap();

    // A (no watcher) notices on save, before writing.
    insert(&mut a, "from a");
    assert!(matches!(a.save(), Err(SyncError::KeyMismatch)));
    assert_eq!(fs::read(&path).unwrap(), rotated);

    // C (watching, clean) is told by the watcher that the key was rotated (not that the
    // password changed); even a clean save is refused.
    let start = Instant::now();
    let mut seen = Vec::new();
    while !seen.contains(&SyncEvent::KeyRotatedOnDisk) && start.elapsed() < Duration::from_secs(20)
    {
        c.poll();
        seen.extend(rx_c.try_iter());
        thread::sleep(Duration::from_millis(25));
    }
    assert!(seen.contains(&SyncEvent::KeyRotatedOnDisk));
    assert!(!seen.contains(&SyncEvent::KeyMismatch));
    assert!(!c.is_dirty());
    assert!(matches!(c.save(), Err(SyncError::KeyMismatch)));
    // Touch ID cannot resolve it.
    assert!(matches!(
        c.unlock_with_kek(Uuid::nil(), &SecretVec::new(vec![0; 32])),
        Err(SyncError::KeyMismatch)
    ));
    // The password does: adopt the rotated vault and merge (no second rotation event).
    c.unlock(&pw()).unwrap();
    let after: Vec<SyncEvent> = rx_c.try_iter().collect();
    assert!(
        matches!(after.as_slice(), [SyncEvent::Merged(_), ..]),
        "{after:?}"
    );
    // I-02: the report describes the adopted (rotated) file.
    let SyncEvent::Merged(m) = &after[0] else {
        unreachable!()
    };
    let rotated_file = LockedVault::parse(&rotated).unwrap();
    assert_eq!(m.peer, vault_sync::Freshness::of(&rotated_file));
    assert_eq!(
        m.peer.slots_modified_at,
        rotated_file.header().slots_modified_at
    );
    assert!(!after.contains(&SyncEvent::KeyRotatedOnDisk));
    c.save().unwrap();
    assert_eq!(titles(&c), ["from b", "mail"]);

    // A locks while the mismatch stands: its unsaved item is preserved, encrypted.
    let rx_a = a.subscribe();
    let _ = a.lock();
    let unsaved = a
        .backups()
        .unwrap()
        .into_iter()
        .find(|b| b.kind == BackupKind::Unsaved)
        .expect("unsaved snapshot");
    assert!(events(&rx_a).contains(&SyncEvent::BackupTaken(unsaved.path.clone())));
    let preserved = LockedVault::parse(&fs::read(&unsaved.path).unwrap())
        .unwrap()
        .unlock(&pw())
        .unwrap();
    assert_eq!(titles_of(&preserved), ["from a", "mail"]);
    assert_eq!(fs::read(&path).unwrap(), rotated);
}

#[test]
fn tampered_first_record_on_save_is_corruption_not_a_key_change() {
    let (_dir, path, mut a, _b) = two_devices();
    let tampered = tamper_first_item(&fs::read(&path).unwrap());
    plant(&path, &tampered);

    insert(&mut a, "from a");
    let rx = a.subscribe();
    // The cached key still opens the manifest, so the damaged first record is tampering like
    // any other record: reported as corruption, never adopted as a key change; ours wins and
    // the save rewrites the file.
    a.save().unwrap();
    let seen = events(&rx);
    assert!(seen.contains(&SyncEvent::CorruptOnDisk), "{seen:?}");
    assert!(
        !seen
            .iter()
            .any(|e| matches!(e, SyncEvent::KeyMismatch | SyncEvent::KeyRotatedOnDisk)),
        "{seen:?}"
    );
    assert_ne!(fs::read(&path).unwrap(), tampered);
    assert_eq!(disk_titles(&path), ["from a", "mail"]);
    // And a later lock/unlock opens the rewritten file.
    let _ = a.lock();
    a.unlock(&pw()).unwrap();
    assert_eq!(titles(&a), ["from a", "mail"]);
}

#[test]
fn tampered_change_while_locked_falls_back_to_last_verified() {
    let (_dir, path, mut a, mut b) = two_devices();
    let _ = a.lock();
    insert(&mut b, "from b");
    b.save().unwrap();
    plant(&path, &tamper_first_item(&fs::read(&path).unwrap()));

    let rx = a.subscribe();
    a.unlock(&pw()).unwrap();
    assert!(events(&rx).contains(&SyncEvent::CorruptOnDisk));
    assert_eq!(titles(&a), ["mail"]);
    assert!(a.is_dirty());
    a.save().unwrap();
    assert_eq!(disk_titles(&path), ["mail"]);
}

#[test]
fn save_without_watcher_merges_a_peer_write_first() {
    let (_dir, path, mut a, mut b) = two_devices();
    insert(&mut b, "from b");
    b.save().unwrap();
    insert(&mut a, "from a");
    let rx = a.subscribe();
    a.save().unwrap();
    assert!(
        events(&rx)
            .iter()
            .any(|e| matches!(e, SyncEvent::Merged(_)))
    );
    assert_eq!(disk_titles(&path), ["from a", "from b", "mail"]);
    assert_eq!(titles(&a), ["from a", "from b", "mail"]);
}

#[test]
fn unlock_without_watcher_rereads_disk() {
    let (_dir, _path, mut a, mut b) = two_devices();
    let _ = a.lock();
    insert(&mut b, "from b");
    b.save().unwrap();
    a.unlock(&pw()).unwrap();
    assert_eq!(titles(&a), ["from b", "mail"]);
    assert!(!a.is_dirty());
}

fn unsaved_files(v: &SyncedVault) -> Vec<PathBuf> {
    v.backups()
        .unwrap()
        .into_iter()
        .filter(|b| b.kind == BackupKind::Unsaved)
        .map(|b| b.path)
        .collect()
}

fn latest_snapshot(path: &Path) -> PathBuf {
    let mut v = SyncedVault::open(pkg(path), Uuid::nil(), Arc::new(NoopHooks)).unwrap();
    v.set_backups_dir(Some(local(pkg(path), "a")));
    v.backups()
        .unwrap()
        .into_iter()
        .find(|b| b.kind == BackupKind::Snapshot)
        .unwrap()
        .path
}

#[test]
fn restore_over_unparseable_primary_keeps_its_raw_bytes() {
    let (_dir, path, mut a, _b) = two_devices();
    let snap = latest_snapshot(&path);
    plant(&path, b"half-synced garbage");
    // Unlocked: the in-memory vault is usable, so the restore is restamped into it and saved
    // over the garbage (2026-12-02).
    a.restore_from(&snap, &pw()).unwrap();
    let raw = unsaved_files(&a);
    assert_eq!(raw.len(), 1);
    assert_eq!(fs::read(&raw[0]).unwrap(), b"half-synced garbage");
    vault_core::LockedVault::parse(&fs::read(&path).unwrap())
        .unwrap()
        .unlock(&pw())
        .unwrap();
}

#[test]
fn restore_refuses_to_replace_a_newer_format_primary() {
    let (_dir, path, mut a, _b) = two_devices();
    let snap = latest_snapshot(&path);
    let before = a.backups().unwrap().len();
    let newer = newer_version(&fs::read(&path).unwrap());
    plant(&path, &newer);
    assert!(matches!(
        a.restore_from(&snap, &pw()),
        Err(SyncError::SaveBlocked(SaveBlocked::NewerVersion(0xFFFF)))
    ));
    assert_eq!(fs::read(&path).unwrap(), newer);
    assert_eq!(a.backups().unwrap().len(), before);
}

/// Restore over a version-0 primary keeps its raw bytes like any unparseable primary (it is
/// damage, not a newer file, 01 §1); over `FORMAT_VERSION + 1` it is still refused.
#[test]
fn restore_treats_version_zero_as_unparseable_but_refuses_next_version() {
    let (_dir, path, mut a, _b) = two_devices();
    let snap = latest_snapshot(&path);
    let valid = fs::read(&path).unwrap();

    let next = FORMAT_VERSION + 1;
    let newer = with_version(&valid, next);
    plant(&path, &newer);
    assert!(matches!(
        a.restore_from(&snap, &pw()),
        Err(SyncError::SaveBlocked(SaveBlocked::NewerVersion(v))) if v == next
    ));
    assert_eq!(fs::read(&path).unwrap(), newer);

    let zero = with_version(&valid, 0);
    plant(&path, &zero);
    a.restore_from(&snap, &pw()).unwrap();
    let raw = unsaved_files(&a);
    assert_eq!(raw.len(), 1);
    assert_eq!(fs::read(&raw[0]).unwrap(), zero);
    vault_core::LockedVault::parse(&fs::read(&path).unwrap())
        .unwrap()
        .unlock(&pw())
        .unwrap();
}

/// Times out `ensure_downloaded` while `.0` is set.
struct Flaky(AtomicBool);

impl CloudHooks for Flaky {
    fn is_evicted(&self, _path: &Path) -> bool {
        self.0.load(Ordering::SeqCst)
    }
    fn ensure_downloaded(&self, _path: &Path, _timeout: Duration) -> Result<(), CloudError> {
        if self.0.load(Ordering::SeqCst) {
            Err(CloudError::Timeout)
        } else {
            Ok(())
        }
    }
    fn pin(&self, _path: &Path) {}
}

#[test]
fn save_does_not_overwrite_a_primary_it_cannot_download() {
    let (_dir, path, _a, mut b) = two_devices();
    let hooks = Arc::new(Flaky(AtomicBool::new(false)));
    let mut c = SyncedVault::open(pkg(&path), Uuid::from_u128(0xC), hooks.clone()).unwrap();
    c.unlock(&pw()).unwrap();
    insert(&mut b, "from b");
    b.save().unwrap();
    let peer = fs::read(&path).unwrap();

    insert(&mut c, "from c");
    hooks.0.store(true, Ordering::SeqCst);
    let rx = c.subscribe();
    assert!(matches!(
        c.save(),
        Err(SyncError::Cloud(CloudError::Timeout))
    ));
    assert_eq!(
        fs::read(&path).unwrap(),
        peer,
        "unmerged peer version overwritten"
    );
    assert!(events(&rx).contains(&SyncEvent::CloudUnavailable));
    assert!(c.is_dirty());

    hooks.0.store(false, Ordering::SeqCst);
    c.save().unwrap();
    assert_eq!(disk_titles(&path), ["from b", "from c", "mail"]);
}

#[test]
fn repeated_locks_while_blocked_keep_one_unsaved_file_per_change() {
    let (_dir, path, mut a, _b) = two_devices();
    plant(&path, &foreign_vault_bytes());
    insert(&mut a, "from a");
    assert!(matches!(a.save(), Err(SyncError::SaveBlocked(_))));
    let _ = a.lock();
    assert_eq!(unsaved_files(&a).len(), 1);
    a.unlock(&pw()).unwrap();
    let _ = a.lock();
    assert_eq!(unsaved_files(&a).len(), 1, "unchanged state written again");
    // A real change is preserved in a new file.
    a.unlock(&pw()).unwrap();
    insert(&mut a, "later");
    let _ = a.lock();
    assert_eq!(unsaved_files(&a).len(), 2);
}

#[test]
fn future_dated_snapshot_does_not_force_a_snapshot_every_save() {
    let (_dir, _path, mut a, _b) = two_devices();
    // The first save already took a fresh snapshot.
    let backups = a.backups_vault_dir().unwrap();
    fs::write(backups.join("test-2099-01-01T00-00-00Z.vault.bin"), b"x").unwrap();
    let before = a.backups().unwrap().len();
    insert(&mut a, "more");
    a.save().unwrap();
    assert_eq!(a.backups().unwrap().len(), before);
}

/// 03 §3/§8: a block detected while unlocked outlives `lock` + `unlock` (the unlock opens the
/// last readable copy) and is visible through `save_blocked`, without lock or unlock emitting
/// another `SaveBlocked`.
#[test]
fn save_blocked_survives_lock_and_unlock_without_a_new_event() {
    let (_dir, path, mut a, _b) = two_devices();
    let newer = newer_version(&fs::read(&path).unwrap());
    plant(&path, &newer);
    insert(&mut a, "from a");
    assert!(matches!(a.save(), Err(SyncError::SaveBlocked(_))));
    assert_eq!(a.save_blocked(), Some(SaveBlocked::NewerVersion(0xFFFF)));

    let rx = a.subscribe();
    let _ = a.lock();
    assert_eq!(a.save_blocked(), Some(SaveBlocked::NewerVersion(0xFFFF)));
    a.unlock(&pw()).unwrap();
    assert_eq!(a.save_blocked(), Some(SaveBlocked::NewerVersion(0xFFFF)));
    let seen = events(&rx);
    assert!(
        !seen.iter().any(|e| matches!(e, SyncEvent::SaveBlocked(_))),
        "{seen:?}"
    );
    assert_eq!(fs::read(&path).unwrap(), newer);
}

#[test]
fn save_blocked_is_none_for_a_healthy_vault() {
    let (_dir, _path, mut a, _b) = two_devices();
    assert_eq!(a.save_blocked(), None);
    insert(&mut a, "from a");
    a.save().unwrap();
    assert_eq!(a.save_blocked(), None);
    let _ = a.lock();
    a.unlock(&pw()).unwrap();
    assert_eq!(a.save_blocked(), None);
}

/// Bug hunt 2026-11-22 L3 review: a CLEAN vault whose saved state was replaced on disk by a
/// foreign vault (save blocked) is kept as an Unsaved backup before a restore, as `lock`
/// keeps it; the restored vault is the backup's.
#[test]
fn restore_keeps_a_clean_vault_whose_saved_state_is_gone() {
    let (_dir, path, mut a, _b) = two_devices();
    let backup = a.backup_now().unwrap();
    insert(&mut a, "later");
    a.save().unwrap();
    assert!(!a.is_dirty());

    a.start_watching().unwrap();
    let foreign = foreign_vault_bytes();
    plant(&path, &foreign);
    let deadline = Instant::now() + Duration::from_secs(20);
    while a.save_blocked().is_none() {
        assert!(
            Instant::now() < deadline,
            "the foreign primary was never seen"
        );
        a.poll();
        thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(a.save_blocked(), Some(SaveBlocked::ForeignVault));
    assert!(
        !a.is_dirty(),
        "the vault is clean; only the block says to keep it"
    );
    let unsaved = |a: &SyncedVault| {
        a.backups()
            .unwrap()
            .into_iter()
            .filter(|b| b.kind == BackupKind::Unsaved)
            .map(|b| b.path)
            .collect::<Vec<_>>()
    };
    assert!(unsaved(&a).is_empty());

    a.restore_from(&backup, &pw()).unwrap();

    // Since 2026-12-02 the restore goes into the in-memory vault and is saved over the
    // foreign file, which is kept first as an Unsaved entry the listing does not validate.
    assert_eq!(titles(&a), ["mail"]);
    let on_disk = LockedVault::parse(&fs::read(&path).unwrap()).unwrap();
    assert_eq!(titles_of(&on_disk.unlock(&pw()).unwrap()), ["mail"]);
    assert_eq!(a.save_blocked(), None);
    let listed = a.backups().unwrap();
    assert!(listed.iter().any(|b| b.kind == BackupKind::Unsaved
        && !b.validated
        && fs::read(&b.path).unwrap() == foreign));
    let kept: Vec<_> = listed
        .into_iter()
        .filter(|b| b.kind == BackupKind::Unsaved && b.validated)
        .map(|b| b.path)
        .collect();
    assert_eq!(kept.len(), 1, "{kept:?}");
    let preserved = LockedVault::parse(&fs::read(&kept[0]).unwrap())
        .unwrap()
        .unlock(&pw())
        .unwrap();
    assert_eq!(titles_of(&preserved), ["later", "mail"]);
}

// Package 6 (removal of formats 1 to 4): a primary labelled with a previous format this
// build no longer reads is blocked like a newer one, never treated as corruption. Labels
// 1 to 4 still parse until `MIN_FORMAT_VERSION = 5`, so these run from package 7 on.

/// A label below the formats this build reads (format 4).
const OLDER: u16 = 4;

fn older_version(bytes: &[u8]) -> Vec<u8> {
    assert!(
        vault_sync::is_older_format(OLDER),
        "needs MIN_FORMAT_VERSION = 5"
    );
    with_version(bytes, OLDER)
}

#[test]
#[ignore = "reachable after MIN_FORMAT_VERSION = 5 (package 7)"]
fn older_format_on_disk_blocks_save_and_lock_until_a_valid_file_returns() {
    let (_dir, path, mut a, _b) = two_devices();
    let valid = fs::read(&path).unwrap();
    let older = older_version(&valid);
    plant(&path, &older);

    insert(&mut a, "from a");
    let rx = a.subscribe();
    assert!(matches!(
        a.save(),
        Err(SyncError::SaveBlocked(SaveBlocked::OlderVersion(OLDER)))
    ));
    assert_eq!(
        fs::read(&path).unwrap(),
        older,
        "older file was overwritten"
    );
    let blocked = SyncEvent::SaveBlocked(SaveBlocked::OlderVersion(OLDER));
    let seen = events(&rx);
    assert_eq!(
        seen.iter().filter(|e| **e == blocked).count(),
        1,
        "{seen:?}"
    );
    assert!(
        !seen
            .iter()
            .any(|e| matches!(e, SyncEvent::Error(_) | SyncEvent::CorruptOnDisk)),
        "{seen:?}"
    );
    assert!(matches!(a.save(), Err(SyncError::SaveBlocked(_))));
    assert_eq!(events(&rx), [blocked]);

    // Lock keeps the edit aside and leaves the file alone; the block outlives the unlock.
    let _ = a.lock();
    assert_eq!(unsaved_files(&a).len(), 1);
    a.unlock(&pw()).unwrap();
    assert_eq!(a.save_blocked(), Some(SaveBlocked::OlderVersion(OLDER)));
    assert_eq!(fs::read(&path).unwrap(), older);

    // A valid file of this vault returns: the next save lifts the block and writes. (The
    // unlock opened the last readable copy; "from a" is in the Unsaved backup.)
    plant(&path, &valid);
    insert(&mut a, "later");
    a.save().unwrap();
    assert_eq!(a.save_blocked(), None);
    assert_eq!(disk_titles(&path), ["later", "mail"]);
}

#[test]
#[ignore = "reachable after MIN_FORMAT_VERSION = 5 (package 7)"]
fn older_format_seen_while_locked_still_blocks_after_unlock() {
    let (_dir, path, mut a, _b) = two_devices();
    let _ = a.lock();
    let older = older_version(&fs::read(&path).unwrap());
    plant(&path, &older);

    a.unlock(&pw()).unwrap();
    assert_eq!(titles(&a), ["mail"]);
    insert(&mut a, "from a");
    assert!(matches!(
        a.save(),
        Err(SyncError::SaveBlocked(SaveBlocked::OlderVersion(OLDER)))
    ));
    assert_eq!(fs::read(&path).unwrap(), older);
}

#[test]
#[ignore = "reachable after MIN_FORMAT_VERSION = 5 (package 7)"]
fn restore_refuses_to_replace_an_older_format_primary() {
    let (_dir, path, mut a, _b) = two_devices();
    let snap = latest_snapshot(&path);
    let before = a.backups().unwrap().len();
    let older = older_version(&fs::read(&path).unwrap());
    plant(&path, &older);
    assert!(matches!(
        a.restore_from(&snap, &pw()),
        Err(SyncError::SaveBlocked(SaveBlocked::OlderVersion(OLDER)))
    ));
    assert_eq!(fs::read(&path).unwrap(), older);
    assert_eq!(a.backups().unwrap().len(), before);

    // The unlock card's restore: locked, replacing an unopenable file allowed.
    let _ = a.lock();
    assert!(matches!(
        a.restore_from_with(&snap, &pw(), vault_sync::RestoreMode::ReplaceUnopenable),
        Err(SyncError::SaveBlocked(SaveBlocked::OlderVersion(OLDER)))
    ));
    assert_eq!(fs::read(&path).unwrap(), older);
    assert!(
        unsaved_files(&a)
            .iter()
            .all(|f| fs::read(f).unwrap() != older)
    );
}

#[test]
#[ignore = "reachable after MIN_FORMAT_VERSION = 5 (package 7)"]
fn opening_an_older_format_file_reports_its_version() {
    let (_dir, path, _a, _b) = two_devices();
    let older = older_version(&fs::read(&path).unwrap());
    plant(&path, &older);
    assert!(matches!(
        SyncedVault::open(pkg(&path), Uuid::from_u128(0xC), Arc::new(NoopHooks)),
        Err(SyncError::Vault(
            vault_core::VaultError::UnsupportedVersion(OLDER)
        ))
    ));
    assert_eq!(fs::read(&path).unwrap(), older);
}
