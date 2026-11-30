//! Absorbed conflicted copies in `backups/` (03 §4, §6): a per-file copy (Dropbox, Google
//! Drive, Syncthing) is a plain `conflict-<stamp>-<stem>.vault.bin` file, a whole-package copy
//! (iCloud) a `conflict-<stamp>-<name>.vault/` directory. Both shapes list as validated
//! Conflict entries, open, restore and survive retention (owner report 2026-11-30: per-file
//! copies listed as "Unknown file").

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use tempfile::TempDir;
use vault_core::{Item, KdfParams, LockedVault, SecretString, Uuid};
use vault_sync::{
    BackupInfo, BackupKind, BackupState, CloudError, CloudHooks, NoopHooks, SyncError, SyncEvent,
    SyncedVault, VAULT_FILE_NAME,
};

const NOW: u64 = 1_700_000_000_000;
const DEVICE_A: Uuid = Uuid::from_u128(0xA);
const DEVICE_B: Uuid = Uuid::from_u128(0xB);

fn pw() -> SecretString {
    SecretString::new("correct horse battery staple".to_owned())
}

fn titles(v: &SyncedVault) -> Vec<String> {
    let mut t: Vec<String> = v
        .vault()
        .unwrap()
        .items()
        .map(|i| i.title.clone())
        .collect();
    t.sort();
    t
}

/// A's package (one saved item "mail") in a new temp dir, A unlocked, and the bytes of B's
/// copy of it with one more item, "from b" (what a provider keeps as the conflicted copy).
fn two_devices() -> (TempDir, PathBuf, SyncedVault, Vec<u8>) {
    let dir = tempfile::tempdir().unwrap();
    let package = dir.path().join("test.vault");
    let mut a = SyncedVault::create(
        &package,
        &pw(),
        KdfParams::for_tests(),
        DEVICE_A,
        Arc::new(NoopHooks),
    )
    .unwrap();
    a.edit(|v| v.insert(Item::new("mail", DEVICE_A, NOW), NOW))
        .unwrap();
    a.save().unwrap();
    let mut b = SyncedVault::open(&package, DEVICE_B, Arc::new(NoopHooks)).unwrap();
    b.unlock(&pw()).unwrap();
    b.edit(|v| v.insert(Item::new("from b", DEVICE_B, NOW + 1), NOW + 1))
        .unwrap();
    let theirs = b.vault().unwrap().serialize();
    (dir, package, a, theirs)
}

/// Watch until A reports `ConflictAbsorbed` for a candidate planted before watching started
/// (the start-up scan queues it), and return the path it was moved to.
fn absorb(a: &mut SyncedVault) -> PathBuf {
    let rx = a.subscribe();
    a.start_watching().unwrap();
    let start = Instant::now();
    loop {
        a.poll();
        if let Some(p) = rx.try_iter().find_map(|e| match e {
            SyncEvent::ConflictAbsorbed { path, .. } => Some(path),
            _ => None,
        }) {
            a.stop_watching();
            return p;
        }
        assert!(start.elapsed() < Duration::from_secs(60), "never absorbed");
        thread::sleep(Duration::from_millis(25));
    }
}

fn entry(v: &SyncedVault, path: &Path) -> BackupInfo {
    v.backups()
        .unwrap()
        .into_iter()
        .find(|b| b.path == path)
        .unwrap_or_else(|| panic!("{} not listed", path.display()))
}

/// What the app's backup viewer does: the entry itself when it is a file, its `vault.bin`
/// when it is a directory, read capped and unlocked with the password.
fn open_entry(path: &Path) -> Vec<String> {
    let file = if fs::symlink_metadata(path).unwrap().is_dir() {
        path.join(VAULT_FILE_NAME)
    } else {
        path.to_owned()
    };
    let bytes = vault_sync::read_package_entry_capped(&file).unwrap();
    let vault = LockedVault::parse(&bytes).unwrap().unlock(&pw()).unwrap();
    let mut t: Vec<String> = vault.items().map(|i| i.title.clone()).collect();
    t.sort();
    t
}

/// Everything a listed, absorbed conflict entry must support, whatever its shape.
fn assert_usable_conflict(a: &mut SyncedVault, package: &Path, moved: &Path) {
    let info = entry(a, moved);
    assert_eq!(info.kind, BackupKind::Conflict);
    assert!(info.validated, "absorbed conflict not validated");
    assert_eq!(a.backup_state(&info), BackupState::Validated);
    assert!(info.size > 0);
    // Validated entries list before unvalidated ones; a validated conflict is among them.
    assert!(
        a.backups()
            .unwrap()
            .iter()
            .take_while(|b| b.validated)
            .any(|b| b.path == moved)
    );
    assert_eq!(open_entry(moved), ["from b", "mail"]);

    // A retention pass (a deletion snapshots, then prunes) keeps it, still validated, and
    // the memo spares it a second header read.
    let reads = a.backup_checks_for_tests().0;
    let id = a
        .vault()
        .unwrap()
        .items()
        .find(|i| i.title == "from b")
        .unwrap()
        .id;
    a.edit(|v| v.delete(id, NOW + 2)).unwrap().unwrap();
    a.save().unwrap();
    assert!(fs::symlink_metadata(moved).is_ok());
    assert!(entry(a, moved).validated);
    let after = a.backup_checks_for_tests().0;
    // Only the new snapshot was read (at most once by retention and once by the listing).
    assert!(after - reads <= 2, "{reads} -> {after}");

    a.restore_from(moved, &pw()).unwrap();
    assert_eq!(titles(a), ["from b", "mail"]);
    assert!(
        fs::symlink_metadata(moved).is_ok(),
        "restore moved the entry"
    );
    // And it can be deleted from Settings.
    a.delete_backup(moved).unwrap();
    assert!(fs::symlink_metadata(moved).is_err());
    assert!(package.join(VAULT_FILE_NAME).is_file());
}

#[test]
fn absorbed_per_file_conflicted_copy_lists_validated_and_restores() {
    let (_dir, package, mut a, theirs) = two_devices();
    let copy = package.join("vault (Mac's conflicted copy 2026-11-30).bin");
    fs::write(&copy, &theirs).unwrap();

    let moved = absorb(&mut a);
    assert!(!copy.exists());
    assert!(fs::symlink_metadata(&moved).unwrap().is_file());
    let name = moved.file_name().unwrap().to_str().unwrap();
    assert!(
        name.starts_with("conflict-")
            && name.ends_with("-vault (Mac's conflicted copy 2026-11-30).vault.bin"),
        "{name}"
    );
    assert_eq!(entry(&a, &moved).size, theirs.len() as u64);
    assert_eq!(titles(&a), ["from b", "mail"]);
    assert_usable_conflict(&mut a, &package, &moved);
}

#[test]
fn absorbed_conflict_package_lists_validated_and_restores() {
    let (dir, package, mut a, theirs) = two_devices();
    let sibling = dir.path().join("test 2.vault");
    fs::create_dir(&sibling).unwrap();
    fs::write(sibling.join(VAULT_FILE_NAME), &theirs).unwrap();

    let moved = absorb(&mut a);
    assert!(!sibling.exists());
    assert!(fs::symlink_metadata(&moved).unwrap().is_dir());
    assert_eq!(entry(&a, &moved).size, theirs.len() as u64);
    assert_eq!(titles(&a), ["from b", "mail"]);
    assert_usable_conflict(&mut a, &package, &moved);
}

/// A per-file conflict entry holding another vault, or garbage, stays unvalidated (Unknown),
/// and a restore from the foreign one is refused.
#[test]
fn per_file_conflict_entry_of_another_vault_or_garbage_is_not_validated() {
    let (dir, package, a, _theirs) = two_devices();
    let other = SyncedVault::create(
        &dir.path().join("other.vault"),
        &pw(),
        KdfParams::for_tests(),
        DEVICE_B,
        Arc::new(NoopHooks),
    )
    .unwrap();
    let backups = package.join("backups");
    let foreign = backups.join("conflict-2026-11-30T10-00-00Z-vault 2.vault.bin");
    let garbage = backups.join("conflict-2026-11-30T10-00-01Z-vault 3.vault.bin");
    fs::copy(other.vault_file(), &foreign).unwrap();
    fs::write(&garbage, b"not a vault at all").unwrap();
    // A directory entry whose vault.bin is garbage, for parity.
    let pkg = backups.join("conflict-2026-11-30T10-00-02Z-test 2.vault");
    fs::create_dir(&pkg).unwrap();
    fs::write(pkg.join(VAULT_FILE_NAME), b"garbage").unwrap();

    let mut a = a;
    for p in [&foreign, &garbage, &pkg] {
        let info = entry(&a, p);
        assert_eq!(info.kind, BackupKind::Conflict);
        assert!(!info.validated, "{}", p.display());
        assert_eq!(a.backup_state(&info), BackupState::Unknown);
    }
    assert!(matches!(
        a.restore_from(&foreign, &pw()),
        Err(SyncError::ForeignVault { .. })
    ));
    // Retention never deletes them.
    let id = a.vault().unwrap().items().next().unwrap().id;
    a.edit(|v| v.delete(id, NOW + 2)).unwrap().unwrap();
    a.save().unwrap();
    assert!(foreign.exists() && garbage.exists() && pkg.exists());
}

/// Reports one chosen path evicted (cloud-only) and never downloads it.
#[derive(Default)]
struct Evicted(Mutex<Option<PathBuf>>);

impl CloudHooks for Evicted {
    fn is_evicted(&self, path: &Path) -> bool {
        self.0.lock().unwrap().as_deref() == Some(path)
    }
    fn ensure_downloaded(&self, path: &Path, _timeout: Duration) -> Result<(), CloudError> {
        if self.is_evicted(path) {
            Err(CloudError::Timeout)
        } else {
            Ok(())
        }
    }
    fn pin(&self, _path: &Path) {}
}

/// An evicted per-file conflict entry is `NotDownloaded` (I-19): the hook is asked about the
/// file itself, not about `<file>/vault.bin`.
#[test]
fn evicted_per_file_conflict_entry_is_not_downloaded() {
    let (_dir, package, a, theirs) = two_devices();
    drop(a);
    let moved = package
        .join("backups")
        .join("conflict-2026-11-30T10-00-00Z-vault 2.vault.bin");
    fs::write(&moved, &theirs).unwrap();
    let hooks = Arc::new(Evicted::default());
    *hooks.0.lock().unwrap() = Some(moved.clone());
    let mut v = SyncedVault::open(&package, DEVICE_A, hooks.clone()).unwrap();
    v.unlock(&pw()).unwrap();
    let info = entry(&v, &moved);
    assert!(!info.validated);
    assert_eq!(v.backup_state(&info), BackupState::NotDownloaded);
    // Once downloaded it validates on the next listing (no stale verdict cached).
    *hooks.0.lock().unwrap() = None;
    let info = entry(&v, &moved);
    assert!(info.validated);
    assert_eq!(v.backup_state(&info), BackupState::Validated);
}
