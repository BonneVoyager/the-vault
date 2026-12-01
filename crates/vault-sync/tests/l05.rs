//! Security review 2026-11-26 L-05: a planted `backups` / `attachments` entry can be
//! quarantined (`repair_package`). Since 2026-12-01 backups live in a local folder outside the
//! package, so a planted `backups` entry no longer touches them; the local folder's own
//! `<vault id>` subfolder is guarded the same way (never followed).

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use tempfile::TempDir;
use vault_core::format::{MAGIC, PREFIX_LEN};
use vault_core::{Item, KdfParams, SecretString, Uuid};
use vault_sync::{LockOutcome, NoopHooks, SyncError, SyncEvent, SyncedVault, VAULT_FILE_NAME};

const NOW: u64 = 1_700_000_000_000;

fn pw() -> SecretString {
    SecretString::new("correct horse battery staple".to_owned())
}

/// A saved package `test.vault` (item "a", one snapshot in the local backups folder
/// `<temp dir>/local`) holding a plain file named `backups`.
fn planted() -> (TempDir, PathBuf, SyncedVault) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("test.vault");
    let mut v = SyncedVault::create(
        &path,
        &pw(),
        KdfParams::for_tests(),
        Uuid::from_u128(0xD0D0),
        Arc::new(NoopHooks),
    )
    .unwrap();
    v.set_backups_dir(Some(dir.path().join("local")));
    insert(&mut v, "a");
    v.save().unwrap();
    fs::write(path.join("backups"), b"planted").unwrap();
    (dir, path, v)
}

fn insert(v: &mut SyncedVault, title: &str) {
    v.edit(|vault| vault.insert(Item::new(title, Uuid::nil(), NOW), NOW))
        .unwrap();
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

fn mode(p: &Path) -> u32 {
    fs::metadata(p).unwrap().permissions().mode() & 0o777
}

/// Names of the package's entries, sorted.
fn entries(path: &Path) -> Vec<String> {
    let mut n: Vec<String> = fs::read_dir(path)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    n.sort();
    n
}

fn preserved(outcome: LockOutcome) -> PathBuf {
    match outcome {
        LockOutcome::Snapshotted(p) => p,
        other => panic!("expected Snapshotted, got {other:?}"),
    }
}

#[test]
fn a_planted_backups_entry_in_the_package_does_not_touch_local_backups() {
    let (dir, path, mut v) = planted();
    let rx = v.subscribe();
    let home = dir
        .path()
        .join("local")
        .join(v.locked_summary().vault_id.to_string());
    assert_eq!(v.backups_vault_dir().unwrap(), home);

    insert(&mut v, "b");
    let first = preserved(v.lock());
    assert_eq!(first.parent().unwrap(), home);
    assert!(
        rx.try_iter()
            .any(|e| e == SyncEvent::BackupTaken(first.clone()))
    );
    assert_eq!(mode(&first), 0o600);
    assert_eq!(mode(&home), 0o700);
    let name = first.file_name().unwrap().to_str().unwrap();
    assert!(
        name.starts_with("test-") && name.ends_with("-unsaved.vault.bin"),
        "{name}"
    );
    assert_eq!(v.backups().unwrap().len(), 2);

    // Restore and delete need no repair.
    v.restore_from(&first, &pw()).unwrap();
    assert_eq!(titles(&v), ["a", "b"]);
    v.delete_backup(&first).unwrap();
    assert!(!first.exists());
    assert_eq!(fs::read(path.join("backups")).unwrap(), b"planted");
}

#[test]
fn without_a_backups_folder_the_edits_are_unpreserved() {
    let (_dir, _path, mut v) = planted();
    v.set_backups_dir(None);
    insert(&mut v, "b");
    match v.lock() {
        LockOutcome::Unpreserved(SyncError::NoBackupsDir) => {}
        other => panic!("{other:?}"),
    }
}

#[test]
fn repair_quarantines_a_file_and_a_symlink_without_following() {
    let (_dir, path, mut v) = planted();
    let outside = tempfile::tempdir().unwrap();
    fs::write(outside.path().join("keep.bin"), b"outside").unwrap();
    let _ = fs::remove_dir_all(path.join("attachments"));
    std::os::unix::fs::symlink(outside.path(), path.join("attachments")).unwrap();

    // Only `attachments` is moved: the old `backups` entry is not used any more, so Repair
    // leaves it (whatever it is) alone (2026-12-01).
    let moved = v.repair_package().unwrap();
    assert_eq!(moved.len(), 1);
    let names: Vec<&str> = moved
        .iter()
        .map(|p| p.file_name().unwrap().to_str().unwrap())
        .collect();
    assert!(
        names[0].starts_with("attachments.quarantined-"),
        "{names:?}"
    );
    assert!(
        fs::symlink_metadata(&moved[0])
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(fs::read(path.join("backups")).unwrap(), b"planted");
    assert_eq!(
        fs::read(outside.path().join("keep.bin")).unwrap(),
        b"outside"
    );
    assert_eq!(fs::read_dir(outside.path()).unwrap().count(), 1);

    insert(&mut v, "b");
    v.save().unwrap();
    assert_eq!(fs::read(path.join("backups")).unwrap(), b"planted");
    assert_eq!(v.backups().unwrap().len(), 1);

    // A second plant in the same second gets its own name.
    fs::write(path.join("attachments"), b"again").unwrap();
    let again = v.repair_package().unwrap();
    assert_eq!(again.len(), 1);
    assert!(!moved.contains(&again[0]));
    assert!(moved[0].exists() && again[0].exists());
}

#[test]
fn repair_leaves_a_newer_version_stub_alone() {
    let (_dir, path, mut v) = planted();
    assert!(matches!(v.lock(), LockOutcome::Clean));
    let mut stub = MAGIC.to_vec();
    stub.extend_from_slice(&u16::MAX.to_be_bytes());
    stub.resize(PREFIX_LEN, 0);
    assert_eq!(stub.len(), 10);
    fs::write(path.join(VAULT_FILE_NAME), &stub).unwrap();

    assert!(v.repair_package().unwrap().is_empty());
    assert_eq!(fs::read(path.join(VAULT_FILE_NAME)).unwrap(), stub);
    assert_eq!(fs::read(path.join("backups")).unwrap(), b"planted");
}

#[test]
fn repair_of_a_healthy_package_changes_nothing() {
    let (_dir, path, mut v) = planted();
    fs::remove_file(path.join("backups")).unwrap();
    insert(&mut v, "b");
    v.save().unwrap();
    let before = entries(&path);
    assert!(!before.contains(&"backups".to_owned()));
    assert!(v.repair_package().unwrap().is_empty());
    assert_eq!(entries(&path), before);
}

#[test]
fn restore_and_delete_refuse_paths_outside_the_local_folder() {
    let (dir, path, mut v) = planted();
    fs::remove_file(path.join("backups")).unwrap();
    let root = dir.path().join("local");
    let home = v.backups_vault_dir().unwrap();

    let elsewhere = tempfile::tempdir().unwrap();
    let copy = |dir: &Path| {
        fs::create_dir_all(dir).unwrap();
        let p = dir.join("test-2026-11-27T10-00-00Z-unsaved.vault.bin");
        fs::copy(path.join(VAULT_FILE_NAME), &p).unwrap();
        p
    };
    let candidates = [
        copy(elsewhere.path()),
        copy(&root),
        copy(&path.join("backups")),
        path.join(VAULT_FILE_NAME),
    ];
    for p in &candidates {
        let err = v.restore_from(p, &pw()).unwrap_err();
        assert!(matches!(err, SyncError::NotABackup(_)), "{p:?}: {err:?}");
        let err = v.delete_backup(p).unwrap_err();
        assert!(matches!(err, SyncError::NotABackup(_)), "{p:?}: {err:?}");
        assert!(p.exists());
    }
    // A symlink inside the home is not followed either.
    let link = home.join("test-2026-11-27T11-00-00Z-unsaved.vault.bin");
    std::os::unix::fs::symlink(&candidates[0], &link).unwrap();
    assert!(v.backups().unwrap().iter().all(|b| b.path != link));
    let err = v.delete_backup(&link).unwrap_err();
    assert!(matches!(err, SyncError::NotABackup(_)), "{err:?}");
    let err = v.restore_from(&link, &pw()).unwrap_err();
    assert!(matches!(err, SyncError::UnsafePackageEntry(_)), "{err:?}");
    assert!(candidates[0].exists());

    // With no backups folder set nothing is a backup.
    let listed = v.backups().unwrap()[0].path.clone();
    v.set_backups_dir(None);
    assert!(v.backups().unwrap().is_empty());
    let err = v.restore_from(&listed, &pw()).unwrap_err();
    assert!(matches!(err, SyncError::NotABackup(_)), "{err:?}");
    let err = v.delete_backup(&listed).unwrap_err();
    assert!(matches!(err, SyncError::NotABackup(_)), "{err:?}");
    assert!(listed.exists());
}

/// A `<vault id>` folder that is a symlink is never listed, restored from, deleted in or
/// written through; the automatic snapshot it refuses is reported as `unsafe_dir`.
#[test]
fn a_symlinked_vault_id_folder_is_never_used() {
    let (_dir, path, mut v) = planted();
    let home = v.backups_vault_dir().unwrap();
    fs::remove_dir_all(&home).unwrap();
    let real = tempfile::tempdir().unwrap();
    let copy = real
        .path()
        .join("test-2026-11-27T10-00-00Z-unsaved.vault.bin");
    fs::copy(path.join(VAULT_FILE_NAME), &copy).unwrap();
    std::os::unix::fs::symlink(real.path(), &home).unwrap();
    let through = home.join(copy.file_name().unwrap());

    let err = v.backups().unwrap_err();
    assert!(matches!(err, SyncError::UnsafePackageDir(_)), "{err:?}");
    let err = v.restore_from(&through, &pw()).unwrap_err();
    assert!(matches!(err, SyncError::UnsafePackageDir(_)), "{err:?}");
    let err = v.delete_backup(&through).unwrap_err();
    assert!(matches!(err, SyncError::UnsafePackageDir(_)), "{err:?}");
    assert!(copy.exists());

    // No snapshot exists, so the save tries one; refused, the save itself succeeds.
    let rx = v.subscribe();
    insert(&mut v, "b");
    v.save().unwrap();
    let events: Vec<SyncEvent> = rx.try_iter().collect();
    let failed: Vec<_> = events
        .iter()
        .filter_map(|e| match e {
            SyncEvent::BackupFailed {
                unsafe_dir,
                message,
            } => Some((*unsafe_dir, message.clone())),
            _ => None,
        })
        .collect();
    assert_eq!(failed.len(), 1, "{events:?}");
    assert!(failed[0].0, "UnsafePackageDir is flagged");
    let expected = format!("backup failed: {}", SyncError::UnsafePackageDir(home));
    assert_eq!(failed[0].1, expected);
    assert!(!events.iter().any(|e| matches!(e, SyncEvent::Error(_))));
    assert_eq!(fs::read_dir(real.path()).unwrap().count(), 1);
}

/// The parent is canonicalised before the containment check: `..` that still lands in the
/// local folder is that backup; one that leaves it is refused.
#[test]
fn dot_dot_paths_are_judged_after_canonicalisation() {
    let (_dir, _path, mut v) = planted();
    insert(&mut v, "b");
    v.save().unwrap();
    let snap = v.backup_now().unwrap();
    let name = snap.file_name().unwrap();
    let home = v.backups_vault_dir().unwrap();
    let id = home.file_name().unwrap();

    let escaping = home
        .join("..")
        .join("..")
        .join("test.vault")
        .join(VAULT_FILE_NAME);
    assert!(escaping.exists());
    let err = v.restore_from(&escaping, &pw()).unwrap_err();
    assert!(matches!(err, SyncError::NotABackup(_)), "{err:?}");
    let err = v.delete_backup(&escaping).unwrap_err();
    assert!(matches!(err, SyncError::NotABackup(_)), "{err:?}");

    let inside = home.join("..").join(id).join(name);
    v.restore_from(&inside, &pw()).unwrap();
    assert_eq!(titles(&v), ["a", "b"]);
}
