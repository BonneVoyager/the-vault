//! `restore_from` as a change made now (owner decision 2026-12-02, 03 §4 "Restore"): with a
//! usable current vault the backup's content is restamped into it and saved normally, so it
//! wins on every device; the backup file replaces `vault.bin` verbatim only when the current
//! vault cannot be read.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use tempfile::TempDir;
use vault_core::format::VaultFile;
use vault_core::{Item, KdfParams, LockedVault, SecretString, Uuid};
use vault_sync::{
    BackupKind, NoopHooks, ResealControl, RestoreOutcome, SyncError, SyncEvent, SyncedVault,
    VAULT_FILE_NAME,
};

const DEV_A: Uuid = Uuid::from_u128(0xA);
const DEV_B: Uuid = Uuid::from_u128(0xB);

fn pw() -> SecretString {
    SecretString::new("correct horse battery staple".to_owned())
}

fn pw2() -> SecretString {
    SecretString::new("a different password".to_owned())
}

fn wall_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

fn bin(pkg: &Path) -> PathBuf {
    pkg.join(VAULT_FILE_NAME)
}

/// Device A's package `<dir>/a/test.vault` with items x, y, z.
fn setup() -> (TempDir, PathBuf, SyncedVault, [Uuid; 3]) {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir(dir.path().join("a")).unwrap();
    let path = dir.path().join("a").join("test.vault");
    let mut a = SyncedVault::create(
        &path,
        &pw(),
        KdfParams::for_tests(),
        DEV_A,
        Arc::new(NoopHooks),
    )
    .unwrap();
    a.set_backups_dir(Some(dir.path().join("local-a")));
    let now = wall_ms();
    let ids = ["x", "y", "z"].map(|t| {
        a.edit(|v| v.insert(Item::new(t, Uuid::nil(), now), now))
            .unwrap()
    });
    a.save().unwrap();
    (dir, path, a, ids)
}

/// A second Mac: its own copy of the package (`<dir>/b/test.vault`), unlocked, watching (so
/// [`sync`] can make it reconcile at once).
fn device_b(dir: &Path, from: &Path) -> (PathBuf, SyncedVault) {
    let pkg = dir.join("b").join("test.vault");
    fs::create_dir_all(pkg.join("attachments")).unwrap();
    fs::copy(bin(from), bin(&pkg)).unwrap();
    let mut b = SyncedVault::open(&pkg, DEV_B, Arc::new(NoopHooks)).unwrap();
    b.set_backups_dir(Some(dir.join("local-b")));
    b.unlock(&pw()).unwrap();
    b.start_watching().unwrap();
    (pkg, b)
}

/// The fake provider: deliver `from`'s `vault.bin` into `to`'s package (tmp + rename) and let
/// `to` reconcile now (it writes back what the delivered file lacks).
fn sync(from: &Path, to_pkg: &Path, to: &mut SyncedVault) {
    let tmp = to_pkg.join(".delivery.tmp");
    fs::copy(bin(from), &tmp).unwrap();
    fs::rename(&tmp, bin(to_pkg)).unwrap();
    if !to.is_watching() {
        to.start_watching().unwrap();
    }
    to.simulate_signal_overflow_for_tests();
    while to.poll() > 0 {}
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

fn trashed(v: &SyncedVault) -> Vec<String> {
    let mut t: Vec<String> = v
        .vault()
        .unwrap()
        .items_including_deleted()
        .filter(|i| i.is_trashed())
        .map(|i| i.title.clone())
        .collect();
    t.sort();
    t
}

fn rename(v: &mut SyncedVault, id: Uuid, title: &str) {
    let now = wall_ms();
    v.edit(|vault| {
        let mut item = vault.get(id).unwrap().clone();
        item.title = title.to_owned();
        item.title_modified_at = None;
        vault.insert(item, now);
    })
    .unwrap();
}

/// The owner's case. B's new item reached A before the restore; B's later edit of x and
/// deletion of y did not. A restores the old backup: after syncing both ways both Macs hold
/// the backup's content (x renamed back, y live) and the new item in Recently Deleted.
#[test]
fn restore_wins_on_both_devices() {
    let (dir, path, mut a, [x, y, _z]) = setup();
    let snap = a.backup_now().unwrap();
    let (b_pkg, mut b) = device_b(dir.path(), &path);

    let now = wall_ms();
    b.edit(|v| v.insert(Item::new("new", Uuid::nil(), now), now))
        .unwrap();
    b.save().unwrap();
    sync(&b_pkg, &path, &mut a);
    assert_eq!(titles(&a), ["new", "x", "y", "z"]);
    // Newer edits on B that A has not seen yet.
    rename(&mut b, x, "x renamed on B");
    let now = wall_ms();
    b.edit(|v| v.delete(y, now)).unwrap().unwrap();
    b.save().unwrap();
    let anchor = a.on_disk_freshness().unwrap();

    let events = a.subscribe();
    let outcome = a.restore_from(&snap, &pw()).unwrap();
    let RestoreOutcome::Restamped {
        report,
        saved,
        other_key,
        clock_ahead,
    } = outcome
    else {
        panic!("{outcome:?}");
    };
    assert!(saved);
    assert!(!other_key);
    assert!(!clock_ahead);
    assert_eq!(report.trashed, 1, "{report:?}");
    assert!(!a.is_dirty());
    // The saved file is newer than before on every freshness fact (no rollback signal).
    let after = a.on_disk_freshness().unwrap();
    assert!(after.max_item_modified_at > anchor.max_item_modified_at);
    assert!(after.slots_modified_at >= anchor.slots_modified_at);
    assert!(after.item_count >= anchor.item_count);
    let seen: Vec<SyncEvent> = events.try_iter().collect();
    assert!(
        !seen
            .iter()
            .any(|e| matches!(e, SyncEvent::KeyMismatch | SyncEvent::KeyRotatedOnDisk)),
        "{seen:?}"
    );

    sync(&path, &b_pkg, &mut b);
    sync(&b_pkg, &path, &mut a);
    for v in [&a, &b] {
        assert_eq!(titles(v), ["x", "y", "z"]);
        assert_eq!(trashed(v), ["new"]);
    }
    assert!(!b.is_dirty());
}

/// An item made on another Mac and never merged here before the restore is unknown to both
/// vaults the restore compares: it arrives as any merge adds it (core's stated exception).
#[test]
fn item_unseen_before_the_restore_survives_it() {
    let (dir, path, mut a, _ids) = setup();
    let snap = a.backup_now().unwrap();
    let (b_pkg, mut b) = device_b(dir.path(), &path);
    let now = wall_ms();
    b.edit(|v| v.insert(Item::new("unseen", Uuid::nil(), now), now))
        .unwrap();
    b.save().unwrap();

    a.restore_from(&snap, &pw()).unwrap();
    sync(&path, &b_pkg, &mut b);
    sync(&b_pkg, &path, &mut a);
    for v in [&a, &b] {
        assert_eq!(titles(v), ["unseen", "x", "y", "z"]);
    }
}

/// A backup from before a password change: the restore keeps the current password (and
/// header); the old one opens nothing.
#[test]
fn pre_password_change_backup_keeps_the_current_password() {
    let (_dir, path, mut a, [x, ..]) = setup();
    let snap = a.backup_now().unwrap();
    let now = wall_ms();
    a.edit(|v| v.change_password(&pw(), &pw2(), KdfParams::for_tests(), now))
        .unwrap()
        .unwrap();
    rename(&mut a, x, "x after");
    a.save().unwrap();
    let slots: Vec<_> = a.vault().unwrap().slots().collect();

    // The backup's own password opens the backup.
    let outcome = a.restore_from(&snap, &pw()).unwrap();
    assert!(matches!(
        outcome,
        RestoreOutcome::Restamped { saved: true, .. }
    ));
    assert_eq!(titles(&a), ["x", "y", "z"]);
    assert_eq!(a.vault().unwrap().slots().collect::<Vec<_>>(), slots);

    let mut fresh = SyncedVault::open(&path, DEV_A, Arc::new(NoopHooks)).unwrap();
    assert!(
        fresh.unlock(&pw()).is_err(),
        "the old password opens the vault again"
    );
    fresh.unlock(&pw2()).unwrap();
    assert_eq!(titles(&fresh), ["x", "y", "z"]);
}

/// A backup from before a key replacement (every blob re-sealed under a new id): the
/// attachment stays readable after the restore, under its current id.
#[test]
fn pre_key_replacement_backup_keeps_attachments_readable() {
    let (_dir, _path, mut a, [x, ..]) = setup();
    let data = b"attachment bytes".to_vec();
    a.add_attachment(x, "doc.txt", &data[..], data.len() as u64, wall_ms())
        .unwrap();
    a.save().unwrap();
    let snap = a.backup_now().unwrap();
    a.rotate_key(&pw(), None, None, wall_ms(), &mut |_| {
        ResealControl::Continue
    })
    .unwrap();
    let epoch = a.vault().unwrap().key_epoch();

    let outcome = a.restore_from(&snap, &pw()).unwrap();
    assert!(
        matches!(
            outcome,
            RestoreOutcome::Restamped {
                saved: true,
                other_key: true,
                ..
            }
        ),
        "{outcome:?}"
    );
    assert_eq!(a.vault().unwrap().key_epoch(), epoch);
    let refs: Vec<Uuid> = a
        .vault()
        .unwrap()
        .get(x)
        .unwrap()
        .attachments
        .iter()
        .map(|r| r.id)
        .collect();
    assert_eq!(refs.len(), 1);
    let mut out = Vec::new();
    a.open_attachment(x, refs[0])
        .unwrap()
        .read_to_end(&mut out)
        .unwrap();
    assert_eq!(out, data);
}

/// Saving is impossible while the file on disk no longer opens with our key: refused, and
/// nothing is written.
#[test]
fn key_mismatch_refuses() {
    let (dir, path, mut a, _ids) = setup();
    let snap = a.backup_now().unwrap();
    let (b_pkg, mut b) = device_b(dir.path(), &path);
    // A key replacement on B (a password change alone keeps the vault key: no mismatch).
    b.rotate_key(&pw(), None, None, wall_ms(), &mut |_| {
        ResealControl::Continue
    })
    .unwrap();
    sync(&b_pkg, &path, &mut a);
    let before = fs::read(bin(&path)).unwrap();

    let err = a.restore_from(&snap, &pw()).unwrap_err();
    assert!(matches!(err, SyncError::KeyMismatch), "{err:?}");
    assert_eq!(fs::read(bin(&path)).unwrap(), before);
}

/// Locked, and the given password (the backup's) does not open the current vault: the
/// restore cannot merge into it without the current password. Refused, nothing written.
#[test]
fn locked_with_only_the_backup_password_refuses() {
    let (_dir, path, mut a, _ids) = setup();
    let snap = a.backup_now().unwrap();
    let now = wall_ms();
    a.edit(|v| v.change_password(&pw(), &pw2(), KdfParams::for_tests(), now))
        .unwrap()
        .unwrap();
    a.save().unwrap();
    let _ = a.lock();
    let before = fs::read(bin(&path)).unwrap();

    let err = a.restore_from(&snap, &pw()).unwrap_err();
    assert!(matches!(err, SyncError::Locked), "{err:?}");
    assert_eq!(fs::read(bin(&path)).unwrap(), before);
    assert!(a.vault().is_none());
}

/// The local backups listing of `v`: (kind, validated, bytes) per entry.
fn listing(v: &SyncedVault) -> Vec<(BackupKind, bool, Vec<u8>)> {
    v.backups()
        .unwrap()
        .into_iter()
        .map(|b| (b.kind, b.validated, fs::read(&b.path).unwrap()))
        .collect()
}

/// `path`'s vault.bin with its second item record's ciphertext flipped (opens with nothing).
fn tamper(path: &Path) -> Vec<u8> {
    let mut file = VaultFile::parse(&fs::read(bin(path)).unwrap()).unwrap();
    file.items[1].ct[0] ^= 0x01;
    let bytes = file.to_bytes();
    fs::write(bin(path), &bytes).unwrap();
    bytes
}

/// A fresh (locked, nothing verified) handle on `path` using `a`'s backups root.
fn fresh(path: &Path, snap: &Path) -> SyncedVault {
    let mut v = SyncedVault::open(path, DEV_A, Arc::new(NoopHooks)).unwrap();
    v.set_backups_dir(Some(snap.parent().unwrap().parent().unwrap().to_owned()));
    v
}

/// No vault to restamp into: locked, and the file does not open (tampered, nothing verified to
/// fall back on). The backup's exact bytes replace it, and the replaced file is kept as a
/// never-pruned Unsaved backup (review W1), not as a Snapshot retention could delete.
#[test]
fn unreadable_current_vault_takes_the_backup_file_as_it_is() {
    let (_dir, path, mut a, _ids) = setup();
    let snap = a.backup_now().unwrap();
    drop(a);
    let tampered = tamper(&path);

    let mut fresh = fresh(&path, &snap);
    let outcome = fresh.restore_from(&snap, &pw()).unwrap();
    assert_eq!(outcome, RestoreOutcome::Replaced);
    assert_eq!(fs::read(bin(&path)).unwrap(), fs::read(&snap).unwrap());
    assert_eq!(titles(&fresh), ["x", "y", "z"]);
    let kept: Vec<_> = listing(&fresh)
        .into_iter()
        .filter(|(_, _, b)| *b == tampered)
        .map(|(k, _, _)| k)
        .collect();
    assert_eq!(kept, [BackupKind::Unsaved]);
}

/// Review W2: the choice is made again under the lock from the bytes read there. Locked and
/// tampered at first (verbatim planned), but a good file lands before the lock: the restore
/// goes into that vault instead.
#[test]
fn good_file_landing_before_the_lock_is_restored_into() {
    let (_dir, path, mut a, _ids) = setup();
    let snap = a.backup_now().unwrap();
    drop(a);
    let good = fs::read(bin(&path)).unwrap();
    tamper(&path);

    let mut fresh = fresh(&path, &snap);
    let landing = bin(&path);
    vault_sync::before_next_restore_lock_for_tests(move || {
        let tmp = landing.with_file_name(".landing.tmp");
        fs::write(&tmp, &good).unwrap();
        fs::rename(&tmp, &landing).unwrap();
    });
    let outcome = fresh.restore_from(&snap, &pw()).unwrap();
    assert!(
        matches!(outcome, RestoreOutcome::Restamped { saved: true, .. }),
        "{outcome:?}"
    );
    assert_ne!(fs::read(bin(&path)).unwrap(), fs::read(&snap).unwrap());
    assert_eq!(titles(&fresh), ["x", "y", "z"]);
}

/// A locked session whose file is tampered (verbatim planned), and a good file of this vault
/// under ANOTHER password lands before the lock: a readable vault is never replaced
/// verbatim. Refused with `Locked`, the landed file untouched, the session still locked.
#[test]
fn landed_file_under_another_password_is_refused() {
    let (_dir, path, mut a, _ids) = setup();
    let snap = a.backup_now().unwrap();
    // The file this handle sees first: under the given password, but tampered.
    let original = fs::read(bin(&path)).unwrap();
    let tampered = tamper(&path);
    fs::write(bin(&path), &original).unwrap();
    let now = wall_ms();
    a.edit(|v| v.change_password(&pw(), &pw2(), KdfParams::for_tests(), now))
        .unwrap()
        .unwrap();
    rename_first(&mut a);
    a.save().unwrap();
    let good = fs::read(bin(&path)).unwrap();
    drop(a);
    fs::write(bin(&path), &tampered).unwrap();

    let mut fresh = fresh(&path, &snap);
    let landing = bin(&path);
    let landed = good.clone();
    vault_sync::before_next_restore_lock_for_tests(move || {
        let tmp = landing.with_file_name(".landing.tmp");
        fs::write(&tmp, &landed).unwrap();
        fs::rename(&tmp, &landing).unwrap();
    });
    let unsaved_before = listing(&fresh)
        .iter()
        .filter(|(k, _, _)| *k == BackupKind::Unsaved)
        .count();
    let err = fresh.restore_from(&snap, &pw()).unwrap_err();
    assert!(matches!(err, SyncError::Locked), "{err:?}");
    assert_eq!(fs::read(bin(&path)).unwrap(), good);
    assert!(fresh.vault().is_none(), "left unlocked");
    let unsaved_after = listing(&fresh)
        .iter()
        .filter(|(k, _, _)| *k == BackupKind::Unsaved)
        .count();
    assert_eq!(
        unsaved_after, unsaved_before,
        "something was kept as replaced"
    );
}

/// Review W3: unlocked, another vault's file on disk. The restore goes into the in-memory
/// vault and the save writes it over that file, which is kept first, byte for byte, as an
/// Unsaved entry of our local folder that the listing does not validate (another vault id).
#[test]
fn foreign_file_on_disk_is_kept_and_replaced_by_the_restored_vault() {
    let (dir, path, mut a, [x, ..]) = setup();
    let snap = a.backup_now().unwrap();
    rename(&mut a, x, "x later");
    a.save().unwrap();
    let other = dir.path().join("other.vault");
    drop(
        SyncedVault::create(
            &other,
            &pw(),
            KdfParams::for_tests(),
            DEV_B,
            Arc::new(NoopHooks),
        )
        .unwrap(),
    );
    sync(&other, &path, &mut a);
    assert!(a.save_blocked().is_some());
    let foreign = fs::read(bin(&other)).unwrap();

    let outcome = a.restore_from(&snap, &pw()).unwrap();
    assert!(
        matches!(outcome, RestoreOutcome::Restamped { saved: true, .. }),
        "{outcome:?}"
    );
    assert!(a.save_blocked().is_none());
    let on_disk = LockedVault::parse(&fs::read(bin(&path)).unwrap()).unwrap();
    assert_eq!(on_disk.vault_id(), a.vault().unwrap().vault_id());
    on_disk.unlock(&pw()).unwrap();
    assert_eq!(titles(&a), ["x", "y", "z"]);
    let kept: Vec<_> = listing(&a)
        .into_iter()
        .filter(|(_, _, b)| *b == foreign)
        .map(|(k, validated, _)| (k, validated))
        .collect();
    assert_eq!(kept, [(BackupKind::Unsaved, false)]);
}

/// A stale "another vault on disk" flag does not decide: a good file of ours landed since
/// (not yet polled) and is snapshotted and restamped over like any other.
#[test]
fn stale_foreign_flag_does_not_force_anything() {
    let (dir, path, mut a, _ids) = setup();
    let snap = a.backup_now().unwrap();
    let good = fs::read(bin(&path)).unwrap();
    let other = dir.path().join("other.vault");
    drop(
        SyncedVault::create(
            &other,
            &pw(),
            KdfParams::for_tests(),
            DEV_B,
            Arc::new(NoopHooks),
        )
        .unwrap(),
    );
    sync(&other, &path, &mut a);
    assert!(a.save_blocked().is_some());
    let snapshots_of_good = |a: &SyncedVault| {
        listing(a)
            .into_iter()
            .filter(|(k, _, b)| *k == BackupKind::Snapshot && *b == good)
            .count()
    };
    let before = snapshots_of_good(&a);
    let tmp = path.join(".back.tmp");
    fs::write(&tmp, &good).unwrap();
    fs::rename(&tmp, bin(&path)).unwrap();

    let outcome = a.restore_from(&snap, &pw()).unwrap();
    assert!(
        matches!(outcome, RestoreOutcome::Restamped { saved: true, .. }),
        "{outcome:?}"
    );
    assert!(a.save_blocked().is_none());
    assert_eq!(snapshots_of_good(&a), before + 1);
    assert!(
        !listing(&a)
            .iter()
            .any(|(k, _, b)| *k == BackupKind::Unsaved && *b == good)
    );
}

/// Every item's (id, title, modified_at, deleted_at), tombstones included.
fn state(v: &SyncedVault) -> Vec<(Uuid, String, u64, Option<u64>)> {
    v.vault()
        .unwrap()
        .items_including_deleted()
        .map(|i| (i.id, i.title.clone(), i.modified_at, i.deleted_at))
        .collect()
}

fn insert_ceiling(v: &mut SyncedVault) {
    v.edit(|vault| {
        vault.insert(
            Item::new("at the end of time", Uuid::nil(), u64::MAX),
            u64::MAX,
        )
    })
    .unwrap();
    v.save().unwrap();
}

/// Core refuses (an item the backup holds already carries the greatest stamp): a clear
/// error, memory and the file exactly as they were; the pre-restore snapshot was taken
/// before the call.
#[test]
fn refused_restore_changes_nothing() {
    let (_dir, path, mut a, _ids) = setup();
    insert_ceiling(&mut a);
    let snap = a.backup_now().unwrap();
    let file_before = fs::read(bin(&path)).unwrap();
    let mem_before = state(&a);
    let backups_before = a.backups().unwrap().len();

    let err = a.restore_from(&snap, &pw()).unwrap_err();
    assert!(matches!(err, SyncError::RestoreStampExhausted), "{err:?}");
    assert_eq!(fs::read(bin(&path)).unwrap(), file_before);
    assert_eq!(state(&a), mem_before);
    assert!(!a.is_dirty());
    assert_eq!(
        a.backups().unwrap().len(),
        backups_before + 1,
        "the pre-restore snapshot is missing"
    );
}

/// A ceiling item the backup does not hold does not block the restore; the outcome says the
/// stamps ran past the clock.
#[test]
fn unrelated_ceiling_item_does_not_block() {
    let (_dir, _path, mut a, _ids) = setup();
    let snap = a.backup_now().unwrap();
    insert_ceiling(&mut a);
    let outcome = a.restore_from(&snap, &pw()).unwrap();
    assert!(
        matches!(
            outcome,
            RestoreOutcome::Restamped {
                saved: true,
                clock_ahead: true,
                ..
            }
        ),
        "{outcome:?}"
    );
    assert_eq!(titles(&a).iter().filter(|t| *t == "x").count(), 1);
}

/// Review N1: a restore started while locked and refused after it unlocked leaves the
/// session locked again, with the file untouched.
#[test]
fn refused_restore_from_locked_locks_again() {
    let (_dir, path, mut a, _ids) = setup();
    insert_ceiling(&mut a);
    let snap = a.backup_now().unwrap();
    let _ = a.lock();
    let file_before = fs::read(bin(&path)).unwrap();

    let err = a.restore_from(&snap, &pw()).unwrap_err();
    assert!(matches!(err, SyncError::RestoreStampExhausted), "{err:?}");
    assert!(a.vault().is_none(), "left unlocked");
    assert_eq!(fs::read(bin(&path)).unwrap(), file_before);
    a.unlock(&pw()).unwrap();
}

/// A restore started while locked that succeeds: restamped into the vault the password
/// opens, saved, and the session is unlocked.
#[test]
fn locked_restore_restamps() {
    let (_dir, path, mut a, [x, ..]) = setup();
    let snap = a.backup_now().unwrap();
    rename(&mut a, x, "x later");
    a.save().unwrap();
    let _ = a.lock();

    let outcome = a.restore_from(&snap, &pw()).unwrap();
    assert!(
        matches!(outcome, RestoreOutcome::Restamped { saved: true, .. }),
        "{outcome:?}"
    );
    assert_eq!(titles(&a), ["x", "y", "z"]);
    let reopened = LockedVault::parse(&fs::read(bin(&path)).unwrap())
        .unwrap()
        .unlock(&pw())
        .unwrap();
    assert!(reopened.items().any(|i| i.title == "x"));
}

/// The save after the core call fails: the outcome says so, memory holds the restored
/// content (dirty), the pre-restore snapshot exists, and the next save writes it.
#[test]
fn unsaved_restore_is_reported_and_saved_later() {
    use std::os::unix::fs::PermissionsExt;
    let (_dir, path, mut a, [x, ..]) = setup();
    let snap = a.backup_now().unwrap();
    rename(&mut a, x, "x later");
    a.save().unwrap();
    let before = a.backups().unwrap().len();
    let file_before = fs::read(bin(&path)).unwrap();

    fs::set_permissions(&path, fs::Permissions::from_mode(0o500)).unwrap();
    let outcome = a.restore_from(&snap, &pw());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    let outcome = outcome.unwrap();
    assert!(
        matches!(outcome, RestoreOutcome::Restamped { saved: false, .. }),
        "{outcome:?}"
    );
    assert!(a.is_dirty());
    assert_eq!(titles(&a), ["x", "y", "z"]);
    assert_eq!(fs::read(bin(&path)).unwrap(), file_before);
    assert_eq!(a.backups().unwrap().len(), before + 1);

    a.save().unwrap();
    let on_disk = LockedVault::parse(&fs::read(bin(&path)).unwrap())
        .unwrap()
        .unlock(&pw())
        .unwrap();
    assert!(on_disk.items().any(|i| i.title == "x"));
    assert!(!on_disk.items().any(|i| i.title == "x later"));
}

/// Another writer replaces the file during the restore's save with a peer's edit of a
/// restored item made before the restore: the save merges it and writes again, and the
/// restore still wins for that item.
#[test]
fn writer_during_the_save_does_not_undo_the_restore() {
    let (dir, path, mut a, [x, ..]) = setup();
    let snap = a.backup_now().unwrap();
    let (b_pkg, mut b) = device_b(dir.path(), &path);
    rename(&mut b, x, "x on B");
    b.save().unwrap();
    let theirs = fs::read(bin(&b_pkg)).unwrap();

    let landing = bin(&path);
    vault_sync::before_next_primary_write_for_tests(move || {
        let tmp = landing.with_file_name(".peer.tmp");
        fs::write(&tmp, &theirs).unwrap();
        fs::rename(&tmp, &landing).unwrap();
    });
    let outcome = a.restore_from(&snap, &pw()).unwrap();
    assert!(
        matches!(outcome, RestoreOutcome::Restamped { saved: true, .. }),
        "{outcome:?}"
    );
    assert_eq!(titles(&a), ["x", "y", "z"]);
    let on_disk = LockedVault::parse(&fs::read(bin(&path)).unwrap())
        .unwrap()
        .unlock(&pw())
        .unwrap();
    assert!(on_disk.items().any(|i| i.title == "x"));
    assert!(!on_disk.items().any(|i| i.title == "x on B"));
}

/// An item stamped by a clock that ran days ahead: the restore succeeds, stamped past it,
/// and says so.
#[test]
fn restore_past_a_far_future_stamp_says_so() {
    let (_dir, _path, mut a, _ids) = setup();
    let snap = a.backup_now().unwrap();
    let ahead = wall_ms() + 3 * vault_sync::CLOCK_AHEAD_LIMIT;
    a.edit(|v| v.insert(Item::new("from the future", Uuid::nil(), ahead), ahead))
        .unwrap();
    a.save().unwrap();

    let outcome = a.restore_from(&snap, &pw()).unwrap();
    let RestoreOutcome::Restamped {
        report,
        saved,
        clock_ahead,
        ..
    } = outcome
    else {
        panic!("{outcome:?}");
    };
    assert!(saved && clock_ahead, "{outcome:?}");
    assert!(report.stamp > ahead);
    assert_eq!(titles(&a), ["x", "y", "z"]);
    assert_eq!(trashed(&a), ["from the future"]);
}

/// A valid backup of this vault outside this vault's own `<root>/<vault id>/` folder (another
/// vault's folder, any other directory) is refused before anything is read into the vault.
#[test]
fn backup_outside_this_vaults_folder_is_refused() {
    let (dir, path, mut a, _ids) = setup();
    let snap = a.backup_now().unwrap();
    let name = snap.file_name().unwrap();
    let root = snap.parent().unwrap().parent().unwrap();
    let other_vault = root.join(Uuid::from_u128(0xDEAD).to_string());
    let elsewhere = dir.path().join("elsewhere");
    for d in [&other_vault, &elsewhere] {
        fs::create_dir_all(d).unwrap();
        fs::copy(&snap, d.join(name)).unwrap();
    }
    rename_first(&mut a);
    a.save().unwrap();
    let file_before = fs::read(bin(&path)).unwrap();
    let mem_before = state(&a);

    for d in [&other_vault, &elsewhere] {
        let err = a.restore_from(&d.join(name), &pw()).unwrap_err();
        assert!(matches!(err, SyncError::NotABackup(_)), "{err:?}");
    }
    assert_eq!(fs::read(bin(&path)).unwrap(), file_before);
    assert_eq!(state(&a), mem_before);
}

fn rename_first(v: &mut SyncedVault) {
    let id = v.vault().unwrap().items().next().unwrap().id;
    rename(v, id, "renamed");
}
