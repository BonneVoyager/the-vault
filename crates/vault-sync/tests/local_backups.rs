//! Backups live on this Mac, outside the synced package (owner decision 2026-12-01): every
//! snapshot, Unsaved copy and pre-restore copy goes to `<backups root>/<vault id>/`, the
//! package's old `backups/` is never read, listed, written, pruned or deleted, and an
//! automatic snapshot is taken at most once an hour (nothing else triggers one).

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use crossbeam_channel::Receiver;
use tempfile::TempDir;
use vault_core::{Item, KdfParams, LockedVault, SecretString, Uuid};
use vault_sync::{
    BackupKind, LockOutcome, NoopHooks, SyncError, SyncEvent, SyncedVault, VAULT_FILE_NAME,
};

const NOW: u64 = 1_700_000_000_000;
const DEV_A: Uuid = Uuid::from_u128(0xA);
const DEV_B: Uuid = Uuid::from_u128(0xB);

fn pw() -> SecretString {
    SecretString::new("correct horse battery staple".to_owned())
}

/// A new package `<name>.vault` in a new temp dir, unlocked, backups root `<temp>/local`.
fn create(name: &str) -> (TempDir, PathBuf, SyncedVault) {
    let dir = tempfile::tempdir().unwrap();
    let (path, v) = create_in(dir.path(), name, &dir.path().join("local"));
    (dir, path, v)
}

fn create_in(dir: &Path, name: &str, root: &Path) -> (PathBuf, SyncedVault) {
    let path = dir.join(format!("{name}.vault"));
    let mut v = SyncedVault::create(
        &path,
        &pw(),
        KdfParams::for_tests(),
        DEV_A,
        Arc::new(NoopHooks),
    )
    .unwrap();
    v.set_backups_dir(Some(root.to_owned()));
    (path, v)
}

fn insert(v: &mut SyncedVault, title: &str) -> Uuid {
    v.edit(|vault| vault.insert(Item::new(title, Uuid::nil(), NOW), NOW))
        .unwrap()
}

fn taken(rx: &Receiver<SyncEvent>) -> Vec<PathBuf> {
    rx.try_iter()
        .filter_map(|e| match e {
            SyncEvent::BackupTaken(p) => Some(p),
            _ => None,
        })
        .collect()
}

fn names(dir: &Path) -> Vec<String> {
    let mut n: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    n.sort();
    n
}

fn mode(p: &Path) -> u32 {
    fs::metadata(p).unwrap().permissions().mode() & 0o777
}

fn titles_in(path: &Path) -> Vec<String> {
    let v = LockedVault::parse(&fs::read(path).unwrap())
        .unwrap()
        .unlock(&pw())
        .unwrap();
    let mut t: Vec<String> = v.items().map(|i| i.title.clone()).collect();
    t.sort();
    t
}

#[test]
fn snapshots_land_in_the_vault_id_folder_and_nothing_in_the_package() {
    let (dir, path, mut v) = create("test");
    let rx = v.subscribe();
    insert(&mut v, "a");
    v.save().unwrap();

    let root = dir.path().join("local");
    let id = v.locked_summary().vault_id;
    let home = root.join(id.to_string());
    assert_eq!(v.backups_vault_dir().unwrap(), home);
    let snaps = taken(&rx);
    assert_eq!(snaps.len(), 1);
    assert_eq!(snaps[0].parent().unwrap(), home);
    assert_eq!(
        names(&home),
        [snaps[0].file_name().unwrap().to_str().unwrap()]
    );
    assert_eq!(
        (mode(&root), mode(&home), mode(&snaps[0])),
        (0o700, 0o700, 0o600)
    );
    assert!(!path.join("backups").exists());
    assert_eq!(names(&path), [".lock", VAULT_FILE_NAME]);
}

/// The vault id folder is the id's hyphenated lowercase form, so two vaults with different
/// ids sharing one root keep apart.
#[test]
fn two_vaults_sharing_a_root_do_not_see_each_other() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("local");
    let (_a_path, mut a) = create_in(dir.path(), "test", &root);
    let (_b_path, mut b) = create_in(dir.path(), "test2", &root);
    assert_ne!(a.locked_summary().vault_id, b.locked_summary().vault_id);
    insert(&mut a, "a");
    a.save().unwrap();
    insert(&mut b, "b");
    b.save().unwrap();
    b.backup_now().unwrap();

    assert_eq!(names(&root).len(), 2);
    let (la, lb) = (a.backups().unwrap(), b.backups().unwrap());
    assert_eq!((la.len(), lb.len()), (1, 2));
    assert!(
        la.iter()
            .all(|i| i.path.starts_with(a.backups_vault_dir().unwrap()))
    );
    assert!(
        lb.iter()
            .all(|i| i.path.starts_with(b.backups_vault_dir().unwrap()))
    );
    let other = &lb[0].path;
    assert!(matches!(
        a.restore_from(other, &pw()),
        Err(SyncError::NotABackup(_))
    ));
    assert!(matches!(
        a.delete_backup(other),
        Err(SyncError::NotABackup(_))
    ));
    assert!(other.exists());
}

/// A package `backups/` left over from before 2026-12-01 (old snapshots, absorbed conflict
/// copies, junk) is not listed, not pruned, not restorable or deletable through the API, and
/// nothing in it changes.
#[test]
fn the_old_package_backups_folder_is_ignored_and_untouched() {
    let (_dir, path, mut v) = create("test");
    insert(&mut v, "a");
    v.save().unwrap();
    let bytes = fs::read(path.join(VAULT_FILE_NAME)).unwrap();
    let old = path.join("backups");
    fs::create_dir(&old).unwrap();
    // Same month, beyond the weekly window: retention over this folder would delete one.
    let old_a = old.join("test-2020-01-05T00-00-00Z.vault.bin");
    let old_b = old.join("test-2020-01-20T00-00-00Z.vault.bin");
    let unsaved = old.join("test-2020-01-21T00-00-00Z-unsaved.vault.bin");
    let per_file = old.join("conflict-2020-01-22T00-00-00Z-vault 2.vault.bin");
    for p in [&old_a, &old_b, &unsaved, &per_file] {
        fs::write(p, &bytes).unwrap();
    }
    let package = old.join("conflict-2020-01-23T00-00-00Z-test 2.vault");
    fs::create_dir(&package).unwrap();
    fs::write(package.join(VAULT_FILE_NAME), &bytes).unwrap();
    fs::write(old.join("notes.txt"), b"junk").unwrap();
    let before = names(&old);

    // Listing, retention (a snapshot runs it), lock with edits, restore, delete.
    assert_eq!(v.backups().unwrap().len(), 1);
    v.backup_now().unwrap();
    insert(&mut v, "b");
    assert!(matches!(v.lock(), LockOutcome::Snapshotted(_)));
    v.unlock(&pw()).unwrap();
    assert!(
        v.backups()
            .unwrap()
            .iter()
            .all(|b| !b.path.starts_with(&old))
    );
    for p in [&old_a, &old_b, &unsaved, &per_file, &package] {
        assert!(
            matches!(v.restore_from(p, &pw()), Err(SyncError::NotABackup(_))),
            "{p:?}"
        );
        assert!(
            matches!(v.delete_backup(p), Err(SyncError::NotABackup(_))),
            "{p:?}"
        );
    }
    assert_eq!(names(&old), before);
    for p in [&old_a, &old_b, &unsaved, &per_file] {
        assert_eq!(fs::read(p).unwrap(), bytes);
    }
}

// ---- the hourly rule ----

/// Unlock, save, lock, unlock, save twice within the hour: one snapshot, from the first save.
#[test]
fn saves_after_unlocks_within_the_hour_take_one_snapshot() {
    let (_dir, _path, mut v) = create("test");
    let rx = v.subscribe();
    insert(&mut v, "a");
    v.save().unwrap();
    for title in ["b", "c"] {
        assert!(matches!(v.lock(), LockOutcome::Clean));
        v.unlock(&pw()).unwrap();
        insert(&mut v, title);
        v.save().unwrap();
        insert(&mut v, &format!("{title}2"));
        v.save().unwrap();
    }
    assert_eq!(taken(&rx).len(), 1);
    assert_eq!(v.backups().unwrap().len(), 1);
}

/// Deleting items (the count drops) within the hour takes no snapshot.
#[test]
fn an_item_count_decrease_within_the_hour_takes_no_snapshot() {
    let (_dir, _path, mut v) = create("test");
    let a = insert(&mut v, "a");
    let b = insert(&mut v, "b");
    v.save().unwrap();
    let rx = v.subscribe();
    for (id, at) in [(a, NOW + 1), (b, NOW + 2)] {
        v.edit(|vault| vault.delete(id, at)).unwrap().unwrap();
        v.save().unwrap();
        v.edit(|vault| vault.delete_permanently(id, at + 1))
            .unwrap()
            .unwrap();
        v.save().unwrap();
    }
    assert!(taken(&rx).is_empty());
    assert_eq!(v.backups().unwrap().len(), 1);
}

/// A merge write-back (a peer's file lacking our edit arrives; the watcher merges and writes
/// the result back) within the hour is a save like any other: no snapshot.
#[test]
fn a_merge_write_back_within_the_hour_takes_no_snapshot() {
    let (dir, path, mut a) = create("test");
    insert(&mut a, "a");
    a.save().unwrap();
    let mut b = SyncedVault::open(&path, DEV_B, Arc::new(NoopHooks)).unwrap();
    b.set_backups_dir(Some(dir.path().join("local-b")));
    b.unlock(&pw()).unwrap();
    insert(&mut b, "from b");
    let theirs = b.vault().unwrap().serialize();
    insert(&mut a, "only a");
    a.save().unwrap();

    a.start_watching().unwrap();
    let rx = a.subscribe();
    // The peer's version (without "only a") lands as a provider would deliver it.
    let file = path.join(VAULT_FILE_NAME);
    let tmp = path.join(".landing");
    fs::write(&tmp, &theirs).unwrap();
    fs::rename(&tmp, &file).unwrap();
    let start = Instant::now();
    let mut seen = Vec::new();
    while !seen.iter().any(|e| matches!(e, SyncEvent::Merged(_))) {
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "never merged: {seen:?}"
        );
        a.poll();
        seen.extend(rx.try_iter());
        thread::sleep(Duration::from_millis(25));
    }
    a.poll();
    seen.extend(rx.try_iter());
    assert!(!a.is_dirty(), "the merge was written back");
    assert_eq!(titles_in(&file), ["a", "from b", "only a"]);
    assert!(
        !seen.iter().any(|e| matches!(e, SyncEvent::BackupTaken(_))),
        "{seen:?}"
    );
    assert_eq!(a.backups().unwrap().len(), 1);
}

/// Once the newest snapshot is an hour old (here: renamed to a name two hours back, which
/// also makes it no longer the file this session wrote), the next save takes exactly one.
#[test]
fn a_save_an_hour_after_the_newest_snapshot_takes_one() {
    let (_dir, _path, mut v) = create("test");
    insert(&mut v, "a");
    v.save().unwrap();
    let snap = v.backups().unwrap()[0].path.clone();
    let earlier = SystemTime::now() - Duration::from_secs(2 * 3600);
    let aged = snap.with_file_name(format!("test-{}.vault.bin", stamp(earlier)));
    fs::rename(&snap, &aged).unwrap();

    let rx = v.subscribe();
    insert(&mut v, "b");
    v.save().unwrap();
    insert(&mut v, "c");
    v.save().unwrap();
    assert_eq!(taken(&rx).len(), 1);
    assert_eq!(v.backups().unwrap().len(), 2);
    assert!(aged.exists());
}

/// `YYYY-MM-DDTHH-MM-SSZ` (UTC) for `t`.
fn stamp(t: SystemTime) -> String {
    let secs = t.duration_since(SystemTime::UNIX_EPOCH).unwrap().as_secs();
    let z = (secs / 86_400) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    let sod = secs % 86_400;
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}-{:02}-{:02}Z",
        sod / 3600,
        sod % 3600 / 60,
        sod % 60
    )
}

#[test]
fn automatic_backups_off_take_none_but_back_up_now_writes() {
    let (dir, _path, mut v) = create("test");
    v.set_backup_enabled(false);
    let rx = v.subscribe();
    insert(&mut v, "a");
    v.save().unwrap();
    assert!(taken(&rx).is_empty());
    assert!(!dir.path().join("local").exists());
    let snap = v.backup_now().unwrap();
    assert_eq!(snap.parent().unwrap(), v.backups_vault_dir().unwrap());
    assert_eq!(taken(&rx), [snap]);
}

/// No backups root: saves take no snapshot (silently), "Back up now" and restore fail, and
/// unsaved edits at lock cannot be kept.
#[test]
fn without_a_backups_root_nothing_is_written() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("test.vault");
    let mut v = SyncedVault::create(
        &path,
        &pw(),
        KdfParams::for_tests(),
        DEV_A,
        Arc::new(NoopHooks),
    )
    .unwrap();
    assert_eq!(v.backups_vault_dir(), None);
    let rx = v.subscribe();
    insert(&mut v, "a");
    v.save().unwrap();
    let seen: Vec<SyncEvent> = rx.try_iter().collect();
    assert!(
        !seen.iter().any(|e| matches!(
            e,
            SyncEvent::BackupTaken(_) | SyncEvent::BackupFailed { .. }
        )),
        "{seen:?}"
    );
    assert!(v.backups().unwrap().is_empty());
    assert!(matches!(v.backup_now(), Err(SyncError::NoBackupsDir)));
    assert_eq!(names(dir.path()), ["test.vault"]);
    assert_eq!(names(&path), [".lock", VAULT_FILE_NAME]);
    insert(&mut v, "b");
    assert!(matches!(
        v.lock(),
        LockOutcome::Unpreserved(SyncError::NoBackupsDir)
    ));
}

/// The Unsaved copy at lock, restore's Unsaved copy of in-memory edits and its pre-restore
/// snapshot all land in the local folder.
#[test]
fn unsaved_and_pre_restore_copies_land_locally() {
    let (_dir, path, mut v) = create("test");
    insert(&mut v, "a");
    v.save().unwrap();
    let first = v.backups().unwrap()[0].path.clone();
    let home = v.backups_vault_dir().unwrap();

    insert(&mut v, "b");
    let LockOutcome::Snapshotted(at_lock) = v.lock() else {
        panic!("dirty lock must keep the edits");
    };
    assert_eq!(at_lock.parent().unwrap(), home);
    assert_eq!(titles_in(&at_lock), ["a", "b"]);

    // "b" was never saved: the unlock reads the file on disk.
    v.unlock(&pw()).unwrap();
    insert(&mut v, "c");
    v.save().unwrap();
    insert(&mut v, "d");
    let rx = v.subscribe();
    v.restore_from(&first, &pw()).unwrap();
    let written = taken(&rx);
    assert_eq!(written.len(), 2, "{written:?}");
    assert!(written.iter().all(|p| p.parent().unwrap() == home));
    let kind = |p: &Path| {
        v.backups()
            .unwrap()
            .into_iter()
            .find(|b| b.path == p)
            .unwrap()
            .kind
    };
    assert_eq!(kind(&written[0]), BackupKind::Unsaved);
    assert_eq!(titles_in(&written[0]), ["a", "c", "d"]);
    assert_eq!(kind(&written[1]), BackupKind::Snapshot);
    assert_eq!(titles_in(&written[1]), ["a", "c"]);
    assert!(!path.join("backups").exists());
}

/// An existing `<vault id>` folder with looser bits is tightened to 0700 by the next backup;
/// the caller's root is left as it is.
#[test]
fn an_existing_vault_id_folder_is_tightened_but_the_root_is_not() {
    let (dir, _path, mut v) = create("test");
    let root = dir.path().join("local");
    let home = v.backups_vault_dir().unwrap();
    fs::create_dir_all(&home).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(&home, fs::Permissions::from_mode(0o755)).unwrap();
    v.backup_now().unwrap();
    assert_eq!((mode(&root), mode(&home)), (0o755, 0o700));
}
