//! Security review 2026-12-11, L-60: the restore "first snapshots the current file". A version
//! a provider delivers after the pre-restore copy was taken (providers ignore the package
//! lock) and before the restore merges and overwrites the file is kept as another pre-restore
//! snapshot first.

use std::collections::HashSet;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use tempfile::TempDir;
use vault_core::{Item, KdfParams, SecretString, Uuid};
use vault_sync::{
    BackupKind, NoopHooks, RestoreOutcome, SyncError, SyncEvent, SyncedVault, VAULT_FILE_NAME,
};

const DEV_A: Uuid = Uuid::from_u128(0xA);
const DEV_B: Uuid = Uuid::from_u128(0xB);

fn pw() -> SecretString {
    SecretString::new("correct horse battery staple".to_owned())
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

struct Setup {
    dir: TempDir,
    path: PathBuf,
    a: SyncedVault,
    /// A backup holding items x, y.
    snap: PathBuf,
    /// Another Mac's later `vault.bin`: the current vault plus an item "late".
    late: Vec<u8>,
}

/// Device A with items x, y, a backup of that, then item z saved; `late` is what a second Mac
/// saved on top of A's current file.
fn setup() -> Setup {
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
    for t in ["x", "y"] {
        let now = wall_ms();
        a.edit(|v| v.insert(Item::new(t, Uuid::nil(), now), now))
            .unwrap();
    }
    a.save().unwrap();
    let snap = a.backup_now().unwrap();
    let now = wall_ms();
    a.edit(|v| v.insert(Item::new("z", Uuid::nil(), now), now))
        .unwrap();
    a.save().unwrap();

    let other = dir.path().join("b").join("test.vault");
    fs::create_dir_all(other.join("attachments")).unwrap();
    fs::copy(bin(&path), bin(&other)).unwrap();
    let mut b = SyncedVault::open(&other, DEV_B, Arc::new(NoopHooks)).unwrap();
    b.set_backups_dir(Some(dir.path().join("local-b")));
    b.unlock(&pw()).unwrap();
    let now = wall_ms();
    b.edit(|v| v.insert(Item::new("late", Uuid::nil(), now), now))
        .unwrap();
    b.save().unwrap();
    let late = fs::read(bin(&other)).unwrap();
    Setup {
        dir,
        path,
        a,
        snap,
        late,
    }
}

/// A provider's delivery of `bytes` as `vault.bin` (tmp + rename).
fn deliver(pkg: &Path, bytes: &[u8]) {
    let tmp = pkg.join(".delivery.tmp");
    fs::write(&tmp, bytes).unwrap();
    fs::rename(&tmp, bin(pkg)).unwrap();
}

fn snapshots(v: &SyncedVault) -> HashSet<PathBuf> {
    v.backups()
        .unwrap()
        .into_iter()
        .filter(|b| b.kind == BackupKind::Snapshot)
        .map(|b| b.path)
        .collect()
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

/// The contents of the snapshots taken by `f`.
fn new_snapshots(v: &mut SyncedVault, f: impl FnOnce(&mut SyncedVault)) -> Vec<Vec<u8>> {
    let before = snapshots(v);
    f(v);
    let mut new: Vec<Vec<u8>> = snapshots(v)
        .difference(&before)
        .map(|p| fs::read(p).unwrap())
        .collect();
    new.sort();
    new
}

#[test]
fn no_change_during_the_restore_takes_one_snapshot() {
    let Setup {
        dir: _dir,
        path,
        mut a,
        snap,
        ..
    } = setup();
    let current = fs::read(bin(&path)).unwrap();
    let new = new_snapshots(&mut a, |a| {
        let outcome = a.restore_from(&snap, &pw()).unwrap();
        assert!(matches!(
            outcome,
            RestoreOutcome::Restamped { saved: true, .. }
        ));
    });
    assert_eq!(new, [current]);
    assert_eq!(titles(&a), ["x", "y"]);
}

/// A file landing between the pre-restore copy and the restore's merge: both versions are
/// kept as pre-restore snapshots; the restore still wins.
#[test]
fn file_landing_before_the_merge_is_snapshotted_too() {
    let Setup {
        path,
        mut a,
        snap,
        late,
        dir: _dir,
    } = setup();
    let current = fs::read(bin(&path)).unwrap();
    let pkg = path.clone();
    let landed = late.clone();
    vault_sync::before_next_restore_merge_for_tests(move || deliver(&pkg, &landed));
    let new = new_snapshots(&mut a, |a| {
        let outcome = a.restore_from(&snap, &pw()).unwrap();
        assert!(matches!(
            outcome,
            RestoreOutcome::Restamped { saved: true, .. }
        ));
    });
    let mut want = vec![current, late];
    want.sort();
    assert_eq!(new, want, "the late file is kept byte for byte");
    assert_eq!(titles(&a), ["x", "y"]);
}

/// A file landing right before the restore's save writes (the save reads and merges it on its
/// retry): kept as a pre-restore snapshot as well.
#[test]
fn file_landing_before_the_save_is_snapshotted_too() {
    let Setup {
        path,
        mut a,
        snap,
        late,
        dir: _dir,
    } = setup();
    let current = fs::read(bin(&path)).unwrap();
    let pkg = path.clone();
    let landed = late.clone();
    vault_sync::before_next_restore_merge_for_tests(move || {
        vault_sync::before_next_primary_write_for_tests(move || deliver(&pkg, &landed));
    });
    let new = new_snapshots(&mut a, |a| {
        let outcome = a.restore_from(&snap, &pw()).unwrap();
        assert!(matches!(
            outcome,
            RestoreOutcome::Restamped { saved: true, .. }
        ));
    });
    let mut want = vec![current, late];
    want.sort();
    assert_eq!(new, want);
}

/// What the events say: (backups taken, merges).
fn counts(events: &crossbeam_channel::Receiver<SyncEvent>) -> (usize, usize) {
    let all: Vec<SyncEvent> = events.try_iter().collect();
    (
        all.iter()
            .filter(|e| matches!(e, SyncEvent::BackupTaken(_)))
            .count(),
        all.iter()
            .filter(|e| matches!(e, SyncEvent::Merged(..)))
            .count(),
    )
}

/// The second snapshot cannot be written: the restore is refused with nothing changed (only
/// the first pre-restore copy was taken and announced; nothing merged, memory clean and as it
/// was), the late file stays on disk unmerged, and a later reconcile still merges it.
#[test]
fn failed_second_snapshot_refuses_the_restore() {
    let Setup {
        dir,
        path,
        mut a,
        snap,
        late,
    } = setup();
    let backups = a.backups_vault_dir().unwrap();
    let pkg = path.clone();
    let landed = late.clone();
    let locked_dir = backups.clone();
    vault_sync::before_next_restore_merge_for_tests(move || {
        deliver(&pkg, &landed);
        fs::set_permissions(&locked_dir, fs::Permissions::from_mode(0o500)).unwrap();
    });
    let events = a.subscribe();
    let err = a.restore_from(&snap, &pw()).unwrap_err();
    fs::set_permissions(&backups, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(
        !matches!(err, SyncError::PrimaryChangedDuringSave(_)),
        "{err:?}"
    );
    assert_eq!(fs::read(bin(&path)).unwrap(), late, "nothing written");
    assert_eq!(titles(&a), ["x", "y", "z"], "memory unchanged");
    assert!(!a.is_dirty(), "nothing merged into memory");
    assert_eq!(counts(&events), (1, 0), "only the first pre-restore copy");

    a.start_watching().unwrap();
    a.simulate_signal_overflow_for_tests();
    while a.poll() > 0 {}
    assert_eq!(titles(&a), ["late", "x", "y", "z"], "merged afterwards");
    assert_eq!(counts(&events).1, 1);
    drop(dir);
}

/// The snapshot of a file landing right before the restore's save fails: the restore took
/// effect in memory but is not saved (`saved: false`, dirty), the late file is left on disk
/// unmerged, and the next poll merges it and saves.
#[test]
fn failed_snapshot_inside_the_save_leaves_the_restore_unsaved() {
    let Setup {
        dir,
        path,
        mut a,
        snap,
        late,
    } = setup();
    let backups = a.backups_vault_dir().unwrap();
    let pkg = path.clone();
    let landed = late.clone();
    let locked_dir = backups.clone();
    vault_sync::before_next_restore_merge_for_tests(move || {
        vault_sync::before_next_primary_write_for_tests(move || {
            deliver(&pkg, &landed);
            fs::set_permissions(&locked_dir, fs::Permissions::from_mode(0o500)).unwrap();
        });
    });
    let outcome = a.restore_from(&snap, &pw()).unwrap();
    fs::set_permissions(&backups, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(
        matches!(outcome, RestoreOutcome::Restamped { saved: false, .. }),
        "{outcome:?}"
    );
    assert_eq!(
        fs::read(bin(&path)).unwrap(),
        late,
        "late file left on disk"
    );
    assert!(a.is_dirty());
    assert_eq!(titles(&a), ["x", "y"], "the restore is in memory");

    a.start_watching().unwrap();
    a.simulate_signal_overflow_for_tests();
    while a.poll() > 0 {}
    assert_eq!(
        titles(&a),
        ["late", "x", "y"],
        "late file merged by the next poll"
    );
    assert!(!a.is_dirty(), "and saved");
    assert_ne!(fs::read(bin(&path)).unwrap(), late);
    drop(dir);
}
