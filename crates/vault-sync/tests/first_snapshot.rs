//! First snapshot at unlock (owner decision 2026-12-05, 03 §4): a vault not edited on this
//! Mac since backups became local had no backup here, so the unlock screen's restore had
//! nothing to offer. After an unlock that verified the file on disk, with automatic backups
//! on and a root set, a folder holding no snapshot that authenticates under the session's key
//! gets one snapshot of the exact bytes verified.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use crossbeam_channel::Receiver;
use tempfile::TempDir;
use vault_core::format::VaultFile;
use vault_core::{Item, KdfParams, SecretString, SecretVec, Uuid};
use vault_sync::{
    BackupKind, LockOutcome, NoopHooks, ResealControl, SaveBlocked, SyncEvent, SyncedVault,
    VAULT_FILE_NAME,
};

const DEV: Uuid = Uuid::from_u128(0xA);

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

fn root(dir: &Path) -> PathBuf {
    dir.join("local")
}

/// A created vault holding one saved item, with NO backup anywhere (created and saved without
/// a backups root, the state of a vault from before local backups); closed.
fn setup() -> (TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("test.vault");
    let mut v = SyncedVault::create(
        &path,
        &pw(),
        KdfParams::for_tests(),
        DEV,
        Arc::new(NoopHooks),
    )
    .unwrap();
    insert(&mut v, "bank");
    v.save().unwrap();
    (dir, path)
}

fn insert(v: &mut SyncedVault, title: &str) {
    let now = wall_ms();
    v.edit(|u| u.insert(Item::new(title, Uuid::nil(), now), now))
        .unwrap();
}

fn open(dir: &Path, path: &Path) -> SyncedVault {
    let mut v = SyncedVault::open(path, DEV, Arc::new(NoopHooks)).unwrap();
    v.set_backups_dir(Some(root(dir)));
    v
}

fn snapshots(v: &SyncedVault) -> Vec<PathBuf> {
    v.backups()
        .unwrap()
        .into_iter()
        .filter(|b| b.kind == BackupKind::Snapshot)
        .map(|b| b.path)
        .collect()
}

fn taken(rx: &Receiver<SyncEvent>) -> usize {
    rx.try_iter()
        .filter(|e| matches!(e, SyncEvent::BackupTaken(_)))
        .count()
}

/// Unlock with no snapshot: exactly one, byte for byte `vault.bin`, announced once. Another
/// unlock (same handle, and a new process) takes none.
#[test]
fn unlock_without_a_snapshot_takes_exactly_one() {
    let (dir, path) = setup();
    let mut v = open(dir.path(), &path);
    let rx = v.subscribe();
    v.unlock(&pw()).unwrap();
    let snaps = snapshots(&v);
    assert_eq!(snaps.len(), 1);
    assert_eq!(fs::read(&snaps[0]).unwrap(), fs::read(bin(&path)).unwrap());
    assert_eq!(taken(&rx), 1);
    assert_eq!(
        fs::metadata(&snaps[0]).unwrap().permissions().mode() & 0o777,
        0o600
    );

    assert!(matches!(v.lock(), LockOutcome::Clean));
    v.unlock(&pw()).unwrap();
    drop(v);
    let mut again = open(dir.path(), &path);
    let rx = again.subscribe();
    again.unlock(&pw()).unwrap();
    assert_eq!(taken(&rx), 0);
    assert_eq!(snapshots(&again).len(), 1);
}

/// Backups disabled, or no root: none.
#[test]
fn disabled_or_no_root_takes_none() {
    let (dir, path) = setup();
    let mut v = open(dir.path(), &path);
    v.set_backup_enabled(false);
    v.unlock(&pw()).unwrap();
    assert!(snapshots(&v).is_empty());
    drop(v);

    let mut v = SyncedVault::open(&path, DEV, Arc::new(NoopHooks)).unwrap();
    v.unlock(&pw()).unwrap();
    v.set_backups_dir(None);
    drop(v);
    let v = open(dir.path(), &path);
    assert!(snapshots(&v).is_empty());
}

/// The app sets the root only after it judged the unlock: the pending first snapshot is taken
/// then, once; a lock before that drops it.
#[test]
fn root_set_after_the_unlock_takes_it_then() {
    let (dir, path) = setup();
    let mut v = SyncedVault::open(&path, DEV, Arc::new(NoopHooks)).unwrap();
    v.unlock(&pw()).unwrap();
    let rx = v.subscribe();
    v.set_backups_dir(Some(root(dir.path())));
    assert_eq!(taken(&rx), 1);
    v.set_backups_dir(Some(root(dir.path())));
    assert_eq!(snapshots(&v).len(), 1);

    let (dir, path) = setup();
    let mut v = SyncedVault::open(&path, DEV, Arc::new(NoopHooks)).unwrap();
    v.unlock(&pw()).unwrap();
    let _ = v.lock();
    v.set_backups_dir(Some(root(dir.path())));
    assert!(snapshots(&v).is_empty());
}

/// An Unsaved copy is not a snapshot: one is taken.
#[test]
fn only_an_unsaved_copy_still_takes_one() {
    let (dir, path) = setup();
    let mut v = open(dir.path(), &path);
    v.set_backup_enabled(false);
    v.unlock(&pw()).unwrap();
    insert(&mut v, "unsaved");
    assert!(matches!(v.lock(), LockOutcome::Snapshotted(_)));
    v.set_backup_enabled(true);
    v.unlock(&pw()).unwrap();
    let kinds: Vec<BackupKind> = v.backups().unwrap().into_iter().map(|b| b.kind).collect();
    assert_eq!(
        kinds.iter().filter(|k| **k == BackupKind::Snapshot).count(),
        1
    );
    assert_eq!(
        kinds.iter().filter(|k| **k == BackupKind::Unsaved).count(),
        1
    );
}

/// Snapshots under a replaced key only do not count: one is taken under the current key.
#[test]
fn snapshot_under_another_key_only_takes_one() {
    let (dir, path) = setup();
    let mut v = open(dir.path(), &path);
    v.unlock(&pw()).unwrap();
    let old = snapshots(&v);
    assert_eq!(old.len(), 1);
    v.set_backup_enabled(false);
    v.rotate_key(&pw(), None, None, wall_ms(), &mut |_| {
        ResealControl::Continue
    })
    .unwrap();
    assert_eq!(snapshots(&v), old, "no snapshot under the new key yet");
    let _ = v.lock();
    v.set_backup_enabled(true);
    let rx = v.subscribe();
    v.unlock(&pw()).unwrap();
    assert_eq!(taken(&rx), 1);
    let snaps = snapshots(&v);
    assert_eq!(snaps.len(), 2);
    assert!(
        snaps
            .iter()
            .any(|p| fs::read(p).unwrap() == fs::read(bin(&path)).unwrap())
    );
}

/// The file is tampered and the verified copy opens instead (rewritten by the next save):
/// that unlock takes no snapshot.
#[test]
fn tampered_primary_opened_from_the_verified_copy_takes_none() {
    let (dir, path) = setup();
    let mut v = open(dir.path(), &path);
    v.set_backup_enabled(false);
    v.unlock(&pw()).unwrap();
    let _ = v.lock();
    let mut bytes = fs::read(bin(&path)).unwrap();
    let ct = VaultFile::parse(&bytes).unwrap().items[0].ct.clone();
    let at = bytes.windows(ct.len()).position(|w| w == ct).unwrap();
    bytes[at + ct.len() / 2] ^= 0x01;
    fs::write(bin(&path), &bytes).unwrap();
    v.set_backup_enabled(true);
    let rx = v.subscribe();
    v.unlock(&pw()).unwrap();
    assert!(rx.try_iter().any(|e| matches!(e, SyncEvent::CorruptOnDisk)));
    assert!(snapshots(&v).is_empty());
}

/// Saving blocked (another vault's file now at `vault.bin`; the verified copy opens): none.
#[test]
fn save_blocked_takes_none() {
    let (dir, path) = setup();
    let (_other_dir, other) = setup();
    let mut v = open(dir.path(), &path);
    v.set_backup_enabled(false);
    v.unlock(&pw()).unwrap();
    let _ = v.lock();
    fs::write(bin(&path), fs::read(bin(&other)).unwrap()).unwrap();
    v.set_backup_enabled(true);
    v.unlock(&pw()).unwrap();
    assert_eq!(v.save_blocked(), Some(SaveBlocked::ForeignVault));
    assert!(snapshots(&v).is_empty());
}

/// A folder that cannot be listed decides nothing: even with only an old-key snapshot in it
/// (seen before), the unlock takes none.
#[test]
fn unlistable_folder_takes_none() {
    let (dir, path) = setup();
    let mut v = open(dir.path(), &path);
    v.unlock(&pw()).unwrap();
    assert_eq!(snapshots(&v).len(), 1);
    v.set_backup_enabled(false);
    v.rotate_key(&pw(), None, None, wall_ms(), &mut |_| {
        ResealControl::Continue
    })
    .unwrap();
    let _ = v.lock();
    v.set_backup_enabled(true);
    let folder = v.backups_vault_dir().unwrap();
    fs::set_permissions(&folder, fs::Permissions::from_mode(0o300)).unwrap();
    let rx = v.subscribe();
    v.unlock(&pw()).unwrap();
    // Neither taken nor attempted.
    let n = rx
        .try_iter()
        .filter(|e| {
            matches!(
                e,
                SyncEvent::BackupTaken(_) | SyncEvent::BackupFailed { .. }
            )
        })
        .count();
    fs::set_permissions(&folder, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(n, 0);
    assert_eq!(fs::read_dir(&folder).unwrap().count(), 1);
}

/// The Touch ID path (a key slot) takes it too.
#[test]
fn key_slot_unlock_takes_one() {
    let (dir, path) = setup();
    let mut v = open(dir.path(), &path);
    v.set_backup_enabled(false);
    v.unlock(&pw()).unwrap();
    let kek = SecretVec::new(vec![7u8; 32]);
    let slot = v.edit(|u| u.add_enclave_slot(&kek, wall_ms())).unwrap();
    v.save().unwrap();
    assert!(matches!(v.lock(), LockOutcome::Clean));
    assert!(snapshots(&v).is_empty());
    v.set_backup_enabled(true);
    v.unlock_with_kek(slot, &kek).unwrap();
    let snaps = snapshots(&v);
    assert_eq!(snaps.len(), 1);
    assert_eq!(fs::read(&snaps[0]).unwrap(), fs::read(bin(&path)).unwrap());
}

/// The first-unlock snapshot does not count for the hourly rule (bug-hunt ledger hs15): the
/// first save right after it takes its own snapshot, holding the edit; a further save within
/// the hour takes none; after a restart within the hour the save-time snapshot counts.
#[test]
fn first_save_after_the_unlock_snapshot_takes_its_own() {
    let (dir, path) = setup();
    let mut v = open(dir.path(), &path);
    v.unlock(&pw()).unwrap();
    assert_eq!(snapshots(&v).len(), 1);
    let rx = v.subscribe();
    insert(&mut v, "edit");
    v.save().unwrap();
    assert_eq!(taken(&rx), 1, "the save took its own");
    let snaps = snapshots(&v);
    assert_eq!(snaps.len(), 2);
    let saved = fs::read(bin(&path)).unwrap();
    assert!(
        snaps.iter().any(|p| fs::read(p).unwrap() == saved),
        "one snapshot holds the edit"
    );

    insert(&mut v, "again");
    v.save().unwrap();
    assert_eq!(taken(&rx), 0, "within the hour of the save's snapshot");
    drop(v);

    let mut again = open(dir.path(), &path);
    again.unlock(&pw()).unwrap();
    let rx = again.subscribe();
    insert(&mut again, "after restart");
    again.save().unwrap();
    assert_eq!(
        taken(&rx),
        0,
        "the save-time snapshot of the last hour counts"
    );
    assert_eq!(snapshots(&again).len(), 2);
}

const DAY: u64 = 86_400;

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// `YYYY-MM-DDTHH-MM-SSZ` of unix seconds (H. Hinnant's civil_from_days).
fn stamp(secs: u64) -> String {
    let z = (secs / DAY) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    let sod = secs % DAY;
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}-{:02}-{:02}Z",
        sod / 3600,
        sod % 3600 / 60,
        sod % 60
    )
}

fn insert_at(v: &mut SyncedVault, title: &str, secs: u64) {
    let at = secs * 1000;
    v.edit(|u| u.insert(Item::new(title, Uuid::nil(), at), at))
        .unwrap();
}

/// Day D: the unlock snapshot S (09:00) and the first save's snapshot H (12:00) share a day
/// bucket once past the 24 h window. With `rollback`, the file was rolled back between them
/// (H lacks an item S holds). Returns whether S survives a retention pass.
fn unlock_and_save_snapshots(rollback: bool) -> bool {
    let dir = tempfile::tempdir().unwrap();
    let today = now_secs() / DAY * DAY;
    let d = today - 3 * DAY;
    let path = dir.path().join("test.vault");
    fs::create_dir_all(&path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    let created = vault_core::UnlockedVault::create_with_created_at(
        &pw(),
        KdfParams::for_tests(),
        DEV,
        today - 10 * DAY,
    );
    fs::write(bin(&path), created.serialize()).unwrap();
    // A Mac that never backed this vault up: saved without a backups root.
    let mut v = SyncedVault::open(&path, DEV, Arc::new(NoopHooks)).unwrap();
    v.unlock(&pw()).unwrap();
    insert_at(&mut v, "bank", today - 6 * DAY);
    v.save().unwrap();
    let before = fs::read(bin(&path)).unwrap();
    insert_at(&mut v, "only in S", d + 8 * 3600);
    v.save().unwrap();
    drop(v);

    let mut v = open(dir.path(), &path);
    v.unlock(&pw()).unwrap();
    let s = snapshots(&v);
    assert_eq!(s.len(), 1, "the unlock snapshot");
    if rollback {
        let _ = v.lock();
        let tmp = bin(&path).with_extension("tmp");
        fs::write(&tmp, &before).unwrap();
        fs::rename(&tmp, bin(&path)).unwrap();
        v.unlock(&pw()).unwrap();
    }
    insert_at(&mut v, "edit", d + 11 * 3600);
    v.save().unwrap();
    let all = snapshots(&v);
    assert_eq!(all.len(), 2, "the save took its own");
    let h = all.iter().find(|p| **p != s[0]).unwrap().clone();
    let folder = v.backups_vault_dir().unwrap();
    let s09 = folder.join(format!("test-{}.vault.bin", stamp(d + 9 * 3600)));
    let h12 = folder.join(format!("test-{}.vault.bin", stamp(d + 12 * 3600)));
    fs::rename(&s[0], &s09).unwrap();
    fs::rename(&h, &h12).unwrap();
    // A retention pass (after a snapshot of the current state).
    v.backup_now().unwrap();
    assert!(h12.exists(), "the holder stays");
    s09.exists()
}

/// Retention: the unlock snapshot goes in favour of the save's only when the save's holds
/// everything it holds; after a rollback between them it is kept.
#[test]
fn retention_keeps_the_unlock_snapshot_unless_the_save_holds_it() {
    assert!(
        !unlock_and_save_snapshots(false),
        "held whole by the save's snapshot"
    );
    assert!(unlock_and_save_snapshots(true), "the only copy of an item");
}

/// `create` takes none (the first save does, by the hourly rule).
#[test]
fn create_takes_none_and_the_first_save_does() {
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
    v.set_backups_dir(Some(root(dir.path())));
    assert!(snapshots(&v).is_empty());
    insert(&mut v, "first");
    v.save().unwrap();
    assert_eq!(snapshots(&v).len(), 1);
}

/// 03 §4 "First snapshot at unlock": a write that fails is `BackupFailed` and never fails the
/// unlock; the hourly rule takes a snapshot at the next save.
#[test]
fn a_failed_first_snapshot_is_reported_and_the_next_save_takes_one() {
    let (dir, path) = setup();
    let local = root(dir.path());
    fs::create_dir(&local).unwrap();
    fs::set_permissions(&local, fs::Permissions::from_mode(0o500)).unwrap();
    let mut v = open(dir.path(), &path);
    let rx = v.subscribe();
    let unlocked = v.unlock(&pw());
    fs::set_permissions(&local, fs::Permissions::from_mode(0o700)).unwrap();
    unlocked.unwrap();
    let events: Vec<SyncEvent> = rx.try_iter().collect();
    let failed = |e: &SyncEvent| matches!(e, SyncEvent::BackupFailed { .. });
    assert_eq!(events.iter().filter(|e| failed(e)).count(), 1, "{events:?}");
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, SyncEvent::BackupTaken(_)))
    );
    assert!(snapshots(&v).is_empty());
    insert(&mut v, "card");
    v.save().unwrap();
    assert_eq!(taken(&rx), 1);
    assert_eq!(snapshots(&v).len(), 1);
}
