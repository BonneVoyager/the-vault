//! Security review 2026-12-04, "Backups": L-49 (a rolled-back holder displaced the only
//! snapshot holding a lost change), L-50 (a same-id file under another key shared this vault's
//! backups folder: hourly rule and retention), I-32 (`backup_now` snapshotted whatever parsed at
//! `vault.bin`). Scenarios ported from the review's reproductions (appendix B). Snapshots under
//! past names are placed by hand, on vaults created in the past, as in tests/review_1128.rs.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use vault_core::{Item, KdfParams, LockedVault, SecretString, UnlockedVault, Uuid};
use vault_sync::{
    BackupKind, NoopHooks, SaveBlocked, SyncError, SyncEvent, SyncedVault, VAULT_FILE_NAME,
};

const DEV_A: Uuid = Uuid::from_u128(0xA);
const DAY: u64 = 86_400;

fn pw() -> SecretString {
    SecretString::new("correct horse battery staple".to_owned())
}

fn pw2() -> SecretString {
    SecretString::new("a new and different password".to_owned())
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn bin(pkg: &Path) -> PathBuf {
    pkg.join(VAULT_FILE_NAME)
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

/// A package `<dir>/test.vault` holding a vault created at `created_at` (unix seconds).
fn package_at(dir: &Path, created_at: u64) -> PathBuf {
    let path = dir.join("test.vault");
    fs::create_dir_all(&path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    let vault =
        UnlockedVault::create_with_created_at(&pw(), KdfParams::for_tests(), DEV_A, created_at);
    fs::write(bin(&path), vault.serialize()).unwrap();
    path
}

fn open_at(path: &Path, root: &Path, password: &SecretString) -> SyncedVault {
    let mut v = SyncedVault::open(path, DEV_A, Arc::new(NoopHooks)).unwrap();
    v.set_backups_dir(Some(root.to_owned()));
    // No first snapshot at this unlock (tests/first_snapshot.rs): the scenarios place their own.
    v.set_backup_enabled(false);
    v.unlock(password).unwrap();
    v.set_backup_enabled(true);
    v
}

fn insert_at(v: &mut SyncedVault, title: &str, secs: u64) -> Uuid {
    let at = secs * 1000;
    v.edit(|u| u.insert(Item::new(title, Uuid::nil(), at), at))
        .unwrap()
}

fn replace(path: &Path, bytes: &[u8]) {
    let tmp = path.with_extension("provider-tmp");
    fs::write(&tmp, bytes).unwrap();
    fs::rename(&tmp, path).unwrap();
}

/// Copy `vault.bin` into the backups folder under a past `taken_at`.
fn place_snapshot(v: &SyncedVault, pkg: &Path, taken_at: u64) -> PathBuf {
    let folder = v.backups_vault_dir().unwrap();
    fs::create_dir_all(&folder).unwrap();
    let snap = folder.join(format!("test-{}.vault.bin", stamp(taken_at)));
    fs::copy(bin(pkg), &snap).unwrap();
    snap
}

fn backup_taken(events: &crossbeam_channel::Receiver<SyncEvent>) -> bool {
    events
        .try_iter()
        .any(|e| matches!(e, SyncEvent::BackupTaken(_)))
}

// ---- L-49 ----

/// Day D 08:00 "bank" is renamed, 09:00 snapshot; with `rollback` the provider puts the
/// older file back while locked; 11:00 an unrelated edit, 12:00 snapshot; three days later
/// one save runs retention. Returns whether the 09:00 snapshot is kept.
fn rollback_scenario(rollback: bool) -> bool {
    rollback_scenario_with(rollback, None)
}

fn rollback_scenario_with(rollback: bool, budget: Option<u64>) -> bool {
    let dir = tempfile::tempdir().unwrap();
    let today = now_secs() / DAY * DAY;
    let d = today - 3 * DAY;
    let path = package_at(dir.path(), today - 10 * DAY);
    let mut v = open_at(&path, &dir.path().join("local"), &pw());
    v.set_backup_enabled(false);
    let bank = insert_at(&mut v, "bank", today - 6 * DAY);
    let other = insert_at(&mut v, "other", today - 6 * DAY);
    v.save().unwrap();
    let before = fs::read(bin(&path)).unwrap();

    let t8 = (d + 8 * 3600) * 1000;
    v.edit(|u| u.update(bank, t8, |i| i.title = "bank, new password".into()))
        .unwrap()
        .unwrap();
    v.save().unwrap();
    let s09 = place_snapshot(&v, &path, d + 9 * 3600);
    let _ = v.lock();
    if rollback {
        replace(&bin(&path), &before);
    }
    v.unlock(&pw()).unwrap();
    let t11 = (d + 11 * 3600) * 1000;
    v.edit(|u| u.update(other, t11, |i| i.title = "other, renamed".into()))
        .unwrap()
        .unwrap();
    v.save().unwrap();
    let s12 = place_snapshot(&v, &path, d + 12 * 3600);

    v.set_backup_enabled(true);
    insert_at(&mut v, "today", now_secs());
    vault_sync::set_retention_budget_for_tests(budget);
    let saved = v.save();
    vault_sync::set_retention_budget_for_tests(None);
    saved.unwrap();
    assert!(s12.exists(), "the holder stays");
    s09.exists()
}

/// A pass whose read budget cannot cover the checks keeps the snapshot it would have pruned.
#[test]
fn over_budget_snapshot_is_kept() {
    assert!(rollback_scenario_with(false, Some(0)));
}

/// After a key rotation the earlier snapshots stay listed (validated by header), are never
/// pruned (even one its same-day successor would displace) and do not count for the hourly
/// rule (the first save after the rotation takes a snapshot).
#[test]
fn pre_rotation_snapshots_are_listed_kept_and_not_counted() {
    let dir = tempfile::tempdir().unwrap();
    let today = now_secs() / DAY * DAY;
    let d = today - 3 * DAY;
    let path = package_at(dir.path(), today - 10 * DAY);
    let mut v = open_at(&path, &dir.path().join("local"), &pw());
    v.set_backup_enabled(false);
    insert_at(&mut v, "a", d + 8 * 3600);
    v.save().unwrap();
    // This session's own snapshot (counts for the hourly rule until the key changes); its
    // retention pass sees nothing else yet.
    let recent = v.backup_now().unwrap();
    let s09 = place_snapshot(&v, &path, d + 9 * 3600);
    insert_at(&mut v, "b", d + 10 * 3600);
    v.save().unwrap();
    let s11 = place_snapshot(&v, &path, d + 11 * 3600);
    v.edit(|u| u.rotate_vault_key(&pw(), now_secs() * 1000))
        .unwrap()
        .unwrap();
    v.set_backup_enabled(true);
    let events = v.subscribe();
    insert_at(&mut v, "today", now_secs());
    v.save().unwrap();
    assert!(backup_taken(&events), "a pre-rotation snapshot counted");
    for p in [&s09, &s11, &recent] {
        assert!(p.exists(), "{p:?} pruned");
    }
    let listed = v.backups().unwrap();
    for p in [&s09, &s11, &recent] {
        assert!(listed.iter().any(|b| &b.path == p && b.validated), "{p:?}");
    }
}

/// L-49: after a rollback plus one edit the 12:00 snapshot is "not older" by the three
/// summary numbers but lacks the 08:00 change: the 09:00 snapshot is kept.
#[test]
fn rolled_back_holder_does_not_displace_the_snapshot_it_lacks() {
    assert!(
        rollback_scenario(true),
        "the only copy of the change was pruned"
    );
}

/// Control: without the rollback the 12:00 snapshot holds every record of the 09:00 one at
/// the same or a later stamp, and the 09:00 snapshot goes as before.
#[test]
fn holder_with_every_record_still_displaces() {
    assert!(!rollback_scenario(false));
}

// ---- L-50 ----

/// The owner replaced key and password; "other" is a copy of the package from before that
/// (old key, old password), with content its author chose, opened through the same backups
/// root on day D and again today. Neither session's hourly rule or retention may be decided
/// by the other's snapshots.
#[test]
fn same_id_file_under_another_key_has_no_authority_over_the_folder() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("shared-root");
    let today = now_secs() / DAY * DAY;
    let d = today - 3 * DAY;
    let owner_path = package_at(&dir.path().join("owner"), today - 10 * DAY);
    let other_path = dir.path().join("other").join("test.vault");
    fs::create_dir_all(&other_path).unwrap();
    fs::copy(bin(&owner_path), bin(&other_path)).unwrap();

    let mut owner = open_at(&owner_path, &root, &pw());
    owner.set_backup_enabled(false);
    owner
        .edit(|u| {
            u.change_password_and_rotate(
                &pw(),
                &pw2(),
                KdfParams::for_tests(),
                (today - 9 * DAY) * 1000,
            )
        })
        .unwrap()
        .unwrap();
    owner.save().unwrap();
    for hour in [7, 8, 9] {
        insert_at(&mut owner, &format!("owner {hour}"), d + hour * 3600);
    }
    owner.save().unwrap();
    let owner_snap = place_snapshot(&owner, &owner_path, d + 9 * 3600);
    drop(owner);

    let mut other = open_at(&other_path, &root, &pw());
    other.set_backup_enabled(false);
    other
        .edit(|u| {
            u.change_password(
                &pw(),
                &pw(),
                KdfParams::for_tests(),
                (today - 8 * DAY) * 1000,
            )
        })
        .unwrap()
        .unwrap();
    for i in 0..5 {
        insert_at(&mut other, &format!("filler {i}"), d + 11 * 3600);
    }
    other.save().unwrap();
    let other_snap = place_snapshot(&other, &other_path, d + 12 * 3600);
    // The listing stays the header check (both validated): restore needs the file's own
    // password anyway, and the app lists only validated entries.
    let listed = other.backups().unwrap();
    assert!(listed.iter().all(|b| b.validated), "{listed:?}");

    // Three days later the other file is used again: a snapshot and retention under its key.
    other.set_backup_enabled(true);
    insert_at(&mut other, "today", now_secs());
    other.save().unwrap();
    assert!(
        owner_snap.exists(),
        "another key's retention pruned the owner's snapshot"
    );
    drop(other);

    // The owner's save today: the other key's snapshot of today does not count.
    let mut owner = open_at(&owner_path, &root, &pw2());
    let events = owner.subscribe();
    insert_at(&mut owner, "owner today", now_secs());
    owner.save().unwrap();
    assert!(
        backup_taken(&events),
        "hourly rule satisfied by another key's file"
    );
    assert!(
        other_snap.exists(),
        "the owner's retention prunes nothing of another key"
    );
    assert!(owner_snap.exists());
}

/// A key replaced in the session forgets the authentication memo: a snapshot that held
/// under the old key no longer satisfies the hourly rule.
#[test]
fn key_replacement_forgets_authenticated_snapshots() {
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
    v.set_backups_dir(Some(dir.path().join("local")));
    insert_at(&mut v, "a", now_secs());
    v.save().unwrap();
    v.backup_now().unwrap();
    // Own snapshots count for the hourly rule only by the own-newest record; drop it by
    // making a fresh session.
    drop(v);
    let mut v = open_at(&path, &dir.path().join("local"), &pw());
    let events = v.subscribe();
    insert_at(&mut v, "b", now_secs());
    v.save().unwrap();
    assert!(
        !backup_taken(&events),
        "a fresh snapshot under our key counts"
    );
    v.edit(|u| u.rotate_vault_key(&pw(), now_secs() * 1000))
        .unwrap()
        .unwrap();
    v.save().unwrap();
    assert!(
        backup_taken(&events),
        "the snapshot under the replaced key still counted"
    );
}

// ---- I-32 ----

/// Another vault's file at `vault.bin`: refused, nothing written to this vault's folder.
#[test]
fn backup_now_refuses_another_vaults_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = package_at(&dir.path().join("a"), now_secs());
    let mut v = open_at(&path, &dir.path().join("local"), &pw());
    let foreign = package_at(&dir.path().join("b"), now_secs());
    replace(&bin(&path), &fs::read(bin(&foreign)).unwrap());
    let e = v.backup_now().unwrap_err();
    assert!(
        matches!(e, SyncError::SaveBlocked(SaveBlocked::ForeignVault)),
        "{e:?}"
    );
    assert!(v.backups().unwrap().is_empty());
}

/// A same-id file under another key: the session cannot bring it to its state (key
/// mismatch), so nothing is snapshotted.
#[test]
fn backup_now_refuses_a_file_under_another_key() {
    let dir = tempfile::tempdir().unwrap();
    let path = package_at(&dir.path().join("a"), now_secs());
    let other = fs::read(bin(&path)).unwrap();
    let mut v = open_at(&path, &dir.path().join("local"), &pw());
    v.edit(|u| u.rotate_vault_key(&pw(), now_secs() * 1000))
        .unwrap()
        .unwrap();
    v.save().unwrap();
    let before = v.backups().unwrap().len();
    replace(&bin(&path), &other);
    let e = v.backup_now().unwrap_err();
    assert!(matches!(e, SyncError::KeyMismatch), "{e:?}");
    assert_eq!(v.backups().unwrap().len(), before);
}

/// A corrupt primary while unlocked is rewritten first; the snapshot is the session's state.
#[test]
fn backup_now_over_a_corrupt_primary_saves_first() {
    let dir = tempfile::tempdir().unwrap();
    let path = package_at(&dir.path().join("a"), now_secs());
    let mut v = open_at(&path, &dir.path().join("local"), &pw());
    insert_at(&mut v, "kept", now_secs());
    v.save().unwrap();
    let mut bytes = fs::read(bin(&path)).unwrap();
    let n = bytes.len();
    bytes[n - 20] ^= 1;
    replace(&bin(&path), &bytes);
    let snap = v.backup_now().unwrap();
    let opened = LockedVault::parse(&fs::read(&snap).unwrap())
        .unwrap()
        .unlock(&pw())
        .unwrap();
    assert_eq!(opened.items().count(), 1);
    assert_ne!(fs::read(&snap).unwrap(), bytes);
}

/// Locked: only the file this session verified; a fresh process, or a file changed since,
/// is refused (unlock first).
#[test]
fn backup_now_while_locked_needs_the_verified_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = package_at(&dir.path().join("a"), now_secs());
    let root = dir.path().join("local");
    let mut fresh = SyncedVault::open(&path, DEV_A, Arc::new(NoopHooks)).unwrap();
    fresh.set_backups_dir(Some(root.clone()));
    assert!(matches!(fresh.backup_now(), Err(SyncError::Locked)));

    let mut v = open_at(&path, &root, &pw());
    let _ = v.lock();
    let snap = v.backup_now().unwrap();
    assert!(
        v.backups()
            .unwrap()
            .iter()
            .any(|b| b.path == snap && b.validated && b.kind == BackupKind::Snapshot)
    );
    let mut bytes = fs::read(bin(&path)).unwrap();
    let n = bytes.len();
    bytes[n - 20] ^= 1;
    replace(&bin(&path), &bytes);
    assert!(matches!(v.backup_now(), Err(SyncError::Locked)));
}
