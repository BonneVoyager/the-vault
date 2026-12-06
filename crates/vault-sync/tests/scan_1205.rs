//! Security scan 2026-12-05, wave B: finding 79 (retention pruned the only snapshot holding a
//! newer password after a rollback plus a title edit to the same item), finding 77 (a restore
//! sealed a later-key backup's content under the retired key of a replayed old file) and
//! finding 42 (a verbatim restore over an oversized primary replaced a file that landed after
//! the examination, without keeping it).

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use vault_core::ExposeSecret;
use vault_core::format::{Slot, VaultFile};
use vault_core::{
    Field, FieldKind, Item, KdfParams, LockedVault, SecretString, SlotKind, UnlockedVault, Uuid,
};
use vault_sync::{
    BackupKind, NoopHooks, ResealControl, RestoreMode, RestoreOutcome, SyncError, SyncedVault,
    VAULT_FILE_NAME,
};

const DEV_A: Uuid = Uuid::from_u128(0xA);
const DAY: u64 = 86_400;

fn pw() -> SecretString {
    SecretString::new("correct horse battery staple".to_owned())
}

fn secret(s: &str) -> SecretString {
    SecretString::new(s.to_owned())
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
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

/// Write `bytes` over `path` the way a sync client does (tmp + rename).
fn replace(path: &Path, bytes: &[u8]) {
    let tmp = path.with_extension("provider-tmp");
    fs::write(&tmp, bytes).unwrap();
    fs::rename(&tmp, path).unwrap();
}

/// Put a sparse file one byte over the vault file cap at `path` (tmp + rename).
fn replace_oversized(path: &Path) {
    let tmp = path.with_extension("provider-tmp");
    let f = fs::File::create(&tmp).unwrap();
    f.set_len(vault_sync::MAX_VAULT_FILE_SIZE + 1).unwrap();
    drop(f);
    fs::rename(&tmp, path).unwrap();
}

fn open_vault(path: &Path) -> UnlockedVault {
    LockedVault::parse(&fs::read(path).unwrap())
        .unwrap()
        .unlock(&pw())
        .unwrap()
}

fn live_titles(v: &UnlockedVault) -> Vec<String> {
    let mut t: Vec<String> = v.items().map(|i| i.title.clone()).collect();
    t.sort();
    t
}

// ---- Finding 79: retention ----

/// A package `<dir>/test.vault` holding a vault created at `created_at` (unix seconds), so
/// snapshots under past names are not newer than their names.
fn package_at(dir: &Path, created_at: u64) -> PathBuf {
    let path = dir.join("test.vault");
    fs::create_dir_all(&path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    let vault =
        UnlockedVault::create_with_created_at(&pw(), KdfParams::for_tests(), DEV_A, created_at);
    fs::write(bin(&path), vault.serialize()).unwrap();
    path
}

fn place_snapshot(v: &SyncedVault, pkg: &Path, taken_at: u64) -> PathBuf {
    let folder = v.backups_vault_dir().unwrap();
    fs::create_dir_all(&folder).unwrap();
    let snap = folder.join(format!("test-{}.vault.bin", stamp(taken_at)));
    fs::copy(bin(pkg), &snap).unwrap();
    snap
}

fn password_in(snapshot: &Path, item: Uuid) -> String {
    let v = open_vault(snapshot);
    let field = v.get(item).unwrap().field("password").unwrap();
    field.value.expose_secret().to_owned()
}

/// Day D 08:00 the password of "bank" is changed, 09:00 snapshot S; with `rollback` the
/// provider puts the older file back while locked; 11:00 the TITLE of the same item is edited
/// (its item stamp passes S's, its password field stays the old one), 12:00 snapshot H (same
/// day: S's bucket holder once both are past the 24 h window). Three days later one save runs
/// retention. Returns whether S is kept.
fn same_item_rollback(rollback: bool) -> bool {
    let dir = tempfile::tempdir().unwrap();
    let today = now_secs() / DAY * DAY;
    let d = today - 3 * DAY;
    let path = package_at(dir.path(), today - 10 * DAY);
    let mut v = SyncedVault::open(&path, DEV_A, Arc::new(NoopHooks)).unwrap();
    v.set_backups_dir(Some(dir.path().join("local")));
    // No first snapshot at the unlocks (tests/first_snapshot.rs): snapshots are placed here.
    v.set_backup_enabled(false);
    v.unlock(&pw()).unwrap();
    let t0 = (today - 6 * DAY) * 1000;
    let mut item = Item::new("bank", Uuid::nil(), t0);
    item.fields.push(Field::new(
        "password",
        FieldKind::Password,
        secret("old password"),
        t0,
    ));
    let bank = v.edit(|u| u.insert(item, t0)).unwrap();
    v.save().unwrap();
    let before = fs::read(bin(&path)).unwrap();

    let t8 = (d + 8 * 3600) * 1000;
    v.edit(|u| u.set_field_named(bank, "password", secret("new password"), t8))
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
    v.edit(|u| u.update(bank, t11, |i| i.title = "bank, renamed".into()))
        .unwrap()
        .unwrap();
    v.save().unwrap();
    let s12 = place_snapshot(&v, &path, d + 12 * 3600);

    // The scenario as reported: the holder's item stamp passes S's, its password does not.
    let (held, lost) = (open_vault(&s12), open_vault(&s09));
    assert!(held.get(bank).unwrap().modified_at > lost.get(bank).unwrap().modified_at);
    assert_eq!(password_in(&s09, bank), "new password");
    let expected = if rollback {
        "old password"
    } else {
        "new password"
    };
    assert_eq!(password_in(&s12, bank), expected);

    v.set_backup_enabled(true);
    let now = now_secs() * 1000;
    v.edit(|u| u.insert(Item::new("today", Uuid::nil(), now), now))
        .unwrap();
    v.save().unwrap();
    assert!(s12.exists(), "the holder stays");
    s09.exists()
}

/// Finding 79: the 12:00 snapshot is newer on every item stamp and on the three summary
/// numbers, but holds the old password: the 09:00 snapshot, the only copy of the new
/// password, is kept.
#[test]
fn title_edit_after_rollback_does_not_displace_the_newer_password() {
    assert!(
        same_item_rollback(true),
        "the only snapshot holding the new password was pruned"
    );
}

/// Control: without the rollback the 12:00 snapshot holds everything the 09:00 one holds (the
/// new password included), and the 09:00 snapshot is pruned as before.
#[test]
fn holder_with_the_newer_password_still_displaces() {
    assert!(!same_item_rollback(false));
}

// ---- Finding 77: restore direction across a key replacement ----

struct Rotated {
    dir: tempfile::TempDir,
    path: PathBuf,
    vault: SyncedVault,
    /// `vault.bin` before the rotation (old key, epoch 0, same password).
    old_file: Vec<u8>,
    /// Backup taken before the rotation (old key).
    before: PathBuf,
    /// Backup taken after the rotation and one more edit (new key, epoch 1).
    after: PathBuf,
}

fn rotated() -> Rotated {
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
    let now = wall_ms();
    v.edit(|u| u.insert(Item::new("bank", Uuid::nil(), now), now))
        .unwrap();
    v.save().unwrap();
    let old_file = fs::read(bin(&path)).unwrap();
    let before = v.backup_now().unwrap();
    v.rotate_key(&pw(), None, None, wall_ms(), &mut |_| {
        ResealControl::Continue
    })
    .unwrap();
    assert_eq!(v.vault().unwrap().key_epoch(), 1);
    let now = wall_ms();
    v.edit(|u| u.insert(Item::new("after rotation", Uuid::nil(), now), now))
        .unwrap();
    v.save().unwrap();
    let after = v.backup_now().unwrap();
    Rotated {
        dir,
        path,
        vault: v,
        old_file,
        before,
        after,
    }
}

fn listing(v: &SyncedVault) -> Vec<PathBuf> {
    let mut l: Vec<PathBuf> = v.backups().unwrap().into_iter().map(|b| b.path).collect();
    l.sort();
    l
}

fn assert_later_key(e: &SyncError) {
    assert!(
        matches!(
            e,
            SyncError::RestoreFromLaterKey {
                backup_epoch: 1,
                vault_epoch: 0
            }
        ),
        "{e:?}"
    );
}

/// Finding 77: the pre-rotation file is replayed onto `vault.bin` and opened with the (same)
/// password; restoring the post-rotation backup into it is refused, unlocked and locked, with
/// and without the replace opt-in, and nothing changes: the file, the backups folder.
#[test]
fn later_key_backup_is_not_restored_into_an_old_key_file() {
    let r = rotated();
    drop(r.vault);
    replace(&bin(&r.path), &r.old_file);
    let mut f = SyncedVault::open(&r.path, DEV_A, Arc::new(NoopHooks)).unwrap();
    f.set_backups_dir(Some(r.dir.path().join("local")));
    f.unlock(&pw()).unwrap();
    assert_eq!(f.vault().unwrap().key_epoch(), 0);
    let listed = listing(&f);

    let e = f.restore_from(&r.after, &pw()).unwrap_err();
    assert_later_key(&e);
    let e = f
        .restore_from_with(&r.after, &pw(), RestoreMode::ReplaceUnopenable)
        .unwrap_err();
    assert_later_key(&e);
    assert_eq!(fs::read(bin(&r.path)).unwrap(), r.old_file);
    assert_eq!(listing(&f), listed);
    assert_eq!(live_titles(f.vault().unwrap()), ["bank"]);

    // From locked: refused, locked again, nothing written.
    let _ = f.lock();
    let e = f.restore_from(&r.after, &pw()).unwrap_err();
    assert_later_key(&e);
    assert!(f.vault().is_none());
    assert_eq!(fs::read(bin(&r.path)).unwrap(), r.old_file);
    assert_eq!(listing(&f), listed);

    // The old key never sees the newer item.
    let old = open_vault(&bin(&r.path));
    assert_eq!(old.key_epoch(), 0);
    assert_eq!(live_titles(&old), ["bank"]);
}

/// Control: the user's own backup from before the key replacement still restores into the
/// rotated vault as `OtherKey`, under the current (later) key.
#[test]
fn earlier_key_backup_still_restores_into_the_rotated_vault() {
    let mut r = rotated();
    let outcome = r.vault.restore_from(&r.before, &pw()).unwrap();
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
    assert_eq!(r.vault.vault().unwrap().key_epoch(), 1);
    let on_disk = open_vault(&bin(&r.path));
    assert_eq!(on_disk.key_epoch(), 1);
    assert_eq!(live_titles(&on_disk), ["bank"]);
}

// ---- Finding 42: verbatim restore over an oversized primary ----

/// `<dir>/test.vault` with "bank" saved and backed up, then "newer" saved (the good file,
/// returned), then a bit flipped in the password slot (the file opens with nothing).
fn unopenable() -> (tempfile::TempDir, PathBuf, PathBuf, Vec<u8>) {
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
    let now = wall_ms();
    v.edit(|u| u.insert(Item::new("bank", Uuid::nil(), now), now))
        .unwrap();
    v.save().unwrap();
    let backup = v.backup_now().unwrap();
    let now = wall_ms();
    v.edit(|u| u.insert(Item::new("newer", Uuid::nil(), now), now))
        .unwrap();
    v.save().unwrap();
    drop(v);
    let good = fs::read(bin(&path)).unwrap();
    let mut bytes = good.clone();
    let wrapped = VaultFile::parse(&bytes)
        .unwrap()
        .header
        .slots
        .iter()
        .find_map(|s| match s {
            Slot::Key(k) if k.kind == SlotKind::Password => Some(k.wrapped_key),
            _ => None,
        })
        .unwrap();
    let at = bytes
        .windows(wrapped.len())
        .position(|w| w == wrapped)
        .unwrap();
    bytes[at + wrapped.len() / 2] ^= 0x01;
    replace(&bin(&path), &bytes);
    (dir, path, backup, good)
}

fn fresh(dir: &Path, path: &Path) -> SyncedVault {
    let mut f = SyncedVault::open(path, DEV_A, Arc::new(NoopHooks)).unwrap();
    f.set_backups_dir(Some(dir.join("local")));
    f
}

/// Finding 42: the restore examined an oversized primary (never read, no copy kept); a good
/// file lands before the rename. The replace is bound to the oversized file's stat, so it is
/// refused, the restore examines the file again, finds it opens and restamps into it: the
/// good file is kept as the pre-restore snapshot and its content stays recoverable.
#[test]
fn file_landing_over_an_oversized_primary_is_not_lost() {
    let (dir, path, backup, good) = unopenable();
    let mut f = fresh(dir.path(), &path);
    let target = bin(&path);
    vault_sync::before_next_restore_lock_for_tests(move || replace_oversized(&target));
    let target = bin(&path);
    let landed = good.clone();
    vault_sync::before_next_primary_write_for_tests(move || replace(&target, &landed));

    let outcome = f
        .restore_from_with(&backup, &pw(), RestoreMode::ReplaceUnopenable)
        .unwrap();
    assert!(
        matches!(outcome, RestoreOutcome::Restamped { saved: true, .. }),
        "{outcome:?}"
    );
    let kept: Vec<PathBuf> = f
        .backups()
        .unwrap()
        .into_iter()
        .filter(|b| b.kind == BackupKind::Snapshot)
        .map(|b| b.path)
        .filter(|p| fs::read(p).unwrap() == good)
        .collect();
    assert_eq!(kept.len(), 1, "the file that landed was kept byte for byte");
    // Restored as a change made now: "newer" (not in the backup) is in Recently Deleted.
    let now = open_vault(&bin(&path));
    assert_eq!(live_titles(&now), ["bank"]);
    assert!(
        now.items_including_deleted()
            .any(|i| i.title == "newer" && i.deleted_at.is_some())
    );
}

/// Control: nothing lands; the oversized primary (examined by stat) is replaced by the
/// backup's bytes as before.
#[test]
fn unchanged_oversized_primary_is_still_replaced() {
    let (dir, path, backup, _good) = unopenable();
    let mut f = fresh(dir.path(), &path);
    let target = bin(&path);
    vault_sync::before_next_restore_lock_for_tests(move || replace_oversized(&target));
    let outcome = f
        .restore_from_with(&backup, &pw(), RestoreMode::ReplaceUnopenable)
        .unwrap();
    assert_eq!(outcome, RestoreOutcome::Replaced);
    assert_eq!(fs::read(bin(&path)).unwrap(), fs::read(&backup).unwrap());
}
