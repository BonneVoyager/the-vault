//! Security review 2026-11-28, vault-sync findings L-32 (a `backups/` listing past the
//! 10,000-entry cap is flagged), L-33 (Repair covers a non-regular `.lock` and `vault.bin`) and
//! L-34 (the covering check resists a planted newest name). Since 2026-12-01 every backup is
//! in the local folder `<root>/<vault id>/`, so the L-34 "copy in both places" rule is gone.

use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use tempfile::TempDir;
use vault_core::{Item, KdfParams, SecretString, Uuid};
use vault_sync::{
    BackupKind, LockOutcome, NoopHooks, SyncError, SyncEvent, SyncedVault, VAULT_FILE_NAME,
};

const NOW: u64 = 1_700_000_000_000;
const DEV: Uuid = Uuid::from_u128(0xB0B);

fn pw() -> SecretString {
    SecretString::new("correct horse battery staple".to_owned())
}

/// A saved package `test.vault` holding item "a" (the first save took one snapshot).
fn setup() -> (TempDir, PathBuf, SyncedVault) {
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
    v.set_backups_dir(Some(dir.path().join("local")));
    insert(&mut v, "a");
    v.save().unwrap();
    (dir, path, v)
}

/// This vault's local backups folder.
fn home(v: &SyncedVault) -> PathBuf {
    v.backups_vault_dir().unwrap()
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

fn bin(package: &Path) -> PathBuf {
    package.join(VAULT_FILE_NAME)
}

fn open(package: &Path) -> Result<SyncedVault, SyncError> {
    SyncedVault::open(package, DEV, Arc::new(NoopHooks))
}

fn unsafe_entry(r: Result<impl std::fmt::Debug, SyncError>, entry: &Path) {
    match r {
        Err(SyncError::UnsafePackageEntry(p)) if p == entry => {}
        other => panic!(
            "expected UnsafePackageEntry({}), got {other:?}",
            entry.display()
        ),
    }
}

fn newest_snapshot(v: &SyncedVault) -> PathBuf {
    v.backups()
        .unwrap()
        .into_iter()
        .find(|b| b.kind == BackupKind::Snapshot && b.validated)
        .unwrap()
        .path
}

fn quarantined<'a>(moved: &'a [PathBuf], prefix: &str) -> &'a PathBuf {
    moved
        .iter()
        .find(|p| p.file_name().unwrap().to_str().unwrap().starts_with(prefix))
        .unwrap_or_else(|| panic!("no {prefix}* in {moved:?}"))
}

// ---- L-33 ----

/// The reviewer's reproduction: a directory named `.lock` refuses open, save and restore with
/// the typed error until `repair_package_at` (which needs no open vault and no lock) moves it.
#[test]
fn l33_lock_directory_blocks_everything_until_repair() {
    let (_dir, path, mut v) = setup();
    let snap = newest_snapshot(&v);
    let lock = path.join(".lock");
    let _ = fs::remove_file(&lock);
    fs::create_dir(&lock).unwrap();
    fs::write(lock.join("inside"), b"kept").unwrap();

    unsafe_entry(open(&path), &lock);
    insert(&mut v, "b");
    unsafe_entry(v.save(), &lock);
    unsafe_entry(v.restore_from(&snap, &pw()), &lock);

    let moved = SyncedVault::repair_package_at(&path).unwrap();
    assert_eq!(moved.len(), 1, "{moved:?}");
    let q = quarantined(&moved, ".lock.quarantined-");
    assert_eq!(q.parent().unwrap(), path);
    assert_eq!(
        fs::read(q.join("inside")).unwrap(),
        b"kept",
        "nothing deleted"
    );
    assert!(
        fs::symlink_metadata(&lock).unwrap().is_file(),
        "a fresh lock file"
    );

    v.save().unwrap();
    let mut reopened = open(&path).unwrap();
    reopened.unlock(&pw()).unwrap();
    assert_eq!(titles(&reopened), ["a", "b"]);
    v.restore_from(&snap, &pw()).unwrap();
    assert_eq!(titles(&v), ["a"]);
    // Nothing left to repair.
    assert!(v.repair_package().unwrap().is_empty());
}

/// A `.lock` symlink is renamed itself, never followed; its target is untouched.
#[test]
fn l33_lock_symlink_is_quarantined_without_following() {
    let (_dir, path, mut v) = setup();
    let outside = tempfile::tempdir().unwrap();
    let target = outside.path().join("target");
    fs::write(&target, b"outside").unwrap();
    let lock = path.join(".lock");
    let _ = fs::remove_file(&lock);
    symlink(&target, &lock).unwrap();

    unsafe_entry(open(&path), &lock);
    insert(&mut v, "b");
    unsafe_entry(v.save(), &lock);

    let moved = v.repair_package().unwrap();
    let q = quarantined(&moved, ".lock.quarantined-");
    assert!(fs::symlink_metadata(q).unwrap().file_type().is_symlink());
    assert_eq!(fs::read(&target).unwrap(), b"outside");
    assert_eq!(fs::read_dir(outside.path()).unwrap().count(), 1);
    v.save().unwrap();
    open(&path).unwrap();
}

/// A directory in place of `vault.bin`: `open` refuses with the typed error, saves refuse,
/// Repair moves it aside (contents kept), the unlocked session is marked dirty and its next
/// save recreates the file; a fresh `open` in between reports the missing primary.
#[test]
fn l33_vault_bin_directory_is_moved_aside_and_recreated_by_the_next_save() {
    let (_dir, path, mut v) = setup();
    let snap = newest_snapshot(&v);
    fs::remove_file(bin(&path)).unwrap();
    fs::create_dir(bin(&path)).unwrap();
    fs::write(bin(&path).join("inside"), b"kept").unwrap();

    unsafe_entry(open(&path), &bin(&path));
    insert(&mut v, "b");
    unsafe_entry(v.save(), &bin(&path));

    let rx = v.subscribe();
    let moved = v.repair_package().unwrap();
    assert_eq!(moved.len(), 1, "{moved:?}");
    let q = quarantined(&moved, "vault.bin.quarantined-");
    assert_eq!(fs::read(q.join("inside")).unwrap(), b"kept");
    assert!(v.is_dirty());
    assert!(rx.try_iter().any(|e| e == SyncEvent::PrimaryMissing));
    assert!(matches!(open(&path), Err(SyncError::NoVault(p)) if p == bin(&path)));

    v.save().unwrap();
    assert!(fs::symlink_metadata(bin(&path)).unwrap().is_file());
    let mut reopened = open(&path).unwrap();
    reopened.unlock(&pw()).unwrap();
    assert_eq!(titles(&reopened), ["a", "b"]);
    v.restore_from(&snap, &pw()).unwrap();
    assert_eq!(titles(&v), ["a"]);
}

/// A clean unlocked session is also made to rewrite the primary after Repair moved it.
#[test]
fn l33_repair_of_vault_bin_while_clean_still_recreates_it() {
    let (_dir, path, mut v) = setup();
    assert!(!v.is_dirty());
    fs::remove_file(bin(&path)).unwrap();
    symlink("/etc/hosts", bin(&path)).unwrap();
    let moved = v.repair_package().unwrap();
    let q = quarantined(&moved, "vault.bin.quarantined-");
    assert!(fs::symlink_metadata(q).unwrap().file_type().is_symlink());
    v.save().unwrap();
    assert!(fs::symlink_metadata(bin(&path)).unwrap().is_file());
    let mut reopened = open(&path).unwrap();
    reopened.unlock(&pw()).unwrap();
    assert_eq!(titles(&reopened), ["a"]);
}

/// A regular `vault.bin` is never moved, whatever its content; a healthy `.lock` stays.
#[test]
fn l33_regular_vault_bin_and_lock_are_never_touched() {
    let (_dir, path, _v) = setup();
    fs::write(bin(&path), b"garbage that is not a vault").unwrap();
    let lock_before = fs::symlink_metadata(path.join(".lock")).ok();
    assert!(SyncedVault::repair_package_at(&path).unwrap().is_empty());
    assert_eq!(
        fs::read(bin(&path)).unwrap(),
        b"garbage that is not a vault"
    );
    assert!(fs::symlink_metadata(path.join(".lock")).unwrap().is_file());
    if let Some(before) = lock_before {
        use std::os::unix::fs::MetadataExt;
        let after = fs::symlink_metadata(path.join(".lock")).unwrap();
        assert_eq!(before.ino(), after.ino());
    }
}

#[test]
fn l33_repair_at_rejects_what_is_not_a_package() {
    let dir = tempfile::tempdir().unwrap();
    assert!(matches!(
        SyncedVault::repair_package_at(&dir.path().join("none.vault")),
        Err(SyncError::NoVault(_))
    ));
    let file = dir.path().join("file.vault");
    fs::write(&file, b"x").unwrap();
    assert!(matches!(
        SyncedVault::repair_package_at(&file),
        Err(SyncError::NotAPackage(_))
    ));
}

// ---- L-34 ----

/// `bytes` with the format version patched to `v` (big-endian at offset 4).
fn with_version(bytes: &[u8], v: u16) -> Vec<u8> {
    let mut out = bytes.to_vec();
    out[4..6].copy_from_slice(&v.to_be_bytes());
    out
}

fn unsaved_in(dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out: Vec<PathBuf> = entries
        .map(|e| e.unwrap().path())
        .filter(|p| p.to_str().unwrap().contains("-unsaved"))
        .collect();
    out.sort();
    out
}

fn preserved(outcome: LockOutcome) -> PathBuf {
    match outcome {
        LockOutcome::Snapshotted(p) => p,
        other => panic!("expected Snapshotted, got {other:?}"),
    }
}

/// A newer-version stub blocks saving: the Unsaved copy goes to the local folder (nothing into
/// the package), and locking again with nothing new writes nothing.
#[test]
fn l34_blocked_save_copy_goes_to_the_local_folder_once() {
    let (_dir, path, mut v) = setup();
    let home = home(&v);
    let stub = with_version(&fs::read(bin(&path)).unwrap(), u16::MAX);
    fs::write(bin(&path), &stub).unwrap();
    insert(&mut v, "b");
    assert!(matches!(v.save(), Err(SyncError::SaveBlocked(_))));

    let reported = preserved(v.lock());
    assert_eq!(reported.parent().unwrap(), home);
    let local = unsaved_in(&home);
    assert_eq!(local, std::slice::from_ref(&reported));
    assert!(!path.join("backups").exists());

    v.unlock(&pw()).unwrap();
    assert_eq!(fs::read(bin(&path)).unwrap(), stub);
    assert_eq!(preserved(v.lock()), reported);
    assert_eq!(unsaved_in(&home).len(), 1);
}

/// The reviewer's reproduction: a planted `<name>-2099-...-unsaved.vault.bin` (our header on a
/// forged body, so it passes the header check but never authenticates) is always the newest
/// name. Five locks over the same state write one copy, not five; the plant stays.
#[test]
fn l34_planted_newest_unsaved_name_does_not_defeat_covering() {
    let (_dir, path, mut v) = setup();
    let real = fs::read(bin(&path)).unwrap();
    let mut forged = real.clone();
    let n = forged.len();
    for b in &mut forged[n - 64..] {
        *b ^= 0x5A;
    }
    let plant = home(&v).join("other-2099-01-01T00-00-00Z-unsaved.vault.bin");
    fs::write(&plant, &forged).unwrap();
    let junk = home(&v).join("test-2098-01-01T00-00-00Z-unsaved.vault.bin");
    fs::write(&junk, b"not a vault").unwrap();
    fs::write(bin(&path), with_version(&real, u16::MAX)).unwrap();
    insert(&mut v, "b");
    assert!(matches!(v.save(), Err(SyncError::SaveBlocked(_))));
    let listed = v.backups().unwrap();
    assert!(
        listed.iter().any(|b| b.path == plant && b.validated),
        "the plant passes the header check"
    );

    for _ in 0..5 {
        let _ = preserved(v.lock());
        v.unlock(&pw()).unwrap();
    }
    let unsaved = unsaved_in(&home(&v));
    assert_eq!(
        unsaved.len(),
        3,
        "plant, junk and one real copy: {unsaved:?}"
    );
    assert_eq!(
        fs::read(&plant).unwrap(),
        forged,
        "never deleted or rewritten"
    );
    assert!(junk.exists());
    // A real change still gets its own copy.
    insert(&mut v, "c");
    let _ = preserved(v.lock());
    assert_eq!(unsaved_in(&home(&v)).len(), 4);
}

// ---- L-32 ----

/// The reviewer's shape: empty files planted past the listing cap, then 30 dirty saves inside
/// one hour take no further snapshot (own-snapshot time feeds the hourly rule). The listing is
/// flagged as truncated, and the truncation is reported once per session (lock/unlock resets).
#[test]
fn l32_truncated_listing_is_flagged_once_per_session_and_snapshots_stay_hourly() {
    let (_dir, _path, mut v) = setup();
    let b = home(&v);
    assert!(!v.backups_truncated());
    v.backups().unwrap();
    assert!(!v.backups_truncated());
    for n in 0..20_000 {
        fs::write(
            b.join(format!("test-2020-01-01T00-00-00Z-{}.vault.bin", n + 2)),
            b"",
        )
        .unwrap();
    }
    let real_snapshots = || {
        fs::read_dir(&b)
            .unwrap()
            .filter(|e| e.as_ref().unwrap().metadata().unwrap().len() > 0)
            .count()
    };
    assert_eq!(real_snapshots(), 1);
    for n in 0..30 {
        insert(&mut v, &format!("item {n}"));
        v.save().unwrap();
    }
    assert_eq!(real_snapshots(), 1, "one snapshot per hour");

    let list = v.backups().unwrap();
    assert!(list.len() <= 10_000);
    assert!(v.backups_truncated());
    v.backups().unwrap();
    assert_eq!(
        v.backups_truncation_notices_for_tests(),
        1,
        "once per session"
    );

    let _ = v.lock();
    v.unlock(&pw()).unwrap();
    v.backups().unwrap();
    assert_eq!(v.backups_truncation_notices_for_tests(), 2);
}

// ---- review follow-up (2026-11-29) ----

fn have_mkfifo() -> bool {
    Path::new("/usr/bin/mkfifo").exists()
}

/// `.lock` as a symlink to a directory, and as a FIFO: typed refusal, then the entry itself
/// is quarantined and the target untouched.
#[test]
fn l33_lock_symlink_to_a_directory_and_fifo_are_quarantined() {
    let (_dir, path, mut v) = setup();
    let outside = tempfile::tempdir().unwrap();
    let lock = path.join(".lock");
    let _ = fs::remove_file(&lock);
    symlink(outside.path(), &lock).unwrap();
    unsafe_entry(open(&path), &lock);
    let moved = v.repair_package().unwrap();
    assert!(
        fs::symlink_metadata(quarantined(&moved, ".lock.quarantined-"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(
        fs::read_dir(outside.path()).unwrap().count(),
        0,
        "nothing created through it"
    );
    insert(&mut v, "b");
    v.save().unwrap();

    if !have_mkfifo() {
        return;
    }
    fs::remove_file(&lock).unwrap();
    let ok = std::process::Command::new("/usr/bin/mkfifo")
        .arg(&lock)
        .status()
        .unwrap()
        .success();
    assert!(ok);
    unsafe_entry(open(&path), &lock);
    insert(&mut v, "c");
    unsafe_entry(v.save(), &lock);
    let moved = v.repair_package().unwrap();
    assert_eq!(moved.len(), 1, "{moved:?}");
    v.save().unwrap();
    open(&path).unwrap();
}

/// `vault.bin` as a symlink to a file and to a directory: the link itself moves, the target
/// is untouched, and the next save recreates the primary.
#[test]
fn l33_vault_bin_symlinks_move_and_targets_stay() {
    for to_dir in [false, true] {
        let (_dir, path, mut v) = setup();
        let outside = tempfile::tempdir().unwrap();
        let target = if to_dir {
            let d = outside.path().join("d");
            fs::create_dir(&d).unwrap();
            d
        } else {
            let f = outside.path().join("f");
            fs::write(&f, b"outside").unwrap();
            f
        };
        fs::remove_file(bin(&path)).unwrap();
        symlink(&target, bin(&path)).unwrap();
        assert!(matches!(open(&path), Err(SyncError::UnsafePackageEntry(_))));
        let moved = v.repair_package().unwrap();
        let q = quarantined(&moved, "vault.bin.quarantined-");
        assert_eq!(fs::read_link(q).unwrap(), target);
        if to_dir {
            assert_eq!(fs::read_dir(&target).unwrap().count(), 0);
        } else {
            assert_eq!(fs::read(&target).unwrap(), b"outside");
        }
        v.save().unwrap();
        assert!(fs::symlink_metadata(bin(&path)).unwrap().is_file());
    }
}

/// Repair while locked, then unlock: a `.lock` directory and a `vault.bin` directory. With
/// the primary moved aside, unlock opens the last verified copy and the next save recreates it.
#[test]
fn l33_repair_while_locked_then_unlock() {
    let (_dir, path, mut v) = setup();
    assert!(matches!(v.lock(), LockOutcome::Clean));
    let lock = path.join(".lock");
    let _ = fs::remove_file(&lock);
    fs::create_dir(&lock).unwrap();
    fs::remove_file(bin(&path)).unwrap();
    fs::create_dir(bin(&path)).unwrap();
    let mut moved = v.repair_package().unwrap();
    moved.sort();
    assert_eq!(moved.len(), 2, "{moved:?}");
    quarantined(&moved, ".lock.quarantined-");
    quarantined(&moved, "vault.bin.quarantined-");
    assert!(!v.is_dirty(), "locked: nothing to mark");
    v.unlock(&pw()).unwrap();
    assert_eq!(titles(&v), ["a"]);
    assert!(v.is_dirty(), "the missing primary is rewritten");
    v.save().unwrap();
    let mut reopened = open(&path).unwrap();
    reopened.unlock(&pw()).unwrap();
    assert_eq!(titles(&reopened), ["a"]);
}

/// Repair refuses a folder that is not a vault package, and a symlink to one, and changes
/// nothing there (no `.lock` created).
#[test]
fn l33_repair_at_refuses_plain_folders_and_symlinks() {
    let dir = tempfile::tempdir().unwrap();
    let docs = dir.path().join("Documents");
    fs::create_dir(&docs).unwrap();
    symlink(dir.path(), docs.join("backups")).unwrap();
    fs::create_dir(docs.join(VAULT_FILE_NAME)).unwrap();
    let before = fs::read_dir(&docs).unwrap().count();
    assert!(matches!(
        SyncedVault::repair_package_at(&docs),
        Err(SyncError::NoVault(_))
    ));
    assert_eq!(fs::read_dir(&docs).unwrap().count(), before);
    assert!(!docs.join(".lock").exists());

    // Named like a package but holding none of its entries.
    let empty = dir.path().join("Empty.VAULT");
    fs::create_dir(&empty).unwrap();
    fs::write(empty.join("notes.txt"), b"x").unwrap();
    assert!(matches!(
        SyncedVault::repair_package_at(&empty),
        Err(SyncError::NoVault(_))
    ));
    assert_eq!(fs::read_dir(&empty).unwrap().count(), 1);

    // A symlink to a plain folder is still refused by content, whatever its name.
    let link = dir.path().join("docs.vault");
    symlink(&docs, &link).unwrap();
    fs::remove_dir(docs.join(VAULT_FILE_NAME)).unwrap();
    fs::remove_file(docs.join("backups")).unwrap();
    assert!(matches!(
        SyncedVault::repair_package_at(&link),
        Err(SyncError::NoVault(_))
    ));
    assert_eq!(fs::read_dir(&docs).unwrap().count(), 0, "nothing created");
}

/// A package whose real folder lacks the extension (`X.vault` -> `/data/X`, or a CLI path
/// without `.vault`): `repair_package_at` accepts it through a `.vault` link, and the
/// in-session `repair_package` always works.
#[test]
fn l33_repair_accepts_a_package_reached_through_a_vault_link_or_session() {
    let (dir, path, v) = setup();
    drop(v);
    let real = dir.path().join("data-X");
    fs::rename(&path, &real).unwrap();
    let link = dir.path().join("X.vault");
    symlink(&real, &link).unwrap();

    // A session on the extension-less folder repairs without the name rule.
    let mut s = SyncedVault::open(&real, DEV, Arc::new(NoopHooks)).unwrap();
    s.unlock(&pw()).unwrap();
    fs::remove_file(bin(&real)).unwrap();
    fs::create_dir(bin(&real)).unwrap();
    let moved = s.repair_package().unwrap();
    assert_eq!(moved.len(), 1, "{moved:?}");
    s.save().unwrap();

    // Without a session: the bare folder (no `.vault` anywhere) is refused, the link accepted.
    let lock = real.join(".lock");
    let _ = fs::remove_file(&lock);
    fs::create_dir(&lock).unwrap();
    assert!(matches!(
        SyncedVault::repair_package_at(&real),
        Err(SyncError::NoVault(_))
    ));
    assert!(lock.is_dir());
    let moved = SyncedVault::repair_package_at(&link).unwrap();
    assert_eq!(moved.len(), 1, "{moved:?}");
    assert_eq!(moved[0].parent().unwrap(), fs::canonicalize(&real).unwrap());
    assert!(
        fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    s.save().unwrap();
}

/// L-34: a genuine older Unsaved copy replayed under a newer name never covers newer state.
#[test]
fn l34_replayed_old_unsaved_copy_does_not_cover() {
    let (_dir, path, mut v) = setup();
    fs::write(
        bin(&path),
        with_version(&fs::read(bin(&path)).unwrap(), u16::MAX),
    )
    .unwrap();
    insert(&mut v, "b");
    let _ = v.save();
    let old = preserved(v.lock());
    v.unlock(&pw()).unwrap();
    insert(&mut v, "c");
    let replay = home(&v).join("test-2099-01-01T00-00-00Z-unsaved.vault.bin");
    fs::rename(&old, &replay).unwrap();
    let new = preserved(v.lock());
    assert_ne!(new, replay);
    assert_eq!(unsaved_in(&home(&v)).len(), 2);
}
