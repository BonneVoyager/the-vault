//! Removal of formats 1 to 4, package 7b: a vault file labelled 1 to 4 is a file in a previous
//! format this build no longer reads (03 §3, package 6). As the main file it is never
//! overwritten, renamed, deleted, healed from the session or replaced by a restore (with or
//! without the "replace an unopenable file" opt-in), and never judged as damage: saving is
//! blocked (`SaveBlocked::OlderVersion`, reported once), the session runs on in memory, a lock
//! keeps unsaved edits aside, and the block lifts when a valid format 5 file of this vault is
//! back. In the backups folder it takes no part (no slot, never pruned, covers nothing, does
//! not count for the hourly rule); as a conflicted copy or sibling it is reported unreadable
//! once per content and left in place.
//!
//! Each case runs on a format 5 file relabelled below 5 and, where it adds something, on two
//! committed format 5 files of another vault relabelled 4 and 1 (the label is judged first;
//! until 2026-12-23 the genuine `v4-basic` and `v1-basic`, deleted that day).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crossbeam_channel::Receiver;
use tempfile::TempDir;
use vault_core::{
    Item, KdfParams, LockedVault, SecretString, SecretVec, UnlockedVault, Uuid, VaultError,
};
use vault_sync::{
    BackupKind, LockOutcome, NoopHooks, ResealControl, RestoreMode, SaveBlocked, SyncError,
    SyncEvent, SyncedVault, VAULT_FILE_NAME,
};

/// Two committed format 5 files of another vault, relabelled 4 and 1 where they are used.
const V5_FROM_V4_BASIC: &[u8] =
    include_bytes!("../../vault-core/tests/fixtures/v5-from-v4-basic.vault");
const V5_FROM_V1_BASIC: &[u8] =
    include_bytes!("../../vault-core/tests/fixtures/v5-from-v1-basic.vault");

const DEV_A: Uuid = Uuid::from_u128(0xA);
const DEV_B: Uuid = Uuid::from_u128(0xB);

fn pw() -> SecretString {
    SecretString::new("correct horse battery staple".to_owned())
}

fn kek() -> SecretVec<u8> {
    SecretVec::new(vec![7u8; 32])
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

fn bin(pkg: &Path) -> PathBuf {
    pkg.join(VAULT_FILE_NAME)
}

fn label(bytes: &[u8]) -> u16 {
    u16::from_be_bytes([bytes[4], bytes[5]])
}

fn relabel(bytes: &[u8], v: u16) -> Vec<u8> {
    let mut b = bytes.to_vec();
    b[4..6].copy_from_slice(&v.to_be_bytes());
    b
}

/// Write `bytes` over `path` as a sync client does (tmp + rename).
fn plant(path: &Path, bytes: &[u8]) {
    let tmp = path.with_file_name(".planting.tmp");
    fs::write(&tmp, bytes).unwrap();
    fs::rename(&tmp, path).unwrap();
}

fn insert(v: &mut SyncedVault, title: &str) {
    let t = now_ms();
    v.edit(|vault| vault.insert(Item::new(title, Uuid::nil(), t), t))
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

fn disk_titles(pkg: &Path) -> Vec<String> {
    titles_of(
        &LockedVault::parse(&fs::read(bin(pkg)).unwrap())
            .unwrap()
            .unlock(&pw())
            .unwrap(),
    )
}

fn events(rx: &Receiver<SyncEvent>) -> Vec<SyncEvent> {
    rx.try_iter().collect()
}

/// `r` is the save block `want`.
fn refused<T: std::fmt::Debug>(r: Result<T, SyncError>, want: SaveBlocked, what: &str) {
    assert!(
        matches!(&r, Err(SyncError::SaveBlocked(b)) if *b == want),
        "{what}: {r:?}"
    );
}

/// No event in `seen` treats the file as damage or a failure.
fn no_damage(seen: &[SyncEvent], what: &str) {
    assert!(
        !seen.iter().any(|e| matches!(
            e,
            SyncEvent::CorruptOnDisk
                | SyncEvent::Error(_)
                | SyncEvent::KeyMismatch
                | SyncEvent::ForeignVault
        )),
        "{what}: {seen:?}"
    );
}

/// Every regular file under `root` with its bytes; the package's `.lock` is left out (a
/// read lock may create it).
fn tree(root: &Path) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
    fn walk(at: &Path, out: &mut BTreeMap<PathBuf, Option<Vec<u8>>>) {
        let Ok(rd) = fs::read_dir(at) else {
            return;
        };
        for e in rd {
            let p = e.unwrap().path();
            if p.file_name().is_some_and(|n| n == ".lock") {
                continue;
            }
            if fs::symlink_metadata(&p).unwrap().is_dir() {
                out.insert(p.clone(), None);
                walk(&p, out);
            } else {
                out.insert(p.clone(), Some(fs::read(&p).unwrap()));
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, &mut out);
    out
}

/// `<dir>/test.vault` holding "mail" (with a Touch ID slot when `enclave`), saved, with a
/// snapshot of that state in `<dir>/local`. Returns the slot id.
fn setup(enclave: bool) -> (TempDir, PathBuf, SyncedVault, Option<Uuid>) {
    let dir = tempfile::tempdir().unwrap();
    let pkg = dir.path().join("test.vault");
    let mut v = SyncedVault::create(
        &pkg,
        &pw(),
        KdfParams::for_tests(),
        DEV_A,
        Arc::new(NoopHooks),
    )
    .unwrap();
    v.set_backups_dir(Some(dir.path().join("local")));
    insert(&mut v, "mail");
    let slot = enclave.then(|| v.edit(|u| u.add_enclave_slot(&kek(), now_ms())).unwrap());
    v.save().unwrap();
    (dir, pkg, v, slot)
}

/// What each case plants: (name, bytes, label).
fn older_files(valid: &[u8]) -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("relabelled 4", relabel(valid, 4)),
        ("relabelled 1", relabel(valid, 1)),
        (
            "v5-from-v4-basic relabelled 4",
            relabel(V5_FROM_V4_BASIC, 4),
        ),
        (
            "v5-from-v1-basic relabelled 1",
            relabel(V5_FROM_V1_BASIC, 1),
        ),
    ]
}

fn unsaved(v: &SyncedVault) -> Vec<PathBuf> {
    v.backups()
        .unwrap()
        .into_iter()
        .filter(|b| b.kind == BackupKind::Unsaved)
        .map(|b| b.path)
        .collect()
}

// ---- fresh process ----

/// A fresh process cannot open the package at all: `UnsupportedVersion(label)`, and nothing
/// in the package changes.
#[test]
fn fresh_open_reports_the_label_and_writes_nothing() {
    let (dir, pkg, v, _) = setup(false);
    let valid = fs::read(bin(&pkg)).unwrap();
    drop(v);
    for (what, older) in older_files(&valid) {
        plant(&bin(&pkg), &older);
        let before = tree(dir.path());
        match SyncedVault::open(&pkg, DEV_B, Arc::new(NoopHooks)) {
            Err(SyncError::Vault(VaultError::UnsupportedVersion(v))) => {
                assert_eq!(v, label(&older), "{what}");
                assert!(vault_sync::is_older_format(v), "{what}");
            }
            other => panic!("{what}: {:?}", other.map(|_| ())),
        }
        assert_eq!(tree(dir.path()), before, "{what}");
    }
}

// ---- an open handle sees the file turn older ----

/// Watcher: the block is reported once per label, never as damage, the session keeps its
/// unsaved edit, nothing is written; a valid file of this vault lifts it and the edit is
/// saved. The files of another vault are blocked by their label, not as a foreign
/// vault.
#[test]
fn watcher_blocks_once_per_label_and_lifts_on_a_valid_file() {
    let (dir, pkg, mut v, _) = setup(false);
    let valid = fs::read(bin(&pkg)).unwrap();
    v.start_watching().unwrap();
    insert(&mut v, "unsaved edit");
    let rx = v.subscribe();
    let blocks = |rx: &Receiver<SyncEvent>, what: &str| {
        let seen = events(rx);
        no_damage(&seen, what);
        seen.into_iter()
            .filter(|e| matches!(e, SyncEvent::SaveBlocked(_)))
            .collect::<Vec<_>>()
    };
    // Each file of another vault follows a relabelled file with the same label: no second
    // report for it.
    let files = older_files(&valid);
    for (what, older) in [&files[0], &files[2], &files[1], &files[3]] {
        let what = *what;
        let want = SaveBlocked::OlderVersion(label(older));
        let new_label = v.save_blocked() != Some(want);
        plant(&bin(&pkg), older);
        if new_label {
            let deadline = Instant::now() + Duration::from_secs(20);
            while v.save_blocked() != Some(want) {
                assert!(Instant::now() < deadline, "{what}: never seen");
                v.poll();
                thread::sleep(Duration::from_millis(20));
            }
            assert_eq!(blocks(&rx, what), [SyncEvent::SaveBlocked(want)], "{what}");
        } else {
            // Past the debounce: the watcher has read it (or the save below does).
            let until = Instant::now() + Duration::from_millis(1500);
            while Instant::now() < until {
                v.poll();
                thread::sleep(Duration::from_millis(20));
            }
            assert_eq!(blocks(&rx, what), [], "{what}: same label, no new report");
        }
        assert!(v.is_dirty(), "{what}");
        assert_eq!(titles(&v), ["mail", "unsaved edit"], "{what}");
        let before = tree(dir.path());
        refused(v.save(), want, what);
        // An explicit save that is refused says so again (as for a newer file).
        assert_eq!(blocks(&rx, what), [SyncEvent::SaveBlocked(want)], "{what}");
        assert_eq!(fs::read(bin(&pkg)).unwrap(), *older, "{what}");
        assert_eq!(tree(dir.path()), before, "{what}");
    }
    // A valid file of this vault returns: the block lifts, the edit is written.
    plant(&bin(&pkg), &valid);
    let deadline = Instant::now() + Duration::from_secs(20);
    while v.save_blocked().is_some() {
        assert!(Instant::now() < deadline, "the valid file was never seen");
        v.poll();
        thread::sleep(Duration::from_millis(20));
    }
    v.save().unwrap();
    assert_eq!(disk_titles(&pkg), ["mail", "unsaved edit"]);
}

/// Without a watcher, the save's own read finds the file: refused with its label, nothing
/// written, once per label; the same for every older file.
#[test]
fn explicit_save_is_refused_for_every_older_file() {
    for older_at in 0..4 {
        let (dir, pkg, mut v, _) = setup(false);
        let valid = fs::read(bin(&pkg)).unwrap();
        let (what, older) = older_files(&valid).swap_remove(older_at);
        plant(&bin(&pkg), &older);
        let rx = v.subscribe();
        insert(&mut v, "edit");
        let before = tree(dir.path());
        let want = SaveBlocked::OlderVersion(label(&older));
        refused(v.save(), want, what);
        refused(v.save(), want, what);
        assert_eq!(tree(dir.path()), before, "{what}");
        let seen = events(&rx);
        no_damage(&seen, what);
        assert_eq!(
            seen.iter()
                .filter(|e| **e == SyncEvent::SaveBlocked(want))
                .count(),
            2,
            "{what}: once when seen, once for the repeated save: {seen:?}"
        );
    }
}

// ---- lock, unlock, Touch ID ----

/// Lock keeps the edit aside (an Unsaved copy, never the older file); a password unlock and a
/// Touch ID unlock both open the last good copy with the block standing; a wrong password is
/// still wrong; nothing is ever written to the package.
#[test]
fn lock_password_and_touch_id_unlock_under_an_older_file() {
    let (dir, pkg, mut v, slot) = setup(true);
    let slot = slot.unwrap();
    let valid = fs::read(bin(&pkg)).unwrap();
    let older = relabel(&valid, 4);
    plant(&bin(&pkg), &older);
    let rx = v.subscribe();
    let pkg_before = tree(&pkg);

    insert(&mut v, "edit");
    assert!(matches!(v.save(), Err(SyncError::SaveBlocked(_))));
    let LockOutcome::Snapshotted(kept) = v.lock() else {
        panic!("the edit was not kept");
    };
    assert!(unsaved(&v).contains(&kept));
    assert_ne!(fs::read(&kept).unwrap(), older);
    let copy = LockedVault::parse(&fs::read(&kept).unwrap())
        .unwrap()
        .unlock(&pw())
        .unwrap();
    assert_eq!(titles_of(&copy), ["edit", "mail"]);

    v.unlock_with_kek(slot, &kek()).unwrap();
    assert_eq!(v.save_blocked(), Some(SaveBlocked::OlderVersion(4)));
    assert_eq!(titles(&v), ["mail"], "the last good copy");
    insert(&mut v, "after touch id");
    assert!(matches!(v.save(), Err(SyncError::SaveBlocked(_))));
    let _ = v.lock();
    assert!(matches!(
        v.unlock(&SecretString::new("wrong".to_owned())),
        Err(SyncError::Vault(VaultError::WrongPassword))
    ));
    v.unlock(&pw()).unwrap();
    assert_eq!(v.save_blocked(), Some(SaveBlocked::OlderVersion(4)));
    assert!(!v.is_dirty(), "nothing to heal");
    no_damage(&events(&rx), "lock/unlock");
    assert_eq!(tree(&pkg), pkg_before);
    assert!(dir.path().join("local").exists());
}

/// A handle opened at 5 that never unlocked, the file then relabelled: the unlock opens the
/// copy read at open, blocked; nothing is written.
#[test]
fn first_unlock_after_the_file_turned_older() {
    let (_dir, pkg, v, _) = setup(false);
    drop(v);
    let mut fresh = SyncedVault::open(&pkg, DEV_B, Arc::new(NoopHooks)).unwrap();
    let older = relabel(&fs::read(bin(&pkg)).unwrap(), 3);
    plant(&bin(&pkg), &older);
    let before = tree(&pkg);
    fresh.unlock(&pw()).unwrap();
    assert_eq!(fresh.save_blocked(), Some(SaveBlocked::OlderVersion(3)));
    insert(&mut fresh, "x");
    assert!(matches!(fresh.save(), Err(SyncError::SaveBlocked(_))));
    assert_eq!(tree(&pkg), before);
}

// ---- restore ----

/// Every restore path refuses over an older main file, before anything of it is copied:
/// unlocked or locked (the unlock card), with or without the opt-in to replace an
/// unopenable file. The file stays byte for byte; no backup holds its bytes; a restore begun
/// locked leaves the session locked.
#[test]
fn every_restore_path_refuses_over_an_older_file() {
    for locked in [false, true] {
        for mode in [RestoreMode::KeepUnopenable, RestoreMode::ReplaceUnopenable] {
            for older_at in [0, 2] {
                let (dir, pkg, mut v, _) = setup(false);
                let backup = v.backup_now().unwrap();
                let valid = fs::read(bin(&pkg)).unwrap();
                let (what, older) = older_files(&valid).swap_remove(older_at);
                plant(&bin(&pkg), &older);
                if locked {
                    let _ = v.lock();
                }
                let before = tree(&pkg);
                let r = v.restore_from_with(&backup, &pw(), mode);
                let case = format!("{what} locked={locked} {mode:?}");
                refused(r, SaveBlocked::OlderVersion(label(&older)), &case);
                assert_eq!(tree(&pkg), before, "{case}");
                assert_eq!(v.vault().is_none(), locked, "{case}");
                for b in v.backups().unwrap() {
                    assert_ne!(fs::read(&b.path).unwrap(), older, "{case}");
                }
                assert!(dir.path().join("local").exists());
            }
        }
    }
}

/// A backup labelled 4 cannot be restored from (it cannot be read): refused before anything
/// is written, in every mode, locked or not.
#[test]
fn an_older_backup_is_never_restored() {
    let (dir, pkg, mut v, _) = setup(false);
    let snap = v.backup_now().unwrap();
    let older = relabel(&fs::read(&snap).unwrap(), 4);
    fs::write(&snap, &older).unwrap();
    for locked in [false, true] {
        if locked {
            let _ = v.lock();
        }
        for mode in [RestoreMode::KeepUnopenable, RestoreMode::ReplaceUnopenable] {
            let before = tree(dir.path());
            let r = v.restore_from_with(&snap, &pw(), mode);
            assert!(
                matches!(r, Err(SyncError::Vault(VaultError::UnsupportedVersion(4)))),
                "locked={locked} {mode:?}: {r:?}"
            );
            assert_eq!(tree(dir.path()), before, "locked={locked} {mode:?}");
        }
    }
    assert_eq!(disk_titles(&pkg), ["mail"]);
}

// ---- security operations ----

/// A password change, a key rotation (with an attachment, so blobs would be re-sealed) and a
/// Touch ID enrolment while the main file is older: each refused, nothing in the package
/// changes (no blob left behind by the rotation either).
#[test]
fn password_change_rotation_and_touch_id_write_nothing() {
    let (_dir, pkg, mut v, _) = setup(false);
    let item = v.vault().unwrap().items().next().unwrap().id;
    let data = b"attached bytes";
    v.add_attachment(item, "a.txt", &data[..], data.len() as u64, now_ms())
        .unwrap();
    v.save().unwrap();
    let older = relabel(&fs::read(bin(&pkg)).unwrap(), 4);
    plant(&bin(&pkg), &older);
    let blocked = SaveBlocked::OlderVersion(4);

    // Not yet seen (no watcher, clean session): the rotation finds it at its own reads.
    let before = tree(&pkg);
    let new = SecretString::new("a new password".to_owned());
    let r = v.rotate_key(
        &pw(),
        Some(&new),
        Some(KdfParams::for_tests()),
        now_ms(),
        &mut |_| ResealControl::Continue,
    );
    refused(r, blocked, "rotation");
    assert_eq!(tree(&pkg), before, "rotation");
    let r = v.rotate_key(&pw(), None, None, now_ms(), &mut |_| {
        ResealControl::Continue
    });
    refused(r, blocked, "rotation, same password");
    assert_eq!(tree(&pkg), before, "rotation, same password");

    v.edit(|u| u.change_password(&pw(), &new, KdfParams::for_tests(), now_ms()))
        .unwrap()
        .unwrap();
    refused(v.save(), blocked, "password change");
    assert_eq!(tree(&pkg), before, "password change");

    v.edit(|u| u.add_enclave_slot(&kek(), now_ms())).unwrap();
    refused(v.save(), blocked, "touch id");
    assert_eq!(tree(&pkg), before, "touch id");
    assert_eq!(fs::read(bin(&pkg)).unwrap(), older);
}

// ---- backups ----

/// 03 §4 date names as vault-sync writes them.
fn named(dir: &Path, stamp: &str, unsaved: bool) -> PathBuf {
    let kind = if unsaved { "-unsaved" } else { "" };
    dir.join(format!("test-{stamp}{kind}.vault.bin"))
}

/// A vault created on 2019-01-01 (so planted past names are not "newer than their name"),
/// unlocked without the first snapshot.
fn setup_past() -> (TempDir, PathBuf, SyncedVault) {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let pkg = dir.path().join("test.vault");
    fs::create_dir(&pkg).unwrap();
    fs::set_permissions(&pkg, fs::Permissions::from_mode(0o700)).unwrap();
    let vault =
        UnlockedVault::create_with_created_at(&pw(), KdfParams::for_tests(), DEV_A, 1_546_300_800);
    fs::write(bin(&pkg), vault.serialize()).unwrap();
    let mut v = SyncedVault::open(&pkg, DEV_A, Arc::new(NoopHooks)).unwrap();
    v.set_backups_dir(Some(dir.path().join("local")));
    v.set_backup_enabled(false);
    v.unlock(&pw()).unwrap();
    v.set_backup_enabled(true);
    (dir, pkg, v)
}

/// Retention: snapshots labelled 4 (copies of this vault's own bytes) take no bucket slot and
/// are never deleted, also with the folder past the monthly cap at the smallest multiplier.
/// The pass is live: of two genuine snapshots in one month the older goes, and a newer
/// relabelled copy in that month does not displace the genuine keeper.
#[test]
fn retention_never_prunes_an_older_snapshot_and_gives_it_no_slot() {
    let (_dir, pkg, mut v) = setup_past();
    let b = v.backups_vault_dir().unwrap();
    fs::create_dir_all(&b).unwrap();
    let bytes = fs::read(bin(&pkg)).unwrap();
    let older = relabel(&bytes, 4);
    let (gone, keeper) = (
        named(&b, "2020-01-05T00-00-00Z", false),
        named(&b, "2020-01-20T00-00-00Z", false),
    );
    fs::write(&gone, &bytes).unwrap();
    fs::write(&keeper, &bytes).unwrap();
    let mut planted = vec![named(&b, "2020-01-25T00-00-00Z", false)];
    // One per month for four years: past a cap of 18 (36 x 0.5).
    for y in 2015..2019 {
        for m in 1..=12 {
            planted.push(named(&b, &format!("{y}-{m:02}-10T00-00-00Z"), false));
        }
    }
    for p in &planted {
        fs::write(p, &older).unwrap();
    }
    v.set_retention_multiplier(0.5);
    insert(&mut v, "a");
    v.save().unwrap();
    assert!(!gone.exists(), "retention ran");
    assert!(keeper.exists(), "a relabelled copy holds no slot");
    for p in &planted {
        assert_eq!(fs::read(p).unwrap(), older, "{}", p.display());
    }
    let listed = v.backups().unwrap();
    for p in &planted {
        let entry = listed.iter().find(|i| &i.path == p).unwrap();
        assert!(!entry.validated, "{}", p.display());
    }
    // Listed (unvalidated) after every validated entry.
    let first_unvalidated = listed.iter().position(|i| !i.validated).unwrap();
    assert!(listed[first_unvalidated..].iter().all(|i| !i.validated));
}

/// The hourly rule: a snapshot from minutes ago relabelled 4 does not count, so the next save
/// takes one (the same file left at 5 suppresses it). It stays byte for byte.
#[test]
fn an_older_snapshot_does_not_count_for_the_hourly_rule() {
    for relabelled in [false, true] {
        let (dir, pkg, v, _) = setup(false);
        let snap = v
            .backups()
            .unwrap()
            .into_iter()
            .find(|b| b.kind == BackupKind::Snapshot)
            .unwrap()
            .path;
        let bytes = fs::read(&snap).unwrap();
        let kept = if relabelled {
            relabel(&bytes, 4)
        } else {
            bytes
        };
        fs::write(&snap, &kept).unwrap();
        drop(v);
        let mut v = SyncedVault::open(&pkg, DEV_A, Arc::new(NoopHooks)).unwrap();
        v.set_backups_dir(Some(dir.path().join("local")));
        v.set_backup_enabled(false);
        v.unlock(&pw()).unwrap();
        v.set_backup_enabled(true);
        let rx = v.subscribe();
        insert(&mut v, "b");
        v.save().unwrap();
        let taken = events(&rx)
            .iter()
            .filter(|e| matches!(e, SyncEvent::BackupTaken(_)))
            .count();
        assert_eq!(taken, usize::from(relabelled), "relabelled={relabelled}");
        assert_eq!(fs::read(&snap).unwrap(), kept);
    }
}

/// The first snapshot at unlock: a folder holding only a relabelled copy holds no snapshot of
/// this vault, so the unlock takes one; the copy stays.
#[test]
fn an_older_snapshot_does_not_stop_the_first_snapshot_at_unlock() {
    let (dir, pkg, v, _) = setup(false);
    let snaps: Vec<PathBuf> = v.backups().unwrap().into_iter().map(|b| b.path).collect();
    assert_eq!(snaps.len(), 1);
    let older = relabel(&fs::read(&snaps[0]).unwrap(), 4);
    fs::write(&snaps[0], &older).unwrap();
    drop(v);
    let mut v = SyncedVault::open(&pkg, DEV_A, Arc::new(NoopHooks)).unwrap();
    v.set_backups_dir(Some(dir.path().join("local")));
    let rx = v.subscribe();
    v.unlock(&pw()).unwrap();
    assert!(
        events(&rx)
            .iter()
            .any(|e| matches!(e, SyncEvent::BackupTaken(_)))
    );
    assert_eq!(fs::read(&snaps[0]).unwrap(), older);
}

/// An Unsaved copy that holds every edit, relabelled 4, does not cover them: the lock writes
/// a new copy (the same file at 5 is reused). The relabelled copy stays.
#[test]
fn an_older_unsaved_copy_covers_nothing() {
    for relabelled in [false, true] {
        let (dir, pkg, mut v, _) = setup(false);
        insert(&mut v, "edit");
        let b = v.backups_vault_dir().unwrap();
        let covering = named(&b, "2026-01-01T00-00-00Z", true);
        let bytes = v.vault().unwrap().serialize();
        let planted = if relabelled {
            relabel(&bytes, 4)
        } else {
            bytes
        };
        fs::write(&covering, &planted).unwrap();
        // Saving is blocked so the lock must keep the edit somewhere.
        plant(&bin(&pkg), &relabel(&fs::read(bin(&pkg)).unwrap(), 4));
        let LockOutcome::Snapshotted(kept) = v.lock() else {
            panic!("not kept");
        };
        assert_eq!(kept != covering, relabelled, "relabelled={relabelled}");
        assert_eq!(fs::read(&covering).unwrap(), planted);
        let _ = dir;
    }
}

/// `delete_backup` is the user's own choice in Settings; a relabelled file in the folder is
/// not something the listing offers as a backup (unvalidated), and nothing else deletes it:
/// several saves, locks and unlocks later it is still there.
#[test]
fn nothing_but_the_user_deletes_an_older_snapshot() {
    let (_dir, _pkg, mut v, _) = setup(false);
    let b = v.backups_vault_dir().unwrap();
    let snap = named(&b, "2026-01-02T00-00-00Z", false);
    let bytes = fs::read(v.backup_now().unwrap()).unwrap();
    let older = relabel(&bytes, 4);
    fs::write(&snap, &older).unwrap();
    for i in 0..3 {
        insert(&mut v, &format!("e{i}"));
        v.save().unwrap();
        v.backup_now().unwrap();
        let _ = v.lock();
        v.unlock(&pw()).unwrap();
    }
    assert_eq!(fs::read(&snap).unwrap(), older);
    let entry = v
        .backups()
        .unwrap()
        .into_iter()
        .find(|i| i.path == snap)
        .unwrap();
    assert!(!entry.validated);
}

// ---- conflicted copies and siblings ----

fn settle(v: &mut SyncedVault) {
    v.simulate_signal_overflow_for_tests();
    while v.poll() > 0 {}
}

fn unreadable(seen: &[SyncEvent]) -> Vec<PathBuf> {
    seen.iter()
        .filter_map(|e| match e {
            SyncEvent::UnreadableConflict(p) => Some(p.clone()),
            _ => None,
        })
        .collect()
}

/// A conflicted copy inside the package (this vault, relabelled 4) and a sibling package
/// holding a file of another vault relabelled 4: each reported unreadable once per content,
/// left in place byte for byte, never merged, never deleted, never offered as a key;
/// unlocked, after a lock and a password unlock (which retries what needed a password), and
/// after saves.
/// Across a lock and an unlock they are reported again exactly as a damaged copy is (the
/// existing per-session rule; a damaged `vault 3.bin` is the control). New content
/// (relabelled 3) is reported again.
#[test]
fn older_conflict_copies_are_reported_once_and_left_alone() {
    let (dir, pkg, mut v, _) = setup(false);
    // Another Mac's later state of this vault, then relabelled: nothing of it can be read.
    let mut b = SyncedVault::open(&pkg, DEV_B, Arc::new(NoopHooks)).unwrap();
    b.unlock(&pw()).unwrap();
    insert(&mut b, "from b");
    let b_bytes = b.vault().unwrap().serialize();
    drop(b);
    let copy = pkg.join("vault 2.bin");
    let sibling = dir.path().join("test 2.vault");
    fs::create_dir(&sibling).unwrap();
    v.start_watching().unwrap();
    let rx = v.subscribe();
    let damaged = pkg.join("vault 3.bin");
    let mut garbage = relabel(&b_bytes, 5);
    let at = garbage.len() / 2;
    garbage.truncate(at);
    plant(&copy, &relabel(&b_bytes, 4));
    let other_vault = relabel(V5_FROM_V4_BASIC, 4);
    plant(&bin(&sibling), &other_vault);
    plant(&damaged, &garbage);
    settle(&mut v);
    let seen = events(&rx);
    let mut reported = unreadable(&seen);
    reported.sort();
    // A sibling is reported by its package folder.
    assert_eq!(
        reported,
        [sibling.clone(), copy.clone(), damaged.clone()],
        "{seen:?}"
    );
    assert!(
        !seen.iter().any(|e| matches!(
            e,
            SyncEvent::Merged(_)
                | SyncEvent::ConflictAbsorbed { .. }
                | SyncEvent::KeyOfferedByConflictCopy(_)
                | SyncEvent::CorruptOnDisk
        )),
        "{seen:?}"
    );
    let check = |v: &SyncedVault, what: &str| {
        assert_eq!(fs::read(&copy).unwrap(), relabel(&b_bytes, 4), "{what}");
        assert_eq!(fs::read(bin(&sibling)).unwrap(), other_vault, "{what}");
        assert!(v.key_offers().is_empty(), "{what}");
    };
    check(&v, "first pass");
    assert_eq!(titles(&v), ["mail"], "nothing merged");

    // Rescans and saves: no second report, nothing touched.
    settle(&mut v);
    insert(&mut v, "a edit");
    v.save().unwrap();
    settle(&mut v);
    let seen = events(&rx);
    assert!(unreadable(&seen).is_empty(), "{seen:?}");
    check(&v, "after a save");

    // A lock and a password unlock (which retries what needed a password): reported once
    // more for the new session (by design, `after_unlock`), still never read or touched.
    let _ = v.lock();
    settle(&mut v);
    v.unlock(&pw()).unwrap();
    settle(&mut v);
    settle(&mut v);
    let seen = events(&rx);
    let again = unreadable(&seen);
    let count = |p: &PathBuf| again.iter().filter(|r| *r == p).count();
    assert!(count(&damaged) >= 1, "{seen:?}");
    assert_eq!(count(&copy), count(&damaged), "{seen:?}");
    assert_eq!(count(&sibling), count(&damaged), "{seen:?}");
    settle(&mut v);
    assert!(unreadable(&events(&rx)).is_empty());
    assert!(
        !seen.iter().any(|e| matches!(
            e,
            SyncEvent::Merged(_)
                | SyncEvent::ConflictAbsorbed { .. }
                | SyncEvent::KeyOfferedByConflictCopy(_)
                | SyncEvent::CorruptOnDisk
        )),
        "{seen:?}"
    );
    check(&v, "after lock, unlock");
    assert_eq!(titles(&v), ["a edit", "mail"]);
    assert_eq!(disk_titles(&pkg), ["a edit", "mail"]);

    // New content at another label: reported again, once.
    plant(&copy, &relabel(&b_bytes, 3));
    settle(&mut v);
    settle(&mut v);
    assert_eq!(unreadable(&events(&rx)), std::slice::from_ref(&copy));
    assert_eq!(fs::read(&copy).unwrap(), relabel(&b_bytes, 3));
}

// ---- review 2026-12-23 W1, W2, I1 ----

/// `bytes` padded (sparsely) to one byte past the read cap, planted as a sync client does.
fn plant_oversized(path: &Path, bytes: &[u8]) {
    let tmp = path.with_file_name(".planting.tmp");
    fs::write(&tmp, bytes).unwrap();
    let f = fs::OpenOptions::new().write(true).open(&tmp).unwrap();
    f.set_len(vault_sync::MAX_VAULT_FILE_SIZE + 1).unwrap();
    fs::rename(&tmp, path).unwrap();
}

/// W1: the size cap does not override the label. A file labelled 4, 1 or 6 one byte past the
/// cap blocks saving as a normal-sized one does (block reported once, no damage, nothing
/// written) and every restore path refuses over it.
#[test]
fn an_oversized_file_keeps_its_label() {
    for v_label in [4u16, 1, 6] {
        let (_dir, pkg, mut v, _) = setup(false);
        let backup = v.backup_now().unwrap();
        let big = relabel(&fs::read(bin(&pkg)).unwrap(), v_label);
        plant_oversized(&bin(&pkg), &big);
        let on_disk = fs::read(bin(&pkg)).unwrap();
        let rx = v.subscribe();
        insert(&mut v, "edit");
        let want = SaveBlocked::for_version(v_label).unwrap();
        let what = format!("label {v_label}");
        refused(v.save(), want, &what);
        refused(v.save(), want, &what);
        let seen = events(&rx);
        no_damage(&seen, &what);
        let blocks = seen.iter().filter(|e| **e == SyncEvent::SaveBlocked(want));
        assert_eq!(blocks.count(), 2, "{what}: {seen:?}");
        for locked in [false, true] {
            if locked {
                let _ = v.lock();
            }
            for mode in [RestoreMode::KeepUnopenable, RestoreMode::ReplaceUnopenable] {
                let r = v.restore_from_with(&backup, &pw(), mode);
                refused(r, want, &format!("{what} locked={locked} {mode:?}"));
                if !locked {
                    assert_eq!(
                        titles(&v),
                        ["edit", "mail"],
                        "{what} {mode:?}: not restamped"
                    );
                }
            }
        }
        assert!(
            fs::read(bin(&pkg)).unwrap() == on_disk,
            "{what}: byte-identical"
        );
        no_damage(&events(&rx), &what);
    }
}

/// W1, the verbatim path: locked, the unlock card's restore (`ReplaceUnopenable`) of a backup
/// under an earlier password, which does not open the current copy, never replaces an
/// oversized older file.
#[test]
fn an_oversized_older_file_is_not_replaced_verbatim() {
    let (_dir, pkg, mut v, _) = setup(false);
    let backup = v.backup_now().unwrap();
    let new = SecretString::new("a new password".to_owned());
    v.edit(|u| u.change_password(&pw(), &new, KdfParams::for_tests(), now_ms()))
        .unwrap()
        .unwrap();
    v.save().unwrap();
    plant_oversized(&bin(&pkg), &relabel(&fs::read(bin(&pkg)).unwrap(), 4));
    let on_disk = fs::read(bin(&pkg)).unwrap();
    let _ = v.lock();
    let r = v.restore_from_with(&backup, &pw(), RestoreMode::ReplaceUnopenable);
    refused(r, SaveBlocked::OlderVersion(4), "verbatim");
    assert!(fs::read(bin(&pkg)).unwrap() == on_disk, "byte-identical");
}

/// W1, unchanged: past the cap, label 5 and a wrong magic are still damage (rewritten from
/// the session, `CorruptOnDisk`), never a save block.
#[test]
fn an_oversized_readable_label_or_wrong_magic_is_still_damage() {
    for (what, label_or_magic) in [("label 5", None), ("bad magic", Some(*b"XXXX"))] {
        let (_dir, pkg, mut v, _) = setup(false);
        let mut big = fs::read(bin(&pkg)).unwrap();
        if let Some(m) = label_or_magic {
            big[..4].copy_from_slice(&m);
        }
        plant_oversized(&bin(&pkg), &big);
        let rx = v.subscribe();
        insert(&mut v, "edit");
        v.save().unwrap();
        assert_eq!(v.save_blocked(), None, "{what}");
        assert!(events(&rx).contains(&SyncEvent::CorruptOnDisk), "{what}");
        assert_eq!(disk_titles(&pkg), ["edit", "mail"], "{what}: rewritten");
    }
}

/// Lock (clean: nothing kept) and unlock with the password, which reads the file: the
/// session is clean and save-blocked with `want`.
fn relock_clean(v: &mut SyncedVault, want: SaveBlocked) {
    assert!(matches!(v.lock(), LockOutcome::Clean));
    v.unlock(&pw()).unwrap();
    assert_eq!(v.save_blocked(), Some(want));
    assert!(!v.is_dirty());
}

/// W2: no blob is written while the main file is a version this build does not read; the
/// package and the session's item stay as they were.
#[test]
fn no_attachment_blob_under_a_version_block() {
    for v_label in [4u16, 6] {
        let (_dir, pkg, mut v, _) = setup(false);
        let item = v.vault().unwrap().items().next().unwrap().id;
        plant(&bin(&pkg), &relabel(&fs::read(bin(&pkg)).unwrap(), v_label));
        let want = SaveBlocked::for_version(v_label).unwrap();
        relock_clean(&mut v, want);
        let before = tree(&pkg);
        let data = [0x41u8; 64];
        let r = v.add_attachment(item, "a.txt", &data[..], 64, now_ms());
        refused(r, want, &format!("label {v_label}"));
        assert_eq!(tree(&pkg), before, "label {v_label}: no blob");
        assert_eq!(v.vault().unwrap().attachment_ids().count(), 0);
        assert!(!v.is_dirty());
    }
}

/// I1: a clean session (no edit) locked under the block still keeps its state aside as an
/// Unsaved copy: the file on disk is not this session's saved state.
#[test]
fn a_clean_session_locked_under_an_older_file_is_kept_aside() {
    let (_dir, pkg, mut v, _) = setup(false);
    let older = relabel(&fs::read(bin(&pkg)).unwrap(), 4);
    plant(&bin(&pkg), &older);
    relock_clean(&mut v, SaveBlocked::OlderVersion(4));
    let LockOutcome::Snapshotted(kept) = v.lock() else {
        panic!("a clean session under the block is kept aside");
    };
    assert_eq!(unsaved(&v), [kept]);
    assert_eq!(fs::read(bin(&pkg)).unwrap(), older);
}
