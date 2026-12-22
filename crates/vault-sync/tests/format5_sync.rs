//! vault-sync at format 5 (format 5 package 5, slice 2): conflicted copies under another
//! format version or key, absorbed with the password entered at unlock (03 §6, §5 "Key
//! epoch"); the blobs a package merge copies follow the merged vault (03 §6 step 4);
//! restore across versions (03 §4) and the version of the backups vault-sync writes.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tempfile::TempDir;
use vault_core::attachment::blob_file_name;
use vault_core::{
    Item, KdfParams, LockedVault, RestoreSource, SecretString, UnlockedVault, Uuid, VaultError,
};
use vault_sync::{
    BackupKind, LockOutcome, NoopHooks, RestoreMode, RestoreOutcome, SyncError, SyncEvent,
    SyncedVault, VAULT_FILE_NAME,
};

const V4_EMPTY: &[u8] = include_bytes!("../../vault-core/tests/fixtures/v4-empty.vault");
const DEV_A: Uuid = Uuid::from_u128(0xA);
const DEV_B: Uuid = Uuid::from_u128(0xB);
const NOW: u64 = 1_700_000_000_000;
const DEADLINE: Duration = Duration::from_secs(20);

/// The fixture's password.
fn pw() -> SecretString {
    SecretString::new("correct horse battery staple".to_owned())
}

fn pw2() -> SecretString {
    SecretString::new("a different password".to_owned())
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

fn bin(pkg: &Path) -> PathBuf {
    pkg.join(VAULT_FILE_NAME)
}

/// One Mac on its own copy of a vault file, unlocked and watching.
fn mac(dir: &TempDir, side: &str, dev: Uuid, file: &[u8]) -> (PathBuf, SyncedVault) {
    let pkg = dir.path().join(side).join("test.vault");
    fs::create_dir_all(pkg.join("attachments")).unwrap();
    fs::write(bin(&pkg), file).unwrap();
    let mut v = SyncedVault::open(&pkg, dev, Arc::new(NoopHooks)).unwrap();
    v.set_backups_dir(Some(dir.path().join(format!("local-{side}"))));
    v.unlock(&pw()).unwrap();
    v.start_watching().unwrap();
    (pkg, v)
}

/// Two Macs sharing a version 4 file that holds "A1".
fn two_macs() -> (TempDir, PathBuf, SyncedVault, PathBuf, SyncedVault) {
    let dir = tempfile::tempdir().unwrap();
    let (pa, mut a) = mac(&dir, "a", DEV_A, V4_EMPTY);
    add(&mut a, "A1");
    let shared = fs::read(bin(&pa)).unwrap();
    let (pb, b) = mac(&dir, "b", DEV_B, &shared);
    (dir, pa, a, pb, b)
}

fn add(v: &mut SyncedVault, title: &str) -> Uuid {
    let t = now();
    let id = v
        .edit(|vault| vault.insert(Item::new(title, Uuid::nil(), t), t))
        .unwrap();
    v.save().unwrap();
    id
}

/// `from`'s `vault.bin` arrives in `to_pkg` as the iCloud per-file copy `vault 2.bin`.
fn plant_copy(from: &Path, to_pkg: &Path) -> PathBuf {
    let copy = to_pkg.join("vault 2.bin");
    let tmp = to_pkg.join(".copy.tmp");
    fs::copy(bin(from), &tmp).unwrap();
    fs::rename(&tmp, &copy).unwrap();
    copy
}

/// Every pending watcher event handled now.
fn settle(v: &mut SyncedVault) {
    v.simulate_signal_overflow_for_tests();
    while v.poll() > 0 {}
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

fn strings(t: &[&str]) -> Vec<String> {
    t.iter().map(|s| (*s).to_owned()).collect()
}

fn version_of(bytes: &[u8]) -> u16 {
    LockedVault::parse(bytes).unwrap().header().format_version
}

/// (format version, key epoch) of the file on disk.
fn on_disk(pkg: &Path) -> (u16, u64) {
    let h = LockedVault::parse(&fs::read(bin(pkg)).unwrap())
        .unwrap()
        .header()
        .clone();
    (h.format_version, h.key_epoch)
}

/// (format version, key epoch) of the session.
fn session(v: &SyncedVault) -> (u16, u64) {
    let h = v.vault().unwrap().header();
    (h.format_version, h.key_epoch)
}

fn tag(v: &SyncedVault) -> [u8; 32] {
    v.vault().unwrap().local_state_tag()
}

fn errors(events: &crossbeam_channel::Receiver<SyncEvent>) -> usize {
    events
        .try_iter()
        .filter(|e| matches!(e, SyncEvent::Error(_)))
        .count()
}

/// A rotates at 4 ((4, 1), "A2"); B, stale, upgrades and saves at 5 ((5, 0), "B1").
fn rotated_and_stale_upgrade() -> (TempDir, PathBuf, SyncedVault, PathBuf, SyncedVault) {
    let (dir, pa, mut a, pb, mut b) = two_macs();
    a.edit(|v| v.rotate_vault_key(&pw(), now()))
        .unwrap()
        .unwrap();
    add(&mut a, "A2");
    assert_eq!(on_disk(&pa), (4, 1));
    b.edit(|v| v.upgrade_format(&pw(), now())).unwrap().unwrap();
    add(&mut b, "B1");
    assert_eq!(on_disk(&pb), (5, 0));
    (dir, pa, a, pb, b)
}

const ALL: [&str; 3] = ["A1", "A2", "B1"];

// ---- Conflicted copies under another version or key ------------------------------------

/// A format 4 copy on our key, absorbed by a session at 5: merged and deleted as before the
/// bump, the session stays at 5.
#[test]
fn format_4_copy_on_our_key_is_absorbed_at_5() {
    let (_dir, pa, mut a, pb, mut b) = two_macs();
    b.edit(|v| v.upgrade_format(&pw(), now())).unwrap().unwrap();
    add(&mut b, "B1");
    add(&mut a, "A2");
    let events = b.subscribe();
    let copy = plant_copy(&pa, &pb);
    settle(&mut b);
    assert!(!copy.exists(), "the absorbed copy is deleted");
    assert_eq!((titles(&b), session(&b)), (strings(&ALL), (5, 0)));
    assert_eq!(errors(&events), 0);
    assert_eq!(on_disk(&pb), (5, 0));
    assert!(!b.is_dirty());
}

/// A format 5 copy absorbed by a session at 4: the session takes version 5.
#[test]
fn format_5_copy_is_absorbed_by_a_session_at_4() {
    let (_dir, pa, mut a, pb, mut b) = two_macs();
    b.edit(|v| v.upgrade_format(&pw(), now())).unwrap().unwrap();
    add(&mut b, "B1");
    add(&mut a, "A2");
    let events = a.subscribe();
    let copy = plant_copy(&pb, &pa);
    settle(&mut a);
    assert!(!copy.exists());
    assert_eq!((titles(&a), session(&a)), (strings(&ALL), (5, 0)));
    assert_eq!(errors(&events), 0);
    assert_eq!(on_disk(&pa), (5, 0));
}

/// A stale upgrade ((5, 0), old key) arrives as a conflicted copy while the rotated Mac
/// ((4, 1)) is locked. The password unlock opens it with the password just typed, upgrades
/// the session and merges: every item, on the rotated key at 5, the copy deleted.
#[test]
fn stale_upgrade_copy_is_absorbed_at_password_unlock() {
    let (_dir, pa, mut a, pb, _b) = rotated_and_stale_upgrade();
    let rotated = tag(&a);
    let snap = a.backup_now().unwrap();
    assert_eq!(version_of(&fs::read(&snap).unwrap()), 4);
    assert!(matches!(a.lock(), LockOutcome::Clean));
    let copy = plant_copy(&pb, &pa);
    settle(&mut a); // queued: no key while locked
    assert!(copy.exists());
    let events = a.subscribe();
    a.unlock(&pw()).unwrap();
    assert!(!copy.exists(), "the merged copy is deleted");
    assert_eq!(
        (titles(&a), session(&a), tag(&a)),
        (strings(&ALL), (5, 1), rotated)
    );
    assert_eq!(errors(&events), 0);
    assert_eq!(on_disk(&pa), (5, 1));
    assert!(!a.is_dirty());

    // Backups follow the session's version: an Unsaved copy now is at 5.
    add(&mut a, "A3");
    let t = now();
    a.edit(|v| v.insert(Item::new("A4", Uuid::nil(), t), t))
        .unwrap();
    let LockOutcome::Snapshotted(unsaved) = a.lock() else {
        panic!("unsaved edit not kept");
    };
    assert_eq!(version_of(&fs::read(&unsaved).unwrap()), 5);

    // The format 4 backup written before the in-memory upgrade still restores, at 5.
    a.unlock(&pw()).unwrap();
    let outcome = a.restore_from(&snap, &pw()).unwrap();
    assert!(
        matches!(
            outcome,
            RestoreOutcome::Restamped {
                saved: true,
                other_key: false,
                ..
            }
        ),
        "{outcome:?}"
    );
    assert_eq!(
        (session(&a), on_disk(&pa), tag(&a)),
        ((5, 1), (5, 1), rotated)
    );
    let held = titles(&a);
    assert!(held.contains(&"A1".to_owned()) && held.contains(&"A2".to_owned()));
}

/// The same copy when the typed password does not open it (it was changed on the stale Mac):
/// kept in place, reported once, the session untouched; neither a later event nor a later
/// unlock reports the same bytes again.
#[test]
fn stale_upgrade_copy_under_another_password_is_kept_and_reported_once() {
    let (_dir, pa, mut a, pb, mut b) = rotated_and_stale_upgrade();
    b.edit(|v| v.change_password(&pw(), &pw2(), KdfParams::for_tests(), now()))
        .unwrap()
        .unwrap();
    b.save().unwrap();
    let rotated = tag(&a);
    assert!(matches!(a.lock(), LockOutcome::Clean));
    let copy = plant_copy(&pb, &pa);
    settle(&mut a);
    let events = a.subscribe();
    a.unlock(&pw()).unwrap();
    assert!(copy.exists());
    assert_eq!(errors(&events), 1);
    assert_eq!(
        (titles(&a), session(&a), tag(&a)),
        (strings(&["A1", "A2"]), (4, 1), rotated)
    );
    assert!(!a.is_dirty());
    settle(&mut a);
    assert!(matches!(a.lock(), LockOutcome::Clean));
    a.unlock(&pw()).unwrap();
    assert_eq!(errors(&events), 0, "the same bytes were reported again");
    assert!(copy.exists());
    assert_eq!(on_disk(&pa), (4, 1));
}

/// R1's shape as a conflicted copy: the stale upgrade lands beside the rotated session while
/// it is unlocked. Our key does not open it and the watcher has no password: kept and
/// reported once (not on every event). The next password unlock absorbs it.
#[test]
fn r1_as_a_conflict_copy_waits_for_the_next_password_unlock() {
    let (_dir, pa, mut a, pb, _b) = rotated_and_stale_upgrade();
    let rotated = tag(&a);
    let events = a.subscribe();
    let copy = plant_copy(&pb, &pa);
    settle(&mut a);
    settle(&mut a);
    assert_eq!(errors(&events), 1);
    assert!(copy.exists());
    assert_eq!(session(&a), (4, 1));
    assert!(matches!(a.lock(), LockOutcome::Clean));
    a.unlock(&pw()).unwrap();
    assert!(!copy.exists());
    assert_eq!(
        (titles(&a), session(&a), tag(&a)),
        (strings(&ALL), (5, 1), rotated)
    );
    assert_eq!(errors(&events), 0);
    assert_eq!(on_disk(&pa), (5, 1));
}

// ---- Blobs a package merge copies --------------------------------------------------------

const PAYLOAD: &[u8] = b"attachment bytes, format 5";

fn blob(pkg: &Path, id: Uuid) -> PathBuf {
    pkg.join("attachments").join(blob_file_name(id))
}

fn refs(v: &UnlockedVault) -> BTreeSet<Uuid> {
    v.items_including_deleted()
        .flat_map(|i| i.attachments.iter().map(|r| r.id))
        .collect()
}

/// The title at one stamp on both sides, so the canonical bytes can decide a later tie
/// against the device id.
fn retitle(v: &mut SyncedVault, item: Uuid, title: &str) {
    v.edit(|u| u.update(item, NOW + 20, |i| i.title = title.to_owned()))
        .unwrap()
        .unwrap();
}

fn attach(v: &mut SyncedVault, item: Uuid, at: u64) -> Uuid {
    v.add_attachment(item, "x.bin", PAYLOAD, PAYLOAD.len() as u64, at)
        .unwrap()
}

/// At 5 the blobs a package merge copies are exactly the merged vault's references that we
/// lacked: item I1 gains a different attachment on each side (both kept), item I2 is
/// deleted on both sides at ONE stamp after each side attached a different file. There the
/// format 4 rule (greater device id: the package's, DEV_B) and the format 5 rule (no device
/// id; canonical bytes, so random attachment ids decide) can differ. Repeated until our
/// tombstone wins at least once: the frozen format 4 prediction then published the
/// package's blob of the losing tombstone.
#[test]
fn package_merge_copies_the_blobs_the_merged_vault_references() {
    let ours_won = (0..16).any(|_| tombstone_tie_case());
    assert!(ours_won, "our tombstone never won the tie in 16 runs");
}

/// One run of the case above; whether our tombstone's attachment list won.
fn tombstone_tie_case() -> bool {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("test.vault");
    let mut a = SyncedVault::create(
        &path,
        &pw(),
        KdfParams::for_tests(),
        DEV_A,
        Arc::new(NoopHooks),
    )
    .unwrap();
    assert_eq!(a.vault().unwrap().header().format_version, 5);
    let i1 = a
        .edit(|u| u.insert(Item::new("one", Uuid::nil(), NOW), NOW))
        .unwrap();
    let i2 = a
        .edit(|u| u.insert(Item::new("two", Uuid::nil(), NOW), NOW))
        .unwrap();
    attach(&mut a, i1, NOW + 1);
    let shared = attach(&mut a, i2, NOW + 1);
    a.save().unwrap();

    let staging = dir.path().join("staging");
    fs::create_dir_all(staging.join("attachments")).unwrap();
    fs::copy(bin(&path), bin(&staging)).unwrap();
    for id in a.vault().unwrap().attachment_ids().collect::<Vec<_>>() {
        fs::copy(blob(&path, id), blob(&staging, id)).unwrap();
    }
    let gone = NOW + 100;
    let (b_new, e) = {
        let mut b = SyncedVault::open(&staging, DEV_B, Arc::new(NoopHooks)).unwrap();
        b.unlock(&pw()).unwrap();
        let ids = (attach(&mut b, i1, NOW + 10), attach(&mut b, i2, NOW + 10));
        retitle(&mut b, i2, "two (a)");
        b.edit(|u| u.delete(i2, gone)).unwrap().unwrap();
        b.save().unwrap();
        ids
    };
    let d = attach(&mut a, i2, NOW + 10);
    retitle(&mut a, i2, "two (z)");
    a.edit(|u| u.delete(i2, gone)).unwrap().unwrap();
    a.save().unwrap();
    let ours = |v: &SyncedVault| v.vault().unwrap().get(i2).unwrap().modified_at;
    assert_eq!(ours(&a), gone, "both tombstones at one stamp");

    // What the frozen format 4 rule (the former prediction) makes of the tie.
    let theirs = open_bytes(&fs::read(bin(&staging)).unwrap());
    let frozen = vault_core::merge::merge_items(
        a.vault().unwrap().get(i2).unwrap(),
        theirs.get(i2).unwrap(),
    );
    let frozen_has_e = frozen.attachments.iter().any(|r| r.id == e);
    let conflict = dir.path().join("test 2.vault");
    fs::rename(&staging, &conflict).unwrap();
    a.start_watching().unwrap();
    let start = Instant::now();
    while conflict.exists() && start.elapsed() < DEADLINE {
        a.poll();
        thread::sleep(Duration::from_millis(25));
    }
    assert!(!conflict.exists(), "package not absorbed");

    let merged = refs(a.vault().unwrap());
    assert!(merged.contains(&b_new), "I1 keeps both attachments");
    for id in &merged {
        assert!(blob(&path, *id).exists(), "a merged reference has no blob");
    }
    // The package-only blobs: published exactly when the merged vault references them.
    for id in [b_new, e] {
        assert_eq!(blob(&path, id).exists(), merged.contains(&id), "{id}");
    }
    let tomb: BTreeSet<Uuid> = a
        .vault()
        .unwrap()
        .get(i2)
        .unwrap()
        .attachments
        .iter()
        .map(|r| r.id)
        .collect();
    assert!(tomb.contains(&shared));
    assert_ne!(
        tomb.contains(&d),
        tomb.contains(&e),
        "one tombstone's copy wins: {tomb:?}"
    );
    a.stop_watching();
    let ours_won = tomb.contains(&d);
    if ours_won {
        assert!(
            frozen_has_e,
            "the format 4 rule picks the greater device id"
        );
    }
    ours_won
}

// ---- Restore across versions -------------------------------------------------------------

/// (id, title, deleted) of every item, tombstones included.
fn content(v: &UnlockedVault) -> Vec<(Uuid, String, bool)> {
    let mut c: Vec<_> = v
        .items_including_deleted()
        .map(|i| (i.id, i.title.clone(), i.deleted_at.is_some()))
        .collect();
    c.sort();
    c
}

fn open_bytes(bytes: &[u8]) -> UnlockedVault {
    LockedVault::parse(bytes).unwrap().unlock(&pw()).unwrap()
}

/// A session at 4 with a format 4 snapshot of ["A1"], then "A1" renamed, "A2" added, and
/// the session upgraded to 5 and saved.
fn upgraded_after_a_v4_backup() -> (TempDir, PathBuf, SyncedVault, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let (pa, mut a) = mac(&dir, "a", DEV_A, V4_EMPTY);
    let a1 = add(&mut a, "A1");
    let snap = a.backup_now().unwrap();
    assert_eq!(version_of(&fs::read(&snap).unwrap()), 4);
    let t = now() + 5;
    a.edit(|v| v.update(a1, t, |item| item.title = "A1 renamed".to_owned()))
        .unwrap()
        .unwrap();
    add(&mut a, "A2");
    a.edit(|v| v.upgrade_format(&pw(), now())).unwrap().unwrap();
    a.save().unwrap();
    assert_eq!(on_disk(&pa), (5, 0));
    (dir, pa, a, snap)
}

/// What vault-core's restore gives for this file and backup (stamps aside).
fn core_restore(file: &[u8], backup: &Path) -> Vec<(Uuid, String, bool)> {
    let mut current = open_bytes(file);
    let backup = open_bytes(&fs::read(backup).unwrap());
    current
        .restore_content_from(&backup, RestoreSource::SameKey, now())
        .unwrap();
    content(&current)
}

/// A format 4 backup restored into a session at 5, unlocked and from locked: version 5
/// stays on disk and the items are vault-core's restore of that file.
#[test]
fn format_4_backup_restores_into_a_session_at_5() {
    for from_locked in [false, true] {
        let (_dir, pa, mut a, snap) = upgraded_after_a_v4_backup();
        let expected = core_restore(&fs::read(bin(&pa)).unwrap(), &snap);
        if from_locked {
            assert!(matches!(a.lock(), LockOutcome::Clean));
        }
        let outcome = a.restore_from(&snap, &pw()).unwrap();
        assert!(
            matches!(outcome, RestoreOutcome::Restamped { saved: true, .. }),
            "{outcome:?}"
        );
        assert_eq!((session(&a), on_disk(&pa)), ((5, 0), (5, 0)));
        assert_eq!(
            content(a.vault().unwrap()),
            expected,
            "locked: {from_locked}"
        );
        assert_eq!(content(&open_bytes(&fs::read(bin(&pa)).unwrap())), expected);
        assert!(titles(&a).contains(&"A1".to_owned()));
    }
}

/// A format 5 backup into a session at 4 is refused with core's error and changes nothing:
/// not the file, not the session, not the backups folder; a locked session stays locked.
#[test]
fn format_5_backup_into_a_session_at_4_is_refused() {
    for from_locked in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let (pa, mut a) = mac(&dir, "a", DEV_A, V4_EMPTY);
        add(&mut a, "A1");
        let (pb, mut b) = mac(&dir, "b", DEV_B, &fs::read(bin(&pa)).unwrap());
        b.edit(|v| v.upgrade_format(&pw(), now())).unwrap().unwrap();
        add(&mut b, "B1");
        let made = b.backup_now().unwrap();
        assert_eq!(version_of(&fs::read(&made).unwrap()), 5);
        let local = a.backups_vault_dir().unwrap();
        fs::create_dir_all(&local).unwrap();
        let snap = local.join(made.file_name().unwrap());
        fs::copy(&made, &snap).unwrap();
        drop((b, pb));

        let disk = fs::read(bin(&pa)).unwrap();
        let listed = |a: &SyncedVault| -> Vec<PathBuf> {
            let mut l: Vec<_> = fs::read_dir(a.backups_vault_dir().unwrap())
                .unwrap()
                .map(|e| e.unwrap().path())
                .collect();
            l.sort();
            l
        };
        let before = listed(&a);
        if from_locked {
            assert!(matches!(a.lock(), LockOutcome::Clean));
        }
        let err = a.restore_from(&snap, &pw()).unwrap_err();
        assert!(
            matches!(err, SyncError::Vault(VaultError::UnsupportedVersion(5))),
            "{err:?}"
        );
        assert_eq!(err.to_string(), "unsupported vault format version 5");
        assert_eq!(fs::read(bin(&pa)).unwrap(), disk);
        assert_eq!(listed(&a), before);
        if from_locked {
            assert!(a.vault().is_none(), "the session was locked again");
            a.unlock(&pw()).unwrap();
        }
        assert_eq!((titles(&a), session(&a)), (strings(&["A1"]), (4, 0)));
        assert!(!a.is_dirty());
        assert!(
            a.backups()
                .unwrap()
                .iter()
                .all(|b| b.kind == BackupKind::Snapshot)
        );
    }
}

// ---- Review fixes ------------------------------------------------------------------------

fn chmod(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

/// Review N2: a package whose blob copy failed (our `attachments/` not writable) is kept, its
/// merge stays in memory and is saved; once the fault clears it is looked at again after the
/// next unlock without any new event for it, and absorbed with its blob.
#[test]
fn package_whose_blob_copy_failed_is_retried_after_the_next_unlock() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("test.vault");
    let mut a = SyncedVault::create(
        &path,
        &pw(),
        KdfParams::for_tests(),
        DEV_A,
        Arc::new(NoopHooks),
    )
    .unwrap();
    a.set_backups_dir(Some(dir.path().join("local")));
    add(&mut a, "A1");
    let staging = dir.path().join("staging");
    fs::create_dir_all(staging.join("attachments")).unwrap();
    fs::copy(bin(&path), bin(&staging)).unwrap();
    let blob_id = {
        let mut b = SyncedVault::open(&staging, DEV_B, Arc::new(NoopHooks)).unwrap();
        b.unlock(&pw()).unwrap();
        let item = add(&mut b, "B1");
        let id = attach(&mut b, item, now());
        b.save().unwrap();
        id
    };
    let conflict = dir.path().join("test 2.vault");
    fs::rename(&staging, &conflict).unwrap();
    fs::create_dir_all(path.join("attachments")).unwrap();
    chmod(&path.join("attachments"), 0o500);
    let events = a.subscribe();
    a.start_watching().unwrap();
    settle(&mut a);
    chmod(&path.join("attachments"), 0o700);
    assert!(errors(&events) >= 1);
    assert!(conflict.exists(), "kept while its blob is not copied");
    assert!(!blob(&path, blob_id).exists());
    assert_eq!(
        titles(&a),
        strings(&["A1", "B1"]),
        "the merge stays in memory"
    );
    a.save().unwrap();
    assert!(!a.is_dirty());
    // No rescan here (`settle` would queue every sibling again): only what is queued.
    while a.poll() > 0 {}
    assert!(conflict.exists(), "no event: not looked at yet");
    assert!(matches!(a.lock(), LockOutcome::Clean));
    a.unlock(&pw()).unwrap();
    while a.poll() > 0 {}
    assert!(!conflict.exists(), "absorbed once the fault cleared");
    assert!(blob(&path, blob_id).exists());
    assert_eq!(titles(&a), strings(&["A1", "B1"]));
    assert!(!a.is_dirty());
    assert_eq!(errors(&events), 0);
}

/// Mutant M08: a session at 4 absorbing a copy that adds nothing (a stale upgrade of the
/// file before our rotation) is upgraded by the merge and must still be written: the disk
/// ends at (5, epoch 1) and the copy is gone.
#[test]
fn session_at_4_absorbing_a_copy_that_adds_nothing_is_saved_at_5() {
    let (_dir, pa, mut a, pb, mut b) = two_macs();
    a.edit(|v| v.rotate_vault_key(&pw(), now()))
        .unwrap()
        .unwrap();
    add(&mut a, "A2");
    b.edit(|v| v.upgrade_format(&pw(), now())).unwrap().unwrap();
    b.save().unwrap();
    let rotated = tag(&a);
    assert!(matches!(a.lock(), LockOutcome::Clean));
    let copy = plant_copy(&pb, &pa);
    settle(&mut a);
    a.unlock(&pw()).unwrap();
    assert!(!copy.exists());
    assert_eq!(
        (titles(&a), session(&a), tag(&a)),
        (strings(&["A1", "A2"]), (5, 1), rotated)
    );
    assert_eq!(on_disk(&pa), (5, 1));
    assert!(!a.is_dirty());
}

/// Mutant M14: a verbatim restore (the file does not open with the password, opt-in mode)
/// is an unlock: a conflicted copy queued while locked that only the password opens (it is
/// under another key) is judged by it. Retargeted 2026-12-22 (owner decision on review W-b):
/// this copy holds a rotated key whose header wins, so the restore, like a plain unlock,
/// offers it (left in place, key unchanged) and the explicit step absorbs it.
#[test]
fn verbatim_restore_absorbs_a_copy_only_the_password_opens() {
    let dir = tempfile::tempdir().unwrap();
    let (pa, mut a) = mac(&dir, "a", DEV_A, V4_EMPTY);
    add(&mut a, "A1");
    let snap = a.backup_now().unwrap();
    let rekeyed = {
        let mut c = open_bytes(&fs::read(bin(&pa)).unwrap());
        c.rotate_vault_key(&pw(), now()).unwrap();
        let t = now();
        c.insert(Item::new("C1", Uuid::nil(), t), t);
        c.serialize()
    };
    let other_password = {
        let mut f = open_bytes(&fs::read(bin(&pa)).unwrap());
        f.change_password(&pw(), &pw2(), KdfParams::for_tests(), now())
            .unwrap();
        f.serialize()
    };
    assert!(matches!(a.lock(), LockOutcome::Clean));
    let copy = pa.join("vault 2.bin");
    fs::write(pa.join(".copy.tmp"), &rekeyed).unwrap();
    fs::rename(pa.join(".copy.tmp"), &copy).unwrap();
    fs::write(pa.join(".file.tmp"), &other_password).unwrap();
    fs::rename(pa.join(".file.tmp"), bin(&pa)).unwrap();
    settle(&mut a);
    let outcome = a
        .restore_from_with(&snap, &pw(), RestoreMode::ReplaceUnopenable)
        .unwrap();
    assert!(matches!(outcome, RestoreOutcome::Replaced), "{outcome:?}");
    let restored = tag(&a);
    assert!(copy.exists(), "merged at the restore");
    assert_eq!(
        fs::read(&copy).unwrap(),
        rekeyed,
        "the offered copy was changed"
    );
    assert_eq!((a.key_offers(), tag(&a)), (vec![copy.clone()], restored));
    assert_eq!(titles(&a), strings(&["A1"]));
    assert!(a.accept_key_from_copies(&pw()).unwrap().key_changed);
    assert!(!copy.exists(), "the copy was not absorbed");
    assert_eq!(titles(&a), strings(&["A1", "C1"]));
    assert!(!a.is_dirty());
}

fn key_changes(events: &crossbeam_channel::Receiver<SyncEvent>) -> usize {
    events
        .try_iter()
        .filter(|e| *e == SyncEvent::KeyChangedByConflictCopy)
        .count()
}

/// Review W-b, the honest case: the stale upgrade's session ((5, 0)) finds the rotated Mac's
/// file ((4, 1)) as a conflicted copy at its password unlock. The copy's header wins (higher
/// epoch). Retargeted 2026-12-22 (owner decision on review W-b, "ask instead"): the plain
/// unlock offers the copy (event once) and keeps its key; the explicit step with the
/// password takes it: `KeyChangedByConflictCopy` exactly once, the session is coherent
/// (every item, (5, 1), the rotated key, what a fresh unlock of the file gives) and the save
/// is clean. Before, the unlock itself took the key.
#[test]
fn key_taken_from_a_conflict_copy_is_reported_once() {
    let (_dir, pa, a, pb, mut b) = rotated_and_stale_upgrade();
    let rotated = tag(&a);
    drop(a);
    let own = tag(&b);
    assert!(matches!(b.lock(), LockOutcome::Clean));
    let copy = plant_copy(&pa, &pb);
    settle(&mut b);
    let events = b.subscribe();
    b.unlock(&pw()).unwrap();
    let seen: Vec<SyncEvent> = events.try_iter().collect();
    assert_eq!(seen, [SyncEvent::KeyOfferedByConflictCopy(copy.clone())]);
    assert_eq!(tag(&b), own);
    assert_eq!(b.key_offers(), vec![copy.clone()]);
    let done = b.accept_key_from_copies(&pw()).unwrap();
    assert_eq!(
        (
            done.tried,
            done.merged,
            done.key_changed,
            done.still_offered
        ),
        (1, 1, true, 0)
    );
    assert_eq!(key_changes(&events), 1);
    assert!(!copy.exists());
    assert_eq!(
        (titles(&b), session(&b), tag(&b)),
        (strings(&ALL), (5, 1), rotated)
    );
    assert!(!b.is_dirty());
    assert_eq!(on_disk(&pb), (5, 1));
    settle(&mut b);
    assert_eq!(key_changes(&events), 0, "reported again");
    assert!(matches!(b.lock(), LockOutcome::Clean));
    b.unlock(&pw()).unwrap();
    assert_eq!((titles(&b), tag(&b)), (strings(&ALL), rotated));
    assert_eq!(key_changes(&events), 0);
}

/// No `KeyChangedByConflictCopy` when the key stays: a copy on our key, and a copy under
/// another key whose header loses the merge (the stale upgrade beside the rotated session).
#[test]
fn no_key_event_when_the_session_keeps_its_key() {
    let (_dir, pa, mut a, pb, mut b) = two_macs();
    b.edit(|v| v.upgrade_format(&pw(), now())).unwrap().unwrap();
    add(&mut b, "B1");
    let events = a.subscribe();
    let copy = plant_copy(&pb, &pa);
    settle(&mut a);
    assert!(!copy.exists());
    assert_eq!(key_changes(&events), 0);

    let (_dir, pa, mut a, pb, _b) = rotated_and_stale_upgrade();
    let rotated = tag(&a);
    assert!(matches!(a.lock(), LockOutcome::Clean));
    let copy = plant_copy(&pb, &pa);
    settle(&mut a);
    let events = a.subscribe();
    a.unlock(&pw()).unwrap();
    assert!(!copy.exists());
    assert_eq!(tag(&a), rotated);
    assert_eq!(key_changes(&events), 0);
}

/// Format 5 package 6: a copy our key cannot open, reported while unlocked, is tried again
/// with the password re-entered to resolve a key mismatch (before, only the next password
/// unlock from locked tried it). B changed its password with a rotation; its earlier file
/// lands beside A as a copy, then its later file replaces A's primary.
#[test]
fn re_entered_password_retries_a_copy_reported_as_unmergeable() {
    let (_dir, pa, mut a, pb, mut b) = two_macs();
    b.edit(|v| v.change_password_and_rotate(&pw(), &pw2(), KdfParams::for_tests(), now()))
        .unwrap()
        .unwrap();
    add(&mut b, "B1");
    let events = a.subscribe();
    let copy = plant_copy(&pb, &pa);
    settle(&mut a);
    assert_eq!(errors(&events), 1, "reported once");
    assert!(copy.exists());
    // B's later file replaces A's primary.
    add(&mut b, "B2");
    let tmp = pa.join(".delivery.tmp");
    fs::copy(bin(&pb), &tmp).unwrap();
    fs::rename(&tmp, bin(&pa)).unwrap();
    settle(&mut a);
    assert!(a.save().is_err(), "key mismatch");
    a.unlock(&pw2()).unwrap();
    assert!(
        !copy.exists(),
        "the copy was tried with the password and absorbed"
    );
    assert_eq!(titles(&a), strings(&["A1", "B1", "B2"]));
    assert_eq!(errors(&events), 0);
}

/// B's later file (pw2) replaces A's primary after `copies` of B's earlier one landed
/// beside A, each reported as unmergeable; returns the copies.
fn copies_then_delivery(
    pa: &Path,
    a: &mut SyncedVault,
    pb: &Path,
    b: &mut SyncedVault,
    copies: usize,
    rotate_again: bool,
) -> Vec<PathBuf> {
    b.edit(|v| v.change_password_and_rotate(&pw(), &pw2(), KdfParams::for_tests(), now()))
        .unwrap()
        .unwrap();
    add(b, "B1");
    let planted: Vec<PathBuf> = (2..2 + copies)
        .map(|n| {
            let copy = pa.join(format!("vault {n}.bin"));
            fs::copy(bin(pb), &copy).unwrap();
            copy
        })
        .collect();
    settle(a);
    assert!(planted.iter().all(|c| c.exists()));
    if rotate_again {
        b.edit(|v| v.rotate_vault_key(&pw2(), now()))
            .unwrap()
            .unwrap();
    }
    add(b, "B2");
    let tmp = pa.join(".delivery.tmp");
    fs::copy(bin(pb), &tmp).unwrap();
    fs::rename(&tmp, bin(pa)).unwrap();
    settle(a);
    assert!(a.save().is_err(), "key mismatch");
    planted
}

/// Review W3: the retry at a re-entry takes at most one poll's worth of copies (8); the
/// rest wait for the next poll.
#[test]
fn re_entry_retries_at_most_one_polls_worth_of_copies() {
    let (_dir, pa, mut a, pb, mut b) = two_macs();
    let copies = copies_then_delivery(&pa, &mut a, &pb, &mut b, 9, false);
    a.unlock(&pw2()).unwrap();
    let left = copies.iter().filter(|c| c.exists()).count();
    assert_eq!(left, 1, "8 of 9 tried at the entry");
}

/// Review W3: the retry hands the typed password to the copy: here B rotated again after
/// the copy was written, so the key A adopts at the entry does not open the copy; only the
/// password does.
#[test]
fn re_entry_retries_a_copy_only_the_password_opens() {
    let (_dir, pa, mut a, pb, mut b) = two_macs();
    let copies = copies_then_delivery(&pa, &mut a, &pb, &mut b, 1, true);
    a.unlock(&pw2()).unwrap();
    assert_eq!(on_disk(&pa).1, 2, "B's second key adopted");
    assert!(!copies[0].exists(), "opened with the password and absorbed");
    assert_eq!(titles(&a), strings(&["A1", "B1", "B2"]));
}
