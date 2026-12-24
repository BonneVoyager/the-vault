//! Key epochs between two Macs at format 5 (03 §5 "Key epoch"): a stale file or copy meets a
//! rotated Mac, and both Macs end on the later key with every item. The cases across format
//! versions (a key rotated at 4 meeting a copy upgraded to 5, `StaleKeyEpoch`) went with
//! formats 1 to 4.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use tempfile::TempDir;
use vault_core::{Item, KdfParams, LockedVault, SecretString, UnlockedVault, Uuid};
use vault_sync::{BackupKind, LockOutcome, NoopHooks, SyncEvent, SyncedVault, VAULT_FILE_NAME};

const DEV_A: Uuid = Uuid::from_u128(0xA);
const DEV_B: Uuid = Uuid::from_u128(0xB);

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

fn add(v: &mut SyncedVault, title: &str) {
    edit(v, title);
    v.save().unwrap();
}

/// An item added and not saved.
fn edit(v: &mut SyncedVault, title: &str) {
    let t = now();
    v.edit(|vault| vault.insert(Item::new(title, Uuid::nil(), t), t))
        .unwrap();
}

/// The fake provider: `from`'s `vault.bin` replaces `to_pkg`'s and `to` reconciles now.
fn deliver(from: &Path, to_pkg: &Path, to: &mut SyncedVault) {
    let tmp = to_pkg.join(".delivery.tmp");
    fs::copy(bin(from), &tmp).unwrap();
    fs::rename(&tmp, bin(to_pkg)).unwrap();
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

fn mismatch(e: &SyncEvent) -> bool {
    matches!(e, SyncEvent::KeyMismatch | SyncEvent::KeyRotatedOnDisk)
}

/// Saved, then locked with nothing to keep and no Unsaved copy anywhere.
fn assert_clean(v: &mut SyncedVault) {
    v.save().unwrap();
    assert!(!v.is_dirty());
    let unsaved = |v: &SyncedVault| {
        v.backups()
            .unwrap()
            .iter()
            .any(|b| b.kind == BackupKind::Unsaved)
    };
    assert!(!unsaved(v));
    assert!(matches!(v.lock(), LockOutcome::Clean));
    assert!(!unsaved(v));
}

const ALL: [&str; 3] = ["A1", "A2", "B1"];

/// Two Macs sharing a file created at 5 that holds "A1" (package 4e: nothing below 5).
fn two_macs_at_5() -> (TempDir, PathBuf, SyncedVault, PathBuf, SyncedVault) {
    let dir = tempfile::tempdir().unwrap();
    let empty = UnlockedVault::create(&pw(), KdfParams::for_tests(), DEV_A).serialize();
    let (pa, mut a) = mac(&dir, "a", DEV_A, &empty);
    add(&mut a, "A1");
    assert_eq!(on_disk(&pa), (5, 0));
    let shared = fs::read(bin(&pa)).unwrap();
    let (pb, b) = mac(&dir, "b", DEV_B, &shared);
    (dir, pa, a, pb, b)
}

fn rotate(v: &mut SyncedVault, title: &str) {
    v.edit(|u| u.rotate_vault_key(&pw(), now()))
        .unwrap()
        .unwrap();
    add(v, title);
}

/// Sibling at 5 of R1 (package 4e; R2 at 5 is
/// `watch::key_rotation_elsewhere_reports_rotation_and_reverify_merges`): B's file on the key
/// before A's rotation ((5, 0)) replaces the rotated Mac's ((5, 1)). Re-entering the password merges both on the rotated key; the
/// rotation stands after a fresh unlock, and B takes A's file the ordinary way.
#[test]
fn r1_stale_file_over_a_rotated_mac_ends_merged_on_the_rotated_key_at_5() {
    let (_dir, pa, mut a, pb, mut b) = two_macs_at_5();
    rotate(&mut a, "A2");
    add(&mut b, "B1");
    assert_eq!((on_disk(&pa), on_disk(&pb)), ((5, 1), (5, 0)));
    let rotated = tag(&a);
    let events = a.subscribe();
    deliver(&pb, &pa, &mut a);
    assert!(events.try_iter().any(|e| mismatch(&e)));
    a.unlock(&pw()).unwrap();
    assert_eq!(titles(&a), ALL);
    assert_eq!(session(&a), (5, 1));
    assert_eq!(tag(&a), rotated);
    assert_clean(&mut a);
    assert_eq!(on_disk(&pa), (5, 1));
    a.unlock(&pw()).unwrap();
    assert_eq!(
        (titles(&a), tag(&a)),
        (ALL.map(String::from).to_vec(), rotated)
    );

    deliver(&pa, &pb, &mut b);
    b.unlock(&pw()).unwrap();
    assert_eq!(
        (titles(&b), tag(&b), session(&b)),
        (titles(&a), rotated, (5, 1))
    );
    assert_clean(&mut b);
}

/// Sibling at 5 (package 4e) of the equal-epochs test at 4 and of the half of W-a where the
/// Mac that rotated earlier receives the later file: B rotated first; A changed its password with a rotation
/// later. Equal epochs, two keys: B re-enters A's new password, the later stamp wins, and
/// both Macs end on A's key and password with every item.
#[test]
fn equal_epochs_end_on_the_later_change_at_5() {
    let (_dir, pa, mut a, pb, mut b) = two_macs_at_5();
    rotate(&mut b, "B1");
    later();
    a.edit(|v| v.change_password_and_rotate(&pw(), &pw2(), KdfParams::for_tests(), now()))
        .unwrap()
        .unwrap();
    add(&mut a, "A2");
    let a_key = tag(&a);
    deliver(&pa, &pb, &mut b);
    b.unlock(&pw2()).unwrap();
    assert_eq!(
        (titles(&b), session(&b), tag(&b)),
        (ALL.map(String::from).to_vec(), (5, 1), a_key)
    );
    b.save().unwrap();
    deliver(&pb, &pa, &mut a);
    assert_eq!(
        (titles(&a), session(&a), tag(&a)),
        (titles(&b), (5, 1), a_key)
    );
    assert_clean(&mut a);
    assert_clean(&mut b);
    let mut fresh = SyncedVault::open(&pa, Uuid::from_u128(0xC), Arc::new(NoopHooks)).unwrap();
    assert!(fresh.unlock(&pw()).is_err());
    fresh.unlock(&pw2()).unwrap();
}

/// Stamps a millisecond apart could tie after an upgrade's stamp + 1: keep changes apart.
fn later() {
    std::thread::sleep(std::time::Duration::from_millis(20));
}

/// Sibling at 5 (package 4e) of C1 and of the half of W-a where the Mac holding the later
/// change receives the other file. A changed its password with a rotation ((5, 1), pw2, "A2")
/// after B, on the old password, either kept the old key ((5, 0)) or rotated EARLIER
/// ((5, 1)). B's file reaches A first, A holding a pending edit "A3". At one version the
/// file's password, entered once, merges them: A's key and pw2 win (the higher epoch, or the
/// later change at equal epochs), every item kept, a clean save, only pw2 opens the file.
#[test]
fn one_entry_ends_on_a_password_change_with_rotation_at_5() {
    for b_rotates in [false, true] {
        let (_dir, pa, mut a, pb, mut b) = two_macs_at_5();
        if b_rotates {
            rotate(&mut b, "B1");
        } else {
            add(&mut b, "B1");
        }
        later();
        a.edit(|v| v.change_password_and_rotate(&pw(), &pw2(), KdfParams::for_tests(), now()))
            .unwrap()
            .unwrap();
        add(&mut a, "A2");
        let a_key = tag(&a);
        deliver(&pb, &pa, &mut a);
        edit(&mut a, "A3");
        a.unlock(&pw()).unwrap();
        let all = vec!["A1".to_owned(), "A2".into(), "A3".into(), "B1".into()];
        assert_eq!(
            (titles(&a), session(&a), tag(&a)),
            (all.clone(), (5, 1), a_key),
            "B rotates: {b_rotates}"
        );
        assert_clean(&mut a);
        assert_eq!(on_disk(&pa), (5, 1), "B rotates: {b_rotates}");
        let mut fresh = SyncedVault::open(&pa, Uuid::from_u128(0xC), Arc::new(NoopHooks)).unwrap();
        assert!(fresh.unlock(&pw()).is_err(), "B rotates: {b_rotates}");
        fresh.unlock(&pw2()).unwrap();
        assert_eq!((titles(&fresh), tag(&fresh)), (all, a_key));
    }
}

/// Sibling at 5 (package 4e) of the W-a conflict-copy test at 4: both Macs rotate at 5
/// (equal epochs), in either order; the copy of either file absorbed by the other Mac ends
/// on the LATER rotation's key. Security review 2026-12-23 M-13: the copy is under another
/// key either way, so the plain unlock offers it in every case (listed as replacing the key
/// only when it holds the later rotation) and the explicit step merges it.
#[test]
fn conflict_copy_ends_on_the_later_rotation_at_5() {
    for (b_later, into_a) in [(true, true), (true, false), (false, true), (false, false)] {
        let case = (b_later, into_a);
        let (_dir, pa, mut a, pb, mut b) = two_macs_at_5();
        if b_later {
            rotate(&mut a, "A2");
            later();
            rotate(&mut b, "B1");
        } else {
            rotate(&mut b, "B1");
            later();
            rotate(&mut a, "A2");
        }
        let winner = if b_later { tag(&b) } else { tag(&a) };
        let (pkg, from, v) = if into_a {
            (&pa, &pb, &mut a)
        } else {
            (&pb, &pa, &mut b)
        };
        let (own, own_session) = (tag(v), session(v));
        assert!(matches!(v.lock(), LockOutcome::Clean));
        let copy = pkg.join("vault 2.bin");
        fs::copy(bin(from), pkg.join(".copy.tmp")).unwrap();
        fs::rename(pkg.join(".copy.tmp"), &copy).unwrap();
        v.simulate_signal_overflow_for_tests();
        while v.poll() > 0 {}
        v.unlock(&pw()).unwrap();
        let replaces = winner != own;
        assert!(copy.exists(), "{case:?}: merged at a plain unlock");
        assert_eq!(v.key_offers(), vec![copy.clone()], "{case:?}");
        let replacing = if replaces { vec![copy.clone()] } else { vec![] };
        assert_eq!(v.key_offers_replacing_key(), replacing, "{case:?}");
        assert_eq!((tag(v), session(v)), (own, own_session), "{case:?}");
        assert!(!v.is_dirty(), "{case:?}");
        let done = v.accept_key_from_copies(&pw()).unwrap();
        assert_eq!(
            (done.key_changed, done.merged),
            (replaces, 1),
            "{case:?}: {done:?}"
        );
        assert!(!copy.exists(), "{case:?}: not absorbed");
        assert_eq!(
            (titles(v), session(v), tag(v)),
            (ALL.map(String::from).to_vec(), (5, 1), winner),
            "{case:?}"
        );
        assert!(!v.is_dirty(), "{case:?}");
        assert_eq!(on_disk(pkg), (5, 1), "{case:?}");
    }
}

/// 03 §8 `disk_key_epoch()`: the header `key_epoch` of `vault.bin` as last read or written,
/// not the session's: a rotation in memory leaves it until the save writes it, and during a
/// key mismatch it is the epoch of the file the session's key does not open.
#[test]
fn disk_key_epoch_is_the_epoch_of_the_file_last_read_or_written() {
    let (_dir, pa, mut a, pb, mut b) = two_macs_at_5();
    assert_eq!((a.disk_key_epoch(), b.disk_key_epoch()), (0, 0));
    a.edit(|u| u.rotate_vault_key(&pw(), now()))
        .unwrap()
        .unwrap();
    assert_eq!(
        (session(&a).1, a.disk_key_epoch()),
        (1, 0),
        "not written yet"
    );
    add(&mut a, "A2");
    assert_eq!((on_disk(&pa).1, a.disk_key_epoch()), (1, 1), "written");
    let events = b.subscribe();
    deliver(&pa, &pb, &mut b);
    assert!(events.try_iter().any(|e| mismatch(&e)));
    assert_eq!(
        (session(&b).1, b.disk_key_epoch()),
        (0, 1),
        "read, not opened"
    );
}
