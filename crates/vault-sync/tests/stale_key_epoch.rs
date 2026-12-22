//! A key rotated at format 4 meets a stale copy upgraded to 5 (format 5 package 5, security
//! review W1, 03 §5 "Key epoch"). vault-core refuses that merge (`StaleKeyEpoch`); vault-sync
//! upgrades the vault at the older version in memory with the password just entered and
//! merges once more, so both Macs end on the rotated key with every item, as before format 5.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use tempfile::TempDir;
use vault_core::{Item, KdfParams, LockedVault, SecretString, Uuid};
use vault_sync::{
    BackupKind, LockOutcome, NoopHooks, SyncError, SyncEvent, SyncedVault, VAULT_FILE_NAME,
};

const V4_EMPTY: &[u8] = include_bytes!("../../vault-core/tests/fixtures/v4-empty.vault");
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

/// One Mac on its own copy of a version 4 vault, unlocked and watching.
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

/// R1: the stale upgrade replaces the rotated Mac's file. Re-entering the password merges
/// both on the rotated key at version 5; the rotation stands after a fresh unlock.
#[test]
fn r1_stale_upgrade_over_a_rotated_mac_ends_merged_on_the_rotated_key() {
    let (_dir, pa, mut a, pb, mut b) = rotated_and_stale_upgrade();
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

    // B takes A's file the ordinary way and lands on the same key.
    deliver(&pa, &pb, &mut b);
    b.unlock(&pw()).unwrap();
    assert_eq!(
        (titles(&b), tag(&b), session(&b)),
        (titles(&a), rotated, (5, 1))
    );
    assert_clean(&mut b);
}

/// R2, the mirror: the rotated file replaces the stale upgrade's, which also holds an
/// unsaved edit. Re-entering the password upgrades the rotated file in memory and merges.
#[test]
fn r2_rotated_file_over_a_stale_upgrade_ends_merged_with_its_edits() {
    let (_dir, pa, mut a, pb, mut b) = rotated_and_stale_upgrade();
    let rotated = tag(&a);
    edit(&mut b, "B2");
    deliver(&pa, &pb, &mut b);
    b.unlock(&pw()).unwrap();
    assert_eq!(titles(&b), ["A1", "A2", "B1", "B2"]);
    assert_eq!((session(&b), tag(&b)), ((5, 1), rotated));
    assert_clean(&mut b);
    assert_eq!(on_disk(&pb), (5, 1));

    // A opens B's file with its own key: an ordinary merge that takes version 5.
    deliver(&pb, &pa, &mut a);
    assert_eq!((titles(&a), session(&a)), (titles_of(&pb), (5, 1)));
    assert_clean(&mut a);
}

fn titles_of(pkg: &Path) -> Vec<String> {
    let mut v = SyncedVault::open(pkg, Uuid::from_u128(0xC), Arc::new(NoopHooks)).unwrap();
    v.unlock(&pw()).unwrap();
    titles(&v)
}

/// Equal epochs, two keys: B upgraded and rotated at 5 first; A changed its password with a
/// rotation at 4 later. B re-enters A's new password: A's file is upgraded in memory, its
/// later stamp wins, and both Macs end on A's key and password with every item.
#[test]
fn equal_epochs_end_on_the_later_change_through_the_mac_that_upgraded() {
    let (_dir, pa, mut a, pb, mut b) = two_macs();
    b.edit(|v| {
        v.upgrade_format(&pw(), now())?;
        v.rotate_vault_key(&pw(), now())
    })
    .unwrap()
    .unwrap();
    add(&mut b, "B1");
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

/// Review C1. A changed its password with a rotation at 4 ((4, 1), pw2, "A2"). B, on the
/// old password, either only upgraded (stale, (5, 0)) or upgraded and rotated EARLIER than
/// A ((5, 1)); B's file reaches A first, unlocked with a pending edit "A3". No single
/// password merges them: pw2 does not open the file, pw does not open A's vault at 4. A's
/// pw2 upgrades A's session (distinct outcome), then pw merges at one version: A's key and
/// pw2 win (the higher epoch, or the later change at equal epochs), every item kept, a clean
/// save, only pw2 opens the file. Also when pw comes first (the refusal changes nothing).
#[test]
fn c1_two_entries_end_on_a_password_change_with_rotation_at_4() {
    for (b_rotates, pw_first) in [(false, false), (false, true), (true, false), (true, true)] {
        let case = (b_rotates, pw_first);
        let (_dir, pa, mut a, pb, mut b) = two_macs();
        b.edit(|v| {
            v.upgrade_format(&pw(), now())?;
            if b_rotates {
                v.rotate_vault_key(&pw(), now())?;
            }
            Ok::<_, vault_core::VaultError>(())
        })
        .unwrap()
        .unwrap();
        add(&mut b, "B1");
        later();
        a.edit(|v| v.change_password_and_rotate(&pw(), &pw2(), KdfParams::for_tests(), now()))
            .unwrap()
            .unwrap();
        add(&mut a, "A2");
        let a_key = tag(&a);
        deliver(&pb, &pa, &mut a);
        edit(&mut a, "A3");
        if pw_first {
            let err = a.unlock(&pw()).unwrap_err();
            assert!(
                matches!(err, SyncError::StaleKeyEpoch { upgraded: false }),
                "{case:?}: {err:?}"
            );
            assert_eq!(session(&a), (4, 1), "{case:?}");
        }
        let err = a.unlock(&pw2()).unwrap_err();
        assert!(
            matches!(err, SyncError::SessionUpgraded),
            "{case:?}: {err:?}"
        );
        assert_eq!((session(&a), tag(&a)), ((5, 1), a_key), "{case:?}");
        assert!(matches!(a.save(), Err(SyncError::KeyMismatch)), "{case:?}");
        a.unlock(&pw()).unwrap();
        let all = vec!["A1".to_owned(), "A2".into(), "A3".into(), "B1".into()];
        assert_eq!(
            (titles(&a), session(&a), tag(&a)),
            (all.clone(), (5, 1), a_key),
            "{case:?}"
        );
        assert_clean(&mut a);
        assert_eq!(on_disk(&pa), (5, 1), "{case:?}");
        let mut fresh = SyncedVault::open(&pa, Uuid::from_u128(0xC), Arc::new(NoopHooks)).unwrap();
        assert!(fresh.unlock(&pw()).is_err(), "{case:?}");
        fresh.unlock(&pw2()).unwrap();
        assert_eq!((titles(&fresh), tag(&fresh)), (all, a_key), "{case:?}");
    }
}

/// C1's distinct outcome only where it helps: a password that opens neither the file nor
/// the session (here below the file's version) is still a wrong password, and changes
/// nothing: the session is not upgraded and not dirty. A session already at the file's
/// version is not exercised here.
#[test]
fn c1_wrong_password_upgrades_nothing() {
    let (_dir, pa, mut a, pb, mut b) = two_macs();
    b.edit(|v| v.upgrade_format(&pw(), now())).unwrap().unwrap();
    add(&mut b, "B1");
    a.edit(|v| v.change_password_and_rotate(&pw(), &pw2(), KdfParams::for_tests(), now()))
        .unwrap()
        .unwrap();
    a.save().unwrap();
    deliver(&pb, &pa, &mut a);
    let wrong = SecretString::new("neither".to_owned());
    let err = a.unlock(&wrong).unwrap_err();
    assert!(
        matches!(err, SyncError::Vault(vault_core::VaultError::WrongPassword)),
        "{err:?}"
    );
    assert_eq!(session(&a), (4, 1));
    assert!(!a.is_dirty());
}

/// Review W-a, the order the reviewer found: A rotated at 4 EARLIER (pw); B upgraded and
/// changed its password with a rotation at 5 LATER (pw2). Whichever file reaches the other
/// Mac, both end on B's key and pw2 with every item. What this pins now is the outcome of
/// the upgrade-then-merge through vault-sync (B's re-unlock upgrading A's file in memory,
/// A's two entries upgrading A's session): vault-core's `upgrade_format` ignores `now` and
/// stamps the header at its own stamp + 1, so the helper's `now = 0` is no longer what is
/// tested; a stamp at the wall clock would fail here only through vault-core.
#[test]
fn w_a_later_password_change_at_5_beats_an_earlier_rotation_at_4() {
    for b_receives in [true, false] {
        let (_dir, pa, mut a, pb, mut b) = two_macs();
        a.edit(|v| v.rotate_vault_key(&pw(), now()))
            .unwrap()
            .unwrap();
        add(&mut a, "A2");
        later();
        b.edit(|v| {
            v.upgrade_format(&pw(), now())?;
            v.change_password_and_rotate(&pw(), &pw2(), KdfParams::for_tests(), now())
        })
        .unwrap()
        .unwrap();
        add(&mut b, "B1");
        let b_key = tag(&b);
        let (pkg, v) = if b_receives {
            deliver(&pa, &pb, &mut b);
            b.unlock(&pw()).unwrap();
            (&pb, &mut b)
        } else {
            deliver(&pb, &pa, &mut a);
            assert!(matches!(a.unlock(&pw()), Err(SyncError::SessionUpgraded)));
            a.unlock(&pw2()).unwrap();
            (&pa, &mut a)
        };
        assert_eq!(
            (titles(v), session(v), tag(v)),
            (ALL.map(String::from).to_vec(), (5, 1), b_key),
            "B receives: {b_receives}"
        );
        assert_clean(v);
        let mut fresh = SyncedVault::open(pkg, Uuid::from_u128(0xC), Arc::new(NoopHooks)).unwrap();
        assert!(fresh.unlock(&pw()).is_err());
        fresh.unlock(&pw2()).unwrap();
        assert_eq!(tag(&fresh), b_key);
    }
}

/// Review W-a through a conflicted copy (same password, so the copy opens with the one
/// entered at unlock): one Mac rotated at 4, the other upgraded and rotated at 5, in either
/// order; the copy of either file absorbed by the other Mac ends on the LATER rotation's key.
/// Pins the outcome of the copy's merge across versions; the stamp the upgrade gives comes
/// from vault-core's `upgrade_format` (header stamp + 1, `now` ignored), not from the
/// helper's `now = 0`.
#[test]
fn w_a_conflict_copy_across_versions_ends_on_the_later_rotation() {
    for (five_later, into_four) in [(true, true), (true, false), (false, true), (false, false)] {
        let case = (five_later, into_four);
        let (_dir, pa, mut a, pb, mut b) = two_macs();
        let rotate_four = |a: &mut SyncedVault| {
            a.edit(|v| v.rotate_vault_key(&pw(), now()))
                .unwrap()
                .unwrap();
            add(a, "A2");
        };
        let rotate_five = |b: &mut SyncedVault| {
            b.edit(|v| {
                v.upgrade_format(&pw(), now())?;
                v.rotate_vault_key(&pw(), now())
            })
            .unwrap()
            .unwrap();
            add(b, "B1");
        };
        if five_later {
            rotate_four(&mut a);
            later();
            rotate_five(&mut b);
        } else {
            rotate_five(&mut b);
            later();
            rotate_four(&mut a);
        }
        let winner = if five_later { tag(&b) } else { tag(&a) };
        let (pkg, from, v) = if into_four {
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
        // Retargeted 2026-12-22 (owner decision on review W-b): when the copy holds the later
        // rotation, the plain unlock leaves it in place as a key offer and the session keeps
        // its key, version and items (even when the merge had upgraded it first); the
        // explicit step then ends on the later rotation as the unlock used to.
        if winner != own {
            assert!(copy.exists(), "{case:?}: merged at a plain unlock");
            assert_eq!(v.key_offers(), vec![copy.clone()], "{case:?}");
            assert_eq!((tag(v), session(v)), (own, own_session), "{case:?}");
            assert!(!v.is_dirty(), "{case:?}");
            let done = v.accept_key_from_copies(&pw()).unwrap();
            assert!(done.key_changed && done.merged == 1, "{case:?}: {done:?}");
        }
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

/// Missed by the mutants (M07): R2 when the stale upgrade adds nothing. Only the in-memory
/// upgrade of the rotated file changed anything, and it must still be written: the disk
/// ends at (5, epoch 1).
#[test]
fn r2_with_nothing_to_add_still_writes_the_upgrade() {
    let (_dir, pa, mut a, pb, mut b) = two_macs();
    a.edit(|v| v.rotate_vault_key(&pw(), now()))
        .unwrap()
        .unwrap();
    add(&mut a, "A2");
    b.edit(|v| v.upgrade_format(&pw(), now())).unwrap().unwrap();
    b.save().unwrap();
    assert_eq!(on_disk(&pb), (5, 0));
    deliver(&pa, &pb, &mut b);
    b.unlock(&pw()).unwrap();
    assert_eq!((session(&b), tag(&b)), ((5, 1), tag(&a)));
    assert_clean(&mut b);
    assert_eq!(on_disk(&pb), (5, 1));
}

/// A stale upgrade arriving as a provider's conflicted copy (slice 2 of package 5 owes its
/// merge): it does not open with the rotated key, so it is reported and kept, and the
/// rotated session is untouched.
#[test]
fn stale_upgrade_as_a_conflict_copy_is_kept_and_reported() {
    let (_dir, pa, mut a, pb, _b) = rotated_and_stale_upgrade();
    let rotated = tag(&a);
    let events = a.subscribe();
    let copy = pa.join("vault 2.bin");
    fs::copy(bin(&pb), &copy).unwrap();
    a.simulate_signal_overflow_for_tests();
    while a.poll() > 0 {}
    assert!(events.try_iter().any(|e| matches!(e, SyncEvent::Error(_))));
    assert!(copy.exists());
    assert_eq!(
        (titles(&a), session(&a), tag(&a)),
        (vec!["A1".into(), "A2".into()], (4, 1), rotated)
    );
    assert_clean(&mut a);
}

/// Never rotated: a Mac at 4 and its twin upgraded to 5 merge in both directions as before,
/// with no error.
#[test]
fn version_4_and_5_on_one_key_merge_as_before() {
    let (_dir, pa, mut a, pb, mut b) = two_macs();
    let (ea, eb) = (a.subscribe(), b.subscribe());
    b.edit(|v| v.upgrade_format(&pw(), now())).unwrap().unwrap();
    add(&mut b, "B1");
    add(&mut a, "A2");
    deliver(&pb, &pa, &mut a);
    assert_eq!(
        (titles(&a), session(&a)),
        (vec!["A1".into(), "A2".into(), "B1".into()], (5, 0))
    );
    a.save().unwrap();
    deliver(&pa, &pb, &mut b);
    assert_eq!((titles(&b), tag(&b)), (titles(&a), tag(&a)));
    for e in ea.try_iter().chain(eb.try_iter()) {
        assert!(!matches!(e, SyncEvent::Error(_)) && !mismatch(&e), "{e:?}");
    }
    assert_clean(&mut a);
    assert_clean(&mut b);
}
