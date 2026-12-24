//! Security review 2026-12-23, the vault-sync findings, as regression tests.
//!
//! - M-13 (probe A.1): a holder of the vault key from before a key replacement that kept the
//!   password forges content in a copy sealed under that old key. The plain password unlock
//!   opens it with the typed password; it is offered, never merged there (owner: the review's
//!   option a). Only the explicit step merges it, and the session keeps its key.
//! - L-74 (probe A.3): copies the password already failed to open no longer take the
//!   unlock's password tries ahead of a copy that needs the password.
//! - I-49: an offer dropped by a failed read takes its report with it, so the same bytes are
//!   judged afresh instead of disappearing silently from `key_offers()`.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crossbeam_channel::Receiver;
use vault_core::{Item, KdfParams, LockedVault, SecretString, UnlockedVault, Uuid};
use vault_sync::{
    CloudError, CloudHooks, LockOutcome, NoopHooks, SyncEvent, SyncedVault, VAULT_FILE_NAME,
};

const DEV_A: Uuid = Uuid::from_u128(0xA);
const DEV_B: Uuid = Uuid::from_u128(0xB);
const DEV_EVIL: Uuid = Uuid::from_u128(0xE);

fn pw() -> SecretString {
    SecretString::new("correct horse battery staple".to_owned())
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

fn sorted(t: impl Iterator<Item = String>) -> Vec<String> {
    let mut t: Vec<String> = t.collect();
    t.sort();
    t
}

fn titles(v: &SyncedVault) -> Vec<String> {
    sorted(v.vault().unwrap().items().map(|i| i.title.clone()))
}

/// Titles of the file on disk, opened with the password, and its key epoch.
fn on_disk(pkg: &Path) -> (Vec<String>, u64) {
    let disk = LockedVault::parse(&fs::read(bin(pkg)).unwrap())
        .unwrap()
        .unlock(&pw())
        .unwrap();
    (
        sorted(disk.items().map(|i| i.title.clone())),
        disk.key_epoch(),
    )
}

fn tag(v: &SyncedVault) -> [u8; 32] {
    v.vault().unwrap().local_state_tag()
}

fn settle(v: &mut SyncedVault) {
    v.simulate_signal_overflow_for_tests();
    while v.poll() > 0 {}
}

/// Put `bytes` at `to` by rename, as a provider delivers a file.
fn deliver(bytes: &[u8], to: &Path) {
    let tmp = to.with_file_name(".deliver.tmp");
    fs::write(&tmp, bytes).unwrap();
    fs::rename(&tmp, to).unwrap();
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Counts {
    offers: usize,
    key_changes: usize,
    errors: usize,
    absorbed: usize,
}

fn counts(events: &Receiver<SyncEvent>) -> Counts {
    let mut c = Counts::default();
    for e in events.try_iter() {
        match e {
            SyncEvent::KeyOfferedByConflictCopy(_) => c.offers += 1,
            SyncEvent::KeyChangedByConflictCopy => c.key_changes += 1,
            SyncEvent::Error(_) | SyncEvent::UnreadableConflict(_) => c.errors += 1,
            SyncEvent::ConflictAbsorbed { .. } => c.absorbed += 1,
            _ => {}
        }
    }
    c
}

/// A package at `<dir>/a/test.vault` holding a fresh vault, opened (locked) with `hooks`.
fn package(dir: &Path, hooks: Arc<dyn CloudHooks>) -> (PathBuf, SyncedVault) {
    let pkg = dir.join("a").join("test.vault");
    fs::create_dir_all(pkg.join("attachments")).unwrap();
    let fresh = UnlockedVault::create(&pw(), KdfParams::for_tests(), DEV_A);
    fs::write(bin(&pkg), fresh.serialize()).unwrap();
    let mut a = SyncedVault::open(&pkg, DEV_A, hooks).unwrap();
    a.set_backups_dir(Some(dir.join("local-a")));
    (pkg, a)
}

/// M-13 (probe A.1). The plain password unlock leaves the forged copy in place, untouched,
/// as one offer of the kind whose header loses: the forged items are neither in the session
/// nor on disk, the session keeps its key and is not dirty, nothing is reported as absorbed
/// or as an error. The explicit step (`accept_key_from_copies`) then merges the forged
/// content, keeps the session's key (no key change event) and absorbs the copy.
#[test]
fn m13_a_copy_under_an_older_key_is_offered_never_merged_at_a_plain_unlock() {
    let dir = tempfile::tempdir().unwrap();
    let (pkg, mut a) = package(dir.path(), Arc::new(NoopHooks));
    a.unlock(&pw()).unwrap();
    a.start_watching().unwrap();
    let t = now();
    let bank = a
        .edit(|v| v.insert(Item::new("Bank", Uuid::nil(), t), t))
        .unwrap();
    let mail = a
        .edit(|v| v.insert(Item::new("Mail", Uuid::nil(), t), t))
        .unwrap();
    a.save().unwrap();

    // What the attacker holds: the file as it was before the replacement, and its vault key.
    let old_file = fs::read(bin(&pkg)).unwrap();
    let old_key = a.vault().unwrap().export_vault_key();
    let old_tag = tag(&a);

    // The owner replaces the vault key, keeping the password.
    a.edit(|v| v.rotate_vault_key(&pw(), now()))
        .unwrap()
        .unwrap();
    a.save().unwrap();
    let rotated = tag(&a);
    assert_ne!(rotated, old_tag);
    assert_eq!(a.vault().unwrap().key_epoch(), 1);
    assert!(matches!(a.lock(), LockOutcome::Clean));

    // The forgery: opened with the OLD KEY only (no password), edited, header left as it
    // was (key epoch 0, the old password slot), planted as a provider copy.
    let mut forged = LockedVault::parse(&old_file)
        .unwrap()
        .unlock_with_key(&old_key, DEV_EVIL)
        .unwrap();
    let later = now() + 60_000;
    forged.insert(
        Item::new("FORGED by old-key holder", Uuid::nil(), later),
        later,
    );
    forged
        .update(bank, later, |i| i.title = "Bank (hijacked)".to_owned())
        .unwrap();
    forged.delete(mail, later).unwrap();
    assert_eq!(forged.key_epoch(), 0);
    let forged_bytes = forged.serialize();
    drop(forged);
    let copy = pkg.join("vault 2.bin");
    deliver(&forged_bytes, &copy);

    settle(&mut a); // queued: no key while locked
    let events = a.subscribe();
    a.unlock(&pw()).unwrap();
    settle(&mut a);

    let original = vec!["Bank".to_owned(), "Mail".to_owned()];
    assert_eq!(titles(&a), original, "forged content in the session");
    assert!(
        a.vault()
            .unwrap()
            .get(mail)
            .is_some_and(|i| !i.is_deleted())
    );
    assert_eq!(
        on_disk(&pkg),
        (original.clone(), 1),
        "forged content on disk"
    );
    assert_eq!(
        fs::read(&copy).unwrap(),
        forged_bytes,
        "the copy was touched"
    );
    assert_eq!(tag(&a), rotated, "the session's key changed");
    assert!(!a.is_dirty());
    assert_eq!(a.key_offers(), vec![copy.clone()]);
    assert!(
        a.key_offers_replacing_key().is_empty(),
        "its header loses: the offer would keep the session's key"
    );
    assert_eq!(
        counts(&events),
        Counts {
            offers: 1,
            ..Counts::default()
        }
    );

    // The explicit step: the user chose to take the copy. Its content is merged; the key stays.
    let done = a.accept_key_from_copies(&pw()).unwrap();
    assert_eq!(
        (
            done.tried,
            done.merged,
            done.key_changed,
            done.still_offered
        ),
        (1, 1, false, 0)
    );
    let forged_titles = vec![
        "Bank (hijacked)".to_owned(),
        "FORGED by old-key holder".to_owned(),
    ];
    assert_eq!(titles(&a), forged_titles);
    assert!(a.vault().unwrap().get(mail).is_none_or(|i| i.is_deleted()));
    assert_eq!(tag(&a), rotated);
    assert!(!copy.exists(), "absorbed");
    assert!(!a.is_dirty());
    assert_eq!(on_disk(&pkg), (forged_titles, 1));
    assert_eq!(
        counts(&events),
        Counts {
            absorbed: 1,
            ..Counts::default()
        }
    );
}

/// L-74 (probe A.3). Eight planted sibling packages hold this vault's file with one byte
/// changed: nothing opens them, and their names sort before anything inside the package.
/// The first password unlock gives them its eight password tries (each fails once). A
/// genuine copy then arrives: another Mac's edit made under the key from before our
/// replacement, which only the password opens. At the very next password unlock it is tried
/// first and offered (its header loses, so the offer keeps the key; M-13), while the decoys,
/// whose bytes already failed under the same password slots, wait behind it and stay
/// reported once. The accept merges it.
///
/// What a fresh handle (an app restart, each `vault sync` run) does is unchanged: it holds
/// no memory of failed tries, so its first password unlock again spends its tries on the
/// decoys in path order.
#[test]
fn l74_copies_the_password_already_failed_on_wait_behind_an_untried_one() {
    let dir = tempfile::tempdir().unwrap();
    let (pkg, mut a) = package(dir.path(), Arc::new(NoopHooks));
    a.unlock(&pw()).unwrap();
    let t = now();
    a.edit(|v| v.insert(Item::new("A1", Uuid::nil(), t), t))
        .unwrap();
    a.save().unwrap();
    // B: another Mac still on the old key, with an edit of its own.
    let mut b = LockedVault::parse(&fs::read(bin(&pkg)).unwrap())
        .unwrap()
        .unlock(&pw())
        .unwrap();
    b.set_device_id(DEV_B);
    let t = now();
    b.insert(Item::new("B1 (genuine, old key)", Uuid::nil(), t), t);
    let genuine = b.serialize();
    drop(b);
    // A replaces its key and locks.
    a.edit(|v| v.rotate_vault_key(&pw(), now()))
        .unwrap()
        .unwrap();
    a.save().unwrap();
    let rotated = tag(&a);
    assert!(matches!(a.lock(), LockOutcome::Clean));

    // Planted: A's own file with one flipped byte, as eight numbered sibling packages.
    let mut decoy = fs::read(bin(&pkg)).unwrap();
    let last = decoy.len() - 1;
    decoy[last] ^= 1;
    for n in 2..=9 {
        let d = dir.path().join("a").join(format!("test {n}.vault"));
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join(VAULT_FILE_NAME), &decoy).unwrap();
    }
    let events = a.subscribe();
    a.start_watching().unwrap();
    while a.poll() > 0 {}
    a.unlock(&pw()).unwrap();
    while a.poll() > 0 {}
    assert_eq!(counts(&events).errors, 8, "each decoy failed once");
    assert!(a.key_offers().is_empty());
    assert!(matches!(a.lock(), LockOutcome::Clean));

    // The genuine copy arrives while locked: queued behind the eight decoys, which the lock
    // handed to the next unlock first.
    let copy = pkg.join("vault 2.bin");
    deliver(&genuine, &copy);
    settle(&mut a);
    a.unlock(&pw()).unwrap();
    assert_eq!(
        a.key_offers(),
        vec![copy.clone()],
        "the genuine copy was not tried at the first unlock after the decoys failed"
    );
    assert!(a.key_offers_replacing_key().is_empty());
    while a.poll() > 0 {}
    assert_eq!(
        counts(&events),
        Counts {
            offers: 1,
            ..Counts::default()
        },
        "decoys reported again, or the copy merged"
    );
    assert_eq!(titles(&a), ["A1"]);
    assert_eq!(tag(&a), rotated);

    let done = a.accept_key_from_copies(&pw()).unwrap();
    assert_eq!((done.merged, done.key_changed), (1, false), "{done:?}");
    assert!(!copy.exists());
    assert_eq!(titles(&a), ["A1", "B1 (genuine, old key)"]);
    assert_eq!(tag(&a), rotated);
}

/// Cloud hooks whose download of any `vault 2.bin` fails while `fail` is set (a cloud error
/// between two reads of an offered copy).
#[derive(Default)]
struct FlakyCopy {
    fail: AtomicBool,
}

impl CloudHooks for FlakyCopy {
    fn is_evicted(&self, _path: &Path) -> bool {
        false
    }
    fn ensure_downloaded(&self, path: &Path, _timeout: Duration) -> Result<(), CloudError> {
        let copy = path.file_name().is_some_and(|n| n == "vault 2.bin");
        if copy && self.fail.load(Ordering::SeqCst) {
            return Err(CloudError::Timeout);
        }
        Ok(())
    }
    fn pin(&self, _path: &Path) {}
}

/// I-49. An offered copy whose read fails once (a cloud error) loses its offer and, with it,
/// its report: seen again with the same bytes and no password, it is reported (once) as a
/// copy our key does not open instead of returning silently with no offer listed; the next
/// password unlock offers it afresh, with its event.
#[test]
fn i49_an_offer_dropped_by_a_failed_read_is_judged_afresh() {
    let dir = tempfile::tempdir().unwrap();
    let hooks = Arc::new(FlakyCopy::default());
    let (pkg, mut a) = package(dir.path(), hooks.clone());
    a.unlock(&pw()).unwrap();
    a.start_watching().unwrap();
    // B's file: the same vault with its key replaced (its merge would replace ours).
    let mut b = LockedVault::parse(&fs::read(bin(&pkg)).unwrap())
        .unwrap()
        .unlock(&pw())
        .unwrap();
    b.set_device_id(DEV_B);
    b.rotate_vault_key(&pw(), now()).unwrap();
    let t = now();
    b.insert(Item::new("B1", Uuid::nil(), t), t);
    let copy_bytes = b.serialize();
    drop(b);
    assert!(matches!(a.lock(), LockOutcome::Clean));
    let copy = pkg.join("vault 2.bin");
    deliver(&copy_bytes, &copy);
    settle(&mut a);
    let events = a.subscribe();
    a.unlock(&pw()).unwrap();
    assert_eq!(a.key_offers(), vec![copy.clone()]);
    assert_eq!(a.key_offers_replacing_key(), vec![copy.clone()]);
    assert_eq!(counts(&events).offers, 1);

    // The read fails once: the offer goes.
    hooks.fail.store(true, Ordering::SeqCst);
    settle(&mut a);
    hooks.fail.store(false, Ordering::SeqCst);
    assert!(a.key_offers().is_empty());
    assert_eq!(counts(&events), Counts::default());

    // The same bytes again, no password: judged afresh, so reported (not silent).
    settle(&mut a);
    settle(&mut a);
    assert_eq!(
        counts(&events),
        Counts {
            errors: 1,
            ..Counts::default()
        },
        "the copy left key_offers() with nothing reported"
    );
    assert_eq!(fs::read(&copy).unwrap(), copy_bytes);

    // The next password unlock offers it again, with its event.
    assert!(matches!(a.lock(), LockOutcome::Clean));
    a.unlock(&pw()).unwrap();
    assert_eq!(a.key_offers(), vec![copy.clone()]);
    assert_eq!(
        counts(&events),
        Counts {
            offers: 1,
            ..Counts::default()
        }
    );
    assert_eq!(titles(&a), Vec::<String>::new());
}

// ---- Review of the 2026-12-23 fixes, B: the order of the copies a password step takes ----

/// A's file (`pkg`) opened with the password, changed by `f`, serialised.
fn rewrite(pkg: &Path, f: impl FnOnce(&mut UnlockedVault)) -> Vec<u8> {
    let mut v = LockedVault::parse(&fs::read(bin(pkg)).unwrap())
        .unwrap()
        .unlock(&pw())
        .unwrap();
    f(&mut v);
    v.serialize()
}

/// A rotated package holding "A1", and a genuine copy made under the key from before the
/// rotation ("B1", which only the password opens; its header loses). A is locked.
fn rotated_with_genuine(dir: &Path) -> (PathBuf, SyncedVault, Vec<u8>) {
    let (pkg, mut a) = package(dir, Arc::new(NoopHooks));
    a.unlock(&pw()).unwrap();
    let t = now();
    a.edit(|v| v.insert(Item::new("A1", Uuid::nil(), t), t))
        .unwrap();
    a.save().unwrap();
    let genuine = rewrite(&pkg, |b| {
        b.set_device_id(DEV_B);
        let t = now();
        b.insert(Item::new("B1", Uuid::nil(), t), t);
    });
    a.edit(|v| v.rotate_vault_key(&pw(), now()))
        .unwrap()
        .unwrap();
    a.save().unwrap();
    assert!(matches!(a.lock(), LockOutcome::Clean));
    (pkg, a, genuine)
}

/// Sibling packages `test <n>.vault` beside `pkg`, each holding `bytes`.
fn plant_siblings(pkg: &Path, ns: std::ops::RangeInclusive<usize>, bytes: &[u8]) {
    for n in ns {
        let d = pkg.with_file_name(format!("test {n}.vault"));
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join(VAULT_FILE_NAME), bytes).unwrap();
    }
}

/// B (a), pin of the fresh-handle limit: eight same-id siblings under another key whose KDF
/// costs one KiB more than the file's are never derived (M-11). On a fresh handle they sort
/// first and the first password unlock takes them (it cannot know them without reading
/// them); each is now recorded as a copy the password failed on, so at the second password
/// unlock of the same handle the genuine copy behind them is taken first and offered.
#[test]
fn b_a_pin_a_fresh_handle_gives_costlier_decoys_its_first_unlock() {
    let dir = tempfile::tempdir().unwrap();
    let (pkg, a, genuine) = rotated_with_genuine(dir.path());
    drop(a);
    let costlier = rewrite(&pkg, |v| {
        let mut kdf = KdfParams::for_tests(); // a fresh salt
        let file = &v.header().kdf;
        (kdf.m_cost_kib, kdf.t_cost, kdf.p_cost) = (file.m_cost_kib + 1, file.t_cost, file.p_cost);
        v.change_password_and_rotate(&pw(), &pw(), kdf, now())
            .unwrap();
    });
    plant_siblings(&pkg, 2..=9, &costlier);
    let copy = pkg.join("vault 2.bin");
    deliver(&genuine, &copy);

    // A fresh handle (an app start).
    let mut a = SyncedVault::open(&pkg, DEV_A, Arc::new(NoopHooks)).unwrap();
    a.set_backups_dir(Some(dir.path().join("local-a")));
    a.start_watching().unwrap();
    while a.poll() > 0 {}
    a.unlock(&pw()).unwrap();
    while a.poll() > 0 {}
    assert!(
        a.key_offers().is_empty(),
        "first unlock: the decoys came first"
    );
    assert!(matches!(a.lock(), LockOutcome::Clean));
    a.unlock(&pw()).unwrap();
    assert_eq!(a.key_offers(), vec![copy.clone()], "second unlock");
    assert_eq!(titles(&a), ["A1"]);
}

/// B (a), deterministic: the eight costlier decoys have had their turn at one password unlock
/// (recorded as failed, never derived); the genuine copy arrives while locked and is queued
/// ninth behind them. The next password unlock takes it first and offers it.
#[test]
fn b_a_costlier_decoys_never_take_the_place_of_a_later_genuine_copy() {
    let dir = tempfile::tempdir().unwrap();
    let (pkg, mut a, genuine) = rotated_with_genuine(dir.path());
    let costlier = rewrite(&pkg, |v| {
        let mut kdf = KdfParams::for_tests(); // a fresh salt
        let file = &v.header().kdf;
        (kdf.m_cost_kib, kdf.t_cost, kdf.p_cost) = (file.m_cost_kib + 1, file.t_cost, file.p_cost);
        v.change_password_and_rotate(&pw(), &pw(), kdf, now())
            .unwrap();
    });
    plant_siblings(&pkg, 2..=9, &costlier);
    a.start_watching().unwrap();
    while a.poll() > 0 {}
    a.unlock(&pw()).unwrap();
    while a.poll() > 0 {}
    assert!(matches!(a.lock(), LockOutcome::Clean));
    let copy = pkg.join("vault 2.bin");
    deliver(&genuine, &copy);
    settle(&mut a);
    a.unlock(&pw()).unwrap();
    assert_eq!(a.key_offers(), vec![copy], "the decoys took every place");
}

/// B (b): an offered copy and eight unparseable candidates beside it; after a lock the next
/// password unlock (with a watcher) takes the offered copy before the unparseable ones, so it
/// is offered again.
#[test]
fn b_b_unparseable_candidates_do_not_starve_an_offer_after_a_lock() {
    let dir = tempfile::tempdir().unwrap();
    let (pkg, mut a, genuine) = rotated_with_genuine(dir.path());
    a.start_watching().unwrap();
    let copy = pkg.join("vault 2.bin");
    deliver(&genuine, &copy);
    settle(&mut a);
    a.unlock(&pw()).unwrap();
    assert_eq!(a.key_offers(), vec![copy.clone()]);
    let events = a.subscribe();
    for n in 3..=10 {
        deliver(&[n as u8; 40], &pkg.join(format!("vault {n}.bin")));
    }
    settle(&mut a);
    assert_eq!(counts(&events).errors, 8, "eight unreadable candidates");
    for _ in 0..3 {
        assert!(matches!(a.lock(), LockOutcome::Clean));
        a.unlock(&pw()).unwrap();
        assert_eq!(a.key_offers(), vec![copy.clone()], "the offer was starved");
        while a.poll() > 0 {}
    }
}

/// B (c): the re-entry after a key mismatch with more than eight reported copies: 120
/// decoys the password already failed on (so that the old map order fails about 15 runs in
/// 16), and one genuine old-key copy reported by the
/// watcher (never given the password). The re-entry takes the genuine copy first (and, being
/// an explicit step, merges it; its header loses, so the key stays the adopted file's).
#[test]
fn b_c_the_re_entry_takes_an_untried_copy_before_failed_ones() {
    let dir = tempfile::tempdir().unwrap();
    let (pkg, mut a, genuine) = rotated_with_genuine(dir.path());
    let mut decoy = fs::read(bin(&pkg)).unwrap();
    let last = decoy.len() - 1;
    decoy[last] ^= 1;
    plant_siblings(&pkg, 2..=121, &decoy);
    let events = a.subscribe();
    a.start_watching().unwrap();
    while a.poll() > 0 {}
    // Each password unlock gives eight of them the password; fifteen unlocks try all.
    for _ in 0..15 {
        a.unlock(&pw()).unwrap();
        while a.poll() > 0 {}
        assert!(matches!(a.lock(), LockOutcome::Clean));
    }
    a.unlock(&pw()).unwrap();
    while a.poll() > 0 {}
    assert_eq!(counts(&events).errors, 120, "each decoy reported once");
    // The genuine copy arrives while unlocked: the watcher has no password.
    let copy = pkg.join("vault 2.bin");
    deliver(&genuine, &copy);
    settle(&mut a);
    assert_eq!(counts(&events).errors, 1);
    assert!(copy.exists());
    // A key mismatch: another Mac replaced the key again (same password).
    let rekeyed = rewrite(&pkg, |v| {
        v.rotate_vault_key(&pw(), now()).unwrap();
        let t = now();
        v.insert(Item::new("K2", Uuid::nil(), t), t);
    });
    deliver(&rekeyed, &bin(&pkg));
    settle(&mut a);
    assert!(a.save().is_err(), "key mismatch");
    a.unlock(&pw()).unwrap();
    assert!(!copy.exists(), "the re-entry did not take the genuine copy");
    assert_eq!(titles(&a), ["A1", "B1", "K2"]);
}

// ---- Review of the 2026-12-23 fixes, E: more cases of M-13 and I-49 --------------------

fn tree(root: &Path) -> std::collections::BTreeMap<PathBuf, Vec<u8>> {
    let mut out = std::collections::BTreeMap::new();
    let mut stack = vec![root.to_owned()];
    while let Some(d) = stack.pop() {
        for e in fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                stack.push(p);
            } else {
                out.insert(p.clone(), fs::read(&p).unwrap());
            }
        }
    }
    out
}

/// `rotated_with_genuine`, plus a snapshot of the rotated vault taken before the lock.
fn with_snapshot(dir: &Path) -> (PathBuf, SyncedVault, Vec<u8>, PathBuf) {
    let (pkg, mut a, genuine) = rotated_with_genuine(dir);
    a.unlock(&pw()).unwrap();
    let snap = a.backup_now().unwrap();
    assert!(matches!(a.lock(), LockOutcome::Clean));
    a.start_watching().unwrap();
    (pkg, a, genuine, snap)
}

/// E: a restore from locked is an unlock: on the verbatim path (the file under another
/// password, the opt-in) an old-key copy whose header loses is offered, not merged.
#[test]
fn e_verbatim_restore_offers_an_old_key_copy() {
    let dir = tempfile::tempdir().unwrap();
    let (pkg, mut a, genuine, snap) = with_snapshot(dir.path());
    let other_password = rewrite(&pkg, |v| {
        let pw2 = SecretString::new("another password".to_owned());
        v.change_password(&pw(), &pw2, KdfParams::for_tests(), now())
            .unwrap();
    });
    let copy = pkg.join("vault 2.bin");
    deliver(&genuine, &copy);
    deliver(&other_password, &bin(&pkg));
    settle(&mut a);
    let outcome = a
        .restore_from_with(&snap, &pw(), vault_sync::RestoreMode::ReplaceUnopenable)
        .unwrap();
    assert!(
        matches!(outcome, vault_sync::RestoreOutcome::Replaced),
        "{outcome:?}"
    );
    assert_eq!(fs::read(&copy).unwrap(), genuine);
    assert_eq!(a.key_offers(), vec![copy.clone()]);
    assert!(a.key_offers_replacing_key().is_empty());
    assert_eq!(titles(&a), ["A1"]);
}

/// E: the same on the restamp path (the file opens with the password).
#[test]
fn e_restamp_restore_offers_an_old_key_copy() {
    let dir = tempfile::tempdir().unwrap();
    let (pkg, mut a, genuine, snap) = with_snapshot(dir.path());
    let copy = pkg.join("vault 2.bin");
    deliver(&genuine, &copy);
    settle(&mut a);
    let outcome = a.restore_from(&snap, &pw()).unwrap();
    assert!(
        matches!(outcome, vault_sync::RestoreOutcome::Restamped { .. }),
        "{outcome:?}"
    );
    assert_eq!(fs::read(&copy).unwrap(), genuine);
    assert_eq!(a.key_offers(), vec![copy.clone()]);
    assert_eq!(titles(&a), ["A1"]);
}

/// E: a whole-package sibling (`test 2.vault`) made under the old key, holding an
/// attachment A lacks: offered at the unlock, the package left byte for byte, no blob copied
/// into A's package; the accept merges it and brings the blob.
#[test]
fn e_old_key_sibling_package_with_a_blob_is_offered_and_the_accept_brings_the_blob() {
    let dir = tempfile::tempdir().unwrap();
    let (pkg, mut a) = package(dir.path(), Arc::new(NoopHooks));
    a.unlock(&pw()).unwrap();
    let t = now();
    a.edit(|v| v.insert(Item::new("A1", Uuid::nil(), t), t))
        .unwrap();
    a.save().unwrap();
    // B: a copy of the package from before the rotation, with an attachment of its own.
    let staging = dir.path().join("b").join("test.vault");
    fs::create_dir_all(staging.join("attachments")).unwrap();
    fs::copy(bin(&pkg), bin(&staging)).unwrap();
    let mut b = SyncedVault::open(&staging, DEV_B, Arc::new(NoopHooks)).unwrap();
    b.set_backups_dir(Some(dir.path().join("local-b")));
    b.unlock(&pw()).unwrap();
    let t = now();
    let item = b
        .edit(|v| v.insert(Item::new("B1", Uuid::nil(), t), t))
        .unwrap();
    let data = b"attachment made under the old key";
    let blob_id = b
        .add_attachment(item, "b.txt", &data[..], data.len() as u64, now())
        .unwrap();
    b.save().unwrap();
    drop(b);
    a.edit(|v| v.rotate_vault_key(&pw(), now()))
        .unwrap()
        .unwrap();
    a.save().unwrap();
    let rotated = tag(&a);
    assert!(matches!(a.lock(), LockOutcome::Clean));
    let sibling = pkg.with_file_name("test 2.vault");
    fs::rename(&staging, &sibling).unwrap();
    let before = tree(&sibling);
    let ours_before = tree(&pkg.join("attachments"));
    a.start_watching().unwrap();
    settle(&mut a);
    a.unlock(&pw()).unwrap();
    while a.poll() > 0 {}
    assert_eq!(a.key_offers(), vec![sibling.clone()]);
    assert_eq!(tree(&sibling), before, "the package was touched");
    assert_eq!(
        tree(&pkg.join("attachments")),
        ours_before,
        "a blob came in"
    );
    assert_eq!(titles(&a), ["A1"]);

    let done = a.accept_key_from_copies(&pw()).unwrap();
    assert_eq!((done.merged, done.key_changed), (1, false), "{done:?}");
    assert_eq!(titles(&a), ["A1", "B1"]);
    assert_eq!(tag(&a), rotated);
    let blob = pkg
        .join("attachments")
        .join(vault_core::attachment::blob_file_name(blob_id));
    assert!(blob.exists(), "the accept did not bring the blob");
    assert!(!sibling.join(VAULT_FILE_NAME).exists(), "not absorbed");
}

/// E: a key-slot (Touch ID) unlock types no password: an old-key copy is neither merged nor
/// offered; it is reported once as a copy our key does not open (not again at the next
/// key-slot unlock), and the next password unlock offers it.
#[test]
fn e_key_slot_unlock_neither_merges_nor_offers_an_old_key_copy() {
    let dir = tempfile::tempdir().unwrap();
    let (pkg, mut a, genuine) = rotated_with_genuine(dir.path());
    let kek = vault_core::SecretVec::new(vec![0x5a; 32]);
    a.unlock(&pw()).unwrap();
    let slot = a.edit(|v| v.add_enclave_slot(&kek, now())).unwrap();
    a.save().unwrap();
    assert!(matches!(a.lock(), LockOutcome::Clean));
    a.start_watching().unwrap();
    let copy = pkg.join("vault 2.bin");
    deliver(&genuine, &copy);
    settle(&mut a);
    let events = a.subscribe();
    for _ in 0..2 {
        a.unlock_with_kek(slot, &kek).unwrap();
        while a.poll() > 0 {}
        assert!(a.key_offers().is_empty());
        assert_eq!(fs::read(&copy).unwrap(), genuine);
        assert_eq!(titles(&a), ["A1"]);
        assert!(matches!(a.lock(), LockOutcome::Clean));
    }
    assert_eq!(
        counts(&events),
        Counts {
            errors: 1,
            ..Counts::default()
        }
    );
    a.unlock(&pw()).unwrap();
    assert_eq!(a.key_offers(), vec![copy]);
    assert_eq!(counts(&events).offers, 1);
}

/// E: the offered copy (header loses) changes between the offer and the accept into other
/// bytes under the old key. The accept merges nothing and offers it anew (one event);
/// with an unsaved edit in the session (`dirty`), the session keeps exactly its items and
/// stays dirty, and the offer is the only event.
fn changed_before_the_accept(dirty: bool) {
    let dir = tempfile::tempdir().unwrap();
    let (pkg, mut a, genuine) = rotated_with_genuine(dir.path());
    let old_file = LockedVault::parse(&genuine).unwrap();
    let mut other = old_file.unlock(&pw()).unwrap();
    let t = now();
    other.insert(Item::new("B2", Uuid::nil(), t), t);
    let changed = other.serialize();
    drop(other);
    a.start_watching().unwrap();
    let copy = pkg.join("vault 2.bin");
    deliver(&genuine, &copy);
    settle(&mut a);
    a.unlock(&pw()).unwrap();
    assert_eq!(a.key_offers(), vec![copy.clone()]);
    let mut want = vec!["A1".to_owned()];
    if dirty {
        let t = now();
        a.edit(|v| v.insert(Item::new("unsaved", Uuid::nil(), t), t))
            .unwrap();
        want.push("unsaved".to_owned());
    }
    deliver(&changed, &copy); // no poll in between
    let events = a.subscribe();
    let done = a.accept_key_from_copies(&pw()).unwrap();
    assert_eq!(
        (done.merged, done.key_changed, done.still_offered),
        (0, false, 1)
    );
    assert_eq!(fs::read(&copy).unwrap(), changed);
    assert_eq!(a.key_offers(), vec![copy.clone()]);
    assert_eq!(titles(&a), want);
    assert_eq!(a.is_dirty(), dirty);
    let all: Vec<SyncEvent> = events.try_iter().collect();
    assert_eq!(all, vec![SyncEvent::KeyOfferedByConflictCopy(copy)]);
}

#[test]
fn e_a_losing_copy_changed_before_the_accept_is_offered_anew() {
    changed_before_the_accept(false);
}

#[test]
fn e_an_offer_leaves_a_dirty_session_as_it_was() {
    changed_before_the_accept(true);
}

/// E (pinned): the password re-entered after a key mismatch is an explicit step that takes
/// copies under other keys whether or not they were offered (`Adopt::Any`). With an offered
/// old-key copy whose header loses: the re-entry adopts the file, merges the copy, and the
/// key is the adopted file's.
#[test]
fn e_the_re_entry_merges_an_offered_old_key_copy_and_keeps_the_files_key() {
    let dir = tempfile::tempdir().unwrap();
    let (pkg, mut a, genuine) = rotated_with_genuine(dir.path());
    a.start_watching().unwrap();
    let copy = pkg.join("vault 2.bin");
    deliver(&genuine, &copy);
    settle(&mut a);
    a.unlock(&pw()).unwrap();
    assert_eq!(a.key_offers(), vec![copy.clone()]);
    let rekeyed = rewrite(&pkg, |v| {
        v.rotate_vault_key(&pw(), now()).unwrap();
        let t = now();
        v.insert(Item::new("K2", Uuid::nil(), t), t);
    });
    let file_tag = LockedVault::parse(&rekeyed)
        .unwrap()
        .unlock(&pw())
        .unwrap()
        .local_state_tag();
    deliver(&rekeyed, &bin(&pkg));
    settle(&mut a);
    assert!(a.save().is_err(), "key mismatch");
    let events = a.subscribe();
    a.unlock(&pw()).unwrap();
    assert!(!copy.exists(), "not merged by the re-entry");
    assert_eq!(titles(&a), ["A1", "B1", "K2"]);
    assert_eq!(tag(&a), file_tag);
    assert!(a.key_offers().is_empty());
    assert_eq!(counts(&events).key_changes, 0);
}

/// E, I-49 at its other sites: an offered sibling package whose `vault.bin` goes for a moment,
/// and an offered per-file copy swapped for a symlink for a moment. Each drops the offer and
/// its report, so the same bytes seen again (no password) are reported, not silent.
#[test]
fn e_i49_package_without_vault_bin_and_symlink_swap() {
    for symlink in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let (pkg, mut a, genuine) = rotated_with_genuine(dir.path());
        a.start_watching().unwrap();
        let (cand, file) = if symlink {
            let c = pkg.join("vault 2.bin");
            (c.clone(), c)
        } else {
            let c = pkg.with_file_name("test 2.vault");
            fs::create_dir_all(&c).unwrap();
            (c.clone(), c.join(VAULT_FILE_NAME))
        };
        deliver(&genuine, &file);
        settle(&mut a);
        a.unlock(&pw()).unwrap();
        while a.poll() > 0 {}
        assert_eq!(a.key_offers(), vec![cand.clone()], "symlink {symlink}");
        let events = a.subscribe();
        let aside = dir.path().join("aside.bin");
        fs::rename(&file, &aside).unwrap();
        if symlink {
            std::os::unix::fs::symlink(&aside, &file).unwrap();
        }
        settle(&mut a);
        assert!(a.key_offers().is_empty(), "symlink {symlink}");
        if symlink {
            fs::remove_file(&file).unwrap();
        }
        fs::rename(&aside, &file).unwrap();
        settle(&mut a);
        settle(&mut a);
        let c = counts(&events);
        let unreadable = usize::from(symlink);
        assert_eq!(
            c,
            Counts {
                errors: 1 + unreadable,
                ..Counts::default()
            },
            "symlink {symlink}: the copy left key_offers() with nothing reported"
        );
        assert_eq!(fs::read(&file).unwrap(), genuine);
    }
}

// ---- Review of the 2026-12-23 fixes, second pass ----------------------------------------

fn offered_paths(events: &Receiver<SyncEvent>) -> std::collections::BTreeSet<PathBuf> {
    events
        .try_iter()
        .filter_map(|e| match e {
            SyncEvent::KeyOfferedByConflictCopy(p) => Some(p),
            _ => None,
        })
        .collect()
}

fn unreadable_reports(events: &Receiver<SyncEvent>) -> usize {
    events
        .try_iter()
        .filter(|e| matches!(e, SyncEvent::UnreadableConflict(_)))
        .count()
}

/// A's file with its last byte flipped: nothing opens it.
fn decoy_of(pkg: &Path) -> Vec<u8> {
    let mut decoy = fs::read(bin(pkg)).unwrap();
    let last = decoy.len() - 1;
    decoy[last] ^= 1;
    decoy
}

/// LOW-A: sixteen old-key copies the password opens stay rank 0 for good (each is offered
/// and never accepted). The first password unlock offers eight (`key_offers()` lists those
/// eight); the lock ends them (`key_offers()` empty); the second unlock takes the eight no
/// password step has taken yet first and offers them (`key_offers()` lists those eight), so
/// all sixteen have been offered once each.
#[test]
fn low_a_copies_that_stay_first_in_rank_are_each_offered_in_turn() {
    let dir = tempfile::tempdir().unwrap();
    let (pkg, mut a, genuine) = rotated_with_genuine(dir.path());
    a.start_watching().unwrap();
    let copies: Vec<PathBuf> = (2..=17)
        .map(|n| pkg.join(format!("vault {n}.bin")))
        .collect();
    for c in &copies {
        deliver(&genuine, c);
    }
    settle(&mut a);
    let events = a.subscribe();
    a.unlock(&pw()).unwrap();
    let first = a.key_offers();
    assert_eq!(first.len(), 8);
    while a.poll() > 0 {}
    assert!(matches!(a.lock(), LockOutcome::Clean));
    assert!(a.key_offers().is_empty());
    a.unlock(&pw()).unwrap();
    let second = a.key_offers();
    assert_eq!(second.len(), 8);
    assert!(
        second.iter().all(|p| !first.contains(p)),
        "the same eight again"
    );
    let offered = offered_paths(&events);
    assert_eq!(
        offered,
        copies.into_iter().collect(),
        "not every copy was offered"
    );
}

/// NOTE-C: the password failed on a decoy at `vault 2.bin`; then the genuine old-key copy
/// replaces it there while unlocked (reported by the watcher under its new bytes). After a
/// lock, with eight never-judged decoys queued too, the next unlock does not rank the path
/// as failed (the failure's bytes are not the reported ones): the copy is taken and offered.
#[test]
fn note_c_new_bytes_where_the_password_failed_are_not_ranked_as_failed() {
    let dir = tempfile::tempdir().unwrap();
    let (pkg, mut a, genuine) = rotated_with_genuine(dir.path());
    let decoy = decoy_of(&pkg);
    a.start_watching().unwrap();
    let copy = pkg.join("vault 2.bin");
    deliver(&decoy, &copy);
    settle(&mut a);
    let events = a.subscribe();
    a.unlock(&pw()).unwrap();
    assert_eq!(
        counts(&events).errors,
        1,
        "the password failed on the decoy"
    );
    deliver(&genuine, &copy);
    settle(&mut a);
    assert_eq!(counts(&events).errors, 1, "the new bytes reported");
    assert!(matches!(a.lock(), LockOutcome::Clean));
    plant_siblings(&pkg, 2..=9, &decoy);
    settle(&mut a);
    a.unlock(&pw()).unwrap();
    assert_eq!(a.key_offers(), vec![copy]);
}

/// NOTE-D: a candidate reported unreadable is queued last at the lock; a copy that parses
/// (the genuine old-key copy) replaces it while locked, with eight never-judged decoys
/// queued after it. It is no longer taken last: the next unlock offers it.
#[test]
fn note_d_an_unreadable_candidate_replaced_while_locked_is_not_taken_last() {
    let dir = tempfile::tempdir().unwrap();
    let (pkg, mut a, genuine) = rotated_with_genuine(dir.path());
    a.unlock(&pw()).unwrap();
    a.start_watching().unwrap();
    let copy = pkg.join("vault 2.bin");
    deliver(&[7; 40], &copy);
    let events = a.subscribe();
    settle(&mut a);
    assert_eq!(unreadable_reports(&events), 1);
    assert!(matches!(a.lock(), LockOutcome::Clean));
    deliver(&genuine, &copy);
    plant_siblings(&pkg, 2..=9, &decoy_of(&pkg));
    settle(&mut a);
    a.unlock(&pw()).unwrap();
    assert_eq!(a.key_offers(), vec![copy]);
}

/// NOTE-E: at the re-entry after a key mismatch, copies once reported as unmergeable that
/// have since become unreadable (forty of them) are taken last; the genuine old-key copy is
/// taken (and merged). The old order (map order, unreadable not known) took it only about
/// one run in five.
#[test]
fn note_e_the_re_entry_takes_unreadable_copies_last() {
    let dir = tempfile::tempdir().unwrap();
    let (pkg, mut a, genuine) = rotated_with_genuine(dir.path());
    a.unlock(&pw()).unwrap();
    a.start_watching().unwrap();
    let junk: Vec<PathBuf> = (3..=42)
        .map(|n| pkg.join(format!("vault {n}.bin")))
        .collect();
    for j in &junk {
        deliver(&genuine, j);
    }
    settle(&mut a);
    for j in &junk {
        deliver(&[9; 40], j);
    }
    let events = a.subscribe();
    settle(&mut a);
    assert_eq!(unreadable_reports(&events), 40);
    let copy = pkg.join("vault 2.bin");
    deliver(&genuine, &copy);
    settle(&mut a);
    let rekeyed = rewrite(&pkg, |v| {
        v.rotate_vault_key(&pw(), now()).unwrap();
    });
    deliver(&rekeyed, &bin(&pkg));
    settle(&mut a);
    assert!(a.save().is_err(), "key mismatch");
    a.unlock(&pw()).unwrap();
    assert!(!copy.exists(), "the re-entry did not take the genuine copy");
    assert_eq!(titles(&a), ["A1", "B1"]);
}

/// Second pass, point 6: on a handle without a watcher, eight failed copies re-queued at
/// every lock no longer keep an unreadable candidate from its re-check: copies that need no
/// password take their turns together, so the unreadable candidate is looked at (and reported
/// once more) within two more password unlocks.
#[test]
fn no_watcher_unreadable_candidates_are_rechecked_in_turn() {
    let dir = tempfile::tempdir().unwrap();
    let (pkg, mut a, _genuine) = rotated_with_genuine(dir.path());
    plant_siblings(&pkg, 2..=9, &decoy_of(&pkg));
    let x = pkg.join("vault 2.bin");
    deliver(&decoy_of(&pkg), &x);
    a.start_watching().unwrap();
    while a.poll() > 0 {}
    a.stop_watching(); // the nine stay queued for the unlock
    fs::write(&x, [5; 40]).unwrap();
    let events = a.subscribe();
    a.unlock(&pw()).unwrap(); // the eight siblings, in scan order
    assert!(matches!(a.lock(), LockOutcome::Clean));
    a.unlock(&pw()).unwrap(); // `x`, never judged, first
    assert_eq!(unreadable_reports(&events), 1);
    for _ in 0..2 {
        assert!(matches!(a.lock(), LockOutcome::Clean));
        a.unlock(&pw()).unwrap();
    }
    assert_eq!(
        unreadable_reports(&events),
        1,
        "re-checked once more within two unlocks"
    );
}

// ---- Bug hunt 2026-12-24 L1: a full turn memory ---------------------------------------

/// Lock and unlock with the password until the turn memory holds `turns` entries (at most
/// `max` unlocks), letting the watcher take the rest after each unlock. Ends unlocked.
fn unlock_until_turns(a: &mut SyncedVault, turns: usize, failed: usize, max: usize) {
    for _ in 0..max {
        let [f, t] = a.password_memory_for_tests();
        if f >= failed && t >= turns {
            return;
        }
        assert!(matches!(a.lock(), LockOutcome::Clean));
        a.unlock(&pw()).unwrap();
        while a.poll() > 0 {}
    }
    panic!(
        "memory {:?} after {max} unlocks",
        a.password_memory_for_tests()
    );
}

/// Sixteen old-key copies reported by the watcher (first group: offered at each password
/// unlock, never accepted) must all be offered within ceil(16 / 8) = 2 password unlocks.
fn sixteen_offered_within_two_unlocks(a: &mut SyncedVault, copies: &[PathBuf]) {
    let events = a.subscribe();
    for _ in 0..2 {
        assert!(matches!(a.lock(), LockOutcome::Clean));
        a.unlock(&pw()).unwrap();
        assert_eq!(a.key_offers().len(), 8);
        while a.poll() > 0 {}
    }
    let offered = offered_paths(&events);
    assert_eq!(
        offered,
        copies.iter().cloned().collect(),
        "not every first-group copy was offered"
    );
}

/// L1: 256 unreadable candidates (the last group) take their turns until the turn memory is
/// full; then sixteen old-key copies arrive and the watcher reports them (first group). Their
/// turns are recorded by dropping entries of the last group, so they rotate: all sixteen are
/// offered within two password unlocks, and the memory stays at its cap. Before the fix none
/// of them got a turn recorded and the same eight were offered at every unlock.
#[test]
fn l1_first_group_copies_rotate_after_unreadable_ones_filled_the_turn_memory() {
    let dir = tempfile::tempdir().unwrap();
    let (pkg, mut a, genuine) = rotated_with_genuine(dir.path());
    a.start_watching().unwrap();
    for n in 0..256u32 {
        let mut junk = [0u8; 40];
        junk[..4].copy_from_slice(&n.to_le_bytes());
        deliver(&junk, &pkg.join(format!("vault {}.bin", 100 + n)));
    }
    settle(&mut a);
    a.unlock(&pw()).unwrap();
    while a.poll() > 0 {}
    unlock_until_turns(&mut a, 256, 0, 40);
    let copies: Vec<PathBuf> = (2..=17)
        .map(|n| pkg.join(format!("vault {n}.bin")))
        .collect();
    for c in &copies {
        deliver(&genuine, c);
    }
    settle(&mut a);
    sixteen_offered_within_two_unlocks(&mut a, &copies);
    assert_eq!(a.password_memory_for_tests()[1], 256, "turn memory capped");
}

/// L1, the failure memory: 256 copies the password fails on fill it (and the report map).
/// Sixteen of them then turn into old-key copies the password opens; their failures stay
/// recorded for the old bytes, so with the failure memory full they are in the first group
/// and still rotate: all sixteen are offered within two password unlocks.
#[test]
fn l1_first_group_copies_rotate_with_a_full_failure_memory() {
    let dir = tempfile::tempdir().unwrap();
    let (pkg, mut a, genuine) = rotated_with_genuine(dir.path());
    let decoy = decoy_of(&pkg);
    a.start_watching().unwrap();
    for n in 2..=257 {
        deliver(&decoy, &pkg.join(format!("vault {n}.bin")));
    }
    settle(&mut a);
    a.unlock(&pw()).unwrap();
    while a.poll() > 0 {}
    unlock_until_turns(&mut a, 256, 256, 40);
    let copies: Vec<PathBuf> = (2..=17)
        .map(|n| pkg.join(format!("vault {n}.bin")))
        .collect();
    for c in &copies {
        deliver(&genuine, c);
    }
    settle(&mut a);
    sixteen_offered_within_two_unlocks(&mut a, &copies);
    assert_eq!(a.password_memory_for_tests(), [256, 256], "memories capped");
}
