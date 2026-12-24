//! Owner decision 2026-12-22 on review W-b ("ask instead"): a plain unlock never changes the
//! session's vault key because of a conflicted copy. A copy the password opens whose merge
//! would replace the key is left in place as a key offer
//! (`SyncEvent::KeyOfferedByConflictCopy`, `SyncedVault::key_offers`); only the explicit step
//! `accept_key_from_copies` (or the re-entry after a key mismatch) takes it. Since security
//! review 2026-12-23 M-13 a copy under another key whose merge would keep the key is offered
//! too (never merged at a plain unlock), listed by `key_offers()` but not by
//! `key_offers_replacing_key()`: `review_1223.rs`, `format5_sync.rs`
//! `no_key_event_when_the_session_keeps_its_key_at_5` and `stale_key_epoch.rs`
//! `conflict_copy_ends_on_the_later_rotation_at_5` pin that.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use crossbeam_channel::Receiver;
use tempfile::TempDir;
use vault_core::{Item, KdfParams, SecretString, Uuid, VaultError};
use vault_sync::{LockOutcome, NoopHooks, SyncError, SyncEvent, SyncedVault, VAULT_FILE_NAME};

const DEV_A: Uuid = Uuid::from_u128(0xA);
const DEV_B: Uuid = Uuid::from_u128(0xB);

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

fn insert(v: &mut SyncedVault, title: &str) {
    let t = now();
    v.edit(|vault| vault.insert(Item::new(title, Uuid::nil(), t), t))
        .unwrap();
}

fn add(v: &mut SyncedVault, title: &str) {
    insert(v, title);
    v.save().unwrap();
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

fn tag(v: &SyncedVault) -> [u8; 32] {
    v.vault().unwrap().local_state_tag()
}

/// The header facts a slot change moves: epoch, slot stamp, slot count.
fn slot_ids(v: &SyncedVault) -> (u64, Option<u64>, usize) {
    let h = v.vault().unwrap().header();
    (h.key_epoch, h.slots_modified_at, h.slots.len())
}

fn settle(v: &mut SyncedVault) {
    v.simulate_signal_overflow_for_tests();
    while v.poll() > 0 {}
}

/// (offers, key changes, errors and unreadable reports) among the events so far.
fn counts(events: &Receiver<SyncEvent>) -> (usize, usize, usize) {
    let mut c = (0, 0, 0);
    for e in events.try_iter() {
        match e {
            SyncEvent::KeyOfferedByConflictCopy(_) => c.0 += 1,
            SyncEvent::KeyChangedByConflictCopy => c.1 += 1,
            SyncEvent::Error(_) | SyncEvent::UnreadableConflict(_) => c.2 += 1,
            _ => {}
        }
    }
    c
}

struct Setup {
    _dir: TempDir,
    pa: PathBuf,
    a: SyncedVault,
    pb: PathBuf,
    b: SyncedVault,
    copy: PathBuf,
    copy_bytes: Vec<u8>,
}

/// A and B on one vault ("A1"); B rotates its key (epoch 1) and adds "B1"; A locks, B's file
/// lands in A's package as `vault 2.bin` and A's watcher queues it.
fn offered_setup() -> Setup {
    let dir = tempfile::tempdir().unwrap();
    let pa = dir.path().join("a").join("test.vault");
    fs::create_dir_all(pa.parent().unwrap()).unwrap();
    let mut a = SyncedVault::create(
        &pa,
        &pw(),
        KdfParams::for_tests(),
        DEV_A,
        Arc::new(NoopHooks),
    )
    .unwrap();
    a.set_backups_dir(Some(dir.path().join("local-a")));
    add(&mut a, "A1");
    a.start_watching().unwrap();
    let pb = dir.path().join("b").join("test.vault");
    fs::create_dir_all(&pb).unwrap();
    fs::copy(bin(&pa), bin(&pb)).unwrap();
    let mut b = SyncedVault::open(&pb, DEV_B, Arc::new(NoopHooks)).unwrap();
    b.set_backups_dir(Some(dir.path().join("local-b")));
    b.unlock(&pw()).unwrap();
    b.edit(|v| v.rotate_vault_key(&pw(), now()))
        .unwrap()
        .unwrap();
    add(&mut b, "B1");
    assert!(matches!(a.lock(), LockOutcome::Clean));
    let copy = pa.join("vault 2.bin");
    fs::copy(bin(&pb), pa.join(".copy.tmp")).unwrap();
    fs::rename(pa.join(".copy.tmp"), &copy).unwrap();
    let copy_bytes = fs::read(&copy).unwrap();
    settle(&mut a);
    Setup {
        _dir: dir,
        pa,
        a,
        pb,
        b,
        copy,
        copy_bytes,
    }
}

#[test]
fn plain_unlock_offers_a_copy_that_would_change_the_key_and_leaves_it_untouched() {
    let mut s = offered_setup();
    let a = &mut s.a;
    let events = a.subscribe();
    a.unlock(&pw()).unwrap();
    let own = tag(a);
    let slots = slot_ids(a);
    assert_eq!(fs::read(&s.copy).unwrap(), s.copy_bytes, "copy touched");
    assert_eq!(a.key_offers(), vec![s.copy.clone()]);
    assert_eq!(a.key_offers_replacing_key(), vec![s.copy.clone()]);
    assert_eq!(titles(a), ["A1"], "merged");
    assert!(!a.is_dirty());
    assert_eq!(
        counts(&events),
        (1, 0, 0),
        "one offer, no error, no key change"
    );

    // Events for the copy, rescans: offered once per content, nothing else.
    settle(a);
    settle(a);
    assert_eq!(counts(&events), (0, 0, 0));
    assert_eq!(a.key_offers(), vec![s.copy.clone()]);

    // Saving works under the session's own key and leaves the copy alone.
    add(a, "A2");
    settle(a);
    assert_eq!((tag(a), slot_ids(a)), (own, slots));
    assert_eq!(fs::read(&s.copy).unwrap(), s.copy_bytes);
    let mut fresh = SyncedVault::open(&s.pa, DEV_A, Arc::new(NoopHooks)).unwrap();
    fresh.unlock(&pw()).unwrap();
    assert_eq!(
        (tag(&fresh), titles(&fresh)),
        (own, vec!["A1".to_owned(), "A2".to_owned()])
    );
    assert_eq!(counts(&events).1, 0);
}

#[test]
fn accepting_takes_the_key_and_keeps_unsaved_edits() {
    let mut s = offered_setup();
    let rotated = tag(&s.b);
    let a = &mut s.a;
    a.unlock(&pw()).unwrap();
    insert(a, "unsaved");
    assert!(a.is_dirty());
    let events = a.subscribe();
    let done = a.accept_key_from_copies(&pw()).unwrap();
    assert_eq!(
        (
            done.tried,
            done.merged,
            done.key_changed,
            done.still_offered
        ),
        (1, 1, true, 0)
    );
    assert_eq!(counts(&events), (0, 1, 0));
    assert!(!s.copy.exists(), "not absorbed");
    assert_eq!(tag(a), rotated);
    assert_eq!(titles(a), ["A1", "B1", "unsaved"]);
    assert!(a.key_offers().is_empty());
    assert!(!a.is_dirty(), "saved");
    // The file now holds the rotated key with every item.
    let mut fresh = SyncedVault::open(&s.pa, DEV_A, Arc::new(NoopHooks)).unwrap();
    fresh.unlock(&pw()).unwrap();
    assert_eq!((tag(&fresh), titles(&fresh)), (rotated, titles(a)));
}

#[test]
fn a_wrong_password_at_the_explicit_step_changes_nothing() {
    let mut s = offered_setup();
    let a = &mut s.a;
    a.unlock(&pw()).unwrap();
    insert(a, "unsaved");
    let own = tag(a);
    let events = a.subscribe();
    let wrong = SecretString::new("not it".to_owned());
    let e = a.accept_key_from_copies(&wrong).unwrap_err();
    assert!(
        matches!(e, SyncError::Vault(VaultError::WrongPassword)),
        "{e:?}"
    );
    assert_eq!(tag(a), own);
    assert!(a.is_dirty());
    assert_eq!(titles(a), ["A1", "unsaved"]);
    assert_eq!(a.key_offers(), vec![s.copy.clone()]);
    assert_eq!(fs::read(&s.copy).unwrap(), s.copy_bytes);
    assert_eq!(counts(&events), (0, 0, 0));
}

#[test]
fn the_explicit_step_needs_an_unlocked_session() {
    let mut s = offered_setup();
    assert!(matches!(
        s.a.accept_key_from_copies(&pw()),
        Err(SyncError::Locked)
    ));
    assert!(s.a.key_offers().is_empty());
}

#[test]
fn an_offer_goes_with_its_file_and_ends_with_the_session() {
    let mut s = offered_setup();
    let a = &mut s.a;
    let events = a.subscribe();
    a.unlock(&pw()).unwrap();
    assert_eq!(a.key_offers().len(), 1);
    // A lock ends it; the next password unlock offers the same bytes again (no new event).
    assert!(matches!(a.lock(), LockOutcome::Clean));
    assert!(a.key_offers().is_empty());
    a.unlock(&pw()).unwrap();
    assert_eq!(a.key_offers(), vec![s.copy.clone()]);
    assert_eq!(counts(&events), (1, 0, 0));
    // Gone: no longer offered, before and after its event.
    fs::remove_file(&s.copy).unwrap();
    assert!(a.key_offers().is_empty());
    settle(a);
    assert!(a.key_offers().is_empty());
    let done = a.accept_key_from_copies(&pw()).unwrap();
    assert_eq!((done.tried, done.merged, done.key_changed), (0, 0, false));
    assert_eq!(counts(&events), (0, 0, 0));
}

/// The offered copy is replaced by bytes our own key opens: judged again, absorbed by the
/// watcher, no longer offered.
#[test]
fn an_offer_goes_when_the_copy_changes_into_one_our_key_opens() {
    let mut s = offered_setup();
    let a = &mut s.a;
    a.unlock(&pw()).unwrap();
    assert_eq!(a.key_offers().len(), 1);
    let staged = s.pa.join(".copy.tmp");
    fs::copy(bin(&s.pa), &staged).unwrap();
    fs::rename(&staged, &s.copy).unwrap();
    settle(a);
    assert!(!s.copy.exists(), "not absorbed");
    assert!(a.key_offers().is_empty());
    let _ = &s.pb;
}

/// M-11 holds at the explicit step: the bound is the vault file the accepting password opens.
/// A's file is made cheaper than the offered copy after the offer; accepting derives nothing
/// at the copy's cost, merges nothing and leaves it offered.
#[test]
fn the_explicit_step_keeps_the_m11_bound() {
    let mut s = offered_setup();
    let a = &mut s.a;
    a.unlock(&pw()).unwrap();
    assert_eq!(a.key_offers().len(), 1);
    let mut cheaper = KdfParams::for_tests();
    cheaper.m_cost_kib /= 2;
    a.edit(|v| v.change_password(&pw(), &pw(), cheaper, now()))
        .unwrap()
        .unwrap();
    a.save().unwrap();
    let own = tag(a);
    let events = a.subscribe();
    let done = a.accept_key_from_copies(&pw()).unwrap();
    assert_eq!(
        (
            done.tried,
            done.merged,
            done.key_changed,
            done.still_offered
        ),
        (1, 0, false, 1)
    );
    assert_eq!(tag(a), own);
    assert_eq!(fs::read(&s.copy).unwrap(), s.copy_bytes);
    assert_eq!(counts(&events), (0, 0, 0));
}

/// The password re-entered after a key mismatch is an explicit step (rule 4): it tries the
/// offered copies too and may take their key. B rotates twice; its second file is offered at
/// A's unlock, then its first replaces A's file (a key mismatch). Re-entering the password
/// adopts the file and then the copy's later key.
#[test]
fn the_re_entry_after_a_key_mismatch_takes_an_offered_key() {
    let mut s = offered_setup();
    let first = fs::read(bin(&s.pb)).unwrap();
    s.b.edit(|v| v.rotate_vault_key(&pw(), now()))
        .unwrap()
        .unwrap();
    add(&mut s.b, "B2");
    let latest = tag(&s.b);
    let staged = s.pa.join(".copy.tmp");
    fs::copy(bin(&s.pb), &staged).unwrap();
    fs::rename(&staged, &s.copy).unwrap();
    settle(&mut s.a);
    let a = &mut s.a;
    a.unlock(&pw()).unwrap();
    assert_eq!(a.key_offers(), vec![s.copy.clone()]);
    let staged = s.pa.join(".file.tmp");
    fs::write(&staged, &first).unwrap();
    fs::rename(&staged, bin(&s.pa)).unwrap();
    settle(a);
    assert!(a.save().is_err(), "key mismatch");
    let events = a.subscribe();
    a.unlock(&pw()).unwrap();
    assert!(!s.copy.exists(), "not absorbed");
    assert_eq!(tag(a), latest);
    assert_eq!(titles(a), ["A1", "B1", "B2"]);
    assert_eq!(counts(&events).1, 1);
    assert!(a.key_offers().is_empty());
}

/// Put `bytes` at `to` by rename, as a provider delivers a file.
fn deliver(bytes: &[u8], to: &Path) {
    let staged = to.with_file_name(".deliver.tmp");
    fs::write(&staged, bytes).unwrap();
    fs::rename(&staged, to).unwrap();
}

/// Review 2026-12-22 W1 (probe P3): the offered copy is replaced, before the accept and with
/// no poll in between, by other bytes under yet another key that the same password opens.
/// The accept takes nothing that was not offered: the session keeps its own key, the copy is
/// left byte-identical and offered anew (a new event). Accepting that offer then takes it.
#[test]
fn w1_the_accept_takes_only_the_bytes_offered() {
    let mut s = offered_setup();
    s.a.unlock(&pw()).unwrap();
    assert_eq!(s.a.key_offers(), vec![s.copy.clone()]);
    let own = tag(&s.a);
    s.b.edit(|v| v.rotate_vault_key(&pw(), now()))
        .unwrap()
        .unwrap();
    add(&mut s.b, "B2-never-offered");
    let replaced = fs::read(bin(&s.pb)).unwrap();
    deliver(&replaced, &s.copy);
    let events = s.a.subscribe();
    let done = s.a.accept_key_from_copies(&pw()).unwrap();
    assert_eq!(
        (
            done.tried,
            done.merged,
            done.key_changed,
            done.still_offered
        ),
        (1, 0, false, 1)
    );
    assert_eq!(tag(&s.a), own, "took a key that was never offered");
    assert_eq!(titles(&s.a), ["A1"]);
    assert_eq!(fs::read(&s.copy).unwrap(), replaced, "copy touched");
    assert_eq!(s.a.key_offers(), vec![s.copy.clone()]);
    assert_eq!(counts(&events), (1, 0, 0), "offered anew, nothing else");

    // The copy as offered now: accepted.
    let done = s.a.accept_key_from_copies(&pw()).unwrap();
    assert_eq!((done.merged, done.key_changed), (1, true));
    assert_eq!(tag(&s.a), tag(&s.b));
    assert_eq!(titles(&s.a), ["A1", "B1", "B2-never-offered"]);
    assert!(!s.copy.exists());
}

/// Review 2026-12-22 W2: a copy whose merge replaces the key AND the password slots (same
/// password, new salt) reports the key change before `PasswordChangedElsewhere`, on which the
/// app locks.
#[test]
fn w2_the_key_change_is_reported_before_the_password_change() {
    let mut s = offered_setup();
    let mut kdf = s.b.vault().unwrap().header().kdf.clone();
    kdf.salt[0] ^= 1;
    s.b.edit(|v| v.change_password_and_rotate(&pw(), &pw(), kdf, now()))
        .unwrap()
        .unwrap();
    add(&mut s.b, "B2");
    deliver(&fs::read(bin(&s.pb)).unwrap(), &s.copy);
    settle(&mut s.a);
    s.a.unlock(&pw()).unwrap();
    assert_eq!(s.a.key_offers(), vec![s.copy.clone()]);
    let events = s.a.subscribe();
    assert!(s.a.accept_key_from_copies(&pw()).unwrap().key_changed);
    let order: Vec<&str> = events
        .try_iter()
        .filter_map(|e| match e {
            SyncEvent::KeyChangedByConflictCopy => Some("key"),
            SyncEvent::PasswordChangedElsewhere => Some("password"),
            _ => None,
        })
        .collect();
    assert_eq!(order, ["key", "password"]);
}

/// 256 foreign vaults beside A's package (`foreign-<i>.vault`, plus `extra` more).
fn plant_foreign(s: &Setup, extra: usize) -> Vec<PathBuf> {
    let src = s._dir.path().join("src").join("F.vault");
    fs::create_dir_all(src.parent().unwrap()).unwrap();
    let hooks = Arc::new(NoopHooks);
    drop(SyncedVault::create(&src, &pw(), KdfParams::for_tests(), DEV_B, hooks).unwrap());
    let foreign = fs::read(bin(&src)).unwrap();
    (0..256 + extra)
        .map(|i| {
            let p = s.pa.parent().unwrap().join(format!("foreign-{i}.vault"));
            fs::create_dir(&p).unwrap();
            fs::write(bin(&p), &foreign).unwrap();
            p
        })
        .collect()
}

/// Review 2026-12-22 W3 (probe P5): 256 foreign vaults fill their own budget, not the room
/// of an offer. The copy needing the password is offered, stays offered across rescans, and
/// the accept takes it; no cap was hit, so nothing stands in the way of convergence.
#[test]
fn w3_foreign_vaults_do_not_silence_an_offer() {
    let mut s = offered_setup();
    plant_foreign(&s, 0);
    settle(&mut s.a);
    let events = s.a.subscribe();
    s.a.unlock(&pw()).unwrap();
    assert_eq!(s.a.key_offers(), vec![s.copy.clone()]);
    settle(&mut s.a);
    settle(&mut s.a);
    assert_eq!(
        s.a.key_offers(),
        vec![s.copy.clone()],
        "dropped by a rescan"
    );
    assert_eq!(counts(&events), (1, 0, 0));
    assert!(!s.a.candidates_over_cap());
    let done = s.a.accept_key_from_copies(&pw()).unwrap();
    assert_eq!((done.tried, done.key_changed), (1, true));
    assert_eq!(tag(&s.a), tag(&s.b));
    assert!(!s.copy.exists());
}

/// Review 2026-12-22 W3 (probe P10): with the foreign budget full, a copy of our vault that
/// neither our key nor the password opens is still reported, once.
#[test]
fn w3_foreign_vaults_do_not_silence_an_unmergeable_copy() {
    let mut s = offered_setup();
    let other = SecretString::new("another password".to_owned());
    s.b.edit(|v| v.change_password(&pw(), &other, KdfParams::for_tests(), now()))
        .unwrap()
        .unwrap();
    s.b.save().unwrap();
    deliver(&fs::read(bin(&s.pb)).unwrap(), &s.copy);
    plant_foreign(&s, 0);
    settle(&mut s.a);
    let events = s.a.subscribe();
    s.a.unlock(&pw()).unwrap();
    settle(&mut s.a);
    assert_eq!(counts(&events), (0, 0, 1), "one error event");
    assert!(s.copy.exists() && s.a.key_offers().is_empty());
}

/// Review 2026-12-22 W3: a foreign vault past its own budget is left unremembered, and a run
/// that wants to claim convergence (`vault sync`) is told (256 alone fit: the test above).
#[test]
fn w3_a_capped_map_rules_out_convergence() {
    let mut s = offered_setup();
    plant_foreign(&s, 1);
    settle(&mut s.a);
    assert_eq!(s.a.sibling_maps_for_tests()[0], 256);
    assert!(s.a.candidates_over_cap());
}

/// Review 2026-12-22 W4 (S17, probe P9): the explicit step is refused while a key mismatch
/// stands (the password re-entry is the step then); the session's key is unchanged.
#[test]
fn s17_the_explicit_step_is_refused_during_a_key_mismatch() {
    let mut s = offered_setup();
    s.a.unlock(&pw()).unwrap();
    assert_eq!(s.a.key_offers(), vec![s.copy.clone()]);
    let own = tag(&s.a);
    deliver(&fs::read(bin(&s.pb)).unwrap(), &bin(&s.pa));
    settle(&mut s.a);
    let r = s.a.accept_key_from_copies(&pw());
    assert!(matches!(r, Err(SyncError::KeyMismatch)), "{r:?}");
    assert_eq!(tag(&s.a), own);
    assert_eq!(fs::read(&s.copy).unwrap(), s.copy_bytes);
}
