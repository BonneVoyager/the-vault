//! Security review 2026-12-22. M-11: the typed password is tried on a conflicted copy only
//! when the copy's (unauthenticated) KDF costs no more than the vault file the password just
//! opened; probe A.2 with small parameters and a copy the password WOULD open, so a
//! derivation shows as an absorbed copy. L-67: the per-sibling maps are capped and a poll
//! emits at most one `ForeignVault`; probe A.5.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crossbeam_channel::Receiver;
use tempfile::TempDir;
use vault_core::{Item, KdfParams, SecretString, Uuid};
use vault_sync::{LockOutcome, NoopHooks, SyncEvent, SyncedVault, VAULT_FILE_NAME};

const DEV_A: Uuid = Uuid::from_u128(0xA);
const DEV_B: Uuid = Uuid::from_u128(0xB);
const CAP: usize = 256;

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

fn add(v: &mut SyncedVault, title: &str) {
    let t = now();
    v.edit(|vault| vault.insert(Item::new(title, Uuid::nil(), t), t))
        .unwrap();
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

fn errors(events: &Receiver<SyncEvent>) -> usize {
    events
        .try_iter()
        .filter(|e| matches!(e, SyncEvent::Error(_)))
        .count()
}

fn settle(v: &mut SyncedVault) {
    v.simulate_signal_overflow_for_tests();
    while v.poll() > 0 {}
}

/// The test KDF scaled: `m` times the memory, `t` times the passes, `div` dividing memory.
fn kdf(m: u32, t: u32, div: u32) -> KdfParams {
    let mut k = KdfParams::for_tests();
    k.m_cost_kib = k.m_cost_kib * m / div;
    k.t_cost *= t;
    k
}

/// A, unlocked and watching at the test KDF, holding "A1".
fn mac_a(dir: &TempDir) -> (PathBuf, SyncedVault) {
    let pkg = dir.path().join("a").join("test.vault");
    fs::create_dir_all(pkg.parent().unwrap()).unwrap();
    let mut a = SyncedVault::create(
        &pkg,
        &pw(),
        KdfParams::for_tests(),
        DEV_A,
        Arc::new(NoopHooks),
    )
    .unwrap();
    a.set_backups_dir(Some(dir.path().join("local-a")));
    add(&mut a, "A1");
    a.start_watching().unwrap();
    (pkg, a)
}

/// B: another Mac on A's file, unlocked with the password.
fn mac_b(dir: &TempDir, from: &Path) -> (PathBuf, SyncedVault) {
    let pkg = dir.path().join("b").join("test.vault");
    fs::create_dir_all(&pkg).unwrap();
    fs::copy(bin(from), bin(&pkg)).unwrap();
    let mut b = SyncedVault::open(&pkg, DEV_B, Arc::new(NoopHooks)).unwrap();
    b.set_backups_dir(Some(dir.path().join("local-b")));
    b.unlock(&pw()).unwrap();
    (pkg, b)
}

/// B's file arrives beside A as the iCloud package copy `test 2.vault`.
fn plant_package(from: &Path, beside: &Path) -> PathBuf {
    let stage = beside.parent().unwrap().join(".stage");
    fs::create_dir(&stage).unwrap();
    fs::copy(bin(from), bin(&stage)).unwrap();
    let copy = beside.parent().unwrap().join("test 2.vault");
    fs::rename(&stage, &copy).unwrap();
    copy
}

/// A copy under another key that the SAME password opens, at `cost`, lands while A is locked.
/// The password unlock (at the test KDF) must not derive at the copy's cost: the copy stays,
/// reported once as unmergeable, nothing merged. Once A's own file costs as much, the next
/// password unlock opens it, so nothing is lost. Before M-11 the first unlock absorbed it.
/// Retargeted 2026-12-22 (owner decision on review W-b): the copy's rotated key would replace
/// A's, so that unlock offers it and the explicit step absorbs it.
fn costlier_copy_waits_for_a_file_that_costs_as_much(cost: KdfParams) {
    let dir = tempfile::tempdir().unwrap();
    let (pa, mut a) = mac_a(&dir);
    let (pb, mut b) = mac_b(&dir, &pa);
    b.edit(|v| v.change_password_and_rotate(&pw(), &pw(), cost.clone(), now()))
        .unwrap()
        .unwrap();
    add(&mut b, "B1");
    assert!(matches!(a.lock(), LockOutcome::Clean));
    let copy = plant_package(&pb, &pa);
    settle(&mut a); // queued: no key while locked
    let events = a.subscribe();
    a.unlock(&pw()).unwrap();
    assert!(bin(&copy).exists(), "the copy was tried with the password");
    assert_eq!(titles(&a), ["A1"]);
    assert_eq!(errors(&events), 1, "reported once as unmergeable");
    assert!(!a.is_dirty());

    // A's own file at the copy's cost (or more): the bound admits it.
    let raised = KdfParams {
        m_cost_kib: cost.m_cost_kib.max(KdfParams::for_tests().m_cost_kib),
        t_cost: cost.t_cost.max(KdfParams::for_tests().t_cost),
        ..KdfParams::for_tests()
    };
    a.edit(|v| v.change_password(&pw(), &pw(), raised, now()))
        .unwrap()
        .unwrap();
    a.save().unwrap();
    assert!(matches!(a.lock(), LockOutcome::Clean));
    a.unlock(&pw()).unwrap();
    assert_eq!(
        a.key_offers(),
        vec![copy.clone()],
        "offered once the file costs as much"
    );
    assert!(a.accept_key_from_copies(&pw()).unwrap().key_changed);
    assert!(!copy.exists(), "absorbed once the file costs as much");
    assert_eq!(titles(&a), ["A1", "B1"]);
}

#[test]
fn m11_copy_with_more_memory_is_not_tried() {
    costlier_copy_waits_for_a_file_that_costs_as_much(kdf(2, 1, 1));
}

#[test]
fn m11_copy_with_more_passes_is_not_tried() {
    costlier_copy_waits_for_a_file_that_costs_as_much(kdf(1, 2, 1));
}

/// Less memory but more work (m × t): refused too.
#[test]
fn m11_copy_with_less_memory_but_more_work_is_not_tried() {
    costlier_copy_waits_for_a_file_that_costs_as_much(kdf(1, 4, 2));
}

/// The bound is "no higher": a copy at exactly the file's cost (fresh salt) is still opened
/// with the password at the unlock. Retargeted 2026-12-22 (owner decision on review W-b): its
/// rotated key would replace A's, so the unlock offers it (opened: no error) and the explicit
/// step absorbs it.
#[test]
fn m11_copy_at_the_same_cost_is_absorbed() {
    let dir = tempfile::tempdir().unwrap();
    let (pa, mut a) = mac_a(&dir);
    let (pb, mut b) = mac_b(&dir, &pa);
    b.edit(|v| v.change_password_and_rotate(&pw(), &pw(), KdfParams::for_tests(), now()))
        .unwrap()
        .unwrap();
    add(&mut b, "B1");
    assert!(matches!(a.lock(), LockOutcome::Clean));
    let copy = plant_package(&pb, &pa);
    settle(&mut a);
    let events = a.subscribe();
    a.unlock(&pw()).unwrap();
    assert_eq!(
        a.key_offers(),
        vec![copy.clone()],
        "opened with the password"
    );
    assert_eq!(errors(&events), 0);
    assert!(a.accept_key_from_copies(&pw()).unwrap().key_changed);
    assert!(!copy.exists(), "opened with the password and absorbed");
    assert_eq!(titles(&a), ["A1", "B1"]);
    assert_eq!(errors(&events), 0);
}

/// The re-entry path (`retry_unmergeable`) obeys the same bound, against the file the
/// re-entered password opened: B's earlier file (pw2, costlier, key 1) lands as a copy; B's
/// later file (pw2, test KDF, key 2) replaces A's primary. Re-entering pw2 adopts the file
/// and leaves the copy untried (before M-11 it was opened at its cost and absorbed).
#[test]
fn m11_re_entry_does_not_try_a_costlier_copy() {
    let dir = tempfile::tempdir().unwrap();
    let (pa, mut a) = mac_a(&dir);
    let (pb, mut b) = mac_b(&dir, &pa);
    b.edit(|v| v.change_password_and_rotate(&pw(), &pw2(), kdf(2, 1, 1), now()))
        .unwrap()
        .unwrap();
    add(&mut b, "B1");
    let copy = pa.join("vault 2.bin");
    fs::copy(bin(&pb), &copy).unwrap();
    let events = a.subscribe();
    settle(&mut a);
    assert_eq!(errors(&events), 1, "our key does not open it");
    b.edit(|v| v.change_password_and_rotate(&pw2(), &pw2(), KdfParams::for_tests(), now()))
        .unwrap()
        .unwrap();
    add(&mut b, "B2");
    let tmp = pa.join(".delivery.tmp");
    fs::copy(bin(&pb), &tmp).unwrap();
    fs::rename(&tmp, bin(&pa)).unwrap();
    settle(&mut a);
    assert!(a.save().is_err(), "key mismatch");
    a.unlock(&pw2()).unwrap();
    assert!(copy.exists(), "the copy was tried with the password");
    assert_eq!(titles(&a), ["A1", "B1", "B2"]);
    assert_eq!(errors(&events), 0, "the same bytes are not reported again");
}

// ---- L-67 ----------------------------------------------------------------------------------

/// Probe A.5: 600 foreign vaults and 600 copies of our vault (names that are no provider's
/// pattern, so merged and kept) beside the package. Every poll emits at most one
/// `ForeignVault`; the per-sibling maps never pass 256; nothing is deleted; a copy left
/// unremembered at the cap is handled once a kept copy goes.
#[test]
fn l67_sibling_maps_are_capped_and_one_foreign_event_per_poll() {
    const N: usize = 600;
    let dir = tempfile::tempdir().unwrap();
    let pkg = dir.path().join("Mine.vault");
    let hooks: Arc<dyn vault_sync::CloudHooks> = Arc::new(NoopHooks);
    let mut v =
        SyncedVault::create(&pkg, &pw(), KdfParams::for_tests(), DEV_A, hooks.clone()).unwrap();
    let other = dir.path().join("Foreign-src.vault");
    let f = SyncedVault::create(&other, &pw(), KdfParams::for_tests(), DEV_B, hooks).unwrap();
    let foreign = fs::read(bin(&other)).unwrap();
    drop(f);
    fs::remove_dir_all(&other).unwrap();
    let ours = fs::read(bin(&pkg)).unwrap();
    let mut planted = Vec::new();
    for i in 0..N {
        for (name, bytes) in [("planted-foreign", &foreign), ("planted-copy", &ours)] {
            let p = dir.path().join(format!("{name}-{i}.vault"));
            fs::create_dir(&p).unwrap();
            fs::write(bin(&p), bytes).unwrap();
            planted.push(p);
        }
    }
    let rx = v.subscribe();
    v.start_watching().unwrap();
    let (foreign_events, mut absorbed) = (std::cell::Cell::new(0), Vec::new());
    let drain = |v: &mut SyncedVault, absorbed: &mut Vec<PathBuf>| {
        let work = v.poll();
        let mut foreign_now = 0;
        for e in rx.try_iter() {
            match e {
                SyncEvent::ForeignVault => foreign_now += 1,
                SyncEvent::ConflictAbsorbed { path, .. } => absorbed.push(path),
                _ => {}
            }
        }
        assert!(
            foreign_now <= 1,
            "{foreign_now} ForeignVault events in one poll"
        );
        foreign_events.set(foreign_events.get() + foreign_now);
        let maps = v.sibling_maps_for_tests();
        assert!(maps.iter().all(|&n| n <= CAP), "{maps:?}");
        work
    };
    while drain(&mut v, &mut absorbed) > 0 {}
    assert_eq!(v.sibling_maps_for_tests(), [CAP, CAP, 0]);
    assert!(foreign_events.get() >= 1);
    assert_eq!(
        absorbed.len(),
        CAP,
        "copies past the cap are merged silently"
    );
    assert!(planted.iter().all(|p| bin(p).exists()), "nothing deleted");

    // Ten kept copies go: their events free room, the rescan reaches ten of the copies left
    // unremembered at the cap.
    let gone: Vec<PathBuf> = absorbed.drain(..10).collect();
    absorbed.clear();
    for p in &gone {
        fs::remove_dir_all(p).unwrap();
    }
    let deadline = Instant::now() + Duration::from_secs(60);
    while absorbed.len() < 10 && Instant::now() < deadline {
        if drain(&mut v, &mut absorbed) == 0 {
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    assert_eq!(
        absorbed.len(),
        10,
        "copies past the cap handled on a later poll"
    );
    assert!(absorbed.iter().all(|p| !gone.contains(p)));
    while drain(&mut v, &mut absorbed) > 0 {}
    assert_eq!(v.sibling_maps_for_tests()[1], CAP);
    let left = planted.iter().filter(|p| bin(p).exists()).count();
    assert_eq!(left, 2 * N - gone.len(), "nothing else deleted");
}

// ---- review of the fix set, 2026-12-22 (W4) ------------------------------------------------

/// S6 (probe P8): a copy asking for MORE memory than the vault file, at no more total work
/// (file m, t = 2; copy 2m, t = 1), is not tried with the password: reported once as one the
/// password does not open, not offered, left in place.
#[test]
fn s6_a_copy_with_more_memory_but_no_more_work_is_not_tried() {
    let dir = tempfile::tempdir().unwrap();
    let (pa, mut a) = mac_a(&dir);
    a.edit(|v| v.change_password(&pw(), &pw(), kdf(1, 2, 1), now()))
        .unwrap()
        .unwrap();
    a.save().unwrap();
    let (pb, mut b) = mac_b(&dir, &pa);
    b.edit(|v| v.change_password_and_rotate(&pw(), &pw(), kdf(2, 1, 1), now()))
        .unwrap()
        .unwrap();
    add(&mut b, "B1");
    assert!(matches!(a.lock(), LockOutcome::Clean));
    let copy = plant_package(&pb, &pa);
    settle(&mut a);
    let events = a.subscribe();
    a.unlock(&pw()).unwrap();
    assert!(
        a.key_offers().is_empty(),
        "derived at more memory than the file"
    );
    assert_eq!(errors(&events), 1);
    assert!(bin(&copy).exists());
    assert_eq!(titles(&a), ["A1"]);
}

/// S15: `waiting_for_blobs` is capped. 257 provider copies of our vault reference a blob that
/// neither side holds; each is merged and kept waiting, but at most 256 are remembered.
#[test]
fn s15_packages_waiting_for_blobs_are_capped() {
    let dir = tempfile::tempdir().unwrap();
    let (pa, mut a) = mac_a(&dir);
    let item = a.vault().unwrap().items().next().unwrap().id;
    let id = a
        .add_attachment(item, "f.bin", &b"blob"[..], 4, now())
        .unwrap();
    a.save().unwrap();
    fs::remove_file(
        a.attachments_dir()
            .join(vault_core::attachment::blob_file_name(id)),
    )
    .unwrap();
    let ours = fs::read(bin(&pa)).unwrap();
    for n in 2..CAP + 3 {
        let p = pa.parent().unwrap().join(format!("test {n}.vault"));
        fs::create_dir(&p).unwrap();
        fs::write(bin(&p), &ours).unwrap();
    }
    settle(&mut a);
    assert_eq!(a.sibling_maps_for_tests()[2], CAP);
    assert!(a.candidates_over_cap());
}
