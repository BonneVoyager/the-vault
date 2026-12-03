//! A master password changed on one Mac while another holds the vault unlocked (owner's
//! two-Mac Dropbox report, 2026-12-04).
//!
//! Part 1: B's edits made after adopting A's new header must reach A while A stays unlocked.
//! Part 2: B is told once, through `SyncEvent::PasswordChangedElsewhere`, so the app can lock.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crossbeam_channel::Receiver;
use tempfile::TempDir;
use vault_core::{Item, KdfParams, SecretString, Uuid};
use vault_sync::{NoopHooks, ResealControl, SyncEvent, SyncedVault, VAULT_FILE_NAME};

const DEV_A: Uuid = Uuid::from_u128(0xA);
const DEV_B: Uuid = Uuid::from_u128(0xB);
const DEADLINE: Duration = Duration::from_secs(20);

fn pw() -> SecretString {
    SecretString::new("correct horse battery staple".to_owned())
}

fn pw2() -> SecretString {
    SecretString::new("a different password".to_owned())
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

/// Test KDF params with a fresh salt (what the app's Change Password does).
fn fresh_kdf() -> KdfParams {
    KdfParams {
        salt: KdfParams::recommended().salt,
        ..KdfParams::for_tests()
    }
}

struct Events {
    rx: Receiver<SyncEvent>,
    seen: Vec<SyncEvent>,
}

impl Events {
    fn new(v: &SyncedVault) -> Self {
        Self {
            rx: v.subscribe(),
            seen: Vec::new(),
        }
    }
    fn take(&mut self) -> Vec<SyncEvent> {
        self.seen.extend(self.rx.try_iter());
        std::mem::take(&mut self.seen)
    }
}

fn count(events: &[SyncEvent], f: impl Fn(&SyncEvent) -> bool) -> usize {
    events.iter().filter(|e| f(e)).count()
}

fn changed_elsewhere(e: &SyncEvent) -> bool {
    matches!(e, SyncEvent::PasswordChangedElsewhere)
}

fn merged(e: &SyncEvent) -> bool {
    matches!(e, SyncEvent::Merged(_))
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

fn add(v: &mut SyncedVault, title: &str) {
    let now = wall_ms();
    v.edit(|vault| vault.insert(Item::new(title, Uuid::nil(), now), now))
        .unwrap();
    v.save().unwrap();
}

/// Two Macs, each with its own copy of the package (`<dir>/a`, `<dir>/b`), both unlocked and
/// watching; [`sync`] plays the provider.
fn two_macs() -> (TempDir, PathBuf, SyncedVault, PathBuf, SyncedVault) {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir(dir.path().join("a")).unwrap();
    let pa = dir.path().join("a").join("test.vault");
    let mut a = SyncedVault::create(
        &pa,
        &pw(),
        KdfParams::for_tests(),
        DEV_A,
        Arc::new(NoopHooks),
    )
    .unwrap();
    a.set_backups_dir(Some(dir.path().join("local-a")));
    add(&mut a, "first");
    let pb = dir.path().join("b").join("test.vault");
    fs::create_dir_all(pb.join("attachments")).unwrap();
    fs::copy(bin(&pa), bin(&pb)).unwrap();
    let mut b = SyncedVault::open(&pb, DEV_B, Arc::new(NoopHooks)).unwrap();
    b.set_backups_dir(Some(dir.path().join("local-b")));
    b.unlock(&pw()).unwrap();
    a.start_watching().unwrap();
    b.start_watching().unwrap();
    (dir, pa, a, pb, b)
}

/// The fake provider: deliver `from`'s `vault.bin` into `to_pkg` and let `to` reconcile now.
fn sync(from: &Path, to_pkg: &Path, to: &mut SyncedVault) {
    let tmp = to_pkg.join(".delivery.tmp");
    fs::copy(bin(from), &tmp).unwrap();
    fs::rename(&tmp, bin(to_pkg)).unwrap();
    to.simulate_signal_overflow_for_tests();
    while to.poll() > 0 {}
}

fn change_password(v: &mut SyncedVault) {
    v.edit(|vault| vault.change_password(&pw(), &pw2(), fresh_kdf(), wall_ms()))
        .unwrap()
        .unwrap();
    v.save().unwrap();
}

/// Part 1, plain `change_password`: A changes the password, B adopts the header, B edits, A
/// (still unlocked) merges B's edit. Then both ways once more.
#[test]
fn edit_after_password_change_reaches_the_changing_mac() {
    let (_dir, pa, mut a, pb, mut b) = two_macs();
    let (mut ea, mut eb) = (Events::new(&a), Events::new(&b));
    change_password(&mut a);
    sync(&pa, &pb, &mut b);
    let on_b = eb.take();
    assert_eq!(count(&on_b, merged), 1, "{on_b:?}");
    assert_eq!(count(&on_b, changed_elsewhere), 1, "{on_b:?}");
    assert!(b.save_blocked().is_none());

    add(&mut b, "from b");
    sync(&pb, &pa, &mut a);
    let on_a = ea.take();
    assert!(on_a.iter().any(merged), "{on_a:?}");
    assert_eq!(count(&on_a, changed_elsewhere), 0, "{on_a:?}");
    assert_eq!(titles(&a), ["first", "from b"]);

    // And on: A edits, B merges; B's old password is gone, the new one opens B's file.
    add(&mut a, "from a");
    sync(&pa, &pb, &mut b);
    assert_eq!(titles(&b), ["first", "from a", "from b"]);
    assert_eq!(count(&eb.take(), changed_elsewhere), 0);
    let on_disk = vault_core::LockedVault::parse(&fs::read(bin(&pb)).unwrap()).unwrap();
    assert!(on_disk.unlock(&pw()).is_err());
    assert!(on_disk.unlock(&pw2()).is_ok());
}

/// Part 1 with `change_password_and_rotate` (a new key): B reports the key replacement, not a
/// password change; after B re-enters the new password its edit reaches A.
#[test]
fn edit_after_password_change_with_new_key_reaches_the_changing_mac() {
    let (_dir, pa, mut a, pb, mut b) = two_macs();
    let (mut ea, mut eb) = (Events::new(&a), Events::new(&b));
    a.rotate_key(
        &pw(),
        Some(&pw2()),
        Some(fresh_kdf()),
        wall_ms(),
        &mut |_| ResealControl::Continue,
    )
    .unwrap();
    sync(&pa, &pb, &mut b);
    let on_b = eb.take();
    assert_eq!(
        count(&on_b, |e| matches!(
            e,
            SyncEvent::KeyMismatch | SyncEvent::KeyRotatedOnDisk
        )),
        1,
        "{on_b:?}"
    );
    assert_eq!(count(&on_b, changed_elsewhere), 0, "{on_b:?}");
    b.unlock(&pw2()).unwrap();
    assert_eq!(count(&eb.take(), changed_elsewhere), 0);

    add(&mut b, "from b");
    sync(&pb, &pa, &mut a);
    let on_a = ea.take();
    assert!(on_a.iter().any(merged), "{on_a:?}");
    assert_eq!(titles(&a), ["first", "from b"]);
}

/// Part 1 with the real watcher on one shared package (two processes' view of one Dropbox
/// folder): no fake delivery, only FSEvents.
#[test]
fn edit_after_password_change_reaches_the_changing_mac_through_the_watcher() {
    let dir = tempfile::tempdir().unwrap();
    let pkg = dir.path().join("test.vault");
    let mut a = SyncedVault::create(
        &pkg,
        &pw(),
        KdfParams::for_tests(),
        DEV_A,
        Arc::new(NoopHooks),
    )
    .unwrap();
    a.set_backups_dir(Some(dir.path().join("local-a")));
    add(&mut a, "first");
    let mut b = SyncedVault::open(&pkg, DEV_B, Arc::new(NoopHooks)).unwrap();
    b.set_backups_dir(Some(dir.path().join("local-b")));
    b.unlock(&pw()).unwrap();
    a.start_watching().unwrap();
    b.start_watching().unwrap();
    let mut eb = Events::new(&b);

    change_password(&mut a);
    let mut on_b = Vec::new();
    assert!(wait_until(|| {
        a.poll();
        b.poll();
        on_b.extend(eb.take());
        on_b.iter().any(changed_elsewhere)
    }));
    add(&mut b, "from b");
    assert!(
        wait_until(|| {
            a.poll();
            b.poll();
            titles(&a) == ["first", "from b"]
        }),
        "B's edit never reached A"
    );
    // Settle, then exactly one report on B for the one change.
    let until = Instant::now() + vault_sync::DEBOUNCE * 4;
    while Instant::now() < until {
        a.poll();
        b.poll();
        thread::sleep(Duration::from_millis(25));
    }
    on_b.extend(eb.take());
    assert_eq!(count(&on_b, changed_elsewhere), 1, "{on_b:?}");
}

fn wait_until(mut done: impl FnMut() -> bool) -> bool {
    let start = Instant::now();
    while start.elapsed() < DEADLINE {
        if done() {
            return true;
        }
        thread::sleep(Duration::from_millis(25));
    }
    done()
}

/// Part 1 variant: B edits before its watcher noticed A's change, so B's save adopts A's
/// header in its pre-write merge (B is told then); A still merges B's edit.
#[test]
fn edit_merged_by_the_pre_write_read_reaches_the_changing_mac() {
    let (_dir, pa, mut a, pb, mut b) = two_macs();
    let mut eb = Events::new(&b);
    change_password(&mut a);
    fs::copy(bin(&pa), bin(&pb)).unwrap();
    add(&mut b, "from b");
    assert_eq!(count(&eb.take(), changed_elsewhere), 1);
    sync(&pb, &pa, &mut a);
    assert_eq!(titles(&a), ["first", "from b"]);
}

fn kek() -> vault_core::SecretVec<u8> {
    vault_core::SecretVec::new(vec![7u8; 32])
}

/// B enrols Touch ID (an enclave slot), A merges that, then B is unlocked with Touch ID.
/// Returns the slot id.
fn touch_id_on_b(pa: &Path, a: &mut SyncedVault, pb: &Path, b: &mut SyncedVault) -> Uuid {
    let slot = b.edit(|v| v.add_enclave_slot(&kek(), wall_ms())).unwrap();
    b.save().unwrap();
    sync(pb, pa, a);
    assert!(a.vault().unwrap().slots().any(|(id, _)| id == slot));
    assert!(matches!(b.lock(), vault_sync::LockOutcome::Clean));
    b.unlock_with_kek(slot, &kek()).unwrap();
    slot
}

/// Part 1 + 2 with a Touch ID session on B: told once, saving still works, the edit reaches A,
/// and this Mac's enclave slot (kept by A's `change_password`, same vault key) still opens.
#[test]
fn touch_id_session_is_told_and_its_slot_survives() {
    let (_dir, pa, mut a, pb, mut b) = two_macs();
    let slot = touch_id_on_b(&pa, &mut a, &pb, &mut b);
    let mut eb = Events::new(&b);
    change_password(&mut a);
    sync(&pa, &pb, &mut b);
    let on_b = eb.take();
    assert_eq!(count(&on_b, changed_elsewhere), 1, "{on_b:?}");
    add(&mut b, "from b");
    sync(&pb, &pa, &mut a);
    assert_eq!(titles(&a), ["first", "from b"]);
    assert!(matches!(b.lock(), vault_sync::LockOutcome::Clean));
    b.unlock_with_kek(slot, &kek()).unwrap();
    assert!(b.unlock(&pw()).is_err());
    assert!(b.save_blocked().is_none());
}

/// This Mac's own password change is not reported here, nor on its own write-back.
#[test]
fn own_password_change_is_not_reported() {
    let (_dir, pa, mut a, pb, mut b) = two_macs();
    let (mut ea, mut eb) = (Events::new(&a), Events::new(&b));
    change_password(&mut b);
    assert_eq!(count(&eb.take(), changed_elsewhere), 0);
    sync(&pb, &pa, &mut a);
    assert_eq!(count(&ea.take(), changed_elsewhere), 1);
    // A's write-back carries B's own header: nothing to report on B.
    add(&mut a, "from a");
    sync(&pa, &pb, &mut b);
    let on_b = eb.take();
    assert!(on_b.iter().any(merged), "{on_b:?}");
    assert_eq!(count(&on_b, changed_elsewhere), 0, "{on_b:?}");
}

/// Touch ID enrolled (and removed) on A changes the slot set, not the password: no report.
#[test]
fn enclave_slot_change_elsewhere_is_not_reported() {
    let (_dir, pa, mut a, pb, mut b) = two_macs();
    let mut eb = Events::new(&b);
    let slot = a.edit(|v| v.add_enclave_slot(&kek(), wall_ms())).unwrap();
    a.save().unwrap();
    sync(&pa, &pb, &mut b);
    let on_b = eb.take();
    assert!(
        on_b.iter()
            .any(|e| matches!(e, SyncEvent::Merged(m) if m.report.header_updated))
    );
    assert_eq!(count(&on_b, changed_elsewhere), 0, "{on_b:?}");
    a.edit(|v| v.remove_slot(slot, wall_ms())).unwrap().unwrap();
    a.save().unwrap();
    sync(&pa, &pb, &mut b);
    let on_b = eb.take();
    assert!(
        on_b.iter()
            .any(|e| matches!(e, SyncEvent::Merged(m) if m.report.header_updated))
    );
    assert_eq!(count(&on_b, changed_elsewhere), 0, "{on_b:?}");
}

/// A re-calibration on A (same password, new KDF costs and salt, Settings ▸ Re-calibrate) goes
/// through `change_password` like a password change and cannot be told from one: reported once.
#[test]
fn kdf_only_change_elsewhere_is_reported_once() {
    let (_dir, pa, mut a, pb, mut b) = two_macs();
    let mut eb = Events::new(&b);
    let kdf = KdfParams {
        t_cost: KdfParams::for_tests().t_cost + 1,
        ..KdfParams::for_tests()
    };
    a.edit(|v| v.change_password(&pw(), &pw(), kdf, wall_ms()))
        .unwrap()
        .unwrap();
    a.save().unwrap();
    sync(&pa, &pb, &mut b);
    sync(&pa, &pb, &mut b);
    let on_b = eb.take();
    assert_eq!(count(&on_b, changed_elsewhere), 1, "{on_b:?}");
    assert!(b.unlock(&pw()).is_ok());
}

/// B changed its password after A did: B's header wins the merge, so B (whose password is the
/// one in force) is told nothing; A, whose change lost, is.
#[test]
fn our_header_winning_is_not_reported() {
    let (_dir, pa, mut a, pb, mut b) = two_macs();
    let (mut ea, mut eb) = (Events::new(&a), Events::new(&b));
    change_password(&mut a);
    thread::sleep(Duration::from_millis(5));
    b.edit(|v| v.change_password(&pw(), &pw(), fresh_kdf(), wall_ms()))
        .unwrap()
        .unwrap();
    // Not saved yet: the merge below sees B's newer header in memory.
    sync(&pa, &pb, &mut b);
    let on_b = eb.take();
    assert!(on_b.iter().any(merged), "{on_b:?}");
    assert_eq!(count(&on_b, changed_elsewhere), 0, "{on_b:?}");
    sync(&pb, &pa, &mut a);
    assert_eq!(count(&ea.take(), changed_elsewhere), 1);
}

/// A provider's conflicted copy (Dropbox per-file) carrying A's new password header: reported
/// once, ahead of its `ConflictAbsorbed`.
#[test]
fn conflicted_copy_with_a_new_password_is_reported_once() {
    let (_dir, pa, mut a, pb, mut b) = two_macs();
    let mut eb = Events::new(&b);
    change_password(&mut a);
    let copy = pb.join("vault (A's conflicted copy 2026-12-04).bin");
    let tmp = pb.join(".copy.tmp");
    fs::copy(bin(&pa), &tmp).unwrap();
    fs::rename(&tmp, &copy).unwrap();
    assert!(wait_until(|| {
        b.poll();
        eb.seen.extend(eb.rx.try_iter());
        eb.seen
            .iter()
            .any(|e| matches!(e, SyncEvent::ConflictAbsorbed { .. }))
    }));
    let on_b = eb.take();
    assert_eq!(count(&on_b, changed_elsewhere), 1, "{on_b:?}");
    let at = |f: fn(&SyncEvent) -> bool| on_b.iter().position(f).unwrap();
    assert!(
        at(changed_elsewhere) < at(|e| matches!(e, SyncEvent::ConflictAbsorbed { .. })),
        "{on_b:?}"
    );
    assert!(!copy.exists());
}

/// A locked Mac that unlocks the changed file with the new password is not told: the user just
/// typed it.
#[test]
fn unlock_of_a_changed_file_is_not_reported() {
    let (_dir, pa, mut a, pb, mut b) = two_macs();
    assert!(matches!(b.lock(), vault_sync::LockOutcome::Clean));
    let mut eb = Events::new(&b);
    change_password(&mut a);
    sync(&pa, &pb, &mut b);
    b.unlock(&pw2()).unwrap();
    let on_b = eb.take();
    assert_eq!(count(&on_b, changed_elsewhere), 0, "{on_b:?}");
}

/// A core caller that changes the password but keeps the salt and costs is still told, by the
/// fresh password slot ids.
#[test]
fn password_change_with_the_same_kdf_is_reported_once() {
    let (_dir, pa, mut a, pb, mut b) = two_macs();
    let mut eb = Events::new(&b);
    a.edit(|v| {
        let kdf = v.header().kdf.clone();
        v.change_password(&pw(), &pw2(), kdf, wall_ms())
    })
    .unwrap()
    .unwrap();
    a.save().unwrap();
    sync(&pa, &pb, &mut b);
    assert_eq!(count(&eb.take(), changed_elsewhere), 1);
}

const V3_BASIC: &[u8] = include_bytes!("../../vault-core/tests/fixtures/v3-basic.vault");

/// Two Macs on a version 3 vault (the fixture's password is `pw()`).
fn two_macs_v3() -> (TempDir, PathBuf, SyncedVault, PathBuf, SyncedVault) {
    let dir = tempfile::tempdir().unwrap();
    let open = |side: &str, dev: Uuid| {
        let pkg = dir.path().join(side).join("test.vault");
        fs::create_dir_all(pkg.join("attachments")).unwrap();
        fs::write(bin(&pkg), V3_BASIC).unwrap();
        let mut v = SyncedVault::open(&pkg, dev, Arc::new(NoopHooks)).unwrap();
        v.set_backups_dir(Some(dir.path().join(format!("local-{side}"))));
        v.unlock(&pw()).unwrap();
        v.start_watching().unwrap();
        (pkg, v)
    };
    let (pa, a) = open("a", DEV_A);
    let (pb, b) = open("b", DEV_B);
    (dir, pa, a, pb, b)
}

fn upgrade(v: &mut SyncedVault) {
    v.edit(|vault| vault.upgrade_format(&pw(), wall_ms()))
        .unwrap()
        .unwrap();
    v.save().unwrap();
    assert_eq!(
        v.vault().unwrap().header().format_version,
        vault_core::FORMAT_VERSION
    );
}

/// A format upgrade on A re-wraps the password slot (new nonce and wrapped key) under the same
/// password and KDF: B, still on the older version, adopts it and is not told.
#[test]
fn format_upgrade_elsewhere_is_not_reported() {
    let (_dir, pa, mut a, pb, mut b) = two_macs_v3();
    let mut eb = Events::new(&b);
    upgrade(&mut a);
    sync(&pa, &pb, &mut b);
    let on_b = eb.take();
    assert!(
        on_b.iter()
            .any(|e| matches!(e, SyncEvent::Merged(m) if m.report.header_updated))
    );
    assert_eq!(count(&on_b, changed_elsewhere), 0, "{on_b:?}");
    assert_eq!(
        b.vault().unwrap().header().format_version,
        vault_core::FORMAT_VERSION
    );
    // A password change after the upgrade is still told, once.
    change_password(&mut a);
    sync(&pa, &pb, &mut b);
    assert_eq!(count(&eb.take(), changed_elsewhere), 1);
}

/// The same with B in a Touch ID session (its enclave slot goes with the upgrade, 01 §9).
#[test]
fn format_upgrade_elsewhere_is_not_reported_to_a_touch_id_session() {
    let (_dir, pa, mut a, pb, mut b) = two_macs_v3();
    let slot = touch_id_on_b(&pa, &mut a, &pb, &mut b);
    let mut eb = Events::new(&b);
    upgrade(&mut a);
    sync(&pa, &pb, &mut b);
    let on_b = eb.take();
    assert!(on_b.iter().any(merged), "{on_b:?}");
    assert_eq!(count(&on_b, changed_elsewhere), 0, "{on_b:?}");
    assert!(!b.vault().unwrap().slots().any(|(id, _)| id == slot));
}
