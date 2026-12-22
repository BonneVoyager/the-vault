//! Format 5 package 6, slice B: vault-sync's merge across versions seen through the app
//! state (03 §5 "Key epoch", §6, §8): the two-password prompt, the follow-up of an upgrade
//! vault-sync made, the key taken from a conflicted copy, restore's version refusal and a lock
//! while a key mismatch stands. Real `SyncedVault`s in temp dirs; Mac B is a second package
//! whose file is "delivered" over A's, as a sync provider would.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use gpui::{AppContext as _, Entity, TestAppContext};
use vault_core::{Item, KdfParams, LockedVault, SecretString, SecretVec, Uuid};
use vault_sync::{BackupKind, NoopHooks, SyncError, SyncEvent, SyncedVault, VAULT_FILE_NAME};

use super::sync::{
    COULD_NOT_COMBINE, ENTER_FILE_PASSWORD, ENTER_OWN_PASSWORD_FIRST, KEY_FROM_COPY,
    LOCKED_COPY_ACROSS, LOCKED_KEEP_THIS_MAC, LOCKED_KEPT_COPY, LOCKED_NOT_KEPT,
    RESTORE_UNLOCK_FIRST, RestorePrompt,
};
use super::*;
use crate::biometric::fake::{Call, FakeBiometrics};

const V4_EMPTY: &[u8] = include_bytes!("../../../vault-core/tests/fixtures/v4-empty.vault");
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

fn later() {
    std::thread::sleep(Duration::from_millis(20));
}

/// A package `<dir>/<side>/t.vault` holding `file`, opened and unlocked with [`pw`] by
/// vault-sync alone (no app upgrade: the session stays at the file's version).
fn mac(dir: &Path, side: &str, file: &[u8]) -> (PathBuf, SyncedVault) {
    let pkg = dir.join(side).join("t.vault");
    std::fs::create_dir_all(pkg.join("attachments")).unwrap();
    std::fs::write(pkg.join(VAULT_FILE_NAME), file).unwrap();
    let mut v = SyncedVault::open(&pkg, Uuid::new_v4(), Arc::new(NoopHooks)).unwrap();
    v.unlock(&pw()).unwrap();
    (pkg, v)
}

fn add(v: &mut SyncedVault, title: &str) {
    let t = now();
    v.edit(|vault| vault.insert(Item::new(title, Uuid::nil(), t), t))
        .unwrap();
    v.save().unwrap();
}

/// Two Macs on one version 4 file holding "A1"; A is returned raw (not yet in an app).
fn two_macs(dir: &Path) -> (PathBuf, SyncedVault, PathBuf, SyncedVault) {
    let (pa, mut a) = mac(dir, "a", V4_EMPTY);
    add(&mut a, "A1");
    let shared = std::fs::read(pa.join(VAULT_FILE_NAME)).unwrap();
    let (pb, b) = mac(dir, "b", &shared);
    (pa, a, pb, b)
}

/// The app state on Mac A's unlocked session (as after a Touch ID unlock: no app upgrade),
/// with a Touch ID setup of its own (policy entry and Keychain item).
fn app_on(
    a: SyncedVault,
    local: &Path,
    cx: &mut TestAppContext,
) -> (Entity<AppState>, Arc<FakeBiometrics>) {
    let bio = FakeBiometrics::new();
    let state = cx.new(|_| AppState::new(Uuid::new_v4(), Vec::new(), false));
    state.update(cx, |s, _| {
        s.set_biometrics(bio.clone());
        s.set_local_dir(local.to_owned());
        s.install(a, false);
        s.unlocked();
        let (id, tag) = (s.vault_id.unwrap(), s.local_session().unwrap());
        let slot = Uuid::new_v4();
        bio.with(|i| {
            i.enrolled.insert(id, (slot, vec![7u8; 32]));
        });
        s.settings.touch_id.insert(
            id,
            Tagged::new(
                tag,
                TouchIdPolicy {
                    slot_id: slot,
                    enrolled_at: 1,
                    last_password_unlock_at: 1,
                    ..Default::default()
                },
            ),
        );
        s.touch.enrolled = true;
    });
    (state, bio)
}

/// `from`'s file replaces `to`'s, renamed in as a provider does.
fn deliver(from: &Path, to: &Path) {
    let tmp = to.join(".delivery.tmp");
    std::fs::copy(from.join(VAULT_FILE_NAME), &tmp).unwrap();
    std::fs::rename(&tmp, to.join(VAULT_FILE_NAME)).unwrap();
}

/// Ticks the app (poll + events) until `done` holds or the deadline passes.
fn wait_for(
    state: &Entity<AppState>,
    cx: &mut TestAppContext,
    done: impl Fn(&AppState) -> bool,
) -> bool {
    let start = Instant::now();
    while start.elapsed() < DEADLINE {
        state.update(cx, |s, cx| s.tick(0.0, cx));
        if state.read_with(cx, |s, _| done(s)) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    false
}

/// The prompt's password, run to its end, then one tick for the events it queued.
fn enter(state: &Entity<AppState>, password: SecretString, cx: &mut TestAppContext) {
    state.update(cx, |s, cx| s.resolve_key_mismatch(password, cx));
    cx.run_until_parked();
    state.update(cx, |s, cx| s.tick(0.0, cx));
}

fn titles(s: &AppState) -> Vec<String> {
    let mut t: Vec<String> = s
        .unlocked_vault()
        .unwrap()
        .items()
        .map(|i| i.title.clone())
        .collect();
    t.sort();
    t
}

/// (format version, key epoch) of the session.
fn session(s: &AppState) -> (u16, u64) {
    let h = s.unlocked_vault().unwrap().header();
    (h.format_version, h.key_epoch)
}

fn toast(s: &AppState) -> String {
    s.toast
        .as_ref()
        .map(|t| t.message.to_string())
        .unwrap_or_default()
}

/// The state the app's own upgrade at a password unlock leaves (`upgrade_tests.rs`): the
/// Keychain item removed, this vault's policy entry gone, Touch ID off, the upgrade toast.
fn assert_post_upgrade(s: &AppState, bio: &FakeBiometrics, case: &str) {
    assert!(
        bio.calls().iter().any(|c| matches!(c, Call::Unenroll(_))),
        "{case}: Keychain cleanup"
    );
    assert!(s.owned_policy().is_none(), "{case}: policy reset");
    assert!(!s.touch.enrolled, "{case}");
    assert!(
        toast(s).starts_with(&upgraded_message()),
        "{case}: {}",
        toast(s)
    );
}

/// Review C1 through the prompt. A changed its password with a rotation at 4 ((4, 1), pw2,
/// "A2"); B, stale, upgraded to 5 on the old password and saved "B1" over A's file. A has an
/// unsaved "A3". pw2 then pw (and pw, pw2, pw) end unlocked and merged on A's key at 5, the
/// prompt closed, every item there, with the app's post-upgrade state; each halfway entry
/// leaves the prompt up with the next password to enter, never an error or a raw text.
#[gpui::test]
fn two_password_entries_combine_a_rotated_mac_with_a_stale_upgrade(cx: &mut TestAppContext) {
    for pw_first in [false, true] {
        let case = format!("pw first: {pw_first}");
        let dir = tempfile::tempdir().unwrap();
        let (pa, mut a, pb, mut b) = two_macs(dir.path());
        b.edit(|v| v.upgrade_format(&pw(), now())).unwrap().unwrap();
        add(&mut b, "B1");
        later();
        a.edit(|v| v.change_password_and_rotate(&pw(), &pw2(), KdfParams::for_tests(), now()))
            .unwrap()
            .unwrap();
        add(&mut a, "A2");
        let a_tag = a.vault().unwrap().local_state_tag();
        let (state, bio) = app_on(a, &dir.path().join("local"), cx);
        deliver(&pb, &pa);
        assert!(wait_for(&state, cx, |s| s.sync.key_mismatch), "{case}");
        state.update(cx, |s, _| {
            let v = s.vault.as_mut().unwrap();
            let t = now();
            v.edit(|v| v.insert(Item::new("A3", Uuid::nil(), t), t))
                .unwrap();
        });

        if pw_first {
            enter(&state, pw(), cx);
            state.read_with(cx, |s, _| {
                assert!(s.sync.key_mismatch, "{case}: prompt stays");
                assert_eq!(s.sync.key_mismatch_step, Some(ENTER_OWN_PASSWORD_FIRST));
                assert_eq!(s.sync.key_mismatch_error, None, "{case}");
                assert_eq!(session(s), (4, 1), "{case}");
            });
        }
        enter(&state, pw2(), cx);
        state.read_with(cx, |s, _| {
            assert!(s.sync.key_mismatch, "{case}: prompt stays");
            assert_eq!(s.sync.key_mismatch_step, Some(ENTER_FILE_PASSWORD));
            assert_eq!(s.sync.key_mismatch_error, None, "{case}");
            assert_eq!(session(s), (5, 1), "{case}");
            assert!(!s.locked, "{case}");
            // Not yet the post-upgrade follow-up: nothing is merged or saved (review W1:
            // not even its Keychain half).
            assert!(s.owned_policy().is_some(), "{case}");
            assert!(!unenrolled(&bio), "{case}: Keychain item kept halfway");
            let t = toast(s);
            assert!(!t.contains("format") && !t.contains("epoch"), "{case}: {t}");
        });
        enter(&state, pw(), cx);
        state.read_with(cx, |s, _| {
            assert!(!s.sync.key_mismatch, "{case}: prompt closed");
            assert_eq!(s.sync.key_mismatch_step, None, "{case}");
            assert_eq!(s.sync.key_mismatch_error, None, "{case}");
            assert_eq!(titles(s), ["A1", "A2", "A3", "B1"], "{case}");
            assert_eq!(session(s), (5, 1), "{case}");
            assert_eq!(
                s.unlocked_vault().unwrap().local_state_tag(),
                a_tag,
                "{case}"
            );
            assert!(!s.sync.save_failing, "{case}");
            assert_post_upgrade(s, &bio, &case);
        });
        let mut fresh = SyncedVault::open(&pa, Uuid::new_v4(), Arc::new(NoopHooks)).unwrap();
        assert!(fresh.unlock(&pw()).is_err(), "{case}");
        fresh.unlock(&pw2()).unwrap();
        assert_eq!(fresh.vault().unwrap().items().count(), 4, "{case}");
    }
}

/// R1 of `vault-sync/tests/stale_key_epoch.rs` through the app: A rotated at 4, B's stale
/// upgrade to 5 replaced A's file; one re-entry of the password merges at 5 and vault-sync
/// upgraded A's session itself. The app ends in the state its own upgrade leaves.
#[gpui::test]
fn upgrade_made_by_vault_sync_gets_the_app_upgrade_follow_up(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (pa, mut a, pb, mut b) = two_macs(dir.path());
    a.edit(|v| v.rotate_vault_key(&pw(), now()))
        .unwrap()
        .unwrap();
    add(&mut a, "A2");
    b.edit(|v| v.upgrade_format(&pw(), now())).unwrap().unwrap();
    add(&mut b, "B1");
    let (state, bio) = app_on(a, &dir.path().join("local"), cx);
    deliver(&pb, &pa);
    assert!(wait_for(&state, cx, |s| s.sync.key_mismatch));
    enter(&state, pw(), cx);
    state.read_with(cx, |s, _| {
        assert!(!s.sync.key_mismatch);
        assert_eq!(titles(s), ["A1", "A2", "B1"]);
        assert_eq!(session(s), (5, 1));
        assert_post_upgrade(s, &bio, "R1");
    });
}

/// The same at a password unlock from locked: A's file is at 4 and B's stale upgrade lands
/// beside it as a conflicted copy, which vault-sync merges at the unlock by upgrading A's
/// session. The app's own upgrade finds nothing to do; its follow-up runs all the same.
#[gpui::test]
fn upgrade_made_by_vault_sync_at_a_password_unlock_gets_the_follow_up(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (pa, mut a, pb, mut b) = two_macs(dir.path());
    a.edit(|v| v.rotate_vault_key(&pw(), now()))
        .unwrap()
        .unwrap();
    add(&mut a, "A2");
    b.edit(|v| v.upgrade_format(&pw(), now())).unwrap().unwrap();
    add(&mut b, "B1");
    let (state, bio) = app_on(a, &dir.path().join("local"), cx);
    state.update(cx, |s, cx| s.lock(cx));
    cx.run_until_parked();
    let copy = pa.join("vault 2.bin");
    std::fs::copy(pb.join(VAULT_FILE_NAME), pa.join(".copy.tmp")).unwrap();
    std::fs::rename(pa.join(".copy.tmp"), &copy).unwrap();
    // Seen while locked (a rescan, as after a lost watcher signal): queued for the unlock.
    state.update(cx, |s, cx| {
        let v = s.vault.as_mut().unwrap();
        v.simulate_signal_overflow_for_tests();
        while v.poll() > 0 {}
        s.tick(0.0, cx);
    });
    state.update(cx, |s, cx| s.unlock(pw(), cx));
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert!(!s.locked, "{:?}", s.error);
        assert!(!copy.exists(), "absorbed by the unlock");
        assert_eq!(titles(s), ["A1", "A2", "B1"]);
        assert_eq!(session(s), (5, 1));
        assert_post_upgrade(s, &bio, "unlock");
    });
}

/// A re-entry with no version change runs no upgrade follow-up (the Touch ID setup stays).
#[gpui::test]
fn re_entry_at_one_version_runs_no_upgrade_follow_up(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (pa, a, pb, mut b) = two_macs(dir.path());
    b.edit(|v| v.rotate_vault_key(&pw(), now()))
        .unwrap()
        .unwrap();
    add(&mut b, "B1");
    let (state, bio) = app_on(a, &dir.path().join("local"), cx);
    deliver(&pb, &pa);
    assert!(wait_for(&state, cx, |s| s.sync.key_mismatch));
    enter(&state, pw(), cx);
    state.read_with(cx, |s, _| {
        assert!(!s.sync.key_mismatch);
        assert_eq!(session(s), (4, 1));
        assert!(!toast(s).contains(&upgraded_message()), "{}", toast(s));
    });
    assert!(!bio.calls().iter().any(|c| matches!(c, Call::Unenroll(_))));
}

/// `StaleKeyEpoch { upgraded: true }` is a real error in the prompt, never a success; the
/// free-text copy vault-sync emits beside it is not toasted with its own wording.
#[gpui::test]
fn refusal_after_the_upgrade_is_an_error_and_raw_texts_stay_off_screen(cx: &mut TestAppContext) {
    assert_eq!(
        error_message(&SyncError::StaleKeyEpoch { upgraded: true }),
        COULD_NOT_COMBINE
    );
    assert_eq!(
        error_message(&SyncError::StaleKeyEpoch { upgraded: false }),
        ENTER_OWN_PASSWORD_FIRST
    );
    assert_eq!(
        error_message(&SyncError::SessionUpgraded),
        ENTER_FILE_PASSWORD
    );
    let dir = tempfile::tempdir().unwrap();
    let (_pa, a, _pb, _b) = two_macs(dir.path());
    let (state, _bio) = app_on(a, &dir.path().join("local"), cx);
    state.update(cx, |s, cx| {
        let raw = SyncError::StaleKeyEpoch { upgraded: false }.to_string();
        s.handle_sync_event(SyncEvent::Error(raw.clone()), cx);
        assert!(s.toast.is_none(), "said by the prompt");
        // A conflicted copy's refusal: plain words, the copy named, no "format version".
        s.handle_sync_event(
            SyncEvent::Error(format!("could not merge x.vault: {raw}")),
            cx,
        );
        // The status line holds the whole text; the toast is cut short (L-53).
        let SyncStatus::Error(t) = &s.sync_status else {
            panic!("{:?}", s.sync_status)
        };
        assert!(
            t.contains("x.vault") && t.contains("master password"),
            "{t}"
        );
        assert!(!t.contains("format") && !t.contains("epoch"), "{t}");
        assert!(!toast(s).contains("format"), "{}", toast(s));
    });
}

/// The enrolment a Touch ID setup makes, for real: an enclave slot in `v`'s header (saved)
/// under a known KEK. Returns (slot, KEK).
fn enrol(v: &mut SyncedVault) -> (Uuid, SecretVec<u8>) {
    let kek = SecretVec::new(vec![7u8; 32]);
    let slot = v.edit(|v| v.add_enclave_slot(&kek, now())).unwrap();
    v.save().unwrap();
    (slot, kek)
}

/// `app_on`'s Touch ID setup pointed at `slot`, the real one in the header.
fn use_slot(state: &Entity<AppState>, bio: &FakeBiometrics, slot: Uuid, cx: &mut TestAppContext) {
    state.update(cx, |s, _| {
        let id = s.vault_id.unwrap();
        s.settings.touch_id.get_mut(&id).unwrap().value.slot_id = slot;
        bio.with(|i| {
            i.enrolled.insert(id, (slot, vec![7u8; 32]));
        });
        assert!(!s.recheck_touch_slot(), "the enrolment is valid");
    });
}

fn lock(state: &Entity<AppState>, cx: &mut TestAppContext) {
    state.update(cx, |s, cx| s.lock(cx));
    cx.run_until_parked();
}

/// While locked: `copy`'s file written into `pkg` as `vault 2.bin` and seen (a rescan);
/// then the password unlock and a few ticks for its events.
fn copy_then_unlock(
    state: &Entity<AppState>,
    copy: &Path,
    pkg: &Path,
    cx: &mut TestAppContext,
) -> PathBuf {
    let planted = pkg.join("vault 2.bin");
    std::fs::copy(copy.join(VAULT_FILE_NAME), pkg.join(".copy.tmp")).unwrap();
    std::fs::rename(pkg.join(".copy.tmp"), &planted).unwrap();
    state.update(cx, |s, cx| {
        let v = s.vault.as_mut().unwrap();
        v.simulate_signal_overflow_for_tests();
        while v.poll() > 0 {}
        s.tick(0.0, cx);
    });
    state.update(cx, |s, cx| s.unlock(pw(), cx));
    cx.run_until_parked();
    for _ in 0..3 {
        state.update(cx, |s, cx| s.tick(0.0, cx));
        cx.run_until_parked();
    }
    planted
}

/// What [`offered_copy`] returns: the state, the fake Keychain, A's key tag, B's package,
/// the enrolment and the offered copy.
type Offered = (
    Entity<AppState>,
    Arc<FakeBiometrics>,
    [u8; 32],
    PathBuf,
    (Uuid, SecretVec<u8>),
    PathBuf,
);

/// Review W2, the real path of `KeyChangedByConflictCopy` (X2, X6): Mac B at 5 on the old
/// key ((5, 0) after a stale upgrade), or at (5, 1) after a rotation of its own when
/// `b_rotates`, enrolled for real; A's later rotation ((4, 1), "A2") lands beside B's file
/// as a conflicted copy while B is locked. Since 2026-12-22 (owner decision on review W-b)
/// B's password unlock only offers it: checked here, nothing changed and the prompt up.
fn offered_copy(dir: &Path, b_rotates: bool, cx: &mut TestAppContext) -> Offered {
    let (pa, mut a, pb, mut b) = two_macs(dir);
    b.edit(|v| v.upgrade_format(&pw(), now())).unwrap().unwrap();
    if b_rotates {
        b.edit(|v| v.rotate_vault_key(&pw(), now()))
            .unwrap()
            .unwrap();
    }
    add(&mut b, "B1");
    let enrolment = enrol(&mut b);
    later();
    a.edit(|v| v.rotate_vault_key(&pw(), now()))
        .unwrap()
        .unwrap();
    add(&mut a, "A2");
    let a_tag = a.vault().unwrap().local_state_tag();
    drop(a);
    let (state, bio) = app_on(b, &dir.join("local"), cx);
    use_slot(&state, &bio, enrolment.0, cx);
    lock(&state, cx);
    let planted = copy_then_unlock(&state, &pa, &pb, cx);
    state.read_with(cx, |s, _| {
        assert!(!s.locked, "{:?}", s.error);
        assert_eq!(
            s.vault.as_ref().unwrap().key_offers(),
            std::slice::from_ref(&planted)
        );
        assert!(s.sync.offers_key(), "the prompt is up");
        assert_ne!(s.unlocked_vault().unwrap().local_state_tag(), a_tag);
        assert!(s.foreign_strip().is_none());
        assert!(
            !unenrolled(&bio) && s.owned_policy().is_some(),
            "Touch ID kept"
        );
        assert!(!toast(s).contains(KEY_FROM_COPY), "{}", toast(s));
    });
    (state, bio, a_tag, pb, enrolment, planted)
}

/// [`offered_copy`], then the prompt's Continue with the master password: the key is
/// taken (2026-12-22: the app's explicit step, not the unlock).
#[allow(clippy::type_complexity)]
fn key_from_a_copy(
    dir: &Path,
    b_rotates: bool,
    cx: &mut TestAppContext,
) -> (
    Entity<AppState>,
    Arc<FakeBiometrics>,
    [u8; 32],
    PathBuf,
    (Uuid, SecretVec<u8>),
) {
    let (state, bio, a_tag, pb, enrolment, planted) = offered_copy(dir, b_rotates, cx);
    state.update(cx, |s, cx| s.accept_key_offers(pw(), cx));
    cx.run_until_parked();
    state.update(cx, |s, _| {
        assert!(!s.locked, "{:?}", s.error);
        assert!(!planted.exists(), "absorbed");
        assert_eq!(s.unlocked_vault().unwrap().local_state_tag(), a_tag);
        s.vault.as_mut().unwrap().save().unwrap();
    });
    (state, bio, a_tag, pb, enrolment)
}

/// Whether the Keychain's KEK still opens the vault file through its enclave slot.
fn kek_opens(pkg: &Path, (slot, kek): &(Uuid, SecretVec<u8>)) -> bool {
    let mut fresh = SyncedVault::open(pkg, Uuid::new_v4(), Arc::new(NoopHooks)).unwrap();
    fresh.unlock_with_kek(*slot, kek).is_ok()
}

fn unenrolled(bio: &FakeBiometrics) -> bool {
    bio.calls().iter().any(|c| matches!(c, Call::Unenroll(_)))
}

/// X2: the copy's key is at a higher epoch, so the unlock takes it as this vault's: Touch
/// ID goes (Keychain item, policy entry), the notice stays (`keep`) with the copy's own
/// toast joining it, and the old enrolment opens nothing.
#[gpui::test]
fn a_key_from_a_copy_at_a_higher_epoch_cleans_up(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, bio, _, pb, enrolment) = key_from_a_copy(dir.path(), false, cx);
    state.read_with(cx, |s, _| {
        assert_eq!(titles(s), ["A1", "A2", "B1"]);
        assert!(s.foreign_strip().is_none());
        assert!(unenrolled(&bio), "Keychain item removed");
        assert!(!s.settings.touch_id.contains_key(&s.vault_id.unwrap()));
        assert!(!s.touch.enrolled);
        let t = toast(s);
        assert!(
            t.starts_with(&format!("{KEY_FROM_COPY} {}", local::TOUCH_ID_AGAIN)),
            "{t}"
        );
    });
    assert!(
        !kek_opens(&pb, &enrolment),
        "the old enrolment opens nothing"
    );
}

/// X6: equal epochs (both Macs replaced the key; the copy's is the later stamp).
/// Retargeted 2026-12-22 (owner decision on review W-b; was "is foreign and fails
/// closed", when the unlock took the key): the plain unlock offers the copy and changes
/// nothing (`offered_copy`); the user's Continue with the master password accepts the key
/// as this vault's at equal epochs too: Touch ID cleaned up as at a higher epoch, the local
/// state moved to the new key, no foreign-vault strip, now or at the next unlock.
#[gpui::test]
fn a_key_from_a_copy_at_equal_epochs_is_accepted_by_the_explicit_step(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, bio, a_tag, pb, enrolment) = key_from_a_copy(dir.path(), true, cx);
    let check = |s: &AppState| {
        assert_eq!(s.unlocked_vault().unwrap().key_epoch(), 1, "equal epochs");
        assert!(s.foreign_strip().is_none());
        assert!(unenrolled(&bio), "Keychain item removed");
        assert!(!s.settings.touch_id.contains_key(&s.vault_id.unwrap()));
        assert_eq!(s.local_session().unwrap().tag.0, a_tag);
    };
    state.read_with(cx, |s, _| check(s));
    assert!(
        !kek_opens(&pb, &enrolment),
        "the old enrolment opens nothing"
    );
    lock(&state, cx);
    state.update(cx, |s, cx| s.unlock(pw(), cx));
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert!(!s.locked, "{:?}", s.error);
        check(s);
    });
}

/// The event while locked (vault-sync reports it from a merge it ran while locked, or it
/// is read after a lock): nothing changes; the next unlock judges the key.
#[gpui::test]
fn a_key_change_event_while_locked_changes_nothing(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (_pa, a, _pb, _b) = two_macs(dir.path());
    let (state, bio) = app_on(a, &dir.path().join("local"), cx);
    lock(&state, cx);
    state.update(cx, |s, cx| {
        let before = s.local;
        s.toast = None;
        s.handle_sync_event(SyncEvent::KeyChangedByConflictCopy, cx);
        assert_eq!(s.local, before);
        assert!(s.settings.touch_id.contains_key(&s.vault_id.unwrap()));
        assert!(s.touch.enrolled);
        assert!(s.toast.is_none());
    });
    assert!(!unenrolled(&bio));
}

/// Review W1 (X3): a valid enrolment at 5; the provider kept an old-build Mac's format 4
/// file as the main file and this Mac's own format 5 file beside it as a conflicted copy.
/// The password unlock merges them at 5 with this Mac's enclave slot still in the header:
/// no Keychain removal, no policy reset, no upgrade toast.
#[gpui::test]
fn a_valid_enrolment_at_5_survives_an_older_main_file_beside_its_own_copy(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (pa, mut a, _pb, _b) = two_macs(dir.path());
    let old_file = std::fs::read(pa.join(VAULT_FILE_NAME)).unwrap();
    a.edit(|v| v.upgrade_format(&pw(), now())).unwrap().unwrap();
    let enrolment = enrol(&mut a);
    add(&mut a, "A2");
    let (state, bio) = app_on(a, &dir.path().join("local"), cx);
    use_slot(&state, &bio, enrolment.0, cx);
    lock(&state, cx);
    let own = dir.path().join("own");
    std::fs::create_dir_all(&own).unwrap();
    std::fs::copy(pa.join(VAULT_FILE_NAME), own.join(VAULT_FILE_NAME)).unwrap();
    std::fs::write(pa.join(".main.tmp"), &old_file).unwrap();
    std::fs::rename(pa.join(".main.tmp"), pa.join(VAULT_FILE_NAME)).unwrap();
    copy_then_unlock(&state, &own, &pa, cx);
    state.read_with(cx, |s, _| {
        assert!(!s.locked, "{:?}", s.error);
        assert_eq!(session(s).0, 5);
        assert_eq!(titles(s), ["A1", "A2"]);
        assert!(!unenrolled(&bio), "Keychain item kept");
        assert!(s.owned_policy().is_some(), "policy kept");
        assert!(s.touch.enrolled);
        assert!(!toast(s).contains(&upgraded_short()), "{}", toast(s));
    });
    assert!(kek_opens(&pa, &enrolment));
}

#[path = "key_offer_tests.rs"]
mod key_offer_tests;

/// Restore of a format 5 backup into a session still at 4 says to unlock with the password
/// first, not that the file is damaged.
#[gpui::test]
fn restore_of_a_newer_backup_asks_for_a_password_unlock_first(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (_pa, a, pb, mut b) = two_macs(dir.path());
    b.edit(|v| v.upgrade_format(&pw(), now())).unwrap().unwrap();
    b.save().unwrap();
    let (state, _bio) = app_on(a, &dir.path().join("local"), cx);
    let backup = state.update(cx, |s, cx| {
        s.backup_now(cx);
        s.sync.backups[0].path.clone()
    });
    // The snapshot's bytes become B's version 5 file: same vault, same key.
    std::fs::copy(pb.join(VAULT_FILE_NAME), &backup).unwrap();
    let bytes = std::fs::read(&backup).unwrap();
    assert_eq!(
        LockedVault::parse(&bytes).unwrap().header().format_version,
        5
    );
    state.update(cx, |s, cx| {
        s.sync.restore = Some(RestorePrompt {
            backup: backup.clone(),
            asking_password: true,
            error: None,
        });
        s.restore_backup(pw(), cx);
    });
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert_eq!(session(s), (4, 0));
        let error = s.sync.restore.as_ref().and_then(|r| r.error.clone());
        assert_eq!(error.as_deref(), Some(RESTORE_UNLOCK_FIRST));
    });
    // Review W3: a backup above this build's format is not "unlock first" but the newer-
    // version text, as anywhere else.
    let mut bytes = std::fs::read(&backup).unwrap();
    bytes[4..6].copy_from_slice(&(vault_core::FORMAT_VERSION + 1).to_be_bytes());
    std::fs::write(&backup, &bytes).unwrap();
    state.update(cx, |s, cx| {
        s.sync.restore = Some(RestorePrompt {
            backup: backup.clone(),
            asking_password: true,
            error: None,
        });
        s.restore_backup(pw(), cx);
    });
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        let error = s.sync.restore.as_ref().and_then(|r| r.error.clone());
        assert_eq!(error.as_deref(), Some(NEWER_VERSION));
    });
    // Any other use of the error is unchanged: file damage.
    assert_eq!(
        error_message(&SyncError::Vault(
            vault_core::VaultError::UnsupportedVersion(5)
        )),
        DAMAGED
    );
}

/// Review C1's two Macs: A changed its password with a rotation at 4 ((4, 1), pw2, "A2");
/// B, stale, upgraded to 5 on pw and saved "B1" over A's file. The app on A stands in the
/// key mismatch holding the later key, with an unsaved "A3"; `halfway`: pw2 entered once
/// (A's copy upgraded to (5, 1), the file's password still to come). Returns the state and
/// A's key tag.
fn this_mac_later(
    dir: &Path,
    halfway: bool,
    cx: &mut TestAppContext,
) -> (Entity<AppState>, [u8; 32]) {
    let (pa, mut a, pb, mut b) = two_macs(dir);
    b.edit(|v| v.upgrade_format(&pw(), now())).unwrap().unwrap();
    add(&mut b, "B1");
    later();
    a.edit(|v| v.change_password_and_rotate(&pw(), &pw2(), KdfParams::for_tests(), now()))
        .unwrap()
        .unwrap();
    add(&mut a, "A2");
    let a_tag = a.vault().unwrap().local_state_tag();
    let (state, _bio) = app_on(a, &dir.join("local"), cx);
    deliver(&pb, &pa);
    mismatch_with_unsaved(&state, cx);
    if halfway {
        enter(&state, pw2(), cx);
        state.read_with(cx, |s, _| assert_eq!(session(s), (5, 1)));
    }
    (state, a_tag)
}

/// Waits for the key mismatch, then adds "A3" unsaved.
fn mismatch_with_unsaved(state: &Entity<AppState>, cx: &mut TestAppContext) {
    assert!(wait_for(state, cx, |s| s.sync.key_mismatch));
    state.update(cx, |s, _| {
        let t = now();
        let v = s.vault.as_mut().unwrap();
        v.edit(|v| v.insert(Item::new("A3", Uuid::nil(), t), t))
            .unwrap();
    });
}

fn notice(state: &Entity<AppState>, cx: &mut TestAppContext) -> Option<&'static str> {
    state.read_with(cx, |s, _| s.unlock_mismatch_notice())
}

/// Review C1 (X7): locked while this Mac holds the later key (before any entry, and
/// halfway), the card names the path that keeps it: this Mac's password, refused by the
/// file, then "Restore from a backup…" and the Unsaved edits copy. Followed, it ends on
/// this Mac's key with every item of this Mac's.
#[gpui::test]
fn lock_with_the_later_key_here_names_the_card_restore_that_keeps_it(cx: &mut TestAppContext) {
    for halfway in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let (state, a_tag) = this_mac_later(dir.path(), halfway, cx);
        lock(&state, cx);
        assert_eq!(notice(&state, cx), Some(LOCKED_KEEP_THIS_MAC), "{halfway}");
        state.update(cx, |s, cx| s.unlock(pw2(), cx));
        cx.run_until_parked();
        state.update(cx, |s, cx| {
            assert!(s.locked, "the file refuses this Mac's password");
            assert!(s.unlock_restore_offered(), "{halfway}");
            s.open_unlock_restore(cx);
            let copy = s
                .unlock_restore_backups()
                .iter()
                .find(|b| b.kind == BackupKind::Unsaved)
                .map(|b| b.path.clone())
                .expect("the Unsaved edits copy is listed");
            s.choose_unlock_restore_backup(&copy, cx);
            s.submit_unlock_restore_password(pw2(), cx);
        });
        cx.run_until_parked();
        state.update(cx, |s, cx| s.confirm_unlock_restore(cx));
        cx.run_until_parked();
        state.update(cx, |s, cx| s.unlock(pw2(), cx));
        cx.run_until_parked();
        state.read_with(cx, |s, _| {
            assert!(!s.locked, "{halfway}: {:?}", s.error);
            assert_eq!(titles(s), ["A1", "A2", "A3"], "{halfway}");
            assert_eq!(s.unlocked_vault().unwrap().local_state_tag(), a_tag);
            assert!(s.foreign_strip().is_none(), "{halfway}");
            assert_eq!(s.unlock_mismatch_notice(), None);
        });
    }
}

/// X1, why the card no longer says "the password your other Mac uses": it opens the file
/// on the replaced key, which this Mac treats as another file, and even after "Use this
/// vault on this Mac" the Unsaved copy, under the later key, cannot be copied from. No
/// notice pre-approves that action.
#[gpui::test]
fn the_file_password_after_such_a_lock_leads_onto_the_replaced_key(cx: &mut TestAppContext) {
    for text in [
        LOCKED_KEEP_THIS_MAC,
        LOCKED_COPY_ACROSS,
        LOCKED_KEPT_COPY,
        LOCKED_NOT_KEPT,
    ] {
        assert!(!text.contains(local::USE_THIS_VAULT), "{text}");
    }
    let dir = tempfile::tempdir().unwrap();
    let (state, _) = this_mac_later(dir.path(), false, cx);
    lock(&state, cx);
    state.update(cx, |s, cx| s.unlock(pw(), cx));
    cx.run_until_parked();
    state.update(cx, |s, cx| {
        assert_eq!(session(s).1, 0, "the replaced key");
        assert!(s.foreign_strip().is_some());
        s.request_use_this_vault(cx);
        s.confirm_use_old_file(cx);
        s.use_this_vault(pw(), cx);
    });
    cx.run_until_parked();
    state.update(cx, |s, cx| {
        s.refresh_backups();
        let copy = s
            .sync
            .backups
            .iter()
            .find(|b| b.kind == BackupKind::Unsaved)
            .unwrap()
            .path
            .clone();
        let backup = LockedVault::parse(&std::fs::read(copy).unwrap())
            .unwrap()
            .unlock(&pw2())
            .unwrap();
        let a3 = backup.items().find(|i| i.title == "A3").unwrap().clone();
        assert_eq!(s.copy_backup_item(&a3, &backup, cx), None, "refused");
    });
}

/// The file holds the later key (another Mac changed the password with a rotation) and
/// this Mac had an unsaved edit: the card says to unlock with that Mac's password and copy
/// the items across from the Unsaved edits copy, and both work.
#[gpui::test]
fn lock_with_the_later_key_in_the_file_names_copying_across(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (pa, a, pb, mut b) = two_macs(dir.path());
    b.edit(|v| v.change_password_and_rotate(&pw(), &pw2(), KdfParams::for_tests(), now()))
        .unwrap()
        .unwrap();
    add(&mut b, "B1");
    let (state, _bio) = app_on(a, &dir.path().join("local"), cx);
    deliver(&pb, &pa);
    mismatch_with_unsaved(&state, cx);
    lock(&state, cx);
    assert_eq!(notice(&state, cx), Some(LOCKED_COPY_ACROSS));
    state.update(cx, |s, cx| s.unlock(pw2(), cx));
    cx.run_until_parked();
    state.update(cx, |s, cx| {
        assert!(!s.locked, "{:?}", s.error);
        assert!(s.foreign_strip().is_none(), "this vault's key, replaced");
        assert_eq!(s.unlock_mismatch_notice(), None, "gone with the unlock");
        s.refresh_backups();
        let copy = s
            .sync
            .backups
            .iter()
            .find(|b| b.kind == BackupKind::Unsaved)
            .expect("listed in Settings")
            .path
            .clone();
        let backup = LockedVault::parse(&std::fs::read(copy).unwrap())
            .unwrap()
            .unlock(&pw())
            .expect("opens with this Mac's password");
        let a3 = backup.items().find(|i| i.title == "A3").unwrap().clone();
        assert!(s.copy_backup_item(&a3, &backup, cx).is_some());
        assert_eq!(titles(s), ["A1", "A3", "B1"]);
    });
}

/// No line without a mismatch (even when the lock kept a copy: here the file went
/// missing), and none when nothing of this Mac's is at stake: another Mac's ordinary key
/// rotation, then a lock with no unsaved edit.
#[gpui::test]
fn no_lock_notice_without_a_mismatch_or_anything_at_stake(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (pa, a, _pb, _b) = two_macs(dir.path());
    let (state, _bio) = app_on(a, &dir.path().join("local"), cx);
    std::fs::remove_file(pa.join(VAULT_FILE_NAME)).unwrap();
    lock(&state, cx);
    state.read_with(cx, |s, _| {
        assert_eq!(toast(s), LOCK_KEPT, "a copy was kept");
        assert_eq!(s.unlock_mismatch_notice(), None);
    });

    let dir = tempfile::tempdir().unwrap();
    let (pa, a, pb, mut b) = two_macs(dir.path());
    b.edit(|v| v.rotate_vault_key(&pw(), now()))
        .unwrap()
        .unwrap();
    add(&mut b, "B1");
    let (state, _bio) = app_on(a, &dir.path().join("local"), cx);
    deliver(&pb, &pa);
    assert!(wait_for(&state, cx, |s| s.sync.key_mismatch));
    lock(&state, cx);
    assert_eq!(notice(&state, cx), None);
}

/// Equal key epochs (both Macs replaced the key): only that a copy was kept and which
/// password opens it. This Mac's later key under the file's own password: the one
/// later-key line. A lock that kept nothing says so.
#[gpui::test]
fn lock_notice_when_only_the_copy_is_certain_or_nothing_was_kept(cx: &mut TestAppContext) {
    for (b_upgrades, keep) in [(false, true), (false, false), (true, true)] {
        let case = format!("b upgrades {b_upgrades}, kept {keep}");
        let dir = tempfile::tempdir().unwrap();
        let (pa, mut a, pb, mut b) = two_macs(dir.path());
        if b_upgrades {
            b.edit(|v| v.upgrade_format(&pw(), now())).unwrap().unwrap();
        } else {
            b.edit(|v| v.rotate_vault_key(&pw(), now()))
                .unwrap()
                .unwrap();
        }
        add(&mut b, "B1");
        a.edit(|v| v.rotate_vault_key(&pw(), now()))
            .unwrap()
            .unwrap();
        let (state, _bio) = app_on(a, &dir.path().join("local"), cx);
        deliver(&pb, &pa);
        assert!(wait_for(&state, cx, |s| s.sync.key_mismatch), "{case}");
        if !keep {
            state.update(cx, |s, _| s.vault.as_mut().unwrap().set_backups_dir(None));
        }
        lock(&state, cx);
        let want = match (keep, b_upgrades) {
            (false, _) => LOCKED_NOT_KEPT,
            (true, false) => LOCKED_KEPT_COPY,
            (true, true) => LOCKED_KEEP_THIS_MAC,
        };
        assert_eq!(notice(&state, cx), Some(want), "{case}");
    }
}

/// Review W3: a lock while a re-entry runs and then fails (a wrong password) keeps the
/// card's line, as the lock found the session.
#[gpui::test]
fn a_lock_during_a_failing_re_entry_keeps_the_notice(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _) = this_mac_later(dir.path(), false, cx);
    state.update(cx, |s, cx| {
        s.resolve_key_mismatch(SecretString::new("wrong".to_owned()), cx);
        assert!(s.busy.is_some(), "the entry runs");
        s.lock(cx);
    });
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert!(s.locked);
        assert_eq!(s.unlock_mismatch_notice(), Some(LOCKED_KEEP_THIS_MAC));
    });
}

/// The stated limit of review C1 (owner decision 2026-12-22): this Mac replaced the key
/// under the same password, a stale Mac's file on the older key came over it, and the vault
/// locked during the mismatch. The password opens the older file without this Mac's saved
/// "A2" and unsaved "A3"; the card offers no restore; the file is another file's to this
/// Mac. Once it is taken as this Mac's vault, the Unsaved edits copy still refuses its items
/// (the later key); after one more key replacement they copy across.
#[gpui::test]
fn the_later_key_here_under_the_files_password_needs_the_key_replaced_again(
    cx: &mut TestAppContext,
) {
    for b_upgrades in [false, true] {
        let case = format!("b upgrades {b_upgrades}");
        let dir = tempfile::tempdir().unwrap();
        let (pa, mut a, pb, mut b) = two_macs(dir.path());
        if b_upgrades {
            b.edit(|v| v.upgrade_format(&pw(), now())).unwrap().unwrap();
        }
        add(&mut b, "B1");
        later();
        a.edit(|v| v.rotate_vault_key(&pw(), now()))
            .unwrap()
            .unwrap();
        add(&mut a, "A2");
        let (state, _bio) = app_on(a, &dir.path().join("local"), cx);
        deliver(&pb, &pa);
        mismatch_with_unsaved(&state, cx);
        lock(&state, cx);
        assert_eq!(notice(&state, cx), Some(LOCKED_KEEP_THIS_MAC), "{case}");
        state.update(cx, |s, cx| s.unlock(pw(), cx));
        cx.run_until_parked();
        state.update(cx, |s, cx| {
            assert!(!s.locked, "{case}: {:?}", s.error);
            assert_eq!(session(s), (5, 0), "{case}: the older key");
            assert_eq!(titles(s), ["A1", "B1"], "{case}");
            assert!(!s.unlock_restore_offered(), "{case}");
            assert_eq!(
                s.foreign_strip(),
                Some(local::ForeignStrip { rollback: true }),
                "{case}"
            );
            s.request_use_this_vault(cx);
            s.confirm_use_old_file(cx);
            s.use_this_vault(pw(), cx);
        });
        cx.run_until_parked();
        let copy = state.update(cx, |s, cx| {
            assert!(s.foreign_strip().is_none(), "{case}");
            s.refresh_backups();
            let copy = s
                .sync
                .backups
                .iter()
                .find(|b| b.kind == BackupKind::Unsaved)
                .expect("the Unsaved edits copy is listed")
                .path
                .clone();
            let backup = LockedVault::parse(&std::fs::read(&copy).unwrap())
                .unwrap()
                .unlock(&pw())
                .expect("opens with the password used on this Mac");
            let a3 = backup.items().find(|i| i.title == "A3").unwrap().clone();
            assert_eq!(s.copy_backup_item(&a3, &backup, cx), None, "{case}");
            s.set_security_form(Some(SecurityForm::RotateKey), cx);
            s.rotate_key(pw(), cx);
            copy
        });
        cx.run_until_parked();
        state.update(cx, |s, cx| {
            assert_eq!(session(s), (5, 1), "{case}: replaced again");
            let backup = LockedVault::parse(&std::fs::read(&copy).unwrap())
                .unwrap()
                .unlock(&pw())
                .unwrap();
            for title in ["A2", "A3"] {
                let item = backup.items().find(|i| i.title == title).unwrap().clone();
                assert!(s.copy_backup_item(&item, &backup, cx).is_some(), "{case}");
            }
            assert_eq!(titles(s), ["A1", "A2", "A3", "B1"], "{case}");
        });
        cx.run_until_parked();
    }
}

/// Review XA1, XA6: this Mac holds the later key under a password the file's slots verify
/// too, but under other slot ids (a Re-calibrate on either Mac), so the mismatch is not
/// reported as a key rotated under the same password. The one later-key line still holds:
/// here this Mac's password opens the older file, and the line says what then.
#[gpui::test]
fn the_later_key_line_holds_when_a_recalibration_hides_the_same_password(cx: &mut TestAppContext) {
    for case in [
        "b recalibrates",
        "b upgrades, recalibrates",
        "a recalibrates",
    ] {
        let dir = tempfile::tempdir().unwrap();
        let (pa, mut a, pb, mut b) = two_macs(dir.path());
        let recalibrate = |v: &mut SyncedVault| {
            v.edit(|v| v.change_password(&pw(), &pw(), KdfParams::for_tests(), now()))
                .unwrap()
                .unwrap();
        };
        if case.contains("upgrades") {
            b.edit(|v| v.upgrade_format(&pw(), now())).unwrap().unwrap();
        }
        if case.starts_with('b') {
            recalibrate(&mut b);
        }
        add(&mut b, "B1");
        later();
        a.edit(|v| v.rotate_vault_key(&pw(), now()))
            .unwrap()
            .unwrap();
        if case.starts_with('a') {
            recalibrate(&mut a);
        }
        add(&mut a, "A2");
        let (state, _bio) = app_on(a, &dir.path().join("local"), cx);
        deliver(&pb, &pa);
        mismatch_with_unsaved(&state, cx);
        lock(&state, cx);
        let shown = notice(&state, cx).unwrap_or_default();
        assert!(shown.contains("If it opens the vault"), "{case}: {shown}");
        state.update(cx, |s, cx| s.unlock(pw(), cx));
        cx.run_until_parked();
        state.read_with(cx, |s, _| {
            assert!(
                !s.locked,
                "{case}: this Mac's password opens the older file"
            );
            assert_eq!(s.unlock_mismatch_notice(), None, "{case}");
        });
    }
}

/// Review XA2: the line after such a lock outlives a quit (a quit is a lock): a new app
/// state over the same settings folder and package shows it on the unlock card, and the
/// next successful unlock removes it, from the saved settings too.
#[gpui::test]
fn the_lock_notice_survives_a_relaunch_until_the_next_unlock(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let support = tempfile::tempdir().unwrap();
    let (state, _) = this_mac_later(dir.path(), false, cx);
    state.update(cx, |s, _| {
        s.set_settings_dir_for_tests(support.path().to_owned())
    });
    lock(&state, cx);
    assert_eq!(notice(&state, cx), Some(LOCKED_KEEP_THIS_MAC));
    let pkg = state.read_with(cx, |s, _| s.vault_path.clone().unwrap());
    drop(state);
    let again = cx.new(|_| AppState::new(Uuid::new_v4(), Vec::new(), false));
    again.update(cx, |s, cx| {
        s.settings = crate::persist::load_settings_from(support.path());
        s.set_settings_dir_for_tests(support.path().to_owned());
        s.set_biometrics(FakeBiometrics::new());
        s.set_local_dir(dir.path().join("local"));
        s.open_vault(pkg, cx);
    });
    cx.run_until_parked();
    again.read_with(cx, |s, _| {
        assert!(s.locked);
        assert_eq!(s.unlock_mismatch_notice(), Some(LOCKED_KEEP_THIS_MAC));
    });
    // The file's password: a successful unlock, if onto the older key.
    again.update(cx, |s, cx| s.unlock(pw(), cx));
    cx.run_until_parked();
    again.read_with(cx, |s, _| {
        assert!(!s.locked, "{:?}", s.error);
        assert_eq!(s.unlock_mismatch_notice(), None);
    });
    let on_disk = crate::persist::load_settings_from(support.path());
    assert!(
        on_disk.lock_notices.is_empty(),
        "{:?}",
        on_disk.lock_notices
    );
}

/// Review XA8 (N1): another Mac's ordinary password change with a key replacement, this Mac
/// at 4 with nothing unsaved. This Mac's old password entered once (vault-sync upgrades its
/// session in memory to merge) or not at all, then a lock: nothing of this Mac's is at
/// stake, so no line, and the other Mac's password unlocks with every item.
#[gpui::test]
fn no_lock_notice_after_the_old_password_once_with_nothing_unsaved(cx: &mut TestAppContext) {
    for typed_old in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let (pa, a, pb, mut b) = two_macs(dir.path());
        b.edit(|v| {
            v.upgrade_format(&pw(), now())?;
            v.change_password_and_rotate(&pw(), &pw2(), KdfParams::for_tests(), now())
        })
        .unwrap()
        .unwrap();
        add(&mut b, "B1");
        let (state, _bio) = app_on(a, &dir.path().join("local"), cx);
        deliver(&pb, &pa);
        assert!(wait_for(&state, cx, |s| s.sync.key_mismatch));
        if typed_old {
            enter(&state, pw(), cx);
            state.read_with(cx, |s, _| {
                assert_eq!(s.sync.key_mismatch_step, Some(ENTER_FILE_PASSWORD));
                assert_eq!(session(s), (5, 0));
            });
        }
        lock(&state, cx);
        assert_eq!(notice(&state, cx), None, "typed old: {typed_old}");
        state.update(cx, |s, cx| s.unlock(pw2(), cx));
        cx.run_until_parked();
        state.read_with(cx, |s, _| {
            assert!(!s.locked, "{typed_old}: {:?}", s.error);
            assert_eq!(titles(s), ["A1", "B1"], "{typed_old}");
        });
    }
}

/// Review XA7 (N4): halfway through the two entries (this Mac's session upgraded to 5 in
/// memory, its enclave slot dropped), the provider puts this Mac's own file back; the
/// watcher's merge clears the mismatch and the session is saved at 5. The app's upgrade
/// follow-up runs as after the second entry: Keychain item, policy, toast.
#[gpui::test]
fn own_file_back_after_the_halfway_upgrade_gets_the_follow_up(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (pa, mut a, pb, mut b) = two_macs(dir.path());
    b.edit(|v| v.upgrade_format(&pw(), now())).unwrap().unwrap();
    add(&mut b, "B1");
    later();
    a.edit(|v| v.change_password_and_rotate(&pw(), &pw2(), KdfParams::for_tests(), now()))
        .unwrap()
        .unwrap();
    add(&mut a, "A2");
    let enrolment = enrol(&mut a);
    let own = std::fs::read(pa.join(VAULT_FILE_NAME)).unwrap();
    let (state, bio) = app_on(a, &dir.path().join("local"), cx);
    use_slot(&state, &bio, enrolment.0, cx);
    deliver(&pb, &pa);
    assert!(wait_for(&state, cx, |s| s.sync.key_mismatch));
    enter(&state, pw2(), cx);
    state.read_with(cx, |s, _| assert_eq!(session(s), (5, 1)));
    std::fs::write(pa.join(".own.tmp"), &own).unwrap();
    std::fs::rename(pa.join(".own.tmp"), pa.join(VAULT_FILE_NAME)).unwrap();
    assert!(wait_for(&state, cx, |s| !s.sync.key_mismatch));
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert!(!s.vault.as_ref().unwrap().is_dirty(), "saved");
        assert_post_upgrade(s, &bio, "XA7");
    });
    assert!(!kek_opens(&pa, &enrolment));
}
