//! The authenticated Touch ID policy entry (04 §2; security review 2026-12-04 M-03, I-28,
//! L-56), through the fake biometrics.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use gpui::{AppContext as _, Entity, TestAppContext};
use vault_core::{Item, KdfParams, SecretString};
use vault_macos::MacError;
use vault_sync::NoopHooks;

use super::*;
use crate::biometric::fake::FakeBiometrics;
use crate::state::touch_id::{MAX_TOUCH_FAILURES, TouchDenied};
use crate::state::{Busy, PASSWORD_CHANGED_ELSEWHERE, Screen, Settings};

const PW: &str = "correct horse";
const PW2: &str = "a different password";
const DAY: u64 = 24 * 3600;

fn hex(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// The pinned message layout (version 2: the enclave slot id last, finding 78): any change
/// to it invalidates every stored entry.
#[test]
fn cbor_vector_is_pinned() {
    let slots = [Uuid::from_bytes([0x11; 16]), Uuid::from_bytes([0x22; 16])];
    let salt = [0xab; 32];
    let m = PolicyMessage {
        vault_id: Uuid::from_bytes(std::array::from_fn(|i| i as u8)),
        key_epoch: 1,
        last_password_unlock_at: 1_700_000_000,
        failed_attempts: 0,
        boot_time: Some(1_699_000_000),
        password_changed: false,
        password_slots: &slots,
        salt_sha256: &salt,
        slot_id: Some(Uuid::from_bytes([0x33; 16])),
    };
    let expected = [
        "8a",                                            // array(10)
        "75 7661756c742f746f7563682d706f6c6963792f7632", // "vault/touch-policy/v2"
        "50 000102030405060708090a0b0c0d0e0f",           // vault id, bytes(16)
        "01",                                            // key_epoch
        "1a 6553f100",                                   // last_password_unlock_at
        "00",                                            // failed_attempts
        "1a 6544aec0",                                   // boot_time
        "f4",                                            // password_changed
        "82 50 11111111111111111111111111111111 50 22222222222222222222222222222222",
        "58 20 abababababababababababababababababababababababababababababababab",
        "50 33333333333333333333333333333333", // enclave slot id, bytes(16)
    ]
    .join(" ");
    assert_eq!(encode(&m), hex(&expected));
    // Null boot time, shortest forms at the one-byte boundary, `true`, no slots.
    let m = PolicyMessage {
        key_epoch: 23,
        failed_attempts: 24,
        boot_time: None,
        password_changed: true,
        password_slots: &[],
        slot_id: None,
        ..m
    };
    let expected = [
        "8a 75 7661756c742f746f7563682d706f6c6963792f7632",
        "50 000102030405060708090a0b0c0d0e0f",
        "17 1a 6553f100 18 18 f6 f5 80",
        "58 20 abababababababababababababababababababababababababababababababab",
        "f6", // no proven enclave slot: null
    ]
    .join(" ");
    assert_eq!(encode(&m), hex(&expected));
    // SHA-256 of 32 zero bytes (FIPS 180-4; `shasum -a 256`).
    assert_eq!(
        salt_sha256(&[0; 32]).to_vec(),
        hex("66687aadf862bd776c8fc18b8e9f8e20089714856ee233b3902a591d0d5f2925")
    );
}

fn secret(s: &str) -> SecretString {
    SecretString::new(s.to_owned())
}

fn make_vault(dir: &Path) -> PathBuf {
    let path = dir.join("t.vault");
    let mut vault = SyncedVault::create(
        &path,
        &secret(PW),
        KdfParams::for_tests(),
        Uuid::new_v4(),
        Arc::new(NoopHooks),
    )
    .unwrap();
    let device = vault.device_id();
    vault
        .edit(|v| v.insert(Item::new("GitHub", device, 1), 1))
        .unwrap();
    vault.save().unwrap();
    path
}

fn launch(
    settings: Settings,
    bio: &Arc<FakeBiometrics>,
    path: &Path,
    cx: &mut TestAppContext,
) -> Entity<AppState> {
    let state = cx.new(|_| AppState::new(Uuid::new_v4(), Vec::new(), false));
    let (b, p) = (bio.clone(), path.to_owned());
    state.update(cx, |s, cx| {
        s.settings = settings;
        s.set_biometrics(b);
        s.open_vault(p, cx);
    });
    cx.run_until_parked();
    state
}

/// Unlocked with the password, Touch ID enabled, then locked.
fn setup(dir: &Path, cx: &mut TestAppContext) -> (Entity<AppState>, Arc<FakeBiometrics>, PathBuf) {
    let path = make_vault(dir);
    let bio = FakeBiometrics::new();
    let state = launch(Settings::default(), &bio, &path, cx);
    password_unlock(&state, PW, cx);
    state.update(cx, |s, cx| s.enable_touch_id(cx));
    cx.run_until_parked();
    state.read_with(cx, |s, _| assert!(s.touch_enabled(), "{:?}", s.toast));
    (state, bio, path)
}

fn password_unlock(state: &Entity<AppState>, pw: &str, cx: &mut TestAppContext) {
    state.update(cx, |s, cx| s.unlock(secret(pw), cx));
    cx.run_until_parked();
}

fn lock(state: &Entity<AppState>, cx: &mut TestAppContext) {
    state.update(cx, |s, cx| s.lock(cx));
}

fn touch_unlock(state: &Entity<AppState>, cx: &mut TestAppContext) {
    state.update(cx, |s, cx| {
        s.toast = None;
        assert_eq!(s.touch_policy(), Ok(()), "offered (the entry is a hint)");
        s.touch_unlock(cx);
        assert_eq!(s.busy, Some(Busy::TouchUnlocking));
    });
    cx.run_until_parked();
}

fn id_of(state: &Entity<AppState>, cx: &mut TestAppContext) -> Uuid {
    state.read_with(cx, |s, _| s.vault_id.unwrap())
}

fn entry(state: &Entity<AppState>, cx: &mut TestAppContext) -> Tagged<TouchIdPolicy> {
    state.read_with(cx, |s, _| s.settings.touch_id[&s.vault_id.unwrap()].clone())
}

fn edit_entry(
    state: &Entity<AppState>,
    cx: &mut TestAppContext,
    f: impl FnOnce(&mut Tagged<TouchIdPolicy>),
) {
    state.update(cx, |s, _| {
        let id = s.vault_id.unwrap();
        f(s.settings.touch_id.get_mut(&id).unwrap());
    });
}

/// While unlocked: the entry sealed as a password unlock at `at` would seal it.
fn reseal_at(state: &Entity<AppState>, at: u64, cx: &mut TestAppContext) {
    state.update(cx, |s, _| {
        let id = s.vault_id.unwrap();
        let p = s.settings.touch_id[&id].value.clone();
        let v = s.vault.as_ref().unwrap().vault().unwrap();
        let sealed = sealed_entry(v, p, at, s.boot_time);
        s.settings.touch_id.insert(id, sealed);
    });
}

fn vault_bin(path: &Path) -> Vec<u8> {
    std::fs::read(path.join("vault.bin")).unwrap()
}

/// The Touch ID unlock just run was refused: locked, nothing shown, the notice and the
/// persisted requirement, no toast, the file as it was.
fn assert_refused(state: &Entity<AppState>, path: &Path, before: &[u8], cx: &mut TestAppContext) {
    state.read_with(cx, |s, _| {
        assert!(s.locked && s.busy.is_none());
        assert_eq!(s.screen, Screen::Unlock);
        assert!(
            s.vault.as_ref().unwrap().vault().is_none(),
            "no key in memory"
        );
        assert!(s.unlocked_vault().is_none());
        assert_eq!(s.unlock_notice(), Some(PASSWORD_CHANGED_ELSEWHERE));
        assert!(
            s.toast.is_none(),
            "{:?}",
            s.toast.as_ref().map(|t| &t.message)
        );
        assert!(s.error.is_none());
        assert!(s.touch_policy().is_err(), "no Touch ID until the password");
        assert_eq!(s.touch.auto, TouchAuto::Off);
        let id = s.vault_id.unwrap();
        assert_eq!(
            s.settings.password_changed.get(&id).and_then(|m| m.tag),
            s.settings.touch_id[&id].tag,
            "persisted for this vault"
        );
    });
    assert_eq!(vault_bin(path), before, "the vault file was not written");
}

/// Untampered: Touch ID opens the vault, also after failed attempts were counted without
/// a key (the running count is outside the MAC), and a password change made on this Mac
/// reseals the entry rather than tripping the check.
#[gpui::test]
fn untampered_entry_unlocks(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, bio, _) = setup(dir.path(), cx);
    let sealed = entry(&state, cx);
    assert!(sealed.mac.is_some() && sealed.salt_sha256.is_some());
    assert_eq!(sealed.password_slots.as_ref().map(Vec::len), Some(1));
    lock(&state, cx);
    for _ in 0..2 {
        bio.with(|i| i.next_unlock_error = Some(MacError::Other("no match".into())));
        state.update(cx, |s, cx| s.touch_unlock(cx));
        cx.run_until_parked();
    }
    assert_eq!(entry(&state, cx).failed_touch_attempts, 2);
    touch_unlock(&state, cx);
    state.read_with(cx, |s, _| {
        assert!(!s.locked, "{:?}", s.error);
        assert_eq!(s.item_count(), 1);
        assert!(s.unlock_notice().is_none());
    });
    // Change Password here: new slot and salt, resealed under the same key.
    lock(&state, cx);
    password_unlock(&state, PW, cx);
    state.update(cx, |s, cx| {
        s.change_master_password(secret(PW), secret(PW2), secret(PW2), cx)
    });
    cx.run_until_parked();
    assert_ne!(entry(&state, cx).salt_sha256, sealed.salt_sha256);
    lock(&state, cx);
    touch_unlock(&state, cx);
    state.read_with(cx, |s, _| assert!(!s.locked, "{:?}", s.error));
}

/// Each edit of a sealed field (or a MAC that is not this entry's) is caught right after
/// the Touch ID unlock: locked, nothing shown, the requirement, the file untouched.
#[gpui::test]
fn tampered_entries_lock_with_the_notice(cx: &mut TestAppContext) {
    let other_dir = tempfile::tempdir().unwrap();
    let (other, _, _) = setup(other_dir.path(), cx);
    let other_mac = entry(&other, cx).mac;
    type Tamper = Box<dyn Fn(&mut Tagged<TouchIdPolicy>)>;
    let now = unix_now();
    let tampers: Vec<(&str, Tamper)> = vec![
        (
            "timestamp set to now",
            Box::new(move |e| e.last_password_unlock_at = now),
        ),
        (
            "sealed counter edited",
            Box::new(|e| e.sealed_failed_attempts = 3),
        ),
        ("boot time edited", Box::new(|e| e.boot_time = Some(1))),
        (
            "slot ids edited",
            Box::new(|e| e.password_slots = Some(vec![Uuid::new_v4()])),
        ),
        (
            "salt hash edited",
            Box::new(|e| e.salt_sha256 = Some(Hex32([0; 32]))),
        ),
        ("MAC of another vault", Box::new(move |e| e.mac = other_mac)),
        ("key epoch edited", Box::new(|e| e.epoch = Some(7))),
        // Finding 78: the enclave slot id is sealed too, and so is whether it is.
        (
            "enclave slot id edited",
            Box::new(|e| e.slot_id = Uuid::new_v4()),
        ),
        ("slot id unsealed", Box::new(|e| e.slot_sealed = false)),
    ];
    for (what, tamper) in tampers {
        let dir = tempfile::tempdir().unwrap();
        let (state, _, path) = setup(dir.path(), cx);
        // Sealed a day ago, so "now" is a later timestamp than the sealed one.
        reseal_at(&state, now - DAY, cx);
        lock(&state, cx);
        edit_entry(&state, cx, |e| tamper(e));
        let before = vault_bin(&path);
        touch_unlock(&state, cx);
        assert_refused(&state, &path, &before, cx);
        // Relaunch: the requirement is in settings.json.
        let saved = state.read_with(cx, |s, _| s.settings.clone());
        let support = tempfile::tempdir().unwrap();
        crate::persist::save_settings_to(support.path(), &saved);
        let again = launch(
            crate::persist::load_settings_from(support.path()),
            &FakeBiometrics::new(),
            &path,
            cx,
        );
        again.read_with(cx, |s, _| {
            assert_eq!(
                s.unlock_notice(),
                Some(PASSWORD_CHANGED_ELSEWHERE),
                "{what}"
            );
            assert!(s.touch_policy().is_err(), "{what}");
        });
    }
}

/// A MAC removed or malformed (or an entry from a build before 04 §2) is not offered:
/// one password unlock seals it, with no text of its own, and Touch ID works again.
#[gpui::test]
fn unsealed_entry_needs_one_password_unlock(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, bio, path) = setup(dir.path(), cx);
    lock(&state, cx);
    let id = id_of(&state, cx);
    // As an older build wrote it, through settings.json.
    let mut json = state.read_with(cx, |s, _| serde_json::to_value(&s.settings).unwrap());
    let e = json["touch_id"][id.to_string()].as_object_mut().unwrap();
    for key in [
        "sealed_failed_attempts",
        "boot_time",
        "password_changed",
        "password_slots",
    ] {
        e.remove(key);
    }
    e.remove("salt_sha256");
    e.insert("mac".into(), "not hex".into());
    let old: Settings = serde_json::from_value(json).unwrap();
    assert!(old.touch_id.contains_key(&id), "kept, not dropped");
    let state = launch(old, &bio, &path, cx);
    let before = bio.calls().len();
    state.update(cx, |s, cx| {
        assert_eq!(s.touch_policy(), Err(TouchDenied::NotEnrolled));
        assert_eq!(TouchDenied::NotEnrolled.hint(), None, "no new text");
        assert!(s.unlock_notice().is_none());
        assert!(s.touch_enabled() || s.locked, "the setup itself is kept");
        s.auto_touch_unlock(false, cx);
        s.touch_unlock(cx);
        assert!(s.busy.is_none());
    });
    cx.run_until_parked();
    assert_eq!(bio.calls().len(), before, "no Touch ID prompt");
    password_unlock(&state, PW, cx);
    assert!(
        entry(&state, cx).mac.is_some(),
        "sealed by the password unlock"
    );
    lock(&state, cx);
    touch_unlock(&state, cx);
    state.read_with(cx, |s, _| assert!(!s.locked, "{:?}", s.error));
}

/// L-56: another Mac changes the password while this one is locked, or closed and
/// relaunched, so no event reaches it; the next Touch ID unlock is caught by the header
/// comparison, the requirement survives a relaunch, and the new password ends it.
#[gpui::test]
fn password_changed_while_locked_or_closed_is_caught(cx: &mut TestAppContext) {
    for closed in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let (state, bio, path) = setup(dir.path(), cx);
        lock(&state, cx);
        let state = if closed {
            let settings = state.read_with(cx, |s, _| s.settings.clone());
            state.update(cx, |s, cx| s.close_vault(cx));
            other_mac_changes_password(&path);
            launch(settings, &bio, &path, cx)
        } else {
            other_mac_changes_password(&path);
            state
        };
        let before = vault_bin(&path);
        touch_unlock(&state, cx);
        assert_refused(&state, &path, &before, cx);

        let support = tempfile::tempdir().unwrap();
        state.read_with(cx, |s, _| {
            crate::persist::save_settings_to(support.path(), &s.settings)
        });
        let again = launch(
            crate::persist::load_settings_from(support.path()),
            &bio,
            &path,
            cx,
        );
        assert!(again.read_with(cx, |s, _| s.unlock_notice().is_some()));
        password_unlock(&again, PW, cx);
        assert!(
            again.read_with(cx, |s, _| s.locked),
            "the old password fails"
        );
        password_unlock(&again, PW2, cx);
        again.read_with(cx, |s, _| {
            assert!(!s.locked);
            assert!(s.unlock_notice().is_none());
        });
        // Resealed for the new header, through settings.json: Touch ID works again.
        lock(&again, cx);
        again.read_with(cx, |s, _| {
            crate::persist::save_settings_to(support.path(), &s.settings)
        });
        let last = launch(
            crate::persist::load_settings_from(support.path()),
            &bio,
            &path,
            cx,
        );
        touch_unlock(&last, cx);
        last.read_with(cx, |s, _| assert!(!s.locked, "{:?}", s.error));
    }
}

/// The `password_changed` mark deleted by hand after the event locked this Mac: the
/// header comparison still catches it.
#[gpui::test]
fn deleted_password_changed_mark_is_caught(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, bio, path) = setup(dir.path(), cx);
    password_unlock(&state, PW, cx);
    state.read_with(cx, |s, _| assert!(!s.locked));
    other_mac_changes_password(&path);
    assert!(wait_for(&state, cx, |s| s.locked), "locked by the event");
    let mut settings = state.read_with(cx, |s, _| s.settings.clone());
    assert!(
        settings
            .password_changed
            .remove(&id_of(&state, cx))
            .is_some()
    );
    state.update(cx, |s, cx| s.close_vault(cx));
    let edited = launch(settings, &bio, &path, cx);
    let before = vault_bin(&path);
    touch_unlock(&edited, cx);
    assert_refused(&edited, &path, &before, cx);
}

/// An older entry, validly sealed, put back after a password change on this Mac: caught.
/// The running failure count edited down: Touch ID is offered again (the reset 04 §2
/// states), but the sealed clock still decides and cannot be moved.
#[gpui::test]
fn replayed_entry_and_reset_counter(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, bio, path) = setup(dir.path(), cx);
    let old = entry(&state, cx);
    password_unlock(&state, PW, cx);
    state.update(cx, |s, cx| {
        s.change_master_password(secret(PW), secret(PW2), secret(PW2), cx)
    });
    cx.run_until_parked();
    lock(&state, cx);
    for _ in 0..MAX_TOUCH_FAILURES {
        bio.with(|i| i.next_unlock_error = Some(MacError::Other("no match".into())));
        state.update(cx, |s, cx| s.touch_unlock(cx));
        cx.run_until_parked();
    }
    state.read_with(cx, |s, _| {
        assert_eq!(s.touch_policy(), Err(TouchDenied::TooManyFailures));
    });
    edit_entry(&state, cx, |e| e.failed_touch_attempts = 0);
    touch_unlock(&state, cx);
    state.read_with(cx, |s, _| assert!(!s.locked, "{:?}", s.error));

    lock(&state, cx);
    state.update(cx, |s, _| {
        let id = s.vault_id.unwrap();
        s.settings.touch_id.insert(id, old);
    });
    let before = vault_bin(&path);
    touch_unlock(&state, cx);
    assert_refused(&state, &path, &before, cx);
}

/// The package as the open finds it: the primary is `ours`, and the version `change`
/// makes on another device lies beside it as an iCloud copy (`vault 2.bin`). Relaunched
/// over it, with the open's scan queued until the unlock merges it (no watcher timing).
fn with_conflicted_copy(
    dir: &Path,
    change: impl FnOnce(&Path),
    cx: &mut TestAppContext,
) -> (Entity<AppState>, Arc<FakeBiometrics>, PathBuf, Vec<u8>) {
    let (state, bio, path) = setup(dir, cx);
    lock(&state, cx);
    let settings = state.read_with(cx, |s, _| s.settings.clone());
    state.update(cx, |s, cx| s.close_vault(cx));
    let ours = vault_bin(&path);
    change(&path);
    std::fs::rename(path.join("vault.bin"), path.join("vault 2.bin")).unwrap();
    std::fs::write(path.join("vault.bin"), &ours).unwrap();
    let state = launch(settings, &bio, &path, cx);
    state.update(cx, |s, _| {
        let vault = s.vault.as_mut().unwrap();
        assert!(
            vault.pending_candidates_for_tests() > 0,
            "the open's scan found it"
        );
        while vault.pending_candidates_for_tests() > 0 {
            vault.poll();
        }
    });
    (state, bio, path, ours)
}

/// Another device adds an item.
fn other_mac_adds_an_item(path: &Path) {
    let mut other = other_device(path);
    let device = other.device_id();
    other
        .edit(|v| v.insert(Item::new("Theirs", device, 2), 2))
        .unwrap();
    other.save().unwrap();
}

/// The check runs before the session's unlock merges a conflicted copy into the file:
/// refused, the primary is not rewritten and the copy is left where it was. Control: the
/// same package with the entry untouched merges the copy at that unlock.
#[gpui::test]
fn refused_unlock_merges_no_conflicted_copy(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _, path, ours) = with_conflicted_copy(dir.path(), other_mac_adds_an_item, cx);
    edit_entry(&state, cx, |e| e.last_password_unlock_at += 1);
    touch_unlock(&state, cx);
    assert_refused(&state, &path, &ours, cx);
    assert!(
        path.join("vault 2.bin").exists(),
        "copy not merged or removed"
    );

    let dir = tempfile::tempdir().unwrap();
    let (state, _, path, ours) = with_conflicted_copy(dir.path(), other_mac_adds_an_item, cx);
    touch_unlock(&state, cx);
    state.read_with(cx, |s, _| {
        assert!(!s.locked, "{:?}", s.error);
        let titles: Vec<_> = s
            .unlocked_vault()
            .unwrap()
            .items()
            .map(|i| i.title.clone())
            .collect();
        assert!(titles.iter().any(|t| t == "Theirs"), "merged: {titles:?}");
    });
    assert_ne!(vault_bin(&path), ours, "merged and written");
    assert!(
        !path.join("vault 2.bin").exists(),
        "the iCloud copy is absorbed"
    );
}

/// The password change arrives only as a conflicted copy: the primary still has the
/// sealed header, so the check passes; the unlock's merge then adopts the new password
/// slot and raises `PasswordChangedElsewhere`, which is handled before anything is shown:
/// locked through the event path, the notice, the requirement persisted. The new password
/// opens it.
#[gpui::test]
fn password_change_in_a_conflicted_copy_locks_before_showing(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, ..) = with_conflicted_copy(dir.path(), other_mac_changes_password, cx);
    let count = state.read_with(cx, |s, _| s.unlock_count);
    touch_unlock(&state, cx);
    state.read_with(cx, |s, _| {
        assert_eq!(s.unlock_count, count, "the main screen never came up");
        assert!(s.locked && s.busy.is_none());
        assert_eq!(s.screen, Screen::Unlock);
        assert!(
            s.vault.as_ref().unwrap().vault().is_none(),
            "no key in memory"
        );
        assert_eq!(s.unlock_notice(), Some(PASSWORD_CHANGED_ELSEWHERE));
        assert!(
            s.toast.is_none(),
            "{:?}",
            s.toast.as_ref().map(|t| &t.message)
        );
        assert!(s.touch_policy().is_err());
        let id = s.vault_id.unwrap();
        assert_eq!(
            s.settings.password_changed.get(&id).and_then(|m| m.tag),
            s.settings.touch_id[&id].tag,
            "persisted for this vault"
        );
    });
    password_unlock(&state, PW, cx);
    assert!(
        state.read_with(cx, |s, _| s.locked),
        "the old password no longer opens it"
    );
    password_unlock(&state, PW2, cx);
    state.read_with(cx, |s, _| assert!(!s.locked && s.unlock_notice().is_none()));
}

/// 04 §2 with a deferred save: a password change on this Mac whose save failed is sealed
/// by the save that writes it (Touch ID then works for the new header), and not before:
/// locked before any save succeeded, the file keeps the old header and the old seal,
/// which still opens it.
#[gpui::test]
fn deferred_password_change_is_sealed_by_its_save(cx: &mut TestAppContext) {
    use std::os::unix::fs::PermissionsExt as _;
    let read_only = |path: &Path, on: bool| {
        let mode = if on { 0o500 } else { 0o700 };
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    for saved_later in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let (state, _, path) = setup(dir.path(), cx);
        let sealed = entry(&state, cx).salt_sha256;
        read_only(&path, true);
        state.update(cx, |s, cx| {
            s.change_master_password(secret(PW), secret(PW2), secret(PW2), cx)
        });
        cx.run_until_parked();
        state.read_with(cx, |s, _| {
            let toast = s
                .toast
                .as_ref()
                .map(|t| t.message.to_string())
                .unwrap_or_default();
            assert!(toast.starts_with("Changed, but not saved yet"), "{toast}");
            assert!(s.touch.seal_pending.is_some());
        });
        assert_eq!(
            entry(&state, cx).salt_sha256,
            sealed,
            "not sealed before the save"
        );
        if saved_later {
            read_only(&path, false);
            state.update(cx, |s, cx| s.save_now(cx));
            cx.run_until_parked();
            assert_ne!(entry(&state, cx).salt_sha256, sealed, "sealed by the save");
            lock(&state, cx);
        } else {
            lock(&state, cx);
            read_only(&path, false);
            assert_eq!(
                entry(&state, cx).salt_sha256,
                sealed,
                "the file kept the old header"
            );
        }
        state.read_with(cx, |s, _| assert!(s.touch.seal_pending.is_none()));
        touch_unlock(&state, cx);
        state.read_with(cx, |s, _| {
            assert!(!s.locked, "{:?}", s.error);
            assert!(s.unlock_notice().is_none());
        });
    }
}

fn other_device(path: &Path) -> SyncedVault {
    let mut other = SyncedVault::open(path, Uuid::new_v4(), Arc::new(NoopHooks)).unwrap();
    other.unlock(&secret(PW)).unwrap();
    other
}

/// Another Mac changes the master password (fresh salt, as the app's Change Password).
fn other_mac_changes_password(path: &Path) {
    let mut other = other_device(path);
    other
        .edit(|v| {
            let kdf = KdfParams {
                salt: KdfParams::recommended().salt,
                ..v.header().kdf.clone()
            };
            v.change_password(&secret(PW), &secret(PW2), kdf, crate::text::now_millis())
        })
        .unwrap()
        .unwrap();
    other.save().unwrap();
}

fn wait_for(
    state: &Entity<AppState>,
    cx: &mut TestAppContext,
    done: impl Fn(&AppState) -> bool,
) -> bool {
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(20) {
        state.update(cx, |s, cx| s.tick(0.0, cx));
        if state.read_with(cx, |s, _| done(s)) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    false
}

/// A deferred password change whose save (the lock's, on its task) adopts another Mac's
/// password change: the pending seal is dropped, never written for the other Mac's header.
#[gpui::test]
fn pending_seal_is_dropped_when_the_save_adopts_a_change(cx: &mut TestAppContext) {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tempfile::tempdir().unwrap();
    let (state, _, path) = setup(dir.path(), cx);
    let sealed = entry(&state, cx).salt_sha256;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o500)).unwrap();
    state.update(cx, |s, cx| {
        s.change_master_password(secret(PW), secret(PW2), secret(PW2), cx)
    });
    cx.run_until_parked();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(state.read_with(cx, |s, _| s.touch.seal_pending.is_some()));
    // Later than ours: its header wins the merge in our save.
    std::thread::sleep(Duration::from_millis(5));
    let mut other = other_device(&path);
    other
        .edit(|v| {
            let kdf = KdfParams {
                salt: KdfParams::recommended().salt,
                ..v.header().kdf.clone()
            };
            v.change_password(
                &secret(PW),
                &secret("third"),
                kdf,
                crate::text::now_millis(),
            )
        })
        .unwrap()
        .unwrap();
    other.save().unwrap();
    drop(other);
    state.update(cx, |s, cx| {
        s.lock_inline_for_tests = false;
        s.lock(cx);
    });
    cx.run_until_parked();
    state.update(cx, |s, cx| {
        assert!(s.busy.is_none() && s.touch.seal_pending.is_none());
        // The save's event, handled by the next poll: the requirement.
        s.poll_sync(cx);
        assert_eq!(s.unlock_notice(), Some(PASSWORD_CHANGED_ELSEWHERE));
    });
    assert_eq!(
        entry(&state, cx).salt_sha256,
        sealed,
        "not sealed for their header"
    );
}

/// An automatic Touch ID prompt that comes due while the lock's save runs is kept, not
/// consumed, and runs once the save is done.
#[gpui::test]
fn auto_prompt_during_the_lock_save_runs_after_it(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, bio, _) = setup(dir.path(), cx);
    let prompts = || {
        bio.calls()
            .iter()
            .filter(|c| matches!(c, crate::biometric::fake::Call::Unlock(..)))
            .count()
    };
    state.update(cx, |s, cx| {
        let vault = s.vault.as_mut().unwrap();
        let device = vault.device_id();
        vault
            .edit(|v| v.insert(Item::new("x", device, 1), 1))
            .unwrap();
        s.lock_inline_for_tests = false;
        s.fake_work_time = Duration::from_secs(5);
        s.lock(cx);
        assert_eq!(s.touch.auto, TouchAuto::OnActivation);
        s.auto_touch_unlock(true, cx);
        assert_eq!(s.touch.auto, TouchAuto::OnActivation, "not consumed");
        assert_eq!(s.busy, Some(Busy::Locking));
    });
    assert_eq!(prompts(), 0);
    state.update(cx, |s, _| s.fake_work_time = Duration::ZERO);
    cx.executor().advance_clock(Duration::from_secs(5));
    cx.run_until_parked();
    assert_eq!(prompts(), 1, "prompted once the save was done");
    state.read_with(cx, |s, _| assert!(!s.locked, "{:?}", s.error));
}

fn touch_prompts(bio: &FakeBiometrics) -> usize {
    bio.calls()
        .iter()
        .filter(|c| matches!(c, crate::biometric::fake::Call::Unlock(..)))
        .count()
}

/// Unlocked with Touch ID on, an edit not saved, the lock's save on a slow task, and an
/// automatic prompt held during it.
fn locking_with_a_held_prompt(
    dir: &Path,
    cx: &mut TestAppContext,
) -> (Entity<AppState>, Arc<FakeBiometrics>, PathBuf) {
    let (state, bio, path) = setup(dir, cx);
    state.update(cx, |s, cx| {
        let vault = s.vault.as_mut().unwrap();
        let device = vault.device_id();
        vault
            .edit(|v| v.insert(Item::new("x", device, 1), 1))
            .unwrap();
        s.lock_inline_for_tests = false;
        s.fake_work_time = Duration::from_secs(5);
        s.lock(cx);
        s.auto_touch_unlock(true, cx);
        assert!(s.touch.auto_after_lock);
    });
    (state, bio, path)
}

/// Quit finishing the lock's save never starts the held prompt: no Touch ID sheet, nothing
/// waits on one, and quit returns with the vault saved and locked.
#[gpui::test]
fn quit_never_fires_the_held_prompt(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, bio, _) = locking_with_a_held_prompt(dir.path(), cx);
    state.update(cx, |s, cx| {
        s.quit(cx);
        assert!(s.busy.is_none() && !s.touch.auto_after_lock);
        assert!(
            s.vault
                .as_ref()
                .is_some_and(|v| v.vault().is_none() && !v.is_dirty())
        );
    });
    cx.executor().advance_clock(Duration::from_secs(5));
    cx.run_until_parked();
    assert_eq!(touch_prompts(&bio), 0);
    state.read_with(cx, |s, _| assert!(s.locked && s.busy.is_none()));
}

/// The lock's save adopts another Mac's password change: the requirement is recorded
/// first, so the held prompt is not offered.
#[gpui::test]
fn held_prompt_waits_for_a_password_change_the_save_adopted(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, bio, path) = locking_with_a_held_prompt(dir.path(), cx);
    other_mac_changes_password(&path);
    state.update(cx, |s, _| s.fake_work_time = Duration::ZERO);
    cx.executor().advance_clock(Duration::from_secs(5));
    cx.run_until_parked();
    assert_eq!(touch_prompts(&bio), 0, "no Touch ID sheet");
    state.read_with(cx, |s, _| {
        assert!(s.locked && s.busy.is_none());
        assert_eq!(s.unlock_notice(), Some(PASSWORD_CHANGED_ELSEWHERE));
        let id = s.vault_id.unwrap();
        assert!(s.settings.password_changed.contains_key(&id), "persisted");
    });
}

/// The ids of the enclave slots in the file at `path`.
fn enclave_slots(path: &Path) -> Vec<Uuid> {
    let other = other_device(path);
    let v = other.vault().unwrap();
    v.slots()
        .filter(|(_, k)| *k == vault_core::SlotKind::Enclave)
        .map(|(id, _)| id)
        .collect()
}

/// Another Mac enrols Touch ID: an enclave slot of its own in the shared header.
fn peer_enrols(path: &Path) -> Uuid {
    let mut other = other_device(path);
    let kek = vault_core::SecretVec::new(vec![7; 32]);
    let slot = other
        .edit(|v| v.try_add_enclave_slot(&kek, crate::text::now_millis()))
        .unwrap()
        .unwrap();
    other.save().unwrap();
    slot
}

/// Enabled here, a peer slot in the header, then the stored slot id edited to the peer's
/// (settings.json only, no key). Returns (state, bio, path, ours, peer).
fn tampered_to_peer(
    dir: &Path,
    cx: &mut TestAppContext,
) -> (Entity<AppState>, Arc<FakeBiometrics>, PathBuf, Uuid, Uuid) {
    let (state, bio, path) = setup(dir, cx);
    let ours = entry(&state, cx).slot_id;
    assert!(entry(&state, cx).slot_sealed, "enabling seals the slot id");
    lock(&state, cx);
    let peer = peer_enrols(&path);
    edit_entry(&state, cx, |e| e.slot_id = peer);
    (state, bio, path, ours, peer)
}

/// Finding 78 (1): a slot id pointed at another Mac's enclave slot survives the password
/// unlock and Disable: this Mac's Keychain item and entry go, no header slot does.
#[gpui::test]
fn disable_with_an_edited_slot_id_leaves_the_peer_slot(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, bio, path, ours, peer) = tampered_to_peer(dir.path(), cx);
    password_unlock(&state, PW, cx);
    let resealed = entry(&state, cx);
    assert!(!resealed.slot_sealed, "an unproven slot id is never sealed");
    assert_eq!(resealed.seal_version, SEAL_VERSION);
    let id = id_of(&state, cx);
    state.update(cx, |s, cx| s.disable_touch_id(secret(PW), cx));
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert!(!s.settings.touch_id.contains_key(&id), "the entry goes");
        assert!(!s.touch_enabled());
    });
    assert!(
        !bio.with(|i| i.enrolled.contains_key(&id)),
        "this Mac's Keychain item goes"
    );
    let left = enclave_slots(&path);
    assert!(left.contains(&peer), "the peer's slot stays");
    assert!(
        left.contains(&ours),
        "ours stays as an orphan: its id is not proven"
    );
}

/// Finding 78 (2): the same through the stale clean-up at a password unlock.
#[gpui::test]
fn stale_cleanup_with_an_edited_slot_id_leaves_the_peer_slot(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, bio, path, _, peer) = tampered_to_peer(dir.path(), cx);
    edit_entry(&state, cx, |e| e.stale = true);
    let id = id_of(&state, cx);
    password_unlock(&state, PW, cx);
    state.read_with(cx, |s, _| {
        assert!(!s.locked);
        assert!(!s.settings.touch_id.contains_key(&id), "cleaned up");
    });
    assert!(!bio.with(|i| i.enrolled.contains_key(&id)));
    assert!(
        enclave_slots(&path).contains(&peer),
        "the peer's slot stays"
    );
}

/// Finding 78 (3): an honest Disable removes this Mac's slot and only it.
#[gpui::test]
fn honest_disable_removes_only_our_slot(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _, path) = setup(dir.path(), cx);
    let ours = entry(&state, cx).slot_id;
    lock(&state, cx);
    let peer = peer_enrols(&path);
    password_unlock(&state, PW, cx);
    assert!(entry(&state, cx).slot_sealed, "carried by the reseal");
    state.update(cx, |s, cx| s.disable_touch_id(secret(PW), cx));
    cx.run_until_parked();
    assert_eq!(
        enclave_slots(&path),
        vec![peer],
        "ours gone ({ours}), the peer's kept"
    );
}

/// The version 1 message (label v1, nine elements, no slot id) for the stored entry.
fn v1_message(v: &UnlockedVault, e: &Tagged<TouchIdPolicy>) -> Vec<u8> {
    let bytes = |b: &[u8]| Value::Bytes(b.to_vec());
    let p = &e.value;
    let value = Value::Array(vec![
        Value::Text("vault/touch-policy/v1".into()),
        bytes(v.vault_id().as_bytes()),
        e.epoch.unwrap().into(),
        p.last_password_unlock_at.into(),
        u64::from(p.sealed_failed_attempts).into(),
        p.boot_time.map_or(Value::Null, Value::from),
        Value::Bool(p.password_changed),
        Value::Array(
            p.password_slots
                .as_ref()
                .unwrap()
                .iter()
                .map(|id| bytes(id.as_bytes()))
                .collect(),
        ),
        bytes(&p.salt_sha256.unwrap().0),
    ]);
    let mut out = Vec::new();
    ciborium::into_writer(&value, &mut out).unwrap();
    out
}

/// Finding 78 (4): an entry sealed under v1 (as the previous build wrote it) is not
/// offered; the password unlock seals it as v2 without a slot id; the next Touch ID unlock
/// adopts the Keychain item's slot id, after which Disable removes that slot. A v1 MAC
/// never passes as v2.
#[gpui::test]
fn v1_entry_is_resealed_and_adopts_the_keychain_slot(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, bio, path) = setup(dir.path(), cx);
    let ours = entry(&state, cx).slot_id;
    // As the previous build wrote it: a v1 MAC, no seal_version, no slot_sealed.
    state.update(cx, |s, _| {
        let id = s.vault_id.unwrap();
        let v = s.vault.as_ref().unwrap().vault().unwrap();
        let mut e = s.settings.touch_id[&id].clone();
        e.value.mac = Some(Hex32(v.local_state_mac(&v1_message(v, &e))));
        e.value.seal_version = 0;
        e.value.slot_sealed = false;
        // Even labelled v2, a v1 MAC proves nothing.
        let mut forged = e.clone();
        forged.value.seal_version = SEAL_VERSION;
        forged.value.slot_sealed = true;
        assert_eq!(proven_slot(Some(&forged), v), None);
        assert!(judge(Some(&forged), v).is_err());
        s.settings.touch_id.insert(id, e);
    });
    lock(&state, cx);
    let before = bio.calls().len();
    state.update(cx, |s, cx| {
        assert_eq!(s.touch_policy(), Err(TouchDenied::NotEnrolled));
        assert!(s.unlock_notice().is_none(), "no new text");
        s.touch_unlock(cx);
        assert!(s.busy.is_none());
    });
    assert_eq!(bio.calls().len(), before, "no Touch ID prompt");
    password_unlock(&state, PW, cx);
    let e = entry(&state, cx);
    assert_eq!(e.seal_version, SEAL_VERSION);
    assert!(!e.slot_sealed, "the v1 slot id is not taken on trust");
    lock(&state, cx);
    edit_entry(&state, cx, |e| e.slot_id = Uuid::new_v4()); // unsealed: not trusted anyway
    touch_unlock(&state, cx);
    state.read_with(cx, |s, _| assert!(!s.locked, "{:?}", s.error));
    let e = entry(&state, cx);
    assert!(e.slot_sealed, "adopted at the Touch ID unlock");
    assert_eq!(e.slot_id, ours, "from the Keychain item, not settings.json");
    state.update(cx, |s, cx| s.disable_touch_id(secret(PW), cx));
    cx.run_until_parked();
    assert!(enclave_slots(&path).is_empty(), "our slot removed");
}

// ---------------------------------------------------------------------------------------------
// Security review 2026-12-11 L-57: a seal is written only for the header the password proof
// was made against, never for one a merge inside the same operation adopted from another Mac.

/// Another Mac changes the master password to `new`, stamped `stamp` (a later stamp wins
/// the header merge against a change this Mac makes meanwhile).
fn other_mac_changes_password_to(path: &Path, new: &str, stamp: u64) {
    let mut other = other_device(path);
    other
        .edit(|v| {
            let kdf = KdfParams {
                salt: KdfParams::recommended().salt,
                ..v.header().kdf.clone()
            };
            v.change_password(&secret(PW), &secret(new), kdf, stamp)
        })
        .unwrap()
        .unwrap();
    other.save().unwrap();
}

/// After the operation adopted another Mac's password change: the event locks; the
/// `password_changed` mark is then deleted from the stored settings (settings.json only),
/// the app relaunched over them, and a Touch ID unlock is refused by the header comparison.
fn mark_deleted_then_touch_refused(
    state: &Entity<AppState>,
    bio: &Arc<FakeBiometrics>,
    path: &Path,
    cx: &mut TestAppContext,
) {
    assert!(wait_for(state, cx, |s| s.locked), "locked by the event");
    let id = id_of(state, cx);
    let mut settings = state.read_with(cx, |s, _| s.settings.clone());
    assert!(settings.password_changed.remove(&id).is_some(), "marked");
    state.update(cx, |s, cx| s.close_vault(cx));
    let edited = launch(settings, bio, path, cx);
    let before = vault_bin(path);
    touch_unlock(&edited, cx);
    assert_refused(&edited, path, &before, cx);
}

/// Path 1: the password unlock merges a conflicted copy carrying the other Mac's change
/// (appendix A.2). The old password proved the primary's header, not the adopted one.
#[gpui::test]
fn l57_unlock_adopting_a_change_does_not_seal_it(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, bio, path, _) = with_conflicted_copy(dir.path(), other_mac_changes_password, cx);
    let sealed = entry(&state, cx);
    password_unlock(&state, PW, cx);
    let now = entry(&state, cx);
    assert_eq!(now.salt_sha256, sealed.salt_sha256, "not sealed for theirs");
    assert_eq!(now.mac, sealed.mac, "the stored entry as it was");
    mark_deleted_then_touch_refused(&state, &bio, &path, cx);
}

/// Path 2: a deferred password change of this Mac, completed by a save that adopts a later
/// change made on another Mac: the pending seal is dropped.
#[gpui::test]
fn l57_save_completing_a_deferred_change_does_not_seal_an_adopted_header(cx: &mut TestAppContext) {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tempfile::tempdir().unwrap();
    let (state, bio, path) = setup(dir.path(), cx);
    let sealed = entry(&state, cx).salt_sha256;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o500)).unwrap();
    state.update(cx, |s, cx| {
        s.change_master_password(secret(PW), secret(PW2), secret(PW2), cx)
    });
    cx.run_until_parked();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(state.read_with(cx, |s, _| s.touch.seal_pending.is_some()));
    other_mac_changes_password_to(&path, "third", crate::text::now_millis() + 3_600_000);
    state.update(cx, |s, cx| s.save_now(cx));
    cx.run_until_parked();
    state.read_with(cx, |s, _| assert!(s.touch.seal_pending.is_none()));
    assert_eq!(
        entry(&state, cx).salt_sha256,
        sealed,
        "not sealed for theirs"
    );
    mark_deleted_then_touch_refused(&state, &bio, &path, cx);
}

/// Path 3: Change Password whose save adopts another Mac's later change.
#[gpui::test]
fn l57_change_password_adopting_a_change_does_not_seal_it(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, bio, path) = setup(dir.path(), cx);
    let sealed = entry(&state, cx).salt_sha256;
    other_mac_changes_password_to(&path, "third", crate::text::now_millis() + 3_600_000);
    state.update(cx, |s, cx| {
        s.change_master_password(secret(PW), secret(PW2), secret(PW2), cx)
    });
    cx.run_until_parked();
    assert_eq!(
        entry(&state, cx).salt_sha256,
        sealed,
        "not sealed for theirs"
    );
    mark_deleted_then_touch_refused(&state, &bio, &path, cx);
}

/// Path 4: enabling Touch ID whose save adopts another Mac's later change. The entry is
/// sealed for the header the session's password proved, not the adopted one. (The same
/// merge drops the enclave slot just enrolled, as the other Mac's slot set wins, so no Touch
/// ID unlock can follow here; the seal itself is what is checked.)
#[gpui::test]
fn l57_enabling_touch_id_adopting_a_change_seals_the_proven_header(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let path = make_vault(dir.path());
    let bio = FakeBiometrics::new();
    let state = launch(Settings::default(), &bio, &path, cx);
    password_unlock(&state, PW, cx);
    let proven = state.read_with(cx, |s, _| {
        let v = s.unlocked_vault().unwrap();
        salt_sha256(&v.header().kdf.salt)
    });
    other_mac_changes_password_to(&path, "third", crate::text::now_millis() + 3_600_000);
    state.update(cx, |s, cx| s.enable_touch_id(cx));
    cx.run_until_parked();
    let theirs = state.read_with(cx, |s, _| {
        let v = s.unlocked_vault().unwrap();
        salt_sha256(&v.header().kdf.salt)
    });
    assert_ne!(theirs, proven, "the save adopted their header");
    let e = entry(&state, cx);
    assert_eq!(
        e.salt_sha256,
        Some(Hex32(proven)),
        "sealed for the proven header"
    );
    assert!(wait_for(&state, cx, |s| s.locked), "locked by the event");
    state.read_with(cx, |s, _| assert!(s.touch_policy().is_err()));
}

// Security review 2026-12-22 L-65: Change Password whose save adopts another Mac's later
// change and then fails to write leaves the session dirty on their header, the pending seal
// set without a proven header, and the event queued.
fn adopted_by_a_failed_save(state: &Entity<AppState>, path: &Path, cx: &mut TestAppContext) {
    use std::os::unix::fs::PermissionsExt as _;
    other_mac_changes_password_to(path, "third", crate::text::now_millis() + 3_600_000);
    let mode = |m| std::fs::set_permissions(path, std::fs::Permissions::from_mode(m)).unwrap();
    mode(0o500);
    state.update(cx, |s, cx| {
        s.change_master_password(secret(PW), secret(PW2), secret(PW2), cx)
    });
    cx.run_until_parked();
    mode(0o700);
    state.read_with(cx, |s, _| {
        assert!(!s.locked && s.vault.as_ref().unwrap().is_dirty());
        assert!(s.touch.seal_pending.is_some() && s.touch.pending_header.is_none());
    });
}

/// The queued event locks; the lock's save succeeds and raises no event of its own. No
/// seal is written over the adopted header: the next unlock needs the password.
#[gpui::test]
fn l65_lock_save_after_a_failed_adopting_save_does_not_seal(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, bio, path) = setup(dir.path(), cx);
    let sealed = entry(&state, cx);
    adopted_by_a_failed_save(&state, &path, cx);
    state.update(cx, |s, cx| s.poll_sync(cx));
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert!(s.locked && s.busy.is_none() && s.touch.seal_pending.is_none());
        assert!(
            !s.vault.as_ref().unwrap().is_dirty(),
            "the lock's save wrote"
        );
    });
    let now = entry(&state, cx);
    assert_eq!(now.salt_sha256, sealed.salt_sha256, "not sealed for theirs");
    assert_eq!(now.mac, sealed.mac);
    mark_deleted_then_touch_refused(&state, &bio, &path, cx);
}

/// Enable Touch ID in the same tick, before the queued event is handled: refused, as the
/// event locks first; no entry is sealed over the adopted header.
#[gpui::test]
fn l65_enable_touch_id_handles_a_queued_password_change_first(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let path = make_vault(dir.path());
    let bio = FakeBiometrics::new();
    let state = launch(Settings::default(), &bio, &path, cx);
    password_unlock(&state, PW, cx);
    adopted_by_a_failed_save(&state, &path, cx);
    state.update(cx, |s, cx| s.enable_touch_id(cx));
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert!(s.locked);
        assert_eq!(s.unlock_notice(), Some(PASSWORD_CHANGED_ELSEWHERE));
        assert!(s.settings.touch_id.is_empty(), "no entry");
    });
    assert!(bio.calls().is_empty(), "nothing enrolled");
}

/// Another Mac replaces the vault key (the open session then hits the key mismatch).
fn other_mac_rotates_key(path: &Path) {
    let mut other = other_device(path);
    other
        .edit(|v| v.rotate_vault_key(&secret(PW), crate::text::now_millis()))
        .unwrap()
        .unwrap();
    other.save().unwrap();
}

/// The open session, unlocked, edits and saves after another Mac replaced the key: the
/// key-mismatch prompt is up.
fn in_key_mismatch(state: &Entity<AppState>, path: &Path, cx: &mut TestAppContext) {
    password_unlock(state, PW, cx);
    other_mac_rotates_key(path);
    state.update(cx, |s, cx| {
        let vault = s.vault.as_mut().unwrap();
        let device = vault.device_id();
        vault
            .edit(|v| v.insert(Item::new("Edit", device, 5), 5))
            .unwrap();
        s.vault_changed();
        s.save_now(cx);
    });
    cx.run_until_parked();
    state.update(cx, |s, cx| s.poll_sync(cx));
    cx.run_until_parked();
    assert!(state.read_with(cx, |s, _| s.sync.key_mismatch));
}

/// The re-entered password after a key replacement elsewhere (04 §2 lists it as a proof):
/// still sealed under the key now held with the L-57 watch around its task (the adopted
/// case: `l57_reentered_password_adopting_a_change_does_not_seal_it`).
#[gpui::test]
fn l57_reentered_password_after_a_rekey_still_seals(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _, path) = setup(dir.path(), cx);
    let before = entry(&state, cx);
    in_key_mismatch(&state, &path, cx);
    state.update(cx, |s, cx| s.resolve_key_mismatch(secret(PW), cx));
    cx.run_until_parked();
    let after = entry(&state, cx);
    state.read_with(cx, |s, _| assert!(!s.sync.key_mismatch && !s.locked));
    assert_ne!(after.epoch, before.epoch, "sealed under the new key");
    assert_ne!(after.mac, before.mac);
}

/// The re-key re-entry's adopted case (review of F4): after the key mismatch, another handle
/// changes the password on the new key and that file lands without a poll here. The re-entry
/// opens the copy it cached with the old password; its dirty save's pre-write read then opens
/// the newer file with the new key and adopts the other Mac's header. The entry stays as it
/// was, and the event locks.
#[gpui::test]
fn l57_reentered_password_adopting_a_change_does_not_seal_it(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, bio, path) = setup(dir.path(), cx);
    let before = entry(&state, cx);
    in_key_mismatch(&state, &path, cx);
    // Still dirty, so the re-entry's save runs.
    state.update(cx, |s, _| {
        let vault = s.vault.as_mut().unwrap();
        let device = vault.device_id();
        vault
            .edit(|v| v.insert(Item::new("Second", device, 6), 6))
            .unwrap();
    });
    other_mac_changes_password_to(&path, "third", crate::text::now_millis());
    state.update(cx, |s, cx| s.resolve_key_mismatch(secret(PW), cx));
    cx.run_until_parked();
    let after = entry(&state, cx);
    assert_eq!(after.mac, before.mac, "not resealed for their header");
    assert_eq!(after.salt_sha256, before.salt_sha256);
    // (The entry's tag follows the new key, L-39; its MAC, made under the old epoch, then
    // fails the check, so it stays fail-closed.)
    assert!(wait_for(&state, cx, |s| s.locked), "locked by the event");
    let id = id_of(&state, cx);
    let mut settings = state.read_with(cx, |s, _| s.settings.clone());
    assert!(settings.password_changed.remove(&id).is_some(), "marked");
    state.update(cx, |s, cx| s.close_vault(cx));
    let edited = launch(settings, &bio, &path, cx);
    edited.update(cx, |s, cx| {
        if s.touch_policy().is_ok() {
            s.touch_unlock(cx);
        }
    });
    cx.run_until_parked();
    edited.read_with(cx, |s, _| {
        assert!(s.locked, "no Touch ID unlock: {:?}", s.error);
        assert!(s.unlocked_vault().is_none());
    });
}
