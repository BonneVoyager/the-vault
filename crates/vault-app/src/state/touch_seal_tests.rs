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

/// The pinned message layout: any change to it invalidates every stored entry.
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
    };
    let expected = [
        "89",                                            // array(9)
        "75 7661756c742f746f7563682d706f6c6963792f7631", // "vault/touch-policy/v1"
        "50 000102030405060708090a0b0c0d0e0f",           // vault id, bytes(16)
        "01",                                            // key_epoch
        "1a 6553f100",                                   // last_password_unlock_at
        "00",                                            // failed_attempts
        "1a 6544aec0",                                   // boot_time
        "f4",                                            // password_changed
        "82 50 11111111111111111111111111111111 50 22222222222222222222222222222222",
        "58 20 abababababababababababababababababababababababababababababababab",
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
        ..m
    };
    let expected = [
        "89 75 7661756c742f746f7563682d706f6c6963792f7631",
        "50 000102030405060708090a0b0c0d0e0f",
        "17 1a 6553f100 18 18 f6 f5 80",
        "58 20 abababababababababababababababababababababababababababababababab",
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
