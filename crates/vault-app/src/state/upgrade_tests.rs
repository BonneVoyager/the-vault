//! Format upgrade on unlock (01 §9): a password unlock of a file below the current format
//! (4) upgrades it once, saves, toasts and forgets Touch ID; below it Touch ID is neither
//! offered nor accepted (I-27), so a Touch ID unlock never upgrades.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use gpui::{AppContext as _, Entity, TestAppContext};
use vault_core::{LockedVault, SecretString, SecretVec, Uuid};
use vault_sync::{DiskFormat, VAULT_FILE_NAME};

use super::*;
use crate::biometric::fake::{Call, FakeBiometrics};

const V1_BASIC: &[u8] = include_bytes!("../../../vault-core/tests/fixtures/v1-basic.vault");
const V2_BASIC: &[u8] = include_bytes!("../../../vault-core/tests/fixtures/v2-basic.vault");
const V3_BASIC: &[u8] = include_bytes!("../../../vault-core/tests/fixtures/v3-basic.vault");
const V4_BASIC: &[u8] = include_bytes!("../../../vault-core/tests/fixtures/v4-basic.vault");
/// The password of core's version 1 fixtures (vault-core/tests/fixtures.rs).
const PASSWORD: &str = "correct horse battery staple";

fn pw() -> SecretString {
    SecretString::new(PASSWORD.into())
}

/// A vault package at `dir/t.vault` holding `bytes`.
fn package(dir: &Path, bytes: &[u8]) -> PathBuf {
    let pkg = dir.join("t.vault");
    std::fs::create_dir_all(&pkg).unwrap();
    std::fs::write(pkg.join(VAULT_FILE_NAME), bytes).unwrap();
    pkg
}

fn version_on_disk(pkg: &Path) -> u16 {
    let bytes = std::fs::read(pkg.join(VAULT_FILE_NAME)).unwrap();
    LockedVault::parse(&bytes).unwrap().header().format_version
}

fn opened(pkg: PathBuf, cx: &mut TestAppContext) -> (Entity<AppState>, Arc<FakeBiometrics>) {
    let bio = FakeBiometrics::new();
    let state = cx.new(|_| AppState::new(Uuid::new_v4(), Vec::new(), false));
    state.update(cx, |s, cx| {
        s.set_biometrics(bio.clone());
        s.open_vault(pkg, cx);
    });
    cx.run_until_parked();
    (state, bio)
}

#[gpui::test]
fn password_unlock_upgrades_a_v1_file_once(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let pkg = package(dir.path(), V1_BASIC);
    assert_eq!(version_on_disk(&pkg), 1, "fixture is version 1");
    let (state, bio) = opened(pkg.clone(), cx);
    // A Touch ID entry an older build wrote for this vault: this unlock adopts it, so the
    // Keychain item is this session's to remove (I-31).
    let vault_id = state.read_with(cx, |s, _| s.vault_id.unwrap());
    let slot = Uuid::new_v4();
    bio.with(|i| {
        i.enrolled.insert(vault_id, (slot, vec![7u8; 32]));
    });
    state.update(cx, |s, _| {
        s.settings.touch_id.insert(
            vault_id,
            Tagged::unclaimed(TouchIdPolicy {
                slot_id: slot,
                enrolled_at: 1,
                last_password_unlock_at: 1,
                failed_touch_attempts: 0,
                stale: false,
                ..Default::default()
            }),
        );
    });
    state.update(cx, |s, cx| s.unlock(pw(), cx));
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert!(!s.locked);
        assert_eq!(
            s.toast.as_ref().map(|t| t.message.to_string()).as_deref(),
            Some(upgraded_message().as_str())
        );
        let v = s.unlocked_vault().unwrap();
        assert_eq!(v.header().format_version, vault_core::FORMAT_VERSION);
        assert!(!s.touch.enrolled);
    });
    assert_eq!(version_on_disk(&pkg), vault_core::FORMAT_VERSION, "saved");
    assert!(
        bio.calls().iter().any(|c| matches!(c, Call::Unenroll(_))),
        "Keychain cleanup"
    );

    // Once: the next password unlock finds a current file and says nothing.
    state.update(cx, |s, cx| {
        s.lock(cx);
        s.toast = None;
        s.unlock(pw(), cx);
    });
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert!(!s.locked);
        assert!(
            s.toast
                .as_ref()
                .is_none_or(|t| t.message.as_ref() != upgraded_message())
        );
    });
    // Touch ID can be turned on again after the upgrade.
    state.read_with(cx, |s, _| assert_eq!(s.touch_enable_blocker(), None));
}

/// Versions 1, 2 and 3 all go to the current format in one password unlock, with the toast
/// naming it (pinned once as 5), and the key (so the local state tag) stays the same. A
/// version 4 file goes the same way.
#[gpui::test]
fn password_unlock_upgrades_v1_to_v4_to_the_current_format(cx: &mut TestAppContext) {
    assert_eq!(
        upgraded_message(),
        "Vault upgraded to format 5. Touch ID needs to be enabled again."
    );
    for (version, bytes) in [(1, V1_BASIC), (2, V2_BASIC), (3, V3_BASIC), (4, V4_BASIC)] {
        let dir = tempfile::tempdir().unwrap();
        let pkg = package(dir.path(), bytes);
        assert_eq!(version_on_disk(&pkg), version, "fixture");
        let tag_before = LockedVault::parse(bytes)
            .unwrap()
            .unlock(&pw())
            .unwrap()
            .local_state_tag();
        let (state, bio) = opened(pkg.clone(), cx);
        state.update(cx, |s, cx| s.unlock(pw(), cx));
        cx.run_until_parked();
        state.read_with(cx, |s, _| {
            assert!(!s.locked, "v{version}: {:?}", s.error);
            assert_eq!(
                s.toast.as_ref().map(|t| t.message.to_string()),
                Some(upgraded_message()),
                "v{version}"
            );
            let v = s.unlocked_vault().unwrap();
            assert_eq!(
                v.header().format_version,
                vault_core::FORMAT_VERSION,
                "v{version}"
            );
            assert_eq!(v.local_state_tag(), tag_before, "v{version}: same key");
            assert_eq!(s.local_tag().map(|t| t.0), Some(tag_before));
        });
        assert_eq!(
            version_on_disk(&pkg),
            vault_core::FORMAT_VERSION,
            "v{version} saved"
        );
        // No Touch ID entry for this id: its Keychain item, if any, is not this
        // session's to remove (I-31).
        assert!(!bio.calls().iter().any(|c| matches!(c, Call::Unenroll(_))));
    }
}

/// A vault file from core's version 3 fixture (at the current format when `current`) with
/// an enclave slot for a fake KEK (a save keeps the version), the slot, and the unlocked
/// vault that seals a Touch ID entry for it.
fn touch_bytes(current: bool) -> (Vec<u8>, Uuid, vault_core::UnlockedVault) {
    let kek = SecretVec::new(vec![7u8; 32]);
    let mut unlocked = LockedVault::parse(V3_BASIC).unwrap().unlock(&pw()).unwrap();
    if current {
        unlocked.upgrade_format(&pw(), 1_000).unwrap();
    }
    let slot = unlocked.try_add_enclave_slot(&kek, 1_000).unwrap();
    (unlocked.serialize(), slot, unlocked)
}

/// This Mac's Touch ID setup for `slot`: the Keychain item and an entry sealed by `sealer`
/// as a password unlock just now would seal it.
fn arm_touch_id(
    state: &Entity<AppState>,
    bio: &FakeBiometrics,
    slot: Uuid,
    sealer: &vault_core::UnlockedVault,
    cx: &mut TestAppContext,
) {
    let vault_id = state.read_with(cx, |s, _| s.vault_id.unwrap());
    bio.with(|i| {
        i.enrolled.insert(vault_id, (slot, vec![7u8; 32]));
    });
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    state.update(cx, |s, _| {
        let policy = TouchIdPolicy {
            slot_id: slot,
            enrolled_at: now,
            ..Default::default()
        };
        let entry = super::touch_seal::sealed_entry(sealer, policy, now, s.boot_time);
        s.settings.touch_id.insert(vault_id, entry);
        s.refresh_touch();
    });
}

/// A package from [`touch_bytes`], opened locked, with Touch ID set up: everything Touch
/// ID needs, the format aside when `current` is false (I-27).
fn with_touch_id(
    dir: &Path,
    current: bool,
    cx: &mut TestAppContext,
) -> (Entity<AppState>, Arc<FakeBiometrics>, PathBuf) {
    let (bytes, slot, sealer) = touch_bytes(current);
    let pkg = package(dir, &bytes);
    let (state, bio) = opened(pkg.clone(), cx);
    arm_touch_id(&state, &bio, slot, &sealer, cx);
    (state, bio, pkg)
}

fn v3_with_touch_id(
    dir: &Path,
    cx: &mut TestAppContext,
) -> (Entity<AppState>, Arc<FakeBiometrics>, PathBuf) {
    let made = with_touch_id(dir, false, cx);
    assert_eq!(version_on_disk(&made.2), 3);
    made
}

fn touch_prompts(bio: &FakeBiometrics) -> usize {
    bio.calls()
        .iter()
        .filter(|c| matches!(c, Call::Unlock(..)))
        .count()
}

/// I-27, owner decision 2026-12-05: below the current format no Touch ID at all (no
/// button, hint or automatic prompt; a request is refused before the prompt and counts
/// nothing); the password unlock upgrades as before, and after re-enrolling on format 4
/// Touch ID is offered again.
#[gpui::test]
fn old_format_offers_no_touch_id_until_the_password_upgrades_it(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, bio, pkg) = v3_with_touch_id(dir.path(), cx);
    let before = std::fs::read(pkg.join(VAULT_FILE_NAME)).unwrap();
    let vault_id = state.read_with(cx, |s, _| s.vault_id.unwrap());
    let entry = state.read_with(cx, |s, _| s.settings.touch_id.get(&vault_id).cloned());
    state.read_with(cx, |s, _| {
        assert!(s.locked && s.touch.enrolled);
        // NotEnrolled carries no hint; the card shows its own line instead.
        assert_eq!(s.touch_policy(), Err(TouchDenied::NotEnrolled));
        assert_eq!(
            s.unlock_upgrade_notice(),
            Some(super::touch_id::UPGRADE_NOTICE)
        );
        assert_eq!(s.unlock_notice(), None);
    });
    // The automatic prompt on appear, on activation, and a direct request.
    state.update(cx, |s, cx| {
        s.touch.auto = TouchAuto::OnAppear;
        s.auto_touch_unlock(false, cx);
        s.touch.auto = TouchAuto::OnActivation;
        s.auto_touch_unlock(true, cx);
        s.touch_unlock(cx);
    });
    cx.run_until_parked();
    assert_eq!(touch_prompts(&bio), 0, "no Touch ID prompt");
    state.read_with(cx, |s, _| {
        assert!(s.locked && s.busy.is_none());
        assert_eq!(s.unlock_failures, 0, "no shake");
        assert!(s.error.is_none());
        assert_eq!(
            s.settings.touch_id.get(&vault_id),
            entry.as_ref(),
            "untouched"
        );
        assert!(s.touch.enrolled);
    });
    assert!(bio.calls().is_empty(), "{:?}", bio.calls());
    assert_eq!(std::fs::read(pkg.join(VAULT_FILE_NAME)).unwrap(), before);

    // The password unlock upgrades and removes this Mac's setup, as before.
    state.update(cx, |s, cx| s.unlock(pw(), cx));
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert!(!s.locked);
        assert_eq!(
            s.toast.as_ref().map(|t| t.message.to_string()),
            Some(upgraded_message())
        );
        assert!(!s.touch.enrolled);
        assert!(!s.settings.touch_id.contains_key(&vault_id));
        assert_eq!(s.touch_enable_blocker(), None);
    });
    assert_eq!(version_on_disk(&pkg), vault_core::FORMAT_VERSION);
    assert!(bio.calls().iter().any(|c| matches!(c, Call::Unenroll(_))));

    // Re-enrolled on format 4 and locked: offered again, no line.
    state.update(cx, |s, cx| s.enable_touch_id(cx));
    cx.run_until_parked();
    state.update(cx, |s, cx| s.lock(cx));
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert!(s.locked && s.touch.enrolled, "{:?}", s.toast);
        assert_eq!(s.touch_policy(), Ok(()));
        assert_eq!(s.unlock_upgrade_notice(), None);
    });
    state.update(cx, |s, cx| s.touch_unlock(cx));
    cx.run_until_parked();
    assert_eq!(touch_prompts(&bio), 1);
    state.read_with(cx, |s, _| assert!(!s.locked, "unlocked with Touch ID"));
}

/// Defence in depth (I-27): a file that turned old-format after the card's check (the
/// race between the check and the unlock thread) is refused on the unlock thread: still
/// locked, nothing counted, nothing removed, never upgraded, and no Touch ID offered after.
#[gpui::test]
fn touch_id_unlock_refuses_an_old_format_file(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, bio, pkg) = v3_with_touch_id(dir.path(), cx);
    let before = std::fs::read(pkg.join(VAULT_FILE_NAME)).unwrap();
    let vault_id = state.read_with(cx, |s, _| s.vault_id.unwrap());
    let entry = state.read_with(cx, |s, _| s.settings.touch_id.get(&vault_id).cloned());
    state.update(cx, |s, cx| {
        // The card last read a current file.
        s.touch.disk_format = Some(DiskFormat::Version(vault_core::FORMAT_VERSION));
        assert_eq!(s.touch_policy(), Ok(()));
        s.touch_unlock(cx);
    });
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert!(s.locked, "refused");
        assert_eq!(s.unlock_failures, 0);
        assert!(s.error.is_none() && !s.password_unlock_required());
        assert_eq!(
            s.settings.touch_id.get(&vault_id),
            entry.as_ref(),
            "untouched"
        );
        assert_eq!(s.touch.disk_format, Some(DiskFormat::Version(3)));
        assert_eq!(s.touch_policy(), Err(TouchDenied::NotEnrolled));
        assert!(s.unlock_upgrade_notice().is_some());
    });
    assert!(!bio.calls().iter().any(|c| matches!(c, Call::Unenroll(_))));
    assert_eq!(std::fs::read(pkg.join(VAULT_FILE_NAME)).unwrap(), before);
}

/// The password-changed notice already asks for the password: it is the only line.
#[gpui::test]
fn password_changed_mark_and_old_format_show_only_the_changed_line(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _bio, _pkg) = v3_with_touch_id(dir.path(), cx);
    state.update(cx, |s, _| {
        assert!(s.unlock_upgrade_notice().is_some());
        let id = s.vault_id.unwrap();
        let mark = Tagged::unclaimed(local::PasswordChangedMark {});
        s.settings.password_changed.insert(id, mark);
        assert_eq!(s.unlock_notice(), Some(sync::PASSWORD_CHANGED_ELSEWHERE));
        assert_eq!(s.unlock_upgrade_notice(), None);
        assert!(s.touch_policy().is_err());
    });
}

/// The version is re-read when the file changes while locked: upgraded by another device,
/// Touch ID comes back without a relaunch; replaced by an old-format file, it goes again.
#[gpui::test]
fn file_upgraded_elsewhere_while_locked_returns_the_touch_id_offer(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _bio, pkg) = v3_with_touch_id(dir.path(), cx);
    let file = pkg.join(VAULT_FILE_NAME);
    let old = std::fs::read(&file).unwrap();
    state.read_with(cx, |s, _| assert!(s.touch_policy().is_err()));
    let mut other = LockedVault::parse(&old).unwrap().unlock(&pw()).unwrap();
    other.upgrade_format(&pw(), 2_000).unwrap();
    std::fs::write(&file, other.serialize()).unwrap();
    state.update(cx, |s, cx| {
        s.handle_sync_event(vault_sync::SyncEvent::ChangedWhileLocked, cx);
        assert_eq!(s.touch_policy(), Ok(()), "offered again");
        assert_eq!(s.unlock_upgrade_notice(), None);
    });
    std::fs::write(&file, &old).unwrap();
    state.update(cx, |s, cx| {
        s.handle_sync_event(vault_sync::SyncEvent::ChangedWhileLocked, cx);
        assert_eq!(s.touch_policy(), Err(TouchDenied::NotEnrolled));
        assert!(s.unlock_upgrade_notice().is_some());
    });
}

#[gpui::test]
fn failed_save_discards_the_upgrade(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let pkg = package(dir.path(), V1_BASIC);
    let (state, bio) = opened(pkg.clone(), cx);
    // The upgrade's save fails before the file is replaced: the package folder turns
    // read-only right before the primary write (gpui tests run background work on this
    // thread, where the hook lives).
    use std::os::unix::fs::PermissionsExt as _;
    let ro = pkg.clone();
    vault_sync::before_next_primary_write_for_tests(move || {
        std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o500)).unwrap();
    });
    state.update(cx, |s, cx| s.unlock(pw(), cx));
    cx.run_until_parked();
    std::fs::set_permissions(&pkg, std::fs::Permissions::from_mode(0o700)).unwrap();
    state.read_with(cx, |s, _| {
        assert!(!s.locked, "re-opened from disk, still unlocked");
        let toast = s.toast.as_ref().map(|t| t.message.to_string()).unwrap();
        assert!(
            toast.starts_with("Could not upgrade the vault format"),
            "{toast}"
        );
        let v = s.unlocked_vault().unwrap();
        assert_eq!(v.header().format_version, 1, "upgrade discarded in memory");
        assert!(!s.vault.as_ref().unwrap().is_dirty());
    });
    assert_eq!(version_on_disk(&pkg), 1);
    assert!(
        !bio.calls().iter().any(|c| matches!(c, Call::Unenroll(_))),
        "no unenroll"
    );
    // Open on the old format: Enable Touch ID is refused with the reason (I-27).
    state.update(cx, |s, cx| {
        assert_eq!(
            s.touch_enable_blocker(),
            Some(super::touch_id::UPGRADE_FIRST)
        );
        s.enable_touch_id(cx);
    });
    cx.run_until_parked();
    assert!(!bio.calls().iter().any(|c| matches!(c, Call::Enroll(..))));
    state.read_with(cx, |s, _| assert!(!s.touch.enrolled));

    // A later edit and save still writes version 1.
    state.update(cx, |s, cx| {
        let id = s.unlocked_vault().unwrap().items().next().unwrap().id;
        s.vault
            .as_mut()
            .unwrap()
            .edit(|v| v.update(id, crate::text::now_millis(), |it| it.title.push('!')))
            .unwrap()
            .unwrap();
        s.vault_changed();
        s.save_now(cx);
    });
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert!(!s.vault.as_ref().unwrap().is_dirty(), "saved")
    });
    assert_eq!(
        version_on_disk(&pkg),
        1,
        "the edit did not write the new format"
    );
    assert!(!bio.calls().iter().any(|c| matches!(c, Call::Unenroll(_))));

    // The next password unlock retries and succeeds.
    state.update(cx, |s, cx| {
        s.lock(cx);
        s.unlock(pw(), cx);
    });
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert_eq!(
            s.toast.as_ref().map(|t| t.message.to_string()).as_deref(),
            Some(upgraded_message().as_str())
        );
    });
    assert_eq!(version_on_disk(&pkg), vault_core::FORMAT_VERSION);
}

#[gpui::test]
fn save_error_after_the_rename_still_counts_as_upgraded(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let pkg = package(dir.path(), V1_BASIC);
    let (state, bio) = opened(pkg.clone(), cx);
    // The file is replaced but the directory fsync fails: save reports an error.
    vault_sync::fail_next_dir_syncs_for_tests(1_000);
    state.update(cx, |s, cx| s.unlock(pw(), cx));
    cx.run_until_parked();
    vault_sync::fail_next_dir_syncs_for_tests(0);
    // The disk decides: format 4 landed, so the upgrade is finished properly.
    assert_eq!(version_on_disk(&pkg), vault_core::FORMAT_VERSION);
    state.read_with(cx, |s, _| {
        assert!(!s.locked);
        assert_eq!(
            s.toast.as_ref().map(|t| t.message.to_string()).as_deref(),
            Some(upgraded_message().as_str())
        );
        assert_eq!(
            s.unlocked_vault().unwrap().header().format_version,
            vault_core::FORMAT_VERSION
        );
    });
    // No Touch ID entry: no Keychain cleanup (I-31).
    assert!(!bio.calls().iter().any(|c| matches!(c, Call::Unenroll(_))));
}

/// Owner decision 2026-12-01 with L-39: a same-id file that is not this Mac's (another
/// file's `kdf_seen` entry) gets the separate `backups/other` root, also when the upgrade
/// re-opened the vault (`Upgrade::DoneReopened` re-attaches it), and nothing the unlock
/// thread wrote (the upgrade save) lands in the owner's folder.
#[gpui::test]
fn foreign_upgrade_reopen_keeps_the_foreign_backups_root(cx: &mut TestAppContext) {
    for fail_dir_sync in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let pkg = package(dir.path(), V1_BASIC);
        let (state, _bio) = opened(pkg.clone(), cx);
        let (id, local) = state.update(cx, |s, _| {
            let id = s.vault_id.unwrap();
            let other = LocalSession {
                tag: LocalTag([0x5a; 32]),
                epoch: 0,
            };
            let seen = KdfSeen {
                m_cost_kib: 8,
                t_cost: 1,
                p_cost: 1,
            };
            s.settings.kdf_seen.insert(id, Tagged::new(other, seen));
            // Nothing is claimed before the unlock: no root at all.
            assert_eq!(s.vault.as_ref().unwrap().backups_vault_dir(), None);
            (id, s.local_dir.clone().unwrap())
        });
        if fail_dir_sync {
            // The file is replaced but the directory fsync fails: the vault is re-opened.
            vault_sync::fail_next_dir_syncs_for_tests(1_000);
        }
        state.update(cx, |s, cx| s.unlock(pw(), cx));
        cx.run_until_parked();
        vault_sync::fail_next_dir_syncs_for_tests(0);
        assert_eq!(version_on_disk(&pkg), vault_core::FORMAT_VERSION);
        let foreign = local.join("backups").join("other").join(id.to_string());
        state.read_with(cx, |s, _| {
            assert!(!s.locked && s.local_foreign());
            let root = s.vault.as_ref().unwrap().backups_vault_dir();
            assert_eq!(root, Some(foreign.clone()), "reopened: {fail_dir_sync}");
        });
        assert!(
            !local.join("backups").join(id.to_string()).exists(),
            "the owner's folder untouched (reopened: {fail_dir_sync})"
        );
    }
}

/// Locking re-reads the file (the lock screen, then the lock's save): a stale value from
/// before the unlock never decides the offer after it.
#[gpui::test]
fn lock_rereads_the_format_label(cx: &mut TestAppContext) {
    for dirty in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let (state, _bio, _pkg) = with_touch_id(dir.path(), true, cx);
        state.update(cx, |s, cx| s.unlock(pw(), cx));
        cx.run_until_parked();
        state.update(cx, |s, cx| {
            assert!(!s.locked);
            // Stale: what an old file read before this session would have left.
            s.touch.disk_format = Some(DiskFormat::Version(3));
            if dirty {
                s.lock_inline_for_tests = false;
                let id = s.unlocked_vault().unwrap().items().next().unwrap().id;
                let now = crate::text::now_millis();
                s.vault
                    .as_mut()
                    .unwrap()
                    .edit(|v| v.update(id, now, |it| it.title.push('!')))
                    .unwrap()
                    .unwrap();
                s.vault_changed();
            }
            s.lock(cx);
            if dirty {
                // The lock's save holds the vault: stale again until the save is back.
                assert_eq!(s.busy, Some(Busy::Locking));
                s.touch.disk_format = Some(DiskFormat::Version(3));
            }
        });
        cx.run_until_parked();
        state.read_with(cx, |s, _| {
            assert!(s.locked && s.busy.is_none(), "dirty: {dirty}");
            assert_eq!(
                s.touch.disk_format,
                Some(DiskFormat::Version(vault_core::FORMAT_VERSION)),
                "dirty: {dirty}"
            );
            assert_eq!(s.touch_policy(), Ok(()), "dirty: {dirty}");
            assert_eq!(s.unlock_upgrade_notice(), None);
        });
    }
}

/// The failed upgrade that cannot get back to the file locks the session: the label is
/// re-read there (unreadable now: no offer, no line), and the tick re-reads it once the
/// file is readable again (version 1: the upgrade line).
#[gpui::test]
fn failed_upgrade_lock_rereads_the_format_label(cx: &mut TestAppContext) {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tempfile::tempdir().unwrap();
    let pkg = package(dir.path(), V1_BASIC);
    let (state, _bio) = opened(pkg.clone(), cx);
    state.read_with(cx, |s, _| {
        assert_eq!(s.touch.disk_format, Some(DiskFormat::Version(1)));
    });
    // The save fails (read-only folder) and so does the re-open (unreadable file).
    let (ro, file) = (pkg.clone(), pkg.join(VAULT_FILE_NAME));
    vault_sync::before_next_primary_write_for_tests(move || {
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o000)).unwrap();
        std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o500)).unwrap();
    });
    state.update(cx, |s, cx| s.unlock(pw(), cx));
    cx.run_until_parked();
    std::fs::set_permissions(&pkg, std::fs::Permissions::from_mode(0o700)).unwrap();
    state.read_with(cx, |s, _| {
        assert!(s.locked, "the session could not go on");
        let toast = s.toast.as_ref().map(|t| t.message.to_string()).unwrap();
        assert!(
            toast.contains("Could not upgrade the vault format"),
            "{toast}"
        );
        assert_eq!(s.touch.disk_format, Some(DiskFormat::Unavailable));
        assert!(s.touch_policy().is_err());
        assert_eq!(s.unlock_upgrade_notice(), None, "unknown: no line");
    });
    let file = pkg.join(VAULT_FILE_NAME);
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    state.update(cx, |s, cx| s.poll_sync(cx));
    state.read_with(cx, |s, _| {
        assert_eq!(s.touch.disk_format, Some(DiskFormat::Version(1)));
        assert!(s.unlock_upgrade_notice().is_some());
    });
}

/// Cloud hooks whose `vault.bin` is a placeholder while `evicted` is set.
struct Placeholder(std::sync::atomic::AtomicBool);

impl vault_sync::CloudHooks for Placeholder {
    fn is_evicted(&self, _path: &Path) -> bool {
        self.0.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn ensure_downloaded(
        &self,
        _path: &Path,
        _timeout: std::time::Duration,
    ) -> Result<(), vault_sync::CloudError> {
        Ok(())
    }

    fn pin(&self, _path: &Path) {}
}

/// An unknown label (symlink, FIFO, short file, no magic, missing, evicted): no Touch ID
/// offer, hint or prompt and no upgrade line, without blocking; the tick brings the offer
/// back once the file reads as a current vault again.
#[gpui::test]
fn unknown_format_label_offers_no_touch_id_and_no_line(cx: &mut TestAppContext) {
    use std::sync::atomic::{AtomicBool, Ordering};
    #[derive(Debug, Clone, Copy)]
    enum Case {
        Symlink,
        Fifo,
        Short,
        NoMagic,
        Missing,
        Evicted,
    }
    let cases = [
        Case::Symlink,
        Case::Fifo,
        Case::Short,
        Case::NoMagic,
        Case::Missing,
        Case::Evicted,
    ];
    for case in cases {
        let dir = tempfile::tempdir().unwrap();
        let (bytes, slot, sealer) = touch_bytes(true);
        let pkg = package(dir.path(), &bytes);
        let hooks = Arc::new(Placeholder(AtomicBool::new(false)));
        let bio = FakeBiometrics::new();
        let state = cx.new(|_| AppState::new(Uuid::new_v4(), Vec::new(), false));
        let vault = vault_sync::SyncedVault::open(&pkg, Uuid::new_v4(), hooks.clone()).unwrap();
        state.update(cx, |s, _| {
            s.set_biometrics(bio.clone());
            s.install(vault, true);
        });
        arm_touch_id(&state, &bio, slot, &sealer, cx);
        state.read_with(cx, |s, _| assert_eq!(s.touch_policy(), Ok(()), "{case:?}"));

        let file = pkg.join(VAULT_FILE_NAME);
        let expected = match case {
            Case::Symlink => {
                let real = pkg.join("real.bin");
                std::fs::rename(&file, &real).unwrap();
                std::os::unix::fs::symlink(&real, &file).unwrap();
                DiskFormat::Unavailable
            }
            Case::Fifo => {
                std::fs::remove_file(&file).unwrap();
                let made = std::process::Command::new("mkfifo")
                    .arg(&file)
                    .status()
                    .unwrap();
                assert!(made.success());
                DiskFormat::Unavailable
            }
            Case::Short => {
                std::fs::write(&file, vault_core::MAGIC).unwrap();
                DiskFormat::NotAVault
            }
            Case::NoMagic => {
                let mut b = bytes.clone();
                b[0] ^= 0xff;
                std::fs::write(&file, b).unwrap();
                DiskFormat::NotAVault
            }
            Case::Missing => {
                std::fs::remove_file(&file).unwrap();
                DiskFormat::Unavailable
            }
            Case::Evicted => {
                hooks.0.store(true, Ordering::SeqCst);
                DiskFormat::Unavailable
            }
        };
        state.update(cx, |s, cx| {
            s.handle_sync_event(vault_sync::SyncEvent::ChangedWhileLocked, cx);
            assert_eq!(s.touch.disk_format, Some(expected), "{case:?}");
            assert_eq!(s.touch_policy(), Err(TouchDenied::NotEnrolled), "{case:?}");
            assert_eq!(s.unlock_upgrade_notice(), None, "{case:?}");
            s.touch.auto = TouchAuto::OnAppear;
            s.auto_touch_unlock(false, cx);
            s.touch_unlock(cx);
        });
        cx.run_until_parked();
        assert_eq!(touch_prompts(&bio), 0, "{case:?}: no prompt");

        // The file is back: the next tick restores the offer.
        let _ = std::fs::remove_file(&file);
        std::fs::write(&file, &bytes).unwrap();
        hooks.0.store(false, Ordering::SeqCst);
        state.update(cx, |s, cx| s.poll_sync(cx));
        state.read_with(cx, |s, _| {
            assert!(s.locked, "{case:?}");
            assert_eq!(s.touch_policy(), Ok(()), "{case:?}: offered again");
        });
    }
}

/// A `Replaced` restore from the unlock card that put back an old-format backup: the file
/// is re-read there, so Touch ID is not offered and the upgrade line shows.
/// Also when the session locked while the restore ran (its `Locked` branch).
#[gpui::test]
fn replaced_restore_of_an_old_format_backup_rereads_the_label(cx: &mut TestAppContext) {
    for lock_meanwhile in [false, true] {
        restore_old_backup(lock_meanwhile, cx);
    }
}

fn restore_old_backup(lock_meanwhile: bool, cx: &mut TestAppContext) {
    let (dir, local) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let pkg = package(dir.path(), V3_BASIC);
    let new_state = |cx: &mut TestAppContext| {
        let state = cx.new(|_| AppState::new(Uuid::new_v4(), Vec::new(), false));
        let (l, p) = (local.path().to_owned(), pkg.clone());
        state.update(cx, |s, cx| {
            s.set_local_dir(l);
            s.open_vault(p, cx);
        });
        cx.run_until_parked();
        state
    };
    // The owner's session: the unlock upgrades the file, a snapshot is taken, and the
    // snapshot is made an authentic version 3 copy of this vault (core's fixture).
    let owner = new_state(cx);
    owner.update(cx, |s, cx| s.unlock(pw(), cx));
    cx.run_until_parked();
    let backup = owner.update(cx, |s, cx| {
        assert!(!s.locked);
        s.backup_now(cx);
        s.sync.backups[0].path.clone()
    });
    std::fs::write(&backup, V3_BASIC).unwrap();
    owner.update(cx, |s, cx| s.close_vault(cx));
    cx.run_until_parked();
    // The password changes elsewhere: the card's attempt fails and offers the backups.
    let mut other =
        vault_sync::SyncedVault::open(&pkg, Uuid::new_v4(), Arc::new(vault_sync::NoopHooks))
            .unwrap();
    other.unlock(&pw()).unwrap();
    let new = SecretString::new("changed elsewhere".into());
    other
        .edit(|v| v.change_password(&pw(), &new, vault_core::KdfParams::for_tests(), 1))
        .unwrap()
        .unwrap();
    other.save().unwrap();
    drop(other);

    let state = new_state(cx);
    state.read_with(cx, |s, _| {
        assert_eq!(
            s.touch.disk_format,
            Some(DiskFormat::Version(vault_core::FORMAT_VERSION))
        );
        assert_eq!(s.unlock_upgrade_notice(), None);
    });
    state.update(cx, |s, cx| s.unlock(pw(), cx));
    cx.run_until_parked();
    state.update(cx, |s, cx| {
        assert!(s.locked && s.unlock_restore_offered(), "{:?}", s.error);
        s.open_unlock_restore(cx);
        s.choose_unlock_restore_backup(&backup, cx);
        s.submit_unlock_restore_password(pw(), cx);
    });
    cx.run_until_parked();
    state.update(cx, |s, cx| {
        s.confirm_unlock_restore(cx);
        // Stale while the task holds the vault: the restore's end re-reads.
        assert!(s.vault.is_none() && s.busy.is_some());
        s.touch.disk_format = Some(DiskFormat::Version(vault_core::FORMAT_VERSION));
        if lock_meanwhile {
            s.lock(cx);
        }
    });
    cx.run_until_parked();
    assert_eq!(version_on_disk(&pkg), 3, "the backup is back");
    state.read_with(cx, |s, _| {
        assert!(s.locked);
        assert_eq!(s.touch.disk_format, Some(DiskFormat::Version(3)));
        assert_eq!(s.touch_policy(), Err(TouchDenied::NotEnrolled));
        assert!(s.unlock_upgrade_notice().is_some());
    });
}

/// The format upgrade's toast carries an instruction ("Touch ID needs to be enabled
/// again"): a "backup failed" of the same unlock follows it in the same toast instead of
/// replacing it, and the toast stays up for the appended text's full time: the timer
/// scheduled for the original toast fires and leaves it, the new one closes it. Copy
/// feedback is never appended: it is the detail pill. (Today an upgrading unlock takes no
/// first snapshot: the upgrade's save changed the verified bytes. The event is delivered
/// directly, as any snapshot failure in that window would arrive.)
#[gpui::test]
fn a_backup_failure_never_replaces_the_upgrade_toast(cx: &mut TestAppContext) {
    use std::time::Duration;
    let dir = tempfile::tempdir().unwrap();
    let pkg = package(dir.path(), V3_BASIC);
    let (state, _) = opened(pkg, cx);
    state.update(cx, |s, cx| s.unlock(pw(), cx));
    cx.run_until_parked();
    state.update(cx, |s, cx| {
        assert!(!s.locked, "{:?}", s.error);
        assert_eq!(
            s.toast.as_ref().map(|t| t.message.to_string()),
            Some(upgraded_message())
        );
        // Shown now with its own dismissal, as when a window releases it.
        s.toast_held = true;
        s.release_held_toast(cx);
    });
    let one = Duration::from_secs(1);
    cx.executor()
        .advance_clock(toast_ttl(&upgraded_message()) - one);
    let joined = state.update(cx, |s, cx| {
        s.handle_sync_event(
            vault_sync::SyncEvent::BackupFailed {
                unsafe_dir: false,
                message: "backup failed: Permission denied".into(),
            },
            cx,
        );
        let toast = s.toast.as_ref().expect("a toast");
        let message = toast.message.to_string();
        assert!(message.starts_with(&upgraded_message()), "{message}");
        assert!(message.contains("Permission denied"), "{message}");
        assert!(toast.keep && !toast.danger);
        // The joined text's own time, from now (05 §3: 60 ms per character).
        assert_eq!(toast.ttl, toast_ttl(&message));
        toast.ttl
    });
    // Past the original dismissal: still up, with the appended text.
    cx.executor().advance_clock(one * 2);
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        let message = s.toast.as_ref().map(|t| t.message.to_string());
        assert!(
            message.is_some_and(|m| m.contains("Permission denied")),
            "the original timer left it"
        );
    });
    // Past the extended time: gone.
    cx.executor().advance_clock(joined - one * 2);
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert!(s.toast.is_none(), "closed after its full time")
    });

    // A copy while the notice is up: the detail pill, not appended to the notice.
    state.update(cx, |s, cx| {
        s.set_toast(Toast {
            keep: true,
            ..Toast::window(upgraded_message())
        });
        s.copy_secret(SecretString::new("x".into()), cx);
        let toast = s.toast.as_ref().expect("the pill");
        assert_eq!(toast.place, crate::state::ToastPlace::Detail);
        assert!(
            !toast.message.contains("Vault upgraded"),
            "{}",
            toast.message
        );
    });
}
