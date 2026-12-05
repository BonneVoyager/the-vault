//! Format upgrade on unlock (01 §9): a password unlock of a file below the current format
//! (4) upgrades it once, saves, toasts and forgets Touch ID; a Touch ID unlock never does.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use gpui::{AppContext as _, Entity, TestAppContext};
use vault_core::{LockedVault, SecretString, SecretVec, Uuid};
use vault_sync::VAULT_FILE_NAME;

use super::*;
use crate::biometric::fake::{Call, FakeBiometrics};

const V1_BASIC: &[u8] = include_bytes!("../../../vault-core/tests/fixtures/v1-basic.vault");
const V2_BASIC: &[u8] = include_bytes!("../../../vault-core/tests/fixtures/v2-basic.vault");
const V3_BASIC: &[u8] = include_bytes!("../../../vault-core/tests/fixtures/v3-basic.vault");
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
/// naming it (pinned once as 4), and the key (so the local state tag) stays the same.
#[gpui::test]
fn password_unlock_upgrades_v1_v2_and_v3_to_4(cx: &mut TestAppContext) {
    assert_eq!(
        upgraded_message(),
        "Vault upgraded to format 4. Touch ID needs to be enabled again."
    );
    for (version, bytes) in [(1, V1_BASIC), (2, V2_BASIC), (3, V3_BASIC)] {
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

#[gpui::test]
fn touch_id_unlock_never_upgrades(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    // A version 1 file with an enclave slot for `kek` (a save keeps the version).
    let kek = SecretVec::new(vec![7u8; 32]);
    let mut unlocked = LockedVault::parse(V1_BASIC).unwrap().unlock(&pw()).unwrap();
    let slot = unlocked.try_add_enclave_slot(&kek, 1_000).unwrap();
    let bytes = unlocked.serialize();
    let pkg = package(dir.path(), &bytes);
    assert_eq!(version_on_disk(&pkg), 1);
    let before = std::fs::read(pkg.join(VAULT_FILE_NAME)).unwrap();

    let (state, bio) = opened(pkg.clone(), cx);
    let vault_id = state.read_with(cx, |s, _| s.vault_id.unwrap());
    bio.with(|i| {
        i.enrolled.insert(vault_id, (slot, vec![7u8; 32]));
    });
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    state.update(cx, |s, cx| {
        // Sealed by a password unlock of this file (04 §2): an older build's unsealed
        // entry would ask for the password first.
        let policy = TouchIdPolicy {
            slot_id: slot,
            enrolled_at: now,
            ..Default::default()
        };
        let entry = super::touch_seal::sealed_entry(&unlocked, policy, now, s.boot_time);
        s.settings.touch_id.insert(vault_id, entry);
        s.refresh_touch();
        assert!(s.touch_policy().is_ok(), "{:?}", s.touch_policy());
        s.touch_unlock(cx);
    });
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert!(!s.locked, "unlocked with Touch ID");
        assert_eq!(s.unlocked_vault().unwrap().header().format_version, 1);
        assert!(
            s.toast
                .as_ref()
                .is_none_or(|t| t.message.as_ref() != upgraded_message())
        );
        assert!(s.touch.enrolled, "enrolment untouched");
    });
    assert!(!bio.calls().iter().any(|c| matches!(c, Call::Unenroll(_))));
    assert_eq!(version_on_disk(&pkg), 1);
    let after = std::fs::read(pkg.join(VAULT_FILE_NAME)).unwrap();
    assert_eq!(after, before, "file left as is");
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
