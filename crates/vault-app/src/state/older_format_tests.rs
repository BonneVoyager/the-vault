//! Removal of formats 1 to 4, package 7b: the app on a vault file labelled with a previous
//! format (a format 5 file relabelled 4 under an open session). Saving is blocked with the
//! older-version text, the session keeps its edits, a lock keeps them aside, the password,
//! key and Touch ID operations write nothing to the package, a backup labelled 4 is never
//! listed, opened or restored, and the vault file is never written.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use gpui::{AppContext as _, Entity, TestAppContext};
use vault_core::{Item, KdfParams, SecretString, Uuid};
use vault_sync::{NoopHooks, SaveBlocked, SyncedVault, VAULT_FILE_NAME};

use super::save_blocked::OLDER_VERSION_SAVE;
use super::*;
use crate::biometric::fake::{Call, FakeBiometrics};

const PW: &str = "correct horse";

fn secret(s: &str) -> SecretString {
    SecretString::new(s.to_owned())
}

/// Every file under `root` with its bytes; the package's `.lock` left out.
fn tree(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    fn walk(at: &Path, out: &mut BTreeMap<PathBuf, Vec<u8>>) {
        let Ok(rd) = std::fs::read_dir(at) else {
            return;
        };
        for e in rd {
            let p = e.unwrap().path();
            if p.file_name().is_some_and(|n| n == ".lock") {
                continue;
            }
            if std::fs::symlink_metadata(&p).unwrap().is_dir() {
                walk(&p, out);
            } else {
                out.insert(p.clone(), std::fs::read(&p).unwrap());
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, &mut out);
    out
}

/// A vault with one item at `dir/t.vault`, opened and unlocked with the password in a fresh
/// state with a fake Touch ID and its local folder in `local`.
fn setup(
    dir: &Path,
    local: &Path,
    cx: &mut TestAppContext,
) -> (Entity<AppState>, Arc<FakeBiometrics>, PathBuf) {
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
    drop(vault);
    let bio = FakeBiometrics::new();
    let state = cx.new(|_| AppState::new(Uuid::new_v4(), Vec::new(), false));
    let (b, p, l) = (bio.clone(), path.clone(), local.to_owned());
    state.update(cx, |s, cx| {
        s.set_local_dir(l);
        s.set_biometrics(b);
        s.open_vault(p, cx);
    });
    cx.run_until_parked();
    state.update(cx, |s, cx| s.unlock(secret(PW), cx));
    cx.run_until_parked();
    state.read_with(cx, |s, _| assert!(!s.locked, "{:?}", s.error));
    (state, bio, path)
}

/// `vault.bin` relabelled 4 under the open session; returns those bytes.
fn relabel(path: &Path) -> Vec<u8> {
    let file = path.join(VAULT_FILE_NAME);
    let mut bytes = std::fs::read(&file).unwrap();
    bytes[4..6].copy_from_slice(&4u16.to_be_bytes());
    std::fs::write(&file, &bytes).unwrap();
    bytes
}

fn add_and_save(state: &Entity<AppState>, title: &str, cx: &mut TestAppContext) {
    state.update(cx, |s, cx| {
        let vault = s.vault.as_mut().unwrap();
        let device = vault.device_id();
        let now = crate::text::now_millis();
        vault
            .edit(|v| v.insert(Item::new(title, device, now), now))
            .unwrap();
        s.vault_changed();
        s.save_now(cx);
    });
    cx.run_until_parked();
    // The app's tick: vault-sync's events (the save block) reach the strip.
    state.update(cx, |s, cx| s.poll_sync(cx));
}

fn titles(state: &Entity<AppState>, cx: &mut TestAppContext) -> Vec<String> {
    state.read_with(cx, |s, _| {
        let mut t: Vec<String> = s
            .unlocked_vault()
            .unwrap()
            .items()
            .map(|i| i.title.clone())
            .collect();
        t.sort();
        t
    })
}

/// Unlocked: the save is refused with the older-version text in the strip and the status
/// line (no damage wording), the edit stays in memory; the lock keeps it aside and the
/// next password unlock opens the last good copy with the block standing. Touch ID is not
/// offered on the card for the file. The vault file never changes.
#[gpui::test]
fn save_lock_and_unlock_under_an_older_file(cx: &mut TestAppContext) {
    let (dir, local) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (state, bio, path) = setup(dir.path(), local.path(), cx);
    state.update(cx, |s, cx| s.enable_touch_id(cx));
    cx.run_until_parked();
    state.read_with(cx, |s, _| assert!(s.touch_enabled(), "{:?}", s.toast));
    let older = relabel(&path);
    let package = tree(&path);

    add_and_save(&state, "edit", cx);
    state.read_with(cx, |s, _| {
        let strip = s.save_blocked().expect("the strip");
        assert_eq!(strip.message.as_ref(), OLDER_VERSION_SAVE);
        assert_eq!(s.sync_status, SyncStatus::Error(OLDER_VERSION_SAVE.into()));
        assert!(!OLDER_VERSION_SAVE.contains("integrity"));
        assert_eq!(
            s.vault.as_ref().unwrap().save_blocked(),
            Some(SaveBlocked::OlderVersion(4))
        );
        assert!(s.vault.as_ref().unwrap().is_dirty());
    });
    assert_eq!(titles(&state, cx), ["GitHub", "edit"]);
    assert_eq!(tree(&path), package, "nothing written");

    state.update(cx, |s, cx| s.lock(cx));
    cx.run_until_parked();
    state.update(cx, |s, cx| {
        assert!(s.locked);
        let kept: Vec<_> = s
            .vault
            .as_ref()
            .unwrap()
            .backups()
            .unwrap()
            .into_iter()
            .filter(|b| b.kind == vault_sync::BackupKind::Unsaved)
            .collect();
        assert_eq!(kept.len(), 1, "the edit is kept aside");
        assert_eq!(s.touch_policy(), Err(TouchDenied::NotEnrolled));
        s.touch_unlock(cx);
    });
    cx.run_until_parked();
    assert!(
        !bio.calls().iter().any(|c| matches!(c, Call::Unlock(..))),
        "no Touch ID prompt for a file labelled 4"
    );
    assert_eq!(tree(&path), package);

    state.update(cx, |s, cx| s.unlock(secret(PW), cx));
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert!(!s.locked, "{:?}", s.error);
        assert_eq!(
            s.vault.as_ref().unwrap().save_blocked(),
            Some(SaveBlocked::OlderVersion(4))
        );
        assert!(s.error.is_none());
    });
    assert_eq!(titles(&state, cx), ["GitHub"], "the last good copy");
    add_and_save(&state, "again", cx);
    state.read_with(cx, |s, _| {
        assert_eq!(
            s.save_blocked().map(|n| n.message.to_string()).as_deref(),
            Some(OLDER_VERSION_SAVE)
        );
    });
    assert_eq!(std::fs::read(path.join(VAULT_FILE_NAME)).unwrap(), older);
    assert_eq!(tree(&path), package);
}

/// Change Password, Replace Vault Key and Turn On Touch ID while the file is labelled 4:
/// nothing reaches the package (no vault file, no blob), no Touch ID item is stored, and
/// the password change is only in memory, said so with vault-sync's refusal text. The vault
/// file never changes.
#[gpui::test]
fn security_operations_write_nothing_under_an_older_file(cx: &mut TestAppContext) {
    let (dir, local) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (state, bio, path) = setup(dir.path(), local.path(), cx);
    let older = relabel(&path);
    let package = tree(&path);

    state.update(cx, |s, cx| s.rotate_key(secret(PW), cx));
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert!(s.busy.is_none() && !s.locked);
        // vault-sync's refusal, as its text says it.
        let said = s.security.error.as_ref().map(|e| e.to_string());
        assert_eq!(
            said.as_deref(),
            Some(
                "the vault file says it uses format version 4, which is no longer supported; \
                 not overwriting it"
            )
        );
    });
    assert_eq!(tree(&path), package, "rotation");

    state.update(cx, |s, cx| s.enable_touch_id(cx));
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert!(!s.touch_enabled());
        assert!(s.policy().is_none());
        let toast = s.toast.as_ref().map(|t| t.message.to_string());
        assert_eq!(
            toast.as_deref(),
            Some(
                "Could not save the vault: the vault file says it uses format version 4, \
                 which is no longer supported; not overwriting it"
            )
        );
    });
    assert!(
        !bio.calls().iter().any(|c| matches!(c, Call::Enroll(..))),
        "no Keychain item"
    );
    assert_eq!(tree(&path), package, "touch id");

    state.update(cx, |s, cx| {
        s.change_master_password(secret(PW), secret("new pw"), secret("new pw"), cx)
    });
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        let toast = s.toast.as_ref().map(|t| t.message.to_string());
        // The toast carries vault-sync's text (as for a newer file), not the strip's.
        assert_eq!(
            toast.as_deref(),
            Some(
                "Changed, but not saved yet: the vault file says it uses format version 4, \
                 which is no longer supported; not overwriting it"
            )
        );
    });
    assert_eq!(tree(&path), package, "password change");
    assert_eq!(std::fs::read(path.join(VAULT_FILE_NAME)).unwrap(), older);
}

/// A snapshot labelled 4 in this Mac's backups folder: not in the Settings list, so it can
/// be neither opened in the viewer nor restored, and it stays byte for byte.
#[gpui::test]
fn an_older_backup_is_not_listed_opened_or_restored(cx: &mut TestAppContext) {
    let (dir, local) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (state, _bio, path) = setup(dir.path(), local.path(), cx);
    state.update(cx, |s, cx| s.backup_now(cx));
    cx.run_until_parked();
    let snap = state.read_with(cx, |s, _| s.sync.backups[0].path.clone());
    let mut bytes = std::fs::read(&snap).unwrap();
    bytes[4..6].copy_from_slice(&4u16.to_be_bytes());
    std::fs::write(&snap, &bytes).unwrap();
    let before = (tree(&path), tree(local.path()));
    state.update(cx, |s, cx| {
        s.refresh_backups();
        assert!(s.sync.backups.iter().all(|b| b.path != snap), "not listed");
        assert!(!s.listed_and_validated(&snap));
        s.request_restore(snap.clone(), cx);
        assert!(s.sync.restore.is_none(), "no restore prompt");
        s.open_backup(snap.clone(), cx);
        assert!(s.backup_windows.is_empty(), "no viewer");
    });
    cx.run_until_parked();
    assert_eq!((tree(&path), tree(local.path())), before);
}

/// Review 2026-12-23 W3: Touch ID not set up on this Mac, the file relabelled 4 while
/// unlocked (then locked) or while locked, a password unlock: no "Vault upgraded" toast (the
/// session was not upgraded; it opened the last good copy), the older-version strip, no
/// Touch ID call, nothing written.
#[gpui::test]
fn no_upgrade_toast_after_an_unlock_under_an_older_file(cx: &mut TestAppContext) {
    for while_locked in [false, true] {
        let (dir, local) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (state, bio, path) = setup(dir.path(), local.path(), cx);
        if while_locked {
            state.update(cx, |s, cx| s.lock(cx));
            cx.run_until_parked();
        }
        let older = relabel(&path);
        state.update(cx, |s, cx| s.poll_sync(cx));
        cx.run_until_parked();
        if !while_locked {
            state.update(cx, |s, cx| s.lock(cx));
            cx.run_until_parked();
        }
        state.update(cx, |s, cx| s.unlock(secret(PW), cx));
        cx.run_until_parked();
        state.update(cx, |s, cx| s.poll_sync(cx));
        cx.run_until_parked();
        state.read_with(cx, |s, _| {
            assert!(!s.locked, "{:?}", s.error);
            let toast = s.toast.as_ref().map(|t| t.message.to_string());
            assert!(
                !toast.is_some_and(|t| t.contains("upgraded")),
                "{while_locked}"
            );
            let strip = s.save_blocked().map(|n| n.message.to_string());
            assert_eq!(strip.as_deref(), Some(OLDER_VERSION_SAVE), "{while_locked}");
        });
        assert!(bio.calls().is_empty(), "{while_locked}: {:?}", bio.calls());
        assert_eq!(std::fs::read(path.join(VAULT_FILE_NAME)).unwrap(), older);
    }
}

/// Review 2026-12-23 I2: a restore asked for while the main file is labelled 4 is refused in
/// the prompt before anything of the file is read into a copy; the package is not written.
#[gpui::test]
fn a_restore_over_an_older_file_is_refused(cx: &mut TestAppContext) {
    let (dir, local) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (state, _bio, path) = setup(dir.path(), local.path(), cx);
    state.update(cx, |s, cx| s.backup_now(cx));
    cx.run_until_parked();
    let older = relabel(&path);
    let package = tree(&path);
    state.update(cx, |s, cx| {
        s.refresh_backups();
        let backup = s.sync.backups[0].path.clone();
        s.request_restore(backup, cx);
        s.confirm_restore(cx);
        s.restore_backup(secret(PW), cx);
    });
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        let error = s.sync.restore.as_ref().and_then(|r| r.error.clone());
        assert!(
            error.is_some_and(|e| e.contains("format version 4")),
            "{:?}",
            s.toast
        );
    });
    assert_eq!(tree(&path), package, "nothing written");
    let kept = tree(local.path());
    assert!(
        kept.values().all(|b| *b != older),
        "the older file is not copied"
    );
}
