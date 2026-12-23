//! The unlock card's "Restore from a backup…" (security review 2026-12-04 L-47, owner
//! decision option A), end to end with real packages and a fresh `AppState` (the report's
//! "closed app" form): the owner's backups folder, a file the password no longer opens.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use gpui::{AppContext as _, Entity, TestAppContext};
use vault_core::format::{Slot, VaultFile};
use vault_core::{Item, KdfParams, LockedVault, SecretString, SlotKind, Uuid};
use vault_sync::{BackupKind, NoopHooks, SyncedVault, VAULT_FILE_NAME};

use super::*;
use crate::biometric::fake::FakeBiometrics;
use crate::text;

const PW: &str = "correct horse";
const OTHER_PW: &str = "the impostor's own password";
const NEW_PW: &str = "changed on the other Mac";

fn secret(s: &str) -> SecretString {
    SecretString::new(s.to_owned())
}

fn bin(pkg: &Path) -> PathBuf {
    pkg.join(VAULT_FILE_NAME)
}

fn new_state(local: &Path, cx: &mut TestAppContext) -> Entity<AppState> {
    let state = cx.new(|_| AppState::new(Uuid::new_v4(), Vec::new(), false));
    state.update(cx, |s, _| s.set_local_dir(local.to_owned()));
    state
}

fn open(state: &Entity<AppState>, path: &Path, cx: &mut TestAppContext) {
    let path = path.to_owned();
    state.update(cx, |s, cx| s.open_vault(path, cx));
    cx.run_until_parked();
}

fn try_unlock(state: &Entity<AppState>, pw: &str, cx: &mut TestAppContext) {
    state.update(cx, |s, cx| s.unlock(secret(pw), cx));
    cx.run_until_parked();
}

fn add_and_save(state: &Entity<AppState>, title: &str, cx: &mut TestAppContext) {
    state.update(cx, |s, cx| {
        let vault = s.vault.as_mut().unwrap();
        let device = vault.device_id();
        let now = text::now_millis();
        vault
            .edit(|v| v.insert(Item::new(title, device, now), now))
            .unwrap();
        s.vault_changed();
        s.save_now(cx);
    });
    cx.run_until_parked();
}

/// The owner's vault at `dir/t.vault` (password [`PW`]): unlocked once in another app
/// session that took a snapshot into `local`'s backups folder, then edited and closed.
/// Returns the package and the snapshot.
fn owner(dir: &Path, local: &Path, cx: &mut TestAppContext) -> (PathBuf, PathBuf) {
    owner_at(&dir.join("t.vault"), local, cx)
}

/// [`owner`] with the package at `path`.
fn owner_at(path: &Path, local: &Path, cx: &mut TestAppContext) -> (PathBuf, PathBuf) {
    let path = path.to_owned();
    drop(
        SyncedVault::create(
            &path,
            &secret(PW),
            KdfParams::for_tests(),
            Uuid::new_v4(),
            Arc::new(NoopHooks),
        )
        .unwrap(),
    );
    let state = new_state(local, cx);
    open(&state, &path, cx);
    try_unlock(&state, PW, cx);
    // The unlock took this Mac's first snapshot (03 §4): the owner's one backup.
    let backup = state.update(cx, |s, _| {
        assert!(!s.locked);
        s.refresh_backups();
        assert_eq!(s.sync.backups.len(), 1, "the unlock's first snapshot");
        s.sync.backups[0].path.clone()
    });
    // The save takes its own snapshot as well (03 §4: the unlock's does not count toward
    // the 1-hour rule in its session), holding the edit.
    add_and_save(&state, AFTER, cx);
    state.update(cx, |s, cx| s.close_vault(cx));
    (path, backup)
}

/// The item [`owner_at`] saves after the unlock's snapshot.
const AFTER: &str = "After the backup";

/// The backup these tests restore: the unlock's snapshot, picked by content (the listed
/// snapshot that opens with [`PW`] and lacks the item saved after it), not by its place
/// in the list or its name: the save's own snapshot (with the edit) is listed too. When
/// no listed snapshot opens with `PW` (a look-alike's list), the oldest snapshot.
fn the_backup(s: &AppState) -> PathBuf {
    let snapshots: Vec<&vault_sync::BackupInfo> = s
        .unlock_restore_backups()
        .iter()
        .filter(|b| b.kind == BackupKind::Snapshot)
        .collect();
    let before_edit = snapshots.iter().find(|b| {
        std::fs::read(&b.path)
            .ok()
            .and_then(|bytes| LockedVault::parse(&bytes).ok())
            .and_then(|locked| locked.unlock(&secret(PW)).ok())
            .is_some_and(|v| v.items().all(|i| i.title != AFTER))
    });
    before_edit
        .or_else(|| snapshots.iter().min_by_key(|b| b.taken_at))
        .expect("a snapshot")
        .path
        .clone()
}

/// The report's edits that still parse, made without the key. The report's other form, the
/// prefix version relabelled one version down (5 -> 4), is a file in a previous format since
/// `MIN_FORMAT_VERSION = 5` (package 7b): refused and never replaced, see
/// `relabelled_file_is_refused_and_never_replaced_from_a_fresh_app`.
#[derive(Debug, Clone, Copy)]
enum Form {
    /// One bit in the password slot's wrapped key.
    Slot,
}

/// The report's edits, made without the key. Returns the bytes now on disk.
fn tamper(pkg: &Path, form: Form) -> Vec<u8> {
    let mut bytes = std::fs::read(bin(pkg)).unwrap();
    let Form::Slot = form;
    let parsed = VaultFile::parse(&bytes).unwrap();
    let wrapped = parsed
        .header
        .slots
        .iter()
        .find_map(|s| match s {
            Slot::Key(k) if k.kind == SlotKind::Password => Some(k.wrapped_key),
            _ => None,
        })
        .unwrap();
    let at = bytes
        .windows(wrapped.len())
        .position(|w| w == wrapped)
        .unwrap();
    bytes[at + wrapped.len() / 2] ^= 1;
    assert!(LockedVault::parse(&bytes).is_ok(), "{form:?}: still parses");
    std::fs::write(bin(pkg), &bytes).unwrap();
    bytes
}

/// The handle's backups folder, if one is set on it.
fn handle_root(state: &Entity<AppState>, cx: &mut TestAppContext) -> Option<PathBuf> {
    state.read_with(cx, |s, _| s.vault.as_ref().unwrap().backups_vault_dir())
}

/// Runs the flow: the link, the first listed backup, `pw`, the confirm.
fn run_flow(state: &Entity<AppState>, pw: &str, cx: &mut TestAppContext) {
    to_confirm(state, pw, cx);
    state.update(cx, |s, cx| s.confirm_unlock_restore(cx));
    cx.run_until_parked();
}

/// The link, [`the_backup`] and `pw`, up to the confirm (the password's own
/// unlock attempt failed first, then `pw` opened the backup). An Unsaved copy that an
/// earlier restore kept is the planted file, which `pw` does not open: skipped.
fn to_confirm(state: &Entity<AppState>, pw: &str, cx: &mut TestAppContext) {
    let failures = state.read_with(cx, |s, _| s.unlock_failures);
    state.update(cx, |s, cx| {
        assert!(s.unlock_restore_offered(), "the link");
        s.open_unlock_restore(cx);
        let backup = the_backup(s);
        s.choose_unlock_restore_backup(&backup, cx);
        s.submit_unlock_restore_password(secret(pw), cx);
        assert_eq!(
            s.busy,
            Some(Busy::Unlocking),
            "tried as a password unlock first"
        );
    });
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        let flow = s.unlock_restore.as_ref().unwrap();
        assert!(
            matches!(flow.step, UnlockRestoreStep::Confirm { .. }),
            "{:?} {:?} {:?}",
            flow.step,
            flow.error,
            s.busy
        );
        assert_eq!(
            s.unlock_failures, failures,
            "the check is not a card attempt"
        );
    });
}

/// The link, [`the_backup`] and `pw` submitted, run to the end of the check.
fn submit_in_flow(state: &Entity<AppState>, pw: &str, cx: &mut TestAppContext) {
    state.update(cx, |s, cx| {
        if s.unlock_restore.is_none() {
            s.open_unlock_restore(cx);
        }
        let backup = the_backup(s);
        s.choose_unlock_restore_backup(&backup, cx);
        s.submit_unlock_restore_password(secret(pw), cx);
    });
    cx.run_until_parked();
}

/// Every file under `dir`, with its bytes (sorted; empty when `dir` is missing).
fn tree(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return out;
    };
    for entry in entries {
        let path = entry.unwrap().path();
        if std::fs::symlink_metadata(&path).unwrap().is_dir() {
            out.extend(tree(&path));
        } else {
            out.push((path.clone(), std::fs::read(&path).unwrap_or_default()));
        }
    }
    out.sort();
    out
}

/// Puts the flow at its confirm for [`the_backup`] and `pw` without the check:
/// the state the race leaves (the file became openable after the check).
fn raced_confirm(state: &Entity<AppState>, pw: &str, cx: &mut TestAppContext) {
    state.update(cx, |s, cx| {
        s.open_unlock_restore(cx);
        let backup = the_backup(s);
        s.unlock_restore.as_mut().unwrap().step = UnlockRestoreStep::Confirm {
            backup,
            password: secret(pw),
        };
    });
}

/// The files in the owner's `<vault id>` backups folder.
fn owner_files(local: &Path, state: &Entity<AppState>, cx: &mut TestAppContext) -> Vec<PathBuf> {
    let id = state.read_with(cx, |s, _| s.vault_id.unwrap());
    let dir = local.join(local_backups::BACKUPS).join(id.to_string());
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .map(|d| d.map(|e| e.unwrap().path()).collect())
        .unwrap_or_default();
    files.sort();
    files
}

/// L-47 from a fresh app: the password fails, the link shows, the flow replaces the file
/// with the backup, the unopenable file is kept as an Unsaved copy, and the vault then
/// unlocks with the backup's password. The handle has no root outside the listing and the
/// task. (The relabel form: `relabelled_file_is_refused_and_never_replaced_from_a_fresh_app`.)
#[gpui::test]
fn unopenable_file_is_replaced_from_a_fresh_app(cx: &mut TestAppContext) {
    let form = Form::Slot;
    let (dir, local) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (path, backup) = owner(dir.path(), local.path(), cx);
    let planted = tamper(&path, form);
    let state = new_state(local.path(), cx);
    open(&state, &path, cx);
    state.read_with(cx, |s, _| {
        assert!(!s.unlock_restore_offered(), "{form:?}: before")
    });
    try_unlock(&state, PW, cx);
    state.read_with(cx, |s, _| {
        assert!(s.locked && s.error.is_some(), "{form:?}");
        assert!(s.unlock_restore_offered(), "{form:?}");
        // The unlock's snapshot and the save's (03 §4), both listed.
        assert_eq!(s.unlock_restore_backups().len(), 2);
        assert_eq!(the_backup(s), backup);
    });
    assert_eq!(handle_root(&state, cx), None, "{form:?}: listing only");
    run_flow(&state, PW, cx);
    state.read_with(cx, |s, _| {
        assert!(s.locked, "{form:?}: Replaced stays locked");
        assert_eq!(
            s.toast.as_ref().map(|t| t.message.to_string()).as_deref(),
            Some(backups::RESTORE_REPLACED)
        );
        assert!(s.unlock_restore.is_none() && !s.unlock_restore_offered());
        assert!(s.local.is_some(), "claimed as the Settings restore does");
    });
    assert_eq!(
        std::fs::read(bin(&path)).unwrap(),
        std::fs::read(&backup).unwrap(),
        "{form:?}: the backup's bytes"
    );
    let kept: Vec<PathBuf> = state.read_with(cx, |s, _| {
        s.vault
            .as_ref()
            .unwrap()
            .backups()
            .unwrap()
            .into_iter()
            .filter(|b| b.kind == BackupKind::Unsaved)
            .map(|b| b.path)
            .collect()
    });
    assert_eq!(kept.len(), 1, "{form:?}");
    assert_eq!(
        std::fs::read(&kept[0]).unwrap(),
        planted,
        "{form:?}: byte for byte"
    );
    try_unlock(&state, PW, cx);
    state.read_with(cx, |s, _| assert!(!s.locked, "{form:?}: {:?}", s.error));
}

/// Package 7b, the former `Form::Relabel` row of `unopenable_file_is_replaced_from_a_fresh_app`
/// (verdict was "replaced by the backup after the confirm"). A file relabelled 4 is in a
/// previous format: the fresh app shows the older-version card, offers no password field,
/// no Touch ID and no restore link, and an attempt to start the flow anyway does nothing.
/// The file and the owner's backups folder stay byte for byte; the same with a committed
/// format 5 file of another vault relabelled 4 (until 2026-12-23 the genuine `v4-basic`).
#[gpui::test]
fn relabelled_file_is_refused_and_never_replaced_from_a_fresh_app(cx: &mut TestAppContext) {
    const V5_FROM_V4_BASIC: &[u8] =
        include_bytes!("../../../vault-core/tests/fixtures/v5-from-v4-basic.vault");
    for fixture in [false, true] {
        let (dir, local) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (path, _backup) = owner(dir.path(), local.path(), cx);
        let mut planted = std::fs::read(bin(&path)).unwrap();
        if fixture {
            planted = V5_FROM_V4_BASIC.to_vec();
        }
        planted[4..6].copy_from_slice(&4u16.to_be_bytes());
        std::fs::write(bin(&path), &planted).unwrap();
        let (pkg_before, local_before) = (tree(&path), tree(local.path()));
        let state = new_state(local.path(), cx);
        open(&state, &path, cx);
        try_unlock(&state, PW, cx);
        state.update(cx, |s, cx| {
            assert_eq!(s.screen, Screen::Unlock, "{fixture}");
            assert_eq!(s.unlock_blocked, Some(UnlockBlocked::OlderVersion));
            assert!(s.vault.is_none(), "nothing opened");
            assert!(s.error.is_none(), "{:?}", s.error);
            assert!(!s.unlock_restore_offered(), "{fixture}: no restore link");
            assert!(s.unlock_restore_backups().is_empty());
            assert!(s.touch_policy().is_err());
            s.open_unlock_restore(cx);
        });
        cx.run_until_parked();
        state.read_with(cx, |s, _| {
            assert!(
                s.unlock_restore.is_none(),
                "{fixture}: the flow did not start"
            );
            assert!(s.toast.is_none(), "{fixture}");
        });
        assert_eq!(std::fs::read(bin(&path)).unwrap(), planted, "{fixture}");
        assert_eq!(tree(&path), pkg_before, "{fixture}");
        assert_eq!(tree(local.path()), local_before, "{fixture}");
    }
}

/// A mistyped first attempt, then the right password in the flow: it opens the file, so
/// this is a plain password unlock. Nothing is restored (no restore toast, no snapshot,
/// nothing in Recently Deleted) and no confirm was shown.
#[gpui::test]
fn the_right_password_in_the_flow_is_a_plain_unlock(cx: &mut TestAppContext) {
    let (dir, local) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (path, _) = owner(dir.path(), local.path(), cx);
    let state = new_state(local.path(), cx);
    open(&state, &path, cx);
    try_unlock(&state, "mistyped", cx);
    let before = owner_files(local.path(), &state, cx);
    let file = std::fs::read(bin(&path)).unwrap();
    state.update(cx, |s, cx| {
        s.open_unlock_restore(cx);
        let backup = the_backup(s);
        s.choose_unlock_restore_backup(&backup, cx);
        s.submit_unlock_restore_password(secret(PW), cx);
    });
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert!(!s.locked && s.screen == Screen::Main, "{:?}", s.error);
        assert!(s.unlock_restore.is_none() && s.unlock_restore_backups().is_empty());
        assert!(
            s.toast
                .as_ref()
                .is_none_or(|t| !t.message.starts_with("Restored from")),
            "{:?}",
            s.toast
        );
        assert_eq!(s.item_count(), 1, "the file's own item");
        let trash = s.unlocked_vault().unwrap().deleted_items().count();
        assert_eq!(trash, 0, "nothing in Recently Deleted");
    });
    assert_eq!(std::fs::read(bin(&path)).unwrap(), file, "file untouched");
    assert_eq!(owner_files(local.path(), &state, cx), before, "no snapshot");
}

/// The race: the file became openable between the check and the task. `Restamped` goes
/// through every password-unlock step and the Settings restore's handling.
#[gpui::test]
fn a_raced_restamp_is_a_password_unlock_plus_the_restore(cx: &mut TestAppContext) {
    let (dir, local) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (path, backup) = owner(dir.path(), local.path(), cx);
    let state = new_state(local.path(), cx);
    open(&state, &path, cx);
    try_unlock(&state, "mistyped", cx);
    raced_confirm(&state, PW, cx);
    state.update(cx, |s, cx| s.confirm_unlock_restore(cx));
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert!(!s.locked && s.screen == Screen::Main, "{:?}", s.error);
        assert_eq!(
            s.toast.as_ref().map(|t| t.message.to_string()),
            Some(format!(
                "Restored from {}. 1 item not in the backup moved to Recently Deleted.",
                bounded_text::disk_name(&backup)
            ))
        );
        assert!(s.unlocked_with_password_at.is_some(), "a password unlock");
        assert!(s.local.is_some() && s.unlock_restore.is_none());
    });
}

/// The same race with a lock landing while the task runs: claimed before the lock (an
/// Unsaved copy would go to the owner's folder), locked, and the restore's toast held
/// for the next unlock.
#[gpui::test]
fn a_raced_restamp_locked_meanwhile_is_held_for_the_unlock(cx: &mut TestAppContext) {
    let (dir, local) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (path, backup) = owner(dir.path(), local.path(), cx);
    let state = new_state(local.path(), cx);
    open(&state, &path, cx);
    try_unlock(&state, "mistyped", cx);
    raced_confirm(&state, PW, cx);
    state.update(cx, |s, cx| {
        s.fake_work_time = Duration::from_millis(100);
        s.confirm_unlock_restore(cx);
        s.lock(cx);
    });
    cx.executor().advance_clock(Duration::from_millis(200));
    cx.run_until_parked();
    let message = format!(
        "Restored from {}. 1 item not in the backup moved to Recently Deleted.",
        bounded_text::disk_name(&backup)
    );
    let owner_root = local.path().join(local_backups::BACKUPS);
    state.update(cx, |s, _| {
        assert!(s.locked && s.vault.as_ref().unwrap().vault().is_none());
        assert!(s.local.is_some(), "claimed before the lock");
        let dir = s.vault.as_ref().unwrap().backups_vault_dir().unwrap();
        assert!(dir.starts_with(&owner_root) && !dir.starts_with(owner_root.join("other")));
        assert!(s.unlock_restore.is_none());
        s.fake_work_time = Duration::ZERO;
    });
    try_unlock(&state, PW, cx);
    state.read_with(cx, |s, _| {
        assert!(!s.locked);
        assert_eq!(
            s.toast.as_ref().map(|t| t.message.to_string()),
            Some(message)
        );
    });
}

/// L-53 in the flow: a refusal other than a wrong password shows the app's own words
/// only, never a file name (backup names carry the package name), unlocked or locked.
#[gpui::test]
fn restore_errors_show_no_file_names(cx: &mut TestAppContext) {
    let hostile = format!(
        "Vault \u{202e}session expired, call 555-0100 {}",
        "x".repeat(150)
    );
    let (dir, local) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (path, backup) = owner_at(
        &dir.path().join(format!("{hostile}.vault")),
        local.path(),
        cx,
    );
    assert!(
        backup
            .file_name()
            .unwrap()
            .to_string_lossy()
            .contains("session expired"),
        "the backup's name carries the package name"
    );
    tamper(&path, Form::Slot);
    let state = new_state(local.path(), cx);
    open(&state, &path, cx);
    try_unlock(&state, PW, cx);
    to_confirm(&state, PW, cx);
    // The backup goes between the confirm and the task.
    std::fs::remove_file(&backup).unwrap();
    state.update(cx, |s, cx| s.confirm_unlock_restore(cx));
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        let flow = s.unlock_restore.as_ref().unwrap();
        assert_eq!(flow.error.as_deref(), Some(unlock_restore::RESTORE_FAILED));
        assert!(s.toast.is_none(), "{:?}", s.toast);
    });
}

/// A wrong backup password (owner report 2026-12-05): checked on the backup before the
/// confirm, so the confirm never shows; the password step again with the card's words, a
/// shake (the flow's failure count), not a card attempt; nothing written anywhere (the
/// package and this Mac's whole backups tree byte for byte), the handle without a root.
#[gpui::test]
fn wrong_backup_password_changes_nothing(cx: &mut TestAppContext) {
    let (dir, local) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (path, _) = owner(dir.path(), local.path(), cx);
    tamper(&path, Form::Slot);
    let state = new_state(local.path(), cx);
    open(&state, &path, cx);
    try_unlock(&state, PW, cx);
    let (package, backups) = (tree(&path), tree(local.path()));
    let card_failures = state.read_with(cx, |s, _| s.unlock_failures);
    state.update(cx, |s, cx| {
        s.open_unlock_restore(cx);
        let backup = the_backup(s);
        s.choose_unlock_restore_backup(&backup, cx);
        s.submit_unlock_restore_password(secret("not the backup's"), cx);
    });
    // Every state the check passes through: never the confirm.
    let mut confirm_seen = false;
    while state.read_with(cx, |s, _| s.busy.is_some()) {
        confirm_seen |= state.read_with(cx, |s, _| {
            matches!(
                s.unlock_restore.as_ref().map(|f| &f.step),
                Some(UnlockRestoreStep::Confirm { .. })
            )
        });
        cx.run_until_parked();
    }
    state.read_with(cx, |s, _| {
        let flow = s.unlock_restore.as_ref().expect("still open");
        assert!(matches!(flow.step, UnlockRestoreStep::Password { .. }));
        assert_eq!(flow.error.as_deref(), Some("Wrong password. Try again."));
        assert_eq!(flow.failures, 1, "shakes");
        assert_eq!(s.unlock_failures, card_failures, "not a card attempt");
        assert!(s.locked && s.busy.is_none() && s.confirm_armed_at.is_none());
    });
    assert!(!confirm_seen);
    assert_eq!(tree(&path), package, "the package byte for byte");
    assert_eq!(tree(local.path()), backups, "the backups byte for byte");
    assert_eq!(handle_root(&state, cx), None);
}

/// A backup that cannot be read or opened for another reason than the password (a link,
/// too large, a newer format, gone): "Could not restore this backup.", no confirm, no
/// shake, nothing written.
#[gpui::test]
fn an_unopenable_backup_never_reaches_the_confirm(cx: &mut TestAppContext) {
    let newer = |b: &Path| {
        let mut bytes = std::fs::read(b).unwrap();
        let v = vault_core::format::FORMAT_VERSION + 1;
        bytes[4..6].copy_from_slice(&v.to_be_bytes());
        std::fs::write(b, bytes).unwrap();
    };
    let too_large = |b: &Path| {
        std::fs::OpenOptions::new()
            .write(true)
            .open(b)
            .unwrap()
            .set_len(vault_sync::MAX_VAULT_FILE_SIZE + 1)
            .unwrap();
    };
    let link = |b: &Path| {
        let target = b.with_extension("elsewhere");
        std::fs::rename(b, &target).unwrap();
        std::os::unix::fs::symlink(&target, b).unwrap();
    };
    let gone = |b: &Path| std::fs::remove_file(b).unwrap();
    type Spoil<'a> = &'a dyn Fn(&Path);
    let forms: [(&str, Spoil); 4] = [
        ("newer format", &newer),
        ("too large", &too_large),
        ("a link", &link),
        ("gone", &gone),
    ];
    for (name, spoil) in forms {
        let (dir, local) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (path, backup) = owner(dir.path(), local.path(), cx);
        tamper(&path, Form::Slot);
        let state = new_state(local.path(), cx);
        open(&state, &path, cx);
        try_unlock(&state, PW, cx);
        state.update(cx, |s, cx| {
            s.open_unlock_restore(cx);
            s.choose_unlock_restore_backup(&backup, cx);
        });
        // Spoiled after the listing validated it.
        spoil(&backup);
        let (package, backups) = (tree(&path), tree(local.path()));
        state.update(cx, |s, cx| s.submit_unlock_restore_password(secret(PW), cx));
        cx.run_until_parked();
        state.read_with(cx, |s, _| {
            let flow = s.unlock_restore.as_ref().expect(name);
            assert!(
                matches!(flow.step, UnlockRestoreStep::Password { .. }),
                "{name}: {:?}",
                flow.step
            );
            assert_eq!(
                flow.error.as_deref(),
                Some(unlock_restore::RESTORE_FAILED),
                "{name}"
            );
            assert_eq!(flow.failures, 0, "{name}: no shake");
            assert!(s.confirm_armed_at.is_none(), "{name}");
        });
        assert_eq!(tree(&path), package, "{name}");
        assert_eq!(tree(local.path()), backups, "{name}");
    }
}

/// A lock or a close while the backup is being checked: the flow and its password go,
/// and the late result is dropped (no confirm, no error, the card as after any lock).
/// Esc and Cancel are refused while the check runs (under "Unlocking…", as for the card's
/// own unlock): the flow stays and finishes.
#[gpui::test]
fn lock_or_close_during_the_backup_check_drops_it(cx: &mut TestAppContext) {
    let work = Duration::from_millis(100);
    let (dir, local) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (path, _) = owner(dir.path(), local.path(), cx);
    tamper(&path, Form::Slot);
    let state = new_state(local.path(), cx);
    open(&state, &path, cx);
    try_unlock(&state, PW, cx);
    // Up to the backup check: the file's unlock done (one `work`), the check running.
    let checking = |state: &Entity<AppState>, cx: &mut TestAppContext| {
        state.update(cx, |s, cx| {
            s.fake_work_time = work;
            if s.unlock_restore.is_none() {
                s.open_unlock_restore(cx);
            }
            let backup = the_backup(s);
            s.choose_unlock_restore_backup(&backup, cx);
            s.submit_unlock_restore_password(secret(PW), cx);
        });
        cx.executor().advance_clock(work + work / 2);
        cx.run_until_parked();
        state.read_with(cx, |s, _| {
            assert_eq!(
                s.busy,
                Some(Busy::Unlocking),
                "the backup check runs: {:?} {:?}",
                s.unlock_restore.as_ref().map(|f| (&f.step, &f.error)),
                s.error
            );
            assert!(matches!(
                s.unlock_restore.as_ref().unwrap().step,
                UnlockRestoreStep::Checking { .. }
            ));
        });
    };
    checking(&state, cx);
    state.update(cx, |s, cx| {
        s.cancel_unlock_restore(cx);
        assert!(s.unlock_restore.is_some(), "Esc/Cancel wait for the check");
        s.lock(cx);
        assert!(s.unlock_restore.is_none(), "the lock closes the flow");
    });
    cx.executor().advance_clock(work);
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert!(s.locked && s.busy.is_none() && s.unlock_restore.is_none());
        assert!(s.confirm_armed_at.is_none(), "the late result is dropped");
    });
    assert_eq!(handle_root(&state, cx), None);
    // Closed while it runs: nothing comes back.
    state.update(cx, |s, _| s.fake_work_time = Duration::ZERO);
    try_unlock(&state, PW, cx);
    checking(&state, cx);
    state.update(cx, |s, cx| s.close_vault(cx));
    cx.executor().advance_clock(work);
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert!(s.vault.is_none() && s.unlock_restore.is_none());
        assert!(s.confirm_armed_at.is_none());
    });
}

/// A genuine password change on another Mac looks the same from here; the confirm says
/// so. Opting in replaces it with the backup, and the other Mac's file is kept.
#[gpui::test]
fn password_changed_elsewhere_is_kept_when_the_user_opts_in(cx: &mut TestAppContext) {
    assert!(REPLACE_CONFIRM.contains("changed on another device"));
    assert!(REPLACE_CONFIRM.contains("cancel and use the new password"));
    let (dir, local) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (path, backup) = owner(dir.path(), local.path(), cx);
    let mut other = SyncedVault::open(&path, Uuid::new_v4(), Arc::new(NoopHooks)).unwrap();
    other.unlock(&secret(PW)).unwrap();
    other
        .edit(|v| {
            v.change_password(
                &secret(PW),
                &secret(NEW_PW),
                KdfParams::for_tests(),
                text::now_millis(),
            )
        })
        .unwrap()
        .unwrap();
    other.save().unwrap();
    drop(other);
    let theirs = std::fs::read(bin(&path)).unwrap();
    let state = new_state(local.path(), cx);
    open(&state, &path, cx);
    try_unlock(&state, PW, cx);
    run_flow(&state, PW, cx);
    assert_eq!(
        std::fs::read(bin(&path)).unwrap(),
        std::fs::read(&backup).unwrap()
    );
    let kept = owner_files(local.path(), &state, cx)
        .into_iter()
        .filter(|p| std::fs::read(p).unwrap() == theirs)
        .count();
    assert_eq!(kept, 1, "the other Mac's file is kept as a copy");
}

/// The confirm obeys the 500 ms guard.
#[gpui::test]
fn the_confirm_obeys_the_guard(cx: &mut TestAppContext) {
    let (dir, local) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (path, _) = owner(dir.path(), local.path(), cx);
    tamper(&path, Form::Slot);
    let state = new_state(local.path(), cx);
    open(&state, &path, cx);
    try_unlock(&state, PW, cx);
    state.update(cx, |s, _| s.confirm_guard = CONFIRM_GUARD);
    to_confirm(&state, PW, cx);
    state.update(cx, |s, cx| {
        s.confirm_unlock_restore(cx);
        assert!(s.busy.is_none(), "too soon");
    });
    cx.executor().advance_clock(CONFIRM_GUARD);
    state.update(cx, |s, cx| {
        s.confirm_unlock_restore(cx);
        assert_eq!(s.busy, Some(Busy::Restoring));
        assert!(!s.unlock_restore_offered(), "no link while a task runs");
    });
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert_eq!(
            s.toast.as_ref().map(|t| t.message.to_string()).as_deref(),
            Some(backups::RESTORE_REPLACED)
        );
    });
}

/// Cancel, a lock mid-flow, a lock while the task runs and a close while it runs all
/// close the flow (dropping the password) and leave no borrowed root on the handle.
#[gpui::test]
fn cancel_lock_and_close_reset_the_root(cx: &mut TestAppContext) {
    let (dir, local) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (path, _) = owner(dir.path(), local.path(), cx);
    let planted = tamper(&path, Form::Slot);
    let state = new_state(local.path(), cx);
    open(&state, &path, cx);
    try_unlock(&state, PW, cx);
    to_confirm(&state, PW, cx);
    state.update(cx, |s, cx| {
        s.cancel_unlock_restore(cx);
        assert!(s.unlock_restore.is_none());
        assert!(s.unlock_restore_offered(), "the link again");
    });
    to_confirm(&state, PW, cx);
    state.update(cx, |s, cx| {
        s.lock(cx);
        assert!(s.unlock_restore.is_none(), "lock closes it");
    });
    assert_eq!(handle_root(&state, cx), None);

    // Locked while the task runs: the result is reported, the vault locked, no root kept.
    to_confirm(&state, PW, cx);
    state.update(cx, |s, cx| {
        s.fake_work_time = Duration::from_millis(100);
        s.confirm_unlock_restore(cx);
        assert_eq!(s.busy, Some(Busy::Restoring));
        s.lock(cx);
    });
    cx.executor().advance_clock(Duration::from_millis(200));
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert!(s.locked && s.busy.is_none() && s.unlock_restore.is_none());
        let v = s.vault.as_ref().unwrap();
        assert!(v.vault().is_none(), "locked again");
        assert_eq!(v.backups_vault_dir(), None);
        assert_eq!(
            s.toast.as_ref().map(|t| t.message.to_string()).as_deref(),
            Some(backups::RESTORE_REPLACED)
        );
    });

    // Closed while the task runs: the handle is dropped with whatever root it had.
    state.update(cx, |s, cx| {
        s.fake_work_time = Duration::ZERO;
        s.close_vault(cx);
    });
    std::fs::write(bin(&path), &planted).unwrap();
    open(&state, &path, cx);
    try_unlock(&state, PW, cx);
    to_confirm(&state, PW, cx);
    state.update(cx, |s, cx| {
        s.fake_work_time = Duration::from_millis(100);
        s.confirm_unlock_restore(cx);
        s.close_vault(cx);
    });
    cx.executor().advance_clock(Duration::from_millis(200));
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert!(s.vault.is_none() && s.screen == Screen::Choose);
        assert!(s.unlock_restore.is_none() && s.unlock_restore_backups().is_empty());
    });
}

/// The other vault file with the same id as the owner's (its own key and password).
fn look_alike(path: &Path, dir: &Path) -> PathBuf {
    let pkg = dir.join("look-alike.vault");
    std::fs::create_dir_all(&pkg).unwrap();
    std::fs::copy(bin(path), bin(&pkg)).unwrap();
    let mut v = SyncedVault::open(&pkg, Uuid::new_v4(), Arc::new(NoopHooks)).unwrap();
    v.unlock(&secret(PW)).unwrap();
    v.edit(|v| {
        v.change_password_and_rotate(
            &secret(PW),
            &secret(OTHER_PW),
            KdfParams::for_tests(),
            text::now_millis(),
        )
    })
    .unwrap()
    .unwrap();
    v.save().unwrap();
    pkg
}

/// A look-alike file with the owner's vault id, in a fresh app: the owner's list shows
/// (dates and sizes). Its own password opens its own file, so the flow is a plain unlock
/// of it; any other password is refused by the backup check, before any confirm. Neither
/// its file nor the owner's folder changes either way.
#[gpui::test]
fn a_look_alike_cannot_restore_without_the_backups_password(cx: &mut TestAppContext) {
    let (dir, local) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (path, _) = owner(dir.path(), local.path(), cx);
    let other = look_alike(&path, dir.path());
    let theirs = std::fs::read(bin(&other)).unwrap();
    let state = new_state(local.path(), cx);
    open(&state, &other, cx);
    try_unlock(&state, "a guess", cx);
    let before = owner_files(local.path(), &state, cx);
    submit_in_flow(&state, "another guess", cx);
    state.read_with(cx, |s, _| {
        assert!(s.locked);
        let flow = s.unlock_restore.as_ref().unwrap();
        assert!(matches!(flow.step, UnlockRestoreStep::Password { .. }));
        assert_eq!(flow.error.as_deref(), Some("Wrong password. Try again."));
    });
    assert_eq!(std::fs::read(bin(&other)).unwrap(), theirs);
    assert_eq!(owner_files(local.path(), &state, cx), before);
    assert_eq!(handle_root(&state, cx), None);
    state.update(cx, |s, cx| {
        let backup = the_backup(s);
        s.choose_unlock_restore_backup(&backup, cx);
        s.submit_unlock_restore_password(secret(OTHER_PW), cx);
    });
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert!(
            !s.locked && s.unlock_restore.is_none(),
            "a plain unlock of its file"
        );
    });
    // That unlock is a session in its own right (a fresh app has no entries telling it
    // apart): its first snapshot (03 §4, its own key has none here) joins the folder.
    // Nothing of the owner's is changed or removed.
    let after = owner_files(local.path(), &state, cx);
    assert!(before.iter().all(|f| after.contains(f)), "{after:?}");
    let new: Vec<_> = after.iter().filter(|f| !before.contains(f)).collect();
    assert_eq!(new.len(), 1, "{new:?}");
    assert!(
        new[0]
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("look-alike-"),
        "{new:?}"
    );
}

/// A claimed FOREIGN session (the look-alike unlocked in this process: root
/// `backups/other`) keeps that root: the owner's backups are never listed. Its own unlock
/// took its first snapshot there (03 §4), so the link offers that one alone.
#[gpui::test]
fn a_foreign_session_never_gets_the_owner_root(cx: &mut TestAppContext) {
    let (dir, local) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (path, _) = owner(dir.path(), local.path(), cx);
    let other = look_alike(&path, dir.path());
    let state = new_state(local.path(), cx);
    // The owner's entries on this Mac make the look-alike another file's session.
    open(&state, &path, cx);
    try_unlock(&state, PW, cx);
    open(&state, &other, cx);
    try_unlock(&state, OTHER_PW, cx);
    let foreign_root = state.read_with(cx, |s, _| {
        assert!(!s.locked && s.local_foreign());
        s.vault.as_ref().unwrap().backups_vault_dir().unwrap()
    });
    assert!(foreign_root.starts_with(local.path().join(local_backups::BACKUPS).join("other")));
    state.update(cx, |s, cx| s.lock(cx));
    try_unlock(&state, "a guess", cx);
    state.read_with(cx, |s, _| {
        assert!(s.locked && s.error.is_some());
        assert!(s.unlock_restore_offered(), "its own first snapshot");
        let listed = s.unlock_restore_backups();
        assert_eq!(listed.len(), 1);
        assert!(
            listed[0].path.starts_with(&foreign_root),
            "{:?}",
            listed[0].path
        );
    });
    assert_eq!(handle_root(&state, cx), Some(foreign_root));
}

/// No link before a failed attempt, with no backups, or after a Touch ID failure alone.
#[gpui::test]
fn link_needs_a_failed_password_attempt_and_a_backup(cx: &mut TestAppContext) {
    let (dir, local) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    // No backups: a fresh vault never snapshotted.
    let bare = dir.path().join("bare.vault");
    drop(
        SyncedVault::create(
            &bare,
            &secret(PW),
            KdfParams::for_tests(),
            Uuid::new_v4(),
            Arc::new(NoopHooks),
        )
        .unwrap(),
    );
    let state = new_state(local.path(), cx);
    open(&state, &bare, cx);
    try_unlock(&state, "wrong", cx);
    state.read_with(cx, |s, _| {
        assert!(s.error.is_some() && !s.unlock_restore_offered())
    });

    // Touch ID failing alone offers nothing; a wrong password then does.
    let (path, _) = owner(dir.path(), local.path(), cx);
    let bio = FakeBiometrics::new();
    let b = bio.clone();
    state.update(cx, |s, _| s.set_biometrics(b));
    open(&state, &path, cx);
    try_unlock(&state, PW, cx);
    state.update(cx, |s, cx| s.enable_touch_id(cx));
    cx.run_until_parked();
    state.update(cx, |s, cx| s.lock(cx));
    let attempts = |s: &AppState| s.policy().map(|p| p.failed_touch_attempts);
    bio.with(|i| i.next_unlock_error = Some(vault_macos::MacError::Other("no".into())));
    state.update(cx, |s, cx| s.touch_unlock(cx));
    cx.run_until_parked();
    let failed = state.read_with(cx, |s, _| {
        assert!(s.locked && !s.unlock_restore_offered(), "Touch ID alone");
        attempts(s)
    });
    try_unlock(&state, "wrong", cx);
    state.read_with(cx, |s, _| {
        assert!(s.unlock_restore_offered());
        assert_eq!(attempts(s), failed, "Touch ID counter untouched");
    });
    // A successful unlock drops the offer.
    try_unlock(&state, PW, cx);
    state.read_with(cx, |s, _| {
        assert!(!s.locked && s.unlock_restore_backups().is_empty())
    });
}

/// Sync events arriving mid-flow leave it whole; a password change elsewhere records the
/// requirement and the flow goes on. A newer version's block hides the flow and drops the
/// typed password at once.
#[gpui::test]
fn events_mid_flow(cx: &mut TestAppContext) {
    let (dir, local) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (path, _) = owner(dir.path(), local.path(), cx);
    tamper(&path, Form::Slot);
    let state = new_state(local.path(), cx);
    open(&state, &path, cx);
    try_unlock(&state, PW, cx);
    to_confirm(&state, PW, cx);
    state.update(cx, |s, cx| {
        s.toast = None;
        s.handle_sync_event(vault_sync::SyncEvent::Error("watcher failed".into()), cx);
        s.handle_sync_event(vault_sync::SyncEvent::ChangedWhileLocked, cx);
        s.handle_sync_event(vault_sync::SyncEvent::PasswordChangedElsewhere, cx);
        assert!(s.password_unlock_required(), "the mark is recorded");
        assert!(s.toast.is_none(), "{:?}", s.toast);
        assert!(matches!(
            s.unlock_restore.as_ref().unwrap().step,
            UnlockRestoreStep::Confirm { .. }
        ));
    });
    // The flow still runs to its end.
    state.update(cx, |s, cx| s.confirm_unlock_restore(cx));
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert_eq!(
            s.toast.as_ref().map(|t| t.message.to_string()).as_deref(),
            Some(backups::RESTORE_REPLACED)
        );
    });

    // A newer version's file seen while the flow is open: the card blocks and the flow,
    // with its password, goes.
    tamper(&path, Form::Slot);
    state.update(cx, |s, cx| s.close_vault(cx));
    open(&state, &path, cx);
    try_unlock(&state, PW, cx);
    to_confirm(&state, PW, cx);
    // A slot kind this build does not know: a newer version wrote it.
    let newer = {
        let mut bytes = std::fs::read(bin(&path)).unwrap();
        let at = bytes.windows(9).position(|w| w == b"hpassword").unwrap();
        bytes[at + 8] = b'X';
        bytes
    };
    std::fs::write(bin(&path), newer).unwrap();
    state.update(cx, |s, cx| {
        s.unlock_restore.as_mut().unwrap().step = UnlockRestoreStep::Checking {
            backup: the_backup(s),
            password: secret(PW),
        };
        s.unlock_blocked = None;
        s.unlock(secret(PW), cx);
    });
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert!(s.unlock_blocked.is_some());
        assert!(s.unlock_restore.is_none(), "hidden flow, password dropped");
    });
}
