//! Key replacement flow (05 §2.5, 03 §1.2, L-29) on real packages with real blobs.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use gpui::{AppContext as _, Entity, TestAppContext};
use vault_core::{Item, KdfParams, SecretString, Uuid};
use vault_sync::{NoopHooks, SyncedVault};

use super::*;
use crate::state::{SecurityForm, TouchIdPolicy};

const PW: &str = "correct horse";

fn secret(s: &str) -> SecretString {
    SecretString::new(s.to_owned())
}

/// A package with one item per title, each holding `files` attachments of 4 bytes,
/// installed unlocked in a fresh state. Returns the state, the package and the item ids.
fn setup(
    dir: &Path,
    titles: &[&str],
    files: usize,
    cx: &mut TestAppContext,
) -> (Entity<AppState>, PathBuf, Vec<Uuid>) {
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
    let mut ids = Vec::new();
    for title in titles {
        let id = vault
            .edit(|v| v.insert(Item::new(*title, device, 1), 1))
            .unwrap();
        for n in 0..files {
            let data = format!("f{n}{n}{n}");
            vault
                .add_attachment(id, &format!("{n}.txt"), data.as_bytes(), 4, 2)
                .unwrap();
        }
        ids.push(id);
    }
    vault.save().unwrap();
    let state = cx.new(|_| AppState::new(Uuid::new_v4(), Vec::new(), false));
    state.update(cx, |s, cx| {
        s.install_unlocked_for_tests(vault);
        s.set_security_form(Some(SecurityForm::ChangePassword), cx);
    });
    (state, path, ids)
}

/// Every attachment id in the unlocked vault, sorted.
fn ref_ids(state: &Entity<AppState>, cx: &mut TestAppContext) -> Vec<Uuid> {
    state.read_with(cx, |s, _| {
        let mut ids: Vec<Uuid> = s
            .vault
            .as_ref()
            .and_then(SyncedVault::vault)
            .unwrap()
            .attachment_refs()
            .map(|(_, r)| r.id)
            .collect();
        ids.sort();
        ids
    })
}

fn blob(path: &Path, id: Uuid) -> PathBuf {
    path.join("attachments")
        .join(vault_core::attachment::blob_file_name(id))
}

/// Whether `pw` opens the package on disk.
fn opens(path: &Path, pw: &str) -> bool {
    let mut v = SyncedVault::open(path, Uuid::new_v4(), Arc::new(NoopHooks)).unwrap();
    v.unlock(&secret(pw)).is_ok()
}

fn toast(state: &Entity<AppState>, cx: &mut TestAppContext) -> Option<(String, bool)> {
    state.read_with(cx, |s, _| {
        s.toast.as_ref().map(|t| (t.message.to_string(), t.danger))
    })
}

fn enroll_touch_id(state: &Entity<AppState>, cx: &mut TestAppContext) -> Uuid {
    state.update(cx, |s, _| {
        let id = s.vault_id.unwrap();
        let tag = s.local_session().unwrap();
        s.settings.touch_id.insert(
            id,
            crate::state::Tagged::new(
                tag,
                TouchIdPolicy {
                    slot_id: Uuid::new_v4(),
                    enrolled_at: 1,
                    last_password_unlock_at: 1,
                    failed_touch_attempts: 0,
                    stale: false,
                    ..Default::default()
                },
            ),
        );
        id
    })
}

#[test]
fn phase_control_cancel_and_final_phase_cannot_both_win() {
    let p = |done, total| ResealProgress {
        done,
        total,
        bytes_done: 0,
        bytes_total: 0,
    };
    let c = RotationControl::default();
    assert_eq!(c.step(p(0, 2)), ResealControl::Continue);
    assert!(c.request_cancel(), "cancellable while re-sealing");
    assert_eq!(c.step(p(1, 2)), ResealControl::Cancel);
    assert_eq!(c.step(p(2, 2)), ResealControl::Cancel, "the end call too");
    assert!(!c.is_final());

    let c = RotationControl::default();
    assert_eq!(c.step(p(2, 2)), ResealControl::Continue);
    assert!(c.is_final());
    assert!(!c.request_cancel(), "the final phase is not cancelled");
    // No attachments: the end call is the first call and enters the final phase.
    let c = RotationControl::default();
    assert_eq!(c.step(p(0, 0)), ResealControl::Continue);
    assert!(c.is_final());
}

#[test]
fn strings_as_specified() {
    assert_eq!(REPLACE_KEY_LABEL, "Also replace the vault key");
    assert_eq!(
        REPLACE_KEY_HINT,
        "Use this if the old password may be known to someone. Touch ID will need to be \
         enabled again."
    );
    assert_eq!(
        ROTATE_HINT,
        "Replaces the vault key and re-encrypts every item and attachment. It does not lock \
         out someone who knows the master password: change the password with \"Also replace \
         the vault key\" for that."
    );
    assert_eq!(CANCELLED, "Cancelled. Nothing was changed.");
    assert_eq!(SWITCHING, "Replacing the vault key\u{2026}");
    assert_eq!(
        replaced_message(0),
        "Vault key replaced. Touch ID needs to be enabled again."
    );
    assert_eq!(
        replaced_message(1),
        "Vault key replaced. Touch ID needs to be enabled again. 1 old attachment file could \
         not be removed."
    );
    assert_eq!(
        replaced_message(3),
        "Vault key replaced. Touch ID needs to be enabled again. 3 old attachment files could \
         not be removed."
    );
    let t = outcome_toast(2, false);
    assert!(t.danger);
    assert_eq!(
        t.message.as_ref(),
        "Vault key replaced, but the save is not confirmed yet. Keep the previous password \
         until the next save succeeds."
    );
    assert!(!outcome_toast(0, true).danger);
    assert_eq!(
        PRIMARY_CHANGED,
        "Another device changed this vault's attachments meanwhile. Nothing was changed; try \
         again."
    );
    let r = KeyReplacement {
        progress: Some(ResealProgress {
            done: 2,
            total: 5,
            bytes_done: 50,
            bytes_total: 200,
        }),
        control: Arc::default(),
    };
    assert_eq!(r.status(), "Re-encrypting attachments\u{2026} 2 of 5");
    assert_eq!(r.percent(), 25.0, "by bytes");
    let by_count = KeyReplacement {
        progress: Some(ResealProgress {
            done: 1,
            total: 4,
            bytes_done: 0,
            bytes_total: 0,
        }),
        control: Arc::default(),
    };
    assert_eq!(by_count.percent(), 25.0, "by count without bytes");
}

#[test]
fn unavailable_message_with_one_three_and_five_items() {
    let t = |n: usize| (0..n).map(|i| format!("Item {i}")).collect::<Vec<_>>();
    assert_eq!(
        unavailable_message(1, &t(1)),
        "Can't replace the vault key: 1 attachment is not on this Mac (in Item 0). Download \
         or remove them, then try again."
    );
    assert_eq!(
        unavailable_message(4, &t(3)),
        "Can't replace the vault key: 4 attachments are not on this Mac (in Item 0, Item 1, \
         Item 2). Download or remove them, then try again."
    );
    assert_eq!(
        unavailable_message(5, &t(5)),
        "Can't replace the vault key: 5 attachments are not on this Mac (in Item 0, Item 1, \
         Item 2, and 2 more). Download or remove them, then try again."
    );
    // Titles from the vault are cleaned and cut at 40 characters.
    assert_eq!(title_of("a\u{202e}b"), "a\u{fffd}b");
    assert_eq!(title_of(&"x".repeat(50)).chars().count(), 41);
    assert_eq!(title_of("  "), "Untitled");
}

/// Unticked: today's change-password path, attachments untouched.
#[gpui::test]
fn unticked_change_keeps_the_key_and_the_blobs(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, path, _) = setup(dir.path(), &["A"], 2, cx);
    let before = ref_ids(&state, cx);
    state.update(cx, |s, cx| {
        s.change_master_password(secret(PW), secret("new pw"), secret("new pw"), cx);
        assert_eq!(s.busy, Some(Busy::ChangingPassword));
        assert!(!s.key_replacing());
    });
    cx.run_until_parked();
    assert_eq!(ref_ids(&state, cx), before, "same references");
    assert!(opens(&path, "new pw") && !opens(&path, PW));
}

/// Ticked: one operation changes the password and re-seals every attachment; the old
/// password no longer opens the file, Touch ID setup is gone, the costs are remembered.
#[gpui::test]
fn ticked_change_replaces_key_and_password(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, path, _) = setup(dir.path(), &["A", "B"], 2, cx);
    let vault_id = enroll_touch_id(&state, cx);
    let before = ref_ids(&state, cx);
    state.update(cx, |s, cx| {
        s.set_replace_key(true, cx);
        s.change_master_password(secret(PW), secret("new pw"), secret("new pw"), cx);
        assert_eq!(s.busy, Some(Busy::RotatingKey));
        assert!(s.key_replacing());
    });
    cx.run_until_parked();
    let after = ref_ids(&state, cx);
    assert_eq!(after.len(), 4);
    assert!(after.iter().all(|id| !before.contains(id)), "all re-sealed");
    assert_eq!(
        toast(&state, cx),
        Some((REPLACED.to_owned(), false)),
        "success toast"
    );
    state.read_with(cx, |s, _| {
        assert!(!s.key_replacing() && s.busy.is_none());
        assert!(s.security.form.is_none() && !s.security.replace_key);
        assert!(
            !s.settings.touch_id.contains_key(&vault_id),
            "Touch ID removed"
        );
        assert!(s.settings.kdf_seen.contains_key(&vault_id));
        assert!(s.settings.freshness_seen.contains_key(&vault_id));
        // The rotated vault keeps this Mac's backups folder (owner decision 2026-12-01).
        let root = s.session_backups_root().expect("a backups root");
        assert_eq!(
            s.vault.as_ref().unwrap().backups_vault_dir(),
            Some(root.join(vault_id.to_string()))
        );
    });
    assert!(opens(&path, "new pw"));
    assert!(!opens(&path, PW), "old password no longer opens the file");
    for id in before {
        assert!(!blob(&path, id).exists(), "old blob {id} removed");
    }
}

/// Advanced ▸ Rotate: same password, new key, progress reaches the UI.
#[gpui::test]
fn advanced_rotation_keeps_the_password_and_reports_progress(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, path, _) = setup(dir.path(), &["A"], 3, cx);
    let before = ref_ids(&state, cx);
    state.update(cx, |s, cx| {
        s.set_security_form(Some(SecurityForm::RotateKey), cx);
        s.rotate_key(secret(PW), cx);
    });
    cx.run_until_parked();
    assert!(ref_ids(&state, cx).iter().all(|id| !before.contains(id)));
    assert!(opens(&path, PW), "the password is kept");
    state.read_with(cx, |s, _| {
        let done: Vec<usize> = s
            .security
            .progress_log
            .iter()
            .map(|(p, _)| p.done)
            .collect();
        assert_eq!(done, [0, 1, 2, 3], "before each blob and once at the end");
        let (last, _) = s.security.progress_log.last().unwrap();
        assert_eq!((last.bytes_done, last.bytes_total), (12, 12));
    });
}

/// Cancel at the middle blob: vault, blobs, key and form as before, with the message.
#[gpui::test]
fn cancel_at_a_middle_blob_changes_nothing(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, path, _) = setup(dir.path(), &["A"], 3, cx);
    let before = ref_ids(&state, cx);
    let blobs_before = std::fs::read_dir(path.join("attachments")).unwrap().count();
    state.update(cx, |s, cx| {
        s.security.cancel_at = Some(1);
        s.set_replace_key(true, cx);
        s.change_master_password(secret(PW), secret("new pw"), secret("new pw"), cx);
    });
    cx.run_until_parked();
    assert_eq!(ref_ids(&state, cx), before);
    assert_eq!(
        std::fs::read_dir(path.join("attachments")).unwrap().count(),
        blobs_before,
        "new blobs deleted"
    );
    state.read_with(cx, |s, _| {
        assert_eq!(s.security.notice.as_deref(), Some(CANCELLED));
        assert_eq!(s.security.form, Some(SecurityForm::ChangePassword));
        assert!(s.security.replace_key, "the form is as it was");
        assert!(s.security.error.is_none() && !s.key_replacing());
        assert!(!s.locked);
    });
    assert!(opens(&path, PW) && !opens(&path, "new pw"));
}

/// A lock while Cancel is live cancels the operation, then locks the vault.
#[gpui::test]
fn lock_during_the_cancellable_phase_cancels_and_locks(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, path, _) = setup(dir.path(), &["A"], 2, cx);
    let before = ref_ids(&state, cx);
    state.update(cx, |s, cx| {
        s.rotate_key(secret(PW), cx);
        let control = s.security.replacing.as_ref().unwrap().control.clone();
        s.lock(cx);
        assert!(s.locked, "the UI locks at once");
        assert!(control.cancel_requested(), "the lock asked it to stop");
    });
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert!(s.locked && s.busy.is_none() && !s.key_replacing());
        assert!(
            s.vault.as_ref().unwrap().vault().is_none(),
            "the vault handle is locked too"
        );
    });
    state.update(cx, |s, cx| s.unlock(secret(PW), cx));
    cx.run_until_parked();
    assert_eq!(ref_ids(&state, cx), before, "nothing was re-sealed");
    assert!(opens(&path, PW));
    // Item 2: the user who walked away is told at the next unlock.
    assert_eq!(
        toast(&state, cx),
        Some((CANCELLED_BY_LOCK.to_owned(), false))
    );
}

/// A replacement that failed while locked says why at the next unlock.
#[gpui::test]
fn failure_while_locked_is_held_for_unlock(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _path, _) = setup(dir.path(), &["A"], 1, cx);
    state.update(cx, |s, cx| {
        s.rotate_key(secret("wrong"), cx);
        s.lock(cx);
    });
    cx.run_until_parked();
    assert_ne!(
        toast(&state, cx).map(|t| t.0).as_deref(),
        Some("The master password is wrong."),
        "held, not shown on the unlock card"
    );
    state.update(cx, |s, cx| s.unlock(secret(PW), cx));
    cx.run_until_parked();
    assert_eq!(
        toast(&state, cx),
        Some(("The master password is wrong.".to_owned(), false))
    );
    assert_eq!(
        failed_while_locked(&SyncError::Locked, "inline".into()),
        format!(
            "Key replacement did not finish: {}. Nothing was changed.",
            crate::state::error_text(&SyncError::Locked)
        )
    );
}

/// Quit's wait cancels while Cancel is live (bounded wait).
#[gpui::test]
fn quit_cancels_while_cancel_is_live(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _path, _) = setup(dir.path(), &["A"], 1, cx);
    state.update(cx, |s, cx| {
        assert_eq!(s.quit_wait(), QuitWait::Nothing);
        s.rotate_key(secret(PW), cx);
        let control = s.security.replacing.as_ref().unwrap().control.clone();
        assert_eq!(
            s.quit_wait(),
            QuitWait::Bounded(crate::state::BACKGROUND_QUIT_WAIT)
        );
        assert!(control.cancel_requested());
    });
    cx.run_until_parked();
}

/// The task held in its final phase (a work-time seam keeps it from running): quit waits
/// without a limit, a lock does not cancel it, and the rotation completes while locked:
/// Touch ID setup removed at once, the success toast held for the next unlock.
#[gpui::test]
fn final_phase_quit_waits_and_lock_lets_it_finish(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, path, _) = setup(dir.path(), &["A"], 2, cx);
    let vault_id = enroll_touch_id(&state, cx);
    let before = ref_ids(&state, cx);
    let hold = std::time::Duration::from_secs(60);
    state.update(cx, |s, cx| {
        s.fake_work_time = hold;
        s.rotate_key(secret(PW), cx);
        // Only this task is held; the unlock below runs at once.
        s.fake_work_time = std::time::Duration::ZERO;
        let control = s.security.replacing.as_ref().unwrap().control.clone();
        crate::state::enter_final_for_tests(&control);
        assert_eq!(s.quit_wait(), QuitWait::Unbounded, "never cut short");
        s.lock(cx);
        assert!(s.locked && control.is_final() && !control.cancel_requested());
        assert!(s.key_replacing(), "the task still owns the vault");
    });
    cx.run_until_parked();
    state.read_with(cx, |s, _| assert!(s.key_replacing(), "held by the seam"));
    cx.executor().advance_clock(hold);
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert!(!s.key_replacing() && s.busy.is_none() && s.locked);
        assert!(
            !s.settings.touch_id.contains_key(&vault_id),
            "removed while locked"
        );
        assert!(s.settings.kdf_seen.contains_key(&vault_id));
        assert!(
            s.toast
                .as_ref()
                .is_none_or(|t| t.message.as_ref() != REPLACED),
            "held, not on the unlock card"
        );
    });
    state.update(cx, |s, cx| s.unlock(secret(PW), cx));
    cx.run_until_parked();
    assert_eq!(toast(&state, cx), Some((REPLACED.to_owned(), false)));
    assert!(ref_ids(&state, cx).iter().all(|id| !before.contains(id)));
    assert!(opens(&path, PW));
}

/// Closing or switching the vault is refused while it runs, so the task can never come
/// back to a closed session.
#[gpui::test]
fn vault_switch_and_close_are_refused_while_running(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, path, _) = setup(dir.path(), &["A"], 1, cx);
    let other = dir.path().join("other.vault");
    state.update(cx, |s, cx| {
        s.rotate_key(secret(PW), cx);
        let busy = |s: &mut AppState| s.toast.take().map(|t| t.message.to_string());
        s.toast = None;
        s.switch_vault(crate::state::ChooseIntent::Home, cx);
        assert_eq!(busy(s).as_deref(), Some(BUSY_TOAST), "⌘O");
        s.switch_vault(crate::state::ChooseIntent::Create, cx);
        assert_eq!(busy(s).as_deref(), Some(BUSY_TOAST), "New Vault");
        s.close_vault(cx);
        assert_eq!(busy(s).as_deref(), Some(BUSY_TOAST), "close");
        s.open_vault(other.clone(), cx);
        assert_eq!(
            busy(s).as_deref(),
            Some(BUSY_TOAST),
            "open (choose link, recents)"
        );
        s.request_export(cx);
        assert_eq!(
            busy(s).as_deref(),
            Some(BUSY_TOAST),
            "export (switches the tab)"
        );
        s.open_template_picker(String::new(), cx);
        assert_eq!(busy(s).as_deref(), Some(BUSY_TOAST), "new item");
        s.toggle_favorite(cx);
        assert_eq!(busy(s).as_deref(), Some(BUSY_TOAST), "favorite");
        assert_eq!(s.busy, Some(Busy::RotatingKey), "busy kept");
        assert_eq!(s.vault_path.as_deref(), Some(path.as_path()));
        assert_eq!(s.screen, crate::state::Screen::Main);
    });
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert!(!s.key_replacing() && s.vault.is_some());
        assert_eq!(s.toast.as_ref().map(|t| t.message.as_ref()), Some(REPLACED));
    });
}

/// A save whose directory entry is not confirmed: the danger toast, not the success one.
#[gpui::test]
fn not_durable_result_is_the_danger_toast(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _path, _) = setup(dir.path(), &["A"], 0, cx);
    vault_sync::fail_next_dir_syncs_for_tests(1);
    state.update(cx, |s, cx| s.rotate_key(secret(PW), cx));
    cx.run_until_parked();
    vault_sync::fail_next_dir_syncs_for_tests(0);
    assert_eq!(toast(&state, cx), Some((NOT_DURABLE.to_owned(), true)));
}

/// A panic inside the task (unlocked): the session closes to the choose screen, this
/// Mac's Touch ID setup goes, and the app stays usable (Settings and Help) with the danger
/// toast. Nothing was switched, so the old password opens it.
#[gpui::test]
fn a_panicking_task_closes_the_session(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, path, _) = setup(dir.path(), &["A"], 1, cx);
    let vault_id = enroll_touch_id(&state, cx);
    state.update(cx, |s, cx| {
        s.open_settings(true, cx);
        s.security.panic_in_task = true;
        s.rotate_key(secret(PW), cx);
    });
    cx.run_until_parked();
    assert_eq!(toast(&state, cx), Some((PANICKED.to_owned(), true)));
    state.update(cx, |s, cx| {
        assert!(!s.key_replacing() && s.busy.is_none());
        assert!(
            s.vault.is_none() && s.vault_path.is_none(),
            "session closed"
        );
        assert_eq!(s.screen, crate::state::Screen::Choose);
        assert!(!s.settings_open && !s.settings.touch_id.contains_key(&vault_id));
        s.open_help(true, cx);
        assert!(s.help_open, "Help opens");
    });
    assert!(opens(&path, PW));
    assert_eq!(
        PANICKED,
        "Key replacement stopped because of an internal error. Open the vault again; if your \
         previous password is refused, use the new one."
    );
}

/// A panic while the screen is locked: the unlock screen stays on a locked handle (no
/// unlocked vault behind it), Touch ID setup removed, the toast shown and held.
#[gpui::test]
fn a_panic_while_locked_keeps_the_unlock_screen(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, path, _) = setup(dir.path(), &["A"], 1, cx);
    let vault_id = enroll_touch_id(&state, cx);
    state.update(cx, |s, cx| {
        s.security.panic_in_task = true;
        s.rotate_key(secret(PW), cx);
        s.lock(cx);
    });
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert!(s.locked && s.busy.is_none() && !s.key_replacing());
        assert_eq!(s.screen, crate::state::Screen::Unlock);
        let v = s.vault.as_ref().expect("a locked handle");
        assert!(v.vault().is_none(), "nothing unlocked");
        assert_eq!(s.vault_path.as_deref(), Some(path.as_path()));
        assert!(!s.settings.touch_id.contains_key(&vault_id));
        assert_eq!(s.toast.as_ref().map(|t| t.message.as_ref()), Some(PANICKED));
    });
    state.update(cx, |s, cx| {
        s.toast = None;
        s.unlock(secret(PW), cx);
    });
    cx.run_until_parked();
    assert_eq!(toast(&state, cx), Some((PANICKED.to_owned(), true)), "held");
}

/// A panic after the switch was saved with a new password: same closing, and the
/// message's "use the new one" is the password that opens it now.
#[gpui::test]
fn a_panic_after_the_switch_points_to_the_new_password(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, path, _) = setup(dir.path(), &["A"], 1, cx);
    let vault_id = enroll_touch_id(&state, cx);
    state.update(cx, |s, cx| {
        s.security.panic_after_switch = true;
        s.set_replace_key(true, cx);
        s.change_master_password(secret(PW), secret("new pw"), secret("new pw"), cx);
    });
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert!(s.vault.is_none() && s.screen == crate::state::Screen::Choose);
        assert!(!s.settings.touch_id.contains_key(&vault_id));
        let t = s.toast.as_ref().unwrap();
        assert!(t.danger && t.message.contains("use the new one"));
    });
    assert!(opens(&path, "new pw") && !opens(&path, PW));
}

/// Two danger messages meeting at unlock: one toast with both sentences; ordinary toasts
/// of the same unlock do not replace the released result, danger ones are appended.
#[gpui::test]
fn held_result_precedence_at_unlock(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _path, _) = setup(dir.path(), &["A"], 0, cx);
    state.update(cx, |s, _| {
        s.set_toast(Toast::danger(crate::state::LOCK_LOST));
        s.pending_unlock_toast = Some(Toast::danger(NOT_DURABLE));
        s.release_unlock_toast();
        let t = s.toast.as_ref().unwrap();
        assert!(t.danger);
        assert!(t.message.contains(crate::state::LOCK_LOST), "{}", t.message);
        assert!(t.message.contains(NOT_DURABLE), "{}", t.message);

        // An ordinary result meeting a held danger toast is appended too.
        s.toast = Some(Toast::danger("Earlier warning."));
        s.toast_held = true;
        s.pending_unlock_toast = Some(Toast::window(REPLACED));
        s.release_unlock_toast();
        let t = s.toast.as_ref().unwrap();
        assert!(t.danger && t.message.contains(REPLACED), "{}", t.message);

        // No standing danger: the result shows and the unlock's later toasts keep it.
        s.toast = None;
        s.toast_held = false;
        s.pending_unlock_toast = Some(Toast::window(REPLACED));
        s.release_unlock_toast();
        s.set_toast(Toast::window(crate::state::touch_id::SLOT_GONE));
        assert_eq!(
            s.toast.as_ref().unwrap().message.as_ref(),
            REPLACED,
            "ordinary dropped"
        );
        s.set_toast(Toast::danger("A danger of the same unlock."));
        let t = s.toast.as_ref().unwrap();
        assert!(t.danger);
        assert_eq!(
            t.message.as_ref(),
            format!("{REPLACED} A danger of the same unlock.")
        );
        s.end_unlock_toasts();
        s.set_toast(Toast::window("Copied"));
        assert!(
            s.toast.as_ref().unwrap().message.contains("Copied"),
            "usual rules after the unlock"
        );
    });
}

/// The final phase's UI update arrives after the phase change: the last progress the UI
/// saw comes with the final state, never "n of n" with a live Cancel.
#[gpui::test]
fn final_phase_never_shows_a_live_cancel(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _path, _) = setup(dir.path(), &["A"], 2, cx);
    state.update(cx, |s, cx| s.rotate_key(secret(PW), cx));
    cx.run_until_parked();
    // The send order, pinned: every update carries the phase as it was when sent. The
    // end call's update was sent after the phase became final; the earlier ones before.
    state.read_with(cx, |s, _| {
        let log = &s.security.progress_log;
        let (last, final_at_send) = log.last().unwrap();
        assert_eq!(last.done, last.total);
        assert!(final_at_send, "the end update follows the phase change");
        assert!(log[..log.len() - 1].iter().all(|(_, f)| !f));
    });
    let c = Arc::new(RotationControl::default());
    let end = ResealProgress {
        done: 2,
        total: 2,
        bytes_done: 8,
        bytes_total: 8,
    };
    c.step(end);
    let r = KeyReplacement {
        progress: Some(end),
        control: c,
    };
    assert_eq!(r.status(), SWITCHING);
    assert!(!r.cancellable());
}

/// Attachments not on this Mac: nothing starts, the inline message names the items.
#[gpui::test]
fn unavailable_attachments_are_named_inline(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let titles = ["One", "Two", "Three", "Four", "Five"];
    let (state, path, _) = setup(dir.path(), &titles, 1, cx);
    let before = ref_ids(&state, cx);
    for id in &before {
        std::fs::remove_file(blob(&path, *id)).unwrap();
    }
    state.update(cx, |s, cx| s.rotate_key(secret(PW), cx));
    cx.run_until_parked();
    let message = state.read_with(cx, |s, _| s.security.error.clone().unwrap().to_string());
    assert!(
        message.starts_with("Can't replace the vault key: 5 attachments are not on this Mac (in "),
        "{message}"
    );
    assert!(
        message.contains(", and 2 more). Download or remove them"),
        "{message}"
    );
    assert_eq!(ref_ids(&state, cx), before);
}

/// Wrong password: the form's usual feedback. A damaged blob: named by its item.
#[gpui::test]
fn wrong_password_and_tampered_blob_messages(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, path, _) = setup(dir.path(), &["Bank"], 1, cx);
    state.update(cx, |s, cx| s.rotate_key(secret("wrong"), cx));
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert_eq!(
            s.security.error.as_deref(),
            Some("The master password is wrong.")
        );
    });
    let id = ref_ids(&state, cx)[0];
    let blob = blob(&path, id);
    let mut bytes = std::fs::read(&blob).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0xff;
    std::fs::write(&blob, bytes).unwrap();
    state.update(cx, |s, cx| s.rotate_key(secret(PW), cx));
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert_eq!(
            s.security.error.as_deref(),
            Some(
                "An attachment in \u{201c}Bank\u{201d} is damaged and cannot be re-encrypted. \
                 Remove it, then try again."
            )
        );
    });
    assert!(opens(&path, PW));
}

/// While it runs: edits, imports and restores are refused with the busy toast, and the
/// Settings sheet (and Help, which would replace it) cannot close it.
#[gpui::test]
fn read_only_while_running_and_the_sheet_stays(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _path, ids) = setup(dir.path(), &["A"], 1, cx);
    let csv = dir.path().join("in.csv");
    std::fs::write(&csv, "title,username,password,url,notes,totp\nX,,,,,\n").unwrap();
    state.update(cx, |s, cx| {
        s.select(ids[0], cx);
        s.open_settings(true, cx);
        s.rotate_key(secret(PW), cx);
        let busy = |s: &AppState| s.toast.as_ref().map(|t| t.message.to_string());
        s.toast = None;
        s.begin_edit(cx);
        assert_eq!(busy(s).as_deref(), Some(BUSY_TOAST), "edit");
        assert!(!s.is_editing());
        s.toast = None;
        assert_eq!(s.import_csv_from(&csv, cx), 0);
        assert_eq!(busy(s).as_deref(), Some(BUSY_TOAST), "import");
        s.toast = None;
        s.request_restore(dir.path().join("x.vault.bin"), cx);
        assert_eq!(busy(s).as_deref(), Some(BUSY_TOAST), "restore");
        s.toast = None;
        s.request_delete(cx);
        assert_eq!(busy(s).as_deref(), Some(BUSY_TOAST), "delete");
        s.open_settings(false, cx);
        assert!(s.settings_open, "the sheet cannot close");
        s.open_help(true, cx);
        assert!(!s.help_open && s.settings_open);
    });
    cx.run_until_parked();
    state.update(cx, |s, cx| {
        assert!(!s.key_replacing());
        s.open_settings(false, cx);
        assert!(!s.settings_open, "closes again afterwards");
    });
}

/// Finding 56: quit during a key replacement's final phase (an unbounded wait) has
/// already cleared our clipboard entry when the wait starts.
#[gpui::test]
fn final_phase_quit_clears_the_clipboard_before_its_wait(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _path, _) = setup(dir.path(), &["A"], 2, cx);
    let board = crate::clipboard::fake::FakePasteboard::default();
    let seen = std::rc::Rc::new(std::cell::RefCell::new(None));
    let hold = std::time::Duration::from_secs(60);
    state.update(cx, |s, cx| {
        s.set_pasteboard(Box::new(board.clone()));
        s.copy_secret(secret("copied-secret"), cx);
        s.fake_work_time = hold;
        s.rotate_key(secret(PW), cx);
        let control = s.security.replacing.as_ref().unwrap().control.clone();
        crate::state::enter_final_for_tests(&control);
        assert_eq!(s.quit_wait(), QuitWait::Unbounded);
        let (board, seen) = (board.clone(), seen.clone());
        s.on_quit_wait = Some(Box::new(move || {
            *seen.borrow_mut() = Some((board.clear_calls().len(), board.contents()));
        }));
        // The held task cannot finish while this thread blocks in a test: its done
        // channel is taken out so the wait itself returns at once.
        let done = s.background_done.take();
        s.quit(cx);
        drop(done);
    });
    assert_eq!(
        seen.borrow().as_ref().map(|(n, _)| *n),
        Some(1),
        "cleared before the unbounded wait"
    );
    cx.executor().advance_clock(hold);
    cx.run_until_parked();
}
