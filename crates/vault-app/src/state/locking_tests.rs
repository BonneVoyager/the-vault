//! L-55: the screen locks at once; the lock's save and `SyncedVault::lock` run on a task.
//! The "slow save" is the background seam `fake_work_time`: the task's work waits that long
//! on the test clock before it saves.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use gpui::{AppContext as _, Entity, TestAppContext};
use vault_core::{Item, KdfParams, LockedVault, SecretString, Uuid};
use vault_sync::{NoopHooks, SyncedVault};

use super::*;
use crate::state::background;
use crate::state::background::quit_log::{self, Entry};
use crate::state::lifecycle::BACKGROUND_QUIT_WAIT;
use crate::state::rotation::QuitWait;
use crate::state::{Busy, LOCK_KEPT, LOCK_LOST, Mode, Screen};

const PW: &str = "correct horse";
const SLOW: Duration = Duration::from_secs(5);

fn secret(s: &str) -> SecretString {
    SecretString::new(s.to_owned())
}

/// Unlocked by password, an item selected, an edit not saved yet; locks off the main
/// thread from here on.
fn unlocked_with_an_edit(dir: &Path, cx: &mut TestAppContext) -> (Entity<AppState>, PathBuf) {
    let path = dir.join("t.vault");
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
    let state = cx.new(|_| AppState::new(Uuid::new_v4(), Vec::new(), false));
    let p = path.clone();
    state.update(cx, |s, cx| s.open_vault(p, cx));
    cx.run_until_parked();
    state.update(cx, |s, cx| s.unlock(secret(PW), cx));
    cx.run_until_parked();
    state.update(cx, |s, _| {
        assert!(!s.locked);
        s.lock_inline_for_tests = false;
        let vault = s.vault.as_mut().unwrap();
        let device = vault.device_id();
        let item = Item::new("Edited", device, 1);
        let id = item.id;
        vault.edit(|v| v.insert(item, 1)).unwrap();
        s.vault_changed();
        s.selection = Some(id);
        s.revealed.insert(Uuid::new_v4());
    });
    (state, path)
}

fn titles_on_disk(path: &Path) -> Vec<String> {
    let bytes = std::fs::read(path.join("vault.bin")).unwrap();
    let v = LockedVault::parse(&bytes)
        .unwrap()
        .unlock(&secret(PW))
        .unwrap();
    v.items().map(|i| i.title.clone()).collect()
}

/// Nothing of the unlocked session is reachable while the lock's task runs.
fn assert_screen_locked(s: &AppState) {
    assert!(s.locked);
    assert_eq!(s.screen, Screen::Unlock);
    assert!(s.vault.is_none(), "the vault is in the task");
    assert!(s.frozen.is_none(), "no snapshot stays on screen");
    assert!(s.unlocked_vault().is_none() && s.selected_item().is_none());
    assert!(s.selection.is_none() && s.revealed.is_empty());
    assert!(s.listing.items.is_empty());
    assert!(s.item_windows.is_empty());
    assert!(matches!(s.mode, Mode::View));
}

/// A slow save: the unlock card at once with nothing decrypted reachable; unlock attempts
/// and a second lock change nothing; "Saving before locking…" after a second; then the
/// vault comes back locked with the edit on disk and no toast.
#[gpui::test]
fn slow_save_locks_the_screen_at_once(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, path) = unlocked_with_an_edit(dir.path(), cx);
    state.update(cx, |s, cx| {
        s.fake_work_time = SLOW;
        s.lock(cx);
        assert_screen_locked(s);
        assert_eq!(s.busy, Some(Busy::Locking));
        assert!(!s.lock_saving_slow, "nothing shown before the quiet second");
        let lock_gen = s.lock_gen;
        s.lock(cx);
        assert_eq!(s.lock_gen, lock_gen, "a second trigger is a no-op");
        s.unlock(secret(PW), cx);
        s.touch_unlock(cx);
        assert_eq!(s.busy, Some(Busy::Locking), "no unlock starts");
        assert!(!s.lock_tasks.is_empty(), "quit finishes this task");
    });
    assert!(!titles_on_disk(&path).contains(&"Edited".to_owned()));
    cx.executor().advance_clock(LOCK_SAVE_QUIET);
    state.read_with(cx, |s, _| {
        assert!(s.lock_saving_slow);
        assert_screen_locked(s);
    });
    cx.executor().advance_clock(SLOW);
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert!(s.busy.is_none() && !s.lock_saving_slow);
        let vault = s.vault.as_ref().expect("back, locked");
        assert!(vault.vault().is_none(), "keys dropped");
        assert!(s.toast.is_none(), "a clean lock says nothing");
        assert_eq!(s.quit_wait(), QuitWait::Nothing);
    });
    assert!(titles_on_disk(&path).contains(&"Edited".to_owned()));
    state.update(cx, |s, cx| {
        s.fake_work_time = Duration::ZERO;
        s.unlock(secret(PW), cx)
    });
    cx.run_until_parked();
    state.read_with(cx, |s, _| assert!(!s.locked));
}

/// The outcomes as before, each toasted once when the task returns: the save failed and
/// an Unsaved copy was kept; the save and the copy both failed (the danger toast).
#[gpui::test]
fn outcomes_toast_once_when_the_task_returns(cx: &mut TestAppContext) {
    use std::os::unix::fs::PermissionsExt as _;
    let mode =
        |p: &Path, m| std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
    for backups_too in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let (state, path) = unlocked_with_an_edit(dir.path(), cx);
        let backups = state.read_with(cx, |s, _| {
            s.vault.as_ref().unwrap().backups_vault_dir().unwrap()
        });
        std::fs::create_dir_all(&backups).unwrap();
        mode(&path, 0o500);
        if backups_too {
            mode(&backups, 0o500);
        }
        state.update(cx, |s, cx| {
            s.fake_work_time = SLOW;
            s.lock(cx);
            assert_screen_locked(s);
            assert!(s.toast.is_none(), "nothing before the task returns");
        });
        cx.executor().advance_clock(SLOW);
        cx.run_until_parked();
        mode(&backups, 0o700);
        mode(&path, 0o700);
        state.update(cx, |s, cx| {
            let toast = s.toast.clone().expect("the lock toast");
            if backups_too {
                assert!(toast.danger);
                assert_eq!(toast.message.as_ref(), LOCK_LOST);
            } else {
                assert!(toast.message.ends_with(LOCK_KEPT), "{}", toast.message);
            }
            // vault-sync's own error event must not replace or repeat it.
            s.poll_sync(cx);
            assert_eq!(s.toast.as_ref().map(|t| &t.message), Some(&toast.message));
            assert!(s.busy.is_none() && s.vault.is_some());
        });
    }
}

/// The fast paths show no "Saving before locking…": a clean vault locks in the trigger's
/// turn, and a save that returns at once finishes before the quiet second.
#[gpui::test]
fn fast_lock_shows_no_saving_text(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _) = unlocked_with_an_edit(dir.path(), cx);
    state.update(cx, |s, cx| s.lock(cx));
    cx.run_until_parked();
    cx.executor().advance_clock(LOCK_SAVE_QUIET * 2);
    state.read_with(cx, |s, _| {
        assert!(s.busy.is_none() && !s.lock_saving_slow);
        assert!(s.vault.as_ref().is_some_and(|v| v.vault().is_none()));
    });
    // Clean now: unlocked and locked again, no task at all.
    state.update(cx, |s, cx| s.unlock(secret(PW), cx));
    cx.run_until_parked();
    state.update(cx, |s, cx| {
        assert!(!s.locked);
        s.lock(cx);
        assert!(s.busy.is_none(), "locked in this turn");
        assert!(s.vault.as_ref().is_some_and(|v| v.vault().is_none()));
    });
    cx.executor().advance_clock(LOCK_SAVE_QUIET * 2);
    state.read_with(cx, |s, _| assert!(!s.lock_saving_slow));
}

/// A vault switch while the lock's save runs is refused (the save stays tracked); quit
/// after the attempt still finishes the save and applies its result; afterwards the switch
/// works.
#[gpui::test]
fn switch_during_the_save_is_refused_and_quit_finishes_it(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, path) = unlocked_with_an_edit(dir.path(), cx);
    let other = tempfile::tempdir().unwrap();
    let other_path = other.path().join("o.vault");
    drop(
        SyncedVault::create(
            &other_path,
            &secret(PW),
            KdfParams::for_tests(),
            Uuid::new_v4(),
            Arc::new(NoopHooks),
        )
        .unwrap(),
    );
    state.update(cx, |s, cx| {
        s.fake_work_time = SLOW;
        s.lock(cx);
        s.toast = None;
        s.switch_vault(crate::state::ChooseIntent::Home, cx);
        s.close_vault(cx);
        s.open_vault(other_path.clone(), cx);
        assert_eq!(s.screen, Screen::Unlock, "still this vault's card");
        assert_eq!(s.busy, Some(Busy::Locking));
        assert_eq!(
            s.toast.as_ref().map(|t| t.message.to_string()).as_deref(),
            Some(crate::state::rotation::BUSY_TOAST)
        );
        // The save has not run (its task waits on the test clock): quit runs it here.
        s.quit(cx);
        assert!(s.busy.is_none() && s.lock_tasks.is_empty());
        assert!(
            s.vault
                .as_ref()
                .is_some_and(|v| v.vault().is_none() && !v.is_dirty())
        );
        assert!(s.sync.last_saved.is_some(), "the result was applied");
    });
    assert!(titles_on_disk(&path).contains(&"Edited".to_owned()));
    // The task's own continuation finds nothing left to do.
    cx.executor().advance_clock(SLOW);
    cx.run_until_parked();
    state.update(cx, |s, cx| {
        assert!(s.vault.is_some());
        s.switch_vault(crate::state::ChooseIntent::Home, cx);
        assert_eq!(s.screen, Screen::Choose, "the switch works after the save");
    });
}

/// Quit with unsaved edits and no lock yet: the save is done when `quit` returns; with the
/// save refused (read-only package), the Unsaved copy is.
#[gpui::test]
fn quit_saves_or_keeps_before_it_returns(cx: &mut TestAppContext) {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tempfile::tempdir().unwrap();
    let (state, path) = unlocked_with_an_edit(dir.path(), cx);
    state.update(cx, |s, cx| {
        s.fake_work_time = SLOW;
        s.quit(cx);
        assert!(s.locked && s.busy.is_none());
    });
    assert!(titles_on_disk(&path).contains(&"Edited".to_owned()));

    let dir = tempfile::tempdir().unwrap();
    let (state, path) = unlocked_with_an_edit(dir.path(), cx);
    let backups = state.read_with(cx, |s, _| {
        s.vault.as_ref().unwrap().backups_vault_dir().unwrap()
    });
    std::fs::create_dir_all(&backups).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o500)).unwrap();
    state.update(cx, |s, cx| s.quit(cx));
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    // The unlock's first snapshot (03 §4) and the Unsaved copy.
    let kept: Vec<_> = std::fs::read_dir(&backups)
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(kept.len(), 2, "{kept:?}");
    assert!(
        kept.iter().any(|n| n.ends_with("-unsaved.vault.bin")),
        "the Unsaved copy exists when quit returns: {kept:?}"
    );
    state.read_with(cx, |s, _| {
        let toast = s
            .toast
            .as_ref()
            .map(|t| t.message.to_string())
            .unwrap_or_default();
        assert!(toast.ends_with(LOCK_KEPT), "{toast}");
    });
}

/// The other real triggers take the same path: idle auto-lock, a password change made on
/// another Mac, a restore that replaced the file. Each locks the screen in its turn.
#[gpui::test]
fn triggers_lock_the_screen_before_the_save(cx: &mut TestAppContext) {
    type Trigger = fn(&mut AppState, &mut gpui::Context<AppState>);
    let triggers: [(&str, Trigger); 3] = [
        ("idle", |s, cx| {
            s.settings.auto_lock_minutes = Some(1);
            let now = s.clock.now();
            s.idle.idle_for(now, Duration::from_secs(120));
            s.tick(61.0, cx);
        }),
        ("password changed elsewhere", |s, cx| {
            s.handle_sync_event(vault_sync::SyncEvent::PasswordChangedElsewhere, cx)
        }),
        ("restore replaced", |s, cx| {
            let backup = PathBuf::from("/nowhere/b.vault.bin");
            s.restored(&backup, vault_sync::RestoreOutcome::Replaced, cx)
        }),
    ];
    for (what, trigger) in triggers {
        let dir = tempfile::tempdir().unwrap();
        let (state, path) = unlocked_with_an_edit(dir.path(), cx);
        state.update(cx, |s, cx| {
            s.fake_work_time = SLOW;
            trigger(s, cx);
            assert_screen_locked(s);
            assert_eq!(s.busy, Some(Busy::Locking), "{what}");
        });
        cx.executor().advance_clock(SLOW);
        cx.run_until_parked();
        state.read_with(cx, |s, _| {
            assert!(s.busy.is_none() && s.vault.is_some(), "{what}")
        });
        assert!(
            titles_on_disk(&path).contains(&"Edited".to_owned()),
            "{what}"
        );
    }
}

/// Finding 56: quit clears our clipboard entry before it waits for anything.
#[gpui::test]
fn quit_clears_the_clipboard_before_waiting(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _path) = unlocked_with_an_edit(dir.path(), cx);
    let board = crate::clipboard::fake::FakePasteboard::default();
    let seen = std::rc::Rc::new(std::cell::RefCell::new(None));
    state.update(cx, |s, cx| {
        s.set_pasteboard(Box::new(board.clone()));
        s.copy_secret(secret("copied-secret"), cx);
        assert_eq!(board.contents().as_deref(), Some("copied-secret"));
        let (board, seen) = (board.clone(), seen.clone());
        s.on_quit_wait = Some(Box::new(move || {
            *seen.borrow_mut() = Some(board.clear_calls().len());
        }));
        s.quit(cx);
    });
    assert_eq!(*seen.borrow(), Some(1), "cleared before the wait");
    assert_eq!(board.clear_calls().len(), 1, "once");
}

// Security review 2026-12-23 L-71 and L-72 (its A.4 probes, made regression tests): a vault
// switch from an unlocked vault leaves that vault's lock save, or a task holding it, running;
// quit finishes them all, and their results are still reported.

/// A second vault `o.vault` in `dir`, password [`PW`].
fn other_vault(dir: &Path) -> PathBuf {
    let other_path = dir.join("o.vault");
    drop(
        SyncedVault::create(
            &other_path,
            &secret(PW),
            KdfParams::for_tests(),
            Uuid::new_v4(),
            Arc::new(NoopHooks),
        )
        .unwrap(),
    );
    other_path
}

fn titles_with(path: &Path, password: &str) -> Vec<String> {
    let bytes = std::fs::read(path.join("vault.bin")).unwrap();
    let v = LockedVault::parse(&bytes)
        .unwrap()
        .unlock(&secret(password))
        .unwrap();
    v.items().map(|i| i.title.clone()).collect()
}

fn files_in(dir: &Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .map(|r| {
            r.filter_map(Result::ok)
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default()
}

/// ⌘O from vault A with an unsaved edit and a slow save, then vault B opened and
/// unlocked (A's save still running).
fn switched_during_a_slow_save(
    dir: &Path,
    other: &Path,
    cx: &mut TestAppContext,
) -> (Entity<AppState>, PathBuf, PathBuf) {
    let (state, path) = unlocked_with_an_edit(dir, cx);
    let other_path = other_vault(other);
    state.update(cx, |s, cx| {
        s.fake_work_time = SLOW; // vault A's save is slow
        s.switch_vault(crate::state::ChooseIntent::Home, cx);
        assert!(s.busy.is_none(), "the switch went on");
        assert_eq!(s.lock_tasks.len(), 1, "vault A's save is listed");
        assert_eq!(s.quit_wait(), QuitWait::Unbounded);
        s.fake_work_time = Duration::ZERO;
        s.open_vault(other_path.clone(), cx);
    });
    cx.run_until_parked();
    state.update(cx, |s, cx| s.unlock(secret(PW), cx));
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert!(!s.locked, "vault B is unlocked while vault A's save runs");
        assert_eq!(s.lock_tasks.len(), 1);
    });
    (state, path, other_path)
}

/// An unsaved edit in the open vault (B).
fn edit_open_vault(s: &mut AppState, title: &str) {
    let vault = s.vault.as_mut().unwrap();
    let device = vault.device_id();
    vault
        .edit(|v| v.insert(Item::new(title, device, 1), 1))
        .unwrap();
    s.vault_changed();
}

/// L-71 sequence A: vault B's lock save is listed beside vault A's (it used to replace it
/// in a single slot); quit finishes both, so A's edit is on disk when it returns.
#[gpui::test]
fn a_second_vaults_lock_leaves_the_first_vaults_save_to_quit(cx: &mut TestAppContext) {
    let (dir, other) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (state, path, other_path) = switched_during_a_slow_save(dir.path(), other.path(), cx);
    state.update(cx, |s, cx| {
        edit_open_vault(s, "B edit");
        s.lock(cx); // B is dirty: its save is listed too
        assert_eq!(s.lock_tasks.len(), 2, "A's save still listed");
        s.quit(cx); // the process would end when this returns
        assert!(s.lock_tasks.is_empty() && s.background.is_empty());
        assert!(s.busy.is_none());
    });
    assert!(
        titles_on_disk(&path).contains(&"Edited".to_owned()),
        "vault A's edit is on disk when quit returns"
    );
    assert!(titles_on_disk(&other_path).contains(&"B edit".to_owned()));
}

/// L-71: vault A can neither save nor keep a copy; its result is reported once its task
/// returns, also with vault B's lock save listed after it: the danger toast.
#[gpui::test]
fn a_closed_vaults_lock_result_is_still_reported(cx: &mut TestAppContext) {
    use std::os::unix::fs::PermissionsExt as _;
    let mode =
        |p: &Path, m| std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let (state, path) = unlocked_with_an_edit(dir.path(), cx);
    let backups = state.read_with(cx, |s, _| {
        s.vault.as_ref().unwrap().backups_vault_dir().unwrap()
    });
    std::fs::create_dir_all(&backups).unwrap();
    mode(&path, 0o500);
    mode(&backups, 0o500);
    let other = tempfile::tempdir().unwrap();
    let other_path = other_vault(other.path());
    state.update(cx, |s, cx| {
        s.fake_work_time = SLOW;
        s.switch_vault(crate::state::ChooseIntent::Home, cx);
        s.fake_work_time = Duration::ZERO;
        s.open_vault(other_path.clone(), cx);
    });
    cx.run_until_parked();
    state.update(cx, |s, cx| s.unlock(secret(PW), cx));
    cx.run_until_parked();
    state.update(cx, |s, cx| {
        assert!(!s.locked);
        edit_open_vault(s, "B edit");
        s.lock(cx);
    });
    cx.run_until_parked();
    let before = state.read_with(cx, |s, _| s.toast.as_ref().map(|t| t.message.to_string()));
    assert_eq!(before, None, "nothing before A's save returns");
    cx.executor().advance_clock(SLOW);
    cx.run_until_parked();
    mode(&backups, 0o700);
    mode(&path, 0o700);
    state.read_with(cx, |s, _| {
        let toast = s.toast.as_ref().expect("vault A's lock toast");
        assert!(toast.danger);
        assert_eq!(toast.message.as_ref(), LOCK_LOST);
        assert!(s.lock_tasks.is_empty() && s.busy.is_none());
        // Vault B's lock is as it was: back, locked.
        assert!(s.vault.as_ref().is_some_and(|v| v.vault().is_none()));
        assert_eq!(
            s.sync.lock_notice, None,
            "no notice for vault B from A's lock"
        );
    });
}

/// L-71: a closed vault's save returning first never ends the open vault's own lock save
/// (`Busy::Locking`, "Saving before locking…"), which still refuses an unlock.
#[gpui::test]
fn a_closed_vaults_save_never_ends_the_open_vaults_lock(cx: &mut TestAppContext) {
    let (dir, other) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (state, path, other_path) = switched_during_a_slow_save(dir.path(), other.path(), cx);
    state.update(cx, |s, cx| {
        edit_open_vault(s, "B edit");
        s.fake_work_time = SLOW * 3;
        s.lock(cx);
        assert_eq!(s.busy, Some(Busy::Locking));
    });
    cx.executor().advance_clock(LOCK_SAVE_QUIET);
    cx.executor().advance_clock(SLOW);
    cx.run_until_parked();
    state.update(cx, |s, cx| {
        assert_eq!(s.lock_tasks.len(), 1, "A's save returned, B's runs");
        assert_eq!(s.busy, Some(Busy::Locking), "B's lock still runs");
        assert!(s.lock_saving_slow, "and still says so");
        s.unlock(secret(PW), cx);
        assert!(s.locked, "unlock refused");
    });
    assert!(titles_on_disk(&path).contains(&"Edited".to_owned()));
    cx.executor().advance_clock(SLOW * 3);
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert!(s.busy.is_none() && s.lock_tasks.is_empty() && !s.lock_saving_slow);
    });
    assert!(titles_on_disk(&other_path).contains(&"B edit".to_owned()));
}

/// Control for the two above: the same switch without a second lock. Quit finishes vault
/// A's save.
#[gpui::test]
fn quit_after_a_switch_finishes_the_first_vaults_save(cx: &mut TestAppContext) {
    let (dir, other) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (state, path, _) = switched_during_a_slow_save(dir.path(), other.path(), cx);
    state.update(cx, |s, cx| s.quit(cx));
    assert!(titles_on_disk(&path).contains(&"Edited".to_owned()));
}

/// L-71 sequence B: a vault switch while a Security task holds the dirty vault clears
/// `busy`, but the task stays listed and quit finishes it: the edit is on disk (under the
/// password the task set) when quit returns.
#[gpui::test]
fn quit_after_a_switch_finishes_the_task_holding_the_vault(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, path) = unlocked_with_an_edit(dir.path(), cx);
    state.update(cx, |s, cx| {
        s.fake_work_time = SLOW; // Argon2, or a save that waits for iCloud
        s.change_master_password(secret(PW), secret("new pw"), secret("new pw"), cx);
        assert_eq!(s.busy, Some(Busy::ChangingPassword));
        assert!(s.vault.is_none(), "the task holds the vault");
        s.switch_vault(crate::state::ChooseIntent::Home, cx);
        assert!(s.busy.is_none() && s.background.len() == 1);
        assert_eq!(s.quit_wait(), QuitWait::Unbounded, "it holds unsaved edits");
        quit_log::take();
        s.quit(cx); // the process would end when this returns
        assert!(s.background.is_empty());
    });
    // Not started, holding unsaved edits: run on the quit thread (code review LOW-2).
    assert_eq!(quit_log::take(), [Entry::RanHere(Busy::ChangingPassword)]);
    assert!(titles_with(&path, "new pw").contains(&"Edited".to_owned()));
    // The task's own continuation finds nothing left to do.
    cx.executor().advance_clock(SLOW);
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert!(s.vault.is_none() && s.background.is_empty())
    });
}

/// L-72: quit waits without a limit for a task holding a vault with unsaved edits, and at
/// most `BACKGROUND_QUIT_WAIT` for one whose vault had none (the work-time seam holds each
/// task on the test clock).
#[gpui::test]
fn quit_waits_without_limit_only_for_a_task_holding_unsaved_edits(cx: &mut TestAppContext) {
    for dirty in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let (state, _path) = unlocked_with_an_edit(dir.path(), cx);
        if !dirty {
            state.update(cx, |s, _| s.vault.as_mut().unwrap().save().unwrap());
        }
        state.update(cx, |s, cx| {
            assert_eq!(s.quit_wait(), QuitWait::Nothing);
            s.fake_work_time = SLOW;
            s.recalibrate_kdf(secret(PW), cx);
            assert_eq!(s.busy, Some(Busy::Recalibrating), "dirty {dirty}");
            let expected = if dirty {
                QuitWait::Unbounded
            } else {
                QuitWait::Bounded(crate::state::lifecycle::BACKGROUND_QUIT_WAIT)
            };
            assert_eq!(s.quit_wait(), expected, "dirty {dirty}");
            // After a switch too: decided by the task, not by `busy`.
            s.switch_vault(crate::state::ChooseIntent::Home, cx);
            assert!(s.busy.is_none());
            assert_eq!(s.quit_wait(), expected, "after the switch, dirty {dirty}");
        });
        cx.executor().advance_clock(SLOW);
        cx.run_until_parked();
        state.read_with(cx, |s, _| {
            assert!(s.background.is_empty());
            assert_eq!(s.quit_wait(), QuitWait::Nothing);
        });
    }
}

/// L-72: a task whose own save fails (read-only package) still keeps the edit when quit
/// ends it: its completion runs inside quit, with the vault still open or closed by a
/// switch, and the Unsaved copy exists when quit returns.
#[gpui::test]
fn quit_keeps_the_edit_a_task_could_not_save(cx: &mut TestAppContext) {
    use std::os::unix::fs::PermissionsExt as _;
    let mode =
        |p: &Path, m| std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
    for switch in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let (state, path) = unlocked_with_an_edit(dir.path(), cx);
        let backups = state.read_with(cx, |s, _| {
            s.vault.as_ref().unwrap().backups_vault_dir().unwrap()
        });
        std::fs::create_dir_all(&backups).unwrap();
        let before = files_in(&backups);
        mode(&path, 0o500);
        state.update(cx, |s, cx| {
            s.fake_work_time = SLOW;
            s.recalibrate_kdf(secret(PW), cx);
            if switch {
                s.switch_vault(crate::state::ChooseIntent::Home, cx);
            }
            s.quit(cx);
        });
        mode(&path, 0o700);
        let kept: Vec<String> = files_in(&backups)
            .into_iter()
            .filter(|n| !before.contains(n) && n.ends_with("-unsaved.vault.bin"))
            .collect();
        assert_eq!(kept.len(), 1, "switch {switch}: {:?}", files_in(&backups));
        assert!(!titles_on_disk(&path).contains(&"Edited".to_owned()));
        // Open: quit's own lock kept it and says so. Closed: that toast was the closed
        // vault's, and quit's lock clears ordinary toasts (the process is ending anyway).
        if !switch {
            state.read_with(cx, |s, _| {
                let toast = s.toast.as_ref().map(|t| t.message.to_string());
                assert!(
                    toast.as_deref().is_some_and(|t| t.ends_with(LOCK_KEPT)),
                    "{toast:?}"
                );
            });
        }
    }
}

/// Code review of the L-71 fix, LOW-1: the shared 30 s of the limited waits starts when the
/// first of them starts, after the unlimited ones (here a closed vault's lock save that
/// takes 40 s on the test clock), so a task that has started still gets its 30 s; its
/// result arriving in time has its completion run.
#[gpui::test]
fn quit_starts_the_shared_limit_after_the_unlimited_waits(cx: &mut TestAppContext) {
    let save = Duration::from_secs(40);
    let (dir, other) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (state, path) = unlocked_with_an_edit(dir.path(), cx);
    let other_path = other_vault(other.path());
    state.update(cx, |s, cx| {
        s.fake_work_time = save; // vault A's lock save takes 40 s
        s.switch_vault(crate::state::ChooseIntent::Home, cx);
        s.fake_work_time = Duration::ZERO;
        s.open_vault(other_path, cx);
    });
    cx.run_until_parked();
    state.update(cx, |s, cx| s.unlock(secret(PW), cx));
    cx.run_until_parked();
    let start = cx.executor().now();
    state.update(cx, |s, cx| {
        assert!(!s.locked && !s.vault.as_ref().unwrap().is_dirty());
        // A task on the clean vault B, whose work has run and whose completion has not.
        s.recalibrate_kdf(secret(PW), cx);
        assert_eq!(s.quit_wait(), QuitWait::Unbounded, "A's lock save");
        s.start_background_for_tests();
        quit_log::take();
        s.quit(cx);
        assert!(s.background.is_empty() && s.busy.is_none());
    });
    let log = quit_log::take();
    let saved = start + save;
    assert_eq!(
        log,
        [
            Entry::LockSave(saved),
            Entry::Waited(Busy::Recalibrating, Some(saved + BACKGROUND_QUIT_WAIT)),
        ],
        "the 30 s count from the end of the unlimited wait"
    );
    assert!(titles_on_disk(&path).contains(&"Edited".to_owned()));
    // The completion ran (it put vault B back), then quit's lock locked it.
    state.read_with(cx, |s, _| {
        assert!(s.locked && s.vault.as_ref().is_some_and(|v| v.vault().is_none()));
    });
}

/// Code review LOW-2: a task that holds nothing unsaved and has not started is given up at
/// quit, never run on the quit thread: its work goes with the vault it holds, its busy state
/// and frozen view go, and nothing unlocked is left; the executor later finds no work.
#[gpui::test]
fn quit_gives_up_a_task_that_has_not_started_and_holds_nothing_unsaved(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, path) = unlocked_with_an_edit(dir.path(), cx);
    state.update(cx, |s, _| s.vault.as_mut().unwrap().save().unwrap());
    let before = std::fs::read(path.join("vault.bin")).unwrap();
    state.update(cx, |s, cx| {
        s.fake_work_time = SLOW;
        s.recalibrate_kdf(secret(PW), cx);
        assert_eq!(
            s.quit_wait(),
            QuitWait::Bounded(crate::state::lifecycle::BACKGROUND_QUIT_WAIT)
        );
        assert!(
            s.is_frozen(),
            "the frozen view while the task holds the vault"
        );
        quit_log::take();
        s.quit(cx);
        assert_eq!(quit_log::take(), [Entry::GaveUp(Busy::Recalibrating)]);
        assert!(s.background.is_empty() && s.busy.is_none());
        assert!(!s.has_snapshot(), "frozen view gone");
        assert!(s.vault.is_none() && s.unlocked_vault().is_none() && s.locked);
    });
    assert_eq!(
        std::fs::read(path.join("vault.bin")).unwrap(),
        before,
        "the work never ran"
    );
    cx.executor().advance_clock(SLOW);
    cx.run_until_parked();
    state.read_with(cx, |s, _| assert!(s.vault.is_none() && s.busy.is_none()));
    assert_eq!(std::fs::read(path.join("vault.bin")).unwrap(), before);
}

/// A listed task whose completion lists another, without end (a fake).
fn endless(s: &mut AppState) -> background::Pending {
    background::Pending {
        id: s.next_task_id(),
        busy: Busy::Exporting,
        unsaved: true,
        started: Box::new(|| false),
        finish: Box::new(|this, _, _, _| {
            let next = endless(this);
            this.background.push(next);
        }),
        start: Box::new(|| {}),
    }
}

/// Code review NOTE-4: quit finishes what completions list for `QUIT_ROUNDS` rounds; what is
/// still listed then is left (and logged), and quit returns.
#[gpui::test]
fn quit_stops_after_its_rounds(cx: &mut TestAppContext) {
    let state = cx.new(|_| AppState::new(Uuid::new_v4(), Vec::new(), false));
    state.update(cx, |s, cx| {
        let first = endless(s);
        s.background.push(first);
        quit_log::take();
        s.quit(cx);
        assert!(s.background.is_empty());
    });
    let log = quit_log::take();
    let ran = log
        .iter()
        .filter(|e| **e == Entry::RanHere(Busy::Exporting))
        .count();
    assert_eq!(ran, background::QUIT_ROUNDS);
    assert_eq!(log.last(), Some(&Entry::Left(Busy::Exporting)));
}
