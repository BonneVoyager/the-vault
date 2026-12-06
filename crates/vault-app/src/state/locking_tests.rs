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
        assert!(s.lock_task.is_some(), "quit finishes this task");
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
        assert!(s.busy.is_none() && s.lock_task.is_none());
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
