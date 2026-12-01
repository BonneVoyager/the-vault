//! The choose card's Repair for a package whose `.lock` or `vault.bin` is not a regular
//! file (security review 2026-11-28 L-33, owner decision 2026-11-30), on real packages.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use gpui::{AppContext as _, KeyUpEvent, Keystroke, Modifiers, TestAppContext, VisualTestContext};
use gpui_component::Root;
use vault_core::{KdfParams, SecretString, Uuid};
use vault_sync::{NoopHooks, SyncedVault};

use super::*;
use crate::state::{REPAIRED_NO_VAULT, damaged_entry_message};
use crate::theme;

const READY: &str = "choose-repair ready";
const BUSY: &str = "choose-repair busy";

fn window(recent: Vec<PathBuf>, cx: &mut TestAppContext) -> (Entity<AppState>, VisualTestContext) {
    let (state, _, vcx) = window_with_view(recent, cx);
    (state, vcx)
}

fn window_with_view(
    recent: Vec<PathBuf>,
    cx: &mut TestAppContext,
) -> (Entity<AppState>, Entity<ChooseScreen>, VisualTestContext) {
    cx.update(gpui_component::init);
    let state = cx.new(|_| AppState::new(Uuid::new_v4(), recent, false));
    let mut view = None;
    let window = cx.add_window(|window, cx| {
        theme::apply(window, cx);
        let v = cx.new(|cx| ChooseScreen::new(state.clone(), window, cx));
        view = Some(v.clone());
        Root::new(v, window, cx)
    });
    let vcx = VisualTestContext::from_window(window.into(), cx);
    (state, view.unwrap(), vcx)
}

/// A real vault package `name` in `dir`.
fn package(dir: &Path, name: &str) -> PathBuf {
    let path = dir.join(name);
    SyncedVault::create(
        &path,
        &SecretString::new("pw".into()),
        KdfParams::for_tests(),
        Uuid::new_v4(),
        Arc::new(NoopHooks),
    )
    .unwrap();
    path
}

/// Replaces the package entry `name` with an empty directory of that name.
fn plant_dir(pkg: &Path, name: &str) {
    let entry = pkg.join(name);
    if entry.is_file() {
        std::fs::remove_file(&entry).unwrap();
    }
    std::fs::create_dir(&entry).unwrap();
}

fn open(state: &Entity<AppState>, path: &Path, vcx: &mut VisualTestContext) {
    let path = path.to_owned();
    state.update(vcx, |s, cx| s.open_vault(path, cx));
    vcx.run_until_parked();
}

fn error(state: &Entity<AppState>, vcx: &mut VisualTestContext) -> Option<String> {
    state.read_with(vcx, |s, _| s.error.as_ref().map(ToString::to_string))
}

fn toast(state: &Entity<AppState>, vcx: &mut VisualTestContext) -> Option<String> {
    state.read_with(vcx, |s, _| s.toast.as_ref().map(|t| t.message.to_string()))
}

fn click(key: &'static str, vcx: &mut VisualTestContext) {
    let b = vcx
        .debug_bounds(key)
        .unwrap_or_else(|| panic!("{key} not rendered"));
    vcx.simulate_click(b.center(), Modifiers::none());
    vcx.run_until_parked();
}

fn shown(key: &'static str, vcx: &mut VisualTestContext) -> bool {
    vcx.debug_bounds(key).is_some()
}

/// A directory named `.lock`: the card says so with a Repair link beside the message;
/// Repair moves it aside, toasts and opens the vault (unlock screen, message gone).
#[gpui::test]
fn repair_moves_a_broken_lock_aside_and_opens(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let pkg = package(dir.path(), "Home.vault");
    plant_dir(&pkg, ".lock");
    let (state, mut vcx) = window(Vec::new(), cx);
    open(&state, &pkg, &mut vcx);
    let message = damaged_entry_message(&pkg.join(".lock"));
    assert_eq!(
        message,
        "This vault package has a damaged entry (\u{201c}.lock\u{201d}) and cannot be opened yet."
    );
    assert_eq!(error(&state, &mut vcx).as_deref(), Some(message.as_str()));
    assert!(shown(READY, &mut vcx));
    // Inside the card, above the Open link.
    let link = vcx.debug_bounds(READY).unwrap();
    let create = vcx.debug_bounds("choose-open ready").unwrap();
    assert!(link.bottom() <= create.top());
    state.read_with(&vcx, |s, _| {
        let offer = s.open_repair_shown().expect("offer");
        assert_eq!(offer.package, pkg);
        assert_eq!(offer.open, pkg);
    });

    click(READY, &mut vcx);
    assert_eq!(
        toast(&state, &mut vcx).as_deref(),
        Some("Moved 1 item(s) aside; opening the vault.")
    );
    state.read_with(&vcx, |s, _| {
        assert_eq!(s.screen, Screen::Unlock, "the retry opened it");
        assert!(s.vault.is_some() && s.error.is_none());
        assert!(s.open_repair.is_none());
    });
    assert!(!shown(READY, &mut vcx));
    assert!(pkg.join(".lock").is_file() || !pkg.join(".lock").exists());
}

/// A directory named `vault.bin`: Repair moves it aside, the retry finds no vault file
/// and the card says what to do, with no second Repair.
#[gpui::test]
fn repair_of_a_vault_bin_folder_reports_the_missing_vault(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let pkg = package(dir.path(), "Home.vault");
    plant_dir(&pkg, "vault.bin");
    let (state, mut vcx) = window(Vec::new(), cx);
    open(&state, &pkg, &mut vcx);
    assert_eq!(
        error(&state, &mut vcx),
        Some(damaged_entry_message(&pkg.join("vault.bin")))
    );
    click(READY, &mut vcx);
    assert_eq!(
        toast(&state, &mut vcx).as_deref(),
        Some("Moved 1 item(s) aside; opening the vault.")
    );
    assert_eq!(error(&state, &mut vcx).as_deref(), Some(REPAIRED_NO_VAULT));
    assert_eq!(
        REPAIRED_NO_VAULT,
        "The damaged entry was moved aside, but this package has no vault file. Restore a \
         backup from ~/Library/Application Support/dev.vault.app/backups in Finder, or open \
         another vault."
    );
    assert!(!shown(READY, &mut vcx) && !shown(BUSY, &mut vcx));
    state.read_with(&vcx, |s, _| assert_eq!(s.screen, Screen::Choose));
}

/// Nothing left to move (the entry was fixed meanwhile): "Nothing to repair." and the
/// message and link stay. A failing repair toasts its reason, message and link stay.
#[gpui::test]
fn nothing_to_repair_and_a_failed_repair_keep_the_message(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let pkg = package(dir.path(), "Home.vault");
    plant_dir(&pkg, ".lock");
    let (state, mut vcx) = window(Vec::new(), cx);
    open(&state, &pkg, &mut vcx);
    let message = error(&state, &mut vcx);
    std::fs::remove_dir(pkg.join(".lock")).unwrap();
    click(READY, &mut vcx);
    assert_eq!(
        toast(&state, &mut vcx).as_deref(),
        Some("Nothing to repair.")
    );
    assert_eq!(error(&state, &mut vcx), message);
    assert!(shown(READY, &mut vcx));
    state.read_with(&vcx, |s, _| assert!(s.vault.is_none() && s.busy.is_none()));

    // The package went away: vault-sync refuses, the reason goes through `error_text`.
    std::fs::rename(&pkg, dir.path().join("Gone")).unwrap();
    click(READY, &mut vcx);
    let toast = toast(&state, &mut vcx).unwrap();
    assert!(
        toast.starts_with("Could not repair the vault package: "),
        "{toast}"
    );
    assert!(toast.len() > "Could not repair the vault package: ".len());
    assert_eq!(error(&state, &mut vcx), message);
    assert!(shown(READY, &mut vcx));
}

/// The link belongs to the two entries only: other open errors show none.
#[gpui::test]
fn no_repair_link_for_other_open_errors(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, mut vcx) = window(Vec::new(), cx);
    // A plain file, a package without vault.bin, a damaged vault file.
    let plain = dir.path().join("plain.vault");
    std::fs::write(&plain, b"x").unwrap();
    let empty = dir.path().join("Empty.vault");
    std::fs::create_dir(&empty).unwrap();
    let damaged = package(dir.path(), "Damaged.vault");
    std::fs::write(damaged.join("vault.bin"), b"not a vault").unwrap();
    for path in [plain, empty, damaged] {
        open(&state, &path, &mut vcx);
        assert!(error(&state, &mut vcx).is_some(), "{path:?}");
        assert!(!shown(READY, &mut vcx), "{path:?}");
        state.read_with(&vcx, |s, _| assert!(s.open_repair_shown().is_none()));
    }
}

/// Opening another vault clears the message and its link; so does Create.
#[gpui::test]
fn opening_another_vault_clears_the_link(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let broken = package(dir.path(), "Broken.vault");
    plant_dir(&broken, ".lock");
    let good = package(dir.path(), "Good.vault");
    let (state, mut vcx) = window(Vec::new(), cx);
    open(&state, &broken, &mut vcx);
    assert!(shown(READY, &mut vcx));
    open(&state, &good, &mut vcx);
    state.read_with(&vcx, |s, _| {
        assert!(s.open_repair.is_none() && s.error.is_none());
        assert_eq!(s.screen, Screen::Unlock);
    });
    assert!(!shown(READY, &mut vcx));

    // Create (which closes whatever was open) drops it as well.
    open(&state, &broken, &mut vcx);
    assert!(shown(READY, &mut vcx));
    let target = dir.path().join("New.vault");
    state.update(&mut vcx, |s, cx| {
        s.create_vault(target, SecretString::new("pw".into()), cx)
    });
    state.read_with(&vcx, |s, _| assert!(s.open_repair.is_none()));
    vcx.run_until_parked();
}

/// A recent row that fails the same way shows the same message and link on the card;
/// Enter on the focused link (a Tab stop) repairs and opens.
#[gpui::test]
fn recent_row_gets_the_link_and_enter_repairs(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let pkg = package(dir.path(), "Recent.vault");
    plant_dir(&pkg, ".lock");
    let (state, view, mut vcx) = window_with_view(vec![pkg.clone()], cx);
    vcx.run_until_parked();
    click("recent 0 openable", &mut vcx);
    assert_eq!(
        error(&state, &mut vcx),
        Some(damaged_entry_message(&pkg.join(".lock")))
    );
    assert!(shown(READY, &mut vcx));

    // Tab reaches the link, after the recent row and before Create.
    let focus = view.read_with(&vcx, |v, _| {
        (v.repair_focus.clone(), v.create_focus.clone())
    });
    let mut reached = false;
    for _ in 0..12 {
        vcx.update(|window, cx| window.focus_next(cx));
        vcx.run_until_parked();
        let (repair, create) =
            vcx.update(|window, _| (focus.0.is_focused(window), focus.1.is_focused(window)));
        assert!(!create, "Create before the Repair link");
        if repair {
            reached = true;
            break;
        }
    }
    assert!(reached, "the Repair link is a Tab stop");
    vcx.simulate_keystrokes("enter");
    vcx.simulate_event(KeyUpEvent {
        keystroke: Keystroke::parse("enter").unwrap(),
    });
    vcx.run_until_parked();
    assert_eq!(
        toast(&state, &mut vcx).as_deref(),
        Some("Moved 1 item(s) aside; opening the vault.")
    );
    state.read_with(&vcx, |s, _| {
        assert_eq!(s.screen, Screen::Unlock);
        assert_eq!(s.vault_path.as_deref(), Some(pkg.as_path()));
    });
}

/// While a vault opens or encryption calibrates the link is disabled: a click does
/// nothing. Idle again, it works.
#[gpui::test]
fn link_is_disabled_while_busy(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let pkg = package(dir.path(), "Home.vault");
    plant_dir(&pkg, ".lock");
    let (state, mut vcx) = window(Vec::new(), cx);
    open(&state, &pkg, &mut vcx);
    for busy in [Busy::Opening, Busy::Calibrating] {
        state.update(&mut vcx, |s, cx| {
            s.busy = Some(busy);
            cx.notify();
        });
        vcx.run_until_parked();
        assert!(!shown(READY, &mut vcx), "{busy:?}");
        click(BUSY, &mut vcx);
        assert!(toast(&state, &mut vcx).is_none(), "{busy:?}: nothing ran");
        assert!(pkg.join(".lock").is_dir(), "{busy:?}: nothing moved");
    }
    state.update(&mut vcx, |s, cx| {
        s.busy = None;
        cx.notify();
    });
    vcx.run_until_parked();
    click(READY, &mut vcx);
    assert_eq!(
        state.read_with(&vcx, |s, _| s.screen),
        Screen::Unlock,
        "idle: repaired and opened"
    );
}

/// While Repair runs the card shows "Repairing vault package…"; a second click does
/// nothing, and a close meanwhile drops the late result: no toast, no reopen, and the
/// entry is moved only once.
#[gpui::test]
fn in_flight_repair_shows_busy_ignores_a_second_click_and_drops_a_late_result(
    cx: &mut TestAppContext,
) {
    let dir = tempfile::tempdir().unwrap();
    let pkg = package(dir.path(), "Home.vault");
    plant_dir(&pkg, ".lock");
    let (state, mut vcx) = window(Vec::new(), cx);
    open(&state, &pkg, &mut vcx);
    let work = std::time::Duration::from_millis(200);
    state.update(&mut vcx, |s, cx| {
        s.fake_work_time = work;
        s.repair_open_package(cx);
        // Later tasks must not wait too.
        s.fake_work_time = std::time::Duration::ZERO;
    });
    vcx.run_until_parked();
    assert_eq!(
        state.read_with(&vcx, |s, _| s.busy),
        Some(Busy::RepairingPackage)
    );
    assert!(shown("choose-busy Repairing vault package…", &mut vcx));
    assert!(!shown("choose-busy Opening vault…", &mut vcx));
    assert!(!shown(READY, &mut vcx) && !shown(BUSY, &mut vcx));
    // A second request while it runs is refused.
    state.update(&mut vcx, |s, cx| s.repair_open_package(cx));
    // The user leaves (⌘O's close) before the result arrives.
    state.update(&mut vcx, |s, cx| s.close_vault(cx));
    assert!(state.read_with(&vcx, |s, _| s.open_repair.is_none()));
    // Nothing to repair again: the offer went with the close.
    state.update(&mut vcx, |s, cx| s.repair_open_package(cx));
    vcx.executor().advance_clock(work * 2);
    vcx.run_until_parked();
    state.read_with(&vcx, |s, _| {
        assert!(s.toast.is_none(), "late result dropped");
        assert_eq!(s.screen, Screen::Choose);
        assert!(s.vault.is_none() && s.error.is_none() && s.busy.is_none());
    });
    assert!(!shown("choose-busy Repairing vault package…", &mut vcx));
    let moved = std::fs::read_dir(&pkg)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with(".lock.quarantined-")
        })
        .count();
    assert_eq!(moved, 1, "repaired once");
}

/// A symlink named X.vault to the real package: the card shows the message and the
/// link, and Repair fixes the real package and opens it.
#[gpui::test]
fn symlinked_package_gets_a_working_repair(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let real = package(dir.path(), "Real.vault");
    plant_dir(&real, ".lock");
    let link = dir.path().join("X.vault");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let (state, mut vcx) = window(Vec::new(), cx);
    open(&state, &link, &mut vcx);
    let real_resolved = std::fs::canonicalize(&real).unwrap();
    assert_eq!(
        error(&state, &mut vcx),
        Some(damaged_entry_message(&real_resolved.join(".lock")))
    );
    assert!(shown(READY, &mut vcx));
    state.read_with(&vcx, |s, _| {
        let offer = s.open_repair_shown().unwrap();
        assert_eq!(offer.package, real_resolved);
        assert_eq!(offer.open, link);
    });
    click(READY, &mut vcx);
    assert_eq!(
        toast(&state, &mut vcx).as_deref(),
        Some("Moved 1 item(s) aside; opening the vault.")
    );
    state.read_with(&vcx, |s, _| {
        assert_eq!(s.screen, Screen::Unlock);
        assert!(s.vault.is_some());
    });
    assert!(!real.join(".lock").is_dir());
}

/// Another process holds the package's repair lock past the (shortened) lock timeout:
/// the toast keeps the friendly save-lock text; message and link stay.
#[gpui::test]
fn repair_lock_timeout_keeps_the_friendly_text(cx: &mut TestAppContext) {
    vault_sync::shorten_lock_timeout_for_tests(std::time::Duration::from_millis(200));
    let dir = tempfile::tempdir().unwrap();
    let pkg = package(dir.path(), "Home.vault");
    plant_dir(&pkg, ".lock");
    let (state, mut vcx) = window(Vec::new(), cx);
    open(&state, &pkg, &mut vcx);
    let message = error(&state, &mut vcx);
    let held = std::fs::File::open(&pkg).unwrap();
    held.lock().unwrap();
    click(READY, &mut vcx);
    assert_eq!(
        toast(&state, &mut vcx).as_deref(),
        Some("Another process is writing this vault. Try again in a moment.")
    );
    assert_eq!(error(&state, &mut vcx), message);
    assert!(shown(READY, &mut vcx));
    assert!(pkg.join(".lock").is_dir(), "nothing moved");
    held.unlock().unwrap();
}
