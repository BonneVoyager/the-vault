//! Headless render tests for the frozen view (owner report 2026-12-04, `state/frozen.rs`):
//! while a task holds the vault the list rows, selection, detail and item windows stay
//! drawn, the selection cannot move, writes are refused, the shown item's read-only
//! actions work from the snapshot, and the view is live again (snapshot gone) after
//! success, failure, cancel and a vault close. Idle auto-lock and any lock still blank.

use std::time::{Duration, Instant};

use gpui::{AnyWindowHandle, Context, Entity, TestAppContext, VisualTestContext};
use vault_core::Uuid;
use vault_sync::AttachmentState;

use super::guard_tests::{PW, open, secret};
use crate::actions::{DeleteItem, EditItem, NewItem, RecoverItem, ToggleFavorite};
use crate::clipboard::fake::FakePasteboard;
use crate::screens::item_window::open_item_window;
use crate::state::{AppState, Busy, CopyTarget, FakeStore, Filter, Screen};

/// How long each task's work waits on the fake clock.
const WORK: Duration = Duration::from_secs(2);

type Step = fn(&mut AppState, &mut Context<AppState>);

fn shown(key: &'static str, vcx: &mut VisualTestContext) -> bool {
    vcx.debug_bounds(key).is_some()
}

fn row_key(ix: usize) -> &'static str {
    Box::leak(format!("item-row {ix}").into_boxed_str())
}

/// Both item rows drawn (group headers sit between them).
fn rows_shown(state: &Entity<AppState>, ids: [Uuid; 2], vcx: &mut VisualTestContext) -> bool {
    let rows: Vec<usize> = state.read_with(vcx, |s, _| {
        ids.iter().filter_map(|id| s.listing.row_of(*id)).collect()
    });
    rows.len() == 2 && rows.into_iter().all(|ix| shown(row_key(ix), vcx))
}

/// Two frames: the item list lays out its rows on the frame after a reset.
fn redraw(vcx: &mut VisualTestContext) {
    for _ in 0..2 {
        vcx.update(|w, _| w.refresh());
        vcx.run_until_parked();
    }
}

/// Starts `task` with its work held on the fake clock.
fn start(state: &Entity<AppState>, vcx: &mut VisualTestContext, task: Step) {
    state.update(vcx, |s, cx| {
        s.fake_work_time = WORK;
        task(s, cx);
        s.fake_work_time = Duration::ZERO;
    });
    redraw(vcx);
}

fn finish(vcx: &mut VisualTestContext) {
    vcx.executor().advance_clock(WORK);
    vcx.run_until_parked();
    redraw(vcx);
}

/// What the owner saw blank: rows, selection, detail, counts; Beta's item window too.
fn assert_still_drawn(
    state: &Entity<AppState>,
    ids: [Uuid; 2],
    item_window: AnyWindowHandle,
    vcx: &mut VisualTestContext,
    what: &str,
) {
    assert!(rows_shown(state, ids, vcx), "{what}: rows");
    assert!(shown("detail-title Alpha", vcx), "{what}: detail");
    state.read_with(vcx, |s, _| {
        assert_eq!(s.counts.all, 2, "{what}: counts");
        assert_eq!(s.listing.items.len(), 2, "{what}: listing");
        assert_eq!(s.selection, Some(ids[0]), "{what}: selection");
        assert_eq!(s.shown_item().map(|i| i.title.as_str()), Some("Alpha"));
    });
    let mut item = VisualTestContext::from_window(item_window, vcx);
    item.update(|w, _| w.refresh());
    item.run_until_parked();
    assert!(
        item.debug_bounds("detail-title Beta").is_some(),
        "{what}: item window"
    );
}

/// During the task: frozen and drawn; the selection cannot move (calls, arrows, a sidebar
/// filter, a row click); mutating actions are refused; copy and Open in browser work.
fn assert_frozen(
    state: &Entity<AppState>,
    ids: [Uuid; 2],
    item_window: AnyWindowHandle,
    board: &FakePasteboard,
    vcx: &mut VisualTestContext,
    what: &str,
) {
    state.read_with(vcx, |s, _| {
        assert!(s.busy.is_some() && s.vault.is_none(), "{what}: in the task");
        assert!(s.is_frozen() && s.has_snapshot(), "{what}: frozen");
        // Only the shown item (and item windows) in full: Beta's window holds Beta.
        assert!(s.shown(ids[1]).is_some(), "{what}: item window copy");
    });
    assert_still_drawn(state, ids, item_window, vcx, what);
    let beta_row = state.read_with(vcx, |s, _| s.listing.row_of(ids[1]).unwrap());
    let at = vcx.debug_bounds(row_key(beta_row)).unwrap().center();
    vcx.simulate_click(at, gpui::Modifiers::none());
    vcx.dispatch_action(DeleteItem);
    vcx.dispatch_action(RecoverItem);
    vcx.dispatch_action(ToggleFavorite);
    vcx.dispatch_action(EditItem);
    vcx.dispatch_action(NewItem);
    vcx.run_until_parked();
    state.update(vcx, |s, cx| {
        s.select(ids[1], cx);
        s.select_offset(1, cx);
        s.set_filter(Filter::Favorites, cx);
        assert_eq!(s.selection, Some(ids[0]), "{what}: selection refused");
        assert_eq!(s.filter, Filter::All, "{what}: filter refused");
        assert!(!s.is_editing(), "{what}: Edit / New refused");
        assert!(s.delete_confirm.is_none(), "{what}: ⌘⌫ refused");
        assert!(s.template_picker.is_none(), "{what}: ⌘N refused");
        s.copy(CopyTarget::Password, cx);
        s.open_url(None, cx);
    });
    assert_eq!(
        board.contents().as_deref(),
        Some("Alpha-secret"),
        "{what}: copy"
    );
    assert_eq!(
        vcx.opened_url().as_deref(),
        Some("https://alpha.example/"),
        "{what}: Open in browser"
    );
    board.set("");
}

/// After the task: live, the snapshot gone, writes and selection work again.
fn assert_live(
    state: &Entity<AppState>,
    ids: [Uuid; 2],
    item_window: AnyWindowHandle,
    vcx: &mut VisualTestContext,
    what: &str,
) {
    state.read_with(vcx, |s, _| {
        assert!(s.busy.is_none() && s.vault.is_some(), "{what}: back");
        assert!(!s.is_frozen() && !s.locked, "{what}: live");
        assert!(!s.has_snapshot(), "{what}: snapshot dropped");
        let alpha = s.selected_item().unwrap();
        assert!(!alpha.favorite, "{what}: the favourite toggle was refused");
    });
    assert_still_drawn(state, ids, item_window, vcx, what);
    state.update(vcx, |s, cx| {
        s.begin_edit(cx);
        assert!(s.is_editing(), "{what}: editable again");
        s.cancel_edit(cx);
        s.select(ids[1], cx);
        assert_eq!(s.selection, Some(ids[1]), "{what}: selectable again");
        s.select(ids[0], cx);
    });
}

fn nothing(_: &mut AppState, _: &mut Context<AppState>) {}

fn first_attachment(s: &AppState) -> Uuid {
    let alpha = s.selected_item().unwrap();
    alpha.attachments[0].id
}

/// Every task that moves the vault (Settings ▸ Security, Touch ID, Use this vault on this
/// Mac, the key-mismatch re-entry, restore, attachment add, reading a not-downloaded
/// attachment): drawn throughout, live after (success, failure, cancel).
#[gpui::test]
fn tasks_keep_the_window_drawn(cx: &mut TestAppContext) {
    let tasks: [(&str, Step, Step); 12] = [
        ("change password", nothing, |s, cx| {
            s.change_master_password(secret(PW), secret("new pw 1"), secret("new pw 1"), cx)
        }),
        (
            "change password, wrong current (failure)",
            nothing,
            |s, cx| s.change_master_password(secret("wrong"), secret("x2"), secret("x2"), cx),
        ),
        ("change password and replace the key", nothing, |s, cx| {
            s.set_replace_key(true, cx);
            s.change_master_password(secret(PW), secret("new pw 2"), secret("new pw 2"), cx)
        }),
        ("replace the key, cancelled", nothing, |s, cx| {
            s.security.cancel_at = Some(0);
            s.set_replace_key(true, cx);
            s.change_master_password(secret(PW), secret("new pw 3"), secret("new pw 3"), cx)
        }),
        ("re-calibrate", nothing, |s, cx| {
            s.security.calibration_target = Duration::ZERO;
            s.recalibrate_kdf(secret(PW), cx)
        }),
        ("rotate key", nothing, |s, cx| s.rotate_key(secret(PW), cx)),
        (
            "enable Touch ID",
            |s, _| {
                s.touch.available = true;
                s.unlocked_with_password_at = Some(Instant::now());
            },
            |s, cx| s.enable_touch_id(cx),
        ),
        (
            "use this vault on this Mac",
            |s, cx| {
                let id = s.vault_id.unwrap();
                let other = crate::state::LocalSession {
                    tag: crate::state::LocalTag([0x5a; 32]),
                    epoch: 2,
                };
                s.settings.stale_vaults.insert(
                    id,
                    crate::state::Tagged::new(other, crate::state::StaleMark {}),
                );
                s.request_use_this_vault(cx);
                s.confirm_use_old_file(cx);
                s.settings_open = false;
            },
            |s, cx| s.use_this_vault(secret(PW), cx),
        ),
        (
            "key-mismatch re-entry",
            |s, _| s.sync.key_mismatch = true,
            |s, cx| s.resolve_key_mismatch(secret(PW), cx),
        ),
        ("restore", nothing, |s, cx| {
            let backup = s.sync.backups[0].path.clone();
            s.request_restore(backup, cx);
            s.confirm_restore(cx);
            s.restore_backup(secret(PW), cx);
        }),
        ("attachment add", nothing, |s, cx| {
            let file = std::env::temp_dir().join(format!("vault-frozen-{}.txt", Uuid::new_v4()));
            std::fs::write(&file, b"x").unwrap();
            s.add_attachment_files(vec![file], cx);
        }),
        (
            "reading a not-downloaded attachment",
            |s, _| {
                let store = FakeStore::new();
                store.set_state(first_attachment(s), AttachmentState::NotDownloaded);
                s.set_attachment_store(store);
            },
            |s, cx| {
                let id = first_attachment(s);
                s.toggle_attachment_preview(id, cx);
            },
        ),
    ];
    for (what, prep, task) in tasks {
        let dir = tempfile::tempdir().unwrap();
        let (state, ids, board, mut vcx) = open(dir.path(), true, cx);
        state.update(&mut vcx, prep);
        let item_window = vcx.update(|_, cx| open_item_window(state.clone(), ids[1], cx).unwrap());
        redraw(&mut vcx);
        assert_still_drawn(&state, ids, item_window, &mut vcx, "before");
        start(&state, &mut vcx, task);
        assert_frozen(&state, ids, item_window, &board, &mut vcx, what);
        finish(&mut vcx);
        assert_live(&state, ids, item_window, &mut vcx, what);
        if what == "enable Touch ID" {
            state.update(&mut vcx, |s, _| assert!(s.touch_enabled(), "{:?}", s.toast));
            // Turning it off is a task of the same shape.
            start(&state, &mut vcx, |s, cx| s.disable_touch_id(secret(PW), cx));
            assert_frozen(
                &state,
                ids,
                item_window,
                &board,
                &mut vcx,
                "disable Touch ID",
            );
            finish(&mut vcx);
            assert_live(&state, ids, item_window, &mut vcx, "disable Touch ID");
        }
        vcx.update(|w, _| w.remove_window());
    }
}

/// An image icon chosen in edit mode: the list stays drawn and the editor keeps going;
/// the snapshot goes when the image is in.
#[gpui::test]
fn image_icon_add_keeps_the_list_drawn(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, ids, _, mut vcx) = open(dir.path(), false, cx);
    let file = dir.path().join("icon.png");
    std::fs::write(
        &file,
        crate::icon_image::test_images::png(64, 32, [1, 2, 3, 255]),
    )
    .unwrap();
    state.update(&mut vcx, |s, cx| {
        s.set_attachment_store(FakeStore::new());
        s.begin_edit(cx);
        s.fake_work_time = WORK;
        s.set_icon_image_file(file, cx);
        s.fake_work_time = Duration::ZERO;
    });
    redraw(&mut vcx);
    state.update(&mut vcx, |s, cx| {
        assert!(s.is_frozen() && s.has_snapshot());
        s.select(ids[1], cx);
        assert_eq!(s.selection, Some(ids[0]), "selection refused");
    });
    assert!(rows_shown(&state, ids, &mut vcx));
    finish(&mut vcx);
    state.read_with(&vcx, |s, _| {
        assert!(!s.is_frozen() && !s.has_snapshot() && s.vault.is_some());
        let b = s.edit_buffer().expect("still editing");
        assert_eq!(b.icon_added.len(), 1, "image in");
    });
}

/// A lock mid-task blanks and locks at once, as before; the snapshot and a reveal made
/// from it go with it, and the task's return keeps the vault locked.
#[gpui::test]
fn lock_during_a_task_still_blanks(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, ids, _, mut vcx) = open(dir.path(), false, cx);
    start(&state, &mut vcx, |s, cx| {
        s.change_master_password(secret(PW), secret("new pw"), secret("new pw"), cx)
    });
    state.update(&mut vcx, |s, cx| {
        assert_eq!(s.busy, Some(Busy::ChangingPassword));
        // Reveal works from the snapshot (it needs no vault)...
        s.toggle_reveal_password(cx);
        assert_eq!(s.revealed.len(), 1);
        s.lock(cx);
    });
    assert_blank_and_dropped(&state, ids, &mut vcx);
    finish(&mut vcx);
    state.read_with(&vcx, |s, _| {
        assert!(s.locked && s.vault.is_some() && !s.has_snapshot());
        assert_eq!(s.screen, Screen::Unlock);
    });
}

/// Locked: no row, no detail, no snapshot, no reveal.
fn assert_blank_and_dropped(state: &Entity<AppState>, ids: [Uuid; 2], vcx: &mut VisualTestContext) {
    redraw(vcx);
    let any_row = (0..4).any(|ix| shown(row_key(ix), vcx));
    assert!(!any_row && !shown("detail-title Alpha", vcx), "blank");
    state.read_with(vcx, |s, _| {
        assert!(s.locked && !s.has_snapshot(), "locked, snapshot dropped");
        assert!(s.revealed.is_empty(), "no reveal survives");
        assert!(s.shown(ids[0]).is_none() && s.shown_row(ids[1]).is_none());
    });
}

/// Idle auto-lock stays in force while frozen (review 2026-12-03): the idle limit passing
/// during a task locks at once, whether noticed by the tick or after a sleep.
#[gpui::test]
fn idle_auto_lock_applies_while_frozen(cx: &mut TestAppContext) {
    for slept in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let (state, ids, _, mut vcx) = open(dir.path(), false, cx);
        start(&state, &mut vcx, |s, cx| s.rotate_key(secret(PW), cx));
        state.update(&mut vcx, |s, cx| {
            s.settings.auto_lock_minutes = Some(1);
            s.settings.lock_on_sleep = false;
            s.toggle_reveal_password(cx);
            assert!(s.is_frozen());
            if slept {
                s.clock.sleep(Duration::from_secs(2 * 60));
                s.tick(0.0, cx);
            } else {
                let now = s.clock.now();
                s.idle.idle_for(now, Duration::from_secs(120));
                s.tick(61.0, cx);
            }
        });
        assert_blank_and_dropped(&state, ids, &mut vcx);
        finish(&mut vcx);
        state.read_with(&vcx, |s, _| {
            assert!(s.locked && !s.has_snapshot(), "slept {slept}");
        });
    }
}

/// A vault close during a task (the `Closed` outcome): the snapshot goes with the close
/// and the task's return leaves none behind.
#[gpui::test]
fn closing_the_vault_during_a_task_drops_the_snapshot(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _, _, mut vcx) = open(dir.path(), false, cx);
    start(&state, &mut vcx, |s, cx| {
        s.change_master_password(secret(PW), secret("new pw"), secret("new pw"), cx)
    });
    state.update(&mut vcx, |s, cx| {
        assert!(s.has_snapshot());
        s.close_vault(cx);
        assert!(!s.has_snapshot(), "dropped by the close");
    });
    finish(&mut vcx);
    state.read_with(&vcx, |s, _| {
        assert!(!s.has_snapshot() && s.vault.is_none());
        assert_eq!(s.screen, Screen::Choose);
    });
}

/// A search typed while frozen keeps the rows; the listing catches up when the vault
/// returns.
#[gpui::test]
fn a_search_while_frozen_applies_on_return(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, ids, _, mut vcx) = open(dir.path(), false, cx);
    start(&state, &mut vcx, |s, cx| s.rotate_key(secret(PW), cx));
    state.update(&mut vcx, |s, cx| s.set_query("Beta".into(), cx));
    redraw(&mut vcx);
    assert!(rows_shown(&state, ids, &mut vcx), "rows kept");
    finish(&mut vcx);
    state.read_with(&vcx, |s, _| {
        assert_eq!(s.listing.items.len(), 1);
        assert_eq!(s.shown_item().map(|i| i.title.as_str()), Some("Beta"));
    });
}

/// The snapshot holds the shown item in full and only a row stub of the others: no
/// password, no history, no attachments of an item that is not on screen in full.
#[gpui::test]
fn other_rows_hold_only_what_the_row_draws(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, ids, _, mut vcx) = open(dir.path(), false, cx);
    start(&state, &mut vcx, |s, cx| s.rotate_key(secret(PW), cx));
    state.read_with(&vcx, |s, _| {
        assert!(s.shown(ids[1]).is_none(), "Beta is not held in full");
        let beta = s.shown_row(ids[1]).expect("Beta's row");
        assert_eq!(beta.title, "Beta");
        assert!(beta.fields.is_empty(), "Beta's row draws no subtitle here");
        assert!(beta.history.is_empty() && beta.attachments.is_empty());
        let alpha = s.shown(ids[0]).expect("Alpha in full");
        assert_eq!(alpha.fields.len(), 2);
    });
    finish(&mut vcx);
}
