//! Headless render tests for the confirm guard's look in the main window (I-21, owner
//! decision 2026-12-04): "Delete …?", "Delete permanently?", "Discard changes?" and the
//! attachment's "Remove?" draw their confirm button disabled for 500 ms, then red.
//! `open` is shared with `frozen_tests`.

use std::sync::Arc;

use gpui::{AppContext as _, Entity, TestAppContext, VisualTestContext};
use gpui_component::Root;
use vault_core::{Field, FieldKind, Item, KdfParams, SecretString, Uuid};
use vault_sync::{NoopHooks, SyncedVault};

use super::MainScreen;
use crate::actions;
use crate::clipboard::fake::FakePasteboard;
use crate::state::{AppState, CONFIRM_GUARD, Filter};
use crate::ui;

pub(super) const PW: &str = "pw";

pub(super) fn secret(s: &str) -> SecretString {
    SecretString::new(s.to_owned())
}

/// The main screen over the logins "Alpha" (selected) and "Beta", with one backup on this
/// Mac; `attachment` puts a real 4-byte attachment on Alpha. A fake pasteboard in place.
pub(super) fn open(
    dir: &std::path::Path,
    attachment: bool,
    cx: &mut TestAppContext,
) -> (
    Entity<AppState>,
    [Uuid; 2],
    FakePasteboard,
    VisualTestContext,
) {
    let mut vault = SyncedVault::create(
        &dir.join("t.vault"),
        &secret(PW),
        KdfParams::for_tests(),
        Uuid::new_v4(),
        Arc::new(NoopHooks),
    )
    .unwrap();
    let ids = vault
        .edit(|v| {
            let d = v.device_id();
            ["Alpha", "Beta"].map(|title| {
                let mut item = Item::new(title, d, 1);
                item.fields.push(Field::new(
                    "password",
                    FieldKind::Password,
                    secret(&format!("{title}-secret")),
                    1,
                ));
                item.fields.push(Field::new(
                    "website",
                    FieldKind::Url,
                    secret(&format!("https://{}.example/", title.to_lowercase())),
                    1,
                ));
                v.insert(item, 1)
            })
        })
        .unwrap();
    if attachment {
        vault
            .add_attachment(ids[0], "a.txt", b"abcd".as_slice(), 4, 2)
            .unwrap();
    }
    vault.save().unwrap();
    crate::state::test_backups_root(&mut vault);
    vault.backup_now().unwrap();
    let state = cx.new(|_| AppState::new(Uuid::new_v4(), Vec::new(), false));
    cx.update(|cx| {
        gpui_component::init(cx);
        actions::bind_keys(cx);
        actions::register(&state, cx);
    });
    state.update(cx, |s, cx| {
        s.install_unlocked_for_tests(vault);
        s.refresh_backups();
        s.select(ids[0], cx);
    });
    let mut main = None;
    let window = cx.add_window(|window, cx| {
        crate::theme::apply(window, cx);
        let view = cx.new(|cx| MainScreen::new(state.clone(), None, window, cx));
        main = Some(view.clone());
        Root::new(view, window, cx)
    });
    let mut vcx = VisualTestContext::from_window(window.into(), cx);
    let main = main.unwrap();
    vcx.update(|window, cx| main.update(cx, |m, cx| m.appear(window, cx)));
    // The list syncs its rows when the state notifies (as an unlock does in the app).
    state.update(&mut vcx, |_, cx| cx.notify());
    let board = FakePasteboard::default();
    vcx.update(|_, cx| state.update(cx, |s, _| s.set_pasteboard(Box::new(board.clone()))));
    vcx.run_until_parked();
    (state, ids, board, vcx)
}

fn guard_on(state: &Entity<AppState>, vcx: &mut VisualTestContext) {
    state.update(vcx, |s, _| s.confirm_guard = CONFIRM_GUARD);
}

#[gpui::test]
fn delete_confirm_is_drawn_disabled_during_the_guard(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, ids, _, mut vcx) = open(dir.path(), false, cx);
    guard_on(&state, &mut vcx);
    state.update(&mut vcx, |s, cx| s.request_delete(cx));
    ui::check_guarded_confirm("delete-confirm", &mut vcx, |vcx| {
        state.read_with(vcx, |s, _| {
            s.unlocked_vault()
                .unwrap()
                .get(ids[0])
                .unwrap()
                .is_deleted()
        })
    });
}

/// Recently Deleted's "Delete permanently?" is the same banner.
#[gpui::test]
fn purge_confirm_is_drawn_disabled_during_the_guard(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, ids, _, mut vcx) = open(dir.path(), false, cx);
    state.update(&mut vcx, |s, cx| {
        s.request_delete(cx);
        s.confirm_delete(cx);
        s.set_filter(Filter::RecentlyDeleted, cx);
        s.select(ids[0], cx);
    });
    guard_on(&state, &mut vcx);
    state.update(&mut vcx, |s, cx| s.request_delete(cx));
    ui::check_guarded_confirm("delete-confirm", &mut vcx, |vcx| {
        state.read_with(vcx, |s, _| s.counts.deleted == 0)
    });
}

#[gpui::test]
fn discard_confirm_is_drawn_disabled_during_the_guard(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, ids, _, mut vcx) = open(dir.path(), false, cx);
    guard_on(&state, &mut vcx);
    state.update(&mut vcx, |s, cx| {
        s.begin_edit(cx);
        s.set_edit_title("Changed".into(), cx);
        s.select(ids[1], cx);
        assert!(s.discard_prompt.is_some());
    });
    ui::check_guarded_confirm("discard-confirm", &mut vcx, |vcx| {
        state.read_with(vcx, |s, _| s.discard_prompt.is_none() && !s.is_editing())
    });
}

#[gpui::test]
fn attachment_remove_is_drawn_disabled_during_the_guard(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, ids, _, mut vcx) = open(dir.path(), true, cx);
    let count = |vcx: &mut VisualTestContext| {
        state.read_with(vcx, |s, _| {
            let item = s.unlocked_vault().unwrap().get(ids[0]).unwrap();
            item.attachments.len()
        })
    };
    let id = state.read_with(&vcx, |s, _| {
        s.unlocked_vault().unwrap().get(ids[0]).unwrap().attachments[0].id
    });
    guard_on(&state, &mut vcx);
    state.update(&mut vcx, |s, cx| {
        s.begin_edit(cx);
        s.request_remove_attachment(id, cx);
    });
    ui::check_guarded_confirm("attachment-remove-ok", &mut vcx, |vcx| count(vcx) == 0);
}

/// While a task holds the vault every guarded confirm keeps its disabled look and
/// refuses (one rule in `confirm_settled`), and the triggers open none: here "Discard
/// changes?" left open in edit mode while an attachment add runs.
#[gpui::test]
fn guarded_confirms_stay_disabled_while_frozen(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, ids, _, mut vcx) = open(dir.path(), true, cx);
    let file = dir.path().join("b.txt");
    std::fs::write(&file, b"y").unwrap();
    let attachment = state.update(&mut vcx, |s, cx| {
        let id = s.unlocked_vault().unwrap().get(ids[0]).unwrap().attachments[0].id;
        s.begin_edit(cx);
        s.set_edit_title("Changed".into(), cx);
        s.select(ids[1], cx);
        assert!(s.discard_prompt.is_some() && s.confirm_settled(cx));
        s.fake_work_time = std::time::Duration::from_secs(2);
        s.add_attachment_files(vec![file], cx);
        s.fake_work_time = std::time::Duration::ZERO;
        id
    });
    vcx.run_until_parked();
    state.update(&mut vcx, |s, cx| {
        assert!(s.is_frozen());
        assert!(!s.confirm_settled(cx), "disabled look while frozen");
        s.discard_changes(cx);
        assert!(s.discard_prompt.is_some() && s.is_editing(), "refused");
        s.request_remove_attachment(attachment, cx);
        s.request_delete(cx);
        assert!(s.attachments.remove_confirm.is_none() && s.delete_confirm.is_none());
    });
    vcx.executor()
        .advance_clock(std::time::Duration::from_secs(2));
    vcx.run_until_parked();
    state.update(&mut vcx, |s, cx| {
        assert!(!s.is_frozen() && s.confirm_settled(cx));
        s.discard_changes(cx);
        assert!(s.discard_prompt.is_none(), "acts once the vault is back");
    });
}
