//! Headless render tests for the edit form's "deleted on another device" notice (owner
//! report 2026-12-04, `state/deleted_edit.rs`): exact text at the top of the form, no
//! per-field "changed remotely" badges while it shows, gone after Save; an item window on
//! the same item closes with the delete while the main window keeps the edit.

use gpui::{Entity, TestAppContext, VisualTestContext};
use vault_core::{MergeReport, UnlockedVault, VaultError};
use vault_sync::{Freshness, MergeEvent, SyncEvent};

use super::guard_tests::open;
use crate::screens::item_window::open_item_window;
use crate::state::{AppState, DeletedElsewhere, Filter};
use crate::text;

fn shown(key: String, vcx: &mut VisualTestContext) -> bool {
    vcx.debug_bounds(Box::leak(key.into_boxed_str())).is_some()
}

fn redraw(vcx: &mut VisualTestContext) {
    for _ in 0..2 {
        vcx.update(|w, _| w.refresh());
        vcx.run_until_parked();
    }
}

/// Another device's change, merged here.
fn remote(
    state: &Entity<AppState>,
    vcx: &mut VisualTestContext,
    f: impl FnOnce(&mut UnlockedVault, u64) -> Result<(), VaultError>,
) {
    state.update(vcx, |s, cx| {
        let now = text::now_millis();
        s.vault
            .as_mut()
            .unwrap()
            .edit(|v| f(v, now))
            .unwrap()
            .unwrap();
        s.handle_sync_event(
            SyncEvent::Merged(MergeEvent {
                report: MergeReport::default(),
                peer: Freshness {
                    max_item_modified_at: None,
                    slots_modified_at: None,
                    item_count: 0,
                },
            }),
            cx,
        );
    });
    redraw(vcx);
}

fn notice(kind: DeletedElsewhere) -> String {
    format!("deleted-notice {}", kind.notice())
}

#[gpui::test]
fn notice_replaces_the_remote_badges_and_goes_after_save(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, [alpha, _], _, mut vcx) = open(dir.path(), false, cx);
    state.update(&mut vcx, |s, cx| {
        s.begin_edit(cx);
        s.set_edit_title("Alpha 2".into(), cx);
    });
    remote(&state, &mut vcx, |v, now| {
        v.update(alpha, now, |it| it.title = "Alpha remote".into())
    });
    assert!(shown("remote-badge".into(), &mut vcx), "title badge first");
    assert!(!shown(notice(DeletedElsewhere::Trashed), &mut vcx));

    remote(&state, &mut vcx, |v, now| v.delete(alpha, now));
    assert!(
        shown(notice(DeletedElsewhere::Trashed), &mut vcx),
        "the notice"
    );
    assert!(!shown("remote-badge".into(), &mut vcx), "only the notice");
    assert!(
        shown("editor-title".into(), &mut vcx),
        "the form stays open"
    );

    state.update(&mut vcx, |s, cx| s.save_edit(cx));
    redraw(&mut vcx);
    assert!(!shown(notice(DeletedElsewhere::Trashed), &mut vcx));
    assert!(
        shown("detail-title Alpha 2".into(), &mut vcx),
        "shown, live"
    );
    state.read_with(&vcx, |s, _| {
        assert_eq!((s.selection, s.filter.clone()), (Some(alpha), Filter::All));
    });
}

#[gpui::test]
fn purged_notice_text(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, [alpha, _], _, mut vcx) = open(dir.path(), false, cx);
    state.update(&mut vcx, |s, cx| s.begin_edit(cx));
    remote(&state, &mut vcx, |v, now| {
        v.delete(alpha, now)?;
        v.delete_permanently(alpha, now + 1)
    });
    assert!(shown(notice(DeletedElsewhere::Purged), &mut vcx));
    assert!(!shown(notice(DeletedElsewhere::Trashed), &mut vcx));
}

/// Purged elsewhere: Save drops the password history, so the form keeps it visible but
/// offers no per-entry remove or "Clear history".
#[gpui::test]
fn purged_history_has_no_remove_controls(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, [alpha, _], _, mut vcx) = open(dir.path(), false, cx);
    remote(&state, &mut vcx, |v, now| {
        v.set_field_named(alpha, "password", super::guard_tests::secret("newer"), now)
    });
    state.update(&mut vcx, |s, cx| {
        s.begin_edit(cx);
        s.toggle_history(cx);
    });
    redraw(&mut vcx);
    assert!(
        shown("history-clear".into(), &mut vcx),
        "live: clear offered"
    );
    assert!(shown("history-remove 0".into(), &mut vcx));
    remote(&state, &mut vcx, |v, now| {
        v.delete(alpha, now)?;
        v.delete_permanently(alpha, now + 1)
    });
    assert!(shown(notice(DeletedElsewhere::Purged), &mut vcx));
    assert!(shown("history-toggle".into(), &mut vcx), "still visible");
    assert!(!shown("history-clear".into(), &mut vcx), "no Clear history");
    assert!(
        !shown("history-remove 0".into(), &mut vcx),
        "no per-entry remove"
    );
}

/// The same item in an item window and in the main editor: the delete closes the item
/// window (as any delete does), the main window keeps the edit and Save brings it back.
#[gpui::test]
fn item_window_closes_and_the_main_edit_survives(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, [alpha, _], _, mut vcx) = open(dir.path(), false, cx);
    vcx.update(|_, cx| open_item_window(state.clone(), alpha, cx).unwrap());
    redraw(&mut vcx);
    state.update(&mut vcx, |s, cx| {
        assert_eq!(s.item_windows.len(), 1);
        s.begin_edit(cx);
        s.set_edit_title("Alpha 2".into(), cx);
    });
    remote(&state, &mut vcx, |v, now| v.delete(alpha, now));
    state.update(&mut vcx, |s, cx| {
        assert!(s.item_window(alpha, cx).is_none(), "item window closed");
        assert!(s.is_editing());
    });
    assert!(shown(notice(DeletedElsewhere::Trashed), &mut vcx));
    state.update(&mut vcx, |s, cx| {
        s.save_edit(cx);
        let item = s.unlocked_vault().unwrap().get(alpha).unwrap();
        assert!(!item.is_deleted());
        assert_eq!(item.title, "Alpha 2");
        assert_eq!(s.selection, Some(alpha));
    });
}
