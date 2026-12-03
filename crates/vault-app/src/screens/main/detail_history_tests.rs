//! Password history entries in the main detail: "Copy previous password" hands the
//! pasteboard exactly the entry's value, and each entry has its own reveal toggle that
//! hold-⌥ overrides while held (05 §2.3).

use vault_core::merge::merge_items;
use vault_macos::ChangeCount;

use super::*;
use crate::clipboard::Pasteboard;

fn entry(value: &str, replaced_at: u64) -> HistoryEntry {
    HistoryEntry {
        value: SecretString::new(value.into()),
        replaced_at,
        // As a 1PUX import writes them: no field id.
        field_id: None,
    }
}

/// History as a 1PUX import stores it (`time` in whole seconds, so two changes in one
/// second share a stamp), newest first, ties by value (core's normal order).
fn imported() -> Vec<HistoryEntry> {
    vec![
        entry("h0", 3000),
        entry("h1", 2000),
        entry("h2", 2000),
        entry("h3", 1000),
    ]
}

/// One login with [`imported`] history, selected, history open, a fake pasteboard.
fn open_history(
    dir: &std::path::Path,
    cx: &mut TestAppContext,
) -> (Entity<AppState>, Uuid, FakePasteboard, VisualTestContext) {
    let (state, ids, mut vcx) = open_items(
        dir,
        |device| {
            let mut item = login("GitHub", STRONG, device);
            item.history = imported();
            vec![item, login("Other", STRONG, device)]
        },
        cx,
    );
    let board = FakePasteboard::default();
    state.update(&mut vcx, |s, cx| {
        s.set_pasteboard(Box::new(board.clone()));
        s.settings.clipboard_clear_secs = 30;
        s.select(ids[0], cx);
        s.toggle_history(cx);
        // The unlock's weak-KDF notice (test vaults use test KDF costs).
        s.toast = None;
    });
    vcx.run_until_parked();
    (state, ids[0], board, vcx)
}

fn copy_entry(j: usize, vcx: &mut VisualTestContext) {
    click(leak(format!("history-copy {j}")), vcx);
}

fn toast(state: &Entity<AppState>, vcx: &VisualTestContext) -> Option<String> {
    state.read_with(vcx, |s, _| s.toast.as_ref().map(|t| t.message.to_string()))
}

/// The bug of 2026-12-04: entries were looked up by `(replaced_at, field_id)`, first
/// match, so of two entries sharing a stamp the second copied the first's value.
#[gpui::test]
fn history_copy_hands_the_pasteboard_that_entrys_value(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _, board, mut vcx) = open_history(dir.path(), cx);
    // First, both of the shared stamp, and the last.
    for (j, want) in [(0, "h0"), (1, "h1"), (2, "h2"), (3, "h3")] {
        state.update(&mut vcx, |s, _| s.toast = None);
        copy_entry(j, &mut vcx);
        assert_eq!(board.contents().as_deref(), Some(want), "entry {j}");
        assert_eq!(
            toast(&state, &vcx).as_deref(),
            Some("Copied — clears in 30 s"),
            "entry {j}"
        );
        assert!(shown(leak(format!("history-masked {j}")), &mut vcx));
    }
    // Same auto-clear as copying the current password.
    vcx.executor().advance_clock(Duration::from_secs(31));
    vcx.run_until_parked();
    assert_eq!(board.contents(), None, "cleared after 30 s");
}

/// A merge reorders and unions the history (another Mac's entries, one more sharing the
/// stamp, one newer): every shown entry still copies its own value.
#[gpui::test]
fn history_copy_follows_a_merged_history(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, id, board, mut vcx) = open_history(dir.path(), cx);
    state.update(&mut vcx, |s, _| {
        let ours = s.unlocked_vault().unwrap().get(id).unwrap().clone();
        let mut theirs = ours.clone();
        theirs.history = vec![entry("n", 4000), entry("h1b", 2000), entry("h0", 3000)];
        theirs.modified_at += 1;
        let merged = merge_items(&ours, &theirs);
        s.vault
            .as_mut()
            .unwrap()
            .edit(|v| v.insert(merged, 50))
            .unwrap();
        s.vault_changed();
    });
    vcx.run_until_parked();
    let want = ["n", "h0", "h1", "h1b", "h2", "h3"];
    let order: Vec<String> = state.read_with(&vcx, |s, _| {
        let item = s.selected_item().unwrap();
        item.history
            .iter()
            .map(|h| h.value.expose_secret().to_string())
            .collect()
    });
    assert_eq!(order, want, "merged order");
    for (j, want) in want.iter().enumerate() {
        copy_entry(j, &mut vcx);
        assert_eq!(board.contents().as_deref(), Some(*want), "entry {j}");
    }
}

/// A pasteboard that refuses every write.
struct Refusing;

impl Pasteboard for Refusing {
    fn write_concealed(&self, _: &SecretString) -> Option<ChangeCount> {
        None
    }
    fn clear_if_unchanged(&self, _: ChangeCount) {}
}

/// "Copied" only when the write happened.
#[gpui::test]
fn history_copy_feedback_only_on_success(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _, _, mut vcx) = open_history(dir.path(), cx);
    state.update(&mut vcx, |s, _| s.set_pasteboard(Box::new(Refusing)));
    copy_entry(2, &mut vcx);
    assert_eq!(
        toast(&state, &vcx).as_deref(),
        Some("Could not copy to the clipboard")
    );
}

fn masked(j: usize, vcx: &mut VisualTestContext) -> bool {
    let plain = shown(leak(format!("history-plain {j}")), vcx);
    let dots = shown(leak(format!("history-masked {j}")), vcx);
    assert_ne!(plain, dots, "entry {j} drawn once");
    dots
}

fn masks(vcx: &mut VisualTestContext) -> Vec<bool> {
    (0..4).map(|j| masked(j, vcx)).collect()
}

const ALL: [bool; 4] = [true; 4];

/// Masked by default; the eye reveals only its entry, in place (no reflow); a second
/// click hides it; the current password and `revealed` are untouched.
#[gpui::test]
fn history_eye_reveals_only_its_entry_in_place(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _, _, mut vcx) = open_history(dir.path(), cx);
    assert_eq!(masks(&mut vcx), ALL);
    let before: Vec<_> = ["history-entry 1 -", "history-reveal 1", "history-copy 1"]
        .into_iter()
        .map(|k| vcx.debug_bounds(k).expect(k))
        .collect();
    click("history-reveal 2", &mut vcx);
    assert_eq!(masks(&mut vcx), [true, true, false, true]);
    assert!(shown("field-masked 1", &mut vcx), "current stays masked");
    assert!(state.read_with(&vcx, |s, _| s.revealed.is_empty()));
    click("history-reveal 1", &mut vcx);
    assert_eq!(masks(&mut vcx), [true, false, false, true]);
    let after: Vec<_> = ["history-entry 1 -", "history-reveal 1", "history-copy 1"]
        .into_iter()
        .map(|k| vcx.debug_bounds(k).expect(k))
        .collect();
    assert_eq!(before, after, "no jump");
    click("history-reveal 2", &mut vcx);
    assert_eq!(masks(&mut vcx), [true, false, true, true]);
}

/// Hold ⌥ reveals every entry; release keeps only the toggled one revealed.
#[gpui::test]
fn holding_option_reveals_all_history_entries(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _, _, mut vcx) = open_history(dir.path(), cx);
    click("history-reveal 3", &mut vcx);
    hold(option(), &mut vcx);
    assert_eq!(masks(&mut vcx), [false; 4]);
    hold(gpui::Modifiers::none(), &mut vcx);
    assert_eq!(masks(&mut vcx), [true, true, true, false]);
    assert_eq!(state.read_with(&vcx, |s, _| s.revealed_history.len()), 1);
}

/// Closing the disclosure, another item, lock: every entry masked again.
#[gpui::test]
fn history_reveal_clears_on_close_item_change_and_lock(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, id, _, mut vcx) = open_history(dir.path(), cx);
    let reopen = |vcx: &mut VisualTestContext| {
        state.update(vcx, |s, cx| {
            if !s.history_open {
                s.toggle_history(cx);
            }
        });
        vcx.run_until_parked();
    };

    click("history-reveal 0", &mut vcx);
    click("history-toggle", &mut vcx);
    reopen(&mut vcx);
    assert_eq!(masks(&mut vcx), ALL, "disclosure closed");

    click("history-reveal 0", &mut vcx);
    let other = state.read_with(&vcx, |s, _| {
        *s.listing.items.iter().find(|i| **i != id).unwrap()
    });
    select(&state, other, &mut vcx);
    select(&state, id, &mut vcx);
    reopen(&mut vcx);
    assert_eq!(masks(&mut vcx), ALL, "item changed");

    click("history-reveal 0", &mut vcx);
    state.update(&mut vcx, |s, cx| s.lock(cx));
    assert!(state.read_with(&vcx, |s, _| s.revealed_history.is_empty()));
}

/// Edit mode keeps the eye per entry, but hold-⌥ does not apply there (05 §2.3).
#[gpui::test]
fn option_does_not_reveal_history_in_edit_mode(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _, _, mut vcx) = open_history(dir.path(), cx);
    state.update(&mut vcx, |s, cx| s.begin_edit(cx));
    vcx.run_until_parked();
    hold(option(), &mut vcx);
    assert_eq!(masks(&mut vcx), ALL);
    click("history-reveal 1", &mut vcx);
    assert_eq!(masks(&mut vcx), [true, false, true, true]);
}

/// Recently Deleted reveals fields like any item, so its history entries reveal too.
#[gpui::test]
fn trashed_item_history_reveals_like_its_fields(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, id, _, mut vcx) = open_history(dir.path(), cx);
    state.update(&mut vcx, |s, cx| {
        s.vault
            .as_mut()
            .unwrap()
            .edit(|v| v.delete(id, 60))
            .unwrap()
            .unwrap();
        s.vault_changed();
        s.set_filter(crate::state::Filter::RecentlyDeleted, cx);
        s.select(id, cx);
        if !s.history_open {
            s.toggle_history(cx);
        }
    });
    vcx.run_until_parked();
    assert!(shown("trash-card", &mut vcx));
    assert_eq!(masks(&mut vcx), ALL);
    click("history-reveal 0", &mut vcx);
    assert_eq!(masks(&mut vcx), [false, true, true, true]);
}

/// Review 2026-12-04: a merge between render and click inserts an earlier entry of the
/// same stamp and field, so the clicked key's rank now names another entry: its length
/// does not match and nothing is copied, rather than the wrong value.
#[gpui::test]
fn a_shifted_history_key_copies_nothing(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, id, board, mut vcx) = open_history(dir.path(), cx);
    let key = state.read_with(&vcx, |s, _| {
        let item = s.selected_item().unwrap();
        let all: Vec<&HistoryEntry> = item.history.iter().collect();
        HistoryKey::of(&all, 2).unwrap()
    });
    assert_eq!(
        state.read_with(&vcx, |s, _| s.selected_item().unwrap().history[2]
            .value
            .expose_secret()
            .to_owned()),
        "h2"
    );
    state.update(&mut vcx, |s, _| {
        let ours = s.unlocked_vault().unwrap().get(id).unwrap().clone();
        let mut theirs = ours.clone();
        theirs.history = vec![entry("h1-long", 2000)];
        theirs.modified_at += 1;
        let merged = merge_items(&ours, &theirs);
        s.vault
            .as_mut()
            .unwrap()
            .edit(|v| v.insert(merged, 50))
            .unwrap();
        s.vault_changed();
    });
    board.set("before");
    state.update(&mut vcx, |s, cx| s.copy(CopyTarget::History(key), cx));
    assert_eq!(
        board.contents().as_deref(),
        Some("before"),
        "nothing copied"
    );
}
