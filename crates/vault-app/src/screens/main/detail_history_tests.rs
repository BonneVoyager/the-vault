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
        rev: None,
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

/// One login with [`imported`] history, selected, history open, a fake pasteboard. The
/// vault is at format 4 (see `synced_at_4`): that is where a history is kept in this order
/// (ties by value) with entries stamped ahead of their item, and where a merge can swap or
/// shift entries of one stamp, which is what the keys of this list are built against.
fn open_history(
    dir: &std::path::Path,
    cx: &mut TestAppContext,
) -> (Entity<AppState>, Uuid, FakePasteboard, VisualTestContext) {
    let (state, ids, mut vcx) = open_items_at_4(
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
        HistoryKey::of(&all, 2, crate::state::history_rev(&item.history)).unwrap()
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

/// Replaces the item's history with `history` (its entries reordered) as a merge applied
/// through the vault would, then the refresh every vault change runs.
fn apply_history(
    state: &Entity<AppState>,
    id: Uuid,
    history: Vec<HistoryEntry>,
    vcx: &mut VisualTestContext,
) {
    state.update(vcx, |s, cx| {
        let mut item = s.unlocked_vault().unwrap().get(id).unwrap().clone();
        item.history = history;
        item.modified_at += 1;
        s.vault
            .as_mut()
            .unwrap()
            .edit(|v| v.insert(item, 50))
            .unwrap();
        s.vault_changed();
        cx.notify();
    });
    vcx.run_until_parked();
}

/// Finding 43: a merge swaps two entries of one stamp and field and equal length (so
/// rank and length still match): the reveal made for the old order goes, and a copy or a
/// reveal toggle minted before the swap does nothing (no copy, no pill, no toast).
#[gpui::test]
fn a_reordered_history_clears_reveals_and_voids_old_keys(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, id, board, mut vcx) = open_history(dir.path(), cx);
    click("history-reveal 1", &mut vcx);
    assert_eq!(masks(&mut vcx), [true, false, true, true]);
    let old_key = state.read_with(&vcx, |s, _| *s.revealed_history.iter().next().unwrap());
    // h1 and h2: same stamp (2000), no field id, two bytes each.
    let mut swapped = imported();
    swapped.swap(1, 2);
    apply_history(&state, id, swapped, &mut vcx);
    let order: Vec<String> = state.read_with(&vcx, |s, _| {
        s.selected_item()
            .unwrap()
            .history
            .iter()
            .map(|h| h.value.expose_secret().to_owned())
            .collect()
    });
    assert_eq!(order, ["h0", "h2", "h1", "h3"], "the swap landed");
    assert!(state.read_with(&vcx, |s, _| s.revealed_history.is_empty()));
    assert_eq!(masks(&mut vcx), ALL, "nothing revealed");

    board.set("before");
    state.update(&mut vcx, |s, cx| {
        s.toast = None;
        s.copy(CopyTarget::History(old_key), cx);
        s.toggle_reveal_history(old_key, cx);
    });
    vcx.run_until_parked();
    assert_eq!(
        board.contents().as_deref(),
        Some("before"),
        "nothing copied"
    );
    assert_eq!(toast(&state, &vcx), None, "no pill, no toast");
    assert!(state.read_with(&vcx, |s, _| s.revealed_history.is_empty()));
    // The entry under the eye now is h2: a fresh click reveals and copies that one.
    click("history-reveal 1", &mut vcx);
    copy_entry(1, &mut vcx);
    assert_eq!(board.contents().as_deref(), Some("h2"));
}

/// A merge that leaves the item's history as it was keeps the reveal.
#[gpui::test]
fn an_unchanged_history_keeps_the_reveal(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, id, _, mut vcx) = open_history(dir.path(), cx);
    click("history-reveal 1", &mut vcx);
    state.update(&mut vcx, |s, cx| {
        let mut item = s.unlocked_vault().unwrap().get(id).unwrap().clone();
        item.title = "GitHub (renamed)".into();
        item.modified_at += 1;
        s.vault
            .as_mut()
            .unwrap()
            .edit(|v| v.insert(item, 50))
            .unwrap();
        s.vault_changed();
        cx.notify();
    });
    vcx.run_until_parked();
    assert_eq!(masks(&mut vcx), [true, false, true, true], "still revealed");
}

/// Review of finding 43: the history revision is hashed once per vault change, never per
/// frame; a vault change hashes it again.
#[gpui::test]
fn history_revision_is_not_hashed_per_frame(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, id, _, mut vcx) = open_history(dir.path(), cx);
    click("history-reveal 1", &mut vcx);
    let hashes = || crate::state::HISTORY_HASHES.with(|n| n.get());
    let before = hashes();
    for _ in 0..3 {
        state.update(&mut vcx, |_, cx| cx.notify());
        vcx.run_until_parked();
    }
    assert_eq!(
        masks(&mut vcx),
        [true, false, true, true],
        "drawn, still revealed"
    );
    assert_eq!(hashes(), before, "frames reuse the cached revision");
    let mut swapped = imported();
    swapped.swap(1, 2);
    apply_history(&state, id, swapped, &mut vcx);
    assert!(hashes() > before, "a vault change hashes again");
}

/// Another Mac adds an entry of the shown item's stamp and length on disk; this Mac's
/// next save merges it in memory before the `Merged` event is polled.
fn peer_adds_same_stamp_entry(dir: &std::path::Path) {
    let mut peer =
        SyncedVault::open(&dir.join("t.vault"), Uuid::new_v4(), Arc::new(NoopHooks)).unwrap();
    peer.unlock(&SecretString::new(V4_PW.into())).unwrap();
    let id = peer
        .vault()
        .unwrap()
        .items()
        .find(|i| i.title == "GitHub")
        .unwrap()
        .id;
    let mut item = peer.vault().unwrap().get(id).unwrap().clone();
    item.history.push(entry("h0", 2000)); // two bytes, stamp 2000, ranks before h1
    item.modified_at += 10;
    peer.edit(|v| v.insert(item, 60)).unwrap();
    peer.save().unwrap();
}

/// Finding 43 round 3: the autosave's pre-write merge changes the shown history with no
/// poll in between: the next render reveals nothing for that item.
#[gpui::test]
fn a_save_that_merges_history_clears_the_reveal_before_any_poll(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, id, _, mut vcx) = open_history(dir.path(), cx);
    state.update(&mut vcx, |s, cx| {
        s.vault.as_mut().unwrap().save().unwrap();
        // Dirty, so the save below writes (and merges first).
        s.toggle_favorite(cx);
    });
    vcx.run_until_parked();
    click("history-reveal 1", &mut vcx);
    assert_eq!(masks(&mut vcx), [true, false, true, true]);
    peer_adds_same_stamp_entry(dir.path());
    // What `save_now` does, with no `poll_sync` after it.
    state.update(&mut vcx, |s, cx| {
        let result = s.vault.as_mut().unwrap().save();
        s.finish_autosave_for_test(result, cx);
        cx.notify();
    });
    vcx.run_until_parked();
    let n = state.read_with(&vcx, |s, _| {
        s.unlocked_vault().unwrap().get(id).unwrap().history.len()
    });
    assert_eq!(n, 5, "merged in memory");
    let shown: Vec<bool> = (0..5)
        .map(|j| {
            vcx.debug_bounds(leak(format!("history-plain {j}")))
                .is_none()
        })
        .collect();
    assert!(
        shown.iter().all(|masked| *masked),
        "nothing revealed: {shown:?}"
    );
}
