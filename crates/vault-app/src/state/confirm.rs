//! Inline destructive confirms that take their trigger's place (security review 2026-11-28
//! I-21): the backup row's "Delete this backup?", the item's "Delete …?" / "Delete
//! permanently?", the attachment's "Remove?", "Discard changes?" and the restore's
//! "Replace…". Their confirm button can sit where the trigger was, so the second click of
//! a double-click (or a key repeat) would confirm at once. Each request arms the guard;
//! each confirm action ignores activation, mouse or keyboard, until [`CONFIRM_GUARD`] has
//! passed, and leaves the confirm up. Meanwhile the confirm button is drawn disabled
//! (neutral grey, no hover, arrow cursor, out of the Tab order, announced as disabled) and
//! turns into the red danger button the moment it acts (owner decision 2026-12-04;
//! `ui::guarded_confirm`, fed by [`AppState::confirm_settled`]): a timer redraws then. The
//! armed state itself is cleared on lock, vault switch, Settings close and backup-list
//! reload by the owners of each confirm.

use std::time::Duration;

use gpui::{App, Context};

use super::AppState;

/// How long a freshly shown confirm ignores its confirm button.
pub const CONFIRM_GUARD: Duration = Duration::from_millis(500);

impl AppState {
    /// An inline destructive confirm just appeared. Times on the executor's clock, which
    /// is the fake clock in tests; redraws when the guard ends so the button turns red.
    pub(super) fn arm_confirm(&mut self, cx: &mut Context<Self>) {
        self.confirm_armed_at = Some(cx.background_executor().now());
        let guard = self.confirm_guard;
        self.confirm_redraw = (!guard.is_zero()).then(|| {
            cx.spawn(async move |this, cx| {
                cx.background_executor().timer(guard).await;
                this.update(cx, |_, cx| cx.notify()).ok();
            })
        });
    }

    /// Whether a confirm button may act now: not within [`Self::confirm_guard`] of the last
    /// arm, and the vault not inside a task (frozen view: every guarded confirm keeps its
    /// disabled look and refuses, alike). Views draw the confirm button disabled until it
    /// holds.
    pub fn confirm_settled(&self, cx: &App) -> bool {
        if self.is_frozen() {
            return false;
        }
        self.confirm_armed_at.is_none_or(|at| {
            cx.background_executor().now().saturating_duration_since(at) >= self.confirm_guard
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use gpui::{AppContext as _, Entity, TestAppContext};
    use vault_core::{Item, KdfParams, SecretString, Uuid};
    use vault_sync::{NoopHooks, SyncedVault};

    use super::*;

    /// An unlocked vault with two items, the first selected, the guard on.
    fn setup(dir: &std::path::Path, cx: &mut TestAppContext) -> (Entity<AppState>, [Uuid; 2]) {
        let mut vault = SyncedVault::create(
            &dir.join("t.vault"),
            &SecretString::new("pw".into()),
            KdfParams::for_tests(),
            Uuid::new_v4(),
            Arc::new(NoopHooks),
        )
        .unwrap();
        let ids = vault
            .edit(|v| {
                let d = v.device_id();
                [
                    v.insert(Item::new("Alpha", d, 1), 1),
                    v.insert(Item::new("Beta", d, 1), 1),
                ]
            })
            .unwrap();
        vault.save().unwrap();
        let state = cx.new(|_| AppState::new(Uuid::new_v4(), Vec::new(), false));
        state.update(cx, |s, cx| {
            s.confirm_guard = CONFIRM_GUARD;
            s.install_unlocked_for_tests(vault);
            s.select(ids[0], cx);
        });
        (state, ids)
    }

    fn wait(d: Duration, cx: &mut TestAppContext) {
        cx.executor().advance_clock(d);
        cx.run_until_parked();
    }

    /// The delete confirm ignores Delete for 500 ms after it appears (a double-click on
    /// the trigger), stays up meanwhile, then deletes; a re-request re-arms it.
    #[gpui::test]
    fn delete_confirm_ignores_the_second_click_of_a_double_click(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, ids) = setup(dir.path(), cx);
        state.update(cx, |s, cx| {
            s.request_delete(cx);
            s.confirm_delete(cx);
            assert_eq!(s.delete_confirm, Some(ids[0]), "still asking");
            assert_eq!(s.item_count(), 2);
        });
        wait(CONFIRM_GUARD - Duration::from_millis(10), cx);
        state.update(cx, |s, cx| {
            s.confirm_delete(cx);
            assert_eq!(s.delete_confirm, Some(ids[0]), "490 ms: still guarded");
            // ⌘⌫ again re-arms.
            s.request_delete(cx);
        });
        wait(CONFIRM_GUARD - Duration::from_millis(10), cx);
        state.update(cx, |s, cx| {
            s.confirm_delete(cx);
            assert_eq!(s.delete_confirm, Some(ids[0]), "re-armed");
        });
        wait(Duration::from_millis(10), cx);
        state.update(cx, |s, cx| {
            s.confirm_delete(cx);
            assert_eq!(s.delete_confirm, None);
            let alpha = s.unlocked_vault().unwrap().get(ids[0]).unwrap();
            assert!(alpha.is_deleted(), "deleted after the guard");
        });
    }

    /// "Discard changes?": the guard holds the Discard button; lock clears the prompt.
    #[gpui::test]
    fn discard_prompt_is_guarded_and_cleared_by_lock(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, ids) = setup(dir.path(), cx);
        state.update(cx, |s, cx| {
            s.begin_edit(cx);
            s.set_edit_title("Changed".into(), cx);
            s.select(ids[1], cx);
            assert!(s.discard_prompt.is_some());
            s.discard_changes(cx);
            assert!(s.discard_prompt.is_some() && s.is_editing(), "guarded");
        });
        wait(CONFIRM_GUARD, cx);
        state.update(cx, |s, cx| {
            s.discard_changes(cx);
            assert!(s.discard_prompt.is_none() && !s.is_editing());
            assert_eq!(s.selection, Some(ids[1]));
            // Armed again, then a lock: nothing survives into the next session.
            s.select(ids[0], cx);
            s.begin_edit(cx);
            s.set_edit_title("Again".into(), cx);
            s.select(ids[1], cx);
            assert!(s.discard_prompt.is_some());
            s.request_delete(cx);
            s.lock(cx);
            assert!(s.discard_prompt.is_none() && s.delete_confirm.is_none());
        });
    }

    /// The attachment's "Remove?" follows the same guard.
    #[gpui::test]
    fn remove_attachment_is_guarded(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, ids) = setup(dir.path(), cx);
        state.update(cx, |s, _| {
            s.set_attachment_store(super::super::attachments::fake::FakeStore::new())
        });
        let file = dir.path().join("a.txt");
        std::fs::write(&file, b"x").unwrap();
        state.update(cx, |s, cx| s.add_attachment_files(vec![file], cx));
        cx.run_until_parked();
        let id = state.read_with(cx, |s, _| {
            s.unlocked_vault().unwrap().get(ids[0]).unwrap().attachments[0].id
        });
        let count = |s: &AppState| {
            s.unlocked_vault()
                .unwrap()
                .get(ids[0])
                .unwrap()
                .attachments
                .len()
        };
        state.update(cx, |s, cx| {
            s.begin_edit(cx);
            s.request_remove_attachment(id, cx);
            s.confirm_remove_attachment(id, cx);
            assert_eq!(s.attachments.remove_confirm, Some(id), "guarded");
            assert_eq!(count(s), 1);
        });
        wait(CONFIRM_GUARD, cx);
        state.update(cx, |s, cx| {
            s.confirm_remove_attachment(id, cx);
            assert_eq!(s.attachments.remove_confirm, None);
            assert_eq!(count(s), 0);
        });
    }
}
