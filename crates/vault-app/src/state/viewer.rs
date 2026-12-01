//! The read-only backup viewer's hooks into the live vault (specs/03-sync.md §4):
//! opening the window, copying a value, copying an item across.

use std::path::PathBuf;

use gpui::{AnyWindowHandle, App, Context};
use vault_core::{Item, SecretString, Uuid};

use super::AppState;
use super::edit::edit_result;
use crate::text;

impl AppState {
    /// "Open" on a backup row: a second, read-only window that asks for the backup's
    /// password. Only while the live vault is unlocked; the window closes when it locks.
    pub fn open_backup(&mut self, path: PathBuf, cx: &mut Context<Self>) {
        if self.locked || self.vault.is_none() {
            return self.show_toast("Unlock the vault to open a backup", cx);
        }
        let state = cx.entity();
        // The card's kind and time line comes from the Settings backups list.
        let info = self.sync.backups.iter().find(|b| b.path == path).cloned();
        // Only a listed entry vault-sync tied to this vault is opened (L-04); the list
        // shows nothing else, so anything else is ignored.
        if !self.listed_and_validated(&path) {
            return;
        }
        let name = self.vault_name();
        match crate::screens::open_backup_window(state, path, info, name, cx) {
            Ok(handle) => {
                // Forget viewers the user already closed, so the list cannot grow.
                let live = cx.windows();
                self.backup_windows.retain(|h| live.contains(h));
                self.backup_windows.push(handle);
            }
            Err(e) => self.show_toast(
                format!("Could not open the backup: {}", super::error_text(&e)),
                cx,
            ),
        }
    }

    /// Closes every backup viewer window and forgets the handles.
    pub(super) fn close_backup_windows(&mut self, cx: &mut Context<Self>) {
        close_windows(std::mem::take(&mut self.backup_windows), cx);
    }

    /// The open item window pinned to `id`, if any. Forgets windows that are gone (closed
    /// by the user, or by the window itself when its item was deleted).
    pub fn item_window(&mut self, id: Uuid, cx: &App) -> Option<AnyWindowHandle> {
        let live = cx.windows();
        self.item_windows.retain(|(_, h)| live.contains(h));
        self.item_windows
            .iter()
            .find(|(item, _)| *item == id)
            .map(|(_, h)| *h)
    }

    /// Remembers a newly opened item window, so `lock` can close it.
    pub fn track_item_window(&mut self, id: Uuid, handle: AnyWindowHandle) {
        self.item_windows.push((id, handle));
    }

    /// Closes every item window and forgets the handles.
    pub(super) fn close_item_windows(&mut self, cx: &mut Context<Self>) {
        let handles = std::mem::take(&mut self.item_windows);
        close_windows(handles.into_iter().map(|(_, h)| h), cx);
    }

    /// The session a backup viewer binds its decrypted backup to: `(epoch, lock_gen)`
    /// changes whenever the live vault is closed or locked.
    pub fn session_gen(&self) -> (u64, u64) {
        (self.epoch, self.lock_gen)
    }

    /// Copies a value shown in the backup window, with the usual clear timer. Returns the
    /// clear delay in seconds. Refused, without touching the clipboard, unless the main
    /// window is active: the same guard as a copy from the main window.
    pub fn copy_value(&mut self, value: SecretString, cx: &mut Context<Self>) -> Option<u32> {
        if !self.main_active() {
            return None;
        }
        self.copy_value_for_window(value, cx)
    }

    /// "Copy to current vault": inserts a clone of `item` under a fresh id (so it never
    /// overwrites the live item it came from) and autosaves. Returns the new id.
    pub fn copy_item_into_vault(&mut self, item: &Item, cx: &mut Context<Self>) -> Option<Uuid> {
        if !self.main_active() {
            self.show_toast("Unlock the vault to copy items into it", cx);
            return None;
        }
        let mut copy = item.clone();
        copy.id = Uuid::new_v4();
        copy.deleted_at = None;
        let now = text::now_millis();
        let title = copy.title.clone();
        let result = self.vault.as_mut()?.edit(|v| Ok(v.insert(copy, now)));
        match edit_result(result) {
            Ok(id) => {
                self.vault_changed();
                self.schedule_autosave(cx);
                self.show_toast(
                    format!("Copied \u{2018}{title}\u{2019} into the current vault"),
                    cx,
                );
                Some(id)
            }
            Err(e) => {
                self.show_toast(
                    format!("Could not copy the item: {}", super::error_text(&e)),
                    cx,
                );
                None
            }
        }
    }
}

/// Closes `handles`. Deferred, because `lock` can run inside one of those windows' own
/// updates; a window the user already closed is skipped.
fn close_windows(handles: impl IntoIterator<Item = AnyWindowHandle>, cx: &mut App) {
    for handle in handles {
        cx.defer(move |cx| {
            handle
                .update(cx, |_, window, _| window.remove_window())
                .ok();
        });
    }
}
