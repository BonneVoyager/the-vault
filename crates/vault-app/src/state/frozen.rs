//! The frozen view (owner report 2026-12-04): a task that needs `&mut SyncedVault` (change
//! password, with or without the key replacement, re-calibrate, Touch ID on/off, "Use this
//! vault on this Mac", restore, the key-mismatch re-entry, attachment and image-icon adds,
//! the read of an evicted attachment) moves the vault onto a background thread for up to
//! seconds. Meanwhile the windows render from a snapshot taken as the vault left
//! ([`AppState::take_vault`]). The list, selection, detail, counts and item windows stay
//! as they were instead of going blank.
//!
//! What the snapshot holds (review 2026-12-03: no second decrypted vault):
//! - full `Item` clones only of the item the detail shows and the items open in item
//!   windows (field values stay `SecretString`s, as in the vault, zeroized on drop);
//! - for every other listed row only what the row draws: id, title, favourite, deleted
//!   flag, icon reference and the subtitle text (`listing::subtitle`: the username or
//!   email, a card's last four, or a note's first line), as a one-field stub;
//! - the shown item's attachment states.
//!
//! It drops when the task's completion runs (success, failure, cancel), on lock and on
//! vault close (`clear_session`), so it never outlives the vault it was copied from.
//!
//! Interpretations:
//! - The shown item stays usable: reveal (the usual rules), copy, Open in browser. The
//!   selection cannot move (row clicks, arrows, ⌘1–⌘9 and sidebar filters are refused,
//!   rows draw inert); everything that writes is refused, its buttons disabled.
//! - A search or sort change typed meanwhile is deferred: the list keeps its rows and
//!   recomputes from the vault when it returns.
//! - Idle auto-lock stays in force (`idle_limit`); any lock blanks at once.

use std::collections::HashMap;

use vault_core::{Field, FieldKind, Item, SecretString, Uuid};
use vault_sync::{AttachmentState, SyncedVault};

use super::{AppState, Filter};

/// What the windows show while the vault is inside a background task.
pub(crate) struct Frozen {
    /// Full copies: the shown item and the items open in item windows.
    items: HashMap<Uuid, Item>,
    /// What each other listed row draws ([`row_stub`]).
    rows: HashMap<Uuid, Item>,
    /// Blob states of the shown item's attachments.
    states: Vec<(Uuid, AttachmentState)>,
    /// `(epoch, lock_gen)` of the task that took the vault: only its completion thaws.
    task: (u64, u64),
    /// A refresh was deferred: the listing recomputes when the vault returns.
    stale: bool,
}

impl AppState {
    /// Moves the vault out for a background task, leaving a frozen view behind while the
    /// session is unlocked. Every task that takes the vault goes through here, right before
    /// its `run_bg` call.
    pub(super) fn take_vault(&mut self) -> Option<SyncedVault> {
        // The task may change histories and return without `vault_changed`: the views'
        // stored history revisions recompute after the thaw (finding 43).
        self.bump_history_gen();
        self.frozen = self.freeze();
        let vault = self.vault.take();
        if vault.is_none() {
            self.frozen = None;
        }
        // For the `run_bg` call that follows: quit waits for a task holding unsaved edits
        // without a limit (security review 2026-12-23 L-72).
        self.takes_unsaved = vault
            .as_ref()
            .is_some_and(|v| v.is_dirty() && v.vault().is_some());
        vault
    }

    fn freeze(&self) -> Option<Frozen> {
        let vault = self.unlocked_vault()?;
        let shown = self.viewed_item();
        // The edited item too: when it was deleted elsewhere it is no longer the viewed
        // one, and the edit form's notice reads its state (`edit_deleted_elsewhere`).
        let edited = match &self.mode {
            super::Mode::Edit(b) => Some(b.item.id),
            _ => None,
        };
        let full = shown
            .map(|i| i.id)
            .into_iter()
            .chain(edited)
            .chain(self.item_windows.iter().map(|(id, _)| *id));
        let items: HashMap<Uuid, Item> = full
            .filter_map(|id| Some((id, vault.get(id)?.clone())))
            .collect();
        let rows = self
            .listing
            .items
            .iter()
            .filter(|id| !items.contains_key(id))
            .filter_map(|id| Some((*id, row_stub(vault.get(*id)?))))
            .collect();
        let states = shown.map_or_else(Vec::new, |item| {
            item.attachments
                .iter()
                .map(|a| (a.id, self.attachment_state(a.id)))
                .collect()
        });
        Some(Frozen {
            items,
            rows,
            states,
            task: (self.epoch, self.lock_gen),
            stale: false,
        })
    }

    /// The vault is inside a task and the windows show the frozen view.
    pub fn is_frozen(&self) -> bool {
        self.frozen.is_some() && self.vault.is_none() && !self.locked
    }

    /// Item `id` in full (detail, item windows): from the vault, or its full frozen copy
    /// while the vault is in a task. Tombstones included. Never while locked.
    pub fn shown(&self, id: Uuid) -> Option<&Item> {
        if self.locked {
            return None;
        }
        match self.vault.as_ref() {
            Some(vault) => vault.vault()?.get(id),
            None => self.frozen.as_ref()?.items.get(&id),
        }
    }

    /// Item `id` for its list row: [`Self::shown`], or while frozen its row stub. Only the
    /// row renderer reads this; the stub holds nothing but what a row draws.
    pub fn shown_row(&self, id: Uuid) -> Option<&Item> {
        self.shown(id).or_else(|| {
            let frozen = self.frozen.as_ref().filter(|_| !self.locked)?;
            frozen.rows.get(&id)
        })
    }

    /// Refuses a selection or filter move while frozen (the snapshot holds only the shown
    /// item in full). True when refused.
    pub(super) fn selection_frozen(&self) -> bool {
        self.is_frozen()
    }

    /// Tests: the snapshot exists at all, whatever the lock state.
    #[cfg(test)]
    pub fn has_snapshot(&self) -> bool {
        self.frozen.is_some()
    }

    /// The selected item for the detail column and the read-only actions (copy, reveal,
    /// open URL): [`Self::viewed_item`], or its frozen copy while the vault is in a task.
    pub fn shown_item(&self) -> Option<&Item> {
        if self.vault.is_some() {
            return self.viewed_item();
        }
        let item = self.shown(self.selection?)?;
        let visible =
            !item.is_deleted() || (item.is_trashed() && self.filter == Filter::RecentlyDeleted);
        visible.then_some(item)
    }

    /// A frozen attachment state of the shown item, while the vault is in a task.
    pub(super) fn frozen_state(&self, id: Uuid) -> Option<AttachmentState> {
        let frozen = self.frozen.as_ref()?;
        frozen
            .states
            .iter()
            .find(|(a, _)| *a == id)
            .map(|(_, s)| *s)
    }

    /// `refresh` / `vault_changed` while frozen: keep the listing, recompute on return.
    pub(super) fn defer_while_frozen(&mut self) -> bool {
        if !self.is_frozen() {
            return false;
        }
        if let Some(frozen) = self.frozen.as_mut() {
            frozen.stale = true;
        }
        true
    }

    /// The task `(epoch, lock_gen)` ended: drops its frozen view (zeroizing the copies)
    /// and returns whether a deferred refresh is due. A lock or close already dropped it;
    /// a frozen view of a later task stays.
    pub(super) fn thaw(&mut self, task: (u64, u64)) -> bool {
        if self.frozen.as_ref().is_some_and(|f| f.task == task) {
            return self.frozen.take().is_some_and(|f| f.stale);
        }
        false
    }
}

/// What a list row draws of `item`, and nothing else: id, title, favourite, deleted flag,
/// icon reference, and the row's subtitle text as the stub's only field (so
/// `listing::subtitle` gives the same line).
fn row_stub(item: &Item) -> Item {
    let mut row = Item::new(item.title.clone(), item.device_id, 0);
    row.id = item.id;
    row.deleted_at = item.deleted_at;
    row.favorite = item.favorite;
    row.icon = item.icon.clone();
    let subtitle = crate::listing::subtitle(item);
    if !subtitle.is_empty() {
        row.fields.push(Field::new(
            "username",
            FieldKind::Text,
            SecretString::new(subtitle),
            0,
        ));
    }
    row
}
