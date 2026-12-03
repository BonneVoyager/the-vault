//! An item deleted on another device while it is open in edit mode here (owner report
//! 2026-12-04, specs/05-ui.md §3). The edit stays open with its buffer; a notice at the
//! top of the form says what Save and Cancel do.
//!
//! The state is read off the vault, never stored: whichever merge path made the item a
//! tombstone (`Merged`, a conflicted copy, the merge before a write) shows the notice on
//! the next render, and a recovery merged in from elsewhere hides it again.
//!
//! - In Recently Deleted (`Item::is_trashed`): Save runs core `recover` and then the
//!   normal edit save inside ONE `SyncedVault::edit`, so no merge (they run on this thread,
//!   between edits) sees the recovery without the edit. The recovery stamps past
//!   `deleted_at` (02 `recover`), so 03 §5 "edit after delete resurrects" brings it back
//!   on every device.
//! - Stripped ("Delete permanently" or the 30-day sweep) or gone: 03 §5 alone would let a
//!   later live record with the id win, but core refuses to bring a stripped tombstone back
//!   (02 `recover`: "Err on .. a stripped tombstone"; vault.rs `recover`), and its history,
//!   attachments and markers are gone everywhere. So Save inserts the buffer as a NEW item
//!   (new id): title, tags, favourite, fields, a symbol icon; no history, no attachments
//!   (the notice says so). The form shows the history read-only meanwhile: no per-entry
//!   remove or "Clear history", which would suggest the rest is kept.
//!
//! Cancel writes nothing; the item stays deleted. Lock discards the buffer, as for every
//! edit (05 §3 "clear selection and edit buffer"), so it never resurrects the item.

use vault_core::{Field, Item, Millis, Uuid};

use super::{AppState, Mode};
use crate::icon;

/// The notice over an edit whose item is in Recently Deleted on another device.
pub const DELETED_ELSEWHERE: &str = "This item was deleted on another device. Save keeps it, \
                                     with your changes. Cancel leaves it deleted.";

/// The notice over an edit whose item was permanently deleted on another device.
pub const PURGED_ELSEWHERE: &str = "This item was permanently deleted on another device. Save \
                                    keeps your version as a new item, without its password \
                                    history and attachments. Cancel discards it.";

/// How the item being edited was deleted elsewhere.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeletedElsewhere {
    /// A tombstone in Recently Deleted: Save recovers it with the edit applied.
    Trashed,
    /// A stripped tombstone (or no record): Save writes a new item.
    Purged,
}

impl DeletedElsewhere {
    pub fn notice(self) -> &'static str {
        match self {
            Self::Trashed => DELETED_ELSEWHERE,
            Self::Purged => PURGED_ELSEWHERE,
        }
    }
}

/// The new item Save writes for a purged one: the buffer under a fresh id, fields stamped
/// `now` like any new item's. History, attachments and removal markers belonged to the
/// purged record; an image icon would name a blob that went with it.
pub(super) fn as_new_item(item: Item, device_id: Uuid, now: Millis) -> Item {
    let mut new = Item::new(item.title, device_id, now);
    new.tags = item.tags;
    new.favorite = item.favorite;
    new.icon = item.icon.filter(|i| icon::image_attachment(i).is_none());
    new.fields = item
        .fields
        .into_iter()
        .map(|f| Field {
            modified_at: now,
            ..f
        })
        .collect();
    new
}

impl AppState {
    /// `Some` while an existing item is being edited and its stored record is a tombstone
    /// (or gone). Read from the vault, or from the frozen copy while a task holds it.
    pub fn edit_deleted_elsewhere(&self) -> Option<DeletedElsewhere> {
        let Mode::Edit(buffer) = &self.mode else {
            return None;
        };
        if self.locked || (self.vault.is_none() && self.frozen.is_none()) {
            return None;
        }
        match self.shown(buffer.item.id) {
            Some(item) if !item.is_deleted() => None,
            Some(item) if item.is_trashed() => Some(DeletedElsewhere::Trashed),
            _ => Some(DeletedElsewhere::Purged),
        }
    }
}

#[cfg(test)]
#[path = "deleted_edit_tests.rs"]
mod tests;
