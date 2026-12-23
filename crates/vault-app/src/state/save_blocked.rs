//! The save-blocked strip under the main window's title band: raised for a refused save
//! (`SaveBlocked`, 03 §3), an unsafe package entry (L-05, L-33) or a moved package folder
//! (03 §2 "Package folder identity"), and lifted once vault-sync stops refusing.

use std::path::Path;

use gpui::{Context, SharedString};
use vault_sync::{SaveBlocked, SyncedVault};

use super::bounded_text::disk_name;
use super::{AppState, SyncStatus};

/// The persistent "edits are not being saved" strip under the main window's title band.
#[derive(Clone, Debug, PartialEq)]
pub struct SaveBlockedNotice {
    /// The status line's text for the same failure.
    pub message: SharedString,
    /// Offer "Show Recently Deleted": the vault is too large, and trashed notes count.
    pub offers_trash: bool,
    /// Offer "Repair": a package entry that must be a folder is not one (L-05).
    pub offers_repair: bool,
    /// Offer "Show backups": the file on disk was replaced or altered (another vault id).
    pub offers_backups: bool,
    /// Offer "Open Vault…" before "Show backups": the package folder was moved, renamed or
    /// replaced (03 §2 "Package folder identity", owner decision 2026-12-07 C).
    pub offers_open_vault: bool,
    /// Raised for a [`SaveBlocked`]: lifted when vault-sync's `save_blocked()` no longer
    /// reports one (a replaced package folder put back, finding 23, emits no event).
    pub refused_by_sync: bool,
}

impl AppState {
    /// The save-blocked strip, while saves keep failing for a reason that persists in the
    /// status line (too large, `SaveBlocked`). Gone once a save succeeds.
    pub fn save_blocked(&self) -> Option<&SaveBlockedNotice> {
        self.sync
            .save_blocked
            .as_ref()
            .filter(|_| self.sync.save_failing)
    }

    /// Drops the save-blocked notice and, with it, the status line's copy of its text.
    /// Strip, status line and stopped autosave for a refused save (03 §3).
    pub(super) fn raise_save_blocked(&mut self, blocked: SaveBlocked) {
        let folder = self.folder_moved(blocked);
        let message = save_blocked_message(&blocked, folder);
        self.sync_status = SyncStatus::Error(message.into());
        self.sync.save_failing = true;
        self.sync.save_blocked = Some(SaveBlockedNotice {
            message: message.into(),
            offers_trash: false,
            offers_repair: false,
            offers_backups: blocked == SaveBlocked::ForeignVault,
            offers_open_vault: folder,
            refused_by_sync: true,
        });
    }

    /// `blocked` is the open vault's package folder moved or replaced, not its file (a live
    /// check in vault-sync).
    pub(super) fn folder_moved(&self, blocked: SaveBlocked) -> bool {
        blocked == SaveBlocked::ForeignVault
            && self
                .vault
                .as_ref()
                .is_some_and(SyncedVault::package_replaced)
    }

    /// Strip and status line for
    /// [`SyncError::UnsafePackageDir`](vault_sync::SyncError::UnsafePackageDir) (L-05):
    /// saves and restores are refused until the entry is moved aside. Returns the strip's
    /// text.
    pub(super) fn raise_unsafe_package_dir(&mut self, path: &Path) -> String {
        self.raise_repairable(unsafe_package_dir_message(path))
    }

    /// The Repair strip for a broken `.lock` or `vault.bin` of this package (L-33), the
    /// entry from [`AppState::session_broken_entry`]. Returns the strip's text.
    pub(super) fn raise_unsafe_package_entry(&mut self, entry: &Path) -> String {
        self.raise_repairable(super::package_repair::unsafe_package_entry_message(entry))
    }

    /// Strip (with Repair) and status line showing `message`. Returns it.
    fn raise_repairable(&mut self, message: String) -> String {
        self.sync_status = SyncStatus::Error(message.clone().into());
        self.sync.save_failing = true;
        self.sync.save_blocked = Some(SaveBlockedNotice {
            message: message.clone().into(),
            offers_trash: false,
            offers_repair: true,
            offers_backups: false,
            offers_open_vault: false,
            refused_by_sync: false,
        });
        message
    }

    /// After an unlock: the file on disk may still refuse saves (the unlock opened the last
    /// readable copy). vault-sync emits no new event then (03 §8), so ask it, and keep the
    /// strip and status line up without a toast (bug hunt 2026-11-21b L2).
    pub(super) fn reraise_save_blocked(&mut self) {
        if let Some(blocked) = self.vault.as_ref().and_then(SyncedVault::save_blocked) {
            self.raise_save_blocked(blocked);
        }
    }

    /// Each tick: a strip raised for a [`SaveBlocked`] goes, with the stopped autosave,
    /// once vault-sync no longer refuses saves. A replaced package folder put back lifts
    /// the refusal silently (finding 23), so nothing else would clear the strip of a clean
    /// vault. The check is vault-sync's (one `lstat` while the folder is known replaced).
    pub(super) fn lift_save_blocked(&mut self, cx: &mut Context<Self>) {
        let raised = self
            .sync
            .save_blocked
            .as_ref()
            .is_some_and(|n| n.refused_by_sync);
        if !raised || self.locked {
            return;
        }
        match self.vault.as_ref().and_then(SyncedVault::save_blocked) {
            None => {
                self.sync.save_failing = false;
                self.clear_save_blocked();
                cx.notify();
            }
            // Folder block became a file one or the reverse: the text follows.
            Some(b @ SaveBlocked::ForeignVault)
                if self.sync.save_blocked.as_ref().is_some_and(|n| {
                    n.offers_backups && n.offers_open_vault != self.folder_moved(b)
                }) =>
            {
                self.raise_save_blocked(b);
                cx.notify();
            }
            Some(_) => {}
        }
    }

    pub(super) fn clear_save_blocked(&mut self) {
        if self.sync.save_blocked.take().is_some() {
            self.sync_status = SyncStatus::Idle;
        }
    }
}

/// Strip text for [`SyncError::UnsafePackageDir`](vault_sync::SyncError::UnsafePackageDir)
/// (L-05), by [`disk_name`].
pub fn unsafe_package_dir_message(path: &Path) -> String {
    let name = disk_name(path);
    format!(
        "Not saving: \u{201c}{name}\u{201d} inside the vault package is not a folder. Repair \
         moves it aside."
    )
}

/// Status line and strip for a [`SaveBlocked::ForeignVault`] caused by the package folder
/// (03 §2 "Package folder identity", owner decision 2026-12-07 C).
pub const FOLDER_MOVED: &str = "Not saving: the vault's folder was moved, renamed or replaced. \
                                Put it back to resume saving, or open it from its new place.";

/// Status line and toast for [`SaveBlocked::OlderVersion`]: the file on disk says it is in a
/// previous format this build no longer reads (an older build may), so it is left alone.
pub const OLDER_VERSION_SAVE: &str = "Not saving: the vault file on disk is in a previous \
                                      format version that is no longer supported. Vault will \
                                      not overwrite it.";

/// Status line and toast text for a refused save (03 §3); `folder`: a `ForeignVault` caused
/// by the package folder ([`SyncedVault::package_replaced`]).
pub(super) fn save_blocked_message(blocked: &SaveBlocked, folder: bool) -> &'static str {
    match blocked {
        SaveBlocked::ForeignVault if folder => FOLDER_MOVED,
        SaveBlocked::NewerVersion(_) => {
            "Not saving: a newer version of Vault wrote this vault. Update Vault to keep editing."
        }
        SaveBlocked::OlderVersion(_) => OLDER_VERSION_SAVE,
        // Another vault put there and this vault's id altered look the same (owner
        // decision 2026-11-30, option A).
        SaveBlocked::ForeignVault => {
            "Not saving: the vault file on disk was replaced or altered since Vault last \
             opened it. A backup may hold a good copy."
        }
        // Placeholder until the UI work for L-02 (unlock once with the password).
        SaveBlocked::PasswordUnlockRequired => {
            "Not saving: lock Vault and unlock it once with your master password."
        }
    }
}
