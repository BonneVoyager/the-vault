//! Sync events and the Sync & Backup tab (specs/05-ui.md §2.5, §3; specs/03-sync.md §3,
//! §4, §8).
//!
//! The watcher runs from `install` (open or create) until the vault is closed, including
//! while locked: vault-sync needs the locked-time signal to re-read the file at the next
//! unlock (`ChangedWhileLocked`), and its threads hold no key material. `tick` calls
//! `SyncedVault::poll` on the main thread once a second, then drains the event receiver.
//!
//! Saving stays on the main thread. `SyncedVault::save` is `&mut self` and does the atomic
//! write itself (serialize, encrypt, write, fsync, rename): milliseconds for a personal
//! vault. Moving it off-thread would mean sharing the vault behind a lock with every view.
//! The two Argon2 paths here (re-entering the password after a key change, restoring a
//! backup) do take long, so they move the vault into a background task like unlock does.

use std::path::{Path, PathBuf};
use std::time::SystemTime;

use gpui::{Context, SharedString};
use serde::{Deserialize, Serialize};
use vault_core::{Item, RestoreRefusal, SecretString, VaultError};
use vault_sync::{
    BackupInfo, DiskFormat, Freshness, KeyAcceptance, RestoreOutcome, SaveBlocked, SyncError,
    SyncEvent, SyncedVault,
};

use super::local::{self, LocalSession};
use super::touch_seal::ProofWatch;
use super::{
    AppState, Busy, FreshnessSeen, Mode, Navigation, Outcome, SyncStatus, Toast, ToastPlace,
    toast_ttl,
};
use crate::text;

/// Index of the Sync & Backup tab in the settings sheet.
pub const SYNC_TAB: usize = 2;
/// Index of the Import / Export tab.
pub const TRANSFER_TAB: usize = 3;

/// The two-step inline restore prompt in the Sync & Backup tab.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestorePrompt {
    pub backup: PathBuf,
    /// False: "Replace the current vault?" confirm. True: master password input.
    pub asking_password: bool,
    pub error: Option<SharedString>,
}

/// Sync-related UI state. Reset when the vault is closed.
#[derive(Debug, Default)]
pub struct SyncUi {
    /// "The vault file on disk is unreadable…" until the next successful save.
    pub corrupt: bool,
    /// "Waiting for iCloud…" until the next successful poll or save.
    pub waiting_for_cloud: bool,
    /// The on-disk vault was re-keyed elsewhere; the inline password prompt is up.
    pub key_mismatch: bool,
    pub key_mismatch_error: Option<SharedString>,
    /// The prompt is for a key rotated elsewhere (`KeyRotatedOnDisk`): its own wording, and
    /// the Merged after re-verifying says the new key is in use.
    pub key_rotated: bool,
    /// The prompt's text in place of its usual one: the next password to enter after a
    /// re-entry that moved halfway ([`ENTER_FILE_PASSWORD`], [`ENTER_OWN_PASSWORD_FIRST`]).
    pub key_mismatch_step: Option<&'static str>,
    /// A conflicted copy offers its vault key (`SyncedVault::key_offers`, owner decision
    /// 2026-12-22 on review W-b): the prompt shows while no key mismatch stands. Set from
    /// the vault at an unlock and on a new offer; "Not now" clears it.
    pub key_offer: bool,
    /// The key-offer prompt's red line (a wrong password, a copy not combined).
    pub key_offer_error: Option<SharedString>,
    /// The offered copies the prompt last showed (`SyncedVault::key_offers`).
    pub(super) offers_shown: Vec<PathBuf>,
    /// The copies on screen at "Not now" whose own offer events were still queued behind a
    /// task holding the vault: the first event of each is that one, and keeps it hidden.
    pub(super) offers_dismissed: Vec<PathBuf>,
    /// The accept's key change was cleaned up before its queued events were handled
    /// (review 2026-12-22 W2): its own `KeyChangedByConflictCopy` repeats nothing.
    pub(super) key_change_applied: bool,
    /// The session's format version at the first re-entry of this mismatch: a rise by the
    /// time it resolves is an upgrade vault-sync made (format 5 package 6).
    pub mismatch_from: Option<u16>,
    /// A lock began while a key mismatch stood: the lock's report of the session's vault
    /// decides [`Self::lock_notice`] ([`mismatch_lock_notice`]).
    pub locked_in_mismatch: bool,
    /// The unlock card's line after such a lock, until the next unlock.
    pub lock_notice: Option<&'static str>,
    /// Newest first, as `SyncedVault::backups` returns them, validated entries only (an
    /// unvalidated file in this Mac's own folder is not shown, owner decision 2026-12-01).
    pub backups: Vec<BackupInfo>,
    pub backups_error: Option<SharedString>,
    /// The last listing stopped at vault-sync's 10,000-entry cap (L-32): the muted
    /// [`BACKUPS_TRUNCATED`] line shows under the list.
    pub backups_truncated: bool,
    pub restore: Option<RestorePrompt>,
    /// The backup whose row shows the inline "Delete this backup?" confirm.
    pub delete_confirm: Option<PathBuf>,
    /// Last successful save by this app.
    pub last_saved: Option<SystemTime>,
    /// The red "Export unencrypted?" confirm in Import / Export.
    pub export_confirm: bool,
    /// A save-panel pick in a cloud folder awaiting the confirm's "Export anyway" (L-12).
    pub export_cloud: Option<super::transfer::CloudExport>,
    /// The last save attempt failed; the tick does not retry until something changes.
    pub save_failing: bool,
    /// An autosave hit the save lock (`SaveLockTimeout`) or found the file changed under it
    /// (`PrimaryChangedDuringSave`) and was retried once; the next such failure is not
    /// retried. Reset by any other save outcome.
    pub busy_retried: bool,
    /// Why saves are refused until one succeeds (too large, or `SaveBlocked`): the main
    /// window's red strip. Read through [`AppState::save_blocked`], which also requires
    /// `save_failing`.
    pub save_blocked: Option<SaveBlockedNotice>,
    /// The last sync event's short label ([`sync_event_label`]) and when it arrived, for
    /// Copy diagnostics (05 §2.5).
    pub last_event: Option<(&'static str, SystemTime)>,
    /// The vault file opened or merged last was older than this Mac's freshness anchor
    /// (I-02). Cleared by the next successful save (and with the rest on vault switch).
    pub stale_file: Option<StaleFile>,
}

/// A rolled-back vault file, as detected (I-02).
#[derive(Debug, Clone, Copy)]
pub struct StaleFile {
    /// The file's stamps.
    pub peer: Freshness,
}

/// Muted line under a backups list that stopped at the listing cap (L-32).
pub const BACKUPS_TRUNCATED: &str = "This folder holds more than 10,000 entries. Only part of it \
     is listed, and old backups are not being tidied up.";

/// The stale-file strip's text, while the vault's `stale_vaults` flag is set (I-02, L-37).
pub const STALE_STRIP: &str = "This vault file is older than the version last seen on this Mac.";
/// Toast when "Keep this version" cannot accept the file now (L-37).
pub const KEEP_NOT_YET: &str = "Could not accept this version yet. Try again in a moment.";
/// Toast when a merged file is older than this Mac's anchor (I-02). Ours won the merge and
/// the write-back restores it on disk.
pub const STALE_ON_MERGE: &str =
    "An older vault file arrived from another device; your newer state was kept.";

/// A short, fixed label per event: never a path or error text (diagnostics prints it).
pub fn sync_event_label(event: &SyncEvent) -> &'static str {
    match event {
        SyncEvent::Merged(_) => "merged",
        SyncEvent::ChangedWhileLocked => "changed while locked",
        SyncEvent::ConflictAbsorbed { .. } => "conflict absorbed",
        SyncEvent::UnreadableConflict(_) => "unreadable conflict copy",
        SyncEvent::WaitingForBlobs { .. } => "waiting for attachments",
        SyncEvent::CorruptOnDisk => "corrupt on disk",
        SyncEvent::ForeignVault => "foreign vault ignored",
        SyncEvent::PrimaryMissing => "vault file missing",
        SyncEvent::CloudUnavailable => "cloud unavailable",
        SyncEvent::AttachmentsPruned(_) => "attachments pruned",
        SyncEvent::AttachmentsChanged => "attachments changed",
        SyncEvent::BackupTaken(_) => "backup taken",
        SyncEvent::BackupDeleted(_) => "backup deleted",
        SyncEvent::SaveBlocked(_) => "save blocked",
        SyncEvent::KeyMismatch => "key mismatch",
        SyncEvent::KeyRotatedOnDisk => "key rotated on disk",
        SyncEvent::Error(_) => "error",
        SyncEvent::BackupFailed { .. } => "backup failed",
        SyncEvent::PasswordChangedElsewhere => "password changed elsewhere",
        SyncEvent::KeyChangedByConflictCopy => "key changed by conflict copy",
        SyncEvent::KeyOfferedByConflictCopy(_) => "key offered by conflict copy",
    }
}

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

/// The unlock card's status line after a lock for a password change on another Mac
/// (owner decision 2026-12-04).
pub const PASSWORD_CHANGED_ELSEWHERE: &str =
    "The master password was changed on another Mac. Enter the new password.";

/// Toast on the Merged that follows re-entering the password after a key rotation.
pub const KEY_ROTATED_RESOLVED: &str = "Now using the vault's new key";

/// Toast when another process held the vault's save lock for too long (03 §2).
pub const SAVE_BUSY: &str = "Another process is writing this vault. Try again in a moment.";

/// Toast when the vault file changed while a save was writing it, and a retry is scheduled.
/// No path: the file is the open vault.
pub const SAVE_CHANGED_RETRYING: &str = "The vault changed while saving; retrying\u{2026}";

/// [`SAVE_CHANGED_RETRYING`] once the single retry has been used.
pub const SAVE_CHANGED: &str = "The vault changed while saving. Try again in a moment.";

impl SyncUi {
    /// True when a banner or prompt sits at the top of the detail column.
    pub fn has_banner(&self) -> bool {
        self.corrupt || self.waiting_for_cloud || self.key_mismatch || self.offers_key()
    }

    /// The key-offer prompt is up: an offer not dismissed, and no key mismatch (whose
    /// re-entry takes the offered copies itself).
    pub fn offers_key(&self) -> bool {
        self.key_offer && !self.key_mismatch
    }
}

impl AppState {
    /// Starts the watcher and applies the backup settings to a freshly installed vault.
    pub(super) fn attach_vault(&mut self) {
        self.apply_backup_settings();
        // This Mac's backups folder for this session, if it is claimed yet (L-39).
        self.apply_backups_root();
        let Some(vault) = self.vault.as_mut() else {
            return;
        };
        if let Err(e) = vault.start_watching() {
            // Not fatal: the vault still works, it just won't see other devices' changes.
            eprintln!("vault: file watcher failed: {e}");
            self.sync_status = SyncStatus::Error(error_text(&e).into());
        }
    }

    pub(super) fn apply_backup_settings(&mut self) {
        if let Some(vault) = self.vault.as_mut() {
            vault.set_backup_enabled(self.settings.backup_enabled);
            vault.set_retention_multiplier(self.settings.retention_multiplier);
        }
    }

    pub fn is_watching(&self) -> bool {
        self.vault.as_ref().is_some_and(SyncedVault::is_watching)
    }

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
    fn raise_save_blocked(&mut self, blocked: SaveBlocked) {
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
    fn folder_moved(&self, blocked: SaveBlocked) -> bool {
        blocked == SaveBlocked::ForeignVault
            && self
                .vault
                .as_ref()
                .is_some_and(SyncedVault::package_replaced)
    }

    /// Strip and status line for [`SyncError::UnsafePackageDir`] (L-05): saves and restores
    /// are refused until the entry is moved aside. Returns the strip's text.
    fn raise_unsafe_package_dir(&mut self, path: &Path) -> String {
        self.raise_repairable(unsafe_package_dir_message(path))
    }

    /// The Repair strip for a broken `.lock` or `vault.bin` of this package (L-33), the
    /// entry from [`AppState::session_broken_entry`]. Returns the strip's text.
    fn raise_unsafe_package_entry(&mut self, entry: &Path) -> String {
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
    fn lift_save_blocked(&mut self, cx: &mut Context<Self>) {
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

    /// [`Self::autosave_finished`] for view tests in other modules.
    #[cfg(test)]
    pub(crate) fn finish_autosave_for_test(
        &mut self,
        result: Result<(), SyncError>,
        cx: &mut Context<Self>,
    ) {
        self.autosave_finished(result, cx);
    }

    /// I-02: whether `file` is older than this vault's anchor (its own, L-39: another
    /// file's anchor for this id is never consulted).
    pub(super) fn below_anchor(&self, file: Option<Freshness>) -> bool {
        let (Some(id), Some(peer)) = (self.vault_id, file) else {
            return false;
        };
        let now = text::now_millis();
        local::owned(&self.settings.freshness_seen, id, self.local_tag())
            .is_some_and(|seen| seen.within(now).is_newer_than(&peer))
    }

    /// L-37: sets or clears this vault's persistent stale-file flag in settings.json; never
    /// another file's flag for this id (L-39).
    pub(super) fn set_stale_flag(&mut self, on: bool) {
        let (Some(id), Some(owner)) = (self.vault_id, self.write_owner()) else {
            return;
        };
        let stale = &mut self.settings.stale_vaults;
        let changed = if on {
            local::owned(stale, id, Some(owner.tag)).is_none()
                && local::put(stale, id, owner, local::StaleMark {})
        } else {
            local::remove_owned(stale, id, Some(owner.tag))
        };
        if changed {
            self.write_settings();
        }
    }

    /// The stale-file strip is up: the open vault is unlocked and its own flag is set
    /// (L-37, L-39). It stays through saves, merges, lock and relaunch; another vault, or
    /// another file with this id, does not show it.
    pub fn stale_strip(&self) -> bool {
        !self.locked
            && self.vault_id.is_some_and(|id| {
                local::owned(&self.settings.stale_vaults, id, self.local_tag()).is_some()
            })
    }

    /// "Keep this version" on the stale-file strip: the file now on disk becomes the
    /// baseline. The anchor is set to it (lowered: the one case besides a restore) and
    /// the flag cleared, both saved to settings.json.
    /// The vault is busy, re-keyed elsewhere, holds edits a save could not write, or
    /// vault-sync has no verified file: the strip stays and [`KEEP_NOT_YET`] says so. A
    /// dirty vault is saved first, so the anchor never lands below what is on screen.
    pub fn keep_this_version(&mut self, cx: &mut Context<Self>) {
        if !self.stale_strip() {
            return;
        }
        if self.busy.is_some() || self.sync.key_mismatch {
            return self.show_toast(KEEP_NOT_YET, cx);
        }
        if self.vault.as_ref().is_some_and(SyncedVault::is_dirty) {
            self.save_now(cx);
        }
        let file = self
            .vault
            .as_ref()
            .filter(|v| !v.is_dirty())
            .and_then(SyncedVault::on_disk_freshness);
        if !self.reset_freshness(file) {
            return self.show_toast(KEEP_NOT_YET, cx);
        }
        cx.notify();
    }

    /// Makes the anchor exactly `file` and clears the stale-file flag (Keep, restore).
    /// Returns false, changing nothing, without a verified file (`None`).
    pub(super) fn reset_freshness(&mut self, file: Option<Freshness>) -> bool {
        if file.is_none() {
            return false;
        }
        self.anchor_freshness(file, true);
        self.set_stale_flag(false);
        true
    }

    /// "Show backups" on the stale-file strip: Settings ▸ Sync & Backup. The strip stays.
    pub fn show_backups(&mut self, cx: &mut Context<Self>) {
        self.settings_tab = SYNC_TAB;
        self.open_settings(true, cx);
    }

    /// I-02, merge path: [`Self::below_anchor`], recorded in `sync.stale_file`; returns
    /// true unless the same file was already flagged (one toast per file).
    pub(super) fn check_freshness(&mut self, file: Option<Freshness>) -> bool {
        let Some(peer) = file.filter(|_| self.below_anchor(file)) else {
            return false;
        };
        let repeat = self.sync.stale_file.is_some_and(|f| f.peer == peer);
        self.sync.stale_file = Some(StaleFile { peer });
        !repeat
    }

    /// I-02: raises this vault's anchor to the file as last read or written. Called only
    /// right after this app wrote it (a successful save); vault-sync reports `None` for a
    /// file it has not authenticated, which raises nothing.
    /// Written straight to settings.json: nothing else changes, so nothing to apply.
    pub(super) fn raise_freshness(&mut self) {
        let file = self.vault.as_ref().and_then(SyncedVault::on_disk_freshness);
        self.anchor_freshness(file, false);
    }

    /// [`Self::raise_freshness`] to `file`, an authenticated file (as an unlock opened it,
    /// or a merge's `peer`), instead of the file as last read.
    pub(super) fn raise_freshness_to(&mut self, file: Option<Freshness>) {
        self.anchor_freshness(file, false);
    }

    /// Raises the anchor to `file`, or with `reset` makes it exactly `file` (a restore is a
    /// deliberate rollback, the one case that lowers it). Stamps more than a day ahead of
    /// the clock are ignored, and a stored anchor past that bound is healed (L-38).
    fn anchor_freshness(&mut self, file: Option<Freshness>, reset: bool) {
        if let (Some(id), Some(owner)) = (self.vault_id, self.write_owner()) {
            self.anchor_freshness_for(id, owner, file, reset);
        }
    }

    /// [`Self::anchor_freshness`] for vault `id` of the vault `owner`, which need not be the
    /// one showing. Another file's anchor for `id` is neither raised nor lowered (L-39).
    pub(super) fn anchor_freshness_for(
        &mut self,
        id: vault_core::Uuid,
        owner: LocalSession,
        file: Option<Freshness>,
        reset: bool,
    ) {
        let Some(file) = file else {
            return;
        };
        let now = text::now_millis();
        let map = &mut self.settings.freshness_seen;
        let current = match map.get(&id) {
            None => FreshnessSeen::default(),
            Some(_) => match local::owned(map, id, Some(owner.tag)) {
                Some(seen) => *seen,
                None => return,
            },
        };
        let base = if reset {
            Default::default()
        } else {
            current.within(now)
        };
        let raised = base.raised_within(&file, now);
        if raised != current || !map.contains_key(&id) {
            local::put(map, id, owner, raised);
            self.write_settings();
        }
    }

    /// Bookkeeping after any save attempt by the app. Returns the error message, if any.
    pub(super) fn record_save(&mut self, result: Result<(), SyncError>) -> Option<String> {
        match result {
            Ok(()) => {
                self.sync.stale_file = None;
                self.raise_freshness();
                self.sync.save_failing = false;
                self.sync.save_blocked = None;
                self.sync.corrupt = false;
                self.sync.waiting_for_cloud = false;
                self.sync.last_saved = Some(SystemTime::now());
                self.sync_status = SyncStatus::Idle;
                // A password change whose save was deferred is on disk now (04 §2).
                self.seal_pending();
                None
            }
            // Not transient (03 §2 read cap): the status line keeps the reason until a save
            // succeeds, and the tick does not retry (`save_failing`).
            Err(SyncError::VaultTooLarge { bytes, cap }) => {
                self.sync.save_failing = true;
                let message = vault_too_large_message(bytes, cap);
                self.sync_status = SyncStatus::Error(message.clone().into());
                self.sync.save_blocked = Some(SaveBlockedNotice {
                    message: message.clone().into(),
                    offers_trash: true,
                    offers_repair: false,
                    offers_backups: false,
                    offers_open_vault: false,
                    refused_by_sync: false,
                });
                Some(message)
            }
            Err(SyncError::UnsafePackageDir(path)) => Some(self.raise_unsafe_package_dir(&path)),
            Err(e) if let Some(entry) = self.session_broken_entry(&e) => {
                Some(self.raise_unsafe_package_entry(&entry))
            }
            // Transient: toasted only. A reason already on the strip stays while saves
            // keep failing (the status line keeps it too); a new run of failures, after a
            // success or an unlock reset `save_failing`, drops a stale one.
            Err(e) => {
                if !self.sync.save_failing {
                    self.sync.save_blocked = None;
                }
                self.sync.save_failing = true;
                Some(error_text(&e))
            }
        }
    }

    /// Saves now if dirty, toasting a failure. Used by autosave.
    pub(super) fn save_now(&mut self, cx: &mut Context<Self>) {
        let Some(vault) = self.vault.as_mut() else {
            return;
        };
        if !vault.is_dirty() {
            return;
        }
        // The sweep runs before every write, so content past its 30 days (or brought back
        // by a merge) never reaches disk.
        self.expire_trash();
        let Some(vault) = self.vault.as_mut() else {
            return;
        };
        let result = vault.save();
        self.autosave_finished(result, cx);
    }

    /// Bookkeeping and toast for one autosave attempt. A save that waited out another
    /// process's lock, or found the file changed while writing it (the vault stays dirty,
    /// nothing was overwritten), is retried once, `AUTOSAVE_DEBOUNCE` later.
    pub(super) fn autosave_finished(
        &mut self,
        result: Result<(), SyncError>,
        cx: &mut Context<Self>,
    ) {
        // The save's pre-write merge may have changed histories in memory, failed or not;
        // its `Merged` event waits for the next poll (finding 43).
        self.bump_history_gen();
        let busy = matches!(result, Err(SyncError::SaveLockTimeout(_)));
        let changed = matches!(result, Err(SyncError::PrimaryChangedDuringSave(_)));
        let too_large = matches!(result, Err(SyncError::VaultTooLarge { .. }));
        let unsafe_dir = match &result {
            Err(SyncError::UnsafePackageDir(_)) => true,
            Err(e) => self.session_broken_entry(e).is_some(),
            Ok(()) => false,
        };
        // Only a busy lock or a racing writer is worth one retry; a too-large vault is
        // refused the same way until it shrinks.
        let retry = (busy || changed) && !self.sync.busy_retried && !self.locked;
        let was_failing = self.sync.save_failing;
        if let Some(e) = self.record_save(result) {
            if busy {
                self.show_toast(SAVE_BUSY, cx);
            } else if changed {
                let message = if retry {
                    SAVE_CHANGED_RETRYING
                } else {
                    SAVE_CHANGED
                };
                self.show_toast(message, cx);
            } else if too_large {
                // The longer-lived danger toast, once on entering the failing state; later
                // refusals (one per edit) leave the reason to the status line.
                if !was_failing {
                    self.set_toast(Toast::danger(e));
                }
            } else if unsafe_dir {
                // Once, like too large; a plain toast so Repair's outcome replaces it.
                if !was_failing {
                    self.show_toast(e, cx);
                }
            } else {
                self.show_toast(format!("Could not save: {e}"), cx);
            }
        }
        self.sync.busy_retried = retry;
        if retry {
            self.schedule_autosave(cx);
        }
        cx.notify();
    }

    /// One tick of sync work: poll the watcher, then apply every queued event.
    pub(super) fn poll_sync(&mut self, cx: &mut Context<Self>) {
        #[cfg(test)]
        self.poll_log
            .push((self.locked, self.clipboard_deadline.is_some()));
        // The vault is inside a background task: leave its events queued until it is back,
        // or a Merged would refresh against no vault and empty the listing mid-edit.
        if self.busy.is_some_and(Busy::holds_unlocked_vault) {
            return;
        }
        let drained = self.vault.as_mut().map_or(0, SyncedVault::poll);
        // A reload may have merged; its event is handled below, this covers it at once.
        if drained > 0 {
            self.bump_history_gen();
        }
        let events: Vec<SyncEvent> = self
            .sync_events
            .as_ref()
            .map(|rx| rx.try_iter().collect())
            .unwrap_or_default();
        let cloud_failed = events.contains(&SyncEvent::CloudUnavailable);
        for event in events {
            self.handle_sync_event(event, cx);
        }
        // An offered copy that went (deleted, judged again) takes the prompt with it.
        if self.sync.key_offer {
            self.show_key_offers();
        }
        if drained > 0 && !cloud_failed && self.sync.waiting_for_cloud {
            self.sync.waiting_for_cloud = false;
            cx.notify();
        }
        // A file not readable as a vault (missing, evicted, being replaced): re-read every
        // tick until it is, so the Touch ID offer returns once vault-sync has it (I-27).
        if self.locked && !matches!(self.touch.disk_format, Some(DiskFormat::Version(_))) {
            let before = self.touch.disk_format;
            self.refresh_format();
            if self.touch.disk_format != before {
                cx.notify();
            }
        }
        self.lift_save_blocked(cx);
        // Dirty with nothing scheduled: a corrupt file to rewrite, or work deferred to
        // unlock. A save that keeps failing (key mismatch, blocked) is not retried here;
        // the next edit schedules one and shows its error.
        let needs_save = !self.locked
            && !self.autosave_pending
            && !self.sync.save_failing
            && !self.sync.key_mismatch
            && self.vault.as_ref().is_some_and(SyncedVault::is_dirty);
        if needs_save {
            self.schedule_autosave(cx);
        }
    }

    /// Before the vault is dropped (close, switch) or the process ends (quit): the events
    /// still queued, those of the lock's own save included, are handled for
    /// `PasswordChangedElsewhere` only, so its requirement is recorded for this vault. The
    /// rest would be dropped with the receiver anyway; their toasts mean nothing now.
    pub(super) fn handle_queued_password_change(&mut self, cx: &mut Context<Self>) {
        let adopted = self.sync_events.as_ref().is_some_and(|rx| {
            rx.try_iter()
                .any(|e| e == SyncEvent::PasswordChangedElsewhere)
        });
        if adopted {
            self.handle_sync_event(SyncEvent::PasswordChangedElsewhere, cx);
        }
    }

    /// Every event queued so far, taken out of the receiver (for a caller that must see
    /// them before the vault is shown, then hands the rest to [`Self::handle_sync_event`]).
    pub(super) fn drain_sync_events(&mut self) -> Vec<SyncEvent> {
        self.sync_events
            .as_ref()
            .map(|rx| rx.try_iter().collect())
            .unwrap_or_default()
    }

    /// `ConflictAbsorbed` / `WaitingForBlobs`: the copy's items are already in the open
    /// vault. Refresh, autosave and re-check the slot either way; toast [`VAULT_UPDATED`],
    /// as for `Merged`, only when this merge changed something (owner decisions
    /// 2026-11-30, 2026-12-01: no file name, no word for the copy).
    fn conflict_merged(&mut self, changed: bool, cx: &mut Context<Self>) {
        self.vault_changed();
        self.refresh_backups();
        if !self.locked && self.vault.as_ref().is_some_and(SyncedVault::is_dirty) {
            self.schedule_autosave(cx);
        }
        if changed {
            self.show_toast(VAULT_UPDATED, cx);
        }
        if self.recheck_touch_slot() {
            self.show_toast(super::touch_id::SLOT_GONE, cx);
        }
    }

    /// Applies one `SyncEvent` (05 §3). Safe in every state: locked, editing, choose screen.
    pub fn handle_sync_event(&mut self, event: SyncEvent, cx: &mut Context<Self>) {
        self.sync.last_event = Some((sync_event_label(&event), SystemTime::now()));
        match event {
            SyncEvent::Merged(vault_sync::MergeEvent { report, peer }) => {
                self.sync.key_mismatch = false;
                self.sync.key_mismatch_error = None;
                self.sync.key_mismatch_step = None;
                // A mismatch whose halfway entry upgraded the session, cleared by the
                // watcher (review XA7): the follow-up of the re-entry's success, same rules.
                if let Some(before) = self.sync.mismatch_from.take() {
                    let (bio, check) = (self.biometrics.clone(), self.touch_check());
                    let upgraded = (self.vault.as_mut()).and_then(|vault| {
                        super::upgraded_by_sync(vault, Some(before), &*bio, &check)
                    });
                    self.format_upgraded(upgraded);
                }
                self.vault_changed();
                self.mark_remote_edits();
                if std::mem::take(&mut self.sync.key_rotated) {
                    self.show_toast(KEY_ROTATED_RESOLVED, cx);
                } else if report.changed() {
                    self.show_toast(VAULT_UPDATED, cx);
                }
                if self.recheck_touch_slot() {
                    self.show_toast(super::touch_id::SLOT_GONE, cx);
                }
                // A peer that brought something in is a device that was offline, not a
                // rollback, even when its newest stamp is older than ours.
                if !report.changed() && self.check_freshness(Some(peer)) {
                    self.show_toast(STALE_ON_MERGE, cx);
                }
                // From the authenticated `peer` (L-38).
                self.raise_freshness_to(Some(peer));
                // vault-sync saves the merge itself; a clean vault means that save worked.
                if self.vault.as_ref().is_some_and(|v| !v.is_dirty()) {
                    // The write-back can carry local edits no app save wrote: anchor the
                    // file as written. vault-sync reports `None` for a file that has not
                    // opened with the vault key, which raises nothing.
                    self.raise_freshness();
                    self.sync.corrupt = false;
                    self.sync.waiting_for_cloud = false;
                    self.sync.save_failing = false;
                    self.clear_save_blocked();
                }
            }
            // vault-sync re-reads the file at the next unlock; its format version decides
            // the Touch ID offer now (I-27).
            SyncEvent::ChangedWhileLocked => self.refresh_format(),
            SyncEvent::ConflictAbsorbed { report, .. } => {
                self.conflict_merged(report.changed(), cx);
            }
            // 03 §6 step 4: merged, but the copy stays put until its blobs download;
            // `ConflictAbsorbed` follows once they do.
            // The copy's items are already merged into the open vault: refresh exactly as
            // `ConflictAbsorbed` does.
            // A conflict copy that does not parse or has an unsupported version stays in
            // place (03 §6): tell the user once, by file name only.
            SyncEvent::UnreadableConflict(path) => {
                self.show_toast(unreadable_conflict_message(&path, self.locked), cx);
            }
            SyncEvent::WaitingForBlobs { report, .. } => self.conflict_merged(report.changed(), cx),
            SyncEvent::CorruptOnDisk => {
                self.sync.corrupt = true;
                if !self.locked {
                    // vault-sync marked the vault dirty; the autosave rewrites the file.
                    self.schedule_autosave(cx);
                }
            }
            SyncEvent::ForeignVault => {
                self.show_toast("Ignored a different vault in this folder", cx);
            }
            // vault.bin vanished while unlocked: vault-sync keeps the vault and marks it
            // dirty, so an autosave writes the file again (03 §8).
            SyncEvent::PrimaryMissing => {
                if !self.locked {
                    self.schedule_autosave(cx);
                }
                self.show_toast("The vault file went missing. It will be written again.", cx);
            }
            SyncEvent::CloudUnavailable => self.sync.waiting_for_cloud = true,
            // Orphan blobs deleted after a save: nothing the user needs to see.
            SyncEvent::AttachmentsPruned(_) => {}
            // A blob arrived, downloaded or went: no toast and no `vault_changed` (the
            // vault did not change; an edit, the selection and scroll stay). Icon images
            // rescan (rejected ids retried once); the rows' state tags and item windows
            // redraw from the `notify` below.
            SyncEvent::AttachmentsChanged => self.icon_blobs_changed(),
            SyncEvent::BackupTaken(path) => {
                eprintln!("vault: backup taken: {}", path.display());
                self.refresh_backups();
            }
            SyncEvent::BackupDeleted(_) => self.refresh_backups(),
            // 03 §3: the file on disk must not be overwritten. vault-sync emits this when it
            // first sees such a file and on refused saves; a refused save already toasted
            // through `record_save`, so only the first sighting toasts. The status line
            // keeps the reason until a save succeeds, and autosave stops retrying.
            SyncEvent::SaveBlocked(blocked) => {
                if !self.sync.save_failing {
                    let folder = self.folder_moved(blocked);
                    self.show_toast(save_blocked_message(&blocked, folder), cx);
                }
                self.raise_save_blocked(blocked);
                // Locked, a newer (or no longer supported older) version's file would
                // otherwise go unnoticed: the next unlock opens the last readable copy and
                // the strip is cleared by it. The unlock card says so instead (05 §2.2);
                // `unlocked` and a vault switch clear it.
                if self.locked
                    && let Some(card) = super::UnlockBlocked::from_save_blocked(blocked)
                {
                    self.unlock_blocked = Some(card);
                }
            }
            // Both mean the cached key no longer opens the file on disk (a password change
            // or a key rotation elsewhere, or a rollback, which looks the same). vault-sync
            // keeps the in-memory edits and refuses to save; the inline prompt asks for the
            // password, and `unlock` merges our edits into the on-disk vault. Locked: the
            // next unlock re-reads the file anyway.
            SyncEvent::KeyMismatch | SyncEvent::KeyRotatedOnDisk => {
                if !self.locked {
                    self.sync.key_mismatch = true;
                    self.sync.key_mismatch_error = None;
                    self.sync.key_rotated = event == SyncEvent::KeyRotatedOnDisk;
                }
            }
            // This Mac's `<vault id>` backups folder is a symlink: every save would retry
            // and fail the same way, so no toast; the backups list shows the error.
            SyncEvent::BackupFailed {
                unsafe_dir: true, ..
            } => self.refresh_backups(),
            SyncEvent::BackupFailed { message, .. } => self.sync_error(message, cx),
            // The re-entry's own refusal, which vault-sync also emits: the prompt words it.
            SyncEvent::Error(message) if said_by_the_prompt(&message) => {}
            SyncEvent::Error(message) => self.sync_error(message, cx),
            // A merge adopted another Mac's master password (or KDF) change: lock here too
            // (owner decision 2026-12-04), through the one lock path (saves, or keeps an
            // Unsaved backup), and require the new password: no Touch ID until a password
            // unlock, persisted for this vault (`password_changed`). `poll_sync` leaves
            // events queued while a task holds the vault, so this runs once the vault is
            // back. Already locked (an auto-lock, sleep or a task that returned locked
            // before this was handled): the requirement is recorded all the same.
            // A conflicted copy opened with the password handed the session its key (03 §6,
            // review W-b). The session already holds that key and saves under it: no
            // password prompt, no lock.
            SyncEvent::KeyChangedByConflictCopy => {
                if !self.locked && !self.sync.key_change_applied {
                    self.key_taken_from_copy(cx);
                }
            }
            // A copy the password opened would replace the key: left in place and offered
            // (owner decision 2026-12-22 on review W-b). Once per copy content, so a new
            // one brings back a prompt dismissed with "Not now".
            SyncEvent::KeyOfferedByConflictCopy(path) => {
                let dismissed = self.sync.offers_dismissed.iter().position(|p| *p == path);
                if let Some(i) = dismissed {
                    self.sync.offers_dismissed.swap_remove(i);
                } else if !self.locked {
                    self.show_key_offers();
                }
            }
            SyncEvent::PasswordChangedElsewhere => {
                if !self.locked {
                    self.lock(cx);
                    // After the lock, which clears the session's toasts: the merge's
                    // "updated" toast means nothing on the unlock screen.
                    if !self.danger_toast_showing() {
                        self.toast = None;
                    }
                }
                self.require_password_unlock();
            }
        }
        cx.notify();
    }

    /// [`SyncEvent::Error`] (errors without a typed event: watcher failures, merge
    /// write-backs) and a [`SyncEvent::BackupFailed`] other than an unsafe folder. While
    /// the save-blocked strip is up, the status line keeps its text (the two always agree);
    /// the error still toasts (05 §2.2), unlocked only.
    ///
    /// Free text that can name attacker-chosen files anywhere in it (security review
    /// 2026-12-04 L-53), so no limit on a file name can be applied inside it: the status
    /// line keeps [`error_text`] (Settings, unlocked only); the toast is that text cut to
    /// [`TOAST_DETAIL_MAX`] after a fixed lead-in ([`sync_problem_message`]); while locked
    /// there is no toast (the unlock screen shows no
    /// file-derived text), and the status line still has it after the unlock.
    fn sync_error(&mut self, message: String, cx: &mut Context<Self>) {
        let message = error_text(plain_refusals(message));
        if self.sync.save_blocked.is_none() {
            self.sync_status = SyncStatus::Error(message.clone().into());
        }
        // A lock that lost unsaved edits already shows a danger toast; keep it.
        if !self.locked && !self.toast.as_ref().is_some_and(|t| t.danger) {
            self.show_toast(sync_problem_message(&message), cx);
        }
    }

    /// [`SyncEvent::KeyChangedByConflictCopy`], unlocked: as after this Mac's own key
    /// replacement (`rotation.rs`), this Mac's Touch ID setup goes (Keychain item and
    /// policy entry: its enclave slot wrapped the old key) and this vault's local state
    /// moves to the new key's tag (L-39), so the next unlock finds it this vault's. The
    /// notice is an instruction (`keep`): the copy's own "Vault updated" toast, which
    /// follows (`ConflictAbsorbed` comes after this event), joins it instead of replacing it.
    fn key_taken_from_copy(&mut self, cx: &mut Context<Self>) {
        if let Some(toast) = self.take_copy_key(cx) {
            self.set_toast(toast);
        }
    }

    /// [`Self::key_taken_from_copy`]'s cleanup, returning its notice.
    fn take_copy_key(&mut self, cx: &mut Context<Self>) -> Option<Toast> {
        let id = self.vault_id?;
        let old = self.local;
        // I-31: only a Touch ID setup of this session's own is ours to remove.
        let had_touch = self.owned_policy().is_some();
        if had_touch && let Err(e) = self.biometrics.unenroll(id) {
            eprintln!("vault: could not remove the Touch ID Keychain item: {e}");
        }
        if let Some(mut vault) = self.vault.take() {
            self.rotation_effects(id, old, &mut vault, cx);
            self.vault = Some(vault);
        }
        let message = if had_touch {
            format!("{KEY_FROM_COPY} {}", local::TOUCH_ID_AGAIN)
        } else {
            KEY_FROM_COPY.to_owned()
        };
        Some(Toast {
            keep: true,
            ..Toast::window(message)
        })
    }

    /// The key-offer prompt from the vault's offers; nothing while the vault is in a task.
    pub(super) fn show_key_offers(&mut self) {
        if let Some(vault) = self.vault.as_ref() {
            let offers = vault.key_offers();
            self.sync.key_offer = !self.locked && !offers.is_empty();
            self.sync.offers_shown = offers;
        }
    }

    /// "Not now": the prompt goes until the next unlock or a new offer; the copy stays.
    /// It holds for the copies on screen: the unlock's own offer events, which may still
    /// be queued, are handled now (or, behind a task holding the vault, matched to those
    /// copies), so only a copy reported later (another path, or other bytes: vault-sync
    /// reports once per content) brings the prompt back.
    pub fn dismiss_key_offer(&mut self, cx: &mut Context<Self>) {
        if self.busy == Some(Busy::Reverifying) {
            return;
        }
        self.sync.key_offer = false;
        self.sync.offers_dismissed = std::mem::take(&mut self.sync.offers_shown);
        if !self.busy.is_some_and(Busy::holds_unlocked_vault) {
            self.poll_sync(cx);
            self.sync.offers_dismissed.clear();
        }
        self.sync.key_offer_error = None;
        cx.notify();
    }

    /// "Continue" in the key-offer prompt: the explicit step that takes a copy's key with
    /// the master password (03 §6 "Key offers"), off the main thread under the re-entry's
    /// busy state. Its events are handled when it returns: the key change runs this Mac's
    /// cleanup, accepted as this vault's key at any epoch since the user confirmed it.
    pub fn accept_key_offers(&mut self, password: SecretString, cx: &mut Context<Self>) {
        if self.busy.is_some() || self.locked || !self.sync.offers_key() {
            return;
        }
        let Some(mut vault) = self.take_vault() else {
            return;
        };
        self.sync.key_offer_error = None;
        self.run_bg_cx(
            Busy::Reverifying,
            cx,
            move || {
                let result = vault.accept_key_from_copies(&password);
                (vault, result)
            },
            |this, (vault, result), outcome, cx| {
                this.key_offers_accepted(vault, result, outcome, cx);
            },
        );
    }

    fn key_offers_accepted(
        &mut self,
        mut vault: SyncedVault,
        result: Result<KeyAcceptance, SyncError>,
        outcome: Outcome,
        cx: &mut Context<Self>,
    ) {
        match (outcome, result) {
            (Outcome::Closed, _) => self.report_lock(None, &super::lock_vault(&mut vault)),
            (Outcome::Locked, result) => {
                self.vault = Some(vault);
                // The key was taken and saved: the cleanup now, before the lock, so the
                // next unlock finds this Mac's state under it; the notice waits for it.
                if result.is_ok_and(|done| done.key_changed)
                    && let Some(toast) = self.take_copy_key(cx)
                {
                    self.hold_for_unlock(toast);
                }
                // The step's queued events, read while locked (they change nothing now).
                self.poll_sync(cx);
                if let Some(vault) = self.vault.as_mut() {
                    let lock = super::lock_vault(vault);
                    self.report_lock(None, &lock);
                }
            }
            (Outcome::Fresh, Ok(done)) => {
                self.vault = Some(vault);
                // Review 2026-12-22 W2: the key change's cleanup before the step's events,
                // one of which (`PasswordChangedElsewhere`) may lock; a lock keeps the notice
                // for the next unlock.
                let notice = done.key_changed.then(|| self.take_copy_key(cx)).flatten();
                if let Some(toast) = notice.clone() {
                    self.set_toast(toast);
                }
                self.sync.key_change_applied = done.key_changed;
                self.poll_sync(cx);
                self.sync.key_change_applied = false;
                if let Some(toast) = notice.filter(|_| self.locked) {
                    self.hold_for_unlock(toast);
                }
                self.show_key_offers();
                if self.sync.key_offer && done.merged == 0 && done.tried > 0 {
                    self.sync.key_offer_error = Some(KEY_OFFER_NOT_COMBINED.into());
                }
            }
            (Outcome::Fresh, Err(e)) => {
                self.vault = Some(vault);
                self.sync.key_offer_error = Some(super::error_message(&e).into());
            }
        }
    }

    /// Marks edit-buffer rows (and the title) that the user touched and that changed
    /// remotely since editing began. The user's value still wins on save.
    fn mark_remote_edits(&mut self) {
        let Mode::Edit(buffer) = &self.mode else {
            return;
        };
        let stored: Option<Item> = self
            .unlocked_vault()
            .and_then(|v| v.get(buffer.item.id))
            .cloned();
        let Some(stored) = stored else {
            return;
        };
        if let Mode::Edit(buffer) = &mut self.mode {
            buffer.touch();
            buffer.mark_remote(&stored);
        }
    }

    /// "Re-keyed on another device" prompt: verify the password on a background thread;
    /// vault-sync then adopts the on-disk vault and merges ours into it.
    pub fn resolve_key_mismatch(&mut self, password: SecretString, cx: &mut Context<Self>) {
        if self.busy.is_some() || self.locked || !self.sync.key_mismatch {
            return;
        }
        let Some(mut vault) = self.take_vault() else {
            return;
        };
        // The file on disk may be another file with this vault id: its save on the thread
        // takes no snapshot until the new key is judged (L-39); every arm below decides the
        // root before it locks.
        super::local_backups::unclaimed(&mut vault);
        let (id, prev) = (self.vault_id, self.local);
        self.sync.key_mismatch_error = None;
        // The version this mismatch started at: an earlier entry may have upgraded the
        // session already (`SessionUpgraded`), and versions only rise.
        let before = match (self.sync.mismatch_from, super::format_before(&vault)) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        self.sync.mismatch_from = before;
        let env = self.unlock_env();
        self.run_bg(
            Busy::Reverifying,
            cx,
            move || {
                // L-57: no password change adopted from another Mac by this task's merges
                // (the unlock's, or the save's pre-write merge below).
                let watch = ProofWatch::before_events(&vault);
                let result = vault.unlock(&password);
                // The header the password just proved (the one the unlock adopted): the
                // save below must not replace it.
                let proved = result.is_ok().then(|| ProofWatch::before_unchanged(&vault));
                // L-01: the file's costs, to name a changed KDF on a wrong password.
                let on_disk = match result {
                    Err(SyncError::Vault(vault_core::VaultError::WrongPassword)) => {
                        super::on_disk_kdf(&vault)
                    }
                    _ => None,
                };
                // The edits made during the mismatch could not be saved. Write them now,
                // on this thread, so a lock, close or quit during the Argon2 window cannot
                // drop them (vault-sync's `lock` only preserves them while mismatched).
                let saved = match result {
                    Ok(()) if vault.is_dirty() => Some(vault.save()),
                    _ => None,
                };
                let proven = proved.is_some_and(|p| p.holds(&vault)) && watch.holds(&vault);
                // An upgrade vault-sync made on the way (03 §5 "Key epoch"): the Keychain
                // half of the app's own upgrade, here, once the entry succeeded and its merge
                // is saved (never on a halfway step, review W1); the rest on the main thread.
                let done = result.is_ok() && !saved.as_ref().is_some_and(Result::is_err);
                let upgraded = done
                    .then(|| super::upgraded_by_sync(&mut vault, before, &*env.bio, &env.check))
                    .flatten();
                (vault, result, saved, on_disk, proven, upgraded)
            },
            move |this, (mut vault, result, saved, on_disk, proven, upgraded), outcome| match (
                outcome, result,
            ) {
                (Outcome::Closed, _) => {
                    let save_error = saved.and_then(Result::err).map(error_text);
                    if let Some(e) = &save_error {
                        eprintln!("vault: could not save after re-entering the password: {e}");
                    }
                    // No longer the open vault: judged without writing settings; unknown
                    // goes to the separate folder, never the owner's.
                    let foreign = match (id, super::local_of(&vault)) {
                        (Some(id), Some(mine)) => this.judged_foreign(id, mine, prev),
                        _ => true,
                    };
                    vault.set_backups_dir(this.backups_root_for(foreign));
                    let lock = super::lock_vault(&mut vault);
                    this.report_lock(save_error.as_deref(), &lock);
                }
                (Outcome::Locked, result) => {
                    this.vault = Some(vault);
                    // The key this session now holds, maybe rotated elsewhere (L-39);
                    // claimed (or the old root put back) before the lock keeps edits.
                    match &result {
                        Ok(()) => {
                            let session = this.vault.as_ref().and_then(super::local_of);
                            this.claim_local(session, true);
                            // A password proof under the key now held: resealed (04 §2),
                            // unless another Mac's header was adopted meanwhile (L-57).
                            if proven {
                                this.password_proven();
                            }
                            this.format_upgraded(upgraded);
                        }
                        Err(_) => this.apply_backups_root(),
                    }
                    let save_error = saved.and_then(|r| this.record_save(r));
                    // Merged and written after all: nothing of this Mac's waits in a copy.
                    if result.is_ok() && save_error.is_none() {
                        this.sync.locked_in_mismatch = false;
                    }
                    if let Some(vault) = this.vault.as_mut() {
                        let lock = super::lock_vault(vault);
                        this.report_lock(save_error.as_deref(), &lock);
                    }
                }
                (Outcome::Fresh, Ok(())) => {
                    let session = super::local_of(&vault);
                    this.vault = Some(vault);
                    // A key rotated on another device: this session held the old tag, so
                    // its entries follow the new one (L-39, `local.rs`).
                    this.claim_local(session, true);
                    if proven {
                        this.password_proven();
                    }
                    // Keychain item, policy and toast as after the app's own upgrade.
                    this.format_upgraded(upgraded);
                    this.sync.key_mismatch = false;
                    this.sync.key_mismatch_step = None;
                    this.sync.mismatch_from = None;
                    if let Some(e) = saved.and_then(|r| this.record_save(r)) {
                        this.set_toast(Toast::window(format!("Could not save: {e}")));
                    }
                    this.vault_changed();
                }
                (Outcome::Fresh, Err(e)) => {
                    this.vault = Some(vault);
                    // Still the session it was: its root back.
                    this.apply_backups_root();
                    // Halfway through a merge across versions (03 §5 "Key epoch"): not an
                    // error but the next password to enter; the prompt stays.
                    match e {
                        SyncError::SessionUpgraded => {
                            this.sync.key_mismatch_step = Some(ENTER_FILE_PASSWORD);
                        }
                        SyncError::StaleKeyEpoch { upgraded: false } => {
                            this.sync.key_mismatch_step = Some(ENTER_OWN_PASSWORD_FIRST);
                        }
                        e => {
                            this.sync.key_mismatch_error =
                                Some(this.unlock_error_message(&e, on_disk).into());
                        }
                    }
                }
            },
        );
    }

    /// Re-reads the backups directory for the Sync & Backup tab.
    ///
    /// An armed "Delete this backup?" and the restore prompt stay on their backup when it
    /// is still listed: they hold its path, so a row that slides into their place never
    /// inherits them, and the confirm's guard keeps its start (owner report 2026-12-04: the
    /// previous delete's `BackupDeleted` reload disarmed the next row's confirm mid-guard).
    /// They go when their backup is no longer listed.
    pub fn refresh_backups(&mut self) {
        self.reload_backups();
        let listed = |p: &PathBuf, s: &Self| s.sync.backups.iter().any(|b| &b.path == p);
        if self
            .sync
            .delete_confirm
            .as_ref()
            .is_some_and(|p| !listed(p, self))
        {
            self.sync.delete_confirm = None;
        }
        // A running restore already holds its file; its prompt carries the outcome. A
        // folder that could not be listed is not a deleted backup: the prompt stays and
        // its Restore reports that error (as before).
        let gone = self.busy != Some(Busy::Restoring)
            && self.sync.backups_error.is_none()
            && self
                .sync
                .restore
                .as_ref()
                .is_some_and(|r| !listed(&r.backup, self));
        if gone {
            self.sync.restore = None;
        }
    }

    fn reload_backups(&mut self) {
        self.sync.backups_truncated = false;
        let Some(vault) = self.vault.as_ref() else {
            self.sync.backups.clear();
            self.sync.backups_error = None;
            return;
        };
        match vault.backups() {
            Ok(list) => {
                self.sync.backups = list.into_iter().filter(|b| b.validated).collect();
                self.sync.backups_error = None;
                self.sync.backups_truncated = vault.backups_truncated();
            }
            // E.g. `UnsafePackageDir` for a symlinked `<vault id>` folder on this Mac, which
            // Repair (a package tool) cannot fix: one plain sentence, no path, no strip.
            Err(e) => {
                eprintln!("vault: could not list backups: {}", error_text(&e));
                self.sync.backups.clear();
                self.sync.backups_error = Some(LOCAL_BACKUPS_UNUSABLE.into());
            }
        }
    }

    /// "Back up now": snapshot the file on disk regardless of policy. Works while locked.
    pub fn backup_now(&mut self, cx: &mut Context<Self>) {
        let Some(vault) = self.vault.as_mut() else {
            return;
        };
        let result = vault.backup_now();
        // A file that is not this session's state is merged and saved first (finding 43).
        self.bump_history_gen();
        match result {
            Ok(path) => {
                let name = disk_name(&path);
                self.show_toast(format!("Backed up to {name}"), cx);
            }
            Err(SyncError::UnsafePackageDir(_)) => self.show_toast(LOCAL_BACKUPS_UNUSABLE, cx),
            Err(e) => self.show_toast(format!("Backup failed: {}", error_text(&e)), cx),
        }
        self.refresh_backups();
        cx.notify();
    }

    /// "Restore…" on a backup row. Restoring discards the edit buffer, so it goes through
    /// the unsaved-changes guard first; the guard's prompt lives in the editor, so the
    /// sheet closes while it is up and reopens here after "Discard".
    pub fn request_restore(&mut self, backup: PathBuf, cx: &mut Context<Self>) {
        if self.refuse_while_replacing(cx) {
            return;
        }
        if self.locked || !self.listed_and_validated(&backup) {
            return;
        }
        if !self.guard(Navigation::Restore(backup.clone()), cx) {
            self.settings_open = false;
            cx.notify();
            return;
        }
        self.settings_tab = SYNC_TAB;
        self.settings_open = true;
        self.sync.delete_confirm = None;
        self.sync.restore = Some(RestorePrompt {
            backup,
            asking_password: false,
            error: None,
        });
        self.arm_confirm(cx);
        cx.notify();
    }

    /// True only for an entry of the Settings backups list that vault-sync tied to this
    /// vault (L-04): an unknown entry, or a path not in the list at all, is never opened
    /// or restored.
    pub(crate) fn listed_and_validated(&self, backup: &Path) -> bool {
        self.sync
            .backups
            .iter()
            .any(|b| b.path == backup && b.validated)
    }

    /// "Replace…" in the confirm: ask for the backup's master password next.
    pub fn confirm_restore(&mut self, cx: &mut Context<Self>) {
        // Ignored for a moment after the prompt appears (I-21).
        if !self.confirm_settled(cx) {
            return;
        }
        if let Some(r) = self.sync.restore.as_mut() {
            r.asking_password = true;
            r.error = None;
            cx.notify();
        }
    }

    pub fn cancel_restore(&mut self, cx: &mut Context<Self>) {
        if self.sync.restore.take().is_some() {
            cx.notify();
        }
    }

    /// Runs `restore_from` on a background thread (it unlocks the backup with Argon2).
    pub fn restore_backup(&mut self, password: SecretString, cx: &mut Context<Self>) {
        if self.busy.is_some() || self.locked {
            return;
        }
        let Some(backup) = self.sync.restore.as_ref().map(|r| r.backup.clone()) else {
            return;
        };
        // An edit may have started since the confirm (the sheet does not block ⌘E).
        if !self.guard(Navigation::Restore(backup.clone()), cx) {
            self.settings_open = false;
            cx.notify();
            return;
        }
        // The session's format: a backup at a newer one is refused until a password unlock
        // upgrades the session (vault-sync's `check_version`), which is not file damage.
        let session_version = self.unlocked_vault().map(|v| v.header().format_version);
        let Some(mut vault) = self.take_vault() else {
            return;
        };
        let task_backup = backup.clone();
        self.run_bg_cx(
            Busy::Restoring,
            cx,
            move || {
                let result = vault.restore_from(&task_backup, &password);
                (vault, result)
            },
            move |this, (mut vault, result), outcome, cx| match (outcome, result) {
                (Outcome::Closed, _) => this.report_lock(None, &super::lock_vault(&mut vault)),
                (Outcome::Locked, result) => {
                    let lock = super::lock_vault(&mut vault);
                    this.vault = Some(vault);
                    this.sync.restore = None;
                    match result {
                        Err(e) => {
                            this.set_toast(Toast::window(format!(
                                "Restore failed: {}",
                                error_text(&e)
                            )));
                        }
                        // The next unlock needs the backup's password: say so here too.
                        Ok(RestoreOutcome::Replaced) => {
                            this.set_toast(Toast::window(RESTORE_REPLACED));
                        }
                        Ok(RestoreOutcome::Restamped { .. }) => {}
                    }
                    this.report_lock(None, &lock);
                }
                (Outcome::Fresh, Ok(restore)) => {
                    this.vault = Some(vault);
                    this.restored(&backup, restore, cx);
                }
                // vault-sync's typed refusal, or core's passed through as it is.
                (
                    Outcome::Fresh,
                    Err(
                        SyncError::RestoreStampExhausted
                        | SyncError::Vault(VaultError::RestoreRefused(
                            RestoreRefusal::StampExhausted,
                        )),
                    ),
                ) => {
                    this.vault = Some(vault);
                    if let Some(r) = this.sync.restore.as_mut() {
                        r.error = Some(RESTORE_EXHAUSTED.into());
                    }
                }
                // vault-sync refuses a backup from a later vault key than the open file's
                // (security scan 2026-12-05 finding 77): said in the prompt.
                (Outcome::Fresh, Err(SyncError::RestoreFromLaterKey { .. })) => {
                    this.vault = Some(vault);
                    if let Some(r) = this.sync.restore.as_mut() {
                        r.error = Some(RESTORE_LATER_KEY.into());
                    }
                }
                (Outcome::Fresh, Err(SyncError::Vault(VaultError::UnsupportedVersion(v))))
                    if session_version.is_some_and(|s| s < v)
                        && v <= vault_core::FORMAT_VERSION =>
                {
                    this.vault = Some(vault);
                    if let Some(r) = this.sync.restore.as_mut() {
                        r.error = Some(RESTORE_UNLOCK_FIRST.into());
                    }
                }
                // L-05: a planted package entry refuses every restore until repaired. This
                // Mac's own backups folder is not the package's: the prompt shows its error.
                (Outcome::Fresh, Err(SyncError::UnsafePackageDir(path)))
                    if !this.local_dir.as_ref().is_some_and(|d| path.starts_with(d)) =>
                {
                    this.vault = Some(vault);
                    this.sync.restore = None;
                    this.raise_unsafe_package_dir(&path);
                    this.set_toast(Toast::window(REPAIR_FIRST));
                }
                (Outcome::Fresh, Err(SyncError::UnsafePackageDir(_))) => {
                    this.vault = Some(vault);
                    if let Some(r) = this.sync.restore.as_mut() {
                        r.error = Some(LOCAL_BACKUPS_UNUSABLE.into());
                    }
                }
                (Outcome::Fresh, Err(e)) => {
                    this.vault = Some(vault);
                    // L-33: likewise for a broken `.lock` or `vault.bin`.
                    if let Some(entry) = this.session_broken_entry(&e) {
                        this.sync.restore = None;
                        this.raise_unsafe_package_entry(&entry);
                        this.set_toast(Toast::window(REPAIR_FIRST));
                    } else if let Some(r) = this.sync.restore.as_mut() {
                        r.error = Some(super::error_message(&e).into());
                    }
                }
            },
        );
    }

    /// The trash button on a backup row: show the row's inline confirm. Works while
    /// locked (deleting a file needs no key); waits while the vault is in a task.
    pub fn request_delete_backup(&mut self, backup: PathBuf, cx: &mut Context<Self>) {
        // Only a row of the list, like Open and Restore (L-04).
        if self.busy.is_some() || self.vault.is_none() || !self.listed_and_validated(&backup) {
            return;
        }
        self.sync.restore = None;
        self.sync.delete_confirm = Some(backup);
        self.arm_confirm(cx);
        cx.notify();
    }

    pub fn cancel_delete_backup(&mut self, cx: &mut Context<Self>) {
        if self.sync.delete_confirm.take().is_some() {
            cx.notify();
        }
    }

    /// "Delete" in the confirm: removes the backup file from this Mac's folder (03 §8).
    /// No undo. Runs on the main thread with the vault in place: an unlink, after
    /// vault-sync re-lists the folder (header reads only, no lock). Taking the vault into a task would blank the list and detail
    /// while it ran.
    pub fn confirm_delete_backup(&mut self, cx: &mut Context<Self>) {
        // Delete sits where the trash button was: the second click of a double-click, or
        // a repeated key, lands here and is ignored for a moment (I-21).
        if self.busy.is_some() || !self.confirm_settled(cx) {
            return;
        }
        let Some(backup) = self.sync.delete_confirm.take() else {
            return;
        };
        let Some(vault) = self.vault.as_mut() else {
            cx.notify();
            return;
        };
        let result = vault.delete_backup(&backup);
        self.refresh_backups();
        if let Err(e) = result {
            let reason = delete_failure_reason(&e, &backup);
            self.show_toast(
                format!("Could not delete backup: {}", error_text(&reason)),
                cx,
            );
        }
        cx.notify();
    }

    /// "Repair" on the save-blocked strip (L-05, L-33): vault-sync renames a planted
    /// non-folder `backups` or `attachments` entry, or a non-regular `.lock` or `vault.bin`,
    /// aside (never deletes), then the dirty vault saves (recreating a moved `vault.bin`).
    /// Runs on the main thread like delete: one or two renames, under the save lock (which
    /// can wait up to its 10 s timeout if another process is writing).
    pub fn repair_vault_package(&mut self, cx: &mut Context<Self>) {
        if self.busy.is_some() {
            return;
        }
        let Some(vault) = self.vault.as_mut() else {
            return;
        };
        let result = vault.repair_package();
        self.refresh_backups();
        match result {
            Ok(moved) if !moved.is_empty() => {
                self.sync.save_failing = false;
                self.clear_save_blocked();
                let n = moved.len();
                self.show_toast(format!("Moved {n} item(s) aside; saving again."), cx);
                if !self.locked {
                    self.save_now(cx);
                }
            }
            Ok(_) => self.show_toast(NOTHING_TO_REPAIR, cx),
            Err(e) => self.show_toast(super::package_repair::repair_failed_message(&e), cx),
        }
        cx.notify();
    }

    /// After a successful restore (owner decision 2026-12-02, "A1"). Either way the edit
    /// buffer is gone (the guard discarded it before the restore started) and everything
    /// derived from the vault is stale.
    ///
    /// - [`RestoreOutcome::Restamped`]: the backup's content is a change made now, under
    ///   this session's password and key. Nothing went backwards, so no local-state claim
    ///   and no freshness reset. Saved: booked like any save (the anchor moves forward) and,
    ///   the file now being newer than the anchor, the stale-file flag goes. Not saved: the
    ///   content is in memory and dirty, and vault-sync's queued save errors are applied at
    ///   once, so the status line or strip shows what any failed save shows; the error's
    ///   toast wins over [`RESTORE_NOT_SAVED`], which shows only when no error toasted.
    ///   No trash sweep here: the before-write hook sweeps in the restore's save (and in
    ///   the retry), and a restore leaves every trashed item at a fresh `deleted_at`.
    /// - [`RestoreOutcome::Replaced`]: this Mac now uses the backup file as it was, with
    ///   that backup's password and key: judged like an unlock, the anchor reset to it, then
    ///   locked (the password may differ from the one this session was unlocked with).
    pub(super) fn restored(
        &mut self,
        backup: &Path,
        outcome: RestoreOutcome,
        cx: &mut Context<Self>,
    ) {
        let name = disk_name(backup);
        // Every restore that ran closes Settings, so the vault and the toast show (owner
        // decision 2026-12-22), saved or not; a refused one keeps the prompt open.
        self.settings_open = false;
        self.leave_edit_mode();
        self.discard_prompt = None;
        self.delete_confirm = None;
        self.generator_target = None;
        match outcome {
            RestoreOutcome::Restamped { report, saved, .. } => {
                self.sync.restore = None;
                self.sync.busy_retried = false;
                if saved {
                    self.record_save(Ok(()));
                    self.set_stale_flag(false);
                }
                self.vault_changed();
                // A pre-restore snapshot row is new.
                self.refresh_backups();
                if saved {
                    self.set_toast(Toast::window(restored_message(&name, report.trashed)));
                } else {
                    // A stale ordinary toast must not pass for the save error's.
                    if !self.danger_toast_showing() {
                        self.toast = None;
                    }
                    self.poll_sync(cx);
                    if self.toast.is_none() {
                        self.set_toast(Toast::window(format!(
                            "Restored from {name}. {RESTORE_NOT_SAVED}"
                        )));
                    }
                }
            }
            RestoreOutcome::Replaced => {
                self.sync = SyncUi {
                    last_saved: Some(SystemTime::now()),
                    ..SyncUi::default()
                };
                // The file is the backup now: the lock line no longer applies (XA2).
                self.set_lock_notice(None);
                self.sync_status = SyncStatus::Idle;
                // The restored file may carry another key (a backup from before a rotation,
                // or a planted file this password opens): judged like an unlock, never
                // re-claiming (L-39). Only the vault the entries belong to resets them.
                let session = self.vault.as_ref().and_then(super::local_of);
                self.claim_local(session, false);
                // The file went back to the backup: the anchor becomes the restored file
                // and the stale-file strip goes (L-37).
                let file = self.vault.as_ref().and_then(SyncedVault::on_disk_freshness);
                self.reset_freshness(file);
                self.vault_changed();
                self.expire_trash();
                self.refresh_backups();
                self.lock(cx);
                self.set_toast(Toast::window(RESTORE_REPLACED));
            }
        }
    }
}

/// Longest disk-derived file name shown in a toast or title, in characters.
pub const DISK_NAME_MAX: usize = 60;

/// A file name from disk (backup, export target) made safe for a toast or a
/// window title: the final path component only, never the full path, with control, bidi
/// and invisible format characters replaced and cut to [`DISK_NAME_MAX`] (security review
/// 2026-11-26 L-11). Every disk-derived name in UI text goes through this.
pub fn disk_name(path: &Path) -> String {
    path.file_name().map_or_else(
        || "unnamed".into(),
        |n| text::sanitize_line(&n.to_string_lossy(), DISK_NAME_MAX),
    )
}

/// Longest error text shown in a toast, a strip or the status line, in characters.
pub const ERROR_TEXT_MAX: usize = 200;

/// Longest free error text in a toast that can name a file from disk anywhere in it (a
/// sync error, the save error in the lock toast), in characters: [`DISK_NAME_MAX`]
/// (security review 2026-12-04 L-53). The status line keeps [`ERROR_TEXT_MAX`].
pub const TOAST_DETAIL_MAX: usize = DISK_NAME_MAX;

/// The unlocked toast for a free-text sync error: the app's words first, then the
/// cleaned text (from [`error_text`]) quoted and cut to [`TOAST_DETAIL_MAX`] (owner
/// decision 2026-12-04, L-53).
pub fn sync_problem_message(clean: &str) -> String {
    format!("Sync problem: \u{201c}{}\u{201d}", toast_detail(clean))
}

/// [`error_text`] output cut to [`TOAST_DETAIL_MAX`] for a toast.
pub fn toast_detail(clean: &str) -> String {
    text::truncate(clean, TOAST_DETAIL_MAX)
}

/// Bytes of an error's `Display` output read at most before it is cleaned and cut: a
/// `Malformed` error can be megabytes long (security review 2026-11-28 I-17).
const ERROR_READ_MAX: usize = 4096;

/// Error text from vault-core, vault-sync or the system made safe for a toast, a strip,
/// the status line or an inline error (security review 2026-11-28 L-36): such text can
/// carry file names an attacker chose (any `vault*.bin` in the package) and data from a
/// malformed file. Control, bidi and invisible format characters are replaced as
/// [`disk_name`] does, every absolute path is cut to its final component, and the whole
/// is cut to [`ERROR_TEXT_MAX`] characters with an ellipsis. Every error-derived text in
/// UI goes through this; text built from a known path uses [`disk_name`].
pub fn error_text(error: impl std::fmt::Display) -> String {
    use std::fmt::Write as _;
    let mut raw = BoundedText(String::new());
    // Err only when the cap is reached: the text read so far is kept.
    let _ = write!(raw, "{error}");
    let clean = text::sanitize_line(&raw.0, usize::MAX);
    text::truncate(&final_components(&clean), ERROR_TEXT_MAX)
}

/// A `fmt::Write` sink that keeps the first [`ERROR_READ_MAX`] bytes (whole characters)
/// and then refuses more, which stops the formatting.
struct BoundedText(String);

impl std::fmt::Write for BoundedText {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        let room = ERROR_READ_MAX - self.0.len();
        if s.len() <= room {
            self.0.push_str(s);
            return Ok(());
        }
        let mut end = room;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        self.0.push_str(&s[..end]);
        Err(std::fmt::Error)
    }
}

/// `s` with every absolute path cut to its final component. A path is a `/`, a `~/` or a
/// `file:///` URL at the start of the text or after a space, quote, bracket, `=` or
/// replaced character. It ends at [`path_end`]; within that span the prefix and every
/// folder go, and the text after it is kept as it is, so an error's cause stays readable
/// (`Input/output error`, `read/write`, dates). A folder name holding `": "` or a dotted
/// word followed by a space ends the span early, so its tail can show: never more than
/// the final component of the recognised path, and the overall cap bounds it.
fn final_components(s: &str) -> String {
    let opens = |i: usize| {
        s[..i]
            .chars()
            .next_back()
            .is_none_or(|p| p.is_whitespace() || "\"'([<=\u{201c}\u{2018}\u{fffd}".contains(p))
    };
    // (where the removed prefix starts, the path's root `/`)
    let starts: Vec<(usize, usize)> = s
        .char_indices()
        .filter_map(|(i, c)| {
            let rest = &s[i..];
            let root = match c {
                '/' => i,
                '~' if rest.starts_with("~/") => i + 1,
                'f' | 'F'
                    if rest
                        .get(..8)
                        .is_some_and(|p| p.eq_ignore_ascii_case("file:///")) =>
                {
                    i + 7
                }
                _ => return None,
            };
            opens(i).then_some((i, root))
        })
        .collect();
    let mut out = String::with_capacity(s.len());
    let mut copied = 0;
    for (k, &(from, root)) in starts.iter().enumerate() {
        let limit = starts.get(k + 1).map_or(s.len(), |&(next, _)| next);
        let path = &s[root..path_end(s, root, limit)];
        let Some(mut cut) = path.rfind('/') else {
            continue;
        };
        // A trailing slash names the folder before it.
        if path[cut + 1..]
            .chars()
            .next()
            .is_none_or(|c| c.is_whitespace() || ":\"')]>\u{201d}\u{2019}".contains(c))
        {
            match path[..cut].rfind('/') {
                Some(prev) => cut = prev,
                None if root > from => {}
                None => continue,
            }
        }
        out.push_str(&s[copied..from]);
        copied = root + cut + 1;
    }
    out.push_str(&s[copied..]);
    out
}

/// Where the path starting at `root` ends, at most `limit`: the first `": "` (the usual
/// separator before an error's cause), or the first whitespace after a component that
/// holds a `.` (a file name: `vault 2.bin is too large`), whichever comes first.
fn path_end(s: &str, root: usize, limit: usize) -> usize {
    let span = &s[root..limit];
    let mut dotted = false;
    for (i, c) in span.char_indices() {
        match c {
            ':' if span[i + 1..].starts_with(' ') => return root + i,
            '/' => dotted = false,
            '.' => dotted = true,
            c if c.is_whitespace() && dotted => return root + i,
            _ => {}
        }
    }
    limit
}

/// Toast for [`SyncEvent::UnreadableConflict`], by [`disk_name`]; without the name while
/// locked (security review 2026-12-04 L-53: no file-derived text on the unlock screen).
fn unreadable_conflict_message(path: &Path, locked: bool) -> String {
    if locked {
        return "Could not read the conflict copy. It was left in place.".into();
    }
    let name = disk_name(path);
    format!("Could not read the conflict copy \u{201c}{name}\u{201d}. It was left in place.")
}

/// Strip text for [`SyncError::UnsafePackageDir`] (L-05), by [`disk_name`].
pub fn unsafe_package_dir_message(path: &Path) -> String {
    let name = disk_name(path);
    format!(
        "Not saving: \u{201c}{name}\u{201d} inside the vault package is not a folder. Repair \
         moves it aside."
    )
}

/// The Settings backups list (and a restore or Back up now refused for the same reason)
/// when this Mac's backups folder cannot be listed or is a symlink.
pub const LOCAL_BACKUPS_UNUSABLE: &str = "The backups folder on this Mac cannot be used.";

/// Toast when another device's changes came in: a merge, or a merged conflicted copy.
pub const VAULT_UPDATED: &str = "Vault updated from another device";

/// Toast when Repair found nothing to move.
pub const NOTHING_TO_REPAIR: &str = "Nothing to repair.";

/// Toast when a restore is refused until the package is repaired (L-05).
pub const REPAIR_FIRST: &str = "Repair the vault package first.";

/// The restore confirm in Settings (and so for the backup viewer's Replace, which opens it).
/// Owner decision 2026-12-02 ("A1"): a restore is a change made now and wins on every Mac.
pub const RESTORE_CONFIRM: &str = "Replace the current vault with this backup? Every Mac that \
     syncs this vault goes back to it too. Items not in the backup move to Recently Deleted. \
     The current vault is backed up first.";

/// Appended to "Restored from <name>." when the restore's save failed.
pub const RESTORE_NOT_SAVED: &str = "Not saved yet.";

/// Toast for [`RestoreOutcome::Replaced`]: the vault locks right after it.
pub const RESTORE_REPLACED: &str = "This Mac now uses the backup file as it was. Its password \
     is the one that backup was saved with.";

/// The restore prompt's error for [`SyncError::RestoreStampExhausted`].
pub const RESTORE_EXHAUSTED: &str =
    "This backup cannot be restored over the current vault. Open it and copy items across instead.";

/// The restore prompt's error for [`SyncError::RestoreFromLaterKey`].
pub const RESTORE_LATER_KEY: &str = "This backup was saved after the vault key was replaced, \
     and the vault file open here still uses the earlier key. It cannot be restored over this \
     file.";

/// The restore prompt's error for a backup at a newer format than the open session (it was
/// unlocked with Touch ID only since the update; a password unlock upgrades it, 01 §9).
pub const RESTORE_UNLOCK_FIRST: &str = "To restore this backup, lock Vault and unlock it with \
     your master password first, then restore it again.";

/// Key-mismatch prompt after [`SyncError::SessionUpgraded`]: this Mac's copy took the
/// password and is ready; the file's password merges the two.
pub const ENTER_FILE_PASSWORD: &str = "This Mac's copy of the vault is now up to date. Enter \
     the password your other Mac uses for this vault to combine the two.";

/// Key-mismatch prompt after [`SyncError::StaleKeyEpoch`] `{ upgraded: false }`: the
/// password opened the file, not this Mac's copy, which needs its own password first.
pub const ENTER_OWN_PASSWORD_FIRST: &str = "That password opens the vault file but not this \
     Mac's copy. Enter the password you last used on this Mac first, then that one again.";

/// [`SyncError::StaleKeyEpoch`] `{ upgraded: true }`: refused even after the upgrade (not
/// expected). A real error: the prompt stays and nothing was merged.
pub const COULD_NOT_COMBINE: &str = "Could not combine this Mac's copy with the vault file. \
     Your changes stay on this Mac; locking keeps them as a backup copy.";

/// The unlock card's line after a lock while a key mismatch stood (format 5 package 6,
/// review C1), by [`mismatch_lock_notice`]. Only the kind is kept, in memory and in
/// `Settings::lock_notices` (no secrets), so the line outlives a quit (review XA2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LockNotice {
    KeepThisMac,
    CopyAcross,
    KeptCopy,
    NotKept,
}

/// Content of a `lock_notices` entry (a struct: `Tagged` flattens its value).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockNoticeMark {
    pub notice: LockNotice,
}

impl LockNotice {
    pub fn text(self) -> &'static str {
        match self {
            Self::KeepThisMac => LOCKED_KEEP_THIS_MAC,
            Self::CopyAcross => LOCKED_COPY_ACROSS,
            Self::KeptCopy => LOCKED_KEPT_COPY,
            Self::NotKept => LOCKED_NOT_KEPT,
        }
    }
}

/// This Mac held the later key. Whether this Mac's password opens the older file is not
/// known at the lock (the same password under other slot ids looks like a changed one,
/// review XA1), so the line names both outcomes: refused, the card's restore puts the
/// Unsaved edits copy back; accepted, the copy's items can be copied across once the open
/// vault's key epoch is no lower than the copy's ([`AppState::backup_key_is_later`]), which
/// one more key replacement gives when this Mac was one replacement ahead (a stated limit,
/// owner decision 2026-12-22, 05).
pub const LOCKED_KEEP_THIS_MAC: &str = "Vault locked before this Mac's changes were combined \
     with the vault file, which uses an older key. To keep this Mac's version, enter this \
     Mac's password. If it is refused, choose Restore from a backup\u{2026} and the Unsaved \
     edits copy. If it opens the vault, the copy's items can be copied across once the vault \
     key has been replaced again.";
/// The file holds the later key (replaced on another Mac) and this Mac had unsaved edits:
/// the file's password unlocks as usual and the copy's items can be copied across.
pub const LOCKED_COPY_ACROSS: &str = "Vault locked before this Mac's changes were combined \
     with the vault file, whose key was replaced on another Mac. Unlock with that Mac's \
     password, then open the Unsaved edits copy in Settings \u{25b8} Sync & Backup with this \
     Mac's password and copy the items across.";
/// Equal key epochs: only what is certain.
pub const LOCKED_KEPT_COPY: &str = "Vault locked before this Mac's changes were combined \
     with the vault file. They were kept as an Unsaved edits copy, which opens with the \
     password you used on this Mac.";
/// The lock could not keep them (`LockOutcome::Unpreserved`).
pub const LOCKED_NOT_KEPT: &str = "Vault locked before this Mac's changes were combined with \
     the vault file. They could not be kept.";

/// The unlock card's line for a lock that began during a key mismatch. `keys`: the session
/// against the file as the lock found them. None when nothing of this Mac's is at stake:
/// the lock kept nothing, or the file holds the later key and the session had no unsaved
/// edit (the Mac that replaced the key had everything this Mac saved).
pub(super) fn mismatch_lock_notice(
    keys: super::KeysAtLock,
    outcome: &vault_sync::LockOutcome,
) -> Option<LockNotice> {
    use std::cmp::Ordering;
    use vault_sync::LockOutcome;
    if keys.later == Ordering::Less && !keys.dirty {
        return None;
    }
    match outcome {
        LockOutcome::Clean => None,
        LockOutcome::Unpreserved(_) => Some(LockNotice::NotKept),
        LockOutcome::Snapshotted(_) => Some(match keys.later {
            Ordering::Greater => LockNotice::KeepThisMac,
            Ordering::Less => LockNotice::CopyAcross,
            Ordering::Equal => LockNotice::KeptCopy,
        }),
    }
}

/// Toast when a conflicted copy opened with the password handed the session its key (03
/// §6); [`super::local::TOUCH_ID_AGAIN`] follows when this Mac's Touch ID setup went.
pub const KEY_FROM_COPY: &str = "This vault's key was updated from another copy of it.";

/// The key-offer prompt (05 §3, owner decision 2026-12-22 on review W-b).
pub const KEY_OFFER: &str = "A conflicted copy of this vault was saved with another vault key. \
     If you replaced the vault key on another Mac, enter the master password to combine it \
     and use that key here. If you did not, choose Not now: the copy stays where it is.";
/// The key-offer prompt's red line when the password was right but no copy was combined
/// (one costlier to open than the vault file, 03 §6 M-11).
pub const KEY_OFFER_NOT_COMBINED: &str =
    "The copy could not be combined with this vault. It stays where it is.";

/// A conflicted copy's merge refused across versions (`could not merge <name>: <refusal>`),
/// in place of vault-sync's wording: the copy is tried again at the next password unlock.
pub const COPY_NEEDS_PASSWORD: &str = "it was saved under another password or key; lock Vault \
     and unlock it with your master password to try again";

/// The Display of the typed refusals vault-sync also sends as free text.
fn refusal_texts() -> [String; 2] {
    [false, true].map(|upgraded| SyncError::StaleKeyEpoch { upgraded }.to_string())
}

/// `SyncEvent::Error` that is exactly a refusal the key-mismatch re-entry returned (vault-sync
/// emits it beside the error): the prompt already says what to do.
fn said_by_the_prompt(message: &str) -> bool {
    refusal_texts().iter().any(|t| t == message)
}

/// `message` with vault-sync's words for a refused merge across versions replaced by
/// [`COPY_NEEDS_PASSWORD`] (no "format version" or "epoch" on screen).
fn plain_refusals(message: String) -> String {
    refusal_texts().iter().fold(message, |m, raw| {
        m.replace(raw.as_str(), COPY_NEEDS_PASSWORD)
    })
}

/// Toast for a saved [`RestoreOutcome::Restamped`]: "Restored from <name>", then how many
/// items live before the restore went to Recently Deleted (absent from the backup or only
/// in its trash), when any did.
pub(super) fn restored_message(name: &str, trashed: usize) -> String {
    match trashed {
        0 => format!("Restored from {name}"),
        1 => format!("Restored from {name}. 1 item not in the backup moved to Recently Deleted."),
        n => {
            format!("Restored from {name}. {n} items not in the backup moved to Recently Deleted.")
        }
    }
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
fn save_blocked_message(blocked: &SaveBlocked, folder: bool) -> &'static str {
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

/// Status line and toast for [`SyncError::VaultTooLarge`]: the serialised vault is over the
/// vault-file read cap (03 §2), so vault-sync refused to write it. Attachments are separate
/// blobs and do not count; notes, other field values and their history do, including items in
/// Recently Deleted.
pub fn vault_too_large_message(bytes: u64, cap: u64) -> String {
    const MIB: u64 = 1024 * 1024;
    format!(
        "The vault is too large to save ({} MiB, limit {} MiB). Remove large notes or field \
         values (also from Recently Deleted); until then, changes are not saved.",
        bytes.div_ceil(MIB),
        cap / MIB
    )
}

/// Why `delete_backup` failed, without the backup's path (05 §2.5).
fn delete_failure_reason(e: &SyncError, backup: &Path) -> String {
    match e {
        SyncError::Io { source, .. } => source.to_string(),
        SyncError::SaveLockTimeout(_) => SAVE_BUSY.into(),
        other => {
            let message = other.to_string();
            let mut scrubbed = message.replace(&backup.display().to_string(), &disk_name(backup));
            if let Some(dir) = backup.parent().filter(|d| !d.as_os_str().is_empty()) {
                scrubbed = scrubbed.replace(&dir.display().to_string(), "backups");
            }
            scrubbed
        }
    }
}

impl Toast {
    /// A window toast built without a `Context` (background-task completions), up for
    /// its length ([`toast_ttl`]). The 1 s tick expires it.
    pub(super) fn window(message: impl Into<SharedString>) -> Self {
        let message = message.into();
        Self {
            ttl: toast_ttl(&message),
            message,
            shown_at: std::time::Instant::now(),
            place: ToastPlace::Window,
            danger: false,
            keep: false,
            own: None,
        }
    }

    /// A window toast in the danger colour that stays up longer: unsaved edits were lost.
    pub(super) fn danger(message: impl Into<SharedString>) -> Self {
        let toast = Self::window(message);
        Self {
            danger: true,
            ttl: toast.ttl.max(DANGER_TOAST_TTL),
            ..toast
        }
    }
}

/// Long enough to read a data-loss warning twice.
const DANGER_TOAST_TTL: std::time::Duration = std::time::Duration::from_secs(10);

#[cfg(test)]
mod tests {
    //! Real `SyncedVault`s on a temp dir with the real watcher: device A is the app state,
    //! device B a second instance writing the same file. Waits are deadline loops around
    //! the app's tick, never bare sleeps for a positive assertion.

    use std::fs;
    use std::sync::Arc;
    use std::thread;
    use std::time::{Duration, Instant};

    use gpui::{AppContext as _, Entity, TestAppContext};
    use vault_core::{ExposeSecret as _, Field, FieldKind, KdfParams, MergeReport, Uuid};
    use vault_sync::NoopHooks;

    use super::super::session::AUTOSAVE_DEBOUNCE;
    use super::*;

    const PW: &str = "correct horse";
    const DEADLINE: Duration = Duration::from_secs(20);

    fn secret(s: &str) -> SecretString {
        SecretString::new(s.into())
    }

    /// App state unlocked on a vault with one login (username, password, url), plus a
    /// second unlocked instance of the same file.
    fn two_devices(dir: &Path, cx: &mut TestAppContext) -> (Entity<AppState>, SyncedVault, Uuid) {
        let path = dir.join("t.vault");
        let mut vault = SyncedVault::create(
            &path,
            &secret(PW),
            KdfParams::for_tests(),
            Uuid::new_v4(),
            Arc::new(NoopHooks),
        )
        .unwrap();
        let device = vault.device_id();
        let id = vault
            .edit(|v| {
                let mut gh = Item::new("GitHub", device, 10);
                gh.fields = vec![
                    Field::new("username", FieldKind::Text, secret("chris"), 10),
                    Field::new("password", FieldKind::Password, secret("old"), 10),
                    Field::new("url", FieldKind::Url, secret("https://github.com"), 10),
                ];
                v.insert(gh, 10)
            })
            .unwrap();
        vault.save().unwrap();
        let state = cx.new(|_| AppState::new(Uuid::new_v4(), Vec::new(), false));
        state.update(cx, |s, _| {
            s.install(vault, false);
            s.unlocked();
            s.selection = Some(id);
        });
        let mut other = SyncedVault::open(&path, Uuid::new_v4(), Arc::new(NoopHooks)).unwrap();
        other.unlock(&secret(PW)).unwrap();
        (state, other, id)
    }

    /// Ticks the app (poll + events) until `done` holds or the deadline passes.
    fn wait_for(
        state: &Entity<AppState>,
        cx: &mut TestAppContext,
        done: impl Fn(&AppState) -> bool,
    ) -> bool {
        let start = Instant::now();
        while start.elapsed() < DEADLINE {
            state.update(cx, |s, cx| s.tick(0.0, cx));
            if state.read_with(cx, |s, _| done(s)) {
                return true;
            }
            thread::sleep(Duration::from_millis(25));
        }
        false
    }

    fn set_remote(other: &mut SyncedVault, id: Uuid, name: &str, value: &str) {
        other
            .edit(|v| {
                // By id, found through core's name lookup (names are not identities).
                let field = v.get(id).and_then(|it| it.field(name)).map(|f| f.id);
                v.update(id, 20, |it| {
                    if let Some(f) = it.fields.iter_mut().find(|f| Some(f.id) == field) {
                        f.value = secret(value);
                    }
                })
            })
            .unwrap()
            .unwrap();
    }

    #[gpui::test]
    fn merged_during_edit_badges_only_touched_remote_fields(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, mut other, id) = two_devices(dir.path(), cx);
        state.update(cx, |s, cx| {
            s.begin_edit(cx);
            // Rows 0..3 are username, password, url. Touch username and password here.
            s.set_edit_value(0, secret("chris2"), cx);
            s.set_edit_value(1, secret("mine"), cx);
        });
        // Elsewhere: password (touched here) and url (untouched here) change.
        set_remote(&mut other, id, "password", "theirs");
        set_remote(&mut other, id, "url", "https://github.com/login");
        other.save().unwrap();

        assert!(wait_for(&state, cx, |s| {
            s.edit_buffer().is_some_and(|b| !b.remote_fields.is_empty())
        }));
        state.read_with(cx, |s, _| {
            let b = s.edit_buffer().unwrap();
            assert_eq!(
                b.remote_fields,
                vec![1],
                "only the touched, remotely changed row"
            );
            assert!(!b.remote_title);
            // The edit buffer is kept; the stored item has the remote values.
            assert_eq!(b.item.fields[1].value.expose_secret(), "mine");
            let stored = s.unlocked_vault().unwrap().get(id).unwrap();
            assert_eq!(
                stored.field("url").unwrap().value.expose_secret(),
                "https://github.com/login"
            );
            assert_eq!(
                s.toast.as_ref().map(|t| t.message.to_string()).as_deref(),
                Some("Vault updated from another device")
            );
        });

        // The user's edit wins on save; the untouched remote change survives.
        state.update(cx, |s, cx| s.save_edit(cx));
        state.read_with(cx, |s, _| {
            let stored = s.unlocked_vault().unwrap().get(id).unwrap();
            assert_eq!(
                stored.field("password").unwrap().value.expose_secret(),
                "mine"
            );
            assert_eq!(
                stored.field("url").unwrap().value.expose_secret(),
                "https://github.com/login"
            );
        });
    }

    #[gpui::test]
    fn synthetic_merge_marks_title_and_new_mode_is_ignored(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, _other, id) = two_devices(dir.path(), cx);
        let changed = MergeReport {
            updated: 1,
            ..MergeReport::default()
        };
        state.update(cx, |s, cx| {
            s.begin_edit(cx);
            s.set_edit_title("Mine".into(), cx);
            let vault = s.vault.as_mut().unwrap();
            vault
                .edit(|v| v.update(id, 30, |it| it.title = "Theirs".into()))
                .unwrap()
                .unwrap();
            s.handle_sync_event(SyncEvent::Merged(changed.into()), cx);
            let b = s.edit_buffer().unwrap();
            assert!(b.remote_title);
            assert!(b.remote_fields.is_empty());

            // During New: nothing to compare, nothing marked, no panic.
            s.cancel_edit(cx);
            s.begin_new(crate::templates::Template::Note, String::new(), cx);
            s.handle_sync_event(SyncEvent::Merged(changed.into()), cx);
            assert!(s.edit_buffer().unwrap().remote_fields.is_empty());
        });
    }

    #[gpui::test]
    fn missing_primary_is_written_again_by_autosave(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, _other, _) = two_devices(dir.path(), cx);
        let path = dir.path().join("t.vault").join("vault.bin");
        fs::remove_file(&path).unwrap();
        assert!(wait_for(&state, cx, |s| s
            .toast
            .as_ref()
            .is_some_and(|t| t.message.contains("went missing"))));
        cx.executor().advance_clock(AUTOSAVE_DEBOUNCE);
        cx.run_until_parked();
        let bytes = fs::read(&path).expect("vault.bin recreated");
        assert!(vault_core::LockedVault::parse(&bytes).is_ok());
        state.read_with(cx, |s, _| assert!(!s.vault.as_ref().unwrap().is_dirty()));
    }

    #[gpui::test]
    fn corrupt_banner_shows_and_clears_on_next_save(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, _other, _) = two_devices(dir.path(), cx);
        let path = dir.path().join("t.vault").join("vault.bin");
        // Rename in, so the watcher never sees a half-written file.
        let tmp = dir.path().join(".garbage.tmp");
        fs::write(&tmp, b"definitely not a vault").unwrap();
        fs::rename(&tmp, &path).unwrap();

        assert!(wait_for(&state, cx, |s| s.sync.corrupt));
        state.read_with(cx, |s, _| assert!(s.sync.has_banner()));
        // The autosave scheduled by the event rewrites the file from memory.
        cx.executor().advance_clock(AUTOSAVE_DEBOUNCE);
        cx.run_until_parked();
        state.update(cx, |s, cx| s.tick(0.0, cx));
        state.read_with(cx, |s, _| {
            assert!(!s.sync.corrupt, "a successful save clears the banner");
            assert!(s.sync.last_saved.is_some());
        });
        let bytes = fs::read(&path).unwrap();
        assert!(vault_core::LockedVault::parse(&bytes).is_ok());
    }

    /// L-01 through the key-mismatch prompt: a wrong password after another device changed
    /// the file's KDF costs names the change, as the unlock card does.
    #[gpui::test]
    fn key_mismatch_wrong_password_names_changed_kdf(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, mut other, _) = two_devices(dir.path(), cx);
        state.update(cx, |s, _| {
            let seen = super::super::KdfSeen::from(&KdfParams::for_tests());
            let tag = s.local_session().unwrap();
            s.settings
                .kdf_seen
                .insert(s.vault_id.unwrap(), super::super::Tagged::new(tag, seen));
        });
        let kdf = KdfParams {
            t_cost: 2,
            ..KdfParams::for_tests()
        };
        other
            .edit(|v| v.change_password(&secret(PW), &secret(PW), kdf, 40))
            .unwrap()
            .unwrap();
        // The key rotation is what the cached key notices (a password change alone keeps it).
        other
            .edit(|v| v.rotate_vault_key(&secret(PW), crate::text::now_millis()))
            .unwrap()
            .unwrap();
        other.save().unwrap();
        assert!(wait_for(&state, cx, |s| s.sync.key_mismatch));
        state.update(cx, |s, cx| s.resolve_key_mismatch(secret("wrong"), cx));
        cx.run_until_parked();
        state.read_with(cx, |s, _| {
            assert!(s.sync.key_mismatch, "prompt stays up");
            assert_eq!(
                s.sync.key_mismatch_error.as_deref(),
                Some(super::super::security::KDF_CHANGED)
            );
        });
    }

    #[gpui::test]
    fn key_mismatch_prompt_resolves_via_unlock(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, mut other, _) = two_devices(dir.path(), cx);
        other
            .edit(|v| v.rotate_vault_key(&secret(PW), crate::text::now_millis()))
            .unwrap()
            .unwrap();
        other
            .edit(|v| v.insert(Item::new("from b", Uuid::nil(), 40), 40))
            .unwrap();
        other.save().unwrap();

        assert!(wait_for(&state, cx, |s| s.sync.key_mismatch));
        // Saves fail until resolved, and say so.
        state.update(cx, |s, cx| {
            s.toggle_favorite(cx);
            s.save_now(cx);
            assert!(s.sync.save_failing);
            let toast = s.toast.as_ref().unwrap().message.to_string();
            assert!(toast.starts_with("Could not save"), "{toast}");
        });

        state.update(cx, |s, cx| s.resolve_key_mismatch(secret("wrong"), cx));
        cx.run_until_parked();
        state.read_with(cx, |s, _| {
            assert!(s.sync.key_mismatch, "prompt stays up");
            assert_eq!(
                s.sync.key_mismatch_error.as_deref(),
                Some("Wrong password. Try again.")
            );
            assert!(s.vault.is_some() && !s.locked);
        });

        state.update(cx, |s, cx| s.resolve_key_mismatch(secret(PW), cx));
        cx.run_until_parked();
        state.update(cx, |s, cx| s.tick(0.0, cx));
        state.read_with(cx, |s, _| {
            assert!(!s.sync.key_mismatch);
            assert!(s.sync.key_mismatch_error.is_none());
            let titles: Vec<_> = s
                .unlocked_vault()
                .unwrap()
                .items()
                .map(|i| i.title.clone())
                .collect();
            assert!(titles.contains(&"from b".to_owned()), "{titles:?}");
        });
        state.update(cx, |s, cx| s.save_now(cx));
        state.read_with(cx, |s, _| assert!(!s.sync.save_failing));
    }

    /// Rotates the key from the second device and waits for the app's prompt.
    fn rotate_elsewhere(
        state: &Entity<AppState>,
        other: &mut SyncedVault,
        cx: &mut TestAppContext,
    ) {
        other
            .edit(|v| v.rotate_vault_key(&secret(PW), crate::text::now_millis()))
            .unwrap()
            .unwrap();
        other.save().unwrap();
        assert!(wait_for(state, cx, |s| s.sync.key_mismatch));
    }

    #[gpui::test]
    fn lock_during_reverify_keeps_the_mismatch_edits_on_disk(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, mut other, id) = two_devices(dir.path(), cx);
        rotate_elsewhere(&state, &mut other, cx);
        state.update(cx, |s, cx| {
            s.toggle_favorite(cx);
            s.save_now(cx);
            assert!(s.sync.save_failing, "saves fail during the mismatch");
            s.resolve_key_mismatch(secret(PW), cx);
            // ⌘L lands while Argon2 runs, with the vault inside the task.
            s.lock(cx);
        });
        cx.run_until_parked();
        state.read_with(cx, |s, _| {
            assert!(s.locked && s.vault.is_some() && s.busy.is_none());
        });
        let mut reopened = SyncedVault::open(
            &dir.path().join("t.vault"),
            Uuid::new_v4(),
            Arc::new(NoopHooks),
        )
        .unwrap();
        reopened.unlock(&secret(PW)).unwrap();
        assert!(
            reopened.vault().unwrap().get(id).unwrap().favorite,
            "edit saved before lock"
        );
    }

    #[gpui::test]
    fn events_stay_queued_while_the_vault_is_in_a_task(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, _other, id) = two_devices(dir.path(), cx);
        state.update(cx, |s, cx| {
            s.begin_edit(cx);
            let mut vault = s.vault.take().unwrap();
            vault.backup_now().unwrap(); // emits BackupTaken
            s.busy = Some(Busy::Reverifying);
            s.tick(0.0, cx);
            assert_eq!(s.sync_events.as_ref().unwrap().len(), 1, "left queued");
            assert!(s.is_editing());
            assert_eq!(s.selection, Some(id));
            // Back from the task: the queue drains.
            s.vault = Some(vault);
            s.busy = None;
            s.tick(0.0, cx);
            assert!(s.sync_events.as_ref().unwrap().is_empty());
            assert!(!s.sync.backups.is_empty());
        });
    }

    /// The package's save lock held by "another process" (03 §2): the save waits out the
    /// lock timeout once (10 s in production, shortened here), toasts, and the autosave
    /// retries once 2 s later.
    #[gpui::test]
    fn busy_save_toasts_and_autosave_retries_once(cx: &mut TestAppContext) {
        vault_sync::shorten_lock_timeout_for_tests(Duration::from_millis(200));
        let dir = tempfile::tempdir().unwrap();
        let (state, _other, _) = two_devices(dir.path(), cx);
        let lock = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(dir.path().join("t.vault").join(".lock"))
            .unwrap();
        lock.lock().unwrap();
        state.update(cx, |s, cx| {
            s.toggle_favorite(cx);
            s.autosave = None;
            s.autosave_pending = false;
            s.save_now(cx);
            assert_eq!(s.toast.as_ref().unwrap().message.as_ref(), SAVE_BUSY);
            assert!(s.sync.save_failing && s.sync.busy_retried);
            assert!(s.autosave_pending, "one retry scheduled");
        });
        lock.unlock().unwrap();
        cx.executor().advance_clock(AUTOSAVE_DEBOUNCE);
        cx.run_until_parked();
        state.read_with(cx, |s, _| {
            assert!(!s.vault.as_ref().unwrap().is_dirty(), "the retry saved");
            assert!(!s.sync.save_failing && !s.sync.busy_retried);
        });

        // A retry that hits the lock again gives up until the next edit.
        let busy = || Err(SyncError::SaveLockTimeout(dir.path().join("t.vault")));
        state.update(cx, |s, cx| {
            s.autosave_finished(busy(), cx);
            assert!(s.sync.busy_retried && s.autosave_pending);
            s.autosave = None;
            s.autosave_pending = false;
            s.autosave_finished(busy(), cx);
            assert!(!s.autosave_pending, "no second retry");
            assert!(!s.sync.busy_retried, "the next edit's save may retry again");
            assert_eq!(s.toast.as_ref().unwrap().message.as_ref(), SAVE_BUSY);
        });
    }

    /// The file changed under a save (`PrimaryChangedDuringSave`): a path-free toast, the
    /// vault stays dirty, and the one scheduled retry saves it.
    #[gpui::test]
    fn changed_during_save_retries_once_without_the_path(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, _other, _) = two_devices(dir.path(), cx);
        let file = dir.path().join("t.vault").join("vault.bin");
        let changed = || Err(SyncError::PrimaryChangedDuringSave(file.clone()));
        state.update(cx, |s, cx| {
            s.toggle_favorite(cx);
            s.autosave = None;
            s.autosave_pending = false;
            // The save fails once with the error, as vault-sync reports it.
            s.autosave_finished(changed(), cx);
            let message = s.toast.as_ref().unwrap().message.to_string();
            assert_eq!(message, SAVE_CHANGED_RETRYING);
            assert!(!message.contains(&dir.path().display().to_string()));
            assert!(s.vault.as_ref().unwrap().is_dirty(), "still dirty");
            assert!(
                s.sync.busy_retried && s.autosave_pending,
                "one retry scheduled"
            );
        });
        // ...then the retry goes through the real autosave path and succeeds.
        cx.executor().advance_clock(AUTOSAVE_DEBOUNCE);
        cx.run_until_parked();
        state.read_with(cx, |s, _| {
            assert!(!s.vault.as_ref().unwrap().is_dirty(), "the retry saved");
            assert!(!s.sync.save_failing && !s.sync.busy_retried);
        });
        // Failing again right after a retry gives up until the next edit.
        state.update(cx, |s, cx| {
            s.autosave_finished(changed(), cx);
            s.autosave = None;
            s.autosave_pending = false;
            s.autosave_finished(changed(), cx);
            assert!(!s.autosave_pending, "no second retry");
            assert_eq!(s.toast.as_ref().unwrap().message.as_ref(), SAVE_CHANGED);
        });
    }

    /// A save refused because the vault outgrew the read cap (bug hunt 2026-11-06 M1): a
    /// clear danger toast and a status line that stays until a save works, no retry by the
    /// autosave or the tick, and the vault stays dirty.
    #[gpui::test]
    fn too_large_save_shows_a_persistent_message_and_is_not_retried(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, _other, _) = two_devices(dir.path(), cx);
        let cap = vault_sync::MAX_VAULT_FILE_SIZE;
        let too_large = || {
            Err(SyncError::VaultTooLarge {
                bytes: cap + 5 * 1024 * 1024 + 1,
                cap,
            })
        };
        let busy = || Err(SyncError::SaveLockTimeout(PathBuf::from("v")));
        let expected = "The vault is too large to save (70 MiB, limit 64 MiB). Remove large \
                        notes or field values (also from Recently Deleted); until then, \
                        changes are not saved.";
        state.update(cx, |s, cx| {
            s.toggle_favorite(cx);
            s.autosave = None;
            s.autosave_pending = false;
            s.autosave_finished(too_large(), cx);
            let toast = s.toast.as_ref().unwrap();
            assert!(toast.danger);
            assert_eq!(toast.message.as_ref(), expected);
            assert_eq!(s.sync_status, SyncStatus::Error(expected.into()));
            assert!(s.sync.save_failing);
            let strip = s.save_blocked().expect("the main window's strip");
            assert_eq!(strip.message.as_ref(), expected);
            assert!(strip.offers_trash);
            assert!(!s.autosave_pending && !s.sync.busy_retried, "not retried");
            assert!(s.vault.as_ref().unwrap().is_dirty());
            // The next edit's refusal does not toast again; the status line carries it.
            s.toast = None;
            s.autosave_finished(too_large(), cx);
            assert!(s.toast.is_none(), "no repeated danger toast");
            assert_eq!(s.sync_status, SyncStatus::Error(expected.into()));
            // The tick does not retry it either, and the status line stays.
            s.poll_sync(cx);
            assert!(!s.autosave_pending);
            assert_eq!(s.sync_status, SyncStatus::Error(expected.into()));
            // Once a save works (the user shrank the vault), the message clears.
            s.save_now(cx);
            assert_eq!(s.sync_status, SyncStatus::Idle);
            assert!(!s.sync.save_failing);
            assert!(
                s.save_blocked().is_none(),
                "the strip goes with the success"
            );
            // While saves keep failing, a transient failure leaves the strip and the
            // status line as they are.
            s.toggle_favorite(cx);
            s.autosave_finished(too_large(), cx);
            s.autosave_finished(busy(), cx);
            assert!(s.save_blocked().is_some());
            assert_eq!(s.sync_status, SyncStatus::Error(expected.into()));
        });
        // A lock and unlock re-read the file: the strip and the status line both clear,
        // and a later run of transient failures does not bring the notice back. The
        // real file is small, so the lock's own save would succeed and clear them first;
        // write it behind the state's back so the lock has nothing to save (a truly
        // too-large lock save leaves the same notice up into the unlock).
        state.update(cx, |s, cx| {
            s.vault.as_mut().unwrap().save().unwrap();
            s.lock(cx);
            assert!(s.sync.save_blocked.is_some(), "still up while locked");
        });
        cx.run_until_parked();
        state.update(cx, |s, cx| s.unlock(secret(PW), cx));
        cx.run_until_parked();
        state.update(cx, |s, cx| {
            assert!(!s.locked);
            assert!(s.save_blocked().is_none());
            assert!(s.sync.save_blocked.is_none());
            assert_eq!(s.sync_status, SyncStatus::Idle);
            s.toggle_favorite(cx);
            s.sync.busy_retried = true;
            s.autosave_finished(busy(), cx);
            assert!(s.sync.save_failing && s.save_blocked().is_none());
        });
    }

    /// The save-blocked notice and the status line always agree: an unrelated sync error
    /// toasts but leaves both; a clean merge (vault-sync's own save worked) and closing
    /// the vault clear both.
    #[gpui::test]
    fn replaced_package_folder_raises_the_strip_until_it_is_back(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, _other, _) = two_devices(dir.path(), cx);
        let package = dir.path().join("t.vault");
        let away = dir.path().join("away.vault");
        std::fs::rename(&package, &away).unwrap();
        std::fs::create_dir(&package).unwrap();
        state.update(cx, |s, cx| {
            s.toggle_favorite(cx);
            s.save_now(cx);
            let toast = s.toast.as_ref().unwrap().message.to_string();
            assert!(toast.starts_with("Could not save: "), "{toast}");
            s.poll_sync(cx);
            let strip = s.save_blocked().expect("the strip");
            // The folder case (owner decision 2026-12-07 C): its own text, "Open Vault…"
            // before "Show backups", and the status line says the same.
            assert_eq!(strip.message.as_ref(), FOLDER_MOVED);
            assert!(strip.offers_open_vault && strip.offers_backups && !strip.offers_repair);
            assert_eq!(s.sync_status, SyncStatus::Error(FOLDER_MOVED.into()));
            // Repair says why it cannot run, not "Nothing to repair."
            s.repair_vault_package(cx);
            let toast = s.toast.as_ref().unwrap().message.to_string();
            assert!(
                toast.starts_with("Could not repair the vault package: "),
                "{toast}"
            );
            // Still refused: the strip stays across ticks.
            s.poll_sync(cx);
            assert!(s.save_blocked().is_some());
        });
        // The original folder back: vault-sync lifts the refusal silently; the next tick
        // drops the strip and the pending edit saves.
        std::fs::remove_dir(&package).unwrap();
        std::fs::rename(&away, &package).unwrap();
        state.update(cx, |s, cx| {
            s.poll_sync(cx);
            assert!(s.save_blocked().is_none() && s.sync.save_blocked.is_none());
            assert!(!s.sync.save_failing);
            assert_eq!(s.sync_status, SyncStatus::Idle);
        });
        cx.executor()
            .advance_clock(super::super::session::AUTOSAVE_DEBOUNCE * 2);
        cx.run_until_parked();
        state.read_with(cx, |s, _| {
            assert!(!s.vault.as_ref().unwrap().is_dirty(), "saved once allowed");
        });
    }

    #[gpui::test]
    fn save_blocked_strip_and_status_line_clear_together(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, _other, _) = two_devices(dir.path(), cx);
        let cap = vault_sync::MAX_VAULT_FILE_SIZE;
        let refuse = |s: &mut AppState, cx: &mut Context<AppState>| {
            s.toggle_favorite(cx);
            s.autosave_finished(
                Err(SyncError::VaultTooLarge {
                    bytes: cap + 1,
                    cap,
                }),
                cx,
            );
            let message = s.save_blocked().unwrap().message.clone();
            assert_eq!(s.sync_status, SyncStatus::Error(message.clone()));
            message
        };
        state.update(cx, |s, cx| {
            let message = refuse(s, cx);
            s.handle_sync_event(SyncEvent::Error("merge write-back failed".into()), cx);
            assert_eq!(s.save_blocked().unwrap().message, message);
            assert_eq!(s.sync_status, SyncStatus::Error(message));

            // A merge that leaves the vault clean: vault-sync's save worked.
            s.vault.as_mut().unwrap().save().unwrap();
            s.handle_sync_event(SyncEvent::Merged(MergeReport::default().into()), cx);
            assert!(s.save_blocked().is_none() && s.sync.save_blocked.is_none());
            assert_eq!(s.sync_status, SyncStatus::Idle);
            // Without a notice, a sync error reaches the status line as before.
            s.handle_sync_event(SyncEvent::Error("watcher failed".into()), cx);
            assert_eq!(s.sync_status, SyncStatus::Error("watcher failed".into()));
            // A snapshot failure that is not L-05 toasts and reports like `Error`.
            s.toast = None;
            let message = "backup failed: disk full".to_owned();
            s.handle_sync_event(
                SyncEvent::BackupFailed {
                    unsafe_dir: false,
                    message: message.clone(),
                },
                cx,
            );
            assert_eq!(s.sync_status, SyncStatus::Error(message.clone().into()));
            assert_eq!(
                s.toast.as_ref().map(|t| t.message.to_string()),
                Some(format!("Sync problem: \u{201c}{message}\u{201d}"))
            );

            refuse(s, cx);
            s.close_vault(cx);
            assert!(s.sync.save_blocked.is_none());
            assert_eq!(s.sync_status, SyncStatus::Idle);
        });
    }

    /// A lock whose unsaved state is over the read cap: no Unsaved copy can be written, and
    /// the danger toast says why instead of the generic text.
    #[test]
    fn lock_toast_names_a_too_large_vault() {
        let cap = vault_sync::MAX_VAULT_FILE_SIZE;
        let bytes = cap + 5 * 1024 * 1024 + 1;
        let outcome = vault_sync::LockOutcome::Unpreserved(SyncError::VaultTooLarge { bytes, cap });
        let save_error = vault_too_large_message(bytes, cap);
        let toast = super::super::lock_toast(Some(&save_error), &outcome).unwrap();
        assert!(toast.danger);
        assert_eq!(
            toast.message.as_ref(),
            format!(
                "{} Unsaved changes were not kept.",
                vault_too_large_message(bytes, cap)
            )
        );
        // Any other unpreserved lock keeps the generic text.
        let other = vault_sync::LockOutcome::Unpreserved(SyncError::Locked);
        let toast = super::super::lock_toast(None, &other).unwrap();
        assert_eq!(toast.message.as_ref(), super::super::LOCK_LOST);
    }

    /// A `Merged` whose peer is the file as last read (an empty peer would read as a
    /// rolled-back file once the anchor is recorded, I-02).
    fn merged(s: &AppState, report: MergeReport) -> SyncEvent {
        let peer = s.vault.as_ref().unwrap().on_disk_freshness().unwrap();
        SyncEvent::Merged(vault_sync::MergeEvent { report, peer })
    }

    #[gpui::test]
    fn save_failing_resets_and_conflicts_autosave(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, _other, id) = two_devices(dir.path(), cx);
        state.update(cx, |s, cx| {
            s.sync.save_failing = true;
            s.handle_sync_event(SyncEvent::Merged(MergeReport::default().into()), cx);
            assert!(
                !s.sync.save_failing,
                "a clean merge means saving works again"
            );

            s.sync.save_failing = true;
            s.unlocked();
            assert!(!s.sync.save_failing);

            // An absorbed conflict leaves the vault dirty: autosave it.
            s.vault
                .as_mut()
                .unwrap()
                .edit(|v| v.update(id, 50, |it| it.favorite = true))
                .unwrap()
                .unwrap();
            s.autosave_pending = false;
            s.handle_sync_event(
                SyncEvent::ConflictAbsorbed {
                    path: dir.path().join("c.vault"),
                    report: MergeReport::default(),
                },
                cx,
            );
            assert!(s.autosave_pending);

            // A re-key raises the password prompt; the Merged after re-verifying clears it
            // and says the new key is in use. Later merges report changes as usual.
            s.handle_sync_event(SyncEvent::KeyRotatedOnDisk, cx);
            assert!(s.sync.key_mismatch);
            let changed = MergeReport {
                added: 1,
                ..MergeReport::default()
            };
            s.handle_sync_event(merged(s, changed), cx);
            assert!(!s.sync.key_mismatch);
            assert_eq!(
                s.toast.as_ref().unwrap().message.as_ref(),
                KEY_ROTATED_RESOLVED
            );
            s.handle_sync_event(merged(s, changed), cx);
            assert_eq!(
                s.toast.as_ref().unwrap().message.as_ref(),
                "Vault updated from another device"
            );
        });
        cx.executor().advance_clock(AUTOSAVE_DEBOUNCE);
        cx.run_until_parked();
        state.read_with(cx, |s, _| assert!(!s.vault.as_ref().unwrap().is_dirty()));
    }

    fn added_one() -> MergeReport {
        MergeReport {
            added: 1,
            ..MergeReport::default()
        }
    }

    /// Owner decision 2026-12-01: a merged conflicted copy toasts like any merge, with no
    /// file name and no word for the copy.
    #[gpui::test]
    fn waiting_for_blobs_refreshes_and_toasts_vault_updated(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, _other, id) = two_devices(dir.path(), cx);
        let path = dir.path().join("t (conflict).vault");
        state.update(cx, |s, cx| {
            // What the merge did to the open vault: dirty, with a change the list must show.
            let favorites = s.counts.favorites;
            s.vault
                .as_mut()
                .unwrap()
                .edit(|v| v.update(id, 50, |it| it.favorite = true))
                .unwrap()
                .unwrap();
            s.autosave_pending = false;
            let event = SyncEvent::WaitingForBlobs {
                path: path.clone(),
                report: added_one(),
            };
            s.handle_sync_event(event, cx);
            assert_eq!(s.counts.favorites, favorites + 1, "listing refreshed");
            assert!(s.autosave_pending);
            let message = s.toast.as_ref().unwrap().message.to_string();
            assert_eq!(message, "Vault updated from another device");
            assert_eq!(message, VAULT_UPDATED);
        });
    }

    /// Owner decision 2026-11-30: a conflicted copy whose merge changed nothing gets no
    /// toast, but every other effect (listing refresh, backups reload, autosave, status
    /// label) still happens; a changed merge toasts "Vault updated from another device"
    /// (2026-12-01). Both events.
    #[gpui::test]
    fn unchanged_conflict_merge_refreshes_without_a_toast(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, _other, id) = two_devices(dir.path(), cx);
        let path = dir.path().join("t (conflict).vault");
        type Make = fn(PathBuf, MergeReport) -> SyncEvent;
        let events: [(Make, &str, &str); 2] = [
            (
                |path, report| SyncEvent::ConflictAbsorbed { path, report },
                "conflict absorbed",
                VAULT_UPDATED,
            ),
            (
                |path, report| SyncEvent::WaitingForBlobs { path, report },
                "waiting for attachments",
                VAULT_UPDATED,
            ),
        ];
        state.update(cx, |s, cx| {
            let mut favorite = false;
            for (event, label, toast) in events {
                for changed in [false, true] {
                    // Each round flips the item's favourite so the listing count moves.
                    favorite = !favorite;
                    let favorites = s.counts.favorites;
                    s.vault
                        .as_mut()
                        .unwrap()
                        .edit(|v| v.update(id, 50, |it| it.favorite = favorite))
                        .unwrap()
                        .unwrap();
                    s.autosave_pending = false;
                    s.toast = None;
                    s.sync.last_event = None;
                    s.sync.backups_error = Some("stale".into());
                    let report = if changed {
                        added_one()
                    } else {
                        MergeReport::default()
                    };
                    s.handle_sync_event(event(path.clone(), report), cx);
                    let expected = if favorite {
                        favorites + 1
                    } else {
                        favorites - 1
                    };
                    assert_eq!(s.counts.favorites, expected, "listing refreshed");
                    assert!(s.autosave_pending, "autosave scheduled");
                    assert!(s.sync.backups_error.is_none(), "backups reloaded");
                    assert_eq!(s.sync.last_event.as_ref().unwrap().0, label);
                    let message = s.toast.as_ref().map(|t| t.message.to_string());
                    assert_eq!(message.as_deref(), changed.then_some(toast), "{label}");
                }
            }
        });
    }

    /// L-11: a conflict copy or backup named with a bidi override and an ESC reaches every
    /// toast as one sanitised line, never the raw control characters.
    #[gpui::test]
    fn hostile_disk_names_are_sanitised_in_toasts(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, _other, _) = two_devices(dir.path(), cx);
        let hostile = "evil\u{202e}gpj.\u{1b}[2Jvault";
        let clean = "evil\u{fffd}gpj.\u{fffd}[2Jvault";
        let path = dir.path().join(hostile);
        let unsafe_char = |c: char| c.is_control() || ('\u{202a}'..='\u{202e}').contains(&c);
        state.update(cx, |s, cx| {
            s.toast = None;
            s.handle_sync_event(SyncEvent::UnreadableConflict(path.clone()), cx);
            let message = s.toast.as_ref().unwrap().message.to_string();
            assert_eq!(
                message,
                format!(
                    "Could not read the conflict copy \u{201c}{clean}\u{201d}. \
                     It was left in place."
                )
            );
            assert!(!message.chars().any(unsafe_char), "{message:?}");
            s.restored(&path, restamped(0, true), cx);
            let message = s.toast.as_ref().unwrap().message.to_string();
            assert_eq!(message, format!("Restored from {clean}"));
        });
        // Long names are cut to the toast cap.
        let long = dir.path().join("y".repeat(200));
        assert_eq!(disk_name(&long), format!("{}…", "y".repeat(DISK_NAME_MAX)));
        assert_eq!(disk_name(Path::new("/")), "unnamed");
    }

    /// A [`RestoreOutcome::Restamped`] with `trashed` items moved to the trash.
    fn restamped(trashed: usize, saved: bool) -> RestoreOutcome {
        RestoreOutcome::Restamped {
            report: vault_core::RestoreReport {
                trashed,
                ..Default::default()
            },
            saved,
            other_key: false,
            clock_ahead: false,
        }
    }

    #[test]
    fn restore_texts_are_the_approved_ones() {
        assert_eq!(
            RESTORE_CONFIRM,
            "Replace the current vault with this backup? Every Mac that syncs this vault goes \
             back to it too. Items not in the backup move to Recently Deleted. The current \
             vault is backed up first."
        );
        assert_eq!(
            RESTORE_REPLACED,
            "This Mac now uses the backup file as it was. Its password is the one that backup \
             was saved with."
        );
        assert_eq!(
            RESTORE_EXHAUSTED,
            "This backup cannot be restored over the current vault. Open it and copy items \
             across instead."
        );
        assert_eq!(restored_message("b.bin", 0), "Restored from b.bin");
        assert_eq!(
            restored_message("b.bin", 1),
            "Restored from b.bin. 1 item not in the backup moved to Recently Deleted."
        );
        assert_eq!(
            restored_message("b.bin", 2),
            "Restored from b.bin. 2 items not in the backup moved to Recently Deleted."
        );
    }

    /// Sets this vault's stale-file flag and returns its freshness anchor.
    fn flag_stale(s: &mut AppState) -> Option<FreshnessSeen> {
        s.set_stale_flag(true);
        assert!(s.stale_strip());
        let id = s.vault_id.unwrap();
        local::owned(&s.settings.freshness_seen, id, s.local_tag()).copied()
    }

    /// Owner decision 2026-12-02 ("A1"): only `Replaced` (the file went back to the backup
    /// as it was) resets the anchor and locks; `Restamped` keeps the session and never
    /// lowers the anchor. A saved restamp clears the stale-file flag (the file is newer now);
    /// an unsaved one keeps it, is not booked as saved and says "Not saved yet." unless a
    /// save error toasted, which wins (the status line keeps the error either way).
    #[gpui::test]
    fn restore_outcomes_do_only_their_own_bookkeeping(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, _other, _) = two_devices(dir.path(), cx);
        let path = dir.path().join("t-x.vault.bin");
        state.update(cx, |s, cx| {
            let anchor = flag_stale(s);
            let saved_at = s.sync.last_saved;
            s.toast = Some(Toast::window("an older toast"));
            s.settings_open = true;
            s.restored(&path, restamped(0, false), cx);
            assert!(!s.locked && s.stale_strip(), "unsaved keeps the flag");
            // Restored in memory: Settings closes too (owner decision 2026-12-22).
            assert!(!s.settings_open, "Settings closes");
            assert_eq!(
                s.toast.as_ref().unwrap().message.as_ref(),
                "Restored from t-x.vault.bin. Not saved yet."
            );
            assert_eq!(s.sync.last_saved, saved_at, "not booked as saved");
            let id = s.vault_id.unwrap();
            let now = local::owned(&s.settings.freshness_seen, id, s.local_tag()).copied();
            assert_eq!(now, anchor, "anchor untouched");

            // The save error vault-sync queued wins the toast; the status line keeps it.
            let (tx, rx) = crossbeam_channel::unbounded();
            s.sync_events = Some(rx);
            tx.send(SyncEvent::Error("disk full".into())).unwrap();
            s.restored(&path, restamped(1, false), cx);
            assert_eq!(
                s.toast.as_ref().unwrap().message.as_ref(),
                "Sync problem: \u{201c}disk full\u{201d}"
            );
            assert!(matches!(&s.sync_status, SyncStatus::Error(e) if e.as_ref() == "disk full"));

            s.restored(&path, restamped(3, true), cx);
            assert!(
                !s.locked && !s.stale_strip(),
                "saved restamp clears the flag"
            );
            assert_eq!(
                s.toast.as_ref().unwrap().message.as_ref(),
                "Restored from t-x.vault.bin. 3 items not in the backup moved to Recently \
                 Deleted."
            );
            let raised = local::owned(&s.settings.freshness_seen, id, s.local_tag()).copied();
            let floor = anchor.map_or(0, |a| a.max_item_modified_at);
            assert!(
                raised.is_some_and(|r| r.max_item_modified_at >= floor),
                "not lowered"
            );

            flag_stale(s);
            s.restored(&path, RestoreOutcome::Replaced, cx);
            assert!(s.locked, "replaced locks");
            assert!(
                s.settings.stale_vaults.is_empty(),
                "replaced clears the flag"
            );
            assert_eq!(s.toast.as_ref().unwrap().message.as_ref(), RESTORE_REPLACED);
        });
    }

    /// A restamped restore: the item added since the backup moves to Recently Deleted, the
    /// selection leaves it, the edit is gone, counts and the backups list are current, the
    /// session stays unlocked and the toast counts the trashed item.
    #[gpui::test]
    fn restamped_restore_shows_the_restored_state(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, _other, id) = two_devices(dir.path(), cx);
        let backup = state.update(cx, |s, cx| {
            s.backup_now(cx);
            s.sync.backups[0].path.clone()
        });
        let added = state.update(cx, |s, cx| {
            let device = s.vault.as_ref().unwrap().device_id();
            let added = s
                .vault
                .as_mut()
                .unwrap()
                .edit(|v| v.insert(Item::new("Added later", device, 20), 20))
                .unwrap();
            s.vault_changed();
            s.save_now(cx);
            s.select(added, cx);
            assert_eq!(s.counts.deleted, 0);
            // An open edit without changes passes the guard and is left.
            s.begin_edit(cx);
            assert!(s.is_editing());
            added
        });
        let rows = state.read_with(cx, |s, _| s.sync.backups.len());
        state.update(cx, |s, cx| {
            s.request_restore(backup, cx);
            s.confirm_restore(cx);
            s.restore_backup(secret(PW), cx);
        });
        cx.run_until_parked();
        state.read_with(cx, |s, _| {
            assert!(!s.locked);
            assert!(
                !s.settings_open,
                "Settings closes (owner decision 2026-12-22)"
            );
            assert!(!s.is_editing(), "edit buffer discarded");
            assert!(s.sync.restore.is_none());
            let vault = s.unlocked_vault().unwrap();
            assert!(vault.get(added).is_some_and(Item::is_deleted));
            assert!(vault.get(id).is_some_and(|i| !i.is_deleted()));
            assert_ne!(s.selection, Some(added), "trashed item not selected");
            assert!(!s.listing.items.contains(&added));
            assert_eq!(s.counts.deleted, 1, "trash count");
            assert!(s.sync.backups.len() > rows, "pre-restore backup listed");
            assert!(!s.vault.as_ref().unwrap().is_dirty(), "saved");
            let toast = s.toast.as_ref().unwrap().message.to_string();
            assert!(
                toast.ends_with(". 1 item not in the backup moved to Recently Deleted."),
                "{toast}"
            );
        });
    }

    /// vault-sync refuses a backup made after a key replacement over a file still on the
    /// earlier key (finding 77): the prompt says so in the approved words, nothing changes.
    #[gpui::test]
    fn later_key_restore_refusal_is_explained_in_the_prompt(cx: &mut TestAppContext) {
        assert_eq!(
            RESTORE_LATER_KEY,
            "This backup was saved after the vault key was replaced, and the vault file open \
             here still uses the earlier key. It cannot be restored over this file."
        );
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.vault");
        let mut vault = SyncedVault::create(
            &path,
            &secret(PW),
            KdfParams::for_tests(),
            Uuid::new_v4(),
            Arc::new(NoopHooks),
        )
        .unwrap();
        crate::state::test_backups_root(&mut vault);
        let now = text::now_millis();
        vault
            .edit(|v| v.insert(Item::new("Bank", Uuid::nil(), now), now))
            .unwrap();
        vault.save().unwrap();
        let old = fs::read(path.join("vault.bin")).unwrap();
        vault
            .rotate_key(&secret(PW), None, None, text::now_millis(), &mut |_| {
                vault_sync::ResealControl::Continue
            })
            .unwrap();
        let backup = vault.backup_now().unwrap();
        drop(vault);
        let tmp = path.join("vault.bin.replay");
        fs::write(&tmp, &old).unwrap();
        fs::rename(&tmp, path.join("vault.bin")).unwrap();
        let mut replayed = SyncedVault::open(&path, Uuid::new_v4(), Arc::new(NoopHooks)).unwrap();
        crate::state::test_backups_root(&mut replayed);
        replayed.unlock(&secret(PW)).unwrap();
        let state = cx.new(|_| AppState::new(Uuid::new_v4(), Vec::new(), false));
        state.update(cx, |s, cx| {
            s.install_unlocked_for_tests(replayed);
            s.refresh_backups();
            s.request_restore(backup, cx);
            s.confirm_restore(cx);
            s.restore_backup(secret(PW), cx);
        });
        cx.run_until_parked();
        state.read_with(cx, |s, _| {
            assert!(!s.locked);
            let r = s.sync.restore.as_ref().expect("prompt stays up");
            assert_eq!(r.error.as_deref(), Some(RESTORE_LATER_KEY));
            assert!(s.settings_open, "a refused restore keeps Settings open");
        });
        assert_eq!(fs::read(path.join("vault.bin")).unwrap(), old);
    }

    /// An item already at the greatest stamp: no restore stamp can beat it, and the prompt
    /// says so.
    #[gpui::test]
    fn exhausted_restore_stamp_is_explained_in_the_prompt(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, _other, id) = two_devices(dir.path(), cx);
        let backup = state.update(cx, |s, cx| {
            s.backup_now(cx);
            s.sync.backups[0].path.clone()
        });
        state.update(cx, |s, cx| {
            // The backup holds this item live.
            s.vault
                .as_mut()
                .unwrap()
                .edit(|v| v.delete(id, u64::MAX))
                .unwrap()
                .unwrap();
            s.vault_changed();
            s.save_now(cx);
            s.request_restore(backup, cx);
            s.confirm_restore(cx);
            s.restore_backup(secret(PW), cx);
        });
        cx.run_until_parked();
        state.read_with(cx, |s, _| {
            assert!(!s.locked);
            let r = s.sync.restore.as_ref().expect("prompt stays up");
            assert_eq!(r.error.as_deref(), Some(RESTORE_EXHAUSTED));
            assert!(s.settings_open, "a refused restore keeps Settings open");
        });
    }

    #[gpui::test]
    fn restore_rechecks_an_edit_started_after_the_confirm(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, _other, _) = two_devices(dir.path(), cx);
        state.update(cx, |s, cx| {
            s.backup_now(cx);
            let backup = s.sync.backups[0].path.clone();
            s.request_restore(backup, cx);
            s.confirm_restore(cx);
            s.begin_edit(cx);
            s.set_edit_title("changed".into(), cx);
            s.restore_backup(secret(PW), cx);
            assert!(s.busy.is_none(), "restore did not start");
            assert!(s.discard_prompt.is_some());
            assert!(!s.settings_open);
        });
    }

    #[gpui::test]
    fn events_are_harmless_locked_on_choose_and_during_new(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let every = |p: &Path| {
            vec![
                SyncEvent::Merged(MergeReport::default().into()),
                SyncEvent::ChangedWhileLocked,
                SyncEvent::ConflictAbsorbed {
                    path: p.join("conflict-x.vault"),
                    report: MergeReport::default(),
                },
                SyncEvent::CorruptOnDisk,
                SyncEvent::ForeignVault,
                SyncEvent::CloudUnavailable,
                SyncEvent::BackupTaken(p.join("b.vault")),
                SyncEvent::Error("boom".into()),
                SyncEvent::KeyMismatch,
                SyncEvent::KeyRotatedOnDisk,
                SyncEvent::SaveBlocked(SaveBlocked::NewerVersion(99)),
                SyncEvent::SaveBlocked(SaveBlocked::ForeignVault),
                SyncEvent::BackupDeleted(p.join("b.vault")),
                SyncEvent::AttachmentsPruned(1),
                SyncEvent::PrimaryMissing,
                SyncEvent::WaitingForBlobs {
                    path: p.join("conflict-y.vault"),
                    report: MergeReport::default(),
                },
            ]
        };
        // Choose screen: no vault at all.
        let empty = cx.new(|_| AppState::new(Uuid::new_v4(), Vec::new(), false));
        empty.update(cx, |s, cx| {
            for e in every(dir.path()) {
                s.handle_sync_event(e, cx);
            }
            s.tick(0.0, cx);
        });
        // Locked, then during New.
        let (state, _other, _) = two_devices(dir.path(), cx);
        state.update(cx, |s, cx| {
            s.lock(cx);
            for e in every(dir.path()) {
                s.handle_sync_event(e, cx);
            }
            assert!(!s.sync.key_mismatch, "no prompt while locked");
            s.tick(0.0, cx);
        });
        let dir2 = tempfile::tempdir().unwrap();
        let (state, _other2, _) = two_devices(dir2.path(), cx);
        state.update(cx, |s, cx| {
            s.begin_new(crate::templates::Template::Login, String::new(), cx);
            for e in every(dir.path()) {
                s.handle_sync_event(e, cx);
            }
            assert!(s.is_editing());
            assert!(s.sync.waiting_for_cloud && s.sync.corrupt);
        });
    }

    #[gpui::test]
    fn backup_now_and_restore_replace_the_vault(cx: &mut TestAppContext) {
        const DAY: u64 = 24 * 60 * 60 * 1000;
        let dir = tempfile::tempdir().unwrap();
        let (state, mut other, id) = two_devices(dir.path(), cx);
        // A peer without the trash sweep leaves an item deleted 40 days ago, content and
        // all, in the file the backup snapshots.
        let now = text::now_millis();
        let expired = other
            .edit(|v| {
                let mut item = Item::new("Old", Uuid::nil(), 1);
                item.fields = vec![Field::new("notes", FieldKind::Notes, secret("old"), 1)];
                let gone = v.insert(item, 1);
                v.delete(gone, now - 40 * DAY).unwrap();
                gone
            })
            .unwrap();
        other.save().unwrap();
        state.update(cx, |s, cx| {
            s.backup_now(cx);
            assert!(
                s.toast
                    .as_ref()
                    .unwrap()
                    .message
                    .starts_with("Backed up to ")
            );
            assert!(!s.sync.backups.is_empty());
            // Delete the item and save, then restore the backup taken before.
            s.request_delete(cx);
            s.confirm_delete(cx);
            s.save_now(cx);
            assert!(s.selected_item().is_none());
        });
        let backup = state.read_with(cx, |s, _| {
            s.sync
                .backups
                .iter()
                .find(|b| b.kind == vault_sync::BackupKind::Snapshot)
                .unwrap()
                .path
                .clone()
        });

        // Restore while editing with changes goes through the guard first.
        state.update(cx, |s, cx| {
            s.select(id, cx);
            s.begin_new(crate::templates::Template::Note, "draft".into(), cx);
            s.set_edit_title("draft 2".into(), cx);
            s.settings_open = true;
            s.request_restore(backup.clone(), cx);
            assert!(s.discard_prompt.is_some());
            assert!(!s.settings_open, "sheet closes so the guard is visible");
            s.discard_changes(cx);
            assert!(s.settings_open && s.settings_tab == SYNC_TAB);
            assert!(s.sync.restore.is_some());
            s.confirm_restore(cx);
            s.restore_backup(secret("wrong"), cx);
        });
        cx.run_until_parked();
        state.update(cx, |s, cx| {
            let r = s.sync.restore.as_ref().unwrap();
            assert_eq!(r.error.as_deref(), Some("Wrong password. Try again."));
            assert!(s.settings_open, "a wrong password keeps Settings open");
            s.restore_backup(secret(PW), cx);
        });
        cx.run_until_parked();
        state.read_with(cx, |s, _| {
            assert!(s.sync.restore.is_none());
            assert!(
                s.unlocked_vault()
                    .unwrap()
                    .get(id)
                    .is_some_and(|i| !i.is_deleted())
            );
            assert!(s.listing.items.contains(&id));
            assert!(
                s.toast
                    .as_ref()
                    .unwrap()
                    .message
                    .starts_with("Restored from ")
            );
        });
        state.read_with(cx, |s, _| {
            // Core restarts the trash window of everything a restore leaves in the trash
            // (`restore_content_from`, "The trash after a restore"): the item the backup
            // held deleted is in Recently Deleted again, and the restore is saved.
            let restored = s.unlocked_vault().unwrap();
            assert!(restored.get(expired).is_some_and(Item::is_deleted));
            assert!(!s.vault.as_ref().unwrap().is_dirty());
        });
    }

    #[gpui::test]
    fn backup_settings_apply_to_the_vault_and_are_sanitized(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, _other, _) = two_devices(dir.path(), cx);
        state.update(cx, |s, cx| {
            s.update_settings(cx, |st| {
                st.backup_enabled = false;
                st.retention_multiplier = 2.0;
            });
            let v = s.vault.as_ref().unwrap();
            assert!(!v.backup_enabled());
            assert_eq!(v.retention_multiplier(), 2.0);
            // The live setter sanitizes too.
            s.update_settings(cx, |st| {
                st.retention_multiplier = 3.0;
                st.clipboard_clear_secs = 0;
            });
            assert_eq!(s.settings.retention_multiplier, 1.0);
            assert_eq!(s.settings.clipboard_clear_secs, 30);
            assert_eq!(s.vault.as_ref().unwrap().retention_multiplier(), 1.0);
        });
    }

    /// Takes a snapshot and returns its path, plus an Unsaved copy of the same vault.
    fn backups_with_unsaved(
        state: &Entity<AppState>,
        cx: &mut TestAppContext,
    ) -> (PathBuf, PathBuf) {
        state.update(cx, |s, cx| s.backup_now(cx));
        let snapshot = state.read_with(cx, |s, _| s.sync.backups[0].path.clone());
        let file = text::file_name(&snapshot);
        let stamp = &file["t-".len().."t-".len() + 20];
        let unsaved = snapshot
            .parent()
            .unwrap()
            .join(format!("t-{stamp}-unsaved.vault.bin"));
        fs::copy(&snapshot, &unsaved).unwrap();
        state.update(cx, |s, _| s.refresh_backups());
        (snapshot, unsaved)
    }

    fn listed(state: &Entity<AppState>, path: &Path, cx: &mut TestAppContext) -> bool {
        state.read_with(cx, |s, _| s.sync.backups.iter().any(|b| b.path == path))
    }

    #[gpui::test]
    fn delete_backup_removes_the_row_and_the_file(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, _other, _) = two_devices(dir.path(), cx);
        let (snapshot, unsaved) = backups_with_unsaved(&state, cx);
        assert!(listed(&state, &unsaved, cx), "Unsaved copy listed");
        for path in [&snapshot, &unsaved] {
            state.update(cx, |s, cx| {
                s.toast = None;
                s.request_delete_backup(path.clone(), cx);
                assert_eq!(s.sync.delete_confirm.as_ref(), Some(path));
                s.confirm_delete_backup(cx);
                // Synchronous, the vault never leaves the state: the list and detail
                // render from it in the same frame (no blink).
                assert!(s.vault.is_some() && s.busy.is_none());
                assert!(s.sync.delete_confirm.is_none());
                assert!(s.toast.is_none(), "no toast on success");
            });
            assert!(!path.exists(), "{} still on disk", path.display());
            assert!(!listed(&state, path, cx));
        }
    }

    /// I-21: Delete ignores activation for 500 ms after the confirm appears (it sits where
    /// the trash button was), and the armed confirm never survives a Settings close or
    /// reopen, a lock or a vault switch.
    #[gpui::test]
    fn backup_delete_confirm_is_guarded_and_never_left_armed(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, _other, _) = two_devices(dir.path(), cx);
        let (snapshot, _) = backups_with_unsaved(&state, cx);
        let wait = |d: Duration, cx: &mut TestAppContext| {
            cx.executor().advance_clock(d);
            cx.run_until_parked();
        };
        state.update(cx, |s, cx| {
            s.confirm_guard = super::super::CONFIRM_GUARD;
            s.open_settings(true, cx);
            s.request_delete_backup(snapshot.clone(), cx);
            // The double-click's second click.
            s.confirm_delete_backup(cx);
            assert_eq!(
                s.sync.delete_confirm.as_ref(),
                Some(&snapshot),
                "still asking"
            );
        });
        wait(Duration::from_millis(490), cx);
        state.update(cx, |s, cx| s.confirm_delete_backup(cx));
        assert!(snapshot.exists(), "490 ms: guarded");
        wait(Duration::from_millis(10), cx);
        state.update(cx, |s, cx| {
            // Closing the sheet disarms it; reopening shows the trash button again.
            s.open_settings(false, cx);
            assert!(s.sync.delete_confirm.is_none());
            s.open_settings(true, cx);
            s.confirm_delete_backup(cx);
            // A list reload keeps it while its backup is listed (owner report
            // 2026-12-04; `a_reload_keeps_the_armed_backup_confirm`).
            s.request_delete_backup(snapshot.clone(), cx);
            s.refresh_backups();
            assert_eq!(s.sync.delete_confirm.as_ref(), Some(&snapshot));
            // So does a path that closes the sheet without `open_settings(false)`:
            // the reopen reloads the list.
            s.request_delete_backup(snapshot.clone(), cx);
            s.settings_open = false;
            s.open_settings(true, cx);
            assert!(s.sync.delete_confirm.is_none());
        });
        assert!(snapshot.exists());
        wait(super::super::CONFIRM_GUARD, cx);
        state.update(cx, |s, cx| {
            s.request_delete_backup(snapshot.clone(), cx);
            s.lock(cx);
            assert!(s.sync.delete_confirm.is_none(), "lock");
            s.request_delete_backup(snapshot.clone(), cx);
            s.close_vault(cx);
            assert!(s.sync.delete_confirm.is_none(), "vault switch");
        });
        assert!(snapshot.exists());
    }

    /// Three listed backups: the snapshot, its Unsaved copy and a second Unsaved copy
    /// stamped one second off, in list order.
    fn three_backups(state: &Entity<AppState>, cx: &mut TestAppContext) -> Vec<PathBuf> {
        let (snapshot, unsaved) = backups_with_unsaved(state, cx);
        let name = text::file_name(&unsaved).to_owned();
        let at = "t-".len() + 18;
        let digit = if &name[at..at + 1] == "0" { "1" } else { "0" };
        let other =
            unsaved
                .parent()
                .unwrap()
                .join(format!("{}{digit}{}", &name[..at], &name[at + 1..]));
        fs::copy(&snapshot, &other).unwrap();
        state.update(cx, |s, _| s.refresh_backups());
        let list = state.read_with(cx, |s, _| {
            s.sync
                .backups
                .iter()
                .map(|b| b.path.clone())
                .collect::<Vec<_>>()
        });
        assert_eq!(list.len(), 3, "{list:?}");
        list
    }

    /// Owner report 2026-12-04: deleting several backups in a row. The previous delete's
    /// `BackupDeleted` reload lands while the next row's confirm waits out its guard: the
    /// confirm stays armed on the SAME backup (by path, not row: rows shift up), turns red
    /// at its original time, and Delete removes that backup.
    #[gpui::test]
    fn a_reload_keeps_the_armed_backup_confirm(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, _other, _) = two_devices(dir.path(), cx);
        let list = three_backups(&state, cx);
        let (a, c) = (list[1].clone(), list[2].clone());
        let wait = |d: Duration, cx: &mut TestAppContext| {
            cx.executor().advance_clock(d);
            cx.run_until_parked();
        };
        state.update(cx, |s, cx| {
            s.confirm_guard = super::super::CONFIRM_GUARD;
            s.open_settings(true, cx);
            // Delete row 1, as its own (earlier) confirm did.
            s.vault.as_mut().unwrap().delete_backup(&a).unwrap();
            // Arm row 2 before row 1's reload lands.
            s.request_delete_backup(c.clone(), cx);
        });
        wait(Duration::from_millis(300), cx);
        state.update(cx, |s, cx| {
            s.handle_sync_event(SyncEvent::BackupDeleted(a.clone()), cx);
            assert_eq!(s.sync.backups.len(), 2, "reloaded");
            let row = s.sync.backups.iter().position(|b| b.path == c);
            assert_eq!(row, Some(1), "the armed backup slid up a row");
            assert_eq!(
                s.sync.delete_confirm.as_ref(),
                Some(&c),
                "still armed, same backup"
            );
            s.confirm_delete_backup(cx);
        });
        assert!(
            c.exists(),
            "300 ms: still guarded (the reload did not disarm it)"
        );
        // Red at the original time: 500 ms after the click, not after the reload.
        wait(Duration::from_millis(200), cx);
        state.update(cx, |s, cx| s.confirm_delete_backup(cx));
        assert!(!c.exists(), "Delete removed the armed backup");
        assert!(list[0].exists(), "and nothing else");
    }

    /// A reload whose list no longer holds the armed backup (deleted elsewhere) disarms
    /// it; the restore prompt follows the same rule.
    #[gpui::test]
    fn a_reload_disarms_a_confirm_whose_backup_went(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, _other, _) = two_devices(dir.path(), cx);
        let list = three_backups(&state, cx);
        state.update(cx, |s, cx| {
            s.open_settings(true, cx);
            s.request_delete_backup(list[2].clone(), cx);
            s.handle_sync_event(SyncEvent::BackupTaken(list[0].clone()), cx);
            assert_eq!(s.sync.delete_confirm.as_ref(), Some(&list[2]), "kept");
            fs::remove_file(&list[2]).unwrap();
            s.handle_sync_event(SyncEvent::BackupDeleted(list[2].clone()), cx);
            assert!(s.sync.delete_confirm.is_none(), "its backup went");

            s.request_restore(list[1].clone(), cx);
            s.refresh_backups();
            assert!(s.sync.restore.is_some(), "restore prompt kept by a reload");
            assert_eq!(s.sync.restore.as_ref().unwrap().backup, list[1]);
            fs::remove_file(&list[1]).unwrap();
            s.refresh_backups();
            assert!(s.sync.restore.is_none(), "its backup went");
        });
    }

    /// I-21: Restore's "Replace…" ignores activation for 500 ms after the prompt appears.
    #[gpui::test]
    fn restore_replace_is_guarded(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, _other, _) = two_devices(dir.path(), cx);
        let (snapshot, _) = backups_with_unsaved(&state, cx);
        let asking = |s: &AppState| s.sync.restore.as_ref().map(|r| r.asking_password);
        state.update(cx, |s, cx| {
            s.confirm_guard = super::super::CONFIRM_GUARD;
            s.request_restore(snapshot.clone(), cx);
            s.confirm_restore(cx);
            assert_eq!(asking(s), Some(false), "the double-click's second click");
        });
        cx.executor().advance_clock(Duration::from_millis(490));
        cx.run_until_parked();
        state.update(cx, |s, cx| {
            s.confirm_restore(cx);
            assert_eq!(asking(s), Some(false), "490 ms: guarded");
        });
        cx.executor().advance_clock(Duration::from_millis(10));
        cx.run_until_parked();
        state.update(cx, |s, cx| {
            s.confirm_restore(cx);
            assert_eq!(asking(s), Some(true));
        });
    }

    #[gpui::test]
    fn cancel_keeps_the_backup(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, _other, _) = two_devices(dir.path(), cx);
        let (snapshot, _) = backups_with_unsaved(&state, cx);
        state.update(cx, |s, cx| {
            s.request_delete_backup(snapshot.clone(), cx);
            s.cancel_delete_backup(cx);
            assert!(s.sync.delete_confirm.is_none());
            // Delete without a confirm up does nothing.
            s.confirm_delete_backup(cx);
            assert!(s.busy.is_none());
        });
        cx.run_until_parked();
        assert!(snapshot.exists());
        assert!(listed(&state, &snapshot, cx));
    }

    #[gpui::test]
    fn delete_failure_toasts_without_the_path(cx: &mut TestAppContext) {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let (state, _other, _) = two_devices(dir.path(), cx);
        let (snapshot, _) = backups_with_unsaved(&state, cx);
        // A listed backup whose folder refuses the unlink.
        let folder = snapshot.parent().unwrap().to_owned();
        let mode = |m| fs::set_permissions(&folder, fs::Permissions::from_mode(m)).unwrap();
        mode(0o500);
        state.update(cx, |s, cx| {
            s.toast = None;
            s.request_delete_backup(snapshot.clone(), cx);
            s.confirm_delete_backup(cx);
        });
        mode(0o700);
        let message = state.read_with(cx, |s, _| s.toast.as_ref().unwrap().message.to_string());
        assert!(
            message.starts_with("Could not delete backup: "),
            "{message}"
        );
        let dir_text = folder.display().to_string();
        assert!(!message.contains(&dir_text), "path leaked: {message}");
        assert!(snapshot.exists());
        state.read_with(cx, |s, _| assert!(s.vault.is_some() && s.busy.is_none()));
    }

    /// Delete, like Open and Restore, takes only a row of the list: a path outside it or a
    /// file vault-sync did not validate is never offered the confirm or deleted (L-04).
    #[gpui::test]
    fn delete_refuses_an_unlisted_path(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, _other, _) = two_devices(dir.path(), cx);
        let (snapshot, _) = backups_with_unsaved(&state, cx);
        let outside = dir.path().join("t-elsewhere.vault.bin");
        fs::write(&outside, b"x").unwrap();
        let unvalidated = snapshot
            .parent()
            .unwrap()
            .join("t-2020-01-01T00-00-00Z.vault.bin");
        fs::write(&unvalidated, b"not a vault").unwrap();
        state.update(cx, |s, cx| {
            s.refresh_backups();
            for path in [&outside, &unvalidated] {
                s.toast = None;
                s.request_delete_backup(path.clone(), cx);
                assert!(s.sync.delete_confirm.is_none(), "{path:?}");
                s.confirm_delete_backup(cx);
                assert!(s.toast.is_none());
            }
        });
        assert!(outside.exists() && unvalidated.exists());
    }

    #[gpui::test]
    fn delete_while_locked_removes_the_backup(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, _other, _) = two_devices(dir.path(), cx);
        let (snapshot, _) = backups_with_unsaved(&state, cx);
        state.update(cx, |s, cx| {
            s.lock(cx);
            s.toast = None;
            s.request_delete_backup(snapshot.clone(), cx);
            s.confirm_delete_backup(cx);
            assert!(s.locked && s.vault.is_some() && s.busy.is_none());
            assert!(s.sync.delete_confirm.is_none());
            assert!(
                s.toast.is_none(),
                "{:?}",
                s.toast.as_ref().map(|t| &t.message)
            );
        });
        assert!(!snapshot.exists());
        assert!(!listed(&state, &snapshot, cx));
    }

    #[gpui::test]
    fn backup_deleted_event_refreshes_the_list(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, _other, _) = two_devices(dir.path(), cx);
        let (snapshot, _) = backups_with_unsaved(&state, cx);
        fs::remove_file(&snapshot).unwrap();
        assert!(listed(&state, &snapshot, cx), "stale until the event");
        state.update(cx, |s, cx| {
            s.handle_sync_event(SyncEvent::BackupDeleted(snapshot.clone()), cx)
        });
        assert!(!listed(&state, &snapshot, cx));
    }

    /// The watcher reports a rotation elsewhere at detection time: the edit stays open, the
    /// password prompt comes up, and saving is refused until it is resolved.
    #[gpui::test]
    fn key_rotated_on_disk_keeps_the_edit_and_prompts(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, mut other, _) = two_devices(dir.path(), cx);
        state.update(cx, |s, cx| {
            s.begin_edit(cx);
            s.toast = None;
        });
        rotate_elsewhere(&state, &mut other, cx);
        state.update(cx, |s, cx| {
            assert!(s.is_editing(), "edit buffer kept");
            assert!(s.sync.has_banner() && s.sync.key_mismatch_error.is_none());
            assert!(
                s.vault.as_mut().unwrap().save().is_err(),
                "cached key refused"
            );
            assert!(s.sync.key_rotated, "rotation wording");
            // A second report changes nothing and does not toast.
            s.handle_sync_event(SyncEvent::KeyRotatedOnDisk, cx);
            assert!(s.sync.key_mismatch && s.toast.is_none());
            s.resolve_key_mismatch(secret(PW), cx);
        });
        cx.run_until_parked();
        state.update(cx, |s, cx| s.tick(0.0, cx));
        state.read_with(cx, |s, _| {
            assert!(!s.sync.key_mismatch && !s.sync.key_rotated);
            assert!(s.is_editing(), "edit survives the re-verify");
            assert_eq!(
                s.toast.as_ref().unwrap().message.as_ref(),
                KEY_ROTATED_RESOLVED
            );
        });
        // A plain mismatch keeps the generic wording.
        state.update(cx, |s, cx| {
            s.handle_sync_event(SyncEvent::KeyMismatch, cx);
            assert!(s.sync.key_mismatch && !s.sync.key_rotated);
        });
    }

    /// Bug hunt 2026-11-21b L2: a newer version's primary is still on disk after a lock
    /// and an unlock, so the strip and status line come back with the unlock; a readable
    /// file clears them as before.
    #[gpui::test]
    fn unlock_keeps_the_strip_while_the_file_still_refuses_saves(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, _other, _) = two_devices(dir.path(), cx);
        let file = dir.path().join("t.vault").join(vault_sync::VAULT_FILE_NAME);
        let good = fs::read(&file).unwrap();
        let mut newer = good.clone();
        newer[4..6].copy_from_slice(&(vault_core::FORMAT_VERSION + 1).to_be_bytes());
        let message = save_blocked_message(&SaveBlocked::NewerVersion(0), false);

        for (bytes, blocked) in [(newer, true), (good, false)] {
            fs::write(&file, bytes).unwrap();
            state.update(cx, |s, cx| {
                // As left by the event while unlocked.
                s.raise_save_blocked(SaveBlocked::NewerVersion(99));
                s.lock(cx);
                // Keep the card out of it: only the unlock path is under test.
                s.unlock_blocked = None;
                s.unlock(secret(PW), cx);
            });
            cx.run_until_parked();
            state.read_with(cx, |s, _| {
                assert!(!s.locked, "unlocked");
                let vault_says = s.vault.as_ref().unwrap().save_blocked();
                assert_eq!(vault_says.is_some(), blocked);
                if blocked {
                    let notice = s.sync.save_blocked.as_ref().expect("strip kept");
                    assert_eq!(notice.message.as_ref(), message);
                    assert!(!notice.offers_trash && s.sync.save_failing);
                    assert_eq!(s.sync_status, SyncStatus::Error(message.into()));
                } else {
                    assert!(s.sync.save_blocked.is_none() && !s.sync.save_failing);
                    assert_eq!(s.sync_status, SyncStatus::Idle);
                }
            });
        }
    }

    /// An unreadable conflict copy toasts its file name (never the path; no name while
    /// locked, L-53) and changes nothing else: no strip, status line, danger or unlock
    /// block.
    #[gpui::test]
    fn unreadable_conflict_copy_toasts_its_name_only(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, _other, _) = two_devices(dir.path(), cx);
        let copy = dir.path().join("t.vault").join("vault 2.bin");
        // A hostile name: newline, ANSI escape and 200 characters. One line, no escape
        // byte, cut to 60 characters plus the ellipsis.
        let hostile = format!("a\nb\u{1b}[31m{}", "x".repeat(200));
        state.update(cx, |s, cx| {
            s.handle_sync_event(SyncEvent::UnreadableConflict(dir.path().join(&hostile)), cx);
            let message = s.toast.as_ref().unwrap().message.to_string();
            let name = format!("a\u{fffd}b\u{fffd}[31m{}…", "x".repeat(52));
            assert_eq!(
                message,
                format!(
                    "Could not read the conflict copy \u{201c}{name}\u{201d}. It was left in place."
                )
            );
            assert!(!message.chars().any(char::is_control));
        });
        for locked in [false, true] {
            state.update(cx, |s, cx| {
                if locked {
                    s.lock(cx);
                }
                s.toast = None;
                let status = s.sync_status.clone();
                s.handle_sync_event(SyncEvent::UnreadableConflict(copy.clone()), cx);
                let toast = s.toast.as_ref().unwrap();
                assert_eq!(
                    toast.message.as_ref(),
                    if locked {
                        "Could not read the conflict copy. It was left in place."
                    } else {
                        "Could not read the conflict copy \u{201c}vault 2.bin\u{201d}. It was left in place."
                    }
                );
                assert!(!toast.danger);
                assert!(!toast.message.contains(&*dir.path().to_string_lossy()));
                assert_eq!(s.sync_status, status);
                assert!(s.sync.save_blocked.is_none() && !s.sync.save_failing);
                assert_eq!(s.unlock_blocked, None);
                assert_eq!(s.locked, locked);
                assert_eq!(
                    s.sync.last_event.map(|(l, _)| l),
                    Some("unreadable conflict copy")
                );
            });
        }
    }

    /// A newer version's file seen while locked blocks the unlock card (05 §2.2, bug hunt
    /// 2026-11-21 N2); unlocked it only raises the strip, and a foreign vault never blocks.
    #[gpui::test]
    fn newer_version_while_locked_blocks_the_unlock(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, _other, _) = two_devices(dir.path(), cx);
        state.update(cx, |s, cx| {
            s.handle_sync_event(SyncEvent::SaveBlocked(SaveBlocked::NewerVersion(99)), cx);
            assert_eq!(s.unlock_blocked, None, "unlocked: the strip only");
            assert!(s.sync.save_blocked.is_some());
            s.lock(cx);
            s.handle_sync_event(SyncEvent::SaveBlocked(SaveBlocked::ForeignVault), cx);
            assert_eq!(s.unlock_blocked, None, "a foreign vault does not block");
            s.handle_sync_event(SyncEvent::SaveBlocked(SaveBlocked::NewerVersion(99)), cx);
            assert_eq!(
                s.unlock_blocked,
                Some(super::super::UnlockBlocked::NewerVersion)
            );
        });
    }

    #[gpui::test]
    fn save_blocked_shows_the_reason_once_and_stops_autosave(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, _other, _) = two_devices(dir.path(), cx);
        // vault-sync really refuses saves (a replaced package folder): the tick lifts a
        // strip whose refusal vault-sync no longer reports.
        let package = dir.path().join("t.vault");
        std::fs::rename(&package, dir.path().join("away.vault")).unwrap();
        std::fs::create_dir(&package).unwrap();
        state.update(cx, |s, _| {
            assert!(s.vault.as_mut().unwrap().save().is_err())
        });
        for blocked in [SaveBlocked::NewerVersion(99), SaveBlocked::ForeignVault] {
            state.update(cx, |s, cx| {
                s.sync.save_failing = false;
                s.toast = None;
                s.handle_sync_event(SyncEvent::SaveBlocked(blocked), cx);
                // The folder really is replaced: a ForeignVault gets the folder text.
                let folder = blocked == SaveBlocked::ForeignVault;
                assert_eq!(
                    s.sync.save_blocked.as_ref().unwrap().offers_open_vault,
                    folder
                );
                let message = save_blocked_message(&blocked, folder);
                assert_eq!(s.toast.as_ref().unwrap().message.as_ref(), message);
                assert_eq!(s.sync_status, SyncStatus::Error(message.into()));
                assert!(s.sync.save_failing);
                // Repeats (every refused save emits one) stay quiet.
                s.toast = None;
                s.handle_sync_event(SyncEvent::SaveBlocked(blocked), cx);
                assert!(s.toast.is_none());
                // Dirty, but a failing save is not retried by the tick.
                s.toggle_favorite(cx);
                s.autosave_pending = false;
                s.poll_sync(cx);
                assert!(!s.autosave_pending);
            });
        }
    }

    /// Package 6: a file labelled with a format this build no longer reads, seen while
    /// locked, blocks the unlock card with the older text; unlocked it raises the strip with
    /// its own message (shown once, autosave stopped) and never the card.
    #[gpui::test]
    fn older_version_blocks_saving_and_the_locked_card(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, _other, _) = two_devices(dir.path(), cx);
        let blocked = SaveBlocked::OlderVersion(4);
        assert_eq!(save_blocked_message(&blocked, false), OLDER_VERSION_SAVE);
        assert_eq!(save_blocked_message(&blocked, true), OLDER_VERSION_SAVE);
        state.update(cx, |s, cx| {
            s.handle_sync_event(SyncEvent::SaveBlocked(blocked), cx);
            assert_eq!(s.unlock_blocked, None, "unlocked: the strip only");
            let notice = s.sync.save_blocked.as_ref().expect("strip");
            assert_eq!(notice.message.as_ref(), OLDER_VERSION_SAVE);
            assert!(!notice.offers_backups && !notice.offers_open_vault);
            assert_eq!(
                s.toast.as_ref().unwrap().message.as_ref(),
                OLDER_VERSION_SAVE
            );
            assert_eq!(s.sync_status, SyncStatus::Error(OLDER_VERSION_SAVE.into()));
            assert!(s.sync.save_failing);
            s.toast = None;
            s.handle_sync_event(SyncEvent::SaveBlocked(blocked), cx);
            assert!(s.toast.is_none(), "repeats stay quiet");

            s.lock(cx);
            s.handle_sync_event(SyncEvent::SaveBlocked(blocked), cx);
            assert_eq!(
                s.unlock_blocked,
                Some(super::super::UnlockBlocked::OlderVersion)
            );
        });
    }
}
