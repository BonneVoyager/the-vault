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

use std::path::{Path, PathBuf};
use std::time::SystemTime;

use gpui::{Context, SharedString};
use vault_sync::{BackupInfo, DiskFormat, SyncError, SyncEvent, SyncedVault};

use super::backups::RestorePrompt;
use super::bounded_text::{disk_name, error_text, toast_detail};
use super::freshness::StaleFile;
use super::save_blocked::{SaveBlockedNotice, save_blocked_message};
use super::{AppState, Busy, SyncStatus, Toast};

/// Index of the Sync & Backup tab in the settings sheet.
pub const SYNC_TAB: usize = 2;
/// Index of the Import / Export tab.
pub const TRANSFER_TAB: usize = 3;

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
    /// A conflicted copy offers its vault key (`SyncedVault::key_offers`, owner decision
    /// 2026-12-22 on review W-b): the prompt shows while no key mismatch stands. Set from
    /// the vault at an unlock and on a new offer; "Not now" clears it.
    pub key_offer: bool,
    /// The key-offer prompt's red line (a wrong password, a copy not combined).
    pub key_offer_error: Option<SharedString>,
    /// The offered copies the prompt last showed (`SyncedVault::key_offers`).
    pub(super) offers_shown: Vec<PathBuf>,
    /// At least one of [`Self::offers_shown`] would replace the session's vault key
    /// (`SyncedVault::key_offers_replacing_key`, review 2026-12-23 M-13): the prompt's
    /// first wording; otherwise every offer would keep the key, and the second. Read from
    /// the vault with the offers, never from an event.
    pub offer_replaces_key: bool,
    /// The copies on screen at "Not now" whose own offer events were still queued behind a
    /// task holding the vault: the first event of each is that one, and keeps it hidden.
    pub(super) offers_dismissed: Vec<PathBuf>,
    /// The accept's key change was cleaned up before its queued events were handled
    /// (review 2026-12-22 W2): its own `KeyChangedByConflictCopy` repeats nothing.
    pub(super) key_change_applied: bool,
    /// A lock began while a key mismatch stood: the lock's report of the session's vault
    /// decides [`Self::lock_notice`]
    /// ([`mismatch_lock_notice`](super::key_mismatch::mismatch_lock_notice)).
    pub locked_in_mismatch: bool,
    /// The unlock card's line after such a lock, until the next unlock.
    pub lock_notice: Option<&'static str>,
    /// Newest first, as `SyncedVault::backups` returns them, validated entries only (an
    /// unvalidated file in this Mac's own folder is not shown, owner decision 2026-12-01).
    pub backups: Vec<BackupInfo>,
    pub backups_error: Option<SharedString>,
    /// The last listing stopped at vault-sync's 10,000-entry cap (L-32): the muted
    /// [`BACKUPS_TRUNCATED`](super::backups::BACKUPS_TRUNCATED) line shows under the list.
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

    /// The key-offer prompt's text (05 §3 "Key offers"): [`KEY_OFFER`] when a listed copy
    /// would replace the session's key, else [`KEY_OFFER_KEEPS_KEY`].
    ///
    /// [`KEY_OFFER`]: super::key_mismatch::KEY_OFFER
    /// [`KEY_OFFER_KEEPS_KEY`]: super::key_mismatch::KEY_OFFER_KEEPS_KEY
    pub fn key_offer_text(&self) -> &'static str {
        if self.offer_replaces_key {
            super::key_mismatch::KEY_OFFER
        } else {
            super::key_mismatch::KEY_OFFER_KEEPS_KEY
        }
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

    /// [`Self::autosave_finished`] for view tests in other modules.
    #[cfg(test)]
    pub(crate) fn finish_autosave_for_test(
        &mut self,
        result: Result<(), SyncError>,
        cx: &mut Context<Self>,
    ) {
        self.autosave_finished(result, cx);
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
            // A copy the session's key does not open and the password did: left in place
            // and offered (owner decision 2026-12-22 on review W-b; since review 2026-12-23
            // M-13 whatever its merge would do to the key). Once per copy content, so a new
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
    /// [`TOAST_DETAIL_MAX`](super::bounded_text::TOAST_DETAIL_MAX) after a fixed lead-in
    /// ([`sync_problem_message`]); while locked there is no toast (the unlock screen shows no
    /// file-derived text), and the status line still has it after the unlock.
    fn sync_error(&mut self, message: String, cx: &mut Context<Self>) {
        let message = error_text(message);
        if self.sync.save_blocked.is_none() {
            self.sync_status = SyncStatus::Error(message.clone().into());
        }
        // A lock that lost unsaved edits already shows a danger toast; keep it.
        if !self.locked && !self.toast.as_ref().is_some_and(|t| t.danger) {
            self.show_toast(sync_problem_message(&message), cx);
        }
    }
}

/// The unlocked toast for a free-text sync error: the app's words first, then the
/// cleaned text (from [`error_text`]) quoted and cut to
/// [`TOAST_DETAIL_MAX`](super::bounded_text::TOAST_DETAIL_MAX) (owner decision 2026-12-04,
/// L-53).
pub fn sync_problem_message(clean: &str) -> String {
    format!("Sync problem: \u{201c}{}\u{201d}", toast_detail(clean))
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

/// Toast when another device's changes came in: a merge, or a merged conflicted copy.
pub const VAULT_UPDATED: &str = "Vault updated from another device";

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

#[cfg(test)]
#[path = "sync_tests.rs"]
mod tests;
