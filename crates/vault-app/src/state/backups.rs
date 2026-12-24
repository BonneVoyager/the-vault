//! The Sync & Backup tab's backups list: listing, Back up now, the two-step restore
//! (owner decision 2026-12-02, "A1") and deleting a backup (specs/05-ui.md §2.5;
//! specs/03-sync.md §8; L-04, L-05, L-32).

use std::path::{Path, PathBuf};
use std::time::SystemTime;

use gpui::{Context, SharedString};
use vault_core::{RestoreRefusal, SecretString, VaultError};
use vault_sync::{RestoreOutcome, SyncError, SyncedVault};

use super::bounded_text::{disk_name, error_text};
use super::sync::{SAVE_BUSY, SYNC_TAB, SyncUi};
use super::{AppState, Busy, Navigation, Outcome, SyncStatus, Toast};

/// The two-step inline restore prompt in the Sync & Backup tab.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestorePrompt {
    pub backup: PathBuf,
    /// False: "Replace the current vault?" confirm. True: master password input.
    pub asking_password: bool,
    pub error: Option<SharedString>,
}

/// Muted line under a backups list that stopped at the listing cap (L-32).
pub const BACKUPS_TRUNCATED: &str = "This folder holds more than 10,000 entries. Only part of it \
     is listed, and old backups are not being tidied up.";

impl AppState {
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
        let Some(mut vault) = self.take_vault() else {
            return;
        };
        let task_backup = backup.clone();
        self.run_bg_cx(
            Busy::Restoring,
            cx,
            move || {
                #[cfg(test)]
                if test_hooks::take_replaced() {
                    return (vault, Ok(RestoreOutcome::Replaced));
                }
                let result = vault.restore_from(&task_backup, &password);
                (vault, result)
            },
            move |this, (mut vault, result), outcome, cx| match (outcome, result) {
                (Outcome::Closed, _) => {
                    this.report_closed_lock(None, &super::lock_vault(&mut vault));
                }
                (Outcome::Locked, result) => this.restore_ended_locked(vault, result),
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
                        r.error = Some(super::open::error_message(&e).into());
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

    /// A restore whose vault was locked while it ran (the vault is still the open one: the
    /// same `vault_id` and session it began with). A restore that replaced the file does
    /// this Mac's bookkeeping for the restored file before the lock, as [`Self::restored`]
    /// does unlocked (security review 2026-12-23 I-47); its toast says the next unlock
    /// needs the backup's password.
    pub(super) fn restore_ended_locked(
        &mut self,
        vault: SyncedVault,
        result: Result<RestoreOutcome, SyncError>,
    ) {
        self.vault = Some(vault);
        self.sync.restore = None;
        match result {
            Err(e) => {
                self.set_toast(Toast::window(format!("Restore failed: {}", error_text(&e))));
            }
            Ok(RestoreOutcome::Replaced) => {
                self.replaced_bookkeeping();
                self.set_toast(Toast::window(RESTORE_REPLACED));
            }
            Ok(RestoreOutcome::Restamped { .. }) => {}
        }
        if let Some(vault) = self.vault.as_mut() {
            let lock = super::lock_vault(vault);
            self.report_lock(None, &lock);
        }
    }

    /// What a [`RestoreOutcome::Replaced`] changes in this Mac's state for the open vault,
    /// still unlocked, whether the restore ends unlocked or locked: the sync state starts
    /// over from the restored file (a key mismatch, the strips and a pending lock line about
    /// the replaced file, `locked_in_mismatch` included, no longer apply), and the lock line
    /// goes (the file is the backup now, XA2); the restored file may carry another key (a
    /// backup from before a rotation, or a planted file this password opens), so the entries
    /// are judged like an unlock, never re-claiming (L-39), and only the vault they belong
    /// to resets them; the anchor becomes the restored file and the stale-file strip goes
    /// (L-37).
    fn replaced_bookkeeping(&mut self) {
        self.sync = SyncUi {
            last_saved: Some(SystemTime::now()),
            ..SyncUi::default()
        };
        self.sync_status = SyncStatus::Idle;
        self.set_lock_notice(None);
        let session = self.vault.as_ref().and_then(super::local_of);
        self.claim_local(session, false);
        let file = self.vault.as_ref().and_then(SyncedVault::on_disk_freshness);
        self.reset_freshness(file);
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
                self.replaced_bookkeeping();
                self.vault_changed();
                self.expire_trash();
                self.refresh_backups();
                self.lock(cx);
                self.set_toast(Toast::window(RESTORE_REPLACED));
            }
        }
    }
}

/// The Settings backups list (and a restore or Back up now refused for the same reason)
/// when this Mac's backups folder cannot be listed or is a symlink.
pub const LOCAL_BACKUPS_UNUSABLE: &str = "The backups folder on this Mac cannot be used.";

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

/// Tests: the next restore task returns [`RestoreOutcome::Replaced`] without running (a
/// restore from Settings replaces the file only in states a test cannot easily make).
#[cfg(test)]
pub(super) mod test_hooks {
    use std::cell::Cell;

    thread_local! {
        static REPLACED: Cell<bool> = const { Cell::new(false) };
    }

    pub fn replace_next_restore() {
        REPLACED.with(|r| r.set(true));
    }

    pub(super) fn take_replaced() -> bool {
        REPLACED.with(|r| r.replace(false))
    }
}
