//! "Restore from a backup…" on the unlock card (security review 2026-12-04 L-47, owner
//! decision option A; specs/05-ui.md §2.2): after a failed password attempt, this Mac's
//! backups of the vault, the backup's password, a guarded danger confirm, then
//! `restore_from_with(…, ReplaceUnopenable)`.
//!
//! **Which folder.** A claimed session (an earlier unlock of this open vault) keeps its
//! [`AppState::session_backups_root`]: the owner's, or `backups/other` for another file's
//! session, unchanged. A vault never unlocked in this process has no backups root on its
//! handle (`local_backups::unclaimed`); the flow then sets the owner's root on the handle
//! only while it lists and while the restore task runs, and puts the session's root (none)
//! back after the listing, a refusal, a cancel, a lock or a close. A look-alike file with
//! the same vault id gains nothing from it: the list shows dates and sizes only, and
//! vault-sync unlocks the chosen backup with the typed password, and checks its vault id,
//! before it writes anything; the danger confirm stands in front, and the file replaced is
//! kept as a never-pruned Unsaved copy.

use std::path::{Path, PathBuf};

use gpui::{Context, SharedString};
use vault_core::{SecretString, VaultError};
use vault_sync::{BackupInfo, RestoreMode, RestoreOutcome, SyncError, SyncedVault};

use super::open::error_message;
use super::unlock::{AfterUnlock, after_password_unlock};
use super::{AppState, Busy, Outcome, Toast, backups, bounded_text, lock_vault};

/// The unlock card's link.
pub const RESTORE_LINK: &str = "Restore from a backup\u{2026}";
/// The list's title line.
pub const CHOOSE_BACKUP: &str = "Choose a backup from this Mac";
/// The password step's line.
pub const BACKUP_PASSWORD: &str = "Enter the master password this backup was saved with.";
/// The danger confirm.
pub const REPLACE_CONFIRM: &str = "Replace the vault file with this backup? The file that is \
     there now does not open with this password. It may be damaged, or its password may \
     have been changed on another device; in that case cancel and use the new password. The \
     file that is there now is kept as a copy on this Mac.";
/// The confirm's danger button, and its label while the task runs.
pub const REPLACE_BUTTON: &str = "Replace with backup";
pub const REPLACING_BUTTON: &str = "Restoring\u{2026}";
/// Any refusal other than a wrong password, on the unlock screen: the app's own words
/// only (L-53: backup file names carry the package name); the detail goes to the log.
pub const RESTORE_FAILED: &str = "Could not restore this backup.";

/// Where the flow is.
#[derive(Debug)]
pub enum UnlockRestoreStep {
    /// The list of this Mac's backups.
    List,
    /// A backup was chosen: its password.
    Password { backup: PathBuf },
    /// The typed password is tried as an ordinary password unlock first: a file it opens
    /// is never restored over (it unlocks, and the flow ends).
    Checking {
        backup: PathBuf,
        password: SecretString,
    },
    /// The password was given: the guarded danger confirm.
    Confirm {
        backup: PathBuf,
        password: SecretString,
    },
}

/// The flow inside the unlock card. Dropped (with the password) by lock, close, cancel and
/// any unlock.
#[derive(Debug)]
pub struct UnlockRestore {
    pub step: UnlockRestoreStep,
    /// The inline error of the password step (wrong backup password, other refusals).
    pub error: Option<SharedString>,
    /// Bumped on a wrong backup password: keys the password field's shake.
    pub failures: u32,
}

/// Whether `e`, from a password unlock, offers the link: a plain wrong password or a file
/// changed since it was verified (the card's `FILE_CHANGED_SINCE_VERIFIED` line).
pub(super) fn offers_restore(e: &SyncError) -> bool {
    matches!(
        e,
        SyncError::Vault(VaultError::WrongPassword) | SyncError::FileChangedSinceVerified(_)
    )
}

impl AppState {
    /// The backups root the flow uses: the claimed session's, else the owner's.
    fn unlock_restore_root(&self) -> Option<PathBuf> {
        if self.local.is_some() {
            self.session_backups_root()
        } else {
            self.backups_root_for(false)
        }
    }

    /// Puts the session's own backups root back on the handle (none before a claim).
    fn reset_restore_root(&mut self) {
        let root = self.session_backups_root();
        if let Some(vault) = self.vault.as_mut() {
            vault.set_backups_dir(root);
        }
    }

    /// The validated backups the flow offers, newest first; empty when the folder cannot
    /// be listed. The handle's root is the flow's only for the listing.
    fn list_unlock_restore(&mut self) -> Vec<BackupInfo> {
        let root = self.unlock_restore_root();
        let Some(vault) = self.vault.as_mut() else {
            return Vec::new();
        };
        vault.set_backups_dir(root);
        let list = vault.backups().unwrap_or_default();
        self.reset_restore_root();
        list.into_iter().filter(|b| b.validated).collect()
    }

    /// After a failed password attempt: list the backups the link would offer.
    pub(super) fn offer_unlock_restore(&mut self) {
        self.unlock_restore_backups = self.list_unlock_restore();
    }

    /// Drops the offer and the flow (an unlock, a close, a new vault).
    pub(super) fn clear_unlock_restore(&mut self) {
        self.unlock_restore_backups.clear();
        self.end_unlock_restore();
    }

    /// Closes the flow, dropping a typed password; the handle keeps the session's root.
    pub(super) fn end_unlock_restore(&mut self) {
        if self.unlock_restore.take().is_some() {
            self.reset_restore_root();
        }
    }

    /// Whether the unlock card shows the link: after a failed password attempt with at
    /// least one backup listed, locked, no task running, the flow not open.
    pub fn unlock_restore_offered(&self) -> bool {
        self.locked
            && self.busy.is_none()
            && self.unlock_restore.is_none()
            && !self.unlock_restore_backups.is_empty()
    }

    /// The backups the flow lists.
    pub fn unlock_restore_backups(&self) -> &[BackupInfo] {
        &self.unlock_restore_backups
    }

    /// The link: opens the list (listed again now).
    pub fn open_unlock_restore(&mut self, cx: &mut Context<Self>) {
        if !self.unlock_restore_offered() {
            return;
        }
        self.unlock_restore_backups = self.list_unlock_restore();
        if self.unlock_restore_backups.is_empty() {
            cx.notify();
            return;
        }
        self.unlock_restore = Some(UnlockRestore {
            step: UnlockRestoreStep::List,
            error: None,
            failures: 0,
        });
        cx.notify();
    }

    /// A row of the list: ask for that backup's password.
    pub fn choose_unlock_restore_backup(&mut self, backup: &Path, cx: &mut Context<Self>) {
        let listed = self.unlock_restore_backups.iter().any(|b| b.path == backup);
        if !listed || self.busy.is_some() {
            return;
        }
        if let Some(flow) = self.unlock_restore.as_mut() {
            flow.step = UnlockRestoreStep::Password {
                backup: backup.to_owned(),
            };
            flow.error = None;
            cx.notify();
        }
    }

    /// The password step's submit: an ordinary password unlock with it first. If it opens
    /// the vault, that is all (a plain unlock; nothing is restored). If not, the password
    /// is tried on the chosen backup ([`Self::restore_check_failed`]), and only a password
    /// that opens the backup reaches the guarded danger confirm.
    pub fn submit_unlock_restore_password(
        &mut self,
        password: SecretString,
        cx: &mut Context<Self>,
    ) {
        if self.busy.is_some() || !self.locked {
            return;
        }
        let Some(flow) = self.unlock_restore.as_mut() else {
            return;
        };
        let UnlockRestoreStep::Password { backup } = &flow.step else {
            return;
        };
        flow.step = UnlockRestoreStep::Checking {
            backup: backup.clone(),
            password: password.clone(),
        };
        flow.error = None;
        self.unlock(password, cx);
    }

    /// The unlock of [`Self::submit_unlock_restore_password`] failed with `e`: true when
    /// the flow took it. A file this password does not open goes on to the backup check
    /// ([`Self::check_restore_backup`]); any other failure is the flow's own fixed error.
    /// Not counted as a card attempt.
    pub(super) fn restore_check_failed(&mut self, e: &SyncError, cx: &mut Context<Self>) -> bool {
        let Some(flow) = self.unlock_restore.as_mut() else {
            return false;
        };
        let UnlockRestoreStep::Checking { backup, password } = &flow.step else {
            return false;
        };
        let backup = backup.clone();
        if offers_restore(e) {
            let password = password.clone();
            self.check_restore_backup(backup, password, cx);
        } else {
            eprintln!(
                "vault: unlock before restore failed: {}",
                bounded_text::error_text(e)
            );
            flow.step = UnlockRestoreStep::Password { backup };
            flow.error = Some(RESTORE_FAILED.into());
        }
        true
    }

    /// The second half of the password step's check (owner report 2026-12-05: a wrong
    /// password used to reach the confirm, refused only by "Replace with backup"): the
    /// password must open the CHOSEN backup before the confirm shows. Read capped and never
    /// through a link, parsed and unlocked on a background task as the backup viewer does
    /// (`screens::unlock_backup`), under the card's "Unlocking…" (it runs as an
    /// unlock); nothing is written and the unlocked backup is dropped there at once. The
    /// flow stays at `Checking` (holding the password) meanwhile; a lock or close ends it.
    fn check_restore_backup(
        &mut self,
        backup: PathBuf,
        password: SecretString,
        cx: &mut Context<Self>,
    ) {
        let (task_backup, task_password) = (backup.clone(), password);
        self.run_bg_timed(
            Busy::Unlocking,
            cx,
            move || crate::screens::unlock_backup(&task_backup, &task_password).map(drop),
            |_| false,
            move |this, result, outcome, cx| {
                this.restore_backup_checked(&backup, result, outcome, cx);
            },
        );
    }

    /// The backup check's result. Opens: the guarded confirm. Wrong password: the password
    /// step again with the card's wrong-password words and a shake. Anything else: the
    /// flow's own fixed error. A flow closed or moved on meanwhile takes nothing.
    fn restore_backup_checked(
        &mut self,
        backup: &Path,
        result: Result<(), Option<String>>,
        outcome: Outcome,
        cx: &mut Context<Self>,
    ) {
        if outcome != Outcome::Fresh {
            return;
        }
        let Some(flow) = self.unlock_restore.as_mut() else {
            return;
        };
        let UnlockRestoreStep::Checking {
            backup: checking,
            password,
        } = &flow.step
        else {
            return;
        };
        if checking != backup {
            return;
        }
        match result {
            Ok(()) => {
                flow.step = UnlockRestoreStep::Confirm {
                    backup: backup.to_owned(),
                    password: password.clone(),
                };
                self.arm_confirm(cx);
            }
            Err(reason) => {
                flow.step = UnlockRestoreStep::Password {
                    backup: backup.to_owned(),
                };
                flow.error = Some(match reason {
                    None => {
                        flow.failures = flow.failures.wrapping_add(1);
                        error_message(&SyncError::Vault(VaultError::WrongPassword)).into()
                    }
                    Some(reason) => {
                        eprintln!("vault: the backup to restore did not open: {reason}");
                        RESTORE_FAILED.into()
                    }
                });
            }
        }
    }

    /// Cancel or Esc anywhere in the flow: back to the card's password field.
    pub fn cancel_unlock_restore(&mut self, cx: &mut Context<Self>) {
        if self.busy.is_some() {
            return;
        }
        self.end_unlock_restore();
        cx.notify();
    }

    /// "Replace with backup": `restore_from_with(…, ReplaceUnopenable)` on a background
    /// task (Argon2 for the backup). Ignored within the confirm guard.
    pub fn confirm_unlock_restore(&mut self, cx: &mut Context<Self>) {
        if self.busy.is_some() || !self.locked || !self.confirm_settled(cx) {
            return;
        }
        let Some(flow) = self.unlock_restore.as_mut() else {
            return;
        };
        let UnlockRestoreStep::Confirm { backup, password } = &flow.step else {
            return;
        };
        let (backup, password) = (backup.clone(), password.clone());
        let root = self.unlock_restore_root();
        let Some(mut vault) = self.take_vault() else {
            return;
        };
        vault.set_backups_dir(root);
        let env = self.unlock_env();
        let task_backup = backup.clone();
        self.run_bg_cx(
            Busy::Restoring,
            cx,
            move || {
                let watch = super::touch_seal::ProofWatch::before_unlock(&vault);
                let result = vault.restore_from_with(
                    &task_backup,
                    &password,
                    RestoreMode::ReplaceUnopenable,
                );
                // The file opened with this password after all (it became openable after
                // the check): what every password unlock does next, on this thread too.
                let after = matches!(result, Ok(RestoreOutcome::Restamped { .. }))
                    .then(|| after_password_unlock(&mut vault, &env, &watch));
                (vault, result, after)
            },
            move |this, (vault, result, after), outcome, cx| {
                this.unlock_restore_finished(&backup, vault, result, after, outcome, cx);
            },
        );
    }

    /// The task's result; `vault` goes back unless the vault was closed meanwhile
    /// (dropping zeroizes it). `after` is set for a `Restamped` result.
    fn unlock_restore_finished(
        &mut self,
        backup: &Path,
        mut vault: SyncedVault,
        result: Result<RestoreOutcome, SyncError>,
        after: Option<AfterUnlock>,
        outcome: Outcome,
        cx: &mut Context<Self>,
    ) {
        if let Err(e) = &result {
            eprintln!(
                "vault: restore from the unlock screen failed: {}",
                bounded_text::error_text(e)
            );
        }
        match (outcome, result, after) {
            (Outcome::Closed, ..) => self.report_lock(None, &lock_vault(&mut vault)),
            // Restamped, then locked meanwhile (idle, sleep, ⌘L): a password unlock locked
            // while it ran (claimed first, so an Unsaved copy goes to the right folder),
            // and the restore's toast held for the next unlock.
            (Outcome::Locked, Ok(RestoreOutcome::Restamped { report, .. }), Some(after)) => {
                self.password_unlock_locked(vault, after, cx);
                let name = bounded_text::disk_name(backup);
                self.hold_for_unlock(Toast::window(backups::restored_message(
                    &name,
                    report.trashed,
                )));
            }
            // Locked meanwhile otherwise: the flow is gone, the vault locked again under
            // the session's root, and the result said in the app's own words.
            (Outcome::Locked, result, _) => {
                let lock = lock_vault(&mut vault);
                vault.set_backups_dir(self.session_backups_root());
                self.vault = Some(vault);
                let message = match result {
                    Ok(_) => backups::RESTORE_REPLACED,
                    Err(_) => RESTORE_FAILED,
                };
                self.set_toast(Toast::window(message));
                self.report_lock(None, &lock);
            }
            // The race of the check: the file opened with this password after all. Every
            // step of a password unlock, then the Settings restore's own handling.
            (Outcome::Fresh, Ok(restored @ RestoreOutcome::Restamped { .. }), Some(after)) => {
                self.password_unlock_fresh(vault, after, cx);
                self.restored(backup, restored, cx);
            }
            // The Settings restore's `Replaced` handling: judged without re-claiming, the
            // anchor reset, locked, the toast; the next unlock takes the backup's password.
            (Outcome::Fresh, Ok(restored), _) => {
                self.vault = Some(vault);
                self.restored(backup, restored, cx);
                self.clear_unlock_restore();
            }
            (Outcome::Fresh, Err(e), _) => {
                vault.set_backups_dir(self.session_backups_root());
                self.vault = Some(vault);
                if let Some(flow) = self.unlock_restore.as_mut() {
                    // The password field again, empty, with the app's own reason.
                    flow.step = UnlockRestoreStep::Password {
                        backup: backup.to_owned(),
                    };
                    flow.error = Some(
                        if matches!(e, SyncError::Vault(VaultError::WrongPassword)) {
                            flow.failures = flow.failures.wrapping_add(1);
                            error_message(&e).into()
                        } else {
                            RESTORE_FAILED.into()
                        },
                    );
                }
            }
        }
        // The file may now be the backup's format (I-27); the vault is back by now.
        self.refresh_format();
    }
}
