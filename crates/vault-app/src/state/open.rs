//! Opening and creating a vault, installing the opened vault, and the recent list, with
//! the texts for a vault that cannot be opened (damaged package entries L-33, local state
//! claimed at install L-39, error text cleaned L-36).

use std::path::{Path, PathBuf};

use gpui::{Context, SharedString};
use vault_core::{KdfParams, SecretString, VaultError};
use vault_sync::{SyncError, SyncedVault, VAULT_FILE_NAME};

use super::local::local_of;
use super::security::kdf_seen_of;
use super::unlock::{NEWER_VERSION, OLDER_VERSION, newer_version, older_version, unlock_blocked};
use super::{
    AppState, Busy, KDF_TARGET, OpenRepair, Outcome, REPAIRED_NO_VAULT, Screen, TouchAuto,
    bounded_text, cloud, disk_name, lock_vault, package_repair, persist, sync, trash,
};

impl AppState {
    /// Opens the vault package at `path` (locked) and shows the unlock screen.
    pub fn open_vault(&mut self, path: PathBuf, cx: &mut Context<Self>) {
        self.open_vault_at(path, false, cx);
    }

    /// [`Self::open_vault`]; `after_repair` is the retry after the choose card's Repair,
    /// which words a missing `vault.bin` differently and offers no second Repair.
    pub(super) fn open_vault_at(
        &mut self,
        path: PathBuf,
        after_repair: bool,
        cx: &mut Context<Self>,
    ) {
        if self.refuse_while_replacing(cx) || self.busy.is_some() {
            return;
        }
        self.close_vault(cx);
        let (device_id, task_path) = (self.device_id, path.clone());
        self.run_bg(
            Busy::Opening,
            cx,
            move || SyncedVault::open(&task_path, device_id, cloud::hooks()),
            move |this, result, outcome| {
                if outcome == Outcome::Closed {
                    return;
                }
                match result {
                    Ok(vault) => {
                        this.install(vault, true);
                        this.remember(&path);
                        this.touch.auto = TouchAuto::OnAppear;
                        this.screen = Screen::Unlock;
                    }
                    // A newer file: show the unlock card with the reason, so the user
                    // sees which vault it is and can leave with "Open another vault…".
                    Err(e) if let Some(blocked) = unlock_blocked(&e) => {
                        this.vault_path = Some(path.clone());
                        this.remember(&path);
                        this.unlock_blocked = Some(blocked);
                        this.screen = Screen::Unlock;
                    }
                    Err(e) => {
                        let mut message = error_message(&e);
                        let mut repair = None;
                        match &e {
                            // Only a vanished package leaves recents; a package that lost
                            // its vault.bin stays, the message says what is wrong.
                            SyncError::NoVault(p) if p == &path => this.forget(&path),
                            // A plain file remembered from before the package layout is
                            // flagged in recents. A plain file just picked in the open
                            // panel is simply not a package.
                            SyncError::NotAPackage(_) if this.recent_vaults.contains(&path) => {
                                this.legacy_recents.insert(path.clone());
                                message = LEGACY_LAYOUT.into();
                            }
                            // The damaged entry was a folder named `vault.bin`, now aside.
                            SyncError::NoVault(p)
                                if after_repair
                                    && p.file_name().is_some_and(|n| n == VAULT_FILE_NAME) =>
                            {
                                message = REPAIRED_NO_VAULT.into();
                            }
                            // A broken `.lock` or `vault.bin` (L-33): the card offers
                            // Repair for exactly these two.
                            SyncError::UnsafePackageEntry(entry) => {
                                message = damaged_entry_message(entry);
                                repair = package_repair::repairable_package(entry, &path);
                            }
                            _ => {}
                        }
                        let message: SharedString = message.into();
                        this.open_repair = repair.map(|package| OpenRepair {
                            open: path.clone(),
                            package,
                            message: message.clone(),
                        });
                        this.error = Some(message);
                    }
                }
            },
        );
    }

    /// Calibrates the KDF, creates a new vault at `path` and shows it unlocked.
    pub fn create_vault(&mut self, path: PathBuf, password: SecretString, cx: &mut Context<Self>) {
        if self.refuse_while_replacing(cx) || self.busy.is_some() {
            return;
        }
        self.close_vault(cx);
        let (device_id, task_path) = (self.device_id, path.clone());
        self.run_bg_cx(
            Busy::Calibrating,
            cx,
            move || {
                let kdf = KdfParams::calibrate(KDF_TARGET);
                SyncedVault::create(&task_path, &password, kdf, device_id, cloud::hooks())
            },
            move |this, result, outcome, cx| match result {
                Ok(mut vault) => {
                    // The file exists now whatever the user did meanwhile.
                    this.remember(&path);
                    match outcome {
                        Outcome::Fresh => {
                            let seen = kdf_seen_of(&vault);
                            this.install(vault, false);
                            this.remember_kdf(seen, cx);
                            this.unlocked_cx(cx);
                            this.end_unlock_toasts();
                            this.password_unlocked(true, true);
                            this.show_onboarding = true;
                        }
                        Outcome::Locked => {
                            let (seen, session) = (kdf_seen_of(&vault), local_of(&vault));
                            let outcome = lock_vault(&mut vault);
                            this.report_lock(None, &outcome);
                            this.install(vault, true);
                            this.claim_local(session, true);
                            this.remember_kdf(seen, cx);
                            this.screen = Screen::Unlock;
                        }
                        // Dropping zeroizes the keys.
                        Outcome::Closed => this.report_lock(None, &lock_vault(&mut vault)),
                    }
                }
                Err(e) if outcome != Outcome::Closed => {
                    this.error = Some(error_message(&e).into());
                }
                Err(_) => {}
            },
        );
    }

    pub(super) fn install(&mut self, mut vault: SyncedVault, locked: bool) {
        trash::install_sweep_hook(&mut vault);
        self.sync_events = Some(vault.subscribe());
        self.vault_path = Some(vault.path().to_owned());
        self.vault_id = Some(vault.locked_summary().vault_id);
        self.local = None;
        // A lock line saved before a quit (review XA2), until the next unlock.
        self.sync.lock_notice = (self.vault_id)
            .and_then(|id| self.settings.lock_notices.get(&id))
            .map(|e| e.notice.text());
        // A vault installed unlocked (create, tests) claims its local state now (L-39).
        let session = local_of(&vault);
        self.vault = Some(vault);
        self.locked = locked;
        self.clear_session();
        self.abandon_qr_scan();
        self.attach_vault();
        self.claim_local(session, false);
        self.refresh_touch();
    }

    fn remember(&mut self, path: &Path) {
        persist::push_recent(&mut self.recent_vaults, path);
        self.legacy_recents.remove(path);
        if self.persist_recent {
            persist::save_recent(&self.recent_vaults);
        }
    }

    pub(crate) fn forget(&mut self, path: &Path) {
        self.recent_vaults.retain(|p| p != path);
        self.legacy_recents.remove(path);
        if self.persist_recent {
            persist::save_recent(&self.recent_vaults);
        }
    }
}

/// Shown when a chosen folder is not a vault package.
pub const NOT_A_PACKAGE: &str =
    "Not a vault package. Choose a “.vault” package that contains vault.bin.";

/// Shown for a vault in the pre-package single-file layout, which is not migrated.
pub const LEGACY_LAYOUT: &str = "This vault uses the old single-file layout; create a new vault.";

/// Opening refused a package entry that is a link, a folder or a special file (L-33). The
/// name comes from disk: cleaned and cut by `disk_name`.
pub fn damaged_entry_message(entry: &Path) -> String {
    format!(
        "This vault package has a damaged entry (\u{201c}{}\u{201d}) and cannot be opened yet.",
        disk_name(entry)
    )
}

/// Shown for a vault that fails its integrity check, and for a header whose format version
/// is not a newer one (version 0 is damage, 01 §1).
pub const DAMAGED: &str = "This vault failed its integrity check and may have been tampered with.";

/// User-facing text for a failed vault operation. Never contains secrets.
pub(super) fn error_message(e: &SyncError) -> String {
    match e {
        SyncError::Vault(VaultError::WrongPassword) => "Wrong password. Try again.".into(),
        SyncError::Vault(VaultError::BadMagic) => "This file is not a vault.".into(),
        e if newer_version(e) => NEWER_VERSION.into(),
        e if older_version(e) => OLDER_VERSION.into(),
        SyncError::Vault(VaultError::UnsupportedVersion(_) | VaultError::Tampered(_)) => {
            DAMAGED.into()
        }
        // vault-sync reports the inner file when the package exists but has no vault.bin.
        SyncError::NoVault(p) if p.file_name().is_some_and(|n| n == VAULT_FILE_NAME) => {
            NOT_A_PACKAGE.into()
        }
        SyncError::NoVault(p) => format!("No vault at {}. Removed from recents.", disk_name(p)),
        SyncError::NotAPackage(_) => NOT_A_PACKAGE.into(),
        SyncError::AlreadyExists(p) => format!("{} already exists.", disk_name(p)),
        // `open` and `unlock` take the package's shared lock and wait for a writer.
        SyncError::SaveLockTimeout(_) => sync::SAVE_BUSY.into(),
        // L-36: free text that can carry file names and file data.
        other => bounded_text::error_text(other),
    }
}
