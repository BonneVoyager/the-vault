//! The key offers, the key mismatch and the lock notices (03 §6 "Key offers", 05 §3): the
//! key taken from a conflicted copy, the key-offer prompt, re-entering the password after a
//! key replaced on another device, and the unlock card's line after a lock while a key
//! mismatch stood (format 5 package 6).

use gpui::Context;
use serde::{Deserialize, Serialize};
use vault_core::{Item, SecretString};
use vault_sync::{KeyAcceptance, SyncError, SyncedVault};

use super::bounded_text::error_text;
use super::local;
use super::touch_seal::ProofWatch;
use super::{AppState, Busy, Mode, Outcome, Toast};

impl AppState {
    /// [`SyncEvent::KeyChangedByConflictCopy`](vault_sync::SyncEvent::KeyChangedByConflictCopy),
    /// unlocked: as after this Mac's own key replacement (`rotation.rs`), this Mac's Touch
    /// ID setup goes (Keychain item and policy entry: its enclave slot wrapped the old key)
    /// and this vault's local state moves to the new key's tag (L-39), so the next unlock
    /// finds it this vault's. The notice is an instruction (`keep`): the copy's own "Vault
    /// updated" toast, which follows (`ConflictAbsorbed` comes after this event), joins it
    /// instead of replacing it.
    pub(super) fn key_taken_from_copy(&mut self, cx: &mut Context<Self>) {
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
                self.sync.key_offer_error = Some(super::open::error_message(&e).into());
            }
        }
    }

    /// Marks edit-buffer rows (and the title) that the user touched and that changed
    /// remotely since editing began. The user's value still wins on save.
    pub(super) fn mark_remote_edits(&mut self) {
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
                        super::security::on_disk_kdf(&vault)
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
                (vault, result, saved, on_disk, proven)
            },
            move |this, (mut vault, result, saved, on_disk, proven), outcome| match (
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
                    this.sync.key_mismatch = false;
                    if let Some(e) = saved.and_then(|r| this.record_save(r)) {
                        this.set_toast(Toast::window(format!("Could not save: {e}")));
                    }
                    this.vault_changed();
                }
                (Outcome::Fresh, Err(e)) => {
                    this.vault = Some(vault);
                    // Still the session it was: its root back.
                    this.apply_backups_root();
                    this.sync.key_mismatch_error =
                        Some(this.unlock_error_message(&e, on_disk).into());
                }
            },
        );
    }
}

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
