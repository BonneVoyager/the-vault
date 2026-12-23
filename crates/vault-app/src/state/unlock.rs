//! The password unlock and what follows a successful unlock: the hold and finish timings,
//! the card's block for a file this build cannot read, the thread half of a password
//! unlock and the main-thread steps after it (specs/05-ui.md §2.2, §2.3).

use std::sync::Arc;
use std::time::Duration;

use gpui::Context;
use vault_core::{SecretString, VaultError};
use vault_sync::{Freshness, SaveBlocked, SyncError, SyncedVault};

use super::local::local_of;
use super::security::{kdf_seen_of, on_disk_kdf};
use super::{
    AppState, Busy, Outcome, Screen, Toast, local_backups, lock_vault, touch_id, touch_seal, trash,
    unlock_restore,
};
use crate::biometric::Biometrics;

/// Shortest time "Unlocking…" stays up, from the start of a password or Touch ID unlock
/// to its result (success or failure), so the card never flashes (specs/05-ui.md §2.2).
pub const MIN_UNLOCK_HOLD: Duration = Duration::from_millis(500);
/// Shortest finish animation after a successful unlock (05 §2.2).
pub const MIN_UNLOCK_FINISH: Duration = Duration::from_millis(200);
/// Locked → unlocked crossfade (05 §2.3): the main screen alone, after the finish.
pub const UNLOCK_CROSSFADE: Duration = Duration::from_millis(150);

/// A successful unlock's finish: the unlock screen stops the wheel and flares the
/// keyhole for `duration`, then the main screen replaces it and fades in for
/// [`UNLOCK_CROSSFADE`]; the hold covers both when the result is fast.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct UnlockFinish {
    pub(crate) duration: Duration,
    /// `lock_gen` when it started: unique per finish, keys its animations.
    pub(crate) id: u64,
}

/// Why the unlock screen shows a message in place of its controls (05 §2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnlockBlocked {
    /// The format version, or every key slot, is newer than this build understands.
    NewerVersion,
    /// The file is labelled with a previous format version this build no longer reads.
    OlderVersion,
}

impl UnlockBlocked {
    /// The unlock card's text in place of its controls.
    pub fn text(self) -> &'static str {
        match self {
            Self::NewerVersion => NEWER_VERSION,
            Self::OlderVersion => OLDER_VERSION,
        }
    }

    /// The card's block for a save block seen while locked, if it is one: a file this build
    /// cannot read by its version label.
    pub fn from_save_blocked(blocked: SaveBlocked) -> Option<Self> {
        match blocked {
            SaveBlocked::NewerVersion(_) => Some(Self::NewerVersion),
            SaveBlocked::OlderVersion(_) => Some(Self::OlderVersion),
            SaveBlocked::ForeignVault | SaveBlocked::PasswordUnlockRequired => None,
        }
    }
}

/// The unlock screen's text for [`UnlockBlocked::NewerVersion`].
pub const NEWER_VERSION: &str = "This vault was created by a newer version of Vault.";

/// The unlock screen's text for [`UnlockBlocked::OlderVersion`] (what the file's
/// unauthenticated label claims).
pub const OLDER_VERSION: &str =
    "This vault uses a previous format version that is no longer supported.";

/// Whether `e` reports a format version newer than this build writes. Version 0, or one
/// at or below [`vault_core::FORMAT_VERSION`], is damage and not "newer".
pub(super) fn newer_version(e: &SyncError) -> bool {
    match e {
        SyncError::Vault(VaultError::UnsupportedVersion(v)) => *v > vault_core::FORMAT_VERSION,
        SyncError::Vault(VaultError::NoUsableSlot) => true,
        _ => false,
    }
}

/// Whether `e` reports a format version label below what this build reads (1 to
/// `MIN_FORMAT_VERSION - 1`, [`vault_sync::is_older_format`]); version 0 stays damage.
pub(super) fn older_version(e: &SyncError) -> bool {
    matches!(e, SyncError::Vault(VaultError::UnsupportedVersion(v)) if vault_sync::is_older_format(*v))
}

/// The open or unlock failure that blocks unlocking with this build, if `e` is one.
pub(super) fn unlock_blocked(e: &SyncError) -> Option<UnlockBlocked> {
    if newer_version(e) {
        Some(UnlockBlocked::NewerVersion)
    } else {
        older_version(e).then_some(UnlockBlocked::OlderVersion)
    }
}

impl AppState {
    /// Verifies `password` on a background thread and unlocks on success.
    pub fn unlock(&mut self, password: SecretString, cx: &mut Context<Self>) {
        if self.busy.is_some() || !self.locked {
            return;
        }
        let Some(mut vault) = self.take_vault() else {
            return;
        };
        local_backups::unclaimed(&mut vault);
        let env = self.unlock_env();
        self.run_bg_timed(
            Busy::Unlocking,
            cx,
            move || {
                let watch = touch_seal::ProofWatch::before_unlock(&vault);
                let result = vault.unlock(&password);
                let after = match result {
                    Ok(()) => Some(after_password_unlock(&mut vault, &env, &watch)),
                    Err(_) => None,
                };
                // L-01: the costs the file asks for now, to compare with the last ones seen.
                let on_disk = match result {
                    Err(SyncError::Vault(VaultError::WrongPassword)) => on_disk_kdf(&vault),
                    _ => None,
                };
                (vault, result.map(|()| after), on_disk)
            },
            |(_, result, ..)| result.is_ok(),
            |this, (mut vault, result, on_disk), outcome, cx| match (outcome, result) {
                // The user switched or closed the vault meanwhile; dropping zeroizes it.
                (Outcome::Closed, _) => this.report_lock(None, &lock_vault(&mut vault)),
                (Outcome::Fresh, Ok(Some(after))) => {
                    this.password_unlock_fresh(vault, after, cx);
                }
                (Outcome::Locked, Ok(Some(after))) => {
                    this.password_unlock_locked(vault, after, cx);
                }
                (_, Ok(None)) => unreachable!("an unlock that succeeded has its follow-up"),
                (_, Err(e)) if let Some(blocked) = unlock_blocked(&e) => {
                    this.vault = Some(vault);
                    this.unlock_blocked = Some(blocked);
                    // The card hides the restore flow: its password goes now.
                    this.end_unlock_restore();
                }
                (outcome, Err(e)) => {
                    this.vault = Some(vault);
                    // The unlock-screen restore's own check (L-47): not a card attempt.
                    if outcome == Outcome::Fresh && this.restore_check_failed(&e, cx) {
                        return;
                    }
                    this.unlock_failures = this.unlock_failures.wrapping_add(1);
                    this.error = Some(this.unlock_error_message(&e, on_disk).into());
                    // L-47: the unlock card's restore link, when this Mac has a backup.
                    if outcome == Outcome::Fresh && unlock_restore::offers_restore(&e) {
                        this.offer_unlock_restore();
                    }
                }
            },
        );
    }

    /// What a password unlock's thread needs after `SyncedVault::unlock` succeeded.
    pub(super) fn unlock_env(&self) -> UnlockEnv {
        UnlockEnv {
            check: self.touch_check(),
            bio: self.biometrics.clone(),
        }
    }

    /// A password unlock that succeeded with nothing locked or closed meanwhile: the one
    /// place its main-thread steps live (the unlock, and the unlock-screen restore whose
    /// file opened after all, L-47).
    pub(super) fn password_unlock_fresh(
        &mut self,
        vault: SyncedVault,
        after: AfterUnlock,
        cx: &mut Context<Self>,
    ) {
        let (seen, session) = (kdf_seen_of(&vault), local_of(&vault));
        self.vault = Some(vault);
        // First: every write below goes to this vault's own entries (L-39).
        self.claim_local(session, true);
        self.remember_kdf(seen, cx);
        // A stale file raises the strip, which no later toast can hide (L-37).
        self.unlocked_from(after.opened, cx);
        self.password_unlocked(true, after.proven);
        self.stale_cleaned(after.cleaned);
        // The unlock merged the file on disk: our enclave slot may be gone.
        if self.recheck_touch_slot() {
            self.set_toast(Toast::window(touch_id::SLOT_GONE));
        }
        self.end_unlock_toasts();
    }

    /// [`Self::password_unlock_fresh`] for a session locked while the unlock ran.
    pub(super) fn password_unlock_locked(
        &mut self,
        vault: SyncedVault,
        after: AfterUnlock,
        cx: &mut Context<Self>,
    ) {
        let (seen, session) = (kdf_seen_of(&vault), local_of(&vault));
        self.vault = Some(vault);
        // Claimed first, so the lock keeps unsaved state in the right folder.
        self.claim_local(session, true);
        // Before the lock: the Touch ID entry is sealed under the key (04 §2).
        self.password_unlocked(false, after.proven);
        if let Some(vault) = self.vault.as_mut() {
            let outcome = lock_vault(vault);
            self.report_lock(None, &outcome);
        }
        self.remember_kdf(seen, cx);
        self.stale_cleaned(after.cleaned);
    }

    /// Starts the finish of a successful unlock with `remaining` hold left, unless Reduce
    /// Motion is on or the vault locked (or closed, which locks) since `lock_gen`.
    pub(super) fn start_unlock_finish(
        &mut self,
        remaining: Duration,
        lock_gen: u64,
        cx: &mut Context<Self>,
    ) -> Option<UnlockFinish> {
        if self.reduce_motion || lock_gen != self.lock_gen {
            return None;
        }
        let finish = UnlockFinish {
            duration: remaining
                .saturating_sub(UNLOCK_CROSSFADE)
                .max(MIN_UNLOCK_FINISH),
            id: lock_gen,
        };
        self.unlock_finish = Some(finish);
        cx.notify();
        Some(finish)
    }

    /// [`Self::unlocked`] from a context that can schedule work: content the unlock sweep
    /// stripped is written by the next autosave, not left on disk until the next edit.
    pub(super) fn unlocked_cx(&mut self, cx: &mut Context<Self>) {
        let on_disk = self.vault.as_ref().and_then(SyncedVault::on_disk_freshness);
        self.unlocked_from(on_disk, cx);
    }

    /// [`Self::unlocked_cx`] judging `opened`, the file as the unlock opened it (a password
    /// unlock may rewrite it before this runs: stale Touch ID cleanup).
    fn unlocked_from(&mut self, opened: Option<Freshness>, cx: &mut Context<Self>) {
        if self.unlocked() > 0 {
            self.schedule_autosave(cx);
        }
        // Once per unlock; a later toast of the same unlock (Touch ID slot gone) replaces
        // it.
        if self
            .vault
            .as_ref()
            .and_then(SyncedVault::vault)
            .is_some_and(|v| v.header().kdf.below_recommended())
        {
            self.set_toast(Toast::window(WEAK_KDF));
        }
        // I-02: judge the file just opened against this Mac's anchor, then raise the
        // anchor to it (a rewrite by the unlock itself counts from the next save). Below
        // the anchor: the persistent stale-file strip (L-37), not a toast.
        if self.below_anchor(opened) {
            self.set_stale_flag(true);
        }
        self.raise_freshness_to(opened);
        self.sweep_plain_temps(cx);
        // Last in here, and protected from the unlock's later toasts.
        self.release_unlock_toast();
        self.show_settings_reset_if_free(cx);
        // The password audit's scoring, off the main thread (finding 11).
        self.kick_audit(cx);
    }

    /// Shows the unlocked vault. Returns how many trashed items the sweep stripped (the
    /// vault is then dirty; [`Self::unlocked_cx`] schedules their save).
    pub(super) fn unlocked(&mut self) -> usize {
        self.apply_backup_settings();
        self.sync.save_failing = false;
        // The unlock re-read the file; a refusal from before the lock no longer applies,
        // unless the file on disk still refuses saves (05 §2.3).
        self.clear_save_blocked();
        self.reraise_save_blocked();
        self.locked = false;
        self.error = None;
        self.unlock_blocked = None;
        self.sync.locked_in_mismatch = false;
        self.set_lock_notice(None);
        // From the vault, not from event timing (L-64): copies this unlock offered.
        self.sync.key_offer_error = None;
        self.show_key_offers();
        // Items past the 30 days go before anything shows them (05 §2.3), and from every
        // later write, vault-sync's own included (a reopened vault was not `install`ed).
        if let Some(vault) = self.vault.as_mut() {
            trash::install_sweep_hook(vault);
        }
        let stripped = self.expire_trash();
        self.vault_changed();
        self.screen = Screen::Main;
        self.unlock_failures = 0;
        self.clear_unlock_restore();
        self.unlock_count = self.unlock_count.wrapping_add(1);
        self.touch_activity();
        stripped
    }
}

/// Toast after an unlock of a vault whose Argon2 costs are under the recommended floor
/// (security review 2026-11-26 L-20; `KdfParams::below_recommended`). It names
/// Re-calibrate: a password change keeps the header's costs (L-41).
pub const WEAK_KDF: &str = "This vault's encryption settings are below the recommended \
     minimum. Re-calibrate them in Settings \u{25b8} Security.";

/// What a password unlock's thread needs after `SyncedVault::unlock` succeeded.
pub(super) struct UnlockEnv {
    check: touch_id::TouchCheck,
    bio: Arc<dyn Biometrics>,
}

/// What a password unlock's thread did after `SyncedVault::unlock` succeeded.
pub(super) struct AfterUnlock {
    /// The file as opened, before the cleanup below rewrites it (I-02).
    opened: Option<Freshness>,
    cleaned: Option<Result<(), String>>,
    /// The header in memory is the one the password opened: no password change adopted
    /// from another Mac by the unlock's merges (L-57). `false` withholds the seal.
    proven: bool,
}

/// The thread half of every password unlock, right after `SyncedVault::unlock` succeeded
/// (the unlock, and the unlock-screen restore whose file opened after all, L-47).
pub(super) fn after_password_unlock(
    vault: &mut SyncedVault,
    env: &UnlockEnv,
    watch: &touch_seal::ProofWatch,
) -> AfterUnlock {
    let proven = watch.holds(vault);
    let opened = vault.on_disk_freshness();
    // L-39: the vault just opened, judged against the stored Touch ID entry.
    let session = local_of(vault);
    // A stale Touch ID setup of this vault goes now, while the password is fresh (04 §2);
    // another file's setup is never touched.
    let cleaned = touch_id::clean_stale(vault, &*env.bio, &env.check, session);
    AfterUnlock {
        opened,
        cleaned,
        proven,
    }
}
