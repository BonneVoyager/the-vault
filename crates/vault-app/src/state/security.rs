//! Settings ▸ Security (specs/05-ui.md §2.5): change the master password, re-calibrate the
//! KDF, rotate the vault key. Turning Touch ID off also runs through [`AppState::security_task`];
//! enabling it and the policy live in `touch_id.rs`.
//!
//! Each operation does Argon2 work, so it moves the vault into a background task through
//! `run_bg` (like unlock and restore): `busy` is set, `poll_sync` leaves sync events queued,
//! and the vault is saved on that thread before it comes back, so a lock or quit during the
//! Argon2 window cannot lose the re-keyed header. Each goes through the unsaved-changes
//! guard first.

use std::time::{Duration, Instant};

use gpui::{Context, SharedString};
use vault_core::{
    ExposeSecret as _, KdfParams, LockedVault, SecretString, UnlockedVault, Uuid, VaultError,
};
use vault_sync::{SyncError, SyncedVault};

use super::touch_seal::{HeaderPrint, ProofWatch};
use super::{AppState, Busy, KDF_TARGET, KdfSeen, Navigation, Outcome, Toast, Upgrade};

/// Unlock error for a wrong password when the file's Argon2 costs differ from the ones last
/// seen on this Mac (security review 2026-11-26 L-01): an attacker who raises them makes the
/// correct password fail, and the user should not conclude they forgot it.
pub const KDF_CHANGED: &str = "Wrong password. This vault's encryption settings changed since \
    it was last unlocked on this Mac; if you did not re-calibrate them, the file may have been \
    altered.";

/// Unlock card (and key-mismatch prompt) text for [`SyncError::FileChangedSinceVerified`]
/// (security review 2026-11-28 I-15): the password opens the copy this session verified,
/// not the file on disk now.
pub const FILE_CHANGED_SINCE_VERIFIED: &str = "This password opens the vault as this Mac last \
    saw it, but not the file that is there now. The vault file may have been altered or \
    replaced, or its password changed on another device; a backup may hold a good copy.";

/// The costs in the unlocked vault's header.
pub(super) fn kdf_seen_of(vault: &SyncedVault) -> Option<KdfSeen> {
    vault.vault().map(|v| KdfSeen::from(&v.header().kdf))
}

/// The costs in the header of `vault.bin` as it is on disk now, read the way the package
/// reads it. `None` if the file cannot be read or parsed.
pub(super) fn on_disk_kdf(vault: &SyncedVault) -> Option<KdfSeen> {
    let bytes = vault_sync::read_package_entry_capped(vault.vault_file()).ok()?;
    let locked = LockedVault::parse(&bytes).ok()?;
    Some(KdfSeen::from(locked.kdf_params()))
}

/// Inline error of a Security operation whose save failed after it upgraded the format,
/// when the file on disk turned out upgraded (review W3): the operation may not be there.
pub const NOT_CONFIRMED: &str = "The vault was upgraded, but this change may not have been \
    saved. Try again.";

/// Index of the Security tab in the settings sheet.
pub const SECURITY_TAB: usize = 1;

/// The inline form open in the Security tab.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecurityForm {
    /// Current, new and confirm fields.
    ChangePassword,
    /// Master password prompt before re-calibrating.
    Recalibrate,
    /// Red confirm with a master password prompt.
    RotateKey,
    /// Master password prompt before turning Touch ID off.
    DisableTouchId,
    /// "Use this vault on this Mac" (L-39): the danger confirm for an older file, then the
    /// master password prompt ([`SecurityUi::use_confirmed`]).
    UseThisVault,
}

/// Argon2 costs of a measurement (the salt does not affect timing).
pub type KdfCost = (u32, u32, u32);

fn cost(p: &KdfParams) -> KdfCost {
    (p.m_cost_kib, p.t_cost, p.p_cost)
}

#[derive(Debug)]
pub struct SecurityUi {
    pub form: Option<SecurityForm>,
    /// Inline error under the open form.
    pub error: Option<SharedString>,
    /// The "Advanced" disclosure holding "Rotate vault key". Collapsed by default.
    pub advanced_open: bool,
    /// One derivation with these costs took this long on this Mac. Per costs, not per
    /// vault, so it survives switching vaults and goes stale after a re-calibration.
    pub kdf_timing: Option<(KdfCost, Duration)>,
    pub measuring: bool,
    /// Target of "Re-calibrate" (01 §6). Tests lower it so calibration stops at once.
    pub calibration_target: Duration,
    /// The change-password form's "Also replace the vault key" checkbox (off by default).
    pub replace_key: bool,
    /// Muted line under the form (a cancelled key replacement).
    pub notice: Option<SharedString>,
    /// The key replacement in progress, if any (`rotation.rs`).
    pub replacing: Option<super::rotation::KeyReplacement>,
    /// [`SecurityForm::UseThisVault`] shows the password prompt (the file is not older, or
    /// its danger confirm was accepted).
    pub use_confirmed: bool,
    /// Tests: cancel as if the user pressed Cancel when blob `n` is about to start.
    #[cfg(test)]
    pub cancel_at: Option<usize>,
    /// Tests: every progress call that reached the main thread.
    #[cfg(test)]
    pub progress_log: Vec<(vault_sync::ResealProgress, bool)>,
    /// Tests: `rotate_key` panics before it starts.
    #[cfg(test)]
    pub panic_in_task: bool,
    /// Tests: the task panics right after `rotate_key` returned (the switch saved).
    #[cfg(test)]
    pub panic_after_switch: bool,
}

impl Default for SecurityUi {
    fn default() -> Self {
        Self {
            form: None,
            error: None,
            advanced_open: false,
            kdf_timing: None,
            measuring: false,
            calibration_target: KDF_TARGET,
            replace_key: false,
            notice: None,
            replacing: None,
            use_confirmed: false,
            #[cfg(test)]
            cancel_at: None,
            #[cfg(test)]
            progress_log: Vec::new(),
            #[cfg(test)]
            panic_in_task: false,
            #[cfg(test)]
            panic_after_switch: false,
        }
    }
}

/// Why a security operation failed.
pub(super) enum Failure {
    /// Refused before anything changed (wrong password, bad params): shown inline.
    Refused(String),
    /// The change was made in memory but not written.
    Save(SyncError),
}

impl Failure {
    /// A refusal from vault-sync, with the user-facing wrong-password text.
    pub(super) fn refused(e: SyncError) -> Self {
        match e {
            SyncError::Vault(v) => Self::Refused(vault_error_message(&v)),
            other => Self::Refused(other.to_string()),
        }
    }
}

fn vault_error_message(e: &VaultError) -> String {
    match e {
        VaultError::WrongPassword => "The master password is wrong.".into(),
        other => super::error_text(other),
    }
}

impl AppState {
    /// Records `seen` as the current vault's last-seen costs in settings.json (L-01), under
    /// the tag of the vault this session unlocked; never over another file's entry (L-39).
    pub(super) fn remember_kdf(&mut self, seen: Option<KdfSeen>, cx: &mut Context<Self>) {
        if let (Some(id), Some(owner), Some(seen)) = (self.vault_id, self.write_owner(), seen) {
            let unchanged =
                super::local::owned(&self.settings.kdf_seen, id, Some(owner.tag)) == Some(&seen);
            if !unchanged {
                self.update_settings(cx, |s| {
                    super::local::put(&mut s.kdf_seen, id, owner, seen);
                });
            }
        }
    }

    /// The unlock card's status line under the password field: only the two texts that
    /// say more than "wrong password" ([`KDF_CHANGED`], [`FILE_CHANGED_SINCE_VERIFIED`]);
    /// a plain wrong password is the shake alone (05 §2.2, no inline error).
    pub fn unlock_status(&self) -> Option<SharedString> {
        self.unlock_error_status()
    }

    /// The unlock card's notice above [`Self::unlock_status`]: the session was locked for a
    /// password change on another Mac. A failed attempt keeps it (its own status, if any,
    /// shows under it).
    pub fn unlock_notice(&self) -> Option<&'static str> {
        self.password_unlock_required()
            .then_some(super::sync::PASSWORD_CHANGED_ELSEWHERE)
    }

    /// The unlock card's informational line for a file below the current format (I-27):
    /// the password unlock upgrades it. The password-changed notice, when due, is the only
    /// one (it already asks for the password).
    pub fn unlock_upgrade_notice(&self) -> Option<&'static str> {
        (!self.password_unlock_required() && self.upgrade_required())
            .then_some(super::touch_id::UPGRADE_NOTICE)
    }

    /// The unlock card's line after a lock while a key mismatch stood (format 5 package 6):
    /// where this Mac's unsaved changes went. Until the next unlock.
    pub fn unlock_mismatch_notice(&self) -> Option<&'static str> {
        self.sync.lock_notice
    }

    fn unlock_error_status(&self) -> Option<SharedString> {
        self.error
            .clone()
            .filter(|e| *e == KDF_CHANGED || *e == FILE_CHANGED_SINCE_VERIFIED)
    }

    /// The unlock card's text for a failed password unlock: [`KDF_CHANGED`] for a wrong
    /// password when `on_disk` differs from the costs recorded for this vault,
    /// [`FILE_CHANGED_SINCE_VERIFIED`] when the password opens only the copy verified
    /// earlier (vault-sync returns that instead of a wrong password, so the two never
    /// apply to one attempt), otherwise the usual message.
    pub(super) fn unlock_error_message(&self, e: &SyncError, on_disk: Option<KdfSeen>) -> String {
        // Before an unlock the entry is a hint, whoever it belongs to (L-39).
        let recorded = self
            .vault_id
            .and_then(|id| self.settings.kdf_seen.get(&id))
            .map(|t| &t.value);
        match (e, recorded, on_disk) {
            (SyncError::Vault(VaultError::WrongPassword), Some(seen), Some(now))
                if *seen != now =>
            {
                KDF_CHANGED.into()
            }
            (SyncError::FileChangedSinceVerified(_), ..) => FILE_CHANGED_SINCE_VERIFIED.into(),
            _ => super::error_message(e),
        }
    }

    /// KDF params in the unlocked vault's header.
    pub fn current_kdf(&self) -> Option<KdfParams> {
        self.unlocked_vault().map(|v| v.header().kdf.clone())
    }

    /// Seconds one derivation with the current params took, if measured.
    pub fn kdf_seconds(&self) -> Option<f64> {
        let now = self.current_kdf()?;
        self.security
            .kdf_timing
            .filter(|(c, _)| *c == cost(&now))
            .map(|(_, d)| d.as_secs_f64())
    }

    /// Times one derivation of the current params in the background, unless a fresh
    /// measurement is cached or one is running. Called while the Security tab is visible.
    pub fn measure_kdf(&mut self, cx: &mut Context<Self>) {
        if self.security.measuring || self.locked {
            return;
        }
        let Some(params) = self.current_kdf() else {
            return;
        };
        if self.kdf_seconds().is_some() {
            return;
        }
        self.security.measuring = true;
        let costs = cost(&params);
        let task = cx.background_executor().spawn(async move {
            // vault-core exposes no bare derivation; creating a throwaway vault runs
            // exactly one Argon2 derivation with these params (plus microseconds of AEAD).
            let probe = SecretString::new("vault-kdf-probe".to_owned());
            let started = Instant::now();
            drop(UnlockedVault::create(&probe, params, Uuid::nil()));
            started.elapsed()
        });
        cx.spawn(async move |this, cx| {
            let elapsed = task.await;
            this.update(cx, |this, cx| {
                this.security.measuring = false;
                this.security.kdf_timing = Some((costs, elapsed));
                cx.notify();
            })
            .ok();
        })
        .detach();
        cx.notify();
    }

    /// Opens one inline form (closing any other), or closes it with `None`.
    pub fn set_security_form(&mut self, form: Option<SecurityForm>, cx: &mut Context<Self>) {
        if self.busy.is_some() {
            return;
        }
        self.security.form = form;
        self.security.error = None;
        self.security.notice = None;
        self.security.replace_key = false;
        cx.notify();
    }

    pub fn toggle_security_advanced(&mut self, cx: &mut Context<Self>) {
        // A running rotation shows its progress inside the disclosure.
        if self.key_replacing() {
            return;
        }
        self.security.advanced_open = !self.security.advanced_open;
        if !self.security.advanced_open && self.security.form == Some(SecurityForm::RotateKey) {
            self.security.form = None;
            self.security.error = None;
        }
        cx.notify();
    }

    /// Closes the forms (sheet closed, vault locked).
    pub(super) fn reset_security_forms(&mut self) {
        self.security.form = None;
        self.security.error = None;
        self.security.notice = None;
        self.security.replace_key = false;
        self.security.advanced_open = false;
    }

    fn security_error(&mut self, message: &str, cx: &mut Context<Self>) {
        self.security.error = Some(SharedString::from(message.to_owned()));
        cx.notify();
    }

    /// "Change Password": the header's current Argon2 costs with a fresh salt.
    pub fn change_master_password(
        &mut self,
        current: SecretString,
        new: SecretString,
        confirm: SecretString,
        cx: &mut Context<Self>,
    ) {
        if new.expose_secret().is_empty() {
            return self.security_error("Choose a new master password.", cx);
        }
        if new.expose_secret() != confirm.expose_secret() {
            return self.security_error("The new passwords do not match.", cx);
        }
        drop(confirm);
        // Ticked: the password change and the key rotation are one operation (L-29).
        if self.security.replace_key {
            return self.replace_vault_key(current, Some(new), cx);
        }
        self.security_op(
            Busy::ChangingPassword,
            current,
            cx,
            move |v, current| {
                let kdf = KdfParams {
                    // `recommended` draws a fresh 32-byte salt from OsRng.
                    salt: KdfParams::recommended().salt,
                    ..v.header().kdf.clone()
                };
                v.change_password(current, &new, kdf, crate::text::now_millis())
            },
            |_: &mut Self| "Master password changed".into(),
        );
    }

    /// "Re-calibrate": measure this Mac (01 §6), then re-wrap the vault key under the same
    /// password with the new params.
    pub fn recalibrate_kdf(&mut self, password: SecretString, cx: &mut Context<Self>) {
        let target = self.security.calibration_target;
        self.security_op(
            Busy::Recalibrating,
            password,
            cx,
            move |v, password| {
                let kdf = KdfParams::calibrate(target);
                v.change_password(password, password, kdf, crate::text::now_millis())
            },
            |_: &mut Self| "Encryption re-calibrated for this Mac".into(),
        );
    }

    /// "Rotate Key": a fresh vault key under the same password, every attachment
    /// re-sealed (03 §1.2); this Mac's Touch ID setup goes with the old key.
    pub fn rotate_key(&mut self, password: SecretString, cx: &mut Context<Self>) {
        self.replace_vault_key(password, None, cx);
    }

    /// Runs `op` with the typed `password` on the vault in the background, then saves
    /// there. `done` builds the toast. Below the current format the upgrade runs first, in
    /// the same save (review W3, 01 §9): a header at an older version loses to any version 5
    /// header, so a password change made at 4 would be undone by another Mac's upgrade.
    fn security_op(
        &mut self,
        busy: Busy,
        password: SecretString,
        cx: &mut Context<Self>,
        op: impl FnOnce(&mut UnlockedVault, &SecretString) -> Result<(), VaultError> + Send + 'static,
        done: impl FnOnce(&mut Self) -> String + 'static,
    ) {
        let env = self.unlock_env();
        self.security_task_upgrading(
            busy,
            cx,
            move |vault| {
                let unenroll = env.check.may_unenroll(super::local_of(vault));
                let (bio, device, hooks) = (&*env.bio, env.device_id, env.hooks.clone());
                let mut op = Some(op);
                let mut run = |v: &mut UnlockedVault| match op.take() {
                    Some(op) => op(v, &password),
                    None => Ok(()),
                };
                match super::upgrade_format_then(
                    vault, &password, bio, unenroll, device, hooks, &mut run,
                ) {
                    Err(e) => Err(Failure::Refused(vault_error_message(&e))),
                    Ok(Some(upgraded)) => Ok(Some(upgraded)),
                    Ok(None) => {
                        vault
                            .edit(run)
                            .map_err(Failure::Save)?
                            .map_err(|e| Failure::Refused(vault_error_message(&e)))?;
                        vault.save().map_err(Failure::Save).map(|()| None)
                    }
                }
            },
            done,
        );
    }

    /// The single home of the guard, the vault hand-off and the Closed / Locked / Fresh
    /// handling for Security operations. `work` runs on the background executor with the
    /// unlocked vault and must save itself. `done` runs (and builds the toast) when `work`
    /// succeeded, unless the vault was closed meanwhile.
    pub(super) fn security_task(
        &mut self,
        busy: Busy,
        cx: &mut Context<Self>,
        work: impl FnOnce(&mut SyncedVault) -> Result<(), Failure> + Send + 'static,
        done: impl FnOnce(&mut Self) -> String + 'static,
    ) {
        self.security_task_upgrading(busy, cx, |v| work(v).map(|()| None), done);
    }

    /// [`Self::security_task`] for a `work` that may upgrade the format first (W3): its
    /// [`Upgrade`] gets the follow-up of the app's own upgrade at an unlock.
    fn security_task_upgrading(
        &mut self,
        busy: Busy,
        cx: &mut Context<Self>,
        work: impl FnOnce(&mut SyncedVault) -> Result<Option<Upgrade>, Failure> + Send + 'static,
        done: impl FnOnce(&mut Self) -> String + 'static,
    ) {
        if self.busy.is_some() || self.locked || self.vault.is_none() {
            return;
        }
        if !self.guard(Navigation::Security, cx) {
            // The guard's prompt lives in the editor; "Discard" reopens this tab.
            self.settings_open = false;
            cx.notify();
            return;
        }
        let Some(mut vault) = self.take_vault() else {
            return;
        };
        self.security.error = None;
        self.run_bg_cx(
            busy,
            cx,
            move || {
                // L-57: a merge inside `work` (its save, or the password check re-reading
                // the file) may adopt another Mac's password change.
                let watch = ProofWatch::before_events(&vault);
                let result = work(&mut vault);
                let proven = watch.holds(&vault);
                // W3: the upgrade did not land, and the operation saved with it did not
                // either: the session is the file's again (re-read, or locked), as after a
                // failed upgrade at an unlock. Re-read after a failed save that landed the
                // upgrade: its follow-up runs, the operation is not confirmed.
                let (result, upgraded) = match result {
                    Ok(Some(Upgrade::Failed { error, locked })) => (
                        Err(Failure::Refused(error.clone())),
                        Some(Upgrade::Failed { error, locked }),
                    ),
                    Ok(Some(Upgrade::DoneReopened)) => (
                        Err(Failure::Refused(NOT_CONFIRMED.into())),
                        Some(Upgrade::DoneReopened),
                    ),
                    Ok(upgraded) => (Ok(()), upgraded),
                    Err(e) => (Err(e), None),
                };
                (vault, result, proven, upgraded)
            },
            move |this, (mut vault, result, proven, mut upgraded), outcome, cx| match (
                outcome, result,
            ) {
                (Outcome::Closed, _) => this.report_lock(None, &super::lock_vault(&mut vault)),
                (Outcome::Locked, result) => {
                    // Saved with the password just checked: these costs are this Mac's (L-01).
                    let (seen, session) = (kdf_seen_of(&vault), super::local_of(&vault));
                    // A password proof: the Touch ID entry's seal, while the key is here;
                    // withheld for a header adopted from another Mac (L-57).
                    let seal = proven
                        .then(|| this.seal_of(&vault, super::touch_seal::unix_now()))
                        .flatten();
                    let lock = super::lock_vault(&mut vault);
                    this.vault = Some(vault);
                    let save_error = match result {
                        Ok(()) => {
                            // The password was checked; the key may have been adopted from
                            // another device meanwhile (L-39). `done` before the KDF record:
                            // "Use this vault on this Mac" makes the entries writable.
                            this.claim_local(session, true);
                            if seal.is_some() {
                                this.apply_seal(seal);
                            }
                            this.format_upgraded(upgraded.take());
                            let message = done(this);
                            this.remember_kdf(seen, cx);
                            this.set_toast(Toast::window(message));
                            None
                        }
                        Err(Failure::Save(e)) => Some(super::error_message(&e)),
                        Err(Failure::Refused(_)) => {
                            // A failed upgrade that locked the session needs nothing more.
                            if !matches!(
                                upgraded,
                                Some(Upgrade::Failed {
                                    locked: Some(_),
                                    ..
                                })
                            ) {
                                this.format_upgraded(upgraded.take());
                            }
                            None
                        }
                    };
                    // Last, so what happened to the unsaved change is what the user sees.
                    this.report_lock(save_error.as_deref(), &lock);
                }
                (Outcome::Fresh, Ok(())) => {
                    let (seen, session) = (kdf_seen_of(&vault), super::local_of(&vault));
                    this.vault = Some(vault);
                    this.claim_local(session, true);
                    // A password proof (and maybe new password slots and salt): resealed,
                    // unless the operation adopted another Mac's header (L-57).
                    if proven {
                        this.password_proven();
                    }
                    // W3: the upgrade's follow-up and toast; the operation's text joins it.
                    this.format_upgraded(upgraded.take());
                    this.security.form = None;
                    let message = done(this);
                    this.remember_kdf(seen, cx);
                    this.record_save(Ok(()));
                    this.set_toast(Toast::window(message));
                }
                (Outcome::Fresh, Err(Failure::Refused(message))) => {
                    this.vault = Some(vault);
                    this.format_upgraded(upgraded.take());
                    this.security.error = Some(message.into());
                }
                (Outcome::Fresh, Err(Failure::Save(e))) => {
                    this.vault = Some(vault);
                    // Proven, but the new header is only in memory: sealed by the save
                    // that writes it, never before (a lost save keeps the old seal valid).
                    this.touch.seal_pending = Some(super::touch_seal::unix_now());
                    // The header this change made: the only one that save may seal (L-57).
                    this.touch.pending_header = proven
                        .then(|| this.unlocked_vault().map(HeaderPrint::of))
                        .flatten();
                    this.security.form = None;
                    // Still dirty: the next edit's autosave retries.
                    if let Some(msg) = this.record_save(Err(e)) {
                        this.toast =
                            Some(Toast::window(format!("Changed, but not saved yet: {msg}")));
                    }
                }
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    use gpui::{AppContext as _, Entity, TestAppContext};
    use vault_core::{Item, LockedVault};
    use vault_sync::{NoopHooks, SyncedVault};

    use super::*;
    use crate::state::{EditBuffer, Mode, Screen};

    const PW: &str = "correct horse";

    fn secret(s: &str) -> SecretString {
        SecretString::new(s.to_owned())
    }

    /// A vault on disk with two items, opened and unlocked in a fresh state.
    fn setup(dir: &Path, cx: &mut TestAppContext) -> (Entity<AppState>, PathBuf) {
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
        for title in ["GitHub", "Bank"] {
            vault
                .edit(|v| v.insert(Item::new(title, device, 1), 1))
                .unwrap();
        }
        vault.save().unwrap();
        drop(vault);
        let state = open(&path, PW, cx);
        state.read_with(cx, |s, _| assert!(!s.locked, "setup unlock"));
        (state, path)
    }

    /// Opens `path` in a new state and tries to unlock it with `pw`.
    fn open(path: &Path, pw: &str, cx: &mut TestAppContext) -> Entity<AppState> {
        let state = cx.new(|_| AppState::new(Uuid::new_v4(), Vec::new(), false));
        let p = path.to_owned();
        state.update(cx, |s, cx| s.open_vault(p, cx));
        cx.run_until_parked();
        state.update(cx, |s, cx| s.unlock(secret(pw), cx));
        cx.run_until_parked();
        state
    }

    fn unlocks(path: &Path, pw: &str, cx: &mut TestAppContext) -> bool {
        let state = open(path, pw, cx);
        state.read_with(cx, |s, _| !s.locked)
    }

    fn on_disk_kdf(path: &Path) -> KdfParams {
        LockedVault::parse(&std::fs::read(path.join("vault.bin")).unwrap())
            .unwrap()
            .kdf_params()
            .clone()
    }

    /// `header.slots_modified_at` of the file on disk (0 when absent).
    fn on_disk_slots_stamp(path: &Path) -> u64 {
        LockedVault::parse(&std::fs::read(path.join("vault.bin")).unwrap())
            .unwrap()
            .header()
            .slots_stamp()
    }

    fn titles(state: &Entity<AppState>, cx: &mut TestAppContext) -> Vec<String> {
        state.read_with(cx, |s, _| {
            let mut t: Vec<_> = s
                .unlocked_vault()
                .unwrap()
                .items()
                .map(|i| i.title.clone())
                .collect();
            t.sort();
            t
        })
    }

    #[gpui::test]
    fn change_password_round_trip(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, path) = setup(dir.path(), cx);
        let before = on_disk_kdf(&path);
        let stamp_before = on_disk_slots_stamp(&path);

        // Validation and a wrong current password leave everything as it was.
        state.update(cx, |s, cx| {
            s.set_security_form(Some(SecurityForm::ChangePassword), cx);
            s.change_master_password(secret(PW), secret("a"), secret("b"), cx);
            assert_eq!(
                s.security.error.as_deref(),
                Some("The new passwords do not match.")
            );
            assert!(s.busy.is_none());
            s.change_master_password(secret("wrong"), secret("new pw"), secret("new pw"), cx);
            assert_eq!(s.busy, Some(Busy::ChangingPassword));
            assert!(s.vault.is_none(), "vault moved into the task");
        });
        cx.run_until_parked();
        state.read_with(cx, |s, _| {
            assert!(s.busy.is_none());
            assert_eq!(
                s.security.error.as_deref(),
                Some("The master password is wrong.")
            );
            assert_eq!(s.security.form, Some(SecurityForm::ChangePassword));
        });
        assert!(unlocks(&path, PW, cx));
        assert_eq!(
            on_disk_slots_stamp(&path),
            stamp_before,
            "refused: header untouched"
        );

        state.update(cx, |s, cx| {
            s.change_master_password(secret(PW), secret("new pw"), secret("new pw"), cx)
        });
        cx.run_until_parked();
        // Saved at once with a newer stamp, so the header wins the merge elsewhere (03 §5).
        assert!(on_disk_slots_stamp(&path) > stamp_before);
        state.read_with(cx, |s, _| {
            assert!(s.security.error.is_none());
            assert!(s.security.form.is_none(), "form closes on success");
            assert!(!s.locked);
            assert!(s.toast.as_ref().unwrap().message.contains("changed"));
        });
        assert!(
            !unlocks(&path, PW, cx),
            "old password no longer opens the file"
        );
        let reopened = open(&path, "new pw", cx);
        assert_eq!(titles(&reopened, cx), ["Bank", "GitHub"]);
        let after = on_disk_kdf(&path);
        assert_eq!(cost(&after), cost(&before), "same Argon2 costs");
        assert_ne!(after.salt, before.salt, "fresh salt");
    }

    #[gpui::test]
    fn rotate_round_trip(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, path) = setup(dir.path(), cx);
        let bytes_before = std::fs::read(path.join("vault.bin")).unwrap();
        let stamp_before = on_disk_slots_stamp(&path);
        state.update(cx, |s, cx| s.rotate_key(secret("wrong"), cx));
        cx.run_until_parked();
        state.read_with(cx, |s, _| assert!(s.security.error.is_some()));

        state.update(cx, |s, cx| s.rotate_key(secret(PW), cx));
        cx.run_until_parked();
        assert!(
            on_disk_slots_stamp(&path) > stamp_before,
            "rotation saved with a newer stamp"
        );
        state.read_with(cx, |s, _| {
            assert!(s.security.error.is_none());
            assert_eq!(
                s.toast.as_ref().unwrap().message.as_ref(),
                super::super::rotation::REPLACED
            );
        });
        assert_eq!(titles(&state, cx), ["Bank", "GitHub"]);
        let reopened = open(&path, PW, cx);
        assert_eq!(titles(&reopened, cx), ["Bank", "GitHub"]);
        // It really was re-keyed: the local state tag derives from the vault key.
        let open_with_pw = |bytes: &[u8]| {
            LockedVault::parse(bytes)
                .unwrap()
                .unlock(&secret(PW))
                .unwrap()
        };
        let old = open_with_pw(&bytes_before);
        let now = open_with_pw(&std::fs::read(path.join("vault.bin")).unwrap());
        assert_ne!(old.local_state_tag(), now.local_state_tag());
    }

    #[gpui::test]
    fn recalibrate_changes_on_disk_kdf(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, path) = setup(dir.path(), cx);
        let before = on_disk_kdf(&path);
        let stamp_before = on_disk_slots_stamp(&path);
        state.update(cx, |s, cx| {
            // Zero target: calibrate stops after one probe at the recommended params.
            s.security.calibration_target = Duration::ZERO;
            s.recalibrate_kdf(secret(PW), cx);
            assert_eq!(s.busy, Some(Busy::Recalibrating));
        });
        cx.run_until_parked();
        let after = on_disk_kdf(&path);
        assert!(
            on_disk_slots_stamp(&path) > stamp_before,
            "saved with a newer stamp"
        );
        assert_ne!(cost(&after), cost(&before));
        assert_eq!(cost(&after), cost(&KdfParams::recommended()));
        state.read_with(cx, |s, _| {
            let id = s.vault_id.unwrap();
            assert_eq!(
                s.settings.kdf_seen[&id].value,
                KdfSeen::from(&after),
                "L-01 record"
            );
            assert!(s.security.error.is_none());
            assert_eq!(s.current_kdf().map(|k| cost(&k)), Some(cost(&after)));
            assert!(s.kdf_seconds().is_none(), "old measurement is stale");
        });
        state.update(cx, |s, cx| s.measure_kdf(cx));
        cx.run_until_parked();
        state.read_with(cx, |s, _| assert!(s.kdf_seconds().is_some()));
        assert!(unlocks(&path, PW, cx));
    }

    #[gpui::test]
    fn unsaved_edit_guards_security_ops(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, path) = setup(dir.path(), cx);
        state.update(cx, |s, cx| {
            s.settings_open = true;
            s.settings_tab = SECURITY_TAB;
            let device = s.device_id();
            let mut buffer = EditBuffer::new(Item::new("x", device, 1));
            buffer.item.title = "changed".into();
            s.mode = Mode::Edit(buffer);
            s.rotate_key(secret(PW), cx);
            assert!(s.busy.is_none(), "blocked by the guard");
            assert!(!s.settings_open, "sheet closes so the editor prompt shows");
            assert!(s.discard_prompt.is_some());
            s.discard_changes(cx);
            assert!(s.settings_open);
            assert_eq!(s.settings_tab, SECURITY_TAB);
            assert!(matches!(s.mode, Mode::View));
            assert_eq!(s.screen, Screen::Main);
        });
        assert!(unlocks(&path, PW, cx));
    }

    #[gpui::test]
    fn lock_during_a_failed_save_shows_the_danger_toast(cx: &mut TestAppContext) {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let (state, path) = setup(dir.path(), cx);
        let backups = state.read_with(cx, |s, _| {
            s.vault.as_ref().unwrap().backups_vault_dir().unwrap()
        });
        std::fs::create_dir_all(&backups).unwrap();
        let mode = |p: &Path, m| {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
        };
        // Neither the save nor the Unsaved backup can be written.
        mode(&path, 0o500);
        mode(&backups, 0o500);
        state.update(cx, |s, cx| {
            s.security_task(
                Busy::ChangingPassword,
                cx,
                |vault| {
                    let device = vault.device_id();
                    vault
                        .edit(|v| v.insert(vault_core::Item::new("New", device, 5), 5))
                        .map_err(Failure::Save)?;
                    vault.save().map_err(Failure::Save)
                },
                |_| "done".into(),
            );
            // Locked while the task holds the vault: the Locked branch handles it.
            s.lock(cx);
        });
        cx.run_until_parked();
        mode(&backups, 0o700);
        mode(&path, 0o700);
        state.read_with(cx, |s, _| {
            assert!(s.locked);
            let toast = s.toast.as_ref().expect("a toast");
            assert!(toast.danger, "{}", toast.message);
            assert!(toast.message.starts_with(super::super::LOCK_LOST));
        });
    }

    /// Ticks the app (watcher poll + events) until `done` holds; false after 20 s.
    fn wait_for(
        state: &Entity<AppState>,
        cx: &mut TestAppContext,
        done: impl Fn(&AppState) -> bool,
    ) -> bool {
        let start = std::time::Instant::now();
        while start.elapsed() < std::time::Duration::from_secs(20) {
            state.update(cx, |s, cx| s.tick(0.0, cx));
            cx.run_until_parked();
            if state.read_with(cx, |s, _| done(s)) {
                return true;
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        false
    }

    /// Another Mac on the same package, unlocked with `pw`, adds an item titled `title`.
    fn other_mac_adds(path: &Path, pw: &str, title: &str) {
        let mut other = SyncedVault::open(path, Uuid::new_v4(), Arc::new(NoopHooks)).unwrap();
        other.unlock(&secret(pw)).unwrap();
        let device = other.device_id();
        other
            .edit(|v| v.insert(Item::new(title, device, crate::text::now_millis()), 1))
            .unwrap();
        other.save().unwrap();
    }

    fn shows(state: &Entity<AppState>, title: &'static str, cx: &mut TestAppContext) -> bool {
        wait_for(state, cx, move |s| {
            s.unlocked_vault()
                .is_some_and(|v| v.items().any(|i| i.title == title))
                && s.listing.items.len() == 3
        })
    }

    /// Owner report 2026-12-04, part B: after "Change Password" on this Mac, an edit made
    /// on another Mac afterwards must arrive while this Mac stays unlocked.
    #[gpui::test]
    fn edits_from_another_mac_arrive_after_a_password_change(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, path) = setup(dir.path(), cx);
        // A wrong current password first (one of the task's exits).
        state.update(cx, |s, cx| {
            s.change_master_password(secret("wrong"), secret("new pw"), secret("new pw"), cx)
        });
        cx.run_until_parked();
        state.update(cx, |s, cx| {
            s.change_master_password(secret(PW), secret("new pw"), secret("new pw"), cx)
        });
        cx.run_until_parked();
        state.read_with(cx, |s, _| {
            assert!(s.busy.is_none() && s.vault.is_some() && !s.locked);
        });
        other_mac_adds(&path, "new pw", "From B");
        assert!(shows(&state, "From B", cx), "B's item never arrived");
    }

    /// The same with "Also replace the vault key" ticked (one operation, L-29).
    #[gpui::test]
    fn edits_from_another_mac_arrive_after_a_password_and_key_change(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, path) = setup(dir.path(), cx);
        state.update(cx, |s, cx| {
            s.security.replace_key = true;
            s.change_master_password(secret(PW), secret("new pw"), secret("new pw"), cx)
        });
        cx.run_until_parked();
        assert!(wait_for(&state, cx, |s| s.busy.is_none()));
        state.read_with(cx, |s, _| assert!(s.vault.is_some() && !s.locked));
        other_mac_adds(&path, "new pw", "From B");
        assert!(shows(&state, "From B", cx), "B's item never arrived");
    }

    /// The owner's order: B was unlocked before the change, adopts A's new header through
    /// its watcher, then edits.
    #[gpui::test]
    fn edits_from_a_mac_unlocked_before_the_change_arrive(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, path) = setup(dir.path(), cx);
        let mut b = SyncedVault::open(&path, Uuid::new_v4(), Arc::new(NoopHooks)).unwrap();
        b.unlock(&secret(PW)).unwrap();
        let events = b.subscribe();
        b.start_watching().unwrap();
        state.update(cx, |s, cx| {
            s.change_master_password(secret(PW), secret("new pw"), secret("new pw"), cx)
        });
        cx.run_until_parked();
        // B's watcher adopts A's header (a Merged, then PasswordChangedElsewhere).
        let start = std::time::Instant::now();
        let mut adopted = false;
        while !adopted && start.elapsed() < std::time::Duration::from_secs(20) {
            b.poll();
            adopted |= events
                .try_iter()
                .any(|e| matches!(e, vault_sync::SyncEvent::PasswordChangedElsewhere));
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        assert!(adopted, "B adopted A's header");
        let device = b.device_id();
        b.edit(|v| v.insert(Item::new("From B", device, crate::text::now_millis()), 1))
            .unwrap();
        b.save().unwrap();
        assert!(shows(&state, "From B", cx), "B's item never arrived");
    }
}
