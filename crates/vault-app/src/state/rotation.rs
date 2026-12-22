//! Key replacement (specs/05-ui.md §2.5 "Key replacement flow", 03 §1.2, security review
//! 2026-11-28 L-29). Both entry points, "Also replace the vault key" in the change-password
//! form and Advanced ▸ "Rotate vault key", run `SyncedVault::rotate_key` on the background
//! executor with the vault taken out of the state (`Busy::RotatingKey`), like the other
//! Security operations.
//!
//! Phases as the app sees them, held in one atomic ([`RotationControl`]) shared with the
//! progress callback:
//! - **Cancellable** from the start (Argon2 check, saving, re-sealing) until the progress
//!   call with `done == total` returns `Continue`. Cancel, and any lock request (⌘L, idle,
//!   sleep, screen lock, user switch, window close, quit), sets "cancel requested"; the next
//!   progress call answers `Cancel`, so the task returns within one blob.
//! - **Final** ("Replacing the vault key…") from that call on: the switch and the save.
//!   The callback moves the atomic into this state with a compare-and-swap, so a cancel
//!   and the entry into the final phase cannot both win.
//!
//! A lock request locks the UI at once either way (nothing decrypted stays on screen, and
//! an idle auto-lock is never postponed); the vault handle itself is locked when the task
//! returns, after it cancelled or finished (`Outcome::Locked`). Quit cancels in the first
//! phase, then waits for the task: up to the usual 30 s while cancelling, without limit in
//! the final phase, so the process never exits mid-switch.

use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};

use futures::StreamExt as _;
use gpui::{Context, SharedString};
use vault_core::{KdfParams, SecretString, UnlockedVault, Uuid, VaultError};
use vault_sync::{ResealControl, ResealProgress, RotateOutcome, SyncError, SyncedVault};

use super::local::{self, LocalSession};
use super::security::kdf_seen_of;
use super::{AppState, Busy, Navigation, Outcome, Toast, Upgrade, VaultLock, local_of, lock_vault};

/// The change-password form's checkbox and its two-line hint (owner decision 2026-11-28).
pub const REPLACE_KEY_LABEL: &str = "Also replace the vault key";
pub const REPLACE_KEY_HINT: &str =
    "Use this if the old password may be known to someone. Touch ID will need to be enabled again.";
/// Advanced ▸ "Rotate vault key" caption.
pub const ROTATE_HINT: &str = "Replaces the vault key and re-encrypts every item and \
     attachment. It does not lock out someone who knows the master password: change the \
     password with \"Also replace the vault key\" for that.";
/// The final phase's status line (no Cancel).
pub const SWITCHING: &str = "Replacing the vault key\u{2026}";
pub const CANCELLED: &str = "Cancelled. Nothing was changed.";
pub const REPLACED: &str = "Vault key replaced. Touch ID needs to be enabled again.";
pub const NOT_DURABLE: &str = "Vault key replaced, but the save is not confirmed yet. Keep the \
     previous password until the next save succeeds.";
pub const PRIMARY_CHANGED: &str = "Another device changed this vault's attachments meanwhile. \
     Nothing was changed; try again.";
/// The busy toast for edits, deletes, attachments, imports and restores while it runs.
pub const BUSY_TOAST: &str = "Wait for the current task to finish";
/// Item titles in the inline messages are cut at this many characters.
const TITLE_MAX: usize = 40;

const RESEAL: u8 = 0;
const CANCEL_REQUESTED: u8 = 1;
const FINAL: u8 = 2;

/// The phase of one key replacement, shared by the UI and the progress callback.
#[derive(Debug, Default)]
pub struct RotationControl(AtomicU8);

impl RotationControl {
    /// The answer to one progress call. At the end-of-reseal call (`done == total`) the
    /// operation enters the final phase unless a cancel got there first.
    fn step(&self, p: ResealProgress) -> ResealControl {
        let state = if p.done >= p.total {
            match self
                .0
                .compare_exchange(RESEAL, FINAL, Ordering::SeqCst, Ordering::SeqCst)
            {
                Ok(_) => FINAL,
                Err(now) => now,
            }
        } else {
            self.0.load(Ordering::SeqCst)
        };
        if state == CANCEL_REQUESTED {
            ResealControl::Cancel
        } else {
            ResealControl::Continue
        }
    }

    /// Asks the operation to stop. Returns false when it is already in the final phase,
    /// which nothing interrupts.
    pub fn request_cancel(&self) -> bool {
        match self
            .0
            .compare_exchange(RESEAL, CANCEL_REQUESTED, Ordering::SeqCst, Ordering::SeqCst)
        {
            Ok(_) => true,
            Err(now) => now == CANCEL_REQUESTED,
        }
    }

    pub fn is_final(&self) -> bool {
        self.0.load(Ordering::SeqCst) == FINAL
    }

    pub fn cancel_requested(&self) -> bool {
        self.0.load(Ordering::SeqCst) == CANCEL_REQUESTED
    }
}

/// A key replacement in progress: what the Security section shows instead of its form.
#[derive(Debug)]
pub struct KeyReplacement {
    /// The latest progress call, `None` until the first one (Argon2 check and save).
    pub progress: Option<ResealProgress>,
    pub control: Arc<RotationControl>,
}

impl KeyReplacement {
    /// The status line: re-encrypting with counts, or the final phase.
    pub fn status(&self) -> String {
        match self.progress {
            _ if self.control.is_final() => SWITCHING.to_owned(),
            Some(p) => format!(
                "Re-encrypting attachments\u{2026} {} of {}",
                p.done, p.total
            ),
            None => "Re-encrypting attachments\u{2026}".to_owned(),
        }
    }

    /// The bar's value in percent: by bytes when there are any, else by count.
    pub fn percent(&self) -> f32 {
        let Some(p) = self.progress else {
            return 0.;
        };
        let fraction = if p.bytes_total > 0 {
            p.bytes_done as f64 / p.bytes_total as f64
        } else if p.total > 0 {
            p.done as f64 / p.total as f64
        } else {
            1.
        };
        (fraction * 100.) as f32
    }

    /// Whether the Cancel button is live.
    pub fn cancellable(&self) -> bool {
        !self.control.is_final() && !self.control.cancel_requested()
    }
}

/// An item title for an inline message: cleaned, cut at 40 characters.
fn title_of(title: &str) -> String {
    let t = crate::text::sanitize_line(title.trim(), TITLE_MAX);
    if t.is_empty() { "Untitled".into() } else { t }
}

/// "Can't replace the vault key: …" for `count` attachments in the items titled `titles`
/// (distinct, in order).
pub fn unavailable_message(count: usize, titles: &[String]) -> String {
    let shown: Vec<&str> = titles.iter().take(3).map(String::as_str).collect();
    let more = titles.len().saturating_sub(3);
    let mut list = shown.join(", ");
    if more > 0 {
        list.push_str(&format!(", and {more} more"));
    }
    let noun = if count == 1 {
        "1 attachment is".to_owned()
    } else {
        format!("{count} attachments are")
    };
    format!(
        "Can't replace the vault key: {noun} not on this Mac (in {list}). Download or remove \
         them, then try again."
    )
}

/// The success toast's text.
pub fn replaced_message(old_blobs_left: usize) -> String {
    match old_blobs_left {
        0 => REPLACED.to_owned(),
        1 => format!("{REPLACED} 1 old attachment file could not be removed."),
        n => format!("{REPLACED} {n} old attachment files could not be removed."),
    }
}

/// The toast for a finished rotation.
fn outcome_toast(old_blobs_left: usize, durable: bool) -> Toast {
    if durable {
        Toast::window(replaced_message(old_blobs_left))
    } else {
        Toast::danger(NOT_DURABLE)
    }
}

/// What the background task hands back.
enum Finished {
    /// `rotate_key` returned: the vault it ran on and its result, and the format upgrade
    /// that ran first (W3; a failed one stands for the rotation, which did not run).
    Done(
        SyncedVault,
        Result<RotateOutcome, SyncError>,
        Option<Upgrade>,
    ),
    /// The task panicked. The handle it ran on was dropped (its in-memory state is
    /// unknown) with every password, and this Mac's Keychain item for the vault removed.
    /// The package opened again LOCKED (no credential), for the unlock screen if the app
    /// was locked; `None` if that failed.
    Panicked(Option<SyncedVault>),
}

/// Danger toast: the task panicked or vanished; the session was closed. Whether the
/// switch happened is unknown, so either password may be the one that opens it.
pub const PANICKED: &str = "Key replacement stopped because of an internal error. Open the \
     vault again; if your previous password is refused, use the new one.";
/// Held toast: a lock cancelled the replacement.
pub const CANCELLED_BY_LOCK: &str =
    "Key replacement was cancelled when Vault locked. Nothing was changed.";

/// Held toast for a replacement that failed while locked: the specific inline text where
/// there is one, else the generic wrapper.
fn failed_while_locked(e: &SyncError, inline: String) -> String {
    match e {
        SyncError::Vault(VaultError::WrongPassword)
        | SyncError::AttachmentsUnavailable(_)
        | SyncError::PrimaryChangedDuringSave(_)
        | SyncError::AttachmentTampered(_) => inline,
        other => format!(
            "Key replacement did not finish: {}. Nothing was changed.",
            super::error_text(other)
        ),
    }
}

/// How quit waits for the background task (`AppState::wait_for_background`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuitWait {
    /// Nothing running.
    Nothing,
    /// At most this long (a cancelled or ordinary task).
    Bounded(std::time::Duration),
    /// Until it returns: a key replacement past its last Cancel point.
    Unbounded,
}

impl AppState {
    /// A key replacement is running: its state is up, or its task still owns the vault.
    pub fn key_replacing(&self) -> bool {
        self.security.replacing.is_some() || self.busy == Some(Busy::RotatingKey)
    }

    /// While a key replacement runs, refuses with the busy toast and returns true.
    /// Also while the lock's save holds the vault (L-55): a vault switch then would stop
    /// tracking that save.
    pub(super) fn refuse_while_replacing(&mut self, cx: &mut Context<Self>) -> bool {
        if !self.key_replacing() && self.busy != Some(Busy::Locking) {
            return false;
        }
        self.show_toast(BUSY_TOAST, cx);
        true
    }

    /// The change-password form's checkbox.
    pub fn set_replace_key(&mut self, on: bool, cx: &mut Context<Self>) {
        if self.busy.is_none() {
            self.security.replace_key = on;
            cx.notify();
        }
    }

    /// Cancel in the progress view. Does nothing in the final phase.
    pub fn cancel_key_replacement(&mut self, cx: &mut Context<Self>) {
        if let Some(r) = self.security.replacing.as_ref() {
            r.control.request_cancel();
            cx.notify();
        }
    }

    /// A lock or quit request during a key replacement: cancel it if that is still
    /// possible. Returns true when it is in the final phase (it will finish).
    pub(super) fn cancel_replacement_for_lock(&self) -> bool {
        self.security
            .replacing
            .as_ref()
            .is_some_and(|r| !r.control.request_cancel())
    }

    /// Quit's wait: cancels a replacement that can still be cancelled, then says how long
    /// to wait for the background task.
    pub(super) fn quit_wait(&self) -> QuitWait {
        let switching = self.cancel_replacement_for_lock();
        match self.busy {
            None => QuitWait::Nothing,
            Some(_) if switching => QuitWait::Unbounded,
            Some(_) => QuitWait::Bounded(super::BACKGROUND_QUIT_WAIT),
        }
    }

    /// Replaces the vault key, re-sealing every attachment; with `new`, changes the master
    /// password in the same step (the header's Argon2 costs with a fresh salt, as a plain
    /// password change does).
    pub fn replace_vault_key(
        &mut self,
        old: SecretString,
        new: Option<SecretString>,
        cx: &mut Context<Self>,
    ) {
        if self.busy.is_some() || self.locked || self.vault.is_none() {
            return;
        }
        if !self.guard(Navigation::Security, cx) {
            self.settings_open = false;
            cx.notify();
            return;
        }
        let kdf = match &new {
            Some(_) => match self.current_kdf() {
                // `recommended` draws a fresh 32-byte salt from OsRng; core refuses the
                // header's own salt.
                Some(k) => Some(KdfParams {
                    salt: KdfParams::recommended().salt,
                    ..k
                }),
                None => return,
            },
            None => None,
        };
        let Some(vault_id) = self.vault_id else {
            return;
        };
        // L-39: the session the rotation starts from (its entries move to the new tag), and
        // whether this vault id's Keychain item is ours to remove: only with a Touch ID
        // entry of this session's own (not another file's, and not none at all: I-31).
        let (start, unenroll) = (self.local, self.owned_policy().is_some());
        let Some(mut vault) = self.take_vault() else {
            return;
        };
        let control = Arc::new(RotationControl::default());
        self.security.error = None;
        self.security.notice = None;
        self.security.replacing = Some(KeyReplacement {
            progress: None,
            control: control.clone(),
        });
        let (bio, device, hooks) = (
            self.biometrics.clone(),
            self.device_id,
            crate::cloud::hooks(),
        );
        // Each update carries the phase as it was when sent (tests pin the order).
        let (tx, mut rx) = futures::channel::mpsc::unbounded::<(ResealProgress, bool)>();
        #[cfg(test)]
        let (cancel_at, panic_seam, panic_after) = (
            self.security.cancel_at,
            self.security.panic_in_task,
            self.security.panic_after_switch,
        );
        let task_control = control.clone();
        let finish_control = control.clone();
        // Set by the task as its last step: a task that ended without it panicked past
        // the guard below (test dispatcher only; the shipped app aborts then) or was
        // dropped, and its completion will never run.
        let finished = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let task_finished = finished.clone();
        self.run_bg_cx(
            Busy::RotatingKey,
            cx,
            move || {
                let path = vault.path().to_owned();
                // W3 (01 §9): below the current format the upgrade comes first, with its own
                // save as at an unlock (`rotate_key` saves a dirty vault before re-sealing),
                // so another Mac's version 5 header cannot outrank this rotation.
                let up = |_: &mut UnlockedVault| Ok(());
                let (refused, upgraded) = match super::upgrade_format_then(
                    &mut vault, &old, &*bio, unenroll, device, hooks, up,
                ) {
                    Ok(upgraded) => (None, upgraded),
                    Err(e) => (Some(SyncError::from(e)), None),
                };
                let mut progress = |p: ResealProgress| {
                    // Tests: the user presses Cancel as blob `n` is about to start.
                    #[cfg(test)]
                    if cancel_at == Some(p.done) {
                        task_control.request_cancel();
                    }
                    // The phase changes first, so the UI never shows the end call with a
                    // live Cancel.
                    let answer = task_control.step(p);
                    let _ = tx.unbounded_send((p, task_control.is_final()));
                    answer
                };
                let run = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    #[cfg(test)]
                    if panic_seam {
                        panic!("test: key replacement panicked");
                    }
                    let result = match (refused, &upgraded) {
                        (Some(e), _) => Err(e),
                        (_, Some(Upgrade::Failed { .. })) => Ok(RotateOutcome::Cancelled),
                        _ => vault.rotate_key(
                            &old,
                            new.as_ref(),
                            kdf,
                            crate::text::now_millis(),
                            &mut progress,
                        ),
                    };
                    // Tests: a panic after the switch was saved.
                    #[cfg(test)]
                    if panic_after {
                        panic!("test: key replacement panicked after the switch");
                    }
                    result
                }));
                let done = match run {
                    Ok(result) => {
                        // Core dropped every enclave slot; this Mac's Keychain item goes
                        // with it (already gone with an upgrade).
                        if matches!(result, Ok(RotateOutcome::Rotated { .. }))
                            && unenroll
                            && upgraded.is_none()
                            && let Err(e) = bio.unenroll(vault_id)
                        {
                            eprintln!("vault: could not remove the Touch ID Keychain item: {e}");
                        }
                        Finished::Done(vault, result, upgraded)
                    }
                    Err(_) => {
                        drop(vault);
                        // The enclave slot may be gone with the old key: the Keychain item
                        // goes either way (harmless if nothing changed).
                        if unenroll && let Err(e) = bio.unenroll(vault_id) {
                            eprintln!("vault: could not remove the Touch ID Keychain item: {e}");
                        }
                        let locked = SyncedVault::open(&path, device, crate::cloud::hooks());
                        Finished::Panicked(locked.ok())
                    }
                };
                drop((old, new));
                task_finished.store(true, Ordering::SeqCst);
                done
            },
            move |this, done, outcome, cx| {
                this.key_replaced(vault_id, start, done, outcome, &finish_control, cx)
            },
        );
        cx.spawn(async move |this, cx| {
            while let Some((p, final_at_send)) = rx.next().await {
                let live = this.update(cx, |s, cx| {
                    s.reseal_progress(&control, p, final_at_send, cx)
                });
                if live.is_err() {
                    return;
                }
            }
            // The sender is gone: the task ended. Without its flag, its completion never
            // runs: free the app here.
            if !finished.load(Ordering::SeqCst) {
                this.update(cx, |s, cx| s.replacement_abandoned(vault_id, &control, cx))
                    .ok();
            }
        })
        .detach();
    }

    /// A progress call reached the main thread. Ignored once that replacement is over.
    fn reseal_progress(
        &mut self,
        control: &Arc<RotationControl>,
        p: ResealProgress,
        final_at_send: bool,
        cx: &mut Context<Self>,
    ) {
        #[cfg(test)]
        self.security.progress_log.push((p, final_at_send));
        #[cfg(not(test))]
        let _ = final_at_send;
        if let Some(r) = self.security.replacing.as_mut()
            && Arc::ptr_eq(&r.control, control)
        {
            r.progress = Some(p);
            cx.notify();
        }
    }

    /// Forgets the replacement whose phase control is `control`, if it is the one up.
    fn end_replacement(&mut self, control: &Arc<RotationControl>) {
        if self
            .security
            .replacing
            .as_ref()
            .is_some_and(|r| Arc::ptr_eq(&r.control, control))
        {
            self.security.replacing = None;
        }
    }

    /// The task ended without its completion (it can no longer give the vault back):
    /// handled as a panic, without a handle to show the unlock screen with. Reachable only
    /// under gpui's test dispatcher: in the shipped app a panic past the task's own
    /// `catch_unwind` aborts the process (gpui 0.3.10 runs background tasks through an
    /// `extern "C"` trampoline that does not catch unwinds), so nothing is left to free.
    fn replacement_abandoned(
        &mut self,
        vault_id: Uuid,
        control: &Arc<RotationControl>,
        cx: &mut Context<Self>,
    ) {
        self.end_replacement(control);
        if self.busy == Some(Busy::RotatingKey) {
            self.busy = None;
            self.frozen = None;
            // I-31: only with a Touch ID entry of this session's own.
            if self.owned_policy().is_some()
                && let Err(e) = self.biometrics.unenroll(vault_id)
            {
                eprintln!("vault: could not remove the Touch ID Keychain item: {e}");
            }
            let outcome = if self.locked {
                Outcome::Locked
            } else {
                Outcome::Fresh
            };
            self.replacement_panicked(vault_id, self.local, None, outcome, cx);
        }
        cx.notify();
    }

    /// This Mac's Touch ID setup for vault `id` if it belongs to the session `old` (settings
    /// entry; the Keychain item is removed by the caller). Another file's setup stays.
    fn forget_touch_id(&mut self, id: Uuid, old: Option<LocalSession>) {
        if local::remove_owned(&mut self.settings.touch_id, id, old.map(|o| o.tag)) {
            self.save_policy();
        }
        if self.vault_id == Some(id) && !self.touch_foreign() {
            self.touch.enrolled = false;
        }
    }

    /// Touch ID setup, last-seen KDF costs and the freshness anchor of the vault `id` the
    /// rotation ran on, whatever is showing now. `vault` is still unlocked. The entries of
    /// the session `old` move to the new key's tag in the same step (L-39).
    pub(super) fn rotation_effects(
        &mut self,
        id: Uuid,
        old: Option<LocalSession>,
        vault: &mut SyncedVault,
        cx: &mut Context<Self>,
    ) {
        self.forget_touch_id(id, old);
        let new = local_of(vault);
        self.rekey_local(id, old.map(|o| o.tag), new);
        // `rekey_local` re-pointed the backups root of `self.vault`; this one is in hand.
        vault.set_backups_dir(self.session_backups_root());
        // Not after a rotation run by a session that owned nothing (another file's id).
        let Some(owner) = new.filter(|_| self.write_owner().is_some()) else {
            return;
        };
        if let Some(seen) = kdf_seen_of(vault)
            && local::owned(&self.settings.kdf_seen, id, Some(owner.tag)) != Some(&seen)
        {
            self.update_settings(cx, |s| {
                local::put(&mut s.kdf_seen, id, owner, seen);
            });
        }
        self.anchor_freshness_for(id, owner, vault.on_disk_freshness(), false);
    }

    /// Shows `toast` the next time the vault is unlocked (05 §3 held toasts).
    pub(super) fn hold_for_unlock(&mut self, toast: Toast) {
        let keep_old =
            self.pending_unlock_toast.as_ref().is_some_and(|t| t.danger) && !toast.danger;
        if !keep_old {
            self.pending_unlock_toast = Some(toast);
        }
    }

    fn key_replaced(
        &mut self,
        vault_id: Uuid,
        old: Option<LocalSession>,
        done: Finished,
        outcome: Outcome,
        control: &Arc<RotationControl>,
        cx: &mut Context<Self>,
    ) {
        self.end_replacement(control);
        let (mut vault, result, mut upgraded) = match done {
            Finished::Done(vault, result, upgraded) => (vault, result, upgraded),
            Finished::Panicked(locked) => {
                return self.replacement_panicked(vault_id, old, locked, outcome, cx);
            }
        };
        let rotated = match &result {
            Ok(RotateOutcome::Rotated {
                old_blobs_left,
                durable,
                ..
            }) => Some((*old_blobs_left, *durable)),
            _ => None,
        };
        if rotated.is_some() {
            self.rotation_effects(vault_id, old, &mut vault, cx);
        }
        // Built while the vault is still unlocked: titles come from it.
        let failure = result
            .as_ref()
            .err()
            .map(|e| (replace_error(vault.vault(), e), e));
        match outcome {
            // Not reachable: closing the vault is refused while this runs.
            Outcome::Closed => {
                let lock: VaultLock = lock_vault(&mut vault);
                self.report_lock(None, &lock);
            }
            Outcome::Locked => {
                // What the user left running is said at the next unlock; what the lock
                // did with unsaved changes is said now.
                let held = match (&result, rotated, failure) {
                    (_, Some((left, durable)), _) => outcome_toast(left, durable),
                    (_, _, Some((inline, e))) => Toast::window(failed_while_locked(e, inline)),
                    _ => Toast::window(CANCELLED_BY_LOCK),
                };
                self.hold_for_unlock(held);
                let lock = lock_vault(&mut vault);
                self.vault = Some(vault);
                // A failed upgrade that locked the session needs nothing more.
                if !matches!(
                    upgraded,
                    Some(Upgrade::Failed {
                        locked: Some(_),
                        ..
                    })
                ) {
                    self.format_upgraded(upgraded);
                }
                self.report_lock(None, &lock);
            }
            Outcome::Fresh => {
                self.vault = Some(vault);
                // W3: the upgrade's follow-up and toast; the rotation's text joins it.
                let upgrade_failed = matches!(upgraded, Some(Upgrade::Failed { .. }));
                self.format_upgraded(upgraded.take());
                match (rotated, failure) {
                    (Some((left, durable)), _) => {
                        if durable {
                            self.record_save(Ok(()));
                        }
                        self.security.form = None;
                        self.security.replace_key = false;
                        self.set_toast(outcome_toast(left, durable));
                    }
                    (None, Some((inline, _))) => {
                        self.security.error = Some(SharedString::from(inline));
                    }
                    (None, None) if upgrade_failed => {}
                    (None, None) => self.security.notice = Some(CANCELLED.into()),
                }
            }
        }
        cx.notify();
    }

    /// The task panicked (or vanished): the session is closed. Locked, the unlock screen
    /// stays up on a freshly opened locked handle (`locked`); otherwise, or without one,
    /// the choose screen. Never an unlocked vault, never the main screen. This Mac's Touch
    /// ID setup for `vault_id` goes; `kdf_seen` and the anchor stay (the outcome is
    /// unknown). The danger toast shows now and, locked, again at the next unlock.
    /// The reopened handle keeps the session `old` (L-39): if the new key landed, the next
    /// password unlock re-claims the entries as after a rotation elsewhere.
    fn replacement_panicked(
        &mut self,
        vault_id: Uuid,
        old: Option<LocalSession>,
        locked: Option<SyncedVault>,
        outcome: Outcome,
        cx: &mut Context<Self>,
    ) {
        self.forget_touch_id(vault_id, old);
        let was_locked = self.locked || outcome == Outcome::Locked;
        self.close_vault(cx);
        if was_locked
            && outcome != Outcome::Closed
            && let Some(vault) = locked
        {
            self.install(vault, true);
            self.local = old;
            self.screen = super::Screen::Unlock;
            self.hold_for_unlock(Toast::danger(PANICKED));
        }
        self.set_toast(Toast::danger(PANICKED));
        cx.notify();
    }
}

/// The inline message for a refused or failed key replacement; titles from `vault`.
fn replace_error(vault: Option<&UnlockedVault>, e: &SyncError) -> String {
    let title = |item: Uuid| {
        title_of(
            vault
                .and_then(|v| v.get(item))
                .map_or("", |i| i.title.as_str()),
        )
    };
    match e {
        SyncError::Vault(VaultError::WrongPassword) => "The master password is wrong.".into(),
        SyncError::AttachmentsUnavailable(list) => {
            let mut items: Vec<Uuid> = Vec::new();
            for (item, _) in list {
                if !items.contains(item) {
                    items.push(*item);
                }
            }
            let titles: Vec<String> = items.into_iter().map(title).collect();
            unavailable_message(list.len(), &titles)
        }
        SyncError::PrimaryChangedDuringSave(_) => PRIMARY_CHANGED.into(),
        SyncError::AttachmentTampered(id) => {
            let item = vault.and_then(|v| {
                v.attachment_refs()
                    .find(|(_, r)| r.id == *id)
                    .map(|(item, _)| item)
            });
            let name = item.map_or_else(|| "Untitled".to_owned(), title);
            format!(
                "An attachment in \u{201c}{name}\u{201d} is damaged and cannot be \
                     re-encrypted. Remove it, then try again."
            )
        }
        other => super::error_text(other),
    }
}

/// Tests elsewhere: a fresh phase control.
#[cfg(test)]
pub fn rotation_control_for_tests() -> RotationControl {
    RotationControl::default()
}

/// Tests elsewhere: move `c` into the final phase as the end-of-reseal call would.
#[cfg(test)]
pub fn enter_final_for_tests(c: &RotationControl) {
    c.step(ResealProgress::default());
}

#[cfg(test)]
#[path = "rotation_tests.rs"]
mod tests;
