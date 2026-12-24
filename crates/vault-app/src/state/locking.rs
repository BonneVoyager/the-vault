//! The vault half of a lock (specs/05-ui.md §3; security review 2026-12-04 L-55).
//!
//! It also holds the screen half: the entry points ([`AppState::lock`],
//! [`AppState::clear_typed_passwords`]) and `lock_screen`, which clears in the trigger's turn
//! everything the screen shows of the unlocked vault. The toast and the unlock card's notice
//! that report the vault's lock ([`lock_toast`], `report_lock`, `set_lock_notice`) are here too.
//!
//! [`AppState::lock`] locks the screen in the main-thread turn of the trigger. A vault with
//! nothing to save is locked right there (`SyncedVault::lock` alone writes nothing but an
//! Unsaved copy to this Mac's backups folder). A dirty vault is handed to a background task
//! that saves it, then locks it: that save may wait about 30 s for an iCloud download and
//! 10 s for the package lock, which must neither freeze the app nor keep decrypted content
//! on screen. Meanwhile `self.vault` is `None` (no view can reach the vault, and no frozen
//! snapshot is made), the unlock card refuses unlock attempts ([`Busy::Locking`]), and after
//! [`LOCK_SAVE_QUIET`] it shows [`SAVING_BEFORE_LOCK`]. A second lock trigger is a no-op,
//! and so is a vault switch from the locked card. A switch from an unlocked vault locks it
//! first and goes on: its save stays listed (every running save is, one per lock), and its
//! result is handled for the closed vault (security review 2026-12-23 L-71). Quit runs the
//! save inline, and finishes every save already running (its work, or the wait for it,
//! then its result). The outcome is reported as before: a save error, an Unsaved copy
//! kept, or nothing preserved (the danger toast).

use std::time::Duration;

use gpui::Context;
use vault_core::Uuid;
use vault_sync::{LockOutcome, SyncError, SyncEvent, SyncedVault};

use super::local::{self, LocalSession, PasswordChangedMark};
use super::rotation::QuitWait;
use super::touch_seal::{HeaderPrint, Seal};
use super::{
    AppState, Busy, Outcome, Screen, Tagged, Toast, TouchAuto, background, bounded_text,
    error_text, key_mismatch, sync,
};

/// How long the lock's save runs before the unlock card says so (no flicker for a save
/// that returns at once).
pub const LOCK_SAVE_QUIET: Duration = Duration::from_secs(1);

/// The unlock card's busy overlay while the lock's save takes longer than
/// [`LOCK_SAVE_QUIET`].
pub const SAVING_BEFORE_LOCK: &str = "Saving before locking\u{2026}";

/// What the lock's work did.
pub(super) struct Locked {
    vault: SyncedVault,
    saved: Result<(), vault_sync::SyncError>,
    lock: VaultLock,
    /// The Touch ID seal for a deferred password change that this save wrote (04 §2).
    seal: Option<Seal>,
    /// The save adopted another Mac's password change (`PasswordChangedElsewhere`).
    password_changed: bool,
}

/// A lock's background task while it runs. Its work runs once, by whichever comes first:
/// the background task, or quit.
pub(super) struct LockTask {
    id: u64,
    job: background::Job<Locked>,
    /// The vault id and owner the work started under (a password change its save adopts).
    owner: Option<(Uuid, LocalSession)>,
    epoch: u64,
}

impl AppState {
    /// Lock (05 §3): the screen locks in this main-thread turn, and the vault's save (if
    /// dirty) and `SyncedVault::lock` run on a background task when there is a save to
    /// make (security review 2026-12-04 L-55). Clears selection and edit
    /// buffer, shows the unlock screen. Safe to call at any time, including while locked or
    /// while an unlock is in flight; a no-op while a lock's own task runs.
    pub fn lock(&mut self, cx: &mut Context<Self>) {
        self.lock_with(false, cx);
    }

    /// Lock triggers so far ([`Self::lock`] calls, the no-ops included, and the system
    /// lock signals while "lock on sleep" is off: [`Self::clear_typed_passwords`]).
    pub fn lock_requests(&self) -> u64 {
        self.lock_requests
    }

    /// A system lock signal (sleep, screen lock, user switch) while "lock on sleep" is
    /// off: the unlock screen drops a typed but unsent password; nothing else changes.
    pub fn clear_typed_passwords(&mut self, cx: &mut Context<Self>) {
        self.lock_requests = self.lock_requests.wrapping_add(1);
        cx.notify();
    }

    /// [`Self::lock`]; `inline`: the save and `SyncedVault::lock` run here, before this
    /// returns (quit, where blocking is the point).
    pub(super) fn lock_with(&mut self, inline: bool, cx: &mut Context<Self>) {
        // Counted first: the unlock screen drops a typed but unsent password on every
        // trigger, whether or not a session was open (findings 30/41).
        self.lock_requests = self.lock_requests.wrapping_add(1);
        cx.notify();
        if self.busy == Some(Busy::Locking) {
            return;
        }
        // A key replacement still re-sealing stops at its next blob; one in its final phase
        // finishes. Either way the task locks the vault when it returns (`rotation.rs`).
        self.cancel_replacement_for_lock();
        self.protect_toast = false;
        self.lock_gen = self.lock_gen.wrapping_add(1);
        // A file panel opened in this session closes with it (M-04). Its callback only
        // spawns, and the result is dropped by the `lock_gen` check.
        (self.icon_images.cancel_chooser)();
        self.abandon_qr_scan();
        // Overlays of the unlocked session go first, so a "could not save" toast set
        // below survives onto the unlock screen. A standing danger toast stays, without
        // what was appended to it (finding 76: an item title must not show while locked).
        self.keep_only_danger_toast();
        self.settings_open = false;
        self.close_backup_windows(cx);
        self.close_item_windows(cx);
        self.clear_attachments(cx);
        // Image icons added by an unsaved edit lose their references before the save.
        self.abandon_icon_adds(cx);
        self.clear_icon_images(cx);
        if self.vault.as_ref().is_some_and(SyncedVault::is_dirty) {
            self.expire_trash();
        }
        let was_locked = self.locked;
        self.lock_screen(was_locked, cx);
        // The vault last: saved and locked off the main thread when there is a save to
        // make, at once otherwise.
        self.lock_vault_now_or_in_background(inline, cx);
    }

    /// The session state of a lock: everything the screen shows of the unlocked vault goes
    /// in this turn, whatever the vault's save does after.
    fn lock_screen(&mut self, was_locked: bool, cx: &mut Context<Self>) {
        if !was_locked {
            self.touch.auto = TouchAuto::OnActivation;
        }
        self.unlocked_with_password_at = None;
        self.unlock_failures = 0;
        self.unlock_finish = None;
        self.locked = true;
        self.autosave = None;
        self.autosave_pending = false;
        // Format 5 package 6: what this Mac's changes became is said on the unlock card
        // (notice only, any trigger, auto-lock included), once the vault's lock reports it.
        if self.sync.key_mismatch {
            self.sync.locked_in_mismatch = true;
        }
        self.sync.key_mismatch = false;
        self.sync.key_mismatch_error = None;
        self.sync.key_rotated = false;
        self.sync.key_offer = false;
        self.sync.key_offer_error = None;
        self.sync.offers_dismissed.clear();
        self.sync.restore = None;
        self.sync.delete_confirm = None;
        self.sync.export_confirm = false;
        // The unlock card's restore flow closes, dropping a typed password (L-47).
        self.end_unlock_restore();
        self.reset_security_forms();
        self.clear_session();
        self.refresh_format();
        self.clear_our_clipboard();
        if self.screen == Screen::Main {
            self.screen = Screen::Unlock;
        }
        cx.notify();
    }
}

impl AppState {
    /// [`AppState::lock`]'s last step, after the screen locked. `inline`: run the save
    /// here (quit).
    pub(super) fn lock_vault_now_or_in_background(&mut self, inline: bool, cx: &mut Context<Self>) {
        let dirty = self.vault.as_ref().is_some_and(SyncedVault::is_dirty);
        let Some(mut vault) = (if dirty { self.vault.take() } else { None }) else {
            // Nothing to save: the file keeps the header the current seal describes.
            self.touch.seal_pending = None;
            self.touch.pending_header = None;
            if let Some(vault) = self.vault.as_mut() {
                // The watcher keeps running: vault-sync needs it to see changes made while
                // locked, and it holds no key material.
                let outcome = lock_vault(vault);
                self.report_lock(None, &outcome);
            }
            self.hold_toast_if_windowless(cx);
            return;
        };
        // Taken without `take_vault`: no frozen snapshot, nothing stays on screen.
        self.frozen = None;
        let owner = self.vault_id.zip(self.write_owner());
        let pending = self.touch.seal_pending.take();
        // L-65: the header the deferred change made, as for `seal_pending()` (L-57). An
        // earlier save may have adopted another Mac's header and failed to write it; this
        // save then raises no event, so only the header itself tells.
        let proven = self.touch.pending_header.take();
        let boot = self.boot_secs();
        // The stored entry, whose MAC decides whether its slot id is carried (finding 78).
        let entry = self
            .vault_id
            .and_then(|id| self.settings.touch_id.get(&id).cloned());
        let events = vault.subscribe();
        self.lock_saving_slow = false;
        let work = move || {
            let saved = vault.save();
            let password_changed = events
                .try_iter()
                .any(|e| e == SyncEvent::PasswordChangedElsewhere);
            // Not when the same save adopted another Mac's password change, and only for
            // the header the proof was for (none known: no seal).
            let seal = pending
                .filter(|_| saved.is_ok() && !password_changed)
                .and_then(|at| {
                    let v = vault.vault()?;
                    let same = proven.is_some_and(|p| HeaderPrint::of(v) == p);
                    same.then(|| Seal::proof(v, at, boot, entry.as_ref()))
                });
            let lock = lock_vault(&mut vault);
            Locked {
                vault,
                saved,
                lock,
                seal,
                password_changed,
            }
        };
        #[cfg(test)]
        let inline = inline || self.lock_inline_for_tests;
        if inline {
            return self.lock_saved(work(), Outcome::Fresh, owner, inline, cx);
        }
        #[cfg_attr(not(test), allow(unused_mut))]
        let (runner, mut job) = background::job(work);
        #[cfg(test)]
        {
            job.test_time = self.fake_work_time;
        }
        self.busy = Some(Busy::Locking);
        // Listed beside any other vault's save still running (a vault switch from an
        // unlocked vault does not wait for its save): quit finishes them all (L-71).
        let id = self.next_task_id();
        self.lock_tasks.push(LockTask {
            id,
            job,
            owner,
            epoch: self.epoch,
        });
        let executor = cx.background_executor().clone();
        #[cfg(test)]
        let (work_time, clock) = (self.fake_work_time, executor.clone());
        let task = executor.spawn(async move {
            #[cfg(test)]
            if !work_time.is_zero() {
                clock.timer(work_time).await;
            }
            runner.run();
        });
        cx.spawn(async move |this, cx| {
            task.await;
            this.update(cx, |this, cx| this.finish_lock_task(id, cx))
                .ok();
        })
        .detach();
        // After [`LOCK_SAVE_QUIET`] the card says what it waits for.
        let lock_gen = self.lock_gen;
        cx.spawn(async move |this, cx| {
            cx.background_executor().timer(LOCK_SAVE_QUIET).await;
            this.update(cx, |this, cx| {
                if this.busy == Some(Busy::Locking) && this.lock_gen == lock_gen {
                    this.lock_saving_slow = true;
                    cx.notify();
                }
            })
            .ok();
        })
        .detach();
    }

    /// The lock task `id` returned: applies its result, if it is still listed (quit may
    /// have finished it).
    fn finish_lock_task(&mut self, id: u64, cx: &mut Context<Self>) {
        let Some(i) = self.lock_tasks.iter().position(|t| t.id == id) else {
            return;
        };
        // No result: the work panicked (test dispatcher only); quit finds nothing either.
        let Some(done) = self.lock_tasks[i].job.try_result() else {
            return;
        };
        let task = self.lock_tasks.remove(i);
        self.lock_task_done(task, done, false, cx);
    }

    /// Quit: finishes every listed lock task, this vault's and closed ones', applying each
    /// result. A task whose work has not started runs it here; otherwise this waits for it
    /// without a limit: the save is bounded inside vault-sync, by the iCloud download wait
    /// (`DOWNLOAD_TIMEOUT`, 30 s, `ensure_downloaded` of the primary) and the package lock
    /// (`lock::LOCK_TIMEOUT`, 10 s), so a quit waits about 40 s plus the write per save.
    pub(super) fn finish_lock_tasks(&mut self, cx: &mut Context<Self>) {
        let mut unused = background::QuitDeadline::new(cx.background_executor().clone());
        for task in std::mem::take(&mut self.lock_tasks) {
            let done = task.job.finish_here(QuitWait::Unbounded, &mut unused);
            #[cfg(test)]
            background::quit_log::push(background::quit_log::Entry::LockSave(unused.now()));
            if let Some(done) = done {
                self.lock_task_done(task, done, true, cx);
            }
        }
    }

    fn lock_task_done(
        &mut self,
        task: LockTask,
        done: Locked,
        quitting: bool,
        cx: &mut Context<Self>,
    ) {
        let outcome = if task.epoch == self.epoch {
            Outcome::Fresh
        } else {
            Outcome::Closed
        };
        // A closed vault's save never ends the open vault's `Busy::Locking`.
        if outcome == Outcome::Fresh && self.busy == Some(Busy::Locking) {
            self.busy = None;
        }
        self.lock_saved(done, outcome, task.owner, quitting, cx);
    }

    /// The lock's work returned: the vault comes back locked (unless the vault was closed
    /// meanwhile) and the outcome is reported once, as an inline lock reported it.
    /// `quitting`: no held Touch ID prompt may start (quit runs this inline).
    ///
    /// For a vault closed meanwhile only what belongs to that vault and the user: the toast
    /// (unsaved edits kept as an Unsaved copy, or lost), and a password change the save
    /// adopted, recorded under the closed vault's captured id and tag. Nothing of the open
    /// session is touched: not its busy state or "Saving before locking…", not its lock
    /// notice, and no Touch ID seal (a seal is for the open vault's entry; a deferred
    /// change's seal that is withheld leaves the entry not matching the header, so the next
    /// Touch ID unlock of that vault asks for the password).
    fn lock_saved(
        &mut self,
        done: Locked,
        outcome: Outcome,
        owner: Option<(Uuid, LocalSession)>,
        quitting: bool,
        cx: &mut Context<Self>,
    ) {
        if outcome == Outcome::Closed {
            // Closed meanwhile: a password change the save adopted is recorded for the
            // vault it belongs to (its receiver went with the switch).
            let save_error = done.saved.err().map(|e| super::open::error_message(&e));
            if done.password_changed {
                self.record_password_changed_for(owner);
            }
            self.report_closed_lock(save_error.as_deref(), &done.lock);
        } else {
            self.lock_saving_slow = false;
            self.vault = Some(done.vault);
            let save_error = self.record_save(done.saved);
            if done.seal.is_some() {
                self.apply_seal(done.seal);
            }
            self.report_lock(save_error.as_deref(), &done.lock);
            // The save adopted another Mac's password change: the requirement first (the
            // existing handling; the queued copy of the event changes nothing more), so
            // the held prompt below is not offered.
            if done.password_changed {
                self.handle_sync_event(SyncEvent::PasswordChangedElsewhere, cx);
            }
            // An automatic Touch ID prompt that came due while the save ran (05 §2.2);
            // never inside quit, and only if the policy allows it now.
            // The file as the lock left it decides the Touch ID offer (I-27).
            self.refresh_format();
            let held = std::mem::take(&mut self.touch.auto_after_lock);
            if held && !quitting && self.touch_policy().is_ok() {
                self.auto_touch_unlock(true, cx);
            }
        }
        self.hold_toast_if_windowless(cx);
        cx.notify();
    }
}

impl AppState {
    /// A save of a vault no longer open adopted another Mac's password change: the
    /// requirement is recorded for that vault (`owner`: its id and session), since its
    /// event receiver went with the switch (lock's save, an attachment task's final save).
    pub(super) fn record_password_changed_for(&mut self, owner: Option<(Uuid, LocalSession)>) {
        if let Some((id, owner)) = owner
            && local::put(
                &mut self.settings.password_changed,
                id,
                owner,
                PasswordChangedMark {},
            )
        {
            self.save_policy();
        }
    }
}

/// Lock toast: unsaved edits went to an Unsaved backup, which is always in this Mac's
/// local backups folder (owner decision 2026-12-01; security review 2026-11-28 I-26).
pub const LOCK_KEPT: &str = "Unsaved changes were kept on this Mac (Settings \u{25b8} Sync & \
     Backup lists it as Unsaved edits).";
/// Lock toast (danger): unsaved edits could be neither saved nor backed up.
pub const LOCK_LOST: &str = "Could not save or back up your unsaved changes before locking.";

/// The toast for a lock. `save_error` is a failed save right before it; `outcome` is what
/// `SyncedVault::lock` did with unsaved edits (03 §8). Preservation is claimed only for
/// [`LockOutcome::Snapshotted`]; a clean lock after a good save shows nothing.
pub(super) fn lock_toast(save_error: Option<&str>, outcome: &LockOutcome) -> Option<Toast> {
    // L-36: every caller's save error is cleaned here, whatever it passed; cut short for
    // the unlock screen the toast shows on (L-53).
    let save_error = save_error.map(|e| bounded_text::toast_detail(&error_text(e)));
    match (outcome, save_error.as_deref()) {
        (LockOutcome::Snapshotted(_), None) => Some(Toast::window(LOCK_KEPT)),
        (LockOutcome::Snapshotted(_), Some(e)) => Some(Toast::window(format!(
            "Could not save before locking ({e}). {LOCK_KEPT}"
        ))),
        // Not transient: say why, so the user knows what to shrink before editing on.
        (LockOutcome::Unpreserved(SyncError::VaultTooLarge { bytes, cap }), _) => {
            Some(Toast::danger(format!(
                "{} Unsaved changes were not kept.",
                sync::vault_too_large_message(*bytes, *cap)
            )))
        }
        (LockOutcome::Unpreserved(_), _) => Some(Toast::danger(LOCK_LOST)),
        // Not expected (a failed save leaves the vault dirty); still say the save failed.
        (LockOutcome::Clean, Some(e)) => Some(Toast::window(format!(
            "Could not save before locking ({e})."
        ))),
        (LockOutcome::Clean, None) => None,
    }
}

/// What a `SyncedVault::lock` did.
pub(crate) struct VaultLock {
    pub outcome: LockOutcome,
    /// The session as the lock found it; `None` when none was open.
    pub keys: Option<KeysAtLock>,
}

/// The session against the file on disk at a lock (format 5 package 6, review C1).
#[derive(Clone, Copy, Debug)]
pub(crate) struct KeysAtLock {
    /// The session's `key_epoch` against the file's: `Greater` when this Mac holds the
    /// later vault key.
    pub later: std::cmp::Ordering,
    /// Unsaved edits.
    pub dirty: bool,
}

/// Locks `vault`.
pub(crate) fn lock_vault(vault: &mut SyncedVault) -> VaultLock {
    let keys = vault.vault().map(|v| KeysAtLock {
        later: v.key_epoch().cmp(&vault.disk_key_epoch()),
        dirty: vault.is_dirty(),
    });
    VaultLock {
        outcome: vault.lock(),
        keys,
    }
}

impl AppState {
    /// Shows [`lock_toast`] for a `SyncedVault::lock`, if there is one. The
    /// `SyncEvent::Error` vault-sync also emits for an Unpreserved lock must not replace
    /// the danger toast (see the event handler).
    pub(super) fn report_lock(&mut self, save_error: Option<&str>, lock: &VaultLock) {
        self.report_closed_lock(save_error, lock);
        // A lock that began during a key mismatch, now that the session's lock is known.
        if let (true, Some(keys)) = (self.sync.locked_in_mismatch, lock.keys) {
            self.sync.locked_in_mismatch = false;
            self.set_lock_notice(key_mismatch::mismatch_lock_notice(keys, &lock.outcome));
        }
    }

    /// [`Self::report_lock`] for a vault no longer open (closed while a task held it): the
    /// toast only. The open session's key-mismatch notice is not that vault's to set.
    pub(super) fn report_closed_lock(&mut self, save_error: Option<&str>, lock: &VaultLock) {
        if let LockOutcome::Unpreserved(e) = &lock.outcome {
            eprintln!("vault: unsaved changes lost at lock: {e}");
        }
        if let Some(toast) = lock_toast(save_error, &lock.outcome) {
            self.set_toast(toast);
        }
    }

    /// The unlock card's lock line (format 5 package 6), in memory and in settings.json for
    /// the open vault id (review XA2); `None` removes it.
    pub(super) fn set_lock_notice(&mut self, notice: Option<key_mismatch::LockNotice>) {
        self.sync.lock_notice = notice.map(key_mismatch::LockNotice::text);
        let Some(id) = self.vault_id else {
            return;
        };
        let entry = notice.map(|notice| {
            let mark = key_mismatch::LockNoticeMark { notice };
            match self.local {
                Some(owner) => Tagged::new(owner, mark),
                None => Tagged::unclaimed(mark),
            }
        });
        let stored = self.settings.lock_notices.get(&id).map(|e| e.notice);
        if stored != notice {
            match entry {
                Some(e) => self.settings.lock_notices.insert(id, e),
                None => self.settings.lock_notices.remove(&id),
            };
            self.save_policy();
        }
    }
}

#[cfg(test)]
#[path = "locking_tests.rs"]
mod tests;
