//! The vault half of a lock (specs/05-ui.md §3; security review 2026-12-04 L-55).
//!
//! [`AppState::lock`] locks the screen in the main-thread turn of the trigger. A vault with
//! nothing to save is locked right there (`SyncedVault::lock` alone writes nothing but an
//! Unsaved copy to this Mac's backups folder). A dirty vault is handed to a background task
//! that saves it, then locks it: that save may wait about 30 s for an iCloud download and
//! 10 s for the package lock, which must neither freeze the app nor keep decrypted content
//! on screen. Meanwhile `self.vault` is `None` (no view can reach the vault, and no frozen
//! snapshot is made), the unlock card refuses unlock attempts ([`Busy::Locking`]), and after
//! [`LOCK_SAVE_QUIET`] it shows [`SAVING_BEFORE_LOCK`]. A second lock trigger is a no-op,
//! and so is a vault switch (it would stop tracking the save). Quit runs the save inline,
//! and finishes a task already running (its work, or the wait for it, then its result).
//! The outcome is reported as before: a save error, an Unsaved copy kept, or nothing
//! preserved (the danger toast).

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use crossbeam_channel::Receiver;
use gpui::Context;
use vault_core::Uuid;
use vault_sync::{SyncEvent, SyncedVault};

use super::local::{self, LocalSession, PasswordChangedMark};
use super::touch_seal::{HeaderPrint, Seal};
use super::{AppState, Busy, Outcome, VaultLock, lock_vault};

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

/// The lock's work, run once by whichever comes first: the background task, or quit.
type LockWork = Box<dyn FnOnce() -> Locked + Send>;

/// A lock's background task while it runs.
pub(super) struct LockTask {
    work: Arc<Mutex<Option<LockWork>>>,
    done: Receiver<Locked>,
    /// The vault id and owner the work started under (a password change its save adopts).
    owner: Option<(Uuid, LocalSession)>,
    epoch: u64,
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
        let slot: Arc<Mutex<Option<LockWork>>> = Arc::new(Mutex::new(Some(Box::new(work))));
        let (tx, done) = crossbeam_channel::bounded(1);
        self.busy = Some(Busy::Locking);
        self.lock_task = Some(LockTask {
            work: slot.clone(),
            done,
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
            let work = slot.lock().unwrap_or_else(PoisonError::into_inner).take();
            if let Some(work) = work {
                let _ = tx.send(work());
            }
        });
        cx.spawn(async move |this, cx| {
            task.await;
            this.update(cx, |this, cx| this.finish_lock_task(false, cx))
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

    /// Applies the running lock task's result. `block` (quit): runs its work here if the
    /// task has not started it, else waits for it; otherwise only a result already there.
    pub(super) fn finish_lock_task(&mut self, block: bool, cx: &mut Context<Self>) {
        let Some(task) = self.lock_task.take() else {
            return;
        };
        let unstarted = block
            .then(|| {
                task.work
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .take()
            })
            .flatten();
        let done = match unstarted {
            Some(work) => work(),
            // No time limit here: the save it waits for is bounded inside vault-sync, by
            // the iCloud download wait (`DOWNLOAD_TIMEOUT`, 30 s, `ensure_downloaded` of the
            // primary) and the package lock (`lock::LOCK_TIMEOUT`, 10 s), so a quit waits at
            // most about 40 s plus the write itself.
            None if block => match task.done.recv() {
                Ok(done) => done,
                Err(_) => return,
            },
            None => match task.done.try_recv() {
                Ok(done) => done,
                Err(_) => {
                    self.lock_task = Some(task);
                    return;
                }
            },
        };
        let outcome = if task.epoch == self.epoch {
            Outcome::Fresh
        } else {
            Outcome::Closed
        };
        if self.busy == Some(Busy::Locking) {
            self.busy = None;
        }
        self.lock_saved(done, outcome, task.owner, block, cx);
    }

    /// The lock's work returned: the vault comes back locked (unless the vault was closed
    /// meanwhile) and the outcome is reported once, as an inline lock reported it.
    /// `quitting`: no held Touch ID prompt may start (quit runs this inline).
    fn lock_saved(
        &mut self,
        done: Locked,
        outcome: Outcome,
        owner: Option<(Uuid, LocalSession)>,
        quitting: bool,
        cx: &mut Context<Self>,
    ) {
        self.lock_saving_slow = false;
        if outcome == Outcome::Closed {
            // Closed meanwhile: a password change the save adopted is recorded for the
            // vault it belongs to (its receiver went with the switch).
            let save_error = done.saved.err().map(|e| super::error_message(&e));
            if done.password_changed {
                self.record_password_changed_for(owner);
            }
            self.report_lock(save_error.as_deref(), &done.lock);
        } else {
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

#[cfg(test)]
#[path = "locking_tests.rs"]
mod tests;
