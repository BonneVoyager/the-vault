//! Activity and auto-lock, the once-a-second tick, the clipboard deadline, closing or
//! switching the vault, and quit (specs/05-ui.md §2.1; security review L-13, L-40).

use std::time::Duration;

use gpui::Context;

use super::{AppState, ChooseIntent, Navigation, Screen, SyncStatus, SyncUi, TouchUi, rotation};
use crate::clock::Stamp;

/// Longest the quit hook waits for in-flight background work.
pub(super) const BACKGROUND_QUIT_WAIT: Duration = Duration::from_secs(30);

impl AppState {
    pub fn touch_activity(&mut self) {
        let now = self.clock.now();
        self.idle.reset(now);
    }

    /// In-app keyboard or mouse input. If the Mac slept since the last tick and the idle
    /// limit passed meanwhile (sleep included), locks instead: the input that woke the
    /// Mac must not keep the vault open (L-13). Returns whether it locked, so the caller
    /// can stop the event. An overdue clipboard clear runs first.
    pub fn note_activity(&mut self, cx: &mut Context<Self>) -> bool {
        let now = self.clock.now();
        self.expire_clipboard_if_due(now);
        let idle = self.idle.advance(now);
        if self.last_tick.slept_until(now) && self.idle_limit().is_some_and(|limit| idle >= limit) {
            self.lock(cx);
            return true;
        }
        self.idle.reset(now);
        false
    }

    /// Locks and forgets the current vault, then shows the choose-vault screen (⌘O).
    pub fn close_vault(&mut self, cx: &mut Context<Self>) {
        // A key replacement owns the vault until its task returns (`rotation.rs`).
        if self.refuse_while_replacing(cx) {
            return;
        }
        self.pending_unlock_toast = None;
        self.security.replacing = None;
        self.lock(cx);
        // While `vault_id` and `local` still name this vault: its save may have adopted a
        // password change (scan 2026-12-04 A).
        self.handle_queued_password_change(cx);
        self.forget_icon_drops();
        if let Some(vault) = self.vault.as_mut() {
            vault.stop_watching();
        }
        self.vault = None;
        self.sync_events = None;
        self.sync = SyncUi::default();
        self.sync_status = SyncStatus::Idle;
        self.vault_path = None;
        self.vault_id = None;
        self.local = None;
        self.touch = TouchUi {
            available: self.touch.available,
            ..TouchUi::default()
        };
        self.epoch = self.epoch.wrapping_add(1);
        self.busy = None;
        self.error = None;
        self.unlock_blocked = None;
        self.clear_unlock_restore();
        self.open_repair = None;
        self.screen = Screen::Choose;
        cx.notify();
    }

    /// ⌘O / File ▸ Open Vault, and File ▸ New Vault.
    /// Goes through the unsaved-changes guard; lock and quit do not.
    pub fn switch_vault(&mut self, intent: ChooseIntent, cx: &mut Context<Self>) {
        if self.refuse_while_replacing(cx) {
            return;
        }
        if !self.guard(Navigation::SwitchVault(intent), cx) {
            return;
        }
        // ⌘O on the idle choose screen itself makes its "⌘O" hint true (05 §2.1).
        // Only with the main window open: a request stored while it is closed would pop
        // the file panel when the next window appears.
        let intent = if intent == ChooseIntent::Home
            && self.screen == Screen::Choose
            && self.busy.is_none()
            && crate::actions::main_window(cx).is_some()
        {
            ChooseIntent::OpenFile
        } else {
            intent
        };
        self.close_vault(cx);
        self.choose_request = Some(intent);
        cx.notify();
    }

    /// The quit hook (every quit path): wait for background work, lock (saves pending
    /// edits), then record a password change that save adopted, before the process ends.
    pub fn quit(&mut self, cx: &mut Context<Self>) {
        // Our clipboard entry (and its `clipboard.json` record) goes before any wait: the
        // waits below can be long (a key replacement's final phase is unbounded) and the
        // clear timer needs this thread (security scan 2026-12-05, finding 56).
        self.clear_our_clipboard();
        // A CSV export or "Save decrypted copy" still writing stops before its rename and
        // removes its temp, even if the wait below gives up on it.
        self.plaintext_cancel()
            .store(true, std::sync::atomic::Ordering::SeqCst);
        #[cfg(test)]
        if let Some(probe) = self.on_quit_wait.as_mut() {
            probe();
        }
        // A lock's save already running is finished here, its result applied (L-55).
        self.finish_lock_task(true, cx);
        self.wait_for_background();
        // Inline: the save (or the Unsaved copy) is done before the process ends.
        self.lock_with(true, cx);
        self.handle_queued_password_change(cx);
    }

    /// Clears the pasteboard if it still holds our copy, removes the copy's record, and
    /// drops the clear timer and deadline (lock, quit).
    pub(super) fn clear_our_clipboard(&mut self) {
        self.clipboard_clear = None;
        self.clipboard_deadline = None;
        self.clipboard.clear_if_ours();
    }

    /// Quit hook: block until in-flight background work (unlock, re-verify, restore) has
    /// returned, so its writes (re-verify saves the pending edits) reach the disk before
    /// the process exits. gpui gives async quit handlers only 200 ms, less than Argon2.
    pub fn wait_for_background(&mut self) {
        // A key replacement past its last Cancel point must not be cut short mid-switch:
        // wait for it however long its save takes. Earlier, it cancels at its next blob.
        let wait = self.quit_wait();
        if let Some(rx) = self.background_done.take() {
            // Disconnected (task gone) returns at once.
            match wait {
                rotation::QuitWait::Nothing => {}
                rotation::QuitWait::Bounded(d) => {
                    let _ = rx.recv_timeout(d);
                }
                rotation::QuitWait::Unbounded => {
                    let _ = rx.recv();
                }
            }
        }
    }

    /// Called once a second: auto-lock, clipboard clear, toast expiry, then sync events.
    /// `system_idle_secs` is `vault_macos::seconds_since_user_input()`.
    ///
    /// The lock (idle, sleep, post-wake) and the clipboard clear are decided before the
    /// sync poll: the poll runs on the main thread and can wait for iCloud downloads, and
    /// that wait must not delay a lock that is due (security review 2026-11-28 L-40).
    pub fn tick(&mut self, system_idle_secs: f64, cx: &mut Context<Self>) {
        let now = self.clock.now();
        let slept = self.last_tick.slept_until(now);
        self.last_tick = now;
        self.expire_clipboard_if_due(now);
        if self.should_auto_lock(system_idle_secs, now, slept) {
            self.lock(cx);
        }
        if self
            .toast
            .as_ref()
            .is_some_and(|t| !self.toast_held && t.shown_at.elapsed() >= t.ttl)
        {
            self.toast = None;
            cx.notify();
        }
        self.show_settings_reset_if_free(cx);
        self.poll_sync(cx);
        // Password scoring queued by a change no other path started (a merge above).
        self.kick_audit(cx);
    }

    /// Clears our copy if its deadline passed, sleep included (L-13).
    fn expire_clipboard_if_due(&mut self, now: Stamp) {
        if let Some(d) = self.clipboard_deadline
            && d.copied.elapsed(now) >= d.ttl
        {
            self.clipboard_deadline = None;
            self.clipboard.expire(d.generation);
        }
    }

    /// The clear timer for `generation` fired.
    pub(crate) fn clipboard_timer_fired(&mut self, generation: u64) {
        if self
            .clipboard_deadline
            .is_some_and(|d| d.generation == generation)
        {
            self.clipboard_deadline = None;
        }
        self.clipboard.expire(generation);
    }

    /// Remembers when the copy `generation` must be cleared.
    pub(crate) fn set_clipboard_deadline(&mut self, generation: u64, ttl: Duration) {
        self.clipboard_deadline = Some(ClipboardDeadline {
            generation,
            copied: self.clock.now(),
            ttl,
        });
    }

    /// The auto-lock limit while an unlocked vault is open and auto-lock is on.
    fn idle_limit(&self) -> Option<Duration> {
        // While a task holds the vault the frozen view is on screen: it locks like the
        // live one (review 2026-12-03).
        if self.locked || (self.vault.is_none() && self.frozen.is_none()) {
            return None;
        }
        self.settings
            .auto_lock_minutes
            .map(|m| Duration::from_secs(u64::from(m) * 60))
    }

    /// Idle = time since the latest user input we know of: in-app input, or system-wide
    /// input (`system_idle_secs` ago) newer than that. Using another app keeps the vault
    /// unlocked. Idle time counts sleep ([`IdleClock`](crate::clock::IdleClock), L-13).
    /// After a sleep (`slept`), the stretch up to the wake is judged before any input that
    /// woke the Mac is taken in, so that input cannot rescue a vault whose limit passed
    /// during sleep.
    fn should_auto_lock(&mut self, system_idle_secs: f64, now: Stamp, slept: bool) -> bool {
        // Advanced on every tick, also while locked or with auto-lock off, so each step
        // stays one tick long.
        let idle = self.idle.advance(now);
        let Some(limit) = self.idle_limit() else {
            return false;
        };
        if slept && idle >= limit {
            return true;
        }
        if system_idle_secs.is_finite() && system_idle_secs >= 0.0 {
            self.idle
                .input(now, Duration::from_secs_f64(system_idle_secs.min(1e9)));
        }
        self.idle.advance(now) >= limit
    }
}

/// The pending clear of the last copy: its generation, when it was copied and after how
/// long it is cleared.
#[derive(Debug, Clone, Copy)]
pub(super) struct ClipboardDeadline {
    generation: u64,
    copied: Stamp,
    ttl: Duration,
}
