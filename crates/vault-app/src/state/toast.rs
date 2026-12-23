//! Toasts: the window toast and the detail pill, their time on screen, the danger toast
//! that is never replaced, and holding a toast while no main window is up (specs/05-ui.md
//! §2.3, §3 "Toasts without a window").

use std::time::{Duration, Instant};

use gpui::{Context, SharedString};

use super::AppState;

/// How long a window toast stays up per character of its message (owner report
/// 2026-12-22): between [`TOAST_MIN`] and [`TOAST_MAX`], see [`toast_ttl`].
const TOAST_PER_CHAR: Duration = Duration::from_millis(60);
/// Shortest time a window toast stays up.
pub(crate) const TOAST_MIN: Duration = Duration::from_secs(3);
/// Longest time a window toast stays up for its length (a caller may ask for longer).
pub(crate) const TOAST_MAX: Duration = Duration::from_secs(12);

/// How long a window toast showing `message` stays up: 60 ms per character, 3 s to 12 s.
pub(crate) fn toast_ttl(message: &str) -> Duration {
    let chars = u32::try_from(message.chars().count()).unwrap_or(u32::MAX);
    TOAST_PER_CHAR
        .saturating_mul(chars)
        .clamp(TOAST_MIN, TOAST_MAX)
}

/// Where a toast is drawn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToastPlace {
    /// Bottom centre of the window.
    Window,
    /// Bottom of the detail column ("Copied — clears in 30 s").
    Detail,
}

#[derive(Debug, Clone)]
pub struct Toast {
    pub message: SharedString,
    pub shown_at: Instant,
    pub place: ToastPlace,
    pub ttl: Duration,
    /// Drawn in the danger colour: something the user must not miss (data at risk).
    pub danger: bool,
    /// Carries an instruction (a key from a copy's "enable Touch ID again"): while it is
    /// up, a later ordinary toast is appended to it instead of replacing it.
    pub keep: bool,
    /// The part of `message` a lock keeps (scan 2026-12-05 finding 76): the toast's own
    /// words and any danger text appended to it, without the ordinary text appended after
    /// (which can name an item). `None`: all of `message`.
    pub own: Option<SharedString>,
}

impl Toast {
    /// Appends `other`'s text, if not already there. Danger text joins the part a lock
    /// keeps; ordinary text is shown only until then.
    pub(super) fn append(&mut self, other: &Toast) {
        if self.message.contains(other.message.as_ref()) {
            return;
        }
        let joined = |a: &str| SharedString::from(format!("{a} {}", other.message));
        if other.danger {
            self.own = match (&self.own, self.danger) {
                (Some(own), true) => Some(joined(own)),
                (None, true) => None,
                // Ordinary words before the danger text: only the danger text is kept.
                (_, false) => Some(other.message.clone()),
            };
        } else if self.own.is_none() {
            self.own = Some(self.message.clone());
        }
        self.message = joined(&self.message);
        // Long enough for the joined text; never shorter than before.
        self.ttl = self.ttl.max(toast_ttl(&self.message));
    }

    /// Drops the ordinary text appended after the toast was first shown (a lock).
    pub(super) fn drop_appended(&mut self) {
        if let Some(own) = self.own.take() {
            self.message = own;
        }
    }
}

impl Toast {
    /// A window toast built without a `Context` (background-task completions), up for
    /// its length ([`toast_ttl`]). The 1 s tick expires it.
    pub(super) fn window(message: impl Into<SharedString>) -> Self {
        let message = message.into();
        Self {
            ttl: toast_ttl(&message),
            message,
            shown_at: std::time::Instant::now(),
            place: ToastPlace::Window,
            danger: false,
            keep: false,
            own: None,
        }
    }

    /// A window toast in the danger colour that stays up longer: unsaved edits were lost.
    pub(super) fn danger(message: impl Into<SharedString>) -> Self {
        let toast = Self::window(message);
        Self {
            danger: true,
            ttl: toast.ttl.max(DANGER_TOAST_TTL),
            ..toast
        }
    }
}

/// Long enough to read a data-loss warning twice.
const DANGER_TOAST_TTL: std::time::Duration = std::time::Duration::from_secs(10);

impl AppState {
    pub fn show_toast(&mut self, message: impl Into<SharedString>, cx: &mut Context<Self>) {
        self.toast_at(message, ToastPlace::Window, TOAST_MIN, cx);
    }

    /// Shows a toast and schedules its dismissal after `ttl`.
    /// Whether a danger toast (unsaved edits lost) is still up.
    pub fn danger_toast_showing(&self) -> bool {
        self.toast
            .as_ref()
            .is_some_and(|t| t.danger && (self.toast_held || t.shown_at.elapsed() < t.ttl))
    }

    /// The one setter for `toast`. A danger toast that has not expired is never replaced
    /// by an ordinary one: the newer text is appended to it instead, so the warning stays
    /// up for its full time. A held danger toast (no window has shown it yet) drops the
    /// ordinary one instead. Returns whether `toast` became the toast shown.
    pub(crate) fn set_toast(&mut self, toast: Toast) -> bool {
        if self.protect_toast
            && let Some(current) = self.toast.as_mut()
        {
            if toast.danger && !current.message.contains(toast.message.as_ref()) {
                current.append(&toast);
                current.danger = true;
                current.ttl = current.ttl.max(toast.ttl);
            }
            return false;
        }
        // An instruction still up (the key-from-copy notice) is never replaced by an ordinary
        // window toast of the same unlock (a failed first snapshot's "backup failed", say):
        // the newer text follows it, and the toast's clock restarts so the appended text
        // gets its full time (a dismissal scheduled for the old `shown_at` then finds a
        // different toast and does nothing; `toast_at` schedules the new one). Copy
        // feedback (the detail pill, 05 §2.3: never held, never appended) is not this.
        if !toast.danger
            && toast.place == ToastPlace::Window
            && let Some(current) = self.toast.as_mut()
            && current.keep
            && (self.toast_held || current.shown_at.elapsed() < current.ttl)
        {
            if !current.message.contains(toast.message.as_ref()) {
                current.append(&toast);
                let left = current.ttl.saturating_sub(current.shown_at.elapsed());
                current.shown_at = Instant::now();
                current.ttl = left.max(toast.ttl).max(toast_ttl(&current.message));
                self.toast_restarted = true;
            }
            return false;
        }
        if !toast.danger && self.danger_toast_showing() {
            if !self.toast_held
                && let Some(current) = self.toast.as_mut()
                && !current.message.contains(toast.message.as_ref())
            {
                current.append(&toast);
            }
            return false;
        }
        self.toast = Some(toast);
        self.toast_held = false;
        true
    }

    /// A held key-replacement result at unlock: appended to a danger toast still standing
    /// (shown or held), one danger toast with both sentences; otherwise it replaces the
    /// toast up and is protected for the rest of this unlock (`protect_toast`).
    pub(super) fn release_unlock_toast(&mut self) {
        let Some(mut toast) = self.pending_unlock_toast.take() else {
            return;
        };
        if self.danger_toast_showing()
            && let Some(current) = self.toast.as_mut()
        {
            current.append(&toast);
            return;
        }
        toast.shown_at = Instant::now();
        self.set_toast(toast);
        self.protect_toast = true;
    }

    /// A lock: a standing danger toast stays with its own words only
    /// ([`Toast::drop_appended`]); any other toast goes.
    pub(super) fn keep_only_danger_toast(&mut self) {
        if self.danger_toast_showing() {
            if let Some(toast) = self.toast.as_mut() {
                toast.drop_appended();
            }
        } else {
            self.toast = None;
            self.toast_dismiss = None;
            self.toast_held = false;
        }
    }

    /// The unlock that released a held result is over: toasts behave as usual again.
    pub(crate) fn end_unlock_toasts(&mut self) {
        self.protect_toast = false;
    }

    /// Stops the clock of the window toast up now if no main window exists; held, it
    /// waits for [`Self::release_held_toast`]. A held danger toast is never replaced.
    /// Returns whether the toast is held.
    pub(super) fn hold_toast_if_windowless(&mut self, cx: &gpui::App) -> bool {
        if self
            .toast
            .as_ref()
            .is_some_and(|t| t.place == ToastPlace::Window)
            && crate::actions::main_window(cx).is_none()
        {
            self.toast_held = true;
            self.toast_dismiss = None;
        }
        self.toast_held
    }

    /// A main window opened: a held toast shows now for its full time.
    pub fn release_held_toast(&mut self, cx: &mut Context<Self>) {
        if !std::mem::take(&mut self.toast_held) {
            return;
        }
        if let Some(toast) = self.toast.as_mut() {
            toast.shown_at = Instant::now();
            let (shown_at, ttl) = (toast.shown_at, toast.ttl);
            self.dismiss_toast_after(shown_at, ttl, cx);
            cx.notify();
        }
    }

    fn dismiss_toast_after(&mut self, shown_at: Instant, ttl: Duration, cx: &mut Context<Self>) {
        self.toast_dismiss = Some(cx.spawn(async move |this, cx| {
            let (mut waited, mut wait) = (Duration::ZERO, ttl);
            loop {
                cx.background_executor().timer(wait).await;
                waited += wait;
                // The same toast: closed, or waited on if its time grew (text appended).
                let more = this.update(cx, |this, cx| {
                    let t = this.toast.as_ref().filter(|t| t.shown_at == shown_at)?;
                    if t.ttl > waited {
                        return Some(t.ttl - waited);
                    }
                    this.toast = None;
                    cx.notify();
                    None
                });
                match more {
                    Ok(Some(more)) => wait = more,
                    _ => break,
                }
            }
        }));
    }

    /// Shows a toast for `ttl`; a window toast at least for its length ([`toast_ttl`]).
    /// The detail pill ("Copied") keeps its own short `ttl`.
    pub fn toast_at(
        &mut self,
        message: impl Into<SharedString>,
        place: ToastPlace,
        ttl: Duration,
        cx: &mut Context<Self>,
    ) {
        let message = message.into();
        let ttl = match place {
            ToastPlace::Window => ttl.max(toast_ttl(&message)),
            ToastPlace::Detail => ttl,
        };
        let shown_at = Instant::now();
        let shown = self.set_toast(Toast {
            message,
            shown_at,
            place,
            ttl,
            danger: false,
            keep: false,
            own: None,
        });
        // Held (no main window): no dismiss task until a window releases it.
        if shown && !self.hold_toast_if_windowless(cx) {
            self.dismiss_toast_after(shown_at, ttl, cx);
        }
        // Appended to a kept toast whose clock restarted: its dismissal, from now.
        if std::mem::take(&mut self.toast_restarted)
            && !self.toast_held
            && let Some(t) = self.toast.as_ref()
        {
            let (shown_at, ttl) = (t.shown_at, t.ttl);
            self.dismiss_toast_after(shown_at, ttl, cx);
        }
        cx.notify();
    }
}
