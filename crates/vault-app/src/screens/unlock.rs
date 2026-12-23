//! Unlock (specs/05-ui.md §2.2), with Touch ID when enrolled and the policy allows
//! (specs/04-macos.md §2). Touch ID starts by itself when the screen appears after the
//! vault was opened, and on the next window activation after a lock.
//!
//! While a password or Touch ID unlock is being verified the controls are hidden (kept
//! in the layout so the card does not change size) while the icon's wheel turns.
//! Every frame comes from the original shaded SVG, so the resting frame is exact.

use std::cell::Cell;
use std::rc::Rc;
use std::time::{Duration, Instant};

use gpui::{
    Animation, AnimationExt as _, AnyElement, Context, Entity, InteractiveElement as _,
    IntoElement, ParentElement as _, Render, Styled as _, Subscription, Task, Window, div,
    ease_out_quint, img, prelude::FluentBuilder as _, px,
};
use gpui_component::button::{Button, ButtonVariants as _};
use gpui_component::input::{InputEvent, InputState};
use gpui_component::{ActiveTheme as _, Disableable as _, Icon};
use gpui_kit_assets::IconName;

/// Side of the app icon on the unlock card, in points (the raster is 2x this).
const APP_ICON_SIZE: f32 = ui::UNLOCK_ICON_SIZE;
const WHEEL_FRAMES: usize = 24;
/// The wheel makes one quick turn, then continues at a steady pace.
const WHEEL_START: Duration = Duration::from_millis(950);
const WHEEL_TURN: Duration = Duration::from_millis(1920);
const WHEEL_DECAY: f32 = 5.;
const WHEEL_SETTLE: Duration = Duration::from_millis(280);
/// Successful unlock (05 §2.2): the wheel lands on the rest frame at this fraction of
/// the finish, and keeps covering about one sector per `FINISH_SECTOR` of its stop.
const FINISH_STOP: f32 = 0.7;
const FINISH_SECTOR: Duration = Duration::from_millis(150);
/// Highest start speed of the stop curve relative to its average; below 3, so the brief
/// acceleration beat survives even when the wheel is still in its fast start.
const FINISH_MAX_START: f32 = 1.5;
/// The keyhole flare starts with the finish, is full by `KEYHOLE_FULL`, holds until
/// `KEYHOLE_FADE` (fractions of the finish), and is gone at its end.
const KEYHOLE_FULL: f32 = 0.2;
const KEYHOLE_FADE: f32 = 0.6;
/// Keyhole overlay (`assets::APP_ICON_KEYHOLE`) on the 128 pt icon, in points: the
/// 2x raster's crop box from `assets/icon/build-unlock-wheel.sh` (68x82+88+88 px).
pub(crate) const KEYHOLE_ORIGIN: (f32, f32) = (44., 44.);
pub(crate) const KEYHOLE_SIZE: (f32, f32) = (34., 41.);

use crate::state::{AppState, Busy, ChooseIntent, Screen, TouchDenied, UnlockFinish};
use crate::ui::{self, Clickable as _};

#[path = "unlock_restore.rs"]
mod restore;

pub struct UnlockScreen {
    state: Entity<AppState>,
    password: Entity<InputState>,
    /// The restore flow's backup password (L-47, `unlock_restore.rs`).
    restore_password: Entity<InputState>,
    /// The restore flow's column (Esc anywhere in the flow reaches it).
    restore_focus: gpui::FocusHandle,
    /// The restore flow's backup list: one Tab stop, focused when the list step opens.
    restore_list_focus: gpui::FocusHandle,
    /// The restore flow's Cancel link (tracked so tests can follow Tab).
    restore_cancel_focus: gpui::FocusHandle,
    /// The keyboard selection in the backup list (index into the listed backups).
    restore_selected: usize,
    /// The backup list's scroll, to keep the selected row in view.
    restore_scroll: gpui::ScrollHandle,
    /// The restore flow's step at the last state notification.
    seen_restore: restore::Seen,
    /// Whether the last state notification saw an unlock in flight.
    was_unlocking: bool,
    /// Whether the last state notification saw a key replacement still owning the vault.
    was_finishing_key: bool,
    /// `AppState::lock_requests` at the last state notification.
    seen_lock_requests: u64,
    seen_failures: u32,
    wheel_phase: Rc<Cell<f32>>,
    settling_from: Option<f32>,
    settle_task: Option<Task<()>>,
    /// When the wheel started spinning (gpui animations run on real time).
    spin_started: Option<Instant>,
    /// The finish being played, and the wheel's phase and speed (turns/s) at its start.
    finish: Option<(UnlockFinish, f32, f32)>,
    _subscriptions: Vec<Subscription>,
}

impl UnlockScreen {
    pub fn new(state: Entity<AppState>, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let password = ui::password_input(ui::MASTER_PASSWORD_PLACEHOLDER, window, cx);
        let restore_password = ui::password_input(ui::MASTER_PASSWORD_PLACEHOLDER, window, cx);
        let subscriptions = vec![
            cx.observe_in(&state, window, |this, state, window, cx| {
                // Every lock trigger, also while already locked (sleep, screen lock, user
                // switch with the unlock screen up): a typed but unsent password goes
                // (findings 30/41). Focus stays where it is.
                let lock_requests = state.read(cx).lock_requests();
                if lock_requests != this.seen_lock_requests {
                    this.seen_lock_requests = lock_requests;
                    ui::clear_input(&this.password, window, cx);
                    ui::clear_input(&this.restore_password, window, cx);
                }
                // A key replacement still owns the vault: no typed password survives it,
                // and the field comes back empty when it returns.
                let (finishing_key, on_screen) = {
                    let s = state.read(cx);
                    (inert(s), s.screen == Screen::Unlock)
                };
                if finishing_key != this.was_finishing_key {
                    this.was_finishing_key = finishing_key;
                    ui::clear_input(&this.password, window, cx);
                    if !finishing_key && on_screen {
                        ui::focus_input(&this.password, window, cx);
                    }
                }
                let (step, on_screen) = {
                    let s = state.read(cx);
                    (restore::seen(s), s.screen == Screen::Unlock)
                };
                this.restore_step_changed(step, on_screen, window, cx);
                let s = state.read(cx);
                let unlocking = is_unlocking(s);
                if unlocking && !this.was_unlocking {
                    this.spin_started = Some(Instant::now());
                }
                this.finish = match (s.unlock_finish, this.finish) {
                    (Some(f), Some(g)) if f == g.0 => Some(g),
                    (f, _) => f.map(|f| {
                        let speed = this.spin_started.map_or(Duration::MAX, |s| s.elapsed());
                        (f, this.wheel_phase.get().fract(), wheel_speed(speed))
                    }),
                };
                let failed = s.unlock_failures != this.seen_failures;
                this.seen_failures = s.unlock_failures;
                let reduce_motion = s.reduce_motion;
                let on_unlock_screen = s.screen == Screen::Unlock;
                // A failed unlock brings the field back: put the cursor in it again. The
                // restore flow's check (an unlock) leaves focus to the flow's own field,
                // which `restore_step_changed` focused.
                let in_flow = restore::seen(s) != restore::Seen::Closed;
                if this.was_unlocking && !unlocking && on_unlock_screen {
                    if !in_flow {
                        ui::focus_input(&this.password, window, cx);
                    }
                    if !reduce_motion && failed {
                        let phase = this.wheel_phase.get().fract();
                        if phase > 0.01 {
                            this.settling_from = Some(phase);
                            this.settle_task = Some(cx.spawn(async move |this, cx| {
                                cx.background_executor().timer(WHEEL_SETTLE).await;
                                this.update(cx, |this, cx| {
                                    this.settling_from = None;
                                    cx.notify();
                                })
                                .ok();
                            }));
                        }
                    }
                } else if unlocking && !this.was_unlocking {
                    this.settling_from = None;
                    this.settle_task = None;
                }
                this.was_unlocking = unlocking;
                cx.notify();
            }),
            cx.observe_window_activation(window, |this, window, cx| {
                let on_screen = this.state.read(cx).screen == Screen::Unlock;
                if on_screen && window.is_window_active() {
                    this.state.update(cx, |s, cx| s.auto_touch_unlock(true, cx));
                }
            }),
            cx.subscribe_in(&password, window, |this, _, ev: &InputEvent, window, cx| {
                if let InputEvent::PressEnter { .. } = ev {
                    this.submit(window, cx);
                }
            }),
            cx.subscribe_in(
                &restore_password,
                window,
                |this, _, ev: &InputEvent, window, cx| {
                    if let InputEvent::PressEnter { .. } = ev {
                        this.submit_restore_password(window, cx);
                    }
                },
            ),
        ];
        let seen_lock_requests = state.read(cx).lock_requests();
        Self {
            state,
            password,
            restore_password,
            restore_focus: cx.focus_handle(),
            restore_list_focus: cx.focus_handle().tab_stop(true),
            restore_cancel_focus: cx.focus_handle(),
            restore_selected: 0,
            restore_scroll: gpui::ScrollHandle::new(),
            seen_restore: restore::Seen::Closed,
            was_unlocking: false,
            was_finishing_key: false,
            seen_lock_requests,
            seen_failures: 0,
            wheel_phase: Rc::new(Cell::new(0.)),
            settling_from: None,
            settle_task: None,
            spin_started: None,
            finish: None,
            _subscriptions: subscriptions,
        }
    }

    /// Called by the root view whenever the screen becomes visible.
    pub fn appear(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        ui::clear_input(&self.password, window, cx);
        ui::focus_input(&self.password, window, cx);
        self.state
            .update(cx, |s, cx| s.auto_touch_unlock(false, cx));
    }

    /// Called by the root view when the screen is replaced (unlocked, ⌘O, ...).
    pub fn disappear(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        ui::clear_input(&self.password, window, cx);
    }

    fn submit(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.state.read(cx).busy.is_some() || ui::input_is_empty(&self.password, cx) {
            return;
        }
        let password = ui::input_secret(&self.password, cx);
        ui::clear_input(&self.password, window, cx);
        self.state.update(cx, |s, cx| s.unlock(password, cx));
    }
}

/// The overlay text while a key replacement that a lock interrupted still owns the vault.
pub const FINISHING_KEY: &str = "Finishing key replacement…";

/// Locked while a key replacement's task still holds the vault (05 §2.5).
fn finishing_key(s: &AppState) -> bool {
    s.locked && s.key_replacing()
}

/// A task other than an unlock holds the locked vault (a key replacement, the lock's own
/// save): the card's controls take no input for all of that time (L-55).
fn inert(s: &AppState) -> bool {
    finishing_key(s) || s.locked && s.busy == Some(Busy::Locking)
}

/// The overlay's id and text while a task other than an unlock holds the locked vault: a
/// key replacement, or the lock's own save once it took longer than `LOCK_SAVE_QUIET`
/// (L-55; nothing before that, so a quick save does not flicker the card).
fn held(s: &AppState) -> Option<(&'static str, &'static str)> {
    if finishing_key(s) {
        Some(("unlock-finishing-key", FINISHING_KEY))
    } else if s.locked && s.busy == Some(Busy::Locking) && s.lock_saving_slow {
        Some((
            "unlock-saving-before-lock",
            crate::state::SAVING_BEFORE_LOCK,
        ))
    } else {
        None
    }
}

/// A password or Touch ID unlock is being verified or finishing.
fn is_unlocking(s: &AppState) -> bool {
    matches!(s.busy, Some(Busy::Unlocking | Busy::TouchUnlocking)) || s.unlock_finish.is_some()
}

// The card's controls (05 §2.2). The ordinary card and the restore flow
// (`unlock_restore.rs`) both build theirs here, so the flow's controls look the same as
// the card's (owner report 2026-12-05).

/// The card's password field: the toolkit's default-size input, masked, with no reveal
/// toggle, `disabled` while covered, shaken once per failure (only the field moves).
/// `key` is the field's test selector, `shake` the shake wrapper's.
fn password_field(
    input: &Entity<InputState>,
    disabled: bool,
    key: &'static str,
    failures: u32,
    reduce_motion: bool,
    shake: &'static str,
) -> AnyElement {
    let field = div()
        .w_full()
        .debug_selector(move || key.into())
        .child(ui::input(input).disabled(disabled));
    ui::shake_field(field, failures, reduce_motion, shake)
}

/// The card's primary action ("Unlock"): full width, default size, primary variant.
/// The caller adds `on_click` and puts it in a [`control_row`].
fn primary_button(id: &'static str, label: &'static str, enabled: bool) -> Button {
    Button::new(id)
        .primary()
        .w_full()
        .label(label)
        .disabled(!enabled)
        .clickable_when(enabled)
}

/// A full-width control row; `key` is its test selector.
fn control_row(key: &'static str, child: impl IntoElement) -> gpui::Div {
    div()
        .w_full()
        .debug_selector(move || key.into())
        .child(child)
}

/// A centred [`ui::quiet_link`] ("Open another vault…"); `key` is its test selector.
fn quiet_row(key: &'static str, link: Button) -> gpui::Div {
    div()
        .w_full()
        .flex()
        .justify_center()
        .debug_selector(move || key.into())
        .child(link)
}

/// The card's status line under the password field: small, in the danger colour.
fn status_line(key: String, text: impl Into<gpui::SharedString>, cx: &gpui::App) -> gpui::Div {
    div()
        .w_full()
        .text_sm()
        .text_color(crate::theme::danger_text(cx))
        .debug_selector(move || key.clone())
        .child(text.into())
}

/// An informational line under the password field: the status line's size, muted.
fn notice_line(text: &'static str, cx: &gpui::App) -> gpui::Div {
    div()
        .w_full()
        .text_sm()
        .text_color(cx.theme().muted_foreground)
        .debug_selector(move || format!("unlock-notice {text}"))
        .child(text)
}

/// All frames are in one decoded image; the first is pixel-identical to the icon.
fn wheel_strip() -> gpui::Img {
    img(crate::assets::APP_ICON_WHEEL_STRIP)
        .absolute()
        .left(px(0.))
        .top(px(0.))
        .w(px(APP_ICON_SIZE * WHEEL_FRAMES as f32))
        .h(px(APP_ICON_SIZE))
}

/// Sixfold symmetry lets the strip hold one 60-degree sector, sampled at 2.5 degrees.
fn wheel_frame(t: f32) -> usize {
    ((t.fract() * (WHEEL_FRAMES * 6) as f32).floor() as usize) % WHEEL_FRAMES
}

/// Wheel speed in turns per second `spun` after it started: the derivative of
/// [`wheel_start_progress`], then the loop's.
fn wheel_speed(spun: Duration) -> f32 {
    let start = WHEEL_START.as_secs_f32();
    if spun >= WHEEL_START {
        return 1. / WHEEL_TURN.as_secs_f32();
    }
    let t = spun.as_secs_f32() / start;
    let steady = start / WHEEL_TURN.as_secs_f32();
    let burst = WHEEL_DECAY * (-WHEEL_DECAY * t).exp() / (1. - (-WHEEL_DECAY).exp());
    (steady + (1. - steady) * burst) / start
}

/// Wheel position (turns) at progress `t` of a finish lasting `d`: it keeps turning from
/// `from` at `speed` (turns/s), speeds up briefly, then stops hard on the rest frame at
/// [`FINISH_STOP`].
fn finish_phase(from: f32, speed: f32, d: Duration, t: f32) -> f32 {
    let s = t / FINISH_STOP;
    if s >= 1. {
        return 0.;
    }
    let stop = d.as_secs_f32() * FINISH_STOP;
    // Sectors the wheel would cover in the stop at its current speed.
    let coasting = speed * stop * 6.;
    let extra = (stop / FINISH_SECTOR.as_secs_f32())
        .round()
        .max((coasting / FINISH_MAX_START).ceil())
        .max(1.);
    // In sectors: land on the first sector boundary at least `extra` ahead.
    let total = (from * 6. + extra).ceil() - from * 6.;
    // p(s) = 1 - (1-s)^3 (1 + a s): starts at `speed`, peaks early, and reaches the end
    // with zero speed and acceleration.
    let a = 3. - (coasting / total).min(3.);
    let p = 1. - (1. - s).powi(3) * (1. + a * s);
    from + total * p / 6.
}

/// Keyhole flare opacity at progress `t` of the finish: a fast rise, a hold, a fade.
fn keyhole_opacity(t: f32) -> f32 {
    let smooth = |x: f32| {
        let x = x.clamp(0., 1.);
        x * x * (3. - 2. * x)
    };
    smooth(t / KEYHOLE_FULL) * (1. - smooth((t - KEYHOLE_FADE) / (1. - KEYHOLE_FADE)))
}

fn frame_offset(t: f32) -> gpui::Pixels {
    px(-(wheel_frame(t) as f32) * APP_ICON_SIZE)
}

/// One complete turn with an exponentially decaying burst of speed. The linear
/// part matches the following loop's speed, so the handoff stays smooth.
fn wheel_start_progress(t: f32) -> f32 {
    let steady = WHEEL_START.as_secs_f32() / WHEEL_TURN.as_secs_f32();
    let burst = (1. - (-WHEEL_DECAY * t).exp()) / (1. - (-WHEEL_DECAY).exp());
    steady * t + (1. - steady) * burst
}

impl Render for UnlockScreen {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let state = self.state.read(cx);
        let name = state.vault_name();
        let unlocking = is_unlocking(state);
        let held = held(state);
        // Either way the controls are covered and take no input.
        let covered = unlocking || inert(state);
        let touch = state.touch_policy();
        let touch_hint = touch.err().and_then(TouchDenied::hint);
        let failures = state.unlock_failures;
        let blocked = state.unlock_blocked;
        let reduce_motion = state.reduce_motion;
        let theme = cx.theme();
        let spinning = unlocking && !reduce_motion;
        let settling = !spinning && !reduce_motion && self.settling_from.is_some();
        let finish = self
            .finish
            .filter(|(f, ..)| !reduce_motion && state.unlock_finish == Some(*f));
        // Mounted from the first frame, so the success path decodes nothing.
        let keyhole = img(crate::assets::APP_ICON_KEYHOLE)
            .absolute()
            .left(px(KEYHOLE_ORIGIN.0))
            .top(px(KEYHOLE_ORIGIN.1))
            .w(px(KEYHOLE_SIZE.0))
            .h(px(KEYHOLE_SIZE.1));
        let keyhole: AnyElement = match finish {
            Some((f, ..)) => keyhole
                .debug_selector(|| "unlock-keyhole-flare".into())
                .with_animation(
                    ("unlock-keyhole", f.id),
                    Animation::new(f.duration),
                    |keyhole, t| keyhole.opacity(keyhole_opacity(t)),
                )
                .into_any_element(),
            None => keyhole
                .opacity(0.)
                .debug_selector(|| "unlock-keyhole".into())
                .into_any_element(),
        };
        let wheel: AnyElement = if let Some((f, from, speed)) = finish {
            let phase = self.wheel_phase.clone();
            wheel_strip()
                .debug_selector(|| "unlock-wheel-finish".into())
                .with_animation(
                    ("unlock-wheel-finish", f.id),
                    Animation::new(f.duration),
                    move |wheel, t| {
                        let p = finish_phase(from, speed, f.duration, t);
                        phase.set(p);
                        wheel.left(frame_offset(p))
                    },
                )
                .into_any_element()
        } else if spinning {
            let phase = self.wheel_phase.clone();
            wheel_strip()
                .debug_selector(|| "unlock-wheel-animation".into())
                .with_animations(
                    "unlock-wheel",
                    vec![
                        Animation::new(WHEEL_START).with_easing(wheel_start_progress),
                        Animation::new(WHEEL_TURN).repeat(),
                    ],
                    move |wheel, _, t| {
                        phase.set(t);
                        wheel.left(frame_offset(t))
                    },
                )
                .into_any_element()
        } else if let Some(from) = self.settling_from.filter(|_| settling) {
            wheel_strip()
                .debug_selector(|| "unlock-wheel-settling".into())
                .with_animation(
                    "unlock-wheel-settle",
                    Animation::new(WHEEL_SETTLE).with_easing(ease_out_quint()),
                    move |wheel, t| wheel.left(frame_offset(from + (1. - from) * t)),
                )
                .into_any_element()
        } else {
            wheel_strip()
                .debug_selector(|| "unlock-wheel-still".into())
                .into_any_element()
        };
        let icon = div()
            .relative()
            .size_full()
            .overflow_hidden()
            .child(wheel)
            .child(keyhole);

        let password_field = password_field(
            &self.password,
            covered,
            "unlock-password",
            failures,
            reduce_motion,
            "unlock-input-shake",
        );
        let mut controls = ui::v_flex().w_full().gap(px(12.));
        // A vault this build cannot unlock: the reason replaces the field, the Unlock and
        // Touch ID buttons and the hint; "Open another vault…" stays.
        let restoring = state.unlock_restore.is_some() && blocked.is_none();
        if restoring {
            // The restore flow takes the controls' place (L-47).
            controls = controls.child(self.restore_controls(state, window, cx));
        } else if let Some(blocked) = blocked {
            // Newer (NEWER_VERSION) or no longer supported older (OLDER_VERSION) file.
            controls = controls.child(
                div()
                    .w_full()
                    .text_center()
                    .debug_selector(|| "unlock-blocked".into())
                    .child(blocked.text()),
            );
        } else {
            controls = controls.child(password_field);
            // Locked for a password change on another Mac; a failed attempt's own status
            // (if it has one) goes under it, same style.
            if let Some(notice) = state.unlock_notice() {
                let key = format!("unlock-status {notice}");
                controls = controls.child(status_line(key, notice, cx));
            }
            // Locked while a key mismatch stood: where this Mac's changes went.
            if let Some(notice) = state.unlock_mismatch_notice() {
                controls = controls.child(notice_line(notice, cx));
            }
            // A failed unlock that says more than "wrong password" (L-01, I-15).
            if let Some(status) = state.unlock_status() {
                let key = format!("unlock-status {status}");
                controls = controls.child(status_line(key, status, cx));
            }
            if state.unlock_restore_offered() {
                controls = controls.child(self.restore_link(cx));
            }
        }
        if let Some(hint) = touch_hint.filter(|_| blocked.is_none() && !restoring) {
            controls = controls.child(
                div()
                    .w_full()
                    .text_xs()
                    .text_color(theme.muted_foreground)
                    .child(hint),
            );
        }
        controls = controls
            .when(blocked.is_none() && !restoring, |controls| {
                controls.child(control_row(
                    "unlock-button",
                    primary_button("unlock", "Unlock", !covered)
                        .on_click(cx.listener(|this, _, window, cx| this.submit(window, cx))),
                ))
            })
            .when(
                touch.is_ok() && blocked.is_none() && !restoring,
                |controls| {
                    controls.child(
                        div()
                            .w_full()
                            .debug_selector(|| "unlock-touch-id".into())
                            .child(
                                Button::new("touch-id")
                                    .w_full()
                                    .icon(Icon::new(IconName::FingerprintPattern))
                                    .label("Unlock with Touch ID")
                                    .disabled(covered)
                                    .clickable_when(!covered)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.state.update(cx, |s, cx| s.touch_unlock(cx));
                                    })),
                            ),
                    )
                },
            )
            .child(quiet_row(
                "unlock-switch",
                ui::quiet_link(
                    "switch",
                    "Open another vault…",
                    "Open another vault",
                    "⌘O",
                    !covered,
                    cx,
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    this.state
                        .update(cx, |s, cx| s.switch_vault(ChooseIntent::Home, cx));
                })),
            ));

        let card = ui::unlock_card(
            ui::UnlockCard {
                prefix: "unlock",
                icon: icon.into_any_element(),
                icon_size: ui::UNLOCK_ICON_SIZE,
                badge: None,
                name: name.into(),
                title: false,
                subtitle: None,
                controls,
                unlocking: match held {
                    Some((id, _)) => Some(id),
                    None => unlocking.then_some("unlocking"),
                },
                busy_label: held.map(|(_, label)| label),
            },
            cx,
        );

        ui::centered(cx).child(card)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use gpui::{AppContext as _, Focusable as _, TestAppContext, VisualTestContext};
    use gpui_component::Root;
    use vault_core::{KdfParams, SecretString, Uuid};
    use vault_sync::{NoopHooks, SyncedVault};

    use super::*;
    use crate::actions;
    use crate::state::{
        MIN_UNLOCK_HOLD, NEWER_VERSION, OLDER_VERSION, UnlockBlocked, UnlockRestoreStep,
    };

    const MS: Duration = Duration::from_millis(1);

    #[test]
    fn wheel_start_ends_at_loop_speed() {
        assert!(wheel_start_progress(0.).abs() < 1e-6);
        assert!((wheel_start_progress(1.) - 1.).abs() < 1e-6);
        assert!(wheel_start_progress(0.25) > 0.25);

        let step = 0.001;
        let end_speed = (1. - wheel_start_progress(1. - step)) / (step * WHEEL_START.as_secs_f32());
        let loop_speed = 1. / WHEEL_TURN.as_secs_f32();
        assert!((end_speed - loop_speed).abs() < 0.05);
    }

    #[test]
    fn six_spoke_sector_returns_to_the_exact_rest_frame() {
        assert_eq!(wheel_frame(0.), 0);
        assert_eq!(wheel_frame(1. / 6.), 0);
        assert_eq!(wheel_frame(1.), 0);
        assert_eq!(wheel_frame(1. / 6. - 0.001), WHEEL_FRAMES - 1);
    }

    /// Holds unlocks for the real minimum and makes every background task take `work`
    /// on the fake clock.
    fn timed(state: &Entity<AppState>, work: Duration, vcx: &mut VisualTestContext) {
        state.update(vcx, |s, _| {
            s.unlock_hold = MIN_UNLOCK_HOLD;
            s.fake_work_time = work;
        });
    }

    /// Runs ready tasks and fires timers due within `by`, ending with the clock at `by`.
    fn advance(by: Duration, vcx: &mut VisualTestContext) {
        vcx.executor().advance_clock(by);
    }

    fn unlocking(state: &Entity<AppState>, vcx: &mut VisualTestContext) -> bool {
        state.read_with(vcx, |s, _| s.busy == Some(Busy::Unlocking))
    }

    fn unlock(state: &Entity<AppState>, password: &str, vcx: &mut VisualTestContext) {
        state.update(vcx, |s, cx| {
            s.unlock(SecretString::new(password.into()), cx)
        });
    }

    /// The unlock screen on its own window, with a fresh vault opened (locked).
    fn open(
        dir: &std::path::Path,
        cx: &mut TestAppContext,
    ) -> (Entity<AppState>, Entity<UnlockScreen>, VisualTestContext) {
        open_patched(dir, |_| {}, cx)
    }

    /// [`open`] with `patch` applied to the vault file's bytes before opening.
    fn open_patched(
        dir: &std::path::Path,
        patch: impl FnOnce(&mut Vec<u8>),
        cx: &mut TestAppContext,
    ) -> (Entity<AppState>, Entity<UnlockScreen>, VisualTestContext) {
        let path = dir.join("t.vault");
        drop(
            SyncedVault::create(
                &path,
                &SecretString::new("pw".into()),
                KdfParams::for_tests(),
                Uuid::new_v4(),
                Arc::new(NoopHooks),
            )
            .unwrap(),
        );
        let file = path.join(vault_sync::VAULT_FILE_NAME);
        let mut bytes = std::fs::read(&file).unwrap();
        patch(&mut bytes);
        std::fs::write(&file, bytes).unwrap();
        let state = cx.new(|_| AppState::new(Uuid::new_v4(), Vec::new(), false));
        cx.update(|cx| {
            gpui_component::init(cx);
            actions::bind_keys(cx);
            actions::register(&state, cx);
        });
        state.update(cx, |s, cx| s.open_vault(path, cx));
        cx.run_until_parked();
        let mut screen = None;
        let window = cx.add_window(|window, cx| {
            crate::theme::apply(window, cx);
            let view = cx.new(|cx| UnlockScreen::new(state.clone(), window, cx));
            screen = Some(view.clone());
            Root::new(view, window, cx)
        });
        let mut vcx = VisualTestContext::from_window(window.into(), cx);
        let screen = screen.unwrap();
        vcx.update(|window, cx| screen.update(cx, |u, cx| u.appear(window, cx)));
        vcx.run_until_parked();
        (state, screen, vcx)
    }

    fn field_focused(screen: &Entity<UnlockScreen>, vcx: &mut VisualTestContext) -> bool {
        vcx.update(|window, cx| {
            let password = screen.read(cx).password.clone();
            password.read(cx).focus_handle(cx).is_focused(window)
        })
    }

    #[gpui::test]
    fn reduce_motion_keeps_the_icon_still(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, _, mut vcx) = open(dir.path(), cx);
        let icon = vcx.debug_bounds("unlock-icon").unwrap();
        state.update(&mut vcx, |s, cx| {
            s.set_reduce_motion(true, cx);
            s.busy = Some(Busy::Unlocking);
            cx.notify();
        });
        vcx.run_until_parked();
        assert!(vcx.debug_bounds("unlocking").is_some());
        assert!(vcx.debug_bounds("unlock-wheel-animation").is_none());
        assert!(vcx.debug_bounds("unlock-wheel-still").is_some());
        assert_eq!(vcx.debug_bounds("unlock-icon"), Some(icon));
    }

    #[gpui::test]
    fn failed_unlock_finishes_wheel_before_restoring_still_icon(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, screen, mut vcx) = open(dir.path(), cx);
        state.update(&mut vcx, |s, cx| {
            s.busy = Some(Busy::Unlocking);
            cx.notify();
        });
        vcx.run_until_parked();
        vcx.update(|_, cx| screen.read(cx).wheel_phase.set(0.4));
        state.update(&mut vcx, |s, cx| {
            s.busy = None;
            s.unlock_failures += 1;
            cx.notify();
        });
        vcx.run_until_parked();
        assert!(vcx.debug_bounds("unlock-wheel-settling").is_some());
        assert!(vcx.debug_bounds("unlock-password").is_some());
        advance(WHEEL_SETTLE, &mut vcx);
        vcx.run_until_parked();
        assert!(vcx.debug_bounds("unlock-wheel-settling").is_none());
        assert!(vcx.debug_bounds("unlock-wheel-still").is_some());
    }

    #[gpui::test]
    fn unlock_keeps_the_frame_strip_mounted(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, _, mut vcx) = open(dir.path(), cx);
        let icon = vcx.debug_bounds("unlock-icon").unwrap();
        let strip = vcx.debug_bounds("unlock-wheel-still").unwrap();
        assert_eq!(
            strip.size,
            gpui::size(px(APP_ICON_SIZE * WHEEL_FRAMES as f32), px(APP_ICON_SIZE))
        );
        assert_eq!(strip.top(), icon.top());
        assert_eq!(strip.left(), icon.left());
        state.update(&mut vcx, |s, cx| {
            s.busy = Some(Busy::Unlocking);
            cx.notify();
        });
        vcx.run_until_parked();
        assert_eq!(vcx.debug_bounds("unlock-icon"), Some(icon));
        assert!(vcx.debug_bounds("unlock-wheel-animation").is_some());
    }

    /// While a key replacement interrupted by a lock still owns the vault, the card says
    /// "Finishing key replacement…" over its hidden controls (same overlay, same size), a
    /// typed password is cleared, and no unlock or Touch ID attempt starts; afterwards the
    /// card is back with an empty field.
    #[gpui::test]
    fn finishing_key_replacement_covers_the_card(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, screen, mut vcx) = open(dir.path(), cx);
        let card = vcx.debug_bounds("unlock-card").unwrap();
        let field = vcx.debug_bounds("unlock-password").unwrap();
        let input = screen.read_with(&vcx, |s, _| s.password.clone());
        vcx.update(|w, cx| ui::focus_input(&input, w, cx));
        vcx.simulate_input("typed");
        vcx.run_until_parked();
        state.update(&mut vcx, |s, cx| {
            s.busy = Some(Busy::RotatingKey);
            cx.notify();
        });
        vcx.run_until_parked();
        assert_eq!(FINISHING_KEY, "Finishing key replacement\u{2026}");
        let overlay = vcx
            .debug_bounds("unlock-finishing-key")
            .expect("the finishing overlay");
        assert_eq!(overlay.top(), field.top(), "where the controls were");
        assert_eq!(
            vcx.debug_bounds("unlock-card"),
            Some(card),
            "card size unchanged"
        );
        assert!(
            vcx.debug_bounds("unlock-password").is_none(),
            "field hidden"
        );
        assert!(
            vcx.update(|_, cx| ui::input_is_empty(&input, cx)),
            "typed text cleared"
        );
        state.update(&mut vcx, |s, cx| {
            s.unlock(SecretString::new("pw".into()), cx);
            s.touch_unlock(cx);
            assert_eq!(s.busy, Some(Busy::RotatingKey), "no attempt started");
            assert!(s.locked);
        });
        vcx.simulate_keystrokes("enter");
        vcx.run_until_parked();
        state.update(&mut vcx, |s, cx| {
            assert_eq!(s.busy, Some(Busy::RotatingKey));
            s.busy = None;
            cx.notify();
        });
        vcx.run_until_parked();
        assert!(vcx.debug_bounds("unlock-finishing-key").is_none());
        assert!(
            vcx.debug_bounds("unlock-password").is_some(),
            "the field is back"
        );
        assert!(vcx.update(|_, cx| ui::input_is_empty(&input, cx)));
    }

    /// L-55: the lock's save running on its task leaves the card as it is for a second,
    /// then covers it with "Saving before locking…" (same overlay) until the vault is back.
    #[gpui::test]
    fn slow_lock_save_covers_the_card_after_a_second(cx: &mut TestAppContext) {
        use crate::state::SAVING_BEFORE_LOCK;
        let dir = tempfile::tempdir().unwrap();
        let (state, screen, mut vcx) = open(dir.path(), cx);
        let input = screen.read_with(&vcx, |s, _| s.password.clone());
        state.update(&mut vcx, |s, cx| {
            s.unlock(SecretString::new("pw".into()), cx)
        });
        vcx.run_until_parked();
        state.update(&mut vcx, |s, cx| {
            assert!(!s.locked);
            let vault = s.vault.as_mut().unwrap();
            let device = vault.device_id();
            vault
                .edit(|v| v.insert(vault_core::Item::new("x", device, 1), 1))
                .unwrap();
            s.lock_inline_for_tests = false;
            s.fake_work_time = Duration::from_secs(5);
            s.lock(cx);
        });
        vcx.run_until_parked();
        assert_eq!(SAVING_BEFORE_LOCK, "Saving before locking\u{2026}");
        assert!(
            vcx.debug_bounds("unlock-saving-before-lock").is_none(),
            "no flicker"
        );
        assert!(vcx.debug_bounds("unlock-password").is_some());
        // Inert for the whole save: nothing typed is taken.
        vcx.update(|w, cx| ui::focus_input(&input, w, cx));
        vcx.simulate_input("typed");
        vcx.run_until_parked();
        assert!(
            vcx.update(|_, cx| ui::input_is_empty(&input, cx)),
            "no text accepted"
        );
        vcx.executor().advance_clock(crate::state::LOCK_SAVE_QUIET);
        vcx.run_until_parked();
        assert!(vcx.debug_bounds("unlock-saving-before-lock").is_some());
        assert!(
            vcx.debug_bounds("unlock-password").is_none(),
            "field hidden"
        );
        vcx.executor().advance_clock(Duration::from_secs(5));
        vcx.run_until_parked();
        assert!(vcx.debug_bounds("unlock-saving-before-lock").is_none());
        assert!(
            vcx.debug_bounds("unlock-password").is_some(),
            "the field is back"
        );
    }

    #[gpui::test]
    fn unlocking_spins_icon_in_place_of_the_controls(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, screen, mut vcx) = open(dir.path(), cx);
        assert_eq!(state.read_with(&vcx, |s, _| s.screen), Screen::Unlock);
        assert!(vcx.debug_bounds("unlock-password").is_some());
        assert!(vcx.debug_bounds("unlocking").is_none());
        let field = vcx.debug_bounds("unlock-password").unwrap();
        let card = vcx.debug_bounds("unlock-card").unwrap();
        // The 256 px asset is drawn at 128 pt.
        let icon = vcx.debug_bounds("unlock-icon").expect("app icon");
        assert_eq!(icon.size, gpui::size(px(128.), px(128.)));
        assert!(icon.bottom() <= field.top());
        assert!(icon.top() >= card.top());
        let vault_name = vcx.debug_bounds("unlock-vault-name").unwrap();
        assert_eq!(vault_name.top() - icon.bottom(), px(10.));
        assert!(vault_name.bottom() < field.top());
        assert_eq!(field.top() - vault_name.bottom(), px(20.));

        for busy in [Busy::Unlocking, Busy::TouchUnlocking] {
            state.update(&mut vcx, |s, cx| {
                s.busy = Some(busy);
                cx.notify();
            });
            vcx.run_until_parked();
            let status = vcx
                .debug_bounds("unlocking")
                .expect("status while unlocking");
            assert!(
                vcx.debug_bounds("unlock-password").is_none(),
                "no field while unlocking"
            );
            // The overlay covers the controls, starting at the field's top edge.
            assert_eq!(status.top(), field.top());
            // Nothing jumps: the card keeps its size and place.
            assert_eq!(vcx.debug_bounds("unlock-card"), Some(card));
            assert_eq!(vcx.debug_bounds("unlock-icon"), Some(icon), "icon stays");
            let wheel = vcx
                .debug_bounds("unlock-wheel-animation")
                .expect("animated frame strip");
            assert_eq!(
                wheel.size,
                gpui::size(px(APP_ICON_SIZE * WHEEL_FRAMES as f32), px(APP_ICON_SIZE))
            );
            assert_eq!(wheel.top(), icon.top());

            // Esc does nothing while unlocking.
            vcx.simulate_keystrokes("escape");
            vcx.run_until_parked();
            state.read_with(&vcx, |s, _| {
                assert_eq!(s.busy, Some(busy));
                assert_eq!(s.screen, Screen::Unlock);
            });
            state.update(&mut vcx, |s, cx| {
                s.busy = None;
                cx.notify();
            });
            vcx.run_until_parked();
            assert!(vcx.debug_bounds("unlocking").is_none());
        }
        assert!(
            field_focused(&screen, &mut vcx),
            "re-focused after unlocking"
        );
    }

    #[gpui::test]
    fn open_another_vault_is_a_clickable_secondary_action(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, _, mut vcx) = open(dir.path(), cx);
        assert!(vcx.debug_bounds("unlock-button").is_some());
        assert!(vcx.debug_bounds("unlock-blocked").is_none());
        let switch = vcx.debug_bounds("unlock-switch").unwrap();
        vcx.simulate_click(switch.center(), gpui::Modifiers::none());
        vcx.run_until_parked();
        state.read_with(&vcx, |s, _| assert_eq!(s.screen, Screen::Choose));
    }

    /// A newer-format vault: the message replaces the field and the Unlock and Touch ID
    /// buttons; "Open another vault…" stays and still leaves.
    #[gpui::test]
    fn newer_version_replaces_the_password_field(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let newer = |b: &mut Vec<u8>| {
            b[4..6].copy_from_slice(&(vault_core::FORMAT_VERSION + 1).to_be_bytes());
        };
        let (state, _, mut vcx) = open_patched(dir.path(), newer, cx);
        assert_eq!(
            state.read_with(&vcx, |s, _| s.unlock_blocked),
            Some(UnlockBlocked::NewerVersion)
        );
        assert!(
            vcx.debug_bounds("unlock-blocked").is_some(),
            "message shown"
        );
        for gone in ["unlock-password", "unlock-button", "unlock-touch-id"] {
            assert!(vcx.debug_bounds(gone).is_none(), "{gone} hidden");
        }
        let name = vcx.debug_bounds("unlock-vault-name").unwrap();
        assert!(name.size.width > px(0.), "the vault name still shows");
        let switch = vcx.debug_bounds("unlock-switch").unwrap();
        vcx.simulate_click(switch.center(), gpui::Modifiers::none());
        vcx.run_until_parked();
        state.read_with(&vcx, |s, _| {
            assert_eq!(s.screen, Screen::Choose);
            assert!(s.unlock_blocked.is_none());
        });
    }

    /// Package 6: a file labelled with a previous format, reported while locked, blocks the
    /// card with the older text in the same place, keeping "Open another vault…".
    #[gpui::test]
    fn older_version_on_disk_while_locked_blocks_the_card(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, _, mut vcx) = open(dir.path(), cx);
        state.update(&mut vcx, |s, cx| {
            assert!(s.locked && s.unlock_blocked.is_none());
            s.handle_sync_event(
                vault_sync::SyncEvent::SaveBlocked(vault_sync::SaveBlocked::OlderVersion(4)),
                cx,
            );
            cx.notify();
        });
        vcx.run_until_parked();
        let blocked = state.read_with(&vcx, |s, _| s.unlock_blocked);
        assert_eq!(blocked, Some(UnlockBlocked::OlderVersion));
        assert_eq!(blocked.unwrap().text(), OLDER_VERSION);
        assert_ne!(OLDER_VERSION, NEWER_VERSION);
        assert!(
            vcx.debug_bounds("unlock-blocked").is_some(),
            "message shown"
        );
        for gone in ["unlock-password", "unlock-button", "unlock-touch-id"] {
            assert!(vcx.debug_bounds(gone).is_none(), "{gone} hidden");
        }
        assert!(vcx.debug_bounds("unlock-switch").is_some());
    }

    /// After the switch, opening a file labelled 4 shows the older card, as a newer label
    /// shows the newer one.
    #[gpui::test]
    fn older_version_replaces_the_password_field(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let older = |b: &mut Vec<u8>| b[4..6].copy_from_slice(&4u16.to_be_bytes());
        let (state, _, mut vcx) = open_patched(dir.path(), older, cx);
        assert_eq!(
            state.read_with(&vcx, |s, _| s.unlock_blocked),
            Some(UnlockBlocked::OlderVersion)
        );
        assert!(vcx.debug_bounds("unlock-blocked").is_some());
        for gone in ["unlock-password", "unlock-button", "unlock-touch-id"] {
            assert!(vcx.debug_bounds(gone).is_none(), "{gone} hidden");
        }
        assert!(vcx.debug_bounds("unlock-switch").is_some());
    }

    /// Bug hunt 2026-11-21 N2: a newer version's file reported while locked blocks the
    /// card the same way, keeping "Open another vault…".
    #[gpui::test]
    fn newer_version_on_disk_while_locked_blocks_the_card(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, _, mut vcx) = open(dir.path(), cx);
        assert!(vcx.debug_bounds("unlock-button").is_some());
        state.update(&mut vcx, |s, cx| {
            assert!(s.locked && s.unlock_blocked.is_none());
            s.handle_sync_event(
                vault_sync::SyncEvent::SaveBlocked(vault_sync::SaveBlocked::NewerVersion(99)),
                cx,
            );
            cx.notify();
        });
        vcx.run_until_parked();
        assert_eq!(
            state.read_with(&vcx, |s, _| s.unlock_blocked),
            Some(UnlockBlocked::NewerVersion)
        );
        assert!(
            vcx.debug_bounds("unlock-blocked").is_some(),
            "message shown"
        );
        for gone in ["unlock-password", "unlock-button", "unlock-touch-id"] {
            assert!(vcx.debug_bounds(gone).is_none(), "{gone} hidden");
        }
        assert!(vcx.debug_bounds("unlock-switch").is_some());
    }

    #[gpui::test]
    fn wrong_password_returns_to_the_focused_field(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, screen, mut vcx) = open(dir.path(), cx);
        let card = vcx.debug_bounds("unlock-card").unwrap();
        let switch = vcx.debug_bounds("unlock-switch").unwrap();
        vcx.update(|window, cx| window.blur(cx));
        state.update(&mut vcx, |s, cx| {
            s.unlock(SecretString::new("wrong".into()), cx);
            assert_eq!(s.busy, Some(Busy::Unlocking));
        });
        vcx.run_until_parked();
        state.read_with(&vcx, |s, _| {
            assert!(s.locked && s.busy.is_none());
            assert_eq!(s.unlock_failures, 1);
            assert!(s.error.is_some());
        });
        assert!(vcx.debug_bounds("unlock-password").is_some());
        assert!(vcx.debug_bounds("unlocking").is_none());
        assert_eq!(vcx.debug_bounds("unlock-card"), Some(card));
        assert_eq!(vcx.debug_bounds("unlock-switch"), Some(switch));
        assert!(vcx.debug_bounds("unlock-input-shake").is_some());
        assert!(field_focused(&screen, &mut vcx));
    }

    /// I-15 on the card: the old password after a password change elsewhere shakes and
    /// shows its status line under the field; a plain wrong password shakes with no line;
    /// a wrong password on the changed file shows the changed-costs line (L-01).
    #[gpui::test]
    fn changed_file_status_line_under_the_field(cx: &mut TestAppContext) {
        use crate::state::{FILE_CHANGED_SINCE_VERIFIED, KDF_CHANGED};
        let status = |text: &str| -> &'static str {
            Box::leak(format!("unlock-status {text}").into_boxed_str())
        };
        let try_pw = |state: &Entity<AppState>, pw: &str, vcx: &mut VisualTestContext| {
            state.update(vcx, |s, cx| s.lock(cx));
            state.update(vcx, |s, cx| s.unlock(SecretString::new(pw.into()), cx));
            vcx.run_until_parked();
        };
        let dir = tempfile::tempdir().unwrap();
        let (state, _, mut vcx) = open(dir.path(), cx);
        try_pw(&state, "pw", &mut vcx);
        assert!(!state.read_with(&vcx, |s, _| s.locked));

        try_pw(&state, "wrong", &mut vcx);
        assert!(vcx.debug_bounds("unlock-input-shake").is_some());
        assert!(
            vcx.debug_bounds(status("Wrong password. Try again."))
                .is_none()
        );
        assert!(
            vcx.debug_bounds(status(FILE_CHANGED_SINCE_VERIFIED))
                .is_none()
        );

        // Another copy changes the password and the costs.
        let path = state.read_with(&vcx, |s, _| s.vault_path.clone().unwrap());
        let (old, new) = (
            SecretString::new("pw".into()),
            SecretString::new("new".into()),
        );
        let mut other = SyncedVault::open(&path, Uuid::new_v4(), Arc::new(NoopHooks)).unwrap();
        other.unlock(&old).unwrap();
        let kdf = KdfParams {
            t_cost: 2,
            ..KdfParams::for_tests()
        };
        other
            .edit(|v| v.change_password(&old, &new, kdf, 1))
            .unwrap()
            .unwrap();
        other.save().unwrap();
        drop(other);

        try_pw(&state, "pw", &mut vcx);
        state.read_with(&vcx, |s, _| assert_eq!(s.unlock_failures, 1));
        assert!(vcx.debug_bounds("unlock-input-shake").is_some());
        let line = vcx
            .debug_bounds(status(FILE_CHANGED_SINCE_VERIFIED))
            .expect("status line");
        let field = vcx.debug_bounds("unlock-password").unwrap();
        let button = vcx.debug_bounds("unlock-button").unwrap();
        assert!(line.top() >= field.bottom() && line.bottom() <= button.top());

        try_pw(&state, "wrong", &mut vcx);
        assert!(vcx.debug_bounds(status(KDF_CHANGED)).is_some());
        assert!(
            vcx.debug_bounds(status(FILE_CHANGED_SINCE_VERIFIED))
                .is_none()
        );
    }

    /// Owner decision 2026-12-04: locked for a password change on another Mac, the card
    /// says so under the field; a failed attempt's own line goes under it, both above
    /// Unlock; no Touch ID button.
    #[gpui::test]
    fn password_changed_elsewhere_notice_over_the_status_line(cx: &mut TestAppContext) {
        use crate::state::KDF_CHANGED;
        use vault_sync::SyncEvent;
        let leak = |text: &str| -> &'static str {
            Box::leak(format!("unlock-status {text}").into_boxed_str())
        };
        let notice = leak(crate::state::PASSWORD_CHANGED_ELSEWHERE);
        let dir = tempfile::tempdir().unwrap();
        let (state, _, mut vcx) = open(dir.path(), cx);
        state.update(&mut vcx, |s, cx| {
            s.unlock(SecretString::new("pw".into()), cx)
        });
        vcx.run_until_parked();
        // Another copy changes the password and the costs.
        let path = state.read_with(&vcx, |s, _| s.vault_path.clone().unwrap());
        let (old, new) = (
            SecretString::new("pw".into()),
            SecretString::new("new".into()),
        );
        let mut other = SyncedVault::open(&path, Uuid::new_v4(), Arc::new(NoopHooks)).unwrap();
        other.unlock(&old).unwrap();
        let kdf = KdfParams {
            t_cost: 2,
            ..KdfParams::for_tests()
        };
        other
            .edit(|v| v.change_password(&old, &new, kdf, 1))
            .unwrap()
            .unwrap();
        other.save().unwrap();
        drop(other);
        state.update(&mut vcx, |s, cx| {
            s.handle_sync_event(SyncEvent::PasswordChangedElsewhere, cx)
        });
        vcx.run_until_parked();
        let field = vcx.debug_bounds("unlock-password").unwrap();
        let line = vcx.debug_bounds(notice).expect("notice");
        assert!(line.top() >= field.bottom());
        assert!(vcx.debug_bounds("unlock-touch-id").is_none());

        state.update(&mut vcx, |s, cx| {
            s.unlock(SecretString::new("wrong".into()), cx)
        });
        vcx.run_until_parked();
        let line = vcx
            .debug_bounds(notice)
            .expect("kept after a wrong password");
        let status = vcx.debug_bounds(leak(KDF_CHANGED)).expect("its own line");
        let button = vcx.debug_bounds("unlock-button").unwrap();
        assert!(line.bottom() <= status.top() && status.bottom() <= button.top());

        state.update(&mut vcx, |s, cx| {
            s.unlock(SecretString::new("new".into()), cx)
        });
        vcx.run_until_parked();
        assert!(!state.read_with(&vcx, |s, _| s.locked));
        assert!(state.read_with(&vcx, |s, _| s.unlock_notice().is_none()));
    }

    /// I-27 until `MIN_FORMAT_VERSION = 5`: a file below the current format showed the
    /// upgrade line ("Enter your master password once to upgrade this vault.") under the
    /// field in the muted colour, and no Touch ID. Package 7b: a file labelled 3 is in a
    /// previous format nothing reads; the upgrade line is gone for good (no line under the
    /// field), Touch ID is still not offered, and once vault-sync's locked watcher reports
    /// it the card shows the older-version text in place of the controls, with nothing about
    /// an integrity check. The muted line itself is kept for the other notices.
    #[gpui::test]
    fn old_format_label_shows_no_upgrade_line_and_no_touch_id(cx: &mut TestAppContext) {
        use crate::biometric::fake::FakeBiometrics;
        let dir = tempfile::tempdir().unwrap();
        let (state, _, mut vcx) = open(dir.path(), cx);
        let bio = FakeBiometrics::new();
        state.update(&mut vcx, |s, cx| {
            s.set_biometrics(bio.clone());
            s.unlock(SecretString::new("pw".into()), cx);
        });
        vcx.run_until_parked();
        state.update(&mut vcx, |s, cx| s.enable_touch_id(cx));
        vcx.run_until_parked();
        state.update(&mut vcx, |s, cx| s.lock(cx));
        vcx.run_until_parked();
        assert!(
            vcx.debug_bounds("unlock-touch-id").is_some(),
            "Touch ID set up and offered"
        );
        let file = state.read_with(&vcx, |s, _| {
            s.vault_path
                .clone()
                .unwrap()
                .join(vault_sync::VAULT_FILE_NAME)
        });
        let mut bytes = std::fs::read(&file).unwrap();
        bytes[4..6].copy_from_slice(&3u16.to_be_bytes());
        std::fs::write(&file, &bytes).unwrap();
        state.update(&mut vcx, |s, cx| {
            s.handle_sync_event(vault_sync::SyncEvent::ChangedWhileLocked, cx);
            cx.notify();
        });
        vcx.run_until_parked();
        let upgrade = "Enter your master password once to upgrade this vault.";
        let key: &'static str = Box::leak(format!("unlock-notice {upgrade}").into());
        assert!(vcx.debug_bounds(key).is_none(), "no upgrade line");
        assert!(vcx.debug_bounds("unlock-touch-id").is_none(), "no button");
        assert_eq!(
            state.read_with(&vcx, |s, _| s.touch_policy()),
            Err(TouchDenied::NotEnrolled),
            "no hint"
        );

        // vault-sync's locked watcher reports the label: the older card.
        state.update(&mut vcx, |s, cx| {
            s.handle_sync_event(
                vault_sync::SyncEvent::SaveBlocked(vault_sync::SaveBlocked::OlderVersion(3)),
                cx,
            );
            cx.notify();
        });
        vcx.run_until_parked();
        state.read_with(&vcx, |s, _| {
            assert_eq!(s.unlock_blocked, Some(UnlockBlocked::OlderVersion));
            assert!(s.error.is_none(), "{:?}", s.error);
            let text = s.unlock_blocked.unwrap().text();
            assert_eq!(text, OLDER_VERSION);
            assert!(!text.contains("integrity") && !text.contains("upgrade"));
        });
        assert!(vcx.debug_bounds("unlock-blocked").is_some());
        for gone in ["unlock-password", "unlock-button", "unlock-touch-id", key] {
            assert!(vcx.debug_bounds(gone).is_none(), "{gone} hidden");
        }
        assert_eq!(std::fs::read(&file).unwrap(), bytes, "nothing written");
        // The muted line is still the one other notices use.
        vcx.update(|_, cx| {
            let mut el = notice_line(upgrade, cx);
            let style = gpui::Styled::style(&mut el);
            assert_eq!(style.text.color, Some(cx.theme().muted_foreground));
        });
    }

    #[gpui::test]
    fn lock_does_not_replay_the_shake(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, _, mut vcx) = open(dir.path(), cx);
        assert!(vcx.debug_bounds("unlock-input-shake").is_none());

        // Wrong password: shake.
        state.update(&mut vcx, |s, cx| {
            s.unlock(SecretString::new("bad".into()), cx)
        });
        vcx.run_until_parked();
        assert!(
            vcx.debug_bounds("unlock-input-shake").is_some(),
            "wrong password shakes"
        );

        // ⌘L / idle / sidebar Lock after a failure: the next unlock screen starts still.
        state.update(&mut vcx, |s, cx| s.lock(cx));
        vcx.run_until_parked();
        state.read_with(&vcx, |s, _| assert_eq!(s.unlock_failures, 0));
        assert!(
            vcx.debug_bounds("unlock-input-shake").is_none(),
            "no shake after lock"
        );

        // Fail, unlock, lock: the old failure does not shake the new unlock screen.
        state.update(&mut vcx, |s, cx| {
            s.unlock(SecretString::new("bad".into()), cx)
        });
        vcx.run_until_parked();
        assert!(vcx.debug_bounds("unlock-input-shake").is_some());
        state.update(&mut vcx, |s, cx| {
            s.unlock(SecretString::new("pw".into()), cx)
        });
        vcx.run_until_parked();
        state.read_with(&vcx, |s, _| assert_eq!(s.screen, Screen::Main));
        state.update(&mut vcx, |s, cx| s.lock(cx));
        vcx.run_until_parked();
        state.read_with(&vcx, |s, _| assert_eq!(s.screen, Screen::Unlock));
        assert!(
            vcx.debug_bounds("unlock-input-shake").is_none(),
            "no shake after lock"
        );
        assert!(vcx.debug_bounds("unlock-card").is_some());

        // A wrong password still shakes afterwards.
        state.update(&mut vcx, |s, cx| {
            s.unlock(SecretString::new("bad".into()), cx)
        });
        vcx.run_until_parked();
        assert!(vcx.debug_bounds("unlock-input-shake").is_some());
    }

    fn finishing(state: &Entity<AppState>, vcx: &mut VisualTestContext) -> bool {
        state.read_with(vcx, |s, _| s.unlock_finish.is_some())
    }

    fn screen(state: &Entity<AppState>, vcx: &mut VisualTestContext) -> Screen {
        state.read_with(vcx, |s, _| s.screen)
    }

    #[gpui::test]
    fn fast_unlock_finishes_at_the_minimum(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, _, mut vcx) = open(dir.path(), cx);
        // A password unlock at 50 ms, a Touch ID-like one at 150 ms: 500 ms in total.
        for work in [50 * MS, 150 * MS] {
            timed(&state, work, &mut vcx);
            unlock(&state, "pw", &mut vcx);
            advance(work, &mut vcx);
            assert!(finishing(&state, &mut vcx), "finish starts with the result");
            // The finish ends at 350 ms; the main screen then replaces it and fades in.
            advance(350 * MS - work - MS, &mut vcx);
            assert!(unlocking(&state, &mut vcx), "held at 349 ms");
            assert!(state.read_with(&vcx, |s, _| s.locked), "result waits");
            assert!(vcx.debug_bounds("unlocking").is_some());
            advance(MS, &mut vcx);
            state.read_with(&vcx, |s, _| {
                assert_eq!(s.screen, Screen::Main, "switched at 350 ms");
                assert!(!s.locked && s.busy.is_none() && s.unlock_finish.is_none());
            });
            state.update(&mut vcx, |s, cx| s.lock(cx));
            vcx.run_until_parked();
        }
    }

    #[gpui::test]
    fn slow_unlock_gets_the_shortest_finish(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, _, mut vcx) = open(dir.path(), cx);
        timed(&state, 550 * MS, &mut vcx);
        unlock(&state, "pw", &mut vcx);
        advance(550 * MS - MS, &mut vcx);
        assert!(!finishing(&state, &mut vcx), "still decrypting at 549 ms");
        advance(MS, &mut vcx);
        assert!(finishing(&state, &mut vcx), "finish starts at 550 ms");
        // The whole 200 ms finish plays on the unlock screen first.
        advance(200 * MS - MS, &mut vcx);
        assert_eq!(screen(&state, &mut vcx), Screen::Unlock);
        advance(MS, &mut vcx);
        assert_eq!(screen(&state, &mut vcx), Screen::Main, "switched at 750 ms");
        assert!(!finishing(&state, &mut vcx), "the finish is over");
    }

    #[test]
    fn finish_lands_exactly_on_the_rest_frame() {
        let speeds = [wheel_speed(Duration::ZERO), wheel_speed(Duration::MAX)];
        for (d, speed) in [200, 350, 450, 500]
            .map(|ms| ms * MS)
            .iter()
            .zip(speeds.iter().cycle())
        {
            let (d, speed) = (*d, *speed);
            for from in [0., 0.01, 0.1, 1. / 6., 0.5, 0.99] {
                assert!((finish_phase(from, speed, d, 0.) - from).abs() < 1e-6);
                let mut last = from;
                for i in 1..70 {
                    let p = finish_phase(from, speed, d, i as f32 / 100.);
                    assert!(p >= last - 1e-6, "never turns back");
                    last = p;
                }
                assert!(last - from >= 1. / 6. - 0.01, "at least one sector");
                assert_eq!(wheel_frame(finish_phase(from, speed, d, FINISH_STOP)), 0);
                assert_eq!(wheel_frame(finish_phase(from, speed, d, 1.)), 0);
            }
        }
        // Flashes with the success, concurrently with the wheel stop.
        assert_eq!(keyhole_opacity(0.), 0.);
        assert!(keyhole_opacity(0.1) >= 0.5);
        assert_eq!(keyhole_opacity(KEYHOLE_FULL), 1.);
        assert_eq!(keyhole_opacity(KEYHOLE_FADE), 1.);
        assert!(keyhole_opacity(0.9) > 0.);
        assert_eq!(keyhole_opacity(1.), 0.);
    }

    #[test]
    fn finish_starts_at_the_incoming_speed_then_beats() {
        let loop_speed = 1. / WHEEL_TURN.as_secs_f32();
        assert!(wheel_speed(100 * MS) > 3. * loop_speed, "fast start");
        for spun in [100 * MS, 2000 * MS] {
            let (speed, d, from) = (wheel_speed(spun), 450 * MS, 0.3);
            let at = |t: f32| finish_phase(from, speed, d, t);
            let h = 1e-4;
            let slope = (at(h) - from) / (h * d.as_secs_f32());
            assert!((slope - speed).abs() < 0.02 * speed, "{slope} vs {speed}");
            let beat = (at(0.1 + h) - at(0.1)) / (h * d.as_secs_f32());
            assert!(beat > speed, "accelerates before braking");
        }
    }

    #[gpui::test]
    fn finish_stops_the_wheel_and_flares_the_keyhole(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, screen, mut vcx) = open(dir.path(), cx);
        let card = vcx.debug_bounds("unlock-card").unwrap();
        let icon = vcx.debug_bounds("unlock-icon").unwrap();
        // The overlay is mounted from the first frame, invisible, at its crop box.
        let keyhole = vcx.debug_bounds("unlock-keyhole").expect("keyhole mounted");
        assert_eq!(keyhole.origin.x - icon.origin.x, px(KEYHOLE_ORIGIN.0));
        assert_eq!(keyhole.origin.y - icon.origin.y, px(KEYHOLE_ORIGIN.1));
        assert_eq!(
            keyhole.size,
            gpui::size(px(KEYHOLE_SIZE.0), px(KEYHOLE_SIZE.1))
        );
        timed(&state, 50 * MS, &mut vcx);
        unlock(&state, "pw", &mut vcx);
        vcx.run_until_parked();
        vcx.update(|_, cx| screen.read(cx).wheel_phase.set(0.1));
        advance(50 * MS, &mut vcx);
        vcx.run_until_parked();
        let from = vcx.update(|_, cx| screen.read(cx).finish.map(|(_, from, _)| from));
        assert_eq!(from, Some(0.1), "starts from where the wheel was");
        assert!(vcx.debug_bounds("unlock-wheel-finish").is_some());
        assert!(vcx.debug_bounds("unlock-keyhole-flare").is_some());
        assert!(vcx.debug_bounds("unlock-keyhole").is_none());
        assert!(vcx.debug_bounds("unlocking").is_some());
        assert_eq!(
            vcx.debug_bounds("unlock-card"),
            Some(card),
            "card keeps its size"
        );
        // Esc does nothing while finishing.
        vcx.simulate_keystrokes("escape");
        vcx.run_until_parked();
        assert!(unlocking(&state, &mut vcx) && finishing(&state, &mut vcx));
        advance(450 * MS, &mut vcx);
        assert!(!finishing(&state, &mut vcx));
        assert!(vcx.debug_bounds("unlock-keyhole-flare").is_none());
        assert!(vcx.debug_bounds("unlock-keyhole").is_some());
    }

    #[gpui::test]
    fn reduce_motion_unlocks_without_a_finish(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, _, mut vcx) = open(dir.path(), cx);
        state.update(&mut vcx, |s, cx| s.set_reduce_motion(true, cx));
        timed(&state, 50 * MS, &mut vcx);
        unlock(&state, "pw", &mut vcx);
        advance(MIN_UNLOCK_HOLD - MS, &mut vcx);
        assert!(unlocking(&state, &mut vcx), "held at 499 ms");
        assert!(!finishing(&state, &mut vcx));
        assert!(vcx.debug_bounds("unlock-wheel-finish").is_none());
        assert!(vcx.debug_bounds("unlock-wheel-still").is_some());
        advance(MS, &mut vcx);
        state.read_with(&vcx, |s, _| {
            assert_eq!(s.screen, Screen::Main, "shown at 500 ms");
            assert!(!s.locked && s.busy.is_none() && s.unlock_finish.is_none());
        });
    }

    #[gpui::test]
    fn lock_or_switch_during_the_finish_wins(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, _, mut vcx) = open(dir.path(), cx);
        timed(&state, 50 * MS, &mut vcx);
        // Before the switch to the main screen.
        unlock(&state, "pw", &mut vcx);
        advance(100 * MS, &mut vcx);
        assert!(finishing(&state, &mut vcx));
        state.update(&mut vcx, |s, cx| s.lock(cx));
        assert!(!finishing(&state, &mut vcx), "finish dropped at once");
        advance(MIN_UNLOCK_HOLD, &mut vcx);
        state.read_with(&vcx, |s, _| {
            assert!(s.locked && s.busy.is_none());
            assert_eq!(s.screen, Screen::Unlock);
        });

        // A vault switch during the finish.
        state.update(&mut vcx, |s, cx| s.lock(cx));
        unlock(&state, "pw", &mut vcx);
        advance(100 * MS, &mut vcx);
        state.update(&mut vcx, |s, cx| s.switch_vault(ChooseIntent::Home, cx));
        advance(MIN_UNLOCK_HOLD, &mut vcx);
        state.read_with(&vcx, |s, _| {
            assert!(s.locked && s.vault.is_none() && s.unlock_finish.is_none());
            assert_eq!(s.screen, Screen::Choose);
        });
    }

    #[gpui::test]
    fn failed_unlock_holds_too(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, _, mut vcx) = open(dir.path(), cx);
        timed(&state, 50 * MS, &mut vcx);
        unlock(&state, "bad", &mut vcx);
        advance(MIN_UNLOCK_HOLD - MS, &mut vcx);
        assert!(unlocking(&state, &mut vcx));
        state.read_with(&vcx, |s, _| {
            assert!(s.error.is_none() && s.unlock_failures == 0);
        });
        assert!(
            vcx.debug_bounds("unlock-input-shake").is_none(),
            "no early shake"
        );
        advance(MS, &mut vcx);
        state.read_with(&vcx, |s, _| {
            assert!(s.busy.is_none() && s.error.is_some());
            assert_eq!(s.unlock_failures, 1);
        });
        assert!(vcx.debug_bounds("unlock-input-shake").is_some());

        // A slow failure shows the moment it is known.
        timed(&state, 800 * MS, &mut vcx);
        unlock(&state, "bad", &mut vcx);
        advance(800 * MS - MS, &mut vcx);
        assert!(unlocking(&state, &mut vcx));
        advance(MS, &mut vcx);
        state.read_with(&vcx, |s, _| {
            assert!(s.busy.is_none());
            assert_eq!(s.unlock_failures, 2);
        });
    }

    #[gpui::test]
    fn lock_or_switch_during_the_hold_discards_the_result(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, _, mut vcx) = open(dir.path(), cx);
        timed(&state, 50 * MS, &mut vcx);
        unlock(&state, "pw", &mut vcx);
        advance(100 * MS, &mut vcx);
        assert!(unlocking(&state, &mut vcx), "decrypted, holding");
        state.update(&mut vcx, |s, cx| s.lock(cx));
        advance(MIN_UNLOCK_HOLD, &mut vcx);
        state.read_with(&vcx, |s, _| {
            assert!(s.locked && s.busy.is_none());
            assert_eq!(s.screen, Screen::Unlock);
            assert!(s.vault.as_ref().is_some_and(|v| v.vault().is_none()));
        });

        unlock(&state, "pw", &mut vcx);
        advance(100 * MS, &mut vcx);
        assert!(unlocking(&state, &mut vcx));
        state.update(&mut vcx, |s, cx| s.switch_vault(ChooseIntent::Home, cx));
        advance(MIN_UNLOCK_HOLD, &mut vcx);
        state.read_with(&vcx, |s, _| {
            assert!(s.locked && s.vault.is_none());
            assert_eq!(s.screen, Screen::Choose);
        });
    }

    /// The vault of [`open`] unlocked once, then locked: the unlock took this Mac's first
    /// snapshot of it (03 §4 "First snapshot at unlock"), so this Mac has one backup, and
    /// the restore flow lists it.
    fn with_backup(state: &Entity<AppState>, vcx: &mut VisualTestContext) {
        state.update(vcx, |s, cx| s.unlock(SecretString::new("pw".into()), cx));
        vcx.run_until_parked();
        state.update(vcx, |s, cx| {
            assert!(!s.locked);
            s.refresh_backups();
            assert_eq!(s.sync.backups.len(), 1, "the unlock's first snapshot");
            s.lock(cx);
        });
        vcx.run_until_parked();
    }

    fn wrong_password(state: &Entity<AppState>, vcx: &mut VisualTestContext) {
        state.update(vcx, |s, cx| s.unlock(SecretString::new("wrong".into()), cx));
        vcx.run_until_parked();
    }

    fn shown(key: &str, vcx: &mut VisualTestContext) -> bool {
        vcx.debug_bounds(Box::leak(key.to_owned().into_boxed_str()))
            .is_some()
    }

    /// L-47: the link shows only after a failed password attempt with a backup on this
    /// Mac, not while a task runs, and goes with a successful unlock.
    #[gpui::test]
    fn restore_link_follows_failed_attempts_and_backups(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, _, mut vcx) = open(dir.path(), cx);
        // No backup yet: a wrong password offers nothing.
        wrong_password(&state, &mut vcx);
        assert!(!shown("unlock-restore-link", &mut vcx), "no backups");
        with_backup(&state, &mut vcx);
        assert!(
            !shown("unlock-restore-link", &mut vcx),
            "before a failed attempt"
        );
        wrong_password(&state, &mut vcx);
        assert!(shown("unlock-restore-link", &mut vcx), "after it");
        // Under the card's password field, above Unlock.
        let link = vcx.debug_bounds("unlock-restore-link").unwrap();
        assert!(link.top() > vcx.debug_bounds("unlock-password").unwrap().bottom());
        assert!(link.bottom() < vcx.debug_bounds("unlock-button").unwrap().top());
        state.update(&mut vcx, |s, cx| {
            s.busy = Some(Busy::Unlocking);
            cx.notify();
        });
        vcx.run_until_parked();
        assert!(
            !shown("unlock-restore-link", &mut vcx),
            "not while a task runs"
        );
        state.update(&mut vcx, |s, cx| {
            s.busy = None;
            cx.notify();
        });
        state.update(&mut vcx, |s, cx| {
            s.unlock(SecretString::new("pw".into()), cx)
        });
        vcx.run_until_parked();
        state.update(&mut vcx, |s, cx| s.lock(cx));
        vcx.run_until_parked();
        assert!(
            !shown("unlock-restore-link", &mut vcx),
            "gone after an unlock"
        );
    }

    /// The flow end to end in the card: the list (shared row line, no Open or Delete),
    /// the backup's password (tried as an unlock first; the file's password was changed
    /// on another Mac, so it does not open it), the guarded confirm, then the restore.
    #[gpui::test]
    fn restore_flow_in_the_card(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, screen, mut vcx) = open(dir.path(), cx);
        with_backup(&state, &mut vcx);
        let path = state.read_with(&vcx, |s, _| s.vault_path.clone().unwrap());
        let mut other = SyncedVault::open(&path, Uuid::new_v4(), Arc::new(NoopHooks)).unwrap();
        other.unlock(&SecretString::new("pw".into())).unwrap();
        other
            .edit(|v| {
                v.change_password(
                    &SecretString::new("pw".into()),
                    &SecretString::new("new".into()),
                    KdfParams::for_tests(),
                    crate::text::now_millis(),
                )
            })
            .unwrap()
            .unwrap();
        other.save().unwrap();
        drop(other);
        wrong_password(&state, &mut vcx);
        let icon = vcx.debug_bounds("unlock-icon").unwrap();
        let link = vcx.debug_bounds("unlock-restore-link").unwrap();
        vcx.simulate_click(link.center(), gpui::Modifiers::none());
        vcx.run_until_parked();
        assert!(shown("unlock-restore-text choose", &mut vcx));
        assert!(shown("unlock-restore-row 0: ", &mut vcx));
        for gone in ["unlock-password", "unlock-button", "unlock-restore-link"] {
            assert!(!shown(gone, &mut vcx), "{gone} replaced by the flow");
        }
        assert!(shown("unlock-switch", &mut vcx));
        assert_eq!(
            vcx.debug_bounds("unlock-icon").map(|b| b.size),
            Some(icon.size)
        );
        let row = vcx.debug_bounds("unlock-restore-row 0: ").unwrap();
        vcx.simulate_click(row.center(), gpui::Modifiers::none());
        vcx.run_until_parked();
        assert!(shown("unlock-restore-text password", &mut vcx));
        let focused = vcx.update(|window, cx| {
            let field = screen.read(cx).restore_password.clone();
            field.read(cx).focus_handle(cx).is_focused(window)
        });
        assert!(focused, "the backup's password field takes focus");
        state.update(&mut vcx, |s, _| {
            s.confirm_guard = crate::state::CONFIRM_GUARD
        });
        vcx.simulate_input("pw");
        vcx.simulate_keystrokes("enter");
        vcx.run_until_parked();
        assert!(shown("unlock-restore-text confirm", &mut vcx));
        ui::check_guarded_confirm("unlock-restore-confirm", &mut vcx, |vcx| {
            state.read_with(vcx, |s, _| {
                s.toast
                    .as_ref()
                    .is_some_and(|t| t.message.as_ref() == crate::state::RESTORE_REPLACED)
            })
        });
        state.read_with(&vcx, |s, _| {
            assert!(s.unlock_restore.is_none() && s.locked);
        });
        assert!(shown("unlock-password", &mut vcx), "the card's field again");
    }

    /// Owner report 2026-12-05: the flow's controls are the card's. The backup password
    /// field paints exactly what the card's field paints (size, radius, border, fill,
    /// focus ring; no reveal toggle, since both come from `password_field`), Restore is
    /// Unlock's size and fill, and Cancel is a quiet link of the card's height.
    #[gpui::test]
    fn restore_controls_look_like_the_cards(cx: &mut TestAppContext) {
        /// The selector's bounds and the quads painted inside them, relative to them.
        fn drawn(key: &'static str, vcx: &mut VisualTestContext) -> (Bounds, Vec<String>) {
            let area = vcx.debug_bounds(key).expect(key);
            let quads = vcx.update(|window, _| {
                let scaled = area.scale(window.scale_factor());
                let mut quads: Vec<String> = window
                    .painted_quads()
                    .into_iter()
                    .filter(|q| scaled.intersect(&q.bounds) == q.bounds)
                    .map(|q| {
                        let at = q.bounds.origin - scaled.origin;
                        format!(
                            "{:?} {:?} {:?} {:?} {:?} {:?}",
                            at,
                            q.bounds.size,
                            q.background,
                            q.border_color,
                            q.corner_radii,
                            q.border_widths
                        )
                    })
                    .collect();
                quads.sort();
                quads
            });
            (area, quads)
        }
        type Bounds = gpui::Bounds<gpui::Pixels>;

        let dir = tempfile::tempdir().unwrap();
        let (state, screen, mut vcx) = open(dir.path(), cx);
        // Still fields: the card's field would be mid-shake after the wrong password.
        state.update(&mut vcx, |s, cx| s.set_reduce_motion(true, cx));
        with_backup(&state, &mut vcx);
        wrong_password(&state, &mut vcx);
        assert!(field_focused(&screen, &mut vcx));
        let (field, field_quads) = drawn("unlock-password", &mut vcx);
        let (unlock, unlock_quads) = drawn("unlock-button", &mut vcx);
        assert!(!field_quads.is_empty() && !unlock_quads.is_empty());
        let link = vcx.debug_bounds("unlock-restore-link").unwrap();
        let switch = vcx.debug_bounds("unlock-switch").unwrap();
        assert_eq!(link.size.height, switch.size.height, "the link is quiet");
        state.update(&mut vcx, |s, cx| {
            s.open_unlock_restore(cx);
            let backup = s.unlock_restore_backups()[0].path.clone();
            s.choose_unlock_restore_backup(&backup, cx);
        });
        vcx.run_until_parked();
        let focused = vcx.update(|window, cx| {
            let field = screen.read(cx).restore_password.clone();
            field.read(cx).focus_handle(cx).is_focused(window)
        });
        assert!(focused);
        let (restore_field, restore_field_quads) = drawn("unlock-restore-password", &mut vcx);
        assert_eq!(restore_field.size, field.size);
        assert_eq!(restore_field.left(), field.left());
        assert_eq!(
            restore_field_quads, field_quads,
            "the same field, painted alike"
        );
        let (restore, restore_quads) = drawn("unlock-restore-submit", &mut vcx);
        assert_eq!(restore.size, unlock.size);
        assert_eq!(restore_quads, unlock_quads, "Restore is drawn as Unlock");
        let cancel = vcx.debug_bounds("unlock-restore-cancel").unwrap();
        assert_eq!(cancel.size.height, switch.size.height, "Cancel is quiet");
        // The card's order: field, then the primary button, then the quiet links.
        assert!(restore_field.bottom() < restore.top() && restore.bottom() < cancel.top());
        let centred = |key: &'static str, vcx: &mut VisualTestContext| {
            let link = vcx.debug_bounds(key).expect(key);
            (link.center().x - field.center().x).abs() <= px(0.5)
        };
        assert!(
            centred("unlock-restore-cancel-link", &mut vcx),
            "Cancel centred"
        );
        // The confirm: "Replace with backup" is as wide and tall as Unlock, Cancel below
        // it, centred.
        state.update(&mut vcx, |s, cx| {
            let flow = s.unlock_restore.as_mut().unwrap();
            let UnlockRestoreStep::Password { backup } = &flow.step else {
                panic!("password step");
            };
            flow.step = UnlockRestoreStep::Confirm {
                backup: backup.clone(),
                password: SecretString::new("x".into()),
            };
            cx.notify();
        });
        vcx.run_until_parked();
        let confirm = vcx.debug_bounds("unlock-restore-confirm").unwrap();
        assert_eq!(
            confirm.size, unlock.size,
            "Replace with backup sized as Unlock"
        );
        assert_eq!(confirm.left(), unlock.left());
        let cancel = vcx.debug_bounds("unlock-restore-cancel").unwrap();
        assert_eq!(cancel.size.height, switch.size.height);
        assert!(confirm.bottom() < cancel.top());
        assert!(
            centred("unlock-restore-cancel-link", &mut vcx),
            "Cancel centred"
        );
    }

    /// The vault of [`open`] with two backups on this Mac, locked, after a wrong password
    /// (the restore link is offered).
    fn with_two_backups(state: &Entity<AppState>, vcx: &mut VisualTestContext) {
        with_backup(state, vcx);
        state.update(vcx, |s, cx| s.unlock(SecretString::new("pw".into()), cx));
        vcx.run_until_parked();
        state.update(vcx, |s, cx| {
            s.backup_now(cx);
            assert_eq!(s.sync.backups.len(), 2, "two backups");
            s.lock(cx);
        });
        vcx.run_until_parked();
        wrong_password(state, vcx);
    }

    fn list_selected(screen: &Entity<UnlockScreen>, vcx: &mut VisualTestContext) -> usize {
        vcx.update(|_, cx| screen.read(cx).restore_selected)
    }

    fn list_focused(screen: &Entity<UnlockScreen>, vcx: &mut VisualTestContext) -> bool {
        vcx.update(|window, cx| screen.read(cx).restore_list_focus.is_focused(window))
    }

    /// 05 §6 for the backup list: one Tab stop focused as the list opens with the first
    /// row selected (in the focused fill), ↓/↑ stop at the ends, nothing reacts while a
    /// task runs, Tab goes on to Cancel and back, Enter chooses the selected backup.
    #[gpui::test]
    fn restore_list_by_keyboard(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, screen, mut vcx) = open(dir.path(), cx);
        with_two_backups(&state, &mut vcx);
        let link = vcx.debug_bounds("unlock-restore-link").unwrap();
        vcx.simulate_click(link.center(), gpui::Modifiers::none());
        vcx.run_until_parked();
        assert!(list_focused(&screen, &mut vcx), "the list takes focus");
        assert_eq!(list_selected(&screen, &mut vcx), 0);
        let primary = vcx.update(|_, cx| cx.theme().primary);
        let filled = |ix: usize, vcx: &mut VisualTestContext| {
            let key: &'static str = Box::leak(format!("unlock-restore-row {ix}: ").into());
            let row = vcx.debug_bounds(key).expect(key);
            vcx.update(|window, _| {
                let row = row.scale(window.scale_factor());
                window.painted_quads().into_iter().any(|q| {
                    row.intersect(&q.bounds) == q.bounds && q.background.as_solid() == Some(primary)
                })
            })
        };
        assert!(
            filled(0, &mut vcx) && !filled(1, &mut vcx),
            "focused selection fill"
        );
        let keys = |k: &str, vcx: &mut VisualTestContext| {
            vcx.simulate_keystrokes(k);
            vcx.run_until_parked();
        };
        keys("up", &mut vcx);
        assert_eq!(list_selected(&screen, &mut vcx), 0, "stops at the top");
        keys("down", &mut vcx);
        assert_eq!(list_selected(&screen, &mut vcx), 1);
        keys("down", &mut vcx);
        assert_eq!(list_selected(&screen, &mut vcx), 1, "stops at the bottom");
        assert!(filled(1, &mut vcx) && !filled(0, &mut vcx));
        // A task holds the vault: no key moves or chooses.
        state.update(&mut vcx, |s, cx| {
            s.busy = Some(Busy::Restoring);
            cx.notify();
        });
        vcx.run_until_parked();
        keys("up", &mut vcx);
        keys("enter", &mut vcx);
        assert_eq!(list_selected(&screen, &mut vcx), 1, "inert while busy");
        let still = state.read_with(&vcx, |s, _| restore::seen(s) == restore::Seen::List);
        assert!(still, "Enter chose nothing while busy");
        state.update(&mut vcx, |s, cx| {
            s.busy = None;
            cx.notify();
        });
        vcx.run_until_parked();
        // Tab: the list, then Cancel, then on ("Open another vault…"); Shift-Tab back.
        keys("tab", &mut vcx);
        let on_cancel =
            vcx.update(|window, cx| screen.read(cx).restore_cancel_focus.is_focused(window));
        assert!(on_cancel, "Tab goes on to Cancel");
        keys("tab", &mut vcx);
        let past = vcx.update(|window, cx| {
            let v = screen.read(cx);
            !v.restore_cancel_focus.is_focused(window) && !v.restore_list_focus.is_focused(window)
        });
        assert!(past, "then past Cancel");
        keys("shift-tab", &mut vcx);
        keys("shift-tab", &mut vcx);
        assert!(
            list_focused(&screen, &mut vcx),
            "Shift-Tab back to the list"
        );
        // Enter chooses the selected (second) backup, as a click would.
        let second = state.read_with(&vcx, |s, _| s.unlock_restore_backups()[1].path.clone());
        keys("enter", &mut vcx);
        let chosen = state.read_with(&vcx, |s, _| {
            match &s.unlock_restore.as_ref().unwrap().step {
                UnlockRestoreStep::Password { backup } => Some(backup.clone()),
                _ => None,
            }
        });
        assert_eq!(chosen, Some(second));
        let focused = vcx.update(|window, cx| {
            let field = screen.read(cx).restore_password.clone();
            field.read(cx).focus_handle(cx).is_focused(window)
        });
        assert!(focused, "the password field takes focus");
    }

    /// Owner eye check 2026-12-05: the backup rows fit the card at the app's own rem (16
    /// times the text size step; these tests otherwise run at the toolkit's 13): every row
    /// inside the list, the sizes on one right edge inside the row's padding, dates (short
    /// form, option C: "Times in UTC" said once under the heading) and sizes never
    /// squeezed. At Default the tag shows whole; at Large and Larger it is readable (its
    /// first four characters and the ellipsis) or not drawn, never a sliver.
    #[gpui::test]
    fn restore_rows_fit_the_card(cx: &mut TestAppContext) {
        use crate::state::TextSize;
        for scale in [1.0, TextSize::Large.scale(), TextSize::Larger.scale()] {
            let dir = tempfile::tempdir().unwrap();
            let (state, _, mut vcx) = open(dir.path(), cx);
            with_backup(&state, &mut vcx);
            // An "Unsaved edits" copy of the snapshot, same time and size.
            let snapshot = state.read_with(&vcx, |s, _| s.sync.backups[0].path.clone());
            let name = snapshot.file_name().unwrap().to_str().unwrap();
            let unsaved = name.replace(".vault.bin", "-unsaved.vault.bin");
            std::fs::copy(&snapshot, snapshot.with_file_name(unsaved)).unwrap();
            wrong_password(&state, &mut vcx);
            vcx.update(|window, cx| {
                gpui_component::Theme::global_mut(cx).font_size = px(16. * scale);
                window.refresh();
            });
            state.update(&mut vcx, |s, cx| s.open_unlock_restore(cx));
            vcx.run_until_parked();
            let at = |key: String, vcx: &mut VisualTestContext| {
                let key: &'static str = Box::leak(key.into_boxed_str());
                vcx.debug_bounds(key).expect(key)
            };
            // "Times in UTC", 4 pt under the heading, left-aligned with it.
            let heading = at("unlock-restore-text choose".into(), &mut vcx);
            let utc = at("unlock-restore-text utc".into(), &mut vcx);
            assert_eq!(utc.left(), heading.left());
            assert!((utc.top() - heading.bottom() - px(4.)).abs() <= px(0.5));
            let list = vcx.debug_bounds("unlock-restore-list").unwrap();
            assert!(list.top() > utc.bottom());
            let listed: Vec<(&str, String)> = state.read_with(&vcx, |s, _| {
                s.unlock_restore_backups()
                    .iter()
                    .map(|b| {
                        let tag = match b.kind {
                            vault_sync::BackupKind::Unsaved => {
                                crate::screens::settings::UNSAVED_TAG
                            }
                            _ => "",
                        };
                        (tag, crate::text::date_time_short(b.taken_at))
                    })
                    .collect()
            });
            assert_eq!(listed.len(), 2);
            assert!(listed.iter().any(|(t, _)| t.is_empty()));
            let (full, least) = vcx.update(|window, cx| {
                (
                    restore::badge_width(crate::screens::settings::UNSAVED_TAG, window, cx),
                    restore::tag_min_width(window, cx),
                )
            });
            let mut ends = Vec::new();
            let mut widths = Vec::new();
            for (ix, (tag, time)) in listed.iter().enumerate() {
                let row = at(format!("unlock-restore-row {ix}: {tag}"), &mut vcx);
                let date = at(format!("unlock-restore-date {ix}: {time}"), &mut vcx);
                let size = at(format!("unlock-restore-size {ix}"), &mut vcx);
                let what =
                    format!("scale {scale}, row {ix}: {row:?} {date:?} {size:?} in {list:?}");
                assert!(
                    row.left() >= list.left() && row.right() <= list.right(),
                    "{what}"
                );
                assert!(size.left() > date.right(), "{what}");
                assert!(
                    (row.right() - px(8.) - size.right()).abs() <= px(0.5),
                    "the row's right padding: {what}"
                );
                if !tag.is_empty() {
                    let zone = at(format!("unlock-restore-tagzone {ix}"), &mut vcx);
                    let badge = at(format!("unlock-restore-tag {ix}"), &mut vcx);
                    assert!(zone.left() >= date.right() && zone.right() <= size.left());
                    let shown = badge.top() < zone.bottom();
                    if shown {
                        assert!(badge.right() <= zone.right() && badge.bottom() <= zone.bottom());
                        assert!(badge.size.width >= least - px(0.5), "no sliver: {what}");
                    }
                    if scale == 1.0 {
                        assert!(shown, "Default: the tag shows");
                        assert!(
                            (badge.size.width - full).abs() <= px(0.5),
                            "Default: the tag whole, {badge:?} vs {full:?}"
                        );
                    }
                }
                ends.push(size.right());
                widths.push((date.size.width, size.size.width));
            }
            assert_eq!(ends[0], ends[1], "scale {scale}: one right edge");
            assert_eq!(widths[0], widths[1], "scale {scale}: date and size whole");
        }
    }

    /// The restore flow's Cancel carries the subdued "esc" hint in all three steps (Esc
    /// does the same there), built like the create form's "Back  esc": the same helper,
    /// so the same hint size and the same place at the link's end.
    #[gpui::test]
    fn restore_cancel_shows_the_esc_hint_like_back(cx: &mut TestAppContext) {
        struct Back;
        impl Render for Back {
            fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
                // Content-sized, as on the create form (centred in its row).
                ui::h_flex().justify_center().child(
                    ui::quiet_link("back", "Back", "Back", "esc", true, cx)
                        .debug_selector(|| "back-link".into()),
                )
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let (state, _, mut vcx) = open(dir.path(), cx);
        let back = cx.add_window(|window, cx| {
            crate::theme::apply(window, cx);
            let v = cx.new(|_| Back);
            Root::new(v, window, cx)
        });
        let mut back = VisualTestContext::from_window(back.into(), cx);
        back.run_until_parked();
        let back_hint = back
            .debug_bounds("quiet-hint back esc")
            .expect("Back's hint");
        let back_link = back.debug_bounds("back-link").unwrap();
        with_backup(&state, &mut vcx);
        let path = state.read_with(&vcx, |s, _| s.vault_path.clone().unwrap());
        let mut other = SyncedVault::open(&path, Uuid::new_v4(), Arc::new(NoopHooks)).unwrap();
        other.unlock(&SecretString::new("pw".into())).unwrap();
        other
            .edit(|v| {
                v.change_password(
                    &SecretString::new("pw".into()),
                    &SecretString::new("new".into()),
                    KdfParams::for_tests(),
                    crate::text::now_millis(),
                )
            })
            .unwrap()
            .unwrap();
        other.save().unwrap();
        drop(other);
        wrong_password(&state, &mut vcx);
        let check = |step: &str, vcx: &mut VisualTestContext| {
            assert!(shown(&format!("unlock-restore-text {step}"), vcx), "{step}");
            let hint = vcx
                .debug_bounds("quiet-hint unlock-restore-cancel esc")
                .unwrap_or_else(|| panic!("{step}: the esc hint"));
            let link = vcx.debug_bounds("unlock-restore-cancel-link").unwrap();
            assert_eq!(hint.size, back_hint.size, "{step}: the same hint");
            assert_eq!(
                link.right() - hint.right(),
                back_link.right() - back_hint.right(),
                "{step}: at the link's end, as Back's"
            );
        };
        state.update(&mut vcx, |s, cx| s.open_unlock_restore(cx));
        vcx.run_until_parked();
        check("choose", &mut vcx);
        state.update(&mut vcx, |s, cx| {
            let backup = s.unlock_restore_backups()[0].path.clone();
            s.choose_unlock_restore_backup(&backup, cx);
        });
        vcx.run_until_parked();
        check("password", &mut vcx);
        vcx.simulate_input("pw");
        vcx.simulate_keystrokes("enter");
        vcx.run_until_parked();
        check("confirm", &mut vcx);
    }

    /// Esc in the focused backup list leaves the flow for the card's field.
    #[gpui::test]
    fn restore_list_esc_returns(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, screen, mut vcx) = open(dir.path(), cx);
        with_backup(&state, &mut vcx);
        wrong_password(&state, &mut vcx);
        state.update(&mut vcx, |s, cx| s.open_unlock_restore(cx));
        vcx.run_until_parked();
        assert!(list_focused(&screen, &mut vcx));
        vcx.simulate_keystrokes("escape");
        vcx.run_until_parked();
        state.read_with(&vcx, |s, _| assert!(s.unlock_restore.is_none()));
        assert!(field_focused(&screen, &mut vcx), "back to the card's field");
    }

    /// A wrong backup password: no confirm, the password step again, the reason in the
    /// flow, the field empty, enabled and focused; Esc then leaves the flow for the card's
    /// field.
    #[gpui::test]
    fn restore_wrong_password_then_esc(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, screen, mut vcx) = open(dir.path(), cx);
        with_backup(&state, &mut vcx);
        wrong_password(&state, &mut vcx);
        state.update(&mut vcx, |s, cx| {
            s.open_unlock_restore(cx);
            let backup = s.unlock_restore_backups()[0].path.clone();
            s.choose_unlock_restore_backup(&backup, cx);
        });
        vcx.run_until_parked();
        vcx.simulate_input("not it");
        vcx.simulate_keystrokes("enter");
        vcx.run_until_parked();
        // Checked on the backup first: never the confirm (owner report 2026-12-05).
        assert!(!shown("unlock-restore-text confirm", &mut vcx));
        assert!(!shown("unlock-restore-confirm", &mut vcx));
        assert!(shown(
            "unlock-restore-error Wrong password. Try again.",
            &mut vcx
        ));
        let (empty, enabled, focused) = vcx.update(|window, cx| {
            let field = screen.read(cx).restore_password.clone();
            let f = field.read(cx);
            (
                f.value().is_empty(),
                !f.presentation().is_disabled(),
                f.focus_handle(cx).is_focused(window),
            )
        });
        assert!(empty && enabled && focused);
        vcx.simulate_keystrokes("escape");
        vcx.run_until_parked();
        state.read_with(&vcx, |s, _| assert!(s.unlock_restore.is_none() && s.locked));
        assert!(shown("unlock-password", &mut vcx));
        assert!(field_focused(&screen, &mut vcx), "back to the card's field");
        assert!(shown("unlock-restore-link", &mut vcx), "the link again");
    }

    /// A lock (idle, sleep) during the flow closes it and clears the typed password.
    #[gpui::test]
    fn lock_closes_the_restore_flow(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, screen, mut vcx) = open(dir.path(), cx);
        with_backup(&state, &mut vcx);
        wrong_password(&state, &mut vcx);
        state.update(&mut vcx, |s, cx| {
            s.open_unlock_restore(cx);
            let backup = s.unlock_restore_backups()[0].path.clone();
            s.choose_unlock_restore_backup(&backup, cx);
        });
        vcx.run_until_parked();
        vcx.simulate_input("half typed");
        state.update(&mut vcx, |s, cx| s.lock(cx));
        vcx.run_until_parked();
        assert!(!shown("unlock-restore-password", &mut vcx));
        assert!(shown("unlock-password", &mut vcx));
        let empty =
            vcx.update(|_, cx| screen.read(cx).restore_password.read(cx).value().is_empty());
        assert!(empty, "the typed password is gone");
    }

    /// Findings 30/41: what each lock trigger does to a typed but unsent password.
    mod typed_password {
        use super::*;
        use crate::autolock::{TestSignal as Signal, deliver_for_tests};

        type Trigger = fn(&Entity<AppState>, &mut VisualTestContext);

        fn signal(state: &Entity<AppState>, signal: Signal, vcx: &mut VisualTestContext) {
            let task = vcx.update(|_, cx| deliver_for_tests(state, signal, cx));
            vcx.run_until_parked();
            drop(task);
        }

        /// Every lock trigger, by name.
        fn triggers() -> [(&'static str, Trigger); 6] {
            [
                ("cmd-L", |_, vcx| {
                    vcx.dispatch_action(crate::actions::Lock);
                    vcx.run_until_parked();
                }),
                ("idle", |state, vcx| {
                    state.update(vcx, |s, cx| {
                        s.settings.auto_lock_minutes = Some(1);
                        let now = s.clock.now();
                        s.idle.idle_for(now, Duration::from_secs(120));
                        s.tick(61.0, cx);
                    });
                    vcx.run_until_parked();
                }),
                ("screen lock", |s, vcx| signal(s, Signal::ScreenLocked, vcx)),
                ("sleep", |s, vcx| signal(s, Signal::WillSleep, vcx)),
                ("user switch", |s, vcx| signal(s, Signal::UserSwitched, vcx)),
                ("window close", |state, vcx| {
                    // The close path's lock (`actions::close_window` without a main
                    // window global: the window here is a test window).
                    state.update(vcx, |s, cx| s.lock(cx));
                    vcx.run_until_parked();
                }),
            ]
        }

        fn type_both(screen: &Entity<UnlockScreen>, vcx: &mut VisualTestContext) {
            vcx.update(|window, cx| {
                let (p, r) = {
                    let u = screen.read(cx);
                    (u.password.clone(), u.restore_password.clone())
                };
                ui::set_input(&p, "half typed", window, cx);
                ui::set_input(&r, "backup typed", window, cx);
            });
        }

        fn both_empty(screen: &Entity<UnlockScreen>, vcx: &mut VisualTestContext) -> bool {
            vcx.update(|_, cx| {
                let u = screen.read(cx);
                u.password.read(cx).value().is_empty()
                    && u.restore_password.read(cx).value().is_empty()
            })
        }

        /// Text left in the field from before an unlock that did not use it (Touch ID):
        /// every trigger that locks the open session clears it.
        #[gpui::test]
        fn every_trigger_clears_text_typed_before_an_unlock(cx: &mut TestAppContext) {
            for (name, trigger) in triggers() {
                let dir = tempfile::tempdir().unwrap();
                let (state, screen, mut vcx) = open(dir.path(), cx);
                type_both(&screen, &mut vcx);
                unlock(&state, "pw", &mut vcx);
                vcx.run_until_parked();
                assert!(!state.read_with(&vcx, |s, _| s.locked));
                assert!(!both_empty(&screen, &mut vcx), "{name}: typed text kept");
                trigger(&state, &mut vcx);
                assert!(state.read_with(&vcx, |s, _| s.locked), "{name} locks");
                assert!(both_empty(&screen, &mut vcx), "{name} clears");
            }
        }

        /// With the app already locked and the unlock screen up, every trigger still
        /// clears the typed password (finding 30), sleep, screen lock and user switch
        /// included.
        #[gpui::test]
        fn every_trigger_clears_the_field_when_already_locked(cx: &mut TestAppContext) {
            for (name, trigger) in triggers() {
                if name == "idle" {
                    // Nothing to auto-lock while locked.
                    continue;
                }
                let dir = tempfile::tempdir().unwrap();
                let (state, screen, mut vcx) = open(dir.path(), cx);
                assert!(state.read_with(&vcx, |s, _| s.locked));
                type_both(&screen, &mut vcx);
                trigger(&state, &mut vcx);
                assert!(both_empty(&screen, &mut vcx), "{name} clears");
                // Enter has nothing to submit.
                vcx.update(|window, cx| screen.update(cx, |u, cx| u.submit(window, cx)));
                vcx.run_until_parked();
                assert!(!unlocking(&state, &mut vcx), "{name}: no unlock starts");
            }
        }

        fn system_signals() -> [Signal; 3] {
            [
                Signal::ScreenLocked,
                Signal::WillSleep,
                Signal::UserSwitched,
            ]
        }

        /// "Lock on sleep" off, already locked: each system signal still clears the
        /// typed password (owner decision 6); nothing else changes.
        #[gpui::test]
        fn signals_clear_the_field_with_the_setting_off(cx: &mut TestAppContext) {
            for which in system_signals() {
                let dir = tempfile::tempdir().unwrap();
                let (state, screen, mut vcx) = open(dir.path(), cx);
                wrong_password(&state, &mut vcx);
                state.update(&mut vcx, |s, _| s.settings.lock_on_sleep = false);
                let status = |s: &AppState| {
                    (
                        s.locked,
                        s.screen,
                        s.unlock_failures,
                        s.unlock_status(),
                        s.unlock_notice(),
                    )
                };
                let before = state.read_with(&vcx, |s, _| status(s));
                type_both(&screen, &mut vcx);
                signal(&state, which, &mut vcx);
                assert!(both_empty(&screen, &mut vcx), "{which:?} clears");
                assert_eq!(state.read_with(&vcx, |s, _| status(s)), before, "{which:?}");
            }
        }

        /// "Lock on sleep" off, unlocked: the signals lock nothing and leave the session
        /// as it is (selection, screen); only leftover unlock-field text goes.
        #[gpui::test]
        fn signals_with_the_setting_off_leave_an_open_session(cx: &mut TestAppContext) {
            let dir = tempfile::tempdir().unwrap();
            let (state, screen, mut vcx) = open(dir.path(), cx);
            type_both(&screen, &mut vcx);
            unlock(&state, "pw", &mut vcx);
            vcx.run_until_parked();
            state.update(&mut vcx, |s, _| s.settings.lock_on_sleep = false);
            let session = |s: &AppState| (s.locked, s.screen, s.selection, s.busy);
            let before = state.read_with(&vcx, |s, _| session(s));
            assert!(!before.0);
            for which in system_signals() {
                signal(&state, which, &mut vcx);
                assert_eq!(
                    state.read_with(&vcx, |s, _| session(s)),
                    before,
                    "{which:?}"
                );
            }
            assert!(both_empty(&screen, &mut vcx));
        }

        /// A Touch ID success that arrives after a lock (sleep while the prompt was up)
        /// does not unlock, and the field typed meanwhile stays empty.
        #[gpui::test]
        fn a_late_touch_id_success_after_a_lock_does_not_unlock(cx: &mut TestAppContext) {
            let dir = tempfile::tempdir().unwrap();
            let (state, screen, mut vcx) = open(dir.path(), cx);
            let bio = crate::biometric::fake::FakeBiometrics::new();
            state.update(&mut vcx, |s, _| s.set_biometrics(bio));
            unlock(&state, "pw", &mut vcx);
            vcx.run_until_parked();
            state.update(&mut vcx, |s, cx| s.enable_touch_id(cx));
            vcx.run_until_parked();
            assert!(state.read_with(&vcx, |s, _| s.touch_enabled()));
            state.update(&mut vcx, |s, cx| s.lock(cx));
            vcx.run_until_parked();
            type_both(&screen, &mut vcx);
            // The prompt starts, and the Mac sleeps (the signal's lock) in the same turn,
            // strictly before the prompt's answer can be handled.
            state.update(&mut vcx, |s, cx| {
                s.touch_unlock(cx);
                assert_eq!(s.busy, Some(Busy::TouchUnlocking));
                s.lock(cx);
            });
            vcx.run_until_parked();
            state.read_with(&vcx, |s, _| {
                assert!(s.locked, "the late success does not unlock");
                assert!(s.unlocked_vault().is_none());
            });
            assert!(both_empty(&screen, &mut vcx));
        }

        /// A trigger while a lock's own task runs returns early in `lock`, and still
        /// clears the field; the screen's failed-attempt line and the "password changed"
        /// mark are not touched by the clear.
        #[gpui::test]
        fn a_trigger_during_a_lock_task_clears_and_leaves_the_status(cx: &mut TestAppContext) {
            let dir = tempfile::tempdir().unwrap();
            let (state, screen, mut vcx) = open(dir.path(), cx);
            wrong_password(&state, &mut vcx);
            let status = |s: &AppState| (s.unlock_failures, s.unlock_status(), s.unlock_notice());
            let before = state.read_with(&vcx, |s, _| status(s));
            assert_eq!(before.0, 1);
            type_both(&screen, &mut vcx);
            state.update(&mut vcx, |s, cx| {
                s.busy = Some(Busy::Locking);
                s.lock(cx);
                s.busy = None;
            });
            vcx.run_until_parked();
            assert!(both_empty(&screen, &mut vcx));
            assert_eq!(state.read_with(&vcx, |s, _| status(s)), before);
            // A normal trigger while locked: the status lines are what the lock itself
            // leaves, as before the clear existed (the notice stays).
            let lines = |s: &AppState| (s.unlock_status(), s.unlock_notice());
            let before = state.read_with(&vcx, |s, _| lines(s));
            signal(&state, Signal::WillSleep, &mut vcx);
            assert_eq!(state.read_with(&vcx, |s, _| lines(s)), before);
        }
    }
}
