//! Window root: picks the screen from `AppState`, persists window geometry, shows toasts.

use std::cell::Cell;
use std::rc::Rc;
use std::time::Duration;

use futures::StreamExt as _;
use futures::channel::mpsc;
use gpui::{
    Animation, AnimationExt as _, AnyElement, AppContext as _, Context, Entity,
    InteractiveElement as _, IntoElement, ParentElement as _, Render, SharedString, Styled as _,
    Subscription, Task, Window, div, ease_out_quint, prelude::FluentBuilder as _, px,
};
use gpui_component::{ActiveTheme as _, Disableable as _, WindowExt as _};
use gpui_kit_assets::IconName;

use crate::actions;
use crate::autolock::{self, LockTriggers};
use crate::persist::{self, WindowState};
use crate::screens::help;
use crate::screens::{ChooseScreen, ColumnsResized, MainScreen, SettingsView, UnlockScreen};
use crate::state::{AppState, Screen, ToastPlace};
use crate::ui::Clickable as _;
use crate::{theme, ui};

#[cfg(test)]
thread_local! {
    /// How often the capture exclusion ran on this (test) thread.
    static CAPTURE_EXCLUSIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Debug builds only: set to `1` at launch to keep app windows visible to screenshots, so
/// UI screenshots can be taken for review. Release builds never read it.
const ALLOW_CAPTURE_ENV: &str = "VAULT_ALLOW_SCREEN_CAPTURE";

/// Whether app windows are hidden from screen capture. `debug` is
/// `cfg!(debug_assertions)`; `env_value` is `VAULT_ALLOW_SCREEN_CAPTURE` and only counts
/// when `debug` is true, so a release build always excludes.
fn capture_exclusion_enabled(debug: bool, env_value: Option<&str>) -> bool {
    !(debug && env_value == Some("1"))
}

/// The capture-exclusion decision, made once at launch (the first `VaultRoot`). Tests
/// set it directly instead of touching the process environment.
#[derive(Clone, Copy)]
struct CaptureExclusion(bool);

impl gpui::Global for CaptureExclusion {}

impl CaptureExclusion {
    fn from_launch() -> Self {
        let debug = cfg!(debug_assertions);
        // Release builds do not read the variable at all.
        let env = if debug {
            std::env::var(ALLOW_CAPTURE_ENV).ok()
        } else {
            None
        };
        let enabled = capture_exclusion_enabled(debug, env.as_deref());
        if !enabled {
            log::warn!(
                "screen-capture exclusion disabled (VAULT_ALLOW_SCREEN_CAPTURE, debug build only)"
            );
        }
        Self(enabled)
    }
}

/// Hides every app window from screenshots and screen recording (NSWindow
/// `sharingType = none`). Apple documents this as legacy and best effort: ScreenCaptureKit
/// on recent macOS may ignore it. Observed on the owner's Mac (macOS 27): system
/// screenshots of excluded windows come out blank, so it is effective in practice.
/// A no-op off the main thread (e.g. in tests), and skipped when [`CaptureExclusion`] is
/// off.
fn exclude_windows_from_capture(cx: &gpui::App) {
    if cx.try_global::<CaptureExclusion>().is_some_and(|c| !c.0) {
        return;
    }
    vault_macos::exclude_app_windows_from_capture();
    #[cfg(test)]
    CAPTURE_EXCLUSIONS.with(|c| c.set(c.get() + 1));
}

/// Keeps the theme accent in step with the macOS accent colour (05 §5). The AppKit
/// observer only pushes into a channel; a main-thread task rebuilds the theme. Drop on
/// the main thread.
struct SystemAccentWatch {
    _observer: vault_macos::Subscription,
    _task: Task<()>,
}

impl SystemAccentWatch {
    fn install(cx: &mut Context<VaultRoot>) -> Self {
        let (tx, mut rx) = mpsc::unbounded::<()>();
        let observer = vault_macos::on_system_colors_changed(move || {
            let _ = tx.unbounded_send(());
        });
        let task = cx.spawn(async move |this, cx| {
            while rx.next().await.is_some() {
                let alive = this.update(cx, |_, cx| {
                    theme::reapply(cx);
                    cx.notify();
                });
                if alive.is_err() {
                    break;
                }
            }
        });
        Self {
            _observer: observer,
            _task: task,
        }
    }
}

/// Locked → unlocked crossfade (§2.3), right after the unlock finish.
const CROSSFADE: Duration = crate::state::UNLOCK_CROSSFADE;
/// Window geometry is written this long after the last resize/move.
const SAVE_DEBOUNCE: Duration = Duration::from_millis(500);

/// The sheets over the main window; one at a time.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Sheet {
    Settings,
    Help,
}

/// The sheet chrome Settings and Help share: our own close button in the title (the
/// built-in one keeps the arrow cursor and takes no style), 560 px wide, a body the
/// dialog scrolls. `close` runs for the button, Esc and a backdrop click.
fn open_sheet(
    window: &mut Window,
    cx: &mut gpui::App,
    (title, close_id): (SharedString, &'static str),
    body: impl Fn(&mut gpui::App) -> AnyElement + 'static,
    close: impl Fn(&mut gpui::App) + 'static,
    closable: impl Fn(&gpui::App) -> bool + 'static,
) {
    let close = std::rc::Rc::new(close);
    window.open_dialog(cx, move |dialog, _, cx| {
        let (on_click, on_close) = (close.clone(), close.clone());
        // Rebuilt every frame: Esc, the backdrop and × follow the state.
        let can_close = closable(cx);
        let selector = format!("sheet-title {title}");
        let header = ui::h_flex()
            .w_full()
            .justify_between()
            .child(
                div()
                    .debug_selector(move || selector.clone())
                    .child(title.clone()),
            )
            .child(
                ui::icon_button(close_id, IconName::Close, "Close  Esc")
                    .disabled(!can_close)
                    .clickable_when(can_close)
                    .on_click(move |_, _, cx| on_click(cx)),
            );
        dialog
            .title(header)
            .close_button(false)
            .keyboard(can_close)
            .overlay_closable(can_close)
            .w(px(560.))
            .child(body(cx))
            .on_close(move |_, _, cx| on_close(cx))
    });
}

pub struct VaultRoot {
    state: Entity<AppState>,
    choose: Entity<ChooseScreen>,
    unlock: Entity<UnlockScreen>,
    main: Entity<MainScreen>,
    settings: Entity<SettingsView>,
    /// The sheet this root last opened, if still wanted.
    sheet: Option<Sheet>,
    screen: Screen,
    geometry: WindowState,
    save_geometry: Option<Task<()>>,
    /// The unlock crossfade this root last started and whether it has finished.
    fade: (u32, Rc<Cell<bool>>),
    _subscriptions: Vec<Subscription>,
    _triggers: LockTriggers,
    _system_accent: SystemAccentWatch,
}

impl VaultRoot {
    pub fn new(
        state: Entity<AppState>,
        restore: Option<WindowState>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        if !cx.has_global::<CaptureExclusion>() {
            cx.set_global(CaptureExclusion::from_launch());
        }
        // Tests inject their own accent source; the app reads AppKit's. The window's
        // theme was applied before this source existed, so apply it again.
        #[cfg(not(test))]
        if !cx.has_global::<theme::AccentSource>() {
            cx.set_global(theme::AccentSource::system());
            theme::apply(window, cx);
        }
        let columns = restore.and_then(|r| r.columns);
        let choose = cx.new(|cx| ChooseScreen::new(state.clone(), window, cx));
        let unlock = cx.new(|cx| UnlockScreen::new(state.clone(), window, cx));
        let main = cx.new(|cx| MainScreen::new(state.clone(), columns, window, cx));
        let settings = cx.new(|cx| SettingsView::new(state.clone(), window, cx));

        let subscriptions = vec![
            cx.observe_window_appearance(window, |_, window, cx| theme::apply(window, cx)),
            cx.observe_in(&state, window, |this, state, window, cx| {
                let (screen, request) = {
                    let s = state.read(cx);
                    (s.screen, s.choose_request.is_some())
                };
                if screen != this.screen {
                    let was_unlock = this.screen == Screen::Unlock;
                    if this.screen == Screen::Unlock {
                        this.unlock.update(cx, |u, cx| u.disappear(window, cx));
                    }
                    this.screen = screen;
                    this.appear(window, cx);
                    if was_unlock && screen == Screen::Main {
                        this.main.update(cx, |m, cx| m.focus_search(window, cx));
                    }
                } else if screen == Screen::Choose && request {
                    this.appear(window, cx);
                }
                this.sync_sheet(window, cx);
                cx.notify();
            }),
            cx.observe_window_bounds(window, |this, window, cx| {
                this.geometry = ui::window_geometry(window, this.geometry.columns);
                this.schedule_save(cx);
            }),
            cx.subscribe_in(&main, window, |this, _, ev: &ColumnsResized, _, cx| {
                this.geometry.columns = Some(ev.0);
                this.schedule_save(cx);
            }),
            // Every window (this one, backup viewers) is wrapped in a gpui-component
            // `Root`; deferred so the NSWindow is registered with NSApp first.
            cx.observe_new::<gpui_component::Root>(|_, _, cx| {
                cx.defer(|cx| exclude_windows_from_capture(cx));
            }),
        ];

        let weak = cx.entity().downgrade();
        window.on_window_should_close(cx, move |window, cx| {
            weak.update(cx, |this, cx| {
                this.prepare_to_close(window, cx);
            })
            .ok();
            true
        });

        let main_root = cx.entity().downgrade();
        cx.set_global(actions::MainWindow(
            window.window_handle().window_id(),
            main_root,
        ));
        let screen = state.read(cx).screen;
        cx.defer_in(window, |this, window, cx| {
            exclude_windows_from_capture(cx);
            // Registered now: a toast held while no main window was up starts its clock.
            this.state.update(cx, |s, cx| s.release_held_toast(cx));
            this.appear(window, cx);
        });
        let triggers = autolock::install(&state, cx);
        let system_accent = SystemAccentWatch::install(cx);
        Self {
            geometry: ui::window_geometry(window, columns),
            state,
            choose,
            unlock,
            main,
            settings,
            sheet: None,
            screen,
            save_geometry: None,
            fade: (u32::MAX, Rc::new(Cell::new(true))),
            _subscriptions: subscriptions,
            _triggers: triggers,
            _system_accent: system_accent,
        }
    }

    /// Shared by the title-bar close and ⌘W paths: persist geometry and lock
    /// before the main window can be removed.
    pub(crate) fn prepare_to_close(&mut self, window: &Window, cx: &mut Context<Self>) {
        self.geometry = ui::window_geometry(window, self.geometry.columns);
        self.save_geometry = None;
        // Tests exercise close/reopen without writing the developer's real window.json.
        #[cfg(not(test))]
        persist::save_window_state(&self.geometry);
        self.state.update(cx, |s, cx| {
            // The sheet goes with the window; a reopened window starts without it.
            s.open_help(false, cx);
            s.lock(cx);
        });
    }

    /// Focus the right control for the screen that just became visible.
    fn appear(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        match self.screen {
            Screen::Choose => self.choose.update(cx, |c, cx| c.appear(window, cx)),
            Screen::Unlock => self.unlock.update(cx, |u, cx| u.appear(window, cx)),
            Screen::Main => self.main.update(cx, |m, cx| m.appear(window, cx)),
        }
    }

    /// Opens, swaps or closes the one sheet to match `AppState::help_open` /
    /// `settings_open` (opening one clears the other). With no sheet wanted, any active
    /// dialog closes.
    fn sync_sheet(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let want = {
            let s = self.state.read(cx);
            (s.help_open.then_some(Sheet::Help)).or(s.settings_open.then_some(Sheet::Settings))
        };
        let have = window.has_active_dialog(cx);
        if have && want != self.sheet {
            window.close_dialog(cx);
        }
        if let Some(sheet) = want
            && (!have || want != self.sheet)
        {
            let state = self.state.clone();
            match sheet {
                Sheet::Settings => {
                    let view = self.settings.clone();
                    let held = state.clone();
                    open_sheet(
                        window,
                        cx,
                        ("Settings".into(), "settings-close"),
                        move |_| view.clone().into_any_element(),
                        move |cx| state.update(cx, |s, cx| s.open_settings(false, cx)),
                        move |cx| !held.read(cx).key_replacing(),
                    );
                }
                Sheet::Help => {
                    let page = state.clone();
                    open_sheet(
                        window,
                        cx,
                        (help::title().into(), "help-close"),
                        move |_| help::help_view(&page).into_any_element(),
                        move |cx| state.update(cx, |s, cx| s.open_help(false, cx)),
                        |_| true,
                    );
                }
            }
        }
        self.sheet = want;
    }

    fn schedule_save(&mut self, cx: &mut Context<Self>) {
        let geometry = self.geometry;
        // Replacing the task cancels the previous pending write.
        self.save_geometry = Some(cx.spawn(async move |_, cx| {
            cx.background_executor().timer(SAVE_DEBOUNCE).await;
            persist::save_window_state(&geometry);
        }));
    }
}

impl Render for VaultRoot {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        // Text size step (05 §6): every rem-based size follows the window rem.
        let rem = theme::rem_size(cx);
        if window.rem_size() != rem {
            window.set_rem_size(rem);
        }
        let (unlock_count, reduce_motion) = {
            let s = self.state.read(cx);
            (s.unlock_count, s.reduce_motion)
        };
        if self.fade.0 != unlock_count {
            self.fade = (unlock_count, Rc::new(Cell::new(false)));
        }
        // No crossfade under Reduce Motion: nothing to underlay, nothing to wait for.
        if reduce_motion {
            self.fade.1.set(true);
        }
        let fading = self.screen == Screen::Main && !self.fade.1.get();
        // While the crossfade runs, an opaque underlay keeps the blur hidden; under the
        // sidebar it fades out with the main screen fading in. Gone once finished.
        let underlay = fading.then(|| {
            let viewport = window.viewport_size().width.as_f32();
            let side = self.main.read(cx).sidebar_width_for(viewport);
            let bg = cx.theme().background;
            let done = self.fade.1.clone();
            let this = cx.entity().downgrade();
            window.on_next_frame(move |_, cx| {
                this.update(cx, |_, cx| cx.notify()).ok();
            });
            ui::h_flex()
                .absolute()
                .size_full()
                .child(
                    div()
                        .flex_none()
                        .h_full()
                        .w(px(side))
                        .bg(bg)
                        .with_animation(
                            ("unlock-underlay", unlock_count),
                            Animation::new(CROSSFADE).with_easing(ease_out_quint()),
                            move |el, t| {
                                if t >= 1. {
                                    done.set(true);
                                }
                                el.bg(bg.opacity(1. - t))
                            },
                        ),
                )
                .child(div().flex_1().h_full().bg(bg))
        });
        let state = self.state.read(cx);
        // On the main screen, detail toasts ("Copied") draw in the detail column.
        let toast = state
            .toast
            .as_ref()
            .filter(|t| self.screen != Screen::Main || t.place == ToastPlace::Window)
            // Not over the unlock card while the unlock finish plays: the unlock's own
            // toasts (weak KDF, format upgrade) show with the items.
            .filter(|_| state.unlock_finish.is_none())
            .map(|t| (t.message.clone(), t.danger));
        let theme = cx.theme();

        let content: AnyElement = match self.screen {
            Screen::Choose => self.choose.clone().into_any_element(),
            Screen::Unlock => self.unlock.clone().into_any_element(),
            Screen::Main if reduce_motion => self.main.clone().into_any_element(),
            Screen::Main => div()
                .size_full()
                .relative()
                .children(underlay)
                .child(div().size_full().child(self.main.clone()).with_animation(
                    ("unlock-fade", unlock_count),
                    Animation::new(CROSSFADE).with_easing(ease_out_quint()),
                    |el, t| el.opacity(t),
                ))
                .into_any_element(),
        };

        div()
            .id("vault-root")
            .size_full()
            .relative()
            // On the main screen the columns paint their own fills, so the sidebar can
            // show the blurred window through its tint (05 §5).
            .when(self.screen != Screen::Main, |root| {
                root.bg(theme.background)
            })
            .text_color(theme.foreground)
            .text_size(theme.font_size)
            // Activity gate (L-13); keys go through `autolock::gate_keys`.
            .map(|root| autolock::gate_mouse(root, &self.state))
            // The window claims its titlebar (`app_owns_titlebar_drag`), so it moves only by
            // a drag band painted under the content. The main screen draws its own.
            .when(self.screen != Screen::Main, |root| {
                root.child(ui::window_drag_band())
            })
            .child(content)
            .when_some(toast, |root, (message, danger)| {
                root.child(
                    ui::h_flex()
                        .debug_selector(|| "window-toast".into())
                        .absolute()
                        .bottom(px(20.))
                        .left_0()
                        .right_0()
                        .justify_center()
                        .child(if danger {
                            ui::danger_pill(message, cx)
                        } else {
                            ui::pill(message, cx)
                        }),
                )
            })
    }
}

#[cfg(test)]
#[path = "root_tests.rs"]
mod tests;
