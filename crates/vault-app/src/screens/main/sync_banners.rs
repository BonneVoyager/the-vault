//! Sync banners at the top of the detail column (specs/05-ui.md §3, specs/03-sync.md §3):
//! unreadable file on disk, waiting for iCloud, and the inline "re-keyed on another
//! device" password prompt. They start 12 px into the title-bar band (or under the
//! save-blocked strip), above the item or editor.

use gpui::{
    AnyElement, App, Entity, InteractiveElement as _, IntoElement, ParentElement as _, Styled as _,
    div, prelude::FluentBuilder as _, px,
};
use gpui_component::alert::Alert;
use gpui_component::button::{Button, ButtonVariants as _};
use gpui_component::input::InputState;
use gpui_component::{ActiveTheme as _, Sizable as _};

use crate::state::{AppState, Busy};
use crate::ui::{self, Clickable as _};

pub const CORRUPT: &str =
    "The vault file on disk is unreadable; your in-memory copy will be re-saved.";
pub const WAITING_FOR_CLOUD: &str = "Waiting for iCloud to download the vault\u{2026}";
pub const KEY_ROTATED: &str = "The vault key was rotated on another device. Enter your master password to continue. \
     If you did not rotate the key on another device, the file may have been replaced by an \
     older copy; check your backups before entering your password.";
pub const KEY_MISMATCH: &str =
    "This vault was re-keyed on another device. Enter the master password to continue.";

/// Placeholder of the key-mismatch prompt's field.
pub const KEY_PLACEHOLDER: &str = "Master password";

/// All active banners, or `None` when there are none.
pub fn render(
    s: &AppState,
    state: &Entity<AppState>,
    key_input: &Entity<InputState>,
    cx: &App,
) -> Option<AnyElement> {
    if !s.sync.has_banner() {
        return None;
    }
    let theme = cx.theme();
    let busy = s.busy == Some(Busy::Reverifying);
    let key_prompt = s.sync.key_mismatch.then(|| {
        let (submit_state, submit_input) = (state.clone(), key_input.clone());
        ui::v_flex()
            .gap(px(8.))
            .px(px(12.))
            .py(px(10.))
            .rounded(theme.radius)
            .bg(theme.warning.opacity(0.10))
            .border_1()
            .border_color(theme.warning.opacity(0.40))
            .child(div().text_sm().child(s.sync.key_mismatch_step.unwrap_or(
                // The next password to enter, once a re-entry moved halfway (03 §5).
                if s.sync.key_rotated {
                    KEY_ROTATED
                } else {
                    KEY_MISMATCH
                },
            )))
            .child(
                ui::h_flex()
                    .gap(px(8.))
                    .child(ui::refuse_plain_copy(
                        div().flex_1().child(ui::task_input(key_input, busy)),
                    ))
                    .child(
                        ui::task_button(
                            Button::new("key-mismatch-submit")
                                .primary()
                                .small()
                                .label("Continue"),
                            busy,
                            crate::screens::security::CHECKING_PASSWORD,
                        )
                        .clickable_when(!busy)
                        .on_click(move |_, window, cx| {
                            submit_key(&submit_state, &submit_input, window, cx);
                        }),
                    ),
            )
            .when_some(s.sync.key_mismatch_error.clone(), |col, error| {
                col.child(
                    div()
                        .text_sm()
                        .text_color(crate::theme::danger_text(cx))
                        .child(error),
                )
            })
    });
    // Only the banners claim the mouse: the padding around them still moves the window.
    let banners = ui::no_window_drag(ui::v_flex().debug_selector(|| "sync-banners".into()))
        .gap(px(8.))
        .when(s.sync.corrupt, |col| {
            // The library alert's own red text is 3.72:1 on its tint in light mode.
            col.child(
                Alert::error("banner-corrupt", CORRUPT)
                    .small()
                    .text_color(crate::theme::danger_text(cx)),
            )
        })
        .when(s.sync.waiting_for_cloud, |col| {
            // The orange notice (owner report 2026-12-04): the library's warning alert
            // drew #F5A524 text at 1.98:1 on its light tint.
            col.child(
                ui::notice_banner(WAITING_FOR_CLOUD, cx).debug_selector(|| "banner-cloud".into()),
            )
        })
        .children(key_prompt);
    Some(
        div()
            // Both measured from the column's edge, inside the detail's focus ring; the
            // sides on the same inset as the item and editor below.
            .pt(px(BANNER_TOP - ui::FOCUS_RING_WIDTH))
            .px(px(ui::COLUMN_PAD_X - ui::FOCUS_RING_WIDTH))
            .child(banners)
            .into_any_element(),
    )
}

/// Gap above the first banner, from the top of the detail column: in the title band, or
/// under the save-blocked strip (owner report 2026-12-22: 44 px in the band left an empty
/// margin above the box).
pub const BANNER_TOP: f32 = 12.;

/// Enter in the prompt or "Continue": hand the password to the state.
pub fn submit_key(
    state: &Entity<AppState>,
    input: &Entity<InputState>,
    window: &mut gpui::Window,
    cx: &mut App,
) {
    if ui::input_is_empty(input, cx) || state.read(cx).busy.is_some() {
        return;
    }
    // Cleared at once, as before 2026-12-04; dots stand in while the check runs and go
    // when it ends (`MainScreen::sync`).
    let password = ui::take_for_task(input, window, cx);
    state.update(cx, |s, cx| s.resolve_key_mismatch(password, cx));
    if state.read(cx).busy != Some(Busy::Reverifying) {
        ui::end_task_dots(input, KEY_PLACEHOLDER, window, cx);
    }
}
