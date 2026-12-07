//! The strips under the title-bar band of the list and detail columns, no close button
//! and no motion: they appear and disappear with the state. The save-blocked strip (owner
//! decision 2026-11-07, danger) while saves are refused for a reason that persists until
//! a save succeeds (vault too large, `SaveBlocked`); under it the foreign-vault strip
//! (security review 2026-11-28 L-39, owner decision 2026-11-30, warning) while the unlocked
//! vault is not the one this Mac's saved settings for its id belong to; under that the
//! stale-file strip (L-37, owner decision A, warning) while the open vault's file was below
//! this Mac's freshness anchor at an unlock and not yet accepted.
//!
//! The strip spans two columns that lay out independently, so their content is pushed
//! down by invisible copies of the strip laid out at the same width (same wrapping, same
//! height): one in the list column under its search row, one in the detail column under
//! the band. The visible strip is the detail column's last child, so it paints and takes
//! clicks above both columns and their divider.

use gpui::{
    App, Entity, FocusHandle, InteractiveElement as _, IntoElement, ParentElement as _,
    SharedString, Styled as _, div, prelude::FluentBuilder as _, px,
};
use gpui_component::ActiveTheme as _;
use gpui_component::Sizable as _;
use gpui_component::button::{Button, ButtonVariants as _};

use crate::state::{AppState, Filter, STALE_STRIP, USE_THIS_VAULT};
use crate::ui::{self, Clickable as _};

/// The trailing link on the too-large strip.
pub const SHOW_TRASH: &str = "Show Recently Deleted";
/// The trailing action on the not-a-folder strip (L-05).
pub const REPAIR: &str = "Repair";
/// The stale-file strip's links (security review 2026-11-28 L-37).
pub const SHOW_BACKUPS: &str = "Show backups";
pub const KEEP_VERSION: &str = "Keep this version";
/// The moved-folder strip's first link (owner decision 2026-12-07 C): ⌘O's handler.
pub const OPEN_VAULT: &str = "Open Vault\u{2026}";

/// Text size of the strip, before the text-size preference scales it.
const TEXT_SIZE: f32 = 13.;

/// A strip's colour: danger (saves refused) or warning (stale file).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Danger,
    Warning,
}

type Run = fn(&mut AppState, &mut gpui::Context<AppState>);

/// One strip: selectors for tests, tone, text and trailing link-style actions.
struct Strip {
    banner: &'static str,
    message_key: &'static str,
    tone: Tone,
    message: SharedString,
    actions: Vec<(&'static str, &'static str, Run)>,
    /// The links track the screen's own focus handles (the foreign-vault strip).
    tracked: bool,
}

/// The strips up now, top to bottom: save-blocked, foreign vault (L-39), stale file
/// (L-37).
fn strips(s: &AppState) -> Vec<Strip> {
    let mut out = Vec::new();
    if let Some(notice) = s.save_blocked() {
        let mut actions: Vec<(&'static str, &'static str, Run)> = Vec::new();
        if notice.offers_trash {
            actions.push(("save-blocked-show-trash", SHOW_TRASH, |s, cx| {
                s.set_filter(Filter::RecentlyDeleted, cx)
            }));
        }
        if notice.offers_open_vault {
            actions.push((
                "save-blocked-open-vault",
                OPEN_VAULT,
                crate::actions::open_vault,
            ));
        }
        if notice.offers_backups {
            actions.push(("save-blocked-show-backups", SHOW_BACKUPS, |s, cx| {
                s.show_backups(cx)
            }));
        }
        if notice.offers_repair {
            actions.push(("save-blocked-repair", REPAIR, |s, cx| {
                s.repair_vault_package(cx)
            }));
        }
        out.push(Strip {
            banner: "save-blocked-banner",
            message_key: "save-blocked-message",
            tone: Tone::Danger,
            message: notice.message.clone(),
            actions,
            tracked: false,
        });
    }
    if let Some(foreign) = s.foreign_strip() {
        out.push(Strip {
            banner: "foreign-banner",
            message_key: "foreign-message",
            tone: Tone::Warning,
            message: foreign.message().into(),
            actions: vec![
                ("foreign-show-backups", SHOW_BACKUPS, |s, cx| {
                    s.show_backups(cx)
                }),
                ("foreign-use-vault", USE_THIS_VAULT, |s, cx| {
                    s.request_use_this_vault(cx)
                }),
            ],
            tracked: true,
        });
    }
    if s.stale_strip() {
        out.push(Strip {
            banner: "stale-banner",
            message_key: "stale-message",
            tone: Tone::Warning,
            message: STALE_STRIP.into(),
            actions: vec![
                ("stale-show-backups", SHOW_BACKUPS, |s, cx| {
                    s.show_backups(cx)
                }),
                ("stale-keep-version", KEEP_VERSION, |s, cx| {
                    s.keep_this_version(cx)
                }),
            ],
            tracked: false,
        });
    }
    out
}

/// Whether any strip is up (the detail column then starts below them).
pub(super) fn any(s: &AppState) -> bool {
    s.save_blocked().is_some() || s.foreign_strip().is_some() || s.stale_strip()
}

/// Fill, bottom border and text colour of a strip of `tone`. Tints are made opaque over
/// the window colour so the column divider beneath does not show through. Warning text
/// is the foreground colour: the amber itself is far below 4.5:1 on a light tint.
pub(super) fn colours(tone: Tone, cx: &App) -> (gpui::Hsla, gpui::Hsla, gpui::Hsla) {
    let theme = cx.theme();
    let (tint, text) = match tone {
        Tone::Danger => (theme.danger, crate::theme::danger_text(cx)),
        Tone::Warning => (theme.warning, theme.foreground),
    };
    (
        theme.background.blend(tint.opacity(0.10)),
        theme.background.blend(tint.opacity(0.35)),
        text,
    )
}

/// A trailing link-style action on the strip; the spacer copy gets no selector (and is
/// never a Tab stop). `focus`: the handle the link tracks, if the screen owns one.
fn action(
    id: &'static str,
    label: &'static str,
    spacer: bool,
    focus: Option<&FocusHandle>,
    state: &Entity<AppState>,
    run: Run,
) -> gpui::Div {
    let state = state.clone();
    let button = Button::new(id)
        .link()
        .small()
        .label(label)
        .when(spacer, |b| b.tab_stop(false))
        .when_some(focus.filter(|_| !spacer), |b, f| b.track_focus(f))
        .when(!spacer, |b| b.debug_selector(move || id.into()))
        .clickable()
        .on_click(move |_, _, cx| state.update(cx, run));
    div().flex_none().child(button)
}

/// One strip; `spacer` builds an invisible copy that only takes up its room. `focus`: the
/// handles a tracked strip's links use, in order.
fn strip(
    strip: &Strip,
    spacer: bool,
    focus: Option<&[FocusHandle; 2]>,
    state: &Entity<AppState>,
    cx: &App,
) -> gpui::Div {
    let (fill, border, text) = colours(strip.tone, cx);
    let key = strip.message_key;
    ui::h_flex()
        .flex_none()
        .items_center()
        .gap(px(8.))
        .px(px(ui::COLUMN_PAD_X))
        .py(px(6.))
        .text_size(crate::theme::scaled(TEXT_SIZE, cx))
        .bg(fill)
        .border_b_1()
        .border_color(border)
        .child(
            div()
                .flex_1()
                .min_w_0()
                .text_color(text)
                .when(!spacer, |d| d.debug_selector(move || key.into()))
                .child(strip.message.clone()),
        )
        .children(
            strip
                .actions
                .iter()
                .enumerate()
                .map(|(i, &(id, label, run))| {
                    let handle = focus.filter(|_| strip.tracked).and_then(|f| f.get(i));
                    action(id, label, spacer, handle, state, run)
                }),
        )
        .when(spacer, |el| el.invisible())
}

/// The visible strips: absolutely placed at the top of the detail slot, reaching left
/// over the list column (`list_width`), stacked save-blocked first. `focus`: the screen's
/// handles for the foreign-vault strip's two links (Tab stops in the window's order).
pub(super) fn overlay(
    s: &AppState,
    state: &Entity<AppState>,
    list_width: f32,
    focus: &[FocusHandle; 2],
    cx: &App,
) -> Option<gpui::AnyElement> {
    let strips = strips(s);
    if strips.is_empty() {
        return None;
    }
    Some(
        ui::v_flex()
            .absolute()
            .top(super::header_height(cx))
            .left(px(-list_width))
            .right_0()
            .children(strips.iter().map(|st| {
                let banner = st.banner;
                div()
                    .id(banner)
                    .debug_selector(move || banner.into())
                    .child(strip(st, false, Some(focus), state, cx))
            }))
            .into_any_element(),
    )
}

/// Room for the strips in a column: invisible copies `width` wide, or (`None`) as wide
/// as the column plus `reach_left`.
pub(super) fn spacer(
    s: &AppState,
    state: &Entity<AppState>,
    id: &'static str,
    width: Option<f32>,
    reach_left: f32,
    cx: &App,
) -> Option<gpui::AnyElement> {
    let strips = strips(s);
    if strips.is_empty() {
        return None;
    }
    Some(
        ui::v_flex()
            .id(id)
            .flex_none()
            .map(|el| match width {
                Some(w) => el.w(px(w)),
                None => el.ml(px(-reach_left)),
            })
            .children(strips.iter().map(|st| strip(st, true, None, state, cx)))
            .into_any_element(),
    )
}
