//! The unlock card's "Restore from a backup…" flow (security review 2026-12-04 L-47;
//! specs/05-ui.md §2.2): it takes the place of the card's controls while open. The state
//! lives in `state/unlock_restore.rs`; this draws it and owns the backup password field.

use gpui::{
    Context, InteractiveElement as _, ParentElement as _, StatefulInteractiveElement as _,
    Styled as _, Window, div, prelude::FluentBuilder as _, px,
};
use gpui_component::ActiveTheme as _;
use gpui_component::button::{Button, ButtonVariants as _};

use super::UnlockScreen;
use crate::actions::{CopyUsername, FocusDetail, LIST_CONTEXT, NextItem, PrevItem};
use crate::state::{
    AppState, BACKUP_PASSWORD, Busy, CHOOSE_BACKUP, REPLACE_BUTTON, REPLACE_CONFIRM,
    REPLACING_BUTTON, RESTORE_LINK, UnlockRestoreStep,
};
use crate::ui::{self, Clickable as _};

/// The password step's submit: the existing Settings restore label.
const SUBMIT: &str = "Restore";

/// Which step the screen last saw, to manage the field and focus on changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum Seen {
    #[default]
    Closed,
    List,
    Password,
    Checking,
    Confirm,
}

pub(super) fn seen(s: &AppState) -> Seen {
    match s.unlock_restore.as_ref().map(|f| &f.step) {
        None => Seen::Closed,
        Some(UnlockRestoreStep::List) => Seen::List,
        Some(UnlockRestoreStep::Password { .. }) => Seen::Password,
        Some(UnlockRestoreStep::Confirm { .. }) => Seen::Confirm,
        // The check runs as an unlock: the card covers the controls meanwhile.
        Some(UnlockRestoreStep::Checking { .. }) => Seen::Checking,
    }
}

impl UnlockScreen {
    /// The step changed: back at the password step (a refusal, or just chosen) the field
    /// is enabled, empty and focused; closed, it is cleared and the card's field focused.
    pub(super) fn restore_step_changed(
        &mut self,
        now: Seen,
        on_screen: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if now == self.seen_restore {
            return;
        }
        self.seen_restore = now;
        match now {
            Seen::Password => {
                ui::end_task_dots(
                    &self.restore_password,
                    ui::MASTER_PASSWORD_PLACEHOLDER,
                    window,
                    cx,
                );
                if on_screen {
                    ui::focus_input(&self.restore_password, window, cx);
                }
            }
            Seen::Closed => {
                ui::end_task_dots(
                    &self.restore_password,
                    ui::MASTER_PASSWORD_PLACEHOLDER,
                    window,
                    cx,
                );
                ui::clear_input(&self.restore_password, window, cx);
                if on_screen {
                    ui::focus_input(&self.password, window, cx);
                }
            }
            // The list takes focus with its first row selected (05 §6: one Tab stop).
            Seen::List => {
                self.restore_selected = 0;
                self.restore_scroll.scroll_to_item(0);
                window.focus(&self.restore_list_focus, cx);
            }
            // The column, so Esc reaches it (the password field is gone at the confirm).
            Seen::Confirm => window.focus(&self.restore_focus, cx),
            Seen::Checking => {}
        }
    }

    /// ↓/↑ in the backup list: moves the selection, stopping at the ends, and keeps the
    /// row in view. Inert while a task runs.
    fn restore_list_move(&mut self, delta: isize, cx: &mut Context<Self>) {
        let s = self.state.read(cx);
        let count = s.unlock_restore_backups().len();
        if list_inert(s) || count == 0 {
            return;
        }
        let next = self
            .restore_selected
            .min(count - 1)
            .saturating_add_signed(delta)
            .min(count - 1);
        self.restore_selected = next;
        self.restore_scroll.scroll_to_item(next);
        cx.notify();
    }

    /// Enter in the backup list: chooses the selected row, as a click on it does.
    fn restore_list_choose(&mut self, cx: &mut Context<Self>) {
        let s = self.state.read(cx);
        if list_inert(s) {
            return;
        }
        let backups = s.unlock_restore_backups();
        let Some(path) = backups
            .get(self.restore_selected.min(backups.len().saturating_sub(1)))
            .map(|b| b.path.clone())
        else {
            return;
        };
        self.state
            .update(cx, |s, cx| s.choose_unlock_restore_backup(&path, cx));
    }

    /// Enter in the backup password field, or its button.
    pub(super) fn submit_restore_password(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let s = self.state.read(cx);
        if s.busy.is_some()
            || seen(s) != Seen::Password
            || ui::input_is_empty(&self.restore_password, cx)
        {
            return;
        }
        let password = ui::take_for_task(&self.restore_password, window, cx);
        self.state
            .update(cx, |s, cx| s.submit_unlock_restore_password(password, cx));
    }

    /// The link under the card's error line: a quiet link like "Open another vault…".
    pub(super) fn restore_link(&self, cx: &Context<Self>) -> gpui::Div {
        super::quiet_row(
            "unlock-restore-link",
            ui::quiet_link(
                "restore-link",
                RESTORE_LINK,
                "Restore from a backup",
                "",
                true,
                cx,
            )
            .on_click(cx.listener(|this, _, _, cx| {
                this.state.update(cx, |s, cx| s.open_unlock_restore(cx));
            })),
        )
    }

    /// The flow in place of the card's controls.
    pub(super) fn restore_controls(
        &self,
        s: &AppState,
        window: &Window,
        cx: &Context<Self>,
    ) -> gpui::Div {
        let Some(flow) = s.unlock_restore.as_ref() else {
            return ui::v_flex();
        };
        let busy = s.busy == Some(Busy::Restoring);
        // The controls are covered while the password is checked (an unlock) and while
        // a task other than an unlock holds the locked vault, as on the card.
        let covered = super::is_unlocking(s) || super::inert(s);
        // Cancel is the card's quiet link, under the step's primary button, live when
        // "Open another vault…" is.
        let cancel_live = !busy && !covered;
        let cancel = super::quiet_row(
            "unlock-restore-cancel",
            ui::quiet_link(
                "unlock-restore-cancel",
                "Cancel",
                "Cancel",
                "",
                cancel_live,
                cx,
            )
            .track_focus(&self.restore_cancel_focus)
            .debug_selector(|| "unlock-restore-cancel-link".into())
            .on_click(cx.listener(|this, _, _, cx| {
                this.state.update(cx, |s, cx| s.cancel_unlock_restore(cx));
            })),
        );
        let line = |text: &'static str, key: &'static str| {
            div()
                .w_full()
                .text_sm()
                .debug_selector(move || format!("unlock-restore-text {key}"))
                .child(text)
        };
        let mut col = ui::v_flex()
            .w_full()
            .gap(px(12.))
            .track_focus(&self.restore_focus)
            // Esc anywhere in the flow: back to the card's password field. A focused
            // field passes Esc on when it has nothing to dismiss.
            .on_key_down(cx.listener(|this, ev: &gpui::KeyDownEvent, _, cx| {
                if ev.keystroke.key == "escape" && !ev.keystroke.modifiers.modified() {
                    cx.stop_propagation();
                    this.state.update(cx, |s, cx| s.cancel_unlock_restore(cx));
                }
            }));
        match &flow.step {
            UnlockRestoreStep::List => {
                let theme = cx.theme();
                let inert = list_inert(s);
                let backups = s.unlock_restore_backups();
                let selected = self.restore_selected.min(backups.len().saturating_sub(1));
                // The item list's selection colours (05 §2.3): the accent fill while the
                // list has focus, a light tint otherwise.
                let active = self.restore_list_focus.is_focused(window);
                let rows = backups.iter().enumerate().map(|(ix, b)| {
                    let path = b.path.clone();
                    let chosen = ix == selected;
                    let (fg, muted) = if chosen && active {
                        (
                            theme.primary_foreground,
                            theme.primary_foreground.opacity(0.8),
                        )
                    } else {
                        (theme.foreground, theme.muted_foreground)
                    };
                    backup_row(ix, b, muted, window, cx)
                        .id(("unlock-restore-row", ix))
                        .rounded(theme.radius)
                        .text_color(fg)
                        .map(|row| match (chosen, active) {
                            (true, true) => row.bg(theme.primary),
                            (true, false) => row.bg(theme.primary.opacity(0.14)),
                            _ if inert => row,
                            _ => row.hover(|r| r.bg(theme.accent)),
                        })
                        .clickable_when(!inert)
                        .when(!inert, |row| {
                            row.on_click(cx.listener(move |this, _, _, cx| {
                                let path = path.clone();
                                this.state
                                    .update(cx, |s, cx| s.choose_unlock_restore_backup(&path, cx));
                            }))
                        })
                });
                col = col
                    // The rows' times drop " UTC" (owner decision 2026-12-05, option C):
                    // said once, 4 pt under the heading.
                    .child(
                        ui::v_flex()
                            .w_full()
                            .gap(px(4.))
                            .child(line(CHOOSE_BACKUP, "choose"))
                            .child(
                                ui::muted(TIMES_IN_UTC, cx)
                                    .w_full()
                                    .debug_selector(|| "unlock-restore-text utc".into()),
                            ),
                    )
                    .child(
                        // One Tab stop (05 §6), with the item list's key context: ↓/↑
                        // move the selection, Enter chooses it; Esc reaches the column.
                        ui::v_flex()
                            .id("unlock-restore-list")
                            .debug_selector(|| "unlock-restore-list".into())
                            .track_focus(&self.restore_list_focus)
                            .key_context(LIST_CONTEXT)
                            .on_action(cx.listener(|this, _: &NextItem, _, cx| {
                                this.restore_list_move(1, cx);
                            }))
                            .on_action(cx.listener(|this, _: &PrevItem, _, cx| {
                                this.restore_list_move(-1, cx);
                            }))
                            .on_action(cx.listener(|this, _: &FocusDetail, _, cx| {
                                this.restore_list_choose(cx);
                            }))
                            // ⌘C in the list context copies an item's username in the
                            // main list; nothing to copy here.
                            .on_action(|_: &CopyUsername, _, _| {})
                            .w_full()
                            .max_h(px(180.))
                            .overflow_y_scroll()
                            .track_scroll(&self.restore_scroll)
                            .rounded(theme.radius)
                            .map(|el| ui::focus_ring(el, cx))
                            .children(rows),
                    )
                    .child(cancel);
            }
            UnlockRestoreStep::Password { .. } | UnlockRestoreStep::Checking { .. } => {
                // The card's own password field, Restore as its Unlock, Cancel as its
                // quiet link, the reason as its status line.
                let field = super::password_field(
                    &self.restore_password,
                    covered,
                    "unlock-restore-password",
                    flow.failures,
                    s.reduce_motion,
                    "unlock-restore-shake",
                );
                // No loading state of its own: the check runs as an unlock, under the
                // card's "Unlocking…" (no restore task runs at this step).
                let submit = super::primary_button("unlock-restore-submit", SUBMIT, !covered)
                    .on_click(
                        cx.listener(|this, _, window, cx| this.submit_restore_password(window, cx)),
                    );
                col = ui::refuse_plain_copy(col)
                    .child(line(BACKUP_PASSWORD, "password"))
                    .child(field)
                    .when_some(flow.error.clone(), |col, e| {
                        let key = format!("unlock-restore-error {e}");
                        col.child(super::status_line(key, e, cx))
                    })
                    .child(super::control_row("unlock-restore-submit", submit))
                    .child(cancel);
            }
            UnlockRestoreStep::Confirm { .. } => {
                // Full width and default size, as the card's Unlock.
                let button = Button::new("unlock-restore-confirm")
                    .w_full()
                    .label(REPLACE_BUTTON);
                // Running: the loading button, "Restoring…", in the same place, with the
                // 1 px danger border `ui::guarded_confirm` gives the ready button.
                let confirm = if busy {
                    ui::task_button(button.danger().border_1(), true, REPLACING_BUTTON)
                } else {
                    ui::guarded_confirm(button, "unlock-restore-confirm", s.confirm_settled(cx))
                }
                .on_click(cx.listener(|this, _, _, cx| {
                    this.state.update(cx, |s, cx| s.confirm_unlock_restore(cx));
                }));
                col = col
                    .child(line(REPLACE_CONFIRM, "confirm"))
                    .child(confirm)
                    .child(cancel);
            }
        }
        col
    }
}

/// The backup list takes no keys or clicks while a task holds the vault (an unlock, a
/// restore, the lock's save, a key replacement).
fn list_inert(s: &AppState) -> bool {
    s.busy.is_some() || super::inert(s)
}

/// The Settings backups list's tag text (`screens/settings.rs`, private there).
const UNSAVED_TAG: &str = "Unsaved edits";

/// The line under the list's heading: the rows' times are UTC (they drop the suffix).
const TIMES_IN_UTC: &str = "Times in UTC";

/// Padding at both ends of a backup row, selected or not.
const ROW_PAD_X: f32 = 8.;
/// Space between the date and the tag (the Settings row's 8 px gap).
const TAG_GAP: f32 = 8.;
/// The least space a gap shrinks to when the line is tight.
const MIN_GAP: f32 = 4.;
/// Characters of the tag that must show (with the ellipsis) for it to be drawn at all.
const TAG_MIN_CHARS: usize = 4;

/// A row's time without the " UTC" the Settings list adds: `YYYY-MM-DD HH:MM`, from the
/// same timestamp and the same date formatter.
fn short_time(t: std::time::SystemTime) -> String {
    let ms = t
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    let mins = (ms / 60_000) % (24 * 60);
    format!(
        "{} {:02}:{:02}",
        crate::text::date(ms),
        mins / 60,
        mins % 60
    )
}

/// The drawn width of a `ui::notice_badge` holding `text` at the window's rem: the text
/// shaped at the badge's 0.625 rem in the theme font, its 0.375 rem padding each side and
/// 1 px border each side.
pub(super) fn badge_width(text: &str, window: &Window, cx: &gpui::App) -> gpui::Pixels {
    let rem = window.rem_size();
    let run = gpui::TextRun {
        len: text.len(),
        font: gpui::font(cx.theme().font_family.clone()),
        color: gpui::black(),
        background_color: None,
        underline: None,
        strikethrough: None,
    };
    let shaped = window
        .text_system()
        .shape_line(text.to_owned().into(), rem * 0.625, &[run], None)
        .width;
    shaped + rem * 0.75 + px(2.)
}

/// The least width the tag is drawn at: its first [`TAG_MIN_CHARS`] characters and the
/// ellipsis, rounded up.
pub(super) fn tag_min_width(window: &Window, cx: &gpui::App) -> gpui::Pixels {
    let head: String = UNSAVED_TAG.chars().take(TAG_MIN_CHARS).collect();
    (badge_width(&format!("{head}\u{2026}"), window, cx) + px(1.)).ceil()
}

/// One row of the backup list, the Settings row's structure (date, the "Unsaved edits"
/// tag, a spacer, the size), fitted to the card (owner eye check 2026-12-05: with the tag
/// the size ran past the row's right edge at the app's rem). Exactly the list's width;
/// the date (short form, [`short_time`]) and the size never shrink, and the size is the
/// last child, so its right edge is the row's padding on every row. When the line does
/// not fit (the larger text sizes) the gaps shrink first (to [`MIN_GAP`]), then the tag
/// truncates with an ellipsis, down to [`tag_min_width`]; below that it is not drawn: its
/// zone wraps it onto a second line that the zone's one-line height clips (flex lines
/// break on the item's basis, the minimum here, so a fitting tag stays on the first).
/// The caller adds the id, fills and click. Tests find it as `unlock-restore-row <ix>:
/// <tag>`, its parts as `unlock-restore-date <ix>: <time>`, `-tagzone <ix>`, `-tag <ix>`,
/// `-size <ix>`.
fn backup_row(
    ix: usize,
    b: &vault_sync::BackupInfo,
    muted: gpui::Hsla,
    window: &Window,
    cx: &gpui::App,
) -> gpui::Div {
    let tag = (b.kind == vault_sync::BackupKind::Unsaved).then_some(UNSAVED_TAG);
    let time = short_time(b.taken_at);
    let rem = window.rem_size();
    // A notice badge's height: 1.25 line at 0.625 rem, 0.125 rem padding each side, 1 px
    // border each side.
    let badge_h = (rem * 1.03125 + px(2.)).ceil();
    let zone = tag.map(|t| {
        ui::h_flex()
            .flex_1()
            .min_w_0()
            .h(badge_h)
            .flex_wrap()
            .overflow_hidden()
            .debug_selector(move || format!("unlock-restore-tagzone {ix}"))
            // Holds the first line, so a tag that does not fit wraps to the clipped one.
            .child(div().w(px(0.)).h(badge_h))
            .child(
                ui::h_flex()
                    .flex_basis(tag_min_width(window, cx) + px(MIN_GAP))
                    .flex_grow(1.)
                    .min_w_0()
                    .h(badge_h)
                    .overflow_hidden()
                    .child(
                        // The gap gives way first (its huge shrink factor).
                        div().w(px(TAG_GAP)).flex_shrink(1000.).min_w(px(MIN_GAP)),
                    )
                    .child(
                        ui::notice_badge(t, cx)
                            .min_w_0()
                            .truncate()
                            .debug_selector(move || format!("unlock-restore-tag {ix}")),
                    ),
            )
    });
    ui::h_flex()
        .w_full()
        .min_w_0()
        .px(px(ROW_PAD_X))
        .py(px(6.))
        .overflow_hidden()
        .debug_selector(move || format!("unlock-restore-row {ix}: {}", tag.unwrap_or("")))
        .child(
            div()
                .flex_none()
                .text_sm()
                .whitespace_nowrap()
                .debug_selector({
                    let time = time.clone();
                    move || format!("unlock-restore-date {ix}: {time}")
                })
                .child(time),
        )
        .map(|row| match zone {
            Some(zone) => row.child(zone),
            None => row.child(div().flex_1().min_w_0()),
        })
        .child(div().flex_none().w(px(MIN_GAP)))
        .child(
            div()
                .flex_none()
                .text_sm()
                .text_right()
                .whitespace_nowrap()
                .text_color(muted)
                .debug_selector(move || format!("unlock-restore-size {ix}"))
                .child(crate::text::file_size(b.size)),
        )
}
