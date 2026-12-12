//! Settings sheet (specs/05-ui.md §2.5): a dialog with tabs. The Security tab (Touch ID,
//! master password, encryption strength, key rotation) is its own view (`security.rs`).
//!
//! Every preference writes through `AppState::update_settings`, which sanitizes, persists
//! settings.json and takes effect immediately. The selected tab lives in `AppState` so
//! File ▸ Export… and the restore flow can jump to theirs.

use gpui::{
    App, AppContext as _, Context, Entity, InteractiveElement as _, IntoElement,
    ParentElement as _, Render, SharedString, StatefulInteractiveElement as _, Styled as _,
    Subscription, Window, div, prelude::FluentBuilder as _, px,
};
use gpui_component::button::{Button, ButtonVariants as _};
use gpui_component::input::{InputEvent, InputState};
use gpui_component::menu::DropdownMenu as _;
use gpui_component::switch::Switch;
use gpui_component::tab::{Tab, TabBar};
use gpui_component::{ActiveTheme as _, Disableable as _, Icon, Sizable as _};
use gpui_kit_assets::IconName;
use vault_sync::{BackupInfo, BackupKind};

use super::security::SecurityView;
use crate::state::{
    AppState, Appearance, Busy, LoginRow, RestorePrompt, SECURITY_TAB, SYNC_TAB, Settings,
    SyncStatus, TRANSFER_TAB, TextSize,
};
use crate::ui::Clickable as _;
use crate::{cloud, text, ui};

const TABS: [&str; 5] = [
    "General",
    "Security",
    "Sync & Backup",
    "Import / Export",
    "About",
];

/// Text of the red export confirm. The last sentence lists `vault_core::export_csv`'s
/// columns (title, username, password, url, notes, totp; live items only) and what it
/// leaves out (security review 2026-11-28 I-24). The final sentence covers the
/// password and TOTP cells `export_csv` never formula-guards (scan 2026-12-05 finding 1).
/// The masked-field sentence follows the owner decision of 2026-12-07 on finding 34.
pub const EXPORT_WARNING: &str = "The CSV file contains every password in plain text. \
     Anyone who can read the file can read your passwords. The file holds titles, \
     usernames, passwords, one-time-code secrets, URLs and notes only: other fields, tags, \
     history, attachments and Recently Deleted are not exported. A username, URL or notes \
     field that is masked is left out. Do not open it in a spreadsheet app: a password \
     that starts with =, +, - or @ may be run as a formula.";

pub struct SettingsView {
    state: Entity<AppState>,
    /// Master password for restoring a backup.
    restore_input: Entity<InputState>,
    /// The restore task, to clear (and on failure refocus) the field when it ends.
    restore_task: ui::TaskEnd,
    security: Entity<SecurityView>,
    _subscriptions: Vec<Subscription>,
}

/// A Settings backup row's date and its "Unsaved edits" tag, then a spacer (the unlock
/// card's restore list draws its own fitted row, `unlock_restore.rs`, with the same tag
/// and date). Tests find it by `"<key> <ix>: <tag or nothing>"`.
fn backup_line(key: &'static str, ix: usize, b: &BackupInfo, cx: &App) -> gpui::Div {
    // The only tag a row carries (owner decision 2026-12-01).
    let tag = (b.kind == BackupKind::Unsaved).then_some(UNSAVED_TAG);
    ui::h_flex()
        .w_full()
        .min_w_0()
        .py(px(6.))
        .gap(px(8.))
        .debug_selector(move || format!("{key} {ix}: {}", tag.unwrap_or("")))
        .child(div().text_sm().child(text::date_time(b.taken_at)))
        // An orange notice pill (owner report 2026-12-04: the cyan info tag drew 2.33:1
        // light, 2.03:1 dark text): a state the user should notice.
        .children(tag.map(|t| ui::notice_badge(t, cx).flex_none()))
        .child(div().flex_1())
}

impl SettingsView {
    pub fn new(state: Entity<AppState>, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let restore_input = ui::password_input(RESTORE_PLACEHOLDER, window, cx);
        let security = cx.new(|cx| SecurityView::new(state.clone(), window, cx));
        let subscriptions = vec![
            cx.subscribe_in(
                &restore_input,
                window,
                |this, _, ev: &InputEvent, window, cx| {
                    if let InputEvent::PressEnter { .. } = ev {
                        this.submit_restore(window, cx);
                    }
                },
            ),
            // Clear the password field whenever the restore prompt goes away.
            cx.observe_in(&state, window, |this, state, window, cx| {
                let (asking, restoring) = {
                    let s = state.read(cx);
                    let asking = s.sync.restore.as_ref().is_some_and(|r| r.asking_password);
                    (asking, s.busy == Some(Busy::Restoring))
                };
                if !asking && !ui::input_is_empty(&this.restore_input, cx) {
                    ui::clear_input(&this.restore_input, window, cx);
                }
                // No restore running: the dots go (the field was emptied at submit).
                if !restoring {
                    ui::end_task_dots(&this.restore_input, RESTORE_PLACEHOLDER, window, cx);
                }
                if !asking {
                    this.restore_task.forget();
                } else if this.restore_task.ended(restoring) {
                    // Failed with the prompt still up: the field is active again, focused.
                    ui::focus_input(&this.restore_input, window, cx);
                }
                cx.notify();
            }),
        ];
        Self {
            state,
            restore_input,
            restore_task: ui::TaskEnd::default(),
            security,
            _subscriptions: subscriptions,
        }
    }

    fn submit_restore(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        submit_restore(&self.state, &self.restore_input, window, cx);
    }
}

/// Sync & Backup, under the Vault package status line, while this run's device id is
/// temporary (owner decision 2026-12-12, option A).
pub const TEMPORARY_DEVICE_ID: &str = "This Mac's device identity file cannot be read. A \
     temporary identity is used until the file is removed.";

/// Placeholder of the restore prompt's field.
const RESTORE_PLACEHOLDER: &str = "Master password of the backup";

/// Enter or "Restore": moves the password out (the field is cleared at once, as before
/// 2026-12-04) and hands it to the state; while the restore runs the disabled field shows
/// the task dots.
fn submit_restore(
    state: &Entity<AppState>,
    input: &Entity<InputState>,
    window: &mut Window,
    cx: &mut App,
) {
    if ui::input_is_empty(input, cx) || state.read(cx).busy.is_some() {
        return;
    }
    let password = ui::take_for_task(input, window, cx);
    state.update(cx, |s, cx| s.restore_backup(password, cx));
    if state.read(cx).busy != Some(Busy::Restoring) {
        ui::end_task_dots(input, RESTORE_PLACEHOLDER, window, cx);
    }
}

/// Label of "Restore" while the restore runs.
pub const RESTORING: &str = "Restoring\u{2026}";

const DOCK_HINT: &str = "Also hides the menu bar. A padlock in the menu bar opens Vault instead.";
const LOGIN_HINT: &str = "Starts in the menu bar when the Dock icon is off.";

fn auto_lock_label(minutes: Option<u32>) -> SharedString {
    match minutes {
        None => "Never".into(),
        Some(1) => "1 minute".into(),
        Some(m) => format!("{m} minutes").into(),
    }
}

/// Tag on an Unsaved row of the backups lists (Settings and the unlock card's restore
/// list).
pub(crate) const UNSAVED_TAG: &str = "Unsaved edits";

const BACKUP_HINT: &str = "Keeps a copy on this Mac after changes, at most once an hour.";

/// A retention tab: the daily tier's length, `round(30 × m)` days (03 §4, vault-sync `retain`).
fn retention_label(m: f32) -> String {
    format!("{} days", (30.0 * m).round() as u32)
}

/// The retention hint for multiplier `m`: the monthly tier keeps `round(36 × m)` months,
/// shown as months below two years and as whole years from there.
fn retention_hint(m: f32) -> String {
    let months = (36.0 * m).round() as u32;
    let span = if months < 24 {
        format!("{months} months")
    } else {
        format!("{} years", months / 12)
    };
    format!("Older copies thin out to weekly, then monthly for {span}.")
}

/// One labelled settings row: label left, control right. Its divider comes from
/// [`section`]. The label column may shrink below its text width (`min_w_0`) and the
/// control never shrinks, so a wide control wraps the label instead of running past the
/// pane's right edge. The label's test selector is `settings-label {label}`.
fn row(label: &'static str, control: impl IntoElement) -> gpui::Div {
    ui::h_flex()
        .py(px(10.))
        .gap(px(12.))
        .child(
            div()
                .debug_selector(move || format!("settings-label {label}"))
                .flex_1()
                .min_w_0()
                .text_sm()
                .child(label),
        )
        .child(div().flex_none().child(control))
}

/// A [`row`] with a muted hint under it: the label shares the first line with the
/// control, the hint runs under both at the full row width. `tag` names the hint's test
/// selector `settings-{tag}-hint: {hint}` (gpui exposes no painted text to tests: the
/// selector carries the string this element renders), the label `settings-{tag}-label`
/// and the control wrapper `settings-{tag}-control`.
fn hinted_row(
    label: &'static str,
    hint: impl Into<SharedString>,
    tag: &'static str,
    control: impl IntoElement,
    cx: &App,
) -> gpui::Div {
    let hint = hint.into();
    let selector = format!("settings-{tag}-hint: {hint}");
    ui::v_flex()
        .py(px(10.))
        .gap(px(2.))
        .child(
            ui::h_flex()
                .gap(px(12.))
                .items_center()
                .child(
                    div()
                        .debug_selector(move || format!("settings-{tag}-label"))
                        .flex_1()
                        .min_w_0()
                        .text_sm()
                        .child(label),
                )
                .child(
                    div()
                        .flex_none()
                        .debug_selector(move || format!("settings-{tag}-control"))
                        .child(control),
                ),
        )
        .child(
            ui::muted(hint, cx)
                .text_xs()
                .debug_selector(move || selector.clone()),
        )
}

/// A settings row plus whatever hangs under it (an inline form), which sits below the
/// row's divider.
pub(super) type SectionRow = (gpui::Div, Option<gpui::AnyElement>);

/// A group of rows separated by hairlines: every row except the last gets a bottom
/// border. Settings has no footer for a last line to close against, so nothing trails
/// the final row. Each row is tagged `settings-row {name} {index}` for tests.
pub(super) fn section(name: &'static str, rows: Vec<SectionRow>, cx: &App) -> gpui::Div {
    let border = cx.theme().border;
    let last = rows.len().saturating_sub(1);
    ui::v_flex().children(rows.into_iter().enumerate().flat_map(|(ix, (row, below))| {
        let row = row
            .debug_selector(move || format!("settings-row {name} {ix}"))
            .when(ix < last, |r| r.border_b_1().border_color(border))
            .into_any_element();
        std::iter::once(row).chain(below)
    }))
}

/// A tinted inline confirm strip (restore, export).
fn confirm_strip(danger: bool, cx: &App) -> gpui::Div {
    let theme = cx.theme();
    let tint = if danger { theme.danger } else { theme.warning };
    ui::v_flex()
        .gap(px(8.))
        .px(px(12.))
        .py(px(10.))
        .rounded(theme.radius)
        .bg(tint.opacity(0.10))
        .border_1()
        .border_color(tint.opacity(0.35))
}

/// A dropdown button listing `choices`, with the current one checked.
fn choice<T: Copy + PartialEq + 'static>(
    id: &'static str,
    current: T,
    choices: &'static [T],
    label: fn(T) -> SharedString,
    state: &Entity<AppState>,
    apply: fn(&mut Settings, T),
) -> impl IntoElement {
    let state = state.clone();
    Button::new(id)
        .small()
        .label(label(current))
        .icon(Icon::new(IconName::ChevronsUpDown))
        .clickable()
        .dropdown_menu(move |menu, _, _| {
            choices.iter().fold(menu, |menu, value| {
                let (value, state) = (*value, state.clone());
                menu.item(ui::menu_item(
                    label(value),
                    value == current,
                    move |_, _, cx| {
                        state.update(cx, |s, cx| s.update_settings(cx, |st| apply(st, value)));
                    },
                ))
            })
        })
}

/// A segmented control writing the chosen index into the settings.
fn segmented(
    id: &'static str,
    labels: &[&'static str],
    selected: usize,
    state: &Entity<AppState>,
    apply: fn(&mut Settings, usize),
) -> ui::Segmented {
    let state = state.clone();
    ui::segmented(id, labels.iter().copied(), selected).on_select(move |ix, _, cx| {
        state.update(cx, |s, cx| s.update_settings(cx, |st| apply(st, ix)));
    })
}

/// A button that calls `f` on the app state.
fn state_button(
    id: impl Into<gpui::ElementId>,
    label: &'static str,
    state: &Entity<AppState>,
    f: impl Fn(&mut AppState, &mut Context<AppState>) + 'static,
) -> Button {
    let state = state.clone();
    Button::new(id)
        .small()
        .label(label)
        .clickable()
        .on_click(move |_, _, cx| state.update(cx, |s, cx| f(s, cx)))
}

impl SettingsView {
    fn general(&self, cx: &App) -> gpui::Div {
        let settings = self.state.read(cx).settings.clone();
        let state = self.state.clone();
        // Owner order 2026-11-30: Launch at login (when shown), Show in Dock, Auto-lock,
        // then the rest.
        let rest = vec![
            row(
                "Auto-lock after",
                choice(
                    "auto-lock",
                    settings.auto_lock_minutes,
                    &Settings::AUTO_LOCK_CHOICES,
                    auto_lock_label,
                    &self.state,
                    |s, v| s.auto_lock_minutes = v,
                ),
            ),
            row(
                "Lock on sleep, screen lock or user switch",
                Switch::new("lock-on-sleep")
                    .checked(settings.lock_on_sleep)
                    .accessibility_label("Lock on sleep, screen lock or user switch")
                    .clickable()
                    .on_click(move |on, _, cx| {
                        let on = *on;
                        state.update(cx, |s, cx| {
                            s.update_settings(cx, |st| st.lock_on_sleep = on)
                        });
                    }),
            ),
            row(
                "Clear clipboard after",
                choice(
                    "clipboard-clear",
                    settings.clipboard_clear_secs,
                    &Settings::CLIPBOARD_CHOICES,
                    |secs| format!("{secs} seconds").into(),
                    &self.state,
                    |s, v| s.clipboard_clear_secs = v,
                ),
            ),
            row(
                "Appearance",
                segmented(
                    "appearance",
                    &Appearance::ALL.map(Appearance::label),
                    Appearance::ALL
                        .iter()
                        .position(|a| *a == settings.appearance)
                        .unwrap_or(0),
                    &self.state,
                    |st, ix| st.appearance = Appearance::ALL[ix],
                )
                .aria_label("Appearance"),
            ),
            row(
                "Text size",
                segmented(
                    "text-size",
                    &TextSize::ALL.map(TextSize::label),
                    TextSize::ALL
                        .iter()
                        .position(|t| *t == settings.text_size)
                        .unwrap_or(0),
                    &self.state,
                    |st, ix| st.text_size = TextSize::ALL[ix],
                )
                .aria_label("Text size"),
            ),
        ];
        let rows = self
            .login_item_row(cx)
            .into_iter()
            .chain([self.dock_row(cx)])
            .chain(rest)
            .map(|r| (r, None))
            .collect();
        section("general", rows, cx)
    }

    /// "Show Vault in Dock" (04 §5b), always shown, with its hint under the label.
    fn dock_row(&self, cx: &App) -> gpui::Div {
        let state = self.state.clone();
        let switch = Switch::new("show-in-dock")
            .checked(self.state.read(cx).settings.show_in_dock)
            .accessibility_label("Show Vault in Dock")
            .clickable()
            .on_click(move |on, _, cx| {
                let on = *on;
                state.update(cx, |s, cx| s.update_settings(cx, |st| st.show_in_dock = on));
            });
        let control = div()
            .debug_selector(|| "settings-dock-switch".into())
            .child(switch);
        hinted_row("Show Vault in Dock", DOCK_HINT, "dock", control, cx)
    }

    /// "Launch at login" (hidden outside an .app bundle), with its hint under the label.
    fn login_item_row(&self, cx: &App) -> Option<gpui::Div> {
        let control = match self.state.read(cx).login_row() {
            LoginRow::Hidden => return None,
            LoginRow::Toggle(on) => {
                let state = self.state.clone();
                Switch::new("launch-at-login")
                    .checked(on)
                    .accessibility_label("Launch at login")
                    .clickable()
                    .on_click(move |on, _, cx| {
                        let on = *on;
                        state.update(cx, |s, cx| s.set_launch_at_login(on, cx));
                    })
                    .into_any_element()
            }
            LoginRow::NeedsApproval => Button::new("login-items")
                .small()
                .label("Allow in System Settings\u{2026}")
                .clickable()
                .on_click(|_, _, _| vault_macos::open_login_items_settings())
                .into_any_element(),
        };
        Some(hinted_row(
            "Launch at login",
            LOGIN_HINT,
            "login",
            control,
            cx,
        ))
    }

    /// Sync & Backup (§2.5, 03 §4). The path shown and revealed is the `.vault` package.
    /// Under the status line, only while this run's device id is temporary (owner decision
    /// 2026-12-12), [`TEMPORARY_DEVICE_ID`] in the same muted style.
    fn sync(&self, cx: &App) -> gpui::Div {
        let s = self.state.read(cx);
        let theme = cx.theme();
        let Some(path) = s.vault_path.clone() else {
            return ui::v_flex().py(px(10.)).child(ui::muted(
                "Open a vault to see its sync and backup settings.",
                cx,
            ));
        };
        let settings = &s.settings;
        let provider = cloud::provider_label(&path).unwrap_or_else(|| "Local folder".to_owned());
        let saved = s
            .sync
            .last_saved
            .map_or("Not saved this session".to_owned(), |t| {
                format!("Last saved {}", text::date_time(t))
            });
        let watching = if s.is_watching() {
            "watching for changes"
        } else {
            "not watching for changes"
        };
        let status = format!("{saved} \u{b7} {provider} \u{b7} {watching}");
        let sync_error = match &s.sync_status {
            SyncStatus::Error(e) => Some(e.clone()),
            SyncStatus::Idle => None,
        };

        let reveal_path = path.clone();
        // Heading and button share the first line; path, status and error run under
        // them at the full row width, like the other rows' hints.
        let location = ui::v_flex()
            .py(px(10.))
            .gap(px(6.))
            .child(
                ui::h_flex()
                    .gap(px(12.))
                    .items_center()
                    .child(div().flex_1().min_w_0().text_sm().child("Vault package"))
                    .child(
                        div()
                            .flex_none()
                            .debug_selector(|| "settings-reveal-vault".into())
                            .child(
                                Button::new("reveal-vault")
                                    .small()
                                    .label("Reveal in Finder")
                                    .clickable()
                                    .on_click(move |_, _, cx| cx.reveal_path(&reveal_path)),
                            ),
                    ),
            )
            .child(
                div()
                    .debug_selector(|| "settings-vault-path".into())
                    .text_xs()
                    .font_family(theme.mono_font_family.clone())
                    .text_color(theme.muted_foreground)
                    .truncate()
                    .child(crate::persist::path_shown(&path)),
            )
            .child(ui::muted(status, cx))
            .when(s.device_id_temporary, |col| {
                col.child(
                    ui::muted(TEMPORARY_DEVICE_ID, cx)
                        .debug_selector(|| "settings-device-id-temporary".into()),
                )
            })
            .when_some(sync_error, |col, e| {
                col.child(
                    div()
                        .text_sm()
                        .text_color(crate::theme::danger_text(cx))
                        .child(e),
                )
            });

        let enabled_state = self.state.clone();
        let retention_state = self.state.clone();
        let current = Settings::RETENTION_CHOICES
            .iter()
            .position(|m| *m == settings.retention_multiplier)
            .unwrap_or(1);
        let retention = ui::segmented(
            "retention",
            Settings::RETENTION_CHOICES.map(retention_label),
            current,
        )
        .selector("settings-retention-tab")
        .aria_label("Keep daily backups for")
        .on_select(move |ix, _, cx| {
            if let Some(m) = Settings::RETENTION_CHOICES.get(ix).copied() {
                retention_state.update(cx, |s, cx| {
                    s.update_settings(cx, |st| st.retention_multiplier = m)
                });
            }
        });

        let rows = vec![
            location,
            hinted_row(
                "Automatic backups",
                BACKUP_HINT,
                "backup-enabled",
                Switch::new("backup-enabled")
                    .checked(settings.backup_enabled)
                    .accessibility_label("Automatic backups")
                    .clickable()
                    .on_click(move |on, _, cx| {
                        let on = *on;
                        enabled_state.update(cx, |s, cx| {
                            s.update_settings(cx, |st| st.backup_enabled = on)
                        });
                    }),
                cx,
            ),
            hinted_row(
                "Keep daily backups for",
                retention_hint(Settings::RETENTION_CHOICES[current]),
                "retention",
                retention,
                cx,
            ),
            row(
                "Backups",
                state_button("backup-now", "Back up now", &self.state, |s, cx| {
                    s.backup_now(cx)
                }),
            ),
        ];
        ui::v_flex()
            .child(section(
                "sync",
                rows.into_iter().map(|r| (r, None)).collect(),
                cx,
            ))
            .child(self.backups(s, cx))
            .when(s.sync.backups_truncated, |col| {
                col.child(
                    ui::muted(crate::state::BACKUPS_TRUNCATED, cx)
                        .pt(px(6.))
                        .debug_selector(|| "backups-truncated".into()),
                )
            })
    }

    fn backups(&self, s: &AppState, cx: &App) -> gpui::AnyElement {
        if let Some(e) = s.sync.backups_error.clone() {
            return div()
                .text_sm()
                .text_color(crate::theme::danger_text(cx))
                .child(e)
                .into_any_element();
        }
        if s.sync.backups.is_empty() {
            return ui::muted("No backups yet.", cx).into_any_element();
        }
        let rows = s
            .sync
            .backups
            .iter()
            .enumerate()
            .map(|(ix, b)| (self.backup_row(ix, b, s, cx), None))
            .collect();
        section("backups", rows, cx)
            .id("backups")
            .max_h(px(220.))
            .overflow_y_scroll()
            .into_any_element()
    }

    fn backup_row(&self, ix: usize, b: &BackupInfo, s: &AppState, cx: &App) -> gpui::Div {
        let restore = s.sync.restore.as_ref().filter(|r| r.backup == b.path);
        let confirming = s.sync.delete_confirm.as_ref() == Some(&b.path);
        let date = text::date_time(b.taken_at);
        let line = backup_line("backup-row", ix, b, cx);
        // While confirming, the size gives way to the question so the buttons fit.
        let line = if confirming {
            self.delete_confirm(line, cx)
        } else {
            let line = line.child(ui::muted(text::file_size(b.size), cx));
            self.backup_actions(line, ix, b, date, s)
        };
        ui::v_flex()
            .child(line)
            .children(restore.map(|r| self.restore_prompt(r, s, cx)))
    }

    /// The trash button at the right of a backup row.
    fn delete_backup_button(
        &self,
        ix: usize,
        b: &BackupInfo,
        date: impl std::fmt::Display,
        busy: bool,
    ) -> Button {
        let state = self.state.clone();
        let path = b.path.clone();
        ui::icon_button(("delete-backup", ix), IconName::Trash, "Delete backup")
            .accessibility_label(format!("Delete backup from {date}"))
            .disabled(busy)
            .clickable_when(!busy)
            .on_click(move |_, _, cx| {
                state.update(cx, |s, cx| s.request_delete_backup(path.clone(), cx))
            })
    }

    /// Open, Restore… and the trash button at the right of a backup row.
    fn backup_actions(
        &self,
        line: gpui::Div,
        ix: usize,
        b: &BackupInfo,
        date: impl std::fmt::Display,
        s: &AppState,
    ) -> gpui::Div {
        let busy = s.busy.is_some();
        line.child(state_button(("open-backup", ix), "Open", &self.state, {
            let path = b.path.clone();
            move |s, cx| s.open_backup(path.clone(), cx)
        }))
        .child(
            state_button(("restore-backup", ix), "Restore\u{2026}", &self.state, {
                let path = b.path.clone();
                move |s, cx| s.request_restore(path.clone(), cx)
            })
            .disabled(s.locked || busy)
            .clickable_when(!s.locked && !busy)
            .when(s.locked, |b| b.tooltip("Unlock the vault to restore")),
        )
        .child(self.delete_backup_button(ix, b, date, busy))
    }

    /// The row's size and actions replaced by "Delete this backup?" with Cancel / Delete.
    /// The question truncates first at narrow widths; the buttons never shrink.
    fn delete_confirm(&self, line: gpui::Div, cx: &App) -> gpui::Div {
        line.debug_selector(|| "backup-delete-confirm".into())
            .child(
                ui::muted("Delete this backup?", cx)
                    .min_w_0()
                    .flex_shrink(1.)
                    .truncate(),
            )
            .child(
                state_button("backup-delete-cancel", "Cancel", &self.state, |s, cx| {
                    s.cancel_delete_backup(cx)
                })
                .ghost()
                .flex_none(),
            )
            .child(
                ui::guarded_confirm(
                    state_button("backup-delete-ok", "Delete", &self.state, |s, cx| {
                        s.confirm_delete_backup(cx)
                    }),
                    "backup-delete-ok",
                    self.state.read(cx).confirm_settled(cx),
                )
                .flex_none(),
            )
    }

    fn restore_prompt(&self, r: &RestorePrompt, s: &AppState, cx: &App) -> gpui::Div {
        let cancel = state_button("restore-cancel", "Cancel", &self.state, |s, cx| {
            s.cancel_restore(cx)
        })
        .ghost()
        .debug_selector(|| "restore-cancel".into());
        let strip = confirm_strip(true, cx).mb(px(8.));
        if !r.asking_password {
            return strip
                .child(
                    div()
                        .text_sm()
                        .debug_selector(|| "restore-confirm-text".into())
                        .child(crate::state::RESTORE_CONFIRM),
                )
                .child(ui::h_flex().gap(px(8.)).justify_end().child(cancel).child(
                    ui::guarded_confirm(
                        state_button(
                            "restore-confirm",
                            "Replace\u{2026}",
                            &self.state,
                            |s, cx| s.confirm_restore(cx),
                        ),
                        "restore-confirm",
                        s.confirm_settled(cx),
                    ),
                ));
        }
        let busy = s.busy == Some(Busy::Restoring);
        // The restore cannot be cancelled once it runs (Cancel would only hide it).
        let cancel = cancel.disabled(busy).clickable_when(!busy);
        // The master password is the strip's only input: a revealed one is never copied out.
        ui::refuse_plain_copy(strip)
            .child(
                div()
                    .text_sm()
                    .child("Enter the master password this backup was saved with."),
            )
            .child(ui::task_input(&self.restore_input, busy))
            .when_some(r.error.clone(), |col, e| {
                col.child(
                    div()
                        .text_sm()
                        .text_color(crate::theme::danger_text(cx))
                        .child(e),
                )
            })
            .child(
                ui::h_flex().gap(px(8.)).justify_end().child(cancel).child(
                    ui::task_button(
                        Button::new("restore-submit")
                            .danger()
                            .small()
                            .label("Restore"),
                        busy,
                        RESTORING,
                    )
                    .clickable_when(!busy)
                    .on_click({
                        let input = self.restore_input.clone();
                        let state = self.state.clone();
                        move |_, window, cx| submit_restore(&state, &input, window, cx)
                    }),
                ),
            )
    }

    /// Import / Export (§2.5).
    fn transfer(&self, cx: &App) -> gpui::Div {
        let s = self.state.read(cx);
        if !s.main_active() {
            return ui::v_flex()
                .py(px(10.))
                .child(ui::muted("Unlock the vault to import or export items.", cx));
        }
        let export = if s.sync.export_confirm {
            // A pick in a cloud folder (L-12): the confirm names the provider and its
            // button writes that pick instead of opening the panel again.
            let cloud = s.sync.export_cloud.as_ref().map(|c| c.provider.clone());
            let cloud_pick = cloud.is_some();
            confirm_strip(true, cx)
                .mt(px(10.))
                .child(div().text_sm().child(EXPORT_WARNING))
                .when_some(cloud, |strip, provider| {
                    strip.child(
                        div()
                            .debug_selector(|| "export-cloud-hint".into())
                            .text_sm()
                            .font_weight(gpui::FontWeight::SEMIBOLD)
                            .child(crate::state::export_cloud_hint(&provider)),
                    )
                })
                .child(
                    ui::h_flex()
                        .gap(px(8.))
                        .justify_end()
                        .child(
                            state_button("export-cancel", "Cancel", &self.state, |s, cx| {
                                s.set_export_confirm(false, cx)
                            })
                            .ghost(),
                        )
                        .child(
                            if cloud_pick {
                                state_button(
                                    "export-confirm",
                                    "Export Anyway",
                                    &self.state,
                                    |s, cx| {
                                        s.confirm_cloud_export(cx);
                                    },
                                )
                            } else {
                                state_button(
                                    "export-confirm",
                                    "Export\u{2026}",
                                    &self.state,
                                    |s, cx| s.choose_export_path(cx),
                                )
                            }
                            .danger(),
                        ),
                )
        } else {
            div()
        };
        let rows = vec![
            row(
                "Import from CSV",
                state_button("import-csv", "Import CSV\u{2026}", &self.state, |s, cx| {
                    s.choose_import_path(cx)
                }),
            ),
            row(
                "Import from 1Password (1PUX)",
                state_button(
                    "import-1pux",
                    "Import 1PUX\u{2026}",
                    &self.state,
                    |s, cx| s.choose_import_1pux(cx),
                ),
            ),
            row(
                "Export to CSV (unencrypted)",
                state_button("export-csv", "Export CSV\u{2026}", &self.state, |s, cx| {
                    s.set_export_confirm(true, cx)
                }),
            ),
        ];
        section(
            "transfer",
            rows.into_iter().map(|r| (r, None)).collect(),
            cx,
        )
        .child(export)
    }

    fn about(&self, cx: &App) -> gpui::Div {
        ui::v_flex().py(px(10.)).child(ui::muted(
            format!("Vault {}", env!("CARGO_PKG_VERSION")),
            cx,
        ))
    }
}

impl Render for SettingsView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let restoring = self.state.read(cx).busy == Some(Busy::Restoring);
        ui::release_task_focus(restoring, &[&self.restore_input], window, cx);
        let tab = self.state.read(cx).settings_tab.min(TABS.len() - 1);
        let state = self.state.clone();
        let tabs = TabBar::new("settings-tabs")
            .underline()
            .small()
            .selected_index(tab)
            .children(TABS.map(|t| Tab::new().label(t).clickable()))
            .on_click(move |ix: &usize, _, cx| {
                let ix = *ix;
                state.update(cx, |s, cx| {
                    // The running key replacement's progress stays in view.
                    if s.key_replacing() {
                        return;
                    }
                    s.settings_tab = ix;
                    if ix == SYNC_TAB {
                        s.refresh_backups();
                    }
                    cx.notify();
                });
            });
        let body = match tab {
            0 => self.general(cx),
            SYNC_TAB => self.sync(cx),
            SECURITY_TAB => div().child(self.security.clone()),
            TRANSFER_TAB => self.transfer(cx),
            _ => self.about(cx),
        };
        ui::v_flex()
            .gap(px(8.))
            .min_h(px(220.))
            .debug_selector(|| "settings-pane".into())
            .child(tabs)
            .child(body)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use gpui::{TestAppContext, VisualTestContext};
    use gpui_component::Root;
    use vault_core::{Item, KdfParams, SecretString, Uuid};
    use vault_sync::{NoopHooks, SyncedVault};

    use super::*;
    use crate::state::SecurityForm;
    use crate::theme;

    /// I-24: the warning says what the file holds; the column list is checked against
    /// `export_csv`'s header in `state::transfer`'s export test.
    #[test]
    fn export_warning_text() {
        assert_eq!(
            EXPORT_WARNING,
            "The CSV file contains every password in plain text. Anyone who can read the \
             file can read your passwords. The file holds titles, usernames, passwords, \
             one-time-code secrets, URLs and notes only: other fields, tags, history, \
             attachments and Recently Deleted are not exported. A username, URL or notes \
             field that is masked is left out. Do not open it in a spreadsheet app: a \
             password that starts with =, +, - or @ may be run as a formula."
        );
        // Scan 2026-12-05 finding 1: the formula sentence appears exactly once.
        assert_eq!(
            EXPORT_WARNING
                .matches(
                    "Do not open it in a spreadsheet app: a password that starts with =, +, \
                     - or @ may be run as a formula."
                )
                .count(),
            1
        );
    }

    const SECTIONS: [&str; 6] = [
        "general",
        "security",
        "security-advanced",
        "sync",
        "backups",
        "transfer",
    ];

    /// Bounds of `settings-row {name} {ix}`, if rendered.
    fn row_bounds(
        name: &str,
        ix: usize,
        vcx: &mut VisualTestContext,
    ) -> Option<gpui::Bounds<gpui::Pixels>> {
        let key: &'static str = Box::leak(format!("settings-row {name} {ix}").into_boxed_str());
        vcx.debug_bounds(key)
    }

    /// Whether a quad with a bottom border is painted exactly over `bounds`.
    fn has_bottom_border(bounds: gpui::Bounds<gpui::Pixels>, vcx: &mut VisualTestContext) -> bool {
        vcx.update(|window, _| {
            let b = bounds.scale(window.scale_factor());
            let near = |a: gpui::ScaledPixels, c: gpui::ScaledPixels| (a.0 - c.0).abs() < 0.5;
            window.painted_quads().iter().any(|q| {
                near(q.bounds.origin.x, b.origin.x)
                    && near(q.bounds.origin.y, b.origin.y)
                    && near(q.bounds.size.width, b.size.width)
                    && near(q.bounds.size.height, b.size.height)
                    && q.border_widths.bottom.0 > 0.
            })
        })
    }

    /// For every section shown: a divider under each row but the last. Returns the
    /// sections found with their row counts.
    fn check_dividers(vcx: &mut VisualTestContext) -> Vec<(&'static str, usize)> {
        let mut found = Vec::new();
        for name in SECTIONS {
            let rows: Vec<_> = (0..).map_while(|ix| row_bounds(name, ix, vcx)).collect();
            if rows.is_empty() {
                continue;
            }
            let dividers: Vec<bool> = rows.iter().map(|b| has_bottom_border(*b, vcx)).collect();
            let last = rows.len() - 1;
            for (ix, divided) in dividers.iter().enumerate() {
                assert_eq!(
                    *divided,
                    ix < last,
                    "{name} row {ix} of {}: divider {divided}",
                    rows.len()
                );
            }
            found.push((name, rows.len()));
        }
        found
    }

    /// The Sync & Backup tab over a vault with two backups on this Mac, the confirm guard
    /// on (I-21).
    fn guarded_sync_tab(
        dir: &std::path::Path,
        cx: &mut TestAppContext,
    ) -> (Entity<AppState>, VisualTestContext) {
        let mut vault = SyncedVault::create(
            &dir.join("t.vault"),
            &SecretString::new("pw".into()),
            KdfParams::for_tests(),
            Uuid::new_v4(),
            Arc::new(NoopHooks),
        )
        .unwrap();
        let device = vault.device_id();
        for (n, title) in ["GitHub", "GitLab"].into_iter().enumerate() {
            let at = n as u64 + 1;
            vault
                .edit(|v| v.insert(Item::new(title, device, at), at))
                .unwrap();
            vault.save().unwrap();
            crate::state::test_backups_root(&mut vault);
            vault.backup_now().unwrap();
        }
        cx.update(gpui_component::init);
        let state = cx.new(|_| AppState::new(Uuid::new_v4(), Vec::new(), false));
        let window = cx.add_window(|window, cx| {
            theme::apply(window, cx);
            let view = cx.new(|cx| SettingsView::new(state.clone(), window, cx));
            Root::new(view, window, cx)
        });
        let mut vcx = VisualTestContext::from_window(window.into(), cx);
        state.update(&mut vcx, |s, cx| {
            s.install_unlocked_for_tests(vault);
            s.refresh_backups();
            s.open_settings(true, cx);
            s.settings_tab = SYNC_TAB;
            s.confirm_guard = crate::state::CONFIRM_GUARD;
        });
        vcx.run_until_parked();
        (state, vcx)
    }

    /// "Delete this backup?": Delete drawn disabled for 500 ms, then red.
    #[gpui::test]
    fn backup_delete_confirm_is_drawn_disabled_during_the_guard(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, mut vcx) = guarded_sync_tab(dir.path(), cx);
        let backup = state.update(&mut vcx, |s, cx| {
            let backup = s.sync.backups[0].path.clone();
            s.request_delete_backup(backup.clone(), cx);
            backup
        });
        ui::check_guarded_confirm("backup-delete-ok", &mut vcx, |_| !backup.exists());
    }

    /// Restore's "Replace…": drawn disabled for 500 ms, then red.
    #[gpui::test]
    fn restore_replace_is_drawn_disabled_during_the_guard(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, mut vcx) = guarded_sync_tab(dir.path(), cx);
        state.update(&mut vcx, |s, cx| {
            let backup = s.sync.backups[0].path.clone();
            s.request_restore(backup, cx);
        });
        ui::check_guarded_confirm("restore-confirm", &mut vcx, |vcx| {
            state.read_with(vcx, |s, _| {
                s.sync.restore.as_ref().is_some_and(|r| r.asking_password)
            })
        });
    }

    fn show_tab(tab: usize, state: &Entity<AppState>, vcx: &mut VisualTestContext) {
        state.update(vcx, |s, cx| {
            s.settings_tab = tab;
            cx.notify();
        });
        vcx.run_until_parked();
    }

    /// Owner report 2026-12-04 (c): the backup's password stays in its (disabled) field
    /// while the restore runs, Restore reads "Restoring…" and Cancel is inert; a wrong
    /// password re-enables the field cleared and focused, with the error.
    #[gpui::test]
    fn restore_field_is_disabled_while_it_runs(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let mut vault = SyncedVault::create(
            &dir.path().join("t.vault"),
            &SecretString::new("pw".into()),
            KdfParams::for_tests(),
            Uuid::new_v4(),
            Arc::new(NoopHooks),
        )
        .unwrap();
        vault.save().unwrap();
        crate::state::test_backups_root(&mut vault);
        vault.backup_now().unwrap();
        cx.update(gpui_component::init);
        let state = cx.new(|_| AppState::new(Uuid::new_v4(), Vec::new(), false));
        let mut settings = None;
        let window = cx.add_window(|window, cx| {
            theme::apply(window, cx);
            let view = cx.new(|cx| SettingsView::new(state.clone(), window, cx));
            settings = Some(view.clone());
            Root::new(view, window, cx)
        });
        let settings = settings.unwrap();
        let mut vcx = VisualTestContext::from_window(window.into(), cx);
        state.update(&mut vcx, |s, cx| {
            s.install_unlocked_for_tests(vault);
            s.refresh_backups();
            s.open_settings(true, cx);
        });
        vcx.run_until_parked();
        show_tab(SYNC_TAB, &state, &mut vcx);
        state.update(&mut vcx, |s, cx| {
            let backup = s.sync.backups[0].path.clone();
            s.request_restore(backup, cx);
            s.confirm_restore(cx);
        });
        vcx.run_until_parked();
        let input = settings.read_with(&vcx, |v, _| v.restore_input.clone());
        vcx.update(|w, cx| ui::focus_input(&input, w, cx));
        vcx.simulate_input("wrong");
        let work = std::time::Duration::from_secs(2);
        state.update(&mut vcx, |s, _| s.fake_work_time = work);
        vcx.update(|w, cx| settings.update(cx, |v, cx| v.submit_restore(w, cx)));
        vcx.run_until_parked();
        assert_eq!(state.read_with(&vcx, |s, _| s.busy), Some(Busy::Restoring));
        ui::assert_task_field(&input, "wrong".len(), &mut vcx);
        assert!(vcx.debug_bounds("busy-button Restoring\u{2026}").is_some());
        let cancel = vcx.debug_bounds("restore-cancel").expect("Cancel drawn");
        vcx.simulate_click(cancel.center(), gpui::Modifiers::none());
        vcx.run_until_parked();
        assert!(
            state.read_with(&vcx, |s, _| s.sync.restore.is_some()),
            "Cancel inert while it runs"
        );
        state.update(&mut vcx, |s, _| {
            s.fake_work_time = std::time::Duration::ZERO
        });
        vcx.executor().advance_clock(work);
        vcx.run_until_parked();
        let (busy, error) = state.read_with(&vcx, |s, _| {
            (
                s.busy,
                s.sync.restore.as_ref().and_then(|r| r.error.clone()),
            )
        });
        assert_eq!(busy, None);
        assert!(error.is_some(), "the error shows as before");
        ui::assert_task_field_reset(&input, RESTORE_PLACEHOLDER, true, &mut vcx);

        // Again, revealed before submit, and a lock while it runs: locks at once; the
        // field comes back empty, masked, with its placeholder, and is not refocused.
        vcx.update(|w, cx| ui::focus_input(&input, w, cx));
        vcx.simulate_input("again");
        ui::reveal_input(&input, &mut vcx);
        state.update(&mut vcx, |s, _| s.fake_work_time = work);
        vcx.update(|w, cx| settings.update(cx, |v, cx| v.submit_restore(w, cx)));
        vcx.run_until_parked();
        ui::assert_task_field(&input, "again".len(), &mut vcx);
        state.update(&mut vcx, |s, cx| s.lock(cx));
        vcx.run_until_parked();
        assert!(state.read_with(&vcx, |s, _| s.locked));
        state.update(&mut vcx, |s, _| {
            s.fake_work_time = std::time::Duration::ZERO
        });
        vcx.executor().advance_clock(work);
        vcx.run_until_parked();
        assert!(state.read_with(&vcx, |s, _| s.busy.is_none()));
        ui::assert_task_field_reset(&input, RESTORE_PLACEHOLDER, false, &mut vcx);
    }

    /// The owner's screenshot showed a line under the last row of every tab: rows are
    /// separated only between each other, nothing trails the final row of a section.
    #[gpui::test]
    fn no_divider_after_the_last_row(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let mut vault = SyncedVault::create(
            &dir.path().join("t.vault"),
            &SecretString::new("pw".into()),
            KdfParams::for_tests(),
            Uuid::new_v4(),
            Arc::new(NoopHooks),
        )
        .unwrap();
        let device = vault.device_id();
        for (n, title) in ["GitHub", "GitLab", "Codeberg"].into_iter().enumerate() {
            let at = n as u64 + 1;
            vault
                .edit(|v| v.insert(Item::new(title, device, at), at))
                .unwrap();
            vault.save().unwrap();
            crate::state::test_backups_root(&mut vault);
            vault.backup_now().unwrap();
        }

        cx.update(gpui_component::init);
        let state = cx.new(|_| AppState::new(Uuid::new_v4(), Vec::new(), false));
        let mut settings = None;
        let window = cx.add_window(|window, cx| {
            theme::apply(window, cx);
            let view = cx.new(|cx| SettingsView::new(state.clone(), window, cx));
            settings = Some(view.clone());
            Root::new(view, window, cx)
        });
        let settings = settings.unwrap();
        let mut vcx = VisualTestContext::from_window(window.into(), cx);
        state.update(&mut vcx, |s, cx| {
            s.install_unlocked_for_tests(vault);
            s.refresh_backups();
            s.open_settings(true, cx);
        });
        vcx.run_until_parked();

        show_tab(0, &state, &mut vcx);
        let general = check_dividers(&mut vcx);
        assert!(
            matches!(general[..], [("general", n)] if n >= 5),
            "{general:?}"
        );

        // Security with an inline form open (it hangs below its row's divider) and the
        // Advanced section expanded.
        show_tab(SECURITY_TAB, &state, &mut vcx);
        state.update(&mut vcx, |s, cx| {
            s.toggle_security_advanced(cx);
            s.set_security_form(Some(SecurityForm::ChangePassword), cx);
        });
        vcx.run_until_parked();
        assert_eq!(
            check_dividers(&mut vcx),
            [("security", 3), ("security-advanced", 1)]
        );

        show_tab(SYNC_TAB, &state, &mut vcx);
        let sync = check_dividers(&mut vcx);
        assert!(
            matches!(sync[..], [("sync", 4), ("backups", n)] if n >= 2),
            "{sync:?}"
        );
        // The confirm states what a restore does (owner decision 2026-12-02, "A1").
        state.update(&mut vcx, |s, cx| {
            let backup = s.sync.backups[0].path.clone();
            s.request_restore(backup, cx);
        });
        vcx.run_until_parked();
        assert!(vcx.debug_bounds("restore-confirm-text").is_some());
        assert!(crate::state::RESTORE_CONFIRM.contains("Every Mac that syncs this vault"));
        // Restore's backup password: revealed, it never reaches the pasteboard.
        state.update(&mut vcx, |s, cx| s.confirm_restore(cx));
        vcx.run_until_parked();
        let restore = settings.read_with(&vcx, |v, _| v.restore_input.clone());
        ui::assert_revealed_copy_refused(&restore, &mut vcx);
        state.update(&mut vcx, |s, cx| s.cancel_restore(cx));
        vcx.run_until_parked();

        show_tab(TRANSFER_TAB, &state, &mut vcx);
        assert_eq!(check_dividers(&mut vcx), [("transfer", 3)]);

        show_tab(TABS.len() - 1, &state, &mut vcx);
        assert!(check_dividers(&mut vcx).is_empty(), "About has no rows");

        // Locked: lock closes the sheet and it cannot be reopened until unlocked.
        state.update(&mut vcx, |s, cx| {
            s.lock(cx);
            s.open_settings(true, cx);
        });
        vcx.run_until_parked();
        assert!(!state.read_with(&vcx, |s, _| s.settings_open));
    }

    /// Owner order 2026-11-30: "Launch at login", "Show Vault in Dock", "Auto-lock after",
    /// then the rest; each hinted row carries its hint, and toggling Dock flips and
    /// persists `show_in_dock`. Outside an .app bundle the list starts with Dock.
    #[gpui::test]
    fn settings_login_dock_auto_lock_lead_general_and_dock_toggles(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, mut vcx) = general_window(dir.path(), cx);
        state.update(&mut vcx, |s, cx| {
            // Pretend to run from an .app bundle so the login row shows.
            s.login_item = Some(vault_macos::LoginItemStatus::Disabled);
            cx.notify();
        });
        vcx.run_until_parked();

        assert_eq!(general_order(&mut vcx), GENERAL_ORDER);
        let rows = general_rows(&mut vcx);
        assert!(rows[0].bottom() <= rows[1].top());
        let first_top = rows[0].top();

        assert!(state.read_with(&vcx, |s, _| s.settings.show_in_dock));
        let switch = vcx.debug_bounds("settings-dock-switch").unwrap();
        vcx.simulate_click(switch.center(), gpui::Modifiers::none());
        vcx.run_until_parked();
        let settings = state.read_with(&vcx, |s, _| s.settings.clone());
        assert!(!settings.show_in_dock);
        // Tests never write the real support dir; persist through the same functions.
        crate::persist::save_settings_to(dir.path(), &settings);
        assert!(!crate::persist::load_settings_from(dir.path()).show_in_dock);

        // The hint follows the row: still there as "Allow in System Settings…", gone
        // with the row outside an .app bundle.
        let login_hint = "settings-login-hint: Starts in the menu bar when the Dock icon is off.";
        let set_login = |status, vcx: &mut VisualTestContext| {
            state.update(vcx, |s, cx| {
                s.login_item = status;
                cx.notify();
            });
            vcx.run_until_parked();
            vcx.debug_bounds(login_hint).is_some()
        };
        assert!(set_login(
            Some(vault_macos::LoginItemStatus::RequiresApproval),
            &mut vcx
        ));
        assert_eq!(
            general_order(&mut vcx),
            GENERAL_ORDER,
            "approval keeps the slot"
        );
        assert!(!set_login(None, &mut vcx), "no row, no hint");
        // Hidden: the list starts with Dock, nothing left in the login row's place and
        // no divider trails the last row.
        assert_eq!(general_order(&mut vcx), &GENERAL_ORDER[1..]);
        assert_eq!(
            general_rows(&mut vcx)[0].top(),
            first_top,
            "no gap above Dock"
        );
        assert_eq!(
            check_dividers(&mut vcx),
            [("general", GENERAL_ORDER.len() - 1)]
        );
    }

    /// The General tab's rows, top to bottom, with the launch-at-login row shown.
    const GENERAL_ORDER: [&str; 7] = [
        "Launch at login",
        "Show Vault in Dock",
        "Auto-lock after",
        "Lock on sleep, screen lock or user switch",
        "Clear clipboard after",
        "Appearance",
        "Text size",
    ];

    /// The settings view under a root that runs `ui::update_focus_ring`, as the main
    /// window's root does around the real sheet (the segmented controls' ring needs it).
    struct RingRoot(Entity<SettingsView>);

    impl Render for RingRoot {
        fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
            ui::update_focus_ring(window, cx);
            div().size_full().child(self.0.clone())
        }
    }

    /// A settings window on the General tab over a fresh unlocked vault in `dir`.
    fn general_window(
        dir: &std::path::Path,
        cx: &mut TestAppContext,
    ) -> (Entity<AppState>, VisualTestContext) {
        let vault = SyncedVault::create(
            &dir.join("t.vault"),
            &SecretString::new("pw".into()),
            KdfParams::for_tests(),
            Uuid::new_v4(),
            Arc::new(NoopHooks),
        )
        .unwrap();
        cx.update(gpui_component::init);
        let state = cx.new(|_| AppState::new(Uuid::new_v4(), Vec::new(), false));
        let window = cx.add_window(|window, cx| {
            theme::apply(window, cx);
            let view = cx.new(|cx| SettingsView::new(state.clone(), window, cx));
            let root = cx.new(|_| RingRoot(view));
            Root::new(root, window, cx)
        });
        let mut vcx = VisualTestContext::from_window(window.into(), cx);
        state.update(&mut vcx, |s, cx| {
            s.install_unlocked_for_tests(vault);
            s.open_settings(true, cx);
        });
        show_tab(0, &state, &mut vcx);
        (state, vcx)
    }

    fn general_rows(vcx: &mut VisualTestContext) -> Vec<gpui::Bounds<gpui::Pixels>> {
        (0..)
            .map_while(|ix| row_bounds("general", ix, vcx))
            .collect()
    }

    /// The label of each General row, top to bottom: hinted rows by their hint, plain
    /// rows by their label's selector.
    fn general_order(vcx: &mut VisualTestContext) -> Vec<&'static str> {
        let hinted = [
            (
                "Launch at login",
                "settings-login-hint: Starts in the menu bar when the Dock icon is off.",
            ),
            (
                "Show Vault in Dock",
                "settings-dock-hint: Also hides the menu bar. \
                 A padlock in the menu bar opens Vault instead.",
            ),
        ];
        let marks: Vec<(&'static str, gpui::Point<gpui::Pixels>)> = GENERAL_ORDER
            .iter()
            .filter_map(|label| {
                let selector = hinted
                    .iter()
                    .find(|(l, _)| l == label)
                    .map_or_else(|| format!("settings-label {label}"), |(_, s)| s.to_string());
                let key: &'static str = Box::leak(selector.into_boxed_str());
                vcx.debug_bounds(key).map(|b| (*label, b.center()))
            })
            .collect();
        general_rows(vcx)
            .iter()
            .map(|row| {
                let found: Vec<_> = marks.iter().filter(|(_, c)| row.contains(c)).collect();
                assert_eq!(found.len(), 1, "one label per row: {found:?}");
                found[0].0
            })
            .collect()
    }

    /// Quads painted with the theme's ring colour as a border, in window points.
    fn ring_quads(vcx: &mut VisualTestContext) -> Vec<gpui::Bounds<gpui::Pixels>> {
        vcx.update(|window, cx| {
            let ring = cx.theme().ring;
            let scale = window.scale_factor();
            window
                .painted_quads()
                .into_iter()
                .filter(|q| q.border_color == ring && q.border_widths.left.0 > 0.)
                .map(|q| {
                    let b = q.bounds;
                    gpui::Bounds::new(
                        gpui::point(px(b.origin.x.0 / scale), px(b.origin.y.0 / scale)),
                        gpui::size(px(b.size.width.0 / scale), px(b.size.height.0 / scale)),
                    )
                })
                .collect()
        })
    }

    /// The General rows Tab visits, in order: each Tab step's focus ring mapped to the
    /// row holding it (steps outside the rows, like the tab bar, are skipped; repeated
    /// stops in one row, like a segmented control's, count once).
    fn general_tab_order(vcx: &mut VisualTestContext) -> Vec<&'static str> {
        let order = general_order(vcx);
        let rows = general_rows(vcx);
        let mut visited: Vec<&'static str> = Vec::new();
        for step in 0..40 {
            // Nothing focused, "tab" does nothing: the first step is Root's action itself,
            // then real Tabs, so rings that wait for keyboard modality draw.
            if step == 0 {
                vcx.update(|window, cx| window.focus_next(cx));
            } else {
                vcx.simulate_keystrokes("tab");
            }
            vcx.run_until_parked();
            let ring = ring_quads(vcx);
            let Some(ix) = rows
                .iter()
                .position(|r| ring.iter().any(|q| r.contains(&q.center())))
            else {
                continue;
            };
            if visited.last() == Some(&order[ix]) {
                continue;
            }
            if visited.contains(&order[ix]) {
                break; // wrapped around
            }
            visited.push(order[ix]);
        }
        visited
    }

    /// Tab walks the General rows in their visual order, with and without the
    /// launch-at-login row.
    #[gpui::test]
    fn general_tab_order_follows_the_rows(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, mut vcx) = general_window(dir.path(), cx);
        assert_eq!(general_tab_order(&mut vcx), &GENERAL_ORDER[1..]);
        for status in [
            vault_macos::LoginItemStatus::Disabled,
            vault_macos::LoginItemStatus::RequiresApproval,
        ] {
            state.update(&mut vcx, |s, cx| {
                s.login_item = Some(status);
                cx.notify();
            });
            vcx.update(|window, cx| window.blur(cx));
            vcx.run_until_parked();
            assert_eq!(general_tab_order(&mut vcx), GENERAL_ORDER, "{status:?}");
        }
    }

    /// Sync & Backup: "Automatic backups" carries its hint; the retention tabs name the
    /// daily tier in days and the hint under the row follows the selection.
    #[gpui::test]
    fn sync_backup_rows_show_days_and_hints(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let vault = SyncedVault::create(
            &dir.path().join("t.vault"),
            &SecretString::new("pw".into()),
            KdfParams::for_tests(),
            Uuid::new_v4(),
            Arc::new(NoopHooks),
        )
        .unwrap();
        cx.update(gpui_component::init);
        let state = cx.new(|_| AppState::new(Uuid::new_v4(), Vec::new(), false));
        let window = cx.add_window(|window, cx| {
            theme::apply(window, cx);
            let view = cx.new(|cx| SettingsView::new(state.clone(), window, cx));
            Root::new(view, window, cx)
        });
        let mut vcx = VisualTestContext::from_window(window.into(), cx);
        state.update(&mut vcx, |s, cx| {
            s.install_unlocked_for_tests(vault);
            s.open_settings(true, cx);
        });
        show_tab(SYNC_TAB, &state, &mut vcx);

        assert!(
            vcx.debug_bounds(
                "settings-backup-enabled-hint: Keeps a copy on this Mac after changes, \
                 at most once an hour."
            )
            .is_some()
        );
        let tabs: Vec<_> = [
            "settings-retention-tab: 15 days",
            "settings-retention-tab: 30 days",
            "settings-retention-tab: 60 days",
            "settings-retention-tab: 120 days",
        ]
        .into_iter()
        .map(|sel| vcx.debug_bounds(sel).unwrap_or_else(|| panic!("{sel}")))
        .collect();
        assert!(
            tabs.windows(2).all(|w| w[0].right() <= w[1].left()),
            "tabs in order, left to right"
        );

        const THREE_YEARS: &str =
            "settings-retention-hint: Older copies thin out to weekly, then monthly for 3 years.";
        const EIGHTEEN_MONTHS: &str =
            "settings-retention-hint: Older copies thin out to weekly, then monthly for 18 months.";
        let hint = |vcx: &mut VisualTestContext, sel: &'static str| vcx.debug_bounds(sel).is_some();
        assert_eq!(
            state.read_with(&vcx, |s, _| s.settings.retention_multiplier),
            1.0
        );
        assert!(hint(&mut vcx, THREE_YEARS));
        vcx.simulate_click(tabs[0].center(), gpui::Modifiers::none());
        vcx.run_until_parked();
        assert_eq!(
            state.read_with(&vcx, |s, _| s.settings.retention_multiplier),
            0.5
        );
        assert!(hint(&mut vcx, EIGHTEEN_MONTHS));
        assert!(!hint(&mut vcx, THREE_YEARS));
    }

    /// Owner decision 2026-12-01: the list is this Mac's folder as vault-sync lists it,
    /// with "Unsaved edits" the only tag; an entry vault-sync could not validate is not
    /// shown, and neither it nor an unlisted path opens or restores.
    #[gpui::test]
    fn backups_list_tags_only_unsaved_and_hides_unvalidated(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let vault = SyncedVault::create(
            &dir.path().join("t.vault"),
            &SecretString::new("pw".into()),
            KdfParams::for_tests(),
            Uuid::new_v4(),
            Arc::new(NoopHooks),
        )
        .unwrap();
        cx.update(gpui_component::init);
        let state = cx.new(|_| AppState::new(Uuid::new_v4(), Vec::new(), false));
        let window = cx.add_window(|window, cx| {
            theme::apply(window, cx);
            let view = cx.new(|cx| SettingsView::new(state.clone(), window, cx));
            Root::new(view, window, cx)
        });
        let mut vcx = VisualTestContext::from_window(window.into(), cx);
        let folder = state.update(&mut vcx, |s, cx| {
            s.install_unlocked_for_tests(vault);
            s.backup_now(cx);
            s.vault.as_ref().unwrap().backups_vault_dir().unwrap()
        });
        let snapshot = state.read_with(&vcx, |s, _| s.sync.backups[0].path.clone());
        // Older than the snapshot: the list is snapshot, then the Unsaved copy.
        let unsaved = folder.join("t-2020-01-02T00-00-00Z-unsaved.vault.bin");
        let unknown = folder.join("t-2020-01-01T00-00-00Z.vault.bin");
        std::fs::copy(&snapshot, &unsaved).unwrap();
        std::fs::write(&unknown, b"not a vault").unwrap();
        state.update(&mut vcx, |s, cx| {
            s.refresh_backups();
            s.open_settings(true, cx);
        });
        show_tab(SYNC_TAB, &state, &mut vcx);
        let listed: Vec<_> = state.read_with(&vcx, |s, _| {
            s.sync
                .backups
                .iter()
                .map(|b| (b.path.clone(), b.kind))
                .collect()
        });
        assert_eq!(
            listed,
            [
                (snapshot.clone(), BackupKind::Snapshot),
                (unsaved.clone(), BackupKind::Unsaved)
            ],
            "the unvalidated file is not listed"
        );
        assert!(vcx.debug_bounds("backup-row 0: ").is_some());
        assert!(vcx.debug_bounds("backup-row 1: Unsaved edits").is_some());
        assert!(vcx.debug_bounds("backup-row 2: ").is_none());
        // Every listed row opens and restores (L-04 still holds for what is listed).
        state.read_with(&vcx, |s, _| {
            assert!(s.listed_and_validated(&snapshot) && s.listed_and_validated(&unsaved));
        });
        assert_eq!(
            BACKUP_HINT,
            "Keeps a copy on this Mac after changes, at most once an hour."
        );

        let windows = vcx.update(|_, cx| cx.windows().len());
        for path in [unknown.clone(), dir.path().join("elsewhere.vault.bin")] {
            state.update(&mut vcx, |s, cx| {
                s.toast = None;
                s.request_restore(path.clone(), cx);
                assert!(s.sync.restore.is_none(), "no restore prompt");
                s.open_backup(path.clone(), cx);
                assert!(s.toast.is_none(), "nothing to say about a file not shown");
            });
            vcx.run_until_parked();
            assert_eq!(vcx.update(|_, cx| cx.windows().len()), windows, "no viewer");
        }
    }

    /// Owner decision 2026-12-12: the temporary-device-id line sits under the status line
    /// only while the flag is set; without it the row is exactly as tall as before.
    #[gpui::test]
    fn temporary_device_id_line(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let vault = SyncedVault::create(
            &dir.path().join("t.vault"),
            &SecretString::new("pw".into()),
            KdfParams::for_tests(),
            Uuid::new_v4(),
            Arc::new(NoopHooks),
        )
        .unwrap();
        cx.update(gpui_component::init);
        let state = cx.new(|_| AppState::new(Uuid::new_v4(), Vec::new(), false));
        let window = cx.add_window(|window, cx| {
            theme::apply(window, cx);
            let view = cx.new(|cx| SettingsView::new(state.clone(), window, cx));
            Root::new(view, window, cx)
        });
        let mut vcx = VisualTestContext::from_window(window.into(), cx);
        state.update(&mut vcx, |s, cx| {
            s.install_unlocked_for_tests(vault);
            s.open_settings(true, cx);
        });
        vcx.run_until_parked();
        show_tab(SYNC_TAB, &state, &mut vcx);
        let row = |vcx: &mut VisualTestContext| vcx.debug_bounds("settings-row sync 0").unwrap();
        let line = "settings-device-id-temporary";
        let hidden = row(&mut vcx);
        assert!(vcx.debug_bounds(line).is_none());

        let set = |on: bool, vcx: &mut VisualTestContext| {
            state.update(vcx, |s, cx| {
                s.device_id_temporary = on;
                cx.notify();
            });
            vcx.run_until_parked();
        };
        set(true, &mut vcx);
        let shown = row(&mut vcx);
        let text = vcx.debug_bounds(line).expect("line drawn");
        assert!(
            text.top() >= hidden.bottom() - px(10.),
            "under the status line"
        );
        assert!(shown.size.height > hidden.size.height);
        assert_eq!(
            TEMPORARY_DEVICE_ID,
            "This Mac's device identity file cannot be read. A temporary identity is used \
             until the file is removed."
        );
        set(false, &mut vcx);
        assert!(vcx.debug_bounds(line).is_none());
        assert_eq!(row(&mut vcx), hidden, "same height as before");
    }

    #[test]
    fn retention_labels_and_hints_per_choice() {
        let labels = Settings::RETENTION_CHOICES.map(retention_label);
        assert_eq!(labels, ["15 days", "30 days", "60 days", "120 days"]);
        let spans = Settings::RETENTION_CHOICES.map(retention_hint);
        let want = ["18 months", "3 years", "6 years", "12 years"]
            .map(|s| format!("Older copies thin out to weekly, then monthly for {s}."));
        assert_eq!(spans, want);
    }

    /// The owner saw the retention tabs run past the sheet's right edge: in the real
    /// 560 px Settings sheet, at the default and the largest text size, every retention
    /// tab and the Dock switch lie inside the settings pane.
    #[gpui::test]
    fn sync_rows_fit_the_settings_sheet(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        // A long path, so the Vault package row must truncate it beside its button.
        let long = dir
            .path()
            .join("a-folder-name-long-enough-to-overflow-the-settings-sheet-on-its-own")
            .join("and-another-one-just-as-long-to-be-sure-it-never-fits-on-one-line");
        std::fs::create_dir_all(&long).unwrap();
        let vault = SyncedVault::create(
            &long.join("t.vault"),
            &SecretString::new("pw".into()),
            KdfParams::for_tests(),
            Uuid::new_v4(),
            Arc::new(NoopHooks),
        )
        .unwrap();
        let state = cx.new(|_| AppState::new(Uuid::new_v4(), Vec::new(), false));
        cx.update(|cx| {
            gpui_component::init(cx);
            crate::actions::bind_keys(cx);
            crate::actions::register(&state, cx);
        });
        let window = cx.add_window(|window, cx| {
            theme::apply(window, cx);
            let view = cx.new(|cx| crate::root::VaultRoot::new(state.clone(), None, window, cx));
            Root::new(view, window, cx)
        });
        let mut vcx = VisualTestContext::from_window(window.into(), cx);
        state.update(&mut vcx, |s, _| s.install_unlocked_for_tests(vault));
        vcx.run_until_parked();

        for size in [TextSize::Default, TextSize::Larger] {
            state.update(&mut vcx, |s, cx| {
                s.update_settings(cx, |st| st.text_size = size);
                s.settings_tab = SYNC_TAB;
                s.open_settings(true, cx);
            });
            vcx.run_until_parked();
            let pane = vcx
                .debug_bounds("settings-pane")
                .expect("Settings sheet open");
            for sel in [
                "settings-retention-tab: 15 days",
                "settings-retention-tab: 30 days",
                "settings-retention-tab: 60 days",
                "settings-retention-tab: 120 days",
            ] {
                let tab = vcx.debug_bounds(sel).unwrap_or_else(|| panic!("{sel}"));
                assert!(
                    tab.left() >= pane.left() && tab.right() <= pane.right() + px(0.5),
                    "{size:?}: {sel} {tab:?} outside the pane {pane:?}"
                );
            }
            // The tabs sit on the heading line at the controls' edge; the hint runs
            // under them at the full pane width.
            let hint = vcx
                .debug_bounds(
                    "settings-retention-hint: Older copies thin out to weekly, \
                     then monthly for 3 years.",
                )
                .expect("retention hint");
            let bar = vcx.debug_bounds("settings-retention-control").unwrap();
            let row = vcx
                .debug_bounds("settings-row sync 2")
                .expect("retention row");
            assert!(
                (hint.left() - pane.left()).abs() < px(1.),
                "{size:?}: hint {hint:?} does not start at the pane's left {pane:?}"
            );
            assert!(
                hint.top() >= bar.bottom(),
                "{size:?}: hint {hint:?} not under the tabs {bar:?}"
            );
            // The label wraps beside the 4-segment bar; the bar is centred on it and
            // starts no higher than the row's 10 px top padding.
            let label = vcx.debug_bounds("settings-retention-label").unwrap();
            assert!(
                (bar.center().y - label.center().y).abs() < px(1.5)
                    && bar.top() >= row.top() + px(9.5),
                "{size:?}: tabs {bar:?} not on the heading line {label:?} of {row:?}"
            );
            assert!(
                (pane.right() - bar.right()).abs() < px(1.),
                "{size:?}: tab bar ends at {:?}, pane at {:?}",
                bar.right(),
                pane.right()
            );
            // The long path truncates at the full row width; Reveal in Finder stays on
            // the heading line.
            let path = vcx.debug_bounds("settings-vault-path").unwrap();
            assert!(
                (pane.right() - path.right()).abs() < px(1.),
                "{size:?}: path ends at {:?}, pane at {:?}",
                path.right(),
                pane.right()
            );
            let reveal = vcx.debug_bounds("settings-reveal-vault").unwrap();
            let package = vcx
                .debug_bounds("settings-row sync 0")
                .expect("package row");
            assert!(
                reveal.left() >= pane.left() && reveal.right() <= pane.right() + px(0.5),
                "{size:?}: Reveal in Finder {reveal:?} outside the pane {pane:?}"
            );
            assert!(
                (reveal.top() - package.top() - px(10.)).abs() < px(3.),
                "{size:?}: Reveal in Finder {reveal:?} not on the heading line of {package:?}"
            );
            state.update(&mut vcx, |s, cx| {
                s.settings_tab = 0;
                cx.notify();
            });
            vcx.run_until_parked();
            let switch = vcx.debug_bounds("settings-dock-switch").unwrap();
            assert!(
                switch.right() <= pane.right() + px(0.5),
                "{size:?}: Dock switch {switch:?} outside the pane {pane:?}"
            );
        }
    }
}
