//! Settings ▸ Security tab (specs/05-ui.md §2.5).
//!
//! Rows: while the unlocked vault is not the one this Mac's saved settings belong to (L-39),
//! "Use this vault on this Mac" with its danger confirm and password prompt;
//! Touch ID (toggle; turning it off asks for the master password), master password
//! with an inline change form, encryption strength with an inline re-calibrate prompt, and an "Advanced"
//! disclosure holding the red rotate-vault-key confirm. The state lives in
//! `AppState::security`; this view owns only the password inputs and clears them whenever
//! their form closes.

use std::time::SystemTime;

use gpui::{
    AnyElement, App, ClipboardItem, Context, Entity, InteractiveElement as _, IntoElement,
    ParentElement as _, Render, Styled as _, Subscription, Window, div,
    prelude::FluentBuilder as _, px,
};
use gpui_component::button::{Button, ButtonVariants as _};
use gpui_component::checkbox::Checkbox;
use gpui_component::input::{InputEvent, InputState};
use gpui_component::progress::Progress;
use gpui_component::spinner::Spinner;
use gpui_component::switch::Switch;
use gpui_component::{ActiveTheme as _, Disableable as _, Icon, Sizable as _};
use gpui_kit_assets::IconName;
use vault_core::{ExposeSecret as _, SecretString};

use super::settings::{SectionRow, section};
use crate::state::diagnostics::{DIAGNOSTICS_COPIED, Host, diagnostics_text};
use crate::state::{
    AppState, Busy, KeyReplacement, REPLACE_KEY_HINT, REPLACE_KEY_LABEL, ROTATE_HINT, SECURITY_TAB,
    SecurityForm, USE_OLD_FILE, USE_THIS_VAULT, USE_THIS_VAULT_PROMPT,
};
use crate::ui::{self, Clickable as _};

/// Text of the red rotate confirm.
pub const ROTATE_WARNING: &str = "Rotating replaces the key that encrypts every item. \
     Other Macs must re-enter the master password, and Touch ID must be set up again.";

/// Muted line under the change-password form (security review 2026-11-26 L-03; the
/// 2026-11-28 wording, owner decision L-29 option A): older copies keep the old password
/// whether or not the key is replaced.
pub const OLD_PASSWORD_HINT: &str =
    "Older copies of the vault (backups, cloud history) still open with the old password.";

/// The task each form runs (05 §2.5 "Forms while their task runs"): its fields are
/// disabled and its button loading while this is `busy`.
fn task_of(form: SecurityForm, busy: Option<Busy>) -> bool {
    match form {
        SecurityForm::ChangePassword => {
            matches!(busy, Some(Busy::ChangingPassword | Busy::RotatingKey))
        }
        SecurityForm::Recalibrate => busy == Some(Busy::Recalibrating),
        SecurityForm::RotateKey => busy == Some(Busy::RotatingKey),
        SecurityForm::DisableTouchId => busy == Some(Busy::DisablingTouchId),
        SecurityForm::UseThisVault => busy == Some(Busy::UsingThisVault),
    }
}

/// Button labels while a form's task runs.
pub const MEASURING: &str = "Measuring this Mac\u{2026}";
pub const CHANGING_PASSWORD: &str = "Changing password\u{2026}";
pub const TURNING_OFF_TOUCH_ID: &str = "Turning off Touch ID\u{2026}";
pub const CHECKING_PASSWORD: &str = "Checking password\u{2026}";
pub const ENABLING_TOUCH_ID: &str = "Enabling Touch ID\u{2026}";

/// Placeholders of the form fields (put back when a task's dots go).
const CURRENT_PLACEHOLDER: &str = "Current master password";
const PROMPT_PLACEHOLDER: &str = "Master password";

/// What a single-password prompt does with the password.
type Submit = fn(&mut AppState, SecretString, &mut Context<AppState>);

/// One master-password prompt: shown while `form` is open, cleared when it closes,
/// Enter or its button submits.
struct Prompt {
    form: SecurityForm,
    input: Entity<InputState>,
    submit: Submit,
}

const PROMPTS: [(SecurityForm, Submit); 4] = [
    (SecurityForm::Recalibrate, |s, pw, cx| {
        s.recalibrate_kdf(pw, cx)
    }),
    (SecurityForm::RotateKey, |s, pw, cx| s.rotate_key(pw, cx)),
    (SecurityForm::DisableTouchId, |s, pw, cx| {
        s.disable_touch_id(pw, cx)
    }),
    (SecurityForm::UseThisVault, |s, pw, cx| {
        s.use_this_vault(pw, cx)
    }),
];

/// Subscribes `f` to Enter in `input`.
fn on_enter(
    input: &Entity<InputState>,
    window: &mut Window,
    cx: &mut Context<SecurityView>,
    f: impl Fn(&mut SecurityView, &mut Window, &mut Context<SecurityView>) + 'static,
) -> Subscription {
    cx.subscribe_in(
        input,
        window,
        move |this, _, ev: &InputEvent, window, cx| {
            if let InputEvent::PressEnter { .. } = ev {
                f(this, window, cx);
            }
        },
    )
}

pub struct SecurityView {
    state: Entity<AppState>,
    current: Entity<InputState>,
    new: Entity<InputState>,
    confirm: Entity<InputState>,
    /// The single master-password prompts: re-calibrate, rotate, turn Touch ID off.
    prompts: Vec<Prompt>,
    /// Live strength and confirmation checks on the new password.
    check: ui::MasterPasswordCheck,
    /// The "Use this vault on this Mac" prompt was showing at the last state change: it
    /// takes the focus when it appears (it is opened from the main window's strip).
    use_prompt_shown: bool,
    /// The open form's task, to clear (and on failure refocus) its fields when it ends.
    task: ui::TaskEnd,
    _subscriptions: Vec<Subscription>,
}

impl SecurityView {
    pub fn new(state: Entity<AppState>, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let current = ui::password_input(CURRENT_PLACEHOLDER, window, cx);
        let new = ui::password_input("New master password", window, cx);
        let confirm = ui::password_input("Confirm new master password", window, cx);
        let prompts: Vec<Prompt> = PROMPTS
            .iter()
            .map(|&(form, submit)| Prompt {
                form,
                input: ui::password_input(PROMPT_PLACEHOLDER, window, cx),
                submit,
            })
            .collect();

        let mut subscriptions = vec![
            cx.subscribe_in(&new, window, |this, _, ev: &InputEvent, window, cx| {
                if matches!(ev, InputEvent::Change) {
                    this.check.edited(&this.new, window, cx);
                    this.recheck(cx);
                }
            }),
            cx.subscribe_in(&confirm, window, |this, _, ev: &InputEvent, _, cx| {
                if matches!(ev, InputEvent::Change) {
                    this.recheck(cx);
                }
            }),
            cx.observe_in(&state, window, |this, state, window, cx| {
                let (form, visible, unlocked, use_confirmed, busy) = {
                    let s = state.read(cx);
                    (
                        s.security.form,
                        s.settings_open && s.settings_tab == SECURITY_TAB,
                        !s.locked,
                        s.security.use_confirmed,
                        s.busy,
                    )
                };
                let form = form.filter(|_| visible);
                let running = form.is_some_and(|f| task_of(f, busy));
                // No task (it ended, failed at once, or the form went away): the submitted
                // fields drop their dots and are enabled again. They were emptied at submit.
                if !running {
                    this.end_dots(window, cx);
                }
                match form {
                    // Ended with the form still open: a failure. The first field (already
                    // empty) takes the focus; Change password keeps new and confirm.
                    Some(f) if this.task.ended(running) => {
                        if let Some(first) = this.first_input(f) {
                            ui::focus_input(&first, window, cx);
                        }
                    }
                    Some(_) => {}
                    // The form went away: a task ending later must not act on the next one.
                    None => this.task.forget(),
                }
                let use_prompt = form == Some(SecurityForm::UseThisVault) && use_confirmed;
                if use_prompt
                    && !std::mem::replace(&mut this.use_prompt_shown, true)
                    && let Some(input) = this.prompt(SecurityForm::UseThisVault)
                {
                    ui::focus_input(input, window, cx);
                }
                this.use_prompt_shown = use_prompt;
                if form != Some(SecurityForm::ChangePassword) {
                    this.clear_change_form(window, cx);
                }
                for p in &this.prompts {
                    if form != Some(p.form) {
                        clear(&p.input, window, cx);
                    }
                }
                // "On tab open": measure once per KDF params while the tab is visible.
                if visible && unlocked {
                    state.update(cx, |s, cx| s.measure_kdf(cx));
                }
                cx.notify();
            }),
        ];
        for input in [&current, &new, &confirm] {
            subscriptions.push(on_enter(input, window, cx, Self::submit_change));
        }
        for p in &prompts {
            let form = p.form;
            subscriptions.push(on_enter(&p.input, window, cx, move |this, w, cx| {
                this.submit_prompt(form, w, cx)
            }));
        }

        Self {
            state,
            current,
            new,
            confirm,
            prompts,
            check: ui::MasterPasswordCheck::default(),
            use_prompt_shown: false,
            task: ui::TaskEnd::default(),
            _subscriptions: subscriptions,
        }
    }

    fn clear_change_form(&mut self, window: &mut Window, cx: &mut App) {
        clear(&self.current, window, cx);
        clear(&self.new, window, cx);
        clear(&self.confirm, window, cx);
        self.check.reset(&self.new, window, cx);
    }

    /// Puts back the placeholders the submitted fields' task dots replaced.
    fn end_dots(&self, window: &mut Window, cx: &mut App) {
        ui::end_task_dots(&self.current, CURRENT_PLACEHOLDER, window, cx);
        // New/confirm keep their text and placeholder; only the disabled flag goes.
        for input in [&self.new, &self.confirm] {
            ui::enable_input(input, cx);
        }
        for p in &self.prompts {
            ui::end_task_dots(&p.input, PROMPT_PLACEHOLDER, window, cx);
        }
    }

    fn first_input(&self, form: SecurityForm) -> Option<Entity<InputState>> {
        match form {
            SecurityForm::ChangePassword => Some(self.current.clone()),
            f => self.prompt(f).cloned(),
        }
    }

    fn recheck(&mut self, cx: &mut Context<Self>) {
        self.check.refresh(&self.new, &self.confirm, cx);
        cx.notify();
    }

    fn suggest(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.check.suggest(&self.new, &self.confirm, window, cx);
        cx.notify();
    }

    fn open(&mut self, form: Option<SecurityForm>, window: &mut Window, cx: &mut Context<Self>) {
        self.state.update(cx, |s, cx| s.set_security_form(form, cx));
        let first = match form {
            Some(SecurityForm::ChangePassword) => Some(&self.current),
            Some(f) => self.prompt(f),
            None => None,
        };
        if let Some(input) = first {
            ui::focus_input(input, window, cx);
        }
    }

    fn submit_change(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.state.read(cx).busy.is_some() || ui::input_is_empty(&self.current, cx) {
            return;
        }
        // Below the minimum: the button is disabled and the reason shows under the meter,
        // so Enter does nothing either. Empty and mismatched fields still reach the state's
        // own checks, which explain themselves.
        self.check.refresh(&self.new, &self.confirm, cx);
        if self.check.too_weak() {
            cx.notify();
            return;
        }
        let new = ui::input_secret(&self.new, cx);
        let confirm = ui::input_secret(&self.confirm, cx);
        // The current password is cleared at once and shows dots while the task runs;
        // new/confirm stay (in their inputs, as before 2026-12-04) so a mismatch or a
        // wrong current password can be fixed without retyping them, re-masked and
        // disabled meanwhile. All three clear when the form closes, and at once for a key
        // replacement, whose form gives way to the progress line.
        let current = ui::take_for_task(&self.current, window, cx);
        for input in [&self.new, &self.confirm] {
            input.update(cx, |s, cx| s.set_masked(true, window, cx));
        }
        let replacing = self.state.read(cx).security.replace_key
            && !new.expose_secret().is_empty()
            && new.expose_secret() == confirm.expose_secret();
        self.state.update(cx, |s, cx| {
            s.change_master_password(current, new, confirm, cx)
        });
        if replacing {
            self.clear_change_form(window, cx);
        }
        if !task_of(SecurityForm::ChangePassword, self.state.read(cx).busy) {
            // Refused at once (a mismatch): no dots.
            ui::end_task_dots(&self.current, CURRENT_PLACEHOLDER, window, cx);
        }
    }

    fn prompt(&self, form: SecurityForm) -> Option<&Entity<InputState>> {
        self.prompts
            .iter()
            .find(|p| p.form == form)
            .map(|p| &p.input)
    }

    /// Moves the prompt's password out (the field is cleared at once), then hands it to
    /// the state.
    fn submit_prompt(&mut self, form: SecurityForm, window: &mut Window, cx: &mut Context<Self>) {
        let Some(p) = self.prompts.iter().find(|p| p.form == form) else {
            return;
        };
        let (submit, input) = (p.submit, p.input.clone());
        if ui::input_is_empty(&input, cx) {
            return;
        }
        // Cleared at once, as before; dots stand in while the task runs.
        let password = ui::take_for_task(&input, window, cx);
        self.state.update(cx, |s, cx| submit(s, password, cx));
        if !task_of(form, self.state.read(cx).busy) {
            ui::end_task_dots(&input, PROMPT_PLACEHOLDER, window, cx);
        }
    }
}

/// "Copy diagnostics": an ordinary pasteboard write (not the concealed secret path, no
/// clear timer), then the window toast.
fn copy_diagnostics(state: &Entity<AppState>, cx: &mut App) {
    let text = {
        let s = state.read(cx);
        diagnostics_text(s, SystemTime::now(), &Host::probe(s))
    };
    cx.write_to_clipboard(ClipboardItem::new_string(text));
    state.update(cx, |s, cx| s.show_toast(DIAGNOSTICS_COPIED, cx));
}

fn clear(input: &Entity<InputState>, window: &mut Window, cx: &mut App) {
    if !ui::input_is_empty(input, cx) {
        ui::clear_input(input, window, cx);
    }
}

/// A labelled row: label (with an optional caption) left, control right. Its divider
/// comes from [`section`].
fn row(label: &'static str, caption: Option<String>, control: AnyElement, cx: &App) -> gpui::Div {
    ui::h_flex()
        .py(px(10.))
        .gap(px(12.))
        .child(
            ui::v_flex()
                .flex_1()
                // A long caption wraps instead of pushing the control out of the sheet.
                .min_w_0()
                .gap(px(2.))
                .child(
                    div()
                        .text_sm()
                        .debug_selector(move || format!("row-label {label}"))
                        .child(label),
                )
                .when_some(caption, |col, c| {
                    col.child(
                        ui::muted(c, cx)
                            .text_xs()
                            .debug_selector(move || format!("row-caption {label}")),
                    )
                }),
        )
        .child(control)
}

/// A tinted strip under a row holding an inline form.
fn strip(danger: bool, cx: &App) -> gpui::Div {
    let theme = cx.theme();
    let tint = if danger { theme.danger } else { theme.border };
    ui::v_flex()
        .gap(px(8.))
        .my(px(8.))
        .px(px(12.))
        .py(px(10.))
        .rounded(theme.radius)
        .bg(tint.opacity(if danger { 0.10 } else { 0.25 }))
        .border_1()
        .border_color(tint.opacity(0.5))
}

fn error_line(error: Option<gpui::SharedString>, cx: &App) -> Option<gpui::Div> {
    error.map(|e| {
        div()
            .text_sm()
            .text_color(crate::theme::danger_text(cx))
            .child(e)
    })
}

fn notice_line(notice: Option<gpui::SharedString>, cx: &App) -> Option<gpui::Div> {
    notice.map(|n| {
        let key = n.clone();
        ui::muted(n, cx).debug_selector(move || format!("security-notice {key}"))
    })
}

/// What a form's strip shows while a key replacement runs (05 §2.5): the status line, a
/// determinate bar and Cancel while it is still live.
fn replacing_view(
    r: &KeyReplacement,
    danger: bool,
    state: &Entity<AppState>,
    cx: &App,
) -> gpui::Div {
    let status = r.status();
    let key = status.clone();
    let state = state.clone();
    strip(danger, cx)
        .child(
            div()
                .text_sm()
                .debug_selector(move || format!("reseal-status {key}"))
                .child(status),
        )
        .child(
            ui::h_flex()
                .gap(px(8.))
                .child(
                    div().flex_1().min_w_0().child(
                        Progress::new("reseal-progress")
                            .value(r.percent())
                            .accessibility_label("Re-encrypting attachments"),
                    ),
                )
                .when(!r.control.is_final(), |row| {
                    let live = r.cancellable();
                    row.child(
                        Button::new("reseal-cancel")
                            .debug_selector(|| "reseal-cancel".into())
                            .ghost()
                            .small()
                            .label("Cancel")
                            .disabled(!live)
                            .clickable_when(live)
                            .on_click(move |_, _, cx| {
                                state.update(cx, |s, cx| s.cancel_key_replacement(cx))
                            }),
                    )
                }),
        )
}

impl SecurityView {
    /// The Touch ID toggle (04 §2 policy: on only after a password unlock in this
    /// session) plus the password prompt for turning it off.
    fn touch_id_row(&self, cx: &mut Context<Self>) -> SectionRow {
        let s = self.state.read(cx);
        let enabled = s.touch_enabled();
        let stale = s.touch_stale();
        let blocker = s.touch_enable_blocker();
        let busy = s.busy;
        let disabling = s.security.form == Some(SecurityForm::DisableTouchId);
        let error = s.security.error.clone().filter(|_| disabling);
        let caption = if enabled {
            Some(
                "The master password is still required after a restart, every 7 days and \
                 after 5 failed attempts."
                    .to_owned(),
            )
        } else if stale {
            Some("Touch ID must be set up again.".to_owned())
        } else {
            blocker.filter(|_| !s.locked).map(str::to_owned)
        };
        let switch_off = !enabled && blocker.is_some();
        let toggle = Switch::new("touch-id")
            .checked(enabled)
            .disabled(busy.is_some() || switch_off || disabling)
            .clickable_when(!(busy.is_some() || switch_off || disabling))
            .accessibility_label("Unlock with Touch ID")
            .when_some(blocker.filter(|_| switch_off), |sw, why| sw.tooltip(why))
            .on_click(cx.listener(|this, on: &bool, w, cx| {
                if *on {
                    this.state.update(cx, |s, cx| s.enable_touch_id(cx));
                } else {
                    this.open(Some(SecurityForm::DisableTouchId), w, cx);
                }
            }));
        let toggle = ui::h_flex()
            .gap(px(8.))
            .when(busy == Some(Busy::EnablingTouchId), |r| {
                r.child(Spinner::new().small()).child(
                    ui::muted(ENABLING_TOUCH_ID, cx)
                        .text_xs()
                        .debug_selector(|| format!("busy-label {ENABLING_TOUCH_ID}")),
                )
            })
            .child(toggle)
            .into_any_element();
        let touch_row = row("Unlock with Touch ID", caption, toggle, cx);
        if !disabling {
            return (touch_row, None);
        }
        let working = busy == Some(Busy::DisablingTouchId);
        let prompt = ui::refuse_plain_copy(strip(false, cx))
            .child(
                div()
                    .text_sm()
                    .child("Enter your master password to turn off Touch ID."),
            )
            .children(
                self.prompt(SecurityForm::DisableTouchId)
                    .map(|i| ui::task_input(i, working)),
            )
            .children(error_line(error, cx))
            .child(
                ui::h_flex()
                    .gap(px(8.))
                    .justify_end()
                    .child(
                        Button::new("touch-off-cancel")
                            .ghost()
                            .small()
                            .label("Cancel")
                            .disabled(working)
                            .clickable_when(!working)
                            .on_click(cx.listener(|this, _, w, cx| this.open(None, w, cx))),
                    )
                    .child(
                        ui::task_button(
                            Button::new("touch-off-submit")
                                .primary()
                                .small()
                                .label("Turn Off"),
                            working,
                            TURNING_OFF_TOUCH_ID,
                        )
                        .clickable_when(!working)
                        .on_click(cx.listener(|this, _, w, cx| {
                            this.submit_prompt(SecurityForm::DisableTouchId, w, cx)
                        })),
                    ),
            );
        (touch_row, Some(prompt.into_any_element()))
    }

    /// The "Use this vault on this Mac" row (L-39), shown while the vault is foreign to this
    /// Mac's saved settings: its caption is the strip's text; the button opens the danger
    /// confirm (an older file) or straight the password prompt.
    fn use_vault_row(&self, cx: &mut Context<Self>) -> Option<SectionRow> {
        let s = self.state.read(cx);
        let open = s.security.form == Some(SecurityForm::UseThisVault);
        let strip_up = s.foreign_strip();
        if strip_up.is_none() && !open {
            return None;
        }
        let busy = s.busy;
        let working = busy == Some(Busy::UsingThisVault);
        let confirmed = s.security.use_confirmed;
        let error = s.security.error.clone().filter(|_| open);
        let confirm_text = s.use_confirm_message();
        let settled = s.confirm_settled(cx);
        let button = Button::new("use-vault")
            .small()
            .label(format!("{USE_THIS_VAULT}\u{2026}"))
            .disabled(busy.is_some() || open)
            .clickable_when(!(busy.is_some() || open))
            .on_click(cx.listener(|this, _, _, cx| {
                this.state.update(cx, |s, cx| s.request_use_this_vault(cx))
            }));
        let row = row(
            USE_THIS_VAULT,
            strip_up.map(|f| f.message().to_owned()),
            button.into_any_element(),
            cx,
        );
        if !open {
            return Some((row, None));
        }
        let cancel = |id: &'static str, cx: &mut Context<Self>| {
            Button::new(id)
                .ghost()
                .small()
                .label("Cancel")
                .disabled(working)
                .clickable_when(!working)
                .on_click(cx.listener(|this, _, w, cx| this.open(None, w, cx)))
        };
        let form = if !confirmed {
            // Always the danger confirm first (owner decision 2026-11-30).
            strip(true, cx)
                .child(
                    div()
                        .text_sm()
                        .debug_selector(|| "use-vault-confirm".into())
                        .child(confirm_text),
                )
                .child(
                    ui::h_flex()
                        .gap(px(8.))
                        .justify_end()
                        .child(cancel("use-vault-confirm-cancel", cx))
                        .child(
                            ui::guarded_confirm(
                                Button::new("use-vault-old-file")
                                    .small()
                                    .label(USE_OLD_FILE),
                                "use-vault-old-file",
                                settled,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.state.update(cx, |s, cx| s.confirm_use_old_file(cx))
                            })),
                        ),
                )
        } else {
            ui::refuse_plain_copy(strip(false, cx))
                .child(div().text_sm().child(USE_THIS_VAULT_PROMPT))
                .children(
                    self.prompt(SecurityForm::UseThisVault)
                        .map(|i| ui::task_input(i, working)),
                )
                .children(error_line(error, cx))
                .child(
                    ui::h_flex()
                        .gap(px(8.))
                        .justify_end()
                        .child(cancel("use-vault-cancel", cx))
                        .child(
                            ui::task_button(
                                Button::new("use-vault-submit")
                                    .primary()
                                    .small()
                                    .label("Use This Vault")
                                    .debug_selector(|| "use-vault-submit".into()),
                                working,
                                CHECKING_PASSWORD,
                            )
                            .clickable_when(!working)
                            .on_click(cx.listener(|this, _, w, cx| {
                                this.submit_prompt(SecurityForm::UseThisVault, w, cx)
                            })),
                        ),
                )
        };
        Some((row, Some(form.into_any_element())))
    }

    fn change_form(
        &self,
        busy: bool,
        error: Option<gpui::SharedString>,
        cx: &mut Context<Self>,
    ) -> gpui::Div {
        let ready = self.check.ready() && !ui::input_is_empty(&self.current, cx);
        let (replace_key, notice) = {
            let s = self.state.read(cx);
            (s.security.replace_key, s.security.notice.clone())
        };
        let toggle = self.state.clone();
        // Every input here is a master password: a revealed one is never copied out.
        ui::refuse_plain_copy(strip(false, cx))
            .child(ui::task_input(&self.current, busy))
            .child(ui::task_input(&self.new, busy))
            .child(ui::master_password_feedback(
                &self.check,
                "change-suggest",
                cx.listener(|this, _, w, cx| this.suggest(w, cx)),
                busy,
                cx,
            ))
            .child(ui::task_input(&self.confirm, busy))
            .child(
                // Label and hint in the checkbox's text column, so the hint starts under
                // the label's text at every text size, spaced like `row`'s label and
                // caption (the checkbox's own label line is 1.25 high, `row`'s is phi).
                Checkbox::new("replace-key")
                    .debug_selector(move || format!("replace-key {replace_key}"))
                    .accessibility_label(REPLACE_KEY_LABEL)
                    .checked(replace_key)
                    .disabled(busy)
                    .clickable_when(!busy)
                    .on_click(move |on, _, cx| {
                        let on = *on;
                        toggle.update(cx, |s, cx| s.set_replace_key(on, cx))
                    })
                    .child(
                        ui::v_flex()
                            .gap(px(2.))
                            .line_height(gpui::phi())
                            .child(
                                div()
                                    .text_sm()
                                    .when(busy, |d| d.text_color(cx.theme().muted_foreground))
                                    .debug_selector(|| "replace-key-label".into())
                                    .child(REPLACE_KEY_LABEL),
                            )
                            .child(ui::muted(REPLACE_KEY_HINT, cx).text_xs().debug_selector(
                                || format!("replace-key-hint: {REPLACE_KEY_HINT}"),
                            )),
                    ),
            )
            .child(
                ui::muted(OLD_PASSWORD_HINT, cx)
                    .debug_selector(|| format!("change-hint: {OLD_PASSWORD_HINT}")),
            )
            .children(error_line(error, cx))
            .children(notice_line(notice, cx))
            .child(
                ui::h_flex()
                    .gap(px(8.))
                    .justify_end()
                    .child(
                        Button::new("change-cancel")
                            .ghost()
                            .small()
                            .label("Cancel")
                            .disabled(busy)
                            .clickable_when(!busy)
                            .on_click(cx.listener(|this, _, w, cx| this.open(None, w, cx))),
                    )
                    .child(ui::submit_gate(
                        "change-submit",
                        ready && !busy,
                        ui::task_button(
                            Button::new("change-submit")
                                .primary()
                                .small()
                                .label("Change Password"),
                            busy,
                            CHANGING_PASSWORD,
                        )
                        .disabled(!ready && !busy)
                        .clickable_when(ready && !busy)
                        .on_click(cx.listener(|this, _, w, cx| this.submit_change(w, cx))),
                    )),
            )
    }

    fn recalibrate_form(
        &self,
        busy: bool,
        error: Option<gpui::SharedString>,
        cx: &mut Context<Self>,
    ) -> gpui::Div {
        ui::refuse_plain_copy(strip(false, cx))
            .child(div().text_sm().child(
                "Re-calibrating measures this Mac and re-protects the vault key so one unlock \
                 takes about half a second. Enter your master password.",
            ))
            .children(
                self.prompt(SecurityForm::Recalibrate)
                    .map(|i| ui::task_input(i, busy)),
            )
            .children(error_line(error, cx))
            .when(busy, |col| {
                col.child(ui::muted(
                    "Measuring this Mac\u{2026} this can take a few seconds.",
                    cx,
                ))
            })
            .child(
                ui::h_flex()
                    .gap(px(8.))
                    .justify_end()
                    .child(
                        Button::new("recalibrate-cancel")
                            .ghost()
                            .small()
                            .label("Cancel")
                            .disabled(busy)
                            .clickable_when(!busy)
                            .on_click(cx.listener(|this, _, w, cx| this.open(None, w, cx))),
                    )
                    .child(
                        ui::task_button(
                            Button::new("recalibrate-submit")
                                .primary()
                                .small()
                                .label("Re-calibrate"),
                            busy,
                            MEASURING,
                        )
                        .clickable_when(!busy)
                        .on_click(cx.listener(|this, _, w, cx| {
                            this.submit_prompt(SecurityForm::Recalibrate, w, cx)
                        })),
                    ),
            )
    }

    fn rotate_form(
        &self,
        busy: bool,
        error: Option<gpui::SharedString>,
        cx: &mut Context<Self>,
    ) -> gpui::Div {
        ui::refuse_plain_copy(strip(true, cx))
            .child(div().text_sm().child(ROTATE_WARNING))
            .children(
                self.prompt(SecurityForm::RotateKey)
                    .map(|i| ui::task_input(i, busy)),
            )
            .children(error_line(error, cx))
            .children(notice_line(self.state.read(cx).security.notice.clone(), cx))
            .child(
                ui::h_flex()
                    .gap(px(8.))
                    .justify_end()
                    .child(
                        Button::new("rotate-cancel")
                            .ghost()
                            .small()
                            .label("Cancel")
                            .disabled(busy)
                            .clickable_when(!busy)
                            .on_click(cx.listener(|this, _, w, cx| this.open(None, w, cx))),
                    )
                    .child(
                        // No busy label: the progress view replaces this form for
                        // the whole rotation (`replacing` is set with `busy`).
                        Button::new("rotate-submit")
                            .danger()
                            .small()
                            .label("Rotate Key")
                            .loading(busy)
                            .clickable_when(!busy)
                            .on_click(cx.listener(|this, _, w, cx| {
                                this.submit_prompt(SecurityForm::RotateKey, w, cx)
                            })),
                    ),
            )
    }
}

impl Render for SecurityView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        // No caret in a field whose task runs (Tab could move into one).
        let (form, busy) = {
            let s = self.state.read(cx);
            (s.security.form, s.busy)
        };
        if let Some(f) = form
            && task_of(f, busy)
        {
            let mut inputs = vec![self.current.clone(), self.new.clone(), self.confirm.clone()];
            inputs.extend(self.prompts.iter().map(|p| p.input.clone()));
            let refs: Vec<&Entity<InputState>> = inputs.iter().collect();
            ui::release_task_focus(true, &refs, window, cx);
        }
        let use_vault_row = self.use_vault_row(cx);
        let touch_row = self.touch_id_row(cx);
        let s = self.state.read(cx);
        if s.locked || s.vault_path.is_none() {
            return ui::v_flex()
                .child(section("security", vec![touch_row], cx))
                .child(div().py(px(10.)).child(ui::muted(
                    "Unlock the vault to change its security settings.",
                    cx,
                )))
                .into_any_element();
        }
        let form = s.security.form;
        let error = s.security.error.clone();
        let advanced = s.security.advanced_open;
        let measuring = s.security.measuring;
        let seconds = s.kdf_seconds();
        let kdf = s.current_kdf();
        let busy = s.busy;
        let any_busy = busy.is_some();

        let strength_text = match (seconds, measuring) {
            (Some(secs), _) => format!("~{secs:.1} s on this Mac"),
            (None, true) => "Measuring\u{2026}".to_owned(),
            (None, false) => "Not measured".to_owned(),
        };
        let params = kdf.map(|k| {
            format!(
                "Argon2id, {} MiB, {} passes, {} lanes",
                k.m_cost_kib / 1024,
                k.t_cost,
                k.p_cost
            )
        });

        let change_button = Button::new("change-password")
            .small()
            .label("Change\u{2026}")
            .disabled(any_busy || form == Some(SecurityForm::ChangePassword))
            .clickable_when(!(any_busy || form == Some(SecurityForm::ChangePassword)))
            .on_click(
                cx.listener(|this, _, w, cx| this.open(Some(SecurityForm::ChangePassword), w, cx)),
            );
        let recalibrate_button = Button::new("recalibrate")
            .small()
            .label("Re-calibrate\u{2026}")
            .disabled(any_busy || form == Some(SecurityForm::Recalibrate))
            .clickable_when(!(any_busy || form == Some(SecurityForm::Recalibrate)))
            .on_click(
                cx.listener(|this, _, w, cx| this.open(Some(SecurityForm::Recalibrate), w, cx)),
            );
        let strength_control = ui::h_flex()
            .gap(px(8.))
            .when(measuring && seconds.is_none(), |r| {
                r.child(Spinner::new().small())
            })
            .child(recalibrate_button)
            .into_any_element();

        let state = self.state.clone();
        let disclosure = Button::new("security-advanced")
            .ghost()
            .small()
            .icon(Icon::new(if advanced {
                IconName::ChevronDown
            } else {
                IconName::ChevronRight
            }))
            .label("Advanced")
            .accessibility_label(if advanced {
                "Advanced, expanded"
            } else {
                "Advanced, collapsed"
            })
            .clickable()
            .on_click(move |_, _, cx| state.update(cx, |s, cx| s.toggle_security_advanced(cx)));

        let error_for = |f: SecurityForm| if form == Some(f) { error.clone() } else { None };
        // A key replacement replaces the fields and buttons of the form that started it.
        let replacing = s
            .security
            .replacing
            .as_ref()
            .map(|r| replacing_view(r, form == Some(SecurityForm::RotateKey), &self.state, cx));
        let (mut change_replacing, mut rotate_replacing) = (None, None);
        match (replacing, form) {
            (Some(view), Some(SecurityForm::RotateKey)) => rotate_replacing = Some(view),
            (Some(view), _) => change_replacing = Some(view),
            (None, _) => {}
        }
        let change_form = (form == Some(SecurityForm::ChangePassword)).then(|| {
            if let Some(view) = change_replacing.take() {
                return view.into_any_element();
            }
            self.change_form(
                busy == Some(Busy::ChangingPassword),
                error_for(SecurityForm::ChangePassword),
                cx,
            )
            .into_any_element()
        });
        let recalibrate_form = (form == Some(SecurityForm::Recalibrate)).then(|| {
            self.recalibrate_form(
                busy == Some(Busy::Recalibrating),
                error_for(SecurityForm::Recalibrate),
                cx,
            )
            .into_any_element()
        });
        let mut rows: Vec<SectionRow> = use_vault_row.into_iter().collect();
        rows.extend([
            touch_row,
            (
                row(
                    "Master password",
                    None,
                    change_button.into_any_element(),
                    cx,
                ),
                change_form,
            ),
            (
                row(
                    "Encryption strength",
                    Some(match params {
                        Some(p) => format!("{strength_text} \u{b7} {p}"),
                        None => strength_text,
                    }),
                    strength_control,
                    cx,
                ),
                recalibrate_form,
            ),
        ]);
        let mut body = ui::v_flex()
            .child(section("security", rows, cx))
            .child(div().pt(px(8.)).child(disclosure));
        if advanced {
            let rotate_button = Button::new("rotate-key")
                .small()
                .danger()
                .label("Rotate\u{2026}")
                .disabled(any_busy || form == Some(SecurityForm::RotateKey))
                .clickable_when(!(any_busy || form == Some(SecurityForm::RotateKey)))
                .on_click(
                    cx.listener(|this, _, w, cx| this.open(Some(SecurityForm::RotateKey), w, cx)),
                );
            let rotate_form = (form == Some(SecurityForm::RotateKey)).then(|| {
                if let Some(view) = rotate_replacing.take() {
                    return view.into_any_element();
                }
                self.rotate_form(
                    busy == Some(Busy::RotatingKey),
                    error_for(SecurityForm::RotateKey),
                    cx,
                )
                .into_any_element()
            });
            let rotate_row = row(
                "Rotate vault key",
                Some(ROTATE_HINT.to_owned()),
                rotate_button.into_any_element(),
                cx,
            );
            body = body.child(section(
                "security-advanced",
                vec![(rotate_row, rotate_form)],
                cx,
            ));
        }
        let state = self.state.clone();
        let diagnostics = Button::new("copy-diagnostics")
            .small()
            .label("Copy diagnostics")
            .clickable()
            .debug_selector(|| "copy-diagnostics".into())
            .on_click(move |_, _, cx| copy_diagnostics(&state, cx));
        body.child(div().pt(px(12.)).child(diagnostics))
            .into_any_element()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use gpui::{AppContext as _, Modifiers, Pixels, TestAppContext, VisualTestContext};
    use gpui_component::Root;
    use vault_core::{KdfParams, Uuid};
    use vault_sync::{NoopHooks, SyncedVault};

    use super::*;
    use crate::theme;

    const PW: &str = "pw";
    const WEAK: &str = "letmein1";
    const STRONG: &str = "correct-horse-battery-staple";

    fn window(
        dir: &std::path::Path,
        cx: &mut TestAppContext,
    ) -> (Entity<AppState>, Entity<SecurityView>, VisualTestContext) {
        let vault = SyncedVault::create(
            &dir.join("t.vault"),
            &SecretString::new(PW.into()),
            KdfParams::for_tests(),
            Uuid::new_v4(),
            Arc::new(NoopHooks),
        )
        .unwrap();
        cx.update(gpui_component::init);
        let state = cx.new(|_| AppState::new(Uuid::new_v4(), Vec::new(), false));
        let mut view = None;
        let window = cx.add_window(|window, cx| {
            theme::apply(window, cx);
            let v = cx.new(|cx| SecurityView::new(state.clone(), window, cx));
            view = Some(v.clone());
            Root::new(v, window, cx)
        });
        let mut vcx = VisualTestContext::from_window(window.into(), cx);
        state.update(&mut vcx, |s, cx| {
            s.install_unlocked_for_tests(vault);
            s.settings_tab = SECURITY_TAB;
            s.open_settings(true, cx);
        });
        vcx.run_until_parked();
        (state, view.unwrap(), vcx)
    }

    fn open_form(view: &Entity<SecurityView>, vcx: &mut VisualTestContext) {
        vcx.update(|w, cx| {
            view.update(cx, |v, cx| {
                v.open(Some(SecurityForm::ChangePassword), w, cx)
            })
        });
        vcx.run_until_parked();
    }

    fn type_into(input: &Entity<InputState>, text: &str, vcx: &mut VisualTestContext) {
        vcx.update(|window, cx| {
            ui::clear_input(input, window, cx);
            ui::focus_input(input, window, cx);
        });
        vcx.simulate_input(text);
        vcx.run_until_parked();
    }

    fn shown(key: &'static str, vcx: &mut VisualTestContext) -> bool {
        vcx.debug_bounds(key).is_some()
    }

    fn weak_message() -> &'static str {
        Box::leak(format!("master-problem {}", ui::WEAK_MASTER_PASSWORD).into_boxed_str())
    }

    fn click(key: &'static str, vcx: &mut VisualTestContext) {
        let b = vcx.debug_bounds(key).expect(key);
        vcx.simulate_click(b.center(), Modifiers::none());
        vcx.run_until_parked();
    }

    /// "Use this file" in the danger confirm (L-39): drawn disabled for 500 ms, then red.
    #[gpui::test]
    fn use_this_file_is_drawn_disabled_during_the_guard(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, _, mut vcx) = window(dir.path(), cx);
        state.update(&mut vcx, |s, cx| {
            let id = s.vault_id.unwrap();
            let other = crate::state::LocalSession {
                tag: crate::state::LocalTag([0x5a; 32]),
                epoch: 2,
            };
            s.settings.stale_vaults.insert(
                id,
                crate::state::Tagged::new(other, crate::state::StaleMark {}),
            );
            s.confirm_guard = crate::state::CONFIRM_GUARD;
            s.request_use_this_vault(cx);
        });
        vcx.update(|w, _| w.refresh());
        ui::check_guarded_confirm("use-vault-old-file", &mut vcx, |vcx| {
            state.read_with(vcx, |s, _| s.security.use_confirmed)
        });
    }

    /// The change form says the old password still opens older copies (L-03), in the
    /// owner's exact two sentences.
    #[gpui::test]
    fn change_form_shows_the_old_password_hint(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (_state, view, mut vcx) = window(dir.path(), cx);
        let key: &'static str =
            Box::leak(format!("change-hint: {OLD_PASSWORD_HINT}").into_boxed_str());
        assert!(!shown(key, &mut vcx), "only with the form open");
        open_form(&view, &mut vcx);
        assert!(shown(key, &mut vcx));
        assert_eq!(
            OLD_PASSWORD_HINT,
            "Older copies of the vault (backups, cloud history) still open with the old password."
        );
        // L-29: the checkbox, off by default, with its hint.
        assert!(shown("replace-key false", &mut vcx));
        let hint: &'static str =
            Box::leak(format!("replace-key-hint: {REPLACE_KEY_HINT}").into_boxed_str());
        assert!(shown(hint, &mut vcx));
    }

    /// Owner report 2026-12-22: the "Also replace the vault key" hint starts under the
    /// label's text (it was indented a fixed 22 px: 2 px short of the text at the
    /// default size, 9 px at Larger), label and hint are spaced like `row`'s label and
    /// caption, and the next block follows at the strip's 8 px gap.
    #[gpui::test]
    fn replace_key_hint_lines_up_with_its_label(cx: &mut TestAppContext) {
        let hint: &'static str =
            Box::leak(format!("replace-key-hint: {REPLACE_KEY_HINT}").into_boxed_str());
        let old: &'static str =
            Box::leak(format!("change-hint: {OLD_PASSWORD_HINT}").into_boxed_str());
        // Root's rem 13, then the app's rem at the default size and at Larger.
        for rem in [None, Some(16.), Some(16. * 1.3)] {
            let dir = tempfile::tempdir().unwrap();
            let (_state, view, mut vcx) = window(dir.path(), cx);
            if let Some(rem) = rem {
                vcx.update(|w, cx| {
                    gpui_component::Theme::global_mut(cx).font_size = px(rem);
                    w.refresh();
                });
            }
            open_form(&view, &mut vcx);
            let b = |k: &'static str, vcx: &mut VisualTestContext| {
                vcx.debug_bounds(k).unwrap_or_else(|| panic!("{k}"))
            };
            let rem = vcx.update(|w, _| w.rem_size());
            let (boxed, label, hint) = (
                b("replace-key false", &mut vcx),
                b("replace-key-label", &mut vcx),
                b(hint, &mut vcx),
            );
            let (row_label, row_caption) = (
                b("row-label Encryption strength", &mut vcx),
                b("row-caption Encryption strength", &mut vcx),
            );
            // Past the 1 rem box and the checkbox's 0.5 rem gap, hint under the label.
            let near = |a: Pixels, b: Pixels| (a.as_f32() - b.as_f32()).abs() <= 0.5;
            assert!(near(label.left() - boxed.left(), rem * 1.5), "{rem:?}");
            assert_eq!(hint.left(), label.left(), "{rem:?}");
            assert_eq!(label.size.height, row_label.size.height, "{rem:?}");
            assert_eq!(hint.size.height, row_caption.size.height, "{rem:?}");
            assert_eq!(
                hint.top() - label.bottom(),
                row_caption.top() - row_label.bottom(),
                "{rem:?}"
            );
            assert_eq!(b(old, &mut vcx).top() - boxed.bottom(), px(8.), "{rem:?}");
        }
    }

    /// How long each task's work waits on the fake clock.
    const WORK: std::time::Duration = std::time::Duration::from_secs(2);

    fn hold_work(state: &Entity<AppState>, vcx: &mut VisualTestContext) {
        state.update(vcx, |s, _| {
            s.fake_work_time = WORK;
            s.security.calibration_target = std::time::Duration::from_millis(1);
        });
    }

    fn finish_work(state: &Entity<AppState>, vcx: &mut VisualTestContext) {
        state.update(vcx, |s, _| s.fake_work_time = std::time::Duration::ZERO);
        vcx.executor().advance_clock(WORK);
        vcx.run_until_parked();
    }

    fn prompt_of(
        view: &Entity<SecurityView>,
        f: SecurityForm,
        vcx: &VisualTestContext,
    ) -> Entity<InputState> {
        view.read_with(vcx, |v, _| v.prompt(f).unwrap().clone())
    }

    fn submit(view: &Entity<SecurityView>, f: SecurityForm, vcx: &mut VisualTestContext) {
        vcx.update(|w, cx| view.update(cx, |v, cx| v.submit_prompt(f, w, cx)));
        vcx.run_until_parked();
    }

    /// Owner report 2026-12-04 (a): Re-calibrate's field is emptied at submit and shows
    /// dots, disabled, while the task runs; the button reads "Measuring this Mac…"; a wrong
    /// password re-enables it empty, masked (it was revealed) and focused, with the error;
    /// the right one closes the form.
    #[gpui::test]
    fn recalibrate_field_is_disabled_while_it_runs(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, view, mut vcx) = window(dir.path(), cx);
        let f = SecurityForm::Recalibrate;
        vcx.update(|w, cx| view.update(cx, |v, cx| v.open(Some(f), w, cx)));
        let input = prompt_of(&view, f, &vcx);
        for (password, ok) in [("wrong", false), (PW, true)] {
            type_into(&input, password, &mut vcx);
            ui::reveal_input(&input, &mut vcx);
            hold_work(&state, &mut vcx);
            submit(&view, f, &mut vcx);
            assert_eq!(
                state.read_with(&vcx, |s, _| s.busy),
                Some(Busy::Recalibrating)
            );
            ui::assert_task_field(&input, password.len(), &mut vcx);
            assert!(shown("busy-button Measuring this Mac\u{2026}", &mut vcx));
            finish_work(&state, &mut vcx);
            let (busy, form, error) = state.read_with(&vcx, |s, _| {
                (s.busy, s.security.form, s.security.error.clone())
            });
            assert_eq!(busy, None);
            assert!(!shown("busy-button Measuring this Mac\u{2026}", &mut vcx));
            if ok {
                assert_eq!(form, None, "success closes the form");
            } else {
                assert_eq!(form, Some(f), "failure keeps it");
                assert!(error.is_some(), "the error shows as before");
            }
            ui::assert_task_field_reset(&input, PROMPT_PLACEHOLDER, !ok, &mut vcx);
        }
    }

    /// Owner report 2026-12-04 (b): the current password is emptied at submit (dots);
    /// new and confirm keep their text, disabled and re-masked, as do the checkbox and
    /// Suggest; a wrong current password leaves only the current field empty and focused
    /// (new and confirm stay, the pre-2026-12-04 rule).
    #[gpui::test]
    fn change_fields_are_disabled_while_it_runs(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, view, mut vcx) = window(dir.path(), cx);
        let (current, new, confirm) = view.read_with(&vcx, |v, _| {
            (v.current.clone(), v.new.clone(), v.confirm.clone())
        });
        open_form(&view, &mut vcx);
        type_into(&current, "wrong", &mut vcx);
        type_into(&new, STRONG, &mut vcx);
        type_into(&confirm, STRONG, &mut vcx);
        ui::reveal_input(&new, &mut vcx);
        hold_work(&state, &mut vcx);
        vcx.update(|w, cx| view.update(cx, |v, cx| v.submit_change(w, cx)));
        vcx.run_until_parked();
        assert_eq!(
            state.read_with(&vcx, |s, _| s.busy),
            Some(Busy::ChangingPassword)
        );
        ui::assert_task_field(&current, "wrong".len(), &mut vcx);
        ui::assert_kept_field(&new, STRONG, &mut vcx);
        ui::assert_kept_field(&confirm, STRONG, &mut vcx);
        assert!(shown("busy-button Changing password\u{2026}", &mut vcx));
        click("replace-key false", &mut vcx);
        assert!(
            !state.read_with(&vcx, |s, _| s.security.replace_key),
            "checkbox inert"
        );
        click("change-suggest", &mut vcx);
        ui::assert_kept_field(&new, STRONG, &mut vcx);
        finish_work(&state, &mut vcx);
        assert_eq!(
            state.read_with(&vcx, |s, _| s.security.form),
            Some(SecurityForm::ChangePassword)
        );
        ui::assert_task_field_reset(&current, CURRENT_PLACEHOLDER, true, &mut vcx);
        vcx.update(|_, cx| {
            for input in [&new, &confirm] {
                let s = input.read(cx);
                assert_eq!(s.text().to_string(), STRONG, "kept after a wrong current");
                assert!(!s.presentation().is_disabled() && s.presentation().is_masked());
            }
        });
    }

    /// Rotate key: the password leaves the field at submit and the progress view replaces
    /// the form at once (so the form never draws a busy label).
    #[gpui::test]
    fn rotate_clears_the_field_at_submit(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, view, mut vcx) = window(dir.path(), cx);
        state.update(&mut vcx, |s, cx| s.toggle_security_advanced(cx));
        let f = SecurityForm::RotateKey;
        vcx.update(|w, cx| view.update(cx, |v, cx| v.open(Some(f), w, cx)));
        let input = prompt_of(&view, f, &vcx);
        type_into(&input, "wrong", &mut vcx);
        hold_work(&state, &mut vcx);
        submit(&view, f, &mut vcx);
        let (busy, replacing) =
            state.read_with(&vcx, |s, _| (s.busy, s.security.replacing.is_some()));
        assert_eq!(busy, Some(Busy::RotatingKey));
        assert!(replacing, "the progress view replaces the form");
        vcx.update(|_, cx| assert_eq!(input.read(cx).text().len(), 0, "cleared at submit"));
        assert!(shown("reseal-cancel", &mut vcx));
        finish_work(&state, &mut vcx);
        assert_eq!(state.read_with(&vcx, |s, _| s.busy), None);
        ui::assert_task_field_reset(&input, PROMPT_PLACEHOLDER, true, &mut vcx);
    }

    /// "Use this vault on this Mac", the real task: empty with dots and "Checking
    /// password…" while it runs; a wrong password re-enables it, focused.
    #[gpui::test]
    fn use_this_vault_field_is_disabled_while_it_checks(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, view, mut vcx) = window(dir.path(), cx);
        state.update(&mut vcx, |s, cx| {
            let id = s.vault_id.unwrap();
            let other = crate::state::LocalSession {
                tag: crate::state::LocalTag([0x5a; 32]),
                epoch: 2,
            };
            s.settings.stale_vaults.insert(
                id,
                crate::state::Tagged::new(other, crate::state::StaleMark {}),
            );
            s.request_use_this_vault(cx);
            s.security.use_confirmed = true;
            cx.notify();
        });
        vcx.run_until_parked();
        let f = SecurityForm::UseThisVault;
        let input = prompt_of(&view, f, &vcx);
        type_into(&input, "nope", &mut vcx);
        hold_work(&state, &mut vcx);
        submit(&view, f, &mut vcx);
        assert_eq!(
            state.read_with(&vcx, |s, _| s.busy),
            Some(Busy::UsingThisVault)
        );
        ui::assert_task_field(&input, 4, &mut vcx);
        assert!(shown("busy-button Checking password\u{2026}", &mut vcx));
        finish_work(&state, &mut vcx);
        assert_eq!(state.read_with(&vcx, |s, _| s.security.form), Some(f));
        ui::assert_task_field_reset(&input, PROMPT_PLACEHOLDER, true, &mut vcx);
    }

    /// Turning Touch ID off, the real task (fake biometrics): same rule, "Turning off
    /// Touch ID…".
    #[gpui::test]
    fn touch_off_field_is_disabled_while_it_runs(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, view, mut vcx) = window(dir.path(), cx);
        state.update(&mut vcx, |s, cx| {
            s.set_biometrics(crate::biometric::fake::FakeBiometrics::new());
            s.unlocked_with_password_at = Some(std::time::Instant::now());
            s.enable_touch_id(cx);
        });
        vcx.run_until_parked();
        assert!(state.read_with(&vcx, |s, _| s.touch_enabled()));
        let f = SecurityForm::DisableTouchId;
        vcx.update(|w, cx| view.update(cx, |v, cx| v.open(Some(f), w, cx)));
        let input = prompt_of(&view, f, &vcx);
        type_into(&input, "nope", &mut vcx);
        hold_work(&state, &mut vcx);
        submit(&view, f, &mut vcx);
        assert_eq!(
            state.read_with(&vcx, |s, _| s.busy),
            Some(Busy::DisablingTouchId)
        );
        ui::assert_task_field(&input, 4, &mut vcx);
        assert!(shown("busy-button Turning off Touch ID\u{2026}", &mut vcx));
        finish_work(&state, &mut vcx);
        assert!(
            state.read_with(&vcx, |s, _| s.touch_enabled()),
            "wrong password"
        );
        ui::assert_task_field_reset(&input, PROMPT_PLACEHOLDER, true, &mut vcx);
    }

    /// Lock mid-task locks at once; the form goes with the sheet, its field is empty and
    /// the task's end does not refocus the next form.
    #[gpui::test]
    fn lock_mid_task_clears_the_form(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, view, mut vcx) = window(dir.path(), cx);
        let f = SecurityForm::Recalibrate;
        vcx.update(|w, cx| view.update(cx, |v, cx| v.open(Some(f), w, cx)));
        let input = prompt_of(&view, f, &vcx);
        type_into(&input, PW, &mut vcx);
        hold_work(&state, &mut vcx);
        submit(&view, f, &mut vcx);
        state.update(&mut vcx, |s, cx| s.lock(cx));
        vcx.run_until_parked();
        assert!(state.read_with(&vcx, |s, _| s.locked && !s.settings_open));
        vcx.update(|_, cx| assert_eq!(input.read(cx).text().len(), 0, "cleared"));
        finish_work(&state, &mut vcx);
        assert!(state.read_with(&vcx, |s, _| s.locked && s.busy.is_none()));
        ui::assert_task_field_reset(&input, PROMPT_PLACEHOLDER, false, &mut vcx);
    }

    /// Enabling Touch ID has no field: its switch is disabled with the spinner and the
    /// label "Enabling Touch ID…".
    #[gpui::test]
    fn enabling_touch_id_shows_its_label(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, _, mut vcx) = window(dir.path(), cx);
        state.update(&mut vcx, |s, cx| {
            s.busy = Some(Busy::EnablingTouchId);
            cx.notify();
        });
        vcx.run_until_parked();
        assert!(shown("busy-label Enabling Touch ID\u{2026}", &mut vcx));
        state.update(&mut vcx, |s, _| s.busy = None);
    }

    /// The checkbox ticks; while a replacement runs the form gives way to the status line
    /// with Cancel, and the final phase drops Cancel.
    #[gpui::test]
    fn replacement_progress_replaces_the_form(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, view, mut vcx) = window(dir.path(), cx);
        open_form(&view, &mut vcx);
        click("replace-key false", &mut vcx);
        assert!(state.read_with(&vcx, |s, _| s.security.replace_key));
        assert!(shown("replace-key true", &mut vcx));
        let control = std::sync::Arc::new(crate::state::rotation_control_for_tests());
        state.update(&mut vcx, |s, cx| {
            s.security.replacing = Some(KeyReplacement {
                progress: Some(vault_sync::ResealProgress {
                    done: 1,
                    total: 3,
                    bytes_done: 1,
                    bytes_total: 3,
                }),
                control: control.clone(),
            });
            cx.notify();
        });
        vcx.run_until_parked();
        assert!(shown(
            "reseal-status Re-encrypting attachments\u{2026} 1 of 3",
            &mut vcx
        ));
        assert!(!shown("replace-key true", &mut vcx), "fields replaced");
        click("reseal-cancel", &mut vcx);
        assert!(control.cancel_requested(), "Cancel reaches the operation");

        let final_phase = std::sync::Arc::new(crate::state::rotation_control_for_tests());
        crate::state::enter_final_for_tests(&final_phase);
        state.update(&mut vcx, |s, cx| {
            s.security.replacing.as_mut().unwrap().control = final_phase.clone();
            cx.notify();
        });
        vcx.run_until_parked();
        assert!(shown(
            "reseal-status Replacing the vault key\u{2026}",
            &mut vcx
        ));
        assert!(
            !shown("reseal-cancel", &mut vcx),
            "no Cancel in the final phase"
        );
        state.update(&mut vcx, |s, _| s.security.replacing = None);
    }

    /// Same rules as Create: weak blocks the button and Enter, strong + matching changes
    /// the password.
    #[gpui::test]
    fn change_requires_a_strong_master_password(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, view, mut vcx) = window(dir.path(), cx);
        let (current, new, confirm) = view.read_with(&vcx, |v, _| {
            (v.current.clone(), v.new.clone(), v.confirm.clone())
        });
        open_form(&view, &mut vcx);
        assert!(shown("change-submit blocked", &mut vcx));

        type_into(&current, PW, &mut vcx);
        type_into(&new, WEAK, &mut vcx);
        type_into(&confirm, WEAK, &mut vcx);
        assert!(shown(weak_message(), &mut vcx));
        assert!(shown("change-submit blocked", &mut vcx));
        click("change-submit blocked", &mut vcx);
        vcx.update(|w, cx| ui::focus_input(&confirm, w, cx));
        vcx.simulate_keystrokes("enter");
        vcx.run_until_parked();
        state.read_with(&vcx, |s, _| {
            assert!(s.busy.is_none(), "weak never submits");
            assert!(s.toast.is_none());
            assert_eq!(s.security.form, Some(SecurityForm::ChangePassword));
        });

        type_into(&new, STRONG, &mut vcx);
        type_into(&confirm, STRONG, &mut vcx);
        assert!(!shown(weak_message(), &mut vcx));
        // The current password is still in its field after the blocked attempts.
        assert!(shown("change-submit ready", &mut vcx));
        click("change-submit ready", &mut vcx);
        state.read_with(&vcx, |s, _| {
            assert!(s.security.error.is_none(), "{:?}", s.security.error);
            assert!(s.security.form.is_none(), "form closes on success");
            assert!(s.toast.as_ref().unwrap().message.contains("changed"));
        });
    }

    /// "Suggest passphrase" fills new + confirm, reveals the phrase once and enables
    /// Change; closing the form clears and masks it again.
    #[gpui::test]
    fn change_suggest_fills_and_enables(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, view, mut vcx) = window(dir.path(), cx);
        let (current, new, confirm) = view.read_with(&vcx, |v, _| {
            (v.current.clone(), v.new.clone(), v.confirm.clone())
        });
        open_form(&view, &mut vcx);
        type_into(&current, PW, &mut vcx);
        type_into(&new, WEAK, &mut vcx);
        assert!(shown(weak_message(), &mut vcx));

        vcx.update(|w, cx| view.update(cx, |v, cx| v.suggest(w, cx)));
        vcx.run_until_parked();
        let (phrase, again, masked) = vcx.update(|_, cx| {
            (
                ui::input_text(&new, cx),
                ui::input_text(&confirm, cx),
                ui::input_is_masked(&new, cx),
            )
        });
        assert_eq!(phrase.split('-').count(), 4);
        assert_eq!(phrase, again);
        assert!(!masked);
        assert!(!shown(weak_message(), &mut vcx));
        assert!(shown("master-write-it-down", &mut vcx));
        assert!(shown("change-submit ready", &mut vcx));

        // The revealed phrase never reaches the pasteboard: ⌘C/⌘X are swallowed.
        vcx.update(|w, cx| {
            cx.write_to_clipboard(gpui::ClipboardItem::new_string("before".into()));
            ui::focus_input(&new, w, cx);
        });
        vcx.simulate_keystrokes("cmd-a cmd-c cmd-x");
        vcx.run_until_parked();
        vcx.update(|_, cx| {
            let board = cx.read_from_clipboard().and_then(|c| c.text());
            assert_eq!(board.as_deref(), Some("before"));
            assert_eq!(ui::input_text(&new, cx), phrase, "Cut removed nothing");
        });

        // Cancel: fields cleared and masked again.
        vcx.update(|w, cx| view.update(cx, |v, cx| v.open(None, w, cx)));
        vcx.run_until_parked();
        vcx.update(|_, cx| {
            assert!(ui::input_is_empty(&new, cx));
            assert!(ui::input_is_empty(&confirm, cx));
            assert!(ui::input_is_masked(&new, cx));
        });
        state.read_with(&vcx, |s, _| assert!(s.security.form.is_none()));
    }

    /// The single-password prompts (turn off Touch ID, re-calibrate, rotate key): a
    /// revealed password never reaches the pasteboard.
    #[gpui::test]
    fn password_prompts_refuse_plain_copy(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, view, mut vcx) = window(dir.path(), cx);
        state.update(&mut vcx, |s, cx| {
            s.toggle_security_advanced(cx);
            // "Use this vault on this Mac" past its confirm: the prompt is showing.
            s.security.use_confirmed = true;
        });
        for form in [
            SecurityForm::DisableTouchId,
            SecurityForm::Recalibrate,
            SecurityForm::RotateKey,
            SecurityForm::UseThisVault,
        ] {
            vcx.update(|w, cx| view.update(cx, |v, cx| v.open(Some(form), w, cx)));
            vcx.run_until_parked();
            let input = view.read_with(&vcx, |v, _| v.prompt(form).unwrap().clone());
            ui::assert_revealed_copy_refused(&input, &mut vcx);
        }
    }

    /// L-39 "Use this vault on this Mac" in the Security tab: for an older file the danger
    /// confirm first, then the shared single-password prompt, focused; the right password
    /// makes this vault the owner and the row goes.
    #[gpui::test]
    fn use_this_vault_confirm_then_prompt(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, view, mut vcx) = window(dir.path(), cx);
        state.update(&mut vcx, |s, cx| {
            let id = s.vault_id.unwrap();
            let other = crate::state::LocalSession {
                tag: crate::state::LocalTag([0x5a; 32]),
                epoch: 2,
            };
            s.settings.stale_vaults.insert(
                id,
                crate::state::Tagged::new(other, crate::state::StaleMark {}),
            );
            assert!(s.foreign_strip().unwrap().rollback);
            s.request_use_this_vault(cx);
        });
        vcx.update(|w, _| w.refresh());
        vcx.run_until_parked();
        assert!(shown("use-vault-confirm", &mut vcx));
        assert!(!shown("use-vault-submit", &mut vcx));
        click("use-vault-old-file", &mut vcx);
        vcx.update(|w, _| w.refresh());
        vcx.run_until_parked();
        assert!(shown("use-vault-submit", &mut vcx));
        let input = view.read_with(&vcx, |v, _| {
            v.prompt(SecurityForm::UseThisVault).unwrap().clone()
        });
        assert!(
            vcx.update(|w, cx| { gpui::Focusable::focus_handle(input.read(cx), cx).is_focused(w) })
        );
        vcx.simulate_input(PW);
        click("use-vault-submit", &mut vcx);
        vcx.run_until_parked();
        state.read_with(&vcx, |s, _| {
            assert!(s.foreign_strip().is_none());
            assert_eq!(
                s.toast.as_ref().unwrap().message.as_ref(),
                "This Mac now uses this vault."
            );
            assert_eq!(s.security.form, None);
        });
        vcx.update(|w, _| w.refresh());
        vcx.run_until_parked();
        assert!(!shown("use-vault-confirm", &mut vcx));
    }

    /// "Copy diagnostics" sits below Encryption strength at the bottom of the tab; a
    /// click writes the block to the ordinary clipboard and toasts.
    #[gpui::test]
    fn copy_diagnostics_button_copies_and_toasts(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, _view, mut vcx) = window(dir.path(), cx);
        let button = vcx.debug_bounds("copy-diagnostics").expect("button shown");
        let strength = vcx
            .debug_bounds("settings-row security 2")
            .expect("Encryption strength row");
        assert!(button.top() >= strength.bottom());

        click("copy-diagnostics", &mut vcx);
        let copied = vcx
            .update(|_, cx| cx.read_from_clipboard())
            .and_then(|item| item.text())
            .expect("clipboard text");
        assert!(copied.starts_with("app version: "), "{copied}");
        let format_line = format!("format version: {}\n", vault_core::FORMAT_VERSION);
        assert!(copied.contains(&format_line), "{copied}");
        state.read_with(&vcx, |s, _| {
            assert_eq!(
                s.toast.as_ref().unwrap().message.as_ref(),
                DIAGNOSTICS_COPIED
            );
        });
    }
}
