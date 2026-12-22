//! Headless render tests for detail layout, copying and password warnings.

use std::sync::Arc;

use gpui::{AppContext as _, TestAppContext, VisualTestContext};
use gpui_component::Root;
use vault_core::{KdfParams, SecretString, Uuid};
use vault_sync::{NoopHooks, SyncedVault};

use super::super::MainScreen;
use super::*;
use crate::actions;
use crate::audit::Issue;
use crate::clipboard::fake::FakePasteboard;

const STRONG: &str = "correct-Horse-battery-staple-42";
const TOTP_URI: &str = "otpauth://totp/GitHub:chris?secret=JBSWY3DPEHPK3PXP&issuer=GitHub";

fn login(title: &str, password: &str, device: Uuid) -> Item {
    let mut item = Item::new(title, device, 1);
    item.fields.push(Field::new(
        "username",
        FieldKind::Text,
        SecretString::new("chris".into()),
        1,
    ));
    item.fields.push(Field::new(
        "password",
        FieldKind::Password,
        SecretString::new(password.into()),
        1,
    ));
    item
}

/// The main screen over a vault holding one login per `(title, password)`.
fn open(
    dir: &std::path::Path,
    logins: &[(&str, &str)],
    cx: &mut TestAppContext,
) -> (Entity<AppState>, Vec<Uuid>, VisualTestContext) {
    let logins = logins.to_vec();
    open_items(
        dir,
        move |device| logins.iter().map(|(t, pw)| login(t, pw, device)).collect(),
        cx,
    )
}

/// The committed empty vault at format 4 and its password (`vault-core/tests/fixtures`).
const V4_EMPTY: &[u8] = include_bytes!("../../../../vault-core/tests/fixtures/v4-empty.vault");
const V4_PW: &str = "correct horse battery staple";

/// An unlocked vault at format 4 in `dir`: [`V4_EMPTY`] as the package's file. New vaults
/// are at format 5 since 2026-12-19; the tests of the history list as it is keyed today (by
/// stamp, field and rank among equal stamps, with a history in the order format 4 keeps
/// it, entries stamped ahead of their item, a replace by `insert`) run on a vault below 5,
/// where all of that still exists. Keying by the entry's id at 5 is its own work.
fn synced_at_4(dir: &std::path::Path) -> SyncedVault {
    let pkg = dir.join("t.vault");
    std::fs::create_dir_all(&pkg).unwrap();
    std::fs::write(pkg.join(vault_sync::VAULT_FILE_NAME), V4_EMPTY).unwrap();
    let mut vault = SyncedVault::open(&pkg, Uuid::new_v4(), Arc::new(NoopHooks)).unwrap();
    vault.unlock(&SecretString::new(V4_PW.into())).unwrap();
    assert_eq!(vault.vault().unwrap().header().format_version, 4);
    vault
}

/// The main screen over a vault holding the items `make(device_id)` builds.
fn open_items(
    dir: &std::path::Path,
    make: impl FnOnce(Uuid) -> Vec<Item>,
    cx: &mut TestAppContext,
) -> (Entity<AppState>, Vec<Uuid>, VisualTestContext) {
    let vault = SyncedVault::create(
        &dir.join("t.vault"),
        &SecretString::new("pw".into()),
        KdfParams::for_tests(),
        Uuid::new_v4(),
        Arc::new(NoopHooks),
    )
    .unwrap();
    open_items_in(vault, make, cx)
}

/// [`open_items`] over a vault at format 4 ([`synced_at_4`]).
fn open_items_at_4(
    dir: &std::path::Path,
    make: impl FnOnce(Uuid) -> Vec<Item>,
    cx: &mut TestAppContext,
) -> (Entity<AppState>, Vec<Uuid>, VisualTestContext) {
    open_items_in(synced_at_4(dir), make, cx)
}

fn open_items_in(
    mut vault: SyncedVault,
    make: impl FnOnce(Uuid) -> Vec<Item>,
    cx: &mut TestAppContext,
) -> (Entity<AppState>, Vec<Uuid>, VisualTestContext) {
    let ids = vault
        .edit(|v| {
            make(v.device_id())
                .into_iter()
                .map(|item| v.insert(item, 1))
                .collect::<Vec<_>>()
        })
        .unwrap();
    let state = cx.new(|_| AppState::new(Uuid::new_v4(), Vec::new(), false));
    cx.update(|cx| {
        gpui_component::init(cx);
        actions::bind_keys(cx);
        actions::register(&state, cx);
    });
    state.update(cx, |s, _| s.install_unlocked_for_tests(vault));
    let mut main = None;
    let window = cx.add_window(|window, cx| {
        crate::theme::apply(window, cx);
        let view = cx.new(|cx| MainScreen::new(state.clone(), None, window, cx));
        main = Some(view.clone());
        Root::new(view, window, cx)
    });
    let mut vcx = VisualTestContext::from_window(window.into(), cx);
    let main = main.unwrap();
    vcx.update(|window, cx| main.update(cx, |m, cx| m.appear(window, cx)));
    vcx.run_until_parked();
    (state, ids, vcx)
}

fn select(state: &Entity<AppState>, id: Uuid, vcx: &mut VisualTestContext) {
    vcx.update(|_, cx| state.update(cx, |s, cx| s.select(id, cx)));
    vcx.run_until_parked();
}

/// Runs the background password audit to its end (finding 11: weak notices appear when a
/// run finishes; reuse shows at once).
fn score(state: &Entity<AppState>, vcx: &mut VisualTestContext) {
    state.update(vcx, |s, cx| s.kick_audit(cx));
    vcx.run_until_parked();
}

fn shown(key: &'static str, vcx: &mut VisualTestContext) -> bool {
    vcx.debug_bounds(key).is_some()
}

/// Edits the selected item's password field to `password` and saves.
fn change_password(state: &Entity<AppState>, password: &str, vcx: &mut VisualTestContext) {
    vcx.update(|_, cx| {
        state.update(cx, |s, cx| {
            s.begin_edit(cx);
            let b = s.edit_buffer().unwrap();
            let ix = b
                .item
                .fields
                .iter()
                .position(|f| f.kind == FieldKind::Password)
                .unwrap();
            let key = b.keys[ix];
            s.set_edit_value(key, SecretString::new(password.into()), cx);
            s.save_edit(cx);
            assert!(!s.is_editing());
        });
    });
    vcx.run_until_parked();
}

/// Bounds of the password notice `title` under field `field`, if drawn.
fn strip(
    field: Uuid,
    title: &str,
    vcx: &mut VisualTestContext,
) -> Option<gpui::Bounds<gpui::Pixels>> {
    let key = format!("issue-strip {field} {title}");
    vcx.debug_bounds(Box::leak(key.into_boxed_str()))
}

/// Field id `ix` of item `id`.
fn field_id(state: &Entity<AppState>, id: Uuid, ix: usize, vcx: &VisualTestContext) -> Uuid {
    state.read_with(vcx, |s, _| {
        s.unlocked_vault().unwrap().get(id).unwrap().fields[ix].id
    })
}

#[gpui::test]
fn weak_password_shows_badge_and_strip_until_fixed(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, ids, mut vcx) = open(dir.path(), &[("Bank", "123")], cx);
    select(&state, ids[0], &mut vcx);
    let pw = field_id(&state, ids[0], 1, &vcx);
    // Before the background run: no weak notice yet.
    assert!(!shown("issue-badge Weak password", &mut vcx));
    assert!(strip(pw, "Weak Password", &mut vcx).is_none());
    score(&state, &mut vcx);
    assert!(shown("issue-badge Weak password", &mut vcx));
    assert!(strip(pw, "Weak Password", &mut vcx).is_some());
    assert!(strip(pw, "Reused Password", &mut vcx).is_none());

    change_password(&state, STRONG, &mut vcx);
    score(&state, &mut vcx);
    assert!(!shown("issue-badge Weak password", &mut vcx));
    assert!(strip(pw, "Weak Password", &mut vcx).is_none());
}

#[gpui::test]
fn reused_password_flags_both_items(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, ids, mut vcx) = open(dir.path(), &[("Alpha", STRONG), ("Beta", STRONG)], cx);
    select(&state, ids[0], &mut vcx);
    let pw = field_id(&state, ids[0], 1, &vcx);
    // One badge per row, both rows flagged.
    assert!(shown("issue-badge Reused password", &mut vcx));
    let rows = state.read_with(&vcx, |s, _| s.listing.issues.len());
    assert_eq!(rows, 2);
    assert!(strip(pw, "Reused Password", &mut vcx).is_some());
    assert!(strip(pw, "Weak Password", &mut vcx).is_none());

    change_password(&state, "an-entirely-Different-passphrase-7", &mut vcx);
    assert!(!shown("issue-badge Reused password", &mut vcx));
    assert!(strip(pw, "Reused Password", &mut vcx).is_none());
}

/// An item with a weak and a strong password field: one strip, inside the weak field's
/// row, under its value; nothing under the strong one.
#[gpui::test]
fn only_the_weak_field_gets_a_strip(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, ids, mut vcx) = open_items(
        dir.path(),
        |device| {
            let mut item = login("Two", "123", device);
            item.fields.push(Field::new(
                "recovery",
                FieldKind::Password,
                SecretString::new(STRONG.into()),
                1,
            ));
            vec![item]
        },
        cx,
    );
    select(&state, ids[0], &mut vcx);
    score(&state, &mut vcx);
    let (weak, strong) = (
        field_id(&state, ids[0], 1, &vcx),
        field_id(&state, ids[0], 2, &vcx),
    );
    let issues = state.read_with(&vcx, |s, _| s.listing.issues(ids[0]).to_vec());
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].field, weak);
    let b = strip(weak, "Weak Password", &mut vcx).expect("strip under the weak field");
    assert!(strip(strong, "Weak Password", &mut vcx).is_none());
    assert!(strip(strong, "Reused Password", &mut vcx).is_none());
    // Inside the weak field's row, below its value, from the value column's left edge.
    let row = vcx.debug_bounds("field-row 1").unwrap();
    let content = vcx.debug_bounds("field-content 1").unwrap();
    assert!(
        row.top() < b.top() && b.bottom() <= row.bottom(),
        "{row:?} {b:?}"
    );
    assert!(b.top() >= content.bottom(), "{content:?} {b:?}");
    assert_eq!(b.left(), content.left());
    assert!(shown("issue-badge Weak password", &mut vcx));
}

/// A field both weak and reused shows two strips, weak first (above).
#[gpui::test]
fn weak_and_reused_field_shows_two_strips_weak_first(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, ids, mut vcx) = open(dir.path(), &[("Alpha", "123"), ("Beta", "123")], cx);
    select(&state, ids[0], &mut vcx);
    let pw = field_id(&state, ids[0], 1, &vcx);
    // Before the run: the reuse is known at once, the weakness not yet.
    assert!(strip(pw, "Reused Password", &mut vcx).is_some());
    assert!(strip(pw, "Weak Password", &mut vcx).is_none());
    assert!(shown("issue-badge Reused password", &mut vcx));
    score(&state, &mut vcx);
    let weak = strip(pw, "Weak Password", &mut vcx).unwrap();
    let reused = strip(pw, "Reused Password", &mut vcx).unwrap();
    assert!(weak.bottom() < reused.top(), "{weak:?} {reused:?}");
    assert!(shown(
        "issue-badge Weak password, Reused password",
        &mut vcx
    ));
}

/// The list badge names each issue kind once, however many fields have it.
#[gpui::test]
fn badge_for_two_weak_fields_names_weak_once(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, ids, mut vcx) = open_items(
        dir.path(),
        |device| {
            let mut item = login("Two", "123", device);
            item.fields.push(Field::new(
                "pin",
                FieldKind::Password,
                SecretString::new("4567".into()),
                1,
            ));
            vec![item]
        },
        cx,
    );
    select(&state, ids[0], &mut vcx);
    score(&state, &mut vcx);
    let issues = state.read_with(&vcx, |s, _| s.listing.issues(ids[0]).len());
    assert_eq!(issues, 2, "both fields audited");
    assert!(shown("issue-badge Weak password", &mut vcx));
    assert!(!shown("issue-badge Weak password, Weak password", &mut vcx));
}

/// The item-level banners are gone (05 §2.3 "Password notices", option A).
#[test]
fn item_level_issue_banner_is_gone() {
    let needle = concat!("issue", "-banner");
    let mut dirs = vec![std::path::PathBuf::from(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/src"
    ))];
    let mut files = 0;
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                dirs.push(path);
            } else if path.extension().is_some_and(|e| e == "rs") {
                files += 1;
                let text = std::fs::read_to_string(&path).unwrap();
                assert!(!text.contains(needle), "{}", path.display());
            }
        }
    }
    assert!(files > 10);
}

#[gpui::test]
fn search_reuses_the_audit_and_edits_redo_it(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, ids, mut vcx) = open(dir.path(), &[("Alpha", "123"), ("Beta", STRONG)], cx);
    score(&state, &mut vcx);
    let before = state.read_with(&vcx, |s, _| s.listing.issues.clone());
    vcx.update(|_, cx| state.update(cx, |s, cx| s.set_query("Al".into(), cx)));
    let after = state.read_with(&vcx, |s, _| s.listing.issues.clone());
    assert!(std::rc::Rc::ptr_eq(&before, &after), "search re-audited");
    assert_eq!(after.len(), 1);

    vcx.update(|_, cx| state.update(cx, |s, cx| s.set_query(String::new(), cx)));
    select(&state, ids[0], &mut vcx);
    change_password(&state, STRONG, &mut vcx);
    score(&state, &mut vcx);
    let edited = state.read_with(&vcx, |s, _| s.listing.issues.clone());
    assert!(!std::rc::Rc::ptr_eq(&before, &edited));
    // Alpha now shares Beta's password.
    assert!(edited.values().all(|v| matches!(
        v.as_slice(),
        [FieldIssue {
            issue: Issue::Reused { count: 2 },
            ..
        }]
    )));
}

/// Opens one login (username, password, totp) with a fake pasteboard installed.
fn open_with_board(
    dir: &std::path::Path,
    cx: &mut TestAppContext,
) -> (Entity<AppState>, FakePasteboard, VisualTestContext) {
    let (state, ids, mut vcx) = open_items(
        dir,
        |device| {
            let mut item = login("GitHub", STRONG, device);
            item.fields.push(Field::new(
                "totp",
                FieldKind::Totp,
                SecretString::new(TOTP_URI.into()),
                1,
            ));
            vec![item]
        },
        cx,
    );
    let board = FakePasteboard::default();
    vcx.update(|_, cx| {
        state.update(cx, |s, _| {
            s.set_pasteboard(Box::new(board.clone()));
            s.settings.clipboard_clear_secs = 30;
        });
    });
    select(&state, ids[0], &mut vcx);
    (state, board, vcx)
}

fn click(key: &'static str, vcx: &mut VisualTestContext) {
    let at = vcx.debug_bounds(key).expect(key).center();
    vcx.simulate_click(at, gpui::Modifiers::none());
    vcx.run_until_parked();
}

#[gpui::test]
fn clicking_the_password_copies_it_and_keeps_it_masked(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, board, mut vcx) = open_with_board(dir.path(), cx);
    click("field-value 1", &mut vcx);
    assert_eq!(board.contents().as_deref(), Some(STRONG));
    state.read_with(&vcx, |s, _| {
        let toast = s.toast.as_ref().expect("copied pill");
        assert_eq!(toast.message.as_ref(), "Copied — clears in 30 s");
        assert_eq!(toast.place, ToastPlace::Detail);
        assert!(s.revealed.is_empty(), "the click revealed the password");
    });
    // Same auto-clear as the Copy button.
    vcx.executor().advance_clock(Duration::from_secs(31));
    vcx.run_until_parked();
    assert_eq!(board.contents(), None);
}

#[gpui::test]
fn clicking_the_totp_copies_the_current_code(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (_state, board, mut vcx) = open_with_board(dir.path(), cx);
    let totp = parse_totp(&SecretString::new(TOTP_URI.into())).unwrap();
    let before = totp.code(text::now_millis() / 1000);
    click("field-value 2", &mut vcx);
    let after = totp.code(text::now_millis() / 1000);
    let copied = board.contents().expect("copied");
    assert_eq!(copied.len(), 6);
    assert!(copied.bytes().all(|b| b.is_ascii_digit()));
    assert!(copied == before || copied == after, "not the current code");
}

#[gpui::test]
fn enter_on_a_focused_value_copies(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (_state, board, mut vcx) = open_with_board(dir.path(), cx);
    click("field-value 0", &mut vcx);
    assert_eq!(board.contents().as_deref(), Some("chris"));
    board.set("elsewhere");
    // The click focused the value area; Enter clicks it again (on key up).
    vcx.simulate_keystrokes("enter");
    vcx.simulate_event(gpui::KeyUpEvent {
        keystroke: gpui::Keystroke::parse("enter").unwrap(),
    });
    vcx.run_until_parked();
    assert_eq!(board.contents().as_deref(), Some("chris"));
}

#[gpui::test]
fn clicking_in_edit_mode_copies_nothing(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, board, mut vcx) = open_with_board(dir.path(), cx);
    let at = vcx.debug_bounds("field-value 1").unwrap().center();
    vcx.update(|_, cx| state.update(cx, |s, cx| s.begin_edit(cx)));
    vcx.run_until_parked();
    assert!(
        !shown("field-value 1", &mut vcx),
        "editor shows click-to-copy"
    );
    vcx.simulate_click(at, gpui::Modifiers::none());
    vcx.run_until_parked();
    assert_eq!(board.contents(), None);
    state.read_with(&vcx, |s, _| assert!(s.toast.is_none()));
}

#[gpui::test]
fn field_labels_and_values_share_aligned_rows_at_different_widths(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, ids, mut vcx) = open_items(
        dir.path(),
        |device| {
            let mut item = login("Alpha", STRONG, device);
            item.fields.push(Field::new(
                "notes",
                FieldKind::Notes,
                SecretString::new("First line\nSecond line\nThird line".into()),
                1,
            ));
            item.fields.push(Field::new(
                "A custom field with a longer label",
                FieldKind::Text,
                SecretString::new("Value".into()),
                1,
            ));
            vec![item]
        },
        cx,
    );
    select(&state, ids[0], &mut vcx);
    for width in [820., 1100., 1400.] {
        vcx.simulate_resize(gpui::size(px(width), px(900.)));
        vcx.run_until_parked();
        let first = vcx.debug_bounds("field-content 0").unwrap();
        for (row, label, content) in [
            ("field-row 0", "field-label 0", "field-content 0"),
            ("field-row 1", "field-label 1", "field-content 1"),
            ("field-row 2", "field-label 2", "field-content 2"),
            ("field-row 3", "field-label 3", "field-content 3"),
        ] {
            let row = vcx.debug_bounds(row).unwrap();
            let label = vcx.debug_bounds(label).unwrap();
            let content = vcx.debug_bounds(content).unwrap();
            assert_eq!(content.left(), first.left(), "aligned value column");
            assert!(label.right() < content.left(), "label beside its value");
            assert_eq!(label.top(), content.top(), "same row baseline padding");
            assert!(content.size.width > px(0.));
            assert!(content.right() <= row.right(), "content fits its row");
        }
        let single = vcx.debug_bounds("field-row 0").unwrap();
        let notes = vcx.debug_bounds("field-row 2").unwrap();
        assert!(
            notes.size.height > single.size.height,
            "notes retain line breaks"
        );
    }
}

#[gpui::test]
fn one_rule_between_last_field_and_footer(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, ids, mut vcx) = open(dir.path(), &[("Alpha", STRONG)], cx);
    select(&state, ids[0], &mut vcx);
    let last = vcx.debug_bounds("field-row 1").expect("last field row");
    let footer = vcx.debug_bounds("detail-footer").expect("footer");
    // The last row's own bottom border is the only rule: the footer follows after
    // exactly one column gap, with no extra divider (1 px + another gap) between.
    assert_eq!(footer.top() - last.bottom(), px(12.));
}

#[gpui::test]
fn field_rows_use_7px_padding_and_label_foreground_value_muted(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, ids, mut vcx) = open(dir.path(), &[("Alpha", STRONG)], cx);
    select(&state, ids[0], &mut vcx);
    for ix in 0..2 {
        let row = vcx
            .debug_bounds(Box::leak(format!("field-row {ix}").into_boxed_str()))
            .unwrap();
        let content = vcx
            .debug_bounds(Box::leak(format!("field-content {ix}").into_boxed_str()))
            .unwrap();
        assert_eq!(
            content.top() - row.top(),
            px(FIELD_ROW_PAD_Y),
            "top padding"
        );
        // Bottom: padding plus the 1 px rule.
        assert_eq!(
            row.bottom() - content.bottom(),
            px(FIELD_ROW_PAD_Y + 1.),
            "bottom padding"
        );
    }
    assert_eq!(FIELD_ROW_PAD_Y, 7., "12 px before, about 5 px less");
    // Label in the foreground colour, value in the muted foreground, both appearances.
    for mode in [
        gpui_component::ThemeMode::Light,
        gpui_component::ThemeMode::Dark,
    ] {
        vcx.update(|window, cx| {
            gpui_component::Theme::change(mode, Some(window), cx);
            let theme = cx.theme();
            assert_eq!(
                field_row_colors(cx),
                (theme.foreground, theme.muted_foreground)
            );
            assert_ne!(theme.foreground, theme.muted_foreground);
        });
    }
}

/// Draws a frame and returns the detail content probe's records from it.
fn content_probe(vcx: &mut VisualTestContext) -> crate::ui::probe::Seen {
    crate::ui::probe::take();
    vcx.update(|window, _| window.refresh());
    vcx.run_until_parked();
    crate::ui::probe::take()
        .into_iter()
        .rev()
        .find(|s| s.name == "detail-content-probe")
        .expect("detail content rendered")
}

/// No fade anywhere in the detail column (owner 2026-10-31): switching items, Edit and
/// Cancel keep the content at one element path with its state, with no animation
/// element around it, and the new item is on screen in the first frame.
#[gpui::test]
fn switching_items_and_edit_paint_at_once_without_a_fade(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, ids, mut vcx) = open(dir.path(), &[("GitHub", "a"), ("Mail", "b")], cx);
    select(&state, ids[0], &mut vcx);
    let read = content_probe(&mut vcx);
    assert!(read.path.contains(".detail."), "{}", read.path);
    assert!(
        !read.path.contains("detail-in"),
        "no fade element: {}",
        read.path
    );

    vcx.update(|_, cx| state.update(cx, |s, cx| s.begin_edit(cx)));
    vcx.run_until_parked();
    assert!(state.read_with(&vcx, |s, _| s.is_editing()));
    let editing = content_probe(&mut vcx);
    assert_eq!(editing.path, read.path, "Edit changed the container");
    assert!(!editing.fresh, "Edit remounted it");

    vcx.update(|_, cx| state.update(cx, |s, cx| s.cancel_edit(cx)));
    vcx.run_until_parked();
    assert!(!state.read_with(&vcx, |s, _| s.is_editing()));
    let cancelled = content_probe(&mut vcx);
    assert_eq!(cancelled.path, read.path, "Cancel changed the container");
    assert!(!cancelled.fresh, "Cancel remounted it");

    // Another item: same container, kept state, and its title in the very first frame.
    crate::ui::probe::take();
    select(&state, ids[1], &mut vcx);
    let first = crate::ui::probe::take()
        .into_iter()
        .find(|s| s.name == "detail-content-probe")
        .expect("a frame was drawn on selection");
    assert_eq!(first.path, read.path, "selection changed the container");
    assert!(!first.fresh, "selection remounted it");
    assert!(
        vcx.debug_bounds("detail-title Mail").is_some(),
        "Mail painted at once"
    );
}

#[gpui::test]
fn labels_show_the_stored_name_as_typed(cx: &mut TestAppContext) {
    // Owner 2026-11-22: no display-time capitalisation; a mixed-case name stays as is.
    let dir = tempfile::tempdir().unwrap();
    let (state, ids, mut vcx) = open_items(
        dir.path(),
        |device| {
            let mut item = login("Alpha", STRONG, device);
            item.fields.push(Field::new(
                "iCloud pIN",
                FieldKind::Text,
                SecretString::new("1".into()),
                1,
            ));
            vec![item]
        },
        cx,
    );
    select(&state, ids[0], &mut vcx);
    let names: Vec<String> = state.read_with(&vcx, |s, _| {
        s.selected_item()
            .unwrap()
            .fields
            .iter()
            .map(|f| f.name.clone())
            .collect()
    });
    assert_eq!(names[0], "username", "the fixture stores lowercase names");
    assert!(vcx.debug_bounds("field-label-text 0 username").is_some());
    assert!(vcx.debug_bounds("field-label-text 0 Username").is_none());
    assert!(vcx.debug_bounds("field-label-text 2 iCloud pIN").is_some());
    assert!(vcx.debug_bounds("field-label-text 2 ICloud pIN").is_none());
    // The item and the editor keep the stored spelling too.
    state.update(&mut vcx, |s, cx| s.begin_edit(cx));
    vcx.run_until_parked();
    state.read_with(&vcx, |s, _| {
        assert_eq!(s.edit_buffer().unwrap().item.fields[0].name, "username");
    });
}

#[gpui::test]
fn labels_and_headings_replace_bidi_and_control_characters(cx: &mut TestAppContext) {
    // Bug-hunt N8 (2026-11-22): an imported name's bidi override or control character
    // shows as U+FFFD; the rest of the name, its case and the stored value are kept.
    let dir = tempfile::tempdir().unwrap();
    let (state, ids, mut vcx) = open_items(
        dir.path(),
        |device| {
            let mut item = login("Alpha", STRONG, device);
            item.fields.push(Field::new(
                "user\u{202E}name",
                FieldKind::Text,
                SecretString::new("1".into()),
                1,
            ));
            item.fields.push(Field::new(
                "\u{646}\u{627}\u{645}\u{200C}\u{6A9}\u{627}\u{631}\u{628}\u{631}\u{6CC}",
                FieldKind::Text,
                SecretString::new("2".into()),
                1,
            ));
            item.fields.push(Field::new(
                "Ac\u{202E}count\u{7}",
                FieldKind::Section,
                SecretString::new(String::new()),
                1,
            ));
            vec![item]
        },
        cx,
    );
    select(&state, ids[0], &mut vcx);
    assert!(
        vcx.debug_bounds("field-label-text 2 user\u{FFFD}name")
            .is_some()
    );
    assert!(
        vcx.debug_bounds("field-label-text 2 user\u{202E}name")
            .is_none()
    );
    assert!(
        vcx.debug_bounds("section-row 4 AC\u{FFFD}COUNT\u{FFFD}")
            .is_some()
    );
    // Zero-width joiners are shaping characters, kept as stored.
    assert!(
        vcx.debug_bounds("field-label-text 3 نام\u{200C}کاربری")
            .is_some()
    );
    state.read_with(&vcx, |s, _| {
        let fields = &s.selected_item().unwrap().fields;
        assert_eq!(fields[2].name, "user\u{202E}name", "stored name unchanged");
        assert_eq!(fields[4].name, "Ac\u{202E}count\u{7}");
    });
}

#[test]
fn footer_with_and_without_created_at() {
    let now = 1_700_000_000_000u64;
    let mut item = Item::new("x", Uuid::new_v4(), now - 37 * 60_000);
    item.created_at = None;
    assert_eq!(
        footer_text(&item, now, "this Mac"),
        "modified 37m ago · this Mac"
    );
    // 2021-10-03 12:00 UTC: older than 30 days, so the date.
    item.created_at = Some(1_633_262_400_000);
    assert_eq!(
        footer_text(&item, now, "this Mac"),
        "created 2021-10-03 · modified 37m ago · this Mac"
    );
    // Recent creation reads relative, like the modified date.
    item.created_at = Some(now - 2 * 3_600_000);
    assert_eq!(
        footer_text(&item, now, "a1b2c3d4"),
        "created 2h ago · modified 37m ago · a1b2c3d4"
    );
}

fn with_section_first(device: Uuid) -> Vec<Item> {
    let mut plain = login("Plain", STRONG, device);
    plain.fields.insert(
        0,
        Field::new(
            "Website",
            FieldKind::Url,
            SecretString::new("x.com".into()),
            1,
        ),
    );
    let mut sectioned = login("Sectioned", STRONG, device);
    sectioned.fields.insert(
        0,
        Field::new(
            "account",
            FieldKind::Section,
            SecretString::new(String::new()),
            1,
        ),
    );
    sectioned.fields.push(Field::new(
        "Other stuff",
        FieldKind::Section,
        SecretString::new(String::new()),
        1,
    ));
    vec![plain, sectioned]
}

#[gpui::test]
fn section_rows_are_headings_without_actions(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, ids, mut vcx) = open_items(dir.path(), with_section_first, cx);
    select(&state, ids[0], &mut vcx);
    let first_field_top = vcx.debug_bounds("field-row 0").unwrap().top();

    select(&state, ids[1], &mut vcx);
    // Upper-cased heading; no field row, value, copy or reveal for it.
    let heading = vcx.debug_bounds("section-row 0 ACCOUNT").expect("heading");
    for none in [
        "field-row 0",
        "field-value 0",
        "field-label 0",
        "field-masked 0",
    ] {
        assert!(vcx.debug_bounds(none).is_none(), "{none}");
    }
    // First in the list: it sits directly under the tags rule like a first field.
    assert_eq!(heading.top(), first_field_top);
    // The fields after it are ordinary rows, and the trailing heading renders too.
    assert!(vcx.debug_bounds("field-row 1").is_some());
    assert!(vcx.debug_bounds("section-row 3 OTHER STUFF").is_some());
    // Copying it by index copies nothing (no toast claims a copy).
    state.update(&mut vcx, |s, cx| {
        let first = s.selected_item().unwrap().fields[0].id;
        s.copy(crate::state::CopyTarget::Field(first), cx)
    });
    state.read_with(&vcx, |s, _| {
        let toast = s.toast.as_ref().map(|t| t.message.to_string());
        assert_eq!(toast.as_deref(), Some("This item has no value"));
    });
}

#[gpui::test]
fn empty_name_shows_the_value_alone_and_feeds_no_lookup(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, ids, mut vcx) = open_items(
        dir.path(),
        |device| {
            let mut item = Item::new("Loose", device, 1);
            item.fields = vec![Field::new(
                "",
                FieldKind::Text,
                SecretString::new("just a value".into()),
                1,
            )];
            vec![item]
        },
        cx,
    );
    select(&state, ids[0], &mut vcx);
    // The label column is there but empty (no placeholder text); the value shows.
    assert!(vcx.debug_bounds("field-label-text 0 ").is_some());
    assert!(vcx.debug_bounds("field-value 0").is_some());
    state.update(&mut vcx, |s, cx| {
        let item = s.selected_item().unwrap().clone();
        assert_eq!(crate::listing::subtitle(&item), "");
        assert!(crate::listing::username_field(&item).is_none());
        s.copy(crate::state::CopyTarget::Username, cx);
        let toast = s.toast.as_ref().map(|t| t.message.to_string());
        assert_eq!(toast.as_deref(), Some("This item has no username"));
    });
}

#[gpui::test]
fn history_entries_name_their_field(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, ids, mut vcx) = open(dir.path(), &[("Alpha", STRONG)], cx);
    state.update(&mut vcx, |s, cx| {
        s.vault
            .as_mut()
            .unwrap()
            .edit(|v| v.set_field_named(ids[0], "password", SecretString::new("next".into()), 5))
            .unwrap()
            .unwrap();
        s.vault_changed();
        s.select(ids[0], cx);
        s.toggle_history(cx);
    });
    vcx.run_until_parked();
    let entry = state.read_with(&vcx, |s, _| s.selected_item().unwrap().history[0].clone());
    assert!(entry.field_id.is_some(), "core records the field");
    assert!(
        vcx.debug_bounds("history-entry 0 Password").is_some(),
        "shows which field it belonged to"
    );
}

#[gpui::test]
fn same_name_fields_render_and_reveal_separately(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, ids, mut vcx) = open_items(
        dir.path(),
        |device| {
            let mut item = Item::new("Twins", device, 1);
            let pin =
                |v: &str| Field::new("pin", FieldKind::Password, SecretString::new(v.into()), 1);
            item.fields = vec![pin("1111"), pin("2222")];
            vec![item]
        },
        cx,
    );
    select(&state, ids[0], &mut vcx);
    for key in [
        "field-label-text 0 pin",
        "field-label-text 1 pin",
        "field-masked 0",
        "field-masked 1",
    ] {
        assert!(vcx.debug_bounds(key).is_some(), "{key}");
    }
    // Reveal is keyed by field id: the twin stays masked.
    let first = state.read_with(&vcx, |s, _| s.selected_item().unwrap().fields[0].id);
    state.update(&mut vcx, |s, cx| s.toggle_reveal(first, cx));
    vcx.run_until_parked();
    assert!(vcx.debug_bounds("field-masked 0").is_none());
    assert!(vcx.debug_bounds("field-masked 1").is_some());
}

/// One item holding a single notes field with `note`; returns its id.
fn note_item(
    dir: &std::path::Path,
    note: &str,
    cx: &mut TestAppContext,
) -> (Entity<AppState>, Uuid, VisualTestContext) {
    let note = note.to_owned();
    let (state, ids, mut vcx) = open_items(
        dir,
        move |device| {
            let mut item = Item::new("Note", device, 1);
            item.fields = vec![Field::new(
                "notes",
                FieldKind::Notes,
                SecretString::new(note),
                1,
            )];
            vec![item]
        },
        cx,
    );
    select(&state, ids[0], &mut vcx);
    (state, ids[0], vcx)
}

fn leak(s: String) -> &'static str {
    Box::leak(s.into_boxed_str())
}

#[gpui::test]
fn note_images_never_load_and_show_their_alt_text(cx: &mut TestAppContext) {
    use std::sync::atomic::Ordering;
    let before = crate::screens::main::notes::IMAGE_RESOLVES.load(Ordering::SeqCst);
    let dir = tempfile::tempdir().unwrap();
    let (_state, _, mut vcx) = note_item(
        dir.path(),
        "Logo ![x](https://example.invalid/p.png) and ![y](/etc/hosts) and ![](file:///etc/passwd)",
        cx,
    );
    vcx.run_until_parked();
    assert!(vcx.debug_bounds("field-notes 0").is_some());
    assert!(
        vcx.debug_bounds("note-text x").is_some(),
        "alt text instead of an image"
    );
    assert!(vcx.debug_bounds("note-text y").is_some());
    assert_eq!(
        crate::screens::main::notes::IMAGE_RESOLVES.load(Ordering::SeqCst),
        before,
        "the image resolver was never asked: nothing fetched or read"
    );
}

#[gpui::test]
fn note_links_open_through_the_app_and_unsafe_schemes_do_nothing(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (_state, _, mut vcx) = note_item(
        dir.path(),
        "See [site](https://example.com/a) or [evil](javascript:alert(1)) or [d](data:text/html,x).",
        cx,
    );
    // The javascript: and data: links are plain text, never link elements.
    assert!(vcx.debug_bounds("note-text evil").is_some());
    assert!(vcx.debug_bounds("note-text d").is_some());
    let evil = vcx.debug_bounds("note-text evil").unwrap().center();
    vcx.simulate_click(evil, gpui::Modifiers::none());
    vcx.run_until_parked();
    assert_eq!(vcx.cx.opened_url(), None, "javascript: does nothing");
    // The web link opens through AppState::open_link.
    let link = vcx
        .debug_bounds("note-link https://example.com/a")
        .expect("web link")
        .center();
    vcx.simulate_click(link, gpui::Modifiers::none());
    vcx.run_until_parked();
    assert_eq!(
        vcx.cx.opened_url().as_deref(),
        Some("https://example.com/a")
    );
    assert!(crate::screens::main::notes::is_web_link("HTTPS://x.y"));
    assert!(!crate::screens::main::notes::is_web_link(
        "javascript:alert(1)"
    ));
    assert!(!crate::screens::main::notes::is_web_link("/etc/hosts"));
}

#[gpui::test]
fn note_reference_links_to_the_web_open_and_others_stay_plain(cx: &mut TestAppContext) {
    use std::sync::atomic::Ordering;
    let before = crate::screens::main::notes::IMAGE_RESOLVES.load(Ordering::SeqCst);
    let dir = tempfile::tempdir().unwrap();
    let (_state, _, mut vcx) = note_item(
        dir.path(),
        "Full [site][Full], collapsed [coll][], shortcut [SHORT].\n\
         Mail [me][m], logo ![pic][img], plain [nothing].\n\n\
         [full]: https://example.org/full\n\
         [Coll]: https://example.org/coll\n\
         [short]: https://example.org/short\n\
         [m]: mailto:a@b.c\n\
         [img]: https://example.invalid/p.png",
        cx,
    );
    vcx.run_until_parked();
    for form in ["full", "coll", "short"] {
        let selector = leak(format!("note-link https://example.org/{form}"));
        assert!(vcx.debug_bounds(selector).is_some(), "{form} is a web link");
    }
    assert!(
        vcx.debug_bounds("note-text nothing").is_none(),
        "no stray plugin node"
    );
    // The mailto: reference and the image reference are plain text; nothing loads.
    assert!(
        vcx.debug_bounds("note-text me").is_some(),
        "mailto stays plain"
    );
    assert!(
        vcx.debug_bounds("note-text pic").is_some(),
        "image shows alt text"
    );
    assert_eq!(
        crate::screens::main::notes::IMAGE_RESOLVES.load(Ordering::SeqCst),
        before
    );
    let link = vcx
        .debug_bounds("note-link https://example.org/full")
        .unwrap()
        .center();
    vcx.simulate_click(link, gpui::Modifiers::none());
    vcx.run_until_parked();
    assert_eq!(
        vcx.cx.opened_url().as_deref(),
        Some("https://example.org/full")
    );
}

#[gpui::test]
fn raw_html_in_a_note_is_shown_literally(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let raw = "<b>x</b><script>alert(1)</script>";
    let (_state, _, mut vcx) = note_item(dir.path(), raw, cx);
    assert!(
        vcx.debug_bounds(leak(format!("note-literal {raw}")))
            .is_some(),
        "the paragraph shows its source, tags and all"
    );
    let block = "<div onclick=\"x()\">\nhi\n</div>";
    let dir2 = tempfile::tempdir().unwrap();
    let (_state, _, mut vcx) = note_item(dir2.path(), block, cx);
    assert!(
        vcx.debug_bounds(leak(format!("note-literal {block}")))
            .is_some()
    );
}

#[gpui::test]
fn note_copy_is_raw_and_the_body_is_not_click_to_copy(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let raw = "# Title\n\n- **one**\n- two";
    let (state, id, mut vcx) = note_item(dir.path(), raw, cx);
    let board = FakePasteboard::default();
    state.update(&mut vcx, |s, _| s.set_pasteboard(Box::new(board.clone())));
    // No copy-on-click area on the body: clicking it copies nothing.
    assert!(vcx.debug_bounds("field-value 0").is_none());
    let body = vcx.debug_bounds("field-notes 0").unwrap().center();
    vcx.simulate_click(body, gpui::Modifiers::none());
    vcx.run_until_parked();
    assert_eq!(board.contents(), None);
    // The row's Copy button copies the stored Markdown unchanged.
    let copy = vcx.debug_bounds("copy 0");
    let field = state.read_with(&vcx, |s, _| {
        s.unlocked_vault().unwrap().get(id).unwrap().fields[0].id
    });
    match copy {
        Some(b) => vcx.simulate_click(b.center(), gpui::Modifiers::none()),
        None => state.update(&mut vcx, |s, cx| {
            s.copy(crate::state::CopyTarget::Field(field), cx)
        }),
    }
    vcx.run_until_parked();
    assert_eq!(board.contents().as_deref(), Some(raw));
}

#[gpui::test]
fn long_note_renders_and_keeps_the_row_padding(cx: &mut TestAppContext) {
    let mut note = String::new();
    while note.len() < 50 * 1024 {
        note.push_str(
            "## Section\n\nSome **bold** text with a [link](https://example.com).\n\n- a\n- b\n\n",
        );
    }
    let dir = tempfile::tempdir().unwrap();
    let (_state, _, mut vcx) = note_item(dir.path(), &note, cx);
    vcx.run_until_parked();
    let row = vcx.debug_bounds("field-row 0").expect("rendered");
    let content = vcx.debug_bounds("field-content 0").unwrap();
    assert_eq!(
        content.top() - row.top(),
        px(FIELD_ROW_PAD_Y),
        "7 px padding"
    );
    assert!(
        row.size.height > px(500.),
        "no scroll box of its own: the row grows"
    );
}

#[gpui::test]
fn note_text_follows_the_text_size_setting(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _, mut vcx) = note_item(dir.path(), "One\n\nTwo\n\nThree", cx);
    let small = vcx.debug_bounds("field-notes 0").unwrap().size.height;
    state.update(&mut vcx, |s, cx| {
        s.update_settings(cx, |st| st.text_size = crate::state::TextSize::Larger)
    });
    vcx.update(|window, _| window.refresh());
    vcx.run_until_parked();
    let large = vcx.debug_bounds("field-notes 0").unwrap().size.height;
    assert!(large > small, "{small:?} -> {large:?}");
}

#[gpui::test]
fn note_lines_lists_and_paragraphs_keep_their_shape(cx: &mut TestAppContext) {
    let height = |note: &str, cx: &mut TestAppContext| {
        let dir = tempfile::tempdir().unwrap();
        let (_s, _, mut vcx) = note_item(dir.path(), note, cx);
        vcx.debug_bounds("field-notes 0").unwrap().size.height
    };
    let one = height("PIN 1234", cx);
    let two = height("PIN 1234\nDoor 5678", cx);
    assert!(two > one * 1.5, "two lines, not one: {one:?} vs {two:?}");
    // A list is still a list: one item per line, like the two-line paragraph.
    let list = height("- PIN 1234\n- Door 5678", cx);
    assert!(list > one * 1.5, "{list:?}");
    // A blank line still makes two paragraphs (with the paragraph gap: taller).
    let paragraphs = height("PIN 1234\n\nDoor 5678", cx);
    assert!(paragraphs > two, "{paragraphs:?} vs {two:?}");
    // CRLF: the same two lines of one paragraph (no paragraph gap).
    let crlf = height("PIN 1234\r\nDoor 5678", cx);
    assert_eq!(crlf, two, "CRLF renders like LF");
    // The same URL twice: two link elements, no id clash.
    let dir = tempfile::tempdir().unwrap();
    let (_s, _, mut vcx) = note_item(
        dir.path(),
        "[a](https://example.com) and [b](https://example.com)",
        cx,
    );
    assert!(vcx.debug_bounds("note-link https://example.com").is_some());
    // A fenced block keeps its lines exactly (untouched by the line-break pass).
    let fenced = height("```\nPIN 1234\nDoor 5678\n```", cx);
    assert!(fenced > one * 1.5, "{fenced:?}");
    let fenced_crlf = height("```\r\nPIN 1234\r\nDoor 5678\r\n```", cx);
    assert_eq!(fenced_crlf, fenced, "a CRLF fence renders like an LF one");
}

fn hold(mods: gpui::Modifiers, vcx: &mut VisualTestContext) {
    vcx.simulate_modifiers_change(mods);
    vcx.run_until_parked();
}

fn option() -> gpui::Modifiers {
    gpui::Modifiers {
        alt: true,
        ..Default::default()
    }
}

/// 05 §2.3 "Hold ⌥ to reveal": ⌥ alone shows the masked password, release masks it
/// again, and the per-field reveal set is never touched.
#[gpui::test]
fn holding_option_reveals_masked_values_until_release(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, ids, mut vcx) = open(dir.path(), &[("GitHub", STRONG)], cx);
    select(&state, ids[0], &mut vcx);
    assert!(shown("field-masked 1", &mut vcx));
    assert!(!shown("field-plain 1", &mut vcx));

    hold(option(), &mut vcx);
    assert!(shown("field-plain 1", &mut vcx), "plain value while held");
    assert!(!shown("field-masked 1", &mut vcx));
    assert!(state.read_with(&vcx, |s, _| s.revealed.is_empty()));

    hold(gpui::Modifiers::none(), &mut vcx);
    assert!(shown("field-masked 1", &mut vcx), "dots after release");
    assert!(!shown("field-plain 1", &mut vcx));

    // ⌥ as part of a chord (⌘⌥…) does not reveal.
    hold(
        gpui::Modifiers {
            alt: true,
            platform: true,
            ..Default::default()
        },
        &mut vcx,
    );
    assert!(shown("field-masked 1", &mut vcx));
}

/// Finding 29: on a card, a TOTP field named "Number" is a one-time code (no reveal
/// toggle, nothing revealed under ⌥) and a PIN named "Number" is masked by the PIN rule;
/// a Text "number" keeps the card-number mask. Item windows and the backup viewer draw the
/// same rows (`ReadDetail`).
#[gpui::test]
fn card_fields_named_number_follow_their_own_kind(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, ids, mut vcx) = open_items(
        dir.path(),
        |device| {
            let mut card =
                crate::templates::tagged(crate::templates::Template::Card, "Visa", device, 1);
            let f = |kind, v: &str| Field::new("Number", kind, SecretString::new(v.into()), 1);
            card.fields = vec![
                f(FieldKind::Totp, TOTP_URI),
                f(FieldKind::Pin, "4821"),
                f(FieldKind::Text, "4242 4242 4242 4242"),
            ];
            vec![card]
        },
        cx,
    );
    select(&state, ids[0], &mut vcx);
    for held in [false, true] {
        if held {
            hold(option(), &mut vcx);
        }
        assert!(
            !shown("field-reveal 0", &mut vcx),
            "held {held}: no reveal for a TOTP"
        );
        assert!(
            !shown("totp-invalid", &mut vcx),
            "held {held}: shown as a code"
        );
        assert!(shown("field-reveal 1", &mut vcx), "the PIN's own toggle");
        assert_eq!(
            shown("field-masked 1", &mut vcx),
            !held,
            "PIN by the PIN rule"
        );
        assert!(
            shown("field-reveal 2", &mut vcx),
            "the card number's toggle"
        );
    }
}

/// ⌥ released while focus sits in an overlay under Root (a dialog): the key-up never
/// reaches the main screen, so leaving the screen already ended the reveal.
#[gpui::test]
fn option_released_in_an_overlay_leaves_values_masked(cx: &mut TestAppContext) {
    use gpui_component::WindowExt as _;
    let dir = tempfile::tempdir().unwrap();
    let (state, ids, mut vcx) = open(dir.path(), &[("GitHub", STRONG)], cx);
    // gpui reports focus moves only within an active window.
    vcx.update(|window, _| window.activate_window());
    select(&state, ids[0], &mut vcx);
    hold(option(), &mut vcx);
    assert!(shown("field-plain 1", &mut vcx));

    let overlay = vcx.update(|window, cx| {
        let focus = cx.focus_handle();
        let inner = focus.clone();
        window.open_dialog(cx, move |dialog, _, _| {
            dialog
                .title("Overlay")
                .child(gpui::div().track_focus(&inner).child("overlay"))
        });
        focus
    });
    vcx.run_until_parked();
    vcx.update(|window, cx| window.focus(&overlay, cx));
    vcx.run_until_parked();
    assert!(
        vcx.update(|window, cx| overlay.is_focused(window) || overlay.contains_focused(window, cx))
    );
    hold(gpui::Modifiers::none(), &mut vcx);
    assert!(!state.read_with(&vcx, |s, _| s.option_reveal));
    assert!(
        shown("field-masked 1", &mut vcx),
        "dots after release in the overlay"
    );
    assert!(!shown("field-plain 1", &mut vcx));
}

/// A small window with the delete confirm open and many wrapping tags still lays out
/// the fields: the tags block is capped and scrolls on its own.
#[gpui::test]
fn many_tags_and_delete_confirm_leave_room_for_fields(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, ids, mut vcx) = open_items(
        dir.path(),
        |device| {
            let mut item = login("Tagged", STRONG, device);
            item.tags = (0..30)
                .map(|i| format!("a-rather-long-tag-name-number-{i}"))
                .collect();
            vec![item]
        },
        cx,
    );
    vcx.simulate_resize(gpui::size(gpui::px(820.), gpui::px(520.)));
    select(&state, ids[0], &mut vcx);
    state.update(&mut vcx, |s, cx| s.request_delete(cx));
    vcx.run_until_parked();
    assert!(shown("delete-confirm", &mut vcx), "confirm open");
    let bounds = |key: &'static str, vcx: &mut VisualTestContext| {
        vcx.debug_bounds(key)
            .unwrap_or_else(|| panic!("{key} not rendered"))
    };
    let tags = bounds("detail-tags", &mut vcx);
    assert!(tags.size.height <= gpui::px(TAGS_MAX_H));
    let scroll = bounds("detail-scroll", &mut vcx);
    let row = bounds("field-row 0", &mut vcx);
    assert!(
        scroll.size.height >= row.size.height,
        "scroll area {scroll:?}"
    );
    assert!(
        row.bottom() <= scroll.bottom() && scroll.bottom() <= gpui::px(520.),
        "first row inside the window: {row:?} in {scroll:?}"
    );
}

/// A held ⌥ that never sees its key-up (selection moved, lock, the window lost key
/// status) cannot leave secrets on screen.
#[gpui::test]
fn option_reveal_clears_on_selection_lock_and_blur(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, ids, mut vcx) = open(dir.path(), &[("A", STRONG), ("B", STRONG)], cx);
    select(&state, ids[0], &mut vcx);
    let held = |vcx: &mut VisualTestContext| state.read_with(vcx, |s, _| s.option_reveal);

    hold(option(), &mut vcx);
    assert!(held(&mut vcx));
    select(&state, ids[1], &mut vcx);
    assert!(!held(&mut vcx), "selection change");
    assert!(shown("field-masked 1", &mut vcx));

    hold(gpui::Modifiers::none(), &mut vcx);
    hold(option(), &mut vcx);
    assert!(held(&mut vcx));
    vcx.update(|window, _| window.activate_window());
    vcx.run_until_parked();
    assert!(held(&mut vcx), "activation alone keeps it");
    vcx.deactivate_window();
    assert!(!held(&mut vcx), "window blur");
    assert!(shown("field-masked 1", &mut vcx));

    hold(gpui::Modifiers::none(), &mut vcx);
    hold(option(), &mut vcx);
    assert!(held(&mut vcx));
    state.update(&mut vcx, |s, cx| s.lock(cx));
    vcx.run_until_parked();
    assert!(!held(&mut vcx), "lock");
}

/// 05 §2.3 "Detail header is pinned": scrolling the fields leaves the header, tags and
/// rule in place, and the first row still sits right under the rule.
#[gpui::test]
fn detail_header_stays_pinned_while_fields_scroll(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, ids, mut vcx) = open_items(
        dir.path(),
        |device| {
            let mut item = login("Long", STRONG, device);
            item.tags = vec!["infra".into()];
            for i in 0..40 {
                item.fields.push(Field::new(
                    format!("field {i}"),
                    FieldKind::Text,
                    SecretString::new(format!("value {i}")),
                    1,
                ));
            }
            vec![item]
        },
        cx,
    );
    select(&state, ids[0], &mut vcx);
    let bounds = |key: &'static str, vcx: &mut VisualTestContext| {
        vcx.debug_bounds(key)
            .unwrap_or_else(|| panic!("{key} not rendered"))
    };
    let header = bounds("detail-header", &mut vcx);
    let rule = bounds("detail-fields-rule", &mut vcx);
    let row = bounds("field-row 0", &mut vcx);
    assert_eq!(
        row.top(),
        rule.bottom(),
        "first row directly under the rule"
    );

    let scroll = bounds("detail-footer", &mut vcx);
    assert!(scroll.top() > header.bottom());
    let at = row.center();
    vcx.simulate_event(gpui::ScrollEvent {
        position: at,
        delta: gpui::ScrollDelta::Pixels(gpui::point(gpui::px(0.), gpui::px(-300.))),
        ..Default::default()
    });
    vcx.run_until_parked();
    assert!(
        bounds("field-row 0", &mut vcx).top() < row.top(),
        "fields scrolled"
    );
    assert_eq!(bounds("detail-header", &mut vcx), header, "header pinned");
    assert_eq!(bounds("detail-fields-rule", &mut vcx), rule, "rule pinned");
}

/// 05 "Field icons": a known symbol sits 8 px left of its label (shifting only that
/// label); a row without one, or with a name this build does not know, is unchanged.
#[gpui::test]
fn field_icon_sits_left_of_the_label_only_on_its_row(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, ids, mut vcx) = open_items(
        dir.path(),
        |device| {
            let mut item = login("Alpha", STRONG, device);
            item.fields[0].icon = Some("KeyRound".into());
            let mut future = Field::new("pin", FieldKind::Text, SecretString::new("1".into()), 1);
            future.icon = Some("x-future-symbol".into());
            item.fields.push(future);
            // A crafted icon on a heading: sections never show one.
            let mut heading = Field::new(
                "Extras",
                FieldKind::Section,
                SecretString::new(String::new()),
                1,
            );
            heading.icon = Some("Lock".into());
            item.fields.push(heading);
            vec![item]
        },
        cx,
    );
    select(&state, ids[0], &mut vcx);
    let icon = vcx
        .debug_bounds("field-row-icon 0 KeyRound")
        .expect("icon on row 0");
    let label = vcx.debug_bounds("field-label 0").unwrap();
    let text = vcx.debug_bounds("field-label-text 0 username").unwrap();
    assert_eq!(icon.size.width, px(16.), "16 px glyph box");
    assert_eq!(icon.left(), label.left(), "icon leads the label column");
    assert_eq!(text.left() - label.left(), px(16. + FIELD_ICON_GAP));
    // The glyph box is one label line tall, so the glyph is centred on that line.
    assert_eq!(icon.top(), text.top(), "on the label's first line");
    assert_eq!(icon.size.height, text.size.height, "one line tall");
    // No icon and an unknown name: the label starts at the column's edge, as before.
    for (ix, shown) in [(1, "password"), (2, "pin")] {
        let label = vcx.debug_bounds(leak(format!("field-label {ix}"))).unwrap();
        let text = vcx
            .debug_bounds(leak(format!("field-label-text {ix} {shown}")))
            .unwrap();
        assert_eq!(text.left(), label.left(), "row {ix} unshifted");
        for (_, symbol, _) in crate::icon::SYMBOLS {
            let sel = leak(format!("field-row-icon {ix} {symbol:?}"));
            assert!(vcx.debug_bounds(sel).is_none(), "row {ix} has no icon");
        }
    }
    assert!(vcx.debug_bounds("section-row 3 EXTRAS").is_some());
    assert!(
        vcx.debug_bounds("field-row-icon 3 Lock").is_none(),
        "no icon on a section"
    );
    // The value column does not move for the icon.
    let c0 = vcx.debug_bounds("field-content 0").unwrap();
    let c1 = vcx.debug_bounds("field-content 1").unwrap();
    assert_eq!(c0.left(), c1.left());
}

/// 05 "Field icons" at the largest text size: a long label wraps beside its icon; the
/// icon sits on the label's first line, not centred on the wrapped block.
#[gpui::test]
fn field_icon_tops_a_wrapping_label_at_the_largest_text_size(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, ids, mut vcx) = open_items(
        dir.path(),
        |device| {
            let mut item = login("Alpha", STRONG, device);
            let mut long = Field::new(
                "recovery passphrase for the offline backup drive kept in the safe",
                FieldKind::Text,
                SecretString::new("1".into()),
                1,
            );
            long.icon = Some("KeyRound".into());
            item.fields.push(long);
            vec![item]
        },
        cx,
    );
    select(&state, ids[0], &mut vcx);
    state.update(&mut vcx, |s, cx| {
        s.update_settings(cx, |st| st.text_size = crate::state::TextSize::Larger)
    });
    vcx.update(|window, _| window.refresh());
    vcx.run_until_parked();
    let icon = vcx
        .debug_bounds("field-row-icon 2 KeyRound")
        .expect("icon on row 2");
    let text = vcx
        .debug_bounds(
            "field-label-text 2 recovery passphrase for the offline backup drive kept in the safe",
        )
        .unwrap();
    assert!(
        text.size.height > icon.size.height * 1.5,
        "the label wraps: {:?} vs icon {:?}",
        text.size,
        icon.size
    );
    assert_eq!(icon.top(), text.top(), "icon on the first line");
    assert!(
        icon.size.height > px(16.),
        "one Larger line tall, not the glyph"
    );
}

/// 05 §2.3 "Password notices": trashed items show no strips. A weak login is flagged
/// while live; once deleted, its Recently Deleted detail draws none.
#[gpui::test]
fn trashed_item_shows_no_password_notices(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, ids, mut vcx) = open(dir.path(), &[("Bank", "123"), ("Keep", STRONG)], cx);
    select(&state, ids[0], &mut vcx);
    score(&state, &mut vcx);
    let pw = field_id(&state, ids[0], 1, &vcx);
    assert!(
        strip(pw, "Weak Password", &mut vcx).is_some(),
        "flagged while live"
    );

    vcx.update(|_, cx| {
        state.update(cx, |s, cx| {
            s.request_delete(cx);
            s.confirm_delete(cx);
        })
    });
    vcx.run_until_parked();
    vcx.update(|_, cx| {
        state.update(cx, |s, cx| {
            s.set_filter(crate::state::Filter::RecentlyDeleted, cx)
        })
    });
    vcx.run_until_parked();
    select(&state, ids[0], &mut vcx);
    state.read_with(&vcx, |s, _| {
        assert!(s.viewing_trash());
        assert_eq!(s.trashed_item().map(|i| i.id), Some(ids[0]));
    });
    assert!(shown("detail-title Bank", &mut vcx), "trash detail drawn");
    assert!(strip(pw, "Weak Password", &mut vcx).is_none());
    assert!(strip(pw, "Reused Password", &mut vcx).is_none());
    assert!(!shown("issue-badge Weak password", &mut vcx));
}

/// An item holding one PIN field "CVV" with `pin`.
fn pin_item(title: &str, pin: &str, device: Uuid) -> Item {
    let mut item = Item::new(title, device, 1);
    item.fields.push(Field::new(
        "CVV",
        FieldKind::Pin,
        SecretString::new(pin.into()),
        1,
    ));
    item
}

/// 05 §2.3 `pin` (owner 2026-11-15): read mode masks a PIN like a password, reveals it
/// on the toggle, and a click copies it through the secret pasteboard with the clear
/// timer without revealing it.
#[gpui::test]
fn pin_is_masked_revealed_and_copied_like_a_password(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, ids, mut vcx) = open_items(dir.path(), |d| vec![pin_item("Visa", "0042", d)], cx);
    let board = FakePasteboard::default();
    vcx.update(|_, cx| {
        state.update(cx, |s, _| {
            s.set_pasteboard(Box::new(board.clone()));
            s.settings.clipboard_clear_secs = 30;
        });
    });
    select(&state, ids[0], &mut vcx);
    assert!(shown("field-masked 0", &mut vcx));
    assert!(!shown("field-plain 0", &mut vcx));

    click("field-value 0", &mut vcx);
    assert_eq!(board.contents().as_deref(), Some("0042"));
    state.read_with(&vcx, |s, _| {
        let toast = s.toast.as_ref().expect("copied pill");
        assert_eq!(toast.message.as_ref(), "Copied — clears in 30 s");
        assert!(s.revealed.is_empty(), "the click revealed the PIN");
    });
    vcx.executor().advance_clock(Duration::from_secs(31));
    vcx.run_until_parked();
    assert_eq!(board.contents(), None);

    // ⌘⇧C copies passwords only: a PIN-only item has none.
    state.update(&mut vcx, |s, cx| s.copy(CopyTarget::Password, cx));
    assert_eq!(board.contents(), None);

    let field = field_id(&state, ids[0], 0, &vcx);
    state.update(&mut vcx, |s, cx| s.toggle_reveal(field, cx));
    vcx.run_until_parked();
    assert!(shown("field-plain 0", &mut vcx));
    assert!(!shown("field-masked 0", &mut vcx));
}

/// A short PIN shared by two items is outside the audit: no issue, no list badge, no
/// notice strips (05 §2.3 `pin`).
#[gpui::test]
fn short_reused_pin_has_no_issue_badge_or_strip(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, ids, mut vcx) = open_items(
        dir.path(),
        |d| vec![pin_item("Alpha", "12", d), pin_item("Beta", "12", d)],
        cx,
    );
    select(&state, ids[0], &mut vcx);
    state.read_with(&vcx, |s, _| assert!(s.listing.issues.is_empty()));
    assert!(!shown("issue-badge Weak password", &mut vcx));
    assert!(!shown("issue-badge Reused password", &mut vcx));
    let pin = field_id(&state, ids[0], 0, &vcx);
    assert!(strip(pin, "Weak Password", &mut vcx).is_none());
    assert!(strip(pin, "Reused Password", &mut vcx).is_none());
}

/// History of a removed field falls to the first password row, else the first PIN row
/// (a Card with only a CVV), never nowhere.
#[test]
fn removed_field_history_falls_back_to_a_password_or_pin_row() {
    let d = Uuid::new_v4();
    let entry = HistoryEntry {
        value: SecretString::new("old".into()),
        replaced_at: 5,
        field_id: Some(Uuid::new_v4()),
        rev: None,
    };
    let card = pin_item("Visa", "1", d);
    assert_eq!(history_row(&card.fields, &entry), Some(0));
    let mut both = card.clone();
    both.fields.push(login("x", "p", d).fields.remove(1));
    assert_eq!(history_row(&both.fields, &entry), Some(1), "password first");
    assert_eq!(history_row(&Item::new("n", d, 1).fields, &entry), None);
    // Two passwords (2026-11-17): a removed field's entry still goes to the first one,
    // while each password's own entry sits under its own row.
    let mut two = login("x", "p", d);
    two.fields.push(Field::new(
        "Recovery",
        FieldKind::Password,
        SecretString::new("r".into()),
        1,
    ));
    assert_eq!(history_row(&two.fields, &entry), Some(1), "first password");
    let own = |field: usize| HistoryEntry {
        field_id: Some(two.fields[field].id),
        rev: None,
        ..entry.clone()
    };
    assert_eq!(history_row(&two.fields, &own(1)), Some(1));
    assert_eq!(history_row(&two.fields, &own(2)), Some(2));
    // A field that is no longer a password or PIN (kind changed) falls back too.
    assert_eq!(history_row(&two.fields, &own(0)), Some(1), "text field");
}

/// The item with two password fields "Password" and "Recovery" whose history holds one
/// entry of the first and two of the second, at distinct stamps (separate saves).
fn two_password_history(
    dir: &std::path::Path,
    cx: &mut TestAppContext,
) -> (Entity<AppState>, Uuid, [Uuid; 2], VisualTestContext) {
    let (state, ids, mut vcx) = open_items(
        dir,
        |d| {
            let mut item = Item::new("Twin", d, 1);
            let pw = |name: &str, v: &str| {
                Field::new(name, FieldKind::Password, SecretString::new(v.into()), 1)
            };
            item.fields = vec![pw("Password", "a1"), pw("Recovery", "b1")];
            vec![item]
        },
        cx,
    );
    let id = ids[0];
    let fields = [field_id(&state, id, 0, &vcx), field_id(&state, id, 1, &vcx)];
    state.update(&mut vcx, |s, cx| {
        s.vault
            .as_mut()
            .unwrap()
            .edit(|v| {
                v.set_field(id, fields[0], SecretString::new("a2".into()), 20)?;
                v.set_field(id, fields[1], SecretString::new("b2".into()), 30)?;
                v.set_field(id, fields[1], SecretString::new("b3".into()), 40)
            })
            .unwrap()
            .unwrap();
        s.vault_changed();
        s.select(id, cx);
        s.toggle_history(cx);
    });
    vcx.run_until_parked();
    (state, id, fields, vcx)
}

/// 05 §2.3 (owner 2026-11-17, bug-hunt note 1): with two password fields each entry sits
/// under its own field's row, each disclosure counting and copying only its own.
#[gpui::test]
fn two_password_fields_show_their_own_history(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _id, _fields, mut vcx) = two_password_history(dir.path(), cx);
    let board = FakePasteboard::default();
    state.update(&mut vcx, |s, _| s.set_pasteboard(Box::new(board.clone())));
    let at = |vcx: &mut VisualTestContext, k: &'static str| vcx.debug_bounds(k).expect(k);
    let (first, second) = (at(&mut vcx, "field-value 0"), at(&mut vcx, "field-value 1"));
    let (t1, t2) = (
        at(&mut vcx, "history-toggle"),
        at(&mut vcx, "history-toggle pw1"),
    );
    assert!(first.bottom() <= t1.top() && t1.bottom() <= second.top());
    assert!(second.bottom() <= t2.top());
    // The first password row keeps "Password history"; later rows use the field's name.
    at(&mut vcx, "history-label Password history (1)");
    at(&mut vcx, "history-label Recovery history (2)");
    assert!(!shown("history-label Password history (2)", &mut vcx));
    at(&mut vcx, "history-entry 0 Password");
    assert!(!shown("history-entry 1 Password", &mut vcx), "one entry");
    at(&mut vcx, "history-entry 0 Recovery pw1");
    at(&mut vcx, "history-entry 1 Recovery pw1");
    assert!(!shown("history-entry 0 Password pw1", &mut vcx));
    click("history-copy 1 pw1", &mut vcx);
    assert_eq!(board.contents().as_deref(), Some("b1"));
    click("history-copy 0", &mut vcx);
    assert_eq!(board.contents().as_deref(), Some("a1"));
}

/// "Clear history" under the second password's disclosure marks only that field's
/// entries; the first password's entry stays, before and after Save.
#[gpui::test]
fn clearing_the_second_password_history_keeps_the_first(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, id, fields, mut vcx) = two_password_history(dir.path(), cx);
    state.update(&mut vcx, |s, cx| s.begin_edit(cx));
    vcx.run_until_parked();
    click("history-clear pw1", &mut vcx);
    state.read_with(&vcx, |s, _| {
        let b = s.edit_buffer().unwrap();
        let left: Vec<_> = b.history().map(|h| h.field_id).collect();
        assert_eq!(left, [Some(fields[0])]);
    });
    assert!(
        shown("history-removed 2 pw1", &mut vcx),
        "second counts two"
    );
    assert!(!shown("history-removed 2", &mut vcx));
    assert!(shown("history-remove 0", &mut vcx), "first entry kept");
    vcx.update(|_, cx| state.update(cx, |s, cx| s.save_edit(cx)));
    vcx.run_until_parked();
    state.read_with(&vcx, |s, _| {
        let item = s.unlocked_vault().unwrap().get(id).unwrap();
        let ids: Vec<_> = item.history.iter().map(|h| h.field_id).collect();
        assert_eq!(ids, [Some(fields[0])]);
    });
}

/// 05 §2.3 "Password notices": the strip's dot is centred on the first text line
/// (within 1 px) at the default and the Larger text size, on one line (wide pane) and
/// when the notice wraps (narrow pane).
#[gpui::test]
fn issue_strip_dot_centres_on_the_first_line(cx: &mut TestAppContext) {
    for larger in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let (state, ids, mut vcx) = open(dir.path(), &[("Bank", "123")], cx);
        // Wide enough that the notice is one line: the text box is the line box.
        vcx.simulate_resize(gpui::size(px(1600.), px(900.)));
        select(&state, ids[0], &mut vcx);
        score(&state, &mut vcx);
        if larger {
            state.update(&mut vcx, |s, cx| {
                s.update_settings(cx, |st| st.text_size = crate::state::TextSize::Larger)
            });
            vcx.update(|window, _| window.refresh());
        }
        vcx.run_until_parked();
        let pw = field_id(&state, ids[0], 1, &vcx);
        let dot = vcx
            .debug_bounds(leak(format!("issue-dot {pw} Weak Password")))
            .expect("dot drawn");
        let text = vcx
            .debug_bounds(leak(format!("issue-text {pw} Weak Password")))
            .expect("text drawn");
        let line = text.size.height;
        assert!(line < dot.size.height * 3., "one line: {text:?}");
        let (dc, tc) = (dot.center().y, text.top() + line / 2.);
        assert!(
            (dc - tc).abs() <= px(1.),
            "larger {larger}: dot centre {dc:?}, first line centre {tc:?}"
        );

        // Detail at its minimum: the notice wraps; the dot stays on the first line
        // (one line is `line` tall, measured above at the same text size).
        vcx.simulate_resize(gpui::size(px(760.), px(900.)));
        vcx.run_until_parked();
        let dot = vcx
            .debug_bounds(leak(format!("issue-dot {pw} Weak Password")))
            .expect("dot drawn");
        let text = vcx
            .debug_bounds(leak(format!("issue-text {pw} Weak Password")))
            .expect("text drawn");
        let strip = strip(pw, "Weak Password", &mut vcx).expect("strip drawn");
        assert!(
            text.size.height >= line * 1.9,
            "larger {larger}: wraps to two or more lines: {text:?} (line {line:?})"
        );
        assert!(
            strip.size.height > line * 1.9,
            "taller than one line: {strip:?}"
        );
        let (dc, tc) = (dot.center().y, text.top() + line / 2.);
        assert!(
            (dc - tc).abs() <= px(1.),
            "larger {larger}, wrapped: dot centre {dc:?}, first line centre {tc:?}"
        );
    }
}

#[path = "detail_history_tests.rs"]
mod history;

thread_local! {
    /// Groupings built by `history_by_row` and `issues_by_field` on this thread (findings
    /// 67 and 75: once per render each, not once per row).
    pub(super) static GROUPINGS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[path = "detail_cost_tests.rs"]
mod cost;

/// Security review 2026-12-22 L-68, L-69: the title and a URL value are drawn with bidi and
/// invisible characters shown as U+FFFD; the stored value is unchanged, and a URL macOS
/// cannot parse is refused with the toast, never opened.
#[gpui::test]
fn titles_and_url_values_are_drawn_safe(cx: &mut TestAppContext) {
    const URL: &str = "https://evil.example/\u{202e}moc.knab";
    let dir = tempfile::tempdir().unwrap();
    let (state, ids, mut vcx) = open_items(
        dir.path(),
        |device| {
            let mut item = Item::new("Bank\u{202e}lanigiro", device, 1);
            let url = SecretString::new(URL.into());
            item.fields = vec![Field::new("website", FieldKind::Url, url, 1)];
            vec![item]
        },
        cx,
    );
    select(&state, ids[0], &mut vcx);
    assert!(shown("detail-title Bank\u{fffd}lanigiro", &mut vcx));
    assert!(shown(
        "field-url 0 https://evil.example/\u{fffd}moc.knab",
        &mut vcx
    ));
    state.update(&mut vcx, |s, cx| {
        let item = s.shown_item().unwrap();
        assert_eq!(
            item.fields[0].value.expose_secret(),
            URL,
            "stored as it was"
        );
        s.open_url(Some(0), cx);
        assert_eq!(
            s.toast.as_ref().unwrap().message.as_ref(),
            "Can't open this link"
        );
    });
    vcx.run_until_parked();
    assert_eq!(vcx.cx.opened_url(), None);
}
