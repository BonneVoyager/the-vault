//! Display cost on hostile imports (security scan 2026-12-05, wave A): history and
//! notices grouped once per render (findings 67, 75), one-time codes parsed once per
//! field version and capped (48), and notes too large to format shown as plain text in
//! every host (17).

use std::time::Duration;

use gpui::{AnyWindowHandle, Render};

use super::*;
use crate::screens::main::notes::{TOO_LARGE_TO_FORMAT, TOO_LARGE_TO_SHOW};
use crate::state::field_cache_test as caches;

fn groupings() -> usize {
    GROUPINGS.with(std::cell::Cell::get)
}

fn refresh(vcx: &mut VisualTestContext) {
    vcx.update(|w, _| w.refresh());
    vcx.run_until_parked();
}

fn entry(value: &str, replaced_at: u64, field_id: Option<Uuid>) -> HistoryEntry {
    HistoryEntry {
        value: SecretString::new(value.into()),
        replaced_at,
        field_id,
        rev: None,
    }
}

fn field(name: &str, kind: FieldKind, value: &str) -> Field {
    Field::new(name, kind, SecretString::new(value.into()), 1)
}

/// The grouping puts every entry where `history_row` does, in history order: under its
/// own password or PIN row, a removed field's or a field-less entry under the first
/// password row, else the first PIN row.
#[test]
fn history_groups_match_the_per_entry_rule() {
    let fields = vec![
        field("user", FieldKind::Text, "u"),
        field("PIN", FieldKind::Pin, "1234"),
        field("password", FieldKind::Password, "a"),
        field("recovery", FieldKind::Password, "b"),
    ];
    let removed = Uuid::new_v4();
    let history = vec![
        entry("r1", 9, Some(fields[3].id)),
        entry("p1", 8, Some(fields[2].id)),
        entry("pin1", 7, Some(fields[1].id)),
        entry("gone", 6, Some(removed)),
        entry("old", 5, None),
        // A text field's id is not an owner: the fallback row.
        entry("text", 4, Some(fields[0].id)),
        entry("r2", 3, Some(fields[3].id)),
    ];
    let check = |fields: &[Field]| {
        let mut item = Item::new("x", Uuid::nil(), 1);
        item.fields = fields.to_vec();
        item.history = history.clone();
        let rows = history_by_row(&item);
        let mut expected: Vec<Vec<&HistoryEntry>> = vec![Vec::new(); fields.len()];
        for h in &history {
            if let Some(row) = history_row(fields, h) {
                expected[row].push(h);
            }
        }
        let values = |rows: &[Vec<&HistoryEntry>]| -> Vec<Vec<String>> {
            rows.iter()
                .map(|r| {
                    r.iter()
                        .map(|h| h.value.expose_secret().to_owned())
                        .collect()
                })
                .collect()
        };
        assert_eq!(values(&rows), values(&expected));
        values(&rows)
    };
    let got = check(&fields);
    assert_eq!(got[2], ["p1", "gone", "old", "text"]);
    assert_eq!(got[3], ["r1", "r2"]);
    // No password: the fallback is the first PIN row (a removed PIN on a Card), which
    // takes every entry whose own field is not here.
    let card = vec![field("number", FieldKind::Text, "4"), fields[1].clone()];
    assert_eq!(
        check(&card)[1],
        ["r1", "p1", "pin1", "gone", "old", "text", "r2"]
    );
    // Neither: nothing is shown.
    assert!(check(&fields[..1]).iter().all(Vec::is_empty));
}

/// Notices keep their list order per field (weak before reused).
#[test]
fn notices_group_by_field_in_order() {
    let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
    let list = [
        FieldIssue {
            field: a,
            issue: Issue::Weak { bits: 20. },
        },
        FieldIssue {
            field: b,
            issue: Issue::Reused { count: 2 },
        },
        FieldIssue {
            field: a,
            issue: Issue::Reused { count: 3 },
        },
    ];
    let by = issues_by_field(&list);
    assert_eq!(by[&a].len(), 2);
    assert!(matches!(by[&a][0].issue, Issue::Weak { .. }));
    assert!(matches!(by[&a][1].issue, Issue::Reused { count: 3 }));
    assert_eq!(by[&b].len(), 1);
}

/// An item with 3 000 fields (half of them weak, reused passwords with history): each
/// render builds the history and notice groupings once, not once per row, and the rows
/// still show their strips and the disclosure under the right row.
#[gpui::test]
fn thousands_of_fields_group_once_per_render(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, ids, mut vcx) = open_items(
        dir.path(),
        |device| {
            let mut item = Item::new("Wide", device, 1);
            for n in 0..1_500 {
                item.fields
                    .push(field(&format!("t{n}"), FieldKind::Text, "x"));
                item.fields
                    .push(field(&format!("p{n}"), FieldKind::Password, "abc"));
            }
            let second = item.fields[3].id;
            item.history = vec![entry("old", 5, Some(second))];
            vec![item]
        },
        cx,
    );
    select(&state, ids[0], &mut vcx);
    score(&state, &mut vcx);
    let before = groupings();
    refresh(&mut vcx);
    assert_eq!(
        groupings() - before,
        2,
        "one history and one notice grouping"
    );
    // The disclosure sits under the field it belongs to (row 3, the second password).
    assert!(shown("history-toggle pw3", &mut vcx));
    let pw = field_id(&state, ids[0], 1, &vcx);
    assert!(strip(pw, "Weak Password", &mut vcx).is_some());
}

fn totp_item(value: String) -> impl FnOnce(Uuid) -> Vec<Item> {
    move |device| {
        let mut item = Item::new("Code", device, 1);
        item.fields = vec![Field::new(
            "totp",
            FieldKind::Totp,
            SecretString::new(value),
            1,
        )];
        vec![item]
    }
}

/// A value over the cap shows the invalid-code line and is never parsed.
#[gpui::test]
fn an_oversized_totp_is_invalid_without_parsing(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let huge = format!("{TOTP_URI}{}", "A".repeat(caches::MAX_TOTP_VALUE));
    let before = caches::parses();
    let (state, ids, mut vcx) = open_items(dir.path(), totp_item(huge), cx);
    select(&state, ids[0], &mut vcx);
    refresh(&mut vcx);
    assert!(shown("totp-invalid", &mut vcx));
    assert_eq!(caches::parses(), before, "never parsed");
}

/// Ticks only compute the code: one parse over several seconds of redraws, and the
/// cache is empty after lock.
#[gpui::test]
fn a_totp_is_parsed_once_across_ticks_and_dropped_at_lock(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let before = caches::parses();
    let (state, ids, mut vcx) = open_items(dir.path(), totp_item(TOTP_URI.into()), cx);
    select(&state, ids[0], &mut vcx);
    for _ in 0..4 {
        vcx.executor().advance_clock(Duration::from_secs(1));
        refresh(&mut vcx);
    }
    assert!(vcx.debug_bounds("totp-invalid").is_none());
    assert_eq!(caches::parses() - before, 1);
    assert!(caches::cached_totps() > 0);
    state.update(&mut vcx, |s, cx| s.lock(cx));
    vcx.run_until_parked();
    assert_eq!(caches::cached_totps(), 0, "cleared at lock");
}

/// A note whose reference rewrite would pass its budget: one long web URL and many
/// references to it.
fn crafted_note() -> String {
    let url = format!("https://e.org/{}", "u".repeat(40 * 1024));
    format!("{}\n\n[a]: {url}", "[a] ".repeat(10_000))
}

fn notes_item(note: String) -> impl FnOnce(Uuid) -> Vec<Item> {
    move |device| {
        let mut item = Item::new("Note", device, 1);
        item.fields = vec![Field::new(
            "notes",
            FieldKind::Notes,
            SecretString::new(note),
            1,
        )];
        vec![item]
    }
}

/// A plain-text note of about `mib` MiB, in lines with a multi-byte character each.
fn huge_note(mib: usize) -> String {
    "Zeile – 0123456789 abcdefghij klmnopqrst uvwxyz ABCDEFGHIJ KLMNOPQRST UVWX\n"
        .repeat(mib * 1024 * 1024 / 76)
}

/// The notes that fall back, with the notice form each shows: the crafted one whole, the
/// large ones cut.
fn fallback_notes() -> [(String, &'static str); 2] {
    [(crafted_note(), "whole"), (huge_note(4), "cut")]
}

/// The notice in `form` and the plain text, exactly the bounded window of `note`, are
/// drawn.
fn plain_shown(note: &str, form: &str, vcx: &mut VisualTestContext) -> bool {
    let (window, cut) = crate::screens::main::notes::plain_window(note);
    assert_eq!(cut, form == "cut");
    assert!(window.len() <= crate::screens::main::notes::MAX_PLAIN_SHOWN);
    let plain = leak(format!("note-plain 0 {}", window.len()));
    shown(leak(format!("note-too-large 0 {form}")), vcx) && shown(plain, vcx)
}

/// Detail column, for a note shown whole and cut at 4 and 32 MiB: the notice, the plain
/// text bounded by the window, prepared once across redraws (the only pass over the
/// value); Copy still copies the whole raw note; the cache is empty after lock.
#[gpui::test]
fn a_note_too_large_to_format_is_plain_text_in_the_detail(cx: &mut TestAppContext) {
    let mut notes = fallback_notes().to_vec();
    notes.push((huge_note(32), "cut"));
    for (note, form) in notes {
        let dir = tempfile::tempdir().unwrap();
        let before = caches::prepares();
        let (state, ids, mut vcx) = open_items(dir.path(), notes_item(note.clone()), cx);
        select(&state, ids[0], &mut vcx);
        for _ in 0..3 {
            refresh(&mut vcx);
        }
        assert!(plain_shown(&note, form, &mut vcx), "{form} {}", note.len());
        assert_eq!(caches::prepares() - before, 1, "decided once");
        let board = FakePasteboard::default();
        state.update(&mut vcx, |s, _| s.set_pasteboard(Box::new(board.clone())));
        let field = field_id(&state, ids[0], 0, &vcx);
        state.update(&mut vcx, |s, cx| s.copy(CopyTarget::Field(field), cx));
        vcx.run_until_parked();
        assert!(
            board.contents().as_deref() == Some(note.as_str()),
            "copies all"
        );
        state.update(&mut vcx, |s, cx| s.lock(cx));
        vcx.run_until_parked();
        assert_eq!(caches::cached_notes(), 0, "cleared at lock");
    }
}

/// A normal note is formatted, without the notice.
#[gpui::test]
fn a_normal_note_has_no_notice(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let note = "See [docs].\n\n[docs]: https://docs.example.org".to_owned();
    let (state, ids, mut vcx) = open_items(dir.path(), notes_item(note), cx);
    select(&state, ids[0], &mut vcx);
    for form in ["whole", "cut"] {
        assert!(!shown(leak(format!("note-too-large 0 {form}")), &mut vcx));
    }
    assert!(shown("note-link https://docs.example.org", &mut vcx));
}

/// Item window: the same notices and plain text.
#[gpui::test]
fn a_note_too_large_to_format_is_plain_text_in_an_item_window(cx: &mut TestAppContext) {
    for (note, form) in fallback_notes() {
        let dir = tempfile::tempdir().unwrap();
        let (state, ids, _vcx) = open_items(dir.path(), notes_item(note.clone()), cx);
        let handle: AnyWindowHandle = cx
            .update(|cx| crate::screens::item_window::open_item_window(state.clone(), ids[0], cx))
            .unwrap();
        cx.run_until_parked();
        let mut vcx = VisualTestContext::from_window(handle, cx);
        refresh(&mut vcx);
        assert!(plain_shown(&note, form, &mut vcx), "{form}");
    }
}

/// The backup viewer's renderer: a backup item (`ItemSource::Backup`, standalone).
struct BackupItem {
    state: Entity<AppState>,
    item: Item,
    issues: crate::audit::Issues,
}

impl Render for BackupItem {
    fn render(&mut self, window: &mut Window, cx: &mut gpui::Context<Self>) -> impl IntoElement {
        let s = self.state.read(cx);
        ReadDetail {
            state: &self.state,
            revealed: &s.revealed,
            revealed_history: &s.revealed_history,
            history_open: false,
            actions: DetailActions(Rc::new(|_, _| {})),
            standalone: true,
            rows_width: px(400.),
            source: ItemSource::Backup(&self.issues),
            history_rev: crate::state::history_rev(&self.item.history),
            header_buttons: None,
            peek: false,
        }
        .render_item(&self.item, s, window, cx)
    }
}

#[gpui::test]
fn a_note_too_large_to_format_is_plain_text_in_the_backup_viewer(cx: &mut TestAppContext) {
    for (note, form) in fallback_notes() {
        let dir = tempfile::tempdir().unwrap();
        let (state, ids, _vcx) = open_items(dir.path(), notes_item(note.clone()), cx);
        let item = state.read_with(cx, |s, _| s.unlocked_vault().unwrap().get(ids[0]).cloned());
        let item = item.unwrap();
        let window = cx.add_window(|window, cx| {
            crate::theme::apply(window, cx);
            let view = cx.new(|_| BackupItem {
                state: state.clone(),
                item,
                issues: Default::default(),
            });
            Root::new(view, window, cx)
        });
        let mut vcx = VisualTestContext::from_window(window.into(), cx);
        refresh(&mut vcx);
        assert!(plain_shown(&note, form, &mut vcx), "{form}");
    }
}

/// The two notice wordings (orchestrator decision 2026-12-06).
#[test]
fn the_notices_read_as_decided() {
    assert_eq!(
        TOO_LARGE_TO_FORMAT,
        "This note is too large to format. Shown as plain text."
    );
    assert_eq!(
        TOO_LARGE_TO_SHOW,
        "This note is too large to show in full. The beginning is shown as plain text; \
         Copy copies all of it."
    );
}

/// Review of wave A: items with multi-MiB titles, usernames and first note lines. The
/// row texts are built once per vault change, bounded; frames (redraws, hover, selection)
/// never derive them again.
#[gpui::test]
fn list_rows_never_derive_their_text_per_frame(cx: &mut TestAppContext) {
    let huge = "é".repeat(2 * 1024 * 1024);
    let make = {
        let huge = huge.clone();
        move |device| {
            (0..20)
                .map(|n| {
                    let mut item = Item::new(format!("{huge}{n}"), device, 1);
                    let (name, kind) = if n % 2 == 0 {
                        ("username", FieldKind::Text)
                    } else {
                        ("notes", FieldKind::Notes)
                    };
                    item.fields = vec![Field::new(name, kind, SecretString::new(huge.clone()), 1)];
                    item.tags = vec![huge.clone()];
                    item
                })
                .collect()
        }
    };
    let dir = tempfile::tempdir().unwrap();
    let (state, ids, mut vcx) = open_items(dir.path(), make, cx);
    let built = crate::listing::probe::row_texts();
    for id in ids.iter().take(3) {
        select(&state, *id, &mut vcx);
        refresh(&mut vcx);
    }
    assert_eq!(
        crate::listing::probe::row_texts(),
        built,
        "no row text per frame"
    );
    state.read_with(&vcx, |s, _| {
        assert_eq!(s.listing.texts.len(), 20);
        for text in s.listing.texts.values() {
            assert!(text.title.chars().count() <= crate::listing::ROW_TEXT_CHARS);
            assert!(text.subtitle.chars().count() <= crate::listing::ROW_TEXT_CHARS);
        }
    });
}

/// The formatted limit is below the plain window: a note of exactly
/// `MAX_FORMATTED_NOTE` bytes is formatted, one byte more is plain text shown whole ("too
/// large to format", still true), and past the plain window it is cut ("show in full").
#[gpui::test]
fn the_formatted_limit_and_the_plain_window(cx: &mut TestAppContext) {
    use crate::screens::main::notes::{MAX_FORMATTED_NOTE, MAX_PLAIN_SHOWN, Prepared, prepare_now};
    const { assert!(MAX_FORMATTED_NOTE < MAX_PLAIN_SHOWN) };
    let line = "Some text, a line of a long note.\n";
    let mut at_cap = line.repeat(MAX_FORMATTED_NOTE / line.len());
    at_cap.push_str(&"x".repeat(MAX_FORMATTED_NOTE - at_cap.len()));
    assert_eq!(at_cap.len(), MAX_FORMATTED_NOTE);
    assert!(matches!(prepare_now(&at_cap), Prepared::Markdown(_)));
    let over = format!("{at_cap}y");
    assert!(matches!(
        prepare_now(&over),
        Prepared::Plain { cut: false, .. }
    ));
    for (note, form) in [
        (line.repeat(100 * 1024 / line.len()), "whole"),
        (line.repeat(300 * 1024 / line.len()), "cut"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let (state, ids, mut vcx) = open_items(dir.path(), notes_item(note.clone()), cx);
        select(&state, ids[0], &mut vcx);
        assert!(plain_shown(&note, form, &mut vcx), "{form}");
    }
}
