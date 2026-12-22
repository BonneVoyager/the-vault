//! Headless render tests for the save-blocked strip (owner decision 2026-11-07): a red
//! strip under the title band of the list and detail columns while saves are refused
//! for a lasting reason, gone after the next successful save.

use gpui::{Bounds, Pixels, TestAppContext, VisualTestContext, px, size};
use vault_sync::{SaveBlocked, SyncError, SyncEvent};

use super::save_blocked::SHOW_TRASH;
use super::tests::open;
use crate::state::{AppState, Filter};
use crate::ui;

const BANNER: &str = "save-blocked-banner";
const LINK: &str = "save-blocked-show-trash";

fn frame(vcx: &mut VisualTestContext) {
    vcx.update(|window, _| window.refresh());
    vcx.run_until_parked();
}

fn bounds(key: &'static str, vcx: &mut VisualTestContext) -> Bounds<Pixels> {
    vcx.debug_bounds(key)
        .unwrap_or_else(|| panic!("{key} not rendered"))
}

fn near(a: Pixels, b: Pixels) -> bool {
    (a.as_f32() - b.as_f32()).abs() < 0.5
}

/// An edit, then the autosave refused for size (as in `state/sync.rs`).
fn refuse_for_size(state: &gpui::Entity<AppState>, vcx: &mut VisualTestContext) {
    let cap = vault_sync::MAX_VAULT_FILE_SIZE;
    state.update(vcx, |s, cx| {
        s.toggle_favorite(cx);
        s.finish_autosave_for_test(
            Err(SyncError::VaultTooLarge {
                bytes: cap + 5 * 1024 * 1024 + 1,
                cap,
            }),
            cx,
        );
    });
    frame(vcx);
}

#[gpui::test]
fn too_large_strip_pushes_both_columns_down_until_a_save_works(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _, mut vcx) = open(true, dir.path(), cx);
    // Narrow enough that the message wraps: both columns must still match its height.
    vcx.simulate_resize(size(px(900.), px(640.)));
    frame(&mut vcx);
    assert!(vcx.debug_bounds(BANNER).is_none(), "no strip normally");
    let list_top = bounds("item-list", &mut vcx).top();
    let detail_top = bounds("detail-column", &mut vcx).top();
    let header_top = bounds("detail-header", &mut vcx).top();

    refuse_for_size(&state, &mut vcx);
    let expected = "The vault is too large to save (70 MiB, limit 64 MiB). Remove large notes \
                    or field values (also from Recently Deleted); until then, changes are not \
                    saved.";
    state.read_with(&vcx, |s, _| {
        let notice = s.save_blocked().expect("strip state");
        assert_eq!(notice.message.as_ref(), expected);
        assert!(notice.offers_trash);
    });
    let banner = bounds(BANNER, &mut vcx);
    let message = bounds("save-blocked-message", &mut vcx);
    assert!(banner.contains(&message.center()));
    assert!(
        message.size.height > px(20.),
        "wraps at 900 px: {message:?}"
    );
    // Directly under the title band, from the list's left edge to the window's right.
    assert!(near(banner.top(), px(ui::TOP_BAND_HEIGHT)), "{banner:?}");
    let list_x = bounds("list-footer", &mut vcx).left();
    assert!(near(banner.left(), list_x), "{banner:?} vs {list_x:?}");
    assert!(near(banner.right(), px(900.)), "{banner:?}");
    // The search row stays in the band; the list rows and the detail start below.
    assert!(bounds("list-search", &mut vcx).bottom() <= banner.top());
    let list = bounds("item-list", &mut vcx);
    let detail = bounds("detail-column", &mut vcx);
    assert!(near(list.top(), banner.bottom()), "{list:?} vs {banner:?}");
    assert!(
        near(detail.top(), banner.bottom()),
        "{detail:?} vs {banner:?}"
    );
    assert!(list.top() > list_top && detail.top() > detail_top);
    assert!(bounds("detail-header", &mut vcx).top() > banner.bottom());
    // The sidebar keeps its full height.
    assert!(near(bounds("sidebar-column", &mut vcx).top(), px(0.)));

    // The link opens Recently Deleted; the strip stays.
    let link = bounds(LINK, &mut vcx);
    assert!(banner.contains(&link.center()));
    assert_eq!(SHOW_TRASH, "Show Recently Deleted");
    vcx.simulate_click(link.center(), gpui::Modifiers::none());
    frame(&mut vcx);
    assert_eq!(
        state.read_with(&vcx, |s, _| s.filter.clone()),
        Filter::RecentlyDeleted
    );
    assert!(vcx.debug_bounds(BANNER).is_some());

    // Collapsed sidebar: the strip spans the window.
    state.update(&mut vcx, |s, cx| {
        s.reduce_motion = true;
        s.toggle_sidebar(cx);
    });
    frame(&mut vcx);
    frame(&mut vcx);
    let banner = bounds(BANNER, &mut vcx);
    assert!(near(banner.left(), px(0.)), "{banner:?}");
    // Collapsed, the filter heading leads the list column under the strip.
    let heading = bounds("list-filter-heading", &mut vcx);
    assert!(
        near(heading.top(), banner.bottom()),
        "{heading:?} vs {banner:?}"
    );
    assert!(near(
        bounds("detail-column", &mut vcx).top(),
        banner.bottom()
    ));
    state.update(&mut vcx, |s, cx| {
        s.toggle_sidebar(cx);
        s.set_filter(Filter::default(), cx);
    });
    frame(&mut vcx);
    frame(&mut vcx);

    // A save that works (the vault shrank) removes it and the columns move back.
    state.update(&mut vcx, |s, cx| {
        let result = s.vault.as_mut().unwrap().save();
        s.finish_autosave_for_test(result, cx);
        assert!(s.save_blocked().is_none());
    });
    frame(&mut vcx);
    assert!(vcx.debug_bounds(BANNER).is_none());
    assert!(vcx.debug_bounds(LINK).is_none());
    assert!(near(bounds("item-list", &mut vcx).top(), list_top));
    assert!(near(bounds("detail-column", &mut vcx).top(), detail_top));
    assert!(near(bounds("detail-header", &mut vcx).top(), header_top));
}

/// At the largest text size the search row outgrows the title band: the strip starts
/// under the row, not over it, and both columns still start under the strip.
#[gpui::test]
fn strip_follows_the_search_row_at_the_largest_text_size(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _, mut vcx) = open(true, dir.path(), cx);
    let largest = *crate::state::TextSize::ALL.last().unwrap();
    state.update(&mut vcx, |s, cx| {
        s.update_settings(cx, |st| st.text_size = largest)
    });
    frame(&mut vcx);
    let search = bounds("list-search", &mut vcx);
    assert!(
        search.bottom() + px(ui::SEARCH_TOP) > px(ui::TOP_BAND_HEIGHT + 1.),
        "the row really is taller than the band: {search:?}"
    );
    refuse_for_size(&state, &mut vcx);
    let banner = bounds(BANNER, &mut vcx);
    assert!(search.bottom() <= banner.top(), "{search:?} vs {banner:?}");
    assert!(near(banner.top(), search.bottom() + px(ui::SEARCH_TOP)));
    assert!(near(bounds("item-list", &mut vcx).top(), banner.bottom()));
    assert!(near(
        bounds("detail-column", &mut vcx).top(),
        banner.bottom()
    ));
    // The row itself did not move.
    assert_eq!(bounds("list-search", &mut vcx), search);
}

/// A busy save lock is transient: toasted, never on the strip.
#[gpui::test]
fn busy_lock_failure_shows_no_strip(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _, mut vcx) = open(true, dir.path(), cx);
    state.update(&mut vcx, |s, cx| {
        s.toggle_favorite(cx);
        s.finish_autosave_for_test(Err(SyncError::SaveLockTimeout(dir.path().into())), cx);
        assert!(s.sync.save_failing);
        assert!(s.save_blocked().is_none());
    });
    frame(&mut vcx);
    assert!(vcx.debug_bounds(BANNER).is_none());
}

/// A refused save (`SaveBlocked`) persists in the status line too: same strip with its
/// status-line text, but no Recently Deleted link (deleting does not help).
#[gpui::test]
fn save_blocked_event_shows_the_strip_without_the_link(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _, mut vcx) = open(true, dir.path(), cx);
    state.update(&mut vcx, |s, cx| {
        s.handle_sync_event(SyncEvent::SaveBlocked(SaveBlocked::NewerVersion(99)), cx);
    });
    frame(&mut vcx);
    state.read_with(&vcx, |s, _| {
        let notice = s.save_blocked().unwrap();
        assert_eq!(
            notice.message.as_ref(),
            "Not saving: a newer version of Vault wrote this vault. Update Vault to keep editing."
        );
        assert!(!notice.offers_trash);
    });
    assert!(vcx.debug_bounds(BANNER).is_some());
    assert!(vcx.debug_bounds(LINK).is_none());
}

const REPAIR: &str = "save-blocked-repair";

/// The strip for a planted `attachments` entry in the package (L-05).
const NOT_A_FOLDER: &str = "Not saving: \u{201c}attachments\u{201d} inside the vault package is \
                            not a folder. Repair moves it aside.";

fn package(state: &gpui::Entity<AppState>, vcx: &mut VisualTestContext) -> std::path::PathBuf {
    state.read_with(vcx, |s, _| s.vault.as_ref().unwrap().path().to_owned())
}

fn toast(state: &gpui::Entity<AppState>, vcx: &mut VisualTestContext) -> Option<String> {
    state.read_with(vcx, |s, _| s.toast.as_ref().map(|t| t.message.to_string()))
}

fn click_repair(vcx: &mut VisualTestContext) {
    let button = bounds(REPAIR, vcx);
    assert!(bounds(BANNER, vcx).contains(&button.center()));
    vcx.simulate_click(button.center(), gpui::Modifiers::none());
    vcx.run_until_parked();
    frame(vcx);
}

/// L-05: a save refused for a package entry that is not a folder raises the strip with
/// the entry's name and a Repair action, no Recently Deleted link.
#[gpui::test]
fn unsafe_package_dir_offers_repair(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _, mut vcx) = open(true, dir.path(), cx);
    let pkg = package(&state, &mut vcx);
    state.update(&mut vcx, |s, cx| {
        s.toggle_favorite(cx);
        let err = SyncError::UnsafePackageDir(pkg.join("attachments"));
        s.finish_autosave_for_test(Err(err), cx);
    });
    frame(&mut vcx);
    state.read_with(&vcx, |s, _| {
        let notice = s.save_blocked().expect("strip state");
        assert_eq!(notice.message.as_ref(), NOT_A_FOLDER);
        assert!(notice.offers_repair && !notice.offers_trash);
    });
    assert_eq!(super::save_blocked::REPAIR, "Repair");
    assert!(bounds(BANNER, &mut vcx).contains(&bounds(REPAIR, &mut vcx).center()));
    assert!(vcx.debug_bounds(LINK).is_none());
}

/// L-05: with a plain file planted as `attachments`, a save that writes a blob there fails
/// (the error is fed in); Repair
/// moves the file aside, clears the strip, toasts and saves the dirty vault.
#[gpui::test]
fn repair_moves_a_planted_attachments_file_and_saves(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _, mut vcx) = open(true, dir.path(), cx);
    let pkg = package(&state, &mut vcx);
    let planted = pkg.join("attachments");
    if planted.is_dir() {
        std::fs::remove_dir_all(&planted).unwrap();
    }
    std::fs::write(&planted, b"not a folder").unwrap();
    state.update(&mut vcx, |s, cx| {
        s.toggle_favorite(cx);
        let err = SyncError::UnsafePackageDir(planted.clone());
        s.finish_autosave_for_test(Err(err), cx);
        assert!(s.save_blocked().unwrap().offers_repair);
    });
    frame(&mut vcx);
    click_repair(&mut vcx);
    assert_eq!(
        toast(&state, &mut vcx).as_deref(),
        Some("Moved 1 item(s) aside; saving again.")
    );
    state.read_with(&vcx, |s, _| {
        assert!(s.save_blocked().is_none() && s.sync.save_blocked.is_none());
        assert!(!s.vault.as_ref().unwrap().is_dirty(), "saved again");
        assert!(!s.sync.save_failing);
    });
    assert!(vcx.debug_bounds(BANNER).is_none());
    assert!(!planted.is_file(), "moved aside");
    let quarantined = std::fs::read_dir(&pkg)
        .unwrap()
        .filter_map(Result::ok)
        .any(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("attachments.quarantined-")
        });
    assert!(quarantined, "renamed, never deleted");
    // The next save works too.
    state.update(&mut vcx, |s, cx| {
        s.toggle_favorite(cx);
        s.vault.as_mut().unwrap().save().expect("next save");
    });
}

/// L-05: Repair with nothing planted says so and leaves the strip up.
#[gpui::test]
fn repair_with_nothing_planted_keeps_the_strip(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _, mut vcx) = open(true, dir.path(), cx);
    let pkg = package(&state, &mut vcx);
    state.update(&mut vcx, |s, cx| {
        s.toggle_favorite(cx);
        let err = SyncError::UnsafePackageDir(pkg.join("attachments"));
        s.finish_autosave_for_test(Err(err), cx);
    });
    frame(&mut vcx);
    click_repair(&mut vcx);
    assert_eq!(
        toast(&state, &mut vcx).as_deref(),
        Some(crate::state::NOTHING_TO_REPAIR)
    );
    assert_eq!(crate::state::NOTHING_TO_REPAIR, "Nothing to repair.");
    state.read_with(&vcx, |s, _| {
        assert!(s.save_blocked().is_some_and(|n| n.offers_repair));
    });
    assert!(vcx.debug_bounds(BANNER).is_some());
}

/// The strip for a broken `.lock` or `vault.bin` in the open vault's package (L-33).
fn not_a_regular_file(name: &str) -> String {
    format!(
        "Not saving: \u{201c}{name}\u{201d} inside the vault package is not a regular file. \
         Repair moves it aside."
    )
}

/// Replaces the package entry `name` with an empty directory of that name.
fn plant_dir(pkg: &std::path::Path, name: &str) {
    let entry = pkg.join(name);
    if entry.is_file() {
        std::fs::remove_file(&entry).unwrap();
    }
    std::fs::create_dir(&entry).unwrap();
}

fn quarantined(pkg: &std::path::Path, name: &str) -> bool {
    let prefix = format!("{name}.quarantined-");
    std::fs::read_dir(pkg)
        .unwrap()
        .filter_map(Result::ok)
        .any(|e| e.file_name().to_string_lossy().starts_with(&prefix))
}

/// L-33 in an open session: a real save refused because `.lock` or `vault.bin` is a
/// directory raises the strip naming it, with Repair; Repair moves it aside, clears the
/// strip and saves (recreating `vault.bin`).
#[gpui::test]
fn broken_lock_or_vault_file_offers_repair_and_saves(cx: &mut TestAppContext) {
    for name in [".lock", "vault.bin"] {
        let dir = tempfile::tempdir().unwrap();
        let (state, _, mut vcx) = open(true, dir.path(), cx);
        let pkg = package(&state, &mut vcx);
        plant_dir(&pkg, name);
        state.update(&mut vcx, |s, cx| {
            s.toggle_favorite(cx);
            let result = s.vault.as_mut().unwrap().save();
            assert!(
                matches!(&result, Err(SyncError::UnsafePackageEntry(p)) if p == &pkg.join(name)),
                "{name}: {result:?}"
            );
            s.toast = None;
            s.finish_autosave_for_test(result, cx);
        });
        frame(&mut vcx);
        let expected = not_a_regular_file(name);
        state.read_with(&vcx, |s, _| {
            let notice = s.save_blocked().expect("strip state");
            assert_eq!(notice.message.as_ref(), expected, "{name}");
            assert!(notice.offers_repair && !notice.offers_trash);
        });
        // Toasted once, like a planted `attachments`.
        assert_eq!(toast(&state, &mut vcx), Some(expected.clone()));
        assert!(vcx.debug_bounds(LINK).is_none());

        click_repair(&mut vcx);
        assert_eq!(
            toast(&state, &mut vcx).as_deref(),
            Some("Moved 1 item(s) aside; saving again."),
            "{name}"
        );
        state.read_with(&vcx, |s, _| {
            assert!(s.save_blocked().is_none(), "{name}");
            assert!(!s.vault.as_ref().unwrap().is_dirty(), "{name}: saved again");
        });
        assert!(vcx.debug_bounds(BANNER).is_none());
        assert!(quarantined(&pkg, name), "{name}: renamed, never deleted");
        if name == "vault.bin" {
            assert!(pkg.join(name).is_file(), "recreated by the save");
        }
    }
}

/// The in-session Repair while another process holds the package's repair lock past
/// the (shortened) lock timeout: the friendly save-lock text, and the strip stays.
#[gpui::test]
fn in_session_repair_lock_timeout_keeps_the_friendly_text(cx: &mut TestAppContext) {
    vault_sync::shorten_lock_timeout_for_tests(std::time::Duration::from_millis(200));
    let dir = tempfile::tempdir().unwrap();
    let (state, _, mut vcx) = open(true, dir.path(), cx);
    let pkg = package(&state, &mut vcx);
    plant_dir(&pkg, ".lock");
    state.update(&mut vcx, |s, cx| {
        s.toggle_favorite(cx);
        let result = s.vault.as_mut().unwrap().save();
        s.finish_autosave_for_test(result, cx);
    });
    frame(&mut vcx);
    let held = std::fs::File::open(&pkg).unwrap();
    held.lock().unwrap();
    click_repair(&mut vcx);
    assert_eq!(
        toast(&state, &mut vcx).as_deref(),
        Some("Another process is writing this vault. Try again in a moment.")
    );
    state.read_with(&vcx, |s, _| {
        assert!(s.save_blocked().is_some_and(|n| n.offers_repair));
    });
    assert!(pkg.join(".lock").is_dir(), "nothing moved");
    held.unlock().unwrap();
}

/// L-33: a restore refused because `.lock` is a directory raises the same strip and the
/// "Repair the vault package first." toast, as a planted `attachments` does.
#[gpui::test]
fn restore_refused_by_a_broken_lock_offers_repair(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _, mut vcx) = open(true, dir.path(), cx);
    let pkg = package(&state, &mut vcx);
    let backup = state.update(&mut vcx, |s, _| {
        s.vault.as_mut().unwrap().backup_now().unwrap();
        s.refresh_backups();
        s.sync.backups[0].path.clone()
    });
    plant_dir(&pkg, ".lock");
    state.update(&mut vcx, |s, cx| {
        s.request_restore(backup, cx);
        s.confirm_restore(cx);
        s.restore_backup(vault_core::SecretString::new(super::tests::PW.into()), cx);
    });
    vcx.run_until_parked();
    frame(&mut vcx);
    state.read_with(&vcx, |s, _| {
        assert_eq!(
            s.toast.as_ref().map(|t| t.message.as_ref()),
            Some(crate::state::REPAIR_FIRST)
        );
        let notice = s.save_blocked().expect("strip state");
        assert_eq!(notice.message.as_ref(), not_a_regular_file(".lock"));
        assert!(notice.offers_repair);
        assert!(s.sync.restore.is_none());
    });
    assert!(vcx.debug_bounds(REPAIR).is_some());
}

/// Only this package's own `.lock` and `vault.bin` get the strip: a refused backup file
/// or attachment blob is not something Repair moves.
#[gpui::test]
fn other_unsafe_entries_raise_no_repair_strip(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _, mut vcx) = open(true, dir.path(), cx);
    let pkg = package(&state, &mut vcx);
    for entry in [
        pkg.join("backups").join("x.vault.bin"),
        pkg.join("attachments").join(".lock"),
        dir.path().join("other.vault").join("vault.bin"),
    ] {
        state.update(&mut vcx, |s, cx| {
            s.toggle_favorite(cx);
            s.finish_autosave_for_test(Err(SyncError::UnsafePackageEntry(entry.clone())), cx);
            assert!(s.save_blocked().is_none(), "{entry:?}");
        });
    }
}

/// The strip for `SaveBlocked::ForeignVault` (owner decision 2026-11-30, option A).
const REPLACED_OR_ALTERED: &str = "Not saving: the vault file on disk was replaced or altered \
                                   since Vault last opened it. A backup may hold a good copy.";

/// An edited vault id while locked, after a verified unlock in this session: the next
/// unlock opens the copy this session verified, the strip says the file was replaced or
/// altered and offers "Show backups", items stay readable, and nothing is written over
/// the file, even after an edit.
#[gpui::test]
fn edited_vault_id_ends_on_the_replaced_or_altered_strip(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _, mut vcx) = open(true, dir.path(), cx);
    let pkg = package(&state, &mut vcx);
    let items = state.read_with(&vcx, |s, _| {
        s.vault.as_ref().unwrap().vault().unwrap().items().count()
    });
    assert!(items > 0);
    state.update(&mut vcx, |s, cx| s.lock(cx));
    vcx.run_until_parked();
    let file = pkg.join(vault_sync::VAULT_FILE_NAME);
    let mut bytes = std::fs::read(&file).unwrap();
    let id = *vault_core::LockedVault::parse(&bytes)
        .unwrap()
        .header()
        .vault_id
        .as_bytes();
    let at = bytes
        .windows(16)
        .position(|w| w == id)
        .expect("vault id in the header");
    bytes[at + 8] ^= 0x01;
    std::fs::write(&file, &bytes).unwrap();

    state.update(&mut vcx, |s, cx| {
        s.unlock(vault_core::SecretString::new(super::tests::PW.into()), cx)
    });
    vcx.run_until_parked();
    state.update(&mut vcx, |s, cx| s.tick(0.0, cx));
    frame(&mut vcx);
    state.read_with(&vcx, |s, _| {
        assert!(!s.locked, "{:?}", s.error);
        let notice = s.save_blocked().expect("strip state");
        assert_eq!(notice.message.as_ref(), REPLACED_OR_ALTERED);
        assert!(notice.offers_backups && !notice.offers_repair && !notice.offers_trash);
        assert!(!notice.offers_open_vault, "the file case: one link");
        assert_eq!(
            s.sync_status,
            crate::state::SyncStatus::Error(REPLACED_OR_ALTERED.into()),
            "the status line mirrors it"
        );
        let vault = s.vault.as_ref().unwrap().vault().expect("readable");
        assert_eq!(vault.items().count(), items);
    });
    assert!(vcx.debug_bounds(BANNER).is_some());
    let link = bounds("save-blocked-show-backups", &mut vcx);
    assert!(bounds(BANNER, &mut vcx).contains(&link.center()));
    assert!(vcx.debug_bounds("save-blocked-open-vault").is_none());

    // An edit and a save attempt still write nothing.
    state.update(&mut vcx, |s, cx| {
        s.toggle_favorite(cx);
        let result = s.vault.as_mut().unwrap().save();
        assert!(result.is_err(), "{result:?}");
        s.finish_autosave_for_test(result, cx);
    });
    frame(&mut vcx);
    assert_eq!(std::fs::read(&file).unwrap(), bytes, "file untouched");
    assert!(vcx.debug_bounds(BANNER).is_some());

    // "Show backups" opens Settings on the Sync & Backup tab.
    vcx.simulate_click(link.center(), gpui::Modifiers::none());
    frame(&mut vcx);
    state.read_with(&vcx, |s, _| {
        assert!(s.settings_open && s.settings_tab == crate::state::SYNC_TAB);
    });
}

// L-37: the stale-file strip.

const STALE: &str = "stale-banner";

fn flag_stale(state: &gpui::Entity<AppState>, vcx: &mut VisualTestContext) {
    state.update(vcx, |s, cx| {
        let id = s.vault_id.unwrap();
        let tag = s.local_session().unwrap();
        s.settings.stale_vaults.insert(
            id,
            crate::state::Tagged::new(tag, crate::state::StaleMark {}),
        );
        cx.notify();
    });
    frame(vcx);
}

/// Warning strip in the save-blocked strip's place; under it when both are up; its links
/// open Settings ▸ Sync & Backup (strip stays) and accept the file (strip goes).
#[gpui::test]
fn stale_strip_sits_under_the_save_blocked_strip_and_its_links_work(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _, mut vcx) = open(true, dir.path(), cx);
    vcx.simulate_resize(size(px(900.), px(640.)));
    frame(&mut vcx);
    flag_stale(&state, &mut vcx);
    let stale = bounds(STALE, &mut vcx);
    assert!(near(stale.top(), px(ui::TOP_BAND_HEIGHT)), "{stale:?}");
    assert!(near(stale.right(), px(900.)));
    assert!(near(bounds("item-list", &mut vcx).top(), stale.bottom()));
    assert!(near(
        bounds("detail-column", &mut vcx).top(),
        stale.bottom()
    ));
    assert!(stale.contains(&bounds("stale-message", &mut vcx).center()));

    // Both: save-blocked on top, stale directly under it, content under both.
    refuse_for_size(&state, &mut vcx);
    let blocked = bounds(BANNER, &mut vcx);
    let stale = bounds(STALE, &mut vcx);
    assert!(near(blocked.top(), px(ui::TOP_BAND_HEIGHT)));
    assert!(
        near(stale.top(), blocked.bottom()),
        "{stale:?} vs {blocked:?}"
    );
    assert!(near(blocked.left(), stale.left()) && near(blocked.right(), stale.right()));
    assert!(near(bounds("item-list", &mut vcx).top(), stale.bottom()));
    assert!(near(
        bounds("detail-column", &mut vcx).top(),
        stale.bottom()
    ));
    state.update(&mut vcx, |s, cx| {
        let result = s.vault.as_mut().unwrap().save();
        s.finish_autosave_for_test(result, cx);
    });
    frame(&mut vcx);
    assert!(vcx.debug_bounds(BANNER).is_none());
    assert!(
        vcx.debug_bounds(STALE).is_some(),
        "a save does not clear it"
    );

    // "Show backups": the Sync & Backup tab, the strip stays.
    assert_eq!(super::save_blocked::SHOW_BACKUPS, "Show backups");
    let link = bounds("stale-show-backups", &mut vcx);
    vcx.simulate_click(link.center(), gpui::Modifiers::none());
    frame(&mut vcx);
    state.update(&mut vcx, |s, cx| {
        assert!(s.settings_open && s.settings_tab == crate::state::SYNC_TAB);
        s.open_settings(false, cx);
    });
    frame(&mut vcx);
    assert!(vcx.debug_bounds(STALE).is_some());

    // "Keep this version": gone.
    assert_eq!(super::save_blocked::KEEP_VERSION, "Keep this version");
    let link = bounds("stale-keep-version", &mut vcx);
    vcx.simulate_click(link.center(), gpui::Modifiers::none());
    frame(&mut vcx);
    assert!(vcx.debug_bounds(STALE).is_none());
    state.read_with(&vcx, |s, _| assert!(s.settings.stale_vaults.is_empty()));
}

/// Locked, nothing is shown even with the flag set.
#[gpui::test]
fn stale_strip_is_not_shown_while_locked(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _, mut vcx) = open(true, dir.path(), cx);
    flag_stale(&state, &mut vcx);
    assert!(vcx.debug_bounds(STALE).is_some());
    state.update(&mut vcx, |s, cx| s.lock(cx));
    frame(&mut vcx);
    assert!(vcx.debug_bounds(STALE).is_none());
}

/// The warning strip's text (the foreground colour) reaches WCAG 4.5:1 on its amber
/// tint in both appearances.
#[gpui::test]
fn stale_strip_text_contrast(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (_, _, mut vcx) = open(true, dir.path(), cx);
    for appearance in [
        crate::state::Appearance::Light,
        crate::state::Appearance::Dark,
    ] {
        vcx.update(|_, cx| {
            let settings = crate::state::Settings {
                appearance,
                ..Default::default()
            };
            crate::theme::set_prefs(&settings, cx);
            crate::theme::reapply(cx);
            use gpui_component::ActiveTheme as _;
            assert_eq!(
                cx.theme().is_dark(),
                appearance == crate::state::Appearance::Dark
            );
            let (fill, _, text) =
                super::save_blocked::colours(super::save_blocked::Tone::Warning, cx);
            let ratio = crate::theme::contrast(text, fill);
            eprintln!("{appearance:?}: {ratio:.1}");
            assert!(ratio >= 4.5, "{appearance:?}: {ratio}");
        });
    }
}

/// Both strips at the largest text size: under the taller search row, stacked, the list
/// and detail columns below both.
#[gpui::test]
fn stacked_strips_follow_the_search_row_at_the_largest_text_size(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _, mut vcx) = open(true, dir.path(), cx);
    vcx.simulate_resize(size(px(900.), px(640.)));
    let largest = *crate::state::TextSize::ALL.last().unwrap();
    state.update(&mut vcx, |s, cx| {
        s.update_settings(cx, |st| st.text_size = largest)
    });
    frame(&mut vcx);
    let search = bounds("list-search", &mut vcx);
    flag_stale(&state, &mut vcx);
    refuse_for_size(&state, &mut vcx);
    let blocked = bounds(BANNER, &mut vcx);
    let stale = bounds(STALE, &mut vcx);
    assert!(near(blocked.top(), search.bottom() + px(ui::SEARCH_TOP)));
    assert!(
        near(stale.top(), blocked.bottom()),
        "{stale:?} vs {blocked:?}"
    );
    assert!(stale.contains(&bounds("stale-keep-version", &mut vcx).center()));
    assert!(near(bounds("item-list", &mut vcx).top(), stale.bottom()));
    assert!(near(
        bounds("detail-column", &mut vcx).top(),
        stale.bottom()
    ));
    assert_eq!(bounds("list-search", &mut vcx), search);
}

const FOREIGN: &str = "foreign-banner";

/// Makes the open session foreign (L-39): a `kdf_seen` entry of another file with this
/// vault's id, at `epoch`.
fn make_foreign(state: &gpui::Entity<AppState>, epoch: u64, vcx: &mut VisualTestContext) {
    state.update(vcx, |s, cx| {
        let id = s.vault_id.unwrap();
        let other = crate::state::LocalSession {
            tag: crate::state::LocalTag([0x5a; 32]),
            epoch,
        };
        s.settings.kdf_seen.insert(
            id,
            crate::state::Tagged::new(
                other,
                crate::state::KdfSeen {
                    m_cost_kib: 8,
                    t_cost: 1,
                    p_cost: 1,
                },
            ),
        );
        cx.notify();
    });
    frame(vcx);
}

/// The foreign-vault strip (L-39): warning, in the shared strip geometry, stacked
/// save-blocked, foreign, stale; both links work; gone while locked.
#[gpui::test]
fn foreign_strip_order_links_and_lock(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _, mut vcx) = open(true, dir.path(), cx);
    vcx.simulate_resize(size(px(900.), px(640.)));
    frame(&mut vcx);
    assert!(vcx.debug_bounds(FOREIGN).is_none(), "an owning session");
    // The stale flag first (written while this session still owned every entry).
    flag_stale(&state, &mut vcx);
    make_foreign(&state, 0, &mut vcx);
    let foreign = bounds(FOREIGN, &mut vcx);
    assert!(near(foreign.top(), px(ui::TOP_BAND_HEIGHT)), "{foreign:?}");
    assert!(near(foreign.right(), px(900.)));
    assert!(foreign.contains(&bounds("foreign-message", &mut vcx).center()));
    state.read_with(&vcx, |s, _| {
        assert_eq!(
            s.foreign_strip().unwrap().message(),
            "This Mac's saved settings are for a different version of this vault. If you \
             replaced the vault key on another device, choose Use this vault on this Mac."
        );
    });

    // All three: save-blocked, then foreign, then stale; content under all of them.
    refuse_for_size(&state, &mut vcx);
    let blocked = bounds(BANNER, &mut vcx);
    let foreign = bounds(FOREIGN, &mut vcx);
    let stale = bounds(STALE, &mut vcx);
    assert!(near(blocked.top(), px(ui::TOP_BAND_HEIGHT)));
    assert!(
        near(foreign.top(), blocked.bottom()),
        "{foreign:?} vs {blocked:?}"
    );
    assert!(
        near(stale.top(), foreign.bottom()),
        "{stale:?} vs {foreign:?}"
    );
    assert!(near(blocked.left(), foreign.left()) && near(foreign.right(), stale.right()));
    assert!(near(bounds("item-list", &mut vcx).top(), stale.bottom()));
    assert!(near(
        bounds("detail-column", &mut vcx).top(),
        stale.bottom()
    ));

    // "Show backups": the Sync & Backup tab, the strip stays.
    let link = bounds("foreign-show-backups", &mut vcx);
    vcx.simulate_click(link.center(), gpui::Modifiers::none());
    frame(&mut vcx);
    state.update(&mut vcx, |s, cx| {
        assert!(s.settings_open && s.settings_tab == crate::state::SYNC_TAB);
        s.open_settings(false, cx);
    });
    frame(&mut vcx);
    assert!(vcx.debug_bounds(FOREIGN).is_some());

    // "Use this vault on this Mac": Settings ▸ Security with the password prompt.
    assert_eq!(crate::state::USE_THIS_VAULT, "Use this vault on this Mac");
    let link = bounds("foreign-use-vault", &mut vcx);
    vcx.simulate_click(link.center(), gpui::Modifiers::none());
    frame(&mut vcx);
    state.update(&mut vcx, |s, cx| {
        assert!(s.settings_open && s.settings_tab == crate::state::SECURITY_TAB);
        assert_eq!(
            s.security.form,
            Some(crate::state::SecurityForm::UseThisVault)
        );
        assert!(
            !s.security.use_confirmed,
            "the confirm comes first in every case"
        );
        assert_eq!(
            s.use_confirm_message(),
            "Use this file as the vault this Mac remembers? It may be your vault after its key \
             was replaced on another device, an older copy of it, or a different file with the \
             same identity. Touch ID will need to be enabled again."
        );
        s.open_settings(false, cx);
    });

    state.update(&mut vcx, |s, cx| s.lock(cx));
    frame(&mut vcx);
    assert!(vcx.debug_bounds(FOREIGN).is_none(), "locked");
}

/// The rollback wording when the stored epoch is higher; the action then opens the danger
/// confirm first.
#[gpui::test]
fn foreign_strip_rollback_wording(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _, mut vcx) = open(true, dir.path(), cx);
    make_foreign(&state, 3, &mut vcx);
    assert!(vcx.debug_bounds(FOREIGN).is_some());
    state.update(&mut vcx, |s, cx| {
        let strip = s.foreign_strip().unwrap();
        assert!(strip.rollback);
        assert_eq!(
            strip.message(),
            "This vault file is from before the newest vault key this Mac has seen for it. It \
             may be an old copy."
        );
        s.request_use_this_vault(cx);
        assert!(!s.security.use_confirmed, "the danger confirm comes first");
        assert_eq!(
            s.use_confirm_message(),
            "This Mac has seen a newer vault key for this vault. Use this file as the vault \
             this Mac remembers? It may be your vault after its key was replaced on another \
             device, an older copy of it, or a different file with the same identity. Touch ID \
             will need to be enabled again."
        );
    });
}

/// Both links are Tab stops in the window's order: Tab from the first reaches the second,
/// Shift-Tab goes back, and Tab from the search field reaches them.
#[gpui::test]
fn foreign_strip_links_are_tab_stops(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, main, mut vcx) = open(true, dir.path(), cx);
    make_foreign(&state, 0, &mut vcx);
    let [backups, use_vault] = vcx.update(|_, cx| main.read(cx).foreign_focus.clone());
    let focused =
        |h: &gpui::FocusHandle, vcx: &mut VisualTestContext| vcx.update(|w, _| h.is_focused(w));
    let tab = |keys: &str, vcx: &mut VisualTestContext| {
        vcx.simulate_keystrokes(keys);
        vcx.update(|w, _| w.refresh());
        vcx.run_until_parked();
    };
    // From the search field, Tab reaches the strip's first link.
    vcx.update(|w, cx| {
        let search = main.read(cx).search.clone();
        ui::focus_input(&search, w, cx);
    });
    frame(&mut vcx);
    let mut reached = false;
    for _ in 0..40 {
        tab("tab", &mut vcx);
        if focused(&backups, &mut vcx) {
            reached = true;
            break;
        }
    }
    assert!(reached, "Tab reaches \"Show backups\"");
    tab("tab", &mut vcx);
    assert!(
        focused(&use_vault, &mut vcx),
        "then \"Use this vault on this Mac\""
    );
    tab("shift-tab", &mut vcx);
    assert!(focused(&backups, &mut vcx));
    // Space on the focused link runs it.
    tab("tab", &mut vcx);
    assert!(focused(&use_vault, &mut vcx));
    let keystroke = gpui::Keystroke::parse("space").unwrap();
    vcx.simulate_event(gpui::KeyDownEvent {
        keystroke: keystroke.clone(),
        is_held: false,
        prefer_character_input: false,
    });
    vcx.simulate_event(gpui::KeyUpEvent { keystroke });
    vcx.run_until_parked();
    state.read_with(&vcx, |s, _| {
        assert_eq!(
            s.security.form,
            Some(crate::state::SecurityForm::UseThisVault)
        );
    });
}

/// The package folder moved under the open vault (owner decision 2026-12-07 C): the
/// folder text with "Open Vault…" then "Show backups", both inside the strip at every text
/// size with the sidebar collapsed at the 600 px minimum; "Open Vault…" runs ⌘O's handler.
#[gpui::test]
fn moved_folder_strip_offers_open_vault_then_backups(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _, mut vcx) = open(true, dir.path(), cx);
    let pkg = package(&state, &mut vcx);
    // The strip comes from the save's own folder-identity check, not the watcher: stopped
    // first, so a late FSEvents toast cannot cover the link the test clicks.
    state.update(&mut vcx, |s, _| s.vault.as_mut().unwrap().stop_watching());
    std::fs::rename(&pkg, dir.path().join("away.vault")).unwrap();
    std::fs::create_dir(&pkg).unwrap();
    state.update(&mut vcx, |s, cx| {
        // The collapse animates in real time in tests: the strip's links would move
        // between the frame that measures them and the click. Instant, as under reduce
        // motion; the layout under test is the collapsed one either way.
        s.set_reduce_motion(true, cx);
        s.toggle_sidebar(cx);
        s.toggle_favorite(cx);
        let result = s.vault.as_mut().unwrap().save();
        s.finish_autosave_for_test(result, cx);
        s.tick(0.0, cx);
    });
    vcx.simulate_resize(size(px(600.), px(520.)));
    frame(&mut vcx);
    state.read_with(&vcx, |s, _| {
        let notice = s.save_blocked().expect("strip state");
        assert_eq!(notice.message.as_ref(), crate::state::FOLDER_MOVED);
        assert!(notice.offers_open_vault && notice.offers_backups);
    });
    for text_size in crate::state::TextSize::ALL {
        state.update(&mut vcx, |s, cx| {
            s.update_settings(cx, |st| st.text_size = text_size)
        });
        frame(&mut vcx);
        let banner = bounds(BANNER, &mut vcx);
        let open_vault = bounds("save-blocked-open-vault", &mut vcx);
        let backups = bounds("save-blocked-show-backups", &mut vcx);
        assert!(open_vault.right() <= backups.left(), "{text_size:?}: order");
        for link in [open_vault, backups] {
            assert!(banner.contains(&link.origin), "{text_size:?}: {link:?}");
            assert!(link.right() <= px(600.), "{text_size:?}: clipped {link:?}");
        }
    }
    // The refused save's toast sits over the strip's right end at this width until it fades.
    state.update(&mut vcx, |s, _| s.toast = None);
    frame(&mut vcx);
    let link = bounds("save-blocked-open-vault", &mut vcx);
    vcx.simulate_click(link.center(), gpui::Modifiers::none());
    vcx.run_until_parked();
    state.read_with(&vcx, |s, _| {
        assert_eq!(s.choose_request, Some(crate::state::ChooseIntent::Home));
        assert!(s.vault.is_none(), "the vault was closed, as by ⌘O");
    });
}

/// Companion of `moved_folder_strip_offers_open_vault_then_backups`, with the watcher ON:
/// the watcher's own report of the moved folder (waited for, bounded) is handled after the
/// refused save's, and the strip stays up, same text and both links, across later ticks.
#[gpui::test]
fn moved_folder_strip_survives_the_watchers_own_event(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _, mut vcx) = open(true, dir.path(), cx);
    let pkg = package(&state, &mut vcx);
    assert!(state.read_with(&vcx, |s, _| s.is_watching()), "watcher on");
    std::fs::rename(&pkg, dir.path().join("away.vault")).unwrap();
    std::fs::create_dir(&pkg).unwrap();
    state.update(&mut vcx, |s, cx| {
        s.set_reduce_motion(true, cx);
        s.toggle_favorite(cx);
        let result = s.vault.as_mut().unwrap().save();
        s.finish_autosave_for_test(result, cx);
    });
    frame(&mut vcx);
    let strip_up = |state: &gpui::Entity<AppState>, vcx: &mut VisualTestContext, when: &str| {
        state.read_with(vcx, |s, _| {
            let notice = s
                .save_blocked()
                .unwrap_or_else(|| panic!("{when}: strip state"));
            assert_eq!(
                notice.message.as_ref(),
                crate::state::FOLDER_MOVED,
                "{when}"
            );
            assert!(notice.offers_open_vault && notice.offers_backups, "{when}");
        });
        frame(vcx);
        let banner = bounds(BANNER, vcx);
        for link in ["save-blocked-open-vault", "save-blocked-show-backups"] {
            let b = bounds(link, vcx);
            assert!(banner.contains(&b.origin), "{when}: {link} {b:?}");
        }
    };
    // The watcher's signal for the move (FSEvents, another thread): polled directly until
    // it has been drained, at most 10 s (no tick runs meanwhile, so nothing else takes it).
    // One tick then handles the refused save's event and, after it, the watcher's.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let drained = state.update(&mut vcx, |s, _| s.vault.as_mut().unwrap().poll());
        if drained > 0 {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "no watcher signal for the moved folder within 10 s"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    state.update(&mut vcx, |s, cx| s.tick(0.0, cx));
    vcx.run_until_parked();
    strip_up(
        &state,
        &mut vcx,
        "after the save's and the watcher's events",
    );
    // Further ticks change nothing.
    for _ in 0..3 {
        state.update(&mut vcx, |s, cx| s.tick(0.0, cx));
    }
    vcx.run_until_parked();
    strip_up(&state, &mut vcx, "after more ticks");
}

/// Owner report 2026-12-22: the sync banners start 12 px below the top of the detail
/// column, in the title band or under the save-blocked strip; the item follows 12 px
/// below them. Only the banners claim the mouse: the band beside and above them still
/// moves the window.
#[gpui::test]
fn sync_banners_start_12_px_down_with_or_without_the_strip(cx: &mut TestAppContext) {
    use gpui::point;
    let dir = tempfile::tempdir().unwrap();
    let (state, _, mut vcx) = open(true, dir.path(), cx);
    state.update(&mut vcx, |s, cx| {
        s.sync.waiting_for_cloud = true;
        s.sync.key_mismatch = true;
        cx.notify();
    });
    frame(&mut vcx);
    let gap = px(super::sync_banners::BANNER_TOP);
    let banners = bounds("sync-banners", &mut vcx);
    let detail = bounds("detail-column", &mut vcx);
    assert!(near(detail.top(), px(0.)), "{detail:?}");
    assert!(near(banners.top() - detail.top(), gap), "{banners:?}");
    assert!(near(bounds("banner-cloud", &mut vcx).top(), banners.top()));
    assert!(near(
        bounds("detail-header", &mut vcx).top() - banners.bottom(),
        gap
    ));
    // In the band: the banner is a control, its margins are empty band.
    let band = bounds("window-drag-band", &mut vcx);
    let on_box = point(banners.left() + px(20.), banners.top() + px(4.));
    let above = point(banners.left() + px(20.), detail.top() + px(6.));
    let beside = point(detail.left() + px(6.), banners.top() + px(4.));
    for at in [on_box, above, beside] {
        assert!(band.contains(&at), "{at:?} in {band:?}");
    }
    assert_eq!(super::tests::drags_from(on_box, &mut vcx), 0, "banner");
    assert_eq!(super::tests::drags_from(above, &mut vcx), 1, "above it");
    assert_eq!(super::tests::drags_from(beside, &mut vcx), 1, "beside it");

    refuse_for_size(&state, &mut vcx);
    let strip = bounds(BANNER, &mut vcx);
    let detail = bounds("detail-column", &mut vcx);
    assert!(
        near(detail.top(), strip.bottom()),
        "{detail:?} vs {strip:?}"
    );
    let banners = bounds("sync-banners", &mut vcx);
    assert!(near(banners.top() - detail.top(), gap), "{banners:?}");
    assert!(near(
        bounds("detail-header", &mut vcx).top() - banners.bottom(),
        gap
    ));
}
