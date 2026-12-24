//! The session's search index (security review 2026-12-23 M-14): brought up to date at
//! every change of the vault, so a search finds the new text and not the old, and gone
//! with the session at lock.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use gpui::{AppContext as _, Entity, TestAppContext};
use vault_core::{Field, FieldKind, Item, KdfParams};
use vault_sync::NoopHooks;

use super::*;

const PW: &str = "pw";

fn secret(s: &str) -> SecretString {
    SecretString::new(s.into())
}

/// A saved vault with "GitHub" (username, url, notes "old words") and "Alarm" (notes
/// "wake up"), installed unlocked. Returns the state, the vault path and the two ids.
fn setup(dir: &Path, cx: &mut TestAppContext) -> (Entity<AppState>, PathBuf, Uuid, Uuid) {
    let path = dir.join("t.vault");
    let mut vault = SyncedVault::create(
        &path,
        &secret(PW),
        KdfParams::for_tests(),
        Uuid::new_v4(),
        Arc::new(NoopHooks),
    )
    .unwrap();
    let device = vault.device_id();
    let (gh, alarm) = vault
        .edit(|v| {
            let mut gh = Item::new("GitHub", device, 10);
            gh.fields = vec![
                Field::new("username", FieldKind::Text, secret("chris"), 10),
                Field::new("url", FieldKind::Url, secret("https://github.com"), 10),
                Field::new("notes", FieldKind::Notes, secret("old words"), 10),
            ];
            let mut alarm = Item::new("Alarm", device, 10);
            alarm.fields = vec![Field::new("notes", FieldKind::Notes, secret("wake up"), 10)];
            (v.insert(gh, 10), v.insert(alarm, 10))
        })
        .unwrap();
    vault.save().unwrap();
    let state = cx.new(|_| AppState::new(Uuid::new_v4(), Vec::new(), false));
    state.update(cx, |s, _| s.install_unlocked_for_tests(vault));
    (state, path, gh, alarm)
}

/// The listing for `query` (the search field's path: `set_query`). The index holds every
/// live and trashed item, so the search reads its entries, not a per-call fold.
fn found(state: &Entity<AppState>, cx: &mut TestAppContext, query: &str) -> Vec<Uuid> {
    state.update(cx, |s, cx| {
        s.set_query(String::new(), cx);
        s.set_query(query.into(), cx);
        let v = s.unlocked_vault().unwrap();
        assert_eq!(
            s.listing.index.len(),
            v.items().count() + v.deleted_items().count()
        );
        s.listing.items.clone()
    })
}

#[gpui::test]
fn an_edited_field_value_is_found_and_the_old_one_not(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _, gh, _) = setup(dir.path(), cx);
    assert_eq!(found(&state, cx, "old words"), [gh]);
    assert_eq!(found(&state, cx, "chris"), [gh]);
    state.update(cx, |s, cx| {
        s.set_query(String::new(), cx);
        s.select(gh, cx);
        s.begin_edit(cx);
        // Rows follow the fields: username, url, notes.
        s.set_edit_value(2, secret("new words"), cx);
        s.set_edit_value(0, secret("dana"), cx);
        s.save_edit(cx);
        let item = s.unlocked_vault().unwrap().get(gh).unwrap();
        assert_eq!(item.fields[2].value.expose_secret(), "new words");
    });
    assert_eq!(found(&state, cx, "new words"), [gh]);
    assert!(found(&state, cx, "old words").is_empty());
    assert_eq!(found(&state, cx, "dana"), [gh]);
    assert!(found(&state, cx, "chris").is_empty());
}

#[gpui::test]
fn a_trashed_and_recovered_item_is_searched_where_it_is(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _, _, alarm) = setup(dir.path(), cx);
    assert_eq!(found(&state, cx, "wake"), [alarm]);
    state.update(cx, |s, cx| {
        s.set_query(String::new(), cx);
        s.select(alarm, cx);
        s.request_delete(cx);
        s.confirm_delete(cx);
    });
    assert!(found(&state, cx, "wake").is_empty());
    assert!(found(&state, cx, "alarm").is_empty());
    state.update(cx, |s, cx| s.set_filter(Filter::RecentlyDeleted, cx));
    assert_eq!(found(&state, cx, "ALARM"), [alarm]);
    state.update(cx, |s, cx| {
        s.set_query(String::new(), cx);
        s.select(alarm, cx);
        s.recover_selected(cx);
        assert_eq!(s.filter, Filter::All);
    });
    assert_eq!(found(&state, cx, "wake"), [alarm]);
}

#[gpui::test]
fn imported_items_are_found(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _, _, _) = setup(dir.path(), cx);
    // Folds the existing items' secret texts, so the import has an index to update.
    assert!(found(&state, cx, "imported").is_empty());
    let csv = dir.path().join("in.csv");
    std::fs::write(
        &csv,
        "title,username,password,url,notes,totp\nFresh,ivy,pw,https://ivy.example,imported note,\n",
    )
    .unwrap();
    state.update(cx, |s, cx| {
        s.set_query(String::new(), cx);
        s.import_csv_from(&csv, cx);
    });
    cx.run_until_parked();
    let id = state.read_with(cx, |s, _| {
        let v = s.unlocked_vault().unwrap();
        v.items().find(|i| i.title == "Fresh").unwrap().id
    });
    assert_eq!(found(&state, cx, "imported"), [id]);
    assert_eq!(found(&state, cx, "ivy"), [id]);
}

/// Ticks the app (poll + events) until `done` holds or 20 s pass.
fn wait_for(
    state: &Entity<AppState>,
    cx: &mut TestAppContext,
    done: impl Fn(&AppState) -> bool,
) -> bool {
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(20) {
        state.update(cx, |s, cx| s.tick(0.0, cx));
        if state.read_with(cx, |s, _| done(s)) {
            return true;
        }
        thread::sleep(Duration::from_millis(25));
    }
    false
}

/// Another device edits the note; the merge replaces the item and the search follows.
#[gpui::test]
fn a_merged_item_is_found_by_its_new_text(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, path, gh, _) = setup(dir.path(), cx);
    assert_eq!(found(&state, cx, "old words"), [gh]);
    let mut other = SyncedVault::open(&path, Uuid::new_v4(), Arc::new(NoopHooks)).unwrap();
    other.unlock(&secret(PW)).unwrap();
    other
        .edit(|v| v.set_field_named(gh, "notes", secret("merged words"), 50))
        .unwrap()
        .unwrap();
    other.save().unwrap();
    assert!(wait_for(&state, cx, |s| {
        s.unlocked_vault()
            .and_then(|v| v.get(gh))
            .is_some_and(|i| i.fields[2].value.expose_secret() == "merged words")
    }));
    assert_eq!(found(&state, cx, "merged"), [gh]);
    assert!(found(&state, cx, "old words").is_empty());
}

/// Between two changes of the vault every refresh shares the one index; a lock drops it
/// and everything it folded.
#[gpui::test]
fn refreshes_share_the_index_and_a_lock_drops_it(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _, gh, _) = setup(dir.path(), cx);
    assert_eq!(found(&state, cx, "old words"), [gh]);
    let weak = state.update(cx, |s, cx| {
        assert_eq!(s.listing.index.len(), 2);
        let before = s.listing.index.clone();
        s.set_query("git".into(), cx);
        s.set_sort(Sort::RecentlyModified, cx);
        s.set_filter(Filter::Favorites, cx);
        assert!(s.listing.index == before, "a refresh keeps the index");
        drop(before);
        let weak = s.listing.index.weak();
        s.lock(cx);
        weak
    });
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert!(s.locked);
        assert!(weak.upgrade().is_none(), "the lock dropped the index");
        assert_eq!(s.listing.index.len(), 0);
        assert!(s.listing.items.is_empty());
    });
    // Unlocked again: built anew.
    state.update(cx, |s, cx| s.unlock(secret(PW), cx));
    cx.run_until_parked();
    assert_eq!(found(&state, cx, "old words"), [gh]);
}

/// Closing the vault drops the index and everything it folded.
#[gpui::test]
fn closing_the_vault_drops_the_index(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _, gh, _) = setup(dir.path(), cx);
    assert_eq!(found(&state, cx, "old words"), [gh]);
    let weak = state.update(cx, |s, cx| {
        let weak = s.listing.index.weak();
        s.close_vault(cx);
        weak
    });
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert_eq!(s.screen, Screen::Choose);
        assert!(weak.upgrade().is_none(), "the close dropped the index");
        assert_eq!(s.listing.index.len(), 0);
    });
}

/// Switching to another vault drops the first one's index; the second gets its own,
/// holding only its own items.
#[gpui::test]
fn switching_vaults_drops_the_index(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _, gh, _) = setup(dir.path(), cx);
    assert_eq!(found(&state, cx, "old words"), [gh]);
    let second = tempfile::tempdir().unwrap();
    let path = second.path().join("b.vault");
    let mut vault = SyncedVault::create(
        &path,
        &secret(PW),
        KdfParams::for_tests(),
        Uuid::new_v4(),
        Arc::new(NoopHooks),
    )
    .unwrap();
    let device = vault.device_id();
    let other = vault
        .edit(|v| v.insert(Item::new("Second vault item", device, 1), 1))
        .unwrap();
    vault.save().unwrap();
    drop(vault);
    let weak = state.update(cx, |s, cx| {
        let weak = s.listing.index.weak();
        s.open_vault(path.clone(), cx);
        weak
    });
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert!(weak.upgrade().is_none(), "the switch dropped the index");
        assert_eq!(s.listing.index.len(), 0);
    });
    state.update(cx, |s, cx| s.unlock(secret(PW), cx));
    cx.run_until_parked();
    assert!(found(&state, cx, "old words").is_empty());
    assert_eq!(found(&state, cx, "second"), [other]);
    state.read_with(cx, |s, _| assert_eq!(s.listing.index.len(), 1));
}

/// A background task holds the vault (`take_vault` freezes the view) and changes it: a
/// restore of a backup taken before an edit. A search typed meanwhile is deferred; when
/// the vault comes back the index is brought up to date before the next search, which
/// finds the restored text and not the edited one.
#[gpui::test]
fn a_task_that_changed_the_vault_is_searched_by_its_result(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _, gh, _) = setup(dir.path(), cx);
    let backup = state.update(cx, |s, cx| {
        s.backup_now(cx);
        s.sync.backups[0].path.clone()
    });
    state.update(cx, |s, cx| {
        s.select(gh, cx);
        s.begin_edit(cx);
        s.set_edit_value(2, secret("new words"), cx);
        s.save_edit(cx);
        s.save_now(cx);
    });
    assert_eq!(found(&state, cx, "new words"), [gh]);
    assert!(found(&state, cx, "old words").is_empty());
    state.update(cx, |s, cx| {
        s.set_query(String::new(), cx);
        s.request_restore(backup, cx);
        s.confirm_restore(cx);
        s.restore_backup(secret(PW), cx);
        assert!(s.is_frozen(), "the task holds the vault");
        // Typed while frozen: deferred.
        s.set_query("words".into(), cx);
    });
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert!(!s.is_frozen());
        let item = s.unlocked_vault().unwrap().get(gh).unwrap();
        assert_eq!(item.fields[2].value.expose_secret(), "old words");
        assert_eq!(
            s.listing.items,
            [gh],
            "the deferred search ran after the return"
        );
    });
    assert_eq!(found(&state, cx, "old words"), [gh]);
    assert!(found(&state, cx, "new words").is_empty());
}
