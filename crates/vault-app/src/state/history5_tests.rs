//! History removal by entry id at format 5 (package 6, slice A; 05 §2.3). No test depends
//! on a tie order: entries are told apart by their field, never by their place among equal
//! stamps.

use std::path::Path;
use std::sync::Arc;

use gpui::{AppContext as _, Entity, TestAppContext};
use vault_core::KdfParams;
use vault_sync::{NoopHooks, SyncedVault};

use super::*;

const PW: &str = "pw";

fn secret(s: &str) -> SecretString {
    SecretString::new(s.into())
}

fn at_5(dir: &Path) -> SyncedVault {
    let pkg = dir.join("t.vault");
    let opts = (KdfParams::for_tests(), Uuid::new_v4(), Arc::new(NoopHooks));
    SyncedVault::create(&pkg, &secret(PW), opts.0, opts.1, opts.2).unwrap()
}

fn version(s: &AppState) -> u16 {
    s.unlocked_vault().unwrap().header().format_version
}

/// "GitHub" with two password fields, "password" and "recovery", at stamp 10. At 5 both
/// change in ONE write at 20 (as a save of both does), so their two history entries share
/// the stamp 20. Returns the state (item selected) and the item.
fn two_fields_one_stamp(
    mut vault: SyncedVault,
    cx: &mut TestAppContext,
) -> (Entity<AppState>, Uuid) {
    let device = vault.device_id();
    let id = vault
        .edit(|v| {
            let mut it = Item::new("GitHub", device, 10);
            it.fields = vec![
                Field::new("password", FieldKind::Password, secret("p-old"), 10),
                Field::new("recovery", FieldKind::Password, secret("r-old"), 10),
            ];
            let id = v.try_insert(it, 10)?;
            v.update(id, 20, |it| {
                it.fields[0].value = secret("p-new");
                it.fields[1].value = secret("r-new");
            })?;
            Ok::<_, vault_core::VaultError>(id)
        })
        .unwrap()
        .unwrap();
    vault.save().unwrap();
    let state = cx.new(|_| AppState::new(Uuid::new_v4(), Vec::new(), false));
    state.update(cx, |s, cx| {
        s.install(vault, false);
        s.unlocked();
        s.select(id, cx);
        let h = &stored(s, id).history;
        assert_eq!(h.len(), 2);
        assert_eq!(h[0].replaced_at, h[1].replaced_at, "one stamp");
        assert_ne!(h[0].field_id, h[1].field_id, "two fields");
    });
    (state, id)
}

fn stored(s: &AppState, id: Uuid) -> Item {
    s.unlocked_vault().unwrap().get(id).unwrap().clone()
}

/// The entry of `item` that belonged to the field named `name`.
fn entry_of<'a>(item: &'a Item, name: &str) -> &'a HistoryEntry {
    let field = item.fields.iter().find(|f| f.name == name).unwrap().id;
    item.history
        .iter()
        .find(|h| h.field_id == Some(field))
        .unwrap()
}

fn values(item: &Item) -> Vec<String> {
    let mut v: Vec<_> = item
        .history
        .iter()
        .map(|h| h.value.expose_secret().to_owned())
        .collect();
    v.sort();
    v
}

/// The item as a fresh open of the saved file holds it.
fn reopened(dir: &Path, password: &str, id: Uuid) -> Item {
    let pkg = dir.join("t.vault");
    let mut vault = SyncedVault::open(&pkg, Uuid::new_v4(), Arc::new(NoopHooks)).unwrap();
    vault.unlock(&secret(password)).unwrap();
    vault.vault().unwrap().get(id).unwrap().clone()
}

/// The defect package 6 removes: at 5 a stamp named both records, so trashing one row took
/// the other field's entry too (and the deletion spread to every device).
#[gpui::test]
fn at_5_deleting_one_of_two_entries_of_one_stamp_keeps_the_other(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, id) = two_fields_one_stamp(at_5(dir.path()), cx);
    state.update(cx, |s, cx| {
        assert_eq!(version(s), 5);
        let gone = HistoryRemoval::of(entry_of(&stored(s, id), "password"));
        assert!(matches!(gone, HistoryRemoval::Entry(_)));
        assert_eq!(
            format!("{gone:?}"),
            "Entry(..)",
            "Debug shows no byte of the id"
        );
        s.begin_edit(cx);
        s.edit(cx, |b| b.remove_history(gone));
        let b = s.edit_buffer().unwrap();
        assert_eq!(b.history().count(), 1, "one row staged, one shown");
        s.save_edit(cx);
        assert!(!s.is_editing());
        let after = stored(s, id);
        assert_eq!(values(&after), ["r-old"]);
        assert_eq!(after.removed_history_ids.len(), 1, "one marker");
        assert!(after.removed_history.is_empty(), "no stamp marker");
        s.vault.as_mut().unwrap().save().unwrap();
    });
    assert_eq!(values(&reopened(dir.path(), PW, id)), ["r-old"]);
}

/// "Clear history" on one row's disclosure takes that row's entries only, even when the
/// other row's entry shares their stamp.
#[gpui::test]
fn at_5_clearing_one_row_keeps_the_other_rows_entry_of_the_same_stamp(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, id) = two_fields_one_stamp(at_5(dir.path()), cx);
    state.update(cx, |s, cx| {
        let recovery = entry_of(&stored(s, id), "recovery").field_id;
        s.begin_edit(cx);
        s.edit(cx, |b| b.clear_history(|h| h.field_id == recovery));
        s.save_edit(cx);
        assert_eq!(values(&stored(s, id)), ["p-old"]);
    });
}

/// A staged removal whose entry a merge took meanwhile is already done: Save goes on, and
/// the user's other edits (the title, the other removal) are kept.
#[gpui::test]
fn at_5_a_removal_merged_away_before_save_does_not_abort_it(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, id) = two_fields_one_stamp(at_5(dir.path()), cx);
    state.update(cx, |s, cx| {
        let item = stored(s, id);
        let (p, r) = (entry_of(&item, "password"), entry_of(&item, "recovery"));
        s.begin_edit(cx);
        s.edit(cx, |b| {
            b.remove_history(HistoryRemoval::of(p));
            b.remove_history(HistoryRemoval::of(r));
            b.set_title("GitHub (work)".into());
        });
        // As the merge of another device's deletion of the same entry would leave it.
        let rev = p.rev.clone().unwrap();
        let vault = s.vault.as_mut().unwrap();
        vault
            .edit(|v| v.remove_history_entry_by_rev(id, &rev, 40))
            .unwrap()
            .unwrap();
        s.vault_changed();
        s.save_edit(cx);
        assert!(!s.is_editing(), "saved");
        let after = stored(s, id);
        assert_eq!(after.title, "GitHub (work)");
        assert!(after.history.is_empty(), "the other removal applied too");
    });
}

/// The committed vault at 5 upgraded from a format 4 ancestor (`vault-core/tests/fixtures`,
/// described in `fixtures_v5.rs`): "Shared login" holds two password entries and one PIN
/// entry with DERIVED ids, and a legacy `removed_history` stamp.
const V5_TWIN_BASE: &[u8] = include_bytes!("../../../vault-core/tests/fixtures/v5-twin-base.vault");
const FIXTURE_PW: &str = "correct horse battery staple";

/// [`V5_TWIN_BASE`] as the package's file in `dir`, unlocked.
fn twin_base(dir: &Path) -> SyncedVault {
    let pkg = dir.join("t.vault");
    std::fs::create_dir_all(&pkg).unwrap();
    std::fs::write(pkg.join(vault_sync::VAULT_FILE_NAME), V5_TWIN_BASE).unwrap();
    let mut vault = SyncedVault::open(&pkg, Uuid::new_v4(), Arc::new(NoopHooks)).unwrap();
    vault.unlock(&secret(FIXTURE_PW)).unwrap();
    assert_eq!(vault.vault().unwrap().header().format_version, 5);
    vault
}

/// Package 4f: every vault upgraded from format 4 (the owner's own included) holds history
/// entries with derived ids. Removing one from the editor names it by its id (never by its
/// stamp): exactly that entry goes, under a marker of its id (and, being derived, one of
/// its field-form id), the other entries and the legacy stamp list stay, also after a
/// fresh open of the saved file.
#[gpui::test]
fn at_5_a_derived_entry_of_an_upgraded_vault_is_removed_by_its_id(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let state = cx.new(|_| AppState::new(Uuid::new_v4(), Vec::new(), false));
    let id = state.update(cx, |s, cx| {
        s.install(twin_base(dir.path()), false);
        s.unlocked();
        let id = s
            .unlocked_vault()
            .unwrap()
            .items()
            .find(|i| i.title == "Shared login")
            .unwrap()
            .id;
        let before = stored(s, id);
        assert_eq!(before.history.len(), 3);
        assert!(!before.removed_history.is_empty(), "a legacy stamp");
        let field = before.fields.iter().find(|f| f.name == "password").unwrap();
        // The older of the two password entries (the newer one is first).
        let target = before
            .history
            .iter()
            .filter(|h| h.field_id == Some(field.id))
            .min_by_key(|h| h.replaced_at)
            .unwrap()
            .clone();
        let rev = target.rev.clone().expect("an id at 5");
        let gone = HistoryRemoval::of(&target);
        assert_eq!(gone, HistoryRemoval::Entry(rev.clone()));
        s.select(id, cx);
        s.begin_edit(cx);
        s.edit(cx, |b| b.remove_history(gone));
        assert_eq!(s.edit_buffer().unwrap().history().count(), 2);
        s.save_edit(cx);
        assert!(
            !s.is_editing(),
            "{:?}",
            s.edit_buffer().and_then(|b| b.error.clone())
        );
        let after = stored(s, id);
        assert!(!after.history.iter().any(|h| h.rev.as_ref() == Some(&rev)));
        let kept: Vec<_> = before
            .history
            .iter()
            .filter(|h| h.rev.as_ref() != Some(&rev))
            .map(|h| h.rev.clone())
            .collect();
        let left: Vec<_> = after.history.iter().map(|h| h.rev.clone()).collect();
        assert_eq!(left, kept, "the other entries stay");
        // Its id, and (a derived entry only, 01 §6) the field-form id of its value.
        let marks = &after.removed_history_ids;
        assert_eq!(marks.len(), 2, "the entry's id and its field form");
        assert!(marks.iter().any(|m| m.rev == rev), "by its id");
        assert_eq!(after.removed_history, before.removed_history, "legacy kept");
        s.vault.as_mut().unwrap().save().unwrap();
        id
    });
    let reopened = reopened(dir.path(), FIXTURE_PW, id);
    assert_eq!(reopened.history.len(), 2);
    assert_eq!(reopened.removed_history_ids.len(), 2);
}

/// Save of a new item goes through `try_insert`: a refusal is the editor's error text,
/// never a panic. (A new item has a fresh id, so the refusal needs the id taken first.)
#[gpui::test]
fn at_5_a_refused_insert_is_an_error_text_not_a_panic(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _) = two_fields_one_stamp(at_5(dir.path()), cx);
    state.update(cx, |s, cx| {
        s.begin_new(Template::Login, "New".into(), cx);
        // The id the new item will be saved under, already in the vault.
        let taken = s.edit_buffer().unwrap().item.clone();
        s.vault
            .as_mut()
            .unwrap()
            .edit(|v| v.try_insert(taken, 5))
            .unwrap()
            .unwrap();
        s.save_edit(cx);
        assert!(s.is_editing(), "not saved");
        let error = s.edit_buffer().unwrap().error.clone().unwrap();
        assert!(error.starts_with("Could not save:"), "{error}");
    });
}

/// X5's item in `s`'s open vault (at 5, password [`PW`]): "GitHub" whose password changed
/// v1 → v2 here, one history entry (v1). Returns its id and another Mac's session opened
/// before the change (still holding v1).
pub(crate) fn changed_once(s: &mut AppState) -> (Uuid, SyncedVault) {
    let vault = s.vault.as_mut().unwrap();
    let device = vault.device_id();
    let id = vault
        .edit(|v| {
            let mut it = Item::new("GitHub", device, 10);
            it.fields = vec![Field::new(
                "password",
                FieldKind::Password,
                secret("v1"),
                10,
            )];
            v.try_insert(it, 10)
        })
        .unwrap()
        .unwrap();
    vault.save().unwrap();
    let mut peer = SyncedVault::open(vault.path(), Uuid::new_v4(), Arc::new(NoopHooks)).unwrap();
    peer.unlock(&secret(PW)).unwrap();
    vault
        .edit(|v| v.set_field_named(id, "password", secret("v2"), 20_000))
        .unwrap()
        .unwrap();
    vault.save().unwrap();
    s.vault_changed();
    let item = stored(s, id);
    assert_eq!(item.history.len(), 1);
    assert!(!item.is_current_value(&item.history[0]));
    (id, peer)
}

/// The other Mac of [`changed_once`] renames the field later, still holding v1, and saves
/// over our file; ours merges it: the field holds v1 again under its old id, so the v1 entry
/// now holds its field's current value (and v2 is a past value).
pub(crate) fn peer_renames_holding_v1(s: &mut AppState, id: Uuid, mut peer: SyncedVault) {
    peer.edit(|v| v.update(id, 30_000, |it| it.fields[0].name = "Main password".into()))
        .unwrap()
        .unwrap();
    peer.save().unwrap();
    let v = s.vault.as_mut().unwrap();
    v.edit(|_| ()).unwrap();
    v.save().unwrap();
    s.vault_changed();
    let item = stored(s, id);
    assert_eq!(item.fields[0].value.expose_secret(), "v1");
    // The merge also recorded v2, the value it replaced, as a past value.
    assert_eq!(values(&item), ["v1", "v2"]);
    let v1 = item
        .history
        .iter()
        .find(|h| h.value.expose_secret() == "v1");
    assert!(v1.is_some_and(|h| item.is_current_value(h)));
}

/// Review W3 (X5): a staged removal whose only entry holds its field's current value by
/// Save is skipped; the Save goes on and the entry stays.
#[gpui::test]
fn at_5_a_staged_entry_that_became_current_is_skipped_at_save(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let state = cx.new(|_| AppState::new(Uuid::new_v4(), Vec::new(), false));
    state.update(cx, |s, cx| {
        s.install(at_5(dir.path()), false);
        s.unlocked();
        let (id, peer) = changed_once(s);
        s.select(id, cx);
        let entry = stored(s, id).history[0].clone();
        let gone = HistoryRemoval::of(&entry);
        s.begin_edit(cx);
        s.edit(cx, |b| {
            b.remove_history(gone);
            b.set_title("GitHub (work)".into());
        });
        assert_eq!(s.edit_buffer().unwrap().history().count(), 0, "staged");
        peer_renames_holding_v1(s, id, peer);
        s.save_edit(cx);
        assert!(!s.is_editing(), "saved");
        let after = stored(s, id);
        assert_eq!(after.title, "GitHub (work)");
        assert_eq!(values(&after), ["v1", "v2"], "the current entry stays");
        assert!(after.removed_history_ids.is_empty());
        assert!(after.removed_history.is_empty());
    });
}

/// Review W3: the editor asks the item as stored whether an entry is the current value,
/// never the buffer: typing a new value leaves the history rows as they were.
#[gpui::test]
fn typing_a_new_value_does_not_change_the_history_rows(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let state = cx.new(|_| AppState::new(Uuid::new_v4(), Vec::new(), false));
    state.update(cx, |s, cx| {
        s.install(at_5(dir.path()), false);
        s.unlocked();
        let (id, peer) = changed_once(s);
        peer_renames_holding_v1(s, id, peer);
        s.select(id, cx);
        s.begin_edit(cx);
        assert_eq!(s.edit_buffer().unwrap().history().count(), 1, "v2 only");
        s.edit(cx, |b| b.item.fields[0].value = secret("v9"));
        assert_eq!(
            s.edit_buffer().unwrap().history().count(),
            1,
            "v1 still hidden"
        );
    });
}
