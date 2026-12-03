//! An item deleted on another device while it is edited here (owner report 2026-12-04):
//! the buffer survives, Save recovers it with the edit (or writes a new item when it was
//! purged), Cancel and lock leave it deleted, a recovery elsewhere hides the notice.

use std::path::Path;
use std::sync::Arc;

use gpui::{AppContext as _, Context, Entity, TestAppContext};
use vault_core::{
    ExposeSecret as _, Field, FieldKind, Item, ItemIcon, KdfParams, LockedVault, MergeReport,
    SecretString, Uuid,
};
use vault_sync::{Freshness, MergeEvent, NoopHooks, SyncEvent, SyncedVault};

use super::{DELETED_ELSEWHERE, DeletedElsewhere, PURGED_ELSEWHERE};
use crate::state::{AppState, Filter};
use crate::text;

fn secret(s: &str) -> SecretString {
    SecretString::new(s.into())
}

/// Unlocked state over the login "GitHub" (selected) and the note "Alarm".
fn setup(dir: &Path, cx: &mut TestAppContext) -> (Entity<AppState>, Uuid, Uuid) {
    let mut vault = SyncedVault::create(
        &dir.join("t.vault"),
        &secret("pw"),
        KdfParams::for_tests(),
        Uuid::new_v4(),
        Arc::new(NoopHooks),
    )
    .unwrap();
    let device = vault.device_id();
    let (gh, note) = vault
        .edit(|v| {
            let mut gh = Item::new("GitHub", device, 10);
            gh.fields = vec![
                Field::new("username", FieldKind::Text, secret("chris"), 10),
                Field::new("password", FieldKind::Password, secret("old"), 10),
            ];
            let note = Item::new("Alarm", device, 10);
            (v.insert(gh, 10), v.insert(note, 10))
        })
        .unwrap();
    vault.save().unwrap();
    let state = cx.new(|_| AppState::new(Uuid::new_v4(), Vec::new(), false));
    state.update(cx, |s, cx| {
        s.install(vault, false);
        s.unlocked();
        s.select(gh, cx);
    });
    (state, gh, note)
}

fn merged() -> SyncEvent {
    SyncEvent::Merged(MergeEvent {
        report: MergeReport::default(),
        peer: Freshness {
            max_item_modified_at: None,
            slots_modified_at: None,
            item_count: 0,
        },
    })
}

fn stored(s: &AppState, id: Uuid) -> Item {
    s.unlocked_vault().unwrap().get(id).unwrap().clone()
}

/// What another device's change looks like here once merged: `f` on the vault, then
/// `Merged`.
fn remote(
    s: &mut AppState,
    cx: &mut Context<AppState>,
    f: impl FnOnce(&mut vault_core::UnlockedVault, u64) -> Result<(), vault_core::VaultError>,
) {
    let now = text::now_millis();
    s.vault
        .as_mut()
        .unwrap()
        .edit(|v| f(v, now))
        .unwrap()
        .unwrap();
    s.handle_sync_event(merged(), cx);
}

/// Edit GitHub's title to "GitHub 2", then: a remote username change, a remote delete.
fn edit_then_remote_delete(s: &mut AppState, gh: Uuid, cx: &mut Context<AppState>) -> u64 {
    s.begin_edit(cx);
    s.set_edit_title("GitHub 2".into(), cx);
    remote(s, cx, |v, now| {
        v.set_field_named(gh, "username", secret("remote-user"), now)?;
        v.delete(gh, now)
    });
    stored(s, gh).deleted_at.unwrap()
}

#[test]
fn notice_texts_are_exact() {
    assert_eq!(
        DeletedElsewhere::Trashed.notice(),
        "This item was deleted on another device. Save keeps it, with your changes. \
         Cancel leaves it deleted."
    );
    assert_eq!(DeletedElsewhere::Trashed.notice(), DELETED_ELSEWHERE);
    assert_eq!(
        DeletedElsewhere::Purged.notice(),
        "This item was permanently deleted on another device. Save keeps your version as \
         a new item, without its password history and attachments. Cancel discards it."
    );
    assert_eq!(DeletedElsewhere::Purged.notice(), PURGED_ELSEWHERE);
}

/// Owner case (b): edit, remote delete, Save. Before the fix the edit landed in the
/// tombstone and the item stayed deleted.
#[gpui::test]
fn save_after_a_remote_delete_recovers_with_the_edit(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, gh, _) = setup(dir.path(), cx);
    state.update(cx, |s, cx| {
        let deleted_at = edit_then_remote_delete(s, gh, cx);
        assert!(s.is_editing(), "the form stays open");
        assert_eq!(
            s.edit_buffer().unwrap().item.title,
            "GitHub 2",
            "buffer kept"
        );
        assert_eq!(s.edit_deleted_elsewhere(), Some(DeletedElsewhere::Trashed));

        s.save_edit(cx);
        assert!(!s.is_editing());
        assert_eq!(s.edit_deleted_elsewhere(), None);
        let item = stored(s, gh);
        assert!(!item.is_deleted(), "live again");
        assert!(
            item.modified_at > deleted_at,
            "stamped past the delete (03 §5)"
        );
        assert_eq!(item.title, "GitHub 2", "the edit applied");
        // Per-attribute stamps as for any edit: the title's moved, the username's stayed.
        assert!(item.title_modified_at.unwrap() > 10);
        let user = item.field("username").unwrap();
        assert_eq!(
            user.value.expose_secret(),
            "remote-user",
            "untouched: last content"
        );
        assert_eq!(item.field("password").unwrap().value.expose_secret(), "old");
        assert_eq!(s.filter, Filter::All);
        assert_eq!(s.selection, Some(gh));
        assert!(s.listing.items.contains(&gh), "listed in All Items");
        assert!(s.vault.as_ref().unwrap().is_dirty(), "autosave follows");
    });
}

#[gpui::test]
fn save_with_no_changes_recovers(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, gh, _) = setup(dir.path(), cx);
    state.update(cx, |s, cx| {
        s.begin_edit(cx);
        remote(s, cx, |v, now| v.delete(gh, now));
        let deleted_at = stored(s, gh).deleted_at.unwrap();
        assert!(!s.edit_buffer().unwrap().has_changes());
        assert_eq!(s.edit_deleted_elsewhere(), Some(DeletedElsewhere::Trashed));
        s.save_edit(cx);
        let item = stored(s, gh);
        assert!(!item.is_deleted());
        assert!(item.modified_at > deleted_at);
        assert_eq!(item.title, "GitHub");
        assert_eq!(item.fields.len(), 2);
        assert_eq!(s.selection, Some(gh));
    });
}

/// Cancel writes nothing: the tombstone is byte-for-byte the merged one, still in
/// Recently Deleted; the list selects its first row, as when a merge deletes the shown item.
#[gpui::test]
fn cancel_leaves_it_deleted_and_writes_nothing(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, gh, note) = setup(dir.path(), cx);
    state.update(cx, |s, cx| {
        edit_then_remote_delete(s, gh, cx);
        let before = stored(s, gh);
        s.cancel_edit(cx);
        assert!(!s.is_editing());
        let after = stored(s, gh);
        assert_eq!(after.modified_at, before.modified_at, "nothing written");
        assert_eq!(after.deleted_at, before.deleted_at);
        assert_eq!(after.title, "GitHub");
        let trash: Vec<Uuid> = s
            .unlocked_vault()
            .unwrap()
            .deleted_items()
            .map(|i| i.id)
            .collect();
        assert_eq!(trash, [gh], "still in Recently Deleted");
        assert_eq!(s.selection, Some(note), "first visible row");
        assert!(s.selected_item().is_some());
    });
}

/// Esc with a dirty buffer is the same Cancel (the discard confirm guards navigation only).
#[gpui::test]
fn esc_then_navigation_never_writes(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, gh, note) = setup(dir.path(), cx);
    state.update(cx, |s, cx| {
        edit_then_remote_delete(s, gh, cx);
        let before = stored(s, gh).modified_at;
        // Navigating away with the dirty buffer asks first, as today.
        s.select(note, cx);
        assert!(s.discard_prompt.is_some(), "Discard changes? shown");
        assert!(s.is_editing());
        s.keep_editing(cx);
        assert_eq!(s.edit_deleted_elsewhere(), Some(DeletedElsewhere::Trashed));
        s.cancel_edit(cx);
        assert_eq!(stored(s, gh).modified_at, before);
        assert!(stored(s, gh).is_trashed());
    });
}

/// Purged elsewhere: core refuses to recover a stripped tombstone (02 `recover`), so Save
/// writes the buffer as a new item, without history, attachments or the image icon, and
/// the stripped record stays.
#[gpui::test]
fn save_after_a_permanent_delete_writes_a_new_item(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, gh, _) = setup(dir.path(), cx);
    state.update(cx, |s, cx| {
        // Password history ("old"), an attachment and an image icon naming it.
        let vault = s.vault.as_mut().unwrap();
        vault
            .edit(|v| v.set_field_named(gh, "password", secret("newer"), 20))
            .unwrap()
            .unwrap();
        let att = vault
            .add_attachment(gh, "a.txt", b"abcd".as_slice(), 4, 21)
            .unwrap();
        vault
            .edit(|v| {
                v.update(gh, 22, |it| {
                    it.icon = Some(ItemIcon::new("image", att.to_string()))
                })
            })
            .unwrap()
            .unwrap();
        s.vault_changed();
        let item = stored(s, gh);
        assert!(!item.history.is_empty() && !item.attachments.is_empty());
        assert!(item.icon.is_some());

        s.begin_edit(cx);
        s.set_edit_title("GitHub 2".into(), cx);
        let user = s.edit_buffer().unwrap().keys[0];
        s.set_edit_value(user, secret("edited-user"), cx);
        remote(s, cx, |v, now| {
            v.delete(gh, now)?;
            v.delete_permanently(gh, now + 1)
        });
        assert_eq!(s.edit_deleted_elsewhere(), Some(DeletedElsewhere::Purged));
        assert!(s.is_editing());
        s.save_edit(cx);
        assert!(!s.is_editing());
        let old = stored(s, gh);
        assert!(
            old.is_deleted() && !old.is_trashed(),
            "still a stripped tombstone"
        );
        assert!(old.fields.is_empty() && old.history.is_empty() && old.attachments.is_empty());
        let new_id = s.selection.unwrap();
        assert_ne!(new_id, gh, "a new id");
        let new = stored(s, new_id);
        assert!(!new.is_deleted());
        assert_eq!(new.title, "GitHub 2");
        let values: Vec<_> = new
            .fields
            .iter()
            .map(|f| (f.name.clone(), f.value.expose_secret().to_owned()))
            .collect();
        assert_eq!(
            values,
            [
                ("username".into(), "edited-user".into()),
                ("password".into(), "newer".into())
            ],
            "edited and unedited values from the buffer"
        );
        assert!(new.history.is_empty(), "no password history");
        assert!(new.attachments.is_empty(), "no attachments");
        assert!(new.icon.is_none(), "image icon falls back to automatic");
        assert_eq!(s.filter, Filter::All);
        assert!(s.listing.items.contains(&new_id));
    });
}

/// The other Mac's clock is fast: its `deleted_at` is in our future. Save still stamps
/// past it (core `recover` floors at `deleted_at`), and the item stays live after merging
/// the peer's tombstone file both ways.
#[gpui::test]
fn future_delete_stamp_still_recovers_on_both_sides(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, gh, _) = setup(dir.path(), cx);
    state.update(cx, |s, cx| {
        s.begin_edit(cx);
        s.set_edit_title("GitHub 2".into(), cx);
        remote(s, cx, |v, now| v.delete(gh, now + 3_600_000));
        let deleted_at = stored(s, gh).deleted_at.unwrap();
        assert!(deleted_at > text::now_millis());
        // The peer's file: our vault as it is now, holding the tombstone.
        let bytes = s.unlocked_vault().unwrap().serialize();
        let mut peer = LockedVault::parse(&bytes)
            .unwrap()
            .unlock(&secret("pw"))
            .unwrap();
        peer.set_device_id(Uuid::new_v4());

        s.save_edit(cx);
        let item = stored(s, gh);
        assert!(!item.is_deleted());
        assert!(item.modified_at > deleted_at);

        s.vault
            .as_mut()
            .unwrap()
            .edit(|v| v.merge_from(&peer))
            .unwrap()
            .unwrap();
        let ours = stored(s, gh);
        assert!(!ours.is_deleted(), "ours stays live");
        assert_eq!(ours.title, "GitHub 2");
        peer.merge_from(s.unlocked_vault().unwrap()).unwrap();
        let theirs = peer.get(gh).unwrap();
        assert!(!theirs.is_deleted(), "the peer takes the live item");
        assert_eq!(theirs.title, "GitHub 2");
    });
}

/// A failure inside Save after `recover` succeeded: the form, the buffer and its error
/// stay; the item is live (the recovery held), so a second Save goes the normal way.
#[gpui::test]
fn failure_after_recover_keeps_the_buffer(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, gh, _) = setup(dir.path(), cx);
    state.update(cx, |s, cx| {
        edit_then_remote_delete(s, gh, cx);
        // A row duplicating field 0's id with a changed value: core `update` rejects it.
        s.edit(cx, |b| {
            let mut dup = b.item.fields[0].clone();
            dup.value = secret("dup");
            b.item.fields.push(dup);
            b.keys.push(99);
        });
        s.save_edit(cx);
        assert!(s.is_editing(), "the form stays");
        let b = s.edit_buffer().unwrap();
        assert_eq!(b.item.title, "GitHub 2", "nothing typed is lost");
        let error = b.error.clone().expect("the error shows");
        assert!(error.starts_with("Could not save"), "{error}");
        assert!(!stored(s, gh).is_deleted(), "the recovery held");
        assert_eq!(s.edit_deleted_elsewhere(), None, "the notice goes with it");

        s.edit(cx, |b| b.remove_field(99));
        s.save_edit(cx);
        assert!(!s.is_editing());
        let item = stored(s, gh);
        assert!(!item.is_deleted());
        assert_eq!(item.title, "GitHub 2");
        assert_eq!(item.fields.len(), 2);
    });
}

/// Lock with the notice up discards the buffer, as for every edit: the item stays deleted
/// and nothing the user typed is written.
#[gpui::test]
fn lock_leaves_it_deleted(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, gh, _) = setup(dir.path(), cx);
    state.update(cx, |s, cx| {
        edit_then_remote_delete(s, gh, cx);
        s.lock(cx);
        assert!(s.locked && !s.is_editing());
        let vault = s.vault.as_mut().unwrap();
        vault.unlock(&secret("pw")).unwrap();
        let item = vault.vault().unwrap().get(gh).unwrap();
        assert!(item.is_trashed(), "not resurrected");
        assert_eq!(item.title, "GitHub", "the typed title was not applied");
    });
}

/// Recovered on the other device (or its delete undone) while the notice is up: the notice
/// goes, the buffer stays, the "changed remotely" marks follow the usual rule again.
#[gpui::test]
fn recovery_elsewhere_hides_the_notice(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, gh, _) = setup(dir.path(), cx);
    state.update(cx, |s, cx| {
        edit_then_remote_delete(s, gh, cx);
        assert!(s.edit_deleted_elsewhere().is_some());
        remote(s, cx, |v, now| {
            v.recover(gh, now)?;
            v.update(gh, now + 1, |it| it.title = "Renamed".into())
        });
        assert_eq!(s.edit_deleted_elsewhere(), None);
        let b = s.edit_buffer().unwrap();
        assert_eq!(b.item.title, "GitHub 2", "buffer kept");
        assert!(b.remote_title, "normal remote-change rules resume");
        s.save_edit(cx);
        assert_eq!(stored(s, gh).title, "GitHub 2", "the edit wins as usual");
        assert!(!stored(s, gh).is_deleted());
    });
}

/// A task holding the vault freezes the view: the notice keeps reading the edited item's
/// frozen copy (not "permanently deleted"), and Save is refused until the vault is back.
#[gpui::test]
fn frozen_view_keeps_the_notice_and_refuses_save(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, gh, _) = setup(dir.path(), cx);
    state.update(cx, |s, cx| {
        edit_then_remote_delete(s, gh, cx);
        let vault = s.take_vault().unwrap();
        assert!(s.is_frozen());
        assert_eq!(s.edit_deleted_elsewhere(), Some(DeletedElsewhere::Trashed));
        s.save_edit(cx);
        assert!(s.is_editing(), "no vault, no save");
        s.vault = Some(vault);
        s.frozen = None;
        s.save_edit(cx);
        assert!(!stored(s, gh).is_deleted());
    });
}

/// A new item is never "deleted elsewhere".
#[gpui::test]
fn new_items_get_no_notice(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _, _) = setup(dir.path(), cx);
    state.update(cx, |s, cx| {
        s.begin_new(crate::templates::Template::Login, "X".into(), cx);
        assert_eq!(s.edit_deleted_elsewhere(), None);
    });
}
