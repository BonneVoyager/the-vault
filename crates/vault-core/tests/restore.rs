//! `UnlockedVault::restore_content_from` (02 "restore", 03 §4 "Restore"; owner decision
//! 2026-12-02): a restore is a change made now. The restored content must win every merge
//! with a state stamped before the restore, on this device and on any other, by the
//! ordinary rules of 03 §5; the current header and key stay.

mod common;

use std::collections::BTreeMap;
use std::sync::OnceLock;

use ciborium::Value;
use common::*;
use proptest::prelude::*;
use vault_core::attachment::new_ref;
use vault_core::format::encode_item_plain_for;
use vault_core::vault::FIELD_TOMBSTONE_CAP;
use vault_core::{
    AttachmentRef, ExposeSecret, Field, FieldKind, Item, ItemIcon, KdfParams, LockedVault,
    RestoreRefusal, RestoreReport, RestoreSource, SecretVec, SlotKind, UnlockedVault, Uuid,
    VaultError,
};

const T0: u64 = 1_700_000_000_000;
const HOUR: u64 = 3_600_000;

fn dev_a() -> Uuid {
    Uuid::from_u128(0xAAAA_AAAA_AAAA_AAAA_AAAA_AAAA_AAAA_AAAA)
}

fn dev_b() -> Uuid {
    Uuid::from_u128(0xBBBB_BBBB_BBBB_BBBB_BBBB_BBBB_BBBB_BBBB)
}

/// The saved file of `v`, unlocked as `device`: a peer's copy, a backup, or a snapshot of
/// a state to merge with later.
fn reopen(v: &UnlockedVault, device: Uuid) -> UnlockedVault {
    let mut copy = unlock(&v.serialize()).expect("own file opens");
    copy.set_device_id(device);
    copy
}

/// A vault on device A holding `n` sample items stamped [`T0`], and their ids.
fn vault_a(n: u64) -> (UnlockedVault, Vec<Uuid>) {
    let mut v = new_vault();
    v.set_device_id(dev_a());
    let ids = (0..n).map(|i| v.insert(sample_item(i, T0), T0)).collect();
    (v, ids)
}

/// An empty vault on device A at format 4, for the history stamp rules of a restore into
/// a vault below 5 (one free stamp per replaced value, removal by stamp, entries stamped
/// ahead of their item). They are frozen and still what such a vault does; at 5 a
/// replaced value is recorded at the restore stamp under its id and no entry is ahead of
/// its item (`docs/format-5-design.md` §4 "Restore"; the in-crate `restore5_tests`).
fn vault_a_at_4() -> UnlockedVault {
    let mut v = v4_vault();
    v.set_device_id(dev_a());
    v
}

fn value(v: &UnlockedVault, item: Uuid, field: &str) -> String {
    let item = v.get(item).expect("item");
    let field = item.field(field).expect("field");
    field.value.expose_secret().clone()
}

fn history_values(v: &UnlockedVault, item: Uuid) -> Vec<(String, u64)> {
    let item = v.get(item).expect("item");
    item.history
        .iter()
        .map(|h| (h.value.expose_secret().clone(), h.replaced_at))
        .collect()
}

type Records = Vec<(Uuid, u64, Vec<u8>)>;

/// Every record as `(id, modified_at, canonical plaintext)`: the whole item state.
fn records(v: &UnlockedVault) -> Records {
    let version = v.header().format_version;
    v.items_including_deleted()
        .map(|i| {
            (
                i.id,
                i.modified_at,
                encode_item_plain_for(version, i).to_vec(),
            )
        })
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum State {
    Live,
    Trashed,
    Purged,
}

/// What a user sees of an item: where it is and what it holds. No stamps, no history, no
/// markers (secrets exposed: test-only).
#[derive(Debug, Clone, PartialEq)]
struct Visible {
    state: State,
    title: String,
    favorite: bool,
    tags: Vec<String>,
    icon: Option<(String, String, Option<String>)>,
    fields: Vec<(Uuid, String, String, String, Option<String>)>,
    attachments: Vec<Uuid>,
    extras: Vec<(Value, Value)>,
}

fn visible(i: &Item) -> Visible {
    let state = match (i.is_deleted(), i.is_trashed()) {
        (false, _) => State::Live,
        (true, true) => State::Trashed,
        (true, false) => State::Purged,
    };
    Visible {
        state,
        title: i.title.clone(),
        favorite: i.favorite,
        tags: i.tags.clone(),
        icon: i
            .icon
            .as_ref()
            .map(|x| (x.kind.clone(), x.value.clone(), x.color.clone())),
        fields: i
            .fields
            .iter()
            .map(|f| {
                (
                    f.id,
                    f.name.clone(),
                    f.kind_str().to_owned(),
                    f.value.expose_secret().clone(),
                    f.section.clone(),
                )
            })
            .collect(),
        attachments: i.attachments.iter().map(|a| a.id).collect(),
        extras: i.extras.clone(),
    }
}

fn visible_of(v: &UnlockedVault) -> BTreeMap<Uuid, Visible> {
    v.items_including_deleted()
        .map(|i| (i.id, visible(i)))
        .collect()
}

/// `restored` merged with `older` (a state from before the restore) in both directions
/// shows exactly what `restored` shows.
fn assert_wins_over(restored: &UnlockedVault, older: &UnlockedVault) {
    let expected = visible_of(restored);
    let mut ours = reopen(restored, restored.device_id());
    ours.merge_from(older).unwrap();
    assert_eq!(visible_of(&ours), expected, "restored.merge_from(older)");
    let mut theirs = reopen(older, older.device_id());
    theirs.merge_from(restored).unwrap();
    assert_eq!(visible_of(&theirs), expected, "older.merge_from(restored)");
    for merged in [&mut ours, &mut theirs] {
        assert_editable(merged);
    }
}

/// No item holds an attachment reference beside a removal marker for its own id, and
/// `update` (which refuses that pair) accepts every item.
fn assert_editable(v: &mut UnlockedVault) {
    let ids: Vec<Uuid> = v.items_including_deleted().map(|i| i.id).collect();
    for id in ids {
        let item = v.get(id).unwrap();
        for a in &item.attachments {
            assert!(
                !item.removed_attachments.iter().any(|m| m.id == a.id),
                "item {id} holds reference {} beside its own marker",
                a.id
            );
        }
        v.update(id, 0, |_| {}).expect("update accepts the item");
    }
}

// ---------------------------------------------------------------------------------------
// The owner's scenario
// ---------------------------------------------------------------------------------------

#[test]
fn two_macs_the_restore_wins_over_newer_edits_a_newer_deletion_and_a_new_item() {
    let (mut a, ids) = vault_a(2);
    let (edited, deleted) = (ids[0], ids[1]);
    let backup = reopen(&a, dev_a());
    let mut b = reopen(&a, dev_b());

    // B, an hour after the backup: an edit, a deletion, a new item.
    let t1 = T0 + HOUR;
    b.set_field_named(edited, "password", secret("changed on B"), t1)
        .unwrap();
    b.update(edited, t1 + 1, |i| {
        i.title = "Renamed on B".into();
        i.tags.push("b".into());
        i.favorite = !i.favorite;
    })
    .unwrap();
    b.delete(deleted, t1 + 2).unwrap();
    let created = b.insert(sample_item(9, t1 + 3), t1 + 3);
    // Both Macs are in sync before the restore.
    assert!(a.merge_from(&reopen(&b, dev_a())).unwrap().changed());
    assert!(!b.merge_from(&reopen(&a, dev_b())).unwrap().changed());
    let before = reopen(&a, dev_a());

    let now = T0 + 2 * HOUR;
    let report = a
        .restore_content_from(&backup, RestoreSource::SameKey, now)
        .unwrap();
    assert_eq!(
        report,
        RestoreReport {
            restored: 1,
            revived: 1,
            trashed: 1,
            unchanged: 0,
            stamp: now
        }
    );

    // The backup's content, the new item in the trash with what it held.
    let (shown, old) = (visible_of(&a), visible_of(&backup));
    assert_eq!(shown[&edited], old[&edited]);
    assert_eq!(shown[&deleted], old[&deleted]);
    assert_eq!(shown[&created].state, State::Trashed);
    assert_eq!(shown[&created].fields, visible_of(&b)[&created].fields);
    assert!(a.deleted_items().any(|i| i.id == created));

    // Every stamp the merge reads is the restore stamp.
    for id in [edited, deleted] {
        let item = a.get(id).unwrap();
        assert_eq!(item.modified_at, now);
        assert_eq!(item.device_id, dev_a());
        assert!(item.fields.iter().all(|f| f.modified_at == now));
        for stamp in [
            item.title_modified_at,
            item.favorite_modified_at,
            item.tags_modified_at,
            item.icon_modified_at,
        ] {
            assert_eq!(stamp, Some(now));
        }
    }
    let trashed = a.get(created).unwrap();
    assert_eq!((trashed.deleted_at, trashed.modified_at), (Some(now), now));

    // A merging B's file, or its own pre-restore file: nothing moves at all.
    let mut again = reopen(&a, dev_a());
    assert!(!again.merge_from(&b).unwrap().changed());
    assert!(!again.merge_from(&before).unwrap().changed());
    assert!(!again.merge_from(&backup).unwrap().changed());
    assert_eq!(records(&again), records(&a));

    // B merging A's restored file: takes every record as it is.
    assert!(b.merge_from(&reopen(&a, dev_b())).unwrap().changed());
    assert_eq!(visible_of(&b), shown);
    assert_eq!(records(&b), records(&a));
    assert!(!b.merge_from(&reopen(&a, dev_b())).unwrap().changed());
}

#[test]
fn changes_the_restoring_mac_had_not_merged_lose_when_stamped_before_the_restore() {
    let (mut a, ids) = vault_a(2);
    let backup = reopen(&a, dev_a());
    let mut b = reopen(&a, dev_b());
    let t1 = T0 + HOUR;
    b.set_field_named(ids[0], "password", secret("changed on B"), t1)
        .unwrap();
    b.delete(ids[1], t1).unwrap();

    // A never merged B's changes and restores an hour after them.
    let report = a
        .restore_content_from(&backup, RestoreSource::SameKey, t1 + HOUR)
        .unwrap();
    assert_eq!(report.unchanged, 2);
    assert_eq!(visible_of(&a), visible_of(&backup));
    assert_wins_over(&a, &b);
    // B's value is kept as history on both (03 §5: nothing is lost).
    a.merge_from(&b).unwrap();
    assert!(
        history_values(&a, ids[0])
            .iter()
            .any(|(v, _)| v == "changed on B")
    );
}

/// The limit the format leaves: nothing marks "everything before the restore is gone", so
/// an item this device has never seen cannot be put in the trash by it.
#[test]
fn an_item_the_restoring_mac_never_saw_arrives_live() {
    let (mut a, _) = vault_a(1);
    let backup = reopen(&a, dev_a());
    let mut b = reopen(&a, dev_b());
    let unseen = b.insert(sample_item(5, T0 + 1), T0 + 1);

    a.restore_content_from(&backup, RestoreSource::SameKey, T0 + HOUR)
        .unwrap();
    assert!(a.get(unseen).is_none());
    a.merge_from(&b).unwrap();
    assert!(!a.get(unseen).unwrap().is_deleted());
}

// ---------------------------------------------------------------------------------------
// Fields
// ---------------------------------------------------------------------------------------

#[test]
fn a_field_added_after_the_backup_is_removed_on_every_device() {
    let (mut a, ids) = vault_a(1);
    let id = ids[0];
    let backup = reopen(&a, dev_a());
    let mut b = reopen(&a, dev_b());
    let added = Field::new("recovery code", FieldKind::Password, secret("r-1"), T0 + 10);
    let added_id = added.id;
    a.update(id, T0 + 10, |i| i.fields.push(added)).unwrap();
    b.merge_from(&reopen(&a, dev_b())).unwrap();
    let before = reopen(&a, dev_a());
    assert!(b.get(id).unwrap().field_by_id(added_id).is_some());

    let now = T0 + HOUR;
    let report = a
        .restore_content_from(&backup, RestoreSource::SameKey, now)
        .unwrap();
    assert_eq!((report.restored, report.unchanged), (1, 0));
    let item = a.get(id).unwrap();
    assert!(item.field_by_id(added_id).is_none());
    assert_eq!(item.removed_fields.len(), 1);
    assert_eq!(
        (item.removed_fields[0].id, item.removed_fields[0].removed_at),
        (added_id, now)
    );
    assert_eq!(visible_of(&a), visible_of(&backup));

    assert_wins_over(&a, &before);
    assert_wins_over(&a, &b);
    b.merge_from(&reopen(&a, dev_b())).unwrap();
    assert!(b.get(id).unwrap().field_by_id(added_id).is_none());
}

/// Past 64 markers on one item the merge cap applies as it always does (03 §5): the
/// restore itself writes every marker, never fails for their number, and the restored
/// content is the backup's before and after the cap.
#[test]
fn past_64_field_markers_the_restore_succeeds_and_the_merge_cap_loses_nothing() {
    let (mut a, ids) = vault_a(1);
    let id = ids[0];
    let backup = reopen(&a, dev_a());
    a.update(id, T0 + 10, |i| {
        for k in 0..70 {
            let field = Field::new(format!("extra {k}"), FieldKind::Text, secret("v"), T0 + 10);
            i.fields.push(field);
        }
    })
    .unwrap();
    let mut b = reopen(&a, dev_b());
    let before = reopen(&a, dev_a());

    a.restore_content_from(&backup, RestoreSource::SameKey, T0 + HOUR)
        .unwrap();
    assert_eq!(a.get(id).unwrap().removed_fields.len(), 70);
    assert_eq!(visible_of(&a), visible_of(&backup));
    assert_wins_over(&a, &before);

    // The two devices exchange files until nothing moves. The cap drops six markers once
    // neither side holds their fields; the item is the backup's at every step.
    for _ in 0..3 {
        b.merge_from(&reopen(&a, dev_b())).unwrap();
        assert_eq!(visible_of(&b), visible_of(&backup));
        a.merge_from(&reopen(&b, dev_a())).unwrap();
        assert_eq!(visible_of(&a), visible_of(&backup));
    }
    assert!(!a.merge_from(&reopen(&b, dev_a())).unwrap().changed());
    for v in [&a, &b] {
        assert_eq!(v.get(id).unwrap().removed_fields.len(), FIELD_TOMBSTONE_CAP);
        assert_eq!(
            v.get(id).unwrap().fields.len(),
            backup.get(id).unwrap().fields.len()
        );
    }
}

#[test]
fn a_field_removed_after_the_backup_comes_back() {
    let (mut a, ids) = vault_a(1);
    let id = ids[0];
    let backup = reopen(&a, dev_a());
    let url = a.get(id).unwrap().field("url").unwrap().id;
    a.remove_field(id, url, T0 + 10).unwrap();
    let mut b = reopen(&a, dev_b());
    let before = reopen(&a, dev_a());
    assert_eq!(before.get(id).unwrap().removed_fields.len(), 1);

    a.restore_content_from(&backup, RestoreSource::SameKey, T0 + HOUR)
        .unwrap();
    let item = a.get(id).unwrap();
    assert_eq!(item.field_by_id(url).unwrap().modified_at, T0 + HOUR);
    assert!(item.removed_fields.is_empty());
    // Same order as in the backup.
    assert_eq!(visible_of(&a), visible_of(&backup));

    assert_wins_over(&a, &before);
    b.merge_from(&reopen(&a, dev_b())).unwrap();
    assert!(b.get(id).unwrap().field_by_id(url).is_some());
    assert!(b.get(id).unwrap().removed_fields.is_empty());
}

#[test]
fn a_field_removed_before_the_backup_stays_removed_against_a_stale_copy() {
    let (mut a, ids) = vault_a(1);
    let id = ids[0];
    // A stale device still holds the field, edited after the removal below.
    let mut stale = reopen(&a, dev_b());
    let url = a.get(id).unwrap().field("url").unwrap().id;
    a.remove_field(id, url, T0 + 10).unwrap();
    stale
        .set_field(id, url, secret("https://later.example"), T0 + 20)
        .unwrap();
    let backup = reopen(&a, dev_a());

    a.restore_content_from(&backup, RestoreSource::SameKey, T0 + HOUR)
        .unwrap();
    // The marker moved to the restore stamp, past the stale edit.
    assert_eq!(a.get(id).unwrap().removed_fields[0].removed_at, T0 + HOUR);
    assert_wins_over(&a, &stale);

    // The same when only the backup still knows the marker: the item was purged since.
    let mut purged = reopen(&backup, dev_a());
    purged.delete(id, T0 + 30).unwrap();
    purged.delete_permanently(id, T0 + 40).unwrap();
    assert!(purged.get(id).unwrap().removed_fields.is_empty());
    purged
        .restore_content_from(&backup, RestoreSource::SameKey, T0 + HOUR)
        .unwrap();
    assert_eq!(
        purged.get(id).unwrap().removed_fields[0].removed_at,
        T0 + HOUR
    );
    assert_wins_over(&purged, &stale);
}

#[test]
fn a_field_added_and_removed_after_the_backup_stays_removed_against_a_stale_copy() {
    let (mut a, ids) = vault_a(1);
    let id = ids[0];
    let backup = reopen(&a, dev_a());
    let added = Field::new("temporary", FieldKind::Text, secret("v1"), T0 + 10);
    let added_id = added.id;
    a.update(id, T0 + 10, |i| i.fields.push(added)).unwrap();
    // A stale device holds the field and edits it after the removal below. Only the
    // current vault's marker knows the id: the backup never saw the field.
    let mut stale = reopen(&a, dev_b());
    a.remove_field(id, added_id, T0 + 20).unwrap();
    stale
        .set_field(id, added_id, secret("v2, later"), T0 + 30)
        .unwrap();
    assert!(
        backup.get(id).unwrap().removed_fields.is_empty()
            && backup.get(id).unwrap().field_by_id(added_id).is_none()
    );

    a.restore_content_from(&backup, RestoreSource::SameKey, T0 + HOUR)
        .unwrap();
    let markers = &a.get(id).unwrap().removed_fields;
    assert_eq!(
        (markers.len(), markers[0].id, markers[0].removed_at),
        (1, added_id, T0 + HOUR)
    );
    assert_wins_over(&a, &stale);
}

#[test]
fn restored_and_trashed_items_carry_the_restoring_device_and_the_earliest_created_at() {
    // B wrote both items; A only merged them.
    let mut b = new_vault();
    b.set_device_id(dev_b());
    let kept = b.insert(sample_item(1, T0), T0);
    let mut a = reopen(&b, dev_a());
    let backup = reopen(&a, dev_a());
    assert_eq!(backup.get(kept).unwrap().device_id, dev_b());
    let created = b.insert(sample_item(2, T0 + 10), T0 + 10);
    // After the backup an earlier creation time became known (a merge keeps the minimum).
    b.update(kept, T0 + 20, |i| i.created_at = Some(T0 - 5))
        .unwrap();
    a.merge_from(&reopen(&b, dev_a())).unwrap();
    assert_eq!(a.get(kept).unwrap().created_at, Some(T0 - 5));
    assert_eq!(a.get(created).unwrap().device_id, dev_b());
    let before = reopen(&a, dev_a());

    a.restore_content_from(&backup, RestoreSource::SameKey, T0 + HOUR)
        .unwrap();
    assert_eq!(a.get(kept).unwrap().device_id, dev_a());
    assert_eq!(a.get(created).unwrap().device_id, dev_a());
    assert_eq!(a.get(kept).unwrap().created_at, Some(T0 - 5));
    // So the pre-restore file has nothing left to carry in.
    assert!(!a.merge_from(&before).unwrap().changed());
}

// ---------------------------------------------------------------------------------------
// Items: deleted, purged, created after the backup; the backup's own trash
// ---------------------------------------------------------------------------------------

#[test]
fn an_item_deleted_after_the_backup_comes_back() {
    let (mut a, ids) = vault_a(2);
    let id = ids[0];
    let backup = reopen(&a, dev_a());
    a.delete(id, T0 + 10).unwrap();
    let mut b = reopen(&a, dev_b());
    let before = reopen(&a, dev_a());

    let report = a
        .restore_content_from(&backup, RestoreSource::SameKey, T0 + HOUR)
        .unwrap();
    assert_eq!((report.revived, report.unchanged), (1, 1));
    assert!(!a.get(id).unwrap().is_deleted());
    assert_eq!(visible_of(&a), visible_of(&backup));
    assert_wins_over(&a, &before);
    b.merge_from(&reopen(&a, dev_b())).unwrap();
    assert!(!b.get(id).unwrap().is_deleted());
}

#[test]
fn an_item_purged_after_the_backup_comes_back() {
    let (mut a, ids) = vault_a(1);
    let id = ids[0];
    let backup = reopen(&a, dev_a());
    a.delete(id, T0 + 10).unwrap();
    a.delete_permanently(id, T0 + 20).unwrap();
    let before = reopen(&a, dev_a());
    assert!(!before.get(id).unwrap().has_content());

    let report = a
        .restore_content_from(&backup, RestoreSource::SameKey, T0 + HOUR)
        .unwrap();
    assert_eq!(report.revived, 1);
    assert_eq!(visible_of(&a), visible_of(&backup));
    assert_wins_over(&a, &before);
}

#[test]
fn an_item_created_after_the_backup_moves_to_the_trash_and_can_be_recovered() {
    let (mut a, _) = vault_a(1);
    let backup = reopen(&a, dev_a());
    let created = a.insert(sample_item(3, T0 + 10), T0 + 10);
    let b = reopen(&a, dev_b());
    let shown_before = visible(a.get(created).unwrap());

    let now = T0 + HOUR;
    let report = a
        .restore_content_from(&backup, RestoreSource::SameKey, now)
        .unwrap();
    assert_eq!((report.trashed, report.unchanged), (1, 1));
    // Exactly what `delete` at the restore stamp leaves.
    let mut by_hand = reopen(&b, dev_a());
    by_hand.delete(created, now).unwrap();
    let payload = |v: &UnlockedVault| {
        encode_item_plain_for(v.header().format_version, v.get(created).unwrap()).to_vec()
    };
    assert_eq!(payload(&a), payload(&by_hand));
    assert!(a.get(created).unwrap().is_trashed());
    assert_wins_over(&a, &b);

    // Out of the trash again, content untouched; the recovery outlives the old states too.
    a.recover(created, now + 1).unwrap();
    assert_eq!(visible(a.get(created).unwrap()), shown_before);
    assert_wins_over(&a, &b);
}

#[test]
fn an_item_in_the_backups_trash_ends_in_the_trash_with_the_backups_content() {
    let (mut a, ids) = vault_a(1);
    let id = ids[0];
    a.delete(id, T0 + 10).unwrap();
    let backup = reopen(&a, dev_a());
    // Recovered and edited after the backup.
    a.recover(id, T0 + 20).unwrap();
    a.set_field_named(id, "username", secret("someone else"), T0 + 30)
        .unwrap();
    let before = reopen(&a, dev_a());

    let now = T0 + HOUR;
    let report = a
        .restore_content_from(&backup, RestoreSource::SameKey, now)
        .unwrap();
    assert_eq!(report.trashed, 1);
    let item = a.get(id).unwrap();
    assert!(item.is_trashed());
    assert_eq!((item.deleted_at, item.modified_at), (Some(now), now));
    assert_eq!(visible(item), visible(backup.get(id).unwrap()));
    assert_wins_over(&a, &before);

    // Purged after the backup instead: back into the trash (03 §4, snapshots are not scrubbed).
    let mut purged = reopen(&backup, dev_a());
    purged.delete_permanently(id, T0 + 40).unwrap();
    let before = reopen(&purged, dev_a());
    purged
        .restore_content_from(&backup, RestoreSource::SameKey, now)
        .unwrap();
    assert!(purged.get(id).unwrap().is_trashed());
    assert_eq!(value(&purged, id, "username"), "user0@example.com");
    assert_wins_over(&purged, &before);
}

#[test]
fn an_item_purged_in_the_backup_and_live_now_moves_to_the_trash_with_its_current_content() {
    let (mut a, ids) = vault_a(1);
    let id = ids[0];
    let live = reopen(&a, dev_b());
    a.delete(id, T0 + 10).unwrap();
    a.delete_permanently(id, T0 + 20).unwrap();
    let backup = reopen(&a, dev_a());
    // The other Mac's edit after the delete resurrected it (03 §5).
    let mut b = live;
    b.set_field_named(id, "username", secret("still here"), T0 + 30)
        .unwrap();
    a.merge_from(&b).unwrap();
    assert!(!a.get(id).unwrap().is_deleted());
    let before = reopen(&a, dev_a());

    let report = a
        .restore_content_from(&backup, RestoreSource::SameKey, T0 + HOUR)
        .unwrap();
    assert_eq!(report.trashed, 1);
    let item = a.get(id).unwrap();
    assert!(item.is_trashed() && item.has_content());
    assert_eq!(value(&a, id, "username"), "still here");
    assert_wins_over(&a, &before);
}

#[test]
fn purged_shells_are_left_as_they_are() {
    let (mut a, ids) = vault_a(2);
    let (shell, other) = (ids[0], ids[1]);
    a.delete(shell, T0 + 10).unwrap();
    a.delete_permanently(shell, T0 + 20).unwrap();
    let backup = reopen(&a, dev_a());
    // Trashed in the backup's future, purged shell on both sides.
    let before = records(&a);
    let report = a
        .restore_content_from(&backup, RestoreSource::SameKey, T0 + HOUR)
        .unwrap();
    assert_eq!(
        report,
        RestoreReport {
            unchanged: 1,
            stamp: T0 + HOUR,
            ..RestoreReport::default()
        }
    );
    let shell_before = before.iter().find(|r| r.0 == shell).unwrap();
    assert_eq!(
        records(&a).iter().find(|r| r.0 == shell).unwrap(),
        shell_before
    );
    assert_eq!(a.get(other).unwrap().modified_at, T0 + HOUR);

    // A shell only the backup holds is copied as it is.
    let mut fresh = reopen(&backup, dev_a());
    fresh.purge_tombstones_older_than(u64::MAX);
    assert!(fresh.get(shell).is_none());
    fresh
        .restore_content_from(&backup, RestoreSource::SameKey, T0 + HOUR)
        .unwrap();
    assert_eq!(
        records(&fresh).iter().find(|r| r.0 == shell).unwrap(),
        shell_before
    );
}

#[test]
fn an_item_already_in_the_trash_and_not_in_the_backup_is_deleted_again_at_the_restore() {
    let (mut a, _) = vault_a(1);
    let backup = reopen(&a, dev_a());
    let created = a.insert(sample_item(3, T0 + 10), T0 + 10);
    // A peer edits it after our delete; we have not merged that yet.
    let mut b = reopen(&a, dev_b());
    a.delete(created, T0 + 20).unwrap();
    b.set_field_named(created, "username", secret("edited later"), T0 + 30)
        .unwrap();

    let now = T0 + HOUR;
    let report = a
        .restore_content_from(&backup, RestoreSource::SameKey, now)
        .unwrap();
    assert_eq!(report.trashed, 0, "it was not live");
    assert_eq!(a.get(created).unwrap().deleted_at, Some(now));
    assert_wins_over(&a, &b);
}

/// Stated on `restore_content_from` ("The trash after a restore"): every tombstone the
/// restore leaves in the trash is deleted at the restore stamp, so the retention window
/// restarts, and it is newer than a permanent delete a peer made before the restore.
#[test]
fn a_restore_restarts_the_trash_window_and_beats_a_peers_unseen_permanent_delete() {
    let (mut a, ids) = vault_a(2);
    let in_backup_trash = ids[0];
    a.delete(in_backup_trash, T0 + 10).unwrap();
    let backup = reopen(&a, dev_a());
    let created_after = a.insert(sample_item(5, T0 + 20), T0 + 20);
    a.delete(created_after, T0 + 30).unwrap();
    // The peer empties its trash; this device has not merged that yet.
    let mut b = reopen(&a, dev_b());
    for id in [in_backup_trash, created_after] {
        b.delete_permanently(id, T0 + 40).unwrap();
        assert!(!b.get(id).unwrap().has_content());
    }

    let now = T0 + HOUR;
    a.restore_content_from(&backup, RestoreSource::SameKey, now)
        .unwrap();
    for id in [in_backup_trash, created_after] {
        let item = a.get(id).unwrap();
        assert!(item.is_trashed());
        assert_eq!(item.deleted_at, Some(now));
    }
    // A sweep that would have expired both at their old dates finds nothing.
    assert_eq!(reopen(&a, dev_a()).expire_deleted(T0 + 100, now + 1), 0);

    // The content is back in the peer's trash.
    assert_wins_over(&a, &b);
    b.merge_from(&reopen(&a, dev_b())).unwrap();
    for id in [in_backup_trash, created_after] {
        let item = b.get(id).unwrap();
        assert!(item.is_trashed() && item.has_content());
    }
}

// ---------------------------------------------------------------------------------------
// History
// ---------------------------------------------------------------------------------------

#[test]
fn password_history_keeps_the_replaced_values_and_loses_nothing() {
    let mut a = vault_a_at_4();
    let mut item = sample_item(1, T0);
    item.fields
        .push(Field::new("pin", FieldKind::Pin, secret("1111"), T0));
    let id = a.insert(item, T0);
    a.set_field_named(id, "password", secret("second"), T0 + 1)
        .unwrap();
    let backup = reopen(&a, dev_a());

    a.set_field_named(id, "password", secret("third"), T0 + 10)
        .unwrap();
    a.set_field_named(id, "password", secret("fourth"), T0 + 20)
        .unwrap();
    a.set_field_named(id, "pin", secret("2222"), T0 + 30)
        .unwrap();
    a.set_field_named(id, "username", secret("renamed"), T0 + 40)
        .unwrap();
    let before = reopen(&a, dev_a());
    let (pw, pin) = {
        let item = a.get(id).unwrap();
        (
            item.field("password").unwrap().id,
            item.field("pin").unwrap().id,
        )
    };

    let now = T0 + HOUR;
    let report = a
        .restore_content_from(&backup, RestoreSource::SameKey, now)
        .unwrap();
    assert_eq!(report.stamp, now + 1, "the second replaced value's stamp");
    assert_eq!(value(&a, id, "password"), "second");
    assert_eq!(value(&a, id, "pin"), "1111");
    assert_eq!(value(&a, id, "username"), "user1@example.com");
    // Newest first: the two replaced values, one stamp each in field order (the
    // `set_field` rule), then everything either side held. The text field left nothing.
    assert_eq!(
        history_values(&a, id),
        vec![
            ("2222".to_owned(), now + 1),
            ("fourth".to_owned(), now),
            ("1111".to_owned(), T0 + 30),
            ("third".to_owned(), T0 + 20),
            ("second".to_owned(), T0 + 10),
            ("p\u{e4}ss-1-hunter2".to_owned(), T0 + 1),
        ]
    );
    let item = a.get(id).unwrap();
    assert_eq!(item.history[0].field_id, Some(pin));
    assert_eq!(item.history[1].field_id, Some(pw));
    // The fields themselves carry the restore stamp.
    assert!(item.fields.iter().all(|f| f.modified_at == now));

    // Merging the pre-restore state adds nothing: the replaced values are already there.
    let mut again = reopen(&a, dev_a());
    assert!(!again.merge_from(&before).unwrap().changed());
    assert_eq!(history_values(&again, id), history_values(&a, id));
}

#[test]
fn a_history_entry_deleted_on_either_side_stays_deleted() {
    let mut a = vault_a_at_4();
    let id = a.insert(sample_item(0, T0), T0);
    a.set_field_named(id, "password", secret("second"), T0 + 1)
        .unwrap();
    a.set_field_named(id, "password", secret("third"), T0 + 2)
        .unwrap();
    let backup = reopen(&a, dev_a());
    a.remove_history_entry(id, T0 + 1, T0 + 10).unwrap();

    a.restore_content_from(&backup, RestoreSource::SameKey, T0 + HOUR)
        .unwrap();
    assert_eq!(a.get(id).unwrap().removed_history, vec![T0 + 1]);
    assert!(history_values(&a, id).iter().all(|(_, at)| *at != T0 + 1));
    assert!(history_values(&a, id).iter().any(|(v, _)| v == "second"));
}

// ---------------------------------------------------------------------------------------
// Header and key stay current
// ---------------------------------------------------------------------------------------

fn new_pw() -> vault_core::SecretString {
    secret("an entirely different passphrase")
}

/// After `change` (made after the backup was taken), a restore leaves the header, the key
/// and every slot as `change` left them; the saved file opens with the new password only
/// and shows the backup's items.
fn restore_keeps_header_and_key(change: impl FnOnce(&mut UnlockedVault), key_replaced: bool) {
    let (mut a, ids) = vault_a(2);
    let backup = reopen(&a, dev_a());
    a.set_field_named(ids[0], "password", secret("after the backup"), T0 + 5)
        .unwrap();
    change(&mut a);
    let header = a.header().clone();
    let (tag, epoch) = (a.local_state_tag(), a.key_epoch());
    assert_ne!(header.slots, backup.header().slots);
    assert_eq!(tag != backup.local_state_tag(), key_replaced);
    assert_eq!(epoch != backup.key_epoch(), key_replaced);

    let source = if key_replaced {
        // Not without the caller's word for it.
        let before = records(&a);
        let err = a
            .restore_content_from(&backup, RestoreSource::SameKey, T0 + HOUR)
            .unwrap_err();
        assert_eq!(err, VaultError::RestoreRefused(RestoreRefusal::OtherKey));
        assert_eq!(records(&a), before);
        assert_eq!(a.header(), &header);
        RestoreSource::OtherKey
    } else {
        RestoreSource::SameKey
    };
    a.restore_content_from(&backup, source, T0 + HOUR).unwrap();
    assert_eq!(a.header(), &header, "header untouched");
    assert_eq!(a.local_state_tag(), tag, "vault key untouched");
    assert_eq!(a.key_epoch(), epoch);

    let bytes = a.serialize();
    let locked = LockedVault::parse(&bytes).unwrap();
    assert_eq!(
        locked.header(),
        &header,
        "the file carries the current header"
    );
    assert!(matches!(
        locked.unlock(&pw()),
        Err(VaultError::WrongPassword)
    ));
    let opened = locked.unlock(&new_pw()).expect("the new password opens it");
    assert_eq!(opened.local_state_tag(), tag);
    assert_eq!(visible_of(&opened), visible_of(&backup));
    assert_eq!(value(&opened, ids[0], "password"), "p\u{e4}ss-0-hunter2");
}

#[test]
fn a_backup_from_before_a_password_change_does_not_bring_the_old_password_back() {
    restore_keeps_header_and_key(
        |v| {
            v.change_password(&pw(), &new_pw(), KdfParams::for_tests(), T0 + 10)
                .unwrap();
        },
        false,
    );
}

#[test]
fn a_backup_from_before_a_key_replacement_does_not_bring_the_old_key_back() {
    restore_keeps_header_and_key(
        |v| {
            v.change_password_and_rotate(&pw(), &new_pw(), KdfParams::for_tests(), T0 + 10)
                .unwrap();
        },
        true,
    );
}

#[test]
fn a_backup_from_an_older_format_version_leaves_the_current_version() {
    // Current: version 4 after the upgrade; backup: the version 3 file it came from.
    let backup = v3_vault();
    let mut a = v3_vault();
    a.upgrade_format(&pw(), T0).unwrap();
    assert_eq!(a.header().format_version, vault_core::FORMAT_VERSION);
    let id = a.items().next().unwrap().id;
    a.update(id, T0 + 1, |i| i.title = "after the upgrade".into())
        .unwrap();
    let header = a.header().clone();

    a.restore_content_from(&backup, RestoreSource::SameKey, T0 + HOUR)
        .unwrap();
    assert_eq!(a.header(), &header);
    let opened = unlock(&a.serialize()).unwrap();
    assert_eq!(opened.header().format_version, vault_core::FORMAT_VERSION);
    assert_eq!(visible_of(&opened), visible_of(&backup));
}

#[test]
fn vaults_of_every_older_version_restore_and_reopen_at_their_own_version() {
    let fixtures: [(&[u8], u16); 3] = [
        (include_bytes!("fixtures/v1-basic.vault"), 1),
        (include_bytes!("fixtures/v2-basic.vault"), 2),
        (include_bytes!("fixtures/v3-basic.vault"), 3),
    ];
    // Past every stamp the fixtures carry.
    let later = 4_000_000_000_000;
    for (bytes, version) in fixtures {
        let backup = unlock(bytes).unwrap();
        let mut a = unlock(bytes).unwrap();
        a.set_device_id(dev_a());
        assert_eq!(a.header().format_version, version);
        let ids: Vec<Uuid> = a.items().map(|i| i.id).collect();
        a.update(ids[0], later, |i| {
            i.title = "changed after the backup".into();
            i.fields
                .push(Field::new("added", FieldKind::Text, secret("x"), later));
            if let Some(first) = i.fields.first_mut() {
                first.value = secret("changed after the backup");
            }
        })
        .unwrap();
        a.delete(ids[1], later + 1).unwrap();
        a.insert(sample_item(4, later + 2), later + 2);
        let before = reopen(&a, dev_a());

        let report = a
            .restore_content_from(&backup, RestoreSource::SameKey, later + HOUR)
            .unwrap();
        assert_eq!(
            (report.restored, report.revived, report.trashed),
            (1, 1, 1),
            "version {version}"
        );
        let opened = reopen(&a, dev_a());
        assert_eq!(opened.header().format_version, version);
        let mut shown = visible_of(&opened);
        shown.retain(|_, v| v.state == State::Live);
        let mut old = visible_of(&backup);
        old.retain(|_, v| v.state == State::Live);
        assert_eq!(shown, old, "version {version}");
        assert_wins_over(&opened, &before);
    }
}

// ---------------------------------------------------------------------------------------
// Attachments
// ---------------------------------------------------------------------------------------

fn same_ref(a: &AttachmentRef, b: &AttachmentRef) -> bool {
    a.id == b.id
        && a.name == b.name
        && a.size == b.size
        && a.key.as_ref() == b.key.as_ref()
        && a.chunk_nonces == b.chunk_nonces
        && a.added_at == b.added_at
        && a.extras == b.extras
}

/// A vault on A with one item holding one attachment reference.
fn vault_with_attachment() -> (UnlockedVault, Uuid, Uuid) {
    let (mut a, ids) = vault_a(1);
    let r = new_ref("scan.pdf", 3, T0 + 1).unwrap();
    let att = r.id;
    a.add_attachment_ref(ids[0], r, T0 + 1).unwrap();
    (a, ids[0], att)
}

#[test]
fn a_reference_the_current_vault_still_holds_is_the_current_one() {
    let (mut a, id, att) = vault_with_attachment();
    let backup = reopen(&a, dev_a());
    // The same id under other key material, as after a re-seal in place.
    a.update(id, T0 + 10, |i| {
        i.attachments[0].key = zeroize::Zeroizing::new([7u8; 32]);
        i.attachments[0].name = "renamed.pdf".into();
    })
    .unwrap();
    let current = a.get(id).unwrap().attachment(att).unwrap().clone();
    assert!(!same_ref(
        &current,
        backup.get(id).unwrap().attachment(att).unwrap()
    ));

    a.restore_content_from(&backup, RestoreSource::SameKey, T0 + HOUR)
        .unwrap();
    let item = a.get(id).unwrap();
    assert!(same_ref(item.attachment(att).unwrap(), &current));
    assert!(item.removed_attachments.is_empty());
    // Also when the current holder is in the trash.
    let mut trashed = reopen(&backup, dev_a());
    trashed
        .update(id, T0 + 10, |i| {
            i.attachments[0].name = "renamed.pdf".into()
        })
        .unwrap();
    trashed.delete(id, T0 + 20).unwrap();
    trashed
        .restore_content_from(&backup, RestoreSource::SameKey, T0 + HOUR)
        .unwrap();
    let item = trashed.get(id).unwrap();
    assert!(!item.is_deleted());
    assert_eq!(item.attachment(att).unwrap().name, "renamed.pdf");
}

#[test]
fn a_reference_only_the_backup_holds_is_kept_as_it_is() {
    let (mut a, id, att) = vault_with_attachment();
    let backup = reopen(&a, dev_a());
    a.delete(id, T0 + 10).unwrap();
    a.delete_permanently(id, T0 + 20).unwrap();
    assert_eq!(a.attachment_ids().count(), 0);
    let before = reopen(&a, dev_a());

    a.restore_content_from(&backup, RestoreSource::SameKey, T0 + HOUR)
        .unwrap();
    let item = a.get(id).unwrap();
    assert!(same_ref(
        item.attachment(att).unwrap(),
        backup.get(id).unwrap().attachment(att).unwrap()
    ));
    assert_eq!(a.attachment_ids().collect::<Vec<_>>(), vec![att]);
    assert_wins_over(&a, &before);
}

#[test]
fn an_attachment_added_after_the_backup_is_removed_on_every_device() {
    let (mut a, id, att) = vault_with_attachment();
    let backup = reopen(&a, dev_a());
    let later = new_ref("later.txt", 3, T0 + 10).unwrap();
    let later_id = later.id;
    a.add_attachment_ref(id, later, T0 + 10).unwrap();
    let mut b = reopen(&a, dev_b());
    let before = reopen(&a, dev_a());

    let now = T0 + HOUR;
    let report = a
        .restore_content_from(&backup, RestoreSource::SameKey, now)
        .unwrap();
    assert_eq!(report.restored, 1);
    let item = a.get(id).unwrap();
    assert_eq!(visible(item).attachments, vec![att]);
    assert_eq!(item.removed_attachments.len(), 1);
    assert_eq!(
        (
            item.removed_attachments[0].id,
            item.removed_attachments[0].removed_at
        ),
        (later_id, now)
    );
    assert_eq!(a.attachment_ids().collect::<Vec<_>>(), vec![att]);
    assert_wins_over(&a, &before);
    b.merge_from(&reopen(&a, dev_b())).unwrap();
    assert_eq!(visible(b.get(id).unwrap()).attachments, vec![att]);
}

/// The limit the format leaves (03 §5): a removal marker beats its reference whenever
/// `removed_at >= added_at`, the merge keeps the marker beside a reference that survives
/// it, and `update` refuses an item that holds both. A removal cannot be undone under the
/// same id, so the restore leaves the attachment removed and the item editable.
#[test]
fn an_attachment_removed_after_the_backup_stays_removed() {
    let (mut a, id, att) = vault_with_attachment();
    let backup = reopen(&a, dev_a());
    a.remove_attachment_ref(id, att, T0 + 10).unwrap();
    let before = reopen(&a, dev_a());
    let marker = before.get(id).unwrap().removed_attachments.clone();

    let report = a
        .restore_content_from(&backup, RestoreSource::SameKey, T0 + HOUR)
        .unwrap();
    assert_eq!(report.unchanged, 1);
    let item = a.get(id).unwrap();
    assert!(item.attachments.is_empty());
    assert_eq!(item.removed_attachments, marker);
    assert_wins_over(&a, &before);
    // Still an item every mutation accepts, here and after a merge with the old state.
    a.merge_from(&before).unwrap();
    a.update(id, T0 + 2 * HOUR, |i| i.title = "edited".into())
        .unwrap();
}

/// The other side of the same limit: a reference keeps its `added_at`, so a removal made
/// on a device whose marker this one has not merged yet still removes it afterwards. The
/// merged item never holds a reference beside its own marker, so it stays editable.
#[test]
fn an_attachment_removal_the_restoring_mac_never_saw_still_removes_it() {
    let (mut a, id, att) = vault_with_attachment();
    let backup = reopen(&a, dev_a());
    let mut b = reopen(&a, dev_b());
    b.remove_attachment_ref(id, att, T0 + 10).unwrap();

    a.restore_content_from(&backup, RestoreSource::SameKey, T0 + HOUR)
        .unwrap();
    assert!(a.get(id).unwrap().attachment(att).is_some());
    a.merge_from(&b).unwrap();
    let item = a.get(id).unwrap();
    assert!(item.attachment(att).is_none());
    assert_eq!(item.removed_attachments.len(), 1);
    // Everything else is still the backup's.
    assert_eq!(
        visible(item).fields,
        visible(backup.get(id).unwrap()).fields
    );
    a.update(id, T0 + 2 * HOUR, |i| i.title = "edited".into())
        .unwrap();
}

/// What vault-sync's re-seal builds for `old` (03 §1.2): fresh id, key and nonces; name,
/// size, `added_at` and unknown keys carried over.
fn resealed(old: &AttachmentRef, now: u64) -> AttachmentRef {
    let mut fresh = new_ref(&old.name, old.size, now).unwrap();
    fresh.added_at = old.added_at;
    fresh.extras = old.extras.clone();
    fresh
}

/// Replace the vault key and re-seal every attachment, as vault-sync does: every reference
/// gets a new id and the old id a removal marker. Returns `(item, old id, new id)`.
fn replace_key(v: &mut UnlockedVault, now: u64) -> Vec<(Uuid, Uuid, Uuid)> {
    let swaps: Vec<(Uuid, Uuid, AttachmentRef)> = v
        .attachment_refs()
        .map(|(item, old)| (item, old.id, resealed(old, now)))
        .collect();
    let ids = swaps
        .iter()
        .map(|(i, old, new)| (*i, *old, new.id))
        .collect();
    v.replace_attachment_refs_and_rotate(&swaps, &pw(), None, None, now)
        .unwrap();
    ids
}

fn ref_ids(v: &UnlockedVault, item: Uuid) -> Vec<Uuid> {
    let mut ids = visible(v.get(item).unwrap()).attachments;
    ids.sort();
    ids
}

fn marker_ids(v: &UnlockedVault, item: Uuid) -> Vec<Uuid> {
    let item = v.get(item).unwrap();
    let mut ids: Vec<Uuid> = item.removed_attachments.iter().map(|m| m.id).collect();
    ids.sort();
    ids
}

fn sorted(mut ids: Vec<Uuid>) -> Vec<Uuid> {
    ids.sort();
    ids
}

/// A key replacement re-seals every blob under a NEW id (03 §1.2) and marks the old one,
/// so no reference of an older backup can return under its own id. The same files sit on
/// the item under their new ids: the restore keeps those.
#[test]
fn after_a_key_replacement_a_restored_item_keeps_its_attachments_under_the_current_ids() {
    use std::io::Cursor;
    use vault_core::attachment::{open, seal};

    let (mut a, ids) = vault_a(2);
    let (first, second) = (ids[0], ids[1]);
    let files: [(Uuid, &str, &[u8]); 3] = [
        (first, "scan.pdf", b"scan"),
        (first, "id.png", b"picture"),
        (second, "notes.txt", b"n"),
    ];
    for (k, (item, name, plain)) in files.iter().enumerate() {
        let at = T0 + 1 + k as u64;
        let r = new_ref(name, plain.len() as u64, at).unwrap();
        a.add_attachment_ref(*item, r, at).unwrap();
    }
    let backup = reopen(&a, dev_a());
    let old_peer = reopen(&a, dev_b());

    // The key replacement: every blob sealed again under a fresh reference.
    let swapped = replace_key(&mut a, T0 + 100);
    let mut blobs: BTreeMap<Uuid, Vec<u8>> = BTreeMap::new();
    for (item, r) in a.attachment_refs() {
        let (_, _, plain) = files
            .iter()
            .find(|(i, name, _)| *i == item && *name == r.name)
            .unwrap();
        let mut blob = Vec::new();
        seal(
            a.vault_id(),
            r.clone(),
            Cursor::new(plain.to_vec()),
            &mut blob,
        )
        .unwrap();
        blobs.insert(r.id, blob);
    }
    // Afterwards: an edit, and the second item goes to the trash.
    a.set_field_named(first, "password", secret("after the backup"), T0 + 200)
        .unwrap();
    a.delete(second, T0 + 300).unwrap();
    let before = reopen(&a, dev_a());
    let header = a.header().clone();

    let report = a
        .restore_content_from(&backup, RestoreSource::OtherKey, T0 + HOUR)
        .unwrap();
    assert_eq!((report.restored, report.revived, report.trashed), (1, 1, 0));
    assert_eq!(a.header(), &header);
    assert_eq!(value(&a, first, "password"), "p\u{e4}ss-0-hunter2");
    assert!(!a.get(second).unwrap().is_deleted());
    for item in [first, second] {
        let new: Vec<Uuid> = swapped
            .iter()
            .filter(|s| s.0 == item)
            .map(|s| s.2)
            .collect();
        let old: Vec<Uuid> = swapped
            .iter()
            .filter(|s| s.0 == item)
            .map(|s| s.1)
            .collect();
        // The current ids, exactly as the current vault holds them; the old ids only as
        // the markers they already were, and no new marker.
        assert_eq!(ref_ids(&a, item), sorted(new));
        assert_eq!(marker_ids(&a, item), sorted(old));
        for r in &a.get(item).unwrap().attachments {
            assert!(same_ref(
                r,
                before.get(item).unwrap().attachment(r.id).unwrap()
            ));
            // And they open the blobs sealed under the current keys.
            let mut plain = Vec::new();
            open(a.vault_id(), r, Cursor::new(&blobs[&r.id]), &mut plain).unwrap();
            let (_, _, want) = files
                .iter()
                .find(|(i, name, _)| *i == item && *name == r.name)
                .unwrap();
            assert_eq!(&plain, want);
        }
    }
    assert_eq!(a.attachment_ids().count(), 3);

    // Nothing moves against the pre-restore file; a peer from before the key replacement
    // (still holding the old ids) ends with the same references, both ways.
    assert!(!reopen(&a, dev_a()).merge_from(&before).unwrap().changed());
    assert_wins_over(&a, &before);
    assert_wins_over(&a, &old_peer);
}

#[test]
fn an_attachment_removed_after_a_key_replacement_stays_removed() {
    let (mut a, id, att) = vault_with_attachment();
    a.update(id, T0 + 2, |i| {
        i.icon = Some(ItemIcon::new("image", att.to_string()));
    })
    .unwrap();
    let backup = reopen(&a, dev_a());
    let new_id = replace_key(&mut a, T0 + 100)[0].2;
    a.remove_attachment_ref(id, new_id, T0 + 200).unwrap();
    let before = reopen(&a, dev_a());

    let report = a
        .restore_content_from(&backup, RestoreSource::OtherKey, T0 + HOUR)
        .unwrap();
    assert_eq!(report.restored, 1, "the icon differs");
    // No successor is left on the item: the reference stays lost and the icon keeps the
    // backup's value, which names nothing any more.
    assert!(ref_ids(&a, id).is_empty());
    assert_eq!(marker_ids(&a, id), sorted(vec![att, new_id]));
    assert_eq!(
        a.get(id).unwrap().icon,
        Some(ItemIcon::new("image", att.to_string()))
    );
    assert_wins_over(&a, &before);
}

#[test]
fn an_attachment_added_after_the_backup_is_removed_even_when_it_was_re_sealed_or_looks_alike() {
    let (mut a, id, att) = vault_with_attachment();
    let backup = reopen(&a, dev_a());
    // Added after the backup, before the key replacement: re-sealed with the rest.
    let later = new_ref("later.txt", 3, T0 + 10).unwrap();
    a.add_attachment_ref(id, later, T0 + 10).unwrap();
    let swapped = replace_key(&mut a, T0 + 100);
    let kept = swapped.iter().find(|s| s.1 == att).unwrap().2;
    // Added after it: the same name and size as the backup's file, another date.
    let alike = new_ref("scan.pdf", 3, T0 + 200).unwrap();
    let alike_id = alike.id;
    a.add_attachment_ref(id, alike, T0 + 200).unwrap();
    assert_eq!(ref_ids(&a, id).len(), 3);
    let before = reopen(&a, dev_a());

    let now = T0 + HOUR;
    a.restore_content_from(&backup, RestoreSource::OtherKey, now)
        .unwrap();
    assert_eq!(ref_ids(&a, id), vec![kept]);
    let item = a.get(id).unwrap();
    let at_restore: Vec<Uuid> = item
        .removed_attachments
        .iter()
        .filter(|m| m.removed_at == now)
        .map(|m| m.id)
        .collect();
    let later_new = swapped.iter().find(|s| s.1 != att).unwrap().2;
    assert_eq!(sorted(at_restore), sorted(vec![later_new, alike_id]));
    assert_wins_over(&a, &before);
}

#[test]
fn two_candidates_for_one_backup_reference_are_both_kept_and_the_icon_is_not_guessed() {
    let (mut a, id, att) = vault_with_attachment();
    a.update(id, T0 + 2, |i| {
        i.icon = Some(ItemIcon::new("image", att.to_string()));
    })
    .unwrap();
    let backup = reopen(&a, dev_a());
    let successor = replace_key(&mut a, T0 + 100)[0].2;
    // A second current reference that carries everything a re-seal carries.
    let twin = resealed(backup.get(id).unwrap().attachment(att).unwrap(), T0 + 200);
    let twin_id = twin.id;
    a.add_attachment_ref(id, twin, T0 + 200).unwrap();
    let before = reopen(&a, dev_a());

    a.restore_content_from(&backup, RestoreSource::OtherKey, T0 + HOUR)
        .unwrap();
    assert_eq!(ref_ids(&a, id), sorted(vec![successor, twin_id]));
    assert_eq!(marker_ids(&a, id), vec![att]);
    assert_eq!(
        a.get(id).unwrap().icon,
        Some(ItemIcon::new("image", att.to_string())),
        "two candidates: the backup's value is left as it is"
    );
    assert_wins_over(&a, &before);

    // Two backup references that look alike, each re-sealed: all of them stay too.
    let (mut a, ids) = vault_a(1);
    let id = ids[0];
    for _ in 0..2 {
        let r = new_ref("page.png", 4, T0 + 1).unwrap();
        a.add_attachment_ref(id, r, T0 + 1).unwrap();
    }
    let backup = reopen(&a, dev_a());
    let swapped = replace_key(&mut a, T0 + 100);
    a.restore_content_from(&backup, RestoreSource::OtherKey, T0 + HOUR)
        .unwrap();
    assert_eq!(
        ref_ids(&a, id),
        sorted(swapped.iter().map(|s| s.2).collect())
    );
}

#[test]
fn a_successor_carries_the_name_size_date_and_unknown_keys_of_a_marked_backup_reference() {
    let (mut a, id, att) = vault_with_attachment();
    let backup = reopen(&a, dev_a());
    let old = backup.get(id).unwrap().attachment(att).unwrap().clone();

    // While the backup's reference is still held (no marker), a look-alike is no
    // successor of anything: the backup did not have it.
    let mut unmarked = reopen(&backup, dev_a());
    let twin = resealed(&old, T0 + 50);
    let twin_id = twin.id;
    unmarked.add_attachment_ref(id, twin, T0 + 50).unwrap();
    unmarked
        .restore_content_from(&backup, RestoreSource::SameKey, T0 + HOUR)
        .unwrap();
    assert_eq!(ref_ids(&unmarked, id), vec![att]);
    assert_eq!(marker_ids(&unmarked, id), vec![twin_id]);

    // After the key replacement the backup's id is marked. Four more references, each
    // off by exactly one of the four properties, are not successors.
    let successor = replace_key(&mut a, T0 + 100)[0].2;
    let mut near: Vec<AttachmentRef> = Vec::new();
    let mut other_name = resealed(&old, T0 + 200);
    other_name.name = "scan (1).pdf".into();
    near.push(other_name);
    let mut other_size = new_ref(&old.name, old.size + 1, T0 + 200).unwrap();
    other_size.added_at = old.added_at;
    near.push(other_size);
    let mut other_date = resealed(&old, T0 + 200);
    other_date.added_at = old.added_at - 1;
    near.push(other_date);
    let mut other_keys = resealed(&old, T0 + 200);
    other_keys
        .extras
        .push((Value::Text("x-future".into()), Value::Bool(true)));
    near.push(other_keys);
    let near_ids: Vec<Uuid> = near.iter().map(|r| r.id).collect();
    for r in near {
        a.add_attachment_ref(id, r, T0 + 200).unwrap();
    }
    let before = reopen(&a, dev_a());

    a.restore_content_from(&backup, RestoreSource::OtherKey, T0 + HOUR)
        .unwrap();
    assert_eq!(ref_ids(&a, id), vec![successor]);
    let mut gone = near_ids;
    gone.push(att);
    assert_eq!(marker_ids(&a, id), sorted(gone));
    assert_wins_over(&a, &before);
}

#[test]
fn a_successor_is_never_taken_from_another_item() {
    let (mut a, ids) = vault_a(2);
    let (holder, other) = (ids[0], ids[1]);
    let r = new_ref("scan.pdf", 3, T0 + 1).unwrap();
    let att = r.id;
    a.add_attachment_ref(holder, r, T0 + 1).unwrap();
    let backup = reopen(&a, dev_a());
    let new_id = replace_key(&mut a, T0 + 100)[0].2;
    a.remove_attachment_ref(holder, new_id, T0 + 200).unwrap();
    // The other item now holds a reference that looks like the backup's.
    let alike = resealed(
        backup.get(holder).unwrap().attachment(att).unwrap(),
        T0 + 300,
    );
    let alike_id = alike.id;
    a.add_attachment_ref(other, alike, T0 + 300).unwrap();
    let before = reopen(&a, dev_a());

    a.restore_content_from(&backup, RestoreSource::OtherKey, T0 + HOUR)
        .unwrap();
    assert!(ref_ids(&a, holder).is_empty());
    assert!(ref_ids(&a, other).is_empty(), "the backup's item had none");
    assert_eq!(marker_ids(&a, other), vec![alike_id]);
    assert_wins_over(&a, &before);
}

#[test]
fn an_image_icon_keeps_the_backups_value() {
    let (mut a, id, att) = vault_with_attachment();
    a.update(id, T0 + 2, |i| {
        i.icon = Some(ItemIcon::new("image", att.to_string()));
    })
    .unwrap();
    let backup = reopen(&a, dev_a());
    a.update(id, T0 + 10, |i| {
        i.icon = Some(ItemIcon::new("symbol", "KeyRound"))
    })
    .unwrap();
    let before = reopen(&a, dev_a());

    a.restore_content_from(&backup, RestoreSource::SameKey, T0 + HOUR)
        .unwrap();
    let item = a.get(id).unwrap();
    assert_eq!(item.icon, Some(ItemIcon::new("image", att.to_string())));
    assert_eq!(item.icon_modified_at, Some(T0 + HOUR));
    assert!(item.attachment(att).is_some());
    assert_wins_over(&a, &before);
}

#[test]
fn an_image_icon_follows_its_re_sealed_attachment() {
    let (mut a, id, att) = vault_with_attachment();
    let mut icon = ItemIcon::new("image", att.to_string().to_uppercase());
    icon.color = Some("#336699".into());
    a.update(id, T0 + 2, |i| i.icon = Some(icon)).unwrap();
    // A second attachment the icon does not name: its successor is not the icon's.
    let other = new_ref("other.bin", 9, T0 + 3).unwrap();
    a.add_attachment_ref(id, other, T0 + 3).unwrap();
    let backup = reopen(&a, dev_a());
    let old_peer = reopen(&a, dev_b());
    let swapped = replace_key(&mut a, T0 + 100);
    let new_id = swapped.iter().find(|s| s.1 == att).unwrap().2;
    let other_id = swapped.iter().find(|s| s.1 != att).unwrap().2;
    // The current icon is something else by now, so nothing can be inherited from it.
    a.update(id, T0 + 200, |i| {
        i.icon = Some(ItemIcon::new("symbol", "KeyRound"))
    })
    .unwrap();
    let before = reopen(&a, dev_a());

    a.restore_content_from(&backup, RestoreSource::OtherKey, T0 + HOUR)
        .unwrap();
    let item = a.get(id).unwrap();
    let mut want = ItemIcon::new("image", new_id.to_string());
    want.color = Some("#336699".into());
    assert_eq!(
        item.icon,
        Some(want),
        "points at the current id, colour kept"
    );
    assert_eq!(item.icon_modified_at, Some(T0 + HOUR));
    assert_eq!(ref_ids(&a, id), sorted(vec![new_id, other_id]));
    assert_wins_over(&a, &before);
    assert_wins_over(&a, &old_peer);

    // A symbol icon is never rewritten, whatever its value looks like.
    let mut symbol = reopen(&before, dev_a());
    let mut backup = reopen(&backup, dev_a());
    backup
        .update(id, T0 + 4, |i| {
            i.icon = Some(ItemIcon::new("symbol", att.to_string()));
        })
        .unwrap();
    symbol
        .restore_content_from(&backup, RestoreSource::OtherKey, T0 + HOUR)
        .unwrap();
    assert_eq!(
        symbol.get(id).unwrap().icon,
        Some(ItemIcon::new("symbol", att.to_string()))
    );
}

/// Security review 2026-12-02: a reference only the backup holds comes back as it is
/// under the same vault key, and not at all from under an earlier one: its id, key and
/// nonces are what a holder of the earlier key can forge a blob for.
#[test]
fn a_reference_from_under_an_earlier_key_is_not_brought_back() {
    let (mut a, id, att) = vault_with_attachment();
    a.update(id, T0 + 2, |i| {
        i.icon = Some(ItemIcon::new("image", att.to_string()));
    })
    .unwrap();
    let backup = reopen(&a, dev_a());
    // A device that still holds the old reference, live, under the old key.
    let old_peer = reopen(&a, dev_b());
    replace_key(&mut a, T0 + 100);
    // Purged since: the current vault holds neither a reference nor a marker.
    a.delete(id, T0 + 200).unwrap();
    a.delete_permanently(id, T0 + 300).unwrap();
    assert!(a.get(id).unwrap().removed_attachments.is_empty());
    assert_eq!(a.attachment_ids().count(), 0);
    let before = reopen(&a, dev_a());

    let now = T0 + HOUR;
    let report = a
        .restore_content_from(&backup, RestoreSource::OtherKey, now)
        .unwrap();
    assert_eq!(report.revived, 1);
    let item = a.get(id).unwrap();
    assert!(item.attachments.is_empty(), "no reference from the old key");
    assert_eq!(a.attachment_ids().count(), 0);
    assert_eq!(item.removed_attachments.len(), 1);
    assert_eq!(
        (
            item.removed_attachments[0].id,
            item.removed_attachments[0].removed_at
        ),
        (att, now),
        "marked, so a device still holding it drops it"
    );
    // The image icon names nothing now; the rest of the item is the backup's.
    assert_eq!(item.icon, Some(ItemIcon::new("image", att.to_string())));
    assert_eq!(
        visible(item).fields,
        visible(backup.get(id).unwrap()).fields
    );
    assert_wins_over(&a, &before);
    assert_wins_over(&a, &old_peer);

    // The same story without a key replacement: the reference returns, whichever source
    // the caller names.
    let (mut same, id, att) = vault_with_attachment();
    let backup = reopen(&same, dev_a());
    same.delete(id, T0 + 200).unwrap();
    same.delete_permanently(id, T0 + 300).unwrap();
    same.restore_content_from(&backup, RestoreSource::OtherKey, now)
        .unwrap();
    assert!(same_ref(
        same.get(id).unwrap().attachment(att).unwrap(),
        backup.get(id).unwrap().attachment(att).unwrap()
    ));
}

// ---------------------------------------------------------------------------------------
// Unknown keys
// ---------------------------------------------------------------------------------------

#[test]
fn unknown_item_keys_come_from_the_backup() {
    let mut a = new_vault();
    a.set_device_id(dev_a());
    let mut item = sample_item(1, T0);
    item.extras
        .push((Value::Text("x-future".into()), Value::Integer(7.into())));
    let id = a.insert(item, T0);
    let backup = reopen(&a, dev_a());
    a.update(id, T0 + 10, |i| {
        i.extras = vec![(Value::Text("x-other".into()), Value::Bool(true))];
    })
    .unwrap();
    let before = reopen(&a, dev_a());

    let report = a
        .restore_content_from(&backup, RestoreSource::SameKey, T0 + HOUR)
        .unwrap();
    assert_eq!(report.restored, 1);
    assert_eq!(a.get(id).unwrap().extras, backup.get(id).unwrap().extras);
    assert_wins_over(&a, &before);
}

#[test]
fn record_level_keys_follow_the_restored_item() {
    let (plain, ids) = vault_a(1);
    let id = ids[0];
    let keyed = with_record_keys(&plain, id, &[("rk", 1)], dev_a());
    assert_eq!(record_keys(&keyed, id), vec![("rk".to_owned(), 1)]);

    // The backup's bound keys come with its item; a backup without any removes ours.
    let mut a = reopen(&plain, dev_a());
    a.restore_content_from(&keyed, RestoreSource::SameKey, T0 + HOUR)
        .unwrap();
    assert_eq!(record_keys(&a, id), vec![("rk".to_owned(), 1)]);
    let mut a = reopen(&keyed, dev_a());
    a.restore_content_from(&plain, RestoreSource::SameKey, T0 + HOUR)
        .unwrap();
    assert!(record_keys(&a, id).is_empty());
    // Merging the pre-restore file does not bring them back: the item winner has none.
    assert!(!a.merge_from(&keyed).unwrap().changed());
}

/// Security re-review 2026-12-02: under another vault key the backup's record-level keys
/// are vouched for only by the earlier key's manifest, so they are not taken: ours stay,
/// and an item we do not hold gets none.
#[test]
fn under_another_key_the_backups_record_level_keys_are_not_taken() {
    let (plain, ids) = vault_a(2);
    let (held, not_held) = (ids[0], ids[1]);
    let backup = with_record_keys(&plain, held, &[("old", 1)], dev_a());
    let backup = with_record_keys(&backup, not_held, &[("old", 2)], dev_a());
    assert_eq!(record_keys(&backup, not_held), vec![("old".to_owned(), 2)]);

    let mut a = reopen(&plain, dev_a());
    a.rotate_vault_key(&pw(), T0 + 10).unwrap();
    let mut a = with_record_keys(&a, held, &[("current", 3)], dev_a());
    a.delete(not_held, T0 + 20).unwrap();
    assert_eq!(a.purge_tombstones_older_than(u64::MAX), 1);
    assert_ne!(a.local_state_tag(), backup.local_state_tag());

    a.restore_content_from(&backup, RestoreSource::OtherKey, T0 + HOUR)
        .unwrap();
    assert_eq!(record_keys(&a, held), vec![("current".to_owned(), 3)]);
    assert!(!a.get(not_held).unwrap().is_deleted());
    assert!(record_keys(&a, not_held).is_empty());
}

// ---------------------------------------------------------------------------------------
// Refusals, clocks, repetition
// ---------------------------------------------------------------------------------------

/// Security review 2026-12-02: the vault id is plaintext, so it says nothing about who
/// wrote a file. A backup under another vault key is taken only on the caller's word.
#[test]
fn a_backup_under_another_key_is_refused_unless_the_caller_vouches_for_it() {
    let (mut a, ids) = vault_a(1);
    let backup = reopen(&a, dev_a());
    a.rotate_vault_key(&pw(), T0 + 10).unwrap();
    a.set_field_named(ids[0], "password", secret("after the backup"), T0 + 20)
        .unwrap();
    assert_eq!(a.vault_id(), backup.vault_id());
    assert_ne!(a.local_state_tag(), backup.local_state_tag());
    let (before, header) = (records(&a), a.header().clone());

    let err = a
        .restore_content_from(&backup, RestoreSource::SameKey, T0 + HOUR)
        .unwrap_err();
    assert_eq!(err, VaultError::RestoreRefused(RestoreRefusal::OtherKey));
    assert_eq!(
        err.to_string(),
        "restore refused: the backup is sealed under another vault key"
    );
    assert_eq!(records(&a), before);
    assert_eq!(a.header(), &header);

    let report = a
        .restore_content_from(&backup, RestoreSource::OtherKey, T0 + HOUR)
        .unwrap();
    assert_eq!(report.restored, 1);
    assert_eq!(visible_of(&a), visible_of(&backup));
    assert_eq!(a.header(), &header);
}

#[test]
fn other_key_on_a_backup_under_the_same_key_is_the_same_as_same_key() {
    let (mut a, id, _) = vault_with_attachment();
    let backup = reopen(&a, dev_a());
    a.set_field_named(id, "password", secret("after the backup"), T0 + 10)
        .unwrap();
    a.delete(id, T0 + 20).unwrap();
    a.delete_permanently(id, T0 + 30).unwrap();
    let mut other = reopen(&a, dev_a());

    let same = a
        .restore_content_from(&backup, RestoreSource::SameKey, T0 + HOUR)
        .unwrap();
    let vouched = other
        .restore_content_from(&backup, RestoreSource::OtherKey, T0 + HOUR)
        .unwrap();
    assert_eq!(same, vouched);
    // Each restore gives the values it brings back ids of its own (format 5), so the two
    // vaults are compared by everything else: the payload as written below 5.
    let content = |v: &UnlockedVault| -> Records {
        let payload = |i: &Item| vault_core::format::encode_item_plain(i).to_vec();
        let items = v.items_including_deleted();
        items.map(|i| (i.id, i.modified_at, payload(i))).collect()
    };
    assert_eq!(content(&a), content(&other));
    assert_eq!(
        a.attachment_ids().count(),
        1,
        "the backup-only reference is kept"
    );
}

#[test]
fn another_vault_is_refused_and_nothing_changes() {
    let (mut a, _) = vault_a(2);
    let mut other = new_vault();
    other.insert(sample_item(1, T0), T0);
    let (before, header) = (records(&a), a.header().clone());

    let err = a
        .restore_content_from(&other, RestoreSource::SameKey, T0 + HOUR)
        .unwrap_err();
    assert_eq!(err, VaultError::RestoreRefused(RestoreRefusal::OtherVault));
    assert_eq!(
        err.to_string(),
        "restore refused: the backup belongs to another vault"
    );
    // `merge_from` keeps its own, older report for the same mismatch.
    let merge = a.merge_from(&other).unwrap_err();
    assert!(matches!(&merge, VaultError::Malformed(m) if m == "vault_id mismatch"));
    assert_eq!(records(&a), before);
    assert_eq!(a.header(), &header);
}

#[test]
fn a_clock_far_behind_still_wins() {
    let (mut a, ids) = vault_a(2);
    let backup = reopen(&a, dev_a());
    let mut b = reopen(&a, dev_b());
    // The other Mac's clock ran a day ahead.
    let ahead = T0 + 24 * HOUR;
    b.set_field_named(ids[0], "password", secret("from the future"), ahead)
        .unwrap();
    b.delete(ids[1], ahead + 5).unwrap();
    a.merge_from(&reopen(&b, dev_a())).unwrap();
    let before = reopen(&a, dev_a());

    // This Mac's clock says 1970.
    let report = a
        .restore_content_from(&backup, RestoreSource::SameKey, 1)
        .unwrap();
    // Each item one past its own newest stamp; the report shows how far ahead that is.
    assert_eq!(a.get(ids[0]).unwrap().modified_at, ahead + 1);
    assert_eq!(a.get(ids[1]).unwrap().modified_at, ahead + 6);
    assert_eq!(report.stamp, ahead + 6);
    assert_eq!(visible_of(&a), visible_of(&backup));
    assert_wins_over(&a, &before);
    assert_wins_over(&a, &b);
}

/// The backup need not be an ancestor of the current vault: an Unsaved copy holds edits no
/// saved file ever got, here stamped ahead of everything the vault holds and of the clock.
/// Each item's stamp is past both sides' stamps for it, so the copy's content wins, also
/// against the copy itself.
#[test]
fn an_unsaved_copy_with_newer_stamps_than_the_vault_is_restored_past_them() {
    let (mut a, ids) = vault_a(2);
    let mut unsaved = reopen(&a, dev_a());
    let ahead = T0 + 10 * HOUR;
    unsaved
        .set_field_named(ids[0], "password", secret("only in the copy"), ahead)
        .unwrap();
    let only_in_copy = unsaved.insert(sample_item(6, ahead), ahead);
    let unsaved = reopen(&unsaved, dev_a());
    // And an item the copy never had, itself stamped further ahead.
    let created = a.insert(sample_item(7, 2 * ahead), 2 * ahead);
    let before = reopen(&a, dev_a());

    let now = T0 + HOUR;
    let report = a
        .restore_content_from(&unsaved, RestoreSource::SameKey, now)
        .unwrap();
    assert_eq!(
        (
            report.restored,
            report.revived,
            report.trashed,
            report.unchanged
        ),
        (1, 1, 1, 1)
    );
    assert_eq!(a.get(ids[0]).unwrap().modified_at, ahead + 1);
    assert_eq!(a.get(only_in_copy).unwrap().modified_at, ahead + 1);
    assert_eq!(
        a.get(ids[1]).unwrap().modified_at,
        now,
        "untouched by either"
    );
    assert_eq!(a.get(created).unwrap().deleted_at, Some(2 * ahead + 1));
    assert_eq!(report.stamp, 2 * ahead + 1);
    assert_eq!(value(&a, ids[0], "password"), "only in the copy");
    assert_wins_over(&a, &before);
    assert_wins_over(&a, &unsaved);
}

#[test]
fn an_item_at_the_last_stamp_refuses_the_restore_whole() {
    // No stamp past u64::MAX is left for that item, so nothing can win strictly.
    let (mut a, ids) = vault_a(2);
    let backup = reopen(&a, dev_a());
    a.set_field_named(ids[1], "password", secret("after the backup"), T0 + 1)
        .unwrap();
    a.update(ids[0], T0 + 1, |i| i.fields[0].modified_at = u64::MAX)
        .unwrap();
    let before = records(&a);
    let err = a
        .restore_content_from(&backup, RestoreSource::SameKey, T0 + HOUR)
        .unwrap_err();
    assert_eq!(
        err,
        VaultError::RestoreRefused(RestoreRefusal::StampExhausted)
    );
    assert_eq!(
        err.to_string(),
        "restore refused: an item already carries the greatest possible stamp"
    );
    assert_eq!(records(&a), before, "all or nothing");

    // The same when the backup holds that item in its trash: it would be written with
    // the backup's content, which cannot win there.
    let (mut a, ids) = vault_a(1);
    a.delete(ids[0], T0 + 1).unwrap();
    let backup = reopen(&a, dev_a());
    a.recover(ids[0], T0 + 2).unwrap();
    a.update(ids[0], T0 + 3, |i| i.fields[0].modified_at = u64::MAX)
        .unwrap();
    let before = records(&a);
    assert_eq!(
        a.restore_content_from(&backup, RestoreSource::SameKey, T0 + HOUR),
        Err(VaultError::RestoreRefused(RestoreRefusal::StampExhausted))
    );
    assert_eq!(records(&a), before);
}

/// Security re-review 2026-12-02: an item at the last stamp that the backup does not hold
/// (one merge with a hostile or broken peer file is enough to get one) must not make
/// every restore fail. Live, it is deleted at the ceiling as `delete` would; already
/// deleted, it is left as it is.
#[test]
fn an_unrelated_item_at_the_last_stamp_does_not_block_a_restore() {
    let (mut a, ids) = vault_a(1);
    let backup = reopen(&a, dev_a());
    a.set_field_named(ids[0], "password", secret("after the backup"), T0 + 1)
        .unwrap();
    let mut planted = sample_item(4, T0 + 2);
    planted.fields[0].modified_at = u64::MAX;
    let planted = a.insert(planted, T0 + 2);
    assert_eq!(a.get(planted).unwrap().modified_at, u64::MAX);
    let before = reopen(&a, dev_a());

    let now = T0 + HOUR;
    let report = a
        .restore_content_from(&backup, RestoreSource::SameKey, now)
        .unwrap();
    assert_eq!(
        (report.restored, report.trashed, report.stamp),
        (1, 1, u64::MAX)
    );
    assert_eq!(value(&a, ids[0], "password"), "p\u{e4}ss-0-hunter2");
    assert_eq!(a.get(ids[0]).unwrap().modified_at, now);
    // In the trash, at the ceiling, with its content; it still beats the live copy.
    let item = a.get(planted).unwrap();
    assert!(item.is_trashed() && item.has_content());
    assert_eq!(
        (item.deleted_at, item.modified_at),
        (Some(u64::MAX), u64::MAX)
    );
    assert_wins_over(&a, &before);

    // Already deleted there: a later restore, here on another device that merged the
    // file, leaves the record exactly as it is (no new bytes under the same stamp).
    let of = |v: &UnlockedVault| records(v).into_iter().find(|r| r.0 == planted).unwrap();
    let mut b = reopen(&a, dev_b());
    let report = b
        .restore_content_from(&backup, RestoreSource::SameKey, now)
        .unwrap();
    assert_eq!((report.unchanged, report.trashed), (1, 0));
    assert_eq!(of(&b), of(&a));
    assert_eq!(b.get(planted).unwrap().device_id, dev_a());
    assert_eq!(report.stamp, now + 1, "only what this call wrote");
}

/// A purged shell only the backup holds is copied with its own stamps; the report shows
/// them, so a caller sees a far-future stamp entering the vault.
#[test]
fn a_shell_copied_from_the_backup_shows_in_the_report_stamp() {
    let (mut a, _) = vault_a(1);
    let ahead = T0 + 1_000 * HOUR;
    let mut copy = reopen(&a, dev_a());
    let shell = copy.insert(sample_item(4, T0 + 1), T0 + 1);
    copy.delete(shell, ahead).unwrap();
    copy.delete_permanently(shell, ahead + 1).unwrap();
    let backup = reopen(&copy, dev_a());
    assert!(a.get(shell).is_none());

    let report = a
        .restore_content_from(&backup, RestoreSource::SameKey, T0 + HOUR)
        .unwrap();
    assert_eq!(a.get(shell).unwrap().modified_at, ahead + 1);
    assert_eq!(report.stamp, ahead + 1);
}

/// Security review 2026-12-02: the stamp is per item. One item whose stamps run far ahead
/// (here one field one below the ceiling) is restored at the ceiling alone; every other
/// item is stamped by the clock and stays editable in the ordinary way.
#[test]
fn one_far_future_item_does_not_lift_the_others() {
    let mut a = new_vault();
    a.set_device_id(dev_a());
    let mut item = sample_item(1, T0);
    item.fields
        .push(Field::new("pin", FieldKind::Pin, secret("1111"), T0));
    let poisoned = a.insert(item, T0);
    let plain = a.insert(sample_item(2, T0), T0);
    let backup = reopen(&a, dev_a());
    let created_after = a.insert(sample_item(3, T0 + 1), T0 + 1);
    a.set_field_named(poisoned, "password", secret("x"), T0 + 1)
        .unwrap();
    a.set_field_named(poisoned, "pin", secret("2"), T0 + 2)
        .unwrap();
    a.update(poisoned, T0 + 3, |i| i.fields[0].modified_at = u64::MAX - 1)
        .unwrap();
    a.set_field_named(plain, "password", secret("y"), T0 + 4)
        .unwrap();
    let before = reopen(&a, dev_a());

    let now = T0 + HOUR;
    let report = a
        .restore_content_from(&backup, RestoreSource::SameKey, now)
        .unwrap();
    assert_eq!((report.restored, report.trashed), (2, 1));
    assert_eq!(report.stamp, u64::MAX, "the caller can see it ran ahead");
    // The poisoned item alone sits at the ceiling; its two replaced values share the
    // last stamp there (in the order of their ids at format 5, so sorted here).
    let item = a.get(poisoned).unwrap();
    assert_eq!(item.modified_at, u64::MAX);
    let mut newest = history_values(&a, poisoned)[..2].to_vec();
    newest.sort();
    assert_eq!(
        newest,
        [("2".to_owned(), u64::MAX), ("x".to_owned(), u64::MAX)]
    );
    // Everything else is stamped by the clock.
    assert_eq!(a.get(plain).unwrap().modified_at, now);
    assert_eq!(a.get(created_after).unwrap().deleted_at, Some(now));
    assert_eq!(history_values(&a, plain)[0], ("y".to_owned(), now));
    assert_eq!(visible_of(&a)[&poisoned], visible_of(&backup)[&poisoned]);
    assert_wins_over(&a, &before);

    // A peer's later edit of another item is an ordinary edit at an ordinary stamp, and
    // history on it still works.
    let mut b = reopen(&a, dev_b());
    b.set_field_named(plain, "password", secret("later"), now + 5)
        .unwrap();
    assert_eq!(b.get(plain).unwrap().modified_at, now + 5);
    a.merge_from(&b).unwrap();
    assert_eq!(value(&a, plain, "password"), "later");
}

/// A vault on device A with one sample item that carries a history entry stamped
/// `u64::MAX`, as an import by a build from before 2026-12-06 could leave one, and a second
/// plain item. Returns the vault, the poisoned item's id and the other's.
///
/// At format 4: from 5 on no entry is stamped ahead of its item (clamped by every write
/// and on read), so the state exists only below 5.
fn vault_with_a_history_stamp_at_the_ceiling() -> (UnlockedVault, Uuid, Uuid) {
    let mut a = vault_a_at_4();
    let mut item = sample_item(1, T0);
    item.history.push(vault_core::HistoryEntry {
        value: secret("imported long ago"),
        replaced_at: u64::MAX,
        field_id: None,
        rev: None,
    });
    let poisoned = a.insert(item, T0);
    let plain = a.insert(sample_item(2, T0), T0);
    assert_eq!(a.get(poisoned).unwrap().modified_at, T0, "an item stamp");
    assert_eq!(history_values(&a, poisoned)[0].1, u64::MAX);
    (a, poisoned, plain)
}

/// Security review 2026-12-11 L-63: a history stamp is not a stamp the restore has to pass
/// (the merge unions history and matches removals by equality), so an entry at `u64::MAX`
/// refuses nothing. The item is restored under the clock's stamp and stays editable.
#[test]
fn a_history_entry_at_the_last_stamp_does_not_refuse_a_restore() {
    let (mut a, poisoned, plain) = vault_with_a_history_stamp_at_the_ceiling();
    let backup = reopen(&a, dev_a());
    a.set_field_named(poisoned, "password", secret("after the backup"), T0 + 1)
        .unwrap();
    a.set_field_named(plain, "password", secret("y"), T0 + 2)
        .unwrap();
    let before = reopen(&a, dev_a());

    let now = T0 + HOUR;
    let report = a
        .restore_content_from(&backup, RestoreSource::SameKey, now)
        .unwrap();
    assert_eq!((report.restored, report.trashed), (2, 0));
    assert_eq!(
        report.stamp, now,
        "the old entry is not a stamp this call wrote"
    );
    let item = a.get(poisoned).unwrap();
    assert_eq!(item.modified_at, now);
    assert!(item.fields.iter().all(|f| f.modified_at == now));
    assert_eq!(value(&a, poisoned, "password"), "p\u{e4}ss-1-hunter2");
    // The old entry stays, and the replaced value is recorded under the restore stamp.
    assert_eq!(
        history_values(&a, poisoned)[..2],
        [
            ("imported long ago".to_owned(), u64::MAX),
            ("after the backup".to_owned(), now)
        ]
    );
    assert_eq!(visible_of(&a), visible_of(&backup));
    assert_wins_over(&a, &before);
    assert!(!a.merge_from(&before).unwrap().changed());

    // Usable afterwards: a password change gets an ordinary stamp and its own entry, and
    // the entry at the ceiling can be deleted.
    a.set_field_named(poisoned, "password", secret("next"), now + 5)
        .unwrap();
    let item = a.get(poisoned).unwrap();
    assert_eq!(item.modified_at, now + 5);
    assert_eq!(
        history_values(&a, poisoned)[1],
        ("p\u{e4}ss-1-hunter2".to_owned(), now + 5)
    );
    a.remove_history_entry(poisoned, u64::MAX, now + 6).unwrap();
    assert_eq!(a.get(poisoned).unwrap().removed_history, vec![u64::MAX]);
    assert_eq!(a.get(poisoned).unwrap().modified_at, now + 6);

    // A second restore of the first backup, which still holds the entry, now against the
    // marker: accepted as well, and the deleted entry stays deleted.
    let report = a
        .restore_content_from(&backup, RestoreSource::SameKey, now + HOUR)
        .unwrap();
    assert_eq!(report.stamp, now + HOUR);
    assert!(
        history_values(&a, poisoned)
            .iter()
            .all(|(_, at)| *at != u64::MAX)
    );
    assert_eq!(a.get(poisoned).unwrap().removed_history, vec![u64::MAX]);
}

/// L-63, the part that made the state permanent: deleting the entry leaves a
/// `removed_history` marker with the same stamp, so a backup taken afterwards was refused
/// like every one before it.
#[test]
fn a_removed_history_marker_at_the_last_stamp_does_not_refuse_a_restore() {
    let (mut a, poisoned, _) = vault_with_a_history_stamp_at_the_ceiling();
    a.remove_history_entry(poisoned, u64::MAX, T0 + 1).unwrap();
    assert_eq!(a.get(poisoned).unwrap().removed_history, vec![u64::MAX]);
    let fresh = reopen(&a, dev_a());
    a.set_field_named(poisoned, "password", secret("after the backup"), T0 + 2)
        .unwrap();
    let before = reopen(&a, dev_a());

    let now = T0 + HOUR;
    let report = a
        .restore_content_from(&fresh, RestoreSource::SameKey, now)
        .unwrap();
    assert_eq!(
        (report.restored, report.unchanged, report.stamp),
        (1, 1, now)
    );
    let item = a.get(poisoned).unwrap();
    assert_eq!(item.modified_at, now);
    assert_eq!(item.removed_history, vec![u64::MAX]);
    assert_eq!(value(&a, poisoned, "password"), "p\u{e4}ss-1-hunter2");
    assert_eq!(
        history_values(&a, poisoned)[0],
        ("after the backup".to_owned(), now)
    );
    assert_wins_over(&a, &before);
    assert!(!a.merge_from(&before).unwrap().changed());
}

/// L-63: an item the backup does not hold is deleted at the clock's stamp, not at a history
/// stamp's: at `u64::MAX` it could never be recovered or edited again.
#[test]
fn an_item_with_a_history_stamp_at_the_ceiling_is_trashed_at_the_clocks_stamp() {
    let (mut a, _) = vault_a(1);
    let backup = reopen(&a, dev_a());
    let mut item = sample_item(4, T0 + 1);
    item.history.push(vault_core::HistoryEntry {
        value: secret("imported long ago"),
        replaced_at: u64::MAX,
        field_id: None,
        rev: None,
    });
    let created = a.insert(item, T0 + 1);

    let now = T0 + HOUR;
    let report = a
        .restore_content_from(&backup, RestoreSource::SameKey, now)
        .unwrap();
    assert_eq!((report.trashed, report.stamp), (1, now));
    let item = a.get(created).unwrap();
    assert!(item.is_trashed());
    assert_eq!((item.deleted_at, item.modified_at), (Some(now), now));
    a.recover(created, now + 1).unwrap();
    assert_eq!(a.get(created).unwrap().modified_at, now + 1);
}

/// The history entries a restore adds take free stamps: history stamps are no longer part
/// of the restore stamp (L-63), so an entry or a removal marker of either side can sit at
/// or just past it. An entry under a removed stamp would be dropped by the next merge, and
/// one sharing a stamp would be removed together with the other.
#[test]
fn a_replaced_value_is_recorded_past_a_used_or_removed_history_stamp() {
    let now = T0 + HOUR;
    let mut a = vault_a_at_4();
    let mut item = sample_item(1, T0);
    item.fields
        .push(Field::new("pin", FieldKind::Pin, secret("1111"), T0));
    // Stamped ahead of the clock the restore will run under: one entry at the restore
    // stamp, and one right after it that the user then deletes.
    for (value, replaced_at) in [("ahead", now), ("ahead and deleted", now + 1)] {
        item.history.push(vault_core::HistoryEntry {
            value: secret(value),
            replaced_at,
            field_id: None,
            rev: None,
        });
    }
    let id = a.insert(item, T0);
    a.remove_history_entry(id, now + 1, T0 + 1).unwrap();
    let backup = reopen(&a, dev_a());
    a.set_field_named(id, "password", secret("x"), T0 + 2)
        .unwrap();
    a.set_field_named(id, "pin", secret("2"), T0 + 3).unwrap();
    let before = reopen(&a, dev_a());

    let report = a
        .restore_content_from(&backup, RestoreSource::SameKey, now)
        .unwrap();
    let item = a.get(id).unwrap();
    assert_eq!(item.modified_at, now, "history stamps do not lift the item");
    // `now` is used and `now + 1` is removed: the two replaced values land on the next two.
    assert_eq!(
        history_values(&a, id)[..3],
        [
            ("2".to_owned(), now + 3),
            ("x".to_owned(), now + 2),
            ("ahead".to_owned(), now)
        ]
    );
    assert_eq!(report.stamp, now + 3, "the greatest stamp written");
    assert_eq!(item.removed_history, vec![now + 1]);
    assert_wins_over(&a, &before);
    assert!(!a.merge_from(&before).unwrap().changed());
}

/// What still refuses (L-63 narrowed the test, it did not remove it): the greatest stamp
/// as an item, attribute, field, field-marker or attachment stamp of an item the backup
/// holds. `an_item_at_the_last_stamp_refuses_the_restore_whole` covers a field stamp on
/// the current side.
#[test]
fn every_other_stamp_at_the_ceiling_still_refuses_the_restore() {
    type Plant = fn(&mut Item);
    let plant: [(&str, Plant); 9] = [
        ("field", |i| i.fields[1].modified_at = u64::MAX),
        ("title", |i| i.title_modified_at = Some(u64::MAX)),
        ("icon", |i| i.icon_modified_at = Some(u64::MAX)),
        ("field marker", |i| {
            i.removed_fields.push(vault_core::FieldTombstone {
                id: Uuid::from_u128(0x63),
                removed_at: u64::MAX,
            });
        }),
        ("favorite", |i| i.favorite_modified_at = Some(u64::MAX)),
        ("tags", |i| i.tags_modified_at = Some(u64::MAX)),
        ("deleted_at", |i| i.deleted_at = Some(u64::MAX)),
        ("attachment added_at", |i| {
            let mut r = new_ref("a.bin", 1, T0).unwrap();
            r.added_at = u64::MAX;
            i.attachments.push(r);
        }),
        ("attachment removal marker", |i| {
            i.removed_attachments.push(vault_core::AttachmentTombstone {
                id: Uuid::from_u128(0x64),
                removed_at: u64::MAX,
            });
        }),
    ];
    for (what, plant) in plant {
        // On the current side, and on the backup's side.
        for in_backup in [false, true] {
            let (mut a, poisoned, _) = vault_with_a_history_stamp_at_the_ceiling();
            let mut backup = reopen(&a, dev_a());
            let side = if in_backup { &mut backup } else { &mut a };
            side.update(poisoned, T0 + 1, plant).unwrap();
            let backup = reopen(&backup, dev_a());
            let before = records(&a);
            assert_eq!(
                a.restore_content_from(&backup, RestoreSource::SameKey, T0 + HOUR),
                Err(VaultError::RestoreRefused(RestoreRefusal::StampExhausted)),
                "{what} stamp, in the backup: {in_backup}"
            );
            assert_eq!(records(&a), before, "all or nothing");
        }
    }
}

/// The documented edge (03 §4, "Stated limits"): a restore's free-stamp walk for a history
/// entry ends on a deleted-history marker at the greatest value and records nothing. Pinned as
/// the current behaviour: the restore is `Ok` and the replaced value is in no history.
#[test]
fn a_free_stamp_walk_ending_on_a_removed_marker_at_the_ceiling_records_nothing() {
    let (mut a, poisoned, _) = vault_with_a_history_stamp_at_the_ceiling();
    a.remove_history_entry(poisoned, u64::MAX, T0 + 1).unwrap();
    assert_eq!(a.get(poisoned).unwrap().removed_history, vec![u64::MAX]);
    let backup = reopen(&a, dev_a());
    a.set_field_named(
        poisoned,
        "password",
        secret("replaced by the restore"),
        T0 + 2,
    )
    .unwrap();

    // A clock at the greatest value: the restore stamp, and the walk, start on the marker.
    let report = a
        .restore_content_from(&backup, RestoreSource::SameKey, u64::MAX)
        .expect("restore is accepted");
    assert_eq!(report.restored, 1);
    assert_eq!(value(&a, poisoned, "password"), "p\u{e4}ss-1-hunter2");
    assert!(
        history_values(&a, poisoned)
            .iter()
            .all(|(v, _)| v != "replaced by the restore"),
        "the replaced value is recorded nowhere: {:?}",
        history_values(&a, poisoned)
            .iter()
            .map(|(_, at)| *at)
            .collect::<Vec<_>>()
    );
    assert_eq!(a.get(poisoned).unwrap().removed_history, vec![u64::MAX]);
}

#[test]
fn a_peer_edit_after_the_restore_wins_for_what_it_touched() {
    let (mut a, ids) = vault_a(1);
    let id = ids[0];
    let backup = reopen(&a, dev_a());
    a.set_field_named(id, "password", secret("after the backup"), T0 + 10)
        .unwrap();
    a.set_field_named(id, "username", secret("after the backup"), T0 + 10)
        .unwrap();
    // One peer has not seen the restore yet; another will have.
    let mut unaware = reopen(&a, dev_b());
    let now = T0 + HOUR;
    a.restore_content_from(&backup, RestoreSource::SameKey, now)
        .unwrap();
    let mut aware = reopen(&a, dev_b());

    // Stamped after the restore without having seen it: that field wins, the rest stays.
    unaware
        .set_field_named(id, "username", secret("unaware, later"), now + 10)
        .unwrap();
    let mut merged = reopen(&a, dev_a());
    merged.merge_from(&unaware).unwrap();
    assert_eq!(value(&merged, id, "username"), "unaware, later");
    assert_eq!(value(&merged, id, "password"), "p\u{e4}ss-0-hunter2");

    // Having seen it, even under a clock that is behind: every write stamps past `t`.
    aware
        .set_field_named(id, "password", secret("aware, later"), 5)
        .unwrap();
    aware.delete(id, 6).unwrap();
    a.merge_from(&aware).unwrap();
    assert!(a.get(id).unwrap().is_trashed());
    assert_eq!(value(&a, id, "password"), "aware, later");
}

#[test]
fn restoring_the_same_backup_twice_gives_the_same_content() {
    let (mut a, ids) = vault_a(3);
    let backup = reopen(&a, dev_a());
    a.set_field_named(ids[0], "password", secret("after the backup"), T0 + 10)
        .unwrap();
    a.delete(ids[1], T0 + 20).unwrap();
    let created = a.insert(sample_item(8, T0 + 30), T0 + 30);

    let first = a
        .restore_content_from(&backup, RestoreSource::SameKey, T0 + HOUR)
        .unwrap();
    assert_eq!(
        (
            first.restored,
            first.revived,
            first.trashed,
            first.unchanged
        ),
        (1, 1, 1, 1)
    );
    let (shown, history) = (visible_of(&a), history_values(&a, ids[0]));
    let once = reopen(&a, dev_a());

    // Same instant or later: the same content under a later stamp, nothing new in history.
    let second = a
        .restore_content_from(&backup, RestoreSource::SameKey, T0 + HOUR)
        .unwrap();
    assert_eq!(
        second,
        RestoreReport {
            unchanged: 3,
            // Each item one past what the first restore wrote for it; the edited one
            // holds a history entry at the first stamp like its fields.
            stamp: T0 + HOUR + 1,
            ..RestoreReport::default()
        }
    );
    assert_eq!(visible_of(&a), shown);
    assert_eq!(history_values(&a, ids[0]), history);
    assert!(a.get(created).unwrap().is_trashed());
    assert!(a.get(ids[0]).unwrap().modified_at > once.get(ids[0]).unwrap().modified_at);
    assert_wins_over(&a, &once);
}

#[test]
fn an_empty_backup_moves_everything_to_the_trash_and_an_empty_vault_takes_everything() {
    let (full, ids) = vault_a(2);
    let mut empty = reopen(&full, dev_a());
    empty.purge_tombstones_older_than(0);
    for id in &ids {
        empty.delete(*id, T0 + 1).unwrap();
    }
    assert_eq!(empty.purge_tombstones_older_than(u64::MAX), 2);

    let mut a = reopen(&full, dev_a());
    let report = a
        .restore_content_from(&empty, RestoreSource::SameKey, T0 + HOUR)
        .unwrap();
    assert_eq!(report.trashed, 2);
    assert_eq!(a.items().count(), 0);
    assert_eq!(a.deleted_items().count(), 2);

    let report = empty
        .restore_content_from(&full, RestoreSource::SameKey, T0 + HOUR)
        .unwrap();
    assert_eq!(report.revived, 2);
    assert_eq!(visible_of(&empty), visible_of(&full));
}

// ---------------------------------------------------------------------------------------
// Property: for random histories on two or three devices, and a backup that is some earlier
// state of the restoring device plus, sometimes, edits that state alone ever saw (an
// Unsaved copy), the restored vault merged with any state from before the restore, in
// either direction, shows the restored content; every item is stamped on its own.
// ---------------------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum Op {
    Insert { slot: u8 },
    Title { item: u8, t: u8 },
    Favorite { item: u8, v: bool },
    Tags { item: u8, tags: Vec<u8> },
    Icon { item: u8, icon: Option<u8> },
    ImageIcon { item: u8, n: u8 },
    SetField { item: u8, field: u8, v: u8 },
    AddField { item: u8, slot: u8, v: u8 },
    RemoveField { item: u8, field: u8 },
    RemoveHistory { item: u8, n: u8 },
    ClearHistory { item: u8 },
    Attach { item: u8, slot: u8 },
    Detach { item: u8, n: u8 },
    Reseal { item: u8 },
    Delete { item: u8 },
    Recover { item: u8 },
    Purge { item: u8 },
    Merge { from: u8 },
}

#[derive(Debug, Clone)]
struct Step {
    dev: u8,
    dt: i16,
    op: Op,
}

fn op_strategy() -> impl Strategy<Value = Op> {
    prop_oneof![
        2 => (0u8..3).prop_map(|slot| Op::Insert { slot }),
        2 => (any::<u8>(), 0u8..4).prop_map(|(item, t)| Op::Title { item, t }),
        1 => (any::<u8>(), any::<bool>()).prop_map(|(item, v)| Op::Favorite { item, v }),
        1 => (any::<u8>(), prop::collection::vec(0u8..4, 0..3))
            .prop_map(|(item, tags)| Op::Tags { item, tags }),
        1 => (any::<u8>(), prop::option::of(0u8..3))
            .prop_map(|(item, icon)| Op::Icon { item, icon }),
        2 => (any::<u8>(), any::<u8>()).prop_map(|(item, n)| Op::ImageIcon { item, n }),
        5 => (any::<u8>(), any::<u8>(), 0u8..4)
            .prop_map(|(item, field, v)| Op::SetField { item, field, v }),
        2 => (any::<u8>(), 0u8..3, 0u8..4)
            .prop_map(|(item, slot, v)| Op::AddField { item, slot, v }),
        2 => (any::<u8>(), any::<u8>())
            .prop_map(|(item, field)| Op::RemoveField { item, field }),
        2 => (any::<u8>(), any::<u8>()).prop_map(|(item, n)| Op::RemoveHistory { item, n }),
        1 => any::<u8>().prop_map(|item| Op::ClearHistory { item }),
        2 => (any::<u8>(), 0u8..3).prop_map(|(item, slot)| Op::Attach { item, slot }),
        1 => (any::<u8>(), any::<u8>()).prop_map(|(item, n)| Op::Detach { item, n }),
        2 => any::<u8>().prop_map(|item| Op::Reseal { item }),
        2 => any::<u8>().prop_map(|item| Op::Delete { item }),
        1 => any::<u8>().prop_map(|item| Op::Recover { item }),
        1 => any::<u8>().prop_map(|item| Op::Purge { item }),
        4 => any::<u8>().prop_map(|from| Op::Merge { from }),
    ]
}

/// Device count, clock skews, the script, after how many steps the backup is taken (of
/// device 0's vault), the edits only the backup ever saw (none: the backup is an ancestor
/// of the current vault) and the restoring clock (often far behind the stamps in use).
type Scenario = (u8, Vec<u64>, Vec<Step>, usize, Vec<(i16, Op)>, u64);

fn scenario() -> impl Strategy<Value = Scenario> {
    (2u8..=3).prop_flat_map(|n| {
        let steps = prop::collection::vec(
            (0..n, -30i16..120, op_strategy()).prop_map(|(dev, dt, op)| Step { dev, dt, op }),
            0..=30,
        );
        let unsaved = prop_oneof![
            Just(Vec::new()),
            prop::collection::vec((-30i16..120, op_strategy()), 1..=6),
        ];
        (
            Just(n),
            prop::collection::vec(0u64..2_000, 3),
            steps,
            0usize..=30,
            unsaved,
            prop_oneof![0u64..10, 0u64..8_000],
        )
    })
}

fn base_kek() -> SecretVec<u8> {
    SecretVec::new(vec![0x5A; 32])
}

/// A saved vault with two items and an `enclave` slot under [`base_kek`], and that slot's
/// id: every copy of the property is opened through the slot, so a case runs no Argon2.
fn base() -> &'static (Vec<u8>, Uuid) {
    static BASE: OnceLock<(Vec<u8>, Uuid)> = OnceLock::new();
    BASE.get_or_init(|| {
        let mut v = new_vault();
        v.set_device_id(sim_dev(0));
        for i in 0..2u64 {
            let mut item = sample_item(i, 1_000);
            item.id = Uuid::from_u128(0xB000 + u128::from(i));
            for (j, f) in item.fields.iter_mut().enumerate() {
                f.id = Uuid::from_u128((u128::from(i + 1) << 32) | j as u128);
            }
            v.insert(item, 1_000);
        }
        let slot = v.add_enclave_slot(&base_kek(), 1);
        (v.serialize(), slot)
    })
}

fn sim_dev(d: usize) -> Uuid {
    Uuid::from_u128(0xD000 + d as u128)
}

fn open(bytes: &[u8], device: Uuid) -> UnlockedVault {
    let locked = LockedVault::parse(bytes).expect("own file parses");
    // The one enclave slot of the file: the base's, or the one added again after the
    // key replacement of the second property (a rotation drops enclave slots).
    let (slot, _) = locked
        .slots()
        .find(|(_, kind)| *kind == SlotKind::Enclave)
        .expect("an enclave slot");
    let mut v = locked
        .unlock_with_kek(slot, &base_kek())
        .expect("own file opens");
    v.set_device_id(device);
    v
}

fn dup(v: &UnlockedVault) -> UnlockedVault {
    open(&v.serialize(), v.device_id())
}

/// A deterministic attachment id that no other step, slot or item produces.
fn attachment_id(kind: u128, seq: usize, slot: usize, item: Uuid) -> Uuid {
    Uuid::from_u128(
        (kind << 100)
            | ((seq as u128) << 48)
            | ((slot as u128) << 32)
            | (item.as_u128() & 0xFFFF_FFFF),
    )
}

/// Apply one step to `devs[step.dev]` at its own clock.
fn apply(devs: &mut [UnlockedVault], clocks: &mut [u64], seq: usize, step: &Step) {
    let d = usize::from(step.dev);
    clocks[d] = clocks[d].saturating_add_signed(i64::from(step.dt)).max(1);
    if let Op::Merge { from } = &step.op {
        let from = usize::from(*from) % devs.len();
        if from != d {
            let other = dup(&devs[from]);
            devs[d].merge_from(&other).unwrap();
        }
        return;
    }
    apply_op(&mut devs[d], d as u128, clocks[d], seq, &step.op);
}

/// Apply one edit to `v` at `now`. `who` keeps the ids made here apart from every other
/// writer's (ids are random in the app); `seq` does the same for attachment ids, which
/// are never reused. Errors (an unknown field, a live item given to `recover`, ..) are
/// legal outcomes of a random script; `Merge` is the caller's.
fn apply_op(v: &mut UnlockedVault, who: u128, now: u64, seq: usize, op: &Op) {
    let ids: Vec<Uuid> = v.items_including_deleted().map(|i| i.id).collect();
    let pick = |sel: u8| (!ids.is_empty()).then(|| ids[usize::from(sel) % ids.len()]);
    let nth = |len: usize, sel: u8| (len > 0).then(|| usize::from(sel) % len);
    let _ = match op {
        Op::Insert { slot } => {
            let id = Uuid::from_u128((1 << 64) | (0xC000 + (who << 4) + u128::from(*slot)));
            if v.get(id).is_none() {
                let mut item = sample_item(u64::from(*slot), now);
                item.id = id;
                for (j, f) in item.fields.iter_mut().enumerate() {
                    f.id = Uuid::from_u128((id.as_u128() << 8) | j as u128);
                }
                v.insert(item, now);
            }
            Ok(())
        }
        Op::Title { item, t } => pick(*item).map_or(Ok(()), |id| {
            v.update(id, now, |i| i.title = format!("title{t}"))
        }),
        Op::Favorite { item, v: fav } => {
            pick(*item).map_or(Ok(()), |id| v.update(id, now, |i| i.favorite = *fav))
        }
        Op::Tags { item, tags } => pick(*item).map_or(Ok(()), |id| {
            v.update(id, now, |i| {
                i.tags = tags.iter().map(|t| format!("g{t}")).collect();
            })
        }),
        Op::Icon { item, icon } => pick(*item).map_or(Ok(()), |id| {
            v.update(id, now, |i| {
                i.icon = icon.map(|n| ItemIcon::new("symbol", format!("i{n}")));
            })
        }),
        // An image icon names one of the item's attachments, or nothing at all.
        Op::ImageIcon { item, n } => pick(*item).map_or(Ok(()), |id| {
            let refs = &v.get(id).unwrap().attachments;
            let target =
                nth(refs.len(), *n).map_or(Uuid::from_u128(u128::from(*n)), |k| refs[k].id);
            v.update(id, now, |i| {
                i.icon = Some(ItemIcon::new("image", target.to_string()));
            })
        }),
        Op::SetField {
            item,
            field,
            v: val,
        } => pick(*item).map_or(Ok(()), |id| {
            let fields = &v.get(id).unwrap().fields;
            match nth(fields.len(), *field) {
                Some(n) => {
                    let fid = fields[n].id;
                    v.set_field(id, fid, secret(format!("val{val}")), now)
                }
                None => Ok(()),
            }
        }),
        Op::AddField { item, slot, v: val } => pick(*item).map_or(Ok(()), |id| {
            let fid = Uuid::from_u128(
                (1 << 100) | ((id.as_u128() & 0xFFFF_FFFF) << 16) | (who << 8) | u128::from(*slot),
            );
            if v.get(id).unwrap().field_by_id(fid).is_some() {
                return Ok(());
            }
            v.update(id, now, |i| {
                let mut f = Field::new("added", FieldKind::Text, secret(format!("val{val}")), now);
                f.id = fid;
                i.fields.push(f);
            })
        }),
        Op::RemoveField { item, field } => pick(*item).map_or(Ok(()), |id| {
            let fields = &v.get(id).unwrap().fields;
            match nth(fields.len(), *field) {
                Some(n) => {
                    let fid = fields[n].id;
                    v.remove_field(id, fid, now)
                }
                None => Ok(()),
            }
        }),
        Op::RemoveHistory { item, n } => pick(*item).map_or(Ok(()), |id| {
            let history = &v.get(id).unwrap().history;
            match nth(history.len(), *n) {
                Some(n) => {
                    let at = history[n].replaced_at;
                    v.remove_history_entry(id, at, now)
                }
                None => Ok(()),
            }
        }),
        Op::ClearHistory { item } => pick(*item).map_or(Ok(()), |id| v.clear_history(id, now)),
        Op::Attach { item, slot } => pick(*item).map_or(Ok(()), |id| {
            let mut r = new_ref("file", 3, now).unwrap();
            r.id = attachment_id(2, seq, usize::from(*slot), id);
            v.add_attachment_ref(id, r, now)
        }),
        Op::Detach { item, n } => pick(*item).map_or(Ok(()), |id| {
            let refs = &v.get(id).unwrap().attachments;
            match nth(refs.len(), *n) {
                Some(n) => {
                    let aid = refs[n].id;
                    v.remove_attachment_ref(id, aid, now)
                }
                None => Ok(()),
            }
        }),
        // What a key replacement does to one item: every reference under a new id, the
        // old id marked, everything else carried over, an image icon repointed.
        Op::Reseal { item } => pick(*item).map_or(Ok(()), |id| {
            let refs = &v.get(id).unwrap().attachments;
            let swaps: Vec<(Uuid, Uuid, AttachmentRef)> = refs
                .iter()
                .enumerate()
                .map(|(k, old)| {
                    let mut fresh = resealed(old, now);
                    fresh.id = attachment_id(3, seq, k, id);
                    (id, old.id, fresh)
                })
                .collect();
            v.replace_attachment_refs(&swaps, now)
        }),
        Op::Delete { item } => pick(*item).map_or(Ok(()), |id| v.delete(id, now)),
        Op::Recover { item } => pick(*item).map_or(Ok(()), |id| v.recover(id, now)),
        Op::Purge { item } => pick(*item).map_or(Ok(()), |id| v.delete_permanently(id, now)),
        Op::Merge { .. } => Ok(()),
    };
}

/// The current item's references that are re-sealed successors of the backup reference
/// `old`, by the rule as `restore_content_from` describes it.
fn successors(backup: &Item, current: Option<&Item>, old: &AttachmentRef) -> Vec<Uuid> {
    let marks = |i: &Item, id: Uuid| i.removed_attachments.iter().any(|m| m.id == id);
    let Some(c) = current.filter(|c| marks(c, old.id)) else {
        return Vec::new();
    };
    c.attachments
        .iter()
        .filter(|cur| {
            backup.attachment(cur.id).is_none()
                && !marks(backup, cur.id)
                && !marks(c, cur.id)
                && (cur.name.as_str(), cur.size, cur.added_at, &cur.extras)
                    == (old.name.as_str(), old.size, old.added_at, &old.extras)
        })
        .map(|cur| cur.id)
        .collect()
}

/// The attachment rule, written out again from its description: the backup's references
/// whose id carries no marker on either item (under another vault key only those the
/// current vault, `held`, still holds), plus every successor.
fn expected_refs(backup: &Item, current: Option<&Item>, held: Option<&[Uuid]>) -> Vec<Uuid> {
    let marks = |i: &Item, id: Uuid| i.removed_attachments.iter().any(|m| m.id == id);
    let marked = |id: Uuid| marks(backup, id) || current.is_some_and(|c| marks(c, id));
    let mut ids: Vec<Uuid> = backup
        .attachments
        .iter()
        .map(|a| a.id)
        .filter(|id| !marked(*id) && held.is_none_or(|held| held.contains(id)))
        .collect();
    for old in &backup.attachments {
        ids.extend(successors(backup, current, old));
    }
    ids.sort();
    ids.dedup();
    ids
}

/// The icon rule: the backup's icon, an image value following a unique successor.
fn expected_icon(
    backup: &Item,
    current: Option<&Item>,
) -> Option<(String, String, Option<String>)> {
    let icon = backup.icon.as_ref()?;
    let mut value = icon.value.clone();
    if icon.kind == "image"
        && let Ok(id) = Uuid::parse_str(&icon.value)
        && let Some(old) = backup.attachment(id)
        && let [only] = successors(backup, current, old)[..]
    {
        value = only.to_string();
    }
    Some((icon.kind.clone(), value, icon.color.clone()))
}

/// The greatest stamp on an item that the merge compares with another (everything but
/// `created_at`), listed here independently of the implementation.
fn newest_stamp(i: &Item) -> u64 {
    let mut stamps = vec![i.modified_at];
    stamps.extend(i.deleted_at);
    stamps.extend(i.title_modified_at);
    stamps.extend(i.favorite_modified_at);
    stamps.extend(i.tags_modified_at);
    stamps.extend(i.icon_modified_at);
    stamps.extend(i.fields.iter().map(|f| f.modified_at));
    stamps.extend(i.history.iter().map(|h| h.replaced_at));
    stamps.extend(i.removed_history.iter().copied());
    stamps.extend(i.removed_fields.iter().map(|m| m.removed_at));
    stamps.extend(i.attachments.iter().map(|a| a.added_at));
    stamps.extend(i.removed_attachments.iter().map(|m| m.removed_at));
    stamps.into_iter().max().unwrap()
}

/// The precondition of the guarantee, per item (see "What the stamp guarantees" on
/// `restore_content_from`): the pre-restore vault or the backup holds a trace (the thing
/// itself or its removal marker) of every field and attachment of the older state `p`, and
/// `p` removed no attachment the restored item holds. What they hold no trace of is an
/// addition (or an attachment removal) no marker of the restore can name.
fn traceable(p: &Item, current: Option<&Item>, backup: Option<&Item>, restored: &Item) -> bool {
    let known = [current, backup];
    let knows_field = |id: Uuid| {
        known
            .iter()
            .flatten()
            .any(|i| i.field_by_id(id).is_some() || i.removed_fields.iter().any(|m| m.id == id))
    };
    let knows_ref = |id: Uuid| {
        known
            .iter()
            .flatten()
            .any(|i| i.attachment(id).is_some() || i.removed_attachments.iter().any(|m| m.id == id))
    };
    p.fields.iter().all(|f| knows_field(f.id))
        && p.attachments.iter().all(|a| knows_ref(a.id))
        && p.removed_attachments
            .iter()
            .all(|m| restored.attachment(m.id).is_none())
}

const CASES: u32 = 48;

/// Case count: `VAULT_PROPTEST_CASES` if set and parsable, else [`CASES`].
fn cases() -> u32 {
    std::env::var("VAULT_PROPTEST_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(CASES)
}

/// The law of both properties below. `other_key`: the restoring device replaces its vault
/// key (re-sealing every attachment) after the backup and every older state, and restores
/// with [`RestoreSource::OtherKey`].
fn restore_law(scenario: Scenario, other_key: bool) -> Result<(), TestCaseError> {
    let (n, skews, steps, backup_at, unsaved, now) = scenario;
    let n = usize::from(n);
    let mut devs: Vec<UnlockedVault> = (0..n).map(|d| open(&base().0, sim_dev(d))).collect();
    let mut clocks: Vec<u64> = (0..n).map(|d| 2_000 + skews[d]).collect();
    // Every state any device was ever in: all of them are "before the restore".
    let mut older: Vec<UnlockedVault> = vec![dup(&devs[0])];
    let (mut backup, mut backup_clock) = (dup(&devs[0]), clocks[0]);
    for (k, step) in steps.iter().enumerate() {
        if k == backup_at {
            (backup, backup_clock) = (dup(&devs[0]), clocks[0]);
        }
        apply(&mut devs, &mut clocks, k, step);
        older.push(dup(&devs[usize::from(step.dev)]));
    }
    // An Unsaved copy: edits made on the restoring device that no saved file and no
    // other device ever got. The backup is then no ancestor of the current vault.
    for (k, (dt, op)) in unsaved.iter().enumerate() {
        backup_clock = backup_clock.saturating_add_signed(i64::from(*dt)).max(1);
        apply_op(&mut backup, 9, backup_clock, 64 + k, op);
    }
    // As the caller passes it: fresh from its file.
    let backup = dup(&backup);
    // The restoring device has merged every other device's file.
    for d in 1..n {
        let other = dup(&devs[d]);
        devs[0].merge_from(&other).unwrap();
        older.push(other);
    }
    let source = if other_key {
        // The key is replaced after the backup, as vault-sync does it: every reference
        // re-sealed under a new id, the old ids marked, a new vault key. The state from
        // just before is one more older state.
        older.push(dup(&devs[0]));
        let swaps: Vec<(Uuid, Uuid, AttachmentRef)> = devs[0]
            .attachment_refs()
            .enumerate()
            .map(|(k, (item, old))| {
                let mut fresh = resealed(old, clocks[0]);
                fresh.id = attachment_id(4, k, 0, item);
                (item, old.id, fresh)
            })
            .collect();
        devs[0]
            .replace_attachment_refs_and_rotate(&swaps, &pw(), None, None, clocks[0] + 1)
            .unwrap();
        devs[0].add_enclave_slot(&base_kek(), clocks[0] + 2);
        prop_assert_ne!(devs[0].local_state_tag(), backup.local_state_tag());
        RestoreSource::OtherKey
    } else {
        RestoreSource::SameKey
    };
    let current = dup(&devs[0]);
    let held: Vec<Uuid> = current.attachment_ids().collect();
    let held = other_key.then_some(held.as_slice());
    let mut restored = dup(&devs[0]);
    let report = restored.restore_content_from(&backup, source, now).unwrap();
    prop_assert_eq!(restored.header(), current.header());
    // The file it saves opens, and holds what memory holds.
    let restored = dup(&restored);

    // 1. The backup decides what is live, and what a live item holds.
    let mut live = 0;
    for item in restored.items_including_deleted() {
        let (was, mut shown) = (backup.get(item.id), visible(item));
        match was.map(visible) {
            Some(mut b) if b.state != State::Purged => {
                // References and an image icon follow their own rules; everything
                // else is the backup's.
                let was = was.unwrap();
                let want = expected_refs(was, current.get(item.id), held);
                let mut got = std::mem::take(&mut shown.attachments);
                got.sort();
                prop_assert_eq!(got, want, "references of item {}", item.id);
                b.attachments.clear();
                b.icon = expected_icon(was, current.get(item.id));
                live += usize::from(b.state == State::Live);
                prop_assert_eq!(shown, b, "item {}", item.id);
            }
            _ => prop_assert!(item.is_deleted(), "item {} is not in the backup", item.id),
        }
    }
    prop_assert_eq!(report.restored + report.revived + report.unchanged, live);
    prop_assert_eq!(restored.items().count(), live);

    // 2. Every item is stamped on its own: one past the newest stamp either vault
    //    holds for it, or the clock; the report carries the greatest stamp written.
    let mut greatest = now;
    for item in restored.items_including_deleted() {
        // A purged shell is not written.
        if visible(item).state == State::Purged {
            continue;
        }
        let newest = [current.get(item.id), backup.get(item.id)]
            .into_iter()
            .flatten()
            .map(newest_stamp)
            .max()
            .unwrap();
        let t = now.max(newest + 1);
        prop_assert_eq!(item.modified_at, t, "stamp of item {}", item.id);
        if backup
            .get(item.id)
            .is_some_and(|b| visible(b).state != State::Purged)
        {
            prop_assert!(item.fields.iter().all(|f| f.modified_at == t));
            prop_assert!(item.removed_fields.iter().all(|m| m.removed_at == t));
        }
        greatest = greatest.max(newest_stamp(item));
    }
    prop_assert_eq!(report.stamp, greatest);

    // 3. Merging the pre-restore vault changes nothing at all.
    let mut again = dup(&restored);
    prop_assert!(!again.merge_from(&current).unwrap().changed());

    // 4. Any older state, both directions: every restored or trashed item shows what
    //    the restore left.
    let expected = visible_of(&restored);
    older.push(dup(&current));
    older.push(dup(&backup));
    for p in &older {
        let mut ours = dup(&restored);
        ours.merge_from(p).unwrap();
        let mut theirs = dup(p);
        theirs.merge_from(&restored).unwrap();
        // No merge with the restored vault leaves a reference beside its own marker
        // (the pair `update` refuses), on any item.
        for item in ours
            .items_including_deleted()
            .chain(theirs.items_including_deleted())
        {
            for a in &item.attachments {
                prop_assert!(
                    !item.removed_attachments.iter().any(|m| m.id == a.id),
                    "item {} holds reference {} beside its own marker",
                    item.id,
                    a.id
                );
            }
        }
        for (id, want) in &expected {
            // A purged shell is left to the ordinary rules.
            if want.state == State::Purged {
                continue;
            }
            if let Some(old) = p.get(*id)
                && !traceable(
                    old,
                    current.get(*id),
                    backup.get(*id),
                    restored.get(*id).unwrap(),
                )
            {
                continue;
            }
            prop_assert_eq!(
                &visible(ours.get(*id).unwrap()),
                want,
                "restored <- older, {}",
                id
            );
            prop_assert_eq!(
                &visible(theirs.get(*id).unwrap()),
                want,
                "older <- restored, {}",
                id
            );
        }
    }

    // 5. Twice is the same content.
    let mut twice = dup(&restored);
    twice.restore_content_from(&backup, source, now).unwrap();
    prop_assert_eq!(visible_of(&twice), expected);
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(cases()))]

    #[test]
    fn a_restored_vault_wins_over_every_state_from_before_the_restore(s in scenario()) {
        restore_law(s, false)?;
    }

    /// The same law across a key replacement (one Argon2 run per case for the rotation).
    #[test]
    fn a_restore_across_a_key_replacement_wins_over_every_state_from_before_it(s in scenario()) {
        restore_law(s, true)?;
    }
}
