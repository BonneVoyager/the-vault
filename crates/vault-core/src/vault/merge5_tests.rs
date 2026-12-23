//! The format 5 item merge (`docs/format-5-design.md` §4, §6) and what it compares with.
//! In-crate, because the item merge at 5 and the ids are crate-private. An id is compared,
//! never printed: `assert!`, not `assert_eq!`, wherever one is.

use ciborium::Value;
use proptest::prelude::*;
use secrecy::ExposeSecret;

use super::format5_tests::{open, secret, titled};
use super::lineage::tests::same;
use super::merge::five::{merge_items, raise};
use super::merge::item_eq;
use super::write5_tests::{Op, apply, created, five, forged};
use super::*;
use crate::format::{VALUE_ID_VERSION as V5, encode_item_plain_for, field_tie_bytes};
use crate::item::{AttachmentTombstone, Field, FieldKind, FieldTombstone, HistoryTombstone, Rev};

#[test]
fn the_field_tie_bytes_are_the_written_field_with_its_rev_and_without_its_lineage() {
    let (v, id, ..) = five();
    let mut item = v.items[&id].clone();
    let holds = |payload: &[u8], bytes: &[u8]| payload.windows(bytes.len()).any(|w| w == bytes);
    // A field without a lineage is written as exactly these bytes.
    let bare = field_tie_bytes(&item.fields[0]);
    assert!(item.fields[0].prior.is_empty() && holds(&encode_item_plain_for(V5, &item), &bare));
    // With one the writer's bytes change and these do not.
    item.fields[0].prior = vec![(forged(), 7)];
    assert!(!holds(&encode_item_plain_for(V5, &item), &bare));
    assert!(*field_tie_bytes(&item.fields[0]) == *bare);
    // The value's id is part of them.
    item.fields[0].rev = Some(forged());
    assert!(*field_tie_bytes(&item.fields[0]) != *bare);
}

/// Two devices holding the built vault of `write5_tests`, with the id of its `login` item
/// and of that item's password, the first field.
fn two() -> (UnlockedVault, UnlockedVault, Uuid, Uuid) {
    let ((mut a, id, pass, _), (mut b, ..)) = (five(), five());
    a.set_device_id(Uuid::from_u128(0xA));
    b.set_device_id(Uuid::from_u128(0xB));
    (a, b, id, pass)
}

/// [`two`] on the vault of `write5_tests::created`, made at 5 with no past below it.
fn two_created() -> (UnlockedVault, UnlockedVault, Uuid, Uuid) {
    let ((mut a, id, pass, _), (mut b, ..)) = (created(), created());
    a.set_device_id(Uuid::from_u128(0xA));
    b.set_device_id(Uuid::from_u128(0xB));
    (a, b, id, pass)
}

/// The same record, member for member and to the byte as format 5 writes it.
pub(super) fn identical(a: &Item, b: &Item) -> bool {
    let bytes = |i| encode_item_plain_for(V5, i);
    item_eq(a, b) && a.created_at == b.created_at && *bytes(a) == *bytes(b)
}

/// The item merge of the two copies of `id`, which may not depend on the direction.
fn merged(a: &UnlockedVault, b: &UnlockedVault, id: Uuid) -> Item {
    let (x, y) = (&a.items[&id], &b.items[&id]);
    let m = merge_items(x, y);
    assert!(identical(&m, &merge_items(y, x)));
    m
}

/// What a merge must leave: the normal form, every id, no entry ahead of its item.
fn settled(item: &Item) -> bool {
    let mut again = item.clone();
    lineage::normalize(&mut again);
    let behind = |h: &HistoryEntry| h.replaced_at <= item.modified_at;
    same(&again, item) && lineage::has_ids(item) && item.history.iter().all(behind)
}

#[test]
fn the_later_copy_of_a_field_is_kept_whole_and_the_lineages_are_joined() {
    let (mut a, mut b, id, pass) = two();
    let base = a.items[&id].fields[0].rev.clone().unwrap();
    a.set_field(id, pass, secret("p4"), 20_000).unwrap();
    b.update(id, 30_000, |i| i.fields[0].name = "secret".into())
        .unwrap();
    let set = a.items[&id].fields[0].rev.clone().unwrap();
    // The rename is the later write: the field is B's whole, the old value with it, and
    // the value A set is one it has beaten. Its own id is never in its lineage.
    let m = merged(&a, &b, id);
    let kept = m.field_by_id(pass).unwrap();
    assert!(kept.name == "secret" && kept.value.expose_secret() == "p3");
    assert!(kept.modified_at == 30_000 && kept.rev.as_ref() == Some(&base));
    assert!(kept.prior == [(set.clone(), 20_000)] && settled(&m));
    // A writes again, later: its copy is kept, with the renamed copy's value at the
    // greatest stamp seen for it, once.
    a.set_field(id, pass, secret("p5"), 40_000).unwrap();
    let m = merged(&a, &b, id);
    let kept = m.field_by_id(pass).unwrap();
    assert!(kept.name == "password" && kept.value.expose_secret() == "p5");
    assert!(kept.prior == [(base, 30_000), (set, 20_000)] && m.modified_at == 40_000);
    assert!(m.device_id == a.device_id() && settled(&m));
}

#[test]
fn at_one_stamp_the_greater_rev_wins_and_one_rev_falls_to_the_bytes_without_prior() {
    let (mut a, mut b, id, pass) = two();
    // B has the greater device id and, with an icon, the greater bytes; A the greater rev.
    a.set_field(id, pass, secret("left"), 20_000).unwrap();
    b.update(id, 20_000, |i| {
        (i.fields[0].value, i.fields[0].icon) = (secret("right"), Some("key".into()));
    })
    .unwrap();
    let plant = |v: &mut UnlockedVault, n| {
        v.items.get_mut(&id).unwrap().fields[0].rev = Some(Rev::from_bytes([n; 16]));
    };
    plant(&mut a, 0xF0);
    plant(&mut b, 0x0F);
    let (x, y) = (&a.items[&id].fields[0], &b.items[&id].fields[0]);
    assert!(x.modified_at == y.modified_at && *field_tie_bytes(x) < *field_tie_bytes(y));
    let m = merged(&a, &b, id);
    let kept = m.field_by_id(pass).unwrap();
    assert!(kept.value.expose_secret() == "left" && kept.icon.is_none());
    assert!(kept.prior[0] == (Rev::from_bytes([0x0F; 16]), 20_000));

    // One rev, a section edited on both sides at one stamp: the greater bytes, where the
    // lineage does not count. Counted, it would make the copy that must lose the greater.
    let (mut a, mut b, id, pass) = two();
    a.update(id, 20_000, |i| i.fields[0].section = Some("b".into()))
        .unwrap();
    b.update(id, 20_000, |i| i.fields[0].section = Some("a".into()))
        .unwrap();
    b.items.get_mut(&id).unwrap().fields[0].prior = vec![(forged(), 5)];
    let m = merged(&a, &b, id);
    let kept = m.field_by_id(pass).unwrap();
    assert!(kept.section.as_deref() == Some("b") && kept.prior == [(forged(), 5)]);
}

#[test]
fn attributes_the_item_winner_and_two_tombstones_tie_by_bytes_not_by_device() {
    let (mut a, mut b, id, _) = two();
    // A, the lesser device id, holds the greater tags and with them the greater payload;
    // B holds the greater title.
    a.update(id, 20_000, |i| {
        (i.title, i.tags) = ("aa".into(), vec!["y".into(), "z".into()]);
    })
    .unwrap();
    b.update(id, 20_000, |i| {
        (i.title, i.tags) = ("zz".into(), vec!["x".into()]);
    })
    .unwrap();
    let bytes = |v: &UnlockedVault| encode_item_plain_for(V5, &v.items[&id]);
    assert!(a.device_id() < b.device_id() && *bytes(&a) > *bytes(&b));
    let m = merged(&a, &b, id);
    assert!(m.title == "zz" && m.tags == ["y", "z"] && m.device_id == a.device_id());
    assert!(m.modified_at == 20_000 && m.title_modified_at == Some(20_000));
    // Two tombstones at one stamp: the greater payload whole, again the lesser device's.
    a.delete(id, 30_000).unwrap();
    b.delete(id, 30_000).unwrap();
    assert!(*bytes(&a) > *bytes(&b) && identical(&merged(&a, &b, id), &a.items[&id]));
    // One tombstone, unchanged: it wins unless the live copy was written after it.
    let (mut live, ..) = five();
    live.update(id, 30_000, |i| i.title = "at".into()).unwrap();
    assert!(merged(&a, &live, id).is_deleted());
    live.update(id, 30_001, |i| i.title = "after".into())
        .unwrap();
    let m = merged(&a, &live, id);
    assert!(!m.is_deleted() && m.title == "after" && m.modified_at == 30_001);
}

/// The stamps of the history entries holding `value`, in the order held (newest first).
fn stamps(item: &Item, value: &str) -> Vec<Millis> {
    let holds = |h: &&HistoryEntry| h.value.expose_secret() == value;
    let entries = item.history.iter().filter(holds);
    entries.map(|h| h.replaced_at).collect()
}

/// A device whose copy of the password is what a file from before format 5 gives: that
/// value at that stamp under its derived id, with no lineage.
fn stale(value: &str, at: Millis) -> UnlockedVault {
    let (mut v, id, pass, _) = five();
    let field = &mut v.items.get_mut(&id).unwrap().fields[0];
    (field.value, field.modified_at) = (secret(value), at);
    (field.rev, field.prior) = (Some(Rev::for_value(pass, value)), Vec::new());
    v
}

#[test]
fn an_ancestor_records_nothing_and_a_concurrent_copy_is_recorded_at_the_kept_stamp() {
    let (mut a, _, id, pass) = two();
    a.set_field(id, pass, secret("p4"), 20_000).unwrap();
    // B holds A's state as of now: `p4`, under the id A gave that value.
    let mut b = open(&a.serialize());
    b.set_device_id(Uuid::from_u128(0xB));
    a.set_field(id, pass, secret("p5"), 21_000).unwrap();
    a.set_field(id, pass, secret("p6"), 22_000).unwrap();
    // The item moves on without the field: the kept copy's stamp is not the item's.
    a.update(id, 25_000, |i| i.title = "later".into()).unwrap();
    // B's copy is an ancestor, two values back: nothing is recorded, and the record A
    // made when it replaced `p4` stays at its stamp. The result is A's item as it was.
    let m = merged(&a, &b, id);
    assert!(stamps(&m, "p4") == [21_000] && identical(&m, &a.items[&id]));
    // B writes a value of its own on an earlier clock: concurrent. It is recorded under
    // its own id for the field, at the stamp of the copy that superseded it.
    b.set_field(id, pass, secret("q"), 20_500).unwrap();
    let lost = b.items[&id].fields[0].rev.clone();
    let m = merged(&a, &b, id);
    let entry = m.history.iter().find(|h| h.value.expose_secret() == "q");
    let entry = entry.unwrap();
    assert!(entry.rev == lost && entry.replaced_at == 22_000 && entry.field_id == Some(pass));
    // The value both replaced is one entry, at the later of its two stamps.
    assert!(m.history.len() == 6 && stamps(&m, "p4") == [21_000] && settled(&m));
    // Folded in again, B's copy is in the lineage: an ancestor, recorded once.
    assert!(identical(&m, &merge_items(&m, &b.items[&id])));
    // A value written at format 5 is recorded even when the history holds that text: it
    // is another use of it. Only a copy from before format 5 is measured by its text.
    b.set_field(id, pass, secret("p2"), 20_700).unwrap();
    assert!(stamps(&merged(&a, &b, id), "p2") == [22_000, 2_002]);
}

#[test]
fn equal_values_and_a_copy_under_a_marker_record_nothing() {
    let (mut a, mut b, id, pass) = two();
    a.set_field(id, pass, secret("same"), 20_000).unwrap();
    b.set_field(id, pass, secret("same"), 15_000).unwrap();
    assert!(a.items[&id].fields[0].rev != b.items[&id].fields[0].rev);
    let m = merged(&a, &b, id);
    assert!(stamps(&m, "same").is_empty() && m.history.len() == 3);
    // A deletes the record of `p2`, an entry from before format 5, which marks the value's
    // own id as well: a device that still holds `p2` as its current value loses the field
    // and does not bring the value back.
    let (mut a, _, id, pass) = two();
    a.remove_history_entry(id, 2_002, 20_000).unwrap();
    let m = merged(&a, &stale("p2", 2_001), id);
    let kept = m.field_by_id(pass).unwrap();
    assert!(kept.value.expose_secret() == "p3" && stamps(&m, "p2").is_empty());
    assert!(kept.prior == [(Rev::for_value(pass, "p2"), 2_001)]);
}

#[test]
fn a_copy_from_before_format_5_is_recorded_at_its_own_stamp_unless_its_value_is_held() {
    let (mut a, _, id, pass) = two();
    // A value the vault has no record of: recorded under the copy's own stamp, not under
    // the kept copy's (2002), where it would rank above every older entry.
    let m = merged(&a, &stale("zz", 1_500), id);
    let oldest = m.history.last().unwrap();
    assert!(stamps(&m, "zz") == [1_500] && oldest.rev == Some(Rev::for_value(pass, "zz")));
    // A value the field's history holds is not recorded a second time,
    let m = merged(&a, &stale("p1", 2_000), id);
    assert!(stamps(&m, "p1") == [2_001] && m.history.len() == 2);
    // nor one held by an entry that names no field; an entry of another field is no
    // record of this one's value.
    let user = a.items[&id].fields[1].id;
    for (value, field) in [("free", None), ("other", Some(user))] {
        let mut entry = HistoryEntry::new(secret(value), 1_000, field);
        entry.rev = Some(Rev::random());
        a.items.get_mut(&id).unwrap().history.push(entry);
    }
    assert!(stamps(&merged(&a, &stale("free", 1_500), id), "free") == [1_000]);
    assert!(stamps(&merged(&a, &stale("other", 1_500), id), "other") == [1_500, 1_000]);
}

#[test]
fn beyond_a_full_lineage_a_copy_is_recorded_at_its_own_stamp() {
    // 34 writes fill the lineage; its oldest pair is at 20 001. The records are deleted,
    // so that the limit of ten does not hide where a loser lands.
    let (mut a, _, id, pass) = two();
    for n in 0..34 {
        let value = secret(&format!("v{n}"));
        a.set_field(id, pass, value, 20_000 + n).unwrap();
    }
    a.clear_history(id, 30_000).unwrap();
    let kept = &a.items[&id].fields[0];
    assert!(kept.prior.len() == 32 && kept.prior[31].1 == 20_001 && kept.modified_at == 20_033);
    let concurrent = |at| {
        let (_, mut b, ..) = two();
        b.set_field(id, pass, secret("q"), at).unwrap();
        b
    };
    // Older than every pair: its own stamp. At the oldest pair's stamp: inside the window.
    assert!(stamps(&merged(&a, &concurrent(15_000), id), "q") == [15_000]);
    assert!(stamps(&merged(&a, &concurrent(20_001), id), "q") == [20_033]);
    // A lineage that is not full has no window to be beyond.
    a.items.get_mut(&id).unwrap().fields[0].prior.truncate(31);
    assert!(stamps(&merged(&a, &concurrent(15_000), id), "q") == [20_033]);
}

#[test]
fn the_dropped_copys_kind_decides_and_a_removed_field_records_nothing() {
    let plain = |v: &mut UnlockedVault, id, now| {
        v.update(id, now, |i| {
            (i.fields[0].kind, i.fields[0].value) = (FieldKind::Text, secret("plain"));
        })
        .unwrap();
    };
    // A text copy loses to a password: text has no history.
    let (mut a, mut b, id, pass) = two();
    a.set_field(id, pass, secret("p4"), 20_000).unwrap();
    plain(&mut b, id, 15_000);
    assert!(stamps(&merged(&a, &b, id), "plain").is_empty());
    // A password copy loses to a text one: recorded.
    let (mut a, mut b, ..) = two();
    plain(&mut a, id, 20_000);
    b.set_field(id, pass, secret("q"), 15_000).unwrap();
    let m = merged(&a, &b, id);
    assert!(stamps(&m, "q") == [20_000] && m.fields[0].kind == FieldKind::Text);
    // A removal marker past both copies (no write leaves one beside its field, a hand-made
    // file can) takes the field, and what lost on it is not recorded.
    let marker = crate::item::FieldTombstone {
        id: pass,
        removed_at: 50_000,
    };
    let item = a.items.get_mut(&id).unwrap();
    item.removed_fields.push(marker);
    let m = merged(&a, &b, id);
    assert!(m.field_by_id(pass).is_none() && stamps(&m, "q").is_empty());
}

/// On two copies of a vault made at 5 ([`two_created`]) since 2026-12-22; until then on
/// [`two`].
#[test]
fn id_markers_are_capped_oldest_first_and_only_where_neither_side_holds_the_rev() {
    let (mut a, mut b, id, pass) = two_created();
    let rev = |n: u16| Rev::from_bytes(u128::from(n).to_be_bytes());
    let plant = |v: &mut UnlockedVault, count: u16| {
        let marker = |n: u16| (rev(n), Millis::from(n));
        let markers = (1..=count).map(marker);
        let item = v.items.get_mut(&id).unwrap();
        item.removed_history_ids = markers
            .map(|(rev, removed_at)| HistoryTombstone { rev, removed_at })
            .collect();
        lineage::normalize(item);
    };
    plant(&mut a, 262);
    // B still holds the entry the oldest marker names.
    let mut entry = HistoryEntry::new(secret("held"), 500, Some(pass));
    entry.rev = Some(rev(1));
    b.items.get_mut(&id).unwrap().history.push(entry);
    // And the second oldest names the value B's field holds now.
    b.items.get_mut(&id).unwrap().fields[0].rev = Some(rev(2));
    // One password field: 256. The six oldest that neither side holds go; the two held
    // ones stay, and the first removes its entry.
    let m = merged(&a, &b, id);
    let left: Vec<Millis> = m.removed_history_ids.iter().map(|t| t.removed_at).collect();
    let want: Vec<Millis> = (9..=262).rev().chain([2, 1]).collect();
    assert!(left == want && stamps(&m, "held").is_empty() && settled(&m));
    // The rule of 2026-12-19: a field-form marker is held while a side holds a DERIVED
    // entry of that field and value, which it removes; a random-id entry does not hold it.
    let form = Rev::for_value(pass, "old");
    for (derived, kept) in [
        (Rev::for_entry(pass, 400, "old"), true),
        (Rev::random(), false),
    ] {
        let (mut x, mut y) = (a.items[&id].clone(), b.items[&id].clone());
        let (rev, removed_at) = (form.clone(), 0);
        x.removed_history_ids
            .push(HistoryTombstone { rev, removed_at });
        let mut entry = HistoryEntry::new(secret("old"), 400, Some(pass));
        entry.rev = Some(derived);
        y.history.push(entry);
        let m = merge_items(&x, &y);
        let last = m.removed_history_ids.last().map(|t| t.rev.clone());
        assert!((last == Some(form.clone())) == kept && m.removed_history_ids.len() == 256);
        assert!(stamps(&m, "old").is_empty() == kept && settled(&m));
    }
    // Twenty-six password fields: 10 x (26 + 1).
    a.update(id, 20_000, |i| {
        let more = (0..25).map(|_| Field::new("p", FieldKind::Password, secret("x"), 0));
        i.fields.extend(more);
    })
    .unwrap();
    plant(&mut a, 275);
    assert!(merged(&a, &b, id).removed_history_ids.len() == 270);
}

/// What format 5 leaves as it was, on states planted at 5 (the attachment calls are
/// guarded there): a marker AT a reference's `added_at` or a field's stamp removes it, and
/// the two caps drop, oldest first, only markers whose field or reference neither side
/// holds, the item loser's copy counted.
#[test]
fn field_and_attachment_markers_keep_the_stamp_rule_and_the_caps_of_format_4() {
    let (mut a, mut b, id, _) = two();
    let (x, y) = (a.items.get_mut(&id).unwrap(), b.items.get_mut(&id).unwrap());
    // A, the item winner, removed the text field and a reference under the same id, each
    // at the stamp of the copy B still holds, and three markers more than either cap.
    x.modified_at += 1;
    let (user, at) = (x.fields.remove(1).id, y.fields[1].modified_at);
    let mut file = crate::attachment::new_ref("one", 3, at).unwrap();
    file.id = user;
    y.attachments = vec![file];
    let more = 1..=FIELD_TOMBSTONE_CAP.max(ATTACHMENT_TOMBSTONE_CAP) as u64 + 2;
    let marks = more.map(|n| (Uuid::from_u128(n.into()), at + n));
    for (id, removed_at) in [(user, at)].into_iter().chain(marks) {
        x.removed_fields.push(FieldTombstone { id, removed_at });
        x.removed_attachments
            .push(AttachmentTombstone { id, removed_at });
    }
    let m = merged(&a, &b, id);
    assert!(m.field_by_id(user).is_none() && m.attachments.is_empty() && settled(&m));
    // The oldest marker of each list stays, for what B holds; the three after it go.
    let (fields, files) = (&m.removed_fields, &m.removed_attachments);
    assert!(fields.len() == FIELD_TOMBSTONE_CAP && files.len() == ATTACHMENT_TOMBSTONE_CAP);
    let oldest = [Uuid::from_u128(4), user];
    let ends = |ids: Vec<Uuid>| ids.ends_with(&oldest);
    assert!(ends(fields.iter().map(|t| t.id).collect()));
    assert!(ends(files.iter().map(|t| t.id).collect()));
}

#[test]
fn an_item_the_write_rules_left_over_the_marker_cap_changes_when_merged_with_itself() {
    // 262 values set and the record of each deleted: 262 markers by the write rules
    // alone. No read and no write caps them (one item cannot know what a peer holds).
    let (mut v, id, pass, _) = five();
    for n in 0..262 {
        let value = secret(&format!("v{n}"));
        v.set_field(id, pass, value, 20_000 + 2 * n).unwrap();
        let newest = v.items[&id].history[0].rev.clone().unwrap();
        v.remove_history_entry_by_rev(id, &newest, 20_001 + 2 * n)
            .unwrap();
    }
    let a = open(&v.serialize()).items[&id].clone();
    assert!(a.removed_history_ids.len() == 262 && settled(&a));
    // The merge caps. Folding in an equal copy therefore takes the six oldest markers,
    // which is a record neither side held and gets a stamp of its own; after that the
    // same copy changes nothing.
    let m = merge_items(&a, &a);
    let oldest = |i: &Item| i.removed_history_ids.last().map(|t| t.removed_at);
    assert!(m.removed_history_ids.len() == 256 && oldest(&m) > oldest(&a) && settled(&m));
    let r = folded(&a, &a);
    assert!(r.modified_at == a.modified_at + 1 && identical(&r, &folded(&r, &a)));
}

#[test]
fn what_has_no_stamp_follows_the_item_winner_and_both_sides_lists_are_joined() {
    let (mut a, mut b, id, pass) = two();
    let key = |name: &str| (Value::Text("k".into()), Value::Text(name.into()));
    let (x, y) = (a.items.get_mut(&id).unwrap(), b.items.get_mut(&id).unwrap());
    // Unknown keys and a changed copy of one attachment reference: the item winner's, in
    // either direction (`merged` compares the two). B is the winner by its later stamp.
    (x.extras, y.extras) = (vec![key("a")], vec![key("b")]);
    let file = crate::attachment::new_ref("one", 3, 1_000).unwrap();
    (x.attachments, y.attachments) = (vec![file.clone()], vec![file]);
    y.attachments[0].name = "renamed".into();
    y.modified_at += 1;
    // The legacy deletion stamps of both sides stay; B's has no entry left to remove.
    y.removed_history.push(1_234);
    // B's copy of the password carries A's value id over another text: one value by its
    // id (a hand-made state), so nothing is recorded for the copy that is dropped.
    x.fields[0].modified_at += 1;
    y.fields[0].value = secret("forged");
    let m = merged(&a, &b, id);
    assert!(m.extras == [key("b")] && m.attachments[0].name == "renamed");
    assert!(m.removed_history == [2_000, 1_234] && stamps(&m, "forged").is_empty());
    assert!(m.field_by_id(pass).unwrap().value.expose_secret() == "p3");
    // A tombstone taken whole still gets the earliest creation time either side knows.
    let created = a.items[&id].created_at.unwrap();
    b.delete(id, 30_000).unwrap();
    b.items.get_mut(&id).unwrap().created_at = Some(created + 5);
    let m = merged(&a, &b, id);
    assert!(m.is_deleted() && m.created_at == Some(created));
}

#[test]
fn an_attribute_without_a_stamp_keeps_the_stamp_it_had_when_the_item_moves() {
    // Three hand-built copies at one item stamp. X and Y never stamped their title (an
    // item from before attribute stamps) and differ elsewhere, so folding one into the
    // other makes a new record one past them. Z edited the title at that later stamp.
    let (v, id, ..) = five();
    let base = v.items[&id].clone();
    let at = base.modified_at;
    let copy = |change: fn(&mut Item)| {
        let mut item = base.clone();
        item.title_modified_at = None;
        change(&mut item);
        item
    };
    let x = copy(|i| i.favorite = true);
    let y = copy(|_| {});
    let mut z = base.clone();
    (z.title, z.title_modified_at, z.modified_at) = ("a".into(), Some(at + 1), at + 1);
    // The untouched title is pinned where it was before the record's stamp moves, so the
    // edit wins in every order; unpinned it would tie with the edit and win by its bytes.
    let pinned = folded(&x, &y);
    assert!(pinned.modified_at == at + 1 && pinned.title_modified_at == Some(at));
    let orders = [
        [&x, &y, &z],
        [&x, &z, &y],
        [&y, &x, &z],
        [&y, &z, &x],
        [&z, &x, &y],
        [&z, &y, &x],
    ];
    for [first, second, third] in orders {
        assert!(folded(&folded(first, second), third).title == "a");
    }
    // The same when one side is taken whole under the other's later stamp: a live copy
    // written after the deletion, against a tombstone restamped since.
    let mut shell = base.clone();
    (shell.deleted_at, shell.modified_at) = (Some(at - 1), at + 9);
    let m = merge_items(&x, &shell);
    assert!(!m.is_deleted() && m.modified_at == at + 9 && m.title_modified_at == Some(at));
    // Where no stamp moves, none is written: the merge alone leaves X and Y unstamped.
    assert!(merge_items(&x, &y).title_modified_at.is_none());
}

/// The item a vault holds once `theirs` is folded into `ours`: the merge, under the stamp
/// `merge_from` gives it (design §4 "Restamp": a record that is neither ours nor theirs at
/// a later stamp, or two different records at one stamp, is stamped `max + 1` on both
/// sides). Written out here until `merge_from` has its format 5 path.
fn folded(ours: &Item, theirs: &Item) -> Item {
    let mut m = merge_items(ours, theirs);
    let record = |a: &Item, b: &Item| item_eq(a, b) && a.created_at == b.created_at;
    let tie = ours.modified_at == theirs.modified_at && !record(ours, theirs);
    let verbatim = record(theirs, &m) && theirs.modified_at > ours.modified_at;
    if tie || !(record(ours, &m) || verbatim) {
        let later = m.modified_at.saturating_add(1);
        raise(&mut m, later);
    }
    m
}

/// Both devices fold in the other's copy of every item they share; the laws are asserted
/// on each pair.
fn meet(a: &mut UnlockedVault, b: &mut UnlockedVault) -> Result<(), TestCaseError> {
    let held = |id: &Uuid| b.items.contains_key(id);
    let shared: Vec<Uuid> = a.items.keys().copied().filter(held).collect();
    for id in shared {
        let (x, y) = (a.items[&id].clone(), b.items[&id].clone());
        let m = merge_items(&x, &y);
        prop_assert!(identical(&m, &merge_items(&y, &x)) && settled(&m));
        let r = folded(&x, &y);
        prop_assert!(identical(&r, &folded(&y, &x)));
        for side in [&x, &y] {
            prop_assert!(identical(&r, &folded(&r, side)) && identical(&r, &folded(side, &r)));
        }
        a.items.insert(id, r.clone());
        b.items.insert(id, r);
    }
    Ok(())
}

/// Case count of a law: `VAULT_PROPTEST_CASES` if set, as in `tests/merge_props.rs`.
pub(super) fn cases(default: u32) -> ProptestConfig {
    let set = std::env::var("VAULT_PROPTEST_CASES").ok();
    ProptestConfig::with_cases(set.and_then(|n| n.parse().ok()).unwrap_or(default))
}

proptest! {
    #![proptest_config(cases(64))]
    #[test]
    fn the_item_merge_is_commutative_idempotent_and_leaves_the_normal_form(
        ops in prop::collection::vec(
            (any::<bool>(), (1u8..12, 0usize..8, 0usize..4, 0usize..3, any::<u8>(), 0u64..3)),
            1..48,
        ),
    ) {
        // Every opened call but the insert and the purge, on either device, each on its
        // own clock; the two meet every eighth step and at the end.
        let (mut a, mut b, ..) = two();
        let (mut now_a, mut now_b) = (9_999, 9_999);
        let ops: Vec<(bool, Op)> = ops;
        for (step, (on_a, op)) in ops.into_iter().enumerate() {
            match on_a {
                true => apply(&mut a, op, &mut now_a),
                false => apply(&mut b, op, &mut now_b),
            }
            if step % 8 == 7 {
                meet(&mut a, &mut b)?;
            }
        }
        meet(&mut a, &mut b)?;
    }
}

/// What the replay law of design §5 is asserted on: the states an item descends from. A
/// state a device saved is its own until the two devices meet; from then on both hold it.
#[derive(Default)]
struct Past {
    shared: Vec<Item>,
    own: [Vec<Item>; 2],
    /// Items the law makes no promise for, from the first such state on: one that has
    /// been a tombstone (the whole-item rule takes one side, the other's lineage and
    /// markers with it, §8), one whose history reached the limit (a deletion can make
    /// room for an entry the limit cut, §8), one with a full lineage (the window).
    exempt: std::collections::BTreeSet<Uuid>,
}

impl Past {
    fn save(&mut self, who: usize, v: &UnlockedVault) {
        for item in v.items.values() {
            let full = |f: &Field| f.prior.len() >= LINEAGE_CAP;
            if item.is_deleted()
                || item.history.len() >= HISTORY_CAP
                || item.fields.iter().any(full)
            {
                self.exempt.insert(item.id);
            }
            self.own[who].push(item.clone());
        }
    }

    /// Folding any state `v` descends from back into it changes nothing, stamp included.
    /// Two states at one stamp are skipped: only the marker the walk plants without a
    /// write (op 4) makes such a pair.
    fn replay(&self, who: usize, v: &UnlockedVault) -> Result<(), TestCaseError> {
        for earlier in self.shared.iter().chain(&self.own[who]) {
            let now = &v.items[&earlier.id];
            let judged =
                !self.exempt.contains(&earlier.id) && now.modified_at != earlier.modified_at;
            prop_assert!(!judged || identical(now, &folded(now, earlier)));
        }
        Ok(())
    }

    fn met(&mut self) {
        let [a, b] = std::mem::take(&mut self.own);
        self.shared.extend(a.into_iter().chain(b));
    }
}

proptest! {
    #![proptest_config(cases(64))]
    #[test]
    fn a_replay_of_any_state_an_item_descends_from_changes_nothing(
        ops in prop::collection::vec(
            (any::<bool>(), (1u8..12, 0usize..8, 0usize..4, 0usize..3, any::<u8>(), 0u64..3)),
            1..48,
        ),
    ) {
        let (mut a, mut b, ..) = two();
        let (mut now_a, mut now_b, mut past) = (9_999, 9_999, Past::default());
        past.save(0, &a);
        let ops: Vec<(bool, Op)> = ops;
        for (step, (on_a, (which, item, field, value, bits, tick))) in ops.into_iter().enumerate() {
            // No removal of a field, and no closure that drops history entries or gives
            // them other ids: none of those leaves a marker, so an earlier state rightly
            // brings back what they took (§8, and the `update` rule for entries).
            let which = if which == 5 { 1 } else { which };
            let op = (which, item, field, value, bits & 0b0001_1111, tick);
            match on_a {
                true => apply(&mut a, op, &mut now_a),
                false => apply(&mut b, op, &mut now_b),
            }
            match on_a {
                true => past.save(0, &a),
                false => past.save(1, &b),
            }
            if step % 8 == 7 {
                meet(&mut a, &mut b)?;
                past.met();
            }
            past.replay(0, &a)?;
            past.replay(1, &b)?;
        }
    }
}

// Package 4d (2026-12-22): siblings at 5 of the tests above that read the format 4 build
// too, where the rule holds between vaults at 5; on [`five`] (the committed
// `v5-rich.vault`). The originals die with formats 1 to 4; these stay.

/// [`item_eq_sees_every_member_format_5_adds_and_nothing_new_below_it`], its part at 5.
#[test]
fn at_5_item_eq_sees_every_member_format_5_adds() {
    let (v, id, ..) = five();
    let item = v.items[&id].clone();
    assert!(item_eq(&item, &item.clone()));
    let equal_after = |change: fn(&mut Item)| {
        let mut other = item.clone();
        change(&mut other);
        item_eq(&item, &other)
    };
    assert!(!equal_after(|i| i.fields[0].rev = Some(forged())));
    assert!(!equal_after(|i| i.fields[1].prior.push((forged(), 1))));
    assert!(!equal_after(|i| i.history[1].rev = Some(forged())));
    assert!(!equal_after(|i| {
        let (rev, removed_at) = (forged(), 1);
        i.removed_history_ids
            .push(HistoryTombstone { rev, removed_at });
    }));
}

/// [`what_format_5_leaves_alone_merges_as_the_frozen_rules_do`] with the two devices parted
/// at 5: the frozen merge is not there to compare with, so its result is written out
/// member by member (what the comparison held it to until 2026-12-22, every assertion of
/// the original after it kept).
#[test]
fn at_5_what_format_5_leaves_alone_merges_as_the_frozen_rules_say() {
    let mut base = five().0;
    let id = titled(&base, "login").id;
    let (pass, user) = (base.items[&id].fields[0].id, base.items[&id].fields[1].id);
    let file = |name: &str, now| crate::attachment::new_ref(name, 3, now).unwrap();
    let (r1, r2) = (file("one", 5_000), file("two", 5_000));
    let gone = r1.id;
    base.add_attachment_ref(id, r1, 5_000).unwrap();
    base.add_attachment_ref(id, r2.clone(), 5_000).unwrap();
    let bytes = base.serialize();
    let device = |n: u128| {
        let mut v = open(&bytes);
        v.set_device_id(Uuid::from_u128(n));
        v
    };
    let (mut a, mut b) = (device(0xA), device(0xB));
    a.remove_attachment_ref(id, gone, 6_000).unwrap();
    let three = file("three", 6_000);
    a.add_attachment_ref(id, three.clone(), 6_000).unwrap();
    let four = file("four", 7_000);
    b.add_attachment_ref(id, four.clone(), 7_000).unwrap();
    b.update(id, 7_000, |i| {
        (i.fields[1].value, i.favorite) = (secret("edited"), true);
        let extra = Field::new("extra", FieldKind::Text, secret("e"), 0);
        i.fields.push(extra);
    })
    .unwrap();
    let extra = b.items[&id].fields[2].id;
    a.remove_field(id, user, 7_000).unwrap();
    a.update(id, 8_000, |i| i.title = "renamed".into()).unwrap();
    a.items.get_mut(&id).unwrap().favorite_modified_at = None;
    let m = merged(&a, &b, id);
    let field = |f: &Field| (f.id, f.modified_at, f.value.expose_secret().clone());
    let fields: Vec<_> = m.fields.iter().map(field).collect();
    let want = [
        (pass, 2_002, "p3".to_owned()),
        (extra, 7_001, "e".to_owned()),
    ];
    assert!(fields == want);
    let mut refs: Vec<_> = m.attachments.iter().map(|r| (r.id, r.added_at)).collect();
    let mut want = vec![(r2.id, 5_000), (three.id, 6_000), (four.id, 7_000)];
    refs.sort();
    want.sort();
    assert!(refs == want);
    let fields_gone: Vec<_> = m
        .removed_fields
        .iter()
        .map(|t| (t.id, t.removed_at))
        .collect();
    let refs_gone: Vec<_> = m
        .removed_attachments
        .iter()
        .map(|t| (t.id, t.removed_at))
        .collect();
    assert!(fields_gone == [(user, 7_000)] && refs_gone == [(gone, 6_000)]);
    let attributes = (m.title.as_str(), m.favorite, m.device_id, m.modified_at);
    assert!(attributes == ("renamed", false, Uuid::from_u128(0xA), 8_000));
    let created = base.items[&id].created_at;
    assert!([m.title_modified_at, m.created_at] == [Some(8_000), created] && settled(&m));
    assert!(m.fields.len() == 2 && m.removed_fields.len() == 1 && m.attachments.len() == 3);
    assert!(m.removed_attachments.len() == 1 && m.title == "renamed");
    assert!(!m.favorite && m.favorite_modified_at == Some(8_000));
}
