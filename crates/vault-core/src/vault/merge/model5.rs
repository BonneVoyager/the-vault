//! Reference model of the format 5 item merge, for tests only.
//!
//! Written from the text of `docs/format-5-design.md` (§3, §4, §6) and `specs/03-sync.md` §5,
//! NOT from the merge it is compared with: it shares no helper, no constant and no ordering
//! function with production code. It uses the crate's types, `Rev` (its order, equality and
//! derivation) and the item codec, all of which are pinned by byte vectors made outside the
//! crate. Clarity over speed: linear scans, sorts and `BTreeMap`s.
//!
//! Each block is headed by the sentence it implements. "Design" is the format 5 design,
//! "03 §5" the sync spec, "Reading n" one of the readings fixed with the design's owner.
//!
//! A `Rev` is never printed here, and no assertion formats one.

use std::collections::{BTreeMap, BTreeSet};

use ciborium::Value;
use secrecy::ExposeSecret;
use uuid::Uuid;

use crate::format;
use crate::item::{AttachmentRef, Field, FieldKind, HistoryEntry, HistoryTombstone, Item, Millis};
use crate::item::{AttachmentTombstone, FieldTombstone, Rev};

/// "The ten greatest by (`replaced_at`, `rev`) stay"; also the legacy stamps kept (reading 9).
const TEN: usize = 10;
/// "Cut to the 32 greatest by (stamp, rev)"; a `prior` of this length is "full" (reading 2).
const WINDOW: usize = 32;
/// The cap of field and attachment removal markers.
const SIXTY_FOUR: usize = 64;
/// The floor of the id marker cap (owner decision 2026-12-18; the design text said 64).
const ID_MARKER_FLOOR: usize = 256;

/// The whole payload as a version 5 writer emits it (reading 7).
fn payload(item: &Item) -> Vec<u8> {
    format::encode_item_plain_for(5, item).to_vec()
}

/// A field's value id; one a version 5 reader never leaves out. The fallback is the field
/// form of design §6, the id the codec itself writes for a field without one.
fn rev_of(field: &Field) -> Rev {
    let derived = || Rev::for_value(field.id, field.value.expose_secret());
    field.rev.clone().unwrap_or_else(derived)
}

/// An entry's id; the fallback is the history form of design §6.
fn entry_rev(item_id: Uuid, entry: &HistoryEntry) -> Rev {
    let namespace = entry.field_id.unwrap_or(item_id);
    let derived = || Rev::for_entry(namespace, entry.replaced_at, entry.value.expose_secret());
    entry.rev.clone().unwrap_or_else(derived)
}

/// Rule of 2026-12-19 (closes design §6 "a value deleted after the upgrade does not return
/// from a pre-upgrade file"): the field-form id of an entry's value, for an entry with a
/// derived id that names its field. A marker on it removes the entry.
fn value_form(item_id: Uuid, entry: &HistoryEntry) -> Option<Rev> {
    let derived = entry_rev(item_id, entry).is_derived();
    let field = entry.field_id.filter(|_| derived)?;
    Some(Rev::for_value(field, entry.value.expose_secret()))
}

fn keeps_values(kind: FieldKind) -> bool {
    kind == FieldKind::Password || kind == FieldKind::Pin
}

/// Reading 6: the field as written at version 5 without `prior`, as the bytes of a one-field
/// item (a CBOR item is never a prefix of another, so these order as the field map itself).
fn field_bytes(field: &Field) -> Vec<u8> {
    let mut alone = field.clone();
    alone.prior.clear();
    let mut holder = Item::new("", Uuid::nil(), 0);
    holder.fields.push(alone);
    payload(&holder)
}

/// 03 §5 with the design's "Attributes, item winner, tombstones": the greater `modified_at`,
/// and a tie falls to canonical bytes, here the whole payload at 5 (reading 7).
fn first_wins(a: &Item, b: &Item) -> bool {
    (a.modified_at, payload(a)) >= (b.modified_at, payload(b))
}

/// 01 §4: "a missing stamp reads as the item's `modified_at`". Moving an item's stamp must
/// not move what a missing attribute stamp means, so it is pinned first (01 §4: "pins each
/// missing stamp at the item's `modified_at` before that mutation").
fn raise_stamp(item: &mut Item, to: Millis) {
    if to == item.modified_at {
        return;
    }
    let was = item.modified_at;
    item.title_modified_at = item.title_modified_at.or(Some(was));
    item.favorite_modified_at = item.favorite_modified_at.or(Some(was));
    item.tags_modified_at = item.tags_modified_at.or(Some(was));
    item.icon_modified_at = item.icon_modified_at.or(Some(was));
    item.modified_at = to;
}

/// Same id on both sides, both in format 5 normal form. Result has `modified_at` = max of the
/// two and `created_at` = min, NOT restamped.
pub(crate) fn merge_items(ours: &Item, theirs: &Item) -> Item {
    let top = ours.modified_at.max(theirs.modified_at);
    let mut merged = match (ours.deleted_at, theirs.deleted_at) {
        // 03 §5: "tombstone wins if `deleted_at >= other.modified_at`; otherwise the live item
        // wins". Design: the whole-item rules "take one side's item whole, history, `prior`
        // and markers included" (reading 11).
        (Some(deleted_at), None) if deleted_at >= theirs.modified_at => ours.clone(),
        (Some(_), None) => theirs.clone(),
        (None, Some(deleted_at)) if deleted_at >= ours.modified_at => theirs.clone(),
        (None, Some(_)) => ours.clone(),
        // 03 §5: "whole-item last-writer-wins by `modified_at`"; the tie by reading 7. Owner
        // decision 2026-12-18: the merged tombstone's `deleted_at` is the later of the two.
        (Some(a), Some(b)) => Item {
            deleted_at: Some(a.max(b)),
            ..match first_wins(ours, theirs) {
                true => ours.clone(),
                false => theirs.clone(),
            }
        },
        (None, None) if first_wins(ours, theirs) => merge_live(ours, theirs, top),
        (None, None) => merge_live(theirs, ours, top),
    };
    // 03 §5: "Result item `modified_at = max(ours, theirs)`".
    raise_stamp(&mut merged, top);
    // 01 §4: "a merge keeps the minimum of the two known values, or whichever side has one".
    merged.created_at = match (ours.created_at, theirs.created_at) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    };
    merged
}

/// The item as `merge_from` would hold it afterwards: `merge_items` plus the final stamp
/// (the Restamp rule), record-level keys aside.
pub(crate) fn merge_record(ours: &Item, theirs: &Item) -> Item {
    let same = |a: &Item, b: &Item| a.modified_at == b.modified_at && payload(a) == payload(b);
    let mut merged = merge_items(ours, theirs);
    // Design, Restamp: "when two different records of one item carry the same `modified_at`,
    // BOTH sides stamp the result `max + 1`".
    let different_at_one_stamp = ours.modified_at == theirs.modified_at && !same(ours, theirs);
    // Otherwise 02 guarantee 6: "equal to ours → unchanged; equal to theirs with
    // `theirs.modified_at > ours.modified_at` → theirs' record is adopted verbatim, stamp
    // included; otherwise (a record neither side wrote ...) → stamped `max + 1`". The merged
    // item carries the greater stamp, so it can only equal a side that has it.
    let an_input = same(&merged, ours) || same(&merged, theirs);
    if different_at_one_stamp || !an_input {
        let next = merged.modified_at.saturating_add(1);
        raise_stamp(&mut merged, next);
    }
    merged
}

/// One attribute of the two sides: 03 §5 "greater stamp wins", then the design's "canonical
/// CBOR bytes" of the attribute's value (reading 7); the stored stamp travels with the value.
fn winner_has_it(w: (Millis, Value, Option<Millis>), l: (Millis, Value, Option<Millis>)) -> bool {
    (w.0, format::canonical_bytes(w.1), w.2) >= (l.0, format::canonical_bytes(l.1), l.2)
}

/// Two live items; `winner` is the item winner of 03 §5 "Field order".
fn merge_live(winner: &Item, loser: &Item, top: Millis) -> Item {
    // Both sides as they read once the item carries the merged stamp.
    let (mut w, mut l) = (winner.clone(), loser.clone());
    raise_stamp(&mut w, top);
    raise_stamp(&mut l, top);
    // 03 §5: "unknown extras ... and anything without a stamp follow whichever item has the
    // greater `modified_at`"; the merged item shows the winner's `device_id`.
    let mut out = w.clone();

    // 03 §5: "title, favorite, tags (as one ordered list ...) and icon are each merged by
    // their own stamp".
    let text = |s: &String| Value::Text(s.clone());
    let title = |i: &Item| (i.title_stamp(), text(&i.title), i.title_modified_at);
    if !winner_has_it(title(&w), title(&l)) {
        (out.title, out.title_modified_at) = (l.title.clone(), l.title_modified_at);
    }
    let favorite = |i: &Item| {
        (
            i.favorite_stamp(),
            Value::Bool(i.favorite),
            i.favorite_modified_at,
        )
    };
    if !winner_has_it(favorite(&w), favorite(&l)) {
        (out.favorite, out.favorite_modified_at) = (l.favorite, l.favorite_modified_at);
    }
    let tag_list = |i: &Item| Value::Array(i.tags.iter().map(text).collect());
    let tags = |i: &Item| (i.tags_stamp(), tag_list(i), i.tags_modified_at);
    if !winner_has_it(tags(&w), tags(&l)) {
        (out.tags, out.tags_modified_at) = (l.tags.clone(), l.tags_modified_at);
    }
    let icon_value = |i: &Item| i.icon.as_ref().map_or(Value::Null, format::icon_to_value);
    let icon = |i: &Item| (i.icon_stamp(), icon_value(i), i.icon_modified_at);
    if !winner_has_it(icon(&w), icon(&l)) {
        (out.icon, out.icon_modified_at) = (l.icon.clone(), l.icon_modified_at);
    }

    // Design, Deletion: "Markers are unioned, greatest `removed_at` per `rev`". Reading 4:
    // the check for a loser reads this union, before the cap.
    let mut deleted: BTreeMap<Rev, Millis> = BTreeMap::new();
    for marker in w.removed_history_ids.iter().chain(&l.removed_history_ids) {
        let at = deleted
            .entry(marker.rev.clone())
            .or_insert(marker.removed_at);
        *at = (*at).max(marker.removed_at);
    }

    // 03 §5: "`removed_fields` markers are unioned (greatest `removed_at` per id)".
    let mut gone_fields: BTreeMap<Uuid, Millis> = BTreeMap::new();
    for marker in w.removed_fields.iter().chain(&l.removed_fields) {
        let at = gone_fields.entry(marker.id).or_insert(marker.removed_at);
        *at = (*at).max(marker.removed_at);
    }

    // 03 §5, Field order: "the item winner's fields in the winner's order, followed by the
    // loser's fields the winner lacks, in the loser's order". A field on one side only is
    // taken as it is; a field on both sides goes through the field merge.
    let mut fields: Vec<Field> = Vec::new();
    let mut recorded: Vec<HistoryEntry> = Vec::new();
    for field in &w.fields {
        let (field, loser_entry) = match l.fields.iter().find(|other| other.id == field.id) {
            Some(other) => merge_field(field, other, &deleted),
            None => (field.clone(), None),
        };
        fields.push(field);
        recorded.extend(loser_entry);
    }
    for field in &l.fields {
        if !w.fields.iter().any(|other| other.id == field.id) {
            fields.push(field.clone());
        }
    }
    // 03 §5: a field goes when a marker for its id has "`removed_at ≥ modified_at`".
    // Reading 10: a loser of a field the merge removes is not recorded.
    let removed = |f: &Field| {
        gone_fields
            .get(&f.id)
            .is_some_and(|at| *at >= f.modified_at)
    };
    recorded.retain(|entry| {
        !fields
            .iter()
            .any(|f| Some(f.id) == entry.field_id && removed(f))
    });
    fields.retain(|f| !removed(f));
    // 03 §5: "a field edited strictly after its marker survives and the marker is dropped";
    // "a merge caps them at 64 by dropping, oldest first, only markers whose field neither
    // side still holds".
    gone_fields.retain(|id, _| !fields.iter().any(|f| f.id == *id));
    let held = |id: &Uuid| w.fields.iter().chain(&l.fields).any(|f| f.id == *id);
    out.removed_fields = cap_markers(gone_fields, SIXTY_FOUR, Ties::LesserIdFirst, held)
        .into_iter()
        .map(|(removed_at, id)| FieldTombstone { id, removed_at })
        .collect();

    // Reading 9: the legacy `removed_history` stamps are "unioned and cut to the ten greatest".
    let stamps: BTreeSet<Millis> = w
        .removed_history
        .iter()
        .chain(&l.removed_history)
        .copied()
        .collect();
    out.removed_history = stamps.into_iter().rev().take(TEN).collect();

    // Design, History merge, over the union of the two inputs and then with what this merge
    // records. Design §6: a derived dropped copy is recorded "not at all if the same field's
    // history already holds its value", read "on the merged history after markers and the
    // limit, over entries of the same field or without `field_id`" (reading 3).
    let live: Vec<Uuid> = fields.iter().map(|f| f.id).collect();
    let mut union: Vec<HistoryEntry> = w.history.iter().chain(&l.history).cloned().collect();
    let before = history_normal_form(out.id, &union, &deleted, &out.removed_history, &live);
    recorded.retain(|entry| {
        let same_value = |h: &&HistoryEntry| h.value.expose_secret() == entry.value.expose_secret();
        let same_field = |h: &&HistoryEntry| h.field_id.is_none() || h.field_id == entry.field_id;
        let derived = entry.rev.as_ref().is_some_and(Rev::is_derived);
        !(derived && before.iter().filter(same_field).any(|h| same_value(&h)))
    });
    union.extend(recorded);
    out.history = history_normal_form(out.id, &union, &deleted, &out.removed_history, &live);

    // Design, Deletion: markers are "capped at max(256, 10 × (password and PIN fields + 1))
    // by dropping, oldest first, only markers whose `rev` neither side holds as an entry or
    // as a field's current value" (256 by owner decision 2026-12-18; the design file still
    // prints 64). Reading 8: the fields counted are the merged item's, the sides are the
    // two inputs. Rule of 2026-12-19: a side also holds the field-form id of the value of
    // each derived entry it has, which is what that marker removes.
    let secrets = fields.iter().filter(|f| keeps_values(f.kind)).count();
    let mut in_use: BTreeSet<Rev> = w.fields.iter().chain(&l.fields).map(rev_of).collect();
    in_use.extend(
        w.history
            .iter()
            .chain(&l.history)
            .map(|h| entry_rev(out.id, h)),
    );
    let sides = w.history.iter().chain(&l.history);
    in_use.extend(sides.filter_map(|h| value_form(out.id, h)));
    let cap = ID_MARKER_FLOOR.max(TEN * (secrets + 1));
    out.removed_history_ids = cap_markers(deleted, cap, Ties::GreaterIdFirst, |rev| {
        in_use.contains(rev)
    })
    .into_iter()
    .map(|(removed_at, rev)| HistoryTombstone { rev, removed_at })
    .collect();
    out.fields = fields;

    // 03 §5: "`removed_attachments` tombstones are unioned with the greatest `removed_at`
    // per id, and a ref is dropped when a tombstone for its id has `removed_at ≥ added_at`";
    // "`attachments` are merged by union on `id` (sorted by `added_at`, then `id`)". For an
    // id on both sides the winner's copy is taken, like everything without a stamp.
    let mut gone_refs: BTreeMap<Uuid, Millis> = BTreeMap::new();
    for marker in w.removed_attachments.iter().chain(&l.removed_attachments) {
        let at = gone_refs.entry(marker.id).or_insert(marker.removed_at);
        *at = (*at).max(marker.removed_at);
    }
    let mut refs: BTreeMap<Uuid, AttachmentRef> = BTreeMap::new();
    for attachment in l.attachments.iter().chain(&w.attachments) {
        refs.insert(attachment.id, attachment.clone());
    }
    refs.retain(|id, a| gone_refs.get(id).is_none_or(|at| *at < a.added_at));
    out.attachments = refs.into_values().collect();
    out.attachments.sort_by_key(|a| (a.added_at, a.id));
    // 03 §5: "a merge caps them at 64 by dropping, oldest `removed_at` first, only markers
    // whose reference neither side still holds".
    let held = |id: &Uuid| {
        w.attachments
            .iter()
            .chain(&l.attachments)
            .any(|a| a.id == *id)
    };
    out.removed_attachments = cap_markers(gone_refs, SIXTY_FOUR, Ties::LesserIdFirst, held)
        .into_iter()
        .map(|(removed_at, id)| AttachmentTombstone { id, removed_at })
        .collect();
    out
}

/// How a unioned marker set is listed at one stamp. Every list is newest first.
#[derive(Clone, Copy, PartialEq)]
enum Ties {
    /// Field and attachment removal markers (03 §5, unchanged by format 5): "newest first
    /// (ties by id)", the lesser id first.
    LesserIdFirst,
    /// `removed_history_ids`: design §3 orders by (stamp, rev), the greater rev first.
    GreaterIdFirst,
}

/// A unioned marker set as a list, newest first, cut to `cap` by dropping, oldest first
/// (from the end of the list towards its start), only markers that `protected` does not
/// hold back.
fn cap_markers<K: Ord + Clone>(
    markers: BTreeMap<K, Millis>,
    cap: usize,
    ties: Ties,
    protected: impl Fn(&K) -> bool,
) -> Vec<(Millis, K)> {
    let mut newest_first: Vec<(Millis, K)> = markers.into_iter().map(|(id, at)| (at, id)).collect();
    newest_first.sort_by(|a, b| match ties {
        Ties::LesserIdFirst => (b.0, &a.1).cmp(&(a.0, &b.1)),
        Ties::GreaterIdFirst => (b.0, &b.1).cmp(&(a.0, &a.1)),
    });
    let mut surplus = newest_first.len().saturating_sub(cap);
    let mut kept = Vec::new();
    for (at, id) in newest_first.into_iter().rev() {
        if surplus > 0 && !protected(&id) {
            surplus -= 1;
        } else {
            kept.push((at, id));
        }
    }
    kept.reverse();
    kept
}

/// Design, Field merge and Ancestor or loser, for a field both sides hold. Returns the kept
/// field and the entry that records the dropped copy, if the rules record one.
fn merge_field(
    a: &Field,
    b: &Field,
    deleted: &BTreeMap<Rev, Millis>,
) -> (Field, Option<HistoryEntry>) {
    let (rev_a, rev_b) = (rev_of(a), rev_of(b));
    // "Greater `modified_at` wins the whole field, as today." "Different `rev`, equal stamp:
    // the greater `rev` wins." "Same `rev` ...: the greater canonical CBOR bytes of the
    // field, computed without `prior`, win" (reading 6).
    let a_is_kept = if a.modified_at != b.modified_at {
        a.modified_at > b.modified_at
    } else if rev_a != rev_b {
        rev_a > rev_b
    } else {
        field_bytes(a) >= field_bytes(b)
    };
    let (kept, kept_rev, dropped, dropped_rev) = match a_is_kept {
        true => (a, rev_a, b, rev_b),
        false => (b, rev_b, a, rev_a),
    };

    // "The kept field's `prior` is the union of both lists plus the dropped copy's
    // `(rev, stamp)` when its `rev` differs, cut to the 32 greatest by (stamp, rev). `prior`
    // holds one pair per `rev`, with the greatest stamp seen for it. A `rev` is never in its
    // own `prior`."
    let mut greatest: BTreeMap<Rev, Millis> = BTreeMap::new();
    let own = (dropped_rev.clone(), dropped.modified_at);
    for (rev, stamp) in kept.prior.iter().chain(&dropped.prior).chain([&own]) {
        let seen = greatest.entry(rev.clone()).or_insert(*stamp);
        *seen = (*seen).max(*stamp);
    }
    greatest.remove(&kept_rev);
    let mut prior: Vec<(Millis, Rev)> = greatest
        .into_iter()
        .map(|(rev, stamp)| (stamp, rev))
        .collect();
    prior.sort();
    prior.reverse();
    prior.truncate(WINDOW);
    let mut merged = kept.clone();
    merged.rev = Some(kept_rev.clone());
    merged.prior = prior.into_iter().map(|(stamp, rev)| (rev, stamp)).collect();

    // "For a field held by both sides with different `rev`, where the DROPPED copy's kind is
    // password or PIN". Reading 5: the same rev is the same value, whatever the values are.
    if kept_rev == dropped_rev || !keeps_values(dropped.kind) {
        return (merged, None);
    }
    // "The dropped copy is an ancestor if its `rev` is in the kept copy's `prior`; an
    // ancestor records nothing." Reading 1: the kept copy's INPUT list.
    let ancestor = kept.prior.iter().any(|(rev, _)| *rev == dropped_rev);
    // "... unless that `rev` is in `removed_history_ids` or the two values are equal".
    let equal = kept.value.expose_secret() == dropped.value.expose_secret();
    if ancestor || deleted.contains_key(&dropped_rev) || equal {
        return (merged, None);
    }
    // "`replaced_at` is the kept copy's stamp, except for a dropped copy older than every
    // entry of a FULL `prior` ...: that one is recorded at its own stamp". Reading 2: full
    // is 32 pairs, older is strictly below the least stamp. Design §6: "A dropped copy with
    // a derived `rev` is recorded at its OWN stamp, not the kept copy's".
    let least = kept.prior.iter().map(|(_, stamp)| *stamp).min();
    let beyond =
        kept.prior.len() >= WINDOW && least.is_some_and(|least| dropped.modified_at < least);
    let replaced_at = match beyond || dropped_rev.is_derived() {
        true => dropped.modified_at,
        false => kept.modified_at,
    };
    // "Recorded as `{rev: dropped rev, value, field_id, replaced_at}`".
    let mut entry = HistoryEntry::new(dropped.value.clone(), replaced_at, Some(kept.id));
    entry.rev = Some(dropped_rev);
    (merged, Some(entry))
}

/// Design, History merge: "Union by `rev`; two entries of one `rev` become one with the
/// greater `replaced_at`. Entries under a marker are dropped. Then, per field, the ten
/// greatest by (`replaced_at`, `rev`) stay; entries whose field is not live, or that have no
/// `field_id`, share one group of ten". Newest first by (`replaced_at`, `rev`).
fn history_normal_form(
    item_id: Uuid,
    entries: &[HistoryEntry],
    deleted: &BTreeMap<Rev, Millis>,
    legacy_stamps: &[Millis],
    live_fields: &[Uuid],
) -> Vec<HistoryEntry> {
    // One entry per rev: the greater `replaced_at`, then the greater rest of the entry.
    let mut by_rev: BTreeMap<Rev, HistoryEntry> = BTreeMap::new();
    for entry in entries {
        let rank = |h: &HistoryEntry| (h.replaced_at, h.field_id, h.value.expose_secret().clone());
        let mut entry = entry.clone();
        let rev = entry_rev(item_id, &entry);
        entry.rev = Some(rev.clone());
        if by_rev
            .get(&rev)
            .is_none_or(|held| rank(&entry) > rank(held))
        {
            by_rev.insert(rev, entry);
        }
    }
    let mut groups: BTreeMap<Option<Uuid>, Vec<(Millis, Rev, HistoryEntry)>> = BTreeMap::new();
    for (rev, entry) in by_rev {
        // Design §3: "a legacy stamp `s` removes an entry only if the entry's `rev` equals
        // the history-form id derived from (namespace, `s`, value)".
        let namespace = entry.field_id.unwrap_or(item_id);
        let legacy = |s: &Millis| Rev::for_entry(namespace, *s, entry.value.expose_secret()) == rev;
        let by_value = value_form(item_id, &entry).is_some_and(|form| deleted.contains_key(&form));
        if deleted.contains_key(&rev) || legacy_stamps.iter().any(legacy) || by_value {
            continue;
        }
        let group = entry.field_id.filter(|id| live_fields.contains(id));
        groups
            .entry(group)
            .or_default()
            .push((entry.replaced_at, rev, entry));
    }
    let mut kept: Vec<(Millis, Rev, HistoryEntry)> = Vec::new();
    for (_, mut group) in groups {
        group.sort_by(|a, b| (b.0, &b.1).cmp(&(a.0, &a.1)));
        group.truncate(TEN);
        kept.extend(group);
    }
    kept.sort_by(|a, b| (b.0, &b.1).cmp(&(a.0, &a.1)));
    kept.into_iter().map(|(_, _, entry)| entry).collect()
}

#[cfg(test)]
mod tests {
    use secrecy::SecretString;

    use super::*;

    fn rev(n: u8) -> Rev {
        Rev::from_bytes([n; 16])
    }

    fn uuid(n: u8) -> Uuid {
        Uuid::from_bytes([n; 16])
    }

    fn secret(value: &str) -> SecretString {
        SecretString::new(value.to_string())
    }

    /// A password field with id `uuid(1)` unless changed afterwards.
    fn password(value: &str, at: Millis, r: Rev, prior: &[(u8, Millis)]) -> Field {
        let mut field = Field::new("password", FieldKind::Password, secret(value), at);
        field.id = uuid(1);
        field.rev = Some(r);
        field.prior = prior.iter().map(|(n, stamp)| (rev(*n), *stamp)).collect();
        field
    }

    /// A live item, stamped like its newest field, attributes written at 1.
    fn item(fields: Vec<Field>) -> Item {
        let mut item = Item::new("title", uuid(9), 1);
        item.id = uuid(8);
        item.modified_at = fields.iter().map(|f| f.modified_at).max().unwrap_or(1);
        (item.title_modified_at, item.favorite_modified_at) = (Some(1), Some(1));
        (item.tags_modified_at, item.icon_modified_at) = (Some(1), Some(1));
        item.fields = fields;
        item
    }

    fn entry(value: &str, replaced_at: Millis, r: Rev) -> HistoryEntry {
        let mut entry = HistoryEntry::new(secret(value), replaced_at, Some(uuid(1)));
        entry.rev = Some(r);
        entry
    }

    fn same(a: &Item, b: &Item) -> bool {
        a.modified_at == b.modified_at && payload(a) == payload(b)
    }

    /// The merge of the two, after checking both directions give the same bytes, before and
    /// after the final stamp.
    fn merged(a: &Item, b: &Item) -> Item {
        let out = merge_items(a, b);
        assert!(same(&out, &merge_items(b, a)));
        assert!(same(&merge_record(a, b), &merge_record(b, a)));
        out
    }

    fn values(item: &Item) -> Vec<(String, Millis)> {
        let pair = |h: &HistoryEntry| (h.value.expose_secret().clone(), h.replaced_at);
        item.history.iter().map(pair).collect()
    }

    #[test]
    fn an_ancestor_records_nothing() {
        let old = item(vec![password("one", 10, rev(1), &[])]);
        let new = item(vec![password("two", 20, rev(2), &[(1, 10)])]);
        let out = merged(&old, &new);
        assert!(out.history.is_empty());
        assert!(out.fields[0].value.expose_secret() == "two");
        // The newer record is the result: adopted as it is, not restamped.
        assert!(same(&merge_record(&old, &new), &new));
        assert!(same(&merge_record(&new, &new), &new));
    }

    #[test]
    fn a_concurrent_loser_is_recorded_at_the_kept_stamp() {
        let a = item(vec![password("one", 10, rev(1), &[(7, 5)])]);
        let b = item(vec![password("two", 20, rev(2), &[(7, 5)])]);
        let out = merged(&a, &b);
        assert!(values(&out) == [("one".to_string(), 20)]);
        assert!(out.history[0].rev == Some(rev(1)) && out.history[0].field_id == Some(uuid(1)));
        // The dropped copy joins `prior` at its own stamp.
        assert!(out.fields[0].prior == [(rev(1), 10), (rev(7), 5)]);
        // A record neither side wrote: one past the greater stamp.
        assert!(merge_record(&a, &b).modified_at == 21);
    }

    #[test]
    fn a_loser_under_a_marker_or_with_an_equal_value_is_not_recorded() {
        let a = item(vec![password("one", 10, rev(1), &[])]);
        let mut b = item(vec![password("two", 20, rev(2), &[])]);
        b.removed_history_ids.push(HistoryTombstone {
            rev: rev(1),
            removed_at: 15,
        });
        assert!(merged(&a, &b).history.is_empty());

        let c = item(vec![password("one", 20, rev(3), &[])]);
        let out = merged(&a, &c);
        assert!(out.history.is_empty());
        assert!(out.fields[0].prior == [(rev(1), 10)]);
    }

    #[test]
    fn a_text_loser_and_a_loser_of_a_removed_field_are_not_recorded() {
        let mut text = password("one", 10, rev(1), &[]);
        text.kind = FieldKind::Text;
        let b = item(vec![password("two", 20, rev(2), &[])]);
        assert!(merged(&item(vec![text]), &b).history.is_empty());

        let a = item(vec![password("one", 10, rev(1), &[])]);
        let mut gone = item(vec![]);
        gone.modified_at = 30;
        gone.removed_fields.push(FieldTombstone {
            id: uuid(1),
            removed_at: 30,
        });
        let once = merged(&a, &b);
        let out = merged(&once, &gone);
        assert!(out.fields.is_empty() && out.removed_fields.len() == 1);
        // The entry recorded before the removal stays, in the shared group.
        assert!(values(&out) == [("one".to_string(), 20)]);
        let mut removed_first = merged(&a, &gone);
        assert!(removed_first.fields.is_empty() && removed_first.history.is_empty());
        removed_first = merged(&removed_first, &b);
        assert!(removed_first.fields.is_empty() && removed_first.history.is_empty());
    }

    #[test]
    fn an_equal_stamp_tie_goes_to_the_greater_rev_and_then_to_the_bytes() {
        let a = item(vec![password("low", 10, rev(1), &[])]);
        let b = item(vec![password("high", 10, rev(2), &[])]);
        let out = merged(&a, &b);
        assert!(out.fields[0].value.expose_secret() == "high");
        assert!(values(&out) == [("low".to_string(), 10)]);
        // Two different records at one stamp: both directions stamp one past it.
        assert!(merge_record(&a, &b).modified_at == 11 && merge_record(&b, &a).modified_at == 11);

        // The same value under two names at one stamp: the greater bytes, no loser, and
        // `prior` plays no part in the choice.
        let mut x = password("same", 10, rev(1), &[(6, 4)]);
        x.name = "alpha".into();
        let mut y = password("same", 10, rev(1), &[(5, 3)]);
        y.name = "omega".into();
        let out = merged(&item(vec![x]), &item(vec![y]));
        assert!(out.fields[0].name == "omega" && out.history.is_empty());
        assert!(out.fields[0].prior == [(rev(6), 4), (rev(5), 3)]);
    }

    #[test]
    fn prior_is_the_union_cut_to_the_thirty_two_greatest() {
        let low: Vec<(u8, Millis)> = (1..=20).map(|n| (n, Millis::from(n))).collect();
        let mut high: Vec<(u8, Millis)> = (15..=40).map(|n| (n, Millis::from(n) + 100)).collect();
        // Never the kept rev itself, whatever a file says.
        high.push((99, 150));
        let a = item(vec![password("one", 200, rev(98), &low)]);
        let b = item(vec![password("two", 300, rev(99), &high)]);
        let out = merged(&a, &b);
        let prior = &out.fields[0].prior;
        // 40 revs and the dropped copy's own: the 32 greatest, one pair per rev at its
        // greatest stamp, newest first.
        assert!(prior.len() == 32 && prior[0] == (rev(98), 200) && prior[1] == (rev(40), 140));
        assert!(prior.contains(&(rev(15), 115)) && !prior.contains(&(rev(15), 15)));
        assert!(prior[31] == (rev(10), 10) && prior.iter().all(|(r, _)| *r != rev(99)));
    }

    #[test]
    fn a_copy_beyond_a_full_window_or_with_a_derived_id_is_recorded_at_its_own_stamp() {
        let full: Vec<(u8, Millis)> = (1..=32).map(|n| (n, Millis::from(n) + 100)).collect();
        let kept = item(vec![password("new", 500, rev(99), &full)]);
        let stale = item(vec![password("stale", 50, rev(98), &[])]);
        assert!(values(&merged(&kept, &stale)) == [("stale".to_string(), 50)]);
        // At the least stamp of the window it is inside: recorded at the kept stamp.
        let edge = item(vec![password("edge", 101, rev(97), &[])]);
        assert!(values(&merged(&kept, &edge)) == [("edge".to_string(), 500)]);

        let derived = Rev::for_value(uuid(1), "old");
        assert!(derived.is_derived() && !rev(1).is_derived());
        let before = item(vec![password("old", 10, derived, &[])]);
        let after = item(vec![password("new", 20, rev(2), &[])]);
        assert!(values(&merged(&before, &after)) == [("old".to_string(), 10)]);
        // Not at all when the field's history already holds the value.
        let mut holds = after.clone();
        holds.history.push(entry("old", 15, rev(3)));
        assert!(values(&merged(&before, &holds)) == [("old".to_string(), 15)]);
        // Another field's entry of that value does not count.
        holds.history[0].field_id = Some(uuid(2));
        assert!(merged(&before, &holds).history.len() == 2);
    }

    #[test]
    fn history_is_unioned_by_rev_and_cut_to_ten_per_field() {
        let mut a = item(vec![password("now", 100, rev(99), &[])]);
        let mut b = a.clone();
        a.history = (1..=8)
            .map(|n| entry("a", Millis::from(n), rev(n)))
            .collect();
        b.history = (5..=14)
            .map(|n| entry("b", Millis::from(n) + 20, rev(n)))
            .collect();
        // Entries of a field the item does not hold, and one without a field: one group.
        for n in 30..=41 {
            let mut other = entry("other", Millis::from(n), rev(n));
            other.field_id = (n != 41).then_some(uuid(2));
            a.history.push(other);
        }
        let out = merged(&a, &b);
        let own: Vec<&HistoryEntry> = out
            .history
            .iter()
            .filter(|h| h.field_id == Some(uuid(1)))
            .collect();
        // Revs 5 to 8 are on both sides: one entry each, at the greater `replaced_at`.
        assert!(own.len() == 10 && own.iter().all(|h| h.replaced_at > 20));
        assert!(own[0].rev == Some(rev(14)) && own[9].rev == Some(rev(5)));
        assert!(out.history.len() == 20 && !out.history.iter().any(|h| h.rev == Some(rev(30))));
        assert!(out.history.iter().any(|h| h.field_id.is_none()));
        // Two different records at one stamp: one past it. Merging either input into that
        // record again changes nothing and stamps nothing.
        let record = merge_record(&a, &b);
        assert!(record.modified_at == 101 && payload(&record) == payload(&out));
        assert!(same(&merge_record(&record, &a), &record));
        assert!(same(&merge_record(&b, &record), &record));
    }

    #[test]
    fn markers_are_unioned_drop_their_entries_and_are_capped() {
        let mut a = item(vec![password("now", 100, rev(250), &[])]);
        let mut b = a.clone();
        a.history = vec![entry("x", 40, rev(1)), entry("y", 41, rev(2))];
        a.removed_history_ids.push(HistoryTombstone {
            rev: rev(3),
            removed_at: 50,
        });
        b.removed_history_ids.push(HistoryTombstone {
            rev: rev(3),
            removed_at: 60,
        });
        b.removed_history_ids.push(HistoryTombstone {
            rev: rev(1),
            removed_at: 2,
        });
        let out = merged(&a, &b);
        assert!(values(&out) == [("y".to_string(), 41)]);
        assert!(
            out.removed_history_ids[0]
                == HistoryTombstone {
                    rev: rev(3),
                    removed_at: 60
                }
        );
        assert!(out.removed_history_ids.len() == 2);

        // 262 more markers, 264 in all: the cap is 256 with one password field. The eight
        // oldest go, but not the oldest of all, whose rev one side still holds as an entry.
        let wide = |n: u16| Rev::from_bytes(u128::from(n).to_be_bytes());
        for n in 100..362 {
            b.removed_history_ids.push(HistoryTombstone {
                rev: wide(n),
                removed_at: Millis::from(n),
            });
        }
        let out = merged(&a, &b);
        let held = |r: Rev| out.removed_history_ids.iter().any(|m| m.rev == r);
        assert!(out.removed_history_ids.len() == 256 && held(rev(1)) && !held(rev(3)));
        assert!(!held(wide(100)) && !held(wide(106)) && held(wide(107)) && held(wide(361)));
    }

    #[test]
    fn the_whole_item_rules_take_one_side_whole() {
        let mut live = item(vec![password("one", 10, rev(1), &[(4, 2)])]);
        live.created_at = Some(7);
        let mut tombstone = item(vec![password("two", 5, rev(2), &[])]);
        (tombstone.deleted_at, tombstone.modified_at) = (Some(10), 10);
        tombstone.created_at = Some(3);
        // `deleted_at >= modified_at` of the live item: the tombstone, with its own field.
        let out = merged(&live, &tombstone);
        assert!(out.deleted_at == Some(10) && out.created_at == Some(3) && out.history.is_empty());
        assert!(out.fields[0].value.expose_secret() == "two" && out.fields[0].prior.is_empty());
        // Edited after the delete: the live item whole; `created_at` makes it a new record.
        live.fields[0].modified_at = 11;
        live.modified_at = 11;
        let out = merged(&live, &tombstone);
        assert!(out.deleted_at.is_none() && out.fields[0].prior == [(rev(4), 2)]);
        assert!(merge_record(&live, &tombstone).modified_at == 12);
        // Two tombstones at one stamp: the greater payload, in both directions.
        let mut other = tombstone.clone();
        other.title = "another".into();
        let out = merged(&tombstone, &other);
        assert!(payload(&out) == payload(&tombstone).max(payload(&other)) && out.modified_at == 10);
    }

    #[test]
    fn attributes_follow_their_own_stamps_and_ties_fall_to_the_bytes() {
        let mut a = item(vec![password("one", 10, rev(1), &[])]);
        let mut b = a.clone();
        (a.title, a.title_modified_at, a.modified_at) = ("renamed".into(), Some(30), 30);
        (b.favorite, b.favorite_modified_at, b.modified_at) = (true, Some(20), 20);
        (b.tags, b.tags_modified_at) = (vec!["b".into()], Some(15));
        (a.tags, a.tags_modified_at) = (vec!["a".into()], Some(15));
        let out = merged(&a, &b);
        assert!(out.title == "renamed" && out.favorite && out.tags == ["b"]);
        assert!(out.title_modified_at == Some(30) && out.favorite_modified_at == Some(20));
        assert!(out.modified_at == 30 && merge_record(&a, &b).modified_at == 31);
    }

    #[test]
    fn removal_markers_at_one_stamp_list_the_lesser_id_first_and_missing_stamps_are_pinned() {
        let mut a = item(vec![]);
        let mut b = item(vec![]);
        (a.modified_at, b.modified_at) = (40, 50);
        for n in [3, 1, 70] {
            a.removed_fields.push(FieldTombstone {
                id: uuid(n),
                removed_at: 5,
            });
            a.removed_attachments.push(AttachmentTombstone {
                id: uuid(n),
                removed_at: 5,
            });
        }
        b.removed_fields.push(FieldTombstone {
            id: uuid(2),
            removed_at: 5,
        });
        b.removed_fields.push(FieldTombstone {
            id: uuid(4),
            removed_at: 6,
        });
        let out = merged(&a, &b);
        let ids: Vec<Uuid> = out.removed_fields.iter().map(|m| m.id).collect();
        assert!(ids == [uuid(4), uuid(1), uuid(2), uuid(3), uuid(70)]);
        let ids: Vec<Uuid> = out.removed_attachments.iter().map(|m| m.id).collect();
        assert!(ids == [uuid(1), uuid(3), uuid(70)]);
        // 67 markers, three past the cap: the end of the list goes first, at one stamp the
        // greater id.
        for n in 100..162 {
            b.removed_fields.push(FieldTombstone {
                id: uuid(n),
                removed_at: 9,
            });
        }
        let out = merged(&a, &b);
        let kept = |n: u8| out.removed_fields.iter().any(|m| m.id == uuid(n));
        assert!(out.removed_fields.len() == 64 && kept(1) && !kept(2) && !kept(3) && !kept(70));

        // A missing attribute stamp reads as its own copy's `modified_at`, and is pinned
        // there before that copy's stamp is raised, in the merge and in the final stamp.
        let mut old = item(vec![]);
        let mut new = item(vec![]);
        (old.modified_at, old.title_modified_at, old.title) = (20, None, "old".into());
        (new.modified_at, new.title_modified_at, new.title) = (30, Some(10), "new".into());
        let out = merged(&old, &new);
        assert!(out.title == "old" && out.title_modified_at == Some(20) && out.modified_at == 30);
        (
            new.title_modified_at,
            new.favorite,
            new.favorite_modified_at,
        ) = (None, true, Some(25));
        (old.favorite_modified_at, old.modified_at) = (Some(26), 30);
        let record = merge_record(&old, &new);
        assert!(record.modified_at == 31 && record.title_modified_at == Some(30));
    }
}
