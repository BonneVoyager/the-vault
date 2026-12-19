//! The normal form of an item's format 5 members (`docs/format-5-design.md` §3, §4): the
//! lineage list `prior` of every field, the deletion markers `removed_history_ids` and the
//! history. Every function here is a function of the item's content alone, never of the
//! order a list is held in, and applying it twice changes nothing.
//!
//! The format 5 decoder applies [`normalize`] to every item it reads ("clamped on read, not
//! refused", §6), so an item read from a version 5 file is in this form. The encoder does
//! not rely on that: [`crate::format::encode_item_plain_for`] orders the lists itself.
//!
//! Not applied here, because it cannot be decided from one item: the cap on
//! `removed_history_ids` (§4 "Deletion"), which drops only markers whose `rev` *neither
//! side* of a merge holds.
//!
//! [`enter_format_5`] is how an item written before format 5 comes into it (§6).

use std::collections::{BTreeMap, BTreeSet};

use secrecy::ExposeSecret;
use uuid::Uuid;

use super::{HISTORY_CAP, LINEAGE_CAP, merge};
use crate::format::{VALUE_ID_VERSION, history_order_key};
use crate::item::{Field, HistoryEntry, HistoryTombstone, Item, Millis, Rev};

/// Bring every format 5 member of `item` to its normal form. Nothing else is touched, and
/// no stamp of the item or of a field moves.
pub(crate) fn normalize(item: &mut Item) {
    for field in &mut item.fields {
        normalize_prior(&mut field.prior, field.rev.as_ref(), field.modified_at);
    }
    normalize_markers(&mut item.removed_history_ids, item.modified_at);
    // The legacy stamps keep the form format 4 gave them (newest first, one each, at most
    // `HISTORY_CAP`); format 5 never adds one and never clamps one: they are matched by
    // value. The bound also bounds `legacy_removes`.
    merge::normalize_removed_history(&mut item.removed_history);
    normalize_history(item);
}

/// Bring an item written before format 5 into it (design §6): what the upgrade does to
/// every item, and what a format 5 merge or restore does to an item of a format 4 file.
/// Deterministic, so two devices converting equal items hold equal items. In this order:
///
/// 1. the three names format 5 owns stop being unknown keys: an extra called `rev` or
///    `prior` on a field, or `removed_history_ids` on the item, is dropped (no writer of
///    this project ever made one; from here on the name means the member);
/// 2. every field without an id gets [`Rev::for_value`] and an empty `prior`, every history
///    entry without one [`Rev::for_entry`] of its `replaced_at` **as stored**;
/// 3. [`normalize`]: legacy stamps and markers are applied, then stamps are clamped, then
///    the lists are ordered and cut.
///
/// A field or entry that already has an id keeps it, so converting twice is converting
/// once. No stamp of the item or of a field moves: the conversion restamps nothing.
pub(crate) fn enter_format_5(item: &mut Item) {
    drop_reserved_names(item);
    for field in &mut item.fields {
        if field.rev.is_none() {
            field.rev = Some(Rev::for_value(field.id, field.value.expose_secret()));
            field.prior.clear();
        }
    }
    for entry in &mut item.history {
        if entry.rev.is_none() {
            let namespace = entry.field_id.unwrap_or(item.id);
            let value = entry.value.expose_secret();
            entry.rev = Some(Rev::for_entry(namespace, entry.replaced_at, value));
        }
    }
    normalize(item);
}

/// From format 5 on the three names are members, never unknown keys (the encoder does not
/// write such an extra either, so memory and file stay equal).
fn drop_reserved_names(item: &mut Item) {
    item.extras
        .retain(|(key, _)| key.as_text() != Some("removed_history_ids"));
    for field in &mut item.fields {
        field
            .extras
            .retain(|(key, _)| !matches!(key.as_text(), Some("rev" | "prior")));
    }
}

/// The last step of a write (`insert`, `update`, `set_field`): what the format 5 members of
/// `item` are once the caller's change is in it and every stamp is final. `before` is the
/// item as the vault held it when the call began; `None` for an insert, which at format 5
/// is only ever of an id the vault does not hold (`prepare_insert`). Below format 5 the ids
/// are not state and are taken off ([`forget_ids`]). At 5 (design §4 "Writes") **no id, pair
/// or marker is taken from the caller**:
///
/// - markers and legacy stamps are the ones held before; only the deletion calls write a
///   marker, and nothing is ever added to the legacy list (§3);
/// - a history entry equal in all four members to one held before keeps its id; any other
///   is the caller's and keeps its value under a fresh random id;
/// - a field held before with the same value keeps `rev` and `prior`, whatever else
///   changed. With another value it gets a fresh `rev`, `prior` gains the old `(rev,
///   stamp)`, and when the kind BEFORE the write keeps history the old value is recorded
///   at the field's new stamp under the old `rev`, or under a fresh one when the old `rev`
///   is under a marker or the history holds another value under it (a damaged or planted
///   entry), so that neither can swallow the value just replaced;
/// - a field not held before gets a fresh `rev` and an empty `prior`.
///
/// Ends in [`normalize`]. The history limit is applied before the caller's entries get
/// their random ids, so which of them stay never depends on a random number and the
/// length of an insert can be known beforehand (`serialized_len_with`).
///
/// Cost: every lookup into `before` goes through a sorted index, so a write is
/// O((fields + entries) log entries); matching the entries by a scan was quadratic
/// (security review 2026-12-18 N3: 0.6 s per write at 40,000 entries). Measured with the
/// index on an item of 4,000 password fields and 40,000 entries: about 35 ms per write in
/// a release build and 0.28 s in a debug build, the same whether one field changed or all
/// of them; most of it is the two [`normalize`] passes and the caller's clone.
pub(crate) fn settle_write(version: u16, item: &mut Item, before: Option<&Item>) {
    if version < VALUE_ID_VERSION {
        return forget_ids(item);
    }
    drop_reserved_names(item);
    item.removed_history_ids = before.map_or_else(Vec::new, |b| b.removed_history_ids.clone());
    item.removed_history = before.map_or_else(Vec::new, |b| b.removed_history.clone());
    // What the vault held, indexed: its entries whole, the one value each rev names there
    // (`before` is in the normal form: one entry per rev), and the marked revs.
    let (mut held, mut value_of) = (BTreeSet::new(), BTreeMap::new());
    for h in before.iter().flat_map(|b| &b.history) {
        held.insert(history_order_key(h));
        value_of.extend(
            h.rev
                .as_ref()
                .map(|rev| (rev, h.value.expose_secret().as_str())),
        );
    }
    let markers = before.iter().flat_map(|b| &b.removed_history_ids);
    let marked: BTreeSet<&Rev> = markers.map(|m| &m.rev).collect();
    for entry in &mut item.history {
        if !held.contains(&history_order_key(entry)) {
            entry.rev = None;
        }
    }
    settle_fields(
        &mut item.fields,
        &mut item.history,
        before,
        &marked,
        &value_of,
    );
    normalize(item);
    for entry in item.history.iter_mut().filter(|h| h.rev.is_none()) {
        entry.rev = Some(Rev::random());
    }
    normalize(item);
}

/// The field rule a write and a restore share (design §4 "Writes", "Restore"; see
/// [`settle_write`]): `rev` and `prior` of every field of `fields`, each already at its
/// final stamp, from the copy `before` holds, and into `history` the entry of each value
/// replaced. `marked` and `value_of` are the marked revs and the one value each rev names
/// in the history the entries will join.
fn settle_fields(
    fields: &mut [Field],
    history: &mut Vec<HistoryEntry>,
    before: Option<&Item>,
    marked: &BTreeSet<&Rev>,
    value_of: &BTreeMap<&Rev, &str>,
) {
    for field in fields {
        let prev = before.and_then(|b| b.field_by_id(field.id));
        let Some((prev, old)) = prev.and_then(|p| Some((p, p.rev.clone()?))) else {
            (field.rev, field.prior) = (Some(Rev::random()), Vec::new());
            continue;
        };
        field.prior = prev.prior.clone();
        if field.value.expose_secret() == prev.value.expose_secret() {
            field.rev = Some(old);
            continue;
        }
        field.rev = Some(Rev::random());
        field.prior.push((old.clone(), prev.modified_at));
        if merge::keeps_history(prev.kind) {
            // One rev names one entry: under a marker, or beside another value that holds
            // this rev already, the entry of the value just replaced would not survive.
            let value = prev.value.expose_secret().as_str();
            let taken = marked.contains(&old) || value_of.get(&old).is_some_and(|v| *v != value);
            let mut entry = HistoryEntry::new(prev.value.clone(), field.modified_at, Some(prev.id));
            entry.rev = Some(if taken { Rev::random() } else { old });
            history.push(entry);
        }
    }
}

/// The last step of a restore at format 5 (design §4 "Restore"). `item` is the backup's
/// item, already in format 5 and with every stamp at the restore stamp `t`, which is past
/// every stamp either copy held; `ours` is the item as the vault holds it, live, in the
/// trash or stripped, or `None`. A restore is a write of the backup's values made now:
///
/// - markers, legacy stamps and entries are the union of both copies, in the normal form:
///   an entry keeps its id (it is the same entry on every device, and a marker either
///   copy holds keeps removing it), a marker its `removed_at`;
/// - the fields follow the rule of a write ([`settle_fields`]) against `ours`, a copy in
///   the trash included: an unchanged value keeps OUR `rev` and `prior`; a changed one
///   gets a fresh `rev`, `prior` gains our `(rev, stamp)`, and when our copy's kind keeps
///   history our value is recorded at `t`, under a fresh id when its own is under a
///   marker of the union or names another value there; a field we do not hold gets a
///   fresh `rev` and an empty `prior`. Nothing of the backup's `rev` or `prior` stays.
///
/// No stamp walk: an entry is named by its id, and every other entry is below `t`
/// (`replaced_at <= modified_at` on both copies), so the value replaced is the newest of
/// its field. No marker cap either, as in a write: the cap is the merge's.
pub(crate) fn settle_restore(item: &mut Item, ours: Option<&Item>) {
    if let Some(held) = ours {
        item.history.extend(held.history.iter().cloned());
        let markers = held.removed_history_ids.iter().cloned();
        item.removed_history_ids.extend(markers);
        item.removed_history
            .extend_from_slice(&held.removed_history);
    }
    normalize(item);
    let markers = item.removed_history_ids.iter();
    let marked: BTreeSet<&Rev> = markers.map(|m| &m.rev).collect();
    let entries = item.history.iter();
    let value_of: BTreeMap<&Rev, &str> = entries
        .filter_map(|h| Some((h.rev.as_ref()?, h.value.expose_secret().as_str())))
        .collect();
    let mut replaced = Vec::new();
    settle_fields(&mut item.fields, &mut replaced, ours, &marked, &value_of);
    item.history.append(&mut replaced);
    normalize(item);
}

/// Take every format 5 id off `item`. Below format 5 the ids are not part of an item's
/// state (no file holds them), but memory can: a field or entry copied whole from
/// somewhere that had them. Whoever takes an item out of a pre-5 vault into format 5 calls
/// this first and [`enter_format_5`] second, so that a session and its own saved file
/// convert to the same bytes (design §6: two upgrades of one state are equal).
pub(crate) fn forget_ids(item: &mut Item) {
    for field in &mut item.fields {
        (field.rev, field.prior) = (None, Vec::new());
    }
    item.history.iter_mut().for_each(|entry| entry.rev = None);
    item.removed_history_ids.clear();
}

/// Whether every field and every history entry of `item` carries its id, as every item of
/// a version 5 vault must: [`enter_format_5`] and each write assign them, nothing removes
/// them.
pub(crate) fn has_ids(item: &Item) -> bool {
    item.fields.iter().all(|f| f.rev.is_some()) && item.history.iter().all(|h| h.rev.is_some())
}

/// Whether `entry` is the current value of its live field: the field's `rev` AND its value
/// (design §4 "Deletion", §9.2). Such an entry cannot be deleted: a marker on it would name
/// the value in use. Both must match, so a planted entry that only borrows the `rev` is
/// not protected.
pub(crate) fn is_current(item: &Item, entry: &HistoryEntry) -> bool {
    let field = entry.field_id.and_then(|id| item.field_by_id(id));
    field.is_some_and(|f| {
        entry.rev.is_some()
            && f.rev == entry.rev
            && f.value.expose_secret() == entry.value.expose_secret()
    })
}

/// The ids a deletion of every entry `pick` chooses must mark (design §4 "Deletion"); empty
/// when it chooses nothing that may be deleted. An entry that [`is_current`] is left out.
/// For an entry with a DERIVED id (it was written before format 5) that names its field,
/// the field-form id of its value is marked too (§6), so that the value does not come back
/// as the loser of a merge with a pre-upgrade file, unless the field holds that value now
/// (compared by value): the marker would then name the value in use. A derived entry
/// without `field_id` (written before field ids existed, or imported) could have been the
/// value of any field, so the field form is marked under every live password or PIN field
/// that does not hold the value now. What a field-form marker removes on every read: the
/// block marked RULE in [`normalize_history`].
pub(crate) fn deletion_marks(item: &Item, pick: impl Fn(&HistoryEntry) -> bool) -> Vec<Rev> {
    let mut marks = Vec::new();
    for entry in item
        .history
        .iter()
        .filter(|h| pick(h) && !is_current(item, h))
    {
        let Some(rev) = entry.rev.clone() else {
            continue;
        };
        let value = entry.value.expose_secret();
        let in_use = |f: &Field| f.value.expose_secret() == value;
        let free = |f: &&Field| merge::keeps_history(f.kind) && !in_use(f);
        match entry.field_id.filter(|_| rev.is_derived()) {
            Some(id) if !item.field_by_id(id).is_some_and(in_use) => {
                marks.push(Rev::for_value(id, value));
            }
            None if rev.is_derived() => {
                marks.extend(
                    item.fields
                        .iter()
                        .filter(free)
                        .map(|f| Rev::for_value(f.id, value)),
                );
            }
            _ => {}
        }
        marks.push(rev);
    }
    marks
}

/// Put a marker on each of `revs` at the item's stamp, which the caller has just advanced,
/// and bring the item back to the normal form: that is what takes the marked entries out.
/// No cap is applied here: §4 drops only markers "neither side holds", which one item
/// cannot know (a marked entry never stays in its own item), so the cap is the merge's.
pub(crate) fn remove_marked(item: &mut Item, revs: Vec<Rev>) {
    let removed_at = item.modified_at;
    let marker = |rev| HistoryTombstone { rev, removed_at };
    item.removed_history_ids
        .extend(revs.into_iter().map(marker));
    normalize(item);
}

/// Whether `item` carries no format 5 id, pair or marker, as every item of a vault below
/// format 5 must: each write there ends in [`forget_ids`].
pub(crate) fn has_no_ids(item: &Item) -> bool {
    let bare = |f: &Field| f.rev.is_none() && f.prior.is_empty();
    item.removed_history_ids.is_empty()
        && item.fields.iter().all(bare)
        && item.history.iter().all(|h| h.rev.is_none())
}

/// Whether a legacy stamp of `removed_history` removes this entry (design §3): only when
/// `rev` is the history-form id of (the entry's namespace, that stamp, the entry's value),
/// whatever stamp the entry carries now. So a stamp removes exactly the entries format 4
/// removed with it, and never an entry that only sits at that stamp: one with an id of its
/// own, one derived from another stamp and clamped since, one derived for another value.
/// It never looks at a field. Cost, paid on every read of an item at format 5: one SHA-1
/// over the value per legacy stamp for each DERIVED entry, so at most `HISTORY_CAP` (ten)
/// per entry, and the number of entries is bounded by the file size cap.
fn legacy_removes(item_id: Uuid, entry: &HistoryEntry, rev: &Rev, stamps: &[Millis]) -> bool {
    let namespace = entry.field_id.unwrap_or(item_id);
    let derived = |at: &Millis| Rev::for_entry(namespace, *at, entry.value.expose_secret());
    rev.is_derived() && stamps.iter().any(|at| *rev == derived(at))
}

/// A field's `prior`: one pair per `rev` with the greatest stamp seen for it, never the
/// field's own `rev`, newest first by `(stamp, rev)`, the [`LINEAGE_CAP`] greatest.
///
/// Stamps are first clamped to the field's `modified_at` (security review 2026-12-15 N3;
/// **beyond the design text**, which clamps only `replaced_at`): every pair a write or a
/// merge adds is at or below the stamp of the copy that holds it, so only a damaged or
/// hand-made file is changed, and without the clamp one `u64::MAX` pair would rank first
/// in every lineage it is ever unioned into.
fn normalize_prior(prior: &mut Vec<(Rev, Millis)>, own: Option<&Rev>, field_at: Millis) {
    for pair in prior.iter_mut() {
        pair.1 = pair.1.min(field_at);
    }
    prior.sort_by(|a, b| (b.1, &b.0).cmp(&(a.1, &a.0)));
    first_per_rev(prior, |(rev, _)| Some(rev));
    prior.retain(|(rev, _)| Some(rev) != own);
    prior.truncate(LINEAGE_CAP);
}

/// `removed_history_ids`: one marker per `rev` with the greatest `removed_at`, newest first
/// by `(removed_at, rev)`. `removed_at` is first clamped to the item's `modified_at` (N3,
/// as for [`normalize_prior`]: a removal stamps the item, so no honest marker is ahead).
fn normalize_markers(markers: &mut Vec<HistoryTombstone>, item_at: Millis) {
    for marker in markers.iter_mut() {
        marker.removed_at = marker.removed_at.min(item_at);
    }
    markers.sort_by(|a, b| (b.removed_at, &b.rev).cmp(&(a.removed_at, &a.rev)));
    first_per_rev(markers, |marker| Some(&marker.rev));
}

/// `history`, given normalised markers. In this order:
///
/// 1. an entry whose `rev` is under a marker of this item, or that a legacy stamp removes
///    ([`legacy_removes`]), or whose value a field-form marker names (the block marked
///    RULE below), is dropped. §4 states that under "History merge"; it is applied
///    on read as well because no write or merge leaves such an entry, and a file that holds
///    one would otherwise not be a fixpoint of a merge with itself and would let a deleted
///    value keep one of the ten places;
/// 2. `replaced_at` is clamped to the item's `modified_at` (§4 "Restore": the invariant
///    that makes a restore's entry the newest, and the end of `u64::MAX` history stamps);
/// 3. one entry per `rev`: the one with the greatest `replaced_at`, and of several at that
///    stamp the first by [`history_order_key`], so the choice never depends on position;
/// 4. newest first by that key, and of each field the [`HISTORY_CAP`] newest stay. Entries
///    of a field the item no longer holds, or without `field_id`, share one such group.
///
/// An entry without a `rev` (none exists in a version 5 vault) is only counted. It is not
/// clamped: its id, when it gets one, must come from the stamp as stored.
fn normalize_history(item: &mut Item) {
    let marked: BTreeSet<&Rev> = item.removed_history_ids.iter().map(|m| &m.rev).collect();
    let live: BTreeSet<Uuid> = item.fields.iter().map(|f| f.id).collect();
    let (item_id, legacy) = (item.id, &item.removed_history);
    let history: &mut Vec<HistoryEntry> = &mut item.history;
    // RULE 2026-12-19 (final review of package 3, to be confirmed by the owner; this block
    // and `named` in `five::cap_markers` are all of it, the reference model apart): an
    // entry with a DERIVED id that names its field is also dropped when the field-form id
    // of (its field, its value) is under a marker. A deletion at 5 marks that id
    // ([`deletion_marks`]), and a device that replaced the same value before its own
    // upgrade holds it under a history-form id of its own stamp, which no marker names:
    // without this the value returned from that device, against §6 "a value deleted after
    // the upgrade does not return from a pre-upgrade file". An entry with a random id
    // (written at 5) is never touched, nor one without `field_id`. Cost: one SHA-1 per
    // such entry, and none unless the item holds a derived marker.
    let by_value = marked.iter().any(|rev| rev.is_derived());
    let named = |h: &HistoryEntry, rev: &Rev| {
        let form = |f| Rev::for_value(f, h.value.expose_secret());
        by_value && rev.is_derived() && h.field_id.is_some_and(|f| marked.contains(&form(f)))
    };
    // End of the rule but for `|| named(h, rev)` below.
    history.retain(|h| {
        let removed =
            |rev| marked.contains(rev) || legacy_removes(item_id, h, rev, legacy) || named(h, rev);
        !h.rev.as_ref().is_some_and(removed)
    });
    for entry in history.iter_mut().filter(|h| h.rev.is_some()) {
        entry.replaced_at = entry.replaced_at.min(item.modified_at);
    }
    history.sort_by(|a, b| history_order_key(b).cmp(&history_order_key(a)));
    first_per_rev(history, |h| h.rev.as_ref());
    let mut held: BTreeMap<Option<Uuid>, usize> = BTreeMap::new();
    history.retain(|h| {
        let group = h.field_id.filter(|id| live.contains(id));
        let count = held.entry(group).or_insert(0);
        *count += 1;
        *count <= HISTORY_CAP
    });
}

/// Of the elements that share a `rev`, keep the first; one without a `rev` always stays.
fn first_per_rev<T>(items: &mut Vec<T>, rev: impl Fn(&T) -> Option<&Rev>) {
    let mut seen = BTreeSet::new();
    let first: Vec<bool> = items
        .iter()
        .map(|item| rev(item).is_none_or(|rev| seen.insert(rev)))
        .collect();
    let mut first = first.into_iter();
    items.retain(|_| first.next().unwrap_or(true));
}

#[cfg(test)]
pub(super) mod tests {
    use ciborium::Value;
    use proptest::prelude::*;
    use secrecy::{ExposeSecret, SecretString};

    use super::*;
    use crate::format::{VALUE_ID_VERSION as V5, decode_item_plain, encode_item_plain_for};
    use crate::item::{Field, FieldKind};

    const MAX: Millis = u64::MAX;

    fn rev(n: u8) -> Rev {
        Rev::from_bytes([n; 16])
    }

    fn entry(n: u8, at: Millis, field: u128, value: &str) -> HistoryEntry {
        let field_id = (field != 0).then(|| Uuid::from_u128(field));
        let mut entry = HistoryEntry::new(SecretString::new(value.into()), at, field_id);
        entry.rev = Some(rev(n));
        entry
    }

    /// An item stamped `at` with the live fields 1 and 2 (revs 1 and 2), each stamped `at`.
    fn item(at: Millis) -> Item {
        let mut item = Item::new("t", Uuid::nil(), at);
        item.id = Uuid::from_u128(0x17);
        for n in 1..=2u8 {
            let mut f = Field::new("f", FieldKind::Password, SecretString::new("v".into()), at);
            (f.id, f.rev) = (Uuid::from_u128(n.into()), Some(rev(n)));
            item.fields.push(f);
        }
        item
    }

    type Pairs = Vec<(u8, Millis)>;
    type Entries = Vec<(u8, Millis, u128, String)>;

    /// The format 5 members as plain data: each field's `prior`, the history, the markers.
    fn view(item: &Item) -> (Vec<Pairs>, Entries, Pairs) {
        let n = |rev: &Rev| rev.as_bytes()[0];
        let prior = |f: &Field| f.prior.iter().map(|(rev, at)| (n(rev), *at)).collect();
        let entry = |h: &HistoryEntry| {
            let field = h.field_id.map_or(0, |id| id.as_u128());
            let value = h.value.expose_secret().clone();
            (n(h.rev.as_ref().unwrap()), h.replaced_at, field, value)
        };
        let marker = |m: &HistoryTombstone| (n(&m.rev), m.removed_at);
        (
            item.fields.iter().map(prior).collect(),
            item.history.iter().map(entry).collect(),
            item.removed_history_ids.iter().map(marker).collect(),
        )
    }

    #[test]
    fn prior_and_markers_keep_one_pair_per_rev_clamped_newest_first() {
        let mut it = item(50);
        // Field 1 (own rev 1): a rev twice, its own rev, a stamp past the field's, a tie.
        it.fields[0].prior = vec![(2, 10), (2, 30), (1, 20), (3, MAX), (4, 30), (5, 60)]
            .into_iter()
            .map(|(n, at)| (rev(n), at))
            .collect();
        // Field 2: 40 revs at 40 stamps; the 32 newest stay.
        it.fields[1].prior = (0..40u8).map(|i| (rev(10 + i), i.into())).collect();
        it.removed_history_ids = [(1, 10), (1, 30), (2, MAX), (3, 30)]
            .map(|(n, removed_at)| HistoryTombstone {
                rev: rev(n),
                removed_at,
            })
            .to_vec();
        normalize(&mut it);
        let (prior, _, markers) = view(&it);
        assert_eq!(prior[0], [(5, 50), (3, 50), (4, 30), (2, 30)]);
        let newest: Vec<(u8, Millis)> = (8..40u8).rev().map(|i| (10 + i, i.into())).collect();
        assert_eq!(prior[1], newest);
        assert_eq!(markers, [(2, 50), (3, 30), (1, 30)]);
    }

    #[test]
    fn history_is_clamped_then_ordered_one_entry_per_rev_ten_per_field() {
        let mut it = item(50);
        it.removed_history_ids.push(HistoryTombstone {
            rev: rev(9),
            removed_at: 5,
        });
        // Field 2: clamped first, so the greater rev leads although its stamp was the
        // smaller; a rev twice (the later stamp stays); a rev twice at one stamp (the
        // greater value stays); an entry under the marker (dropped).
        it.history = vec![
            entry(1, 70, 2, "x"),
            entry(8, 60, 2, "x"),
            entry(5, 20, 2, "old"),
        ];
        it.history
            .extend([entry(5, 30, 2, "new"), entry(6, 30, 2, "a")]);
        it.history
            .extend([entry(6, 30, 2, "b"), entry(9, 40, 2, "gone")]);
        // Field 1 holds twelve, the dead field 7 and the id-less entries eight each.
        it.history
            .extend((0..12u8).map(|i| entry(100 + i, i.into(), 1, "one")));
        it.history
            .extend((0..8u8).map(|i| entry(120 + i, (2 * i).into(), 7, "dead")));
        it.history
            .extend((0..8u8).map(|i| entry(140 + i, (2 * i + 1).into(), 0, "none")));
        it.history.reverse();
        normalize(&mut it);
        let (_, history, _) = view(&it);
        let of = |field| -> Entries { history.iter().filter(|h| h.2 == field).cloned().collect() };
        let two = [(8, 50, "x"), (1, 50, "x"), (6, 30, "b"), (5, 30, "new")];
        assert_eq!(
            of(2),
            two.map(|(n, at, value)| (n, at, 2, value.to_owned()))
        );
        let one: Entries = (2..12u8)
            .rev()
            .map(|i| (100 + i, i.into(), 1, "one".into()))
            .collect();
        assert_eq!(of(1), one);
        // One group of ten for both: stamps 15 down to 6, taken from either by stamp alone.
        let shared: Vec<Millis> = history
            .iter()
            .filter(|h| h.2 == 7 || h.2 == 0)
            .map(|h| h.1)
            .collect();
        assert_eq!(shared, (6..16).rev().collect::<Vec<Millis>>());
        assert!(
            history
                .windows(2)
                .all(|w| (w[0].1, w[0].0) > (w[1].1, w[1].0))
        );
    }

    /// `item(at)` as it is below format 5: no field has an id.
    fn old(at: Millis) -> Item {
        let mut it = item(at);
        it.fields.iter_mut().for_each(|f| f.rev = None);
        it
    }

    fn old_entry(at: Millis, field: u128, value: &str) -> HistoryEntry {
        HistoryEntry {
            rev: None,
            ..entry(0, at, field, value)
        }
    }

    /// Every member format 5 adds or orders, compared in the order held. Never printed.
    pub(crate) fn same(a: &Item, b: &Item) -> bool {
        let fields = |i: &Item| -> Vec<_> {
            let of = |f: &Field| (f.rev.clone(), f.prior.clone(), f.extras.len());
            i.fields.iter().map(of).collect()
        };
        let entries = |i: &Item| -> Vec<_> {
            let of = |h: &HistoryEntry| {
                let (at, rev, field, value) = history_order_key(h);
                (at, rev.cloned(), field, value.to_owned())
            };
            i.history.iter().map(of).collect()
        };
        (
            fields(a),
            entries(a),
            &a.removed_history_ids,
            &a.removed_history,
            a.extras.len(),
        ) == (
            fields(b),
            entries(b),
            &b.removed_history_ids,
            &b.removed_history,
            b.extras.len(),
        )
    }

    #[test]
    fn the_conversion_derives_from_stored_stamps_then_clamps_and_owns_the_three_names() {
        let mut it = old(50);
        let extra = |name: &str| (Value::Text(name.into()), Value::Null);
        it.extras = vec![extra("removed_history_ids"), extra("kept")];
        it.fields[0].extras = vec![extra("rev"), extra("prior"), extra("kept")];
        it.fields[0].prior = vec![(rev(9), 1)];
        it.history = vec![
            old_entry(MAX, 1, "a"),
            old_entry(70, 0, "b"),
            old_entry(20, 1, "c"),
        ];
        assert!(!has_ids(&it));
        enter_format_5(&mut it);
        let one = Uuid::from_u128(1);
        assert!(
            it.fields[0].rev == Some(Rev::for_value(one, "v")) && it.fields[0].prior.is_empty()
        );
        assert!(it.fields[0].extras == [extra("kept")] && it.extras == [extra("kept")]);
        // Ids from the stamps as stored, stamps clamped afterwards; an entry without a
        // field id is named under the item's.
        let (a, b) = (
            Rev::for_entry(one, MAX, "a"),
            Rev::for_entry(it.id, 70, "b"),
        );
        let want = [(b, 50), (a, 50), (Rev::for_entry(one, 20, "c"), 20)];
        let got: Vec<_> = it
            .history
            .iter()
            .map(|h| (h.rev.clone().unwrap(), h.replaced_at))
            .collect();
        assert!(got.len() == 3 && want.iter().all(|w| got.contains(w)) && has_ids(&it));
        // Nothing is restamped.
        assert!(it.modified_at == 50 && it.fields.iter().all(|f| f.modified_at == 50));
        // The normal form alone never clamps an entry that has no id yet: the id it gets
        // later (here, or from the encoder) must still come from the stamp as stored.
        let mut bare = old(50);
        bare.history = vec![old_entry(MAX, 1, "a")];
        normalize(&mut bare);
        assert!(bare.history[0].replaced_at == MAX && bare.history[0].rev.is_none());
    }

    #[test]
    fn a_legacy_stamp_removes_only_the_history_form_of_that_stamp() {
        let one = Uuid::from_u128(1);
        let mut it = item(30);
        it.removed_history = vec![30];
        // A field's current value is never looked at, whatever id it carries.
        it.fields[0].rev = Some(Rev::for_entry(one, 30, "v"));
        let with = |rev: Rev, value: &str| HistoryEntry {
            rev: Some(rev),
            ..entry(0, 30, 1, value)
        };
        it.history = vec![
            with(Rev::for_entry(one, 30, "gone"), "gone"), // what format 4 removed with 30
            with(Rev::for_entry(one, 30, "a"), "b"),       // an id made for another value
            with(Rev::for_entry(one, 99, "c"), "c"),       // from another stamp, clamped since
            with(Rev::for_entry(it.id, 30, "d"), "d"),     // under another namespace
            with(Rev::for_value(one, "e"), "e"),           // the field form
            with(Rev::random(), "f"),                      // an id of its own
        ];
        normalize(&mut it);
        let mut left: Vec<&str> = it
            .history
            .iter()
            .map(|h| h.value.expose_secret().as_str())
            .collect();
        left.sort_unstable();
        assert_eq!(left, ["b", "c", "d", "e", "f"]);
        assert!(it.fields[0].rev == Some(Rev::for_entry(one, 30, "v")));
        // Through the conversion every entry format 4 held at a marked stamp goes, as it
        // did there, and the stamps stay: newest first, one each, never added to.
        let mut it = old(40);
        it.removed_history = vec![7, 30, 30];
        it.history = vec![
            old_entry(30, 1, "x"),
            old_entry(30, 0, "y"),
            old_entry(31, 1, "x"),
        ];
        enter_format_5(&mut it);
        assert!(it.history.len() == 1 && it.history[0].replaced_at == 31);
        assert_eq!(it.removed_history, [30, 7]);
    }

    /// The rule of 2026-12-19 in `normalize_history`.
    #[test]
    fn a_field_form_marker_removes_the_derived_entries_of_that_field_and_value() {
        let (one, two) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let mut it = item(30);
        let with = |rev: Rev, at: Millis, field: u128, value: &str| HistoryEntry {
            rev: Some(rev),
            ..entry(0, at, field, value)
        };
        it.history = vec![
            with(Rev::for_entry(one, 20, "gone"), 20, 1, "gone"), // a record from before 5
            with(Rev::for_entry(one, 7, "gone"), 21, 1, "gone"),  // from another stamp
            with(Rev::random(), 22, 1, "gone"),                   // written at 5
            with(Rev::for_entry(one, 23, "kept"), 23, 1, "kept"), // another value
            with(Rev::for_entry(two, 24, "gone"), 24, 2, "gone"), // another field
            with(Rev::for_entry(it.id, 25, "gone"), 25, 0, "gone"), // no field
        ];
        let stamps =
            |it: &Item| -> Vec<Millis> { it.history.iter().map(|h| h.replaced_at).collect() };
        // No marker, or only one that is not a field form of these: nothing goes.
        let (rev, removed_at) = (Rev::for_value(two, "kept"), 9);
        it.removed_history_ids = vec![HistoryTombstone { rev, removed_at }];
        normalize(&mut it);
        assert_eq!(stamps(&it), [25, 24, 23, 22, 21, 20]);
        let (rev, removed_at) = (Rev::for_value(one, "gone"), 9);
        it.removed_history_ids
            .push(HistoryTombstone { rev, removed_at });
        normalize(&mut it);
        assert_eq!(stamps(&it), [25, 24, 23, 22]);
        assert!(it.removed_history_ids.len() == 2);
    }

    /// A pre-5 item: no ids, entries of live, dead and no field around its own stamp (and
    /// at `u64::MAX`), values that repeat, legacy stamps that hit and miss, in any order.
    fn old_item() -> impl Strategy<Value = Item> {
        let stamp = prop_oneof![4 => 0u64..8, 1 => Just(MAX)];
        let entries = prop::collection::vec((stamp.clone(), 0u128..4, "[ab]"), 0..30);
        (3u64..8, entries, prop::collection::vec(stamp, 0..3)).prop_map(|(at, entries, legacy)| {
            let mut it = old(at);
            it.history = entries
                .iter()
                .map(|(at, f, v)| old_entry(*at, *f, v))
                .collect();
            it.removed_history = legacy;
            // A `prior` on a field without an id (carried in by a caller) on every other.
            it.fields[at as usize % 2].prior = vec![(rev(9), 1)];
            it
        })
    }

    proptest! {
        #[test]
        fn the_conversion_is_idempotent_blind_to_order_and_what_the_codec_gives(raw in old_item()) {
            let mut once = raw.clone();
            enter_format_5(&mut once);
            prop_assert!(has_ids(&once));
            let mut twice = once.clone();
            enter_format_5(&mut twice);
            prop_assert!(same(&twice, &once));
            // Written at 5 and read back, the converted item is itself.
            let plain = encode_item_plain_for(V5, &once);
            prop_assert!(same(&read(&plain, &raw), &once));
            // The encoder's backstop: the item written at 5 WITHOUT its ids reads back as
            // exactly what the conversion assigns.
            prop_assert!(same(&read(&encode_item_plain_for(V5, &raw), &raw), &once));
            // Another device holding the same item, in another order, gets the same bytes.
            let mut other = raw.clone();
            other.history.reverse();
            other.removed_history.reverse();
            enter_format_5(&mut other);
            prop_assert!(*encode_item_plain_for(V5, &other) == *plain);
        }
    }

    /// An item with colliding revs, stamps on both sides of its own (and `u64::MAX`),
    /// entries of live, dead and no field, and lists longer than their limits.
    fn raw_item() -> impl Strategy<Value = Item> {
        let stamp = prop_oneof![4 => 0u64..60, 1 => Just(MAX)];
        let pairs = prop::collection::vec((0u8..40, stamp.clone()), 0..45);
        let entries = prop::collection::vec((0u8..40, stamp.clone(), 0u128..4, "[ab]"), 0..45);
        let markers = prop::collection::vec((0u8..40, stamp), 0..5);
        (20u64..50, pairs.clone(), pairs, entries, markers).prop_map(
            |(at, p1, p2, entries, markers)| {
                let mut it = item(at);
                for (field, pairs) in it.fields.iter_mut().zip([p1, p2]) {
                    field.prior = pairs.into_iter().map(|(n, at)| (rev(n), at)).collect();
                }
                it.history = entries
                    .iter()
                    .map(|(n, at, f, v)| entry(*n, *at, *f, v))
                    .collect();
                let marker = |(n, removed_at)| HistoryTombstone {
                    rev: rev(n),
                    removed_at,
                };
                it.removed_history_ids = markers.into_iter().map(marker).collect();
                it
            },
        )
    }

    fn read(plain: &[u8], like: &Item) -> Item {
        decode_item_plain(plain, like.id, like.modified_at, V5).unwrap()
    }

    /// `plain` with every array of the payload turned by `turn` places and reversed.
    fn shuffled(plain: &[u8], turn: usize) -> Vec<u8> {
        fn shuffle(value: &mut Value, turn: usize) {
            match value {
                Value::Array(items) => {
                    items.iter_mut().for_each(|v| shuffle(v, turn));
                    // A `prior` pair is an array too, and its two places are not a list.
                    if !matches!(items.first(), Some(Value::Bytes(_))) && !items.is_empty() {
                        let by = turn % items.len();
                        items.rotate_left(by);
                        items.reverse();
                    }
                }
                Value::Map(entries) => entries.iter_mut().for_each(|(_, v)| shuffle(v, turn)),
                _ => {}
            }
        }
        let mut tree: Value = ciborium::from_reader(plain).unwrap();
        // The order of `fields` is content; only the three lists inside them are turned.
        let Value::Map(entries) = &mut tree else {
            panic!()
        };
        for (key, value) in entries.iter_mut() {
            match key.as_text() {
                Some("fields") => value.as_array_mut().unwrap().iter_mut().for_each(|f| {
                    f.as_map_mut()
                        .unwrap()
                        .iter_mut()
                        .for_each(|(_, v)| shuffle(v, turn))
                }),
                Some("history" | "removed_history_ids") => shuffle(value, turn),
                _ => {}
            }
        }
        let mut out = Vec::new();
        ciborium::into_writer(&tree, &mut out).unwrap();
        out
    }

    proptest! {
        #[test]
        fn the_normal_form_is_idempotent_a_codec_fixpoint_and_blind_to_order(
            raw in raw_item(),
            turn in 0usize..50,
        ) {
            let mut once = raw.clone();
            normalize(&mut once);
            let mut twice = once.clone();
            normalize(&mut twice);
            prop_assert!(view(&twice) == view(&once));
            // The decoder applies it, and what it reads is a fixpoint of write and read.
            let plain = encode_item_plain_for(V5, &raw);
            let decoded = read(&plain, &raw);
            prop_assert!(view(&decoded) == view(&once));
            let written = encode_item_plain_for(V5, &decoded);
            prop_assert!(view(&read(&written, &raw)) == view(&once));
            // The same content in another order is the same item, to the byte.
            let other = read(&shuffled(&plain, turn), &raw);
            prop_assert!(*encode_item_plain_for(V5, &other) == *written);
            prop_assert!(view(&other) == view(&once));
        }
    }
}
