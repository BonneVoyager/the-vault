//! The format 5 merge against its reference model (`model5.rs`, written by another hand
//! from the design text alone): the item merge and the record `merge_from` leaves must be
//! the model's, to the byte as format 5 writes an item and to the stamp. A disagreement
//! is reported by the member it is in, never by a value. In this module tree because the
//! model is private to it.

use std::collections::HashMap;
use std::sync::LazyLock;
use std::time::{Duration, Instant};

use proptest::prelude::*;
use secrecy::ExposeSecret;
use uuid::Uuid;

use super::{five, model5};
use crate::format::{VALUE_ID_VERSION as V5, decode_item_plain, encode_item_plain_for};
use crate::item::{Field, FieldKind, FieldTombstone, HistoryEntry, HistoryTombstone, Item, Rev};
use crate::vault::fleet5::{Fleet, copy, steps};
use crate::vault::format5_tests::secret;
use crate::vault::laws5_tests::ALL;
use crate::vault::merge5_tests::cases;
use crate::vault::{UnlockedVault, lineage};

/// The member in which the merge's result differs from the model's; empty when the stamp
/// and the bytes are equal. A member is named when taking it over from the model closes
/// the difference.
fn differing(real: &Item, model: &Item) -> &'static str {
    type Take = fn(&mut Item, &Item);
    let bytes = |i: &Item| encode_item_plain_for(V5, i);
    let alone = |take: &Take| {
        let mut taken = real.clone();
        take(&mut taken, model);
        *bytes(&taken) == *bytes(model)
    };
    let members: [(&str, Take); 6] = [
        ("history", |r, m| r.history = m.history.clone()),
        ("removed_history_ids", |r, m| {
            r.removed_history_ids = m.removed_history_ids.clone()
        }),
        ("removed_history", |r, m| {
            r.removed_history = m.removed_history.clone()
        }),
        ("removed_fields", |r, m| {
            r.removed_fields = m.removed_fields.clone()
        }),
        ("fields", |r, m| r.fields = m.fields.clone()),
        ("attribute stamps", |r, m| {
            (r.title_modified_at, r.favorite_modified_at) =
                (m.title_modified_at, m.favorite_modified_at);
            (r.tags_modified_at, r.icon_modified_at) = (m.tags_modified_at, m.icon_modified_at);
        }),
    ];
    match () {
        _ if real.modified_at != model.modified_at => "modified_at",
        _ if *bytes(real) == *bytes(model) => "",
        _ => members
            .iter()
            .find(|m| alone(&m.1))
            .map_or("more than one member", |m| m.0),
    }
}

/// Every item both vaults hold: `five::merge_items` against `model5::merge_items`, and the
/// record `ours.merge_from(peer)` holds against `model5::merge_record`. An item of a vault
/// below 5 goes to the model as a format 5 merge reads it.
fn agree(ours: &UnlockedVault, peer: &UnlockedVault) -> Result<(), TestCaseError> {
    let read = |_: &UnlockedVault, item: &Item| item.clone();
    let mut merged = copy(ours);
    merged.merge_from(peer).unwrap();
    for (id, x) in &ours.items {
        let Some(y) = peer.items.get(id) else {
            continue;
        };
        let (x, y) = (read(ours, x), read(peer, y));
        // The shape `planted` keeps out is no state of a fleet: on the two copies a value
        // id names one field, as an entry's id and as a field's current one.
        let mut home = HashMap::new();
        for item in [&x, &y] {
            let current = item.fields.iter().map(|f| (&f.rev, Some(f.id)));
            let entries = item.history.iter().map(|h| (&h.rev, h.field_id));
            let one = entries
                .chain(current)
                .all(|(rev, field)| *home.entry(rev).or_insert(field) == field);
            prop_assert!(one, "one value id under two fields");
        }
        let item = differing(&five::merge_items(&x, &y), &model5::merge_items(&x, &y));
        prop_assert!(
            item.is_empty(),
            "the item merge and the model differ in {}",
            item
        );
        let record = differing(&merged.items[id], &model5::merge_record(&x, &y));
        prop_assert!(
            record.is_empty(),
            "the record and the model differ in {}",
            record
        );
    }
    Ok(())
}

/// A vault at format 5 to plant items in: the fleet's first device at 5 (until 2026-12-22,
/// package 4d, the fleet's format 4 base upgraded by that device; the same vault).
static FIVE: LazyLock<UnlockedVault> = LazyLock::new(|| Fleet::at_five(2, 0).devices.remove(0));

/// Two vaults at format 5 that hold `x` and `y`.
fn holding(x: Item, y: Item) -> (UnlockedVault, UnlockedVault) {
    let (mut ours, mut peer) = (copy(&FIVE), copy(&FIVE));
    ours.items.insert(x.id, x);
    peer.items.insert(y.id, y);
    (ours, peer)
}

/// One copy of a hand-made item, as the version 5 decoder reads it: up to three fields
/// with stamps, kinds, values and lineages that collide, history entries of live, dead
/// and no field, id markers, legacy stamps, field removal markers at shared stamps, a
/// tombstone now and then, title and favorite stamps present (`stamped`) or not.
///
/// Two shapes are kept out. One `rev` under two history groups: a `rev` numbered `n`
/// always belongs to field `n % 4` (none for 0), as an entry's and as a field's current
/// one. No write and no merge makes that shape (a value's id is made for one field;
/// `agree` asserts it on every pair a fleet brings together); the
/// real merge applies the history limit twice once it records a loser, the model once,
/// and only there can the two differ (security review 2026-12-18 N1). And an attribute
/// stamp only one of the two copies stores: both copies of a pair are `stamped` or
/// neither is; the difference found there is pinned below.
fn planted(stamped: bool) -> impl Strategy<Value = Item> {
    let rev = |n: u8| Rev::from_bytes([n; 16]);
    let prior = prop::collection::vec((0u8..12, 0u64..8), 0..3);
    let fields =
        prop::collection::vec((1u8..4, 0u8..3, 0u64..8, 0usize..3, 0usize..3, prior), 0..4);
    let entries = prop::collection::vec((0u8..12, 0u64..8, 0usize..3), 0..14);
    let pairs = || prop::collection::vec((0u8..12, 0u64..8), 0..4);
    (4u64..8, any::<u8>(), fields, entries, pairs(), pairs()).prop_map(
        move |(at, bits, fields, entries, markers, removed)| {
            let (bit, field_id) = (
                |n: u8| bits & (1 << n) != 0,
                |n: u8| Uuid::from_u128((n % 4).into()),
            );
            let mut item = Item::new(["a", "b"][usize::from(bit(0))], field_id(bits), at);
            (item.id, item.favorite, item.created_at) =
                (Uuid::from_u128(7), bit(1), bit(2).then_some(1));
            item.deleted_at = (bits >> 6 == 3).then_some(at - 1);
            (item.title_modified_at, item.favorite_modified_at) = (
                stamped.then_some(at - 2 * u64::from(bit(3))),
                stamped.then_some(at - u64::from(bit(4))),
            );
            for (k, slot, stamp, value, kind, prior) in fields {
                let kind = [FieldKind::Password, FieldKind::Pin, FieldKind::Text][kind];
                let mut field = Field::new("f", kind, secret(["a", "b", ""][value]), stamp.min(at));
                (field.id, field.rev) = (field_id(k), Some(rev(4 * slot + k)));
                field.prior = prior.into_iter().map(|(n, at)| (rev(n), at)).collect();
                if item.field_by_id(field.id).is_none() {
                    item.fields.push(field);
                }
            }
            for (n, stamp, value) in entries {
                let mut entry = HistoryEntry::new(secret(["a", "b", ""][value]), stamp, None);
                (entry.rev, entry.field_id) = (Some(rev(n)), (n % 4 != 0).then(|| field_id(n)));
                item.history.push(entry);
            }
            let marker = |(n, removed_at)| HistoryTombstone {
                rev: rev(n),
                removed_at,
            };
            item.removed_history_ids = markers.into_iter().map(marker).collect();
            for (n, removed_at) in removed {
                let id = field_id(n % 3 + 1);
                if bit(5) && item.removed_fields.iter().all(|t| t.id != id) {
                    item.removed_fields.push(FieldTombstone { id, removed_at });
                }
                item.removed_history.push(removed_at);
            }
            let plain = encode_item_plain_for(V5, &item);
            decode_item_plain(&plain, item.id, item.modified_at, V5).unwrap()
        },
    )
}

proptest! {
    #![proptest_config(cases(64))]

    #[test]
    fn the_merge_is_the_models_on_planted_pairs(
        (x, y) in any::<bool>().prop_flat_map(|stamped| (planted(stamped), planted(stamped))),
    ) {
        let (ours, peer) = holding(x, y);
        agree(&ours, &peer)?;
    }
}

/// Found by the planted pairs (2026-12-18), the one place the two part on states a
/// reader accepts: a copy whose title has no stamp of its own (an item never written
/// since before 2026-10-31) wins the title over a copy that stores one. Both results
/// mean the same (01 §4: a missing stamp reads as the item's). The merge writes the stamp
/// out, as the frozen merge does (03 §5 states only who wins); the model leaves it
/// unwritten. Written out, the result is no longer the newer copy's record, so the merge
/// stamps it one later where the model takes that record as it is.
#[test]
fn an_unstamped_attribute_that_wins_is_written_with_its_stamp_and_the_model_leaves_it_out() {
    let mut newer = Item::new("a", Uuid::nil(), 4);
    newer.id = Uuid::from_u128(7);
    let mut older = newer.clone();
    (older.title_modified_at, older.modified_at) = (Some(2), 3);
    let (real, model) = (
        five::merge_items(&older, &newer),
        model5::merge_items(&older, &newer),
    );
    assert!(real.title_modified_at == Some(4) && model.title_modified_at.is_none());
    assert!(differing(&real, &model) == "attribute stamps");
    let (mut ours, peer) = holding(older.clone(), newer.clone());
    ours.merge_from(&peer).unwrap();
    let record = model5::merge_record(&older, &newer);
    assert!(ours.items[&newer.id].modified_at == 5 && record.modified_at == 4);
    assert!(!ours.merge_from(&peer).unwrap().changed());
}

/// Linear work, as a bounded smoke test with a generous limit, not a count of operations:
/// two copies of an item with 10,000 password fields, every one a conflict whose loser is
/// recorded, and 10,000 id markers each, merge to the right item inside 5 s. A debug
/// build takes about 85 ms here, so the limit is some sixty times that: it stops work
/// that grows with the square of the fields at 50 ns a step or more (the scans of review
/// N2 were of that kind); a tighter quadratic loop passes it.
#[test]
fn ten_thousand_conflicting_fields_merge_in_bounded_time() {
    let side = |n: u64| {
        let mut item = Item::new("wide", Uuid::nil(), 10 + n);
        item.id = Uuid::from_u128(7);
        for k in 0..10_000u128 {
            let mut field = Field::new(
                "f",
                FieldKind::Password,
                secret(["x", "y"][n as usize]),
                10 + n,
            );
            (field.id, field.rev) = (Uuid::from_u128(k + 1), Some(Rev::random()));
            item.fields.push(field);
            let (rev, removed_at) = (Rev::random(), n);
            item.removed_history_ids
                .push(HistoryTombstone { rev, removed_at });
        }
        lineage::normalize(&mut item);
        item
    };
    let (x, y, started) = (side(0), side(1), Instant::now());
    let merged = five::merge_items(&x, &y);
    let took = started.elapsed();
    let recorded = |f: &Field| f.prior.len() == 1 && f.value.expose_secret() == "y";
    assert!(merged.fields.len() == 10_000 && merged.fields.iter().all(recorded));
    assert!(merged.history.len() == 10_000 && merged.removed_history_ids.len() == 20_000);
    assert!(
        took < Duration::from_secs(5),
        "merging 10,000 fields took {took:?}"
    );
}

proptest! {
    #![proptest_config(cases(64))]

    /// [`the_merge_is_the_models_on_every_pair_a_fleet_brings_together`] on a fleet at 5
    /// from the start (package 4d, 2026-12-22): every pair is judged.
    #[test]
    fn at_5_the_merge_is_the_models_on_every_pair_a_fleet_brings_together(
        count in 2usize..5, skew in any::<u64>(), walk in steps(ALL, 64),
    ) {
        let mut fleet = Fleet::at_five(count, skew);
        for step in &walk {
            if let (d, Some((peer, _))) = fleet.source(step) {
                let ours = &fleet.devices[d];
                prop_assert!(ours.header.format_version.min(peer.header.format_version) >= V5);
                agree(ours, peer)?;
            }
            fleet.step(step);
        }
    }
}
