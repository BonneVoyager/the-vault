//! Test oracle for [`super::merge_live`] (security scan 2026-12-05 finding 39).
//!
//! `merge_live_reference` is the both-live merge exactly as it stood before its lookups were
//! indexed: every field, marker and history lookup is a linear scan (`Item::field_by_id`,
//! `iter().any(..)`), which made the merge quadratic in the field count. It is kept, for
//! tests only, as the definition of the result: the indexed merge must return the same item
//! for every pair of inputs (`indexed_merge_equals_the_reference` below). Do not edit it to
//! follow a change of the merge rules without also deciding that the rules changed; a rule
//! change goes into both, an optimisation into `merge_live` alone. Its two tie-breaks by
//! canonical bytes (between two copies of a field, and `metadata_order_reference` between
//! two items) always encode; the indexed merge skips the encoder for copies that are equal
//! member for member.

use super::*;

/// [`super::metadata_order`] as it stood: an exact `(modified_at, device_id)` tie always
/// encodes both items.
fn metadata_order_reference(ours: &Item, theirs: &Item) -> Ordering {
    ours.modified_at
        .cmp(&theirs.modified_at)
        .then_with(|| ours.device_id.cmp(&theirs.device_id))
        .then_with(|| {
            format::encode_item_plain(ours)
                .as_slice()
                .cmp(format::encode_item_plain(theirs).as_slice())
        })
}

struct ReferenceLoser<'a> {
    kept: &'a Field,
    kept_side: &'a Item,
    dropped: &'a Field,
    dropped_side: &'a Item,
}

impl ReferenceLoser<'_> {
    fn loser_is_ancestor(&self, merged_removed: &[Millis]) -> bool {
        let (kept, dropped) = (self.kept, self.dropped);
        let since = dropped.modified_at;
        let deleted_in_window = self
            .kept_side
            .removed_history
            .iter()
            .any(|s| since < *s && *s <= kept.modified_at && merged_removed.contains(s));
        if !deleted_in_window {
            return false;
        }
        // B3 (rule change of 2026-12-06, finding 46b; in both merges).
        if self
            .kept_side
            .removed_history
            .iter()
            .any(|s| *s == since && merged_removed.contains(s))
        {
            return true;
        }
        let of_field = |e: &&HistoryEntry| e.field_id == Some(dropped.id);
        match self
            .dropped_side
            .history
            .iter()
            .filter(of_field)
            .max_by_key(|e| e.replaced_at)
        {
            // B1.
            Some(e) => {
                e.replaced_at == since
                    && self
                        .kept_side
                        .history
                        .iter()
                        .filter(of_field)
                        .any(|h| history_key_eq(h, e))
            }
            // B2. An entry without `field_id` at exactly this stamp may be the record of
            // the `set_field` that wrote the dropped value (version 1): no proof then.
            None => {
                !self
                    .dropped_side
                    .history
                    .iter()
                    .any(|e| e.field_id.is_none() && e.replaced_at == since)
                    // (rule change of 2026-12-06, in both merges)
                    && !self.dropped_side.removed_history.contains(&since)
                    && !self.dropped_side.removed_history.iter().any(|s| {
                        let oldest = self.dropped_side.fields.iter().map(|f| f.modified_at).min();
                        oldest.unwrap_or(0) < *s && *s <= since
                    })
                    && [self.kept_side, self.dropped_side].into_iter().all(|item| {
                        item.created_at.is_some()
                            && [
                                item.title_modified_at,
                                item.favorite_modified_at,
                                item.tags_modified_at,
                                item.icon_modified_at,
                            ]
                            .into_iter()
                            .all(|stamp| stamp.is_some_and(|stamp| since <= stamp))
                    })
            }
        }
    }
}

pub(super) fn merge_live_reference<'a>(ours: &'a Item, theirs: &'a Item) -> Item {
    let ours_wins = metadata_order_reference(ours, theirs) != Ordering::Less;
    let (winner, loser) = if ours_wins {
        (ours, theirs)
    } else {
        (theirs, ours)
    };

    // Whether ours' copy is kept. Greater field stamp; tie -> greater owning-item device id;
    // tie -> greater canonical CBOR bytes of the field. The last step is what makes the
    // choice symmetric: the owning items' device ids follow the metadata winner, so after
    // one merge both sides can carry the same id and a same-stamp edit would otherwise fall
    // to "ours" on each side forever (bug hunt 2026-10-31 M1).
    let take_ours = |o: &Field, t: &Field| -> bool {
        match o
            .modified_at
            .cmp(&t.modified_at)
            .then_with(|| ours.device_id.cmp(&theirs.device_id))
        {
            Ordering::Greater => true,
            Ordering::Less => false,
            Ordering::Equal => {
                format::field_canonical_bytes(o).as_slice()
                    >= format::field_canonical_bytes(t).as_slice()
            }
        }
    };

    let mut conflict_losers: Vec<ReferenceLoser<'a>> = Vec::new();
    let mut fields = Vec::with_capacity(winner.fields.len() + loser.fields.len());
    for w in &winner.fields {
        match loser.field_by_id(w.id) {
            None => fields.push(w.clone()),
            Some(l) => {
                let (o, t) = if ours_wins { (w, l) } else { (l, w) };
                let conflict = if take_ours(o, t) {
                    ReferenceLoser {
                        kept: o,
                        kept_side: ours,
                        dropped: t,
                        dropped_side: theirs,
                    }
                } else {
                    ReferenceLoser {
                        kept: t,
                        kept_side: theirs,
                        dropped: o,
                        dropped_side: ours,
                    }
                };
                fields.push(conflict.kept.clone());
                if keeps_history(conflict.dropped.kind)
                    && conflict.dropped.value.expose_secret() != conflict.kept.value.expose_secret()
                {
                    conflict_losers.push(conflict);
                }
            }
        }
    }
    for l in &loser.fields {
        if winner.field_by_id(l.id).is_none() {
            fields.push(l.clone());
        }
    }
    // Removal markers: a marker at or past the field's stamp removes the field; a field
    // edited strictly after the marker survives and takes the marker with it.
    let mut removed_fields = ours.removed_fields.clone();
    removed_fields.extend_from_slice(&theirs.removed_fields);
    normalize_field_tombstones(&mut removed_fields);
    fields.retain(|f| {
        !removed_fields
            .iter()
            .any(|t| t.id == f.id && t.removed_at >= f.modified_at)
    });
    removed_fields.retain(|t| !fields.iter().any(|f| f.id == t.id));
    // The cap is enforced only here, where both sides are known: an overflowing marker may
    // go only once neither input side still carries its field (so the peer just merged
    // cannot bring it back), oldest first. Markers for fields that one side still held
    // are kept even past the cap; the next merge round, when both sides lack the field,
    // caps them. With two devices the input sides are every device, so a removed field
    // never comes back and the devices converge in N + 1 = 3 rounds. With three or more a
    // pair can cap a marker while a device outside that merge still holds the field; that
    // device resurrects the field at its next contact (03 §5 accepted limit) and the marker
    // is re-learnt from a peer that kept it, which costs one more round: N + 2
    // (tests/merge_props.rs, bound measured 2026-11-26). The alternative, capping to the
    // newest 64 unconditionally, would converge faster but resurrects fields even with two
    // devices (merge_hunt L1), so the predicate stays.
    cap_field_tombstones(&mut removed_fields, |id| {
        ours.field_by_id(id).is_none() && theirs.field_by_id(id).is_none()
    });

    let mut removed_history = ours.removed_history.clone();
    removed_history.extend_from_slice(&theirs.removed_history);
    normalize_removed_history(&mut removed_history);

    // The union both sides will keep, before any conflict loser: removed stamps and the cap
    // are applied first, so "already present by value" below never rests on an entry this
    // very merge drops. It used to be read off the raw union, and a second merge of the same
    // peer then recorded the loser after all (found by `laws_hold_with_history_deletions`).
    let mut history = ours.history.clone();
    history.extend(theirs.history.iter().cloned());
    history.retain(|h| !removed_history.contains(&h.replaced_at));
    normalize_history(&mut history);
    for conflict in conflict_losers {
        let lost = conflict.dropped;
        if !fields.iter().any(|f| f.id == lost.id) {
            continue; // the field itself was removed; its losing value is not history
        }
        if conflict.loser_is_ancestor(&removed_history) {
            continue; // shown to be an ancestor whose record the user deleted
        }
        // "Already recorded" is per field: an entry of another field with the same value
        // does not stand in for this one (it can be removed on its own, by a marker for
        // its stamp, and this field's value would then be recorded nowhere; found
        // 2026-12-06 by `no_current_secret_value_is_lost`). An entry without `field_id`
        // (version 1) may be this field's and counts, as before.
        let present = history.iter().any(|h| {
            h.field_id.is_none_or(|id| id == lost.id)
                && h.value.expose_secret() == lost.value.expose_secret()
        });
        if !present {
            // The next free stamp (rule change of 2026-12-06, finding 46b; in both merges),
            // here by walking.
            let mut at = Some(lost.modified_at);
            while let Some(stamp) = at
                && (removed_history.contains(&stamp)
                    || history.iter().any(|h| h.replaced_at == stamp))
            {
                at = stamp.checked_add(1);
            }
            let Some(at) = at else {
                continue;
            };
            history.push(HistoryEntry {
                value: lost.value.clone(),
                replaced_at: at,
                field_id: Some(lost.id),
                rev: None,
            });
        }
    }
    normalize_history(&mut history);

    let mut removed_attachments = ours.removed_attachments.clone();
    removed_attachments.extend_from_slice(&theirs.removed_attachments);
    normalize_attachment_tombstones(&mut removed_attachments);
    let removed = |a: &AttachmentRef| {
        removed_attachments
            .iter()
            .any(|t| t.id == a.id && t.removed_at >= a.added_at)
    };
    let mut attachments: Vec<AttachmentRef> = ours
        .attachments
        .iter()
        .filter(|a| !removed(a))
        .cloned()
        .collect();
    for a in &theirs.attachments {
        if ours.attachment(a.id).is_none() && !removed(a) {
            attachments.push(a.clone());
        }
    }
    normalize_attachments(&mut attachments);
    // Same discipline as `removed_fields`: a marker may fall off the cap only once neither
    // input side still carries its reference (so the peer just merged cannot bring it back
    // and its blob can be pruned), oldest first; otherwise the list stays over the cap until
    // a later merge, when both sides lack the reference, finishes the job.
    cap_attachment_tombstones(&mut removed_attachments, |id| {
        ours.attachment(id).is_none() && theirs.attachment(id).is_none()
    });

    // Per-attribute merge (03 §5, 01 §4 per-attribute stamps): each of title, favorite,
    // tags (as one set) and icon follows its own effective stamp; see `pick_attr`.
    let title = pick_attr(
        ours,
        theirs,
        |i| i.title_stamp(),
        |i| i.title_modified_at,
        |i| Value::Text(i.title.clone()),
    );
    let favorite = pick_attr(
        ours,
        theirs,
        |i| i.favorite_stamp(),
        |i| i.favorite_modified_at,
        |i| Value::Bool(i.favorite),
    );
    let tags = pick_attr(
        ours,
        theirs,
        |i| i.tags_stamp(),
        |i| i.tags_modified_at,
        |i| Value::Array(i.tags.iter().map(|t| Value::Text(t.clone())).collect()),
    );
    let icon = pick_attr(
        ours,
        theirs,
        |i| i.icon_stamp(),
        |i| i.icon_modified_at,
        |i| i.icon.as_ref().map_or(Value::Null, format::icon_to_value),
    );

    Item {
        id: ours.id,
        title: title.title.to_owned(),
        deleted_at: None,
        device_id: winner.device_id,
        favorite: favorite.favorite,
        tags: tags.tags.to_vec(),
        icon: icon.icon.clone(),
        created_at: merge_created_at(ours.created_at, theirs.created_at),
        title_modified_at: title.stamp,
        favorite_modified_at: favorite.stamp,
        tags_modified_at: tags.stamp,
        icon_modified_at: icon.stamp,
        fields,
        history,
        attachments,
        removed_attachments,
        removed_history,
        // Format 4 rules: no id markers exist below `format::VALUE_ID_VERSION`.
        removed_history_ids: Vec::new(),
        removed_fields,
        modified_at: ours.modified_at.max(theirs.modified_at),
        extras: winner.extras.clone(),
    }
}

mod tests {
    use proptest::prelude::*;
    use secrecy::SecretString;

    use super::*;
    use crate::item::ItemIcon;

    fn secret(s: impl Into<String>) -> SecretString {
        SecretString::new(s.into())
    }

    /// Everything a merge can read of an item, drawn from pools small enough that ids,
    /// stamps and values collide all the time: fields (duplicate ids included, which only a
    /// caller of the public `merge_items` can hand in), history longer than its cap and out
    /// of order, entries with and without `field_id`, removal stamps and field markers,
    /// attribute stamps present or missing, `created_at` present or missing.
    fn item() -> impl Strategy<Value = Item> {
        let stamp = 1u64..10;
        let id = (0u128..6).prop_map(|k| Uuid::from_u128(0xF0 + k));
        let value = (0u8..4).prop_map(|v| format!("value{v}"));
        let kind = prop_oneof![
            Just(FieldKind::Password),
            Just(FieldKind::Pin),
            Just(FieldKind::Text),
            Just(FieldKind::Other)
        ];
        // What a field carries beyond name, kind and value: an icon (`Some("")` is written
        // like none), the raw kind string of an unknown kind, an unknown key.
        let rest = (
            prop_oneof![Just(None), Just(Some("")), Just(Some("star"))],
            prop::option::of(prop_oneof![Just("future"), Just("pin")]),
            any::<bool>(),
        );
        let field = (
            id.clone(),
            0u8..3,
            kind,
            value.clone(),
            stamp.clone(),
            any::<bool>(),
            rest,
        )
            .prop_map(|(id, name, kind, value, at, in_section, rest)| {
                let (icon, kind_raw, extra) = rest;
                let mut f = Field::new(format!("name{name}"), kind, secret(value), at);
                f.id = id;
                f.section = in_section.then(|| "section".to_owned());
                f.icon = icon.map(str::to_owned);
                f.kind_raw = kind_raw.map(str::to_owned);
                if extra {
                    f.extras
                        .push((Value::Text("future".into()), Value::Bool(true)));
                }
                f
            });
        let entry = (value, stamp.clone(), prop::option::of(id.clone())).prop_map(
            |(value, replaced_at, field_id)| HistoryEntry {
                value: secret(value),
                replaced_at,
                field_id,
                rev: None,
            },
        );
        let marker =
            (id, stamp.clone()).prop_map(|(id, removed_at)| FieldTombstone { id, removed_at });
        let attributes = (
            0u8..3,
            any::<bool>(),
            prop::collection::vec(0u8..3, 0..3),
            prop::option::of(0u8..2),
            prop::collection::vec(prop::option::of(stamp.clone()), 4),
            prop::option::of(stamp.clone()),
            10u64..14,
            0u128..2,
        );
        (
            prop::collection::vec(field, 0..8),
            prop::collection::vec(entry, 0..13),
            // Removal stamps come from a wider pool and in greater number than the cap of
            // the merged set, so the union of two sides overflows it and the oldest stamps,
            // the ones next to the field stamps, fall off ("still in the merged set").
            prop::collection::vec(1u64..28, 0..17),
            prop::collection::vec(marker, 0..5),
            attributes,
        )
            .prop_map(
                |(fields, history, removed_history, removed_fields, attributes)| {
                    let (title, favorite, tags, icon, stamps, created_at, modified_at, device) =
                        attributes;
                    let mut item =
                        Item::new(format!("title{title}"), Uuid::from_u128(0xD0 + device), 1);
                    item.id = Uuid::from_u128(0x17E3);
                    item.favorite = favorite;
                    item.tags = tags.into_iter().map(|t| format!("tag{t}")).collect();
                    item.icon = icon.map(|i| ItemIcon::new("symbol", format!("icon{i}")));
                    item.title_modified_at = stamps[0];
                    item.favorite_modified_at = stamps[1];
                    item.tags_modified_at = stamps[2];
                    item.icon_modified_at = stamps[3];
                    item.created_at = created_at;
                    item.modified_at = modified_at;
                    item.fields = fields;
                    item.history = history;
                    item.removed_history = removed_history;
                    item.removed_fields = removed_fields;
                    item
                },
            )
    }

    /// Two items for a merge: unrelated, the same item twice, or the same item with one
    /// small difference (so that every tie-break gets down to its last step).
    fn pair() -> impl Strategy<Value = (Item, Item)> {
        prop_oneof![
            3 => (item(), item()),
            1 => item().prop_map(|a| (a.clone(), a)),
            // A later state of the same item: some fields rewritten at later stamps, an
            // entry deleted, so the two share history and the ancestor rule has work.
            3 => (item(), prop::collection::vec((any::<bool>(), 1u64..4), 8), 1u64..12)
                .prop_map(|(a, rewrites, removed)| {
                    let mut b = a.clone();
                    for (f, (rewrite, later)) in b.fields.iter_mut().zip(rewrites) {
                        if rewrite {
                            f.value = secret("rewritten");
                            f.modified_at += later;
                        }
                    }
                    b.removed_history.push(removed);
                    b.history.retain(|h| h.replaced_at != removed);
                    (a, b)
                }),
            3 => (item(), 0u8..8, any::<prop::sample::Index>()).prop_map(|(a, what, at)| {
                let mut b = a.clone();
                match what {
                    0 => b.created_at = b.created_at.map_or(Some(1), |c| Some(c + 1)),
                    1 => b.title.push('!'),
                    2 => b.device_id = Uuid::from_u128(0xD0 + 7),
                    3 => b.modified_at += 1,
                    4 => b.history.reverse(),
                    5 => b.fields.reverse(),
                    what if !b.fields.is_empty() => {
                        let f = at.get_mut(&mut b.fields);
                        if what == 6 {
                            f.value = secret("changed");
                        } else {
                            // Equal as written, different as held.
                            f.icon = match f.icon.as_deref() {
                                None => Some(String::new()),
                                _ => None,
                            };
                        }
                    }
                    _ => b.favorite = !b.favorite,
                }
                (a, b)
            }),
        ]
    }

    /// The same item to the byte: the encrypted payload's plaintext, and the three values
    /// the comparison of records adds.
    fn assert_identical(indexed: &Item, reference: &Item) {
        assert_eq!(
            format::encode_item_plain(indexed).as_slice(),
            format::encode_item_plain(reference).as_slice()
        );
        assert!(item_eq(indexed, reference));
        assert_eq!(indexed.created_at, reference.created_at);
        assert_eq!(indexed.modified_at, reference.modified_at);
    }

    fn cases() -> u32 {
        std::env::var("VAULT_PROPTEST_CASES")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(512)
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: cases(), ..ProptestConfig::default() })]

        /// Finding 39: the indexed merge returns, for every pair of live items and in both
        /// directions, the item the scanning merge returned.
        #[test]
        fn indexed_merge_equals_the_reference((a, b) in pair()) {
            assert_identical(&merge_live(&a, &b), &merge_live_reference(&a, &b));
            assert_identical(&merge_live(&b, &a), &merge_live_reference(&b, &a));
            assert_identical(&merge_live(&a, &a), &merge_live_reference(&a, &a));
        }

        /// The item order skips the encoder exactly when it would have found the two
        /// payloads equal.
        #[test]
        fn item_order_equals_the_reference((a, b) in pair()) {
            prop_assert_eq!(metadata_order(&a, &b), metadata_order_reference(&a, &b));
            prop_assert_eq!(metadata_order(&b, &a), metadata_order_reference(&b, &a));
        }
    }

    /// The one place where the order of a history list decides: of two entries of a field
    /// at its newest stamp, B1 of the ancestor rule reads the LAST (`Iterator::max_by_key`),
    /// and the index must keep that one. Here the kept side holds only one of the twins, so
    /// the two readings differ: read as the reference does, the loser is an ancestor in one
    /// arrangement and a conflict loser in the other.
    #[test]
    fn of_two_entries_at_a_fields_newest_stamp_the_last_decides() {
        let field = |value: &str, at| {
            let mut f = Field::new("password", FieldKind::Password, secret(value), at);
            f.id = Uuid::from_u128(0xF0);
            f
        };
        let entry = |value: &str| HistoryEntry {
            value: secret(value),
            replaced_at: 4,
            field_id: Some(Uuid::from_u128(0xF0)),
            rev: None,
        };
        let mut kept = Item::new("Twin", Uuid::from_u128(0xD0), 9);
        kept.id = Uuid::from_u128(0x17E3);
        kept.fields.push(field("kept", 8));
        kept.removed_history.push(6);
        kept.history.push(entry("second"));
        for (twins, recorded) in [(["first", "second"], false), (["second", "first"], true)] {
            let mut dropped = kept.clone();
            dropped.fields = vec![field("dropped", 4)];
            dropped.removed_history.clear();
            dropped.history = twins.into_iter().map(entry).collect();
            for (a, b) in [(&kept, &dropped), (&dropped, &kept)] {
                let merged = merge_live(a, b);
                assert_identical(&merged, &merge_live_reference(a, b));
                let loser = merged
                    .history
                    .iter()
                    .any(|h| h.value.expose_secret() == "dropped");
                assert_eq!(loser, recorded, "{twins:?}");
            }
        }
    }

    #[derive(Clone, Copy, Debug)]
    enum Shape {
        /// Both sides hold the same fields; one edited the title (the finding's case).
        Same,
        /// Every field is a password with another value on the other side, half of them
        /// with a history entry of their own, and the kept side deleted an entry in the
        /// window, so the ancestor rule runs for every field.
        AllConflict,
        /// One side removed every second field and carries the markers.
        HalfRemoved,
    }

    fn big(n: usize, shape: Shape) -> (Item, Item) {
        let kind = match shape {
            Shape::AllConflict => FieldKind::Password,
            _ => FieldKind::Text,
        };
        let mut a = Item::new("Big", Uuid::from_u128(0xD0), 1_000);
        a.id = Uuid::from_u128(0xB16);
        a.title_modified_at = Some(1_000);
        a.favorite_modified_at = Some(1_000);
        a.tags_modified_at = Some(1_000);
        a.icon_modified_at = Some(1_000);
        for i in 0..n {
            let mut f = Field::new(format!("f{i}"), kind, secret(format!("v{i}")), 1_000);
            f.id = Uuid::from_u128(0x1_0000_0000 + i as u128);
            a.fields.push(f);
        }
        let mut b = a.clone();
        b.device_id = Uuid::from_u128(0xD1);
        b.modified_at = 3_000;
        match shape {
            Shape::Same => {
                b.title = "Edited".into();
                b.title_modified_at = Some(3_000);
            }
            Shape::AllConflict => {
                for (i, f) in b.fields.iter_mut().enumerate() {
                    f.value = secret("other");
                    f.modified_at = 3_000;
                    if i % 2 == 0 {
                        a.history.push(HistoryEntry {
                            value: secret("older"),
                            replaced_at: 1_000,
                            field_id: Some(f.id),
                            rev: None,
                        });
                    }
                }
                b.removed_history.push(2_000);
            }
            Shape::HalfRemoved => {
                let mut kept = Vec::new();
                for (i, f) in b.fields.drain(..).enumerate() {
                    if i % 2 == 0 {
                        kept.push(f);
                    } else {
                        b.removed_fields.push(FieldTombstone {
                            id: f.id,
                            removed_at: 3_000,
                        });
                    }
                }
                b.fields = kept;
            }
        }
        (a, b)
    }

    /// The steps counted by the [`work`] hook for a merge in both directions.
    fn steps(n: usize, shape: Shape) -> usize {
        let (a, b) = big(n, shape);
        WORK.with(|w| w.set(0));
        let ab = merge_live(&a, &b);
        let ba = merge_live(&b, &a);
        assert!(item_eq(&ab, &ba), "{shape:?}: both directions agree");
        WORK.with(std::cell::Cell::get)
    }

    /// Finding 39: an item with 10 000 fields, the importer's cap, merges in both
    /// directions with work linear in the field count. Counted through the hook, not timed:
    /// the scanning merge spends about `n * n / 2` id comparisons per direction on the same
    /// inputs (5 * 10^7 at 10 000), the indexed one a few steps per field.
    #[test]
    fn a_ten_thousand_field_item_merges_in_linear_work() {
        for shape in [Shape::Same, Shape::AllConflict, Shape::HalfRemoved] {
            let (half, full) = (steps(5_000, shape), steps(10_000, shape));
            assert!(
                full > 10_000,
                "{shape:?}: the hook counted the merge ({full})"
            );
            assert!(
                full <= 2 * half + 100,
                "{shape:?}: twice the fields cost more than twice the work: {half} -> {full}"
            );
            assert!(
                full <= 40 * 10_000,
                "{shape:?}: more than 40 steps per field: {full}"
            );
        }
    }

    /// The three large shapes give the reference's result too (at a size the scanning
    /// merge handles quickly in a debug build).
    #[test]
    fn large_items_merge_as_the_reference_does() {
        for shape in [Shape::Same, Shape::AllConflict, Shape::HalfRemoved] {
            let (a, b) = big(1_500, shape);
            assert_identical(&merge_live(&a, &b), &merge_live_reference(&a, &b));
            assert_identical(&merge_live(&b, &a), &merge_live_reference(&b, &a));
        }
    }
}
