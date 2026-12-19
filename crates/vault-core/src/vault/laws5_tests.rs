//! The algebraic laws of the format 5 merge (`docs/format-5-design.md` §5) on the fleets
//! of `fleet5`, through the real `merge_from`. A law carries only the exemptions §8
//! states; each names its sentence. Two vaults below format 5 merge by the frozen rules,
//! which these laws do not judge. An id is compared, never printed.

use std::collections::BTreeMap;

use proptest::prelude::*;
use secrecy::ExposeSecret;

use super::fleet5::{Fleet, Saved, What, copy, full, reopen, steps};
use super::format5_tests::{secret, state};
use super::lineage::tests::same;
use super::merge5_tests::{cases, identical};
use super::*;
use crate::format::VALUE_ID_VERSION as V5;

/// The calls `write5_tests::apply` walks, a value written more often than anything else.
pub(super) const ALL: &[u8] = &[
    0, 1, 1, 1, 2, 2, 3, 3, 3, 4, 5, 6, 6, 7, 7, 8, 9, 9, 10, 11, 12,
];
/// Without the marker plant (4): it changes a record under its stamp, which no device does.
const WRITES: &[u8] = &[
    0, 1, 1, 1, 2, 2, 3, 3, 3, 5, 6, 6, 7, 7, 8, 9, 9, 10, 11, 12,
];
/// And without the purge (12): it drops markers and leaves the item's stamp, so one pair
/// names two records. Only its doc comment says so; neither 02 guarantee 6 nor 03 §5 has a
/// sentence for it (reported as a finding with slice 6, 2026-12-18).
const STAMPED: &[u8] = &[0, 1, 1, 1, 2, 2, 3, 3, 3, 5, 6, 6, 7, 7, 8, 9, 9, 10, 11];

/// Law 8: the file reads back as the vault held; at 5 every item is in the normal form,
/// with every id and no entry ahead of its item; below 5 no item carries an id.
pub(super) fn sound(v: &UnlockedVault) -> bool {
    let back = reopen(v);
    let pairs = || v.items.values().zip(back.items.values());
    let settled = |item: &Item| {
        let mut again = item.clone();
        lineage::normalize(&mut again);
        let behind = |h: &HistoryEntry| h.replaced_at <= item.modified_at;
        same(&again, item) && lineage::has_ids(item) && item.history.iter().all(behind)
    };
    let items = match v.header.format_version >= V5 {
        true => v.items.values().all(settled),
        false => v.items.values().all(lineage::has_no_ids),
    };
    items && state(&back) == state(v) && pairs().all(|(a, b)| same(a, b))
}

/// The records of a vault at 5 by the pair the manifest binds; none below 5, where the
/// same pair is sealed under another version.
fn records(v: &UnlockedVault) -> BTreeMap<(Uuid, Millis), Vec<u8>> {
    let at_5 = v.header.format_version >= V5;
    let of = |(id, at, payload)| ((id, at), payload);
    state(v).1.into_iter().filter(|_| at_5).map(of).collect()
}

/// One round: every device takes in every other once, the ordered pairs `(into, from)`
/// sorted by `keys` (as they come where the keys run out). Whether anything changed.
fn round(devices: &mut [UnlockedVault], keys: &[u32]) -> bool {
    let count = devices.len();
    let pairs = (0..count * count).map(|n| (n / count, n % count));
    let keys = keys.iter().chain(std::iter::repeat(&0));
    let mut order: Vec<_> = pairs.filter(|(d, from)| d != from).zip(keys).collect();
    order.sort_by_key(|(_, key)| **key);
    let mut changed = false;
    for ((d, from), _) in order {
        let peer = copy(&devices[from]);
        changed |= devices[d].merge_from(&peer).unwrap().changed();
    }
    changed
}

fn equal(devices: &[UnlockedVault]) -> bool {
    devices.iter().all(|v| state(v) == state(&devices[0]))
}

/// Laws 3 and 4 with the pairs as they come: equal after N rounds, then silent.
fn settles(devices: &mut [UnlockedVault]) -> bool {
    for _ in 0..devices.len() {
        round(devices, &[]);
    }
    equal(devices) && !round(devices, &[])
}

proptest! {
    #![proptest_config(cases(64))]

    /// Laws 1, 2 and 8. No exemption: not for a tie, a tombstone, a removal or the purge.
    #[test]
    fn a_merge_is_commutative_to_the_byte_and_idempotent_and_every_step_leaves_a_sound_file(
        count in 2usize..5, skew in any::<u64>(), walk in steps(ALL, 64),
    ) {
        let mut fleet = Fleet::new(count, skew);
        for step in &walk {
            if let (d, Some((peer, _))) = fleet.source(step) {
                let ours = &fleet.devices[d];
                if ours.header.format_version.max(peer.header.format_version) >= V5 {
                    let (mut x, mut y) = (copy(ours), copy(peer));
                    x.merge_from(peer).unwrap();
                    y.merge_from(ours).unwrap();
                    prop_assert!(state(&x) == state(&y), "law 1: the two directions differ");
                    prop_assert!(sound(&x), "law 8: a merge left an item unsettled");
                    let (once, twin) = (state(&x), copy(&x));
                    let again = x.merge_from(peer).unwrap().changed()
                        || x.merge_from(&twin).unwrap().changed();
                    prop_assert!(!again && state(&x) == once, "law 2: a second merge changed it");
                }
            }
            let d = fleet.step(step);
            if fleet.over_the_cap() {
                return Ok(());
            }
            prop_assert!(sound(&fleet.devices[d]), "law 8: not settled or not its own file");
        }
    }

    /// Laws 3 and 4, whatever was written, deleted, removed or purged before. No exemption.
    #[test]
    fn n_devices_are_equal_after_n_rounds_and_silent_from_then_on(
        count in 2usize..5, skew in any::<u64>(), walk in steps(ALL, 64),
        keys in prop::collection::vec(prop::collection::vec(any::<u32>(), 12), 4),
    ) {
        let mut fleet = Fleet::new(count, skew);
        for step in &walk {
            fleet.step(step);
        }
        // The first device upgrades now if it has not: whoever is below 5 adopts by merging.
        fleet.step(&(11, 0, 0, walk[0].3));
        if fleet.over_the_cap() {
            return Ok(());
        }
        for keys in keys.iter().take(count) {
            round(&mut fleet.devices, keys);
        }
        prop_assert!(equal(&fleet.devices), "law 3: not equal after N rounds");
        let quiet = !round(&mut fleet.devices, &keys[0]) && equal(&fleet.devices);
        prop_assert!(quiet, "law 4: a merge after convergence changed something");
    }

    /// Law 12 (02 guarantee 6 at format 5): no device ever holds two records under one
    /// `(id, modified_at)`, its own earlier ones and those of a file it took in counted.
    #[test]
    fn a_pair_of_id_and_stamp_never_names_two_records_on_one_device(
        count in 2usize..5, skew in any::<u64>(), walk in steps(STAMPED, 64),
    ) {
        let mut fleet = Fleet::new(count, skew);
        let mut held = vec![BTreeMap::new(); count];
        for step in &walk {
            let theirs = fleet.source(step).1.map(|(peer, _)| records(peer));
            let d = fleet.step(step);
            for (pair, payload) in records(&fleet.devices[d]) {
                let read = theirs.as_ref().and_then(|t| t.get(&pair));
                let known = held[d].entry(pair).or_insert_with(|| payload.clone());
                prop_assert!(*known == payload && read.is_none_or(|r| *r == payload), "law 12");
            }
        }
    }
}

/// The first item of the fleet's base and its password.
const ITEM: Uuid = Uuid::from_u128(1);
const PASSWORD: Uuid = Uuid::from_u128(16);

/// `count` devices at format 5: the first upgraded, the others took its header in.
fn upgraded(count: usize) -> Fleet {
    let mut fleet = Fleet::new(count, 0);
    fleet.step(&(11, 0, 0, (1, 0, 0, 0, 0, 0)));
    let first = copy(&fleet.devices[0]);
    for device in &mut fleet.devices[1..] {
        device.merge_from(&first).unwrap();
    }
    fleet
}

/// Laws 3 and 4 where more values lose on one field than its history keeps (design §5:
/// "11 and 15 devices losing on one field"; §8: "ten are kept and every device ends with
/// the same ten").
#[test]
fn eleven_and_fifteen_losers_of_one_field_leave_the_same_ten_everywhere() {
    for count in [11, 15] {
        let mut fleet = upgraded(count);
        for (d, device) in fleet.devices.iter_mut().enumerate() {
            let (value, now) = (secret(&format!("v{d}")), 20_000 + d as u64 % 3);
            device.set_field(ITEM, PASSWORD, value, now).unwrap();
        }
        let settled = settles(&mut fleet.devices);
        let of_field = |h: &&HistoryEntry| h.field_id == Some(PASSWORD);
        let history = &fleet.devices[0].items[&ITEM].history;
        let kept = history.iter().filter(of_field).count();
        assert!(settled && kept == HISTORY_CAP, "{count} devices");
    }
}

// From here: the replay law and the marker cap.

/// The replays of a saved file into device `d` that the law makes no promise for, per
/// item, each with the sentence of design §8 it rests on.
pub(super) fn exempt(fleet: &Fleet, d: usize, file: &Saved, id: Uuid) -> bool {
    let since = |what| fleet.since(d, file, what, id);
    // "An edit to a field made on a device that was offline while that field's value
    // changed more than 32 times elsewhere is not kept: it is beyond the lineage window".
    let full_lineage = |i: &Item| i.fields.iter().any(|f| f.prior.len() >= LINEAGE_CAP);
    let beyond = fleet.devices[d].items.get(&id).is_some_and(full_lineage);
    // "An entry the limit cut can come back from an older file after a deletion made room
    // for it": a deletion since, on an item one of whose groups has been at the limit.
    let room =
        since(What::Deleted) && (since(What::Full) || file.vault.items.get(&id).is_some_and(full));
    // "A replay of an earlier file is not a no-op after a field removal" (the field can
    // also come back through a third device's later edit).
    let removal = since(What::FieldRemoved);
    // "An edit after a delete brings the item back and drops the deleter's unsynced
    // change"; "Delete, sync, then recover still loses the other device's change".
    let returned = since(What::Returned);
    // No sentence of §8, for the owner, each pinned below: the purge takes markers and
    // tombstones without a stamp (02), and an `update` closure that drops history entries
    // or gives them other ids leaves no marker (write rules), so an earlier file brings
    // both back.
    beyond || room || removal || returned || since(What::Purged) || since(What::Rewritten)
}

/// The two exemptions of [`exempt`] that design §8 does not state, as they behave: the
/// records of an item go, by `clear_history` and then the purge of its markers (`purged`)
/// or by an `update` closure, which leaves no marker; a file from before then brings
/// every record back. The item is a record neither side held, stamped one past both,
/// once; the same file again changes nothing.
fn an_earlier_file_brings_the_records_back_once(purged: bool) {
    let mut v = upgraded(2).devices.remove(0);
    let (file, held) = (copy(&v), v.items[&ITEM].history.len());
    match purged {
        true => v.clear_history(ITEM, 20_000).unwrap(),
        false => v.update(ITEM, 20_000, |i| i.history.clear()).unwrap(),
    }
    let marked = !v.items[&ITEM].removed_history_ids.is_empty();
    v.purge_tombstones_older_than(if purged { u64::MAX } else { 0 });
    let item = &v.items[&ITEM];
    let bare = item.history.is_empty() && item.removed_history_ids.is_empty();
    assert!(held == 2 && marked == purged && bare && item.modified_at == 20_000);
    v.merge_from(&file).unwrap();
    let item = &v.items[&ITEM];
    assert!(item.history.len() == held && item.modified_at == 20_001);
    assert!(!v.merge_from(&file).unwrap().changed());
}

#[test]
fn after_the_purge_took_its_markers_a_deleted_record_returns_from_an_earlier_file() {
    an_earlier_file_brings_the_records_back_once(true);
}

#[test]
fn a_record_an_update_closure_dropped_returns_from_an_earlier_file() {
    an_earlier_file_brings_the_records_back_once(false);
}

/// Of two tombstones the later `deleted_at` stands (owner decision 2026-12-18, security
/// review W2). Both devices delete an item, the second after an edit of its own, and the
/// first then deletes it permanently or its trash expires (`restamp` 1 and 2): its
/// tombstone is restamped, `deleted_at` not moved, and beats the second whole. The merged
/// tombstone still carries the second device's later deletion, so a copy from between
/// that device's edit and its delete, a saved file or a third device that never saw a
/// deletion, holds no edit after the delete: the item stays deleted. (Taken as it was,
/// the restamped tombstone let either bring the item back live with all it held; the
/// frozen format 4 merge still does.)
#[test]
fn a_tombstone_restamped_after_a_later_deletion_keeps_that_deletion_and_the_item_stays_deleted() {
    for restamp in 0..3 {
        let mut devices = upgraded(3).devices;
        let (mut third, mut second) = (devices.remove(2), devices.remove(1));
        let mut first = devices.remove(0);
        first.delete(ITEM, 20_000).unwrap();
        second
            .set_field(ITEM, PASSWORD, secret("x"), 20_001)
            .unwrap();
        let file = copy(&second);
        third.merge_from(&second).unwrap();
        second.delete(ITEM, 20_002).unwrap();
        match restamp {
            1 => first.delete_permanently(ITEM, 20_003).unwrap(),
            2 => assert!(first.expire_deleted(20_001, 20_003) > 0),
            _ => {}
        }
        let (first_was, second_was) = (copy(&first), copy(&second));
        let report = first.merge_from(&second_was).unwrap();
        second.merge_from(&first_was).unwrap();
        // The tombstone stamped later, whole, with the later deletion, in both directions
        // to the byte: neither side's record where a strip came in between, so one past
        // both. A tombstone that changes counts as updated, not as deleted.
        let (item, stripped) = (&first.items[&ITEM], restamp > 0);
        let stamp = if stripped { 20_004 } else { 20_002 };
        assert!(
            item.deleted_at == Some(20_002) && item.modified_at == stamp,
            "{restamp}"
        );
        assert!(item.fields.is_empty() == stripped && state(&first) == state(&second));
        assert!((report.updated, report.deleted) == (1, 0), "{restamp}");
        for stale in [&file, &third] {
            let quiet = !first.merge_from(stale).unwrap().changed();
            assert!(quiet && first.items[&ITEM].is_deleted(), "{restamp}");
        }
        third.merge_from(&first).unwrap();
        assert!(third.items[&ITEM].is_deleted() && state(&third).1 == state(&first).1);
    }
}

proptest! {
    #![proptest_config(cases(64))]

    /// Law 5: a file saved at 5 that a device descends from changes nothing when it is
    /// merged in again, stamp included, but for [`exempt`].
    #[test]
    fn a_replay_of_an_earlier_file_changes_nothing(
        count in 2usize..5, skew in any::<u64>(), walk in steps(WRITES, 64),
    ) {
        let mut fleet = Fleet::new(count, skew);
        for step in &walk {
            let d = fleet.step(step);
            if fleet.over_the_cap() {
                return Ok(());
            }
            let ours = &fleet.devices[d];
            for file in fleet.replays(d) {
                let mut probe = copy(ours);
                probe.merge_from(&file.vault).unwrap();
                for id in file.vault.items.keys() {
                    let unchanged = match (ours.items.get(id), probe.items.get(id)) {
                        (Some(now), Some(then)) => identical(now, then),
                        _ => false,
                    };
                    let judged = !exempt(&fleet, d, file, *id);
                    prop_assert!(unchanged || !judged, "law 5: a replay changed an item");
                }
            }
        }
    }
}

/// Reading 16, measured for design §8: what the cap on id markers does on states the
/// write rules alone produce. Device 0 sets ten values and the stale device takes them
/// in: nine of them are records now, the tenth is in use. Device 0 then deletes every
/// record, and sets 262 more values and deletes the record of each: over 270 markers,
/// against a cap of 256. Any other device is in step with device 0.
#[test]
fn over_the_marker_cap_an_equal_copy_changes_an_item_once_and_an_old_file_undoes_deletions() {
    let old = |v: &UnlockedVault| {
        let old = |h: &&HistoryEntry| h.value.expose_secret().starts_with("old");
        v.items[&ITEM].history.iter().filter(old).count()
    };
    let set = |v: &mut UnlockedVault, value: String, now| {
        v.set_field(ITEM, PASSWORD, secret(&value), now).unwrap();
    };
    for count in 2..=4 {
        let mut fleet = upgraded(count);
        (0..10).for_each(|n| set(&mut fleet.devices[0], format!("old{n}"), 20_000 + n));
        let stale = copy(&fleet.devices[0]);
        let v = &mut fleet.devices[0];
        v.clear_history(ITEM, 21_000).unwrap();
        for n in 0..262 {
            set(v, format!("new{n}"), 22_000 + 2 * n);
            let newest = v.items[&ITEM].history[0].rev.clone().unwrap();
            let deleted = v.remove_history_entry_by_rev(ITEM, &newest, 22_001 + 2 * n);
            deleted.unwrap();
        }
        let (deleter, at) = (copy(v), v.items[&ITEM].modified_at);
        assert!(deleter.items[&ITEM].removed_history_ids.len() > 270 && old(&stale) == 9);
        // 1. Merged with an equal copy the item loses its oldest markers down to 256 and is
        //    stamped one later; after that the same copy changes nothing.
        let mut capped = copy(&deleter);
        assert!(capped.merge_from(&deleter).unwrap().updated == 1);
        let item = &capped.items[&ITEM];
        assert!(item.removed_history_ids.len() == 256 && item.modified_at == at + 1);
        assert!(!capped.merge_from(&deleter).unwrap().changed());
        // 2. A file from before the deletions, taken in first, brings nothing back, however
        //    often: a marker whose entry or value one side holds is not dropped. Once the
        //    cap has fired between two copies that hold neither (the equal copy will do,
        //    before or after), that file brings every deleted value back: its nine
        //    records, and the value it has in use as a loser beyond the lineage window.
        let mut direct = copy(&deleter);
        direct.merge_from(&stale).unwrap();
        direct.merge_from(&stale).unwrap();
        assert!(old(&direct) == 0);
        direct.merge_from(&deleter).unwrap();
        for after in [&mut direct, &mut capped] {
            after.merge_from(&stale).unwrap();
            assert!(old(after) == 10);
        }
        // 3. The fleet is still equal after N rounds and silent afterwards (measured in
        //    480 random orders of 2 to 4 devices: one round in 3 of 4, never more than
        //    three), with the deleted values back or not by the order: back in 3 to 11
        //    of 40 orders once a device in step with the deleter is there, never with two.
        for d in 1..count {
            let last = d + 1 == count;
            fleet.devices[d] = copy(if last { &stale } else { &deleter });
        }
        assert!(settles(&mut fleet.devices), "{count} devices");
    }
}
