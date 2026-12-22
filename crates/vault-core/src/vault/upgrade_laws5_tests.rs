//! The upgrade laws and the restore law of format 5 (`docs/format-5-design.md` §5, laws 9
//! to 11, 13 and 14; §6; §4 "Restore") on the fleets of `fleet5`. A law carries only the
//! exemptions §8 states, each with its sentence. In-crate, because a vault at 5 exists only
//! here. An id is compared, never printed.

use proptest::prelude::*;
use secrecy::ExposeSecret;

use super::fleet5::{Fleet, Saved, What, copy, reopen, steps};
use super::format5_tests::{pw, secret, state};
use super::laws5_tests::{ALL, sound};
use super::merge5_tests::cases;
use super::write5_tests::{forged, values};
use super::*;
use crate::format::VALUE_ID_VERSION as V5;
use crate::item::{Field, FieldKind};

/// Upgrade clocks, past every stamp a walk writes (the clocks start near 10,000). No
/// stamp comes from them: an upgrade stamps the header one past its own stamp.
const N: Millis = 50_000;
/// The restore stamp, past every stamp a walk writes too.
const T: Millis = 30_000;
const ITEM: Uuid = Uuid::from_u128(1);
const PASSWORD: Uuid = Uuid::from_u128(16);

fn up(mut v: UnlockedVault, now: Millis) -> UnlockedVault {
    v.upgrade_format(&pw(), now).unwrap();
    v
}

fn merged(ours: &UnlockedVault, theirs: &UnlockedVault) -> UnlockedVault {
    let mut v = copy(ours);
    v.merge_from(theirs).unwrap();
    v
}

/// Whether two headers are byte-equal once `b` wraps the vault key under `a`'s nonces:
/// every upgrade wraps the slots afresh (the one part of an upgrade that is not a function
/// of the state it starts from).
fn same_header_but_the_wrapping(a: &UnlockedVault, b: &UnlockedVault) -> bool {
    let mut header = b.header.clone();
    let slots = header.slots.iter_mut().filter_map(Slot::as_key_mut);
    for (slot, theirs) in slots.zip(a.header.slots.iter().filter_map(Slot::as_key)) {
        (slot.nonce, slot.wrapped_key) = (theirs.nonce, theirs.wrapped_key);
    }
    header.to_bytes() == a.header.to_bytes()
}

proptest! {
    #![proptest_config(cases(48))]

    /// Laws 9, 10 and 11 on two states a fleet parted at format 4 by every call, merge and
    /// saved file it has: format 4 history deletions (legacy stamps), field removals,
    /// tombstones, the purge. No exemption.
    #[test]
    fn upgrades_of_format_4_states_agree_with_each_other_and_with_adoption(
        count in 2usize..5, skew in any::<u64>(), walk in steps(ALL, 48),
    ) {
        let mut fleet = Fleet::new(count, skew);
        for step in walk.iter().filter(|step| step.0 != 11) {
            fleet.step(step);
        }
        let (one, two) = (&fleet.devices[0], &fleet.devices[1]);
        // Law 9: the session and its saved file, upgraded at any clock, are one vault to
        // the byte but for the slot wrapping (the header stamp is one past the old one
        // whatever the clock, 2026-12-21).
        let up_one = up(copy(one), N);
        let again = up(reopen(one), N);
        let later = up(reopen(one), N + 7);
        prop_assert!(state(&again).1 == state(&up_one).1, "law 9: items differ");
        prop_assert!(state(&later).1 == state(&up_one).1, "law 9: the clock moved an item");
        prop_assert!(same_header_but_the_wrapping(&up_one, &again), "law 9: headers differ");
        prop_assert!(same_header_but_the_wrapping(&up_one, &later), "law 9: the clock");
        // Law 11: a format 4 vault that takes in its own upgrade IS that upgrade, header
        // included (the peer's slots and stamp are adopted, so even the wrapping is equal);
        // against an upgrade of its own the header differs only as law 9 allows. Nothing
        // is counted as added, updated or deleted. The other way round nothing changes.
        let mut adopted = copy(one);
        let report = adopted.merge_from(&up_one).unwrap();
        let moved = report.added + report.updated + report.deleted;
        prop_assert!(report.header_updated && moved == 0, "law 11: the report");
        prop_assert!(state(&adopted) == state(&up_one), "law 11: not the upgrade");
        prop_assert!(same_header_but_the_wrapping(&again, &adopted), "law 11: header");
        prop_assert!(!copy(&up_one).merge_from(one).unwrap().changed(), "law 11: reverse");
        // Law 10, from either side: `up(S1) + up(S2)` holds the items of `up(S1) + S2`
        // read as format 4, and the whole state of `S1 + up(S2)` when `up(S2)` is the
        // winning header. It is: the two upgrades stamp one past the header the fleet
        // shares, whatever their clocks, and the greater device id, the second device's,
        // decides on both sides. The header of `up(S1) + S2` is `up(S1)`'s: not comparable.
        let up_two = up(copy(two), N - 1);
        prop_assert!(up_one.header.slots_modified_at == up_two.header.slots_modified_at);
        let both = merged(&up_one, &up_two);
        prop_assert!(state(&both).1 == state(&merged(&up_one, two)).1, "law 10");
        prop_assert!(state(&both) == state(&merged(one, &up_two)), "law 10: adoption");
        let both = merged(&up_two, &up_one);
        prop_assert!(state(&both).1 == state(&merged(&up_two, one)).1, "law 10: reverse");
        prop_assert!(state(&both).0 == state(&up_two).0, "law 10: one header both ways");
        prop_assert!(sound(&both), "law 8 after law 10");
    }
}

type Current = (
    bool,
    String,
    bool,
    Vec<String>,
    Vec<(Uuid, FieldKind, String)>,
);

/// What a restore promises to keep of an item: live or deleted, the attributes the walk
/// writes, and each field's id, kind and value, in order.
fn current(item: Option<&Item>) -> Option<Current> {
    let field = |f: &Field| (f.id, f.kind, f.value.expose_secret().clone());
    let fields = |i: &Item| i.fields.iter().map(field).collect();
    item.map(|i| {
        (
            i.is_deleted(),
            i.title.clone(),
            i.favorite,
            i.tags.clone(),
            fields(i),
        )
    })
}

/// Whether the restore could name every field of an older copy `p`: the pre-restore copy
/// or the backup holds it or its removal marker (`tests/restore.rs` `traceable`; the fleet
/// has no attachments). A field neither holds a trace of is an addition no marker of the
/// restore can name (the first exception under "What the stamp guarantees" on
/// `restore_content_from`: "an item, field or attachment the current vault and the backup
/// hold no trace of ... arrives as the ordinary merge adds it").
fn traceable(p: &Item, known: [Option<&Item>; 2]) -> bool {
    let knows = |id: Uuid| {
        let marked = |i: &Item| i.removed_fields.iter().any(|m| m.id == id);
        known
            .iter()
            .flatten()
            .any(|i| i.field_by_id(id).is_some() || marked(i))
    };
    p.fields.iter().all(|f| knows(f.id))
}

proptest! {
    #![proptest_config(cases(32))]

    /// Law 13. After any walk of a mixed fleet, a device at 5 restores any saved file (at
    /// 4 or at 5, its own or another device's: an ancestor or not). The result is sound and
    /// holds the file's current values for every item the file holds live or in its trash;
    /// each value it replaced in a field whose kind keeps history is that field's newest
    /// entry, at the item's stamp; merging the state from before the restore changes
    /// nothing at all. Every state of the fleet is stamped below `t`: merged into the
    /// restored vault or taking it in, each leaves every item the restore wrote as the
    /// restore left it. §8 states nothing for a restore; the exemptions are the ones the
    /// doc of `restore_content_from` states ("What the stamp guarantees"): "a purged shell
    /// left untouched follows the ordinary rules" (judged: only items stamped at `t` or
    /// later), and an older copy holding a field neither vault knows ([`traceable`]). The
    /// third, the marker cap, is the walk's `over_the_cap`; the fleet has no attachments.
    #[test]
    fn a_restore_wins_over_every_older_state_both_ways(
        skew in any::<u64>(), walk in steps(ALL, 48),
    ) {
        let mut fleet = Fleet::new(3, skew);
        for step in &walk {
            fleet.step(step);
        }
        prop_assume!(!fleet.over_the_cap());
        let older: Vec<&UnlockedVault> =
            fleet.devices.iter().chain(fleet.saved.iter().map(|f| &f.vault)).collect();
        for device in fleet.devices.iter().filter(|v| v.header.format_version >= V5) {
            for backup in fleet.saved.iter().map(|file| &file.vault) {
                let mut v = copy(device);
                v.restore_content_from(backup, RestoreSource::SameKey, T).unwrap();
                prop_assert!(sound(&v), "law 13: a restore left an item unsettled");
                for (id, theirs) in &backup.items {
                    let shown = !theirs.is_deleted() || theirs.is_trashed();
                    let restored = current(v.items.get(id)) == current(Some(theirs));
                    prop_assert!(restored || !shown, "law 13: not the backup's values");
                    // The value each field held before is its newest entry, at `t`.
                    let (Some(was), Some(now)) = (device.items.get(id), v.items.get(id)) else {
                        continue;
                    };
                    for f in was.fields.iter().filter(|f| merge::keeps_history(f.kind) && shown) {
                        let changed = now.field_by_id(f.id).map(|g| g.value.expose_secret());
                        if changed.is_none_or(|g| g == f.value.expose_secret()) {
                            continue;
                        }
                        let newest = now.history.iter().find(|h| h.field_id == Some(f.id));
                        let at_t = newest.is_some_and(|h| {
                            h.replaced_at == now.modified_at
                                && h.value.expose_secret() == f.value.expose_secret()
                        });
                        prop_assert!(at_t, "law 13: the replaced value is not the newest");
                    }
                }
                let quiet = !copy(&v).merge_from(device).unwrap().changed();
                prop_assert!(quiet, "law 13: the state before the restore changed it");
                for p in &older {
                    let (into, from) = (merged(&v, p), merged(p, &v));
                    for item in v.items.values().filter(|i| i.modified_at >= T) {
                        let known = [device.items.get(&item.id), backup.items.get(&item.id)];
                        if p.items.get(&item.id).is_some_and(|i| !traceable(i, known)) {
                            continue;
                        }
                        let (want, id) = (current(Some(item)), &item.id);
                        let kept = current(into.items.get(id)) == want
                            && current(from.items.get(id)) == want;
                        prop_assert!(kept, "law 13: an older state undid the restore");
                    }
                }
            }
        }
    }
}

proptest! {
    #![proptest_config(cases(48))]

    /// Law 14 (§6, the derived-copy rule): one to eight files saved at format 4 that a
    /// device at 5 descends from, merged in again in any order, evict no entry with a
    /// genuine (non-derived) id, and merged again change nothing. The first pass is
    /// allowed to change an item: derived entries may be pushed out of the ten (§8
    /// "Several pre-upgrade files ... can push derived (pre-upgrade) entries out of the
    /// ten; genuine entries are not pushed out") and a field's `prior` may grow, which
    /// restamps it once (§6 "A pre-upgrade file can also restamp an item once, through
    /// `prior` alone"). A file the device does NOT descend from is no replay: it can hold
    /// an edit made after the device deleted the item, which takes the item whole with the
    /// genuine entries of the deleter (§8 "An edit after a delete brings the item back and
    /// drops the deleter's unsynced change"; seen at once when the law took every file).
    #[test]
    fn a_replay_of_pre_upgrade_files_evicts_no_genuine_entry_and_is_quiet_the_second_time(
        count in 2usize..5, skew in any::<u64>(),
        before in steps(ALL, 32), after in steps(ALL, 48),
        picks in prop::collection::vec(any::<prop::sample::Index>(), 1..9),
    ) {
        let mut fleet = Fleet::new(count, skew);
        for step in before.iter().filter(|step| step.0 != 11) {
            fleet.step(step);
        }
        fleet.step(&(11, 0, 0, before[0].3));
        for step in &after {
            fleet.step(step);
        }
        prop_assume!(!fleet.over_the_cap());
        for (d, device) in fleet.devices.iter().enumerate().filter(|(d, _)| fleet.at_5(*d)) {
            let old = |file: &&Saved| {
                file.vault.header.format_version < V5 && fleet.descends(d, file)
            };
            let files: Vec<_> = fleet.saved.iter().filter(old).collect();
            if files.is_empty() {
                continue;
            }
            let files: Vec<_> = picks.iter().map(|p| files[p.index(files.len())]).collect();
            let mut v = copy(device);
            for file in &files {
                v.merge_from(&file.vault).unwrap();
            }
            for item in device.items.values() {
                // No sentence of §8 (law 5 carries the same exemption, pinned below): an
                // `update` closure that re-keyed or dropped entries left no marker, so the
                // file brings its derived copies back beside them and can push them out.
                if files.iter().any(|f| fleet.since(d, f, What::Rewritten, item.id)) {
                    continue;
                }
                let held = |rev: &Rev| {
                    let now = v.items.get(&item.id).map_or(&[][..], |i| &i.history);
                    now.iter().any(|h| h.rev.as_ref() == Some(rev))
                };
                let genuine = item.history.iter().filter_map(|h| h.rev.as_ref());
                let kept = genuine.filter(|rev| !rev.is_derived()).all(held);
                prop_assert!(kept, "law 14: a replay pushed a genuine entry out");
            }
            let again = files.iter().any(|file| v.merge_from(&file.vault).unwrap().changed());
            prop_assert!(!again && sound(&v), "law 14: the second replay changed something");
        }
    }
}

/// Device A replaced `b` by `x` at format 4 and deleted the record of `b`, before or after
/// its upgrade; device B never synced and still has `b` in use.
fn deleted_on_one_side_of_the_upgrade(after: bool) -> (UnlockedVault, UnlockedVault) {
    let mut devices = Fleet::new(2, 0).devices;
    let (mut a, stale) = (devices.remove(0), devices.remove(0));
    a.set_field(ITEM, PASSWORD, secret("x"), 20_000).unwrap();
    if !after {
        a.remove_history_entry(ITEM, 20_000, 20_001).unwrap();
    }
    let mut a = up(a, 25_000);
    if after {
        a.remove_history_entry(ITEM, 20_000, 20_001).unwrap();
    }
    assert!(values(&a, ITEM, PASSWORD) == ["a"]);
    (a, stale)
}

/// §6 transitional limit: "a value deleted from history BEFORE the upgrade can return once
/// from a device ... that was not synced across the upgrade". Deleted at format 4, the
/// record left only a legacy stamp, which names the history form of the value and not the
/// field form B holds; deleted at 5, the field form is marked too and nothing returns.
#[test]
fn a_value_deleted_before_the_upgrade_returns_once_from_a_device_not_synced_across_it() {
    let (mut a, stale) = deleted_on_one_side_of_the_upgrade(false);
    assert!(a.merge_from(&stale).unwrap().changed());
    assert!(values(&a, ITEM, PASSWORD) == ["a", "b"]);
    assert!(!a.merge_from(&stale).unwrap().changed());
    // Deleted again, now at 5: it stays deleted.
    let back = Rev::for_value(PASSWORD, "b");
    a.remove_history_entry_by_rev(ITEM, &back, 21_000).unwrap();
    assert!(!a.merge_from(&stale).unwrap().changed());
    assert!(values(&a, ITEM, PASSWORD) == ["a"]);
    let (mut a, stale) = deleted_on_one_side_of_the_upgrade(true);
    a.merge_from(&stale).unwrap();
    assert!(values(&a, ITEM, PASSWORD) == ["a"]);
}

/// §6 transitional limit: "a pre-upgrade file can also restamp an item once, through
/// `prior` alone". A's own file from before it replaced `b` holds `b` in use under its
/// derived id, which the lineage started empty at the upgrade does not name: the value is
/// in the history already, so nothing is recorded, but the field's `prior` gains the pair
/// and the item is stamped one later. The same file again is quiet.
#[test]
fn a_pre_upgrade_file_restamps_an_item_once_through_its_lineage_alone() {
    let mut a = Fleet::new(1, 0).devices.remove(0);
    let file = reopen(&a);
    a.set_field(ITEM, PASSWORD, secret("x"), 20_000).unwrap();
    let mut a = up(a, 25_000);
    let (entries, b) = (values(&a, ITEM, PASSWORD), Rev::for_value(PASSWORD, "b"));
    assert!(entries == ["b", "a"] && a.items[&ITEM].fields[0].prior.is_empty());
    let report = a.merge_from(&file).unwrap();
    let item = &a.items[&ITEM];
    assert!(report.updated == 1 && item.modified_at == 20_001);
    assert!(item.fields[0].prior == [(b, 2_000)] && values(&a, ITEM, PASSWORD) == entries);
    assert!(!a.merge_from(&file).unwrap().changed() && sound(&a));
}

/// Found by law 14 (soak at 3,000 cases), the exemption it shares with law 5, NOT stated
/// in §8: an `update` closure that gives history entries other ids leaves no marker and
/// takes no id from the closure, so every derived entry becomes a genuine one at its old
/// stamp. A file from before the upgrade then brings each back under its derived id, two
/// entries of one value; in a full group the copies push out the re-keyed entries that
/// rank lowest. Here six of the password plus six copies: both entries of `a` go.
#[test]
fn an_update_closure_that_re_keys_entries_lets_a_pre_upgrade_file_push_them_out() {
    let mut a = Fleet::new(1, 0).devices.remove(0);
    for (n, value) in ["c1", "c2", "c3", "c4", "c5"].into_iter().enumerate() {
        let now = 3_001 + n as Millis;
        a.set_field(ITEM, PASSWORD, secret(value), now).unwrap();
    }
    let file = reopen(&a);
    let mut a = up(a, 25_000);
    let rekey = |i: &mut Item| i.history.iter_mut().for_each(|h| h.rev = Some(forged()));
    a.update(ITEM, 20_000, rekey).unwrap();
    let entries = values(&a, ITEM, PASSWORD);
    let item = &a.items[&ITEM];
    let genuine = item
        .history
        .iter()
        .all(|h| h.rev.as_ref().is_some_and(|r| !r.is_derived()));
    assert!(genuine && entries == ["c4", "c3", "c2", "c1", "b", "a"]);
    assert!(a.merge_from(&file).unwrap().updated == 1);
    let twice = ["c4", "c4", "c3", "c3", "c2", "c2", "c1", "c1", "b", "b"];
    assert!(values(&a, ITEM, PASSWORD) == twice && a.items[&ITEM].modified_at == 20_001);
    assert!(!a.merge_from(&file).unwrap().changed() && sound(&a));
}
