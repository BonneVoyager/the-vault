//! The history laws of format 5 (`docs/format-5-design.md` §5: no value lost, a deleted
//! entry never returns, merge orders agree, a replay over a full history evicts nothing)
//! on the fleets of `fleet5`, through the real `merge_from`. An observer sees every value
//! the walk writes to a password or PIN, each a text no other write uses, and every
//! history record a user deletes. Each exemption names its sentence of §8 or the limit
//! recorded during the build. Ids and values are compared, never printed.

use std::collections::{BTreeMap, BTreeSet};

use proptest::prelude::*;
use secrecy::ExposeSecret;

use super::fleet5::{Fleet, Step, What, copy, reopen, steps};
use super::format5_tests::{pw, secret, state};
use super::laws5_tests::{exempt, sound};
use super::merge5_tests::{cases, identical};
use super::write5_tests::{history, marked, values};
use super::*;
use crate::format::VALUE_ID_VERSION as V5;
use crate::item::{Field, FieldKind, ItemIcon, Rev};

/// Writes (1, 2, with a value of the walk's own), the three history deletions (6, 7, 8),
/// and once each every call that takes history without a deletion: a closure (3), a
/// removal (5), delete or recover (9), the strip (10), the expiry (11), the purge (12). No
/// insert (0: below 5 one over a held id replaces the item, which no event records) and
/// no marker plant (4: no device does it).
const CALLS: &[u8] = &[1, 1, 1, 1, 2, 2, 3, 5, 6, 6, 7, 7, 8, 9, 10, 11, 12];
type Items = BTreeMap<Uuid, Item>;
const NOP: Step = (6, 0, 0, (0, 0, 0, 0, 0, 0));

/// A history record a user deleted: the entry as it was, and the fleet's event for it.
struct Deletion {
    item: Uuid,
    field: Option<Uuid>,
    value: String,
    event: usize,
    /// The observer's step it happened at.
    at: usize,
    /// By a history deletion (not a closure) at 5, of a value of the walk's own, and no
    /// other entry of that value stayed.
    judged: bool,
}

#[derive(Default)]
struct Observer {
    next: usize,
    steps: usize,
    /// `(item, field, value, stamp)` written at 5 to a password or PIN.
    written: Vec<(Uuid, Uuid, String, Millis)>,
    /// The written values that some state held ten other entries of their field stamped
    /// at or after the write, which their record cannot rank above.
    crowded: BTreeSet<usize>,
    deleted: Vec<Deletion>,
    /// A deleted value that a device which knew of the deletion held as current again.
    again: BTreeSet<(Uuid, Option<Uuid>, String)>,
    /// `(item, field)` that a live item lost, or whose kind changed, anywhere.
    removed: BTreeSet<(Uuid, Uuid)>,
    kinds: BTreeSet<(Uuid, Uuid)>,
    /// A merge that changed a copy of an item where one side was a tombstone: the
    /// whole-item rule took one side's item, markers included (`(item, step)`).
    whole: Vec<(Uuid, usize)>,
    /// Per value the walk wrote, the `Rewritten` events of its item before the write.
    rewrites: BTreeMap<String, usize>,
}

fn text(h: &HistoryEntry) -> &str {
    h.value.expose_secret()
}

fn same_entry(a: &HistoryEntry, b: &HistoryEntry) -> bool {
    (a.rev == b.rev && a.field_id == b.field_id && a.replaced_at == b.replaced_at)
        && text(a) == text(b)
}

/// The entries of one group (`field`), as `(rev, value, replaced_at)`.
fn group(item: &Item, field: Option<Uuid>) -> Vec<(Option<Rev>, String, Millis)> {
    let of = |h: &&HistoryEntry| h.field_id == field;
    let entry = |h: &HistoryEntry| (h.rev.clone(), text(h).to_owned(), h.replaced_at);
    item.history.iter().filter(of).map(entry).collect()
}

impl Observer {
    /// One step of the fleet; a write takes the next value of its own (`w0`, `w1`, ...).
    fn run(&mut self, fleet: &mut Fleet, step: &Step) {
        let (d, merge) = fleet.source(step);
        let (d, write, merge) = (d, step.0 <= 4 && merge.is_none(), merge.is_some());
        self.steps += 1;
        let before = fleet.devices[d].items.clone();
        if write && matches!(step.3.0, 1 | 2) {
            let (value, at_5) = (format!("w{}", self.next), fleet.at_5(d));
            self.next += 1;
            if let Some((item, field)) = fleet.set(d, step.3, &value) {
                let rewrites = fleet.when(What::Rewritten, item).count();
                self.rewrites.insert(value.clone(), rewrites);
                let stamp = fleet.devices[d].items[&item]
                    .field_by_id(field)
                    .map(|f| f.modified_at);
                self.written
                    .extend(at_5.then(|| (item, field, value, stamp.unwrap_or(0))));
            }
        } else {
            fleet.step(step);
        }
        // The history deletions, and an `update` closure that dropped or re-keyed entries:
        // a deletion that leaves no marker (law 7 does not judge it).
        let removal = match step.3.0 {
            6..=8 => Some(What::Deleted),
            3 => Some(What::Rewritten),
            _ => None,
        };
        self.after(fleet, d, &before, removal.filter(|_| write), merge);
    }

    fn after(
        &mut self,
        fleet: &Fleet,
        d: usize,
        before: &Items,
        removal: Option<What>,
        merge: bool,
    ) {
        let v = &fleet.devices[d];
        for (n, (item, field, value, at)) in self.written.iter().enumerate() {
            let above = |h: &&HistoryEntry| {
                h.field_id == Some(*field) && h.replaced_at >= *at && text(h) != value
            };
            let history = v.items.get(item).map_or(&[][..], |i| &i.history);
            if history.iter().filter(above).count() >= HISTORY_CAP {
                self.crowded.insert(n);
            }
        }
        for (id, was) in before {
            let Some(now) = v.items.get(id) else { continue };
            if merge && (was.is_deleted() || now.is_deleted()) && !identical(was, now) {
                self.whole.push((*id, self.steps));
            }
            for f in &was.fields {
                match now.field_by_id(f.id) {
                    None if !now.is_deleted() => drop(self.removed.insert((*id, f.id))),
                    Some(g) if g.kind != f.kind => drop(self.kinds.insert((*id, f.id))),
                    _ => {}
                }
            }
            let Some(event) = removal.and_then(|what| fleet.when(what, *id).last()) else {
                continue;
            };
            for h in &was.history {
                if now.history.iter().any(|k| same_entry(h, k)) {
                    continue;
                }
                let stayed = now
                    .history
                    .iter()
                    .any(|k| k.field_id == h.field_id && text(k) == text(h));
                let judged = removal == Some(What::Deleted) && fleet.at_5(d) && !stayed;
                let judged = judged && text(h).starts_with('w');
                let (item, field, value) = (*id, h.field_id, text(h).to_owned());
                let at = self.steps;
                self.deleted.push(Deletion {
                    item,
                    field,
                    value,
                    event,
                    at,
                    judged,
                });
            }
        }
        for del in &self.deleted {
            let item = v.items.get(&del.item).filter(|i| !i.is_deleted());
            let field = item.and_then(|i| i.field_by_id(del.field?));
            let current = field.is_some_and(|f| *f.value.expose_secret() == del.value);
            if current && fleet.knows(d, del.event) {
                self.again.insert((del.item, del.field, del.value.clone()));
            }
        }
    }

    /// Whether an `update` closure dropped or re-keyed entries of `item` since `value`, one
    /// of the walk's own, was written: no earlier closure can have touched its record or a
    /// marker on it. (Since the deletion would be too narrow for law 7: a closure that gave
    /// the record another id on one device before another device deleted it.)
    fn rewritten(&self, fleet: &Fleet, item: Uuid, value: &str) -> bool {
        let before = self.rewrites.get(value).copied().unwrap_or(0);
        fleet.when(What::Rewritten, item).count() > before
    }

    /// Every device takes in every other, N + 1 rounds, through the fleet (its events
    /// count); then all are equal (laws 3 and 4, tested in `laws5_tests`).
    fn settle(&mut self, fleet: &mut Fleet) -> bool {
        let count = fleet.devices.len();
        for _ in 0..=count {
            for n in 0..count * (count - 1) {
                self.run(fleet, &(6, n / (count - 1), n % (count - 1), NOP.3));
            }
        }
        let first = state(&fleet.devices[0]);
        fleet.devices.iter().all(|v| state(v) == first)
    }

    /// Law 7: whether `v` holds a judged record a user deleted. Exempt: the value current
    /// again after its deletion ("a new use is a new record"; §4 "the value became
    /// current again after its record was deleted"); a tombstone and a live copy, or two
    /// tombstones, met after it (§4 "The whole-item rules of 03 §5 ... still take one
    /// side's item whole, history, `prior` and markers included"; reading 15, a recorded
    /// LIMIT; §8 "An edit after a delete brings the item back and drops the deleter's
    /// unsynced change", "Delete, sync, then recover"; found at once: a device still at 4
    /// trashed the item at the deleter's stamp, and its tombstone won); the purge after the
    /// deletion and any `update` closure that re-keyed or dropped entries since the value
    /// was written (no §8 sentence; recorded in slices 5 and 9, pinned in `laws5_tests` and
    /// `upgrade_laws5_tests`). `purged` names, for a replay of a saved file, the items that
    /// file brought back whole as a tombstone after a purge forgot it (the whole-item rule
    /// again; final review of package 4, W4;
    /// [`a_purged_tombstone_comes_back_whole_from_an_earlier_file_with_a_deleted_record`]).
    fn returned(&self, fleet: &Fleet, v: &UnlockedVault, purged: impl Fn(Uuid) -> bool) -> bool {
        self.deleted.iter().filter(|del| del.judged).any(|del| {
            if purged(del.item) {
                return false;
            }
            let later = |what| fleet.when(what, del.item).any(|n| n > del.event);
            let ever = self.rewritten(fleet, del.item, &del.value);
            let again = self
                .again
                .contains(&(del.item, del.field, del.value.clone()));
            let whole = self.whole.iter().any(|w| w.0 == del.item && w.1 > del.at);
            let exempt = again || ever || whole || later(What::Returned) || later(What::Purged);
            let held = v.items.get(&del.item).is_some_and(|i| {
                let of = |h: &HistoryEntry| h.field_id == del.field && text(h) == del.value;
                i.history.iter().any(of)
            });
            held && !exempt
        })
    }

    /// Law 6: whether the settled vault `v` lost a value written at 5 and replaced since.
    fn lost(&self, fleet: &Fleet, v: &UnlockedVault) -> Option<usize> {
        let ever = |what, item| fleet.when(what, item).next().is_some();
        let lost = |(n, &(item, field, ref value, _)): (usize, &(Uuid, Uuid, String, Millis))| {
            let Some(i) = v.items.get(&item).filter(|i| !i.is_deleted()) else {
                return false; // A tombstone: whole-item rule of 03 §5.
            };
            let held = |h: &HistoryEntry| h.field_id == Some(field) && text(h) == value;
            let current = i.field_by_id(field).map(|f| f.value.expose_secret());
            if current.is_none_or(|c| c == value) {
                return false; // In use, or a field removal.
            }
            let kept = i.history.iter().any(held);
            // "unless ten other entries of its field rank above it"; §8 "When more than
            // ten values lose to one version, ten are kept".
            let full = self.crowded.contains(&n);
            // The whole-item rules of 03 §5 (§8 "An edit after a delete brings the item
            // back", "Delete, sync, then recover"), the purge of a tombstone.
            let whole = ever(What::Returned, item) || ever(What::Purged, item);
            // The field-removal rule (reading 14; §8 "Entries of a removed field fall into
            // the shared group of ten", "A replay ... is not a no-op after a field
            // removal") and the kind rule (§8 "A password turned into a text field and then
            // edited, or losing a conflict as text, is kept nowhere"; the equal-valued text
            // copy recorded in one order and not another, a limit recorded in slice 3).
            let rule = self.removed.contains(&(item, field)) || self.kinds.contains(&(item, field));
            // "or a user deleted it" (by value: §8 "A value whose record was deleted on one
            // device and which another device replaced before syncing is not recorded").
            let deleted = self
                .deleted
                .iter()
                .any(|d| d.item == item && d.value == *value);
            // §8 "beyond the lineage window" (a walk never writes one field 32 times), and
            // an `update` closure that dropped or re-keyed entries since the write (recorded
            // in slice 5).
            let window = i.fields.iter().any(|f| f.prior.len() >= LINEAGE_CAP);
            let rewritten = self.rewritten(fleet, item, value);
            !kept && !(full || whole || rule || deleted || window || rewritten)
        };
        self.written.iter().enumerate().position(lost)
    }
}

/// Design §6 "a value deleted after the upgrade does not return from a pre-upgrade file",
/// kept by the rule of 2026-12-19 (`lineage::normalize_history`; before it this was
/// finding 3 of slice 7 and the value returned). B replaces the base's `b` at 20,001 at
/// format 4, so its record's id is the history form of that stamp, or after an upgrade of
/// its own. A replaces `b` too, at 5 (its record takes the field form) or, `both_at_4`, at
/// format 4 at another stamp and with no write at 5 (a history form of its own), and
/// deletes that record: the field form of `b` is marked, and with it every derived record
/// of `b`. The value stays deleted from B as it is, in every order of three devices at 5,
/// through a third device that took B first, and through a restore of B's file.
#[test]
fn a_value_deleted_after_the_upgrade_stays_deleted_on_a_device_that_replaced_it_before_it() {
    let (item, password) = (Uuid::from_u128(1), Uuid::from_u128(16));
    let record = |h: &HistoryEntry| h.field_id == Some(password) && text(h) == "b";
    let held = |v: &UnlockedVault| v.items[&item].history.iter().any(record);
    for (b_upgraded, both_at_4) in [(false, false), (true, false), (false, true)] {
        let mut d = Fleet::new(3, 0).devices;
        if b_upgraded {
            d[1].upgrade_format(&pw(), 15_000).unwrap();
        }
        d[1].set_field(item, password, secret("y"), 20_001).unwrap();
        if both_at_4 {
            d[0].set_field(item, password, secret("z"), 20_000).unwrap();
        }
        d[0].upgrade_format(&pw(), 25_000).unwrap();
        if !both_at_4 {
            d[0].set_field(item, password, secret("z"), 30_000).unwrap();
        }
        let record = history(&d[0], item, password).remove(0);
        assert!(record.0 == "b" && record.2.is_derived() && held(&d[1]));
        d[0].remove_history_entry_by_rev(item, &record.2, 30_001)
            .unwrap();
        let (stale, mut a, mut third) = (copy(&d[1]), copy(&d[0]), copy(&d[2]));
        assert!(a.merge_from(&stale).unwrap().changed() && !held(&a) && sound(&a));
        assert!(!a.merge_from(&stale).unwrap().changed());
        third.upgrade_format(&pw(), 26_000).unwrap();
        third.merge_from(&stale).unwrap();
        assert!(held(&third));
        a.merge_from(&third).unwrap();
        third.merge_from(&d[0]).unwrap();
        assert!(!held(&a) && !held(&third) && sound(&third));
        let mut restored = copy(&d[0]);
        let source = RestoreSource::SameKey;
        restored
            .restore_content_from(&stale, source, 40_000)
            .unwrap();
        assert!(!held(&restored) && sound(&restored));
        for v in &mut d[1..] {
            v.upgrade_format(&pw(), 26_000).unwrap();
        }
        assert!(six(&d).iter().all(|v| !held(v) && sound(v)));
    }
}

/// The two residuals of that rule, for §8. A record deleted while its value is the field's
/// CURRENT one leaves no field-form marker (it would name the value in use), so the value
/// still returns from a device that replaced it before its upgrade.
#[test]
fn a_record_deleted_while_its_value_is_in_use_returns_from_a_pre_upgrade_record() {
    let (item, password) = (Uuid::from_u128(1), Uuid::from_u128(16));
    let mut d = Fleet::new(2, 0).devices;
    let (mut a, mut b) = (d.remove(0), d.remove(0));
    b.set_field(item, password, secret("y"), 20_001).unwrap();
    a.set_field(item, password, secret("z"), 20_000).unwrap();
    a.set_field(item, password, secret("b"), 20_002).unwrap();
    a.upgrade_format(&pw(), 25_000).unwrap();
    let mut records = history(&a, item, password).into_iter();
    let record = records.find(|h| h.0 == "b").unwrap();
    a.remove_history_entry_by_rev(item, &record.2, 30_001)
        .unwrap();
    assert!(values(&a, item, password) == ["z", "a"] && marked(&a, item).len() == 1);
    a.merge_from(&b).unwrap();
    let back = values(&a, item, password);
    assert!(back.len() == 4 && back.contains(&"b".to_owned()) && sound(&a));
}

/// The second residual: a NEW use of the deleted value on a device still at 4, replaced
/// there, is a derived record like any other and is swallowed; at 5 it has an id of its
/// own and stays.
#[test]
fn a_new_use_of_a_deleted_value_is_swallowed_from_a_device_still_at_4() {
    let (item, password) = (Uuid::from_u128(1), Uuid::from_u128(16));
    for b_at_5 in [false, true] {
        let mut d = Fleet::new(2, 0).devices;
        let (mut a, mut b) = (d.remove(0), d.remove(0));
        a.upgrade_format(&pw(), 15_000).unwrap();
        a.set_field(item, password, secret("z"), 20_000).unwrap();
        let of_b = Rev::for_value(password, "b");
        a.remove_history_entry_by_rev(item, &of_b, 20_001).unwrap();
        if b_at_5 {
            b.upgrade_format(&pw(), 21_000).unwrap();
        }
        for (value, now) in [("q", 30_000), ("b", 31_000), ("y", 32_000)] {
            b.set_field(item, password, secret(value), now).unwrap();
        }
        a.merge_from(&b).unwrap();
        let kept = values(&a, item, password).contains(&"b".to_owned());
        assert!(kept == b_at_5 && sound(&a));
    }
}

// Laws 15, 16 and 17, and the walk that judges all five laws of this file. (Review
// boundary of slice 7: what is above was reviewed as 7a, what follows as 7b.)

/// Law 15: what the six orders must agree on, per item: deleted or not, the attributes
/// and each field's kind and current value.
type Shown = (bool, String, bool, Vec<String>, Option<ItemIcon>);
type Values = BTreeMap<Uuid, (FieldKind, String)>;

fn shown(v: &UnlockedVault) -> BTreeMap<Uuid, (Shown, Values)> {
    let field = |f: &Field| (f.id, (f.kind, f.value.expose_secret().clone()));
    let item = |i: &Item| {
        let attributes = (i.is_deleted(), i.title.clone(), i.favorite, i.tags.clone());
        let (a, b, c, d) = attributes;
        (
            (a, b, c, d, i.icon.clone()),
            i.fields.iter().map(field).collect(),
        )
    };
    v.items.iter().map(|(id, i)| (*id, item(i))).collect()
}

/// Law 16: the values recorded per group of the items §8 lets the orders agree on ("only
/// for items with no tombstone and no field removal in any input"), leaving out values
/// one of whose records was deleted, the field's current value ("two devices set it
/// independently: one order records it, another does not"), a group over the limit in
/// some merge ("which ten depends on the order of merges") and a field whose kind differs
/// between the inputs (the equal-valued text copy, recorded in slice 3), and a value with a
/// record at a stamp some input holds in the legacy `removed_history` (§6 transitional
/// limit: a stamp-keyed deletion of format 4 removes whatever record sits at its stamp,
/// another field's too, and whether the value then returns as a derived loser depends on
/// the order; [`a_legacy_stamp_on_another_fields_record_lets_the_merge_order_decide`]),
/// and a value one input holds as the field's current one while another input holds its
/// id in the field's `prior` and no record of the value (§8 "losing a conflict as text, is
/// kept nowhere": the id is in the lineage as beaten, so the copy still in use is an
/// ancestor to everything that descends from the text copy and a loser to the rest;
/// [`a_value_beaten_as_text_on_one_device_lets_the_merge_order_decide_its_record`]).
fn recorded(
    seen: &Observer,
    inputs: &[UnlockedVault],
    results: &[UnlockedVault],
) -> Vec<Vec<String>> {
    let mut out = vec![Vec::new(); results.len()];
    let Some(first) = inputs.first() else {
        return out;
    };
    for id in first.items.keys() {
        let copies: Vec<&Item> = inputs.iter().filter_map(|v| v.items.get(id)).collect();
        let removal = seen.removed.iter().any(|r| r.0 == *id);
        let bare = |i: &&Item| !i.is_deleted() && i.removed_fields.is_empty();
        if copies.len() < inputs.len() || !copies.iter().all(bare) || removal {
            continue;
        }
        let stamps = |i: &&Item| i.removed_history.clone();
        let stamps: BTreeSet<Millis> = copies.iter().flat_map(stamps).collect();
        let kinds = |f: Option<Uuid>| {
            let kind = |i: &&Item| f.and_then(|f| i.field_by_id(f)).map(|f| f.kind);
            let mut kinds = copies.iter().filter_map(kind);
            kinds.next().is_some_and(|k| kinds.any(|other| other != k))
        };
        let groups: BTreeSet<Option<Uuid>> = results
            .iter()
            .flat_map(|r| r.items[id].history.iter().map(|h| h.field_id))
            .collect();
        for g in groups {
            // More entries than the limit, in the inputs and results together with every
            // input's current value that loses (a loser only an intermediate merge holds):
            // some merge of some order may have cut one that another order keeps, or that a
            // deletion made room for ("An entry the limit cut can come back from an older
            // file after a deletion made room for it").
            let rev = |v: &UnlockedVault| g.and_then(|f| v.items[id].field_by_id(f)?.rev.clone());
            let losers = inputs.iter().map(rev).filter(|r| *r != rev(&results[0]));
            let entries = inputs
                .iter()
                .chain(results)
                .flat_map(|v| group(&v.items[id], g));
            let mut revs = Vec::new();
            for r in losers.chain(entries.map(|e| e.0)) {
                if !revs.contains(&r) {
                    revs.push(r);
                }
            }
            if revs.len() > HISTORY_CAP || kinds(g) {
                continue;
            }
            let deleted = |value: &str| {
                let base = *id == Uuid::from_u128(2) && value == "a"; // the base's deletion
                base || seen
                    .deleted
                    .iter()
                    .any(|d| d.item == *id && d.field == g && d.value == value)
            };
            let legacy = |value: &str| {
                let at = |h: &&HistoryEntry| h.field_id == g && stamps.contains(&h.replaced_at);
                let mut entries = copies.iter().flat_map(|i| i.history.iter().filter(at));
                entries.any(|h| text(h) == value)
            };
            // In use on one input, beaten without a record on another.
            let unrecorded = |value: &str| {
                let in_use = |v: &UnlockedVault| {
                    let held = g.and_then(|f| v.items[id].field_by_id(f));
                    let held = held.filter(|f| f.value.expose_secret() == value);
                    held.and_then(|f| f.rev.clone())
                };
                let beaten = |v: &UnlockedVault, rev: &Rev| {
                    let field = g.and_then(|f| v.items[id].field_by_id(f));
                    let known = field.is_some_and(|f| f.prior.iter().any(|p| p.0 == *rev));
                    known && !group(&v.items[id], g).iter().any(|e| e.1 == value)
                };
                let mut revs = inputs.iter().filter_map(in_use);
                revs.any(|rev| inputs.iter().any(|v| beaten(v, &rev)))
            };
            for (r, out) in results.iter().zip(&mut out) {
                let item = &r.items[id];
                let current = g
                    .and_then(|f| item.field_by_id(f))
                    .map(|f| f.value.expose_secret());
                let values = group(item, g).into_iter().map(|e| e.1);
                let mut values: Vec<String> = values
                    .filter(|value| !deleted(value) && !legacy(value) && current != Some(value))
                    .filter(|value| !unrecorded(value))
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect();
                out.append(&mut values);
            }
        }
    }
    out
}

/// Law 15's exemption: the whole-item rule (03 §5) with a tombstone, where the order
/// decides which copy is taken whole. Two cases, both FINDINGS of this slice beyond the
/// §8 sentence "A restamp with unchanged content can lift a live item past a tombstone at
/// an exact three-way tie": a tombstone between two live copies
/// ([`a_tombstone_between_two_live_copies_lets_the_merge_order_decide_a_current_value`]),
/// and a tombstone within one stamp of another copy that differs from it (equal copies
/// merge to themselves), which the restamp of a merged pair can lift past, two tombstones
/// included now that a merged tombstone takes the later
/// `deleted_at` (owner decision 2;
/// [`two_tombstones_at_one_stamp_let_the_merge_order_decide_a_current_value`]). A third,
/// found in the final review of package 4 (W4): a live copy between two deletions, where
/// the tombstone it beats (`deleted_at` below the live stamp) was restamped at or past the
/// other tombstone's `deleted_at` (a strip), so the restamp of that merge lifts the item
/// past the deletion that beats the live copy alone
/// ([`a_live_copy_between_two_deletions_lets_the_merge_order_decide_whether_it_lives`]).
fn whole_item_order(inputs: &[UnlockedVault], id: &Uuid) -> bool {
    let copies: Vec<&Item> = inputs.iter().filter_map(|v| v.items.get(id)).collect();
    let live: Vec<Millis> = copies
        .iter()
        .filter(|i| !i.is_deleted())
        .map(|i| i.modified_at)
        .collect();
    let around = |at| live.iter().any(|m| *m <= at) && live.iter().any(|m| *m >= at);
    let between = live.len() > 1 && copies.iter().filter_map(|i| i.deleted_at).any(around);
    let near = |(a, b): (&&Item, &&Item)| {
        let close = a.modified_at.abs_diff(b.modified_at) <= 1 && a.id == b.id;
        close && (a.is_deleted() || b.is_deleted()) && !identical(a, b)
    };
    let pairs = copies
        .iter()
        .flat_map(|a| copies.iter().map(move |b| (a, b)));
    let dead = || copies.iter().filter(|i| i.is_deleted());
    let lifted = live.iter().any(|at| {
        let beaten = |t: &&&Item| t.deleted_at.is_some_and(|d| d < *at);
        let beats = |t: &&Item| t.deleted_at.filter(|d| d >= at);
        dead()
            .filter(beaten)
            .any(|t| dead().filter_map(beats).any(|d| t.modified_at >= d))
    });
    between || lifted || pairs.into_iter().any(near)
}

const ORDERS: [[usize; 3]; 6] = [
    [0, 1, 2],
    [0, 2, 1],
    [1, 0, 2],
    [1, 2, 0],
    [2, 0, 1],
    [2, 1, 0],
];

/// Three vaults merged in each of the six orders.
fn six(inputs: &[UnlockedVault]) -> Vec<UnlockedVault> {
    let merged = |order: &[usize; 3]| {
        let mut v = copy(&inputs[order[0]]);
        v.merge_from(&inputs[order[1]]).unwrap();
        v.merge_from(&inputs[order[2]]).unwrap();
        v
    };
    ORDERS.iter().map(merged).collect()
}

proptest! {
    #![proptest_config(cases(64))]

    /// Laws 6, 7, 15, 16 and 17 on one walk of 2 to 4 devices. After the walk every device
    /// is upgraded; laws 15 and 16 merge three states (devices first, then files saved at
    /// 5) in all six orders; the fleet settles; law 6 judges every device; laws 7 and 17
    /// merge every saved file into every device.
    #[test]
    fn no_value_is_lost_no_deleted_record_returns_and_merge_orders_agree(
        count in 2usize..5, skew in any::<u64>(), fill in any::<bool>(), walk in steps(CALLS, 64),
    ) {
        let (mut fleet, mut seen) = (Fleet::new(count, skew), Observer::default());
        // In half the walks the password starts full (law 17 needs a group at the limit,
        // which the walk alone reaches about once in a hundred): device 0 upgrades, writes
        // eleven values and saves.
        let full = [(11, 0, 0, NOP.3)].into_iter().chain([(0, 0, 0, (1, 0, 0, 0, 0, 1)); 11]);
        for step in full.chain([(10, 0, 0, NOP.3)]).filter(|_| fill) {
            seen.run(&mut fleet, &step);
        }
        for step in &walk {
            seen.run(&mut fleet, step);
            if fleet.over_the_cap() {
                return Ok(()); // Reading 16: from here the laws promise nothing.
            }
        }
        for d in 0..count {
            seen.run(&mut fleet, &(11, d, 0, NOP.3));
        }
        let files = fleet.saved.iter().map(|f| &f.vault).filter(|v| v.header.format_version >= V5);
        let inputs: Vec<UnlockedVault> = fleet.devices.iter().chain(files).take(3).map(copy).collect();
        if inputs.len() == 3 {
            let results = six(&inputs);
            let shown = |v: &UnlockedVault| {
                let mut shown = shown(v);
                shown.retain(|id, _| !whole_item_order(&inputs, id));
                shown
            };
            let first = shown(&results[0]);
            prop_assert!(results.iter().all(|r| shown(r) == first), "law 15: orders differ");
            let values = recorded(&seen, &inputs, &results);
            prop_assert!(values.iter().all(|v| *v == values[0]), "law 16: orders differ");
        }
        prop_assert!(seen.settle(&mut fleet), "laws 3 and 4: not equal after N + 1 rounds");
        for v in &fleet.devices {
            prop_assert!(seen.lost(&fleet, v).is_none(), "law 6: a replaced value was lost");
            prop_assert!(!seen.returned(&fleet, v, |_| false), "law 7: a deleted record is back");
        }
        for (d, device) in fleet.devices.iter().enumerate() {
            for file in &fleet.saved {
                let mut probe = copy(device);
                probe.merge_from(&file.vault).unwrap();
                // The file holds the item as a tombstone, the device purged it since the
                // file was saved, and the replay put that tombstone back whole.
                let purged = |item: Uuid| {
                    let dead = |v: &UnlockedVault| v.items.get(&item).is_some_and(Item::is_deleted);
                    let since = fleet.since(d, file, What::Purged, item);
                    since && dead(&file.vault) && dead(&probe)
                };
                prop_assert!(!seen.returned(&fleet, &probe, purged), "law 7: a saved file brought it back");
                prop_assert!(sound(&probe), "law 8 after a replay");
                // Law 17: the group of a field at the limit, replaying a file at 5 the device
                // descends from: nothing in it changes, but for `laws5_tests::exempt` (the
                // replay law's exemptions, each with its sentence). Pre-upgrade files: law
                // 14 (§8 "can push derived (pre-upgrade) entries out of the ten").
                let replay = file.vault.header.format_version >= V5 && fleet.descends(d, file);
                let judged = |id: &&Uuid| replay && !exempt(&fleet, d, file, **id);
                for (id, item) in device.items.iter().filter(|(id, _)| judged(id)) {
                    for f in item.fields.iter().map(|f| Some(f.id)) {
                        let kept = group(item, f);
                        let after = probe.items.get(id).map(|i| group(i, f));
                        let full = kept.len() >= HISTORY_CAP;
                        prop_assert!(!full || after == Some(kept), "law 17: a replay evicted");
                    }
                }
            }
        }
    }
}

/// FINDING of slice 7 (law 15), for the owner: the merge order decides a current value
/// when a tombstone lies between two live copies. Device A sets `x` at 20,000, B puts the
/// item in the trash at 20,002, C (which saw neither) edits the title at 20,002 + `gap`.
/// A tombstone beats the older live copy whole (03 §5) and the newer live copy beats the
/// tombstone whole, so the two orders that let B meet A first drop `x`; the other four
/// keep it. At `gap` 0 C loses to the tombstone too, and only the two orders that merge A
/// and C first keep `x`: that merge is restamped to 20,003 and lifts past the tombstone
/// (§8: "A restamp with unchanged content can lift a live item past a tombstone at an
/// exact three-way tie"). With a gap §8 has no sentence: "Merge orders agree on current
/// values and attributes" holds only for items without a tombstone between two live
/// copies. The whole-item rule is the frozen one: the final review ran the same three
/// devices at format 4 and got the identical six-order pattern.
#[test]
fn a_tombstone_between_two_live_copies_lets_the_merge_order_decide_a_current_value() {
    let (item, password) = (Uuid::from_u128(1), Uuid::from_u128(16));
    for gap in [0, 3] {
        let mut fleet = Fleet::new(3, 0);
        fleet.step(&(11, 0, 0, NOP.3));
        let first = copy(&fleet.devices[0]);
        let mut d = fleet.devices;
        d[1].merge_from(&first).unwrap();
        d[2].merge_from(&first).unwrap();
        d[0].set_field(item, password, secret("x"), 20_000).unwrap();
        d[1].delete(item, 20_002).unwrap();
        d[2].update(item, 20_002 + gap, |i| i.title = "t".into())
            .unwrap();
        let kept = ORDERS.map(|order| {
            let mut v = copy(&d[order[0]]);
            v.merge_from(&d[order[1]]).unwrap();
            v.merge_from(&d[order[2]]).unwrap();
            let i = &v.items[&item];
            !i.is_deleted() && i.fields[0].value.expose_secret() == "x"
        });
        // Kept where A and C meet before B; with a gap also where C meets B first. Where B
        // meets A first, `x` is gone (the item live as C had it, or deleted at the tie).
        let want = ORDERS.map(|o| o[2] == 1 || (gap > 0 && o[0] + o[1] != 1));
        assert!(kept == want, "gap {gap}");
        assert!(whole_item_order(&d, &item));
    }
}

/// FINDING of slice 7 (law 15), the second case of [`whole_item_order`]: B deletes the
/// item at 20,000 and sets `y` in the trash at 20,005; A sets `x` at 20,004 and deletes at
/// 20,005; C deletes at 20,002. A and B tie at 20,005 and the payload bytes decide between
/// them (random ids, so each side half the time). Where they pick A: C + B is B's
/// tombstone with C's later `deleted_at`, neither side's record, so it is restamped to
/// 20,006 and beats A whole: `y` in that order, `x` in A + B.
#[test]
fn two_tombstones_at_one_stamp_let_the_merge_order_decide_a_current_value() {
    let (item, password) = (Uuid::from_u128(1), Uuid::from_u128(16));
    let tie_to_a = (0..64).any(|_| {
        let mut fleet = Fleet::new(3, 0);
        fleet.step(&(11, 0, 0, NOP.3));
        let first = copy(&fleet.devices[0]);
        let mut d = fleet.devices;
        d[1].merge_from(&first).unwrap();
        d[2].merge_from(&first).unwrap();
        d[0].set_field(item, password, secret("x"), 20_004).unwrap();
        d[0].delete(item, 20_005).unwrap();
        d[1].delete(item, 20_000).unwrap();
        d[1].set_field(item, password, secret("y"), 20_005).unwrap();
        d[2].delete(item, 20_002).unwrap();
        let current = ORDERS.map(|order| {
            let mut v = copy(&d[order[0]]);
            v.merge_from(&d[order[1]]).unwrap();
            v.merge_from(&d[order[2]]).unwrap();
            v.items[&item].fields[0].value.expose_secret() == "x"
        });
        assert!(whole_item_order(&d, &item) && !current[3] && !current[5]);
        current[0]
    });
    assert!(tie_to_a);
}

/// The limit law 16 leaves out (final review of package 3; §6 transitional, not a merge
/// defect). D0 sets the PIN at 10,001 and deletes that record at format 4, which leaves the
/// stamp 10,001; D2 sets the password at 10,001, so its record of `b` sits at that stamp.
/// All upgrade. The legacy stamp removes D2's record wherever D0 comes in, as format 4
/// did. Where D0 comes in last, D1 has already lost to D2 with `b` held (nothing recorded,
/// and `b` an ancestor from then on), so `b` is recorded nowhere; in the other four orders
/// a copy of `b` loses after the record is gone and is recorded.
#[test]
fn a_legacy_stamp_on_another_fields_record_lets_the_merge_order_decide() {
    let (item, password, pin) = (Uuid::from_u128(1), Uuid::from_u128(16), Uuid::from_u128(17));
    let mut d = Fleet::new(3, 0).devices;
    d[0].set_field(item, pin, secret("p"), 10_001).unwrap();
    d[0].remove_history_entry(item, 10_001, 10_002).unwrap();
    d[2].set_field(item, password, secret("x"), 10_001).unwrap();
    for v in &mut d {
        v.upgrade_format(&pw(), 11_000).unwrap();
    }
    let results = six(&d);
    let kept: Vec<bool> = results
        .iter()
        .map(|v| values(v, item, password).contains(&"b".to_owned()))
        .collect();
    assert!(kept == ORDERS.map(|order| order[2] != 0));
    let values = recorded(&Observer::default(), &d, &results);
    assert!(values.iter().all(|v| *v == values[0]));
}

/// A limit law 16 leaves out, found by a random run of that law on 2026-12-19 (the seed
/// fails on the tree before the bump as well; not a merge defect by the rules as approved,
/// and §8 does not state it for merge orders). D1 sets the password to `x`. D2 takes D1's
/// vault, turns the field into a text field and then takes D0's, where the password was
/// set later: D2's copy of `x` loses as text, is recorded nowhere (§8 "losing a conflict
/// as text"), and its id enters the lineage as beaten. From then on D1's own copy of `x`,
/// still a password, is an ancestor to whatever descends from D2 and a concurrent loser
/// to D0 alone: `x` is recorded exactly in the two orders where D0 and D1 meet first.
#[test]
fn a_value_beaten_as_text_on_one_device_lets_the_merge_order_decide_its_record() {
    let (item, password) = (Uuid::from_u128(1), Uuid::from_u128(16));
    let mut d = Fleet::new(3, 0).devices;
    d[1].set_field(item, password, secret("x"), 10_001).unwrap();
    d[0].set_field(item, password, secret("y"), 10_005).unwrap();
    for v in &mut d {
        v.upgrade_format(&pw(), 11_000).unwrap();
    }
    let peer = copy(&d[1]);
    d[2].merge_from(&peer).unwrap();
    d[2].update(item, 10_002, |i| i.fields[0].kind = FieldKind::Text)
        .unwrap();
    let peer = copy(&d[0]);
    d[2].merge_from(&peer).unwrap();
    let field = d[2].items[&item].field_by_id(password).unwrap();
    assert!(field.kind == FieldKind::Password && field.value.expose_secret() == "y");
    assert!(!values(&d[2], item, password).contains(&"x".to_owned()));

    let results = six(&d);
    let kept: Vec<bool> = results
        .iter()
        .map(|v| values(v, item, password).contains(&"x".to_owned()))
        .collect();
    assert!(kept == ORDERS.map(|order| order[2] == 2));
    let values = recorded(&Observer::default(), &d, &results);
    assert!(values.iter().all(|v| *v == values[0]));
}

/// FINDING of the final review of package 4 (W4, law 15; the whole-item rule of 03 §5,
/// frozen; the seed fails on 576820d too). A live copy between two deletions: D2 trashes
/// the item at 10,001 and strips it at 10,009 (`deleted_at` 10,001, stamp 10,009); D0 sets
/// the password at 10,002; D1 trashes at 10,006. D0's live copy beats D2's shell
/// (10,001 < 10,002) and loses to D1's tombstone (10,006 >= 10,002). Where D0 and D2 meet
/// first, the merge is neither input and is restamped to 10,010, past D1's `deleted_at`, so
/// the item lives (orders 0-2-1 and 2-0-1); in the four other orders it stays deleted. The
/// same at format 4 rules (the devices upgrade after the walk) and at 5.
#[test]
fn a_live_copy_between_two_deletions_lets_the_merge_order_decide_whether_it_lives() {
    let (item, password) = (Uuid::from_u128(1), Uuid::from_u128(16));
    for upgraded_first in [false, true] {
        let mut d = Fleet::new(3, 0).devices;
        for v in d.iter_mut().filter(|_| upgraded_first) {
            v.upgrade_format(&pw(), 10_000).unwrap();
        }
        d[2].delete(item, 10_001).unwrap();
        d[2].delete_permanently(item, 10_009).unwrap();
        d[0].set_field(item, password, secret("x"), 10_002).unwrap();
        d[1].delete(item, 10_006).unwrap();
        for v in d.iter_mut().filter(|_| !upgraded_first) {
            v.upgrade_format(&pw(), 11_000).unwrap();
        }
        let mut first = copy(&d[0]);
        first.merge_from(&d[2]).unwrap();
        let met = &first.items[&item];
        assert!(!met.is_deleted() && met.modified_at == 10_010);
        let live: Vec<bool> = six(&d)
            .iter()
            .map(|v| !v.items[&item].is_deleted())
            .collect();
        assert!(live == [false, true, false, false, true, false]);
        assert!(live == ORDERS.map(|o| o[0] + o[1] == 2 && o[2] == 1));
        assert!(whole_item_order(&d, &item));
    }
}

/// FINDING of the final review of package 4 (W4, law 7; the whole-item rule of 03 §5 with
/// the purge, which has no production caller; the seed fails on 576820d too). D0 trashes
/// the item at 10,003, saves file F, and purges the tombstone. D1, which never saw the
/// deletion, deletes the record of `b` at 10,002. D0 takes D1 in (the live item comes back
/// without the record, the purge forgot the tombstone), then F: F's tombstone
/// (`deleted_at` 10,003 >= 10,002) wins whole and the item is back in the trash WITH the
/// deleted record. With D1's deletion after the tombstone (10,004) the live copy wins and
/// the record stays deleted.
#[test]
fn a_purged_tombstone_comes_back_whole_from_an_earlier_file_with_a_deleted_record() {
    let (item, password) = (Uuid::from_u128(1), Uuid::from_u128(16));
    for (deleted_at, back) in [(10_002, true), (10_004, false)] {
        let mut d = Fleet::new(2, 0).devices;
        for v in &mut d {
            v.upgrade_format(&pw(), 10_000).unwrap();
        }
        d[0].set_field(item, password, secret("x"), 10_001).unwrap();
        let peer = copy(&d[0]);
        d[1].merge_from(&peer).unwrap();
        let record = history(&d[1], item, password);
        let record = record.into_iter().find(|h| h.0 == "b").unwrap().2;
        let held = |v: &UnlockedVault| {
            let of = |h: &HistoryEntry| h.rev.as_ref() == Some(&record);
            v.items.get(&item).is_some_and(|i| i.history.iter().any(of))
        };
        d[0].delete(item, 10_003).unwrap();
        let file = reopen(&d[0]);
        d[0].purge_tombstones_older_than(10_004);
        assert!(!d[0].items.contains_key(&item));
        d[1].remove_history_entry_by_rev(item, &record, deleted_at)
            .unwrap();
        assert!(held(&file) && !held(&d[1]));
        let peer = copy(&d[1]);
        d[0].merge_from(&peer).unwrap();
        assert!(!held(&d[0]) && !d[0].items[&item].is_deleted());
        d[0].merge_from(&file).unwrap();
        assert!(held(&d[0]) == back && d[0].items[&item].is_deleted() == back);
        assert!(sound(&d[0]));
    }
}
