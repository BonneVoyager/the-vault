//! Property tests of the merge laws (03-sync.md §5, 02 guarantee 9): commutativity,
//! idempotence, convergence, monotone stamps and delete/resurrect, over random edit scripts
//! on two or three "devices" with skewed, sometimes backwards-running clocks.
//!
//! Ids are deterministic (derived from small slots) so a shrunk case is reproducible.
//!
//! **These are the laws of the format 4 merge**, with its stated residuals, and every
//! device here holds a vault below format 5 ([`v4_vault`], the version 1 and 3 fixtures):
//! `create` makes version 5 vaults since 2026-12-19, but two copies below 5 still merge by
//! the format 4 rules, frozen, and this file is what keeps them under random scripts. The
//! format 5 merge has its own laws, in-crate (`laws5_tests`, `history_laws5_tests`,
//! `upgrade_laws5_tests`). Two laws that are not about items run at 5 as well: the
//! two-merge law (law 6, 02 guarantee 6) and the header and key convergence (law 7).
//!
//! Set `VAULT_PROPTEST_CASES` (a u32) to override the cases per law for a deeper pass, e.g.
//! `VAULT_PROPTEST_CASES=500 cargo test -p vault-core --test merge_props`. Unset or
//! unparsable values fall back to the default of 24.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use common::*;
use proptest::prelude::*;
use proptest::test_runner::FileFailurePersistence;
use vault_core::vault::merge::item_eq;
use vault_core::vault::{FIELD_TOMBSTONE_CAP, HISTORY_CAP, MergeReport};
use vault_core::{
    ExposeSecret, Field, FieldKind, Item, ItemIcon, LockedVault, SecretVec, TamperKind,
    UnlockedVault, Uuid, VaultError,
};

// ---------------------------------------------------------------------------------------
// Scripts
// ---------------------------------------------------------------------------------------

/// The item and field selectors of a wide-script op (`wide_steps`).
type At = (u8, u8);

#[derive(Debug, Clone)]
enum Op {
    Insert { slot: u8 },
    Title { item: u8, t: u8 },
    Favorite { item: u8, v: bool },
    Tags { item: u8, tags: Vec<u8> },
    Icon { item: u8, icon: Option<u8> },
    SetField { item: u8, field: u8, v: u8 },
    AddField { item: u8, slot: u8, v: u8 },
    RemoveField { item: u8, field: u8 },
    Delete { item: u8 },
    Merge { from: u8 },
    // The next three occur in history scripts only (`history_steps`, `wide_steps`).
    // Change the item's password: through `set_field`, which leaves a history entry, or
    // (`quiet`) through `update`, which leaves none.
    SetSecret { item: u8, v: u8, quiet: bool },
    // `remove_history_entry` of one of the item's entries.
    RemoveHistory { item: u8, entry: u8 },
    // `clear_history`.
    ClearHistory { item: u8 },
    // The rest occur in wide history scripts only (`wide_steps`); `at` picks an item and
    // any field of it. Write a value: through `set_field`, or (`quiet`) through `update`.
    Secret { at: At, v: u8, quiet: bool },
    // Rename the field through `update`.
    Rename { at: At, n: u8 },
    // Move the field to a section, or out of one, through `update`.
    Section { at: At, s: Option<u8> },
    // Change the field's kind (password, pin or text) through `update`, with or without
    // a new value in the same save.
    Kind { at: At, kind: u8, v: Option<u8> },
    // `recover` an item from the trash.
    Recover { item: u8 },
    // Change title, favorite, tags and icon in one `update`.
    Attributes { item: u8, n: u8 },
}

#[derive(Debug, Clone)]
struct Step {
    dev: u8,
    dt: i16,
    op: Op,
}

fn op_strategy(allow_merge: bool) -> impl Strategy<Value = Op> {
    let edits = prop_oneof![
        2 => (0u8..3).prop_map(|slot| Op::Insert { slot }),
        2 => (any::<u8>(), 0u8..4).prop_map(|(item, t)| Op::Title { item, t }),
        2 => (any::<u8>(), any::<bool>()).prop_map(|(item, v)| Op::Favorite { item, v }),
        2 => (any::<u8>(), prop::collection::vec(0u8..4, 0..4))
            .prop_map(|(item, tags)| Op::Tags { item, tags }),
        2 => (any::<u8>(), prop::option::of(0u8..3))
            .prop_map(|(item, icon)| Op::Icon { item, icon }),
        4 => (any::<u8>(), any::<u8>(), 0u8..4)
            .prop_map(|(item, field, v)| Op::SetField { item, field, v }),
        3 => (any::<u8>(), 0u8..3, 0u8..4)
            .prop_map(|(item, slot, v)| Op::AddField { item, slot, v }),
        3 => (any::<u8>(), any::<u8>())
            .prop_map(|(item, field)| Op::RemoveField { item, field }),
        2 => any::<u8>().prop_map(|item| Op::Delete { item }),
    ];
    if allow_merge {
        prop_oneof![8 => edits, 2 => any::<u8>().prop_map(|from| Op::Merge { from })].boxed()
    } else {
        edits.boxed()
    }
}

fn steps_strategy(n: u8, allow_merge: bool) -> impl Strategy<Value = Vec<Step>> {
    prop::collection::vec(
        (0..n, -30i16..120, op_strategy(allow_merge)).prop_map(|(dev, dt, op)| Step {
            dev,
            dt,
            op,
        }),
        0..=30,
    )
}

/// A script that is mostly password changes and history deletions on the first three items
/// (security scan 2026-12-05 finding 46), for `n` devices. Separate from [`op_strategy`] so
/// the seeds pinned in `merge_props.proptest-regressions` keep their meaning. `quiet` allows
/// password changes through `update`, which leave no history entry.
fn history_steps(n: u8, allow_merge: bool, quiet: bool) -> impl Strategy<Value = Vec<Step>> {
    let quiet = prop::bool::weighted(if quiet { 0.25 } else { 0.0 });
    let op = prop_oneof![
        6 => (0u8..3, 0u8..4, quiet).prop_map(|(item, v, quiet)| Op::SetSecret { item, v, quiet }),
        4 => (0u8..3, any::<u8>()).prop_map(|(item, entry)| Op::RemoveHistory { item, entry }),
        1 => (0u8..3).prop_map(|item| Op::ClearHistory { item }),
        1 => (0u8..3, 0u8..4).prop_map(|(item, t)| Op::Title { item, t }),
        1 => (0u8..3, any::<u8>()).prop_map(|(item, field)| Op::RemoveField { item, field }),
        1 => (0u8..3).prop_map(|item| Op::Delete { item }),
        if allow_merge { 3 } else { 0 } => any::<u8>().prop_map(|from| Op::Merge { from }),
    ];
    prop::collection::vec(
        (0..n, -30i16..120, op).prop_map(|(dev, dt, op)| Step { dev, dt, op }),
        0..=40,
    )
}

/// The widest history script (security review 2026-12-05): on two items that each hold two
/// passwords, a PIN and a text field, any field is written through `set_field` or through
/// `update`, renamed, moved between sections or changed in kind (with or without a new
/// value in the same save); history entries are deleted; title, favorite, tags and icon
/// change, one at a time and all four in one save (the stamps B2 of the ancestor rule
/// reads; the latter is what lets a script reach its residual); items are deleted and
/// recovered;
/// devices merge. Never removes a field: see the exemptions of
/// `no_current_secret_value_is_lost`.
fn wide_steps(n: u8) -> impl Strategy<Value = Vec<Step>> {
    let (item, at) = (0u8..2, (0u8..2, 0u8..4));
    let op = prop_oneof![
        6 => (at.clone(), 0u8..6, prop::bool::weighted(0.2))
            .prop_map(|(at, v, quiet)| Op::Secret { at, v, quiet }),
        2 => (at.clone(), 0u8..3).prop_map(|(at, n)| Op::Rename { at, n }),
        1 => (at.clone(), prop::option::of(0u8..2)).prop_map(|(at, s)| Op::Section { at, s }),
        2 => (at, 0u8..3, prop::option::of(0u8..6))
            .prop_map(|(at, kind, v)| Op::Kind { at, kind, v }),
        4 => (item.clone(), any::<u8>()).prop_map(|(item, entry)| Op::RemoveHistory { item, entry }),
        1 => item.clone().prop_map(|item| Op::ClearHistory { item }),
        1 => (item.clone(), 0u8..4).prop_map(|(item, t)| Op::Title { item, t }),
        1 => (item.clone(), any::<bool>()).prop_map(|(item, v)| Op::Favorite { item, v }),
        1 => (item.clone(), prop::collection::vec(0u8..4, 0..3))
            .prop_map(|(item, tags)| Op::Tags { item, tags }),
        1 => (item.clone(), prop::option::of(0u8..3))
            .prop_map(|(item, icon)| Op::Icon { item, icon }),
        2 => (item.clone(), 0u8..4).prop_map(|(item, n)| Op::Attributes { item, n }),
        1 => item.clone().prop_map(|item| Op::Delete { item }),
        1 => item.prop_map(|item| Op::Recover { item }),
        3 => any::<u8>().prop_map(|from| Op::Merge { from }),
    ];
    prop::collection::vec(
        (0..n, -30i16..120, op).prop_map(|(dev, dt, op)| Step { dev, dt, op }),
        0..=40,
    )
}

/// `n` devices for [`wide_steps`], each holding the same two items: two passwords, a PIN
/// and a text field, every field stamped with the item's insert stamp (so any later write
/// of a field is stamped above the item's attribute stamps).
fn wide_devs(n: usize) -> Vec<UnlockedVault> {
    let mut first = v4_vault();
    first.set_device_id(dev_id(0));
    for i in 0..2u128 {
        let mut item = Item::new(format!("Wide {i}"), Uuid::nil(), 1_000);
        item.id = Uuid::from_u128(0xE000 + i);
        let kinds = [
            ("password", FieldKind::Password),
            ("password 2", FieldKind::Password),
            ("pin", FieldKind::Pin),
            ("username", FieldKind::Text),
        ];
        for (j, (name, kind)) in kinds.into_iter().enumerate() {
            let mut f = Field::new(name, kind, secret(format!("base-{i}-{j}")), 1_000);
            f.id = Uuid::from_u128(((i + 1) << 32) | 0x100 | j as u128);
            item.fields.push(f);
        }
        first.insert(item, 1_000);
    }
    let mut devs = vec![];
    for d in 1..n {
        let mut v = unlock(&first.serialize()).unwrap();
        v.set_device_id(dev_id(d));
        devs.push(v);
    }
    devs.insert(0, first);
    devs
}

fn keeps_history(kind: FieldKind) -> bool {
    matches!(kind, FieldKind::Password | FieldKind::Pin)
}

/// What `no_current_secret_value_is_lost` needs to know about a run: which values the
/// password and PIN fields held, and which of the law's exemptions apply to them.
#[derive(Default)]
struct Secrets {
    /// `(item, field, value)` a password or PIN field held as its current value on some
    /// device, with the field stamps it carried while holding it.
    held: BTreeMap<(Uuid, Uuid, String), BTreeSet<u64>>,
    /// Every history entry any device ever held: `(item, field_id, value, replaced_at)`.
    seen: BTreeSet<(Uuid, Option<Uuid>, String, u64)>,
    /// `(item, field_id, value)` that a merge with a tombstone on either side took away: a
    /// current value or a history entry one input held and the result holds nowhere (03
    /// §5: with a tombstone one whole side is taken).
    taken: BTreeSet<(Uuid, Option<Uuid>, String)>,
    /// `(item, field, value)` that met, in some merge of two live copies, the conditions
    /// of B2 of the ancestor rule: the other side held another value, the side holding it
    /// showed no trace of a write of the field (no entry of the field, none without
    /// `field_id` at the field's stamp, no marker at that stamp or between its oldest
    /// field's stamp and it), both carried `created_at`, and the field's stamp was not
    /// above any of the eight attribute stamps of the two inputs.
    below: BTreeSet<(Uuid, Uuid, String)>,
    /// History stamps a user removed (`remove_history_entry`, `clear_history`), per item.
    removed: BTreeSet<(Uuid, u64)>,
    /// `(item, field, stamp)` with the values the field held on the devices that removed
    /// that history stamp, at the time they did.
    removed_while: BTreeMap<(Uuid, Uuid, u64), BTreeSet<String>>,
    /// `(item, field, value)` that met, in some merge of two live copies, the condition of
    /// B3 of the ancestor rule: the other side held another value and carried both a
    /// marker for this copy's field stamp and one in the window after it.
    marked: BTreeSet<(Uuid, Uuid, String)>,
    /// `(item, field, value)` that a device overwrote without a history entry, that the
    /// field held on some device while its kind kept none, or whose write left a record
    /// another device already held.
    unrecorded: BTreeSet<(Uuid, Uuid, String)>,
    /// The device that wrote `(item, field)` at a stamp, to find two devices writing one
    /// field (or the title) at the same stamp: see [`Secrets::run`].
    writes: BTreeMap<(Uuid, Uuid, u64), usize>,
    tied: BTreeSet<(Uuid, Uuid)>,
    /// Items whose history reached the cap on some device.
    capped: BTreeSet<Uuid>,
}

impl Secrets {
    /// Record device `dev` after a step. `local` is the step's op and the device's items
    /// before it, for a step that was not a merge.
    fn observe(&mut self, dev: usize, local: Option<(&Op, &[Item])>, after: &UnlockedVault) {
        // A write whose record (the replaced value, the new field stamp, the field) is an
        // entry some device held before this step: see exemption 4 of the law.
        for b in local.map_or(&[][..], |(_, before)| before) {
            let Some(a) = after.get(b.id) else { continue };
            for (bf, af) in b
                .fields
                .iter()
                .filter_map(|bf| Some((bf, a.field_by_id(bf.id)?)))
            {
                let record = (
                    b.id,
                    Some(bf.id),
                    bf.value.expose_secret().clone(),
                    af.modified_at,
                );
                if af.modified_at != bf.modified_at && self.seen.contains(&record) {
                    self.unrecorded
                        .insert((b.id, bf.id, af.value.expose_secret().clone()));
                }
            }
        }
        for item in after.items_including_deleted() {
            if item.history.len() >= HISTORY_CAP {
                self.capped.insert(item.id);
            }
            for h in &item.history {
                let value = h.value.expose_secret().clone();
                self.seen
                    .insert((item.id, h.field_id, value, h.replaced_at));
            }
            for f in &item.fields {
                let key = (item.id, f.id, f.value.expose_secret().clone());
                if keeps_history(f.kind) {
                    self.held.entry(key).or_default().insert(f.modified_at);
                } else {
                    self.unrecorded.insert(key);
                }
            }
        }
        let Some((op, before)) = local else { return };
        for b in before {
            let Some(a) = after.get(b.id) else { continue };
            // Title, favorite, tags and icon: ids 0 to 3 stand for them among the field
            // ids.
            let attrs = |i: &Item| {
                [
                    i.title_modified_at,
                    i.favorite_modified_at,
                    i.tags_modified_at,
                    i.icon_modified_at,
                ]
            };
            for (k, (was, now)) in attrs(b).into_iter().zip(attrs(a)).enumerate() {
                let attr = Uuid::from_u128(k as u128);
                if let Some(at) = now.filter(|_| was != now)
                    && self
                        .writes
                        .insert((b.id, attr, at), dev)
                        .is_some_and(|other| other != dev)
                {
                    self.tied.insert((b.id, attr));
                }
            }
            if matches!(op, Op::RemoveHistory { .. } | Op::ClearHistory { .. }) {
                for h in &b.history {
                    if !a.history.iter().any(|x| x.replaced_at == h.replaced_at) {
                        self.removed.insert((b.id, h.replaced_at));
                        for f in &b.fields {
                            self.removed_while
                                .entry((b.id, f.id, h.replaced_at))
                                .or_default()
                                .insert(f.value.expose_secret().clone());
                        }
                    }
                }
            }
            for bf in &b.fields {
                let Some(af) = a.field_by_id(bf.id) else {
                    continue;
                };
                if af.modified_at != bf.modified_at
                    && self
                        .writes
                        .insert((b.id, bf.id, af.modified_at), dev)
                        .is_some_and(|other| other != dev)
                {
                    self.tied.insert((b.id, bf.id));
                }
                let old = bf.value.expose_secret();
                let recorded = a.history.iter().any(|h| {
                    h.field_id == Some(bf.id)
                        && h.replaced_at == af.modified_at
                        && h.value.expose_secret() == old
                });
                if old != af.value.expose_secret() && !recorded {
                    self.unrecorded.insert((b.id, bf.id, old.clone()));
                }
            }
        }
    }

    /// Record what one merge did to device `dst`: `before` are its items before the merge,
    /// `src` the vault merged in, `after` the device afterwards.
    fn observe_merge(&mut self, before: &[Item], src: &UnlockedVault, after: &UnlockedVault) {
        let attributes = |i: &Item| {
            [
                i.title_modified_at,
                i.favorite_modified_at,
                i.tags_modified_at,
                i.icon_modified_at,
            ]
        };
        for b in before {
            let (Some(s), Some(a)) = (src.get(b.id), after.get(b.id)) else {
                continue;
            };
            if b.is_deleted() || s.is_deleted() {
                for side in [b, s] {
                    for f in side.fields.iter().filter(|f| keeps_history(f.kind)) {
                        let value = f.value.expose_secret();
                        if !holds(a, f.id, value) {
                            self.taken.insert((b.id, Some(f.id), value.clone()));
                        }
                    }
                    for h in &side.history {
                        let value = h.value.expose_secret();
                        let kept = match h.field_id {
                            Some(field) => holds(a, field, value),
                            None => a.history.iter().any(|x| x.value.expose_secret() == value),
                        };
                        if !kept {
                            self.taken.insert((b.id, h.field_id, value.clone()));
                        }
                    }
                }
                continue;
            }
            for (dropped, kept) in [(b, s), (s, b)] {
                let oldest = dropped.fields.iter().map(|f| f.modified_at).min();
                for f in dropped.fields.iter().filter(|f| keeps_history(f.kind)) {
                    let other = kept.field_by_id(f.id);
                    let d = f.modified_at;
                    if other.is_some_and(|k| {
                        k.value.expose_secret() != f.value.expose_secret()
                            && kept.removed_history.contains(&d)
                            && kept
                                .removed_history
                                .iter()
                                .any(|r| d < *r && *r <= k.modified_at)
                    }) {
                        self.marked
                            .insert((b.id, f.id, f.value.expose_secret().clone()));
                    }
                    let traceless = !dropped
                        .history
                        .iter()
                        .any(|h| h.field_id.map_or(h.replaced_at == d, |of| of == f.id))
                        && !dropped
                            .removed_history
                            .iter()
                            .any(|r| *r == d || (oldest.unwrap_or(0) < *r && *r <= d));
                    if other.is_some_and(|k| k.value.expose_secret() != f.value.expose_secret())
                        && traceless
                        && [dropped, kept].into_iter().all(|i| {
                            i.created_at.is_some()
                                && attributes(i)
                                    .into_iter()
                                    .all(|at| at.is_some_and(|at| f.modified_at <= at))
                        })
                    {
                        self.below
                            .insert((b.id, f.id, f.value.expose_secret().clone()));
                    }
                }
            }
        }
    }

    /// Run `steps` on `sim` (law 4 is checked per step when `sim.check` is set), then laws
    /// 2, 1 and 3 ([`pairwise_laws`], N rounds in the generated orders, all devices equal,
    /// nothing left to do), recording every state a device passes through on the way,
    /// those inside the rounds included: an entry can be recorded by one merge of a round
    /// and removed by the next.
    ///
    /// **Same-stamp ties.** When two devices wrote one field, or one attribute, at the same
    /// stamp, the strict laws do not hold: such a tie is broken by the owning items'
    /// `device_id` (03 §5), and a merged item takes the item winner's `device_id`, so a
    /// second merge of the same peer can find the two ids equal, fall through to the
    /// canonical bytes and pick the other copy. It changes the record again (pre-existing,
    /// found 2026-12-06; owner decision the same day: deferred, the tie-break stays as the
    /// spec states it; pinned in `history_ancestor.rs`
    /// `pre_existing_same_stamp_tie_lets_a_second_merge_of_the_same_peer_change_the_field`).
    /// Ties are systematic, not same-millisecond luck: two devices whose clocks are behind
    /// a field's stamp both write it at `stamp + 1`. For a script with such a tie the law
    /// asserted instead is the one that does hold (measured by the security reviewer over
    /// 7 776 tie configurations of two and three devices): after 2N rounds every device is
    /// equal and a further round changes nothing.
    fn run(
        &mut self,
        sim: &mut Sim,
        steps: &[Step],
        keys: &[Vec<u32>],
    ) -> Result<(), TestCaseError> {
        for (d, v) in sim.devs.iter().enumerate() {
            self.observe(d, None, v);
        }
        let n = sim.devs.len();
        for step in steps {
            let d = usize::from(step.dev);
            let before: Vec<Item> = sim.devs[d].items_including_deleted().cloned().collect();
            sim.apply(step)?;
            if let Op::Merge { from } = &step.op {
                let src = merge_source(d, *from, n);
                self.observe_merge(&before, &sim.devs[src], &sim.devs[d]);
                self.observe(d, None, &sim.devs[d]);
            } else {
                self.observe(d, Some((&step.op, &before[..])), &sim.devs[d]);
            }
        }
        let tied = !self.tied.is_empty();
        if !tied {
            pairwise_laws(&sim.devs)?;
        }
        for k in keys
            .iter()
            .take(n)
            .cycle()
            .take(if tied { 2 * n } else { n })
        {
            for (i, j) in ordered(n, k) {
                let before: Vec<Item> = sim.devs[i].items_including_deleted().cloned().collect();
                let (dst, src) = two(&mut sim.devs, i, j);
                dst.merge_from(src).unwrap();
                self.observe_merge(&before, &sim.devs[j], &sim.devs[i]);
                self.observe(i, None, &sim.devs[i]);
            }
        }
        all_same(&sim.devs)?;
        for (i, j) in pairs(n) {
            let (dst, src) = two(&mut sim.devs, i, j);
            prop_assert!(!dst.merge_from(src).unwrap().changed());
        }
        Ok(())
    }

    /// The law, on a device after convergence.
    fn check(&self, v: &UnlockedVault) -> Result<(), TestCaseError> {
        for (key @ (item, field, value), stamps) in &self.held {
            let it = v.get(*item).expect("an item never leaves the vault");
            let removed = |at: &u64| self.removed.contains(&(*item, *at));
            let exempt = self.capped.contains(item)
                || self.taken.contains(&(*item, Some(*field), value.clone()))
                || self.taken.contains(&(*item, None, value.clone()))
                || self.tied.contains(&(*item, *field))
                || self.unrecorded.contains(key)
                || self.seen.iter().any(|(i, of, val, at)| {
                    i == item && of.is_none_or(|of| of == *field) && val == value && removed(at)
                })
                || self.below.contains(key)
                || (self.marked.contains(key)
                    && stamps.iter().any(|at| {
                        self.removed_while
                            .get(&(*item, *field, *at))
                            .is_some_and(|held| held.iter().any(|other| other != value))
                    }));
            if exempt {
                continue;
            }
            prop_assert!(
                holds(it, *field, value),
                "{:?} was the current value of field {} of item {} (at {:?}) and is gone; \
                 history {:?}, removed {:?}",
                value,
                field,
                item,
                stamps,
                history_entries(v),
                it.removed_history
            );
        }
        Ok(())
    }
}

/// Whether `item` still holds `value` for `field`: as the field's current value, or in a
/// history entry of that field or one without `field_id` (which may be that field's).
fn holds(item: &Item, field: Uuid, value: &str) -> bool {
    item.field_by_id(field)
        .is_some_and(|f| f.value.expose_secret() == value)
        || item
            .history
            .iter()
            .any(|h| h.field_id.is_none_or(|of| of == field) && h.value.expose_secret() == value)
}

/// The body of `no_current_secret_value_is_lost`: run a wide script on `n` devices with the
/// laws checked on the way, then the value law on every device. Returns what was recorded.
fn wide_law(
    n: usize,
    steps: &[Step],
    skews: &[u64],
    keys: &[Vec<u32>],
) -> Result<Secrets, TestCaseError> {
    let mut sim = Sim::with_devs(wide_devs(n), skews, false);
    sim.check = true;
    let mut log = Secrets::default();
    log.run(&mut sim, steps, keys)?;
    for v in &sim.devs {
        log.check(v)?;
    }
    Ok(log)
}

/// Laws 2 and 1 on copies of the first two devices: a second merge of the same peer
/// changes nothing; one exchange makes the two equal up to `modified_at` (|delta| <= 1),
/// a second one fully equal.
fn pairwise_laws(devs: &[UnlockedVault]) -> Result<(), TestCaseError> {
    let (mut a, mut b) = (dup(&devs[0]), dup(&devs[1]));
    a.merge_from(&devs[1]).unwrap();
    let after_first = snaps(&a);
    prop_assert!(!a.merge_from(&devs[1]).unwrap().changed());
    prop_assert_eq!(snaps(&a), after_first);
    b.merge_from(&devs[0]).unwrap();
    same_but_bump(&a, &b)?;
    let a_snap = dup(&a);
    a.merge_from(&b).unwrap();
    b.merge_from(&a_snap).unwrap();
    same(&a, &b)
}

/// Every history entry of every item, as `(item, value, replaced_at)`.
fn history_entries(v: &UnlockedVault) -> Vec<(Uuid, String, u64)> {
    v.items_including_deleted()
        .flat_map(|i| {
            i.history
                .iter()
                .map(|h| (i.id, h.value.expose_secret().clone(), h.replaced_at))
        })
        .collect()
}

/// Device count, skews, and a script (merges optional).
fn scenario(allow_merge: bool) -> impl Strategy<Value = (u8, Vec<u64>, Vec<Step>)> {
    prop_oneof![Just(2u8), Just(3u8)].prop_flat_map(move |n| {
        (
            Just(n),
            prop::collection::vec(0u64..2_000, 3),
            steps_strategy(n, allow_merge),
        )
    })
}

// ---------------------------------------------------------------------------------------
// Snapshots (secrets exposed: test-only)
// ---------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
struct Content {
    id: Uuid,
    title: String,
    deleted_at: Option<u64>,
    device_id: Uuid,
    favorite: bool,
    tags: Vec<String>,
    icon: Option<(String, String, Option<String>)>,
    stamps: [Option<u64>; 4],
    fields: Vec<(Uuid, String, String, String, u64, Option<String>)>,
    history: Vec<(String, u64)>,
    removed_history: Vec<u64>,
    removed_fields: Vec<(Uuid, u64)>,
}

#[derive(Debug, Clone, PartialEq)]
struct Snap {
    content: Content,
    modified_at: u64,
    created_at: Option<u64>,
}

fn snap(i: &Item) -> Snap {
    Snap {
        content: Content {
            id: i.id,
            title: i.title.clone(),
            deleted_at: i.deleted_at,
            device_id: i.device_id,
            favorite: i.favorite,
            tags: i.tags.clone(),
            icon: i
                .icon
                .as_ref()
                .map(|x| (x.kind.clone(), x.value.clone(), x.color.clone())),
            stamps: [
                i.title_modified_at,
                i.favorite_modified_at,
                i.tags_modified_at,
                i.icon_modified_at,
            ],
            fields: i
                .fields
                .iter()
                .map(|f| {
                    (
                        f.id,
                        f.name.clone(),
                        f.kind_str().to_owned(),
                        f.value.expose_secret().clone(),
                        f.modified_at,
                        f.section.clone(),
                    )
                })
                .collect(),
            history: i
                .history
                .iter()
                .map(|h| (h.value.expose_secret().clone(), h.replaced_at))
                .collect(),
            removed_history: i.removed_history.clone(),
            removed_fields: i
                .removed_fields
                .iter()
                .map(|t| (t.id, t.removed_at))
                .collect(),
        },
        modified_at: i.modified_at,
        created_at: i.created_at,
    }
}

fn snaps(v: &UnlockedVault) -> Vec<Snap> {
    v.items_including_deleted().map(snap).collect()
}

/// Only the parts of two snapshots that differ, for readable failures.
fn diff(x: &Snap, y: &Snap) -> String {
    let (a, b) = (&x.content, &y.content);
    let mut out = format!("item {}\n", a.id);
    macro_rules! d {
        ($($f:ident),*) => {$(
            if a.$f != b.$f {
                out += &format!("  {}: {:?}  vs  {:?}\n", stringify!($f), a.$f, b.$f);
            }
        )*};
    }
    d!(
        title,
        deleted_at,
        device_id,
        favorite,
        tags,
        icon,
        stamps,
        history,
        removed_history,
        removed_fields
    );
    if a.fields != b.fields {
        out += &format!(
            "  fields:\n    {:?}\n    {:?}\n",
            a.fields
                .iter()
                .map(|f| (f.0.as_u128() & 0xFF, &f.3, f.4))
                .collect::<Vec<_>>(),
            b.fields
                .iter()
                .map(|f| (f.0.as_u128() & 0xFF, &f.3, f.4))
                .collect::<Vec<_>>()
        );
    }
    if x.modified_at != y.modified_at {
        out += &format!("  modified_at: {} vs {}\n", x.modified_at, y.modified_at);
    }
    if x.created_at != y.created_at {
        out += &format!("  created_at: {:?} vs {:?}\n", x.created_at, y.created_at);
    }
    out
}

/// Item-wise equality of two vaults (items, fields, stamps, tombstones, removed_fields).
fn same(a: &UnlockedVault, b: &UnlockedVault) -> Result<(), TestCaseError> {
    let (sa, sb) = (snaps(a), snaps(b));
    prop_assert_eq!(sa.len(), sb.len());
    for (x, y) in sa.iter().zip(&sb) {
        prop_assert!(x == y, "items differ:\n{}", diff(x, y));
    }
    for (x, y) in a.items_including_deleted().zip(b.items_including_deleted()) {
        prop_assert!(
            item_eq(x, y),
            "item_eq disagrees with snapshots for {}",
            x.id
        );
    }
    Ok(())
}

/// Equality ignoring `modified_at`, which may differ by at most 1 per item after one
/// exchange: a true merge (result equal to neither input record) restamps `max + 1` on both
/// sides, but a tie (the result equals one input record) restamps only on the side that
/// adopted it (03 §5, symmetric since 2026-11-26).
fn same_but_bump(a: &UnlockedVault, b: &UnlockedVault) -> Result<(), TestCaseError> {
    let (sa, sb) = (snaps(a), snaps(b));
    prop_assert_eq!(sa.len(), sb.len());
    for (x, y) in sa.iter().zip(&sb) {
        let mut y2 = y.clone();
        y2.modified_at = x.modified_at;
        prop_assert!(x == &y2, "items differ:\n{}", diff(x, y));
        prop_assert!(
            x.modified_at.abs_diff(y.modified_at) <= 1,
            "modified_at differs by more than 1:\n{}",
            diff(x, y)
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------
// Simulation
// ---------------------------------------------------------------------------------------

#[derive(Clone)]
struct ItemStamps {
    live: bool,
    modified_at: u64,
    attrs: [u64; 4],
    fields: BTreeMap<Uuid, u64>,
}

fn stamps_of(v: &UnlockedVault) -> BTreeMap<Uuid, ItemStamps> {
    v.items_including_deleted()
        .map(|i| {
            (
                i.id,
                ItemStamps {
                    live: !i.is_deleted(),
                    modified_at: i.modified_at,
                    attrs: [
                        i.title_stamp(),
                        i.favorite_stamp(),
                        i.tags_stamp(),
                        i.icon_stamp(),
                    ],
                    fields: i.fields.iter().map(|f| (f.id, f.modified_at)).collect(),
                },
            )
        })
        .collect()
}

fn check_monotone(
    before: &BTreeMap<Uuid, ItemStamps>,
    after: &BTreeMap<Uuid, ItemStamps>,
) -> Result<(), TestCaseError> {
    for (id, b) in before {
        let a = after.get(id);
        prop_assert!(a.is_some(), "item {id} vanished");
        let a = a.unwrap();
        prop_assert!(
            a.modified_at >= b.modified_at,
            "modified_at decreased on {id}: {} -> {}",
            b.modified_at,
            a.modified_at
        );
        // A tombstone win replaces the item wholesale (03 §5), so finer stamps are only
        // compared while the item is live both before and after.
        if !(a.live && b.live) {
            continue;
        }
        for k in 0..4 {
            prop_assert!(
                a.attrs[k] >= b.attrs[k],
                "attribute stamp {k} decreased on {id}: {:?} -> {:?}",
                b.attrs,
                a.attrs
            );
        }
        for (fid, t) in &b.fields {
            if let Some(t2) = a.fields.get(fid) {
                prop_assert!(t2 >= t, "field stamp decreased");
            }
        }
    }
    Ok(())
}

fn base_item(i: u64) -> Item {
    let mut item = sample_item(i, 1_000);
    item.id = Uuid::from_u128(0xB000 + u128::from(i));
    for (j, f) in item.fields.iter_mut().enumerate() {
        f.id = Uuid::from_u128((u128::from(i + 1) << 32) | j as u128);
    }
    item.history.clear();
    item
}

fn dev_id(d: usize) -> Uuid {
    Uuid::from_u128(0xD000 + d as u128)
}

/// Header stamp of a stamped device in `Sim::new_from_fixture`: past every clock the
/// scripts use, distinct per device, and far above the first-save stamp 1.
fn genuine_stamp(d: usize) -> u64 {
    1_000_000 + d as u64
}

fn base_kek() -> SecretVec<u8> {
    SecretVec::new(vec![0x5A; 32])
}

/// The unstamped fixture with an `enclave` slot (KEK [`base_kek`]) spliced into its header,
/// and that slot's id. A pre-v1.1 file with Touch ID enrolled had this shape; it is unstamped,
/// so the splice is tolerated (no digest). Every device and snapshot of the legacy fleets is
/// opened through this slot with `unlock_with_kek`, which runs no Argon2: the password unlock
/// costs about 5 ms per device, which dominated the 4000-case run. Built once; the wrapped
/// key comes from the API (`add_enclave_slot` on the unlocked fixture).
fn legacy_base() -> &'static (Vec<u8>, Uuid) {
    static BASE: OnceLock<(Vec<u8>, Uuid)> = OnceLock::new();
    BASE.get_or_init(|| {
        let mut v = unstamped_vault();
        let id = v.add_enclave_slot(&base_kek(), 1);
        let slot = v
            .header()
            .slots
            .iter()
            .find(|s| s.id() == id)
            .expect("the slot just added")
            .clone();
        let bytes = rewrite(unstamped_bytes(), |f| f.header.slots.push(slot));
        (bytes, id)
    })
}

/// Open a file of the legacy fleet through the base enclave slot (no KDF). Every header in
/// such a fleet carries that slot: devices start from `legacy_base` and only add slots.
fn open_legacy(bytes: &[u8]) -> UnlockedVault {
    LockedVault::parse(bytes)
        .unwrap()
        .unlock_with_kek(legacy_base().1, &base_kek())
        .unwrap()
}

/// `dup` for the legacy fleets: the same save + re-open, through [`open_legacy`].
fn dup_legacy(v: &UnlockedVault) -> UnlockedVault {
    let mut c = open_legacy(&v.serialize());
    c.set_device_id(v.device_id());
    c
}

/// The start of every device of the two-merge law: a saved vault of `version` (5: a fresh
/// one; 4: the `v4-empty` fixture; 3: the `v3-basic` fixture, for the test that shows the
/// law has teeth) with an
/// `enclave` slot under [`base_kek`], and that slot's id. Devices and every file of the
/// law are opened through the slot, so a case runs no Argon2. Built once per version.
fn hashed_base(version: u16) -> &'static (Vec<u8>, Uuid) {
    static V5: OnceLock<(Vec<u8>, Uuid)> = OnceLock::new();
    static V4: OnceLock<(Vec<u8>, Uuid)> = OnceLock::new();
    static V3: OnceLock<(Vec<u8>, Uuid)> = OnceLock::new();
    let (cell, start): (_, fn() -> UnlockedVault) = match version {
        3 => (&V3, v3_vault),
        4 => (&V4, v4_vault),
        _ => (&V5, new_vault),
    };
    cell.get_or_init(|| {
        let mut v = start();
        assert_eq!(v.header().format_version, version);
        let slot = v.add_enclave_slot(&base_kek(), 1);
        (v.serialize(), slot)
    })
}

/// Open a file of the two-merge law through the base enclave slot (no KDF).
fn open_hashed(version: u16, bytes: &[u8]) -> Result<UnlockedVault, VaultError> {
    LockedVault::parse(bytes)?.unlock_with_kek(hashed_base(version).1, &base_kek())
}

/// Stamp of the base item that is ahead of every clock the scripts use: each local write
/// of it stamps `prev + 1`, the second route to a shared pair (security review 2026-11-28
/// M-06).
const AHEAD: u64 = 5_000_000;

/// The file a device saved after its merge, and every other file an attacker could take a
/// record from: the peer's three files, the device's own two earlier ones, the bystander's.
type Saved = (Vec<u8>, Vec<Vec<u8>>);

/// The two-merge scenario (02 guarantee 6, security review 2026-11-28 M-06). Devices 0 and
/// 1 (and a bystander, device 2, when `n` is 3) start from the same file and run
/// `steps[..cut]`; both save (the *stale* files); they run the rest; both save again (the
/// *current* files). Then each of the two merges a file of the other, the stale one where
/// `stale[d]` says so, and saves.
///
/// Returns, for device 0 and for device 1, a [`Saved`].
fn two_merges(
    version: u16,
    n: usize,
    skews: &[u64],
    steps: &[Step],
    cut: usize,
    stale: [bool; 2],
) -> Result<[Saved; 2], TestCaseError> {
    let devs = (0..n)
        .map(|d| {
            let mut v = open_hashed(version, &hashed_base(version).0).unwrap();
            v.set_device_id(dev_id(0));
            for i in 0..2 {
                v.insert(base_item(i), 1_000);
            }
            let mut ahead = base_item(2);
            ahead.modified_at = AHEAD;
            v.insert(ahead, 1_000);
            v.set_device_id(dev_id(d));
            v
        })
        .collect();
    let mut sim = Sim::with_devs(devs, skews, false);
    let cut = cut.min(steps.len());
    sim.run(&steps[..cut])?;
    let stale_files = [sim.devs[0].serialize(), sim.devs[1].serialize()];
    sim.run(&steps[cut..])?;
    let current = [sim.devs[0].serialize(), sim.devs[1].serialize()];
    let bystander = sim.devs.get(2).map(UnlockedVault::serialize);
    let mut saved = Vec::new();
    for (d, use_stale) in stale.into_iter().enumerate() {
        let peer = 1 - d;
        let from = if use_stale {
            &stale_files[peer]
        } else {
            &current[peer]
        };
        let other = open_hashed(version, from).unwrap();
        sim.devs[d].merge_from(&other).unwrap();
        saved.push(sim.devs[d].serialize());
    }
    Ok([0, 1].map(|d| {
        let peer = 1 - d;
        let mut donors = vec![
            saved[peer].clone(),
            current[peer].clone(),
            stale_files[peer].clone(),
            current[d].clone(),
            stale_files[d].clone(),
        ];
        donors.extend(bystander.clone());
        (saved[d].clone(), donors)
    }))
}

/// Every way of putting one record of a donor file into `target` (same item id), with
/// what opening the result gives: `Ok` with whether the item's content then differs from
/// what `target` held, or the unlock error.
fn splices(
    version: u16,
    target: &[u8],
    donors: &[Vec<u8>],
) -> Vec<(Uuid, Result<bool, VaultError>)> {
    let own = open_hashed(version, target).expect("the saved file opens");
    let ids: Vec<Uuid> = own.items_including_deleted().map(|i| i.id).collect();
    let mut out = Vec::new();
    for donor in donors {
        let held: Vec<Uuid> = LockedVault::parse(donor)
            .unwrap()
            .item_summaries()
            .map(|(id, _)| id)
            .collect();
        for id in ids.iter().filter(|id| held.contains(id)) {
            let verdict = open_hashed(version, &splice(target, donor, *id))
                .map(|v| snap(v.get(*id).unwrap()) != snap(own.get(*id).unwrap()));
            out.push((*id, verdict));
        }
    }
    out
}

fn dup(v: &UnlockedVault) -> UnlockedVault {
    let mut c = unlock(&v.serialize()).unwrap();
    c.set_device_id(v.device_id());
    c
}

/// Mutable access to `devs[i]` and shared access to `devs[j]`, `i != j`.
fn two(devs: &mut [UnlockedVault], i: usize, j: usize) -> (&mut UnlockedVault, &UnlockedVault) {
    assert_ne!(i, j);
    if i < j {
        let (lo, hi) = devs.split_at_mut(j);
        (&mut lo[i], &hi[0])
    } else {
        let (lo, hi) = devs.split_at_mut(i);
        (&mut hi[0], &lo[j])
    }
}

/// The id of the `sel`-th field of item `id` (modulo the field count), if it has any.
fn nth_field(v: &UnlockedVault, id: Uuid, sel: u8) -> Option<Uuid> {
    let fields = &v.get(id)?.fields;
    (!fields.is_empty()).then(|| fields[usize::from(sel) % fields.len()].id)
}

/// Change one field through `update`, the path that writes no history.
fn edit_field(
    v: &mut UnlockedVault,
    id: Uuid,
    field: Uuid,
    now: u64,
    f: impl FnOnce(&mut Field),
) -> Result<(), VaultError> {
    v.update(id, now, |item| {
        if let Some(found) = item.fields.iter_mut().find(|x| x.id == field) {
            f(found);
        }
    })
}

/// The device that device `d` of `n` merges from in an `Op::Merge { from }` step.
fn merge_source(d: usize, from: u8, n: usize) -> usize {
    (d + 1 + usize::from(from) % (n - 1)) % n
}

struct Sim {
    devs: Vec<UnlockedVault>,
    clocks: Vec<u64>,
    /// Assert the monotone-stamp law (law 4) after every step; only that law's test sets it.
    check: bool,
    /// Every device holds an unstamped header (`new_legacy`): no merge may adopt a header.
    legacy: bool,
}

impl Sim {
    fn new(n: usize, skews: &[u64], base_items: u64) -> Self {
        Self::on(v4_vault(), n, skews, base_items)
    }

    /// `n` devices on `first` (an empty vault of the version wanted) with the base items.
    fn on(mut first: UnlockedVault, n: usize, skews: &[u64], base_items: u64) -> Self {
        first.set_device_id(dev_id(0));
        for i in 0..base_items {
            first.insert(base_item(i), 1_000);
        }
        let mut devs = vec![];
        for d in 1..n {
            let mut v = unlock(&first.serialize()).unwrap();
            v.set_device_id(dev_id(d));
            devs.push(v);
        }
        devs.insert(0, first);
        Self::with_devs(devs, skews, false)
    }

    /// Every device holds the unstamped v1.0 fixture ([`legacy_base`]) with the same base
    /// items (inserted as device 0 on each, so the records are identical); a save would
    /// stamp it, so the copies are built independently instead of through `serialize`.
    fn new_legacy(n: usize, skews: &[u64], base_items: u64) -> Self {
        Self::new_from_fixture(n, skews, base_items, &[false; 3])
    }

    /// Like `new_legacy`, but device `d` with `stamped[d]` has a genuine slot change (an
    /// enclave slot under its own KEK; no KDF) stamped [`genuine_stamp`]`(d)`, so its header
    /// is digest-bound and differs from every other device's. `legacy` is set only when no
    /// device is stamped.
    fn new_from_fixture(n: usize, skews: &[u64], base_items: u64, stamped: &[bool]) -> Self {
        let devs = (0..n)
            .map(|d| {
                let mut v = open_legacy(&legacy_base().0);
                v.set_device_id(dev_id(0));
                for i in 0..base_items {
                    v.insert(base_item(i), 1_000);
                }
                v.set_device_id(dev_id(d));
                if stamped[d] {
                    let kek = SecretVec::new(vec![d as u8 + 1; 32]);
                    v.add_enclave_slot(&kek, genuine_stamp(d));
                    assert_eq!(v.header().slots_modified_at, Some(genuine_stamp(d)));
                }
                v
            })
            .collect();
        Self::with_devs(devs, skews, !stamped[..n].iter().any(|s| *s))
    }

    fn with_devs(devs: Vec<UnlockedVault>, skews: &[u64], legacy: bool) -> Self {
        let clocks = (0..devs.len()).map(|d| 2_000 + skews[d]).collect();
        Self {
            devs,
            clocks,
            check: false,
            legacy,
        }
    }

    fn apply(&mut self, step: &Step) -> Result<(), TestCaseError> {
        let d = usize::from(step.dev);
        let n = self.devs.len();
        self.clocks[d] = self.clocks[d]
            .saturating_add_signed(i64::from(step.dt))
            .max(1);
        let now = self.clocks[d];
        let before = stamps_of(&self.devs[d]);
        let before_snaps = snaps(&self.devs[d]);
        let mut merged = false;
        {
            let v = &mut self.devs[d];
            let ids: Vec<Uuid> = v.items_including_deleted().map(|i| i.id).collect();
            let pick = |sel: u8| (!ids.is_empty()).then(|| ids[usize::from(sel) % ids.len()]);
            // Errors (unknown field, ...) are legal outcomes of a random script.
            let _ = match &step.op {
                Op::Insert { slot } => {
                    let id = Uuid::from_u128(
                        (1 << 64) | (0xC000 + ((d as u128) << 4) + u128::from(*slot)),
                    );
                    if v.get(id).is_none() {
                        let mut it = base_item(u64::from(*slot));
                        it.id = id;
                        for (j, f) in it.fields.iter_mut().enumerate() {
                            f.id = Uuid::from_u128((id.as_u128() << 8) | j as u128);
                        }
                        it.modified_at = now;
                        for f in &mut it.fields {
                            f.modified_at = now;
                        }
                        it.created_at = Some(now);
                        v.insert(it, now);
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
                Op::SetField {
                    item,
                    field,
                    v: val,
                } => pick(*item).map_or(Ok(()), |id| {
                    let item = v.get(id).unwrap();
                    if item.fields.is_empty() {
                        return Ok(());
                    }
                    let fid = item.fields[usize::from(*field) % item.fields.len()].id;
                    v.set_field(id, fid, secret(format!("val{val}")), now)
                }),
                Op::AddField { item, slot, v: val } => pick(*item).map_or(Ok(()), |id| {
                    let fid = Uuid::from_u128(
                        (1 << 100)
                            | ((id.as_u128() & 0xFFFF_FFFF) << 16)
                            | ((d as u128) << 8)
                            | u128::from(*slot),
                    );
                    if v.get(id).unwrap().field_by_id(fid).is_some() {
                        return Ok(());
                    }
                    v.update(id, now, |i| {
                        let mut f =
                            Field::new("added", FieldKind::Text, secret(format!("val{val}")), now);
                        f.id = fid;
                        i.fields.push(f);
                    })
                }),
                Op::RemoveField { item, field } => pick(*item).map_or(Ok(()), |id| {
                    let item = v.get(id).unwrap();
                    if item.fields.is_empty() {
                        return Ok(());
                    }
                    let fid = item.fields[usize::from(*field) % item.fields.len()].id;
                    v.remove_field(id, fid, now)
                }),
                Op::Delete { item } => pick(*item).map_or(Ok(()), |id| v.delete(id, now)),
                Op::SetSecret {
                    item,
                    v: val,
                    quiet,
                } => pick(*item).map_or(Ok(()), |id| {
                    let password = |f: &&Field| f.kind == FieldKind::Password;
                    let Some(fid) = v
                        .get(id)
                        .unwrap()
                        .fields
                        .iter()
                        .find(password)
                        .map(|f| f.id)
                    else {
                        return Ok(());
                    };
                    let value = secret(format!("pw{val}"));
                    if *quiet {
                        v.update(id, now, |i| {
                            if let Some(f) = i.fields.iter_mut().find(|f| f.id == fid) {
                                f.value = value;
                            }
                        })
                    } else {
                        v.set_field(id, fid, value, now)
                    }
                }),
                Op::RemoveHistory { item, entry } => pick(*item).map_or(Ok(()), |id| {
                    let history = &v.get(id).unwrap().history;
                    if history.is_empty() {
                        return Ok(());
                    }
                    let at = history[usize::from(*entry) % history.len()].replaced_at;
                    v.remove_history_entry(id, at, now)
                }),
                Op::ClearHistory { item } => {
                    pick(*item).map_or(Ok(()), |id| v.clear_history(id, now))
                }
                Op::Secret { at, v: val, quiet } => pick(at.0).map_or(Ok(()), |id| {
                    let Some(fid) = nth_field(v, id, at.1) else {
                        return Ok(());
                    };
                    let value = secret(format!("pw{val}"));
                    if *quiet {
                        edit_field(v, id, fid, now, |f| f.value = value)
                    } else {
                        v.set_field(id, fid, value, now)
                    }
                }),
                Op::Rename { at, n } => pick(at.0).map_or(Ok(()), |id| {
                    let Some(fid) = nth_field(v, id, at.1) else {
                        return Ok(());
                    };
                    edit_field(v, id, fid, now, |f| f.name = format!("name{n}"))
                }),
                Op::Section { at, s } => pick(at.0).map_or(Ok(()), |id| {
                    let Some(fid) = nth_field(v, id, at.1) else {
                        return Ok(());
                    };
                    edit_field(v, id, fid, now, |f| {
                        f.section = s.map(|s| format!("section{s}"));
                    })
                }),
                Op::Kind { at, kind, v: val } => pick(at.0).map_or(Ok(()), |id| {
                    let Some(fid) = nth_field(v, id, at.1) else {
                        return Ok(());
                    };
                    edit_field(v, id, fid, now, |f| {
                        f.kind = [FieldKind::Password, FieldKind::Pin, FieldKind::Text]
                            [usize::from(*kind) % 3];
                        f.kind_raw = None;
                        if let Some(val) = val {
                            f.value = secret(format!("pw{val}"));
                        }
                    })
                }),
                Op::Recover { item } => pick(*item).map_or(Ok(()), |id| v.recover(id, now)),
                Op::Attributes { item, n } => pick(*item).map_or(Ok(()), |id| {
                    v.update(id, now, |i| {
                        i.title = format!("all{n}");
                        i.favorite = !i.favorite;
                        i.tags = vec![format!("all{n}")];
                        i.icon = Some(ItemIcon::new("symbol", format!("all{n}")));
                    })
                }),
                Op::Merge { .. } => {
                    merged = true;
                    Ok::<(), VaultError>(())
                }
            };
        }
        if let Op::Merge { from } = &step.op {
            debug_assert!(merged);
            let src = merge_source(d, *from, n);
            let (dst, other) = two(&mut self.devs, d, src);
            let stamp_before = dst.header().slots_stamp();
            let report = dst.merge_from(other).unwrap();
            prop_assert!(
                !(self.legacy && report.header_updated),
                "an unstamped peer header was adopted (L-02)"
            );
            prop_assert!(
                dst.header().slots_stamp() >= stamp_before,
                "a merge lowered the header stamp"
            );
            if !self.check {
                return Ok(());
            }
            // Every item whose content changed has a strictly greater modified_at (03 §5).
            let after = snaps(dst);
            let old: BTreeMap<Uuid, &Snap> =
                before_snaps.iter().map(|s| (s.content.id, s)).collect();
            for s in &after {
                if let Some(o) = old.get(&s.content.id)
                    && o.content != s.content
                {
                    prop_assert!(
                        s.modified_at > o.modified_at,
                        "merge changed content without bumping modified_at: {:?} -> {:?}",
                        o,
                        s
                    );
                }
            }
        }
        if self.check {
            check_monotone(&before, &stamps_of(&self.devs[d]))?;
        }
        Ok(())
    }

    fn run(&mut self, steps: &[Step]) -> Result<(), TestCaseError> {
        for s in steps {
            self.apply(s)?;
        }
        Ok(())
    }
}

/// One full round: every ordered pair (dst, src) once, in the given order, live merges.
fn round(devs: &mut [UnlockedVault], order: &[(usize, usize)]) {
    for &(i, j) in order {
        let (dst, src) = two(devs, i, j);
        dst.merge_from(src).unwrap();
    }
}

fn pairs(n: usize) -> Vec<(usize, usize)> {
    (0..n)
        .flat_map(|i| (0..n).filter(move |j| *j != i).map(move |j| (i, j)))
        .collect()
}

/// The ordered pairs of `n` devices sorted by the generated `keys` (a shrinkable shuffle).
fn ordered(n: usize, keys: &[u32]) -> Vec<(usize, usize)> {
    let mut p: Vec<_> = pairs(n).into_iter().zip(keys.iter().copied()).collect();
    p.sort_by_key(|&(_, k)| k);
    p.into_iter().map(|(pair, _)| pair).collect()
}

fn all_same(devs: &[UnlockedVault]) -> Result<(), TestCaseError> {
    for w in devs.windows(2) {
        same(&w[0], &w[1])?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------
// Laws
// ---------------------------------------------------------------------------------------

/// Cases per law: each case runs Argon2 (test KDF params) once per device, which dominates.
const CASES: u32 = 24;

/// Case count: `VAULT_PROPTEST_CASES` if set and parsable, else `CASES`.
fn cases() -> u32 {
    std::env::var("VAULT_PROPTEST_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(CASES)
}

/// The configuration of every law in this file. Failures are persisted to, and pinned
/// seeds replayed from, `merge_props.proptest-regressions` beside this source file, stated
/// explicitly: the default (`SourceParallel`) looks for a `lib.rs` or `main.rs` above the
/// source, finds none for an integration test, prints a warning that reads as "not
/// persisted" and then falls back to this same path. The path is the same whether cargo
/// is run from the workspace root or from the crate directory (cargo runs the test binary
/// in the crate directory either way, and proptest walks up from there to resolve the
/// workspace-relative source path). Shrinking is given a fixed budget, so a failure at the
/// default case count is reported as small as one at a large count.
fn config() -> ProptestConfig {
    ProptestConfig {
        cases: cases(),
        max_shrink_iters: 4_096,
        failure_persistence: Some(Box::new(FileFailurePersistence::WithSource(
            "proptest-regressions",
        ))),
        ..ProptestConfig::default()
    }
}

proptest! {
    #![proptest_config(config())]

    /// Law 1: after one exchange the vaults are equal up to `modified_at` (|delta| <= 1),
    /// after a second exchange fully equal.
    #[test]
    fn merge_is_commutative((n, skews, steps) in scenario(true), base in 1u64..=3) {
        let mut sim = Sim::new(usize::from(n), &skews, base);
        sim.run(&steps)?;
        let a_snap = dup(&sim.devs[0]);
        let b_snap = dup(&sim.devs[1]);
        sim.devs[0].merge_from(&b_snap).unwrap();
        sim.devs[1].merge_from(&a_snap).unwrap();
        same_but_bump(&sim.devs[0], &sim.devs[1])?;
        // A second exchange makes them fully equal.
        let a_snap = dup(&sim.devs[0]);
        let b_snap = dup(&sim.devs[1]);
        sim.devs[0].merge_from(&b_snap).unwrap();
        sim.devs[1].merge_from(&a_snap).unwrap();
        same(&sim.devs[0], &sim.devs[1])?;
    }

    /// L-02 (2026-11-26): a fleet of unstamped (v1.0) headers never adopts a header in any
    /// merge (`header_updated` stays false, checked at every merge step by `Sim`), and the
    /// item laws are unaffected: all devices are equal after N rounds.
    #[test]
    fn unstamped_headers_are_never_adopted_and_items_still_converge(
        (n, skews, steps) in scenario(true),
        base in 1u64..=3,
    ) {
        let mut sim = Sim::new_legacy(usize::from(n), &skews, base);
        sim.run(&steps)?;
        let n = sim.devs.len();
        for _ in 0..n {
            for (i, j) in pairs(n) {
                let (dst, src) = two(&mut sim.devs, i, j);
                prop_assert!(!dst.merge_from(src).unwrap().header_updated);
            }
        }
        all_same(&sim.devs)?;
        for v in &sim.devs {
            prop_assert_eq!(v.header().slots_modified_at, None);
        }
    }

    /// L-02 follow-up: a mixed fleet, some devices unstamped and some with a genuine stamp,
    /// merging through saved files (so legacy devices put stamp-1 headers into play).
    /// Everything converges, and the converged header is the greatest genuine stamp when
    /// there is one (a stamp-1 header never displaces it), else a stamp-1 header.
    #[test]
    fn mixed_legacy_and_stamped_fleet_converges_and_keeps_the_genuine_stamp(
        (n, skews, steps) in scenario(true),
        stamped in prop::collection::vec(any::<bool>(), 3),
        base in 1u64..=3,
    ) {
        let n = usize::from(n);
        let mut sim = Sim::new_from_fixture(n, &skews, base, &stamped);
        sim.run(&steps)?;
        // N full rounds is the convergence bound (law 3); each merge goes through a save.
        for _ in 0..n {
            for (i, j) in pairs(n) {
                let snap = dup_legacy(&sim.devs[j]);
                let before = sim.devs[i].header().slots_stamp();
                sim.devs[i].merge_from(&snap).unwrap();
                prop_assert!(sim.devs[i].header().slots_stamp() >= before);
            }
        }
        all_same(&sim.devs)?;
        let expected = (0..n)
            .filter(|d| stamped[*d])
            .map(genuine_stamp)
            .max()
            .unwrap_or(1);
        for v in &sim.devs {
            prop_assert_eq!(v.header().slots_modified_at, Some(expected));
            prop_assert_eq!(v.header(), sim.devs[0].header());
        }
    }

    /// Law 2: a second merge of the same other vault changes nothing.
    #[test]
    fn merge_is_idempotent((n, skews, steps) in scenario(true), base in 1u64..=3) {
        let mut sim = Sim::new(usize::from(n), &skews, base);
        sim.run(&steps)?;
        let (a, other) = two(&mut sim.devs, 0, 1);
        a.merge_from(other).unwrap();
        let after_first = snaps(a);
        let items = after_first.len();
        let report = a.merge_from(other).unwrap();
        prop_assert_eq!(
            report,
            MergeReport { added: 0, updated: 0, deleted: 0, unchanged: items, header_updated: false }
        );
        prop_assert!(!report.changed());
        prop_assert_eq!(snaps(a), after_first);
    }

    /// Law 3: after an edit-only phase, every device is equal after N full rounds (N devices) of
    /// pairwise merges in any order.
    #[test]
    fn devices_converge_in_n_rounds(
        (n, skews, steps) in scenario(false),
        base in 1u64..=3,
        keys in prop::collection::vec(prop::collection::vec(any::<u32>(), 6), 3),
    ) {
        let n = usize::from(n);
        let mut sim = Sim::new(n, &skews, base);
        sim.run(&steps)?;
        for k in keys.iter().take(n) {
            round(&mut sim.devs, &ordered(n, k));
        }
        all_same(&sim.devs)?;
        // And a third pass finds nothing left to do.
        for (i, j) in pairs(n) {
            let (dst, src) = two(&mut sim.devs, i, j);
            prop_assert!(!dst.merge_from(src).unwrap().changed());
        }
    }

    /// Law 3, cap: more than 64 `removed_fields` markers spread over the devices need up to
    /// N + 1 rounds with two devices (a marker is capped only once both input sides lack
    /// its field, and with two devices the input sides are every device, so no removed
    /// field ever comes back) and up to N + 2 with three or more: a pair can cap a marker
    /// while a device outside that merge still holds the field, that device resurrects the
    /// field at its next contact, and the marker is re-learnt from a peer that kept it,
    /// which costs one more round (`replay_marker_cap_three_devices_need_n_plus_two` below
    /// is such a case: 3 devices, 70 markers owned 66/3/1, converges after round 5, not 4).
    /// Measured 2026-11-26 over ~12 000 random cases (uniform and skewed ownership, n = 3
    /// and 4): nothing needed more than N + 1 except that case. Rounds past the four
    /// generated orders reuse them cyclically. For n >= 3 the test also checks that every
    /// device ended at or below the cap, so the cap fired and the devices still converged.
    #[test]
    fn devices_converge_in_n_plus_one_or_n_plus_two_rounds_when_the_marker_cap_fires(
        n in 2usize..=4,
        owners in prop::collection::vec(0usize..4, FIELD_TOMBSTONE_CAP + 6..=FIELD_TOMBSTONE_CAP + 26),
        t0 in 50u64..500,
        // 12 keys per round: one per ordered pair of four devices (`ordered` zips pairs with
        // keys, so fewer keys would silently skip pairs and leave a device never merged into).
        keys in prop::collection::vec(prop::collection::vec(any::<u32>(), 12), 4),
    ) {
        let mut item = Item::new("Many", Uuid::nil(), 10);
        item.id = Uuid::from_u128(0xCA9);
        for i in 0..owners.len() {
            let mut f = Field::new(format!("f{i}"), FieldKind::Text, secret("x"), 10);
            f.id = Uuid::from_u128(0xF00 + i as u128);
            item.fields.push(f);
        }
        let mut first = v4_vault();
        first.set_device_id(dev_id(0));
        let id = first.insert(item, 10);
        let mut devs = vec![first];
        for d in 1..n {
            let mut v = unlock(&devs[0].serialize()).unwrap();
            v.set_device_id(dev_id(d));
            devs.push(v);
        }
        for (i, owner) in owners.iter().enumerate() {
            let d = owner % n;
            devs[d]
                .remove_field(id, Uuid::from_u128(0xF00 + i as u128), t0 + i as u64)
                .unwrap();
        }
        let rounds = n + 1 + usize::from(n >= 3);
        for r in 0..rounds {
            round(&mut devs, &ordered(n, &keys[r % keys.len()]));
        }
        all_same(&devs)?;
        for v in &devs {
            let markers = v.get(id).unwrap().removed_fields.len();
            prop_assert!(
                markers <= FIELD_TOMBSTONE_CAP,
                "marker list still over the cap after convergence: {markers}"
            );
        }
        // With three devices a field can legally come back (03 §5 accepted limit: a device
        // that missed a dropped marker); with two it must not (merge_hunt L1).
        if n == 2 {
            for v in &devs {
                prop_assert!(v.get(id).unwrap().fields.is_empty(), "a removed field came back");
            }
        }
    }

    /// Law 4: stamps never decrease across any op or merge, and a merge that changed content
    /// bumped `modified_at` (both checked inside `Sim::apply`, per step).
    #[test]
    fn stamps_are_monotone((n, skews, steps) in scenario(true), base in 1u64..=3) {
        let mut sim = Sim::new(usize::from(n), &skews, base);
        sim.check = true;
        sim.run(&steps)?;
    }

    /// Laws 1 to 4 again over scripts that are mostly password changes (through `set_field`
    /// and through `update`) and history deletions, with merges in between: the rule that
    /// keeps a deleted history value from returning as a conflict loser (03 §5, security
    /// scan 2026-12-05 finding 46) reads `history` and `removed_history` of both sides, which
    /// the scripts of the laws above never fill with deletions. For a script in which two
    /// devices wrote one field or attribute at the same stamp, laws 1 to 3 give way to "all
    /// equal and quiet after 2N rounds" ([`Secrets::run`], "Same-stamp ties").
    #[test]
    fn laws_hold_with_history_deletions(
        (n, steps) in prop_oneof![Just(2u8), Just(3u8)]
            .prop_flat_map(|n| (Just(n), history_steps(n, true, true))),
        skews in prop::collection::vec(0u64..2_000, 3),
        base in 1u64..=3,
        keys in prop::collection::vec(prop::collection::vec(any::<u32>(), 6), 3),
    ) {
        let mut sim = Sim::new(usize::from(n), &skews, base);
        sim.check = true;
        Secrets::default().run(&mut sim, &steps, &keys)?;
    }

    /// No value of a password or PIN is lost by a merge (03 §5 "nothing is lost"; security
    /// review 2026-12-05 of the finding 46 fix). Over [`wide_steps`], with laws 1 to 4
    /// checked on the way: every value that a field held as its current value on some
    /// device while its kind was password or pin is, on every device after N rounds of
    /// merges, either that field's current value or the value of a history entry of that
    /// field (or of one without `field_id`). Exemptions, each a loss that is by design or
    /// a listed limit:
    ///
    /// 1. a device overwrote the value without a history entry (through `update`), or the
    ///    field also held it, on some device, while its kind kept no history: such a copy
    ///    is written and merged without history (02: only `set_field` on a password or
    ///    PIN writes history; 03 §5: only a password or PIN loser is recorded);
    /// 2. a user removed a history stamp under which the value was recorded for that field
    ///    (or in an entry without `field_id`) on some device at some time, states inside
    ///    the merge rounds included (markers hold stamps, not values). Since the fix of
    ///    finding 46b a marker for the stamp the field carried while holding the value no
    ///    longer exempts it;
    /// 3. the item's history reached the cap of 10 on some device;
    /// 4. two devices wrote that field at the same stamp (03 §5 accepted residual: the
    ///    entry the ancestor rule looks for can then be another device's twin), or the
    ///    record of the write that made the value current (the replaced value, the field's
    ///    new stamp, the field) is an entry another device already held: a loser recorded
    ///    one past the field's stamp, when the losing device's next write got that same
    ///    stamp because its clock had not moved past it (same residual, B1). In a script
    ///    with a same-stamp tie, on a field or an attribute, the strict laws 1 to 3 give
    ///    way to "all equal and quiet after 2N rounds" ([`Secrets::run`]);
    /// 5. in some merge of two live copies where the other side held another value, the
    ///    copy holding this one met the conditions of B2 of the ancestor rule, read off
    ///    the two inputs of that very merge: no trace of a write on its side (no entry of
    ///    the field, none without `field_id` at its stamp, no marker of its own at that
    ///    stamp or between its oldest field's stamp and it), `created_at` on both, and a
    ///    field stamp not above any of the eight attribute stamps (03 §5 accepted
    ///    residual; whether a kept-side marker stood in the window is not asked, so this
    ///    exempts at least every case B2 can lose);
    /// 6. in some merge of two live copies the other side held another value and carried
    ///    both a marker for this copy's field stamp and a marker in the window after it
    ///    (the condition of B3 of the ancestor rule, read off the two inputs of that very
    ///    merge), AND a user removed that field stamp on a device whose copy of the field
    ///    held another value at the time (03 §5 accepted residual: a kept-side marker for
    ///    the losing copy's stamp that was placed for another entry). The device that
    ///    holds the value removing the entry its own change made is finding 46b and is
    ///    NOT exempt;
    /// 7. a merge with a tombstone on either side took the value away: one input held it,
    ///    as a current value or in its history, and the result holds it nowhere (03 §5:
    ///    with a tombstone one whole side is taken).
    ///
    /// The scripts never remove a field (a field removal takes its values with it, 03 §5).
    #[test]
    fn no_current_secret_value_is_lost(
        (n, steps) in prop_oneof![Just(2u8), Just(3u8)]
            .prop_flat_map(|n| (Just(n), wide_steps(n))),
        skews in prop::collection::vec(0u64..2_000, 3),
        keys in prop::collection::vec(prop::collection::vec(any::<u32>(), 6), 3),
    ) {
        wide_law(usize::from(n), &steps, &skews, &keys)?;
    }

    /// An older copy of a vault is an ancestor, not a conflict: merging it mints no history
    /// entry (03 §5, security scan 2026-12-05 finding 46). One device runs a script of
    /// password changes (`set_field`, as the app does) and history deletions; a copy saved
    /// at `cut` is merged afterwards, in both directions. Every entry either side then
    /// holds was held by one of the two before the merge, so no value the user deleted
    /// comes back under the stale field's stamp. When the copy is the starting state
    /// (`cut` is 0) the merge changes nothing. Exempt: an item whose history or removal
    /// stamps reached the cap of 10 on the device (the entry that shows the copy to be an
    /// ancestor, or the marker that covers it, may be gone, and the copy's value is then
    /// recorded; 03 §5 limits). The scripts hold the other limits off: fields are written
    /// by `set_field` only and never renamed.
    #[test]
    fn an_older_copy_mints_no_history_entry(
        steps in history_steps(1, false, false),
        cut in 0usize..=40,
        base in 1u64..=3,
    ) {
        let mut sim = Sim::new(1, &[0], base);
        let cut = cut.min(steps.len());
        let mut old = None;
        let mut capped = BTreeSet::new();
        for (i, step) in steps.iter().enumerate() {
            if i == cut {
                old = Some(dup(&sim.devs[0]));
            }
            sim.apply(step)?;
            let full = |i: &&Item| {
                i.history.len() >= HISTORY_CAP || i.removed_history.len() >= HISTORY_CAP
            };
            capped.extend(sim.devs[0].items_including_deleted().filter(full).map(|i| i.id));
        }
        let mut old = old.unwrap_or_else(|| dup(&sim.devs[0]));
        let dev = &mut sim.devs[0];
        let mut known = history_entries(dev);
        known.extend(history_entries(&old));
        let current = dup(dev);
        let report = dev.merge_from(&old).unwrap();
        prop_assert!(!(cut == 0 && report.changed()), "{:?}", report);
        old.merge_from(&current).unwrap();
        for v in [&*dev, &old] {
            for e in history_entries(v) {
                prop_assert!(
                    known.contains(&e) || capped.contains(&e.0),
                    "minted by the merge: {:?}",
                    e
                );
            }
        }
    }

    /// Law 6, the two-merge law (02 guarantee 6 from format version 4; security review
    /// 2026-11-28 M-06). After two devices each merged a file of the other, possibly a
    /// stale one, no record from any other file opens in the file either of them saved:
    /// not the peer's (stale, current or merged), not the device's own earlier ones, not a
    /// third device's. Every such splice is `Tampered(Manifest)`. The laws above look at
    /// one merge at a time and held with M-06 in place; this one fails on version 3 files
    /// (`the_two_merge_law_has_teeth_on_version_3` below).
    ///
    /// On files at version 4 (the frozen merge) and at the current version, 5.
    #[test]
    fn no_record_of_another_file_opens_in_a_file_from_v4_on_saved_after_two_merges(
        (n, skews, steps) in scenario(true),
        cut in 0usize..=30,
        stale in any::<[bool; 2]>(),
        version in prop::sample::select(vec![4u16, vault_core::FORMAT_VERSION]),
    ) {
        let files = two_merges(version, usize::from(n), &skews, &steps, cut, stale)?;
        for (target, donors) in &files {
            for (id, verdict) in splices(version, target, donors) {
                prop_assert_eq!(
                    verdict,
                    Err(VaultError::Tampered(TamperKind::Manifest)),
                    "a record of item {} from another file",
                    id
                );
            }
        }
    }

    /// Law 7: headers and keys converge with random key rotations in the script (03 §5
    /// "Key epoch", format version 4). Each device rotates its key, enrols an enclave slot
    /// or edits an item at random, on its own clock, without seeing the others; then N
    /// rounds of pairwise merges in any order. Afterwards every device holds the same
    /// items, the same header and the same key (each device's save opens with the
    /// password, and one device's records authenticate in another's file), the epoch is
    /// the greatest any device reached, the header is one of a device that reached it, and
    /// no merge ever lowered a device's epoch. (`header_merge.rs` has no random scripts;
    /// its fixed cases are unchanged.)
    #[test]
    fn headers_and_keys_converge_with_random_rotations(
        n in 2usize..=3,
        ops in prop::collection::vec((0usize..3, 0u8..4, 0u64..40), 0..9),
        keys in prop::collection::vec(prop::collection::vec(any::<u32>(), 6), 3),
        at_5 in any::<bool>(),
    ) {
        // A rotation keeps the version from 4 on, so the fleet stays at the one it starts at.
        let first = if at_5 { new_vault() } else { v4_vault() };
        let mut sim = Sim::on(first, n, &[0, 7, 13], 1);
        let item = sim.devs[0].items().next().unwrap().id;
        for (dev, op, dt) in ops {
            let d = dev % n;
            sim.clocks[d] += dt;
            let (v, now) = (&mut sim.devs[d], sim.clocks[d]);
            match op {
                // Rotations are half of the script.
                0 | 1 => v.rotate_vault_key(&pw(), now).unwrap(),
                2 => {
                    v.add_enclave_slot(&SecretVec::new(vec![d as u8 + 1; 32]), now);
                }
                _ => v.update(item, now, |i| i.title = format!("d{d}@{now}")).unwrap(),
            }
        }
        let before: Vec<_> = sim.devs.iter().map(|v| v.header().clone()).collect();
        let top = before.iter().map(|h| h.key_epoch).max().unwrap();
        for k in keys.iter().take(n) {
            for (i, j) in ordered(n, k) {
                let (dst, src) = two(&mut sim.devs, i, j);
                let epoch = dst.key_epoch();
                dst.merge_from(src).unwrap();
                prop_assert!(dst.key_epoch() >= epoch, "a merge lowered the epoch");
            }
        }
        all_same(&sim.devs)?;
        let header = sim.devs[0].header().clone();
        prop_assert_eq!(header.key_epoch, top);
        prop_assert!(
            before.contains(&header),
            "the converged header is not one a device held"
        );
        let first = sim.devs[0].serialize();
        for v in &sim.devs {
            prop_assert_eq!(v.header(), &header);
            let saved = v.serialize();
            prop_assert!(unlock(&saved).is_ok(), "a device's save does not open");
            // One key on all: this device's records authenticate in device 0's file, whose
            // manifest (other nonces, so other record hashes) is what refuses them.
            let records = vault_core::format::VaultFile::parse(&saved).unwrap().items;
            let swapped = rewrite(&first, |f| f.items = records);
            prop_assert_eq!(
                unlock(&swapped).err(),
                Some(VaultError::Tampered(TamperKind::Manifest))
            );
        }
    }

    /// Law 5 (guarantee 9): a delete survives a merge with an older copy that still holds the
    /// item; an edit stamped after the tombstone resurrects it, one stamped at or before it
    /// does not (03 §5: tombstone wins iff `deleted_at >= other.modified_at`).
    #[test]
    fn delete_wins_over_older_copy_and_later_edit_resurrects(
        base in 1u64..=3,
        target in any::<u8>(),
        now_d in 1u64..5_000,
        edit in prop::option::of((1u64..5_000, 0u8..4)),
    ) {
        let mut a = Sim::new(2, &[0, 0], base);
        let id = Uuid::from_u128(0xB000 + u128::from(u64::from(target) % base));
        let old_b = dup(&a.devs[1]);
        a.devs[0].delete(id, now_d).unwrap();
        let deleted_at = a.devs[0].get(id).unwrap().deleted_at.unwrap();
        let mut resurrect = false;
        if let Some((now_e, val)) = edit {
            let b = &mut a.devs[1];
            let fid = b.get(id).unwrap().fields[0].id;
            b.set_field(id, fid, secret(format!("edit{val}")), now_e).unwrap();
            resurrect = b.get(id).unwrap().modified_at > deleted_at;
            if now_e > deleted_at {
                prop_assert!(resurrect);
            }
        }
        let a_snap = dup(&a.devs[0]);
        let b_snap = dup(&a.devs[1]);
        a.devs[0].merge_from(&b_snap).unwrap();
        a.devs[1].merge_from(&a_snap).unwrap();
        // A tie on `modified_at` (tombstone vs. edit) leaves the two sides one apart after the
        // first round (the +1 bump of 03 §5 lands on one side only); the second round
        // converges them (03 §5: two rounds).
        let a_snap = dup(&a.devs[0]);
        let b_snap = dup(&a.devs[1]);
        a.devs[0].merge_from(&b_snap).unwrap();
        a.devs[1].merge_from(&a_snap).unwrap();
        same(&a.devs[0], &a.devs[1])?;
        for v in &a.devs {
            let item = v.get(id).unwrap();
            prop_assert_eq!(item.is_deleted(), !resurrect);
            if !resurrect {
                prop_assert_eq!(item.deleted_at, Some(deleted_at));
            }
            prop_assert_eq!(v.items().count(), base as usize - usize::from(!resurrect));
        }
        // The older copy never brings a deleted item back, in either state.
        if !resurrect {
            let report = a.devs[0].merge_from(&old_b).unwrap();
            prop_assert!(!report.changed());
            prop_assert!(a.devs[0].get(id).unwrap().is_deleted());
            let mut old_b = old_b;
            let report = old_b.merge_from(&a.devs[0]).unwrap();
            prop_assert_eq!(report.deleted, 1);
            prop_assert!(old_b.get(id).unwrap().is_deleted());
        }
    }
}

/// The two-merge law is not vacuous: the same scenario and the same checker on **version
/// 3** files find the splice the law forbids. The script is the reviewer's M-06
/// reproduction in `Sim` terms: device 0 edits a field and saves (the stale file), device
/// 1 edits the favourite later, device 0 edits another field; device 0 merges device 1's
/// current file, device 1 merges device 0's stale one. Both stamp `max + 1` over different
/// content, and on version 3 device 1's record opens in device 0's file with other
/// content. On version 4 the same script yields no splice that opens.
#[test]
fn the_two_merge_law_has_teeth_on_version_3() {
    use Op::*;
    let s = |dev, dt, op| Step { dev, dt, op };
    // Item 0 of three base items (ids sort by slot): selectors 0 pick it.
    let steps = vec![
        s(
            0,
            100,
            SetField {
                item: 0,
                field: 0,
                v: 1,
            },
        ),
        s(1, 110, Favorite { item: 0, v: false }),
        s(
            0,
            5,
            SetField {
                item: 0,
                field: 1,
                v: 2,
            },
        ),
    ];
    let open_with_other_content = |version: u16| -> usize {
        let files = two_merges(version, 2, &[0, 0, 0], &steps, 1, [false, true]).unwrap();
        files
            .iter()
            .flat_map(|(target, donors)| splices(version, target, donors))
            .filter(|(_, verdict)| *verdict == Ok(true))
            .count()
    };
    assert!(
        open_with_other_content(3) > 0,
        "version 3: a record of the other device opens in the merged file (M-06)"
    );
    for version in [4, vault_core::FORMAT_VERSION] {
        assert_eq!(open_with_other_content(version), 0, "version {version}");
        let files = two_merges(version, 2, &[0, 0, 0], &steps, 1, [false, true]).unwrap();
        for (target, donors) in &files {
            for (id, verdict) in splices(version, target, donors) {
                assert_eq!(
                    verdict,
                    Err(VaultError::Tampered(TamperKind::Manifest)),
                    "{id}, version {version}"
                );
            }
        }
    }
}

/// The seed the security reviewer's 4000-case run of `no_current_secret_value_is_lost`
/// found on 2026-12-06 (`cc 8cebbec0..`), as the input proptest reported at the default case
/// count. Three devices: the password and the PIN of one item both lose with the value
/// "pw5", and a user removes the stamp of the entry the password's own change made. The
/// PIN's loser was taken for recorded because of the password's entry, which a later merge
/// removed with that marker. Fixed in the merge the same day (a loser counts as recorded
/// only by an entry of its own field); `history_ancestor.rs`
/// `each_field_keeps_its_own_loser_when_two_fields_lose_the_same_value` is the plain form.
/// Replayed here by hand because the seed stopped meaning this input when `wide_steps`
/// gained operations; its line is no longer in the regressions file.
#[test]
fn replay_two_fields_lose_the_same_value() {
    let step = |dev, dt, op| Step { dev, dt, op };
    let secret = |at, v| Op::Secret {
        at,
        v,
        quiet: false,
    };
    let steps = [
        step(1, 0, secret((0, 0), 5)),
        step(2, 0, Op::Merge { from: 7 }),
        step(0, 0, secret((0, 0), 0)),
        step(0, 0, secret((0, 2), 0)),
        step(2, 0, secret((0, 2), 5)),
        step(1, 10, Op::ClearHistory { item: 0 }),
    ];
    let keys = [
        vec![
            2167417365, 308551827, 3630600132, 3110736934, 754858272, 2547415329,
        ],
        vec![
            334182881, 902335732, 1833734484, 3249834731, 1506519214, 3117456330,
        ],
        vec![
            2088433366, 1625621493, 2547512294, 2113819526, 3654029789, 2103355141,
        ],
    ];
    let log = wide_law(3, &steps, &[1939, 1304, 1556], &keys).unwrap();
    assert!(log.tied.is_empty(), "laws 1 to 3 were asserted as well");
}

/// The same seed as proptest shrank it at a large case count: no value is lost, but two
/// devices whose clocks are behind the password's stamp both write it at `stamp + 1`, one
/// by a rename and one by `set_field`, and a second merge of the same peer then changes the
/// record again (the same-stamp tie of [`Secrets::run`]; pre-existing, pinned in
/// `history_ancestor.rs`). Such a script is held to "all equal and quiet after 2N rounds".
#[test]
fn replay_same_stamp_tie_in_a_wide_script() {
    let step = |dev, op| Step { dev, dt: 0, op };
    let secret = Op::Secret {
        at: (1, 0),
        v: 0,
        quiet: false,
    };
    let steps = [
        step(
            0,
            Op::Kind {
                at: (1, 0),
                kind: 0,
                v: Some(0),
            },
        ),
        step(2, Op::Merge { from: 8 }),
        step(1, secret.clone()),
        step(1, Op::Merge { from: 6 }),
        step(2, Op::Rename { at: (1, 0), n: 0 }),
        step(0, Op::Merge { from: 1 }),
        step(1, secret),
    ];
    let log = wide_law(
        3,
        &steps,
        &[1555, 0, 0],
        &[vec![0; 6], vec![0; 6], vec![0; 6]],
    )
    .unwrap();
    assert_eq!(log.tied.len(), 1, "the script holds exactly the one tie");
}

/// Regression for `devices_converge_in_n_rounds` (shrunk by hand): three devices each add a
/// field to the same item, then live sequential merge rounds. One item stays one
/// millisecond apart after two rounds (three are needed) (the +1 bump of 03 §5 cascades across three devices).
#[test]
fn replay_three_devices_two_rounds() {
    use Op::*;
    let s = |dev, dt, op| Step { dev, dt, op };
    let steps = vec![
        s(
            0,
            -27,
            SetField {
                item: 80,
                field: 219,
                v: 1,
            },
        ),
        s(
            1,
            58,
            RemoveField {
                item: 210,
                field: 115,
            },
        ),
        s(1, 71, Title { item: 139, t: 3 }),
        s(
            2,
            70,
            SetField {
                item: 60,
                field: 199,
                v: 2,
            },
        ),
        s(
            2,
            108,
            Tags {
                item: 18,
                tags: vec![0, 1, 3],
            },
        ),
        s(
            1,
            -25,
            AddField {
                item: 170,
                slot: 2,
                v: 0,
            },
        ),
        s(
            2,
            3,
            AddField {
                item: 56,
                slot: 0,
                v: 3,
            },
        ),
        s(
            0,
            57,
            AddField {
                item: 65,
                slot: 1,
                v: 3,
            },
        ),
    ];
    let mut sim = Sim::new(3, &[0, 19, 0], 3);
    sim.run(&steps).unwrap();
    round(
        &mut sim.devs,
        &[(1, 0), (0, 2), (0, 1), (2, 1), (2, 0), (1, 2)],
    );
    round(
        &mut sim.devs,
        &[(1, 0), (0, 2), (2, 1), (1, 2), (0, 1), (2, 0)],
    );
    // Two rounds can leave `modified_at` one apart with three devices; the bound is N = 3.
    round(
        &mut sim.devs,
        &[(0, 1), (1, 2), (2, 0), (1, 0), (2, 1), (0, 2)],
    );
    all_same(&sim.devs).unwrap();
}

/// Regression for the marker-cap law (the case proptest found on 2026-11-26, replayed
/// deterministically so it survives any strategy change): three devices, 70 markers owned
/// 66/3/1. After N + 1 = 4 rounds two devices still disagree on which old marker they kept
/// (the cap's "absent on both input sides" test let a pair drop a marker while the third
/// device still held the field, which came back once); the fifth round converges them. The
/// bound in 03 §5 is N + 2 for three or more devices because of exactly this.
#[test]
fn replay_marker_cap_three_devices_need_n_plus_two() {
    let n = 3;
    let mut owners = vec![1usize, 1, 0, 0, 0, 1, 2];
    owners.extend(std::iter::repeat_n(0usize, 63));
    let t0 = 50u64;
    let keys: [[u32; 6]; 4] = [
        [3170433422, 1686703628, 0, 2996679645, 0, 1686703628],
        [0, 1235704973, 374825005, 0, 1235704973, 1235704973],
        [2035924317, 139792299, 2968865546, 2035924317, 0, 0],
        [0, 0, 0, 0, 0, 0],
    ];
    let mut item = Item::new("Many", Uuid::nil(), 10);
    item.id = Uuid::from_u128(0xCA9);
    for i in 0..owners.len() {
        let mut f = Field::new(format!("f{i}"), FieldKind::Text, secret("x"), 10);
        f.id = Uuid::from_u128(0xF00 + i as u128);
        item.fields.push(f);
    }
    let mut first = v4_vault();
    first.set_device_id(dev_id(0));
    let id = first.insert(item, 10);
    let mut devs = vec![first];
    for d in 1..n {
        let mut v = unlock(&devs[0].serialize()).unwrap();
        v.set_device_id(dev_id(d));
        devs.push(v);
    }
    for (i, owner) in owners.iter().enumerate() {
        devs[owner % n]
            .remove_field(id, Uuid::from_u128(0xF00 + i as u128), t0 + i as u64)
            .unwrap();
    }
    for k in &keys {
        round(&mut devs, &ordered(n, k));
    }
    assert!(
        all_same(&devs).is_err(),
        "this case needs more than N + 1 rounds; if it converged, the bound in 03 §5 can tighten"
    );
    round(&mut devs, &ordered(n, &keys[0]));
    all_same(&devs).unwrap();
    for v in &devs {
        assert!(v.get(id).unwrap().removed_fields.len() <= FIELD_TOMBSTONE_CAP);
    }
}
