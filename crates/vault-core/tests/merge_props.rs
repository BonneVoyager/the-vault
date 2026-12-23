//! Property tests of two merge laws that are not about items, over random edit scripts on
//! two or three "devices" with skewed, sometimes backwards-running clocks, on vaults at
//! format 5: the two-merge law (law 6, 02 guarantee 6) and the header and key convergence
//! (law 7). The laws of the format 5 item merge are in-crate (`laws5_tests`,
//! `history_laws5_tests`). Until 2026-12-23 this file also held the laws of the format 4
//! merge (removal of formats 1 to 4, package 5a).
//!
//! Ids are deterministic (derived from small slots) so a shrunk case is reproducible.
//!
//! Set `VAULT_PROPTEST_CASES` (a u32) to override the cases per law for a deeper pass, e.g.
//! `VAULT_PROPTEST_CASES=500 cargo test -p vault-core --test merge_props`. Unset or
//! unparsable values fall back to the default of 24.

mod common;

use std::collections::BTreeMap;
use std::sync::OnceLock;

use common::*;
use proptest::prelude::*;
use proptest::test_runner::FileFailurePersistence;
use vault_core::vault::merge::item_eq;
use vault_core::{
    ExposeSecret, Field, FieldKind, Item, ItemIcon, LockedVault, SecretVec, TamperKind,
    UnlockedVault, Uuid, VaultError,
};

// ---------------------------------------------------------------------------------------
// Scripts
// ---------------------------------------------------------------------------------------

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

fn base_kek() -> SecretVec<u8> {
    SecretVec::new(vec![0x5A; 32])
}

/// The start of every device of the two-merge law: a saved vault of `version` (5: a fresh
/// one) with an `enclave` slot under [`base_kek`], and that slot's id. Devices and every
/// file of the law are opened through the slot, so a case runs no Argon2. Built once.
fn hashed_base(version: u16) -> &'static (Vec<u8>, Uuid) {
    static V5: OnceLock<(Vec<u8>, Uuid)> = OnceLock::new();
    let (cell, start): (_, fn() -> UnlockedVault) = (&V5, new_vault);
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
    ) {
        let version = vault_core::FORMAT_VERSION;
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
    ) {
        // A rotation keeps the version from 4 on, so the fleet stays at the one it starts at.
        let first = new_vault();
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
}
