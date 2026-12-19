//! A fleet of devices on one vault, for the laws of the format 5 merge (`laws5_tests`,
//! `docs/format-5-design.md` §5). Every device opens the same format 4 file under its own
//! device id and clock, writes through the calls `write5_tests::apply` walks, takes in
//! another device's vault or a file one of them saved earlier (one direction only), saves,
//! and at some point upgrades, so a fleet is mixed for a while. Clock steps of 0 to 2 and
//! three values: ties, equal values and values used again are common. Test-only, and
//! in-crate because a vault at 5 exists only here. An id is never printed.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use proptest::prelude::*;

use super::format5_tests::{pw, secret};
use super::merge5_tests::identical;
use super::write5_tests::{Op, apply};
use super::*;
use crate::crypto::{Key32, Keys};
use crate::format::VALUE_ID_VERSION as V5;
use crate::item::{Field, FieldKind, Rev};
use crate::kdf::KdfParams;

/// The file every device starts from, at format 4, with its key (no Argon2 per device).
/// Three items, few so that the devices keep meeting on one: each has a password `f`, a
/// PIN and a text field under fixed ids and `n` records of each secret; the second lost
/// one to a deletion (a legacy stamp), the third is in the trash with all it holds.
static BASE: LazyLock<(Vec<u8>, Key32)> = LazyLock::new(|| {
    let mut v = UnlockedVault::create(&pw(), KdfParams::for_tests(), Uuid::from_u128(0xD));
    let kinds = [FieldKind::Password, FieldKind::Pin, FieldKind::Text];
    for n in 1..=3u32 {
        let mut item = Item::new("item", Uuid::nil(), 1_000);
        item.id = Uuid::from_u128(n.into());
        for (name, kind) in ["f", "pin", "user"].into_iter().zip(kinds) {
            let mut field = Field::new(name, kind, secret("a"), 1_000);
            field.id = Uuid::from_u128((16 * n + item.fields.len() as u32).into());
            item.fields.push(field);
        }
        let id = v.insert(item, 1_000);
        for at in 0..n {
            let value = ["b", "", "a"][at as usize % 3];
            for name in ["f", "pin"] {
                let now = 2_000 + Millis::from(at);
                v.set_field_named(id, name, secret(value), now).unwrap();
            }
        }
        match n {
            2 => v.remove_history_entry(id, 2_000, 3_000).unwrap(),
            3 => v.delete(id, 4_000).unwrap(),
            _ => {}
        }
    }
    (v.serialize(), v.keys.vault_key.clone())
});

fn read(bytes: &[u8], key: &Key32, device: Uuid) -> UnlockedVault {
    let file = VaultFile::parse_up_to(bytes, V5).unwrap();
    let unlocked = LockedVault { file }.unlock_with_vault_key(key.clone(), false, None);
    let mut v = unlocked.unwrap();
    v.set_device_id(device);
    v
}

/// The vault as its saved file reads back: every step of an unlock but Argon2.
pub(super) fn reopen(v: &UnlockedVault) -> UnlockedVault {
    read(&v.serialize(), &v.keys.vault_key, v.device_id)
}

/// The vault as held in memory, for a merge that must not touch the original.
pub(super) fn copy(v: &UnlockedVault) -> UnlockedVault {
    UnlockedVault {
        header: v.header.clone(),
        keys: Keys::from_vault_key(v.keys.vault_key.clone(), v.header.vault_id),
        device_id: v.device_id,
        items: v.items.clone(),
        record_extras: v.record_extras.clone(),
        manifest_extras: v.manifest_extras.clone(),
    }
}

/// One step: `(what, device, other, call)`. `what` 0 to 4: `call` on the device (its marker
/// plant, op 4, only at format 5); 5: the title, favorite or tags of an item, which no
/// call of `apply` writes; 6 to 8: the device takes in another device's vault as it is
/// now; 9: a file saved earlier, by anyone; 10: it saves; 11: it upgrades.
pub(super) type Step = (u8, usize, usize, Op);

/// Up to `len` steps for a fleet of any size, with `calls` the ops of `apply` in use (an
/// op listed twice is drawn twice as often). Two calls in three go to the first item and
/// to its first field, the password: a lineage only grows where the devices keep writing
/// one field. One call in four may set the two top bits, which make an `update` closure
/// drop history entries or give them other ids.
pub(super) fn steps(calls: &'static [u8], len: usize) -> impl Strategy<Value = Vec<Step>> {
    let first = |others: usize| prop_oneof![2 => Just(0usize), 1 => 0..others];
    let bits = prop_oneof![3 => 0u8..64, 1 => any::<u8>()];
    let call = prop::sample::select(calls);
    let call = (call, first(8), first(4), 0usize..3, bits, 0u64..3);
    prop::collection::vec((0u8..12, 0usize..60, 0usize..60, call), 1..len)
}

/// A file a device saved, and every event that device had seen by then (its own included).
pub(super) struct Saved {
    pub(super) vault: UnlockedVault,
    seen: BTreeSet<usize>,
    event: usize,
}

pub(super) struct Fleet {
    pub(super) devices: Vec<UnlockedVault>,
    clocks: Vec<Millis>,
    pub(super) saved: Vec<Saved>,
    /// Everything of [`What`] that happened anywhere, and per device the events its state
    /// descends from: a merge hands them on with the content.
    events: Vec<(What, Uuid)>,
    seen: Vec<BTreeSet<usize>>,
}

impl Fleet {
    /// `count` devices on the base file; device `n` starts its clock `skew >> 2n & 3` ahead.
    pub(super) fn new(count: usize, skew: u64) -> Self {
        let open = |n: usize| read(&BASE.0, &BASE.1, Uuid::from_u128(0xA0 + n as u128));
        Fleet {
            devices: (0..count).map(open).collect(),
            clocks: (0..count).map(|n| 9_999 + (skew >> (2 * n) & 3)).collect(),
            saved: Vec::new(),
            events: Vec::new(),
            seen: vec![BTreeSet::new(); count],
        }
    }

    pub(super) fn at_5(&self, d: usize) -> bool {
        self.devices[d].header.format_version >= V5
    }

    /// The device a step acts on and, for a merge, the vault it takes in with the events
    /// that vault descends from.
    pub(super) fn source(&self, step: &Step) -> (usize, Option<(&UnlockedVault, &Seen)>) {
        let (count, files) = (self.devices.len(), self.saved.len());
        let d = step.1 % count;
        let peer = (d + 1 + step.2 % (count - 1)) % count;
        let file = || &self.saved[step.2 % files];
        let from = match step.0 {
            9 if files > 0 => Some((&file().vault, &file().seen)),
            6..=9 => Some((&self.devices[peer], &self.seen[peer])),
            _ => None,
        };
        (d, from)
    }

    /// Run one step; returns the device it acted on.
    pub(super) fn step(&mut self, step: &Step) -> usize {
        let (d, from) = self.source(step);
        let from = from.map(|(vault, seen)| (copy(vault), seen.clone()));
        let before = self.devices[d].items.clone();
        match (step.0, from) {
            (_, Some((peer, seen))) => {
                self.devices[d].merge_from(&peer).unwrap();
                self.seen[d].extend(seen);
                self.note(d, &before, Some(&peer), None);
            }
            (10, _) => {
                let event = self.record(d, What::Saved, Uuid::nil());
                let (vault, seen) = (reopen(&self.devices[d]), self.seen[d].clone());
                self.saved.push(Saved { vault, seen, event });
            }
            (11, _) => {
                let now = self.clocks[d];
                self.devices[d].upgrade_format_to(V5, &pw(), now).unwrap();
            }
            (5, _) => {
                let (v, (_, item, _, value, bits, tick)) = (&mut self.devices[d], step.3);
                self.clocks[d] += tick;
                let id = v.items.keys().nth(item % v.items.len().max(1)).copied();
                let _ = v.update(id.unwrap_or_default(), self.clocks[d], |i| match bits % 3 {
                    0 => i.title = ["a", "b", ""][value].into(),
                    1 => i.favorite = value > 0,
                    _ => i.tags = vec!["a".into(); value],
                });
            }
            _ => {
                if step.3.0 != 4 || self.at_5(d) {
                    apply(&mut self.devices[d], step.3, &mut self.clocks[d]);
                }
                self.note(d, &before, None, Some(step.3));
            }
        }
        d
    }

    /// Whether the copies of some item, on every device and in every file together, hold
    /// more id markers than the least cap of the merge (256, `five::MARKER_CAP`), so that
    /// some merge may apply it: from there the laws promise nothing (reading 16; measured
    /// in `laws5_tests`).
    pub(super) fn over_the_cap(&self) -> bool {
        let files = self.saved.iter().map(|file| &file.vault);
        let vaults = self.devices.iter().chain(files);
        let mut marked: BTreeMap<Uuid, BTreeSet<&Rev>> = BTreeMap::new();
        for item in vaults.flat_map(|v| v.items.values()) {
            let revs = item.removed_history_ids.iter().map(|marker| &marker.rev);
            marked.entry(item.id).or_default().extend(revs);
        }
        marked.values().any(|revs| revs.len() > 256)
    }
}

// What follows is the bookkeeping of the replay law alone.

type Seen = BTreeSet<usize>;
type Items = BTreeMap<Uuid, Item>;

/// What a step did to an item without leaving a record of what it took, so that an
/// earlier file can bring it back (the replay law's exemptions, design §8). `Saved` marks
/// a file and names no item.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum What {
    Saved,
    /// A write removed a field of a live item.
    FieldRemoved,
    /// A history deletion.
    Deleted,
    /// An `update` closure dropped history entries or gave them other ids: no marker.
    Rewritten,
    /// A history group was at the limit after the step.
    Full,
    /// A tombstone and a live copy met and the live one stayed, or the item was recovered:
    /// the whole-item rule dropped one side's lineage, markers and unsynced values.
    Returned,
    /// The purge took the item or some of its markers, without a stamp.
    Purged,
}

/// Whether one history group of `item` (a live field's, or the shared one) is at the
/// limit: from then on the limit may have cut an entry an earlier file still holds.
pub(super) fn full(item: &Item) -> bool {
    let mut groups: BTreeMap<Option<Uuid>, usize> = BTreeMap::new();
    for entry in &item.history {
        let live = |id: &Uuid| item.field_by_id(*id).is_some();
        *groups.entry(entry.field_id.filter(live)).or_default() += 1;
    }
    groups.values().any(|held| *held >= HISTORY_CAP)
}

impl Fleet {
    fn record(&mut self, d: usize, what: What, item: Uuid) -> usize {
        self.events.push((what, item));
        self.seen[d].insert(self.events.len() - 1);
        self.events.len() - 1
    }

    /// Record what the step did to the items device `d` held before it: a write's own
    /// removals (a merge only hands on the events of its peer), and after any step an item
    /// that came back or holds a full history group.
    fn note(&mut self, d: usize, before: &Items, peer: Option<&UnlockedVault>, call: Option<Op>) {
        let mut found = Vec::new();
        for (id, was) in before {
            let Some(now) = self.devices[d].items.get(id) else {
                found.push((What::Purged, *id));
                continue;
            };
            let theirs = peer.and_then(|p| p.items.get(id));
            let met_tombstone = was.is_deleted() || theirs.is_some_and(Item::is_deleted);
            let lost_field = was.fields.iter().any(|f| now.field_by_id(f.id).is_none());
            let wrote = |ops: &[u8], bits: u8| {
                call.is_some_and(|c| ops.contains(&c.0) && c.4 >= bits) && !identical(was, now)
            };
            let events = [
                (What::Returned, met_tombstone && !now.is_deleted()),
                (What::Full, full(now)),
                (
                    What::FieldRemoved,
                    call.is_some() && !now.is_deleted() && lost_field,
                ),
                (What::Deleted, wrote(&[6, 7, 8], 0)),
                (What::Rewritten, wrote(&[3], 64)),
                (What::Purged, wrote(&[12], 0)),
            ];
            found.extend(events.into_iter().filter(|e| e.1).map(|e| (e.0, *id)));
        }
        for (what, id) in found {
            self.record(d, what, id);
        }
    }

    /// The files saved at format 5 that device `d`, at 5 itself, descends from.
    pub(super) fn replays(&self, d: usize) -> impl Iterator<Item = &Saved> {
        let descends = move |file: &&Saved| {
            let at_5 = file.vault.header.format_version >= V5 && self.at_5(d);
            at_5 && self.seen[d].contains(&file.event)
        };
        self.saved.iter().filter(descends)
    }

    /// Whether device `d` descends from the saved file, at whatever version either is.
    pub(super) fn descends(&self, d: usize, file: &Saved) -> bool {
        self.seen[d].contains(&file.event)
    }

    /// Whether `what` happened to `item` on the way from the saved file to device `d`.
    pub(super) fn since(&self, d: usize, file: &Saved, what: What, item: Uuid) -> bool {
        let mut later = self.seen[d].difference(&file.seen);
        later.any(|event| self.events[*event] == (what, item))
    }

    // For the history laws (`history_laws5_tests`).

    /// Every event `what` of `item`, in the order the fleet ran them.
    pub(super) fn when(&self, what: What, item: Uuid) -> impl Iterator<Item = usize> + '_ {
        let of = move |n: &usize| self.events[*n] == (what, item);
        (0..self.events.len()).filter(of)
    }

    /// Whether device `d` descends from `event`.
    pub(super) fn knows(&self, d: usize, event: usize) -> bool {
        self.seen[d].contains(&event)
    }

    /// Op 1 of `apply` with a value of the caller's (the walk's three values make "was it
    /// kept" unanswerable): `value` written to the password or PIN `apply` would pick, with
    /// the bookkeeping of any write. Where it wrote, if it did.
    pub(super) fn set(&mut self, d: usize, op: Op, value: &str) -> Option<(Uuid, Uuid)> {
        let (before, (_, item, field, _, _, tick)) = (self.devices[d].items.clone(), op);
        self.clocks[d] += tick;
        let v = &mut self.devices[d];
        let id = v.items.keys().nth(item % v.items.len().max(1)).copied()?;
        let fields = &v.items[&id].fields;
        let f = fields.get(field % fields.len().max(1))?;
        let secret_kind = matches!(f.kind, FieldKind::Password | FieldKind::Pin);
        let f = f.id;
        let wrote = secret_kind && v.set_field(id, f, secret(value), self.clocks[d]).is_ok();
        self.note(d, &before, None, Some(op));
        wrote.then_some((id, f))
    }
}
