//! Two devices of one vault, a fuzzer-chosen script of public mutations on each, then the
//! merge laws of 03 §5 (security review 2026-12-11 I-40).
//!
//! Base: the committed `v4-basic.vault`, opened per run with `unlock_with_key` and the fixture's
//! real key (Argon2 runs once per process, in a `OnceLock`; the base is a committed file, so a
//! crash reproduces). Input: 2 bytes pick the two device ids (from disjoint pools, so the sides
//! never share one), 2 bytes the clock skew, then up to 24 steps of 5 bytes (op, side, signed
//! clock step, two arguments). Each side has its own clock that may run backwards, and clock
//! steps are small, so same-stamp ties are frequent. Ops: insert, title, tags, set_field,
//! add field (text/password/pin), remove_field, delete, recover, remove_history_entry, add and
//! remove attachment ref, merge from the peer. Mutations that return `Err` are legal outcomes.
//!
//! Laws asserted (the weak, tie-tolerant forms of `tests/merge_props.rs`: the strict laws
//! 1 to 3 give way to "all equal and quiet after 2N rounds" for scripts with a same-stamp
//! tie, and the fuzzer makes ties at will, so this is the law used for every script, N = 2):
//! no panic; after 4 rounds (`a <- b`, `b <- a`) the two vaults are equal (item id,
//! `modified_at`, full plaintext record, tombstones and removal markers included) and one more
//! round reports no change; `serialize()` of each side parses and unlocks with the key;
//! `serialized_len()` and `serialized_len_with(&[], now)` equal `serialize().len()`.
//!
//! Format 5 (`docs/format-5-design.md` section 5). The high bit of each device byte opens
//! that side from the base after `upgrade_format` (done once per process, then saved), so a
//! run has both sides, one side or neither upgraded. Items are compared as payloads of
//! the vault's version, ids included. When either side is at `VALUE_ID_VERSION` or above,
//! the pair as the script left it must also merge exactly (laws 1 and 2 of the design,
//! which have no tie exemption at 5): `a <- b` and `b <- a`, on copies, hold equal items,
//! and the result merged with either input again changes at most once (a restamp), then
//! never. Since `FORMAT_VERSION` is 5 (2026-12-19) `upgrade_format` takes the base to 5, so
//! a run with a high bit set reaches the format 5 item merge; a run with neither side
//! upgraded is the frozen format 4 merge, where the format 5 laws are skipped.
#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use vault_core::attachment::new_ref;
use vault_core::format::{VALUE_ID_VERSION, encode_item_plain_for};
use vault_core::{
    Field, FieldKind, Item, LockedVault, SecretString, UnlockedVault, Uuid, VaultKeyHandle,
};

const BASE: &[u8] = include_bytes!("../../crates/vault-core/tests/fixtures/v4-basic.vault");
const PASSWORD: &str = "correct horse battery staple";
const MAX_STEPS: usize = 24;
const ROUNDS: usize = 4; // 2N with N = 2 devices
/// The stamp the upgraded base's header carries (after every stamp in the fixture).
const UPGRADED_AT: u64 = 1_700_000_001_000;

fn key() -> &'static VaultKeyHandle {
    static KEY: OnceLock<VaultKeyHandle> = OnceLock::new();
    KEY.get_or_init(|| {
        LockedVault::parse(BASE)
            .expect("fixture parses")
            .unlock(&SecretString::new(PASSWORD.to_owned()))
            .expect("fixture unlocks")
            .export_vault_key()
    })
}

/// The base after `upgrade_format`, saved: at `FORMAT_VERSION` (the key is unchanged).
fn upgraded_base() -> &'static [u8] {
    static BYTES: OnceLock<Vec<u8>> = OnceLock::new();
    BYTES.get_or_init(|| {
        let password = SecretString::new(PASSWORD.to_owned());
        let mut vault = LockedVault::parse(BASE)
            .expect("fixture parses")
            .unlock(&password)
            .expect("fixture unlocks");
        vault
            .upgrade_format(&password, UPGRADED_AT)
            .expect("the fixture's password upgrades it");
        vault.serialize()
    })
}

fn open(device: Uuid, upgraded: bool) -> UnlockedVault {
    let base = if upgraded { upgraded_base() } else { BASE };
    LockedVault::parse(base)
        .expect("base parses")
        .unlock_with_key(key(), device)
        .expect("base unlocks with its key")
}

/// An independent copy through a save, same device.
fn copy(v: &UnlockedVault) -> UnlockedVault {
    LockedVault::parse(&v.serialize())
        .expect("a saved vault re-parses")
        .unlock_with_key(key(), v.device_id())
        .expect("a saved vault unlocks with the key")
}

struct Cursor<'a>(&'a [u8]);

impl Cursor<'_> {
    fn u8(&mut self) -> u8 {
        match self.0.split_first() {
            Some((&b, rest)) => {
                self.0 = rest;
                b
            }
            None => 0,
        }
    }
    fn more(&self) -> bool {
        !self.0.is_empty()
    }
}

fn text(n: u8) -> SecretString {
    SecretString::new(format!("v{}", n % 8))
}

fn kind_of(n: u8) -> FieldKind {
    match n % 3 {
        0 => FieldKind::Password,
        1 => FieldKind::Pin,
        _ => FieldKind::Text,
    }
}

fn snapshot(v: &UnlockedVault) -> Vec<(Uuid, u64, Vec<u8>)> {
    let mut out: Vec<_> = v
        .items_including_deleted()
        .map(|i| {
            let payload = encode_item_plain_for(v.header().format_version, i);
            (i.id, i.modified_at, payload.to_vec())
        })
        .collect();
    out.sort();
    out
}

struct Side {
    vault: UnlockedVault,
    clock: u64,
    index: u128,
}

fn step(sides: &mut [Side; 2], op: u8, who: u8, dt: u8, a1: u8, a2: u8) {
    let me = usize::from(who & 1);
    let (lo, hi) = sides.split_at_mut(1);
    let (side, peer) = if me == 0 {
        (&mut lo[0], &hi[0])
    } else {
        (&mut hi[0], &lo[0])
    };
    side.clock = side.clock.saturating_add_signed(i64::from(dt as i8)).max(1);
    let now = side.clock;
    let v = &mut side.vault;
    let ids: Vec<Uuid> = v.items_including_deleted().map(|i| i.id).collect();
    let pick = |sel: u8| (!ids.is_empty()).then(|| ids[usize::from(sel) % ids.len()]);
    // Every error below is a legal outcome of a random script.
    match op % 13 {
        0 => {
            let id = Uuid::from_u128((1 << 64) | (side.index << 8) | u128::from(a1 % 4));
            if v.get(id).is_none() {
                let mut item = Item::new(format!("t{}", a2 % 4), v.device_id(), now);
                item.id = id;
                for (j, kind) in [FieldKind::Text, FieldKind::Password, FieldKind::Pin]
                    .into_iter()
                    .enumerate()
                {
                    let mut f = Field::new(format!("f{j}"), kind, text(a2), now);
                    f.id = Uuid::from_u128((id.as_u128() << 8) | j as u128);
                    item.fields.push(f);
                }
                let _ = v.try_insert(item, now);
            }
        }
        1 => {
            if let Some(id) = pick(a1) {
                let _ = v.update(id, now, |i| i.title = format!("t{}", a2 % 4));
            }
        }
        2 => {
            if let Some(id) = pick(a1) {
                let _ = v.update(id, now, |i| {
                    i.tags = (0..a2 % 3)
                        .map(|t| format!("g{}", a2 >> (t + 2) & 3))
                        .collect();
                });
            }
        }
        3 => {
            if let Some(id) = pick(a1) {
                let fields = &v.get(id).expect("picked").fields;
                if !fields.is_empty() {
                    let fid = fields[usize::from(a2) % fields.len()].id;
                    let _ = v.set_field(id, fid, text(a2 >> 3), now);
                }
            }
        }
        4 => {
            if let Some(id) = pick(a1) {
                let fid = Uuid::from_u128(
                    (2 << 100) | (side.index << 16) | (u128::from(a1) << 8) | u128::from(a2 % 4),
                );
                let _ = v.update(id, now, |i| {
                    if i.field_by_id(fid).is_none() && i.fields.len() < 16 {
                        let mut f = Field::new("added", kind_of(a2 >> 2), text(a2 >> 4), now);
                        f.id = fid;
                        i.fields.push(f);
                    }
                });
            }
        }
        5 => {
            if let Some(id) = pick(a1) {
                let fields = &v.get(id).expect("picked").fields;
                if !fields.is_empty() {
                    let fid = fields[usize::from(a2) % fields.len()].id;
                    let _ = v.remove_field(id, fid, now);
                }
            }
        }
        6 => {
            if let Some(id) = pick(a1) {
                let _ = v.delete(id, now);
            }
        }
        7 => {
            if let Some(id) = pick(a1) {
                let _ = v.recover(id, now);
            }
        }
        8 => {
            if let Some(id) = pick(a1) {
                let history = &v.get(id).expect("picked").history;
                if !history.is_empty() {
                    // At 5 the high bit deletes the one entry by its id; below 5 no entry
                    // has one, so every run there deletes by stamp as before.
                    let entry = &history[usize::from(a2) % history.len()];
                    let (at, rev) = (entry.replaced_at, entry.rev.clone());
                    let _ = match rev.filter(|_| a2 >= 0x80) {
                        Some(rev) => v.remove_history_entry_by_rev(id, &rev, now),
                        None => v.remove_history_entry(id, at, now),
                    };
                }
            }
        }
        9 => {
            if let Some(id) = pick(a1) {
                if let Ok(mut r) = new_ref("a.bin", 0, now) {
                    // Deterministic bytes, so a crash reproduces. The id is per side: ids are
                    // random v4 and never shared by two devices, so one id added on both
                    // sides is not a scenario.
                    r.id = Uuid::from_u128((3 << 100) | (side.index << 8) | u128::from(a2 % 6));
                    *r.key = [a2; 32];
                    r.chunk_nonces = vec![[a2; 24]];
                    let _ = v.add_attachment_ref(id, r, now);
                }
            }
        }
        10 => {
            if let Some(id) = pick(a1) {
                let atts: Vec<Uuid> = v
                    .get(id)
                    .expect("picked")
                    .attachments
                    .iter()
                    .map(|r| r.id)
                    .collect();
                if !atts.is_empty() {
                    let _ = v.remove_attachment_ref(id, atts[usize::from(a2) % atts.len()], now);
                }
            }
        }
        _ => {
            let _ = v.merge_from(&peer.vault);
        }
    }
}

fn check_serialization(v: &UnlockedVault, now: u64) {
    let bytes = v.serialize();
    assert_eq!(v.serialized_len(), bytes.len(), "serialized_len");
    assert_eq!(
        v.serialized_len_with(&[], now).expect("empty extra"),
        bytes.len(),
        "serialized_len_with(&[])"
    );
    let back = LockedVault::parse(&bytes)
        .expect("a saved vault re-parses")
        .unlock_with_key(key(), Uuid::nil())
        .expect("a saved vault unlocks with the key");
    assert_eq!(snapshot(v), snapshot(&back), "items changed over a save");
}

/// Laws 1 and 2 of the format 5 merge on the pair as it stands; nothing below 5, where the
/// tie-tolerant law of the rounds is the one that holds. `assert!`, never `assert_eq!`:
/// the payloads at 5 carry ids, which are not printed.
fn laws_at_5(a: &UnlockedVault, b: &UnlockedVault) {
    let at = a.header().format_version.max(b.header().format_version);
    if at < VALUE_ID_VERSION {
        return;
    }
    let (mut x, mut y) = (copy(a), copy(b));
    x.merge_from(b).expect("same vault");
    y.merge_from(a).expect("same vault");
    assert!(
        snapshot(&x) == snapshot(&y),
        "a <- b and b <- a hold different items"
    );
    // Law 2: the result merged with either input again changes nothing, not even once.
    for (input, name) in [(a, "a"), (b, "b")] {
        let again = x.merge_from(input).expect("same vault").changed();
        assert!(!again, "the merge result changed on {name} merged in again");
    }
}

fuzz_target!(|data: &[u8]| {
    let mut c = Cursor(data);
    let (da, db) = (c.u8(), c.u8());
    let skew = u64::from(u16::from_le_bytes([c.u8(), c.u8()]));
    let a = open(Uuid::from_u128(1 + u128::from(da)), da >= 0x80);
    let b = open(Uuid::from_u128(0x1000 + u128::from(db)), db >= 0x80);
    let base = a
        .items_including_deleted()
        .map(|i| i.modified_at)
        .max()
        .unwrap_or(1);
    let start = base.saturating_sub(300).saturating_add(skew % 600).max(1);
    let mut sides = [
        Side {
            vault: a,
            clock: start,
            index: 0,
        },
        Side {
            vault: b,
            clock: start,
            index: 1,
        },
    ];
    for _ in 0..MAX_STEPS {
        if !c.more() {
            break;
        }
        let (op, who, dt, a1, a2) = (c.u8(), c.u8(), c.u8(), c.u8(), c.u8());
        step(&mut sides, op, who, dt, a1, a2);
    }
    let now = sides[0].clock.max(sides[1].clock);
    for s in &sides {
        check_serialization(&s.vault, s.clock);
    }
    laws_at_5(&sides[0].vault, &sides[1].vault);
    let [x, y] = &mut sides;
    for _ in 0..ROUNDS {
        x.vault.merge_from(&y.vault).expect("same vault");
        y.vault.merge_from(&x.vault).expect("same vault");
    }
    assert_eq!(
        snapshot(&x.vault),
        snapshot(&y.vault),
        "devices differ after {ROUNDS} rounds"
    );
    assert!(
        !x.vault.merge_from(&y.vault).expect("same vault").changed(),
        "a further merge changed a"
    );
    assert!(
        !y.vault.merge_from(&x.vault).expect("same vault").changed(),
        "a further merge changed b"
    );
    check_serialization(&x.vault, now);
    check_serialization(&y.vault, now);
});
