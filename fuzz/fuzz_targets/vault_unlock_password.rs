//! Password unlock of a mutated copy of a committed version 1 or 2 vault (security review
//! 2026-12-11 I-40): the path `vault_parse` (zero KEK) and `vault_unlock_key` (formats 3 and 4)
//! never reach, including the step that drops the slots of a never-stamped pre-3 header that
//! this password did not verify (L-52, finding 25).
//!
//! Input: byte 0 picks the fixture, byte 1 the number of splices, then 3 bytes per splice
//! (slot to copy, kind and what to damage, new id byte) applied through `VaultFile` (an extra
//! slot cloned from the file's own, optionally another kind, id, nonce or wrapped key, and the
//! `slots_modified_at` stamp optionally cleared), then 3-byte patches of the PLAINTEXT header
//! region (u16 LE offset modulo the header length, XOR mask) on the re-emitted bytes. The bases
//! are fixtures with `m=8192,t=1,p=1`, so one Argon2 run is a few milliseconds, and a crash
//! reproduces because the base is a committed file, not a fresh vault.
//!
//! `LockedVault::parse` and `unlock(password)` must never panic. When unlock succeeds:
//! the items equal the fixture's; a header that had no `slots_modified_at` at version < 3 keeps
//! only `password` slots; `serialize()` re-parses and re-unlocks with the password;
//! `serialized_len()` equals `serialize().len()`. Error kinds are not asserted on.
#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use vault_core::format::{Slot, SlotKind, VaultFile, encode_item_plain};
use vault_core::{LockedVault, SecretString, Uuid};

const BASES: [&[u8]; 6] = [
    include_bytes!("../../crates/vault-core/tests/fixtures/v1-basic.vault"),
    include_bytes!("../../crates/vault-core/tests/fixtures/v1-forward.vault"),
    include_bytes!("../../crates/vault-core/tests/fixtures/v1-stamped.vault"),
    include_bytes!("../../crates/vault-core/tests/fixtures/v1-empty.vault"),
    include_bytes!("../../crates/vault-core/tests/fixtures/v2-basic.vault"),
    include_bytes!("../../crates/vault-core/tests/fixtures/v2-meta.vault"),
];
const PASSWORD: &str = "correct horse battery staple";
const MAX_SPLICES: usize = 4;

type Items = Vec<(Uuid, u64, Vec<u8>)>;

fn password() -> SecretString {
    SecretString::new(PASSWORD.to_owned())
}

fn items_of(vault: &vault_core::UnlockedVault) -> Items {
    let mut v: Items = vault
        .items_including_deleted()
        .map(|i| (i.id, i.modified_at, encode_item_plain(i).to_vec()))
        .collect();
    v.sort();
    v
}

/// The fixtures' items, unlocked once per process.
fn expected() -> &'static [Items] {
    static ITEMS: OnceLock<Vec<Items>> = OnceLock::new();
    ITEMS.get_or_init(|| {
        BASES
            .iter()
            .map(|b| {
                let u = LockedVault::parse(b)
                    .expect("fixture parses")
                    .unlock(&password())
                    .expect("fixture unlocks");
                items_of(&u)
            })
            .collect()
    })
}

fn splice(base: &[u8], ops: &[u8]) -> Vec<u8> {
    let Ok(mut file) = VaultFile::parse(base) else {
        return base.to_vec();
    };
    for op in ops.chunks_exact(3) {
        let from = usize::from(op[0]) % file.header.slots.len();
        let Slot::Key(mut slot) = file.header.slots[from].clone() else {
            continue;
        };
        slot.kind = match op[1] & 3 {
            0 => SlotKind::Password,
            1 => SlotKind::Enclave,
            2 => SlotKind::Recovery,
            _ => SlotKind::Other("future".into()),
        };
        // Damage: bit 2 new id, bit 3 flipped nonce, bit 4 flipped wrapped key.
        if op[1] & 4 != 0 {
            let mut id = *slot.id.as_bytes();
            id[0] ^= op[2] | 1;
            slot.id = Uuid::from_bytes(id);
        }
        if op[1] & 8 != 0 {
            slot.nonce[0] ^= op[2] | 1;
        }
        if op[1] & 16 != 0 {
            slot.wrapped_key[0] ^= op[2] | 1;
        }
        if op[1] & 32 != 0 {
            file.header.slots_modified_at = None;
            file.header.slots_device_id = None;
        }
        file.header.slots.push(Slot::Key(slot));
    }
    file.to_bytes()
}

fuzz_target!(|data: &[u8]| {
    let Some((&which, rest)) = data.split_first() else {
        return;
    };
    let Some((&n, rest)) = rest.split_first() else {
        return;
    };
    let idx = usize::from(which) % BASES.len();
    let n = usize::from(n) % (MAX_SPLICES + 1);
    let (ops, patches) = rest.split_at((n * 3).min(rest.len()));
    let mut bytes = splice(BASES[idx], ops);
    // Header region: magic(4) + version(2) + header_len u32 BE, then the header CBOR.
    if bytes.len() >= 10 {
        let hlen = u32::from_be_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]) as usize;
        let region = hlen.min(bytes.len() - 10);
        if region > 0 {
            for p in patches.chunks_exact(3) {
                let at = usize::from(u16::from_le_bytes([p[0], p[1]])) % region;
                bytes[10 + at] ^= p[2];
            }
        }
    }
    let Ok(locked) = LockedVault::parse(&bytes) else {
        return;
    };
    let was_unstamped_legacy =
        locked.header().slots_modified_at.is_none() && locked.header().format_version < 3;
    let Ok(unlocked) = locked.unlock(&password()) else {
        return;
    };
    if was_unstamped_legacy {
        assert!(
            unlocked.slots().all(|(_, k)| k == SlotKind::Password),
            "a non-password slot survived a password unlock of an unstamped pre-3 file"
        );
    }
    assert_eq!(items_of(&unlocked), expected()[idx], "items changed");
    let saved = unlocked.serialize();
    assert_eq!(unlocked.serialized_len(), saved.len(), "serialized_len");
    let again = LockedVault::parse(&saved)
        .expect("a saved vault re-parses")
        .unlock(&password())
        .expect("a saved vault unlocks with the password");
    assert_eq!(
        items_of(&again),
        expected()[idx],
        "items changed over a save"
    );
});
