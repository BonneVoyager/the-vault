//! `unlock_with_key` on a mutated copy of a valid v3, a valid v4 and a valid v5 vault
//! (security review 2026-11-28 I-23; v4 added 2026-11-30 with format 4, M-06; v5 added
//! 2026-12-19 with format 5: `v5-history.vault`, whose items carry value ids, a lineage,
//! id markers, a legacy stamp, a tombstone and a stripped shell).
//!
//! `vault_parse` rarely gets past the header with a real key, because any change to a
//! record breaks its tag. Here the input is a patch list applied to `v3-basic.vault` and,
//! separately, to `v4-basic.vault` and `v5-history.vault` (3 bytes each: u16 LE offset modulo the file length, then
//! an XOR mask; a zero mask is a no-op), so the fuzzer walks the record, manifest (v3 extras
//! digests, v4 record hashes) and extras decoders with each fixture's real key.
//! The base is the committed fixture, not a vault built per process: a fresh vault would carry a
//! random salt and nonces, so a crashing input would not reproduce in another process.
//!
//! `unlock_with_key` must never panic; when it accepts a file, `serialize()` must parse and
//! unlock again, with the same items.
#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use vault_core::format::encode_item_plain_for;
use vault_core::{LockedVault, SecretString, Uuid, VaultError, VaultKeyHandle};

const BASE_V3: &[u8] = include_bytes!("../../crates/vault-core/tests/fixtures/v3-basic.vault");
const BASE_V4: &[u8] = include_bytes!("../../crates/vault-core/tests/fixtures/v4-basic.vault");
const BASE_V5: &[u8] = include_bytes!("../../crates/vault-core/tests/fixtures/v5-history.vault");
const PASSWORD: &str = "correct horse battery staple";

/// The fixture's real vault key: unlocked once per process with the fixture password
/// (`VaultKeyHandle` has no raw-bytes constructor).
fn key_of(base: &[u8]) -> VaultKeyHandle {
    LockedVault::parse(base)
        .expect("fixture parses")
        .unlock(&SecretString::new(PASSWORD.to_owned()))
        .expect("fixture unlocks")
        .export_vault_key()
}

fn bases() -> &'static [(&'static [u8], VaultKeyHandle); 3] {
    static KEYS: OnceLock<[(&'static [u8], VaultKeyHandle); 3]> = OnceLock::new();
    KEYS.get_or_init(|| [BASE_V3, BASE_V4, BASE_V5].map(|base| (base, key_of(base))))
}

fn bounded(err: &VaultError) {
    if let VaultError::Malformed(text) = err {
        assert!(text.chars().count() <= 200, "Malformed text too long");
    }
}

/// Every item as the payload of the vault's own version: from 5 on with its value ids.
fn items_of(vault: &vault_core::UnlockedVault) -> Vec<(Uuid, u64, Vec<u8>)> {
    let version = vault.header().format_version;
    let mut v: Vec<_> = vault
        .items_including_deleted()
        .map(|i| {
            (
                i.id,
                i.modified_at,
                encode_item_plain_for(version, i).to_vec(),
            )
        })
        .collect();
    v.sort();
    v
}

fuzz_target!(|data: &[u8]| {
    for (base, key) in bases() {
        run(base, key, data);
    }
});

fn run(base: &[u8], key: &VaultKeyHandle, data: &[u8]) {
    let mut bytes = base.to_vec();
    for patch in data.as_chunks::<3>().0 {
        let at = usize::from(u16::from_le_bytes([patch[0], patch[1]])) % bytes.len();
        bytes[at] ^= patch[2];
    }
    let locked = match LockedVault::parse(&bytes) {
        Ok(l) => l,
        Err(err) => {
            bounded(&err);
            return;
        }
    };
    let unlocked = match locked.unlock_with_key(key, Uuid::nil()) {
        Ok(u) => u,
        Err(err) => {
            bounded(&err);
            return;
        }
    };
    let saved = unlocked.serialize();
    let again = LockedVault::parse(&saved).expect("a saved vault re-parses");
    let back = again
        .unlock_with_key(key, Uuid::nil())
        .expect("a saved vault unlocks with the same key");
    assert_eq!(
        items_of(&unlocked),
        items_of(&back),
        "items changed over a save"
    );
}
