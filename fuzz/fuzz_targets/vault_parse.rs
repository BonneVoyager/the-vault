//! `LockedVault::parse` on arbitrary bytes, then the read-only accessors and both cheap
//! unlock paths (no Argon2: the header's KDF params are attacker-controlled).
//!
//! `unlock_with_key` uses the real vault keys of `v5-basic.vault` and `v5-from-v4-basic.vault`
//! (unlocked once with the fixture password), so mutants of those seeds that keep their
//! `vault_id` and item records decrypt and reach the inner item/manifest decoders (record
//! hashes, value ids). `VaultKeyHandle` has no constructor from raw bytes, so a fixed all-zero
//! key is not expressible through the public API.
//! 2026-12-23 (removal of formats 1 to 4, package 5c): the keys were those of `v2-basic.vault`
//! and `v4-basic.vault`; both bases moved to format 5 fixtures.
//! 2026-12-23 (package 7a, `MIN_FORMAT_VERSION` = 5): the oracle [`label_rule`]. The seeds
//! still hold the fixtures of formats 1 to 4; they are refused inputs now.
#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use vault_core::format::{PREFIX_LEN, VaultFile};
use vault_core::{
    FORMAT_VERSION, KdfParams, LockedVault, MAGIC, SecretString, SecretVec, Uuid, VaultError,
    VaultKeyHandle,
};

/// Known keys per map the pre-scan walks, mirrored from `Site::known` in
/// `crates/vault-core/src/format.rs` (`scan` module; `KEY_EPOCH` is `"key_epoch"`). The context
/// strings are the ones both the walk and the typed parser use (`Site::ctx`). Update with it.
const WALKED_KNOWN_KEYS: &[(&str, &[&str])] = &[
    (
        "header",
        &[
            "kdf",
            "slots",
            "vault_id",
            "created_at",
            "slots_modified_at",
            "slots_device_id",
            "key_epoch",
        ],
    ),
    ("header.kdf", &["alg", "m_cost", "t_cost", "p_cost", "salt"]),
    (
        "slot",
        &["id", "kind", "nonce", "wrapped_key", "created_at"],
    ),
    ("record", &["t", "id", "modified_at", "nonce", "ct"]),
];

/// The pre-scan refuses a repeated known key with the bare name (`record: duplicate map key
/// "t"`); the typed parser, which runs on the decoded tree, prints the debug form of the
/// decoded key (`record: duplicate map key Text("t")`). The typed form for a known key of a
/// walked map therefore means the walk let a repeat through to be decoded whole (security
/// review 2026-11-30 F1). Only these four contexts are checked: decrypted maps (`item`,
/// `field`, ...) never print the key, and unwalked contexts are not listed.
fn walk_missed_repeat(text: &str) {
    for (ctx, keys) in WALKED_KNOWN_KEYS {
        for key in *keys {
            let typed = format!("{ctx}: duplicate map key Text({key:?})");
            assert!(
                !text.starts_with(&typed),
                "pre-scan missed a repeated known key: {text}"
            );
        }
    }
}

/// Error text that may reach a toast or the CLI stays short (security review 2026-11-28).
fn bounded(err: &VaultError) {
    if let VaultError::Malformed(text) = err {
        assert!(text.chars().count() <= 200, "Malformed text too long");
        walk_missed_repeat(text);
    }
}

/// Only format 5 is read (01 section 1). For every input that has the magic and the whole
/// ten-byte prefix, the version bytes decide alone: a label other than 5 is
/// `UnsupportedVersion` with that label, whatever follows the prefix, and nothing else is;
/// what parses is labelled 5.
fn label_rule(data: &[u8], verdict: &Result<LockedVault, VaultError>) {
    if data.len() < PREFIX_LEN || data[..MAGIC.len()] != MAGIC {
        assert!(
            !matches!(verdict, Ok(_) | Err(VaultError::UnsupportedVersion(_))),
            "a version verdict without a whole prefix"
        );
        return;
    }
    let label = u16::from_be_bytes([data[4], data[5]]);
    match verdict {
        Ok(vault) => {
            assert_eq!(label, FORMAT_VERSION, "a file labelled {label} parsed");
            assert_eq!(vault.header().format_version, FORMAT_VERSION);
        }
        Err(VaultError::UnsupportedVersion(refused)) => {
            assert_eq!(*refused, label, "refused under another label");
            assert_ne!(label, FORMAT_VERSION, "the current label refused");
        }
        Err(_) => assert_eq!(label, FORMAT_VERSION, "label {label} was read past"),
    }
}

const SEED_VAULTS: [&[u8]; 2] = [
    include_bytes!("../../crates/vault-core/tests/fixtures/v5-basic.vault"),
    include_bytes!("../../crates/vault-core/tests/fixtures/v5-from-v4-basic.vault"),
];
const SEED_PASSWORD: &str = "correct horse battery staple";

fn seed_keys() -> &'static [VaultKeyHandle] {
    static KEYS: OnceLock<Vec<VaultKeyHandle>> = OnceLock::new();
    KEYS.get_or_init(|| {
        SEED_VAULTS
            .iter()
            .filter_map(|b| {
                let locked = LockedVault::parse(b).ok()?;
                let unlocked = locked
                    .unlock(&SecretString::new(SEED_PASSWORD.to_owned()))
                    .ok()?;
                Some(unlocked.export_vault_key())
            })
            .collect()
    })
}

fuzz_target!(|data: &[u8]| {
    let keys = seed_keys();
    let verdict = LockedVault::parse(data);
    label_rule(data, &verdict);
    let vault = match verdict {
        Ok(vault) => vault,
        Err(err) => {
            bounded(&err);
            return;
        }
    };
    // 01 section 1: an accepted file re-parses after this build writes it, and the second
    // write is a fixpoint. `LockedVault` exposes no re-emit, so use the `VaultFile` it wraps
    // (same parser, same writer).
    let file = VaultFile::parse(data).expect("LockedVault::parse accepted what VaultFile refuses");
    let once = file.to_bytes();
    let again = match VaultFile::parse(&once) {
        Ok(f) => f,
        Err(err) => {
            bounded(&err);
            panic!("an accepted file does not re-parse after being written: {err}");
        }
    };
    assert_eq!(again.to_bytes(), once, "write is not a fixpoint");
    if let Err(err) = LockedVault::parse(&once) {
        bounded(&err);
        panic!("LockedVault refuses the re-emitted file: {err}");
    }
    let _ = vault.vault_id();
    let _: &KdfParams = vault.kdf_params();
    let header = vault.header();
    let _ = header.digest();
    let _ = header.slots_stamp();
    let _ = header.to_bytes();
    let _ = vault.item_summaries().count();
    let slots: Vec<Uuid> = vault.slots().map(|(id, _kind)| id).collect();
    let zero_kek = SecretVec::new(vec![0u8; 32]);
    for id in slots {
        let _ = vault.unlock_with_kek(id, &zero_kek);
    }
    for key in keys {
        if let Ok(unlocked) = vault.unlock_with_key(key, Uuid::nil()) {
            let _ = unlocked.items_including_deleted().count();
            let _ = unlocked.serialize();
        }
    }
});
