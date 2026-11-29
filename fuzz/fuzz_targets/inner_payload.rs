//! The decrypted item payload decoder (`format::decode_item_plain`, public) and the
//! version-aware manifest decoder (`format::decode_manifest_for`, public), fed directly. Every
//! input is decoded under each supported format version (`1..=FORMAT_VERSION`, so a version
//! bump is covered without an edit here; v1 derives missing field ids, later versions require
//! them; from version 4 a manifest entry carries `record_hash`, 01 section 4). The input is the
//! plaintext CBOR itself.
#![no_main]

use libfuzzer_sys::fuzz_target;
use vault_core::format::{
    RECORD_HASH_VERSION, decode_item_plain, decode_manifest_for, encode_item_plain,
    encode_manifest_entries,
};
use vault_core::{FORMAT_VERSION, Uuid, VaultError};

fuzz_target!(|plain: &[u8]| {
    let id = Uuid::from_u128(0x0123_4567_89ab_cdef_0123_4567_89ab_cdef);
    for version in 1..=FORMAT_VERSION {
        match decode_item_plain(plain, id, 1_700_000_000_000, version) {
            Ok(item) => {
                let _ = encode_item_plain(&item);
            }
            Err(VaultError::Malformed(text)) => {
                assert!(text.chars().count() <= 200, "Malformed text too long");
            }
            Err(_) => {}
        }
    }
    for version in 1..=FORMAT_VERSION {
        match decode_manifest_for(version, plain) {
            Ok(entries) => {
                // The shape rule of the version (01 section 4): a hash in every entry from
                // version 4 on, in none below; and what decodes re-encodes to bytes that
                // decode to the same entries.
                for e in &entries {
                    assert_eq!(
                        e.record_hash.is_some(),
                        version >= RECORD_HASH_VERSION,
                        "record_hash presence does not follow the version"
                    );
                }
                let again = decode_manifest_for(version, &encode_manifest_entries(&entries))
                    .expect("an encoded manifest decodes");
                assert_eq!(again, entries, "manifest entries changed over a re-encode");
            }
            Err(VaultError::Malformed(text)) => {
                assert!(text.chars().count() <= 200, "Malformed text too long");
            }
            Err(_) => {}
        }
    }
});
