//! The decrypted item payload decoder (`format::decode_item_plain`, public) and the
//! version-aware manifest decoder (`format::decode_manifest_for`, public), fed directly. Every
//! input is decoded under each supported format version (`1..=FORMAT_VERSION`, so a version
//! bump is covered without an edit here; v1 derives missing field ids, later versions require
//! them; from version 4 a manifest entry carries `record_hash`, 01 section 4). The item
//! payload is also decoded as format 5 (`VALUE_ID_VERSION`), whose codec exists before any
//! file of that version does. The input is the plaintext CBOR itself.
#![no_main]

use libfuzzer_sys::fuzz_target;
use vault_core::format::{
    RECORD_HASH_VERSION, VALUE_ID_VERSION, decode_item_plain, decode_manifest_for,
    encode_item_plain_for, encode_manifest_entries,
};
use vault_core::{FORMAT_VERSION, Uuid, VaultError};

fuzz_target!(|plain: &[u8]| {
    let id = Uuid::from_u128(0x0123_4567_89ab_cdef_0123_4567_89ab_cdef);
    let at = 1_700_000_000_000;
    for version in 1..=FORMAT_VERSION.max(VALUE_ID_VERSION) {
        match decode_item_plain(plain, id, at, version) {
            Ok(item) => {
                // What decodes is written as a payload of the same version that decodes
                // again, to an item that is written as the same bytes. At format 5 a decoded
                // item always carries its ids, so the writer never omits a `rev`.
                let written = encode_item_plain_for(version, &item);
                let again = decode_item_plain(&written, id, at, version)
                    .expect("an encoded item payload decodes");
                assert!(
                    *encode_item_plain_for(version, &again) == *written,
                    "item payload changed over a re-encode at version {version}"
                );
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
