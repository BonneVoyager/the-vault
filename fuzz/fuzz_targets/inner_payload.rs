//! The decrypted item payload decoder (`format::decode_item_plain`, public) and the
//! version-aware manifest decoder (`format::decode_manifest_for`, public), fed directly. Every
//! input is decoded at `FORMAT_VERSION`, the one version both decoders know (a manifest entry
//! carries `record_hash`, 01 section 4), and under the label 4, which both must refuse with
//! `UnsupportedVersion(4)` whatever the input. The input is the plaintext CBOR itself.
//! 2026-12-23 (removal of formats 1 to 4, package 5c): the versions 1 to 4 legs removed.
//! 2026-12-23 (package 11e): the codec holds the format 5 shapes only; the range
//! `VALUE_ID_VERSION..=FORMAT_VERSION` and the `RECORD_HASH_VERSION` comparison are gone.
#![no_main]

use libfuzzer_sys::fuzz_target;
use vault_core::format::{
    decode_item_plain, decode_manifest_for, encode_item_plain_for, encode_manifest_entries,
};
use vault_core::{FORMAT_VERSION, Uuid, VaultError};

fuzz_target!(|plain: &[u8]| {
    let id = Uuid::from_u128(0x0123_4567_89ab_cdef_0123_4567_89ab_cdef);
    let at = 1_700_000_000_000;
    // Another label is refused before the payload is looked at, by both decoders.
    assert_eq!(
        decode_item_plain(plain, id, at, 4).err(),
        Some(VaultError::UnsupportedVersion(4)),
        "the item decoder read a payload under the label 4"
    );
    assert_eq!(
        decode_manifest_for(4, plain).err(),
        Some(VaultError::UnsupportedVersion(4)),
        "the manifest decoder read a payload under the label 4"
    );
    let version = FORMAT_VERSION;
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
        Err(other) => assert!(
            !matches!(other, VaultError::UnsupportedVersion(_)),
            "the item decoder refused its own version"
        ),
    }
    match decode_manifest_for(version, plain) {
        Ok(entries) => {
            // The shape rule (01 section 4): a hash in every entry, which the type of
            // `ManifestEntry::record_hash` states since 2026-12-23 (package 12b); and what
            // decodes re-encodes to bytes that decode to the same entries.
            let again = decode_manifest_for(version, &encode_manifest_entries(&entries))
                .expect("an encoded manifest decodes");
            assert_eq!(again, entries, "manifest entries changed over a re-encode");
        }
        Err(VaultError::Malformed(text)) => {
            assert!(text.chars().count() <= 200, "Malformed text too long");
        }
        Err(other) => assert!(
            !matches!(other, VaultError::UnsupportedVersion(_)),
            "the manifest decoder refused its own version"
        ),
    }
});
