//! The decrypted item payload decoder (`format::decode_item_plain`, public) and the manifest
//! decoder, fed directly. Every input is decoded under each supported format version
//! (`1..=FORMAT_VERSION`, so a version bump is covered without an edit here; v1 derives
//! missing field ids, later versions require them). The input is the plaintext CBOR itself.
#![no_main]

use libfuzzer_sys::fuzz_target;
use vault_core::format::{decode_item_plain, decode_manifest, encode_item_plain};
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
    let _ = decode_manifest(plain);
});
