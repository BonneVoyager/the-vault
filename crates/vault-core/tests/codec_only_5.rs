//! The codec holds the shapes of format 5 only (2026-12-23, package 11e of the removal of
//! formats 1 to 4): what each public function that takes a file's version does with a
//! version other than 5, now that no older shape is left to select.
//!
//! - The decoders that return a `Result` (`Header::from_bytes`, `Header::from_value`,
//!   `decode_item_plain`, `decode_manifest_for`) refuse it as `UnsupportedVersion(version)`
//!   before they look at their input: format 5 data is never returned under another label,
//!   and no input is read by an older rule.
//! - `encode_item_plain_for` cannot fail: a debug build panics, a release build writes the
//!   format 5 payload.
//! - `Header::to_bytes`, `Header::digest` and `VaultFile::to_bytes` take the version from the
//!   public field `Header::format_version` and check nothing: they write the one header
//!   shape and the label as given. So a file written with a lowered label is the file at 5
//!   with two bytes changed, and every parser refuses it.
//! - `record_hash`, `item_record_digest` and `manifest_record_digest` never had the version
//!   in their input and no longer take one (package 12b, 2026-12-23). `vault-app` builds
//!   its Touch ID seal on `record_hash(head, tail)`.
//!
//! The AAD functions (`slot_aad`, `item_aad`, `manifest_aad`) bind the version they are
//! given, for any value; their layouts are pinned in `tests/pins_v5_codec.rs` and in the
//! unit test `aad_layouts`.

mod common;

use ciborium::Value;
use common::*;
use sha2::{Digest, Sha256};
use vault_core::format::{
    self, DIGEST_LEN, ManifestEntry, PREFIX_LEN, VaultFile, decode_item_plain, decode_manifest_for,
    encode_item_plain_for, encode_manifest_entries, extras_digest, item_record_digest,
    manifest_record_digest, record_hash,
};
use vault_core::{Extras, FORMAT_VERSION, Header, Item, LockedVault, Uuid, VaultError};

const FIXTURE_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");

/// Every label but 5 that a `u16` can spell near the range, and the two ends.
const OTHERS: [u16; 8] = [0, 1, 2, 3, 4, 6, 7, u16::MAX];

fn refused(version: u16) -> VaultError {
    VaultError::UnsupportedVersion(version)
}

/// Every committed file at 5, by name.
fn files_at_5() -> Vec<(String, Vec<u8>)> {
    let mut out: Vec<_> = std::fs::read_dir(FIXTURE_DIR)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.ends_with(".vault"))
        .map(|name| {
            let bytes = std::fs::read(format!("{FIXTURE_DIR}/{name}")).unwrap();
            (name, bytes)
        })
        .filter(|(_, bytes)| bytes[4..6] == FORMAT_VERSION.to_be_bytes())
        .collect();
    out.sort();
    assert!(out.len() >= 18, "the committed files at 5: {}", out.len());
    out
}

fn header_bytes(file: &[u8]) -> &[u8] {
    let len = u32::from_be_bytes(file[6..10].try_into().unwrap()) as usize;
    &file[PREFIX_LEN..PREFIX_LEN + len]
}

fn tree(bytes: &[u8]) -> Value {
    ciborium::from_reader(bytes).unwrap()
}

/// An item with history, a `prior` and a removal marker: `v5-basic`'s first.
fn item() -> Item {
    let v = unlock(include_bytes!("fixtures/v5-basic.vault")).unwrap();
    let item = v
        .items_including_deleted()
        .find(|i| !i.history.is_empty())
        .expect("an item with history")
        .clone();
    assert!(item.fields.iter().any(|f| !f.prior.is_empty()));
    item
}

#[test]
fn the_header_decoders_refuse_every_version_but_5() {
    for (name, file) in files_at_5() {
        let stored = header_bytes(&file);
        let at_5 = Header::from_bytes(stored, FORMAT_VERSION).unwrap();
        assert_eq!(at_5.format_version, FORMAT_VERSION, "{name}");
        assert_eq!(
            Header::from_value(tree(stored), FORMAT_VERSION).as_ref(),
            Ok(&at_5),
            "{name}"
        );
        for v in OTHERS {
            assert_eq!(Header::from_bytes(stored, v), Err(refused(v)), "{name}");
            assert_eq!(
                Header::from_value(tree(stored), v),
                Err(refused(v)),
                "{name}"
            );
        }
    }
    // Before the input is looked at: what is no header at all gets the same answer, where
    // version 5 names the damage.
    for garbage in [&b""[..], &[0xff], &[0xa0], &[0x80]] {
        assert!(matches!(
            Header::from_bytes(garbage, FORMAT_VERSION),
            Err(VaultError::Malformed(_))
        ));
        for v in OTHERS {
            assert_eq!(Header::from_bytes(garbage, v), Err(refused(v)));
        }
    }
    for v in OTHERS {
        assert_eq!(Header::from_value(Value::Null, v), Err(refused(v)));
    }
    assert!(matches!(
        Header::from_value(Value::Null, FORMAT_VERSION),
        Err(VaultError::Malformed(_))
    ));
}

/// A header whose `key_epoch` is not 0 is where the versions below 4 read differently
/// (the key stayed among the unknown ones): it is not read that way any more, it is
/// refused.
#[test]
fn a_header_with_an_epoch_is_not_read_by_an_older_rule() {
    let file = include_bytes!("fixtures/v5-from-v4-epoch.vault");
    let stored = header_bytes(file);
    let at_5 = Header::from_bytes(stored, FORMAT_VERSION).unwrap();
    assert_eq!(at_5.key_epoch, 2);
    assert!(at_5.extras.is_empty());
    for v in [1, 2, 3, 4] {
        assert_eq!(Header::from_bytes(stored, v), Err(refused(v)));
    }
}

#[test]
fn the_item_decoder_refuses_every_version_but_5() {
    let item = item();
    let plain = encode_item_plain_for(FORMAT_VERSION, &item);
    let (id, at) = (item.id, item.modified_at);
    let back =
        decode_item_plain(&plain, id, at, FORMAT_VERSION).expect("the payload at 5 decodes at 5");
    assert!(*encode_item_plain_for(FORMAT_VERSION, &back) == *plain);
    for v in OTHERS {
        assert_eq!(decode_item_plain(&plain, id, at, v).err(), Some(refused(v)));
        // Before the payload is looked at.
        assert_eq!(decode_item_plain(b"", id, at, v).err(), Some(refused(v)));
        assert_eq!(
            decode_item_plain(&[0xa0], id, at, v).err(),
            Some(refused(v))
        );
    }
    assert!(matches!(
        decode_item_plain(b"", id, at, FORMAT_VERSION).err(),
        Some(VaultError::Malformed(_))
    ));

    // The payload the versions below 5 held (no `rev` on a field or an entry, no `prior`,
    // no `removed_history_ids`) is not read under its old label, and is damage at 5.
    let Value::Map(mut entries) = tree(&plain) else {
        panic!("ItemPlain is a map")
    };
    entries.retain(|(k, _)| k.as_text() != Some("removed_history_ids"));
    for (key, value) in &mut entries {
        let (Some("fields" | "history"), Value::Array(maps)) = (key.as_text(), value) else {
            continue;
        };
        for map in maps {
            let Value::Map(m) = map else { panic!("a map") };
            m.retain(|(k, _)| !matches!(k.as_text(), Some("rev" | "prior")));
        }
    }
    let mut old = Vec::new();
    ciborium::into_writer(&Value::Map(entries), &mut old).unwrap();
    assert!(!old.windows(4).any(|w| w == b"crev"), "no rev left");
    for v in [1, 2, 3, 4] {
        assert_eq!(decode_item_plain(&old, id, at, v).err(), Some(refused(v)));
    }
    assert!(matches!(
        decode_item_plain(&old, id, at, FORMAT_VERSION).err(),
        Some(VaultError::Malformed(_))
    ));
}

#[test]
fn the_manifest_decoder_refuses_every_version_but_5() {
    let entry = |record_hash, extras_digest| ManifestEntry {
        id: Uuid::from_u128(1),
        modified_at: 5,
        record_hash,
        extras_digest,
    };
    let (hash, digest) = ([0xA1; DIGEST_LEN], [0xB2; DIGEST_LEN]);
    let hashed = [entry(hash, None), entry(hash, Some(digest))];
    let plain = encode_manifest_entries(&hashed);
    assert_eq!(decode_manifest_for(FORMAT_VERSION, &plain).unwrap(), hashed);
    // The entries of versions 1 to 3: a pair, and a pair with a digest in third place.
    // `ManifestEntry` cannot hold a pair (its hash is no longer optional), so that one is
    // raw CBOR; the other has the bytes of an entry at 5 whose hash is that digest.
    let mut pairs = Vec::new();
    let pair = vec![
        Value::Bytes(Uuid::from_u128(1).as_bytes().to_vec()),
        Value::from(5u64),
    ];
    ciborium::into_writer(&Value::Array(vec![Value::Array(pair)]), &mut pairs).unwrap();
    let with_digest = encode_manifest_entries(&[entry(digest, None)]);
    for v in OTHERS {
        for payload in [&plain[..], &pairs, &with_digest, b""] {
            assert_eq!(decode_manifest_for(v, payload), Err(refused(v)));
        }
    }
    // At 5 a pair is damage, and a 32-byte third element is the hash, never the digest.
    assert!(matches!(
        decode_manifest_for(FORMAT_VERSION, &pairs),
        Err(VaultError::Malformed(_))
    ));
    assert_eq!(
        decode_manifest_for(FORMAT_VERSION, &with_digest).unwrap(),
        [entry(digest, None)]
    );
}

/// The encoder cannot refuse: a debug build stops the caller.
#[test]
#[cfg(debug_assertions)]
#[should_panic(expected = "this build writes the format 5 payload only")]
fn the_item_encoder_panics_in_a_debug_build_at_another_version() {
    let _ = encode_item_plain_for(4, &item());
}

/// A release build has no such check: it writes the format 5 payload, the only one.
#[test]
#[cfg(not(debug_assertions))]
fn the_item_encoder_writes_the_payload_of_5_in_a_release_build_at_another_version() {
    let item = item();
    let at_5 = encode_item_plain_for(FORMAT_VERSION, &item);
    for v in OTHERS {
        assert!(*encode_item_plain_for(v, &item) == *at_5);
    }
}

/// `VaultFile::to_bytes` with another label in `header.format_version`: the same bytes
/// with the two label bytes changed (the header too: until 2026-12-23 a label below 4 lost
/// `key_epoch`, which `v5-from-v4-epoch` carries), the same header digest, and a file
/// that both parsers refuse by its label.
#[test]
fn a_file_written_under_another_label_is_a_relabel_that_every_parser_refuses() {
    let mut files = files_at_5();
    let mut fresh = new_vault();
    populate(&mut fresh, 2);
    files.push(("new".to_owned(), fresh.serialize()));
    let mut with_epoch = 0;
    for (name, bytes) in files {
        let file = VaultFile::parse(&bytes).unwrap();
        let written = file.to_bytes();
        let digest = file.header.digest();
        with_epoch += usize::from(file.header.key_epoch != 0);
        for label in OTHERS {
            let mut other = file.clone();
            other.header.format_version = label;
            let lowered = other.to_bytes();
            assert_eq!(lowered, relabel(&written, label), "{name}, label {label}");
            assert_eq!(other.header.to_bytes(), file.header.to_bytes(), "{name}");
            assert_eq!(other.header.digest(), digest, "{name}, label {label}");
            assert_eq!(
                VaultFile::parse(&lowered).err(),
                Some(refused(label)),
                "{name}"
            );
            assert_eq!(
                LockedVault::parse(&lowered).err(),
                Some(refused(label)),
                "{name}"
            );
        }
    }
    assert!(with_epoch >= 1, "a file with a key epoch was among them");
}

#[test]
fn the_hash_and_the_digests_do_not_depend_on_the_version() {
    let (nonce, ct) = ([0x11u8; 24], [0x22u8; 40]);
    let mut input = nonce.to_vec();
    input.extend_from_slice(&ct);
    let sha: [u8; DIGEST_LEN] = Sha256::digest(&input).into();
    let keys: Extras = vec![(Value::Text("zz".into()), Value::Bool(true))];
    let none: Extras = Vec::new();
    // None of the three takes a version any more (package 12b, 2026-12-23; until then
    // each was asked under every label of `OTHERS` and under 5 and answered the same).
    assert_eq!(record_hash(&nonce, &ct), sha);
    assert_eq!(item_record_digest(&keys), Some(extras_digest(&keys)));
    assert_eq!(item_record_digest(&none), None, "absence means none");
    assert_eq!(manifest_record_digest(&keys), extras_digest(&keys));
    assert_eq!(manifest_record_digest(&none), extras_digest(&none));
    // What `vault-app` computes for its Touch ID seal: SHA-256 of a 32-byte salt, split
    // 24 + 8.
    let salt = [0x5Au8; 32];
    let (head, tail) = salt.split_at(24);
    let head: &[u8; 24] = head.try_into().unwrap();
    let expected: [u8; DIGEST_LEN] = Sha256::digest(salt).into();
    assert_eq!(format::record_hash(head, tail), expected);
}
