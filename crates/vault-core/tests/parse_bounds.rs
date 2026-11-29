//! Bounds on what a file can make the parser allocate before any key is used (security
//! review 2026-11-28 L-28 and the review of the unknown-key rules; 01 §1, §9).
//!
//! `LockedVault::parse` walks the CBOR heads of the plaintext first, allocating nothing,
//! and refuses as `Malformed`:
//!
//! - a header longer than `MAX_HEADER_LEN`;
//! - an indefinite-length header map or body array (no build of this project wrote one);
//! - a body array that declares more records than `body_len / MIN_RECORD_LEN`;
//! - unknown entries of one plaintext map past `MAX_UNKNOWN_BYTES`, `MAX_UNKNOWN_ITEMS` or
//!   `MAX_UNKNOWN_DEPTH`, and of the whole file past `MAX_UNKNOWN_ITEMS_PER_FILE`.
//!
//! Each bound is tested at its edge (just inside parses, just outside is `Malformed`), the
//! hostile shapes of the review are refused by the walk itself (the message is one only
//! the walk produces, so nothing was decoded), and what must keep working keeps working:
//! every fixture (also `fixtures.rs`), a header with 200 enclave slots, known keys in any
//! spelling, and decrypted payloads of any size, which are authenticated and not capped.

mod common;

use ciborium::Value;
use common::*;
use vault_core::format::{
    Header, MAX_HEADER_LEN, MAX_UNKNOWN_BYTES, MAX_UNKNOWN_DEPTH, MAX_UNKNOWN_ITEMS,
    MAX_UNKNOWN_ITEMS_PER_FILE, MIN_RECORD_LEN, VaultFile,
};
use vault_core::{Field, FieldKind, Item, LockedVault, SecretVec, VaultError};

const FIXTURE_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
const V1_BASIC: &[u8] = include_bytes!("fixtures/v1-basic.vault");
const V1_FORWARD: &[u8] = include_bytes!("fixtures/v1-forward.vault");
const V3_BASIC: &[u8] = include_bytes!("fixtures/v3-basic.vault");

fn t(s: &str) -> Value {
    Value::Text(s.to_owned())
}

fn int(n: i64) -> Value {
    Value::Integer(n.into())
}

fn header_len(bytes: &[u8]) -> usize {
    u32::from_be_bytes(bytes[6..10].try_into().unwrap()) as usize
}

/// The `Malformed` text both parsers give for `bytes`. Every message of the bounds is
/// short and carries no file content.
fn refused(bytes: &[u8]) -> String {
    let both = [
        LockedVault::parse(bytes).map(|_| ()),
        VaultFile::parse(bytes).map(|_| ()),
    ];
    let mut texts = both.into_iter().map(|result| match result {
        Err(VaultError::Malformed(msg)) => msg,
        other => panic!("expected Malformed, got {other:?}"),
    });
    let msg = texts.next().unwrap();
    assert_eq!(texts.next().unwrap(), msg);
    assert!(msg.chars().count() < 100, "{msg}");
    msg
}

fn accepted(bytes: &[u8]) -> VaultFile {
    LockedVault::parse(bytes).unwrap_or_else(|e| panic!("refused: {e}"));
    VaultFile::parse(bytes).unwrap()
}

/// `bytes` with `entries` at `sites`, exactly as given (nothing canonicalised).
fn planted(bytes: &[u8], sites: &[RawSite], entries: &[(Value, Value)]) -> Vec<u8> {
    let mut raw = RawFile::read(bytes);
    for site in sites {
        raw.plant(*site, entries);
    }
    raw.to_bytes_spelled(0)
}

/// A CBOR head of `major` with argument `n`, minimal.
fn head(major: u8, n: u64) -> Vec<u8> {
    let m = major << 5;
    match n {
        0..24 => vec![m | n as u8],
        24..0x100 => vec![m | 24, n as u8],
        0x100..0x1_0000 => [&[m | 25][..], &(n as u16).to_be_bytes()].concat(),
        0x1_0000..0x1_0000_0000 => [&[m | 26][..], &(n as u32).to_be_bytes()].concat(),
        _ => [&[m | 27][..], &n.to_be_bytes()].concat(),
    }
}

/// `count` copies of `item` behind an array head: the shape of the review's hostile files.
fn array_of(count: usize, item: &[u8]) -> Vec<u8> {
    let mut out = head(4, count as u64);
    for _ in 0..count {
        out.extend_from_slice(item);
    }
    out
}

/// The header of `clean` followed by `body` instead of its own.
fn with_body(clean: &[u8], body: &[u8]) -> Vec<u8> {
    let mut out = clean[..10 + header_len(clean)].to_vec();
    out.extend_from_slice(body);
    out
}

/// `clean` with its header bytes replaced by `header`.
fn with_header(clean: &[u8], header: &[u8]) -> Vec<u8> {
    let mut out = clean[..6].to_vec();
    out.extend_from_slice(&u32::try_from(header.len()).unwrap().to_be_bytes());
    out.extend_from_slice(header);
    out.extend_from_slice(&clean[10 + header_len(clean)..]);
    out
}

/// A hand-made item record of the right shape: the five known keys, `ct_len` bytes of
/// ciphertext, then `extra` entries.
fn item_record(i: u64, ct_len: usize, extra: &[(Value, Value)]) -> Value {
    let mut id = vec![0u8; 16];
    id[8..].copy_from_slice(&i.to_be_bytes());
    let mut entries = vec![
        (t("t"), t("item")),
        (t("id"), Value::Bytes(id)),
        (t("modified_at"), int(1)),
        (t("nonce"), Value::Bytes(vec![7; 24])),
        (t("ct"), Value::Bytes(vec![9; ct_len])),
    ];
    entries.extend_from_slice(extra);
    Value::Map(entries)
}

fn manifest_record(ct_len: usize) -> Value {
    Value::Map(vec![
        (t("t"), t("manifest")),
        (t("nonce"), Value::Bytes(vec![7; 24])),
        (t("ct"), Value::Bytes(vec![9; ct_len])),
    ])
}

// ---------------------------------------------------------------------------------------
// Header length
// ---------------------------------------------------------------------------------------

/// The unstamped fixture with its header padded to exactly `total` bytes by opaque slots,
/// each holding one byte string inside the per-map cap.
fn header_of(total: usize) -> Vec<u8> {
    let slot = |i: u8, pad: usize| {
        Value::Map(vec![
            (t("id"), Value::Bytes(vec![i; 16])),
            (t("kind"), t("pad")),
            (t("p"), Value::Bytes(vec![0; pad])),
        ])
    };
    let build = |last: usize| {
        let mut raw = RawFile::read(unstamped_bytes());
        let slots = raw
            .header
            .iter_mut()
            .find(|(k, _)| k.as_text() == Some("slots"));
        let Value::Array(slots) = &mut slots.unwrap().1 else {
            panic!("slots array");
        };
        for i in 0..17 {
            slots.push(slot(i, 60_000));
        }
        slots.push(slot(17, last));
        raw.to_bytes()
    };
    // The byte-string head keeps its width between 256 and 65,535 bytes, so one
    // correction lands exactly.
    let first = build(1_000);
    let last = 1_000 + total - header_len(&first);
    assert!((256..60_000).contains(&last), "{last}");
    let file = build(last);
    assert_eq!(header_len(&file), total);
    file
}

#[test]
fn a_header_of_exactly_the_cap_parses_and_one_byte_more_is_malformed() {
    assert_eq!(MAX_HEADER_LEN, 1 << 20);
    let at_cap = header_of(MAX_HEADER_LEN);
    let file = accepted(&at_cap);
    assert_eq!(file.header.slots.len(), 19);
    // It is a real vault: the unstamped fixture, which still opens (the padding slots are
    // opaque slots of a never-stamped header and are dropped by the unlock).
    let v = unlock(&at_cap).unwrap();
    assert_eq!(v.slots().count(), 1);
    assert!(header_len(&v.serialize()) < 1024);

    let over = header_of(MAX_HEADER_LEN + 1);
    assert_eq!(
        refused(&over),
        "header: 1048577 bytes, more than the 1048576 this build reads"
    );
    let header = &over[10..10 + MAX_HEADER_LEN + 1];
    assert!(matches!(
        Header::from_bytes(header, 1),
        Err(VaultError::Malformed(_))
    ));
    assert!(Header::from_bytes(&at_cap[10..10 + MAX_HEADER_LEN], 1).is_ok());
    // `header_len` past the end of the file is still `Truncated`, whatever it claims.
    let mut lying = unstamped_bytes().to_vec();
    lying[6..10].copy_from_slice(&u32::MAX.to_be_bytes());
    assert_eq!(
        LockedVault::parse(&lying).unwrap_err(),
        VaultError::Truncated
    );
}

/// The largest header this project has produced: a vault with 200 enclave slots (a
/// vault-sync test builds one). It is a fiftieth of the cap, parses, and opens through the
/// password and through the last slot.
#[test]
fn a_header_with_200_enclave_slots_is_far_inside_the_cap() {
    let mut v = new_vault();
    populate(&mut v, 2);
    let kek = SecretVec::new(vec![0x5A; 32]);
    let stamp = v.header().slots_stamp();
    let ids: Vec<_> = (0..200)
        .map(|i| v.add_enclave_slot(&kek, stamp + 1 + i))
        .collect();
    let bytes = v.serialize();
    let len = header_len(&bytes);
    assert!((16 * 1024..MAX_HEADER_LEN / 32).contains(&len), "{len}");
    let locked = LockedVault::parse(&bytes).unwrap();
    assert_eq!(locked.slots().count(), 201);
    assert_vaults_eq(&locked.unlock(&pw()).unwrap(), &v);
    assert!(locked.unlock_with_kek(ids[199], &kek).is_ok());
}

// ---------------------------------------------------------------------------------------
// Body: record count, definite length
// ---------------------------------------------------------------------------------------

/// `MIN_RECORD_LEN` is 64 because the smallest record that can pass its AEAD check is the
/// manifest record of an empty vault, 65 bytes (pinned here on a file this build writes).
/// A one-record body of exactly 64 bytes parses; at 63 the declared count cannot fit.
#[test]
fn the_declared_record_count_must_fit_the_body() {
    assert_eq!(MIN_RECORD_LEN, 64);
    let empty = new_vault().serialize();
    let body = &empty[10 + header_len(&empty)..];
    assert_eq!(body.len(), 1 + 65, "array head and the smallest manifest");
    accepted(&empty);

    let one = |ct_len: usize| {
        let body = spell(&Value::Array(vec![manifest_record(ct_len)]), 0);
        with_body(&empty, &body)
    };
    assert_eq!(one(16).len() - 10 - header_len(&empty), 1 + 64);
    accepted(&one(16));
    assert_eq!(refused(&one(15)), "body: 1 records declared in 63 bytes");

    // Item records of the right shape with an empty ciphertext are 77 bytes each: any
    // number of them fits.
    let items = (0..500).map(|i| item_record(i, 0, &[]));
    let mut records: Vec<Value> = items.collect();
    records.push(manifest_record(17));
    let file = with_body(&empty, &spell(&Value::Array(records), 0));
    assert_eq!(accepted(&file).items.len(), 500);

    // A count that lies: the review's L-28 shape (an array of one-byte items), scaled
    // down, and the largest count there is.
    let l28 = with_body(&empty, &array_of(2_000_000, &[0x00]));
    assert_eq!(
        refused(&l28),
        "body: 2000000 records declared in 2000000 bytes"
    );
    let mut max = vec![0x9b];
    max.extend_from_slice(&u64::MAX.to_be_bytes());
    max.extend_from_slice(body);
    assert!(refused(&with_body(&empty, &max)).starts_with("body: 18446744073709551615 "));
    // An honest count with bytes left over is still the old error.
    let mut trailing = body.to_vec();
    trailing.push(0x00);
    assert_eq!(
        refused(&with_body(&empty, &trailing)),
        "body: 1 trailing bytes after CBOR item"
    );
}

/// The header map and the body array must be definite-length; every build of this project
/// wrote them so, and every fixture has them so. Indefinite-length maps and arrays further
/// in are read as before.
#[test]
fn indefinite_length_at_the_top_levels_is_malformed_and_fine_further_in() {
    let mut names: Vec<_> = std::fs::read_dir(FIXTURE_DIR)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "vault"))
        .collect();
    names.sort();
    assert!(names.len() >= 13);
    for path in names {
        let bytes = std::fs::read(&path).unwrap();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        let clean = accepted(&bytes);
        let header = &bytes[10..10 + header_len(&bytes)];
        let body = &bytes[10 + header_len(&bytes)..];
        // Small definite containers: one head byte each.
        assert_eq!(header[0] >> 5, 5, "{name}");
        assert_eq!(body[0] >> 5, 4, "{name}");
        assert!(header[0] & 0x1f < 24 && body[0] & 0x1f < 24, "{name}");

        let indefinite = |item: &[u8], open: u8| [&[open][..], &item[1..], &[0xff]].concat();
        let open_header = with_header(&bytes, &indefinite(header, 0xbf));
        assert_eq!(refused(&open_header), "header: indefinite-length map");
        let open_body = with_body(&bytes, &indefinite(body, 0x9f));
        assert_eq!(refused(&open_body), "body: indefinite-length array");

        // Inside: the kdf map, the slots array, each slot and each record written
        // indefinite-length give the same file.
        let mut raw = RawFile::read(&bytes);
        let reopen = |v: &Value, open: u8| verbatim(&indefinite(&spell(v, 0), open));
        for (key, value) in &mut raw.header {
            match key.as_text() {
                Some("kdf") => *value = reopen(value, 0xbf),
                Some("slots") => {
                    let Value::Array(slots) = value else {
                        panic!("slots array");
                    };
                    let inner: Vec<Value> = slots.iter().map(|s| reopen(s, 0xbf)).collect();
                    let spelled: Vec<u8> = inner.iter().flat_map(|s| spell(s, 0)).collect();
                    *value = verbatim(&[&[0x9f][..], &spelled, &[0xff]].concat());
                }
                _ => {}
            }
        }
        for record in &mut raw.body {
            *record = reopen(record, 0xbf);
        }
        assert_eq!(accepted(&raw.to_bytes_spelled(0)), clean, "{name}");
    }
}

// ---------------------------------------------------------------------------------------
// Unknown entries of one map
// ---------------------------------------------------------------------------------------

const SITES: [(RawSite, &str); 5] = [
    (RawSite::Header, "header"),
    (RawSite::Kdf, "header.kdf"),
    (RawSite::Slots, "slot"),
    (RawSite::ItemRecords, "record"),
    (RawSite::ManifestRecord, "record"),
];

/// One unknown entry `"x": <byte string>` occupying exactly `encoded` bytes of the file.
fn entry_of(encoded: usize) -> Vec<(Value, Value)> {
    // Key 2 bytes, a three-byte head for 256..=65,535 bytes of content.
    let content = encoded - 2 - 3;
    assert!((256..=65_535).contains(&content));
    vec![(t("x"), Value::Bytes(vec![0xAB; content]))]
}

/// `depth` arrays (or tags) around the integer 0.
fn nested(depth: usize, tags: bool) -> Value {
    (0..depth).fold(int(0), |inner, _| {
        if tags {
            Value::Tag(42, Box::new(inner))
        } else {
            Value::Array(vec![inner])
        }
    })
}

#[test]
fn unknown_entries_of_one_map_are_capped_in_bytes_items_and_depth_at_every_site() {
    assert_eq!(
        (MAX_UNKNOWN_BYTES, MAX_UNKNOWN_ITEMS, MAX_UNKNOWN_DEPTH),
        (65_536, 4_096, 16)
    );
    // Key, array and its elements: 2 + n items.
    let items = |n: usize| vec![(t("x"), Value::Array(vec![int(0); n]))];
    for (name, bytes) in [("v1-basic", V1_BASIC), ("v3-basic", V3_BASIC)] {
        for (site, ctx) in SITES {
            let what = format!("{name} {site:?}");
            let at = |entries: &[(Value, Value)]| planted(bytes, &[site], entries);

            // Bytes: exactly the cap, one more, and the cap split over two entries.
            let file = accepted(&at(&entry_of(MAX_UNKNOWN_BYTES)));
            assert!(file.to_bytes().len() > MAX_UNKNOWN_BYTES, "{what}");
            assert_eq!(
                refused(&at(&entry_of(MAX_UNKNOWN_BYTES + 1))),
                format!("{ctx}: unknown entries exceed 65536 bytes"),
                "{what}"
            );
            let mut two = entry_of(MAX_UNKNOWN_BYTES - 300);
            two.push((t("y"), Value::Bytes(vec![0; 300 - 2 - 3])));
            accepted(&at(&two));
            two.push((int(1), int(2)));
            assert_eq!(
                refused(&at(&two)),
                format!("{ctx}: unknown entries exceed 65536 bytes"),
                "{what}"
            );

            // Items: exactly the cap, one more, and the cap spread over many entries.
            accepted(&at(&items(MAX_UNKNOWN_ITEMS - 2)));
            assert_eq!(
                refused(&at(&items(MAX_UNKNOWN_ITEMS - 1))),
                format!("{ctx}: unknown entries exceed 4096 items"),
                "{what}"
            );
            let pairs = |n: i64| -> Vec<(Value, Value)> {
                (0..n).map(|i| (int(1_000 + i), Value::Null)).collect()
            };
            accepted(&at(&pairs(MAX_UNKNOWN_ITEMS as i64 / 2)));
            assert_eq!(
                refused(&at(&pairs(MAX_UNKNOWN_ITEMS as i64 / 2 + 1))),
                format!("{ctx}: unknown entries exceed 4096 items"),
                "{what}"
            );

            // Depth: sixteen arrays or tags around a scalar, as a value and as a key.
            let deep = format!("{ctx}: unknown entry nested deeper than 16");
            for tags in [false, true] {
                let inside = nested(MAX_UNKNOWN_DEPTH, tags);
                let outside = nested(MAX_UNKNOWN_DEPTH + 1, tags);
                accepted(&at(&[(t("x"), inside.clone())]));
                accepted(&at(&[(inside, t("x"))]));
                assert_eq!(refused(&at(&[(t("x"), outside.clone())])), deep, "{what}");
                assert_eq!(refused(&at(&[(outside, t("x"))])), deep, "{what}");
            }
        }
    }
}

/// What the caps count and what they leave alone: the value of a known key is exempt as
/// long as it holds no array or map, however large and however its key or it is spelled;
/// a known key holding a container is counted like any unknown entry; an opaque slot's
/// own entries are unknown data.
#[test]
fn known_scalar_values_are_exempt_and_everything_else_is_counted() {
    // A ciphertext far larger than the per-map cap, in a file this build wrote.
    let mut v = new_vault();
    let mut item = Item::new("large", device(), 10);
    let notes = secret("n".repeat(300_000));
    item.fields
        .push(Field::new("notes", FieldKind::Notes, notes, 10));
    v.insert(item, 10);
    let bytes = v.serialize();
    let clean = accepted(&bytes);
    assert!(clean.items[0].ct.len() > 4 * MAX_UNKNOWN_BYTES);

    // The same record with the key `ct` and the ciphertext written as indefinite-length
    // strings, and `modified_at` as a bignum: the same file, and it still opens.
    let mut raw = RawFile::read(&bytes);
    let Value::Map(record) = &mut raw.body[0] else {
        panic!("record map");
    };
    for (key, value) in record.iter_mut() {
        match key.as_text() {
            Some("ct") => {
                *key = verbatim(&[0x7f, 0x61, b'c', 0x61, b't', 0xff]);
                let ct = value.as_bytes().unwrap();
                let mut chunks = vec![0x5f];
                for chunk in ct.chunks(1000) {
                    chunks.extend_from_slice(&head(2, chunk.len() as u64));
                    chunks.extend_from_slice(chunk);
                }
                chunks.push(0xff);
                *value = verbatim(&chunks);
            }
            Some("modified_at") => *value = verbatim(&[0xc2, 0x41, 0x0a]),
            _ => {}
        }
    }
    let respelled = raw.to_bytes_spelled(0);
    assert_ne!(respelled, bytes);
    assert_eq!(accepted(&respelled), clean);
    assert_vaults_eq(&unlock(&respelled).unwrap(), &v);

    // `ct` as an array: a small one reaches the typed parser, a large one is refused by
    // the walk as unknown data (the review's shape, in a record).
    let with_ct = |value: Value| {
        let mut raw = RawFile::read(&bytes);
        let Value::Map(record) = &mut raw.body[0] else {
            panic!("record map");
        };
        let ct = record.iter_mut().find(|(k, _)| k.as_text() == Some("ct"));
        ct.unwrap().1 = value;
        raw.to_bytes_spelled(0)
    };
    assert_eq!(
        refused(&with_ct(Value::Array(vec![int(0); 10]))),
        "item.ct: expected bytes"
    );
    assert_eq!(
        refused(&with_ct(verbatim(&array_of(2_000_000, &[0x00])))),
        "record: unknown entries exceed 4096 items"
    );

    // An opaque slot: `id` and `kind` are its known keys, the rest is preserved and so
    // counted. `v1-forward` carries one (three entries, about 90 bytes).
    let opaque_with = |pad: usize| {
        let mut raw = RawFile::read(V1_FORWARD);
        let slots = raw
            .header
            .iter_mut()
            .find(|(k, _)| k.as_text() == Some("slots"));
        let Value::Array(slots) = &mut slots.unwrap().1 else {
            panic!("slots array");
        };
        let Value::Map(opaque) = &mut slots[0] else {
            panic!("slot map");
        };
        assert!(
            opaque
                .iter()
                .any(|(k, v)| k == &t("kind") && v == &t("future-kind"))
        );
        opaque.push((t("pad"), Value::Bytes(vec![0; pad])));
        raw.to_bytes()
    };
    accepted(&opaque_with(60_000));
    assert_eq!(
        refused(&opaque_with(66_000)),
        "slot: unknown entries exceed 65536 bytes"
    );
}

/// The decrypted payload is authenticated: only a holder of the vault key can shape it,
/// and a cap there would let a newer build's larger item lock this build out of the whole
/// vault. Unknown keys far past every plaintext cap are kept through save and unlock.
#[test]
fn unknown_keys_inside_the_encrypted_item_are_not_capped() {
    let mut v = new_vault();
    let mut item = sample_item(1, 10);
    let bulk = Value::Bytes(vec![0xCD; 4 * MAX_UNKNOWN_BYTES]);
    let many = Value::Array(vec![int(7); 4 * MAX_UNKNOWN_ITEMS]);
    let deep = nested(4 * MAX_UNKNOWN_DEPTH, false);
    // In canonical key order, the order a reader hands them back in.
    item.extras = vec![
        (t("x_bulk"), bulk),
        (t("x_deep"), deep),
        (t("x_many"), many),
    ];
    item.fields[0].extras = vec![(t("x_field"), Value::Array(vec![int(1); 10_000]))];
    let id = v.insert(item, 10);
    let reopened = unlock(&v.serialize()).unwrap();
    assert_item_eq(reopened.get(id).unwrap(), v.get(id).unwrap());
    assert_eq!(reopened.get(id).unwrap().extras.len(), 3);
    let again = unlock(&reopened.serialize()).unwrap();
    assert_item_eq(again.get(id).unwrap(), v.get(id).unwrap());
}

// ---------------------------------------------------------------------------------------
// Unknown entries of the whole file
// ---------------------------------------------------------------------------------------

/// The per-map caps do not bound a file of many maps, so the items of all unknown entries
/// of a file are counted together. 256 maps (header, kdf, slot, manifest record and 252
/// item records), each with exactly `MAX_UNKNOWN_ITEMS`, are exactly the file cap and
/// parse; one more unknown entry anywhere is `Malformed`.
#[test]
fn the_unknown_entries_of_a_whole_file_are_capped_in_items() {
    assert_eq!(MAX_UNKNOWN_ITEMS_PER_FILE, 256 * MAX_UNKNOWN_ITEMS);
    let full = vec![(t("x"), Value::Array(vec![int(0); MAX_UNKNOWN_ITEMS - 2]))];
    let build = |one_more: bool| {
        let mut raw = RawFile::read(unstamped_bytes());
        assert_eq!(raw.body.len(), 1, "the empty fixture: manifest only");
        for i in 0..252 {
            raw.body.insert(0, item_record(i, 17, &[]));
        }
        raw.plant(RawSite::Header, &full);
        raw.plant(RawSite::Kdf, &full);
        raw.plant(RawSite::Slots, &full);
        raw.plant(RawSite::ItemRecords, &full);
        raw.plant(RawSite::ManifestRecord, &full);
        if one_more {
            raw.body
                .insert(0, item_record(999, 17, &[(t("y"), int(1))]));
        }
        raw.to_bytes()
    };
    let file = accepted(&build(false));
    assert_eq!(file.items.len(), 252);
    assert!(file.items.iter().all(|r| r.extras.len() == 1));
    assert_eq!(
        refused(&build(true)),
        "record: more than 1048576 items in unknown entries"
    );
}

// ---------------------------------------------------------------------------------------
// The hostile shapes of the review, scaled down
// ---------------------------------------------------------------------------------------

/// The measured files were 57 MiB; these are the same shapes at a few megabytes, still
/// 30 to 500 times past the caps. Each is refused with a message only the walk over the
/// heads produces, so no value tree was built for any of them, wherever in the file the
/// bulk sits.
#[test]
fn the_hostile_shapes_are_refused_by_the_walk_before_anything_is_decoded() {
    let with_header_key = |clean: &[u8], value: &[u8]| {
        let mut raw = RawFile::read(clean);
        raw.header.push((t("x"), verbatim(value)));
        raw.to_bytes_spelled(0)
    };
    let with_record_key = |clean: &[u8], value: &[u8]| {
        let mut raw = RawFile::read(clean);
        let Value::Map(record) = &mut raw.body[0] else {
            panic!("record map");
        };
        record.push((t("x"), verbatim(value)));
        raw.to_bytes_spelled(0)
    };
    // A map of 500,000 entries with five-byte integer keys in descending order.
    let mut big_map = head(5, 500_000);
    for i in (0..500_000u32).rev() {
        big_map.extend_from_slice(&[0x1a]);
        big_map.extend_from_slice(&(0x0100_0000 + i).to_be_bytes());
        big_map.push(0x00);
    }
    let shapes: [(&str, Vec<u8>); 5] = [
        ("one-byte items", array_of(2_000_000, &[0x00])),
        ("empty arrays", array_of(2_000_000, &[0x80])),
        ("one-character strings", array_of(1_000_000, &[0x61, b'a'])),
        ("a map with descending keys", big_map),
        ("arrays nested 100,000 deep", vec![0x81; 100_000]),
    ];
    for (name, clean) in [("v1-basic", V1_BASIC), ("v3-basic", V3_BASIC)] {
        // L-28: the body itself is the array of one-byte items.
        let l28 = with_body(clean, &shapes[0].1);
        assert!(refused(&l28).ends_with("records declared in 2000000 bytes"));
        for (shape, value) in &shapes {
            let what = format!("{name}: {shape}");
            // As the value of one unknown header key: past the header cap when large...
            let msg = refused(&with_header_key(clean, value));
            if value.len() > MAX_HEADER_LEN {
                assert!(msg.ends_with("this build reads"), "{what}: {msg}");
            } else {
                assert_eq!(msg, "header: unknown entry nested deeper than 16", "{what}");
            }
            // ...and under an unknown key of a record, where no length cap applies.
            let msg = refused(&with_record_key(clean, value));
            let by_walk = [
                "record: unknown entries exceed 4096 items",
                "record: unknown entry nested deeper than 16",
            ];
            assert!(by_walk.contains(&msg.as_str()), "{what}: {msg}");
        }
        // Inside the header cap as well: 400,000 one-byte items in 400 KiB.
        let msg = refused(&with_header_key(clean, &array_of(400_000, &[0x00])));
        assert_eq!(msg, "header: unknown entries exceed 4096 items", "{name}");
        // And as the value of known keys of the header and of a slot.
        for key in ["kdf", "slots", "vault_id"] {
            let mut raw = RawFile::read(clean);
            let entry = raw
                .header
                .iter_mut()
                .find(|(k, _)| k.as_text() == Some(key));
            entry.unwrap().1 = verbatim(&array_of(400_000, &[0x00]));
            let msg = refused(&raw.to_bytes_spelled(0));
            assert!(
                msg.ends_with("unknown entries exceed 4096 items"),
                "{name} {key}: {msg}"
            );
        }
    }
}
