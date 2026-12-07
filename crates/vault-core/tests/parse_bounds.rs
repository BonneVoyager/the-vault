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
//!   `MAX_UNKNOWN_DEPTH`, and of the whole file past `MAX_UNKNOWN_ITEMS_PER_FILE`;
//! - a known key that appears a second time in its map, and in a record a known key other
//!   than `ct` past those caps when it is longer than this build writes it (bug hunt
//!   2026-11-30, F1).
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
    HEADER_KNOWN_RESERVE, Header, MAX_HEADER_FOREIGN_BYTES, MAX_HEADER_LEN, MAX_SLOTS,
    MAX_UNKNOWN_BYTES, MAX_UNKNOWN_DEPTH, MAX_UNKNOWN_ITEMS, MAX_UNKNOWN_ITEMS_PER_FILE,
    MIN_RECORD_LEN, VaultFile,
};
use vault_core::{
    Field, FieldKind, Item, KdfParams, KeySlot, LockedVault, OpaqueSlot, SecretString, SecretVec,
    Slot, SlotKind, UnlockedVault, Uuid, VaultError,
};

const FIXTURE_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
const V1_BASIC: &[u8] = include_bytes!("fixtures/v1-basic.vault");
const V1_FORWARD: &[u8] = include_bytes!("fixtures/v1-forward.vault");
const V3_BASIC: &[u8] = include_bytes!("fixtures/v3-basic.vault");
const V4_BASIC: &[u8] = include_bytes!("fixtures/v4-basic.vault");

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

/// An opaque slot (kind `pad`, which is as short as a known kind, so only its unknown
/// entry counts) carrying exactly `unknown` bytes of unknown content.
fn pad_slot(i: usize, unknown: usize) -> Slot {
    let id = Uuid::from_u128(0x9A00_0000 + i as u128);
    Slot::Opaque(OpaqueSlot::new(id, "pad", entry_of(unknown)).unwrap())
}

/// Fifteen opaque slots at the per-map byte cap are exactly the room a header has for
/// unknown content: 15 x 65,536 = 983,040 = 1 MiB less the 64 KiB kept for known keys.
/// `short` takes that many bytes off the last one.
fn pad_slots(short: usize) -> Vec<Slot> {
    assert_eq!(MAX_HEADER_FOREIGN_BYTES, 15 * MAX_UNKNOWN_BYTES);
    (0..15)
        .map(|i| pad_slot(i, MAX_UNKNOWN_BYTES - if i == 14 { short } else { 0 }))
        .collect()
}

/// The boundary of the header's size, as it stands since 2026-11-30 (security review of
/// format 4, third round). Until then this test was
/// `a_header_of_exactly_the_cap_parses_and_one_byte_more_is_malformed`: a header padded
/// with unknown content to exactly the 1 MiB length cap parsed. It no longer does. A header
/// may hold at most 983,040 bytes that are not known keys at known sizes
/// (`MAX_HEADER_FOREIGN_BYTES`, the length cap less 64 KiB kept for the known keys): at
/// exactly that it parses, one byte more is `Malformed`, and so is the old padded header.
/// The length cap itself still stands and is checked first, but no header that parses
/// reaches it any more: the longest is 983,040 bytes of unknown content plus the known
/// keys.
#[test]
fn a_header_of_unknown_content_parses_up_to_the_margin_and_not_at_the_length_cap() {
    assert_eq!(MAX_HEADER_LEN, 1 << 20);
    assert_eq!(HEADER_KNOWN_RESERVE, 64 * 1024);
    assert_eq!(MAX_HEADER_FOREIGN_BYTES, 983_040);
    let with = |slots: Vec<Slot>, more: Vec<(Value, Value)>| {
        rewrite(unstamped_bytes(), |f| {
            f.header.slots.extend(slots);
            f.header.extras = more;
        })
    };
    let margin = "header: 983041 bytes of unknown content, more than the 983040 this build reads";

    // Exactly at the margin.
    let at = with(pad_slots(0), Vec::new());
    let file = accepted(&at);
    assert_eq!(file.header.slots.len(), 16);
    assert!(header_len(&at) > MAX_HEADER_FOREIGN_BYTES);
    assert!(header_len(&at) < MAX_HEADER_FOREIGN_BYTES + 1_024);
    // It is a real vault: the unstamped fixture, which still opens (the padding slots are
    // opaque slots of a never-stamped header and are dropped by the unlock).
    let v = unlock(&at).unwrap();
    assert_eq!(v.slots().count(), 1);
    assert!(header_len(&v.serialize()) < 1024);
    assert!(Header::from_bytes(&at[10..10 + header_len(&at)], 1).is_ok());

    // One byte more, wherever it is: an unknown header entry of three bytes beside
    // padding that is two short, and of two bytes beside padding that is one short.
    let three = vec![(int(1), Value::Bytes(vec![0]))];
    let two = vec![(int(1), Value::Null)];
    assert_eq!(refused(&with(pad_slots(2), three)), margin);
    assert_eq!(refused(&with(pad_slots(1), two.clone())), margin);
    accepted(&with(pad_slots(2), two));
    let over = with(pad_slots(1), vec![(int(1), Value::Bytes(vec![0]))]);
    assert!(matches!(
        Header::from_bytes(&over[10..10 + header_len(&over)], 1),
        Err(VaultError::Malformed(_))
    ));
    // In the `kdf` map and in a slot of a known kind it counts the same.
    let in_kdf = rewrite(&with(pad_slots(1), Vec::new()), |f| {
        f.header.kdf_extras = vec![(int(1), Value::Null)];
    });
    assert_eq!(refused(&in_kdf), margin);
    let in_slot = rewrite(&with(pad_slots(1), Vec::new()), |f| {
        f.header.slots[0].as_key_mut().unwrap().extras = vec![(int(1), Value::Null)];
    });
    assert_eq!(refused(&in_slot), margin);

    // What used to be the boundary: unknown content up to the length cap itself.
    let at_cap = header_of(MAX_HEADER_LEN);
    assert_eq!(header_len(&at_cap), MAX_HEADER_LEN);
    let msg = refused(&at_cap);
    assert!(
        msg.ends_with("bytes of unknown content, more than the 983040 this build reads"),
        "{msg}"
    );
    // Past the length cap the length is what is reported, before anything is walked.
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
    // `header_len` past the end of the file is still `Truncated`, whatever it claims.
    let mut lying = unstamped_bytes().to_vec();
    lying[6..10].copy_from_slice(&u32::MAX.to_be_bytes());
    assert_eq!(
        LockedVault::parse(&lying).unwrap_err(),
        VaultError::Truncated
    );
}

/// What counts toward the margin besides unknown entries: a known key that is longer than
/// this build writes it. An opaque slot's `kind` of nine characters or more, its `nonce`,
/// `wrapped_key` and `created_at` at any other size than a known slot's, and a `key_epoch`
/// that is not an integer (an unknown key below version 4) are exempt from the caps of
/// their own map, as every known scalar is, and bounded by the margin instead.
#[test]
fn over_long_values_of_known_keys_count_toward_the_margin() {
    let big = |n: usize| Value::Bytes(vec![0xCD; n]);
    let slot_with = |key: &str, value: Value| {
        let id = Uuid::from_u128(0x9B00_0000);
        Slot::Opaque(OpaqueSlot::new(id, "pad", vec![(t(key), value)]).unwrap())
    };
    for key in ["nonce", "wrapped_key", "created_at"] {
        // Far past the 64 KiB cap of the slot's own map, and fine: a known scalar.
        let fits = rewrite(unstamped_bytes(), |f| {
            f.header.slots.push(slot_with(key, big(900_000)));
        });
        accepted(&fits);
        let over = rewrite(unstamped_bytes(), |f| {
            f.header.slots.push(slot_with(key, big(990_000)));
        });
        assert!(refused(&over).contains("bytes of unknown content"), "{key}");
    }
    let long_kind = |n: usize| {
        rewrite(unstamped_bytes(), |f| {
            let id = Uuid::from_u128(0x9B00_0001);
            let slot = OpaqueSlot::new(id, "k".repeat(n), Vec::new()).unwrap();
            f.header.slots.push(Slot::Opaque(slot));
        })
    };
    accepted(&long_kind(900_000));
    assert!(refused(&long_kind(990_000)).contains("bytes of unknown content"));
    // `key_epoch` below version 4, where the typed parser keeps whatever it is.
    for (name, bytes) in [("v1", V1_BASIC), ("v3", V3_BASIC)] {
        let epoch = |n: usize| planted(bytes, &[RawSite::Header], &[(t("key_epoch"), big(n))]);
        accepted(&epoch(900_000));
        assert!(
            refused(&epoch(990_000)).contains("bytes of unknown content"),
            "{name}"
        );
    }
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
            // Under `slots` the array's elements are slots to the walk, and the slot count
            // stops it at the 257th (until 2026-11-30 the stray items ran into the item
            // cap instead).
            let expected = match key {
                "slots" => "header.slots: more than 256 slots",
                _ => "unknown entries exceed 4096 items",
            };
            assert!(msg.ends_with(expected), "{name} {key}: {msg}");
        }
    }
}

// ---------------------------------------------------------------------------------------
// Known keys: once per map, and in a record only `ct` at any size (bug hunt 2026-11-30 F1)
// ---------------------------------------------------------------------------------------

/// The known keys of each plaintext map, as the typed parser reads them, with the map's
/// context in a `Malformed` text.
const KNOWN: [(RawSite, &str, &[&str]); 5] = [
    (
        RawSite::Header,
        "header",
        &[
            "vault_id",
            "created_at",
            "kdf",
            "slots",
            "slots_modified_at",
            "slots_device_id",
            "key_epoch",
        ],
    ),
    (
        RawSite::Kdf,
        "header.kdf",
        &["alg", "m_cost", "t_cost", "p_cost", "salt"],
    ),
    (
        RawSite::Slots,
        "slot",
        &["id", "kind", "nonce", "wrapped_key", "created_at"],
    ),
    (
        RawSite::ItemRecords,
        "record",
        &["t", "id", "modified_at", "nonce", "ct"],
    ),
    (
        RawSite::ManifestRecord,
        "record",
        &["t", "id", "modified_at", "nonce", "ct"],
    ),
];

/// A byte (major 2) or text (major 3) string of indefinite length, one chunk per byte.
fn chunked(major: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![(major << 5) | 31];
    for byte in content {
        out.extend_from_slice(&[(major << 5) | 1, *byte]);
    }
    out.push(0xff);
    out
}

/// A definite-length byte or text string of `len` bytes.
fn string_of(major: u8, len: usize, fill: u8) -> Vec<u8> {
    let mut out = head(major, len as u64);
    out.resize(out.len() + len, fill);
    out
}

/// `bytes` with the value of `key` in body record `index` replaced by the encoded item
/// `value`, or the entry added when the record has no such key.
fn with_record_value(bytes: &[u8], index: usize, key: &str, value: &[u8]) -> Vec<u8> {
    let mut raw = RawFile::read(bytes);
    let Value::Map(record) = &mut raw.body[index] else {
        panic!("record map");
    };
    match record.iter_mut().find(|(k, _)| k.as_text() == Some(key)) {
        Some(entry) => entry.1 = verbatim(value),
        None => record.push((t(key), verbatim(value))),
    }
    raw.to_bytes_spelled(0)
}

/// Every committed fixture holds each known key at most once per map and parses. One more
/// entry under a known name, in any map, is `Malformed` by the walk itself: the text has
/// the bare name, where the typed parser's duplicate check (which would refuse the same
/// file, but only after decoding the map) prints the decoded key as `Text("...")`. The
/// spelling of the key and the kind of value make no difference: the repeat is decided
/// on the key alone.
#[test]
fn a_known_key_a_second_time_in_its_map_is_refused_by_the_walk_in_every_fixture() {
    let mut paths: Vec<_> = std::fs::read_dir(FIXTURE_DIR)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "vault"))
        .collect();
    paths.sort();
    assert!(paths.len() >= 16);
    for path in paths {
        let bytes = std::fs::read(&path).unwrap();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        let clean = accepted(&bytes);
        for (site, ctx, keys) in KNOWN {
            if site == RawSite::ItemRecords && clean.items.is_empty() {
                continue;
            }
            for key in keys {
                // Two more entries under the name, neither spelled the way a writer
                // spells it, so the map holds the name at least twice whether or not
                // the fixture has the key (the stamp pair, `key_epoch`, a manifest
                // record's `id`).
                let wide = [&[0x78, key.len() as u8][..], key.as_bytes()].concat();
                let pair = |value: &Value| {
                    [
                        (verbatim(&chunked(3, key.as_bytes())), value.clone()),
                        (verbatim(&wide), value.clone()),
                    ]
                };
                for value in [Value::Null, Value::Array(vec![]), Value::Map(vec![])] {
                    assert_eq!(
                        refused(&planted(&bytes, &[site], &pair(&value))),
                        format!("{ctx}: duplicate map key {key:?}"),
                        "{name} {site:?} {value:?}"
                    );
                }
            }
        }
    }
}

/// A name is a known key only in its own map. Every fixture already has `created_at` in
/// the header and in each slot, and `id` and `nonce` in slots and records; here every
/// known name of the *other* maps is planted once into each map: the file parses and the
/// entries are kept as that map's unknown keys. Planted twice they are an ordinary
/// duplicate key, which the walk leaves to the typed parser (its text, not the walk's).
#[test]
fn the_same_name_in_two_different_maps_is_not_a_repeat() {
    for (name, bytes) in [("v1-basic", V1_BASIC), ("v3-basic", V3_BASIC)] {
        for (site, ctx, own) in KNOWN {
            let elsewhere: std::collections::BTreeSet<&str> = KNOWN
                .iter()
                .flat_map(|(_, _, keys)| keys.iter().copied())
                .filter(|key| !own.contains(key))
                .collect();
            assert!(elsewhere.len() >= 10);
            let once: Vec<_> = elsewhere.iter().map(|key| (t(key), int(0))).collect();
            let file = accepted(&planted(bytes, &[site], &once));
            let kept = match site {
                RawSite::Header => &file.header.extras,
                RawSite::Kdf => &file.header.kdf_extras,
                RawSite::Slots => match &file.header.slots[0] {
                    Slot::Key(slot) => &slot.extras,
                    Slot::Opaque(_) => panic!("{name}: a password slot"),
                },
                RawSite::ItemRecords => &file.items[0].extras,
                RawSite::ManifestRecord => &file.manifest.extras,
            };
            assert_eq!(kept.len(), elsewhere.len(), "{name} {site:?}");
            for key in elsewhere {
                let twice = [(t(key), int(0)), (t(key), int(1))];
                assert_eq!(
                    refused(&planted(bytes, &[site], &twice)),
                    format!("{ctx}: duplicate map key Text({key:?})"),
                    "{name} {site:?}"
                );
            }
        }
    }
}

/// The bug hunter's file and its siblings, scaled down from 57 MiB to a few megabytes
/// (the header ones to most of a megabyte, under the header's length cap). Entries under
/// a known key with a scalar value are what no cap counts, so before the fix a map of a
/// million of them passed the walk, was decoded whole (about 80 bytes of value tree per
/// three-byte entry: 1.6 GB for the 57 MiB file) and only then refused as a duplicate.
/// Each is now refused by the walk at the second entry, wherever the bulk sits.
#[test]
fn a_map_of_repeated_known_keys_is_refused_by_the_walk_before_anything_is_decoded() {
    const N: usize = 1_000_000;
    for (name, clean) in [("v1-basic", V1_BASIC), ("v4-basic", V4_BASIC)] {
        let raw = RawFile::read(clean);
        let manifest = raw.body.last().unwrap().clone();
        let with_records = |records: Vec<Value>| {
            let mut raw = raw.clone();
            raw.body = records;
            raw.to_bytes_spelled(0)
        };
        // The hunter's record: a map head declaring N entries, all `"t": 0`.
        let mut all_t = vec![0xba];
        all_t.extend_from_slice(&(N as u32).to_be_bytes());
        all_t.extend(std::iter::repeat_n([0x61, b't', 0x00], N).flatten());
        assert_eq!(all_t.len(), 5 + 3 * N);
        let hostile = with_records(vec![verbatim(&all_t), manifest.clone()]);
        assert_eq!(
            refused(&hostile),
            "record: duplicate map key \"t\"",
            "{name}"
        );
        // The same as the manifest record, the only record of the file.
        assert_eq!(
            refused(&with_records(vec![verbatim(&all_t)])),
            "record: duplicate map key \"t\"",
            "{name}"
        );
        // A record with its five keys intact, then N more `"ct": h''`, also written as an
        // indefinite-length map.
        let Value::Map(intact) = item_record(1, 17, &[]) else {
            unreachable!()
        };
        for indefinite in [false, true] {
            let mut record = if indefinite {
                vec![0xbf]
            } else {
                head(5, (5 + N) as u64)
            };
            for (key, value) in &intact {
                record.extend(spell(key, 0));
                record.extend(spell(value, 0));
            }
            record.extend(std::iter::repeat_n([0x62, b'c', b't', 0x40], N).flatten());
            if indefinite {
                record.push(0xff);
            }
            assert_eq!(
                refused(&with_records(vec![verbatim(&record), manifest.clone()])),
                "record: duplicate map key \"ct\"",
                "{name}"
            );
        }
        // In the header, its `kdf` map and a slot: the length cap bounded these to a
        // megabyte, but the map was decoded whole all the same.
        for (site, ctx, key, count) in [
            (RawSite::Header, "header", "kdf", 150_000),
            (RawSite::Header, "header", "slots", 100_000),
            (RawSite::Header, "header", "created_at", 70_000),
            (RawSite::Kdf, "header.kdf", "alg", 150_000),
            (RawSite::Slots, "slot", "id", 200_000),
        ] {
            let mut raw = raw.clone();
            raw.plant(site, &vec![(t(key), int(0)); count]);
            let file = raw.to_bytes();
            assert!((MAX_HEADER_LEN / 2..MAX_HEADER_LEN).contains(&header_len(&file)));
            let expected = format!("{ctx}: duplicate map key {key:?}");
            assert_eq!(refused(&file), expected, "{name}");
        }
    }
}

/// An element of the body that is not a map has no known keys at all: the walk counts it
/// whole as unknown data of a record, so megabytes or millions of items in one are
/// refused before the decoder sees them, and a small one is the typed parser's.
#[test]
fn a_body_element_that_is_not_a_map_is_counted_whole_as_unknown_data() {
    for (name, clean) in [("v1-basic", V1_BASIC), ("v4-basic", V4_BASIC)] {
        let raw = RawFile::read(clean);
        let with_first = |element: &[u8]| {
            let mut raw = raw.clone();
            raw.body[0] = verbatim(element);
            raw.to_bytes_spelled(0)
        };
        for (element, expected) in [
            (
                string_of(2, 1 << 20, 0),
                "record: unknown entries exceed 65536 bytes",
            ),
            (
                array_of(1_000_000, &[0x00]),
                "record: unknown entries exceed 4096 items",
            ),
            (
                vec![0x81; 100_000],
                "record: unknown entry nested deeper than 16",
            ),
            (array_of(100, &[0x00]), "record: expected a map"),
            (string_of(2, 60_000, 0), "record: expected a map"),
        ] {
            assert_eq!(refused(&with_first(&element)), expected, "{name}");
        }
    }
}

/// Of a record's five known keys only `ct` is exempt from the caps at any size. An entry
/// under `t`, `id`, `modified_at` or `nonce` that is longer than this build writes it is
/// counted as an unknown entry of the record: megabytes there are refused by the walk
/// (in the manifest record, whose typed parser does not read `id` and `modified_at` but
/// preserves them, a 57 MiB `id` used to parse and be held and copied four times over),
/// while a valid value in a wide spelling still opens.
#[test]
fn in_a_record_only_the_ciphertext_is_exempt_at_any_size() {
    const MIB: usize = 1 << 20;
    let over = "record: unknown entries exceed 65536 bytes";
    for (name, clean) in [("v1-basic", V1_BASIC), ("v4-basic", V4_BASIC)] {
        let manifest = RawFile::read(clean).body.len() - 1;
        assert!(manifest > 0, "{name}: an item record");
        // A megabyte of ciphertext parses, as ever (it would fail to decrypt).
        let big_ct = with_record_value(clean, 0, "ct", &string_of(2, MIB, 9));
        assert_eq!(accepted(&big_ct).items[0].ct.len(), MIB);
        // A megabyte under any other known key of an item record, as bytes, as text, as a
        // bignum, as a run of one-byte chunks.
        let tagged = [&[0xc2][..], &string_of(2, MIB, 1)].concat();
        for (key, value) in [
            ("id", string_of(2, MIB, 5)),
            ("id", string_of(3, MIB, b'a')),
            ("t", string_of(3, MIB, b'a')),
            ("nonce", string_of(2, MIB, 7)),
            ("nonce", chunked(2, &vec![7; 100_000])),
            ("modified_at", tagged.clone()),
            ("modified_at", string_of(2, MIB, 0)),
        ] {
            let file = with_record_value(clean, 0, key, &value);
            assert_eq!(refused(&file), over, "{name} item {key}");
        }
        // The same in the manifest record, where `id` and `modified_at` are new entries.
        for (key, value) in [
            ("id", string_of(2, MIB, 5)),
            ("modified_at", string_of(3, MIB, b'a')),
            ("t", string_of(3, MIB, b'a')),
            ("nonce", tagged.clone()),
        ] {
            let file = with_record_value(clean, manifest, key, &value);
            assert_eq!(refused(&file), over, "{name} manifest {key}");
        }
        // Just past the written size the entry is merely counted, and the typed parser
        // has the word.
        let msg = refused(&with_record_value(clean, 0, "id", &string_of(2, 17, 5)));
        assert_eq!(msg, "item.id: expected 16 bytes, got 17", "{name}");
        let wide = with_record_value(clean, 0, "nonce", &string_of(2, 60_000, 5));
        let msg = refused(&wide);
        assert_eq!(msg, "item.nonce: expected 24 bytes, got 60000", "{name}");

        // Counted exactly like an unknown entry. `id` in the manifest record is kept by
        // the typed parser, so the edge shows as parse or no parse: an entry of exactly
        // the byte cap (key 3, head 3) parses and one byte more does not...
        let at = |entries: &[(Value, Value)]| planted(clean, &[RawSite::ManifestRecord], entries);
        let id_of = |len: usize| (t("id"), Value::Bytes(vec![0xAB; len]));
        let file = accepted(&at(&[id_of(MAX_UNKNOWN_BYTES - 6)]));
        assert_eq!(file.manifest.extras.len(), 1, "{name}");
        let one_more = at(&[id_of(MAX_UNKNOWN_BYTES - 5)]);
        assert_eq!(refused(&one_more), over, "{name}");
        // ...and next to unknown entries that fill the item cap, an `id` at the written
        // size costs nothing while one a byte longer is two items too many.
        let mut full = at_item_cap();
        full.push(id_of(16));
        assert_eq!(accepted(&at(&full)).manifest.extras.len(), 2049, "{name}");
        full.pop();
        full.push(id_of(17));
        assert_eq!(
            refused(&at(&full)),
            "record: unknown entries exceed 4096 items",
            "{name}"
        );
        full.remove(0);
        accepted(&at(&full));
    }

    // A file this build wrote, with the known keys of its record in wide spellings: `id`
    // and `nonce` in one-byte chunks (longer than written, so counted, and far inside
    // the caps), the key `t` with a two-byte head. The same file, and it opens.
    let mut v = new_vault();
    v.insert(sample_item(1, 10), 10);
    let bytes = v.serialize();
    let mut raw = RawFile::read(&bytes);
    let Value::Map(record) = &mut raw.body[0] else {
        panic!("record map");
    };
    for (key, value) in record.iter_mut() {
        match key.as_text() {
            Some("id" | "nonce") => *value = verbatim(&chunked(2, value.as_bytes().unwrap())),
            Some("t") => *key = verbatim(&[0x78, 0x01, b't']),
            _ => {}
        }
    }
    let respelled = raw.to_bytes_spelled(0);
    assert!(respelled.len() > bytes.len() + 40);
    assert_eq!(accepted(&respelled), accepted(&bytes));
    assert_vaults_eq(&unlock(&respelled).unwrap(), &v);
}

// ---------------------------------------------------------------------------------------
// What this build saves always parses (security review of format 4, W3)
// ---------------------------------------------------------------------------------------

/// Unknown entries that take a map to exactly one of its caps: 2048 scalar pairs (4096
/// items), or one entry of exactly 65,536 bytes.
fn at_item_cap() -> Vec<(Value, Value)> {
    (0..MAX_UNKNOWN_ITEMS as i64 / 2)
        .map(|i| (int(1_000 + i), Value::Null))
        .collect()
}

fn at_byte_cap() -> Vec<(Value, Value)> {
    entry_of(MAX_UNKNOWN_BYTES)
}

fn other_pw() -> SecretString {
    secret("another password entirely")
}

fn fresh_kdf(salt: u8) -> KdfParams {
    let mut kdf = KdfParams::for_tests();
    kdf.salt = [salt; 32];
    kdf
}

/// The reviewer's case. A version 4 header that sits exactly at an unknown-entry cap
/// (written by a holder of the vault key, as a newer build would) parses at epoch 0. The
/// first rotation adds the known key `key_epoch` to it. While the pre-scan counted that key
/// as an unknown entry, the save that followed was a file this build's own parser refused
/// ("header: unknown entries exceed 4096 items", or "... 65536 bytes"). `key_epoch` is a
/// known scalar for the pre-scan now, so the save parses and opens, with every unknown
/// entry still in it.
#[test]
fn a_v4_header_at_an_unknown_entry_cap_still_parses_after_its_first_rotation() {
    let mut v = new_vault();
    populate(&mut v, 1);
    let base = v.serialize();
    for (cap, entries) in [("items", at_item_cap()), ("bytes", at_byte_cap())] {
        let at_cap = rewrite_with_key(&base, |f| f.header.extras = entries.clone());
        accepted(&at_cap);
        let mut one_more = entries.clone();
        one_more.push((t("x_one_more"), Value::Null));
        let over = rewrite_with_key(&base, |f| f.header.extras = one_more);
        assert!(refused(&over).contains("unknown entries exceed"), "{cap}");

        let mut v = unlock(&at_cap).unwrap();
        v.set_device_id(device());
        assert_eq!((v.key_epoch(), v.header().extras.len()), (0, entries.len()));
        v.rotate_vault_key(&pw(), 1_800_000_000_000).unwrap();
        assert_eq!(v.key_epoch(), 1);
        let saved = v.serialize();
        let file = accepted(&saved);
        assert_eq!(file.header.key_epoch, 1, "{cap}");
        assert_eq!(file.header.extras.len(), entries.len(), "{cap}");
        let reopened = unlock(&saved).unwrap_or_else(|e| panic!("{cap}: {e}"));
        assert_eq!(reopened.header(), v.header(), "{cap}");
        // And on through more rotations, a wider epoch included.
        v.rotate_vault_key(&pw(), 1_800_000_000_001).unwrap();
        accepted(&v.serialize());
    }
    // The epoch at its widest (nine bytes) in a header at the byte cap.
    let widest = rewrite_with_key(&base, |f| {
        f.header.extras = at_byte_cap();
        f.header.key_epoch = u64::MAX - 1;
    });
    let mut v = unlock(&widest).unwrap();
    v.rotate_vault_key(&pw(), 5).unwrap();
    assert_eq!(accepted(&v.serialize()).header.key_epoch, u64::MAX);
}

/// The name is exempt in every version, because the walk does not know the version: in a
/// file below 4, where `key_epoch` is an unknown key, it does not count against the
/// unknown-entry caps either. It is one scalar, bounded by the header cap like the value of
/// every known key, dropped at unlock below version 3 and bound by the manifest at 3.
/// A container under that name is counted like any unknown entry.
#[test]
fn key_epoch_is_a_known_scalar_for_the_pre_scan_in_every_version() {
    let epoch = |value: Value| vec![(t("key_epoch"), value)];
    for (name, bytes) in [("v1-basic", V1_BASIC), ("v3-basic", V3_BASIC)] {
        let mut full = at_item_cap();
        full.extend(epoch(int(7)));
        let file = accepted(&planted(bytes, &[RawSite::Header], &full));
        assert_eq!(file.header.key_epoch, 0, "{name}: not read below 4");
        assert_eq!(file.header.extras.len(), full.len(), "{name}: kept");
        let mut full = at_byte_cap();
        full.extend(epoch(Value::Bytes(vec![0; 100_000])));
        accepted(&planted(bytes, &[RawSite::Header], &full));
        // A container under the name is unknown data.
        let mut full = at_item_cap();
        full.extend(epoch(Value::Array(vec![int(1)])));
        assert_eq!(
            refused(&planted(bytes, &[RawSite::Header], &full)),
            "header: unknown entries exceed 4096 items",
            "{name}"
        );
        // Elsewhere the name is nothing special.
        for site in [RawSite::Kdf, RawSite::Slots, RawSite::ItemRecords] {
            let mut full = at_item_cap();
            full.extend(epoch(int(7)));
            assert!(
                refused(&planted(bytes, &[site], &full)).contains("exceed 4096 items"),
                "{name} {site:?}"
            );
        }
    }
    // Below version 3 the unlock drops it with the other plaintext unknown keys.
    let planted_v1 = planted(V1_BASIC, &[RawSite::Header], &epoch(int(7)));
    let v = unlock(&planted_v1).unwrap();
    assert!(v.header().extras.is_empty());
    assert_eq!(v.key_epoch(), 0);
}

/// A vault whose every plaintext map sits at an unknown-entry cap: the header and the
/// password slot at the item cap, the `kdf` map, the item records and the manifest record
/// at the byte cap (`flip` swaps the two kinds). With `full_slots` the header also holds
/// [`MAX_SLOTS`] slots: the real ones and worthless `enclave` slots (a known kind: every
/// unlock keeps them except the password unlock of a never-stamped file below version 3,
/// which keeps the password slot it verified and nothing else, security scan 2026-12-05
/// finding 25). With `margin` the unknown content of the whole header is brought to
/// exactly [`MAX_HEADER_FOREIGN_BYTES`] by opaque slots. Written by a key holder where the
/// version binds the map, planted where nothing does.
fn file_at_the_caps(base: &[u8], flip: bool, full_slots: bool, margin: bool) -> Vec<u8> {
    fn encoded(entries: &[(Value, Value)]) -> usize {
        let mut out = Vec::new();
        for (k, v) in entries {
            ciborium::into_writer(k, &mut out).unwrap();
            ciborium::into_writer(v, &mut out).unwrap();
        }
        out.len()
    }
    let (first, second) = if flip {
        (at_byte_cap(), at_item_cap())
    } else {
        (at_item_cap(), at_byte_cap())
    };
    let file = VaultFile::parse(base).unwrap();
    let (version, stamped) = (
        file.header.format_version,
        file.header.slots_modified_at.is_some(),
    );
    let bound = |f: &mut VaultFile| {
        f.header.kdf_extras = second.clone();
        let mut unknown = encoded(&first) + encoded(&second);
        for slot in f.header.slots.iter_mut().filter_map(|s| s.as_key_mut()) {
            slot.extras = first.clone();
            unknown += encoded(&first);
        }
        if margin {
            // Opaque slots for the rest of the room: full ones, then one or two for what
            // is left (an entry of `entry_of` is at least 261 bytes).
            let mut left = MAX_HEADER_FOREIGN_BYTES - unknown;
            let mut sizes = Vec::new();
            while left >= MAX_UNKNOWN_BYTES + 600 {
                sizes.push(MAX_UNKNOWN_BYTES);
                left -= MAX_UNKNOWN_BYTES;
            }
            if left > MAX_UNKNOWN_BYTES {
                sizes.push(300);
                left -= 300;
            }
            sizes.push(left);
            for (i, size) in sizes.into_iter().enumerate() {
                f.header.slots.push(pad_slot(i, size));
            }
        }
        if full_slots {
            for i in f.header.slots.len()..MAX_SLOTS {
                f.header.slots.push(garbage_slot(i, SlotKind::Enclave));
            }
        }
    };
    let rest = |f: &mut VaultFile| {
        f.header.extras = first.clone();
        f.manifest.extras = first.clone();
        for record in &mut f.items {
            record.extras = second.clone();
        }
    };
    let bytes = match (version >= 3, stamped) {
        // Version 3 and up: every map is under the manifest.
        (true, _) => rewrite_with_key(base, |f| {
            bound(f);
            rest(f);
        }),
        // A stamped header below 3 has its kdf and slot maps under the v1.1 digest.
        (false, true) => rewrite(&rewrite_with_key(base, bound), rest),
        (false, false) => rewrite(base, |f| {
            bound(f);
            rest(f);
        }),
    };
    accepted(&bytes);
    if margin && !full_slots {
        // Exactly at the margin: one more slot with two bytes of unknown content is over.
        let over = rewrite(&bytes, |f| {
            let id = Uuid::from_u128(0x9C00_0000);
            let slot = OpaqueSlot::new(id, "pad", vec![(int(1), Value::Null)]).unwrap();
            f.header.slots.push(Slot::Opaque(slot));
        });
        assert!(refused(&over).contains("bytes of unknown content"));
    }
    bytes
}

/// The invariant behind the case above, for every header-changing call of the public API:
/// **a vault that this build opened never saves a file that this build refuses to parse**,
/// however close to the unknown-entry caps the file it came from was. Each known key that
/// a mutation can add (the stamp pair on the first save of a never-stamped header,
/// `key_epoch` on the first rotation, an enclave slot's own keys) is exempt from the caps,
/// and no call adds an unknown entry. Run for a never-stamped and a stamped version 1
/// file, a version 2, a version 3 and a version 4 file, each with every plaintext map at a
/// cap, with and without a header that is also full of slots ([`MAX_SLOTS`], where a slot
/// add is refused until one is removed; the never-stamped file opens with its one verified
/// password slot instead, so there the add succeeds), with and without the header's unknown content
/// filled up to exactly the margin ([`MAX_HEADER_FOREIGN_BYTES`], by opaque slots, which
/// every unlock but that of a never-stamped file below version 3 keeps), and for every
/// call alone and all of them in sequence. Every save parses, opens with the password that call left, and holds the same
/// items.
#[test]
fn every_header_mutation_of_a_vault_at_the_caps_saves_a_file_that_parses() {
    type Call = fn(&mut UnlockedVault, &SecretString, u64) -> SecretString;
    let calls: [(&str, Call); 10] = [
        ("plain save", |_, p, _| p.clone()),
        ("insert", |v, p, now| {
            v.insert(sample_item(77, now), now);
            p.clone()
        }),
        ("change_password", |v, p, now| {
            use vault_core::ExposeSecret;
            let new = if p.expose_secret() == PASSWORD {
                other_pw()
            } else {
                pw()
            };
            v.change_password(p, &new, fresh_kdf(now as u8), now)
                .unwrap();
            new
        }),
        ("add_enclave_slot", |v, p, now| {
            let full = v.slots().count() == MAX_SLOTS;
            let added = v.try_add_enclave_slot(&SecretVec::new(vec![0x3C; 32]), now);
            assert_eq!(added.is_err(), full, "refused exactly at the slot cap");
            p.clone()
        }),
        ("add and remove a slot", |v, p, now| {
            // At the slot cap the order is the other way round: room first.
            if v.slots().count() == MAX_SLOTS {
                let (spare, _) = v.slots().find(|(_, k)| *k == SlotKind::Enclave).unwrap();
                v.remove_slot(spare, now).unwrap();
            }
            let id = v
                .try_add_enclave_slot(&SecretVec::new(vec![0x3D; 32]), now + 1)
                .unwrap();
            v.remove_slot(id, now + 2).unwrap();
            p.clone()
        }),
        ("rotate_vault_key", |v, p, now| {
            v.rotate_vault_key(p, now).unwrap();
            p.clone()
        }),
        ("change_password_and_rotate", |v, p, now| {
            v.change_password_and_rotate(p, &other_pw(), fresh_kdf(now as u8 ^ 0x80), now)
                .unwrap();
            other_pw()
        }),
        ("replace_attachment_refs_and_rotate", |v, p, now| {
            v.replace_attachment_refs_and_rotate(&[], p, None, None, now)
                .unwrap();
            p.clone()
        }),
        ("upgrade_format", |v, p, now| {
            v.upgrade_format(p, now).unwrap();
            p.clone()
        }),
        ("merge of a peer with a newer header", |v, p, now| {
            let mut peer = LockedVault::parse(&v.serialize())
                .unwrap()
                .unlock(p)
                .unwrap();
            // A slot change on the peer: one more slot, or one fewer where it is full.
            let kek = SecretVec::new(vec![0x3E; 32]);
            if peer.try_add_enclave_slot(&kek, now + 1_000).is_err() {
                let (spare, _) = peer.slots().find(|(_, k)| *k == SlotKind::Enclave).unwrap();
                peer.remove_slot(spare, now + 1_000).unwrap();
            }
            assert!(v.merge_from(&peer).unwrap().header_updated);
            p.clone()
        }),
    ];
    let mut fresh = new_vault();
    populate(&mut fresh, 1);
    let mut v3 = v3_vault();
    populate(&mut v3, 1);
    let mut stamped_v1 = unlock(&stamped_v1_bytes()).unwrap();
    stamped_v1.set_device_id(device());
    populate(&mut stamped_v1, 1);
    let bases: [(&str, Vec<u8>); 5] = [
        ("v1 never stamped", V1_BASIC.to_vec()),
        ("v1 stamped", stamped_v1.serialize()),
        ("v2", include_bytes!("fixtures/v2-basic.vault").to_vec()),
        ("v3", v3.serialize()),
        ("v4", fresh.serialize()),
    ];
    let check = |v: &UnlockedVault, password: &SecretString, items: usize, ctx: &str| {
        let saved = v.serialize();
        accepted(&saved);
        let reopened = LockedVault::parse(&saved)
            .unwrap()
            .unlock(password)
            .unwrap_or_else(|e| panic!("{ctx}: {e}"));
        assert_eq!(reopened.items_including_deleted().count(), items, "{ctx}");
        assert_eq!(reopened.header(), &VaultFile::parse(&saved).unwrap().header);
    };
    for (name, base) in &bases {
        for (flip, full_slots, margin) in [
            (false, false, false),
            (true, false, false),
            (false, true, false),
            (true, true, false),
            (false, false, true),
            (true, true, true),
        ] {
            let at_caps = file_at_the_caps(base, flip, full_slots, margin);
            let name = format!("{name}, slots full {full_slots}, at the margin {margin}");
            if margin {
                assert!(header_len(&at_caps) > MAX_HEADER_FOREIGN_BYTES, "{name}");
            }
            assert_eq!(
                accepted(&at_caps).header.slots.len() == MAX_SLOTS,
                full_slots,
                "{name}"
            );
            let open = || {
                let mut v = unlock(&at_caps).unwrap();
                v.set_device_id(device());
                v
            };
            let count = open().items_including_deleted().count();
            // Each call on its own, on a vault straight from the file.
            for (i, (call, f)) in calls.iter().enumerate() {
                let ctx = format!("{name}, flip {flip}: {call}");
                let mut v = open();
                let password = f(&mut v, &pw(), 1_800_000_000_000 + i as u64);
                check(&v, &password, count + usize::from(*call == "insert"), &ctx);
            }
            // All of them one after the other on the same vault, a save after each.
            let (mut v, mut password, mut items) = (open(), pw(), count);
            for round in 0..2u64 {
                for (i, (call, f)) in calls.iter().enumerate() {
                    let ctx = format!("{name}, flip {flip}: sequence {round}, {call}");
                    let now = 1_900_000_000_000 + round * 100_000 + i as u64 * 1_000;
                    if *call == "insert" && round > 0 {
                        continue;
                    }
                    password = f(&mut v, &password, now);
                    items += usize::from(*call == "insert");
                    check(&v, &password, items, &ctx);
                }
            }
            assert_eq!(v.header().format_version, vault_core::FORMAT_VERSION);
            assert!(v.key_epoch() >= 4, "{name}: the rotations were counted");
        }
    }
}

/// The one call excluded from the invariant above, as a tested fact:
/// `UnlockedVault::header_extras_mut` hands out the unknown header entries and checks
/// nothing, so pushing past a per-map cap (here the item cap, then the byte cap) and saving
/// writes a file this build's own parser refuses. It is for tests and tools only; within
/// the caps the same call saves a file that parses.
#[test]
fn header_extras_mut_bypasses_the_parse_bounds_and_can_save_a_file_this_build_refuses() {
    let fill = |entries: Vec<(Value, Value)>| {
        let mut v = new_vault();
        populate(&mut v, 1);
        v.header_extras_mut().extend(entries);
        v.serialize()
    };
    accepted(&fill(at_item_cap()));
    accepted(&fill(at_byte_cap()));

    let mut over_items = at_item_cap();
    over_items.push((t("x_one_more"), Value::Null));
    assert_eq!(
        refused(&fill(over_items)),
        "header: unknown entries exceed 4096 items"
    );
    assert_eq!(
        refused(&fill(entry_of(MAX_UNKNOWN_BYTES + 1))),
        "header: unknown entries exceed 65536 bytes"
    );
}

// ---------------------------------------------------------------------------------------
// The slot count (security review of format 4, second round)
// ---------------------------------------------------------------------------------------

/// A `password` slot nobody holds the password of: what anyone can write into a header.
fn garbage_slot(i: usize, kind: SlotKind) -> Slot {
    Slot::Key(KeySlot {
        id: Uuid::from_u128(0x6A00_0000 + i as u128),
        kind,
        nonce: [0x5A; 24],
        wrapped_key: [0xA5; 48],
        created_at: 0,
        extras: Vec::new(),
    })
}

/// `bytes` with garbage slots appended until its header holds `total` slots. A plain edit:
/// what a never-stamped file below version 3 lets anyone do, and enough to ask the parser
/// about any file.
fn with_slots(bytes: &[u8], total: usize, kind: SlotKind) -> Vec<u8> {
    rewrite(bytes, |f| {
        for i in f.header.slots.len()..total {
            f.header.slots.push(garbage_slot(i, kind.clone()));
        }
    })
}

/// A STAMPED version 1 file with one item whose header a holder of the vault key filled
/// with garbage slots of `kind` up to `total`: the slot set is under the v1.1 digest, so a
/// password unlock keeps all of it. (The same slots planted into a never-stamped file are
/// dropped by that unlock, `tests/planted_slots.rs`.) This is the header an older build's
/// blind first save of a planted file leaves, and the way to an open vault below version
/// 3 whose slot list is full.
fn stamped_v1_with_slots(total: usize, kind: SlotKind) -> Vec<u8> {
    let mut v = unlock(&stamped_v1_bytes()).unwrap();
    v.set_device_id(device());
    populate(&mut v, 1);
    let bytes = rewrite_with_key(&v.serialize(), |f| {
        for i in f.header.slots.len()..total {
            f.header.slots.push(garbage_slot(i, kind.clone()));
        }
    });
    let header = accepted(&bytes).header;
    assert!(header.format_version == 1 && header.slots_modified_at.is_some());
    bytes
}

/// The reviewer's file: the never-stamped version 1 fixture with 7,434 worthless
/// `password` slots beside the real one, 7,435 in all, which fill the header to the 1 MiB
/// length cap. It used to parse and open with the real password with every slot kept, and
/// the first save, `upgrade_format` or rotation then wrote a header past the cap. It is
/// `Malformed` now, by count, before anything is decoded; so is every header with more
/// than 256 slots, in every version, whatever the slots are.
#[test]
fn a_header_with_more_than_256_slots_is_malformed_in_every_version() {
    assert_eq!(MAX_SLOTS, 256);
    let over = "header.slots: more than 256 slots";
    // As many 141-byte slots as fit under the length cap (the reviewer counted 7,435).
    let one = header_len(&with_slots(V1_BASIC, 2, SlotKind::Password)) - header_len(V1_BASIC);
    let fit = 1 + (MAX_HEADER_LEN - header_len(V1_BASIC) - 8) / one;
    assert!((7_400..7_450).contains(&fit), "{fit} slots of {one} bytes");
    let reviewers = with_slots(V1_BASIC, fit, SlotKind::Password);
    let len = header_len(&reviewers);
    assert!(
        (MAX_HEADER_LEN - 200..=MAX_HEADER_LEN).contains(&len),
        "the header is at the length cap, not over it: {len}"
    );
    assert_eq!(refused(&reviewers), over);

    let mut fresh = new_vault();
    populate(&mut fresh, 1);
    let v2 = include_bytes!("fixtures/v2-basic.vault");
    for (name, bytes) in [
        ("v1", V1_BASIC.to_vec()),
        ("v2", v2.to_vec()),
        ("v3", V3_BASIC.to_vec()),
        ("v4", fresh.serialize()),
    ] {
        for kind in [
            SlotKind::Password,
            SlotKind::Enclave,
            SlotKind::Recovery,
            SlotKind::Other("future-kind".into()),
        ] {
            let what = format!("{name} {kind:?}");
            let opaque = matches!(kind, SlotKind::Other(_));
            let fill = |total: usize| {
                if opaque {
                    rewrite(&bytes, |f| {
                        for i in f.header.slots.len()..total {
                            let id = Uuid::from_u128(0x7B00_0000 + i as u128);
                            let slot = OpaqueSlot::new(id, "future-kind", vec![]).unwrap();
                            f.header.slots.push(Slot::Opaque(slot));
                        }
                    })
                } else {
                    with_slots(&bytes, total, kind.clone())
                }
            };
            assert_eq!(accepted(&fill(256)).header.slots.len(), 256, "{what}");
            assert_eq!(refused(&fill(257)), over, "{what}");
            assert_eq!(refused(&fill(1_000)), over, "{what}");
        }
    }
    // The count is of array elements, whatever they are and however the array is spelled:
    // 257 integers, and an indefinite-length array of 257 slots.
    let stray = rewrite_raw(V1_BASIC, |header, _| {
        let slots = header.iter_mut().find(|(k, _)| *k == t("slots")).unwrap();
        slots.1 = Value::Array(vec![int(0); 257]);
    });
    assert_eq!(refused(&stray), over);
    let mut raw = RawFile::read(&with_slots(V1_BASIC, 257, SlotKind::Enclave));
    let slots = raw.header.iter_mut().find(|(k, _)| *k == t("slots"));
    let slots = slots.unwrap();
    slots.1 = wild(slots.1.clone());
    for seed in 0..40 {
        assert_eq!(refused(&raw.to_bytes_spelled(seed)), over, "seed {seed}");
    }
}

/// Exactly 256 slots, 255 of them worthless: the file parses, opens with the real
/// password, and a plain save (the first stamp, where there is none), an upgrade, each
/// rotation and a password change all write files that parse and open.
///
/// - Written without any key into the never-stamped fixture, as `password` slots or as
///   `enclave` slots: the password unlock keeps the one slot it verified (security review
///   2026-12-04 L-52 for the `password` slots, security scan 2026-12-05 finding 25 for the
///   other known kinds; `tests/planted_slots.rs`), so every save is a small header.
/// - Under a stamped version 1 header (a key holder's write, which is also what an older
///   build's first save of the planted file left): the slot set is under the v1.1 digest,
///   the unlock keeps all 256 and a save writes them back; what it cannot do is carry the
///   header past the length cap: 256 such slots are under 40 KiB.
#[test]
fn a_vault_with_exactly_256_slots_opens_saves_upgrades_and_rotates() {
    let cases = [
        (
            "never stamped, password slots",
            with_slots(V1_BASIC, MAX_SLOTS, SlotKind::Password),
            1,
        ),
        (
            "never stamped, enclave slots",
            with_slots(V1_BASIC, MAX_SLOTS, SlotKind::Enclave),
            1,
        ),
        (
            "stamped, enclave slots",
            stamped_v1_with_slots(MAX_SLOTS, SlotKind::Enclave),
            MAX_SLOTS,
        ),
    ];
    for (kind, full, kept) in cases {
        assert_eq!(accepted(&full).header.slots.len(), MAX_SLOTS, "{kind}");
        let open = || {
            let mut v = unlock(&full).unwrap_or_else(|e| panic!("{kind}: {e}"));
            v.set_device_id(device());
            assert_eq!(v.slots().count(), kept, "{kind}");
            v
        };
        let items = open().items_including_deleted().count();
        type Call = fn(&mut UnlockedVault) -> SecretString;
        let calls: [(&str, Call); 6] = [
            ("plain save", |_| pw()),
            ("upgrade_format", |v| {
                v.upgrade_format(&pw(), 1_800_000_000_000).unwrap();
                pw()
            }),
            ("rotate_vault_key", |v| {
                v.rotate_vault_key(&pw(), 1_800_000_000_000).unwrap();
                pw()
            }),
            ("change_password_and_rotate", |v| {
                v.change_password_and_rotate(&pw(), &other_pw(), fresh_kdf(1), 1_800_000_000_000)
                    .unwrap();
                other_pw()
            }),
            ("replace_attachment_refs_and_rotate", |v| {
                v.replace_attachment_refs_and_rotate(&[], &pw(), None, None, 1_800_000_000_000)
                    .unwrap();
                pw()
            }),
            ("change_password", |v| {
                v.change_password(&pw(), &other_pw(), fresh_kdf(2), 1_800_000_000_000)
                    .unwrap();
                other_pw()
            }),
        ];
        for (call, f) in calls {
            let ctx = format!("{kind}: {call}");
            let mut v = open();
            let password = f(&mut v);
            let saved = v.serialize();
            let file = accepted(&saved);
            assert!(file.header.slots.len() <= MAX_SLOTS, "{ctx}");
            assert!(header_len(&saved) < 40_000, "{ctx}: {}", header_len(&saved));
            if kept == 1 {
                assert_eq!(file.header.slots.len(), 1, "{ctx}");
                assert!(header_len(&saved) < 400, "{ctx}: {}", header_len(&saved));
            }
            let reopened = LockedVault::parse(&saved)
                .unwrap()
                .unlock(&password)
                .unwrap_or_else(|e| panic!("{ctx}: {e}"));
            assert_eq!(reopened.items_including_deleted().count(), items, "{ctx}");
        }
    }
}

/// The one call that adds a slot stops at the cap. `try_add_enclave_slot` fills a header
/// up to 256 and then returns `Malformed`, changing nothing (no slot, no stamp); after a
/// slot is removed it adds again. Every save on the way parses. The 254 slots it starts
/// from are under a stamped header, which an unlock keeps (planted into a never-stamped
/// file they are gone after a password unlock, and the add simply succeeds).
#[test]
fn try_add_enclave_slot_refuses_the_257th_slot_and_changes_nothing() {
    let kek = SecretVec::new(vec![0x3C; 32]);
    let mut v = unlock(&stamped_v1_with_slots(254, SlotKind::Enclave)).unwrap();
    assert_eq!(v.slots().count(), 254);
    v.set_device_id(device());
    let a = v.try_add_enclave_slot(&kek, 1_800_000_000_000).unwrap();
    let b = v
        .try_add_enclave_slot_with_created_at(&kek, 7, 1_800_000_000_001)
        .unwrap();
    assert_eq!(v.slots().count(), MAX_SLOTS);
    accepted(&v.serialize());
    let at_cap = v.header().clone();
    for attempt in [
        v.try_add_enclave_slot(&kek, 1_800_000_000_002),
        v.try_add_enclave_slot_with_created_at(&kek, 7, 1_800_000_000_003),
    ] {
        assert!(matches!(
            attempt,
            Err(VaultError::Malformed(m)) if m == "header.slots: more than 256 slots"
        ));
    }
    assert_eq!(v.header(), &at_cap, "nothing changed");
    let saved = v.serialize();
    assert_eq!(accepted(&saved).header.slots.len(), MAX_SLOTS);
    for slot in [a, b] {
        let by_kek = LockedVault::parse(&saved)
            .unwrap()
            .unlock_with_kek(slot, &kek);
        assert!(by_kek.is_ok(), "the slots added below the cap work");
    }
    // A mis-sized KEK is an error here, not a panic; and room comes back with a removal.
    let short = SecretVec::new(vec![1; 31]);
    assert!(matches!(
        v.try_add_enclave_slot(&short, 1),
        Err(VaultError::Malformed(_))
    ));
    v.remove_slot(a, 1_800_000_000_004).unwrap();
    assert!(v.try_add_enclave_slot(&kek, 1_800_000_000_005).is_ok());
    assert_eq!(v.slots().count(), MAX_SLOTS);
    accepted(&v.serialize());
}

/// `add_enclave_slot` has no error channel (02 gives it the signature `-> Uuid`). At the
/// cap it panics, like on a mis-sized KEK, having changed nothing: writing the slot would
/// save a file this build refuses, and returning an id for a slot that is not there would
/// be a lie. Callers that can meet a full header use `try_add_enclave_slot`.
#[test]
#[should_panic(expected = "header.slots: more than 256 slots")]
fn add_enclave_slot_panics_at_the_slot_cap() {
    // A stamped header: the unlock keeps the full slot list (a failure of this setup has
    // another message and fails the test).
    let mut v = unlock(&stamped_v1_with_slots(MAX_SLOTS, SlotKind::Enclave)).unwrap();
    assert_eq!(v.slots().count(), MAX_SLOTS, "the header is full");
    v.add_enclave_slot(&SecretVec::new(vec![0x3C; 32]), 1_800_000_000_000);
}

/// What used to be the residual of the slot count, closed by the margin (security review
/// of format 4, third round): a header that a holder of the vault key filled with unknown
/// content. It can hold 983,040 bytes of it and no more, so 64 KiB always remain for the
/// known keys, which never need more than 40,442. Here a version 4 header at exactly that
/// margin takes everything a known key can grow by, and all of it at once: 240 more slots
/// up to the slot count, each with the widest `created_at`, a password change to KDF
/// costs of the widest encoding, stamps at nine bytes. Every save parses, the last one
/// with 256 slots, and stays under the length cap. A rotation and an upgrade drop the
/// opaque slots and parse as well. One more unknown byte in the file is `Malformed`
/// whoever wrote it.
#[test]
fn a_key_holders_header_at_the_margin_takes_every_growth_of_known_keys() {
    let mut v = new_vault();
    populate(&mut v, 1);
    let base = v.serialize();
    let at_margin = rewrite_with_key(&base, |f| f.header.slots.extend(pad_slots(0)));
    accepted(&at_margin);
    let over = rewrite_with_key(&base, |f| {
        f.header.slots.extend(pad_slots(0));
        f.header.extras = vec![(int(1), Value::Null)];
    });
    assert!(refused(&over).contains("bytes of unknown content"));

    let open = || {
        let mut v = unlock(&at_margin).unwrap();
        v.set_device_id(device());
        assert_eq!(
            v.slots().count(),
            16,
            "the opaque slots are kept: version 4"
        );
        v
    };
    let mut v = open();
    let kek = SecretVec::new(vec![0x3C; 32]);
    let mut now = u64::MAX - 1_000;
    while v.slots().count() < MAX_SLOTS {
        now += 1;
        v.try_add_enclave_slot_with_created_at(&kek, u64::MAX, now)
            .unwrap();
    }
    accepted(&v.serialize());
    // KDF costs at their widest encodings (five and two bytes).
    let mut kdf = fresh_kdf(9);
    (kdf.m_cost_kib, kdf.p_cost) = (70_000, 24);
    v.change_password(&pw(), &other_pw(), kdf, now + 1).unwrap();
    let saved = v.serialize();
    let file = accepted(&saved);
    assert_eq!(file.header.slots.len(), MAX_SLOTS);
    let len = header_len(&saved);
    assert!(len > MAX_HEADER_FOREIGN_BYTES + 35_000, "{len}");
    assert!(len < MAX_HEADER_LEN - 20_000, "{len}: room to spare");
    let reopened = LockedVault::parse(&saved).unwrap().unlock(&other_pw());
    assert_eq!(reopened.unwrap().slots().count(), MAX_SLOTS);

    // The calls that drop the opaque slots.
    let mut rotated = open();
    rotated.rotate_vault_key(&pw(), 1_800_000_000_000).unwrap();
    assert!(header_len(&rotated.serialize()) < 1_024);
    accepted(&rotated.serialize());
    // And a merge that adopts the header at the margin into a vault full of slots.
    let mut ours = unlock(&with_slots(&base, 1, SlotKind::Enclave)).unwrap();
    ours.set_device_id(device());
    let mut peer = open();
    peer.try_add_enclave_slot(&kek, 1_900_000_000_000).unwrap();
    assert!(ours.merge_from(&peer).unwrap().header_updated);
    accepted(&ours.serialize());
}

/// The other former residual: a never-stamped file below version 3 whose header holds no
/// slot of a known kind at all. Anyone can write that header; no password or KEK opens
/// it, but a caller holding the vault key does (`unlock_with_key`), and that unlock keeps
/// the opaque slots, since a header needs one slot. Its unknown content is under the
/// margin like any header's, so the first save, which adds the stamp, parses; the same
/// file filled to the old boundary, ten bytes short of the length cap, is `Malformed`.
#[cfg(feature = "sync")]
#[test]
fn an_unstamped_header_of_only_opaque_slots_opened_by_key_saves_a_file_that_parses() {
    let key = unlock(V1_BASIC).unwrap().export_vault_key();
    let only_opaque = |slots: Vec<Slot>| rewrite(V1_BASIC, |f| f.header.slots = slots);
    let at_margin = only_opaque(pad_slots(0));
    let locked = LockedVault::parse(&at_margin).unwrap();
    assert_eq!(locked.header().slots_modified_at, None);
    assert_eq!(
        locked.unlock(&pw()).unwrap_err(),
        VaultError::NoUsableSlot,
        "no credential opens it"
    );
    let mut v = locked.unlock_with_key(&key, device()).unwrap();
    assert_eq!(v.slots().count(), 15, "kept: there is no other slot");
    let saved = v.serialize();
    let file = accepted(&saved);
    assert_eq!(
        file.header.slots_modified_at,
        Some(1),
        "the first-save stamp"
    );
    assert_eq!(header_len(&saved), header_len(&at_margin) + 52);
    assert!(
        LockedVault::parse(&saved)
            .unwrap()
            .unlock_with_key(&key, device())
            .is_ok()
    );
    // An enclave slot on top (the one mutation such a vault allows) parses as well.
    v.try_add_enclave_slot(&SecretVec::new(vec![0x3C; 32]), u64::MAX)
        .unwrap();
    accepted(&v.serialize());

    // The old route: eighteen opaque slots up to ten bytes under the length cap.
    let mut old: Vec<Slot> = (0..17).map(|i| pad_slot(i, 60_000)).collect();
    old.push(pad_slot(17, 1_000));
    let first = header_len(&only_opaque(old.clone()));
    old[17] = pad_slot(17, 1_000 + MAX_HEADER_LEN - first - 10);
    let near_cap = only_opaque(old);
    assert_eq!(MAX_HEADER_LEN - header_len(&near_cap), 10);
    assert!(refused(&near_cap).contains("bytes of unknown content"));
}
