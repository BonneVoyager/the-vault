//! Security review 2026-11-28 L-26 and L-27 (01 §1, §4, §9).
//!
//! Two rules, both about plaintext unknown keys:
//!
//! 1. **The parser compares map keys in canonical form.** Two keys that are equal once
//!    canonicalised (`{a:1,b:2}` and `{b:2,a:1}`) are a duplicate, in every map that keeps
//!    unknown keys and in every format version, so nothing the parser accepts is turned by
//!    this build's writer into a file the parser refuses: `parse(serialize(unlock(x)))`
//!    succeeds for every accepted `x`.
//!    The same holds for a preserved key or value whose *encoding* this build cannot
//!    write back: one that reads back differently after a write (a bignum tag over an
//!    indefinite-length byte string, which `ciborium` only turns into an integer once the
//!    string is definite) is `Malformed` too (review of this package, 2026-11-29).
//! 2. **An unlock of a file below version 3 drops its plaintext unknown keys**: header top
//!    level, `kdf` map, slot maps of a known kind, item records, manifest record. Nothing
//!    authenticates them there, so they are neither rewritten by a plain save (L-27: header
//!    ballast) nor offered to a merge. Opaque slots (an unknown slot *kind*) are dropped
//!    with them when the header carries no `slots_modified_at`, since nothing vouches for
//!    such a header at all; in a stamped header they are under the v1.1 digest and are
//!    kept verbatim, and so is everything in a version 3 file, where the manifest binds it
//!    all.
//!
//! The `LockedVault` is never changed: it reads the file as it is on disk.

mod common;

use ciborium::Value;
use common::*;
use proptest::prelude::*;
use vault_core::format::{self, VaultFile};
use vault_core::{
    KdfParams, LockedVault, OpaqueSlot, SecretVec, Slot, SlotKind, TamperKind, UnlockedVault, Uuid,
    VaultError,
};

const FIXTURE_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
const V1_BASIC: &[u8] = include_bytes!("fixtures/v1-basic.vault");
const V1_FORWARD: &[u8] = include_bytes!("fixtures/v1-forward.vault");
const V1_STAMPED: &[u8] = include_bytes!("fixtures/v1-stamped.vault");
const V2_BASIC: &[u8] = include_bytes!("fixtures/v2-basic.vault");
const V3_BASIC: &[u8] = include_bytes!("fixtures/v3-basic.vault");
const V3_META: &[u8] = include_bytes!("fixtures/v3-meta.vault");

const T_EDIT: u64 = 1_900_000_000_000;

fn t(s: &str) -> Value {
    Value::Text(s.to_owned())
}

fn int(n: i64) -> Value {
    Value::Integer(n.into())
}

/// A map with these entries in this order.
fn map(entries: &[(&str, i64)]) -> Value {
    Value::Map(entries.iter().map(|(k, n)| (t(k), int(*n))).collect())
}

fn evil() -> Vec<(Value, Value)> {
    vec![(t("evil"), int(7))]
}

fn kek() -> SecretVec<u8> {
    SecretVec::new(vec![0x5A; 32])
}

fn other_device() -> Uuid {
    Uuid::from_u128(0xB0B)
}

fn header_len(bytes: &[u8]) -> usize {
    u32::from_be_bytes(bytes[6..10].try_into().unwrap()) as usize
}

fn fixtures() -> Vec<(String, Vec<u8>)> {
    let mut names: Vec<String> = std::fs::read_dir(FIXTURE_DIR)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.ends_with(".vault"))
        .collect();
    names.sort();
    assert!(names.len() >= 13, "{names:?}");
    names
        .into_iter()
        .map(|n| {
            let bytes = std::fs::read(format!("{FIXTURE_DIR}/{n}")).unwrap();
            (n, bytes)
        })
        .collect()
}

/// Unknown keys per plaintext site of a parsed file:
/// `[header, kdf map, known slots, item records, manifest record]`.
fn unknown_keys(file: &VaultFile) -> [usize; 5] {
    let slots = file.header.slots.iter().filter_map(Slot::as_key);
    [
        file.header.extras.len(),
        file.header.kdf_extras.len(),
        slots.map(|s| s.extras.len()).sum(),
        file.items.iter().map(|r| r.extras.len()).sum(),
        file.manifest.extras.len(),
    ]
}

fn opaque_slots(file: &VaultFile) -> Vec<(usize, Slot)> {
    let slots = file.header.slots.iter().cloned().enumerate();
    slots.filter(|(_, s)| s.as_key().is_none()).collect()
}

fn is_stamped(bytes: &[u8]) -> bool {
    let file = VaultFile::parse(bytes).unwrap();
    file.header.slots_modified_at.is_some()
}

/// `bytes` (a file below version 3) with `entries` as the unknown keys at all five
/// plaintext sites. On an unstamped file a plain edit does it. A stamped one has its `kdf`
/// and slot maps under the v1.1 digest, so those two are written by a key holder: that is
/// what a build before 2026-11-28 did when it saved a planted file (it stamped, or kept
/// the stamp over, whatever it had read).
fn plant_everywhere(bytes: &[u8], entries: &[(Value, Value)]) -> Vec<u8> {
    let maps = |f: &mut VaultFile| {
        f.header.kdf_extras = entries.to_vec();
        for slot in f.header.slots.iter_mut().filter_map(Slot::as_key_mut) {
            slot.extras = entries.to_vec();
        }
    };
    let bytes = if is_stamped(bytes) {
        rewrite_with_key(bytes, maps)
    } else {
        rewrite(bytes, maps)
    };
    let planted = rewrite(&bytes, |f| {
        f.header.extras = entries.to_vec();
        f.manifest.extras = entries.to_vec();
        for rec in &mut f.items {
            rec.extras = entries.to_vec();
        }
    });
    let file = VaultFile::parse(&planted).unwrap();
    assert!(file.header.format_version < 3);
    assert!(!file.items.is_empty(), "a fixture with item records");
    assert!(unknown_keys(&file).iter().all(|n| *n > 0), "all five sites");
    planted
}

/// `fixture` with an enclave slot under [`kek`], and the slot's id. An unstamped file gets
/// the slot spliced in by hand (nothing binds its header) and stays unstamped; a stamped
/// one is enrolled and saved by a key holder.
fn with_enclave(fixture: &[u8]) -> (Vec<u8>, Uuid) {
    let mut probe = unlock(fixture).unwrap();
    probe.set_device_id(device());
    let slot_id = probe.add_enclave_slot(&kek(), 1);
    let bytes = if is_stamped(fixture) {
        probe.serialize()
    } else {
        let slots = probe.header().slots.iter();
        let slot = slots.clone().find(|s| s.id() == slot_id).unwrap().clone();
        rewrite(fixture, |f| f.header.slots.push(slot))
    };
    assert_eq!(is_stamped(&bytes), is_stamped(fixture));
    (bytes, slot_id)
}

/// Every way to open `bytes`: password, the enclave slot when there is one, and (feature
/// `sync`) the vault key taken from `keyed`, an open vault of the same key.
fn open_on_every_path(
    bytes: &[u8],
    enclave: Option<Uuid>,
    keyed: &UnlockedVault,
) -> Vec<(&'static str, UnlockedVault)> {
    let locked = LockedVault::parse(bytes).expect("parses");
    let mut opened = vec![("password", locked.unlock(&pw()).expect("password path"))];
    if let Some(slot_id) = enclave {
        let by_kek = locked.unlock_with_kek(slot_id, &kek()).expect("KEK path");
        opened.push(("kek", by_kek));
    }
    #[cfg(feature = "sync")]
    opened.push((
        "key",
        locked
            .unlock_with_key(&keyed.export_vault_key(), device())
            .expect("key path"),
    ));
    let _ = keyed;
    for (_, v) in &mut opened {
        v.set_device_id(device());
    }
    opened
}

// ---------------------------------------------------------------------------------------
// L-26: the duplicate check is canonical
// ---------------------------------------------------------------------------------------

/// The reviewer's pair, bare and wrapped: equal only after canonicalisation.
fn l26_pairs() -> Vec<(&'static str, Vec<(Value, Value)>)> {
    let ab = map(&[("a", 1), ("b", 2)]);
    let ba = map(&[("b", 2), ("a", 1)]);
    let pair = |w: fn(Value) -> Value| vec![(w(ab.clone()), int(1)), (w(ba.clone()), int(2))];
    vec![
        ("map keys", pair(|v| v)),
        ("arrays of a map", pair(|v| Value::Array(vec![v]))),
        ("tagged maps", pair(|v| Value::Tag(42, Box::new(v)))),
        (
            "maps keyed by a map",
            pair(|v| Value::Map(vec![(v, Value::Null)])),
        ),
    ]
}

/// The reproduction: `{a:1,b:2}` and `{b:2,a:1}` as two unknown keys of the header, an item
/// record and the manifest record (and the `kdf` and slot maps) of a version 1 and a
/// version 2 file. Before the fix the file parsed, opened, and every save of it wrote the
/// same key twice, which the parser then refused. Now it is `Malformed` at parse, under
/// every version, while either key alone is still accepted.
#[test]
fn keys_equal_after_canonicalisation_are_malformed_at_parse() {
    let fixtures = [
        ("v1-basic", V1_BASIC),
        ("v1-forward", V1_FORWARD),
        ("v2-basic", V2_BASIC),
        ("v3-basic", V3_BASIC),
    ];
    for (name, bytes) in fixtures {
        for site in RawSite::ALL {
            let ctx = match site {
                RawSite::Header => "header: ",
                RawSite::Kdf => "header.kdf: ",
                RawSite::Slots => "slot: ",
                RawSite::ItemRecords | RawSite::ManifestRecord => "record: ",
            };
            for (shape, pair) in l26_pairs() {
                let what = format!("{name} {site:?} {shape}");
                let planted = plant_raw(bytes, site, &pair);
                // As written the two keys are different byte strings (no plain duplicate).
                let raw = |v: &Value| {
                    let mut out = Vec::new();
                    ciborium::into_writer(v, &mut out).unwrap();
                    out
                };
                assert_ne!(raw(&pair[0].0), raw(&pair[1].0), "{what}");
                let both = [
                    LockedVault::parse(&planted).map(|_| ()),
                    VaultFile::parse(&planted).map(|_| ()),
                ];
                for result in both {
                    let Err(VaultError::Malformed(msg)) = result else {
                        panic!("{what}: accepted");
                    };
                    assert!(msg.starts_with(ctx), "{what}: {msg}");
                    assert!(msg.contains("duplicate map key"), "{what}: {msg}");
                }
                for one in [&pair[..1], &pair[1..]] {
                    let single = plant_raw(bytes, site, one);
                    assert!(LockedVault::parse(&single).is_ok(), "{what}: one key");
                }
            }
        }
    }
}

/// The test-side encoder itself: with nothing marked it writes every fixture byte for
/// byte, and a [`wild`] value in any spelling still decodes to the same content (a string,
/// array or map to itself; an integer to itself or to its bignum form).
#[test]
fn the_spelling_encoder_writes_valid_cbor_for_the_same_content() {
    for (name, bytes) in fixtures() {
        let raw = RawFile::read(&bytes);
        assert_eq!(raw.to_bytes(), bytes, "{name}: fixtures are canonical");
        assert_eq!(raw.to_bytes_spelled(7), bytes, "{name}: plain spelling");
    }
    let content = Value::Map(vec![
        (
            t("text \u{1F511} caf\u{e9}"),
            Value::Bytes((0..40).collect()),
        ),
        (Value::Bytes(vec![]), t("")),
        (
            t("nested"),
            Value::Array(vec![
                Value::Map(vec![(t("a"), t("one")), (t("b"), Value::Bytes(vec![2]))]),
                Value::Bool(true),
                Value::Null,
            ]),
        ),
        (Value::Float(1.5), Value::Tag(42, Box::new(t("tagged")))),
    ]);
    let numbers = [
        0i128,
        1,
        23,
        24,
        255,
        256,
        65_536,
        1 << 40,
        u64::MAX.into(),
        -1,
        -24,
        -25,
        -(1 << 33),
    ];
    let mut spellings = std::collections::BTreeSet::new();
    let mut bignums = 0;
    for seed in 0..400u64 {
        let encoded = spell(&wild(content.clone()), seed);
        let decoded: Value = ciborium::from_reader(&encoded[..]).expect("valid CBOR");
        assert_eq!(decoded, content, "seed {seed}");
        spellings.insert(encoded);
        for n in numbers {
            let value = Value::Integer(ciborium::value::Integer::try_from(n).unwrap());
            let encoded = spell(&wild(value.clone()), seed);
            let decoded: Value = ciborium::from_reader(&encoded[..]).expect("valid CBOR");
            let read = match &decoded {
                Value::Integer(i) => i128::from(*i),
                Value::Tag(tag @ (2 | 3), inner) => {
                    bignums += 1;
                    let magnitude = inner.as_bytes().unwrap().iter();
                    let magnitude = magnitude.fold(0i128, |acc, b| (acc << 8) | i128::from(*b));
                    if *tag == 2 { magnitude } else { -1 - magnitude }
                }
                other => panic!("seed {seed}: {n} read as {other:?}"),
            };
            assert_eq!(read, n, "seed {seed}");
        }
    }
    assert!(spellings.len() > 100, "{} spellings", spellings.len());
    assert!(
        bignums > 100,
        "indefinite-length bignums are produced: {bignums}"
    );
}

/// Review of this package, 2026-11-29: canonical comparison alone did not make the
/// invariant true. `ciborium` keeps a bignum tag over an *indefinite-length* byte string
/// as `Tag(2, Bytes)`, but the definite-length bytes this build writes for it read back
/// as an integer. So the unknown keys `00` and `c2 5f 41 00 ff` parsed as two keys and
/// were written as `00` and `c2 41 00`, which re-read as the integer 0 twice: a save the
/// parser refused, reachable without the key through any unbound map of a pre-3 file (an
/// opaque slot included); and under version 3 a save whose digests no longer matched.
///
/// Rule: an unknown key or value must read back, after this build writes it, as something
/// this build writes identically; otherwise the map is `Malformed` at parse. Checked on
/// every site of a version 1, 2 and 3 file, in a planted opaque slot, and in a decrypted
/// item payload.
#[test]
fn an_unknown_key_that_does_not_read_back_as_written_is_malformed_at_parse() {
    let unstable = "an unknown key or value does not read back as written";
    let refused = |file: &[u8], what: &str, reason: &str| {
        let both = [
            LockedVault::parse(file).map(|_| ()),
            VaultFile::parse(file).map(|_| ()),
        ];
        for result in both {
            let Err(VaultError::Malformed(msg)) = result else {
                panic!("{what}: accepted");
            };
            assert!(msg.contains(reason), "{what}: {msg}");
        }
    };
    let pair = bignum_pair();
    let fixtures = [
        ("v1-basic", V1_BASIC),
        ("v1-stamped", V1_STAMPED),
        ("v2-basic", V2_BASIC),
        ("v3-basic", V3_BASIC),
    ];
    for (name, bytes) in fixtures {
        for site in RawSite::ALL {
            let what = format!("{name} {site:?}");
            refused(&plant_raw_at(bytes, &[site], &pair), &what, unstable);
            // The integer alone is an ordinary unknown key. The bignum alone is refused
            // as well: whatever else the map holds, a save would change it.
            assert!(LockedVault::parse(&plant_raw_at(bytes, &[site], &pair[..1])).is_ok());
            refused(&plant_raw_at(bytes, &[site], &pair[1..]), &what, unstable);
            // As a value, and nested in an array inside a map.
            let nested = Value::Array(vec![Value::Map(vec![(t("k"), pair[1].0.clone())])]);
            for value in [pair[1].0.clone(), nested] {
                let entry = [(t("x_value"), value)];
                refused(&plant_raw_at(bytes, &[site], &entry), &what, unstable);
            }
            // Over a definite-length string the decoder settles it at first read: alone
            // it is the integer 0, next to `00` it is a duplicate.
            let definite = (verbatim(&[0xc2, 0x41, 0x00]), Value::Null);
            let alone = plant_raw_at(bytes, &[site], std::slice::from_ref(&definite));
            assert!(LockedVault::parse(&alone).is_ok(), "{what}");
            let twice = [pair[0].clone(), definite];
            refused(
                &plant_raw_at(bytes, &[site], &twice),
                &what,
                "duplicate map key",
            );
        }
        // The pair inside an opaque slot planted in the header.
        let mut raw = RawFile::read(bytes);
        let slots = raw
            .header
            .iter_mut()
            .find(|(k, _)| k.as_text() == Some("slots"));
        let Value::Array(slots) = &mut slots.unwrap().1 else {
            panic!("slots array");
        };
        let mut slot = vec![
            (t("id"), Value::Bytes(vec![0x77; 16])),
            (t("kind"), t("zz")),
        ];
        slot.extend(pair.clone());
        slots.push(Value::Map(slot));
        let what = format!("{name} planted opaque slot");
        refused(&raw.to_bytes_spelled(0), &what, unstable);
    }

    // The same rule inside the encrypted payload (item map and a field map), where a
    // changing key would change the item under its own save.
    let mut v = new_vault();
    let id = v.insert(sample_item(1, 10), 10);
    let item = v.get(id).unwrap();
    let plain = format::encode_item_plain_for(vault_core::FORMAT_VERSION, item);
    let Ok(Value::Map(entries)) = ciborium::from_reader::<Value, _>(plain.as_slice()) else {
        panic!("item map");
    };
    let decode = |entries: &[(Value, Value)]| {
        let bytes = spell(&Value::Map(entries.to_vec()), 0);
        format::decode_item_plain(&bytes, id, 10, vault_core::FORMAT_VERSION).map(|_| ())
    };
    assert!(decode(&entries).is_ok());
    let mut in_item = entries.clone();
    in_item.extend(pair.clone());
    assert_eq!(
        decode(&in_item).unwrap_err(),
        VaultError::Malformed(format!("item: {unstable}"))
    );
    let mut in_field = entries.clone();
    let fields = in_field
        .iter_mut()
        .find(|(k, _)| k.as_text() == Some("fields"));
    let Value::Array(fields) = &mut fields.unwrap().1 else {
        panic!("fields array");
    };
    let Value::Map(first) = &mut fields[0] else {
        panic!("field map");
    };
    first.push(pair[1].clone());
    assert_eq!(
        decode(&in_field).unwrap_err(),
        VaultError::Malformed(format!("field: {unstable}"))
    );
}

/// Unknown keys that are awkward but legal (accepted), and sets the writer would collapse
/// into a duplicate (rejected); which is which is decided by the parser, the test only
/// requires that every accepted file survives this build's own writer.
fn awkward_keys() -> Vec<(&'static str, Vec<(Value, Value)>)> {
    let ab = map(&[("a", 1), ("b", 2)]);
    let ba = map(&[("b", 2), ("a", 1)]);
    let mut all = vec![
        (
            "one map key, entries out of order",
            vec![(ba.clone(), int(1))],
        ),
        (
            "two map keys that differ",
            vec![(ab.clone(), int(1)), (map(&[("b", 3), ("a", 1)]), int(2))],
        ),
        (
            "a map, the array holding it, the tagged one",
            vec![
                (ba.clone(), int(1)),
                (Value::Array(vec![ab.clone()]), int(2)),
                (Value::Tag(42, Box::new(ab.clone())), int(3)),
            ],
        ),
        (
            "scalars of every kind",
            vec![
                (int(0), Value::Null),
                (int(-1), Value::Null),
                (Value::from(u64::MAX), Value::Null),
                (Value::Float(1.5), Value::Null),
                (Value::Float(1.0), Value::Null),
                (int(1), Value::Null),
                (Value::Bool(true), Value::Null),
                (Value::Null, Value::Null),
                (Value::Bytes(b"id".to_vec()), Value::Null),
                (Value::Bytes(b"t".to_vec()), Value::Null),
                (Value::Bytes(b"kdf".to_vec()), Value::Null),
            ],
        ),
        (
            "text keys out of canonical order",
            vec![(t("zzzz"), int(1)), (t("a"), int(2)), (t("mm"), int(3))],
        ),
        (
            "duplicates inside a value",
            vec![(
                t("x_value"),
                Value::Map(vec![
                    (t("a"), int(1)),
                    (t("a"), int(2)),
                    (ab.clone(), int(3)),
                    (ba.clone(), int(4)),
                ]),
            )],
        ),
        (
            "map keys with duplicate inner keys, both orders",
            vec![
                (Value::Map(vec![(t("a"), int(1)), (t("a"), int(2))]), int(1)),
                (Value::Map(vec![(t("a"), int(2)), (t("a"), int(1))]), int(2)),
            ],
        ),
        (
            "integer 1 and bignum 1",
            vec![
                (int(1), int(1)),
                (Value::Tag(2, Box::new(Value::Bytes(vec![1]))), int(2)),
            ],
        ),
        (
            "a plain duplicate",
            vec![(t("x"), int(1)), (t("x"), int(2))],
        ),
        // Exact spellings a `Value` cannot express. Stable ones first.
        (
            "indefinite-length text and byte string keys, a non-minimal integer",
            vec![
                (verbatim(&[0x7f, 0x61, b'x', 0x61, b'y', 0xff]), int(1)),
                (verbatim(&[0x5f, 0x41, 0x01, 0x41, 0x02, 0xff]), int(2)),
                (verbatim(&[0x19, 0x00, 0x05]), int(3)),
            ],
        ),
        (
            "bignums the decoder settles at first read",
            vec![
                (verbatim(&[0xc2, 0x41, 0x07]), int(1)),
                (verbatim(&[0xc3, 0x42, 0x00, 0x09]), int(2)),
                (
                    verbatim(&[0xc2, 0x4a, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]),
                    int(3),
                ),
            ],
        ),
        // Unstable: what this build writes for them reads back as something else.
        (
            "integer 0 and bignum 0 over an indefinite string",
            bignum_pair(),
        ),
        (
            "a bignum over an indefinite string, alone",
            vec![(verbatim(&[0xc2, 0x5f, 0x41, 0x07, 0xff]), int(1))],
        ),
        (
            "a negative bignum over an indefinite string as a value",
            vec![(t("x_big"), verbatim(&[0xc3, 0x5f, 0x41, 0x07, 0xff]))],
        ),
        (
            "nested in an array inside a map value",
            vec![(
                t("x_nested"),
                Value::Array(vec![Value::Map(vec![(
                    t("k"),
                    verbatim(&[0xc2, 0x5f, 0x41, 0x00, 0x41, 0x05, 0xff]),
                )])]),
            )],
        ),
        (
            "a 65-bit bignum with a leading zero over an indefinite string",
            vec![(
                verbatim(&[0xc2, 0x5f, 0x4a, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0xff]),
                int(1),
            )],
        ),
    ];
    all.extend(l26_pairs());
    all
}

/// The pair from the review of this package: the integer 0 (`00`) and the bignum 0 written
/// as tag 2 over an indefinite-length byte string (`c2 5f 41 00 ff`). `ciborium` reads the
/// second as `Tag(2, Bytes)`, writes it as `c2 41 00`, and reads *that* as the integer 0.
fn bignum_pair() -> Vec<(Value, Value)> {
    vec![
        (verbatim(&[0x00]), Value::Null),
        (verbatim(&[0xc2, 0x5f, 0x41, 0x00, 0xff]), Value::Null),
    ]
}

/// `bytes` with `entries` at every site in `sites`, as a [`RawFile`] (nothing is
/// canonicalised; [`wild`] and [`verbatim`] markers are spelled when it is written).
fn planted_at(bytes: &[u8], sites: &[RawSite], entries: &[(Value, Value)]) -> RawFile {
    let mut raw = RawFile::read(bytes);
    for site in sites {
        raw.plant(*site, entries);
    }
    raw
}

/// [`planted_at`], written with every marker spelled plainly (seed 0 never matters: no
/// entry here is [`wild`]).
fn plant_raw_at(bytes: &[u8], sites: &[RawSite], entries: &[(Value, Value)]) -> Vec<u8> {
    planted_at(bytes, sites, entries).to_bytes_spelled(0)
}

/// The invariant behind L-26, over every committed fixture and every awkward key set:
///
/// - structurally, for every version: an accepted file re-parses after `to_bytes`, and
///   that output is a fixpoint;
/// - through the vault: a file that is accepted and opens (the keys at the sites its
///   version leaves unbound; for a version 3 file sealed in by a key holder) still parses
///   and opens after `serialize`, on the password path and on the key path.
#[test]
fn whatever_the_parser_accepts_parses_again_after_unlock_and_save() {
    let (mut accepted, mut rejected, mut saved_count) = (0, 0, 0);
    for (name, bytes) in fixtures() {
        let mut clean = unlock(&bytes).unwrap();
        clean.set_device_id(device());
        let version = clean.header().format_version;
        let manifest_key = manifest_key(&bytes);
        for (shape, entries) in awkward_keys() {
            let what = format!("{name}: {shape}");
            let everywhere = planted_at(&bytes, &RawSite::ALL, &entries);
            let raw = everywhere.to_bytes_spelled(0);
            let file = match VaultFile::parse(&raw) {
                Ok(file) => file,
                Err(VaultError::Malformed(_)) => {
                    rejected += 1;
                    assert!(LockedVault::parse(&raw).is_err(), "{what}");
                    continue;
                }
                Err(e) => panic!("{what}: {e}"),
            };
            accepted += 1;
            let rewritten = file.to_bytes();
            let again = VaultFile::parse(&rewritten)
                .unwrap_or_else(|e| panic!("{what}: own structural output refused: {e}"));
            assert_eq!(again.to_bytes(), rewritten, "{what}: fixpoint");

            // A file that opens with these keys in it.
            let openable = if version >= 3 {
                // Bound by a writer that holds the key, spelled exactly as planted; the
                // unlock keeps every one.
                everywhere.sealed_spelled(&manifest_key, 0).unwrap()
            } else if is_stamped(&bytes) {
                // The v1.1 digest covers the kdf and slot maps: plant around them.
                let unbound = [
                    RawSite::Header,
                    RawSite::ItemRecords,
                    RawSite::ManifestRecord,
                ];
                assert_eq!(
                    unlock(&raw).unwrap_err(),
                    VaultError::Tampered(TamperKind::Manifest),
                    "{what}: digest-bound sites"
                );
                plant_raw_at(&bytes, &unbound, &entries)
            } else {
                raw.clone()
            };
            let planted = VaultFile::parse(&openable).unwrap();
            // Every path verifies the file as spelled; the last one opened is saved.
            let opened = open_on_every_path(&openable, None, &clean);
            let (_, v) = opened.into_iter().next_back().unwrap();
            let saved = v.serialize();
            let reparsed = VaultFile::parse(&saved)
                .unwrap_or_else(|e| panic!("{what}: own save refused: {e}"));
            assert_eq!(reparsed.header.format_version, version, "{what}");
            if version >= 3 {
                // Forward compatibility from version 3 on: every key is still there.
                assert_eq!(
                    reparsed.header.to_bytes(),
                    planted.header.to_bytes(),
                    "{what}"
                );
                assert_eq!(reparsed.header.digest(), planted.header.digest(), "{what}");
                assert_eq!(
                    format::extras_digest(&reparsed.manifest.extras),
                    format::extras_digest(&planted.manifest.extras),
                    "{what}"
                );
                for (a, b) in reparsed.items.iter().zip(&planted.items) {
                    assert_eq!(
                        format::extras_digest(&a.extras),
                        format::extras_digest(&b.extras),
                        "{what}"
                    );
                }
            } else {
                assert_eq!(unknown_keys(&reparsed), [0; 5], "{what}: dropped");
            }
            for (path, reopened) in open_on_every_path(&saved, None, &v) {
                assert_vaults_eq(&reopened, &clean);
                assert!(
                    LockedVault::parse(&reopened.serialize()).is_ok(),
                    "{what}: {path}: second save"
                );
            }
            saved_count += 1;
        }
    }
    assert!(accepted > 0 && rejected > 0 && saved_count == accepted);
}

fn cases() -> u32 {
    std::env::var("VAULT_PROPTEST_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(64)
}

/// CBOR values from a deliberately tiny alphabet, so that distinct spellings of the same
/// canonical key (and plain duplicates) come up often: nested maps in any entry order,
/// arrays, tags, small integers, floats, short strings, and bignum tags 2 and 3 over byte
/// strings of up to 19 bytes with leading zeros. Planted [`wild`], every string in them may
/// be written indefinite-length and every integer as a bignum, at any depth.
fn small_value() -> BoxedStrategy<Value> {
    let leaf = prop_oneof![
        (0usize..4).prop_map(|i| t(["a", "b", "id", "t"][i])),
        (-2i64..3).prop_map(int),
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        (0u8..2).prop_map(|n| Value::Bytes(vec![n])),
        (0usize..4).prop_map(|i| Value::Float([1.0, 1.5, -0.0, f64::NAN][i])),
        (
            0usize..2,
            proptest::collection::vec((0usize..3).prop_map(|i| [0u8, 1, 0xff][i]), 0..20)
        )
            .prop_map(|(i, bytes)| Value::Tag([2, 3][i], Box::new(Value::Bytes(bytes)))),
    ]
    .boxed();
    leaf.prop_recursive(3, 16, 3, |inner| {
        prop_oneof![
            proptest::collection::vec(inner.clone(), 0..3).prop_map(Value::Array),
            proptest::collection::vec((inner.clone(), inner.clone()), 0..3).prop_map(Value::Map),
            ((0usize..3), inner).prop_map(|(i, v)| Value::Tag([2, 3, 42][i], Box::new(v))),
        ]
        .boxed()
    })
    .boxed()
}

/// `v` with the entries of every map inside it in reverse order: another spelling of the
/// same canonical value whenever some map in it has two different keys, `v` itself
/// otherwise.
fn respelled(v: &Value) -> Value {
    match v {
        Value::Map(entries) => {
            let flip = |(k, v): &(Value, Value)| (respelled(k), respelled(v));
            Value::Map(entries.iter().rev().map(flip).collect())
        }
        Value::Array(items) => Value::Array(items.iter().map(respelled).collect()),
        Value::Tag(tag, inner) => Value::Tag(*tag, Box::new(respelled(inner))),
        other => other.clone(),
    }
}

/// Unknown-key entries for one map, each key and value marked [`wild`]. Half of the
/// non-empty sets carry one of their keys a second time, [`respelled`]: the L-26 shape when
/// that key holds a map, and otherwise the same scalar spelled twice by the seed (an
/// integer next to its own bignum form, definite or not). The parser must refuse both.
fn small_entries() -> impl Strategy<Value = Vec<(Value, Value)>> {
    let key = prop_oneof![
        small_value(),
        proptest::collection::vec((small_value(), small_value()), 2..4).prop_map(Value::Map),
    ];
    (
        proptest::collection::vec((key, small_value()), 0..4),
        proptest::option::of(any::<proptest::sample::Index>()),
    )
        .prop_map(|(mut entries, again)| {
            if let (Some(index), false) = (again, entries.is_empty()) {
                let key = respelled(&entries[index.index(entries.len())].0);
                entries.push((key, Value::Null));
            }
            let mark = |(k, v)| (wild(k), wild(v));
            entries.into_iter().map(mark).collect()
        })
}

proptest! {
    #![proptest_config(ProptestConfig { cases: cases(), ..ProptestConfig::default() })]

    /// Structural half of the invariant, for arbitrary unknown keys in arbitrary spellings
    /// at every site of a version 1 file with an opaque slot and of a version 3 file:
    /// whatever `parse` accepts, `to_bytes` turns into bytes `parse` accepts, and those
    /// bytes are a fixpoint (the second and the third generation are the first). Anything
    /// else is `Malformed`. No key material is involved.
    #[test]
    fn an_accepted_file_survives_the_structural_writer(
        entries in small_entries(),
        site_mask in 1u8..32,
        seed in any::<u64>(),
    ) {
        let sites: Vec<RawSite> = RawSite::ALL
            .into_iter()
            .enumerate()
            .filter(|(i, _)| site_mask & (1 << i) != 0)
            .map(|(_, s)| s)
            .collect();
        for base in [V1_FORWARD, V3_META] {
            let raw = planted_at(base, &sites, &entries).to_bytes_spelled(seed);
            match VaultFile::parse(&raw) {
                Ok(file) => {
                    let first = file.to_bytes();
                    let again = VaultFile::parse(&first);
                    prop_assert!(again.is_ok(), "own output refused: {:?}", again.err());
                    let second = again.unwrap().to_bytes();
                    prop_assert_eq!(&second, &first, "second generation");
                    let third = VaultFile::parse(&second).unwrap().to_bytes();
                    prop_assert_eq!(&third, &first, "third generation");
                }
                Err(VaultError::Malformed(msg)) => {
                    prop_assert!(is_expected_rejection(&msg), "unexpected: {}", msg);
                }
                Err(e) => prop_assert!(false, "{}", e),
            }
        }
    }

    /// The same through an open vault that **keeps** the keys: a version 3 file with
    /// arbitrary unknown keys in arbitrary spellings at every site, sealed by a key holder
    /// over the file exactly as spelled. If the parser accepts it, the manifest verifies
    /// on the password path and on the key path, and what `serialize` writes parses,
    /// carries the same keys under the same digests, verifies on both paths again and is
    /// a fixpoint of a further unlock and save.
    #[test]
    fn an_accepted_v3_file_survives_unlock_and_save_with_its_keys(
        entries in small_entries(),
        seed in any::<u64>(),
    ) {
        let raw = planted_at(V3_BASIC, &RawSite::ALL, &entries);
        if let Some(bound) = raw.sealed_spelled(v3_basic_manifest_key(), seed) {
            let planted = VaultFile::parse(&bound).unwrap();
            let v = unlock(&bound);
            prop_assert!(v.is_ok(), "bound file refused: {:?}", v.err());
            let v = v.unwrap();
            #[cfg(feature = "sync")]
            {
                let by_key = LockedVault::parse(&bound)
                    .unwrap()
                    .unlock_with_key(&v.export_vault_key(), device());
                prop_assert!(by_key.is_ok(), "key path: {:?}", by_key.err());
            }
            let saved = v.serialize();
            let reparsed = VaultFile::parse(&saved);
            prop_assert!(reparsed.is_ok(), "own save refused: {:?}", reparsed.err());
            let reparsed = reparsed.unwrap();
            // NaN keys make `Value` equality useless; the digests compare canonical bytes,
            // and they are what the version 3 manifest vouches for.
            let same = |a: &vault_core::Extras, b: &vault_core::Extras| {
                format::extras_digest(a) == format::extras_digest(b)
            };
            prop_assert_eq!(reparsed.header.digest(), planted.header.digest());
            prop_assert_eq!(reparsed.header.to_bytes(), planted.header.to_bytes());
            prop_assert!(same(&reparsed.manifest.extras, &planted.manifest.extras));
            for (a, b) in reparsed.items.iter().zip(&planted.items) {
                prop_assert!(same(&a.extras, &b.extras));
            }
            let reopened = unlock(&saved);
            prop_assert!(reopened.is_ok(), "own save: {:?}", reopened.err());
            #[cfg(feature = "sync")]
            {
                let by_key = LockedVault::parse(&saved)
                    .unwrap()
                    .unlock_with_key(&v.export_vault_key(), device());
                prop_assert!(by_key.is_ok(), "own save, key path: {:?}", by_key.err());
            }
            let again = VaultFile::parse(&reopened.unwrap().serialize()).unwrap();
            prop_assert_eq!(again.header.to_bytes(), reparsed.header.to_bytes());
        } else if let Err(VaultError::Malformed(msg)) =
            VaultFile::parse(&raw.to_bytes_spelled(seed))
        {
            prop_assert!(is_expected_rejection(&msg), "unexpected: {}", msg);
        }
    }
}

/// The only reasons the parser may refuse what the properties plant. The entries are
/// tiny, shallow, valid CBOR in some spelling, added next to intact known keys, so a
/// refusal is one of: a duplicate key, an entry that does not survive a rewrite, or the
/// one valid item `ciborium` itself cannot read (tag 3 over sixteen bytes past `i128`).
/// Anything else (a bound of the pre-scan in `parse_bounds.rs`, a syntax error, trailing
/// bytes) would mean the pre-scan read some spelling differently from the decoder.
fn is_expected_rejection(msg: &str) -> bool {
    msg.contains(": duplicate map key")
        || msg.ends_with("does not read back as written")
        || msg.contains("integer too large")
}

fn v3_basic_manifest_key() -> &'static [u8; 32] {
    static KEY: std::sync::OnceLock<[u8; 32]> = std::sync::OnceLock::new();
    KEY.get_or_init(|| *manifest_key(V3_BASIC))
}

// ---------------------------------------------------------------------------------------
// L-26 / L-27: the unlock of a file below version 3 drops its plaintext unknown keys
// ---------------------------------------------------------------------------------------

/// A slot of a kind this build does not know, carrying 20,000 bytes: L-27 ballast when
/// planted, a newer build's unlock method when a key holder wrote it.
fn ballast_slot() -> OpaqueSlot {
    let ballast = vec![(t("ballast"), Value::Bytes(vec![0xBB; 20_000]))];
    OpaqueSlot::new(Uuid::from_u128(0x0BA1_1A57), "future-kind", ballast).unwrap()
}

fn with_ballast_slot(f: &mut VaultFile) {
    f.header.slots.insert(0, Slot::Opaque(ballast_slot()));
}

/// Version 1 unstamped (plain, with the fixture's opaque slot, with a planted one), version
/// 1 stamped (plain, and with an opaque slot a key holder wrote), version 2: keys planted
/// at all five sites. The file opens on the password, KEK and key paths; the vault that
/// opens holds none of the keys, keeps every known header key, keeps the opaque slots
/// exactly as read when the header is stamped and holds none when it is not, saves as the
/// same version, and that save reopens on every path. The `LockedVault` still shows the
/// file as it is.
///
/// The enclave slot follows the path when the header was never stamped (security scan
/// 2026-12-05 finding 25): the password unlock holds the password slot alone, and its
/// save no longer knows the enclave slot's id; the KEK and key paths keep it. Under a
/// stamp every path keeps it.
#[test]
fn pre_v3_files_with_planted_keys_open_on_every_path_hold_none_and_save_clean() {
    let fixtures = [
        ("v1-basic", V1_BASIC.to_vec(), 0),
        ("v1-forward", V1_FORWARD.to_vec(), 1),
        (
            "v1-basic, opaque slot planted",
            rewrite(V1_BASIC, with_ballast_slot),
            1,
        ),
        ("v1-stamped", V1_STAMPED.to_vec(), 0),
        (
            "v1-stamped, opaque slot by a key holder",
            rewrite_with_key(V1_STAMPED, with_ballast_slot),
            1,
        ),
        ("v2-basic", V2_BASIC.to_vec(), 0),
    ];
    for (name, fixture, opaque_in_file) in fixtures {
        let (base, slot_id) = with_enclave(&fixture);
        let clean = unlock(&base).unwrap();
        let planted = plant_everywhere(&base, &evil());
        let file = VaultFile::parse(&planted).unwrap();
        let version = file.header.format_version;
        let stamped = file.header.slots_modified_at.is_some();
        assert_eq!(opaque_slots(&file).len(), opaque_in_file, "{name}");
        assert_eq!(
            LockedVault::parse(&planted).unwrap().header(),
            &file.header,
            "{name}: locked view is the file"
        );
        // The header an open vault must hold: the file's, minus the unknown keys and,
        // when nothing vouches for the header, minus the opaque slots.
        let mut want = file.header.clone();
        want.extras.clear();
        want.kdf_extras.clear();
        for slot in want.slots.iter_mut().filter_map(Slot::as_key_mut) {
            slot.extras.clear();
        }
        if !stamped {
            want.slots.retain(|s| s.as_key().is_some());
        }
        let kept = if stamped {
            opaque_slots(&file)
        } else {
            Vec::new()
        };

        for (path, v) in open_on_every_path(&planted, Some(slot_id), &clean) {
            let what = format!("{name} via {path}");
            // A password verifies password slots only: from a header nothing vouches for
            // it keeps no slot of another kind.
            let password_slots_only = !stamped && path == "password";
            let mut want = want.clone();
            if password_slots_only {
                want.slots.retain(|s| s.is_key_of(SlotKind::Password));
                assert_eq!(want.slots.len(), 1, "{what}");
            } else {
                assert!(want.slots.iter().any(|s| s.id() == slot_id), "{what}");
            }
            assert_eq!(v.header(), &want, "{what}: the header held");
            assert_vaults_eq(&v, &clean);

            let saved = v.serialize();
            let out = VaultFile::parse(&saved).unwrap();
            assert_eq!(out.header.format_version, version, "{what}: same version");
            assert_eq!(unknown_keys(&out), [0; 5], "{what}");
            assert_eq!(opaque_slots(&out), kept, "{what}");
            let stamp = file.header.slots_modified_at.or(Some(1));
            assert_eq!(out.header.slots_modified_at, stamp, "{what}: stamp");
            assert_eq!(out.header.vault_id, file.header.vault_id);
            assert_eq!(out.header.created_at, file.header.created_at);
            assert_eq!(out.header.kdf, file.header.kdf);
            let enclave = (!password_slots_only).then_some(slot_id);
            if password_slots_only {
                let by_kek = LockedVault::parse(&saved)
                    .unwrap()
                    .unlock_with_kek(slot_id, &kek());
                assert!(
                    matches!(by_kek, Err(VaultError::Malformed(m)) if m.contains("no such slot")),
                    "{what}: the save does not hold the enclave slot"
                );
            }
            for (again, reopened) in open_on_every_path(&saved, enclave, &v) {
                assert_vaults_eq(&reopened, &clean);
                assert_eq!(reopened.header(), &out.header, "{what}, then {again}");
            }
        }
    }
}

/// An opaque slot in a header without `slots_modified_at` is plaintext nothing vouches
/// for: anyone who can write the file can add one, of any size. An unlock drops it. The
/// plaintext view is unchanged (the slot is listed, and unlocking through it is
/// `NoUsableSlot` as before); the open vault lists only the slots it can use, saves a
/// small header, and slot management, key rotation, the upgrade and the header merge all
/// work on what is left. What is left after a PASSWORD unlock is the password slot alone:
/// the enclave slot of such a header goes too (security scan 2026-12-05 finding 25); the
/// KEK and key paths keep it.
#[test]
fn an_opaque_slot_in_an_unstamped_pre_v3_header_is_dropped_at_unlock() {
    let ballast_id = ballast_slot().id();
    for (name, fixture) in [("v1-basic", V1_BASIC), ("v1-forward", V1_FORWARD)] {
        let (base, enclave) = with_enclave(fixture);
        let planted = rewrite(&base, with_ballast_slot);
        assert!(
            !is_stamped(&planted) && header_len(&planted) > 16 * 1024,
            "{name}"
        );
        let locked = LockedVault::parse(&planted).unwrap();
        let other = SlotKind::Other("future-kind".to_owned());
        assert!(
            locked
                .slots()
                .any(|slot| slot == (ballast_id, other.clone()))
        );
        assert_eq!(
            locked.unlock_with_kek(ballast_id, &kek()).unwrap_err(),
            VaultError::NoUsableSlot,
            "{name}: decided from the plaintext, as before"
        );
        assert_eq!(
            locked.unlock(&secret("not the password")).unwrap_err(),
            VaultError::WrongPassword
        );

        let clean = unlock(&base).unwrap();
        for (path, mut v) in open_on_every_path(&planted, Some(enclave), &clean) {
            let what = format!("{name} via {path}");
            let kinds: Vec<SlotKind> = v.slots().map(|(_, kind)| kind).collect();
            let by_password = path == "password";
            if by_password {
                assert_eq!(kinds, [SlotKind::Password], "{what}");
            } else {
                assert_eq!(kinds, [SlotKind::Password, SlotKind::Enclave], "{what}");
            }
            let saved = v.serialize();
            assert!(header_len(&saved) < 1024, "{what}: {}", header_len(&saved));
            assert!(opaque_slots(&VaultFile::parse(&saved).unwrap()).is_empty());
            let enclave_kept = (!by_password).then_some(enclave);
            assert_eq!(
                open_on_every_path(&saved, enclave_kept, &v).len(),
                kinds.len() + { usize::from(cfg!(feature = "sync")) }
            );
            // The slot is not there to remove, and the saved file does not know its id.
            let gone =
                |e: VaultError| matches!(e, VaultError::Malformed(m) if m.contains("no such slot"));
            assert!(
                gone(v.remove_slot(ballast_id, T_EDIT).unwrap_err()),
                "{what}"
            );
            let relocked = LockedVault::parse(&saved).unwrap();
            assert!(gone(
                relocked.unlock_with_kek(ballast_id, &kek()).unwrap_err()
            ));
            // Slot management, rotation and the upgrade on what is left.
            if by_password {
                assert!(gone(v.remove_slot(enclave, T_EDIT).unwrap_err()), "{what}");
                let relocked = LockedVault::parse(&saved).unwrap();
                assert!(gone(relocked.unlock_with_kek(enclave, &kek()).unwrap_err()));
            } else {
                v.remove_slot(enclave, T_EDIT).unwrap();
            }
            v.change_password(&pw(), &pw(), KdfParams::for_tests(), T_EDIT + 1)
                .unwrap();
            assert_vaults_eq(&unlock(&v.serialize()).unwrap(), &clean);
            // The rotation is also the upgrade below 4, to 5: the same items, now with ids.
            v.rotate_vault_key(&pw(), T_EDIT + 2).unwrap();
            assert_vault_content_eq(&unlock(&v.serialize()).unwrap(), &clean);
            v.upgrade_format(&pw(), T_EDIT + 3).unwrap();
            let upgraded = v.serialize();
            assert_eq!(
                &upgraded[4..6],
                &vault_core::FORMAT_VERSION.to_be_bytes(),
                "{what}"
            );
            assert_eq!(VaultFile::parse(&upgraded).unwrap().header.slots.len(), 1);
            assert_vault_content_eq(&unlock(&upgraded).unwrap(), &clean);
            assert_vaults_eq(&unlock(&upgraded).unwrap(), &v);
        }

        // Header merge. The planted file's header is unstamped, so it is never adopted;
        // after that device's first save it is (stamp 1, L-02), and the slot set that
        // arrives is the one a password unlock kept: the password slot, without the
        // opaque slot and without the enclave slot.
        let mut ours = unlock(fixture).unwrap();
        ours.set_device_id(device());
        let mut peer = unlock(&planted).unwrap();
        peer.set_device_id(other_device());
        assert!(!ours.merge_from(&peer).unwrap().header_updated, "{name}");
        let peer_saved = unlock(&peer.serialize()).unwrap();
        assert!(
            ours.merge_from(&peer_saved).unwrap().header_updated,
            "{name}"
        );
        assert_eq!(ours.header(), peer_saved.header(), "{name}");
        assert!(ours.header().slots.iter().all(|s| s.as_key().is_some()));
        assert_eq!(ours.header().slots.len(), 1, "{name}");
        assert!(unlock(&ours.serialize()).is_ok(), "{name}");
    }
}

/// `NoUsableSlot` is decided from the file as it is, before anything is dropped. And an
/// unstamped file whose slots are all opaque, opened with the vault key, keeps them: a
/// header needs one slot, so nothing is removed and the save still parses.
#[test]
fn a_header_with_only_opaque_slots_reports_no_usable_slot_and_never_saves_without_slots() {
    let only_opaque = rewrite(V1_BASIC, |f| {
        f.header.slots = vec![Slot::Opaque(ballast_slot())];
    });
    assert!(!is_stamped(&only_opaque));
    let locked = LockedVault::parse(&only_opaque).unwrap();
    assert_eq!(locked.unlock(&pw()).unwrap_err(), VaultError::NoUsableSlot);
    assert_eq!(
        locked
            .unlock_with_kek(ballast_slot().id(), &kek())
            .unwrap_err(),
        VaultError::NoUsableSlot
    );
    #[cfg(feature = "sync")]
    {
        let key = unlock(V1_BASIC).unwrap().export_vault_key();
        let v = locked.unlock_with_key(&key, device()).unwrap();
        assert_eq!(v.header().slots, vec![Slot::Opaque(ballast_slot())]);
        let saved = v.serialize();
        let relocked = LockedVault::parse(&saved).expect("a save always parses");
        assert_eq!(
            relocked.unlock(&pw()).unwrap_err(),
            VaultError::NoUsableSlot
        );
        assert!(relocked.unlock_with_key(&key, device()).is_ok());
    }
}

/// Where a manifest vouches for the slot set, an opaque slot is a key holder's and stays
/// verbatim and in position through unlock and save on every path: under a stamped
/// version 1 or 2 header (v1.1 digest) and in a version 3 file. By hand the same slot is
/// `Tampered(Manifest)`. It can still be removed by id.
#[test]
fn an_opaque_slot_under_a_stamp_or_in_a_v3_file_is_kept_verbatim() {
    let fixtures = [
        ("v1-stamped", V1_STAMPED),
        ("v2-basic", V2_BASIC),
        ("v3-basic", V3_BASIC),
    ];
    for (name, base) in fixtures {
        assert!(is_stamped(base), "{name}");
        assert_eq!(
            unlock(&rewrite(base, with_ballast_slot)).unwrap_err(),
            VaultError::Tampered(TamperKind::Manifest),
            "{name}: by hand"
        );
        let file = rewrite_with_key(base, with_ballast_slot);
        let slots = VaultFile::parse(&file).unwrap().header.slots;
        assert_eq!(slots[0], Slot::Opaque(ballast_slot()));
        let clean = unlock(base).unwrap();
        for (path, v) in open_on_every_path(&file, None, &clean) {
            assert_eq!(v.header().slots, slots, "{name} via {path}");
            let saved = v.serialize();
            assert_eq!(VaultFile::parse(&saved).unwrap().header.slots, slots);
            for (_, reopened) in open_on_every_path(&saved, None, &v) {
                assert_eq!(reopened.header().slots, slots, "{name} via {path}");
            }
        }
        let mut v = unlock(&file).unwrap();
        v.set_device_id(device());
        v.remove_slot(ballast_slot().id(), u64::MAX / 2).unwrap();
        assert!(v.header().slots.iter().all(|s| s.as_key().is_some()));
        assert_vaults_eq(&unlock(&v.serialize()).unwrap(), &clean);
    }
}

/// L-27: 20,000 bytes of unknown header keys in a version 1 or 2 file took the header past
/// 16 KiB and every save rewrote them. After unlock and save the header is exactly as long
/// as the unplanted file's, and stays so over further saves.
#[test]
fn header_ballast_in_a_pre_v3_file_is_gone_after_unlock_and_save() {
    for (name, fixture) in [("v1-basic", V1_BASIC), ("v2-basic", V2_BASIC)] {
        let planted = rewrite(fixture, |f| {
            f.header.extras = vec![(t("ballast"), Value::Bytes(vec![0xBB; 20_000]))];
        });
        assert!(header_len(&planted) > 16 * 1024, "{name}");
        let clean_len = header_len(&unlock(fixture).unwrap().serialize());
        assert!(clean_len < 1024, "{name}: {clean_len}");

        let mut bytes = planted;
        for save in 0..3 {
            let mut v = unlock(&bytes).unwrap();
            v.set_device_id(device());
            v.insert(sample_item(save, T_EDIT + save), T_EDIT + save);
            bytes = v.serialize();
            assert_eq!(header_len(&bytes), clean_len, "{name}: save {save}");
            assert_eq!(bytes[4..6], fixture[4..6], "{name}: same version");
        }
    }
}

/// Forward compatibility from version 3 on is unchanged: `v3-meta` (unknown keys at every
/// site, all bound) keeps every one of them through an unlock on each path, a save and a
/// merge with its own copy.
#[test]
fn a_v3_file_keeps_every_unknown_key_on_every_unlock_path() {
    let committed = VaultFile::parse(V3_META).unwrap();
    assert_eq!(unknown_keys(&committed), [1, 1, 1, 1, 1]);
    // Enrolling Touch ID changes the slot set and the stamp, nothing else.
    let mut enrolled = unlock(V3_META).unwrap();
    enrolled.set_device_id(device());
    let slot_id = enrolled.add_enclave_slot(&kek(), T_EDIT);
    let base = enrolled.serialize();
    let file = VaultFile::parse(&base).unwrap();
    assert_eq!(file.header.format_version, 3);
    assert_eq!(unknown_keys(&file), [1, 1, 1, 1, 1]);
    assert_eq!(file.header.extras, committed.header.extras);

    for (path, mut v) in open_on_every_path(&base, Some(slot_id), &enrolled) {
        assert_eq!(v.header(), &file.header, "{path}: the whole header");
        let report = v.merge_from(&unlock(&base).unwrap()).unwrap();
        assert!(!report.changed(), "{path}: {report:?}");
        let saved = v.serialize();
        let out = VaultFile::parse(&saved).unwrap();
        assert_eq!(out.header, file.header, "{path}");
        assert_eq!(out.manifest.extras, file.manifest.extras, "{path}");
        assert_eq!(out.items.len(), file.items.len());
        for (a, b) in out.items.iter().zip(&file.items) {
            assert_eq!((a.id, &a.extras), (b.id, &b.extras), "{path}");
        }
        assert_eq!(open_on_every_path(&saved, Some(slot_id), &v).len(), {
            if cfg!(feature = "sync") { 3 } else { 2 }
        });
    }
}

// ---------------------------------------------------------------------------------------
// The stamped pre-3 header, merge and sync
// ---------------------------------------------------------------------------------------

/// A stamped header below version 3 has its `kdf` and slot maps, unknown keys included,
/// under the v1.1 `header_digest`. The unlock verifies the file with them and then drops
/// them, so the next save writes a header with the same stamp but another digest. That
/// save is self-consistent (the writer seals the manifest over the header it writes): it
/// opens on every path, and the dropped keys cannot be put back without the vault key.
#[test]
fn a_stamped_pre_v3_header_loses_its_kdf_and_slot_keys_and_the_save_is_self_consistent() {
    // What a build before 2026-11-28 left on disk after the first save of `v1-forward`:
    // stamp 1, with the fixture's kdf and slot keys inside the digest.
    let forward_stamped = {
        let committed = VaultFile::parse(V1_FORWARD).unwrap();
        let first_save = unlock(V1_FORWARD).unwrap().serialize();
        let bytes = rewrite_with_key(&first_save, |f| {
            f.header.kdf_extras = committed.header.kdf_extras.clone();
            f.header.slots = committed.header.slots.clone();
        });
        rewrite(&bytes, |f| {
            f.header.extras = committed.header.extras.clone();
            f.manifest.extras = committed.manifest.extras.clone();
            f.items[0].extras = committed.items[0].extras.clone();
        })
    };
    let old_forward = VaultFile::parse(&forward_stamped).unwrap();
    assert_eq!(old_forward.header.slots_modified_at, Some(1));
    assert_eq!(unknown_keys(&old_forward), [1, 1, 1, 1, 1]);

    let manifest = VaultError::Tampered(TamperKind::Manifest);
    let cases = [
        ("v1-stamped", plant_everywhere(V1_STAMPED, &evil())),
        ("v2-basic", plant_everywhere(V2_BASIC, &evil())),
        ("v1-forward after an old first save", forward_stamped),
    ];
    for (name, planted) in cases {
        let file = VaultFile::parse(&planted).unwrap();
        let stamp = (file.header.slots_modified_at, file.header.slots_device_id);
        assert!(stamp.0.is_some(), "{name}: stamped");
        // The digest really covers those keys: removing one by hand breaks the manifest.
        let stripped = rewrite(&planted, |f| f.header.kdf_extras.clear());
        assert_eq!(unlock(&stripped).unwrap_err(), manifest, "{name}");

        let clean = unlock(&planted).unwrap();
        for (path, v) in open_on_every_path(&planted, None, &clean) {
            let what = format!("{name} via {path}");
            let saved = v.serialize();
            let out = VaultFile::parse(&saved).unwrap();
            assert_eq!(out.header.format_version, file.header.format_version);
            assert_eq!(
                (out.header.slots_modified_at, out.header.slots_device_id),
                stamp,
                "{what}: the stamp does not move"
            );
            assert_eq!(unknown_keys(&out), [0; 5], "{what}");
            assert_eq!(opaque_slots(&out), opaque_slots(&file), "{what}");
            assert_ne!(out.header.digest(), file.header.digest(), "{what}");
            for (_, reopened) in open_on_every_path(&saved, None, &v) {
                assert_vaults_eq(&reopened, &clean);
            }
            // The manifest now vouches for the header without the keys.
            let back = rewrite(&saved, |f| {
                f.header.kdf_extras = file.header.kdf_extras.clone()
            });
            assert_eq!(unlock(&back).unwrap_err(), manifest, "{what}");
        }
    }
}

/// What vault-sync does with a primary that changed on disk (03 §3 step 6, `merge_in`):
/// open the disk copy with the cached key, merge it into ours, then merge ours back into
/// it to learn whether the disk lacks anything. `(changed, header_updated, must_write)`.
fn sync_step(ours: &mut UnlockedVault, disk: &[u8]) -> (bool, bool, bool) {
    let locked = LockedVault::parse(disk).unwrap();
    #[cfg(feature = "sync")]
    let mut theirs = locked
        .unlock_with_key(&ours.export_vault_key(), device())
        .unwrap();
    #[cfg(not(feature = "sync"))]
    let mut theirs = {
        let mut theirs = locked.unlock(&pw()).unwrap();
        theirs.set_device_id(device());
        theirs
    };
    let report = ours.merge_from(&theirs).unwrap();
    let disk_behind = theirs.merge_from(ours).unwrap().changed();
    (
        report.changed(),
        report.header_updated,
        report.changed() || disk_behind,
    )
}

/// One session of a device on `start`, with `plant` applied to every file another party
/// leaves on disk (the identity for the control run). Returns every sync decision made.
fn session(start: &[u8], plant: &dyn Fn(&[u8]) -> Vec<u8>) -> Vec<(bool, bool, bool)> {
    let mut log = Vec::new();
    let disk = plant(start);
    let mut ours = unlock(&disk).unwrap();
    ours.set_device_id(device());
    // The file we opened is polled again and again.
    for _ in 0..3 {
        log.push(sync_step(&mut ours, &disk));
    }
    // A real edit, one save. Our own file is read back (a fresh process would).
    let id = ours.insert(sample_item(1, T_EDIT), T_EDIT);
    let mut saved = ours.serialize();
    assert_eq!(unknown_keys(&VaultFile::parse(&saved).unwrap()), [0; 5]);
    for _ in 0..3 {
        let step = sync_step(&mut ours, &saved);
        log.push(step);
        if step.2 {
            saved = ours.serialize();
        }
    }
    // Another party writes our state back with its keys at every site (same header
    // stamp): an older build that still holds them, or the attacker again.
    let replanted = plant(&saved);
    for _ in 0..3 {
        log.push(sync_step(&mut ours, &replanted));
    }
    // A second device that opened the starting file takes our save, edits, saves; we
    // take that.
    let mut peer = unlock(&plant(start)).unwrap();
    peer.set_device_id(other_device());
    let report = peer.merge_from(&unlock(&saved).unwrap()).unwrap();
    log.push((report.changed(), report.header_updated, false));
    peer.set_field_named(id, "username", secret("from the peer"), T_EDIT + 10)
        .unwrap();
    let peer_saved = plant(&peer.serialize());
    for _ in 0..3 {
        log.push(sync_step(&mut ours, &peer_saved));
    }
    let last = VaultFile::parse(&ours.serialize()).unwrap();
    assert_eq!(unknown_keys(&last), [0; 5]);
    assert_eq!(last.header.format_version, u16::from(start[5]));
    log
}

/// No write-back loop. A file below version 3 with keys planted at every site never makes
/// vault-sync's reconcile ask for a write on its own: every decision of a whole session
/// (poll of the opened file, own save read back, the keys put back by another party under
/// the same header stamp, a second device's save) is the same as for the unplanted file,
/// and on the stamped fixtures a poll of an unchanged or merely replanted file is always
/// "nothing changed, nothing to write".
#[test]
fn planted_keys_in_a_pre_v3_file_never_cause_a_write_or_a_header_change() {
    let fixtures = [
        ("v1-stamped", V1_STAMPED),
        ("v2-basic", V2_BASIC),
        ("v1-forward", V1_FORWARD),
        ("v1-basic", V1_BASIC),
    ];
    for (name, fixture) in fixtures {
        let control = session(fixture, &|bytes| bytes.to_vec());
        // Keys at every site, and an opaque slot wherever it can be planted without the
        // vault key (an unstamped header).
        let planted = session(fixture, &|bytes| {
            let bytes = plant_everywhere(bytes, &evil());
            if is_stamped(&bytes) {
                bytes
            } else {
                rewrite(&bytes, with_ballast_slot)
            }
        });
        assert_eq!(planted, control, "{name}: the keys change no decision");

        let quiet = (false, false, false);
        // Polls of the opened file: never a change, never a write.
        assert_eq!(planted[..3], [quiet; 3], "{name}");
        // Our save read back: at most the one adoption of our own first-save stamp by a
        // header that was unstamped in memory (L-02), then quiet.
        assert_eq!(planted[3].1, !is_stamped(fixture), "{name}");
        assert_eq!(planted[4..6], [quiet; 2], "{name}");
        // The keys put back under the same stamp: nothing.
        assert_eq!(planted[6..9], [quiet; 3], "{name}");
        // The peer's edit arrives once; then quiet.
        assert!(planted[10].0, "{name}: the peer's edit is merged");
        assert_eq!(planted[11..], [quiet; 2], "{name}");
    }
}
