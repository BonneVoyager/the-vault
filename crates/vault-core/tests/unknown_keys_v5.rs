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
//! 2. An unlock of a file below version 3 dropped its plaintext unknown keys; its tests
//!    went with formats 1 to 4 (package 5a, 2026-12-23).
//!
//! Every test here runs on files at 5 (`pre_v3_unknown_keys.rs` until 2026-12-23, when the
//! four tests of rule 1 that read files below 5 were moved to the committed `v5-*` files).
//!
//! The `LockedVault` is never changed: it reads the file as it is on disk.

mod common;

use ciborium::Value;
use common::*;
use proptest::prelude::*;
use vault_core::format::{self, VaultFile};
use vault_core::{FORMAT_VERSION, LockedVault, SecretVec, UnlockedVault, Uuid, VaultError};

const FIXTURE_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
/// Two items, no unknown plaintext key, one password slot.
const V5_BASIC: &[u8] = include_bytes!("fixtures/v5-basic.vault");
/// Unknown keys at every plaintext site, an opaque slot with one of its own, and a known
/// slot with one (the file at 5 that stands where `v1-forward` and `v3-meta` stood).
const V5_META: &[u8] = include_bytes!("fixtures/v5-meta.vault");
/// `v3-meta` upgraded to 5: unknown keys at every plaintext site, no opaque slot.
const V5_FROM_V3_META: &[u8] = include_bytes!("fixtures/v5-from-v3-meta.vault");
/// `v1-basic` upgraded to 5: three items.
const V5_FROM_V1_BASIC: &[u8] = include_bytes!("fixtures/v5-from-v1-basic.vault");
/// Four items with history.
const V5_HISTORY: &[u8] = include_bytes!("fixtures/v5-history.vault");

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

fn kek() -> SecretVec<u8> {
    SecretVec::new(vec![0x5A; 32])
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
/// record and the manifest record (and the `kdf` and slot maps, an opaque slot included)
/// of a file. Before the fix the file parsed, opened, and every save of it wrote the
/// same key twice, which the parser then refused. Now it is `Malformed` at parse, while
/// either key alone is still accepted. (On files at 1 to 3 until 2026-12-23; the files at
/// 5 here have no unknown key, unknown keys at every site, and an opaque slot.)
#[test]
fn keys_equal_after_canonicalisation_are_malformed_at_parse() {
    let fixtures = [
        ("v5-basic", V5_BASIC),
        ("v5-meta", V5_META),
        ("v5-from-v3-meta", V5_FROM_V3_META),
        ("v5-history", V5_HISTORY),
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
/// every site of files at 5 (on files at 1 to 3 until 2026-12-23), in a planted opaque
/// slot, and in a decrypted item payload.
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
        ("v5-basic", V5_BASIC),
        ("v5-from-v1-basic", V5_FROM_V1_BASIC),
        ("v5-meta", V5_META),
        ("v5-from-v3-meta", V5_FROM_V3_META),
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
    let at_5 = |(_, bytes): &(String, Vec<u8>)| bytes[4..6] == FORMAT_VERSION.to_be_bytes();
    for (name, bytes) in fixtures().into_iter().filter(at_5) {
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

            // A file that opens with these keys in it: bound by a writer that holds the key,
            // spelled exactly as planted; the unlock keeps every one.
            let openable = everywhere.sealed_spelled(&manifest_key, 0).unwrap();
            let planted = VaultFile::parse(&openable).unwrap();
            // Every path verifies the file as spelled; the last one opened is saved.
            let opened = open_on_every_path(&openable, None, &clean);
            let (_, v) = opened.into_iter().next_back().unwrap();
            let saved = v.serialize();
            let reparsed = VaultFile::parse(&saved)
                .unwrap_or_else(|e| panic!("{what}: own save refused: {e}"));
            assert_eq!(reparsed.header.format_version, version, "{what}");
            // Forward compatibility from version 3 on: every key is still there.
            let mut written = reparsed.header.clone();
            if planted.header.slots_modified_at.is_none() {
                // `v5-unstamped` (2026-12-23): the first save stamps a never-stamped header
                // (1, by the saving device) and changes nothing else in it.
                let stamp = (written.slots_modified_at, written.slots_device_id);
                assert_eq!(stamp, (Some(1), Some(device())), "{what}");
                (written.slots_modified_at, written.slots_device_id) = (None, None);
            }
            assert_eq!(written.to_bytes(), planted.header.to_bytes(), "{what}");
            assert_eq!(written.digest(), planted.header.digest(), "{what}");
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
    /// at every site of a file at 5 with an opaque slot and of one without (a version 1
    /// file with an opaque slot and a version 3 file until 2026-12-23):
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
        for base in [V5_META, V5_FROM_V3_META] {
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

    /// The same through an open vault that **keeps** the keys: a file at 5 with
    /// arbitrary unknown keys in arbitrary spellings at every site, sealed by a key holder
    /// over the file exactly as spelled. If the parser accepts it, the manifest verifies
    /// on the password path and on the key path, and what `serialize` writes parses,
    /// carries the same keys under the same digests, verifies on both paths again and is
    /// a fixpoint of a further unlock and save. (`..._v3_file_...` on `v3-basic` until
    /// 2026-12-23.)
    #[test]
    fn an_accepted_v5_file_survives_unlock_and_save_with_its_keys(
        entries in small_entries(),
        seed in any::<u64>(),
    ) {
        let raw = planted_at(V5_BASIC, &RawSite::ALL, &entries);
        if let Some(bound) = raw.sealed_spelled(v5_basic_manifest_key(), seed) {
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
            // and they are what the manifest vouches for (from version 3 on).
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

fn v5_basic_manifest_key() -> &'static [u8; 32] {
    static KEY: std::sync::OnceLock<[u8; 32]> = std::sync::OnceLock::new();
    KEY.get_or_init(|| *manifest_key(V5_BASIC))
}
