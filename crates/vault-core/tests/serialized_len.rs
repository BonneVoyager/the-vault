//! `UnlockedVault::serialized_len` and `serialized_len_with` (02 "out"): the length a save
//! would have, computed without sealing anything, must be **exactly** `serialize().len()`,
//! for every format version, header state and item shape, and across every point where a
//! CBOR head changes length (23/24, 255/256, 65 535/65 536 elements or bytes).
//!
//! The reference is always the real thing: bytes from `serialize`. For
//! `serialized_len_with` it is a second vault, unlocked from the same bytes, into which the
//! same items were inserted (the property test), or the measured vault itself after the
//! prediction was taken (the deterministic tests, which need no second Argon2 run).

mod common;

use ciborium::Value;
use common::*;
use proptest::prelude::*;
use proptest::test_runner::FileFailurePersistence;
use vault_core::format::VaultFile;
use vault_core::{
    AttachmentRef, AttachmentTombstone, Extras, FORMAT_VERSION, Field, FieldKind, FieldTombstone,
    HistoryEntry, Item, ItemIcon, OpaqueSlot, SecretVec, Slot, UnlockedVault, Uuid, VaultError,
};

/// A clock value as every real one is: nine bytes as a CBOR integer.
const NOW: u64 = 1_800_000_000_000;

// -------------------------------------------------------------------------------------------
// helpers
// -------------------------------------------------------------------------------------------

/// Every committed fixture, by file name, in name order.
fn fixtures() -> Vec<(String, Vec<u8>)> {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let mut out: Vec<(String, Vec<u8>)> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.is_file() && p.extension().is_some_and(|e| e == "vault"))
        .map(|p| {
            let name = p.file_name().unwrap().to_str().unwrap().to_owned();
            (name, std::fs::read(&p).unwrap())
        })
        .collect();
    out.sort();
    out
}

/// `serialize`, with the length checked against `serialized_len` first.
#[track_caller]
fn exact(v: &UnlockedVault) -> Vec<u8> {
    let predicted = v.serialized_len();
    let bytes = v.serialize();
    assert_eq!(predicted, bytes.len(), "serialized_len vs serialize");
    bytes
}

/// A small live item with a fresh id; `i` only varies the content.
fn small(i: usize) -> Item {
    let mut item = Item::new(format!("i{}", i % 10), device(), NOW);
    item.fields
        .push(Field::new("p", FieldKind::Password, secret("x"), NOW));
    item
}

/// Take the prediction for every prefix of `extra` on the vault as it is, then insert the
/// items one at a time and hold each prediction against the bytes. Returns the files, the
/// one before any insert first.
#[track_caller]
fn check_prefixes(v: &mut UnlockedVault, extra: &[Item], now: u64) -> Vec<Vec<u8>> {
    let predicted: Vec<usize> = (0..=extra.len())
        .map(|k| v.serialized_len_with(&extra[..k], now).unwrap())
        .collect();
    let mut files = vec![exact(v)];
    for item in extra {
        v.try_insert(item.clone(), now).unwrap();
        files.push(exact(v));
    }
    for (k, file) in files.iter().enumerate() {
        assert_eq!(predicted[k], file.len(), "with {k} more items");
    }
    files
}

fn item_count(file: &[u8]) -> usize {
    VaultFile::parse(file).unwrap().items.len()
}

fn manifest_ct_len(file: &[u8]) -> usize {
    VaultFile::parse(file).unwrap().manifest.ct.len()
}

/// True when the lengths `f` gives for `files` include both `edge - 1` or less and `edge`
/// or more with a step across it: the boundary lies inside what was checked.
fn crosses(files: &[Vec<u8>], edge: usize, f: impl Fn(&[u8]) -> usize) -> bool {
    let lens: Vec<usize> = files.iter().map(|b| f(b)).collect();
    lens.windows(2).any(|w| w[0] < edge && w[1] >= edge)
}

// -------------------------------------------------------------------------------------------
// every fixture, every version
// -------------------------------------------------------------------------------------------

/// Every committed file after unlock (versions 1 to 4, headers stamped and never stamped,
/// unknown keys at every site, opaque slots, tombstones, attachments) and a new vault:
/// the length is exact as opened, after a first save, and with an item more.
#[test]
fn every_fixture_and_a_new_vault_measure_exactly() {
    let mut versions = std::collections::BTreeSet::new();
    let (mut stamped, mut unstamped, mut opaque) = (0, 0, 0);
    let all = fixtures();
    assert!(all.len() >= 16, "fixtures found: {}", all.len());
    for (name, bytes) in &all {
        let mut v = unlock(bytes).unwrap_or_else(|e| panic!("{name}: {e}"));
        versions.insert(v.header().format_version);
        match v.header().slots_modified_at {
            Some(_) => stamped += 1,
            None => unstamped += 1,
        }
        opaque += v
            .header()
            .slots
            .iter()
            .filter(|s| matches!(s, Slot::Opaque(_)))
            .count();
        let saved = exact(&v);
        if v.header().slots_modified_at.is_none() {
            // The never-stamped header is written stamped (01 §2): 37 bytes of stamp and
            // 34 of device id that the file as committed does not have.
            let file = VaultFile::parse(&saved).unwrap();
            assert_eq!(file.header.slots_modified_at, Some(1), "{name}");
            assert!(file.header.slots_device_id.is_some(), "{name}");
        }
        // The saved file, opened again, measures itself too.
        let again = unlock(&saved).unwrap_or_else(|e| panic!("{name}: resaved: {e}"));
        assert_eq!(exact(&again).len(), saved.len(), "{name}");
        check_prefixes(&mut v, &[small(0), sample_item(1, NOW), small(2)], NOW);
    }
    assert_eq!(
        versions.into_iter().collect::<Vec<_>>(),
        (1..=FORMAT_VERSION).collect::<Vec<_>>()
    );
    assert!(stamped >= 9 && unstamped >= 4, "{stamped} / {unstamped}");
    assert!(opaque >= 1, "opaque slots kept by an unlock: {opaque}");

    let mut fresh = new_vault();
    assert_eq!(exact(&fresh).len(), fresh.serialized_len());
    check_prefixes(&mut fresh, &[small(0), sample_item(1, NOW)], NOW);
}

// -------------------------------------------------------------------------------------------
// head boundaries, deterministic
// -------------------------------------------------------------------------------------------

/// Item counts 0 to 26 and 250 to 259, one item at a time, in a version 4 and a version 1
/// vault: the body array (items + 1) passes 24 and 256 elements, the manifest payload array
/// 24 and 256 entries, and the manifest ciphertext 256 bytes.
#[test]
fn item_counts_across_the_one_and_two_byte_array_heads() {
    for mut v in [new_vault(), unstamped_vault()] {
        let version = v.header().format_version;
        let low: Vec<Item> = (0..26).map(small).collect();
        let files = check_prefixes(&mut v, &low, NOW);
        assert!(crosses(&files, 23, item_count), "v{version}: body 24");
        assert!(crosses(&files, 24, item_count), "v{version}: manifest 24");
        assert!(
            crosses(&files, 256, manifest_ct_len),
            "v{version}: manifest ciphertext 256 bytes"
        );
        for i in 26..250 {
            v.insert(small(i), NOW);
        }
        let high: Vec<Item> = (250..259).map(small).collect();
        let files = check_prefixes(&mut v, &high, NOW);
        assert!(crosses(&files, 255, item_count), "v{version}: body 256");
        assert!(crosses(&files, 256, item_count), "v{version}: manifest 256");
    }
}

/// The manifest ciphertext passes 65 536 bytes (its byte-string head goes from three bytes
/// to five): at 1 075 items with the 61-byte entries of version 4, at 2 427 with the
/// 27-byte entries of version 1.
#[test]
fn the_manifest_ciphertext_across_the_64_kib_head() {
    for (mut v, start) in [(new_vault(), 1_072), (unstamped_vault(), 2_424)] {
        let version = v.header().format_version;
        for _ in 0..start {
            v.insert(Item::new("", device(), NOW), NOW);
        }
        let more: Vec<Item> = (0..6).map(small).collect();
        let files = check_prefixes(&mut v, &more, NOW);
        assert!(
            crosses(&files, 65_536, manifest_ct_len),
            "v{version}: {} to {} bytes",
            manifest_ct_len(&files[0]),
            manifest_ct_len(files.last().unwrap())
        );
    }
}

/// 65 533 to 65 537 items, end to end: the body array passes 65 536 elements (five-byte
/// head) at 65 535 items and the manifest payload array at 65 536. Each measurement and
/// each file is a pass over 65 536 items, about 25 s in all in a debug build, so this one
/// runs on request (`cargo test -p vault-core --test serialized_len -- --ignored`); the
/// same two heads are held against the writer on every run by the unit test
/// `format::tests::file_len_is_the_length_of_the_file_across_every_head`.
#[test]
#[ignore = "about 25 s in a debug build; the unit test in format.rs covers the same heads"]
fn item_counts_across_the_four_byte_array_head() {
    let mut v = new_vault();
    for _ in 0..65_533 {
        v.insert(Item::new("", device(), NOW), NOW);
    }
    let more: Vec<Item> = (0..4).map(small).collect();
    let predicted: Vec<usize> = (0..=more.len())
        .map(|k| v.serialized_len_with(&more[..k], NOW).unwrap())
        .collect();
    // Per item its record and its entry, the same every time; each of the two array heads
    // adds two bytes once.
    let steps: Vec<usize> = predicted.windows(2).map(|w| w[1] - w[0]).collect();
    assert_eq!(steps[1], steps[0] + 2, "body head at 65 535 items");
    assert_eq!(steps[2], steps[0] + 2, "manifest head at 65 536 items");
    assert_eq!(steps[3], steps[0]);
    // Real files: below both heads, between the two, and above both.
    assert_eq!(exact(&v).len(), predicted[0]);
    for (k, item) in more.iter().enumerate() {
        v.try_insert(item.clone(), NOW).unwrap();
        if k == 1 || k == 3 {
            let file = exact(&v);
            assert_eq!(file.len(), predicted[k + 1]);
            assert_eq!(item_count(&file), 65_534 + k);
        }
    }
}

/// One item whose only field value grows a byte at a time: the value's text head, the
/// `ItemPlain` length and the ciphertext's byte-string head pass 24, 256 and 65 536.
#[test]
fn an_item_ciphertext_across_every_byte_string_head() {
    let one_field = |id: Uuid, len: usize, now: u64| {
        let mut item = Item::new("", device(), now);
        item.id = id;
        item.created_at = None;
        let mut f = Field::new("", FieldKind::Notes, secret("v".repeat(len)), now);
        f.id = Uuid::from_u128(0x52);
        item.fields.push(f);
        item
    };
    let ct_len = |file: &[u8], id: Uuid| {
        let parsed = VaultFile::parse(file).unwrap();
        parsed.items.iter().find(|r| r.id == id).unwrap().ct.len()
    };
    let mut seen = std::collections::BTreeSet::new();

    // A ciphertext under 256 bytes: at format 5 a field carries the id of its value, and
    // the smallest live item with a field is past that sealed. So the one-byte head is
    // crossed by an item without a field whose title grows, with one-byte stamps (a clock
    // at 0) and new ids, so that no stamp moves.
    let mut v = new_vault();
    for len in 0..=100 {
        let mut item = Item::new("t".repeat(len), device(), 0);
        item.created_at = None;
        let files = check_prefixes(&mut v, std::slice::from_ref(&item), 0);
        seen.insert(ct_len(&files[1], item.id));
    }
    assert!(seen.first().is_some_and(|shortest| *shortest < 200));
    // At a real clock, one item at a time in a vault emptied in between (at format 5 an
    // insert never replaces): the two-byte and four-byte heads.
    for len in (0..=300).chain(65_200..=65_560) {
        let item = one_field(Uuid::from_u128(0x2000 + len as u128), len, NOW);
        let files = check_prefixes(&mut v, std::slice::from_ref(&item), NOW);
        seen.insert(ct_len(&files[1], item.id));
        v.delete(item.id, NOW).unwrap();
        v.purge_tombstones_older_than(u64::MAX);
        assert_eq!(v.items_including_deleted().count(), 101);
    }
    for edge in [255, 256, 65_535, 65_536] {
        assert!(
            seen.contains(&edge),
            "a ciphertext of exactly {edge} bytes; shortest {:?}",
            seen.first()
        );
    }

    // Below format 5 the same item again and again: every step is a replacement, measured
    // before it is made.
    let mut seen = std::collections::BTreeSet::new();
    let mut v = v4_vault();
    for len in 0..=40 {
        let item = one_field(Uuid::from_u128(0x1000 + len as u128), len, 0);
        let files = check_prefixes(&mut v, std::slice::from_ref(&item), 0);
        seen.insert(ct_len(&files[1], item.id));
    }
    let mut v = v4_vault();
    let id = Uuid::from_u128(0x51);
    for len in (0..=300).chain(65_200..=65_560) {
        let item = one_field(id, len, NOW);
        let files = check_prefixes(&mut v, std::slice::from_ref(&item), NOW);
        assert_eq!(item_count(&files[1]), 1, "a replacement, not an addition");
        seen.insert(ct_len(&files[1], id));
    }
    for edge in [255, 256, 65_535, 65_536] {
        assert!(
            seen.contains(&edge),
            "version 4: a ciphertext of exactly {edge} bytes; shortest {:?}",
            seen.first()
        );
    }
}

/// Slots from 1 to the cap of 256: the header's slot array passes 24 and 256 elements.
/// (The header's own length is a fixed four-byte field of the prefix, not a CBOR head.)
#[test]
fn slot_counts_across_the_array_heads() {
    let mut v = new_vault();
    let kek = SecretVec::new(vec![7u8; 32]);
    for slots in 2..=256 {
        v.try_add_enclave_slot(&kek, NOW + slots).unwrap();
        assert_eq!(v.header().slots.len() as u64, slots);
        if !(20..250).contains(&slots) || slots % 50 == 0 {
            exact(&v);
        }
    }
    assert!(v.try_add_enclave_slot(&kek, NOW + 999).is_err());
    exact(&v);
}

// -------------------------------------------------------------------------------------------
// what try_insert does, measured
// -------------------------------------------------------------------------------------------

/// The stamps an insert writes take five bytes below 2^32 and nine from there on, so the
/// length depends on `now` exactly there and nowhere above.
#[test]
fn the_length_depends_on_now_only_below_two_to_the_32() {
    let v = new_vault();
    let mut item = Item::new("t", device(), 0);
    item.created_at = None;
    item.fields
        .push(Field::new("p", FieldKind::Password, secret("x"), 0));
    let extra = [item];
    let at = |now: u64| v.serialized_len_with(&extra, now).unwrap();
    let edge = 1u64 << 32;
    // The record's `modified_at`, the manifest entry's, and the four attribute stamps.
    assert_eq!(at(edge) - at(edge - 1), 6 * 4);
    for now in [edge + 1, NOW, NOW + 86_400_000, u64::MAX - 1, u64::MAX] {
        assert_eq!(at(now), at(edge), "now = {now}");
    }
    for now in [0, 23, 24, 255, 256, 65_535, 65_536, edge - 1, edge, NOW] {
        let mut w = new_vault();
        let predicted = w.serialized_len_with(&extra, now).unwrap();
        w.try_insert(extra[0].clone(), now).unwrap();
        assert_eq!(predicted, exact(&w).len(), "now = {now}");
    }
}

/// An id that is already in the vault, or twice in the list, is measured as the
/// replacement `try_insert` makes of it below format 5, including the record-level unknown
/// keys a replaced record loses (the `v4-meta` item carries some).
#[test]
fn a_replacement_is_measured_as_a_replacement() {
    let mut v = unlock(include_bytes!("fixtures/v4-meta.vault")).unwrap();
    let before = exact(&v);
    let stored = v.items_including_deleted().next().unwrap().clone();
    let file = VaultFile::parse(&before).unwrap();
    assert!(
        !file.items[0].extras.is_empty(),
        "the fixture's record has unknown keys"
    );

    // The stored item, unchanged, inserted again: the same content at a later stamp, and
    // the record keys gone.
    let mut twice = small(1);
    twice.title = "a longer title than the first copy has".into();
    let mut first = twice.clone();
    first.title = "short".into();
    let extra = [stored.clone(), first, small(2), twice];
    let files = check_prefixes(&mut v, &extra, NOW);
    assert_eq!(item_count(&files[1]), 1, "replaced, not added");
    assert!(files[1].len() < before.len(), "the record keys are dropped");
    assert!(
        VaultFile::parse(&files[1]).unwrap().items[0]
            .extras
            .is_empty()
    );
    assert_eq!(
        item_count(&files[4]),
        3,
        "the second copy replaced the first"
    );
    // The replacement is stamped past the stored item, whatever `now` says.
    let mut w = unlock(include_bytes!("fixtures/v4-meta.vault")).unwrap();
    check_prefixes(&mut w, std::slice::from_ref(&stored), 0);
    assert_eq!(
        w.get(stored.id).unwrap().modified_at,
        stored.modified_at + 1
    );

    // And past an earlier copy in the same list: at a clock of 0 the second copy's own
    // stamps would take one byte each, but it is stamped after the first copy's 2^32.
    let mut early = small(3);
    (early.modified_at, early.created_at) = (0, None);
    early.fields[0].modified_at = 0;
    let mut late = early.clone();
    late.fields[0].modified_at = 1 << 32;
    // (From format 5 on there is no replacement to measure: the list is refused as
    // `try_insert` refuses its second item, and nothing is measured.)
    let refused = new_vault().serialized_len_with(&[late.clone(), early.clone()], 0);
    assert!(
        matches!(&refused, Err(VaultError::Malformed(m)) if m.contains("is already in the vault")),
        "{refused:?}"
    );
    let mut w = v4_vault();
    let alone = w
        .serialized_len_with(std::slice::from_ref(&early), 0)
        .unwrap();
    let files = check_prefixes(&mut w, &[late, early.clone()], 0);
    assert_eq!(w.get(early.id).unwrap().modified_at, (1 << 32) + 1);
    // The record's stamp, the entry's and the four attribute stamps, eight bytes each.
    assert_eq!(files[2].len(), alone + 6 * 8);
}

/// An item `try_insert` refuses gives the same error, and nothing is measured or changed.
#[test]
fn an_invalid_item_is_the_error_try_insert_gives() {
    let mut v = new_vault();
    v.insert(sample_item(0, NOW), NOW);
    let before = exact(&v).len();

    let mut dup_field = small(0);
    dup_field.fields.push(dup_field.fields[0].clone());
    let mut bad_ref = small(1);
    let mut r = vault_core::attachment::new_ref("a.bin", 3 << 20, NOW).unwrap();
    r.chunk_nonces.pop();
    bad_ref.attachments.push(r);
    let mut twice = small(2);
    let r = vault_core::attachment::new_ref("b.bin", 5, NOW).unwrap();
    twice.attachments = vec![r.clone(), r.clone()];
    let mut marked = small(3);
    marked.attachments.push(r.clone());
    marked.removed_attachments.push(AttachmentTombstone {
        id: r.id,
        removed_at: NOW,
    });

    for (what, bad) in [
        ("duplicate field id", dup_field),
        ("invalid reference", bad_ref),
        ("attachment id twice", twice),
        ("reference with its own marker", marked),
    ] {
        // Behind two good items, so the error is the first failing insert's.
        let extra = [small(8), small(9), bad.clone(), small(10)];
        let predicted = v.serialized_len_with(&extra, NOW).unwrap_err();
        let mut w = unlock(&v.serialize()).unwrap();
        w.try_insert(extra[0].clone(), NOW).unwrap();
        w.try_insert(extra[1].clone(), NOW).unwrap();
        let actual = w.try_insert(bad, NOW).unwrap_err();
        assert!(matches!(predicted, VaultError::Malformed(_)), "{what}");
        assert_eq!(predicted, actual, "{what}");
        assert_eq!(v.serialized_len(), before, "{what}: nothing changed");
        assert_eq!(v.items_including_deleted().count(), 1, "{what}");
    }
}

// -------------------------------------------------------------------------------------------
// the property
// -------------------------------------------------------------------------------------------

/// Stamps of every CBOR integer width, on both sides of each boundary.
fn stamp() -> impl Strategy<Value = u64> {
    prop_oneof![
        4 => 1_600_000_000_000u64..1_900_000_000_000,
        2 => prop::sample::select(vec![
            0, 1, 23, 24, 255, 256, 65_535, 65_536, u32::MAX as u64, 1 << 32,
            u64::MAX - 1, u64::MAX,
        ]),
        1 => any::<u64>(),
    ]
}

/// Lengths on both sides of the one- and two-byte string heads.
fn len() -> impl Strategy<Value = usize> {
    prop_oneof![4 => 0usize..40, 1 => 250usize..262]
}

fn text() -> impl Strategy<Value = String> {
    prop_oneof![
        3 => len().prop_map(|n| "t".repeat(n)),
        1 => "\\PC{0,12}",
    ]
}

/// An unknown value of any shape this build preserves.
fn unknown() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        stamp().prop_map(|n| Value::Integer(n.into())),
        (1i64..70_000).prop_map(|n| Value::Integer((-n).into())),
        len().prop_map(|n| Value::Text("u".repeat(n))),
        len().prop_map(|n| Value::Bytes(vec![7; n])),
        prop::sample::select(vec![1.5f64, 0.1, 1.0e300]).prop_map(Value::Float),
    ];
    leaf.prop_recursive(2, 10, 4, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..5).prop_map(Value::Array),
            prop::collection::vec(inner, 0..5).prop_map(|vs| Value::Map(keyed("k", vs))),
        ]
    })
}

/// Distinct text keys that no known key of any map uses.
fn keyed(prefix: &str, values: Vec<Value>) -> Extras {
    values
        .into_iter()
        .enumerate()
        .map(|(i, v)| (Value::Text(format!("zz-{prefix}{i}")), v))
        .collect()
}

fn extras() -> impl Strategy<Value = Extras> {
    prop_oneof![
        3 => Just(Vec::new()),
        1 => prop::collection::vec(unknown(), 1..4).prop_map(|vs| keyed("x", vs)),
    ]
}

const KINDS: [FieldKind; 11] = [
    FieldKind::Text,
    FieldKind::Password,
    FieldKind::Pin,
    FieldKind::Totp,
    FieldKind::Url,
    FieldKind::Notes,
    FieldKind::Email,
    FieldKind::Date,
    FieldKind::MonthYear,
    FieldKind::Section,
    FieldKind::Other,
];

#[derive(Debug, Clone)]
struct FieldSpec {
    id: u128,
    name: String,
    kind: usize,
    value: usize,
    modified_at: u64,
    section: Option<String>,
    icon: Option<String>,
    extras: Extras,
}

fn field() -> impl Strategy<Value = FieldSpec> {
    (
        any::<u128>(),
        text(),
        0..KINDS.len(),
        // Now and then a value around 64 KiB, so that an item ciphertext has a long head.
        prop_oneof![12 => len(), 1 => 65_480usize..65_560],
        stamp(),
        prop::option::of(text()),
        prop::option::of(text()),
        extras(),
    )
        .prop_map(
            |(id, name, kind, value, modified_at, section, icon, extras)| FieldSpec {
                id,
                name,
                kind,
                value,
                modified_at,
                section,
                icon,
                extras,
            },
        )
}

/// What makes `try_insert` refuse the item, if anything.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Defect {
    None,
    DuplicateFieldId,
    BadReference,
    MarkedReference,
    ReferenceTwice,
}

#[derive(Debug, Clone)]
struct ItemSpec {
    id: u128,
    title: String,
    deleted_at: Option<u64>,
    favorite: bool,
    tags: Vec<String>,
    icon: Option<(String, String, Option<String>, Extras)>,
    created_at: Option<u64>,
    attribute_stamps: [Option<u64>; 4],
    fields: Vec<FieldSpec>,
    /// `(value length, replaced_at, belongs to field n)`.
    history: Vec<(usize, u64, Option<usize>)>,
    /// `(id, name, size, added_at, unknown keys)`.
    attachments: Vec<(u128, String, u64, u64, Extras)>,
    removed_attachments: Vec<(u128, u64)>,
    removed_history: Vec<u64>,
    /// `(marks field n if there is one, else this id; removed_at)`.
    removed_fields: Vec<(Option<usize>, u128, u64)>,
    modified_at: u64,
    extras: Extras,
    defect: Defect,
}

fn item() -> impl Strategy<Value = ItemSpec> {
    let sizes = prop::sample::select(vec![0u64, 1, 23, 1 << 20, (1 << 20) + 1, 3 << 20]);
    let head = (
        any::<u128>(),
        text(),
        prop::option::of(stamp()),
        any::<bool>(),
        prop::collection::vec(text(), 0..4),
        prop::option::of((text(), text(), prop::option::of(text()), extras())),
        prop::option::of(stamp()),
        prop::array::uniform4(prop::option::of(stamp())),
    );
    let lists = (
        prop::collection::vec(field(), 0..5),
        prop::collection::vec((len(), stamp(), prop::option::of(0usize..5)), 0..4),
        prop::collection::vec((any::<u128>(), text(), sizes, stamp(), extras()), 0..3),
        prop::collection::vec((any::<u128>(), stamp()), 0..3),
        prop::collection::vec(stamp(), 0..4),
        prop::collection::vec((prop::option::of(0usize..5), any::<u128>(), stamp()), 0..3),
    );
    let defect = prop_oneof![
        12 => Just(Defect::None),
        1 => prop::sample::select(vec![
            Defect::DuplicateFieldId,
            Defect::BadReference,
            Defect::MarkedReference,
            Defect::ReferenceTwice,
        ]),
    ];
    (head, lists, stamp(), extras(), defect).prop_map(
        |(head, lists, modified_at, extras, defect)| {
            let (id, title, deleted_at, favorite, tags, icon, created_at, attribute_stamps) = head;
            let (
                fields,
                history,
                attachments,
                removed_attachments,
                removed_history,
                removed_fields,
            ) = lists;
            ItemSpec {
                id,
                title,
                deleted_at,
                favorite,
                tags,
                icon,
                created_at,
                attribute_stamps,
                fields,
                history,
                attachments,
                removed_attachments,
                removed_history,
                removed_fields,
                modified_at,
                extras,
                defect,
            }
        },
    )
}

fn reference(id: u128, name: &str, size: u64, added_at: u64, extras: Extras) -> AttachmentRef {
    let chunks = vault_core::attachment::chunk_count(size) as usize;
    AttachmentRef {
        id: Uuid::from_u128(id),
        name: name.to_owned(),
        size,
        key: zeroize::Zeroizing::new([0x4b; 32]),
        chunk_nonces: vec![[0x6e; 24]; chunks],
        added_at,
        extras,
    }
}

impl ItemSpec {
    fn build(&self) -> Item {
        let mut item = Item::new(self.title.clone(), Uuid::from_u128(1), self.modified_at);
        item.id = Uuid::from_u128(self.id);
        item.deleted_at = self.deleted_at;
        item.favorite = self.favorite;
        item.tags = self.tags.clone();
        item.icon = self.icon.clone().map(|(kind, value, color, extras)| {
            let mut icon = ItemIcon::new(kind, value);
            icon.color = color;
            icon.extras = extras;
            icon
        });
        item.created_at = self.created_at;
        [
            item.title_modified_at,
            item.favorite_modified_at,
            item.tags_modified_at,
            item.icon_modified_at,
        ] = self.attribute_stamps;
        for spec in &self.fields {
            let kind = KINDS[spec.kind];
            let mut f = Field::new(
                spec.name.clone(),
                kind,
                secret("s".repeat(spec.value)),
                spec.modified_at,
            );
            f.id = Uuid::from_u128(spec.id);
            f.kind_raw = (kind == FieldKind::Other).then(|| "a-kind-of-the-future".to_owned());
            f.section = spec.section.clone();
            f.icon = spec.icon.clone();
            f.extras = spec.extras.clone();
            item.fields.push(f);
        }
        for (value, replaced_at, of) in &self.history {
            item.history.push(HistoryEntry {
                value: secret("h".repeat(*value)),
                replaced_at: *replaced_at,
                field_id: of.and_then(|n| item.fields.get(n)).map(|f| f.id),
                rev: None,
            });
        }
        for (id, name, size, added_at, extras) in &self.attachments {
            item.attachments
                .push(reference(*id, name, *size, *added_at, extras.clone()));
        }
        for (id, removed_at) in &self.removed_attachments {
            item.removed_attachments.push(AttachmentTombstone {
                id: Uuid::from_u128(*id),
                removed_at: *removed_at,
            });
        }
        item.removed_history = self.removed_history.clone();
        for (of, id, removed_at) in &self.removed_fields {
            // A marker for a field the item still has is the "added again" case of
            // `try_insert`: the field is lifted past the marker and the marker dropped.
            let id = of
                .and_then(|n| item.fields.get(n))
                .map_or(Uuid::from_u128(*id), |f| f.id);
            item.removed_fields.push(FieldTombstone {
                id,
                removed_at: *removed_at,
            });
        }
        item.extras = self.extras.clone();
        match self.defect {
            Defect::None => {}
            Defect::DuplicateFieldId => {
                let f = Field::new("dup", FieldKind::Text, secret("d"), 1);
                item.fields.push(f.clone());
                item.fields.push(f);
            }
            Defect::BadReference => {
                let mut r = reference(0xbad, "short", 3 << 20, 1, Vec::new());
                r.chunk_nonces.pop();
                item.attachments.push(r);
            }
            Defect::MarkedReference => {
                item.attachments
                    .push(reference(0xbad, "marked", 1, 1, Vec::new()));
                item.removed_attachments.push(AttachmentTombstone {
                    id: Uuid::from_u128(0xbad),
                    removed_at: 1,
                });
            }
            Defect::ReferenceTwice => {
                let r = reference(0xbad, "twice", 1, 1, Vec::new());
                item.attachments.push(r.clone());
                item.attachments.push(r);
            }
        }
        item
    }
}

/// Where the vault of a case comes from.
#[derive(Debug, Clone)]
enum Base {
    /// The n-th committed fixture, as unlocked.
    Fixture(usize),
    /// A vault of the current version, as created.
    Created,
    /// A file of the current version in which a key holder left unknown keys at every
    /// plaintext site and an opaque slot in first place.
    KeyHolder(Vec<Value>),
    /// A stamped version 1 file with an opaque slot a key holder added (an unlock keeps it).
    StampedV1(Value),
}

fn base() -> impl Strategy<Value = Base> {
    prop_oneof![
        4 => (0usize..64).prop_map(Base::Fixture),
        1 => Just(Base::Created),
        2 => prop::collection::vec(unknown(), 6).prop_map(Base::KeyHolder),
        1 => unknown().prop_map(Base::StampedV1),
    ]
}

impl Base {
    fn open(&self, fixtures: &[(String, Vec<u8>)]) -> UnlockedVault {
        let opaque = |v: &Value| {
            let extras = keyed("o", vec![v.clone()]);
            Slot::Opaque(OpaqueSlot::new(Uuid::from_u128(0x0b), "pad", extras).unwrap())
        };
        let bytes = match self {
            Base::Fixture(n) => fixtures[n % fixtures.len()].1.clone(),
            Base::Created => return new_vault(),
            Base::KeyHolder(values) => {
                let mut v = new_vault();
                populate(&mut v, 3);
                rewrite_with_key(&v.serialize(), |file| {
                    file.items[0].extras = keyed("r", vec![values[0].clone()]);
                    file.items[2].extras = keyed("r", values[..2].to_vec());
                    file.manifest.extras = keyed("m", vec![values[1].clone()]);
                    file.header.extras = keyed("h", vec![values[2].clone()]);
                    file.header.kdf_extras = keyed("k", vec![values[3].clone()]);
                    if let Some(slot) = file.header.slots[0].as_key_mut() {
                        slot.extras = keyed("s", vec![values[4].clone()]);
                    }
                    file.header.slots.insert(0, opaque(&values[5]));
                })
            }
            Base::StampedV1(value) => rewrite_with_key(&stamped_v1_bytes(), |file| {
                file.header.slots.push(opaque(value));
            }),
        };
        let v = unlock(&bytes).unwrap();
        if !matches!(self, Base::Fixture(_)) {
            let kept = v
                .header()
                .slots
                .iter()
                .any(|s| matches!(s, Slot::Opaque(_)));
            assert!(kept, "the opaque slot is kept");
        }
        v
    }
}

/// A change to the vault between two measurements. Indexes are taken modulo what is there.
#[derive(Debug, Clone)]
enum Op {
    Insert(Box<ItemSpec>, u64),
    Delete(usize, u64),
    Strip(usize, u64),
    SetField(usize, usize, u64),
    RemoveField(usize, u64),
    RemoveAttachment(usize, u64),
    HeaderKey(Value),
    EnclaveSlot,
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        6 => (item(), stamp()).prop_map(|(i, now)| Op::Insert(Box::new(i), now)),
        1 => (any::<usize>(), stamp()).prop_map(|(n, now)| Op::Delete(n, now)),
        1 => (any::<usize>(), stamp()).prop_map(|(n, now)| Op::Strip(n, now)),
        1 => (any::<usize>(), len(), stamp()).prop_map(|(n, l, now)| Op::SetField(n, l, now)),
        1 => (any::<usize>(), stamp()).prop_map(|(n, now)| Op::RemoveField(n, now)),
        1 => (any::<usize>(), stamp()).prop_map(|(n, now)| Op::RemoveAttachment(n, now)),
        1 => unknown().prop_map(Op::HeaderKey),
        1 => Just(Op::EnclaveSlot),
    ]
}

/// Apply `op`; one that does not apply (no such item, a refused insert) changes nothing,
/// which is as good a state to measure as any.
fn apply(v: &mut UnlockedVault, op: &Op, step: usize) {
    let nth = |v: &UnlockedVault, n: usize| {
        let count = v.items_including_deleted().count();
        (count > 0).then(|| v.items_including_deleted().nth(n % count).unwrap().clone())
    };
    match op {
        Op::Insert(spec, now) => drop(v.try_insert(spec.build(), *now)),
        Op::Delete(n, now) => drop(nth(v, *n).map(|i| v.delete(i.id, *now))),
        Op::Strip(n, now) => drop(nth(v, *n).map(|i| v.delete_permanently(i.id, *now))),
        Op::SetField(n, len, now) => {
            let target = nth(v, *n).and_then(|i| i.fields.first().map(|f| (i.id, f.id)));
            if let Some((item, field)) = target {
                drop(v.set_field(item, field, secret("n".repeat(*len)), *now));
            }
        }
        Op::RemoveField(n, now) => {
            let target = nth(v, *n).and_then(|i| i.fields.last().map(|f| (i.id, f.id)));
            if let Some((item, field)) = target {
                drop(v.remove_field(item, field, *now));
            }
        }
        Op::RemoveAttachment(n, now) => {
            let target = nth(v, *n).and_then(|i| i.attachments.first().map(|a| (i.id, a.id)));
            if let Some((item, attachment)) = target {
                drop(v.remove_attachment_ref(item, attachment, *now));
            }
        }
        Op::HeaderKey(value) => v
            .header_extras_mut()
            .push((Value::Text(format!("zz-added{step}")), value.clone())),
        Op::EnclaveSlot => {
            drop(v.try_add_enclave_slot(&SecretVec::new(vec![9u8; 32]), NOW + step as u64))
        }
    }
}

/// Which id an item measured by `serialized_len_with` goes under.
#[derive(Debug, Clone, Copy)]
enum Under {
    /// Its own, new to the vault.
    Fresh,
    /// The id of the n-th item the vault holds: a replacement.
    Stored(usize),
    /// The id of an earlier item of the same list.
    Earlier(usize),
}

fn under() -> impl Strategy<Value = Under> {
    prop_oneof![
        6 => Just(Under::Fresh),
        1 => any::<usize>().prop_map(Under::Stored),
        1 => any::<usize>().prop_map(Under::Earlier),
    ]
}

#[derive(Debug, Clone)]
struct Case {
    base: Base,
    ops: Vec<Op>,
    extra: Vec<(ItemSpec, Under)>,
    now: u64,
    later: u64,
}

fn case() -> impl Strategy<Value = Case> {
    (
        base(),
        prop::collection::vec(op(), 0..8),
        prop::collection::vec((item(), under()), 0..6),
        stamp(),
        (1u64 << 32)..u64::MAX,
    )
        .prop_map(|(base, ops, extra, now, later)| Case {
            base,
            ops,
            extra,
            now,
            later,
        })
}

fn law(case: &Case, fixtures: &[(String, Vec<u8>)]) -> Result<(), TestCaseError> {
    let check = |v: &UnlockedVault| {
        let bytes = v.serialize();
        prop_assert_eq!(v.serialized_len(), bytes.len());
        Ok(bytes)
    };
    // 1. As opened, and after every change.
    let mut v = case.base.open(fixtures);
    check(&v)?;
    for (step, op) in case.ops.iter().enumerate() {
        apply(&mut v, op, step);
        check(&v)?;
    }
    // 2. With more items: measured on one vault unlocked from the saved bytes, made on
    //    another unlocked from the same bytes.
    let bytes = check(&v)?;
    let measured = unlock(&bytes).unwrap();
    let mut made = unlock(&bytes).unwrap();
    let before = check(&measured)?.len();

    let stored: Vec<Uuid> = measured.items_including_deleted().map(|i| i.id).collect();
    let mut extra: Vec<Item> = Vec::new();
    for (spec, under) in &case.extra {
        let mut item = spec.build();
        match *under {
            Under::Stored(n) if !stored.is_empty() => item.id = stored[n % stored.len()],
            Under::Earlier(n) if !extra.is_empty() => item.id = extra[n % extra.len()].id,
            _ => {}
        }
        extra.push(item);
    }
    let predicted = measured.serialized_len_with(&extra, case.now);
    let refused = extra
        .iter()
        .find_map(|item| made.try_insert(item.clone(), case.now).err());
    match (&predicted, refused) {
        (Ok(len), None) => prop_assert_eq!(*len, made.serialize().len()),
        (Err(e), Some(actual)) => prop_assert_eq!(e, &actual),
        (p, r) => prop_assert!(false, "predicted {:?}, try_insert said {:?}", p, r),
    }
    // Nothing was changed by measuring.
    prop_assert_eq!(measured.serialized_len(), before);
    prop_assert_eq!(measured.items_including_deleted().count(), stored.len());
    // Above 2^32 the clock value does not matter to the length.
    if case.now >= 1 << 32 {
        prop_assert_eq!(measured.serialized_len_with(&extra, case.later), predicted);
    }
    Ok(())
}

/// Cases of the property; each runs Argon2 (test parameters) three to five times.
const CASES: u32 = 96;

/// Failures are written to, and pinned seeds replayed from,
/// `tests/serialized_len.proptest-regressions`, named by an absolute path fixed at compile
/// time. proptest's default finds the file by walking up from the working directory with
/// the compiler's idea of the source path; that works when cargo starts the test binary
/// (always in the crate directory, wherever cargo itself was started), but the path here
/// holds whatever the working directory is, so a seed is found by any runner.
fn config() -> ProptestConfig {
    let cases = std::env::var("VAULT_PROPTEST_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(CASES);
    ProptestConfig {
        cases,
        max_shrink_iters: 2_048,
        failure_persistence: Some(Box::new(FileFailurePersistence::Direct(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/serialized_len.proptest-regressions"
        )))),
        ..ProptestConfig::default()
    }
}

proptest! {
    #![proptest_config(config())]

    /// `serialized_len() == serialize().len()` for a vault from any fixture or freshly
    /// made, as opened and after every change of a random script; and
    /// `serialized_len_with(extra, now)` is the length of the file a second vault from the
    /// same bytes has after `try_insert` of the same items, or the same error.
    #[test]
    fn the_measured_length_is_the_serialized_length(case in case()) {
        law(&case, &fixtures())?;
    }
}
