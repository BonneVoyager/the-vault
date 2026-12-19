//! The item payload codec at format 5 (`docs/format-5-design.md` §3): `rev` and `prior` on a
//! field, `rev` on a history entry, `removed_history_ids` on the item. Payload level only:
//! nothing here touches a vault (files at 5: `tests/fixtures.rs` and the in-crate tests).

use ciborium::Value;
use vault_core::format::{
    VALUE_ID_VERSION as V5, decode_item_plain, encode_item_plain, encode_item_plain_for,
};
use vault_core::{
    AttachmentTombstone, ExposeSecret, Extras, Field, FieldKind, HistoryEntry, HistoryTombstone,
    Item, Rev, SecretString, Uuid, VaultError,
};

const FIELD: Uuid = Uuid::from_u128(0xF1);

/// The id whose 16 bytes are all `0xA0 | n`.
fn rev(n: u8) -> Rev {
    Rev::from_bytes([0xA0 | n; 16])
}

fn secret(s: &str) -> SecretString {
    SecretString::new(s.to_owned())
}

fn entry(n: u8, value: &str, replaced_at: u64, field_id: Option<Uuid>) -> HistoryEntry {
    let mut entry = HistoryEntry::new(secret(value), replaced_at, field_id);
    entry.rev = Some(rev(n));
    entry
}

/// One item with every format 5 member, each list held in memory OLDEST first; the history
/// and the markers each hold two stamps and a tie on one of them.
fn sample() -> Item {
    let mut item = Item::new("T", Uuid::from_u128(0xD), 50);
    item.id = Uuid::from_u128(1);
    item.favorite_modified_at = Some(7);
    let mut pin = Field::new("pin", FieldKind::Pin, secret("1234"), 40);
    (pin.id, pin.icon, pin.rev) = (FIELD, Some("key".into()), Some(rev(1)));
    pin.prior = vec![(rev(4), 20), (rev(2), 30), (rev(3), 30)];
    item.fields.push(pin);
    item.history = vec![
        entry(6, "9999", 30, None),
        entry(3, "0000", 40, Some(FIELD)),
    ];
    item.history.push(entry(5, "5555", 40, Some(FIELD)));
    item.removed_attachments.push(AttachmentTombstone {
        id: Uuid::from_u128(0xAA),
        removed_at: 44,
    });
    item.removed_history = vec![9];
    item.removed_history_ids = [(9, 44), (7, 45), (8, 45)]
        .map(|(n, removed_at)| HistoryTombstone {
            rev: rev(n),
            removed_at,
        })
        .to_vec();
    item
}

fn decode(plain: &[u8], version: u16) -> Result<Item, VaultError> {
    decode_item_plain(plain, Uuid::from_u128(1), 50, version)
}

/// `sample()` at 5, computed with an independent canonical CBOR encoder (Python, RFC 8949
/// §4.2.1), not with this crate. Pins the key order of the field (`id, rev, icon, kind,
/// name, prior, value, section, modified_at`), the entry (`rev, value, field_id,
/// replaced_at`), the marker (`rev, removed_at`) and the item (`removed_history_ids`
/// between `removed_attachments` and `favorite_modified_at`), and the order of the three
/// lists: newest first by `(stamp, rev)`.
const SAMPLE_AT_5: &str = "\
ad647461677380657469746c656154666669656c647381a962696450000000000000000000000000000000f1\
6372657650a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a16469636f6e636b6579646b696e646370696e646e616d65\
6370696e657072696f72838250a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3181e8250a2a2a2a2a2a2a2a2a2a2a2\
a2a2a2a2a2181e8250a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4146576616c756564313233346773656374696f\
6ef66b6d6f6469666965645f6174182867686973746f727983a46372657650a5a5a5a5a5a5a5a5a5a5a5a5a5\
a5a5a56576616c75656435353535686669656c645f696450000000000000000000000000000000f16b726570\
6c616365645f61741828a46372657650a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a36576616c7565643030303068\
6669656c645f696450000000000000000000000000000000f16b7265706c616365645f61741828a363726576\
50a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a66576616c756564393939396b7265706c616365645f6174181e6866\
61766f72697465f4696465766963655f6964500000000000000000000000000000000d6a637265617465645f\
617418326a64656c657465645f6174f66b6174746163686d656e7473806f72656d6f7665645f686973746f72\
7981097372656d6f7665645f6174746163686d656e747381a262696450000000000000000000000000000000\
aa6a72656d6f7665645f6174182c7372656d6f7665645f686973746f72795f69647383a26372657650a8a8a8\
a8a8a8a8a8a8a8a8a8a8a8a8a86a72656d6f7665645f6174182da26372657650a7a7a7a7a7a7a7a7a7a7a7a7\
a7a7a7a76a72656d6f7665645f6174182da26372657650a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a96a72656d6f\
7665645f6174182c746661766f726974655f6d6f6469666965645f617407";

#[test]
fn the_payload_at_5_is_pinned_and_reads_back() {
    let plain = encode_item_plain_for(V5, &sample());
    let hex: String = plain.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(hex, SAMPLE_AT_5);

    let back = decode(&plain, V5).unwrap();
    let pin = &back.fields[0];
    assert!(pin.rev == Some(rev(1)) && pin.extras.is_empty() && back.extras.is_empty());
    assert!(pin.prior == [(rev(3), 30), (rev(2), 30), (rev(4), 20)]);
    let entries: Vec<_> = back.history.iter().map(|h| (&h.rev, h.field_id)).collect();
    let (five, three, six) = (Some(rev(5)), Some(rev(3)), Some(rev(6)));
    assert!(entries == [(&five, Some(FIELD)), (&three, Some(FIELD)), (&six, None)]);
    let markers: Vec<_> = back.removed_history_ids.iter().map(|t| &t.rev).collect();
    assert!(markers == [&rev(8), &rev(7), &rev(9)] && back.removed_history == [9]);
    assert_eq!(*encode_item_plain_for(V5, &back), *plain);
}

/// The value at `path` in `tree`: map keys and array indexes, separated by dots.
fn at<'a>(tree: &'a mut Value, path: &str) -> &'a mut Value {
    path.split('.').fold(tree, |v, step| match v {
        Value::Array(items) => &mut items[step.parse::<usize>().unwrap()],
        Value::Map(entries) => {
            let entry = entries.iter_mut().find(|(k, _)| k.as_text() == Some(step));
            &mut entry.unwrap().1
        }
        _ => panic!("{path}"),
    })
}

/// The payload of `sample()` at 5 with the value at `path` replaced by `new`, or its map
/// entry removed for `None`.
fn edited(path: &str, new: Option<Value>) -> Vec<u8> {
    let mut tree: Value = ciborium::from_reader(&encode_item_plain_for(V5, &sample())[..]).unwrap();
    match (new, path.rsplit_once('.')) {
        (Some(value), _) => *at(&mut tree, path) = value,
        (None, Some((map, key))) => remove(at(&mut tree, map), key),
        (None, None) => remove(&mut tree, path),
    }
    let mut out = Vec::new();
    ciborium::into_writer(&tree, &mut out).unwrap();
    out
}

fn remove(map: &mut Value, key: &str) {
    let entries = map.as_map_mut().unwrap();
    entries.retain(|(k, _)| k.as_text() != Some(key));
}

fn b(len: usize) -> Option<Value> {
    Some(Value::Bytes(vec![0xA1; len]))
}

/// An array of `len` integers.
fn list(len: usize) -> Option<Value> {
    Some(Value::Array(vec![1.into(); len]))
}

#[test]
fn a_bad_id_or_list_at_5_is_malformed_and_the_message_carries_no_id() {
    let null = || Some(Value::Null);
    let text = |s: &str| Some(Value::Text(s.into()));
    #[rustfmt::skip]
    let cases = [
        ("field: missing key \"rev\"", "fields.0.rev", None),
        ("field.rev: expected bytes", "fields.0.rev", null()),
        ("field.rev: expected bytes", "fields.0.rev", text("a1a1")),
        ("field.rev: expected 16 bytes, got 15", "fields.0.rev", b(15)),
        ("field.rev: expected 16 bytes, got 17", "fields.0.rev", b(17)),
        ("history: missing key \"rev\"", "history.0.rev", None),
        ("history.rev: expected bytes", "history.0.rev", null()),
        ("history.rev: expected 16 bytes, got 15", "history.0.rev", b(15)),
        ("history: missing key \"rev\"", "history.2.rev", None),
        ("field.prior[].rev: expected 16 bytes, got 15", "fields.0.prior.2.0", b(15)),
        ("field.prior: expected array", "fields.0.prior", b(16)),
        ("field.prior[]: expected array", "fields.0.prior.0", b(16)),
        ("field.prior[]: expected [rev, stamp]", "fields.0.prior.0", list(1)),
        ("field.prior[]: expected [rev, stamp]", "fields.0.prior.0", list(3)),
        ("field.prior[].rev: expected 16 bytes, got 15", "fields.0.prior.0.0", b(15)),
        ("field.prior[].rev: expected bytes", "fields.0.prior.0.0", null()),
        ("field.prior[].stamp: expected unsigned integer", "fields.0.prior.0.1", text("161")),
        ("field.prior[].stamp: out of u64 range", "fields.0.prior.0.1", Some((-1).into())),
        ("item.removed_history_ids: expected array", "removed_history_ids", b(16)),
        ("removed_history_id: expected a map", "removed_history_ids.0", b(16)),
        ("removed_history_id: missing key \"rev\"", "removed_history_ids.0.rev", None),
        ("removed_history_id.rev: expected 16 bytes, got 15", "removed_history_ids.0.rev", b(15)),
        ("removed_history_id: missing key \"removed_at\"", "removed_history_ids.0.removed_at", None),
    ];
    for (want, path, new) in cases {
        let Err(VaultError::Malformed(text)) = decode(&edited(path, new), V5) else {
            panic!("not refused: {want}");
        };
        assert_eq!(text, want);
        assert!(!text.contains("a1a1") && !text.contains("161"), "{text}");
    }
    // The two optional lists may be absent or null; both read as empty.
    for path in ["fields.0.prior", "removed_history_ids"] {
        for new in [None, null()] {
            let (item, prior) = (decode(&edited(path, new), V5).unwrap(), path.ends_with('r'));
            assert_eq!(item.fields[0].prior.is_empty(), prior);
            assert_eq!(item.removed_history_ids.is_empty(), !prior);
        }
    }
}

#[test]
fn below_5_no_id_is_written_and_the_three_names_are_unknown_keys() {
    let item = sample();
    let mut bare = sample();
    (bare.fields[0].rev, bare.fields[0].prior) = (None, Vec::new());
    bare.history.iter_mut().for_each(|h| h.rev = None);
    bare.removed_history_ids.clear();
    // An item that carries ids encodes below 5 to exactly the bytes of one that has none.
    let today = encode_item_plain(&bare);
    assert_eq!(*encode_item_plain(&item), *today);
    for version in 1..V5 {
        assert_eq!(*encode_item_plain_for(version, &item), *today);
    }

    // The format 5 payload read as format 4: nothing is interpreted, the names are extras.
    let old = decode(&encode_item_plain_for(V5, &item), 4).unwrap();
    assert!(old.fields[0].rev.is_none() && old.fields[0].prior.is_empty());
    assert!(old.history.iter().all(|h| h.rev.is_none()) && old.removed_history_ids.is_empty());
    let names = |x: &Extras| -> Vec<String> { x.iter().map(|(k, _)| format!("{k:?}")).collect() };
    let field_names = names(&old.fields[0].extras).join(" ");
    assert_eq!(field_names, r#"Text("rev") Text("prior")"#);
    assert_eq!(names(&old.extras), [r#"Text("removed_history_ids")"#]);
    // ... and are written back verbatim at 4.
    let again = decode(&encode_item_plain(&old), 4).unwrap();
    assert_eq!(again.fields[0].extras, old.fields[0].extras);
    assert_eq!(again.extras, old.extras);

    // At 5 the names are the format's own: such an extra is never written, so it cannot
    // be read back as a `prior` or as markers nobody made.
    // That holds for a field with no id of its own too (`old`: every `rev` is `None`): the
    // one `rev` written is its derived id, not the unknown entry (sixteen bytes 0xA1).
    let mut tree: Value = ciborium::from_reader(&encode_item_plain_for(V5, &old)[..]).unwrap();
    let keys = |v: &Value| format!("{:?}", v.as_map().unwrap());
    let field_keys = keys(at(&mut tree, "fields.0"));
    assert!(field_keys.matches("\"rev\"").count() == 1 && !field_keys.contains("\"prior\""));
    assert!(!keys(&tree).contains("\"removed_history_ids\""));
    let written = at(&mut tree, "fields.0.rev").as_bytes().unwrap();
    assert!(written.len() == 16 && written[6] >> 4 == 5 && written[0] != 0xA1);
    let mut up = old;
    up.fields[0].rev = Some(rev(9));
    up.history.iter_mut().for_each(|h| h.rev = Some(rev(5)));
    let read = decode(&encode_item_plain_for(V5, &up), V5).unwrap();
    assert!(read.fields[0].rev == Some(rev(9)) && read.fields[0].prior.is_empty());
    assert!(read.removed_history_ids.is_empty());
    assert!(read.fields[0].extras.is_empty() && read.extras.is_empty());
}

#[test]
fn the_write_order_at_5_is_a_function_of_content_and_below_5_it_is_memory_order() {
    // Oldest first, one entry twice, and two entries of one stamp AND one rev (only a
    // damaged file holds that): at 5 the value still decides, whatever memory's order.
    let (mut ab, mut ba) = (sample(), sample());
    let twin = |value| entry(3, value, 40, Some(FIELD));
    ab.history = vec![entry(6, "9999", 30, None), twin("a"), twin("b"), twin("a")];
    ba.history = ab.history.iter().rev().cloned().collect();
    (ab.removed_history, ba.removed_history) = (vec![3, 9], vec![9, 3]);
    let plain = encode_item_plain_for(V5, &ab);
    assert_eq!(*plain, *encode_item_plain_for(V5, &ba));
    let mut tree: Value = ciborium::from_reader(&plain[..]).unwrap();
    let written = ["b", "a", "a", "9999"];
    for (i, value) in written.into_iter().enumerate() {
        assert_eq!(
            at(&mut tree, &format!("history.{i}.value")).as_text(),
            Some(value)
        );
    }
    // Below 5 the writer neither sorts nor drops: the history is written as memory holds it.
    let old = decode(&encode_item_plain(&ab), 4).unwrap();
    let values: Vec<&str> = old
        .history
        .iter()
        .map(|h| h.value.expose_secret().as_str())
        .collect();
    assert_eq!(values, ["9999", "a", "b", "a"]);
    assert_eq!(old.removed_history, [3, 9]);
    assert_ne!(*encode_item_plain(&ab), *encode_item_plain(&ba));
}
