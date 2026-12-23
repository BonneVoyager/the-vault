//! Shared helpers for the integration tests. Everything uses `KdfParams::for_tests()`.
#![allow(dead_code)]

use vault_core::format::VaultFile;
use vault_core::{
    ExposeSecret, Field, FieldKind, Item, KdfParams, LockedVault, SecretString, UnlockedVault, Uuid,
};

pub const PASSWORD: &str = "correct horse battery staple";

pub fn pw() -> SecretString {
    SecretString::new(PASSWORD.to_owned())
}

pub fn device() -> Uuid {
    Uuid::from_u128(0xD0D0_D0D0_D0D0_D0D0_D0D0_D0D0_D0D0_D0D0)
}

pub fn new_vault() -> UnlockedVault {
    UnlockedVault::create_with_created_at(&pw(), KdfParams::for_tests(), device(), 1_700_000_000)
}

/// `bytes` with the prefix version replaced by `version`, nothing else touched. Since
/// 2026-12-23 only version 5 is read, so the result of relabelling a file at 5 is refused
/// at parse (`UnsupportedVersion(version)`); an older file relabelled 5 parses and opens
/// nothing (every AAD binds the label).
pub fn relabel(bytes: &[u8], version: u16) -> Vec<u8> {
    let mut out = bytes.to_vec();
    out[4..6].copy_from_slice(&version.to_be_bytes());
    out
}

pub fn secret(s: impl Into<String>) -> SecretString {
    SecretString::new(s.into())
}

/// An item with username, password, totp, url and notes fields. Every fourth item carries a
/// different template tag (the replacement for the removed item kinds).
pub fn sample_item(i: u64, now: u64) -> Item {
    let template = match i % 4 {
        0 => "login",
        1 => "note",
        2 => "card",
        _ => "identity",
    };
    let mut item = Item::new(format!("Item {i} \u{1F511} caf\u{e9}"), Uuid::nil(), now);
    item.favorite = i.is_multiple_of(3);
    item.tags = vec![template.into(), "work".into(), format!("tag{}", i % 5)];
    item.fields.push(Field::new(
        "username",
        FieldKind::Text,
        secret(format!("user{i}@example.com")),
        now,
    ));
    item.fields.push(Field::new(
        "password",
        FieldKind::Password,
        secret(format!("p\u{e4}ss-{i}-hunter2")),
        now.saturating_sub(1),
    ));
    item.fields.push(Field::new(
        "totp",
        FieldKind::Totp,
        secret(format!(
            "otpauth://totp/Example:user{i}%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example&digits=6&period=30"
        )),
        now,
    ));
    let mut url = Field::new(
        "url",
        FieldKind::Url,
        secret(format!("https://site{i}.example")),
        now,
    );
    url.section = Some("web".into());
    item.fields.push(url);
    item.fields.push(Field::new(
        "notes",
        FieldKind::Notes,
        secret("multi\nline\nnotes"),
        now,
    ));
    if i.is_multiple_of(7) {
        item.history.push(vault_core::HistoryEntry {
            value: secret(format!("old-{i}")),
            replaced_at: now.saturating_sub(100),
            field_id: None,
            rev: None,
        });
    }
    item
}

pub fn populate(vault: &mut UnlockedVault, n: u64) {
    for i in 0..n {
        let now = 1_700_000_000_000 + i * 1000;
        vault.insert(sample_item(i, now), now);
    }
}

pub fn unlock(bytes: &[u8]) -> Result<UnlockedVault, vault_core::VaultError> {
    LockedVault::parse(bytes)?.unlock(&pw())
}

pub fn assert_field_eq(a: &Field, b: &Field) {
    assert_field_content_eq(a, b);
    // Format 5: the value's id and lineage. Compared, never printed.
    assert!(a.rev == b.rev, "value id of field {}", a.name);
    assert!(a.prior == b.prior, "lineage of field {}", a.name);
}

/// [`assert_field_eq`] without the value id and lineage.
pub fn assert_field_content_eq(a: &Field, b: &Field) {
    assert_eq!(a.id, b.id, "field {}", a.name);
    assert_eq!(a.name, b.name);
    assert_eq!(a.kind, b.kind);
    assert_eq!(
        a.value.expose_secret(),
        b.value.expose_secret(),
        "field {}",
        a.name
    );
    assert_eq!(a.modified_at, b.modified_at);
    assert_eq!(a.section, b.section);
    assert_eq!(a.icon, b.icon, "field {}", a.name);
    assert_eq!(a.extras, b.extras);
}

/// Every member of the two items, the format 5 ids included (value ids, lineages, entry
/// ids, id markers; all absent below 5).
pub fn assert_item_eq(a: &Item, b: &Item) {
    assert_item_content_eq(a, b);
    for (x, y) in a.fields.iter().zip(&b.fields) {
        assert_field_eq(x, y);
    }
    for (x, y) in a.history.iter().zip(&b.history) {
        assert!(x.rev == y.rev, "id of a history entry of {}", a.title);
    }
    assert!(
        a.removed_history_ids == b.removed_history_ids,
        "id markers of {}",
        a.title
    );
}

/// [`assert_item_eq`] without the format 5 ids: what an item holds at any version. For a
/// vault against its own upgrade to 5 (the upgrade gives every value and entry an id and
/// changes nothing else) or against a copy whose ids were made independently.
pub fn assert_item_content_eq(a: &Item, b: &Item) {
    assert_eq!(a.id, b.id);
    assert_eq!(a.title, b.title);
    assert_eq!(a.deleted_at, b.deleted_at);
    assert_eq!(a.device_id, b.device_id);
    assert_eq!(a.favorite, b.favorite);
    assert_eq!(a.tags, b.tags);
    assert_eq!(a.icon, b.icon);
    assert_eq!(a.created_at, b.created_at, "created_at of {}", a.title);
    assert_eq!(
        a.title_modified_at, b.title_modified_at,
        "title stamp of {}",
        a.title
    );
    assert_eq!(a.favorite_modified_at, b.favorite_modified_at);
    assert_eq!(a.tags_modified_at, b.tags_modified_at);
    assert_eq!(a.icon_modified_at, b.icon_modified_at);
    assert_eq!(a.modified_at, b.modified_at);
    assert_eq!(a.extras, b.extras);
    assert_eq!(a.fields.len(), b.fields.len());
    for (x, y) in a.fields.iter().zip(&b.fields) {
        assert_field_content_eq(x, y);
    }
    assert_eq!(a.history.len(), b.history.len());
    for (x, y) in a.history.iter().zip(&b.history) {
        assert_eq!(x.value.expose_secret(), y.value.expose_secret());
        assert_eq!(x.replaced_at, y.replaced_at);
        assert_eq!(x.field_id, y.field_id);
    }
    assert_eq!(a.removed_attachments, b.removed_attachments);
    assert_eq!(a.removed_history, b.removed_history);
    assert_eq!(a.removed_fields, b.removed_fields);
}

/// The first field named `name` regardless of kind (so section headings are found too; the
/// production lookup [`Item::field`] skips them).
pub fn field_named<'a>(item: &'a Item, name: &str) -> Option<&'a Field> {
    item.fields.iter().find(|f| f.name == name)
}

pub fn assert_vaults_eq(a: &UnlockedVault, b: &UnlockedVault) {
    assert_eq!(a.vault_id(), b.vault_id());
    let xs: Vec<_> = a.items_including_deleted().collect();
    let ys: Vec<_> = b.items_including_deleted().collect();
    assert_eq!(xs.len(), ys.len());
    for (x, y) in xs.iter().zip(&ys) {
        assert_item_eq(x, y);
    }
}

/// [`assert_vaults_eq`] by [`assert_item_content_eq`]: the two vaults hold the same items
/// apart from the format 5 ids. For a vault against its upgrade to 5.
///
/// The history of an item is compared in one fixed order: format 5 keeps it by
/// `(replaced_at, id)`, a vault below 5 in the order it was written.
pub fn assert_vault_content_eq(a: &UnlockedVault, b: &UnlockedVault) {
    assert_eq!(a.vault_id(), b.vault_id());
    let fixed = |v: &UnlockedVault| -> Vec<Item> {
        let mut items: Vec<Item> = v.items_including_deleted().cloned().collect();
        for item in &mut items {
            let key = |h: &vault_core::HistoryEntry| {
                (h.replaced_at, h.value.expose_secret().clone(), h.field_id)
            };
            item.history.sort_by_key(key);
        }
        items
    };
    let (xs, ys) = (fixed(a), fixed(b));
    assert_eq!(xs.len(), ys.len());
    for (x, y) in xs.iter().zip(&ys) {
        assert_item_content_eq(x, y);
    }
}

/// Parse, let the caller edit the structure, re-encode. Locates records structurally, never
/// by byte search.
pub fn rewrite(bytes: &[u8], edit: impl FnOnce(&mut VaultFile)) -> Vec<u8> {
    let mut file = VaultFile::parse(bytes).expect("parse for rewrite");
    edit(&mut file);
    file.to_bytes()
}

/// A vault file below the structural layer: the header map's entries and the body array as
/// decoded CBOR trees, edited and re-encoded **as they are**, with no canonicalisation
/// (entry order, map-valued keys in any internal order and duplicates all stay as the edit
/// left them). This is the file a writer without this crate produces, and the only way to
/// put two keys on disk that are equal only after canonicalisation (security review
/// 2026-11-28 L-26): [`rewrite`] would sort them into one honest duplicate.
///
/// Two markers reach below what a `ciborium::Value` can express (it has no notion of how a
/// value was spelled): [`wild`] and [`verbatim`]. They are consumed by
/// [`RawFile::to_bytes_spelled`]; [`RawFile::to_bytes`] must not meet one.
#[derive(Debug, Clone)]
pub struct RawFile {
    /// `magic || format_version`.
    pub prefix: [u8; 6],
    pub header: Vec<(ciborium::Value, ciborium::Value)>,
    pub body: Vec<ciborium::Value>,
}

/// A plaintext map of a vault file that keeps unknown keys, for [`RawFile::plant`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RawSite {
    /// The header map's top level.
    Header,
    /// The `kdf` map.
    Kdf,
    /// Every slot map (known kinds and opaque ones).
    Slots,
    /// Every item record.
    ItemRecords,
    /// The manifest record.
    ManifestRecord,
}

impl RawSite {
    pub const ALL: [RawSite; 5] = [
        RawSite::Header,
        RawSite::Kdf,
        RawSite::Slots,
        RawSite::ItemRecords,
        RawSite::ManifestRecord,
    ];
}

const WILD_TAG: u64 = 0x7661_756c_7400_0001;
const VERBATIM_TAG: u64 = 0x7661_756c_7400_0002;

/// Marks `value` for [`RawFile::to_bytes_spelled`]: everything inside is written in
/// spellings chosen by the seed (indefinite-length strings, arrays and maps, non-minimal
/// heads, integers as bignum tags over definite or indefinite byte strings, with or
/// without leading zeros). Outside a marker the encoder writes plain minimal CBOR.
pub fn wild(value: ciborium::Value) -> ciborium::Value {
    ciborium::Value::Tag(WILD_TAG, Box::new(value))
}

/// Marks one already encoded CBOR item for [`RawFile::to_bytes_spelled`], which emits
/// `encoded` byte for byte: the way to name an exact spelling (`c2 5f 41 00 ff`).
pub fn verbatim(encoded: &[u8]) -> ciborium::Value {
    ciborium::Value::Tag(
        VERBATIM_TAG,
        Box::new(ciborium::Value::Bytes(encoded.to_vec())),
    )
}

/// The hand-written CBOR encoder behind [`RawFile::to_bytes_spelled`]. A xorshift stream
/// seeded by the caller picks the spelling inside [`wild`] subtrees; it is consumed only
/// there, so the same seed spells the same subtrees the same way whatever else changes.
struct Speller {
    state: u64,
    wild: bool,
}

impl Speller {
    fn next(&mut self) -> u64 {
        self.state ^= self.state << 13;
        self.state ^= self.state >> 7;
        self.state ^= self.state << 17;
        self.state
    }

    fn chance(&mut self, percent: u64) -> bool {
        self.wild && self.next() % 100 < percent
    }

    /// A head of `major` with argument `n`: minimal, or (wild) wider than needed.
    fn head(&mut self, major: u8, n: u64, out: &mut Vec<u8>) {
        let minimal = match n {
            0..24 => 0,
            24..0x100 => 1,
            0x100..0x1_0000 => 2,
            0x1_0000..0x1_0000_0000 => 3,
            _ => 4,
        };
        let width = if self.chance(20) {
            minimal + self.next() % (5 - minimal)
        } else {
            minimal
        };
        let m = major << 5;
        match width {
            0 => out.push(m | n as u8),
            1 => out.extend_from_slice(&[m | 24, n as u8]),
            2 => {
                out.push(m | 25);
                out.extend_from_slice(&(n as u16).to_be_bytes());
            }
            3 => {
                out.push(m | 26);
                out.extend_from_slice(&(n as u32).to_be_bytes());
            }
            _ => {
                out.push(m | 27);
                out.extend_from_slice(&n.to_be_bytes());
            }
        }
    }

    /// A byte (major 2) or text (major 3) string: definite, or (wild) indefinite-length in
    /// chunks of at most `chunk` pieces. `pieces` are the units a chunk may not split
    /// (bytes, or whole characters).
    fn string(&mut self, major: u8, pieces: &[&[u8]], out: &mut Vec<u8>) {
        if self.chance(40) {
            out.push((major << 5) | 31);
            let mut rest = pieces;
            while !rest.is_empty() {
                let take = (1 + self.next() % 3).min(rest.len() as u64) as usize;
                let chunk = rest[..take].concat();
                self.head(major, chunk.len() as u64, out);
                out.extend_from_slice(&chunk);
                rest = &rest[take..];
            }
            out.push(0xff);
        } else {
            let whole = pieces.concat();
            self.head(major, whole.len() as u64, out);
            out.extend_from_slice(&whole);
        }
    }

    fn bytes(&mut self, data: &[u8], out: &mut Vec<u8>) {
        let pieces: Vec<&[u8]> = data.chunks(1).collect();
        self.string(2, &pieces, out);
    }

    fn value(&mut self, value: &ciborium::Value, out: &mut Vec<u8>) {
        use ciborium::Value;
        match value {
            Value::Tag(WILD_TAG, inner) => {
                let outer = std::mem::replace(&mut self.wild, true);
                self.value(inner, out);
                self.wild = outer;
            }
            Value::Tag(VERBATIM_TAG, inner) => {
                out.extend_from_slice(inner.as_bytes().expect("verbatim bytes"));
            }
            Value::Integer(i) => {
                let n = i128::from(*i);
                let (major, magnitude) = if n >= 0 {
                    (0u8, u64::try_from(n).unwrap())
                } else {
                    (1u8, u64::try_from(-1 - n).unwrap())
                };
                if self.chance(20) {
                    // RFC 8949 §3.4.3: tag 2 is the integer n, tag 3 is -1 - n.
                    out.push(0xc2 + major);
                    let significant = magnitude.to_be_bytes();
                    let skip = (magnitude.leading_zeros() / 8) as usize;
                    let mut data = vec![0u8; (self.next() % 3) as usize];
                    data.extend_from_slice(&significant[skip..]);
                    self.bytes(&data, out);
                } else {
                    self.head(major, magnitude, out);
                }
            }
            Value::Bytes(data) => self.bytes(data, out),
            Value::Text(text) => {
                let chars: Vec<&[u8]> = text
                    .char_indices()
                    .map(|(i, c)| &text.as_bytes()[i..i + c.len_utf8()])
                    .collect();
                self.string(3, &chars, out);
            }
            Value::Array(items) => {
                let indefinite = self.chance(20);
                if indefinite {
                    out.push(0x9f);
                } else {
                    self.head(4, items.len() as u64, out);
                }
                for item in items {
                    self.value(item, out);
                }
                if indefinite {
                    out.push(0xff);
                }
            }
            Value::Map(entries) => {
                let indefinite = self.chance(20);
                if indefinite {
                    out.push(0xbf);
                } else {
                    self.head(5, entries.len() as u64, out);
                }
                for (k, v) in entries {
                    self.value(k, out);
                    self.value(v, out);
                }
                if indefinite {
                    out.push(0xff);
                }
            }
            Value::Tag(tag, inner) => {
                self.head(6, *tag, out);
                self.value(inner, out);
            }
            Value::Float(f) => {
                out.push(0xfb);
                out.extend_from_slice(&f.to_be_bytes());
            }
            Value::Bool(b) => out.push(if *b { 0xf5 } else { 0xf4 }),
            Value::Null => out.push(0xf6),
            other => panic!("no spelling for {other:?}"),
        }
    }
}

impl RawFile {
    pub fn read(bytes: &[u8]) -> Self {
        use ciborium::Value;
        let header_len = u32::from_be_bytes(bytes[6..10].try_into().unwrap()) as usize;
        let header: Value = ciborium::from_reader(&bytes[10..10 + header_len]).expect("header");
        let body: Value = ciborium::from_reader(&bytes[10 + header_len..]).expect("body");
        let (Value::Map(header), Value::Array(body)) = (header, body) else {
            panic!("header map and body array");
        };
        Self {
            prefix: bytes[..6].try_into().unwrap(),
            header,
            body,
        }
    }

    fn assemble(&self, header: &[u8], body: &[u8]) -> Vec<u8> {
        let mut out = self.prefix.to_vec();
        out.extend_from_slice(&u32::try_from(header.len()).unwrap().to_be_bytes());
        out.extend_from_slice(header);
        out.extend_from_slice(body);
        out
    }

    /// The file with both trees encoded by `ciborium` as they are (definite lengths,
    /// shortest heads, entries in the order held).
    pub fn to_bytes(&self) -> Vec<u8> {
        use ciborium::Value;
        let (mut header, mut body) = (Vec::new(), Vec::new());
        ciborium::into_writer(&Value::Map(self.header.clone()), &mut header).unwrap();
        ciborium::into_writer(&Value::Array(self.body.clone()), &mut body).unwrap();
        self.assemble(&header, &body)
    }

    /// The file with [`wild`] subtrees spelled as `seed` decides and [`verbatim`] items
    /// emitted byte for byte; everything else plain and minimal.
    pub fn to_bytes_spelled(&self, seed: u64) -> Vec<u8> {
        use ciborium::Value;
        let mut speller = Speller {
            state: seed | 1,
            wild: false,
        };
        let (mut header, mut body) = (Vec::new(), Vec::new());
        speller.value(&Value::Map(self.header.clone()), &mut header);
        speller.value(&Value::Array(self.body.clone()), &mut body);
        self.assemble(&header, &body)
    }

    /// Append `entries`, verbatim and in this order, to every map of `site`.
    pub fn plant(&mut self, site: RawSite, entries: &[(ciborium::Value, ciborium::Value)]) {
        use ciborium::Value;
        fn named<'a>(map: &'a mut [(Value, Value)], key: &str) -> &'a mut Value {
            let entry = map.iter_mut().find(|(k, _)| k.as_text() == Some(key));
            &mut entry.unwrap_or_else(|| panic!("key {key}")).1
        }
        let add = |map: &mut Value| {
            let Value::Map(map) = map else {
                panic!("a map");
            };
            map.extend(entries.iter().cloned());
        };
        match site {
            RawSite::Header => self.header.extend(entries.iter().cloned()),
            RawSite::Kdf => add(named(&mut self.header, "kdf")),
            RawSite::Slots => {
                let Value::Array(slots) = named(&mut self.header, "slots") else {
                    panic!("slots array");
                };
                slots.iter_mut().for_each(add);
            }
            RawSite::ItemRecords => {
                let (_manifest, items) = self.body.split_last_mut().expect("manifest");
                items.iter_mut().for_each(add);
            }
            RawSite::ManifestRecord => add(self.body.last_mut().expect("manifest")),
        }
    }

    /// Seal the manifest again over this file **as spelled by `seed`**, the way a writer
    /// holding the vault key would have: the digests are the ones this build computes
    /// from the parsed file (01 §4), and only the manifest record's `nonce` and `ct` are
    /// replaced, so every spelling stays on disk. `None` when the spelled file does not
    /// parse (nothing to seal). `key` is [`manifest_key`] of any file of the same vault.
    pub fn sealed_spelled(&self, key: &[u8; 32], seed: u64) -> Option<Vec<u8>> {
        use ciborium::Value;
        let parsed = VaultFile::parse(&self.to_bytes_spelled(seed)).ok()?;
        let (nonce, ct) = seal_manifest(key, &parsed, |_| ());
        let mut sealed = self.clone();
        let Some(Value::Map(manifest)) = sealed.body.last_mut() else {
            panic!("manifest record");
        };
        for (k, v) in manifest.iter_mut() {
            match k.as_text() {
                Some("nonce") => *v = Value::Bytes(nonce.to_vec()),
                Some("ct") => *v = Value::Bytes(ct.clone()),
                _ => {}
            }
        }
        Some(sealed.to_bytes_spelled(seed))
    }
}

/// One CBOR item with its [`wild`] subtrees spelled as `seed` decides and its [`verbatim`]
/// items emitted byte for byte (the encoder of [`RawFile::to_bytes_spelled`]).
pub fn spell(value: &ciborium::Value, seed: u64) -> Vec<u8> {
    let mut speller = Speller {
        state: seed | 1,
        wild: false,
    };
    let mut out = Vec::new();
    speller.value(value, &mut out);
    out
}

/// [`rewrite`] below the structural layer, see [`RawFile`].
pub fn rewrite_raw(
    bytes: &[u8],
    edit: impl FnOnce(&mut Vec<(ciborium::Value, ciborium::Value)>, &mut Vec<ciborium::Value>),
) -> Vec<u8> {
    let mut raw = RawFile::read(bytes);
    edit(&mut raw.header, &mut raw.body);
    raw.to_bytes()
}

/// `bytes` with `entries` appended, verbatim and in this order, to every map of `site`
/// ([`RawFile`]: nothing is canonicalised, sorted or deduplicated).
pub fn plant_raw(
    bytes: &[u8],
    site: RawSite,
    entries: &[(ciborium::Value, ciborium::Value)],
) -> Vec<u8> {
    let mut raw = RawFile::read(bytes);
    raw.plant(site, entries);
    raw.to_bytes()
}

/// `file` with the record for `id` replaced by the record for `id` in `donor`.
pub fn splice(file: &[u8], donor: &[u8], id: Uuid) -> Vec<u8> {
    let donor = VaultFile::parse(donor).unwrap();
    let record = donor.items.iter().find(|r| r.id == id).unwrap().clone();
    rewrite(file, |f| {
        let victim = f.items.iter_mut().find(|r| r.id == id).unwrap();
        *victim = record;
    })
}

/// The file `v` saves, with `keys` as the record-level unknown keys of item `id` (01 §9).
/// Below format version 3 nothing authenticates these keys, so this is the plaintext edit
/// anyone can make to the file. From version 3 on the manifest vouches for them (01 §4), so
/// it is what a newer writer *holding the vault key* does ([`rewrite_with_key`]).
pub fn file_with_record_keys(v: &UnlockedVault, id: Uuid, keys: &[(&str, u64)]) -> Vec<u8> {
    let plant = |file: &mut VaultFile| {
        let rec = file.items.iter_mut().find(|r| r.id == id).expect("record");
        rec.extras = keys
            .iter()
            .map(|(k, n)| {
                (
                    ciborium::Value::Text((*k).to_owned()),
                    ciborium::Value::Integer((*n).into()),
                )
            })
            .collect();
    };
    rewrite_with_key(&v.serialize(), plant)
}

/// [`file_with_record_keys`] reopened as `device`. There is no API that sets these keys, so
/// this is the only way a version 3 vault with record-level keys comes about in the tests.
/// **Below version 3 the vault that comes back holds none of them** (an unlock drops the
/// plaintext unknown keys of such a file, security review 2026-11-28): there the call is a
/// reopen as `device` of a file someone planted keys in.
pub fn with_record_keys(
    v: &UnlockedVault,
    id: Uuid,
    keys: &[(&str, u64)],
    device: Uuid,
) -> UnlockedVault {
    let mut v = unlock(&file_with_record_keys(v, id, keys)).expect("planted file opens");
    v.set_device_id(device);
    v
}

/// [`rewrite`] by a writer that holds the vault key: `edit` is applied to the parsed file
/// and the manifest is sealed again over the result, so whatever plaintext the file's
/// version binds through the manifest (01 §4: the header digest, from version 3 the digest
/// of each record's unknown keys and of the manifest record's own, from version 4 the hash
/// of each record's stored bytes) is vouched for. Item ciphertexts are untouched. This is how the tests obtain plaintext keys that are *bound*,
/// as opposed to planted by a plain [`rewrite`].
pub fn rewrite_with_key(bytes: &[u8], edit: impl FnOnce(&mut VaultFile)) -> Vec<u8> {
    reseal(&manifest_key(bytes), bytes, edit)
}

/// [`rewrite_with_key`] with the vault's `manifest_key` given ([`manifest_key`] of any file
/// of the same vault key), for `bytes` that parse but do not open as they are: a file
/// with plaintext planted by [`plant_raw`], which this turns into what a key holder would
/// have written.
pub fn reseal(key: &[u8; 32], bytes: &[u8], edit: impl FnOnce(&mut VaultFile)) -> Vec<u8> {
    let mut file = VaultFile::parse(bytes).expect("parse for rewrite");
    edit(&mut file);
    let (nonce, ct) = seal_manifest(key, &file, |_| ());
    file.manifest.nonce = nonce;
    file.manifest.ct = ct;
    file.to_bytes()
}

/// `bytes` with its manifest sealed again by a key holder over **entries of the caller's
/// choosing**: `edit` gets the entries this file's version calls for (sorted by id) and may
/// change their shape or content. The file itself is untouched. This is the manifest a
/// buggy or hostile writer *with the vault key* would produce, the only way a manifest
/// whose entries do not fit the file's version comes about (01 §4: `Malformed`).
pub fn reseal_entries(
    bytes: &[u8],
    edit: impl FnOnce(&mut Vec<vault_core::format::ManifestEntry>),
) -> Vec<u8> {
    let mut file = VaultFile::parse(bytes).expect("parse for rewrite");
    let (nonce, ct) = seal_manifest(&manifest_key(bytes), &file, edit);
    file.manifest.nonce = nonce;
    file.manifest.ct = ct;
    file.to_bytes()
}

/// [`reseal_entries`] for a manifest that `ManifestEntry` cannot spell (an entry without
/// its record hash; the member is no longer optional since 2026-12-23): `edit` gets the
/// payload this file calls for as CBOR, one array per entry, sorted by id.
pub fn reseal_entries_raw(bytes: &[u8], edit: impl FnOnce(&mut Vec<ciborium::Value>)) -> Vec<u8> {
    use ciborium::Value;
    let mut file = VaultFile::parse(bytes).expect("parse for rewrite");
    let key = manifest_key(bytes);
    let (nonce, ct) = seal_manifest_payload(&key, &file, |entries| {
        let plain = vault_core::format::encode_manifest_entries(entries);
        let Ok(Value::Array(mut list)) = ciborium::from_reader(&plain[..]) else {
            panic!("the payload is an array")
        };
        edit(&mut list);
        let mut out = Vec::new();
        ciborium::into_writer(&Value::Array(list), &mut out).unwrap();
        out
    });
    file.manifest.nonce = nonce;
    file.manifest.ct = ct;
    file.to_bytes()
}

/// A fresh `(nonce, ct)` for the manifest record of `file`, sealed under `key` over what
/// the file's version binds (01 §4), computed from `file` as parsed; `edit` may then
/// change the entries ([`reseal_entries`]).
fn seal_manifest(
    key: &[u8; 32],
    file: &VaultFile,
    edit: impl FnOnce(&mut Vec<vault_core::format::ManifestEntry>),
) -> ([u8; 24], Vec<u8>) {
    seal_manifest_payload(key, file, |entries| {
        edit(entries);
        vault_core::format::encode_manifest_entries(entries)
    })
}

/// [`seal_manifest`] over a payload the caller encodes from the entries
/// ([`reseal_entries_raw`]).
fn seal_manifest_payload(
    key: &[u8; 32],
    file: &VaultFile,
    payload: impl FnOnce(&mut Vec<vault_core::format::ManifestEntry>) -> Vec<u8>,
) -> ([u8; 24], Vec<u8>) {
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    use vault_core::format::{self, ManifestEntry};

    let version = file.header.format_version;
    let mut entries: Vec<ManifestEntry> = file
        .items
        .iter()
        .map(|r| ManifestEntry {
            id: r.id,
            modified_at: r.modified_at,
            record_hash: format::record_hash(&r.nonce, &r.ct),
            extras_digest: format::item_record_digest(&r.extras),
        })
        .collect();
    entries.sort_by_key(|e| e.id);
    let plain = payload(&mut entries);
    let aad = format::manifest_aad(
        version,
        file.header.vault_id,
        u32::try_from(file.items.len()).unwrap(),
        &file.header.digest(),
        &format::manifest_record_digest(&file.manifest.extras),
    );
    let mut nonce = [0u8; 24];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut nonce);
    let ct = chacha20poly1305::XChaCha20Poly1305::new_from_slice(key)
        .unwrap()
        .encrypt(
            chacha20poly1305::XNonce::from_slice(&nonce),
            Payload {
                msg: &plain,
                aad: &aad,
            },
        )
        .expect("manifest seals");
    (nonce, ct)
}

/// The `manifest_key` of the vault in `bytes` (01 §3: HKDF-SHA256 of the vault key, salt
/// `vault_id`, info `vault/manifest/v1`), for the test-side writer and reader of manifests.
pub fn manifest_key(bytes: &[u8]) -> zeroize::Zeroizing<[u8; 32]> {
    let vault_id = VaultFile::parse(bytes)
        .expect("file parses")
        .header
        .vault_id;
    hkdf_of(
        &vault_key_with(bytes, &pw()),
        vault_id,
        b"vault/manifest/v1",
    )
}

/// `HKDF-SHA256(ikm = vault_key, salt = vault_id, info)`, 32 bytes (01 §3), computed with
/// the `hkdf` crate directly.
pub fn hkdf_of(vault_key: &[u8; 32], vault_id: Uuid, info: &[u8]) -> zeroize::Zeroizing<[u8; 32]> {
    let mut out = zeroize::Zeroizing::new([0u8; 32]);
    hkdf::Hkdf::<sha2::Sha256>::new(Some(vault_id.as_bytes()), vault_key)
        .expand(info, out.as_mut())
        .expect("32 bytes");
    out
}

/// The vault key of the file in `bytes`, which `password` opens. It comes out of an
/// enclave slot added to a throwaway copy under a KEK chosen here, which is the public
/// API's own way for a KEK holder to reach it.
pub fn vault_key_with(bytes: &[u8], password: &SecretString) -> zeroize::Zeroizing<[u8; 32]> {
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};

    let kek = vault_core::SecretVec::new(vec![0x4B; 32]);
    let mut probe = LockedVault::parse(bytes)
        .and_then(|l| l.unlock(password))
        .expect("file opens");
    let slot_id = probe.add_enclave_slot(&kek, 1);
    let header = probe.header();
    let slot = header
        .slots
        .iter()
        .find(|s| s.id() == slot_id)
        .and_then(|s| s.as_key())
        .expect("the slot just added");
    let aad =
        vault_core::format::slot_aad(header.format_version, header.vault_id, slot.id, &slot.kind);
    let vault_key = zeroize::Zeroizing::new(
        chacha20poly1305::XChaCha20Poly1305::new_from_slice(kek.expose_secret())
            .unwrap()
            .decrypt(
                chacha20poly1305::XNonce::from_slice(&slot.nonce),
                Payload {
                    msg: &slot.wrapped_key,
                    aad: &aad,
                },
            )
            .expect("slot unwraps"),
    );
    let mut key = zeroize::Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&vault_key);
    key
}

/// The decrypted manifest entries of the file in `bytes` (`key` from [`manifest_key`]):
/// `extras_digest` is present iff the manifest vouches for record-level unknown keys of
/// that record (01 §4), `record_hash` in every entry.
pub fn manifest_entries(key: &[u8; 32], bytes: &[u8]) -> Vec<vault_core::format::ManifestEntry> {
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    use vault_core::format;

    let file = VaultFile::parse(bytes).expect("file parses");
    let version = file.header.format_version;
    let aad = format::manifest_aad(
        version,
        file.header.vault_id,
        u32::try_from(file.items.len()).unwrap(),
        &file.header.digest(),
        &format::manifest_record_digest(&file.manifest.extras),
    );
    let plain = chacha20poly1305::XChaCha20Poly1305::new_from_slice(key)
        .unwrap()
        .decrypt(
            chacha20poly1305::XNonce::from_slice(&file.manifest.nonce),
            Payload {
                msg: &file.manifest.ct,
                aad: &aad,
            },
        )
        .expect("manifest opens");
    format::decode_manifest_for(version, &plain).expect("manifest decodes")
}

/// The record-level unknown keys `v` writes for item `id`, as `(name, integer)` pairs in
/// file order (the inverse of [`with_record_keys`]).
pub fn record_keys(v: &UnlockedVault, id: Uuid) -> Vec<(String, u64)> {
    let file = VaultFile::parse(&v.serialize()).expect("own file parses");
    let rec = file.items.iter().find(|r| r.id == id).expect("record");
    rec.extras
        .iter()
        .map(|(k, n)| {
            let n = n.as_integer().expect("integer value");
            (
                k.as_text().expect("text key").to_owned(),
                u64::try_from(n).expect("u64 value"),
            )
        })
        .collect()
}

/// `bytes` with the record of `item` sealed again by a key holder from `item` as given
/// (01 §4: `encode_item_plain_for` the file's version, the item AAD, a fresh nonce, the item key) and the manifest
/// sealed over the result. The record keeps its plaintext `id` and `modified_at`, so
/// `item.modified_at` must be the record's. This is how the tests put an item into a file
/// that no call of the crate would write (the writer-side checks of `try_insert` and
/// `update` are not in the way), while the decoder is asked exactly what it accepts.
pub fn reseal_item(bytes: &[u8], item: &Item) -> Vec<u8> {
    reseal_record(bytes, item, false)
}

/// [`reseal_item`] where the record also takes `item.modified_at` as its plaintext stamp:
/// an item a key holder wrote at another stamp than the file's record of it. This is how a
/// test puts into a file at 5 an item that no call writes, such as an edited item without
/// attribute stamps (an `update` stamps the attribute it changed), the way the tests of the
/// frozen `merge_items` built such items by hand.
pub fn reseal_item_restamped(bytes: &[u8], item: &Item) -> Vec<u8> {
    reseal_record(bytes, item, true)
}

fn reseal_record(bytes: &[u8], item: &Item, restamp: bool) -> Vec<u8> {
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    use vault_core::format;

    let header = VaultFile::parse(bytes).expect("file parses").header;
    let vault_key = vault_key_with(bytes, &pw());
    let item_key = hkdf_of(&vault_key, header.vault_id, b"vault/item/v1");
    let manifest_key = hkdf_of(&vault_key, header.vault_id, b"vault/manifest/v1");
    reseal(&manifest_key, bytes, |file| {
        let record = file.items.iter_mut().find(|r| r.id == item.id);
        let record = record.expect("the item has a record");
        if restamp {
            record.modified_at = item.modified_at;
        }
        assert_eq!(record.modified_at, item.modified_at, "the record's stamp");
        let aad = format::item_aad(
            header.format_version,
            header.vault_id,
            record.id,
            record.modified_at,
        );
        let mut nonce = [0u8; 24];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut nonce);
        record.ct = chacha20poly1305::XChaCha20Poly1305::new_from_slice(item_key.as_ref())
            .unwrap()
            .encrypt(
                chacha20poly1305::XNonce::from_slice(&nonce),
                Payload {
                    msg: &format::encode_item_plain_for(header.format_version, item),
                    aad: &aad,
                },
            )
            .expect("item seals");
        record.nonce = nonce;
    })
}
