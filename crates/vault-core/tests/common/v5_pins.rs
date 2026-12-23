//! Helpers shared by `pins_v5_codec.rs` and `pins_v5_merge.rs`, moved out of
//! `pins_v5_codec.rs` unchanged (2026-12-22, package 3) but for `pub`: the keys and record
//! plaintexts of a format 5 fixture reached through the spec, not the crate (01 §2 to §4),
//! and the dump of an unlocked vault's normalised state. Included by `#[path]`, not through
//! `tests/common/mod.rs`, which embeds fixtures below 5. Never prints a key, a value or a
//! value id. Review of the pins (2026-12-22): `Goldens` (every comparison always made, the
//! labels compared checked against the table) replaced `golden`, and the dump covers the
//! record-level and manifest-level keys.
#![allow(dead_code)]

use std::collections::BTreeSet;
use std::hash::{Hash, Hasher};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ciborium::Value;
use sha2::{Digest, Sha256};
use vault_core::format::{self, Header, VaultFile};
use vault_core::{
    ExposeSecret, Extras, Item, LockedVault, MAGIC, Rev, SecretString, SlotKind, UnlockedVault,
    Uuid,
};
use zeroize::Zeroizing;

pub const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
pub const PASSWORD: &str = "correct horse battery staple";
pub const V5: u16 = 5;

pub type Key = Zeroizing<[u8; 32]>;
pub type Plain = Zeroizing<Vec<u8>>;

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn sha(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

pub fn printing() -> bool {
    std::env::var_os("PINS_PRINT").is_some()
}

/// The golden comparisons one test makes (review of the pins, 2026-12-22). Every label is
/// compared ALWAYS, whatever the environment says; when the test ends without a panic,
/// the labels it compared must be exactly the table's labels for it (`rows`), so a
/// shortened case list or an orphan row fails, and so does any mismatch. With `print`
/// set and `PINS_PRINT` in the environment each comparison also prints a table line and
/// a mismatch is reported at the end of the test instead of at once (one run prints the
/// whole table, and still fails). No variable turns a pin green.
pub struct Goldens {
    what: String,
    rows: Vec<(String, String)>,
    print: bool,
    compared: BTreeSet<String>,
    wrong: Vec<String>,
}

impl Goldens {
    pub fn new(what: &str, rows: impl IntoIterator<Item = (String, String)>, print: bool) -> Self {
        let rows: Vec<(String, String)> = rows.into_iter().collect();
        let labels: BTreeSet<&String> = rows.iter().map(|(l, _)| l).collect();
        assert_eq!(
            labels.len(),
            rows.len(),
            "{what}: a label twice in the table"
        );
        Goldens {
            what: what.to_owned(),
            rows,
            print: print && printing(),
            compared: BTreeSet::new(),
            wrong: Vec::new(),
        }
    }

    pub fn check(&mut self, label: &str, actual: &str) {
        if self.print {
            println!("    ({label:?}, {actual:?}),");
        }
        let what = &self.what;
        assert!(
            self.compared.insert(label.to_owned()),
            "{what}: {label} compared twice"
        );
        let expected = self.rows.iter().find(|(l, _)| l == label).map(|(_, v)| v);
        if expected.is_some_and(|e| e == actual) {
            return;
        }
        if self.print {
            self.wrong.push(label.to_owned());
            return;
        }
        let expected = expected.unwrap_or_else(|| panic!("{what}: no golden for {label}"));
        assert_eq!(actual, expected, "{what}: {label}");
    }
}

impl Drop for Goldens {
    fn drop(&mut self) {
        if std::thread::panicking() {
            return;
        }
        let what = &self.what;
        assert!(
            self.wrong.is_empty(),
            "{what}: wrong goldens {:?}",
            self.wrong
        );
        let table: BTreeSet<String> = self.rows.iter().map(|(l, _)| l.clone()).collect();
        let missing: Vec<&String> = table.difference(&self.compared).collect();
        assert!(
            missing.is_empty(),
            "{what}: table rows never compared: {missing:?}"
        );
    }
}

/// That `source` holds `#[test] fn {test}()` and that its body contains `call`: the test
/// that owns a part of a golden table still exists, is still a test, and still compares.
pub fn assert_owned_by_a_test(source: &str, test: &str, call: &str) {
    let head = format!("#[test]\nfn {test}() {{\n");
    let start = source
        .find(&head)
        .unwrap_or_else(|| panic!("no #[test] fn {test}"));
    let body = &source[start + head.len()..];
    let body = &body[..body.find("\n}\n").unwrap_or(body.len())];
    assert!(body.contains(call), "{test} does not call {call}");
}

// ---------------------------------------------------------------------------------------
// AAD constructions written out from the spec (01 §2, §4), independent of the crate.
// ---------------------------------------------------------------------------------------

/// 01 §2: `magic || format_version || vault_id || slot.id || slot.kind`.
pub fn spec_slot_aad(vault_id: Uuid, slot_id: Uuid, kind: &str) -> Vec<u8> {
    [
        &MAGIC[..],
        &V5.to_be_bytes(),
        vault_id.as_bytes(),
        slot_id.as_bytes(),
        kind.as_bytes(),
    ]
    .concat()
}

/// 01 §4: `vault_id || item.id || modified_at_be64 || format_version_be16`.
pub fn spec_item_aad(vault_id: Uuid, id: Uuid, modified_at: u64, version: u16) -> Vec<u8> {
    [
        vault_id.as_bytes(),
        id.as_bytes(),
        &modified_at.to_be_bytes()[..],
        &version.to_be_bytes(),
    ]
    .concat()
}

/// 01 §4 from version 3: `vault_id || item_count_be32 || format_version_be16 ||
/// header_digest || record_digest`, the header digest over the header bytes as stored (the
/// spec's equality for a canonical file) and the record digest over the canonical CBOR map
/// of the manifest record's unknown keys (keys in bytewise order of their encodings).
pub fn spec_manifest_aad(vault_id: Uuid, count: u32, header: &[u8], extras: &Extras) -> Vec<u8> {
    let mut sorted: Vec<(Vec<u8>, &(Value, Value))> =
        extras.iter().map(|e| (cbor(&e.0), e)).collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    let map = Value::Map(sorted.into_iter().map(|(_, e)| e.clone()).collect());
    let mut aad = [
        vault_id.as_bytes(),
        &count.to_be_bytes()[..],
        &V5.to_be_bytes(),
    ]
    .concat();
    aad.extend_from_slice(&Sha256::digest(header));
    aad.extend_from_slice(&Sha256::digest(cbor(&map)));
    aad
}

pub fn cbor(v: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::into_writer(v, &mut out).unwrap();
    out
}

pub fn open(key: &[u8; 32], nonce: &[u8; 24], aad: &[u8], ct: &[u8]) -> Option<Plain> {
    let cipher = XChaCha20Poly1305::new_from_slice(key).unwrap();
    let msg = Payload { msg: ct, aad };
    cipher
        .decrypt(XNonce::from_slice(nonce), msg)
        .ok()
        .map(Zeroizing::new)
}

pub fn hkdf(vault_key: &[u8; 32], vault_id: Uuid, info: &[u8]) -> Key {
    let mut out = Zeroizing::new([0u8; 32]);
    hkdf::Hkdf::<Sha256>::new(Some(vault_id.as_bytes()), vault_key)
        .expand(info, out.as_mut())
        .unwrap();
    out
}

/// The item key and the manifest key of `file` (01 §2, §3), through its password slot.
pub fn keys(file: &VaultFile) -> (Key, Key) {
    let (h, k) = (&file.header, &file.header.kdf);
    let mut kek = Zeroizing::new([0u8; 32]);
    let params = argon2::Params::new(k.m_cost_kib, k.t_cost, k.p_cost, Some(32)).unwrap();
    argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
        .hash_password_into(PASSWORD.as_bytes(), &k.salt, kek.as_mut())
        .unwrap();
    for slot in h.slots.iter().filter_map(|s| s.as_key()) {
        if slot.kind != SlotKind::Password {
            continue;
        }
        let aad = spec_slot_aad(h.vault_id, slot.id, "password");
        let crate_aad = format::slot_aad(V5, h.vault_id, slot.id, &slot.kind);
        assert!(aad == crate_aad, "slot AAD");
        if let Some(vk) = open(&kek, &slot.nonce, &aad, &slot.wrapped_key) {
            let mut key = Zeroizing::new([0u8; 32]);
            key.copy_from_slice(&vk);
            let vk = key;
            return (
                hkdf(&vk, h.vault_id, b"vault/item/v1"),
                hkdf(&vk, h.vault_id, b"vault/manifest/v1"),
            );
        }
    }
    panic!("no password slot opens");
}

/// A fixture as stored: bytes, layout, keys, and every plaintext decrypted under the spec AADs.
pub struct Fx {
    pub bytes: Vec<u8>,
    pub file: VaultFile,
    pub item_key: Key,
    pub manifest_key: Key,
}

impl Fx {
    pub fn load(name: &str) -> Fx {
        let bytes = std::fs::read(format!("{DIR}/{name}.vault")).unwrap();
        assert_eq!(&bytes[4..6], &[0, 5], "{name}: prefix version 5");
        let file = VaultFile::parse(&bytes).unwrap();
        let (item_key, manifest_key) = keys(&file);
        Fx {
            bytes,
            file,
            item_key,
            manifest_key,
        }
    }

    pub fn header_bytes(&self) -> &[u8] {
        let len = u32::from_be_bytes(self.bytes[6..10].try_into().unwrap()) as usize;
        &self.bytes[10..10 + len]
    }

    /// The item plaintexts of `file` (file order) and its manifest plaintext, under these
    /// keys and the spec AADs; `file` is this fixture or a file saved from it.
    pub fn plains(&self, file: &VaultFile, header: &[u8]) -> (Vec<Plain>, Plain) {
        let id = file.header.vault_id;
        let items = file.items.iter().map(|r| {
            let aad = spec_item_aad(id, r.id, r.modified_at, V5);
            open(&self.item_key, &r.nonce, &aad, &r.ct).expect("record opens under 01 §4 AAD")
        });
        let n = u32::try_from(file.items.len()).unwrap();
        let aad = spec_manifest_aad(id, n, header, &file.manifest.extras);
        let m = &file.manifest;
        let manifest = open(&self.manifest_key, &m.nonce, &aad, &m.ct).expect("manifest opens");
        (items.collect(), manifest)
    }

    pub fn unlock(bytes: &[u8]) -> UnlockedVault {
        let pw = SecretString::new(PASSWORD.into());
        LockedVault::parse(bytes)
            .and_then(|l| l.unlock(&pw))
            .unwrap()
    }
}

// ---------------------------------------------------------------------------------------
// The dump of the normalised state (point 5).
// ---------------------------------------------------------------------------------------

/// Collects what a `Hash` impl writes. `Rev` has no public byte accessor; its `Hash` feeds
/// the 16 bytes (after a length prefix) to the hasher. Used for the dump only, never shown.
#[derive(Default)]
pub struct Sink(pub Zeroizing<Vec<u8>>);

impl Hasher for Sink {
    fn finish(&self) -> u64 {
        0
    }
    fn write(&mut self, bytes: &[u8]) {
        self.0.extend_from_slice(bytes);
    }
}

pub fn rev_bytes(rev: &Rev) -> Zeroizing<[u8; 16]> {
    let mut sink = Sink::default();
    rev.hash(&mut sink);
    let mut out = Zeroizing::new([0u8; 16]);
    out.copy_from_slice(&sink.0[sink.0.len() - 16..]);
    out
}

/// The dump encoding, all integers big-endian: `u8` and `u64` as is; a byte string as
/// `u32` length then the bytes; an optional value as `u8` 0 (unset) or 1 then the value; a
/// list as `u32` count then its elements in memory order; a value id as its 16 bytes then
/// `u8` 1 if derived (UUID version 5) else 0; unknown keys as one byte string holding the
/// CBOR map of the entries in memory order.
#[derive(Default)]
pub struct Dump(pub Zeroizing<Vec<u8>>);

impl Dump {
    fn u8(&mut self, v: u8) {
        self.0.push(v);
    }
    fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    fn count(&mut self, n: usize) {
        self.0
            .extend_from_slice(&u32::try_from(n).unwrap().to_be_bytes());
    }
    fn bytes(&mut self, b: &[u8]) {
        self.count(b.len());
        self.0.extend_from_slice(b);
    }
    fn opt_u64(&mut self, v: Option<u64>) {
        self.u8(v.is_some().into());
        v.into_iter().for_each(|v| self.u64(v));
    }
    fn opt_bytes(&mut self, v: Option<&[u8]>) {
        self.u8(v.is_some().into());
        v.into_iter().for_each(|v| self.bytes(v));
    }
    fn rev(&mut self, r: &Rev) {
        let b = rev_bytes(r);
        self.0.extend_from_slice(&b[..]);
        self.u8((b[6] >> 4 == 5).into());
    }
    fn opt_rev(&mut self, r: Option<&Rev>) {
        self.u8(r.is_some().into());
        r.into_iter().for_each(|r| self.rev(r));
    }
    fn extras(&mut self, e: &Extras) {
        self.bytes(&cbor(&Value::Map(e.clone())));
    }
}

/// Per item: id, title, device id, favorite, tags, icon (kind, value, colour, extras),
/// `created_at`, `modified_at`, `deleted_at`, the four attribute stamps (unset as unset),
/// trashed, has content, fields (id, kind string, name, value, rev, prior, stamp, section,
/// raw icon, extras), history (rev, value, stamp, field id), `removed_history`,
/// `removed_history_ids`, `removed_fields`, attachments (id, name, size, key, chunk
/// nonces, `added_at`, extras), `removed_attachments`, extras (the legacy `kind` is here).
pub fn dump_item(d: &mut Dump, i: &Item) {
    d.0.extend_from_slice(i.id.as_bytes());
    d.bytes(i.title.as_bytes());
    d.0.extend_from_slice(i.device_id.as_bytes());
    d.u8(i.favorite.into());
    d.count(i.tags.len());
    i.tags.iter().for_each(|t| d.bytes(t.as_bytes()));
    d.u8(i.icon.is_some().into());
    if let Some(icon) = &i.icon {
        d.bytes(icon.kind.as_bytes());
        d.bytes(icon.value.as_bytes());
        d.opt_bytes(icon.color.as_deref().map(str::as_bytes));
        d.extras(&icon.extras);
    }
    d.opt_u64(i.created_at);
    d.u64(i.modified_at);
    d.opt_u64(i.deleted_at);
    for s in [
        i.title_modified_at,
        i.favorite_modified_at,
        i.tags_modified_at,
        i.icon_modified_at,
    ] {
        d.opt_u64(s);
    }
    d.u8(i.is_trashed().into());
    d.u8(i.has_content().into());
    d.count(i.fields.len());
    for f in &i.fields {
        d.0.extend_from_slice(f.id.as_bytes());
        d.bytes(f.kind_str().as_bytes());
        d.bytes(f.name.as_bytes());
        d.bytes(f.value.expose_secret().as_bytes());
        d.opt_rev(f.rev.as_ref());
        d.count(f.prior.len());
        f.prior.iter().for_each(|(r, s)| (d.rev(r), d.u64(*s)).1);
        d.u64(f.modified_at);
        d.opt_bytes(f.section.as_deref().map(str::as_bytes));
        d.opt_bytes(f.icon.as_deref().map(str::as_bytes));
        d.extras(&f.extras);
    }
    d.count(i.history.len());
    for e in &i.history {
        d.opt_rev(e.rev.as_ref());
        d.bytes(e.value.expose_secret().as_bytes());
        d.u64(e.replaced_at);
        d.opt_bytes(e.field_id.as_ref().map(|f| &f.as_bytes()[..]));
    }
    d.count(i.removed_history.len());
    i.removed_history.iter().for_each(|s| d.u64(*s));
    d.count(i.removed_history_ids.len());
    i.removed_history_ids
        .iter()
        .for_each(|m| (d.rev(&m.rev), d.u64(m.removed_at)).1);
    d.count(i.removed_fields.len());
    for m in &i.removed_fields {
        d.0.extend_from_slice(m.id.as_bytes());
        d.u64(m.removed_at);
    }
    d.count(i.attachments.len());
    for a in &i.attachments {
        d.0.extend_from_slice(a.id.as_bytes());
        d.bytes(a.name.as_bytes());
        d.u64(a.size);
        d.0.extend_from_slice(&a.key[..]);
        d.count(a.chunk_nonces.len());
        a.chunk_nonces.iter().for_each(|n| d.0.extend_from_slice(n));
        d.u64(a.added_at);
        d.extras(&a.extras);
    }
    d.count(i.removed_attachments.len());
    for m in &i.removed_attachments {
        d.0.extend_from_slice(m.id.as_bytes());
        d.u64(m.removed_at);
    }
    d.extras(&i.extras);
}

/// The plaintext unknown keys outside the item payloads (01 §4): each record map's
/// (`ItemRecord::extras`, only records that have some, id order) and the manifest
/// record's. An unlocked vault holds them but has no public accessor, so they are read
/// back from what it saves (`of_vault`).
#[derive(Default)]
pub struct OuterKeys {
    pub records: Vec<(Uuid, Extras)>,
    pub manifest: Extras,
}

impl OuterKeys {
    pub fn of_file(file: &VaultFile) -> OuterKeys {
        let records = file.items.iter().filter(|r| !r.extras.is_empty());
        let mut records: Vec<(Uuid, Extras)> = records.map(|r| (r.id, r.extras.clone())).collect();
        records.sort_by_key(|(id, _)| *id);
        OuterKeys {
            records,
            manifest: file.manifest.extras.clone(),
        }
    }

    pub fn of_vault(v: &UnlockedVault) -> OuterKeys {
        OuterKeys::of_file(&VaultFile::parse(&v.serialize()).unwrap())
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty() && self.manifest.is_empty()
    }
}

/// [`dump_hash_with`] without record-level or manifest-level keys.
pub fn dump_hash<'a>(header: &Header, items: impl Iterator<Item = &'a Item>) -> String {
    dump_hash_with(header, items, &OuterKeys::default())
}

/// SHA-256 of: the header as `Header::to_bytes` writes it, the key epoch, then every item in
/// the order given (id order for an unlocked vault), then, only when there are any, the
/// record-level keys (`u32` count, then per record its id and its keys) and the manifest
/// record's keys. 2026-12-22: review of the pins, record-level and manifest-level keys
/// added to the dump. The item part is self-delimiting, so a dump without keys is the
/// dump of before (no literal of a vault without such keys moved) and one with keys can
/// never equal one without.
pub fn dump_hash_with<'a>(
    header: &Header,
    items: impl Iterator<Item = &'a Item>,
    keys: &OuterKeys,
) -> String {
    let mut d = Dump::default();
    d.bytes(&header.to_bytes());
    d.u64(header.key_epoch);
    let items: Vec<&Item> = items.collect();
    d.count(items.len());
    items.into_iter().for_each(|i| dump_item(&mut d, i));
    if !keys.is_empty() {
        d.count(keys.records.len());
        for (id, extras) in &keys.records {
            d.0.extend_from_slice(id.as_bytes());
            d.extras(extras);
        }
        d.extras(&keys.manifest);
    }
    sha(&d.0)
}

pub fn dump_vault(v: &UnlockedVault) -> String {
    dump_hash_with(
        v.header(),
        v.items_including_deleted(),
        &OuterKeys::of_vault(v),
    )
}
