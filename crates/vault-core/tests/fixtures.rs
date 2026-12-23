//! Committed format fixtures (01 §8). `regenerate_fixtures` / `regenerate_forward_fixture`
//! rewrite them; the other tests parse, unlock and assert contents.
//!
//! # Fixture policy
//!
//! **Every `FORMAT_VERSION` keeps its fixtures forever; the current reader must open all of
//! them.** Fixtures are named `v<FORMAT_VERSION>-<name>.vault`, all use the password
//! `correct horse battery staple` and `KdfParams::for_tests()`, and are never deleted or
//! rewritten once a version has shipped (regenerating is only for an unreleased version).
//! [`every_fixture_in_the_directory_opens`] walks `tests/fixtures/` so a new fixture is
//! covered the moment it is committed and a reader regression on any old one fails loudly.
//!
//! `v1-forward.vault` exercises 01 §9 forward compatibility: it carries an opaque key slot
//! of an unknown kind, a field of an unknown kind, and an unknown key at every one of the
//! eight map levels a newer build could add one to: header, `header.kdf`, the opaque slot,
//! a known (password) key slot, an item record (plaintext), an item's encrypted payload, a
//! field, and the manifest record. It never carries `slots_modified_at` (v1.1 header merge):
//! the committed bytes are byte-identical through a structural parse + write, and a save by
//! this build stamps the header with 1 (L-02, 2026-11-26) while keeping every unknown key.
//!
//! Item categories (`ItemPlain.kind`) were removed on 2026-10-30 without a version bump.
//! Every fixture written before that still carries a `kind` entry per item; the reader keeps
//! it as an unknown key in `Item::extras` and re-emits it verbatim, so the committed bytes
//! are unchanged and the regenerators below add the entry to `extras` explicitly to stay
//! byte-identical with what they produced before the removal.
//!
//! `v1-stamped.vault` (01 §2 `slots_modified_at` / `slots_device_id`, 01 §4 `header_digest`)
//! is the one fixture whose header is stamped: one item, the password re-set at `T0 + 50`
//! by device `0x11..`, so its manifest AAD carries the header digest. It proves a stamped
//! file written today stays openable, and that the digest binding is checked on it.
//!
//! `v1-attach.vault` (01 §4 "Attachments (v1.1)") holds one item with two attachment
//! references, an empty file and a 3-chunk file (2 MiB + 7 bytes), whose sealed blobs live
//! under `v1-attach.vault.attachments/<id hex>.bin`. The blob contents are deterministic
//! (`attach_pattern`) so the test can verify the decrypted bytes.
//!
//! `v1-icon.vault` (01 §4 `ItemPlain.icon`, v1.2, no version bump) holds three items written
//! by a post-2026-10-31 build: a `symbol` icon with a colour, a `logo` icon without one, and
//! an item with no icon (so no `icon` key at all). Like `v1-stamped` it was created after
//! stamp-at-create, so its header carries `slots_modified_at`, and after the item-kind
//! removal, so its items carry no legacy `kind` extra. Password: `correct horse battery
//! staple` (`PASSWORD`), KDF `KdfParams::for_tests()`.
//!
//! `v1-meta.vault` (01 §4 `ItemPlain.created_at` and `Field.kind = "section"`, v1.3, no
//! version bump) holds two items written by a post-2026-10-31 build: one with `created_at`
//! and a `section` heading field followed by two text fields, and one with no `created_at`
//! key at all. Stamped header, no legacy `kind` extra (same vintage as `v1-icon`). Password
//! `correct horse battery staple` (`PASSWORD`), KDF `KdfParams::for_tests()`.
//!
//! # Format version 2 (field identity, FI-1, 2026-10-31)
//!
//! `FORMAT_VERSION` is 2: every field carries an `id`, items may carry `removed_fields`
//! markers and history entries a `field_id` (01 §4, §9). **Every `v1-*.vault` above is
//! frozen**: the reader opens them through the migration (each field gets
//! `Field::derived_id`, see `tests/field_id.rs`) and a save keeps them at version 1. Their
//! regenerators are kept as the record of how they were built but are *historical*: they
//! refuse to run (`v1_regenerators_are_historical`) because `new_vault()` now creates a
//! version 2 vault, so running one would silently replace a v1 fixture with a v2 file.
//!
//! `v2-basic.vault` is the first version 2 fixture: two items, one of which has two fields
//! named `username`, a field with an empty name, a `removed_fields` marker and a history
//! entry with `field_id`; the other is a plain note. Stamped header (created at version 2),
//! no legacy `kind` extra. Password `correct horse battery staple` (`PASSWORD`), KDF
//! `KdfParams::for_tests()`. Built by `regenerate_v2_basic_fixture`.
//!
//! `v2-meta.vault` (01 §4 per-attribute stamps, 2026-10-31, optional keys) holds one item
//! whose title, favorite, tags and icon were each edited at a distinct stamp (all four
//! `*_modified_at` keys present) and one item without any of the keys (the pre-stamp
//! shape). Same password and KDF. Built by `regenerate_v2_meta_fixture`.
//!
//! `v2-field-icon.vault` (01 §4 `Field.icon`, 2026-11-07, optional key, no version bump)
//! holds one item with three fields: one whose `icon` is `"key"`, one without the key, and
//! one with `"icon": null` (written through `Field.extras`, the only way this build emits a
//! null; the reader folds it into `None`). Same password and KDF. Built by
//! `regenerate_v2_field_icon_fixture`.
//!
//! # Format version 3 (every plaintext byte authenticated, I-04, 2026-11-27)
//!
//! `FORMAT_VERSION` is 3: no CBOR shape changes, but the manifest AAD's `header_digest`
//! covers the whole header (so `created_at` and unknown header keys are bound), the AAD
//! also binds the manifest record's unknown keys, and each manifest entry carries a digest
//! of its item record's unknown plaintext keys (01 §4).
//! **Every `v2-*.vault` above is frozen** like the v1 ones: a plain save keeps them at
//! version 2 with the v1.1 binding, `upgrade_format` moves them to 3, and their
//! regenerators are historical (`v2_regenerators_are_historical`).
//!
//! `v3-basic.vault`: two items (a login with a TOTP field and a note), no unknown keys
//! anywhere, stamped header (created at version 3). Password `correct horse battery
//! staple` (`PASSWORD`), KDF `KdfParams::for_tests()`. Built by `regenerate_v3_basic_fixture`.
//!
//! `v3-meta.vault`: `v1-forward.vault` unlocked, upgraded with `upgrade_format` (which
//! drops the opaque slot) and saved, so it carries unknown keys at the seven remaining sites
//! (header, `header.kdf`, the password slot, the item record, the item payload with the
//! legacy `kind`, the field with its unknown kind, and the manifest record), every one of
//! them bound by the version 3 manifest. Same password and KDF. Built by
//! `regenerate_v3_meta_fixture`; the tamper tests on it are in `tests/v3_binding.rs`.
//! **Frozen since 2026-11-27**: `upgrade_format` now drops every plaintext unknown key of
//! a pre-3 file (header, kdf map, slot maps, item records, manifest record) instead of
//! binding it, so that regenerator no longer reproduces this file and refuses to run
//! (`v3_meta_regenerator_is_historical`). The fixture stays as the committed example of a
//! version 3 file whose manifest vouches for unknown keys at all of those sites, which
//! only a newer writer holding the vault key would produce now.
//!
//! # Format version 4 (every manifest entry binds its record's bytes, M-06, 2026-11-30)
//!
//! `FORMAT_VERSION` is 4: a manifest entry carries `record_hash = SHA-256(nonce || ct)` of
//! its record in third place, and the digest of the record's unknown plaintext keys, when
//! it has any, in fourth (01 §4, `format::record_hash`). **Every `v3-*.vault` above
//! is frozen**: a plain save keeps them at version 3 with two- and three-element entries,
//! `upgrade_format` moves them to 4, and `regenerate_v3_basic_fixture` is historical too.
//!
//! `v4-basic.vault`: two items (a login with a TOTP field and a note), no unknown keys
//! anywhere, stamped header (created at version 4), so every manifest entry has exactly
//! three elements. Password `correct horse battery staple` (`PASSWORD`), KDF
//! `KdfParams::for_tests()`. Built by `regenerate_v4_basic_fixture`.
//!
//! `v4-meta.vault`: one item, with unknown keys at all eight sites `v1-forward` has
//! (header, `header.kdf`, an opaque slot in first position, the password slot, the item
//! record, the item payload, a field with an unknown kind, the manifest record), every one
//! of them bound by the manifest, so its entry has four elements. The item is written
//! through the API; the plaintext sites are written by a holder of the vault key on the
//! test side (`common::rewrite_with_key`), because no API of this build writes them and
//! `upgrade_format` no longer carries them up from an older file. No legacy `kind` entry.
//! Same password and KDF. Built by `regenerate_v4_meta_fixture`; the tamper tests on both
//! are in `tests/v4_binding.rs`.
//!
//! `v4-epoch.vault` (01 §2 `key_epoch`, version 4 only): one item in a vault whose key was
//! replaced twice through the API (`rotate_vault_key`, then `change_password_and_rotate`
//! back to the shared password under a fresh salt), so its header carries `key_epoch: 2`,
//! the one header key of version 4 the other two fixtures do not have (they are at epoch
//! 0, which is written as absent). Same password; the KDF costs are the test ones and the
//! salt is the second rotation's. Built by `regenerate_v4_epoch_fixture`; the rules are
//! tested in `tests/key_epoch.rs`.
//!
//! `v4-empty.vault`: a vault created at version 4 and saved with no item ever inserted
//! (empty manifest), stamped header at epoch 0. Same password and KDF. Built by
//! `regenerate_v4_empty_fixture`. It is also where the tests get a version 4 vault from
//! (`common::v4_vault`) now that `create` makes version 5 ones.
//!
//! # Format version 5 (every value and history entry has an id, 2026-12-19)
//!
//! `FORMAT_VERSION` is 5 (`docs/format-5-design.md`): inside the encrypted item a field
//! carries `rev` and may carry `prior`, a history entry carries `rev`, an item may carry
//! `removed_history_ids`. Nothing plaintext changes shape. **Every `v4-*.vault` above is
//! frozen**: a plain save keeps them at version 4 (no id anywhere), `upgrade_format` moves
//! them to 5 with derived ids, and their regenerators are historical
//! (`v4_regenerators_are_historical`). The upgrade of every older fixture is tested
//! in-crate (`vault::format5_tests`), where the ids can be read; so are the ids of the
//! three files below (`the_committed_v5_fixtures_hold_the_ids_their_history_gives_them`).
//!
//! `v5-basic.vault`: a vault created at 5. A login whose password was changed once (so
//! the field has a one-pair `prior` and the history one entry under the replaced value's
//! id) and a note with two attachment references, one removed again (a reference and a
//! `removed_attachments` marker; no blob files, the references are metadata here). Every
//! id is a random one. Stamped header. Built by `regenerate_v5_basic_fixture`.
//!
//! `v5-history.vault`: `v4-empty.vault` filled at version 4, upgraded and then written at
//! 5, so it holds what only a vault with a past holds. One login: a password set three
//! times and a PIN set once at 4, one record deleted at 4 (a legacy `removed_history`
//! stamp), an imported record without `field_id`; then at 5 the password set again (a
//! random id whose `prior` names the derived one), one pre-upgrade record deleted by id
//! (two `removed_history_ids` markers: the record's id and the field form of its value)
//! and the PIN renamed (the value keeps its derived id). An item in the trash and a
//! stripped shell from before the upgrade, and an item inserted at 5 with a carried
//! record. Header stamped by the upgrade. Built by `regenerate_v5_history_fixture`.
//!
//! `v5-meta.vault`: the eight unknown-key sites of `v4-meta.vault` in a file at 5, bound
//! by the manifest, built the same way; the field of unknown kind was rewritten once, so
//! a field with unknown keys and an unknown kind also carries `rev` and `prior`. Built by
//! `regenerate_v5_meta_fixture`.

mod common;

use std::io::Cursor;

use ciborium::Value;
use vault_core::attachment::{CHUNK_SIZE, blob_file_name, new_ref, open};
use vault_core::format::VaultFile;
use vault_core::{
    AttachmentTombstone, ExposeSecret, FORMAT_VERSION, Field, FieldKind, HistoryEntry, Item,
    KdfParams, LockedVault, OpaqueSlot, SecretString, Slot, SlotKind, TamperKind, UnlockedVault,
    Uuid, VaultError,
};

/// Parse, edit the structure, re-encode (same as `common::rewrite`, kept local because this
/// file does not pull in the shared helpers).
fn rewrite(bytes: &[u8], edit: impl FnOnce(&mut VaultFile)) -> Vec<u8> {
    let mut file = VaultFile::parse(bytes).unwrap();
    edit(&mut file);
    file.to_bytes()
}

const PASSWORD: &str = "correct horse battery staple";
const FIXTURE_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
const T0: u64 = 1_700_000_000_000;

/// What `v1-forward.vault` carries from "the future".
const FUTURE_SLOT_KIND: &str = "future-kind";
const FUTURE_FIELD_KIND: &str = "future-field-kind";
const FUTURE_SLOT_ID: [u8; 16] = [0x05; 16];

/// `v1-attach.vault`: the item and its two attachments.
const ATTACH_ITEM_ID: [u8; 16] = [0x06; 16];
const ATTACH_EMPTY_ID: [u8; 16] = [0x0A; 16];
const ATTACH_BIG_ID: [u8; 16] = [0x0B; 16];
const ATTACH_BIG_LEN: usize = 2 * CHUNK_SIZE + 7;

// v5-basic.vault
const V5_LOGIN_ID: [u8; 16] = [0x1B; 16];
const V5_NOTE_ID: [u8; 16] = [0x1C; 16];
const V5_USERNAME: [u8; 16] = [0x38; 16];
const V5_PASSWORD: [u8; 16] = [0x39; 16];
const V5_TOTP: [u8; 16] = [0x3A; 16];
const V5_NOTES: [u8; 16] = [0x3B; 16];
const V5_ATT_KEPT: [u8; 16] = [0x51; 16];
const V5_ATT_GONE: [u8; 16] = [0x52; 16];
const V5_AT: u64 = T0 + 200;
// v5-history.vault
const V5H_LOGIN_ID: [u8; 16] = [0x1D; 16];
const V5H_TRASHED_ID: [u8; 16] = [0x1E; 16];
const V5H_STRIPPED_ID: [u8; 16] = [0x1F; 16];
const V5H_NEW_ID: [u8; 16] = [0x20; 16];
const V5H_PASSWORD: [u8; 16] = [0x3D; 16];
const V5H_PIN: [u8; 16] = [0x3E; 16];
/// The insert at version 4; the upgrade is at `V5H_AT + 10`, the last write at `+ 14`.
const V5H_AT: u64 = T0 + 210;
// v5-meta.vault
const V5M_ITEM_ID: [u8; 16] = [0x40; 16];
const V5M_FUTURE: [u8; 16] = [0x43; 16];
const V5M_USERNAME: [u8; 16] = [0x44; 16];
const V5M_AT: u64 = T0 + 230;

/// Every `v5-*.vault` is written at version 5. When `FORMAT_VERSION` moves past 5 they
/// freeze like the older ones; each regenerator calls this first.
fn v5_regenerators_are_historical() {
    if FORMAT_VERSION != 5 {
        panic!(
            "historical: this regenerator built a v5 fixture; FORMAT_VERSION is now {FORMAT_VERSION} and the v5 fixtures are frozen (01 §9)"
        );
    }
}

fn attach_pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

fn t(s: &str) -> Value {
    Value::Text(s.to_owned())
}

fn header_extra() -> (Value, Value) {
    (t("x_header_future"), t("from a newer header"))
}

/// Unknown key inside `header.kdf` (e.g. a parameter of a future KDF variant).
fn kdf_extra() -> (Value, Value) {
    (t("x_kdf_future"), t("argon2id-next"))
}

/// Unknown key on the *known* password slot (not the opaque one).
fn key_slot_extra() -> (Value, Value) {
    (t("x_slot_known_future"), Value::Integer(9.into()))
}

/// Unknown plaintext key on the item record (outside the ciphertext, unauthenticated).
fn record_extra() -> (Value, Value) {
    (t("x_record_future"), Value::Bytes(vec![0xC0, 0xFF, 0xEE]))
}

/// Unknown plaintext key on the manifest record.
fn manifest_extra() -> (Value, Value) {
    (t("x_manifest_future"), Value::Bool(false))
}

/// The legacy per-item `kind` entry as pre-2026-10-30 writers emitted it; now an unknown key.
fn kind_extra(kind: &str) -> (Value, Value) {
    (t("kind"), t(kind))
}

fn item_extra() -> (Value, Value) {
    (t("x_item_future"), Value::Integer(42.into()))
}

fn field_extra() -> (Value, Value) {
    (t("x_field_future"), Value::Bool(true))
}

/// The opaque slot as a newer version would write it: no `nonce`/`wrapped_key` at all, a
/// different payload, plus an unknown key. Extras are listed in canonical key order (the
/// order the parser hands them back from the canonical file).
fn future_slot() -> OpaqueSlot {
    OpaqueSlot::new(
        Uuid::from_bytes(FUTURE_SLOT_ID),
        FUTURE_SLOT_KIND,
        vec![
            (t("blob"), Value::Bytes(vec![0xAB; 40])),
            (t("created_at"), Value::Integer(1_700_000_000.into())),
            (t("x_slot_future"), t("opaque")),
        ],
    )
    .unwrap()
}

fn pw() -> SecretString {
    SecretString::new(PASSWORD.to_owned())
}

fn device() -> Uuid {
    Uuid::from_bytes([0x11; 16])
}

fn secret(s: &str) -> SecretString {
    SecretString::new(s.to_owned())
}

fn field(name: &str, kind: FieldKind, value: &str, now: u64) -> Field {
    Field::new(name, kind, secret(value), now)
}

fn new_vault() -> UnlockedVault {
    let kdf = KdfParams::for_tests();
    assert_eq!((kdf.m_cost_kib, kdf.t_cost, kdf.p_cost), (8192, 1, 1));
    UnlockedVault::create_with_created_at(&pw(), kdf, device(), 1_700_000_000)
}

/// The test above on `v1-attach` upgraded to 5 and its own copy of the two blobs
/// (2026-12-22, removal of formats 1 to 4, package 4c): a blob binds the vault id and
/// `ATTACHMENT_VERSION`, not the file's version, so what an older file sealed still opens
/// from a vault at 5, and the legacy `kind` extra is still there.
#[test]
fn v5_from_v1_attach_refs_and_blobs_open() {
    let dir = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/v5-from-v1-attach.vault.attachments"
    );
    attach_refs_and_blobs_open("v5-from-v1-attach", dir);
}

fn attach_refs_and_blobs_open(name: &str, attach_dir: &str) {
    let bytes = std::fs::read(format!("{FIXTURE_DIR}/{name}.vault")).unwrap();
    let locked = LockedVault::parse(&bytes).unwrap();
    check_kdf(&locked);
    let vault = locked.unlock(&pw()).unwrap();
    let item = vault.get(Uuid::from_bytes(ATTACH_ITEM_ID)).unwrap();
    assert_eq!(item.title, "With attachments");
    assert_eq!(item.extras, vec![kind_extra("note")], "legacy kind kept");
    assert_eq!(item.attachments.len(), 2);
    let mut ids: Vec<_> = vault.attachment_ids().collect();
    ids.sort();
    assert_eq!(
        ids,
        [
            Uuid::from_bytes(ATTACH_EMPTY_ID),
            Uuid::from_bytes(ATTACH_BIG_ID)
        ]
    );

    let expected = [
        (ATTACH_EMPTY_ID, "empty.txt", 0usize, 1usize, T0 + 41),
        (
            ATTACH_BIG_ID,
            "three-chunks.bin",
            ATTACH_BIG_LEN,
            3,
            T0 + 42,
        ),
    ];
    for (id, name, len, chunks, added_at) in expected {
        let r = item.attachment(Uuid::from_bytes(id)).unwrap();
        assert_eq!(r.name, name);
        assert_eq!(r.size, len as u64);
        assert_eq!(r.chunk_count(), chunks);
        assert_eq!(r.added_at, added_at);
        let blob = std::fs::read(format!("{attach_dir}/{}", blob_file_name(r.id))).unwrap();
        assert_eq!(blob.len(), len + 16 * chunks);
        let mut out = Vec::new();
        open(vault.vault_id(), r, Cursor::new(&blob), &mut out)
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(out, attach_pattern(len), "{name}: contents");

        // The blob is bound to this vault: another vault id rejects it.
        let mut out = Vec::new();
        assert!(open(Uuid::nil(), r, Cursor::new(&blob), &mut out).is_err());
    }
}

/// The legacy half of the test above at 5 (2026-12-22, removal of formats 1 to 4, package
/// 4c): items an older build wrote before the attribute stamps, in a file at 5
/// (`v5-from-v1-basic`, three such items). No key on disk reads as `None`, the effective
/// stamp is the item's, and a save keeps the keys absent. (The stamped half: every item a
/// vault at 5 writes, `v5_basic_opens_…` and `tests/attr_stamps.rs`.)
#[test]
fn v5_from_v1_basic_keeps_items_without_attribute_stamps() {
    let bytes = std::fs::read(format!("{FIXTURE_DIR}/v5-from-v1-basic.vault")).unwrap();
    assert_eq!(&bytes[4..6], &[0, 5]);
    let locked = LockedVault::parse(&bytes).unwrap();
    check_kdf(&locked);
    let vault = locked.unlock(&pw()).unwrap();
    assert_eq!(vault.items().count(), 3);
    let unset = |i: &Item| {
        (
            i.title_modified_at,
            i.favorite_modified_at,
            i.tags_modified_at,
            i.icon_modified_at,
        ) == (None, None, None, None)
    };
    for l in vault.items() {
        assert!(unset(l), "{}: no keys on disk read as None", l.title);
        assert_eq!(
            l.title_stamp(),
            l.modified_at,
            "{}: effective stamp = item stamp",
            l.title
        );
    }

    // A save keeps the shape exactly.
    let again = LockedVault::parse(&vault.serialize())
        .unwrap()
        .unlock(&pw())
        .unwrap();
    assert_eq!(again.items().count(), 3);
    for l2 in again.items() {
        assert!(unset(l2), "{}", l2.title);
        assert_eq!(l2.modified_at, vault.get(l2.id).unwrap().modified_at);
    }
}

/// What a version 4 manifest says about each record of `bytes`, checked against the
/// records as stored: every entry carries `SHA-256(nonce || ct)` of its record (computed
/// here with the `sha2` crate, not with the crate under test), and a digest of the
/// record's unknown keys exactly when the record has any. Returns how many do.
fn assert_v4_manifest_entries(bytes: &[u8]) -> usize {
    use sha2::{Digest, Sha256};
    let file = VaultFile::parse(bytes).unwrap();
    let entries = common::manifest_entries(&common::manifest_key(bytes), bytes);
    assert_eq!(entries.len(), file.items.len());
    for (entry, record) in entries.iter().zip(&file.items) {
        assert_eq!(
            (entry.id, entry.modified_at),
            (record.id, record.modified_at)
        );
        let mut hasher = Sha256::new();
        hasher.update(record.nonce);
        hasher.update(&record.ct);
        let expected: [u8; 32] = hasher.finalize().into();
        assert_eq!(entry.record_hash, expected, "record_hash");
        assert_eq!(entry.extras_digest.is_some(), !record.extras.is_empty());
    }
    entries.iter().filter(|e| e.extras_digest.is_some()).count()
}

/// The same six sites in a file at `version` (`v4-meta.vault`, `v5-meta.vault`).
fn assert_meta_plaintext(file: &VaultFile, version: u16) {
    let header = &file.header;
    assert_eq!(header.format_version, version);
    assert_eq!(header.extras, vec![header_extra()], "header");
    assert_eq!(header.kdf_extras, vec![kdf_extra()], "kdf");
    assert_eq!(header.slots.len(), 2);
    assert_eq!(
        header.slots[0],
        Slot::Opaque(future_slot()),
        "opaque slot first"
    );
    assert!(header.slots[1].is_key_of(SlotKind::Password));
    assert_eq!(
        header.slots[1].as_key().unwrap().extras,
        vec![key_slot_extra()],
        "known slot"
    );
    assert_eq!(header.slots_modified_at, Some(1_700_000_000_000));
    assert_eq!(header.slots_device_id, Some(device()));
    assert_forward_records(file);
}

// -------------------------------------------------------------------------------------------
// Format version 5
// -------------------------------------------------------------------------------------------

fn with_id(id: [u8; 16], name: &str, kind: FieldKind, value: &str, now: u64) -> Field {
    let mut f = field(name, kind, value, now);
    f.id = Uuid::from_bytes(id);
    f
}

/// `(value, replaced_at, field_id)` of every history entry, newest first as held; entries
/// of one stamp are in the order of their ids, so callers sort when they compare.
fn entries(item: &Item) -> Vec<(String, u64, Option<Uuid>)> {
    let entry = |h: &HistoryEntry| (h.value.expose_secret().clone(), h.replaced_at, h.field_id);
    let mut all: Vec<_> = item.history.iter().map(entry).collect();
    all.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    all
}

/// Every field and every history entry of every item carries an id (format 5).
fn assert_every_value_has_an_id(vault: &UnlockedVault) {
    for item in vault.items_including_deleted() {
        assert!(
            item.fields.iter().all(|f| f.rev.is_some()),
            "{}",
            item.title
        );
        assert!(
            item.history.iter().all(|h| h.rev.is_some()),
            "{}",
            item.title
        );
    }
}

/// A plain save keeps a version 5 file at 5 with everything it holds, ids included, and
/// with the manifest entries of version 4 (a hash per record).
fn assert_a_save_keeps_everything_at_5(vault: &UnlockedVault, keyed_records: usize) {
    let again = vault.serialize();
    assert_eq!(&again[4..6], &[0, 5], "a plain save keeps version 5");
    assert_eq!(assert_v4_manifest_entries(&again), keyed_records);
    let reopened = LockedVault::parse(&again).unwrap().unlock(&pw()).unwrap();
    assert_eq!(reopened.header(), vault.header());
    common::assert_vaults_eq(vault, &reopened);
    assert_every_value_has_an_id(&reopened);
}

/// Builds `v5-basic.vault` (see the module docs). The first version 5 fixture.
#[test]
#[ignore]
fn regenerate_v5_basic_fixture() {
    v5_regenerators_are_historical();
    let mut vault = new_vault();
    assert_eq!(vault.header().format_version, 5);
    let mut login = Item::new("Login with TOTP", device(), V5_AT);
    login.id = Uuid::from_bytes(V5_LOGIN_ID);
    login.tags = vec!["login".into()];
    let totp = "otpauth://totp/Example:chris?secret=JBSWY3DPEHPK3PXP&issuer=Example";
    login.fields = vec![
        with_id(
            V5_USERNAME,
            "username",
            FieldKind::Text,
            "chris@example.com",
            V5_AT,
        ),
        with_id(
            V5_PASSWORD,
            "password",
            FieldKind::Password,
            "hunter2",
            V5_AT,
        ),
        with_id(V5_TOTP, "totp", FieldKind::Totp, totp, V5_AT),
    ];
    let login = vault.insert(login, V5_AT);
    let mut note = Item::new("Plain note", device(), V5_AT);
    note.id = Uuid::from_bytes(V5_NOTE_ID);
    note.tags = vec!["note".into()];
    note.fields = vec![with_id(
        V5_NOTES,
        "notes",
        FieldKind::Notes,
        "nothing special",
        V5_AT,
    )];
    let note = vault.insert(note, V5_AT);

    vault
        .set_field(
            login,
            Uuid::from_bytes(V5_PASSWORD),
            secret("hunter3"),
            V5_AT + 1,
        )
        .unwrap();
    let mut kept = new_ref("kept.txt", 5, V5_AT + 2).unwrap();
    kept.id = Uuid::from_bytes(V5_ATT_KEPT);
    let mut gone = new_ref("gone.bin", CHUNK_SIZE as u64 + 1, V5_AT + 3).unwrap();
    gone.id = Uuid::from_bytes(V5_ATT_GONE);
    vault.add_attachment_ref(note, kept, V5_AT + 2).unwrap();
    vault.add_attachment_ref(note, gone, V5_AT + 3).unwrap();
    vault
        .remove_attachment_ref(note, Uuid::from_bytes(V5_ATT_GONE), V5_AT + 4)
        .unwrap();
    std::fs::write(format!("{FIXTURE_DIR}/v5-basic.vault"), vault.serialize()).unwrap();
}

#[test]
fn v5_basic_opens_with_ids_a_lineage_and_an_attachment_marker() {
    let bytes = std::fs::read(format!("{FIXTURE_DIR}/v5-basic.vault")).unwrap();
    assert_eq!(&bytes[4..6], &[0, 5], "prefix version 5");
    let locked = LockedVault::parse(&bytes).unwrap();
    check_kdf(&locked);
    let header = locked.header();
    assert_eq!((header.format_version, header.key_epoch), (5, 0));
    assert_eq!(header.created_at, 1_700_000_000);
    assert_eq!(header.slots_modified_at, Some(1_700_000_000_000));
    assert_eq!(header.slots_device_id, Some(device()));
    assert!(header.extras.is_empty());
    let file = VaultFile::parse(&bytes).unwrap();
    assert_eq!(file.items.len(), 2);
    assert!(file.items.iter().all(|r| r.extras.is_empty()));
    assert!(file.manifest.extras.is_empty());
    // The plaintext is version 4's: a hash per record, three elements each.
    assert_eq!(assert_v4_manifest_entries(&bytes), 0);

    let vault = locked.unlock(&pw()).unwrap();
    assert_eq!(vault.items().count(), 2);
    assert_every_value_has_an_id(&vault);
    let login = vault.get(Uuid::from_bytes(V5_LOGIN_ID)).unwrap();
    assert_eq!(
        (login.title.as_str(), login.modified_at),
        ("Login with TOTP", V5_AT + 1)
    );
    assert_eq!(
        login.fields.iter().map(|f| f.id).collect::<Vec<_>>(),
        [V5_USERNAME, V5_PASSWORD, V5_TOTP].map(Uuid::from_bytes)
    );
    assert_fields(
        login,
        &[
            ("username", FieldKind::Text, "chris@example.com"),
            ("password", FieldKind::Password, "hunter3"),
            (
                "totp",
                FieldKind::Totp,
                "otpauth://totp/Example:chris?secret=JBSWY3DPEHPK3PXP&issuer=Example",
            ),
        ],
    );
    // The password was changed once: its lineage names the value it replaced, stamped as
    // that value was, and the history holds that value under the same id.
    let password = login.field("password").unwrap();
    assert_eq!(password.modified_at, V5_AT + 1);
    assert_eq!(password.prior.len(), 1);
    assert_eq!(password.prior[0].1, V5_AT);
    assert!(Some(&password.prior[0].0) != password.rev.as_ref());
    let others = login.fields.iter().filter(|f| f.name != "password");
    assert!(others.clone().all(|f| f.prior.is_empty()));
    assert_eq!(
        entries(login),
        [(
            "hunter2".to_owned(),
            V5_AT + 1,
            Some(Uuid::from_bytes(V5_PASSWORD))
        )]
    );
    assert!(login.history[0].rev.as_ref() == Some(&password.prior[0].0));
    assert!(!login.is_current_value(&login.history[0]));
    assert!(login.removed_history.is_empty() && login.removed_history_ids.is_empty());
    // No two values share an id.
    let mut ids: Vec<_> = login.fields.iter().filter_map(|f| f.rev.clone()).collect();
    ids.push(password.prior[0].0.clone());
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len(), 4);

    let note = vault.get(Uuid::from_bytes(V5_NOTE_ID)).unwrap();
    assert_eq!(note.modified_at, V5_AT + 4);
    assert_eq!(note.fields[0].value.expose_secret(), "nothing special");
    assert_eq!(note.attachments.len(), 1);
    let kept = &note.attachments[0];
    assert_eq!(
        (kept.id, kept.name.as_str(), kept.size, kept.added_at),
        (Uuid::from_bytes(V5_ATT_KEPT), "kept.txt", 5, V5_AT + 2)
    );
    assert_eq!(
        note.removed_attachments,
        [AttachmentTombstone {
            id: Uuid::from_bytes(V5_ATT_GONE),
            removed_at: V5_AT + 4
        }]
    );
    assert_a_save_keeps_everything_at_5(&vault, 0);
}

#[test]
fn v5_history_opens_with_its_records_markers_legacy_stamp_trash_and_shell() {
    let bytes = std::fs::read(format!("{FIXTURE_DIR}/v5-history.vault")).unwrap();
    assert_eq!(&bytes[4..6], &[0, 5], "prefix version 5");
    let locked = LockedVault::parse(&bytes).unwrap();
    check_kdf(&locked);
    let header = locked.header();
    assert_eq!((header.format_version, header.key_epoch), (5, 0));
    // The upgrade stamped the header with its clock, the rule until 2026-12-21 (now one
    // past the old stamp; the file is frozen).
    assert_eq!(header.slots_modified_at, Some(V5H_AT + 10));
    assert_eq!(header.slots_device_id, Some(device()));
    assert_eq!(VaultFile::parse(&bytes).unwrap().items.len(), 4);
    assert_eq!(assert_v4_manifest_entries(&bytes), 0);

    let vault = locked.unlock(&pw()).unwrap();
    assert_every_value_has_an_id(&vault);
    let (at, id) = (V5H_AT, Uuid::from_bytes);
    let (password, pin) = (Some(id(V5H_PASSWORD)), Some(id(V5H_PIN)));
    let own = |value: &str, replaced_at: u64, field| (value.to_owned(), replaced_at, field);

    let login = vault.get(id(V5H_LOGIN_ID)).unwrap();
    assert_eq!(login.modified_at, at + 13);
    assert_fields(
        login,
        &[
            ("username", FieldKind::Text, "chris@example.com"),
            ("password", FieldKind::Password, "p4"),
            ("PIN code", FieldKind::Pin, "2222"),
        ],
    );
    // What is left of five replaced values and one imported record: `p0` went by its
    // stamp at version 4, `p1` by its id at 5. `p3` was replaced at 5.
    assert_eq!(
        entries(login),
        [
            own("p3", at + 11, password),
            own("1111", at + 4, pin),
            own("p2", at + 3, password),
            own("imported long ago", at - 10, None),
        ]
    );
    assert_eq!(login.removed_history, [at + 1], "the legacy stamp stays");
    let marked: Vec<u64> = login
        .removed_history_ids
        .iter()
        .map(|m| m.removed_at)
        .collect();
    assert_eq!(
        marked,
        [at + 12, at + 12],
        "the record's id and its value's"
    );
    assert!(login.removed_history_ids[0].rev != login.removed_history_ids[1].rev);
    // The password's lineage is the value replaced at 5, whose record carries that id.
    let field = login.field_by_id(id(V5H_PASSWORD)).unwrap();
    assert_eq!((field.modified_at, field.prior.len()), (at + 11, 1));
    assert_eq!(field.prior[0].1, at + 3);
    let p3 = login
        .history
        .iter()
        .find(|h| h.value.expose_secret() == "p3");
    assert!(p3.unwrap().rev.as_ref() == Some(&field.prior[0].0));
    // The rename left the PIN's value, stamp aside, as it was: no lineage.
    let renamed = login.field_by_id(id(V5H_PIN)).unwrap();
    assert_eq!((renamed.modified_at, renamed.prior.len()), (at + 13, 0));
    assert!(login.history.iter().all(|h| !login.is_current_value(h)));

    let trashed = vault.get(id(V5H_TRASHED_ID)).unwrap();
    assert!(trashed.is_trashed() && trashed.has_content());
    assert_eq!(
        (trashed.deleted_at, trashed.modified_at),
        (Some(at + 6), at + 6)
    );
    assert_eq!(trashed.fields[0].value.expose_secret(), "0000");
    let shell = vault.get(id(V5H_STRIPPED_ID)).unwrap();
    assert!(shell.is_deleted() && !shell.has_content() && !shell.is_trashed());
    assert_eq!(
        (shell.title.as_str(), shell.modified_at),
        ("Stripped", at + 7)
    );
    assert!(shell.fields.is_empty() && shell.history.is_empty());
    assert_eq!(vault.items().count(), 2);
    assert_eq!(vault.deleted_items().count(), 1);

    let made = vault.get(id(V5H_NEW_ID)).unwrap();
    assert_eq!(made.modified_at, at + 14);
    assert_eq!(made.fields[0].value.expose_secret(), "fresh");
    assert!(made.fields[0].prior.is_empty());
    assert_eq!(entries(made), [own("carried in", at + 13, None)]);

    assert_a_save_keeps_everything_at_5(&vault, 0);
    // The vault is still written to as any other: the record of `p2` goes by its stamp,
    // through the call that takes one, and leaves markers by id, not a stamp.
    let mut vault = vault;
    vault
        .remove_history_entry(id(V5H_LOGIN_ID), at + 3, at + 20)
        .unwrap();
    let login = vault.get(id(V5H_LOGIN_ID)).unwrap();
    assert_eq!(login.removed_history, [at + 1]);
    assert_eq!(login.removed_history_ids.len(), 4);
    assert!(entries(login).iter().all(|e| e.0 != "p2"));
    assert_a_save_keeps_everything_at_5(&vault, 0);
}

/// Builds `v5-meta.vault` (see the module docs): the item through the API, then the
/// plaintext unknown keys and the opaque slot by a writer that holds the vault key.
#[test]
#[ignore]
fn regenerate_v5_meta_fixture() {
    v5_regenerators_are_historical();
    let mut vault = new_vault();
    assert_eq!(vault.header().format_version, 5);
    vault.header_extras_mut().push(header_extra());

    let mut future = Item::new("Future thing", device(), V5M_AT);
    future.id = Uuid::from_bytes(V5M_ITEM_ID);
    future.tags = vec!["future".into()];
    let mut f = with_id(
        V5M_FUTURE,
        "future",
        FieldKind::Other,
        "future-value",
        V5M_AT,
    );
    f.kind_raw = Some(FUTURE_FIELD_KIND.to_owned());
    f.extras.push(field_extra());
    let username = with_id(
        V5M_USERNAME,
        "username",
        FieldKind::Text,
        "chris@example.com",
        V5M_AT,
    );
    future.fields = vec![f, username];
    future.extras.push(item_extra());
    let item = vault.insert(future, V5M_AT);
    // One rewrite of the field of unknown kind: a lineage beside its unknown keys.
    vault
        .set_field(
            item,
            Uuid::from_bytes(V5M_FUTURE),
            secret("future-value-2"),
            V5M_AT + 1,
        )
        .unwrap();

    // The opaque slot goes FIRST so its position is part of what the fixture pins.
    let bytes = common::rewrite_with_key(&vault.serialize(), |file| {
        file.header.kdf_extras.push(kdf_extra());
        file.header.slots[0]
            .as_key_mut()
            .expect("the password slot")
            .extras
            .push(key_slot_extra());
        file.header.slots.insert(0, Slot::Opaque(future_slot()));
        assert_eq!(file.items.len(), 1);
        file.items[0].extras.push(record_extra());
        file.manifest.extras.push(manifest_extra());
    });
    std::fs::write(format!("{FIXTURE_DIR}/v5-meta.vault"), bytes).unwrap();
}

#[test]
fn v5_meta_opens_with_every_unknown_key_intact_and_bound() {
    let bytes = std::fs::read(format!("{FIXTURE_DIR}/v5-meta.vault")).unwrap();
    assert_eq!(&bytes[4..6], &[0, 5]);
    let file = VaultFile::parse(&bytes).unwrap();
    assert_meta_plaintext(&file, 5);
    assert_eq!(assert_v4_manifest_entries(&bytes), 1, "four elements");
    let locked = LockedVault::parse(&bytes).unwrap();
    check_kdf(&locked);
    let vault = locked.unlock(&pw()).unwrap();
    assert_every_value_has_an_id(&vault);
    let check_item = |vault: &UnlockedVault| {
        let items: Vec<_> = vault.items_including_deleted().collect();
        assert_eq!(items.len(), 1);
        let item = items[0];
        assert_eq!(item.id, Uuid::from_bytes(V5M_ITEM_ID));
        assert_eq!(item.modified_at, V5M_AT + 1);
        assert_eq!(item.extras, vec![item_extra()], "no legacy kind");
        assert_eq!(
            item.fields.iter().map(|f| f.id).collect::<Vec<_>>(),
            [V5M_FUTURE, V5M_USERNAME].map(Uuid::from_bytes)
        );
        let f = item.field("future").unwrap();
        assert_eq!(f.kind, FieldKind::Other);
        assert_eq!(f.kind_raw.as_deref(), Some(FUTURE_FIELD_KIND));
        assert_eq!(f.value.expose_secret(), "future-value-2");
        assert_eq!(f.extras, vec![field_extra()]);
        // A value of any kind has a lineage; only a password or a PIN leaves a record.
        assert_eq!((f.prior.len(), f.prior[0].1), (1, V5M_AT));
        assert!(item.history.is_empty());
        assert_eq!(item.field("username").unwrap().kind, FieldKind::Text);
    };
    check_item(&vault);

    // A save keeps all eight sites, the opaque slot and the version; the reopened file is
    // identical in every plaintext respect but the nonces and ciphertexts.
    let again = vault.serialize();
    let file2 = VaultFile::parse(&again).unwrap();
    assert_meta_plaintext(&file2, 5);
    assert_eq!(file2.header, file.header, "header unchanged by a save");
    let reopened = LockedVault::parse(&again).unwrap().unlock(&pw()).unwrap();
    check_item(&reopened);
    assert_a_save_keeps_everything_at_5(&vault, 1);
    // By hand, any of the plaintext sites is the manifest's or the item's (version 3 rule,
    // unchanged at 5).
    let edited = rewrite(&bytes, |f| f.items[0].extras.clear());
    let id = Uuid::from_bytes(V5M_ITEM_ID);
    assert_eq!(
        LockedVault::parse(&edited)
            .unwrap()
            .unlock(&pw())
            .unwrap_err(),
        VaultError::Tampered(TamperKind::Item(id))
    );
}

fn check_kdf(locked: &LockedVault) {
    let k = locked.kdf_params();
    assert_eq!((k.m_cost_kib, k.t_cost, k.p_cost), (8192, 1, 1));
}

fn assert_fields(item: &Item, expected: &[(&str, FieldKind, &str)]) {
    assert_eq!(
        item.fields.len(),
        expected.len(),
        "field count of {}",
        item.title
    );
    for (name, kind, value) in expected {
        // By name regardless of kind: `Item::field` skips section headings.
        let f = item
            .fields
            .iter()
            .find(|f| f.name == *name)
            .unwrap_or_else(|| panic!("missing field {name}"));
        assert_eq!(f.kind, *kind, "kind of {name}");
        assert_eq!(f.value.expose_secret(), value, "value of {name}");
    }
}

/// The four plaintext unknown-key sites that live outside `Header`/`Item`: record, manifest
/// (and, via `assert_forward_header`, `kdf` and the known slot).
fn assert_forward_records(file: &VaultFile) {
    assert_eq!(file.items.len(), 1);
    assert_eq!(file.items[0].extras, vec![record_extra()], "item record");
    assert_eq!(
        file.manifest.extras,
        vec![manifest_extra()],
        "manifest record"
    );
}

/// The policy test: every committed fixture, of every version, must parse and unlock with the
/// shared password. Walks the directory so a new fixture is covered without a code change.
#[test]
fn every_fixture_in_the_directory_opens() {
    let mut names: Vec<String> = std::fs::read_dir(FIXTURE_DIR)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.ends_with(".vault"))
        .collect();
    names.sort();
    // The files labelled 5 only (removal of formats 1 to 4, package 5a): the older ones
    // still in the folder are skipped by their version bytes, not opened.
    let label = |n: &String| std::fs::read(format!("{FIXTURE_DIR}/{n}")).unwrap()[4..6].to_vec();
    names.retain(|n| label(n) == FORMAT_VERSION.to_be_bytes());
    let prefix = format!("v{FORMAT_VERSION}-");
    assert!(
        names.iter().any(|n| n.starts_with(&prefix)),
        "every version this build reads has a fixture: {prefix}"
    );
    // Written after the item-kind removal (no legacy `kind` extra) and after stamp-at-create
    // (header carries `slots_modified_at`). `v3-meta` is the upgraded `v1-forward`, so it
    // keeps that file's legacy `kind` extra but carries a stamp. `v5-from-<old>` is `<old>`
    // upgraded (`tests/fixtures_v5_provenance.rs`): its items are `<old>`'s and the upgrade
    // stamped its header; the `v5-twin-*` files were written after the removal, and so
    // were `v5-rich` and `v5-fleet` (the bases of the in-crate format 5 tests, package 4d).
    // `v5-unstamped` (2026-12-23, `tests/unstamped_v5.rs`) holds `v5-basic`'s items under a
    // header a key holder wrote WITHOUT the stamp: the one file at 5 that carries none.
    let unstamped = |name: &str| name == "v5-unstamped.vault";
    let post_removal = |name: &str| {
        name.starts_with("v5-twin-")
            || matches!(
                name,
                "v5-rich.vault" | "v5-fleet.vault" | "v5-unstamped.vault"
            )
            || matches!(
                name.strip_prefix("v5-from-").unwrap_or(name),
                "v1-stamped.vault"
                    | "v1-icon.vault"
                    | "v1-meta.vault"
                    | "v2-basic.vault"
                    | "v2-meta.vault"
                    | "v2-trash-legacy.vault"
                    | "v2-field-icon.vault"
                    | "v3-basic.vault"
                    | "v4-basic.vault"
                    | "v4-empty.vault"
                    | "v4-epoch.vault"
                    | "v4-meta.vault"
                    | "v5-basic.vault"
                    | "v5-history.vault"
                    | "v5-meta.vault"
            )
    };
    let stamped = |name: &str| (post_removal(name) || name.starts_with("v5-")) && !unstamped(name);
    for name in &names {
        let bytes = std::fs::read(format!("{FIXTURE_DIR}/{name}")).unwrap();
        // The name's version is the file's prefix version, and every version this build
        // reads has at least one fixture here (asserted above for 1 and 2).
        let named_version: u16 = name
            .strip_prefix('v')
            .and_then(|r| r.split_once('-'))
            .and_then(|(v, _)| v.parse().ok())
            .unwrap_or_else(|| panic!("{name}: fixtures are named v<FORMAT_VERSION>-<name>.vault"));
        // The committed bytes are canonical: a structural parse -> to_bytes is byte-identical.
        let file = VaultFile::parse(&bytes).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(file.to_bytes(), bytes, "{name}: structural round trip");
        assert_eq!(
            file.header.format_version, named_version,
            "{name}: prefix version matches the name"
        );
        let locked = LockedVault::parse(&bytes).unwrap_or_else(|e| panic!("{name}: {e}"));
        check_kdf(&locked);
        let vault = locked
            .unlock(&pw())
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        // Field identity (FI-1): a v1 file's fields get the documented derived ids (the
        // full migration test is in `tests/field_id.rs`); every file's ids are unique.
        for item in vault.items_including_deleted() {
            let mut seen = std::collections::BTreeSet::new();
            for f in &item.fields {
                assert!(
                    seen.insert(f.id),
                    "{name}: duplicate field id in {}",
                    item.title
                );
            }
        }
        // Value ids (format 5): every field and history entry of a file at 5 carries one,
        // and nothing read from a file below 5 carries any (nor a lineage or an id marker).
        for item in vault.items_including_deleted() {
            let fields = item.fields.iter().map(|f| f.rev.is_some());
            let mut ids = fields.chain(item.history.iter().map(|h| h.rev.is_some()));
            assert!(
                ids.all(|held| held == (named_version >= 5)),
                "{name}: value ids of {}",
                item.title
            );
            let lineage = item.fields.iter().any(|f| !f.prior.is_empty());
            assert!(
                named_version >= 5 || (!lineage && item.removed_history_ids.is_empty()),
                "{name}: {} below 5",
                item.title
            );
        }
        // Every pre-2026-10-30 item carries a legacy `kind` entry, now an unknown key: it is
        // never dropped and never resurfaces as anything else. (`v1-stamped` and `v1-icon`
        // were written after the removal and have none.)
        let legacy = !post_removal(name);
        for item in vault.items_including_deleted().filter(|_| legacy) {
            let kinds: Vec<_> = item
                .extras
                .iter()
                .filter(|(k, _)| k == &t("kind"))
                .collect();
            assert_eq!(kinds.len(), 1, "{name}: item {} legacy kind", item.title);
            assert!(
                matches!(kinds[0].1, Value::Text(_)),
                "{name}: legacy kind is text"
            );
        }
        // Only the post-removal fixtures carry the stamp. A save by this build keeps a
        // committed stamp and gives a never-stamped header the stamp 1 by this device
        // (`Uuid::nil()`: nothing set one) so the manifest binds it (L-02, 2026-11-26).
        let committed = (file.header.slots_modified_at, file.header.slots_device_id);
        assert_eq!(
            committed.0.is_some(),
            stamped(name),
            "{name}: committed stamp"
        );
        // Every header has a digest, stamped or not: the SHA-256 of its bytes, canonical
        // in every fixture. (`Header::digest` returns it outright since 2026-12-23; until
        // then this row read "digest-bound iff stamped (v1/v2) or version 3 and up".)
        let header_len = u32::from_be_bytes(bytes[6..10].try_into().unwrap()) as usize;
        let stored = <sha2::Sha256 as sha2::Digest>::digest(&bytes[10..10 + header_len]);
        assert_eq!(file.header.digest()[..], stored[..], "{name}: digest");
        // The manifest entry shape, in the committed file and in what this build saves
        // from it (01 §4): a hash per record. `manifest_entries` reads with the crate's
        // decoder, which refuses an entry without one, and `ManifestEntry` cannot hold
        // one (until 2026-12-23 this row read "record hashes iff version 4").
        let key = common::manifest_key(&bytes);
        for saved in [bytes.clone(), vault.serialize()] {
            let entries = common::manifest_entries(&key, &saved);
            assert_eq!(
                entries.len(),
                file.items.len(),
                "{name}: an entry per record"
            );
        }
        // Item extras (encrypted) survive a save by this build. A save never changes the
        // prefix version (a v1 file stays v1; see `FORMAT_VERSION`).
        let again = vault.serialize();
        let again_header = VaultFile::parse(&again).unwrap().header;
        let expected = if committed.0.is_some() {
            committed
        } else {
            (Some(1), Some(Uuid::nil()))
        };
        assert_eq!(
            (again_header.slots_modified_at, again_header.slots_device_id),
            expected,
            "{name}: a plain save keeps a committed stamp or stamps a legacy header with 1"
        );
        assert_eq!(
            again_header.format_version, named_version,
            "{name}: a plain save keeps the format version"
        );
        let reopened = LockedVault::parse(&again)
            .unwrap_or_else(|e| panic!("{name}: re-parse: {e}"))
            .unlock(&pw())
            .unwrap_or_else(|e| panic!("{name}: re-unlock: {e}"));
        let before: Vec<_> = vault.items_including_deleted().collect();
        let after: Vec<_> = reopened.items_including_deleted().collect();
        assert_eq!(before.len(), after.len(), "{name}: item count after save");
        for (a, b) in before.iter().zip(&after) {
            assert_eq!(a.id, b.id);
            assert_eq!(
                a.extras, b.extras,
                "{name}: item {} extras after save",
                a.title
            );
            // Ids are stable across the save (explicit on disk now, derived before).
            assert_eq!(
                a.fields.iter().map(|f| f.id).collect::<Vec<_>>(),
                b.fields.iter().map(|f| f.id).collect::<Vec<_>>(),
                "{name}: field ids of {} after save",
                a.title
            );
        }
    }
}
