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
//! of its item record's unknown plaintext keys (01 §4, `format::PLAINTEXT_BINDING_VERSION`).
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
//! it has any, in fourth (01 §4, `format::RECORD_HASH_VERSION`). **Every `v3-*.vault` above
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
use vault_core::attachment::{CHUNK_SIZE, blob_file_name, new_ref, open, seal};
use vault_core::format::VaultFile;
use vault_core::{
    AttachmentTombstone, ExposeSecret, FORMAT_VERSION, Field, FieldKind, HistoryEntry, Item,
    ItemIcon, KdfParams, LockedVault, OpaqueSlot, SecretString, Slot, SlotKind, TamperKind,
    UnlockedVault, Uuid, VaultError,
};

/// Parse, edit the structure, re-encode (same as `common::rewrite`, kept local because this
/// file does not pull in the shared helpers).
fn rewrite(bytes: &[u8], edit: impl FnOnce(&mut VaultFile)) -> Vec<u8> {
    let mut file = VaultFile::parse(bytes).unwrap();
    edit(&mut file);
    file.to_bytes()
}

const PASSWORD: &str = "correct horse battery staple";
const BASIC: &[u8] = include_bytes!("fixtures/v1-basic.vault");
const EMPTY: &[u8] = include_bytes!("fixtures/v1-empty.vault");
const FORWARD: &[u8] = include_bytes!("fixtures/v1-forward.vault");
const STAMPED: &[u8] = include_bytes!("fixtures/v1-stamped.vault");
/// `v1-stamped.vault`: the item and the stamp.
const STAMPED_ITEM_ID: [u8; 16] = [0x07; 16];
const STAMPED_AT: u64 = T0 + 50;
const FIXTURE_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
const T0: u64 = 1_700_000_000_000;

/// What `v1-forward.vault` carries from "the future".
const FUTURE_SLOT_KIND: &str = "future-kind";
const FUTURE_ITEM_KIND: &str = "future-item-kind";
const FUTURE_FIELD_KIND: &str = "future-field-kind";
const FUTURE_SLOT_ID: [u8; 16] = [0x05; 16];
const FUTURE_ITEM_ID: [u8; 16] = [0x04; 16];

/// `v1-attach.vault`: the item and its two attachments.
const ATTACH_ITEM_ID: [u8; 16] = [0x06; 16];
const ATTACH_EMPTY_ID: [u8; 16] = [0x0A; 16];
const ATTACH_BIG_ID: [u8; 16] = [0x0B; 16];
const ATTACH_BIG_LEN: usize = 2 * CHUNK_SIZE + 7;
const ATTACH_DIR: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/v1-attach.vault.attachments"
);

/// `v1-icon.vault`: the three items, in insertion order.
const ICON_SYMBOL_ID: [u8; 16] = [0x08; 16];
const ICON_LOGO_ID: [u8; 16] = [0x09; 16];
const ICON_NONE_ID: [u8; 16] = [0x0C; 16];
const ICON_AT: u64 = T0 + 60;

/// `v1-meta.vault`: the two items, in insertion order.
const META_DATED_ID: [u8; 16] = [0x0D; 16];
const META_UNDATED_ID: [u8; 16] = [0x0E; 16];
const META_AT: u64 = T0 + 70;
/// The dated item's `created_at`: earlier than its stamp, as a real item's would be.
const META_CREATED_AT: u64 = T0 - 86_400_000;

/// `v2-basic.vault`: the two items and the field ids of the first one, in field order.
const V2_DUPES_ID: [u8; 16] = [0x0F; 16];
const V2_NOTE_ID: [u8; 16] = [0x10; 16];
const V2_USERNAME_1: [u8; 16] = [0x21; 16];
const V2_USERNAME_2: [u8; 16] = [0x22; 16];
const V2_UNNAMED: [u8; 16] = [0x23; 16];
const V2_PASSWORD: [u8; 16] = [0x24; 16];
/// Removed after insertion; only its `removed_fields` marker is in the file.
const V2_PIN: [u8; 16] = [0x25; 16];
const V2_NOTES: [u8; 16] = [0x26; 16];
const V2_AT: u64 = T0 + 80;

/// `v2-meta.vault`: one item with all four per-attribute stamps, one without any.
const V2M_STAMPED_ID: [u8; 16] = [0x11; 16];
const V2M_LEGACY_ID: [u8; 16] = [0x12; 16];
const V2M_AT: u64 = T0 + 90;

/// `v2-field-icon.vault`: one item; its three fields in field order: `"icon": "key"`,
/// no `icon` key, `"icon": null`.
const V2I_ITEM_ID: [u8; 16] = [0x14; 16];
const V2I_KEYED: [u8; 16] = [0x2A; 16];
const V2I_ABSENT: [u8; 16] = [0x2B; 16];
const V2I_NULL: [u8; 16] = [0x2C; 16];
const V2I_AT: u64 = T0 + 100;

/// `v3-basic.vault`: the two items and the login's field ids, in field order.
const V3_LOGIN_ID: [u8; 16] = [0x15; 16];
const V3_NOTE_ID: [u8; 16] = [0x16; 16];
const V3_USERNAME: [u8; 16] = [0x2D; 16];
const V3_PASSWORD: [u8; 16] = [0x2E; 16];
const V3_TOTP: [u8; 16] = [0x2F; 16];
const V3_NOTES: [u8; 16] = [0x30; 16];
const V3_AT: u64 = T0 + 120;
/// `v3-meta.vault`: the stamp `upgrade_format` gave the header.
const V3M_AT: u64 = T0 + 130;

/// `v4-basic.vault`: the two items and the login's field ids, in field order.
const V4_LOGIN_ID: [u8; 16] = [0x17; 16];
const V4_NOTE_ID: [u8; 16] = [0x18; 16];
const V4_USERNAME: [u8; 16] = [0x31; 16];
const V4_PASSWORD: [u8; 16] = [0x32; 16];
const V4_TOTP: [u8; 16] = [0x33; 16];
const V4_NOTES: [u8; 16] = [0x34; 16];
const V4_AT: u64 = T0 + 140;
/// `v4-meta.vault`: the item, its two field ids and its stamp.
const V4M_ITEM_ID: [u8; 16] = [0x19; 16];
const V4M_FUTURE: [u8; 16] = [0x35; 16];
const V4M_USERNAME: [u8; 16] = [0x36; 16];
const V4M_AT: u64 = T0 + 150;
/// `v4-epoch.vault`: the item, its field, its stamp, and the stamps of the two rotations.
const V4E_ITEM_ID: [u8; 16] = [0x1A; 16];
const V4E_FIELD: [u8; 16] = [0x37; 16];
const V4E_AT: u64 = T0 + 160;
const V4E_ROTATED_AT: [u64; 2] = [T0 + 170, T0 + 180];
const V4E_SALT: [u8; 32] = [0xE4; 32];
/// `v4-empty.vault` holds no stamp of its own; the first insert of its test is at this one.
const V4X_AT: u64 = T0 + 190;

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
const V5H_USERNAME: [u8; 16] = [0x3C; 16];
const V5H_PASSWORD: [u8; 16] = [0x3D; 16];
const V5H_PIN: [u8; 16] = [0x3E; 16];
const V5H_TRASHED_PIN: [u8; 16] = [0x3F; 16];
const V5H_NEW_PASSWORD: [u8; 16] = [0x42; 16];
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

/// Every `v4-*.vault` is written by `new_vault()` at version 4. Since `FORMAT_VERSION`
/// moved past 4 (2026-12-19) they are frozen like the older ones and each regenerator
/// calls this first, so it can never replace a v4 fixture with a file of the new version.
fn v4_regenerators_are_historical() {
    if FORMAT_VERSION != 4 {
        panic!(
            "historical: this regenerator built a v4 fixture; FORMAT_VERSION is now {FORMAT_VERSION} and the v4 fixtures are frozen (01 §9)"
        );
    }
}

/// `v3-basic.vault` is frozen (see the module docs): `new_vault()` creates a version 4
/// vault now, so its regenerator must never run again.
fn v3_regenerators_are_historical() {
    if FORMAT_VERSION != 3 {
        panic!(
            "historical: this regenerator built a v3 fixture; FORMAT_VERSION is now {FORMAT_VERSION} and the v3 fixtures are frozen (01 §9)"
        );
    }
}

/// Every `v2-*.vault` is frozen too (see the module docs): `new_vault()` creates a version
/// 3 vault now, so a v2 regenerator must never run again. Each one calls this first.
fn v2_regenerators_are_historical() {
    if FORMAT_VERSION != 2 {
        panic!(
            "historical: this regenerator built a v2 fixture; FORMAT_VERSION is now {FORMAT_VERSION} and the v2 fixtures are frozen (01 §9)"
        );
    }
}

/// Every `v1-*.vault` is frozen (see the module docs): `new_vault()` creates a version 2
/// vault now, so a v1 regenerator must never run again. Each one calls this first.
fn v1_regenerators_are_historical() {
    if FORMAT_VERSION != 1 {
        panic!(
            "historical: this regenerator built a v1 fixture; FORMAT_VERSION is now {FORMAT_VERSION} and the v1 fixtures are frozen (01 §9)"
        );
    }
}

fn icon_symbol() -> ItemIcon {
    ItemIcon {
        kind: "symbol".into(),
        value: "key.fill".into(),
        color: Some("#3B82F6".into()),
        extras: Vec::new(),
    }
}

fn icon_logo() -> ItemIcon {
    ItemIcon::new("logo", "github.com")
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

#[test]
#[ignore]
fn regenerate_fixtures() {
    v1_regenerators_are_historical();
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
    std::fs::create_dir_all(dir).unwrap();

    let mut vault = new_vault();

    let mut github = Item::new("GitHub", device(), T0);
    github.id = Uuid::from_bytes([0x01; 16]);
    github.extras.push(kind_extra("login"));
    github.tags = vec!["dev".into()];
    github.fields = vec![
        field("username", FieldKind::Text, "chris@example.com", T0),
        field(
            "password",
            FieldKind::Password,
            "hunter2-but-longer",
            T0 + 1,
        ),
        field("url", FieldKind::Url, "https://github.com", T0 + 2),
        field(
            "totp",
            FieldKind::Totp,
            "otpauth://totp/GitHub:chris?secret=JBSWY3DPEHPK3PXP&issuer=GitHub",
            T0 + 3,
        ),
    ];
    vault.insert(github, T0 + 3);

    let mut wifi = Item::new("Wifi", device(), T0 + 10);
    wifi.id = Uuid::from_bytes([0x02; 16]);
    wifi.extras.push(kind_extra("note"));
    wifi.fields = vec![field(
        "notes",
        FieldKind::Notes,
        "SSID: home-net\nPassphrase: lorem ipsum dolor",
        T0 + 10,
    )];
    vault.insert(wifi, T0 + 10);

    let mut visa = Item::new("Visa", device(), T0 + 20);
    visa.id = Uuid::from_bytes([0x03; 16]);
    visa.extras.push(kind_extra("card"));
    visa.fields = vec![
        field("number", FieldKind::Text, "4111111111111111", T0 + 20),
        field("expiry", FieldKind::MonthYear, "12/29", T0 + 21),
        field("cvv", FieldKind::Password, "123", T0 + 22),
    ];
    vault.insert(visa, T0 + 22);

    std::fs::write(format!("{dir}/v1-basic.vault"), vault.serialize()).unwrap();
    std::fs::write(format!("{dir}/v1-empty.vault"), new_vault().serialize()).unwrap();
}

/// Builds `v1-forward.vault` (see the module docs). Separate from [`regenerate_fixtures`] so
/// it can be regenerated without churning the other two files.
#[test]
#[ignore]
fn regenerate_forward_fixture() {
    v1_regenerators_are_historical();
    let mut vault = new_vault();
    vault.header_extras_mut().push(header_extra());

    let mut future = Item::new("Future thing", device(), T0 + 30);
    future.id = Uuid::from_bytes(FUTURE_ITEM_ID);
    future.extras.push(kind_extra(FUTURE_ITEM_KIND));
    future.tags = vec!["future".into()];
    let mut f = field("future", FieldKind::Other, "future-value", T0 + 30);
    f.kind_raw = Some(FUTURE_FIELD_KIND.to_owned());
    f.extras.push(field_extra());
    future.fields = vec![
        f,
        field("username", FieldKind::Text, "chris@example.com", T0 + 31),
    ];
    future.extras.push(item_extra());
    vault.insert(future, T0 + 31);

    // The remaining unknown-key sites are plaintext structure, so they are spliced in after
    // encryption. The opaque slot goes FIRST so the position test is meaningful.
    let mut file = VaultFile::parse(&vault.serialize()).unwrap();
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
    std::fs::write(format!("{FIXTURE_DIR}/v1-forward.vault"), file.to_bytes()).unwrap();
}

/// Builds `v1-stamped.vault` (see the module docs). Separate so the other fixtures' bytes
/// are not churned.
#[test]
#[ignore]
fn regenerate_stamped_fixture() {
    v1_regenerators_are_historical();
    let mut vault = new_vault();
    let mut item = Item::new("Stamped", device(), T0 + 45);
    item.id = Uuid::from_bytes(STAMPED_ITEM_ID);
    item.fields = vec![field(
        "password",
        FieldKind::Password,
        "still the same",
        T0 + 45,
    )];
    vault.insert(item, T0 + 45);
    // Same password, fresh KDF salt: the re-calibration path, which stamps the header.
    vault
        .change_password(&pw(), &pw(), KdfParams::for_tests(), STAMPED_AT)
        .unwrap();
    assert_eq!(vault.header().slots_modified_at, Some(STAMPED_AT));
    assert_eq!(vault.header().slots_device_id, Some(device()));
    std::fs::write(format!("{FIXTURE_DIR}/v1-stamped.vault"), vault.serialize()).unwrap();
}

#[test]
fn v1_stamped_opens_and_its_header_is_digest_bound() {
    let locked = LockedVault::parse(STAMPED).unwrap();
    check_kdf(&locked);
    let header = locked.header();
    assert_eq!(header.slots_modified_at, Some(STAMPED_AT));
    assert_eq!(header.slots_device_id, Some(device()));
    assert_eq!(header.slots_stamp(), STAMPED_AT);
    assert!(header.digest().is_some());
    let vault = locked.unlock(&pw()).unwrap();
    let item = vault.get(Uuid::from_bytes(STAMPED_ITEM_ID)).unwrap();
    assert_eq!(item.title, "Stamped");
    assert_eq!(
        item.field("password").unwrap().value.expose_secret(),
        "still the same"
    );
    assert_eq!(vault.items().count(), 1);

    // The stamp survives a save, and the digest is checked on the committed bytes.
    let again = vault.serialize();
    let reopened = LockedVault::parse(&again).unwrap();
    assert_eq!(reopened.header().slots_modified_at, Some(STAMPED_AT));
    assert_eq!(reopened.header().slots_device_id, Some(device()));
    assert!(reopened.unlock(&pw()).is_ok());
    let manifest = VaultError::Tampered(TamperKind::Manifest);
    let stripped = rewrite(STAMPED, |f| {
        f.header.slots_modified_at = None;
        f.header.slots_device_id = None;
    });
    assert_eq!(
        LockedVault::parse(&stripped)
            .unwrap()
            .unlock(&pw())
            .unwrap_err(),
        manifest
    );
    let raised = rewrite(STAMPED, |f| {
        f.header.slots_modified_at = Some(STAMPED_AT + 1)
    });
    assert_eq!(
        LockedVault::parse(&raised)
            .unwrap()
            .unlock(&pw())
            .unwrap_err(),
        manifest
    );
}

/// Builds `v1-attach.vault` and its two blobs (see the module docs). Separate from the other
/// regenerators so their bytes are not churned.
#[test]
#[ignore]
fn regenerate_attach_fixture() {
    v1_regenerators_are_historical();
    std::fs::create_dir_all(ATTACH_DIR).unwrap();
    let mut vault = new_vault();

    let mut item = Item::new("With attachments", device(), T0 + 40);
    item.id = Uuid::from_bytes(ATTACH_ITEM_ID);
    item.extras.push(kind_extra("note"));
    item.fields = vec![field("notes", FieldKind::Notes, "see attached", T0 + 40)];
    let id = vault.insert(item, T0 + 40);

    let mut empty = new_ref("empty.txt", 0, T0 + 41).unwrap();
    empty.id = Uuid::from_bytes(ATTACH_EMPTY_ID);
    let mut big = new_ref("three-chunks.bin", ATTACH_BIG_LEN as u64, T0 + 42).unwrap();
    big.id = Uuid::from_bytes(ATTACH_BIG_ID);

    for (r, plain) in [(empty, Vec::new()), (big, attach_pattern(ATTACH_BIG_LEN))] {
        let mut blob = Vec::new();
        let (r, _) = seal(vault.vault_id(), r, Cursor::new(plain), &mut blob).unwrap();
        std::fs::write(format!("{ATTACH_DIR}/{}", blob_file_name(r.id)), blob).unwrap();
        let added_at = r.added_at;
        vault.add_attachment_ref(id, r, added_at).unwrap();
    }
    std::fs::write(format!("{FIXTURE_DIR}/v1-attach.vault"), vault.serialize()).unwrap();
}

#[test]
fn v1_attach_refs_and_blobs_open() {
    let bytes = std::fs::read(format!("{FIXTURE_DIR}/v1-attach.vault")).unwrap();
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
        let blob = std::fs::read(format!("{ATTACH_DIR}/{}", blob_file_name(r.id))).unwrap();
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

/// Builds `v1-icon.vault` (see the module docs). Separate from the other regenerators so
/// their bytes are not churned.
#[test]
#[ignore]
fn regenerate_icon_fixture() {
    v1_regenerators_are_historical();
    let mut vault = new_vault();
    let specs: [([u8; 16], &str, Option<ItemIcon>); 3] = [
        (ICON_SYMBOL_ID, "Symbol icon", Some(icon_symbol())),
        (ICON_LOGO_ID, "Logo icon", Some(icon_logo())),
        (ICON_NONE_ID, "No icon", None),
    ];
    for (id, title, icon) in specs {
        let mut item = Item::new(title, device(), ICON_AT);
        item.id = Uuid::from_bytes(id);
        item.icon = icon;
        item.tags = vec!["login".into()];
        item.fields = vec![
            field("username", FieldKind::Text, "someone@example.com", ICON_AT),
            field("password", FieldKind::Password, "hunter2", ICON_AT),
        ];
        vault.insert(item, ICON_AT);
    }
    std::fs::write(format!("{FIXTURE_DIR}/v1-icon.vault"), vault.serialize()).unwrap();
}

#[test]
fn v1_icon_opens_with_all_three_shapes() {
    let bytes = std::fs::read(format!("{FIXTURE_DIR}/v1-icon.vault")).unwrap();
    let locked = LockedVault::parse(&bytes).unwrap();
    check_kdf(&locked);
    let vault = locked.unlock(&pw()).unwrap();
    assert_eq!(vault.items().count(), 3);
    let expected = [
        (ICON_SYMBOL_ID, "Symbol icon", Some(icon_symbol())),
        (ICON_LOGO_ID, "Logo icon", Some(icon_logo())),
        (ICON_NONE_ID, "No icon", None),
    ];
    for (id, title, icon) in expected {
        let item = vault.get(Uuid::from_bytes(id)).unwrap();
        assert_eq!(item.title, title);
        assert_eq!(item.icon, icon, "{title}");
        assert!(
            item.extras.is_empty(),
            "{title}: written after the kind removal"
        );
        assert_eq!(item.modified_at, ICON_AT);
        assert_fields(
            item,
            &[
                ("username", FieldKind::Text, "someone@example.com"),
                ("password", FieldKind::Password, "hunter2"),
            ],
        );
    }
    // A save by this build keeps every icon exactly.
    let again = LockedVault::parse(&vault.serialize())
        .unwrap()
        .unlock(&pw())
        .unwrap();
    for (id, _, icon) in [
        (ICON_SYMBOL_ID, "", Some(icon_symbol())),
        (ICON_LOGO_ID, "", Some(icon_logo())),
        (ICON_NONE_ID, "", None),
    ] {
        assert_eq!(again.get(Uuid::from_bytes(id)).unwrap().icon, icon);
    }
}

/// Builds `v1-meta.vault` (see the module docs). Separate from the other regenerators so
/// their bytes are not churned.
#[test]
#[ignore]
fn regenerate_meta_fixture() {
    v1_regenerators_are_historical();
    let mut vault = new_vault();

    let mut dated = Item::new("Dated with section", device(), META_AT);
    dated.id = Uuid::from_bytes(META_DATED_ID);
    dated.created_at = Some(META_CREATED_AT);
    dated.tags = vec!["login".into()];
    dated.fields = vec![
        field("Account", FieldKind::Section, "", META_AT),
        field("username", FieldKind::Text, "someone@example.com", META_AT),
        field("employee id", FieldKind::Text, "E-1234", META_AT),
    ];
    vault.insert(dated, META_AT);

    let mut undated = Item::new("Undated", device(), META_AT);
    undated.id = Uuid::from_bytes(META_UNDATED_ID);
    undated.created_at = None;
    undated.tags = vec!["note".into()];
    undated.fields = vec![field(
        "notes",
        FieldKind::Notes,
        "no created_at key",
        META_AT,
    )];
    vault.insert(undated, META_AT);

    std::fs::write(format!("{FIXTURE_DIR}/v1-meta.vault"), vault.serialize()).unwrap();
}

#[test]
fn v1_meta_opens_with_created_at_and_section_heading() {
    let bytes = std::fs::read(format!("{FIXTURE_DIR}/v1-meta.vault")).unwrap();
    let locked = LockedVault::parse(&bytes).unwrap();
    check_kdf(&locked);
    let vault = locked.unlock(&pw()).unwrap();
    assert_eq!(vault.items().count(), 2);

    let dated = vault.get(Uuid::from_bytes(META_DATED_ID)).unwrap();
    assert_eq!(dated.title, "Dated with section");
    assert_eq!(dated.created_at, Some(META_CREATED_AT));
    assert_eq!(dated.modified_at, META_AT);
    assert!(dated.extras.is_empty(), "written after the kind removal");
    assert_fields(
        dated,
        &[
            ("Account", FieldKind::Section, ""),
            ("username", FieldKind::Text, "someone@example.com"),
            ("employee id", FieldKind::Text, "E-1234"),
        ],
    );
    let heading = &dated.fields[0];
    assert_eq!(heading.kind, FieldKind::Section, "heading comes first");
    assert_eq!(heading.kind_raw, None, "a known kind carries no raw string");
    assert_eq!(heading.kind_str(), "section");
    assert!(!heading.kind.is_sensitive());

    let undated = vault.get(Uuid::from_bytes(META_UNDATED_ID)).unwrap();
    assert_eq!(undated.title, "Undated");
    assert_eq!(undated.created_at, None, "no key on disk reads as None");
    assert_eq!(undated.modified_at, META_AT);
    assert_fields(undated, &[("notes", FieldKind::Notes, "no created_at key")]);

    // A save by this build keeps both exactly: the dated stamp and the absent key.
    let again = LockedVault::parse(&vault.serialize())
        .unwrap()
        .unlock(&pw())
        .unwrap();
    assert_eq!(
        again
            .get(Uuid::from_bytes(META_DATED_ID))
            .unwrap()
            .created_at,
        Some(META_CREATED_AT)
    );
    assert_eq!(
        again
            .get(Uuid::from_bytes(META_UNDATED_ID))
            .unwrap()
            .created_at,
        None
    );
    assert_eq!(
        again.get(Uuid::from_bytes(META_DATED_ID)).unwrap().fields[0].kind,
        FieldKind::Section
    );
}

/// Builds `v2-basic.vault` (see the module docs). The first version 2 fixture (historical
/// since version 3).
#[test]
#[ignore]
fn regenerate_v2_basic_fixture() {
    v2_regenerators_are_historical();
    let mut vault = new_vault();
    assert_eq!(vault.header().format_version, 2);

    let with_id = |id: [u8; 16], name: &str, kind: FieldKind, value: &str| -> Field {
        let mut f = field(name, kind, value, V2_AT);
        f.id = Uuid::from_bytes(id);
        f
    };
    let mut dupes = Item::new("Duplicate names", device(), V2_AT);
    dupes.id = Uuid::from_bytes(V2_DUPES_ID);
    dupes.tags = vec!["login".into()];
    dupes.fields = vec![
        with_id(
            V2_USERNAME_1,
            "username",
            FieldKind::Text,
            "first@example.com",
        ),
        with_id(
            V2_USERNAME_2,
            "username",
            FieldKind::Text,
            "second@example.com",
        ),
        with_id(V2_UNNAMED, "", FieldKind::Text, "unnamed value"),
        with_id(V2_PASSWORD, "password", FieldKind::Password, "hunter2"),
        with_id(V2_PIN, "pin", FieldKind::Text, "0000"),
    ];
    let id = vault.insert(dupes, V2_AT);
    // A password change records the field id in history; a removal leaves a marker.
    vault
        .set_field(
            id,
            Uuid::from_bytes(V2_PASSWORD),
            secret("hunter3"),
            V2_AT + 1,
        )
        .unwrap();
    vault
        .remove_field(id, Uuid::from_bytes(V2_PIN), V2_AT + 2)
        .unwrap();

    let mut note = Item::new("Plain note", device(), V2_AT);
    note.id = Uuid::from_bytes(V2_NOTE_ID);
    note.tags = vec!["note".into()];
    note.fields = vec![with_id(
        V2_NOTES,
        "notes",
        FieldKind::Notes,
        "nothing special",
    )];
    vault.insert(note, V2_AT);

    std::fs::write(format!("{FIXTURE_DIR}/v2-basic.vault"), vault.serialize()).unwrap();
}

#[test]
fn v2_basic_opens_with_ids_duplicates_empty_name_marker_and_history_id() {
    let bytes = std::fs::read(format!("{FIXTURE_DIR}/v2-basic.vault")).unwrap();
    assert_eq!(&bytes[4..6], &[0, 2], "prefix version 2");
    let locked = LockedVault::parse(&bytes).unwrap();
    check_kdf(&locked);
    assert_eq!(locked.header().format_version, 2);
    let vault = locked.unlock(&pw()).unwrap();
    assert_eq!(vault.items().count(), 2);

    let dupes = vault.get(Uuid::from_bytes(V2_DUPES_ID)).unwrap();
    assert_eq!(dupes.title, "Duplicate names");
    assert!(dupes.extras.is_empty());
    let ids: Vec<Uuid> = dupes.fields.iter().map(|f| f.id).collect();
    assert_eq!(
        ids,
        [V2_USERNAME_1, V2_USERNAME_2, V2_UNNAMED, V2_PASSWORD].map(Uuid::from_bytes),
        "explicit ids in field order; the pin is gone"
    );
    let names: Vec<&str> = dupes.fields.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(names, ["username", "username", "", "password"]);
    assert_eq!(
        dupes.field("username").unwrap().id,
        Uuid::from_bytes(V2_USERNAME_1),
        "name lookup: first match"
    );
    assert_eq!(
        dupes
            .field_by_id(Uuid::from_bytes(V2_USERNAME_2))
            .unwrap()
            .value
            .expose_secret(),
        "second@example.com"
    );
    assert!(dupes.field("").is_none(), "an empty name never matches");
    assert_eq!(
        dupes
            .field_by_id(Uuid::from_bytes(V2_UNNAMED))
            .unwrap()
            .value
            .expose_secret(),
        "unnamed value"
    );
    let password = dupes.field_by_id(Uuid::from_bytes(V2_PASSWORD)).unwrap();
    assert_eq!(password.value.expose_secret(), "hunter3");
    assert_eq!(password.modified_at, V2_AT + 1);
    assert_eq!(dupes.history.len(), 1);
    assert_eq!(dupes.history[0].value.expose_secret(), "hunter2");
    assert_eq!(dupes.history[0].replaced_at, V2_AT + 1);
    assert_eq!(
        dupes.history[0].field_id,
        Some(Uuid::from_bytes(V2_PASSWORD)),
        "history carries the field id"
    );
    assert_eq!(
        dupes.removed_fields,
        vec![vault_core::FieldTombstone {
            id: Uuid::from_bytes(V2_PIN),
            removed_at: V2_AT + 2,
        }]
    );
    assert_eq!(dupes.modified_at, V2_AT + 2);

    let note = vault.get(Uuid::from_bytes(V2_NOTE_ID)).unwrap();
    assert_eq!(note.fields.len(), 1);
    assert_eq!(note.fields[0].id, Uuid::from_bytes(V2_NOTES));
    assert_eq!(note.fields[0].value.expose_secret(), "nothing special");
    assert!(note.removed_fields.is_empty());

    // A save by this build keeps everything exactly, at version 2.
    let again = vault.serialize();
    assert_eq!(&again[4..6], &[0, 2]);
    let reopened = LockedVault::parse(&again).unwrap().unlock(&pw()).unwrap();
    let d2 = reopened.get(Uuid::from_bytes(V2_DUPES_ID)).unwrap();
    assert_eq!(d2.fields.iter().map(|f| f.id).collect::<Vec<_>>(), ids);
    assert_eq!(d2.history[0].field_id, Some(Uuid::from_bytes(V2_PASSWORD)));
    assert_eq!(d2.removed_fields, dupes.removed_fields);
}

/// Builds `v2-meta.vault` (01 §4 per-attribute stamps, 2026-10-31): item 0x11 has its
/// title, favorite, tags and icon each edited at a distinct later stamp; item 0x12 was
/// inserted and then had its four stamps cleared through `update` (the shape of an item
/// written before the keys existed).
#[test]
#[ignore]
fn regenerate_v2_meta_fixture() {
    v2_regenerators_are_historical();
    let mut vault = new_vault();
    let mut stamped = Item::new("Stamped attributes", device(), V2M_AT);
    stamped.id = Uuid::from_bytes(V2M_STAMPED_ID);
    stamped.tags = vec!["login".into()];
    stamped.fields = vec![field(
        "username",
        FieldKind::Text,
        "someone@example.com",
        V2M_AT,
    )];
    let id = vault.insert(stamped, V2M_AT);
    vault
        .update(id, V2M_AT + 1, |i| i.title = "Renamed".into())
        .unwrap();
    vault.update(id, V2M_AT + 2, |i| i.favorite = true).unwrap();
    vault
        .update(id, V2M_AT + 3, |i| i.tags.push("work".into()))
        .unwrap();
    vault
        .update(id, V2M_AT + 4, |i| i.icon = Some(icon_logo()))
        .unwrap();

    let mut legacy = Item::new("No attribute stamps", device(), V2M_AT);
    legacy.id = Uuid::from_bytes(V2M_LEGACY_ID);
    legacy.tags = vec!["note".into()];
    legacy.fields = vec![field("notes", FieldKind::Notes, "pre-stamp shape", V2M_AT)];
    let id = vault.insert(legacy, V2M_AT);
    vault
        .update(id, V2M_AT, |i| {
            i.title_modified_at = None;
            i.favorite_modified_at = None;
            i.tags_modified_at = None;
            i.icon_modified_at = None;
        })
        .unwrap();
    std::fs::write(format!("{FIXTURE_DIR}/v2-meta.vault"), vault.serialize()).unwrap();
}

#[test]
fn v2_meta_opens_with_and_without_attribute_stamps() {
    let bytes = std::fs::read(format!("{FIXTURE_DIR}/v2-meta.vault")).unwrap();
    assert_eq!(&bytes[4..6], &[0, 2]);
    let locked = LockedVault::parse(&bytes).unwrap();
    check_kdf(&locked);
    let vault = locked.unlock(&pw()).unwrap();
    assert_eq!(vault.items().count(), 2);

    let s = vault.get(Uuid::from_bytes(V2M_STAMPED_ID)).unwrap();
    assert_eq!(s.title, "Renamed");
    assert!(s.favorite);
    assert_eq!(s.tags, ["login", "work"]);
    assert_eq!(s.icon, Some(icon_logo()));
    assert_eq!(s.title_modified_at, Some(V2M_AT + 1));
    assert_eq!(s.favorite_modified_at, Some(V2M_AT + 2));
    assert_eq!(s.tags_modified_at, Some(V2M_AT + 3));
    assert_eq!(s.icon_modified_at, Some(V2M_AT + 4));
    assert_eq!(s.modified_at, V2M_AT + 4);
    assert_eq!(
        s.fields[0].modified_at, V2M_AT,
        "fields untouched by attribute edits"
    );

    let l = vault.get(Uuid::from_bytes(V2M_LEGACY_ID)).unwrap();
    assert_eq!(l.title, "No attribute stamps");
    assert_eq!(
        (
            l.title_modified_at,
            l.favorite_modified_at,
            l.tags_modified_at,
            l.icon_modified_at
        ),
        (None, None, None, None),
        "no keys on disk read as None"
    );
    assert_eq!(
        l.title_stamp(),
        l.modified_at,
        "effective stamp = item stamp"
    );
    assert_eq!(
        l.modified_at,
        V2M_AT + 1,
        "the clearing update restamped it"
    );

    // A save keeps both shapes exactly.
    let again = LockedVault::parse(&vault.serialize())
        .unwrap()
        .unlock(&pw())
        .unwrap();
    let s2 = again.get(Uuid::from_bytes(V2M_STAMPED_ID)).unwrap();
    assert_eq!(s2.icon_modified_at, Some(V2M_AT + 4));
    assert_eq!(s2.title_modified_at, Some(V2M_AT + 1));
    let l2 = again.get(Uuid::from_bytes(V2M_LEGACY_ID)).unwrap();
    assert_eq!(l2.title_modified_at, None);
    assert_eq!(l2.tags_modified_at, None);
}

/// Builds `v2-field-icon.vault` (01 §4 `Field.icon`, 2026-11-07): one item whose three
/// fields show every on-disk shape of the key: `"icon": "key"`, absent, and `"icon": null`.
/// The null goes through `Field.extras`: the writer reserves `icon` only when the field has
/// a non-empty one (`format::field_to_value`), so an `icon` extra is emitted verbatim.
#[test]
#[ignore]
fn regenerate_v2_field_icon_fixture() {
    v2_regenerators_are_historical();
    let mut vault = new_vault();
    let mut item = Item::new("Field icons", device(), V2I_AT);
    item.id = Uuid::from_bytes(V2I_ITEM_ID);
    item.tags = vec!["login".into()];
    let mut keyed = field("username", FieldKind::Text, "someone@example.com", V2I_AT);
    keyed.id = Uuid::from_bytes(V2I_KEYED);
    keyed.icon = Some("key".into());
    let mut absent = field("password", FieldKind::Password, "hunter2", V2I_AT);
    absent.id = Uuid::from_bytes(V2I_ABSENT);
    let mut null = field("notes", FieldKind::Notes, "icon written as null", V2I_AT);
    null.id = Uuid::from_bytes(V2I_NULL);
    null.extras = vec![(t("icon"), Value::Null)];
    item.fields = vec![keyed, absent, null];
    vault.insert(item, V2I_AT);
    std::fs::write(
        format!("{FIXTURE_DIR}/v2-field-icon.vault"),
        vault.serialize(),
    )
    .unwrap();
}

#[test]
fn v2_field_icon_opens_with_all_three_shapes() {
    let bytes = std::fs::read(format!("{FIXTURE_DIR}/v2-field-icon.vault")).unwrap();
    assert_eq!(&bytes[4..6], &[0, 2]);
    let locked = LockedVault::parse(&bytes).unwrap();
    check_kdf(&locked);
    let vault = locked.unlock(&pw()).unwrap();
    assert_eq!(vault.items().count(), 1);
    let item = vault.get(Uuid::from_bytes(V2I_ITEM_ID)).unwrap();
    assert_eq!(item.title, "Field icons");
    assert_eq!(item.modified_at, V2I_AT);
    assert_eq!(item.fields.len(), 3);

    let keyed = item.field_by_id(Uuid::from_bytes(V2I_KEYED)).unwrap();
    assert_eq!(keyed.name, "username");
    assert_eq!(keyed.icon.as_deref(), Some("key"), "\"icon\": \"key\"");
    assert_eq!(keyed.icon_name(), Some("key"));

    let absent = item.field_by_id(Uuid::from_bytes(V2I_ABSENT)).unwrap();
    assert_eq!(absent.name, "password");
    assert_eq!(absent.icon, None, "no icon key reads as none");

    let null = item.field_by_id(Uuid::from_bytes(V2I_NULL)).unwrap();
    assert_eq!(null.name, "notes");
    assert_eq!(null.icon, None, "\"icon\": null reads as none");

    for f in &item.fields {
        assert!(
            f.extras.is_empty(),
            "{}: the icon key never lands in extras",
            f.name
        );
        assert_eq!(
            f.modified_at, V2I_AT,
            "{}: reading restamps nothing",
            f.name
        );
    }

    // A save keeps the "key" icon; the null is folded into "absent" (reads back None).
    let again = LockedVault::parse(&vault.serialize())
        .unwrap()
        .unlock(&pw())
        .unwrap();
    let item2 = again.get(Uuid::from_bytes(V2I_ITEM_ID)).unwrap();
    assert_eq!(
        item2
            .field_by_id(Uuid::from_bytes(V2I_KEYED))
            .unwrap()
            .icon
            .as_deref(),
        Some("key")
    );
    assert_eq!(
        item2.field_by_id(Uuid::from_bytes(V2I_NULL)).unwrap().icon,
        None
    );
    assert!(item2.fields.iter().all(|f| f.extras.is_empty()));
}

/// Builds `v3-basic.vault` (see the module docs). The first version 3 fixture.
#[test]
#[ignore]
fn regenerate_v3_basic_fixture() {
    v3_regenerators_are_historical();
    let mut vault = new_vault();
    assert_eq!(vault.header().format_version, 3);
    let with_id = |id: [u8; 16], name: &str, kind: FieldKind, value: &str| -> Field {
        let mut f = field(name, kind, value, V3_AT);
        f.id = Uuid::from_bytes(id);
        f
    };
    let mut login = Item::new("Login with TOTP", device(), V3_AT);
    login.id = Uuid::from_bytes(V3_LOGIN_ID);
    login.tags = vec!["login".into()];
    login.fields = vec![
        with_id(
            V3_USERNAME,
            "username",
            FieldKind::Text,
            "chris@example.com",
        ),
        with_id(V3_PASSWORD, "password", FieldKind::Password, "hunter2"),
        with_id(
            V3_TOTP,
            "totp",
            FieldKind::Totp,
            "otpauth://totp/Example:chris?secret=JBSWY3DPEHPK3PXP&issuer=Example",
        ),
    ];
    vault.insert(login, V3_AT);
    let mut note = Item::new("Plain note", device(), V3_AT);
    note.id = Uuid::from_bytes(V3_NOTE_ID);
    note.tags = vec!["note".into()];
    note.fields = vec![with_id(
        V3_NOTES,
        "notes",
        FieldKind::Notes,
        "nothing special",
    )];
    vault.insert(note, V3_AT);
    std::fs::write(format!("{FIXTURE_DIR}/v3-basic.vault"), vault.serialize()).unwrap();
}

#[test]
fn v3_basic_opens_and_a_save_keeps_everything_at_version_3() {
    let bytes = std::fs::read(format!("{FIXTURE_DIR}/v3-basic.vault")).unwrap();
    assert_eq!(&bytes[4..6], &[0, 3], "prefix version 3");
    let locked = LockedVault::parse(&bytes).unwrap();
    check_kdf(&locked);
    let header = locked.header();
    assert_eq!(header.format_version, 3);
    assert_eq!(header.created_at, 1_700_000_000);
    assert_eq!(header.slots_modified_at, Some(1_700_000_000_000));
    assert_eq!(header.slots_device_id, Some(device()));
    assert!(header.extras.is_empty());
    assert!(
        header.digest().is_some(),
        "version 3 is always digest-bound"
    );
    let file = VaultFile::parse(&bytes).unwrap();
    assert_eq!(file.items.len(), 2);
    assert!(file.items.iter().all(|r| r.extras.is_empty()));
    assert!(file.manifest.extras.is_empty());

    let vault = locked.unlock(&pw()).unwrap();
    assert_eq!(vault.items().count(), 2);
    let login = vault.get(Uuid::from_bytes(V3_LOGIN_ID)).unwrap();
    assert_eq!(login.title, "Login with TOTP");
    assert_eq!(login.modified_at, V3_AT);
    assert!(login.extras.is_empty());
    assert_eq!(
        login.fields.iter().map(|f| f.id).collect::<Vec<_>>(),
        [V3_USERNAME, V3_PASSWORD, V3_TOTP].map(Uuid::from_bytes)
    );
    assert_fields(
        login,
        &[
            ("username", FieldKind::Text, "chris@example.com"),
            ("password", FieldKind::Password, "hunter2"),
            (
                "totp",
                FieldKind::Totp,
                "otpauth://totp/Example:chris?secret=JBSWY3DPEHPK3PXP&issuer=Example",
            ),
        ],
    );
    let note = vault.get(Uuid::from_bytes(V3_NOTE_ID)).unwrap();
    assert_eq!(note.fields.len(), 1);
    assert_eq!(note.fields[0].id, Uuid::from_bytes(V3_NOTES));
    assert_eq!(note.fields[0].value.expose_secret(), "nothing special");

    // A save by this build keeps everything exactly, at version 3.
    let again = vault.serialize();
    assert_eq!(&again[4..6], &[0, 3]);
    let reopened = LockedVault::parse(&again).unwrap().unlock(&pw()).unwrap();
    assert_eq!(reopened.header(), vault.header());
    let l2 = reopened.get(Uuid::from_bytes(V3_LOGIN_ID)).unwrap();
    assert_eq!(
        l2.fields.iter().map(|f| f.id).collect::<Vec<_>>(),
        login.fields.iter().map(|f| f.id).collect::<Vec<_>>()
    );
    assert_eq!(
        l2.field("totp").unwrap().value.expose_secret(),
        login.field("totp").unwrap().value.expose_secret()
    );
}

/// `v3-meta.vault` is frozen (see the module docs): it was built by upgrading
/// `v1-forward.vault` when `upgrade_format` still carried every unknown key into the
/// version 3 binding. Since 2026-11-27 the upgrade drops every plaintext unknown key of
/// the old file, so the regenerator below can no longer produce the fixture and must
/// never run again.
fn v3_meta_regenerator_is_historical() {
    panic!(
        "historical: v3-meta.vault was built before upgrade_format dropped the plaintext unknown keys of a pre-3 file (2026-11-27); the fixture is frozen (01 §9)"
    );
}

/// Built `v3-meta.vault` (see the module docs): `v1-forward.vault` upgraded in place, when
/// `upgrade_format` kept every unknown key the reader preserved (header, kdf, password
/// slot, item record, item payload, field, manifest record) and dropped only the opaque
/// slot; the save then bound all of them under version 3. Historical.
#[test]
#[ignore]
fn regenerate_v3_meta_fixture() {
    v3_meta_regenerator_is_historical();
    let mut vault = LockedVault::parse(FORWARD).unwrap().unlock(&pw()).unwrap();
    vault.set_device_id(device());
    vault.upgrade_format(&pw(), V3M_AT).unwrap();
    assert_eq!(vault.header().format_version, 3);
    assert_eq!(vault.header().slots_modified_at, Some(V3M_AT));
    std::fs::write(format!("{FIXTURE_DIR}/v3-meta.vault"), vault.serialize()).unwrap();
}

/// The seven unknown-key sites of `v3-meta.vault` (everything `v1-forward` had but the
/// opaque slot), as the parser hands them back.
fn assert_v3_meta_plaintext(file: &VaultFile) {
    let header = &file.header;
    assert_eq!(header.format_version, 3);
    assert_eq!(header.extras, vec![header_extra()], "header");
    assert_eq!(header.kdf_extras, vec![kdf_extra()], "kdf");
    assert_eq!(
        header.slots.len(),
        1,
        "the opaque slot was dropped by the upgrade"
    );
    assert!(header.slots[0].is_key_of(SlotKind::Password));
    assert_eq!(
        header.slots[0].as_key().unwrap().extras,
        vec![key_slot_extra()],
        "known slot"
    );
    assert_eq!(header.slots_modified_at, Some(V3M_AT));
    assert_eq!(header.slots_device_id, Some(device()));
    assert_forward_records(file);
}

#[test]
fn v3_meta_opens_with_every_unknown_key_intact_and_bound() {
    let bytes = std::fs::read(format!("{FIXTURE_DIR}/v3-meta.vault")).unwrap();
    assert_eq!(&bytes[4..6], &[0, 3]);
    let file = VaultFile::parse(&bytes).unwrap();
    assert_v3_meta_plaintext(&file);
    let locked = LockedVault::parse(&bytes).unwrap();
    check_kdf(&locked);
    let vault = locked.unlock(&pw()).unwrap();
    let item = future_item(&vault);
    assert_eq!(item.modified_at, T0 + 31);

    // A save keeps all seven sites and the version; the reopened file is identical in
    // every plaintext respect but the nonces and ciphertexts.
    let again = vault.serialize();
    assert_eq!(&again[4..6], &[0, 3]);
    let file2 = VaultFile::parse(&again).unwrap();
    assert_v3_meta_plaintext(&file2);
    assert_eq!(
        file2.header, file.header,
        "header bytes unchanged by a save"
    );
    let reopened = LockedVault::parse(&again).unwrap().unlock(&pw()).unwrap();
    let b = future_item(&reopened);
    assert_eq!(item.extras, b.extras);
    assert_eq!(item.fields[0].extras, b.fields[0].extras);
    assert_eq!(reopened.header(), vault.header());
}

/// Builds `v4-basic.vault` (see the module docs). The first version 4 fixture.
#[test]
#[ignore]
fn regenerate_v4_basic_fixture() {
    v4_regenerators_are_historical();
    let mut vault = new_vault();
    assert_eq!(vault.header().format_version, 4);
    let with_id = |id: [u8; 16], name: &str, kind: FieldKind, value: &str| -> Field {
        let mut f = field(name, kind, value, V4_AT);
        f.id = Uuid::from_bytes(id);
        f
    };
    let mut login = Item::new("Login with TOTP", device(), V4_AT);
    login.id = Uuid::from_bytes(V4_LOGIN_ID);
    login.tags = vec!["login".into()];
    login.fields = vec![
        with_id(
            V4_USERNAME,
            "username",
            FieldKind::Text,
            "chris@example.com",
        ),
        with_id(V4_PASSWORD, "password", FieldKind::Password, "hunter2"),
        with_id(
            V4_TOTP,
            "totp",
            FieldKind::Totp,
            "otpauth://totp/Example:chris?secret=JBSWY3DPEHPK3PXP&issuer=Example",
        ),
    ];
    vault.insert(login, V4_AT);
    let mut note = Item::new("Plain note", device(), V4_AT);
    note.id = Uuid::from_bytes(V4_NOTE_ID);
    note.tags = vec!["note".into()];
    note.fields = vec![with_id(
        V4_NOTES,
        "notes",
        FieldKind::Notes,
        "nothing special",
    )];
    vault.insert(note, V4_AT);
    std::fs::write(format!("{FIXTURE_DIR}/v4-basic.vault"), vault.serialize()).unwrap();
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
        assert_eq!(entry.record_hash, Some(expected), "record_hash");
        assert_eq!(entry.extras_digest.is_some(), !record.extras.is_empty());
    }
    entries.iter().filter(|e| e.extras_digest.is_some()).count()
}

#[test]
fn v4_basic_opens_and_a_save_keeps_everything_at_version_4() {
    let bytes = std::fs::read(format!("{FIXTURE_DIR}/v4-basic.vault")).unwrap();
    assert_eq!(&bytes[4..6], &[0, 4], "prefix version 4");
    let locked = LockedVault::parse(&bytes).unwrap();
    check_kdf(&locked);
    let header = locked.header();
    assert_eq!(header.format_version, 4);
    assert_eq!(header.created_at, 1_700_000_000);
    assert_eq!(header.slots_modified_at, Some(1_700_000_000_000));
    assert_eq!(header.slots_device_id, Some(device()));
    assert!(header.extras.is_empty());
    assert!(header.digest().is_some(), "digest-bound like version 3");
    let file = VaultFile::parse(&bytes).unwrap();
    assert_eq!(file.items.len(), 2);
    assert!(file.items.iter().all(|r| r.extras.is_empty()));
    assert!(file.manifest.extras.is_empty());
    assert_eq!(assert_v4_manifest_entries(&bytes), 0, "three elements each");

    let vault = locked.unlock(&pw()).unwrap();
    assert_eq!(vault.items().count(), 2);
    let login = vault.get(Uuid::from_bytes(V4_LOGIN_ID)).unwrap();
    assert_eq!(login.title, "Login with TOTP");
    assert_eq!(login.modified_at, V4_AT);
    assert!(login.extras.is_empty());
    assert_eq!(
        login.fields.iter().map(|f| f.id).collect::<Vec<_>>(),
        [V4_USERNAME, V4_PASSWORD, V4_TOTP].map(Uuid::from_bytes)
    );
    assert_fields(
        login,
        &[
            ("username", FieldKind::Text, "chris@example.com"),
            ("password", FieldKind::Password, "hunter2"),
            (
                "totp",
                FieldKind::Totp,
                "otpauth://totp/Example:chris?secret=JBSWY3DPEHPK3PXP&issuer=Example",
            ),
        ],
    );
    let note = vault.get(Uuid::from_bytes(V4_NOTE_ID)).unwrap();
    assert_eq!(note.fields.len(), 1);
    assert_eq!(note.fields[0].id, Uuid::from_bytes(V4_NOTES));
    assert_eq!(note.fields[0].value.expose_secret(), "nothing special");

    // A save by this build keeps everything exactly, at version 4, and hashes the records
    // it wrote (fresh nonces, so other hashes than the committed file's).
    let again = vault.serialize();
    assert_eq!(&again[4..6], &[0, 4]);
    assert_eq!(assert_v4_manifest_entries(&again), 0);
    let reopened = LockedVault::parse(&again).unwrap().unlock(&pw()).unwrap();
    assert_eq!(reopened.header(), vault.header());
    let l2 = reopened.get(Uuid::from_bytes(V4_LOGIN_ID)).unwrap();
    assert_eq!(
        l2.fields.iter().map(|f| f.id).collect::<Vec<_>>(),
        login.fields.iter().map(|f| f.id).collect::<Vec<_>>()
    );
    assert_eq!(
        l2.field("totp").unwrap().value.expose_secret(),
        login.field("totp").unwrap().value.expose_secret()
    );
}

/// Builds `v4-meta.vault` (see the module docs): the item through the API, then the
/// plaintext unknown keys and the opaque slot by a writer that holds the vault key.
#[test]
#[ignore]
fn regenerate_v4_meta_fixture() {
    v4_regenerators_are_historical();
    let mut vault = new_vault();
    assert_eq!(vault.header().format_version, 4);
    vault.header_extras_mut().push(header_extra());

    let mut future = Item::new("Future thing", device(), V4M_AT);
    future.id = Uuid::from_bytes(V4M_ITEM_ID);
    future.tags = vec!["future".into()];
    let mut f = field("future", FieldKind::Other, "future-value", V4M_AT);
    f.id = Uuid::from_bytes(V4M_FUTURE);
    f.kind_raw = Some(FUTURE_FIELD_KIND.to_owned());
    f.extras.push(field_extra());
    let mut username = field("username", FieldKind::Text, "chris@example.com", V4M_AT);
    username.id = Uuid::from_bytes(V4M_USERNAME);
    future.fields = vec![f, username];
    future.extras.push(item_extra());
    vault.insert(future, V4M_AT);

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
    std::fs::write(format!("{FIXTURE_DIR}/v4-meta.vault"), bytes).unwrap();
}

/// The six plaintext unknown-key sites of `v4-meta.vault` (the other two are inside the
/// encrypted item), as the parser hands them back.
fn assert_v4_meta_plaintext(file: &VaultFile) {
    assert_meta_plaintext(file, 4);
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

#[test]
fn v4_meta_opens_with_every_unknown_key_intact_and_bound() {
    let bytes = std::fs::read(format!("{FIXTURE_DIR}/v4-meta.vault")).unwrap();
    assert_eq!(&bytes[4..6], &[0, 4]);
    let file = VaultFile::parse(&bytes).unwrap();
    assert_v4_meta_plaintext(&file);
    assert_eq!(assert_v4_manifest_entries(&bytes), 1, "four elements");
    let locked = LockedVault::parse(&bytes).unwrap();
    check_kdf(&locked);
    let vault = locked.unlock(&pw()).unwrap();
    let check_item = |vault: &UnlockedVault| {
        let items: Vec<_> = vault.items_including_deleted().collect();
        assert_eq!(items.len(), 1);
        let item = items[0];
        assert_eq!(item.id, Uuid::from_bytes(V4M_ITEM_ID));
        assert_eq!(item.modified_at, V4M_AT);
        assert_eq!(item.extras, vec![item_extra()], "no legacy kind");
        assert_eq!(
            item.fields.iter().map(|f| f.id).collect::<Vec<_>>(),
            [V4M_FUTURE, V4M_USERNAME].map(Uuid::from_bytes)
        );
        let f = item.field("future").unwrap();
        assert_eq!(f.kind, FieldKind::Other);
        assert_eq!(f.kind_raw.as_deref(), Some(FUTURE_FIELD_KIND));
        assert_eq!(f.value.expose_secret(), "future-value");
        assert_eq!(f.extras, vec![field_extra()]);
        assert_eq!(item.field("username").unwrap().kind, FieldKind::Text);
    };
    check_item(&vault);

    // A save keeps all eight sites, the opaque slot and the version; the reopened file is
    // identical in every plaintext respect but the nonces and ciphertexts.
    let again = vault.serialize();
    assert_eq!(&again[4..6], &[0, 4]);
    let file2 = VaultFile::parse(&again).unwrap();
    assert_v4_meta_plaintext(&file2);
    assert_eq!(file2.header, file.header, "header unchanged by a save");
    assert_eq!(assert_v4_manifest_entries(&again), 1);
    let reopened = LockedVault::parse(&again).unwrap().unlock(&pw()).unwrap();
    check_item(&reopened);
    assert_eq!(reopened.header(), vault.header());
}

/// Builds `v4-epoch.vault` (see the module docs): everything through the API.
#[test]
#[ignore]
fn regenerate_v4_epoch_fixture() {
    v4_regenerators_are_historical();
    let mut vault = new_vault();
    assert_eq!(vault.header().format_version, 4);
    let mut note = Item::new("After two rotations", device(), V4E_AT);
    note.id = Uuid::from_bytes(V4E_ITEM_ID);
    let mut f = field("notes", FieldKind::Notes, "still here", V4E_AT);
    f.id = Uuid::from_bytes(V4E_FIELD);
    note.fields = vec![f];
    vault.insert(note, V4E_AT);
    vault.rotate_vault_key(&pw(), V4E_ROTATED_AT[0]).unwrap();
    let mut kdf = KdfParams::for_tests();
    kdf.salt = V4E_SALT;
    vault
        .change_password_and_rotate(&pw(), &pw(), kdf, V4E_ROTATED_AT[1])
        .unwrap();
    assert_eq!(vault.key_epoch(), 2);
    std::fs::write(format!("{FIXTURE_DIR}/v4-epoch.vault"), vault.serialize()).unwrap();
}

#[test]
fn v4_epoch_opens_at_epoch_2_and_a_save_keeps_it() {
    let bytes = std::fs::read(format!("{FIXTURE_DIR}/v4-epoch.vault")).unwrap();
    assert_eq!(&bytes[4..6], &[0, 4]);
    // The key as it lies in the file, read without the crate's header reader.
    let raw = common::RawFile::read(&bytes);
    let epoch = raw.header.iter().find(|(k, _)| *k == t("key_epoch"));
    assert_eq!(epoch.map(|(_, v)| v), Some(&Value::Integer(2.into())));

    let locked = LockedVault::parse(&bytes).unwrap();
    check_kdf(&locked);
    let header = locked.header();
    assert_eq!(header.format_version, 4);
    assert_eq!(header.key_epoch, 2);
    assert_eq!(header.kdf.salt, V4E_SALT);
    assert_eq!(header.slots_modified_at, Some(V4E_ROTATED_AT[1]));
    assert_eq!(header.slots_device_id, Some(device()));
    assert!(header.extras.is_empty(), "a known key, not an unknown one");
    assert_eq!(header.slots.len(), 1);
    assert_eq!(assert_v4_manifest_entries(&bytes), 0);

    let vault = locked.unlock(&pw()).unwrap();
    assert_eq!(vault.key_epoch(), 2);
    let note = vault.get(Uuid::from_bytes(V4E_ITEM_ID)).unwrap();
    assert_eq!(note.modified_at, V4E_AT);
    assert_eq!(note.fields[0].id, Uuid::from_bytes(V4E_FIELD));
    assert_eq!(note.fields[0].value.expose_secret(), "still here");

    let again = vault.serialize();
    let file = VaultFile::parse(&again).unwrap();
    assert_eq!(
        file.header, *header,
        "a save keeps the header, epoch included"
    );
    assert_eq!(
        LockedVault::parse(&again)
            .unwrap()
            .unlock(&pw())
            .unwrap()
            .key_epoch(),
        2
    );
    // The epoch is under the manifest: one more or one less does not open.
    for edit in [1, 3] {
        let tampered = rewrite(&bytes, |f| f.header.key_epoch = edit);
        assert_eq!(
            LockedVault::parse(&tampered)
                .unwrap()
                .unlock(&pw())
                .unwrap_err(),
            VaultError::Tampered(TamperKind::Manifest)
        );
    }
}

/// Builds `v4-empty.vault` (see the module docs): a vault created at version 4 and saved
/// with no item ever inserted.
#[test]
#[ignore]
fn regenerate_v4_empty_fixture() {
    v4_regenerators_are_historical();
    let vault = new_vault();
    assert_eq!(vault.header().format_version, 4);
    assert_eq!(vault.items_including_deleted().count(), 0);
    std::fs::write(format!("{FIXTURE_DIR}/v4-empty.vault"), vault.serialize()).unwrap();
}

#[test]
fn v4_empty_opens_with_no_items_and_a_save_keeps_version_4() {
    let bytes = std::fs::read(format!("{FIXTURE_DIR}/v4-empty.vault")).unwrap();
    assert_eq!(&bytes[4..6], &[0, 4], "prefix version 4");
    let file = VaultFile::parse(&bytes).unwrap();
    assert!(file.items.is_empty(), "no item record");
    assert_eq!(assert_v4_manifest_entries(&bytes), 0, "an empty manifest");
    let locked = LockedVault::parse(&bytes).unwrap();
    check_kdf(&locked);
    let header = locked.header();
    assert_eq!(header.format_version, 4);
    assert_eq!(header.key_epoch, 0);
    assert_eq!(header.created_at, 1_700_000_000);
    assert_eq!(header.slots_modified_at, Some(1_700_000_000_000));
    assert_eq!(header.slots_device_id, Some(device()));
    assert_eq!(header.slots.len(), 1);
    assert!(header.extras.is_empty());

    let mut vault = locked.unlock(&pw()).unwrap();
    assert_eq!(vault.items_including_deleted().count(), 0);
    let again = vault.serialize();
    assert_eq!(&again[4..6], &[0, 4], "a plain save keeps version 4");
    assert!(VaultFile::parse(&again).unwrap().items.is_empty());
    // A first insert into it works and reads back.
    let mut note = Item::new("First", device(), V4X_AT);
    note.fields = vec![field("notes", FieldKind::Notes, "hello", V4X_AT)];
    let id = note.id;
    vault.try_insert(note, V4X_AT).unwrap();
    let saved = vault.serialize();
    assert_eq!(&saved[4..6], &[0, 4]);
    let reopened = LockedVault::parse(&saved).unwrap().unlock(&pw()).unwrap();
    assert_eq!(reopened.items().count(), 1);
    let first = reopened.get(id).unwrap();
    assert_eq!(first.fields[0].value.expose_secret(), "hello");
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
    assert!(header.extras.is_empty() && header.digest().is_some());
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

/// Builds `v5-history.vault` (see the module docs): filled at version 4, upgraded, then
/// written at 5, everything through the API.
#[test]
#[ignore]
fn regenerate_v5_history_fixture() {
    v5_regenerators_are_historical();
    let empty = std::fs::read(format!("{FIXTURE_DIR}/v4-empty.vault")).unwrap();
    let mut vault = LockedVault::parse(&empty).unwrap().unlock(&pw()).unwrap();
    vault.set_device_id(device());
    assert_eq!(vault.header().format_version, 4);
    let (at, id) = (V5H_AT, Uuid::from_bytes);

    let mut login = Item::new("Rotated login", device(), at);
    login.id = id(V5H_LOGIN_ID);
    login.fields = vec![
        with_id(
            V5H_USERNAME,
            "username",
            FieldKind::Text,
            "chris@example.com",
            at,
        ),
        with_id(V5H_PASSWORD, "password", FieldKind::Password, "p0", at),
        with_id(V5H_PIN, "pin", FieldKind::Pin, "1111", at),
    ];
    login.history = vec![HistoryEntry::new(
        secret("imported long ago"),
        at - 10,
        None,
    )];
    let login = vault.insert(login, at);
    for (n, value) in ["p1", "p2", "p3"].into_iter().enumerate() {
        let now = at + 1 + n as u64;
        vault
            .set_field(login, id(V5H_PASSWORD), secret(value), now)
            .unwrap();
    }
    vault
        .set_field(login, id(V5H_PIN), secret("2222"), at + 4)
        .unwrap();
    // The record of `p0`, deleted at version 4: a stamp in `removed_history`.
    vault.remove_history_entry(login, at + 1, at + 5).unwrap();
    for (item, title) in [
        (V5H_TRASHED_ID, "In the trash"),
        (V5H_STRIPPED_ID, "Stripped"),
    ] {
        let mut gone = Item::new(title, device(), at);
        gone.id = id(item);
        gone.fields = vec![with_id(V5H_TRASHED_PIN, "pin", FieldKind::Pin, "0000", at)];
        let gone = vault.insert(gone, at);
        vault.delete(gone, at + 6).unwrap();
    }
    vault
        .delete_permanently(id(V5H_STRIPPED_ID), at + 7)
        .unwrap();

    vault.upgrade_format(&pw(), at + 10).unwrap();
    assert_eq!(vault.header().format_version, 5);

    vault
        .set_field(login, id(V5H_PASSWORD), secret("p4"), at + 11)
        .unwrap();
    let held = &vault.get(login).unwrap().history;
    let p1 = held.iter().find(|h| h.value.expose_secret() == "p1");
    let p1 = p1
        .and_then(|h| h.rev.clone())
        .expect("the record of p1 and its id");
    vault
        .remove_history_entry_by_rev(login, &p1, at + 12)
        .unwrap();
    vault
        .update(login, at + 13, |item| {
            let pin = item.fields.iter_mut().find(|f| f.id == id(V5H_PIN));
            pin.expect("the pin").name = "PIN code".into();
        })
        .unwrap();
    let mut made = Item::new("Made at 5", device(), at + 14);
    made.id = id(V5H_NEW_ID);
    made.fields = vec![with_id(
        V5H_NEW_PASSWORD,
        "password",
        FieldKind::Password,
        "fresh",
        at + 14,
    )];
    made.history = vec![HistoryEntry::new(secret("carried in"), at + 13, None)];
    vault.insert(made, at + 14);
    std::fs::write(format!("{FIXTURE_DIR}/v5-history.vault"), vault.serialize()).unwrap();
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
    // past the old stamp; the file is frozen); the vault is the one of `v4-empty.vault`.
    assert_eq!(header.slots_modified_at, Some(V5H_AT + 10));
    assert_eq!(header.slots_device_id, Some(device()));
    let empty = std::fs::read(format!("{FIXTURE_DIR}/v4-empty.vault")).unwrap();
    assert_eq!(
        header.vault_id,
        LockedVault::parse(&empty).unwrap().header().vault_id
    );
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

#[test]
fn v1_basic_unlocks_and_matches() {
    let locked = LockedVault::parse(BASIC).unwrap();
    check_kdf(&locked);
    let vault = locked.unlock(&pw()).unwrap();
    assert_eq!(vault.items().count(), 3);

    let by_title = |t: &str| {
        vault
            .items()
            .find(|i| i.title == t)
            .unwrap_or_else(|| panic!("missing item {t}"))
    };

    let github = by_title("GitHub");
    assert_eq!(github.extras, vec![kind_extra("login")], "legacy kind kept");
    assert_eq!(github.tags, vec!["dev".to_owned()]);
    assert_fields(
        github,
        &[
            ("username", FieldKind::Text, "chris@example.com"),
            ("password", FieldKind::Password, "hunter2-but-longer"),
            ("url", FieldKind::Url, "https://github.com"),
            (
                "totp",
                FieldKind::Totp,
                "otpauth://totp/GitHub:chris?secret=JBSWY3DPEHPK3PXP&issuer=GitHub",
            ),
        ],
    );

    let wifi = by_title("Wifi");
    assert_eq!(wifi.extras, vec![kind_extra("note")]);
    assert!(wifi.tags.is_empty());
    assert_eq!(wifi.fields.len(), 1);
    let notes = wifi.field("notes").unwrap();
    assert_eq!(notes.kind, FieldKind::Notes);
    assert_eq!(
        notes.value.expose_secret(),
        "SSID: home-net\nPassphrase: lorem ipsum dolor"
    );

    let visa = by_title("Visa");
    assert_eq!(visa.extras, vec![kind_extra("card")]);
    assert!(visa.tags.is_empty());
    assert_fields(
        visa,
        &[
            ("number", FieldKind::Text, "4111111111111111"),
            ("expiry", FieldKind::MonthYear, "12/29"),
            ("cvv", FieldKind::Password, "123"),
        ],
    );
}

#[test]
fn v1_empty_unlocks() {
    let locked = LockedVault::parse(EMPTY).unwrap();
    check_kdf(&locked);
    let vault = locked.unlock(&pw()).unwrap();
    assert_eq!(vault.items().count(), 0);
    assert_eq!(vault.items_including_deleted().count(), 0);
}

#[test]
fn v1_basic_wrong_password() {
    let locked = LockedVault::parse(BASIC).unwrap();
    match locked.unlock(&SecretString::new("incorrect horse".to_owned())) {
        Err(VaultError::WrongPassword) => {}
        Err(e) => panic!("expected WrongPassword, got {e:?}"),
        Ok(_) => panic!("wrong password unlocked the vault"),
    }
}

fn future_item(vault: &UnlockedVault) -> &Item {
    let items: Vec<_> = vault.items().collect();
    assert_eq!(items.len(), 1);
    let item = items[0];
    assert_eq!(item.id, Uuid::from_bytes(FUTURE_ITEM_ID));
    assert_eq!(item.title, "Future thing");
    // Extras come back in the file's canonical key order: "kind" (4 bytes) sorts before
    // "x_item_future" (13 bytes).
    assert_eq!(
        item.extras,
        vec![kind_extra(FUTURE_ITEM_KIND), item_extra()],
        "unknown item kind is just another unknown key"
    );
    let f = item.field("future").unwrap();
    assert_eq!(f.kind, FieldKind::Other);
    assert_eq!(f.kind_raw.as_deref(), Some(FUTURE_FIELD_KIND));
    assert_eq!(f.kind_str(), FUTURE_FIELD_KIND);
    assert!(f.kind.is_sensitive(), "unknown field kinds are masked");
    assert_eq!(f.value.expose_secret(), "future-value");
    assert_eq!(f.extras, vec![field_extra()]);
    let username = item.field("username").unwrap();
    assert_eq!(username.kind, FieldKind::Text);
    assert_eq!(username.kind_raw, None, "known kinds carry no raw string");
    item
}

/// The committed header as the structural layer reads it: unstamped, every unknown key and
/// the opaque slot in place. (An unlocked vault, and so a save, no longer has the keys.)
fn assert_forward_header(locked: &LockedVault) {
    check_kdf(locked);
    let header = locked.header();
    assert_eq!(header.extras, vec![header_extra()]);
    assert_eq!(header.kdf_extras, vec![kdf_extra()]);
    assert_eq!(header.slots_modified_at, None);
    assert_eq!(header.slots_device_id, None);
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
        "unknown key on the known slot"
    );
    assert_eq!(
        locked.slots().map(|(_, k)| k).collect::<Vec<_>>(),
        [
            SlotKind::Other(FUTURE_SLOT_KIND.to_owned()),
            SlotKind::Password
        ]
    );
}

#[test]
fn v1_forward_unlocks_with_unknown_kinds_intact() {
    let locked = LockedVault::parse(FORWARD).unwrap();
    assert_forward_header(&locked);
    let vault = locked.unlock(&pw()).unwrap();
    future_item(&vault);
    assert_eq!(vault.items_including_deleted().count(), 1);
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

/// The committed bytes carry unknown keys at eight sites and an opaque slot; the
/// structural layer (`VaultFile`, `LockedVault`) reads and re-emits all of them verbatim.
/// An unlock keeps the ones the version 1 file authenticates (inside the encrypted item
/// and field) and drops what nothing binds in a never-stamped file below version 3: the
/// five plaintext unknown keys (header, `kdf` map, known slot, item record, manifest
/// record; security review 2026-11-28 L-26/L-27) and the opaque slot (2026-11-29; until
/// then a plain save rewrote all six).
#[test]
fn v1_forward_plain_save_keeps_encrypted_keys_and_drops_the_opaque_slot_and_plaintext_ones() {
    // Canonical bytes, so a structural parse -> to_bytes is byte-identical: every site (and
    // the opaque slot) is re-emitted verbatim, in position, by the format layer.
    let file = VaultFile::parse(FORWARD).unwrap();
    assert_eq!(file.to_bytes(), FORWARD);
    assert_forward_records(&file);

    let locked = LockedVault::parse(FORWARD).unwrap();
    assert_forward_header(&locked);
    let vault = locked.unlock(&pw()).unwrap();
    assert_forward_header(&locked);
    // In memory: no plaintext unknown key and only the slot this build can use.
    let header = vault.header();
    assert_eq!(header.format_version, 1);
    assert!(header.extras.is_empty() && header.kdf_extras.is_empty());
    assert_eq!(
        header.slots.len(),
        1,
        "opaque slot dropped: unstamped header"
    );
    let password_slot = {
        let mut slot = file.header.slots[1].clone();
        slot.as_key_mut().unwrap().extras.clear();
        slot
    };
    assert_eq!(header.slots[0], password_slot);
    assert_eq!(
        vault.slots().map(|(_, k)| k).collect::<Vec<_>>(),
        [SlotKind::Password]
    );

    let again = vault.serialize();
    let saved = VaultFile::parse(&again).unwrap();
    assert_eq!(
        saved.header.format_version, 1,
        "a plain save keeps version 1"
    );
    assert_eq!(saved.header.slots_modified_at, Some(1), "L-02 first save");
    assert_eq!(saved.header.slots_device_id, Some(Uuid::nil()));
    assert!(saved.header.extras.is_empty(), "header key dropped");
    assert!(saved.header.kdf_extras.is_empty(), "kdf key dropped");
    assert_eq!(
        saved.header.slots,
        vec![password_slot],
        "same wrapped key, unknown key dropped, no opaque slot"
    );
    assert_eq!(saved.items.len(), 1);
    assert!(saved.items[0].extras.is_empty(), "record key dropped");
    assert!(saved.manifest.extras.is_empty(), "manifest key dropped");

    let reopened = LockedVault::parse(&again).unwrap().unlock(&pw()).unwrap();
    let a = future_item(&vault);
    let b = future_item(&reopened);
    assert_eq!(a.modified_at, b.modified_at);
    assert_eq!(a.tags, b.tags);
    // The encrypted sites (item payload, field) are byte-equal after the save.
    assert_eq!(a.extras, b.extras);
    assert_eq!(b.extras, vec![kind_extra(FUTURE_ITEM_KIND), item_extra()]);
    assert_eq!(a.fields[0].extras, b.fields[0].extras);
    assert_eq!(b.fields[0].extras, vec![field_extra()]);

    // A second save writes the same header: nothing is left to drop, nothing comes back.
    let twice = VaultFile::parse(&reopened.serialize()).unwrap();
    assert_eq!(twice.header, saved.header);
    assert!(twice.items[0].extras.is_empty() && twice.manifest.extras.is_empty());
}

/// The fixture's opaque slot sits in a never-stamped header, so it is gone after the
/// unlock (2026-11-29; before, it survived `change_password` in position). The password
/// change works on the slot that is left. That an opaque slot a manifest vouches for does
/// survive slot management is covered in `forward_compat.rs`.
#[test]
fn v1_forward_change_password_works_without_the_dropped_opaque_slot() {
    let committed = LockedVault::parse(FORWARD).unwrap();
    assert_eq!(committed.header().slots[0], Slot::Opaque(future_slot()));
    let mut vault = committed.unlock(&pw()).unwrap();
    let new_pw = SecretString::new("a different passphrase".to_owned());
    vault
        .change_password(&pw(), &new_pw, KdfParams::for_tests(), T0)
        .unwrap();
    assert_eq!(vault.header().slots.len(), 1);
    assert!(vault.header().slots[0].is_key_of(SlotKind::Password));

    let bytes = vault.serialize();
    let locked = LockedVault::parse(&bytes).unwrap();
    assert_eq!(locked.header().slots.len(), 1);
    assert_eq!(locked.unlock(&pw()).unwrap_err(), VaultError::WrongPassword);
    let reopened = locked.unlock(&new_pw).unwrap();
    future_item(&reopened);
}

#[test]
fn v1_forward_items_yields_item_with_unknown_kind_in_extras() {
    let vault = LockedVault::parse(FORWARD).unwrap().unlock(&pw()).unwrap();
    let kinds: Vec<_> = vault
        .items()
        .map(|i| i.extras.iter().find(|(k, _)| k == &t("kind")).cloned())
        .collect();
    assert_eq!(kinds, [Some(kind_extra(FUTURE_ITEM_KIND))]);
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
    assert!(
        names.len() >= 20,
        "expected at least v1-attach, v1-basic, v1-empty, v1-forward, v1-icon, v1-meta, v1-stamped, v2-basic, v2-meta, v2-trash-legacy, v2-field-icon, v3-basic, v3-meta, v4-basic, v4-empty, v4-epoch, v4-meta, v5-basic, v5-history, v5-meta; found {names:?}"
    );
    for version in 1..=FORMAT_VERSION {
        let prefix = format!("v{version}-");
        assert!(
            names.iter().any(|n| n.starts_with(&prefix)),
            "every version this build reads has a fixture: {prefix}"
        );
    }
    // Written after the item-kind removal (no legacy `kind` extra) and after stamp-at-create
    // (header carries `slots_modified_at`). `v3-meta` is the upgraded `v1-forward`, so it
    // keeps that file's legacy `kind` extra but carries a stamp. `v5-from-<old>` is `<old>`
    // upgraded (`tests/fixtures_v5_provenance.rs`): its items are `<old>`'s and the upgrade
    // stamped its header; the `v5-twin-*` files were written after the removal.
    let post_removal = |name: &str| {
        name.starts_with("v5-twin-")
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
    let stamped =
        |name: &str| post_removal(name) || name == "v3-meta.vault" || name.starts_with("v5-");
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
            for (i, f) in item.fields.iter().enumerate() {
                assert!(
                    seen.insert(f.id),
                    "{name}: duplicate field id in {}",
                    item.title
                );
                if named_version == 1 {
                    let ordinal = item.fields[..i].iter().filter(|e| e.name == f.name).count();
                    assert_eq!(
                        f.id,
                        Field::derived_id(item.id, &f.name, ordinal),
                        "{name}: derived id of {}/{}",
                        item.title,
                        f.name
                    );
                }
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
        assert_eq!(
            file.header.digest().is_some(),
            stamped(name) || named_version >= 3,
            "{name}: digest-bound iff stamped (v1/v2) or version 3 and up"
        );
        // The manifest entry shape is the file's version's, in the committed file and in
        // what this build saves from it (01 §4): a hash per record from version 4 on,
        // none below.
        let key = common::manifest_key(&bytes);
        for saved in [bytes.clone(), vault.serialize()] {
            let entries = common::manifest_entries(&key, &saved);
            assert!(
                entries
                    .iter()
                    .all(|e| e.record_hash.is_some() == (named_version >= 4)),
                "{name}: record hashes iff version 4"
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
