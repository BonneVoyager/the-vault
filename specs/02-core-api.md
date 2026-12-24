# 02 — `vault-core` public API

Pure library. No I/O, no async, no platform crates, no globals (one exception: `generator.rs` keeps the parsed EFF wordlist in a `static` `OnceLock` cache; it holds no secrets and no state that affects results). `#![forbid(unsafe_code)]`.

Dependencies (all RustCrypto / well-known): `argon2`, `chacha20poly1305`, `hkdf`, `hmac` (a direct dependency for `local_state_mac`, 01 §3; also in the tree through `hkdf`), `sha2`, `rand` (`OsRng` only), `zeroize`, `secrecy`, `ciborium`, `serde`, `uuid` (v4, serde), `totp-rs`, `unicode-normalization`, `thiserror`, `csv`, `zip`, `serde_json`, `zxcvbn`. Nothing else without a reason in the PR.

## Module layout

```
vault_core
├── format      parse / serialize bytes ↔ structs       (01-vault-format.md)
├── crypto      kdf, wrap/unwrap, aead helpers, hkdf    (private, re-exported minimally)
├── kdf         KdfParams, acceptance range, calibration (01-vault-format.md §2, §6)
├── vault       LockedVault, UnlockedVault              (the main API)
│   └── merge   three-way-free LWW merge               (03-sync.md §5; re-exported as vault_core::merge)
├── item        Item, Field, FieldKind, builders
├── attachment  streaming seal / open of attachment blobs (01-vault-format.md §4 "Attachments")
├── totp        parse otpauth://, generate codes
├── generator   password / passphrase generator
├── search      in-memory ranking over unlocked items
├── import      csv, 1pux
├── export      csv (plaintext, with loud warning type)
└── error       VaultError
```

## Core types

```rust
pub struct LockedVault { /* parsed header + raw records, no keys */ }
pub struct UnlockedVault { /* header, vault_key (Zeroizing), items: BTreeMap<Uuid, Item>, extras */ }

pub struct Item {
    pub id: Uuid,
    // no `kind`: there are no categories; templates add a tag (#login, #note, #card, #identity) instead
    pub title: String,
    pub deleted_at: Option<Millis>,
    pub device_id: Uuid,
    pub favorite: bool,
    pub tags: Vec<String>,
    pub icon: Option<ItemIcon>,  // v1.2; app-interpreted, set through `update` (which restamps)
    pub created_at: Option<Millis>,  // v1.3; Item::new sets Some(now); merge keeps the minimum; not part of "changed"
    pub title_modified_at: Option<Millis>,      // per-attribute stamps (01 §4); None reads as modified_at
    pub favorite_modified_at: Option<Millis>,
    pub tags_modified_at: Option<Millis>,
    pub icon_modified_at: Option<Millis>,
    pub fields: Vec<Field>,
    pub history: Vec<HistoryEntry>,   // HistoryEntry { value, replaced_at, field_id: Option<Uuid>, rev: Option<Rev> }; no extras; `rev` is Some for every entry of a vault
    pub removed_history_ids: Vec<HistoryTombstone>,   // format 5: HistoryTombstone { rev, removed_at }, deletion markers by entry id (01 §4)
    pub attachments: Vec<AttachmentRef>,   // v1.1; sorted by (added_at, id)
    pub removed_attachments: Vec<AttachmentTombstone>,   // AttachmentTombstone { id, removed_at }; no extras
    pub removed_history: Vec<Millis>,   // legacy list of replaced_at stamps of deleted history entries, read only, never added to (01 §4)
    pub removed_fields: Vec<FieldTombstone>,   // FieldTombstone { id, removed_at }; no extras; 03 §5
    pub extras: Extras,   // unknown ItemPlain keys, preserved (01 §9)
    pub modified_at: Millis,
}

pub struct ItemIcon { pub kind: String, pub value: String, pub color: Option<String>, pub extras: Extras }   // Clone, PartialEq, Debug; nothing secret; 01 §4

pub struct Field {
    pub id: Uuid,                // stable identity; random v4 from Field::new; derived for a field an upgraded file held without one (01 §9)
    pub name: String,            // a label: not unique within an item, may be empty
    pub kind: FieldKind,         // Copy; `Other` for unknown; `is_sensitive()` = Password | Pin | Totp | Other (Section is never sensitive); ALL has 10 entries incl. Pin and Section
    pub kind_raw: Option<String>,// the on-disk `kind` string when kind is Other (01 §9), else None; written back verbatim ("other" if absent); ignored for known kinds
    pub value: SecretString,     // secrecy; Display is redacted
    pub modified_at: Millis,
    pub section: Option<String>,
    pub icon: Option<String>,    // app-interpreted symbol name (01 §4; any identifier of the bundled Lucide catalog, e.g. "KeyRound"); nothing secret; None when absent; Field::new sets None
    pub rev: Option<Rev>,        // id of the current value (01 §4); assigned by the vault, never taken from a caller; None on a field a caller built that no vault has taken yet
    pub prior: Vec<(Rev, Millis)>,   // lineage, at most 32 (`vault::LINEAGE_CAP`)
    pub extras: Extras,          // unknown field keys, preserved (01 §9)
}

pub struct Rev(/* 16 bytes, wiped on drop */);   // value id: `Clone`, `Eq`, `Ord`, `Hash`; `Debug` redacted, no `Display`; `Rev::random()`, `Rev::from_bytes`; a derived one is a hash of a secret value, so it is never shown, logged or exported

pub type Millis = u64;
```

`Item` is `Clone` but not `Debug` by derive — implement `Debug` manually and redact `fields`.

## `LockedVault`

```rust
impl LockedVault {
    pub fn parse(bytes: &[u8]) -> Result<Self, VaultError>;
    pub fn vault_id(&self) -> Uuid;
    pub fn kdf_params(&self) -> &KdfParams;
    pub fn item_summaries(&self) -> impl Iterator<Item = (Uuid, Millis)>;   // plaintext metadata only
    pub fn unlock(&self, password: &SecretString) -> Result<UnlockedVault, VaultError>;
    pub fn unlock_with_kek(&self, slot_id: Uuid, kek: &SecretVec<u8>) -> Result<UnlockedVault, VaultError>; // enclave or passkey slot
    #[cfg(feature = "sync")]
    pub fn unlock_with_key(&self, key: &VaultKeyHandle, device_id: Uuid) -> Result<UnlockedVault, VaultError>;  // vault-sync only. A tag failure before any record authenticates is settled by opening the manifest with the same key: Tampered(Item(id)) if it opens, WrongPassword if not; a vault with no items reports a failing manifest as WrongPassword (nothing to probe). After one record authenticates every failure is Tampered. Guarantee 4 holds on this path
}
```

`unlock` tries every `password` slot. Argon2 runs once per unlock: the KEK is derived once and tried against every `password` slot, so extra slots cost only an AEAD unwrap each.

## `UnlockedVault`

```rust
impl UnlockedVault {
    pub fn create(password: &SecretString, kdf: KdfParams, device_id: Uuid) -> Self;

    // read
    pub fn vault_id(&self) -> Uuid;
    pub fn items(&self) -> impl Iterator<Item = &Item>;              // excludes tombstones
    pub fn items_including_deleted(&self) -> impl Iterator<Item = &Item>;
    pub fn get(&self, id: Uuid) -> Option<&Item>;

    // write — every mutation stamps modified_at = `max(now, previous + 1)` (strictly advancing, so a skewed clock still beats the copy it edited) and device_id = self.device_id
    pub fn insert(&mut self, item: Item, now: Millis) -> Uuid;   // panics where `try_insert` errs; that includes an id the vault already holds ("Also exported" below); production callers use `try_insert`
    pub fn update<F: FnOnce(&mut Item)>(&mut self, id: Uuid, now: Millis, f: F) -> Result<(), VaultError>;   // ids come from the item as it was, never from `f`; a changed value gets a fresh `rev` and, for a field that was a password or PIN, a history entry under the old `rev`; markers and legacy stamps cannot be changed by `f`; an entry `f` removes goes without a marker (design §4, Revision 4)
    pub fn set_field(&mut self, id: Uuid, field_id: Uuid, value: SecretString, now: Millis) -> Result<(), VaultError>;        // by field id; the field is stamped `stamp(now, field.modified_at)`; the value already there restamps the field and records nothing
    pub fn set_field_named(&mut self, id: Uuid, name: &str, value: SecretString, now: Millis) -> Result<(), VaultError>;  // first non-Section field matching the name ASCII case-insensitively; FieldNotFound / AmbiguousField
    pub fn remove_field(&mut self, id: Uuid, field_id: Uuid, now: Millis) -> Result<(), VaultError>;   // writes a removed_fields marker
    pub fn delete(&mut self, id: Uuid, now: Millis) -> Result<(), VaultError>;    // tombstone, keeps id AND content (the item moves to Recently Deleted)
    pub fn recover(&mut self, id: Uuid, now: Millis) -> Result<(), VaultError>;   // clears deleted_at on a tombstone that still has content; restamps (03 §5: a later edit resurrects). Err on unknown id, a live item, or a stripped tombstone
    pub fn delete_permanently(&mut self, id: Uuid, now: Millis) -> Result<(), VaultError>; // strips a tombstone (see below) and restamps so it wins the merge; Err on unknown id or a live item
    pub fn expire_deleted(&mut self, cutoff: Millis, now: Millis) -> usize;       // strips every tombstone with content whose deleted_at < cutoff, restamping each; returns how many. Idempotent
    pub fn deleted_items(&self) -> impl Iterator<Item = &Item>;                    // tombstones that still have content (the Recently Deleted list)
    pub fn purge_tombstones_older_than(&mut self, cutoff: Millis) -> usize;   // also drops id markers (`removed_history_ids`) with `removed_at < cutoff`, with the same trade-off; it changes records without restamping them, so the next merge with an unpurged copy restamps and brings the markers back; no production caller in any crate (design Revision 4)
    pub fn remove_history_entry_by_rev(&mut self, id: Uuid, rev: &Rev, now: Millis) -> Result<(), VaultError>;   // deletes the one entry whose id is `rev` by a marker in `removed_history_ids` and restamps the item; for an entry written before format 5 the field-form id of its value is marked too, which removes every derived record of that value in that field (design §6); `Malformed` for an unknown item, an unknown entry, or an entry that is its field's current value; nothing changed on error. `remove_history_entry` (by stamp) deletes every deletable entry at that stamp and refuses only when the current value is all there is; `clear_history` marks every entry but a current value. No write applies a marker cap
    // `Item::is_current_value(&self, entry: &HistoryEntry) -> bool` says whether a history entry is the value its live field holds now (the entry names the field and carries both the field's value id and its value) and not a past one; a list of past values leaves such an entry out, and `remove_history_entry_by_rev` refuses exactly those entries. History rows are told apart by the entry's `rev` (compared and hashed, never shown). Importers and `export_csv` know no id: an imported item gets its ids from `insert`, and an id the vault already holds is refused there, not replaced.

    // keys
    pub fn change_password(&mut self, old: &SecretString, new: &SecretString, kdf: KdfParams, now: Millis) -> Result<(), VaultError>;   // stamps the header (01 §2)
    pub fn add_enclave_slot(&mut self, kek: &SecretVec<u8>, now: Millis) -> Uuid;   // panics at the 256-slot cap (01 §1); callers use the `try_` form
    pub fn try_add_enclave_slot(&mut self, kek: &SecretVec<u8>, now: Millis) -> Result<Uuid, VaultError>;   // `Malformed` at 256 slots, vault unchanged
    pub fn add_passkey_slot(&mut self, kek: &SecretVec<u8>, credential_id: Vec<u8>, prf_salt: [u8; 32], rp_id: String) -> Uuid; // 01 §2; not implemented; not in the code
    pub fn remove_slot(&mut self, id: Uuid, now: Millis) -> Result<(), VaultError>;   // refuses to remove last password slot
    pub fn rotate_vault_key(&mut self, password: &SecretString, now: Millis) -> Result<(), VaultError>;
    pub fn change_password_and_rotate(&mut self, old: &SecretString, new: &SecretString, kdf: KdfParams, now: Millis) -> Result<(), VaultError>;   // one atomic step (01 §3): verifies `old`, then a new vault key wrapped only under `new` in one fresh password slot per password slot the header had; enclave, recovery and opaque slots dropped; header stamped once; two Argon2 runs; on any error the vault is exactly as before

    // attachments (01 §4 "Attachments"); refs only — blobs are sealed/opened by `attachment::{seal, open}` and stored by vault-sync
    pub fn add_attachment_ref(&mut self, item: Uuid, r: AttachmentRef, now: Millis) -> Result<(), VaultError>;
    pub fn remove_attachment_ref(&mut self, item: Uuid, id: Uuid, now: Millis) -> Result<(), VaultError>;
    pub fn attachment_ids(&self) -> impl Iterator<Item = Uuid>;     // all items incl. tombstones, for orphan cleanup
    pub fn attachment_refs(&self) -> impl Iterator<Item = (Uuid, &AttachmentRef)>;   // (item id, ref) for every reference, live items and tombstones that still hold refs; for re-sealing (03 §1.2)
    pub fn replace_attachment_refs(&mut self, swaps: &[(Uuid, Uuid, AttachmentRef)], now: Millis) -> Result<(), VaultError>;   // (item, old attachment id, new ref): for each, the old ref is removed with a removal marker and the new ref added, and an item icon of kind "image" whose value is the old id is pointed at the new one; one stamp per item; works on tombstones that still hold the ref (their `deleted_at` is untouched and they stay in the trash); all or nothing: an unknown item, a missing old id, an invalid new ref, or a new id equal to any reference or removal-marker id anywhere in the vault or to another new id in the call leaves the vault unchanged. Each touched item is stamped once at `max(stamp(now, previous), added_at of every ref removed from it)`, the markers get that stamp as `removed_at`, and a new ref's `added_at` is lowered to it if it was higher (the same clamp `add_attachment_ref` applies; a lower one, the original date, is kept); the caller supplies the complete new ref, unknown keys included
    pub fn replace_attachment_refs_and_rotate(&mut self, swaps: &[(Uuid, Uuid, AttachmentRef)], old: &SecretString, new: Option<&SecretString>, kdf: Option<KdfParams>, now: Millis) -> Result<(), VaultError>;   // 03 §1.2 phase 3: the swap and the rotation (with the password change when `new` is given) as ONE all-or-nothing step; `swaps` must be exactly `attachment_refs()`, each once, else `VaultError::ResealRefused(ResealRefusal { Missing | Unknown | Duplicate })`; empty only without references

    // merge (03-sync.md)
    pub fn merge_from(&mut self, other: &UnlockedVault) -> Result<MergeReport, VaultError>;   // Err (`Malformed("vault_id mismatch")`) on a different vault_id; otherwise the format 5 rules (design §4, Revision 4); nothing changed on any error
    pub fn merged_item(&self, other: &UnlockedVault, id: Uuid) -> Option<Item>;   // the item `merge_from(other)` would leave, computed without merging (vault-sync's attachment copy set, 03 §6); it differs from the saved record in its stamp (`merge_from` restamps a new record past both) and in unwritten attribute stamps
    pub fn restore_content_from(&mut self, backup: &UnlockedVault, source: RestoreSource, now: Millis) -> Result<RestoreReport, VaultError>;   // 03 §4: the items of an older file of this vault as a change made now, each item under max(now, newest stamp of that item in either vault + 1); header, slots, KDF, key_epoch and key untouched; all or nothing; Err on another vault_id, on SameKey with another key, or when an item the backup holds already carries the greatest stamp
    // 03 §4: "newest stamp of that item" and the `StampExhausted` refusal count the item, attribute, field, field-marker and attachment stamps only, never the stamps of history entries or of deleted-history markers; `RestoreReport.stamp` is the greatest stamp the restore WROTE.
    // History and ids (design §4 "Restore", Revision 4): entries, id markers and legacy stamps are the union of both copies with their ids, so an entry deleted here stays deleted; a changed value gets a fresh `rev` descending from the current one and the replaced password or PIN is recorded at the restore stamp `t` (no stamp walk, the newest entry of its field); an unchanged value keeps `rev` and `prior`; a field this vault does not hold (or an item stripped or absent here) starts a new lineage, while a copy in the trash counts as held; no marker cap.
    // RestoreSource { SameKey, OtherKey }: SameKey refuses a backup under another vault key (compared through `local_state_tag`, which is public by design and derived in memory, never read from the file); OtherKey is the caller's assertion that the file is this vault's own backup from before a key replacement and that the user asked for it, and then neither an attachment reference nor a record-level unknown key from under the earlier key is brought back. RestoreReport { restored, revived, trashed, unchanged, stamp }: counts, and the greatest stamp written.
    // Caller duties: pass the backup fresh from `unlock` (same contract as merge_from), from a regular non-symlink file directly in this vault's own local backups folder; save at once after Ok. Attachments of a restored item: the backup's references by id; a reference the current item marks removed cannot return, and the current reference that replaced it in a re-seal (same item; equal name, size, `added_at` and unknown keys) is kept instead, an image icon following it when the match is unique.
    // Refusals are typed: VaultError::RestoreRefused(RestoreRefusal { OtherVault, OtherKey, StampExhausted }); merge_from keeps Malformed("vault_id mismatch"). 01 §7's error list carries this variant and `ResealRefused`.
    pub fn local_state_mac(&self, msg: &[u8]) -> [u8; 32];   // 01 §3: HMAC-SHA256 under local_state_mac_key; msg is opaque bytes and must start with the caller's fixed ASCII label; changes on rotation; not a secret
    pub fn verify_local_state_mac(&self, msg: &[u8], mac: &[u8]) -> bool;   // constant time (hmac `verify_slice`); false for any length but 32

    // out
    pub fn serialized_len(&self) -> usize;   // exactly `serialize().len()` for the current state, by adding up encoded lengths: no key use, no encryption, no copy of the items; shares the writer's builders, and `serialize` checks the two agree in debug builds
    pub fn serialized_len_with(&self, extra: &[Item], now: Millis) -> Result<usize, VaultError>;   // exactly the length after `try_insert(item, now)` of each item in order, or the first error `try_insert` would give, with nothing mutated; the same number for any `now` ≥ 2^32 as long as no stamp inside the given items is below 2^32 (a smaller stamp encodes shorter); for callers that must refuse an insert that would pass a size cap before making it (the app's import check)
    pub fn serialize(&self) -> Vec<u8>;    // fresh nonces every call; never fails; a never-stamped header is written stamped with 1 (01 §2)
    pub fn device_id(&self) -> Uuid;
    pub fn local_state_tag(&self) -> [u8; 32];   // 01 §3: HKDF of the vault key under its own label; for applications to tell this vault from another file with the same vault_id; not a key, never written to the vault file; changes on rotation
    pub fn key_epoch(&self) -> u64;              // 01 §2
}

pub struct MergeReport { pub added: usize, pub updated: usize, pub deleted: usize, pub unchanged: usize, pub header_updated: bool }
```

`now` is always passed in — the core never calls the clock. Tests pass fixed values.

`set_field` on a `password`- or `pin`-kind field pushes the previous value onto `history` (cap 10; at format 5 ten per field, under the old value's `rev`).

`update` recomputes `item.modified_at = max(stamp(now, previous), all field.modified_at, attribute stamps, deleted_at, new markers)` after `f` runs, where `stamp(now, prev) = max(now, prev + 1)`; `recover` and a strip use the same stamp floored past `deleted_at` as well as `modified_at`.

It diffs fields by id against the pre-call copy:

- a field whose name, kind, value or section changed without a bumped `modified_at` is bumped to `now` (a rename is an edit, not a delete + add);
- an id that vanished gets a `removed_fields` marker stamped `now`;
- a re-added id is stamped past its marker and the marker dropped;
- a duplicate id within an item is rejected and the item restored.

`Item::field(name)` returns the first non-Section field whose name matches ASCII case-insensitively (an empty name never matches); `Item::field_by_id(id)` is the identity lookup.

**Recently Deleted.** `delete` keeps the whole item under its tombstone: fields, history, attachment refs, extras and the removal markers. Such a tombstone is "in the trash".

- **Stripping** a tombstone:
  - empties `fields`, `history`, `attachments`, `removed_fields`, `removed_attachments`, `removed_history` and `extras`;
  - keeps `id`, `title`, `tags`, `favorite`, `icon`, `created_at`, `deleted_at` and the per-attribute stamps;
  - restamps `modified_at = stamp(now, previous)` with `device_id = self.device_id`, so the stripped version wins the whole-item merge of two tombstones (03 §5) and the content disappears on every device.
- **Content.** `Item::has_content()` is true when any of the emptied lists is non-empty.
- **Retention.** The retention window is the caller's (`vault-app` uses 30 days from `deleted_at`); the core only exposes `expire_deleted(cutoff, now)`.
- **Format.** A stripped tombstone is an ordinary tombstone of the format (01 §4: fields may be empty on a tombstone); Recently Deleted needs no change of the format or of `FORMAT_VERSION`.
- **Purge.** Recently Deleted does not change `purge_tombstones_older_than`, and the app does not use it.
- **Trash membership.** A tombstone is *in the trash* when `Item::is_trashed()`: `deleted_at` is set and the tombstone either still has content or has not been restamped since the delete (`modified_at <= deleted_at`).
  - `delete` leaves `deleted_at == modified_at`.
  - A strip (and a recover) restamps strictly past `max(modified_at, deleted_at)`, which is what removes a content-less (title-only) tombstone from the trash even when a peer crafted `deleted_at` ahead of `modified_at`.
  - `deleted_items`, `recover` (Err on unknown id, a live item, or a tombstone not in the trash), `expire_deleted` and the delete-on-stripped no-op all use `is_trashed`; `has_content` only describes what a strip removes.
- **Known residuals.**
  - An equal-stamp cross-device delete tie leaves a title-only tombstone stripped on the merging side (the 03 §5 bump, which is symmetric: the peer's tombstone is taken at a stamp our own record used, so it is restamped past `deleted_at`).
  - Tombstones written by a build without Recently Deleted count as trashed until the first sweep.

## Also exported (names only)

- `LockedVault`: `header`, `slots`
- `UnlockedVault`: `create_with_created_at`, `set_device_id`, `export_vault_key` (feature `sync`), `header`, `header_extras_mut`, `try_insert`, `remove_history_entry`, `clear_history`, `add_enclave_slot_with_created_at`, `slots`
  - `try_insert` inserts. An id the vault already holds, live, in the trash or as a stripped shell, is REFUSED with `Malformed("item <id> is already in the vault; change it through update")` and nothing changes, since an item is changed through `update`, which keeps the ids of its values.
  - `serialized_len_with` gives the same refusal.
  - Importers always pass fresh ids.
- `VaultKeyHandle::duplicate` (feature `sync`); `MergeReport::changed`
- `merge`: `item_eq`
- `item`: `Item::is_card()`, `Item::is_card_number(&Field)` and `item::tag_matches(a, b)`; pure string and type checks, no values read
  - `Item::is_card()`: the `card` tag, compared by `tag_matches`, or the legacy `kind: card` extra.
  - `Item::is_card_number(&Field)`: in a card item, a field named `number`, ASCII case-insensitive, whose kind is not sensitive and not Section. This is the card rule of 05 §2.3, one copy for the app and the CLI.
  - `item::tag_matches(a, b)`: trimmed, case-insensitive tag comparison with whole-string lowercasing when a side contains "Σ". It first returns false when the trimmed byte lengths differ by more than a factor of 9, which no pair that matches can do, so a multi-megabyte tag is not lowercased against a short one; trimming itself is still a linear scan of each tag.
- `vault`: `HISTORY_CAP`, `ATTACHMENT_TOMBSTONE_CAP`, `FIELD_TOMBSTONE_CAP`, `LINEAGE_CAP` (32, format 5)
- format 5 types: `Rev`, `HistoryTombstone`
- `kdf`: `MAX_T_COST`, `MAX_P_COST`, `MAX_M_COST_KIB`, `KdfParams::validate` (01 §2 range); `KdfParams::below_recommended()` is true below 64 MiB or 3 passes (the least `calibrate` produces); it is advisory and `validate` does not enforce it
- `generator`: `STRENGTH_SCORED_CHARS`, `PasswordSpec::min_length`
- `attachment`: `new_ref`, `validate_ref`, `chunk_count`, `blob_file_name`, `CHUNK_SIZE`, `MAX_ATTACHMENT_SIZE`, `ATTACHMENT_VERSION`, `AttachmentError`
- the `format` module (`Header`, `KeySlot`, `OpaqueSlot`, `Slot`, `SlotKind`, `MAGIC`, `FORMAT_VERSION`, `MIN_FORMAT_VERSION`; both versions are 5). Its codec functions:
  - `slot_aad`, `item_aad` and `manifest_aad` take the format version, which is bound into the bytes;
  - `record_hash(nonce, ct)`, `manifest_record_digest(extras)` and `Header::digest()` return the value itself, `item_record_digest(extras)` an `Option` (`None` for a record without unknown keys);
  - `Header::from_bytes` / `from_value`, `decode_item_plain` and `decode_manifest_for` return `UnsupportedVersion(v)` for a version other than 5

## `kdf`

```rust
pub struct KdfParams { pub m_cost_kib: u32, pub t_cost: u32, pub p_cost: u32, pub salt: [u8; 32] }
impl KdfParams {
    pub fn recommended() -> Self;                       // 64 MiB / 3 / 4, random salt
    pub fn calibrate(target: Duration) -> Self;         // see 01 §6
    pub fn for_tests() -> Self;                         // 8 MiB / 1 / 1
}
```

## `totp`

```rust
pub struct Totp { /* parsed otpauth */ }
impl Totp {
    pub fn parse_uri(uri: &str) -> Result<Self, TotpError>;      // otpauth://totp/...  (hotp rejected); scheme/host case-insensitive, secret normalised (case, padding, spaces, dashes), no minimum secret length
    pub fn from_secret_base32(secret: &str) -> Result<Self, TotpError>;  // defaults SHA1/6/30
    pub fn code(&self, unix_secs: u64) -> String;
    pub fn seconds_remaining(&self, unix_secs: u64) -> u32;
    pub fn period(&self) -> u32;
    pub fn to_uri(&self) -> SecretString;
}
```

Supports SHA1/SHA256/SHA512, 6/7/8 digits, a period of 1–300 s (`MAX_PERIOD`; a URI outside that range is `InvalidUri`, a missing period is 30). Steam-style codes are out of scope.

## `generator`

```rust
pub struct PasswordSpec { pub length: usize, pub lower: bool, pub upper: bool, pub digits: bool, pub symbols: bool, pub exclude_ambiguous: bool }
pub struct PassphraseSpec { pub words: usize, pub separator: char, pub capitalize: bool, pub number: bool }
pub fn password(spec: &PasswordSpec) -> SecretString;    // guarantees ≥1 char from each enabled class; `length` is clamped up to `PasswordSpec::min_length()` (the enabled-class count), and with no class enabled it falls back to lowercase
pub fn passphrase(spec: &PassphraseSpec) -> SecretString; // EFF large wordlist, bundled via include_str!
pub fn generated_bits(spec: &PasswordSpec) -> f64;        // exact entropy of the generator's own uniform draws: log2(pool) × length (the UI generator preview uses this, not strength_bits)
pub fn generated_passphrase_bits(spec: &PassphraseSpec) -> f64; // log2(7776) × words (+ log2(10) with the digit)
pub fn strength_bits(pw: &str) -> f64;                    // log2 of the zxcvbn guess estimate for the first 100 characters (0 for empty, at most 64 because zxcvbn caps guesses at 2^64); used by the UI meter, the weak-password audit and the 50-bit master minimum. zxcvbn reads the clock (the current year once per process for date patterns, and a monotonic timer per call); these, plus the monotonic `Instant::now()` in `KdfParams::calibrate`, are the only clock reads in vault-core and the accepted exception to the no-I/O rule; `time` is built without local-offset so no tz or libc lookup; zip 9 pulls `nix`/`libc` into the graph but only its never-called extract paths use them.
```

Defaults: password 20 chars, all classes, exclude ambiguous. Passphrase 4 words, `-`, capitalize, number.

## `search`

```rust
pub struct Query<'a> { pub text: &'a str, pub tag: Option<&'a str>, pub favorites_only: bool }
pub fn search<'a>(vault: &'a UnlockedVault, q: &Query) -> Vec<&'a Item>;   // ranked, one-shot

pub struct SearchIndex;                                    // Default; Debug prints the item count only
impl SearchIndex {
    pub fn new() -> Self;
    pub fn build(vault: &UnlockedVault) -> Self;
    pub fn update(&mut self, vault: &UnlockedVault) -> usize;                  // items folded again
    pub fn search<'a>(&self, vault: &'a UnlockedVault, q: &Query) -> Vec<&'a Item>;
    pub fn title_key(&self, id: Uuid) -> Option<&str>;                         // title.to_lowercase()
    pub fn tag_keys(&self, id: Uuid) -> Option<impl Iterator<Item = &str>>;    // each tag.to_lowercase()
    pub fn clear(&mut self);
    pub fn len(&self) -> usize;
    pub fn is_empty(&self) -> bool;
}
```

Ranking: title prefix match > title substring > url host match > username or `Email`-kind field match > tag match > notes substring.

- Case-insensitive, Unicode-folded: the query is trimmed, then query and texts are folded the same way (NFKC, then lowercase).
- Field-name comparisons in search and export (e.g. the `username` field) are ASCII case-insensitive, because the app's templates store natural labels such as "Username" while importers and the CLI write lowercase names.
- Stable sort by folded title within rank; items with the same folded title stay in id order.
- Simple, no fuzzy library in v1.

`SearchIndex` keeps the folded texts the ranking reads for every live and trashed item, so a search through it does substring checks only. For every vault and query, `SearchIndex::search` returns exactly what `search` returns (the same items in the same order) when `update` has run since the vault last changed; an item the index does not hold yet is folded for that call only. `update` folds again only the items whose content changed and drops the entries of items that are neither live nor in the trash. An item's content is identified by a keyed 64-bit digest (the standard library's default hasher under a `RandomState` key of the index: a change detector, not a security primitive; a collision serves one item's earlier text to the search and nothing else) of its title, its tags and each field's kind, name and value, so an item whose text changed, by an edit, a merge, a restore or an import, is folded again, while a move to the trash or back changes no text and folds nothing. Titles and tags are folded at `update`; URL hosts, user names, e-mail values and notes are folded on the first query that reads past an item's title and then kept. Nothing is cut: a match anywhere in a value is found. Every folded text is held in `Zeroizing` and wiped when its entry or the index is dropped; neither the texts nor the digests are printed.

Stated limits of the index:
- The buffers freed while NFKC and lowercasing grow a string, and the hasher's state, are not wiped (as for the one-shot `search`).
- The first fold is paid once by the caller's thread: titles and tags at the first `update`, the other texts at the first query that reads past the titles. For the largest import (64 MiB of text) that is a wait of a second or two, once per content, where the one-shot form pays it at every call.
- After that a query still scans the folded text it reads, so its cost grows with the total text, at substring-search speed.
- The folded copies stay in memory while the index lives. NFKC can grow a text several times (U+FDFA becomes 33 bytes from 3), so text chosen for that can hold several hundred MiB for a 64 MiB import.
- `update` hashes every item's text at each call (tens of milliseconds at 64 MiB). `title_key` and `tag_keys` give the lowercase (not NFKC) title and tags the app's list orders and trash filter use. `search` is the one-shot form: it folds what the call reads and keeps nothing.

## `import` / `export`

```rust
pub fn import_csv(bytes: &[u8], mapping: &CsvMapping, device_id: Uuid, now: Millis) -> Result<Vec<Item>, ImportError>;
pub fn import_1pux(bytes: &[u8], device_id: Uuid, now: Millis) -> Result<Vec<Item>, ImportError>;        // zip + JSON

pub struct PlaintextExport(pub Vec<u8>);   // newtype so callers can't confuse it with vault bytes
pub fn export_csv(vault: &UnlockedVault) -> PlaintextExport;
```

### CSV cells

- **Injection guard.** `export_csv` prefixes a `'` to any cell starting with `=`, `+`, `-`, `@`, tab or carriage return (CSV-injection guard; a cell that is already a trigger behind quotes gets one more). `import_csv` strips exactly one leading `'` when a trigger follows it (behind zero or more further quotes), so an export round-trips.
- **Secrets are not guarded.** Password and TOTP cells are never guarded on export or stripped on import; only title, username, url and notes are, so a secret starting with a trigger reaches another password manager unaltered.
- **Visible columns.** The username, url and notes columns never take a field whose kind is sensitive (password, pin, one-time code, unknown) or a section: each takes the first non-sensitive field by its name-then-kind rule, else stays empty.
- **Password column.** The password column takes the first field named `password` of any kind, else the first password-kind field; whatever lands in the password or one-time-code column re-imports masked.
- **Stated consequence:** a masked field that only a visible column would have carried is in no column of the file (for example a password-kind field named "username" on an item that also has a field named "password").

### Import limits

- **Limits.** CSV and 1PUX imports fail with `ImportError::TooLarge` past 100 000 items or a 64 MiB import budget, before the vault save cap.
- **Budget.** The budget counts the imported text (titles, tags, field names, values, section titles once per field, kept history values) plus a fixed cost per element, close to its size in memory:
  - per item `size_of::<Item>()` + 64 bytes;
  - per field `size_of::<Field>()` + 64;
  - per tag 40;
  - per history entry `size_of::<HistoryEntry>()` + 16.
- **Per-item caps.** In an import an item may carry at most 10 000 fields and 1 000 tags, and an imported tag longer than 256 bytes as written in the source (`MAX_IMPORTED_TAG_LEN`, padding included) is dropped, not cut: it is neither copied nor charged and counts as one element toward the tag cap.
  - The app's editor and the CLI refuse a typed tag over the same 256 bytes (`item::MAX_TAG_LEN` and `item::tag_fits`).
  - vault-core does not enforce it in `insert` or `update`, because a peer or an older file may carry a longer tag and a refusal there would break merges.
- **When a charge is made.** Every charge is made before the element or copy it pays for is created, never once per finished item.
- **Small items only.** The item limit therefore holds only for small items: 100 000 title-only CSV rows still import, rows with two fields stop near 57 000 (measured: 57,456 rows of `a,b,c,,,` are accepted and one more is refused). The per-element charges use the sizes of `Item`, `Field` and `HistoryEntry`.
- **CSV columns.** A CSV record, header row included, may hold at most 1 000 columns, counted in one allocation-free pass over the raw bytes with the reader's own quoting rules before any record is built.
- **Error text.** `TooLarge` says which limit was passed: the item count, "the import is over its size budget of N MiB for the imported vault content (reached after K items)", "an item holds more than 10000 fields", "an item holds more than 1000 tags" or "a CSV row has more than 1000 columns"; never file content.
- **Column pre-scan.** The column pre-scan mirrors the csv reader as configured, and a random-input test asserts it gives the same widths as the reader:
  - a UTF-8 BOM skipped at offset 0 only;
  - `,` delimiter;
  - `"` opening a field only at its start, `""` inside quotes a literal quote;
  - no escape or comment byte;
  - `\r`, `\n` and `\r\n` end a record and blank lines produce none;
  - a last record without a newline still counts.
- **Measured peak heap** (release build), worst accepted and worst rejected import: CSV 128 MiB (one mapped cell near the 64 MiB file cap, held in the record buffer and once more as its copy; 60 to 83 MiB for ordinary shapes); 1PUX 95 and 96 MiB.

### Ids and times of imported items

Imported items get fresh ids, `modified_at = now` supplied by caller, `device_id` of the importer.

- `created_at` is the source's creation time when it has one (1PUX createdAt seconds; zero, negative or non-numeric → now), else now; CSV always now.
- No time read from a source file lies after the import: the only two source times, 1PUX `createdAt` and the password-history `time`, are clamped after conversion to milliseconds.
  - A `createdAt` that overflows or is in the future is `now`.
  - History entries dated after `now` get `now`, `now − 1`, … in their original order, stepping past stamps the item's other entries use, so each can be removed alone (`remove_history_entry` is keyed by stamp; `insert` also gives every entry its own id for `remove_history_entry_by_rev`).
  - A history time that is zero, negative or non-numeric stays 0 ("unknown, oldest") so it does not displace real entries from the ten kept.
  - In-range times are unchanged, and the imported history is in the normal form the merge keeps (sorted, no duplicate value-and-stamp pair).
- **Accepted:** the choice of the ten kept entries still uses the unclamped times, so more than ten future-dated entries in a hostile file displace real ones.

### KeePass

There is no KeePass (KDBX) import; a KeePass user exports to CSV and imports that.

### Masking on import

- **By value:** a text field whose value starts with `otpauth://` (any case, leading whitespace allowed) becomes a `password`-kind field in CSV and 1PUX. The value rule applies to a field of any kind except notes, one-time code and password, so a URL-typed field holding such a link is covered, and notes stay plain by design.
- **By name:** in 1PUX a field becomes a `password`-kind field too when its name, lowercased and split into words at non-alphanumeric characters,
  - is exactly `otp`,
  - contains `otp` together with `secret` or `seed`,
  - has a word ending in `otp` beside the word `key`,
  - has a word `totp`, `hotp`, `2fa`, `mfa` or `authenticator`,
  - has `tfa`, `two factor` or `2 factor` together with `secret`, `seed`, `key`, `code` or `codes`,
  - or has the word `recovery` or `backup` immediately followed by the word `code` or `codes` ("backup verification code" stays text).
- **Concealed username:** a 1PUX login field designated `username` whose `fieldType` is `"P"` (1Password's concealed type) is imported as a `password`-kind field still named `username`.
  - `fieldType` is matched trimmed and without regard to case, so a hand-made file's `"p"` or `" P "` is masked too.
  - `fieldType` is charged to the budget like every kept string.
- **Card numbers:** a value from a typed `creditCardNumber` field that the card rule would not mask in the finished item (`Item::is_card_number` false: a second number on a card, which is named `number (2)`, or a number on an item that is not a card) is imported as a `pin`-kind field, while the one the rule covers stays `text` as the card template makes it.
- **SSH keys and passwords:** a 1PUX `sshKey` is imported as a `password`-kind field and `details.password` of a Password-category item is read into one when no login field supplied it.

### 1PUX

- **Archive size.** The app reads archives up to 1 GiB on a background thread (CSV up to 64 MiB). The archive as a whole is not otherwise bounded by core.
- **Central directory.** `import_1pux` reads the archive's End of Central Directory record itself before opening it and refuses, with `ImportError::TooLarge`, an archive that declares more than 10 000 entries or a ZIP64 central directory. The scan covers zip's own 65 572-byte search window plus a 1 KiB margin, and the entry count the zip reader actually resolved is checked against the same cap again once the archive is open.
- **Size of `export.data`.** `export.data` is then bounded at 16 MiB from its declared size before inflation and again while inflating. A real export's `export.data` is a few MB since attachments are separate entries.
- **Typed reading.** `export.data` is read into typed structures that name only the keys the importer uses, so everything else in the JSON is skipped without being built.
- **One item at a time.** Items are mapped one at a time, only one item's typed tree is alive at a time, and everything it keeps is charged while it is read: every kept string before it is copied, and the tree's strings stay charged beside their copies while the item is converted, so converted items, the tree and the item being built never exceed the budget together.
- **Element caps.**
  - The elements of all `loginFields` and section `fields` lists of an item count toward ONE cap of 10 000, whatever their type.
  - Sections cap at 10 000 and tags at 1 000 (999 from the source, since the template tag takes one).
  - An element that is not an object (a tag that is not a string) is counted and skipped without building anything, and the import fails at the element that passes a cap.
- **Field values.** A field's `value` may use 10 000 nodes while it is read, and when its object ends only the chosen entry survives, as text. The entry chosen is the first in document order and a composite value keeps document order, whatever serde_json features the build enables.
- **Repeated keys.** A repeated JSON key takes its last value and the earlier value's charges and counts are released first, so a repeated list never holds two lists' worth. A repeated `items`, `vaults` or `accounts` also drops the items already converted from the earlier list.
- **Password history** keeps the ten newest entries as it streams.
- **Accepted edges:** because text is charged twice while an item converts, an import within about one item's size of the budget can be refused although its result would fit.
- **Errors.** No import error text, CSV or 1PUX, includes secret values or content of the imported file.
  - 1PUX errors are fixed texts and never carry the ZIP or JSON parser's message.
  - A CSV parse failure (`ImportError::Csv`) carries the `csv` crate's message, which names positions only (record, line, field, byte).
- **Zeroizing.** The 1PUX parser's transient and unprotected allocations are not guaranteed to be zeroized.

## Behavioural guarantees (write tests for each)

1. `parse(serialize(v)).unlock(pw) == v` for any `v` (item-wise equality, nonces differ).
2. Two `serialize()` calls produce different bytes (nonces) but equal items.
3. `unlock` with wrong password → `WrongPassword`, and timing does not depend on which byte is wrong (no early-exit comparisons; AEAD does this for us — just don't add your own).
4. Flipping any byte in any item `ct` → `Tampered(Item(id))`.
5. Removing an item record → `Tampered(Manifest)`.
6. Replacing an item record with the same item's record from an older serialize → `Tampered(Manifest)`. This holds across merges too:
   - The manifest binds `(id, modified_at)`, so `merge_from` never saves a record under a pair that an earlier record with different bytes used, whether the peer's record in the sync folder or our own pre-merge record in a backup or the previous file.
   - For an id on both sides the merged result is compared with both input records (content, stamps, `device_id` and `created_at`):
     - equal to ours → unchanged;
     - equal to theirs with `theirs.modified_at > ours.modified_at` → theirs' record is adopted verbatim, stamp included;
     - otherwise (a record neither side wrote, or theirs' record at a stamp equal to ours) → stamped `max(ours.modified_at, theirs.modified_at) + 1`.
   - Equal stamps are systematic (every write stamps `max(now, prev + 1)` and the restamp produces them), so the equal-stamp branch is part of the guarantee.
   - This covers a live item resurrecting over a stripped tombstone with a higher stamp, an attachment reorder, and a `created_at` carry (which restamps and reports `updated`; it is not carried silently).
   - The manifest entry also carries SHA-256 of the record's nonce and ciphertext (01 §4), so the guarantee does not rest on stamps alone: a record can be replaced only by its own bytes, including after two devices merged different versions of each other's file at the same time and both stamped `max + 1`.
   - Record-level plaintext unknown keys (the ItemRecord `extras` the manifest binds, 01 §4) are part of the comparison, as canonical CBOR, so a merge that only takes the peer's record keys restamps and reports `updated` (03 §5 "Record-level unknown keys").
7. Moving an item record into a different vault file → `Tampered(Item(id))`.
8. `change_password` leaves `vault_key` unchanged (item ciphertexts are re-serialized with fresh nonces) — verify by unlocking with an `enclave` slot added before the change.
9. `delete` then `merge_from` an older copy that still has the item → item stays deleted.
10. `generator::password` with `symbols: true, length: 4` still contains one of each enabled class.
11. A header at 5 without `slots_modified_at` (the committed `v5-unstamped.vault`; `tests/unstamped_v5.rs`):
    - it opens on every path with every slot;
    - a merge never adopts a peer header without the stamp, while an unstamped ours adopts a stamped peer's;
    - the first save stamps it 1 and changes nothing else;
    - without the key a stamp can be neither removed nor added (`Tampered(Manifest)`).
