# 02 — `vault-core` public API

Pure library. No I/O, no async, no platform crates, no globals (one exception: `generator.rs` keeps the parsed EFF wordlist in a `static` `OnceLock` cache; it holds no secrets and no state that affects results). (spec aligned to code 2026-11-19) `#![forbid(unsafe_code)]`.

Dependencies (all RustCrypto / well-known): `argon2`, `chacha20poly1305`, `hkdf`, `hmac` (direct since 2026-12-04 for `local_state_mac`, 01 §3; already in the tree through `hkdf`), `sha2`, `rand` (`OsRng` only), `zeroize`, `secrecy`, `ciborium`, `serde`, `uuid` (v4, serde), `totp-rs`, `unicode-normalization`, `thiserror`, `csv`, `zip`, `serde_json`, `zxcvbn`. Nothing else without a reason in the PR. (The optional `keepass` dependency and the `kdbx` feature were removed on 2026-11-29 with KeePass import, owner decision.)

## Module layout

```
vault_core
├── format      parse / serialize bytes ↔ structs       (01-vault-format.md)
├── crypto      kdf, wrap/unwrap, aead helpers, hkdf    (private, re-exported minimally)
├── vault       LockedVault, UnlockedVault              (the main API)
├── item        Item, Field, FieldKind, builders
├── merge       three-way-free LWW merge               (03-sync.md §5)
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
    // no `kind`: categories were removed on 2026-10-30; templates add a tag (#login, #note, #card, #identity) instead
    pub title: String,
    pub deleted_at: Option<Millis>,
    pub device_id: Uuid,
    pub favorite: bool,
    pub tags: Vec<String>,
    pub icon: Option<ItemIcon>,  // v1.2; app-interpreted, set through `update` (which restamps)
    pub created_at: Option<Millis>,  // v1.3; Item::new sets Some(now); merge keeps the minimum; not part of "changed"
    pub title_modified_at: Option<Millis>,      // per-attribute stamps (01 §4, 2026-10-31); None reads as modified_at
    pub favorite_modified_at: Option<Millis>,
    pub tags_modified_at: Option<Millis>,
    pub icon_modified_at: Option<Millis>,
    pub fields: Vec<Field>,
    pub history: Vec<HistoryEntry>,   // HistoryEntry { value, replaced_at, field_id: Option<Uuid>, rev: Option<Rev> }; no extras; `rev` is Some for every entry of a vault at 5, None below
    pub removed_history_ids: Vec<HistoryTombstone>,   // format 5: HistoryTombstone { rev, removed_at }, deletion markers by entry id (01 §4); empty below 5
    pub attachments: Vec<AttachmentRef>,   // v1.1; sorted by (added_at, id)
    pub removed_attachments: Vec<AttachmentTombstone>,   // AttachmentTombstone { id, removed_at }; no extras
    pub removed_history: Vec<Millis>,   // replaced_at stamps of deleted history entries (01 §4)
    pub removed_fields: Vec<FieldTombstone>,   // FieldTombstone { id, removed_at }; no extras; 03 §5
    pub extras: Extras,   // unknown ItemPlain keys, preserved (01 §9)
    pub modified_at: Millis,
}

pub struct ItemIcon { pub kind: String, pub value: String, pub color: Option<String>, pub extras: Extras }   // Clone, PartialEq, Debug; nothing secret; 01 §4

pub struct Field {
    pub id: Uuid,                // stable identity (2026-10-31); random v4 from Field::new; derived for version 1 files (01 §9)
    pub name: String,            // a label: not unique within an item, may be empty
    pub kind: FieldKind,         // Copy; `Other` for unknown; `is_sensitive()` = Password | Pin | Totp | Other (Section is never sensitive); ALL has 10 entries incl. Pin (2026-11-15) and Section
    pub kind_raw: Option<String>,// as on Item
    pub value: SecretString,     // secrecy; Display is redacted
    pub modified_at: Millis,
    pub section: Option<String>,
    pub icon: Option<String>,    // 2026-11-07; app-interpreted symbol name (01 §4; any identifier of the bundled Lucide catalog since 2026-11-16, e.g. "KeyRound"); nothing secret; None when absent; Field::new sets None
    pub rev: Option<Rev>,        // format 5: id of the current value (01 §4); assigned by the vault, never taken from a caller; None below 5
    pub prior: Vec<(Rev, Millis)>,   // format 5: lineage, at most 32 (`vault::LINEAGE_CAP`); empty below 5
    pub extras: Extras,          // unknown field keys, preserved (01 §9)
}

pub struct Rev(/* 16 bytes, wiped on drop */);   // format 5 value id: `Clone`, `Eq`, `Ord`, `Hash`; `Debug` redacted, no `Display`; `Rev::random()`, `Rev::from_bytes`; a derived one is a hash of a secret value, so it is never shown, logged or exported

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
    pub fn unlock_with_key(&self, key: &VaultKeyHandle, device_id: Uuid) -> Result<UnlockedVault, VaultError>;  // vault-sync only. A tag failure before any record authenticates is settled by opening the manifest with the same key: Tampered(Item(id)) if it opens, WrongPassword if not; a vault with no items reports a failing manifest as WrongPassword (nothing to probe). After one record authenticates every failure is Tampered. Guarantee 4 holds on this path (bug hunt 2026-11-21 L1)
}
```

`unlock` tries every `password` slot. Argon2 runs once per unlock: the KEK is derived once and tried against every `password` slot, so extra slots cost only an AEAD unwrap each. (spec aligned to code 2026-11-19)

## `UnlockedVault`

```rust
impl UnlockedVault {
    pub fn create(password: &SecretString, kdf: KdfParams, device_id: Uuid) -> Self;

    // read
    pub fn vault_id(&self) -> Uuid;
    pub fn items(&self) -> impl Iterator<Item = &Item>;              // excludes tombstones
    pub fn items_including_deleted(&self) -> impl Iterator<Item = &Item>;
    pub fn get(&self, id: Uuid) -> Option<&Item>;

    // write — every mutation stamps modified_at = `max(now, previous + 1)` (strictly advancing, so a skewed clock still beats the copy it edited) and device_id = self.device_id (spec aligned to code 2026-11-19)
    pub fn insert(&mut self, item: Item, now: Millis) -> Uuid;   // panics where `try_insert` errs; at format 5 that includes an id the vault already holds ("Also exported" below); production callers use `try_insert` (2026-12-21)
    pub fn update<F: FnOnce(&mut Item)>(&mut self, id: Uuid, now: Millis, f: F) -> Result<(), VaultError>;   // format 5: ids come from the item as it was, never from `f`; a changed value gets a fresh `rev` and, for a field that was a password or PIN, a history entry under the old `rev`; markers and legacy stamps cannot be changed by `f`; an entry `f` removes goes without a marker (design §4, Revision 4)
    pub fn set_field(&mut self, id: Uuid, field_id: Uuid, value: SecretString, now: Millis) -> Result<(), VaultError>;        // by field id (2026-10-31); format 5: the field is stamped `stamp(now, field.modified_at)` with no stamp walk and no exhaustion error; the value already there restamps the field and records nothing
    pub fn set_field_named(&mut self, id: Uuid, name: &str, value: SecretString, now: Millis) -> Result<(), VaultError>;  // first non-Section field matching the name ASCII case-insensitively; FieldNotFound / AmbiguousField
    pub fn remove_field(&mut self, id: Uuid, field_id: Uuid, now: Millis) -> Result<(), VaultError>;   // writes a removed_fields marker
    pub fn upgrade_format(&mut self, password: &SecretString, now: Millis) -> Result<(), VaultError>;   // to the current version (5; ids of existing values are derived, nothing is restamped, `docs/format-5-design.md` §6); drops non-password slots and, from below 3, every unknown key the old file did not authenticate (01 §9, 2026-11-27); stamps the header at its own `slots_modified_at` + 1 whatever `now` is (1 for a header that never had a stamp; owner decision 2026-12-21: an upgrade changes no key and no password and must not outrank a later change made elsewhere; two upgrades of one file tie on the stamp and the device id decides, 03 §5; `now` is unused and kept for the callers); no-op when current
    pub fn delete(&mut self, id: Uuid, now: Millis) -> Result<(), VaultError>;    // tombstone, keeps id AND content (the item moves to Recently Deleted; 2026-11-03)
    pub fn recover(&mut self, id: Uuid, now: Millis) -> Result<(), VaultError>;   // clears deleted_at on a tombstone that still has content; restamps (03 §5: a later edit resurrects). Err on unknown id, a live item, or a stripped tombstone
    pub fn delete_permanently(&mut self, id: Uuid, now: Millis) -> Result<(), VaultError>; // strips a tombstone (see below) and restamps so it wins the merge; Err on unknown id or a live item
    pub fn expire_deleted(&mut self, cutoff: Millis, now: Millis) -> usize;       // strips every tombstone with content whose deleted_at < cutoff, restamping each; returns how many. Idempotent
    pub fn deleted_items(&self) -> impl Iterator<Item = &Item>;                    // tombstones that still have content (the Recently Deleted list)
    pub fn purge_tombstones_older_than(&mut self, cutoff: Millis) -> usize;   // at format 5 also drops id markers (`removed_history_ids`) with `removed_at < cutoff`, with the same trade-off; it changes records without restamping them, so the next merge with an unpurged copy restamps and brings the markers back; no production caller in any crate (design Revision 4)
    pub fn remove_history_entry_by_rev(&mut self, id: Uuid, rev: &Rev, now: Millis) -> Result<(), VaultError>;   // format 5 (2026-12-18): deletes the one entry whose id is `rev` by a marker in `removed_history_ids` and restamps the item; for an entry written before format 5 the field-form id of its value is marked too, which removes every derived record of that value in that field (design §6, rule of 2026-12-19); `Malformed` for an unknown item, an unknown entry (every call below 5), or an entry that is its field's current value; nothing changed on error. `remove_history_entry` (by stamp) at 5 deletes every deletable entry at that stamp and refuses only when the current value is all there is; `clear_history` at 5 marks every entry but a current value. No write applies a marker cap
    // Format 5 (FORMAT_VERSION since 2026-12-19): `Item::is_current_value(&self, entry: &HistoryEntry) -> bool` (2026-12-19) says whether a history entry is the value its live field holds now (the entry names the field and carries both the field's value id and its value) and not a past one; a list of past values leaves such an entry out, and `remove_history_entry_by_rev` refuses exactly those entries. Always false below format 5, where nothing has an id. History rows are told apart by the entry's `rev` (compared and hashed, never shown). Importers and `export_csv` know no id: an imported item gets its ids from `insert`, and an id the vault already holds is refused there, not replaced.

    // keys
    pub fn change_password(&mut self, old: &SecretString, new: &SecretString, kdf: KdfParams, now: Millis) -> Result<(), VaultError>;   // stamps the header (01 §2)
    pub fn add_enclave_slot(&mut self, kek: &SecretVec<u8>, now: Millis) -> Uuid;   // panics at the 256-slot cap (01 §1); callers use the `try_` form
    pub fn try_add_enclave_slot(&mut self, kek: &SecretVec<u8>, now: Millis) -> Result<Uuid, VaultError>;   // `Malformed` at 256 slots, vault unchanged (2026-11-30)
    pub fn add_passkey_slot(&mut self, kek: &SecretVec<u8>, credential_id: Vec<u8>, prf_salt: [u8; 32], rp_id: String) -> Uuid; // 01 §2; not implemented; not in the code as of 2026-11-19
    pub fn remove_slot(&mut self, id: Uuid, now: Millis) -> Result<(), VaultError>;   // refuses to remove last password slot
    pub fn rotate_vault_key(&mut self, password: &SecretString, now: Millis) -> Result<(), VaultError>;
    pub fn change_password_and_rotate(&mut self, old: &SecretString, new: &SecretString, kdf: KdfParams, now: Millis) -> Result<(), VaultError>;   // one atomic step (01 §3, L-29): verifies `old`, then a new vault key wrapped only under `new` in one fresh password slot per password slot the header had; enclave, recovery and opaque slots dropped; a vault below version 4 is first moved to the current version, 5 since 2026-12-19 (01 §9), and a vault at 4 or 5 keeps its version; header stamped once; two Argon2 runs; on any error the vault is exactly as before

    // attachments (01 §4 "Attachments"); refs only — blobs are sealed/opened by `attachment::{seal, open}` and stored by vault-sync
    pub fn add_attachment_ref(&mut self, item: Uuid, r: AttachmentRef, now: Millis) -> Result<(), VaultError>;
    pub fn remove_attachment_ref(&mut self, item: Uuid, id: Uuid, now: Millis) -> Result<(), VaultError>;
    pub fn attachment_ids(&self) -> impl Iterator<Item = Uuid>;     // all items incl. tombstones, for orphan cleanup
    pub fn attachment_refs(&self) -> impl Iterator<Item = (Uuid, &AttachmentRef)>;   // (item id, ref) for every reference, live items and tombstones that still hold refs; for re-sealing (03 §1.2)
    pub fn replace_attachment_refs(&mut self, swaps: &[(Uuid, Uuid, AttachmentRef)], now: Millis) -> Result<(), VaultError>;   // (item, old attachment id, new ref): for each, the old ref is removed with a removal marker and the new ref added, and an item icon of kind "image" whose value is the old id is pointed at the new one; one stamp per item; works on tombstones that still hold the ref (their `deleted_at` is untouched and they stay in the trash); all or nothing: an unknown item, a missing old id, an invalid new ref, or a new id equal to any reference or removal-marker id anywhere in the vault or to another new id in the call leaves the vault unchanged. Each touched item is stamped once at `max(stamp(now, previous), added_at of every ref removed from it)`, the markers get that stamp as `removed_at`, and a new ref's `added_at` is lowered to it if it was higher (the same clamp `add_attachment_ref` applies; a lower one, the original date, is kept); the caller supplies the complete new ref, unknown keys included
    pub fn replace_attachment_refs_and_rotate(&mut self, swaps: &[(Uuid, Uuid, AttachmentRef)], old: &SecretString, new: Option<&SecretString>, kdf: Option<KdfParams>, now: Millis) -> Result<(), VaultError>;   // 03 §1.2 phase 3: the swap and the rotation (with the password change when `new` is given) as ONE all-or-nothing step; `swaps` must be exactly `attachment_refs()`, each once, else `VaultError::ResealRefused(ResealRefusal { Missing | Unknown | Duplicate })`; empty only without references (security review 2026-12-04 I-35)

    // merge (03-sync.md)
    pub fn merge_from(&mut self, other: &UnlockedVault) -> Result<MergeReport, VaultError>;   // Err on a different vault_id; two vaults below 5 merge by the frozen format 4 rules, any other pair by the format 5 rules (design §4, Revision 4) with a result at 5 (a vault below 5 adopts 5 as `upgrade_format` would; a peer below 5 is read as format 5 holds it); also `Malformed` when ours is below 5 and the format 5 peer's header carries no stamp; nothing changed on any error
    pub fn merged_item(&self, other: &UnlockedVault, id: Uuid) -> Option<Item>;   // format 5 (2026-12-18): the item `merge_from(other)` would leave, by the rules the two versions call for, computed without merging (vault-sync's attachment copy set, 03 §6); it differs from the saved record in its stamp (`merge_from` restamps a new record past both) and in unwritten attribute stamps; it does not apply the `StaleKeyEpoch` refusal. `merge::merge_items` stays the format 4 rules
    // Format 5 (FORMAT_VERSION since 2026-12-19): `VaultError::StaleKeyEpoch` (typed 2026-12-19, no payload) when the two format versions differ and the vault at the newer one carries the lesser `key_epoch`, or (owner decision 2026-12-21, security review W2) the two `key_epoch`s are equal and the two vaults run on different vault keys (compared through `local_state_tag` of the two unlocked vaults, 01 §3: equal exactly when the keys are, public by design; no header field can say it, since a password change, an upgrade or a slot change rewrites the slot set over one unchanged key), in either direction; nothing is changed. Not a damaged file: the vault at the OLDER format version is upgraded first (`upgrade_format`), then the merge goes through, by the epoch in the first case and by the ordinary header rule of one version (later `slots_modified_at`) in the second. Two vaults on one key at two versions merge as before (the upgrade of a twin, a password or slot change without a rotation, a rotation both have seen), and two vaults at one version are never refused. 01 §7 lists the variant.
    pub fn restore_content_from(&mut self, backup: &UnlockedVault, source: RestoreSource, now: Millis) -> Result<RestoreReport, VaultError>;   // 03 §4 (2026-12-02): the items of an older file of this vault as a change made now, each item under max(now, newest stamp of that item in either vault + 1); header, slots, KDF, key_epoch and key untouched; all or nothing; Err on another vault_id, on SameKey with another key, or when an item the backup holds already carries the greatest stamp
    // Since 2026-12-11 (security review 2026-12-11 L-63, 03 §4): "newest stamp of that item" and the `StampExhausted` refusal count the item, attribute, field, field-marker and attachment stamps only, never the stamps of history entries or of deleted-history markers; a history entry the restore adds takes the first free stamp from the restore stamp on; `RestoreReport.stamp` is the greatest stamp the restore WROTE (it no longer carries over a greater history stamp from the backup).
    // Format 5 (2026-12-18; design §4 "Restore", Revision 4): this vault's version decides. A backup at 5 into a vault below 5 is `UnsupportedVersion(5)`, nothing changed; a backup below 5 is read as a merge reads an older peer. At 5 entries, id markers and legacy stamps are the union of both copies with their ids, so an entry deleted here stays deleted; a changed value gets a fresh `rev` descending from the current one and the replaced password or PIN is recorded at the restore stamp `t` (no stamp walk, the newest entry of its field); an unchanged value keeps `rev` and `prior`; a field this vault does not hold (or an item stripped or absent here) starts a new lineage, while a copy in the trash counts as held; no marker cap. The history-stamp rules of the next line apply below 5 only.
    // RestoreSource { SameKey, OtherKey }: SameKey refuses a backup under another vault key (compared through `local_state_tag`, which is public by design and derived in memory, never read from the file); OtherKey is the caller's assertion that the file is this vault's own backup from before a key replacement and that the user asked for it, and then neither an attachment reference nor a record-level unknown key from under the earlier key is brought back. RestoreReport { restored, revived, trashed, unchanged, stamp }: counts, and the greatest stamp written or carried over from the backup.
    // Caller duties: pass the backup fresh from `unlock` (same contract as merge_from), from a regular non-symlink file directly in this vault's own local backups folder; save at once after Ok. Attachments of a restored item: the backup's references by id; a reference the current item marks removed cannot return, and the current reference that replaced it in a re-seal (same item; equal name, size, `added_at` and unknown keys) is kept instead, an image icon following it when the match is unique.
    // Refusals are typed (2026-12-02): VaultError::RestoreRefused(RestoreRefusal { OtherVault, OtherKey, StampExhausted }); merge_from keeps Malformed("vault_id mismatch"). 01 §7's error list carries this variant and `ResealRefused` (spec aligned to code 2026-12-07; this said the amendment was pending).
    pub fn local_state_mac(&self, msg: &[u8]) -> [u8; 32];   // 01 §3 (owner decision 2026-12-04): HMAC-SHA256 under local_state_mac_key; msg is opaque bytes and must start with the caller's fixed ASCII label; changes on rotation; not a secret
    pub fn verify_local_state_mac(&self, msg: &[u8], mac: &[u8]) -> bool;   // constant time (hmac `verify_slice`); false for any length but 32

    // out
    pub fn serialized_len(&self) -> usize;   // 2026-12-06: exactly `serialize().len()` for the current state, by adding up encoded lengths: no key use, no encryption, no copy of the items; shares the writer's builders, and `serialize` checks the two agree in debug builds
    pub fn serialized_len_with(&self, extra: &[Item], now: Millis) -> Result<usize, VaultError>;   // exactly the length after `try_insert(item, now)` of each item in order, or the first error `try_insert` would give, with nothing mutated; the same number for any `now` ≥ 2^32 as long as no stamp inside the given items is below 2^32 (a smaller stamp encodes shorter; corrected 2026-12-11, security review 2026-12-11 I-42); for callers that must refuse an insert that would pass a size cap before making it (the app's import check, scan 2026-12-05 finding 13)
    pub fn serialize(&self) -> Vec<u8>;    // fresh nonces every call; never fails; a never-stamped header is written stamped with 1 (01 §2, L-02)
    pub fn device_id(&self) -> Uuid;
    pub fn local_state_tag(&self) -> [u8; 32];   // 01 §3 (L-39): HKDF of the vault key under its own label; for applications to tell this vault from another file with the same vault_id; not a key, never written to the vault file; changes on rotation
    pub fn key_epoch(&self) -> u64;              // 01 §2 (version 4): 0 below version 4
}

pub struct MergeReport { pub added: usize, pub updated: usize, pub deleted: usize, pub unchanged: usize, pub header_updated: bool }
```

`now` is always passed in — the core never calls the clock. Tests pass fixed values.

`set_field` on a `password`- or `pin`-kind field (pin since 2026-11-15, owner decision: PINs keep the history disclosure) pushes the previous value onto `history` (cap 10; at format 5 ten per field, under the old value's `rev`).

`update` recomputes `item.modified_at = max(stamp(now, previous), all field.modified_at, attribute stamps, deleted_at, new markers)` after `f` runs, where `stamp(now, prev) = max(now, prev + 1)`; `recover` and a strip use the same stamp floored past `deleted_at` as well as `modified_at`. (spec aligned to code 2026-11-19) It diffs fields by id against the pre-call copy: a field whose name, kind, value or section changed without a bumped `modified_at` is bumped to `now` (a rename is an edit, not a delete + add); an id that vanished gets a `removed_fields` marker stamped `now`; a re-added id is stamped past its marker and the marker dropped; a duplicate id within an item is rejected and the item restored. `Item::field(name)` returns the first non-Section field whose name matches ASCII case-insensitively (an empty name never matches); `Item::field_by_id(id)` is the identity lookup.

**Recently Deleted (2026-11-03).** `delete` keeps the whole item under its tombstone: fields, history, attachment refs, extras and the removal markers. Such a tombstone is "in the trash". **Stripping** a tombstone empties `fields`, `history`, `attachments`, `removed_fields`, `removed_attachments`, `removed_history` and `extras`, keeps `id`, `title`, `tags`, `favorite`, `icon`, `created_at`, `deleted_at` and the per-attribute stamps, and restamps `modified_at = stamp(now, previous)` with `device_id = self.device_id`, so the stripped version wins the whole-item merge of two tombstones (03 §5) and the content disappears on every device. `Item::has_content()` is true when any of the emptied lists is non-empty. The retention window is the caller's (`vault-app` uses 30 days from `deleted_at`); the core only exposes `expire_deleted(cutoff, now)`. A stripped tombstone is what every tombstone was before 2026-11-03; the format is unchanged (01 §4: fields may be empty on a tombstone) and `FORMAT_VERSION` does not change. `purge_tombstones_older_than` is unchanged and still unused by the app. Trash membership (bug-hunt L1, 2026-11-06): a tombstone is *in the trash* when `Item::is_trashed()`: `deleted_at` is set and the tombstone either still has content or has not been restamped since the delete (`modified_at <= deleted_at`). `delete` leaves `deleted_at == modified_at`; a strip (and a recover) restamps strictly past `max(modified_at, deleted_at)`, which is what removes a content-less (title-only) tombstone from the trash even when a peer crafted `deleted_at` ahead of `modified_at`. `deleted_items`, `recover` (Err on unknown id, a live item, or a tombstone not in the trash), `expire_deleted` and the delete-on-stripped no-op all use `is_trashed`; `has_content` only describes what a strip removes. Known residuals: an equal-stamp cross-device delete tie leaves a title-only tombstone stripped on the merging side (the 03 §5 bump, symmetric since 2026-11-26: the peer's tombstone is taken at a stamp our own record used, so it is restamped past `deleted_at`); tombstones written before 2026-11-03 count as trashed until the first sweep.

## Also exported (2026-11-19, verified against `lib.rs` and the modules; names only)

- `LockedVault`: `header`, `slots`
- `UnlockedVault`: `create_with_created_at`, `set_device_id`, `export_vault_key` (feature `sync`), `header`, `header_extras_mut`, `try_insert` (inserts; in a vault at format 5 an id the vault already holds, live, in the trash or as a stripped shell, is REFUSED with `Malformed("item <id> is already in the vault; change it through update")` and nothing changes, since an item is changed through `update`, which keeps the ids of its values; in a vault below 5 it REPLACES that item as before; `serialized_len_with` gives the same refusal or counts the replacement the same way; importers always pass fresh ids; spec aligned to code 2026-12-07, bug hunt N-2, and 2026-12-19 for format 5), `remove_history_entry`, `clear_history`, `add_enclave_slot_with_created_at`, `slots`
- `VaultKeyHandle::duplicate` (feature `sync`); `MergeReport::changed`
- `merge`: `merge_items`, `item_eq`
- `item` (2026-12-06): `Item::is_card()` (the `card` tag, compared by `tag_matches`, or the legacy `kind: card` extra), `Item::is_card_number(&Field)` (in a card item, a field named `number`, ASCII case-insensitive, whose kind is not sensitive and not Section: the card rule of 05 §2.3, one copy for the app and the CLI), and `item::tag_matches(a, b)` (trimmed, case-insensitive tag comparison with whole-string lowercasing when a side contains "Σ"; since 2026-12-11, security review M-10, it first returns false when the trimmed byte lengths differ by more than a factor of 9, which no pair that matches can do, so a multi-megabyte tag is not lowercased against a short one; trimming itself is still a linear scan of each tag); pure string and type checks, no values read
- `vault`: `HISTORY_CAP`, `ATTACHMENT_TOMBSTONE_CAP`, `FIELD_TOMBSTONE_CAP`, `LINEAGE_CAP` (32, format 5)
- format 5 types (2026-12-15): `Rev`, `HistoryTombstone`; `format::VALUE_ID_VERSION` (5, the version from which the format 5 rules apply)
- `kdf`: `MAX_T_COST`, `MAX_P_COST`, `MAX_M_COST_KIB`, `KdfParams::validate` (01 §2 range); `KdfParams::below_recommended()` is true below 64 MiB or 3 passes (the least `calibrate` produces); it is advisory and `validate` does not enforce it (security review 2026-11-26 L-20)
- `generator`: `STRENGTH_SCORED_CHARS`, `PasswordSpec::min_length`
- `attachment`: `new_ref`, `validate_ref`, `chunk_count`, `blob_file_name`, `CHUNK_SIZE`, `MAX_ATTACHMENT_SIZE`, `ATTACHMENT_VERSION`, `AttachmentError`
- the `format` module (`Header`, `KeySlot`, `OpaqueSlot`, `Slot`, `SlotKind`, `MAGIC`, `FORMAT_VERSION`)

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

Supports SHA1/SHA256/SHA512, 6/7/8 digits, a period of 1–300 s (`MAX_PERIOD`; a URI outside that range is `InvalidUri`, a missing period is 30; security review 2026-11-26 I-14, 2026-11-27: an unbounded period made an effectively static code). Steam-style codes are out of scope.

## `generator`

```rust
pub struct PasswordSpec { pub length: usize, pub lower: bool, pub upper: bool, pub digits: bool, pub symbols: bool, pub exclude_ambiguous: bool }
pub struct PassphraseSpec { pub words: usize, pub separator: char, pub capitalize: bool, pub number: bool }
pub fn password(spec: &PasswordSpec) -> SecretString;    // guarantees ≥1 char from each enabled class; `length` is clamped up to `PasswordSpec::min_length()` (the enabled-class count), and with no class enabled it falls back to lowercase (2026-11-19)
pub fn passphrase(spec: &PassphraseSpec) -> SecretString; // EFF large wordlist, bundled via include_str!
pub fn generated_bits(spec: &PasswordSpec) -> f64;        // exact entropy of the generator's own uniform draws: log2(pool) × length (2026-11-17; the UI generator preview uses this, not strength_bits)
pub fn generated_passphrase_bits(spec: &PassphraseSpec) -> f64; // log2(7776) × words (+ log2(10) with the digit)
pub fn strength_bits(pw: &str) -> f64;                    // log2 of the zxcvbn guess estimate for the first 100 characters (0 for empty, at most 64 because zxcvbn caps guesses at 2^64); used by the UI meter, the weak-password audit and the 50-bit master minimum. Replaced the naive pool×length estimate 2026-11-17 (owner decision, strength-meter cliffs). zxcvbn reads the clock (the current year once per process for date patterns, and a monotonic timer per call); these, plus the monotonic `Instant::now()` in `KdfParams::calibrate`, are the only clock reads in vault-core and the accepted exception (spec aligned to code 2026-11-19) to the no-I/O rule; `time` is built without local-offset so no tz or libc lookup; zip 9 pulls `nix`/`libc` into the graph but only its never-called extract paths use them.
```

Defaults: password 20 chars, all classes, exclude ambiguous. Passphrase 4 words, `-`, capitalize, number.

## `search`

```rust
pub struct Query<'a> { pub text: &'a str, pub tag: Option<&'a str>, pub favorites_only: bool }
pub fn search<'a>(vault: &'a UnlockedVault, q: &Query) -> Vec<&'a Item>;   // ranked
```

Ranking: title prefix match > title substring > url host match > username or `Email`-kind field match > tag match > notes substring. Case-insensitive, Unicode-folded. Field-name comparisons in search and export (e.g. the `username` field) are ASCII case-insensitive (2026-10-31), because the app's templates store natural labels such as "Username" while importers and the CLI write lowercase names. Stable sort by `title` within rank. Simple, no fuzzy library in v1.

## `import` / `export`

```rust
pub fn import_csv(bytes: &[u8], mapping: &CsvMapping, device_id: Uuid, now: Millis) -> Result<Vec<Item>, ImportError>;
pub fn import_1pux(bytes: &[u8], device_id: Uuid, now: Millis) -> Result<Vec<Item>, ImportError>;        // zip + JSON

pub struct PlaintextExport(pub Vec<u8>);   // newtype so callers can't confuse it with vault bytes
pub fn export_csv(vault: &UnlockedVault) -> PlaintextExport;
```

`export_csv` prefixes a `'` to any cell starting with `=`, `+`, `-`, `@`, tab or carriage return (CSV-injection guard; a cell that is already a trigger behind quotes gets one more). `import_csv` strips exactly one leading `'` when a trigger follows it (behind zero or more further quotes), so an export round-trips. (spec aligned to code 2026-11-19) Password and TOTP cells are never guarded on export or stripped on import; only title, username, url and notes are, so a secret starting with a trigger reaches another password manager unaltered (security review 2026-11-26 L-17). The username, url and notes columns never take a field whose kind is sensitive (password, pin, one-time code, unknown) or a section: each takes the first non-sensitive field by its name-then-kind rule, else stays empty (security scan 2026-12-05 finding 34, owner decision 2026-12-07: a masked field named "username", "URL" or "notes" was exported in that column and came back from a re-import as plain text). The password column is unchanged: the first field named `password` of any kind, else the first password-kind field; whatever lands in the password or one-time-code column re-imports masked. Stated consequence: a masked field that only a visible column would have carried is in no column of the file (for example a password-kind field named "username" on an item that also has a field named "password"). CSV and 1PUX imports fail with `ImportError::TooLarge` past 100 000 items or a 64 MiB import budget, before the vault save cap (L-16). The budget counts the imported text (titles, tags, field names, values, section titles once per field, kept history values) plus a fixed cost per element, close to its size in memory: per item `size_of::<Item>()` + 64 bytes, per field `size_of::<Field>()` + 64, per tag 40, per history entry `size_of::<HistoryEntry>()` + 16; an item may carry at most 10 000 fields and 1 000 tags, and an imported tag longer than 256 bytes as written in the source (`MAX_IMPORTED_TAG_LEN`, padding included) is dropped, not cut: it is neither copied nor charged and counts as one element toward the tag cap (security review 2026-12-11 M-10, owner decision 2026-12-11; since 2026-12-12 the app's editor and the CLI refuse a typed tag over the same 256 bytes, `item::MAX_TAG_LEN` and `item::tag_fits`; vault-core does not enforce it in `insert` or `update`, because a peer or an older file may carry a longer tag and a refusal there would break merges). Every charge is made before the element or copy it pays for is created, never once per finished item (security review 2026-11-28 M-07, M-08 and its follow-up: section titles were not counted, and millions of tiny fields or tags cost nothing). The item limit therefore holds only for small items: 100 000 title-only CSV rows still import, rows with two fields stop near 57 000 (measured 2026-12-19: 57,456 rows of `a,b,c,,,` are accepted and one more is refused, at format 4 and 5 alike; it was near 63 000 before the format 5 members grew `Item`, `Field` and `HistoryEntry`, whose sizes the per-element charges use). A CSV record, header row included, may hold at most 1 000 columns, counted in one allocation-free pass over the raw bytes with the reader's own quoting rules before any record is built. `TooLarge` says which limit was passed: the item count, "the import is over its size budget of N MiB for the imported vault content (reached after K items)", "an item holds more than 10000 fields", "an item holds more than 1000 tags" or "a CSV row has more than 1000 columns"; never file content. The column pre-scan mirrors the csv reader as configured (a UTF-8 BOM skipped at offset 0 only; `,` delimiter; `"` opening a field only at its start, `""` inside quotes a literal quote; no escape or comment byte; `\r`, `\n` and `\r\n` end a record and blank lines produce none; a last record without a newline still counts), and a random-input test asserts it gives the same widths as the reader. Measured peak heap (release build, 2026-11-29), worst accepted and worst rejected import: CSV 128 MiB (one mapped cell near the 64 MiB file cap, held in the record buffer and once more as its copy; 60 to 83 MiB for ordinary shapes); 1PUX 95 and 96 MiB.

Imported items get fresh ids, `modified_at = now` supplied by caller, `device_id` of the importer. `created_at` is the source's creation time when it has one (1PUX createdAt seconds; zero, negative or non-numeric → now), else now; CSV always now. No time read from a source file lies after the import (security scan 2026-12-05 finding 6, 2026-12-06: a huge 1PUX history time became `replaced_at = u64::MAX`, and restoring any backup that held the item was then refused as `RestoreStampExhausted` for good): the only two source times, 1PUX `createdAt` and the password-history `time`, are clamped after conversion to milliseconds; a `createdAt` that overflows or is in the future is `now`; history entries dated after `now` get `now`, `now − 1`, … in their original order, stepping past stamps the item's other entries use, so each can be removed alone (removal is keyed by stamp below format 5; at 5 `insert` gives every entry its own id); a history time that is zero, negative or non-numeric stays 0 ("unknown, oldest") so it does not displace real entries from the ten kept; in-range times are unchanged, and the imported history is in the normal form the merge keeps (sorted, no duplicate value-and-stamp pair). Accepted: the choice of the ten kept entries still uses the unclamped times, so more than ten future-dated entries in a hostile file displace real ones.

KeePass (KDBX) import was removed on 2026-11-29 (owner decision): the importer, the `kdbx` feature, the vendored and patched `keepass` crate and its 39 transitive crates are gone, and with them security review findings M-05, M-07 (KDBX part), L-15 and L-44; a KeePass user exports to CSV and imports that. Masking on import (security review 2026-11-28 L-42): a text field whose value starts with `otpauth://` (any case, leading whitespace allowed) becomes a `password`-kind field in CSV and 1PUX; the value rule applies to a field of any kind except notes, one-time code and password, so a URL-typed field holding such a link is covered, and notes stay plain by design; in 1PUX so does a field whose name, lowercased and split into words at non-alphanumeric characters, is exactly `otp`, contains `otp` together with `secret` or `seed`, has a word ending in `otp` beside the word `key`, has a word `totp`, `hotp`, `2fa`, `mfa` or `authenticator`, has `tfa`, `two factor` or `2 factor` together with `secret`, `seed`, `key`, `code` or `codes`, or has the word `recovery` or `backup` immediately followed by the word `code` or `codes` ("backup verification code" stays text); a 1PUX login field designated `username` whose `fieldType` is `"P"` (1Password's concealed type; matched trimmed and without regard to case since 2026-12-12, so a hand-made file's `"p"` or `" P "` is masked too; until then exactly `"P"`) is imported as a `password`-kind field still named `username` (security scan 2026-12-05 finding 70, 2026-12-07; `fieldType` is charged to the budget like every kept string); a value from a typed `creditCardNumber` field that the card rule would not mask in the finished item (`Item::is_card_number` false: a second number on a card, which is named `number (2)`, or a number on an item that is not a card) is imported as a `pin`-kind field, while the one the rule covers stays `text` as the card template makes it (finding 32, owner decision 2026-12-07); a 1PUX `sshKey` is imported as a `password`-kind field and `details.password` of a Password-category item is read into one when no login field supplied it. 1PUX: the app reads archives up to 1 GiB on a background thread (CSV up to 64 MiB); `import_1pux` reads the archive's End of Central Directory record itself before opening it and refuses, with `ImportError::TooLarge`, an archive that declares more than 10 000 entries or a ZIP64 central directory (the scan covers zip's own 65 572-byte search window plus a 1 KiB margin, and the entry count the zip reader actually resolved is checked against the same cap again once the archive is open; security review 2026-11-26 L-14); `export.data` is then bounded at 16 MiB from its declared size before inflation and again while inflating (lowered from 64 MiB on 2026-11-27, L-16: `export.data` is read into typed structures that name only the keys the importer uses, so everything else in the JSON is skipped without being built (until 2026-11-29 the whole document was parsed into a value tree costing about 99 times its bytes: 1.6 GiB at the cap, security review 2026-11-28); items are mapped one at a time, only one item's typed tree is alive at a time, and everything it keeps is charged while it is read: every kept string before it is copied, and the tree's strings stay charged beside their copies while the item is converted, so converted items, the tree and the item being built never exceed the budget together. The elements of all `loginFields` and section `fields` lists of an item count toward ONE cap of 10 000, whatever their type; sections cap at 10 000 and tags at 1 000 (999 from the source, since the template tag takes one); an element that is not an object (a tag that is not a string) is counted and skipped without building anything, and the import fails at the element that passes a cap. A field's `value` may use 10 000 nodes while it is read, and when its object ends only the chosen entry survives, as text; the entry chosen is the first in document order and a composite value keeps document order, whatever serde_json features the build enables. A repeated JSON key takes its last value and the earlier value's charges and counts are released first, so a repeated list never holds two lists' worth; a repeated `items`, `vaults` or `accounts` also drops the items already converted from the earlier list. Password history keeps the ten newest entries as it streams. Accepted edges: because text is charged twice while an item converts, an import within about one item's size of the budget can be refused although its result would fit; a real export's `export.data` is a few MB since attachments are separate entries); the archive as a whole is not otherwise bounded by core (bug-hunt M2 + security review, 2026-11-06). Error text never includes dependency parser errors or secret values. The dependency wipes credentials and protected fields; its transient XML and unprotected allocations are not guaranteed to be zeroized, like the existing 1PUX parser.

## Behavioural guarantees (write tests for each)

1. `parse(serialize(v)).unlock(pw) == v` for any `v` (item-wise equality, nonces differ).
2. Two `serialize()` calls produce different bytes (nonces) but equal items.
3. `unlock` with wrong password → `WrongPassword`, and timing does not depend on which byte is wrong (no early-exit comparisons; AEAD does this for us — just don't add your own).
4. Flipping any byte in any item `ct` → `Tampered(Item(id))`.
5. Removing an item record → `Tampered(Manifest)`.
6. Replacing an item record with the same item's record from an older serialize → `Tampered(Manifest)`. This holds across merges too (security review 2026-11-26 M-01): the manifest binds `(id, modified_at)`, so `merge_from` never saves a record under a pair that an earlier record with different bytes used, whether the peer's record in the sync folder or our own pre-merge record in a backup or the previous file. For an id on both sides the merged result is compared with both input records (content, stamps, `device_id` and `created_at`): equal to ours → unchanged; equal to theirs with `theirs.modified_at > ours.modified_at` → theirs' record is adopted verbatim, stamp included; otherwise (a record neither side wrote, or theirs' record at a stamp equal to ours) → stamped `max(ours.modified_at, theirs.modified_at) + 1`. Equal stamps are systematic (every write stamps `max(now, prev + 1)` and the restamp produces them), so the equal-stamp branch is part of the guarantee. This covers a live item resurrecting over a stripped tombstone with a higher stamp, an attachment reorder, and a `created_at` carry (which now restamps and reports `updated` instead of being carried silently). From format version 4 the manifest entry also carries SHA-256 of the record's nonce and ciphertext (01 §4), so the guarantee no longer rests on stamps alone: a record can be replaced only by its own bytes, including after two devices merged different versions of each other's file at the same time and both stamped `max + 1` (security review 2026-11-28 M-06; in files below 4 that case remains open and is the reason for the bump). Record-level plaintext unknown keys (the ItemRecord `extras` that version 3 binds, 01 §4) are part of the comparison, as canonical CBOR, whenever the peer's file is version 3 or later, so a merge that only takes the peer's record keys restamps and reports `updated`; from a peer file below version 3 they are unauthenticated, are ignored and never cause a restamp (03 §5 "Record-level unknown keys"; bug hunt 2026-11-27 N10).
7. Moving an item record into a different vault file → `Tampered(Item(id))`.
8. `change_password` leaves item ciphertexts... actually re-serialized with fresh nonces, but `vault_key` unchanged — verify by unlocking with an `enclave` slot added before the change.
9. `delete` then `merge_from` an older copy that still has the item → item stays deleted.
10. `generator::password` with `symbols: true, length: 4` still contains one of each enabled class.
11. Unlocking `v1-basic.vault`, merging a copy whose password slot was overwritten without the key (opened via `unlock_with_key`), serialising and unlocking with the password succeeds; the saved file carries `slots_modified_at = 1` and the same edit on it is `Tampered(Manifest)` on the key path (security review 2026-11-26 L-02; `tests/legacy_header.rs`, `tests/sync_feature.rs`).
