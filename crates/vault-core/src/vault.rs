//! `LockedVault` / `UnlockedVault` (`02-core-api.md`).
//!
//! Unlock verification order (matters for which error wins):
//!
//! 1. Every `password` slot is tried; all fail -> `WrongPassword`. No `password` slot at all
//!    (only `enclave`/`recovery`/opaque unknown-kind slots) -> `NoUsableSlot`, before any KDF
//!    work. Opaque slots (unknown `kind`, 01 §9) are never tried and are carried through
//!    `serialize` untouched in their original position.
//! 2. Every item record is decrypted with its AAD, in file order; the first tag failure ->
//!    `Tampered(Item(id))`. This runs *before* the manifest check so that a record moved in from
//!    another vault is reported as `Item`, not `Manifest`.
//! 3. The manifest is decrypted with `item_count` and the `header_digest` of 01 §4 (for a
//!    version 3 file over the whole header plus the manifest record's own unknown keys; for
//!    a version 1 or 2 file only when stamped and only over `kdf`/`slots`/stamp) bound in
//!    the AAD -> `Tampered(Manifest)`.
//! 4. The manifest entries must equal the records' `(id, modified_at)` sorted by id, exactly
//!    (the manifest is required to already be in sorted order) -> `Tampered(Manifest)`.
//!    From version 4 on each entry also carries `record_hash`, and a record whose stored
//!    `nonce || ct` hashes to anything else -> `Tampered(Manifest)` as well (02 guarantee
//!    6): the record authenticated, so it is a genuine record of this item at this stamp,
//!    but not the one this manifest was written for. All hashes are compared before step 5.
//!    An entry whose shape is not the file's version's is `Malformed`. Then, in every
//!    version: entries whose ids are not strictly increasing (an id listed twice, which
//!    only a key holder can seal) -> `Malformed("manifest: ids not strictly increasing")`.
//! 5. From version 3 on: each entry's digest of the record's unknown plaintext keys must
//!    match the record (absent digest == no unknown keys) -> `Tampered(Item(id))`, first
//!    mismatch in id order. Below version 3 an entry with a digest is `Malformed` (no writer
//!    emits one).
//! 6. Below version 3 only, after everything verified: the plaintext unknown keys the file
//!    carries outside an AEAD are dropped from the vault that is returned (never from the
//!    `LockedVault`), so an open pre-3 vault holds none; opaque slots stay only when the
//!    header is stamped (a stamped header's slot set is under the v1.1 digest). See
//!    `UnlockedVault::drop_unbound_plaintext_keys` (security review 2026-11-28 L-26, L-27).
//!    From a never-stamped header the `password` slots go the same way, except those the
//!    KEK that opened a password slot for this unlock unwraps to the vault key; an unlock
//!    that opened no password slot (an `enclave` slot, the vault key) can verify none and
//!    keeps them all. See `UnlockedVault::drop_unverified_password_slots` (security review
//!    2026-12-04 L-52), which every rewrite of the password slots of a header below
//!    version 3 applies too, stamped or not. The same unlock (one that opened a password
//!    slot, never-stamped header below version 3) also drops every slot of another known
//!    kind (`enclave`, `recovery`): no credential it holds can verify one. An unlock that
//!    opened no password slot keeps those as well. See
//!    `UnlockedVault::drop_unverifiable_key_slots` (security scan 2026-12-05 finding 25).
//!
//! `unlock_with_kek` replaces step 1 with a single named slot and shares steps 2-6.
//! `unlock_with_key` (feature `sync`) skips step 1 entirely and shares steps 2-6; because no
//! slot has verified the key, a tag failure *before anything authenticated* is settled by
//! probing the manifest with the same key (see its docs): `Tampered(Item(id))` if the
//! manifest opens, `WrongPassword` otherwise.
//!
//! Key-slot management (`change_password`, `add_enclave_slot`, `remove_slot`,
//! `rotate_vault_key`) only edits the plaintext header and the in-memory keys; items are
//! re-encrypted on the next `serialize` because every item/manifest key derives from
//! `vault_key` (01 §3). Each of them also stamps `header.slots_modified_at` with
//! `max(now, previous + 1)` so the header merge (03 §5, [`UnlockedVault::merge_from`]) can
//! tell which device's slot set is newer (`upgrade_format`, which changes no key and no
//! password, stamps `previous + 1` whatever the clock). `create` stamps too (01 §2), so only files written
//! before v1.1 lack the stamp, and `serialize` stamps such a header (with 1) on its first
//! save; `merge_from` never adopts a peer header that lacks it (L-02, 2026-11-26).

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use secrecy::{SecretString, SecretVec};
use uuid::Uuid;

use crate::attachment;
use crate::crypto::{self, Keys};
use crate::error::{ResealRefusal, TamperKind, VaultError};
use crate::format::{
    self, FORMAT_VERSION, Header, ItemRecord, KeySlot, ManifestRecord, Slot, SlotKind, VaultFile,
    item_aad, manifest_aad, slot_aad,
};
use crate::item::{
    AttachmentRef, AttachmentTombstone, Extras, FieldKind, FieldTombstone, HistoryEntry, Item,
    Millis, Rev,
};
use crate::kdf::KdfParams;

#[cfg(test)]
mod fleet5;
#[cfg(test)]
mod format5_tests;
#[cfg(test)]
mod history_laws5_tests;
#[cfg(test)]
mod import5_tests;
#[cfg(test)]
mod laws5_tests;
pub(crate) mod lineage;
pub mod merge;
#[cfg(test)]
mod merge5_tests;
#[cfg(test)]
mod merge_from5_tests;
#[cfg(test)]
mod mutators5_tests;
#[cfg(test)]
mod probes5_tests;
#[cfg(test)]
mod write5_tests;
pub use merge::MergeReport;
mod restore;
#[cfg(test)]
mod restore5_tests;
#[cfg(test)]
mod upgrade_laws5_tests;
pub use restore::{RestoreReport, RestoreSource};

/// Maximum number of `history` entries kept per item (01 §4, 02 "set_field").
pub const HISTORY_CAP: usize = 10;
/// Most `(rev, stamp)` pairs a field's lineage list holds ([`crate::Field::prior`], format 5
/// design §3, owner decision 2026-12-12): the 32 greatest by `(stamp, rev)`. Applied by
/// `lineage::normalize`, so on every read of an item at [`format::VALUE_ID_VERSION`].
pub const LINEAGE_CAP: usize = 32;
/// Target number of attachment removal markers (`removed_attachments`, 01 §4) per item,
/// newest first. Same discipline as [`FIELD_TOMBSTONE_CAP`]: applied only inside the merge,
/// and only over markers whose reference is absent on both input sides; local removals
/// never truncate the list.
pub const ATTACHMENT_TOMBSTONE_CAP: usize = 64;
/// Target number of field removal markers (`removed_fields`, 01 §4) per item, newest first.
/// Applied only inside the merge, and only over markers whose field is absent on both input
/// sides (so the peer just merged cannot bring the field back); local removals never
/// truncate the list, which may therefore exceed this until a merge has seen both sides.
pub const FIELD_TOMBSTONE_CAP: usize = 64;

/// The error for a mutation naming an id that is not in the vault. 01 §7 has no dedicated
/// variant for this, so it reuses `Malformed` (interpretation; see package P4a notes). The
/// only extension to the §7 enum so far is `NoUsableSlot` (documented in `error.rs`).
fn unknown_item(id: Uuid) -> VaultError {
    VaultError::Malformed(format!("unknown item {id}"))
}

/// The refusal to delete a history entry that is the current value of its field (format 5).
fn current_value(id: Uuid) -> VaultError {
    let what = format!("the history entry on item {id} is the current value of its field");
    VaultError::Malformed(what)
}

/// The error for `recover` / `delete_permanently` on an item that is not a tombstone. Same
/// reasoning as [`unknown_item`]: a caller-side precondition, reported as `Malformed` with a
/// distinct message (02 "Recently Deleted" asks for an error, not a variant).
fn not_deleted(id: Uuid) -> VaultError {
    VaultError::Malformed(format!("item {id} is not deleted"))
}

/// The error for an item record whose AEAD tag failed during unlock. `probe_manifest` is
/// `Some` only on the `unlock_with_key` path (feature `sync`) while no record has
/// authenticated yet: the key is then unverified, so the manifest is opened with the same
/// key and AAD the manifest step would use (01 §4). If it opens, the key is this vault's and
/// the record is damaged: `Tampered(Item(id))` (02 guarantee 4). If it fails too, nothing at
/// all authenticates under this key: `WrongPassword`. The probe runs only on this failure
/// path, so a healthy vault still decrypts the manifest exactly once.
fn item_tag_failure(id: Uuid, probe_manifest: Option<impl FnOnce() -> bool>) -> VaultError {
    if probe_manifest.is_some_and(|opens| !opens()) {
        VaultError::WrongPassword
    } else {
        VaultError::Tampered(TamperKind::Item(id))
    }
}

/// The error for a slot operation naming an id that is not in the header. Slot ids are
/// plaintext header metadata, so the id is included.
fn no_such_slot(id: Uuid) -> VaultError {
    VaultError::Malformed(format!("no such slot {id}"))
}

/// Wrap `vault_key` into a new slot of `kind` under `kek` with a fresh id and nonce. The slot
/// AAD (01 §2) binds the file's format version, `vault_id`, the new slot id and the kind.
fn new_slot(
    format_version: u16,
    vault_id: Uuid,
    kind: SlotKind,
    kek: &crypto::Key32,
    vault_key: &crypto::Key32,
    created_at: u64,
) -> KeySlot {
    let id = Uuid::new_v4();
    let nonce = crypto::random_nonce();
    let aad = slot_aad(format_version, vault_id, id, &kind);
    KeySlot {
        id,
        kind,
        nonce,
        wrapped_key: crypto::wrap_key(kek, &nonce, &aad, vault_key),
        created_at,
        extras: Vec::new(),
    }
}

/// The usable `password` slots of `header`, in header order (opaque slots are skipped).
fn password_slots(header: &Header) -> impl Iterator<Item = &KeySlot> {
    header
        .slots
        .iter()
        .filter_map(Slot::as_key)
        .filter(|s| s.kind == SlotKind::Password)
}

/// Try `kek` against every `password` slot in `header` and return the first `vault_key` it
/// unwraps. `None` means the password was wrong. Callers check that at least one password
/// slot exists first (`NoUsableSlot`). Used by `LockedVault::unlock`, where the key it
/// returns is then proven by the records and the manifest. An open vault asks the stricter
/// question, which slots hold the key it already runs on: [`password_slots_verified_by`].
fn unwrap_any_password_slot(header: &Header, kek: &crypto::Key32) -> Option<crypto::Key32> {
    password_slots(header).find_map(|slot| {
        let aad = slot_aad(header.format_version, header.vault_id, slot.id, &slot.kind);
        crypto::unwrap_key(kek, &slot.nonce, &aad, &slot.wrapped_key)
    })
}

/// Derive the KEK for `password` and prove it unwraps a `password` slot. Returns the KEK and
/// the unwrapped `vault_key`. `NoUsableSlot` if the header has no `password` slot (checked
/// before the KDF runs); `WrongPassword` if none unwraps.
fn verify_password_slots(
    header: &Header,
    password: &SecretString,
) -> Result<(crypto::Key32, crypto::Key32), VaultError> {
    if password_slots(header).next().is_none() {
        return Err(VaultError::NoUsableSlot);
    }
    let kek = crypto::derive_kek(password, &header.kdf)?;
    let vault_key = unwrap_any_password_slot(header, &kek).ok_or(VaultError::WrongPassword)?;
    Ok((kek, vault_key))
}

/// The ids of the `password` slots of `header` that `kek` **verifies**: the slot's tag opens
/// under `kek` (with the slot AAD of 01 §2, which binds the version, the vault id, the slot
/// id and the kind) AND the key it holds is the vault key whose `local_state_tag` is `tag`.
///
/// This is the whole of what can be known about a password slot in a header nothing
/// authenticates (security review 2026-12-04 L-52). Such a slot can be written by anyone
/// able to write the file; one that passes here can only have been written by someone who
/// held both the KEK and this vault key. A copy of a genuine slot under another id fails
/// the tag (the id is in the AAD); a slot under a password of the planter's own choosing
/// opens only for that password and then holds a key that is not this vault's.
///
/// No comparison of key bytes: the tag check is the AEAD's, and "the same vault key" is
/// decided on the two `local_state_tag`s, which are public by design (01 §3) and compared
/// with `==` as `restore_content_from` compares them. No Argon2 run: the caller derived
/// `kek`. Each slot costs one unwrap, and one HKDF when the unwrap succeeds.
fn password_slots_verified_by(
    header: &Header,
    kek: &crypto::Key32,
    tag: &crypto::Key32,
) -> BTreeSet<Uuid> {
    password_slots(header)
        .filter(|slot| {
            let aad = slot_aad(header.format_version, header.vault_id, slot.id, &slot.kind);
            crypto::unwrap_key(kek, &slot.nonce, &aad, &slot.wrapped_key)
                .is_some_and(|key| *crypto::local_state_tag(&key, header.vault_id) == **tag)
        })
        .map(|slot| slot.id)
        .collect()
}

/// What a key rotation installs, built before the vault is touched
/// (`UnlockedVault::stage_rotation`). No `Debug`: it holds the new vault key.
struct Rotation {
    /// The format version the slots are wrapped for: the vault's own from version 4 on,
    /// [`FORMAT_VERSION`] for a vault below that (the rotation is then also the upgrade).
    format_version: u16,
    /// The new slot set: `password` slots only, each wrapping `vault_key`.
    slots: Vec<Slot>,
    /// The header's new KDF params when the password changes with the key.
    kdf: Option<KdfParams>,
    vault_key: crypto::Key32,
}

/// A parsed vault: header and raw records, no key material.
#[derive(Debug, Clone)]
pub struct LockedVault {
    file: VaultFile,
}

impl LockedVault {
    /// Parse the file layout and header without any key material.
    pub fn parse(bytes: &[u8]) -> Result<Self, VaultError> {
        Ok(Self {
            file: VaultFile::parse(bytes)?,
        })
    }

    pub fn vault_id(&self) -> Uuid {
        self.file.header.vault_id
    }

    pub fn kdf_params(&self) -> &KdfParams {
        &self.file.header.kdf
    }

    /// The plaintext header, exactly as the file has it. **Nothing in it is authenticated
    /// until an unlock succeeds**: anyone able to write the file can put any `key_epoch`,
    /// stamp, device id, KDF parameters or slot here. Use it to decide how to ask for a
    /// credential (which slots exist, which KDF parameters to run), never to decide which
    /// of two files is newer or which key is current: `key_epoch` and
    /// `slots_modified_at` in particular must not be acted on from a locked vault.
    pub fn header(&self) -> &Header {
        &self.file.header
    }

    /// Plaintext `(id, modified_at)` of every item record, in file order.
    pub fn item_summaries(&self) -> impl Iterator<Item = (Uuid, Millis)> + '_ {
        self.file.items.iter().map(|r| (r.id, r.modified_at))
    }

    /// Plaintext `(id, kind)` of every key slot, in header order, opaque slots included (as
    /// [`SlotKind::Other`]). Lets the app decide whether a Touch ID (`enclave`) unlock is
    /// available before asking for anything.
    pub fn slots(&self) -> impl Iterator<Item = (Uuid, SlotKind)> + '_ {
        self.file.header.slots.iter().map(|s| (s.id(), s.kind()))
    }

    /// Derive the KEK once and try it against every `password` slot. If none unwraps the vault
    /// key the header parsed cleanly, so per 01 §7 this is `WrongPassword`, never `Tampered`.
    ///
    /// The KEK depends only on the password and the header-wide KDF params, so deriving it once
    /// is equivalent to the spec's "Argon2 runs once per slot" and strictly cheaper.
    ///
    /// # Errors
    ///
    /// `NoUsableSlot` if the header holds no `password` slot at all (e.g. only slots of a
    /// kind this build does not know, 01 §9); the KDF is not run in that case. `WrongPassword`
    /// if at least one exists and none unwraps.
    ///
    /// The returned vault has `device_id == Uuid::nil()`; call
    /// [`UnlockedVault::set_device_id`] before mutating.
    ///
    /// On this and every other unlock path, a vault opened from a file below format version
    /// 3 does not hold the plaintext unknown keys of that file (header, `kdf` map, slots of
    /// a known kind, item records, manifest record): nothing authenticates them there, so
    /// they are dropped once the file has verified and the next save writes none. Opaque
    /// slots of such a file are kept only when its header carries `slots_modified_at` (the
    /// slot set is then under the manifest's `header_digest`); from a never-stamped header
    /// they are dropped as well. Everything inside the encrypted items is kept, and a
    /// version 3 file keeps all of its unknown keys and opaque slots. `self` is unchanged
    /// and still shows the file as it is, so `NoUsableSlot` is decided exactly as before.
    ///
    /// **Password slots of a never-stamped file below version 3** (security review
    /// 2026-12-04 L-52): the vault returned here holds only the `password` slots that the
    /// KEK derived from `password` unwraps to the vault key the file just verified under,
    /// which always includes the slot that opened it. Every other `password` slot of such a
    /// header is dropped with the opaque ones, for the same reason: nothing in the file
    /// vouches for it and this unlock could not check it, so anyone able to write the file
    /// could have added it. A second password that genuinely opened such a file stops
    /// opening it at the next save. A stamped header, and every header from version 3 on,
    /// keeps all of its password slots here.
    ///
    /// **Slots of the other known kinds in a never-stamped file below version 3** (security
    /// scan 2026-12-05 finding 25, owner decision 2026-12-07): the vault returned here
    /// holds no `enclave` or `recovery` slot of such a header either. A password verifies
    /// only password slots, nothing in the file vouches for the others, and a save would
    /// stamp the header and bind them from then on (255 planted ones made a 36 KiB header
    /// that no slot could be added to). The cost: a Touch ID enrolment that a build from
    /// before the header stamp wrote into such a file stops working at the next save and
    /// is made again. A stamped header keeps its `enclave` and `recovery` slots, as does
    /// every header from version 3 on.
    pub fn unlock(&self, password: &SecretString) -> Result<UnlockedVault, VaultError> {
        let (kek, vault_key) = verify_password_slots(&self.file.header, password)?;
        self.unlock_with_vault_key(vault_key, false, Some(&kek))
    }

    /// Unlock through one named slot with a caller-held 32-byte KEK (an `enclave` slot whose
    /// key lives in the Keychain, 01 §2). The slot may be of any kind; it is only identified
    /// by `slot_id`. Item and manifest verification is shared with [`LockedVault::unlock`].
    ///
    /// # Errors
    ///
    /// - `Malformed` if no slot has `slot_id` or `kek` is not exactly 32 bytes long (neither
    ///   is a crypto failure, so neither is reported as `WrongPassword`).
    /// - `NoUsableSlot` if the slot exists but its `kind` is unknown to this build (opaque,
    ///   01 §9): its layout is unknown, so it cannot be unwrapped here.
    /// - `WrongPassword` if the slot's tag fails: per 01 §7 a slot tag failure on a cleanly
    ///   parsed header is always reported as the wrong credential, never as `Tampered`.
    ///
    /// **Password slots of a never-stamped file below version 3** (security review
    /// 2026-12-04 L-52). A KEK for an `enclave` (or `recovery`) slot says nothing about any
    /// `password` slot, so this path cannot tell a genuine one from a planted one, and it
    /// must not drop them all either: the saved file would then open with no password at
    /// all. The returned vault therefore keeps every `password` slot of such a header,
    /// unverified. They never reach a version 3 or 4 header from here: the format version
    /// moves only through [`UnlockedVault::upgrade_format`] and the rotations, each of
    /// which takes the password and keeps only the slots its KEK verifies. Until then a
    /// save writes them back, as it writes every `enclave` slot back (and `vault-sync`
    /// refuses to save such a session at all before one password verification, 03 §3).
    /// When `slot_id` names a `password` slot, `kek` is a password KEK and the rule of
    /// [`LockedVault::unlock`] applies with it.
    ///
    /// The `enclave` and `recovery` slots of such a header follow the same split (security
    /// scan 2026-12-05 finding 25). Through an `enclave` or `recovery` slot they are all
    /// kept: dropping them would remove the very slot this unlock came in through, and the
    /// others cannot be told from it. Through a `password` slot they are all dropped, as
    /// [`LockedVault::unlock`] drops them.
    pub fn unlock_with_kek(
        &self,
        slot_id: Uuid,
        kek: &SecretVec<u8>,
    ) -> Result<UnlockedVault, VaultError> {
        let header = &self.file.header;
        // Look among usable slots first; ids are unique (enforced at parse), so an id that is
        // only found on an opaque slot means "exists, but this build cannot use it".
        let slot = match header
            .slots
            .iter()
            .filter_map(Slot::as_key)
            .find(|s| s.id == slot_id)
        {
            Some(slot) => slot,
            None if header.slots.iter().any(|s| s.id() == slot_id) => {
                return Err(VaultError::NoUsableSlot);
            }
            None => return Err(no_such_slot(slot_id)),
        };
        let kek = crypto::kek_from_bytes(kek)?;
        let aad = slot_aad(header.format_version, header.vault_id, slot.id, &slot.kind);
        let vault_key = crypto::unwrap_key(&kek, &slot.nonce, &aad, &slot.wrapped_key)
            .ok_or(VaultError::WrongPassword)?;
        let password_kek = (slot.kind == SlotKind::Password).then_some(&kek);
        self.unlock_with_vault_key(vault_key, false, password_kek)
    }

    /// Unlock with an already-verified `vault_key` exported from a live [`UnlockedVault`] of
    /// the *same* vault, skipping every key slot and therefore Argon2. For `vault-sync` only
    /// (03 §3 step 6a): the watcher unlocks the on-disk copy with the cached key to merge it.
    ///
    /// Item and manifest verification is the same shared path as [`LockedVault::unlock`]
    /// (items in file order, then the manifest), with one difference in error mapping. No
    /// slot is unwrapped here, so nothing checks the key before item decryption; a wrong key
    /// would fail every tag and surface as `Tampered`, which is misleading. Rule (owner
    /// decision 2026-11-21, bug-hunt L1): when a tag check fails **before any record has
    /// authenticated**, the key is settled by opening the manifest with the same key and the
    /// same AAD the manifest step uses. Manifest opens: the key is this vault's, so a failed
    /// item record is [`VaultError::Tampered`]`(Item(id))` exactly as on the password path
    /// (02 guarantee 4 holds here too). Manifest fails as well: nothing authenticates under
    /// this key, [`VaultError::WrongPassword`], meaning "wrong vault key". Once a record has
    /// authenticated, every later failure is `Tampered(..)` as usual, with no probe.
    ///
    /// The one residual conflation is a vault with **no item records** whose manifest fails:
    /// the manifest is then the only tag check and there is nothing else to probe, so it is
    /// reported as `WrongPassword` whether the key is foreign, the manifest was damaged, or
    /// every item record was dropped (rollback to empty with the manifest left behind).
    /// `unlock` with the password reports the last two as `Tampered(Manifest)`. A single
    /// AEAD tag failure carries no information about *why* it failed, and this crate adds no
    /// verifier record, so this case cannot be split without a format change.
    ///
    /// Consequently `vault-sync` must treat `WrongPassword` from this method as "re-verify
    /// this file with the password" (prompt, then `unlock`), **never** as "adopt the on-disk
    /// copy silently" and never as proof of corruption.
    ///
    /// Structural errors (`Malformed`, `UnsupportedVersion`) are unchanged.
    ///
    /// The returned vault has `device_id == device_id`.
    #[cfg(feature = "sync")]
    pub fn unlock_with_key(
        &self,
        key: &VaultKeyHandle,
        device_id: Uuid,
    ) -> Result<UnlockedVault, VaultError> {
        // No slot is opened on this path, so no password slot is verified: all are kept,
        // and with them the slots of every other known kind.
        let mut vault = self.unlock_with_vault_key(key.0.clone(), true, None)?;
        vault.device_id = device_id;
        Ok(vault)
    }

    /// Steps 2-6 of the unlock order (module docs). `key_unverified` is set only by
    /// `unlock_with_key` (no slot vouched for the key): a tag failure before any record has
    /// authenticated is then settled by the manifest probe described in [`item_tag_failure`];
    /// with no item records at all the failing manifest is the only check and maps to
    /// `WrongPassword`. The password/KEK paths pass `false` and never probe.
    ///
    /// `password_kek` is the KEK that opened a `password` slot for this unlock, `None` when
    /// the key came from a slot of another kind or from the caller. Step 6 uses it to tell
    /// which `password` slots of a never-stamped header below version 3 this unlock
    /// verified ([`UnlockedVault::drop_unverified_password_slots`]), and that it verified
    /// no slot of another kind ([`UnlockedVault::drop_unverifiable_key_slots`]).
    fn unlock_with_vault_key(
        &self,
        vault_key: crypto::Key32,
        key_unverified: bool,
        password_kek: Option<&crypto::Key32>,
    ) -> Result<UnlockedVault, VaultError> {
        let header = &self.file.header;
        let vault_id = header.vault_id;
        let version = header.format_version;
        let keys = Keys::from_vault_key(vault_key, vault_id);

        let item_count = u32::try_from(self.file.items.len())
            .map_err(|_| VaultError::Malformed("more than u32::MAX item records".into()))?;
        let manifest = &self.file.manifest;
        // The header is bound into the manifest AAD (01 §4 `header_digest`; the whole header
        // under version 3, `kdf`/`slots`/stamp of a stamped header below): a header that was
        // stripped, re-stamped, replaced, spliced or (version 3) edited anywhere fails the
        // manifest step as Tampered(Manifest) on every unlock path (`unlock_with_key`
        // included; on a vault with no item records that path reports it as WrongPassword,
        // see `key_unverified`). Version 3 also binds the manifest record's own unknown
        // plaintext keys here. Computed once, up front: the same bytes serve the manifest
        // step and, on the key path only, the probe run when the very first record fails.
        let digest = header.digest();
        let record_digest = format::manifest_record_digest(version, &manifest.extras);
        let aad_manifest = manifest_aad(
            version,
            vault_id,
            item_count,
            digest.as_ref(),
            record_digest.as_ref(),
        );
        let open_manifest = || {
            crypto::open(
                &keys.manifest_key,
                &manifest.nonce,
                &aad_manifest,
                &manifest.ct,
            )
        };

        let mut items = BTreeMap::new();
        let mut record_extras = BTreeMap::new();
        let mut pairs = Vec::with_capacity(self.file.items.len());
        for rec in &self.file.items {
            let aad = item_aad(version, vault_id, rec.id, rec.modified_at);
            let plain =
                crypto::open(&keys.item_key, &rec.nonce, &aad, &rec.ct).ok_or_else(|| {
                    let probe = (key_unverified && pairs.is_empty())
                        .then_some(|| open_manifest().is_some());
                    item_tag_failure(rec.id, probe)
                })?;
            let item = format::decode_item_plain(&plain, rec.id, rec.modified_at, version)?;
            // `None` below version 4, where no entry carries a hash.
            let hash = format::record_hash(version, &rec.nonce, &rec.ct);
            pairs.push((rec.id, rec.modified_at, hash));
            items.insert(rec.id, item);
            if !rec.extras.is_empty() {
                record_extras.insert(rec.id, rec.extras.clone());
            }
        }

        let on_fail = if key_unverified && pairs.is_empty() {
            VaultError::WrongPassword
        } else {
            VaultError::Tampered(TamperKind::Manifest)
        };
        let plain = open_manifest().ok_or(on_fail)?;
        // The entry shape is the file's version's (01 §4): the third element of a version
        // 3 entry is the digest of the record's unknown keys, that of a version 4 entry the
        // record hash. Reading by the prefix version is safe because that version is in
        // the AAD of the manifest just opened (and of every slot and record): a relabelled
        // file never gets here.
        let expected = format::decode_manifest_for(version, &plain)?;
        pairs.sort_unstable();
        if expected.len() != pairs.len()
            || expected
                .iter()
                .zip(&pairs)
                .any(|(e, p)| (e.id, e.modified_at) != (p.0, p.1))
        {
            return Err(VaultError::Tampered(TamperKind::Manifest));
        }
        // Version 4 (01 §4, security review 2026-11-28 M-06): the pair alone does not
        // identify a record, since two devices can each save a different one under the
        // same `(id, modified_at)`; the entry's hash of `nonce || ct` does. Every record
        // here has authenticated, so a mismatch is a genuine record of this item swapped in
        // from another file: the manifest's promise is broken, not the record. Below
        // version 4 both sides are `None`. Not a secret-dependent comparison: the hash
        // input is the record as it lies in the file.
        if expected
            .iter()
            .zip(&pairs)
            .any(|(e, p)| e.record_hash != p.2)
        {
            return Err(VaultError::Tampered(TamperKind::Manifest));
        }
        // An id is listed once (01 §4; hardening review 2026-12-04, every version). The
        // entries equal the records' sorted pairs at this point, so "not strictly
        // increasing" is exactly "one item id on two records". Every writer of this
        // project emits each id once (`serialize` walks a map keyed by id), and without
        // the manifest key a second record of an id never gets this far (the count is in
        // the AAD and the pairs are compared above). What remains is a manifest sealed
        // by a key holder that lists an id twice over a body carrying it twice: the
        // items are collected into a map in FILE order, the last record of an id wins,
        // and the record order is bound by nothing, so whoever can write the file could
        // then choose which of the two versions the vault shows by swapping two
        // records. Structural, not a tag failure: `Malformed`. Checked after the pair
        // and hash comparisons so that everything they report stays `Tampered(Manifest)`.
        // Ids are plaintext; nothing secret is compared.
        if expected.windows(2).any(|w| w[0].id >= w[1].id) {
            return Err(VaultError::Malformed(
                "manifest: ids not strictly increasing".into(),
            ));
        }
        // Version 3 and up (01 §4, I-04): the unknown plaintext keys of every item record are
        // vouched for by the manifest. An absent digest means "no unknown keys", so an
        // injected, altered or removed key is a mismatch and names the record. Checked after
        // the pair comparison so a dropped or rolled-back record still reports Manifest.
        // Below version 3 no writer emits a digest: one present is structural damage.
        if version >= format::PLAINTEXT_BINDING_VERSION {
            for e in &expected {
                let actual = record_extras
                    .get(&e.id)
                    .and_then(|x| format::item_record_digest(version, x));
                if actual != e.extras_digest {
                    return Err(VaultError::Tampered(TamperKind::Item(e.id)));
                }
            }
        } else if expected.iter().any(|e| e.extras_digest.is_some()) {
            return Err(VaultError::Malformed(format!(
                "manifest: record digest in a version {version} file"
            )));
        }

        let mut vault = UnlockedVault {
            header: header.clone(),
            keys,
            device_id: Uuid::nil(),
            items,
            record_extras,
            manifest_extras: manifest.extras.clone(),
        };
        // Everything above verified the file exactly as it is on disk (the v1.1 digest of a
        // stamped pre-3 header covers the unknown keys of its `kdf` and slot maps, so they
        // had to be present for the manifest step). Only now, in the copy that leaves this
        // function, are the keys no version 3 manifest vouched for dropped.
        if version < format::PLAINTEXT_BINDING_VERSION {
            vault.drop_unbound_plaintext_keys();
            // The same goes for the `password` slots of a never-stamped header that the
            // credential of this unlock did not open (L-52), and for the slots of every
            // other known kind in that header, which a password KEK cannot open at all
            // (finding 25). Without a password KEK nothing can be said about any slot,
            // one of them may be the slot this unlock came in through, and they all stay.
            if let Some(kek) = password_kek
                && vault.header.slots_modified_at.is_none()
            {
                let verified =
                    password_slots_verified_by(&vault.header, kek, &vault.keys.local_state_tag);
                vault.drop_unverified_password_slots(&verified);
                vault.drop_unverifiable_key_slots(&verified);
            }
        }
        Ok(vault)
    }
}

/// An opaque, zeroizing copy of a vault's 32-byte `vault_key`, for `vault-sync` only (03 §3
/// step 6a). Obtain it with [`UnlockedVault::export_vault_key`], hand it to
/// [`LockedVault::unlock_with_key`], and drop it when the vault locks. **Never persist it**,
/// never log it, never send it across a process boundary. There is deliberately no `Debug`,
/// no `Clone`, no accessor for the bytes: the only things it can do are unlock a `LockedVault`
/// of the same vault and be [`duplicate`](Self::duplicate)d. The bytes are wiped on drop.
#[cfg(feature = "sync")]
pub struct VaultKeyHandle(crypto::Key32);

#[cfg(feature = "sync")]
impl VaultKeyHandle {
    /// Explicit second copy, for a caller that must hold the key in two places (e.g. the
    /// watcher task and the app state). `Clone` is intentionally not implemented so copies
    /// are never made by accident; each copy zeroizes independently on drop.
    #[must_use]
    pub fn duplicate(&self) -> Self {
        Self(self.0.clone())
    }
}

/// An open vault: header, key material and decrypted items. `Debug` is implemented manually
/// and prints only the vault id, device id and item count.
pub struct UnlockedVault {
    header: Header,
    keys: Keys,
    device_id: Uuid,
    items: BTreeMap<Uuid, Item>,
    /// Unknown plaintext keys read from each item record, re-emitted on serialize. No entry
    /// means none. In a merge they travel with the item winner ([`UnlockedVault::merge_from`],
    /// "Extras"). Empty for a vault unlocked from a file below version 3 (unlock step 6).
    record_extras: BTreeMap<Uuid, Extras>,
    /// Unknown plaintext keys read from the manifest record, re-emitted on serialize. Never
    /// merged: every vault keeps its own. Empty for a vault unlocked from a file below
    /// version 3 (nothing bound them there; unlock step 6).
    manifest_extras: Extras,
}

impl fmt::Debug for UnlockedVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnlockedVault")
            .field("vault_id", &self.header.vault_id)
            .field("device_id", &self.device_id)
            .field(
                "items",
                &format_args!("[{} items redacted]", self.items.len()),
            )
            .field("keys", &"[REDACTED]")
            .finish()
    }
}

impl UnlockedVault {
    /// Create an empty vault with a fresh random `vault_id` and `vault_key` and one `password`
    /// slot. `created_at` is set to 0 because the core never reads the clock; use
    /// [`UnlockedVault::create_with_created_at`] to record a real timestamp.
    ///
    /// The header is stamped at creation (01 §2): `slots_modified_at = max(created_at * 1000,
    /// 1)` and `slots_device_id = device_id`, so every new vault carries the `header_digest`
    /// binding (01 §4) from its first `serialize` and a by-hand edit of its slots or KDF is
    /// `Tampered(Manifest)` on every unlock path. Only files written before v1.1 are unstamped.
    /// New vaults are [`FORMAT_VERSION`] (5): the digest covers the whole header and every
    /// record's unknown plaintext keys are bound too, so any by-hand edit of the plaintext
    /// is `Tampered(Manifest)` (header, manifest record) or `Tampered(Item(id))` (item record),
    /// and every manifest entry carries the hash of its record, so a record can be replaced
    /// only by its own bytes; every value an item is given gets its id from the write
    /// (`docs/format-5-design.md` §4).
    ///
    /// # Panics
    ///
    /// If `kdf` fails [`KdfParams::validate`] (the 01 §2 range, which includes everything
    /// Argon2 requires of the parameters, e.g. `m_cost_kib >= 8 * p_cost`). The constructors
    /// on [`KdfParams`] always produce valid parameters.
    pub fn create(password: &SecretString, kdf: KdfParams, device_id: Uuid) -> Self {
        Self::create_with_created_at(password, kdf, device_id, 0)
    }

    /// Like [`UnlockedVault::create`], stamping `created_at` (unix seconds) on the header and
    /// the initial slot.
    pub fn create_with_created_at(
        password: &SecretString,
        kdf: KdfParams,
        device_id: Uuid,
        created_at: u64,
    ) -> Self {
        let vault_id = Uuid::new_v4();
        let vault_key = crypto::random_key();
        let kek = crypto::derive_kek(password, &kdf)
            .expect("KdfParams outside the accepted range; use KdfParams constructors");

        let slot_id = Uuid::new_v4();
        let nonce = crypto::random_nonce();
        let aad = slot_aad(FORMAT_VERSION, vault_id, slot_id, &SlotKind::Password);
        let wrapped_key = crypto::wrap_key(&kek, &nonce, &aad, &vault_key);
        let slot = Slot::Key(KeySlot {
            id: slot_id,
            kind: SlotKind::Password,
            nonce,
            wrapped_key,
            created_at,
            extras: Vec::new(),
        });

        Self {
            header: Header {
                format_version: FORMAT_VERSION,
                vault_id,
                created_at,
                kdf,
                kdf_extras: Vec::new(),
                slots: vec![slot],
                // 01 §2: stamped at creation so the header is digest-bound into the manifest
                // AAD (01 §4) from the very first `serialize`. `created_at` is seconds; the
                // stamp is millis; `max(.., 1)` keeps `create` (created_at 0) distinguishable
                // from a never-stamped v1.0 header (`slots_stamp()` reads missing as 0).
                slots_modified_at: Some(created_at.saturating_mul(1000).max(1)),
                slots_device_id: Some(device_id),
                key_epoch: 0,
                extras: Vec::new(),
            },
            keys: Keys::from_vault_key(vault_key, vault_id),
            device_id,
            items: BTreeMap::new(),
            record_extras: BTreeMap::new(),
            manifest_extras: Vec::new(),
        }
    }

    pub fn vault_id(&self) -> Uuid {
        self.header.vault_id
    }

    pub fn device_id(&self) -> Uuid {
        self.device_id
    }

    /// Set the device id stamped on subsequent mutations (needed after `unlock`).
    pub fn set_device_id(&mut self, device_id: Uuid) {
        self.device_id = device_id;
    }

    /// Export the raw `vault_key` as an opaque [`VaultKeyHandle`] so `vault-sync` can unlock
    /// an on-disk copy of this same vault without re-running Argon2 (03 §3 step 6a). This is
    /// the only way the vault key leaves the core. Never persist the handle; drop it when the
    /// vault locks. Not meaningful across [`UnlockedVault::rotate_vault_key`]: a handle
    /// exported before rotation only opens files written before it.
    #[cfg(feature = "sync")]
    #[must_use]
    pub fn export_vault_key(&self) -> VaultKeyHandle {
        VaultKeyHandle(self.keys.vault_key.clone())
    }

    /// The plaintext header (no secrets).
    pub fn header(&self) -> &Header {
        &self.header
    }

    /// A 32-byte value that identifies **this vault key** to an application (01 §3,
    /// security review 2026-11-28 L-39): `HKDF-SHA256(ikm = vault_key, salt = vault_id,
    /// info = "vault/local-state/v1")`, derived beside the three subkeys under a label of
    /// its own.
    ///
    /// The `vault_id` is plaintext in the file, so a different file can carry it. An
    /// application that keys per-vault state on this device by the id alone (a Touch ID
    /// policy, KDF calibration, a freshness anchor, a Keychain item) can therefore be shown
    /// another vault under the same id. Stored beside that state and compared for equality
    /// after every unlock, this value tells the two apart: only a holder of the vault key
    /// can compute it. It is the same on every device, through every save, password change,
    /// slot change, upgrade and merge of the same key, for every format version, and it
    /// changes when the vault key does: after each rotation, and after a merge that adopts
    /// a rotated header and key.
    ///
    /// **It is not a key and must never be used as one**: do not encrypt, wrap,
    /// authenticate or derive anything under it. It is not secret-typed because it is
    /// meant to be stored in the application's own local state, in the clear; HKDF is
    /// one-way, so it reveals nothing usable about the vault key or the subkeys, and
    /// knowing it does not help to build a vault key that derives it (so the comparison
    /// need not be constant-time). It is never written to the vault file and must not be
    /// put into the sync folder.
    pub fn local_state_tag(&self) -> [u8; 32] {
        *self.keys.local_state_tag
    }

    /// `local_state_mac(msg) = HMAC-SHA256(local_state_mac_key, msg)` (01 §3, owner decision
    /// 2026-12-04; security review 2026-11-26 M-03, 2026-12-04 I-28), where
    /// `local_state_mac_key = HKDF-SHA256(ikm = vault_key, salt = vault_id, info =
    /// "vault/local-state-mac/v1")` is derived beside the other subkeys, never leaves this
    /// crate, is never stored and is wiped with them.
    ///
    /// For an application to authenticate its own per-vault state on this device (the
    /// Touch ID policy entry, 04 §2): a MAC that verifies says the entry was written by a
    /// holder of this vault key. [`UnlockedVault::local_state_tag`] says whose an entry
    /// is and can be compared before an unlock; this can only be checked after one.
    ///
    /// `msg` is opaque bytes to this crate: it is not parsed, and it may be empty. Its
    /// layout is the caller's, and the caller must start it with a fixed ASCII label
    /// naming its purpose and version (01 §3), so that a MAC for one kind of entry is
    /// never valid for another: the key is one per vault key, not one per purpose.
    ///
    /// The MAC is the same on every device and through every save, password change, slot
    /// change, upgrade and merge of the same key, and changes when the vault key does
    /// (each rotation, and a merge that adopts a rotated header and key), like the tag.
    /// It is not a secret and is meant to be stored beside the message. Nothing in the
    /// vault file changes. Verify with [`UnlockedVault::verify_local_state_mac`], never
    /// by comparing two MACs with `==`.
    #[must_use]
    pub fn local_state_mac(&self, msg: &[u8]) -> [u8; 32] {
        crypto::local_state_mac(&self.keys.local_state_mac_key, msg)
    }

    /// Whether `mac` is [`UnlockedVault::local_state_mac`] of `msg` under this vault's
    /// key, compared in constant time by the `hmac` crate's `verify_slice`. `false` for a
    /// `mac` that is not exactly 32 bytes long (a truncated MAC is never accepted), for a
    /// MAC made under another vault key or another `vault_id`, and for any change to
    /// `msg` or `mac`.
    #[must_use]
    pub fn verify_local_state_mac(&self, msg: &[u8], mac: &[u8]) -> bool {
        crypto::local_state_mac_verify(&self.keys.local_state_mac_key, msg, mac)
    }

    /// How many times this vault's key has been replaced (01 §2 `key_epoch`): 0 for a new
    /// vault, plus 1 (saturating) for every rotation made while the vault was at format
    /// version 4 or later, on whichever device (the header merge carries the greater epoch
    /// with its header and key, 03 §5). Always 0 below version 4, where the epoch counts
    /// nothing and a header key of that name is not interpreted.
    pub fn key_epoch(&self) -> u64 {
        self.header.key_epoch
    }

    /// Mutable access to the header's unknown-key extras. **For tests and tools only.**
    ///
    /// This is the one call of the crate that **bypasses the parse bounds** of 01 §1
    /// ([`format::MAX_UNKNOWN_BYTES`], [`format::MAX_UNKNOWN_ITEMS`],
    /// [`format::MAX_UNKNOWN_DEPTH`], [`format::MAX_HEADER_FOREIGN_BYTES`]): whatever is
    /// pushed here is written as it is, unchecked, so a `serialize` after it may write a
    /// file that this build's own parser refuses as `Malformed`. Every other call keeps
    /// the promise that a header which parsed still parses after a save; this one is
    /// excluded from it by name. Nothing in the app or the CLI calls it. An entry named
    /// like a known header key is not written (the known key owns the name).
    pub fn header_extras_mut(&mut self) -> &mut Extras {
        &mut self.header.extras
    }

    /// Live items (tombstones excluded), in id order.
    pub fn items(&self) -> impl Iterator<Item = &Item> {
        self.items.values().filter(|i| !i.is_deleted())
    }

    /// Every item including tombstones, in id order.
    pub fn items_including_deleted(&self) -> impl Iterator<Item = &Item> {
        self.items.values()
    }

    /// Look up by id; returns tombstones too.
    pub fn get(&self, id: Uuid) -> Option<&Item> {
        self.items.get(&id)
    }

    /// Insert (or replace, if the id already exists) an item, restamping it like every other
    /// mutation: `modified_at = max(item.modified_at, fields, deleted_at, now)` and
    /// `device_id = self.device_id`. Replacing an existing id additionally requires
    /// `modified_at > existing.modified_at` (never rolls back, always strictly advances) and
    /// drops the old record's unknown plaintext extras, since the new body is not the record
    /// they came with. A format 5 vault does not replace: an id it already holds is
    /// refused (see [`UnlockedVault::try_insert`]; here that is a panic).
    ///
    /// Field names need not be unique within an item and may be empty; fields are identified
    /// by [`crate::Field::id`], which **must** be unique within the item (the parser rejects
    /// duplicates). A field whose id has a removal marker on the item is treated as re-added:
    /// it is stamped past the marker and the marker is dropped (see
    /// [`UnlockedVault::update`]).
    ///
    /// # Panics
    ///
    /// If `item.attachments` holds a reference that fails
    /// [`crate::attachment::validate_ref`] (size over the cap or a nonce count that does not
    /// match the size), or if two fields share an id. Either would make the vault fail to
    /// parse on the next unlock. References from [`crate::attachment::new_ref`], fields from
    /// [`crate::Field::new`] and parsed vaults always pass; use
    /// [`UnlockedVault::try_insert`] to get the error instead.
    pub fn insert(&mut self, item: Item, now: Millis) -> Uuid {
        match self.try_insert(item, now) {
            Ok(id) => id,
            Err(e) => panic!("UnlockedVault::insert: {e}"),
        }
    }

    /// [`UnlockedVault::insert`] that reports an invalid attachment reference, an attachment
    /// id held twice or a duplicate field id as `Malformed` instead of panicking. Nothing
    /// is inserted on error.
    ///
    /// No format 5 id is taken from the caller (`lineage::settle_write`). Below format 5
    /// `rev`, `prior`, entry ids and `removed_history_ids` are cleared. In a format 5 vault
    /// every field gets a fresh random `rev` and an empty `prior`, every carried history
    /// entry keeps its value under a fresh random id (the limit of ten per field applies,
    /// `replaced_at` is clamped to the item's stamp), and carried deletion markers and
    /// legacy `removed_history` stamps are dropped.
    ///
    /// **A format 5 vault refuses an id it already holds**, live or tombstone, with
    /// `Malformed("item .. is already in the vault ..")` and changes nothing (security
    /// review 2026-12-18): an insert never reads the stored item, so a replacement would
    /// start a new lineage and drop the item's deletion markers, and a clone taken before
    /// a deletion would bring the deleted value back. Change a stored item through
    /// [`UnlockedVault::update`]. Below format 5 a replacement works as before.
    pub fn try_insert(&mut self, mut item: Item, now: Millis) -> Result<Uuid, VaultError> {
        let id = item.id;
        let replaced = self.items.get(&id).map(|existing| existing.modified_at);
        let version = self.header.format_version;
        prepare_insert(&mut item, replaced, now, self.device_id, version)?;
        if replaced.is_some() {
            self.record_extras.remove(&id);
        }
        self.items.insert(id, item);
        Ok(id)
    }

    /// Edit an item in place through `f`, then restamp it (02 "update"). Fields are diffed
    /// **by id** against the pre-call copy:
    ///
    /// - A field whose `name`, `kind`, `value`, `section`, `icon` (or extras) changed while
    ///   `f` left its `modified_at` untouched is bumped to `stamp(now, previous field
    ///   modified_at)`.
    ///   A rename is therefore an edit of the same field, not a delete plus an add.
    /// - A field whose id is not in the pre-call copy counts as new: it gets
    ///   `stamp(carried if non-zero else now, previous item modified_at)`.
    /// - A field id that is in the pre-call copy but not after `f` was removed: the item
    ///   gets a [`FieldTombstone`] for it (01 §4 `removed_fields`) stamped at the item's new
    ///   floor, lifted to the removed field's own `modified_at` if that was ahead, so a merge
    ///   with a peer that still holds the field drops it (03 §5) instead of bringing it back.
    ///   Prefer [`UnlockedVault::remove_field`] for a single removal.
    /// - A field present after `f` whose id has a removal marker (re-added by id, e.g. an
    ///   undo) wins: it is stamped `stamp(now, marker.removed_at)` if it was not already past
    ///   the marker, and the marker is dropped. Only a strictly newer stamp makes the field
    ///   survive on every peer.
    /// - `title`, `favorite`, `tags` and `icon` are diffed too (01 §4 per-attribute stamps):
    ///   a changed attribute whose stamp `f` left untouched gets `stamp(now, its previous
    ///   effective stamp)`; an unchanged one keeps its stamp, except that an unset (legacy)
    ///   one is pinned at the previous item stamp, as by every mutation (see [`restamp`]);
    ///   a stamp `f` explicitly cleared stays cleared.
    /// - `item.modified_at = max(stamp(now, previous), all field.modified_at, attribute
    ///   stamps, deleted_at, new markers)`.
    ///
    /// where `stamp(now, prev) = max(now, prev + 1)` (see [`stamp`]). The spec formula is
    /// `max(fields, deleted_at, now)`; the strictly-advancing floor is added so a mutation
    /// made under clock skew (`now <= prev`) still beats the untouched peer copy it was made
    /// from in a merge, instead of tying on `(modified_at, device_id)` and losing.
    /// - `item.device_id = self.device_id`.
    ///
    /// `f` may change `id`; the change is ignored (the item stays under `id`). Changing a
    /// *field's* id is a removal of the old id plus a new field. Duplicate field names are
    /// fine; duplicate field ids are an error.
    ///
    /// # Errors
    ///
    /// `Malformed("unknown item ..")` if `id` is not in the vault (the error enum has no
    /// dedicated variant yet). `Malformed("attachment ..")` if `f` left an attachment
    /// reference that fails [`crate::attachment::validate_ref`], `Malformed("duplicate
    /// attachment ..")` if `f` left an attachment id on the item more often than it was
    /// there before the call (twice, for every item this crate wrote; an item that came
    /// out of a file already holding an id twice stays editable, and `f` may drop the
    /// extra copy), `Malformed("duplicate field id ..")` if two fields share an id; the
    /// item is then restored to its pre-call state.
    ///
    /// # Format 5
    ///
    /// The ids are never `f`'s to set (`lineage::settle_write`, design §4 "Writes"): `rev`
    /// and `prior` of a field come from the item as it was, a changed VALUE gets a fresh
    /// `rev` and, for a field that was a password or PIN before the call, a history entry
    /// for the old value at the field's new stamp; deletion markers and legacy stamps stay
    /// as they were; a history entry `f` added or altered keeps its value under a fresh
    /// id, one it removed is gone without a marker. Below format 5 whatever ids `f` left
    /// are cleared, and a changed value records nothing (only `set_field` does there).
    pub fn update<F: FnOnce(&mut Item)>(
        &mut self,
        id: Uuid,
        now: Millis,
        f: F,
    ) -> Result<(), VaultError> {
        let device_id = self.device_id;
        let version = self.header.format_version;
        let item = self.items.get_mut(&id).ok_or_else(|| unknown_item(id))?;
        let before = item.clone();
        f(item);
        item.id = id;
        if let Err(e) = check_attachment_refs(item)
            .and_then(|()| check_attachment_ids(item, Some(&before)))
            .and_then(|()| check_field_ids(item))
        {
            *item = before;
            return Err(e);
        }
        merge::normalize_attachments(&mut item.attachments);
        merge::normalize_attachment_tombstones(&mut item.removed_attachments);
        merge::normalize_removed_history(&mut item.removed_history);
        for field in &mut item.fields {
            match before.field_by_id(field.id) {
                Some(prev) => {
                    if field.modified_at == prev.modified_at
                        && !merge::field_content_eq(field, prev)
                    {
                        field.modified_at = stamp(now, prev.modified_at);
                    }
                }
                None => {
                    let carried = if field.modified_at == 0 {
                        now
                    } else {
                        field.modified_at
                    };
                    field.modified_at = stamp(carried, before.modified_at);
                }
            }
        }
        let mut floor = stamp(now, before.modified_at);
        for prev in &before.fields {
            if item.field_by_id(prev.id).is_none() {
                let removed_at = floor.max(prev.modified_at);
                floor = removed_at;
                item.removed_fields.push(FieldTombstone {
                    id: prev.id,
                    removed_at,
                });
            }
        }
        reconcile_field_tombstones(item, now);
        merge::normalize_field_tombstones(&mut item.removed_fields);
        // Per-attribute stamps (01 §4): an attribute `f` changed without moving its own
        // stamp is stamped `stamp(now, its previous effective stamp)`; an unchanged one
        // keeps its stamp. A stamp `f` explicitly cleared (`Some` -> `None`) stays `None`
        // (`restamp` would pin it, so it is cleared again afterwards); the attribute then
        // reads as the item's `modified_at`, the pre-stamp shape.
        let changed = [
            (item.title != before.title, before.title_stamp()),
            (item.favorite != before.favorite, before.favorite_stamp()),
            (item.tags != before.tags, before.tags_stamp()),
            (item.icon != before.icon, before.icon_stamp()),
        ];
        let stamps = [
            (&mut item.title_modified_at, before.title_modified_at),
            (&mut item.favorite_modified_at, before.favorite_modified_at),
            (&mut item.tags_modified_at, before.tags_modified_at),
            (&mut item.icon_modified_at, before.icon_modified_at),
        ];
        let mut cleared = [false; 4];
        for (i, ((was_changed, prev_effective), (current, prev))) in
            changed.into_iter().zip(stamps).enumerate()
        {
            if was_changed && *current == prev {
                *current = Some(stamp(now, prev_effective));
            }
            cleared[i] = prev.is_some() && current.is_none();
        }
        restamp(item, floor, device_id);
        for (was_cleared, stamp) in cleared.into_iter().zip([
            &mut item.title_modified_at,
            &mut item.favorite_modified_at,
            &mut item.tags_modified_at,
            &mut item.icon_modified_at,
        ]) {
            if was_cleared {
                *stamp = None;
            }
        }
        lineage::settle_write(version, item, Some(&before));
        Ok(())
    }

    /// Replace the value of the field with id `field_id` and stamp it `stamp(now,
    /// field.modified_at)` (strictly advancing, see [`stamp`]). For a [`FieldKind::Password`]
    /// or [`FieldKind::Pin`] field (pin since 2026-11-15; one rule, `merge::keeps_history`)
    /// the previous value is pushed onto `history` as `(value, replaced_at = that stamp,
    /// field_id)`; history is kept newest-first and capped at [`HISTORY_CAP`]. Every
    /// other kind, including a [`FieldKind::Section`] heading (allowed, though its value is
    /// ignored), writes nothing to history. The stamp is advanced past any stamp in the
    /// item's `removed_history` (a deleted entry's stamp, 03 §5: the new entry would be
    /// dropped by the next merge) and past any `replaced_at` already in the item's
    /// `history`, so every entry on an item carries a unique stamp and removing one never
    /// removes another (two history-keeping fields saved with the same `now` would
    /// otherwise share one). Only the latter is reachable under the monotone stamp rule;
    /// the former needs a field timestamp moved back by hand through `update`. An entry a
    /// merge makes for a conflict loser follows the same idea (03 §5, 2026-12-06): it is
    /// recorded under the first free stamp from the losing field's `modified_at`, so it
    /// never shares a stamp with an entry or a removal marker present at that merge. The
    /// item is restamped as in [`UnlockedVault::update`].
    ///
    /// # Errors
    ///
    /// `Malformed("unknown item ..")` if `id` is not in the vault; [`VaultError::FieldNotFound`]
    /// if the item has no field with `field_id`. A missing field is not created
    /// (interpretation: callers add fields through `update`). `Malformed("history stamps
    /// .. exhausted ..")` if a history-keeping field's stamp walk would pass `u64::MAX`
    /// (a peer file may carry such stamps); nothing is changed on error.
    ///
    /// # Format 5
    ///
    /// The stamp is `stamp(now, field.modified_at)` and no more: nothing is keyed by a
    /// stamp, so there is no walk to a free one and no exhaustion error. The value's id
    /// and the history entry follow `lineage::settle_write` (design §4 "Writes"); setting
    /// the value the field already has restamps it, keeps its `rev` and records nothing.
    pub fn set_field(
        &mut self,
        id: Uuid,
        field_id: Uuid,
        value: SecretString,
        now: Millis,
    ) -> Result<(), VaultError> {
        let device_id = self.device_id;
        let version = self.header.format_version;
        let item = self.items.get_mut(&id).ok_or_else(|| unknown_item(id))?;
        let item_floor = stamp(now, item.modified_at);
        // Format 5 records the replaced value by its id, from the item as it was.
        let before = (version >= format::VALUE_ID_VERSION).then(|| item.clone());
        let field = item
            .fields
            .iter_mut()
            .find(|f| f.id == field_id)
            .ok_or(VaultError::FieldNotFound)?;
        let mut at = stamp(now, field.modified_at);
        let by_stamp = before.is_none() && merge::keeps_history(field.kind);
        if by_stamp {
            // Every history entry on an item gets a stamp of its own: `removed_history` is
            // keyed by stamp alone (03 §5), so two entries sharing one would be removed
            // together. Skip removed stamps and stamps already used by this item's history
            // (two history-keeping fields saved with one `now`). A peer file may carry
            // u64::MAX stamps, so the walk is checked: running out of range is an error,
            // not a hang, and nothing has been changed yet at this point.
            while item.removed_history.contains(&at)
                || item.history.iter().any(|h| h.replaced_at == at)
            {
                at = at.checked_add(1).ok_or_else(|| {
                    VaultError::Malformed(format!(
                        "history stamps of item {id} exhausted at u64::MAX"
                    ))
                })?;
            }
        }
        let previous = std::mem::replace(&mut field.value, value);
        field.modified_at = at;
        if by_stamp {
            item.history.push(HistoryEntry {
                value: previous,
                replaced_at: at,
                field_id: Some(field_id),
                rev: None,
            });
            merge::normalize_history(&mut item.history);
        }
        restamp(item, item_floor, device_id);
        if let Some(before) = &before {
            lineage::settle_write(version, item, Some(before));
        }
        Ok(())
    }

    /// [`UnlockedVault::set_field`] addressed by label: the one non-section field whose
    /// `name` equals `name` ASCII case-insensitively (the same rule as [`Item::field`]). A
    /// convenience for importers, the CLI and tests; the app should address fields by id.
    ///
    /// # Errors
    ///
    /// `Malformed("unknown item ..")`; [`VaultError::FieldNotFound`] if no non-section field
    /// has that name (an empty `name` matches nothing); [`VaultError::AmbiguousField`] if
    /// more than one does, since names are not unique. Nothing is changed on error.
    pub fn set_field_named(
        &mut self,
        id: Uuid,
        name: &str,
        value: SecretString,
        now: Millis,
    ) -> Result<(), VaultError> {
        let field_id = self.resolve_field_name(id, name)?;
        self.set_field(id, field_id, value, now)
    }

    /// The id of the single non-section field of item `id` named `name` (ASCII
    /// case-insensitive, empty never matches).
    fn resolve_field_name(&self, id: Uuid, name: &str) -> Result<Uuid, VaultError> {
        let item = self.items.get(&id).ok_or_else(|| unknown_item(id))?;
        let mut matches = item.fields.iter().filter(|f| {
            f.kind != FieldKind::Section && !name.is_empty() && f.name.eq_ignore_ascii_case(name)
        });
        let first = matches.next().ok_or(VaultError::FieldNotFound)?;
        if matches.next().is_some() {
            return Err(VaultError::AmbiguousField);
        }
        Ok(first.id)
    }

    /// Remove the field with id `field_id` from item `id`, leave a [`FieldTombstone`] with
    /// `removed_at` = the item's new stamp (lifted to the removed field's own `modified_at`
    /// if that was ahead, so the marker always covers it), and restamp the item like every
    /// other mutation. The marker is what keeps the removal across a merge: a peer that
    /// still carries the field drops it because `removed_at >= field.modified_at` (03 §5),
    /// while a peer that edited the field strictly later keeps it and drops the marker.
    /// Markers are kept newest first, one per id, capped at [`FIELD_TOMBSTONE_CAP`] only by a
    /// merge that finds the field absent on both sides (never by a local removal), and
    /// purged by [`UnlockedVault::purge_tombstones_older_than`]. History entries that
    /// mention the field are left alone. In a format 5 vault they then belong to no live
    /// field and share one group of ten with the entries that name none (design §4, §8),
    /// so the oldest can leave here; the field's `prior` goes with it, no value is
    /// recorded and no history marker is written.
    ///
    /// # Errors
    ///
    /// `Malformed("unknown item ..")`; [`VaultError::FieldNotFound`].
    pub fn remove_field(
        &mut self,
        id: Uuid,
        field_id: Uuid,
        now: Millis,
    ) -> Result<(), VaultError> {
        let device_id = self.device_id;
        let at_5 = self.header.format_version >= format::VALUE_ID_VERSION;
        let item = self.items.get_mut(&id).ok_or_else(|| unknown_item(id))?;
        let idx = item
            .fields
            .iter()
            .position(|f| f.id == field_id)
            .ok_or(VaultError::FieldNotFound)?;
        let removed = item.fields.remove(idx);
        let floor = stamp(now, item.modified_at).max(removed.modified_at);
        item.removed_fields.push(FieldTombstone {
            id: field_id,
            removed_at: floor,
        });
        merge::normalize_field_tombstones(&mut item.removed_fields);
        restamp(item, floor, device_id);
        if at_5 {
            lineage::normalize(item);
        }
        Ok(())
    }

    /// Delete the history entry (or entries) of item `id` stamped `replaced_at` and record the
    /// stamp in `removed_history` (01 §4) so the deletion survives a merge with a peer that
    /// still holds the entry (03 §5). The value is never recorded, only the stamp. A merge
    /// can leave two entries with the same stamp (different values); the marker is keyed by
    /// stamp alone, so they are removed together here too. The stamp list is kept newest
    /// first, deduplicated, capped at [`HISTORY_CAP`] and purged by
    /// [`UnlockedVault::purge_tombstones_older_than`]. The item is restamped like every
    /// other mutation (`modified_at = stamp(now, previous)`, `device_id = self.device_id`).
    ///
    /// # Errors
    ///
    /// `Malformed("unknown item ..")` / `Malformed("unknown history entry ..")` if no history
    /// entry carries `replaced_at`.
    ///
    /// # Format 5
    ///
    /// Nothing is keyed by a stamp there and several entries can share one, so this call
    /// deletes every entry at `replaced_at`, each by a marker on its own id in
    /// `removed_history_ids` (design §4 "Deletion", §6; `lineage::deletion_marks`), and
    /// leaves an entry that is the current value of its live field. If nothing else is at
    /// that stamp it fails with `Malformed(".. is the current value ..")` and changes
    /// nothing. To delete one entry use [`UnlockedVault::remove_history_entry_by_rev`].
    pub fn remove_history_entry(
        &mut self,
        id: Uuid,
        replaced_at: Millis,
        now: Millis,
    ) -> Result<(), VaultError> {
        let device_id = self.device_id;
        let at_5 = self.header.format_version >= format::VALUE_ID_VERSION;
        let item = self.items.get_mut(&id).ok_or_else(|| unknown_item(id))?;
        if !item.history.iter().any(|h| h.replaced_at == replaced_at) {
            return Err(VaultError::Malformed(format!(
                "unknown history entry {replaced_at} on item {id}"
            )));
        }
        if at_5 {
            return match self.delete_history(id, now, |h| h.replaced_at == replaced_at)? {
                true => Ok(()),
                false => Err(current_value(id)),
            };
        }
        item.history.retain(|h| h.replaced_at != replaced_at);
        item.removed_history.push(replaced_at);
        merge::normalize_removed_history(&mut item.removed_history);
        restamp(item, stamp(now, item.modified_at), device_id);
        Ok(())
    }

    /// Delete the history entry of item `id` whose id is `rev` (format 5, design §4
    /// "Deletion"): the call a list of entries should use, since a stamp does not name one
    /// entry there. Marks and restamps as [`UnlockedVault::remove_history_entry`] does. For
    /// an entry written before format 5 the field form of its value is marked too (§6), so
    /// a second entry can leave with it: one a merge recorded for the same value of the
    /// same field under that id.
    ///
    /// # Errors
    ///
    /// `Malformed("unknown item ..")`; `Malformed("unknown history entry ..")` if no entry
    /// has that id, which is every call below format 5; `Malformed(".. is the current
    /// value ..")` for an entry that is the current value of its live field. No message
    /// holds the id. Nothing is changed on error.
    pub fn remove_history_entry_by_rev(
        &mut self,
        id: Uuid,
        rev: &Rev,
        now: Millis,
    ) -> Result<(), VaultError> {
        let named = |h: &HistoryEntry| h.rev.as_ref() == Some(rev);
        let item = self.items.get(&id).ok_or_else(|| unknown_item(id))?;
        let below_5 = self.header.format_version < format::VALUE_ID_VERSION;
        if below_5 || !item.history.iter().any(named) {
            let what = format!("unknown history entry on item {id}");
            return Err(VaultError::Malformed(what));
        }
        match self.delete_history(id, now, named)? {
            true => Ok(()),
            false => Err(current_value(id)),
        }
    }

    /// The format 5 deletion behind the three history calls: mark every entry `pick`
    /// chooses that may be deleted, restamp the item, normal form. `Ok(false)`, with
    /// nothing changed and no restamp, when there is none.
    fn delete_history(
        &mut self,
        id: Uuid,
        now: Millis,
        pick: impl Fn(&HistoryEntry) -> bool,
    ) -> Result<bool, VaultError> {
        let device_id = self.device_id;
        let item = self.items.get_mut(&id).ok_or_else(|| unknown_item(id))?;
        let marks = lineage::deletion_marks(item, pick);
        if marks.is_empty() {
            return Ok(false);
        }
        restamp(item, stamp(now, item.modified_at), device_id);
        lineage::remove_marked(item, marks);
        Ok(true)
    }

    /// Delete every history entry of item `id` and record all their stamps in
    /// `removed_history` (see [`UnlockedVault::remove_history_entry`]); the item is restamped.
    /// An item with no history is left untouched (no restamp), so the call is idempotent.
    ///
    /// The stamp list is capped at [`HISTORY_CAP`] (01 §4): the newest stamps win. When the
    /// list already held stamps from earlier removals, the oldest ones fall off, and a peer
    /// that still carries an entry with such a stamp can in theory bring it back at the next
    /// merge. Accepted (lead decision 2026-10-29): history is itself capped at the same
    /// number, so this only affects entries that were already deleted before.
    ///
    /// In a format 5 vault every entry is marked by its id instead, except one that is the
    /// current value of its live field, which stays (design §4 "Deletion"); with nothing
    /// to delete the item is left untouched as well. The markers are not capped here.
    ///
    /// # Errors
    ///
    /// `Malformed("unknown item ..")`.
    pub fn clear_history(&mut self, id: Uuid, now: Millis) -> Result<(), VaultError> {
        if self.header.format_version >= format::VALUE_ID_VERSION {
            return self.delete_history(id, now, |_| true).map(|_| ());
        }
        let device_id = self.device_id;
        let item = self.items.get_mut(&id).ok_or_else(|| unknown_item(id))?;
        if item.history.is_empty() {
            return Ok(());
        }
        item.removed_history
            .extend(item.history.drain(..).map(|h| h.replaced_at));
        merge::normalize_removed_history(&mut item.removed_history);
        restamp(item, stamp(now, item.modified_at), device_id);
        Ok(())
    }

    /// Turn an item into a tombstone: `deleted_at = modified_at = stamp(now, modified_at)`
    /// (see [`stamp`]), `device_id = self.device_id`. The floor matters: a `deleted_at` behind
    /// the item's own `modified_at` would lose the merge tombstone rule
    /// (`deleted_at >= other.modified_at`) to any peer's untouched copy and silently undo the
    /// delete under clock skew.
    ///
    /// The whole item stays under the tombstone (02 "Recently Deleted", 2026-11-03): fields,
    /// history, attachment references, extras and the removal markers are all kept, so the
    /// item can be [`UnlockedVault::recover`]ed from the trash. Content leaves the file only
    /// through [`UnlockedVault::delete_permanently`] / [`UnlockedVault::expire_deleted`]
    /// (strip) or [`UnlockedVault::purge_tombstones_older_than`] (drop the record).
    ///
    /// Deleting a tombstone that is still in the trash ([`Item::is_trashed`]) again moves
    /// `deleted_at` forward, as before. Deleting a **stripped** tombstone (not trashed) is a
    /// no-op that returns `Ok(())` without restamping: moving its `deleted_at` forward would
    /// re-arm the one-tombstone merge rule against a peer that has since recovered the item
    /// (A recovers at t, B still holds the empty shell and deletes it at t' > t: the shell
    /// would win and the recovered content would be lost on both sides). There is nothing
    /// in the shell to delete, so nothing is lost by leaving it alone.
    ///
    /// After this call `deleted_at == modified_at` holds by construction: the item is
    /// restamped first and the resulting `modified_at` is copied into `deleted_at`, so the
    /// equality does not depend on the 01 §4 writer invariant (a field or attribute stamp
    /// above the item stamp in a foreign file would otherwise leave `modified_at` ahead).
    /// [`Item::is_trashed`] reads trash membership off exactly this equality.
    ///
    /// # Errors
    ///
    /// `Malformed("unknown item ..")` if `id` is not in the vault.
    pub fn delete(&mut self, id: Uuid, now: Millis) -> Result<(), VaultError> {
        let device_id = self.device_id;
        let item = self.items.get_mut(&id).ok_or_else(|| unknown_item(id))?;
        if item.is_deleted() && !item.is_trashed() {
            return Ok(());
        }
        let at = stamp(now, item.modified_at);
        item.deleted_at = Some(at);
        restamp(item, at, device_id);
        item.deleted_at = Some(item.modified_at);
        debug_assert!(item.is_trashed());
        Ok(())
    }

    /// Take an item back out of the trash (02 "Recently Deleted"): clear `deleted_at` on a
    /// tombstone that is in the trash ([`Item::is_trashed`]: it still has content, or it
    /// never had any and has not been stripped) and restamp it like every other mutation
    /// (`modified_at = stamp(now, previous)`, `device_id = self.device_id`).
    /// The restamp is what makes the recovery stick: the live item's `modified_at` is now
    /// strictly past the tombstone's `deleted_at`, so a peer still holding the tombstone
    /// loses the one-tombstone merge rule (03 §5: an edit after the delete resurrects).
    /// Everything under the tombstone (title, tags, favorite, icon, fields, history,
    /// attachments, markers, extras) comes back untouched.
    ///
    /// # Errors
    ///
    /// `Malformed("unknown item ..")` if `id` is not in the vault; `Malformed("item .. is not
    /// deleted")` if it is live; `Malformed("item .. is not in the trash")` if it is a
    /// stripped tombstone (nothing left to recover, and resurrecting an empty shell would
    /// only race the strip that is propagating). All three reuse `Malformed`, like every
    /// other precondition failure on a mutation (`unknown_item`, duplicate attachment, last
    /// slot): 01 §7 has no variant for a caller-side precondition and the messages are
    /// distinct.
    pub fn recover(&mut self, id: Uuid, now: Millis) -> Result<(), VaultError> {
        let device_id = self.device_id;
        let item = self.items.get_mut(&id).ok_or_else(|| unknown_item(id))?;
        if !item.is_deleted() {
            return Err(not_deleted(id));
        }
        if !item.is_trashed() {
            return Err(VaultError::Malformed(format!(
                "item {id} is not in the trash"
            )));
        }
        // Same floor as `strip_tombstone`: past `deleted_at` too, so the recovered item is
        // strictly newer than the tombstone it came from even when a foreign file put
        // `deleted_at` ahead of `modified_at`.
        let previous = item.modified_at.max(item.deleted_at.unwrap_or(0));
        item.deleted_at = None;
        restamp(item, stamp(now, previous), device_id);
        Ok(())
    }

    /// Strip a tombstone (02 "Recently Deleted"): empty `fields`, `history`, `attachments`,
    /// `removed_fields`, `removed_attachments`, `removed_history`, `removed_history_ids`
    /// (format 5: an id derived from a deleted value must not outlive it) and `extras`,
    /// keep `id`,
    /// `title`, `tags`, `favorite`, `icon`, `created_at`, `deleted_at` and the per-attribute
    /// stamps, and restamp (`modified_at = stamp(now, previous)`, `device_id =
    /// self.device_id`). The restamp is what propagates the strip: both sides are tombstones,
    /// so the merge takes the whole item with the greater `(modified_at, device_id)` (03 §5),
    /// and the stripped copy is strictly newer than the content copy it was made from. The
    /// record's unknown plaintext extras (`record_extras`) are dropped too, as
    /// [`UnlockedVault::purge_tombstones_older_than`] does: they belonged to the content
    /// record, not the shell. Secrets are dropped in place through their zeroizing types,
    /// never copied. Stripping an already stripped tombstone is allowed and only restamps.
    ///
    /// The result is what every tombstone was before 2026-11-03; the format is unchanged
    /// (01 §4: fields may be empty on a tombstone).
    ///
    /// # Errors
    ///
    /// `Malformed("unknown item ..")` if `id` is not in the vault; `Malformed("item .. is not
    /// deleted")` if it is live (delete first; stripping a live item would be a silent data
    /// loss path). See [`UnlockedVault::recover`] for why `Malformed`.
    pub fn delete_permanently(&mut self, id: Uuid, now: Millis) -> Result<(), VaultError> {
        let device_id = self.device_id;
        let item = self.items.get_mut(&id).ok_or_else(|| unknown_item(id))?;
        if !item.is_deleted() {
            return Err(not_deleted(id));
        }
        strip_tombstone(item, now, device_id);
        self.record_extras.remove(&id);
        Ok(())
    }

    /// Strip ([`UnlockedVault::delete_permanently`]) every tombstone in the trash
    /// ([`Item::is_trashed`]) whose `deleted_at < cutoff` (strictly older), restamping each
    /// with `now`, and return how many were stripped. Idempotent: a second call with the
    /// same `cutoff` finds nothing in the trash and returns 0 (a stripped tombstone is never
    /// restamped again by this: the strip's restamp is what takes a content-less tombstone
    /// out of the trash). The retention window is the caller's: the app passes
    /// `now - 30 days`. Live items and tombstones inside the window are untouched. Does not
    /// drop records; that stays [`UnlockedVault::purge_tombstones_older_than`].
    pub fn expire_deleted(&mut self, cutoff: Millis, now: Millis) -> usize {
        let device_id = self.device_id;
        let mut count = 0;
        for (id, item) in &mut self.items {
            if matches!(item.deleted_at, Some(d) if d < cutoff) && item.is_trashed() {
                strip_tombstone(item, now, device_id);
                self.record_extras.remove(id);
                count += 1;
            }
        }
        count
    }

    /// The Recently Deleted list: tombstones in the trash ([`Item::is_trashed`]), in id
    /// order. Stripped tombstones are not listed (there is nothing to recover); live items
    /// never are. A title-only item is listed like any other until it is stripped.
    pub fn deleted_items(&self) -> impl Iterator<Item = &Item> {
        self.items.values().filter(|i| i.is_trashed())
    }

    /// Append an attachment reference to an item (01 §4, v1.1) and restamp the item like any
    /// other mutation (`modified_at = stamp(now, previous)`, `device_id = self.device_id`).
    /// The caller seals the blob with [`crate::attachment::seal`] using the same reference;
    /// this only records it. Tombstones accept references too (a resurrected item keeps them).
    ///
    /// `r.added_at` is clamped to at most the item's new stamp, so a reference can never sit
    /// in the future relative to the item that carries it (a later removal marker, which is
    /// stamped from the item, must be able to cover it: `removed_at >= added_at`).
    ///
    /// # Errors
    ///
    /// `Malformed("unknown item ..")` if `id` is not in the vault; `Malformed("duplicate
    /// attachment ..")` if the item already references `r.id` or carries a removal marker
    /// for it (blobs are immutable and ids are never reused, so a second reference can only
    /// be a caller bug, and a re-added removed id would be dropped again by the next merge);
    /// `Malformed("attachment ..")` if `r` fails [`crate::attachment::validate_ref`] (it
    /// could never match a blob and the parser would reject the file on the next unlock).
    pub fn add_attachment_ref(
        &mut self,
        id: Uuid,
        r: AttachmentRef,
        now: Millis,
    ) -> Result<(), VaultError> {
        attachment::validate_ref(&r)
            .map_err(|e| VaultError::Malformed(format!("attachment {}: {e}", r.id)))?;
        let device_id = self.device_id;
        let item = self.items.get_mut(&id).ok_or_else(|| unknown_item(id))?;
        if item.attachment(r.id).is_some() || item.removed_attachments.iter().any(|t| t.id == r.id)
        {
            return Err(VaultError::Malformed(format!(
                "duplicate attachment {} on item {id}",
                r.id
            )));
        }
        let floor = stamp(now, item.modified_at);
        let mut r = r;
        r.added_at = r.added_at.min(floor);
        item.attachments.push(r);
        // Keep the merge's canonical `(added_at, id)` order locally too, so merging with a
        // copy of this vault is a no-op (see `merge::normalize_attachments`).
        merge::normalize_attachments(&mut item.attachments);
        restamp(item, floor, device_id);
        Ok(())
    }

    /// Remove the attachment reference `attachment` from item `id` (every reference with
    /// that id, should the item hold it more than once), leave an
    /// [`AttachmentTombstone`] with `removed_at` = the item's new stamp, and restamp the item
    /// as in [`UnlockedVault::add_attachment_ref`]. The new stamp is at least the removed
    /// reference's `added_at` (a reference added under a clock that was ahead, or carried in
    /// by `insert`/`update`, could otherwise outrun its marker and come back at the next
    /// merge), so the item's `modified_at` may jump forward to it. The blob is not touched here; `vault-sync`
    /// garbage-collects blobs no live reference points at (see
    /// [`UnlockedVault::attachment_ids`]).
    ///
    /// The marker is what keeps the removal across a merge: a peer that still carries the
    /// reference drops it because `removed_at >= added_at` (see `merge`). Markers are kept
    /// newest first and purged by [`UnlockedVault::purge_tombstones_older_than`]. A local
    /// removal never drops a marker; the cap [`ATTACHMENT_TOMBSTONE_CAP`] is applied only by
    /// a merge, oldest first, to markers whose reference neither side still holds (03 §5,
    /// same discipline as `removed_fields`).
    ///
    /// # Errors
    ///
    /// `Malformed("unknown item ..")` / `Malformed("unknown attachment ..")`.
    pub fn remove_attachment_ref(
        &mut self,
        id: Uuid,
        attachment: Uuid,
        now: Millis,
    ) -> Result<(), VaultError> {
        let device_id = self.device_id;
        let item = self.items.get_mut(&id).ok_or_else(|| unknown_item(id))?;
        let idx = item
            .attachments
            .iter()
            .position(|a| a.id == attachment)
            .ok_or_else(|| {
                VaultError::Malformed(format!("unknown attachment {attachment} on item {id}"))
            })?;
        // Every reference with this id goes, not only the first: an item read from a file
        // may hold one id twice (the decoder accepts it; no call writes it), and a copy
        // left beside the marker would be dropped by the next merge and would make every
        // later `update` of the item fail. The marker covers the newest of them.
        let mut newest = item.attachments.remove(idx).added_at;
        item.attachments.retain(|a| {
            let same = a.id == attachment;
            if same {
                newest = newest.max(a.added_at);
            }
            !same
        });
        let floor = stamp(now, item.modified_at).max(newest);
        item.removed_attachments.push(AttachmentTombstone {
            id: attachment,
            removed_at: floor,
        });
        merge::normalize_attachment_tombstones(&mut item.removed_attachments);
        restamp(item, floor, device_id);
        Ok(())
    }

    /// Every attachment id referenced by a *live* reference on any item, item tombstones
    /// included, in item-id order. Removed references (those with an [`AttachmentTombstone`])
    /// are not listed, so their blobs are prunable. A blob whose id is not in this set is an
    /// orphan (03 §1.1); item tombstones keep their references until purged so a peer learns
    /// about the deletion before the blob can go.
    pub fn attachment_ids(&self) -> impl Iterator<Item = Uuid> + '_ {
        self.items
            .values()
            .flat_map(|item| item.attachments.iter().map(|a| a.id))
    }

    /// `(item id, reference)` for every attachment reference in the vault, in item-id order
    /// and, within an item, in the stored `(added_at, id)` order. Covers live items and
    /// tombstones that still hold references (Recently Deleted); a stripped tombstone has
    /// none. The input of a re-seal (03 §1.2); see
    /// [`UnlockedVault::replace_attachment_refs`].
    pub fn attachment_refs(&self) -> impl Iterator<Item = (Uuid, &AttachmentRef)> {
        self.items
            .iter()
            .flat_map(|(id, item)| item.attachments.iter().map(move |a| (*id, a)))
    }

    /// Swap attachment references after a re-seal (01 §3, 03 §1.2, security review
    /// 2026-11-28 L-29). Each swap is `(item id, old attachment id, new reference)`:
    ///
    /// - the old reference is removed and leaves an [`AttachmentTombstone`], as
    ///   [`UnlockedVault::remove_attachment_ref`] does, so a peer still holding it drops it;
    /// - the new reference is added as [`UnlockedVault::add_attachment_ref`] adds it
    ///   (validated, `added_at` clamped to the item's new stamp, `(added_at, id)` order);
    /// - an item `icon` of kind `image` whose `value` parses as the old id (the app writes
    ///   the lowercase hyphenated form and reads any form `Uuid::parse_str` accepts) is
    ///   pointed at the new id in the lowercase hyphenated form, colour and unknown keys
    ///   kept, and `icon_modified_at` is set to the item's new stamp.
    ///
    /// An item is stamped ONCE however many swaps name it: `floor = max(stamp(now,
    /// previous), added_at of every reference removed from it)`, every marker written here
    /// gets `removed_at = floor`, and the item is restamped at `floor` with this device's
    /// id. Tombstones are swapped like live items; `deleted_at` is not touched and nothing
    /// is stripped. A tombstone that held a reference holds the new one afterwards, so it
    /// still has content and stays in the trash ([`Item::is_trashed`]) wherever its
    /// `modified_at` moved.
    ///
    /// The CALLER supplies each new reference complete: nothing is copied from the old one.
    /// A re-seal must therefore carry the old reference's `name`, `size`, `added_at` and
    /// unknown keys (`extras`, 01 §9) into the new one itself; whatever the new reference
    /// holds is stored as given (only `added_at` is clamped), and whatever it lacks is gone.
    ///
    /// All or nothing: the swaps are applied to copies of the items they name and the
    /// copies replace the originals only after the last swap succeeded. An empty slice
    /// changes nothing (no restamp). To swap and rotate the key as one step use
    /// [`UnlockedVault::replace_attachment_refs_and_rotate`].
    ///
    /// Interpretation (stricter reading of "a new id equal to any existing id"): a new id
    /// must not equal any reference id or any removal-marker id on ANY item of the vault,
    /// nor another new id of the same call. Blob names are vault-wide, and a marker's id may
    /// still name a quarantined blob.
    ///
    /// # Errors
    ///
    /// `Malformed("unknown item ..")`; `Malformed("unknown attachment ..")` if the item does
    /// not hold the old id (also the second of two swaps naming the same item and old id:
    /// the first already removed it); `Malformed("attachment ..")` if a new reference fails
    /// [`crate::attachment::validate_ref`]; `Malformed("duplicate attachment ..")` for a new
    /// id that is already taken, and for an old id the item holds twice (a state the
    /// decoder accepts and no call writes: one swap would leave the second copy beside
    /// the marker). The vault is then exactly as before the call.
    pub fn replace_attachment_refs(
        &mut self,
        swaps: &[(Uuid, Uuid, AttachmentRef)],
        now: Millis,
    ) -> Result<(), VaultError> {
        let items = self.stage_attachment_swaps(swaps, now)?;
        self.items.extend(items);
        Ok(())
    }

    /// The fallible half of [`UnlockedVault::replace_attachment_refs`]: every item the swaps
    /// name, as it will be after them (references swapped, markers written, icon repointed,
    /// restamped), keyed by id. `self` is not touched; committing is `self.items.extend(..)`.
    /// Empty for an empty slice.
    fn stage_attachment_swaps(
        &self,
        swaps: &[(Uuid, Uuid, AttachmentRef)],
        now: Millis,
    ) -> Result<BTreeMap<Uuid, Item>, VaultError> {
        let mut done = BTreeMap::new();
        if swaps.is_empty() {
            return Ok(done);
        }
        let mut taken: BTreeSet<Uuid> = self
            .items
            .values()
            .flat_map(|i| {
                let markers = i.removed_attachments.iter().map(|t| t.id);
                i.attachments.iter().map(|a| a.id).chain(markers)
            })
            .collect();
        /// Item copy, its stamp floor, and the (old id, new id) pairs applied to it.
        type Staged = (Item, Millis, Vec<(Uuid, Uuid)>);
        let mut staged: BTreeMap<Uuid, Staged> = BTreeMap::new();
        for (item_id, old, new) in swaps {
            attachment::validate_ref(new)
                .map_err(|e| VaultError::Malformed(format!("attachment {}: {e}", new.id)))?;
            let (item, floor, pairs) = match staged.entry(*item_id) {
                Entry::Occupied(e) => e.into_mut(),
                Entry::Vacant(e) => {
                    let item = self.items.get(item_id);
                    let item = item.ok_or_else(|| unknown_item(*item_id))?;
                    e.insert((item.clone(), stamp(now, item.modified_at), Vec::new()))
                }
            };
            let idx = item.attachments.iter().position(|a| a.id == *old);
            let idx = idx.ok_or_else(|| {
                VaultError::Malformed(format!("unknown attachment {old} on item {item_id}"))
            })?;
            // An item that holds the old id twice (the decoder accepts it, no call writes
            // it) cannot be swapped: the second copy would stay beside the marker.
            if item.attachments.iter().filter(|a| a.id == *old).count() > 1 {
                return Err(VaultError::Malformed(format!(
                    "duplicate attachment {old} on item {item_id}"
                )));
            }
            if !taken.insert(new.id) {
                return Err(VaultError::Malformed(format!(
                    "duplicate attachment {} on item {item_id}",
                    new.id
                )));
            }
            // Same lift as `remove_attachment_ref`: the marker must cover the removed ref.
            *floor = (*floor).max(item.attachments.remove(idx).added_at);
            item.attachments.push(new.clone());
            pairs.push((*old, new.id));
        }
        // Nothing below can fail.
        for (id, (mut item, floor, pairs)) in staged {
            let was_trashed = item.is_trashed();
            for (old, new) in pairs {
                item.removed_attachments.push(AttachmentTombstone {
                    id: old,
                    removed_at: floor,
                });
                if let Some(added) = item.attachments.iter_mut().find(|a| a.id == new) {
                    added.added_at = added.added_at.min(floor);
                }
                if let Some(icon) = &mut item.icon
                    && icon.kind == "image"
                    && Uuid::parse_str(&icon.value).is_ok_and(|v| v == old)
                {
                    icon.value = new.to_string();
                    item.icon_modified_at = Some(floor);
                }
            }
            merge::normalize_attachments(&mut item.attachments);
            merge::normalize_attachment_tombstones(&mut item.removed_attachments);
            restamp(&mut item, floor, self.device_id);
            debug_assert_eq!(item.is_trashed(), was_trashed);
            done.insert(id, item);
        }
        Ok(done)
    }

    /// Drop every item tombstone with `deleted_at < cutoff` (strictly older) and, on every
    /// remaining item, every attachment or field removal marker with `removed_at < cutoff`
    /// and every `removed_history` stamp `< cutoff`; in a format 5 vault also every history
    /// marker (`removed_history_ids`) with `removed_at < cutoff`, with the same trade-off:
    /// the entry it named can come back from a file older than the deletion.
    /// Returns how many *items* were removed.
    /// Live items are otherwise never touched (dropping a marker does not restamp the item:
    /// it changes nothing a peer could observe except that a stale copy of the reference,
    /// field or history entry could come back, which is the same trade-off as for item
    /// tombstones).
    ///
    /// **Choose `cutoff` conservatively.** A tombstone is the only thing that stops a peer's
    /// stale *live* copy from coming back: once it is purged, a merge from a device that has
    /// been offline since before the delete re-adds the item (`absent -> take theirs`).
    /// `cutoff` must therefore be older than the longest expected offline window plus clock
    /// skew, and `vault-sync` should purge only after a successful merge of every known peer
    /// copy, never on unlock.
    pub fn purge_tombstones_older_than(&mut self, cutoff: Millis) -> usize {
        let before = self.items.len();
        self.items
            .retain(|_, item| !matches!(item.deleted_at, Some(d) if d < cutoff));
        self.record_extras
            .retain(|id, _| self.items.contains_key(id));
        for item in self.items.values_mut() {
            item.removed_attachments.retain(|t| t.removed_at >= cutoff);
            item.removed_history.retain(|s| *s >= cutoff);
            item.removed_history_ids.retain(|m| m.removed_at >= cutoff);
            item.removed_fields.retain(|t| t.removed_at >= cutoff);
        }
        before - self.items.len()
    }

    /// Move a vault read from an older-format file up to [`FORMAT_VERSION`] (01 §9). A save
    /// never changes the prefix version on its own: the version is bound into every slot
    /// AAD (01 §2), so relabelling the file means re-wrapping every slot, and the core holds
    /// a KEK only for the credential it was given. This verifies `password`, re-wraps the
    /// `vault_key` (unchanged) into every `password` slot under the new version's AAD with
    /// fresh nonces, sets `header.format_version`, and stamps the header one past its own
    /// stamp (below). Items and the manifest are sealed under the new version's AADs on the
    /// next `serialize`.
    ///
    /// **The header stamp is `slots_modified_at + 1`, whatever `now` is** (owner decision
    /// 2026-12-21, review W-a of format 5 package 5; it was `max(now, stamp + 1)`). An
    /// upgrade changes no key and no password, so it must rank as the state it started
    /// from, moved by the least step that still tells the two headers apart. With the
    /// caller's clock, the device that upgraded LAST outranked a later rotation or
    /// password change made elsewhere: two vaults that rotated separately at two versions
    /// are refused ([`VaultError::StaleKeyEpoch`]) until the lower one upgrades, and that
    /// upgrade's fresh stamp then beat the other side's later change.
    ///
    /// 1. *A header without a stamp* reads as 0 ([`format::Header::slots_stamp`]) and gets
    ///    **1**, not `now`: the stamp the first plain save of such a file writes
    ///    ([`UnlockedVault::header_for_write`]). Only a version 1 file from before v1.1 that
    ///    no stamping build has saved or changed is in this state (`create`, every slot
    ///    change and every way to a later version stamp), so it carries no change to
    ///    protect, and 1 is the least stamp there is: at one version and epoch it loses to
    ///    every header that holds a real change (2 or later) and ties only with another
    ///    bare upgrade of the same file (point 2). `now` would let such an upgrade outrank
    ///    a twin that upgraded earlier and changed its password since.
    /// 2. *Two devices that upgrade one file* both land on `stamp + 1` with slot sets that
    ///    differ only in the wrapping nonces. The header tuple of the merge is
    ///    `(format_version, key_epoch, stamp, slots_device_id, canonical slot bytes)`:
    ///    the greater device id wins on both sides, and for a cloned device id the
    ///    greater slot bytes do, so both hold one header after one merge each way. Either
    ///    header wraps the same key under the same password.
    /// 3. A device that made a real slot change since the common header is at `stamp + 2`
    ///    or later once it is upgraded (each change and each upgrade moves the stamp by at
    ///    least one), so a bare upgrade never outranks it, and between two real changes
    ///    the upgrade adds one to each: the later one stays later. Residual: two changes
    ///    one millisecond apart, the earlier one made before its device's upgrade and the
    ///    later one after, tie on the stamp and fall to the device id.
    /// 4. No item stamp is written by an upgrade (below), so `now` has no use left. The
    ///    parameter stays so that no caller changes; pass anything. (A stamp of
    ///    `u64::MAX` stays where it is, saturating as every stamp does.)
    ///
    /// A rotation that is also the upgrade (a vault below version 4) IS a real change and
    /// keeps stamping `max(now, stamp + 1)` ([`UnlockedVault::commit_rotation`]).
    ///
    /// **`enclave`, `recovery` and opaque slots are dropped**, exactly as by
    /// [`UnlockedVault::rotate_vault_key`] and for the same reason: their KEKs are not
    /// derivable from the password, so they cannot be re-wrapped here, and under the new
    /// AAD they would silently fail. Re-enroll Touch ID afterwards.
    ///
    /// **From below version 3, so is every `password` slot that `password` does not
    /// verify** (security review 2026-12-04 L-52; [`UnlockedVault::verify_password`]): only
    /// the slots the KEK of `password` unwraps to this vault's key are re-wrapped and enter
    /// the new header, whether or not the old header is stamped. Before this rule every
    /// `password` slot was re-wrapped, so slots that anyone able to write a never-stamped
    /// file had added (up to the 256-slot cap, 37 KiB of header) came out of the upgrade
    /// holding the real vault key under `password` and bound by the version 4 manifest. A
    /// stamp below version 3 does not vouch for them either: it can be the blind first
    /// save of such a file (L-02), by an older build or by a session opened through a key
    /// slot. Nothing is lost that the old rule kept: it left every password slot wrapped
    /// under this one password, so a slot that had opened with another password stopped
    /// doing so at the upgrade anyway. A vault at version 3 keeps all of its password
    /// slots on the way to 4 (its whole header is bound by its manifest).
    ///
    /// **To version 5** (`docs/format-5-design.md` §6) every item, live, in the trash or a
    /// stripped shell, is converted by `lineage::enter_format_5`: each value and each
    /// history entry gets its id, DERIVED from what the file holds (UUIDv5), so two devices
    /// that upgrade the same state independently hold the same items; `prior` starts
    /// empty, a legacy `removed_history` stamp stays, and no item is restamped. A vault at
    /// 4 loses nothing else but its non-password slots. From then on the vault is written
    /// and merged by the format 5 rules, and a merge with a copy still at 4 adopts that
    /// copy ([`UnlockedVault::merge_from`]). The move is explicit and one-way: an unlock
    /// (read-only or not) and a plain save never perform it, and a vault at 4 keeps the
    /// format 4 rules until this call or a merge with a vault at 5.
    ///
    /// Call this only when
    /// `header().format_version < FORMAT_VERSION`; otherwise it is a no-op that does not
    /// even run the KDF. The three rotation entry points do the same move themselves on a
    /// vault below version 4 ([`UnlockedVault::rotate_vault_key`]), so a rotated vault
    /// never needs this call.
    ///
    /// **Every plaintext unknown key is dropped too** when the vault comes from below
    /// [`format::PLAINTEXT_BINDING_VERSION`] (owner decisions 2026-11-27). Version 3 binds
    /// every plaintext key into the manifest, and a key that anyone able to write the old
    /// file could have planted must not come out of the upgrade looking as if a key
    /// holder had written it. Dropped:
    ///
    /// - the record-level unknown keys of every `ItemRecord`, live or tombstone (never
    ///   bound below 3; once bound they would win exact ties on every peer, 03 §5);
    /// - the `ManifestRecord`'s own unknown keys (never bound below 3);
    /// - the top-level unknown keys of the header (never bound below 3);
    /// - the unknown keys inside the `kdf` map and inside the slot maps that are kept,
    ///   **whether or not the header is stamped**. A stamped version 1 or 2 header does
    ///   have its `kdf` and slot maps under the digest in the manifest AAD
    ///   ([`format::Header::digest`], v1.1 rule), but that says only that *some* save by a
    ///   key holder wrote them, not that a key holder chose them: the first save of an
    ///   unstamped file stamps the header exactly as it was read (L-02), planted keys
    ///   included, and so does any slot change. A pre-3 stamp cannot tell that blind save
    ///   from a deliberate write, so nothing it covers is trusted here.
    ///
    /// `vault_id` and `created_at` are known keys and stay, as do the known keys of the
    /// `kdf` map and of the kept slots (they are what the password just unlocked with).
    /// No item is restamped: the old records were sealed under the old version's AAD and
    /// cannot be spliced into the upgraded file, and a peer below 3 never reads
    /// record-level keys from us. A vault at version 3 keeps every unknown key on its way
    /// to version 4 (it is all bound, by writers that had the key *and* this rule) and
    /// loses only its non-password slots, and a header key named `key_epoch` should it
    /// carry one: that name is a known key from version 4 on, and the upgraded vault
    /// starts at epoch 0 ([`UnlockedVault::key_epoch`]; an upgrade is not a rotation and
    /// never changes the epoch of a vault already at 4). [`UnlockedVault::merge_from`]
    /// applies the same idea when it adopts a version 3 header into an older vault: the
    /// header then comes whole from the peer, and ours' record-level and manifest-record
    /// keys are dropped.
    ///
    /// Payload-wise there is nothing to migrate below version 5: the reader already derived
    /// stable field ids for a version 1 file and the writer emits them under every version,
    /// and version 3
    /// changes no CBOR shape at all; what the upgrade buys is the version 3 binding of every
    /// plaintext byte (header `created_at` and unknown keys, and from then on any
    /// record-level unknown key a version 3 writer adds) into the manifest
    /// ([`format::PLAINTEXT_BINDING_VERSION`]) and the version 4 binding of every record's
    /// stored bytes ([`format::RECORD_HASH_VERSION`]; the only thing a version 3 file
    /// gains), which the next `serialize` writes. Until then an older file keeps its weaker
    /// binding, including through plain saves. An older build refuses the upgraded file
    /// with `UnsupportedVersion`.
    ///
    /// # Errors
    ///
    /// `WrongPassword` if `password` unwraps no password slot; `NoUsableSlot` if there is
    /// none. The vault is then unchanged.
    pub fn upgrade_format(
        &mut self,
        password: &SecretString,
        _now: Millis,
    ) -> Result<(), VaultError> {
        self.upgrade_format_to(FORMAT_VERSION, password)
    }

    /// [`UnlockedVault::upgrade_format`] to `target`: every slot kept is wrapped under the
    /// AAD of `target` and [`UnlockedVault::enter_version`] does the rest.
    ///
    /// Production passes [`FORMAT_VERSION`] and nothing else. The parameter is kept for
    /// the in-crate tests, which pass 4 to get the vault that the upgrade of a build from
    /// before format 5 left: the only way this build has to put a version 3 copy and a
    /// version 4 copy of one vault side by side, a pair the frozen format 4 merge still
    /// has to handle (a device that has not unlocked by password since).
    fn upgrade_format_to(
        &mut self,
        target: u16,
        password: &SecretString,
    ) -> Result<(), VaultError> {
        if self.header.format_version >= target {
            return Ok(());
        }
        let (kek, verified) = self.verify_password(password)?;
        let vault_id = self.header.vault_id;
        // Nothing can fail from here on.
        if self.header.format_version < format::PLAINTEXT_BINDING_VERSION {
            self.drop_unverified_password_slots(&verified);
        }
        self.header
            .slots
            .retain(|s| s.is_key_of(SlotKind::Password));
        for slot in self.header.slots.iter_mut().filter_map(Slot::as_key_mut) {
            let nonce = crypto::random_nonce();
            let aad = slot_aad(target, vault_id, slot.id, &slot.kind);
            slot.wrapped_key = crypto::wrap_key(&kek, &nonce, &aad, &self.keys.vault_key);
            slot.nonce = nonce;
        }
        self.enter_version(target);
        // One past the header's own stamp (a missing one reads as 0), never a clock: an
        // upgrade is not a change and must not outrank one (see `upgrade_format`).
        self.bump_slots_stamp(0);
        Ok(())
    }

    /// Everything an upgrade does to the vault besides wrapping the slots for the new
    /// version: the drops, then the version itself. Infallible. Shared by
    /// [`UnlockedVault::upgrade_format`] and by a rotation of a vault below version 4
    /// ([`UnlockedVault::commit_rotation`]), so the two can never apply different rules.
    /// The caller installs slots wrapped for `version` and stamps the header.
    fn enter_version(&mut self, version: u16) {
        let from = self.header.format_version;
        debug_assert!(from <= version);
        if from < format::PLAINTEXT_BINDING_VERSION && version >= format::PLAINTEXT_BINDING_VERSION
        {
            // No unknown key of a pre-3 file is bound by the version 3 manifest (see
            // `upgrade_format`); a stamp does not exempt the kdf and slot maps. Since
            // 2026-11-28 the unlock has already dropped them, so this finds nothing in a
            // vault that came from a file; it stays as the guard at the door of version 3.
            self.drop_unbound_plaintext_keys();
        }
        // `key_epoch` exists from version 4 on and the move itself is not a rotation: the
        // vault arrives there at epoch 0 (01 §2). A version 3 header may carry an unknown
        // key of that name, bound by its manifest but never interpreted; it must not be
        // read as an epoch from now on, so it is the one unknown key a version 3 vault
        // loses here. (The writer would not emit it either, see `Header::to_value`;
        // dropping it keeps the header in memory equal to the one a reader gets back.)
        if from < format::KEY_EPOCH_VERSION && version >= format::KEY_EPOCH_VERSION {
            self.header.key_epoch = 0;
            self.header
                .extras
                .retain(|(k, _)| k.as_text() != Some(format::KEY_EPOCH));
        }
        // Format 5 (design §6): every value and history entry gets its id and the item its
        // normal form. Ids of existing data are derived, never random, and no stamp moves.
        if from < format::VALUE_ID_VERSION && version >= format::VALUE_ID_VERSION {
            for item in self.items.values_mut() {
                // Whatever ids a caller carried into memory are not this vault's state:
                // its file never held them. The session converts what the file holds.
                lineage::forget_ids(item);
                lineage::enter_format_5(item);
            }
        }
        self.header.format_version = version;
    }

    /// The guard that keeps a rule of format 4 off a vault at [`format::VALUE_ID_VERSION`]
    /// (`docs/format-5-design.md` §10). One caller is left:
    /// [`UnlockedVault::restore_content_from`] of a vault below 5, on its backup.
    ///
    /// Every mutator has been open at 5 since 2026-12-19. The last nine needed no rule of
    /// their own (design §3: header, key slots and attachments are unchanged by format 5):
    ///
    /// - `add_attachment_ref`, `remove_attachment_ref`, `replace_attachment_refs` write
    ///   references, their markers, the icon and stamps, as `delete` and `recover` write
    ///   stamps: no value, history entry, `rev`, `prior` or id marker is read or written.
    ///   The item's stamp only rises, and the normal form bounds its members from above
    ///   by that stamp (`lineage::normalize`), so the item stays in it.
    /// - `change_password`, the enclave-slot calls and `remove_slot` write the header
    ///   only; a slot is wrapped under the AAD of the header's own version.
    /// - the three rotations keep the version from 4 on (`stage_rotation`), so 5 stays 5,
    ///   and touch no item beyond what the reference swap does; `serialize` then seals
    ///   every item as held, ids included, under the new key.
    ///
    /// # Errors
    ///
    /// `UnsupportedVersion` with the vault's version.
    pub(crate) fn format_4_rules_only(&self) -> Result<(), VaultError> {
        match self.header.format_version {
            version if version >= format::VALUE_ID_VERSION => {
                Err(VaultError::UnsupportedVersion(version))
            }
            _ => Ok(()),
        }
    }

    /// Drop every plaintext unknown key that a file below
    /// [`format::PLAINTEXT_BINDING_VERSION`] carries outside an AEAD: the record-level keys
    /// of every `ItemRecord` (live or tombstone), the `ManifestRecord`'s own, the header's
    /// top-level ones, and the ones inside the `kdf` map and inside the slot maps of a
    /// known kind. Nothing below version 3 proves a key holder chose them (not even a
    /// header stamp, see [`UnlockedVault::upgrade_format`]).
    ///
    /// Called by every unlock path for a pre-3 file (security review 2026-11-28 L-26, L-27;
    /// extends the owner decision of 2026-11-27 from "never bound by a version 3 manifest"
    /// to "never held by an open vault"), so such keys are neither rewritten by a plain
    /// save, where they could grow the header without bound, nor offered to a merge. No
    /// writer of this project ever emitted one below version 3. The [`LockedVault`] is not
    /// touched: the file is verified, summarised and compared as it is on disk.
    ///
    /// **Opaque slots** (an unknown slot `kind`, 01 §2) go by whether anything vouches for
    /// the header. Without `slots_modified_at` nothing does: the manifest of such a file
    /// carries no `header_digest`, so anyone able to write the file can add a slot of a
    /// made-up kind, with any entries and of any size, and this build would carry it through
    /// every save. Those are dropped here too. With the stamp, the slot set is inside the
    /// v1.1 digest and only a key holder can have written it: the opaque slots of a stamped
    /// header stay verbatim and in position, as do all of a version 3 file. If the header
    /// would be left without any slot (an unstamped file holding only opaque ones, opened
    /// with the vault key), nothing is removed, because the parser refuses an empty slot
    /// list and a save must always parse. A newer build's unlock method enrolled into a
    /// file that no v1.1 build ever saved is the legitimate loser of this rule; its owner
    /// re-enrolls, as after `rotate_vault_key` or `upgrade_format`.
    ///
    /// Kept, deliberately:
    ///
    /// - every known key (`vault_id`, `created_at`, the stamp keys, the known `kdf` and
    ///   slot keys);
    /// - unknown keys inside the encrypted `ItemPlain`, which every version authenticates.
    ///
    /// A stamped pre-3 header has its `kdf` and slot maps under the v1.1 digest
    /// ([`format::Header::digest`]), so dropping keys from them changes the digest input
    /// while `(slots_modified_at, slots_device_id)` stays. That is sound: the writer
    /// recomputes the digest from the header it writes, so the next save is self-consistent,
    /// and a peer never sees the difference as a header change, because the header it
    /// compares in [`UnlockedVault::merge_from`] went through this same drop when the peer
    /// file was unlocked (equal tuples keep ours, no `header_updated`, no write-back).
    fn drop_unbound_plaintext_keys(&mut self) {
        self.record_extras.clear();
        self.manifest_extras.clear();
        self.header.extras.clear();
        self.header.kdf_extras.clear();
        for slot in self.header.slots.iter_mut().filter_map(Slot::as_key_mut) {
            slot.extras.clear();
        }
        // The parser requires one slot (01 §2): never write a header without any.
        let unstamped = self.header.slots_modified_at.is_none();
        if unstamped && self.header.slots.iter().any(|s| s.as_key().is_some()) {
            self.header.slots.retain(|s| s.as_key().is_some());
        }
    }

    /// Remove every `password` slot whose id is not in `verified`
    /// ([`password_slots_verified_by`]); slots of every other kind are left alone and the
    /// kept slots keep their order. The one place a `password` slot leaves a header
    /// because nothing vouches for it (security review 2026-12-04 L-52). Callers and the
    /// headers they apply it to:
    ///
    /// - every unlock that opened a `password` slot, for a never-stamped header below
    ///   version 3 (unlock step 6);
    /// - [`UnlockedVault::upgrade_format`], [`UnlockedVault::change_password`] and the
    ///   three rotations (through [`UnlockedVault::stage_rotation`], which filters instead
    ///   of calling this), for every header below version 3, stamped or not.
    ///
    /// Never for a header at version 3 or later: its manifest binds the whole slot set, so
    /// only a key holder can have written any of it.
    ///
    /// Interpretation (the stricter reading of "from an unauthenticated header"): a stamp
    /// below version 3 is treated as authentication at unlock, exactly as for opaque slots
    /// ([`UnlockedVault::drop_unbound_plaintext_keys`]), and as no authentication wherever
    /// the password slots are rewritten, exactly as for the unknown keys of the `kdf` and
    /// slot maps ([`UnlockedVault::upgrade_format`]). At unlock a drop under a stamp would
    /// make two devices hold different slot sets under one stamp, depending only on how
    /// each was opened. At a rewrite the header gets a new stamp anyway, and every
    /// rewrite leaves all password slots under one password, so an unverified slot that
    /// was kept would come out wrapped under the verified password and indistinguishable
    /// from a genuine one at the next upgrade.
    ///
    /// An empty `verified` set changes nothing: a header must never be left without a
    /// password slot. No caller passes one (an unlock verified the slot it opened, and
    /// `verify_password` fails on an empty set).
    fn drop_unverified_password_slots(&mut self, verified: &BTreeSet<Uuid>) {
        if verified.is_empty() {
            return;
        }
        self.header
            .slots
            .retain(|s| !s.is_key_of(SlotKind::Password) || verified.contains(&s.id()));
    }

    /// Remove every slot of a known kind other than `password` (`enclave`, `recovery`, and
    /// any kind a later build of this crate learns); `password` slots and opaque slots are
    /// left alone and the kept slots keep their order. `verified` is the set
    /// [`password_slots_verified_by`] returned for the password KEK of the unlock.
    ///
    /// One caller: an unlock that opened a `password` slot, for a never-stamped header
    /// below version 3 (unlock step 6), right after
    /// [`UnlockedVault::drop_unverified_password_slots`] and under the same condition
    /// (security scan 2026-12-05 finding 25, owner decision 2026-12-07). The manifest of
    /// such a file carries no `header_digest`, so anyone able to write the file can add
    /// `enclave` and `recovery` slots to it, up to the slot cap, and a password KEK can
    /// verify none of them: their KEKs are held elsewhere (01 §2). Kept, they were stamped
    /// and bound by the first save ([`UnlockedVault::header_for_write`]): 255 of them gave
    /// a 36 KiB header on which [`UnlockedVault::try_add_enclave_slot`] failed at the cap.
    /// So such an unlock keeps the slots its password verified and nothing else. A genuine
    /// Touch ID enrolment written into such a file by a build from before the header stamp
    /// looks the same as a planted slot and is the accepted loser of this rule; its owner
    /// enrolls again, as after `upgrade_format` or `rotate_vault_key`.
    ///
    /// Not applied, deliberately:
    ///
    /// - by an unlock through a slot of another kind or with the vault key: one of these
    ///   slots may be the one the session came in through, and the session could not tell
    ///   which;
    /// - under a stamped header below version 3: the slot set is inside the v1.1 digest,
    ///   and two devices must not hold different sets under one stamp depending on how
    ///   each was opened (`upgrade_format` and the rotations drop these slots anyway);
    /// - from version 3 on: the manifest binds the whole header;
    /// - by `change_password`: it leaves the other kinds alone in every version (02
    ///   guarantee 8). After a password unlock of a never-stamped file none is left for
    ///   it to keep. **Residual:** a session opened through an `enclave` or `recovery`
    ///   slot, or with the vault key, still holds every slot of those kinds that the
    ///   never-stamped file carried, planted ones included, and a `change_password` in
    ///   such a session stamps the header with them in it: they are then bound under a
    ///   real stamp, kept by every later unlock, and leave only at `upgrade_format` or a
    ///   rotation (01 §2 "Residuals", security review of this fix, 2026-12-07). The same
    ///   holds for a plain save of such a session ([`UnlockedVault::header_for_write`]).
    ///
    /// An empty `verified` set changes nothing, as in
    /// [`UnlockedVault::drop_unverified_password_slots`]: slots go only from a header in
    /// which this unlock verified a password slot, so a save of what is left always opens
    /// with that password. No caller passes one.
    fn drop_unverifiable_key_slots(&mut self, verified: &BTreeSet<Uuid>) {
        if verified.is_empty() {
            return;
        }
        self.header
            .slots
            .retain(|s| !matches!(s, Slot::Key(k) if k.kind != SlotKind::Password));
    }

    /// Plaintext `(id, kind)` of every key slot, in header order, opaque slots included (as
    /// [`SlotKind::Other`]).
    pub fn slots(&self) -> impl Iterator<Item = (Uuid, SlotKind)> + '_ {
        self.header.slots.iter().map(|s| (s.id(), s.kind()))
    }

    /// Advance `header.slots_modified_at` to `max(now, previous + 1)` (03 §5 "Header merge")
    /// and record this device as `slots_device_id`. Strictly monotone for the same reason
    /// item stamps are (see [`stamp`]): a slot change made on a device whose clock is behind
    /// must still beat the untouched copy it was made from, instead of tying. The device id
    /// breaks the remaining exact-millisecond ties between two devices deterministically.
    fn bump_slots_stamp(&mut self, now: Millis) {
        stamp_header(&mut self.header, now, self.device_id);
    }

    /// The header as [`UnlockedVault::serialize`] writes it: a header that carries no
    /// `slots_modified_at` (a file written before v1.1 that never had a slot change) is
    /// stamped here, on its first save, so the manifest binds it from then on (01 §4
    /// `header_digest`; security review 2026-11-26 L-02). The stamp is `max(now, 0 + 1)`
    /// with `now = 0`, that is **1**, by the same [`stamp`] rule every slot mutation uses: the
    /// core has no clock, and a save that changes no slot must not outrank a genuine slot
    /// change made elsewhere, so the header gets the smallest stamp there is and loses every
    /// header merge against a real change while still being digest-bound. The device id is
    /// this vault's. The in-memory header is left as it was: `self.header` still reads as
    /// unstamped, which is exactly what tells [`UnlockedVault::merge_from`] that no manifest
    /// ever vouched for it; a re-unlock of the written file yields the stamped header, and a
    /// merge from that file adopts it (identical slots, same key, `header_updated`).
    /// [`UnlockedVault::create`] (`created_at = 0`) also stamps 1, indistinguishable from a
    /// legacy first save; harmless, since the two vaults differ in `vault_id` and never
    /// merge.
    fn header_for_write(&self) -> Header {
        let mut header = self.header.clone();
        if header.slots_modified_at.is_none() {
            stamp_header(&mut header, 0, self.device_id);
        }
        header
    }

    /// Derive the KEK for `password` under the header's current KDF params and prove it
    /// unwraps at least one `password` slot **to the vault key this session runs on**.
    /// Returns that KEK, so the caller can re-wrap under it, and the ids of the slots it
    /// verified ([`password_slots_verified_by`]), which is what a rewrite of the slots of a
    /// header below version 3 keeps ([`UnlockedVault::drop_unverified_password_slots`]).
    /// One Argon2 run, as before.
    ///
    /// "To this vault key" is new with security review 2026-12-04 L-52 and holds for every
    /// version: until then a password counted as verified when its KEK opened any
    /// `password` slot, whatever that slot held. In a session opened through a key slot on
    /// a never-stamped file, a slot planted under a password of the planter's choosing
    /// would have passed, and the rewrite that followed would have wrapped the real vault
    /// key under that password. For a vault whose slots and key belong together (every
    /// vault this crate produces, and every authenticated header) the two rules agree.
    ///
    /// # Errors
    ///
    /// `NoUsableSlot` if there is no password slot (before the KDF runs); `WrongPassword`
    /// if the KEK verifies none; `Malformed` if the header's KDF params are unusable
    /// (cannot happen for a vault this crate produced).
    fn verify_password(
        &self,
        password: &SecretString,
    ) -> Result<(crypto::Key32, BTreeSet<Uuid>), VaultError> {
        if password_slots(&self.header).next().is_none() {
            return Err(VaultError::NoUsableSlot);
        }
        let kek = crypto::derive_kek(password, &self.header.kdf)?;
        let verified = password_slots_verified_by(&self.header, &kek, &self.keys.local_state_tag);
        if verified.is_empty() {
            return Err(VaultError::WrongPassword);
        }
        Ok((kek, verified))
    }

    /// Change the master password (01 §3): verify `old`, derive a new KEK from `new` under
    /// `kdf`, and replace every `password` slot with a fresh one (new id, nonce and
    /// `wrapped_key`) wrapping the *unchanged* `vault_key`. `kdf` becomes the header's KDF
    /// params; because those are header-wide (01 §2) every password slot has to be re-wrapped,
    /// not just the one `old` matched. Consequently, if the header holds several password
    /// slots (allowed by the format, not exposed by the v1 UI), all of them end up wrapped
    /// under `new`, and any other password that previously opened the vault stops working.
    /// **Below version 3 only the `password` slots that `old` verifies are replaced and the
    /// others are dropped** (security review 2026-12-04 L-52,
    /// [`UnlockedVault::drop_unverified_password_slots`]): nothing binds the slot set of
    /// such a file to a key holder's choice, and a slot replaced here would come out
    /// wrapped under `new` like a genuine one. From version 3 on every password slot is
    /// replaced, as before. Each replacement keeps its predecessor's `created_at`
    /// and unknown extras (the core has no clock, and 01 §9 says writers preserve unknown
    /// keys). `enclave` and `recovery` slots are untouched: their KEKs are not
    /// password-derived. Opaque slots of an unknown kind (01 §9) are likewise untouched and
    /// keep their position. Items are untouched in memory and re-encrypted with fresh nonces
    /// on the next `serialize` (guarantee 8).
    ///
    /// This is also the re-calibration path (same password, new `kdf`). Either way
    /// `header.slots_modified_at` is stamped from `now` (unix millis, caller's clock) so the
    /// change wins the header merge on other devices (03 §5).
    ///
    /// # Errors
    ///
    /// `WrongPassword` if `old` unwraps no password slot; `NoUsableSlot` if there is none;
    /// `Malformed` if `kdf` fails [`KdfParams::validate`]. On any error the header is left
    /// exactly as it was.
    pub fn change_password(
        &mut self,
        old: &SecretString,
        new: &SecretString,
        kdf: KdfParams,
        now: Millis,
    ) -> Result<(), VaultError> {
        let (_old_kek, verified) = self.verify_password(old)?;
        let new_kek = crypto::derive_kek(new, &kdf)?;
        let version = self.header.format_version;
        let vault_id = self.header.vault_id;
        // Nothing can fail from here on.
        if version < format::PLAINTEXT_BINDING_VERSION {
            self.drop_unverified_password_slots(&verified);
        }
        for slot in self.header.slots.iter_mut().filter_map(Slot::as_key_mut) {
            if slot.kind != SlotKind::Password {
                continue;
            }
            let mut fresh = new_slot(
                version,
                vault_id,
                SlotKind::Password,
                &new_kek,
                &self.keys.vault_key,
                slot.created_at,
            );
            fresh.extras = std::mem::take(&mut slot.extras);
            *slot = fresh;
        }
        self.header.kdf = kdf;
        self.bump_slots_stamp(now);
        Ok(())
    }

    /// Add an `enclave` slot wrapping the current `vault_key` under a caller-held 32-byte KEK
    /// (01 §2; phase 4 stores that KEK in the Keychain behind Touch ID). Returns the new slot's
    /// id, which the caller must keep to call [`LockedVault::unlock_with_kek`] later. `now`
    /// (unix millis, caller's clock) stamps `header.slots_modified_at` (03 §5) and, divided
    /// down to seconds, the slot's `created_at`; use
    /// [`UnlockedVault::add_enclave_slot_with_created_at`] to set `created_at` explicitly.
    ///
    /// # Panics
    ///
    /// If `kek` is not exactly 32 bytes. The signature (02) has no error channel, and a
    /// mis-sized KEK is a caller bug, not a runtime condition: the caller generated it.
    ///
    /// **Also if the header already holds [`format::MAX_SLOTS`] slots.** That one is not a
    /// caller bug: a file can arrive with its slot list full (anyone able to write a
    /// never-stamped file below version 3 can fill it, and a session opened through a key
    /// slot or with the vault key keeps what it finds), and this signature cannot say so.
    /// A slot past the cap would save a file this build refuses to parse, and returning
    /// an id for a slot that was not added would be a lie, so the call panics, changing
    /// nothing. Callers that must not panic use [`UnlockedVault::try_add_enclave_slot`].
    pub fn add_enclave_slot(&mut self, kek: &SecretVec<u8>, now: Millis) -> Uuid {
        self.add_enclave_slot_with_created_at(kek, now / 1000, now)
    }

    /// Like [`UnlockedVault::add_enclave_slot`], with an explicit slot `created_at` (unix
    /// seconds) independent of `now`.
    ///
    /// # Panics
    ///
    /// If `kek` is not exactly 32 bytes, or if the header already holds
    /// [`format::MAX_SLOTS`] slots (see [`UnlockedVault::add_enclave_slot`]; use
    /// [`UnlockedVault::try_add_enclave_slot_with_created_at`] to get an error instead).
    pub fn add_enclave_slot_with_created_at(
        &mut self,
        kek: &SecretVec<u8>,
        created_at: u64,
        now: Millis,
    ) -> Uuid {
        // Checked first so a mis-sized KEK keeps its own message.
        crypto::kek_from_bytes(kek).expect("enclave KEK must be exactly 32 bytes");
        match self.try_add_enclave_slot_with_created_at(kek, created_at, now) {
            Ok(id) => id,
            Err(e) => panic!("UnlockedVault::add_enclave_slot: {e}"),
        }
    }

    /// [`UnlockedVault::add_enclave_slot`] that reports what that call can only panic on.
    /// Nothing is changed on error (no slot, no stamp).
    ///
    /// # Errors
    ///
    /// `Malformed("header.slots: more than 256 slots")` if the header already holds
    /// [`format::MAX_SLOTS`] slots of any kind (remove one first,
    /// [`UnlockedVault::remove_slot`]); `Malformed` if `kek` is not exactly 32 bytes.
    pub fn try_add_enclave_slot(
        &mut self,
        kek: &SecretVec<u8>,
        now: Millis,
    ) -> Result<Uuid, VaultError> {
        self.try_add_enclave_slot_with_created_at(kek, now / 1000, now)
    }

    /// [`UnlockedVault::add_enclave_slot_with_created_at`] with the errors of
    /// [`UnlockedVault::try_add_enclave_slot`]. The one place a slot is added to a header:
    /// every other call replaces slots one for one or removes some.
    pub fn try_add_enclave_slot_with_created_at(
        &mut self,
        kek: &SecretVec<u8>,
        created_at: u64,
        now: Millis,
    ) -> Result<Uuid, VaultError> {
        let kek = crypto::kek_from_bytes(kek)?;
        if self.header.slots.len() >= format::MAX_SLOTS {
            return Err(format::too_many_slots());
        }
        let slot = new_slot(
            self.header.format_version,
            self.header.vault_id,
            SlotKind::Enclave,
            &kek,
            &self.keys.vault_key,
            created_at,
        );
        let id = slot.id;
        self.header.slots.push(Slot::Key(slot));
        self.bump_slots_stamp(now);
        Ok(id)
    }

    /// Remove a key slot by id (opaque unknown-kind slots included). Refuses to remove the
    /// only `password` slot, since the vault would then be openable only through
    /// Keychain-held material, and refuses to remove the last slot of any kind, since the
    /// parser requires at least one (01 §2). The second guard is unreachable through this API
    /// today (the password-slot guard fires first) and exists so a future constructor cannot
    /// produce an unparseable header. On success `header.slots_modified_at` is stamped from
    /// `now` (03 §5); on error nothing changes.
    ///
    /// # Errors
    ///
    /// `Malformed("no such slot ..")` if `id` is not in the header;
    /// `Malformed("cannot remove last password slot")` / `Malformed("cannot remove last
    /// slot")` when refused.
    pub fn remove_slot(&mut self, id: Uuid, now: Millis) -> Result<(), VaultError> {
        let slots = &mut self.header.slots;
        let index = slots
            .iter()
            .position(|s| s.id() == id)
            .ok_or_else(|| no_such_slot(id))?;
        let password_slots = slots
            .iter()
            .filter(|s| s.is_key_of(SlotKind::Password))
            .count();
        if slots[index].is_key_of(SlotKind::Password) && password_slots == 1 {
            return Err(VaultError::Malformed(
                "cannot remove last password slot".into(),
            ));
        }
        if slots.len() == 1 {
            return Err(VaultError::Malformed("cannot remove last slot".into()));
        }
        slots.remove(index);
        self.bump_slots_stamp(now);
        Ok(())
    }

    /// Replace `vault_key` with a fresh random key (01 §3 "rotating `vault_key` itself"):
    /// verify `password`, generate the new key from `OsRng`, and re-wrap it (fresh nonce, same
    /// slot id and `created_at`) into every `password` slot under the KEK derived from
    /// `password` with the current header params. Every item and the manifest are encrypted
    /// under the new key on the next `serialize`, since their keys derive from `vault_key`.
    /// The old key material is zeroized when dropped.
    ///
    /// **`enclave` (and reserved `recovery`) slots are dropped, and so are opaque slots of a
    /// kind this build does not know (01 §9).** Their KEKs are not derivable from the
    /// password, so the core cannot re-wrap the new key into them; keeping them would leave
    /// slots that silently fail to unlock (or, for opaque ones, let a newer version unwrap
    /// the *old* key and fail every item tag). Callers must re-enroll Touch ID
    /// ([`UnlockedVault::add_enclave_slot`]) after a rotation. Interpretation: the 02
    /// signature returns `()`, so the dropped ids are not reported; read
    /// [`UnlockedVault::slots`] before and after if you need them. Phase 4 must therefore
    /// treat `Malformed("no such slot ..")` from [`LockedVault::unlock_with_kek`] as "the
    /// enrolment is stale: re-enroll Touch ID", not as a corrupt file.
    ///
    /// **What still opens what.** The new file opens with the same password, and for anyone
    /// who holds the KEK derived from it: the salt and KDF params are unchanged, so that KEK
    /// is the same one and it wraps the new key. A rotation alone therefore does not lock
    /// out someone who knows the password; use
    /// [`UnlockedVault::change_password_and_rotate`] for that. What no longer opens the new
    /// file: the old vault key, a `VaultKeyHandle` exported before, and every old enclave
    /// KEK. Bytes already written are not affected: an earlier `serialize` output remains a
    /// valid, independent vault under the old password and old enclave KEKs, and holds
    /// every item and every attachment key as of then.
    ///
    /// **From below version 3 only the `password` slots that `password` verifies are
    /// re-wrapped**; every other `password` slot is dropped with the enclave ones (security
    /// review 2026-12-04 L-52, same rule and reasons as [`UnlockedVault::upgrade_format`]).
    /// From version 3 on every password slot is re-wrapped, as before.
    ///
    /// **Below version 4 a rotation is also the upgrade** (security review of format 4, W1).
    /// On a vault at format version 1, 2 or 3 this call first moves the vault to
    /// [`FORMAT_VERSION`], exactly as [`UnlockedVault::upgrade_format`] would (the password
    /// slots are wrapped under the new version's AAD, which a rotation does anyway; the
    /// unknown plaintext keys of a file below 3 and a header key named `key_epoch` are
    /// dropped; every item gets its format 5 ids), and then counts the rotation, all in the
    /// one infallible commit: the result is [`FORMAT_VERSION`] at `key_epoch` 1, or nothing
    /// changed. A vault at 4 or 5 keeps its version through a rotation. It costs no Argon2 run beyond the
    /// rotation's own. Without it the rotated vault stayed at epoch 0, and a device still
    /// holding the pre-rotation copy that upgraded later, under the old password, won the
    /// header merge on its stamp and brought the old key back.
    ///
    /// **What the epoch does and does not give.** A rotation adds 1 to `key_epoch`
    /// ([`UnlockedVault::key_epoch`], saturating), which the header merge ranks before the
    /// stamp (03 §5, [`UnlockedVault::merge_from`] "Key epoch"). That protects against
    /// *honest* stale devices: one that has not seen the rotation and afterwards changes
    /// its slot set (a Touch ID enrolment, a password change) or upgrades loses the header
    /// merge whatever its stamp, has that change dropped and takes the rotated header and
    /// key. It is not revocation and not an order of events:
    ///
    /// - The epoch is a count, authenticated only by the key of the file it is in. Whoever
    ///   holds the old password and an old file can write that file again with any epoch
    ///   and any stamp. A device takes such a header only when a user unlocks that file
    ///   with the old password and it is merged, or when the device still runs on the old
    ///   key (its cached key opens the file).
    /// - A stale device that itself rotates twice, or once with a later stamp, wins too:
    ///   equal epochs fall through to the stamp, the device id and the slot-set bytes.
    /// - At `u64::MAX` the epoch no longer moves, and a header stamp at `u64::MAX` does not
    ///   either; the device id and the slot-set bytes then decide.
    /// - A rotation made by a build from before format version 4 was not counted. Such a
    ///   vault arrives at version 4 with epoch 0 and still loses to a pre-rotation copy
    ///   that is upgraded with a later stamp; rotate once more when every device is on
    ///   version 4.
    ///
    /// Callers must therefore not promise revocation while another device has not taken
    /// the rotated file, and a copy of an old file always opens with the old credentials.
    ///
    /// `header.slots_modified_at` is stamped from `now` (03 §5). On another device the
    /// rotated file no longer opens with the cached vault key; vault-sync reports that as
    /// `KeyRotatedOnDisk` and re-asks for a credential before any merge, and the merge then
    /// carries the newer header *and* its vault key together (see
    /// [`UnlockedVault::merge_from`]).
    ///
    /// # Errors
    ///
    /// `WrongPassword` if `password` unwraps no password slot. The vault is then unchanged.
    pub fn rotate_vault_key(
        &mut self,
        password: &SecretString,
        now: Millis,
    ) -> Result<(), VaultError> {
        let rotation = self.stage_rotation(password, None)?;
        self.commit_rotation(rotation, now);
        Ok(())
    }

    /// The fallible half of a key rotation; `self` is not touched. Verifies `old`, draws a
    /// fresh `vault_key` from `OsRng` and builds the slot set that wraps it: the header's
    /// `password` slots only, in header order (every other slot is dropped, see
    /// [`UnlockedVault::rotate_vault_key`]), and from a header below version 3 only those
    /// `old` verifies ([`UnlockedVault::verify_password`], security review 2026-12-04
    /// L-52).
    ///
    /// - `change = None`: each slot keeps its id, `created_at` and unknown keys and is
    ///   re-wrapped under the KEK of `old` with a FRESH nonce (the same KEK over a new
    ///   plaintext under the old nonce would be nonce reuse). One Argon2 run.
    /// - `change = Some((new, kdf))`: each slot is replaced by a fresh one (new id and
    ///   nonce, `created_at` and unknown keys carried over) under the KEK derived from `new`
    ///   with `kdf`, as [`UnlockedVault::change_password`] replaces them. Two Argon2 runs.
    ///   `kdf.salt` must differ from the header's current salt (`Malformed("kdf salt must
    ///   be fresh")`, refused first).
    ///
    /// The slots are wrapped for the vault's own version from 4 on and for
    /// [`FORMAT_VERSION`] below it; the Argon2 counts are the same either way.
    fn stage_rotation(
        &self,
        old: &SecretString,
        change: Option<(&SecretString, KdfParams)>,
    ) -> Result<Rotation, VaultError> {
        // A password change that rotates must not derive under the salt already in the
        // header: with the same password that is the very KEK a holder of the old one has,
        // and the "new" slot would open for them. Checked before any Argon2 run.
        if matches!(&change, Some((_, kdf)) if kdf.salt == self.header.kdf.salt) {
            return Err(VaultError::Malformed("kdf salt must be fresh".into()));
        }
        let (old_kek, verified) = self.verify_password(old)?;
        let new_kek = match &change {
            Some((new, kdf)) => Some(crypto::derive_kek(new, kdf)?),
            None => None,
        };
        let vault_key = crypto::random_key();
        // Below version 4 the rotation is also the upgrade (see `rotate_vault_key`): the
        // slots are wrapped for the current version, under the KEKs derived above (an
        // upgrade re-wraps under the same KEK, so it adds no Argon2 run), and a slot's
        // unknown keys are carried only from a version that bound them.
        let from = self.header.format_version;
        let version = if from < format::KEY_EPOCH_VERSION {
            FORMAT_VERSION
        } else {
            from
        };
        let keep_slot_keys = from >= format::PLAINTEXT_BINDING_VERSION;
        // Likewise a `password` slot from below version 3 enters the new header only when
        // `old` verified it (L-52, `drop_unverified_password_slots`); a header from
        // version 3 on is bound whole by its manifest and keeps them all. `verified` is
        // never empty, so neither is the new slot set.
        let keep_every_slot = from >= format::PLAINTEXT_BINDING_VERSION;
        let vault_id = self.header.vault_id;
        let slots = password_slots(&self.header)
            .filter(|prev| keep_every_slot || verified.contains(&prev.id))
            .map(|prev| {
                let mut slot = match &new_kek {
                    Some(kek) => {
                        let kind = SlotKind::Password;
                        new_slot(version, vault_id, kind, kek, &vault_key, prev.created_at)
                    }
                    None => {
                        let nonce = crypto::random_nonce();
                        let aad = slot_aad(version, vault_id, prev.id, &prev.kind);
                        KeySlot {
                            id: prev.id,
                            kind: prev.kind.clone(),
                            nonce,
                            wrapped_key: crypto::wrap_key(&old_kek, &nonce, &aad, &vault_key),
                            created_at: prev.created_at,
                            extras: Vec::new(),
                        }
                    }
                };
                if keep_slot_keys {
                    slot.extras = prev.extras.clone();
                }
                Slot::Key(slot)
            })
            .collect();
        Ok(Rotation {
            format_version: version,
            slots,
            kdf: change.map(|(_, kdf)| kdf),
            vault_key,
        })
    }

    /// The infallible half of a key rotation: install what [`UnlockedVault::stage_rotation`]
    /// built, count the rotation and stamp the header once. Dropping the previous `Keys`
    /// zeroizes the old vault key and its subkeys.
    ///
    /// A vault below version 4 is moved to the version the slots were staged for first,
    /// with everything [`UnlockedVault::upgrade_format`] applies ([`UnlockedVault::enter_version`]),
    /// so every rotation leaves a vault that counts it.
    ///
    /// The one place `key_epoch` moves (01 §2): plus 1, saturating at `u64::MAX`. All three
    /// rotation entry points end here, and nothing else does. (The version test below can
    /// no longer be false after the move; it stays so that no path could ever write an
    /// epoch into a header below version 4.)
    fn commit_rotation(&mut self, rotation: Rotation, now: Millis) {
        if rotation.format_version != self.header.format_version {
            self.enter_version(rotation.format_version);
        }
        self.header.slots = rotation.slots;
        if let Some(kdf) = rotation.kdf {
            self.header.kdf = kdf;
        }
        self.keys = Keys::from_vault_key(rotation.vault_key, self.header.vault_id);
        if self.header.format_version >= format::KEY_EPOCH_VERSION {
            self.header.key_epoch = self.header.key_epoch.saturating_add(1);
        }
        self.bump_slots_stamp(now);
    }

    /// Change the master password and replace `vault_key` as ONE step (01 §3, security
    /// review 2026-11-28 L-29): the state that [`UnlockedVault::change_password`]`(old, new,
    /// kdf, now)` followed by [`UnlockedVault::rotate_vault_key`]`(new, now)` leaves, with
    /// nothing in between, so no `serialize` can ever emit the new key wrapped under `old`
    /// (rotate first) or the old key wrapped under `new` (change first). This is how a
    /// password that may be known is revoked for every file written from here on.
    ///
    /// `old` is verified exactly as `change_password` verifies it. Then a fresh `vault_key`
    /// from `OsRng` is wrapped under the KEK derived from `new` with `kdf` into one fresh
    /// `password` slot (new id and nonce, `created_at` and unknown keys carried over) per
    /// `password` slot the header had; `enclave`, `recovery` and opaque slots are dropped as
    /// a rotation drops them; `kdf` becomes the header's KDF params; the format version
    /// is kept from version 4 on and becomes [`FORMAT_VERSION`] below it (the rotation is
    /// then also the upgrade); the header is stamped once from `now`
    /// (the two calls would stamp it twice, one millisecond further). `new` may equal `old`:
    /// that is a rotation under a fresh salt, and the salt MUST be fresh: a `kdf` whose
    /// salt equals the header's current one is refused before any Argon2 run, because the
    /// same password under the same salt and params is the same KEK, which whoever held
    /// the old one still has. Callers must re-enroll Touch ID afterwards and
    /// re-seal attachments first ([`UnlockedVault::replace_attachment_refs`], 03 §1.2): each
    /// attachment key lives inside its item, which a holder of the old key could read.
    ///
    /// **What still opens what.** The file written after this call opens only with the new
    /// password: not with the old password, the old vault key, a `VaultKeyHandle` exported
    /// before, or an old enclave KEK. Files written earlier still open with the old
    /// credentials and hold every item and every attachment key as of then; nothing here
    /// reaches them.
    ///
    /// **Version and epoch** (see [`UnlockedVault::rotate_vault_key`] for both, and for
    /// what the epoch does not give): a vault below format version 4 is moved to
    /// [`FORMAT_VERSION`] by this call, in the same commit, and `key_epoch` goes up by 1,
    /// so an honest device that has not seen the rotation loses the header merge whatever
    /// it does to its own slot set or version afterwards. That is not revocation: a holder
    /// of the old password and an old file is not bound by it, and callers must not
    /// promise revocation while another device has not taken the rotated file.
    ///
    /// No new construction: the same KDF, slot AAD and key wrap as the two calls. Argon2
    /// runs twice (`old` under the current params, `new` under `kdf`); the two calls run it
    /// three times.
    ///
    /// # Errors
    ///
    /// `Malformed("kdf salt must be fresh")` first; then as `change_password`:
    /// `WrongPassword`, `NoUsableSlot`, `Malformed` for unusable `kdf`. Every fallible step
    /// runs before the first write, so on any error the vault (header, keys, items, stamps)
    /// is exactly as before the call.
    pub fn change_password_and_rotate(
        &mut self,
        old: &SecretString,
        new: &SecretString,
        kdf: KdfParams,
        now: Millis,
    ) -> Result<(), VaultError> {
        let rotation = self.stage_rotation(old, Some((new, kdf)))?;
        self.commit_rotation(rotation, now);
        Ok(())
    }

    /// Swap re-sealed attachment references AND rotate the vault key as ONE step (03 §1.2
    /// phase 3, security review 2026-11-28 L-29): the state that
    /// [`UnlockedVault::replace_attachment_refs`]`(swaps, now)` followed by a rotation
    /// leaves, with nothing in between and nothing changed on any error. Neither half is
    /// safe to save alone: swapped references under the old key name blobs a holder of that
    /// key can still read the keys of, and a new key over the old references leaves the old
    /// blobs' keys in force.
    ///
    /// - `new = None`, `kdf = None`: the password is kept; the rotation is
    ///   [`UnlockedVault::rotate_vault_key`]`(old, now)`. One Argon2 run.
    /// - `new = Some(p)`, `kdf = Some(k)`: the rotation is
    ///   [`UnlockedVault::change_password_and_rotate`]`(old, p, k, now)`; `p` may equal
    ///   `old` (a rotation under fresh KDF params), and `k.salt` must differ from the
    ///   header's current salt (`Malformed("kdf salt must be fresh")`). Two Argon2 runs.
    /// - `new = Some(_)`, `kdf = None` and `new = None`, `kdf = Some(_)` are refused: a new
    ///   password needs its own salt, and KDF params without a password to derive under them
    ///   would be dropped silently (interpretation: an error, not "ignored").
    ///
    /// **The swap set must be complete** (security review 2026-12-04 I-35; 01 §3: a
    /// rotation "re-seals every attachment"): `swaps` must name every reference the vault
    /// holds, exactly as [`UnlockedVault::attachment_refs`] lists them (live items and
    /// items in the trash), each exactly once, and nothing else. A reference left out would
    /// keep pointing at a blob whose key a holder of the old vault key has read, and at a
    /// blob the caller deletes once the rotation is saved. An item icon of kind `image` is
    /// not a reference of its own: it names one of the item's references and follows that
    /// reference's swap. `swaps` is empty exactly when the vault holds no reference; the
    /// call is then the rotation alone. Items are stamped as by `replace_attachment_refs`,
    /// the header once.
    ///
    /// A vault in which one item holds the same attachment id twice is refused whatever
    /// the swaps are ([`ResealRefusal::Duplicate`], naming it): no writer of this crate
    /// produces one, an existing file that carries one still opens, and it has to be
    /// repaired first (remove the attachment with
    /// [`UnlockedVault::remove_attachment_ref`], which removes every copy, or drop the
    /// extra copy inside [`UnlockedVault::update`]).
    ///
    /// The swap set is checked BEFORE the password: a caller that can call this on an
    /// open vault learns from `ResealRefused` whether its swap set fits without `old`
    /// being verified. That tells it nothing it cannot read from
    /// [`UnlockedVault::attachment_refs`] on the same vault, and it keeps a bad swap set
    /// from costing an Argon2 run.
    ///
    /// [`UnlockedVault::replace_attachment_refs`] has no such rule: without a rotation the
    /// references it leaves alone stay readable, and swapping some of them is its purpose.
    /// [`UnlockedVault::rotate_vault_key`] and [`UnlockedVault::change_password_and_rotate`]
    /// swap nothing and check nothing: a caller that rotates a vault holding references
    /// through them leaves every attachment key as it was.
    ///
    /// All or nothing across both parts: the argument combination is checked, the swaps are
    /// applied to copies of the items, `old` is verified and every key is derived and
    /// wrapped, all without touching the vault; only then are the copies and the new header
    /// and key installed, by steps that cannot fail. Argon2 runs last, so a bad swap costs
    /// no derivation.
    ///
    /// # Errors
    ///
    /// `Malformed` for the two refused combinations; then
    /// [`VaultError::ResealRefused`] for a swap set that does not fit the vault: the first
    /// swap, in call order, that names a reference the vault does not hold
    /// ([`ResealRefusal::Unknown`]: an unknown item, or an attachment the item does not
    /// hold) or one an earlier swap named ([`ResealRefusal::Duplicate`]), else the first
    /// reference of the vault no swap names ([`ResealRefusal::Missing`]); before all of
    /// those, `Duplicate` for the first reference an item of the vault holds twice; then the
    /// remaining errors of `replace_attachment_refs` (an invalid new reference, a new id
    /// already taken; its "unknown item" and "unknown attachment" cannot occur any more
    /// here); then those of the rotation (a stale salt, then
    /// `WrongPassword`, `NoUsableSlot`, `Malformed` for unusable `kdf`), in that order when
    /// several apply.
    /// The vault (items, header, keys, stamps) is then exactly as before the call.
    pub fn replace_attachment_refs_and_rotate(
        &mut self,
        swaps: &[(Uuid, Uuid, AttachmentRef)],
        old: &SecretString,
        new: Option<&SecretString>,
        kdf: Option<KdfParams>,
        now: Millis,
    ) -> Result<(), VaultError> {
        let change = match (new, kdf) {
            (Some(new), Some(kdf)) => Some((new, kdf)),
            (None, None) => None,
            (Some(_), None) => {
                return Err(VaultError::Malformed(
                    "a new password needs kdf params".into(),
                ));
            }
            (None, Some(_)) => {
                return Err(VaultError::Malformed(
                    "kdf params given without a new password".into(),
                ));
            }
        };
        self.check_swaps_cover_every_ref(swaps)?;
        let items = self.stage_attachment_swaps(swaps, now)?;
        let rotation = self.stage_rotation(old, change)?;
        // Nothing below can fail.
        self.items.extend(items);
        self.commit_rotation(rotation, now);
        Ok(())
    }

    /// The completeness rule of [`UnlockedVault::replace_attachment_refs_and_rotate`]: the
    /// `(item, old attachment id)` pairs of `swaps` must be exactly the pairs of
    /// [`UnlockedVault::attachment_refs`], each once, and no item may hold one attachment
    /// id twice. `self` is not touched. The new references are not looked at here
    /// ([`UnlockedVault::stage_attachment_swaps`] checks them). Ids only: nothing secret is
    /// compared, and no password is needed or looked at.
    fn check_swaps_cover_every_ref(
        &self,
        swaps: &[(Uuid, Uuid, AttachmentRef)],
    ) -> Result<(), VaultError> {
        // A reference an item holds twice (a state no call of this crate writes, but one
        // the decoder accepts) cannot be swapped: one swap would leave the second copy,
        // with the old id and key, beside the first copy's removal marker. Sets would hide
        // it, so it is looked for first and refused whatever the swaps say.
        let mut held = BTreeSet::new();
        for (item, r) in self.attachment_refs() {
            if !held.insert((item, r.id)) {
                let attachment = r.id;
                let refusal = ResealRefusal::Duplicate { item, attachment };
                return Err(VaultError::ResealRefused(refusal));
            }
        }
        let mut named = BTreeSet::new();
        for (item, attachment, _) in swaps {
            let (item, attachment) = (*item, *attachment);
            let refusal = if !held.contains(&(item, attachment)) {
                ResealRefusal::Unknown { item, attachment }
            } else if !named.insert((item, attachment)) {
                ResealRefusal::Duplicate { item, attachment }
            } else {
                continue;
            };
            return Err(VaultError::ResealRefused(refusal));
        }
        // In `attachment_refs` order, so the reference reported is the first a caller
        // walking that list would have reached.
        match self
            .attachment_refs()
            .map(|(item, r)| (item, r.id))
            .find(|pair| !named.contains(pair))
        {
            Some((item, attachment)) => Err(VaultError::ResealRefused(ResealRefusal::Missing {
                item,
                attachment,
            })),
            None => Ok(()),
        }
    }

    /// Encrypt every item (id order) and the manifest with fresh nonces and emit the file.
    /// Unknown keys are written as held: all of them for a version 3 vault; for a vault
    /// unlocked from an older file only the ones inside the encrypted items, since the
    /// unlock dropped the plaintext ones (step 6 of the module docs).
    /// Slots are written as stored, opaque ones verbatim in their original position. Items of
    /// an unknown kind and fields of an unknown kind are written back with their original
    /// kind string. A header without `slots_modified_at` is written stamped (see
    /// [`UnlockedVault::header_for_write`]), so every file this build saves is digest-bound.
    /// The file keeps `header.format_version` and with it its manifest entry shape; from
    /// version 3 on the manifest additionally records a digest of each item record's unknown
    /// plaintext keys and its AAD one of the manifest record's (01 §4), and from version 4
    /// on each entry carries the hash of the record just sealed
    /// ([`format::RECORD_HASH_VERSION`]). All of it is recomputed here from what is in
    /// memory, so a merge never needs to know about them. Never fails.
    pub fn serialize(&self) -> Vec<u8> {
        let header = self.header_for_write();
        let vault_id = header.vault_id;
        let version = header.format_version;
        let mut records = Vec::with_capacity(self.items.len());
        let mut entries = Vec::with_capacity(self.items.len());
        for (id, item) in &self.items {
            let plain = format::encode_item_plain_for(version, item);
            let nonce = crypto::random_nonce();
            let aad = item_aad(version, vault_id, *id, item.modified_at);
            let ct = crypto::seal(&self.keys.item_key, &nonce, &aad, &plain);
            let extras = self.record_extras.get(id).cloned().unwrap_or_default();
            entries.push(format::ManifestEntry {
                id: *id,
                modified_at: item.modified_at,
                record_hash: format::record_hash(version, &nonce, &ct),
                extras_digest: format::item_record_digest(version, &extras),
            });
            records.push(ItemRecord {
                id: *id,
                modified_at: item.modified_at,
                nonce,
                ct,
                extras,
            });
        }

        // BTreeMap iteration is already sorted by id (Uuid orders by bytes), each id once:
        // the property the unlock requires of every manifest (01 §4). Asserted here, at the
        // one place this crate writes a manifest, and not inside the public encoder, which
        // tools and round-trip tests call with entry lists of any order.
        debug_assert!(entries.windows(2).all(|w| w[0].id < w[1].id));
        // From format 5 on no item of a vault is without its ids; the encoder's derived
        // id for a missing one is a backstop that a correct write path never reaches.
        debug_assert!(
            version < format::VALUE_ID_VERSION || self.items.values().all(lineage::has_ids),
            "an item of a version 5 vault has a field or history entry without a rev"
        );
        // And below it none has one: every write there ends in `lineage::forget_ids`.
        debug_assert!(
            version >= format::VALUE_ID_VERSION || self.items.values().all(lineage::has_no_ids),
            "an item of a vault below version 5 carries a rev, a prior or an id marker"
        );
        let item_count = u32::try_from(records.len()).expect("more than u32::MAX items");
        let nonce = crypto::random_nonce();
        let digest = header.digest();
        let record_digest = format::manifest_record_digest(version, &self.manifest_extras);
        let aad = manifest_aad(
            version,
            vault_id,
            item_count,
            digest.as_ref(),
            record_digest.as_ref(),
        );
        let ct = crypto::seal(
            &self.keys.manifest_key,
            &nonce,
            &aad,
            &format::encode_manifest_entries(&entries),
        );
        let manifest = ManifestRecord {
            nonce,
            ct,
            extras: self.manifest_extras.clone(),
        };

        let bytes = VaultFile {
            header,
            items: records,
            manifest,
        }
        .to_bytes();
        // Debug builds only: every `serialize` of every test, in this crate and in the
        // ones built on it, checks the length computation against the bytes it describes.
        debug_assert_eq!(
            bytes.len(),
            self.serialized_len(),
            "serialized_len is out of step with serialize"
        );
        bytes
    }

    /// Exactly `self.serialize().len()` for the vault as it is now, without sealing,
    /// hashing or using a key and without building the file: the size a save would have.
    ///
    /// Exact, not an estimate, for every vault in every format version this build reads:
    /// it is the header the next `serialize` writes (stamped, when the one in memory never
    /// was; 01 §2), one record per item including tombstones with the unknown plaintext
    /// keys that record carries, and the manifest in the entry shape of the vault's
    /// version. Each item's `ItemPlain` is encoded to learn its length and dropped at once
    /// (a buffer that is wiped on drop, one item at a time, as in `serialize`; the stated
    /// limit of [`format::encode_item_plain`], that the value tree it encodes from is not
    /// wiped, applies here as there). The framing is counted, never assumed: the length of
    /// a CBOR head depends on the length or count it states. See [`format::FileLen`] for
    /// what is the writer's own code and what is arithmetic, and `serialize`, which checks
    /// this function against its output on every call in debug builds.
    ///
    /// Cost: one encoding pass over the items, no encryption; about the time `serialize`
    /// spends outside the cipher.
    pub fn serialized_len(&self) -> usize {
        self.measure(&BTreeMap::new())
    }

    /// Exactly the length `serialize` would return after [`UnlockedVault::try_insert`] of
    /// every item of `extra`, in order, each with this `now`; or the error the first
    /// failing `try_insert` would return (a duplicate field id, an invalid attachment
    /// reference, an attachment id held twice). The vault is not changed either way, and
    /// its items are neither copied nor sealed: for "would this import still fit?" before
    /// anything is inserted (security scan 2026-12-05, finding 13).
    ///
    /// `now` is a parameter because an insert stamps the item, and an integer below
    /// 2<sup>32</sup> is written shorter than one above: with the `now` the inserts then
    /// use, the result is exact. For any two `now` at or above `1 << 32` (every real
    /// clock: that is 19 February 1970 in unix milliseconds) the result is the same
    /// number, so the measurement need not use the very millisecond of the insert.
    ///
    /// An item of `extra` whose id is already in the vault, or appears earlier in
    /// `extra`, is measured as what `try_insert` makes of it: a replacement of that item
    /// (stamped past it, the replaced record's unknown plaintext keys dropped), not an
    /// addition. So the result is exact for any `extra`, not only for fresh ids. In a
    /// format 5 vault such an item is the error `try_insert` returns for it.
    ///
    /// Each item of `extra` is cloned in turn (the clone is what the insert rules are run
    /// on), encoded to learn its length and dropped before the next: secret values are
    /// wiped with the clone and with the encoding buffer, and what is kept per item is two
    /// integers.
    pub fn serialized_len_with(&self, extra: &[Item], now: Millis) -> Result<usize, VaultError> {
        let mut pending: BTreeMap<Uuid, Measured> = BTreeMap::new();
        for item in extra {
            let replaced = match pending.get(&item.id) {
                Some(earlier) => Some(earlier.modified_at),
                None => self.items.get(&item.id).map(|stored| stored.modified_at),
            };
            let mut item = item.clone();
            let version = self.header.format_version;
            prepare_insert(&mut item, replaced, now, self.device_id, version)?;
            let measured = Measured {
                modified_at: item.modified_at,
                plain_len: format::encode_item_plain_for(self.header.format_version, &item).len(),
            };
            pending.insert(item.id, measured);
        }
        Ok(self.measure(&pending))
    }

    /// The length of the file `serialize` would write if the items in `pending` had been
    /// inserted (each replacing a stored item of the same id). Follows `serialize` step
    /// for step with lengths in place of bytes; the order of the records does not matter
    /// to a length.
    fn measure(&self, pending: &BTreeMap<Uuid, Measured>) -> usize {
        let header = self.header_for_write();
        let mut len = format::FileLen::new(&header);
        let none = Extras::new();
        for (id, item) in &self.items {
            if pending.contains_key(id) {
                continue;
            }
            let extras = self.record_extras.get(id).unwrap_or(&none);
            let plain_len = format::encode_item_plain_for(header.format_version, item).len();
            len.item(*id, item.modified_at, extras, plain_len);
        }
        for (id, item) in pending {
            // `try_insert` drops the record keys of an item it replaces; under an id that
            // is new to the vault, `serialize` writes whatever is held for that id.
            let extras = match self.items.contains_key(id) {
                true => &none,
                false => self.record_extras.get(id).unwrap_or(&none),
            };
            len.item(*id, item.modified_at, extras, item.plain_len);
        }
        len.finish(&self.manifest_extras)
    }
}

/// Everything [`UnlockedVault::try_insert`] does to an item before it stores it: the three
/// checks, then the normalisations, the re-added-field rule and the stamps. `replaced` is
/// the `modified_at` of the item now stored under that id, if there is one; `version` is
/// the vault's, and decides what becomes of carried ids (`lineage::settle_write`: none is
/// trusted). At format 5 an id the vault already holds is refused before anything else
/// (see [`UnlockedVault::try_insert`]). On an error `item` is untouched. Shared with
/// [`UnlockedVault::serialized_len_with`], which runs it on a copy to learn what would be
/// stored, so the two can never disagree about it.
fn prepare_insert(
    item: &mut Item,
    replaced: Option<Millis>,
    now: Millis,
    device_id: Uuid,
    version: u16,
) -> Result<(), VaultError> {
    if version >= format::VALUE_ID_VERSION && replaced.is_some() {
        let what = "is already in the vault; change it through update";
        return Err(VaultError::Malformed(format!("item {} {what}", item.id)));
    }
    check_attachment_refs(item)?;
    check_attachment_ids(item, None)?;
    check_field_ids(item)?;
    merge::normalize_attachments(&mut item.attachments);
    merge::normalize_attachment_tombstones(&mut item.removed_attachments);
    merge::normalize_removed_history(&mut item.removed_history);
    reconcile_field_tombstones(item, now);
    merge::normalize_field_tombstones(&mut item.removed_fields);
    let mut floor = now;
    if let Some(existing) = replaced {
        floor = floor.max(existing.saturating_add(1));
    }
    // Per-attribute stamps (01 §4): a caller-built item carries none; they start at the
    // final item stamp. Explicit ones (e.g. a clone of a stored item) are kept.
    let unset = [
        item.title_modified_at.is_none(),
        item.favorite_modified_at.is_none(),
        item.tags_modified_at.is_none(),
        item.icon_modified_at.is_none(),
    ];
    restamp(item, floor, device_id);
    let at = item.modified_at;
    for (was_unset, stamp) in unset.into_iter().zip([
        &mut item.title_modified_at,
        &mut item.favorite_modified_at,
        &mut item.tags_modified_at,
        &mut item.icon_modified_at,
    ]) {
        if was_unset {
            *stamp = Some(at);
        }
    }
    lineage::settle_write(version, item, None);
    Ok(())
}

/// What [`UnlockedVault::serialized_len_with`] keeps of an item it was asked to measure:
/// the two things its record's length depends on. Nothing secret.
struct Measured {
    modified_at: Millis,
    /// Length of its encoded `ItemPlain`.
    plain_len: usize,
}

/// Every reference on `item` must pass [`attachment::validate_ref`] (the parser enforces the
/// same rule, so an invalid one written now would brick the vault on the next unlock) and
/// must not share its id with a removal marker on the same item (the next merge would drop
/// it again; same rule as `add_attachment_ref`).
fn check_attachment_refs(item: &Item) -> Result<(), VaultError> {
    for r in &item.attachments {
        attachment::validate_ref(r)
            .map_err(|e| VaultError::Malformed(format!("attachment {}: {e}", r.id)))?;
        if item.removed_attachments.iter().any(|t| t.id == r.id) {
            return Err(VaultError::Malformed(format!(
                "attachment {}: a removal marker for this id exists on item {}",
                r.id, item.id
            )));
        }
    }
    Ok(())
}

/// An attachment id is held once per item (writer side; security review of the I-35 fix,
/// 2026-12-05). The decoder does not enforce it, so that a file which already carries an
/// id twice still opens, and this is a check of its own for that reason:
/// [`check_attachment_refs`] is also asserted of items taken over from a file as they are.
/// Every call that addresses a reference does so by `(item, id)`; a second copy is out of
/// their reach, and a swap or removal of the first would leave it beside the marker.
///
/// `before` is the item as it was when the call began (`update`): an id may then be held
/// as often as it already was, so an item read with a duplicate stays editable and a
/// caller can repair it, but never more often. `None` (`try_insert`): once.
fn check_attachment_ids(item: &Item, before: Option<&Item>) -> Result<(), VaultError> {
    let counts = |i: &Item| {
        let mut counts: BTreeMap<Uuid, usize> = BTreeMap::new();
        for a in &i.attachments {
            *counts.entry(a.id).or_default() += 1;
        }
        counts
    };
    let had = before.map(counts).unwrap_or_default();
    for (id, n) in counts(item) {
        if n > had.get(&id).copied().unwrap_or(0).max(1) {
            return Err(VaultError::Malformed(format!(
                "duplicate attachment {id} on item {}",
                item.id
            )));
        }
    }
    Ok(())
}

/// Every field id on `item` must be unique: the parser rejects duplicates (every operation
/// addresses fields by id), so writing them now would brick the vault on the next unlock.
fn check_field_ids(item: &Item) -> Result<(), VaultError> {
    let mut seen = BTreeSet::new();
    if let Some(dup) = item
        .fields
        .iter()
        .map(|f| f.id)
        .find(|id| !seen.insert(*id))
    {
        return Err(VaultError::Malformed(format!(
            "duplicate field id {dup} on item {}",
            item.id
        )));
    }
    Ok(())
}

/// A live field whose id has a removal marker on the same item was re-added by id (an undo,
/// or an `insert` of a caller-built item). The field wins locally, but only a stamp strictly
/// past the marker makes it win on every peer too (the merge drops a field with
/// `removed_at >= modified_at`), so such a field is lifted to `stamp(now, removed_at)` when
/// it is not already past the marker, and the marker is dropped. The caller restamps the
/// item afterwards, which picks the lifted field stamp up.
fn reconcile_field_tombstones(item: &mut Item, now: Millis) {
    for field in &mut item.fields {
        if let Some(t) = item.removed_fields.iter().find(|t| t.id == field.id)
            && field.modified_at <= t.removed_at
        {
            field.modified_at = stamp(now, t.removed_at);
        }
    }
    let live: BTreeSet<Uuid> = item.fields.iter().map(|f| f.id).collect();
    item.removed_fields.retain(|t| !live.contains(&t.id));
}

/// Empty the eight content lists of a tombstone and restamp it (02 "Recently Deleted";
/// see [`UnlockedVault::delete_permanently`]). Each list is replaced by an empty `Vec` so the
/// old one, with every `SecretString` inside, is dropped (and zeroized) here rather than
/// cleared in place and kept allocated. Everything else on the item is untouched; `restamp`
/// then keeps `deleted_at` and the attribute stamps under the new `modified_at` as usual.
fn strip_tombstone(item: &mut Item, now: Millis, device_id: Uuid) {
    debug_assert!(item.is_deleted());
    item.fields = Vec::new();
    item.history = Vec::new();
    item.attachments = Vec::new();
    item.removed_fields = Vec::new();
    item.removed_attachments = Vec::new();
    item.removed_history = Vec::new();
    item.removed_history_ids = Vec::new();
    item.extras = Vec::new();
    // Floor the restamp at `deleted_at` as well as `modified_at` (security review
    // 2026-11-06): a foreign file can carry a tombstone with `deleted_at > modified_at`
    // (the parser does not enforce the 01 §4 invariant), and flooring at `modified_at`
    // alone would leave `modified_at == deleted_at` whenever `now <= deleted_at`, so the
    // shell would still read as trashed ([`Item::is_trashed`]) after a permanent delete.
    // `stamp` over the larger of the two is strictly past both, whatever the clock says.
    let previous = item.modified_at.max(item.deleted_at.unwrap_or(0));
    restamp(item, stamp(now, previous), device_id);
}

/// The timestamp a local mutation gets: `max(now, previous + 1)`. Every mutation therefore
/// strictly advances the timestamp it replaces, even when the caller's clock is behind, so
/// the edit beats the untouched copy it was made from in a merge instead of tying.
fn stamp(now: Millis, previous: Millis) -> Millis {
    now.max(previous.saturating_add(1))
}

/// The one place a header stamp is written: `slots_modified_at = max(now, previous + 1)`
/// (a missing stamp reads as 0) and `slots_device_id = device_id`. Used by every slot
/// mutation ([`UnlockedVault::bump_slots_stamp`]) and, with `now = 0` (`previous + 1`), by
/// the first save of a never-stamped header ([`UnlockedVault::header_for_write`]) and by
/// [`UnlockedVault::upgrade_format`].
fn stamp_header(header: &mut Header, now: Millis, device_id: Uuid) {
    header.slots_modified_at = Some(stamp(now, header.slots_stamp()));
    header.slots_device_id = Some(device_id);
}

/// Pin any unset attribute stamp at the pre-mutation item stamp, then recompute
/// `item.modified_at = max(item.modified_at, floor, all field.modified_at, the four
/// attribute stamps, deleted_at)` and stamp `device_id`. `floor` is the smallest acceptable value (callers pass
/// `stamp(now, previous)`). Shared by every mutation so the record timestamp (which is bound
/// into the item AAD and the manifest) is always the newest timestamp inside the item.
fn restamp(item: &mut Item, floor: Millis, device_id: Uuid) {
    // Pin a legacy item's unstamped attributes (01 §4) at the stamp they implicitly had,
    // the pre-mutation item stamp, before this mutation moves `modified_at`: otherwise every
    // later mutation of the item (a field edit, say) would make its untouched title,
    // favorite, tags and icon look freshly edited to the merge and beat a peer's real edit.
    let previous = item.modified_at;
    for stamp in [
        &mut item.title_modified_at,
        &mut item.favorite_modified_at,
        &mut item.tags_modified_at,
        &mut item.icon_modified_at,
    ] {
        stamp.get_or_insert(previous);
    }
    let mut latest = item.modified_at.max(floor);
    for field in &item.fields {
        latest = latest.max(field.modified_at);
    }
    for stamp in [
        item.title_modified_at,
        item.favorite_modified_at,
        item.tags_modified_at,
        item.icon_modified_at,
    ]
    .into_iter()
    .flatten()
    {
        latest = latest.max(stamp);
    }
    if let Some(deleted_at) = item.deleted_at {
        latest = latest.max(deleted_at);
    }
    item.modified_at = latest;
    item.device_id = device_id;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kdf::KdfParams;
    use secrecy::SecretString;

    /// No unlock path yields a vault below version 3 that holds a plaintext unknown key
    /// any more (unlock step 6), so the guards behind that rule can only be reached by
    /// planting the keys on the struct. They must keep holding on their own: the merge gate
    /// (a pre-3 peer's record-level keys are never read; ours are dropped when a version 3
    /// header is adopted) and the drop in `upgrade_format`.
    #[test]
    fn the_guards_behind_the_unlock_drop_hold_for_a_hand_built_pre_v3_vault() {
        let pw = SecretString::new("correct horse battery staple".into());
        let evil = || vec![(ciborium::Value::Text("evil".into()), ciborium::Value::Null)];
        let open = |bytes: &[u8], device: u128| {
            let mut v = LockedVault::parse(bytes).unwrap().unlock(&pw).unwrap();
            v.set_device_id(Uuid::from_u128(device));
            v
        };
        let mut base = open(include_bytes!("../tests/fixtures/v1-empty.vault"), 0xA);
        let id = base.insert(Item::new("shared", Uuid::nil(), 1_000), 1_000);
        let v1 = base.serialize();
        let planted_v1 = |device: u128| {
            let mut v = open(&v1, device);
            assert_eq!(v.header.format_version, 1);
            v.record_extras.insert(id, evil());
            v.manifest_extras = evil();
            v.header.extras = evil();
            v.header.kdf_extras = evil();
            for slot in v.header.slots.iter_mut().filter_map(Slot::as_key_mut) {
                slot.extras = evil();
            }
            v
        };
        // The same vault past version 3: as the upgrade of a build before format 5 left
        // it (4; against it the frozen format 4 merge runs) and as this build's does.
        let upgraded_bytes = |target: u16| {
            let mut v = open(&v1, 0xB);
            v.upgrade_format_to(target, &pw).unwrap();
            assert_eq!(v.header.format_version, target);
            v.serialize()
        };
        let holds_none = |v: &UnlockedVault| {
            v.record_extras.is_empty()
                && v.manifest_extras.is_empty()
                && v.header.extras.is_empty()
                && v.header.kdf_extras.is_empty()
                && v.header.slots.iter().all(|s| match s {
                    Slot::Key(k) => k.extras.is_empty(),
                    Slot::Opaque(_) => true,
                })
        };

        for target in [4, FORMAT_VERSION] {
            let v3_bytes = upgraded_bytes(target);
            // The gate, ours at 3 or later: a shared id ties, the planted key neither wins
            // nor restamps; an id only the peer holds arrives without its key.
            let mut ours = open(&v3_bytes, 0xB);
            let mut peer = planted_v1(0xC);
            let report = ours.merge_from(&peer).unwrap();
            assert!(!report.changed(), "{target}: {report:?}");
            let extra = peer.insert(Item::new("peer only", Uuid::nil(), 2_000), 2_000);
            peer.record_extras.insert(extra, evil());
            assert_eq!(ours.merge_from(&peer).unwrap().added, 1, "{target}");
            assert!(holds_none(&ours), "{target}");
            assert!(LockedVault::parse(&ours.serialize()).is_ok(), "{target}");

            // The gate, ours below 3 adopting a header from 3 on: ours' keys go in the
            // same call.
            let mut ours = planted_v1(0xC);
            let report = ours.merge_from(&open(&v3_bytes, 0xB)).unwrap();
            assert!(report.header_updated, "{target}");
            assert_eq!(ours.header.format_version, target);
            assert!(holds_none(&ours), "{target}");
        }

        // `upgrade_format` still drops whatever such a vault holds.
        let mut ours = planted_v1(0xC);
        ours.upgrade_format(&pw, 6_000).unwrap();
        assert!(holds_none(&ours));
        assert!(
            LockedVault::parse(&ours.serialize())
                .unwrap()
                .unlock(&pw)
                .is_ok()
        );

        // So does a rotation, which is the upgrade as well below version 4: the staged
        // slots must not carry the old slots' unknown keys over the drop, and a failed one
        // leaves everything, the planted keys included, where it was.
        let new_pw = SecretString::new("another".into());
        let mut kdf = KdfParams::for_tests();
        kdf.salt = [0x5E; 32];
        type Rotate = fn(&mut UnlockedVault, &SecretString, &SecretString, KdfParams);
        let rotations: [Rotate; 3] = [
            |v, old, _, _| v.rotate_vault_key(old, 6_000).unwrap(),
            |v, old, new, kdf| v.change_password_and_rotate(old, new, kdf, 6_000).unwrap(),
            |v, old, new, kdf| {
                v.replace_attachment_refs_and_rotate(&[], old, Some(new), Some(kdf), 6_000)
                    .unwrap()
            },
        ];
        for rotate in rotations {
            let mut ours = planted_v1(0xC);
            assert!(ours.rotate_vault_key(&new_pw, 6_000).is_err());
            assert_eq!(ours.header.format_version, 1);
            assert!(!holds_none(&ours), "a failed rotation drops nothing");
            rotate(&mut ours, &pw, &new_pw, kdf.clone());
            assert_eq!(
                (ours.header.format_version, ours.header.key_epoch),
                (FORMAT_VERSION, 1)
            );
            assert!(holds_none(&ours));
            assert!(LockedVault::parse(&ours.serialize()).is_ok());
        }
    }

    /// A tombstone a foreign file can carry (the parser does not enforce 01 §4's
    /// `modified_at >= deleted_at`): `deleted_at` ahead of `modified_at`. No public mutation
    /// produces it, so it is planted on the map directly. Security review 2026-11-06: such a
    /// shell is in the trash, and one permanent delete (or sweep, or recovery) must take it
    /// out even when `now <= deleted_at`, because the strip floors its restamp at
    /// `max(modified_at, deleted_at)`. `u64::MAX` stays the documented saturation residual.
    #[test]
    fn crafted_deleted_at_ahead_of_modified_at_leaves_the_trash_after_one_strip() {
        let device = Uuid::from_u128(0xD);
        let mut v = UnlockedVault::create(
            &SecretString::new("pw".into()),
            KdfParams::for_tests(),
            device,
        );
        let plant = |v: &mut UnlockedVault, title: &str| {
            let mut shell = Item::new(title, Uuid::from_u128(0xF0E), 1);
            shell.tags = vec!["crafted".into()];
            shell.deleted_at = Some(5_000);
            shell.modified_at = 1;
            let id = shell.id;
            v.items.insert(id, shell);
            id
        };
        let strip = plant(&mut v, "strip");
        let sweep = plant(&mut v, "sweep");
        let recover = plant(&mut v, "recover");
        for id in [strip, sweep, recover] {
            let item = v.get(id).unwrap();
            assert!(item.is_trashed() && !item.has_content());
            assert!(v.deleted_items().any(|i| i.id == id));
        }

        // Permanent delete with the clock behind deleted_at: out of the trash in one go.
        v.delete_permanently(strip, 100).unwrap();
        let s = v.get(strip).unwrap();
        assert_eq!((s.deleted_at, s.modified_at), (Some(5_000), 5_001));
        assert!(!s.is_trashed());
        assert!(!v.deleted_items().any(|i| i.id == strip));
        assert!(v.recover(strip, 200).is_err(), "nothing to recover");
        v.delete(strip, 300).unwrap();
        assert_eq!(
            v.get(strip).unwrap().modified_at,
            5_001,
            "no-op on the shell"
        );

        // The sweep is the same strip.
        assert_eq!(v.expire_deleted(6_000, 100), 2, "sweep and recover shells");
        let s = v.get(sweep).unwrap();
        assert_eq!((s.deleted_at, s.modified_at), (Some(5_000), 5_001));
        assert!(!s.is_trashed());
        assert_eq!(v.expire_deleted(6_000, 100), 0, "idempotent");

        // Recovery of such a shell lands strictly past the crafted deleted_at.
        let recover = plant(&mut v, "recover-again");
        v.recover(recover, 100).unwrap();
        let r = v.get(recover).unwrap();
        assert!(!r.is_deleted());
        assert_eq!(r.modified_at, 5_001);
        assert_eq!(r.device_id, device);
        assert_eq!(r.tags, ["crafted"]);

        // Saturation residual: at u64::MAX nothing can be stamped past deleted_at.
        let top = plant(&mut v, "top");
        v.items.get_mut(&top).unwrap().deleted_at = Some(u64::MAX);
        v.delete_permanently(top, u64::MAX).unwrap();
        let t = v.get(top).unwrap();
        assert_eq!((t.deleted_at, t.modified_at), (Some(u64::MAX), u64::MAX));
        assert!(t.is_trashed(), "documented residual on Item::is_trashed");
    }

    /// `drop_unverifiable_key_slots` on a header built by hand (security scan 2026-12-05
    /// finding 25). What no unlock can show: with an empty verified set nothing is removed
    /// (no unlock passes one), and the call owns the known non-password kinds only, so
    /// `password` slots (verified or not: `drop_unverified_password_slots` owns those) and
    /// opaque slots (`drop_unbound_plaintext_keys` owns those) stay, in their order.
    #[test]
    fn dropping_unverifiable_key_slots_takes_the_known_non_password_kinds_only() {
        let pw = SecretString::new("correct horse battery staple".into());
        let bytes = include_bytes!("../tests/fixtures/v1-empty.vault");
        let mut v = LockedVault::parse(bytes).unwrap().unlock(&pw).unwrap();
        let genuine = v.header.slots[0].id();
        let key_slot = |id: u128, kind: SlotKind| {
            Slot::Key(KeySlot {
                id: Uuid::from_u128(id),
                kind,
                nonce: [0x5A; 24],
                wrapped_key: [0xA5; 48],
                created_at: 0,
                extras: Vec::new(),
            })
        };
        let opaque = format::OpaqueSlot::new(Uuid::from_u128(4), "future-kind", vec![]).unwrap();
        v.header.slots.insert(0, key_slot(1, SlotKind::Enclave));
        v.header.slots.push(key_slot(2, SlotKind::Recovery));
        v.header.slots.push(key_slot(3, SlotKind::Password));
        v.header.slots.push(Slot::Opaque(opaque));
        v.header.slots.push(key_slot(5, SlotKind::Enclave));
        let ids = |v: &UnlockedVault| v.slots().map(|(id, _)| id).collect::<Vec<_>>();
        let all = ids(&v);
        assert_eq!(all.len(), 6);

        v.drop_unverifiable_key_slots(&BTreeSet::new());
        assert_eq!(ids(&v), all, "an empty verified set changes nothing");

        v.drop_unverifiable_key_slots(&BTreeSet::from([genuine]));
        let kept = [genuine, Uuid::from_u128(3), Uuid::from_u128(4)];
        assert_eq!(ids(&v), kept, "password and opaque slots, in header order");
        // The save of what is left parses and opens with the password.
        let saved = v.serialize();
        assert!(LockedVault::parse(&saved).unwrap().unlock(&pw).is_ok());
    }
}
