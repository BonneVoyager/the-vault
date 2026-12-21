//! Three-way-free last-writer-wins merge (`03-sync.md` §5).
//!
//! `ours.merge_from(&theirs)` folds every item of `theirs` into `ours`, item by item, with no
//! common ancestor. The rules, in order:
//!
//! | ours | theirs | result |
//! |---|---|---|
//! | absent | present | take theirs (tombstones included) |
//! | present | absent | keep ours |
//! | one tombstone | — | tombstone wins iff `deleted_at >= other.modified_at`; else the live item (edit after delete resurrects) |
//! | both tombstones | — | the side with greater `(modified_at, device_id)`; tie -> greater canonical item bytes. A stripped tombstone (02 "Recently Deleted", `delete_permanently` / `expire_deleted`) is restamped when stripped, so it beats the content tombstone it came from and the strip propagates; a recovery (live, restamped) beats the older tombstone by the row above |
//! | both live | — | field-level merge, see [`merge_items`] |
//!
//! The result's `modified_at` is `max(ours, theirs)` when the result is theirs' record at a
//! strictly greater stamp (adopted verbatim) or ours (unchanged), and `max(ours, theirs) + 1`
//! when it is a new record or the two inputs tie on `modified_at` (see the restamp rule in
//! [`UnlockedVault::merge_from`]). Its `created_at` (v1.3) is always the minimum of the two
//! known values (see [`merge_created_at`]); a differing `created_at` alone is not a change
//! of *content* ([`item_eq`]), but it is a change of the persisted record ([`same_record`]),
//! so carrying the minimum restamps like any other merge result.
//!
//! Fields are matched **by [`Field::id`]** (FI-1, 2026-10-31), never by name: a field on one
//! side only is taken, a field on both sides is whole-field last-writer-wins by
//! `field.modified_at` (name, kind, value, section all travel with the winner), and a field
//! whose id has a `removed_fields` marker with `removed_at >= modified_at` is dropped,
//! which closes the "field deletion resurrection" limit of 03 §5. See [`merge_live`].
//!
//! The merge is idempotent (folding the same `theirs` twice changes nothing the second time)
//! and commutative in content. Field *order* follows the metadata winner, so it is
//! commutative in field order too: an exact `(modified_at, device_id)` tie is broken by the
//! canonical CBOR bytes of the two item payloads, so both sides pick the same winner.
//!
//! Every "tie" in this module ends in a symmetric comparison (canonical bytes), never in
//! "ours". `device_id` is compared as
//! raw bytes (`Uuid`'s `Ord`), which is what the spec means by "greater `device_id` bytes".
//!
//! **Record-level unknown keys** (the plaintext extras of an `ItemRecord`, 01 §4 and §9) are
//! unstamped item-level data: they travel whole with the item winner (`item_winner`) and
//! are part of the record comparison that decides a restamp (`same_record`), but only when
//! both files are of a version whose manifest binds them (3); a vault below that never
//! contributes its keys, and loses them when it moves to 3. See "Extras" and "The gate" on
//! [`UnlockedVault::merge_from`].
//!
//! **Header merge** (03 §5): the slot set and KDF parameters are last-writer-wins as a unit,
//! keyed by `header.slots_modified_at`; see [`UnlockedVault::merge_from`].

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};

use ciborium::Value;
use uuid::Uuid;

use secrecy::ExposeSecret;

use super::{ATTACHMENT_TOMBSTONE_CAP, FIELD_TOMBSTONE_CAP, HISTORY_CAP, UnlockedVault};
use crate::crypto::Keys;
use crate::error::VaultError;
use crate::format;
use crate::item::{
    AttachmentRef, AttachmentTombstone, Extras, Field, FieldKind, FieldTombstone, HistoryEntry,
    Item, Millis,
};

pub(crate) mod five;
#[cfg(test)]
mod model5;
#[cfg(test)]
mod model5_tests;
#[cfg(test)]
mod oracle;

/// Whether a field of this kind keeps its previous values in the item's `history`:
/// [`UnlockedVault::set_field`] pushes the replaced value and [`merge_live`] records a true
/// conflict loser (02 "write", 03 §5). `password` always has; `pin` since 2026-11-15 (owner
/// decision: a PIN keeps the history disclosure like a password). Every other kind, known
/// or [`FieldKind::Other`], writes nothing. One site for both callers so they cannot drift.
pub(crate) fn keeps_history(kind: FieldKind) -> bool {
    matches!(kind, FieldKind::Password | FieldKind::Pin)
}

/// What `merge_from` did, per item id in `ours ∪ theirs`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MergeReport {
    /// Ids that were not in ours and were taken from theirs (live or tombstone).
    pub added: usize,
    /// Ids present on both sides whose merged result differs from ours and is live
    /// (includes resurrections).
    pub updated: usize,
    /// Ids that were live in ours and are a tombstone after the merge.
    pub deleted: usize,
    /// Ids whose merged result equals ours, including ids absent from theirs.
    pub unchanged: usize,
    /// The slot set and KDF parameters were taken from theirs (their
    /// `header.slots_modified_at` was greater; 03 §5 "Header merge"). Never set by a peer
    /// whose header carries no stamp.
    pub header_updated: bool,
}

impl MergeReport {
    /// `true` if the merge changed anything in ours (so a caller should save): an item moved
    /// or the header was taken from theirs.
    pub fn changed(&self) -> bool {
        self.added + self.updated + self.deleted > 0 || self.header_updated
    }
}

impl UnlockedVault {
    /// Fold every item of `other` into `self` per `03-sync.md` §5. See the module docs for the
    /// rules. `other` is only read.
    ///
    /// **Header merge** (03 §5). A peer header without `slots_modified_at` is never adopted,
    /// whatever the tuple below says (L-02, 2026-11-26): the stamp is what binds a header
    /// into its manifest (01 §4), so only a stamped header of an [`UnlockedVault`] is known
    /// to come from a holder of the vault key. Otherwise the winner is chosen by the tuple
    /// `(format_version, key_epoch, slots_modified_at, slots_device_id, canonical CBOR of
    /// the slot set)`: if theirs is greater (`key_epoch` is 0 in every header below version
    /// 4, so it decides only between two version 4 headers; a missing stamp reads as 0, a missing device id sorts below any
    /// present one, greater device-id bytes win like item metadata, and the canonical slot
    /// bytes break an otherwise-exact tie so two divergent headers from a cloned device id in
    /// the same millisecond still converge — D-9, 2026-11-06), our **format version**, whole slot set (key
    /// slots *and* opaque slots, in their order), KDF parameters (with the unknown keys of
    /// the `kdf` map), `key_epoch`, stamp and device id are replaced by theirs and
    /// `report.header_updated` is set; otherwise ours stay. The version leads the tuple
    /// because every slot is wrapped under an AAD that binds it (01 §2): slots and version
    /// are one unit, a file written with one side's version and the other side's slots opens
    /// with no credential. Consequently a version 2 header always beats a version 1 header,
    /// however new the latter's stamp, so an [`UnlockedVault::upgrade_format`] is never
    /// undone and a merge can never lower the version; a slot change made on the old
    /// version after the upgrade (a password change, a Touch ID enrolment) is dropped by the
    /// merge and must be redone on the upgraded vault. Equal tuple (the same change seen
    /// twice, or two never-stamped headers) keeps ours, which is what makes the merge
    /// idempotent. The persisted id is used rather than the in-memory `device_id`:
    /// vault-sync opens the on-disk copy with the local device id, so the two
    /// `UnlockedVault`s always carry the same one. A password change, re-calibration, slot
    /// add/remove or key rotation on one device therefore survives the other device's next
    /// save instead of being reverted by it. Top-level header extras (unknown keys) are
    /// adopted with the winning header (2026-11-27, I-04: from format version 3 on the
    /// whole header is one authenticated unit); `vault_id` and `created_at` are never
    /// touched. The next `serialize` seals every item and the manifest under the adopted
    /// version's AADs and binds the adopted header's digest (01 §4), so the manifest
    /// binding holds after adoption; the digests themselves are never merged, only
    /// recomputed by the writer.
    ///
    /// **Key rotation.** Their slots wrap *their* `vault_key`, so whenever their header wins
    /// our in-memory keys are replaced by theirs too (a no-op when both sides hold the same
    /// key, which is every case except a rotation). The two always travel together: taking
    /// slots that wrap key X while still encrypting items under key Y would write a file no
    /// credential can open. The core cannot verify slots without a KEK and does not try;
    /// `other` is an [`UnlockedVault`], so it *has* the key its slots wrap. Consequences:
    /// after a merge that reports `header_updated`, any `VaultKeyHandle` exported earlier may
    /// be stale and items are re-encrypted under the adopted key on the next `serialize`.
    /// vault-sync reaches this path only after `unlock_with_key` failed on the rotated file
    /// (`KeyRotatedOnDisk`) and the user re-entered a credential.
    ///
    /// **Key epoch** (format version 4, 03 §5). Every rotation adds 1 to the header's
    /// `key_epoch` (and moves a vault below version 4 to version 4 first, see
    /// [`UnlockedVault::rotate_vault_key`]), which ranks second in the tuple, so between
    /// two version 4 headers the one with the greater count wins whatever the stamps say.
    /// A device still on the old key that changed its slot set afterwards (a Touch ID
    /// enrolment, a password change) or upgraded has that change dropped here, takes the
    /// rotated header and key, and re-unlocks with the current password. Two devices that
    /// rotated concurrently hold the same epoch and fall through to the stamp, the device
    /// id and the slot-set bytes as before: one key wins on both.
    ///
    /// The epoch is a count, not a causal order, and it is authenticated only by the key
    /// of the vault it comes with: `other` being an [`UnlockedVault`] says that a holder of
    /// *its* key wrote its header, nothing more. The rule therefore settles what honest
    /// devices do. It does not bind someone who holds the old password and an old file
    /// (they can write that file with any epoch and stamp, and this function adopts it
    /// when such a file is unlocked and passed in), a stale device that rotates twice or
    /// once with a later stamp wins as well, and at `u64::MAX` the count stops. Two
    /// headers that both sit at epoch 0, which is every header below version 4 and every
    /// vault whose rotations were made by a build from before version 4, are under the old
    /// rule: if our stamp is the greater one (a later local slot change or upgrade), the
    /// rotation is undone by the merge and the other device will in turn see
    /// `KeyRotatedOnDisk`. That is the LWW rule applied to keys.
    ///
    /// **A record that replaces ours gets a stamp no earlier record shares** (security
    /// review 2026-11-26 M-01). For an id on both sides the merged result is compared with
    /// *both* input records ([`same_record`]: content, stamps, `device_id`, `created_at`
    /// and the record-level unknown keys):
    ///
    /// - equal to ours: nothing changes (`unchanged`);
    /// - equal to theirs, and `theirs.modified_at > ours.modified_at`: theirs' record is
    ///   adopted verbatim, its `modified_at` included;
    /// - otherwise (a record neither side wrote, or theirs' record at a stamp equal to
    ///   ours): stamped `max(ours.modified_at, theirs.modified_at) + 1`.
    ///
    /// The manifest binds every record by `(id, modified_at)` (01 §4) and 02 guarantee 6
    /// promises that an older record of the same item is detected. That only holds if the
    /// saved file never carries a pair that an earlier record with different bytes used,
    /// whether that record is the peer's (in the sync folder) or our own (in a backup or the
    /// previous file). The previous one-sided rule bumped only when the result kept *ours'*
    /// stamp; a result that kept *theirs'* stamp with different content (ours
    /// `{user=alice@1, pw=NEW@8}` at 8, theirs `{user=alice@example.com@10, pw=old@1}` at
    /// 10 -> `{user@10, pw=NEW@8}` at 10) let the peer's earlier record be spliced over the
    /// merged one and silently revert the password. The rule above covers every shape of
    /// that gap: a live item resurrecting over a peer's stripped tombstone with a higher
    /// stamp (result: our content at their stamp), an attachment reorder, a `created_at`
    /// carry (the earliest creation time is adopted from the peer; the record bytes change,
    /// so it restamps and counts as `updated` rather than being carried silently as before
    /// 2026-11-26), and the equal-stamp case the old bump already covered (theirs' record
    /// adopted at a stamp our own pre-merge record used). Equal stamps are systematic, not
    /// a coincidence: every write stamps `max(now, prev + 1)` and the restamp itself
    /// produces them, so the equal-stamp branch is load-bearing.
    ///
    /// From format version 4 on the manifest entry also carries a hash of the record's
    /// stored bytes (01 §4, security review 2026-11-28 M-06). That closes what no stamp
    /// rule can: two devices that each merge a *different* version of the other's file both
    /// stamp `max + 1` over different content. The rule above is unchanged by it and still
    /// needed: convergence rests on the restamp, and below version 4 it is the whole of the
    /// guarantee.
    ///
    /// Both sides of a true merge compute the same stamp, so a conflict converges in one
    /// exchange; a tie case (the result equals one input) stays one-sided and converges on
    /// the next. The bump behaves exactly like a local edit stamped `prev + 1` by the
    /// merging device: it can win or lose an exact-millisecond tie with a genuine remote edit
    /// under the normal `(modified_at, device_id)` tie-break, and both sides converge on the
    /// same outcome either way.
    ///
    /// **Extras** (bug hunt 2026-11-27 N10). Unknown keys carry no stamp, so they follow
    /// the item winner as a whole (03 §5 "unknown extras and anything without a stamp"),
    /// never key by key: inside the item, the loser's `ItemPlain` extras are dropped and
    /// only the winner's survive; the record-level plaintext keys (`record_extras`, the ones
    /// format version 3 binds through the manifest entry's `extras_digest`) come from the
    /// same side, see `item_winner`. That side is the tombstone-or-live winner when one
    /// input is a tombstone, otherwise the greater `(modified_at, device_id, item payload
    /// bytes)`; if even the payload bytes are equal (the same item on both sides) the
    /// greater canonical CBOR bytes of the record-level keys win, so two devices that differ
    /// in nothing else still pick the same set. A record adopted verbatim therefore brings
    /// its record-level keys, and a winner without any removes the loser's. The keys are
    /// part of the comparison above: a merge whose only effect is to take the peer's keys
    /// is a change (`updated`), stamped by the same rule, so no pair `(id, modified_at)` is
    /// ever saved with record-level keys other than the ones an input record carried under
    /// that pair. A strip ([`UnlockedVault::delete_permanently`]) still drops them, and the
    /// stripped tombstone, being the winner, takes them off the peer's copy too.
    ///
    /// **The gate** (security review 2026-11-27). Record-level keys are merge input only
    /// when a manifest vouched for them, that is when the vault holding them is at
    /// [`format::PLAINTEXT_BINDING_VERSION`] or later; below it they are plaintext anyone
    /// can edit without a key. By version of ours / the peer:
    ///
    /// - 3 / 3: everything above.
    /// - any / below 3: the peer's keys are never read. For an id on both sides ours are
    ///   kept, the peer's ignored and left out of the comparison (no restamp, no
    ///   `updated`, however they differ; otherwise a planted key would be saved under our
    ///   version 3 manifest, or would move an authenticated `modified_at` once per plant
    ///   until a genuine tombstone lost). An id only the peer holds arrives without them
    ///   when ours is at 3, and with them when ours is below 3 too (unbound either way).
    /// - below 3 / 3: ours' keys are never read either (owner decision 2026-11-27). All of
    ///   them are dropped before the items are merged, so every id merges as if ours had
    ///   none: the peer's bound keys come by the rule above, an id only ours holds keeps
    ///   its item and loses its keys. The header merge adopts the peer's version 3 header
    ///   in the same call, so the vault that results holds no key a manifest never
    ///   vouched for, exactly as after [`UnlockedVault::upgrade_format`]. The same holds
    ///   for the other plaintext a pre-3 file left unbound: the adopted header, unknown
    ///   keys included, is the peer's authenticated one, and ours' `ManifestRecord`
    ///   unknown keys are dropped (they are never merged, so the vault then has none,
    ///   whatever the peer's manifest record carries). (Should the
    ///   header not be adopted, which needs a version 3 peer without a header stamp, a
    ///   thing no writer of this crate produces, ours stays below 3 with only the keys
    ///   taken from the peer; nothing is bound, because nothing is below 3.)
    ///
    /// Hence the invariant that makes the header version a sufficient test: a vault whose
    /// header is at version 3 holds only record-level keys that a version 3 manifest
    /// authenticated, because both ways to reach version 3 in memory (`upgrade_format`,
    /// header adoption here) drop the others in the same call. Both versions are read
    /// before the header merge, which can raise ours; `other` is never written.
    ///
    /// Since 2026-11-28 (security review L-26, L-27) the gate is the second line: every
    /// unlock path drops the plaintext unknown keys of a file below version 3, so a vault
    /// that came from such a file holds no record-level, manifest-record or header key for
    /// this function to ignore or drop, and the "below 3 / below 3" case passes none on.
    /// The gate stays for a vault that reached this state some other way.
    ///
    /// **Caller contract.** The peer's version is `other`'s header version as passed in.
    /// Callers pass a vault fresh from `unlock` (the on-disk copy, a conflict copy) or
    /// their own live vault, never one they upgraded or merged into first: the version a
    /// vault's records were authenticated under is then the version this function reads.
    ///
    /// A future writer that removes or changes a record-level key must restamp the item:
    /// on an exact tie any key beats none and greater bytes beat smaller, so an unstamped
    /// removal would be undone by the next peer that still holds the key.
    ///
    /// **Attachments** (v1.1) of two live items are merged by union on `id`, sorted by
    /// `(added_at, id)`, after applying the union of both sides' removal markers: a
    /// reference whose id has a marker with `removed_at >= added_at` is dropped. A removal
    /// on one side therefore wins over the other side's untouched copy; see [`merge_live`].
    ///
    /// **Purged tombstones.** A peer that has been offline since before a delete still holds
    /// the live item; if the tombstone was purged here in the meantime, merging that peer
    /// resurrects the item (ours absent -> take theirs). See
    /// [`UnlockedVault::purge_tombstones_older_than`].
    ///
    /// # Errors
    ///
    /// `Malformed("vault_id mismatch")` if the two vaults are not the same vault. (The spec
    /// signature returns a bare `MergeReport` but says "same `vault_id` (else error)"; a
    /// `Result` is the only way to report that.)
    ///
    /// [`VaultError::StaleKeyEpoch`] as soon as either vault is at format 5: the two
    /// versions differ and the vault at the greater one carries the lesser `key_epoch`, or
    /// the epochs are equal and the two vaults run on different vault keys (2026-12-21)
    /// (`merge_from_5`; a refusal in both directions, not a damaged file: the vault at the
    /// lower version upgrades first). Nothing is changed on either error.
    pub fn merge_from(&mut self, other: &UnlockedVault) -> Result<MergeReport, VaultError> {
        // From format 5 on either side: the format 5 rules, and the result is format 5
        // (`five.rs`). Everything below is the merge of two vaults before it, frozen.
        if self.header.format_version.max(other.header.format_version) >= format::VALUE_ID_VERSION {
            return self.merge_from_5(other);
        }
        if self.header.vault_id != other.header.vault_id {
            return Err(VaultError::Malformed("vault_id mismatch".into()));
        }
        let mut report = MergeReport::default();
        // Record-level unknown keys are merge input only if a manifest vouched for them
        // (see "Extras"). Read here, before the header merge below can raise our version.
        let peer_keys_bound = other.header.format_version >= format::PLAINTEXT_BINDING_VERSION;
        let our_keys_bound = self.header.format_version >= format::PLAINTEXT_BINDING_VERSION;
        if peer_keys_bound && !our_keys_bound {
            // Ours are unbound and about to live in a version 3 vault: never merge input,
            // never kept. Every id below merges as if ours had none.
            self.record_extras.clear();
        }
        // The format version is part of the slot unit: every slot is wrapped under an AAD
        // that binds it (01 §2), so slots and version must always be adopted together, and
        // a greater version always wins regardless of stamp (an upgrade is never undone;
        // a merge can never lower the version). `Option` ordering puts a missing device id
        // below every present one. The final component, the canonical CBOR bytes of the slot
        // set (03 §5, D-9, 2026-11-06), breaks an exact `(version, stamp, device id)` tie so
        // two divergent headers from a cloned device id written in the same millisecond still
        // converge instead of each side keeping its own header forever: the greater bytes win
        // on both sides, and the loser adopts the winner's slots (which wrap the winner's key).
        // Equal bytes mean identical slot sets (the same change seen twice), so "keep ours" is
        // still idempotent. The slice comparison runs only on an otherwise-exact tie.
        //
        // An UNSTAMPED peer header is never adopted (security review 2026-11-26 L-02).
        // Only a stamped header is bound into its file's manifest (01 §4 `header_digest`),
        // so a stamped `other` was written by a holder of the vault key: that is the whole
        // authentication, performed when `other` was unlocked, and there is none for a
        // header without the stamp. Without this guard two unstamped headers tied on
        // `(version, 0, None)` and the canonical slot bytes decided: a key-less edit of the
        // password slot in a copy of a v1.0-era file (the copy still opens with the cached
        // key) could win that tie-break and be written back by the next save, after which
        // the correct password no longer opened the file. The first `serialize` stamps such
        // a header (see there), so this branch only matters until the file is saved once.
        //
        // `key_epoch` ranks right after the version (03 §5 "Key epoch"): it counts key
        // rotations, exists from version 4 on and is 0 in every header below, so it can
        // only decide between two version 4 headers, where it makes a rotation final.
        let theirs_newer = other.header.slots_modified_at.is_some()
            && (
                other.header.format_version,
                other.header.key_epoch,
                other.header.slots_stamp(),
                other.header.slots_device_id,
                other.header.slots_canonical_bytes(),
            ) > (
                self.header.format_version,
                self.header.key_epoch,
                self.header.slots_stamp(),
                self.header.slots_device_id,
                self.header.slots_canonical_bytes(),
            );
        if theirs_newer {
            self.header.format_version = other.header.format_version;
            self.header.key_epoch = other.header.key_epoch;
            self.header.slots = other.header.slots.clone();
            self.header.kdf = other.header.kdf.clone();
            self.header.kdf_extras = other.header.kdf_extras.clone();
            self.header.slots_modified_at = other.header.slots_modified_at;
            self.header.slots_device_id = other.header.slots_device_id;
            // Unknown top-level header keys travel with the header too (2026-11-27, I-04):
            // from format version 3 on the whole header is one authenticated unit, so the
            // winning header carries its own unknown keys, like `kdf_extras` always did.
            self.header.extras = other.header.extras.clone();
            if peer_keys_bound && !our_keys_bound {
                // We move to version 3 here, with the peer's header whole. Our manifest
                // record's unknown keys were bound by nothing and are not merged by any
                // rule (every vault keeps its own), so they are dropped, not bound; the
                // peer's are not taken. Same as `upgrade_format`.
                self.manifest_extras.clear();
            }
            // Dropping the previous `Keys` zeroizes them. Same key in all but the rotation
            // case; see the docs above.
            self.keys = Keys::from_vault_key(other.keys.vault_key.clone(), self.header.vault_id);
            report.header_updated = true;
        }
        for (id, theirs) in &other.items {
            match self.items.get(id) {
                None => {
                    self.items.insert(*id, theirs.clone());
                    // Unbound keys must not become bound by our manifest.
                    if (peer_keys_bound || !our_keys_bound)
                        && let Some(extras) = other.record_extras.get(id)
                    {
                        self.record_extras.insert(*id, extras.clone());
                    }
                    report.added += 1;
                }
                Some(ours) => {
                    let none = Extras::new();
                    let ours_keys = self.record_extras.get(id).unwrap_or(&none);
                    // An unbound peer's keys read as ours': they cannot differ, win or
                    // restamp, which is the item-only comparison of before 2026-11-27.
                    let theirs_keys = if peer_keys_bound {
                        other.record_extras.get(id).unwrap_or(&none)
                    } else {
                        ours_keys
                    };
                    let mut merged = merge_items(ours, theirs);
                    // Record-level unknown keys follow the item winner; an exact item tie
                    // (same payload on both sides) falls to their canonical bytes.
                    let keys_from_ours = !peer_keys_bound
                        || item_winner(ours, theirs).then_with(|| {
                            record_keys_bytes(ours_keys).cmp(&record_keys_bytes(theirs_keys))
                        }) != Ordering::Less;
                    let merged_keys = if keys_from_ours {
                        ours_keys
                    } else {
                        theirs_keys
                    };
                    if same_record(ours, ours_keys, &merged, merged_keys) {
                        report.unchanged += 1;
                    } else {
                        // Symmetric restamp (security review 2026-11-26 M-01): the result
                        // differs from ours, so the saved file must not carry a pair
                        // `(id, modified_at)` that any earlier record with other bytes used.
                        // `merge_items` already set `modified_at = max(ours, theirs)`. Two
                        // cases need a fresh stamp: the result is neither input's record
                        // (new bytes), or it is theirs' record but theirs' stamp equals ours
                        // (our pre-merge record, in a backup or the previous file, shares
                        // the pair with different bytes). Only theirs' record at a strictly
                        // greater stamp is adopted verbatim. "Record" includes the
                        // record-level unknown keys on both sides of both comparisons.
                        if !same_record(theirs, theirs_keys, &merged, merged_keys)
                            || theirs.modified_at == ours.modified_at
                        {
                            merged.modified_at =
                                ours.modified_at.max(theirs.modified_at).saturating_add(1);
                        }
                        if merged.is_deleted() && !ours.is_deleted() {
                            report.deleted += 1;
                        } else {
                            report.updated += 1;
                        }
                        self.items.insert(*id, merged);
                        if !keys_from_ours {
                            match other.record_extras.get(id) {
                                Some(keys) => self.record_extras.insert(*id, keys.clone()),
                                None => self.record_extras.remove(id),
                            };
                        }
                    }
                }
            }
        }
        report.unchanged += self
            .items
            .keys()
            .filter(|id| !other.items.contains_key(id))
            .count();
        Ok(report)
    }
}

/// Merge two versions of the same item (same `id`). Pure; see the module docs for the rules.
///
/// These are the rules between two vaults **below format 5**, whatever the items hold.
/// [`UnlockedVault::merge_from`] applies other rules as soon as either vault is at format
/// 5; a caller that must know what it will leave asks [`UnlockedVault::merged_item`].
pub fn merge_items(ours: &Item, theirs: &Item) -> Item {
    debug_assert_eq!(ours.id, theirs.id);
    let modified_at = ours.modified_at.max(theirs.modified_at);
    let mut result = match (ours.deleted_at, theirs.deleted_at) {
        (None, None) => merge_live(ours, theirs),
        // A tombstone is involved: one whole item is taken.
        _ if item_winner(ours, theirs) == Ordering::Less => theirs.clone(),
        _ => ours.clone(),
    };
    result.modified_at = modified_at;
    result.created_at = merge_created_at(ours.created_at, theirs.created_at);
    result
}

/// `created_at` is immutable metadata (v1.3): the earliest known creation time wins. Both
/// `Some` -> the minimum; one `Some` -> that one; neither -> `None`. Applied to every merge
/// outcome (live, tombstone, both tombstones), independent of which side won the metadata.
pub(crate) fn merge_created_at(ours: Option<Millis>, theirs: Option<Millis>) -> Option<Millis> {
    match (ours, theirs) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, None) => a,
        (None, b) => b,
    }
}

/// `true` if ours supplies the metadata: greater `modified_at`, tie -> greater `device_id`
/// bytes, tie -> greater canonical CBOR bytes of the whole item payload (a symmetric total
/// order on content, so both devices pick the same side; equal bytes are the same item and
/// either choice is the same choice).
fn ours_wins_metadata(ours: &Item, theirs: &Item) -> bool {
    metadata_order(ours, theirs) != Ordering::Less
}

/// The order behind [`ours_wins_metadata`]: `Greater` when ours supplies the metadata,
/// `Less` when theirs does, `Equal` only for the same payload at the same
/// `(modified_at, device_id)`.
fn metadata_order(ours: &Item, theirs: &Item) -> Ordering {
    ours.modified_at
        .cmp(&theirs.modified_at)
        .then_with(|| ours.device_id.cmp(&theirs.device_id))
        .then_with(|| {
            // Items equal member for member have the same payload bytes; the comparison
            // below would say `Equal` after encoding both (finding 39: an unchanged item
            // is the common case, and the encoder is the cost of merging it).
            if item_eq(ours, theirs) && ours.created_at == theirs.created_at {
                return Ordering::Equal;
            }
            format::encode_item_plain(ours)
                .as_slice()
                .cmp(format::encode_item_plain(theirs).as_slice())
        })
}

/// The item winner, the side that everything without a stamp of its own follows (03 §5):
/// `Greater` for ours, `Less` for theirs. With exactly one tombstone it is the side
/// [`merge_items`] takes whole (the tombstone iff `deleted_at >= other.modified_at`);
/// otherwise (both live, both tombstones) it is [`metadata_order`], whose `Equal` means the
/// two items are the same and only data outside the item is left to decide
/// ([`UnlockedVault::merge_from`] then compares the record-level unknown keys).
fn item_winner(ours: &Item, theirs: &Item) -> Ordering {
    let ours_if = |wins: bool| {
        if wins {
            Ordering::Greater
        } else {
            Ordering::Less
        }
    };
    match (ours.deleted_at, theirs.deleted_at) {
        (Some(d), None) => ours_if(d >= theirs.modified_at),
        (None, Some(d)) => ours_if(d < ours.modified_at),
        _ => metadata_order(ours, theirs),
    }
}

/// Canonical CBOR bytes of a record's unknown plaintext keys as a map: the bytes
/// [`format::extras_digest`] hashes, so "equal" here is "same digest" under version 3 and
/// entry order never matters. Plaintext on disk, hence no zeroizing.
fn record_keys_bytes(keys: &Extras) -> Vec<u8> {
    format::canonical_bytes(Value::Map(keys.clone()))
}

/// Both sides live. `title`, `favorite`, `tags` (as one set) and `icon` are each merged by
/// their own stamp ([`pick_attr`]); `extras` and `device_id` (and field order, below) come
/// from the item winner per [`ours_wins_metadata`]. Fields are keyed by **id**: a field on one side only is taken; a field on
/// both sides is taken whole (name, kind, kind_raw, value, section, extras) from the greater
/// field `modified_at`, tie -> greater owning-item `device_id`, tie -> greater canonical CBOR bytes of the
/// field (symmetric, so both devices pick the same one). Field order is
/// the winner's, followed by the loser's extra fields in the loser's order. Then the field
/// removal markers (`removed_fields`, union of both sides, one per id with the greatest
/// `removed_at`, newest first; capped at [`FIELD_TOMBSTONE_CAP`] only over markers whose field
/// is absent on both input sides, see [`cap_field_tombstones`]) are applied: a field whose
/// id has a marker with `removed_at >= field.modified_at` is dropped (a removal on one
/// side beats the other side's untouched copy), while a field stamped strictly after its
/// marker (edited after the removal) survives and the marker is dropped, so both sides
/// converge on the resurrected field. History is the union on `(value, replaced_at)` plus,
/// for every surviving history-keeping field (`keeps_history`: `password` or `pin`) that
/// lost a true conflict (both sides present, different values), the losing value as
/// `(value, replaced_at, field_id)` so nothing is lost (03 §5), where `replaced_at` is the
/// first free stamp from the losing field's `modified_at`: not in the merged
/// `removed_history`, not used by another entry (finding 46b, 2026-12-06; until then it was
/// that `modified_at` itself, where a marker placed for another value could swallow the
/// entry and one future marker removed it together with its twin). A losing value already present by
/// value, in an entry of the same field or one without `field_id`, in the union as it will
/// be kept, i.e. after the removed stamps and the cap (the common "only one side edited"
/// case, where the winner recorded it when replacing it), is not pushed again, so merging
/// an untouched copy never changes history.
/// Nor is a losing copy that is shown to be an ancestor of the kept one, replaced there by
/// a change whose record the user then deleted ([`ConflictLoser::loser_is_ancestor`], with
/// the limits in both directions), so a stale copy of a field does not bring a deleted
/// history value back.
/// `removed_history` is the union of both stamp lists (newest first, capped at
/// [`HISTORY_CAP`]); every history entry of the union whose `replaced_at` is in that set is
/// dropped, so a deletion survives a merge with a peer that still holds the entry. The rest
/// is kept newest first, capped at [`HISTORY_CAP`].
///
/// Attachment removal markers are the union by `id` with the greater `removed_at`, newest
/// first, capped at [`ATTACHMENT_TOMBSTONE_CAP`] with the same discipline as field markers
/// ([`cap_attachment_tombstones`]): only here, oldest first, and only markers whose reference
/// neither input side still holds. Attachment references are the union by `id`
/// (ours' copy kept when both carry an id; the blob and reference are immutable so the copies
/// can only differ if something is wrong) minus every reference whose id has a marker with
/// `removed_at >= added_at`, sorted by `(added_at, id)` so both sides produce the same order.
/// Ids are random and never reused, so a marker can only ever match the reference it was
/// written for.
fn merge_live<'a>(ours: &'a Item, theirs: &'a Item) -> Item {
    let ours_wins = ours_wins_metadata(ours, theirs);
    let (winner, loser) = if ours_wins {
        (ours, theirs)
    } else {
        (theirs, ours)
    };

    // Whether ours' copy is kept. Greater field stamp; tie -> greater owning-item device id;
    // tie -> greater canonical CBOR bytes of the field. The last step is what makes the
    // choice symmetric: the owning items' device ids follow the metadata winner, so after
    // one merge both sides can carry the same id and a same-stamp edit would otherwise fall
    // to "ours" on each side forever (bug hunt 2026-10-31 M1).
    let take_ours = |o: &Field, t: &Field| -> bool {
        match o
            .modified_at
            .cmp(&t.modified_at)
            .then_with(|| ours.device_id.cmp(&theirs.device_id))
        {
            Ordering::Greater => true,
            Ordering::Less => false,
            // Two copies equal member for member encode to the same bytes, so ours is
            // kept without encoding either: the usual case for a field neither side
            // touched, and what made an unchanged item of 10 000 fields cost 20 000
            // encodings per merge (finding 39).
            Ordering::Equal => {
                field_eq(o, t)
                    || format::field_canonical_bytes(o).as_slice()
                        >= format::field_canonical_bytes(t).as_slice()
            }
        }
    };

    // Every lookup by id below goes through an index built once per merge (security scan
    // 2026-12-05 finding 39): with linear scans an item of 10 000 fields, the importer's
    // cap, cost about 10^8 id comparisons per merge, on the app's main thread. The indexes
    // answer exactly what the scans did (`merge/oracle.rs` keeps those as the reference).
    let ours_fields = FieldIndex::new(&ours.fields);
    let theirs_fields = FieldIndex::new(&theirs.fields);
    let (winner_fields, loser_fields) = if ours_wins {
        (&ours_fields, &theirs_fields)
    } else {
        (&theirs_fields, &ours_fields)
    };

    let mut conflict_losers: Vec<ConflictLoser<'a>> = Vec::new();
    let mut fields = Vec::with_capacity(winner.fields.len() + loser.fields.len());
    for w in &winner.fields {
        match loser_fields.get(w.id) {
            None => fields.push(w.clone()),
            Some(l) => {
                let (o, t) = if ours_wins { (w, l) } else { (l, w) };
                let conflict = if take_ours(o, t) {
                    ConflictLoser {
                        kept: o,
                        kept_side: ours,
                        dropped: t,
                        dropped_side: theirs,
                        kept_is_ours: true,
                    }
                } else {
                    ConflictLoser {
                        kept: t,
                        kept_side: theirs,
                        dropped: o,
                        dropped_side: ours,
                        kept_is_ours: false,
                    }
                };
                fields.push(conflict.kept.clone());
                if keeps_history(conflict.dropped.kind)
                    && conflict.dropped.value.expose_secret() != conflict.kept.value.expose_secret()
                {
                    conflict_losers.push(conflict);
                }
            }
        }
    }
    for l in &loser.fields {
        if !winner_fields.contains(l.id) {
            fields.push(l.clone());
        }
    }
    // Removal markers: a marker at or past the field's stamp removes the field; a field
    // edited strictly after the marker survives and takes the marker with it.
    let mut removed_fields = ours.removed_fields.clone();
    removed_fields.extend_from_slice(&theirs.removed_fields);
    normalize_field_tombstones(&mut removed_fields);
    // One marker per id is left, the one with the greatest `removed_at`.
    let removed_at: HashMap<Uuid, Millis> = removed_fields
        .iter()
        .map(|t| (t.id, t.removed_at))
        .collect();
    work(removed_fields.len() + fields.len());
    fields.retain(|f| removed_at.get(&f.id).is_none_or(|at| *at < f.modified_at));
    let surviving: HashSet<Uuid> = fields.iter().map(|f| f.id).collect();
    work(removed_fields.len() + fields.len());
    removed_fields.retain(|t| !surviving.contains(&t.id));
    // The cap is enforced only here, where both sides are known: an overflowing marker may
    // go only once neither input side still carries its field (so the peer just merged
    // cannot bring it back), oldest first. Markers for fields that one side still held
    // are kept even past the cap; the next merge round, when both sides lack the field,
    // caps them. With two devices the input sides are every device, so a removed field
    // never comes back and the devices converge in N + 1 = 3 rounds. With three or more a
    // pair can cap a marker while a device outside that merge still holds the field; that
    // device resurrects the field at its next contact (03 §5 accepted limit) and the marker
    // is re-learnt from a peer that kept it, which costs one more round: N + 2
    // (tests/merge_props.rs, bound measured 2026-11-26). The alternative, capping to the
    // newest 64 unconditionally, would converge faster but resurrects fields even with two
    // devices (merge_hunt L1), so the predicate stays.
    cap_field_tombstones(&mut removed_fields, |id| {
        !ours_fields.contains(id) && !theirs_fields.contains(id)
    });

    let mut removed_history = ours.removed_history.clone();
    removed_history.extend_from_slice(&theirs.removed_history);
    normalize_removed_history(&mut removed_history);

    // The union both sides will keep, before any conflict loser: removed stamps and the cap
    // are applied first, so "already present by value" below never rests on an entry this
    // very merge drops. It used to be read off the raw union, and a second merge of the same
    // peer then recorded the loser after all (found by `laws_hold_with_history_deletions`).
    let mut history = ours.history.clone();
    history.extend(theirs.history.iter().cloned());
    history.retain(|h| !removed_history.contains(&h.replaced_at));
    normalize_history(&mut history);
    // What the ancestor rule reads of each side's history, built only when a field lost.
    let evidence = (!conflict_losers.is_empty()).then(|| {
        (
            HistoryIndex::new(ours, &removed_history),
            HistoryIndex::new(theirs, &removed_history),
        )
    });
    // The entries recorded so far are the first `recorded` (the capped union; any field,
    // some without `field_id`) and the losers pushed in this loop, found by field id.
    let recorded = history.len();
    let mut pushed: HashMap<Uuid, Vec<usize>> = HashMap::new();
    let mut free = FreeStamps::new(&removed_history, &history, !conflict_losers.is_empty());
    for conflict in conflict_losers {
        let lost = conflict.dropped;
        work(1);
        if !surviving.contains(&lost.id) {
            continue; // the field itself was removed; its losing value is not history
        }
        let (of_ours, of_theirs) = evidence.as_ref().expect("built when a field lost");
        let (of_kept, of_dropped) = if conflict.kept_is_ours {
            (of_ours, of_theirs)
        } else {
            (of_theirs, of_ours)
        };
        if conflict.loser_is_ancestor(of_kept, of_dropped) {
            continue; // shown to be an ancestor whose record the user deleted
        }
        // "Already recorded" is per field: an entry of another field with the same value
        // does not stand in for this one (it can be removed on its own, by a marker for
        // its stamp, and this field's value would then be recorded nowhere; found
        // 2026-12-06 by `no_current_secret_value_is_lost`). An entry without `field_id`
        // (version 1) may be this field's and counts, as before.
        let same_value = |h: &HistoryEntry| h.value.expose_secret() == lost.value.expose_secret();
        work(recorded + 1);
        let present = history[..recorded]
            .iter()
            .any(|h| h.field_id.is_none_or(|id| id == lost.id) && same_value(h))
            || pushed
                .get(&lost.id)
                .is_some_and(|at| at.iter().any(|i| same_value(&history[*i])));
        if !present {
            // Recorded under the loser's own field stamp if that stamp is free, else under
            // the next free one (finding 46b, owner decision 2026-12-06): a stamp in the
            // merged removed set would swallow the entry (the marker was placed for
            // another value, e.g. the entry the losing `set_field` itself made; had the
            // kept side placed it and deleted something since, B3 said "ancestor"), and a stamp
            // another entry uses would tie the two together under one future marker.
            // Out of stamps (`u64::MAX`): not recorded, never a spin.
            let Some(at) = free.from(lost.modified_at) else {
                continue;
            };
            pushed.entry(lost.id).or_default().push(history.len());
            history.push(HistoryEntry {
                value: lost.value.clone(),
                replaced_at: at,
                field_id: Some(lost.id),
                rev: None,
            });
        }
    }
    normalize_history(&mut history);

    let mut removed_attachments = ours.removed_attachments.clone();
    removed_attachments.extend_from_slice(&theirs.removed_attachments);
    normalize_attachment_tombstones(&mut removed_attachments);
    let removed = |a: &AttachmentRef| {
        removed_attachments
            .iter()
            .any(|t| t.id == a.id && t.removed_at >= a.added_at)
    };
    let mut attachments: Vec<AttachmentRef> = ours
        .attachments
        .iter()
        .filter(|a| !removed(a))
        .cloned()
        .collect();
    for a in &theirs.attachments {
        if ours.attachment(a.id).is_none() && !removed(a) {
            attachments.push(a.clone());
        }
    }
    normalize_attachments(&mut attachments);
    // Same discipline as `removed_fields`: a marker may fall off the cap only once neither
    // input side still carries its reference (so the peer just merged cannot bring it back
    // and its blob can be pruned), oldest first; otherwise the list stays over the cap until
    // a later merge, when both sides lack the reference, finishes the job.
    cap_attachment_tombstones(&mut removed_attachments, |id| {
        ours.attachment(id).is_none() && theirs.attachment(id).is_none()
    });

    // Per-attribute merge (03 §5, 01 §4 per-attribute stamps): each of title, favorite,
    // tags (as one set) and icon follows its own effective stamp; see `pick_attr`.
    let title = pick_attr(
        ours,
        theirs,
        |i| i.title_stamp(),
        |i| i.title_modified_at,
        |i| Value::Text(i.title.clone()),
    );
    let favorite = pick_attr(
        ours,
        theirs,
        |i| i.favorite_stamp(),
        |i| i.favorite_modified_at,
        |i| Value::Bool(i.favorite),
    );
    let tags = pick_attr(
        ours,
        theirs,
        |i| i.tags_stamp(),
        |i| i.tags_modified_at,
        |i| Value::Array(i.tags.iter().map(|t| Value::Text(t.clone())).collect()),
    );
    let icon = pick_attr(
        ours,
        theirs,
        |i| i.icon_stamp(),
        |i| i.icon_modified_at,
        |i| i.icon.as_ref().map_or(Value::Null, format::icon_to_value),
    );

    Item {
        id: ours.id,
        title: title.title.to_owned(),
        deleted_at: None,
        device_id: winner.device_id,
        favorite: favorite.favorite,
        tags: tags.tags.to_vec(),
        icon: icon.icon.clone(),
        created_at: merge_created_at(ours.created_at, theirs.created_at),
        title_modified_at: title.stamp,
        favorite_modified_at: favorite.stamp,
        tags_modified_at: tags.stamp,
        icon_modified_at: icon.stamp,
        fields,
        history,
        attachments,
        removed_attachments,
        removed_history,
        // Format 4 rules: no id markers exist below `format::VALUE_ID_VERSION`.
        removed_history_ids: Vec::new(),
        removed_fields,
        modified_at: ours.modified_at.max(theirs.modified_at),
        extras: winner.extras.clone(),
    }
}

/// A field both sides hold with different values, in a history-keeping kind: the copy the
/// merge kept, the copy it dropped, and the item each came from (the field winner is picked
/// per field, so the kept side is not always the item winner).
struct ConflictLoser<'a> {
    kept: &'a Field,
    kept_side: &'a Item,
    dropped: &'a Field,
    dropped_side: &'a Item,
    /// Which of the two [`HistoryIndex`]es is the kept side's.
    kept_is_ours: bool,
}

/// The fields of one side by id, built once per merge: [`FieldIndex::get`] answers what
/// [`Item::field_by_id`] does, the first field carrying the id, without the scan.
struct FieldIndex<'a> {
    fields: &'a [Field],
    first: HashMap<Uuid, usize>,
}

impl<'a> FieldIndex<'a> {
    fn new(fields: &'a [Field]) -> Self {
        work(fields.len());
        let mut first = HashMap::with_capacity(fields.len());
        for (at, field) in fields.iter().enumerate() {
            first.entry(field.id).or_insert(at);
        }
        Self { fields, first }
    }

    fn get(&self, id: Uuid) -> Option<&'a Field> {
        work(1);
        self.first.get(&id).map(|at| &self.fields[*at])
    }

    fn contains(&self, id: Uuid) -> bool {
        work(1);
        self.first.contains_key(&id)
    }
}

/// What [`ConflictLoser::loser_is_ancestor`] reads of one side's history and removal stamps,
/// built once per merge so that each losing field costs a few lookups instead of a scan of
/// both histories. Values are borrowed, never copied.
struct HistoryIndex<'a> {
    /// The side's `removed_history` stamps that are still in the merged set.
    removed: Vec<Millis>,
    /// Per field id its newest entry, the one `Iterator::max_by_key` on `replaced_at`
    /// picks: of several entries at the greatest stamp, the last in the list.
    newest: HashMap<Uuid, &'a HistoryEntry>,
    /// `(field_id, replaced_at, value)` of every entry that carries a `field_id`.
    held: HashSet<(Uuid, Millis, &'a str)>,
    /// `replaced_at` of every entry without a `field_id`.
    without_id: HashSet<Millis>,
    /// Every stamp of the side's own `removed_history`, merged set or not.
    own_removed: std::collections::BTreeSet<Millis>,
    /// The least `modified_at` among the side's fields: no field of the item was written
    /// before it, so an entry stamped after it was made by a write after the item's first.
    oldest_field: Millis,
}

impl<'a> HistoryIndex<'a> {
    fn new(side: &'a Item, merged_removed: &[Millis]) -> Self {
        work(side.removed_history.len() + side.history.len() + side.fields.len());
        let removed = side
            .removed_history
            .iter()
            .copied()
            .filter(|s| merged_removed.contains(s))
            .collect();
        let mut newest: HashMap<Uuid, &'a HistoryEntry> = HashMap::new();
        let mut held = HashSet::new();
        let mut without_id = HashSet::new();
        for entry in &side.history {
            let Some(id) = entry.field_id else {
                without_id.insert(entry.replaced_at);
                continue;
            };
            held.insert((id, entry.replaced_at, entry.value.expose_secret().as_str()));
            newest
                .entry(id)
                .and_modify(|e| {
                    if entry.replaced_at >= e.replaced_at {
                        *e = entry;
                    }
                })
                .or_insert(entry);
        }
        Self {
            removed,
            newest,
            held,
            without_id,
            own_removed: side.removed_history.iter().copied().collect(),
            oldest_field: side.fields.iter().map(|f| f.modified_at).min().unwrap_or(0),
        }
    }
}

/// The stamps a conflict loser of this merge may not be recorded under: those in the merged
/// `removed_history` and those the merged history already uses, the losers recorded so far
/// included. [`FreeStamps::from`] hands out the smallest free stamp at or after a given one
/// and takes it. That stamp depends on the two inputs only, so both devices of a merge and
/// a later device merging the same two states record the same entry; a device that merges
/// the losing copy into a different state may pick a neighbouring stamp, but once an entry
/// of the loser's field with its value is in the history the loser is not recorded again
/// (the check before the push), so a second record can only come from two devices
/// recording it independently before they meet. The walk is at most the two caps long
/// plus the losers of this merge. Runs of taken stamps are jumped over once they have been walked, so many
/// losers starting at one stamp (an item whose fields were all written in one save) cost a
/// near-constant number of steps each instead of a walk past every earlier one.
struct FreeStamps {
    taken: HashSet<Millis>,
    /// For a stamp that was found taken: a later stamp such that every stamp in between
    /// is taken as well.
    jump: HashMap<Millis, Millis>,
}

impl FreeStamps {
    /// `needed` is false when no field lost, to spare the common merge the set.
    fn new(removed: &[Millis], history: &[HistoryEntry], needed: bool) -> Self {
        let mut taken = HashSet::new();
        if needed {
            work(removed.len() + history.len());
            taken.extend(removed.iter().copied());
            taken.extend(history.iter().map(|h| h.replaced_at));
        }
        Self {
            taken,
            jump: HashMap::new(),
        }
    }

    /// The smallest stamp `>= at` that is not taken, now taken; `None` past `u64::MAX`.
    fn from(&mut self, at: Millis) -> Option<Millis> {
        let mut walked = Vec::new();
        let mut free = at;
        loop {
            work(1);
            if let Some(next) = self.jump.get(&free) {
                walked.push(free);
                free = *next;
            } else if self.taken.contains(&free) {
                walked.push(free);
                free = free.checked_add(1)?;
            } else {
                break;
            }
        }
        for stamp in walked {
            self.jump.insert(stamp, free);
        }
        self.taken.insert(free);
        Some(free)
    }
}

#[cfg(test)]
thread_local! {
    // The steps counted by `work`, per test thread.
    static WORK: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Test hook: counts the steps the merge spends on lookups by id and on building the
/// indexes for them, so a test can assert that they grow linearly with the field count
/// (finding 39). Compiled to nothing outside this crate's unit tests.
#[cfg(test)]
fn work(steps: usize) {
    WORK.with(|w| w.set(w.get() + steps));
}

#[cfg(not(test))]
#[inline(always)]
fn work(_steps: usize) {}

impl ConflictLoser<'_> {
    /// Whether the dropped copy is shown to be an **ancestor** of the kept one rather than a
    /// concurrent edit, in which case its value is not recorded as a conflict loser (security
    /// scan 2026-12-05 finding 46; rule chosen by the owner the same day: record unless
    /// ancestry is shown, because a deleted value coming back is the lesser harm than losing
    /// the only copy of a password). There is no common ancestor to consult and
    /// `removed_history` holds stamps only, never values (no format change), so this is read
    /// off what both sides already carry. With `d = dropped.modified_at` and
    /// `k = kept.modified_at`, the value is **not** recorded only when both hold:
    ///
    /// 1. **A deletion in the window.** The side that supplied the kept field carries a
    ///    `removed_history` stamp `s` with `d < s <= k` that is still in the merged set
    ///    (the union after its cap; [`HistoryIndex::removed`]). [`UnlockedVault::set_field`]
    ///    stamps the field and the history entry of the value it replaced alike, so such a
    ///    stamp says the kept side replaced a value after the dropped copy was written and
    ///    the user deleted that record. A marker has no `field_id`, so on its own this
    ///    proves nothing about this field; it only opens the question that point 2 answers.
    /// 2. **Ancestry is shown**, one of:
    ///    - **B1, a write the kept side has taken in.** The dropped side's newest history
    ///      entry for this field is stamped exactly `d` (the record `set_field` made when
    ///      it wrote the dropped value, and nothing has written the field since), and the
    ///      kept side holds that entry: same `field_id`, value and stamp.
    ///    - **B3, a write whose record the kept side deleted.** The kept side carries `d`
    ///      itself in its `removed_history`, still in the merged set: it held an entry
    ///      stamped `d`, the record of the write that made the dropped copy, and its user
    ///      deleted it. (This is what keeps a value deleted for a user who deletes the
    ///      old entry after every change; until finding 46b was fixed, 2026-12-06, the
    ///      loser was recorded under `d` and any marker for `d`, on either side, removed
    ///      it. A marker only the dropped side holds was placed for another value, the
    ///      entry its own `set_field` made, and shows nothing.)
    ///    - **B2, unwritten since the item was created.** The dropped side holds no history
    ///      entry for this field, nor one without `field_id` stamped exactly `d` (a
    ///      version 1 `set_field` record, which may be this field's), nor in its own
    ///      `removed_history` the stamp `d` or any stamp after its oldest field's
    ///      `modified_at` and up to `d` (a record made after the item's first write existed
    ///      and was deleted; it may have been this field's); both sides carry
    ///      `created_at`; and `d` is not above any of the title, favorite, tags and icon
    ///      stamps stored on both sides, all eight present. `insert` pins those four at
    ///      the insert stamp and every later write of a field is stamped above its
    ///      previous stamp, so a field at or below all of them still has the value the
    ///      item was created or imported with. (`created_at` cannot serve as the bound,
    ///      an import carries the source's date; it is required because an item from
    ///      before it has no attribute stamps of its own: 01 §4 pins them at the item's
    ///      stamp on its first later mutation, above every field written until then.)
    ///
    /// Everything else is recorded, under the first free stamp from `d` (see
    /// [`FreeStamps`]). The two aims cannot both be had: "B wrote the field through
    /// `update`, that reached A, A then changed it and deleted the record" and "A changed
    /// it and deleted the record while B concurrently wrote it through `update`" leave
    /// byte-identical items on both devices, and the value must stay away in the first and
    /// be kept in the second.
    ///
    /// **A deleted value still returns** (03 §5 limits) when the stale copy
    /// - was written through `update` after the item was created (a rename, a section,
    ///   icon or kind change, a value written without `set_field`, a field added later):
    ///   the entry of B1 is missing or not at `d`, and B2 fails;
    /// - was last written by `set_field` but the kept side holds neither that entry (its
    ///   history cap of [`HISTORY_CAP`] dropped it, or it only has a copy without
    ///   `field_id` from a version 1 file) nor a marker for `d`;
    /// - belongs to an item without `created_at` or without one of the eight attribute
    ///   stamps (written before those existed), or sits beside a version 1 entry stamped
    ///   exactly `d` or a marker of its own side stamped `d` or between its oldest field
    ///   and `d`;
    /// - or when no marker of the kept side survives in the window (ten newer markers, all
    ///   stamped after `k`, or `purge_tombstones_older_than`), or another device recorded
    ///   the same value for that field itself under its own stamp (that entry arrives by
    ///   the union);
    /// - was a true conflict loser, recorded, and the user deleted that record: merged
    ///   again, the copy is recorded again unless B1, B2 or B3 holds for it (owner
    ///   decision 2026-12-06: accepted, the value that returns is a conflict loser).
    ///
    /// **A true conflict loser is still lost** (accepted residuals, 03 §5), each only
    /// together with a marker of the kept side in the window:
    /// - the kept side also carries a marker for the very stamp of the losing copy that
    ///   was placed for another entry with that stamp (B3): two devices wrote the item at
    ///   the same stamp, or a loser was recorded one past a field's stamp, deleted, and
    ///   the losing device's next write of that field got that same stamp because its
    ///   clock had not moved past it;
    /// - the kept side holds an entry identical to the record of the losing write without
    ///   having seen that write (B1): two devices changed the same field at the same
    ///   stamp from the same base, or the kept side recorded the losing device's previous
    ///   value as a loser one past that field's stamp and the device's next `set_field`
    ///   got that same stamp because its clock had not moved past it;
    /// - the losing value was written without a trace on its side (through `update`; or
    ///   through `set_field` whose entry was deleted, when every field of the item has
    ///   been written since at or after that entry's stamp and this one was renamed or
    ///   moved afterwards), at a stamp that is not above any of the eight attribute
    ///   stamps (B2). B2 reads the stamps, not how they got there, so this covers every
    ///   way they can sit at or above a field written after the item was created: both
    ///   devices changed title, favorite, tags and icon at or after that write; those
    ///   stamps were merged in from another device that changed all four (the write
    ///   itself can then come later in real time, from a clock that is behind them); a
    ///   restore lifted every stamp at once; the item carries `created_at` but was
    ///   written before per-attribute stamps, so they were pinned later at the item's
    ///   stamp (01 §4); or the field was created with a stamp below the item's insert
    ///   stamp and written before the clock passed it.
    ///
    /// Without such a marker a loser is still lost in two cases. No stamp is free at or
    /// after `d` (`u64::MAX`). Or the history cap: the record is ranked by the stamp it is
    /// recorded under, which is when the losing copy was written and not when it was
    /// superseded, so when the merged history already holds [`HISTORY_CAP`] entries
    /// stamped after it (ten later password or PIN changes on the item, on either device)
    /// `normalize_history` cuts it in the same merge and the value is kept on no device
    /// (security review 2026-12-11 L-58, open; pinned by
    /// `open_l58_a_loser_written_before_ten_later_entries_is_cut_by_the_cap` in
    /// `tests/history_ancestor.rs`). This sentence used to say "only when no stamp is
    /// free".
    ///
    /// Only markers of the kept side that survive the merged cap count, and the merged
    /// item's attribute stamps are never below either input's, so a second merge of the
    /// same peer decides from the same evidence or more and the merge stays idempotent.
    /// Symmetric in ours/theirs, since kept and dropped are.
    fn loser_is_ancestor(&self, of_kept: &HistoryIndex, of_dropped: &HistoryIndex) -> bool {
        let (kept, dropped) = (self.kept, self.dropped);
        let since = dropped.modified_at;
        work(of_kept.removed.len() + 3);
        let deleted_in_window = of_kept
            .removed
            .iter()
            .any(|s| since < *s && *s <= kept.modified_at);
        if !deleted_in_window {
            return false;
        }
        // B3.
        if of_kept.removed.contains(&since) {
            return true;
        }
        match of_dropped.newest.get(&dropped.id) {
            // B1.
            Some(e) => {
                e.replaced_at == since
                    && of_kept.held.contains(&(
                        dropped.id,
                        e.replaced_at,
                        e.value.expose_secret().as_str(),
                    ))
            }
            // B2. An entry without `field_id` at exactly this stamp may be the record of
            // the `set_field` that wrote the dropped value (version 1). A marker of the
            // dropped side for this stamp, or for any stamp after its oldest field's and up
            // to this one, says a record made after the item's first write was deleted,
            // possibly this field's (and the field renamed since): no proof then.
            None => {
                !of_dropped.without_id.contains(&since)
                    && !of_dropped.own_removed.contains(&since)
                    && of_dropped
                        .own_removed
                        .range((
                            std::ops::Bound::Excluded(of_dropped.oldest_field),
                            std::ops::Bound::Included(since),
                        ))
                        .next()
                        .is_none()
                    && [self.kept_side, self.dropped_side].into_iter().all(|item| {
                        item.created_at.is_some()
                            && [
                                item.title_modified_at,
                                item.favorite_modified_at,
                                item.tags_modified_at,
                                item.icon_modified_at,
                            ]
                            .into_iter()
                            .all(|stamp| stamp.is_some_and(|stamp| since <= stamp))
                    })
            }
        }
    }
}

/// The side an attribute is taken from, with the stamp the merged item records for it.
struct AttrPick<'a> {
    title: &'a str,
    favorite: bool,
    tags: &'a [String],
    icon: &'a Option<crate::item::ItemIcon>,
    stamp: Option<Millis>,
}

/// Per-attribute last-writer-wins (03 §5): the greater *effective* stamp (the stored stamp,
/// or the item's `modified_at` when the item has none) wins; tie -> greater owning-item
/// `device_id`; tie -> greater canonical CBOR bytes of the attribute value (symmetric). The
/// merged stamp is the winner's stored stamp; when the winner has none but the loser has
/// one, the winner's effective stamp is materialised so the merged item's later, larger
/// `modified_at` cannot inflate it; when neither side has one it stays `None`, so two
/// legacy items merge exactly as before.
fn pick_attr<'a>(
    ours: &'a Item,
    theirs: &'a Item,
    effective: impl Fn(&Item) -> Millis,
    stored: impl Fn(&Item) -> Option<Millis>,
    value: impl Fn(&Item) -> Value,
) -> AttrPick<'a> {
    let take_ours = match effective(ours)
        .cmp(&effective(theirs))
        .then_with(|| ours.device_id.cmp(&theirs.device_id))
    {
        Ordering::Greater => true,
        Ordering::Less => false,
        Ordering::Equal => {
            format::canonical_bytes(value(ours)) >= format::canonical_bytes(value(theirs))
        }
    };
    let (winner, loser) = if take_ours {
        (ours, theirs)
    } else {
        (theirs, ours)
    };
    let stamp = match (stored(winner), stored(loser)) {
        (Some(s), _) => Some(s),
        (None, Some(_)) => Some(effective(winner)),
        (None, None) => None,
    };
    AttrPick {
        title: &winner.title,
        favorite: winner.favorite,
        tags: &winner.tags,
        icon: &winner.icon,
        stamp,
    }
}

/// Sort field removal markers newest first (ties by id) and keep one marker per id (the
/// greatest `removed_at`). Shared with `remove_field`, `insert` and `update`. Deliberately
/// does **not** truncate: a marker dropped by count while a peer still holds the field
/// would let that field come back (bug hunt 2026-10-31 L1); the cap is applied by
/// [`cap_field_tombstones`] inside the merge, where both sides are known.
pub(crate) fn normalize_field_tombstones(tombstones: &mut Vec<FieldTombstone>) {
    tombstones.sort_by(|a, b| {
        b.removed_at
            .cmp(&a.removed_at)
            .then_with(|| a.id.cmp(&b.id))
    });
    let mut seen = std::collections::BTreeSet::new();
    tombstones.retain(|t| seen.insert(t.id));
}

/// Bring a normalised (newest-first) marker list down to [`FIELD_TOMBSTONE_CAP`] by dropping,
/// oldest first, only markers for which `droppable(id)` holds (in the merge: the field is
/// absent on both input sides). If fewer than needed are droppable the list stays over the
/// cap; a later merge finishes the job.
fn cap_field_tombstones(tombstones: &mut Vec<FieldTombstone>, droppable: impl Fn(Uuid) -> bool) {
    cap_tombstones(tombstones, FIELD_TOMBSTONE_CAP, |t| droppable(t.id));
}

/// [`cap_field_tombstones`] for attachment removal markers: down to
/// [`ATTACHMENT_TOMBSTONE_CAP`], oldest first, only markers for which `droppable(id)` holds
/// (in the merge: the reference is absent on both input sides).
fn cap_attachment_tombstones(
    tombstones: &mut Vec<AttachmentTombstone>,
    droppable: impl Fn(Uuid) -> bool,
) {
    cap_tombstones(tombstones, ATTACHMENT_TOMBSTONE_CAP, |t| droppable(t.id));
}

/// Drop, oldest (end of the newest-first list) first, droppable markers until the list is
/// at `cap` or no droppable marker is left.
fn cap_tombstones<T>(tombstones: &mut Vec<T>, cap: usize, droppable: impl Fn(&T) -> bool) {
    let mut excess = tombstones.len().saturating_sub(cap);
    if excess == 0 {
        return;
    }
    // Walk from the oldest (end) towards the newest.
    let mut i = tombstones.len();
    while excess > 0 && i > 0 {
        i -= 1;
        if droppable(&tombstones[i]) {
            tombstones.remove(i);
            excess -= 1;
        }
    }
}

/// Sort attachment removal markers newest first (ties by id) and keep one marker per id (the
/// greatest `removed_at`). Shared with `remove_attachment_ref`, `insert` and `update`.
/// Deliberately does **not** truncate (same reasoning as [`normalize_field_tombstones`]): a
/// marker dropped by count while a peer still holds the reference would let that reference,
/// and a blob vault-sync may already have pruned, come back; the cap is applied by
/// [`cap_attachment_tombstones`] inside the merge, where both sides are known.
pub(crate) fn normalize_attachment_tombstones(tombstones: &mut Vec<AttachmentTombstone>) {
    tombstones.sort_by(|a, b| {
        b.removed_at
            .cmp(&a.removed_at)
            .then_with(|| a.id.cmp(&b.id))
    });
    // After the sort the first occurrence of an id is its greatest removed_at.
    let mut seen = std::collections::BTreeSet::new();
    tombstones.retain(|t| seen.insert(t.id));
}

/// Put attachment references in the merge's canonical order, `(added_at, id)` ascending
/// (03 §5 "sorted by `added_at`, then `id`"). Shared with `add_attachment_ref`, `insert`,
/// `update` and the parser so an item is in this order *everywhere*, not only as merge
/// output: [`item_eq`] compares references positionally, so a merge that merely reordered
/// them would count as a change, bump `modified_at`, and break idempotence
/// (`x.merge_from(copy of x)` must be a no-op; bug hunt 2026-11-01, L1). Two references
/// added in the same millisecond, or one added under a clock that went back, are the
/// ordinary triggers. Removal keeps the relative order, so it needs no call. Stable, so
/// nothing else about the item changes, and deterministic even if two references were to
/// share an id (nothing rejects that): equal keys keep their relative order.
pub(crate) fn normalize_attachments(attachments: &mut [AttachmentRef]) {
    attachments.sort_by(|a, b| a.added_at.cmp(&b.added_at).then_with(|| a.id.cmp(&b.id)));
}

/// Sort removed-history stamps newest first, drop duplicates, and cap at [`HISTORY_CAP`].
/// Shared with `remove_history_entry`, `clear_history`, `insert` and `update`.
pub(crate) fn normalize_removed_history(stamps: &mut Vec<Millis>) {
    stamps.sort_unstable_by(|a, b| b.cmp(a));
    stamps.dedup();
    stamps.truncate(HISTORY_CAP);
}

/// Sort history newest first (ties broken by value, then an entry that knows its `field_id`
/// before one that does not, so the order is deterministic on every device), drop
/// `(value, replaced_at)` duplicates (keeping the first, i.e. the one with a `field_id` when
/// a v1 entry meets its id-carrying twin), and keep at most [`HISTORY_CAP`] entries. Shared
/// with `set_field`.
pub(crate) fn normalize_history(history: &mut Vec<HistoryEntry>) {
    history.sort_by(|a, b| {
        b.replaced_at
            .cmp(&a.replaced_at)
            .then_with(|| a.value.expose_secret().cmp(b.value.expose_secret()))
            .then_with(|| b.field_id.is_some().cmp(&a.field_id.is_some()))
            .then_with(|| a.field_id.cmp(&b.field_id))
    });
    history.dedup_by(|a, b| history_key_eq(a, b));
    history.truncate(HISTORY_CAP);
}

/// The history union key: `(value, replaced_at)`, without `field_id`.
fn history_key_eq(a: &HistoryEntry, b: &HistoryEntry) -> bool {
    a.replaced_at == b.replaced_at && a.value.expose_secret() == b.value.expose_secret()
}

/// Full equality of a history entry, `field_id` included (used by [`item_eq`] so that a
/// merge that only supplies a missing `field_id` is persisted).
fn history_entry_eq(a: &HistoryEntry, b: &HistoryEntry) -> bool {
    history_key_eq(a, b) && a.field_id == b.field_id
}

/// Everything about a field except its id and timestamp. Used by `update` to detect edits
/// that forgot to bump `modified_at` (fields are matched by id first, so the id itself is
/// not part of the content). `icon` is compared as written (`Field::icon_name`), so
/// `None` -> `Some("")` is not a change (01 §4: an empty name reads as none and is never
/// written) while any other icon-only change is one.
pub(crate) fn field_content_eq(a: &Field, b: &Field) -> bool {
    a.name == b.name
        && a.kind == b.kind
        && a.kind_raw == b.kind_raw
        && a.section == b.section
        && a.icon_name() == b.icon_name()
        && a.extras == b.extras
        && a.value.expose_secret() == b.value.expose_secret()
}

fn field_eq(a: &Field, b: &Field) -> bool {
    a.id == b.id && a.modified_at == b.modified_at && field_content_eq(a, b)
}

fn attachment_eq(a: &AttachmentRef, b: &AttachmentRef) -> bool {
    a.id == b.id
        && a.name == b.name
        && a.size == b.size
        && a.added_at == b.added_at
        && a.chunk_nonces == b.chunk_nonces
        && a.extras == b.extras
        && a.key.as_ref() == b.key.as_ref()
}

/// `true` if `a` and `b` would serialize to the same item record: [`item_eq`] plus
/// `created_at` plus the record-level unknown plaintext keys (`ItemRecord::extras`, compared
/// as canonical CBOR, see [`record_keys_bytes`]). This is the "is the merged result one of
/// the two input records" test of [`UnlockedVault::merge_from`]: the manifest binds a record
/// by `(id, modified_at)` (01 §4), so any merged record that differs from both inputs in
/// *any* persisted content, `created_at` and the record-level keys included, must get a
/// fresh timestamp (02 guarantee 6; security review 2026-11-26 M-01, bug hunt 2026-11-27
/// N10).
pub(crate) fn same_record(a: &Item, a_keys: &Extras, b: &Item, b_keys: &Extras) -> bool {
    item_eq(a, b)
        && a.created_at == b.created_at
        && (a_keys == b_keys || record_keys_bytes(a_keys) == record_keys_bytes(b_keys))
}

/// Full structural *content* equality including secrets and order. `Item` has no
/// `PartialEq` (it holds secrets), so this is the comparison the merge and its tests use.
///
/// `created_at` is deliberately **not** compared: it is immutable metadata and a differing
/// value alone is not a change of content. Whether the merged *record* changed, which is
/// what decides a restamp and a `MergeReport` entry, is [`same_record`] (this plus
/// `created_at`). Test helpers that need exact equality compare `created_at` themselves.
///
/// From format 5 on an item's content includes the ids of its values, their lineage and
/// the id markers of deleted history entries (`docs/format-5-design.md` §3): two items that
/// differ in one of those are not equal. Nothing changes for items of a vault below it.
pub fn item_eq(a: &Item, b: &Item) -> bool {
    a.id == b.id
        && a.title == b.title
        && a.deleted_at == b.deleted_at
        && a.device_id == b.device_id
        && a.favorite == b.favorite
        && a.tags == b.tags
        && a.icon == b.icon
        && a.title_modified_at == b.title_modified_at
        && a.favorite_modified_at == b.favorite_modified_at
        && a.tags_modified_at == b.tags_modified_at
        && a.icon_modified_at == b.icon_modified_at
        && a.modified_at == b.modified_at
        && a.extras == b.extras
        && a.fields.len() == b.fields.len()
        && a.fields.iter().zip(&b.fields).all(|(x, y)| field_eq(x, y))
        && a.history.len() == b.history.len()
        && a.history
            .iter()
            .zip(&b.history)
            .all(|(x, y)| history_entry_eq(x, y))
        && a.attachments.len() == b.attachments.len()
        && a.attachments
            .iter()
            .zip(&b.attachments)
            .all(|(x, y)| attachment_eq(x, y))
        && a.removed_attachments == b.removed_attachments
        && a.removed_history == b.removed_history
        && a.removed_fields == b.removed_fields
        && ids_eq(a, b)
}

/// The members format 5 adds, for two items whose fields and history already match one to
/// one: every field's `rev` and `prior`, every history entry's `rev`, the id markers, each
/// list in the order held. Below [`format::VALUE_ID_VERSION`] no item of a vault carries any
/// of them (every write there ends in `lineage::forget_ids`), so there this is always true
/// and [`item_eq`] is what it was. Its own clause, so that the two comparisons the frozen
/// format 4 merge calls on its way (`field_eq`, `history_entry_eq`) stay as they are.
fn ids_eq(a: &Item, b: &Item) -> bool {
    let same_value_ids = |(x, y): (&Field, &Field)| x.rev == y.rev && x.prior == y.prior;
    a.removed_history_ids == b.removed_history_ids
        && a.fields.iter().zip(&b.fields).all(same_value_ids)
        && a.history
            .iter()
            .zip(&b.history)
            .all(|(x, y)| x.rev == y.rev)
}
