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
    pub fn merge_from(&mut self, other: &UnlockedVault) -> Result<MergeReport, VaultError> {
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
/// lost a true conflict (both sides present, different values), the losing value as `(value, replaced_at = loser field
/// modified_at, field_id)` so nothing is lost (03 §5). A losing value already present by
/// value in the union as it will be kept, i.e. after the removed stamps and the cap (the
/// common "only one side edited" case, where the winner recorded it when replacing it), is
/// not pushed again, so merging an untouched copy never changes history.
/// Nor is a losing copy that is shown to be an ancestor of the kept one, replaced there by
/// a change whose record the user then deleted ([`ConflictLoser::loser_is_ancestor`], with
/// the limits in both directions), so a stale copy of a field does not bring a deleted
/// history value back.
/// `removed_history` is the union of both stamp lists (newest first, capped at
/// [`HISTORY_CAP`]); every history entry whose `replaced_at` is in that set is then dropped
/// (including a conflict loser that happens to carry such a stamp), so a deletion survives
/// a merge with a peer that still holds the entry. The rest is kept newest first, capped at
/// [`HISTORY_CAP`].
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
            Ordering::Equal => {
                format::field_canonical_bytes(o).as_slice()
                    >= format::field_canonical_bytes(t).as_slice()
            }
        }
    };

    let mut conflict_losers: Vec<ConflictLoser<'a>> = Vec::new();
    let mut fields = Vec::with_capacity(winner.fields.len() + loser.fields.len());
    for w in &winner.fields {
        match loser.field_by_id(w.id) {
            None => fields.push(w.clone()),
            Some(l) => {
                let (o, t) = if ours_wins { (w, l) } else { (l, w) };
                let conflict = if take_ours(o, t) {
                    ConflictLoser {
                        kept: o,
                        kept_side: ours,
                        dropped: t,
                        dropped_side: theirs,
                    }
                } else {
                    ConflictLoser {
                        kept: t,
                        kept_side: theirs,
                        dropped: o,
                        dropped_side: ours,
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
        if winner.field_by_id(l.id).is_none() {
            fields.push(l.clone());
        }
    }
    // Removal markers: a marker at or past the field's stamp removes the field; a field
    // edited strictly after the marker survives and takes the marker with it.
    let mut removed_fields = ours.removed_fields.clone();
    removed_fields.extend_from_slice(&theirs.removed_fields);
    normalize_field_tombstones(&mut removed_fields);
    fields.retain(|f| {
        !removed_fields
            .iter()
            .any(|t| t.id == f.id && t.removed_at >= f.modified_at)
    });
    removed_fields.retain(|t| !fields.iter().any(|f| f.id == t.id));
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
        ours.field_by_id(id).is_none() && theirs.field_by_id(id).is_none()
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
    for conflict in conflict_losers {
        let lost = conflict.dropped;
        if !fields.iter().any(|f| f.id == lost.id) {
            continue; // the field itself was removed; its losing value is not history
        }
        if conflict.loser_is_ancestor(&removed_history) {
            continue; // shown to be an ancestor whose record the user deleted
        }
        if removed_history.contains(&lost.modified_at) {
            // The loser's own stamp was removed (03 §5: markers are keyed by stamp alone),
            // so its entry would not survive. It is left out here rather than pushed and
            // dropped afterwards, so that another field losing the same value in this
            // merge is not taken for "already present" on the strength of it.
            continue;
        }
        let present = history
            .iter()
            .any(|h| h.value.expose_secret() == lost.value.expose_secret());
        if !present {
            history.push(HistoryEntry {
                value: lost.value.clone(),
                replaced_at: lost.modified_at,
                field_id: Some(lost.id),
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
}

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
    ///    `merged_removed` (the union after its cap). [`UnlockedVault::set_field`] stamps the
    ///    field and the history entry of the value it replaced alike, so such a stamp says
    ///    the kept side replaced a value after the dropped copy was written and the user
    ///    deleted that record. A marker has no `field_id`, so on its own this proves nothing
    ///    about this field; it only opens the question that point 2 answers.
    /// 2. **Ancestry is shown**, one of:
    ///    - **B1, a write the kept side has taken in.** The dropped side's newest history
    ///      entry for this field is stamped exactly `d` (the record `set_field` made when
    ///      it wrote the dropped value, and nothing has written the field since), and the
    ///      kept side holds that entry: same `field_id`, value and stamp.
    ///    - **B2, unwritten since the item was created.** The dropped side holds no history
    ///      entry for this field, and `d` is not above any of the title, favorite, tags and
    ///      icon stamps stored on both sides, all eight present. `insert` pins those four
    ///      at the insert stamp and every later write of a field is stamped above its
    ///      previous stamp, so a field at or below all of them still has the value the item
    ///      was created or imported with (`created_at` cannot serve: an import carries the
    ///      source's date).
    ///
    /// Everything else is recorded exactly as before the fix. The two cannot both be had:
    /// "B wrote the field through `update`, that reached A, A then changed it and deleted
    /// the record" and "A changed it and deleted the record while B concurrently wrote it
    /// through `update`" leave byte-identical items on both devices, and the value must
    /// stay away in the first and be kept in the second.
    ///
    /// **A deleted value still returns** (03 §5 limits) when the stale copy
    /// - was written through `update` after the item was created (a rename, a section,
    ///   icon or kind change, a value written without `set_field`, a field added later, a
    ///   restore): the entry of B1 is missing or not at `d`, and B2 fails;
    /// - was last written by `set_field` but the kept side no longer holds that entry (its
    ///   history cap of [`HISTORY_CAP`] dropped it, or it only has a copy without
    ///   `field_id` from a version 1 file);
    /// - belongs to an item on which one of the eight attribute stamps is missing (written
    ///   before per-attribute stamps);
    /// - or when no marker of the kept side survives in the window (ten newer markers, all
    ///   stamped after `k`, or `purge_tombstones_older_than`), or another device recorded
    ///   the same value itself under its own stamp (that entry arrives by the union).
    ///
    /// **A true conflict loser is still lost** (accepted residuals, 03 §5), each only
    /// together with a marker of the kept side in the window:
    /// - two devices wrote the same field at the same stamp (a same-millisecond
    ///   `set_field` from the same base makes identical entries, so "the kept side holds
    ///   it" proves nothing);
    /// - the losing value was written through `update` at or below all eight attribute
    ///   stamps: both devices changed title, favorite, tags and icon at or after that
    ///   write, or the field was created with a stamp below the item's insert stamp, or a
    ///   restore lifted every stamp of the item at once.
    ///
    /// Only markers of the kept side that survive the merged cap count, and the merged
    /// item's attribute stamps are never below either input's, so a second merge of the
    /// same peer decides from the same evidence or more and the merge stays idempotent.
    /// Symmetric in ours/theirs, since kept and dropped are. Equal field stamps (a
    /// same-millisecond tie) leave the window empty: recorded as before, and removed
    /// together with the entry sharing that stamp (03 §5).
    fn loser_is_ancestor(&self, merged_removed: &[Millis]) -> bool {
        let (kept, dropped) = (self.kept, self.dropped);
        let since = dropped.modified_at;
        let deleted_in_window = self
            .kept_side
            .removed_history
            .iter()
            .any(|s| since < *s && *s <= kept.modified_at && merged_removed.contains(s));
        if !deleted_in_window {
            return false;
        }
        let of_field = |e: &&HistoryEntry| e.field_id == Some(dropped.id);
        match self
            .dropped_side
            .history
            .iter()
            .filter(of_field)
            .max_by_key(|e| e.replaced_at)
        {
            // B1.
            Some(e) => {
                e.replaced_at == since
                    && self
                        .kept_side
                        .history
                        .iter()
                        .filter(of_field)
                        .any(|h| history_key_eq(h, e))
            }
            // B2.
            None => [self.kept_side, self.dropped_side].into_iter().all(|item| {
                [
                    item.title_modified_at,
                    item.favorite_modified_at,
                    item.tags_modified_at,
                    item.icon_modified_at,
                ]
                .into_iter()
                .all(|stamp| stamp.is_some_and(|stamp| since <= stamp))
            }),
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
}
