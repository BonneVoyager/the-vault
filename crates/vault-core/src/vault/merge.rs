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
//! | both tombstones | — | the side with greater `modified_at`; tie -> greater canonical item bytes; the later `deleted_at` of the two stands. A stripped tombstone (02 "Recently Deleted", `delete_permanently` / `expire_deleted`) is restamped when stripped, so it beats the content tombstone it came from and the strip propagates; a recovery (live, restamped) beats the older tombstone by the row above |
//! | both live | — | field-level merge, see `five` |
//!
//! The item rules are those of format 5 (`five`, `docs/format-5-design.md` §4). The merge
//! of formats 1 to 4, which this module also held until 2026-12-23, went with the formats:
//! no file below format 5 is read, so no vault in memory is below it.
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
//! which closes the "field deletion resurrection" limit of 03 §5. See `five`.
//!
//! The merge is idempotent (folding the same `theirs` twice changes nothing the second time)
//! and commutative in content. Field *order* follows the item winner, so it is
//! commutative in field order too: an exact `modified_at` tie is broken by the
//! canonical CBOR bytes of the two item payloads, so both sides pick the same winner.
//!
//! Every "tie" in this module ends in a symmetric comparison (canonical bytes), never in
//! "ours". The header's slot `device_id` is compared as
//! raw bytes (`Uuid`'s `Ord`), which is what the spec means by "greater `device_id` bytes".
//!
//! **Record-level unknown keys** (the plaintext extras of an `ItemRecord`, 01 §4 and §9) are
//! unstamped item-level data: they travel whole with the item winner (`five::item_winner`) and
//! are part of the record comparison that decides a restamp (`same_record`). See "Extras" on
//! [`UnlockedVault::merge_from`].
//!
//! **Header merge** (03 §5): the slot set and KDF parameters are last-writer-wins as a unit,
//! keyed by `header.slots_modified_at`; see [`UnlockedVault::merge_from`].

use std::collections::HashMap;

use ciborium::Value;
use uuid::Uuid;

use secrecy::ExposeSecret;

use super::{HISTORY_CAP, UnlockedVault};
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

/// Whether a field of this kind keeps its previous values in the item's `history`:
/// [`UnlockedVault::set_field`] pushes the replaced value and the merge (`five::losers`) records a true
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
    /// the slot set)`: if theirs is greater (the two versions are always equal, every vault
    /// in memory being at [`format::FORMAT_VERSION`]; a missing stamp reads as 0, a missing
    /// device id sorts below any present one, greater device-id bytes win, and the
    /// canonical slot bytes break an otherwise-exact tie so two divergent headers from a
    /// cloned device id in the same millisecond still converge — D-9, 2026-11-06), our
    /// whole slot set (key slots *and* opaque slots, in their order), KDF parameters (with
    /// the unknown keys of the `kdf` map), `key_epoch`, stamp and device id are replaced by
    /// theirs and `report.header_updated` is set; otherwise ours stay. Equal tuple (the
    /// same change seen twice, or two never-stamped headers) keeps ours, which is what makes the merge
    /// idempotent. The persisted id is used rather than the in-memory `device_id`:
    /// vault-sync opens the on-disk copy with the local device id, so the two
    /// `UnlockedVault`s always carry the same one. A password change, re-calibration, slot
    /// add/remove or key rotation on one device therefore survives the other device's next
    /// save instead of being reverted by it. Top-level header extras (unknown keys) are
    /// adopted with the winning header (2026-11-27, I-04: from format version 3 on the
    /// whole header is one authenticated unit); `vault_id` and `created_at` are never
    /// touched. The next `serialize` seals every item and the manifest under the adopted
    /// key and binds the adopted header's digest (01 §4), so the manifest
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
    /// **Key epoch** (03 §5). Every rotation adds 1 to the header's `key_epoch`
    /// ([`UnlockedVault::rotate_vault_key`]), which ranks before the stamp in the tuple, so
    /// the header with the greater count wins whatever the stamps say.
    /// A device still on the old key that changed its slot set afterwards (a Touch ID
    /// enrolment, a password change) has that change dropped here, takes the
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
    /// headers that both sit at epoch 0, which includes every vault whose rotations were
    /// made by a build from before format version 4 (a rotation was not counted there, and
    /// the upgrade since kept the 0), are under the stamp
    /// rule: if our stamp is the greater one (a later local slot change), the
    /// rotation is undone by the merge and the other device will in turn see
    /// `KeyRotatedOnDisk`. That is the LWW rule applied to keys.
    ///
    /// **A record that replaces ours gets a stamp no earlier record shares** (security
    /// review 2026-11-26 M-01). For an id on both sides the merged result is compared with
    /// *both* input records ([`same_record`]: content, stamps, `device_id`, `created_at`
    /// and the record-level unknown keys):
    ///
    /// - equal to ours, unless the two inputs differ at one `modified_at`: nothing changes
    ///   (`unchanged`);
    /// - equal to theirs, and `theirs.modified_at > ours.modified_at`: theirs' record is
    ///   adopted verbatim, its `modified_at` included;
    /// - otherwise (a record neither side wrote, or two different records at one stamp,
    ///   whichever of them the result equals): stamped
    ///   `max(ours.modified_at, theirs.modified_at) + 1`, on both sides
    ///   (`docs/format-5-design.md` §4 "Restamp"), after an attribute without a stamp of
    ///   its own is pinned (`five::raise`).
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
    /// The manifest entry also carries a hash of the record's
    /// stored bytes (01 §4, security review 2026-11-28 M-06). That closes what no stamp
    /// rule can: two devices that each merge a *different* version of the other's file both
    /// stamp `max + 1` over different content. The rule above is unchanged by it and still
    /// needed: convergence rests on the restamp.
    ///
    /// Both sides of a merge compute the same stamp, so a conflict
    /// converges in one exchange. The bump behaves exactly like a local edit stamped
    /// `prev + 1` by the merging device: it can win or lose an exact-millisecond tie with a
    /// genuine remote edit under the normal tie-break (the greater payload bytes), and both
    /// sides converge on the same outcome either way.
    ///
    /// **Extras** (bug hunt 2026-11-27 N10). Unknown keys carry no stamp, so they follow
    /// the item winner as a whole (03 §5 "unknown extras and anything without a stamp"),
    /// never key by key: inside the item, the loser's `ItemPlain` extras are dropped and
    /// only the winner's survive; the record-level plaintext keys (`record_extras`, the ones
    /// the manifest entry's `extras_digest` binds) come from the
    /// same side, see `five::item_winner`. That side is the tombstone-or-live winner when one
    /// input is a tombstone, otherwise the greater `(modified_at, item payload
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
    /// Both sides' keys are always merge input: the manifest of every file this build
    /// opens vouches for them (01 §4), and no vault in memory came from another.
    ///
    /// A future writer that removes or changes a record-level key must restamp the item:
    /// on an exact tie any key beats none and greater bytes beat smaller, so an unstamped
    /// removal would be undone by the next peer that still holds the key.
    ///
    /// **Attachments** (v1.1) of two live items are merged by union on `id`, sorted by
    /// `(added_at, id)`, after applying the union of both sides' removal markers: a
    /// reference whose id has a marker with `removed_at >= added_at` is dropped. A removal
    /// on one side therefore wins over the other side's untouched copy; see `five`.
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
    /// `Result` is the only way to report that.) Nothing is changed then.
    pub fn merge_from(&mut self, other: &UnlockedVault) -> Result<MergeReport, VaultError> {
        self.merge_from_5(other)
    }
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

/// Canonical CBOR bytes of a record's unknown plaintext keys as a map: the bytes
/// [`format::extras_digest`] hashes, so "equal" here is "same digest" under version 3 and
/// entry order never matters. Plaintext on disk, hence no zeroizing.
fn record_keys_bytes(keys: &Extras) -> Vec<u8> {
    format::canonical_bytes(Value::Map(keys.clone()))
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

/// Sort field removal markers newest first (ties by id) and keep one marker per id (the
/// greatest `removed_at`). Shared with `remove_field`, `insert` and `update`. Deliberately
/// does **not** truncate: a marker dropped by count while a peer still holds the field
/// would let that field come back (bug hunt 2026-10-31 L1); the cap is applied
/// inside the merge (`five::merge_live`), where both sides are known.
pub(crate) fn normalize_field_tombstones(tombstones: &mut Vec<FieldTombstone>) {
    tombstones.sort_by(|a, b| {
        b.removed_at
            .cmp(&a.removed_at)
            .then_with(|| a.id.cmp(&b.id))
    });
    let mut seen = std::collections::BTreeSet::new();
    tombstones.retain(|t| seen.insert(t.id));
}

/// Sort attachment removal markers newest first (ties by id) and keep one marker per id (the
/// greatest `removed_at`). Shared with `remove_attachment_ref`, `insert` and `update`.
/// Deliberately does **not** truncate (same reasoning as [`normalize_field_tombstones`]): a
/// marker dropped by count while a peer still holds the reference would let that reference,
/// and a blob vault-sync may already have pruned, come back; the cap is applied
/// inside the merge (`five::merge_live`), where both sides are known.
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
