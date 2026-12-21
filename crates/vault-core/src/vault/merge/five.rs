//! The format 5 item merge (`docs/format-5-design.md` §4): what two copies of one item
//! become once either vault is at [`VALUE_ID_VERSION`]. The format 4 merge in the parent
//! module is frozen and stays the rule between two vaults below it.
//!
//! Against 03 §5 as the parent implements it:
//!
//! - **No device id decides anything.** Two tombstones and the item winner (the side whose
//!   unknown keys, `device_id` and field order the result takes) fall to the greater
//!   `modified_at`, then to the greater canonical bytes of the whole payload at format 5;
//!   title, favorite, tags and icon to the greater stamp, then to the greater canonical
//!   bytes of the value. The merged item still shows the winner's `device_id`.
//! - **Of two tombstones the later `deleted_at` stands**, whichever of them is taken
//!   whole (owner decision 2026-12-18, security review W2). A strip or an expiry restamps
//!   a tombstone without moving its `deleted_at`; taken as it is, such a tombstone dropped
//!   a peer's later deletion, and a copy that peer had edited before deleting then counted
//!   as an edit after the delete and brought the item back live. The frozen merge still
//!   does that.
//! - **A field** held by both sides is taken whole from the greater `modified_at`. At one
//!   stamp the greater `rev` wins; two copies of one `rev` are the same value, and the
//!   greater [`format::field_tie_bytes`] (the written field without `prior`) win. The kept
//!   copy's `prior` is the union of both lists plus the dropped copy's `(rev, stamp)` when
//!   its `rev` differs, in the normal form (one pair per `rev` with the greatest stamp,
//!   never its own, the 32 greatest).
//! - **History** is the union by `rev` (of two entries of one `rev` the greater
//!   `replaced_at`), without the entries under a marker, ten per field; id markers are the
//!   union with the greatest `removed_at` per `rev`; the legacy stamps of both sides are
//!   kept as format 4 keeps them. All of it is `lineage::normalize` over the two lists
//!   joined, and once more over the result with the entries this merge records. That is
//!   a function of the union alone as long as one `rev` names entries of one field: the
//!   limit of ten then cuts the same entries in two passes as in one. No write and no
//!   merge puts one `rev` under two field ids (a value's id is made for one field, random
//!   or derived under that field's id, and an entry takes its field's); a hand-made file
//!   can, and there the first pass may cut the later entry so that the earlier one stands.
//! - **A dropped copy that is no ancestor of the kept one is recorded** ([`losers`]),
//!   which replaces the stamp rules B1 to B3 of the parent.
//! - **Id markers are capped** only here, where both sides are known ([`cap_markers`]).
//!
//! - **An attachment id both sides hold** resolves to the item winner's copy, not to
//!   ours' as in 03 §5: a reference is meant to be immutable, but `update` accepts a
//!   changed one, and "ours" then gave each direction its own result, which the restamp
//!   turned into two devices stamping past each other for ever (security review
//!   2026-12-18 W1; the frozen merge still has it).
//! - **An attribute without a stamp of its own** (an item from before 2026-10-31) gets the
//!   stamp it implicitly had, its copy's `modified_at`, whenever the result's
//!   `modified_at` ends above that ([`raise`]; review W3): as in every write
//!   (01 §4), or the untouched title would look freshly edited and beat a real edit.
//!
//! Unchanged: a tombstone against a live item (one side whole, its history, `prior` and
//! markers included), field removal markers, attachment markers, the two caps on them,
//! `created_at`.
//!
//! Both inputs should be format 5 items in the normal form: every item of a vault at 5 is,
//! and one of an older vault is brought into it first (`lineage::forget_ids`, then
//! `lineage::enter_format_5`). The result is in the normal form again.

use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};

use ciborium::Value;
use secrecy::ExposeSecret;
use uuid::Uuid;

use super::{
    FieldIndex, MergeReport, field_content_eq, item_eq, keeps_history, merge_created_at,
    normalize_attachment_tombstones, normalize_attachments, normalize_field_tombstones,
    record_keys_bytes, same_record,
};
use crate::crypto::Keys;
use crate::error::VaultError;
use crate::format::{self, Header, VALUE_ID_VERSION};
use crate::item::{AttachmentRef, Extras, Field, HistoryEntry, Item, Millis, Rev};
use crate::vault::{
    ATTACHMENT_TOMBSTONE_CAP, FIELD_TOMBSTONE_CAP, HISTORY_CAP, LINEAGE_CAP, UnlockedVault, lineage,
};

/// The least number of id markers an item keeps through a merge (design §4 "Deletion";
/// 256 by owner decision 2026-12-18, where the design said 64: two full `clear_history`
/// calls on an item with three secret fields reached 64). The caps on field removal
/// markers and attachment markers are those of format 4.
const MARKER_CAP: usize = 256;

impl UnlockedVault {
    /// [`UnlockedVault::merge_from`] as soon as either vault is at format 5 (design §6
    /// "rules by version"): the items merge by [`merge_items`] and the result is a format
    /// 5 vault. Everything [`UnlockedVault::merge_from`] documents about the header, the
    /// keys and the record-level unknown keys holds as written there; what differs:
    ///
    /// - **Ours below 5** takes the peer's header, as the header rule already says (the
    ///   greater version wins), and enters that version the way
    ///   [`UnlockedVault::upgrade_format`] does (`enter_version`): every item of ours is
    ///   converted, ids derived, nothing restamped, and what the versions in between drop
    ///   is dropped. Adoption by merge and an upgrade are the same step.
    /// - **A peer below 5** keeps its version; each of its items is read as format 5
    ///   holds it (a clone: its ids forgotten, then derived), whether we hold the item or
    ///   not. The header rule keeps ours.
    /// - **The stamp of a merged record** (design §4 "Restamp"): unchanged when it is our
    ///   record; theirs' stamp when it is theirs' record at a strictly greater stamp;
    ///   otherwise, and whenever the two records differ at ONE stamp, `max + 1` on both
    ///   sides, so that both directions write the same bytes. An attribute without a
    ///   stamp of its own is pinned first ([`raise`]).
    /// - A record-level key set follows [`item_winner`], which no device id decides.
    ///
    /// # Errors
    ///
    /// `Malformed("vault_id mismatch")` as before. `Malformed` also when ours is below 5
    /// and the peer's format 5 header carries no stamp: such a header is never adopted
    /// (L-02), and without it our slots, wrapped for our version, would open nothing under
    /// the new one. No writer makes that header.
    ///
    /// [`VaultError::StaleKeyEpoch`] when the two versions differ and the side
    /// at the greater one carries the lesser `key_epoch`, in either direction (owner
    /// decision 2026-12-18, security review W1). The version ranks before the epoch in
    /// the header tuple, and 5 is the first version a device can reach without the key
    /// its fleet rotated to: the upgrade of a device still on the old key would outrank
    /// the rotation and put the rotated device back on the key that was replaced. The
    /// rotated vault upgrades itself first and then wins by the epoch as ever. Stricter
    /// reading: the check asks for no header stamp and comes before every other rule but
    /// the vault id.
    ///
    /// [`VaultError::StaleKeyEpoch`] also when the two versions differ, the two
    /// `key_epoch`s are EQUAL and the two vaults run on different vault keys, in either
    /// direction (owner decision 2026-12-21, security review W2). With equal epochs the
    /// version alone decided, so a rotation made at 5 took the header of a device that
    /// had changed its password with a rotation at 4, later: the new password no longer
    /// opened the file and the old one did. Between two vaults at one version the later
    /// stamp wins, and that is the rule this pair is sent back to: the vault at the lower
    /// version upgrades itself ([`UnlockedVault::upgrade_format`], which stamps its header
    /// past its own last stamp), then the merge goes through by the header tuple.
    ///
    /// What is compared is `local_state_tag` (01 §3) of the two UNLOCKED vaults, not a
    /// header field: `HKDF(vault_key, salt = vault_id, ..)`, derived in memory from the key
    /// each vault was opened with and seals its records under. The vault ids are equal by
    /// the first check, so the tags are equal exactly when the vault keys are; the tag is
    /// public by design, hence a plain `==` as in
    /// [`UnlockedVault::restore_content_from`]. Nothing in the header itself can say it: a
    /// slot is the key under a KEK and a random nonce, so a password change, an upgrade
    /// and a Touch ID enrolment each rewrite the slot set over one unchanged key, and
    /// slot ids, the KDF salt and the stamps move with them. The key is also exactly
    /// what an adoption would replace (`self.keys` below). Equal epochs over different
    /// keys mean two rotations no device has both seen: every rotation draws a fresh
    /// random key and counts one, so two honest vaults that share their rotations hold one
    /// key at one count. (A rotation by a build from before format 4 was not counted: its
    /// vault and an upgraded copy from before it meet here at epoch 0 with two keys and
    /// are refused too, where the version used to bring the replaced key back.) Vaults on
    /// one key merge as before whatever their slot sets: the upgrade of a twin, a
    /// password or slot change without a rotation, a rotation both have seen.
    ///
    /// Nothing is changed in any of these cases.
    pub(super) fn merge_from_5(
        &mut self,
        other: &UnlockedVault,
    ) -> Result<MergeReport, VaultError> {
        if self.header.vault_id != other.header.vault_id {
            return Err(VaultError::Malformed("vault_id mismatch".into()));
        }
        // Both versions as they came in: the header step below can raise ours.
        let (ours_at, peer_at) = (self.header.format_version, other.header.format_version);
        let (ours_epoch, peer_epoch) = (self.header.key_epoch, other.header.key_epoch);
        if ours_at != peer_at {
            let newer_is_behind = ours_at.cmp(&peer_at) == peer_epoch.cmp(&ours_epoch);
            // Not secrets, and one HKDF salt (the vault id): equal tags, equal keys.
            let same_key = *self.keys.local_state_tag == *other.keys.local_state_tag;
            if newer_is_behind || (ours_epoch == peer_epoch && !same_key) {
                return Err(VaultError::StaleKeyEpoch);
            }
        }
        let adopt = peer_header_wins(&self.header, &other.header);
        if ours_at < VALUE_ID_VERSION && !adopt {
            let refusal = "a format 5 peer without a header stamp cannot be merged in";
            return Err(VaultError::Malformed(refusal.into()));
        }
        let mut report = MergeReport::default();
        let peer_keys_bound = peer_at >= format::PLAINTEXT_BINDING_VERSION;
        if adopt {
            // Our own items and unbound keys first, by the rules of every version we
            // cross; then the peer's header whole, with the key its slots wrap.
            if ours_at < peer_at {
                self.enter_version(peer_at);
            }
            self.header.key_epoch = other.header.key_epoch;
            self.header.slots = other.header.slots.clone();
            self.header.kdf = other.header.kdf.clone();
            self.header.kdf_extras = other.header.kdf_extras.clone();
            self.header.slots_modified_at = other.header.slots_modified_at;
            self.header.slots_device_id = other.header.slots_device_id;
            self.header.extras = other.header.extras.clone();
            self.keys = Keys::from_vault_key(other.keys.vault_key.clone(), self.header.vault_id);
            report.header_updated = true;
        }
        let none = Extras::new();
        for (id, theirs) in &other.items {
            let theirs = entering(peer_at, theirs);
            let Some(ours) = self.items.get(id) else {
                self.items.insert(*id, theirs.into_owned());
                // Unbound keys must not become bound by our manifest. (The frozen rule
                // also takes them while ours are unbound too; here ours never are: a
                // vault below 5 has adopted a header that binds them by now.)
                let keys = other.record_extras.get(id);
                if let Some(keys) = keys.filter(|_| peer_keys_bound) {
                    self.record_extras.insert(*id, keys.clone());
                }
                report.added += 1;
                continue;
            };
            let ours_keys = self.record_extras.get(id).unwrap_or(&none);
            // An unbound peer's keys read as ours': they cannot differ, win or restamp.
            let theirs_keys = match peer_keys_bound {
                true => other.record_extras.get(id).unwrap_or(&none),
                false => ours_keys,
            };
            let mut merged = merge_items(ours, &theirs);
            let keys_order = || record_keys_bytes(ours_keys).cmp(&record_keys_bytes(theirs_keys));
            let keys_from_ours = !peer_keys_bound
                || item_winner(ours, &theirs).then_with(keys_order) != Ordering::Less;
            let merged_keys = if keys_from_ours {
                ours_keys
            } else {
                theirs_keys
            };
            let tie = ours.modified_at == theirs.modified_at
                && !same_record(ours, ours_keys, &theirs, theirs_keys);
            // Our record stays as it is, and theirs' record at a strictly greater stamp is
            // adopted as it is. Any other result is a record no file holds under its pair
            // `(id, modified_at)` yet, or one of two that share the pair: one past both
            // (02 guarantee 6).
            let kept = !tie && same_record(ours, ours_keys, &merged, merged_keys);
            let verbatim = theirs.modified_at > ours.modified_at
                && same_record(&theirs, theirs_keys, &merged, merged_keys);
            if !(kept || verbatim) {
                let later = ours.modified_at.max(theirs.modified_at).saturating_add(1);
                raise(&mut merged, later);
            }
            // Decided on the record as it is saved: past the last stamp there is none, and
            // a tie there that our record wins has changed nothing (review W4).
            if same_record(ours, ours_keys, &merged, merged_keys) {
                report.unchanged += 1;
                continue;
            }
            match merged.is_deleted() && !ours.is_deleted() {
                true => report.deleted += 1,
                false => report.updated += 1,
            }
            self.items.insert(*id, merged);
            if !keys_from_ours {
                match other.record_extras.get(id) {
                    Some(keys) => self.record_extras.insert(*id, keys.clone()),
                    None => self.record_extras.remove(id),
                };
            }
        }
        let only_ours = |id: &&Uuid| !other.items.contains_key(id);
        report.unchanged += self.items.keys().filter(only_ours).count();
        Ok(report)
    }

    /// The item with this id as [`UnlockedVault::merge_from`] of `other` would leave it,
    /// computed without merging: the item only one side holds, or the two copies merged by
    /// the rules the two vaults' versions call for (03 §5 between two vaults below format
    /// 5, the format 5 rules otherwise, an older side's item read as format 5 holds it).
    /// `modified_at` is the greater of the two copies'. `merge_from` saves a record that
    /// is neither side's one past that, and the saved record then differs from this item
    /// in a second way: each of title, favorite, tags and icon that has no stamp of its
    /// own is saved with the stamp it implicitly had, this item's `modified_at`, where
    /// this item leaves it unwritten (01 §4; the content means the same). For callers that
    /// must know the merged content beforehand, such as which attachment references
    /// survive (03 §6). `None` when neither vault holds the id.
    pub fn merged_item(&self, other: &UnlockedVault, id: Uuid) -> Option<Item> {
        let (ours_at, peer_at) = (self.header.format_version, other.header.format_version);
        let at_five = ours_at.max(peer_at) >= VALUE_ID_VERSION;
        let read = |version, item| match at_five {
            true => entering(version, item),
            false => Cow::Borrowed(item),
        };
        let ours = self.items.get(&id).map(|item| read(ours_at, item));
        let theirs = other.items.get(&id).map(|item| read(peer_at, item));
        match (ours, theirs) {
            (Some(ours), Some(theirs)) if at_five => Some(merge_items(&ours, &theirs)),
            (Some(ours), Some(theirs)) => Some(super::merge_items(&ours, &theirs)),
            (one, other) => one.or(other).map(Cow::into_owned),
        }
    }
}

/// The header rule of [`UnlockedVault::merge_from`], unchanged: a stamped peer header wins
/// when its `(format_version, key_epoch, slots stamp, slots device id, canonical slot
/// bytes)` is the greater tuple. Written again here because the frozen function holds it
/// inline.
fn peer_header_wins(ours: &Header, peer: &Header) -> bool {
    let rank = |h: &Header| {
        let (stamp, device) = (h.slots_stamp(), h.slots_device_id);
        (
            h.format_version,
            h.key_epoch,
            stamp,
            device,
            h.slots_canonical_bytes(),
        )
    };
    peer.slots_modified_at.is_some() && rank(peer) > rank(ours)
}

/// An item of a vault at `version` as a format 5 merge reads it: as it is from format 5
/// on; from an older vault a copy converted as the upgrade converts it (design §6: "a
/// reader derives the same ids when a format 4 peer file is merged into a format 5
/// vault"). Ids such an item carries in memory are not its vault's state and go first.
pub(crate) fn entering(version: u16, item: &Item) -> Cow<'_, Item> {
    if version >= VALUE_ID_VERSION {
        return Cow::Borrowed(item);
    }
    let mut item = item.clone();
    lineage::forget_ids(&mut item);
    lineage::enter_format_5(&mut item);
    Cow::Owned(item)
}

/// Merge two copies of one item by the format 5 rules. Pure. As with the parent's
/// `merge_items`, the result carries `modified_at = max` of the two and the earliest
/// `created_at`; whether it is saved under a later stamp is the vault's rule.
///
/// A field or history entry without its id is given the one the conversion to format 5
/// gives it before anything is compared (review N3): two copies that both lack a `rev`
/// would otherwise read as one value and the dropped one would be recorded nowhere. The
/// caller converts the items of an older vault itself; this is what holds if it did not.
pub(crate) fn merge_items(ours: &Item, theirs: &Item) -> Item {
    debug_assert_eq!(ours.id, theirs.id);
    if !(lineage::has_ids(ours) && lineage::has_ids(theirs)) {
        let (mut ours, mut theirs) = (ours.clone(), theirs.clone());
        lineage::enter_format_5(&mut ours);
        lineage::enter_format_5(&mut theirs);
        return merge_items(&ours, &theirs);
    }
    let mut result = match (ours.deleted_at, theirs.deleted_at) {
        (None, None) => merge_live(ours, theirs),
        // A tombstone is involved: one whole item is taken.
        _ if item_winner(ours, theirs) == Ordering::Less => theirs.clone(),
        _ => ours.clone(),
    };
    // Of two tombstones the later deletion stands, whichever is taken (module docs). A
    // result that is neither side's record is restamped by the vault like any other.
    if let (Some(ours_at), Some(theirs_at)) = (ours.deleted_at, theirs.deleted_at) {
        result.deleted_at = Some(ours_at.max(theirs_at));
    }
    raise(&mut result, ours.modified_at.max(theirs.modified_at));
    result.created_at = merge_created_at(ours.created_at, theirs.created_at);
    result
}

/// Move the item's `modified_at` up to `to`. An attribute that has no stamp of its own
/// counts as written at the item's `modified_at` (01 §4), so before that moves each such
/// attribute is pinned at the stamp the item had, exactly as a write does. An item that is
/// already at `to` is not touched: it stays the record it was.
pub(crate) fn raise(item: &mut Item, to: Millis) {
    if item.modified_at >= to {
        return;
    }
    let had = item.modified_at;
    for stamp in [
        &mut item.title_modified_at,
        &mut item.favorite_modified_at,
        &mut item.tags_modified_at,
        &mut item.icon_modified_at,
    ] {
        stamp.get_or_insert(had);
    }
    item.modified_at = to;
}

/// `Greater` when ours is the item winner, `Less` when theirs is. With exactly one
/// tombstone the rule of 03 §5 is unchanged: the tombstone iff `deleted_at >=
/// other.modified_at`. Otherwise [`item_order`].
pub(crate) fn item_winner(ours: &Item, theirs: &Item) -> Ordering {
    let ours_if = |wins: bool| match wins {
        true => Ordering::Greater,
        false => Ordering::Less,
    };
    match (ours.deleted_at, theirs.deleted_at) {
        (Some(deleted), None) => ours_if(deleted >= theirs.modified_at),
        (None, Some(deleted)) => ours_if(deleted < ours.modified_at),
        _ => item_order(ours, theirs),
    }
}

/// Two live items or two tombstones: the greater `modified_at`, then the greater canonical
/// bytes of the payload as format 5 writes it (ids, `prior`, history and markers included).
/// `Equal` only for the same payload at the same stamp, where either side is the same
/// choice. Symmetric, so both devices of a merge name the same winner.
fn item_order(ours: &Item, theirs: &Item) -> Ordering {
    ours.modified_at.cmp(&theirs.modified_at).then_with(|| {
        // Equal member for member is equal in bytes: the usual case, without the encoder.
        if item_eq(ours, theirs) && ours.created_at == theirs.created_at {
            return Ordering::Equal;
        }
        let bytes = |item| format::encode_item_plain_for(VALUE_ID_VERSION, item);
        bytes(ours).as_slice().cmp(bytes(theirs).as_slice())
    })
}

/// Which copy of a field both sides hold is kept: `Greater` for `a`. The greater
/// `modified_at`; at one stamp the greater `rev`; for one `rev` (the same value: a name, a
/// kind, a section or an icon edited on both sides) the greater bytes of the field without
/// `prior`. `Equal` only for two copies that differ in nothing but `prior`.
fn field_order(a: &Field, b: &Field) -> Ordering {
    a.modified_at
        .cmp(&b.modified_at)
        .then_with(|| a.rev.cmp(&b.rev))
        .then_with(|| {
            if field_content_eq(a, b) {
                return Ordering::Equal;
            }
            let (a, b) = (format::field_tie_bytes(a), format::field_tie_bytes(b));
            a.as_slice().cmp(b.as_slice())
        })
}

/// The kept copy with the lineage of both: its own `prior`, the dropped copy's, and the
/// dropped copy's `(rev, stamp)` when that is another value. `lineage::normalize` then
/// leaves one pair per `rev` with the greatest stamp, takes out the field's own `rev` and
/// cuts to the 32 greatest.
fn joined(kept: &Field, dropped: &Field) -> Field {
    let mut field = kept.clone();
    field.prior.extend(dropped.prior.iter().cloned());
    if let Some(rev) = dropped
        .rev
        .as_ref()
        .filter(|rev| kept.rev.as_ref() != Some(rev))
    {
        field.prior.push((rev.clone(), dropped.modified_at));
    }
    field
}

/// The history entries this merge records (design §4 "Ancestor or loser", §6), read off
/// `item`, the merged item in its normal form before any of them is in it. `conflicts` are
/// the fields both sides hold, as `(kept, dropped)` INPUT copies: the kept copy's `prior`
/// is the one it came with, not the union. A dropped copy is recorded as `{its rev, its
/// value, the field's id}` when all of these hold:
///
/// - its kind keeps history (password or PIN; the dropped copy's kind decides);
/// - it is another value: another `rev` and another text (two devices that set the same
///   new value have nothing to keep);
/// - it is no ancestor: its `rev` is not in the kept copy's `prior`;
/// - the field is in the merged item (a field a removal marker took records nothing, 03 §5).
///
/// `replaced_at` is the kept copy's stamp, when the value was superseded, with two
/// exceptions that take the dropped copy's own stamp:
///
/// - the kept copy's `prior` is full and the dropped copy is older than every pair in it:
///   it is beyond the window, and at its own stamp a file older than the window cannot
///   push out recent entries;
/// - the dropped `rev` is a derived one (the copy was written before format 5, where
///   `prior` starts empty, so no such file is ever beyond a window). That copy is not
///   recorded at all when the field's history already holds its value, in an entry of the
///   field or one without `field_id`, as `item` holds it: after the markers and the limit.
///
/// The "unless its `rev` is under a marker" of §4 needs no test here: an entry under a
/// marker never stays in the normal form. Nor does a second entry of one `rev`: the one
/// with the greater `replaced_at` stays. Nothing here depends on the order of `conflicts`.
fn losers(item: &Item, conflicts: &[(&Field, &Field)]) -> Vec<HistoryEntry> {
    let concurrent = |(kept, dropped): &&(&Field, &Field)| {
        let ancestor = |(rev, _): &(Rev, Millis)| Some(rev) == dropped.rev.as_ref();
        keeps_history(dropped.kind)
            && dropped.rev != kept.rev
            && dropped.value.expose_secret() != kept.value.expose_secret()
            && !kept.prior.iter().any(ancestor)
    };
    let mut conflicts = conflicts.iter().filter(concurrent).peekable();
    if conflicts.peek().is_none() {
        return Vec::new();
    }
    // Built once, and only when a field lost: an item may hold thousands of fields.
    let live: HashSet<Uuid> = item.fields.iter().map(|f| f.id).collect();
    let mut held: HashSet<(Option<Uuid>, &str)> = HashSet::new();
    for entry in &item.history {
        held.insert((entry.field_id, entry.value.expose_secret()));
    }
    let record = |(kept, dropped): &(&Field, &Field)| {
        let rev = dropped.rev.clone().filter(|_| live.contains(&dropped.id))?;
        let value = dropped.value.expose_secret().as_str();
        let holds = |field_id| held.contains(&(field_id, value));
        if rev.is_derived() && (holds(Some(dropped.id)) || holds(None)) {
            return None;
        }
        let older = |(_, at): &(Rev, Millis)| dropped.modified_at < *at;
        let beyond = kept.prior.len() >= LINEAGE_CAP && kept.prior.iter().all(older);
        let replaced_at = match rev.is_derived() || beyond {
            true => dropped.modified_at,
            false => kept.modified_at,
        };
        let mut entry = HistoryEntry::new(dropped.value.clone(), replaced_at, Some(dropped.id));
        entry.rev = Some(rev);
        Some(entry)
    };
    conflicts.filter_map(record).collect()
}

/// The cap on `removed_history_ids` (design §4 "Deletion"): max(256, 10 x (password and PIN
/// fields of the merged item + 1)), brought about by dropping, oldest first, only markers
/// whose `rev` neither INPUT holds as a history entry or as a field's current value, or,
/// for a field-form id, as the value of a DERIVED entry of that field (the rule of
/// 2026-12-19 in `lineage::normalize_history`: such an entry is what the marker removes,
/// and the input that holds it holds no marker for it, or it would not hold it). A
/// marker that still has something to remove on either side stays, however many there are;
/// a later merge, when neither side holds the entry any more, drops it. No reader and no
/// write applies this cap (one item cannot know what a peer holds), so an item can come in
/// over it, and then merging it even with an equal copy takes its oldest markers.
fn cap_markers(item: &mut Item, ours: &Item, theirs: &Item) {
    let secret = |f: &&Field| keeps_history(f.kind);
    let cap = MARKER_CAP.max(HISTORY_CAP * (item.fields.iter().filter(secret).count() + 1));
    if item.removed_history_ids.len() <= cap {
        return;
    }
    let mut held: HashSet<&Rev> = HashSet::new();
    for side in [ours, theirs] {
        held.extend(side.fields.iter().filter_map(|f| f.rev.as_ref()));
        held.extend(side.history.iter().filter_map(|h| h.rev.as_ref()));
    }
    // RULE 2026-12-19, second half (see `lineage::normalize_history`).
    let mut named: HashSet<Rev> = HashSet::new();
    for h in [ours, theirs].into_iter().flat_map(|side| &side.history) {
        if let (Some(f), true) = (h.field_id, h.rev.as_ref().is_some_and(Rev::is_derived)) {
            named.insert(Rev::for_value(f, h.value.expose_secret()));
        }
    }
    cap_oldest(&mut item.removed_history_ids, cap, |m| {
        !held.contains(&m.rev) && !named.contains(&m.rev)
    });
}

/// Bring a newest-first marker list down to `cap` by dropping, oldest first (from the
/// end), only markers `droppable` allows; fewer are dropped when not enough may go. What
/// the parent's `cap_tombstones` does, in one pass whatever the numbers (review N2).
fn cap_oldest<T>(markers: &mut Vec<T>, cap: usize, droppable: impl Fn(&T) -> bool) {
    let mut excess = markers.len().saturating_sub(cap);
    if excess == 0 {
        return;
    }
    let mut keep = vec![true; markers.len()];
    for (at, marker) in markers.iter().enumerate().rev() {
        if excess > 0 && droppable(marker) {
            (keep[at], excess) = (false, excess - 1);
        }
    }
    let mut keep = keep.into_iter();
    markers.retain(|_| keep.next().unwrap_or(true));
}

/// One of title, favorite, tags and icon: the side it is taken from and the stamp the
/// merged item records for it. The greater effective stamp (the stored one, or the item's
/// `modified_at` when it has none), then the greater canonical bytes of the value. The
/// recorded stamp is the rule of 03 §5, unchanged: the kept side's stored stamp; its
/// effective one when only the other side stores one; none when neither does. (A kept
/// side without a stamp is never the one with the lesser `modified_at` unless the other
/// side stores a stamp, so the merged `modified_at`, the greater of the two, moves no
/// unstamped attribute here; a later raise of it goes through [`raise`].)
fn pick<'a>(
    ours: &'a Item,
    theirs: &'a Item,
    effective: fn(&Item) -> Millis,
    stored: fn(&Item) -> Option<Millis>,
    value: fn(&Item) -> Value,
) -> (&'a Item, Option<Millis>) {
    let bytes = |item| format::canonical_bytes(value(item));
    let ours_kept = match effective(ours).cmp(&effective(theirs)) {
        Ordering::Equal => bytes(ours) >= bytes(theirs),
        order => order == Ordering::Greater,
    };
    let (kept, dropped) = match ours_kept {
        true => (ours, theirs),
        false => (theirs, ours),
    };
    let stamp = stored(kept).or_else(|| stored(dropped).map(|_| effective(kept)));
    (kept, stamp)
}

/// Both sides live. See the module docs.
fn merge_live(ours: &Item, theirs: &Item) -> Item {
    let ours_wins = item_order(ours, theirs) != Ordering::Less;
    let (winner, loser) = match ours_wins {
        true => (ours, theirs),
        false => (theirs, ours),
    };
    let ours_fields = FieldIndex::new(&ours.fields);
    let theirs_fields = FieldIndex::new(&theirs.fields);
    let (winner_fields, loser_fields) = match ours_wins {
        true => (&ours_fields, &theirs_fields),
        false => (&theirs_fields, &ours_fields),
    };

    // Field order is the winner's, then the loser's own fields in the loser's order.
    let mut fields = Vec::with_capacity(winner.fields.len() + loser.fields.len());
    let mut conflicts: Vec<(&Field, &Field)> = Vec::new();
    for w in &winner.fields {
        let Some(l) = loser_fields.get(w.id) else {
            fields.push(w.clone());
            continue;
        };
        let (kept, dropped) = match field_order(w, l) {
            Ordering::Less => (l, w),
            _ => (w, l),
        };
        fields.push(joined(kept, dropped));
        conflicts.push((kept, dropped));
    }
    let only_loser = |l: &&Field| !winner_fields.contains(l.id);
    fields.extend(loser.fields.iter().filter(only_loser).cloned());

    // Field removal markers, as in 03 §5: a marker at or past the field's stamp removes it,
    // a field edited after its marker survives and takes the marker with it; the cap falls
    // only on markers whose field neither input holds.
    let mut removed_fields = [&ours.removed_fields[..], &theirs.removed_fields[..]].concat();
    normalize_field_tombstones(&mut removed_fields);
    let removed_at: HashMap<Uuid, Millis> = removed_fields
        .iter()
        .map(|t| (t.id, t.removed_at))
        .collect();
    fields.retain(|f| removed_at.get(&f.id).is_none_or(|at| *at < f.modified_at));
    let surviving: HashSet<Uuid> = fields.iter().map(|f| f.id).collect();
    removed_fields.retain(|t| !surviving.contains(&t.id));
    cap_oldest(&mut removed_fields, FIELD_TOMBSTONE_CAP, |t| {
        !ours_fields.contains(t.id) && !theirs_fields.contains(t.id)
    });

    // Attachment references and their markers, as in 03 §5 but for the copy of an id both
    // sides hold: the item winner's (see the module docs). Every lookup is by index: with
    // scans, 80 000 references against 80 000 markers took 13 s (review N2).
    let mut removed_attachments = [
        &ours.removed_attachments[..],
        &theirs.removed_attachments[..],
    ]
    .concat();
    normalize_attachment_tombstones(&mut removed_attachments);
    let marked: HashMap<Uuid, Millis> = removed_attachments
        .iter()
        .map(|t| (t.id, t.removed_at))
        .collect();
    let removed = |a: &&AttachmentRef| marked.get(&a.id).is_some_and(|at| *at >= a.added_at);
    let mut held: HashSet<Uuid> = winner.attachments.iter().map(|a| a.id).collect();
    let kept = winner.attachments.iter().filter(|a| !removed(a));
    let only_loser = |a: &&AttachmentRef| !held.contains(&a.id) && !removed(a);
    let added = loser.attachments.iter().filter(only_loser);
    let mut attachments: Vec<AttachmentRef> = kept.chain(added).cloned().collect();
    normalize_attachments(&mut attachments);
    held.extend(loser.attachments.iter().map(|a| a.id));
    cap_oldest(&mut removed_attachments, ATTACHMENT_TOMBSTONE_CAP, |t| {
        !held.contains(&t.id)
    });

    let (title_of, title_modified_at) = pick(
        ours,
        theirs,
        Item::title_stamp,
        |i| i.title_modified_at,
        |i| Value::Text(i.title.clone()),
    );
    let (favorite_of, favorite_modified_at) = pick(
        ours,
        theirs,
        Item::favorite_stamp,
        |i| i.favorite_modified_at,
        |i| Value::Bool(i.favorite),
    );
    let (tags_of, tags_modified_at) = pick(
        ours,
        theirs,
        Item::tags_stamp,
        |i| i.tags_modified_at,
        |i| Value::Array(i.tags.iter().cloned().map(Value::Text).collect()),
    );
    let (icon_of, icon_modified_at) = pick(
        ours,
        theirs,
        Item::icon_stamp,
        |i| i.icon_modified_at,
        |i| i.icon.as_ref().map_or(Value::Null, format::icon_to_value),
    );

    let mut item = Item {
        id: ours.id,
        title: title_of.title.clone(),
        deleted_at: None,
        device_id: winner.device_id,
        favorite: favorite_of.favorite,
        tags: tags_of.tags.clone(),
        icon: icon_of.icon.clone(),
        created_at: merge_created_at(ours.created_at, theirs.created_at),
        title_modified_at,
        favorite_modified_at,
        tags_modified_at,
        icon_modified_at,
        fields,
        history: [&ours.history[..], &theirs.history[..]].concat(),
        attachments,
        removed_attachments,
        removed_history: [&ours.removed_history[..], &theirs.removed_history[..]].concat(),
        removed_history_ids: [
            &ours.removed_history_ids[..],
            &theirs.removed_history_ids[..],
        ]
        .concat(),
        removed_fields,
        modified_at: ours.modified_at.max(theirs.modified_at),
        extras: winner.extras.clone(),
    };
    // One pair per rev in every lineage, one marker and one entry per rev, no entry under
    // a marker, ten per field: the stamp above is final, so every clamp holds.
    lineage::normalize(&mut item);
    // What this merge records is decided on that union, then takes its place in it.
    let recorded = losers(&item, &conflicts);
    if !recorded.is_empty() {
        item.history.extend(recorded);
        lineage::normalize(&mut item);
    }
    cap_markers(&mut item, ours, theirs);
    item
}
