//! Restore from a backup as a change made now (owner decision 2026-12-02, "restore wins
//! everywhere, by re-stamping"; 03 §4 "Restore").
//!
//! A backup written back with its old stamps loses the next merge to every device that
//! still holds the newer stamps, so the restore is undone. [`UnlockedVault::restore_content_from`]
//! instead rewrites the *current* vault's items to the backup's content, each item under a
//! fresh stamp that is strictly greater than every stamp either vault holds for it. The
//! unchanged merge rules of 03 §5, on this build and on older ones, then pick the restored
//! content over any state stamped before the restore. No format change: the result is
//! ordinary items, field removal markers, attachment removal markers, history entries and
//! tombstones.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use secrecy::ExposeSecret;
use uuid::Uuid;

use super::{UnlockedVault, check_attachment_refs, check_field_ids, lineage, merge, restamp};
use crate::error::{RestoreRefusal, VaultError};
use crate::format;
use crate::item::{
    AttachmentRef, AttachmentTombstone, Extras, FieldTombstone, HistoryEntry, Item, Millis,
};

/// What the caller asserts about the backup passed to
/// [`UnlockedVault::restore_content_from`]. The core can only check the vault id (plaintext
/// in every file) and whether the two vaults hold the same vault key; where the file came
/// from is the caller's knowledge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreSource {
    /// The backup must be sealed under the vault key this vault holds now; one under any
    /// other key is refused. Only a holder of the current key can have written it.
    SameKey,
    /// The backup may be sealed under another key: the caller asserts it is this vault's
    /// own earlier backup from before a key replacement, and that the user asked for this
    /// restore. A holder of that earlier key (an old password and an old file are enough)
    /// can write such a file with any content, so nothing but the user's choice of this
    /// file vouches for it. A backup under the current key is treated exactly as with
    /// [`RestoreSource::SameKey`].
    OtherKey,
}

/// What [`UnlockedVault::restore_content_from`] did: counts and one stamp, nothing else.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RestoreReport {
    /// Items live in the backup and live now whose content differed (title, favorite, tags,
    /// icon, unknown keys, fields or attachment references) and was replaced.
    pub restored: usize,
    /// Items live in the backup that were deleted (in the trash or purged) or absent now
    /// and are live again.
    pub revived: usize,
    /// Items live now that are not live in the backup (absent, in its trash, or purged
    /// there) and are in Recently Deleted after the call.
    pub trashed: usize,
    /// Items live on both sides with equal content. They are restamped like the others.
    pub unchanged: usize,
    /// The greatest stamp the call wrote or carried over from the backup (a purged shell
    /// only the backup holds is copied with its own stamps), and `now` if there was none.
    /// Greater than `now` when some item already carried a stamp at or past `now` (a clock
    /// that ran ahead, here or on a peer): that item, and only that item, sits ahead of
    /// the clock.
    pub stamp: Millis,
}

impl UnlockedVault {
    /// Replace the content of this vault's items by the content of `backup` (the same
    /// vault, unlocked from an older file), stamped as a change made now. Only items are
    /// touched: the header (format version, slots, KDF parameters, `key_epoch`, slot
    /// stamps), the vault key and this vault's manifest-record keys stay exactly as they
    /// are; the next [`UnlockedVault::serialize`] seals the restored items under the
    /// current key like any other save. `backup` is only read; nothing of its header or
    /// vault key is copied, so a backup from before a password change or a key replacement
    /// rolls neither back.
    ///
    /// **Trust and caller requirements.** The backup's content replaces the vault's, so it
    /// must be a file this vault's owner wrote. The core checks two things: the `vault_id`,
    /// and, by comparing [`UnlockedVault::local_state_tag`] of both vaults (a one-way
    /// function of the vault key under the shared `vault_id`, public by design, so the
    /// comparison needs no secret-dependent care), whether both hold the same vault key.
    /// With [`RestoreSource::SameKey`] a backup under another key is refused
    /// ([`RestoreRefusal::OtherKey`]). With
    /// [`RestoreSource::OtherKey`] it is accepted on the caller's word, and no attachment
    /// reference from under the earlier key is brought back (see "Attachments"). The
    /// caller must make sure that:
    ///
    /// - `backup` comes fresh from `unlock` and was not merged into, upgraded or edited
    ///   since (the caller contract of [`UnlockedVault::merge_from`]: the version its
    ///   records were authenticated under is the version read here);
    /// - the file is a regular file, not a symlink, directly in this vault's own local
    ///   backups folder (03 §4);
    /// - for [`RestoreSource::OtherKey`], the user asked for this restore of this file.
    ///
    /// A caller that needs to know beforehand which case it has compares the two
    /// `local_state_tag`s itself.
    ///
    /// **The restore stamp** is per item: `t = max(now, 1 + the greatest stamp of that item
    /// id in either vault)`, where "stamp" is every value the merge orders against another:
    /// item `modified_at` and `deleted_at`, the four attribute stamps, field `modified_at`,
    /// `removed_fields` and `removed_attachments` markers and attachment `added_at`.
    /// `created_at` (never compared; an importer may set any value) and the header's slot
    /// stamp (compared only with other headers) are not. Nor are history `replaced_at` and
    /// `removed_history` (security review 2026-12-11 L-63; they counted until then): the
    /// merge matches those by equality only, a history union and a removal by stamp, so
    /// nothing the restore writes has to be greater than them, and counting them let one
    /// history entry at `u64::MAX` (an import by a build from before 2026-12-06 could
    /// carry one) refuse every restore of a backup holding the item, for good, since
    /// deleting the entry leaves a marker with the same stamp. The merge never compares
    /// stamps of different items, so an item whose stamps run ahead of the clock (a skewed
    /// device, a hostile peer file) lifts only itself: every other item is stamped `now`.
    /// Every item, attribute, field and marker stamp written for an item is its `t`, so
    /// every comparison against a state stamped before `t` is decided by a strict `>`,
    /// never by a device-id or byte tie-break, whatever `now` says. The history entries a
    /// restore adds take the first free stamps from `t` (below).
    /// [`RestoreReport::stamp`] is the greatest stamp written.
    ///
    /// At the end of the range (`u64::MAX`, which an ordinary merge can bring in from a
    /// peer file): only an item the backup holds live or in its trash needs a stamp that
    /// wins strictly, because its content is replaced. If such an item already carries
    /// `u64::MAX` in one of the stamps above the whole restore is refused and nothing
    /// changes (a restore that silently skipped one item would not be the backup); one
    /// below, it is restored at `u64::MAX`, where history stamps stop, so several values
    /// replaced on that one item share it, as merge conflict losers may. An item the
    /// backup does not hold never refuses a restore: a live one is deleted at `u64::MAX`,
    /// as [`UnlockedVault::delete`] would (a tombstone there still beats every live copy
    /// by `deleted_at >= modified_at`), and one that is already deleted is left as it is.
    ///
    /// **Per item id of either vault** (`t` is that item's stamp):
    ///
    /// - *Live or in the trash in the backup* ([`Item::is_trashed`]): the item becomes the
    ///   backup's: title, favorite, tags, icon, unknown `ItemPlain` keys, fields with their
    ///   ids, order, names, kinds, values, sections and icons. `modified_at`, all four
    ///   attribute stamps and every field stamp are `t`; a trashed one keeps its state with
    ///   `deleted_at = modified_at = t`. `created_at` is the minimum of both sides, as in
    ///   every merge.
    ///   - Fields: every field id the current item or either side's `removed_fields` knows
    ///     and the backup's item does not hold gets a marker stamped `t`, so a field added
    ///     after the backup is removed on every device and one removed before stays
    ///     removed; a field the backup holds has no marker and, at `t`, outlives any older
    ///     one. Markers are never dropped here; past 64 on one item the merge caps them as
    ///     it always does (03 §5), which loses no content of the restored item.
    ///   - History: the union of both sides' entries minus the union of both sides'
    ///     `removed_history`, as the merge builds it; and for every field whose current
    ///     value is replaced by a different one while the current field keeps history
    ///     (`password`, `pin`), the replaced value is added as [`UnlockedVault::set_field`]
    ///     adds it, stamped `t` for the first such field of the item, `t + 1` for the
    ///     next (one stamp per entry, the `set_field` rule). As in `set_field`, a stamp
    ///     that an entry of the union already uses or that is in `removed_history` is
    ///     skipped: history stamps are not part of `t`, so an older entry or a marker can
    ///     sit at or past it, and an entry under a removed stamp would be dropped by the
    ///     next merge.
    ///   - Attachments: the backup's references. A reference whose id any item of the
    ///     current vault still holds is taken from the current vault. One only the backup
    ///     holds is kept as it is (key, nonces, `added_at`) **when both vaults hold the
    ///     same vault key**. When the keys differ it is dropped and marked removed at `t`:
    ///     its id, key and nonces come from under the earlier vault key, whose holders can
    ///     forge that blob, and the blob itself was deleted at the key replacement
    ///     (03 §1.2); an image icon naming it then names nothing and reads as no icon. So
    ///     no attachment key material from before a key replacement returns. A current
    ///     reference the backup's item lacks gets a removal marker stamped `t`. **Limit of
    ///     the format:** a reference whose id has a removal marker on the current item (or
    ///     on the backup's) is *not* brought back and the marker is kept. The merge drops a
    ///     reference with `removed_at >= added_at` and keeps the marker when the reference
    ///     survives, and a reference beside a marker for its own id is refused by `update`,
    ///     so the removal cannot be undone under the same id; the caller re-adds the file
    ///     under a new id if the blob still exists.
    ///   - Re-sealed references: a key replacement re-seals every blob under a new id and
    ///     marks the old one (03 §1.2), so every reference of a backup from before it falls
    ///     under that limit while the same file sits on the item under its new id. A
    ///     current reference *of the same item* is therefore kept, with its current id,
    ///     key, nonces and `added_at` and without a marker, when it is the successor of a
    ///     backup reference the current item marks removed: it is not a backup reference
    ///     itself and its `name`, `size`, `added_at` and unknown keys equal the backup
    ///     reference's. That is everything a re-seal carries over; nothing records old id
    ///     to new id and a reference holds no digest, so there is no stronger link. Never
    ///     across items. Every match is kept: two candidates for one backup reference both
    ///     stay, rather than one being guessed. A marked backup reference without a
    ///     successor stays lost, and a current reference that matches none is removed at
    ///     `t` as above.
    ///   - An image icon keeps the backup's value, except that a value naming a backup
    ///     reference with exactly one successor is pointed at the successor's id (lowercase
    ///     hyphenated, as [`UnlockedVault::replace_attachment_refs`] writes it); with no
    ///     successor or more than one it is left as it is.
    /// - *Purged in the backup (a stripped tombstone) or not in it:* a live item moves to
    ///   Recently Deleted exactly as [`UnlockedVault::delete`] at `t` does (content kept,
    ///   recoverable); an item already in the trash is deleted again at `t`; a purged
    ///   shell is left untouched, and a shell only the backup holds is copied as it is.
    ///   Purged content is never brought back from the current vault's side, and a live
    ///   item is never purged by a restore.
    ///
    /// **The trash after a restore.** Every item that is in the trash afterwards, whether
    /// the backup had it there, the restore moved it there or it was there already,
    /// carries `deleted_at = t`: each restore restarts the retention window of all of
    /// them (the caller's 30 days run from `deleted_at`). And since such a tombstone is
    /// the newer one, it beats a permanent delete of the same item that a peer made
    /// before the restore and this device has not merged yet: the content returns to that
    /// peer's trash until the window ends or it is deleted permanently again.
    ///
    /// Record-level unknown keys follow the item, under the gate of
    /// [`UnlockedVault::merge_from`]: a restored item takes the backup's keys when the
    /// backup's version binds them and keeps ours otherwise. When the two vaults hold
    /// different vault keys the backup's are never taken (only the earlier key's manifest
    /// vouches for them): ours are kept, and an item we do not hold gets none.
    ///
    /// **What the stamp guarantees.** Merging the result with a state whose stamps for an
    /// item are all below that item's `t`, in either direction, keeps each restored or
    /// trashed item as this call left it: the live-or-deleted state, attributes, fields,
    /// order and references; history can only gain the older state's own values. Merging
    /// with the pre-restore vault or its file changes nothing at all. Exceptions, each of
    /// them something no marker of the format can name:
    ///
    /// - an item, field or attachment the current vault and the backup hold no trace of
    ///   (made on another device and not merged here yet, or dropped whole with a losing
    ///   tombstone) arrives as the ordinary merge adds it;
    /// - an attachment removal the current vault holds no marker for still removes the
    ///   reference (a reference keeps its `added_at`; see the limit above);
    /// - a purged shell left untouched follows the ordinary rules;
    /// - past 64 removal markers on one item the merge cap applies (03 §5).
    ///
    /// A change stamped after an item's `t` wins for what it touched, as always.
    ///
    /// **At format 5** (`docs/format-5-design.md` §4 "Restore"; this vault's version
    /// decides, and an item of a backup written below 5 is first read as a merge reads an
    /// older peer's): all of the above but the history rules. Entries, id markers and
    /// legacy `removed_history` stamps are the union of both copies, and an entry keeps
    /// its id, so one deleted here stays deleted although the backup holds it. A field
    /// whose value the restore changes gets a new value id that descends from the current
    /// one, and the value replaced (the current copy is a password or PIN) is recorded at
    /// `t` with no stamp to skip: no entry of the item is later than `t`, so it is the
    /// newest of its field and ten later ones cannot cut it. A field whose value stays
    /// keeps its id and lineage, so a second restore of one backup moves stamps and
    /// nothing else. A field this vault does not hold (removed, never held, or the item
    /// is stripped or absent here) starts a new lineage; a copy in the trash counts as
    /// held. A purged shell only the backup holds is copied as it is read.
    ///
    /// All or nothing. Calling it twice with the same backup yields the same content under
    /// later stamps. The vault must be saved afterwards whatever the counts say.
    ///
    /// # Errors
    ///
    /// [`VaultError::RestoreRefused`], the vault unchanged, with
    /// [`RestoreRefusal::OtherVault`] if `backup` carries another `vault_id` (typed here;
    /// [`UnlockedVault::merge_from`] keeps its `Malformed("vault_id mismatch")`),
    /// [`RestoreRefusal::OtherKey`] with [`RestoreSource::SameKey`] when the keys differ,
    /// and [`RestoreRefusal::StampExhausted`] if an item the backup holds live or in its
    /// trash already carries the greatest stamp as an item, attribute, field, field-marker
    /// or attachment stamp (a history or `removed_history` stamp there refuses nothing).
    /// `UnsupportedVersion`, the vault unchanged, when this vault is below format 5 and
    /// the backup is at it: a restore never moves the header.
    pub fn restore_content_from(
        &mut self,
        backup: &UnlockedVault,
        source: RestoreSource,
        now: Millis,
    ) -> Result<RestoreReport, VaultError> {
        // The header never moves here, so a vault below format 5 cannot take what a backup
        // at 5 holds; it keeps the frozen rules with a backup of its own kind. At 5 an
        // older backup's items are read as the merge reads a peer's (design §6).
        let at_5 = self.header.format_version >= format::VALUE_ID_VERSION;
        if !at_5 {
            backup.format_4_rules_only()?;
        }
        if self.header.vault_id != backup.header.vault_id {
            return Err(VaultError::RestoreRefused(RestoreRefusal::OtherVault));
        }
        // Same vault id, so the same HKDF salt: the tags are equal exactly when the vault
        // keys are. The tag is not a secret (see `local_state_tag`), hence a plain `==`.
        let same_key = *self.keys.local_state_tag == *backup.keys.local_state_tag;
        if !same_key && source == RestoreSource::SameKey {
            return Err(VaultError::RestoreRefused(RestoreRefusal::OtherKey));
        }

        // The gate of `merge_from` ("Extras"): record-level keys are input only when a
        // manifest vouched for them.
        let backup_keys_bound = backup.header.format_version >= format::PLAINTEXT_BINDING_VERSION;
        let our_keys_bound = self.header.format_version >= format::PLAINTEXT_BINDING_VERSION;
        let current_refs: BTreeMap<Uuid, &AttachmentRef> = self
            .items
            .values()
            .flat_map(|i| i.attachments.iter().map(|a| (a.id, a)))
            .collect();

        let mut report = RestoreReport {
            stamp: now,
            ..RestoreReport::default()
        };
        let mut staged: BTreeMap<Uuid, Item> = BTreeMap::new();
        let mut staged_keys: Vec<(Uuid, Option<Extras>)> = Vec::new();
        let ids: BTreeSet<Uuid> = self
            .items
            .keys()
            .chain(backup.items.keys())
            .copied()
            .collect();
        for id in ids {
            let ours = self.items.get(&id);
            let theirs = backup.items.get(&id).map(|b| {
                if at_5 {
                    merge::five::entering(backup.header.format_version, b)
                } else {
                    Cow::Borrowed(b)
                }
            });
            let theirs = theirs.as_deref();
            // Under another vault key the backup's record-level keys are vouched for only
            // by the earlier key's manifest: never taken, like its references.
            let take_keys = same_key && (backup_keys_bound || (ours.is_none() && !our_keys_bound));
            // The greatest stamp either vault holds for this id.
            let newest = ours.into_iter().chain(theirs).map(newest_stamp).max();
            let newest = newest.unwrap_or(0);
            match (ours, theirs) {
                (_, Some(b)) if !b.is_deleted() || b.is_trashed() => {
                    // The backup's content must win strictly.
                    let t = now.max(newest.checked_add(1).ok_or_else(exhausted)?);
                    let device = self.device_id;
                    let (item, written) =
                        restored_item(ours, b, &current_refs, same_key, t, device, at_5);
                    let was_live = ours.is_some_and(|c| !c.is_deleted());
                    match (was_live, b.is_deleted()) {
                        (true, true) => report.trashed += 1,
                        (false, true) => {}
                        (false, false) => report.revived += 1,
                        (true, false) if ours.is_some_and(|c| same_content(c, &item)) => {
                            report.unchanged += 1;
                        }
                        (true, false) => report.restored += 1,
                    }
                    // New history entries may sit past `t` (one stamp each). Only what this
                    // call wrote counts: an older entry stamped ahead of the clock is not
                    // the restore running ahead.
                    report.stamp = report.stamp.max(written);
                    staged.insert(id, item);
                    if take_keys {
                        staged_keys.push((id, backup.record_extras.get(&id).cloned()));
                    }
                }
                (Some(c), _) if !c.is_deleted() || c.is_trashed() => {
                    // At the last stamp a tombstone cannot advance; it is one already.
                    if c.is_deleted() && newest == u64::MAX {
                        continue;
                    }
                    if !c.is_deleted() {
                        report.trashed += 1;
                    }
                    // `UnlockedVault::delete` at `t`: `stamp(t, modified_at)` is `t`, and
                    // like `delete` it stops at u64::MAX instead of failing: a tombstone
                    // there still beats every live copy (`deleted_at >= modified_at`).
                    let t = now.max(newest.saturating_add(1));
                    let mut item = c.clone();
                    item.deleted_at = Some(t);
                    restamp(&mut item, t, self.device_id);
                    item.deleted_at = Some(item.modified_at);
                    report.stamp = report.stamp.max(t);
                    staged.insert(id, item);
                }
                // A purged shell of ours: nothing to restore into it, and moving its
                // `deleted_at` would destroy what a peer recovered (see `delete`).
                (Some(_), _) => {}
                (None, Some(b)) => {
                    // Carried over with the backup's own stamps.
                    report.stamp = report.stamp.max(newest);
                    staged.insert(id, b.clone());
                    if take_keys {
                        staged_keys.push((id, backup.record_extras.get(&id).cloned()));
                    }
                }
                (None, None) => {}
            }
        }

        // Nothing below can fail.
        debug_assert!(
            staged
                .values()
                .all(|i| { check_attachment_refs(i).is_ok() && check_field_ids(i).is_ok() })
        );
        debug_assert!(!at_5 || staged.values().all(lineage::has_ids));
        self.items.extend(staged);
        for (id, keys) in staged_keys {
            match keys {
                Some(keys) => self.record_extras.insert(id, keys),
                None => self.record_extras.remove(&id),
            };
        }
        Ok(report)
    }
}

fn exhausted() -> VaultError {
    VaultError::RestoreRefused(RestoreRefusal::StampExhausted)
}

/// The greatest stamp on `item` that a merge orders against another stamp (see "The restore
/// stamp" on [`UnlockedVault::restore_content_from`]). History `replaced_at` and
/// `removed_history` are left out (L-63): the merge only ever tests those for equality, and
/// with them one history entry at `u64::MAX`, or the marker its deletion leaves, made
/// [`RestoreRefusal::StampExhausted`] permanent for the item.
fn newest_stamp(item: &Item) -> Millis {
    let attrs = [
        item.deleted_at,
        item.title_modified_at,
        item.favorite_modified_at,
        item.tags_modified_at,
        item.icon_modified_at,
    ];
    std::iter::once(item.modified_at)
        .chain(attrs.into_iter().flatten())
        .chain(item.fields.iter().map(|f| f.modified_at))
        .chain(item.removed_fields.iter().map(|m| m.removed_at))
        .chain(item.attachments.iter().map(|a| a.added_at))
        .chain(item.removed_attachments.iter().map(|m| m.removed_at))
        .max()
        .unwrap_or(item.modified_at)
}

/// The backup's item `b` (live or in the trash there) as the restore writes it over
/// `ours` (the current item with that id, in any state, or none), everything stamped `t`,
/// the item's restore stamp. `same_key`: both vaults hold the same vault key. See
/// [`UnlockedVault::restore_content_from`] for the rules. Returned with the greatest stamp
/// written: `t`, or the stamp of the last history entry added.
fn restored_item(
    ours: Option<&Item>,
    b: &Item,
    current_refs: &BTreeMap<Uuid, &AttachmentRef>,
    same_key: bool,
    t: Millis,
    device_id: Uuid,
    at_5: bool,
) -> (Item, Millis) {
    let mut item = b.clone();
    item.device_id = device_id;
    item.modified_at = t;
    item.deleted_at = b.deleted_at.map(|_| t);
    item.created_at = merge::merge_created_at(ours.and_then(|c| c.created_at), b.created_at);
    for stamp in [
        &mut item.title_modified_at,
        &mut item.favorite_modified_at,
        &mut item.tags_modified_at,
        &mut item.icon_modified_at,
    ] {
        *stamp = Some(t);
    }
    for field in &mut item.fields {
        field.modified_at = t;
    }

    // Field removal markers: every id either side knows and the backup's item lacks.
    let live: BTreeSet<Uuid> = item.fields.iter().map(|f| f.id).collect();
    let mut gone: BTreeSet<Uuid> = b.removed_fields.iter().map(|m| m.id).collect();
    if let Some(c) = ours {
        gone.extend(c.fields.iter().map(|f| f.id));
        gone.extend(c.removed_fields.iter().map(|m| m.id));
    }
    item.removed_fields = gone
        .difference(&live)
        .map(|id| FieldTombstone {
            id: *id,
            removed_at: t,
        })
        .collect();
    merge::normalize_field_tombstones(&mut item.removed_fields);

    let written = if at_5 {
        lineage::settle_restore(&mut item, ours);
        t
    } else {
        restored_history(&mut item, ours, t)
    };
    restored_attachments(&mut item, ours, b, current_refs, same_key, t);
    (item, written)
}

/// The history of a restored item below format 5 (frozen): `item` gains our entries and
/// the values the restore replaces. Returns the greatest stamp written.
fn restored_history(item: &mut Item, ours: Option<&Item>, t: Millis) -> Millis {
    // History: the merge's union, then the values this restore replaces, one stamp each
    // from `t` on. `t` is past every item, field and attribute stamp of either side but not
    // necessarily past a history stamp (L-63), so, as in `set_field`, a stamp that is in
    // `removed_history` (the next merge would drop the entry) or that an entry already uses
    // (one marker would remove both) is skipped. At u64::MAX the walk stops and the new
    // entries share that stamp, unless it is a removed one: then the value is not recorded,
    // as the merge does for a conflict loser that finds no free stamp.
    if let Some(c) = ours {
        item.history.extend(c.history.iter().cloned());
        item.removed_history.extend_from_slice(&c.removed_history);
    }
    merge::normalize_removed_history(&mut item.removed_history);
    let removed_history = &item.removed_history;
    item.history
        .retain(|h| !removed_history.contains(&h.replaced_at));
    let known = item.history.len();
    let mut replaced_at = t;
    let mut written = t;
    for field in &item.fields {
        let Some(previous) = ours.and_then(|c| c.field_by_id(field.id)) else {
            continue;
        };
        if merge::keeps_history(previous.kind)
            && previous.value.expose_secret() != field.value.expose_secret()
        {
            let taken = |at: Millis| {
                removed_history.contains(&at)
                    || item.history[..known].iter().any(|h| h.replaced_at == at)
            };
            while replaced_at < u64::MAX && taken(replaced_at) {
                replaced_at += 1;
            }
            if removed_history.contains(&replaced_at) {
                continue;
            }
            item.history.push(HistoryEntry {
                value: previous.value.clone(),
                replaced_at,
                field_id: Some(field.id),
                rev: None,
            });
            written = replaced_at;
            replaced_at = replaced_at.saturating_add(1);
        }
    }
    merge::normalize_history(&mut item.history);
    written
}

/// The references and removal markers of a restored item, the same at every version.
fn restored_attachments(
    item: &mut Item,
    ours: Option<&Item>,
    b: &Item,
    current_refs: &BTreeMap<Uuid, &AttachmentRef>,
    same_key: bool,
    t: Millis,
) {
    // Attachments: the backup's references, the current vault's copy of an id it still
    // holds, and never a reference beside a removal marker for its own id.
    let mut markers = b.removed_attachments.clone();
    if let Some(c) = ours {
        markers.extend_from_slice(&c.removed_attachments);
    }
    let marked = |id: Uuid| markers.iter().any(|m| m.id == id);
    let mut attachments: Vec<AttachmentRef> = Vec::new();
    // Backup-only references from under another vault key: never brought back.
    let mut dropped: Vec<Uuid> = Vec::new();
    for a in b.attachments.iter().filter(|a| !marked(a.id)) {
        match current_refs.get(&a.id) {
            Some(current) => attachments.push((*current).clone()),
            None if same_key => attachments.push(a.clone()),
            None => dropped.push(a.id),
        }
    }
    // Re-sealed successors (see "Re-sealed references" on `restore_content_from`): a
    // backup reference our item marks removed cannot return, but the reference our item
    // holds in its place is the same file. Same item only; every match is kept.
    if let Some(c) = ours {
        let icon_id = item
            .icon
            .as_ref()
            .filter(|icon| icon.kind == "image")
            .and_then(|icon| Uuid::parse_str(&icon.value).ok());
        let mut icon_successor = None;
        for old in &b.attachments {
            if !c.removed_attachments.iter().any(|m| m.id == old.id) {
                continue;
            }
            let successors: Vec<&AttachmentRef> = c
                .attachments
                .iter()
                .filter(|cur| {
                    b.attachment(cur.id).is_none() && !marked(cur.id) && resealed_from(cur, old)
                })
                .collect();
            // The icon follows only an unambiguous successor: with two candidates there
            // is nothing to choose by, and the backup's value is left as it is.
            if icon_id == Some(old.id) && successors.len() == 1 {
                icon_successor = Some(successors[0].id);
            }
            for cur in successors {
                if !attachments.iter().any(|a| a.id == cur.id) {
                    attachments.push(cur.clone());
                }
            }
        }
        if let (Some(new), Some(icon)) = (icon_successor, &mut item.icon) {
            // The form `replace_attachment_refs` writes.
            icon.value = new.to_string();
        }
    }
    merge::normalize_attachments(&mut attachments);
    item.attachments = attachments;
    // The marker makes the drop hold against a device that still carries the old reference.
    markers.extend(
        dropped
            .into_iter()
            .map(|id| AttachmentTombstone { id, removed_at: t }),
    );
    if let Some(c) = ours {
        for a in &c.attachments {
            if item.attachment(a.id).is_none() {
                markers.push(AttachmentTombstone {
                    id: a.id,
                    removed_at: t,
                });
            }
        }
    }
    merge::normalize_attachment_tombstones(&mut markers);
    item.removed_attachments = markers;
}

/// `true` if `current` carries everything a re-seal carries over from `old` (03 §1.2):
/// `name`, `size`, `added_at` and the unknown keys. A re-seal draws a fresh id, key and
/// nonces and records no link to the reference it replaced, and a reference holds no
/// digest of its content, so these four are the whole of what connects the two.
fn resealed_from(current: &AttachmentRef, old: &AttachmentRef) -> bool {
    current.name == old.name
        && current.size == old.size
        && current.added_at == old.added_at
        && current.extras == old.extras
}

/// What a user sees of an item, stamps, history and markers aside: decides between
/// [`RestoreReport::restored`] and [`RestoreReport::unchanged`].
fn same_content(a: &Item, b: &Item) -> bool {
    a.title == b.title
        && a.favorite == b.favorite
        && a.tags == b.tags
        && a.icon == b.icon
        && a.extras == b.extras
        && a.fields.len() == b.fields.len()
        && a.fields
            .iter()
            .zip(&b.fields)
            .all(|(x, y)| x.id == y.id && merge::field_content_eq(x, y))
        && a.attachments.len() == b.attachments.len()
        && a.attachments
            .iter()
            .zip(&b.attachments)
            .all(|(x, y)| x.id == y.id)
}
