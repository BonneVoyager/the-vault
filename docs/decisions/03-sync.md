# Decisions — 03 `vault-sync`: file sync, merge, backups

History taken out of `specs/03-sync.md`. Format and rules: `README.md` in this folder.

## Dependencies (the paragraph before §1)

- **2026-11-19** · spec aligned to code · The dependency list was aligned to the crate's manifest; `tempfile` is dev-only.

## 1. Directory layout

- **2026-10-30** · Decided before any real vault existed: the vault is a macOS package, `<name>.vault/`. It replaced the former `<name>.vault` file plus its `<name>.vault.attachments/` and `<name>.vault.backups/` siblings.
- **2026-11-26** · The line for `attachments/orphaned/` was added to the layout with the quarantine of §1.1.
- **2026-12-01** · owner decision, after a two-Mac Dropbox run · Backups are not in the package: each Mac keeps its own in a local folder the caller supplies. In the run the shared `backups/` folder had shown every device the other devices' snapshots, had absorbed conflict copies in whatever state the provider held them ("Conflict copy", "Unknown file", "Not downloaded"), and each device had written its own snapshot of the same change. It replaced the `backups/` folder inside the package.
- **2026-12-01** · owner decision · After the merge a provider's conflict copy is deleted and a copy the user made is left in place (§6).

## 1.1 Attachments directory

- **2026-11-07** · owner decision; bug hunt 2026-11-06 note · Accepted: in the already-accepted recover-vs-strip race (§5) the recovered item survives but its attachments can show as Missing on the recovering device once the blob is gone; no separate grace for a just-unreferenced blob.
- **2026-11-26** · security review 2026-11-26 L-06 · After a save, the cleanup pass runs only when the set of referenced blobs changed since the last pass or 24 h have passed; the unlock-time pass always runs and resets that tracking.
- **2026-11-26** · owner decision; security review 2026-11-26 M-02 · Quarantine instead of deletion: an orphan past the 24 h grace is moved into `attachments/orphaned/` and deleted only after a second grace of 30 days; a referenced blob is moved back; the unlock-time pass is skipped when the file changed while locked. Until then cleanup deleted orphans, so a cleanup judged against a stale but authentic `vault.bin` deleted every blob added since, with the deletion syncing everywhere and no backup of blobs. From then on `SyncEvent::AttachmentsPruned(n)` counts blobs moved into quarantine, and blobs orphaned within the last 30 days come back from quarantine when a backup is restored (§1.2).
- **2026-11-27** · security review I-02 · A local freshness anchor was added (the `Freshness` paragraph in §8, 05 §2.2); the skip rule's residual refers to it.
- **2026-11-28** · `attachment_state` only reports and never rescues: it is called while rendering, and the authenticated move-back could read up to 17 copies of 100 MB there, re-triggered by anyone touching the files.
- **2026-11-28** · security review 2026-11-28 L-31 · A quarantined copy is moved back only when its size equals the sealed length implied by the reference and it authenticates against the reference. Until then size alone decided, which let a planted junk file be restored and the authentic copy expire.
- **2026-12-02** · For a change under `attachments/` the watcher only raises `AttachmentsChanged` (§3); it runs no cleanup there (reacting there would put the same check on the poll path).
- **2026-12-11** · Quarantine expiry removes any entry directly inside `orphaned/` except a directory, by unlinking the entry itself. Until then only regular files expired, so the special entries that §6 step 4 moves there would have stayed for good.
- **2026-12-23** · cross-references corrected (second pass of the rewrite) · "the symlink/regular-file rules of §1" now reads §2 (the rules are "Not following links" there; §1 has none), and the freshness anchor is cited as 05 §2.3, where its paragraph is, not 05 §2.2.

## 1.2 Re-sealing attachments on key rotation

- **2026-10-29** · owner decision · Limitation: attachments are not backed up; snapshots copy only the vault file.
- **2026-10-31** · The provider label was added as a pure classifier in vault-sync `cloud`.
- **2026-11-03** · owner decision · Recently Deleted and backups: an item in the trash is inside any snapshot taken during its window and comes back into the trash when that snapshot is restored; snapshots are not scrubbed.
- **2026-11-28** · owner decision; security review L-29 · Key rotation re-seals every attachment under a fresh reference and deletes the old blobs at once (`SyncedVault::rotate_key`). Owner decision within it: "rotated" always means everything was re-sealed, and nothing is downloaded on the user's behalf.
- **2026-11-29** · The switch merges the on-disk file with the old key inside the save lock and does the swap and the rotation as one core call. It replaced the plain `rotate_vault_key`-then-save flow, where a peer file landing mid-rotation lost the rotation at the next unlock.
- **2026-12-04** · security review 2026-12-04 I-35 · An item that holds one attachment id more than once is repaired before the re-seal (extra copies dropped, the newest `added_at` kept); vault-core refuses to rotate such an item with `ResealRefused`.
- **2026-12-07** · owner decision; security scan 2026-12-05 finding 47 · Accepted: a volume whose directory fsync is unsupported counts as durable for a rotation as for every save, so phase 4 deletes the old blobs there. Keeping blobs of the old key on such volumes for good would defeat the rotation, and no save there can be confirmed any better.
- **2026-12-11** · spec aligned to code; security review 2026-12-11 I-42 · ENOSYS is among the directory-fsync errors that are ignored (`dir_sync_ignorable`). The spec had said ENOSYS was not ignored.
- **2026-12-23** · spec aligned to code · "Snapshots in `backups/` are not rewritten" now names the local backups folder (§4): since 2026-12-01 no snapshot is in the package, and `rotate_key` touches no backup.

## 2. Writing — `SyncedVault::save`

- **2026-10-30** · bug hunt V-02 · A dirty `save` holds an exclusive advisory lock on `.lock` for its whole duration, so two processes cannot interleave a read-modify-write and lose items.
- **2026-10-30** · bug hunt V-05 · Step 6 records ctime, inode and blake3 with mtime and size as `last_written`: mtime+size alone misses a same-size write within one timestamp tick on coarse filesystems.
- **2026-11-06** · external review D-2 · Step 4 got its bind-check: the tmp handle stays open and must still be the file at the tmp path, and the rename replaces the primary only if it is still what the pre-write merge read (`Mode::ReplaceIf`, `PrimaryChangedDuringSave`).
- **2026-11-06** · external review D-6 · Blob publication is authenticated. Blobs published before this date are not re-verified; the reader's AEAD check and orphan cleanup remain the backstop.
- **2026-11-06** · external review D-11 · Watcher bounds: bounded signal channel (1024), candidate queue capped at 256, at most 8 candidates per poll.
- **2026-11-06** · external review D-1; bug hunt L3 · Not following links: every file the package opens is opened with `O_NOFOLLOW` and must be a regular file. From the bug hunt (L3): a conflict package in `backups/` whose `vault.bin` is a symlink is not listed.
- **2026-11-06** · bug hunt M1 · Writes are capped at 64 MiB like reads (`VaultTooLarge { bytes, cap }`).
- **2026-11-07** · Before-write hook added (`SyncedVault::set_before_write`). With the app's Recently Deleted sweep installed through it, it closes the bug-hunt 2026-11-06 note: content a peer's file brings back past its window is stripped before vault-sync's own write-back reaches disk.
- **2026-11-19** · spec aligned to code · `open` takes a shared lock around its read of `vault.bin`; a lock file that cannot be opened for permission reasons warns on every save ("Locking unsupported" warns once per process); step 5 ignores only ENOTSUP/EOPNOTSUPP/EINVAL/ENOSYS and surfaces any other error; `add_attachment` writes its new blob with a plain atomic replace.
- **2026-11-26** · security review 2026-11-26 L-02 follow-up · A vault whose header has never been stamped and that is unlocked through a key slot refuses to save (`SaveBlocked::PasswordUnlockRequired`) until one unlock or verification with the master password, or a restore.
- **2026-11-26** · security review 2026-11-26 L-06 · Each directory pass on the save path reads at most 10,000 entries.
- **2026-11-26** · The no-replace rename is also used for quarantine moves in and out of `attachments/orphaned/`.
- **2026-12-02** · spec aligned to code · An ordinary restore (`Restamped`) is a normal save and runs the before-write hook once, after the restore was applied.
- **2026-12-06** · An existing blob of ours that does not authenticate is moved into quarantine and replaced by the conflict package's authenticated copy (§6 step 4). Until then an existing blob was never replaced, whatever its state.
- **2026-12-06** · security scan 2026-12-05 findings 7, 19, 21, 36, 66 · Backlog bounds. Until then a sync-folder writer who planted thousands of junk copies, or simply a very large folder, stalled lock, unlock and the poll: nothing was lost, but lists were unbounded and walked quadratically. Small folders behave exactly as before; past `vault 1000.bin` a leftover stays hidden and is reported, as before.
- **2026-12-07** · security scan 2026-12-05 finding 23; owner decision 2026-12-06 · Package folder identity is checked before every write. Until then a package folder renamed away under a live handle, with another folder or a symlink put at its path, received the next save. The refusal reuses the existing `SaveBlocked::ForeignVault`. Owner decisions within it: the check is not anchored to a directory handle; the network-share limit (a reconnect may block saves until the vault is opened again) was accepted by the owner on 2026-12-07.
- **2026-12-07** · security scan 2026-12-05 findings 18, 26, 73, 74 · User-chosen source files: `open_user_file` and `read_user_file_capped`. That `add_attachment` with a reader of the wrong length leaves no blob, no temp file and no reference was already so and was pinned by tests then.
- **2026-12-12** · owner decision; security scan 2026-12-05 finding 25, residual · A verification with the master password inside a session blocked by an unstamped header (also the unlock a restore makes there and the first phase of `rotate_key`) does not merely lift the block: the session is switched to the vault the password just opened.
- **2026-12-22** · security review 2026-12-22 L-67; review of the fix set 2026-12-22 W3 · The per-sibling memories are capped at 256 each. From W3: foreign vaults have a budget of 256 of their own, an offer is not dropped by a rescan while its bytes are unchanged, and `vault sync` exits "not converged" while a cap has left a copy unremembered (`candidates_over_cap()`).
- **2026-12-23** · spec aligned to code · Three mentions of `backups/` as a live folder now name the local backups folder (`<root>/<vault id>/`, §4), which is what the code checks and lists since 2026-12-01: "`backups/` and `attachments/` must not be symlinks" (the id folder is refused as `UnsafePackageDir`; the package's own `backups/` is never read), the capped directory pass on the save path, and the last sentence of "Not following links". That sentence said "a conflict package in `backups/` whose `vault.bin` is a symlink is not listed" (bug hunt L3, above); no conflict package is kept in backups any more and the listing takes regular files only, so it now says a symlink or a directory in the backups folder is not listed.

## 3. Watching and reacting to external changes

- **2026-11-01** · Names are compared normalisation-insensitively (each component folded to NFC on both sides, including the stored package and parent paths), because providers may deliver NFD spellings.
- **2026-11-21** · bug hunt 2026-11-21 L3 · A "newer" `FORMAT_VERSION` is one strictly above ours; version 0 is corruption and takes the step-3 corruption path.
- **2026-11-27** · `SyncEvent::Merged` carries `MergeEvent { report, peer }`; `peer` is the external file's `Freshness` before the merge (step 6d).
- **2026-12-02** · owner report · A change to one of our attachment blobs raises `SyncEvent::AttachmentsChanged` (no merge, no cleanup), so a blob that arrives after its `vault.bin` is shown. The report: an icon image set on one Mac did not appear on the other until the next unlock; providers deliver the files of a package in any order.
- **2026-12-11** · security review 2026-12-11 L-59 · Exception to the rule above: a conflict package that is waiting for a blob records the id it waits on, and a change to exactly that blob of ours re-checks that package.
- **2026-12-21** · review N1 · Step 6f: a failed merge or write-back raises `SyncEvent::Error` and puts the session in a key mismatch, because the file is already recorded as seen and the next save would otherwise write over it unmerged.
- **2026-12-23** · owner decision of 2026-12-22 ("We don't need to support old format nor keep legacy code. App will just say previous version is not supported"); 01 §1 · An older main file: this build reads format 5 only, and a `vault.bin` labelled 1 to 4 is a save block (`SaveBlocked::OlderVersion(v)`), never damage and never an upgrade. Step 3 of the reaction got its exception for a version label above or below ours. It replaced the reading and upgrading of formats 1 to 4; `bc31ec9` is the last build that does that.
- **2026-12-23** · security review W1 · The size cap does not override the label: a main file over the 64 MiB read cap whose 10-byte prefix carries the magic and a label 1 to 4 or above 5 is the same save block; past the cap, a wrong magic, label 0 or label 5 stays damage as before.
- **2026-12-23** · security review W2 · No attachment blob is written while the main file is in a version this build does not read: `add_attachment` returns the `SyncError::SaveBlocked` of `OlderVersion` or `NewerVersion` before anything reaches the package.

## 4. Backups — `maybe_backup`

- **2026-11-26** · security review 2026-11-26 L-04 · Backups are not trusted by name: an entry counts as a snapshot only if its prefix and plaintext header parse as a supported vault with this vault's id.
- **2026-11-27** · spec aligned to code; bug hunt N4 · The header check reads at most 16 KiB of header (vault-sync's own `backup::MAX_HEADER_LEN`). The spec had said 256 KiB.
- **2026-11-27** · spec aligned to code; bug hunt N5 · The authentication test of retention is applied per snapshot: one whose holders include a file that fails, or that the budget could not check, is kept this pass, while snapshots whose holders all authenticate are still deleted. The spec had said a failing holder stops the whole pass.
- **2026-11-27** · bug hunt 2026-11-27 N6 · Residual recorded: a copied-header file with a forged body that sits in a retention bucket is a holder that never authenticates, so the snapshots it would displace are never pruned and the plant is never removed.
- **2026-11-28** · security review 2026-11-28 L-30 · Deleting a snapshot requires every snapshot that displaces it to pass three tests (not newer than its name says, not older than the snapshot, authenticates under the current vault key). Until then an authentic old copy, or a copy of the current file, planted under another date evicted the genuine snapshots.
- **2026-11-29** · security review 2026-11-28 L-27 · A snapshot this session wrote counts as validated while its file is unchanged, so a file whose header exceeds the 16 KiB check cannot make every save write another snapshot.
- **2026-12-01** · owner decision · A snapshot is taken "once an hour", nothing else. The former "item count decreased" and "first save after unlock" triggers were removed: they produced a backup per unlock on every device and one per deletion.
- **2026-12-01** · Unsaved copies go to the one local backups folder. The former second "fallback" folder (L-05, L-34) was merged into it.
- **2026-12-01** · The retention multiplier is a per-device setting over that device's own folder; it is no longer a shared folder pruned to the smaller setting.
- **2026-12-02** · owner decision "A1" · A restore is a change made now: `restore_from` restamps the backup's content into the current vault. Before, the backup's bytes were written back with their old stamps, so another device's newer stamps undid the restore at the next merge, which the owner hit on two Macs.
- **2026-12-04** · security scan 2026-12-04 · The `<name>` part of a backup file name is cut to at most 197 bytes. With a package name of about 203 characters or more every Unsaved copy had failed, from 211 every snapshot.
- **2026-12-04** · security review 2026-12-04 L-50 · Authority needs the session's key: a snapshot counts for the 1-hour rule and takes part in retention only if it authenticates under the session's vault key.
- **2026-12-04** · security review 2026-12-04 L-49 · A holder displaces a snapshot only if it "holds every record of S, item id and stamp, at the same or a later stamp". After a whole-file rollback plus one edit, retention used to delete the only snapshot holding the lost change.
- **2026-12-04** · security review 2026-12-04 L-47; owner decision: option A · Restore over a file that does not open: `restore_from_with` and `RestoreMode::ReplaceUnopenable`.
- **2026-12-05** · security review 2026-12-04 I-32 · `backup_now` and automatic snapshots write only this session's state.
- **2026-12-06** · owner decision 2026-12-05, built 2026-12-06 · First snapshot at unlock, so that a vault not edited on this Mac since backups became local still has a backup here. It is not the removed "backup at every unlock". Found by the ledger on 2026-12-06: the first cut let the unlock snapshot count for the 1-hour rule, the first save took none, and an edit made in that hour existed only in `vault.bin`; so the unlock snapshot does not count within the session that wrote it, and a Mac is never worse protected than before this rule.
- **2026-12-06** · security scan 2026-12-05 finding 79 · A holder displaces a snapshot S only if merging S into the holder changes nothing. This replaced the L-49 rule, which was per item: after a rollback, a title edit on the same item lifted its stamp past S's while its password was still the old one, and S, the only copy of the newer password, could be pruned.
- **2026-12-06** · security scan 2026-12-05 finding 77 · A backup under another key whose authenticated `key_epoch` is above the open vault's is refused (`SyncError::RestoreFromLaterKey { backup_epoch, vault_epoch }`).
- **2026-12-06** · security scan 2026-12-05 finding 42 · Every restore that replaces the file with the backup's bytes is bound to the file it examined. A good file that arrived between the examination and the rename used to be overwritten with no copy kept.
- **2026-12-07** · security scan 2026-12-05 finding 61 · The covering rule for Unsaved copies asks for equal slots and items equal in every part (`merge::item_eq`) besides "merging changes nothing". That test alone also held when the copy carried a newer, different value for a field, which wins the merge, so `lock` reported the edit as kept while no copy held it. Until 2026-12-07 `lock` used the per-field merge test that retention still uses; the retention test is unchanged.
- **2026-12-11** · security review 2026-12-11 L-60 · A file that lands during a restore is snapshotted before it is merged. Such a file used to be merged and then overwritten by the restore's stamps with no copy of it kept.
- **2026-12-11** · security review 2026-12-11 L-63 · The stamps of history entries and of deleted-history markers take no part in the restore stamp or in `RestoreStampExhausted`. An item carrying a history stamp at the greatest possible value, which a 1PUX import by a build before 2026-12-06 could produce, had made every restore of a backup holding it `RestoreStampExhausted`, also after the entry was deleted, because its marker kept the stamp.
- **2026-12-12** · After a restore that ended `saved: false` the late-file guard stays armed until the next save that is confirmed durable, a lock or another restore.
- **2026-12-23** · spec aligned to code · "When `backups/` holds more than 10,000 entries, retention is skipped for that pass" now names the local folder, the one retention lists.

## 5. Merge semantics (`vault_core::merge`)

- **2026-10-30** · bug hunt, V-01/V-03 · Header merge added: the header carries `slots_modified_at`, and `merge_from` takes the whole slot set and the KDF parameters from the greater header.
- **2026-10-31** · Title, favorite, tags and icon are each merged by their own stamp (01 §4 per-attribute stamps).
- **2026-10-31** · The field-level merge is keyed by `field.id`, never by name.
- **2026-10-31** · `removed_fields` markers closed the former "field deletion is not tracked" limit; with ties broken by canonical bytes no "tie → ours" remains.
- **2026-10-31** · The convergence bound was written down (N devices converge within N merge rounds, more when the `removed_fields` cap fires); the bound was corrected on 2026-11-26.
- **2026-11-01** · `removed_attachments` markers are never dropped by a local removal; a merge caps them at 64, dropping only markers whose reference neither side still holds. Accepted limit, as for fields: a third device offline since before such a dropped marker can bring the reference back.
- **2026-11-03** · owner-accepted · When a recovery and a permanent delete race, the item survives.
- **2026-11-06** · external review D-9 · The canonical CBOR of the slot set was added as the last element of the header tuple: two authentic divergent header writes from a cloned device id in the same millisecond otherwise never converge.
- **2026-11-07** · The field `icon` travels with name, kind, value and section, with no per-attribute stamp.
- **2026-11-08** · owner decision; bug hunt of that date · Field order has no stamp of its own: the item winner's order, then the loser's fields the winner lacks. Same decision: concurrent CLI edits of one item are last-writer-wins per attribute, and callers that script the CLI serialise them.
- **2026-11-15** · The UI shows the losing value in field history for `pin` fields too (until then for `password` only).
- **2026-11-26** · security review 2026-11-26 L-02 · A peer header without `slots_modified_at` is never adopted whatever the tuple says; the peer's own manifest check at unlock is the authentication.
- **2026-11-26** · security review M-01 · The symmetric rule: a merge result that differs from this side's record, and either differs from the peer's record too or comes from inputs with the same `modified_at`, is stamped one past the larger input timestamp; a result identical to the peer's record is adopted verbatim (02 guarantee 6).
- **2026-11-27** · bug hunt N10 · Record-level unknown keys: taken whole from the item winner, part of the record comparison of 02 guarantee 6, dropped by a strip.
- **2026-11-30** · owner decision; security review of L-29 · Key epoch: `key_epoch` counts rotations and ranks right after the version in the header tuple.
- **2026-12-04** · owner decision · Password changed on another device: vault-sync emits `PasswordChangedElsewhere` and the app locks at once, asking for the new password. Until then the other device kept working with its cached key.
- **2026-12-18** · owner decision · Of two tombstones the one taken whole gets the later `deleted_at` of the two, so trash retention runs from the later deletion.
- **2026-12-18** · owner decision · History deletion markers are capped, only in a merge, at max(256, 10 × (password and PIN fields + 1)).
- **2026-12-19** · design Revision 4 · An entry with a derived id is also dropped when it names its field and the field-form id of its value in that field is under a marker.
- **undated** · security scan 2026-12-05 finding 46; review 2026-12-11 L-58 · Conflict losers (design §4 "Ancestor or loser"): the rule closes both findings.

## 6. Conflicted copies

- **2026-11-01** · Discarding a whole package is deferred while blobs referenced by the merged items are missing from both sides (`SyncEvent::WaitingForBlobs`); `ConflictAbsorbed` follows when the blobs arrive.
- **2026-11-19** · spec aligned to code · Step 1: a candidate that cannot be read is reported with `UnreadableConflict` once and left in place; another vault is reported with `ForeignVault` once per sibling and ignored.
- **2026-11-21** · Step 1: `vault sync` reports an unreadable copy and exits "not converged"; a copy a provider is still downloading waits via §7 instead.
- **2026-11-30** · review I-18 · Each blob the merged items reference is looked up by its file name in the package, so the cost follows the number of references and not the number of names someone planted in the package's `attachments/`.
- **2026-11-30** · `WaitingForBlobs` fires again when a re-check of the waiting package merges something new, so that change is never silent.
- **2026-11-30** · owner decision · `ConflictAbsorbed` fires even when `report.changed()` is false, and the app then shows no toast.
- **2026-12-01** · owner decision ("Conflict copy shouldn't exist, it should be graceful"); narrowed by code review the same day · Discard rule: a merged conflict copy is deleted, per-file copies included (step 4). The narrowing: only a provider's conflicted copy is deleted; every other candidate is merged but never deleted or changed.
- **2026-12-04** · For a copy name over 230 bytes the stand-in `vault (conflicted copy).bin` is used in place of `<name>` in the hidden name, so the hidden name always fits.
- **2026-12-04** · security review 2026-12-04 L-48 · Proof before deletion: a conflicted copy is deleted only after `vault.bin` is proven to hold the merged state. A copy had been deleted while `vault.bin` on disk was behind, when the merge changed nothing in memory and the save was a no-op.
- **2026-12-06** · security scan 2026-12-05 finding 3 · In step 4 "we have it" means our blob authenticates against the reference, not merely that a file of that name exists; a bad blob of ours is moved into quarantine and the package's authenticated copy published in its place. If both are bad, absorption proceeds as before.
- **2026-12-07** · bug hunt 2026-12-07 L1 · Step 4 copies only the blobs the merged items will reference. The copy set used to be every reference either side held before the merge, so the blob of an attachment the merge had just removed was published again and stayed about a month as an orphan.
- **2026-12-07** · A candidate is held back while the package folder is replaced (§2 "Package folder identity").
- **2026-12-11** · security review 2026-12-11 L-59 · Something that is not a regular file at our blob's path is never opened or followed. A directory there used to count as "we have it", so the package was merged and discarded with the only good copy.
- **2026-12-21** · format 5 package 5; review N3; review N2 · At a password unlock the copies our key does not open are opened with the password just entered; the password is not tried again on bytes it already failed to open while the primary's password slots are unchanged (N3). The copy set of step 4 is the merged vault's own references, the merge being made in memory first; a package whose blob copy failed is looked at again after the next unlock without waiting for an event for it (N2).
- **2026-12-21** · format 5 package 6 · A password re-entered while unlocked that resolves a key mismatch tries the copies reported as unmergeable the same way, at most one poll's worth.
- **2026-12-21** · review W-b · vault-sync reports a key change that came from a conflicted copy with `SyncEvent::KeyChangedByConflictCopy`. From 2026-12-21 to 2026-12-22 the unlock itself took the key and only that event told the user.
- **2026-12-22** · owner decision on review W-b, "ask instead" · Key offers: a plain unlock never changes the session's vault key because of a conflicted copy; the copy is offered (`SyncEvent::KeyOfferedByConflictCopy`) and the key is taken only by an explicit step with the master password. A copy whose merge keeps the session's key is merged at the unlock as before.
- **2026-12-22** · security review 2026-12-22 M-11 · The password is tried on a copy only when the copy's KDF costs no more than the vault file the password has just opened.
- **2026-12-22** · security review 2026-12-22 L-67 · At most one `ForeignVault` per poll for siblings (§2 "Backlog bounds").
- **2026-12-22** · review of the fix set 2026-12-22 W1 · `accept_key_from_copies` accepts each copy as offered: only when the bytes it reads and merges have the blake3 hash recorded at the offer.

## 7. iCloud specifics (`vault-macos` provides, `vault-sync` calls through a trait)

- **2026-12-05** · `disk_format` (§8) asks `is_evicted` first and reports an evicted file as `Unavailable` without requesting a download, because the app calls it on the main thread while locked.

## 8. Public API

- **2026-11-21** · bug hunt 2026-11-21 N1 · `UnreadableConflict` is emitted once per path and content (again when the bytes change; the same bytes under a new mtime stay silent) until the copy parses, is absorbed or disappears, and again after lock/unlock or stop/start watching.
- **2026-11-21** · `KeyMismatch` is not raised for a tampered item; that is `CorruptOnDisk`.
- **2026-11-21** · bug hunt 2026-11-21 L3 · `restore_from` works even when the primary no longer parses: a version-0 primary counts as unparseable and is kept as an `Unsaved` backup; a version strictly above ours refuses the restore as `NewerVersion`.
- **2026-11-22** · bug hunt 2026-11-22 L3 · Before a restore the in-memory vault, when it is dirty or its saved state is no longer on disk, is written to an `Unsaved` backup; a failure there refuses the restore with that error and changes nothing.
- **2026-11-26** · `AttachmentsPruned(usize)` counts orphan blobs moved into quarantine (§1.1).
- **2026-11-27** · review I-02 · `Merged` carries `MergeEvent { report: MergeReport, peer: Freshness }`; `Freshness`, `Freshness::of` and `SyncedVault::on_disk_freshness()` were added.
- **2026-11-27** · `BackupFailed { unsafe_dir, message }`: for an `UnsafePackageDir` error the app shows no toast and the CLI prints it like `Error`.
- **2026-11-28** · security review 2026-11-28 L-38 · `on_disk_freshness()` is `None` until the file has opened with the vault key, and during a key mismatch: the plaintext stamps of a file nobody authenticated must not feed the app's anchor.
- **2026-11-30** · security review 2026-11-28 I-15 · `FileChangedSinceVerified(PathBuf)` added.
- **2026-12-01** · `set_backups_dir` added (§4); `repair_package` leaves a `backups` entry alone; there is no `Conflict` backup kind any more (§6).
- **2026-12-02** · `restore_from` returns `Restamped { report, saved, other_key, clock_ahead } | Replaced` (§4); `AttachmentsChanged` added (§3).
- **2026-12-04** · `restore_from_with` and `RestoreMode { KeepUnopenable, ReplaceUnopenable }` added (§4).
- **2026-12-04** · owner decision · On `PasswordChangedElsewhere` vault-sync neither locks nor blocks saves; the app locks.
- **2026-12-04** · security review 2026-12-04 L-47 · Tampering versus a change elsewhere. A single changed byte used to leave the vault with no way out in the app.
- **2026-12-05** · `unlock_with_kek_checked` added (04 §2).
- **2026-12-05** · review I-27 · `disk_format` and `DiskFormat` added (05 §2.2).
- **2026-12-07** · `SaveBlocked::ForeignVault` is also raised for a package folder that was moved or replaced (§2 "Package folder identity"); `NotARegularFile` and `FileTooLarge` added (§2).
- **2026-12-21** · review W-b · `KeyChangedByConflictCopy` added (§6).
- **2026-12-22** · owner decision 2026-12-22 on review W-b; W2, 2026-12-22 · `KeyOfferedByConflictCopy`, `key_offers` and `accept_key_from_copies` added (§6 "Key offers"); `KeyChangedByConflictCopy` comes from an explicit step only since 2026-12-22, and (W2) is emitted before that copy's `ConflictAbsorbed` and before that merge's `PasswordChangedElsewhere`.
- **2026-12-22** · format 5 package 6 · `disk_key_epoch` added (05 lock notice).
- **2026-12-23** · `SaveBlocked::OlderVersion(u16)` added: a label 1 to 4 (§3).
- **2026-12-23** · spec aligned to code · The comment on `SyncEvent::SaveBlocked` in the API listing was aligned to the enum in `crates/vault-sync/src/error.rs`: `NewerVersion(u16)` (the listing omitted the payload) and `PasswordUnlockRequired` (the listing omitted the variant).
- **2026-12-23** · cross-reference corrected (second pass of the rewrite) · The comment on `disk_key_epoch` cited `key_epoch` as 01 §7 (Errors); it is defined in 01 §2 (Header), as the rest of this spec cites it.

## 9. Tests (all with a temp dir and the default `CloudHooks`)

- **2026-12-01** · The test "Unlock and save twice within the hour, an item-count decrease, a merge write-back → no extra backup" was added with the once-an-hour rule of §4.
- **2026-12-07** · The package folder identity test was added (`tests/package_identity.rs`, §2).
- **2026-12-23** · spec aligned to code · The Dropbox-pattern test read "→ absorbed, moved to backups", the rule from before 2026-12-01. The copy is merged and then deleted and nothing of it is kept (§6 "Discard rule"), which is what `dropbox_conflicted_copy_is_absorbed` and `dropbox_per_file_conflicted_copy_is_absorbed` in `crates/vault-sync/tests/watch.rs` assert.
