# 03 — `vault-sync`: file sync, merge, backups

Model: the vault lives at a user-chosen path. iCloud Drive, Dropbox, Google Drive, a NAS mount, and `~/Documents` are all the same thing — a directory that something else may rewrite underneath us. One code path.

Dependencies: `vault-core`, `notify` (+ `notify-debouncer-full`), `rustix` (no-replace rename, errno constants), `blake3`, `crossbeam-channel`, `rand`, `unicode-normalization`, `zeroize`, `thiserror`, `tracing`; `tempfile` is dev-only. No async runtime; a dedicated thread for the watcher.

## 1. Directory layout

```
<dir>/
  <name>.vault/                     a macOS package (directory shown as one icon; UTI dev.vault.app, LSTypeIsPackage)
    vault.bin                       the vault file (format per 01, unchanged)
    attachments/<id hex>.bin        (v1.1)
    attachments/orphaned/<id hex>.bin[.<n>]   quarantined orphans (§1.1)
    .lock                           advisory save lock (§2), empty
    .vault.bin.tmp-<8 hex>          transient; never left behind on clean exit
```

The package is one Finder item to drag, copy, delete or back up; cloud providers sync the files inside individually, so writes stay small. Without the app installed the package shows as a plain folder, which is intact.

Conflict copies come in two shapes (§6): whole sibling packages (iCloud) and per-file copies of `vault.bin` inside the package (Dropbox, Google Drive, Syncthing). Both are merged; a provider's copy is then deleted and a copy the user made is left in place (§6).

**Backups are not in the package.** Each Mac keeps its own backups of a vault in a local folder the caller supplies: `<backups root>/<vault id>/` (the id in its hyphenated lowercase form; the app and the CLI use `~/Library/Application Support/<bundle id>/backups`, §4).

- The package holds only `vault.bin`, `attachments/`, the lock and transient files.
- A `backups/` folder left in a package by an earlier build is never read, listed, written, pruned or deleted; the watcher ignores it and Repair leaves it alone; the owner removes it by hand.
- Every file in the local folder is a complete, independently-openable, encrypted vault file.
- Reason: a shared folder shows every device the other devices' snapshots and absorbs conflict copies in whatever state the provider holds them ("Conflict copy", "Unknown file", "Not downloaded"), and each device writes its own snapshot of the same change.
- Trade-off, accepted: backups do not travel with the vault to another Mac.

### 1.1 Attachments directory

`<name>.vault/attachments/<id hex>.bin`, one immutable blob per attachment (`01` §4). Writes are atomic (tmp + fsync + rename, mode 0600) like the vault. Reads call `ensure_downloaded` first; an evicted or absent blob is reported as `AttachmentState::NotDownloaded` / `Missing`, never as an error that blocks the item. Blobs are immutable, so there is nothing to merge.

**Orphan cleanup**: a blob whose id is referenced by no item (live or tombstoned) is moved into quarantine (see below) once it has been present locally for more than 24 h.

- **When it runs.** After each `save` that wrote the file, and once after a successful unlock from locked (only when the primary was read, nothing is dirty and saving is not blocked). Cleanup never runs while locked.
- **After a save**, the pass runs only when the set of referenced blobs changed since the last pass or 24 h have passed; the unlock-time pass always runs and resets that tracking.
- **"Present locally"** is measured from `max(mtime, ctime)`: cloud providers preserve the source device's mtime, but ctime is set by the local kernel on create or rename and cannot be forged, so a peer's blob that arrives before its vault file always gets the full grace period.
- **Stale tmp files.** The same rule applies to stale tmp files (1 h).
- **References** are judged by this device's state after the pre-save merge; a reference a peer holds only in memory does not protect its blob once the grace period has passed (the app's 2 s autosave keeps that window theoretical).
- **Deleted items.** Deleting an item keeps its refs on the tombstone while it is in Recently Deleted (30 days, 02 §Recently Deleted); a strip (permanent delete or the 30-day sweep) drops them, and the blob is then an orphan whose grace is measured from when it arrived, not from when it lost its last reference, so a long-trashed blob can be deleted at the very next save.
- **Accepted:** in the accepted recover-vs-strip race (§5), the recovered item survives but its attachments can show as Missing on the recovering device once the blob is gone; no separate grace for a just-unreferenced blob.

**Quarantine instead of deletion.** A stale but authentic `vault.bin` (from a provider's version history, or a provider resolving a conflict in favour of an old file) opens normally, and a cleanup judged against it that deleted blobs would delete every blob added since, with the deletion syncing everywhere and no backup of blobs. So:

- **No deletion from `attachments/`.** Cleanup never deletes a blob from `attachments/`. An orphan past the 24 h grace (`ORPHAN_GRACE`) is moved, with a no-replace rename, into `attachments/orphaned/` (0700, created on demand; the blob keeps its 0600 file) under its own name.
  - The directory is inside the package, so it syncs and the symlink/regular-file rules of §2 apply (a symlinked `orphaned/` is refused and nothing is moved).
  - No leading dot, so providers that skip hidden entries still sync it; the name cannot clash with a blob name.
  - If `<id>.bin` is taken there, the lowest free `<id>.bin.<n>` (1-16) is used; past 16 the blob stays in place (logged).
  - `SyncEvent::AttachmentsPruned(n)` counts blobs moved into quarantine.
- **Second grace period** `QUARANTINE_GRACE` = 30 days (matching Recently Deleted): a quarantined file is deleted once it has been in quarantine longer than that, measured like the first grace from `max(mtime, ctime)`; the move refreshes ctime, so the age runs from the move on this device (from arrival on a peer).
  - Each pass restores first, then expires, then quarantines, so nothing is quarantined and deleted in one pass.
  - Expiry removes any entry directly inside `orphaned/` except a directory, aged by its own `lstat`, by unlinking the entry itself: a symlink is never followed, a pipe or socket never opened, a directory never removed or entered (so the special entries that §6 step 4 moves here do not stay for good).
- **Restore:** a quarantined blob whose id the unlocked vault references (live or tombstoned) is moved back (no-replace; a blob already in `attachments/` wins and the quarantined copy expires).
  - **When:** at every cleanup pass, after every unlock (always, also when the pass below is skipped), after a merge that changed our state, after a key re-adoption, after `restore_from`, and by `open_attachment` before it would report the blob missing.
  - `attachment_state` only reports and never rescues (it is called while rendering, and the authenticated move-back could read up to 17 copies of 100 MB there, re-triggered by anyone touching the files).
  - **Which copy:** per id the copies whose size equals the sealed length implied by the reference are tried in copy-number order and the first that authenticates against the reference (every chunk under the reference's key, plaintext discarded, the same check as for conflict-package blobs, §2) is moved back; one that fails stays in quarantine and is logged by path; a wrong-sized copy is never restored (size alone would let a planted junk file be restored and the authentic copy expire). Results are memoised per file and stamp for the session.
  - A right-sized quarantined copy of a referenced id never expires while the blob in place is missing or does not authenticate; a copy the provider has evicted is never downloaded to be checked, so it stays and the attachment reads as Missing until it is downloaded.
  - While locked nothing is restored (references unknown) and a quarantined blob reads as `Missing`.
  - **Stated limit:** when a peer quarantines a blob this device still references and that move syncs in while this device is unlocked and idle, the attachment reads as Missing until the peer merges our file and moves it back, our next unlock, a merge that changes our state, a save that changes our references, or a save at least 24 h after the last cleanup pass (the watcher runs no cleanup for `attachments/` changes; reacting there would put the same check on the poll path; it only raises `AttachmentsChanged`, §3).
- **Skip rule:** the unlock-time pass (not the restore) is skipped when the `vault.bin` being opened replaced, unverified, the last version this process verified, i.e. it changed while locked (`locked_fallback` is set).
  - The next save, or the next unlock over the same now-verified file, runs cleanup normally.
  - A fresh process has verified nothing and runs the pass on its first unlock; quarantine covers that case.
  - Residual: a rollback planted while the app is closed still quarantines on the first unlock, and any later save quarantines against the adopted state; the blobs stay recoverable for 30 days by restoring the newest snapshot (or by a peer's newer state merging in).
  - A local freshness anchor exists: see the `Freshness` paragraph in §8 and 05 §2.3.

### 1.2 Re-sealing attachments on key rotation

`SyncedVault::rotate_key(old: &SecretString, new: Option<&SecretString>, kdf: Option<KdfParams>, now, progress: &mut dyn FnMut(ResealProgress) -> ResealControl) -> Result<RotateOutcome, SyncError>` is the only way the app rotates the vault key. `new = None` keeps the password (plain rotation); `Some` changes it in the same step (01 §3). It runs in four phases:

0. **Password.** `old` is verified first, before anything is read or written (one extra Argon2 run), and a `new` without `kdf`, or a `kdf` without `new`, is refused; a new password needs `kdf` with a fresh salt (02).
1. **Check.** Every reference of the unlocked vault (`attachment_refs()`: live items and tombstones in Recently Deleted, item icon images included) must have its blob in place and downloaded.
   - If any is `NotDownloaded` or `Missing` the call fails with `SyncError::AttachmentsUnavailable(Vec<(item id, attachment id)>)` before anything is written ("rotated" always means everything was re-sealed; nothing is downloaded on the user's behalf here).
   - A vault with unsaved edits is saved first; a blocked or failed save refuses the rotation.
   - `attachments/` and `attachments/orphaned/` must be real directories; they are checked again after the lock is taken, just before the switch (a failure aborts cleanly) and before phase 4 (a failure skips the deletes and counts the blobs as left).
   - Before anything is re-sealed, an item that holds one attachment id more than once (only a key holder's file can carry one; vault-core then refuses the rotation with `ResealRefused`) is repaired by dropping the extra copies, keeping the newest `added_at`, as an ordinary edit saved in phase 1; it stays if the rotation is cancelled or fails, and any refusal of the swap set by core after that is a vault-sync bug, logged and returned as an error.
2. **Re-seal.** For each reference, the blob is opened (authenticated chunk by chunk) and sealed again, streaming, under a fresh reference (new id, new key, new nonces; the same name, size and `added_at` and the old reference's unknown keys, copied by vault-sync) and written as a new blob with the usual atomic write.
   - `progress` is called before each blob with `{ done, total, bytes_done, bytes_total }`, once more at the end with `done == total` (once at 0/0 for a vault without attachments), and may return `Cancel` at any of those calls.
   - A blob referenced by two items is re-sealed once per reference.
   - A blob that fails authentication aborts with `AttachmentTampered(id)`.
   - On cancel or on any error in this phase every new blob this call wrote is deleted and the vault, the old blobs and the key are exactly as before (`RotateOutcome::Cancelled` for a cancel).
3. **Switch.** One core call, `replace_attachment_refs_and_rotate` (02), which swaps every (item, old id, new ref) and rotates the key (changing the password too when asked) as a single all-or-nothing step; then one save.
   - **Merge first.** Just before the switch, inside the save lock, the on-disk file is merged with the OLD key (the read is no-follow and capped like any other): another device's edit that landed meanwhile survives the rotation, and whenever that merge leaves memory holding something the disk lacks the vault is marked dirty; if it changed the SET of attachment references the rotation aborts with `PrimaryChangedDuringSave` (new blobs deleted, key unchanged, the peer's change kept in memory and owed to the next save) and the caller retries.
   - Cancel is not possible once this phase starts.
   - **Failed save.** If the save fails, the in-memory vault is rebuilt from a copy serialised under the old key before the switch (ciphertext, with the old key handle kept beside it and wiped afterwards), the file-tracking state is put back, the new blobs are deleted and the error is returned; the file on disk is the old one; if even the rebuild fails the session locks.
   - **Not confirmed durable.** If the rotated file was renamed into place but could not be confirmed durable, the rotation stands: `Rotated { durable: false }`, every old blob is kept, a `SyncEvent::Error` is emitted, and until the next successful save a power loss can bring back the old file, which opens with the old password.
   - **Unsupported directory fsync.** A volume whose directory fsync is unsupported (§2 step 5: ENOTSUP, EOPNOTSUPP, EINVAL and ENOSYS, which the standard library reports as `Unsupported` and `dir_sync_ignorable` ignores with the others) counts as durable here as for every save: the rotation reports `durable: true` and phase 4 deletes the old blobs (accepted: keeping blobs of the old key on such volumes for good would defeat the rotation, and no save there can be confirmed any better).
4. **Remove the old blobs.** After the save succeeded, every old blob is deleted from `attachments/`, together with any quarantined copy of its id under `attachments/orphaned/` (a deliberate exception to §1.1's "cleanup never deletes a blob": these are the files the old key can open, and removing them is the purpose of the operation).
   - Only regular files whose id the saved vault does not reference any more are deleted (the referenced set is recomputed after the save); the save's usual cleanup pass is held back until the deletes are done.
   - A blob that could not be deleted, or whose quarantine folder could not be listed in full, is logged by path and counted, per distinct blob, in `RotateOutcome::Rotated { resealed, old_blobs_left, durable }`; such a blob is an orphan and follows §1.1 from then on (quarantine, then deletion after 30 days), and nothing retries the delete.

The whole call holds the save lock from phase 2 on, so no other process writes the vault meanwhile.

**Other devices** see a rotated key (`KeyRotatedOnDisk`), re-unlock with the password, and find the new references; the deletions of the old blobs reach them through the provider, and a peer that re-uploads an old blob only creates an orphan there. An attachment a peer added concurrently arrives by merge after its re-unlock with its own fresh key and needs no re-seal.

**Snapshots** in the local backups folder (§4) are not rewritten: they still open with the old password and still name the old blob ids, which do not exist any more (their attachments show as Missing after a restore, as for any old backup, §4).

**Cost:** every blob is read and written once (up to 100 MB each) and re-uploaded by the provider.

**Stated limits** (from the whole-item rules of §5; accepted with the owner's choice to delete the old blobs at once): the swap restamps every item that holds an attachment, and the merge treats that as an edit.

- Against changes another device has NOT YET SYNCED when the rotation runs (it need not be unlocked):
  - a peer that removed an attachment finds it back under its new id (its marker names the old id);
  - a peer's delete of such an item is undone (the item is live again on both), and a peer's permanent delete brings the tombstone with its content back into the trash until the retention window ends;
  - where a whole-item rule takes the PEER's version (for example the peer edited an item we had in the trash, or deleted or recovered it with a later stamp), that version carries the OLD reference, whose blob phase 4 deleted, so the attachment reads Missing and its content is gone unless a copy of the blob exists outside the package.
- Each rotation also writes one removal marker per attachment: past 64 on one item (65 attachments, or 33 rotated twice) the merge cap of §5 drops markers and a third device still holding old references can bring some back for good.
- Rotate when the other devices are synced and locked.
- A rotation raises `key_epoch` (01 §2), so an honest device still on the old key that changes its slots afterwards does not bring the old key back; it is still not revocation (01 §2), and the UI must not promise it while another device has not yet taken the rotated file.

**Recently Deleted and backups:** snapshots are byte copies of the vault file, so an item in the trash is inside any snapshot taken during its window and comes back *into the trash* when that snapshot is restored; after the window it is stripped from the file and absent from later snapshots. Snapshots are not scrubbed.

**Limitation: attachments are not backed up.** Snapshots copy only the vault file. Restoring a backup may yield references whose blobs are gone; those show as `Missing`. Blobs orphaned within the last 30 days come back from quarantine on restore. Attachment size cap 100 MB per file.

**Provider label** (pure classifier in vault-sync `cloud`):

- Under `~/Library/Mobile Documents/` is iCloud Drive.
- Under `~/Library/CloudStorage/<Prefix>-…`, the provider is the segment right after CloudStorage, cut at its first `-`: Dropbox, OneDrive, GoogleDrive shown as "Google Drive", Box, otherwise the raw prefix.
- `~/Dropbox` or `~/Dropbox (<team>)` is Dropbox.
- Otherwise iCloud Drive if `NSURLIsUbiquitousItemKey` is true, else "Local folder".
- Path rules come first because File Provider folders also report ubiquitous.

## 2. Writing — `SyncedVault::save`

```
1. bytes = vault.serialize()
2. write bytes to <name>.vault/.vault.bin.tmp-<rand>   (O_CREAT|O_EXCL, mode 0600)
3. fsync(tmp)
4. bind-check, then rename(tmp, <name>.vault/vault.bin)   atomic on APFS / HFS+ / ext4
   the tmp handle stays open; lstat(tmp path) must match the
   handle's (dev, ino) or nothing is renamed (`UnsafePackageEntry`). When a primary exists, the
   rename replaces it only if its (dev, ino, size, mtime) still equal what the pre-write merge read
   (`Mode::ReplaceIf`); when only (dev, ino) differ, a (size, blake3) match of the current bytes
   counts as unchanged (SMB/FUSE mounts and iCloud same-bytes rewrites renumber inodes). A mismatch
   is `PrimaryChangedDuringSave`: `save` re-reads, re-merges and tries again, up to 3 attempts in total, then returns
   the error with the vault still dirty; the app treats it like a busy lock (friendly message, one
   scheduled retry). Residual: the microseconds between the checks and rename(2); macOS has no
   compare-and-rename.
5. fsync(package dir)                              ignore ENOTSUP/EOPNOTSUPP/EINVAL/ENOSYS (unsupported); any other error → Err, vault stays dirty
6. record (mtime, ctime, inode, size, blake3(bytes)) as `last_written`   (mtime+size alone misses a same-size write within one timestamp tick on coarse filesystems)
7. maybe_backup(bytes)                             §4
```

**Blob publication is authenticated:** a blob copied from a conflict package (with or without a `vault.bin`) is published only if its length equals the sealed size computed from the reference and every chunk authenticates under the reference's key while it is copied (plaintext goes to a sink, never retained); a bad blob is skipped with a warning and nothing is written.

- An existing blob of ours that authenticates is never replaced; one that does not is moved into quarantine and replaced by the package's authenticated copy (§6 step 4).
- Blobs published by a build without this check are not re-verified; the reader's AEAD check and orphan cleanup remain the backstop.

**Watcher bounds:**

- The signal channel is bounded (1024, non-blocking sends); a full channel drops the signal and sets a rescan flag honoured by the next poll.
- The candidate queue is deduplicated and capped at 256 (overflow → rescan flag and one log warning per episode; no `SyncEvent`, since nothing needs the user's attention).
- A poll processes at most 8 candidates; the rest wait for the next poll, so one-shot callers (`vault sync`) loop on `poll()` until it returns 0.
- Directory scans page, so every candidate is eventually seen.

**Backlog bounds.** A sync-folder writer who plants thousands of junk copies, or simply a very large folder, does not stall lock, unlock or the poll; nothing is lost, and no list is unbounded or walked quadratically. Small folders are not affected by any of these bounds.

- The list of copies pending while locked and the map of unreadable copies are keyed and capped at 256 each (one warning per episode).
- Only UNREADABLE copies take a slot in that map, so a readable copy of our vault is always merged whatever junk surrounds it.
- An unreadable copy beyond the cap is neither remembered nor reported until there is room, when one rescan finds it (so §6 step 1's "emit `UnreadableConflict` once" holds for the first 256; a junk file that stays unreadable keeps its slot, so unreadable copies beyond 256 may never be reported: accepted).
- `lock` drops the session, vault and key, FIRST and does this bookkeeping afterwards.
- An unlock processes at most 8 pending copies and hands the rest to `poll` through the same queue (each copy still reported once, when it is processed; without a watcher they stay pending, capped, for the next unlock).
- Putting hidden `.merged-` leftovers back (§6) carries the next free `vault N.bin` across leftovers instead of searching from 2 each time, looks at most 512 leftovers per pass and runs another pass at the next poll only if it put one back (past `vault 1000.bin` a leftover stays hidden and is reported).
- A rescan keeps its directory iterator open across pages (one descriptor, closed by `stop_watching`), so each folder is listed once per rescan instead of once per page, an entry created during a pass is picked up by its own event, and a rescan requested during a pass runs after it.
- The per-sibling memories are capped at 256 each too:
  - the reports already made per sibling (`ForeignVault`, unmergeable, key offers). Foreign vaults have a budget of 256 of their own, so planted foreign vaults never take the room of our vault's offers and errors, and an offer is not dropped by a rescan while its bytes are unchanged. `vault sync` exits "not converged" while any of these caps has left a copy unremembered (`candidates_over_cap()`);
  - the kept copies (§6 "Generic");
  - the packages waiting for blobs.
- Past a cap a sibling is not remembered (one warning per episode) and is found again by its next event or by one rescan once that map has room, as for unreadable copies: a foreign vault or unmergeable copy is not reported, a kept copy is still merged (nothing is lost) but `ConflictAbsorbed` comes only if the merge changed ours, and a package waiting for blobs stays in place unreported, its merge report kept for the event that finds it.
- A poll (and an unlock's or re-entry's pass over copies) emits at most one `ForeignVault` for siblings: the event names no sibling, so further foreign siblings in the same poll are remembered as reported without an event.

**Before-write hook:** `SyncedVault::set_before_write(Option<BeforeWrite>)` with `BeforeWrite = Box<dyn FnMut(&mut UnlockedVault) -> bool + Send>`.

- **When it runs.** vault-sync calls it on the unlocked in-memory vault right before every write that serialises it: inside each dirty `save` attempt after the pre-write merge and before the size check and serialisation (app saves, merge write-backs, conflict absorption, the rewrite after unlock), and in `lock` before the Unsaved backup.
- **When it does not.** It never runs on reads or polls with nothing to write, on a clean save, while locked, on `create`, or on a `restore_from` that ends as `RestoreOutcome::Replaced` (which writes the backup bytes as they are).
- An ordinary restore (`Restamped`, §4) is a normal save and runs the hook once, after the restore was applied (backup-trash items come back with a new window, so the hook's trash sweep does not strip them).
- The hook stamps its own changes through core APIs and returns whether it changed anything; a change is carried by the write that follows and does not mark the vault dirty; `SyncEvent::Merged` reports describe the pre-hook state.
- Policy stays with the caller: the app installs the 30-day Recently Deleted sweep (`expire_deleted`, guarded by a due check so a clean vault is never restamped) at open/create and again after unlock, so content a peer's file brings back past its window is stripped before vault-sync's own write-back reaches disk.

**Not following links (D-1):**

- Every file the package opens (`.lock`, `vault.bin`, backups, blobs, conflict-copy sources) is opened with `O_NOFOLLOW` and must be a regular file after `fstat`; a symlink or special file is `UnsafePackageEntry`, never a silent fallback (a symlinked `.lock` must not degrade to the no-lock path).
- The local `<vault id>` backups folder (§4) and `attachments/` must not be symlinks.
- The package directory itself is resolved once at `open` (documented), and its identity is checked before every write (next paragraph).
- Directory components are still path-checked, so a same-uid process that swaps a directory between check and use can race; that is the accepted residual.
- The backup viewer reads backups through the same no-follow reader (`vault_sync::read_package_entry_capped`); a symlink or a directory in the backups folder is not listed (entries are regular files only, §4).

**Package folder identity.** A package folder renamed away under a live handle, with another folder or a symlink put at its path, does not receive the next save.

- `create` and `open` record the folder's (device, inode) from a no-follow `lstat`, and before every write into the package the path is checked again: each save attempt (before the lock is taken, so not even `.lock` is created), `restore_from`, `rotate_key` (before its lock, before each blob re-seal, and before phase 4, where a failure skips the deletes and counts the blobs as left), `add_attachment` and `repair_package`.
- A path that is missing, a symlink (even one that points back at the original), not a directory, or a different (device, inode) refuses the write with `SaveBlocked::ForeignVault` (the error, `SyncEvent::SaveBlocked` once at detection and once per refused save, `save_blocked()`); nothing is created in the replacement, the vault stays dirty, and `lock` still keeps the edits as an Unsaved copy in the local backups folder.
- While the folder is replaced:
  - `poll` reports it once and does not read the replacement;
  - an unlock opens the copy the handle already holds (for a handle that never unlocked, what `open` read) and takes no first snapshot, cleanup or "primary missing" note from the replacement;
  - stale-temp pruning, orphan cleanup, quarantine moves and putting `.merged-` leftovers back are skipped;
  - blob copies from a conflict package are refused (reported as `SyncEvent::Error`);
  - conflict candidates are held back, because the moved-away original itself shows up as a sibling `*.vault`, and are processed once the folder is back.
- The block clears by itself when the original folder is found at the path again: at the next save or poll, and `save_blocked()` checks live (one `lstat`) while it is set.
- Not anchored to a directory handle: the moment between the check and the write stays open.
- Stated limit: on a network share the server supplies the inode and the device number can change on a remount, so a reconnect may block saves until the vault is opened again (accepted).
- `SyncedVault::package_replaced(&self) -> bool` is true exactly while `save_blocked()` reports `ForeignVault` because of the folder (never for the file-based block, which takes precedence), with the same live check, locked or unlocked, and no event; the app uses it to choose the strip's text (05 §2.3).

**User-chosen source files.**

- `open_user_file(path) -> Result<(File, u64), SyncError>` opens a file the user picked (an attachment to add, an icon image, a QR image) once, without following a final symlink and without blocking, accepts only a regular file after `fstat` (a symlink, FIFO, device, socket or directory is `SyncError::NotARegularFile(path)` at once), and returns the length from the open handle, so callers check and read the same object; later reads through the handle block normally.
- `read_user_file_capped(path, cap) -> Result<Zeroizing<Vec<u8>>, SyncError>` reads such a file whole: over `cap` it is `SyncError::FileTooLarge { path, len, cap }` before any read, and a file that grows while it is read is an I/O error.
- Callers open the file before they take the vault.
- `add_attachment` with a reader that yields more or fewer bytes than `size` leaves no blob, no temp file and no reference.

**Unstamped header.** When a vault whose header has never been stamped (`slots_modified_at` absent) is unlocked through a key slot (`unlock_with_kek`, Touch ID), saving is refused with `SaveBlocked::PasswordUnlockRequired` (event `SyncEvent::SaveBlocked`, error `SyncError::SaveBlocked`, also reported by `save_blocked()`) until one unlock or verification with the master password, or a restore; the first save after that stamps the header.

- A verification with the master password inside such a session, the unlock a restore makes there, and the first phase of `rotate_key` do not merely lift the block: the session is switched to the vault the password just opened, which holds the slots of the file's header (the key slot the session came in through included, so Touch ID stays enabled), with the session's unsaved edits merged into it (dirty only if it was, or if the merge changed something; no event, no second Argon2 run).
- Slot changes made during the blocked session are dropped with it, since a header without the stamp is never adopted.
- Lock still keeps unsaved edits as an Unsaved backup, and orphan cleanup does not run at that unlock.

**Directory passes are capped.** Each directory pass on the save path (the local backups folder, `attachments/`, the quarantine folder, the stale-tmp scan) reads at most 10,000 entries; entries beyond that are skipped for that pass with a path-only warning, and a partial listing never deletes more than a full one would.

**Save lock.** A dirty `save` holds an exclusive advisory lock on `<name>.vault/.lock` (flock) for its whole duration (pre-write merge read through rename, directory fsync, backup, orphan and tmp prune), and `open` takes a shared lock around its read of `vault.bin`, so two processes (the app and the CLI, or two CLI commands) cannot interleave a read-modify-write and lose items.

- The lock wait is 10 s (`SaveLockTimeout`, nothing written); test builds may shorten it process-wide through the hidden, `test-support`-gated `shorten_lock_timeout_for_tests`, which can only lower it, and production code has no override.
- On volumes that do not support locking (ENOTSUP/ENOLCK) or where the lock file cannot be created for permission reasons, the save proceeds without the lock; concurrent writers are then unprotected (accepted).
- "Locking unsupported" warns once per process; a lock file that cannot be opened for permission reasons warns on every save.

**Directory fsync.** Step 5 ignores only ENOTSUP/EOPNOTSUPP/EINVAL/ENOSYS from the directory fsync; any other error is surfaced and the vault stays dirty.

**No-replace rename.** A native no-replace rename (`renameatx_np(RENAME_EXCL)` via `rustix`) is used for backups, for blobs copied from a conflict package and for quarantine moves in and out of `attachments/orphaned/`, with the hard-link fallback only where that is unsupported; `add_attachment` writes its new blob with a plain atomic replace, as ids are random.

**Size caps.** Reads of `vault.bin` are capped (64 MiB) and refuse larger files with a typed error before parsing. Writes are capped the same way: a save, restore or backup whose sealed bytes exceed 64 MiB is refused with `VaultTooLarge { bytes, cap }` before any temp file is written; the file on disk is unchanged and the in-memory vault stays dirty; merge write-backs and conflict absorption are refused the same way and never mark the primary corrupt.

- A lock whose unsaved state exceeds the cap writes no Unsaved copy (`LockOutcome::Unpreserved`).
- The app shows the refusal as a persistent warning and does not retry it; the editor caps each field at 1 MiB (05 §2.3) so users do not reach it.
- An oversized `vault.bin` written by an older build is still treated as corrupt (accepted).

**Never write in place. Never truncate-then-write.** If step 4 fails, delete the tmp and surface the error; the old file is intact.

## 3. Watching and reacting to external changes

**Watcher:** one `notify` recursive watch on the package's PARENT directory with no initial tree scan, debounced 500 ms (a second watch would restart the FSEvents stream).

**Classification:**

- the package dir or `<name>.vault/vault.bin` → primary changed;
- `<name>.vault/attachments/<32 lowercase hex>.bin` → `SyncEvent::AttachmentsChanged` only (see below; it does not count as poll work, so it never clears the app's waiting-for-cloud state);
- the rest of `<name>.vault/attachments/**` (including `orphaned/`), `backups/**` and tmp files → ignored;
- sibling `X.vault/` packages, `X.vault/vault.bin`, `X.vault/attachments/*` (a late blob re-triggers a deferred package move), and `<name>.vault/vault*.bin` files other than `vault.bin` → conflict candidates (§6);
- deeper paths ignored.

**Names** are compared normalisation-insensitively (each component folded to NFC on both sides, including the stored package and parent paths) because providers may deliver NFD spellings; nothing is renamed on disk, and filesystem operations always use the spelling the event or caller supplied. Accepted edge: on a volume that keeps NFC and NFD names as distinct files, a sibling that differs only by form is treated as our own package.

**Attachment changes.** A change to `<name>.vault/attachments/<32 lowercase hex>.bin` (directly there, not `orphaned/` or a temp file) causes no merge and no cleanup; it sets a flag that `poll` turns into one `SyncEvent::AttachmentsChanged` (coalesced per poll, unlocked only, also raised when the watcher reports lost events), so a blob that arrives after its `vault.bin` is shown without a change to the vault (providers deliver the files of a package in any order).

- The app marks its icon cache dirty and re-reads attachment states on it, with no toast.
- One exception: a conflict package that is waiting for a blob (§6 step 4) records the id it waits on, and a change to exactly that blob of ours re-checks that package; the re-check counts as poll work only if it merged something new or the package stopped waiting, and a change to any other blob still reads no package.

On a debounced event for `<name>.vault/vault.bin`:

```
1. stat the file. If (mtime, ctime, inode, size) == last_written → ignore (our own write echoing back).
2. read bytes. If blake3(bytes) == last_written.hash → ignore.
3. parse → LockedVault. If parse fails → emit SyncEvent::CorruptOnDisk, do NOT overwrite, keep in-memory state.
   (except a version label above ours or below ours, which is a save block and never damage: the paragraph "An older main file" below)
4. If vault_id != ours → emit SyncEvent::ForeignVault, ignore.
5. If app is locked: emit SyncEvent::ChangedWhileLocked; on next unlock, unlock the on-disk version (it's authoritative while we hold nothing dirty).
6. If app is unlocked:
   a. unlock on-disk copy with cached vault_key (LockedVault::unlock_with_key, core exposes this for sync only, behind a `sync` feature)
   b. report = ours.merge_from(&theirs)
   c. if report changed ours → save()   (which writes the merged result back; the other device will merge it idempotently)
   d. emit SyncEvent::Merged(MergeEvent { report, peer }) — `peer` is the external file's Freshness before the merge
   e. if ours has anything the on-disk copy lacks (an item, a newer field, a tombstone) → save() as well. Without this write-back two devices never converge when only one side changed. Side effect: unsaved edits can reach disk before the autosave timer.
   f. if b or e fails (a merge refused: core refuses only another vault id, which step 4 excluded, so no honest file opened with our key gets here) → SyncEvent::Error and the session stands in a key mismatch (SyncEvent::KeyMismatch): the file is already recorded as seen, so without that the next save would write over it unmerged; the password unlock merges it with the password
```

Before every `save`, re-read the primary and merge it in (pre-write merge), so a save can never clobber a change that landed between the last watcher event and now. If the on-disk file has a newer `FORMAT_VERSION` (strictly above ours; version 0 is corruption and takes the step-3 corruption path), an older one (1 to 4, below) or a different `vault_id`, the save is refused with `SyncEvent::SaveBlocked{NewerVersion | OlderVersion | ForeignVault}` and the in-memory state is kept.

**An older main file** (01 §1). This build reads format 5 only, so a `vault.bin` whose prefix says 1 to 4 (`is_older_format`) parses as `UnsupportedVersion(v)`. The sync layer treats it exactly like a newer one and never like damage: saving is blocked, `SaveBlocked::OlderVersion(v)`, where `v` is only what the unauthenticated label claims.

- **Where it is seen.** Wherever the primary is read (a watcher event, `poll`, the read of an unlock, the pre-write merge of a save, a refused save), the block is set and reported once as `SyncEvent::SaveBlocked(OlderVersion(v))` when it is first seen (a file that keeps firing events is not reported again; each refused save also returns `SyncError::SaveBlocked` and repeats the event, as for a newer label), without `CorruptOnDisk` and without scheduling a rewrite.
- **Never written over.** The file is never overwritten, renamed, deleted, healed from the session or replaced by a restore: `save`, a password change, `rotate_key` and `restore_from` return the block and write nothing to the main file (a refused restore may still keep the session's own unsaved state aside as an Unsaved copy, §4 Restore), and `restore_from_with(ReplaceUnopenable)` does too, locked or unlocked (that opt-in replaces a file that does not OPEN; an older file is not that), as does the unlock card's restore.
- **The session** keeps running on its in-memory state; `lock` keeps unsaved edits aside as an Unsaved copy (§4), as for any save block; a handle that was locked when the older file arrived keeps the last copy it verified, so its next unlock opens that copy and the session is save-blocked from the start (as for a newer label; the app shows the older-version card instead of a password field, 05 §2.2).
- **Lifting.** The block lifts when a valid format 5 file of this vault is read again.
- Version 0 stays damage (step 3).
- **Fresh open.** A fresh `open` of a package whose primary says 1 to 4 fails with `UnsupportedVersion(v)`, the label as read, and `vault.bin` is left as it is (the empty `.lock` that every open creates for its shared lock may appear).
- **CLI.** The CLI prints one line for such a file from every command that opens a vault (all but `init`, which refuses an existing path, and `gen`): `this vault uses format version <v>, which is no longer supported (this build reads version 5)`, and exits 1; `vault sync` reports a save block as `save blocked: <that sentence>; not overwriting it`; nothing is written.
- **Other files.** Backups, conflicted copies and sibling packages labelled 1 to 4 are not formats this build reads either: they are unreadable copies (§4 "Backups are not trusted by name", §6 step 1).
- **The size cap does not override the label:** a main file larger than the 64 MiB read cap whose 10-byte prefix carries the magic and a label 1 to 4 or above 5 is the same save block, read no further than that prefix, never damage and never rewritten, and every restore refuses over it with the same block; past the cap, a wrong magic, label 0 or label 5 stays damage.
- **No attachment blob is written while the main file is in a version this build does not read:** while `OlderVersion` or `NewerVersion` is set, `add_attachment` returns that `SyncError::SaveBlocked` before anything reaches the package, since no save of the session would reference the blob; `PasswordUnlockRequired` does not stop it (the password unlock lifts it and the next save references the blob).
- **Consequence, stated plainly:** a format 5 file whose label was changed to 1 to 4 (by damage, or by someone with write access to the folder) is not "healed" from the session (§8 "Tampering versus a change elsewhere"): it blocks saving until the file is put right (a valid format 5 file of this vault arrives or is put back), exactly as a label above 5 does.
- A vault really at 1 to 4 must be opened once with the last build that reads those formats (commit `bc31ec9`), which upgrades it, before this build can open it.

Merge is idempotent and commutative, so a ping-pong between two devices converges in one round trip each.

While the app holds unsaved edits (dirty, before `save`), step 6 still runs — the merge brings in the external change under the user's uncommitted edit, and the next `save` writes both. There is no "discard your changes" dialog.

## 4. Backups — `maybe_backup`

Policy, evaluated on every `save`:

- **When.** Take a snapshot only when automatic backups are enabled, a backups root is set, and the newest snapshot of this vault in the local folder is at least **1 hour** old or none exists ("once an hour", nothing else).
  - `backup_now` and the pre-restore copy ignore the enabled flag and the hour, and count towards it.
  - A merge write-back is a save like any other.
  - A failed snapshot is tried again by the next save.
  - If the folder cannot be listed, only this session's own snapshot counts, so a listing error cannot cause a snapshot on every save; future-dated names never suppress one.
- **First snapshot at unlock.** One exception to "on `save` only", so that a vault never edited on this Mac still has a backup here (without one the unlock-screen restore of the L-47 paragraph has nothing to offer). It is not a "backup at every unlock": it fires only while this Mac holds no snapshot of the vault that authenticates under the session's key.
  - **Armed** by a successful unlock from locked (password or key slot) that read and opened the file on disk, not the verified copy over a tampered file, with the vault clean and saveable (no key mismatch, no save block, no password-unlock requirement, primary present).
  - **It runs once**, when automatic backups are on and a root is set: at the end of the unlock, or at the next `set_backups_dir` before the next lock (the app sets its root after the unlock, so it runs there, on the caller's thread); a lock drops it, and `set_backup_enabled(true)` alone does not run it (enabling backups in Settings waits for the next unlock).
  - **Check.** The folder's header-validated snapshots are tried newest first through the retention cache, within the 512 MiB budget and at most 64 candidates; the first that authenticates under the session key ends the check with nothing written; Unsaved and damaged copies never count.
  - **Write.** Only when the folder definitely holds no authenticating snapshot, and `vault.bin` still hashes to the bytes the unlock verified, those exact bytes are written by the automatic-snapshot path (same name, 0600, no-replace, `BackupTaken`, retention afterwards).
  - **The 1-hour rule.** It does NOT count for the 1-hour rule within the session that wrote it (the handle remembers that file and the rule skips exactly it; after a restart it is an ordinary snapshot), so the first save after the unlock still takes its own snapshot, which holds the first edit: a Mac is never worse protected than without this rule; retention prunes the unlock snapshot in favour of the save's only when the save's holds everything it holds.
  - Unknown means no snapshot: a listing error, more than 10,000 entries, or candidates left unchecked by the budget.
  - A failed write is `BackupFailed`, retried by the hourly rule at the next save, and never fails the unlock.
  - Not at `create`: a new vault gets its first snapshot at its first saved edit or its next unlock.
  - After a key replacement the earlier snapshots stop authenticating, so one snapshot under the new key is taken at the next unlock (intended).
  - The CLI shares the rule: the first command that unlocks a vault without such a snapshot writes one.
  - Cost: a listing, one authentication of the newest snapshot (memoised for the session), one re-read and hash of `vault.bin`, one write.
  - Known edge: a vault whose header exceeds the 16 KiB backup header check (about a hundred slots; the L-27 case) gets one such snapshot per process, as it does per first save.
- **Location:** `set_backups_dir(Some(root))`; vault-sync uses `<root>/<vault id>/`, created on demand (folders 0700, files 0600; an existing id folder with looser bits is tightened, the caller's root is not changed).
  - A symlinked id folder is refused as `UnsafePackageDir`; entries are regular files only and no symlink is followed.
  - Listed names are `<any name>-<stamp>[-unsaved][-N].vault.bin`, read from the end, so backups made before a package rename still list.
  - The `<name>` part of a backup file name is the package name cut to at most 197 bytes (on a character boundary, never inside a combining sequence; `vault` if nothing is left), so the longest name, with `-unsaved`, a `-1000` suffix and the writer's temp name, stays within 255 bytes; a cut name behaves like any other and need not be unique.
  - With no root set: no automatic snapshot (silent), `backups()` is empty, `backup_now` returns `NoBackupsDir`, `lock` with unsaved edits returns `Unpreserved(NoBackupsDir)` and still locks, `restore_from` and `delete_backup` return `NotABackup`.
  - Two packages with the same vault id share one folder (same vault).
  - The app gives a vault that is not set up on this Mac (05 "foreign vault") a separate root, `backups/other/`, so a foreign file carrying the owner's vault id cannot list, restore into or prune the owner's backups.
- **Backups are not trusted by name**: an entry counts as a snapshot only if its prefix and plaintext header (at most 16 KiB of header: vault-sync's own `backup::MAX_HEADER_LEN`, not vault-core's 1 MiB constant of the same name, 01 §1; a larger header, past roughly a hundred slots, never validates; no symlink followed, nothing decrypted) parse as a supported vault with this vault's id (`BackupInfo::validated`; kept for the local folder: it is cheap and guards against a wrong folder).
  - **"Supported" means format 5** (01 §1). A backup labelled 1 to 4 (or 0, or above 5) is never validated: the app's list, which shows validated entries only, does not show it; `backups()` returns it after every validated entry, like any unvalidated one; `restore_from` refuses it with `UnsupportedVersion(v)` and changes nothing; it takes no retention slot, never satisfies the hourly rule, never counts as an Unsaved copy that already holds the edits, and is never pruned. A vault whose backups were all taken below 5 therefore has none this build can restore from.
  - Only validated snapshots take a retention slot or satisfy the 1-hour rule (at most 64 headers checked per save); unvalidated entries are never deleted and are listed after every validated one.
  - **Three tests before a deletion.** Deleting a snapshot S requires every snapshot that displaces it (its bucket holder, or every monthly keeper for the cap) to pass three tests, so that an authentic old copy, or a copy of the current file, planted under another date cannot evict the genuine snapshots:
    - it is not newer than its own name says (its authenticated newest item stamp and slots stamp are no later than the time in its file name plus one day; a snapshot from a peer whose clock ran ahead simply stops displacing others until real time catches up);
    - it is not older than S (at least as new on each of newest item stamp, slots stamp and record count, tombstones included, a missing stamp counting as older than any present one and a tie as not older; S's values are read from its plaintext, and an S that does not parse is kept);
    - it authenticates fully under the current vault key (at most 512 MiB read per pass, results memoised per file and stamp for the session; the rule is applied per snapshot: one whose holders include a file that fails, or that the exhausted budget could not check, is kept this pass, while snapshots whose holders all authenticate are still deleted; a locked vault deletes nothing).
  - The listing, the restore picker and the 1-hour rule use only the header check.
  - Snapshots sealed under a since-rotated key therefore stay listed and restorable with the password but are never pruned, bounded by the retention set at rotation time (about a hundred files).
  - A copied header with a forged body lists as a backup and fails at restore.
  - When the local folder holds more than 10,000 entries, retention is skipped for that pass.
  - Residual: an authentic older copy of this vault under a newer name, or a copied-header plant, holds off hourly snapshots for its hour.
  - Stated limit of the not-older rule: after a restore of an older state, snapshots taken before the restore that hold more records or newer stamps than the restored file are kept until the vault catches up, which may be never; the growth is bounded by the snapshot set that existed before each restore.
  - A snapshot this session wrote counts as validated for the hourly rule and for retention while its file is unchanged (full stamp, inode and ctime included), and the time of the newest one feeds the hourly rule directly, so a file whose header exceeds the 16 KiB check cannot make every save write another snapshot (L-27; after a process restart such a file costs one extra snapshot per launch).
  - Residual: a copied-header file with a forged body that sits in a retention bucket is a holder that never authenticates, so the authentic snapshots it would displace in that bucket are never pruned and the plant itself is never removed; growth is the snapshots of those buckets until the user deletes the plant from Settings.
- **Authority needs the session's key** (the folder is named by the plaintext vault id, so two files with one id and different keys can share it, which the CLI does for every package).
  - While unlocked, a snapshot counts for the 1-hour rule, takes part in retention, displaces or is pruned only if it authenticates under the session's vault key; same-id files under another key in the folder have no effect and are never pruned (this includes the user's own snapshots from before a key replacement).
  - `validated` in the listing stays the header check, so those still list and restore with their own password.
  - Nothing is pruned while locked.
  - The authentication cache is tied to the key.
- **Displacement.** A holder displaces a snapshot S only if merging S, opened under the session key, into the holder changes nothing: no item added, updated or deleted and the header not taken.
  - The test is per field (`lock` and restore ask more of an Unsaved copy, see "Unsaved copies" below); a holder whose tombstone is newer than S's live item still displaces S (a later delete).
  - Otherwise the snapshot is kept until the vault catches up, which after a provider rollback may be never.
  - Cost: S and each holder are fully decrypted from the per-pass read budget (512 MiB; holders stay open, in memory only, until the pass returns; S is opened again at each pass).
  - The records come from snapshots that already authenticated, are cached per pass and paid from the per-pass read budget; past the budget the snapshot is kept.
- `backup_now` and automatic snapshots write only this session's state: while unlocked, a file that opens with its key, after a save if needed; while locked, only the file it last verified (a process that never unlocked cannot back up). Another vault's file is refused. Only bytes this session wrote count as validated without a header check.
- Snapshot = copy of the exact bytes just written, named `<name>-<UTC ISO8601 with - instead of :>.vault.bin` inside the local folder (`-2`, `-3` suffixes within the same second; `-unsaved` for Unsaved backups).
- **Unsaved copies** (`lock` or restore while edits could not be saved) go to the same local folder, kind `Unsaved`; retention never prunes them, and growth is bounded by the covering rule (a new copy only when no existing Unsaved copy already holds the edits).
  - **Covering rule.** An existing copy holds the edits only when it has the same slots, holds every item of the live vault, tombstones included, equal in every part (values, stamps, device id, history, attachment references, removal markers and `created_at`; vault-core `merge::item_eq`), and merging the live vault into it changes nothing.
  - "merging changes nothing" alone is not enough: it also holds when the copy carries a NEWER, different value for a field, which wins the merge, so `lock` would report the edit as kept while no copy holds it (only password and PIN losers reach history).
  - The same check serves `lock` and the pre-restore copy.
  - A copy with equal values under other stamps does not count, which costs one more file and never an edit; a copy just written always counts at the next check, so repeated locks do not pile up copies.
  - There is one place, and when it cannot be written (`NoBackupsDir`, a symlinked id folder, a full disk) the outcome is `Unpreserved` with the cause, the vault still locks and the edits are lost.
  - The app moves copies an earlier build left in `~/Library/Application Support/<bundle id>/unsaved/<vault id>/` into this folder (hard link then remove, never overwriting).
- Retention (run after each snapshot):
  - keep all from the last 24 h
  - keep one per day for 30 days
  - keep one per week for 12 weeks
  - keep one per month forever (cap 36)
  - delete the rest
- Settings expose: enable/disable, the retention multiplier (0.5×–4×, shown to the user as the daily tier in days: 15 / 30 / 60 / 120, 05 §Settings), and a "Back up now" button. The multiplier scales every tier: the keep-all window (24 h × m), the daily (30 d × m) and weekly (12 w × m) tiers and the monthly cap (round(36 × m)); it is a per-device setting over that device's own folder.

**Restore** (phase 2 UI): open a backup read-only in a second window with the same password (layout in 05 §2.3 "Backup viewer"); user can copy items across, or "Replace current vault with this backup" (which first snapshots the current file and writes the in-memory vault, when it is dirty or its saved state is not on disk any more (key mismatch, save blocked, missing primary), to an `Unsaved` backup, as `lock` does; if that Unsaved write fails, the restore is refused and nothing changes).

**A restore is a change made now.** `restore_from` restamps the backup's content into the current vault (02 `restore_content_from`): each item under a stamp of its own, `max(now, newest stamp of that item in either file + 1)`, saved by the normal path under the current key and header, so a backup never brings back an old password or key.

- **Order**, all under the restore's own package lock: the Unsaved copy when needed and the pre-restore snapshot, a merge of the file on disk, the core restore, an immediate save (still merging first), then the quarantine pass.
- Items not in the backup move to Recently Deleted; every item in the trash afterwards starts a new 30-day window, and it beats a permanent delete a peer made before the restore.
- Merging with any state stamped before an item's restore stamp keeps the restored item; later changes win as usual.
- **Stamps that take no part.** The stamps of history entries and of deleted-history markers take no part in the restore stamp or in the `RestoreStampExhausted` refusal: the stamp is taken over the item, attribute, field, field-marker and attachment stamps only; an item the backup lacks is trashed at the restore stamp; the reported stamp counts only stamps the restore wrote.
- The value a restore replaces is recorded under its id at the restore stamp, as the newest entry of its field, with no stamp walk (02 `restore_content_from`).

**A file that lands during the restore is kept too** (providers do not honour the package lock): from just before the restore's merge read until its save ends, every read of `vault.bin` whose bytes differ from the last pre-restore copy is first written as one more automatic snapshot, from the very bytes that are then merged, when it opens with our key (at most one at the merge read and one per save attempt; they count for the hourly rule and retention like the first copy).

- If that snapshot cannot be written at the merge read, the restore is refused with nothing merged; if it fails inside the save, the outcome is `saved: false` and the late file stays on disk.
- After such a `saved: false` the guard stays armed: until the next save that is confirmed durable, a lock or another restore, a read of `vault.bin` that differs from the last pre-restore copy is still snapshotted before it is merged.
- It gets one attempt: if that snapshot cannot be written either (the backups folder is still broken), `BackupFailed` is raised once, the guard is dropped and the file is merged and saved as an ordinary change, so a broken backups folder never blocks saving.
- Stated residual: in that double failure the late file is overwritten without a copy of it.

**Trust:** vault-sync passes only a backup it unlocked itself and has not merged or changed, read from a regular file (never a symlink) directly in this vault's local backups folder.

- It picks `RestoreSource::SameKey` when the two `local_state_tag`s are equal and `OtherKey` only when they differ, i.e. the user is restoring their own backup from before a key replacement.
- With `OtherKey` neither an attachment reference nor a record-level unknown key from under the earlier key is brought back, while attachments re-sealed by the key replacement are kept under their current ids (matched on the same item by name, size, `added_at` and unknown keys; an image icon follows a unique match).

**Outcome:**

- `RestoreOutcome::Restamped { report, saved, other_key, clock_ahead }` (`saved == false`: the content is in memory and the save failed, the next save retries; `clock_ahead`: the greatest stamp written is more than a day past the wall clock, logged); or
- `RestoreOutcome::Replaced` when the current vault cannot be read at all (a tampered primary with no verified copy, or another vault on disk): only then are the backup's bytes written as they are, with the backup's password and key.

**Refused with nothing changed:**

- a backup under another key whose authenticated `key_epoch` is ABOVE the open vault's (`SyncError::RestoreFromLaterKey { backup_epoch, vault_epoch }`): `OtherKey` means "my own backup from before a key replacement", and without the check a backup from after a replacement could be sealed under the retired key of a replayed old file. It is checked before any copy is written. Equal epochs under different keys, two replacements made at the same time, stay allowed because neither key can be called the retired one. An old-key holder can still forge an epoch (01 §2);
- a backup labelled other than 5 (`UnsupportedVersion(v)`, above);
- key mismatch;
- a newer format on disk;
- an older one on disk (1 to 4, `SaveBlocked::OlderVersion`, §3 "An older main file");
- a locked session the given password does not open;
- a path outside this vault's own backups folder (`NotABackup`);
- `RestoreStampExhausted` (an item the backup holds, live or in its trash, already carries the greatest possible stamp; an item the backup does not hold never blocks a restore).

**Not covered:** items, fields or attachments the restoring device has no trace of arrive as ordinary additions; an attachment removed since the backup stays removed; past 64 removal markers on one item the merge cap applies.

**Restore over a file that does not open (L-47).** `restore_from_with(backup, password, RestoreMode)`; `restore_from` is `KeepUnopenable` (the refusals above).

- With `RestoreMode::ReplaceUnopenable`, which the app uses from the unlock screen after a danger confirm (05 §2.2), a file of this vault that opens with neither the given password nor the session's key is kept as an Unsaved copy (the unsaved in-memory vault too, if any) and replaced, bound to the file read under the lock, by the backup's exact bytes: `Replaced`, used from then on with the backup's password and key; a file that does open is restamped as usual.
- After the user's confirm this can roll back a genuine password change made elsewhere.
- Every restore that replaces the file with the backup's bytes is bound to the file it examined, an oversized one included (by the stat of its no-follow handle, since it is never read): if the file changed, vanished or appeared meanwhile, nothing is written and the restore examines it again, up to 3 attempts, then `PrimaryChangedDuringSave`; each attempt may keep one more Unsaved copy of what it found.

**`backups()` while locked.** `backups()` works while locked and from a fresh process (same list; `validated` is the header check). Stated limit: in a fresh process the backups folder is chosen by the unauthenticated vault id in the header, so a planted header with another local vault's id lists that vault's backups (dates and sizes); restoring still needs that vault's password.

## 5. Merge semantics (`vault_core::merge`)

Inputs: `ours: &mut UnlockedVault`, `theirs: &UnlockedVault`, same `vault_id` (else error).

Per item id in `ours ∪ theirs`:

| ours | theirs | result |
|---|---|---|
| absent | present | take theirs (including tombstones) |
| present | absent | keep ours |
| both, one is tombstone | — | tombstone wins **if** `deleted_at ≥ other.modified_at`; otherwise the live item wins (edit after delete resurrects) |
| both tombstones | — | whole-item last-writer-wins by `modified_at`, tie → greater canonical CBOR bytes of the item payload (no device id decides anything); the one taken whole gets the later `deleted_at` of the two, so trash retention runs from the later deletion. A stripped tombstone (02 "Recently Deleted") is restamped when stripped, so permanent deletion and 30-day expiry propagate; a recovery (live, restamped) beats any tombstone whose `deleted_at` is older than the recovery, including a strip stamped later on another device (strips do not move `deleted_at`); only a fresh `delete` after the recovery removes the item again (accepted: when recover and permanent delete race, the item survives). Content a merge brings back into an already-expired tombstone is stripped again by the sweep before the next save, including vault-sync's own write-backs (before-write hook, §2). |
| both live | — | field-level merge below; title, favorite, tags (as one ordered list; a reorder counts as a change) and icon are each merged by their own stamp (01 §4 per-attribute stamps): greater stamp wins, tie → greater canonical CBOR bytes of that attribute (tags as one array); an attribute without a stamp of its own is pinned at its copy's old `modified_at` before the item stamp moves; `created_at` keeps the minimum; unknown extras (the encrypted ItemPlain ones; the record's plaintext keys follow "Record-level unknown keys" below) and anything without a stamp follow whichever item has the greater `modified_at`, tie → item payload bytes |

Field-level merge, keyed by `field.id` (never by name):

| ours | theirs | result |
|---|---|---|
| absent | present | take theirs, unless our `removed_fields` carries a marker for that id with `removed_at ≥ modified_at` |
| present | absent | keep ours, unless their `removed_fields` carries a marker for that id with `removed_at ≥ modified_at` |
| both | — | greater `modified_at` wins whole (name, kind, value, section and the field `icon` travel together with no per-attribute stamp, so a rename or an icon change is an edit and a newer edit by a peer that never saw the icon drops it); tie on the stamp: with the same value id (`rev`) it is one value, the `prior` lists are unioned and, if the copies differ in anything else, the greater canonical CBOR bytes of the field, computed without `prior`, win; with different `rev`s the greater `rev` wins (random for a value written at 5, so no device id decides anything). The kept field's `prior` is the union of both lists plus the dropped copy's `(rev, stamp)` when its `rev` differs, one pair per `rev` with the greatest stamp seen (a field's own `rev` is never in its `prior`), cut to the 32 greatest by (stamp, rev) |

**Field order**: order has no stamp of its own.

- The merged list is the item winner's fields in the winner's order (the item with the greater `modified_at`, tie → item payload bytes), followed by the loser's fields the winner lacks, in the loser's order.
- A reorder alone restamps the item (02 `update`), so it propagates when nothing else changed; a later edit of the same item on another device wins the order too and the reorder is lost. Accepted; no per-position stamps.

**Concurrent CLI edits of one item**: two processes that each read the item, change the same stamped attribute (for example `edit --tag` on both) and save, both report success and the greater stamp wins; the other change is lost.

- The §2 lock protects the read-modify-write of the *file*, not of an item computed before the lock.
- Callers that script the CLI serialise edits to one item.
- Edits to different fields or items survive.

**Field removal markers.** `removed_fields` markers are unioned (greatest `removed_at` per id); a field edited strictly after its marker survives and the marker is dropped on both sides.

- Markers are never dropped by a local removal; a merge caps them at 64 by dropping, oldest first, only markers whose field neither side still holds.
- Accepted limit: a third device that was offline since before such a dropped marker can still bring that field back.
- Metadata and both-tombstone ties are broken by the greater canonical CBOR bytes of the item payload, so no "tie → ours" remains.

**Record-level unknown keys** (01 §4 `extras_digest`, 01 §9): the plaintext unknown keys of an ItemRecord are item-level data without a stamp; the manifest of every file vouches for them. The rule:

- For an id on both sides the keys are taken whole, never key by key, from the item winner (with exactly one tombstone, the side the merge takes whole; otherwise the greater `(modified_at, item payload bytes)`); an exact tie goes to the greater canonical CBOR bytes of the unknown-keys map, the bytes `extras_digest` hashes. The keys are part of the record comparison of 02 guarantee 6, so a keys-only difference is a change, stamped by the symmetric rule and reported as `updated`. A winner without keys removes the loser's keys, and on an exact tie any key beats none, so a future writer that removes or changes a record-level key must restamp the item.
- A strip (`delete_permanently`, `expire_deleted`) drops the record-level keys; the stripped tombstone is the newer winner, so the merge removes them on peers too.

Callers pass a vault fresh from unlock or their own live vault (vault-sync's call sites do). No rule moves ManifestRecord unknown keys between vaults, each vault keeps its own, and when vault-sync re-adopts a file under a re-entered credential the installed vault holds none. Nothing writes record-level keys today.

**History.** `history` is merged by union on the entry id (`rev`; design §4):

- Two entries with one `rev` become one with the greater `replaced_at`, entries under a deletion marker are dropped, and per field the ten greatest by (`replaced_at`, `rev`) stay, entries whose field is not live or that carry no `field_id` sharing one group of ten, so an item's history is bounded; the result is a function of the union alone.
- Deleting an entry adds `{rev, removed_at}` to `removed_history_ids`; an entry whose `rev` and value are both its live field's current ones cannot be deleted.
- Markers are unioned (greatest `removed_at` per `rev`) and capped, only in a merge, at max(256, 10 × (password and PIN fields + 1)), oldest first, dropping only markers whose `rev` neither side holds as an entry or as a field's current value; past the cap a merge even with an equal copy restamps once.
- The legacy `removed_history` stamps of a file upgraded from before format 5 are unioned (at most the ten newest) and remove only an entry whose derived `rev` they name (design §3); an entry with a derived id is also dropped when it names its field and the field-form id of its value in that field is under a marker (design Revision 4).

**Conflict losers (design §4 "Ancestor or loser").** For a field of kind `password` or `pin` that both sides hold with different `rev`s:

- The dropped copy is an ancestor when its `rev` is in the kept copy's `prior`, and an ancestor records nothing.
- Otherwise it is a concurrent loser and is recorded as `{rev: dropped rev, value, field_id, replaced_at}`, unless its `rev` is under a marker in `removed_history_ids` or the two values are equal.
- `replaced_at` is the kept copy's stamp, except that a dropped copy older than every entry of a FULL `prior` (beyond the window) is recorded at its own stamp, so files older than the window cannot push out recent entries; a dropped copy with a derived `rev` (a value from before an upgrade, whose `prior` starts empty) is recorded at its own stamp too, and not at all when the same field's history already holds its value.
- A loser is cut only when ten other entries of its field rank above it.
- The limits that remain are in `docs/format-5-design.md` §8 and its Revision 4 "§8 additions".

**Attachments.** `attachments` are merged by union on `id` (sorted by `added_at`, then `id`); `removed_attachments` tombstones are unioned with the greatest `removed_at` per id, and a ref is dropped when a tombstone for its id has `removed_at ≥ added_at`.

- Unlike fields, an attachment removal therefore survives a merge with a device that still holds the ref.
- Like `removed_fields`, `removed_attachments` markers are never dropped by a local removal; a merge caps them at 64 by dropping, oldest `removed_at` first, only markers whose reference neither side still holds, so a marker outlives the cap until the peer has dropped the reference and its blob is prunable (accepted limit, as for fields: a third device offline since before such a dropped marker can bring the reference back).

Result item `modified_at = max(ours, theirs)` (restamped per §5 below when the result is new or the inputs tie). The merged item's `device_id` is the item winner's: with both sides live, the side with the greater `modified_at`, tie → item payload bytes (as under "Field order"); with a tombstone involved, the side the merge takes whole. The `device_id` decides nothing in the merge.

**Item merge, ties and restamp (`docs/format-5-design.md` §4 and §6, as amended by its section "Revision 4 — as built").**

- **No device id decides anything.** A tie on a field falls to the greater value id (`rev`), which is random for values written at 5. Ties on attributes, the item winner and two tombstones fall to canonical bytes.
- **Two tombstones.** The one taken whole gets the later `deleted_at` of the two, so trash retention runs from the later deletion.
- **Attachments.** An attachment id both sides hold takes the item winner's copy, not ours'.
- **Restamp.** Two differing records at one stamp are restamped `max + 1` on both sides.

The header rule is under "Header merge" and "Key epoch" below.

**Password changed on another device.** When the header a merge adopts has KDF parameters (salt, m/t/p) or a set of password slot ids that differ from ours before the merge, vault-sync emits `PasswordChangedElsewhere` once (§8).

- Nonce and wrapped-key bytes are not compared, so a Touch ID slot change or a re-stamp does not fire it, while a Settings re-calibration elsewhere does (the header cannot tell it from a password change).
- The session keeps its key and keeps saving until the app locks it, which the app does at once, asking for the new password (05).
- A Touch ID session gets the event too; this Mac's Touch ID slot stays valid when the adopted header still holds it.

**Header merge**: the header carries `slots_modified_at`; `merge_from` takes the whole slot set and the KDF parameters from the header that is greater by the tuple (`format_version`, `key_epoch`, `slots_modified_at`, `slots_device_id`, canonical CBOR of the slot set); equal keeps ours.

- The slot-set bytes are the last element of the tuple because two authentic divergent header writes from a cloned device id in the same millisecond otherwise never converge.
- A peer header without `slots_modified_at` is never adopted whatever the tuple says: two unstamped headers keep ours, an unstamped ours adopts a stamped theirs under the usual tuple, the peer's own manifest check at unlock being the authentication.
- The version ranks first because every slot AAD binds it, and is equal on both sides; the device id tie-break means both devices converge.
- When the other side wins, the in-memory vault key is replaced by theirs as well (their slots wrap their key); a later local slot change with a greater stamp wins back by LWW.
- A password change, slot add/remove, re-calibration or key rotation on one device therefore survives the other device's next save.
- The vault key is unchanged by a password change, so the other device could keep working with its cached key; the app locks it instead as soon as it adopts the change (`PasswordChangedElsewhere`, above), and the new password is needed to unlock again.
- A key rotation is detected as `KeyRotatedOnDisk`.

**Key epoch**: `key_epoch` (01 §2) counts rotations and ranks right after the version, which is equal on both sides, so against honest devices rotation is a ratchet (01 §2 states what it is not).

- A header from before a rotation loses to the rotated one whatever its `slots_modified_at`, and a device still on the old key that enrols Touch ID or changes its password afterwards has that slot change dropped at the merge, takes the rotated header and key, and must re-unlock with the current password (`KeyRotatedOnDisk`).
- Two devices that rotate concurrently both reach the same epoch and fall through to the stamp, device id and slot-set bytes; one key wins and the other device re-unlocks.
- Equal epochs under different keys are not refused: the later header stamp decides, then the device id and the slot-set bytes, and the winner's key travels with its slots.
- A header without a stamp is never adopted (above).

**Timestamps are monotone per item:** every write stamps `max(now, previous + 1)`, so a clock that went backwards cannot resurrect a deleted item or let an older edit win.

- If a merge produces an item record that differs from this side's record, and either differs from the peer's record too or the two inputs carry the same `modified_at`, the merge stamps it one past the larger input timestamp so the manifest check and the other device see the change; a result identical to the peer's record is adopted verbatim (02 guarantee 6, symmetric rule).
- N devices converge within N merge rounds; when the `removed_fields` cap fires, two devices need N + 1 = 3 rounds, since each side can apply the cap only after it has seen the peer drop the fields, and three or more need N + 2, because a pair can cap a marker while a device outside that merge still holds the field, which resurrects it once before the marker is re-learnt from a peer that kept it.

`merge_from` returns `MergeReport` and a bool-equivalent "anything changed" so `vault-sync` can skip the write when nothing moved.

Clock skew: timestamps come from each device's wall clock. If skew exceeds a few seconds, the "wrong" edit may win on a true conflict. Accepted for v1; UI shows the losing value in field history for `password` and `pin` fields, so nothing is lost. Do not add vector clocks.

## 6. Conflicted copies

Cloud providers resolve simultaneous writes by creating a sibling file instead of merging. Patterns to detect (case- and normalisation-insensitive, in `<dir>` only):

- Whole-package (iCloud): `<name> 2.vault/`, `<name> 3.vault/`, … and `<name> (<host>'s conflicted copy <date>).vault/`
- Per-file (Dropbox, Google Drive, Syncthing sync the files inside the package individually): `<name>.vault/vault (<host>'s conflicted copy <date>).bin`, `<name>.vault/vault 2.bin`, …
- Generic: any such candidate whose header `vault_id` equals ours

On watcher event for a file matching the Dropbox pattern or any new `*.vault` in `<dir>`:

```
1. parse; if the candidate does not parse, carries an unsupported format version (that includes 1 to 4: a copy or sibling package labelled 1 to 4 is an unreadable copy, reported once and left in place, never merged or deleted; §3), or is not a regular file / directory (symlink, FIFO: §2 D-1 `UnsafePackageEntry`, never followed) → emit SyncEvent::UnreadableConflict(path) once (a copy first seen while locked is reported once more at the next unlock) and leave it in place (`vault sync` reports it and exits "not converged"; a copy a provider is still downloading waits via §7 instead); if vault_id != ours → emit SyncEvent::ForeignVault once per sibling (but at most one per poll, §2 "Backlog bounds") and ignore (it's some other vault the user put there)
2. unlock with cached key (if locked, defer to next unlock; keep a list of pending conflict paths; a candidate is also held back while the package folder is replaced, §2 "Package folder identity").
   At a password unlock the copies absorbed by that unlock (at most one poll's worth) that our key does not open are opened with the password just entered; a copy that still cannot be opened or merged stays in place, is reported once per content (`SyncEvent::Error`, not again on later events or unlocks while its bytes are unchanged) and is tried again at each later unlock, but the password (an Argon2 run) is not tried again on bytes it already failed to open while the primary's password slots (KDF and slot ids) are unchanged;
   the password is tried on a copy only when the copy's KDF (unauthenticated, chosen by whoever wrote it) costs no more than the vault file the password has just opened: the copy's `m_cost` is at most the file's and its `m_cost × t_cost` at most the file's (`p_cost` is not compared: lanes split the same memory and add no block work); the file is the one this unlock, re-entry or restore opened with the password, whose header holds one KDF shared by all its password slots;
   a costlier copy is not derived at all and is handled exactly like a copy the password does not open (reported once, kept, recorded as bytes the password failed on under the current password slots, which include the file's KDF, and tried at each later password unlock, so it merges once our key opens it or the file costs as much), so one password unlock derives at most one poll's worth of times at the file's own cost; a refused merge is never reported as absorbed.
   The copies a password step takes (an unlock, and the re-entry below) are chosen in this order: first copies reported as unmergeable or offered (they may need the password), unless the password failed, under the current password slots, on the bytes last reported for the copy; then copies never judged; then, as one group, the copies that need no password: those the password failed on (judged by the bytes last reported for the copy, or by its path when no report is kept) or that cost more than the file, foreign vaults and unreadable candidates. Within a group the copies take turns: a copy that no password step of this handle has taken comes first, then the one taken longest ago, then queue order. So n copies that stay in the first group are each taken within ceil(n / 8) password steps of the handle, and a later group gets the places the earlier ones leave. The handle remembers the turns of at most 256 copies; when that memory is full, the copy taken makes room by dropping the turn of the last group's copy taken longest ago (else a never-judged copy's, else a first-group copy's), which then counts as never taken. The first group holds at most 256 copies (each has a kept report), so its turns always fit; a copy of a later group may be taken again before its turn, and with more than 256 copies in the later groups some of them may not be taken by password steps. The order rests on what the handle remembers. A fresh handle (an app start, each `vault sync` run) knows no failures and no turns: at its first password unlock up to one poll's worth of copies the password cannot open, queued first, can take every place, and a copy behind them is reported as unmergeable by the watcher and is taken at a later password unlock of the same handle, when there is one. `vault sync` has none: each run is a fresh handle with one password unlock (00 "CLI rules").
   A password re-entered while unlocked that resolves a key mismatch tries the copies reported as unmergeable (and those offered, below) the same way, at most one poll's worth.
   A copy opened with the password is under another key, and its header may win the merge (a higher key epoch, or the later change at equal epochs), which would hand the session the copy's key and slot set; its items are merged whatever the header does. Such a copy proves only that someone who knew this password once wrapped its key: a holder of the vault key from before a key replacement that kept the password can write one without knowing the password.
   **Key offers.** A plain unlock merges only conflicted copies that the session's own vault key opens; it never takes a key or content from a copy that the session's key does not open. At a password unlock, and at a restore from locked (which is an unlock), a copy that our key does not open and the password opens is never merged, whatever its header would do in the merge: it is left in place untouched, and the session is left exactly as it was (unsaved edits stay, nothing is written).
   It is a key offer: `SyncEvent::KeyOfferedByConflictCopy(path)` once per copy content (not on later events or unlocks while its bytes are unchanged; an offered copy is not reported as unreadable, as an error or as a wrong password) and listed by `key_offers()` while this session lasts. A copy whose trial merge is refused (core refuses to merge it) is not offered: it is reported once per content as one that cannot be merged (`SyncEvent::Error`) and left in place. An offer is of one of two kinds, which change only the wording shown: a copy whose merge would replace the session's key (its header wins), also listed by `key_offers_replacing_key()`, and a copy whose header loses, which holds changes made under another vault key and whose merge would keep the session's key. "Would replace the key" is decided by the merge itself (the header rule of §5), made on the session's own state re-opened with its key (no KDF run) and compared on `local_state_tag` before and after; the session is not touched.
   An offer goes when its file goes, when the copy is judged again as anything else (changed bytes are judged afresh; a change seen by the watcher, without a password, is reported as unmergeable like any copy our key does not open), when it is accepted, and with the session: `lock` ends every offer, and the next password unlock offers the copy again when the copy is among those that unlock takes (Touch ID unlocks offer nothing). The order above makes that the normal case: a copy once offered is in the first group and the group takes turns, so of n such copies each is offered again within ceil(n / 8) password unlocks of the handle; a copy that an unlock does not take is neither offered nor reported again until one takes it. An offer dropped because a read of the copy failed (the file gone for a moment, a cloud error, a package without `vault.bin`, a symlink in its place) takes the copy's report with it, so the same bytes seen again are judged afresh and reported or offered again.
   A copy under another key is merged, and its key taken, only by an explicit step with the master password: `accept_key_from_copies(password)` (§8; verified against the vault file like the re-entry while unlocked, a wrong password changes nothing), or the password re-entered after a key mismatch. The password given to a restore with `RestoreMode::ReplaceUnopenable` (§4) during a key mismatch is that same re-entry when it opens the vault file: the file is adopted and the copies are taken as by the re-entry.
   The re-entry is not limited to offers: it takes copies under other keys reported as unmergeable as well as offered ones, and merges every one the password opens within the KDF cost bound.
   There the offered copies (at most one poll's worth, under the same KDF cost bound against the file that password opened) are merged into the session (`accept_key_from_copies` accepts each copy as offered: only when the bytes it reads and merges have the blake3 hash recorded at the offer; a copy changed since is judged as at an unlock: merged if the session's key opens it, offered anew if only the password does) with its unsaved edits. When the copy's header wins, the session takes its key and slot set and is saved under them, as for the vault file after a key mismatch but with no `KeyMismatch` before it; when it loses, the copy's content is merged and the session keeps its key. Either way the copy is absorbed as any other.
   vault-sync reports the key change with `SyncEvent::KeyChangedByConflictCopy`, once per merge that changed the key, so the app can re-check Touch ID (enrolled under the old key, it no longer opens the vault).
3. ours.merge_from(theirs); save()
4. whole-package: copy the attachment blobs the merged items will reference that we lack (the copy set is the merged vault's own references: the merge is made in memory first, so a refused merge copies nothing and a reference that a removal marker or a winning tombstone drops is not copied; blobs are still copied before the merge is saved, so a failed copy leaves the package in place (the merge stays in memory and the next save writes it, and the package is looked at again after the next unlock without waiting for an event for it); never replacing one of ours that authenticates;
   "we have it" means our blob AUTHENTICATES against the reference, by the quarantine verifier and its per-file memo, not merely that a file of that name exists: a blob of ours that is corrupt or the wrong size, when the package's right-sized copy authenticates, is moved into `attachments/orphaned/` (never deleted) and the package's copy is published in its place, the move happening only after the package copy's last chunk has authenticated; if ours cannot be moved aside nothing is published and the package is kept; if ours fails and the package's copy is evicted or could not be published, the package is kept and waits as for missing blobs; if both are bad, absorption proceeds. A blob of ours that is evicted is neither checked nor moved.
   Something that is not a regular file at our blob's path is never opened or followed: a symlink, pipe or socket is moved aside into `attachments/orphaned/` as it is and the package's authenticated copy is published, like a damaged blob of ours; a DIRECTORY is left alone and the package is kept, waiting (`WaitingForBlobs`), until the directory is gone, when the change at that path re-checks the package (§3) and it is absorbed; if a special entry cannot be moved aside nothing is published and the package waits too.
   These checks cost one full authentication per referenced blob per file version and are capped at 64 MiB of blob bytes per `poll` and per unlock (the first check of a poll always runs); a package whose checks are not finished is neither discarded nor reported, is queued again so the next `poll` continues and returns more than 0, and emits no `WaitingForBlobs` for that; `ConflictAbsorbed` still comes once, at the end. Each blob the merged items reference is looked up by its file name in the package, so the cost follows the number of references and not the number of names someone planted in the package's `attachments/`),
   then discard the package (rule below) — deferred to the next event while blobs referenced by the merged items are still missing from both sides, emitting `SyncEvent::WaitingForBlobs { path: conflict path, report }` once per waiting package (never while locked; it may fire again only when a re-check of the waiting package merges something new (so that change is never silent), after the package is absorbed or gone, or after `lock`/`stop_watching`/`start_watching` reset the bookkeeping; a package still waiting at `lock` is re-checked at the next unlock even if watching was stopped meanwhile; `ConflictAbsorbed` follows when the blobs arrive);
   per-file: discard the file (rule below)
5. emit SyncEvent::ConflictAbsorbed { path, report }: `report` (a `MergeReport`, same meaning as `Merged`'s) is everything this copy changed in ours since it was last reported, including merges whose save or discard failed and were retried (kept in memory per copy, at most 256 copies); `WaitingForBlobs` carries the same and is emitted again when a re-check of a waiting package merges something new; the event fires even when `report.changed()` is false (the copy was identical to or already contained in ours), and the app then shows no toast
```

**Discard rule.** A conflict candidate is merged into the unlocked vault and saved. A provider's conflicted copy is then deleted, and only that: a Dropbox `… (… conflicted copy …)` copy or an iCloud numbered copy `vault N.bin` / `<name> N.vault` with N ≥ 2.

- **Hidden name first.** The copy's vault file is first renamed, without replacing anything, to a hidden random name of ours in the same folder (`.<name>.merged-<16 hex>`, ignored by the watcher and the classifier; for a copy name over 230 bytes the stand-in `vault (conflicted copy).bin` is used in place of `<name>`, so the hidden name always fits, and a leftover of such a copy comes back under the stand-in or the next free `vault N.bin`). Its bytes are hashed again under that name and unlinked only if they equal the merged bytes; otherwise the file is renamed back without replacing, or left under the hidden name and reported as `SyncEvent::Error` if its old name is taken or the volume has no no-replace rename.
- **Packages.** A package is cleared through a folder handle opened before its `vault.bin` is touched, so a package swapped for a symlink cannot redirect the sweep; only the app's own files are removed (blobs, quarantined blobs, our temp files and `.lock`; at most 10,000 names per folder), each folder is removed once empty, and anything else stays with the folders holding it (a remnant without `vault.bin` is never a candidate again).
- **Leftovers.** A copy left under such a hidden name (a crash, or a name taken before it could be put back) is put back at the next start of watching or unlock, without replacing anything, under its original name or the first free `vault N.bin` in the package, and is then merged and deleted like any provider copy; nothing else is ever renamed.
- **Every other candidate** (`Generic`: a copy the user made, e.g. `Test copy.vault`, a restored old package, `vault-before-import.bin`) is merged but never deleted or changed; it is skipped while its bytes are unchanged (in-memory map of path to merged-bytes hash, not cleared by `lock`), reported with `ConflictAbsorbed` once per content, merged once more silently after an app restart, and for a package the blobs we lack are still copied with no `WaitingForBlobs`.
- Nothing is written to a package's `backups/`.
- Accepted loss: values on the losing side of a same-field merge (other than password history) and blobs no merged item references are not kept, as in ordinary sync.
- A copy the user names in the iCloud style (`<name> 2.vault` with our vault id beside ours) is treated as a provider copy.
- **Proof before deletion:** a conflicted copy is deleted only after `vault.bin` is proven to hold the merged state, i.e. the bytes just written, or a file that opens with the key and gains nothing from a merge; this takes up to 3 rounds of reconcile, save and proof, and on failure the copy is kept.

## 7. iCloud specifics (`vault-macos` provides, `vault-sync` calls through a trait)

```rust
pub trait CloudHooks: Send + Sync {
    /// Returns true if the file is a placeholder that must be downloaded first.
    fn is_evicted(&self, path: &Path) -> bool;
    /// Request download; blocks up to `timeout`.
    fn ensure_downloaded(&self, path: &Path, timeout: Duration) -> Result<(), CloudError>;
    /// Hint to the provider that this file should never be evicted (best effort).
    fn pin(&self, path: &Path);
}
```

Default impl (non-macOS, tests): `is_evicted → false`, `ensure_downloaded → Ok`.

`vault-sync` calls `ensure_downloaded` before every read of the primary or a conflict copy, and `pin` after the first successful open. One exception: `disk_format` (§8) asks `is_evicted` first and reports an evicted file as `Unavailable` without requesting a download, because the app calls it on the main thread while locked. If `ensure_downloaded` times out (default 30 s) → `SyncEvent::CloudUnavailable`; the app shows a banner and retries on the next watcher event.

## 8. Public API

```rust
pub struct SyncedVault { /* path, state, watcher handle, cached key, last_written, hooks */ }

impl SyncedVault {
    pub fn create(path: &Path, password: &SecretString, kdf: KdfParams, device_id: Uuid, hooks: Arc<dyn CloudHooks>) -> Result<Self, SyncError>;
    pub fn open(path: &Path, device_id: Uuid, hooks: Arc<dyn CloudHooks>) -> Result<Self, SyncError>;  // locked
    pub fn unlock(&mut self, password: &SecretString) -> Result<(), SyncError>;
    pub fn unlock_with_kek(&mut self, slot: Uuid, kek: &SecretVec<u8>) -> Result<(), SyncError>;
    pub fn lock(&mut self) -> LockOutcome;   // zeroizes key, drops items; unsaved edits are snapshotted to an Unsaved backup first; the outcome says Clean | Snapshotted(path) | Unpreserved(error) so the app never claims edits were kept when they were not
    pub fn vault(&self) -> Option<&UnlockedVault>;
    pub fn edit<R>(&mut self, f: impl FnOnce(&mut UnlockedVault) -> R) -> Result<R, SyncError>; // marks dirty; Err when locked
    pub fn start_watching(&mut self) -> Result<(), SyncError>;                              // explicit; watcher thread + debouncer
    pub fn poll(&mut self) -> usize;                                                        // drains watcher events on the caller's thread; callers loop while it returns > 0 (§2)
    pub fn save(&mut self) -> Result<(), SyncError>;
    pub fn is_dirty(&self) -> bool;
    pub fn stop_watching(&mut self);                                                         // stops the watcher, discards queued signals, forgets WaitingForBlobs bookkeeping
    pub fn set_before_write(&mut self, hook: Option<BeforeWrite>);                           // §2 hook; survives lock/unlock
    pub fn set_backup_enabled(&mut self, enabled: bool);                                     // off stops automatic snapshots; backup_now and pre-restore still run
    pub fn set_retention_multiplier(&mut self, multiplier: f32);                             // clamped 0.5-4.0, NaN resets to 1.0
    pub fn subscribe(&self) -> crossbeam_channel::Receiver<SyncEvent>;
    pub fn backups(&self) -> Result<Vec<BackupInfo>, SyncError>;
    pub fn backup_now(&mut self) -> Result<PathBuf, SyncError>;
    pub fn restore_from(&mut self, backup: &Path, password: &SecretString) -> Result<RestoreOutcome, SyncError>;   // §4: Restamped { report, saved, other_key, clock_ahead } | Replaced
    pub fn restore_from_with(&mut self, backup: &Path, password: &SecretString, mode: RestoreMode) -> Result<RestoreOutcome, SyncError>;   // RestoreMode { KeepUnopenable (= restore_from), ReplaceUnopenable } (§4)
    pub fn unlock_with_kek_checked(&mut self, slot: Uuid, kek: &SecretVec<u8>, check: impl FnOnce(&UnlockedVault) -> bool) -> Result<(), SyncError>;   // passes the vault the Touch ID unlock opened (the file, or the last verified copy when the file is tampered) to `check` before anything is merged, written, cleaned up or announced and before the session counts as unlocked; false drops it, leaves the session locked as after a failed unlock and returns UnlockRefused; `check` runs on the caller's thread and must be quick; unlock_with_kek is the same call with a check that always passes (04 §2)
    pub fn delete_backup(&mut self, backup: &Path) -> Result<(), SyncError>;   // user-initiated; path must be a regular file in the local folder `<root>/<vault id>/` (§4); refuses the primary; any kind incl. Unsaved; name match is NFC-insensitive
    pub fn set_backups_dir(&mut self, root: Option<PathBuf>);   // local backups root outside the sync location (§4); default None
    pub fn backups_vault_dir(&self) -> Option<PathBuf>;         // <root>/<vault id>
    pub fn disk_format(&self) -> DiskFormat;                    // 05 §2.2: the plaintext format label of vault.bin as on disk now. DiskFormat { Version(u16) (magic present; any u16 as read, 0 and values above FORMAT_VERSION included), NotAVault (a regular file shorter than 6 bytes or without the magic), Unavailable (missing, a symlink, FIFO, directory or other non-regular entry, an I/O error, or a file the hooks report as evicted) }. Opened no-follow and non-blocking, regular file only after fstat (§2), at most 6 bytes read; no download requested (§7), no lock taken, no state changed, no event; works locked, unlocked and on a handle that never unlocked. Unauthenticated: for UI hints only, every decision that matters is repeated inside the unlock
    pub fn disk_key_epoch(&self) -> u64;                        // 05 lock notice: the header `key_epoch` (01 §2) of vault.bin as last read or written; during a key mismatch, the file our key does not open. Unauthenticated plaintext, no I/O, no event: a UI hint only (the app compares it with the session's epoch at a lock)
    pub fn key_offers(&self) -> Vec<PathBuf>;                   // §6 "Key offers": copies this session offered (under another key, opened with the password) whose vault file is still there, sorted; empty while locked; the app reads it after an unlock finishes rather than relying on event timing
    pub fn key_offers_replacing_key(&self) -> Vec<PathBuf>;     // §6 "Key offers": the subset of key_offers() whose merge would replace the session's vault key (header wins), same order; the rest of key_offers() hold changes made under another key whose header loses, and accepting them keeps the session's key
    pub fn accept_key_from_copies(&mut self, password: &SecretString) -> Result<KeyAcceptance, SyncError>;   // §6 "Key offers": unlocked only (else Locked; KeyMismatch while one stands: the re-entry is that step); verifies the password against the vault file, then merges the offered copies (one poll's worth) with key adoption allowed; KeyAcceptance { tried, merged, key_changed, still_offered }
    pub fn rotate_key(&mut self, old: &SecretString, new: Option<&SecretString>, kdf: Option<KdfParams>, now: Millis, progress: &mut dyn FnMut(ResealProgress) -> ResealControl) -> Result<RotateOutcome, SyncError>;   // §1.2: re-seal every attachment, rotate (and optionally change the password) in one save, delete the old blobs
    pub fn repair_package(&mut self) -> Result<Vec<PathBuf>, SyncError>;   // quarantine-only: renames a non-directory attachments entry (a `backups` entry is left alone) to <name>.quarantined-<secs>; never deletes, never touches vault.bin; returns what moved

    // attachments (v1.1) — streaming; the ref is added to / removed from the item by these calls themselves
    pub fn add_attachment(&mut self, item: Uuid, name: &str, data: impl Read, size: u64, now: Millis) -> Result<Uuid, SyncError>; // seals + writes blob, appends ref, marks dirty
    pub fn open_attachment(&self, item: Uuid, id: Uuid) -> Result<AttachmentReader, SyncError>;  // streaming decrypt; NotDownloaded / Missing
    pub fn attachment_state(&self, id: Uuid) -> AttachmentState;                                  // Present | NotDownloaded | Missing
    pub fn remove_attachment(&mut self, item: Uuid, id: Uuid, now: Millis) -> Result<(), SyncError>; // drops the ref; blob goes via orphan cleanup
}

pub enum SyncEvent {
    ChangedWhileLocked,
    ConflictAbsorbed { path: PathBuf, report: MergeReport },   // everything this copy changed since it was last reported (§6 step 5)
    WaitingForBlobs { path: PathBuf, report: MergeReport },    // whole-package conflict merged, discard deferred for missing blobs (§6 step 4)
    UnreadableConflict(PathBuf), // a conflict candidate that does not parse or has an unsupported format version (any value, 0 included); left in place, emitted once per path and content (re-emitted when the bytes change; the same bytes re-delivered under a new mtime stay silent) until it parses, is absorbed or disappears, and again after lock/unlock or stop/start watching
    CorruptOnDisk,
    ForeignVault,
    CloudUnavailable,
    BackupTaken(PathBuf),
    BackupDeleted(PathBuf),      // user-initiated delete_backup
    AttachmentsPruned(usize),    // orphan blobs moved into quarantine by cleanup (§1.1)
    AttachmentsChanged,          // a blob in attachments/ appeared, was replaced, materialised or removed, or a quarantine restore moved at least one back; re-query attachment_state; no payload, coalesced, only while unlocked
    KeyChangedByConflictCopy,    // merging a conflicted copy (opened with the password of an explicit step: accept_key_from_copies, or the re-entry after a key mismatch) replaced the session's vault key; once per such merge, before that copy's ConflictAbsorbed and before that merge's PasswordChangedElsewhere; no KeyMismatch precedes it (§6)
    KeyOfferedByConflictCopy(PathBuf),   // a copy the session's key does not open, opened with the password of a plain unlock: left in place unmerged, listed by key_offers() (and by key_offers_replacing_key() when its merge would replace the session's vault key); once per copy content (§6)
    PasswordChangedElsewhere,    // a merge adopted another device's master password or KDF change (password slots or KDF settings differ from the ones this session held); follows Merged; not for own changes, other slot changes (Touch ID), our header winning, unlocks or a key replacement; vault-sync neither locks nor blocks saves, the app locks
    PrimaryMissing,              // vault.bin vanished while unlocked; kept dirty, next save recreates it
    KeyMismatch,                 // on-disk file no longer opens with our cached key (password changed elsewhere; a tampered item is CorruptOnDisk, not this); edits are kept, next unlock re-verifies
    KeyRotatedOnDisk,            // vault_key rotated elsewhere; must re-unlock with the password
    SaveBlocked(SaveBlocked),     // NewerVersion(u16) | OlderVersion(u16) (a label 1 to 4, §3) | ForeignVault (the file on disk carries another vault id: replaced by a different vault, or its id altered; the two cannot be told apart, and the session keeps working on the copy it verified; also a package folder that was moved or replaced, §2 "Package folder identity") | PasswordUnlockRequired (a never-stamped header unlocked through a key slot, §2); in-memory state kept; emitted once at first detection and once per refused save
    Error(String),
    Merged(MergeEvent),                                   // `MergeEvent { report: MergeReport, peer: Freshness }`; `peer` describes the external file before the merge
    BackupFailed { unsafe_dir: bool, message: String },   // a snapshot could not be written ("backup failed: <error>"); unsafe_dir = the error was UnsafePackageDir (the local `<vault id>` folder is a symlink or not a directory, §4): the app shows no toast, the CLI prints it like Error
}

pub enum BackupKind { Snapshot, Unsaved }

pub struct Freshness { pub max_item_modified_at: Option<u64>, pub slots_modified_at: Option<u64>, pub item_count: usize }   // from a LockedVault's plaintext (id, modified_at) pairs (tombstones included) and header stamp; `Freshness::of(&LockedVault)`; `SyncedVault::on_disk_freshness()` = the file as last read or written, and only once that file has opened with the vault key: None while vault.bin is missing, on a fresh handle not yet unlocked, for a file that changed while locked and has not been unlocked since (a locked handle learns of the change through its watcher; one that is not watching keeps reporting the last verified file until its next read), and during a key mismatch (the plaintext stamps of a file nobody authenticated must not feed the app's anchor)

pub const DOWNLOAD_TIMEOUT: Duration;     // 30 s; how long open waits for the provider to materialise the file (§7)
pub const MAX_VAULT_FILE_SIZE: u64;       // 64 MiB read/write cap (§2)
pub const DEBOUNCE: Duration;             // 500 ms watcher debounce (§3)

// SyncError variants beyond those named above:
//   PrimaryTooLarge(PathBuf)      vault file, backup or conflict copy over MAX_VAULT_FILE_SIZE; refused before parsing
//   UnsafePackageDir(PathBuf)     attachments/ or the local `<vault id>` backups folder is a symlink or not a directory
//   NoBackupsDir                  no backups root was set (§4)
//   AttachmentTampered(Uuid)      blob failed authentication (corrupt, truncated, swapped); discard bytes already read
//   FileChangedSinceVerified(PathBuf)   a password unlock failed as WrongPassword, but the same password opens the copy this handle verified earlier, which differs from the file now on disk (a header edit other than the KDF costs, a replaced file, or a password changed on another device: indistinguishable). One extra Argon2 run, only in this case; nothing is opened or adopted and no state changes. A fresh handle has verified nothing and reports WrongPassword.
//   AttachmentsUnavailable(Vec<(Uuid, Uuid)>)   rotate_key: (item, attachment) pairs whose blob is not on this device (§1.2)
//   NotARegularFile(PathBuf)      open_user_file / read_user_file_capped: a symlink, FIFO, device, socket or directory (§2)
//   FileTooLarge { path, len, cap }   read_user_file_capped: refused before reading (§2)
```

**Backup kinds.** Backups carry a kind: `Snapshot` (policy in §4), `Unsaved` (taken on lock or quit while edits could not be saved). Retention prunes `Snapshot` only; `Unsaved` is never pruned. There is no `Conflict` kind (§6).

**Before a restore.** `restore_from` snapshots the current file first, and before that writes the in-memory vault, when it is dirty or its saved state is not on disk any more (key mismatch, save blocked, missing primary), to an `Unsaved` backup, as `lock` does (skipped when the newest Unsaved backup already holds it; a failure there refuses the restore with that error and changes nothing). It works even when the primary does not parse any more (a version-0 primary counts as unparseable and is kept as an `Unsaved` backup; a version strictly above ours refuses the restore as `NewerVersion` and a label 1 to 4 as `OlderVersion`, §3).

Autosave: the app calls `save()` 2 s after the last edit (debounced) and immediately on lock, quit, and window close. `vault-sync` does not have its own timer.

**Tampering versus a change elsewhere.**

- Within a session that has verified a copy, a password that fails on `vault.bin` but opens that copy is tampering when the file has the same password slot ids and KDF parameters and no higher key epoch: the in-memory vault wins (`CorruptOnDisk`, rewritten by the next save; locked, the verified copy opens and is rewritten).
- Other slots, another salt or a higher epoch are treated as a change elsewhere and are not healed.
- A fresh process has verified nothing and never heals; `RestoreMode::ReplaceUnopenable` (§4) is the way out there.
- Before a primary classed as corrupt or tampered is rewritten, it is kept byte for byte in the local backups folder as `<name>-<stamp>-damaged[-N].vault.bin`: not listed, not restorable from the app, not counted for the hourly rule or retention; an identical copy is not kept twice, at most the newest 5 are kept, and a copy that cannot be written is reported as an error while the rewrite goes ahead. A damaged copy that holds the whole ten-byte prefix and whose label names a format version other than 5 is never pruned and does not count toward the five, as a backup labelled 1 to 4 is never pruned: a primary with the full prefix and such a label is refused and never rewritten, so only an earlier or a later build can have left that copy. A damaged copy shorter than the prefix (whatever its label: such a file is truncated before its label is read, so it is damage and rewritten), one labelled 0 (damage, not a version) and one whose label cannot be read count, are kept once per content and are pruned like any other.
- The file-identity hash check never reads a file recorded as larger than the vault file cap.

## 9. Tests (all with a temp dir and the default `CloudHooks`)

- Save → file is parseable, tmp file gone, `last_written` set.
- Save twice in 1 s → one backup. Unlock and save twice within the hour, an item-count decrease, a merge write-back → no extra backup.
- Two `SyncedVault`s on the same path (simulating two devices): A edits field `username`, B edits field `password` on the same item, both save, both receive watcher events, both converge with both edits.
- A deletes item, B edits it later → B's edit wins after convergence. B edits earlier → delete wins.
- Drop a file named per the Dropbox pattern with our `vault_id` → absorbed, then deleted; nothing of it is kept (§6 "Discard rule").
- Drop a `*.vault` with a different `vault_id` → `ForeignVault`, untouched.
- Corrupt the primary on disk → `CorruptOnDisk`, in-memory state intact, next `save` rewrites a valid file.
- Retention: generate 200 synthetic snapshots over a year, run retention, assert counts per bucket.
- Package folder swapped for another folder or a symlink (§2; `tests/package_identity.rs`): save, attachment add, restore, rotation and repair refused with nothing written to the replacement; unlock does not adopt the replacement's `vault.bin`; the original put back → the next save succeeds and a held conflict copy is merged.
- `open_user_file` / `read_user_file_capped` (§2; `tests/user_file.rs`): a FIFO returns at once with the refusal, a symlink and a directory are refused, a file over the cap is refused, a regular file reads with the length of its handle.
