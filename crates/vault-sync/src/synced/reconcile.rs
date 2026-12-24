//! Reacting to external changes (03 §3) and conflicted packages (03 §6).
//!
//! Everything here runs on the caller's thread from [`SyncedVault::poll`] or `unlock`; the
//! watcher thread only queues [`WatchSignal`]s (see the crate docs).
//!
//! The vault key used to open external versions is exported from the in-memory vault at the
//! moment of use and dropped (zeroized) right after, rather than cached: an `edit` closure can
//! rotate the key (`rotate_vault_key`), and a cached copy would then be stale. While locked
//! there is no key at all.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

use vault_core::{
    Header, KdfParams, LockedVault, MergeReport, SecretString, Slot, SlotKind, UnlockedVault, Uuid,
    VaultError,
};

use super::attachments::{sealed_len, wanted_blobs};
use super::{
    DOWNLOAD_TIMEOUT, MAX_VAULT_FILE_SIZE, SyncedVault, fingerprint, read_error, read_handle_capped,
};
use crate::atomic::FileId;
use crate::attachments;
use crate::cloud::CloudError;
use crate::discard::{self, Discarded};
use crate::error::{SaveBlocked, SyncError};
use crate::event::{Freshness, MergeEvent, SyncEvent};
use crate::package;
use crate::watch::{
    CANDIDATES_PER_POLL, ConflictKind, MAX_PENDING_CANDIDATES, WatchSignal, Watcher, classify,
    classify_inner,
};

/// The content key [`SyncedVault::report_unreadable`] records for a candidate that is a
/// symlink or special file and is therefore never read (no blake3 output is all zeros in
/// practice).
const UNSAFE_ENTRY: [u8; 32] = [0; 32];

/// Which report was last made for a sibling `*.vault` (see `report_sibling_once`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SiblingReport {
    /// A different vault: [`SyncEvent::ForeignVault`].
    Foreign,
    /// Our vault, but it does not open with our key: [`SyncEvent::Error`].
    Unmergeable,
    /// Under another key, opened with the password of a plain unlock, so offered instead of
    /// merged: [`SyncEvent::KeyOfferedByConflictCopy`] (owner decision 2026-12-22 on review
    /// W-b; security review 2026-12-23 M-13: whatever its merge would do to the key).
    KeyOffer,
}

impl SiblingReport {
    /// Copies a later password (unlock, re-entry after a key mismatch) tries again.
    pub(crate) fn retried_with_password(self) -> bool {
        matches!(self, Self::Unmergeable | Self::KeyOffer)
    }
}

/// A conflicted package kept until a blob is in place (`SyncedVault::waiting_for_blobs`).
#[derive(Debug, Clone)]
pub(crate) struct WaitingCopy {
    /// The package as received.
    pub(crate) path: PathBuf,
    /// The blob it waits on at its latest check (absent, damaged or a directory at our path).
    /// A change at that blob path of ours makes `poll` look at the package again.
    on: Uuid,
    /// How many of its re-checks merged something new (`poll` counts a re-check as work only
    /// when this moves or the package stops waiting).
    merges: u32,
}

/// L-67 (security review 2026-12-22): which per-sibling maps (`sibling_reports`,
/// `kept_copies`, `waiting_for_blobs`) left a sibling unremembered at their cap, so a rescan
/// finds it once there is room (as for `unreadable_conflicts`), and whether a sibling's
/// [`SyncEvent::ForeignVault`] was emitted in this poll (at most one per poll).
#[derive(Debug, Default)]
pub(crate) struct SiblingBounds {
    reports: bool,
    /// Review 2026-12-22 W3: foreign vaults' reports have their own budget.
    foreign: bool,
    offers: bool,
    kept: bool,
    waiting: bool,
    foreign_emitted: bool,
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static CONFLICT_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Tests only: conflicted copies' vault files read on this thread so far.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn conflict_reads_for_tests() -> usize {
    CONFLICT_READS.with(std::cell::Cell::get)
}

fn note_conflict_read() {
    #[cfg(any(test, feature = "test-support"))]
    CONFLICT_READS.with(|c| c.set(c.get() + 1));
}

/// Whether a merged conflicted package may be discarded ([`SyncedVault::blob_missing_both_sides`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BlobGate {
    /// Every referenced blob is ours (or cannot be recovered from the package either).
    Complete,
    /// Deleting the package could lose this blob: wait for it (`WaitingForBlobs`).
    Missing(Uuid),
    /// Some of our blobs are not checked yet (the poll's budget is spent): continue later.
    Deferred,
}

impl SyncedVault {
    /// Start watching the vault package's parent directory recursively, debounced by
    /// [`crate::DEBOUNCE`] (03 §1, §3): `vault.bin` and sibling `*.vault` packages count;
    /// a blob in `attachments/` only yields [`SyncEvent::AttachmentsChanged`];
    /// `backups/` and everything else is ignored. Existing `*.vault` siblings are queued once, so
    /// conflicted packages created while the app was not running are picked up by the first
    /// [`poll`]. A no-op if already watching. Nothing is processed until [`poll`] is called.
    ///
    /// Packages already waiting for blobs are reported again ([`SyncEvent::WaitingForBlobs`])
    /// when the start-up scan re-checks them, and so are unreadable candidates
    /// ([`SyncEvent::UnreadableConflict`]): whatever happened while unwatched is unknown.
    ///
    /// [`poll`]: SyncedVault::poll
    pub fn start_watching(&mut self) -> Result<(), SyncError> {
        if self.watcher.is_none() {
            // Before the start-up scan, which then queues what this put back.
            self.recover_leftovers();
            self.waiting_for_blobs.clear();
            self.unreadable_conflicts.clear();
            self.watcher = Some(Watcher::start(&self.path)?);
        }
        Ok(())
    }

    /// Stop watching and discard queued signals. Dropping the debouncer only sets its stop
    /// flag; it does not join, so its threads wind down shortly after this returns (any signal
    /// they still send goes nowhere).
    /// Also forgets which packages were reported as waiting for blobs and which candidates
    /// as unreadable: nothing tells us if they disappear while unwatched.
    pub fn stop_watching(&mut self) {
        self.watcher = None;
        self.waiting_for_blobs.clear();
        self.unreadable_conflicts.clear();
    }

    pub fn is_watching(&self) -> bool {
        self.watcher.is_some()
    }

    /// Process queued watcher work on this thread: the primary first (03 §3), then up to
    /// [`CANDIDATES_PER_POLL`] candidate conflicted packages (03 §6); further candidates stay
    /// queued for the next call, so one call never holds the caller's thread for long.
    /// Outcomes are reported as [`SyncEvent`]s, never as errors. Returns the amount of work
    /// done (signals drained plus candidates processed; 0 when idle or not watching; a blob
    /// event alone counts 0 although it emits [`SyncEvent::AttachmentsChanged`]). Call it
    /// from the app's tick.
    ///
    /// Bounds (review finding \[11\]): the watcher's channel holds [`SIGNAL_CAPACITY`] signals;
    /// a signal that does not fit sets a flag that makes this call reconcile the primary and
    /// rescan. At most [`MAX_PENDING_CANDIDATES`] candidates are queued; more (a dropped
    /// event, or a scan that matched more) are picked up by paged rescans as the queue
    /// drains. The first overflow in an episode is logged as a warning only, never a
    /// [`SyncEvent`]: it is benign, and the app would show an event as an error (03 §2
    /// "Watcher bounds").
    ///
    /// [`CANDIDATES_PER_POLL`]: crate::watch::CANDIDATES_PER_POLL
    /// [`SIGNAL_CAPACITY`]: crate::watch::SIGNAL_CAPACITY
    /// [`MAX_PENDING_CANDIDATES`]: MAX_PENDING_CANDIDATES
    pub fn poll(&mut self) -> usize {
        if self.watcher.is_none() {
            return 0;
        }
        // Room again for candidates left unremembered at a cap: rescan for them.
        let room = self.room_again();
        // L-67: a new poll may emit one sibling's `ForeignVault`.
        self.sibling_bounds.foreign_emitted = false;
        // Hidden leftovers a bounded pass did not reach (finding 66): the next pass now.
        let leftovers = if std::mem::take(&mut self.leftovers_more) {
            self.recover_leftovers()
        } else {
            Vec::new()
        };
        // Copies held while the package folder was replaced (finding 23): back to the queue
        // once it is back. While unlocked nothing else waits here (`after_unlock` hands every
        // pending copy to the queue when watching).
        let release =
            self.unlocked.is_some() && !self.pending_conflicts.is_empty() && self.package_intact();
        let Some(watcher) = &mut self.watcher else {
            return 0;
        };
        if room {
            watcher.queue.request_scan();
        }
        if release {
            while let Some(path) = self.pending_conflicts.pop() {
                watcher.queue.push(path);
            }
        }
        let restored = leftovers.len();
        for path in leftovers {
            watcher.queue.push(path);
        }
        let mut drained = 0;
        let mut primary = false;
        let mut errors = Vec::new();
        // Bounded: the channel never holds more than SIGNAL_CAPACITY.
        for signal in watcher.signals.try_iter() {
            drained += 1;
            match signal {
                WatchSignal::PrimaryChanged => primary = true,
                WatchSignal::CandidateConflict(p) => {
                    watcher.queue.push(p);
                }
                WatchSignal::Error(msg) => errors.push(msg),
            }
        }
        // Review 2026-12-11 L-59 follow-up: a package waiting for blobs is looked at again
        // when the blob it waits on changes in our `attachments/` (a directory removed, a
        // download finished), and every one of them once when events may have been lost (by
        // the rescan below).
        // Nothing else re-reads it: a blob change no waiting package cares about reads none.
        let changed = watcher.take_blob_changes();
        let mut rechecks = Vec::new();
        if watcher.rescan.swap(false, Ordering::AcqRel) {
            drained += 1;
            primary = true;
            // The rescan queues every candidate again, waiting packages included (once).
            watcher.queue.request_scan();
        } else if self.unlocked.is_some() {
            rechecks.extend(
                self.waiting_for_blobs
                    .values()
                    .filter(|w| changed.overflow || changed.ids.contains(&w.on))
                    .map(|w| w.path.clone()),
            );
        }
        // Never a merge or a save: blobs are immutable and not part of `vault.bin`. Not
        // counted in the return value either: callers treat work done as "the vault file was
        // re-read" (the app clears its waiting-for-cloud state on it).
        let blobs = watcher.attachments.swap(false, Ordering::AcqRel);
        watcher.scan_if_due();
        let batch: Vec<PathBuf> = std::iter::from_fn(|| watcher.queue.pop())
            .take(CANDIDATES_PER_POLL)
            .collect();
        // A re-check already in this batch runs once, as a candidate; past the per-poll bound
        // the rest wait in the queue (and count there, like any candidate).
        rechecks.retain(|p| {
            let key = package::path_key(p);
            !batch.iter().any(|b| package::path_key(b) == key)
        });
        if rechecks.len() > CANDIDATES_PER_POLL {
            for path in rechecks.split_off(CANDIDATES_PER_POLL) {
                watcher.queue.push(path);
            }
        }
        let report_overflow = watcher.queue.take_overflow_report();
        for msg in errors {
            tracing::warn!(error = %msg, "watcher error");
            self.emit(SyncEvent::Error(msg));
        }
        if report_overflow {
            tracing::warn!(
                cap = MAX_PENDING_CANDIDATES,
                "too many conflict candidates; processing them in batches"
            );
        }
        // Finding 23: a replaced package folder is reported once and not read; the original
        // coming back is reconciled as usual.
        if primary && self.note_package_state() && self.reconcile_primary_reporting() {
            self.dirty = true;
            if let Err(e) = self.save() {
                self.emit_error(e);
            }
        }
        if blobs {
            self.note_attachments_changed();
        }
        let processed = batch.len();
        // Own-blob authentications are budgeted per poll (finding 3 follow-up); a package
        // whose checks were put off is queued again, so the next poll continues it (and
        // returns more than 0) without waiting for a filesystem event.
        self.set_blob_budget(true);
        let mut again = Vec::new();
        for path in batch {
            if self.on_candidate_conflict(&path, None) {
                // Package folder replaced (finding 23): held until it is back.
                self.pending_conflicts.push(path);
            } else if self.take_blob_deferred() {
                again.push(path);
            }
        }
        // Re-checks count as work only when they changed something: merged something new or
        // the package stopped waiting (absorbed, gone, or unusable now).
        let mut progressed = 0;
        for path in rechecks {
            let key = package::path_key(&path);
            let before = self.waiting_for_blobs.get(&key).map(|w| w.merges);
            if self.on_candidate_conflict(&path, None) {
                self.pending_conflicts.push(path);
            } else if self.take_blob_deferred() {
                again.push(path);
            }
            if self.waiting_for_blobs.get(&key).map(|w| w.merges) != before {
                progressed += 1;
            }
        }
        self.set_blob_budget(false);
        if let Some(watcher) = &mut self.watcher {
            for path in again {
                watcher.queue.push(path);
            }
        }
        drained + processed + restored + progressed
    }

    /// Tests only: candidates queued for `poll` (0 when not watching).
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn pending_candidates_for_tests(&self) -> usize {
        self.watcher.as_ref().map_or(0, |w| w.queue.len())
    }

    /// Tests only: entries in `password_failed` and `password_turns` (bug hunt 2026-12-24 L1).
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn password_memory_for_tests(&self) -> [usize; 2] {
        [self.password_failed.len(), self.password_turns.len()]
    }

    /// Tests only: entries in `sibling_reports`, `kept_copies` and `waiting_for_blobs` (L-67).
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn sibling_maps_for_tests(&self) -> [usize; 3] {
        [
            self.sibling_reports.len(),
            self.kept_copies.len(),
            self.waiting_for_blobs.len(),
        ]
    }

    /// Tests only: what the watcher thread does for an event on one of our blobs (sets the
    /// flag the next `poll` turns into one [`SyncEvent::AttachmentsChanged`]).
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn simulate_blob_change_for_tests(&mut self, id: Uuid) {
        if let Some(w) = &self.watcher {
            w.note_blob_change(id);
        }
    }

    /// Tests only: the flag alone, as before blob ids were recorded (no waiting package is
    /// re-checked by it).
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn simulate_blob_event_for_tests(&mut self) {
        if let Some(w) = &self.watcher {
            w.attachments.store(true, Ordering::Release);
        }
    }

    /// Tests only: lose every queued signal and candidate, as if the channel had been full
    /// when they were sent, and set the flag the watcher thread sets then (the next `poll`
    /// reconciles the primary and rescans).
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn simulate_signal_overflow_for_tests(&mut self) {
        if let Some(w) = &mut self.watcher {
            w.signals.try_iter().for_each(drop);
            while w.queue.pop().is_some() {}
            w.rescan.store(true, Ordering::Release);
        }
    }

    /// 03 §3 steps 1-6 for `<name>.vault/vault.bin`. Returns `true` when ours now holds something the
    /// file lacks, i.e. the caller must write (`poll` saves; `save` is about to).
    ///
    /// `Err` only when the primary could not be read (cloud timeout, I/O); `CloudUnavailable`
    /// is emitted for the former. `save` propagates it rather than overwriting a version it
    /// has not merged.
    pub(super) fn reconcile_primary(&mut self) -> Result<bool, SyncError> {
        let seen_before = (self.last_written, self.primary_seen, self.primary_missing);
        let bytes = match self.read_primary_if_changed() {
            Ok(Some(bytes)) => bytes,
            Ok(None) => return Ok(false),
            // Never a file we wrote: handled like a corrupt primary (03 §3 step 3), never
            // parsed or adopted; ours is kept and rewrites it on the next save.
            Err(SyncError::PrimaryTooLarge(path)) => {
                tracing::warn!(path = %path.display(), "primary exceeds the vault file size cap");
                self.mark_corrupt();
                return Ok(false);
            }
            Err(e) => return Err(e),
        };
        // L-60: during a restore (and after one whose save failed, until a save succeeds), a
        // version that landed since the pre-restore copy is kept first. If that fails, this
        // read never happened: the file is read and merged again by the next reconcile
        // instead of being taken as already seen.
        if let Err(e) = self.keep_landed_primary(&bytes) {
            (self.last_written, self.primary_seen, self.primary_missing) = seen_before;
            return Err(e);
        }
        let Some(theirs) = self.vet_primary(&bytes) else {
            return Ok(false);
        };
        // Step 5: locked. The on-disk copy becomes what the next unlock opens; the last
        // verified copy is kept in case this one turns out tampered.
        if self.unlocked.is_none() {
            self.replace_locked_unverified(theirs);
            self.emit(SyncEvent::ChangedWhileLocked);
            return Ok(false);
        }
        // Step 6.
        Ok(match self.open_with_current_key(&theirs) {
            Ok(opened) => {
                self.key_mismatch = false;
                self.locked = theirs;
                self.locked_fallback = None;
                self.merge_in(opened)
            }
            Err(VaultError::WrongPassword) => {
                let rotated = self
                    .unlocked
                    .as_ref()
                    .is_some_and(|ours| looks_rotated(ours.header(), theirs.header()));
                tracing::warn!(path = %self.file.display(), rotated, "on-disk vault does not open with our key");
                // `unlock(password)` re-opens exactly this version.
                self.replace_locked_unverified(theirs);
                self.key_mismatch = true;
                self.emit(if rotated {
                    SyncEvent::KeyRotatedOnDisk
                } else {
                    SyncEvent::KeyMismatch
                });
                false
            }
            // Tampered, or anything else that fails after the parse (e.g. a malformed
            // decrypted record): the file is unusable, ours wins.
            Err(e) => {
                tracing::warn!(error = %e, "primary failed its integrity check");
                self.mark_corrupt();
                false
            }
        })
    }

    /// `reconcile_primary` for callers that report rather than propagate (poll, unlock).
    fn reconcile_primary_reporting(&mut self) -> bool {
        match self.reconcile_primary() {
            Ok(need_write) => need_write,
            // Already reported as CloudUnavailable.
            Err(SyncError::Cloud(_)) => false,
            Err(e) => {
                self.emit_error(e);
                false
            }
        }
    }

    /// Steps 1-2 (after `ensure_downloaded`): the primary's bytes if they differ from what we
    /// last wrote or read, recording them as seen. `None` when unchanged, missing or
    /// unavailable (events emitted as needed).
    fn read_primary_if_changed(&mut self) -> Result<Option<Vec<u8>>, SyncError> {
        self.ensure_primary_downloaded()?;
        // Step 1: (mtime, ctime, inode, size) pre-check against our own last write. One handle
        // for the stat and the read, so both describe the same file even if the path is
        // replaced meanwhile. Never through a symlink, only a regular file.
        let mut file = match package::open_regular(&self.file) {
            Ok(f) => f,
            Err(e) if e.kind() == ErrorKind::NotFound => {
                // Deleted (or a provider's delete-then-create). Nothing to merge, but our
                // in-memory copy is now the only one: make sure it gets written.
                tracing::debug!(path = %self.file.display(), "primary missing");
                self.note_primary_missing();
                return Ok(None);
            }
            Err(e) => return Err(read_error(&self.file, e)),
        };
        self.primary_missing = false;
        let meta = file.metadata().map_err(|e| SyncError::io(&self.file, e))?;
        // What a following save may replace (and nothing else).
        self.primary_seen = Some(FileId::of(&meta));
        if let Some(lw) = self.last_written.filter(|lw| lw.stat_matches(&meta)) {
            // Unchanged since we last wrote or read it: those bytes' hash identifies it.
            self.primary_seen = Some(FileId::of(&meta).with_hash(lw.hash));
            return Ok(None);
        }
        // Step 2: hash check, on at most `MAX_VAULT_FILE_SIZE` bytes.
        let bytes = match read_handle_capped(&mut file, &meta, MAX_VAULT_FILE_SIZE) {
            Ok(b) => b,
            Err(e) => {
                if e.kind() == ErrorKind::FileTooLarge {
                    // Remember the stat (with a hash nothing matches), so repeated events for
                    // this same file stop at step 1 instead of reporting it again.
                    let mut seen = fingerprint(Some(&meta), &[]);
                    seen.size = meta.len();
                    seen.hash = [0; 32];
                    self.last_written = Some(seen);
                    // W1: the size cap does not override the label. Only the prefix goes on,
                    // to `vet_primary`'s version arm (block, no damage, nothing written).
                    if let Some((prefix, _)) = super::oversized_block(&file) {
                        return Ok(Some(prefix));
                    }
                }
                return Err(read_error(&self.file, e));
            }
        };
        let hash = *blake3::hash(&bytes).as_bytes();
        self.primary_seen = Some(FileId::of(&meta).with_hash(hash));
        let unchanged = self.last_written.is_some_and(|lw| lw.hash == hash);
        // Either way this version has now been seen: refresh the stat so repeated events for
        // the same bytes stop at step 1.
        self.last_written = Some(fingerprint(Some(&meta), &bytes));
        Ok((!unchanged).then_some(bytes))
    }

    /// `ensure_downloaded` for the primary; on failure emits `CloudUnavailable` and returns
    /// the error.
    pub(super) fn ensure_primary_downloaded(&self) -> Result<(), SyncError> {
        if let Err(e) = self.hooks.ensure_downloaded(&self.file, DOWNLOAD_TIMEOUT) {
            self.cloud_unavailable(&self.file, &e);
            return Err(e.into());
        }
        Ok(())
    }

    /// Steps 3-4 plus the save-block bookkeeping: the parsed vault if it is a valid file of
    /// this vault in a supported format (which also lifts any [`SaveBlocked`]).
    fn vet_primary(&mut self, bytes: &[u8]) -> Option<LockedVault> {
        match LockedVault::parse(bytes) {
            // Version 0 is damage, not "newer" or "older" (01 §1): it falls to the
            // corruption arm below.
            Err(VaultError::UnsupportedVersion(v))
                if let Some(blocked) = SaveBlocked::for_version(v) =>
            {
                // Labelled newer (written by a newer build) or older (a format this build no
                // longer reads, which an older build may): never overwrite it, and unlike
                // corruption do not schedule a rewrite. The label is what the file claims.
                if v > vault_core::FORMAT_VERSION {
                    tracing::warn!(version = v, "primary written by a newer format version");
                } else {
                    tracing::warn!(
                        version = v,
                        "primary labelled with a previous format version no longer supported"
                    );
                }
                self.set_save_blocked(blocked);
                None
            }
            Err(e) => {
                tracing::warn!(error = %e, "primary is unreadable; keeping in-memory state");
                self.mark_corrupt();
                None
            }
            Ok(v) if v.vault_id() != self.locked.vault_id() => {
                tracing::warn!(path = %self.file.display(), "primary now holds a different vault");
                self.emit(SyncEvent::ForeignVault);
                self.set_save_blocked(SaveBlocked::ForeignVault);
                None
            }
            Ok(v) => {
                if let Some(was) = self.save_blocked.take() {
                    tracing::info!(?was, "valid primary is back; saving allowed again");
                }
                Some(v)
            }
        }
    }

    /// Record a save block and report it as [`SyncEvent::SaveBlocked`] when it is new (03 §3),
    /// so a file that keeps firing watcher events is reported once.
    fn set_save_blocked(&mut self, blocked: SaveBlocked) {
        if self.save_blocked.replace(blocked) != Some(blocked) {
            self.emit(SyncEvent::SaveBlocked(blocked));
        }
    }

    /// `locked` becomes a version not yet verified; keep the last verified one as fallback.
    fn replace_locked_unverified(&mut self, theirs: LockedVault) {
        let prev = std::mem::replace(&mut self.locked, theirs);
        if self.locked_fallback.is_none() {
            self.locked_fallback = Some(prev);
        }
    }

    /// 03 §3 step 6b-d: merge `theirs` into ours and report. Returns whether a write is needed:
    /// when ours changed (step 6c) **or** when the disk copy lacks something ours has.
    ///
    /// The second case is not in the spec but is required for convergence: if the other device
    /// overwrote our newer state (say our later delete) with its older one, ours wins every
    /// item, "ours changed" is false, and without a write the other device would never see
    /// our state. Detected by merging ours back into the opened disk copy (merge is
    /// commutative, so that is exactly "would the file change").
    fn merge_in(&mut self, mut theirs: UnlockedVault) -> bool {
        let Some(ours) = self.unlocked.as_mut() else {
            return false;
        };
        let password_before = PasswordSlots::of(ours.header());
        // Opened with our key, so a refusal needs a file no honest device writes; it is
        // reported.
        let report = match ours.merge_from(&theirs) {
            Ok(r) => r,
            Err(e) => return self.refuse_unmerged_primary(e.into()),
        };
        let password_changed =
            report.header_updated && PasswordSlots::of(ours.header()) != password_before;
        let disk_behind = match theirs.merge_from(ours) {
            Ok(r) => r.changed(),
            Err(e) => return self.refuse_unmerged_primary(e.into()),
        };
        tracing::debug!(?report, "merged external change");
        // A reference the merge brought back may name a quarantined blob (M-02).
        if report.changed() {
            self.restore_quarantined_blobs();
        }
        // `locked` is the file just merged (set by the caller).
        let peer = Freshness::of(&self.locked);
        self.emit(SyncEvent::Merged(MergeEvent { report, peer }));
        if password_changed {
            self.note_password_changed_elsewhere();
        }
        report.changed() || disk_behind
    }

    /// Review N1: the primary just read (recorded as seen, `locked` set to it) could not be
    /// merged. Without more, the next save would find it unchanged and write over it
    /// unmerged; stand in a key mismatch instead, as for a file our key does not open: saving
    /// refuses, lock keeps an Unsaved copy, and the password unlock re-opens this file and
    /// merges it.
    /// Returns `false` (nothing to write).
    fn refuse_unmerged_primary(&mut self, e: SyncError) -> bool {
        tracing::warn!(error = %e, "on-disk vault could not be merged; saving refused until the password is entered");
        self.emit_error(e);
        self.key_mismatch = true;
        self.emit(SyncEvent::KeyMismatch);
        false
    }

    /// The merge just adopted another device's header with other password slots or KDF
    /// parameters: the master password was changed there. The session keeps working (same
    /// vault key); the app locks on the event (owner decision 2026-12-04).
    fn note_password_changed_elsewhere(&self) {
        tracing::info!("adopted a header whose master password was changed on another device");
        self.emit(SyncEvent::PasswordChangedElsewhere);
    }

    /// 03 §6 for a candidate: a sibling `*.vault` package, or a per-file copy of `vault.bin`
    /// inside our package.
    ///
    /// Returns `true` when the copy was NOT looked at because our package folder is replaced
    /// (finding 23: merging needs a write into it, and the folder moved away may itself be the
    /// candidate); the caller keeps it in `pending_conflicts`, which `poll` hands back to the
    /// queue once the folder is back (or the next unlock does).
    ///
    /// `typed`: the password just entered, at a password unlock only (`after_unlock`): a copy
    /// our key does not open is tried with it if its KDF costs no more than `typed.opened`
    /// (M-11).
    /// `None` from `poll`.
    fn on_candidate_conflict(&mut self, path: &Path, typed: Option<Typed<'_>>) -> bool {
        if !self.note_package_state() {
            tracing::debug!(path = %path.display(), "package folder replaced; conflict copy deferred");
            return true;
        }
        if path
            .parent()
            .is_some_and(|p| package::path_key(p) == package::path_key(&self.path))
        {
            self.on_file_conflict(path, typed);
        } else {
            self.on_package_conflict(path, typed);
        }
        false
    }

    /// 03 §6 for `<pkg>/vault 2.bin`, `<pkg>/vault (… conflicted copy …).bin`, …
    fn on_file_conflict(&mut self, path: &Path, typed: Option<Typed<'_>>) {
        let Some(kind) = path
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(classify_inner)
        else {
            return;
        };
        match fs::symlink_metadata(path) {
            Ok(m) if m.is_file() => {}
            // A symlink, FIFO or other special file (03 §2 D-1): never followed or opened, and
            // never skipped silently.
            Ok(_) => return self.report_unreadable(path, UNSAFE_ENTRY),
            Err(_) => {
                self.forget_sibling(path);
                return;
            }
        }
        let Some((opened, merged)) = self.open_conflict(path, path, kind, typed) else {
            return;
        };
        let Some(report) = self.merge_conflict(path, &opened, merged, None, typed) else {
            return;
        };
        if kind == ConflictKind::Generic {
            return self.keep_merged(path, merged, report);
        }
        // A provider's copy, merged and saved: nothing left to give (owner decision 2026-12-01).
        let discarded = discard::discard_file(path, &merged);
        self.after_discard(path, report, discarded);
    }

    /// A merged candidate that is not a provider's conflict pattern (a copy the user made,
    /// 03 §6 "Generic"): left in place untouched, reported once for these bytes; the same
    /// bytes are not merged or reported again (code review 2026-12-01).
    fn keep_merged(&mut self, path: &Path, merged: [u8; 32], report: MergeReport) {
        tracing::info!(path = %path.display(), "merged a vault copy that is not a provider's conflict copy; left in place");
        self.forget_sibling(path);
        let key = package::path_key(path);
        if self.kept_copies.len() >= MAX_PENDING_CANDIDATES {
            // L-67: merged (nothing is lost) but not remembered, so its next event merges it
            // again; reported only if it changed ours, so re-merges of the same bytes stay
            // silent. Remembered after a rescan once there is room.
            warn_at_cap(&mut self.sibling_bounds.kept, "kept vault copies");
            if report.changed() {
                self.emit(SyncEvent::ConflictAbsorbed {
                    path: path.to_owned(),
                    report,
                });
            }
            return;
        }
        self.kept_copies.insert(key, (path.to_owned(), merged));
        self.emit(SyncEvent::ConflictAbsorbed {
            path: path.to_owned(),
            report,
        });
    }

    /// Steps 4-5 after a merged and saved copy at `path` was handed to [`discard`]: report it
    /// absorbed once its vault file is gone; otherwise keep `report` for the next attempt (a
    /// replaced copy is merged again on the event its replacement fires).
    fn after_discard(
        &mut self,
        path: &Path,
        report: MergeReport,
        discarded: Result<Discarded, SyncError>,
    ) {
        match discarded {
            Ok(Discarded::Gone) => {
                tracing::info!(path = %path.display(), "merged and deleted conflicted copy");
            }
            Ok(Discarded::Leftovers(n)) => {
                tracing::info!(path = %path.display(), left = n, "merged conflicted package; deleted its vault file and our files, left entries we do not recognise");
            }
            Ok(Discarded::Replaced) => {
                tracing::info!(path = %path.display(), "conflicted copy changed since it was merged; kept for its next event");
                self.stash_unreported(path, report);
                return;
            }
            Ok(Discarded::Stranded(private)) => {
                self.stash_unreported(path, report);
                self.emit(SyncEvent::Error(format!(
                    "{} changed after it was merged and could not be put back; it is kept as {} and merged when watching next starts",
                    sanitised(path),
                    sanitised(&private)
                )));
                return;
            }
            Err(e) => {
                self.stash_unreported(path, report);
                self.emit_error(e);
                return;
            }
        }
        self.forget_sibling(path);
        self.emit(SyncEvent::ConflictAbsorbed {
            path: path.to_owned(),
            report,
        });
    }

    /// 03 §6 for a `*.vault` sibling package.
    fn on_package_conflict(&mut self, path: &Path, typed: Option<Typed<'_>>) {
        let Some(kind) = path
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(|n| classify(n, &self.path.file_name()?.to_string_lossy()))
        else {
            return;
        };
        match fs::symlink_metadata(path) {
            Ok(m) if m.is_dir() => {}
            // A symlink or special file where a package should be (03 §2 D-1): never followed,
            // and never skipped silently.
            Ok(m) if !m.is_file() => return self.report_unreadable(path, UNSAFE_ENTRY),
            // Gone (merged and deleted, here or on another device), or not a package (a plain
            // file is the unsupported single-file layout).
            _ => {
                self.forget_sibling(path);
                return;
            }
        }
        let inner = package::vault_file(path);
        // A provider may create the directory before its contents arrive (the arrival of
        // `vault.bin` fires its own event); asking it to download a file it does not know
        // could block for the whole timeout.
        if fs::symlink_metadata(&inner).is_err() && !self.hooks.is_evicted(&inner) {
            if kind != ConflictKind::Generic {
                // Blobs that arrived after the package's `vault.bin` was merged and deleted
                // (or before it arrived): take the ones we lack, but only those our own items
                // reference, and only after each authenticates against our reference (the
                // package itself is unauthenticated). The remnant stays where it is:
                // a `vault.bin` arriving later must still find it there to be merged.
                let wanted = match &self.unlocked {
                    Some(ours) => wanted_blobs(&[ours]),
                    None => Default::default(),
                };
                match self.copy_missing_blobs(path, &wanted) {
                    Ok(0) => {}
                    Ok(n) => {
                        tracing::info!(path = %path.display(), copied = n, "copied blobs from a conflicted package without vault.bin")
                    }
                    Err(SyncError::Cloud(e)) => self.cloud_unavailable(path, &e),
                    Err(e) => self.emit_error(e),
                }
            }
            tracing::debug!(path = %path.display(), "candidate package has no vault.bin");
            // A `vault.bin` arriving later is judged afresh (an offer for the one that
            // left goes with it, and its report, I-49).
            self.unreadable_conflicts.remove(&package::path_key(path));
            self.drop_offer(&package::path_key(path));
            return;
        }
        if kind == ConflictKind::Generic && self.kept_copies.contains_key(&package::path_key(path))
        {
            // A kept copy whose blobs may still be arriving: take the ones our items lack
            // (never replacing). Its unchanged `vault.bin` is skipped in `open_conflict`.
            if let Some(ours) = &self.unlocked {
                let wanted = wanted_blobs(&[ours]);
                if let Err(e) = self.copy_missing_blobs(path, &wanted) {
                    tracing::warn!(path = %path.display(), error = %e, "could not copy blobs from a kept vault copy");
                }
            }
        }
        let Some((opened, merged)) = self.open_conflict(path, &inner, kind, typed) else {
            return;
        };
        // The merge copies the blobs its result references from the package before it saves
        // (03 §6 step 4).
        let Some(report) = self.merge_conflict(path, &opened, merged, Some(path), typed) else {
            return;
        };
        if kind == ConflictKind::Generic {
            // Kept, so nothing to wait for: a blob arriving later is copied on its event.
            return self.keep_merged(path, merged, report);
        }
        // A blob the package's items reference may still be arriving inside it: deleting the
        // package now would strand it. Keep the package until the blob shows up (its arrival
        // is an event for this package).
        let gate = self.blob_missing_both_sides(path, &opened);
        if gate == BlobGate::Deferred {
            // Our blobs are not all checked yet (this poll's budget is spent): neither
            // absorbed nor waiting; the next poll continues. The merge report is carried to
            // the eventual `ConflictAbsorbed`.
            tracing::debug!(path = %path.display(), "conflicted package merged; checking our blobs continues next poll");
            self.stash_unreported(path, report);
            return;
        }
        if let BlobGate::Missing(id) = gate {
            tracing::info!(path = %path.display(), attachment = %id, "conflicted package merged; waiting for its blobs before deleting it");
            // Once per deferred package, not on every re-check while nothing arrived; again
            // when a re-check merged something new (the copy's `vault.bin` was replaced).
            let key = package::path_key(path);
            let full = self.waiting_for_blobs.len() >= MAX_PENDING_CANDIDATES;
            let first = match self.waiting_for_blobs.entry(key) {
                Entry::Vacant(_) if full => {
                    // L-67: kept in place but neither remembered nor reported; its report
                    // waits for the event that finds it again (a rescan once there is room).
                    warn_at_cap(
                        &mut self.sibling_bounds.waiting,
                        "packages waiting for blobs",
                    );
                    self.stash_unreported(path, report);
                    return;
                }
                Entry::Vacant(slot) => {
                    slot.insert(WaitingCopy {
                        path: path.to_owned(),
                        on: id,
                        merges: 0,
                    });
                    true
                }
                Entry::Occupied(mut slot) => {
                    let w = slot.get_mut();
                    w.on = id;
                    if report.changed() {
                        w.merges = w.merges.wrapping_add(1);
                    }
                    false
                }
            };
            if first || report.changed() {
                self.emit(SyncEvent::WaitingForBlobs {
                    path: path.to_owned(),
                    report,
                });
            }
            return;
        }
        // Steps 4-5: every blob a merged item references is ours now; the rest are orphans.
        let discarded = discard::discard_package(path, &merged);
        self.after_discard(path, report, discarded);
    }

    /// Steps 1-2 for the conflicted vault file `inner` of candidate `path`: read, parse, check
    /// the vault id, defer while locked, open with our key, else with `typed` (the password
    /// just entered at a password unlock, as the unlock opens the primary). `None` (after
    /// reporting as needed) when there is nothing to merge now.
    fn open_conflict(
        &mut self,
        path: &Path,
        inner: &Path,
        kind: ConflictKind,
        typed: Option<Typed<'_>>,
    ) -> Option<(UnlockedVault, [u8; 32])> {
        note_conflict_read();
        // A key offer is judged again from scratch: whatever the copy is now decides whether
        // it is offered again (owner decision 2026-12-22 on review W-b).
        let offered = self.key_offers.remove(&package::path_key(path));
        let read = self.read_parsed(inner);
        if read.as_ref().is_ok_and(Option::is_none) || read.is_err() {
            // Security review 2026-12-23 I-49: an offer dropped by a failed read takes its
            // report with it, so the same bytes seen again are judged afresh (reported, or
            // offered again by a password step) instead of matching the report silently.
            self.drop_offer(&package::path_key(path));
        }
        let read = match read {
            Ok(Some(r)) => r,
            Ok(None) => {
                // Vanished since the stat: whatever arrives next is judged afresh.
                self.unreadable_conflicts.remove(&package::path_key(path));
                return None;
            }
            Err(SyncError::Cloud(e)) => {
                self.cloud_unavailable(inner, &e);
                return None;
            }
            // A package's `vault.bin` that is a symlink or special file, or a per-file copy
            // swapped to one since the lstat (03 §2 D-1): refused unopened, reported once.
            Err(SyncError::UnsafePackageEntry(_)) => {
                self.report_unreadable(path, UNSAFE_ENTRY);
                return None;
            }
            Err(e) => {
                self.emit_error(e);
                return None;
            }
        };
        let hash = *blake3::hash(&read.bytes).as_bytes();
        // Step 1. A file that does not parse (damaged, or another format version) is not ours
        // to judge: leave it where it is, report it once, and look again on its next event.
        // A copy still downloading never gets here (`ensure_downloaded` above).
        let key = package::path_key(path);
        let theirs = match read.parsed {
            Ok(v) => {
                self.unreadable_conflicts.remove(&key);
                v
            }
            Err(e) => {
                tracing::debug!(path = %path.display(), error = %e, "leaving unreadable conflict candidate in place");
                self.report_unreadable(path, hash);
                return None;
            }
        };
        if kind == ConflictKind::Generic
            && self.kept_copies.get(&key).is_some_and(|(_, h)| *h == hash)
        {
            tracing::debug!(path = %path.display(), "kept vault copy unchanged; not merging it again");
            return None;
        }
        if theirs.vault_id() != self.locked.vault_id() {
            tracing::info!(path = %path.display(), "a different vault sits beside ours");
            // Review of the fixes, second pass, LOW-B: no failure of ours is kept for it.
            self.password_failed.remove(&package::path_key(path));
            self.report_sibling_once(path, hash, SiblingReport::Foreign, SyncEvent::ForeignVault);
            return None;
        }
        // Step 2: no key while locked; defer (deduplicated by path key and capped: a copy
        // past the cap is found again by the rescan after the unlock).
        if self.unlocked.is_none() {
            self.pending_conflicts.push(path.to_owned());
            tracing::info!(path = %path.display(), ?kind, "conflicted copy queued until unlock");
            return None;
        }
        // Review N3: the password KDF costs about a second. These bytes already failed with
        // the password of a primary whose password slots are the same as now: that password
        // fails again, so it is not tried (the copy stays reported).
        let key = package::path_key(path);
        let slots = PasswordSlots::of(self.locked.header());
        let tried = self
            .password_failed
            .get(&key)
            .is_some_and(|(h, s)| *h == hash && *s == slots);
        let mut failed_now = false;
        let opened = self.open_with_current_key(&theirs).or_else(|e| {
            // An older key (we rotated since): the password
            // just entered may open it, as it opens a re-keyed primary at unlock.
            let Some(typed) = typed.filter(|_| !tried) else {
                return Err(e);
            };
            // M-11: the copy's KDF parameters are unauthenticated. No derivation costlier
            // than the one that just opened the vault file: such a copy stays as one the
            // password does not open (reported, kept, tried at later password unlocks).
            if !within_cost(&theirs.header().kdf, typed.opened) {
                tracing::warn!(path = %path.display(), "conflicted copy asks for a costlier password derivation than the vault file; not tried");
                // Review of the 2026-12-23 fixes, B: recorded like a copy the password did not
                // open, so it waits behind untried copies; the slots include the file's KDF,
                // so a file that comes to cost as much tries it again.
                failed_now = true;
                return Err(e);
            }
            let mut v = theirs
                .unlock(typed.password)
                .inspect_err(|_| failed_now = true)?;
            v.set_device_id(self.device_id);
            tracing::info!(path = %path.display(), "conflicted copy opened with the password just entered");
            Ok(v)
        });
        if failed_now {
            record_failure(
                &mut self.password_failed,
                &key,
                (hash, slots),
                MAX_UNREPORTED_MERGES,
            );
        }
        // These very bytes were offered for their key (W-b, 2026-12-22): not an error now
        // that no password opens them (an event, Touch ID); still offered within the
        // session that offered them, which a lock ends, whether or not a full map kept its
        // report (review 2026-12-22 W3).
        let offered = offered.filter(|(_, h, _)| *h == hash);
        match opened {
            Ok(v) => Some((v, hash)),
            Err(_)
                if offered.is_some()
                    || (self.sibling_reports.get(&key))
                        .is_some_and(|(_, h, k)| (*h, *k) == (hash, SiblingReport::KeyOffer)) =>
            {
                if let Some(offer) = offered {
                    self.key_offers.insert(key, offer);
                }
                None
            }
            Err(e) => {
                // Another key the password (if any) does not open, or damage. Leave it for
                // the user; a later password unlock tries again (`drop_session`).
                tracing::warn!(path = %path.display(), error = %e, "conflicted copy does not open with our key");
                self.report_unmergeable(path, hash, &e);
                None
            }
        }
    }

    /// Report the copy at `path` (contents `hash`) as one that cannot be merged, once per
    /// content: the same bytes failing again (every event, every unlock) stay silent.
    fn report_unmergeable(&mut self, path: &Path, hash: [u8; 32], e: &dyn std::fmt::Display) {
        let event = SyncEvent::Error(format!("could not merge {}: {e}", path.display()));
        self.report_sibling_once(path, hash, SiblingReport::Unmergeable, event);
    }

    /// The copy at `path` (contents `hash`) is under another key and was opened with the
    /// password of a plain unlock: leave it in place untouched, list it in
    /// [`Self::key_offers`] and report it once per content (owner decision 2026-12-22 on
    /// review W-b; security review 2026-12-23 M-13). `replaces_key`: whether its merge would
    /// replace the session's vault key (else its header loses and the session would keep its
    /// key). Not an error, not "wrong password".
    fn offer_key(&mut self, path: &Path, hash: [u8; 32], replaces_key: bool) {
        if replaces_key {
            tracing::warn!(path = %path.display(), "a conflicted copy holds another vault key that would replace the session's; offered, not merged");
        } else {
            tracing::warn!(path = %path.display(), "a conflicted copy holds changes made under another vault key; offered, not merged");
        }
        // At most one poll's worth per unlock, and a lock clears them: the cap is a backstop.
        let key = package::path_key(path);
        if self.key_offers.len() < MAX_PENDING_CANDIDATES || self.key_offers.contains_key(&key) {
            self.key_offers
                .insert(key, (path.to_owned(), hash, replaces_key));
        } else {
            warn_at_cap(&mut self.sibling_bounds.offers, "key offers");
        }
        let event = SyncEvent::KeyOfferedByConflictCopy(path.to_owned());
        self.report_sibling_once(path, hash, SiblingReport::KeyOffer, event);
    }

    /// Drop the offer for path key `key`, and with it the copy's [`SiblingReport::KeyOffer`]
    /// report (security review 2026-12-23 I-49): the copy is judged afresh when seen again.
    fn drop_offer(&mut self, key: &Path) {
        self.key_offers.remove(key);
        if (self.sibling_reports.get(key)).is_some_and(|(_, _, k)| *k == SiblingReport::KeyOffer) {
            self.sibling_reports.remove(key);
        }
    }

    /// Conflicted copies offered in this session (owner decision 2026-12-22 on review W-b;
    /// security review 2026-12-23 M-13): each is under another vault key, was opened with the
    /// password of this session's unlock and was left in place unmerged. Sorted; a copy whose
    /// vault file is no longer there is left out. Empty while locked (a lock ends every
    /// offer; the next password unlock offers the copy again).
    /// [`SyncedVault::accept_key_from_copies`] merges them with the password;
    /// [`Self::key_offers_replacing_key`] says which of them would replace the session's key.
    pub fn key_offers(&self) -> Vec<PathBuf> {
        self.listed_offers(|_| true)
    }

    /// The subset of [`Self::key_offers`] (same order) whose merge would replace the
    /// session's vault key: the copy's header wins the merge (03 §5). The other offers hold
    /// changes made under another, losing vault key; accepting them merges their content and
    /// the session keeps its key. For the wording of a prompt only: accepting takes both
    /// kinds the same way.
    pub fn key_offers_replacing_key(&self) -> Vec<PathBuf> {
        self.listed_offers(|replaces_key| replaces_key)
    }

    fn listed_offers(&self, kind: impl Fn(bool) -> bool) -> Vec<PathBuf> {
        let mut offers: Vec<PathBuf> = self
            .key_offers
            .values()
            .filter(|(_, _, replaces_key)| kind(*replaces_key))
            .map(|(path, _, _)| path.clone())
            .filter(|path| fs::symlink_metadata(self.conflict_vault_file(path)).is_ok())
            .collect();
        offers.sort();
        offers
    }

    /// The vault file of candidate `path`: the file itself for a copy inside our package,
    /// `vault.bin` inside it for a sibling package.
    fn conflict_vault_file(&self, path: &Path) -> PathBuf {
        let inside = path
            .parent()
            .is_some_and(|p| package::path_key(p) == package::path_key(&self.path));
        match inside {
            true => path.to_owned(),
            false => package::vault_file(path),
        }
    }

    /// Step 3: merge `opened` (the copy at candidate `path`) into ours and save. Returns what
    /// this copy changed in ours since it was last reported: this merge's report (the same
    /// type [`SyncEvent::Merged`] carries) folded with any change an earlier attempt made but
    /// could not report. The caller emits it, or hands it back with
    /// [`Self::stash_unreported`] when the copy cannot be deleted. `None` (reported) on failure:
    /// the copy must then stay where it is, and a change this merge made is kept for the retry.
    ///
    /// `hash`: the copy's bytes, for reporting a refused merge once per content. `package`:
    /// the conflicted package, whose blobs the MERGED vault references and we lack are
    /// copied after the merge and before the save (03 §6 step 4; the merge result itself
    /// decides, so a merge that is refused copies nothing, and a reference a removal marker
    /// or the winning copy drops never brings its blob back, hunt 2026-12-07 L1). If that
    /// copy fails the package stays where it is and is retried on its next event or unlock;
    /// the merge stays in memory and is written by the next save, with the package kept as
    /// the source of the blobs. `typed`: see [`Self::on_candidate_conflict`]; unless it
    /// adopts these bytes ([`Typed::adopts`]), a copy under another vault key is never merged
    /// and is offered instead ([`Self::offer_key`]; `None`).
    fn merge_conflict(
        &mut self,
        path: &Path,
        opened: &UnlockedVault,
        hash: [u8; 32],
        package: Option<&Path>,
        typed: Option<Typed<'_>>,
    ) -> Option<MergeReport> {
        let ours = self.unlocked.as_ref()?;
        let key_before = ours.local_state_tag();
        // Security review 2026-12-23 M-13 (owner: the review's option a), on top of the owner
        // decision 2026-12-22 on review W-b: a copy the session's key does not open (opened
        // with the password) proves only that someone who knew this password once wrapped its
        // key, so outside an explicit step neither its key nor its content is taken, whatever
        // its header would do in the merge. It is offered, untouched, with the session as it
        // was. Which kind of offer (would the merge replace the key?) is decided by the merge
        // itself, made on a copy of the session (its own serialisation re-opened with its
        // key, no KDF run) and compared on `local_state_tag`.
        let explicit = typed.is_some_and(|t| t.adopts(path, hash));
        if !explicit && opened.local_state_tag() != key_before {
            let trial = session_copy(ours, self.device_id).map_err(SyncError::from);
            let replaces_key = match trial.and_then(|mut trial| {
                trial.merge_from(opened).map_err(SyncError::from)?;
                Ok(trial.local_state_tag() != key_before)
            }) {
                Ok(replaces_key) => replaces_key,
                Err(e) => {
                    tracing::warn!(path = %path.display(), error = %e, "conflicted copy under another key could not be judged; left in place");
                    self.report_unmergeable(path, hash, &e);
                    return None;
                }
            };
            self.offer_key(path, hash, replaces_key);
            return None;
        }
        let ours = self.unlocked.as_mut()?;
        let password_before = PasswordSlots::of(ours.header());
        let report = match ours.merge_from(opened) {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(path = %path.display(), error = %e, "conflicted copy could not be merged; left in place");
                self.report_unmergeable(path, hash, &e);
                return None;
            }
        };
        // Review W-b: a copy opened with the password at an explicit step can hand the
        // session its key (its header won the merge); unlike the main file, no
        // `KeyRotatedOnDisk` came first.
        let key_changed = ours.local_state_tag() != key_before;
        self.conflict_merges = self.conflict_merges.wrapping_add(1);
        let ours = self.unlocked.as_ref()?;
        // Reported at adoption, ahead of the copy's own event (which may be deferred to a
        // retry): the adoption happens once, in memory, whatever the save does.
        let password_changed =
            report.header_updated && PasswordSlots::of(ours.header()) != password_before;
        // The key change first (review 2026-12-22 W2): the app locks on
        // `PasswordChangedElsewhere` and must have run the key change's cleanup before.
        if key_changed {
            tracing::warn!(path = %path.display(), "the session took its vault key from a conflicted copy");
            self.emit(SyncEvent::KeyChangedByConflictCopy);
        }
        if password_changed {
            self.note_password_changed_elsewhere();
        }
        if report.changed() {
            self.dirty = true;
        }
        let earlier = self.unreported_merges.remove(&package::path_key(path));
        let report = earlier.map_or(report, |e| fold_reports(e, report));
        if let Some(package) = package {
            let wanted = self.unlocked.as_ref().map(|ours| wanted_blobs(&[ours]));
            match self.copy_missing_blobs(package, &wanted.unwrap_or_default()) {
                Ok(0) => {}
                Ok(n) => {
                    tracing::info!(path = %path.display(), copied = n, "copied attachment blobs from conflicted package")
                }
                Err(e) => {
                    self.stash_unreported(path, report);
                    // Review N2: looked at again after the next unlock even if no event for
                    // the package arrives (the fault may be ours: a full disk, a permission).
                    if self.copy_failed.len() < MAX_PENDING_CANDIDATES {
                        self.copy_failed
                            .insert(package::path_key(path), path.to_owned());
                    }
                    match e {
                        SyncError::Cloud(e) => self.cloud_unavailable(path, &e),
                        e => self.emit_error(e),
                    }
                    return None;
                }
            }
        }
        if let Err(e) = self.save_proven() {
            self.stash_unreported(path, report);
            self.emit_error(e);
            return None;
        }
        Some(report)
    }

    /// Save, and prove that `vault.bin` now holds everything ours holds (security review
    /// 2026-12-04 L-48): a conflicted copy may be deleted only after that. A save on a clean
    /// vault writes nothing and reads nothing, so without this a copy holding this Mac's
    /// newest state was deleted while the provider had just put another device's older
    /// version at `vault.bin` (its event not yet polled). Each round reconciles the primary
    /// first (merging a version that landed, marking dirty when the file lacks something
    /// ours has), saves, then reads `vault.bin` again: the bytes this round wrote, or a file
    /// that opens with our key and that merging ours into would not change. A file that
    /// fails the proof makes the next round write. `Err` after [`super::SAVE_ATTEMPTS`]
    /// rounds that each lost to a newer write ([`SyncError::PrimaryChangedDuringSave`]) or on
    /// any save error: the copy must stay.
    fn save_proven(&mut self) -> Result<(), SyncError> {
        for _ in 0..super::SAVE_ATTEMPTS {
            if self.reconcile_primary()? {
                self.dirty = true;
            }
            let writes = self.dirty;
            self.save()?;
            let written = writes
                .then(|| self.last_written.map(|lw| lw.hash))
                .flatten();
            if self.primary_holds_memory(written)? {
                return Ok(());
            }
            tracing::info!(path = %self.file.display(), "vault file does not hold the merged state; writing it");
            self.dirty = true;
        }
        Err(SyncError::PrimaryChangedDuringSave(self.file.clone()))
    }

    /// Whether `vault.bin` as on disk now holds everything ours holds: its bytes are
    /// `written` (what this save just wrote from ours), or it opens with our key and
    /// merging ours into it would change nothing (03 §3 step 6e's test). Missing, unreadable
    /// as a vault of ours or behind: `false`.
    fn primary_holds_memory(&self, written: Option<[u8; 32]>) -> Result<bool, SyncError> {
        let Some(read) = self.read_parsed(&self.file)? else {
            return Ok(false);
        };
        if written.is_some_and(|w| w == *blake3::hash(&read.bytes).as_bytes()) {
            return Ok(true);
        }
        let Some(ours) = self.unlocked.as_ref() else {
            return Ok(false);
        };
        let holds = read
            .parsed
            .ok()
            .filter(|disk| disk.vault_id() == self.locked.vault_id())
            .and_then(|disk| self.open_with_current_key(&disk).ok())
            // A refused merge reads as "does not hold": the
            // next round writes, and the copy is kept if no round proves it.
            .is_some_and(|mut disk| disk.merge_from(ours).is_ok_and(|r| !r.changed()));
        Ok(holds)
    }

    /// Keep a merge `report` for the copy at `path` that no event carried (the save or the delete
    /// failed) until the copy's next `WaitingForBlobs` / `ConflictAbsorbed`. Unchanged reports
    /// are not kept; past [`MAX_UNREPORTED_MERGES`] copies a new one is dropped (logged).
    fn stash_unreported(&mut self, path: &Path, report: MergeReport) {
        if !report.changed() {
            return;
        }
        let key = package::path_key(path);
        if !self.unreported_merges.contains_key(&key)
            && self.unreported_merges.len() >= MAX_UNREPORTED_MERGES
        {
            tracing::warn!(path = %path.display(), "too many conflicted copies with unreported merges; not tracking this one");
            return;
        }
        self.unreported_merges.insert(key, report);
    }

    /// An attachment that `theirs` (the conflicted copy at `path`) references and our merged
    /// vault still references, for which deleting the package could lose the only good blob:
    /// ours is absent (and not evicted) after `copy_missing_blobs`, as before; or, security
    /// scan 2026-12-05 finding 3, ours is present but does not authenticate against the
    /// reference while the package's copy authenticates (it could not be published) or is a
    /// right-sized copy that cannot be checked because it is evicted; or, review 2026-12-11
    /// L-59, a non-file (directory, symlink, FIFO, socket) sits at our path while the package's
    /// copy is such a copy (nothing is published over it). An evicted blob of ours is
    /// taken as present (never downloaded to be checked); when the package's copy is bad too,
    /// nothing is waited for. Checks are memoised per file stamp ([`Refs`](crate::attachments::Refs)) and, inside
    /// `poll`, budgeted: a check put off makes the answer [`BlobGate::Deferred`] unless some
    /// blob is already known missing.
    fn blob_missing_both_sides(&self, path: &Path, theirs: &UnlockedVault) -> BlobGate {
        let Some(ours) = self.unlocked.as_ref() else {
            return BlobGate::Complete;
        };
        let refs = wanted_blobs(&[ours]);
        let checks = self.blob_refs(refs.clone());
        let src_dir = package::attachments_dir(path);
        let mut deferred = false;
        for id in theirs.attachment_ids().filter(|id| refs.contains_key(id)) {
            let local = attachments::blob_path(&self.path, id);
            // Review 2026-12-11 L-59: anything but a regular file at our path (a directory, a
            // symlink, a FIFO, a socket) is never opened, followed or moved, and holds no blob:
            // like a blob of ours that fails to authenticate, the package waits while its copy
            // is good. An evicted regular file of ours is taken as present (as before).
            let ours_is_file = match fs::symlink_metadata(&local) {
                Ok(m) if !m.is_file() => false,
                _ if self.hooks.is_evicted(&local) => continue,
                Err(_) => return BlobGate::Missing(id),
                Ok(_) => true,
            };
            // Only when the package holds a right-sized copy is ours checked at all (cost
            // follows what could be recovered, I-18).
            let src = src_dir.join(vault_core::attachment::blob_file_name(id));
            let right_sized = refs.get(&id).is_some_and(|r| {
                fs::symlink_metadata(&src).is_ok_and(|m| m.is_file() && m.len() == sealed_len(r))
            });
            if !right_sized {
                continue;
            }
            if ours_is_file {
                match self.verify_budgeted(&checks, id, &local) {
                    Some(true) => continue,
                    None => {
                        deferred = true;
                        continue;
                    }
                    Some(false) => {}
                }
            }
            // Ours is damaged or not a file: wait for a package copy that is good, or that cannot be
            // checked only because it is evicted.
            if self.hooks.is_evicted(&src) {
                return BlobGate::Missing(id);
            }
            match self.verify_budgeted(&checks, id, &src) {
                Some(true) => return BlobGate::Missing(id),
                Some(false) => {}
                None => deferred = true,
            }
        }
        if deferred {
            BlobGate::Deferred
        } else {
            BlobGate::Complete
        }
    }

    /// [`SyncEvent::UnreadableConflict`] for candidate `path` once per content: a replacement
    /// with other bytes (`hash`, or [`UNSAFE_ENTRY`] for an entry that is not opened) is
    /// reported again, even within one mtime tick; the same bytes re-delivered are not.
    fn report_unreadable(&mut self, path: &Path, hash: [u8; 32]) {
        let key = package::path_key(path);
        self.drop_offer(&key);
        // Capped like the candidate queue (security scan 2026-12-05 finding 7): past it a
        // candidate is neither remembered nor reported now; once there is room the next poll
        // rescans and finds it again.
        if !self.unreadable_conflicts.contains_key(&key)
            && self.unreadable_conflicts.len() >= MAX_PENDING_CANDIDATES
        {
            if !self.unreadable_overflow {
                tracing::warn!(
                    cap = MAX_PENDING_CANDIDATES,
                    "too many unreadable conflict candidates; the rest are reported once there is room"
                );
            }
            self.unreadable_overflow = true;
            return;
        }
        let prev = self
            .unreadable_conflicts
            .insert(key, (path.to_owned(), hash));
        if prev.is_none_or(|(_, h)| h != hash) {
            tracing::info!(path = %path.display(), "conflict candidate cannot be used; left in place");
            self.emit(SyncEvent::UnreadableConflict(path.to_owned()));
        }
    }

    /// Emit `event` for `path` unless the same report was already made for the same bytes.
    fn report_sibling_once(
        &mut self,
        path: &Path,
        hash: [u8; 32],
        kind: SiblingReport,
        event: SyncEvent,
    ) {
        let key = package::path_key(path);
        let foreign = kind == SiblingReport::Foreign;
        match self.sibling_reports.get(&key) {
            Some((_, h, k)) if (*h, *k) == (hash, kind) => {
                tracing::debug!(path = %path.display(), ?kind, "already reported; not repeating");
                return;
            }
            Some((_, _, k)) if (*k == SiblingReport::Foreign) == foreign => {}
            // L-67: past the cap neither remembered nor reported; a rescan finds it once
            // there is room. Foreign vaults have a budget of their own (review 2026-12-22
            // W3): planted ones never take the room of our vault's offers and errors.
            _ if self.sibling_reports_of(foreign) >= MAX_PENDING_CANDIDATES => {
                let mark = match foreign {
                    true => &mut self.sibling_bounds.foreign,
                    false => &mut self.sibling_bounds.reports,
                };
                return warn_at_cap(mark, "sibling reports");
            }
            _ => {}
        }
        self.sibling_reports
            .insert(key, (path.to_owned(), hash, kind));
        // L-67: one `ForeignVault` per poll (the event names no sibling); the rest are
        // remembered as reported.
        if kind == SiblingReport::Foreign
            && std::mem::replace(&mut self.sibling_bounds.foreign_emitted, true)
        {
            return;
        }
        self.emit(event);
    }

    /// Entries of `sibling_reports` in the foreign budget (`true`) or in our vault's.
    fn sibling_reports_of(&self, foreign: bool) -> usize {
        (self.sibling_reports.values())
            .filter(|(_, _, k)| (*k == SiblingReport::Foreign) == foreign)
            .count()
    }

    /// Whether a conflict candidate was left unremembered at a cap and not yet found again
    /// (review 2026-12-22 W3): a run that wants to say it converged (`vault sync`) cannot.
    pub fn candidates_over_cap(&self) -> bool {
        let b = &self.sibling_bounds;
        self.unreadable_overflow || b.reports || b.foreign || b.kept || b.waiting || b.offers
    }

    /// Drop per-sibling bookkeeping (reports, blob wait, unreadable report) for a copy that
    /// was absorbed or is gone, so a new copy under the same name is reported afresh.
    fn forget_sibling(&mut self, path: &Path) {
        let key = package::path_key(path);
        self.sibling_reports.remove(&key);
        self.waiting_for_blobs.remove(&key);
        self.unreadable_conflicts.remove(&key);
        self.unreported_merges.remove(&key);
        self.kept_copies.remove(&key);
        self.copy_failed.remove(&key);
        self.password_failed.remove(&key);
        self.password_turns.remove(&key);
        self.key_offers.remove(&key);
    }

    /// Work deferred while locked: rewrite a corrupt primary and absorb queued copies.
    /// `typed`: the password this unlock was made with (`None` for Touch ID); the copies
    /// taken here (at most one poll's worth, in [`PasswordOrder`] order) may use it to open a
    /// copy under another key, if its KDF costs no more than the file the password opened
    /// (M-11); such a copy is then offered, never merged (M-13). Copies handed on to the
    /// watcher's queue get no password.
    pub(super) fn after_unlock(&mut self, typed: Option<Typed<'_>>) {
        // L-67: one poll's worth of copies, so at most one sibling's `ForeignVault`.
        self.sibling_bounds.foreign_emitted = false;
        if std::mem::take(&mut self.rewrite_on_unlock) {
            self.dirty = true;
            self.dirty_from_corrupt = true;
        }
        // `lock` empties the unreadable-candidate memory, so every entry now was reported
        // while locked, when the app may not have shown it: re-check and report each once more.
        for (path, _) in std::mem::take(&mut self.unreadable_conflicts).into_values() {
            self.pending_conflicts.push_unreadable(path);
        }
        for path in self.recover_leftovers() {
            self.pending_conflicts.push(path);
        }
        // At most one poll's worth of copies here (security scan 2026-12-05 finding 21): the
        // rest go to the watcher's queue, so the following polls take them (each is reported
        // when it is processed); without a watcher they stay pending for the next
        // `start_watching` scan or unlock. The same own-blob budget as one `poll` (finding 3
        // follow-up): a package whose checks are put off is queued the same way, nothing
        // discarded or reported before.
        self.set_blob_budget(true);
        let mut again = Vec::new();
        let mut held = Vec::new();
        // Security review 2026-12-23 L-74 (and the review of its fix, B): the password goes
        // first to the copies that may need it ([`PasswordOrder`]). Copies it already failed
        // on, or that cost more than the file, would only be skipped (`open_conflict`), yet
        // they took places of the poll's worth, so planted copies kept a genuine copy that
        // needs the password from ever being tried. Each is still looked at, and its report
        // kept, when its turn comes.
        if typed.is_some() {
            self.password_step += 1;
            let order = PasswordOrder {
                failed: &self.password_failed,
                reports: &self.sibling_reports,
                turns: &self.password_turns,
                slots: PasswordSlots::of(self.locked.header()),
            };
            self.pending_conflicts
                .order_by(|path, unreadable| order.key(path, unreadable));
        }
        for _ in 0..CANDIDATES_PER_POLL {
            let Some(path) = self.pending_conflicts.pop() else {
                break;
            };
            if typed.is_some() {
                self.note_password_turn(&path);
            }
            if self.on_candidate_conflict(&path, typed) {
                // Package folder replaced (finding 23): pushed back after the loop, so this
                // pass never pops the same copy again.
                held.push(path);
            } else if self.take_blob_deferred() {
                again.push(path);
            }
        }
        self.set_blob_budget(false);
        for path in held {
            self.pending_conflicts.push(path);
        }
        // Copies dropped at a cap while locked, and the unreadable memory having overflowed:
        // a rescan finds them again.
        let rescan = self.pending_conflicts.take_overflow() || self.room_again();
        match &mut self.watcher {
            Some(watcher) => {
                while let Some(path) = self.pending_conflicts.pop() {
                    watcher.queue.push(path);
                }
                for path in again {
                    watcher.queue.push(path);
                }
                if rescan {
                    watcher.queue.request_scan();
                }
            }
            None => {
                for path in again {
                    self.pending_conflicts.push(path);
                }
            }
        }
    }

    /// A password entered while unlocked resolved a key mismatch (format 5 package 6): the
    /// copies reported as unmergeable are tried once more with it, as a password unlock
    /// tries the copies queued at lock, at most one poll's worth. A copy that fails again
    /// stays reported once; one held back (package folder replaced, blobs over budget)
    /// waits for the watcher's queue, or the next unlock without a watcher.
    ///
    /// It is an explicit step (owner decision 2026-12-22 on review W-b): [`Adopt::Any`],
    /// so a copy may hand the session its key here, and copies reported as key offers (in
    /// this session or before a lock) are tried too.
    pub(super) fn retry_unmergeable(&mut self, typed: Typed<'_>) {
        let mut paths: Vec<PathBuf> = self
            .sibling_reports
            .values()
            .filter(|(_, _, kind)| kind.retried_with_password())
            .map(|(path, _, _)| path.clone())
            .collect();
        // Review of the 2026-12-23 fixes, B: the same order as at an unlock, so copies the
        // password already failed on do not take the places of one that may need it.
        self.password_step += 1;
        let order = self.password_order();
        let unreadable = &self.unreadable_conflicts;
        paths.sort_by_cached_key(|path| {
            order.key(path, unreadable.contains_key(&package::path_key(path)))
        });
        paths.truncate(CANDIDATES_PER_POLL);
        self.try_with_password(paths, typed);
    }

    /// [`SyncedVault::accept_key_from_copies`] after the password was verified: the copies
    /// offered in this session, at most one poll's worth, with key adoption allowed for the
    /// bytes offered only ([`Adopt::Offered`]). Returns how many were tried.
    pub(super) fn accept_offers(&mut self, password: &SecretString, opened: &KdfParams) -> usize {
        // A copy that is gone (its event may not have come yet) is no longer offered.
        let mut paths = self.key_offers();
        let live: HashSet<PathBuf> = paths.iter().map(|p| package::path_key(p)).collect();
        self.key_offers.retain(|key, _| live.contains(key));
        paths.truncate(CANDIDATES_PER_POLL);
        let tried = paths.len();
        // Review W1: judging a copy drops its offer, so the offered bytes are kept apart.
        let offered: HashMap<PathBuf, [u8; 32]> = (self.key_offers.iter())
            .map(|(key, (_, hash, _))| (key.clone(), *hash))
            .collect();
        let typed = Typed {
            password,
            opened,
            adopt: Adopt::Offered(&offered),
        };
        self.password_step += 1;
        self.try_with_password(paths, typed);
        tried
    }

    /// Judge each of `paths` again with `typed`, under one poll's blob budget; a copy held
    /// back (package folder replaced, blobs over budget) waits for the watcher's queue, or
    /// the next unlock without a watcher.
    fn try_with_password(&mut self, paths: Vec<PathBuf>, typed: Typed<'_>) {
        self.sibling_bounds.foreign_emitted = false;
        self.set_blob_budget(true);
        let mut later = Vec::new();
        for path in paths {
            self.note_password_turn(&path);
            if self.on_candidate_conflict(&path, Some(typed)) || self.take_blob_deferred() {
                later.push(path);
            }
        }
        self.set_blob_budget(false);
        for path in later {
            match &mut self.watcher {
                Some(watcher) => {
                    watcher.queue.push(path);
                }
                None => {
                    self.pending_conflicts.push(path);
                }
            }
        }
    }

    /// Whether candidates were left unremembered at the cap of the unreadable-report map or
    /// of a per-sibling map (L-67) and that map has room again (clears its mark): the caller
    /// then requests a rescan.
    fn room_again(&mut self) -> bool {
        let cap = MAX_PENDING_CANDIDATES;
        let (ours, foreign) = (
            self.sibling_reports_of(false),
            self.sibling_reports_of(true),
        );
        let b = &mut self.sibling_bounds;
        let mut room = false;
        for (mark, len) in [
            (
                &mut self.unreadable_overflow,
                self.unreadable_conflicts.len(),
            ),
            (&mut b.reports, ours),
            (&mut b.foreign, foreign),
            (&mut b.kept, self.kept_copies.len()),
            (&mut b.waiting, self.waiting_for_blobs.len()),
            (&mut b.offers, self.key_offers.len()),
        ] {
            if *mark && len < cap {
                *mark = false;
                room = true;
            }
        }
        room
    }

    /// Put back conflicted copies left under a private name by an interrupted or refused
    /// deletion ([`discard::recover_leftovers`]) and return the candidates to merge; a copy
    /// that cannot be put back is reported as [`SyncEvent::Error`].
    fn recover_leftovers(&mut self) -> Vec<PathBuf> {
        // Finding 23: nothing is renamed inside a folder that replaced the one opened; a
        // later pass (next unlock, start_watching, or the poll after `leftovers_more`) runs
        // once it is back.
        if !self.package_intact() {
            self.leftovers_more = true;
            return Vec::new();
        }
        let recovered = discard::recover_leftovers(&self.path);
        for (path, e) in recovered.failed {
            tracing::warn!(path = %path.display(), error = %e, "could not put a conflicted copy back for merging");
            self.emit(SyncEvent::Error(format!(
                "a conflicted copy left as {} could not be put back for merging: {e}",
                sanitised(&path)
            )));
        }
        for path in &recovered.restored {
            tracing::info!(path = %path.display(), "put a conflicted copy back for merging");
        }
        // A bounded pass that made progress and left more: the next poll goes on.
        self.leftovers_more = recovered.more;
        recovered.restored
    }

    /// Before unlocking: re-read the primary if it differs from what we hold, so the unlock
    /// opens the on-disk version (03 §3 step 5) even without a watcher. Returns whether the
    /// primary could be read (failures are reported as events).
    pub(super) fn refresh_locked_from_disk(&mut self) -> bool {
        debug_assert!(self.unlocked.is_none());
        // Finding 23: the replacement's vault.bin is never read or made the copy to open; the
        // unlock opens the copy this handle already holds (reported once, as `poll` does).
        if !self.note_package_state() {
            return false;
        }
        // On failure the unlock opens the copy we already hold; nothing is written.
        match self.reconcile_primary() {
            // Read, unless it was missing (or is no longer a regular file): then what is on
            // disk is unknown.
            Ok(_) => fs::metadata(&self.file).is_ok_and(|m| m.is_file()),
            // Already reported as CloudUnavailable.
            Err(SyncError::Cloud(_)) => false,
            Err(e) => {
                self.emit_error(e);
                false
            }
        }
    }

    /// After `KeyMismatch` / `KeyRotatedOnDisk`, the user re-entered a credential that opens the on-disk vault:
    /// make that vault (its header, slots and key) ours, folding the old in-memory items in.
    ///
    /// `Err` (also emitted) when the merge cannot be done: the session is left exactly as it
    /// was, key mismatch included, so the caller must not report the unlock as done.
    pub(super) fn adopt_reverified(&mut self, mut theirs: UnlockedVault) -> Result<(), SyncError> {
        let Some(ours) = self.unlocked.take() else {
            return Err(SyncError::Locked);
        };
        theirs.set_device_id(self.device_id);
        let report = match theirs.merge_from(&ours) {
            Ok(r) => r,
            Err(e) => {
                let e = SyncError::from(e);
                self.unlocked = Some(ours);
                tracing::warn!(error = %e, "could not merge the session into the re-verified vault file");
                self.emit(SyncEvent::Error(e.to_string()));
                return Err(e);
            }
        };
        let was_dirty = self.dirty;
        // `locked` is the on-disk version that `theirs` was opened from.
        let peer = Freshness::of(&self.locked);
        self.install(theirs);
        self.locked_fallback = None;
        // The adopted file may reference blobs that cleanup quarantined (M-02).
        self.restore_quarantined_blobs();
        // Our items that the disk lacked still need writing.
        self.dirty = was_dirty || report.changed();
        tracing::warn!("adopted the on-disk vault's keys after a key mismatch");
        self.emit(SyncEvent::Merged(MergeEvent { report, peer }));
        Ok(())
    }

    pub(super) fn open_with_current_key(
        &self,
        theirs: &LockedVault,
    ) -> Result<UnlockedVault, VaultError> {
        let Some(ours) = self.unlocked.as_ref() else {
            return Err(VaultError::WrongPassword);
        };
        let key = ours.export_vault_key();
        theirs.unlock_with_key(&key, self.device_id)
    }

    /// The primary is gone while we hold the vault unlocked: mark dirty so the next (auto)save
    /// recreates it and `lock` snapshots it meanwhile; report [`SyncEvent::PrimaryMissing`]
    /// once until the primary is seen or written again. Nothing to do while locked.
    pub(super) fn note_primary_missing(&mut self) {
        if self.unlocked.is_none() {
            return;
        }
        self.dirty = true;
        if !std::mem::replace(&mut self.primary_missing, true) {
            tracing::warn!(path = %self.file.display(), "primary is missing; will rewrite it from memory");
            self.emit(SyncEvent::PrimaryMissing);
        }
    }

    /// 03 §3 step 3: report, keep in-memory state, and make the next save rewrite the file.
    pub(super) fn mark_corrupt(&mut self) {
        if self.unlocked.is_some() {
            self.dirty = true;
            self.dirty_from_corrupt = true;
        } else {
            self.rewrite_on_unlock = true;
        }
        self.emit(SyncEvent::CorruptOnDisk);
    }

    fn cloud_unavailable(&self, path: &Path, e: &CloudError) {
        tracing::warn!(path = %path.display(), error = %e, "cloud file unavailable");
        self.emit(SyncEvent::CloudUnavailable);
    }

    pub(super) fn emit_error(&self, e: SyncError) {
        // Every cloud failure is reported as CloudUnavailable where it happens (e.g. the
        // pre-merge in a `save` called from `poll`); do not repeat it as an Error.
        if let SyncError::Cloud(e) = &e {
            tracing::debug!(error = %e, "cloud error already reported");
            return;
        }
        tracing::warn!(error = %e, "sync error");
        self.emit(SyncEvent::Error(e.to_string()));
    }
}

/// The session `ours` as a separate vault (UnlockedVault has no `Clone`): its own
/// serialisation, which holds every unsaved edit, re-opened with its key. No KDF run. The
/// merge that tells the two kinds of key offer apart is made on it, so the session itself is
/// never touched (owner decision 2026-12-22 on review W-b; security review 2026-12-23 M-13).
fn session_copy(ours: &UnlockedVault, device_id: Uuid) -> Result<UnlockedVault, VaultError> {
    LockedVault::parse(&ours.serialize())?.unlock_with_key(&ours.export_vault_key(), device_id)
}

/// Whether `theirs` (an on-disk header whose vault no longer opens with our vault key) looks
/// like another device ran `rotate_vault_key` rather than changed the password (03 §8,
/// `KeyRotatedOnDisk` vs `KeyMismatch`). Decided from plaintext header facts alone, before any
/// password is entered:
///
/// - A rotation keeps every password slot's id and the KDF parameters (salt included) and
///   rewraps the new key in each (fresh nonce and wrapped key); it drops enclave slots.
/// - A password change replaces the password slots (new ids) and the KDF parameters. It keeps
///   the vault key, so on its own it never causes a mismatch; combined with a rotation it is
///   reported as `KeyMismatch`.
/// - Identical password slots cannot wrap a different key under the same KEK, so a failure
///   with unchanged slots is tampering or a foreign rewrite: `KeyMismatch`, and the password
///   unlock then reports `CorruptOnDisk` for tampering.
///
/// So: rotated iff we hold at least one password slot, each is on disk under the same id and
/// kind, the KDF parameters are equal, and at least one of them was rewrapped. A rollback to a
/// pre-rotation file matches too (indistinguishable by design). Either event leads to the same
/// handling; only the wording shown to the user differs.
fn looks_rotated(ours: &Header, theirs: &Header) -> bool {
    if ours.kdf != theirs.kdf {
        return false;
    }
    let mut ours_pw = ours
        .slots
        .iter()
        .filter_map(|s| match s {
            Slot::Key(k) if k.kind == SlotKind::Password => Some(k),
            _ => None,
        })
        .peekable();
    if ours_pw.peek().is_none() {
        return false;
    }
    let mut rewrapped = false;
    for mine in ours_pw {
        let Some(disk) = theirs.slots.iter().find_map(|s| match s {
            Slot::Key(k) if k.id == mine.id => Some(k),
            _ => None,
        }) else {
            return false;
        };
        if disk.kind != SlotKind::Password {
            return false;
        }
        rewrapped |= disk.nonce != mine.nonce || disk.wrapped_key != mine.wrapped_key;
    }
    rewrapped
}

/// Security review 2026-12-04 L-47, rule 2 (narrowed by code review 2026-12-05): the master
/// password, proven right because it opens `verified` (the last copy this session verified;
/// the callers check that), fails on `file`, a vault file of the same vault. It is tampering,
/// not a change made elsewhere, when the file has the same password slot ids and KDF
/// parameters (salt and costs) as the verified copy and no higher `key_epoch`: a password
/// change, a re-calibration and a rotation with a new password all make new slot ids and a
/// fresh salt, and a rotation that keeps the password rewraps under the same KEK, so the
/// password would have opened it. The wrapped key, or the version label every slot AAD
/// binds, was altered (a relabelled version-3 header reads as epoch 0).
///
/// A lower format version alone is NOT enough: another Mac's verbatim restore of an older
/// backup (`RestoreOutcome::Replaced`) puts a genuine lower-version file under another
/// password in place. Anything else (new slot ids, another salt, a higher epoch) is treated
/// as a genuine change elsewhere, as before.
pub(super) fn slots_tampered(verified: &Header, file: &Header) -> bool {
    file.key_epoch <= verified.key_epoch && PasswordSlots::of(file) == PasswordSlots::of(verified)
}

/// What tells a master password change apart in a header (01 §3, core `change_password`),
/// compared before and after a merge that adopted a peer's header:
///
/// - the KDF inputs of the password KEK: the header-wide `kdf` (salt, m/t/p costs; there are
///   no per-slot KDF parameters), which every shipping change path replaces with a fresh salt;
/// - the ids of the `password` slots, which `change_password` always replaces (fresh ids),
///   so a core caller that reuses the salt is still told.
///
/// Deliberately not the nonce or wrapped key: a re-wrap of the password slots under the
/// SAME KEK (same ids, same `kdf`) is not a password change (code review 2026-12-04).
/// Enclave, recovery and opaque slots are left out, so Touch ID enrolled or
/// removed on another Mac compares equal, and so does a pure re-stamp. A re-calibration
/// (same password, new costs and salt) is indistinguishable from a password change here:
/// both go through `change_password`, and only the KEK itself would tell them apart.
#[derive(PartialEq)]
pub(super) struct PasswordSlots {
    kdf: KdfParams,
    ids: Vec<Uuid>,
}

impl PasswordSlots {
    fn of(header: &Header) -> Self {
        let mut ids: Vec<Uuid> = header
            .slots
            .iter()
            .filter_map(|s| match s {
                Slot::Key(k) if k.kind == SlotKind::Password => Some(k.id),
                _ => None,
            })
            .collect();
        ids.sort_unstable();
        Self {
            kdf: header.kdf.clone(),
            ids,
        }
    }
}

/// A password just entered, with the KDF parameters of the vault file it opened (the header's
/// `kdf`, which every password slot of a file shares): the cost bound for trying it on
/// conflicted copies (security review 2026-12-22 M-11).
#[derive(Clone, Copy)]
pub(super) struct Typed<'a> {
    pub(super) password: &'a SecretString,
    pub(super) opened: &'a KdfParams,
    /// Whether a copy under another vault key may be merged here, and hand the session its
    /// key if its header wins (owner decision 2026-12-22 on review W-b; security review
    /// 2026-12-23 M-13): never at a plain unlock (such a copy is offered, not merged).
    pub(super) adopt: Adopt<'a>,
}

/// Which copies under another vault key a password step may merge (and take the key from,
/// when their header wins).
#[derive(Clone, Copy)]
pub(super) enum Adopt<'a> {
    /// None (a plain unlock): every copy under another key is offered instead (M-13).
    Never,
    /// `accept_key_from_copies`: only a copy whose bytes, as read and merged now, are the
    /// bytes offered (path key -> blake3), review 2026-12-22 W1. Other bytes are judged as
    /// at an unlock: merged if the session's key opens them, else offered anew.
    Offered(&'a HashMap<PathBuf, [u8; 32]>),
    /// Any copy the password opens (the re-entry after a key mismatch).
    Any,
}

impl Typed<'_> {
    /// Whether the copy at `path`, read now as bytes `hash`, may hand the session its key.
    fn adopts(&self, path: &Path, hash: [u8; 32]) -> bool {
        match self.adopt {
            Adopt::Never => false,
            Adopt::Offered(offers) => offers.get(&package::path_key(path)) == Some(&hash),
            Adopt::Any => true,
        }
    }
}

/// The order in which a password step (an unlock, the re-entry after a key mismatch) takes
/// conflicted copies (security review 2026-12-23 L-74; review of its fix, B, and its second
/// pass). [`PasswordOrder::key`] sorts by rank, then by the last password step of this handle
/// that took the copy (never taken first), then queue order:
///
/// 0. copies reported as unmergeable or offered, unless the password failed on their bytes
///    under the current password slots: they may need the password;
/// 1. copies never judged (no report);
/// 2. copies that need no password: the password failed on them under these slots (or they
///    cost more than the file, recorded the same way), foreign vaults, unreadable candidates.
///
/// Within each rank the turn rotates, so n copies of one rank are each taken within
/// ceil(n / 8) password steps of this handle (LOW-A). The turns are kept for at most
/// [`MAX_UNREPORTED_MERGES`] copies; a full memory drops a later rank's entry first
/// (`note_password_turn`), so this holds for rank 0 always, while a copy of rank 1 or 2
/// whose entry was dropped is taken again sooner than its turn (bug hunt 2026-12-24 L1).
/// "Failed on their bytes": the failure's hash equals the hash of the copy's report (NOTE-C);
/// a copy with a failure and no report (the report map full) counts as failed; a failure
/// not recorded at the cap of `password_failed` leaves the copy in rank 0, which only makes
/// rank 0 larger (still at most the report cap). Known only from what this handle remembers: a fresh
/// handle (an app start, each `vault sync` run) has no failures or turns recorded.
pub(super) struct PasswordOrder<'a> {
    failed: &'a HashMap<PathBuf, ([u8; 32], PasswordSlots)>,
    reports: &'a HashMap<PathBuf, (PathBuf, [u8; 32], SiblingReport)>,
    turns: &'a HashMap<PathBuf, u64>,
    slots: PasswordSlots,
}

impl PasswordOrder<'_> {
    /// Sort key of the candidate at `path`; `unreadable`: it is known as an unreadable one.
    fn key(&self, path: &Path, unreadable: bool) -> (u8, u64) {
        let key = package::path_key(path);
        let report = self.reports.get(&key);
        let failed = self.failed.get(&key).is_some_and(|(h, s)| {
            *s == self.slots && report.is_none_or(|(_, reported, _)| reported == h)
        });
        let kind = report.map(|(_, _, kind)| *kind);
        let rank = if unreadable || failed || kind == Some(SiblingReport::Foreign) {
            2
        } else if kind.is_some_and(SiblingReport::retried_with_password) {
            0
        } else {
            1
        };
        (rank, self.turns.get(&key).copied().unwrap_or(0))
    }
}

impl SyncedVault {
    fn password_order(&self) -> PasswordOrder<'_> {
        PasswordOrder {
            failed: &self.password_failed,
            reports: &self.sibling_reports,
            turns: &self.password_turns,
            slots: PasswordSlots::of(self.locked.header()),
        }
    }

    /// The copy at `path` is taken by the current password step: its turn is recorded. At
    /// [`MAX_UNREPORTED_MERGES`] entries a new path makes room by dropping one entry
    /// ([`turn_to_drop`], ranked by [`PasswordOrder`] as of now); the copy dropped reads as
    /// never taken. Rank 0 needs a kept report of our vault (at most
    /// [`MAX_PENDING_CANDIDATES`], no more than this cap), so a rank 0 copy always finds an
    /// entry of another rank to drop and its turn is always recorded (bug hunt 2026-12-24 L1:
    /// a full memory used to refuse new paths, so first-group copies past it all read as
    /// never taken and queue order took the same eight at every step).
    fn note_password_turn(&mut self, path: &Path) {
        let key = package::path_key(path);
        if self.password_turns.len() >= MAX_UNREPORTED_MERGES
            && !self.password_turns.contains_key(&key)
        {
            let order = self.password_order();
            let unreadable = &self.unreadable_conflicts;
            let drop = turn_to_drop(&self.password_turns, |k| {
                order.key(k, unreadable.contains_key(k)).0
            });
            if let Some(drop) = drop {
                self.password_turns.remove(&drop);
            }
        }
        self.password_turns.insert(key, self.password_step);
    }
}

// The first group (rank 0) is bounded by the report cap; it must fit in the turn memory.
const _: () = assert!(MAX_PENDING_CANDIDATES <= MAX_UNREPORTED_MERGES);

/// The entry of `turns` a full turn memory drops: the highest rank (`rank`, 0 to 2, of the
/// path key), then the oldest turn (the copy its rank takes next anyway), then the smallest
/// path key, so the choice never depends on map order.
fn turn_to_drop(turns: &HashMap<PathBuf, u64>, rank: impl Fn(&Path) -> u8) -> Option<PathBuf> {
    turns
        .iter()
        .min_by_key(|(k, turn)| (std::cmp::Reverse(rank(k)), **turn, *k))
        .map(|(k, _)| k.clone())
}

/// Remember that the password failed on the bytes `value.0` at path key `key` under the
/// slots `value.1`. Past `cap` entries only a key already present is updated (review of the
/// fixes, second pass, LOW-B: a full map must still follow a password or KDF change).
fn record_failure(
    map: &mut HashMap<PathBuf, ([u8; 32], PasswordSlots)>,
    key: &Path,
    value: ([u8; 32], PasswordSlots),
    cap: usize,
) {
    if map.len() < cap || map.contains_key(key) {
        map.insert(key.to_owned(), value);
    }
}

/// M-11: whether deriving at `copy`'s parameters costs no more than at `opened`'s: no more
/// memory (`m_cost`) and no more work (`m_cost × t_cost` blocks). `p_cost` is not compared:
/// Argon2 splits the same `m_cost` into lanes, so it adds neither memory nor block work.
fn within_cost(copy: &KdfParams, opened: &KdfParams) -> bool {
    let work = |k: &KdfParams| u64::from(k.m_cost_kib) * u64::from(k.t_cost);
    copy.m_cost_kib <= opened.m_cost_kib && work(copy) <= work(opened)
}

/// L-67: a per-sibling map is full; one warning per episode (`mark` set until a rescan).
fn warn_at_cap(mark: &mut bool, what: &str) {
    if !std::mem::replace(mark, true) {
        tracing::warn!(
            cap = MAX_PENDING_CANDIDATES,
            what,
            "too many conflict candidates to remember; the rest are handled once there is room"
        );
    }
}

/// Cap on [`super::SyncedVault`]'s `unreported_merges` (keyed by paths anyone with write
/// access to the folder can create; an entry also needs a copy that opens with our key).
pub(super) const MAX_UNREPORTED_MERGES: usize = 256;

/// `a` then `b` as one report: counts add up, `header_updated` if either took the header,
/// `unchanged` is the later merge's.
fn fold_reports(a: MergeReport, b: MergeReport) -> MergeReport {
    MergeReport {
        added: a.added + b.added,
        updated: a.updated + b.updated,
        deleted: a.deleted + b.deleted,
        unchanged: b.unchanged,
        header_updated: a.header_updated || b.header_updated,
    }
}

/// `path` for an event text: control characters escaped (file names come from disk).
fn sanitised(path: &Path) -> String {
    path.display().to_string().escape_debug().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header() -> Header {
        let pw = SecretString::new("pw".to_owned());
        UnlockedVault::create_with_created_at(&pw, KdfParams::for_tests(), Uuid::nil(), 1)
            .header()
            .clone()
    }

    /// Code review 2026-12-05: only "same password slots and KDF, no higher epoch" is
    /// tampering. A header that changed elsewhere but kept the slots (here a later slot
    /// stamp) is; a file under other slots (another Mac's verbatim restore of an old backup)
    /// is not; nor is a higher epoch.
    ///
    /// Package 7b: the first row was "a relabel one version down keeps the slots, so it is
    /// tampering". Since `MIN_FORMAT_VERSION = 5` a relabelled file never reaches this rule:
    /// it does not parse (`UnsupportedVersion`), so it is a file in a previous format that is
    /// refused and left alone (`vet_primary`), not tampering to heal.
    #[test]
    fn tamper_rule_needs_the_same_password_slots() {
        let pw = SecretString::new("pw".to_owned());
        let mut bytes =
            UnlockedVault::create_with_created_at(&pw, KdfParams::for_tests(), Uuid::nil(), 1)
                .serialize();
        bytes[4..6].copy_from_slice(&(vault_core::FORMAT_VERSION - 1).to_be_bytes());
        assert!(matches!(
            LockedVault::parse(&bytes),
            Err(VaultError::UnsupportedVersion(v)) if v == vault_core::FORMAT_VERSION - 1
        ));

        let verified = header();
        let mut restamped = verified.clone();
        assert!(verified.slots_modified_at.is_some());
        restamped.slots_modified_at = restamped.slots_modified_at.map(|t| t + 1);
        assert!(slots_tampered(&verified, &restamped));

        let mut restored_elsewhere = restamped.clone();
        for slot in &mut restored_elsewhere.slots {
            if let Slot::Key(k) = slot {
                k.id = Uuid::new_v4();
            }
        }
        assert!(!slots_tampered(&verified, &restored_elsewhere));

        let mut other_salt = verified.clone();
        other_salt.kdf.salt[0] ^= 1;
        assert!(!slots_tampered(&verified, &other_salt));

        let mut rotated = verified.clone();
        rotated.key_epoch += 1;
        assert!(!slots_tampered(&verified, &rotated));
    }

    fn fixture_pw() -> SecretString {
        SecretString::new("correct horse battery staple".to_owned())
    }

    fn state(v: &UnlockedVault) -> (u16, u64, [u8; 32]) {
        (
            v.header().format_version,
            v.key_epoch(),
            v.local_state_tag(),
        )
    }

    /// A package created at 5, unlocked, its key rotated and saved ((5, 1)). Package 4e: was
    /// the format 4 fixture rotated at 4.
    fn rotated_package() -> (tempfile::TempDir, SyncedVault) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.vault");
        let mut v = SyncedVault::create(
            &path,
            &fixture_pw(),
            KdfParams::for_tests(),
            Uuid::from_u128(0xD1),
            std::sync::Arc::new(crate::NoopHooks),
        )
        .unwrap();
        v.set_backups_dir(Some(dir.path().join("backups")));
        v.edit(|u| u.rotate_vault_key(&fixture_pw(), 10))
            .unwrap()
            .unwrap();
        v.save().unwrap();
        let (version, epoch, _) = state(v.vault().unwrap());
        assert_eq!((version, epoch), (5, 1));
        (dir, v)
    }

    /// A vault at 5 that core refuses to merge with [`rotated_package`]'s: another vault id.
    /// Between two files of one vault at 5 core refuses nothing (no key-epoch refusal at one
    /// version), so since package 4e this stands for the merge refused across versions.
    fn foreign_at_5() -> UnlockedVault {
        UnlockedVault::create(&fixture_pw(), KdfParams::for_tests(), Uuid::from_u128(0xF))
    }

    /// Package 6: the block an older-labelled primary sets (`vet_primary` reaches it only
    /// after `MIN_FORMAT_VERSION = 5`; package 7 adds the end-to-end case by relabelling a
    /// format 5 file): reported once, every save refused with the file untouched, a lock
    /// keeps the unsaved edit, and a valid file of this vault lifts it.
    #[test]
    fn older_version_block_refuses_saves_until_a_valid_file_returns() {
        let (dir, mut v) = rotated_package();
        let on_disk = fs::read(&v.file).unwrap();
        let events = v.subscribe();
        v.set_save_blocked(SaveBlocked::OlderVersion(4));
        v.set_save_blocked(SaveBlocked::OlderVersion(4));
        let blocked = SyncEvent::SaveBlocked(SaveBlocked::OlderVersion(4));
        assert_eq!(events.try_iter().collect::<Vec<_>>(), [blocked]);
        assert_eq!(v.save_blocked(), Some(SaveBlocked::OlderVersion(4)));
        assert!(
            !v.dirty_from_corrupt && !v.rewrite_on_unlock,
            "not corruption"
        );

        v.edit(|u| u.insert(vault_core::Item::new("edit", Uuid::nil(), 30), 30))
            .unwrap();
        for _ in 0..2 {
            assert!(matches!(
                v.save(),
                Err(SyncError::SaveBlocked(SaveBlocked::OlderVersion(4)))
            ));
            assert_eq!(fs::read(&v.file).unwrap(), on_disk);
        }
        // Locked under the block: the edit is kept as an Unsaved backup, the file untouched.
        let _ = v.lock();
        assert_eq!(v.save_blocked(), Some(SaveBlocked::OlderVersion(4)));
        assert!(
            v.backups()
                .unwrap()
                .iter()
                .any(|b| b.kind == crate::BackupKind::Unsaved && b.path.starts_with(dir.path()))
        );
        assert_eq!(fs::read(&v.file).unwrap(), on_disk);

        // A valid file of this vault lands (new bytes, new inode): the block lifts.
        v.unlock(&fixture_pw()).unwrap();
        let valid = v.vault().unwrap().serialize();
        let tmp = dir.path().join("landing");
        fs::write(&tmp, &valid).unwrap();
        fs::rename(&tmp, &v.file).unwrap();
        v.edit(|u| u.insert(vault_core::Item::new("later", Uuid::nil(), 40), 40))
            .unwrap();
        v.save().unwrap();
        assert_eq!(v.save_blocked(), None);
        assert_ne!(
            fs::read(&v.file).unwrap(),
            valid,
            "the new edit was written"
        );
    }

    /// Review N1: a primary that `merge_in` cannot merge (here a vault core refuses to merge,
    /// handed over as if our key had opened it: no honest file gets there) is recorded as
    /// seen by the read. The session stands in a key mismatch, so the next save refuses
    /// instead of writing over the unmerged file.
    #[test]
    fn refused_primary_merge_is_never_overwritten() {
        let (_dir, mut v) = rotated_package();
        let stale = foreign_at_5();
        let bytes = stale.serialize();
        fs::write(&v.file, &bytes).unwrap();
        assert!(v.read_primary_if_changed().unwrap().is_some());
        v.locked = LockedVault::parse(&bytes).unwrap();
        let events = v.subscribe();
        assert!(!v.merge_in(stale));
        assert!(v.key_mismatch);
        assert!(events.try_iter().any(|e| e == SyncEvent::KeyMismatch));
        v.edit(|u| u.insert(vault_core::Item::new("edit", Uuid::nil(), 30), 30))
            .unwrap();
        assert!(matches!(v.save(), Err(SyncError::KeyMismatch)));
        assert_eq!(fs::read(&v.file).unwrap(), bytes);
    }

    /// Review of the 2026-12-23 fixes, second pass, LOW-B: at the cap a new key is not added,
    /// but a key already present is updated (here to other slots after a password change).
    #[test]
    fn a_full_failure_map_still_updates_its_entries() {
        let old = PasswordSlots::of(&header());
        let new = PasswordSlots::of(&header());
        assert!(old != new, "fresh salts");
        let mut map = HashMap::new();
        record_failure(
            &mut map,
            Path::new("a"),
            ([1; 32], PasswordSlots::of(&header())),
            2,
        );
        record_failure(&mut map, Path::new("b"), ([2; 32], old), 2);
        record_failure(
            &mut map,
            Path::new("c"),
            ([3; 32], PasswordSlots::of(&header())),
            2,
        );
        assert_eq!(map.len(), 2, "no new key past the cap");
        record_failure(&mut map, Path::new("b"), ([4; 32], new), 2);
        let (hash, _) = &map[Path::new("b")];
        assert_eq!(*hash, [4; 32], "a present key is updated at the cap");
        assert!(!map.contains_key(Path::new("c")));
    }

    /// Bug hunt 2026-12-24 L1: a full turn memory drops the highest rank first, within it the
    /// oldest turn, and on a tie the smallest path key (never map order).
    #[test]
    fn a_full_turn_memory_drops_the_oldest_turn_of_the_last_rank_first() {
        let rank = |k: &Path| k.to_str().unwrap().as_bytes()[0] - b'0';
        let mut turns: HashMap<PathBuf, u64> = [
            ("0a", 1),
            ("0b", 2),
            ("1a", 5),
            ("1b", 3),
            ("2b", 7),
            ("2a", 7),
            ("2c", 9),
        ]
        .into_iter()
        .map(|(k, t)| (PathBuf::from(k), t))
        .collect();
        let mut dropped = Vec::new();
        while let Some(k) = turn_to_drop(&turns, rank) {
            turns.remove(&k);
            dropped.push(k.to_str().unwrap().to_owned());
        }
        assert_eq!(dropped, ["2a", "2b", "2c", "1b", "1a", "0a", "0b"]);
    }

    /// Mutant M19: a conflict copy whose merge is refused is never reported as absorbed; the
    /// session is left as it was and the refusal reported once per content.
    #[test]
    fn refused_conflict_merge_is_not_absorbed() {
        let (_dir, mut v) = rotated_package();
        let stale = foreign_at_5();
        let path = v.path.join("vault 2.bin");
        let before = state(v.vault().unwrap());
        let events = v.subscribe();
        for _ in 0..2 {
            assert!(
                v.merge_conflict(&path, &stale, [7; 32], None, None)
                    .is_none()
            );
            assert_eq!(state(v.vault().unwrap()), before);
            assert!(!v.is_dirty());
        }
        let errors = events
            .try_iter()
            .filter(|e| matches!(e, SyncEvent::Error(_)))
            .count();
        assert_eq!(errors, 1);
    }
}
