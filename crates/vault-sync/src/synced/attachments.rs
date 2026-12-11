//! Attachment methods of [`SyncedVault`] (03 §1.1, §8, v1.1). Blobs are immutable, so the
//! watcher, merge and backups never touch them. `add_attachment` writes one, absorbing a
//! conflicted package copies in the blobs we lack (03 §6), and only orphan cleanup (after a
//! `save` that wrote, and once after `unlock`) moves one into quarantine (`attachments/orphaned/`,
//! security review 2026-11-26, M-02) and, 30 days later, deletes it there.

use std::collections::HashMap;
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use vault_core::attachment;
use vault_core::{AttachmentRef, Millis, UnlockedVault, Uuid, VaultError};

use super::{DOWNLOAD_TIMEOUT, SyncedVault};
use crate::atomic::{Mode, write_atomic_stream};
pub(super) use crate::attachments::sealed_len;
use crate::attachments::{self, AttachmentReader, AttachmentState, BlobCheck, Refs, Wanted};
use crate::cloud::CloudError;
use crate::error::SyncError;
use crate::event::SyncEvent;
use crate::package;

/// Blob bytes one [`SyncedVault::poll`] may authenticate to judge our own blobs against a
/// conflicted package's copies (finding 3 follow-up): an ordinary whole-package conflict holds
/// a copy of every shared attachment, so the first absorption in a session checks every
/// referenced blob of ours. Past the budget the package is continued by the next poll.
pub(crate) const OWN_BLOB_BUDGET: u64 = 64 * 1024 * 1024;

/// The per-poll budget state of own-blob authentications.
#[derive(Debug, Default)]
pub(crate) struct BlobBudget {
    /// Inside `poll`: outside it (unlock, restore) there is no budget.
    active: bool,
    charged: u64,
    /// A check was put off for lack of budget while the current candidate was processed.
    deferred: bool,
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static BUDGET_OVERRIDE: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

/// Tests only: use `bytes` instead of [`OWN_BLOB_BUDGET`] for polls on this thread (`None`
/// restores it).
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn set_own_blob_budget_for_tests(bytes: Option<u64>) {
    BUDGET_OVERRIDE.with(|b| b.set(bytes));
}

fn own_blob_budget() -> u64 {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(b) = BUDGET_OVERRIDE.with(std::cell::Cell::get) {
        return b;
    }
    OWN_BLOB_BUDGET
}

impl SyncedVault {
    fn blob_budget(&self) -> std::sync::MutexGuard<'_, BlobBudget> {
        self.blob_budget
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// `poll` starts (`true`) or ends (`false`) a budgeted pass.
    pub(super) fn set_blob_budget(&self, active: bool) {
        *self.blob_budget() = BlobBudget {
            active,
            charged: 0,
            deferred: false,
        };
    }

    /// Whether a check was put off since the last call (and clear that).
    pub(super) fn take_blob_deferred(&self) -> bool {
        std::mem::take(&mut self.blob_budget().deferred)
    }

    /// [`Refs::verifies`] for `path`, charged to the poll's budget unless memoised: `None`
    /// when the budget is spent (the check is put off). A blob larger than the whole budget is
    /// still checked when nothing was charged yet, so every poll makes progress.
    pub(super) fn verify_budgeted(&self, checks: &Refs<'_>, id: Uuid, path: &Path) -> Option<bool> {
        if let Some(ok) = checks.cached(path) {
            return Some(ok);
        }
        {
            let mut budget = self.blob_budget();
            if budget.active {
                let len = fs::symlink_metadata(path).map_or(0, |m| m.len());
                if budget.charged > 0 && budget.charged.saturating_add(len) > own_blob_budget() {
                    budget.deferred = true;
                    return None;
                }
                budget.charged = budget.charged.saturating_add(len);
            }
        }
        Some(checks.verifies(id, path))
    }

    /// `<name>.vault/attachments/`. Created (mode 0700) by the first `add_attachment`.
    pub fn attachments_dir(&self) -> PathBuf {
        attachments::attachments_dir(&self.path)
    }

    /// Encrypt `data` (exactly `size` bytes) into a new blob and add its reference to `item`;
    /// marks the vault dirty and returns the new attachment id (01 §4, 03 §1.1).
    ///
    /// Refuses `size > MAX_ATTACHMENT_SIZE` ([`SyncError::Attachment`] `TooLarge`) before
    /// reading anything, and an unknown `item` before writing anything. The blob is streamed
    /// into `.<id>.bin.tmp-<hex>` (0600), fsynced and renamed to `<id>.bin`; if sealing fails
    /// (input not exactly `size` bytes, read or write error) the tmp is deleted and nothing
    /// changes. Until the next `save` the reference exists only in memory; a crash meanwhile
    /// leaves an unreferenced blob that orphan cleanup quarantines after 24 h.
    pub fn add_attachment(
        &mut self,
        item: Uuid,
        name: &str,
        data: impl Read,
        size: u64,
        now: Millis,
    ) -> Result<Uuid, SyncError> {
        let vault = self.unlocked.as_ref().ok_or(SyncError::Locked)?;
        if vault.get(item).is_none() {
            return Err(VaultError::Malformed(format!("unknown item {item}")).into());
        }
        let r = attachment::new_ref(name, size, now)?;
        let vault_id = vault.vault_id();

        // Finding 23: never into a package folder that replaced the one opened.
        self.check_package()?;
        let dir = self.attachments_dir();
        package::ensure_dir(&dir)?;
        let id = r.id;
        let blob = attachments::blob_path(&self.path, id);
        // `seal` consumes the reference and hands it back only on success (one ref, one seal).
        let mut sealed = None;
        write_atomic_stream(&blob, Mode::Replace, |file, _tmp| {
            let (r, _len) = attachment::seal(vault_id, r, data, file)?;
            sealed = Some(r);
            Ok(())
        })?;
        // Always `Some` once the write succeeded; never panic over it regardless.
        let Some(r) = sealed else {
            return Err(SyncError::io(
                &blob,
                std::io::Error::other("attachment sealed without a reference"),
            ));
        };

        let vault = self.unlocked.as_mut().ok_or(SyncError::Locked)?;
        if let Err(e) = vault.add_attachment_ref(item, r, now) {
            // Cannot happen after the checks above (fresh random id), but never leave a blob
            // without a reference behind.
            if let Err(rm) = fs::remove_file(&blob) {
                tracing::warn!(path = %blob.display(), error = %rm, "could not remove unreferenced blob");
            }
            return Err(e.into());
        }
        self.dirty = true;
        tracing::debug!(attachment = %id, "added attachment");
        Ok(id)
    }

    /// Stream the decrypted contents of attachment `id` on `item`.
    ///
    /// Calls `ensure_downloaded` on the blob first (up to [`DOWNLOAD_TIMEOUT`]). Errors:
    /// [`SyncError::AttachmentNotDownloaded`] on a download timeout,
    /// [`SyncError::AttachmentMissing`] if the blob does not exist, `Vault(Malformed)` if the
    /// item does not reference `id`, [`SyncError::Locked`]. Tampering is reported by the
    /// reader itself as it reaches the bad chunk (see [`AttachmentReader`]); bytes already
    /// read must then be discarded.
    pub fn open_attachment(&self, item: Uuid, id: Uuid) -> Result<AttachmentReader, SyncError> {
        let vault = self.unlocked.as_ref().ok_or(SyncError::Locked)?;
        let r = vault
            .get(item)
            .and_then(|i| i.attachment(id))
            .ok_or(SyncError::AttachmentNotFound { item, id })?
            .clone();
        package::check_dir(&self.attachments_dir())?;
        let path = attachments::blob_path(&self.path, id);
        // A referenced blob in quarantine (M-02) goes back before anything reports it missing.
        if matches!(fs::symlink_metadata(&path), Err(e) if e.kind() == ErrorKind::NotFound) {
            self.rescue_from_quarantine(id);
        }
        // Never ask the provider to download through a link (`attachment_state` says Missing).
        if fs::symlink_metadata(&path).is_ok_and(|m| !m.file_type().is_file()) {
            return Err(SyncError::UnsafePackageEntry(path));
        }
        match self.hooks.ensure_downloaded(&path, DOWNLOAD_TIMEOUT) {
            Ok(()) => {}
            Err(CloudError::Timeout) => return Err(SyncError::AttachmentNotDownloaded(id)),
            Err(e) => {
                if !self.hooks.is_evicted(&path) && !path.exists() {
                    return Err(SyncError::AttachmentMissing(id));
                }
                return Err(e.into());
            }
        }
        // Never through a symlink; only a regular file.
        let file = match package::open_regular(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == ErrorKind::NotFound => {
                return Err(SyncError::AttachmentMissing(id));
            }
            Err(e) if package::is_unsafe_entry(&e) => {
                return Err(SyncError::UnsafePackageEntry(path));
            }
            Err(e) => return Err(SyncError::io(&path, e)),
        };
        AttachmentReader::spawn(vault.vault_id(), r, file, path)
    }

    /// Whether the blob for `id` is on disk, evicted to the cloud, or absent. No decryption,
    /// no download; works while locked. A blob that cannot be stat'ed counts as `Missing`.
    ///
    /// An entry that is a symlink or anything but a regular file is `Missing` too, decided
    /// on the `lstat` before the cloud hook is asked, so it is never reported as
    /// `NotDownloaded` (a download would not fix it, and the hook might follow the link).
    /// `open_attachment` refuses such an entry with [`SyncError::UnsafePackageEntry`]; the
    /// app does not open a `Missing` attachment, so the two never disagree in the UI.
    ///
    /// Only reports, so it is safe on a render path: a referenced blob that sits in quarantine
    /// (`attachments/orphaned/`, M-02) reads as `Missing` here and is not moved back. Moving
    /// it back authenticates the copy first (L-31), up to 17 copies of up to 100 MB each, so
    /// that happens only at unlock, after a merge that changed our state, after key
    /// re-adoption, after `restore_from`, at every orphan-cleanup pass and in
    /// [`SyncedVault::open_attachment`].
    pub fn attachment_state(&self, id: Uuid) -> AttachmentState {
        let path = attachments::blob_path(&self.path, id);
        match fs::symlink_metadata(&path) {
            Ok(m) if !m.file_type().is_file() => AttachmentState::Missing,
            _ if self.hooks.is_evicted(&path) => AttachmentState::NotDownloaded,
            Ok(_) => AttachmentState::Present,
            Err(_) => AttachmentState::Missing,
        }
    }

    /// Drop the reference to attachment `id` from `item` and mark the vault dirty. The blob
    /// stays until orphan cleanup quarantines it (24 h after it arrived, once no item
    /// references it) and is deleted 30 days after that.
    ///
    /// Core records a removal tombstone, so the removal survives merging with a peer that
    /// still holds the reference.
    pub fn remove_attachment(
        &mut self,
        item: Uuid,
        id: Uuid,
        now: Millis,
    ) -> Result<(), SyncError> {
        let vault = self.unlocked.as_mut().ok_or(SyncError::Locked)?;
        vault.remove_attachment_ref(item, id, now)?;
        self.dirty = true;
        Ok(())
    }

    /// Tests only: pretend orphan cleanup runs `offset` in the future. File ages count from
    /// `max(mtime, ctime)` and ctime cannot be set back, so tests cannot age files otherwise.
    /// Only with the `test-support` feature; release builds always prune on the real clock.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn set_prune_clock_offset_for_tests(&mut self, offset: std::time::Duration) {
        self.prune_clock_offset = offset;
    }

    /// Orphan cleanup (03 §1.1), run after a save that wrote the file and once after a
    /// successful unlock, when disk and memory agree: referenced blobs come back from
    /// quarantine, quarantined blobs past [`attachments::QUARANTINE_GRACE`] are deleted, and
    /// orphans past the 24 h grace are moved into quarantine (security review 2026-11-26,
    /// M-02). Failures are logged, never returned.
    pub(super) fn prune_orphan_attachments(&self) {
        let Some(vault) = &self.unlocked else {
            return;
        };
        // Finding 23: never moves files in a package folder that replaced the one opened.
        if !self.package_intact() {
            return;
        }
        let wanted = self.refs(vault, wanted_blobs(&[vault]));
        let now = SystemTime::now() + self.prune_clock_offset;
        match attachments::prune(&self.attachments_dir(), &wanted, now) {
            Ok(report) => {
                if report.restored > 0 {
                    self.note_attachments_changed();
                }
                if report.restored + report.expired > 0 {
                    tracing::info!(
                        restored = report.restored,
                        expired = report.expired,
                        "attachment quarantine maintenance"
                    );
                }
                if report.quarantined > 0 {
                    self.emit(SyncEvent::AttachmentsPruned(report.quarantined));
                }
            }
            Err(e) => tracing::warn!(error = %e, "attachment orphan cleanup failed"),
        }
    }

    /// Move every quarantined blob that the unlocked vault references back into
    /// `attachments/` (security review 2026-11-26, M-02). Run after anything that can bring a
    /// reference back without a save: an unlock (re-adoption of the on-disk file), a merge, a
    /// restore. Never deletes anything; failures are logged.
    pub(super) fn restore_quarantined_blobs(&self) {
        let Some(vault) = &self.unlocked else {
            return;
        };
        if !self.package_intact() {
            return;
        }
        let wanted = self.refs(vault, wanted_blobs(&[vault]));
        match attachments::restore_quarantined(&self.attachments_dir(), &wanted) {
            Ok(0) => {}
            Ok(n) => {
                tracing::info!(count = n, "restored attachment blobs from quarantine");
                self.note_attachments_changed();
            }
            Err(e) => {
                tracing::warn!(error = %e, "restoring attachment blobs from quarantine failed")
            }
        }
    }

    /// Report [`SyncEvent::AttachmentsChanged`], only while unlocked (an unlock re-reads
    /// everything, so nothing is lost by dropping it while locked).
    pub(super) fn note_attachments_changed(&self) {
        if self.unlocked.is_some() {
            self.emit(SyncEvent::AttachmentsChanged);
        }
    }

    /// Before `open_attachment` reports blob `id` missing: if the unlocked vault references it
    /// and a copy in quarantine authenticates, move it back. Returns whether a copy moved.
    fn rescue_from_quarantine(&self, id: Uuid) -> bool {
        let Some(vault) = self.unlocked.as_ref() else {
            return false;
        };
        if !self.package_intact() {
            return false;
        }
        let Some(r) = wanted_blobs(&[vault]).get(&id).copied() else {
            return false;
        };
        let wanted = self.refs(vault, HashMap::from([(id, r)]));
        match attachments::restore_quarantined(&self.attachments_dir(), &wanted) {
            Ok(0) => false,
            Ok(_) => {
                self.note_attachments_changed();
                true
            }
            Err(e) => {
                tracing::warn!(error = %e, "restoring an attachment blob from quarantine failed");
                false
            }
        }
    }

    /// Orphan cleanup's view of `refs`, authenticated under `vault`'s id with this session's
    /// memo (L-31).
    fn refs<'a>(
        &'a self,
        vault: &UnlockedVault,
        refs: HashMap<Uuid, &'a AttachmentRef>,
    ) -> Refs<'a> {
        Refs {
            vault_id: vault.vault_id(),
            refs,
            checks: &self.blob_checks,
            hooks: &*self.hooks,
        }
    }

    /// [`Refs`] over `refs` under this vault's id (works while locked; callers check).
    pub(super) fn blob_refs<'a>(&'a self, refs: HashMap<Uuid, &'a AttachmentRef>) -> Refs<'a> {
        Refs {
            vault_id: self.locked.vault_id(),
            refs,
            checks: &self.blob_checks,
            hooks: &*self.hooks,
        }
    }

    /// Tests only: full attachment blob authentications done by quarantine restore and expiry.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn blob_checks_for_tests(&self) -> usize {
        self.blob_checks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .verifications
    }

    /// 03 §6: copy the blobs in `from`'s `attachments/` that `wanted` lists and we lack into
    /// ours (atomic, 0600, never replacing an existing blob). `wanted` maps each attachment id
    /// an authenticated vault references to that reference (see [`wanted_blobs`]); any other
    /// file is ignored, so a planted package cannot make us copy arbitrary data.
    ///
    /// Nothing is published unverified: a source must be exactly the sealed length its
    /// reference implies ([`sealed_len`]; checked on the lstat, so a wrong-sized evicted file
    /// is never downloaded, and again on the open handle), and while it is streamed into the
    /// tmp every chunk is authenticated with the reference's key ([`attachment::open`] into a
    /// sink; core wipes each plaintext chunk, nothing is retained). A short, long, forged or
    /// wrong-key blob is skipped with a warning and its tmp deleted; the package is left where
    /// it is, so a valid copy arriving later is still taken.
    ///
    /// An existing destination that authenticates against its reference is kept as is
    /// ("immutable once present"). One that does not (corrupt, truncated, a wrong-size plant;
    /// security scan 2026-12-05 finding 3) is replaced only by a source that authenticates:
    /// right after the source's last chunk verified and before the publishing rename, ours is
    /// moved into `attachments/orphaned/` with the quarantine's no-replace move and naming
    /// (never deleted here); if that move fails, nothing is published and ours stays. Ours is
    /// checked only while unlocked, only for an id whose source is in the package (a
    /// right-sized file, or evicted), never when ours is evicted (nothing is downloaded to be
    /// checked), and the result is memoised per file stamp ([`Refs`], L-31). A symlink, FIFO
    /// or socket at the destination is replaced the same way without being checked or opened
    /// (moved aside itself, never its target); a directory there is left exactly as it is and
    /// nothing is published for it (review 2026-12-11 L-59).
    ///
    /// Only the blobs `wanted` names are looked at, each by its file name (no listing of the
    /// package's `attachments/`, I-18); anything else in that folder travels with the package.
    ///
    /// Each source is downloaded first; any other failure (I/O, cloud) stops the copy and is
    /// returned so the caller leaves the conflicted package in place. Returns the number of
    /// blobs copied.
    pub(super) fn copy_missing_blobs(
        &self,
        from: &Path,
        wanted: &HashMap<Uuid, &AttachmentRef>,
    ) -> Result<usize, SyncError> {
        let src_dir = package::attachments_dir(from);
        if wanted.is_empty() || !package::check_dir(&src_dir)? {
            return Ok(0);
        }
        // Finding 23: nothing into a replaced package folder (the save that follows reports
        // the block; the copy stays and is retried).
        if !self.package_intact() {
            return Err(SyncError::SaveBlocked(crate::SaveBlocked::ForeignVault));
        }
        // I-18: look up each wanted blob by its name instead of listing the folder, so the
        // cost follows the references, never the number of names planted beside them (no
        // partial listing can exist, so no referenced blob can be missed by a cut).
        let vault_id = self.locked.vault_id();
        let checks = self.blob_refs(wanted.clone());
        let mut copied = 0;
        for (&id, &r) in wanted {
            attachments::note_conflict_blob_probe();
            let expected = sealed_len(r);
            let src = src_dir.join(attachment::blob_file_name(id));
            let dst = attachments::blob_path(&self.path, id);
            // Finding 3: an existing blob of ours that does not authenticate is replaced below
            // (kept aside first), but only when the package holds a candidate for it.
            let mut replace_ours = false;
            let dst_meta = fs::symlink_metadata(&dst);
            // Review 2026-12-11 L-59: a directory at our path is never moved or published
            // over (never recursed into); the conflict gate keeps the package while its copy
            // is good. A symlink, FIFO or socket holds no blob: it is moved aside like a blob
            // that fails to authenticate (the no-replace rename moves the entry itself, never
            // its target, and it is never opened), without being checked.
            if dst_meta.as_ref().is_ok_and(fs::Metadata::is_dir) {
                continue;
            }
            let special = dst_meta.as_ref().is_ok_and(|m| !m.is_file());
            if !special && self.hooks.is_evicted(&dst) {
                continue;
            }
            match dst_meta {
                Err(_) => {}
                Ok(_) if self.unlocked.is_none() => continue,
                Ok(_) => {
                    let candidate = self.hooks.is_evicted(&src)
                        || fs::symlink_metadata(&src)
                            .is_ok_and(|m| m.is_file() && m.len() == expected);
                    // Past this poll's budget: put off (the next poll continues).
                    if !candidate
                        || (!special && self.verify_budgeted(&checks, id, &dst) != Some(false))
                    {
                        continue;
                    }
                    replace_ours = true;
                }
            }
            let evicted = self.hooks.is_evicted(&src);
            match fs::symlink_metadata(&src) {
                // A dataless (evicted) file reports its logical size, so this also stops a
                // download of a blob that cannot be the referenced one.
                Ok(m) if m.is_file() && m.len() != expected => {
                    tracing::warn!(path = %src.display(), size = m.len(), expected, "skipping a blob of the wrong size");
                    continue;
                }
                Ok(m) if m.is_file() => {}
                _ if evicted => {}
                _ => continue,
            }
            self.hooks.ensure_downloaded(&src, DOWNLOAD_TIMEOUT)?;
            // Re-checked on the handle: the entry may have become a symlink since the lstat.
            let input = package::open_regular(&src).map_err(|e| {
                if package::is_unsafe_entry(&e) {
                    SyncError::UnsafePackageEntry(src.clone())
                } else {
                    SyncError::io(&src, e)
                }
            })?;
            let len = input.metadata().map_err(|e| SyncError::io(&src, e))?.len();
            if len != expected {
                tracing::warn!(path = %src.display(), size = len, expected, "skipping a blob of the wrong size");
                continue;
            }
            package::ensure_dir(&self.attachments_dir())?;
            let mut rejected = false;
            let mut kept_aside = None;
            // Bounded even if the source grows while being copied.
            let mut input = input.take(expected + 1);
            let result = write_atomic_stream(&dst, Mode::NoReplace, |file, tmp| {
                let tee = Tee {
                    inner: &mut input,
                    out: file,
                };
                match attachments::authenticate_blob(vault_id, r, tee) {
                    // The source is good: move ours aside (never deleted) so the no-replace
                    // rename can publish it.
                    Ok(()) if replace_ours => {
                        let qdir = attachments::quarantine_dir(&self.attachments_dir());
                        let moved = attachments::quarantine_blob(&qdir, &dst, id);
                        kept_aside = Some(moved);
                        if moved {
                            Ok(())
                        } else {
                            Err(SyncError::io(
                                &dst,
                                std::io::Error::other("could not move the damaged blob aside"),
                            ))
                        }
                    }
                    Ok(()) => Ok(()),
                    Err(BlobCheck::Rejected) => {
                        rejected = true;
                        Err(SyncError::io(
                            &src,
                            std::io::Error::new(ErrorKind::InvalidData, "blob failed verification"),
                        ))
                    }
                    Err(BlobCheck::Io(e)) => Err(SyncError::io(tmp, e)),
                    Err(BlobCheck::Other(e)) => {
                        Err(SyncError::io(tmp, std::io::Error::other(e.to_string())))
                    }
                }
            });
            match result {
                Ok(()) => {
                    copied += 1;
                    checks.trust(&dst);
                    if replace_ours {
                        tracing::warn!(path = %dst.display(), "replaced a blob that did not authenticate with the conflicted package's copy; ours is kept in the quarantine folder");
                    }
                    tracing::debug!(attachment = %id, "copied verified blob from conflicted package");
                }
                // Ours could not be moved aside: it stays, nothing was published.
                Err(_) if kept_aside == Some(false) => {
                    tracing::warn!(path = %dst.display(), "a blob that does not authenticate could not be moved aside; not replacing it");
                }
                // Raced with another copy of the same immutable blob.
                Err(SyncError::AlreadyExists(_)) => {}
                // The tmp is already gone; never published.
                Err(_) if rejected => {
                    tracing::warn!(path = %src.display(), attachment = %id, "skipping a blob that does not authenticate against its reference");
                }
                Err(e) => return Err(e),
            }
        }
        Ok(copied)
    }
}

/// Copies everything read from `inner` into `out` as it is read, so the bytes that
/// [`attachment::open`] authenticates are exactly the bytes written to the tmp.
struct Tee<'a, R> {
    inner: R,
    out: &'a mut fs::File,
}

impl<R: Read> Read for Tee<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.out.write_all(&buf[..n])?;
        Ok(n)
    }
}

/// Every attachment reference in `vaults` (live items and tombstoned ones) by id. When two
/// vaults hold a reference with the same id, the first vault's wins (callers pass ours
/// first).
pub(super) fn wanted_blobs<'a>(vaults: &[&'a UnlockedVault]) -> HashMap<Uuid, &'a AttachmentRef> {
    let mut out = HashMap::new();
    for r in vaults
        .iter()
        .flat_map(|v| v.items_including_deleted())
        .flat_map(|item| item.attachments.iter())
    {
        out.entry(r.id).or_insert(r);
    }
    out
}

/// The attachment references `ours` holds once `ours.merge_from(theirs)` has run, computed
/// without merging (03 §6 step 4: only blobs the MERGED items reference are copied; finding
/// L1 of the 2026-12-07 hunt). `merge_from` keeps an item only one side has as it is and
/// replaces an item both sides have with `merge_items(ours, theirs)`, which applies the
/// removal markers of both sides; the same per-item rule is applied here. A reference with
/// the same id on both sides resolves to ours, as in [`wanted_blobs`].
pub(super) fn merged_wanted_blobs<'a>(
    ours: &'a UnlockedVault,
    theirs: &'a UnlockedVault,
) -> HashMap<Uuid, &'a AttachmentRef> {
    let mut kept = std::collections::HashSet::new();
    for item in ours.items_including_deleted() {
        match theirs.get(item.id) {
            None => kept.extend(item.attachments.iter().map(|r| r.id)),
            Some(t) if item.attachments.is_empty() && t.attachments.is_empty() => {}
            Some(t) => {
                let merged = vault_core::merge::merge_items(item, t);
                kept.extend(merged.attachments.iter().map(|r| r.id));
            }
        }
    }
    for item in theirs.items_including_deleted() {
        if ours.get(item.id).is_none() {
            kept.extend(item.attachments.iter().map(|r| r.id));
        }
    }
    let mut out = wanted_blobs(&[ours, theirs]);
    out.retain(|id, _| kept.contains(id));
    out
}
