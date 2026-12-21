//! `SyncedVault::rotate_key`: re-seal every attachment, rotate the vault key (optionally
//! changing the password) in one save, delete the old blobs (03 §1.2, security review
//! 2026-11-28 L-29).

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::ErrorKind;
use std::path::PathBuf;
use std::time::SystemTime;

use vault_core::attachment::{self, AttachmentError};
use vault_core::{
    AttachmentRef, KdfParams, LockedVault, Millis, SecretString, UnlockedVault, Uuid, VaultError,
};

use super::{LastWritten, SyncedVault};
use crate::atomic::{FileId, Mode, write_atomic_stream};
use crate::attachments::{self, AttachmentReader, AttachmentState};
use crate::error::{SaveBlocked, SyncError};
use crate::event::SyncEvent;
use crate::lock::PackageLock;
use crate::package;

/// Where a re-seal stands, passed to `rotate_key`'s `progress` before each blob and once at
/// the end of the re-seal phase (`done == total`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ResealProgress {
    /// References re-sealed so far.
    pub done: usize,
    /// References to re-seal (live items and Recently Deleted).
    pub total: usize,
    /// Plaintext bytes re-sealed so far.
    pub bytes_done: u64,
    /// Plaintext bytes in all references.
    pub bytes_total: u64,
}

/// What `progress` answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResealControl {
    Continue,
    /// Stop before the next blob: every new blob is deleted and nothing changes.
    Cancel,
}

/// Result of a `rotate_key` call that did not fail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RotateOutcome {
    /// `progress` cancelled during the re-seal; vault, blobs and key are as before.
    Cancelled,
    /// The vault key is rotated and saved. `resealed` references were re-sealed;
    /// `old_blobs_left` old blob files (or quarantined copies) could not be deleted (logged by
    /// path; they are orphans from now on, 03 §1.1).
    ///
    /// `durable` is false when the rotated `vault.bin` was renamed into place but its directory
    /// entry is not confirmed durable: until the next successful save a power loss can bring
    /// back the previous file, which opens with the OLD password and names the old blobs, so
    /// those are all kept (counted in `old_blobs_left`) and [`SyncEvent::Error`] is emitted.
    Rotated {
        resealed: usize,
        old_blobs_left: usize,
        durable: bool,
    },
}

/// New blobs written by one call; deleted on drop unless the switch succeeded.
#[derive(Default)]
struct NewBlobs {
    paths: Vec<PathBuf>,
    keep: bool,
}

impl Drop for NewBlobs {
    fn drop(&mut self) {
        if self.keep {
            return;
        }
        for path in &self.paths {
            // Never act through a directory that was swapped for a link meanwhile.
            if path
                .parent()
                .is_some_and(|d| !matches!(package::check_dir(d), Ok(true)))
            {
                tracing::warn!(path = %path.display(), "attachments folder is not a real directory; new blob left");
                continue;
            }
            match fs::symlink_metadata(path) {
                Ok(m) if m.file_type().is_file() => {
                    if let Err(e) = fs::remove_file(path) {
                        tracing::warn!(path = %path.display(), error = %e, "could not delete a new attachment blob after an aborted rotation");
                    }
                }
                _ => {}
            }
        }
    }
}

/// Session state right before the switch, to put back when the save fails.
struct Before {
    /// The in-memory vault serialised under the old key.
    bytes: Vec<u8>,
    key: vault_core::VaultKeyHandle,
    dirty: bool,
    dirty_from_corrupt: bool,
    last_written: Option<LastWritten>,
    locked: LockedVault,
    locked_fallback: Option<LockedVault>,
    primary_seen: Option<FileId>,
    key_mismatch: bool,
    save_blocked: Option<SaveBlocked>,
    primary_missing: bool,
    orphan_pass: Option<(HashMap<Uuid, u64>, SystemTime, std::time::Duration)>,
}

/// `(item id, attachment id)` of every reference.
fn ref_set(vault: &UnlockedVault) -> BTreeSet<(Uuid, Uuid)> {
    vault.attachment_refs().map(|(i, r)| (i, r.id)).collect()
}

/// A seal failure caused by the old blob failing authentication is tampering.
fn seal_error(e: AttachmentError, old: Uuid) -> SyncError {
    let tampered = match &e {
        AttachmentError::Io(io) => io
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<SyncError>())
            .is_some_and(|s| matches!(s, SyncError::AttachmentTampered(_))),
        AttachmentError::SizeMismatch { .. } => true,
        _ => false,
    };
    if tampered {
        SyncError::AttachmentTampered(old)
    } else {
        e.into()
    }
}

impl SyncedVault {
    /// Rotate the vault key and re-seal every attachment under fresh keys (03 §1.2). `new =
    /// None` with `kdf = None` keeps the password; `Some` with `Some` changes it in the same
    /// step; a mixed pair is `Vault(Malformed)`.
    ///
    /// 1. Check: verifies `old` against the on-disk vault (one extra Argon2 run, so a wrong
    ///    password fails before any blob is read), saves a dirty vault (a blocked or failed
    ///    save is returned as is), rescues referenced blobs from quarantine, then requires every reference's
    ///    blob to be `Present`: else [`SyncError::AttachmentsUnavailable`] listing all of them,
    ///    nothing written.
    /// 2. Re-seal under the package's save lock (held to the end): each old blob is opened
    ///    (every chunk authenticated; failure → [`SyncError::AttachmentTampered`]) and streamed
    ///    into a new blob under a fresh reference (new id, key and nonces; name, size,
    ///    `added_at` and unknown keys copied). `progress` is called before each blob and once
    ///    after the last (`done == total`); `Cancel` returns [`RotateOutcome::Cancelled`].
    /// 3. Switch: the on-disk file is merged first with the OLD key (a peer's change made
    ///    since step 1 is kept); if that merge changed the set of references the call stops
    ///    with [`SyncError::PrimaryChangedDuringSave`] (retry). Then the references are
    ///    swapped and the key rotated in one core call, and the vault is saved once.
    /// 4. The old blobs and their quarantined copies are deleted; then the usual orphan
    ///    cleanup runs.
    ///
    /// On cancel or any error before the save succeeded, every new blob is deleted and the
    /// vault, the old blobs and the key are as before.
    ///
    /// An item that holds one attachment id more than once (a file only a key holder could
    /// write; core refuses to re-seal it) is repaired in step 1, before anything is re-sealed:
    /// the extra copies are dropped (the newest `added_at` is kept; the blob is the same file),
    /// as an ordinary item edit stamped `now` and saved by step 1's save. It stays when the
    /// rotation is cancelled or fails later (harmless: one reference to the same blob).
    pub fn rotate_key(
        &mut self,
        old: &SecretString,
        new: Option<&SecretString>,
        kdf: Option<KdfParams>,
        now: Millis,
        progress: &mut dyn FnMut(ResealProgress) -> ResealControl,
    ) -> Result<RotateOutcome, SyncError> {
        if self.unlocked.is_none() {
            return Err(SyncError::Locked);
        }
        if new.is_some() != kdf.is_some() {
            return Err(
                VaultError::Malformed("a new password and kdf params go together".into()).into(),
            );
        }
        // Phase 1.
        // The password first: it also lifts a Touch ID session's unstamped-header block (L-02),
        // which would otherwise refuse the save below.
        let verified = self.locked.unlock(old)?;
        if self.needs_password_unlock {
            // Finding 25 residual: the save below would stamp the key-slot session's
            // unfiltered header (and keep it stamped if the rotation then stops).
            self.adopt_password_filtered(verified, old)?;
        }
        self.needs_password_unlock = false;
        // Before anything is re-sealed: an item holding one attachment id twice (only a key
        // holder's file can carry one) would make core refuse every rotation. The repair is
        // an ordinary edit, written by the save right below.
        self.repair_doubled_refs(now)?;
        self.save()?;
        self.restore_quarantined_blobs();
        let vault = self.unlocked.as_ref().ok_or(SyncError::Locked)?;
        let vault_id = vault.vault_id();
        let refs: Vec<(Uuid, AttachmentRef)> = vault
            .attachment_refs()
            .map(|(item, r)| (item, r.clone()))
            .collect();
        let unavailable: Vec<(Uuid, Uuid)> = refs
            .iter()
            .filter(|(_, r)| self.attachment_state(r.id) != AttachmentState::Present)
            .map(|(item, r)| (*item, r.id))
            .collect();
        if !unavailable.is_empty() {
            return Err(SyncError::AttachmentsUnavailable(unavailable));
        }
        if !refs.is_empty() {
            package::check_dir(&self.attachments_dir())?;
        }

        // Phase 2. Finding 23: not even the lock file through a replaced package folder.
        self.check_package()?;
        let _lock = PackageLock::exclusive(&self.path)?;
        let dir = self.attachments_dir();
        // `attachments/` (and `orphaned/`) must still be real directories under the lock.
        let dirs_ok = |dir: &std::path::Path| -> Result<(), SyncError> {
            package::check_dir(dir)?;
            package::check_dir(&attachments::quarantine_dir(dir))?;
            Ok(())
        };
        if !refs.is_empty() {
            dirs_ok(&dir)?;
        }
        let total = refs.len();
        let bytes_total = refs.iter().map(|(_, r)| r.size).sum();
        let mut written = NewBlobs::default();
        let mut swaps = Vec::with_capacity(total);
        let mut bytes_done = 0;
        for (done, (item, r)) in refs.iter().enumerate() {
            let at = ResealProgress {
                done,
                total,
                bytes_done,
                bytes_total,
            };
            if progress(at) == ResealControl::Cancel {
                return Ok(RotateOutcome::Cancelled);
            }
            // Finding 23: each blob only into the folder this session opened.
            self.check_package()?;
            swaps.push((*item, r.id, self.reseal(vault_id, r, now, &mut written)?));
            bytes_done += r.size;
        }
        let end = ResealProgress {
            done: total,
            total,
            bytes_done,
            bytes_total,
        };
        if progress(end) == ResealControl::Cancel {
            return Ok(RotateOutcome::Cancelled);
        }

        // Phase 3: merge what landed on disk since phase 1 while memory still has the old key.
        let refs_before = ref_set(self.unlocked.as_ref().ok_or(SyncError::Locked)?);
        self.ensure_primary_downloaded()?;
        self.primary_seen = None;
        // Memory may now hold what the disk lacks (our phase-1 state against an older peer
        // file): keep it owed to a save whatever happens next.
        if self.reconcile_primary()? {
            self.dirty = true;
        }
        if self.key_mismatch {
            return Err(SyncError::KeyMismatch);
        }
        if let Some(blocked) = self.save_blocked {
            return Err(SyncError::SaveBlocked(blocked));
        }
        let vault = self.unlocked.as_mut().ok_or(SyncError::Locked)?;
        if ref_set(vault) != refs_before {
            tracing::info!("attachments changed on disk during the rotation; nothing switched");
            return Err(SyncError::PrimaryChangedDuringSave(self.file.clone()));
        }
        if !refs.is_empty() {
            dirs_ok(&dir)?;
        }
        let before = Before {
            bytes: vault.serialize(),
            key: vault.export_vault_key(),
            dirty: self.dirty,
            dirty_from_corrupt: self.dirty_from_corrupt,
            last_written: self.last_written,
            locked: self.locked.clone(),
            locked_fallback: self.locked_fallback.clone(),
            primary_seen: self.primary_seen,
            key_mismatch: self.key_mismatch,
            save_blocked: self.save_blocked,
            primary_missing: self.primary_missing,
            orphan_pass: self.orphan_pass.clone(),
        };
        if let Err(e) = vault.replace_attachment_refs_and_rotate(&swaps, old, new, kdf, now) {
            if let VaultError::ResealRefused(refusal) = &e {
                // The swaps are built from `attachment_refs()` after the repair: a refusal
                // here is a bug in this crate. Ids only in the text, nothing secret.
                tracing::error!(%refusal, "core refused the re-seal set built for the rotation");
            }
            return Err(e.into());
        }
        let wanted: HashMap<Uuid, u64> = super::attachments::wanted_blobs(&[&*vault])
            .into_iter()
            .map(|(id, r)| (id, attachments::sealed_len(r)))
            .collect();
        self.dirty = true;
        // The save's orphan pass waits until the old blobs are gone (phase 4): it would only
        // move them into quarantine first.
        self.orphan_pass = Some((wanted, SystemTime::now(), self.prune_clock_offset));
        if let Err(e) = self.save_locked(None) {
            if self.rotated_file_on_disk() {
                // Renamed into place but not confirmed durable: the rotation stands (the
                // next save writes again); the old blobs stay until it is durable.
                written.keep = true;
                tracing::warn!(error = %e, "rotated vault written but not confirmed durable; old blobs kept");
                self.emit(SyncEvent::Error(format!(
                    "the rotated vault was written but may not be durable; old attachment files were kept: {e}"
                )));
                let old_ids: BTreeSet<Uuid> = refs.iter().map(|(_, r)| r.id).collect();
                return Ok(RotateOutcome::Rotated {
                    resealed: total,
                    old_blobs_left: old_ids.len(),
                    durable: false,
                });
            }
            self.put_back(before);
            return Err(e);
        }
        written.keep = true;

        // Phase 4. "Still referenced" is taken after the save (a before-write hook may have
        // changed references); nothing referenced is ever deleted.
        let still: HashSet<Uuid> = self
            .unlocked
            .as_ref()
            .map(|v| v.attachment_ids().collect())
            .unwrap_or_default();
        let gone: BTreeSet<Uuid> = refs
            .iter()
            .map(|(_, r)| r.id)
            .filter(|id| !still.contains(id))
            .collect();
        let old_blobs_left = if gone.is_empty() {
            0
        } else if !self.package_intact() {
            // Finding 23: nothing deleted in a folder that replaced the one opened.
            tracing::warn!("the vault package folder was replaced; old blobs not deleted");
            gone.len()
        } else if let Err(e) = package::check_dir(&dir) {
            tracing::warn!(error = %e, "attachments folder is not a real directory; old blobs not deleted");
            gone.len()
        } else {
            gone.iter()
                .filter(|id| attachments::remove_blob_copies(&dir, **id))
                .count()
        };
        self.orphan_cleanup(true);
        tracing::info!(resealed = total, old_blobs_left, "rotated the vault key");
        Ok(RotateOutcome::Rotated {
            resealed: total,
            old_blobs_left,
            durable: true,
        })
    }

    /// Re-seal blob `r` under a fresh reference into a new blob; its path is recorded in
    /// `written` before the write, so a blob renamed into place counts even if the directory
    /// fsync then fails.
    fn reseal(
        &self,
        vault_id: Uuid,
        r: &AttachmentRef,
        now: Millis,
        written: &mut NewBlobs,
    ) -> Result<AttachmentRef, SyncError> {
        let mut fresh = attachment::new_ref(&r.name, r.size, now)?;
        fresh.added_at = r.added_at;
        fresh.extras = r.extras.clone();
        let src = attachments::blob_path(&self.path, r.id);
        let file = match package::open_regular(&src) {
            Ok(f) => f,
            Err(e) if e.kind() == ErrorKind::NotFound => {
                return Err(SyncError::AttachmentMissing(r.id));
            }
            Err(e) if package::is_unsafe_entry(&e) => {
                return Err(SyncError::UnsafePackageEntry(src));
            }
            Err(e) => return Err(SyncError::io(&src, e)),
        };
        let reader = AttachmentReader::spawn(vault_id, r.clone(), file, src)?;
        let dst = attachments::blob_path(&self.path, fresh.id);
        written.paths.push(dst.clone());
        let mut sealed = None;
        let old = r.id;
        write_atomic_stream(&dst, Mode::NoReplace, |out, _tmp| {
            let (r, _) =
                attachment::seal(vault_id, fresh, reader, out).map_err(|e| seal_error(e, old))?;
            sealed = Some(r);
            Ok(())
        })?;
        sealed.ok_or_else(|| {
            SyncError::io(
                &dst,
                std::io::Error::other("attachment sealed without a reference"),
            )
        })
    }

    /// Whether `locked` (what the failed save last recorded as on disk) opens with the
    /// in-memory (rotated) key, i.e. the rotated file was renamed into place.
    fn rotated_file_on_disk(&self) -> bool {
        self.unlocked.as_ref().is_some_and(|v| {
            self.locked
                .unlock_with_key(&v.export_vault_key(), self.device_id)
                .is_ok()
        })
    }

    /// Restore the session to `before` after a failed switch. The in-memory vault is rebuilt
    /// from its own pre-switch serialisation under the old key; if even that fails the
    /// session is locked (the on-disk file is the untouched old one; nothing unsaved is lost
    /// since phase 1 saved and phase 3 merged only what is on disk).
    fn put_back(&mut self, before: Before) {
        let restored = LockedVault::parse(&before.bytes)
            .and_then(|l| l.unlock_with_key(&before.key, self.device_id));
        match restored {
            Ok(v) => self.unlocked = Some(v),
            Err(e) => {
                tracing::error!(error = %e, "could not restore the vault after a failed rotation; locking");
                self.unlocked = None;
            }
        }
        self.dirty = before.dirty && self.unlocked.is_some();
        self.dirty_from_corrupt = before.dirty_from_corrupt;
        self.last_written = before.last_written;
        self.locked = before.locked;
        self.locked_fallback = before.locked_fallback;
        self.primary_seen = before.primary_seen;
        self.key_mismatch = before.key_mismatch;
        self.save_blocked = before.save_blocked;
        self.primary_missing = before.primary_missing;
        self.orphan_pass = before.orphan_pass;
    }
}

impl SyncedVault {
    /// Drop the extra copies of an attachment id that an item holds more than once (see
    /// [`SyncedVault::rotate_key`]); the number of items repaired.
    fn repair_doubled_refs(&mut self, now: Millis) -> Result<usize, SyncError> {
        let vault = self.unlocked.as_mut().ok_or(SyncError::Locked)?;
        let mut held = BTreeSet::new();
        let doubled: BTreeSet<Uuid> = vault
            .attachment_refs()
            .filter(|(item, r)| !held.insert((*item, r.id)))
            .map(|(item, _)| item)
            .collect();
        for &item in &doubled {
            vault.update(item, now, keep_one_copy_each)?;
            tracing::warn!(%item, "an item held an attachment twice; kept one reference before the key replacement");
        }
        if !doubled.is_empty() {
            self.dirty = true;
        }
        Ok(doubled.len())
    }
}

/// One reference per attachment id on `item`: the copy with the newest `added_at` (the
/// later one on a tie). Removing a copy writes no removal marker, so the id stays held.
fn keep_one_copy_each(item: &mut vault_core::Item) {
    let mut keep: HashMap<Uuid, (Millis, usize)> = HashMap::new();
    for (at, r) in item.attachments.iter().enumerate() {
        let best = keep.entry(r.id).or_insert((r.added_at, at));
        if r.added_at >= best.0 {
            *best = (r.added_at, at);
        }
    }
    let kept: HashSet<usize> = keep.values().map(|(_, at)| *at).collect();
    let mut at = 0;
    item.attachments.retain(|_| {
        let k = kept.contains(&at);
        at += 1;
        k
    });
}
