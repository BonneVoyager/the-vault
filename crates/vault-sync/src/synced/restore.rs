//! Restore from a backup as a change made now (owner decision 2026-12-02; 03 §4 "Restore").
//!
//! Writing a backup's bytes back verbatim kept its old stamps, so the next merge with any
//! device that held newer stamps undid the restore. Whenever there is a usable current vault,
//! [`SyncedVault::restore_from`] now rewrites the current vault's items to the backup's
//! content under stamps past every stamp of both (core
//! [`UnlockedVault::restore_content_from`]) and saves it through the normal save path. The
//! verbatim replace is kept only for a session that has no vault to restamp into and whose
//! file cannot be opened.

use std::time::{SystemTime, UNIX_EPOCH};

use vault_core::{
    LockedVault, Millis, RestoreRefusal, RestoreReport, RestoreSource, SecretString, UnlockedVault,
    VaultError,
};

use super::{ReadParsed, SyncedVault, run_before_primary_write};
use crate::atomic::{FileId, Mode};
use crate::backup::BackupKind;
use crate::error::{SaveBlocked, SyncError};
use crate::event::SyncEvent;
use crate::lock::PackageLock;

/// What [`SyncedVault::restore_from`] did (03 §4, §8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreOutcome {
    /// The current vault's items now hold the backup's content, stamped as a change made
    /// now, so the restore wins on every device at the next merge. The current password,
    /// key and header were kept; nothing of the backup's header or key was written.
    /// `saved` is false when the save after the restore failed: the restored content is in
    /// memory and dirty (the next save retries, as after any edit) and the error was emitted
    /// as [`crate::SyncEvent`]s; until that next save succeeds, a file that lands meanwhile
    /// is still kept as a pre-restore snapshot before it is merged (L-60). `other_key` is
    /// true when the backup was sealed under another vault key than the current one (a
    /// backup from before a key replacement; core then drops backup-only attachment
    /// references under the old key). `clock_ahead` is true when
    /// `report.stamp` (the greatest stamp written) is more than [`CLOCK_AHEAD_LIMIT`] past
    /// this Mac's clock: some item already carried a stamp from a clock that ran ahead, and
    /// a change made later on a correct clock loses to it until then. Logged as a warning.
    Restamped {
        report: RestoreReport,
        saved: bool,
        other_key: bool,
        clock_ahead: bool,
    },
    /// There was no vault to restamp into (the session was locked and the given password
    /// opened no readable copy: the file is tampered with no verified copy to fall back on),
    /// or the caller passed [`RestoreMode::ReplaceUnopenable`] and the file opens with neither
    /// the given password nor the session's key, so the backup file replaced `vault.bin`
    /// exactly as it was (the replaced file is kept as an Unsaved backup): this Mac now uses
    /// it with the backup's own password and key, and its old stamps lose against any newer
    /// state another device still holds.
    Replaced,
}

/// Whether a restore may replace a file of this vault that does not open (security review
/// 2026-12-04 L-47, owner decision: option A). See [`SyncedVault::restore_from_with`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum RestoreMode {
    /// [`SyncedVault::restore_from`]: a file of this vault that the given password and the
    /// session's key do not open is never replaced ([`SyncError::KeyMismatch`] unlocked,
    /// [`SyncError::Locked`] locked): it may be the real vault after a password change or
    /// key replacement on another Mac.
    #[default]
    KeepUnopenable,
    /// The caller asked the user (an explicit danger confirm) to replace such a file: it is
    /// kept byte for byte as a never-pruned Unsaved backup, then replaced by the backup's
    /// bytes ([`RestoreOutcome::Replaced`]). A file that opens with the password or the
    /// session's key is restamped into as with `KeepUnopenable`.
    ReplaceUnopenable,
}

/// How far past the wall clock a restore stamp may land before
/// [`RestoreOutcome::Restamped`] says `clock_ahead` (one day).
pub const CLOCK_AHEAD_LIMIT: Millis = 24 * 60 * 60 * 1000;

/// Rounds of "decide, lock, read" before giving up on a primary that keeps changing.
const RESTORE_ATTEMPTS: u32 = 3;

/// Which way [`SyncedVault::restore_from`] goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RestorePath {
    Restamp,
    Verbatim,
}

/// What a restamping restore has kept of the primary so far (review 2026-12-11 L-60).
pub(super) struct PreRestore {
    /// The blake3 of the bytes last kept as a pre-restore copy (`None`: none was kept).
    kept: Option<[u8; 32]>,
    /// The restore call is still running. After it ended `saved: false`, a snapshot that
    /// cannot be written disarms the guard instead of failing the read (review of S1: a
    /// backups folder that stays broken must not block every save).
    in_restore: bool,
}

/// The backup as read and unlocked by `restore_from`.
pub(super) struct Backup {
    pub(super) bytes: Vec<u8>,
    pub(super) locked: LockedVault,
    pub(super) vault: UnlockedVault,
}

impl SyncedVault {
    /// Everything after the backup was read, checked and unlocked. On `Err` from a session
    /// that was locked when the call began, the session is locked again (see `restore_from`).
    pub(super) fn restore_backup(
        &mut self,
        backup: Backup,
        password: &SecretString,
        mode: RestoreMode,
    ) -> Result<RestoreOutcome, SyncError> {
        let was_locked = self.unlocked.is_none();
        let replace = mode == RestoreMode::ReplaceUnopenable;
        let result = self.restore_attempts(backup, password, replace);
        // Restore residual (owner go 2026-12-12): after a restamp whose save failed, the
        // restored content is still to be written over whatever lands next, so the guard
        // stays armed until the next successful save (`save_locked`), `lock` or another
        // restore clears it. Every other end clears it here.
        if matches!(result, Ok(RestoreOutcome::Restamped { saved: false, .. })) {
            if let Some(pre) = &mut self.pre_restore {
                pre.in_restore = false;
            }
        } else {
            self.pre_restore = None;
        }
        if result.is_err() && was_locked && self.unlocked.is_some() {
            self.relock_after_refusal();
        }
        result
    }

    fn restore_attempts(
        &mut self,
        backup: Backup,
        password: &SecretString,
        replace: bool,
    ) -> Result<RestoreOutcome, SyncError> {
        for _ in 0..RESTORE_ATTEMPTS {
            self.pre_restore = None;
            let path = self.restore_path(password, replace)?;
            if path == RestorePath::Restamp
                && let Some(current) = &self.unlocked
            {
                // Finding 77: before anything is kept or merged.
                check_key_direction(current, &backup.vault)?;
                check_version(current, &backup.vault)?;
            }

            // Bug hunt 2026-11-22 L3: the restore replaces memory, so keep what only memory
            // holds first, exactly when `lock` would (03 §4, §8). A failure refuses it.
            if self.must_preserve()
                && let Some(current) = &self.unlocked
            {
                self.preserve_unsaved(current)?;
            }

            run_before_restore_lock();
            // Finding 23: not even the lock file through a replaced package folder.
            self.check_package()?;
            // Like `save`: no other writer between our read of the current primary and the
            // write. Held to the end (the restamp path saves under it).
            let write_lock = PackageLock::exclusive(&self.path)?;
            // The identity of an oversized primary (finding 42): never read, so bound by stat.
            let mut oversized = None;
            let current = match self.read_parsed(&self.file) {
                // Not a vault this app wrote; too large to keep a copy of.
                Err(SyncError::PrimaryTooLarge(p)) => {
                    tracing::warn!(path = %p.display(), "primary is oversized; restoring without a pre-restore copy");
                    match oversized_id(&self.file)? {
                        Some(id) => oversized = Some(id),
                        // Replaced since the read: examine it again.
                        None => {
                            drop(write_lock);
                            continue;
                        }
                    }
                    None
                }
                r => r?,
            };
            if let Some(ReadParsed {
                parsed: Err(VaultError::UnsupportedVersion(v)),
                ..
            }) = &current
                && *v > vault_core::FORMAT_VERSION
            {
                // A newer build wrote it; replacing it would destroy that device's data.
                // (Version 0 is damage, 01 §1, and is kept raw below like any garbage.)
                return Err(SyncError::SaveBlocked(SaveBlocked::NewerVersion(*v)));
            }
            // Decided again from the bytes actually read under the lock (review W2). A file of
            // this vault that landed since the decision: if the password opens it, there is a
            // vault to restamp into after all (unlock it outside the lock); if it needs
            // another password it is a readable vault, never replaced verbatim: refused as
            // in `restore_path` (unless the caller opted in to replacing it, L-47). Only a
            // file that opens with nothing goes on verbatim.
            if path == RestorePath::Verbatim
                && let Some(ReadParsed { parsed: Ok(v), .. }) = &current
                && v.vault_id() == self.locked.vault_id()
            {
                let opens = if self.open_with_current_key(v).is_ok() {
                    Ok(())
                } else {
                    v.unlock(password).map(drop)
                };
                match opens {
                    Ok(()) => {
                        tracing::info!("a readable vault file arrived; restoring into it instead");
                        drop(write_lock);
                        continue;
                    }
                    Err(VaultError::WrongPassword) if !replace => return Err(SyncError::Locked),
                    Err(_) => {}
                }
            }
            let ours = |r: &ReadParsed| matches!(&r.parsed, Ok(v) if v.vault_id() == self.locked.vault_id());
            // The pre-restore copy, before anything changes. Only a readable file of this
            // vault that is restamped over is an ordinary Snapshot; anything the restore
            // replaces (the verbatim path, another vault's file, garbage) is kept as a
            // never-pruned Unsaved file with its exact bytes (review W1, W3).
            let foreign = match &current {
                Some(read) if path == RestorePath::Restamp && ours(read) => {
                    // Only a file that opens with our key is a snapshot. One that does not is
                    // either refused below (key mismatch) or rewritten as corrupt, and the
                    // save keeps it as a damaged copy first.
                    if let Ok(v) = &read.parsed
                        && self.open_with_current_key(v).is_ok()
                    {
                        self.snapshot(&read.bytes, SystemTime::now(), BackupKind::Snapshot, true)?;
                    }
                    None
                }
                // Kept as a listed, never-pruned Unsaved copy (own = false: judged by its header,
                // so a same-id file lists as validated). Deliberately restorable with its own
                // password: it may be another Mac's real vault after a password change that the
                // user replaced by mistake (`ReplaceUnopenable`). As an Unsaved copy it never
                // counts for the hourly rule or takes part in retention.
                Some(read) => {
                    tracing::warn!(path = %self.file.display(), "keeping the file the restore replaces as an unsaved backup");
                    let kept =
                        self.snapshot(&read.bytes, SystemTime::now(), BackupKind::Unsaved, false)?;
                    let other_vault = read.parsed.is_ok() && !ours(read);
                    if other_vault {
                        // Another vault's file in our folder: kept, never listed as ours.
                        self.backup_checks
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .distrust(&kept);
                    }
                    other_vault.then_some(read.id)
                }
                None => {
                    tracing::warn!(path = %self.path.display(), "primary is missing or oversized; restoring without a pre-restore copy");
                    None
                }
            };

            if path == RestorePath::Verbatim {
                // Bound to the file examined above, whatever it was (finding 42: an oversized
                // one by its stat), so a file that lands meanwhile is never replaced unkept.
                let mode = match (&current, oversized) {
                    (Some(read), _) => Mode::ReplaceIf(read.id),
                    (None, Some(id)) => Mode::ReplaceIf(id),
                    (None, None) => Mode::NoReplace,
                };
                run_before_primary_write();
                match self.write(&backup.bytes, mode) {
                    // Nothing written: a file arrived or changed since it was examined.
                    // Examine it again (it may open now, or be kept as an Unsaved copy).
                    Err(SyncError::PrimaryChangedDuringSave(_) | SyncError::AlreadyExists(_)) => {
                        tracing::warn!(path = %self.file.display(), "vault file changed during the restore; examining it again");
                        drop(write_lock);
                        continue;
                    }
                    Err(e) => return Err(e),
                    Ok(durable) => {
                        drop(write_lock);
                        return Ok(self.finish_verbatim(backup, durable, password));
                    }
                }
            }
            // Merge the file on disk first (so the restore stamp is past it too, whatever the
            // clocks say). L-60: the file may have changed since the pre-restore copy (a
            // provider ignores the lock, and the copy's retention pass can take seconds); from
            // here to the end of the restore's save, every read of a different version that
            // opens with our key is kept as another pre-restore snapshot before it is merged
            // (a failure refuses the restore here, or fails its save, with that file unmerged).
            self.pre_restore = Some(PreRestore {
                kept: current
                    .as_ref()
                    .map(|read| *blake3::hash(&read.bytes).as_bytes()),
                in_restore: true,
            });
            run_before_restore_merge();
            if self.reconcile_primary()? {
                self.dirty = true;
            }
            if self.key_mismatch {
                if replace {
                    // A file that does not open landed since `restore_path`: decide again.
                    drop(write_lock);
                    continue;
                }
                return Err(SyncError::KeyMismatch);
            }
            return self.restore_in_place(backup, foreign);
        }
        Err(SyncError::PrimaryChangedDuringSave(self.file.clone()))
    }

    /// Decide the restore path from the session's state before the lock; may unlock (or,
    /// with `replace`, re-verify the file after a key mismatch as `unlock` does).
    fn restore_path(
        &mut self,
        password: &SecretString,
        replace: bool,
    ) -> Result<RestorePath, SyncError> {
        if self.unlocked.is_none() {
            // Restoring from locked: open the current vault first, with the given password.
            match self.unlock(password) {
                Ok(()) => {}
                // The current vault is readable but this password does not open it: it is
                // the backup's only. Unlock with the current password first, or replace it
                // when the caller opted in (L-47).
                Err(SyncError::Vault(VaultError::WrongPassword))
                | Err(SyncError::FileChangedSinceVerified(_)) => {
                    if replace {
                        tracing::warn!(
                            "the given password does not open the vault file; replacing it with the backup as asked"
                        );
                        return Ok(RestorePath::Verbatim);
                    }
                    return Err(SyncError::Locked);
                }
                // The current vault cannot be read (tampered, no verified copy to fall back to).
                Err(SyncError::Vault(VaultError::Tampered(kind))) => {
                    tracing::warn!(
                        ?kind,
                        "current vault does not open; restoring the backup file as it is"
                    );
                    return Ok(RestorePath::Verbatim);
                }
                Err(e) => return Err(e),
            }
            return Ok(RestorePath::Restamp);
        }
        if replace {
            // L-47: judge the file as it is now; after a key mismatch, re-verify it with the
            // given password as `unlock` does (adopt it if it opens, keep ours if it is
            // tampered, rule 2). Only a file that opens with neither is replaced.
            if self.reconcile_primary()? {
                self.dirty = true;
            }
            if self.key_mismatch {
                match self.unlock(password) {
                    Ok(()) => {}
                    Err(SyncError::Vault(VaultError::WrongPassword)) => {
                        tracing::warn!(
                            "the vault file opens with neither the session's key nor the given password; replacing it with the backup as asked"
                        );
                        return Ok(RestorePath::Verbatim);
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        if self.needs_password_unlock {
            // The restamped save would stamp the header: verify it like a password unlock.
            self.unlock(password)
                .map_err(|_| SyncError::SaveBlocked(SaveBlocked::PasswordUnlockRequired))?;
        }
        // Key mismatch and save blocks are judged from the file read under the lock.
        Ok(RestorePath::Restamp)
    }

    /// L-60, from `reconcile_primary` while a restamping restore runs, and after one that
    /// ended `saved: false` until the next successful save: keep `bytes` (the primary just
    /// read) as another pre-restore Snapshot when they differ from the copy kept last and
    /// open with our key, exactly as the first copy was judged. A failure during the restore
    /// fails that read (the restore is refused, or its save fails), never drops the file;
    /// after the restore it is reported as [`SyncEvent::BackupFailed`] once and the guard is
    /// disarmed (the read is merged as usual). Anything
    /// else is left to the reconcile (a key mismatch refuses the restore; damage is kept by
    /// the save as a damaged copy; another vault's file blocks the save). Otherwise: nothing.
    pub(super) fn keep_landed_primary(&mut self, bytes: &[u8]) -> Result<(), SyncError> {
        let Some(pre) = &self.pre_restore else {
            return Ok(());
        };
        let hash = *blake3::hash(bytes).as_bytes();
        if pre.kept == Some(hash) {
            return Ok(());
        }
        let opens = LockedVault::parse(bytes)
            .ok()
            .filter(|v| v.vault_id() == self.locked.vault_id())
            .is_some_and(|v| self.open_with_current_key(&v).is_ok());
        if !opens {
            return Ok(());
        }
        tracing::warn!(path = %self.file.display(), "vault file changed since the restore began; keeping that version too");
        let in_restore = pre.in_restore;
        match self.snapshot(bytes, SystemTime::now(), BackupKind::Snapshot, true) {
            Ok(_) => {
                if let Some(pre) = &mut self.pre_restore {
                    pre.kept = Some(hash);
                }
                Ok(())
            }
            Err(e) if in_restore => Err(e),
            // After the restore: one attempt. Reported like a failed automatic snapshot, the
            // guard disarmed, and this read goes on as an ordinary reconcile (merged, then
            // saved), as before the guard outlived the restore.
            Err(e) => {
                tracing::warn!(error = %e, "could not keep the vault file that landed after an unsaved restore; merging it without a copy");
                self.pre_restore = None;
                self.emit(SyncEvent::BackupFailed {
                    unsafe_dir: matches!(e, SyncError::UnsafePackageDir(_)),
                    message: format!("backup failed: {e}"),
                });
                Ok(())
            }
        }
    }

    /// The restamp path after the pre-restore copy and the merge of the file on disk (no key
    /// mismatch), with the package's exclusive lock held by the caller throughout: rewrite
    /// the items, then save at once through the normal save attempts (pre-write merge,
    /// atomic write bound to the file it read, retries), then the quarantine pass.
    ///
    /// `foreign`: the identity of another vault's file found in place of ours and already
    /// kept as an Unsaved copy; the save may replace that file (and only that one).
    /// A core refusal changes neither memory nor the file.
    fn restore_in_place(
        &mut self,
        backup: Backup,
        foreign: Option<FileId>,
    ) -> Result<RestoreOutcome, SyncError> {
        match self.save_blocked {
            None => {}
            // The file the reconcile just refused is the one kept above: replace it.
            Some(SaveBlocked::ForeignVault)
                if foreign.is_some_and(|kept| {
                    self.primary_seen.is_some_and(|seen| seen.same_stat(&kept))
                }) =>
            {
                tracing::warn!("replacing another vault's file with the restored vault");
                self.save_blocked = None;
            }
            Some(blocked) => return Err(SyncError::SaveBlocked(blocked)),
        }
        let Backup { vault: backup, .. } = backup;
        let current = self.unlocked.as_mut().ok_or(SyncError::Locked)?;
        // Again after the merge of the file on disk (finding 77).
        check_key_direction(current, &backup)?;
        // The two vaults' local state tags derive from their keys: they differ exactly when
        // the backup is under another key. The caller confined the backup to a regular file
        // directly in this vault's own local backups folder, which is what lets core take it
        // as `OtherKey` (security review 2026-12-02).
        let other_key = current.local_state_tag() != backup.local_state_tag();
        let source = if other_key {
            RestoreSource::OtherKey
        } else {
            RestoreSource::SameKey
        };
        let now = wall_ms();
        let report = current
            .restore_content_from(&backup, source, now)
            .map_err(restore_error)?;
        // Zeroizes the backup's key and items.
        drop(backup);
        let clock_ahead = report.stamp.saturating_sub(now) > CLOCK_AHEAD_LIMIT;
        if clock_ahead {
            tracing::warn!(
                ahead_ms = report.stamp.saturating_sub(now),
                "restore stamped past this Mac's clock: an item carried a stamp from a clock that ran ahead"
            );
        }
        self.dirty = true;
        let saved = match self.save_with_lock_held() {
            Ok(()) => true,
            Err(e) => {
                tracing::warn!(error = %e, "restored content could not be saved yet");
                self.emit_error(e);
                false
            }
        };
        // Restored references may name blobs that cleanup quarantined (M-02); the save's
        // cleanup pass does this too when it ran.
        self.restore_quarantined_blobs();
        tracing::info!(
            ?report,
            saved,
            other_key,
            clock_ahead,
            "restored backup content as a change made now"
        );
        Ok(RestoreOutcome::Restamped {
            report,
            saved,
            other_key,
            clock_ahead,
        })
    }

    /// The verbatim path after the backup's exact bytes replaced the primary (bound to the
    /// file examined under the package lock): they become the session's vault, with the
    /// backup's own password and key.
    fn finish_verbatim(
        &mut self,
        backup: Backup,
        durable: Result<(), SyncError>,
        password: &SecretString,
    ) -> RestoreOutcome {
        self.locked = backup.locked;
        self.locked_fallback = None;
        // An explicit restore replaces whatever is on disk (a newer-format file was refused),
        // so earlier blocks and pending rewrites no longer apply.
        self.save_blocked = None;
        // The restored vault was opened with the password.
        self.needs_password_unlock = false;
        self.rewrite_on_unlock = false;
        // M-11: the restored file, opened with `password`, bounds the copies' KDF cost.
        let opened = backup.vault.header().kdf.clone();
        self.install(backup.vault);
        if let Err(e) = durable {
            // The restore took effect but is not known durable: the next save rewrites it.
            self.dirty = true;
            self.emit_error(e);
        }
        // Restoring from locked is an unlock: absorb conflicted copies queued meanwhile.
        self.after_unlock(Some(super::reconcile::Typed {
            password,
            opened: &opened,
            adopt: super::reconcile::Adopt::Never,
        }));
        // The restored references may name blobs that cleanup quarantined (M-02).
        self.restore_quarantined_blobs();
        tracing::info!(path = %self.path.display(), "replaced the vault file with a backup");
        RestoreOutcome::Replaced
    }

    /// A restore that began locked was refused after it unlocked the session: lock again,
    /// writing nothing (review N1). Only state that exists solely in memory (an absorbed
    /// conflicted copy whose save failed) is kept, as `lock` keeps it.
    fn relock_after_refusal(&mut self) {
        if self.dirty && !self.dirty_from_corrupt {
            if let super::LockOutcome::Unpreserved(e) = self.lock() {
                tracing::error!(error = %e, "could not keep unsaved state after a refused restore");
            }
        } else {
            self.drop_session();
        }
    }
}

/// Finding 77: content may move from a backup under another vault key into the current vault
/// only when that backup's key is not later than the current one (the user's own backup from
/// before a key replacement). A backup whose authenticated `key_epoch` is above the open
/// vault's comes from after a rotation the open file has not seen (an old-key file replayed
/// onto `vault.bin`): restoring it would seal newer content under the retired key. Equal
/// epochs (two rotations made concurrently) are allowed, as before. Same key: nothing to
/// check. Below format 4 the epoch reads 0.
fn check_key_direction(current: &UnlockedVault, backup: &UnlockedVault) -> Result<(), SyncError> {
    if current.local_state_tag() == backup.local_state_tag() {
        return Ok(());
    }
    let (backup_epoch, vault_epoch) = (backup.key_epoch(), current.key_epoch());
    if backup_epoch > vault_epoch {
        tracing::warn!(
            backup_epoch,
            vault_epoch,
            "restore refused: the backup is under a later vault key than the open vault file"
        );
        return Err(SyncError::RestoreFromLaterKey {
            backup_epoch,
            vault_epoch,
        });
    }
    Ok(())
}

/// Core's version refusal of `restore_content_from` (a restore never moves the header: a
/// vault below format 5 cannot take a format 5 backup's content), checked before anything
/// is kept, merged or written so that the refusal changes nothing, not even the backups
/// folder. Same error as core's. A format 4 backup into a vault at 5 is read as a merge
/// reads an older peer and goes ahead.
fn check_version(current: &UnlockedVault, backup: &UnlockedVault) -> Result<(), SyncError> {
    let five = vault_core::format::VALUE_ID_VERSION;
    let backup_version = backup.header().format_version;
    if current.header().format_version < five && backup_version >= five {
        tracing::warn!(
            backup_version,
            "restore refused: the backup is at a format version the open vault is not at"
        );
        return Err(VaultError::UnsupportedVersion(backup_version).into());
    }
    Ok(())
}

/// The stat identity of the oversized primary at `path` (finding 42), from the handle of a
/// no-follow open: `None` when it is gone or no longer over the cap (it changed since the
/// read). Never reads its bytes.
fn oversized_id(path: &std::path::Path) -> Result<Option<FileId>, SyncError> {
    let file = match crate::package::open_regular(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(super::read_error(path, e)),
    };
    let meta = file.metadata().map_err(|e| SyncError::io(path, e))?;
    Ok((meta.len() > super::MAX_VAULT_FILE_SIZE).then(|| FileId::of(&meta)))
}

fn wall_ms() -> Millis {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Core's refusals of `restore_content_from` as [`SyncError`]s (no secret text). Another
/// vault cannot reach here (the vault id was checked first) and the source follows the key
/// tags, so only the stamp exhaustion is expected.
fn restore_error(e: VaultError) -> SyncError {
    match e {
        VaultError::RestoreRefused(RestoreRefusal::StampExhausted) => {
            tracing::warn!("restore refused: an item already carries the greatest stamp");
            SyncError::RestoreStampExhausted
        }
        VaultError::RestoreRefused(RestoreRefusal::OtherKey) => {
            tracing::error!("restore refused: backup under another key passed as the same key");
            SyncError::RestoreOtherKey
        }
        VaultError::RestoreRefused(RestoreRefusal::OtherVault) => {
            tracing::error!("restore refused: backup of another vault reached the core call");
            SyncError::Vault(e)
        }
        e => SyncError::Vault(e),
    }
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static BEFORE_RESTORE_LOCK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

/// Tests only: run `f` once on this thread inside the next `restore_from`, after it decided
/// between restamping and the verbatim replace and right before it takes the package lock
/// (a file landing in that window).
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn before_next_restore_lock_for_tests(f: impl FnOnce() + 'static) {
    BEFORE_RESTORE_LOCK.with(|h| *h.borrow_mut() = Some(Box::new(f)));
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static BEFORE_RESTORE_MERGE: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

/// Tests only: run `f` once on this thread inside the next restamping `restore_from`, after
/// the pre-restore copy was taken under the package lock and right before the primary is read
/// again and merged (a file a provider delivers in that window, review 2026-12-11 L-60).
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn before_next_restore_merge_for_tests(f: impl FnOnce() + 'static) {
    BEFORE_RESTORE_MERGE.with(|h| *h.borrow_mut() = Some(Box::new(f)));
}

#[cfg(any(test, feature = "test-support"))]
fn run_before_restore_merge() {
    if let Some(f) = BEFORE_RESTORE_MERGE.with(|h| h.borrow_mut().take()) {
        f();
    }
}

#[cfg(not(any(test, feature = "test-support")))]
fn run_before_restore_merge() {}

#[cfg(any(test, feature = "test-support"))]
fn run_before_restore_lock() {
    if let Some(f) = BEFORE_RESTORE_LOCK.with(|h| h.borrow_mut().take()) {
        f();
    }
}

#[cfg(not(any(test, feature = "test-support")))]
fn run_before_restore_lock() {}

#[cfg(test)]
mod tests {
    use super::*;

    const V4_EMPTY: &[u8] = include_bytes!("../../../vault-core/tests/fixtures/v4-empty.vault");

    fn pw() -> SecretString {
        SecretString::new("correct horse battery staple".to_owned())
    }

    /// The fixture (4, epoch 0, key K0), rotated `rotations` times from it (each rotation
    /// draws a new key), then upgraded to 5 when `five`.
    fn vault(rotations: u32, five: bool) -> UnlockedVault {
        let mut v = LockedVault::parse(V4_EMPTY).unwrap().unlock(&pw()).unwrap();
        for i in 0..rotations {
            v.rotate_vault_key(&pw(), 10 + u64::from(i)).unwrap();
        }
        if five {
            v.upgrade_format(&pw(), 100).unwrap();
        }
        v
    }

    /// Finding 77 across format versions (format 5 package 5): only the key and the epoch
    /// decide; the version does not. Same key: allowed. Other key: refused exactly when the
    /// backup's epoch is the greater, whichever side is at 5. Separately, a backup at 5 into
    /// a vault at 4 is refused by version (core's rule, before anything is kept).
    #[test]
    fn key_direction_and_version_across_formats() {
        // (backup rotations, backup at 5, current rotations, current at 5, same key)
        for (b_rot, b_five, c_rot, c_five) in [
            (0, false, 0, false),
            (0, false, 0, true),
            (0, true, 0, false),
            (0, true, 0, true),
            (1, false, 0, true),
            (1, true, 0, false),
            (0, false, 1, true),
            (0, true, 1, false),
            (1, false, 1, true),
            (1, true, 1, false),
        ] {
            let (backup, current) = (vault(b_rot, b_five), vault(c_rot, c_five));
            let case = (b_rot, b_five, c_rot, c_five);
            let same_key = backup.local_state_tag() == current.local_state_tag();
            // Each `vault()` rotation draws its own key: equal only without rotations.
            assert_eq!(same_key, b_rot == 0 && c_rot == 0, "{case:?}");
            let later = !same_key && backup.key_epoch() > current.key_epoch();
            match check_key_direction(&current, &backup) {
                Ok(()) => assert!(!later, "{case:?}"),
                Err(SyncError::RestoreFromLaterKey {
                    backup_epoch,
                    vault_epoch,
                }) => {
                    assert!(later, "{case:?}");
                    assert_eq!((backup_epoch, vault_epoch), (1, 0), "{case:?}");
                }
                Err(e) => panic!("{case:?}: {e:?}"),
            }
            match check_version(&current, &backup) {
                Ok(()) => assert!(!b_five || c_five, "{case:?}"),
                Err(SyncError::Vault(VaultError::UnsupportedVersion(5))) => {
                    assert!(b_five && !c_five, "{case:?}");
                }
                Err(e) => panic!("{case:?}: {e:?}"),
            }
        }
    }

    #[test]
    fn core_refusals_map_to_clear_errors() {
        let refused = |r| restore_error(VaultError::RestoreRefused(r));
        assert!(matches!(
            refused(RestoreRefusal::StampExhausted),
            SyncError::RestoreStampExhausted
        ));
        assert!(matches!(
            refused(RestoreRefusal::OtherKey),
            SyncError::RestoreOtherKey
        ));
        assert!(matches!(
            refused(RestoreRefusal::OtherVault),
            SyncError::Vault(VaultError::RestoreRefused(RestoreRefusal::OtherVault))
        ));
        assert!(matches!(
            restore_error(VaultError::WrongPassword),
            SyncError::Vault(VaultError::WrongPassword)
        ));
    }
}
