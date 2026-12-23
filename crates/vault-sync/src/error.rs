//! Error type for every fallible `SyncedVault` operation.

use std::path::PathBuf;

use vault_core::{AttachmentError, Uuid, VaultError};

use crate::cloud::CloudError;

/// Everything `vault-sync` can fail with.
#[derive(Debug, thiserror::Error)]
pub enum SyncError {
    /// A filesystem operation on `path` failed.
    #[error("I/O error on {}: {source}", path.display())]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    /// The vault bytes could not be parsed or unlocked.
    #[error(transparent)]
    Vault(#[from] VaultError),
    /// The operation needs an unlocked vault.
    #[error("vault is locked")]
    Locked,

    /// The caller's check of the vault an unlock opened refused it
    /// ([`crate::SyncedVault::unlock_with_kek_checked`]); the session stays locked.
    #[error("unlock refused: this Mac's check of the vault failed")]
    UnlockRefused,
    /// `open` found no vault package at this path, or the package has no `vault.bin`.
    #[error("no vault at {}", .0.display())]
    NoVault(PathBuf),
    /// `open` was given a regular file. Vaults are package directories (`<name>.vault/`
    /// containing `vault.bin`); the earlier single-file layout is not supported or migrated.
    #[error(
        "{} is a file, not a vault package (a `.vault` folder containing vault.bin); \
         this vault format is no longer supported, create a new vault",
        .0.display()
    )]
    NotAPackage(PathBuf),
    /// `create` refuses to overwrite an existing path.
    #[error("{} already exists", .0.display())]
    AlreadyExists(PathBuf),
    /// `restore_from` was given a backup of a different vault.
    #[error("backup belongs to vault {found}, not {expected}")]
    ForeignVault { expected: Uuid, found: Uuid },
    /// The on-disk vault no longer opens with the in-memory vault key (another device rotated
    /// the key, or the file was rolled back). Saving is refused until the user re-enters the
    /// password through `unlock`, which re-opens the on-disk vault and merges the in-memory
    /// items into it.
    #[error("on-disk vault no longer opens with the cached key; re-enter the password")]
    KeyMismatch,
    /// Saving would overwrite a primary that must not be overwritten. Cleared when a valid
    /// file of this vault in a supported format is next seen on disk.
    #[error("{0}")]
    SaveBlocked(SaveBlocked),
    /// `delete_backup` or `restore_from` was given a path that is not one of this vault's
    /// backups (an entry of `backups()`, resolved through symlinks, directly inside the local
    /// `<backups root>/<vault id>/`). The primary, the package and its old `backups/` are
    /// always refused.
    #[error("{} is not a backup of this vault", .0.display())]
    NotABackup(PathBuf),
    /// A backup had to be written (`backup_now`, the pre-restore copy, unsaved edits at
    /// `lock`) but no local backups folder is set (`SyncedVault::set_backups_dir`).
    #[error("no backups folder is set on this Mac")]
    NoBackupsDir,
    /// Another process (or another `SyncedVault` on the same package) held the package's
    /// advisory lock (`<name>.vault/.lock`, 03 §2) for longer than 10 s. Nothing was written;
    /// retry.
    #[error("another process is writing this vault")]
    SaveLockTimeout(PathBuf),
    /// The filesystem watcher could not be started.
    #[error("file watcher: {0}")]
    Watch(String),
    /// The cloud provider could not supply the file.
    #[error(transparent)]
    Cloud(#[from] CloudError),
    /// Sealing an attachment failed: larger than `MAX_ATTACHMENT_SIZE` (refused before any
    /// byte is read), the input was not exactly `size` bytes, or the input reader failed. No
    /// blob and no reference were left behind.
    #[error(transparent)]
    Attachment(#[from] AttachmentError),
    /// The item does not exist or holds no reference to this attachment (it was removed, or
    /// the id is wrong). Distinct from [`SyncError::AttachmentMissing`], where the reference
    /// exists but its blob does not.
    #[error("attachment {id} not found on this item")]
    AttachmentNotFound { item: Uuid, id: Uuid },
    /// The package's `attachments/`, or this vault's `<vault id>/` folder in the local backups
    /// folder, is a symlink or not a directory. Refused rather
    /// than followed: it could redirect blob and backup writes, listing and retention deletes.
    /// Move the entry away to recover.
    #[error("{} is a symlink or not a directory; refusing to use it", .0.display())]
    UnsafePackageDir(PathBuf),
    /// A file inside the package (`.lock`, `vault.bin`, a backup, a blob, a tmp file) is a
    /// symlink, is not a regular file, or was swapped for another file while in use. Never
    /// followed or acted on: it could redirect reads, writes or deletes outside the package.
    /// Move the entry away to recover.
    #[error("{} is a symlink, not a regular file, or was swapped while in use; refusing to use it", .0.display())]
    UnsafePackageEntry(PathBuf),
    /// The primary changed on disk between the save's pre-write read (and merge) and the
    /// rename that would have replaced it, outside the package lock (a sync client or another
    /// non-cooperating writer). Nothing was replaced; `save` already re-merged and retried a
    /// few times before returning this. The vault stays dirty; retry.
    #[error("{} changed while saving; not overwriting it", .0.display())]
    PrimaryChangedDuringSave(PathBuf),
    /// A vault file (`vault.bin`, a backup or a conflicted copy) is larger than
    /// [`crate::MAX_VAULT_FILE_SIZE`]; refused before parsing. No vault this app writes gets
    /// near that size.
    #[error("{} is too large to be a vault file", .0.display())]
    PrimaryTooLarge(PathBuf),
    /// The serialised vault is larger than `cap` ([`crate::MAX_VAULT_FILE_SIZE`]), so a read
    /// would refuse it (03 §2). Refused before any temp file is written: the file on disk and
    /// the backups are unchanged, and the in-memory vault stays dirty and intact. Not
    /// transient: retrying fails the same way until the vault shrinks (remove large notes or
    /// fields, or empty Recently Deleted).
    #[error(
        "the vault is too large to save ({} MiB, limit {} MiB)",
        .bytes.div_ceil(1024 * 1024),
        .cap / (1024 * 1024)
    )]
    VaultTooLarge { bytes: u64, cap: u64 },
    /// The attachment blob is evicted to the cloud and did not download within
    /// `DOWNLOAD_TIMEOUT` (03 §1.1 `NotDownloaded`). Retry later.
    #[error("attachment {0} is not downloaded yet")]
    AttachmentNotDownloaded(Uuid),
    /// The item references the attachment but its blob is not in the attachments directory
    /// (not synced yet, deleted, or the vault was restored from a backup; 03 §1.1 `Missing`).
    #[error("attachment {0} is missing from the attachments directory")]
    AttachmentMissing(Uuid),
    /// The blob failed authentication (corrupt, truncated, swapped or not sealed for this
    /// reference). Raised by `AttachmentReader` as the payload of an `io::Error`; every byte
    /// already read from that reader must be discarded.
    #[error("attachment {0} is corrupt or tampered")]
    AttachmentTampered(Uuid),
    /// `rotate_key` (03 §1.2) found these `(item id, attachment id)` references whose blob is
    /// not on this Mac (evicted to the cloud, or missing). Nothing was written; download or
    /// restore them (or remove the attachments) and retry.
    #[error("{} attachment(s) are not available on this Mac", .0.len())]
    AttachmentsUnavailable(Vec<(Uuid, Uuid)>),
    /// `restore_from`: an item of the current vault or the backup already carries the
    /// greatest possible stamp, so no restore stamp can beat it. Nothing was changed.
    #[error("the restore cannot be stamped past an item already at the greatest stamp")]
    RestoreStampExhausted,
    /// `restore_from`: the backup was taken as sealed under the current vault key but is
    /// not (an internal inconsistency; never expected). Nothing was changed.
    #[error("the backup is sealed under another vault key")]
    RestoreOtherKey,
    /// `restore_from` (security scan 2026-12-05, finding 77): the backup is under another
    /// vault key with a later `key_epoch` than the vault file now open, which is from before a
    /// key replacement (a replayed old file). Restoring would seal the backup's newer content
    /// under the retired key, so nothing was changed (no pre-restore copy either).
    #[error(
        "the backup is from a later vault key (replacement {backup_epoch}) than the vault file now open (replacement {vault_epoch}); not restoring it into the older file"
    )]
    RestoreFromLaterKey { backup_epoch: u64, vault_epoch: u64 },
    /// `unlock(password)` (security review 2026-11-28 I-15): the password does not open the
    /// vault file now on disk, but it does open the copy this handle last verified, so the
    /// file changed since (its header was edited, or the password was changed on another
    /// device; the two are not told apart). Nothing was opened or adopted; the vault stays
    /// locked. Only a handle that has verified a copy earlier can report this; a fresh one
    /// returns `Vault(WrongPassword)`.
    #[error("{} has changed since it was last opened here and does not open with this password", .0.display())]
    FileChangedSinceVerified(PathBuf),
    /// [`crate::open_user_file`] / [`crate::read_user_file_capped`] (security scan 2026-12-05
    /// findings 18, 26, 73, 74): the chosen path is a symlink, a folder, a FIFO, a device, a
    /// socket or another entry that is not a regular file. Refused at once, nothing read.
    #[error("{} is not a regular file", .0.display())]
    NotARegularFile(PathBuf),
    /// [`crate::read_user_file_capped`]: the file is `len` bytes by its handle's `fstat`, more
    /// than `cap`. Refused before anything is read.
    #[error("{} is too large ({len} bytes, limit {cap})", .path.display())]
    FileTooLarge { path: PathBuf, len: u64, cap: u64 },
    /// vault-core refused a merge across format versions (`VaultError::StaleKeyEpoch`, 03 §5)
    /// and upgrading the vault at the older version in memory did not clear it. `upgraded:
    /// false`: the upgrade could not run (no password at this call, or the password given
    /// does not open that vault: it was changed on one Mac while the key was replaced on the
    /// other); `true`: it ran and the merge was refused again, which vault-core's rules
    /// exclude. Nothing was merged; after a key mismatch the session stays in it.
    #[error(
        "the vault file and this session could not be merged across format versions{}",
        if *.upgraded { " even after the upgrade" } else { "; unlock with the password of the vault at the older format version" }
    )]
    StaleKeyEpoch { upgraded: bool },
    /// A password entered while a key mismatch stands did not open the vault file, but it
    /// opened this session's vault, which was at an older format version than the file:
    /// that vault was upgraded with it in memory (03 §5 "Key epoch"), so that the next
    /// `unlock` with the password that opens the file merges the two at one version. The
    /// key mismatch still stands and nothing was written.
    #[error(
        "this Mac's copy of the vault was brought up to the current format; enter the password that opens the vault file to merge the two"
    )]
    SessionUpgraded,
}

impl SyncError {
    pub(crate) fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }
}

/// Why [`SyncError::SaveBlocked`] refuses to write the primary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SaveBlocked {
    /// The primary was written by a newer format version; writing would downgrade it.
    #[error("the vault file was written by a newer version (format {0}); update this app")]
    NewerVersion(u16),
    /// The primary is labelled with a previous format version this build no longer reads
    /// ([`is_older_format`]). It is not damage (an older build may still read it): never
    /// overwritten, kept aside or replaced by a restore. The label is unauthenticated.
    #[error(
        "the vault file says it uses format version {0}, which is no longer supported; not overwriting it"
    )]
    OlderVersion(u16),
    /// The primary now holds a different vault (another `vault_id`), or the vault's package
    /// folder was moved or replaced since it was opened (another directory or a symlink at its
    /// path, or nothing; security scan 2026-12-05 finding 23). Nothing is written until a
    /// valid file of this vault is seen again / the original folder is back at the path.
    #[error("the vault file or its folder was replaced or moved; not overwriting it")]
    ForeignVault,
    /// The vault was opened with Touch ID (a key slot, no password) and its header has never
    /// been stamped (`slots_modified_at` absent, a v1.0-era file). Saving would stamp and so
    /// bind whatever slots it carries, which nothing has verified against the password
    /// (security review 2026-11-26, L-02). Cleared by one unlock with the password.
    #[error("unlock once with the master password before saving this vault")]
    PasswordUnlockRequired,
}

/// Whether a vault file's format version label `v` (two unauthenticated header bytes) names
/// a previous format this build no longer reads: `1 <= v < MIN_FORMAT_VERSION`. Version 0
/// never existed and is damage (01 §1); above [`vault_core::FORMAT_VERSION`] is newer.
pub fn is_older_format(v: u16) -> bool {
    (1..vault_core::format::MIN_FORMAT_VERSION).contains(&v)
}

impl SaveBlocked {
    /// The block a primary labelled `v` puts on saving when the label alone forbids writing
    /// over it: [`SaveBlocked::NewerVersion`] above [`vault_core::FORMAT_VERSION`],
    /// [`SaveBlocked::OlderVersion`] for [`is_older_format`]; `None` for 0 (damage) and for a
    /// version this build reads.
    pub fn for_version(v: u16) -> Option<Self> {
        if v > vault_core::FORMAT_VERSION {
            Some(Self::NewerVersion(v))
        } else if is_older_format(v) {
            Some(Self::OlderVersion(v))
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vault_core::{FORMAT_VERSION, format::MIN_FORMAT_VERSION};

    /// Package 6: the classification of every label, written against the constants so it
    /// holds before and after `MIN_FORMAT_VERSION = 5` (then 1..=4 are older).
    #[test]
    fn every_version_label_is_classified() {
        for v in 0..=u16::MAX {
            let expected = if v > FORMAT_VERSION {
                Some(SaveBlocked::NewerVersion(v))
            } else if v != 0 && v < MIN_FORMAT_VERSION {
                Some(SaveBlocked::OlderVersion(v))
            } else {
                None
            };
            assert_eq!(SaveBlocked::for_version(v), expected, "label {v}");
            assert_eq!(
                is_older_format(v),
                expected == Some(SaveBlocked::OlderVersion(v))
            );
        }
        assert_eq!(SaveBlocked::for_version(0), None, "0 is damage");
        assert_eq!(SaveBlocked::for_version(FORMAT_VERSION), None);
        assert_eq!(
            SaveBlocked::for_version(FORMAT_VERSION + 1),
            Some(SaveBlocked::NewerVersion(FORMAT_VERSION + 1))
        );
    }

    /// After the switch the four old labels are older; ignored until then.
    #[test]
    #[ignore = "reachable after MIN_FORMAT_VERSION = 5 (package 7)"]
    fn labels_one_to_four_are_older_after_the_switch() {
        for v in 1..=4 {
            assert_eq!(
                SaveBlocked::for_version(v),
                Some(SaveBlocked::OlderVersion(v))
            );
        }
    }

    #[test]
    fn older_block_text_says_what_the_file_claims() {
        let text = SyncError::SaveBlocked(SaveBlocked::OlderVersion(4)).to_string();
        assert_eq!(
            text,
            "the vault file says it uses format version 4, which is no longer supported; not overwriting it"
        );
    }
}
