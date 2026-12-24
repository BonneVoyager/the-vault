//! Events delivered through [`crate::SyncedVault::subscribe`] (03 §8).

use std::path::PathBuf;

use vault_core::{LockedVault, MergeReport};

use crate::error::SaveBlocked;

/// Something the app may want to react to, delivered through `subscribe`. Watcher-driven
/// events are emitted from `SyncedVault::poll` (and from `unlock` for work deferred while
/// locked), always on the caller's thread.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncEvent {
    /// An external version of `vault.bin` was merged into the unlocked vault (03 §3 step 6),
    /// or adopted after a re-verified key mismatch.
    Merged(MergeEvent),
    ChangedWhileLocked,
    /// The conflict candidate (03 §6) at `path` was merged and the result durably saved. A
    /// provider's conflicted copy (Dropbox "conflicted copy", iCloud numbered) is then deleted
    /// (owner decision 2026-12-01; for a package, entries the app does not recognise may
    /// remain in the directory, which is no longer a candidate without its `vault.bin`). Any
    /// other copy with our vault id (one the user made) is kept untouched, and reported again
    /// only when its bytes change. `report` is everything this copy changed in
    /// the unlocked vault since it was last reported (by a `WaitingForBlobs`), with the same
    /// meaning as [`SyncEvent::Merged`]'s: this merge folded with earlier attempts whose save
    /// or delete failed. `report.changed()`
    /// is false when the copy held nothing ours lacked (identical, or already contained), and
    /// the app shows no toast then (owner decision 2026-11-30). The event is emitted either way.
    ConflictAbsorbed {
        path: PathBuf,
        report: MergeReport,
    },
    CorruptOnDisk,
    ForeignVault,
    CloudUnavailable,
    BackupTaken(PathBuf),
    Error(String),
    /// A snapshot triggered by a save failed (the save itself succeeded; the next save
    /// retries the snapshot). `message` is `backup failed: <error>`, as [`SyncEvent::Error`]
    /// carried it before. `unsafe_dir` is true when the error was
    /// [`crate::SyncError::UnsafePackageDir`]: this vault's `<vault id>` folder in the local
    /// backups folder is a symlink or not a directory.
    BackupFailed {
        unsafe_dir: bool,
        message: String,
    },
    /// The on-disk vault no longer opens with the cached vault key and does not look like a key
    /// rotation (03 §8 "password changed elsewhere"): our password slots were replaced or
    /// removed, or the KDF parameters changed. Also reported when the slots are unchanged but
    /// the items do not open (tampering or a foreign rewrite; the password unlock tells which).
    /// In-memory state is kept and the disk is not touched; `save` refuses with
    /// `SyncError::KeyMismatch`. Prompt for the password and call `unlock`, which re-opens the
    /// on-disk vault and merges the in-memory items into it ([`SyncEvent::Merged`] follows).
    KeyMismatch,
    /// The on-disk vault no longer opens with the cached vault key, and its header looks like
    /// another device rotated the vault key (03 §8): every password slot we hold is still
    /// there under the same id with the same KDF parameters, but rewrapped (new nonce or
    /// wrapped key). Handled exactly like [`SyncEvent::KeyMismatch`]: in-memory state is kept,
    /// `save` refuses with `SyncError::KeyMismatch`, and the user must re-enter the password
    /// through `unlock`, which adopts the rotated vault and merges the in-memory items into it
    /// ([`SyncEvent::Merged`] follows). A rollback of the file to a pre-rotation version looks
    /// the same, by design (no rollback protection in the format).
    KeyRotatedOnDisk,
    /// A save was refused (03 §3): the primary was written by a newer format version or now
    /// holds a different vault. The file is untouched and the in-memory state is kept.
    /// Emitted when the watcher (or the pre-write read of a `save`) first sees such a file,
    /// and on every refused `save` after that.
    SaveBlocked(SaveBlocked),
    /// `delete_backup` removed this backup file.
    BackupDeleted(PathBuf),
    /// Orphan cleanup (03 §1.1) moved this many attachment blobs that no item references any
    /// more and that were older than the 24 h grace period into quarantine
    /// (`attachments/orphaned/`, deleted there after 30 days; security review 2026-11-26,
    /// M-02). Stale tmp files and quarantine expiry are not counted.
    AttachmentsPruned(usize),
    /// `vault.bin` disappeared while the vault was unlocked (deleted, or not yet re-created
    /// by a provider). The in-memory vault is kept and marked dirty: the next `save`
    /// recreates the file (without replacing one that reappeared meanwhile), and `lock`
    /// writes an Unsaved backup if that has not happened. Emitted once until the primary is
    /// seen or written again.
    PrimaryMissing,
    /// A whole-package conflicted copy (03 §6) at this path was merged and saved, but deleting
    /// it is deferred: blobs that its items reference (and the merged vault
    /// still references) are missing both from our `attachments/` and from the copy's, so the
    /// provider is presumably still delivering them. The package stays where it is; when the
    /// blobs arrive they are copied and the package is deleted
    /// ([`SyncEvent::ConflictAbsorbed`] follows). Emitted once per package while it waits,
    /// not on every re-check; it comes again after the package was absorbed or disappeared,
    /// and once more for a package still waiting after `lock` + unlock or after watching is
    /// stopped and restarted. The path is as received from the filesystem (not sanitised).
    /// `report` is everything this copy changed in the unlocked vault since it was last
    /// reported, as for [`SyncEvent::ConflictAbsorbed`]. Also emitted again, with a changed
    /// report, when a re-check of a waiting package merged something new (its `vault.bin` was
    /// replaced); a re-report after `lock` + unlock or a watching restart that merged nothing
    /// new carries an unchanged report.
    WaitingForBlobs {
        path: PathBuf,
        report: MergeReport,
    },
    /// A conflict candidate at this path (03 §6: a whole-package sibling, whose `vault.bin` is
    /// meant, or a per-file copy such as `vault 2.bin`) is not a vault file this build can open: it
    /// is a symlink, FIFO or other special file (03 §2 D-1; never followed, opened or moved), it
    /// does not parse (random bytes, truncated) or carries a format version other than ours (newer,
    /// or 0). It is not ours to judge, so it is left where it is (never deleted or moved) and not
    /// merged. Emitted once per candidate version while it stays unreadable, not on every re-check:
    /// it comes again when the file read (the copy, or a package's `vault.bin`) changes contents
    /// (the same bytes re-delivered under a new mtime stay silent), after the candidate was
    /// absorbed, disappeared or became readable, and once more for a candidate still unreadable
    /// after `lock` + unlock or after watching is stopped and restarted. It can fire while locked:
    /// the file is parsed before the locked check (03 §6 step 1 before step 2); a candidate first
    /// reported while locked is reported once more by the next unlock. A copy whose download fails
    /// is [`SyncEvent::CloudUnavailable`] instead, one that parses but holds another vault is
    /// [`SyncEvent::ForeignVault`], and one that cannot be read at all (I/O error, over
    /// [`crate::MAX_VAULT_FILE_SIZE`]) is [`SyncEvent::Error`]. The path is as received from the
    /// filesystem (not sanitised).
    UnreadableConflict(PathBuf),
    /// Attachment blobs in this package's `attachments/` may have changed state: a file named
    /// like one of our blobs (`<32 lowercase hex>.bin` directly in `attachments/`, not in
    /// `orphaned/`, not a tmp file) was created, renamed into or out of place, modified
    /// (a provider materialising a placeholder) or removed, or a quarantined blob was moved
    /// back (03 §1.1). Re-query [`crate::SyncedVault::attachment_state`] for what is shown
    /// (custom icons, attachment rows). Nothing was merged or saved; no file is named.
    /// Coalesced: at most one per `poll`, however many blobs changed, and it also comes when
    /// the watcher may have lost events. Only while unlocked (an unlock re-reads everything
    /// anyway); changes seen while locked are dropped. Blobs this process wrote itself
    /// (`add_attachment`, conflict blob copies, key rotation) are not told apart: they cause
    /// the event too.
    AttachmentsChanged,
    /// Another device changed the master password, or the password's KDF settings, and this
    /// unlocked session took over that device's header in a merge (03 §5 "Header merge": an
    /// external change of `vault.bin` or a conflicted copy). The vault key is unchanged, so
    /// the session keeps working and saving; the app is expected to lock, so that the next
    /// unlock asks for the new password (owner decision 2026-12-04).
    ///
    /// Emitted once per adopted header whose KDF parameters (salt, costs) or set of `password`
    /// slot ids differ from the ones the session held before the merge (a
    /// re-calibration, same password with new costs and salt, cannot be told apart and does
    /// count): right after the
    /// [`SyncEvent::Merged`] that carried it, or for a conflicted copy as soon as it is merged,
    /// ahead of its [`SyncEvent::ConflictAbsorbed`] / [`SyncEvent::WaitingForBlobs`] (which a
    /// failed save may defer). Not emitted for this device's own change, for a header that changed
    /// only other slots (Touch ID enrolled or removed elsewhere, slots of unknown kind), when
    /// our header wins the merge, for an unlock (the user just entered the password that
    /// opened the file), or for a key replacement elsewhere ([`SyncEvent::KeyRotatedOnDisk`] /
    /// [`SyncEvent::KeyMismatch`] report that; their re-unlock with the password adopts the
    /// new header without this event). A session unlocked with Touch ID is told too.
    PasswordChangedElsewhere,
    /// Merging a conflicted copy replaced the session's vault key (03 §6, review W-b of
    /// format 5 package 5): the copy was opened with a password entered for that purpose (its
    /// key is not ours), and its header won the merge (a higher key epoch, or the later change
    /// at equal epochs), so the session now holds the copy's key and slot set and is saved
    /// under them. Since 2026-12-22 (owner decision on review W-b) only an explicit step
    /// emits it: [`crate::SyncedVault::accept_key_from_copies`], or the password re-entered
    /// after a key mismatch; a plain unlock offers such a copy instead
    /// ([`SyncEvent::KeyOfferedByConflictCopy`]). Touch ID enrolled under the old key no
    /// longer opens the vault; the app re-checks its enrolment. Emitted once per merge that
    /// changed the key, before that copy's `ConflictAbsorbed` and before the same merge's
    /// [`SyncEvent::PasswordChangedElsewhere`] (review 2026-12-22 W2).
    KeyChangedByConflictCopy,
    /// A conflicted copy that the session's vault key does not open was opened with the
    /// password of a password unlock. It was NOT merged and is left in place untouched,
    /// whatever its merge would do (owner decision 2026-12-22 on review W-b; security review
    /// 2026-12-23 M-13: a plain unlock takes neither the key nor the content of such a copy).
    /// [`crate::SyncedVault::key_offers_replacing_key`] lists it when its merge would hand the
    /// session its vault key (its header wins: a higher key epoch, or the later change at
    /// equal epochs); otherwise it holds changes made under another, losing key.
    /// [`crate::SyncedVault::key_offers`] lists it until it is accepted with
    /// [`crate::SyncedVault::accept_key_from_copies`], goes away or changes, or the session
    /// locks (the next password unlock offers it again). Emitted once per copy content.
    KeyOfferedByConflictCopy(PathBuf),
}

/// Plaintext freshness facts of a vault file, readable without unlocking: the newest item
/// record stamp, the header's slot stamp and the record count (security review 2026-11-26
/// I-02). The app compares them with what this Mac has seen to recognise a rolled-back file.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Freshness {
    /// Largest `modified_at` over every item record (tombstones included); `None` when the
    /// file holds no records.
    pub max_item_modified_at: Option<u64>,
    /// The header's `slots_modified_at`; `None` for a never-stamped header.
    pub slots_modified_at: Option<u64>,
    /// Item records in the file, tombstones included.
    pub item_count: usize,
}

impl Freshness {
    /// The freshness of a parsed (still locked) vault file.
    pub fn of(locked: &LockedVault) -> Self {
        let (max, count) = locked
            .item_summaries()
            .fold((None, 0), |(max, n), (_, at)| (max.max(Some(at)), n + 1));
        Self {
            max_item_modified_at: max,
            slots_modified_at: locked.header().slots_modified_at,
            item_count: count,
        }
    }
}

/// Payload of [`SyncEvent::Merged`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MergeEvent {
    /// What the merge changed in the in-memory vault.
    pub report: MergeReport,
    /// The external file that was merged in, as read from disk.
    pub peer: Freshness,
}

impl From<MergeReport> for MergeEvent {
    /// A report with an empty peer (for tests that feed events by hand).
    fn from(report: MergeReport) -> Self {
        Self {
            report,
            peer: Freshness::default(),
        }
    }
}
