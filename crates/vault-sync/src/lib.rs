#![forbid(unsafe_code)]
//! `vault-sync`: atomic writes, file watching, backup rotation and conflict handling
//! (`specs/03-sync.md`).
//!
//! A vault is a package directory `<name>.vault/` holding `vault.bin` (the vault file) and
//! `attachments/` (§1; a `backups/` left by builds before 2026-12-01 is ignored). [`SyncedVault`] opens, unlocks, edits and atomically
//! saves `vault.bin` (§1, §2, §7, §8), takes snapshots with retention (§4) into a local
//! folder outside the package (`SyncedVault::set_backups_dir`), and reconciles
//! external changes and conflicted packages (§3, §6). Attachment blobs (§1.1, v1.1) live in
//! the package's `attachments/`:
//! [`SyncedVault::add_attachment`] writes them atomically, [`AttachmentReader`] streams them
//! decrypted, and every save that writes the file (and every unlock) moves unreferenced
//! blobs into quarantine after 24 h and deletes them from there after 30 days.
//!
//! # Threading
//!
//! [`SyncedVault::start_watching`] starts `notify`'s watcher and debounce threads. Those
//! threads only classify paths and queue signals; they never touch the vault, read file
//! contents or hold key material. The app calls [`SyncedVault::poll`] from its own tick (the
//! thread that also calls `save` and `lock`), which drains the queue and runs the §3 and §6
//! steps there: stat, echo check, parse, merge, save, move conflicted packages, emit
//! [`SyncEvent`]s. So `SyncedVault` is `Send` but needs no internal locking.

mod atomic;
mod attachments;
mod backup;
mod cloud;
mod discard;
mod error;
mod event;
mod lock;
mod package;
mod synced;
mod watch;

pub use attachments::{
    AttachmentReader, AttachmentState, ORPHAN_GRACE, QUARANTINE_DIR_NAME, QUARANTINE_GRACE,
    STALE_TMP_GRACE,
};
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub use attachments::{conflict_blob_probes_for_tests, quarantine_listings_for_tests};
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub use backup::set_retention_budget_for_tests;
pub use backup::{
    BackupInfo, BackupKind, RETENTION_MULTIPLIER_DEFAULT, RETENTION_MULTIPLIER_MAX,
    RETENTION_MULTIPLIER_MIN, retain,
};
pub use cloud::{CloudError, CloudHooks, NoopHooks, SyncLocation, classify_location};
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub use discard::{after_next_conflict_vault_discard_for_tests, leftover_renames_for_tests};
pub use error::{SaveBlocked, SyncError, is_older_format};
pub use event::{Freshness, MergeEvent, SyncEvent};
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub use lock::shorten_lock_timeout_for_tests;
pub use package::{DiskFormat, VAULT_FILE_NAME, open_user_file, read_user_file_capped};
pub use synced::{
    BeforeWrite, CLOCK_AHEAD_LIMIT, DOWNLOAD_TIMEOUT, KeyAcceptance, LastWritten, LockOutcome,
    LockedSummary, MAX_VAULT_FILE_SIZE, ResealControl, ResealProgress, RestoreMode, RestoreOutcome,
    RotateOutcome, SyncedVault, read_capped, read_package_entry_capped,
};
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub use synced::{
    before_next_primary_write_for_tests, before_next_restore_lock_for_tests,
    before_next_restore_merge_for_tests, conflict_reads_for_tests, fail_next_dir_syncs_for_tests,
    lock_bookkeeping_for_tests, set_own_blob_budget_for_tests,
};
pub use watch::DEBOUNCE;
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub use watch::scan_listings_for_tests;
