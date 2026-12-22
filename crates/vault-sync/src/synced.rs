//! [`SyncedVault`]: a vault bound to a package directory (03 §1, §8): open, unlock, edit,
//! atomic save, snapshots and restore. Watching and reconciling external changes live in [`reconcile`].

mod attachments;
mod reconcile;
mod restore;
mod rotate;

#[cfg(any(test, feature = "test-support"))]
pub use attachments::set_own_blob_budget_for_tests;

#[cfg(any(test, feature = "test-support"))]
pub use reconcile::conflict_reads_for_tests;
pub use restore::{CLOCK_AHEAD_LIMIT, RestoreMode, RestoreOutcome};
#[cfg(any(test, feature = "test-support"))]
pub use restore::{before_next_restore_lock_for_tests, before_next_restore_merge_for_tests};
pub use rotate::{ResealControl, ResealProgress, RotateOutcome};

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crossbeam_channel::{Receiver, Sender};
use vault_core::{
    KdfParams, LockedVault, MergeReport, SecretString, SecretVec, SlotKind, UnlockedVault, Uuid,
    VaultError, merge,
};

use crate::atomic::{FileId, Mode, write_atomic_stat};
use crate::attachments::prune_stale_vault_tmp;
use crate::backup::{self, BackupInfo, BackupKind};
use crate::cloud::CloudHooks;
use crate::error::{SaveBlocked, SyncError};
use crate::event::{Freshness, SyncEvent};
use crate::lock::PackageLock;
use crate::package;
use crate::watch::Watcher;

/// How long `open` waits for the cloud provider to materialise the file (03 §7).
pub const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(30);

/// Largest vault file (`vault.bin`, a backup or a conflicted copy) that is read (03 §2):
/// 64 MiB. Larger files are refused with [`SyncError::PrimaryTooLarge`] before parsing, so a
/// planted or corrupt file cannot make us allocate without bound.
pub const MAX_VAULT_FILE_SIZE: u64 = 64 * 1024 * 1024;

/// A [`SyncedVault::set_before_write`] hook. Returns whether it changed the vault.
pub type BeforeWrite = Box<dyn FnMut(&mut UnlockedVault) -> bool + Send>;

/// What [`SyncedVault::lock`] did with the in-memory vault before dropping it (03 §8).
#[derive(Debug)]
pub enum LockOutcome {
    /// Nothing needed preserving: the vault was already locked, or clean with its state on
    /// disk.
    Clean,
    /// Unsaved state is in this [`BackupKind::Unsaved`] file (written now, or an existing one
    /// that already held all of it). It opens with the password of the locked session. If
    /// only the directory fsync after writing it failed, this is still returned (the bytes
    /// are on disk) but the file is snapshotted, not confirmed durable; a
    /// [`SyncEvent::Error`] says so.
    Snapshotted(PathBuf),
    /// Unsaved state could NOT be preserved (the Unsaved backup failed with this error) and
    /// is gone: the vault is locked regardless. [`SyncEvent::Error`] was emitted too. The app
    /// must not tell the user their changes were kept.
    Unpreserved(SyncError),
}

/// What [`SyncedVault::accept_key_from_copies`] did (owner decision 2026-12-22 on review
/// W-b).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyAcceptance {
    /// Offered copies tried with the password (at most one poll's worth per call).
    pub tried: usize,
    /// Of those, the copies merged into the session (saving and deleting them are reported
    /// by the usual events: `ConflictAbsorbed`, `Error`, ...).
    pub merged: usize,
    /// The session's vault key changed ([`SyncEvent::KeyChangedByConflictCopy`] was emitted).
    pub key_changed: bool,
    /// Copies still offered afterwards ([`SyncedVault::key_offers`]).
    pub still_offered: usize,
}

/// Fingerprint of the bytes most recently written to (or read from) the primary file, used to
/// recognise our own writes echoing back through the watcher (03 §2 step 6, §3 steps 1-2).
///
/// `hash` (blake3 of the exact bytes) is the authoritative comparison key. `(mtime, ctime,
/// inode, size)` is only a fast pre-check (03 §2 step 6): mtime and size alone miss a
/// same-size write within one timestamp tick on coarse filesystems (V-05), while every atomic
/// replace gets a new inode and the local kernel sets ctime on it. The stat fields are `None`
/// when the file could not be stat'ed after writing; the echo check then goes straight to the
/// hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LastWritten {
    pub mtime: Option<SystemTime>,
    pub ctime: Option<SystemTime>,
    pub inode: Option<u64>,
    pub size: u64,
    pub hash: [u8; 32],
}

impl LastWritten {
    /// The step-1 pre-check: `meta` describes the very file this fingerprint was taken from.
    /// Never true when the fingerprint has no stat.
    pub(crate) fn stat_matches(&self, meta: &fs::Metadata) -> bool {
        let (mtime, ctime, inode) = stat_of(meta);
        self.mtime.is_some()
            && self.size == meta.len()
            && self.mtime == mtime
            && self.ctime == ctime
            && self.inode == inode
    }
}

/// `(mtime, ctime, inode)` of `meta`.
fn stat_of(meta: &fs::Metadata) -> (Option<SystemTime>, Option<SystemTime>, Option<u64>) {
    use std::os::unix::fs::MetadataExt;
    let ctime = u64::try_from(meta.ctime()).ok().and_then(|secs| {
        let nanos = u32::try_from(meta.ctime_nsec()).ok()?;
        SystemTime::UNIX_EPOCH.checked_add(Duration::new(secs, nanos))
    });
    (meta.modified().ok(), ctime, Some(meta.ino()))
}

/// Plaintext header facts the unlock screen needs before any credential is entered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockedSummary {
    pub vault_id: Uuid,
    /// `(slot id, kind)` in header order; an `Enclave` slot means Touch ID unlock is possible.
    pub slots: Vec<(Uuid, SlotKind)>,
}

/// A vault bound to a package directory on disk.
pub struct SyncedVault {
    /// The `<name>.vault/` package directory.
    path: PathBuf,
    /// `<path>/vault.bin`, the primary file.
    file: PathBuf,
    device_id: Uuid,
    hooks: Arc<dyn CloudHooks>,
    /// The on-disk version as of the last read or write. Unlock always starts from this.
    locked: LockedVault,
    /// `Some` while unlocked. Dropping it zeroizes the key material (vault-core's `Keys`).
    unlocked: Option<UnlockedVault>,
    /// `locked` was opened with the vault key at some point in this session (or written by
    /// it). `false` from `open` until the first unlock; later unverified versions are
    /// tracked by `locked_fallback` and `key_mismatch` (L-38).
    locked_verified: bool,
    dirty: bool,
    last_written: Option<LastWritten>,
    /// Behind a mutex so `subscribe` can take `&self` as in 03 §8.
    subscribers: Mutex<Vec<Sender<SyncEvent>>>,
    /// 03 §4 settings. Not persisted here; the app owns persistence.
    backup_enabled: bool,
    retention_multiplier: f32,
    /// Local folder holding the backups of every vault this Mac opens, one `<vault id>/`
    /// subfolder each (owner decision 2026-12-01). `None` (the default): no backups.
    backups_root: Option<PathBuf>,
    /// `Some` between `start_watching` and `stop_watching`.
    watcher: Option<Watcher>,
    /// Conflicted copies seen while locked (03 §6 step 2), absorbed after the next unlock:
    /// deduplicated by path key and capped like the watcher's candidate queue (security scan
    /// 2026-12-05 findings 19, 21); a copy dropped at the cap is found again by a rescan.
    pending_conflicts: PendingCopies,
    /// A candidate could not be remembered as reported unreadable because
    /// `unreadable_conflicts` was full: rescan once there is room again (finding 7).
    unreadable_overflow: bool,
    /// The last pass putting hidden leftovers back stopped at its bound with more to do
    /// (finding 66): the next `poll` runs another.
    leftovers_more: bool,
    /// The primary was found corrupt while locked: mark dirty at unlock so it is rewritten.
    rewrite_on_unlock: bool,
    /// `dirty` is (also) owed to a corrupt primary seen while unlocked; `lock` turns it into
    /// `rewrite_on_unlock`. Cleared by a successful write.
    dirty_from_corrupt: bool,
    /// The on-disk vault no longer opens with our vault key; `save` refuses until `unlock`.
    key_mismatch: bool,
    /// The primary is a newer format or another vault; `save` refuses until a valid file of
    /// this vault is seen again.
    save_blocked: Option<SaveBlocked>,
    /// Opened through a key slot (Touch ID) over a never-stamped header: saves are refused
    /// with [`SaveBlocked::PasswordUnlockRequired`] until an unlock with the password (L-02).
    /// Kept apart from `save_blocked`, which a valid primary clears.
    needs_password_unlock: bool,
    /// The last `locked` that was verified (opened, or written by us), kept while `locked`
    /// holds a version not yet verified (changed while locked, or after a key mismatch). If
    /// that version turns out tampered, unlock falls back to this one.
    locked_fallback: Option<LockedVault>,
    /// Last `ForeignVault` / `Error` reported per sibling, with the bytes' hash, so a file
    /// that keeps firing watcher events is reported once until it changes or disappears.
    /// Keyed by [`package::path_key`]. Capped at `MAX_PENDING_CANDIDATES` (L-67).
    sibling_reports: HashMap<PathBuf, (PathBuf, [u8; 32], reconcile::SiblingReport)>,
    /// L-67: which per-sibling maps dropped an entry at their cap (rescan once there is room)
    /// and whether this poll already emitted a sibling's `ForeignVault`.
    sibling_bounds: reconcile::SiblingBounds,
    /// Conflicted packages whose move is deferred until their blobs arrive and for which
    /// [`SyncEvent::WaitingForBlobs`] was emitted: [`package::path_key`] -> the package as
    /// received and the blob it waits on (re-checked when that blob of ours changes).
    /// An entry goes when the package is absorbed or disappears; the whole map is cleared by
    /// `start_watching`, `stop_watching` and `lock` (whose entries are re-checked at the next
    /// unlock), so a package still waiting after any of those is reported once more.
    /// Capped at `MAX_PENDING_CANDIDATES` (L-67).
    waiting_for_blobs: HashMap<PathBuf, reconcile::WaitingCopy>,
    /// Conflicted packages whose merge was done but whose blobs could not be copied (review
    /// N2): [`package::path_key`] -> the package as received. `lock` hands them to the next
    /// unlock like `waiting_for_blobs`; an entry goes when the package is absorbed or
    /// disappears. Capped at `MAX_PENDING_CANDIDATES` (past it, the next event retries).
    copy_failed: HashMap<PathBuf, PathBuf>,
    /// Conflict copies the password failed to open (review N3): [`package::path_key`] ->
    /// (blake3 of the bytes tried, the primary's password slots then). The same bytes are not
    /// given the password again while the primary's password slots are unchanged. Kept
    /// across `lock` (that is its point); an entry goes when the copy disappears or is
    /// absorbed. Capped at [`reconcile::MAX_UNREPORTED_MERGES`].
    password_failed: HashMap<PathBuf, ([u8; 32], reconcile::PasswordSlots)>,
    /// What merging a conflicted copy changed in ours that no event has reported yet (the save
    /// or the delete failed, or the copy changed after its merge, so it stays and is retried):
    /// [`package::path_key`] -> accumulated report, only ever holding changed reports. Folded
    /// into the next `WaitingForBlobs` / `ConflictAbsorbed` for that copy; an entry goes when
    /// that event is emitted or the copy disappears. In memory only, kept across `lock`, and
    /// capped at [`reconcile::MAX_UNREPORTED_MERGES`] (only copies that open with our key and
    /// change ours get an entry).
    unreported_merges: HashMap<PathBuf, MergeReport>,
    /// Conflict candidates reported as [`SyncEvent::UnreadableConflict`]:
    /// [`package::path_key`] -> (path as received, blake3 of the vault file's bytes read).
    /// A re-check that reads other bytes reports again and updates the entry; the same bytes
    /// under a new mtime or inode stay silent. An entry
    /// goes when the candidate is absorbed, disappears or parses again; the whole map is
    /// cleared by `start_watching`, `stop_watching` and `lock` (whose entries are re-checked
    /// at the next unlock), so a candidate still unreadable after any of those is reported
    /// once more.
    unreadable_conflicts: HashMap<PathBuf, (PathBuf, [u8; 32])>,
    /// Merged candidates that are not a provider's conflict pattern (03 §6 "Generic": a copy
    /// the user made), left in place: [`package::path_key`] -> (path, blake3 of the vault file
    /// merged). The same bytes are neither merged nor reported again; other bytes are. An
    /// entry goes when the copy disappears ([`reconcile`]'s `forget_sibling`). In memory only:
    /// after a restart a kept copy is merged once more (an unchanged report). Capped at
    /// `MAX_PENDING_CANDIDATES` (L-67).
    kept_copies: HashMap<PathBuf, (PathBuf, [u8; 32])>,
    /// Key offers (owner decision 2026-12-22 on review W-b): conflicted copies the password
    /// of this session's unlock opened whose merge would replace the session's vault key, so
    /// they were left unmerged: [`package::path_key`] -> (path, blake3 of the bytes opened).
    /// Live in this session only: cleared by `lock` (the paths go back to the pending list,
    /// so the next password unlock offers them again). An entry goes when the copy is
    /// accepted, judged again as anything else, or disappears. Capped at
    /// `MAX_PENDING_CANDIDATES` (the event memory is `sibling_reports`).
    key_offers: HashMap<PathBuf, (PathBuf, [u8; 32])>,
    /// Conflicted copies merged into the session in memory (wrapping count; what
    /// `accept_key_from_copies` reports as merged).
    conflict_merges: u64,
    /// The primary was found missing while unlocked ([`SyncEvent::PrimaryMissing`] emitted,
    /// vault marked dirty). Cleared when the primary is read or written again, and on lock.
    primary_missing: bool,
    /// `(dev, ino)` of the package directory as `create` / `open` found it (finding 23). Every
    /// write into the package first checks the path still names this directory.
    package_id: (u64, u64),
    /// The package path no longer names the directory opened (renamed away and replaced by
    /// another directory or a symlink, or gone): writes are refused as
    /// [`SaveBlocked::ForeignVault`]. Cleared by the next check that finds `package_id` at the
    /// path again. Atomic only so `&self` writers can set it; never shared across threads.
    package_replaced: AtomicBool,
    /// `(dev, ino, size, mtime)` of the primary as the last pre-write read opened it (`None`
    /// when missing or not read yet). A dirty save replaces the primary only if it is still
    /// exactly this file right before the rename (finding [2] of the 2026-03-10 review).
    primary_seen: Option<FileId>,
    /// Added to the clock by orphan cleanup. Always zero unless the `test-support` feature is
    /// on (file ages count from ctime, which tests cannot set back).
    prune_clock_offset: Duration,
    /// Referenced blob ids (with sealed lengths), wall-clock time and test clock offset of the
    /// last orphan-cleanup pass. A save runs the pass only when its references or the offset differ
    /// or [`attachments::ORPHAN_GRACE`] has passed since (L-06). Reset on every unlock.
    ///
    /// [`attachments::ORPHAN_GRACE`]: crate::attachments::ORPHAN_GRACE
    orphan_pass: Option<(HashMap<Uuid, u64>, SystemTime, Duration)>,
    /// Backup header and authentication results for this session (L-04/L-06).
    backup_checks: Mutex<backup::Checks>,
    /// Attachment blob authentication results for this session (L-31).
    blob_checks: Mutex<crate::attachments::BlobChecks>,
    /// Per-poll budget of own-blob authentications (finding 3 follow-up).
    blob_budget: Mutex<attachments::BlobBudget>,
    /// App policy run on the in-memory vault right before it is serialised for a write.
    before_write: Option<BeforeWrite>,
    /// The first damaged copy kept since the last unlock: never pruned by later ones.
    first_damaged: Option<PathBuf>,
    /// First snapshot at unlock (owner decision 2026-12-05): the blake3 of the vault file this
    /// unlock verified, while the check for an authentic snapshot is pending
    /// (it waits for automatic backups to be on and a backups root to be set). Cleared by the
    /// check, by `lock` and by every other install.
    first_snapshot_due: Option<[u8; 32]>,
    /// Set while a restamping restore holds the package lock (review 2026-12-11 L-60): every
    /// read of the primary that differs from the bytes kept as the pre-restore copy is kept
    /// as another pre-restore snapshot before it is merged. Left armed after a restore whose
    /// save failed (`saved: false`) until the next successful save, `lock`, another restore,
    /// or the first snapshot that fails after it (then `BackupFailed`, merged without a copy).
    pre_restore: Option<restore::PreRestore>,
}

impl fmt::Debug for SyncedVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SyncedVault")
            .field("path", &self.path)
            .field("vault_id", &self.locked.vault_id())
            .field("unlocked", &self.unlocked.is_some())
            .field("dirty", &self.dirty)
            .finish_non_exhaustive()
    }
}

impl SyncedVault {
    /// Create a new vault package at `path` (a directory, conventionally `<name>.vault`, mode
    /// 0700) and write its `vault.bin` (0600) immediately. Refuses an existing path; the parent
    /// directory must exist. The returned vault is unlocked and clean. The header and the
    /// password slot record the current time as `created_at` (unix seconds, 01 §2).
    pub fn create(
        path: &Path,
        password: &SecretString,
        kdf: KdfParams,
        device_id: Uuid,
        hooks: Arc<dyn CloudHooks>,
    ) -> Result<Self, SyncError> {
        match fs::symlink_metadata(path) {
            Ok(_) => return Err(SyncError::AlreadyExists(path.to_owned())),
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(SyncError::io(path, e)),
        }
        kdf.validate()?;
        let created_at = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let vault = UnlockedVault::create_with_created_at(password, kdf, device_id, created_at);
        let bytes = vault.serialize();
        let locked = LockedVault::parse(&bytes)?;
        package::create_new_dir(path)?;
        let package_id = package::dir_identity(path).ok_or_else(|| {
            SyncError::io(path, std::io::Error::other("package directory vanished"))
        })?;
        let mut this = Self {
            path: path.to_owned(),
            file: package::vault_file(path),
            device_id,
            hooks,
            locked,
            unlocked: Some(vault),
            locked_verified: true,
            dirty: false,
            last_written: None,
            subscribers: Mutex::default(),
            backup_enabled: true,
            retention_multiplier: backup::RETENTION_MULTIPLIER_DEFAULT,
            backups_root: None,
            watcher: None,
            pending_conflicts: PendingCopies::default(),
            unreadable_overflow: false,
            leftovers_more: false,
            rewrite_on_unlock: false,
            dirty_from_corrupt: false,
            key_mismatch: false,
            save_blocked: None,
            needs_password_unlock: false,
            locked_fallback: None,
            sibling_reports: HashMap::new(),
            sibling_bounds: Default::default(),
            waiting_for_blobs: HashMap::new(),
            copy_failed: HashMap::new(),
            password_failed: HashMap::new(),
            unreported_merges: HashMap::new(),
            unreadable_conflicts: HashMap::new(),
            kept_copies: HashMap::new(),
            key_offers: HashMap::new(),
            conflict_merges: 0,
            primary_missing: false,
            package_id,
            package_replaced: AtomicBool::new(false),
            primary_seen: None,
            prune_clock_offset: Duration::ZERO,
            orphan_pass: None,
            backup_checks: Mutex::default(),
            blob_checks: Mutex::default(),
            blob_budget: Mutex::default(),
            before_write: None,
            first_damaged: None,
            first_snapshot_due: None,
            pre_restore: None,
        };
        let written = match this.write(&bytes, Mode::NoReplace) {
            Ok(durable) => durable.map_err(|e| (e, true)),
            Err(e) => Err((e, false)),
        };
        if let Err((e, ours_on_disk)) = written {
            // Our own file (written, but its directory entry not known durable) and our own
            // directory; never anything else that appeared inside it meanwhile.
            if ours_on_disk && let Err(rm) = fs::remove_file(&this.file) {
                tracing::warn!(path = %this.file.display(), error = %rm, "could not remove vault file after failed create");
            }
            if let Err(rm) = fs::remove_dir(&this.path) {
                tracing::warn!(path = %this.path.display(), error = %rm, "could not remove package after failed create");
            }
            return Err(e);
        }
        this.hooks.pin(&this.file);
        // Not a first snapshot here (owner decision 2026-12-05, first snapshot at unlock):
        // the first save takes one by the hourly rule, so a snapshot of the empty vault would
        // only hold the first real content back from a backup for an hour. A vault never
        // edited gets one at its next unlock.
        tracing::info!(path = %this.path.display(), "created vault");
        Ok(this)
    }

    /// Read and parse the vault in the package directory `path`; the result is locked.
    /// `device_id` identifies this install and is stamped on the vault at every unlock (core
    /// cannot know it).
    ///
    /// [`SyncError::NoVault`] if `path` or its `vault.bin` does not exist;
    /// [`SyncError::NotAPackage`] if `path` is a regular file (the pre-package single-file
    /// layout, which is not migrated). [`SyncError::UnsafePackageEntry`] naming
    /// `<package>/vault.bin` or `<package>/.lock` when that entry is a directory, symlink or
    /// other non-regular file (L-33): [`SyncedVault::repair_package_at`] moves it aside.
    ///
    /// A symlink to a package is resolved: the package's real location becomes [`path`], so
    /// the watcher observes the directory the package actually lives in.
    ///
    /// [`path`]: SyncedVault::path
    pub fn open(
        path: &Path,
        device_id: Uuid,
        hooks: Arc<dyn CloudHooks>,
    ) -> Result<Self, SyncError> {
        let resolved;
        let path = match fs::symlink_metadata(path) {
            Ok(m) if m.file_type().is_symlink() => {
                resolved = fs::canonicalize(path).map_err(|e| match e.kind() {
                    ErrorKind::NotFound => SyncError::NoVault(path.to_owned()),
                    _ => SyncError::io(path, e),
                })?;
                resolved.as_path()
            }
            _ => path,
        };
        match fs::metadata(path) {
            Ok(m) if m.is_dir() => {}
            Ok(_) => return Err(SyncError::NotAPackage(path.to_owned())),
            Err(e) if e.kind() == ErrorKind::NotFound => {
                return Err(SyncError::NoVault(path.to_owned()));
            }
            Err(e) => return Err(SyncError::io(path, e)),
        }
        // Finding 23: every later write checks the path still names this directory.
        let package_id =
            package::dir_identity(path).ok_or_else(|| SyncError::NoVault(path.to_owned()))?;
        let file = package::vault_file(path);
        // L-33: a directory is never a vault file; Repair moves it aside.
        if fs::symlink_metadata(&file).is_ok_and(|m| m.is_dir()) {
            return Err(SyncError::UnsafePackageEntry(file));
        }
        hooks.ensure_downloaded(&file, DOWNLOAD_TIMEOUT)?;
        // Shared lock around the read and the stat (03 §2): never between a writer's read and
        // its rename. Cheap belt-and-braces, as rename is atomic anyway.
        let read_lock = PackageLock::shared(path)?;
        let (bytes, meta) = match read_with_stat(&file) {
            Ok(r) => r,
            Err(e) if e.kind() == ErrorKind::NotFound => {
                return Err(SyncError::NoVault(file));
            }
            Err(e) => return Err(read_error(&file, e)),
        };
        drop(read_lock);
        let last_written = Some(fingerprint(Some(&meta), &bytes));
        let locked = LockedVault::parse(&bytes)?;
        hooks.pin(&file);
        tracing::info!(path = %path.display(), size = bytes.len(), "opened vault");
        Ok(Self {
            path: path.to_owned(),
            file,
            device_id,
            hooks,
            locked,
            unlocked: None,
            locked_verified: false,
            dirty: false,
            last_written,
            subscribers: Mutex::default(),
            backup_enabled: true,
            retention_multiplier: backup::RETENTION_MULTIPLIER_DEFAULT,
            backups_root: None,
            watcher: None,
            pending_conflicts: PendingCopies::default(),
            unreadable_overflow: false,
            leftovers_more: false,
            rewrite_on_unlock: false,
            dirty_from_corrupt: false,
            key_mismatch: false,
            save_blocked: None,
            needs_password_unlock: false,
            locked_fallback: None,
            sibling_reports: HashMap::new(),
            sibling_bounds: Default::default(),
            waiting_for_blobs: HashMap::new(),
            copy_failed: HashMap::new(),
            password_failed: HashMap::new(),
            unreported_merges: HashMap::new(),
            unreadable_conflicts: HashMap::new(),
            kept_copies: HashMap::new(),
            key_offers: HashMap::new(),
            conflict_merges: 0,
            primary_missing: false,
            package_id,
            package_replaced: AtomicBool::new(false),
            primary_seen: None,
            prune_clock_offset: Duration::ZERO,
            orphan_pass: None,
            backup_checks: Mutex::default(),
            blob_checks: Mutex::default(),
            blob_budget: Mutex::default(),
            before_write: None,
            first_damaged: None,
            first_snapshot_due: None,
            pre_restore: None,
        })
    }

    /// Unlock with the master password.
    ///
    /// The primary is re-read first if it differs from the copy we hold (the on-disk copy is
    /// authoritative, 03 §3 step 5), whether or not a watcher is running. If that new version
    /// fails its integrity check, the previously verified version is opened instead,
    /// [`SyncEvent::CorruptOnDisk`] is emitted and the vault is marked dirty so the next save
    /// rewrites the file. Conflicted copies queued while locked are absorbed before this
    /// returns (03 §6 step 2).
    ///
    /// If already unlocked, the password is verified against the on-disk vault and the
    /// in-memory vault (with unsaved edits) is kept, except after [`SyncEvent::KeyMismatch`] or
    /// [`SyncEvent::KeyRotatedOnDisk`]: then the on-disk vault opened with this password
    /// becomes the in-memory vault, with the previous in-memory items merged into it
    /// ([`SyncEvent::Merged`]), and saving is allowed again. Across format versions the older
    /// of the two is upgraded with this password first (03 §5 "Key epoch"); when that merge
    /// cannot be done this returns the error ([`SyncError::StaleKeyEpoch`]) and the session
    /// stays as it was, key mismatch included. A password that does not open the file but
    /// opens this session's vault at an older format version upgrades that vault instead
    /// and returns [`SyncError::SessionUpgraded`] (mismatch kept): the file's password
    /// entered next merges the two. If the on-disk vault instead fails
    /// its integrity check (e.g. tampering that changed the slots, so the cached key no longer
    /// opened it), the in-memory vault wins: [`SyncEvent::CorruptOnDisk`], dirty, rewritten on the
    /// next save.
    ///
    /// The same holds when the password fails on the file but opens the last copy this
    /// session verified, and the file's header says nobody changed the password or key (same
    /// password slot ids and KDF parameters as the verified copy, and no higher key epoch:
    /// security review 2026-12-04 L-47; a lower format version alone does not count, as
    /// another Mac's verbatim restore of an older backup is one): unlocked, ours wins as
    /// above; locked, the verified copy is opened and the file is rewritten as after a
    /// tampered file. Otherwise a locked session gets [`SyncError::FileChangedSinceVerified`].
    ///
    /// Limitation: a rollback of the file to a version from before a key rotation opens with
    /// the same password and is adopted like a rotation. That is undetectable by design (no
    /// rollback protection in the format); the event lets the app tell the user.
    pub fn unlock(&mut self, password: &SecretString) -> Result<(), SyncError> {
        self.open_with(Some(password), |locked| locked.unlock(password), |_| true)
    }

    /// Unlock through the key slot `slot` with a caller-held KEK (Touch ID path). Same
    /// behaviour as [`SyncedVault::unlock`], except that it cannot resolve a
    /// [`SyncEvent::KeyMismatch`]: that needs the password, and this returns
    /// [`SyncError::KeyMismatch`].
    pub fn unlock_with_kek(&mut self, slot: Uuid, kek: &SecretVec<u8>) -> Result<(), SyncError> {
        self.unlock_with_kek_checked(slot, kek, |_| true)
    }

    /// [`unlock_with_kek`](SyncedVault::unlock_with_kek), with the caller's `check` of the
    /// vault it opened (04 §2 "Authenticated policy entry": the app verifies its policy MAC
    /// and the password slot ids against this header). `check` gets exactly the vault the
    /// unlock opened (the file on disk, or the last verified copy when the file is tampered)
    /// before anything is merged (queued conflicted copies), written (merge write-back, the
    /// rewrite of a tampered file), cleaned up or announced, and before the session counts
    /// as unlocked. `false`: the opened vault is dropped (zeroised), the session stays as
    /// locked as after a failed unlock (nothing written, the verified copy and pending
    /// candidates kept) and [`SyncError::UnlockRefused`] is returned. While already
    /// unlocked it checks the on-disk vault the credential opened, as `unlock_with_kek`
    /// verifies it.
    ///
    /// `check` runs on the calling thread while this call holds `&mut self`: it must be quick
    /// and must not block (no prompts, no I/O waits).
    pub fn unlock_with_kek_checked(
        &mut self,
        slot: Uuid,
        kek: &SecretVec<u8>,
        check: impl FnOnce(&UnlockedVault) -> bool,
    ) -> Result<(), SyncError> {
        self.open_with(None, |locked| locked.unlock_with_kek(slot, kek), check)
    }

    /// The explicit step that takes a vault key from conflicted copies (owner decision
    /// 2026-12-22 on review W-b, 03 §6): a plain unlock never changes the session's key
    /// because of a copy and offers such a copy instead ([`SyncEvent::KeyOfferedByConflictCopy`],
    /// [`SyncedVault::key_offers`]). Only while unlocked ([`SyncError::Locked`]); during a key
    /// mismatch the password re-entry ([`SyncedVault::unlock`]) is the step and this returns
    /// [`SyncError::KeyMismatch`].
    ///
    /// `password` is verified as the re-entry while unlocked verifies it (against the vault
    /// file; one KDF run): a wrong password changes nothing and returns that error. Then the
    /// offered copies, at most one poll's worth, are opened with it (only a copy whose KDF
    /// costs no more than that file's, security review M-11) and merged with key adoption
    /// allowed: the session's unsaved edits are merged in, never dropped, and a copy whose
    /// header wins hands the session its key and slots
    /// ([`SyncEvent::KeyChangedByConflictCopy`]); then saved and the copy absorbed as usual.
    pub fn accept_key_from_copies(
        &mut self,
        password: &SecretString,
    ) -> Result<KeyAcceptance, SyncError> {
        let Some(before) = self.unlocked.as_ref().map(|v| v.local_state_tag()) else {
            return Err(SyncError::Locked);
        };
        if self.key_mismatch {
            return Err(SyncError::KeyMismatch);
        }
        // The re-entry's verification against the file this handle holds; it also lifts a
        // pending password requirement as that re-entry does.
        self.unlock(password)?;
        let opened = self.locked.header().kdf.clone();
        let merges = self.conflict_merges;
        let tried = self.accept_offers(password, &opened);
        let key_changed = self
            .unlocked
            .as_ref()
            .is_some_and(|v| v.local_state_tag() != before);
        Ok(KeyAcceptance {
            tried,
            merged: usize::try_from(self.conflict_merges.wrapping_sub(merges))
                .unwrap_or(usize::MAX),
            key_changed,
            still_offered: self.key_offers().len(),
        })
    }

    fn open_with(
        &mut self,
        password: Option<&SecretString>,
        open: impl Fn(&LockedVault) -> Result<UnlockedVault, VaultError>,
        check: impl FnOnce(&UnlockedVault) -> bool,
    ) -> Result<(), SyncError> {
        let password_path = password.is_some();
        if self.unlocked.is_some() {
            if !self.key_mismatch {
                let verified = open(&self.locked)?;
                if !check(&verified) {
                    return Err(SyncError::UnlockRefused);
                }
                if let Some(password) = password
                    && self.needs_password_unlock
                {
                    // Finding 25 residual (owner decision 2026-12-12): the key-slot session
                    // holds the never-stamped header unfiltered; the password-opened copy
                    // holds only what the password verified. Take that one, so the save it
                    // unblocks never stamps an unverified slot.
                    self.adopt_password_filtered(verified, password)?;
                }
                if password_path {
                    self.needs_password_unlock = false;
                }
                return Ok(());
            }
            let Some(password) = password else {
                return Err(SyncError::KeyMismatch);
            };
            match open(&self.locked) {
                Ok(theirs) => {
                    // M-11: the file the password just opened bounds the copies' KDF cost.
                    let opened = theirs.header().kdf.clone();
                    self.adopt_reverified(theirs, password)?;
                    // As a password unlock does with the copies queued at lock.
                    self.retry_unmergeable(reconcile::Typed {
                        password,
                        opened: &opened,
                        adopt: reconcile::Adopt::Any,
                    });
                }
                Err(VaultError::Tampered(kind)) => {
                    tracing::warn!(
                        ?kind,
                        "on-disk vault is tampered, not re-keyed; keeping ours"
                    );
                    self.keep_ours_over_tampered();
                }
                // L-47 rule 2: the password opens the copy this session verified and the
                // file's slots say nobody changed the password or key.
                Err(VaultError::WrongPassword)
                    if self.locked_fallback.as_ref().is_some_and(|prev| {
                        reconcile::slots_tampered(prev.header(), self.locked.header())
                            && open(prev).is_ok()
                    }) =>
                {
                    tracing::warn!(
                        "the password opens the verified copy but not the file, whose password slots were altered; keeping ours"
                    );
                    self.keep_ours_over_tampered();
                }
                // Review C1: the password is this session's, not the file's, and only an
                // upgrade of this session can make the two mergeable (03 §5 "Key epoch").
                Err(VaultError::WrongPassword) if self.upgrade_session_for_merge(password) => {
                    return Err(SyncError::SessionUpgraded);
                }
                Err(e) => return Err(e.into()),
            }
            return Ok(());
        }
        let disk_read = self.refresh_locked_from_disk();
        // M-02 skip rule (security review 2026-11-26): `locked_fallback` is set exactly when
        // the copy to open replaced, unverified, the last version this process verified
        // (read or written while unlocked, or opened). Such a file may be a stale authentic
        // copy planted while locked: open it, but run no destructive cleanup on first contact.
        let changed_since_verified = self.locked_fallback.is_some();
        // Decide which copy opens without changing the session, so a refused `check` leaves
        // it exactly as a failed unlock does. `verified`: the file is tampered and the last
        // verified copy (`locked_fallback`) opened instead.
        let (vault, verified) = match open(&self.locked) {
            Ok(v) => (v, false),
            Err(VaultError::Tampered(kind)) => {
                let Some(prev) = self.locked_fallback.as_ref() else {
                    return Err(VaultError::Tampered(kind).into());
                };
                let Ok(v) = open(prev) else {
                    return Err(VaultError::Tampered(kind).into());
                };
                tracing::warn!(
                    ?kind,
                    "on-disk vault is tampered; opened the last verified version"
                );
                (v, true)
            }
            // I-15: the password may be right for the copy this handle last verified while the
            // file on disk changed since (a header edit, or a password change elsewhere). Say
            // so, without opening, adopting or marking anything: the session stays locked as
            // after a wrong password. Password path only (a KEK failure has its own handling).
            // L-47 rule 2: unless the file's slots say nobody changed the password or key;
            // then it is tampering and the verified copy is opened, as for `Tampered`.
            Err(VaultError::WrongPassword)
                if let Some(prev) = self.locked_fallback.as_ref().filter(|_| password_path) =>
            {
                match open(prev) {
                    Ok(v) if reconcile::slots_tampered(prev.header(), self.locked.header()) => {
                        tracing::warn!(
                            "the password opens the last verified copy but not the file, whose password slots were altered; opened the verified copy"
                        );
                        (v, true)
                    }
                    Ok(_) => {
                        tracing::warn!(path = %self.file.display(), "the password opens the last verified copy, not the changed file");
                        return Err(SyncError::FileChangedSinceVerified(self.file.clone()));
                    }
                    Err(_) => return Err(VaultError::WrongPassword.into()),
                }
            }
            Err(e) => return Err(e.into()),
        };
        // The caller's check of exactly what opened, before anything is merged, written,
        // cleaned up or announced (04 §2 "Authenticated policy entry"). Dropping `vault`
        // zeroises it.
        if !check(&vault) {
            tracing::warn!("unlock refused by the caller's check of the opened vault");
            return Err(SyncError::UnlockRefused);
        }
        if verified && let Some(prev) = self.locked_fallback.take() {
            self.locked = prev;
            self.rewrite_on_unlock = true;
            self.emit(SyncEvent::CorruptOnDisk);
        }
        self.locked_fallback = None;
        // L-02: a never-stamped header opened without the password must not be stamped (and
        // so bound) by an autosave; the password path verifies it (and its save stamps it).
        let unstamped = vault.header().slots_modified_at.is_none();
        self.needs_password_unlock = !password_path && unstamped;
        // M-11: the KDF of exactly the file the password opened bounds the copies tried.
        let opened = vault.header().kdf.clone();
        self.install(vault);
        if self.needs_password_unlock {
            tracing::warn!(
                "unstamped vault opened with a key slot; saving needs one password unlock"
            );
            self.emit(SyncEvent::SaveBlocked(SaveBlocked::PasswordUnlockRequired));
        }
        // Stale tmp cleanup runs only while unlocked (03 §1.1 "never while locked").
        self.prune_stale_tmp(SystemTime::now() + self.prune_clock_offset);
        self.after_unlock(password.map(|password| reconcile::Typed {
            password,
            opened: &opened,
            adopt: reconcile::Adopt::Never,
        }));
        // Unlocked over a primary that is gone: what we just opened is the only copy.
        if !disk_read
            && self.package_intact()
            && matches!(fs::symlink_metadata(&self.file), Err(e) if e.kind() == ErrorKind::NotFound)
        {
            self.note_primary_missing();
        }
        // Referenced blobs in quarantine come back whatever happens below (M-02).
        self.restore_quarantined_blobs();
        // Orphan cleanup once per unlock, only when memory provably matches what is on disk:
        // the primary was read, nothing is pending a write, saving is allowed, and the file
        // is the one this process last verified (M-02; a changed file waits for a save).
        if disk_read
            && !changed_since_verified
            && !self.dirty
            && !self.key_mismatch
            && self.save_blocked.is_none()
            && !self.needs_password_unlock
        {
            self.orphan_cleanup(true);
        } else if changed_since_verified {
            tracing::info!("vault file changed while locked; skipping orphan cleanup this unlock");
        }
        // First snapshot at unlock: only for the file this unlock read and verified (not the
        // verified copy opened over a tampered file), with nothing pending a write.
        if disk_read
            && !verified
            && !self.dirty
            && !self.key_mismatch
            && self.save_blocked.is_none()
            && !self.needs_password_unlock
            && !self.primary_missing
        {
            self.first_snapshot_due = self.last_written.map(|lw| lw.hash);
            self.maybe_first_snapshot();
        }
        Ok(())
    }

    /// While unlocked after a key mismatch, the file turned out tampered rather than re-keyed:
    /// the in-memory vault wins (03 §3 step 3, §9): `locked` goes back to the last verified
    /// copy, [`SyncEvent::CorruptOnDisk`], dirty, rewritten on the next save.
    fn keep_ours_over_tampered(&mut self) {
        self.key_mismatch = false;
        if let Some(prev) = self.locked_fallback.take() {
            self.locked = prev;
        }
        self.mark_corrupt();
    }

    /// Review C1 (format 5 package 5): while a key mismatch stands, `password` did not open
    /// the vault file. If this session's vault is at an older format version than the file
    /// and `password` opens it, upgrade it in memory: the file's password then merges the
    /// two at one version, where the key epoch or the later stamp decides (03 §5 "Key
    /// epoch"). Without this, a key rotated here together with a password change could never
    /// meet a stale copy upgraded elsewhere: the file's password does not upgrade this vault
    /// and this vault's password does not open the file.
    ///
    /// The upgrade stamps the header at its stamp + 1 (`now` = 0), never the wall clock, so
    /// it does not outrank a later change made elsewhere (review W-a; same rule as
    /// [`reconcile::merge_across_versions`]). Not marked dirty (review N1): nothing is
    /// written while the key mismatch stands, which stays, and every way out of it judges
    /// the upgraded vault against the file itself (the re-entry's merge report, the watcher's
    /// `disk_behind`, the lock's copy kept for the mismatch), so a dirty flag here only made
    /// an unchanged session look unsaved. `false` (nothing changed) when the versions do not
    /// call for it or `password` does not open this vault.
    fn upgrade_session_for_merge(&mut self, password: &SecretString) -> bool {
        let file_version = self.locked.header().format_version;
        let Some(ours) = self.unlocked.as_mut() else {
            return false;
        };
        if ours.header().format_version >= file_version {
            return false;
        }
        if let Err(e) = ours.upgrade_format(password, 0) {
            tracing::debug!(error = %e, "the password opens neither the file nor this session");
            return false;
        }
        tracing::warn!(
            "upgraded this session's vault to merge it with the file; the file's password is needed next"
        );
        true
    }

    /// A session opened through a key slot over a never-stamped header (L-02) whose password
    /// was just verified: `theirs` is the file this session last read, opened with that
    /// password, so core dropped every slot of it the password does not verify (01 §2,
    /// finding 25), the slot this session came in through included. It becomes the session's
    /// vault with the session's items folded in (`merge_from` never adopts our unstamped
    /// header), so unsaved edits survive and nothing came from disk that the session lacked.
    /// Dirty only if it was, or the fold changed something.
    pub(super) fn adopt_password_filtered(
        &mut self,
        mut theirs: UnlockedVault,
        password: &SecretString,
    ) -> Result<(), SyncError> {
        let Some(ours) = self.unlocked.as_mut() else {
            return Err(SyncError::Locked);
        };
        theirs.set_device_id(self.device_id);
        // One key on both sides here, so a refusal across versions is not expected; the
        // helper upgrades the older one with the password just verified if it comes.
        let merged = reconcile::merge_across_versions(&mut theirs, ours, Some(password))?;
        let dropped = ours.slots().count().saturating_sub(theirs.slots().count());
        // Dropping the session's vault zeroises it.
        self.unlocked = Some(theirs);
        self.dirty = self.dirty || merged.report.changed() || merged.into_upgraded;
        tracing::warn!(
            dropped,
            "password verified on a key-slot session of a never-stamped vault; keeping only the slots it verifies"
        );
        Ok(())
    }

    fn install(&mut self, mut vault: UnlockedVault) {
        vault.set_device_id(self.device_id);
        self.unlocked = Some(vault);
        self.locked_verified = true;
        self.dirty = false;
        self.dirty_from_corrupt = false;
        self.key_mismatch = false;
        self.orphan_pass = None;
        self.first_damaged = None;
        self.first_snapshot_due = None;
        self.reset_truncation_note();
    }

    /// Drop the unlocked vault (zeroizing its keys and items). The app is expected to `save`
    /// first (03 §8 "Autosave"); `lock` itself never writes the primary.
    ///
    /// Unsaved edits are preserved when possible (03 §8): when the vault is dirty (a save
    /// failed or was not attempted), the primary is missing (checked here too, so this holds
    /// without a watcher), or saving is
    /// impossible (a [`SyncEvent::KeyMismatch`] stands, or [`SyncError::SaveBlocked`] applies,
    /// dirty or not: our last saved state is then no longer on disk either), the in-memory
    /// vault is first written, encrypted, to this vault's local backups folder
    /// ([`set_backups_dir`](SyncedVault::set_backups_dir)) as
    /// `<name>-<timestamp>-unsaved.vault.bin` ([`BackupKind::Unsaved`], never pruned;
    /// [`SyncEvent::BackupTaken`]), unless one of the newest Unsaved files that authenticate
    /// under the session's key already holds all of it (L-34). It opens with the password that
    /// unlocked this session. Without a backups folder nothing can be kept
    /// ([`LockOutcome::Unpreserved`] with [`SyncError::NoBackupsDir`]). A clean vault that can
    /// be saved (the usual save-then-lock) writes nothing.
    ///
    /// Always locks. The returned [`LockOutcome`] says whether anything needed preserving and
    /// whether that worked; on [`LockOutcome::Unpreserved`] the unsaved state is lost.
    #[must_use = "the app must not claim unsaved changes were kept on LockOutcome::Unpreserved"]
    pub fn lock(&mut self) -> LockOutcome {
        let preserve = self.must_preserve();
        if preserve {
            self.run_before_write();
        }
        let outcome = match &self.unlocked {
            Some(vault) if preserve => match self.preserve_unsaved(vault) {
                Ok(path) => LockOutcome::Snapshotted(path),
                Err(e) => {
                    tracing::error!(error = %e, "could not preserve unsaved vault before locking");
                    self.emit(SyncEvent::Error(format!(
                        "unsaved changes could not be preserved: {e}"
                    )));
                    LockOutcome::Unpreserved(e)
                }
            },
            _ => LockOutcome::Clean,
        };
        self.drop_session();
        outcome
    }

    /// The part of `lock` after preserving: drop the unlocked vault (zeroizing it) and the
    /// session flags, carrying pending work over to the next unlock. Writes nothing.
    fn drop_session(&mut self) {
        // The key and items go first (security scan 2026-12-05 finding 19): nothing below
        // needs them, and the bookkeeping must not keep them in memory any longer.
        self.unlocked = None;
        self.dirty = false;
        self.key_mismatch = false;
        self.primary_missing = false;
        self.first_snapshot_due = None;
        self.pre_restore = None;
        // A corrupt primary seen while unlocked was scheduled for rewrite only through `dirty`,
        // which locking discards; carry it over so the next unlock still rewrites the file.
        if std::mem::take(&mut self.dirty_from_corrupt) {
            self.rewrite_on_unlock = true;
        }
        // Packages still waiting for blobs (or whose blob copy failed), unreadable candidates
        // and copies reported as unmergeable: re-check (and report again) after the next
        // unlock, even if no watcher event arrives for them meanwhile. Every map and the
        // pending list are capped at `MAX_PENDING_CANDIDATES` (the waiting and report maps
        // since L-67, 2026-12-22), and the dedup is by key: linear.
        let recheck = std::mem::take(&mut self.waiting_for_blobs)
            .into_values()
            .map(|w| w.path)
            .chain(std::mem::take(&mut self.copy_failed).into_values())
            .chain(
                std::mem::take(&mut self.unreadable_conflicts)
                    .into_values()
                    .map(|(path, _)| path),
            )
            // Copies our key could not open or merge: a password unlock may (format 5
            // package 5). Their reports are kept, so a copy failing again stays silent.
            // Key offers end with the session (owner decision 2026-12-22, review W-b): the
            // next password unlock finds the copy again and offers it again.
            .chain(
                self.sibling_reports
                    .values()
                    .filter(|(_, _, kind)| kind.retried_with_password())
                    .map(|(path, _, _)| path.clone())
                    .collect::<Vec<_>>(),
            );
        self.key_offers.clear();
        let mut first = true;
        for path in recheck {
            if std::mem::take(&mut first) {
                // Tests: was the session gone when the lists were first used?
                note_lock_bookkeeping(self.unlocked.is_none());
            }
            self.pending_conflicts.push(path);
        }
        self.reset_truncation_note();
    }

    /// Whether the in-memory vault holds state that is not on disk: it is dirty, or our last
    /// saved state is no longer there either (a key mismatch stands, saving is blocked, or the
    /// primary is missing). `lock` and `restore_from` preserve it as an Unsaved backup then.
    /// Stats the primary first: without a watcher nothing may have noticed a deleted primary
    /// yet, and a stat is cheap.
    fn must_preserve(&mut self) -> bool {
        // Finding 23: whatever the replacement holds is not our saved state.
        if self.unlocked.is_some() && !self.package_intact() {
            return true;
        }
        if self.unlocked.is_some()
            && !self.primary_missing
            && matches!(fs::symlink_metadata(&self.file), Err(e) if e.kind() == ErrorKind::NotFound)
        {
            self.note_primary_missing();
        }
        self.dirty || self.key_mismatch || self.save_blocked.is_some() || self.primary_missing
    }

    /// Write `vault`, encrypted, as a [`BackupKind::Unsaved`] backup into the local backups
    /// folder unless an existing one already holds all of it (then that one's path:
    /// [`backup::Expect::find_covering`], L-34). A file written but not confirmed durable
    /// counts as kept (it is there) and is reported as [`SyncEvent::Error`].
    fn preserve_unsaved(&self, vault: &UnlockedVault) -> Result<PathBuf, SyncError> {
        let dir = self.backups_vault_dir().ok_or(SyncError::NoBackupsDir)?;
        let expect = self.expect(None);
        let key = vault.export_vault_key();
        let vault_id = self.locked.vault_id();
        // Byte comparison cannot work (every `serialize` uses fresh nonces): a copy covers
        // when it opens with our key, has our slots, holds every item of `vault` as it is
        // ([`holds_items`]), and merging `vault` into it changes nothing.
        let covers = |bytes: &[u8]| {
            let locked = LockedVault::parse(bytes).ok()?;
            if locked.vault_id() != vault_id {
                return None;
            }
            let mut copy = locked.unlock_with_key(&key, self.device_id).ok()?;
            let covered = copy.slots().eq(vault.slots())
                && holds_items(&copy, vault)
                // A refused merge (versions differ, StaleKeyEpoch) reads as "not covered".
                && copy.merge_from(vault).is_ok_and(|r| !r.changed());
            Some((Freshness::of(&locked), covered))
        };
        let mut budget = backup::AUTH_BUDGET;
        let covering = backup::list_backups(&dir, &expect, false)
            .ok()
            .and_then(|list| expect.find_covering(&list, &mut budget, &covers));
        self.note_backups_truncated();
        if let Some(path) = covering {
            return Ok(path);
        }
        let (path, durable) = self.snapshot_unconfirmed(
            &vault.serialize(),
            SystemTime::now(),
            BackupKind::Unsaved,
            true,
        )?;
        self.report_undurable(&path, durable);
        Ok(path)
    }

    /// Report an Unsaved copy that was written but whose directory entry is not confirmed
    /// durable.
    fn report_undurable(&self, path: &Path, durable: Result<(), SyncError>) {
        if let Err(e) = durable {
            tracing::warn!(path = %path.display(), error = %e, "unsaved backup written but not confirmed durable");
            self.emit(SyncEvent::Error(format!(
                "unsaved changes were written to {} but may not be durable: {e}",
                path.display()
            )));
        }
    }

    pub fn vault(&self) -> Option<&UnlockedVault> {
        self.unlocked.as_ref()
    }

    /// Mutate the unlocked vault and mark it dirty.
    pub fn edit<R>(&mut self, f: impl FnOnce(&mut UnlockedVault) -> R) -> Result<R, SyncError> {
        let vault = self.unlocked.as_mut().ok_or(SyncError::Locked)?;
        let r = f(vault);
        self.dirty = true;
        Ok(r)
    }

    /// Atomically write the unlocked vault to disk (03 §2). A clean vault is not rewritten.
    ///
    /// Before writing, the primary is compared with what we last wrote or read; a version that
    /// landed since (with or without a watcher) is reconciled first (03 §3), so a peer's write
    /// is merged rather than overwritten. Refuses with [`SyncError::KeyMismatch`] or
    /// [`SyncError::SaveBlocked`] while either applies, even when clean; a refused save emits
    /// [`SyncEvent::SaveBlocked`] (once: if this save's own pre-write read just found the
    /// blocking file, that report is the one).
    ///
    /// A dirty save holds the package's exclusive advisory lock (`<name>.vault/.lock`, 03 §2)
    /// from the pre-write read through the rename, the backup and the cleanup, so another
    /// process saving the same vault cannot interleave its read-modify-write with ours (V-02).
    /// [`SyncError::SaveLockTimeout`] if the lock is not free within 10 s; nothing is written then.
    ///
    /// The rename replaces the primary only if it is still the file the pre-write read saw
    /// (same dev, inode, size, mtime). If a writer outside the lock replaced it meanwhile,
    /// the save reads and merges again, up to 3 attempts in all, then fails with
    /// [`SyncError::PrimaryChangedDuringSave`] (still dirty, nothing overwritten).
    pub fn save(&mut self) -> Result<(), SyncError> {
        if self.unlocked.is_none() {
            return Err(SyncError::Locked);
        }
        // Finding 23: before anything (the lock file included) is created through the path.
        self.check_package()?;
        // Download an evicted primary BEFORE taking the lock: `ensure_downloaded` may block for
        // up to 30 s, longer than another process waits for the lock. Inside, the re-check in
        // `reconcile_primary` is then a no-op unless the file was evicted again meanwhile.
        let _lock = if self.dirty {
            self.ensure_primary_downloaded()?;
            Some(PackageLock::exclusive(&self.path)?)
        } else {
            None
        };
        self.save_with_lock_held()
    }

    /// The body of [`SyncedVault::save`] once its lock is held (or not needed): the attempts
    /// of [`SyncedVault::save_locked`]. For callers that already hold the package lock
    /// (`restore_from`); a second `PackageLock` in one process would wait for the first.
    fn save_with_lock_held(&mut self) -> Result<(), SyncError> {
        let blocked_before = self.save_blocked;
        // A writer outside the lock (a sync client) can replace the primary between the
        // pre-write read and the rename; the rename then refuses and we merge again.
        let mut attempt = 1;
        loop {
            match self.save_locked(blocked_before) {
                Err(SyncError::PrimaryChangedDuringSave(p)) if attempt < SAVE_ATTEMPTS => {
                    tracing::info!(path = %p.display(), attempt, "primary changed during save; merging again");
                    attempt += 1;
                }
                r => return r,
            }
        }
    }

    /// One attempt of [`SyncedVault::save`] under its lock: pre-write read and merge, then
    /// the write, bound to the primary that read saw.
    fn save_locked(&mut self, blocked_before: Option<SaveBlocked>) -> Result<(), SyncError> {
        // A primary we cannot read (cloud timeout, I/O) may hold a peer's unmerged version:
        // fail rather than overwrite it.
        if self.dirty {
            self.primary_seen = None;
            self.reconcile_primary()?;
        }
        if self.key_mismatch {
            return Err(SyncError::KeyMismatch);
        }
        if let Some(blocked) = self.save_blocked {
            // `vet_primary` reports a block when it first sees it; do not repeat that here.
            if blocked_before == Some(blocked) {
                self.emit(SyncEvent::SaveBlocked(blocked));
            }
            return Err(SyncError::SaveBlocked(blocked));
        }
        if !self.dirty {
            return Ok(());
        }
        if self.needs_password_unlock {
            let blocked = SaveBlocked::PasswordUnlockRequired;
            self.emit(SyncEvent::SaveBlocked(blocked));
            return Err(SyncError::SaveBlocked(blocked));
        }
        // After the pre-write merge, so the hook also sees what a peer's file brought in.
        self.run_before_write();
        let vault = self.unlocked.as_ref().ok_or(SyncError::Locked)?;
        // Step 1. Re-parse first: it is cheap, keeps `locked` current for the next unlock, and
        // guarantees we never put bytes on disk that we could not read back.
        let bytes = vault.serialize();
        // Never write what a read would refuse (03 §2, finding M1): checked before the
        // re-parse and before any temp file; `dirty` stays set.
        check_vault_size(&bytes)?;
        let locked = LockedVault::parse(&bytes)?;
        // A primary that went missing is recreated without replacing: if a peer's file lands
        // meanwhile, `AlreadyExists` leaves us dirty and the next save merges it instead.
        let mode = if self.primary_missing {
            Mode::NoReplace
        } else {
            // Always set by the pre-write read when the primary exists; fail closed if not.
            Mode::ReplaceIf(
                self.primary_seen
                    .ok_or_else(|| SyncError::PrimaryChangedDuringSave(self.file.clone()))?,
            )
        };
        if self.dirty_from_corrupt && !self.primary_missing {
            self.keep_damaged_primary();
        }
        run_before_primary_write();
        let durable = self.write(&bytes, mode)?;
        // The file on disk is now ours either way.
        self.locked = locked;
        self.locked_fallback = None;
        // The rename happened but the directory fsync failed (03 §2 step 5): not known
        // durable, so stay dirty and let the next save write (and fsync) again.
        durable?;
        self.dirty = false;
        self.dirty_from_corrupt = false;
        // L-60: a restore whose save failed is saved now; what lands later is no longer a
        // file the restore would overwrite.
        self.pre_restore = None;
        self.maybe_backup(&bytes);
        self.orphan_cleanup(false);
        self.prune_stale_tmp(SystemTime::now() + self.prune_clock_offset);
        Ok(())
    }

    /// Before the in-memory vault rewrites a primary classed as corrupt or tampered: keep
    /// that file byte for byte in the local backups folder as a damaged copy
    /// ([`backup::keep_damaged`]: not listed, at most five: the first one kept since unlock
    /// and the newest others, an identical one not kept twice), in case it was another Mac's newer state with a damaged byte. Only the
    /// file this save will replace (its hash is the one the pre-write read recorded), and
    /// only if it does not open with our key. A copy that cannot be kept is reported as
    /// [`SyncEvent::Error`] and the rewrite goes ahead (availability first); with no backups
    /// folder set, nothing is kept (logged).
    fn keep_damaged_primary(&mut self) {
        let Some(dir) = self.backups_vault_dir() else {
            tracing::warn!("no backups folder: the damaged vault file is rewritten without a copy");
            return;
        };
        let read = match self.read_parsed(&self.file) {
            Ok(Some(read)) => read,
            Ok(None) => return,
            Err(e) => return self.damaged_copy_failed(&e),
        };
        let seen = self.primary_seen.and_then(|id| id.hash());
        if seen != read.id.hash() {
            // Not the file this save replaces: its rename refuses and the save reads again.
            return;
        }
        let authentic = read.parsed.as_ref().is_ok_and(|v| {
            v.vault_id() == self.locked.vault_id() && self.open_with_current_key(v).is_ok()
        });
        if authentic {
            return;
        }
        let name = package::vault_name(&self.path);
        let protect = self.first_damaged.as_deref();
        match backup::keep_damaged(&dir, &name, &read.bytes, SystemTime::now(), protect) {
            Ok(Some(path)) => {
                tracing::info!(path = %path.display(), "kept the damaged vault file");
                self.first_damaged.get_or_insert(path);
            }
            Ok(None) => tracing::debug!("the damaged vault file is already kept"),
            Err(e) => self.damaged_copy_failed(&e),
        }
    }

    fn damaged_copy_failed(&self, e: &SyncError) {
        tracing::error!(error = %e, "could not keep a copy of the damaged vault file before rewriting it");
        self.emit(SyncEvent::Error(format!(
            "the damaged vault file was rewritten without keeping a copy of it: {e}"
        )));
    }

    /// Orphan cleanup ([`SyncedVault::prune_orphan_attachments`]), skipped unless `force`, the
    /// set of referenced blobs (or the test clock offset) changed since the last pass, or that
    /// pass is older than
    /// [`ORPHAN_GRACE`](crate::attachments::ORPHAN_GRACE) (L-06: a save that changed no
    /// attachment does not walk `attachments/`).
    fn orphan_cleanup(&mut self, force: bool) {
        let Some(vault) = &self.unlocked else {
            return;
        };
        let wanted: HashMap<Uuid, u64> = attachments::wanted_blobs(&[vault])
            .into_iter()
            .map(|(id, r)| (id, attachments::sealed_len(r)))
            .collect();
        let offset = self.prune_clock_offset;
        // Wall clock, not `Instant` (which stops while the Mac sleeps): the fallback is about
        // file ages, which run on during sleep. A clock that moved back reads as due.
        let now = SystemTime::now();
        let unchanged = self.orphan_pass.as_ref().is_some_and(|(prev, at, off)| {
            *prev == wanted
                && *off == offset
                && now
                    .duration_since(*at)
                    .is_ok_and(|d| d < crate::attachments::ORPHAN_GRACE)
        });
        if force || !unchanged {
            self.prune_orphan_attachments();
            self.orphan_pass = Some((wanted, now, offset));
        }
    }

    /// Tests only: pretend the last orphan-cleanup pass ran `by` earlier.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn age_orphan_pass_for_tests(&mut self, by: Duration) {
        if let Some((_, at, _)) = &mut self.orphan_pass {
            *at -= by;
        }
    }

    /// Tests only: `(header reads, full authentications)` done by backup checks so far.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn backup_checks_for_tests(&self) -> (usize, usize) {
        let c = self
            .backup_checks
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        (c.header_reads, c.authentications)
    }

    /// Tests only: reads of snapshots for a deletion decision so far: plaintext freshness
    /// (L-30) and record lists of a loser and its holders (L-49).
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn backup_freshness_reads_for_tests(&self) -> usize {
        self.backup_checks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .freshness_reads
    }

    /// The validation every backup listing applies (L-04).
    fn expect<'a>(&'a self, authenticate: Option<backup::Authenticate<'a>>) -> backup::Expect<'a> {
        if let Some(vault) = &self.unlocked {
            self.backup_checks
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .for_key(vault.local_state_tag());
        }
        backup::Expect {
            vault_id: self.locked.vault_id(),
            checks: &self.backup_checks,
            authenticate,
            open: None,
        }
    }

    /// Delete `.vault.bin.tmp-*` files in the package older than 1 h (03 §1.1, same rule as
    /// attachment tmp files): left by a crash between tmp creation and rename. Failures are
    /// logged only.
    fn prune_stale_tmp(&self, now: SystemTime) {
        // Finding 23: never deletes anything in a folder that replaced the one opened.
        if !self.package_intact() {
            return;
        }
        match prune_stale_vault_tmp(&self.path, now) {
            Ok(0) => {}
            Ok(n) => tracing::info!(count = n, "removed stale vault tmp files"),
            Err(e) => tracing::warn!(error = %e, "stale tmp cleanup failed"),
        }
    }

    /// Steps 2-6 of 03 §2. `create` uses [`Mode::NoReplace`] so a file that appeared after its
    /// existence check is never clobbered; `save` uses [`Mode::ReplaceIf`] bound to the primary
    /// its pre-write read saw (`NoReplace` while the primary is missing).
    ///
    /// Outer `Err`: nothing was written. Inner `Err`: `bytes` ARE the primary now (recorded as
    /// such), but the directory fsync failed, so the write is not known durable; the caller
    /// must keep a retry pending.
    fn write(&mut self, bytes: &[u8], mode: Mode) -> Result<Result<(), SyncError>, SyncError> {
        check_vault_size(bytes)?;
        // Finding 23: on every attempt, right before the temp file is created.
        self.check_package()?;
        let written = write_atomic_stat(&self.file, bytes, mode)?;
        self.last_written = Some(fingerprint_after_write(
            &self.file,
            written.tmp_stat.as_ref(),
            bytes,
        ));
        self.primary_missing = false;
        tracing::debug!(path = %self.file.display(), size = bytes.len(), "saved vault");
        Ok(written.dir_sync)
    }

    /// Whether the package path still names the directory `create` / `open` found (same dev
    /// and inode, a real directory, not a symlink; finding 23). No state change, no event.
    pub(crate) fn package_intact(&self) -> bool {
        package::dir_identity(&self.path) == Some(self.package_id)
    }

    /// Whether the package is the one opened, for `poll` (finding 23): a replacement is
    /// reported once, as [`SyncEvent::SaveBlocked`] with [`SaveBlocked::ForeignVault`], when it
    /// is first noticed; the original back clears it silently.
    pub(super) fn note_package_state(&self) -> bool {
        let intact = self.package_intact();
        let was_replaced = self.package_replaced.swap(!intact, Ordering::Relaxed);
        if !intact && !was_replaced {
            tracing::warn!(path = %self.path.display(), "the vault package folder was replaced; not saving into it");
            self.emit(SyncEvent::SaveBlocked(SaveBlocked::ForeignVault));
        } else if intact && was_replaced {
            tracing::info!(path = %self.path.display(), "the vault package folder is back; saving allowed again");
        }
        intact
    }

    /// Before a write into the package (finding 23; the window between this check and the
    /// write is the accepted residual, nothing is anchored to a directory handle): refuses
    /// with [`SaveBlocked::ForeignVault`], and reports it as [`SyncEvent::SaveBlocked`] every
    /// time, when the path no longer names the directory opened. The original back lifts it.
    pub(crate) fn check_package(&self) -> Result<(), SyncError> {
        if self.package_intact() {
            if self.package_replaced.swap(false, Ordering::Relaxed) {
                tracing::info!(path = %self.path.display(), "the vault package folder is back; saving allowed again");
            }
            return Ok(());
        }
        if !self.package_replaced.swap(true, Ordering::Relaxed) {
            tracing::warn!(path = %self.path.display(), "the vault package folder was replaced; not saving into it");
        }
        self.emit(SyncEvent::SaveBlocked(SaveBlocked::ForeignVault));
        Err(SyncError::SaveBlocked(SaveBlocked::ForeignVault))
    }

    /// 03 §2 step 7 / §4 (owner decision 2026-12-01): snapshot `bytes` (just written) when
    /// automatic backups are on, a backups folder is set, and this vault's newest snapshot
    /// there is at least an hour old or none exists. Every save counts alike (edits, merge
    /// write-backs, conflict absorption). A failed snapshot leaves the newest one as it was,
    /// so the next save tries again; a success makes it the newest. The save has already
    /// succeeded, so a failure here is logged and emitted as [`SyncEvent::BackupFailed`],
    /// never returned.
    fn maybe_backup(&mut self, bytes: &[u8]) {
        if !self.backup_enabled {
            return;
        }
        let Some(dir) = self.backups_vault_dir() else {
            return;
        };
        let now = SystemTime::now();
        // Only past snapshots that authenticate under our key count (L-04, L-50).
        let newest = self.with_authentication(|expect| backup::newest_snapshot(&dir, expect, now));
        if !backup::should_snapshot(newest, now) {
            return;
        }
        if let Err(e) = self.snapshot(bytes, now, BackupKind::Snapshot, true) {
            tracing::warn!(error = %e, "backup after save failed");
            self.emit(SyncEvent::BackupFailed {
                unsafe_dir: matches!(e, SyncError::UnsafePackageDir(_)),
                message: format!("backup failed: {e}"),
            });
        }
    }

    /// Write a snapshot, announce it, then run retention (whose failures are only logged).
    /// A directory fsync failure after the write is an error here (see
    /// [`SyncedVault::snapshot_unconfirmed`]).
    ///
    /// `own`: `bytes` are this session's own vault (just written by it, serialised from memory,
    /// or a file that authenticated under its key): only then does the file count as
    /// validated without a header check (L-27; security review 2026-12-04 I-32).
    fn snapshot(
        &self,
        bytes: &[u8],
        now: SystemTime,
        kind: BackupKind,
        own: bool,
    ) -> Result<PathBuf, SyncError> {
        let (path, durable) = self.snapshot_unconfirmed(bytes, now, kind, own)?;
        durable?;
        Ok(path)
    }

    /// Run `f` with this session's backup expectations, authenticating under the session's
    /// vault key while unlocked (`None` while locked).
    fn with_authentication<R>(&self, f: impl FnOnce(&backup::Expect<'_>) -> R) -> R {
        let key = self.unlocked.as_ref().map(UnlockedVault::export_vault_key);
        let (vault_id, device) = (self.locked.vault_id(), self.device_id);
        let authenticate = |bytes: &[u8]| {
            let k = key.as_ref()?;
            let l = LockedVault::parse(bytes).ok()?;
            (l.vault_id() == vault_id && l.unlock_with_key(k, device).is_ok())
                .then(|| Freshness::of(&l))
        };
        // The retention content test (finding 79) needs the opened vault itself.
        let open = |bytes: &[u8]| {
            let k = key.as_ref()?;
            let l = LockedVault::parse(bytes).ok()?;
            if l.vault_id() != vault_id {
                return None;
            }
            l.unlock_with_key(k, device).ok()
        };
        let auth: Option<backup::Authenticate<'_>> = key.is_some().then_some(&authenticate);
        let mut expect = self.expect(auth);
        expect.open = key.is_some().then_some(&open as backup::Open<'_>);
        f(&expect)
    }

    /// [`SyncedVault::snapshot`], reporting the directory fsync separately: an inner `Err`
    /// means the snapshot file exists (and was announced) but is not confirmed durable.
    fn snapshot_unconfirmed(
        &self,
        bytes: &[u8],
        now: SystemTime,
        kind: BackupKind,
        own: bool,
    ) -> Result<(PathBuf, Result<(), SyncError>), SyncError> {
        let dir = self.backups_vault_dir().ok_or(SyncError::NoBackupsDir)?;
        let name = package::vault_name(&self.path);
        let (path, durable) = backup::write_snapshot(&dir, &name, bytes, now, kind)?;
        // L-27: our own file counts as validated (and for the hourly rule), whatever its
        // header; anything else is judged by its header like any listed file (I-32).
        if own {
            self.backup_checks
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .wrote(&path, now, kind);
        }
        self.emit(SyncEvent::BackupTaken(path.clone()));
        // Retention deletes only snapshots that authenticate under our key, on holders that
        // do (L-04, L-50): needs the key.
        let retained = self.with_authentication(|expect| {
            backup::apply_retention(&dir, expect, now, self.retention_multiplier, &path)
        });
        if let Err(e) = retained {
            tracing::warn!(error = %e, "backup retention failed");
        }
        self.note_backups_truncated();
        Ok((path, durable))
    }

    /// Snapshots and Unsaved copies of this vault in the local backups folder
    /// (`<backups root>/<vault id>/`, [`set_backups_dir`](SyncedVault::set_backups_dir)):
    /// validated entries newest first, then unvalidated ones ([`BackupInfo::validated`])
    /// newest first. Names alone never make an entry look current (L-04). Empty when no
    /// backups folder is set; [`SyncError::UnsafePackageDir`] when `<vault id>` is a symlink
    /// or not a directory. The package's old `backups/` directory is never listed.
    pub fn backups(&self) -> Result<Vec<BackupInfo>, SyncError> {
        let Some(dir) = self.backups_vault_dir() else {
            return Ok(Vec::new());
        };
        let list = backup::list_backups(&dir, &self.expect(None), false);
        self.note_backups_truncated();
        list
    }

    /// Whether the latest listing of the local backups folder stopped at the 10,000-entry cap (L-32): then
    /// the list [`backups`](SyncedVault::backups) returned is partial (entries past the cap in
    /// directory order are missing) and retention is skipped. Valid after a `backups()` call;
    /// also updated by every save that ran a retention pass, by `lock`'s Unsaved check and by
    /// `delete_backup`, which list the same folder.
    pub fn backups_truncated(&self) -> bool {
        self.backup_checks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .truncated
    }

    /// Log a truncated backups listing once per session (L-32; reset by lock and unlock).
    fn note_backups_truncated(&self) {
        let mut checks = self
            .backup_checks
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if checks.truncated && !checks.truncation_noted {
            checks.truncation_noted = true;
            checks.truncation_notices += 1;
            drop(checks);
            tracing::warn!(
                cap = crate::attachments::MAX_DIR_ENTRIES,
                "backups folder holds more entries than one listing reads; the list is partial and retention is skipped"
            );
        }
    }

    /// Forget that a truncated listing was reported, so the next one is reported again.
    fn reset_truncation_note(&self) {
        self.backup_checks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .truncation_noted = false;
    }

    /// Tests only: how many times a truncated backups listing was reported (L-32).
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn backups_truncation_notices_for_tests(&self) -> usize {
        self.backup_checks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .truncation_notices
    }

    /// The local folder holding this Mac's backups (owner decision 2026-12-01): every
    /// snapshot, Unsaved copy and pre-restore copy of this vault goes to `<root>/<vault id>/`
    /// (the id's hyphenated lowercase form; created on demand, the root recursively, folders
    /// 0700, files 0600; a symlinked `<vault id>` is refused as
    /// [`SyncError::UnsafePackageDir`]). `None` (the default): no automatic snapshots,
    /// [`backup_now`](SyncedVault::backup_now), `restore_from` and keeping unsaved edits at
    /// `lock` fail with [`SyncError::NoBackupsDir`], and [`backups`](SyncedVault::backups) is
    /// empty.
    pub fn set_backups_dir(&mut self, root: Option<PathBuf>) {
        self.backups_root = root;
        // A first snapshot pending since the unlock (the app sets the root only after it
        // judged the unlock) is decided now.
        self.maybe_first_snapshot();
    }

    /// `<backups root>/<vault id>`, if a backups folder is set.
    pub fn backups_vault_dir(&self) -> Option<PathBuf> {
        let id = self.locked.vault_id().to_string();
        self.backups_root.as_ref().map(|d| d.join(id))
    }

    /// The canonical directory holding `backup` if that is this vault's local backups folder,
    /// resolving only the parent: the entry itself is never followed.
    /// [`SyncError::NotABackup`] for anything else (and with no backups folder set). A
    /// `<vault id>/` that is itself a symlink or not a directory is
    /// [`SyncError::UnsafePackageDir`].
    fn backup_home(&self, backup: &Path) -> Result<PathBuf, SyncError> {
        let refuse = || SyncError::NotABackup(backup.to_owned());
        backup.file_name().ok_or_else(refuse)?;
        let home = self.backups_vault_dir().ok_or_else(refuse)?;
        let parent = match backup.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        let canonical_parent = fs::canonicalize(parent).map_err(|e| match e.kind() {
            ErrorKind::NotFound => refuse(),
            _ => SyncError::io(parent, e),
        })?;
        if fs::canonicalize(&home).ok().as_ref() != Some(&canonical_parent) {
            return Err(refuse());
        }
        // Never act through a linked vault-id folder.
        package::check_dir(&home)?;
        Ok(canonical_parent)
    }

    /// Move planted package entries out of the way, quarantine-only (security review
    /// 2026-11-26 L-05, 2026-11-28 L-33): see [`SyncedVault::repair_package_at`]. When it
    /// moved a non-regular `vault.bin` while unlocked, the vault is marked dirty and
    /// [`SyncEvent::PrimaryMissing`] is emitted, so the next save recreates the file from memory.
    pub fn repair_package(&mut self) -> Result<Vec<PathBuf>, SyncError> {
        // This session opened the folder as a package: no name check (`open` accepts any name
        // and resolves a symlinked path to its target). Finding 23: never in a folder that
        // replaced the one opened.
        self.check_package()?;
        let moved = repair_in(&self.path)?;
        let primary = format!("{}.quarantined-", package::VAULT_FILE_NAME);
        if moved
            .iter()
            .any(|p| package::file_name(p).starts_with(&primary))
        {
            self.primary_seen = None;
            self.note_primary_missing();
        }
        Ok(moved)
    }

    /// Repair the package at `package` without opening it (for a package `open` refuses with
    /// [`SyncError::UnsafePackageEntry`]). Each of these entries that is not what it must be is
    /// renamed within the package to `<name>.quarantined-<unix seconds>` (`-2`, `-3`, ... on
    /// collision): `.lock` and `vault.bin` when not a regular file (a directory, a symlink of
    /// any kind, a FIFO), `backups` and `attachments` when not a real directory. A symlink is
    /// renamed itself, never followed; renames never replace an existing entry; nothing is
    /// deleted; a regular `vault.bin` is never touched, whatever its content. Returns the new
    /// paths, empty if nothing needed it.
    ///
    /// `package` must look like a vault package or nothing is touched or created. A symlinked
    /// path is resolved first, as `open` does. The result must be a directory holding at least
    /// one of `vault.bin`, `backups`, `attachments` or `.lock` (any type), and the name given
    /// or the resolved directory's name must end in `.vault` (case- and
    /// normalisation-insensitive). Otherwise [`SyncError::NotAPackage`] for a regular file,
    /// else [`SyncError::NoVault`]. The in-session [`SyncedVault::repair_package`] skips the
    /// name rule.
    ///
    /// Mutual exclusion: repairs exclude each other through a `flock` on the package
    /// directory. The save lock lives in `.lock`, so a broken `.lock` is moved WITHOUT that
    /// lock: nobody can hold it through an entry that is not a regular file, and while the
    /// broken entry exists no locker can create a regular one in its place. After the no-replace
    /// rename the moved entry's type is checked again; if it is a regular file after all, it is
    /// moved back, and if a new `.lock` already took its place it is left under the quarantine
    /// name and listed in the result. Lockers re-check after `flock` that `.lock` still names
    /// the file they locked, but only while acquiring: an outside actor who swaps a regular
    /// `.lock` in within the microseconds between the check and the rename, while a saver locks
    /// it, can still leave two holders (as can deleting a held `.lock` at any time); the
    /// primary's `ReplaceIf` rename still refuses to overwrite a file changed under a save.
    /// Then the exclusive lock is taken normally (creating a fresh `.lock`) for the other
    /// entries.
    /// Afterwards a missing `vault.bin` stays missing: an unlocked session's next save
    /// recreates it ([`SyncedVault::repair_package`]); a fresh `open` reports
    /// [`SyncError::NoVault`].
    pub fn repair_package_at(package: &Path) -> Result<Vec<PathBuf>, SyncError> {
        let resolved = check_repairable(package)?;
        repair_in(&resolved)
    }
}

/// [`SyncedVault::repair_package_at`] on a package already accepted (a real directory path).
fn repair_in(package: &Path) -> Result<Vec<PathBuf>, SyncError> {
    if !fs::symlink_metadata(package).is_ok_and(|m| m.is_dir()) {
        return Err(SyncError::NoVault(package.to_owned()));
    }
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    // Repairs exclude each other for the whole call (lock on the package directory).
    let _repair = PackageLock::repair(package)?;
    let mut moved = Vec::new();
    moved.extend(quarantine_lock_entry(package, secs)?);
    let _lock = PackageLock::exclusive(package)?;
    let entries = [
        (package::VAULT_FILE_NAME, false),
        (package::ATTACHMENTS_DIR, true),
    ];
    for (name, dir) in entries {
        let entry = package.join(name);
        match fs::symlink_metadata(&entry) {
            Ok(m) if dir && m.file_type().is_dir() => continue,
            Ok(m) if !dir && m.file_type().is_file() => continue,
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => return Err(SyncError::io(&entry, e)),
        }
        let dest = quarantine_entry(&entry, &format!("{name}.quarantined-{secs}"))?;
        tracing::warn!(from = %entry.display(), to = %dest.display(), "quarantined a package entry of the wrong type");
        moved.push(dest);
    }
    Ok(moved)
}

impl SyncedVault {
    /// Delete one backup (user-initiated, 03 §8): a snapshot or Unsaved file. Any
    /// [`BackupKind`] may be deleted, including `Unsaved`, which retention never prunes.
    /// Works while locked.
    ///
    /// `backup`'s parent directory is resolved through symlinks and must be this vault's local
    /// backups folder `<backups root>/<vault id>/`; the entry itself must be one of
    /// [`backups`] and must not be a
    /// symlink (never followed, so it cannot redirect the delete to another file). Anything
    /// else (the primary, the package and its old `backups/`, any symlink, an unrecognised
    /// name, a missing path) is refused with [`SyncError::NotABackup`] and nothing is
    /// deleted. If the entry vanishes between that check and the removal (retention in another
    /// process), the delete still succeeds. Emits
    /// [`SyncEvent::BackupDeleted`] with the path as [`backups`] lists it.
    ///
    /// [`backups`]: SyncedVault::backups
    pub fn delete_backup(&mut self, backup: &Path) -> Result<(), SyncError> {
        self.delete_backup_hooked(backup, || {})
    }

    /// [`SyncedVault::delete_backup`] with `between` run after the checks and before the
    /// removal (tests delete the entry there, as another process's retention could).
    fn delete_backup_hooked(
        &mut self,
        backup: &Path,
        between: impl FnOnce(),
    ) -> Result<(), SyncError> {
        let refuse = || SyncError::NotABackup(backup.to_owned());
        // Resolve only the directory: the entry itself is never followed, so a symlink named
        // like a backup cannot redirect the delete to another file (another backup included).
        let canonical_dir = self.backup_home(backup)?;
        let name = backup.file_name().ok_or_else(refuse)?;
        let target = canonical_dir.join(name);
        let meta = match fs::symlink_metadata(&target) {
            Ok(m) => m,
            Err(e) if e.kind() == ErrorKind::NotFound => return Err(refuse()),
            Err(e) => return Err(SyncError::io(&target, e)),
        };
        if !meta.file_type().is_file() {
            return Err(refuse());
        }
        // Listed under the path `backups()` uses (the memo and the event key on it).
        let dir = self.backups_vault_dir().ok_or_else(refuse)?;
        let listed = backup::list_backups(&dir, &self.expect(None), false)?;
        let info = listed
            .into_iter()
            .find(|b| {
                b.path
                    .file_name()
                    .is_some_and(|n| package::same_component(n, name))
            })
            .ok_or_else(refuse)?;
        between();
        match fs::remove_file(&target) {
            Ok(()) => {}
            // Already gone (retention or the user in another process): the outcome asked for.
            Err(e) if e.kind() == ErrorKind::NotFound => {
                tracing::debug!(path = %target.display(), "backup vanished before deletion");
            }
            Err(e) => return Err(SyncError::io(&target, e)),
        }
        tracing::info!(path = %info.path.display(), kind = ?info.kind, "deleted backup");
        self.emit(SyncEvent::BackupDeleted(info.path));
        Ok(())
    }

    /// Snapshot `vault.bin` as it is on disk now, regardless of policy or the enabled
    /// setting ("Back up now"). Unsaved edits are not included. [`SyncError::NoBackupsDir`]
    /// when no backups folder is set.
    ///
    /// Only this session's own state is snapshotted (security review 2026-12-04 I-32): while
    /// unlocked, a file that opens with the session's key; if it does not, the file is first
    /// brought to the session's state with a save, which writes the synced `vault.bin` (a
    /// corrupt file is rewritten from memory, after its damaged copy is kept), and a save that
    /// is refused returns its error
    /// ([`SyncError::KeyMismatch`], [`SyncError::SaveBlocked`]). While locked, only the very
    /// file this session last verified (same bytes, nothing unverified read since);
    /// otherwise [`SyncError::Locked`] (unlock first). Another vault's file at `vault.bin`:
    /// [`SaveBlocked::ForeignVault`].
    pub fn backup_now(&mut self) -> Result<PathBuf, SyncError> {
        for attempt in 0..2 {
            let read = self
                .read_parsed(&self.file)?
                .ok_or_else(|| not_found(&self.file))?;
            let locked = read.parsed?;
            if locked.vault_id() != self.locked.vault_id() {
                return Err(SyncError::SaveBlocked(SaveBlocked::ForeignVault));
            }
            let ours = if self.unlocked.is_some() {
                self.open_with_current_key(&locked).is_ok()
            } else {
                self.locked_verified
                    && self.locked_fallback.is_none()
                    && read.id.hash() == self.last_written.map(|lw| lw.hash)
            };
            if ours {
                return self.snapshot(&read.bytes, SystemTime::now(), BackupKind::Snapshot, true);
            }
            if self.unlocked.is_none() {
                return Err(SyncError::Locked);
            }
            if attempt == 0 {
                tracing::info!("vault file is not this session's state; saving before the backup");
                if self.reconcile_primary()? {
                    self.dirty = true;
                }
                self.save()?;
            }
        }
        Err(SyncError::PrimaryChangedDuringSave(self.file.clone()))
    }

    /// Restore the backup at `backup` (03 §4 "Restore"): a `.vault.bin` file directly in this
    /// vault's local backups folder `<backups root>/<vault id>/` (parent resolved, entry never
    /// followed), else [`SyncError::NotABackup`] (also when no backups folder is set).
    /// `password` must unlock the backup (it may differ from the current password); the backup
    /// must be of this vault (same `vault_id`), else [`SyncError::ForeignVault`].
    ///
    /// **Restamped** (owner decision 2026-12-02, [`RestoreOutcome::Restamped`]): whenever there
    /// is an unlocked vault (a locked session is unlocked first with `password`), the backup's
    /// content is written into it as a change made now (core `restore_content_from`; current
    /// password, key and header kept) and saved at once, so it wins on every device. Under the
    /// package lock: the file on disk is read and kept (a readable file of this vault as a
    /// Snapshot; garbage or another vault's file as a never-pruned Unsaved copy, another
    /// vault's never listed as validated), merged, then the restore and the save, bound to the
    /// file it read. Refused (nothing written to the vault): a locked session the password
    /// does not open ([`SyncError::Locked`]: unlock with the current password first), a key
    /// mismatch, a newer-format file, a Touch ID session needing a password unlock the
    /// password does not give, core refusals ([`SyncError::RestoreStampExhausted`]).
    ///
    /// **Replaced** ([`RestoreOutcome::Replaced`]): only when the session is locked and the
    /// file does not open at all (tampered, no verified copy), or with
    /// [`RestoreMode::ReplaceUnopenable`] ([`restore_from_with`](SyncedVault::restore_from_with)). The backup's exact bytes then
    /// replace the primary, which is kept as an Unsaved backup first. The choice is made again
    /// from the bytes read under the lock.
    ///
    /// The in-memory vault is kept first when [`lock`](SyncedVault::lock) would keep it (dirty,
    /// or its saved state no longer on disk) as an Unsaved backup; a failure refuses the
    /// restore. A restore that began locked and is refused after unlocking locks the session
    /// again, writing nothing (only state that exists solely in memory is kept, as `lock`
    /// keeps it). A newer-format primary is refused with [`SaveBlocked::NewerVersion`].
    ///
    /// Same as [`restore_from_with`](SyncedVault::restore_from_with) with
    /// [`RestoreMode::KeepUnopenable`].
    pub fn restore_from(
        &mut self,
        backup: &Path,
        password: &SecretString,
    ) -> Result<RestoreOutcome, SyncError> {
        self.restore_from_with(backup, password, RestoreMode::KeepUnopenable)
    }

    /// [`restore_from`](SyncedVault::restore_from), with the caller's choice for a file of
    /// this vault that does not open (security review 2026-12-04 L-47; the app offers it on
    /// the unlock screen behind a danger confirm). With [`RestoreMode::ReplaceUnopenable`],
    /// when the file on disk opens with neither `password` nor a key this session holds
    /// (unlocked after a key mismatch, locked, or a fresh process that never unlocked), it is
    /// kept byte for byte as an Unsaved backup and then replaced, bound to the file read
    /// under the package lock, by the backup's bytes: [`RestoreOutcome::Replaced`]; an
    /// unlocked session's in-memory vault is kept as an Unsaved backup first, as `lock` does.
    /// A file that opens with `password` (after a key mismatch it is re-verified as
    /// [`unlock`](SyncedVault::unlock) does) or with the session's key is restamped into as
    /// usual. The backup itself is checked the same way in both modes.
    pub fn restore_from_with(
        &mut self,
        backup: &Path,
        password: &SecretString,
        mode: RestoreMode,
    ) -> Result<RestoreOutcome, SyncError> {
        // Only entries of this vault's local backups folder.
        self.backup_home(backup)?;
        // A regular file only, never through a symlink (the folder is local: no download).
        match fs::symlink_metadata(backup) {
            Ok(m) if m.file_type().is_symlink() => {
                return Err(SyncError::UnsafePackageEntry(backup.to_owned()));
            }
            Ok(m) if m.is_dir() => return Err(SyncError::NotABackup(backup.to_owned())),
            _ => {}
        }
        let bytes = read_package_entry_capped(backup)?;
        let locked = LockedVault::parse(&bytes)?;
        let (expected, found) = (self.locked.vault_id(), locked.vault_id());
        if found != expected {
            return Err(SyncError::ForeignVault { expected, found });
        }
        let mut vault = locked.unlock(password)?;
        vault.set_device_id(self.device_id);
        self.restore_backup(
            restore::Backup {
                bytes,
                locked,
                vault,
            },
            password,
            mode,
        )
    }

    /// 03 §4 "enable/disable". Disabling stops automatic snapshots on save; `backup_now` and
    /// the pre-restore snapshot still happen.
    pub fn set_backup_enabled(&mut self, enabled: bool) {
        self.backup_enabled = enabled;
    }

    /// First snapshot at unlock (03 §4, owner decision 2026-12-05). Pending after a successful
    /// unlock that read and verified the file on disk until the end of that unlock or, when
    /// no backups root is set then, the next [`set_backups_dir`](Self::set_backups_dir) with
    /// automatic backups on (the app sets the root only after it judged the unlock); then, once: if the vault is still clean and
    /// saveable, the local folder holds no snapshot that authenticates under the session's
    /// key ([`backup::authentic_snapshot_exists`] says so for certain; unknown takes none) and
    /// the file on disk still hashes to what was verified, its exact bytes become a snapshot
    /// like an automatic one (retention after it), except that it does not count for the
    /// hourly rule in this handle: the next save takes its own snapshot as without the feature. A failure is
    /// [`SyncEvent::BackupFailed`]; the next save's hourly rule retries. Never fails anything.
    fn maybe_first_snapshot(&mut self) {
        let Some(hash) = self.first_snapshot_due else {
            return;
        };
        if self.unlocked.is_none() {
            self.first_snapshot_due = None;
            return;
        }
        let Some(dir) = self.backups_vault_dir().filter(|_| self.backup_enabled) else {
            return;
        };
        self.first_snapshot_due = None;
        if self.dirty
            || self.key_mismatch
            || self.save_blocked.is_some()
            || self.needs_password_unlock
            || self.primary_missing
            || self.last_written.map(|lw| lw.hash) != Some(hash)
        {
            return;
        }
        let exists =
            self.with_authentication(|expect| backup::authentic_snapshot_exists(&dir, expect));
        if exists != Some(false) {
            return;
        }
        // The exact bytes verified: re-read, kept only if they still hash the same.
        let read = match self.read_parsed(&self.file) {
            Ok(Some(read)) if read.id.hash() == Some(hash) => read,
            Ok(_) => return,
            Err(e) => {
                tracing::warn!(error = %e, "could not read the vault file for its first snapshot");
                return;
            }
        };
        tracing::info!("no snapshot of this vault opens with its key here; taking one");
        match self.snapshot(&read.bytes, SystemTime::now(), BackupKind::Snapshot, true) {
            // Not counted for the hourly rule: the next save still takes its own (hs15).
            Ok(path) => self
                .backup_checks
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .exempt_from_hourly(&path),
            Err(e) => {
                tracing::warn!(error = %e, "first snapshot after unlock failed");
                self.emit(SyncEvent::BackupFailed {
                    unsafe_dir: matches!(e, SyncError::UnsafePackageDir(_)),
                    message: format!("backup failed: {e}"),
                });
            }
        }
    }

    pub fn backup_enabled(&self) -> bool {
        self.backup_enabled
    }

    /// 03 §4 retention multiplier, clamped to 0.5-4.0 (NaN resets to 1.0).
    pub fn set_retention_multiplier(&mut self, multiplier: f32) {
        self.retention_multiplier = backup::clamp_multiplier(multiplier);
    }

    pub fn retention_multiplier(&self) -> f32 {
        self.retention_multiplier
    }

    /// Install (or with `None` remove) a hook that runs on the unlocked vault right before
    /// every write that serialises it: inside each dirty `save` attempt after the pre-write
    /// merge (the app's own saves, merge write-backs from [`SyncedVault::poll`], conflict
    /// absorption, the rewrite after unlock), and before `lock` writes an Unsaved backup. It
    /// never runs on reads, on a clean (unwritten) save, while locked, on `create`, or on
    /// `restore_from`'s write of the backup's exact bytes (a save after it runs it as usual).
    ///
    /// The hook returns whether it changed the vault; any change must be stamped by the hook
    /// itself (through core APIs that stamp). A change needs no `dirty` mark: the write that
    /// follows carries it. [`SyncEvent::Merged`] reports describe the merge before the hook.
    /// The hook survives `lock`/`unlock`.
    pub fn set_before_write(&mut self, hook: Option<BeforeWrite>) {
        self.before_write = hook;
    }

    /// Runs the [`SyncedVault::set_before_write`] hook on the unlocked vault, if both exist.
    fn run_before_write(&mut self) {
        if let (Some(hook), Some(vault)) = (self.before_write.as_mut(), self.unlocked.as_mut())
            && hook(vault)
        {
            tracing::debug!("before-write hook changed the vault");
        }
    }

    /// Why saves are currently refused (03 §3 pre-write merge, §8 `SaveBlocked`): the primary
    /// was written by a newer format version, or holds a different vault. Recorded when first
    /// detected (by the watcher, a `save`'s pre-write read or an unlock's re-read) and kept
    /// across `lock` and `unlock` while the file stays that way, so it is accurate right after
    /// an unlock that opened the last readable copy, when no new [`SyncEvent::SaveBlocked`] is
    /// emitted. Cleared when a valid file of this vault is read again (which a successful save
    /// or a clean merge implies) and by a restore. `None` otherwise.
    ///
    /// Also [`SaveBlocked::ForeignVault`] while the package folder is known to be replaced
    /// (finding 23: the path names another directory or a symlink than the one opened, or
    /// nothing); checked live (one lstat) while known, so it lifts as soon as the original
    /// folder is back at the path, with or without a save, poll or event.
    /// [`SyncedVault::package_replaced`] tells that case from the file-based one.
    pub fn save_blocked(&self) -> Option<SaveBlocked> {
        let replaced = self.replaced_live();
        self.save_blocked
            .or(replaced.then_some(SaveBlocked::ForeignVault))
            .or(self
                .needs_password_unlock
                .then_some(SaveBlocked::PasswordUnlockRequired))
    }

    /// Whether [`SyncedVault::save_blocked`] currently reports [`SaveBlocked::ForeignVault`]
    /// BECAUSE the vault's package folder was moved or replaced since it was opened (finding
    /// 23), and not because of the file on disk: `false` whenever a file-based block
    /// (`NewerVersion`, or `ForeignVault` for another vault id in `vault.bin`) takes
    /// precedence. Becomes `true` once a save, poll, unlock or other write noticed the
    /// replacement; while `true`, every call re-checks the folder (one lstat), so it turns
    /// `false` as soon as the original folder is back at the path, without a save or event.
    /// Works locked and unlocked; no event, no other state change.
    pub fn package_replaced(&self) -> bool {
        self.save_blocked.is_none() && self.replaced_live()
    }

    /// The replaced-folder flag, re-checked live while set (one lstat) and cleared when the
    /// original folder is back.
    fn replaced_live(&self) -> bool {
        self.package_replaced.load(Ordering::Relaxed) && {
            let intact = self.package_intact();
            if intact {
                self.package_replaced.store(false, Ordering::Relaxed);
            }
            !intact
        }
    }

    pub fn is_dirty(&self) -> bool {
        self.dirty
    }

    /// A new receiver for [`SyncEvent`]s. Every subscriber gets every event.
    pub fn subscribe(&self) -> Receiver<SyncEvent> {
        let (tx, rx) = crossbeam_channel::unbounded();
        self.subscribers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(tx);
        rx
    }

    /// Broadcast to every live subscriber, dropping the ones whose receiver is gone.
    pub(crate) fn emit(&self, event: SyncEvent) {
        self.subscribers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|tx| tx.send(event.clone()).is_ok());
    }

    /// The package directory (`<name>.vault/`).
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The vault file inside the package (`<name>.vault/vault.bin`).
    pub fn vault_file(&self) -> &Path {
        &self.file
    }

    pub fn device_id(&self) -> Uuid {
        self.device_id
    }

    /// The format version label of `vault.bin` as on disk NOW (not the version this handle
    /// last read), from its first 6 bytes only: no link followed, no blocking open, no
    /// download asked of the cloud provider (an evicted file is
    /// [`DiskFormat::Unavailable`](crate::DiskFormat)). Locked or unlocked; takes no lock,
    /// changes no state, emits nothing. Unauthenticated: a UI hint only.
    pub fn disk_format(&self) -> crate::DiskFormat {
        crate::package::disk_format(&self.file, self.hooks.as_ref())
    }

    /// Header facts of the on-disk vault, available while locked.
    pub fn locked_summary(&self) -> LockedSummary {
        LockedSummary {
            vault_id: self.locked.vault_id(),
            slots: self.locked.slots().collect(),
        }
    }

    /// The `key_epoch` (01 §7) of `vault.bin` as last read or written: during a key mismatch,
    /// the file our key does not open. Unauthenticated plaintext: a UI hint only.
    pub fn disk_key_epoch(&self) -> u64 {
        self.locked.header().key_epoch
    }

    /// [`Freshness`] of `vault.bin` as last read or written, once it has opened with the vault
    /// key (after an unlock, the version it opened). `None` while the primary is known to be
    /// missing, and while the version last read has not been verified (L-38): not yet
    /// unlocked since `open`, changed while locked and not unlocked since, or no longer
    /// opening with our key ([`SyncEvent::KeyMismatch`] / [`SyncEvent::KeyRotatedOnDisk`]
    /// until re-verified). A corrupt or tampered file is never adopted, so it leaves the last
    /// verified value in place. Its plaintext stamps would otherwise be unauthenticated.
    pub fn on_disk_freshness(&self) -> Option<Freshness> {
        let verified = self.locked_verified && self.locked_fallback.is_none() && !self.key_mismatch;
        (verified && !self.primary_missing).then(|| Freshness::of(&self.locked))
    }

    /// Fingerprint of the last bytes this instance wrote to or read from `vault.bin`. Exposed
    /// for tests.
    #[doc(hidden)]
    pub fn last_written(&self) -> Option<LastWritten> {
        self.last_written
    }
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static BEFORE_PRIMARY_WRITE: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

/// Tests only: run `f` once on this thread inside the next dirty `save` or `restore_from`,
/// after its pre-write read (and merge, or pre-restore snapshot) and right before the primary
/// is written (another device's write landing in that window).
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn before_next_primary_write_for_tests(f: impl FnOnce() + 'static) {
    BEFORE_PRIMARY_WRITE.with(|h| *h.borrow_mut() = Some(Box::new(f)));
}

/// Tests only: make the next `n` directory fsyncs on this thread fail with EIO (03 §2 step 5).
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn fail_next_dir_syncs_for_tests(n: u32) {
    crate::atomic::inject_dir_sync_failures(n);
}

#[cfg(any(test, feature = "test-support"))]
fn run_before_primary_write() {
    if let Some(f) = BEFORE_PRIMARY_WRITE.with(|h| h.borrow_mut().take()) {
        f();
    }
}

#[cfg(not(any(test, feature = "test-support")))]
fn run_before_primary_write() {}

/// Attempts per [`SyncedVault::save`] when the primary keeps changing under it.
const SAVE_ATTEMPTS: u32 = 3;

/// A file read through the cloud hooks, with its parse result.
pub(crate) struct ReadParsed {
    pub(crate) bytes: Vec<u8>,
    pub(crate) parsed: Result<LockedVault, VaultError>,
    /// Identity of the file read (from the handle the bytes came from).
    pub(crate) id: FileId,
}

impl SyncedVault {
    /// `ensure_downloaded` → read → parse (03 §7: download before every read of the primary
    /// or a conflicted copy). `Ok(None)` when the file does not exist;
    /// [`SyncError::PrimaryTooLarge`] beyond [`MAX_VAULT_FILE_SIZE`].
    pub(crate) fn read_parsed(&self, path: &Path) -> Result<Option<ReadParsed>, SyncError> {
        self.hooks.ensure_downloaded(path, DOWNLOAD_TIMEOUT)?;
        let (bytes, meta) = match read_with_stat(path) {
            Ok(r) => r,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(read_error(path, e)),
        };
        let parsed = LockedVault::parse(&bytes);
        let id = FileId::of(&meta).with_hash(*blake3::hash(&bytes).as_bytes());
        Ok(Some(ReadParsed { bytes, parsed, id }))
    }
}

/// [`SyncError::VaultTooLarge`] if `bytes` exceed [`MAX_VAULT_FILE_SIZE`]: every write of a
/// vault file (primary or backup) checks this first, so nothing is ever written that the
/// capped read would refuse.
pub(crate) fn check_vault_size(bytes: &[u8]) -> Result<(), SyncError> {
    let len = bytes.len() as u64;
    if len > MAX_VAULT_FILE_SIZE {
        return Err(SyncError::VaultTooLarge {
            bytes: len,
            cap: MAX_VAULT_FILE_SIZE,
        });
    }
    Ok(())
}

/// Rename `entry` to `<dir of entry>/<base>`, or `<base>-N` if taken, without replacing
/// anything; the new path.
fn quarantine_entry(entry: &Path, base: &str) -> Result<PathBuf, SyncError> {
    let dir = entry.parent().unwrap_or(Path::new("."));
    for n in 1..=1000u32 {
        let dest = if n == 1 {
            dir.join(base)
        } else {
            dir.join(format!("{base}-{n}"))
        };
        match crate::atomic::rename_no_replace(entry, &dest) {
            Ok(()) => return Ok(dest),
            Err(SyncError::AlreadyExists(_)) => continue,
            Err(e) => return Err(e),
        }
    }
    Err(SyncError::AlreadyExists(dir.join(base)))
}

/// Move `<package>/.lock` aside if it is not a regular file, without the lock (see
/// [`SyncedVault::repair_package_at`]); the new path if it moved.
fn quarantine_lock_entry(package: &Path, secs: u64) -> Result<Option<PathBuf>, SyncError> {
    let entry = package::lock_file(package);
    match fs::symlink_metadata(&entry) {
        Ok(m) if m.file_type().is_file() => return Ok(None),
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(SyncError::io(&entry, e)),
    }
    repair_hook(RepairStage::BeforeLockRename);
    let base = format!("{}.quarantined-{secs}", package::LOCK_FILE_NAME);
    let dest = match quarantine_entry(&entry, &base) {
        Ok(dest) => dest,
        Err(SyncError::Io { source, .. }) if source.kind() == ErrorKind::NotFound => {
            return Ok(None);
        }
        Err(e) => return Err(e),
    };
    if fs::symlink_metadata(&dest).is_ok_and(|m| m.file_type().is_file()) {
        // The entry became a regular lock file between the check and the rename: never keep
        // a lock file moved aside.
        repair_hook(RepairStage::BeforeLockMoveBack);
        return match crate::atomic::rename_no_replace(&dest, &entry) {
            Ok(()) => {
                tracing::warn!(path = %entry.display(), "the lock entry became a regular file during repair; moved it back");
                Ok(None)
            }
            Err(e) => {
                // A new `.lock` took its place. Residual: if an outside actor swapped this
                // regular file in and a saver locked it in that microsecond window, it keeps
                // holding it alongside the new `.lock` (the re-check runs only while
                // acquiring); the primary's `ReplaceIf` rename still guards the vault file.
                tracing::warn!(from = %dest.display(), error = %e, "could not move a regular lock file back; left it under the quarantine name");
                Ok(Some(dest))
            }
        };
    }
    tracing::warn!(from = %entry.display(), to = %dest.display(), "quarantined a lock entry that is not a regular file");
    Ok(Some(dest))
}

/// Accept a `repair_package_at` target that looks like a vault package (see there) and return
/// the directory to repair (a symlinked path resolved, as `open` does).
fn check_repairable(package: &Path) -> Result<PathBuf, SyncError> {
    let no_vault = || SyncError::NoVault(package.to_owned());
    let resolved = match fs::symlink_metadata(package) {
        Ok(m) if m.file_type().is_symlink() => {
            fs::canonicalize(package).map_err(|e| match e.kind() {
                ErrorKind::NotFound => no_vault(),
                _ => SyncError::io(package, e),
            })?
        }
        Ok(_) => package.to_owned(),
        Err(e) if e.kind() == ErrorKind::NotFound => return Err(no_vault()),
        Err(e) => return Err(SyncError::io(package, e)),
    };
    let meta = fs::symlink_metadata(&resolved).map_err(|e| SyncError::io(&resolved, e))?;
    if meta.file_type().is_file() {
        return Err(SyncError::NotAPackage(package.to_owned()));
    }
    let named = |p: &Path| {
        p.file_name()
            .and_then(|n| n.to_str())
            .map(package::fold_name)
            .is_some_and(|n| {
                n.len() > package::PACKAGE_EXT.len() && n.ends_with(package::PACKAGE_EXT)
            })
    };
    let marked = [
        package::VAULT_FILE_NAME,
        package::BACKUPS_DIR,
        package::ATTACHMENTS_DIR,
        package::LOCK_FILE_NAME,
    ]
    .iter()
    .any(|n| fs::symlink_metadata(resolved.join(n)).is_ok());
    if meta.file_type().is_dir() && (named(package) || named(&resolved)) && marked {
        Ok(resolved)
    } else {
        Err(no_vault())
    }
}

/// Points inside the lock-entry repair where unit tests interleave another party.
#[cfg_attr(not(test), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RepairStage {
    BeforeLockRename,
    BeforeLockMoveBack,
}

#[cfg(test)]
type RepairHook = Box<dyn FnMut(RepairStage)>;

#[cfg(test)]
thread_local! {
    static REPAIR_HOOK: std::cell::RefCell<Option<RepairHook>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn repair_hook(stage: RepairStage) {
    let hook = REPAIR_HOOK.with(|h| h.borrow_mut().take());
    if let Some(mut f) = hook {
        f(stage);
        REPAIR_HOOK.with(|h| *h.borrow_mut() = Some(f));
    }
}

#[cfg(not(test))]
fn repair_hook(_stage: RepairStage) {}

fn not_found(path: &Path) -> SyncError {
    SyncError::io(path, ErrorKind::NotFound.into())
}

/// Open `path` once, `fstat` the handle, then read through that same handle, so the stat
/// describes exactly the file whose bytes are returned even if the path is replaced meanwhile
/// (03 §2 step 6). The stat is taken before the read: an in-place write after it changes the
/// file's stat, so the next echo check reads again. Never follows a final symlink and reads
/// only a regular file (see [`package::open_regular`]).
pub(crate) fn read_with_stat(path: &Path) -> std::io::Result<(Vec<u8>, fs::Metadata)> {
    read_with_stat_hooked(path, || {})
}

/// [`read_with_stat`] with `between` run after the open and before the fstat (tests replace
/// the path there).
fn read_with_stat_hooked(
    path: &Path,
    between: impl FnOnce(),
) -> std::io::Result<(Vec<u8>, fs::Metadata)> {
    let mut file = package::open_regular(path)?;
    between();
    let meta = file.metadata()?;
    let bytes = read_handle_capped(&mut file, &meta, MAX_VAULT_FILE_SIZE)?;
    Ok((bytes, meta))
}

/// Read a vault file (a local backup, a package's `vault.bin`) the way the package itself
/// reads it (03 §2 D-1): opened with
/// `O_NOFOLLOW`, required to be a regular file after `fstat`, and capped at
/// [`MAX_VAULT_FILE_SIZE`]. A symlink, FIFO, device or directory is
/// [`SyncError::UnsafePackageEntry`]; a larger file is [`SyncError::PrimaryTooLarge`]; any
/// other failure (including a missing file) is [`SyncError::Io`]. Only the final component is
/// checked: a caller handing in `<dir>/vault.bin` must first make sure `<dir>` itself is not a
/// symlink (`symlink_metadata`). The bytes are the sealed vault; they are not wiped.
pub fn read_package_entry_capped(path: &Path) -> Result<Vec<u8>, SyncError> {
    read_with_stat(path)
        .map(|(bytes, _)| bytes)
        .map_err(|e| read_error(path, e))
}

/// Read all of the regular file at `path`, refusing one larger than `cap` bytes with
/// [`ErrorKind::FileTooLarge`]: checked against the handle's `fstat` before anything is
/// allocated, and enforced while reading in case the file grows. Follows symlinks (the path
/// is the caller's choice), but opens non-blocking and refuses anything that is not a regular
/// file ([`ErrorKind::InvalidInput`]), so a FIFO or device cannot hang or flood the caller.
/// For vault files pass [`MAX_VAULT_FILE_SIZE`]; the returned bytes are not wiped, so wrap
/// them in `Zeroizing` when they hold plaintext.
pub fn read_capped(path: &Path, cap: u64) -> std::io::Result<Vec<u8>> {
    use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
    use std::os::unix::fs::OpenOptionsExt;
    // The flag bits are small positive values on every target; the cast cannot truncate.
    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(OFlags::NONBLOCK.bits() as i32)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(std::io::Error::new(
            ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    let flags = fcntl_getfl(&file)?;
    fcntl_setfl(&file, flags.difference(OFlags::NONBLOCK))?;
    read_handle_capped(&mut file, &meta, cap)
}

/// Read all of `file` (whose `fstat` is `meta`), refusing more than `cap` bytes with
/// [`ErrorKind::FileTooLarge`] (see [`read_error`]): checked against the stat before
/// reading, and enforced while reading in case the file grows.
pub(crate) fn read_handle_capped(
    file: &mut fs::File,
    meta: &fs::Metadata,
    cap: u64,
) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let too_large = || std::io::Error::new(ErrorKind::FileTooLarge, "file too large");
    if meta.len() > cap {
        return Err(too_large());
    }
    let mut bytes = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    file.by_ref()
        .take(cap.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > cap {
        return Err(too_large());
    }
    Ok(bytes)
}

/// A read error on vault file `path` as a [`SyncError`]: `FileTooLarge` (from
/// [`read_handle_capped`]) becomes [`SyncError::PrimaryTooLarge`], a symlink or non-regular file
/// (from [`package::open_regular`]) [`SyncError::UnsafePackageEntry`].
pub(crate) fn read_error(path: &Path, e: std::io::Error) -> SyncError {
    if e.kind() == ErrorKind::FileTooLarge {
        SyncError::PrimaryTooLarge(path.to_owned())
    } else if package::is_unsafe_entry(&e) {
        SyncError::UnsafePackageEntry(path.to_owned())
    } else {
        SyncError::io(path, e)
    }
}

/// Fingerprint right after our own atomic write. The stat comes from `path` (the rename may
/// have changed ctime), but only if it is still the file we wrote: same inode, mtime and size
/// as the tmp's pre-rename fstat (rename and link keep all three). Otherwise a daemon replaced
/// it in between, and pairing its stat with our hash would make its version look like our
/// echo; then no stat is stored and the next check goes to the hash.
fn fingerprint_after_write(
    path: &Path,
    tmp_stat: Option<&fs::Metadata>,
    bytes: &[u8],
) -> LastWritten {
    use std::os::unix::fs::MetadataExt;
    let post = match fs::symlink_metadata(path) {
        Ok(m) => Some(m),
        Err(e) => {
            tracing::warn!(path = %path.display(), error = %e, "could not stat vault; echo check will use the hash");
            None
        }
    };
    let ours = match (tmp_stat, &post) {
        (Some(t), Some(p)) => {
            let same = t.ino() == p.ino()
                && t.dev() == p.dev()
                && t.len() == p.len()
                && t.modified().ok() == p.modified().ok();
            if !same {
                tracing::warn!(path = %path.display(), "vault replaced right after our write; echo check will use the hash");
            }
            same
        }
        _ => false,
    };
    fingerprint(post.as_ref().filter(|_| ours), bytes)
}

/// Size and hash come from the bytes themselves; without a stat only the fast pre-check is
/// lost, never the write that already succeeded.
pub(crate) fn fingerprint(meta: Option<&fs::Metadata>, bytes: &[u8]) -> LastWritten {
    let (mtime, ctime, inode) = meta.map_or((None, None, None), stat_of);
    LastWritten {
        mtime,
        ctime,
        inode,
        size: bytes.len() as u64,
        hash: *blake3::hash(bytes).as_bytes(),
    }
}

/// Conflicted copies waiting for an unlock (`pending_conflicts`): in arrival order,
/// deduplicated by [`package::path_key`], at most [`crate::watch::MAX_PENDING_CANDIDATES`]
/// (security scan 2026-12-05 findings 19, 21: a backlog of planted copies used to make every
/// lock and unlock quadratic). A copy offered while full is dropped and `overflowed` is set:
/// the watcher's next scan finds it again.
#[derive(Debug, Default)]
pub(crate) struct PendingCopies {
    order: std::collections::VecDeque<PathBuf>,
    keys: HashSet<PathBuf>,
    overflowed: bool,
}

impl PendingCopies {
    /// Queue `path` unless queued already; `false` if it was dropped at the cap.
    pub(crate) fn push(&mut self, path: PathBuf) -> bool {
        let key = package::path_key(&path);
        if self.keys.contains(&key) {
            return true;
        }
        if self.order.len() >= crate::watch::MAX_PENDING_CANDIDATES {
            if !self.overflowed {
                tracing::warn!(
                    cap = crate::watch::MAX_PENDING_CANDIDATES,
                    "too many conflicted copies waiting for the unlock; the rest are found again by a rescan"
                );
            }
            self.overflowed = true;
            return false;
        }
        self.keys.insert(key);
        self.order.push_back(path);
        true
    }

    pub(crate) fn pop(&mut self) -> Option<PathBuf> {
        let path = self.order.pop_front()?;
        self.keys.remove(&package::path_key(&path));
        Some(path)
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.order.is_empty()
    }

    /// Whether a copy was dropped at the cap since the last call.
    pub(crate) fn take_overflow(&mut self) -> bool {
        std::mem::take(&mut self.overflowed)
    }
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static LOCK_BOOKKEEPING: std::cell::RefCell<Vec<bool>> = const { std::cell::RefCell::new(Vec::new()) };
}

#[cfg(any(test, feature = "test-support"))]
fn note_lock_bookkeeping(session_dropped: bool) {
    LOCK_BOOKKEEPING.with(|v| v.borrow_mut().push(session_dropped));
}

#[cfg(not(any(test, feature = "test-support")))]
fn note_lock_bookkeeping(_: bool) {}

/// Tests only: for each lock on this thread since the last call that had copies to carry
/// over, whether the unlocked vault was already dropped when the first one was handled.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn lock_bookkeeping_for_tests() -> Vec<bool> {
    LOCK_BOOKKEEPING.with(|v| std::mem::take(&mut *v.borrow_mut()))
}

/// Whether `copy` holds every item of `live` (tombstones included) exactly as it is: same
/// content by [`merge::item_eq`] (fields, attributes, history, attachment refs and the
/// removal records) and the same `created_at` (security scan 2026-12-05 finding 61). The
/// "merging changes nothing" test alone keeps a copy's NEWER but different value (a notes
/// field, a title) and so would count a copy that lacks the live value as covering. Items
/// only in `copy` do not matter. Only the Unsaved covering decision (`lock`, `restore_from`)
/// uses this; retention's "holder displaces a snapshot" test stays merge-only (03 §4).
/// Exact at every format version (format 5 package 5 audit): `item_eq` is equality, not a
/// merge prediction, and from 5 on it compares value ids too, so a copy at another version
/// than `live` never covers it (the safe answer: one more Unsaved copy).
fn holds_items(copy: &UnlockedVault, live: &UnlockedVault) -> bool {
    live.items_including_deleted().all(|item| {
        copy.get(item.id)
            .is_some_and(|held| held.created_at == item.created_at && merge::item_eq(held, item))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    /// v1.0-era fixture: never-stamped header, one password slot.
    const UNSTAMPED: &[u8] = include_bytes!("../../vault-core/tests/fixtures/v1-basic.vault");

    fn fixture_pw() -> SecretString {
        SecretString::new("correct horse battery staple".to_owned())
    }

    /// A package holding the unstamped fixture, opened locked.
    fn unstamped_package() -> (tempfile::TempDir, SyncedVault) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("legacy.vault");
        fs::create_dir(&path).unwrap();
        fs::write(package::vault_file(&path), UNSTAMPED).unwrap();
        let mut v =
            SyncedVault::open(&path, Uuid::from_u128(0xD1), Arc::new(crate::NoopHooks)).unwrap();
        v.set_backups_dir(Some(dir.path().join("backups")));
        (dir, v)
    }

    fn add_item(v: &mut SyncedVault) {
        v.edit(|vault| vault.insert(vault_core::Item::new("new", Uuid::nil(), 1), 1))
            .unwrap();
    }

    fn on_disk_stamp(v: &SyncedVault) -> Option<u64> {
        let bytes = fs::read(v.vault_file()).unwrap();
        LockedVault::parse(&bytes)
            .unwrap()
            .header()
            .slots_modified_at
    }

    /// L-02: the key-slot (Touch ID) path over a never-stamped header refuses saves until a
    /// password unlock; `unlock_with_kek` itself needs an enclave slot this fixture lacks, so
    /// the test drives the same `open_with(None, ..)`.
    #[test]
    fn key_slot_open_of_an_unstamped_vault_blocks_saving() {
        let (_dir, mut v) = unstamped_package();
        let events = v.subscribe();
        let pw = fixture_pw();
        v.open_with(None, |l| l.unlock(&pw), |_| true).unwrap();
        let blocked = SaveBlocked::PasswordUnlockRequired;
        assert!(
            events
                .try_iter()
                .any(|e| e == SyncEvent::SaveBlocked(blocked))
        );
        assert_eq!(v.save_blocked(), Some(blocked));
        add_item(&mut v);
        assert!(matches!(v.save(), Err(SyncError::SaveBlocked(b)) if b == blocked));
        assert_eq!(on_disk_stamp(&v), None, "nothing written");
        // Lock keeps the edit in an Unsaved backup.
        assert!(matches!(v.lock(), LockOutcome::Snapshotted(_)));

        // One password unlock clears it; the next save stamps the header.
        v.unlock(&pw).unwrap();
        assert_eq!(v.save_blocked(), None);
        add_item(&mut v);
        v.save().unwrap();
        assert!(on_disk_stamp(&v).is_some());
    }

    #[test]
    fn password_open_of_an_unstamped_vault_saves_stamped() {
        let (_dir, mut v) = unstamped_package();
        v.unlock(&fixture_pw()).unwrap();
        assert_eq!(v.save_blocked(), None);
        add_item(&mut v);
        v.save().unwrap();
        assert!(on_disk_stamp(&v).is_some());
    }

    /// Already unlocked via the key slot: verifying the password lifts the block too.
    #[test]
    fn password_verify_while_unlocked_lifts_the_block() {
        let (_dir, mut v) = unstamped_package();
        let pw = fixture_pw();
        v.open_with(None, |l| l.unlock(&pw), |_| true).unwrap();
        add_item(&mut v);
        assert!(v.save().is_err());
        v.unlock(&pw).unwrap();
        v.save().unwrap();
        assert!(on_disk_stamp(&v).is_some());
    }

    /// The path is replaced (rename, new inode) between open and fstat: the stat and the
    /// bytes still both describe the file that was opened.
    #[test]
    fn read_with_stat_describes_the_opened_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.bin");
        fs::write(&path, b"ours").unwrap();
        let ino = fs::metadata(&path).unwrap().ino();
        let (bytes, meta) = read_with_stat_hooked(&path, || {
            let other = dir.path().join("other");
            fs::write(&other, b"theirs!").unwrap();
            fs::rename(&other, &path).unwrap();
        })
        .unwrap();
        assert_eq!(bytes, b"ours");
        assert_eq!(meta.ino(), ino);
        assert_ne!(fs::metadata(&path).unwrap().ino(), ino);
        // So a fingerprint from it does not match the replacement.
        let lw = fingerprint(Some(&meta), &bytes);
        assert!(!lw.stat_matches(&fs::metadata(&path).unwrap()));
    }

    /// A daemon replaces the file between our rename and our stat: no stat is recorded.
    #[test]
    fn fingerprint_after_write_drops_the_stat_of_a_replacement() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.bin");
        let ours = b"ours".to_vec();
        let tmp_stat = write_atomic_stat(&path, &ours, Mode::Replace)
            .unwrap()
            .tmp_stat;
        let lw = fingerprint_after_write(&path, tmp_stat.as_ref(), &ours);
        assert!(lw.stat_matches(&fs::metadata(&path).unwrap()), "{lw:?}");

        let tmp_stat = write_atomic_stat(&path, &ours, Mode::Replace)
            .unwrap()
            .tmp_stat;
        let other = dir.path().join("other");
        fs::write(&other, b"thei").unwrap();
        fs::rename(&other, &path).unwrap();
        let lw = fingerprint_after_write(&path, tmp_stat.as_ref(), &ours);
        assert_eq!((lw.mtime, lw.ctime, lw.inode), (None, None, None));
        assert!(!lw.stat_matches(&fs::metadata(&path).unwrap()));
        assert_eq!(&lw.hash, blake3::hash(&ours).as_bytes());
    }
    use crate::cloud::NoopHooks;

    /// Another process removes the backup between our checks and our removal: still `Ok`,
    /// still reported.
    #[test]
    fn delete_backup_of_a_vanished_entry_succeeds() {
        let dir = tempfile::tempdir().unwrap();
        let pw = SecretString::new("pw".to_owned());
        let mut v = SyncedVault::create(
            &dir.path().join("a.vault"),
            &pw,
            KdfParams::for_tests(),
            Uuid::from_u128(1),
            Arc::new(NoopHooks),
        )
        .unwrap();
        v.set_backups_dir(Some(dir.path().join("backups")));
        let snap = v.backup_now().unwrap();
        let rx = v.subscribe();
        v.delete_backup_hooked(&snap, || fs::remove_file(&snap).unwrap())
            .unwrap();
        assert!(!snap.exists());
        assert_eq!(rx.try_recv().unwrap(), SyncEvent::BackupDeleted(snap));
    }

    #[test]
    fn emit_reaches_every_live_subscriber() {
        let dir = tempfile::tempdir().unwrap();
        let pw = SecretString::new("pw".to_owned());
        let v = SyncedVault::create(
            &dir.path().join("a.vault"),
            &pw,
            KdfParams::for_tests(),
            Uuid::from_u128(1),
            Arc::new(NoopHooks),
        )
        .unwrap();
        let a = v.subscribe();
        let b = v.subscribe();
        drop(v.subscribe());
        v.emit(SyncEvent::CorruptOnDisk);
        assert_eq!(a.try_recv().unwrap(), SyncEvent::CorruptOnDisk);
        assert_eq!(b.try_recv().unwrap(), SyncEvent::CorruptOnDisk);
        assert_eq!(v.subscribers.lock().unwrap().len(), 2);
    }

    #[test]
    fn public_read_capped_enforces_cap_and_regular_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f");
        std::fs::write(&path, b"abcd").unwrap();
        assert_eq!(read_capped(&path, 4).unwrap(), b"abcd");
        assert_eq!(
            read_capped(&path, 3).unwrap_err().kind(),
            ErrorKind::FileTooLarge
        );
        // Sparse: the stat check refuses it before anything is read.
        let big = dir.path().join("big");
        std::fs::File::create(&big)
            .unwrap()
            .set_len(MAX_VAULT_FILE_SIZE + 1)
            .unwrap();
        assert_eq!(
            read_capped(&big, MAX_VAULT_FILE_SIZE).unwrap_err().kind(),
            ErrorKind::FileTooLarge
        );
        assert_eq!(
            read_capped(dir.path(), 4).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
        // A FIFO is refused without blocking on the open.
        let fifo = dir.path().join("fifo");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(made.success());
        assert_eq!(
            read_capped(&fifo, 4).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
        // Symlinks are followed (the caller chose the path).
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert_eq!(read_capped(&link, 4).unwrap(), b"abcd");
    }

    /// A package that passes `check_repairable`, with a directory planted as `.lock`.
    fn package_with_lock_dir() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let pkg = dir.path().join("t.vault");
        fs::create_dir(&pkg).unwrap();
        fs::write(pkg.join(package::VAULT_FILE_NAME), b"junk").unwrap();
        let lock = package::lock_file(&pkg);
        fs::create_dir(&lock).unwrap();
        (dir, pkg, lock)
    }

    fn set_repair_hook(f: impl FnMut(RepairStage) + 'static) {
        REPAIR_HOOK.with(|h| *h.borrow_mut() = Some(Box::new(f)));
    }

    fn clear_repair_hook() {
        REPAIR_HOOK.with(|h| *h.borrow_mut() = None);
    }

    fn ino(p: &Path) -> u64 {
        use std::os::unix::fs::MetadataExt;
        fs::symlink_metadata(p).unwrap().ino()
    }

    /// L-33: the broken `.lock` became a regular lock file between Repair's check and its
    /// rename: the moved regular file is put back, and nothing is reported as moved.
    #[test]
    fn repair_moves_a_regular_lock_file_back() {
        let (_dir, pkg, lock) = package_with_lock_dir();
        let l = lock.clone();
        set_repair_hook(move |stage| {
            if stage == RepairStage::BeforeLockRename {
                fs::remove_dir(&l).unwrap();
                fs::write(&l, b"").unwrap();
            }
        });
        let regular = {
            let moved = SyncedVault::repair_package_at(&pkg);
            clear_repair_hook();
            moved.unwrap()
        };
        assert!(regular.is_empty(), "{regular:?}");
        assert!(fs::symlink_metadata(&lock).unwrap().is_file());
        let leftovers: Vec<_> = fs::read_dir(&pkg)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|n| n.contains("quarantined"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
    }

    /// ... and when a new `.lock` took its place before the move back, the moved file stays
    /// under its quarantine name and is reported; the new `.lock` is the one lockers use.
    #[test]
    fn repair_reports_a_regular_lock_file_it_could_not_move_back() {
        let (_dir, pkg, lock) = package_with_lock_dir();
        let l = lock.clone();
        let first = Arc::new(Mutex::new(0u64));
        let b_ino = first.clone();
        set_repair_hook(move |stage| match stage {
            RepairStage::BeforeLockRename => {
                fs::remove_dir(&l).unwrap();
                fs::write(&l, b"").unwrap();
                *b_ino.lock().unwrap() = ino(&l);
            }
            RepairStage::BeforeLockMoveBack => fs::write(&l, b"").unwrap(),
        });
        let moved = SyncedVault::repair_package_at(&pkg);
        clear_repair_hook();
        let moved = moved.unwrap();
        assert_eq!(moved.len(), 1, "{moved:?}");
        assert!(package::file_name(&moved[0]).starts_with(".lock.quarantined-"));
        assert_eq!(
            ino(&moved[0]),
            *first.lock().unwrap(),
            "the first lock file, kept"
        );
        let c = ino(&lock);
        assert_ne!(c, ino(&moved[0]));
        // A locker now holds the file `.lock` names.
        let guard = PackageLock::exclusive(&pkg).unwrap();
        drop(guard);
        assert_eq!(ino(&lock), c);
    }
}
