//! Advisory lock on `<name>.vault/.lock` (03 §2, V-02).
//!
//! `save` holds an exclusive lock from the pre-write merge's read until after the rename and
//! the directory fsync, so two processes (the app and the CLI, or two CLI commands) cannot
//! interleave a read-modify-write and lose items. `open` takes a shared lock around its read
//! of `vault.bin`. The lock is `flock(2)` through `std::fs::File::lock*` (no extra crate); it
//! belongs to the open file description, so two `SyncedVault`s in one process exclude each
//! other too. Dropping the guard closes the descriptor, which releases the lock.
//!
//! The lock file is empty, mode 0600, created on first use and never deleted (deleting it
//! would let a second locker lock a fresh inode while the first still holds the old one).
//!
//! Volumes without `flock` (some SMB/NFS mounts: ENOTSUP, EOPNOTSUPP, ENOLCK) get a no-op
//! guard and one warning per process: saving must keep working there, only unprotected
//! against a concurrent writer. ENOLCK can also be transient on NFS (lock daemon briefly
//! unavailable); that save then silently runs without the lock too. A lock file that cannot
//! be opened for lack of permission (EACCES, EPERM, EROFS, or ENOENT in a read-only package
//! that has none) also means "no lock", logged at warn for a write. Every other open error
//! (EMFILE, ENOSPC, EIO, ...) fails the save or open. A `.lock` that is a directory, symlink
//! or other non-regular file is [`SyncError::UnsafePackageEntry`]; `repair_package_at` moves it
//! aside without needing the lock (L-33).

use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, ErrorKind};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use crate::error::SyncError;
use crate::package;

/// How long a save (or open) waits for another holder before giving up with
/// [`SyncError::SaveLockTimeout`] (03 §2). Tests may shorten it with
/// [`shorten_lock_timeout_for_tests`]; production always uses this value.
pub(crate) const LOCK_TIMEOUT: Duration = Duration::from_secs(10);

/// Test override of [`LOCK_TIMEOUT`] in milliseconds; `u64::MAX` = none. Only compiled for tests and
/// the `test-support` feature, so a production build has no override to read.
#[cfg(any(test, feature = "test-support"))]
static LOCK_TIMEOUT_OVERRIDE_MS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(u64::MAX);

/// Tests only: make every later package-lock wait in this process give up after `timeout`
/// instead of [`LOCK_TIMEOUT`] (10 s), so a test that holds `.lock` and expects
/// [`SyncError::SaveLockTimeout`] does not sleep 10 s.
///
/// The override is process-global and can only go down: a call with a longer value than an
/// earlier one keeps the shorter, and there is no reset. Tests in one binary run in
/// parallel, so restoring or raising it mid-run could let one test's long setting make
/// another's expected timeout slow (or a scoped guard could restore 10 s under a test that
/// is still waiting). Tests in this workspace never contend for one package's lock on
/// purpose except to see the timeout (each uses its own temp dir), so a short process-wide
/// value cannot fail a test that expects the lock to be granted. Clamped to 1 ms ..=
/// [`LOCK_TIMEOUT`], so even a first call with a longer value cannot raise the wait past 10 s.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn shorten_lock_timeout_for_tests(timeout: Duration) {
    let ms = timeout.min(LOCK_TIMEOUT).as_millis();
    let ms = u64::try_from(ms).unwrap_or(1).max(1);
    LOCK_TIMEOUT_OVERRIDE_MS.fetch_min(ms, Ordering::Relaxed);
}

/// The timeout for a given override (`u64::MAX` = none): the 10 s default unless a test shortened
/// it. Never above [`LOCK_TIMEOUT`], whatever the stored value.
#[cfg(any(test, feature = "test-support"))]
fn timeout_with_override(override_ms: u64) -> Duration {
    Duration::from_millis(override_ms).min(LOCK_TIMEOUT)
}

/// The wait `PackageLock::exclusive`/`shared` use.
#[cfg(any(test, feature = "test-support"))]
fn lock_timeout() -> Duration {
    timeout_with_override(LOCK_TIMEOUT_OVERRIDE_MS.load(Ordering::Relaxed))
}

/// The wait `PackageLock::exclusive`/`shared` use.
#[cfg(not(any(test, feature = "test-support")))]
fn lock_timeout() -> Duration {
    LOCK_TIMEOUT
}

/// Holds the lock until dropped. `None` inside: no lock could be taken on this volume (see
/// the module docs) and the guard does nothing.
#[derive(Debug)]
pub(crate) struct PackageLock {
    _file: Option<File>,
}

impl PackageLock {
    /// Exclusive lock for a write of the primary. [`SyncError::SaveLockTimeout`] after
    /// [`LOCK_TIMEOUT`] (or a test's shorter override); an I/O fault on the lock file is an error; a volume without locking
    /// yields a no-op guard.
    pub(crate) fn exclusive(package: &Path) -> Result<Self, SyncError> {
        Self::take(package, true)
    }

    /// Shared lock for a read of the primary; same rules as [`PackageLock::exclusive`].
    pub(crate) fn shared(package: &Path) -> Result<Self, SyncError> {
        Self::take(package, false)
    }

    /// Repair's lock (L-33): an exclusive `flock` on the package directory itself, so two
    /// `repair_package_at` calls never inspect and move the same entry at once. Savers do not
    /// take it (they use `.lock`); it guards the lock-free move of a broken `.lock`. A volume
    /// without locking, or a directory that cannot be opened for lack of permission, yields a
    /// no-op guard like [`PackageLock::exclusive`].
    pub(crate) fn repair(package: &Path) -> Result<Self, SyncError> {
        use rustix::fs::OFlags;
        // Small positive flag bits; the cast cannot truncate.
        let flags = (OFlags::NOFOLLOW | OFlags::DIRECTORY).bits() as i32;
        let dir = match OpenOptions::new()
            .read(true)
            .custom_flags(flags)
            .open(package)
        {
            Ok(d) => d,
            Err(e) if is_permission(&e) => {
                tracing::warn!(path = %package.display(), error = %e, "cannot open the package to lock it for repair; repairing without that lock");
                return Ok(Self { _file: None });
            }
            Err(e) => return Err(SyncError::io(package, e)),
        };
        // Directory `flock` on SMB/FUSE may fail with errnos `is_unsupported` does not know
        // (EINVAL, EBADF, EACCES, ...): for this lock any error but "would block" means "no
        // locking here", warned once per process with its own flag (the save lock's one
        // warning stays for saves).
        let deadline = Instant::now() + lock_timeout();
        let mut wait = Duration::from_millis(1);
        loop {
            match dir.try_lock() {
                Ok(()) => return Ok(Self { _file: Some(dir) }),
                Err(TryLockError::WouldBlock) => {}
                Err(TryLockError::Error(e)) if e.kind() == ErrorKind::Interrupted => continue,
                Err(TryLockError::Error(e)) => {
                    if !WARNED_FOLDER_UNSUPPORTED.swap(true, Ordering::Relaxed) {
                        tracing::warn!(path = %package.display(), error = %e, "folder locking unavailable on this volume; repairing without it");
                    }
                    return Ok(Self { _file: None });
                }
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(SyncError::SaveLockTimeout(package.to_owned()));
            }
            thread::sleep(wait.min(deadline - now));
            wait = (wait * 2).min(Duration::from_millis(50));
        }
    }

    fn take(package: &Path, exclusive: bool) -> Result<Self, SyncError> {
        take_with(package, exclusive, lock_timeout(), real_try_lock)
    }

    /// Whether `path` still names the regular file this guard has locked (dev + inode of an
    /// `lstat` of the path equal the handle's `fstat`). A no-op guard always passes.
    fn still_named(&self, path: &Path) -> bool {
        use std::os::unix::fs::MetadataExt;
        let Some(file) = &self._file else {
            return true;
        };
        match (fs::symlink_metadata(path), file.metadata()) {
            (Ok(named), Ok(held)) => {
                named.file_type().is_file()
                    && named.dev() == held.dev()
                    && named.ino() == held.ino()
            }
            _ => false,
        }
    }
}

fn real_try_lock(f: &File, exclusive: bool) -> Result<(), TryLockError> {
    if exclusive {
        f.try_lock()
    } else {
        f.try_lock_shared()
    }
}

/// Open `.lock`, lock it, then re-check (L-33) that the path still names the file locked: if
/// `.lock` was renamed or replaced between the open and the `flock` (a holder's file moved
/// aside, a directory put in its place), the lock is dropped and the whole sequence retried
/// until `timeout`, then [`SyncError::SaveLockTimeout`]. A non-regular `.lock` found on retry
/// is [`SyncError::UnsafePackageEntry`] as usual.
fn take_with(
    package: &Path,
    exclusive: bool,
    timeout: Duration,
    mut try_lock: impl FnMut(&File, bool) -> Result<(), TryLockError>,
) -> Result<PackageLock, SyncError> {
    let path = package::lock_file(package);
    let deadline = Instant::now() + timeout;
    loop {
        let Some(file) = open_lock_file(&path, exclusive)? else {
            return Ok(PackageLock { _file: None });
        };
        let left = deadline.saturating_duration_since(Instant::now());
        let lock = acquire(file, &path, exclusive, left, &mut try_lock)?;
        if lock.still_named(&path) {
            return Ok(lock);
        }
        drop(lock);
        tracing::warn!(path = %path.display(), "the vault lock file was replaced while locking; retrying");
        if Instant::now() >= deadline {
            return Err(SyncError::SaveLockTimeout(path));
        }
        thread::sleep(Duration::from_millis(5));
    }
}

/// The lock file opened read-write (created 0600), else read-only (a read-only location
/// with an existing lock file still shares locks with writers elsewhere). `Ok(None)` only
/// when permissions forbid both (see the module docs); every other error is returned.
///
/// Never follows a symlink (`O_NOFOLLOW`, so a dangling link cannot create its target
/// elsewhere) and accepts only a regular file (`fstat` of the handle): anything else is
/// [`SyncError::UnsafePackageEntry`], never the no-lock fallback.
fn open_lock_file(path: &Path, exclusive: bool) -> Result<Option<File>, SyncError> {
    let unsafe_entry = || SyncError::UnsafePackageEntry(path.to_owned());
    let regular = |f: File| match package::check_regular(&f) {
        Ok(_) => Ok(Some(f)),
        Err(e) if package::is_unsafe_entry(&e) => Err(unsafe_entry()),
        Err(e) => Err(SyncError::io(path, e)),
    };
    // A directory named `.lock` fails the open with EISDIR (L-33): unsafe, and repairable by
    // `repair_package_at`, never the no-lock fallback.
    let is_unsafe =
        |e: &io::Error| package::is_unsafe_entry(e) || e.kind() == ErrorKind::IsADirectory;
    let err = match open_rw(path) {
        Ok(f) => return regular(f),
        Err(e) if is_unsafe(&e) => return Err(unsafe_entry()),
        Err(e) if is_permission(&e) => e,
        Err(e) => return Err(SyncError::io(path, e)),
    };
    match open_ro(path) {
        Ok(f) => regular(f),
        Err(e) if is_unsafe(&e) => Err(unsafe_entry()),
        // Not writable, and either unreadable or absent (read-only package without one).
        Err(e) if is_permission(&e) || e.kind() == ErrorKind::NotFound => {
            if exclusive {
                tracing::warn!(path = %path.display(), create_error = %err, open_error = %e, "cannot open the vault lock file; saving without the lock");
            } else {
                tracing::debug!(path = %path.display(), create_error = %err, open_error = %e, "cannot open the vault lock file; reading without the lock");
            }
            Ok(None)
        }
        Err(e) => Err(SyncError::io(path, e)),
    }
}

/// EACCES and EPERM (both `PermissionDenied`) or EROFS.
fn is_permission(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        ErrorKind::PermissionDenied | ErrorKind::ReadOnlyFilesystem
    )
}

#[cfg(test)]
const EIO: i32 = 5;
#[cfg(target_os = "macos")]
const ENOLCK: i32 = 77;
#[cfg(target_os = "macos")]
const ENOTSUP: i32 = 45;
#[cfg(target_os = "macos")]
const EOPNOTSUPP: i32 = 102;
#[cfg(not(target_os = "macos"))]
const ENOLCK: i32 = 37;
#[cfg(not(target_os = "macos"))]
const ENOTSUP: i32 = 95;
#[cfg(not(target_os = "macos"))]
const EOPNOTSUPP: i32 = 95;

/// The filesystem cannot lock at all (as opposed to a lock held by someone else).
fn is_unsupported(e: &io::Error) -> bool {
    e.kind() == ErrorKind::Unsupported
        || matches!(e.raw_os_error(), Some(c) if c == ENOLCK || c == ENOTSUP || c == EOPNOTSUPP)
}

static WARNED_UNSUPPORTED: AtomicBool = AtomicBool::new(false);

/// Repair's folder lock has its own once-per-process warning (see `PackageLock::repair`).
static WARNED_FOLDER_UNSUPPORTED: AtomicBool = AtomicBool::new(false);

/// Test-only count of "locking unavailable" warnings actually logged (03 §2: once per
/// process). The crate has no log-capture support, so tests observe this instead.
#[cfg(test)]
static UNSUPPORTED_WARNINGS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

fn open_rw(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(package::no_follow_flags())
        .open(path)
}

fn open_ro(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(package::no_follow_flags())
        .open(path)
}

/// Poll `try_lock` with a growing back-off (1 ms to 50 ms) until `timeout`. Polling instead of
/// a blocking `flock` keeps the timeout without a helper thread or signals.
/// `try_lock` is injectable so tests can simulate a volume without locking.
fn acquire(
    file: File,
    path: &Path,
    exclusive: bool,
    timeout: Duration,
    mut try_lock: impl FnMut(&File, bool) -> Result<(), TryLockError>,
) -> Result<PackageLock, SyncError> {
    let deadline = Instant::now() + timeout;
    let mut wait = Duration::from_millis(1);
    loop {
        match try_lock(&file, exclusive) {
            Ok(()) => return Ok(PackageLock { _file: Some(file) }),
            Err(TryLockError::WouldBlock) => {}
            Err(TryLockError::Error(e)) if e.kind() == ErrorKind::Interrupted => continue,
            Err(TryLockError::Error(e)) if is_unsupported(&e) => {
                if !WARNED_UNSUPPORTED.swap(true, Ordering::Relaxed) {
                    #[cfg(test)]
                    UNSUPPORTED_WARNINGS.fetch_add(1, Ordering::Relaxed);
                    tracing::warn!(path = %path.display(), error = %e, "file locking unavailable on this volume; concurrent writers are not protected");
                }
                return Ok(PackageLock { _file: None });
            }
            Err(TryLockError::Error(e)) => return Err(SyncError::io(path, e)),
        }
        let now = Instant::now();
        if now >= deadline {
            tracing::warn!(path = %path.display(), exclusive, "timed out waiting for the vault lock");
            return Err(SyncError::SaveLockTimeout(PathBuf::from(path)));
        }
        thread::sleep(wait.min(deadline - now));
        wait = (wait * 2).min(Duration::from_millis(50));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn real(f: &File, x: bool) -> Result<(), TryLockError> {
        real_try_lock(f, x)
    }

    fn try_acquire(dir: &Path, exclusive: bool) -> Result<PackageLock, SyncError> {
        let path = package::lock_file(dir);
        let file = open_rw(&path).unwrap();
        acquire(file, &path, exclusive, Duration::from_millis(30), real)
    }

    /// Serialises the tests that drive the "locking unsupported" fallback (shared
    /// `WARNED_UNSUPPORTED` / `UNSUPPORTED_WARNINGS`). A poisoned lock is still a lock.
    fn unsupported_lock_serial() -> std::sync::MutexGuard<'static, ()> {
        static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());
        SERIAL.lock().unwrap_or_else(|e| e.into_inner())
    }

    #[test]
    fn exclusive_excludes_and_times_out() {
        let dir = tempfile::tempdir().unwrap();
        let held = PackageLock::exclusive(dir.path()).unwrap();
        assert!(held._file.is_some());
        let err = try_acquire(dir.path(), true).unwrap_err();
        assert!(matches!(err, SyncError::SaveLockTimeout(_)), "{err:?}");
        assert!(try_acquire(dir.path(), false).is_err());
        drop(held);
        try_acquire(dir.path(), true).unwrap();
    }

    /// The spec'd wait is 10 s and is what applies without an override.
    #[test]
    fn default_lock_timeout_is_ten_seconds() {
        assert_eq!(LOCK_TIMEOUT, Duration::from_secs(10));
        assert_eq!(timeout_with_override(u64::MAX), Duration::from_secs(10));
        assert_eq!(timeout_with_override(250), Duration::from_millis(250));
    }

    /// The test override shortens real `PackageLock` waits, and a later longer value never
    /// raises it again (other tests in this binary may be relying on the short one).
    #[test]
    fn lock_timeout_override_is_honoured_and_only_lowers() {
        // A longer value can never raise the wait past 10 s, even as the first (only) value;
        // checked through the pure mapping because other tests in this binary may already
        // have shortened the process-wide override.
        assert_eq!(timeout_with_override(u64::MAX), LOCK_TIMEOUT);
        assert_eq!(timeout_with_override(60_000), LOCK_TIMEOUT);
        assert_eq!(timeout_with_override(10_001), LOCK_TIMEOUT);
        assert_eq!(timeout_with_override(100), Duration::from_millis(100));
        assert!(lock_timeout() <= LOCK_TIMEOUT);
        shorten_lock_timeout_for_tests(Duration::from_secs(60));
        assert!(lock_timeout() <= LOCK_TIMEOUT, "{:?}", lock_timeout());

        shorten_lock_timeout_for_tests(Duration::from_millis(100));
        shorten_lock_timeout_for_tests(Duration::from_secs(60));
        let effective = lock_timeout();
        assert!(effective <= Duration::from_millis(100), "{effective:?}");

        let dir = tempfile::tempdir().unwrap();
        let held = PackageLock::exclusive(dir.path()).unwrap();
        for exclusive in [true, false] {
            let start = Instant::now();
            let err = PackageLock::take(dir.path(), exclusive).unwrap_err();
            let waited = start.elapsed();
            assert!(matches!(err, SyncError::SaveLockTimeout(_)), "{err:?}");
            assert!(waited >= effective, "{waited:?} < {effective:?}");
            // Generous bound for a loaded machine; the default would take 10 s.
            assert!(waited < Duration::from_secs(5), "{waited:?}");
        }
        drop(held);
    }

    #[test]
    fn shared_locks_coexist_and_file_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let a = PackageLock::shared(dir.path()).unwrap();
        let b = PackageLock::shared(dir.path()).unwrap();
        let path = package::lock_file(dir.path());
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        assert!(try_acquire(dir.path(), true).is_err());
        drop((a, b));
    }

    #[test]
    fn read_only_dir_without_lock_file_proceeds_unlocked() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let ro = dir.path().join("ro");
        std::fs::create_dir(&ro).unwrap();
        std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o500)).unwrap();
        let shared = PackageLock::shared(&ro);
        let exclusive = PackageLock::exclusive(&ro);
        std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(shared.unwrap()._file.is_none());
        assert!(exclusive.unwrap()._file.is_none());
    }

    #[test]
    fn unreadable_lock_file_gives_a_no_op_guard_other_errors_fail() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = package::lock_file(dir.path());
        std::fs::write(&path, b"").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
        let exclusive = PackageLock::exclusive(dir.path());
        let shared = PackageLock::shared(dir.path());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(exclusive.unwrap()._file.is_none());
        assert!(shared.unwrap()._file.is_none());

        // A directory in its place is not a permission problem: an unsafe entry (L-33, so
        // Repair applies), never unlocked.
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        for exclusive in [true, false] {
            let err = PackageLock::take(dir.path(), exclusive).unwrap_err();
            assert!(
                matches!(&err, SyncError::UnsafePackageEntry(p) if p == &path),
                "{err:?}"
            );
        }
    }

    /// Finding [1]: a `.lock` symlink (dangling or not) or a FIFO is refused with
    /// `UnsafePackageEntry` for both lock kinds; nothing is created through the link and the
    /// open never blocks on the FIFO.
    #[test]
    fn symlinked_or_special_lock_file_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let path = package::lock_file(dir.path());
        let target = outside.path().join("created-through-link");
        std::os::unix::fs::symlink(&target, &path).unwrap();
        for exclusive in [true, false] {
            let err = PackageLock::take(dir.path(), exclusive).unwrap_err();
            assert!(matches!(err, SyncError::UnsafePackageEntry(_)), "{err:?}");
        }
        assert!(!target.exists(), "dangling link target must not be created");

        std::fs::write(&target, b"").unwrap();
        for exclusive in [true, false] {
            let err = PackageLock::take(dir.path(), exclusive).unwrap_err();
            assert!(matches!(err, SyncError::UnsafePackageEntry(_)), "{err:?}");
        }

        std::fs::remove_file(&path).unwrap();
        let status = std::process::Command::new("mkfifo")
            .arg(&path)
            .status()
            .unwrap();
        assert!(status.success());
        for exclusive in [true, false] {
            let err = PackageLock::take(dir.path(), exclusive).unwrap_err();
            assert!(matches!(err, SyncError::UnsafePackageEntry(_)), "{err:?}");
        }
    }

    #[test]
    fn interrupted_try_lock_is_retried() {
        let dir = tempfile::tempdir().unwrap();
        let path = package::lock_file(dir.path());
        let file = open_rw(&path).unwrap();
        let mut calls = 0;
        let guard = acquire(file, &path, true, LOCK_TIMEOUT, |f, x| {
            calls += 1;
            if calls == 1 {
                Err(TryLockError::Error(ErrorKind::Interrupted.into()))
            } else {
                real(f, x)
            }
        })
        .unwrap();
        assert!(guard._file.is_some());
        assert_eq!(calls, 2);
    }

    #[test]
    fn volume_without_locking_gets_a_no_op_guard() {
        let _serial = unsupported_lock_serial();
        let dir = tempfile::tempdir().unwrap();
        let path = package::lock_file(dir.path());
        let unsupported = [
            io::Error::from(ErrorKind::Unsupported),
            io::Error::from_raw_os_error(ENOLCK),
            io::Error::from_raw_os_error(ENOTSUP),
            io::Error::from_raw_os_error(EOPNOTSUPP),
        ];
        for e in unsupported {
            for exclusive in [true, false] {
                let kind = e.kind();
                let raw = e.raw_os_error();
                let file = open_rw(&path).unwrap();
                let mut e = Some(io::Error::new(kind, "x"));
                if let Some(code) = raw {
                    e = Some(io::Error::from_raw_os_error(code));
                }
                let guard = acquire(file, &path, exclusive, LOCK_TIMEOUT, |_, _| {
                    Err(TryLockError::Error(e.take().unwrap()))
                })
                .unwrap();
                assert!(guard._file.is_none());
            }
        }
        // A real I/O fault is still an error.
        let file = open_rw(&path).unwrap();
        let err = acquire(file, &path, true, LOCK_TIMEOUT, |_, _| {
            Err(TryLockError::Error(io::Error::from_raw_os_error(EIO)))
        })
        .unwrap_err();
        assert!(matches!(err, SyncError::Io { .. }), "{err:?}");
    }

    /// 03 §2-11: the fallback warning is logged once per process, however many saves and
    /// opens hit an unlockable volume. The flag and counter are process-global and
    /// `volume_without_locking_gets_a_no_op_guard` may log first; both tests hold
    /// [`unsupported_lock_serial`], so the other test's warning is never half-done (flag set,
    /// counter not yet bumped) when this one reads it. Only "exactly one" is asserted, never
    /// which test logged it.
    #[test]
    fn lock_fallback_warning_is_logged_once() {
        let _serial = unsupported_lock_serial();
        let dir = tempfile::tempdir().unwrap();
        let path = package::lock_file(dir.path());
        for exclusive in [true, false, true, true] {
            let file = open_rw(&path).unwrap();
            let guard = acquire(file, &path, exclusive, LOCK_TIMEOUT, |_, _| {
                Err(TryLockError::Error(io::Error::from_raw_os_error(ENOTSUP)))
            })
            .unwrap();
            assert!(guard._file.is_none());
        }
        assert!(WARNED_UNSUPPORTED.load(Ordering::Relaxed));
        assert_eq!(UNSUPPORTED_WARNINGS.load(Ordering::Relaxed), 1);
    }

    fn ino(p: &Path) -> u64 {
        use std::os::unix::fs::MetadataExt;
        fs::symlink_metadata(p).unwrap().ino()
    }

    fn held_ino(lock: &PackageLock) -> u64 {
        use std::os::unix::fs::MetadataExt;
        lock._file.as_ref().unwrap().metadata().unwrap().ino()
    }

    /// L-33: `.lock` renamed away between the open and the `flock` (the file another holder
    /// may keep): the locker drops it and locks the file the path names now.
    #[test]
    fn lock_file_moved_before_flock_is_dropped_and_retried() {
        let dir = tempfile::tempdir().unwrap();
        let path = package::lock_file(dir.path());
        fs::write(&path, b"").unwrap();
        let aside = dir.path().join("moved-lock");
        let mut calls = 0;
        let lock = take_with(dir.path(), true, LOCK_TIMEOUT, |f, x| {
            calls += 1;
            if calls == 1 {
                fs::rename(&path, &aside).unwrap();
            }
            real(f, x)
        })
        .unwrap();
        assert_eq!(calls, 2);
        assert!(lock.still_named(&path));
        assert_eq!(held_ino(&lock), ino(&path));
        assert_ne!(held_ino(&lock), ino(&aside));
    }

    /// A directory put in place of `.lock` while locking: the retry refuses it as unsafe.
    #[test]
    fn lock_file_replaced_by_a_directory_while_locking_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = package::lock_file(dir.path());
        fs::write(&path, b"").unwrap();
        let mut first = true;
        let err = take_with(dir.path(), false, LOCK_TIMEOUT, |f, x| {
            if std::mem::take(&mut first) {
                fs::remove_file(&path).unwrap();
                fs::create_dir(&path).unwrap();
            }
            real(f, x)
        })
        .unwrap_err();
        assert!(
            matches!(&err, SyncError::UnsafePackageEntry(p) if p == &path),
            "{err:?}"
        );
    }

    /// Two repairs exclude each other through the package directory's lock; savers do not
    /// take it.
    #[test]
    fn repair_lock_excludes_another_repair_but_not_savers() {
        shorten_lock_timeout_for_tests(Duration::from_millis(100));
        let dir = tempfile::tempdir().unwrap();
        let held = PackageLock::repair(dir.path()).unwrap();
        assert!(held._file.is_some());
        let err = PackageLock::repair(dir.path()).unwrap_err();
        assert!(matches!(err, SyncError::SaveLockTimeout(_)), "{err:?}");
        assert!(PackageLock::exclusive(dir.path()).is_ok());
        drop(held);
        assert!(PackageLock::repair(dir.path()).is_ok());
    }
}
