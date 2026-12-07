//! iCloud eviction hooks (spec 04 §4) and iCloud Drive path detection.
//!
//! `ICloudHooks` mirrors `vault_sync::CloudHooks` with inherent methods.
//! vault-macos does not depend on vault-sync, so `vault-app` supplies the
//! trait impl as a newtype adapter.

use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::thread::JoinHandle;
use std::time::Duration;

/// How often [`ICloudHooks::ensure_downloaded`] re-reads the download status.
pub const POLL_INTERVAL: Duration = Duration::from_millis(250);
/// How often [`ICloudHooks::pin`] touches the file's access time.
pub const PIN_INTERVAL: Duration = Duration::from_secs(60 * 60);

/// Failure from [`ICloudHooks::ensure_downloaded`]. Same shape as
/// `vault_sync::CloudError`; `vault-app` maps one to the other.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CloudError {
    /// The file was not downloaded within the timeout.
    #[error("timed out waiting for iCloud to download the file")]
    Timeout,
    /// Any other provider failure.
    #[error("iCloud error: {0}")]
    Other(String),
}

/// True if `path` is inside iCloud Drive: the `NSURLIsUbiquitousItemKey`
/// resource value is true, or the path lies under `~/Library/Mobile Documents`
/// (covers files that do not exist yet).
pub fn is_in_icloud(path: &Path) -> bool {
    under_mobile_documents(path) || imp::is_ubiquitous(path)
}

fn names(path: &Path) -> Vec<&str> {
    path.components()
        .filter_map(|c| match c {
            Component::Normal(s) => s.to_str(),
            _ => None,
        })
        .collect()
}

fn under_mobile_documents(path: &Path) -> bool {
    names(path)
        .windows(2)
        .any(|w| w[0] == "Library" && w[1] == "Mobile Documents")
}

struct Pin {
    path: PathBuf,
    /// Dropping the sender wakes the thread, which then exits.
    stop: Option<Sender<()>>,
    handle: Option<JoinHandle<()>>,
}

/// iCloud implementation of the sync crate's cloud hooks.
///
/// Holds the `pin` threads; they stop when this value is dropped. If an
/// instance is leaked instead, its pin threads keep running but cannot keep
/// the process alive: Rust threads are not joined at process exit.
#[derive(Default)]
pub struct ICloudHooks {
    pins: Mutex<Vec<Pin>>,
}

impl ICloudHooks {
    pub fn new() -> Self {
        Self::default()
    }

    /// True if `path` is an iCloud placeholder (download status
    /// `NotDownloaded`). Non-ubiquitous paths and lookup errors give false.
    pub fn is_evicted(&self, path: &Path) -> bool {
        imp::is_ubiquitous(path) && imp::status(path) == Some(imp::Status::NotDownloaded)
    }

    /// Asks iCloud to download `path` and polls every 250 ms until it is
    /// `Current` or `Downloaded`, for at most `timeout`. Non-ubiquitous paths
    /// return `Ok` immediately.
    ///
    /// `Downloaded` is accepted alongside `Current`: it means a complete local
    /// copy exists, though a newer version may be on the server. Reading it is
    /// safe, because the sync layer merges whatever arrives later through the
    /// watcher, and waiting for `Current` could stall unlock while offline.
    pub fn ensure_downloaded(&self, path: &Path, timeout: Duration) -> Result<(), CloudError> {
        if !imp::is_ubiquitous(path) {
            return Ok(());
        }
        if imp::status(path).is_some_and(imp::Status::is_local) {
            return Ok(());
        }
        imp::start_download(path)?;
        let deadline = std::time::Instant::now() + timeout;
        loop {
            if imp::status(path).is_some_and(imp::Status::is_local) {
                return Ok(());
            }
            let now = std::time::Instant::now();
            if now >= deadline {
                return Err(CloudError::Timeout);
            }
            std::thread::sleep(POLL_INTERVAL.min(deadline - now));
        }
    }

    /// Best effort "keep this file local": there is no public pin API, so a
    /// background thread sets the file's access time to now, immediately and
    /// then hourly. It opens the path without following a symlink, touches only
    /// a regular file, through its descriptor, and never reads it; the thread
    /// has dataless-file materialization off, so an evicted placeholder is never
    /// downloaded and the thread never blocks on one. Symlinks, FIFOs and other
    /// non-regular files are silently skipped. The modification time is left alone, so the sync
    /// watcher does not see a content change. Pinning the same path twice is
    /// a no-op.
    pub fn pin(&self, path: &Path) {
        let mut pins = self.pins.lock().unwrap_or_else(|e| e.into_inner());
        if pins.iter().any(|p| p.path == path) {
            return;
        }
        let (tx, rx) = mpsc::channel::<()>();
        let owned = path.to_path_buf();
        let spawned = std::thread::Builder::new()
            .name("vault-icloud-pin".into())
            .spawn(move || {
                loop {
                    // Never open the file unless materialization is off for
                    // this thread; the pin is best effort, so a tick is skipped.
                    if no_materialize() {
                        touch_atime(&owned);
                    }
                    match rx.recv_timeout(PIN_INTERVAL) {
                        Err(RecvTimeoutError::Timeout) => continue,
                        _ => break,
                    }
                }
            });
        match spawned {
            Ok(handle) => pins.push(Pin {
                path: path.to_path_buf(),
                stop: Some(tx),
                handle: Some(handle),
            }),
            Err(e) => tracing::warn!("could not start iCloud pin thread: {e}"),
        }
    }

    /// Number of running pin threads. Test helper only.
    #[doc(hidden)]
    pub fn pinned_count(&self) -> usize {
        self.pins.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
}

impl Drop for ICloudHooks {
    fn drop(&mut self) {
        let pins = std::mem::take(self.pins.get_mut().unwrap_or_else(|e| e.into_inner()));
        for mut p in pins {
            drop(p.stop.take());
            if let Some(h) = p.handle.take() {
                let _ = h.join();
            }
        }
    }
}

/// Sets atime to now on `path` if it is a regular file, never following a
/// symlink (security scan 2026-12-05 finding 27). Opens with `O_NOFOLLOW` (a
/// symlink fails with `ELOOP`), `O_NONBLOCK` (a FIFO cannot hang the thread) and
/// `O_EVTONLY` (no data access), checks the type with `fstat`, then calls
/// `futimens(fd, [UTIME_NOW, UTIME_OMIT])`, so the mtime is unchanged. The pin
/// thread turns off dataless-file materialization for itself
/// ([`no_materialize`]), so opening an evicted placeholder never downloads it.
#[cfg(target_os = "macos")]
fn touch_atime(path: &Path) {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;

    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_EVTONLY)
        .open(path);
    let res = file.and_then(|f| {
        if !f.metadata()?.is_file() {
            return Ok(());
        }
        let times = [
            libc::timespec {
                tv_sec: 0,
                tv_nsec: libc::UTIME_NOW,
            },
            libc::timespec {
                tv_sec: 0,
                tv_nsec: libc::UTIME_OMIT,
            },
        ];
        // SAFETY: the descriptor is open for the duration of the call (owned by
        // `f`), and `times` is a two-element timespec array alive across it.
        if unsafe { libc::futimens(f.as_raw_fd(), times.as_ptr()) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    });
    if let Err(e) = res {
        tracing::debug!("iCloud pin: could not touch {}: {e}", path.display());
    }
}

/// Turns off materialization of dataless (evicted) files for the calling
/// thread, so the pin thread's `open` can never trigger an iCloud download.
/// False if the policy could not be set; the caller then must not open the file.
#[cfg(target_os = "macos")]
fn no_materialize() -> bool {
    // <sys/resource.h>; not bound by the libc crate.
    const IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES: libc::c_int = 3;
    const IOPOL_SCOPE_THREAD: libc::c_int = 1;
    const IOPOL_MATERIALIZE_DATALESS_FILES_OFF: libc::c_int = 1;
    // SAFETY: the signature matches `int setiopolicy_np(int, int, int)` in
    // <sys/resource.h> of the macOS SDK (libSystem).
    unsafe extern "C" {
        fn setiopolicy_np(
            iotype: libc::c_int,
            scope: libc::c_int,
            policy: libc::c_int,
        ) -> libc::c_int;
    }
    // SAFETY: plain integer arguments; the call only changes this thread's
    // I/O policy and reports failure through its return value.
    let rc = unsafe {
        setiopolicy_np(
            IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES,
            IOPOL_SCOPE_THREAD,
            IOPOL_MATERIALIZE_DATALESS_FILES_OFF,
        )
    };
    if rc != 0 {
        tracing::debug!(
            "iCloud pin: could not turn off materialization: {}",
            std::io::Error::last_os_error()
        );
    }
    rc == 0
}

#[cfg(not(target_os = "macos"))]
fn no_materialize() -> bool {
    true
}

/// Off macOS there are no iCloud placeholders, so opening the file is fine.
/// `FileTimes` with only `accessed` set leaves the mtime unchanged. Only a
/// regular file (not a symlink) is touched; the check is by path, so this stub
/// has a check-to-open race the macOS version does not.
#[cfg(not(target_os = "macos"))]
fn touch_atime(path: &Path) {
    use std::fs::{File, FileTimes};
    if !std::fs::symlink_metadata(path).is_ok_and(|m| m.is_file()) {
        return;
    }
    let res = File::open(path)
        .and_then(|f| f.set_times(FileTimes::new().set_accessed(std::time::SystemTime::now())));
    if let Err(e) = res {
        tracing::debug!("iCloud pin: could not touch {}: {e}", path.display());
    }
}

#[cfg(target_os = "macos")]
mod imp {
    use std::path::Path;

    use objc2::rc::Retained;
    use objc2_foundation::{
        NSArray, NSFileManager, NSNumber, NSString, NSURL, NSURLIsUbiquitousItemKey,
        NSURLResourceKey, NSURLUbiquitousItemDownloadingStatusCurrent,
        NSURLUbiquitousItemDownloadingStatusDownloaded, NSURLUbiquitousItemDownloadingStatusKey,
        NSURLUbiquitousItemDownloadingStatusNotDownloaded,
    };

    use super::CloudError;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Status {
        NotDownloaded,
        Downloaded,
        Current,
    }

    impl Status {
        pub fn is_local(self) -> bool {
            matches!(self, Status::Downloaded | Status::Current)
        }
    }

    /// A fresh NSURL each call, so no cached resource values are reused.
    fn url(path: &Path) -> Option<Retained<NSURL>> {
        let s = path.to_str()?;
        Some(NSURL::fileURLWithPath(&NSString::from_str(s)))
    }

    fn resource(
        path: &Path,
        key: &NSURLResourceKey,
    ) -> Option<Retained<objc2::runtime::AnyObject>> {
        let url = url(path)?;
        let keys = NSArray::from_slice(&[key]);
        url.resourceValuesForKeys_error(&keys)
            .ok()?
            .objectForKey(key)
    }

    pub fn is_ubiquitous(path: &Path) -> bool {
        // SAFETY: reading an immutable Foundation constant.
        let key = unsafe { NSURLIsUbiquitousItemKey };
        resource(path, key)
            .and_then(|v| v.downcast::<NSNumber>().ok())
            .is_some_and(|n| n.boolValue())
    }

    pub fn status(path: &Path) -> Option<Status> {
        // SAFETY: reading immutable Foundation constants.
        let (key, not_dl, dl, current) = unsafe {
            (
                NSURLUbiquitousItemDownloadingStatusKey,
                NSURLUbiquitousItemDownloadingStatusNotDownloaded,
                NSURLUbiquitousItemDownloadingStatusDownloaded,
                NSURLUbiquitousItemDownloadingStatusCurrent,
            )
        };
        let v = resource(path, key)?.downcast::<NSString>().ok()?;
        if *v == *not_dl {
            Some(Status::NotDownloaded)
        } else if *v == *dl {
            Some(Status::Downloaded)
        } else if *v == *current {
            Some(Status::Current)
        } else {
            None
        }
    }

    pub fn start_download(path: &Path) -> Result<(), CloudError> {
        let url = url(path).ok_or_else(|| CloudError::Other("path is not UTF-8".into()))?;
        NSFileManager::defaultManager()
            .startDownloadingUbiquitousItemAtURL_error(&url)
            .map_err(|e| CloudError::Other(e.localizedDescription().to_string()))
    }
}

#[cfg(not(target_os = "macos"))]
mod imp {
    //! No iCloud off macOS: nothing is ubiquitous.
    use std::path::Path;

    use super::CloudError;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Status {
        NotDownloaded,
        Downloaded,
        Current,
    }

    impl Status {
        pub fn is_local(self) -> bool {
            matches!(self, Status::Downloaded | Status::Current)
        }
    }

    pub fn is_ubiquitous(_path: &Path) -> bool {
        false
    }

    pub fn status(_path: &Path) -> Option<Status> {
        None
    }

    pub fn start_download(_path: &Path) -> Result<(), CloudError> {
        Ok(())
    }
}
