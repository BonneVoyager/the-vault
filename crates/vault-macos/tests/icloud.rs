//! iCloud hooks and iCloud Drive path detection (spec 04 §4, §8).

use std::fs::{File, FileTimes};
use std::path::Path;
use std::time::{Duration, Instant, SystemTime};

use vault_macos::{ICloudHooks, is_in_icloud};

#[test]
fn non_ubiquitous_temp_path_is_not_evicted() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("a.vault");
    std::fs::write(&path, b"x").unwrap();
    let hooks = ICloudHooks::new();
    assert!(!hooks.is_evicted(&path));
    assert!(!is_in_icloud(&path));
    // Missing files are not evicted either.
    assert!(!hooks.is_evicted(&dir.path().join("missing.vault")));
}

#[test]
fn ensure_downloaded_on_local_path_is_immediate() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("a.vault");
    std::fs::write(&path, b"x").unwrap();
    // Generous timeout so a loaded machine cannot fail this; the intent is only that a
    // local file returns Ok without waiting out the timeout.
    let timeout = Duration::from_secs(30);
    let start = Instant::now();
    ICloudHooks::new()
        .ensure_downloaded(&path, timeout)
        .expect("local file must report downloaded");
    let elapsed = start.elapsed();
    assert!(
        elapsed < timeout / 3,
        "ensure_downloaded waited {elapsed:?} on a local path (timeout {timeout:?})"
    );
}

#[test]
fn mobile_documents_path_is_icloud() {
    assert!(is_in_icloud(Path::new(
        "/Users/x/Library/Mobile Documents/com~apple~CloudDocs/a.vault"
    )));
}

#[test]
fn missing_temp_path_is_not_icloud() {
    let dir = tempfile::tempdir().unwrap();
    assert!(!is_in_icloud(&dir.path().join("a.vault")));
}

#[test]
fn pin_touches_atime_only_and_stops_on_drop() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("a.vault");
    std::fs::write(&path, b"x").unwrap();
    let old = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000_000);
    File::options()
        .write(true)
        .open(&path)
        .unwrap()
        .set_times(FileTimes::new().set_accessed(old).set_modified(old))
        .unwrap();

    let hooks = ICloudHooks::new();
    hooks.pin(&path);
    hooks.pin(&path);
    assert_eq!(hooks.pinned_count(), 1);

    // The thread touches immediately on start.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let meta = std::fs::metadata(&path).unwrap();
        if meta.accessed().unwrap() > old {
            assert_eq!(meta.modified().unwrap(), old, "mtime must not change");
            break;
        }
        assert!(Instant::now() < deadline, "pin thread never touched atime");
        std::thread::sleep(Duration::from_millis(10));
    }

    let start = Instant::now();
    drop(hooks);
    assert!(start.elapsed() < Duration::from_secs(1));
}

fn set_old_times(path: &Path) -> SystemTime {
    let old = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000_000);
    File::options()
        .write(true)
        .open(path)
        .unwrap()
        .set_times(FileTimes::new().set_accessed(old).set_modified(old))
        .unwrap();
    old
}

/// Finding 27: a pinned path replaced by a symlink must not touch the target.
#[cfg(unix)]
#[test]
fn pin_does_not_follow_symlink() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("outside.txt");
    std::fs::write(&target, b"x").unwrap();
    let old = set_old_times(&target);
    let link = dir.path().join("a.vault");
    std::os::unix::fs::symlink(&target, &link).unwrap();

    let hooks = ICloudHooks::new();
    hooks.pin(&link);
    // Dropping joins the thread, which touches once before it waits.
    drop(hooks);
    assert_eq!(std::fs::metadata(&target).unwrap().accessed().unwrap(), old);
}

/// A FIFO with no writer must not hang the pin thread (drop joins it).
#[cfg(target_os = "macos")]
#[test]
fn pin_on_fifo_returns_promptly() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("a.vault");
    let c_path = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
    // SAFETY: `c_path` is a valid NUL-terminated path that lives across the call.
    assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);

    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let hooks = ICloudHooks::new();
        hooks.pin(&path);
        drop(hooks);
        let _ = tx.send(());
    });
    rx.recv_timeout(Duration::from_secs(5))
        .expect("pin on a FIFO blocked");
}
