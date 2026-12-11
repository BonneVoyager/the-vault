use std::fs;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::Duration;

use uuid::Uuid;
use vault_macos::device_id_in;

/// Runs `device_id_in(dir)` on a thread and fails (instead of hanging the
/// suite) if it does not return within a few seconds.
fn id_with_watchdog(dir: &Path) -> Uuid {
    let dir: PathBuf = dir.to_owned();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(device_id_in(&dir));
    });
    rx.recv_timeout(Duration::from_secs(10))
        .expect("device_id_in blocked")
        .expect("device_id_in failed")
}

fn names(dir: &Path) -> Vec<String> {
    let mut v: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    v.sort();
    v
}

#[test]
fn stable_across_calls_and_mode_0600() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("nested").join("dev.vault.app");
    let a = device_id_in(&dir).unwrap();
    let b = device_id_in(&dir).unwrap();
    assert_eq!(a, b);
    assert_eq!(a.get_version_num(), 4);
    let path = dir.join("device_id");
    let mode = fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    assert_eq!(fs::read_to_string(&path).unwrap(), format!("{a}\n"));
    assert_eq!(names(&dir), ["device_id"]);
}

#[test]
fn existing_id_is_kept() {
    let tmp = tempfile::tempdir().unwrap();
    let id = Uuid::new_v4();
    fs::write(tmp.path().join("device_id"), format!("  {id}\n\n")).unwrap();
    assert_eq!(device_id_in(tmp.path()).unwrap(), id);
}

#[test]
fn garbage_is_ignored_and_left_alone() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("device_id");
    fs::write(&path, b"not a uuid\xff").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();

    let a = device_id_in(tmp.path()).unwrap();
    let b = device_id_in(tmp.path()).unwrap();
    assert_eq!(a, b, "temporary id is stable within the process");
    assert_ne!(a, Uuid::nil());
    assert_eq!(fs::read(&path).unwrap(), b"not a uuid\xff");
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o644
    );
    assert_eq!(names(tmp.path()), ["device_id"]);
}

#[test]
fn oversized_file_is_ignored_and_left_alone() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("device_id");
    let stored = Uuid::new_v4();
    // A valid UUID padded with whitespace to 65 bytes: rejected on size alone.
    let mut body = format!("{stored}\n").into_bytes();
    body.resize(65, b' ');
    fs::write(&path, &body).unwrap();

    let id = device_id_in(tmp.path()).unwrap();
    assert_ne!(id, stored);
    assert_eq!(fs::read(&path).unwrap(), body);

    // 64 bytes is still accepted.
    body.truncate(64);
    fs::write(&path, &body).unwrap();
    assert_eq!(device_id_in(tmp.path()).unwrap(), stored);
}

#[test]
fn fifo_returns_promptly_and_is_left_alone() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("device_id");
    let st = std::process::Command::new("/usr/bin/mkfifo")
        .arg(&path)
        .status()
        .unwrap();
    assert!(st.success());

    let a = id_with_watchdog(tmp.path());
    assert_eq!(a.get_version_num(), 4);
    assert_eq!(id_with_watchdog(tmp.path()), a);
    assert!(fs::symlink_metadata(&path).unwrap().file_type().is_fifo());
    assert_eq!(names(tmp.path()), ["device_id"]);
}

#[test]
fn symlink_is_not_followed_and_left_alone() {
    let tmp = tempfile::tempdir().unwrap();
    let target = tmp.path().join("elsewhere");
    let stored = Uuid::new_v4();
    fs::write(&target, format!("{stored}\n")).unwrap();
    let link = tmp.path().join("device_id");
    std::os::unix::fs::symlink(&target, &link).unwrap();

    let id = id_with_watchdog(tmp.path());
    assert_ne!(id, stored);
    assert_eq!(fs::read_link(&link).unwrap(), target);
    assert_eq!(fs::read_to_string(&target).unwrap(), format!("{stored}\n"));
}

#[test]
fn dangling_symlink_is_left_alone() {
    let tmp = tempfile::tempdir().unwrap();
    let target = tmp.path().join("missing");
    let link = tmp.path().join("device_id");
    std::os::unix::fs::symlink(&target, &link).unwrap();

    id_with_watchdog(tmp.path());
    assert_eq!(fs::read_link(&link).unwrap(), target);
    assert!(!target.exists(), "nothing written through the link");
}

#[test]
fn directory_is_left_alone() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("device_id");
    fs::create_dir(&path).unwrap();
    fs::write(path.join("inside"), b"x").unwrap();

    let a = id_with_watchdog(tmp.path());
    assert_eq!(id_with_watchdog(tmp.path()), a);
    assert!(fs::symlink_metadata(&path).unwrap().is_dir());
    assert_eq!(names(&path), ["inside"]);
    assert_eq!(names(tmp.path()), ["device_id"]);
}

#[test]
fn socket_is_left_alone() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("device_id");
    let _listener = std::os::unix::net::UnixListener::bind(&path).unwrap();

    id_with_watchdog(tmp.path());
    assert!(fs::symlink_metadata(&path).unwrap().file_type().is_socket());
}

#[test]
fn all_bad_entries_share_one_process_id() {
    let a = tempfile::tempdir().unwrap();
    fs::write(a.path().join("device_id"), b"garbage").unwrap();
    let b = tempfile::tempdir().unwrap();
    fs::create_dir(b.path().join("device_id")).unwrap();
    assert_eq!(
        device_id_in(a.path()).unwrap(),
        device_id_in(b.path()).unwrap()
    );
}
