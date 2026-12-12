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

#[test]
fn stale_temp_removed_fresh_temp_and_symlink_left_alone() {
    use std::time::{Duration, SystemTime};
    let tmp = tempfile::tempdir().unwrap();
    let old = SystemTime::now() - Duration::from_secs(11 * 60);

    let stale = tmp.path().join("device_id.tmp-1-stale");
    fs::write(&stale, b"x").unwrap();
    fs::File::options()
        .write(true)
        .open(&stale)
        .unwrap()
        .set_modified(old)
        .unwrap();

    let fresh = tmp.path().join("device_id.tmp-2-fresh");
    fs::write(&fresh, b"y").unwrap();

    // An old target behind a link named like a temp: neither is touched.
    let target = tmp.path().join("target");
    fs::write(&target, b"z").unwrap();
    fs::File::options()
        .write(true)
        .open(&target)
        .unwrap()
        .set_modified(old)
        .unwrap();
    let link = tmp.path().join("device_id.tmp-3-link");
    std::os::unix::fs::symlink(&target, &link).unwrap();

    // An old folder named like a temp is not a regular file either.
    let dir = tmp.path().join("device_id.tmp-4-dir");
    fs::create_dir(&dir).unwrap();

    // Another file of the app with an old mtime is not ours.
    let other = tmp.path().join("settings.json.tmp-5");
    fs::write(&other, b"o").unwrap();
    fs::File::options()
        .write(true)
        .open(&other)
        .unwrap()
        .set_modified(old)
        .unwrap();

    let id = device_id_in(tmp.path()).unwrap();
    assert_eq!(
        fs::read_to_string(tmp.path().join("device_id")).unwrap(),
        format!("{id}\n")
    );
    assert_eq!(
        names(tmp.path()),
        [
            "device_id",
            "device_id.tmp-2-fresh",
            "device_id.tmp-3-link",
            "device_id.tmp-4-dir",
            "settings.json.tmp-5",
            "target",
        ]
    );
    assert_eq!(fs::read_link(&link).unwrap(), target);
    assert_eq!(fs::read(&target).unwrap(), b"z");
    assert_eq!(fs::read(&fresh).unwrap(), b"y");
}

#[test]
fn stale_temps_are_only_swept_when_creating() {
    use std::time::{Duration, SystemTime};
    let tmp = tempfile::tempdir().unwrap();
    let id = Uuid::new_v4();
    fs::write(tmp.path().join("device_id"), format!("{id}\n")).unwrap();
    let stale = tmp.path().join("device_id.tmp-1-stale");
    fs::write(&stale, b"x").unwrap();
    fs::File::options()
        .write(true)
        .open(&stale)
        .unwrap()
        .set_modified(SystemTime::now() - Duration::from_secs(3600))
        .unwrap();
    assert_eq!(device_id_in(tmp.path()).unwrap(), id);
    assert!(stale.exists());
}

#[test]
fn concurrent_first_run_agrees_on_one_id() {
    use std::sync::{Arc, Barrier};
    for _ in 0..40 {
        let tmp = tempfile::tempdir().unwrap();
        let dir = Arc::new(tmp.path().join("dev.vault.app"));
        let barrier = Arc::new(Barrier::new(3));
        let handles: Vec<_> = (0..3)
            .map(|_| {
                let (dir, barrier) = (Arc::clone(&dir), Arc::clone(&barrier));
                std::thread::spawn(move || {
                    barrier.wait();
                    device_id_in(&dir).unwrap()
                })
            })
            .collect();
        let ids: Vec<Uuid> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        assert!(ids.iter().all(|i| *i == ids[0]), "{ids:?}");
        assert_eq!(
            fs::read_to_string(dir.join("device_id")).unwrap(),
            format!("{}\n", ids[0])
        );
        assert_eq!(names(&dir), ["device_id"]);
    }
}

/// Restores a folder's mode on drop so the temp dir can be removed even when an assert fails.
struct RestoreMode(PathBuf, u32);

impl Drop for RestoreMode {
    fn drop(&mut self) {
        let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(self.1));
    }
}

/// "The file could not be created" outcome (04 §1): an Application Support folder that exists
/// but is not writable, with no `device_id` entry. `device_id_in` reports the error; the
/// process-wide resolver (`device_id`, `device_id_is_temporary`) answers with a temporary id.
/// The resolver reads `dirs::data_dir()` once per process, so the second half runs in a child
/// copy of this test binary whose `HOME` is a temp dir; the real Application Support folder is
/// never read or written.
#[test]
fn unwritable_application_support_gives_a_temporary_id_and_creates_nothing() {
    const CHILD: &str = "VAULT_TEST_DEVICE_ID_CHILD";
    if std::env::var_os(CHILD).is_some() {
        let id = vault_macos::device_id();
        let temporary = vault_macos::device_id_is_temporary();
        println!("RESULT id={id} temporary={temporary}");
        return;
    }

    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let support = home.join("Library").join("Application Support");
    fs::create_dir_all(&support).unwrap();
    let _guard = RestoreMode(support.clone(), 0o700);
    fs::set_permissions(&support, fs::Permissions::from_mode(0o500)).unwrap();
    if fs::File::create(support.join("probe")).is_ok() {
        // Running as a user the mode does not bind (root): nothing to prove here.
        let _ = fs::remove_file(support.join("probe"));
        eprintln!("skipped: the folder is writable despite mode 0500");
        return;
    }

    // The direct call: an error, and nothing created.
    let dir = support.join(vault_macos::BUNDLE_ID);
    assert!(device_id_in(&dir).is_err());
    assert!(names(&support).is_empty());

    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "unwritable_application_support_gives_a_temporary_id_and_creates_nothing",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD, "1")
        .env("HOME", &home)
        .env_remove(vault_macos::DEVICE_ID_ENV)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{stdout}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let line = stdout
        .lines()
        .find_map(|l| l.split_once("RESULT ").map(|(_, r)| r))
        .unwrap_or_else(|| panic!("no result line: {stdout}"));
    let (id, rest) = line.split_once(" temporary=").unwrap();
    let id: Uuid = id.strip_prefix("id=").unwrap().parse().unwrap();
    assert_eq!(rest, "true", "the resolver must report a temporary id");
    assert_eq!(id.get_version_num(), 4);
    assert!(names(&support).is_empty(), "nothing is created");
}
