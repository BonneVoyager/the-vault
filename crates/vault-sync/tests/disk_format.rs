//! `SyncedVault::disk_format`: the plaintext format label of `vault.bin` as on disk now, read
//! without following a link, without blocking and without a cloud download (03 §2 D-1, §7).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::time::Duration;

use tempfile::TempDir;
use vault_core::{FORMAT_VERSION, Item, KdfParams, SecretString, Uuid};
use vault_sync::{
    CloudError, CloudHooks, DiskFormat, NoopHooks, SyncEvent, SyncedVault, VAULT_FILE_NAME,
};

const NOW: u64 = 1_700_000_000_000;
const DEV_A: Uuid = Uuid::from_u128(0xA);

fn pw() -> SecretString {
    SecretString::new("correct horse battery staple".to_owned())
}

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../vault-core/tests/fixtures")
        .join(name)
}

/// A saved, unlocked vault at the current version (5) with one item.
fn setup_with(hooks: Arc<dyn CloudHooks>) -> (TempDir, PathBuf, SyncedVault) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("test.vault");
    let mut v = SyncedVault::create(&path, &pw(), KdfParams::for_tests(), DEV_A, hooks).unwrap();
    v.set_backups_dir(Some(dir.path().join("local")));
    v.edit(|vault| vault.insert(Item::new("mail", Uuid::nil(), NOW), NOW))
        .unwrap();
    v.save().unwrap();
    (dir, path, v)
}

fn setup() -> (TempDir, PathBuf, SyncedVault) {
    setup_with(Arc::new(NoopHooks))
}

fn bin(path: &Path) -> PathBuf {
    path.join(VAULT_FILE_NAME)
}

/// Replace `vault.bin` with `bytes`.
fn put(path: &Path, bytes: &[u8]) {
    let f = bin(path);
    let _ = fs::remove_file(&f);
    fs::write(&f, bytes).unwrap();
}

/// Call `disk_format` on another thread and fail (instead of hanging) if it does not return.
fn answer_within(v: SyncedVault) -> (SyncedVault, DiskFormat) {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let f = v.disk_format();
        let _ = tx.send((v, f));
    });
    rx.recv_timeout(Duration::from_secs(10))
        .expect("disk_format did not return")
}

/// Sibling at 5 of the test of older versions (package 4e): the current version as created
/// and as a committed format 5 fixture reads, any other label on a format 5 file is reported
/// as read, and exactly the 6-byte prefix is needed.
#[test]
fn current_version_and_other_labels_are_reported_as_read() {
    let (_d, path, v) = setup();
    let own = fs::read(bin(&path)).unwrap();
    assert_eq!(v.disk_format(), DiskFormat::Version(FORMAT_VERSION));
    put(&path, &fs::read(fixture("v5-from-v4-basic.vault")).unwrap());
    assert_eq!(v.disk_format(), DiskFormat::Version(5));

    let mut bytes = own;
    for label in [0u16, 9, FORMAT_VERSION + 1, u16::MAX] {
        bytes[4..6].copy_from_slice(&label.to_be_bytes());
        put(&path, &bytes);
        assert_eq!(v.disk_format(), DiskFormat::Version(label));
    }
    put(&path, b"RVLT\x00\x05");
    assert_eq!(v.disk_format(), DiskFormat::Version(5));
}

#[test]
fn short_empty_and_foreign_files_are_not_a_vault() {
    let (_d, path, v) = setup();
    for bytes in [
        &b""[..],
        b"RVLT",
        b"RVLT\x00",
        b"PK\x03\x04\x00\x04rest",
        b"rvlt\x00\x04",
    ] {
        put(&path, bytes);
        assert_eq!(v.disk_format(), DiskFormat::NotAVault, "{bytes:?}");
    }
}

#[test]
fn missing_link_directory_and_fifo_are_unavailable() {
    let (d, path, v) = setup();
    let real = d.path().join("elsewhere.bin");
    fs::copy(bin(&path), &real).unwrap();

    fs::remove_file(bin(&path)).unwrap();
    assert_eq!(v.disk_format(), DiskFormat::Unavailable, "missing");

    std::os::unix::fs::symlink(&real, bin(&path)).unwrap();
    assert_eq!(v.disk_format(), DiskFormat::Unavailable, "symlink");
    fs::remove_file(bin(&path)).unwrap();

    fs::create_dir(bin(&path)).unwrap();
    assert_eq!(v.disk_format(), DiskFormat::Unavailable, "directory");
    fs::remove_dir(bin(&path)).unwrap();

    let status = Command::new("/usr/bin/mkfifo")
        .arg(bin(&path))
        .status()
        .expect("mkfifo");
    assert!(status.success());
    let (_v, f) = answer_within(v);
    assert_eq!(f, DiskFormat::Unavailable, "fifo");
}

/// Reports every file evicted; counts download requests.
#[derive(Default)]
struct Evicted {
    asked: AtomicUsize,
    downloads: AtomicUsize,
}

impl CloudHooks for Evicted {
    fn is_evicted(&self, _path: &Path) -> bool {
        self.asked.fetch_add(1, Ordering::SeqCst);
        true
    }
    fn ensure_downloaded(&self, _path: &Path, _timeout: Duration) -> Result<(), CloudError> {
        self.downloads.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    fn pin(&self, _path: &Path) {}
}

#[test]
fn evicted_file_is_unavailable_without_a_download() {
    let (_d, path, v) = setup();
    drop(v);
    let hooks = Arc::new(Evicted::default());
    let v = SyncedVault::open(&path, DEV_A, hooks.clone()).unwrap();
    let before = hooks.downloads.load(Ordering::SeqCst);
    let asked = hooks.asked.load(Ordering::SeqCst);
    assert_eq!(v.disk_format(), DiskFormat::Unavailable);
    assert!(hooks.asked.load(Ordering::SeqCst) > asked);
    assert_eq!(hooks.downloads.load(Ordering::SeqCst), before);
}

#[test]
fn every_handle_state_answers_without_side_effects() {
    let (_d, path, mut v) = setup();
    let rx = v.subscribe();

    // Unlocked and dirty.
    v.edit(|vault| vault.insert(Item::new("bank", Uuid::nil(), NOW), NOW))
        .unwrap();
    let blocked = v.save_blocked();
    assert_eq!(v.disk_format(), DiskFormat::Version(FORMAT_VERSION));
    assert!(v.is_dirty());
    assert_eq!(v.save_blocked(), blocked);
    v.save().unwrap();
    assert!(!v.is_dirty());

    // Locked.
    let _ = v.lock();
    assert_eq!(v.disk_format(), DiskFormat::Version(FORMAT_VERSION));
    let _earlier: Vec<SyncEvent> = rx.try_iter().collect();
    assert_eq!(v.disk_format(), DiskFormat::Version(FORMAT_VERSION));
    assert!(
        rx.try_iter().next().is_none(),
        "disk_format emitted an event"
    );
    drop(v);

    // Never unlocked; a relabel on disk shows at once, the handle's own state does not move.
    let mut v = SyncedVault::open(&path, DEV_A, Arc::new(NoopHooks)).unwrap();
    let rx = v.subscribe();
    let lock_file = path.join(".lock");
    let lock_before = fs::symlink_metadata(&lock_file)
        .ok()
        .map(|m| m.modified().unwrap());
    let mut bytes = fs::read(bin(&path)).unwrap();
    bytes[4..6].copy_from_slice(&3u16.to_be_bytes());
    put(&path, &bytes);
    assert_eq!(v.disk_format(), DiskFormat::Version(3));
    assert!(!v.is_dirty());
    assert_eq!(v.save_blocked(), None);
    assert!(rx.try_iter().next().is_none());
    assert_eq!(
        fs::symlink_metadata(&lock_file)
            .ok()
            .map(|m| m.modified().unwrap()),
        lock_before
    );
    // Package 7b: label 3 is a previous format since `MIN_FORMAT_VERSION = 5`. Reading the
    // label changed nothing above; an unlock now opens the copy read at `open` with saving
    // blocked (`OlderVersion(3)`), and the file is never written.
    v.set_backups_dir(Some(path.parent().unwrap().join("local")));
    v.unlock(&pw()).unwrap();
    assert_eq!(
        v.save_blocked(),
        Some(vault_sync::SaveBlocked::OlderVersion(3))
    );
    v.edit(|vault| vault.insert(Item::new("blocked", Uuid::nil(), NOW), NOW))
        .unwrap();
    assert!(v.save().is_err());
    assert_eq!(fs::read(bin(&path)).unwrap(), bytes);
    assert_eq!(v.disk_format(), DiskFormat::Version(3));
    let _ = v.lock();
    // Restore the label and unlock: save works as before (the block lifts on the valid file).
    bytes[4..6].copy_from_slice(&FORMAT_VERSION.to_be_bytes());
    put(&path, &bytes);
    v.unlock(&pw()).unwrap();
    assert_eq!(v.save_blocked(), None);
    v.edit(|vault| vault.insert(Item::new("post", Uuid::nil(), NOW), NOW))
        .unwrap();
    assert!(v.is_dirty());
    v.save().unwrap();
    assert!(!v.is_dirty());
    assert_eq!(v.disk_format(), DiskFormat::Version(FORMAT_VERSION));
}
