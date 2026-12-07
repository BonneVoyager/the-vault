//! `open_user_file` / `read_user_file_capped` (security scan 2026-12-05 findings 18, 26, 73,
//! 74): a user-picked source file is opened once, non-blocking and without following a final
//! symlink, and only a regular file is accepted; its length and bytes come from that handle.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::mpsc;
use std::time::Duration;

use vault_core::{Item, KdfParams, SecretString, Uuid};
use vault_sync::{NoopHooks, SyncError, SyncedVault, open_user_file, read_user_file_capped};

const NOW: u64 = 1_700_000_000_000;

/// Run `f` on another thread; fail instead of hanging if it does not return promptly.
fn within<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx.recv_timeout(Duration::from_secs(10))
        .expect("did not return promptly")
}

fn refused(r: Result<impl std::fmt::Debug, SyncError>, path: &Path) {
    match r {
        Err(SyncError::NotARegularFile(p)) => assert_eq!(p, path),
        other => panic!("{other:?}"),
    }
}

fn mkfifo(path: &Path) -> bool {
    Path::new("/usr/bin/mkfifo").exists()
        && Command::new("/usr/bin/mkfifo")
            .arg(path)
            .status()
            .is_ok_and(|s| s.success())
}

#[test]
fn regular_file_opens_with_its_length() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("a.txt");
    fs::write(&path, b"hello world").unwrap();
    let (mut file, len) = open_user_file(&path).unwrap();
    assert_eq!(len, 11);
    let mut out = Vec::new();
    file.read_to_end(&mut out).unwrap();
    assert_eq!(out, b"hello world");
    assert_eq!(&**read_user_file_capped(&path, 11).unwrap(), b"hello world");
    // Empty files are regular files too.
    let empty = dir.path().join("empty");
    fs::write(&empty, b"").unwrap();
    assert_eq!(open_user_file(&empty).unwrap().1, 0);
    assert!(read_user_file_capped(&empty, 0).unwrap().is_empty());
}

#[test]
fn fifo_is_refused_promptly() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("pipe");
    if !mkfifo(&path) {
        eprintln!("mkfifo unavailable; skipped");
        return;
    }
    let p = path.clone();
    refused(
        within(move || open_user_file(&p).map(|(_, len)| len)),
        &path,
    );
    let p = path.clone();
    refused(within(move || read_user_file_capped(&p, 1024)), &path);
}

#[test]
fn symlink_is_refused_even_to_a_regular_file() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("real.txt");
    fs::write(&target, b"x").unwrap();
    let link = dir.path().join("link.txt");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    refused(open_user_file(&link).map(|(_, l)| l), &link);
    refused(read_user_file_capped(&link, 10), &link);
}

#[test]
fn directory_device_and_socket_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    refused(open_user_file(dir.path()).map(|(_, l)| l), dir.path());
    let null = Path::new("/dev/null");
    refused(
        within(|| open_user_file(Path::new("/dev/null")).map(|(_, l)| l)),
        null,
    );
    // Unix socket paths are limited to ~104 bytes; the temp dir is short enough on macOS.
    let sock: PathBuf = dir.path().join("s");
    let _listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
    let s = sock.clone();
    refused(within(move || open_user_file(&s).map(|(_, l)| l)), &sock);
}

#[test]
fn missing_file_is_an_io_error() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("none");
    assert!(matches!(
        open_user_file(&path),
        Err(SyncError::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound
    ));
}

#[test]
fn capped_read_refuses_a_larger_file_before_reading() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("big");
    fs::write(&path, vec![7u8; 513]).unwrap();
    match read_user_file_capped(&path, 512) {
        Err(SyncError::FileTooLarge { len, cap, .. }) => assert_eq!((len, cap), (513, 512)),
        other => panic!("{other:?}"),
    }
    // Sparse: refused by the fstat length, nothing allocated or read.
    let huge = dir.path().join("huge");
    fs::File::create(&huge).unwrap().set_len(1 << 40).unwrap();
    assert!(matches!(
        read_user_file_capped(&huge, 512 * 1024),
        Err(SyncError::FileTooLarge { .. })
    ));
    assert_eq!(read_user_file_capped(&path, 513).unwrap().len(), 513);
}

/// Finding 74: once opened, the handle stays the source even if the path is replaced.
#[test]
fn opened_handle_is_the_source_after_the_path_is_replaced() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("pick.txt");
    fs::write(&path, b"chosen").unwrap();
    let (file, len) = open_user_file(&path).unwrap();
    fs::remove_file(&path).unwrap();
    fs::write(&path, b"planted").unwrap();

    let pkg = dir.path().join("t.vault");
    let mut v = SyncedVault::create(
        &pkg,
        &SecretString::new("pw".to_owned()),
        KdfParams::for_tests(),
        Uuid::from_u128(1),
        std::sync::Arc::new(NoopHooks),
    )
    .unwrap();
    let item = Item::new("i", Uuid::nil(), NOW);
    let item_id = item.id;
    v.edit(|vault| vault.insert(item, NOW)).unwrap();
    let id = v
        .add_attachment(item_id, "pick.txt", file, len, NOW + 1)
        .unwrap();
    let mut out = Vec::new();
    v.open_attachment(item_id, id)
        .unwrap()
        .read_to_end(&mut out)
        .unwrap();
    assert_eq!(out, b"chosen");
}

/// Finding 74, the vault-sync part: a reader that yields more or fewer bytes than the
/// declared size leaves no blob, no temp file and no reference.
#[test]
fn add_attachment_with_a_wrong_size_leaves_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let pkg = dir.path().join("t.vault");
    let mut v = SyncedVault::create(
        &pkg,
        &SecretString::new("pw".to_owned()),
        KdfParams::for_tests(),
        Uuid::from_u128(1),
        std::sync::Arc::new(NoopHooks),
    )
    .unwrap();
    let item = Item::new("i", Uuid::nil(), NOW);
    let item_id = item.id;
    v.edit(|vault| vault.insert(item, NOW)).unwrap();
    v.save().unwrap();
    for (data, size) in [(&b"abcd"[..], 3u64), (&b"ab"[..], 3), (&b""[..], 1)] {
        let err = v
            .add_attachment(item_id, "x", data, size, NOW + 1)
            .unwrap_err();
        assert!(matches!(err, SyncError::Attachment(_)), "{err:?}");
    }
    let left: Vec<_> = fs::read_dir(v.attachments_dir())
        .map(|d| d.map(|e| e.unwrap().file_name()).collect())
        .unwrap_or_default();
    assert!(left.is_empty(), "{left:?}");
    assert!(
        v.vault()
            .unwrap()
            .get(item_id)
            .unwrap()
            .attachments
            .is_empty()
    );
    assert!(!v.is_dirty());
}
