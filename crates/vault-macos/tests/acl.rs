//! `strip_acl` (security scan 2026-12-05 findings 40 and 81).
#![cfg(target_os = "macos")]

use std::fs::{File, OpenOptions};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::process::Command;

use vault_macos::strip_acl;

/// Number of extended ACL entries on `path`, from `ls -led`.
fn acl_entries(path: &Path) -> usize {
    let out = Command::new("/bin/ls")
        .arg("-led")
        .arg(path)
        .output()
        .unwrap();
    assert!(out.status.success(), "ls -led failed");
    let text = String::from_utf8(out.stdout).unwrap();
    let mut lines = text.lines();
    // The mode string ends in `+` for an ACL, but `@` (xattrs) takes precedence,
    // so only the entry lines are counted.
    lines.next().unwrap();
    // Entry lines look like " 0: group:everyone allow read".
    lines
        .filter(|l| {
            l.trim_start()
                .split_once(": ")
                .is_some_and(|(n, _)| n.parse::<u32>().is_ok())
        })
        .count()
}

/// A directory whose ACL hands `everyone allow read` to every new file in it.
fn inheriting_dir(root: &Path) -> std::path::PathBuf {
    let dir = root.join("shared");
    std::fs::create_dir(&dir).unwrap();
    let st = Command::new("/bin/chmod")
        .args(["+a", "everyone allow read,file_inherit"])
        .arg(&dir)
        .status()
        .unwrap();
    assert!(st.success(), "chmod +a failed");
    dir
}

fn create_private(path: &Path) -> File {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap()
}

#[test]
fn inherited_entry_is_removed_and_mode_kept() {
    let root = tempfile::tempdir().unwrap();
    let dir = inheriting_dir(root.path());
    let path = dir.join("export.tmp");
    let file = create_private(&path);
    assert_eq!(acl_entries(&path), 1, "the file should inherit the entry");
    let mode = std::fs::metadata(&path).unwrap().permissions().mode();

    strip_acl(&file).unwrap();
    assert_eq!(acl_entries(&path), 0);
    assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode(), mode);
    // A second call is a no-op.
    strip_acl(&file).unwrap();
    assert_eq!(acl_entries(&path), 0);
}

#[test]
fn file_without_acl_is_noop() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("plain");
    let file = create_private(&path);
    assert_eq!(acl_entries(&path), 0);
    strip_acl(&file).unwrap();
    assert_eq!(acl_entries(&path), 0);
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

#[test]
fn read_only_descriptor_works() {
    let root = tempfile::tempdir().unwrap();
    let dir = inheriting_dir(root.path());
    let path = dir.join("f");
    drop(create_private(&path));
    strip_acl(&File::open(&path).unwrap()).unwrap();
    assert_eq!(acl_entries(&path), 0);
}

/// Inheritance happens at creation only: renaming a file into (or within) an
/// inheriting folder adds no entry, so stripping the temp file before the
/// rename is enough.
#[test]
fn rename_does_not_reapply_inheritance() {
    let root = tempfile::tempdir().unwrap();
    let dir = inheriting_dir(root.path());

    let outside = root.path().join("outside");
    drop(create_private(&outside));
    let moved = dir.join("moved");
    std::fs::rename(&outside, &moved).unwrap();
    assert_eq!(
        acl_entries(&moved),
        0,
        "rename into the folder added an entry"
    );

    let tmp = dir.join("tmp");
    strip_acl(&create_private(&tmp)).unwrap();
    let published = dir.join("published");
    std::fs::rename(&tmp, &published).unwrap();
    assert_eq!(
        acl_entries(&published),
        0,
        "rename within the folder added an entry"
    );
}

/// Manual: on a filesystem without ACL support the file has no ACL, so the read
/// reports none (ENOENT) and the call is a no-op success. Run with
/// `VAULT_NO_ACL_DIR=<mounted FAT/exFAT dir> cargo test -p vault-macos --test acl -- --ignored`.
#[test]
#[ignore = "needs a mounted volume without ACL support"]
fn no_acl_support_reads_as_no_acl_and_is_ok() {
    let dir = std::env::var_os("VAULT_NO_ACL_DIR").expect("set VAULT_NO_ACL_DIR");
    let dir = tempfile::tempdir_in(dir).unwrap();
    let file = create_private(&dir.path().join("f"));
    strip_acl(&file).unwrap();
}

/// Fail closed: an immutable file keeps its inherited entry and the clear
/// fails (EPERM), so `strip_acl` must return Err, never Ok.
#[test]
fn clear_failure_is_error() {
    struct Unlock<'a>(&'a Path);
    impl Drop for Unlock<'_> {
        fn drop(&mut self) {
            let _ = Command::new("/usr/bin/chflags")
                .arg("nouchg")
                .arg(self.0)
                .status();
        }
    }
    let root = tempfile::tempdir().unwrap();
    let dir = inheriting_dir(root.path());
    let path = dir.join("locked");
    let file = create_private(&path);
    let st = Command::new("/usr/bin/chflags")
        .arg("uchg")
        .arg(&path)
        .status()
        .unwrap();
    assert!(st.success(), "chflags uchg failed");
    let _unlock = Unlock(&path);

    assert!(strip_acl(&file).is_err());
    assert_eq!(acl_entries(&path), 1);
}
