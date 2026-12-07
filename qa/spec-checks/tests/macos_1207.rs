//! Bug hunt 2026-12-07, vault-macos library calls that need no GUI, Keychain or Touch ID:
//! 04 §4b `acl::strip_acl` and 04 §4 the iCloud pin (no-follow, never blocking). Written from the
//! spec before reading the source. The pasteboard, panels, Touch ID and the app are not driven here.
//!
//! A passing check shows the behaviour on these inputs only.
#![cfg(target_os = "macos")]
use spec_checks::*;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

fn acl_lines(p: &Path) -> Vec<String> {
    let out = Command::new("ls").arg("-led").arg(p).output().unwrap();
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .skip(1)
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect()
}
fn mode(p: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p).unwrap().permissions().mode() & 0o7777
}

/// 04 §4b: "`acl::strip_acl(file)` removes every ACL entry from an open file ... Through the
/// descriptor only; mode bits unchanged; a file without an ACL is a no-op"; "a file whose ACL
/// cannot be cleared (immutable) is an error with the entry still there" (04 §8 list); "macOS
/// applies inheritance when a file is created, not when it is renamed".
#[test]
fn ma7_01_strip_acl() {
    let d = tempdir();
    let dir = d.path().join("inherit");
    std::fs::create_dir(&dir).unwrap();
    let st = Command::new("chmod")
        .arg("+a")
        .arg("group:everyone allow read,file_inherit")
        .arg(&dir)
        .status()
        .unwrap();
    assert!(st.success(), "chmod +a");
    let mut bad = vec![];
    // inherited entry removed, mode kept
    let p = dir.join("plain.csv");
    {
        use std::os::unix::fs::OpenOptionsExt;
        let f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&p)
            .unwrap();
        let before = acl_lines(&p);
        if before.is_empty() {
            bad.push("setup: the new file did not inherit an ACL entry".into());
        }
        match vault_macos::strip_acl(&f) {
            Ok(()) => {}
            Err(e) => bad.push(format!("strip_acl on an inherited entry: {e}")),
        }
        let after = acl_lines(&p);
        if !after.is_empty() {
            bad.push(format!("entries left: {after:?}"));
        }
        if mode(&p) != 0o600 {
            bad.push(format!("mode changed to {:o}", mode(&p)));
        }
    }
    // no ACL: no-op
    let q = d.path().join("noacl");
    std::fs::write(&q, b"x").unwrap();
    let f = std::fs::File::open(&q).unwrap();
    if let Err(e) = vault_macos::strip_acl(&f) {
        bad.push(format!("file without ACL: {e}"));
    }
    // rename into the inheriting folder does not bring an entry
    let r = dir.join("renamed");
    std::fs::rename(&q, &r).unwrap();
    if !acl_lines(&r).is_empty() {
        bad.push(format!("rename brought entries: {:?}", acl_lines(&r)));
    }
    // immutable file with an entry: error, entry still there
    let im = dir.join("immutable");
    std::fs::write(&im, b"x").unwrap();
    let had = acl_lines(&im);
    Command::new("chflags")
        .arg("uchg")
        .arg(&im)
        .status()
        .unwrap();
    let f = std::fs::File::open(&im).unwrap();
    let res = vault_macos::strip_acl(&f);
    let left = acl_lines(&im);
    Command::new("chflags")
        .arg("nouchg")
        .arg(&im)
        .status()
        .unwrap();
    if !had.is_empty() {
        if res.is_ok() {
            bad.push(format!("immutable file: Ok with entries {left:?}"));
        }
        if left.is_empty() {
            bad.push("immutable file: entries vanished although uchg".into());
        }
    } else {
        eprintln!("INFO immutable case skipped: no inherited entry");
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

fn atime(p: &Path) -> i64 {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(p).unwrap().atime()
}
fn mtime(p: &Path) -> i64 {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(p).unwrap().mtime()
}

/// 04 §4: "The pin never follows a link and never downloads ...: each tick opens the path without
/// following a final symlink and without blocking, goes on only for a regular file after `fstat`,
/// and sets the access time through that descriptor, leaving the modification time alone"; 04 §8
/// "`pin` on a symlink leaves the target's access time unchanged; on a FIFO it returns promptly".
#[test]
fn ma7_02_icloud_pin_no_follow() {
    let d = tempdir();
    let target = d.path().join("target.bin");
    std::fs::write(&target, b"data").unwrap();
    let old = "200001010000";
    Command::new("touch")
        .args(["-a", "-t", old])
        .arg(&target)
        .status()
        .unwrap();
    Command::new("touch")
        .args(["-m", "-t", old])
        .arg(&target)
        .status()
        .unwrap();
    let (a0, m0) = (atime(&target), mtime(&target));
    let link = d.path().join("link.bin");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let hooks = vault_macos::ICloudHooks::default();
    let mut bad = vec![];
    hooks.pin(&link);
    std::thread::sleep(Duration::from_millis(1500));
    if atime(&target) != a0 {
        bad.push("pin through a symlink touched the target's access time".into());
    }
    let fifo = d.path().join("fifo.bin");
    Command::new("mkfifo").arg(&fifo).status().unwrap();
    let t = Instant::now();
    let f2 = fifo.clone();
    let r = with_timeout(5, move || {
        let h = vault_macos::ICloudHooks::default();
        h.pin(&f2);
    });
    if r.is_none() || t.elapsed() > Duration::from_secs(3) {
        bad.push(format!(
            "pin on a FIFO did not return promptly ({:?})",
            t.elapsed()
        ));
    }
    // regular file: access time set (if the first tick runs at once), modification time unchanged
    hooks.pin(&target);
    std::thread::sleep(Duration::from_millis(1500));
    if mtime(&target) != m0 {
        bad.push("pin changed the modification time".into());
    }
    eprintln!(
        "INFO pin on a regular file: atime {} -> {} (a later first tick is allowed)",
        a0,
        atime(&target)
    );
    assert!(bad.is_empty(), "{bad:#?}");
}
