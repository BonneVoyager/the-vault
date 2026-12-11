//! `mark_quarantined` (security review 2026-12-11 L-61). Reads the attribute
//! with `/usr/bin/xattr`; never runs `spctl` or opens the files.
//!
//! Every real mark adds a row to the developer's LaunchServices
//! QuarantineEventsV2 database, so the tests that reach the API are ignored by
//! default; run them with
//! `cargo test -p vault-macos --test quarantine -- --ignored`.
//! The refusal tests return before the API and run by default.

use std::fs;
use std::io;
use std::path::Path;
use std::process::Command;

use vault_macos::{QUARANTINE_AGENT, mark_quarantined, test_quarantine_properties};

/// The raw `com.apple.quarantine` value, or None if absent.
fn quarantine_value(path: &Path) -> Option<String> {
    let out = Command::new("/usr/bin/xattr")
        .args(["-p", "com.apple.quarantine"])
        .arg(path)
        .output()
        .unwrap();
    out.status
        .success()
        .then(|| String::from_utf8(out.stdout).unwrap().trim().to_owned())
}

/// xattr written by LaunchServices: `flags;hex-time;agent;event-uuid`, with the
/// agent field empty on current macOS (the agent lives in the QuarantineEventsV2
/// database), so the agent is checked through the public read-back.
fn assert_vault_mark(path: &Path) {
    let v = quarantine_value(path).expect("com.apple.quarantine present");
    let fields: Vec<&str> = v.split(';').collect();
    assert_eq!(fields.len(), 4, "unexpected value {v:?}");
    let flags = u16::from_str_radix(fields[0], 16).expect("hex flags");
    assert_eq!(flags & 0x0040, 0, "flag 0x0040 set in {v:?}");
    assert!(u32::from_str_radix(fields[1], 16).is_ok(), "time in {v:?}");
    assert_eq!(fields[3].len(), 36, "event id in {v:?}");
    let (ty, agent) = test_quarantine_properties(path).expect("quarantine properties");
    assert_eq!(ty, "LSQuarantineTypeOtherDownload");
    assert_eq!(agent, QUARANTINE_AGENT);
}

#[test]
#[ignore = "writes a row to the LaunchServices quarantine database; run with -- --ignored"]
fn marks_file_with_vault_agent() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("run.command");
    fs::write(&path, b"#!/bin/sh\necho hi\n").unwrap();
    assert_eq!(quarantine_value(&path), None);
    mark_quarantined(&path).unwrap();
    assert_vault_mark(&path);
    assert_eq!(fs::read(&path).unwrap(), b"#!/bin/sh\necho hi\n");
}

#[test]
#[ignore = "writes a row to the LaunchServices quarantine database; run with -- --ignored"]
fn mark_survives_rename() {
    let tmp = tempfile::tempdir().unwrap();
    let tmp_file = tmp.path().join(".save-tmp-123");
    let dest = tmp.path().join("Report.terminal");
    fs::write(&tmp_file, b"x").unwrap();
    mark_quarantined(&tmp_file).unwrap();
    fs::rename(&tmp_file, &dest).unwrap();
    assert_vault_mark(&dest);
}

#[test]
#[ignore = "writes a row to the LaunchServices quarantine database; run with -- --ignored"]
fn already_marked_file_stays_marked() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("a.pdf");
    fs::write(&path, b"%PDF-").unwrap();
    mark_quarantined(&path).unwrap();
    mark_quarantined(&path).unwrap();
    assert_vault_mark(&path);
}

#[test]
fn symlink_is_refused_and_target_untouched() {
    let tmp = tempfile::tempdir().unwrap();
    let target = tmp.path().join("target.txt");
    fs::write(&target, b"x").unwrap();
    let link = tmp.path().join("link.txt");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let e = mark_quarantined(&link).unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
    assert_eq!(quarantine_value(&target), None);
    assert_eq!(quarantine_value(&link), None);
}

#[test]
fn directory_and_missing_are_errors() {
    let tmp = tempfile::tempdir().unwrap();
    let e = mark_quarantined(tmp.path()).unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
    let e = mark_quarantined(&tmp.path().join("nope")).unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::NotFound);
}
