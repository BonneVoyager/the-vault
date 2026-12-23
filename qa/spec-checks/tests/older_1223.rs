//! 2026-12-23 (removal of formats 1 to 4, package 7c): the rule of the switch, written from the
//! sentences of 01 §1 "Versions read", 03 §3 "An older main file", 03 §4 "Backups are not trusted
//! by name", 03 §6 step 1, 05 §2.2 and 00 "Forward compatibility" dated 2026-12-23, before this
//! file was run against the code. Owner decision of 2026-12-22: "We don't need to support old
//! format nor keep legacy code. App will just say previous version is not supported."
//!
//! The rule: this build reads format 5 only. A prefix that says 1 to 4 is refused at parse with the
//! version the file claims; the sync layer never overwrites such a main file (a save block, never
//! damage), and treats a backup, a conflicted copy and a sibling package with such a label as
//! unreadable. A passing check shows the behaviour on these inputs only.
use spec_checks::dev::*;
use spec_checks::*;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;
use uuid::Uuid;
use vault_core::{KdfParams, LockedVault, VaultError};
use vault_sync::{RestoreMode, SaveBlocked, SyncError, SyncedVault};

const OLDER: [u16; 4] = [1, 2, 3, 4];

fn count(seen: &[String], what: &str) -> usize {
    seen.iter().filter(|e| e.starts_with(what)).count()
}
fn with_version(b: &[u8], v: u16) -> Vec<u8> {
    let mut b = b.to_vec();
    b[4..6].copy_from_slice(&v.to_be_bytes());
    b
}
/// Deliver `bytes` at `to` the way a provider does: write elsewhere, then rename into place.
fn deliver(stage: &Path, to: &Path, bytes: &[u8]) {
    let t = stage.join(format!("staged-{}", Uuid::new_v4().simple()));
    std::fs::write(&t, bytes).unwrap();
    std::fs::rename(&t, to).unwrap();
}
fn disk(pkg: &Path) -> Vec<u8> {
    std::fs::read(primary(pkg)).unwrap()
}
fn blocked_older(r: &Result<(), SyncError>, v: u16) -> bool {
    matches!(r, Err(SyncError::SaveBlocked(SaveBlocked::OlderVersion(x))) if *x == v)
}
fn opens(b: &[u8]) -> Option<vault_core::UnlockedVault> {
    LockedVault::parse(b).ok()?.unlock(&pw(PW)).ok()
}
fn has_title(v: &vault_core::UnlockedVault, t: &str) -> bool {
    v.items().any(|i| i.title == t)
}
/// Lets the watcher settle and, in a loop, drains events until `done` or `secs` pass.
fn wait_until(a: &mut Dev, secs: u64, done: impl Fn(&Dev) -> bool) -> bool {
    let t = std::time::Instant::now();
    while t.elapsed() < Duration::from_secs(secs) {
        a.drain();
        if done(a) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    false
}

/// One vault saved with an item "kept" and one valid backup of that state. `good` is the saved
/// file (format 5), `snap` the backup. Not watching, not blocked.
struct Setup {
    _d: tempfile::TempDir,
    stage: tempfile::TempDir,
    pkg: PathBuf,
    a: Dev,
    good: Vec<u8>,
    snap: PathBuf,
}
fn setup() -> Setup {
    let d = tempdir();
    let stage = tempdir();
    let pkg = d.path().join("o.vault");
    let mut a = Dev::create(&pkg);
    a.add_login("kept", now_ms());
    a.s.save().unwrap();
    let snap = a.s.backup_now().unwrap();
    let good = disk(&pkg);
    Setup {
        _d: d,
        stage,
        pkg,
        a,
        good,
        snap,
    }
}
/// The primary replaced by the saved file labelled `v`; the session is told by the next read.
fn relabel_on_disk(s: &Setup, v: u16) -> Vec<u8> {
    let bad = with_version(&s.good, v);
    deliver(s.stage.path(), &primary(&s.pkg), &bad);
    bad
}

// ---------------------------------------------------------------------------------------------
// 01 §1 "Versions read"
// ---------------------------------------------------------------------------------------------

/// 01 §1: "the range the prefix may name is exactly {5}": every other 16-bit label is refused at
/// parse as `UnsupportedVersion(label)` with the label the file claims, and 5 is accepted.
#[test]
fn o01_accepted_range_is_exactly_5_at_the_prefix() {
    let d = tempdir();
    let pkg = d.path().join("r.vault");
    let mut a = Dev::create(&pkg);
    a.add_login("x", now_ms());
    a.s.save().unwrap();
    let good = disk(&pkg);
    assert_eq!(version_of(&good), 5, "a new vault is written as 5");
    let mut bad = vec![];
    for label in 0..=u16::MAX {
        let r = LockedVault::parse(&with_version(&good, label));
        match (label, r) {
            (5, Ok(_)) => {}
            (5, Err(e)) => bad.push(format!("5 refused: {e:?}")),
            (l, Err(VaultError::UnsupportedVersion(x))) if x == l => {}
            (l, other) => bad.push(format!("{l}: {:?}", other.err())),
        }
    }
    assert!(bad.is_empty(), "{}", bad[..bad.len().min(10)].join("\n"));
}

/// 01 §1: the refusal comes "before ... any header or record is read, or any key is derived": a
/// file whose body is garbage but whose prefix says 1 to 4 (or 0, or above 5) is still
/// `UnsupportedVersion(label)`, never `Malformed`/`Truncated` about the rest; the magic and the
/// 10-byte prefix come first (bad magic, a file shorter than the prefix).
#[test]
fn o01b_the_label_is_refused_before_the_rest_is_read() {
    let mut bad = vec![];
    for label in [0u16, 1, 2, 3, 4, 6, 7, 0x0105, 0xFFFF] {
        let mut f = b"RVLT".to_vec();
        f.extend_from_slice(&label.to_be_bytes());
        f.extend_from_slice(&u32::MAX.to_be_bytes()); // a header length nothing could satisfy
        f.extend_from_slice(b"garbage after the prefix");
        match LockedVault::parse(&f) {
            Err(VaultError::UnsupportedVersion(x)) if x == label => {}
            other => bad.push(format!("{label}: {:?}", other.err())),
        }
    }
    let mut f = b"XXXX\x00\x04".to_vec();
    f.extend_from_slice(&[0; 20]);
    if !matches!(LockedVault::parse(&f), Err(VaultError::BadMagic)) {
        bad.push("bad magic is not first".into());
    }
    if !matches!(
        LockedVault::parse(b"RVLT\x00\x04"),
        Err(VaultError::Truncated)
    ) {
        bad.push("a file shorter than the prefix is not Truncated".into());
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// The committed fixtures, with the label each carries in its prefix.
fn fixture_labels() -> Vec<(String, u16)> {
    let mut out = vec![];
    for e in std::fs::read_dir(fixtures_dir()).unwrap() {
        let e = e.unwrap();
        let name = e.file_name().to_string_lossy().into_owned();
        if !name.ends_with(".vault") || !e.path().is_file() {
            continue;
        }
        let b = std::fs::read(e.path()).unwrap();
        if b.len() >= 6 && &b[..4] == b"RVLT" {
            out.push((name, u16::from_be_bytes([b[4], b[5]])));
        }
    }
    out.sort();
    out
}

/// A package directory at `dir/name` holding `bytes` as `vault.bin`.
fn package_with(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
    let pkg = dir.join(name);
    std::fs::create_dir(&pkg).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&pkg, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    std::fs::write(primary(&pkg), bytes).unwrap();
    pkg
}

/// 01 §1: each committed fixture labelled 1 to 4 (found by its version bytes), and the format 5
/// fixtures relabelled to 0 to 4, 6 and 0xFFFF, are refused by the library (`parse`, `open`) with
/// the label the file claims, and nothing is written to the package.
#[test]
fn o02_fixtures_labelled_1_to_4_are_refused_with_their_label_by_the_library() {
    let mut cases: Vec<(String, Vec<u8>, u16)> = vec![];
    let labels = fixture_labels();
    for (name, l) in &labels {
        if (1..=4).contains(l) {
            cases.push((
                name.clone(),
                std::fs::read(fixtures_dir().join(name)).unwrap(),
                *l,
            ));
        }
    }
    eprintln!(
        "INFO committed fixtures labelled 1 to 4: {}",
        cases
            .iter()
            .map(|c| c.0.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    );
    for l in OLDER {
        assert!(
            cases.iter().any(|c| c.2 == l),
            "no committed fixture is labelled {l}; the relabelled rows below still run"
        );
    }
    let v5 = fixture("v5-basic.vault");
    for l in [0u16, 1, 2, 3, 4, 6, 0xFFFF] {
        cases.push((format!("v5-basic relabelled {l}"), with_version(&v5, l), l));
    }
    let d = tempdir();
    let mut bad = vec![];
    for (k, (name, bytes, l)) in cases.iter().enumerate() {
        match LockedVault::parse(bytes) {
            Err(VaultError::UnsupportedVersion(x)) if x == *l => {}
            other => bad.push(format!("{name}: parse {:?}", other.err())),
        }
        let pkg = package_with(d.path(), &format!("p{k}.vault"), bytes);
        let before = ls(&pkg);
        match SyncedVault::open(&pkg, Uuid::new_v4(), hooks()) {
            Err(SyncError::Vault(VaultError::UnsupportedVersion(x))) if x == *l => {}
            Err(e) => bad.push(format!("{name}: open {e:?}")),
            Ok(_) => bad.push(format!("{name}: open succeeded")),
        }
        // every open takes the shared package lock, which creates an empty `.lock` (03 §2)
        let mut after = ls(&pkg);
        after.retain(|n| n != ".lock");
        if std::fs::read(primary(&pkg)).unwrap() != *bytes || after != before {
            bad.push(format!("{name}: the package changed: {after:?}"));
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

fn vault_bin() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/debug/vault")
}
fn run_cli(pkg: &Path, args: &[&str]) -> (i32, String) {
    let out = Command::new(vault_bin())
        .arg("--vault")
        .arg(pkg)
        .args(["--password-env", "QA_MPW"])
        .args(args)
        .env("QA_MPW", "correct horse battery staple")
        .env("VAULT_BACKUPS_DIR", backups_root(pkg))
        .env("VAULT_DEV_KDF", "1")
        .env("VAULT_CLI_SKIP_QUARANTINE_MARK", "1")
        .output()
        .unwrap();
    (
        out.status.code().unwrap_or(-1),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

/// 03 §3 "An older main file" (CLI sentence): every committed fixture labelled 1 to 4 and a format
/// 5 fixture relabelled 1 to 4 make `vault list` print the one line naming the label the file
/// claims and exit 1, with the file unchanged. Needs `cargo build -p vault-cli` first.
#[test]
fn o03_cli_refuses_each_file_labelled_1_to_4_with_its_label() {
    assert!(
        vault_bin().exists(),
        "build the CLI first: cargo build -p vault-cli"
    );
    let d = tempdir();
    let mut cases: Vec<(String, Vec<u8>, u16)> = vec![];
    for (name, l) in fixture_labels() {
        if (1..=4).contains(&l) {
            cases.push((name.clone(), fixture(&name), l));
        }
    }
    let v5 = fixture("v5-basic.vault");
    for l in OLDER {
        cases.push((format!("v5-basic relabelled {l}"), with_version(&v5, l), l));
    }
    let mut bad = vec![];
    for (k, (name, bytes, l)) in cases.iter().enumerate() {
        let pkg = package_with(d.path(), &format!("c{k}.vault"), bytes);
        let (rc, out) = run_cli(&pkg, &["list"]);
        let want = format!("format version {l}, which is no longer supported");
        if rc != 1 || !out.contains(&want) || out.contains("panicked") {
            bad.push(format!("{name}: rc {rc}, output {out:?}"));
        }
        if std::fs::read(primary(&pkg)).unwrap() != *bytes {
            bad.push(format!("{name}: the file changed"));
        }
        let mut held = ls(&pkg);
        held.retain(|n| n != ".lock");
        if held != vec!["vault.bin".to_string()] {
            bad.push(format!("{name}: the package holds {:?}", ls(&pkg)));
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

// ---------------------------------------------------------------------------------------------
// 03 §3 "An older main file": an unlocked device
// ---------------------------------------------------------------------------------------------

/// 03 §3: with a watcher, an older-labelled primary is reported once as
/// `SaveBlocked(OlderVersion(v))` however many events the same bytes fire, without
/// `CorruptOnDisk`; the file is never touched (save, password change, key rotation, every restore
/// path return the block and write nothing); the session keeps its in-memory state; `lock` keeps
/// the unsaved edits aside as an Unsaved copy; the block lifts, and saving works again, when a
/// valid format 5 file of this vault is back. Run for the two ends of 1 to 4.
#[test]
fn o04_older_primary_under_an_unlocked_watching_device() {
    for label in [1u16, 4] {
        let mut s = setup();
        s.a.s.start_watching().unwrap();
        std::thread::sleep(Duration::from_millis(700));
        s.a.drain();
        s.a.seen.clear();
        let bad = relabel_on_disk(&s, label);
        assert!(
            wait_until(&mut s.a, 8, |a| a.s.save_blocked().is_some()),
            "label {label}: no block seen; events {:?}",
            s.a.seen
        );
        // the same bytes again, several times under new mtimes and inodes
        for _ in 0..3 {
            std::thread::sleep(Duration::from_millis(700));
            deliver(s.stage.path(), &primary(&s.pkg), &bad);
        }
        wait_until(&mut s.a, 3, |_| false);
        let want = format!("SaveBlocked(OlderVersion({label}))");
        assert_eq!(
            count(&s.a.seen, &want),
            1,
            "label {label}: reported once; events {:?}",
            s.a.seen
        );
        assert_eq!(
            count(&s.a.seen, "CorruptOnDisk"),
            0,
            "label {label}: not damage"
        );
        assert_eq!(s.a.s.save_blocked(), Some(SaveBlocked::OlderVersion(label)));
        assert!(s.a.v().items().any(|i| i.title == "kept"), "session kept");
        // edits are accepted in memory; every write path refuses
        s.a.add_login("edit while blocked", now_ms());
        let r = s.a.s.save();
        assert!(blocked_older(&r, label), "label {label}: save {r:?}");
        let r =
            s.a.s
                .edit(|v| {
                    v.change_password(
                        &pw(PW),
                        &pw("another password"),
                        KdfParams::for_tests(),
                        now_ms(),
                    )
                })
                .unwrap()
                .map_err(SyncError::from)
                .and_then(|_| s.a.s.save());
        assert!(
            blocked_older(&r, label),
            "label {label}: password change {r:?}"
        );
        let r = s.a.s.rotate_key(&pw(PW), None, None, now_ms(), &mut |_| {
            vault_sync::ResealControl::Continue
        });
        assert!(
            matches!(&r, Err(SyncError::SaveBlocked(SaveBlocked::OlderVersion(x))) if *x == label),
            "label {label}: rotate_key {:?}",
            r.err()
        );
        for mode in [RestoreMode::KeepUnopenable, RestoreMode::ReplaceUnopenable] {
            let r = s.a.s.restore_from_with(&s.snap, &pw(PW), mode);
            assert!(
                matches!(&r, Err(SyncError::SaveBlocked(SaveBlocked::OlderVersion(x))) if *x == label),
                "label {label}: restore {mode:?} {:?}",
                r.err()
            );
        }
        assert_eq!(disk(&s.pkg), bad, "label {label}: the file was written");
        // lock keeps the edits aside and writes nothing to the primary
        let out = s.a.s.lock();
        assert!(
            matches!(out, vault_sync::LockOutcome::Snapshotted(_)),
            "label {label}: lock {out:?}"
        );
        assert_eq!(disk(&s.pkg), bad, "label {label}: lock wrote the file");
        let kept: Vec<_> = ls(&s.a.bk())
            .into_iter()
            .filter(|n| n.contains("unsaved"))
            .collect();
        assert_eq!(kept.len(), 1, "label {label}: one Unsaved copy: {kept:?}");
        let copy = std::fs::read(s.a.bk().join(&kept[0])).unwrap();
        assert!(
            // the session's password was changed above, so the copy opens with the new one
            LockedVault::parse(&copy)
                .ok()
                .and_then(|l| l.unlock(&pw("another password")).ok())
                .is_some_and(|v| has_title(&v, "edit while blocked")),
            "label {label}: the Unsaved copy holds the edit"
        );
        assert_eq!(
            ls(&s.a.bk())
                .iter()
                .filter(|n| n.contains("damaged"))
                .count(),
            0
        );
        // the valid file comes back: the block lifts and saving works
        s.a.s.unlock(&pw(PW)).unwrap();
        s.a.drain();
        deliver(s.stage.path(), &primary(&s.pkg), &s.good);
        assert!(
            wait_until(&mut s.a, 8, |a| a.s.save_blocked().is_none()),
            "label {label}: the block did not lift; events {:?}",
            s.a.seen
        );
        s.a.add_login("after the file came back", now_ms());
        s.a.s.save().unwrap();
        let end = opens(&disk(&s.pkg)).expect("a valid file at the end");
        assert!(has_title(&end, "kept") && has_title(&end, "after the file came back"));
        s.a.s.stop_watching();
    }
}

/// 03 §3, without a watcher, for every label 1 to 4: a save (after an edit), a password change, a
/// key rotation and a restore in both modes return `SaveBlocked(OlderVersion(label))` and leave
/// the bytes alone; the block is reported once as an event and again by each refused save; no
/// `CorruptOnDisk`, no `-damaged` copy; `save_blocked()` stays set across lock and unlock; a valid
/// file back lifts it.
#[test]
fn o05_every_write_path_refuses_every_older_label() {
    for label in OLDER {
        let mut s = setup();
        let bad = relabel_on_disk(&s, label);
        s.a.add_login("edit", now_ms());
        s.a.seen.clear();
        let r = s.a.s.save();
        assert!(blocked_older(&r, label), "{label}: save {r:?}");
        s.a.drain();
        let want = format!("SaveBlocked(OlderVersion({label}))");
        assert!(
            count(&s.a.seen, &want) >= 1,
            "{label}: event {:?}",
            s.a.seen
        );
        assert_eq!(count(&s.a.seen, "CorruptOnDisk"), 0, "{label}: not damage");
        assert_eq!(s.a.s.save_blocked(), Some(SaveBlocked::OlderVersion(label)));
        let r = s.a.s.save();
        assert!(blocked_older(&r, label), "{label}: second save {r:?}");
        let r =
            s.a.s
                .edit(|v| {
                    v.change_password(
                        &pw(PW),
                        &pw("another password"),
                        KdfParams::for_tests(),
                        now_ms(),
                    )
                })
                .unwrap()
                .map_err(SyncError::from)
                .and_then(|_| s.a.s.save());
        assert!(blocked_older(&r, label), "{label}: password change {r:?}");
        let r = s.a.s.rotate_key(&pw(PW), None, None, now_ms(), &mut |_| {
            vault_sync::ResealControl::Continue
        });
        assert!(
            matches!(&r, Err(SyncError::SaveBlocked(SaveBlocked::OlderVersion(x))) if *x == label),
            "{label}: rotate_key {:?}",
            r.err()
        );
        for mode in [RestoreMode::KeepUnopenable, RestoreMode::ReplaceUnopenable] {
            let r = s.a.s.restore_from_with(&s.snap, &pw(PW), mode);
            assert!(
                matches!(&r, Err(SyncError::SaveBlocked(SaveBlocked::OlderVersion(x))) if *x == label),
                "{label}: restore {mode:?} {:?}",
                r.err()
            );
        }
        assert_eq!(disk(&s.pkg), bad, "{label}: the file was written");
        // across lock and unlock the block is still there and the file still untouched
        let out = s.a.s.lock();
        assert!(
            matches!(out, vault_sync::LockOutcome::Snapshotted(_)),
            "{label}: {out:?}"
        );
        assert_eq!(disk(&s.pkg), bad, "{label}: lock wrote the file");
        let un = s.a.s.unlock(&pw(PW));
        eprintln!(
            "INFO {label}: unlock after lock {un:?}; save_blocked {:?}",
            s.a.s.save_blocked()
        );
        if un.is_ok() {
            assert_eq!(
                s.a.s.save_blocked(),
                Some(SaveBlocked::OlderVersion(label)),
                "{label}: an unlock cleared the block over a file that still refuses"
            );
            s.a.add_login("edit after unlock", now_ms());
            let r = s.a.s.save();
            assert!(blocked_older(&r, label), "{label}: save after unlock {r:?}");
        }
        assert_eq!(disk(&s.pkg), bad, "{label}: the file was written");
        assert!(
            !ls(&s.a.bk()).iter().any(|n| n.contains("damaged")),
            "{label}: a -damaged copy was kept: {:?}",
            ls(&s.a.bk())
        );
        // the valid file comes back (a poll-less handle reads it at the next save)
        deliver(s.stage.path(), &primary(&s.pkg), &s.good);
        if un.is_err() {
            s.a.s.unlock(&pw(PW)).unwrap();
        }
        s.a.add_login("after the file came back", now_ms());
        let r = s.a.s.save();
        assert!(
            r.is_ok(),
            "{label}: save after the valid file came back: {r:?}"
        );
        assert_eq!(
            s.a.s.save_blocked(),
            None,
            "{label}: the block outlived the file"
        );
        assert!(opens(&disk(&s.pkg)).is_some_and(|v| has_title(&v, "after the file came back")));
    }
}

/// 03 §3: a LOCKED handle whose primary turns older: restore in both modes is refused with the
/// block and writes nothing (also the unlock card's restore, which is `ReplaceUnopenable` from a
/// locked session); the file is untouched.
#[test]
fn o06_restore_over_an_older_primary_while_locked() {
    for label in [2u16, 4] {
        for mode in [RestoreMode::KeepUnopenable, RestoreMode::ReplaceUnopenable] {
            let mut s = setup();
            let _ = s.a.s.lock();
            let bad = relabel_on_disk(&s, label);
            let before = ls(&s.a.bk());
            let r = s.a.s.restore_from_with(&s.snap, &pw(PW), mode);
            assert!(
                matches!(&r, Err(SyncError::SaveBlocked(SaveBlocked::OlderVersion(x))) if *x == label),
                "{label} {mode:?}: {:?}",
                r.err()
            );
            assert_eq!(disk(&s.pkg), bad, "{label} {mode:?}: the file was written");
            // a refused restore may keep the session's own unsaved state aside (03 §4 Restore),
            // and nothing else in the folder changes
            let after = ls(&s.a.bk());
            assert!(
                before.iter().all(|n| after.contains(n))
                    && after
                        .iter()
                        .all(|n| before.contains(n) || n.contains("unsaved")),
                "{label} {mode:?}: the backups folder changed: {before:?} -> {after:?}"
            );
        }
    }
}

/// 03 §3: a locked handle that reads an older primary at its next unlock never writes it and
/// stays blocked; a valid file arriving while locked lifts the block at the unlock.
#[test]
fn o07_locked_handle_then_older_primary_then_the_valid_file() {
    let mut s = setup();
    let _ = s.a.s.lock();
    let bad = relabel_on_disk(&s, 3);
    let un = s.a.s.unlock(&pw(PW));
    eprintln!(
        "INFO unlock over an older primary: {un:?}; {:?}",
        s.a.s.save_blocked()
    );
    if un.is_ok() {
        assert_eq!(s.a.s.save_blocked(), Some(SaveBlocked::OlderVersion(3)));
        s.a.add_login("edit", now_ms());
        let r = s.a.s.save();
        assert!(blocked_older(&r, 3), "{r:?}");
        let _ = s.a.s.lock();
    }
    assert_eq!(disk(&s.pkg), bad, "the file was written");
    deliver(s.stage.path(), &primary(&s.pkg), &s.good);
    s.a.s
        .unlock(&pw(PW))
        .expect("unlock after the file came back");
    s.a.add_login("later", now_ms());
    s.a.s.save().expect("save after the file came back");
    assert_eq!(s.a.s.save_blocked(), None);
}

/// 01 §1 / 03 §3: "Version 0 stays damage": the same relabelling to 0 takes the corruption path
/// (`CorruptOnDisk`, a `-damaged` copy kept, the vault rewritten by the next save), unlike 1 to 4.
#[test]
fn o08_label_0_is_damage_unlike_1_to_4() {
    let mut s = setup();
    s.a.s.start_watching().unwrap();
    std::thread::sleep(Duration::from_millis(700));
    s.a.drain();
    s.a.seen.clear();
    let bad = relabel_on_disk(&s, 0);
    assert!(wait_until(&mut s.a, 8, |a| count(&a.seen, "CorruptOnDisk") >= 1));
    assert_eq!(count(&s.a.seen, "SaveBlocked"), 0, "{:?}", s.a.seen);
    assert_eq!(s.a.s.save_blocked(), None);
    s.a.add_login("edit", now_ms());
    s.a.s.save().expect("damage is rewritten from the session");
    assert_ne!(disk(&s.pkg), bad);
    assert!(opens(&disk(&s.pkg)).is_some_and(|v| has_title(&v, "edit")));
    let kept = std::fs::read_dir(s.a.bk())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().contains("damaged"))
        .count();
    assert_eq!(kept, 1, "the damaged file is kept once");
}

// ---------------------------------------------------------------------------------------------
// 03 §4 backups
// ---------------------------------------------------------------------------------------------

fn plant(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, bytes).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    p
}

/// The file name of a snapshot taken at unix second `secs` (03 §4: `<name>-<UTC ISO8601 with - for :>`).
fn snap_name(prefix: &str, secs: u64) -> String {
    let out = Command::new("date")
        .args(["-u", "-r", &secs.to_string(), "+%Y-%m-%dT%H-%M-%SZ"])
        .output()
        .unwrap();
    format!(
        "{prefix}-{}.vault.bin",
        String::from_utf8(out.stdout).unwrap().trim()
    )
}

/// 03 §4 "Backups are not trusted by name" (2026-12-23 note): a backup labelled 1 to 4 is never
/// validated (so the app's list, which shows validated entries only, does not show it; `backups()`
/// returns it after every validated entry), `restore_from` refuses it with
/// `UnsupportedVersion(label)` and changes nothing, and it survives retention. Retention is made
/// to prune: 120 genuine past snapshots, four a day for a month, in the weekly tier, among which
/// the relabelled copies sit under the same stamps.
#[test]
fn o09_backups_labelled_1_to_4_are_unvalidated_unrestorable_and_never_pruned() {
    let d = tempdir();
    let pkg = d.path().join("o9.vault");
    let now_s = now_ms() / 1000;
    let mut past = Past::new(now_s - 120 * 86_400);
    let mut valid = vec![];
    for day in (31..=60u64).rev() {
        for h in [0u64, 6, 12, 18] {
            let t = now_s - day * 86_400 + h * 3_600;
            valid.push((snap_name("o9", t), past.at(t), t));
        }
    }
    past.at(now_s);
    let mut a = past.install(&pkg);
    let dir = a.bk();
    for f in ls(&dir) {
        std::fs::remove_file(dir.join(f)).unwrap();
    }
    for (name, bytes, _) in &valid {
        plant(&dir, name, bytes);
    }
    // one relabelled copy per label, under the stamp of a genuine snapshot of the same week
    let mut planted = vec![];
    for (k, label) in OLDER.iter().enumerate() {
        let (_, bytes, t) = &valid[k * 9 + 3];
        let p = plant(&dir, &snap_name("old", *t), &with_version(bytes, *label));
        planted.push((p, with_version(bytes, *label), *label));
    }
    let list = a.s.backups().unwrap();
    let mut bad = vec![];
    for (p, _, label) in &planted {
        match list.iter().find(|b| &b.path == p) {
            Some(b) if b.validated => bad.push(format!("{label}: listed as validated")),
            Some(_) => {}
            None => eprintln!("INFO {label}: not returned by backups() at all"),
        }
    }
    let validated_last = list.iter().rposition(|b| b.validated);
    let unvalidated_first = list.iter().position(|b| !b.validated);
    if let (Some(v), Some(u)) = (validated_last, unvalidated_first)
        && v > u
    {
        bad.push("an unvalidated entry is listed before a validated one".into());
    }
    if !list.iter().any(|b| b.validated) {
        bad.push("no validated entry: the planted snapshots are not plausible".into());
    }
    let primary_before = disk(&pkg);
    for (p, _, label) in &planted {
        let r = a.s.restore_from(p, &pw(PW));
        if !matches!(&r, Err(SyncError::Vault(VaultError::UnsupportedVersion(x))) if x == label) {
            bad.push(format!("{label}: restore_from {:?}", r.err()));
        }
    }
    if disk(&pkg) != primary_before {
        bad.push("a refused restore changed the primary".into());
    }
    // retention runs after every snapshot; `backup_now` ignores the hour
    for _ in 0..2 {
        a.s.backup_now().unwrap();
    }
    let valid_left = valid
        .iter()
        .filter(|(n, _, _)| dir.join(n).exists())
        .count();
    eprintln!(
        "INFO retention pruned {} of the {} valid planted snapshots",
        valid.len() - valid_left,
        valid.len()
    );
    assert!(
        valid_left < valid.len(),
        "retention did not run over the planted names, the survival below proves nothing"
    );
    for (p, bytes, label) in &planted {
        if !p.exists() {
            bad.push(format!("{label}: the planted backup was pruned"));
        } else if std::fs::read(p).unwrap() != *bytes {
            bad.push(format!("{label}: the planted backup changed"));
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// 03 §4 (2026-12-23 note): a backup labelled 1 to 4 "never satisfies the hourly rule" and "never
/// counts as an Unsaved copy that already holds the edits". A copy of the current state, labelled
/// 4 and named like a fresh snapshot / an Unsaved copy, does not stop the next save's snapshot
/// nor `lock`'s own Unsaved copy; the same copies at 5 do (the controls).
#[test]
fn o10_an_older_backup_never_covers() {
    for label in [5u16, 4] {
        // hourly rule: a snapshot made a moment ago, planted under the name of one
        let d = tempdir();
        let pkg = d.path().join("h.vault");
        let mut a = Dev::create(&pkg);
        // no snapshot yet: the first save would otherwise take the one the planted copy stands for
        a.s.set_backup_enabled(false);
        a.add_login("x", now_ms());
        a.s.save().unwrap();
        a.s.set_backup_enabled(true);
        let bytes = disk(&pkg);
        let dir = a.bk();
        assert!(ls(&dir).is_empty(), "no snapshot yet: {:?}", ls(&dir));
        let stamp = {
            // the name of a snapshot taken now: <name>-<UTC ISO8601 with - for :>
            let out = Command::new("date")
                .args(["-u", "+%Y-%m-%dT%H-%M-%SZ"])
                .output()
                .unwrap();
            String::from_utf8(out.stdout).unwrap().trim().to_string()
        };
        let planted = plant(
            &dir,
            &format!("h-{stamp}.vault.bin"),
            &with_version(&bytes, label),
        );
        let before = ls(&dir);
        a.add_login("y", now_ms());
        a.s.save().unwrap();
        let after = ls(&dir);
        let new_snaps = after.len() - before.len();
        if label == 5 {
            assert_eq!(
                new_snaps, 0,
                "control: a valid snapshot of the hour holds off another: {after:?}"
            );
        } else {
            assert!(planted.exists());
            assert!(
                new_snaps >= 1,
                "a copy labelled {label} held off the hourly snapshot: {after:?}"
            );
        }
        // Unsaved copy covering: the live state, planted as an Unsaved copy, then edits that the
        // copy holds, then lock
        let d2 = tempdir();
        let pkg2 = d2.path().join("u.vault");
        let mut b = Dev::create(&pkg2);
        b.add_login("q", now_ms());
        b.s.save().unwrap();
        b.add_login("unsaved edit", now_ms());
        let live = b.v().serialize();
        let dir2 = b.bk();
        let before2 = ls(&dir2);
        plant(
            &dir2,
            "u-2026-12-01T00-00-00Z-unsaved.vault.bin",
            &with_version(&live, label),
        );
        // make the primary refuse the save, so lock has to keep the edit aside
        deliver(d2.path(), &primary(&pkg2), &with_version(&disk(&pkg2), 4));
        let _ = b.s.save();
        let out = b.s.lock();
        let unsaved: Vec<_> = ls(&dir2)
            .into_iter()
            .filter(|n| n.contains("unsaved") && !before2.contains(n))
            .collect();
        eprintln!("INFO label {label}: lock {out:?}; new Unsaved copies {unsaved:?}");
        if label == 5 {
            assert!(
                unsaved.len() == 1,
                "control: only the planted copy at 5 exists besides the one planted: {unsaved:?}"
            );
        } else {
            assert_eq!(
                unsaved.len(),
                2,
                "a copy labelled {label} counted as holding the edits: {unsaved:?}"
            );
        }
    }
}

// ---------------------------------------------------------------------------------------------
// 03 §6 step 1 conflicted copies and siblings
// ---------------------------------------------------------------------------------------------

/// 03 §6 step 1 (2026-12-23): a copy of this vault labelled 1 to 4 is an unreadable copy: reported
/// once, left in place, never merged, never deleted, the primary untouched. Both shapes. The same
/// copy at 5 is merged (control). A copy that carries another item makes "merged" visible.
#[test]
fn o11_conflicted_copy_labelled_older_is_left_in_place() {
    for label in [4u16, 1, 5] {
        for shape in ["per-file", "sibling"] {
            let d = tempdir();
            let pkg = d.path().join("c.vault");
            let mut a = Dev::create(&pkg);
            a.add_login("base", now_ms());
            a.s.save().unwrap();
            // the peer: a copy of the package that gains an item
            let pd = tempdir();
            let peer_pkg = pd.path().join("peer.vault");
            copy_dir(&pkg, &peer_pkg);
            let peer_bytes = {
                let mut p = SyncedVault::open(&peer_pkg, Uuid::new_v4(), hooks()).unwrap();
                p.set_backups_dir(Some(backups_root(&peer_pkg)));
                p.unlock(&pw(PW)).unwrap();
                let dev = Uuid::new_v4();
                p.edit(|v| {
                    v.insert(
                        vault_core::Item::new("from the peer", dev, now_ms()),
                        now_ms(),
                    )
                })
                .unwrap();
                p.save().unwrap();
                let _ = p.lock();
                std::fs::read(primary(&peer_pkg)).unwrap()
            };
            let copy_bytes = with_version(&peer_bytes, label);
            a.s.start_watching().unwrap();
            std::thread::sleep(Duration::from_millis(700));
            a.drain();
            a.seen.clear();
            let primary_before = disk(&pkg);
            let copy_path = if shape == "per-file" {
                let p = pkg.join("vault 2.bin");
                std::fs::write(&p, &copy_bytes).unwrap();
                p
            } else {
                let sib = d.path().join("c 2.vault");
                std::fs::create_dir(&sib).unwrap();
                std::fs::write(sib.join("vault.bin"), &copy_bytes).unwrap();
                sib.join("vault.bin")
            };
            if label == 5 {
                assert!(
                    wait_until(&mut a, 10, |a| has_title(a.v(), "from the peer")),
                    "{shape}: control: the readable copy was not merged; {:?}",
                    a.seen
                );
                continue;
            }
            assert!(
                wait_until(&mut a, 10, |a| count(&a.seen, "UnreadableConflict") >= 1),
                "{label} {shape}: no UnreadableConflict; {:?}",
                a.seen
            );
            wait_until(&mut a, 3, |_| false);
            assert_eq!(
                count(&a.seen, "UnreadableConflict"),
                1,
                "{label} {shape}: reported once; {:?}",
                a.seen
            );
            assert!(
                !has_title(a.v(), "from the peer"),
                "{label} {shape}: merged"
            );
            assert_eq!(
                std::fs::read(&copy_path).unwrap(),
                copy_bytes,
                "{label} {shape}: the copy was changed or deleted"
            );
            assert_eq!(
                disk(&pkg),
                primary_before,
                "{label} {shape}: the primary changed"
            );
            assert_eq!(
                a.s.save_blocked(),
                None,
                "{label} {shape}: a copy is not a save block"
            );
            a.s.stop_watching();
        }
    }
}

// ---------------------------------------------------------------------------------------------
// 03 §3 "An older main file", sentences dated 2026-12-23 (security review W1, W2)
// ---------------------------------------------------------------------------------------------

/// 03 §3: "The size cap does not override the label": a main file one byte past the 64 MiB cap
/// with the magic and a label 1 to 4 or above 5 is the same save block (never damage, never
/// rewritten) and every restore refuses over it; label 5 past the cap stays damage.
#[test]
fn o12_an_oversized_main_file_keeps_its_label() {
    let cap = vault_sync::MAX_VAULT_FILE_SIZE;
    for label in [1u16, 4, 6, 5] {
        let mut s = setup();
        let bad = with_version(&s.good, label);
        let t = s.stage.path().join("big");
        std::fs::write(&t, &bad).unwrap();
        std::fs::File::options()
            .write(true)
            .open(&t)
            .unwrap()
            .set_len(cap + 1)
            .unwrap();
        std::fs::rename(&t, primary(&s.pkg)).unwrap();
        let before = disk(&s.pkg);
        s.a.add_login("edit", now_ms());
        let r = s.a.s.save();
        s.a.drain();
        if label == 5 {
            assert!(r.is_ok(), "label 5 past the cap is damage: {r:?}");
            assert!(count(&s.a.seen, "CorruptOnDisk") >= 1, "{:?}", s.a.seen);
            assert!(opens(&disk(&s.pkg)).is_some_and(|v| has_title(&v, "edit")));
            continue;
        }
        let want = SaveBlocked::for_version(label).unwrap();
        assert!(
            matches!(&r, Err(SyncError::SaveBlocked(b)) if *b == want),
            "{label}: {r:?}"
        );
        assert_eq!(
            count(&s.a.seen, "CorruptOnDisk"),
            0,
            "{label}: {:?}",
            s.a.seen
        );
        for mode in [RestoreMode::KeepUnopenable, RestoreMode::ReplaceUnopenable] {
            let r = s.a.s.restore_from_with(&s.snap, &pw(PW), mode);
            assert!(
                matches!(&r, Err(SyncError::SaveBlocked(b)) if *b == want),
                "{label} {mode:?}: {:?}",
                r.err()
            );
        }
        assert!(disk(&s.pkg) == before, "{label}: the file was written");
    }
}

/// 03 §3: "No attachment blob is written while the main file is in a version this build does
/// not read": with the block set, `add_attachment` returns it and the package gains nothing.
#[test]
fn o13_no_attachment_blob_while_the_main_file_is_unreadable() {
    for label in [3u16, 6] {
        let mut s = setup();
        let item = s.a.v().items().next().unwrap().id;
        relabel_on_disk(&s, label);
        s.a.add_login("edit", now_ms());
        let want = SaveBlocked::for_version(label).unwrap();
        assert!(matches!(s.a.s.save(), Err(SyncError::SaveBlocked(b)) if b == want));
        let before = (ls(&s.pkg), ls(&s.pkg.join("attachments")));
        let r =
            s.a.s
                .add_attachment(item, "a.txt", &b"bytes"[..], 5, now_ms());
        assert!(
            matches!(&r, Err(SyncError::SaveBlocked(b)) if *b == want),
            "{label}: {r:?}"
        );
        assert_eq!(
            (ls(&s.pkg), ls(&s.pkg.join("attachments"))),
            before,
            "{label}"
        );
        assert_eq!(s.a.v().attachment_ids().count(), 0, "{label}");
    }
}
