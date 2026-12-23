//! Security review 2026-12-04 L-47 (03 §4, §8, §9): one changed byte in `vault.bin` must not leave
//! the vault without a way out. Within a session that verified a copy, a password that fails on
//! `vault.bin` but opens that copy is tampering when the file has the same password slot ids and
//! KDF parameters and no higher key epoch (`CorruptOnDisk`, rewritten); before the rewrite the file
//! is kept as `<name>-<stamp>-damaged[-N].vault.bin` in the local folder (not listed, at most 5,
//! an identical one not duplicated). A fresh process never heals. `restore_from_with(…,
//! ReplaceUnopenable)` keeps a file of this vault that opens with nothing as an Unsaved copy and
//! replaces it with the backup's bytes (`Replaced`); a file that opens is restamped;
//! `restore_from` keeps refusing. Written from the statement; the three one-byte forms are the
//! ones of the report.
use spec_checks::dev::*;
use spec_checks::*;
use std::path::{Path, PathBuf};
use vault_sync::{RestoreMode, RestoreOutcome, SyncError, SyncedVault};

fn opens(b: &[u8]) -> Option<vault_core::UnlockedVault> {
    vault_core::LockedVault::parse(b).ok()?.unlock(&pw(PW)).ok()
}
fn find(hay: &[u8], needle: &[u8]) -> usize {
    hay.windows(needle.len())
        .position(|w| w == needle)
        .expect("needle in file")
}
/// The three one-byte forms.
#[derive(Debug, Clone, Copy)]
enum Form {
    Relabel,
    SlotFlip,
    SlotAndRecordFlip,
}
fn tamper(file: &[u8], form: Form) -> Vec<u8> {
    let mut b = file.to_vec();
    match form {
        Form::Relabel => b[4..6].copy_from_slice(&3u16.to_be_bytes()),
        Form::SlotFlip | Form::SlotAndRecordFlip => {
            let raw = split(file);
            let slots = get(&raw.header, "slots").unwrap().as_array().unwrap();
            let wk = bytes_of(get(&slots[0], "wrapped_key").unwrap());
            let at = find(file, &wk);
            b[at + 3] ^= 0x01;
            if matches!(form, Form::SlotAndRecordFlip) {
                let hlen = u32::from_be_bytes([file[6], file[7], file[8], file[9]]) as usize;
                b[10 + hlen + 60] ^= 0x01;
            }
        }
    }
    assert_ne!(b, file);
    b
}
/// A package with one item, saved, with a backup of that state in the local folder.
fn setup(name: &str) -> (tempfile::TempDir, PathBuf, PathBuf, Vec<u8>) {
    let d = tempdir();
    let pkg = d.path().join(format!("{name}.vault"));
    let snap = {
        let mut a = Dev::create(&pkg);
        a.add_login("kept", now_ms());
        a.s.save().unwrap();
        a.s.backup_now().unwrap()
    };
    let good = std::fs::read(primary(&pkg)).unwrap();
    (d, pkg, snap, good)
}
fn folder_has(dir: &Path, bytes: &[u8]) -> Vec<String> {
    ls(dir)
        .into_iter()
        .filter(|n| std::fs::read(dir.join(n)).ok().as_deref() == Some(bytes))
        .collect()
}

/// Unlocked session: the tampered file is healed or replaced; the end state is a usable vault
/// (vault.bin opens with the password and holds the content) and the tampered bytes are preserved
/// in the local folder (a `-damaged` copy, or the Unsaved copy of `ReplaceUnopenable`), never
/// listed as a validated backup.
fn unlocked_form(form: Form) {
    let (_d, pkg, snap, good) = setup("uf");
    let mut a = Dev::open(&pkg);
    let kept = a.v().items().next().map(|i| i.id).unwrap();
    a.s.start_watching().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(700));
    let bad = tamper(&good, form);
    std::fs::write(primary(&pkg), &bad).unwrap();
    // 1. the session heals by itself on the next save, or a restore replaces the file
    a.add_login("edit while tampered", now_ms());
    let _ = a.s.save();
    a.wait_for(3, |_| false);
    let healed = std::fs::read(primary(&pkg))
        .ok()
        .and_then(|b| opens(&b))
        .is_some();
    let mut how = "healed";
    if !healed {
        let r =
            a.s.restore_from_with(&snap, &pw(PW), RestoreMode::ReplaceUnopenable);
        assert!(
            matches!(
                r,
                Ok(RestoreOutcome::Replaced) | Ok(RestoreOutcome::Restamped { .. })
            ),
            "{form:?}: ReplaceUnopenable: {r:?}"
        );
        how = "ReplaceUnopenable";
    }
    eprintln!("INFO {form:?}: ended by {how}");
    let disk = std::fs::read(primary(&pkg)).unwrap();
    let u = opens(&disk).unwrap_or_else(|| {
        panic!("{form:?}: vault.bin does not open with the password after {how}")
    });
    assert!(u.get(kept).is_some(), "{form:?}: content lost");
    let dir = a.bk();
    let kept_copies = folder_has(&dir, &bad);
    assert!(
        !kept_copies.is_empty(),
        "{form:?}: the unopenable file was not preserved in the local folder: {:?}",
        ls(&dir)
    );
    let listed_valid: Vec<_> =
        a.s.backups()
            .unwrap()
            .into_iter()
            .filter(|b| b.validated && kept_copies.iter().any(|n| b.path.ends_with(n)))
            .collect();
    assert!(
        listed_valid.is_empty(),
        "{form:?}: the unopenable file is listed as a validated backup"
    );
    if how == "healed" {
        assert!(
            kept_copies.iter().any(|n| n.contains("-damaged")),
            "{form:?}: a healed file is kept as -damaged: {kept_copies:?}"
        );
    }
}

/// Form 1: the prefix version relabelled to 3 while unlocked.
///
/// 2026-12-23 (removal of formats 1 to 4, package 7c): retargeted from 03 §3 "An older main file"
/// and 01 §1 "Versions read". Old verdict: "healed" (the session rewrote the file from memory after
/// keeping the relabelled one as `-damaged`; 03 §8 bug hunt N-2). Now a format 5 file labelled 3 is
/// a save block, never damage: it is not rewritten, not kept as `-damaged`, not replaced by a
/// restore (also not with `ReplaceUnopenable`), the session keeps its state, and saving works again
/// when the valid file is back.
#[test]
fn l47_01_version_relabel_while_unlocked_ends_usable_and_preserved() {
    let (_d, pkg, snap, good) = setup("uf");
    let mut a = Dev::open(&pkg);
    let kept = a.v().items().next().map(|i| i.id).unwrap();
    a.s.start_watching().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(700));
    a.drain();
    let bad = tamper(&good, Form::Relabel);
    std::fs::write(primary(&pkg), &bad).unwrap();
    a.add_login("edit while relabelled", now_ms());
    let r = a.s.save();
    a.wait_for(3, |_| false);
    assert!(
        matches!(
            r,
            Err(SyncError::SaveBlocked(
                vault_sync::SaveBlocked::OlderVersion(3)
            ))
        ),
        "save over a file labelled 3: {r:?}"
    );
    assert_eq!(
        std::fs::read(primary(&pkg)).unwrap(),
        bad,
        "the relabelled file was healed or replaced"
    );
    let r =
        a.s.restore_from_with(&snap, &pw(PW), RestoreMode::ReplaceUnopenable);
    assert!(
        matches!(
            r,
            Err(SyncError::SaveBlocked(
                vault_sync::SaveBlocked::OlderVersion(3)
            ))
        ),
        "ReplaceUnopenable over a file labelled 3: {r:?}"
    );
    assert_eq!(std::fs::read(primary(&pkg)).unwrap(), bad);
    let dir = a.bk();
    assert!(
        ls(&dir).iter().all(|n| !n.contains("damaged")),
        "a relabelled file is not damage, no -damaged copy: {:?}",
        ls(&dir)
    );
    assert!(a.v().get(kept).is_some(), "the session lost its content");
    // the right file is put back: the block lifts, the edit is saved
    std::fs::write(primary(&pkg), &good).unwrap();
    let t = std::time::Instant::now();
    while a.s.save_blocked().is_some() && t.elapsed() < std::time::Duration::from_secs(8) {
        a.drain();
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    assert_eq!(a.s.save_blocked(), None, "the block did not lift");
    a.s.save().expect("save once the valid file is back");
    let u = opens(&std::fs::read(primary(&pkg)).unwrap()).expect("opens");
    assert!(u.get(kept).is_some());
    assert!(u.items().any(|i| i.title == "edit while relabelled"));
}
/// Form 3: one bit in the password slot and one in the first record while unlocked.
#[test]
fn l47_02_slot_and_record_flip_while_unlocked_ends_usable_and_preserved() {
    unlocked_form(Form::SlotAndRecordFlip);
}

/// Form 2: one bit in the password slot with the app closed. A fresh process never heals: unlock
/// fails with the correct password and `restore_from` keeps refusing; `ReplaceUnopenable` keeps
/// the file as an Unsaved copy and replaces it with the backup's bytes; the vault then opens.
#[test]
fn l47_03_slot_flip_with_app_closed_replace_unopenable() {
    let (_d, pkg, snap, good) = setup("cf");
    let bad = tamper(&good, Form::SlotFlip);
    std::fs::write(primary(&pkg), &bad).unwrap();
    let mut s = SyncedVault::open(&pkg, uuid::Uuid::new_v4(), hooks()).unwrap();
    s.set_backups_dir(Some(backups_root(&pkg)));
    assert!(
        s.unlock(&pw(PW)).is_err(),
        "the correct password opened a file with a flipped slot byte"
    );
    assert_eq!(
        std::fs::read(primary(&pkg)).unwrap(),
        bad,
        "a fresh process rewrote (healed) the file"
    );
    let r = s.restore_from(&snap, &pw(PW));
    assert!(r.is_err(), "restore_from over an unopenable file: {r:?}");
    assert_eq!(
        std::fs::read(primary(&pkg)).unwrap(),
        bad,
        "refused restore changed the file"
    );
    let r = s.restore_from_with(&snap, &pw(PW), RestoreMode::ReplaceUnopenable);
    assert!(matches!(r, Ok(RestoreOutcome::Replaced)), "{r:?}");
    assert_eq!(
        std::fs::read(primary(&pkg)).unwrap(),
        std::fs::read(&snap).unwrap(),
        "Replaced writes the backup's bytes"
    );
    let dir = s.backups_vault_dir().unwrap();
    let copies = folder_has(&dir, &bad);
    assert_eq!(copies.len(), 1, "the unopenable file kept once: {copies:?}");
    assert!(
        copies[0].contains("unsaved"),
        "kept as an Unsaved copy: {copies:?}"
    );
    s.unlock(&pw(PW))
        .expect("the vault opens after the replacement");
    assert!(s.vault().unwrap().items().any(|i| i.title == "kept"));
}

/// `restore_from` (KeepUnopenable) keeps refusing for the unlocked forms too, and a refused
/// restore changes nothing.
#[test]
fn l47_04_restore_from_keeps_refusing_an_unopenable_file() {
    let (_d, pkg, snap, good) = setup("kr");
    let bad = tamper(&good, Form::SlotFlip);
    std::fs::write(primary(&pkg), &bad).unwrap();
    let mut s = SyncedVault::open(&pkg, uuid::Uuid::new_v4(), hooks()).unwrap();
    s.set_backups_dir(Some(backups_root(&pkg)));
    let names = ls(&backups_root(&pkg).join(s.backups_vault_dir().unwrap().file_name().unwrap()));
    for _ in 0..2 {
        let r = s.restore_from(&snap, &pw(PW));
        assert!(matches!(r, Err(SyncError::Locked) | Err(_)), "{r:?}");
        assert!(r.is_err(), "restore_from replaced an unopenable file");
    }
    assert_eq!(std::fs::read(primary(&pkg)).unwrap(), bad);
    assert_eq!(
        ls(&s.backups_vault_dir().unwrap()),
        names,
        "a refused restore changed the backups folder"
    );
}

/// A file that opens is restamped by `ReplaceUnopenable` (the mode only matters for a file that
/// opens with nothing).
#[test]
fn l47_05_replace_unopenable_restamps_a_file_that_opens() {
    let (_d, pkg, snap, _good) = setup("ro");
    let mut a = Dev::open(&pkg);
    a.add_login("later", now_ms());
    a.s.save().unwrap();
    let r =
        a.s.restore_from_with(&snap, &pw(PW), RestoreMode::ReplaceUnopenable);
    assert!(matches!(r, Ok(RestoreOutcome::Restamped { .. })), "{r:?}");
    assert_ne!(
        std::fs::read(primary(&pkg)).unwrap(),
        std::fs::read(&snap).unwrap(),
        "an openable file must not be replaced verbatim"
    );
}

/// Healing keeps at most 5 damaged copies and does not duplicate an identical one; they are not
/// listed.
#[test]
fn l47_06_damaged_copies_capped_deduplicated_and_unlisted() {
    let (_d, pkg, _snap, good) = setup("dc");
    let mut a = Dev::open(&pkg);
    a.s.start_watching().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(700));
    let dir = a.bk();
    let mut seen_tampers = 0;
    for k in 0..8u8 {
        // a different damage each round (the slot byte, then a trailing-record byte)
        let mut bad = tamper(&good, Form::SlotFlip);
        let n = bad.len();
        bad[n - 1 - k as usize] ^= 0x01;
        std::fs::write(primary(&pkg), &bad).unwrap();
        a.add_login(&format!("edit {k}"), now_ms());
        let _ = a.s.save();
        a.wait_for(2, |_| false);
        if opens(&std::fs::read(primary(&pkg)).unwrap()).is_some() {
            seen_tampers += 1;
        }
    }
    let damaged: Vec<String> = ls(&dir)
        .into_iter()
        .filter(|n| n.contains("-damaged"))
        .collect();
    eprintln!("INFO {seen_tampers} rounds healed; damaged copies {damaged:?}");
    assert!(
        damaged.len() <= 5,
        "more than 5 damaged copies: {damaged:?}"
    );
    // an identical tampered file again is not kept twice
    let bad = tamper(&std::fs::read(primary(&pkg)).unwrap(), Form::SlotFlip);
    for _ in 0..2 {
        std::fs::write(primary(&pkg), &bad).unwrap();
        a.add_login("again", now_ms());
        let _ = a.s.save();
        a.wait_for(2, |_| false);
    }
    assert!(
        folder_has(&dir, &bad).len() <= 1,
        "an identical damaged file kept more than once: {:?}",
        folder_has(&dir, &bad)
    );
    let listed: Vec<_> =
        a.s.backups()
            .unwrap()
            .into_iter()
            .filter(|b| b.path.to_string_lossy().contains("-damaged"))
            .collect();
    assert!(listed.is_empty(), "damaged copies are listed: {listed:?}");
}
