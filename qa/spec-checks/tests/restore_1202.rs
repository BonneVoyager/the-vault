//! 2026-12-02 owner decision (03 §4, §8): a restore is a change made now and wins on every device
//! (`RestoreOutcome::Restamped`), keeps the current password and key, and replaces `vault.bin`
//! verbatim (`Replaced`) only when the current vault cannot be read. Plus `AttachmentsChanged`.
use spec_checks::dev::*;
use spec_checks::*;
use std::io::Read;
use std::path::Path;
use std::time::Duration;
use vault_core::*;
use vault_sync::{RestoreOutcome, SyncError};

fn opens(b: &[u8], pass: &str) -> Option<UnlockedVault> {
    LockedVault::parse(b).ok()?.unlock(&pw(pass)).ok()
}
fn att_bytes(a: &Dev, item: uuid::Uuid, att: uuid::Uuid) -> Option<Vec<u8>> {
    let mut r = a.s.open_attachment(item, att).ok()?;
    let mut v = vec![];
    r.read_to_end(&mut v).ok()?;
    Some(v)
}

/// An ordinary restore is `Restamped`: `vault.bin` no longer equals the backup's bytes, it opens
/// with the current password (and not with the backup's older one after a password change).
#[test]
fn rs10_ordinary_restore_is_restamped_not_verbatim() {
    let d = tempdir();
    let pkg = d.path().join("o.vault");
    let mut a = Dev::create(&pkg);
    let id = a.add_login("first", now_ms());
    a.s.save().unwrap();
    let snap = a.s.backup_now().unwrap();
    a.add_login("second", now_ms());
    a.s.save().unwrap();
    let r = a.s.restore_from(&snap, &pw(PW)).unwrap();
    assert!(
        matches!(
            r,
            RestoreOutcome::Restamped {
                saved: true,
                other_key: false,
                ..
            }
        ),
        "{r:?}"
    );
    let disk = std::fs::read(primary(&pkg)).unwrap();
    assert_ne!(
        disk,
        std::fs::read(&snap).unwrap(),
        "vault.bin equals the backup's bytes"
    );
    let u = opens(&disk, PW).expect("current password opens vault.bin");
    assert!(u.get(id).is_some());
    assert!(
        !u.items().any(|i| i.title == "second"),
        "an item not in the backup is still live"
    );
    assert!(
        u.items_including_deleted()
            .any(|i| i.title == "second" && i.is_trashed()),
        "an item not in the backup goes to the trash"
    );
}

/// A backup from before a key replacement: restored under the current key (`other_key`), the item's
/// attachment stays readable under its current (re-sealed) id and no reference from under the
/// earlier key returns.
#[test]
fn rs11_pre_key_replacement_backup_keeps_attachments_readable() {
    let d = tempdir();
    let pkg = d.path().join("k.vault");
    let mut a = Dev::create(&pkg);
    let item = a.add_login("with file", now_ms());
    let data = b"attachment payload".to_vec();
    let old_att =
        a.s.add_attachment(
            item,
            "f.txt",
            std::io::Cursor::new(data.clone()),
            data.len() as u64,
            now_ms(),
        )
        .unwrap();
    a.s.save().unwrap();
    let snap = a.s.backup_now().unwrap();
    a.s.rotate_key(&pw(PW), None, None, now_ms(), &mut |_| {
        vault_sync::ResealControl::Continue
    })
    .unwrap();
    let new_att = a
        .v()
        .get(item)
        .unwrap()
        .attachments
        .first()
        .map(|x| x.id)
        .expect("attachment after rotation");
    assert_ne!(new_att, old_att, "rotation re-seals under a fresh id");
    let r = a.s.restore_from(&snap, &pw(PW)).unwrap();
    assert!(
        matches!(
            r,
            RestoreOutcome::Restamped {
                other_key: true,
                ..
            }
        ),
        "{r:?}"
    );
    let atts: Vec<uuid::Uuid> = a
        .v()
        .get(item)
        .unwrap()
        .attachments
        .iter()
        .map(|x| x.id)
        .collect();
    assert!(
        !atts.contains(&old_att),
        "a reference from under the earlier key returned: {atts:?}"
    );
    assert_eq!(atts, vec![new_att], "current attachment kept");
    assert_eq!(
        att_bytes(&a, item, new_att),
        Some(data),
        "attachment unreadable after restore"
    );
}

/// New rule (2026-12-02, code review): `Restamped` whenever an unlocked vault exists, even with
/// another vault's file at `vault.bin` (kept byte for byte as an Unsaved copy, never validated in the local
/// folder); `Replaced` (backup bytes verbatim) only for a LOCKED session whose file on disk opens
/// with nothing; a locked session whose password opens only the backup, or a readable file of ours
/// under another password, is refused with `Locked`, nothing changed.
#[test]
fn rs12_replaced_only_when_current_vault_unreadable() {
    let d = tempdir();
    let mut bad = vec![];
    // unlocked + a foreign vault's file at vault.bin
    {
        let pkg = d.path().join("rp.vault");
        let mut a = Dev::create(&pkg);
        a.add_login("kept", now_ms());
        a.s.save().unwrap();
        let snap = a.s.backup_now().unwrap();
        let r = a.s.restore_from(&snap, &pw(PW)).unwrap();
        if !matches!(r, RestoreOutcome::Restamped { .. }) {
            bad.push(format!("readable: {r:?}"));
        }
        let opkg = d.path().join("other.vault");
        let mut o = Dev::create(&opkg);
        o.add_login("theirs", now_ms());
        o.s.save().unwrap();
        let foreign = std::fs::read(primary(&opkg)).unwrap();
        std::fs::write(primary(&pkg), &foreign).unwrap();
        let r = a.s.restore_from(&snap, &pw(PW));
        if !matches!(r, Ok(RestoreOutcome::Restamped { .. })) {
            bad.push(format!("unlocked + foreign file: {r:?}, want Restamped"));
        }
        let disk = std::fs::read(primary(&pkg)).unwrap();
        match opens(&disk, PW) {
            Some(u) if u.items().any(|i| i.title == "kept") => {}
            _ => bad.push("our content not written over the foreign file".into()),
        }
        let kept: Vec<_> = ls(&a.bk())
            .into_iter()
            .filter(|n| std::fs::read(a.bk().join(n)).ok().as_deref() == Some(&foreign[..]))
            .collect();
        if kept.len() != 1 {
            bad.push(format!(
                "foreign bytes preserved {} times in the folder",
                kept.len()
            ));
        } else if a.s.backups().unwrap().iter().any(|b| {
            b.validated
                && b.path
                    .file_name()
                    .is_some_and(|f| f.to_string_lossy() == kept[0])
        }) {
            bad.push("the preserved foreign copy is listed as a validated backup".into());
        }
    }
    // locked + tampered, no verified copy -> Replaced
    {
        let pkg = d.path().join("tp.vault");
        let snap = {
            let mut a = Dev::create(&pkg);
            a.add_login("kept", now_ms());
            a.s.save().unwrap();
            a.s.backup_now().unwrap()
        };
        let mut bytes = std::fs::read(primary(&pkg)).unwrap();
        let n = bytes.len();
        bytes[n - 5] ^= 0xff;
        std::fs::write(primary(&pkg), &bytes).unwrap();
        let mut s = vault_sync::SyncedVault::open(&pkg, uuid::Uuid::new_v4(), hooks()).unwrap();
        s.set_backups_dir(Some(backups_root(&pkg)));
        let r = s.restore_from(&snap, &pw(PW));
        if !matches!(r, Ok(RestoreOutcome::Replaced)) {
            bad.push(format!("locked + tampered: {r:?}, want Replaced"));
        }
        if std::fs::read(primary(&pkg)).unwrap() != std::fs::read(&snap).unwrap() {
            bad.push("Replaced did not write the backup bytes verbatim".into());
        }
    }
    // locked + readable file of ours under another password; the password opens only the backup
    {
        let pkg = d.path().join("lk.vault");
        let mut a = Dev::create(&pkg);
        a.add_login("kept", now_ms());
        a.s.save().unwrap();
        let snap = a.s.backup_now().unwrap();
        a.s.edit(|v| {
            v.change_password(
                &pw(PW),
                &pw("second master Pa55phrase"),
                KdfParams::for_tests(),
                now_ms(),
            )
        })
        .unwrap()
        .unwrap();
        a.s.save().unwrap();
        let _ = a.s.lock();
        let disk = std::fs::read(primary(&pkg)).unwrap();
        let names = ls(&a.bk());
        let r = a.s.restore_from(&snap, &pw(PW));
        if !matches!(r, Err(SyncError::Locked)) {
            bad.push(format!(
                "locked + file under another password: {r:?}, want Locked"
            ));
        }
        if std::fs::read(primary(&pkg)).unwrap() != disk || ls(&a.bk()) != names {
            bad.push("the Locked refusal changed something".into());
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// A refused restore changes nothing (primary bytes, in-memory vault, backups folder): wrong
/// password on a locked session, a newer format on disk, and a backup of another vault.
#[test]
fn rs13_refused_restore_changes_nothing() {
    let d = tempdir();
    let pkg = d.path().join("rf.vault");
    let mut a = Dev::create(&pkg);
    a.add_login("kept", now_ms());
    a.s.save().unwrap();
    let snap = a.s.backup_now().unwrap();
    a.add_login("after", now_ms());
    a.s.save().unwrap();
    let mut bad = vec![];
    // another vault's file in our backups folder (key mismatch / not ours)
    let opkg = d.path().join("other.vault");
    let mut o = Dev::create(&opkg);
    o.add_login("theirs", now_ms());
    o.s.save().unwrap();
    let foreign = a.bk().join("rf-2026-01-01T00-00-00Z.vault.bin");
    std::fs::copy(primary(&opkg), &foreign).unwrap();
    let state = |a: &Dev, pkg: &Path| {
        (
            std::fs::read(primary(pkg)).unwrap(),
            snap_content(a.v()),
            ls(&a.bk()),
        )
    };
    let before = state(&a, &pkg);
    let r = a.s.restore_from(&foreign, &pw(PW));
    if r.is_ok() {
        bad.push(format!("restore of another vault's file accepted: {r:?}"));
    }
    if state(&a, &pkg) != before {
        bad.push("foreign-vault refusal changed something".into());
    }
    // wrong password while locked
    let _ = a.s.lock();
    let disk = std::fs::read(primary(&pkg)).unwrap();
    let names = ls(&a.bk());
    let r = a.s.restore_from(&snap, &pw("wrong password"));
    if r.is_ok() {
        bad.push(format!("wrong password accepted: {r:?}"));
    }
    if std::fs::read(primary(&pkg)).unwrap() != disk || ls(&a.bk()) != names {
        bad.push("wrong-password refusal changed something".into());
    }
    a.s.unlock(&pw(PW)).unwrap();
    // newer format on disk
    let mut newer = std::fs::read(primary(&pkg)).unwrap();
    newer[4..6].copy_from_slice(&(FORMAT_VERSION + 1).to_be_bytes());
    std::fs::write(primary(&pkg), &newer).unwrap();
    let names = ls(&a.bk());
    let r = a.s.restore_from(&snap, &pw(PW));
    if !format!("{r:?}").contains("NewerVersion") {
        bad.push(format!("newer format on disk: {r:?}"));
    }
    if std::fs::read(primary(&pkg)).unwrap() != newer || ls(&a.bk()) != names {
        bad.push("newer-format refusal changed something".into());
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// A backup path outside this vault's own local folder is `NotABackup` and changes nothing: a
/// valid backup copied elsewhere, one in another vault's folder, one in the package.
#[test]
fn rs14_backup_outside_own_folder_refused_and_nothing_changes() {
    let d = tempdir();
    let pkg = d.path().join("ob.vault");
    let mut a = Dev::create(&pkg);
    a.add_login("kept", now_ms());
    a.s.save().unwrap();
    let snap = a.s.backup_now().unwrap();
    a.add_login("after", now_ms());
    a.s.save().unwrap();
    let n = snap.file_name().unwrap().to_owned();
    let mut cands = vec![];
    for dir in [
        d.path().join("elsewhere"),
        backups_root(&pkg).join(uuid::Uuid::new_v4().to_string()),
        pkg.join("backups"),
        pkg.clone(),
    ] {
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::copy(&snap, dir.join(&n)).unwrap();
        cands.push(dir.join(&n));
    }
    let disk = std::fs::read(primary(&pkg)).unwrap();
    let content = snap_content(a.v());
    let names = ls(&a.bk());
    for c in &cands {
        let r = a.s.restore_from(c, &pw(PW));
        assert!(matches!(r, Err(SyncError::NotABackup(_))), "{c:?}: {r:?}");
    }
    assert_eq!(std::fs::read(primary(&pkg)).unwrap(), disk);
    assert_eq!(snap_content(a.v()), content);
    assert_eq!(ls(&a.bk()), names);
}

/// `SyncEvent::AttachmentsChanged`: a blob `attachments/<32 lowercase hex>.bin` appearing in our
/// package while unlocked raises it, and causes no merge and no change to `vault.bin`.
#[test]
fn rs15_blob_arriving_raises_attachments_changed_without_merge() {
    let d = tempdir();
    let pkg = d.path().join("ac.vault");
    let mut a = Dev::create(&pkg);
    a.add_login("x", now_ms());
    a.s.save().unwrap();
    a.s.start_watching().unwrap();
    std::thread::sleep(Duration::from_millis(700));
    a.drain();
    a.seen.clear();
    let disk = std::fs::read(primary(&pkg)).unwrap();
    let blob = pkg
        .join("attachments")
        .join(format!("{}.bin", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(blob.parent().unwrap()).unwrap();
    std::fs::write(&blob, b"late blob").unwrap();
    let got = a.wait_for(8, |e| e.iter().any(|x| x.starts_with("AttachmentsChanged")));
    a.wait_for(1, |_| false);
    assert!(got, "no AttachmentsChanged; events {:?}", a.seen);
    assert!(
        !a.seen
            .iter()
            .any(|e| e.starts_with("Merged") || e.starts_with("ConflictAbsorbed")),
        "a blob caused a merge: {:?}",
        a.seen
    );
    assert_eq!(
        std::fs::read(primary(&pkg)).unwrap(),
        disk,
        "a blob caused a save"
    );
}

/// `Replaced` for a tampered primary with no verified copy: a handle opened on a package whose
/// `vault.bin` was never readable (no session ever verified it) restores the backup verbatim.
#[test]
fn rs16_replaced_for_tampered_primary_without_verified_copy() {
    let d = tempdir();
    let pkg = d.path().join("tp.vault");
    let snap = {
        let mut a = Dev::create(&pkg);
        a.add_login("kept", now_ms());
        a.s.save().unwrap();
        a.s.backup_now().unwrap()
    };
    let mut bytes = std::fs::read(primary(&pkg)).unwrap();
    let n = bytes.len();
    bytes[n - 5] ^= 0xff;
    std::fs::write(primary(&pkg), &bytes).unwrap();
    let mut s = match vault_sync::SyncedVault::open(&pkg, uuid::Uuid::new_v4(), hooks()) {
        Ok(s) => s,
        Err(e) => panic!("open on a tampered primary: {e:?}"),
    };
    s.set_backups_dir(Some(backups_root(&pkg)));
    let r = s.restore_from(&snap, &pw(PW));
    assert!(
        matches!(r, Ok(RestoreOutcome::Replaced)),
        "tampered primary: {r:?}"
    );
    assert_eq!(
        std::fs::read(primary(&pkg)).unwrap(),
        std::fs::read(&snap).unwrap()
    );
}
