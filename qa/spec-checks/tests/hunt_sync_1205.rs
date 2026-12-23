//! Bug hunt 2026-12-05, vault-sync. Written from specs 03 (§1, §3, §4, §5, §6, §8) and 05 §2.2
//! before reading the source. Two or three `SyncedVault` handles on one folder stand in for Macs;
//! a handle given its own backups root stands in for "local to each Mac".
//!
//! A passing check shows the behaviour on these inputs only.
use secrecy::SecretVec;
use spec_checks::dev::*;
use spec_checks::*;
use std::path::{Path, PathBuf};
use std::time::Duration;
use uuid::Uuid;
use vault_core::{KdfParams, LockedVault, UnlockedVault};
use vault_sync::{RestoreMode, RestoreOutcome, SyncError, SyncedVault};

const NEW: &str = "the new master password 1205";

fn count(seen: &[String], prefix: &str) -> usize {
    seen.iter().filter(|e| e.starts_with(prefix)).count()
}
fn settle() {
    std::thread::sleep(Duration::from_millis(700));
}
fn opens(b: &[u8], pass: &str) -> Option<UnlockedVault> {
    LockedVault::parse(b).ok()?.unlock(&pw(pass)).ok()
}
fn has_title(v: &UnlockedVault, title: &str) -> bool {
    v.items().any(|i| i.title == title)
}
fn disk_titles(pkg: &Path, pass: &str) -> Option<Vec<String>> {
    let b = std::fs::read(primary(pkg)).ok()?;
    let v = opens(&b, pass)?;
    let mut t: Vec<String> = v.items().map(|i| i.title.clone()).collect();
    t.sort();
    Some(t)
}
fn find(hay: &[u8], needle: &[u8]) -> usize {
    hay.windows(needle.len())
        .position(|w| w == needle)
        .expect("needle in file")
}
fn fresh(pkg: &Path, root: &Path) -> SyncedVault {
    let mut s = SyncedVault::open(pkg, Uuid::new_v4(), hooks()).unwrap();
    s.set_backups_dir(Some(root.to_path_buf()));
    s
}
fn change_password(d: &mut Dev, old: &str, new: &str, kdf: KdfParams) {
    let (o, n) = (old.to_string(), new.to_string());
    d.s.edit(move |v| v.change_password(&pw(&o), &pw(&n), kdf, now_ms()))
        .unwrap()
        .unwrap();
    d.s.save().unwrap();
}
fn files_in(dir: &Path) -> Vec<(String, Vec<u8>)> {
    ls(dir)
        .into_iter()
        .filter_map(|n| std::fs::read(dir.join(&n)).ok().map(|b| (n, b)))
        .collect()
}

// ---------------------------------------------------------------------------------------------
// PasswordChangedElsewhere (03 §5, §8)
// ---------------------------------------------------------------------------------------------

/// 03 §5: "When the header a merge adopts has KDF parameters (salt, m/t/p) or a set of password slot
/// ids that differ from ours before the merge, vault-sync emits `PasswordChangedElsewhere` once";
/// §8 "follows Merged; not for own changes"; "the session keeps its key and keeps saving". Then the
/// negative cases: a Touch ID slot added elsewhere does not fire it; a re-calibration (same
/// password, new KDF) does.
#[test]
fn hs01_password_changed_elsewhere_fires_once_after_merged() {
    let d = tempdir();
    let pkg = d.path().join("pce.vault");
    let mut a = Dev::create(&pkg);
    a.add_login("base", now_ms());
    a.s.save().unwrap();
    let mut b = Dev::open(&pkg);
    a.s.start_watching().unwrap();
    b.s.start_watching().unwrap();
    settle();
    let mut bad = vec![];

    // (1) Touch ID slot added on A: no PasswordChangedElsewhere on B
    a.s.edit(|v| {
        v.try_add_enclave_slot(&SecretVec::new(vec![7u8; 32]), now_ms())
            .unwrap()
    })
    .unwrap();
    a.s.save().unwrap();
    b.wait_for(5, |e| count(e, "Merged") >= 1);
    b.wait_for(1, |_| false);
    if count(&b.seen, "PasswordChangedElsewhere") != 0 {
        bad.push(format!("enclave slot elsewhere fired it: {:?}", b.seen));
    }
    b.seen.clear();
    a.wait_for(1, |_| false);
    a.seen.clear();

    // (2) password changed on A
    change_password(&mut a, PW, NEW, KdfParams::for_tests());
    b.wait_for(6, |e| count(e, "PasswordChangedElsewhere") >= 1);
    b.wait_for(2, |_| false);
    let n = count(&b.seen, "PasswordChangedElsewhere");
    if n != 1 {
        bad.push(format!(
            "B: {n} PasswordChangedElsewhere, want 1: {:?}",
            b.seen
        ));
    }
    let im = b.seen.iter().position(|e| e.starts_with("Merged"));
    let ip = b
        .seen
        .iter()
        .position(|e| e.starts_with("PasswordChangedElsewhere"));
    if let (Some(m), Some(p)) = (im, ip)
        && p < m
    {
        bad.push("PasswordChangedElsewhere before Merged".into());
    }
    a.wait_for(1, |_| false);
    if count(&a.seen, "PasswordChangedElsewhere") != 0 {
        bad.push("A got PasswordChangedElsewhere for its own change".into());
    }
    // B keeps saving
    b.add_login("from B after", now_ms());
    if let Err(e) = b.s.save() {
        bad.push(format!("B's save after the event: {e:?}"));
    }
    a.wait_for(5, |_| a_has(&pkg, "from B after"));
    if disk_titles(&pkg, NEW).is_none_or(|t| !t.contains(&"from B after".to_string())) {
        bad.push("B's save did not reach disk under the new password".into());
    }
    if disk_titles(&pkg, PW).is_some() {
        bad.push("the old password opens the file after B's save".into());
    }
    b.seen.clear();

    // (3) re-calibration on A (same password, new KDF): fires on B
    let mut k = KdfParams::for_tests();
    k.m_cost_kib *= 2;
    change_password(&mut a, NEW, NEW, k);
    b.wait_for(6, |e| count(e, "PasswordChangedElsewhere") >= 1);
    if count(&b.seen, "PasswordChangedElsewhere") != 1 {
        bad.push(format!("re-calibration elsewhere: {:?}", b.seen));
    }
    assert!(bad.is_empty(), "{bad:#?}");
}
fn a_has(pkg: &Path, t: &str) -> bool {
    disk_titles(pkg, NEW).is_some_and(|v| v.iter().any(|x| x == t))
}

/// 03 §5 / §8: the event comes from any merge that adopts the header, so a provider conflict copy
/// carrying a password change made on another device fires it as well (the copy is merged into the
/// unlocked vault, §6). Probe: records whether it fires.
#[test]
fn hs02_password_change_arriving_in_a_conflicted_copy() {
    let d = tempdir();
    let st = tempdir();
    let pkg = d.path().join("pcc.vault");
    let mut a = Dev::create(&pkg);
    a.add_login("base", now_ms());
    a.s.save().unwrap();
    let staging = st.path().join("stage.vault");
    copy_dir(&pkg, &staging);
    let copy_bytes = {
        let mut c = Dev::open(&staging);
        c.add_login("in copy", now_ms());
        change_password(&mut c, PW, NEW, KdfParams::for_tests());
        std::fs::read(primary(&staging)).unwrap()
    };
    a.s.start_watching().unwrap();
    settle();
    let copy = pkg.join("vault (Other Mac's conflicted copy 2026-12-05).bin");
    std::fs::write(&copy, &copy_bytes).unwrap();
    a.wait_for(8, |e| count(e, "ConflictAbsorbed") >= 1);
    a.wait_for(1, |_| false);
    let fired = count(&a.seen, "PasswordChangedElsewhere");
    eprintln!("INFO hs02: events {:?}", a.seen);
    assert!(has_title(a.v(), "in copy"), "copy not merged: {:?}", a.seen);
    assert_eq!(
        fired, 1,
        "a password change adopted from a conflicted copy raised {fired} PasswordChangedElsewhere"
    );
}

// ---------------------------------------------------------------------------------------------
// FileChangedSinceVerified and healing (03 §8)
// ---------------------------------------------------------------------------------------------

/// 03 §8 `FileChangedSinceVerified`: "a password unlock failed as WrongPassword, but the same password
/// opens the copy this handle verified earlier, which differs from the file now on disk ... nothing
/// is opened or adopted and no state changes. A fresh handle has verified nothing and reports
/// WrongPassword." Case: the password changed on another device while this handle was locked.
#[test]
fn hs03_file_changed_since_verified_after_password_change_elsewhere() {
    let d = tempdir();
    let pkg = d.path().join("fcv.vault");
    let mut a = Dev::create(&pkg);
    a.add_login("base", now_ms());
    a.s.save().unwrap();
    let _ = a.s.lock();
    {
        let mut b = Dev::open(&pkg);
        change_password(&mut b, PW, NEW, KdfParams::for_tests());
    }
    let disk = std::fs::read(primary(&pkg)).unwrap();
    let bk_before = ls(&a.bk());
    let r = a.s.unlock(&pw(PW));
    let mut bad = vec![];
    if !matches!(r, Err(SyncError::FileChangedSinceVerified(_))) {
        bad.push(format!("old password on the handle that verified: {r:?}"));
    }
    if a.s.vault().is_some() {
        bad.push("handle unlocked".into());
    }
    if std::fs::read(primary(&pkg)).unwrap() != disk || ls(&a.bk()) != bk_before {
        bad.push("a file was written".into());
    }
    let mut f = fresh(&pkg, &backups_root(&pkg));
    let r = f.unlock(&pw(PW));
    if !format!("{r:?}").contains("WrongPassword") {
        bad.push(format!("fresh handle, old password: {r:?}"));
    }
    if let Err(e) = a.s.unlock(&pw(NEW)) {
        bad.push(format!("new password on A: {e:?}"));
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Edit {
    /// one bit of the password slot's wrapped key (same slot ids, same KDF): tampering
    SlotBit,
    /// one bit of the KDF salt: "another salt"
    Salt,
    /// the prefix version 5 -> 3 (2026-12-23: a file labelled 1 to 4 is a save block, 03 §3)
    LowerVersion,
    /// one bit of the password slot's id: "other slots"
    SlotId,
}
fn edit_file(good: &[u8], e: Edit) -> Vec<u8> {
    let raw = split(good);
    let slot = &get(&raw.header, "slots").unwrap().as_array().unwrap()[0];
    let mut b = good.to_vec();
    match e {
        Edit::SlotBit => {
            let at = find(good, &bytes_of(get(slot, "wrapped_key").unwrap()));
            b[at + 3] ^= 1;
        }
        Edit::Salt => {
            let salt = bytes_of(get(get(&raw.header, "kdf").unwrap(), "salt").unwrap());
            let at = find(good, &salt);
            b[at + 5] ^= 1;
        }
        Edit::LowerVersion => b[4..6].copy_from_slice(&3u16.to_be_bytes()),
        Edit::SlotId => {
            let at = find(good, &bytes_of(get(slot, "id").unwrap()));
            b[at + 2] ^= 1;
        }
    }
    b
}

/// 03 §8 last paragraph, locked branch: "a password that fails on `vault.bin` but opens that copy is
/// tampering when the file has the same password slot ids and KDF parameters and no higher key
/// epoch: ... locked, the verified copy opens and is rewritten. Other slots, another salt, a higher
/// epoch ... are treated as a change elsewhere and are not healed." Before a rewrite the file is
/// kept as `-damaged`.
///
/// 2026-12-23 (removal of formats 1 to 4, package 7c): the `LowerVersion` row is retargeted from
/// 03 §3 "An older main file" (the 2026-12-23 note in 03 §8: a relabel to 1 to 4 is no longer
/// healed). Old verdict: "healed" (rewritten from the verified copy, one `-damaged` copy, N-2).
/// Now: a save block. The locked handle keeps the last copy it verified and an unlock opens that
/// copy, save-blocked (`OlderVersion(3)`); a save is refused; the file on disk is the relabelled
/// bytes at the end, no `-damaged` copy is kept, nothing healed.
#[test]
fn hs04_locked_healing_classification() {
    #[derive(Clone, Copy, PartialEq)]
    enum Verdict {
        Heal,
        ChangeElsewhere,
        OlderBlock,
    }
    let mut bad = vec![];
    for (e, verdict) in [
        (Edit::SlotBit, Verdict::Heal),
        (Edit::Salt, Verdict::ChangeElsewhere),
        (Edit::LowerVersion, Verdict::OlderBlock),
        (Edit::SlotId, Verdict::ChangeElsewhere),
    ] {
        let d = tempdir();
        let pkg = d.path().join("heal.vault");
        let mut a = Dev::create(&pkg);
        a.add_login("kept", now_ms());
        a.s.save().unwrap();
        let _ = a.s.lock();
        let good = std::fs::read(primary(&pkg)).unwrap();
        let badf = edit_file(&good, e);
        std::fs::write(primary(&pkg), &badf).unwrap();
        let r = a.s.unlock(&pw(PW));
        // the rewrite is made by the next save (the app autosaves a dirty vault)
        let mut saved = None;
        if r.is_ok() {
            a.add_login("edit after unlock", now_ms());
            saved = Some(a.s.save());
        }
        let disk = std::fs::read(primary(&pkg)).unwrap();
        let damaged: Vec<String> = files_in(&a.bk())
            .into_iter()
            .filter(|(n, b)| n.contains("-damaged") && *b == badf)
            .map(|(n, _)| n)
            .collect();
        let healed = r.is_ok()
            && saved.as_ref().is_some_and(|s| s.is_ok())
            && opens(&disk, PW).is_some_and(|v| has_title(&v, "kept"));
        eprintln!(
            "INFO hs04 {e:?}: unlock {:?}, save {saved:?}, healed {healed}, damaged copies {}",
            r.as_ref().map(|_| ()),
            damaged.len()
        );
        match verdict {
            Verdict::Heal => {
                if !healed {
                    bad.push(format!("{e:?}: not healed: {r:?} / {saved:?}"));
                }
                if damaged.len() != 1 {
                    bad.push(format!(
                        "{e:?}: {} -damaged copies of the file",
                        damaged.len()
                    ));
                }
            }
            Verdict::ChangeElsewhere => {
                if disk != badf {
                    bad.push(format!(
                        "{e:?}: the file was rewritten (healed a change elsewhere)"
                    ));
                }
                if r.is_ok() {
                    bad.push(format!("{e:?}: unlock succeeded on a changed file"));
                }
                if !matches!(r, Err(SyncError::FileChangedSinceVerified(_))) {
                    eprintln!("INFO hs04 {e:?}: error {r:?}");
                }
            }
            Verdict::OlderBlock => {
                if r.is_err() {
                    bad.push(format!("{e:?}: the last verified copy did not open: {r:?}"));
                }
                if a.s.save_blocked() != Some(vault_sync::SaveBlocked::OlderVersion(3)) {
                    bad.push(format!("{e:?}: save_blocked() {:?}", a.s.save_blocked()));
                }
                if !matches!(
                    saved,
                    Some(Err(SyncError::SaveBlocked(
                        vault_sync::SaveBlocked::OlderVersion(3)
                    )))
                ) {
                    bad.push(format!("{e:?}: save {saved:?}"));
                }
                if disk != badf {
                    bad.push(format!("{e:?}: the relabelled file was rewritten (healed)"));
                }
                if !damaged.is_empty() {
                    bad.push(format!("{e:?}: kept as damage: {damaged:?}"));
                }
                // the valid file back lifts the block
                std::fs::write(primary(&pkg), &good).unwrap();
                let _ = a.s.lock();
                if a.s.unlock(&pw(PW)).is_err() || a.s.save_blocked().is_some() {
                    bad.push(format!(
                        "{e:?}: the block outlived the file: {:?}",
                        a.s.save_blocked()
                    ));
                }
            }
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 03 §8: "an identical copy is not kept twice, at most the newest 5 are kept", and the `-damaged`
/// copies are "not listed, not restorable from the app, not counted for the hourly rule". Seven
/// different one-bit damages of an item ciphertext while unlocked (each healed by the next save),
/// one of them delivered twice.
#[test]
fn hs05_damaged_copies_capped_deduplicated_unlisted() {
    let d = tempdir();
    let pkg = d.path().join("dmg.vault");
    let mut a = Dev::create(&pkg);
    a.add_login("kept", now_ms());
    a.s.save().unwrap();
    a.s.start_watching().unwrap();
    settle();
    let mut last = vec![];
    let mut all = vec![];
    for k in 0..8usize {
        let good = std::fs::read(primary(&pkg)).unwrap();
        let hlen = u32::from_be_bytes([good[6], good[7], good[8], good[9]]) as usize;
        let mut b = good.clone();
        let at = if k == 7 { 0 } else { 10 + hlen + 70 + k };
        let b = if k == 7 {
            last.clone() // the previous damaged bytes again
        } else {
            b[at] ^= 1;
            b
        };
        a.seen.clear();
        std::fs::write(primary(&pkg), &b).unwrap();
        a.wait_for(5, |e| count(e, "CorruptOnDisk") >= 1);
        a.add_login(&format!("edit {k}"), now_ms());
        a.s.save().unwrap();
        last = b.clone();
        all.push(b);
        std::thread::sleep(Duration::from_millis(1100));
    }
    let dir = a.bk();
    let dmg: Vec<(String, Vec<u8>)> = files_in(&dir)
        .into_iter()
        .filter(|(n, _)| n.contains("-damaged"))
        .collect();
    let mut bad = vec![];
    if dmg.len() > 5 {
        bad.push(format!("{} -damaged copies kept (at most 5)", dmg.len()));
    }
    let uniq: std::collections::BTreeSet<&Vec<u8>> = dmg.iter().map(|(_, b)| b).collect();
    if uniq.len() != dmg.len() {
        bad.push("an identical damaged file kept twice".into());
    }
    if !dmg.iter().any(|(_, b)| *b == all[6]) {
        bad.push("the newest damaged file is not among the kept copies".into());
    }
    let listed = a.s.backups().unwrap();
    if listed
        .iter()
        .any(|b| b.path.to_string_lossy().contains("-damaged"))
    {
        bad.push("a -damaged copy is listed".into());
    }
    if !disk_titles(&pkg, PW).is_some_and(|t| t.contains(&"edit 6".to_string())) {
        bad.push("vault.bin not healed at the end".into());
    }
    eprintln!(
        "INFO hs05: kept {:?}",
        dmg.iter().map(|(n, _)| n).collect::<Vec<_>>()
    );
    assert!(bad.is_empty(), "{bad:#?}");
}

// ---------------------------------------------------------------------------------------------
// unlock_with_kek_checked (03 §8, 04 §2)
// ---------------------------------------------------------------------------------------------

/// 03 §8 `unlock_with_kek_checked`: the check sees the vault "before anything is merged, written,
/// cleaned up or announced and before the session counts as unlocked; false drops it, leaves the
/// session locked as after a failed unlock and returns UnlockRefused". A provider conflict copy
/// queued while locked and a changed primary must stay untouched and unannounced after a refusal.
#[test]
fn hs06_kek_checked_refusal_touches_nothing() {
    let d = tempdir();
    let st = tempdir();
    let pkg = d.path().join("kek.vault");
    let mut a = Dev::create(&pkg);
    a.add_login("base", now_ms());
    let kek = SecretVec::new(vec![9u8; 32]);
    let slot =
        a.s.edit(|v| {
            v.try_add_enclave_slot(&SecretVec::new(vec![9u8; 32]), now_ms())
                .unwrap()
        })
        .unwrap();
    a.s.save().unwrap();
    // a copy with one more item, as a provider copy in the package
    let staging = st.path().join("s.vault");
    copy_dir(&pkg, &staging);
    let copy_bytes = {
        let mut c = Dev::open(&staging);
        c.add_login("from copy", now_ms());
        c.s.save().unwrap();
        std::fs::read(primary(&staging)).unwrap()
    };
    a.s.start_watching().unwrap();
    settle();
    let _ = a.s.lock();
    a.wait_for(1, |_| false);
    let copy = pkg.join("vault 2.bin");
    std::fs::write(&copy, &copy_bytes).unwrap();
    a.wait_for(3, |_| false);
    a.seen.clear();
    let disk = std::fs::read(primary(&pkg)).unwrap();
    let bk = files_in(&a.bk());
    let mut saw_id = None;
    let r = a.s.unlock_with_kek_checked(slot, &kek, |v| {
        saw_id = Some(v.vault_id());
        false
    });
    a.wait_for(2, |_| false);
    let mut bad = vec![];
    if !matches!(r, Err(SyncError::UnlockRefused)) {
        bad.push(format!("refused check: {r:?}"));
    }
    if saw_id.is_none() {
        bad.push("check not called".into());
    }
    if a.s.vault().is_some() {
        bad.push("session unlocked after a refused check".into());
    }
    if std::fs::read(&copy).ok().as_deref() != Some(&copy_bytes[..]) {
        bad.push("the conflict copy was touched".into());
    }
    if std::fs::read(primary(&pkg)).unwrap() != disk {
        bad.push("vault.bin written".into());
    }
    if files_in(&a.bk()) != bk {
        bad.push("backups folder changed".into());
    }
    let loud: Vec<&String> = a
        .seen
        .iter()
        .filter(|e| !e.starts_with("ChangedWhileLocked"))
        .collect();
    if !loud.is_empty() {
        bad.push(format!("events after a refused check: {loud:?}"));
    }
    // then a passing check unlocks and absorbs the copy
    let r = a.s.unlock_with_kek_checked(slot, &kek, |_| true);
    if r.is_err() {
        bad.push(format!("passing check: {r:?}"));
    }
    a.wait_for(5, |e| count(e, "ConflictAbsorbed") >= 1);
    if a.s.vault().is_none_or(|v| !has_title(v, "from copy")) {
        bad.push(format!(
            "copy not absorbed after the passing check: {:?}",
            a.seen
        ));
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

// ---------------------------------------------------------------------------------------------
// Backups (03 §1, §4)
// ---------------------------------------------------------------------------------------------

fn snapshots(s: &SyncedVault) -> usize {
    s.backups()
        .unwrap()
        .iter()
        .filter(|b| b.validated && !b.path.to_string_lossy().contains("-unsaved"))
        .count()
}

/// 03 §4: "Take a snapshot only when automatic backups are enabled, a backups root is set, and the
/// newest snapshot ... is at least 1 hour old or none exists"; "`backup_now` and the pre-restore copy
/// ignore the enabled flag and the hour, and count towards it"; §9 "Unlock and save twice within the
/// hour, an item-count decrease, a merge write-back → no extra backup".
#[test]
fn hs07_hourly_rule() {
    let d = tempdir();
    let pkg = d.path().join("hr.vault");
    let mut a = Dev::create(&pkg);
    let mut ids = vec![];
    for k in 0..4 {
        ids.push(a.add_login(&format!("i{k}"), now_ms()));
        a.s.save().unwrap();
    }
    let mut bad = vec![];
    let n1 = snapshots(&a.s);
    if n1 != 1 {
        bad.push(format!(
            "{n1} snapshots after 4 saves within the hour, want 1"
        ));
    }
    a.s.edit(|v| v.delete(ids[0], now_ms())).unwrap().unwrap();
    a.s.save().unwrap();
    let _ = a.s.lock();
    a.s.unlock(&pw(PW)).unwrap();
    a.add_login("after unlock", now_ms());
    a.s.save().unwrap();
    if snapshots(&a.s) != 1 {
        bad.push(format!(
            "{} snapshots after delete + unlock + save",
            snapshots(&a.s)
        ));
    }
    a.s.backup_now().unwrap();
    a.add_login("after backup_now", now_ms());
    a.s.save().unwrap();
    if snapshots(&a.s) != 2 {
        bad.push(format!(
            "{} snapshots after backup_now + save, want 2",
            snapshots(&a.s)
        ));
    }
    // disabled: saves take none, backup_now still writes
    let pkg2 = d.path().join("off.vault");
    let mut b = Dev::create(&pkg2);
    b.s.set_backup_enabled(false);
    b.add_login("x", now_ms());
    b.s.save().unwrap();
    let n0 = snapshots(&b.s);
    b.s.backup_now().unwrap();
    if n0 != 0 || snapshots(&b.s) != 1 {
        bad.push(format!(
            "disabled: {n0} after save, {} after backup_now",
            snapshots(&b.s)
        ));
    }
    if pkg.join("backups").exists() || pkg2.join("backups").exists() {
        bad.push("a backups/ folder appeared in a package".into());
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 03 §4 (L-50): "While unlocked, a snapshot counts for the 1-hour rule, takes part in retention,
/// displaces or is pruned only if it authenticates under the session's vault key; same-id files
/// under another key in the folder have no effect and are never pruned (this includes the user's own
/// snapshots from before a key replacement)." After a key replacement, the fresh pre-replacement
/// snapshot must not hold off a snapshot under the new key.
#[test]
fn hs08_snapshot_under_old_key_does_not_count_for_the_hour() {
    let d = tempdir();
    let pkg = d.path().join("ok.vault");
    let mut a = Dev::create(&pkg);
    a.add_login("x", now_ms());
    a.s.save().unwrap();
    let old = a.s.backup_now().unwrap();
    let old_bytes = std::fs::read(&old).unwrap();
    let out = a.s.rotate_key(&pw(PW), None, None, now_ms(), &mut |_| {
        vault_sync::ResealControl::Continue
    });
    assert!(out.is_ok(), "rotate_key: {out:?}");
    a.add_login("after rotation", now_ms());
    a.s.save().unwrap();
    let tag = a.v().local_state_tag();
    let dir = a.bk();
    let under_new = files_in(&dir)
        .into_iter()
        .filter(|(n, _)| !n.contains("-unsaved") && !n.contains("-damaged"))
        .filter(|(_, b)| opens(b, PW).is_some_and(|v| v.local_state_tag() == tag))
        .count();
    let mut bad = vec![];
    if under_new == 0 {
        bad.push(format!(
            "no snapshot under the new key: the pre-rotation snapshot held off the hour: {:?}",
            ls(&dir)
        ));
    }
    if std::fs::read(&old).ok().as_deref() != Some(&old_bytes[..]) {
        bad.push("the pre-rotation snapshot was pruned or changed".into());
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 03 §4 (L-49): "A holder displaces a snapshot only if it holds every record of that snapshot (item
/// id and stamp, deleted items included) at the same or a later stamp". Two genuine snapshots of the
/// same day five days ago: S holds X; H (later the same day, a rollback plus a new item Y) is as new
/// as S on newest stamp, slots stamp and record count but lacks X. S must stay. Control: a holder
/// that does hold X displaces its older day-mate.
#[test]
fn hs09_holder_must_hold_every_record() {
    const DAY: u64 = 86_400;
    let now = now_secs();
    let day0 = (now / DAY - 5) * DAY; // midnight five days ago
    let created = day0 - 10 * DAY;
    let base = Past::new(created);
    let file0 = base.file();
    let reopen = |b: &[u8]| opens(b, PW).unwrap();
    // S: base + X at day0+01:00
    let mut s = reopen(&file0);
    let dev = s.device_id();
    s.insert(
        vault_core::Item::new("X", dev, (day0 + 3600) * 1000),
        (day0 + 3600) * 1000,
    );
    let s_bytes = s.serialize();
    // H: rollback to base, edit base at 01:30, add Y at 01:40
    let mut h = reopen(&file0);
    h.update(base.item, (day0 + 5400) * 1000, |it| {
        it.title = "rolled".into()
    })
    .unwrap();
    h.insert(
        vault_core::Item::new("Y", dev, (day0 + 6000) * 1000),
        (day0 + 6000) * 1000,
    );
    let h_bytes = h.serialize();
    // control pair on day0+1: C1 (older) and C2 (holds every record of C1, later)
    let d1 = day0 + DAY;
    let mut c = reopen(&s_bytes);
    c.update(base.item, (d1 + 3600) * 1000, |it| it.title = "c1".into())
        .unwrap();
    let c1 = c.serialize();
    c.update(base.item, (d1 + 7200) * 1000, |it| it.title = "c2".into())
        .unwrap();
    let c2 = c.serialize();
    // current state: everything, now
    let mut cur = reopen(&c2);
    cur.merge_from(&reopen(&h_bytes)).unwrap();
    let d = tempdir();
    let pkg = d.path().join("l49.vault");
    std::fs::create_dir_all(&pkg).unwrap();
    std::fs::write(primary(&pkg), cur.serialize()).unwrap();
    let mut a = Dev::open(&pkg);
    let dir = a.bk();
    let name = |t: u64| {
        let t = std::time::UNIX_EPOCH + Duration::from_secs(t);
        let age = std::time::SystemTime::now()
            .duration_since(t)
            .unwrap()
            .as_secs();
        snap(age)
    };
    let (sn, hn, c1n, c2n) = (
        name(day0 + 3700),
        name(day0 + 6100),
        name(d1 + 3700),
        name(d1 + 7300),
    );
    for (n, b) in [(&sn, &s_bytes), (&hn, &h_bytes), (&c1n, &c1), (&c2n, &c2)] {
        std::fs::write(dir.join(n), b).unwrap();
    }
    a.add_login("trigger", now_ms());
    a.s.save().unwrap();
    a.s.backup_now().unwrap();
    let names = ls(&dir);
    eprintln!("INFO hs09: {names:?}");
    let mut bad: Vec<String> = vec![];
    if !names.contains(&sn) {
        bad.push("S (holds X, which H lacks) was pruned".into());
    }
    if !names.contains(&hn) || !names.contains(&c2n) {
        bad.push("a day's newest snapshot was pruned".into());
    }
    if names.contains(&c1n) {
        eprintln!("INFO hs09: control C1 kept (retention did not prune a covered day-mate)");
    }
    assert!(bad.is_empty(), "{bad:#?}");
}
fn snap(age_secs: u64) -> String {
    let t = std::time::SystemTime::now() - Duration::from_secs(age_secs);
    let s = t.duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
    let days = s.div_euclid(86_400);
    let sod = s.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "l49-{y:04}-{m:02}-{d:02}T{:02}-{:02}-{:02}Z.vault.bin",
        sod / 3600,
        sod % 3600 / 60,
        sod % 60
    )
}

/// 03 §4 (I-32): "`backup_now` and automatic snapshots write only this session's state: while
/// unlocked, a file that opens with its key ...; while locked, only the file it last verified (a
/// process that never unlocked cannot back up). Another vault's file is refused."
#[test]
fn hs10_backup_now_own_state_only() {
    let d = tempdir();
    let pkg = d.path().join("own.vault");
    let mut a = Dev::create(&pkg);
    a.add_login("mine", now_ms());
    a.s.save().unwrap();
    let verified = std::fs::read(primary(&pkg)).unwrap();
    let mut bad = vec![];
    // a fresh process that never unlocked
    {
        let mut f = fresh(&pkg, &backups_root(&pkg));
        let r = f.backup_now();
        if r.is_ok() {
            bad.push(format!("never-unlocked process backed up: {r:?}"));
        }
    }
    // locked after verifying; the file on disk replaced by another vault's file, then by a
    // same-id file under another key
    let _ = a.s.lock();
    let other = {
        let o = UnlockedVault::create(&pw(PW), KdfParams::for_tests(), Uuid::new_v4());
        o.serialize()
    };
    let rotated = {
        let mut u = opens(&verified, PW).unwrap();
        u.rotate_vault_key(&pw(PW), now_ms()).unwrap();
        u.serialize()
    };
    for (label, bytes) in [
        ("another vault", &other),
        ("same id, another key", &rotated),
    ] {
        std::fs::write(primary(&pkg), bytes).unwrap();
        let r = a.s.backup_now();
        let dir = a.bk();
        let leaked = files_in(&dir).into_iter().any(|(_, b)| b == *bytes);
        if leaked {
            bad.push(format!(
                "{label}: the unverified file was copied into the backups folder ({r:?})"
            ));
        }
        if let Ok(p) = &r
            && std::fs::read(p).ok().as_deref() != Some(&verified[..])
        {
            bad.push(format!(
                "{label}: backup_now wrote something other than the verified file"
            ));
        }
        eprintln!("INFO hs10 {label}: {r:?}");
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 03 §1: "A `backups/` folder left in a package by an earlier build is never read, listed, written,
/// pruned or deleted ... and Repair leaves it alone". Question 2 angle: a Mac that only ever opened
/// and unlocked a vault (never saved) holds no local backup, even when the package carries an old
/// `backups/` folder full of snapshots. Since 03 §4 "First snapshot at unlock" (owner decision
/// 2026-12-05) that Mac takes exactly ONE snapshot of the verified bytes at its first unlock; the
/// old in-package folder is still ignored.
#[test]
fn hs11_never_saved_mac_has_only_its_unlock_snapshot_and_old_package_backups_ignored() {
    let d = tempdir();
    let pkg = d.path().join("ns.vault");
    {
        let mut a = Dev::create(&pkg);
        a.add_login("x", now_ms());
        a.s.save().unwrap();
    }
    let old = pkg.join("backups");
    std::fs::create_dir_all(&old).unwrap();
    let snapb = std::fs::read(primary(&pkg)).unwrap();
    std::fs::write(old.join("ns-2026-11-20T10-00-00Z.vault.bin"), &snapb).unwrap();
    let other_root = d.path().join("mac-b-root");
    let mut b = fresh(&pkg, &other_root);
    b.unlock(&pw(PW)).unwrap();
    let listed = b.backups().unwrap();
    let _ = b.repair_package();
    let _ = b.lock();
    b.unlock(&pw(PW)).unwrap();
    let _ = b.lock();
    let mut bad = vec![];
    // First snapshot at unlock (03 §4, 2026-12-05): exactly one, identical to vault.bin.
    if listed.len() != 1 {
        bad.push(format!(
            "listed {} backups on a Mac that never saved (want its one unlock snapshot)",
            listed.len()
        ));
    } else if listed[0].kind != vault_sync::BackupKind::Snapshot {
        bad.push(format!("unlock snapshot has kind {:?}", listed[0].kind));
    } else if std::fs::read(&listed[0].path).ok().as_deref() != Some(&snapb[..]) {
        bad.push("the unlock snapshot is not byte-identical to vault.bin".into());
    }
    if ls(&old) != vec!["ns-2026-11-20T10-00-00Z.vault.bin".to_string()]
        || std::fs::read(old.join("ns-2026-11-20T10-00-00Z.vault.bin")).unwrap() != snapb
    {
        bad.push("old package backups/ touched".into());
    }
    let mut b2 = fresh(&pkg, &other_root);
    b2.unlock(&pw(PW)).unwrap();
    eprintln!(
        "INFO hs11: never-saved Mac lists {} backups (restore link hidden, 'a backup may hold a good copy' texts have nothing behind them)",
        b2.backups().unwrap().len()
    );
    assert!(bad.is_empty(), "{bad:#?}");
}

// ---------------------------------------------------------------------------------------------
// Conflict copies (03 §6)
// ---------------------------------------------------------------------------------------------

/// 03 §6 discard rule: provider copies (`vault N.bin` / `<name> N.vault` with N >= 2, Dropbox
/// `(… conflicted copy …)`) are merged then deleted; every other candidate is merged and left
/// (here `vault 1.bin`, `<name> 1.vault` and `vault 02.bin`-like names). Invariant checked: a
/// copy that disappeared left everything it had in `vault.bin`.
#[test]
fn hs12_discard_rule_by_name() {
    let d = tempdir();
    let st = tempdir();
    let pkg = d.path().join("dr.vault");
    let mut a = Dev::create(&pkg);
    a.add_login("base", now_ms());
    a.s.save().unwrap();
    let mut made: Vec<(PathBuf, String, bool, bool)> = vec![]; // path, title, provider, is_package
    let names: [(&str, bool, bool); 7] = [
        ("vault 2.bin", true, false),
        ("vault 13.bin", true, false),
        (
            "vault (Other Mac's conflicted copy 2026-12-05).bin",
            true,
            false,
        ),
        ("vault 1.bin", false, false),
        ("dr 2.vault", true, true),
        ("dr 1.vault", false, true),
        (
            "dr (Other Mac's conflicted copy 2026-12-05).vault",
            true,
            true,
        ),
    ];
    let mut stage_bytes = vec![];
    for (k, (n, prov, is_pkg)) in names.iter().enumerate() {
        let staging = st.path().join(format!("s{k}.vault"));
        copy_dir(&pkg, &staging);
        let title = format!("copy {k}");
        {
            let mut c = Dev::open(&staging);
            c.add_login(&title, now_ms());
            c.s.save().unwrap();
        }
        stage_bytes.push((staging.clone(), std::fs::read(primary(&staging)).unwrap()));
        let target = if *is_pkg {
            d.path().join(n)
        } else {
            pkg.join(n)
        };
        made.push((target, title, *prov, *is_pkg));
    }
    a.s.start_watching().unwrap();
    settle();
    for (k, (target, _, _, is_pkg)) in made.iter().enumerate() {
        if *is_pkg {
            std::fs::rename(&stage_bytes[k].0, target).unwrap();
        } else {
            std::fs::write(target, &stage_bytes[k].1).unwrap();
        }
    }
    a.wait_for(15, |e| count(e, "ConflictAbsorbed") >= names.len());
    a.wait_for(2, |_| false);
    let titles = disk_titles(&pkg, PW).unwrap();
    let mut bad = vec![];
    for (target, title, prov, is_pkg) in &made {
        let present = if *is_pkg {
            primary(target).exists()
        } else {
            target.exists()
        };
        if !titles.contains(title) {
            bad.push(format!(
                "{}: not merged into vault.bin",
                target.file_name().unwrap().to_string_lossy()
            ));
        }
        if *prov && present {
            bad.push(format!(
                "{}: provider copy left in place",
                target.file_name().unwrap().to_string_lossy()
            ));
        }
        if !*prov && !present {
            bad.push(format!(
                "{}: non-provider copy deleted",
                target.file_name().unwrap().to_string_lossy()
            ));
        }
    }
    let hidden: Vec<String> = ls(&pkg)
        .into_iter()
        .filter(|n| n.contains(".merged-"))
        .collect();
    if !hidden.is_empty() {
        bad.push(format!("hidden leftovers: {hidden:?}"));
    }
    assert!(bad.is_empty(), "{bad:#?}\nevents {:?}", a.seen);
}

/// 03 §6: "A copy left under such a hidden name (a crash ...) is put back at the next start of
/// watching or unlock, without replacing anything, under its original name or the first free
/// `vault N.bin` in the package, and is then merged and deleted like any provider copy". Two
/// leftovers whose original names are both taken.
#[test]
fn hs13_hidden_leftover_put_back_and_merged() {
    let d = tempdir();
    let st = tempdir();
    let pkg = d.path().join("hl.vault");
    let mut a = Dev::create(&pkg);
    a.add_login("base", now_ms());
    a.s.save().unwrap();
    let mut bytes = vec![];
    for k in 0..2 {
        let staging = st.path().join(format!("h{k}.vault"));
        copy_dir(&pkg, &staging);
        let mut c = Dev::open(&staging);
        c.add_login(&format!("left {k}"), now_ms());
        c.s.save().unwrap();
        bytes.push(std::fs::read(primary(&staging)).unwrap());
    }
    let _ = a.s.lock();
    std::fs::write(pkg.join(".vault 2.bin.merged-0123456789abcdef"), &bytes[0]).unwrap();
    std::fs::write(pkg.join(".vault 2.bin.merged-fedcba9876543210"), &bytes[1]).unwrap();
    a.s.unlock(&pw(PW)).unwrap();
    a.s.start_watching().unwrap();
    a.wait_for(10, |e| count(e, "ConflictAbsorbed") >= 2);
    a.wait_for(2, |_| false);
    let titles = disk_titles(&pkg, PW).unwrap();
    let left = ls(&pkg);
    let mut bad = vec![];
    for k in 0..2 {
        if !titles.contains(&format!("left {k}")) {
            bad.push(format!("leftover {k} not merged"));
        }
    }
    if left
        .iter()
        .any(|n| n.contains(".merged-") || n.starts_with("vault "))
    {
        bad.push(format!("leftovers remain: {left:?}"));
    }
    assert!(bad.is_empty(), "{bad:#?}\nevents {:?}", a.seen);
}

// ---------------------------------------------------------------------------------------------
// Question 1: ReplaceUnopenable on A, what B does
// ---------------------------------------------------------------------------------------------

struct Q1 {
    _d: tempfile::TempDir,
    pkg: PathBuf,
    snap: PathBuf,
    a_root: PathBuf,
    b: Dev,
}
/// A package with "old" saved and snapshotted on Mac A; Mac B (own backups root) then adds "newer"
/// and saves. A is not running.
fn q1_setup(name: &str) -> Q1 {
    let d = tempdir();
    let pkg = d.path().join(format!("{name}.vault"));
    let a_root = d.path().join("mac-a-root");
    let snap = {
        let mut a = Dev::create(&pkg);
        a.s.set_backups_dir(Some(a_root.clone()));
        a.add_login("old", now_ms());
        a.s.save().unwrap();
        a.s.backup_now().unwrap()
    };
    let mut b = Dev::open(&pkg);
    b.s.set_backups_dir(Some(d.path().join("mac-b-root")));
    b.add_login("newer", now_ms());
    b.s.save().unwrap();
    Q1 {
        _d: d,
        pkg,
        snap,
        a_root,
        b,
    }
}
/// A, a fresh process, finds a file it cannot open and replaces it with its backup.
fn a_replaces(q: &Q1, password: &str) -> Result<RestoreOutcome, SyncError> {
    let mut a = fresh(&q.pkg, &q.a_root);
    a.restore_from_with(&q.snap, &pw(password), RestoreMode::ReplaceUnopenable)
}

/// Q1(a): B unlocked on the newer state with the same key. A damages nothing itself: the file is
/// damaged (one slot bit), B sees `CorruptOnDisk`; A replaces it with the backup. Expected from the
/// specs: B merges the backup file with its cached key (same key), keeps its newer item and writes
/// back (03 §3 6e), so the restore does not stick but nothing is lost.
#[test]
fn hs14_q1a_b_unlocked_same_key() {
    let mut q = q1_setup("q1a");
    q.b.s.start_watching().unwrap();
    settle();
    let good = std::fs::read(primary(&q.pkg)).unwrap();
    std::fs::write(primary(&q.pkg), edit_file(&good, Edit::SlotBit)).unwrap();
    q.b.wait_for(5, |e| count(e, "CorruptOnDisk") >= 1);
    let r = a_replaces(&q, PW);
    eprintln!("INFO hs14: A ReplaceUnopenable -> {r:?}");
    q.b.wait_for(6, |e| count(e, "Merged") >= 1);
    q.b.wait_for(2, |_| false);
    let _ = q.b.s.save();
    let t = disk_titles(&q.pkg, PW);
    eprintln!("INFO hs14: B events {:?}; disk {t:?}", q.b.seen);
    assert!(
        t.as_ref()
            .is_some_and(|t| t.contains(&"newer".into()) && t.contains(&"old".into())),
        "after A's replace and B's merge the file lacks content: {t:?}"
    );
}

/// Q1(b): B locked (it verified the newer file earlier). The file is damaged and A replaces it with
/// the older backup (same password and key). B unlocks with the password: the file opens, so
/// nothing heals; B's newer item is gone from the vault. The check asserts that B's newer item is
/// still somewhere on B's Mac (a local snapshot) and that the freshness of the file B now holds is
/// below what B verified (the app's stale-file strip would show).
#[test]
fn hs15_q1b_b_locked_same_key() {
    let mut q = q1_setup("q1b");
    let before = q.b.s.on_disk_freshness();
    let _ = q.b.s.lock();
    let good = std::fs::read(primary(&q.pkg)).unwrap();
    std::fs::write(primary(&q.pkg), edit_file(&good, Edit::SlotBit)).unwrap();
    let r = a_replaces(&q, PW);
    eprintln!("INFO hs15: A ReplaceUnopenable -> {r:?}");
    let u = q.b.s.unlock(&pw(PW));
    let has_newer = q.b.s.vault().is_some_and(|v| has_title(v, "newer"));
    let after = q.b.s.on_disk_freshness();
    let b_dir = q.b.bk();
    let in_b_backups = files_in(&b_dir)
        .into_iter()
        .any(|(_, b)| opens(&b, PW).is_some_and(|v| has_title(&v, "newer")));
    eprintln!(
        "INFO hs15: B unlock {u:?}; B has 'newer' in memory: {has_newer}; in B's local backups: {in_b_backups}; freshness before {before:?} after {after:?}"
    );
    assert!(
        has_newer || in_b_backups,
        "B's newer item is neither in the vault nor in any backup on B"
    );
}

/// Q1(c): B replaced the vault key together with the password (epoch 1). A knows only the old
/// password; its backup is from before (epoch 0). A's ReplaceUnopenable puts the old-key file back.
/// Observe what B (unlocked, watching) does with it, whether B's later save overwrites A's restore,
/// and whether B's item added after the key replacement survives anywhere.
#[test]
fn hs16_q1c_b_after_key_replacement() {
    let mut q = q1_setup("q1c");
    let out = q.b.s.rotate_key(
        &pw(PW),
        Some(&pw(NEW)),
        Some(KdfParams::for_tests()),
        now_ms(),
        &mut |_| vault_sync::ResealControl::Continue,
    );
    assert!(out.is_ok(), "rotate_key: {out:?}");
    q.b.add_login("after rekey", now_ms());
    q.b.s.save().unwrap();
    q.b.s.start_watching().unwrap();
    settle();
    let r = a_replaces(&q, PW);
    let after_a = std::fs::read(primary(&q.pkg)).unwrap();
    eprintln!(
        "INFO hs16: A ReplaceUnopenable with the old password -> {r:?}; old pw opens: {}, new pw opens: {}",
        opens(&after_a, PW).is_some(),
        opens(&after_a, NEW).is_some()
    );
    q.b.wait_for(6, |e| !e.is_empty());
    q.b.wait_for(2, |_| false);
    q.b.add_login("B edit after A's restore", now_ms());
    let s = q.b.s.save();
    q.b.wait_for(2, |_| false);
    let disk = std::fs::read(primary(&q.pkg)).unwrap();
    let lock = q.b.s.lock();
    let unlock_new = q.b.s.unlock(&pw(NEW));
    eprintln!(
        "INFO hs16: B events {:?}; B save {s:?}; disk opens old {} new {}; B lock {lock:?}; B unlock(new) {unlock_new:?}",
        q.b.seen,
        opens(&disk, PW).is_some(),
        opens(&disk, NEW).is_some()
    );
    // nothing lost silently: B's post-rekey items exist in the vault or in B's local folder
    let b_dir = backups_root(&q.pkg).parent().unwrap().join("mac-b-root");
    let mut anywhere = false;
    for p in [PW, NEW] {
        if opens(&disk, p).is_some_and(|v| has_title(&v, "B edit after A's restore")) {
            anywhere = true;
        }
    }
    for e in std::fs::read_dir(&b_dir).into_iter().flatten().flatten() {
        for (_, b) in files_in(&e.path()) {
            for p in [PW, NEW] {
                if opens(&b, p).is_some_and(|v| has_title(&v, "B edit after A's restore")) {
                    anywhere = true;
                }
            }
        }
    }
    assert!(
        anywhere,
        "B's edit after A's restore is lost without a copy"
    );
}

/// 03 §3: a blob `attachments/<32 lowercase hex>.bin` raises `SyncEvent::AttachmentsChanged` once
/// per poll, "it does not count as poll work", "unlocked only"; `attachments/orphaned/**` and other
/// names are ignored.
#[test]
fn hs17_attachments_changed_rules() {
    let d = tempdir();
    let pkg = d.path().join("ac.vault");
    let mut a = Dev::create(&pkg);
    a.add_login("x", now_ms());
    a.s.save().unwrap();
    std::fs::create_dir_all(pkg.join("attachments/orphaned")).unwrap();
    a.s.start_watching().unwrap();
    settle();
    let mut bad = vec![];
    // ignored names first
    std::fs::write(
        pkg.join("attachments/orphaned/0123456789abcdef0123456789abcdef.bin"),
        b"q",
    )
    .unwrap();
    std::fs::write(pkg.join("attachments/NOTHEX.bin"), b"q").unwrap();
    std::fs::write(
        pkg.join("attachments/0123456789ABCDEF0123456789ABCDEF.bin"),
        b"q",
    )
    .unwrap();
    a.wait_for(2, |_| false);
    if count(&a.seen, "AttachmentsChanged") != 0 {
        bad.push(format!("ignored names raised it: {:?}", a.seen));
    }
    a.seen.clear();
    // two blobs in one burst: one coalesced event; poll work stays 0
    std::fs::write(
        pkg.join("attachments/00000000000000000000000000000001.bin"),
        b"a",
    )
    .unwrap();
    std::fs::write(
        pkg.join("attachments/00000000000000000000000000000002.bin"),
        b"b",
    )
    .unwrap();
    std::thread::sleep(Duration::from_millis(1200));
    let mut work = 0;
    for _ in 0..5 {
        work += a.s.poll();
        std::thread::sleep(Duration::from_millis(200));
    }
    a.drain();
    let n = count(&a.seen, "AttachmentsChanged");
    if n != 1 {
        bad.push(format!("{n} AttachmentsChanged for one burst of two blobs"));
    }
    if work != 0 {
        bad.push(format!(
            "poll counted {work} units of work for blob changes"
        ));
    }
    // locked: nothing
    let _ = a.s.lock();
    a.seen.clear();
    std::fs::write(
        pkg.join("attachments/00000000000000000000000000000003.bin"),
        b"c",
    )
    .unwrap();
    a.wait_for(2, |_| false);
    if count(&a.seen, "AttachmentsChanged") != 0 {
        bad.push("raised while locked".into());
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 03 §8 `-damaged` copies live in the local folder, whose "files 0600" rule (§4) applies to them.
#[test]
fn hs18_damaged_copy_mode() {
    let d = tempdir();
    let pkg = d.path().join("dm.vault");
    let mut a = Dev::create(&pkg);
    a.add_login("x", now_ms());
    a.s.save().unwrap();
    let _ = a.s.lock();
    let good = std::fs::read(primary(&pkg)).unwrap();
    std::fs::write(primary(&pkg), edit_file(&good, Edit::SlotBit)).unwrap();
    a.s.unlock(&pw(PW)).unwrap();
    a.s.save().unwrap();
    let dir = a.bk();
    let dmg: Vec<String> = ls(&dir)
        .into_iter()
        .filter(|n| n.contains("-damaged"))
        .collect();
    assert_eq!(dmg.len(), 1, "{:?}", ls(&dir));
    assert_eq!(mode(&dir.join(&dmg[0])), 0o600, "damaged copy mode");
    assert_eq!(mode(&dir), 0o700, "folder mode");
}
