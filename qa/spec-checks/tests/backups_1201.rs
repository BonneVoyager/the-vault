//! 2026-12-01 owner decision (03 §4, §6): backups live outside the package, conflicted copies are
//! deleted after a successful saved merge (provider patterns only), a Generic candidate is merged
//! but left in place. Written from the decision text.
use spec_checks::dev::*;
use spec_checks::*;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use vault_sync::SyncError;

fn count(seen: &[String], prefix: &str) -> usize {
    seen.iter().filter(|e| e.starts_with(prefix)).count()
}
fn settle() {
    std::thread::sleep(Duration::from_millis(700));
}
/// A copy of `pkg` (as a staging package) with one more item; returns its vault.bin bytes + item.
fn copy_with_item(
    pkg: &Path,
    dir: &Path,
    title: &str,
) -> (Vec<u8>, uuid::Uuid, std::path::PathBuf) {
    let staging = dir.join(format!("stage-{title}.vault"));
    copy_dir(pkg, &staging);
    let mut c = Dev::open(&staging);
    let id = c.add_login(title, now_ms());
    c.s.save().unwrap();
    drop(c);
    (std::fs::read(primary(&staging)).unwrap(), id, staging)
}

/// A Generic candidate (a sibling `*.vault` with our vault id that matches no provider pattern, an
/// in-package `vault*.bin` that matches none) is merged but left in place byte-identical, reported
/// once per content.
#[test]
fn bk12_generic_candidates_merged_and_left_in_place() {
    let d = tempdir();
    let st = tempdir();
    let pkg = d.path().join("g.vault");
    let mut a = Dev::create(&pkg);
    a.add_login("base", now_ms());
    a.s.save().unwrap();
    let (bytes1, id1, stage1) = copy_with_item(&pkg, st.path(), "from-sibling");
    let (bytes2, id2, _) = copy_with_item(&pkg, st.path(), "from-file");
    a.s.start_watching().unwrap();
    settle();
    let sib = d.path().join("Test copy.vault");
    std::fs::rename(&stage1, &sib).unwrap();
    let file = pkg.join("vault-before-import.bin");
    std::fs::write(&file, &bytes2).unwrap();
    a.wait_for(10, |e| count(e, "ConflictAbsorbed") >= 2);
    a.wait_for(2, |_| false);
    let mut bad = vec![];
    if a.v().get(id1).is_none() || a.v().get(id2).is_none() {
        bad.push(format!(
            "Generic candidates not merged; events {:?}",
            a.seen
        ));
    }
    if std::fs::read(primary(&sib)).ok().as_deref() != Some(&bytes1[..]) {
        bad.push("Generic sibling package not left byte-identical".into());
    }
    if std::fs::read(&file).ok().as_deref() != Some(&bytes2[..]) {
        bad.push("Generic in-package file not left byte-identical".into());
    }
    let n = count(&a.seen, "ConflictAbsorbed");
    if n != 2 {
        bad.push(format!(
            "{n} ConflictAbsorbed events, want one per content (2)"
        ));
    }
    if pkg.join("backups").exists() {
        bad.push("<pkg>/backups appeared".into());
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// A provider-named sibling package holding an unrecognised leftover: after the merge its
/// `vault.bin` is gone and the leftover stays in the folder.
#[test]
fn bk13_package_copy_unrecognised_leftovers_stay_without_vault_bin() {
    let d = tempdir();
    let st = tempdir();
    let pkg = d.path().join("lo.vault");
    let mut a = Dev::create(&pkg);
    a.add_login("base", now_ms());
    a.s.save().unwrap();
    let (_, id, stage) = copy_with_item(&pkg, st.path(), "from-sibling");
    std::fs::write(stage.join("notes.txt"), b"leftover").unwrap();
    a.s.start_watching().unwrap();
    settle();
    let sib = d.path().join("lo 2.vault");
    std::fs::rename(&stage, &sib).unwrap();
    a.wait_for(10, |e| count(e, "ConflictAbsorbed") >= 1);
    a.wait_for(2, |_| false);
    let mut bad = vec![];
    if a.v().get(id).is_none() {
        bad.push(format!("not merged; events {:?}", a.seen));
    }
    if sib.join("vault.bin").exists() {
        bad.push("absorbed vault.bin still present in the leftover folder".into());
    }
    if std::fs::read(sib.join("notes.txt")).ok().as_deref() != Some(&b"leftover"[..]) {
        bad.push(format!("leftover lost: {:?}", ls(&sib)));
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// An old `<pkg>/backups/` is ignored and untouched: not listed, not pruned, not restored from,
/// never written by saves, `backup_now`, lock or restore.
#[test]
fn bk14_old_package_backups_folder_ignored_and_untouched() {
    let d = tempdir();
    let pkg = d.path().join("ob.vault");
    let mut a = Dev::create(&pkg);
    a.add_login("base", now_ms());
    a.s.save().unwrap();
    let old = pkg.join("backups");
    std::fs::create_dir_all(&old).unwrap();
    let good = std::fs::read(primary(&pkg)).unwrap();
    let mut planted = vec![];
    for (i, n) in [
        "ob-2020-01-01T00-00-00Z.vault.bin",
        "ob-2026-12-01T00-00-00Z.vault.bin",
        "ob-2020-01-02T00-00-00Z-unsaved.vault.bin",
        "conflict-2020-01-01T00-00-00Z-ob 2.vault.bin",
    ]
    .iter()
    .enumerate()
    {
        std::fs::write(old.join(n), [&good[..], &[i as u8]].concat()).unwrap();
        planted.push((n.to_string(), std::fs::read(old.join(n)).unwrap()));
    }
    let snapshot = |old: &Path| -> Vec<(String, Vec<u8>)> {
        ls(old)
            .into_iter()
            .map(|n| (n.clone(), std::fs::read(old.join(&n)).unwrap()))
            .collect()
    };
    let listed = a.s.backups().unwrap();
    if listed.iter().any(|b| b.path.starts_with(&old)) {
        panic!("old package backups listed: {listed:?}");
    }
    let r = a.s.restore_from(&old.join(&planted[0].0), &pw(PW));
    assert!(matches!(r, Err(SyncError::NotABackup(_))), "restore: {r:?}");
    let r = a.s.delete_backup(&old.join(&planted[0].0));
    assert!(matches!(r, Err(SyncError::NotABackup(_))), "delete: {r:?}");
    a.add_login("more", now_ms());
    a.s.save().unwrap();
    let p = a.s.backup_now().unwrap();
    assert!(p.starts_with(a.bk()), "backup_now wrote {p:?}");
    a.add_login("unsaved", now_ms());
    let out = a.s.lock();
    assert!(
        matches!(&out, vault_sync::LockOutcome::Snapshotted(p) if p.starts_with(backups_root(&pkg))),
        "lock {out:?}"
    );
    let mut now = snapshot(&old);
    now.sort();
    planted.sort();
    assert_eq!(now, planted, "old <pkg>/backups/ changed");
}

/// Hooks counting every path they are asked about.
struct Spy(Mutex<Vec<String>>);
impl vault_sync::CloudHooks for Spy {
    fn is_evicted(&self, p: &Path) -> bool {
        self.0
            .lock()
            .unwrap()
            .push(p.to_string_lossy().into_owned());
        false
    }
    fn ensure_downloaded(&self, p: &Path, _t: Duration) -> Result<(), vault_sync::CloudError> {
        self.0
            .lock()
            .unwrap()
            .push(p.to_string_lossy().into_owned());
        Ok(())
    }
    fn pin(&self, p: &Path) {
        self.0
            .lock()
            .unwrap()
            .push(p.to_string_lossy().into_owned());
    }
}

/// Restore no longer consults cloud hooks for a local backup.
#[test]
fn bk15_restore_does_not_consult_cloud_hooks_for_backups() {
    let d = tempdir();
    let pkg = d.path().join("rh.vault");
    {
        let mut c = Dev::create(&pkg);
        c.add_login("base", now_ms());
        c.s.save().unwrap();
    }
    let spy = Arc::new(Spy(Mutex::new(vec![])));
    let mut s = vault_sync::SyncedVault::open(&pkg, uuid::Uuid::new_v4(), spy.clone()).unwrap();
    s.set_backups_dir(Some(backups_root(&pkg)));
    s.unlock(&pw(PW)).unwrap();
    let snap = s.backup_now().unwrap();
    spy.0.lock().unwrap().clear();
    s.restore_from(&snap, &pw(PW)).unwrap();
    let root = backups_root(&pkg).to_string_lossy().into_owned();
    let asked: Vec<String> = spy
        .0
        .lock()
        .unwrap()
        .iter()
        .filter(|p| p.starts_with(&root))
        .cloned()
        .collect();
    assert!(asked.is_empty(), "hooks consulted for backups: {asked:?}");
}
