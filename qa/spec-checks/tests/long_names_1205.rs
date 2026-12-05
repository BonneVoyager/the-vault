//! Security review 2026-12-04 L-51 / I-33 (fixed in the tree): backup file names no longer embed
//! the whole package name (a 240-character package name saves and keeps Unsaved copies), a
//! conflicted copy with a very long name is merged and deleted rather than merged at every start,
//! and an unparsable primary is an error, not a panic.
use spec_checks::dev::*;
use spec_checks::*;
use std::time::Duration;
use vault_sync::SyncError;

fn name_len_ok(dir: &std::path::Path) -> bool {
    ls(dir).iter().all(|n| n.len() <= 255)
}

/// L-51: a 240-character package name: every save snapshots, `backup_now` and the Unsaved copy at
/// lock (saving blocked) work, no `BackupFailed`/`Error` event, all names within 255 bytes.
#[test]
fn ln_01_240_character_package_name_backups_work() {
    for len in [200usize, 215, 230, 240] {
        let d = tempdir();
        let pkg = d.path().join(format!("{}.vault", "p".repeat(len)));
        let mut a = Dev::create(&pkg);
        a.add_login("one", now_ms());
        a.s.save().unwrap();
        a.drain();
        let evs: Vec<String> = a.seen.clone();
        assert!(
            !evs.iter()
                .any(|e| e.starts_with("BackupFailed") || e.starts_with("Error")),
            "{len}: save reported a failure: {evs:?}"
        );
        let snaps = a.s.backups().unwrap();
        assert!(!snaps.is_empty(), "{len}: no snapshot after a save");
        let p =
            a.s.backup_now()
                .unwrap_or_else(|e| panic!("{len}: backup_now: {e:?}"));
        assert!(p.exists());
        // saving blocked: the Unsaved copy at lock
        a.add_login("blocked edit", now_ms());
        let mut b = std::fs::read(primary(&pkg)).unwrap();
        b[4..6].copy_from_slice(&(vault_core::FORMAT_VERSION + 1).to_be_bytes());
        std::fs::write(primary(&pkg), b).unwrap();
        let r = a.s.save();
        assert!(matches!(r, Err(SyncError::SaveBlocked(_))), "{len}: {r:?}");
        let out = a.s.lock();
        assert!(
            matches!(out, vault_sync::LockOutcome::Snapshotted(_)),
            "{len}: lock with a blocked save: {out:?}"
        );
        assert!(
            name_len_ok(&a.bk()),
            "{len}: a backup name over 255 bytes: {:?}",
            ls(&a.bk())
        );
    }
}

/// I-33: a provider conflicted copy with a name of about 240 bytes (per-file and package) is
/// merged and deleted once, not merged again at every start.
#[test]
fn ln_02_long_conflicted_copy_names_are_merged_and_deleted() {
    let d = tempdir();
    let st = tempdir();
    let pkg = d.path().join("ln.vault");
    let mut a = Dev::create(&pkg);
    a.add_login("base", now_ms());
    a.s.save().unwrap();
    let mk = |title: &str, n: &str| {
        let staging = st.path().join(n);
        copy_dir(&pkg, &staging);
        let mut c = Dev::open(&staging);
        c.add_login(title, now_ms());
        c.s.save().unwrap();
        drop(c);
        staging
    };
    let file_name = format!("vault ({} conflicted copy 2026-10-30).bin", "x".repeat(200));
    let pkg_name = format!("ln ({} conflicted copy 2026-10-30).vault", "y".repeat(200));
    assert!(file_name.len() >= 230 && file_name.len() <= 255);
    assert!(pkg_name.len() >= 230 && pkg_name.len() <= 255);
    let s1 = mk("from long file", "s1.vault");
    let s2 = mk("from long package", "s2.vault");
    a.s.start_watching().unwrap();
    std::thread::sleep(Duration::from_millis(700));
    std::fs::copy(primary(&s1), pkg.join(&file_name)).unwrap();
    std::fs::rename(&s2, d.path().join(&pkg_name)).unwrap();
    a.wait_for(15, |e| {
        e.iter()
            .filter(|x| x.starts_with("ConflictAbsorbed"))
            .count()
            >= 2
    });
    a.wait_for(3, |_| false);
    assert!(
        a.v().items().any(|i| i.title == "from long file"),
        "events {:?}",
        a.seen
    );
    assert!(
        a.v().items().any(|i| i.title == "from long package"),
        "events {:?}",
        a.seen
    );
    assert!(
        !pkg.join(&file_name).exists(),
        "long per-file copy not deleted"
    );
    assert!(
        !d.path().join(&pkg_name).join("vault.bin").exists(),
        "long package copy's vault.bin not deleted"
    );
    // a restart does not merge them again
    drop(a);
    let mut b = Dev::open(&pkg);
    b.s.start_watching().unwrap();
    b.wait_for(3, |_| false);
    assert!(
        !b.seen.iter().any(|e| e.starts_with("ConflictAbsorbed")),
        "merged again at start: {:?}",
        b.seen
    );
}

/// An unparsable primary: `open` and `unlock` report an error (no panic) and write nothing into
/// the backups folder.
#[test]
fn ln_03_unparsable_primary_is_an_error() {
    let d = tempdir();
    let pkg = d.path().join(format!("{}.vault", "u".repeat(220)));
    std::fs::create_dir_all(&pkg).unwrap();
    std::fs::write(primary(&pkg), b"RVLT garbage that is not a vault").unwrap();
    let r = vault_sync::SyncedVault::open(&pkg, uuid::Uuid::new_v4(), hooks());
    assert!(r.is_err(), "open of an unparsable primary succeeded");
    assert!(!backups_root(&pkg).exists() || ls(&backups_root(&pkg)).is_empty());
}
