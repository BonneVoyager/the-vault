//! Security review 2026-12-04 L-48 (03 §6 discard rule): a provider's conflicted copy is deleted
//! only after `vault.bin` on disk is proven to hold the merged state. Forced order from the report:
//! the copy (this Mac's newest version) arrives and, before the next poll, `vault.bin` is replaced
//! by an older file; the copy must not be gone while the primary on disk is behind, and a quit
//! right after must lose nothing.
use spec_checks::dev::*;
use spec_checks::*;
use std::time::Duration;

fn disk_has(pkg: &std::path::Path, title: &str) -> bool {
    std::fs::read(primary(pkg))
        .ok()
        .and_then(|b| vault_core::LockedVault::parse(&b).ok())
        .and_then(|l| l.unlock(&pw(PW)).ok())
        .is_some_and(|v| v.items().any(|i| i.title == title))
}

#[test]
fn l48_01_conflicted_copy_not_deleted_while_vault_bin_is_behind() {
    for (shape, name) in [
        ("per-file", "vault (Mac's conflicted copy 2026-10-30).bin"),
        ("per-file iCloud", "vault 2.bin"),
    ] {
        let d = tempdir();
        let st = tempdir();
        let pkg = d.path().join("l48.vault");
        let mut a = Dev::create(&pkg);
        a.add_login("old item", now_ms());
        a.s.save().unwrap();
        let old = std::fs::read(primary(&pkg)).unwrap();
        // this Mac's newest version, as the copy
        let staging = st.path().join("stage.vault");
        copy_dir(&pkg, &staging);
        let mut c = Dev::open(&staging);
        c.add_login("NEWEST EDIT", now_ms());
        c.s.save().unwrap();
        let newest = std::fs::read(primary(&staging)).unwrap();
        drop(c);
        a.s.start_watching().unwrap();
        std::thread::sleep(Duration::from_millis(700));
        a.drain();
        // forced order: the copy arrives, then the primary is replaced by the older file
        let copy = pkg.join(name);
        std::fs::write(&copy, &newest).unwrap();
        let tmp = st.path().join("older");
        std::fs::write(&tmp, &old).unwrap();
        std::fs::rename(&tmp, primary(&pkg)).unwrap();
        let mut bad = vec![];
        let mut absorbed = false;
        for round in 0..40 {
            a.drain();
            absorbed |= a.seen.iter().any(|e| e.starts_with("ConflictAbsorbed"));
            if !copy.exists() && !disk_has(&pkg, "NEWEST EDIT") {
                bad.push(format!(
                    "{shape} round {round}: the conflicted copy is gone while vault.bin lacks the merged state (memory has it: {}, dirty {})",
                    a.v().items().any(|i| i.title == "NEWEST EDIT"),
                    a.s.is_dirty()
                ));
                break;
            }
            if !copy.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(150));
        }
        if !absorbed {
            bad.push(format!("{shape}: copy never absorbed; events {:?}", a.seen));
        }
        // a quit right after must lose nothing
        let _ = a.s.lock();
        if !copy.exists() && !disk_has(&pkg, "NEWEST EDIT") {
            bad.push(format!(
                "{shape}: after lock the newest edit is neither on disk nor in the copy"
            ));
        }
        assert!(bad.is_empty(), "{}", bad.join("\n"));
    }
}
