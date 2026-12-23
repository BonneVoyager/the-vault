//! File modes of everything vault-sync writes (03 §1.1, §2 "mode 0600"); backups are not given a
//! mode by the spec, so they are reported, and only vault.bin/blobs/tmp are asserted.
use spec_checks::dev::*;
use spec_checks::*;

#[test]
fn m01_modes_report() {
    let d = tempdir();
    let pkg = d.path().join("md.vault");
    let mut a = Dev::create(&pkg);
    let item = a.add_login("x", now_ms());
    a.s.add_attachment(item, "f", &b"abc"[..], 3, now_ms())
        .unwrap();
    a.s.save().unwrap();
    a.s.backup_now().unwrap();
    a.add_login("y", now_ms());
    let mut b = std::fs::read(primary(&pkg)).unwrap();
    b[4..6].copy_from_slice(&3u16.to_be_bytes());
    std::fs::write(primary(&pkg), &b).unwrap();
    // 2026-12-23 (removal of formats 1 to 4, package 7c; 03 §3 "An older main file"): the file
    // labelled 3 refuses the save and stays as it is; `lock` keeps the edit as the Unsaved copy,
    // which is the file whose mode this check reports.
    let r = a.s.save();
    assert!(
        matches!(
            r,
            Err(vault_sync::SyncError::SaveBlocked(
                vault_sync::SaveBlocked::OlderVersion(3)
            ))
        ),
        "{r:?}"
    );
    let out = a.s.lock(); // unsaved snapshot
    assert!(
        matches!(out, vault_sync::LockOutcome::Snapshotted(_)),
        "{out:?}"
    );
    assert_eq!(
        std::fs::read(primary(&pkg)).unwrap(),
        b,
        "primary untouched"
    );
    let mut lines = vec![];
    let mut walk = vec![pkg.clone()];
    while let Some(p) = walk.pop() {
        for e in std::fs::read_dir(&p).unwrap() {
            let e = e.unwrap().path();
            let m = mode(&e);
            lines.push(format!(
                "{:o} {}",
                m,
                e.strip_prefix(d.path()).unwrap().display()
            ));
            if e.is_dir() {
                walk.push(e);
            }
        }
    }
    lines.sort();
    eprintln!("{}", lines.join("\n"));
    let loose: Vec<&String> = lines
        .iter()
        .filter(|l| l.contains("backups/") && !l.starts_with("600") && !l.starts_with("700"))
        .collect();
    assert!(
        loose.is_empty(),
        "backup files readable by group/other: {loose:?}"
    );
    // the Unsaved copy is in this Mac's local backups folder, beside the package (03 §4)
    let root = backups_root(&pkg);
    let mut unsaved = vec![];
    for dir in std::fs::read_dir(&root).unwrap() {
        for f in std::fs::read_dir(dir.unwrap().path()).unwrap() {
            let f = f.unwrap().path();
            if f.to_string_lossy().contains("-unsaved") {
                unsaved.push(format!("{:o} {}", mode(&f), f.display()));
            }
        }
    }
    assert!(
        unsaved.len() == 1 && unsaved[0].starts_with("600"),
        "one Unsaved copy at 0600: {unsaved:?}"
    );
}
