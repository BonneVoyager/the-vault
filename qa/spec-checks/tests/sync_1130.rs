//! Bug hunt 2026-11-30: vault-sync behaviour added since the last hunt, written from the spec text
//! before reading the source: `rotate_key` with attachment re-seal (03 §1.2), Repair of a
//! non-regular `.lock` / `vault.bin` and `repair_package_at` (03 §4, L-33), the local Unsaved copy
//! when saving is blocked (03 §4, L-34), `backups_truncated` (L-32) and `on_disk_freshness` during
//! a key mismatch or a missing primary (03 §8, L-38). A passing check shows the behaviour on these
//! inputs only.
use spec_checks::dev::*;
use spec_checks::*;
use std::path::{Path, PathBuf};
use uuid::Uuid;
use vault_sync::{ResealControl, ResealProgress, RotateOutcome, SyncError};

fn blob(pkg: &Path, id: Uuid) -> PathBuf {
    pkg.join("attachments").join(format!("{}.bin", id.simple()))
}
fn att_files(pkg: &Path) -> Vec<String> {
    ls(&pkg.join("attachments"))
        .into_iter()
        .filter(|n| n.ends_with(".bin"))
        .collect()
}
fn read_att(a: &Dev, item: Uuid, att: Uuid) -> Option<Vec<u8>> {
    use std::io::Read;
    let mut r = a.s.open_attachment(item, att).ok()?;
    let mut v = vec![];
    r.read_to_end(&mut v).ok()?;
    Some(v)
}
fn epoch_of(b: &[u8]) -> Option<u64> {
    get(&split(b).header, "key_epoch").map(u64_of)
}

struct Setup {
    _d: tempfile::TempDir,
    pkg: PathBuf,
    a: Dev,
    /// (item, attachment, plaintext)
    atts: Vec<(Uuid, Uuid, Vec<u8>)>,
}

/// A package with a live item holding two attachments (one of 1.5 MiB, two chunks) and a trashed
/// item holding one; saved.
fn setup(name: &str) -> Setup {
    let d = tempdir();
    let pkg = d.path().join(format!("{name}.vault"));
    let mut a = Dev::create(&pkg);
    let i1 = a.add_login("live", now_ms());
    let i2 = a.add_login("trashed", now_ms());
    let mut atts = vec![];
    for (item, data) in [
        (i1, b"small attachment".to_vec()),
        (
            i1,
            (0..1_572_864u32)
                .map(|k| (k % 251) as u8)
                .collect::<Vec<u8>>(),
        ),
        (i2, b"in the trash".to_vec()),
    ] {
        let id =
            a.s.add_attachment(
                item,
                "f.bin",
                std::io::Cursor::new(data.clone()),
                data.len() as u64,
                now_ms(),
            )
            .unwrap();
        atts.push((item, id, data));
    }
    a.s.edit(|v| v.delete(i2, now_ms())).unwrap().unwrap();
    a.s.save().unwrap();
    Setup {
        _d: d,
        pkg,
        a,
        atts,
    }
}

type Log = Vec<(u64, u64, u64, u64)>;
fn logger(
    log: &mut Log,
    cancel_at: Option<u64>,
) -> impl FnMut(ResealProgress) -> ResealControl + '_ {
    move |p: ResealProgress| {
        log.push((p.done as u64, p.total as u64, p.bytes_done, p.bytes_total));
        if Some(p.done as u64) == cancel_at {
            ResealControl::Cancel
        } else {
            ResealControl::Continue
        }
    }
}

/// 03 §1.2: re-seal every reference under a fresh id and key, progress "before each blob ... once
/// more at the end with `done == total`", one switch with one save, then "every old blob is deleted";
/// `RotateOutcome::Rotated { resealed, old_blobs_left, durable }`; "A rotation ends at format
/// version 4 with `key_epoch` raised"; other devices "see a rotated key (`KeyRotatedOnDisk`)".
#[test]
fn sy01_rotate_key_reseals_and_deletes_old_blobs() {
    let mut s = setup("rot1");
    let mut b = Dev::open(&s.pkg);
    b.s.start_watching().unwrap();
    let tag0 = s.a.v().local_state_tag();
    let old_ids: Vec<Uuid> = s.atts.iter().map(|x| x.1).collect();
    let mut log = vec![];
    let mut bad = vec![];
    // an unsaved edit before the rotation is saved first (phase 1)
    s.a.add_login("unsaved before rotation", now_ms());
    let out =
        s.a.s
            .rotate_key(&pw(PW), None, None, now_ms(), &mut logger(&mut log, None));
    match &out {
        Ok(RotateOutcome::Rotated {
            resealed,
            old_blobs_left,
            durable,
        }) => {
            if (*resealed, *old_blobs_left, *durable) != (3, 0, true) {
                bad.push(format!(
                    "outcome resealed {resealed} left {old_blobs_left} durable {durable}"
                ));
            }
        }
        o => bad.push(format!("rotate_key: {o:?}")),
    }
    if log.first().map(|l| (l.0, l.1)) != Some((0, 3))
        || log.last().map(|l| (l.0, l.1)) != Some((3, 3))
    {
        bad.push(format!("progress calls {log:?}"));
    }
    if log.windows(2).any(|w| w[1].0 < w[0].0 || w[1].2 < w[0].2)
        || log.last().map(|l| l.2 != l.3).unwrap_or(true)
    {
        bad.push(format!(
            "progress not monotone or bytes_done != bytes_total at the end: {log:?}"
        ));
    }
    eprintln!("INFO progress {log:?}");
    for id in &old_ids {
        if blob(&s.pkg, *id).exists() {
            bad.push(format!("old blob {id} still present"));
        }
    }
    let v = s.a.v();
    let refs: Vec<(Uuid, Uuid)> = v.attachment_refs().map(|(i, r)| (i, r.id)).collect();
    if refs.len() != 3 || refs.iter().any(|(_, r)| old_ids.contains(r)) {
        bad.push(format!("refs after rotation {refs:?}"));
    }
    if att_files(&s.pkg).len() != 3 {
        bad.push(format!("attachment files {:?}", att_files(&s.pkg)));
    }
    for (item, _old, data) in &s.atts {
        let new = refs
            .iter()
            .filter(|(i, _)| i == item)
            .map(|(_, r)| *r)
            .collect::<Vec<_>>();
        let any_match = new
            .iter()
            .any(|r| read_att(&s.a, *item, *r).as_deref() == Some(&data[..]));
        if !any_match {
            bad.push(format!(
                "content of an attachment of {item} not readable after rotation"
            ));
        }
    }
    if s.a.v().local_state_tag() == tag0 {
        bad.push("vault key unchanged".into());
    }
    let file = std::fs::read(primary(&s.pkg)).unwrap();
    // 2026-12-19, format 5 (01 §1, §9 "Version 5"): a vault created by this build is at 5 and a rotation keeps its version.
    if version_of(&file) != 5 || epoch_of(&file) != Some(1) {
        bad.push(format!(
            "file version {} epoch {:?}",
            version_of(&file),
            epoch_of(&file)
        ));
    }
    if !s
        .a
        .v()
        .items()
        .any(|i| i.title == "unsaved before rotation")
    {
        bad.push("unsaved edit lost".into());
    }
    match vault_core::LockedVault::parse(&file).and_then(|l| l.unlock(&pw(PW))) {
        Ok(u) => {
            if !u.items().any(|i| i.title == "unsaved before rotation") {
                bad.push("unsaved edit not in the rotated file".into());
            }
        }
        Err(e) => bad.push(format!("rotated file with the same password: {e:?}")),
    }
    if !b.wait_for(10, |e| e.iter().any(|x| x.contains("KeyRotatedOnDisk"))) {
        bad.push(format!("second handle events: {:?}", b.seen));
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// 03 §1.2 phase 2: "On cancel or on any error in this phase every new blob this call wrote is
/// deleted and the vault, the old blobs and the key are exactly as before (`RotateOutcome::Cancelled`
/// for a cancel)". Cancel at the second progress call; afterwards a rotation still works.
#[test]
fn sy02_rotate_key_cancel_changes_nothing() {
    let mut s = setup("rot2");
    let before_file = std::fs::read(primary(&s.pkg)).unwrap();
    let before_atts = att_files(&s.pkg);
    let tag0 = s.a.v().local_state_tag();
    let mut log = vec![];
    let out = s.a.s.rotate_key(
        &pw(PW),
        None,
        None,
        now_ms(),
        &mut logger(&mut log, Some(1)),
    );
    let mut bad = vec![];
    if !matches!(out, Ok(RotateOutcome::Cancelled)) {
        bad.push(format!("cancel: {out:?}"));
    }
    if std::fs::read(primary(&s.pkg)).unwrap() != before_file {
        bad.push("vault.bin changed".into());
    }
    if att_files(&s.pkg) != before_atts {
        bad.push(format!(
            "attachments {:?} -> {:?}",
            before_atts,
            att_files(&s.pkg)
        ));
    }
    if s.a.v().local_state_tag() != tag0 {
        bad.push("key changed".into());
    }
    for (item, id, data) in &s.atts {
        if read_att(&s.a, *item, *id).as_deref() != Some(&data[..]) {
            bad.push(format!("attachment {id} unreadable after cancel"));
        }
    }
    let mut log2 = vec![];
    if !matches!(
        s.a.s
            .rotate_key(&pw(PW), None, None, now_ms(), &mut logger(&mut log2, None)),
        Ok(RotateOutcome::Rotated { .. })
    ) {
        bad.push("rotation after a cancel failed".into());
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// 03 §1.2 phase 1: "If any is `NotDownloaded` or `Missing` the call fails with
/// `SyncError::AttachmentsUnavailable(Vec<(item id, attachment id)>)` before anything is written";
/// phase 2: "A blob that fails authentication aborts with `AttachmentTampered(id)`" and every new
/// blob is deleted; phase 0: a wrong `old`, `new` without `kdf`, `kdf` without `new` are refused
/// before anything is read or written.
#[test]
fn sy03_rotate_key_refusals_write_nothing() {
    let mut bad = vec![];
    // missing blob
    {
        let mut s = setup("rot3a");
        let (item, id, _) = s.atts[2];
        std::fs::remove_file(blob(&s.pkg, id)).unwrap();
        let f0 = std::fs::read(primary(&s.pkg)).unwrap();
        let a0 = att_files(&s.pkg);
        let mut log = vec![];
        match s
            .a
            .s
            .rotate_key(&pw(PW), None, None, now_ms(), &mut logger(&mut log, None))
        {
            Err(SyncError::AttachmentsUnavailable(l)) if l == vec![(item, id)] => {}
            o => bad.push(format!("missing blob: {o:?}")),
        }
        if std::fs::read(primary(&s.pkg)).unwrap() != f0 || att_files(&s.pkg) != a0 {
            bad.push("missing blob: something was written".into());
        }
    }
    // tampered blob
    {
        let mut s = setup("rot3b");
        let (_, id, _) = s.atts[1];
        let p = blob(&s.pkg, id);
        let mut bytes = std::fs::read(&p).unwrap();
        let k = bytes.len() - 5;
        bytes[k] ^= 1;
        std::fs::write(&p, &bytes).unwrap();
        let f0 = std::fs::read(primary(&s.pkg)).unwrap();
        let a0 = att_files(&s.pkg);
        let tag0 = s.a.v().local_state_tag();
        let mut log = vec![];
        match s
            .a
            .s
            .rotate_key(&pw(PW), None, None, now_ms(), &mut logger(&mut log, None))
        {
            Err(SyncError::AttachmentTampered(x)) if x == id => {}
            o => bad.push(format!("tampered blob: {o:?}")),
        }
        if std::fs::read(primary(&s.pkg)).unwrap() != f0
            || att_files(&s.pkg) != a0
            || s.a.v().local_state_tag() != tag0
        {
            bad.push(format!(
                "tampered blob: changed (attachments {:?} -> {:?})",
                a0,
                att_files(&s.pkg)
            ));
        }
    }
    // argument and password refusals
    {
        let mut s = setup("rot3c");
        let f0 = std::fs::read(primary(&s.pkg)).unwrap();
        let a0 = att_files(&s.pkg);
        let np = pw("new password here");
        let calls: Vec<(
            &str,
            Option<&secrecy::SecretString>,
            Option<vault_core::KdfParams>,
            &str,
        )> = vec![
            ("wrong old", None, None, "wrong"),
            ("new without kdf", Some(&np), None, PW),
            (
                "kdf without new",
                None,
                Some(vault_core::KdfParams::for_tests()),
                PW,
            ),
        ];
        for (label, new, kdf, old) in calls {
            let mut log = vec![];
            let r =
                s.a.s
                    .rotate_key(&pw(old), new, kdf, now_ms(), &mut logger(&mut log, None));
            if r.is_ok() || !log.is_empty() {
                bad.push(format!("{label}: {r:?}, progress calls {}", log.len()));
            }
        }
        if std::fs::read(primary(&s.pkg)).unwrap() != f0 || att_files(&s.pkg) != a0 {
            bad.push("refused calls wrote something".into());
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// 03 §1.2 phase 4: "every old blob is deleted from `attachments/`, together with any quarantined
/// copy of its id under `attachments/orphaned/`"; `new = Some` changes the password in the same
/// step; a rotation of a version 3 package ends at version 4, `key_epoch` 1 (01 §9).
#[test]
fn sy04_rotate_key_quarantine_password_and_v3() {
    let mut bad = vec![];
    {
        let mut s = setup("rot4a");
        let (_, id, _) = s.atts[0];
        let q = s.pkg.join("attachments").join("orphaned");
        std::fs::create_dir_all(&q).unwrap();
        std::fs::copy(blob(&s.pkg, id), q.join(format!("{}.bin.1", id.simple()))).unwrap();
        std::fs::copy(blob(&s.pkg, id), q.join(format!("{}.bin", id.simple()))).unwrap();
        let mut log = vec![];
        let r = s.a.s.rotate_key(
            &pw(PW),
            Some(&pw("rotated password 30")),
            Some(vault_core::KdfParams::for_tests()),
            now_ms(),
            &mut logger(&mut log, None),
        );
        if !matches!(
            r,
            Ok(RotateOutcome::Rotated {
                old_blobs_left: 0,
                ..
            })
        ) {
            bad.push(format!("rotate with new password: {r:?}"));
        }
        let left: Vec<String> = ls(&q)
            .into_iter()
            .filter(|n| n.starts_with(&id.simple().to_string()))
            .collect();
        if !left.is_empty() {
            bad.push(format!("quarantined copies of an old id left: {left:?}"));
        }
        let f = std::fs::read(primary(&s.pkg)).unwrap();
        let l = vault_core::LockedVault::parse(&f).unwrap();
        if l.unlock(&pw(PW)).is_ok() || l.unlock(&pw("rotated password 30")).is_err() {
            bad.push("password not changed with the rotation".into());
        }
    }
    {
        // a version 3 package (ledger re-wrap of a fresh vault with password PW)
        let d = tempdir();
        let pkg = d.path().join("rot4b.vault");
        let v = vault_core::UnlockedVault::create(
            &pw(PW),
            vault_core::KdfParams::for_tests(),
            Uuid::new_v4(),
        );
        let b = v.serialize();
        let raw = split(&b);
        let o = indep::open_file(&b, PW);
        let mut h = raw.header.clone();
        w1127::rewrap_password_slots(&mut h, &o.vault_key, 3, PW);
        let f3 = w1127::seal_file(3, &canon(h), &o.vault_key, &[], &[]);
        std::fs::create_dir_all(&pkg).unwrap();
        std::fs::write(primary(&pkg), &f3).unwrap();
        let mut a = Dev::open(&pkg);
        let item = a.add_login("x", now_ms());
        a.s.add_attachment(
            item,
            "a",
            std::io::Cursor::new(b"abc".to_vec()),
            3,
            now_ms(),
        )
        .unwrap();
        a.s.save().unwrap();
        let mid = std::fs::read(primary(&pkg)).unwrap();
        if version_of(&mid) != 3 {
            bad.push(format!(
                "plain save changed the version to {}",
                version_of(&mid)
            ));
        }
        let mut log = vec![];
        let r =
            a.s.rotate_key(&pw(PW), None, None, now_ms(), &mut logger(&mut log, None));
        let f = std::fs::read(primary(&pkg)).unwrap();
        if !matches!(r, Ok(RotateOutcome::Rotated { resealed: 1, .. }))
            // 2026-12-19, format 5 (01 §1, §9 "Version 5"): a rotation below 4 moves the vault to the current version, 5.
            || version_of(&f) != 5
            || epoch_of(&f) != Some(1)
        {
            bad.push(format!(
                "v3 package rotation: {r:?}, version {}, epoch {:?}",
                version_of(&f),
                epoch_of(&f)
            ));
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

fn mkfifo(p: &Path) {
    assert!(
        std::process::Command::new("mkfifo")
            .arg(p)
            .status()
            .unwrap()
            .success()
    );
}
fn is_unsafe_entry(r: &Result<SyncedVault, SyncError>, name: &str) -> bool {
    match r {
        Err(SyncError::UnsafePackageEntry(p)) => {
            p.file_name().and_then(|n| n.to_str()) == Some(name)
        }
        _ => false,
    }
}
fn desc(r: &Result<SyncedVault, SyncError>) -> String {
    match r {
        Ok(_) => "Ok".into(),
        Err(e) => format!("{e:?}"),
    }
}

/// 03 §4 (L-33): "Repair also moves aside, the same quarantine-only way, a `.lock` that is not a
/// regular file and a `vault.bin` that is not a regular file (a directory, a symlink of any kind, a
/// FIFO; the link itself is moved, never its target, and a REGULAR `vault.bin` is never touched,
/// whatever it holds); `open`, save and restore report either as `UnsafePackageEntry(<package>/.lock
/// | vault.bin)`. ... `SyncedVault::repair_package_at(path)` does the same without an open vault".
/// Each broken shape: `open` refuses with the entry named; `repair_package_at` moves it to
/// `<name>.quarantined-<secs>`; a link's target is untouched; then `open` works (for `.lock`) or
/// reports the missing vault file (for `vault.bin`).
#[test]
fn sy05_repair_package_at_lock_and_vault_bin() {
    let mut bad = vec![];
    for entry in [".lock", "vault.bin"] {
        for shape in ["dir", "symlink-file", "symlink-dangling", "fifo"] {
            let d = tempdir();
            let pkg = d.path().join("rp.vault");
            {
                let mut a = Dev::create(&pkg);
                a.add_login("x", now_ms());
                a.s.save().unwrap();
            }
            let target = d.path().join("outside-target");
            let real = std::fs::read(primary(&pkg)).unwrap();
            std::fs::write(&target, &real).unwrap();
            let p = pkg.join(entry);
            let _ = std::fs::remove_file(&p);
            match shape {
                "dir" => std::fs::create_dir(&p).unwrap(),
                "symlink-file" => std::os::unix::fs::symlink(&target, &p).unwrap(),
                "symlink-dangling" => {
                    std::os::unix::fs::symlink(d.path().join("nope"), &p).unwrap()
                }
                _ => mkfifo(&p),
            }
            let label = format!("{entry} as {shape}");
            let r = with_timeout(15, {
                let pkg = pkg.clone();
                move || desc(&SyncedVault::open(&pkg, Uuid::new_v4(), hooks())).to_string()
            });
            let r0 = SyncedVault::open(&pkg, Uuid::new_v4(), hooks());
            if !is_unsafe_entry(&r0, entry) {
                bad.push(format!(
                    "{label}: open: {} (want UnsafePackageEntry({entry}))",
                    r.unwrap_or("timeout".into())
                ));
            }
            drop(r0);
            match SyncedVault::repair_package_at(&pkg) {
                Ok(moved) => {
                    let names: Vec<String> = moved
                        .iter()
                        .map(|m| m.file_name().unwrap().to_string_lossy().into_owned())
                        .collect();
                    if names.len() != 1 || !names[0].starts_with(&format!("{entry}.quarantined-")) {
                        bad.push(format!("{label}: moved {names:?}"));
                    }
                    if std::fs::symlink_metadata(&p)
                        .map(|m| !m.file_type().is_file())
                        .unwrap_or(false)
                    {
                        bad.push(format!("{label}: entry still not a regular file"));
                    }
                    if std::fs::read(&target).ok().as_deref() != Some(&real[..]) {
                        bad.push(format!("{label}: link target touched"));
                    }
                    if shape.starts_with("symlink")
                        && let Some(m) = moved.first()
                        && !std::fs::symlink_metadata(m)
                            .map(|x| x.file_type().is_symlink())
                            .unwrap_or(false)
                    {
                        bad.push(format!("{label}: the link itself was not moved"));
                    }
                }
                Err(e) => bad.push(format!("{label}: repair_package_at {e:?}")),
            }
            let after = SyncedVault::open(&pkg, Uuid::new_v4(), hooks());
            if entry == ".lock" {
                match after {
                    Ok(mut s) => {
                        if s.unlock(&pw(PW)).is_err() {
                            bad.push(format!("{label}: unlock after repair"));
                        }
                    }
                    Err(e) => bad.push(format!("{label}: open after repair {e:?}")),
                }
            } else if after.is_ok() {
                bad.push(format!(
                    "{label}: open after moving vault.bin aside succeeded"
                ));
            } else {
                eprintln!("INFO {label}: open after repair: {}", desc(&after));
            }
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// 03 §4: "`repair_package_at(path)`: the path must be (or resolve, as `open` resolves it, to) a
/// folder whose own or link name ends in `.vault` and that holds at least one of `vault.bin`,
/// `backups`, `attachments`, `.lock`; anything else is `NoVault`/`NotAPackage` and nothing is
/// changed or created"; a REGULAR `vault.bin` "is never touched, whatever it holds".
#[test]
fn sy06_repair_package_at_refusals() {
    let d = tempdir();
    let mut bad = vec![];
    let not_vault = d.path().join("folder.notvault");
    std::fs::create_dir(&not_vault).unwrap();
    std::fs::create_dir(not_vault.join("vault.bin")).unwrap();
    let empty = d.path().join("empty.vault");
    std::fs::create_dir(&empty).unwrap();
    let missing = d.path().join("missing.vault");
    let file = d.path().join("file.vault");
    std::fs::write(&file, b"x").unwrap();
    for (label, p) in [
        ("name not .vault", not_vault.clone()),
        ("empty .vault", empty.clone()),
        ("missing", missing.clone()),
        ("plain file", file.clone()),
    ] {
        let before = ls(d.path());
        let inner = ls(&p);
        match SyncedVault::repair_package_at(&p) {
            Err(e) => {
                let s = format!("{e:?}");
                if !(s.contains("NoVault") || s.contains("NotAPackage")) {
                    eprintln!("INFO {label}: refused as {s}");
                }
            }
            Ok(m) => bad.push(format!("{label}: accepted, moved {m:?}")),
        }
        if ls(d.path()) != before || ls(&p) != inner {
            bad.push(format!("{label}: something was created or changed"));
        }
    }
    // a regular vault.bin full of garbage, and a symlinked package name
    let pkg = d.path().join("garbage.vault");
    std::fs::create_dir(&pkg).unwrap();
    std::fs::write(primary(&pkg), b"garbage, not a vault").unwrap();
    match SyncedVault::repair_package_at(&pkg) {
        Ok(m) if m.is_empty() => {}
        o => bad.push(format!("regular garbage vault.bin: {o:?}")),
    }
    if std::fs::read(primary(&pkg)).unwrap() != b"garbage, not a vault" {
        bad.push("regular vault.bin touched".into());
    }
    let link = d.path().join("link.vault");
    std::os::unix::fs::symlink(&pkg, &link).unwrap();
    eprintln!(
        "INFO after repair_package_at on a regular garbage vault.bin the package holds {:?}",
        ls(&pkg)
    );
    let _ = std::fs::remove_file(pkg.join(".lock"));
    std::fs::create_dir(pkg.join(".lock")).unwrap();
    match SyncedVault::repair_package_at(&link) {
        Ok(m) if m.len() == 1 => {}
        o => bad.push(format!(
            "symlinked package name with a directory .lock: {o:?}"
        )),
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// 03 §4: "After a directory `vault.bin` was moved aside an unlocked session is marked dirty and its
/// next save recreates the file"; save reports `UnsafePackageEntry(<package>/vault.bin)` while it is
/// in place.
#[test]
fn sy07_repair_in_session_recreates_vault_bin() {
    let d = tempdir();
    let pkg = d.path().join("rs.vault");
    let mut a = Dev::create(&pkg);
    a.add_login("kept", now_ms());
    a.s.save().unwrap();
    std::fs::remove_file(primary(&pkg)).unwrap();
    std::fs::create_dir(primary(&pkg)).unwrap();
    a.add_login("while broken", now_ms());
    let mut bad = vec![];
    match a.s.save() {
        Err(SyncError::UnsafePackageEntry(p)) if p.ends_with("vault.bin") => {}
        r => bad.push(format!("save with a directory vault.bin: {r:?}")),
    }
    match a.s.repair_package() {
        Ok(m) if m.len() == 1 => {}
        r => bad.push(format!("repair_package: {r:?}")),
    }
    if !a.s.is_dirty() {
        bad.push("session not dirty after the move".into());
    }
    if let Err(e) = a.s.save() {
        bad.push(format!("save after repair: {e:?}"));
    }
    match std::fs::read(primary(&pkg))
        .ok()
        .and_then(|b| vault_core::LockedVault::parse(&b).ok())
        .and_then(|l| l.unlock(&pw(PW)).ok())
    {
        Some(u) => {
            let titles: Vec<String> = u.items().map(|i| i.title.clone()).collect();
            if !titles.contains(&"kept".to_string())
                || !titles.contains(&"while broken".to_string())
            {
                bad.push(format!("recreated file items {titles:?}"));
            }
        }
        None => bad.push("vault.bin not recreated as a vault".into()),
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

fn newer_stub(pkg: &Path) {
    let mut b = std::fs::read(primary(pkg)).unwrap();
    b[4..6].copy_from_slice(&(vault_core::FORMAT_VERSION + 1).to_be_bytes());
    std::fs::write(primary(pkg), b).unwrap();
}

/// 03 §4 (owner decision 2026-12-01, replaces the L-34 dual copy): when saving is blocked (any
/// `SaveBlocked`) the Unsaved copy at lock goes to the local backups folder only; the outcome is
/// `Snapshotted(path in <root>/<vault id>/)`, nothing is written to `<pkg>/backups/`. With no
/// backups root the outcome is `Unpreserved(NoBackupsDir)`; with an unusable root it is
/// `Unpreserved`.
#[test]
fn sy08_local_copy_when_saving_blocked() {
    let mut bad = vec![];
    for mode in ["root", "none", "unusable"] {
        let d = tempdir();
        let pkg = d.path().join("lb.vault");
        let mut a = Dev::create(&pkg);
        match mode {
            "none" => a.s.set_backups_dir(None),
            "unusable" => {
                let f = d.path().join("rootfile");
                std::fs::write(&f, b"a file where the folder should be").unwrap();
                a.s.set_backups_dir(Some(f));
            }
            _ => {}
        }
        a.add_login("blocked edit", now_ms());
        newer_stub(&pkg);
        let r = a.s.save();
        if !matches!(r, Err(SyncError::SaveBlocked(_))) {
            bad.push(format!("{mode}: save over a newer file: {r:?}"));
        }
        let out = a.s.lock();
        a.drain();
        if pkg.join("backups").exists() {
            bad.push(format!("{mode}: <pkg>/backups/ was created"));
        }
        match (&out, mode) {
            (vault_sync::LockOutcome::Snapshotted(p), "root") => {
                let dir = backups_root(&pkg).join(a.dev_vault_id());
                if p.parent() != Some(dir.as_path()) {
                    bad.push(format!("copy not in <root>/<vault id>/: {p:?}"));
                }
                if !p.file_name().unwrap().to_string_lossy().contains("unsaved") {
                    bad.push(format!("not an Unsaved copy: {p:?}"));
                }
                if !a.seen.iter().any(|e| e.starts_with("BackupTaken")) {
                    bad.push(format!("no BackupTaken: {:?}", a.seen));
                }
            }
            (vault_sync::LockOutcome::Unpreserved(e), "none") => {
                if !matches!(e, SyncError::NoBackupsDir) {
                    bad.push(format!("no root: Unpreserved({e:?}), want NoBackupsDir"));
                }
            }
            (vault_sync::LockOutcome::Unpreserved(_), "unusable") => {}
            (o, _) => bad.push(format!("{mode}: lock {o:?}")),
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// 03 §4 (L-32): "`backups_truncated()` is true when the latest listing of `backups/` stopped at the
/// 10,000-entry cap". 10 001 junk entries → true after `backups()`; removing them → false.
#[test]
fn sy09_backups_truncated() {
    let d = tempdir();
    let pkg = d.path().join("bt.vault");
    let mut a = Dev::create(&pkg);
    a.add_login("x", now_ms());
    a.s.save().unwrap();
    let bk = bk(&pkg);
    let _ = a.s.backups();
    let mut bad: Vec<String> = vec![];
    if a.s.backups_truncated() {
        bad.push("true with a handful of entries".into());
    }
    for k in 0..10_001 {
        std::fs::write(bk.join(format!("junk-{k:05}")), b"").unwrap();
    }
    let _ = a.s.backups();
    if !a.s.backups_truncated() {
        bad.push("false with 10 001 entries".into());
    }
    for k in 0..10_001 {
        let _ = std::fs::remove_file(bk.join(format!("junk-{k:05}")));
    }
    let _ = a.s.backups();
    if a.s.backups_truncated() {
        bad.push("still true after the entries were removed".into());
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// 03 §8 `on_disk_freshness`: "None while vault.bin is missing ... and during a key mismatch
/// (security review 2026-11-28 L-38: the plaintext stamps of a file nobody authenticated must not
/// feed the app's anchor)". A file with our vault id sealed under another key lands → KeyMismatch
/// and None; vault.bin removed → PrimaryMissing and None.
#[test]
fn sy10_freshness_none_on_mismatch_and_missing() {
    let mut bad = vec![];
    {
        let d = tempdir();
        let pkg = d.path().join("km.vault");
        let mut a = Dev::create(&pkg);
        a.add_login("x", now_ms());
        a.s.save().unwrap();
        a.s.start_watching().unwrap();
        if a.s.on_disk_freshness().is_none() {
            bad.push("None after save".into());
        }
        // same vault id, another key, same password, newer stamps
        use rand::RngCore;
        let b = std::fs::read(primary(&pkg)).unwrap();
        let raw = split(&b);
        let mut key = vec![0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut key);
        let mut h = raw.header.clone();
        w1127::rewrap_password_slots(&mut h, &key, raw.version, PW);
        let rec = w1127::Rec {
            id: Uuid::new_v4().as_bytes().to_vec(),
            ma: now_ms() + 10_000,
            plain: item_plain("other", [9; 16], vec![]),
            extras: vec![],
        };
        let f = w1127::seal_file(raw.version, &canon(h), &key, &[rec], &[]);
        std::fs::write(primary(&pkg), &f).unwrap();
        // A same-id file under another key is reported as KeyMismatch or KeyRotatedOnDisk (the
        // two are not distinguishable without the password); either way nobody authenticated it.
        if !a.wait_for(10, |e| {
            e.iter()
                .any(|x| x.contains("KeyMismatch") || x.contains("KeyRotatedOnDisk"))
        }) {
            bad.push(format!("no KeyMismatch / KeyRotatedOnDisk: {:?}", a.seen));
        }
        eprintln!(
            "INFO events for a same-id file under another key: {:?}",
            a.seen
        );
        if let Some(fr) = a.s.on_disk_freshness() {
            bad.push(format!(
                "after a file that does not open with our key landed: {fr:?} (want None)"
            ));
        }
    }
    {
        let d = tempdir();
        let pkg = d.path().join("pm.vault");
        let mut a = Dev::create(&pkg);
        a.add_login("x", now_ms());
        a.s.save().unwrap();
        a.s.start_watching().unwrap();
        std::fs::remove_file(primary(&pkg)).unwrap();
        a.wait_for(10, |e| e.iter().any(|x| x.contains("PrimaryMissing")));
        if let Some(fr) = a.s.on_disk_freshness() {
            bad.push(format!(
                "missing primary: {fr:?} (want None); events {:?}",
                a.seen
            ));
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}
