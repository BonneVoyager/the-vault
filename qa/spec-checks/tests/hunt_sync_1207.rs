//! Bug hunt 2026-12-07, vault-sync. Written from the specs before reading the source.
//!
//! - 03 §8 `disk_format` (05 §2.2 "no Touch ID below the current format").
//! - 03 §2 "User-chosen source files" (`open_user_file`, `read_user_file_capped`).
//! - 03 §2 "Package folder identity" and `package_replaced()`.
//! - 03 §4 "First snapshot at unlock", retention "holder displaces S" (finding 79), "Unsaved
//!   copies" covering rule (finding 61), `RestoreFromLaterKey` (finding 77), `ReplaceUnopenable`
//!   with a password that opens the file.
//! - 03 §6 step 4 blob authentication before a conflict package is discarded (finding 3).
//! - 03 §2 "Backlog bounds".
//! - 01 §2 never-stamped pre-3 file through a `SyncedVault` password unlock.
//! - 03 §5 history deletion through a provider conflict copy.
//!
//! Two or three `SyncedVault` handles on one folder, each with its own backups root, stand in for
//! Macs. A passing check shows the behaviour on these inputs only.
use secrecy::ExposeSecret;
use spec_checks::dev::*;
use spec_checks::*;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use uuid::Uuid;
use vault_core::{Field, FieldKind, Item, KdfParams, LockedVault, UnlockedVault};
use vault_sync::{RestoreMode, RestoreOutcome, SyncError, SyncedVault};

fn count(seen: &[String], prefix: &str) -> usize {
    seen.iter().filter(|e| e.starts_with(prefix)).count()
}
fn opens(b: &[u8], pass: &str) -> Option<UnlockedVault> {
    LockedVault::parse(b).ok()?.unlock(&pw(pass)).ok()
}
fn has_title(v: &UnlockedVault, title: &str) -> bool {
    v.items().any(|i| i.title == title)
}
fn disk_titles(pkg: &Path) -> Vec<String> {
    let b = std::fs::read(primary(pkg)).unwrap();
    let v = opens(&b, PW).expect("vault.bin opens");
    let mut t: Vec<String> = v.items().map(|i| i.title.clone()).collect();
    t.sort();
    t
}
fn fresh(pkg: &Path, root: &Path) -> SyncedVault {
    let mut s = SyncedVault::open(pkg, Uuid::new_v4(), hooks()).unwrap();
    s.set_backups_dir(Some(root.to_path_buf()));
    s
}
fn files_in(dir: &Path) -> Vec<(String, Vec<u8>)> {
    ls(dir)
        .into_iter()
        .filter_map(|n| std::fs::read(dir.join(&n)).ok().map(|b| (n, b)))
        .collect()
}
/// Snapshots in `dir` (not Unsaved, not damaged) that authenticate under `tag`'s key.
fn snaps_under(dir: &Path, tag: [u8; 32]) -> Vec<String> {
    files_in(dir)
        .into_iter()
        .filter(|(n, _)| {
            n.ends_with(".vault.bin") && !n.contains("-unsaved") && !n.contains("-damaged")
        })
        .filter(|(_, b)| opens(b, PW).is_some_and(|v| v.local_state_tag() == tag))
        .map(|(n, _)| n)
        .collect()
}
fn unsaved_in(dir: &Path) -> Vec<String> {
    ls(dir)
        .into_iter()
        .filter(|n| n.contains("-unsaved"))
        .collect()
}
fn hash(p: &Path) -> Option<Vec<u8>> {
    use sha2::Digest;
    std::fs::read(p)
        .ok()
        .map(|b| sha2::Sha256::digest(&b).to_vec())
}
fn mkfifo(p: &Path) {
    let st = std::process::Command::new("mkfifo")
        .arg(p)
        .status()
        .unwrap();
    assert!(st.success());
}
/// `<name>-<UTC ISO8601 with - instead of :>[-unsaved].vault.bin` for unix second `secs`.
fn bk_name(name: &str, secs: u64, unsaved: bool) -> String {
    let s = secs as i64;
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
        "{name}-{y:04}-{m:02}-{d:02}T{:02}-{:02}-{:02}Z{}.vault.bin",
        sod / 3600,
        sod % 3600 / 60,
        sod % 60,
        if unsaved { "-unsaved" } else { "" }
    )
}
fn pkg_name(pkg: &Path) -> String {
    pkg.file_stem().unwrap().to_string_lossy().into_owned()
}

// ---------------------------------------------------------------------------------------------
// 03 §8 disk_format
// ---------------------------------------------------------------------------------------------

/// 03 §8: "`disk_format(&self) -> DiskFormat` ... `Version(u16)` (magic present; any u16 as read, 0
/// and values above FORMAT_VERSION included), `NotAVault` (a regular file shorter than 6 bytes or
/// without the magic), `Unavailable` (missing, a symlink, FIFO, directory or other non-regular
/// entry ...). Opened no-follow and non-blocking ...; no lock taken, no state changed, no event;
/// works locked, unlocked and on a handle that never unlocked."
#[test]
fn hs7_01_disk_format_matrix() {
    let d = tempdir();
    let pkg = d.path().join("df.vault");
    let mut a = Dev::create(&pkg);
    a.add_login("x", now_ms());
    a.s.save().unwrap();
    let good = std::fs::read(primary(&pkg)).unwrap();
    let never = SyncedVault::open(&pkg, Uuid::new_v4(), hooks()).unwrap();
    let f = |s: &SyncedVault| format!("{:?}", s.disk_format());
    let cur = format!("Version({})", vault_core::format::FORMAT_VERSION);
    let mut bad = vec![];
    a.drain();
    a.seen.clear();
    if f(&a.s) != cur || f(&never) != cur {
        bad.push(format!(
            "current file: {} / never-unlocked {}",
            f(&a.s),
            f(&never)
        ));
    }
    let with_version = |v: u16| {
        let mut b = good.clone();
        b[4..6].copy_from_slice(&v.to_be_bytes());
        b
    };
    let cases: Vec<(&str, Vec<u8>, String)> = vec![
        ("v1 fixture", fixture("v1-basic.vault"), "Version(1)".into()),
        ("version 0", with_version(0), "Version(0)".into()),
        ("version 9", with_version(9), "Version(9)".into()),
        (
            "version 65535",
            with_version(65535),
            "Version(65535)".into(),
        ),
        ("empty", vec![], "NotAVault".into()),
        ("5 bytes of magic", b"RVLT\0".to_vec(), "NotAVault".into()),
        ("6 bytes no magic", b"XXXXXX".to_vec(), "NotAVault".into()),
        (
            "exactly 6 bytes",
            b"RVLT\x00\x04".to_vec(),
            "Version(4)".into(),
        ),
        (
            "text file",
            b"hello world, not a vault".to_vec(),
            "NotAVault".into(),
        ),
    ];
    for (what, bytes, want) in cases {
        std::fs::write(primary(&pkg), &bytes).unwrap();
        for (h, s) in [("unlocked", &a.s), ("never-unlocked", &never)] {
            if f(s) != want {
                bad.push(format!("{what} ({h}): {}, want {want}", f(s)));
            }
        }
    }
    let _ = a.s.lock();
    // non-regular entries
    std::fs::remove_file(primary(&pkg)).unwrap();
    if f(&a.s) != "Unavailable" {
        bad.push(format!("missing: {}", f(&a.s)));
    }
    let elsewhere = d.path().join("real.bin");
    std::fs::write(&elsewhere, &good).unwrap();
    std::os::unix::fs::symlink(&elsewhere, primary(&pkg)).unwrap();
    if f(&a.s) != "Unavailable" {
        bad.push(format!("symlink to a valid vault: {}", f(&a.s)));
    }
    std::fs::remove_file(primary(&pkg)).unwrap();
    mkfifo(&primary(&pkg));
    let t = Instant::now();
    let r = with_timeout(5, {
        let pkg = pkg.clone();
        move || {
            let s = SyncedVault::open(&pkg, Uuid::new_v4(), hooks());
            s.map(|s| format!("{:?}", s.disk_format()))
                .map_err(|e| format!("{e:?}"))
        }
    });
    eprintln!("INFO open over a FIFO: {r:?}");
    let ff = f(&a.s);
    if ff != "Unavailable" || t.elapsed() > Duration::from_secs(3) {
        bad.push(format!("FIFO: {ff} after {:?}", t.elapsed()));
    }
    std::fs::remove_file(primary(&pkg)).unwrap();
    std::fs::create_dir(primary(&pkg)).unwrap();
    if f(&a.s) != "Unavailable" {
        bad.push(format!("directory: {}", f(&a.s)));
    }
    std::fs::remove_dir(primary(&pkg)).unwrap();
    std::fs::write(primary(&pkg), &good).unwrap();
    a.drain();
    if !a.seen.is_empty() {
        eprintln!("INFO events after the matrix (watcher off): {:?}", a.seen);
    }
    if a.s.unlock(&pw(PW)).is_err() {
        bad.push("handle no longer unlocks after the matrix (state changed?)".into());
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

// ---------------------------------------------------------------------------------------------
// 03 §2 user-chosen source files
// ---------------------------------------------------------------------------------------------

/// 03 §2: "`open_user_file(path)` opens a file the user picked ... once, without following a final
/// symlink and without blocking, accepts only a regular file after `fstat` (a symlink, FIFO,
/// device, socket or directory is `SyncError::NotARegularFile(path)` at once), and returns the
/// length from the open handle"; "`read_user_file_capped(path, cap)` ... over `cap` it is
/// `SyncError::FileTooLarge { path, len, cap }` before any read".
#[test]
fn hs7_02_user_files() {
    let d = tempdir();
    let reg = d.path().join("pick.png");
    std::fs::write(&reg, vec![7u8; 1234]).unwrap();
    let mut bad = vec![];
    match vault_sync::open_user_file(&reg) {
        Ok((_f, n)) if n == 1234 => {}
        other => bad.push(format!("regular: {other:?}")),
    }
    let fifo = d.path().join("pipe.png");
    mkfifo(&fifo);
    let link = d.path().join("link.png");
    std::os::unix::fs::symlink(&reg, &link).unwrap();
    let dangling = d.path().join("dangling.png");
    std::os::unix::fs::symlink(d.path().join("nope"), &dangling).unwrap();
    let dir = d.path().join("dir.png");
    std::fs::create_dir(&dir).unwrap();
    for (what, p) in [
        ("fifo", fifo.clone()),
        ("symlink", link.clone()),
        ("dangling symlink", dangling.clone()),
        ("directory", dir.clone()),
        ("char device", PathBuf::from("/dev/null")),
    ] {
        let p2 = p.clone();
        let r = with_timeout(5, move || {
            vault_sync::open_user_file(&p2)
                .map(|(_, n)| n)
                .map_err(|e| format!("{e:?}"))
        });
        match r {
            Some(Err(e)) if e.starts_with("NotARegularFile") => {}
            Some(Err(e)) if what == "dangling symlink" => {
                eprintln!("INFO dangling symlink: {e}")
            }
            other => bad.push(format!("{what}: {other:?}")),
        }
        let p3 = p.clone();
        let r2 = with_timeout(5, move || {
            vault_sync::read_user_file_capped(&p3, 1 << 20)
                .map(|b| b.len())
                .map_err(|e| format!("{e:?}"))
        });
        match r2 {
            Some(Err(e)) if e.starts_with("NotARegularFile") || what == "dangling symlink" => {}
            other => bad.push(format!("read_user_file_capped {what}: {other:?}")),
        }
    }
    match vault_sync::read_user_file_capped(&reg, 1234) {
        Ok(b) if b.len() == 1234 && b.iter().all(|x| *x == 7) => {}
        other => bad.push(format!("cap == len: {:?}", other.map(|b| b.len()))),
    }
    match vault_sync::read_user_file_capped(&reg, 1233) {
        Err(SyncError::FileTooLarge { len, cap, .. }) if len == 1234 && cap == 1233 => {}
        other => bad.push(format!("cap == len - 1: {:?}", other.map(|b| b.len()))),
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

// ---------------------------------------------------------------------------------------------
// 03 §2 package folder identity
// ---------------------------------------------------------------------------------------------

fn tree(p: &Path) -> Vec<String> {
    let out = std::process::Command::new("find")
        .arg(p)
        .output()
        .unwrap()
        .stdout;
    let mut v: Vec<String> = String::from_utf8_lossy(&out)
        .lines()
        .map(|l| l.replacen(&p.to_string_lossy().to_string(), "", 1))
        .collect();
    v.sort();
    v
}

/// 03 §2 "Package folder identity": "before every write into the package the path is checked
/// again ... A path that is missing, a symlink (even one that points back at the original), not a
/// directory, or a different (device, inode) refuses the write with the existing
/// `SaveBlocked::ForeignVault` ...; nothing is created in the replacement, the vault stays dirty,
/// and `lock` still keeps the edits as an Unsaved copy"; "The block clears by itself when the
/// original folder is found at the path again"; "`package_replaced()` is true exactly while
/// `save_blocked()` reports `ForeignVault` because of the folder". Replacements tried: an empty
/// folder, a copy of the package (same vault, same content, other inode), a symlink back to the
/// moved original, a regular file. Writes tried: save, add_attachment, restore_from, repair.
#[test]
fn hs7_03_package_replaced_refuses_every_write() {
    let d = tempdir();
    let pkg = d.path().join("pi.vault");
    let moved = d.path().join("moved-away");
    let mut a = Dev::create(&pkg);
    let item = a.add_login("before", now_ms());
    a.s.save().unwrap();
    let backup = a.s.backup_now().unwrap();
    let mut bad = vec![];
    if a.s.package_replaced() {
        bad.push("package_replaced() true at start".into());
    }
    std::fs::rename(&pkg, &moved).unwrap();
    let orig_tree = tree(&moved);
    let orig_hash = hash(&primary(&moved));
    let copy_src = d.path().join("copy-src.vault");
    copy_dir(&moved, &copy_src);
    for repl in [
        "empty folder",
        "copy of the package",
        "symlink to original",
        "regular file",
    ] {
        match repl {
            "empty folder" => std::fs::create_dir(&pkg).unwrap(),
            "copy of the package" => copy_dir(&copy_src, &pkg),
            "symlink to original" => std::os::unix::fs::symlink(&moved, &pkg).unwrap(),
            _ => std::fs::write(&pkg, b"x").unwrap(),
        }
        let before = if repl == "symlink to original" || repl == "regular file" {
            vec![]
        } else {
            tree(&pkg)
        };
        a.add_login(&format!("during {repl}"), now_ms());
        let r = a.s.save();
        if !matches!(
            r,
            Err(SyncError::SaveBlocked(
                vault_sync::SaveBlocked::ForeignVault
            ))
        ) {
            bad.push(format!(
                "{repl}: save {r:?}, want SaveBlocked(ForeignVault)"
            ));
        }
        if !a.s.package_replaced() {
            bad.push(format!("{repl}: package_replaced() false"));
        }
        if !a.s.is_dirty() {
            bad.push(format!("{repl}: vault not dirty after the refusal"));
        }
        let r =
            a.s.add_attachment(item, "a.txt", &b"hello"[..], 5, now_ms());
        if r.is_ok() {
            bad.push(format!("{repl}: add_attachment accepted"));
        }
        let r = a.s.restore_from(&backup, &pw(PW));
        if r.is_ok() {
            bad.push(format!("{repl}: restore_from accepted: {r:?}"));
        }
        let r = a.s.repair_package();
        if r.is_ok() {
            eprintln!("INFO {repl}: repair_package returned {r:?}");
        }
        let after = if repl == "symlink to original" || repl == "regular file" {
            vec![]
        } else {
            tree(&pkg)
        };
        if before != after {
            bad.push(format!(
                "{repl}: replacement changed {before:?} -> {after:?}"
            ));
        }
        if tree(&moved) != orig_tree || hash(&primary(&moved)) != orig_hash {
            bad.push(format!(
                "{repl}: the moved original was written: {:?}",
                tree(&moved)
            ));
        }
        // clean the replacement
        let md = std::fs::symlink_metadata(&pkg).unwrap();
        if md.is_dir() {
            std::fs::remove_dir_all(&pkg).unwrap();
        } else {
            std::fs::remove_file(&pkg).unwrap();
        }
    }
    // the original back: the block clears, the edits land
    std::fs::rename(&moved, &pkg).unwrap();
    if a.s.package_replaced() {
        bad.push("package_replaced() still true with the original back".into());
    }
    match a.s.save() {
        Ok(()) => {
            let t = disk_titles(&pkg);
            for k in ["during empty folder", "during regular file", "before"] {
                if !t.iter().any(|x| x == k) {
                    bad.push(format!("after return: {k:?} not on disk ({t:?})"));
                }
            }
        }
        Err(e) => bad.push(format!("save with the original back: {e:?}")),
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 03 §2: "While the folder is replaced: ... an unlock opens the copy the handle already holds ...
/// and takes no first snapshot ... from the replacement"; "`lock` still keeps the edits as an
/// Unsaved copy". A handle that locked, then the folder is swapped for a copy that holds an item
/// the handle never saw: the unlock must not show it, and no snapshot appears.
#[test]
fn hs7_04_unlock_while_replaced_uses_held_copy() {
    let d = tempdir();
    let pkg = d.path().join("ph.vault");
    let mut a = Dev::create(&pkg);
    a.add_login("held", now_ms());
    a.s.save().unwrap();
    let bk = a.bk();
    let tag = a.v().local_state_tag();
    let snaps0 = snaps_under(&bk, tag).len();
    let _ = a.s.lock();
    let moved = d.path().join("away.vault");
    std::fs::rename(&pkg, &moved).unwrap();
    copy_dir(&moved, &pkg);
    {
        let mut other = SyncedVault::open(&pkg, Uuid::new_v4(), hooks()).unwrap();
        other.unlock(&pw(PW)).unwrap();
        let dev = Uuid::new_v4();
        other
            .edit(|v| v.insert(Item::new("planted in replacement", dev, now_ms()), now_ms()))
            .unwrap();
        other.save().unwrap();
        let _ = other.lock();
    }
    let mut bad = vec![];
    match a.s.unlock(&pw(PW)) {
        Ok(()) => {
            if has_title(a.v(), "planted in replacement") {
                bad.push("unlock adopted the replacement's vault.bin".into());
            }
            if !has_title(a.v(), "held") {
                bad.push("held copy lacks its item".into());
            }
        }
        Err(e) => eprintln!("INFO unlock while replaced: {e:?}"),
    }
    let snaps1 = snaps_under(&bk, tag).len();
    if snaps1 != snaps0 {
        bad.push(format!("snapshots {snaps0} -> {snaps1} while replaced"));
    }
    if a.s.vault().is_some() {
        a.drain();
        if a.s
            .vault()
            .is_some_and(|v| has_title(v, "planted in replacement"))
        {
            bad.push("poll merged the replacement".into());
        }
        a.add_login("edit while replaced", now_ms());
        match a.s.lock() {
            vault_sync::LockOutcome::Snapshotted(p) => {
                let b = std::fs::read(&p).unwrap();
                if !opens(&b, PW).is_some_and(|v| has_title(&v, "edit while replaced")) {
                    bad.push("Unsaved copy lacks the edit".into());
                }
            }
            o => bad.push(format!("lock while replaced: {o:?}")),
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

// ---------------------------------------------------------------------------------------------
// 03 §4 first snapshot at unlock
// ---------------------------------------------------------------------------------------------

/// 03 §4 "First snapshot at unlock": "it fires only while this Mac holds no snapshot of the vault
/// that authenticates under the session's key"; "those exact bytes are written"; "it does NOT count
/// for the 1-hour rule within the session that wrote it ... so the first save after the unlock still
/// takes its own snapshot"; "after a restart it is an ordinary snapshot". Mac A edits and saves; Mac
/// B (fresh root) unlocks: one snapshot equal to vault.bin; B saves twice: one more; lock and
/// unlock: none; a new B process unlocks and saves within the hour: none.
#[test]
fn hs7_05_first_snapshot_at_unlock_and_hourly_exemption() {
    let d = tempdir();
    let pkg = d.path().join("fs.vault");
    let mut a = Dev::create(&pkg);
    a.add_login("from A", now_ms());
    a.s.save().unwrap();
    let disk = std::fs::read(primary(&pkg)).unwrap();
    let root_b = d.path().join("root-b");
    let mut b = fresh(&pkg, &root_b);
    b.unlock(&pw(PW)).unwrap();
    let bk = b.backups_vault_dir().unwrap();
    let tag = b.vault().unwrap().local_state_tag();
    let mut bad = vec![];
    let s1 = snaps_under(&bk, tag);
    if s1.len() != 1 {
        bad.push(format!("after unlock: {s1:?}, want one snapshot"));
    } else if std::fs::read(bk.join(&s1[0])).unwrap() != disk {
        bad.push("unlock snapshot is not the exact bytes of vault.bin".into());
    }
    let dev = Uuid::new_v4();
    b.edit(|v| v.insert(Item::new("B edit 1", dev, now_ms()), now_ms()))
        .unwrap();
    b.save().unwrap();
    let s2 = snaps_under(&bk, tag);
    if s2.len() != 2 {
        bad.push(format!(
            "after the first save: {s2:?}, want 2 (the unlock snapshot does not count)"
        ));
    }
    if !s2.iter().any(|n| {
        opens(&std::fs::read(bk.join(n)).unwrap(), PW).is_some_and(|v| has_title(&v, "B edit 1"))
    }) {
        bad.push("no snapshot holds the first edit".into());
    }
    b.edit(|v| v.insert(Item::new("B edit 2", dev, now_ms()), now_ms()))
        .unwrap();
    b.save().unwrap();
    let _ = b.lock();
    b.unlock(&pw(PW)).unwrap();
    let s3 = snaps_under(&bk, tag);
    if s3.len() != 2 {
        bad.push(format!("after second save + lock/unlock: {s3:?}, want 2"));
    }
    let _ = b.lock();
    drop(b);
    let mut b2 = fresh(&pkg, &root_b);
    b2.unlock(&pw(PW)).unwrap();
    b2.edit(|v| v.insert(Item::new("B2 edit", dev, now_ms()), now_ms()))
        .unwrap();
    b2.save().unwrap();
    let s4 = snaps_under(&bk, tag);
    if s4.len() != 2 {
        bad.push(format!(
            "new process within the hour: {s4:?}, want 2 (ordinary snapshots count)"
        ));
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 03 §4: "It runs once, when automatic backups are on and a root is set: at the end of the unlock,
/// or at the next `set_backups_dir` before the next lock ...; a lock drops it, and
/// `set_backup_enabled(true)` alone does not run it".
#[test]
fn hs7_06_first_snapshot_arming_rules() {
    let d = tempdir();
    let pkg = d.path().join("ar.vault");
    let mut a = Dev::create(&pkg);
    a.add_login("x", now_ms());
    a.s.save().unwrap();
    let _ = a.s.lock();
    let mut bad = vec![];
    // root set after the unlock
    let r1 = d.path().join("r1");
    let mut b = SyncedVault::open(&pkg, Uuid::new_v4(), hooks()).unwrap();
    b.unlock(&pw(PW)).unwrap();
    let tag = b.vault().unwrap().local_state_tag();
    b.set_backups_dir(Some(r1.clone()));
    let bk1 = b.backups_vault_dir().unwrap();
    let n = snaps_under(&bk1, tag).len();
    if n != 1 {
        bad.push(format!("root set after unlock: {n} snapshots, want 1"));
    }
    // lock drops it
    let r2 = d.path().join("r2");
    let mut c = SyncedVault::open(&pkg, Uuid::new_v4(), hooks()).unwrap();
    c.unlock(&pw(PW)).unwrap();
    let _ = c.lock();
    c.set_backups_dir(Some(r2.clone()));
    let bk2 = c.backups_vault_dir().unwrap();
    let n = snaps_under(&bk2, tag).len();
    if n != 0 {
        bad.push(format!("root set after a lock: {n} snapshots, want 0"));
    }
    c.unlock(&pw(PW)).unwrap();
    let n = snaps_under(&bk2, tag).len();
    if n != 1 {
        bad.push(format!("next unlock with a root: {n}, want 1"));
    }
    // disabled, then enabled without an unlock
    let r3 = d.path().join("r3");
    let mut e = fresh(&pkg, &r3);
    e.set_backup_enabled(false);
    e.unlock(&pw(PW)).unwrap();
    let bk3 = e.backups_vault_dir().unwrap();
    let n0 = snaps_under(&bk3, tag).len();
    e.set_backup_enabled(true);
    let n1 = snaps_under(&bk3, tag).len();
    let _ = e.lock();
    e.unlock(&pw(PW)).unwrap();
    let n2 = snaps_under(&bk3, tag).len();
    if (n0, n1, n2) != (0, 0, 1) {
        bad.push(format!(
            "disabled/enabled: {n0} at unlock, {n1} after enabling, {n2} after next unlock; want 0,0,1"
        ));
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 03 §4: "Unsaved and damaged copies never count"; "same-id files under another key in the folder
/// have no effect"; "the first that authenticates under the session key ends the check with nothing
/// written". (a) A folder holding only an Unsaved copy and a snapshot of the same vault id under
/// another key: one snapshot is taken. (b) A folder holding an authenticating snapshot from two
/// days ago: none.
#[test]
fn hs7_07_first_snapshot_ignores_unsaved_and_other_key() {
    let d = tempdir();
    let pkg = d.path().join("ok.vault");
    let mut a = Dev::create(&pkg);
    a.add_login("x", now_ms());
    a.s.save().unwrap();
    let file = std::fs::read(primary(&pkg)).unwrap();
    let _ = a.s.lock();
    let mut other_key = opens(&file, PW).unwrap();
    other_key.rotate_vault_key(&pw(PW), now_ms()).unwrap();
    let ok_bytes = other_key.serialize();
    let mut bad = vec![];
    // (a)
    let ra = d.path().join("ra");
    let mut b = fresh(&pkg, &ra);
    let id = opens(&file, PW).unwrap().vault_id().to_string();
    let bka = ra.join(&id);
    std::fs::create_dir_all(&bka).unwrap();
    let old = now_secs() - 2 * 86_400;
    std::fs::write(bka.join(bk_name("ok", old, true)), &file).unwrap();
    std::fs::write(bka.join(bk_name("ok", old + 60, false)), &ok_bytes).unwrap();
    b.unlock(&pw(PW)).unwrap();
    let tag = b.vault().unwrap().local_state_tag();
    let n = snaps_under(&bka, tag).len();
    if n != 1 {
        bad.push(format!(
            "(a) Unsaved + other-key snapshot only: {n} new snapshots, want 1: {:?}",
            ls(&bka)
        ));
    }
    // (b)
    let rb = d.path().join("rb");
    let bkb = rb.join(&id);
    std::fs::create_dir_all(&bkb).unwrap();
    std::fs::write(bkb.join(bk_name("ok", old, false)), &file).unwrap();
    let mut c = fresh(&pkg, &rb);
    c.unlock(&pw(PW)).unwrap();
    if ls(&bkb).len() != 1 {
        bad.push(format!(
            "(b) an authenticating snapshot exists, yet: {:?}",
            ls(&bkb)
        ));
    }
    let _ = b.lock();
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 03 §4: armed only by an unlock "that read and opened the file on disk, not the verified copy
/// over a tampered file, with the vault clean and saveable". A handle verifies the file, locks;
/// one bit of the password slot is flipped; the unlock heals from the verified copy (§8) with a
/// root newly set: no snapshot of either the tampered or the healed state.
#[test]
fn hs7_08_no_first_snapshot_over_a_healed_file() {
    let d = tempdir();
    let pkg = d.path().join("ht.vault");
    let mut s = SyncedVault::create(
        &pkg,
        &pw(PW),
        KdfParams::for_tests(),
        Uuid::new_v4(),
        hooks(),
    )
    .unwrap();
    let dev = Uuid::new_v4();
    s.edit(|v| v.insert(Item::new("x", dev, now_ms()), now_ms()))
        .unwrap();
    s.save().unwrap();
    let _ = s.lock();
    s.unlock(&pw(PW)).unwrap();
    let _ = s.lock();
    let mut b = std::fs::read(primary(&pkg)).unwrap();
    let raw = split(&b);
    let sl = get(&raw.header, "slots").unwrap().as_array().unwrap()[0].clone();
    let wk = bytes_of(get(&sl, "wrapped_key").unwrap());
    let pos = b.windows(wk.len()).position(|w| w == wk).unwrap();
    b[pos + 3] ^= 1;
    std::fs::write(primary(&pkg), &b).unwrap();
    let root = d.path().join("root");
    s.set_backups_dir(Some(root.clone()));
    let r = s.unlock(&pw(PW));
    eprintln!("INFO unlock over a slot flip after verification: {r:?}");
    let bk = s.backups_vault_dir().unwrap();
    let snaps: Vec<String> = ls(&bk)
        .into_iter()
        .filter(|n| !n.contains("-damaged") && !n.contains("-unsaved"))
        .collect();
    assert!(
        snaps.is_empty(),
        "first snapshot taken over a healed file: {snaps:?}"
    );
}

// ---------------------------------------------------------------------------------------------
// 03 §4 retention: holder displaces S only if merging S into it changes nothing (finding 79)
// ---------------------------------------------------------------------------------------------

/// 03 §4: "A holder displaces a snapshot S only if merging S, opened under the session key, into the
/// holder changes nothing ... (this replaced the L-49 rule ... which was per item: after a rollback,
/// a title edit on the same item lifted its stamp past S's while its password was still the old one,
/// and S, the only copy of the newer password, could be pruned)". Exactly that shape, five days ago
/// in one daily bucket: S holds password P2; H (later that day) is a rollback to P1 plus a title
/// edit, as new as S on newest stamp, slots stamp and record count. S must stay.
#[test]
fn hs7_09_holder_with_rolled_back_password_does_not_displace() {
    const DAY: u64 = 86_400;
    let now = now_secs();
    let day0 = (now / DAY - 5) * DAY;
    let created = day0 - 10 * DAY;
    let dev = Uuid::new_v4();
    let mut v =
        UnlockedVault::create_with_created_at(&pw(PW), KdfParams::for_tests(), dev, created);
    let at = |s: u64| s * 1000;
    let mut it = Item::new("site", dev, at(created));
    let f = Field::new("password", FieldKind::Password, pw("P1"), at(created));
    let fid = f.id;
    it.fields.push(f);
    let item = v.insert(it, at(created));
    let base = v.serialize();
    // S: P2 at day0 01:00
    let mut s = opens(&base, PW).unwrap();
    s.set_field(item, fid, pw("P2"), at(day0 + 3600)).unwrap();
    let s_bytes = s.serialize();
    // H: rollback to base, title edit at 02:00
    let mut h = opens(&base, PW).unwrap();
    h.update(item, at(day0 + 7200), |it| it.title = "site renamed".into())
        .unwrap();
    let h_bytes = h.serialize();
    // control pair the next day: C1 then C2 = C1 + title edit (C2 holds everything C1 holds)
    let d1 = day0 + DAY;
    let mut c = opens(&s_bytes, PW).unwrap();
    c.update(item, at(d1 + 3600), |it| it.title = "c1".into())
        .unwrap();
    let c1 = c.serialize();
    c.update(item, at(d1 + 7200), |it| it.title = "c2".into())
        .unwrap();
    let c2 = c.serialize();
    // current: H's state merged with C2 (so everything), written as vault.bin
    let mut cur = opens(&c2, PW).unwrap();
    cur.merge_from(&opens(&h_bytes, PW).unwrap()).unwrap();
    let d = tempdir();
    let pkg = d.path().join("rb.vault");
    std::fs::create_dir_all(&pkg).unwrap();
    std::fs::write(primary(&pkg), cur.serialize()).unwrap();
    let mut a = Dev::open(&pkg);
    let dir = a.bk();
    let (sn, hn, c1n, c2n) = (
        bk_name("rb", day0 + 3700, false),
        bk_name("rb", day0 + 7300, false),
        bk_name("rb", d1 + 3700, false),
        bk_name("rb", d1 + 7300, false),
    );
    for (n, b) in [(&sn, &s_bytes), (&hn, &h_bytes), (&c1n, &c1), (&c2n, &c2)] {
        std::fs::write(dir.join(n), b).unwrap();
    }
    a.add_login("trigger", now_ms());
    a.s.save().unwrap();
    a.s.backup_now().unwrap();
    let names = ls(&dir);
    eprintln!("INFO hs7_09: {names:?}");
    let mut bad: Vec<String> = vec![];
    if !names.contains(&sn) {
        bad.push("S (the only copy of P2) was pruned by a rolled-back holder".into());
    }
    if !names.contains(&hn) || !names.contains(&c2n) {
        bad.push("a day's newest snapshot was pruned".into());
    }
    eprintln!(
        "INFO hs7_09 control C1 {}",
        if names.contains(&c1n) {
            "kept"
        } else {
            "pruned"
        }
    );
    assert!(bad.is_empty(), "{bad:#?}");
}

// ---------------------------------------------------------------------------------------------
// 03 §4 Unsaved copies covering rule (finding 61)
// ---------------------------------------------------------------------------------------------

fn pw_of(v: &UnlockedVault, id: Uuid) -> String {
    v.get(id)
        .and_then(|i| i.field("password"))
        .map(|f| f.value.expose_secret().to_string())
        .unwrap_or_default()
}

/// 03 §4 "Unsaved copies": "An existing copy holds the edits only when it has the same slots, holds
/// every item of the live vault ... equal in every part ..., and merging the live vault into it
/// changes nothing (finding 61: "merging changes nothing" alone also held when the copy carried a
/// NEWER, different value for a field, which wins the merge, so `lock` reported the edit as kept
/// while no copy held it"); "A copy with equal values under other stamps does not count"; and the
/// converse "a new copy only when no existing Unsaved copy already holds the edits". Three planted
/// Unsaved copies, one lock each.
#[test]
fn hs7_10_unsaved_covering_rule() {
    let mut bad = vec![];
    for case in ["newer value", "same values other stamps", "superset"] {
        let d = tempdir();
        let pkg = d.path().join("uc.vault");
        let mut a = Dev::create(&pkg);
        let x = a.add_login("X", now_ms());
        a.s.save().unwrap();
        let t_live = now_ms() + 5;
        a.s.edit(|v| v.set_field_named(x, "password", pw("v-live"), t_live))
            .unwrap()
            .unwrap();
        let live = a.v().serialize();
        let planted = match case {
            "newer value" => {
                let mut u = opens(&live, PW).unwrap();
                u.set_field_named(x, "password", pw("v-newer"), t_live + 60_000)
                    .unwrap();
                u.serialize()
            }
            "same values other stamps" => {
                let mut u = opens(&live, PW).unwrap();
                u.update(x, t_live + 60_001, |it| {
                    let f = it.fields.iter_mut().find(|f| f.name == "password").unwrap();
                    f.modified_at += 60_000;
                })
                .unwrap();
                u.serialize()
            }
            _ => {
                let mut u = opens(&live, PW).unwrap();
                let dev = u.device_id();
                u.insert(Item::new("extra in copy", dev, t_live + 1), t_live + 1);
                u.serialize()
            }
        };
        let dir = a.bk();
        let pname = bk_name(&pkg_name(&pkg), now_secs() - 600, true);
        std::fs::write(dir.join(&pname), &planted).unwrap();
        let before = unsaved_in(&dir);
        let out = a.s.lock();
        let after = unsaved_in(&dir);
        let new: Vec<_> = after.iter().filter(|n| !before.contains(n)).collect();
        let holds_live = after.iter().any(|n| {
            opens(&std::fs::read(dir.join(n)).unwrap(), PW)
                .is_some_and(|v| pw_of(&v, x) == "v-live")
        });
        eprintln!("INFO hs7_10 {case}: {out:?}, new copies {new:?}");
        match case {
            "superset" => {
                if !new.is_empty() {
                    bad.push(format!(
                        "{case}: a new copy although the planted one holds every live item equal: {new:?}"
                    ));
                }
            }
            _ => {
                if new.is_empty() || !holds_live {
                    bad.push(format!(
                        "{case}: lock {out:?} wrote no copy holding v-live (new {new:?})"
                    ));
                }
            }
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 03 §4: "The same check serves `lock` and the pre-restore copy." A dirty session with a planted
/// Unsaved copy that carries a newer value restores a backup: a new Unsaved copy holding the live
/// edit must exist afterwards.
#[test]
fn hs7_11_pre_restore_copy_uses_the_covering_rule() {
    let d = tempdir();
    let pkg = d.path().join("pr.vault");
    let mut a = Dev::create(&pkg);
    let x = a.add_login("X", now_ms());
    a.s.save().unwrap();
    let backup = a.s.backup_now().unwrap();
    let t_live = now_ms() + 5;
    a.s.edit(|v| v.set_field_named(x, "password", pw("v-live"), t_live))
        .unwrap()
        .unwrap();
    let mut u = opens(&a.v().serialize(), PW).unwrap();
    u.set_field_named(x, "password", pw("v-newer"), t_live + 60_000)
        .unwrap();
    let dir = a.bk();
    std::fs::write(
        dir.join(bk_name(&pkg_name(&pkg), now_secs() - 600, true)),
        u.serialize(),
    )
    .unwrap();
    // the save of the live edit must not happen first: make vault.bin unreadable as ours? No: the
    // restore writes the Unsaved copy only "when it is dirty", which it is.
    let r = a.s.restore_from(&backup, &pw(PW));
    eprintln!("INFO restore: {r:?}");
    let holds = unsaved_in(&dir).iter().any(|n| {
        opens(&std::fs::read(dir.join(n)).unwrap(), PW).is_some_and(|v| pw_of(&v, x) == "v-live")
    });
    let in_vault = std::fs::read(primary(&pkg))
        .ok()
        .and_then(|b| opens(&b, PW))
        .is_some_and(|v| {
            v.get(x).is_some_and(|i| {
                i.history
                    .iter()
                    .any(|h| h.value.expose_secret() == "v-live")
            })
        });
    assert!(
        holds || in_vault,
        "the live edit v-live is in no Unsaved copy and not in the restored vault's history: {:?}",
        unsaved_in(&dir)
    );
}

// ---------------------------------------------------------------------------------------------
// 03 §4 RestoreFromLaterKey (finding 77)
// ---------------------------------------------------------------------------------------------

/// 03 §4: "Refused with nothing changed: a backup under another key whose authenticated `key_epoch`
/// is ABOVE the open vault's (`SyncError::RestoreFromLaterKey { backup_epoch, vault_epoch }` ...
/// checked before any copy is written; equal epochs under different keys ... stay allowed". A replay
/// of the pre-rotation file opened with the (unchanged) password, then a restore of a post-rotation
/// backup; then the allowed shapes: equal epochs, lower epoch.
#[test]
fn hs7_12_restore_from_later_key_refused_before_any_copy() {
    let d = tempdir();
    let pkg = d.path().join("lk.vault");
    let mut a = Dev::create(&pkg);
    a.add_login("base", now_ms());
    a.s.save().unwrap();
    let pre = a.s.backup_now().unwrap();
    let old_file = std::fs::read(primary(&pkg)).unwrap();
    a.s.rotate_key(&pw(PW), None, None, now_ms(), &mut |_| {
        vault_sync::ResealControl::Continue
    })
    .unwrap();
    a.add_login("after rotation", now_ms());
    a.s.save().unwrap();
    let b1 = a.s.backup_now().unwrap();
    let _ = a.s.lock();
    let mut bad = vec![];
    // replay
    std::fs::write(primary(&pkg), &old_file).unwrap();
    let mut c = fresh(&pkg, &backups_root(&pkg));
    c.unlock(&pw(PW)).unwrap();
    if c.vault().unwrap().key_epoch() != 0 {
        bad.push("replayed file is not at epoch 0".into());
    }
    let dir = c.backups_vault_dir().unwrap();
    // the first snapshot at unlock may have run; take the listing now
    let before_ls = ls(&dir);
    let before_disk = hash(&primary(&pkg));
    match c.restore_from(&b1, &pw(PW)) {
        Err(SyncError::RestoreFromLaterKey {
            backup_epoch: 1,
            vault_epoch: 0,
        }) => {}
        other => bad.push(format!("later-key backup: {other:?}")),
    }
    if ls(&dir) != before_ls {
        bad.push(format!(
            "a copy was written before the refusal: {:?} -> {:?}",
            before_ls,
            ls(&dir)
        ));
    }
    if hash(&primary(&pkg)) != before_disk {
        bad.push("vault.bin changed".into());
    }
    if c.vault().is_some_and(|v| has_title(v, "after rotation")) {
        bad.push("memory took the backup's content".into());
    }
    // equal epochs under different keys: another device rotates the replayed file to epoch 1
    let mut e = opens(&old_file, PW).unwrap();
    e.rotate_vault_key(&pw(PW), now_ms()).unwrap();
    std::fs::write(primary(&pkg), e.serialize()).unwrap();
    let _ = c.lock();
    let mut f = fresh(&pkg, &backups_root(&pkg));
    f.unlock(&pw(PW)).unwrap();
    match f.restore_from(&b1, &pw(PW)) {
        Ok(RestoreOutcome::Restamped {
            other_key: true, ..
        }) => {}
        other => bad.push(format!(
            "equal epochs, other key: {other:?}, want Restamped(other_key)"
        )),
    }
    // lower epoch (the ordinary "my own backup from before a key replacement")
    match f.restore_from(&pre, &pw(PW)) {
        Ok(RestoreOutcome::Restamped {
            other_key: true, ..
        }) => {}
        other => bad.push(format!("lower epoch: {other:?}")),
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 03 §4 `ReplaceUnopenable`: "a file that does open is restamped as usual" (the vault-sync half of
/// 05 §2.2 "if it does, the vault simply unlocks and nothing is restored": the app checks first; the
/// library must still not replace an openable file); and a password that opens neither the file nor
/// the backup changes nothing.
#[test]
fn hs7_13_replace_unopenable_never_replaces_an_openable_file() {
    let d = tempdir();
    let pkg = d.path().join("ru.vault");
    let mut a = Dev::create(&pkg);
    a.add_login("old", now_ms());
    a.s.save().unwrap();
    let bk = a.s.backup_now().unwrap();
    a.add_login("new", now_ms());
    a.s.save().unwrap();
    let _ = a.s.lock();
    let mut bad = vec![];
    let mut s = fresh(&pkg, &backups_root(&pkg));
    let before = hash(&primary(&pkg));
    match s.restore_from_with(&bk, &pw("not the password"), RestoreMode::ReplaceUnopenable) {
        Err(_) => {}
        Ok(o) => bad.push(format!("wrong password restored: {o:?}")),
    }
    if hash(&primary(&pkg)) != before {
        bad.push("wrong password changed vault.bin".into());
    }
    match s.restore_from_with(&bk, &pw(PW), RestoreMode::ReplaceUnopenable) {
        Ok(RestoreOutcome::Replaced) => {
            bad.push("an openable file was replaced with the backup's bytes".into())
        }
        Ok(o) => eprintln!("INFO openable file: {o:?}"),
        Err(e) => eprintln!("INFO openable file: {e:?}"),
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

// ---------------------------------------------------------------------------------------------
// 03 §6 step 4: blob authentication before a conflict package is discarded (finding 3)
// ---------------------------------------------------------------------------------------------

fn blob_path(pkg: &Path, id: Uuid) -> PathBuf {
    pkg.join("attachments").join(format!("{}.bin", id.simple()))
}

/// 03 §6 step 4: "a blob of ours that is corrupt or the wrong size, when the package's right-sized
/// copy authenticates, is moved into `attachments/orphaned/` (never deleted) and the package's copy
/// is published in its place"; "never replacing one of ours that authenticates"; "if both are bad,
/// absorption proceeds as before". Four cases with an iCloud-style sibling `<name> 2.vault`.
#[test]
fn hs7_14_conflict_package_blob_repair() {
    let mut bad = vec![];
    for case in [
        "ours corrupt",
        "ours short",
        "theirs corrupt",
        "both corrupt",
    ] {
        let d = tempdir();
        let pkg = d.path().join("bl.vault");
        let mut a = Dev::create(&pkg);
        let item = a.add_login("with blob", now_ms());
        let data: Vec<u8> = (0..5000u32).map(|k| (k % 251) as u8).collect();
        let aid =
            a.s.add_attachment(item, "f.bin", &data[..], data.len() as u64, now_ms())
                .unwrap();
        a.s.save().unwrap();
        let good = std::fs::read(blob_path(&pkg, aid)).unwrap();
        let sib = d.path().join("bl 2.vault");
        // the sibling carries one more item so the merge has something to do
        copy_dir(&pkg, &d.path().join("stage.vault"));
        {
            let mut o =
                SyncedVault::open(&d.path().join("stage.vault"), Uuid::new_v4(), hooks()).unwrap();
            o.unlock(&pw(PW)).unwrap();
            let dev = Uuid::new_v4();
            o.edit(|v| v.insert(Item::new("from sibling", dev, now_ms()), now_ms()))
                .unwrap();
            o.save().unwrap();
            let _ = o.lock();
        }
        let mut corrupt = good.clone();
        corrupt[40] ^= 0x55;
        match case {
            "ours corrupt" => std::fs::write(blob_path(&pkg, aid), &corrupt).unwrap(),
            "ours short" => std::fs::write(blob_path(&pkg, aid), &good[..good.len() - 7]).unwrap(),
            "theirs corrupt" => {
                std::fs::write(blob_path(&d.path().join("stage.vault"), aid), &corrupt).unwrap()
            }
            _ => {
                std::fs::write(blob_path(&pkg, aid), &corrupt).unwrap();
                std::fs::write(blob_path(&d.path().join("stage.vault"), aid), &corrupt).unwrap()
            }
        }
        let ours_before = std::fs::read(blob_path(&pkg, aid)).unwrap();
        a.s.start_watching().unwrap();
        std::fs::rename(d.path().join("stage.vault"), &sib).unwrap();
        let absorbed = a.wait_for(20, |e| count(e, "ConflictAbsorbed") >= 1);
        // keep polling a little for the discard
        let t = Instant::now();
        while sib.join("vault.bin").exists() && t.elapsed() < Duration::from_secs(5) {
            a.drain();
            std::thread::sleep(Duration::from_millis(100));
        }
        let ours_after = std::fs::read(blob_path(&pkg, aid)).ok();
        let orphaned = pkg.join("attachments/orphaned");
        let quarantined: Vec<String> = ls(&orphaned);
        let reads_ok =
            a.s.open_attachment(item, aid)
                .ok()
                .map(|mut r| {
                    let mut out = vec![];
                    std::io::Read::read_to_end(&mut r, &mut out).is_ok() && out == data
                })
                .unwrap_or(false);
        let merged = has_title(a.v(), "from sibling");
        eprintln!(
            "INFO {case}: absorbed={absorbed} merged={merged} sibling vault.bin left={} quarantine={quarantined:?} reads_ok={reads_ok} events={:?}",
            sib.join("vault.bin").exists(),
            a.seen
                .iter()
                .filter(|e| !e.starts_with("Merged"))
                .collect::<Vec<_>>()
        );
        if !merged {
            bad.push(format!("{case}: sibling not merged"));
        }
        match case {
            "ours corrupt" | "ours short" => {
                if ours_after.as_deref() != Some(&good[..]) {
                    bad.push(format!(
                        "{case}: our bad blob was not replaced by the package's good copy"
                    ));
                }
                if !quarantined
                    .iter()
                    .any(|n| n.starts_with(&aid.simple().to_string()))
                {
                    bad.push(format!(
                        "{case}: our bad blob was not moved into orphaned/ (never deleted)"
                    ));
                }
                if sib.join("vault.bin").exists() {
                    bad.push(format!("{case}: sibling not discarded after the repair"));
                }
            }
            "theirs corrupt" => {
                if ours_after.as_deref() != Some(&ours_before[..]) {
                    bad.push(format!("{case}: our authenticating blob was replaced"));
                }
                if !reads_ok {
                    bad.push(format!("{case}: attachment no longer reads"));
                }
            }
            _ => {
                if !absorbed {
                    bad.push(format!("{case}: absorption did not proceed"));
                }
            }
        }
        a.s.stop_watching();
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

// ---------------------------------------------------------------------------------------------
// 03 §2 backlog bounds
// ---------------------------------------------------------------------------------------------

/// 03 §2 "Backlog bounds": "only UNREADABLE copies take a slot in that map, so a readable copy of our
/// vault is always merged whatever junk surrounds it"; "§6 step 1's "emit `UnreadableConflict` once"
/// holds for the first 256"; "`lock` drops the session ... FIRST and does this bookkeeping
/// afterwards". 300 junk `vault N.bin` copies plus one good copy at the end of the range; unlocked
/// with a watcher, then the same while locked (pending list capped, unlock processes at most 8 and
/// hands the rest to `poll`).
#[test]
fn hs7_15_backlog_junk_does_not_hide_a_good_copy() {
    let mut bad = vec![];
    for locked in [false, true] {
        let d = tempdir();
        let pkg = d.path().join("bb.vault");
        let mut a = Dev::create(&pkg);
        a.add_login("base", now_ms());
        a.s.save().unwrap();
        let stage = d.path().join("stage.vault");
        copy_dir(&pkg, &stage);
        {
            let mut o = SyncedVault::open(&stage, Uuid::new_v4(), hooks()).unwrap();
            o.unlock(&pw(PW)).unwrap();
            let dev = Uuid::new_v4();
            o.edit(|v| v.insert(Item::new("good copy item", dev, now_ms()), now_ms()))
                .unwrap();
            o.save().unwrap();
            let _ = o.lock();
        }
        let good = std::fs::read(primary(&stage)).unwrap();
        if locked {
            a.s.start_watching().unwrap();
            let _ = a.s.lock();
        } else {
            a.s.start_watching().unwrap();
        }
        let t0 = Instant::now();
        for k in 2..302 {
            let mut junk = b"RVLT\x00\x04".to_vec();
            junk.extend(format!("junk {k}").as_bytes());
            std::fs::write(pkg.join(format!("vault {k}.bin")), &junk).unwrap();
        }
        std::fs::write(pkg.join("vault 999.bin"), &good).unwrap();
        if locked {
            std::thread::sleep(Duration::from_millis(1500));
            for _ in 0..20 {
                a.s.poll();
            }
            let t = Instant::now();
            a.s.unlock(&pw(PW)).unwrap();
            eprintln!("INFO unlock with a backlog took {:?}", t.elapsed());
        }
        let t = Instant::now();
        while t.elapsed() < Duration::from_secs(60)
            && !a.s.vault().is_some_and(|v| has_title(v, "good copy item"))
        {
            a.drain();
            std::thread::sleep(Duration::from_millis(100));
        }
        // a little longer, to count events of the rest of the backlog
        a.wait_for(3, |_| false);
        let ok = a.s.vault().is_some_and(|v| has_title(v, "good copy item"));
        let n_unread = count(&a.seen, "UnreadableConflict");
        eprintln!(
            "INFO locked={locked}: good merged={ok} UnreadableConflict={n_unread} in {:?}",
            t0.elapsed()
        );
        if !ok {
            bad.push(format!(
                "locked={locked}: the good copy behind 300 junk copies was not merged"
            ));
        }
        if n_unread > 256 * 2 {
            bad.push(format!(
                "locked={locked}: {n_unread} UnreadableConflict events"
            ));
        }
        let t = Instant::now();
        let _ = a.s.lock();
        if t.elapsed() > Duration::from_secs(2) {
            bad.push(format!("locked={locked}: lock took {:?}", t.elapsed()));
        }
        a.s.stop_watching();
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

// ---------------------------------------------------------------------------------------------
// 01 §2 through vault-sync; 03 §5 history deletion through a conflict copy
// ---------------------------------------------------------------------------------------------

/// 01 §2 finding 25 through a `SyncedVault`: a never-stamped `v1-basic` package with 200 planted
/// enclave and recovery slots; a password unlock, an edit and a save write a header without them,
/// version unchanged; a second Mac's password unlock of the saved file sees one slot.
#[test]
fn hs7_16_synced_password_unlock_drops_planted_slots_on_save() {
    let d = tempdir();
    let pkg = d.path().join("ns.vault");
    std::fs::create_dir_all(&pkg).unwrap();
    let orig = fixture("v1-basic.vault");
    let raw = split(&orig);
    let mut h = raw.header.clone();
    if let Some(ciborium::Value::Array(a)) = get_mut(&mut h, "slots") {
        for k in 0..200u32 {
            let mut id = [0u8; 16];
            rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut id);
            let kind = if k % 2 == 0 { "enclave" } else { "recovery" };
            a.push(map(vec![
                ("id", ciborium::Value::Bytes(id.to_vec())),
                ("kind", t(kind)),
                ("nonce", ciborium::Value::Bytes(vec![1; 24])),
                ("wrapped_key", ciborium::Value::Bytes(vec![2; 48])),
                ("created_at", i(1_700_000_000)),
            ]));
        }
    }
    std::fs::write(primary(&pkg), join(raw.version, &canon(h), &raw.body)).unwrap();
    let mut s = fresh(&pkg, &d.path().join("root"));
    s.unlock(&pw(FIXTURE_PW)).unwrap();
    let dev = Uuid::new_v4();
    s.edit(|v| v.insert(Item::new("edit", dev, now_ms()), now_ms()))
        .unwrap();
    let r = s.save();
    let saved = std::fs::read(primary(&pkg)).unwrap();
    let kinds: Vec<String> = get(&split(&saved).header, "slots")
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .map(|x| get(x, "kind").unwrap().as_text().unwrap().to_string())
        .collect();
    let mut bad = vec![];
    if r.is_err() {
        bad.push(format!("save: {r:?}"));
    }
    if kinds.iter().any(|k| k != "password") {
        bad.push(format!(
            "saved header keeps {} planted slots",
            kinds.iter().filter(|k| *k != "password").count()
        ));
    }
    if version_of(&saved) != 1 {
        bad.push(format!("version moved to {}", version_of(&saved)));
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 03 §5 finding 46 (B1) through vault-sync: a provider conflict copy holding the state from before
/// a password change and a history deletion must not bring the deleted value back. A: p1 (entry p0),
/// saved; that file is kept as the stale copy. A: p2 (entry p1), deletes entry p1, saves. The stale
/// file arrives as `vault 2.bin`.
#[test]
fn hs7_17_conflict_copy_does_not_resurrect_deleted_history() {
    let d = tempdir();
    let pkg = d.path().join("hd.vault");
    let mut a = Dev::create(&pkg);
    let x = a.add_login("X", now_ms());
    a.s.save().unwrap();
    let t1 = now_ms() + 10;
    a.s.edit(|v| v.set_field_named(x, "password", pw("p1"), t1))
        .unwrap()
        .unwrap();
    a.s.save().unwrap();
    let stale = std::fs::read(primary(&pkg)).unwrap();
    let t2 = t1 + 1000;
    a.s.edit(|v| v.set_field_named(x, "password", pw("p2"), t2))
        .unwrap()
        .unwrap();
    let st = a
        .v()
        .get(x)
        .unwrap()
        .history
        .iter()
        .find(|h| h.value.expose_secret() == "p1")
        .map(|h| h.replaced_at)
        .unwrap();
    a.s.edit(|v| v.remove_history_entry(x, st, t2 + 1))
        .unwrap()
        .unwrap();
    a.s.save().unwrap();
    a.s.start_watching().unwrap();
    std::fs::write(pkg.join("vault 2.bin"), &stale).unwrap();
    a.wait_for(15, |e| count(e, "ConflictAbsorbed") >= 1);
    let h: Vec<String> = a
        .v()
        .get(x)
        .unwrap()
        .history
        .iter()
        .map(|h| h.value.expose_secret().to_string())
        .collect();
    let disk = opens(&std::fs::read(primary(&pkg)).unwrap(), PW).unwrap();
    let hd: Vec<String> = disk
        .get(x)
        .unwrap()
        .history
        .iter()
        .map(|h| h.value.expose_secret().to_string())
        .collect();
    assert!(
        !h.contains(&"p1".to_string()) && !hd.contains(&"p1".to_string()),
        "deleted p1 came back: memory {h:?}, disk {hd:?}"
    );
}

// ---------------------------------------------------------------------------------------------
// Second pass (same day): edges of the rules above
// ---------------------------------------------------------------------------------------------

struct Evict {
    evicted: std::sync::atomic::AtomicBool,
    downloads: std::sync::atomic::AtomicUsize,
}
impl vault_sync::CloudHooks for Evict {
    fn is_evicted(&self, _p: &Path) -> bool {
        self.evicted.load(std::sync::atomic::Ordering::SeqCst)
    }
    fn ensure_downloaded(&self, _p: &Path, _t: Duration) -> Result<(), vault_sync::CloudError> {
        self.downloads
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    }
    fn pin(&self, _p: &Path) {}
}

/// 03 §7: "`disk_format` (§8, 2026-12-05) asks `is_evicted` first and reports an evicted file as
/// `Unavailable` without requesting a download"; §8 "no download requested (§7)".
#[test]
fn hs7_18_disk_format_never_downloads() {
    use std::sync::atomic::Ordering::SeqCst;
    let d = tempdir();
    let pkg = d.path().join("ev.vault");
    let mut a = Dev::create(&pkg);
    a.s.save().unwrap();
    let _ = a.s.lock();
    let h = std::sync::Arc::new(Evict {
        evicted: false.into(),
        downloads: 0.into(),
    });
    let s = SyncedVault::open(&pkg, Uuid::new_v4(), h.clone()).unwrap();
    let after_open = h.downloads.load(SeqCst);
    h.evicted.store(true, SeqCst);
    let f = format!("{:?}", s.disk_format());
    let n = h.downloads.load(SeqCst) - after_open;
    assert!(
        f == "Unavailable" && n == 0,
        "evicted vault.bin: disk_format {f}, {n} download requests"
    );
    h.evicted.store(false, SeqCst);
    let f2 = format!("{:?}", s.disk_format());
    assert_eq!(
        f2,
        format!("Version({})", vault_core::format::FORMAT_VERSION)
    );
    assert_eq!(
        h.downloads.load(SeqCst),
        after_open,
        "a download was requested"
    );
}

/// 03 §4 first snapshot: "Only when the folder definitely holds no authenticating snapshot, and
/// `vault.bin` still hashes to the bytes the unlock verified, those exact bytes are written". B
/// unlocks without a root; A saves a new item; B sets its root: nothing is written that holds A's
/// unverified change, and nothing that differs from what B verified.
#[test]
fn hs7_19_first_snapshot_only_of_the_verified_bytes() {
    let d = tempdir();
    let pkg = d.path().join("vb.vault");
    let mut a = Dev::create(&pkg);
    a.add_login("v1", now_ms());
    a.s.save().unwrap();
    let verified = std::fs::read(primary(&pkg)).unwrap();
    let mut b = SyncedVault::open(&pkg, Uuid::new_v4(), hooks()).unwrap();
    b.unlock(&pw(PW)).unwrap();
    a.add_login("A after B's unlock", now_ms());
    a.s.save().unwrap();
    let root = d.path().join("rb");
    b.set_backups_dir(Some(root.clone()));
    let dir = b.backups_vault_dir().unwrap();
    let mut bad = vec![];
    for (n, bytes) in files_in(&dir) {
        if bytes != verified {
            let holds = opens(&bytes, PW).is_some_and(|v| has_title(&v, "A after B's unlock"));
            bad.push(format!(
                "{n}: not the verified bytes (holds A's change: {holds})"
            ));
        }
    }
    eprintln!("INFO hs7_19 folder: {:?}", ls(&dir));
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 03 §4 RestoreFromLaterKey "checked before any copy is written", on a handle that never unlocked
/// (the restore opens the file with the given password itself: "a locked session the given password
/// does not open" is the only other refusal).
#[test]
fn hs7_20_restore_from_later_key_on_a_never_unlocked_handle() {
    let d = tempdir();
    let pkg = d.path().join("lk2.vault");
    let mut a = Dev::create(&pkg);
    a.add_login("base", now_ms());
    a.s.save().unwrap();
    let old_file = std::fs::read(primary(&pkg)).unwrap();
    a.s.rotate_key(&pw(PW), None, None, now_ms(), &mut |_| {
        vault_sync::ResealControl::Continue
    })
    .unwrap();
    a.add_login("after rotation", now_ms());
    a.s.save().unwrap();
    let b1 = a.s.backup_now().unwrap();
    let _ = a.s.lock();
    std::fs::write(primary(&pkg), &old_file).unwrap();
    let mut c = fresh(&pkg, &backups_root(&pkg));
    let dir = c.backups_vault_dir().unwrap();
    let before_ls = ls(&dir);
    let before = hash(&primary(&pkg));
    let r = c.restore_from(&b1, &pw(PW));
    let mut bad = vec![];
    if !matches!(r, Err(SyncError::RestoreFromLaterKey { .. })) {
        bad.push(format!("never-unlocked handle: {r:?}"));
    }
    if hash(&primary(&pkg)) != before {
        bad.push("vault.bin changed".into());
    }
    let new: Vec<String> = ls(&dir)
        .into_iter()
        .filter(|n| !before_ls.contains(n))
        .collect();
    if !new.is_empty() {
        bad.push(format!("copies written before the refusal: {new:?}"));
    }
    let r2 = c.restore_from_with(&b1, &pw(PW), RestoreMode::ReplaceUnopenable);
    if !matches!(r2, Err(SyncError::RestoreFromLaterKey { .. })) {
        bad.push(format!(
            "ReplaceUnopenable over an openable older-key file: {r2:?}"
        ));
    }
    if hash(&primary(&pkg)) != before {
        bad.push("vault.bin changed by ReplaceUnopenable".into());
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 03 §2 package identity: "`rotate_key` (before its lock ...)" and `restore_from_with` are refused
/// while the folder is replaced; `backup_now` writes only to the local folder (allowed or refused,
/// but never into the replacement); `lock` keeps the edits as an Unsaved copy.
#[test]
fn hs7_21_rotate_and_replace_unopenable_refused_while_replaced() {
    let d = tempdir();
    let pkg = d.path().join("rr.vault");
    let mut a = Dev::create(&pkg);
    a.add_login("x", now_ms());
    a.s.save().unwrap();
    let bk = a.s.backup_now().unwrap();
    let moved = d.path().join("away");
    std::fs::rename(&pkg, &moved).unwrap();
    copy_dir(&moved, &pkg);
    let before = tree(&pkg);
    let mut bad = vec![];
    let r = a.s.rotate_key(&pw(PW), None, None, now_ms(), &mut |_| {
        vault_sync::ResealControl::Continue
    });
    if r.is_ok() {
        bad.push(format!("rotate_key accepted: {r:?}"));
    }
    let r =
        a.s.restore_from_with(&bk, &pw(PW), RestoreMode::ReplaceUnopenable);
    if r.is_ok() {
        bad.push(format!("restore_from_with accepted: {r:?}"));
    }
    let r = a.s.backup_now();
    eprintln!("INFO backup_now while replaced: {r:?}");
    if tree(&pkg) != before {
        bad.push(format!(
            "replacement changed: {:?} -> {:?}",
            before,
            tree(&pkg)
        ));
    }
    if a.v().key_epoch() != 0 {
        bad.push("key epoch moved".into());
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 03 §4 "Unsaved copies": "An existing copy holds the edits only when it has the same slots". The
/// live session changes the master password (unsaved, the save refused because the folder is
/// replaced); a planted Unsaved copy holds every item equal but the old slots: lock must write a
/// new copy, which opens with the NEW password.
#[test]
fn hs7_22_unsaved_copy_with_other_slots_does_not_count() {
    let d = tempdir();
    let pkg = d.path().join("us.vault");
    let mut a = Dev::create(&pkg);
    a.add_login("x", now_ms());
    a.s.save().unwrap();
    let dir = a.bk();
    let old = a.v().serialize();
    std::fs::write(
        dir.join(bk_name(&pkg_name(&pkg), now_secs() - 600, true)),
        &old,
    )
    .unwrap();
    let moved = d.path().join("away");
    std::fs::rename(&pkg, &moved).unwrap();
    std::fs::create_dir(&pkg).unwrap();
    let kdf = KdfParams::for_tests();
    a.s.edit(|v| v.change_password(&pw(PW), &pw("brand new password 1207"), kdf, now_ms()))
        .unwrap()
        .unwrap();
    let before = unsaved_in(&dir);
    let out = a.s.lock();
    let new: Vec<String> = unsaved_in(&dir)
        .into_iter()
        .filter(|n| !before.contains(n))
        .collect();
    let opens_new = new.iter().any(|n| {
        opens(
            &std::fs::read(dir.join(n)).unwrap(),
            "brand new password 1207",
        )
        .is_some()
    });
    assert!(
        opens_new,
        "lock {out:?}: no new Unsaved copy under the new password (new {new:?})"
    );
}

/// 03 §5 attachments + §6 step 4, three devices: A adds an attachment, B (same folder) removes it,
/// C was offline since before the removal and its whole package comes back as `<name> 2.vault`
/// carrying the reference and the blob. 03 §5: "a ref is dropped when a tombstone for its id has
/// `removed_at ≥ added_at`"; §6: "Each blob the merged items reference is looked up" (an
/// unreferenced blob is not copied). The reference stays removed and the blob is not published again.
#[test]
fn hs7_23_finding_l1_removed_attachment_blob_not_republished_from_offline_package() {
    let d = tempdir();
    let pkg = d.path().join("ra.vault");
    let mut a = Dev::create(&pkg);
    let item = a.add_login("with blob", now_ms());
    let data = vec![9u8; 4000];
    let aid =
        a.s.add_attachment(item, "f.bin", &data[..], data.len() as u64, now_ms())
            .unwrap();
    a.s.save().unwrap();
    // outside the parent folder, so it is not a sibling candidate until it arrives
    let off = d.path().join("offline");
    std::fs::create_dir(&off).unwrap();
    let c_copy = off.join("ra.vault");
    copy_dir(&pkg, &c_copy);
    let _ = a.s.lock();
    let mut b = Dev::open(&pkg);
    std::thread::sleep(Duration::from_millis(5));
    b.s.remove_attachment(item, aid, now_ms()).unwrap();
    b.s.save().unwrap();
    // the blob is an orphan now; simulate cleanup having moved it away on some device
    let bp = blob_path(&pkg, aid);
    let blob_bytes = std::fs::read(&bp).unwrap();
    std::fs::remove_file(&bp).unwrap();
    assert!(!bp.exists());
    b.s.start_watching().unwrap();
    b.drain();
    let early = bp.exists();
    std::fs::rename(&c_copy, d.path().join("ra 2.vault")).unwrap();
    b.wait_for(15, |e| count(e, "ConflictAbsorbed") >= 1);
    let t = Instant::now();
    while d.path().join("ra 2.vault/vault.bin").exists() && t.elapsed() < Duration::from_secs(5) {
        b.drain();
        std::thread::sleep(Duration::from_millis(100));
    }
    let mut bad: Vec<String> = vec![];
    let refs: Vec<Uuid> = b
        .v()
        .get(item)
        .unwrap()
        .attachments
        .iter()
        .map(|r| r.id)
        .collect();
    if refs.contains(&aid) {
        bad.push("the removed reference came back from the offline package".into());
    }
    if bp.exists() {
        bad.push(format!(
            "the unreferenced blob was published again (present before the package arrived: {early}; same bytes as the package's: {})",
            std::fs::read(&bp).ok().as_deref() == Some(&blob_bytes[..])
        ));
    }
    let disk = opens(&std::fs::read(primary(&pkg)).unwrap(), PW).unwrap();
    if disk
        .get(item)
        .unwrap()
        .attachments
        .iter()
        .any(|r| r.id == aid)
    {
        bad.push("vault.bin carries the removed reference".into());
    }
    eprintln!(
        "INFO hs7_23 events {:?}",
        b.seen
            .iter()
            .filter(|e| !e.starts_with("Merged"))
            .collect::<Vec<_>>()
    );
    b.s.stop_watching();
    assert!(bad.is_empty(), "{bad:#?}");
}

/// The same shape with the offline package's blob not delivered yet (providers deliver the files of
/// a package in any order, 03 §3): 03 §6 step 4 defers the discard only "while blobs referenced by
/// the merged items are still missing from both sides". The merged items reference nothing missing,
/// so the package must be absorbed and discarded without `WaitingForBlobs`.
#[test]
fn hs7_24_no_wait_for_a_blob_the_merged_items_do_not_reference() {
    let d = tempdir();
    let pkg = d.path().join("rw.vault");
    let mut a = Dev::create(&pkg);
    let item = a.add_login("with blob", now_ms());
    let data = vec![9u8; 4000];
    let aid =
        a.s.add_attachment(item, "f.bin", &data[..], data.len() as u64, now_ms())
            .unwrap();
    a.s.save().unwrap();
    let off = d.path().join("offline");
    std::fs::create_dir(&off).unwrap();
    let c_copy = off.join("rw.vault");
    copy_dir(&pkg, &c_copy);
    std::fs::remove_file(blob_path(&c_copy, aid)).unwrap();
    std::thread::sleep(Duration::from_millis(5));
    a.s.remove_attachment(item, aid, now_ms()).unwrap();
    a.s.save().unwrap();
    std::fs::remove_file(blob_path(&pkg, aid)).unwrap();
    a.s.start_watching().unwrap();
    std::fs::rename(&c_copy, d.path().join("rw 2.vault")).unwrap();
    a.wait_for(10, |e| {
        count(e, "ConflictAbsorbed") >= 1 || count(e, "WaitingForBlobs") >= 1
    });
    let t = Instant::now();
    while d.path().join("rw 2.vault/vault.bin").exists() && t.elapsed() < Duration::from_secs(4) {
        a.drain();
        std::thread::sleep(Duration::from_millis(100));
    }
    let ev: Vec<&String> = a.seen.iter().filter(|e| !e.starts_with("Merged")).collect();
    eprintln!("INFO hs7_24 events {ev:?}");
    let mut bad = vec![];
    if count(&a.seen, "WaitingForBlobs") > 0 {
        bad.push("WaitingForBlobs for a blob no merged item references".to_string());
    }
    if d.path().join("rw 2.vault/vault.bin").exists() {
        bad.push("the provider package was not discarded".to_string());
    }
    a.s.stop_watching();
    assert!(bad.is_empty(), "{bad:#?}");
}

fn open_fds() -> usize {
    std::fs::read_dir("/dev/fd").map(|r| r.count()).unwrap_or(0)
}

/// 03 §2 package identity: "While the folder is replaced: `poll` reports it once and does not read
/// the replacement"; §8 `SaveBlocked` "emitted once at first detection and once per refused save".
/// With the watcher on, the replacement's `vault.bin` is rewritten several times (another vault):
/// no merge, no `ForeignVault`/`CorruptOnDisk` storm, at most one `SaveBlocked` without a save.
/// Also 03 §2 "Backlog bounds": "a rescan keeps its directory iterator open across pages (one
/// descriptor, closed by `stop_watching`)": twenty start/poll/stop cycles over a folder of 3 000
/// entries leave no descriptors behind.
#[test]
fn hs7_25_replaced_folder_quiet_and_no_descriptor_leak() {
    let d = tempdir();
    let pkg = d.path().join("q.vault");
    let mut a = Dev::create(&pkg);
    a.add_login("x", now_ms());
    a.s.save().unwrap();
    a.s.start_watching().unwrap();
    a.drain();
    a.seen.clear();
    let moved = d.path().join("away");
    std::fs::rename(&pkg, &moved).unwrap();
    std::fs::create_dir(&pkg).unwrap();
    let other = d.path().join("other-src.vault");
    let mut o = SyncedVault::create(
        &other,
        &pw(PW),
        KdfParams::for_tests(),
        Uuid::new_v4(),
        hooks(),
    )
    .unwrap();
    let dev = Uuid::new_v4();
    for k in 0..4 {
        o.edit(|v| v.insert(Item::new(format!("o{k}"), dev, now_ms()), now_ms()))
            .unwrap();
        o.save().unwrap();
        std::fs::copy(primary(&other), primary(&pkg)).unwrap();
        std::thread::sleep(Duration::from_millis(700));
        a.drain();
    }
    let ev: Vec<String> = a.seen.clone();
    eprintln!("INFO hs7_25 events while replaced: {ev:?}");
    let mut bad = vec![];
    let n_sb = count(&ev, "SaveBlocked");
    if n_sb > 1 {
        bad.push(format!("{n_sb} SaveBlocked events without a save"));
    }
    for k in ["Merged", "ForeignVault", "CorruptOnDisk", "KeyMismatch"] {
        if count(&ev, k) > 0 {
            bad.push(format!(
                "{k} while the folder is replaced (the replacement was read)"
            ));
        }
    }
    if a.v().items().any(|i| i.title.starts_with('o')) {
        bad.push("items of the replacement merged".into());
    }
    a.s.stop_watching();
    std::fs::remove_dir_all(&pkg).unwrap();
    std::fs::rename(&moved, &pkg).unwrap();
    // descriptor leak
    for k in 0..3000 {
        std::fs::write(d.path().join(format!("junk-{k}.txt")), b"j").unwrap();
    }
    a.s.start_watching().unwrap();
    for _ in 0..5 {
        a.s.poll();
    }
    a.s.stop_watching();
    let base = open_fds();
    for _ in 0..20 {
        a.s.start_watching().unwrap();
        for _ in 0..5 {
            a.s.poll();
        }
        a.s.stop_watching();
    }
    let after = open_fds();
    if after > base + 4 {
        bad.push(format!(
            "descriptors {base} -> {after} after 20 watch cycles"
        ));
    }
    assert!(bad.is_empty(), "{bad:#?}");
}
