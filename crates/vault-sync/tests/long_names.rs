//! Long package and conflicted-copy names (external scan 2026-12-04): a backup file is named
//! `<package name>-<stamp>[-unsaved][-N].vault.bin` and written through a hidden temp name
//! `.<that>.tmp-<8 hex>`, so a long package name used to push it past the 255-unit name limit
//! and every snapshot, "Back up now", pre-restore copy and Unsaved copy at lock failed. The
//! name part is now cut short on a character boundary; such backups list, validate, restore
//! and delete like any other.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use crossbeam_channel::Receiver;
use tempfile::TempDir;
use vault_core::{Item, KdfParams, LockedVault, SecretString, Uuid};
use vault_sync::{BackupKind, LockOutcome, NoopHooks, SyncEvent, SyncedVault, VAULT_FILE_NAME};

const NOW: u64 = 1_700_000_000_000;
const DEV_A: Uuid = Uuid::from_u128(0xA);
const DEV_B: Uuid = Uuid::from_u128(0xB);
/// Longest file name APFS accepts, in UTF-16 units; backup names stay within this many bytes.
const NAME_MAX: usize = 255;
/// `.<name>.tmp-<8 hex>`: what the atomic writer adds while writing.
const TMP_OVERHEAD: usize = 14;

fn pw() -> SecretString {
    SecretString::new("correct horse battery staple".to_owned())
}

fn create(name: &str) -> (TempDir, PathBuf, SyncedVault) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(format!("{name}.vault"));
    let mut v = SyncedVault::create(
        &path,
        &pw(),
        KdfParams::for_tests(),
        DEV_A,
        Arc::new(NoopHooks),
    )
    .unwrap();
    v.set_backups_dir(Some(dir.path().join("local")));
    (dir, path, v)
}

fn insert(v: &mut SyncedVault, title: &str) {
    v.edit(|vault| vault.insert(Item::new(title, Uuid::nil(), NOW), NOW))
        .unwrap();
}

fn taken(rx: &Receiver<SyncEvent>) -> Vec<PathBuf> {
    rx.try_iter()
        .filter_map(|e| match e {
            SyncEvent::BackupTaken(p) => Some(p),
            _ => None,
        })
        .collect()
}

fn titles_in(path: &Path) -> Vec<String> {
    let v = LockedVault::parse(&fs::read(path).unwrap())
        .unwrap()
        .unlock(&pw())
        .unwrap();
    let mut t: Vec<String> = v.items().map(|i| i.title.clone()).collect();
    t.sort();
    t
}

fn utf16_len(s: &str) -> usize {
    s.encode_utf16().count()
}

/// Package names (without `.vault`) of 200, 215, 240 bytes and the longest macOS allows for
/// the package. APFS limits a name to 255 UTF-16 units (measured 2026-12-04: 255 `日` = 765
/// bytes are accepted), so the longest is 249 units + `.vault`: in ASCII, 2-byte (NFC),
/// 3-byte, decomposed (NFD) and 4-byte (surrogate pair) spellings, plus one whose 197-byte
/// cut lands inside a combining sequence.
fn long_names() -> Vec<String> {
    let mut v: Vec<String> = [200, 215, 240, 249].map(|n| "p".repeat(n)).to_vec();
    v.push("é".repeat(249)); // 498 bytes
    v.push("日".repeat(249)); // 747 bytes
    v.push(format!("{}x", "e\u{301}".repeat(124))); // NFD, 373 bytes
    v.push(format!("{}x", "\u{1F600}".repeat(124))); // 497 bytes
    v.push(format!(
        "{}e\u{301}\u{302}\u{303}{}",
        "a".repeat(195),
        "b".repeat(47)
    ));
    // All dots: the cut keeps 197 dots (a hidden file, still listed). (A single combining
    // sequence longer than the cut, which would leave nothing, cannot be a package name: APFS
    // refuses such a name with EILSEQ; the unit test covers that fallback.)
    v.push(".".repeat(249));
    for n in &v {
        assert!(utf16_len(n) + ".vault".len() <= NAME_MAX, "{}", n.len());
    }
    v
}

/// Every kind of backup a long-named package writes: the first save's snapshot, `backup_now`
/// (twice: the `-N` suffix when both land in one second), the pre-restore snapshot and the restore's Unsaved
/// copy, and the Unsaved copy at lock. Each lists validated, opens, restores and deletes.
#[test]
fn a_long_package_name_still_gets_every_backup() {
    for name in long_names() {
        let len = name.len();
        let (_dir, _path, mut v) = create(&name);
        let rx = v.subscribe();
        insert(&mut v, "a");
        v.save().unwrap();
        let first = taken(&rx);
        assert_eq!(first.len(), 1, "{len}: first save's snapshot");
        let now1 = v
            .backup_now()
            .unwrap_or_else(|e| panic!("{len}: backup_now: {e}"));
        let now2 = v
            .backup_now()
            .unwrap_or_else(|e| panic!("{len}: second backup_now: {e}"));
        assert_ne!(now1, now2);
        insert(&mut v, "b");
        v.save().unwrap();
        insert(&mut v, "c");
        let _ = taken(&rx);
        v.restore_from(&first[0], &pw())
            .unwrap_or_else(|e| panic!("{len}: restore_from: {e}"));
        let restore_copies = taken(&rx);
        assert_eq!(restore_copies.len(), 2, "{len}: {restore_copies:?}");
        insert(&mut v, "d");
        let at_lock = match v.lock() {
            LockOutcome::Snapshotted(p) => p,
            other => panic!("{len}: lock lost the edits: {other:?}"),
        };
        assert!(titles_in(&at_lock).contains(&"d".to_owned()), "{len}");

        v.unlock(&pw()).unwrap();
        let listed = v.backups().unwrap();
        let mut written = vec![
            first[0].clone(),
            now1.clone(),
            now2.clone(),
            at_lock.clone(),
        ];
        written.extend(restore_copies.iter().cloned());
        for p in &written {
            let file = p.file_name().unwrap().to_str().unwrap();
            assert!(
                file.len() + TMP_OVERHEAD <= NAME_MAX,
                "{len}: {} bytes",
                file.len()
            );
            let info = listed
                .iter()
                .find(|b| &b.path == p)
                .unwrap_or_else(|| panic!("{len}: {file} not listed"));
            assert!(info.validated, "{len}: {file}");
        }
        let kind = |p: &Path| listed.iter().find(|b| b.path == p).unwrap().kind;
        assert_eq!(kind(&at_lock), BackupKind::Unsaved);
        assert_eq!(kind(&restore_copies[0]), BackupKind::Unsaved);
        assert_eq!(kind(&restore_copies[1]), BackupKind::Snapshot);
        assert_eq!(kind(&now2), BackupKind::Snapshot);
        // Two distinct snapshots; the `-N` suffix only when both fell in one second (there
        // is no clock seam for `backup_now`, and a loaded machine can cross a second).
        let info = |p: &Path| listed.iter().find(|b| b.path == p).unwrap();
        if info(&now1).taken_at == info(&now2).taken_at {
            assert!(info(&now2).seq >= 2, "{len}");
        }

        // Restore from and delete a truncated-name backup like any other.
        v.restore_from(&at_lock, &pw()).unwrap();
        v.delete_backup(&now1).unwrap();
        assert!(!now1.exists());
        assert!(v.backups().unwrap().iter().all(|b| b.path != now1));
    }
}

/// The name part of a backup is a prefix of the package name, cut on a character boundary
/// and never inside a combining sequence.
#[test]
fn the_name_part_is_a_clean_prefix_of_the_package_name() {
    for name in long_names() {
        let (_dir, _path, mut v) = create(&name);
        let p = v.backup_now().unwrap();
        let file = p.file_name().unwrap().to_str().unwrap().to_owned();
        let stamp_at = file.len() - "-2026-12-04T10-00-00Z.vault.bin".len();
        let prefix = &file[..stamp_at];
        assert!(
            file.len() + TMP_OVERHEAD <= NAME_MAX,
            "{} bytes",
            name.len()
        );
        assert!(name.starts_with(prefix), "{} bytes", name.len());
        assert!(prefix.len() >= 197 - 3, "{} bytes", name.len());
        let next = name[prefix.len()..].chars().next();
        assert!(
            !next.is_some_and(|c| ('\u{300}'..='\u{36f}').contains(&c)),
            "cut inside a combining sequence: {} bytes",
            name.len()
        );
    }
}

/// A provider's per-file conflicted copy may carry a name up to the 255-unit limit; the
/// hidden name it is moved to before deletion (`.<name>.merged-<16 hex>`) must fit too, or
/// the merged copy is never deleted and an error is reported on every event.
#[test]
fn a_long_conflicted_copy_name_is_merged_and_deleted() {
    let dir = tempfile::tempdir().unwrap();
    let package = dir.path().join("test.vault");
    let mut a = SyncedVault::create(
        &package,
        &pw(),
        KdfParams::for_tests(),
        DEV_A,
        Arc::new(NoopHooks),
    )
    .unwrap();
    a.set_backups_dir(Some(dir.path().join("local")));
    insert(&mut a, "mail");
    a.save().unwrap();
    let mut b = SyncedVault::open(&package, DEV_B, Arc::new(NoopHooks)).unwrap();
    b.unlock(&pw()).unwrap();
    b.edit(|v| v.insert(Item::new("from b", DEV_B, NOW + 1), NOW + 1))
        .unwrap();
    let bytes = b.vault().unwrap().serialize();

    // 231 bytes is the first that no longer fits with the private tag; 255 UTF-16 units is
    // the limit (701 bytes with `日`).
    let fixed = "vault (".len() + " conflicted copy).bin".len() + 4;
    for (i, (fill, units)) in [("m", 231usize), ("m", 240), ("m", 255), ("日", 255)]
        .into_iter()
        .enumerate()
    {
        let name = format!(
            "vault ({}{i:04} conflicted copy).bin",
            fill.repeat(units - fixed)
        );
        assert_eq!(utf16_len(&name), units);
        let len = name.len();
        let copy = package.join(name);
        let tmp = package.join(".planting");
        fs::write(&tmp, &bytes).unwrap();
        fs::rename(&tmp, &copy).unwrap();

        let rx = a.subscribe();
        a.start_watching().unwrap();
        let start = Instant::now();
        while copy.exists() {
            a.poll();
            let errors: Vec<String> = rx
                .try_iter()
                .filter_map(|e| match e {
                    SyncEvent::Error(m) => Some(m),
                    _ => None,
                })
                .collect();
            assert!(errors.is_empty(), "{len}: {errors:?}");
            assert!(
                start.elapsed() < Duration::from_secs(60),
                "{len}: never deleted"
            );
            thread::sleep(Duration::from_millis(25));
        }
        a.stop_watching();
        let mut left: Vec<String> = fs::read_dir(&package)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        left.sort();
        assert_eq!(left, [".lock", VAULT_FILE_NAME], "{len}");
    }
    let mut t: Vec<String> = a
        .vault()
        .unwrap()
        .items()
        .map(|i| i.title.clone())
        .collect();
    t.sort();
    assert_eq!(t, ["from b", "mail"]);
}
