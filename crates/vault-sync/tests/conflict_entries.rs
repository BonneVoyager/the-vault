//! Conflicted copies are merged and then deleted (03 §6, owner decision 2026-12-01: "Conflict
//! copy shouldn't exist, it should be graceful"). A per-file copy (Dropbox, Google Drive,
//! Syncthing: `<pkg>/vault 2.bin`) goes once the merge is durably saved and the file is still
//! the version merged; a whole-package copy (iCloud: `<name> 2.vault/`) goes the same way,
//! entry by entry, keeping only what the app does not recognise. Nothing is ever written to
//! the package's old `backups/`, and what an earlier build left there is ignored.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use tempfile::TempDir;
use vault_core::{Item, KdfParams, LockedVault, MergeReport, SecretString, Uuid};
use vault_sync::{NoopHooks, SyncEvent, SyncedVault, VAULT_FILE_NAME};

const NOW: u64 = 1_700_000_000_000;
const DEVICE_A: Uuid = Uuid::from_u128(0xA);
const DEVICE_B: Uuid = Uuid::from_u128(0xB);

fn pw() -> SecretString {
    SecretString::new("correct horse battery staple".to_owned())
}

fn titles(v: &SyncedVault) -> Vec<String> {
    let mut t: Vec<String> = v
        .vault()
        .unwrap()
        .items()
        .map(|i| i.title.clone())
        .collect();
    t.sort();
    t
}

/// A's package (one saved item "mail") in a new temp dir, A unlocked, and B (same package,
/// unlocked) holding one more item, "from b", unsaved: what a provider keeps as the copy.
fn two_devices() -> (TempDir, PathBuf, SyncedVault, SyncedVault) {
    let dir = tempfile::tempdir().unwrap();
    let package = dir.path().join("test.vault");
    let mut a = SyncedVault::create(
        &package,
        &pw(),
        KdfParams::for_tests(),
        DEVICE_A,
        Arc::new(NoopHooks),
    )
    .unwrap();
    a.set_backups_dir(Some(dir.path().join("local")));
    a.edit(|v| v.insert(Item::new("mail", DEVICE_A, NOW), NOW))
        .unwrap();
    a.save().unwrap();
    let mut b = SyncedVault::open(&package, DEVICE_B, Arc::new(NoopHooks)).unwrap();
    b.unlock(&pw()).unwrap();
    b.edit(|v| v.insert(Item::new("from b", DEVICE_B, NOW + 1), NOW + 1))
        .unwrap();
    (dir, package, a, b)
}

/// Put `bytes` at `dst` atomically (as a provider does).
fn plant(dst: &Path, bytes: &[u8]) {
    let tmp = dst.with_file_name(".planting");
    fs::write(&tmp, bytes).unwrap();
    fs::rename(&tmp, dst).unwrap();
}

/// Watch (the start-up scan queues candidates planted before) until A has emitted
/// `ConflictAbsorbed` and `done` holds; return every `ConflictAbsorbed` seen.
fn absorb_until(a: &mut SyncedVault, done: impl Fn() -> bool) -> Vec<(PathBuf, MergeReport)> {
    let rx = a.subscribe();
    a.start_watching().unwrap();
    let start = Instant::now();
    let mut seen = Vec::new();
    loop {
        a.poll();
        seen.extend(rx.try_iter().filter_map(|e| match e {
            SyncEvent::ConflictAbsorbed { path, report } => Some((path, report)),
            _ => None,
        }));
        if !seen.is_empty() && done() {
            // Anything still queued shows up within a few more polls.
            for _ in 0..10 {
                a.poll();
                thread::sleep(Duration::from_millis(20));
            }
            seen.extend(rx.try_iter().filter_map(|e| match e {
                SyncEvent::ConflictAbsorbed { path, report } => Some((path, report)),
                _ => None,
            }));
            a.stop_watching();
            return seen;
        }
        assert!(start.elapsed() < Duration::from_secs(60), "never absorbed");
        thread::sleep(Duration::from_millis(25));
    }
}

fn names(dir: &Path) -> Vec<String> {
    let mut n: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    n.sort();
    n
}

#[test]
fn per_file_copy_is_merged_and_deleted() {
    let (_dir, package, mut a, b) = two_devices();
    let copy = package.join("vault (Mac's conflicted copy 2026-11-30).bin");
    plant(&copy, &b.vault().unwrap().serialize());

    let seen = absorb_until(&mut a, || !copy.exists());
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!(seen[0].0, copy);
    assert_eq!(seen[0].1.added, 1);
    assert_eq!(titles(&a), ["from b", "mail"]);
    assert_eq!(names(&package), [".lock", VAULT_FILE_NAME]);
    assert!(
        a.backups()
            .unwrap()
            .iter()
            .all(|b| b.path.parent() != Some(&*package))
    );
}

#[test]
fn conflict_package_is_merged_and_deleted() {
    let (dir, package, mut a, b) = two_devices();
    let sibling = dir.path().join("test 2.vault");
    fs::create_dir(&sibling).unwrap();
    plant(
        &sibling.join(VAULT_FILE_NAME),
        &b.vault().unwrap().serialize(),
    );
    fs::write(sibling.join(".lock"), b"").unwrap();

    let seen = absorb_until(&mut a, || !sibling.exists());
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!(seen[0].0, sibling);
    assert_eq!(titles(&a), ["from b", "mail"]);
    assert!(fs::symlink_metadata(&sibling).is_err());
    assert!(!package.join("backups").exists());
}

/// Entries the app does not recognise (a stray file, a symlink, an old `backups/`) stay with
/// the folders holding them; the vault file is gone, so the remnant is never merged or
/// reported again, and nothing outside is touched.
#[test]
fn conflict_package_with_unrecognised_entries_keeps_only_those() {
    let (dir, _package, mut a, b) = two_devices();
    let sibling = dir.path().join("test 2.vault");
    fs::create_dir_all(sibling.join("backups")).unwrap();
    plant(
        &sibling.join(VAULT_FILE_NAME),
        &b.vault().unwrap().serialize(),
    );
    fs::write(sibling.join("notes.txt"), b"mine").unwrap();
    let outside = dir.path().join("outside.txt");
    fs::write(&outside, b"outside").unwrap();
    std::os::unix::fs::symlink(&outside, sibling.join("link")).unwrap();
    let old_snapshot = sibling
        .join("backups")
        .join("test-2020-01-01T00-00-00Z.vault.bin");
    fs::write(&old_snapshot, b"old").unwrap();

    let vault_bin = sibling.join(VAULT_FILE_NAME);
    let seen = absorb_until(&mut a, || !vault_bin.exists());
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!(titles(&a), ["from b", "mail"]);
    assert_eq!(names(&sibling), ["backups", "link", "notes.txt"]);
    assert_eq!(fs::read(&old_snapshot).unwrap(), b"old");
    assert_eq!(fs::read(&outside).unwrap(), b"outside");

    // Watching again: the remnant is no candidate any more.
    let rx = a.subscribe();
    a.start_watching().unwrap();
    for _ in 0..20 {
        a.poll();
        thread::sleep(Duration::from_millis(25));
    }
    let again: Vec<SyncEvent> = rx.try_iter().collect();
    assert!(
        !again.iter().any(|e| matches!(
            e,
            SyncEvent::ConflictAbsorbed { .. }
                | SyncEvent::UnreadableConflict(_)
                | SyncEvent::Error(_)
        )),
        "{again:?}"
    );
    assert_eq!(names(&sibling), ["backups", "link", "notes.txt"]);
}

/// A per-file copy replaced between its merge and its deletion (here: while the merge is
/// being saved) is not deleted unmerged: it stays, its replacement is merged on its own
/// event, and only then is the copy deleted. The one `ConflictAbsorbed` reports both merges.
#[test]
fn copy_replaced_between_merge_and_delete_is_merged_again() {
    let (_dir, package, mut a, mut b) = two_devices();
    let copy = package.join("vault 2.bin");
    plant(&copy, &b.vault().unwrap().serialize());
    b.edit(|v| v.insert(Item::new("later on b", DEVICE_B, NOW + 2), NOW + 2))
        .unwrap();
    let newer = b.vault().unwrap().serialize();
    let landing = copy.clone();
    vault_sync::before_next_primary_write_for_tests(move || plant(&landing, &newer));

    let seen = absorb_until(&mut a, || !copy.exists());
    assert_eq!(titles(&a), ["from b", "later on b", "mail"]);
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!(seen[0].0, copy);
    assert_eq!(seen[0].1.added, 2, "both merges reported: {:?}", seen[0].1);
    assert_eq!(names(&package), [".lock", VAULT_FILE_NAME]);
}

/// A package `backups/` left by an earlier build, holding absorbed conflict copies (a
/// per-file one with an item ours lacks, and a package) and a snapshot, is never merged,
/// moved, listed or changed, while a real copy beside it is merged and deleted.
#[test]
fn old_conflict_leftovers_in_the_package_backups_are_ignored() {
    let (_dir, package, mut a, b) = two_devices();
    let theirs = b.vault().unwrap().serialize();
    let old = package.join("backups");
    let old_file = old.join("conflict-2026-11-30T10-00-00Z-vault 2.vault.bin");
    let old_pkg = old.join("conflict-2026-11-30T10-00-01Z-test 2.vault");
    fs::create_dir_all(&old_pkg).unwrap();
    fs::write(&old_file, &theirs).unwrap();
    fs::write(old_pkg.join(VAULT_FILE_NAME), &theirs).unwrap();
    fs::write(old.join("vault 2.bin"), &theirs).unwrap();
    let before = names(&old);

    // Nothing there is a candidate: with no copy elsewhere, nothing happens.
    let rx = a.subscribe();
    a.start_watching().unwrap();
    for _ in 0..20 {
        a.poll();
        thread::sleep(Duration::from_millis(25));
    }
    a.stop_watching();
    assert!(
        !rx.try_iter()
            .any(|e| matches!(e, SyncEvent::ConflictAbsorbed { .. })),
    );
    assert_eq!(titles(&a), ["mail"]);

    // A real copy is merged and deleted; the leftovers stay as they were.
    let mut c = b;
    c.edit(|v| v.insert(Item::new("real copy", DEVICE_B, NOW + 3), NOW + 3))
        .unwrap();
    let copy = package.join("vault 3.bin");
    plant(&copy, &c.vault().unwrap().serialize());
    absorb_until(&mut a, || !copy.exists());
    assert_eq!(titles(&a), ["from b", "mail", "real copy"]);
    assert_eq!(names(&old), before);
    assert_eq!(fs::read(&old_file).unwrap(), theirs);
    let opened = LockedVault::parse(&fs::read(old_pkg.join(VAULT_FILE_NAME)).unwrap());
    assert!(opened.is_ok());
    assert!(
        a.backups()
            .unwrap()
            .iter()
            .all(|i| !i.path.starts_with(&old))
    );
}

/// The copy rewritten IN PLACE (same inode, same size, other bytes) while its merge is saved:
/// the bytes no longer hash to what was merged, so it is not deleted. (Here the rewrite flips
/// one byte, so its re-check reports it, as unreadable or as not opening, and leaves it.)
#[test]
fn copy_rewritten_in_place_after_its_merge_is_not_deleted() {
    let (_dir, package, mut a, b) = two_devices();
    let copy = package.join("vault 2.bin");
    let first = b.vault().unwrap().serialize();
    plant(&copy, &first);
    let mut rewritten = first.clone();
    let last = rewritten.len() - 1;
    rewritten[last] ^= 1;
    let (landing, bytes) = (copy.clone(), rewritten.clone());
    vault_sync::before_next_primary_write_for_tests(move || {
        use std::io::Write;
        let ino = std::os::unix::fs::MetadataExt::ino(&fs::metadata(&landing).unwrap());
        let mut f = fs::OpenOptions::new().write(true).open(&landing).unwrap();
        f.write_all(&bytes).unwrap();
        let now = std::os::unix::fs::MetadataExt::ino(&fs::metadata(&landing).unwrap());
        assert_eq!(now, ino, "same inode");
    });

    let rx = a.subscribe();
    a.start_watching().unwrap();
    let start = Instant::now();
    let mut seen = Vec::new();
    while start.elapsed() < Duration::from_secs(30)
        && !seen.iter().any(|e| {
            matches!(e, SyncEvent::UnreadableConflict(p) if *p == copy)
                || matches!(e, SyncEvent::Error(m) if m.contains("vault 2.bin"))
        })
    {
        a.poll();
        seen.extend(rx.try_iter());
        thread::sleep(Duration::from_millis(25));
    }
    a.stop_watching();
    assert_eq!(titles(&a), ["from b", "mail"], "the first merge stands");
    assert_eq!(fs::read(&copy).unwrap(), rewritten, "kept, unchanged");
    assert!(
        !seen
            .iter()
            .any(|e| matches!(e, SyncEvent::ConflictAbsorbed { .. })),
        "{seen:?}"
    );
    assert_eq!(names(&package), [".lock", "vault 2.bin", VAULT_FILE_NAME]);
}

/// A crash between the private rename and the delete leaves `.<name>.merged-<hex>`: at the
/// next start it is put back and merged and deleted by the ordinary flow, per-file and inside
/// a sibling package; a lookalike name that does not match the pattern stays untouched.
#[test]
fn private_leftovers_are_recovered_and_merged_at_the_next_start() {
    let (dir, package, mut a, mut b) = two_devices();
    let per_file = package.join(".vault 2.bin.merged-00000000000000aa");
    plant(&per_file, &b.vault().unwrap().serialize());
    b.edit(|v| v.insert(Item::new("in package", DEVICE_B, NOW + 2), NOW + 2))
        .unwrap();
    let sibling = dir.path().join("test 2.vault");
    fs::create_dir(&sibling).unwrap();
    plant(
        &sibling.join(".vault.bin.merged-00000000000000bb"),
        &b.vault().unwrap().serialize(),
    );
    let lookalike = package.join(".vault 3.bin.merged-00000000000000BB");
    fs::write(&lookalike, b"not ours").unwrap();

    let seen = absorb_until(&mut a, || {
        !per_file.exists() && !package.join("vault 2.bin").exists() && !sibling.exists()
    });
    assert_eq!(titles(&a), ["from b", "in package", "mail"], "{seen:?}");
    assert_eq!(seen.len(), 2, "{seen:?}");
    assert_eq!(fs::read(&lookalike).unwrap(), b"not ours");
    assert_eq!(
        names(&package),
        [
            ".lock",
            ".vault 3.bin.merged-00000000000000BB",
            VAULT_FILE_NAME
        ]
    );
}
