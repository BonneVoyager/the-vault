//! Security scan 2026-12-05 finding 23: a package folder replaced under an open session (renamed
//! away, another directory or a symlink put at its path) is never written through. Saves,
//! attachment adds and restores refuse with `SaveBlocked::ForeignVault`; nothing is created in
//! the replacement; the original coming back lifts the block at the next save.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crossbeam_channel::Receiver;
use tempfile::TempDir;
use vault_core::{Item, KdfParams, SecretString, Uuid};
use vault_sync::{LockOutcome, NoopHooks, SaveBlocked, SyncError, SyncEvent, SyncedVault};

const NOW: u64 = 1_700_000_000_000;
const DEV_A: Uuid = Uuid::from_u128(0xA);

fn pw() -> SecretString {
    SecretString::new("correct horse battery staple".to_owned())
}

/// A saved, unlocked vault with one item, and its event receiver.
fn setup() -> (TempDir, PathBuf, SyncedVault, Receiver<SyncEvent>, Uuid) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("test.vault");
    let mut v = SyncedVault::create(
        &path,
        &pw(),
        KdfParams::for_tests(),
        DEV_A,
        std::sync::Arc::new(NoopHooks),
    )
    .unwrap();
    v.set_backups_dir(Some(dir.path().join("local")));
    let item = Item::new("mail", Uuid::nil(), NOW);
    let id = item.id;
    v.edit(|vault| vault.insert(item, NOW)).unwrap();
    v.save().unwrap();
    let rx = v.subscribe();
    (dir, path, v, rx, id)
}

fn edit(v: &mut SyncedVault, title: &str) {
    v.edit(|vault| vault.insert(Item::new(title, Uuid::nil(), NOW + 1), NOW + 1))
        .unwrap();
}

/// Move the package to `<dir>/moved.vault` and return that path.
fn move_away(dir: &Path, path: &Path) -> PathBuf {
    let moved = dir.join("moved.vault");
    fs::rename(path, &moved).unwrap();
    moved
}

fn entries(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

fn blocked_events(rx: &Receiver<SyncEvent>) -> usize {
    rx.try_iter()
        .filter(|e| matches!(e, SyncEvent::SaveBlocked(SaveBlocked::ForeignVault)))
        .count()
}

fn is_package_block(r: Result<(), SyncError>) -> bool {
    matches!(r, Err(SyncError::SaveBlocked(SaveBlocked::ForeignVault)))
}

#[test]
fn save_into_a_replacement_directory_is_refused_until_the_original_is_back() {
    let (dir, path, mut v, rx, _) = setup();
    let moved = move_away(dir.path(), &path);
    fs::create_dir(&path).unwrap();
    edit(&mut v, "while replaced");

    assert!(is_package_block(v.save()));
    assert_eq!(blocked_events(&rx), 1, "one event at detection");
    assert!(is_package_block(v.save()));
    assert_eq!(blocked_events(&rx), 1, "one per refused save");
    assert!(
        entries(&path).is_empty(),
        "nothing written: {:?}",
        entries(&path)
    );
    assert!(v.is_dirty());
    assert_eq!(v.save_blocked(), Some(SaveBlocked::ForeignVault));

    // The original folder comes back: the next save writes into it and the block lifts.
    fs::remove_dir(&path).unwrap();
    fs::rename(&moved, &path).unwrap();
    v.save().unwrap();
    assert!(!v.is_dirty());
    assert_eq!(v.save_blocked(), None);
    assert_eq!(blocked_events(&rx), 0);
    let mut reopened = SyncedVault::open(&path, DEV_A, std::sync::Arc::new(NoopHooks)).unwrap();
    reopened.unlock(&pw()).unwrap();
    let titles: Vec<String> = reopened
        .vault()
        .unwrap()
        .items()
        .map(|i| i.title.clone())
        .collect();
    assert!(titles.iter().any(|t| t == "while replaced"), "{titles:?}");
}

#[test]
fn save_through_a_symlink_at_the_package_path_is_refused() {
    let (dir, path, mut v, rx, _) = setup();
    let moved = move_away(dir.path(), &path);
    let elsewhere = dir.path().join("elsewhere");
    fs::create_dir(&elsewhere).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &path).unwrap();
    edit(&mut v, "while linked");

    assert!(is_package_block(v.save()));
    assert_eq!(blocked_events(&rx), 1);
    assert!(entries(&elsewhere).is_empty(), "{:?}", entries(&elsewhere));
    assert!(v.is_dirty());

    // A link to the ORIGINAL folder is still a link: refused as well.
    fs::remove_file(&path).unwrap();
    std::os::unix::fs::symlink(&moved, &path).unwrap();
    assert!(is_package_block(v.save()));
    assert_eq!(blocked_events(&rx), 1);

    fs::remove_file(&path).unwrap();
    fs::rename(&moved, &path).unwrap();
    v.save().unwrap();
    assert!(!v.is_dirty());
}

#[test]
fn missing_package_folder_is_refused_and_creates_nothing() {
    let (dir, path, mut v, rx, _) = setup();
    let moved = move_away(dir.path(), &path);
    edit(&mut v, "while gone");
    assert!(is_package_block(v.save()));
    assert_eq!(blocked_events(&rx), 1);
    assert!(!path.exists());
    fs::rename(&moved, &path).unwrap();
    v.save().unwrap();
}

#[test]
fn attachment_add_is_refused_while_replaced() {
    let (dir, path, mut v, rx, item) = setup();
    let _moved = move_away(dir.path(), &path);
    fs::create_dir(&path).unwrap();
    let err = v
        .add_attachment(item, "a.txt", &b"abc"[..], 3, NOW + 2)
        .unwrap_err();
    assert!(
        matches!(err, SyncError::SaveBlocked(SaveBlocked::ForeignVault)),
        "{err:?}"
    );
    assert_eq!(blocked_events(&rx), 1);
    assert!(entries(&path).is_empty(), "{:?}", entries(&path));
    let refs = v.vault().unwrap().get(item).unwrap().attachments.len();
    assert_eq!(refs, 0);
    assert!(!v.is_dirty());
}

#[test]
fn restore_is_refused_while_replaced() {
    let (dir, path, mut v, _rx, _) = setup();
    let backup = v.backup_now().unwrap();
    let _moved = move_away(dir.path(), &path);
    fs::create_dir(&path).unwrap();
    let err = v.restore_from(&backup, &pw()).unwrap_err();
    assert!(
        matches!(err, SyncError::SaveBlocked(SaveBlocked::ForeignVault)),
        "{err:?}"
    );
    assert!(entries(&path).is_empty(), "{:?}", entries(&path));
}

#[test]
fn lock_keeps_unsaved_edits_locally_while_replaced() {
    let (dir, path, mut v, _rx, _) = setup();
    let _moved = move_away(dir.path(), &path);
    fs::create_dir(&path).unwrap();
    edit(&mut v, "kept");
    let _ = v.save();
    match v.lock() {
        LockOutcome::Snapshotted(p) => {
            assert!(p.starts_with(dir.path().join("local")), "{}", p.display());
        }
        other => panic!("{other:?}"),
    }
    assert!(entries(&path).is_empty(), "{:?}", entries(&path));
}

/// A clean session holds nothing unsaved, but the replacement still blocks its saves.
#[test]
fn clean_save_reports_the_block() {
    let (dir, path, mut v, rx, _) = setup();
    let _moved = move_away(dir.path(), &path);
    fs::create_dir(&path).unwrap();
    assert!(is_package_block(v.save()));
    assert_eq!(blocked_events(&rx), 1);
    assert!(entries(&path).is_empty());
}

/// Everything a session that is watching wants for the tests below.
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

/// Bytes of every regular file below `dir` (relative path -> bytes), for "untouched" checks.
fn snapshot(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_owned()];
    while let Some(d) = stack.pop() {
        for e in fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            let m = fs::symlink_metadata(&p).unwrap();
            if m.is_dir() {
                stack.push(p);
            } else {
                let rel = p.strip_prefix(dir).unwrap().to_owned();
                out.push((rel, fs::read(&p).unwrap_or_default()));
            }
        }
    }
    out.sort();
    out
}

/// What the watcher thread does when it loses events: the next `poll` reconciles the primary
/// and rescans the folder. Deterministic, instead of waiting for FSEvents.
fn poll_now(v: &mut SyncedVault) {
    v.simulate_signal_overflow_for_tests();
    while v.poll() > 0 {}
}

/// The watcher notices the replacement: reported once, nothing read from it; the moved-away
/// original (a sibling `*.vault` now) is left untouched.
#[test]
fn poll_reports_a_replacement_once() {
    let (dir, path, mut v, rx, _) = setup();
    v.start_watching().unwrap();
    let moved = move_away(dir.path(), &path);
    let original = snapshot(&moved);
    fs::create_dir(&path).unwrap();
    poll_now(&mut v);
    let events: Vec<String> = rx.try_iter().map(|e| format!("{e:?}")).collect();
    let blocked = events
        .iter()
        .filter(|e| e.as_str() == "SaveBlocked(ForeignVault)")
        .count();
    assert_eq!(blocked, 1, "{events:?}");
    assert!(
        !events.iter().any(|e| e.starts_with("PrimaryMissing")),
        "the replacement is not read: {events:?}"
    );
    // Further passes do not report it again.
    fs::write(path.join("noise"), b"x").unwrap();
    poll_now(&mut v);
    assert_eq!(blocked_events(&rx), 0);
    assert_eq!(v.save_blocked(), Some(SaveBlocked::ForeignVault));
    assert_eq!(snapshot(&moved), original, "moved-away original untouched");
    fs::remove_dir_all(&path).unwrap();
    fs::rename(&moved, &path).unwrap();
    v.save().unwrap();
    assert_eq!(v.save_blocked(), None);
}

/// Finding 23 review item 5: the getter does not stay stale once the folder is back, even
/// without any event or save.
#[test]
fn save_blocked_clears_when_the_original_is_back() {
    let (dir, path, mut v, _rx, _) = setup();
    let moved = move_away(dir.path(), &path);
    fs::create_dir(&path).unwrap();
    assert!(is_package_block(v.save()));
    assert_eq!(v.save_blocked(), Some(SaveBlocked::ForeignVault));
    fs::remove_dir(&path).unwrap();
    fs::rename(&moved, &path).unwrap();
    assert_eq!(v.save_blocked(), None);
}

/// A copy of this vault's package with one more item, planted at `at`.
fn plant_copy_with_item(dir: &Path, from_bin: &[u8], at: &Path, title: &str) {
    let staging = dir.join("staging.vault");
    fs::create_dir(&staging).unwrap();
    fs::write(staging.join("vault.bin"), from_bin).unwrap();
    {
        let mut c = SyncedVault::open(
            &staging,
            Uuid::from_u128(0xB),
            std::sync::Arc::new(NoopHooks),
        )
        .unwrap();
        c.unlock(&pw()).unwrap();
        c.edit(|vault| vault.insert(Item::new(title, Uuid::nil(), NOW + 5), NOW + 5))
            .unwrap();
        c.save().unwrap();
        let _ = c.lock();
    }
    fs::rename(&staging, at).unwrap();
}

/// A conflicted copy seen while the folder is replaced is held, not merged (merging needs a
/// write), and merged normally once the folder is back.
#[test]
fn conflict_copy_waits_for_the_folder_and_is_merged_after() {
    let (dir, path, mut v, _rx, _) = setup();
    let bin = fs::read(path.join("vault.bin")).unwrap();
    v.start_watching().unwrap();
    let moved = move_away(dir.path(), &path);
    fs::create_dir(&path).unwrap();
    let copy = dir.path().join("test 2.vault");
    plant_copy_with_item(dir.path(), &bin, &copy, "from the copy");
    let planted = snapshot(&copy);
    poll_now(&mut v);
    assert!(!titles(&v).contains(&"from the copy".to_owned()));
    assert_eq!(snapshot(&copy), planted, "copy untouched while replaced");
    assert!(entries(&path).is_empty(), "{:?}", entries(&path));

    fs::remove_dir(&path).unwrap();
    fs::rename(&moved, &path).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !titles(&v).contains(&"from the copy".to_owned()) && Instant::now() < deadline {
        poll_now(&mut v);
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        titles(&v).contains(&"from the copy".to_owned()),
        "{:?}",
        titles(&v)
    );
    assert!(!v.is_dirty(), "merged and saved");
}

/// Review item 1: an unlock while the folder is replaced never opens (or adopts) the
/// replacement's vault.bin, even a valid file of this same vault; it opens the copy the
/// handle holds and reports the block once.
#[test]
fn unlock_while_replaced_opens_the_held_copy() {
    let (dir, path, mut v, rx, _) = setup();
    let older = fs::read(path.join("vault.bin")).unwrap();
    edit(&mut v, "newer");
    v.save().unwrap();
    assert!(matches!(v.lock(), LockOutcome::Clean));
    let _moved = move_away(dir.path(), &path);
    fs::create_dir(&path).unwrap();
    fs::write(path.join("vault.bin"), &older).unwrap();
    let planted = snapshot(&path);
    let _ = rx.try_iter().count();

    v.unlock(&pw()).unwrap();
    assert!(titles(&v).contains(&"newer".to_owned()), "{:?}", titles(&v));
    assert_eq!(blocked_events(&rx), 1);
    assert_eq!(v.save_blocked(), Some(SaveBlocked::ForeignVault));
    assert_eq!(snapshot(&path), planted, "replacement untouched");
}

/// Same for a fresh handle opened before the swap: it opens what `open` read from the
/// original folder, never the replacement.
#[test]
fn fresh_handle_unlock_while_replaced_opens_what_open_read() {
    let (dir, path, mut v, _rx, _) = setup();
    let older = fs::read(path.join("vault.bin")).unwrap();
    edit(&mut v, "newer");
    v.save().unwrap();
    let _ = v.lock();
    drop(v);
    let mut fresh = SyncedVault::open(&path, DEV_A, std::sync::Arc::new(NoopHooks)).unwrap();
    fresh.set_backups_dir(Some(dir.path().join("local")));
    let _moved = move_away(dir.path(), &path);
    fs::create_dir(&path).unwrap();
    fs::write(path.join("vault.bin"), &older).unwrap();
    let planted = snapshot(&path);
    fresh.unlock(&pw()).unwrap();
    assert!(
        titles(&fresh).contains(&"newer".to_owned()),
        "{:?}",
        titles(&fresh)
    );
    assert_eq!(snapshot(&path), planted);
}

/// Stale tmp cleanup and hidden-leftover recovery touch nothing in a replacement.
#[test]
fn cleanup_and_leftover_recovery_skip_a_replacement() {
    let (dir, path, mut v, _rx, _) = setup();
    let _ = v.lock();
    let _moved = move_away(dir.path(), &path);
    fs::create_dir(&path).unwrap();
    fs::write(path.join(".vault.bin.tmp-0011aabb"), b"old tmp").unwrap();
    fs::write(
        path.join(".vault 2.bin.merged-00000000000000aa"),
        b"leftover",
    )
    .unwrap();
    let planted = snapshot(&path);
    // Every tmp counts as stale (older than an hour).
    v.set_prune_clock_offset_for_tests(Duration::from_secs(7200));
    v.unlock(&pw()).unwrap();
    v.start_watching().unwrap();
    poll_now(&mut v);
    let _ = v.save();
    assert_eq!(snapshot(&path), planted);
}

#[test]
fn repair_package_is_refused_while_replaced() {
    let (dir, path, mut v, _rx, _) = setup();
    let _moved = move_away(dir.path(), &path);
    fs::create_dir(&path).unwrap();
    // Something repair would move aside: a file where attachments/ belongs.
    fs::write(path.join("attachments"), b"x").unwrap();
    let planted = snapshot(&path);
    assert!(matches!(
        v.repair_package(),
        Err(SyncError::SaveBlocked(SaveBlocked::ForeignVault))
    ));
    assert_eq!(snapshot(&path), planted);
}

/// rotate_key: refused before anything when already replaced; aborted cleanly when the
/// folder is replaced between two re-seals.
#[test]
fn rotate_key_is_refused_or_aborted_while_replaced() {
    let (dir, path, mut v, _rx, item) = setup();
    for n in 0..2u8 {
        v.add_attachment(item, &format!("f{n}"), &[n; 10][..], 10, NOW + 2)
            .unwrap();
    }
    v.save().unwrap();
    let moved = move_away(dir.path(), &path);
    fs::create_dir(&path).unwrap();
    let r = v.rotate_key(&pw(), None, None, NOW + 3, &mut |_| {
        vault_sync::ResealControl::Continue
    });
    assert!(
        matches!(r, Err(SyncError::SaveBlocked(SaveBlocked::ForeignVault))),
        "{r:?}"
    );
    assert!(entries(&path).is_empty());
    fs::remove_dir(&path).unwrap();
    fs::rename(&moved, &path).unwrap();

    // Swapped after the first blob was re-sealed.
    let blobs_before = entries(&path.join("attachments"));
    let (p, d, swap_dir) = (path.clone(), dir.path().to_owned(), dir.path().join("swap"));
    let mut swapped = false;
    let r = v.rotate_key(&pw(), None, None, NOW + 4, &mut |at| {
        if at.done == 1 && !swapped {
            swapped = true;
            fs::rename(&p, d.join("moved.vault")).unwrap();
            fs::create_dir(&swap_dir).unwrap();
            std::os::unix::fs::symlink(&swap_dir, &p).unwrap();
        }
        vault_sync::ResealControl::Continue
    });
    assert!(
        matches!(r, Err(SyncError::SaveBlocked(SaveBlocked::ForeignVault))),
        "{r:?}"
    );
    assert!(entries(&dir.path().join("swap")).is_empty());
    fs::remove_file(&path).unwrap();
    fs::rename(dir.path().join("moved.vault"), &path).unwrap();
    // Nothing switched; the new blob written before the swap was removed or is an orphan.
    let refs = v.vault().unwrap().get(item).unwrap().attachments.clone();
    for r in &refs {
        let mut out = Vec::new();
        std::io::Read::read_to_end(&mut v.open_attachment(item, r.id).unwrap(), &mut out).unwrap();
        assert_eq!(out.len(), 10);
    }
    let blobs_after = entries(&path.join("attachments"));
    assert!(
        blobs_before.iter().all(|b| blobs_after.contains(b)),
        "{blobs_before:?} -> {blobs_after:?}"
    );
    let mut reopened = SyncedVault::open(&path, DEV_A, std::sync::Arc::new(NoopHooks)).unwrap();
    reopened.unlock(&pw()).unwrap();
}

/// `package_replaced()` tells the folder case from the file-based `ForeignVault`.
#[test]
fn package_replaced_getter_follows_the_folder_live() {
    let (dir, path, mut v, _rx, _) = setup();
    assert!(!v.package_replaced());
    let moved = move_away(dir.path(), &path);
    fs::create_dir(&path).unwrap();
    // Not noticed yet: nothing has looked.
    assert!(!v.package_replaced());
    assert!(is_package_block(v.save()));
    assert!(v.package_replaced());
    assert_eq!(v.save_blocked(), Some(SaveBlocked::ForeignVault));
    // Locked too.
    let _ = v.lock();
    assert!(v.package_replaced());
    // Back, with no save, poll or event.
    fs::remove_dir(&path).unwrap();
    fs::rename(&moved, &path).unwrap();
    assert!(!v.package_replaced());
    assert_eq!(v.save_blocked(), None);

    // Noticed by an unlock.
    let moved = move_away(dir.path(), &path);
    fs::create_dir(&path).unwrap();
    v.unlock(&pw()).unwrap();
    assert!(v.package_replaced());
    fs::remove_dir(&path).unwrap();
    fs::rename(&moved, &path).unwrap();
    assert!(!v.package_replaced());

    // Noticed by a poll.
    v.start_watching().unwrap();
    let moved = move_away(dir.path(), &path);
    fs::create_dir(&path).unwrap();
    poll_now(&mut v);
    assert!(v.package_replaced());
    fs::remove_dir(&path).unwrap();
    fs::rename(&moved, &path).unwrap();
    assert!(!v.package_replaced());
}

#[test]
fn package_replaced_is_false_for_a_file_based_foreign_vault() {
    let (_dir, path, mut v, _rx, _) = setup();
    let foreign =
        vault_core::UnlockedVault::create(&pw(), KdfParams::for_tests(), Uuid::from_u128(0xB))
            .serialize();
    let bin = path.join("vault.bin");
    fs::remove_file(&bin).unwrap();
    fs::write(&bin, &foreign).unwrap();
    edit(&mut v, "blocked by the file");
    assert!(is_package_block(v.save()));
    assert_eq!(v.save_blocked(), Some(SaveBlocked::ForeignVault));
    assert!(!v.package_replaced());
}
