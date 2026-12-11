//! Security review 2026-12-11, L-59: a directory (or any other non-file) at our
//! `attachments/<id>.bin` must not make conflict absorption discard the package that holds the
//! only good copy of the blob. The package is kept while its copy authenticates, nothing of
//! ours is moved, followed or published over, and once the non-file is gone the package is
//! absorbed and its blob published.

use crossbeam_channel::Receiver;
use std::fs;
use std::io::Read;
use std::os::unix::fs::{FileTypeExt, symlink};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use tempfile::TempDir;
use vault_core::attachment::blob_file_name;
use vault_core::{Item, KdfParams, SecretString, Uuid};
use vault_sync::{
    NoopHooks, QUARANTINE_DIR_NAME, SyncEvent, SyncedVault, VAULT_FILE_NAME,
    conflict_reads_for_tests,
};

const NOW: u64 = 1_700_000_000_000;
const DEV_A: Uuid = Uuid::from_u128(0xA);
const DEADLINE: Duration = Duration::from_secs(20);
const PAYLOAD: &[u8] = b"the attachment's real bytes";

fn pw() -> SecretString {
    SecretString::new("correct horse battery staple".to_owned())
}

struct Setup {
    dir: TempDir,
    path: PathBuf,
    item: Uuid,
    id: Uuid,
    /// The sealed blob as written.
    good: Vec<u8>,
    /// Another Mac's `vault.bin`: ours plus an item titled "from the other Mac".
    theirs: Vec<u8>,
}

/// A vault with one item holding one attachment, saved and closed; `theirs` is the same vault
/// with one more item (our `vault.bin` is put back to the version without it).
fn setup() -> Setup {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("test.vault");
    let mut v = SyncedVault::create(
        &path,
        &pw(),
        KdfParams::for_tests(),
        DEV_A,
        Arc::new(NoopHooks),
    )
    .unwrap();
    let item = v
        .edit(|u| u.insert(Item::new("mail", Uuid::nil(), NOW), NOW))
        .unwrap();
    let id = v
        .add_attachment(item, "file.bin", PAYLOAD, PAYLOAD.len() as u64, NOW + 1)
        .unwrap();
    v.save().unwrap();
    let ours = fs::read(path.join(VAULT_FILE_NAME)).unwrap();
    v.edit(|u| {
        u.insert(
            Item::new("from the other Mac", Uuid::nil(), NOW + 2),
            NOW + 2,
        )
    })
    .unwrap();
    v.save().unwrap();
    drop(v);
    let theirs = fs::read(path.join(VAULT_FILE_NAME)).unwrap();
    fs::write(path.join(VAULT_FILE_NAME), ours).unwrap();
    let good = fs::read(blob_path(&path, id)).unwrap();
    Setup {
        dir,
        path,
        item,
        id,
        good,
        theirs,
    }
}

fn blob_path(pkg: &Path, id: Uuid) -> PathBuf {
    pkg.join("attachments").join(blob_file_name(id))
}

fn orphaned(pkg: &Path) -> PathBuf {
    pkg.join("attachments").join(QUARANTINE_DIR_NAME)
}

/// A provider's conflicted copy of the package (`theirs`) whose blob holds `blob`.
fn plant_conflict(s: &Setup, blob: &[u8]) -> PathBuf {
    let conflict = s
        .dir
        .path()
        .join("test (Mac's conflicted copy 2026-12-11).vault");
    let staging = s.dir.path().join("staging");
    fs::create_dir_all(staging.join("attachments")).unwrap();
    fs::write(staging.join(VAULT_FILE_NAME), &s.theirs).unwrap();
    fs::write(blob_path(&staging, s.id), blob).unwrap();
    fs::rename(&staging, &conflict).unwrap();
    conflict
}

fn open(s: &Setup) -> SyncedVault {
    let mut v = SyncedVault::open(&s.path, DEV_A, Arc::new(NoopHooks)).unwrap();
    v.unlock(&pw()).unwrap();
    v
}

fn wait_until(mut done: impl FnMut() -> bool) -> bool {
    let start = Instant::now();
    while start.elapsed() < DEADLINE {
        if done() {
            return true;
        }
        thread::sleep(Duration::from_millis(25));
    }
    done()
}

fn poll_for_a_while(v: &mut SyncedVault) {
    for _ in 0..20 {
        v.poll();
        thread::sleep(Duration::from_millis(25));
    }
}

fn read_attachment(v: &SyncedVault, item: Uuid, id: Uuid) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    v.open_attachment(item, id).unwrap().read_to_end(&mut out)?;
    Ok(out)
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

/// Titles in the vault file on disk, opened afresh.
fn titles_on_disk(s: &Setup) -> Vec<String> {
    titles(&open(s))
}

/// Every regular file under `root` (recursively, never following links) equal to `bytes`.
fn copies_of(root: &Path, bytes: &[u8]) -> usize {
    let mut n = 0;
    for e in fs::read_dir(root).unwrap() {
        let p = e.unwrap().path();
        let m = fs::symlink_metadata(&p).unwrap();
        if m.is_dir() {
            n += copies_of(&p, bytes);
        } else if m.is_file() && fs::read(&p).unwrap() == bytes {
            n += 1;
        }
    }
    n
}

fn events_seen(events: &Receiver<SyncEvent>) -> (bool, bool) {
    let all: Vec<SyncEvent> = events.try_iter().collect();
    (
        all.iter()
            .any(|e| matches!(e, SyncEvent::WaitingForBlobs { .. })),
        all.iter()
            .any(|e| matches!(e, SyncEvent::ConflictAbsorbed { .. })),
    )
}

/// `plant` puts a non-file at our blob path, `check` asserts it is still exactly as planted,
/// `remove` takes it away. The package is kept (merged and saved, reported as waiting, never
/// absorbed), nothing is moved into quarantine; after `remove` it is absorbed and the blob
/// published.
fn non_file_at_our_path(
    plant: impl FnOnce(&Setup),
    check: impl Fn(&Setup),
    remove: impl FnOnce(&Setup),
) {
    let s = setup();
    fs::remove_file(blob_path(&s.path, s.id)).unwrap();
    plant(&s);
    let conflict = plant_conflict(&s, &s.good);
    let mut a = open(&s);
    let events = a.subscribe();
    a.start_watching().unwrap();
    poll_for_a_while(&mut a);

    assert!(conflict.join(VAULT_FILE_NAME).exists(), "the package stays");
    assert_eq!(
        fs::read(blob_path(&conflict, s.id)).unwrap(),
        s.good,
        "with its good copy"
    );
    check(&s);
    assert!(!orphaned(&s.path).is_dir(), "nothing of ours moved aside");
    let (waiting, absorbed) = events_seen(&events);
    assert!(waiting, "reported as waiting for blobs");
    assert!(!absorbed, "not absorbed");
    // The kept-package rule: merged and saved meanwhile.
    assert!(titles(&a).contains(&"from the other Mac".to_owned()));
    assert!(titles_on_disk(&s).contains(&"from the other Mac".to_owned()));

    remove(&s);
    assert!(
        wait_until(|| {
            a.poll();
            !conflict.exists()
        }),
        "absorbed once the non-file is gone"
    );
    assert_eq!(fs::read(blob_path(&s.path, s.id)).unwrap(), s.good);
    assert_eq!(read_attachment(&a, s.item, s.id).unwrap(), PAYLOAD);
    let (_, absorbed) = events_seen(&events);
    assert!(absorbed);
}

#[test]
fn directory_at_our_blob_path_keeps_the_package_until_it_is_gone() {
    non_file_at_our_path(
        |s| {
            fs::create_dir(blob_path(&s.path, s.id)).unwrap();
            fs::write(blob_path(&s.path, s.id).join("inside"), b"kept").unwrap();
        },
        |s| {
            let ours = blob_path(&s.path, s.id);
            assert!(fs::symlink_metadata(&ours).unwrap().is_dir());
            assert_eq!(fs::read(ours.join("inside")).unwrap(), b"kept");
        },
        |s| fs::remove_dir_all(blob_path(&s.path, s.id)).unwrap(),
    );
}

/// A symlink, FIFO or socket at our blob path holds no blob and is moved aside like a blob
/// that fails to authenticate (the entry itself, never a link's target, never opened); the
/// package's copy is published and the package absorbed. `check` looks at the moved entry.
fn special_entry_replaced(plant: impl FnOnce(&Setup), check: impl FnOnce(&Setup, &Path)) {
    let s = setup();
    fs::remove_file(blob_path(&s.path, s.id)).unwrap();
    plant(&s);
    let conflict = plant_conflict(&s, &s.good);
    let mut a = open(&s);
    let events = a.subscribe();
    a.start_watching().unwrap();
    assert!(
        wait_until(|| {
            a.poll();
            !conflict.exists()
        }),
        "absorbed"
    );
    assert_eq!(fs::read(blob_path(&s.path, s.id)).unwrap(), s.good);
    assert_eq!(read_attachment(&a, s.item, s.id).unwrap(), PAYLOAD);
    let moved = orphaned(&s.path).join(blob_file_name(s.id));
    check(&s, &moved);
    let (waiting, absorbed) = events_seen(&events);
    assert!(absorbed && !waiting);
}

#[test]
fn symlink_at_our_blob_path_is_moved_aside_and_replaced() {
    special_entry_replaced(
        |s| {
            fs::write(s.dir.path().join("target"), b"not touched").unwrap();
            symlink(s.dir.path().join("target"), blob_path(&s.path, s.id)).unwrap();
        },
        |s, moved| {
            assert_eq!(fs::read_link(moved).unwrap(), s.dir.path().join("target"));
            assert_eq!(
                fs::read(s.dir.path().join("target")).unwrap(),
                b"not touched"
            );
        },
    );
}

/// A symlink pointing at the authentic bytes is still not a blob of ours: never followed or
/// trusted, moved aside like any other link.
#[test]
fn symlink_to_a_good_copy_is_not_taken_as_ours() {
    special_entry_replaced(
        |s| {
            fs::write(s.dir.path().join("good-elsewhere"), &s.good).unwrap();
            symlink(
                s.dir.path().join("good-elsewhere"),
                blob_path(&s.path, s.id),
            )
            .unwrap();
        },
        |s, moved| {
            assert!(fs::symlink_metadata(moved).unwrap().is_symlink());
            assert_eq!(
                fs::read(s.dir.path().join("good-elsewhere")).unwrap(),
                s.good
            );
        },
    );
}

#[test]
fn fifo_at_our_blob_path_is_moved_aside_and_replaced() {
    if !Path::new("/usr/bin/mkfifo").exists() {
        eprintln!("skipped: no /usr/bin/mkfifo");
        return;
    }
    special_entry_replaced(
        |s| {
            let ok = std::process::Command::new("/usr/bin/mkfifo")
                .arg(blob_path(&s.path, s.id))
                .status()
                .unwrap()
                .success();
            assert!(ok);
        },
        |_, moved| assert!(fs::symlink_metadata(moved).unwrap().file_type().is_fifo()),
    );
}

#[test]
fn socket_at_our_blob_path_is_moved_aside_and_replaced() {
    let listener = std::cell::RefCell::new(None);
    special_entry_replaced(
        |s| {
            // Bound at a short path (sun_path limit), then put in place.
            let short = s.dir.path().join("s");
            *listener.borrow_mut() = Some(UnixListener::bind(&short).unwrap());
            fs::rename(&short, blob_path(&s.path, s.id)).unwrap();
        },
        |_, moved| assert!(fs::symlink_metadata(moved).unwrap().file_type().is_socket()),
    );
}

/// A symlink of ours that cannot be moved aside (`orphaned` is a file): nothing is published,
/// the link stays, the package is kept and reported as waiting (as for a damaged file).
#[test]
fn special_entry_that_cannot_be_moved_aside_keeps_the_package() {
    non_file_at_our_path(
        |s| {
            fs::write(s.dir.path().join("target"), b"not touched").unwrap();
            symlink(s.dir.path().join("target"), blob_path(&s.path, s.id)).unwrap();
            fs::write(orphaned(&s.path), b"not a folder").unwrap();
        },
        |s| {
            let ours = blob_path(&s.path, s.id);
            assert_eq!(fs::read_link(&ours).unwrap(), s.dir.path().join("target"));
            assert_eq!(
                fs::read(s.dir.path().join("target")).unwrap(),
                b"not touched"
            );
        },
        |s| {
            fs::remove_file(blob_path(&s.path, s.id)).unwrap();
            fs::remove_file(orphaned(&s.path)).unwrap();
        },
    );
}

// ---- Re-checks of a waiting package (review fix round 1) ----

/// Poll until the watcher has been quiet (`poll` returned 0) for a while.
fn settle(v: &mut SyncedVault) {
    let mut quiet = 0;
    let start = Instant::now();
    while quiet < 12 && start.elapsed() < DEADLINE {
        if v.poll() == 0 {
            quiet += 1;
        } else {
            quiet = 0;
        }
        thread::sleep(Duration::from_millis(25));
    }
}

/// A package waiting on blob X (a directory at our X): a change at an unrelated blob Y reads
/// no package and `poll` reports no work; a change at X re-checks it once (still waiting: no
/// work reported); events possibly lost re-check it once; once X is free, the event at X
/// absorbs it.
#[test]
fn waiting_package_is_rechecked_only_for_its_own_blob() {
    let s = setup();
    let ours = blob_path(&s.path, s.id);
    fs::remove_file(&ours).unwrap();
    fs::create_dir(&ours).unwrap();
    let conflict = plant_conflict(&s, &s.good);
    let mut a = open(&s);
    a.start_watching().unwrap();
    settle(&mut a);
    assert!(conflict.exists(), "waiting");

    let reads = conflict_reads_for_tests();
    a.simulate_blob_change_for_tests(Uuid::from_u128(0xFFFF_0000));
    assert_eq!(a.poll(), 0, "an unrelated blob change is no work");
    assert_eq!(conflict_reads_for_tests(), reads, "no package read");

    a.simulate_blob_change_for_tests(s.id);
    assert_eq!(a.poll(), 0, "a re-check that changed nothing is no work");
    assert_eq!(conflict_reads_for_tests(), reads + 1, "re-checked once");
    assert_eq!(a.poll(), 0);
    assert_eq!(conflict_reads_for_tests(), reads + 1);

    a.simulate_signal_overflow_for_tests();
    while a.poll() > 0 {}
    assert_eq!(
        conflict_reads_for_tests(),
        reads + 2,
        "lost events: one re-check"
    );
    assert!(conflict.exists());

    // Free X: the watcher's own event at X absorbs it.
    fs::remove_dir(&ours).unwrap();
    assert!(wait_until(|| {
        a.poll();
        !conflict.exists()
    }));
    assert_eq!(fs::read(&ours).unwrap(), s.good);
}

/// Control (finding 3, unchanged): a corrupt FILE of ours is moved aside and replaced by the
/// package's copy, and the package is absorbed.
#[test]
fn corrupt_file_of_ours_is_still_quarantined_and_replaced() {
    let s = setup();
    let mut bad = s.good.clone();
    let at = bad.len() / 2;
    bad[at] ^= 0x01;
    fs::write(blob_path(&s.path, s.id), &bad).unwrap();
    let conflict = plant_conflict(&s, &s.good);
    let mut a = open(&s);
    a.start_watching().unwrap();
    assert!(wait_until(|| {
        a.poll();
        !conflict.exists()
    }));
    assert_eq!(fs::read(blob_path(&s.path, s.id)).unwrap(), s.good);
    assert_eq!(copies_of(&orphaned(&s.path), &bad), 1, "ours kept aside");
    assert_eq!(read_attachment(&a, s.item, s.id).unwrap(), PAYLOAD);
}
