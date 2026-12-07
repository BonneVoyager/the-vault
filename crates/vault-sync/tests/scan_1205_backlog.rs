//! Security scan 2026-12-05, wave C: a backlog of conflict files in the sync folder must not
//! stall lock, unlock or the sync tick. Findings 7/19 (lock walked an unbounded list with the
//! key still in memory), 21 (unlock drained every pending copy at once), 66 (putting hidden
//! leftovers back restarted the free-name search for each) and 36 (every page of a rescan
//! re-listed both folders). Work is counted through test hooks, never timed.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crossbeam_channel::Receiver;
use tempfile::TempDir;
use vault_core::{KdfParams, SecretString, Uuid};
use vault_sync::{LockOutcome, NoopHooks, SyncEvent, SyncedVault, VAULT_FILE_NAME};

const DEV: Uuid = Uuid::from_u128(0xA);

fn pw() -> SecretString {
    SecretString::new("correct horse battery staple".to_owned())
}

fn setup() -> (TempDir, PathBuf, SyncedVault) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("test.vault");
    let v = SyncedVault::create(
        &path,
        &pw(),
        KdfParams::for_tests(),
        DEV,
        Arc::new(NoopHooks),
    )
    .unwrap();
    (dir, path, v)
}

/// `n` per-file conflict candidates `vault 2.bin`, `vault 3.bin`, … in the package holding
/// `bytes`.
fn plant_inner(pkg: &Path, n: usize, bytes: &[u8]) -> Vec<PathBuf> {
    (0..n)
        .map(|i| {
            let p = pkg.join(format!("vault {}.bin", i + 2));
            fs::write(&p, bytes).unwrap();
            p
        })
        .collect()
}

/// Poll until a poll does no work; the number of polls (bounded).
fn drain(v: &mut SyncedVault) -> usize {
    let mut polls = 0;
    while v.poll() > 0 {
        polls += 1;
        assert!(polls < 10_000, "poll does not converge");
    }
    polls
}

fn unreadable(rx: &Receiver<SyncEvent>) -> Vec<PathBuf> {
    rx.try_iter()
        .filter_map(|e| match e {
            SyncEvent::UnreadableConflict(p) => Some(p),
            _ => None,
        })
        .collect()
}

fn absorbed(rx: &Receiver<SyncEvent>) -> Vec<PathBuf> {
    rx.try_iter()
        .filter_map(|e| match e {
            SyncEvent::ConflictAbsorbed { path, .. } => Some(path),
            _ => None,
        })
        .collect()
}

// ---- Findings 7 / 19: lock ----

/// 5,000 unreadable copies: at most 256 are remembered (and reported) at a time, the lock
/// drops the key before its bookkeeping, and after the unlock the remembered ones are
/// reported once more.
#[test]
fn lock_with_a_backlog_of_unreadable_copies_drops_the_key_first() {
    let (_dir, path, mut v) = setup();
    plant_inner(&path, 5_000, b"junk");
    let rx = v.subscribe();
    v.start_watching().unwrap();
    drain(&mut v);
    let first = unreadable(&rx);
    assert_eq!(first.len(), 256, "reported up to the cap");
    assert_eq!(first.iter().collect::<HashSet<_>>().len(), 256, "each once");
    let _ = vault_sync::lock_bookkeeping_for_tests();
    assert!(matches!(v.lock(), LockOutcome::Clean));
    assert_eq!(vault_sync::lock_bookkeeping_for_tests(), [true]);
    v.unlock(&pw()).unwrap();
    drain(&mut v);
    let again = unreadable(&rx);
    assert!(again.len() >= 256 && again.len() <= 512, "{}", again.len());
}

/// Control: a few unreadable copies are reported once, and once more after lock and unlock.
#[test]
fn few_unreadable_copies_behave_as_before() {
    let (_dir, path, mut v) = setup();
    let planted = plant_inner(&path, 3, b"junk");
    let rx = v.subscribe();
    v.start_watching().unwrap();
    drain(&mut v);
    let mut first = unreadable(&rx);
    first.sort();
    assert_eq!(first, planted);
    drain(&mut v);
    assert!(unreadable(&rx).is_empty(), "not repeated");
    let _ = v.lock();
    v.unlock(&pw()).unwrap();
    drain(&mut v);
    let mut again = unreadable(&rx);
    again.sort();
    assert_eq!(again, planted);
}

// ---- Finding 21: unlock ----

/// 100 copies seen while locked: the unlock processes 8, the following polls the rest, and
/// each copy is absorbed exactly once.
#[test]
fn unlock_processes_eight_pending_copies_and_polls_the_rest() {
    let (_dir, path, mut v) = setup();
    v.start_watching().unwrap();
    assert!(matches!(v.lock(), LockOutcome::Clean));
    let copy = fs::read(path.join(VAULT_FILE_NAME)).unwrap();
    let planted = plant_inner(&path, 100, &copy);
    // Seen while locked: queued for the unlock.
    v.simulate_signal_overflow_for_tests();
    drain(&mut v);
    assert!(planted.iter().all(|p| p.exists()));
    let rx = v.subscribe();
    v.unlock(&pw()).unwrap();
    assert_eq!(absorbed(&rx).len(), 8, "the unlock's share");
    assert_eq!(planted.iter().filter(|p| !p.exists()).count(), 8);
    drain(&mut v);
    let mut rest = absorbed(&rx);
    rest.sort();
    rest.dedup();
    assert_eq!(rest.len(), 92, "each of the rest once");
    assert!(planted.iter().all(|p| !p.exists()));
}

/// Control: a few pending copies are all absorbed by the unlock, as before.
#[test]
fn few_pending_copies_are_absorbed_by_the_unlock() {
    let (_dir, path, mut v) = setup();
    v.start_watching().unwrap();
    let _ = v.lock();
    let copy = fs::read(path.join(VAULT_FILE_NAME)).unwrap();
    let planted = plant_inner(&path, 3, &copy);
    v.simulate_signal_overflow_for_tests();
    drain(&mut v);
    let rx = v.subscribe();
    v.unlock(&pw()).unwrap();
    let mut got = absorbed(&rx);
    got.sort();
    assert_eq!(got, planted);
}

// ---- Finding 66: hidden leftovers ----

/// `n` hidden leftovers whose original name `vault 2.bin` is taken.
fn plant_leftovers(pkg: &Path, n: usize) {
    fs::write(pkg.join("vault 2.bin"), b"taken").unwrap();
    for i in 0..n {
        fs::write(
            pkg.join(format!(".vault 2.bin.merged-{i:016x}")),
            b"leftover",
        )
        .unwrap();
    }
}

fn numbered(pkg: &Path) -> Vec<u32> {
    let mut n: Vec<u32> = fs::read_dir(pkg)
        .unwrap()
        .filter_map(|e| {
            let name = e.unwrap().file_name().into_string().ok()?;
            name.strip_prefix("vault ")?
                .strip_suffix(".bin")?
                .parse()
                .ok()
        })
        .filter(|n| *n > 2)
        .collect();
    n.sort();
    n
}

/// 2,000 leftovers: they get the consecutive free names `vault 3.bin` … `vault 1000.bin`
/// (the existing upper bound; the rest stay hidden and are reported), with a number of
/// rename attempts linear in the leftovers (the old search restarted at 2 for each: about
/// 500,000 attempts).
#[test]
fn leftovers_get_consecutive_names_with_linear_renames() {
    let (_dir, path, mut v) = setup();
    plant_leftovers(&path, 2_000);
    let before = vault_sync::leftover_renames_for_tests();
    v.start_watching().unwrap();
    drain(&mut v);
    let renames = vault_sync::leftover_renames_for_tests() - before;
    assert_eq!(numbered(&path), (3..=1000).collect::<Vec<_>>());
    assert!(renames <= 10 * 2_000, "{renames} rename attempts");
}

/// Control: three leftovers get `vault 3.bin` to `vault 5.bin`; one whose name is free gets
/// it back.
#[test]
fn few_leftovers_get_the_names_they_got_before() {
    let (_dir, path, mut v) = setup();
    plant_leftovers(&path, 3);
    fs::write(path.join(".vault 9.bin.merged-00000000000000aa"), b"x").unwrap();
    v.start_watching().unwrap();
    assert_eq!(numbered(&path), [3, 4, 5, 9]);
}

// ---- Finding 36: rescan ----

/// A rescan over 5,000 candidates lists each directory once, however many pages it takes.
#[test]
fn rescan_lists_each_directory_once() {
    let (_dir, path, mut v) = setup();
    plant_inner(&path, 5_000, b"junk");
    let before = vault_sync::scan_listings_for_tests();
    v.start_watching().unwrap();
    let polls = drain(&mut v);
    assert!(polls > 20, "several pages: {polls} polls");
    assert_eq!(
        vault_sync::scan_listings_for_tests() - before,
        2,
        "the parent folder and the package, once each"
    );
}

/// Control: a few candidates, one page, both folders listed once.
#[test]
fn small_rescan_lists_each_directory_once() {
    let (_dir, path, mut v) = setup();
    plant_inner(&path, 3, b"junk");
    let rx = v.subscribe();
    let before = vault_sync::scan_listings_for_tests();
    v.start_watching().unwrap();
    drain(&mut v);
    assert_eq!(vault_sync::scan_listings_for_tests() - before, 2);
    assert_eq!(unreadable(&rx).len(), 3);
}

/// Without a watcher, copies beyond the unlock's 8 stay pending (at most 256) and each
/// later unlock takes the next 8.
#[test]
fn without_a_watcher_the_rest_waits_for_the_next_unlock() {
    let (_dir, path, mut v) = setup();
    v.start_watching().unwrap();
    let _ = v.lock();
    let copy = fs::read(path.join(VAULT_FILE_NAME)).unwrap();
    let planted = plant_inner(&path, 300, &copy);
    v.simulate_signal_overflow_for_tests();
    drain(&mut v);
    v.stop_watching();
    let rx = v.subscribe();
    let mut total = 0;
    for round in 1..=40 {
        v.unlock(&pw()).unwrap();
        let n = absorbed(&rx).len();
        if total < 256 {
            assert_eq!(n, 8, "round {round}");
        } else {
            assert_eq!(n, 0, "round {round}: nothing beyond the cap");
        }
        total += n;
        assert!(matches!(v.lock(), LockOutcome::Clean));
    }
    assert_eq!(total, 256, "the cap");
    assert_eq!(planted.iter().filter(|p| p.exists()).count(), 300 - 256);
}

/// A pass over 512 or more leftovers of which none can be put back (every name taken)
/// schedules no further pass: polling converges and makes no more rename attempts.
#[test]
fn leftovers_that_cannot_go_back_do_not_spin() {
    let (_dir, path, mut v) = setup();
    for n in 2..=1000 {
        fs::write(path.join(format!("vault {n}.bin")), b"taken").unwrap();
    }
    for i in 0..600 {
        fs::write(path.join(format!(".vault 2.bin.merged-{i:016x}")), b"x").unwrap();
    }
    let before = vault_sync::leftover_renames_for_tests();
    v.start_watching().unwrap();
    let first = vault_sync::leftover_renames_for_tests() - before;
    assert!(first <= 512 + 999, "{first}");
    drain(&mut v);
    drain(&mut v);
    assert_eq!(
        vault_sync::leftover_renames_for_tests() - before,
        first,
        "no further pass"
    );
    let hidden = fs::read_dir(&path)
        .unwrap()
        .filter(|e| {
            e.as_ref()
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".vault 2.bin.merged-")
        })
        .count();
    assert_eq!(hidden, 600);
}
