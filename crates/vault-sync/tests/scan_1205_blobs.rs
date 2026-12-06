//! Security scan 2026-12-05, finding 3: absorbing a conflicted package must not discard the
//! only good copy of an attachment. "We have the blob" means our copy authenticates against
//! the reference, not that a file of that name exists.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use tempfile::TempDir;
use vault_core::attachment::blob_file_name;
use vault_core::{Item, KdfParams, SecretString, Uuid};
use vault_sync::{
    CloudError, CloudHooks, NoopHooks, QUARANTINE_DIR_NAME, SyncEvent, SyncedVault, VAULT_FILE_NAME,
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
}

/// A vault with one item holding one attachment, saved; the vault is closed.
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
    let good = fs::read(blob_path(&path, id)).unwrap();
    Setup {
        dir,
        path,
        item,
        id,
        good,
    }
}

fn blob_path(pkg: &Path, id: Uuid) -> PathBuf {
    pkg.join("attachments").join(blob_file_name(id))
}

fn orphaned(pkg: &Path) -> PathBuf {
    pkg.join("attachments").join(QUARANTINE_DIR_NAME)
}

/// The same bytes with one bit flipped in the middle (right size, does not authenticate).
fn flipped(bytes: &[u8]) -> Vec<u8> {
    let mut b = bytes.to_vec();
    let at = b.len() / 2;
    b[at] ^= 0x01;
    b
}

/// A provider's conflicted copy of the package (our `vault.bin`) whose blob holds `blob`.
fn plant_conflict(s: &Setup, blob: &[u8]) -> PathBuf {
    let conflict = s
        .dir
        .path()
        .join("test (Mac's conflicted copy 2026-12-05).vault");
    let staging = s.dir.path().join("staging");
    fs::create_dir_all(staging.join("attachments")).unwrap();
    fs::copy(s.path.join(VAULT_FILE_NAME), staging.join(VAULT_FILE_NAME)).unwrap();
    fs::write(blob_path(&staging, s.id), blob).unwrap();
    fs::rename(&staging, &conflict).unwrap();
    conflict
}

fn open(s: &Setup, hooks: Arc<dyn CloudHooks>) -> SyncedVault {
    let mut v = SyncedVault::open(&s.path, DEV_A, hooks).unwrap();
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

/// Watch and poll until the conflicted package is gone; whether it went.
fn absorb(v: &mut SyncedVault, conflict: &Path) -> bool {
    v.start_watching().unwrap();
    wait_until(|| {
        v.poll();
        !conflict.exists()
    })
}

/// Poll a while (the package is expected to stay).
fn poll_for_a_while(v: &mut SyncedVault) {
    v.start_watching().unwrap();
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

/// Every file in `orphaned/` with its bytes.
fn quarantine(pkg: &Path) -> Vec<Vec<u8>> {
    match fs::read_dir(orphaned(pkg)) {
        Ok(rd) => rd.map(|e| fs::read(e.unwrap().path()).unwrap()).collect(),
        Err(_) => Vec::new(),
    }
}

/// Ours is damaged in place as `damage`, the package holds a good copy: after absorption the
/// attachment opens, the damaged copy is in `orphaned/` byte for byte, the package is gone.
fn damaged_ours_replaced(damage: &[u8]) {
    let s = setup();
    fs::write(blob_path(&s.path, s.id), damage).unwrap();
    let conflict = plant_conflict(&s, &s.good);
    let mut a = open(&s, Arc::new(NoopHooks));
    assert!(absorb(&mut a, &conflict), "the package was discarded");
    assert_eq!(read_attachment(&a, s.item, s.id).unwrap(), PAYLOAD);
    assert_eq!(fs::read(blob_path(&s.path, s.id)).unwrap(), s.good);
    assert_eq!(quarantine(&s.path), [damage.to_vec()], "ours kept aside");
}

#[test]
fn corrupt_own_blob_is_replaced_by_the_package_copy() {
    let s = setup();
    damaged_ours_replaced(&flipped(&s.good));
}

#[test]
fn wrong_size_own_blob_is_replaced_by_the_package_copy() {
    damaged_ours_replaced(b"planted");
}

/// A good blob of ours stays as it is, whatever the package holds (junk, or a good copy).
#[test]
fn good_own_blob_is_kept_whatever_the_package_holds() {
    for theirs in [b"junk".to_vec(), flipped(&setup().good), Vec::new()] {
        let s = setup();
        let theirs = if theirs.is_empty() {
            s.good.clone()
        } else {
            theirs
        };
        let conflict = plant_conflict(&s, &theirs);
        let mut a = open(&s, Arc::new(NoopHooks));
        assert!(absorb(&mut a, &conflict));
        assert_eq!(fs::read(blob_path(&s.path, s.id)).unwrap(), s.good);
        assert!(quarantine(&s.path).is_empty());
        assert_eq!(read_attachment(&a, s.item, s.id).unwrap(), PAYLOAD);
    }
}

/// Both copies are bad: nothing is published or moved, and the package is discarded as before
/// (the blob reads as tampered either way).
#[test]
fn both_bad_publishes_nothing() {
    let s = setup();
    let ours = flipped(&s.good);
    fs::write(blob_path(&s.path, s.id), &ours).unwrap();
    let mut theirs = s.good.clone();
    theirs[0] ^= 0x01;
    let conflict = plant_conflict(&s, &theirs);
    let mut a = open(&s, Arc::new(NoopHooks));
    assert!(absorb(&mut a, &conflict));
    assert_eq!(fs::read(blob_path(&s.path, s.id)).unwrap(), ours);
    assert!(quarantine(&s.path).is_empty());
    assert!(read_attachment(&a, s.item, s.id).is_err());
}

/// Locked: the conflicted package is not opened, so nothing of ours is checked, moved or
/// replaced; at unlock it is absorbed and the damaged blob replaced.
#[test]
fn nothing_happens_while_locked() {
    let s = setup();
    let ours = flipped(&s.good);
    fs::write(blob_path(&s.path, s.id), &ours).unwrap();
    let mut a = SyncedVault::open(&s.path, DEV_A, Arc::new(NoopHooks)).unwrap();
    let conflict = plant_conflict(&s, &s.good);
    poll_for_a_while(&mut a);
    assert!(conflict.exists());
    assert_eq!(fs::read(blob_path(&s.path, s.id)).unwrap(), ours);
    assert!(quarantine(&s.path).is_empty());
    assert_eq!(
        a.blob_checks_for_tests(),
        0,
        "nothing authenticated while locked"
    );

    a.unlock(&pw()).unwrap();
    assert!(wait_until(|| {
        a.poll();
        !conflict.exists()
    }));
    assert_eq!(read_attachment(&a, s.item, s.id).unwrap(), PAYLOAD);
    assert_eq!(quarantine(&s.path), [ours]);
}

/// Reports the package's blob as evicted (and every download as done, without changing it).
struct EvictedTheirs(PathBuf);

impl CloudHooks for EvictedTheirs {
    fn is_evicted(&self, path: &Path) -> bool {
        path == self.0
    }
    fn ensure_downloaded(&self, _path: &Path, _timeout: Duration) -> Result<(), CloudError> {
        Ok(())
    }
    fn pin(&self, _path: &Path) {}
}

/// Ours is damaged and the package's right-sized copy reads as evicted (it could not be
/// checked): nothing is published, and the package is kept and reported as waiting.
#[test]
fn damaged_ours_and_an_unverifiable_package_copy_keep_the_package() {
    let s = setup();
    let ours = flipped(&s.good);
    fs::write(blob_path(&s.path, s.id), &ours).unwrap();
    let conflict_name = "test (Mac's conflicted copy 2026-12-05).vault";
    let theirs = blob_path(&s.dir.path().join(conflict_name), s.id);
    let mut a = open(&s, Arc::new(EvictedTheirs(theirs)));
    let events = a.subscribe();
    // Right-sized, but its content does not verify while reported evicted.
    let conflict = plant_conflict(&s, &flipped(&s.good));
    poll_for_a_while(&mut a);
    assert!(conflict.join(VAULT_FILE_NAME).exists(), "the package stays");
    assert_eq!(fs::read(blob_path(&s.path, s.id)).unwrap(), ours);
    assert!(quarantine(&s.path).is_empty());
    assert!(
        events
            .try_iter()
            .any(|e| matches!(e, SyncEvent::WaitingForBlobs { .. }))
    );
}

// ---- Follow-up: moving ours aside fails; per-poll budget ----

/// Ours is damaged, the package's copy is good, but ours cannot be moved aside (`orphaned`
/// is planted as `planted`): nothing is published, ours stays byte for byte, the package is
/// kept and reported as waiting.
fn not_moved_aside(plant: impl FnOnce(&Setup)) {
    let s = setup();
    let ours = flipped(&s.good);
    fs::write(blob_path(&s.path, s.id), &ours).unwrap();
    plant(&s);
    let before = quarantine_names(&s.path);
    let conflict = plant_conflict(&s, &s.good);
    let mut a = open(&s, Arc::new(NoopHooks));
    let events = a.subscribe();
    poll_for_a_while(&mut a);
    assert!(conflict.join(VAULT_FILE_NAME).exists(), "the package stays");
    assert_eq!(
        fs::read(blob_path(&conflict, s.id)).unwrap(),
        s.good,
        "its good copy too"
    );
    assert_eq!(fs::read(blob_path(&s.path, s.id)).unwrap(), ours);
    assert_eq!(quarantine_names(&s.path), before);
    assert!(
        events
            .try_iter()
            .any(|e| matches!(e, SyncEvent::WaitingForBlobs { .. }))
    );
}

fn quarantine_names(pkg: &Path) -> Vec<String> {
    let mut n: Vec<String> = match fs::read_dir(orphaned(pkg)) {
        Ok(rd) => rd
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect(),
        Err(_) => Vec::new(),
    };
    n.sort();
    n
}

#[test]
fn ours_that_cannot_be_moved_aside_stays_and_the_package_is_kept() {
    not_moved_aside(|s| fs::write(orphaned(&s.path), b"not a folder").unwrap());
}

#[test]
fn full_quarantine_keeps_ours_and_the_package() {
    not_moved_aside(|s| {
        fs::create_dir_all(orphaned(&s.path)).unwrap();
        let name = blob_file_name(s.id);
        fs::write(orphaned(&s.path).join(&name), b"copy").unwrap();
        for n in 1..=16 {
            fs::write(orphaned(&s.path).join(format!("{name}.{n}")), b"copy").unwrap();
        }
    });
}

/// An ordinary whole-package conflict: the package holds a copy of every shared blob, so
/// every blob of ours is authenticated once. With a budget below two blobs, the work spreads
/// over several polls, none authenticating more than the budget (a lone blob excepted), the
/// package is absorbed once at the end, and a one-shot `while poll() > 0` loop terminates.
/// `<dir>/test.vault` with `BLOBS` attachments of 100,000 bytes and a provider's conflicted
/// copy of the whole package beside it (every blob included). Returns the item, the ids, the
/// sealed size of one blob and the conflict path.
fn many_blobs(dir: &Path) -> (PathBuf, Uuid, Vec<Uuid>, u64, PathBuf) {
    const BLOBS: usize = 5;
    let path = dir.join("test.vault");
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
    let data = vec![0x5a_u8; 100_000];
    let ids: Vec<Uuid> = (0..BLOBS)
        .map(|_| {
            v.add_attachment(item, "f.bin", &data[..], data.len() as u64, NOW + 1)
                .unwrap()
        })
        .collect();
    v.save().unwrap();
    drop(v);
    let sealed = fs::metadata(blob_path(&path, ids[0])).unwrap().len();
    let conflict = dir.join("test (Mac's conflicted copy 2026-12-05).vault");
    let staging = dir.join("staging");
    fs::create_dir_all(staging.join("attachments")).unwrap();
    fs::copy(path.join(VAULT_FILE_NAME), staging.join(VAULT_FILE_NAME)).unwrap();
    for id in &ids {
        fs::copy(blob_path(&path, *id), blob_path(&staging, *id)).unwrap();
    }
    fs::rename(&staging, &conflict).unwrap();
    (path, item, ids, sealed, conflict)
}

/// A package seen while locked is merged at unlock, but the unlock checks our blobs only up
/// to the budget and returns; the following polls finish it, absorbed once.
#[test]
fn unlock_checks_own_blobs_within_the_budget_and_polls_finish() {
    let dir = tempfile::tempdir().unwrap();
    let (path, item, ids, sealed, conflict) = many_blobs(dir.path());
    let mut a = SyncedVault::open(&path, DEV_A, Arc::new(NoopHooks)).unwrap();
    a.start_watching().unwrap();
    for _ in 0..5 {
        a.poll();
    }
    assert!(conflict.exists(), "deferred while locked");
    let events = a.subscribe();
    let budget = sealed + sealed / 2;
    vault_sync::set_own_blob_budget_for_tests(Some(budget));
    let before = a.blob_checks_for_tests();
    a.unlock(&pw()).unwrap();
    let at_unlock = a.blob_checks_for_tests() - before;
    assert!(
        at_unlock >= 1 && at_unlock as u64 * sealed <= budget.max(sealed),
        "{at_unlock}"
    );
    assert!(
        conflict.exists(),
        "not discarded before every blob was checked"
    );
    let mut polls = 0;
    while a.poll() > 0 {
        polls += 1;
        assert!(polls < 100, "the one-shot loop does not terminate");
    }
    vault_sync::set_own_blob_budget_for_tests(None);
    assert!(!conflict.exists());
    let absorbed = events
        .try_iter()
        .filter(|e| matches!(e, SyncEvent::ConflictAbsorbed { .. }))
        .count();
    assert_eq!(absorbed, 1);
    for id in ids {
        assert_eq!(read_attachment(&a, item, id).unwrap().len(), 100_000);
    }
}

#[test]
fn own_blob_checks_are_spread_over_polls() {
    const BLOBS: usize = 5;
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
    let data = vec![0x5a_u8; 100_000];
    let ids: Vec<Uuid> = (0..BLOBS)
        .map(|_| {
            v.add_attachment(item, "f.bin", &data[..], data.len() as u64, NOW + 1)
                .unwrap()
        })
        .collect();
    v.save().unwrap();
    drop(v);
    let sealed = fs::metadata(blob_path(&path, ids[0])).unwrap().len();
    let conflict = dir
        .path()
        .join("test (Mac's conflicted copy 2026-12-05).vault");
    let staging = dir.path().join("staging");
    fs::create_dir_all(staging.join("attachments")).unwrap();
    fs::copy(path.join(VAULT_FILE_NAME), staging.join(VAULT_FILE_NAME)).unwrap();
    for id in &ids {
        fs::copy(blob_path(&path, *id), blob_path(&staging, *id)).unwrap();
    }
    fs::rename(&staging, &conflict).unwrap();

    let mut a = SyncedVault::open(&path, DEV_A, Arc::new(NoopHooks)).unwrap();
    a.unlock(&pw()).unwrap();
    let events = a.subscribe();
    let budget = sealed + sealed / 2;
    vault_sync::set_own_blob_budget_for_tests(Some(budget));
    // The initial scan queues the package for the first poll.
    a.start_watching().unwrap();
    let mut polls = 0;
    let mut absorbed_at = None;
    loop {
        let before = a.blob_checks_for_tests();
        let n = a.poll();
        let checked = (a.blob_checks_for_tests() - before) as u64;
        assert!(
            checked <= 1 || checked * sealed <= budget,
            "{checked} blobs in one poll"
        );
        polls += 1;
        if absorbed_at.is_none() && !conflict.exists() {
            absorbed_at = Some(polls);
        }
        if n == 0 {
            break;
        }
        assert!(polls < 100, "the one-shot loop does not terminate");
    }
    vault_sync::set_own_blob_budget_for_tests(None);
    let absorbed_at = absorbed_at.expect("absorbed");
    assert!(absorbed_at >= BLOBS, "spread over {absorbed_at} polls");
    let absorbed = events
        .try_iter()
        .filter(|e| matches!(e, SyncEvent::ConflictAbsorbed { .. }))
        .count();
    assert_eq!(absorbed, 1);
    assert!(
        !events
            .try_iter()
            .any(|e| matches!(e, SyncEvent::WaitingForBlobs { .. }))
    );
    for id in ids {
        assert_eq!(read_attachment(&a, item, id).unwrap(), data);
    }
}
