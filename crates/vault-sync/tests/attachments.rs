//! Attachment blobs (03 §1.1, §8 v1.1): add, stream, state, removal, orphan cleanup, peers.

use std::fs::{self, File};
use std::io::{self, Read};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use tempfile::TempDir;
use vault_core::attachment::{CHUNK_SIZE, MAX_ATTACHMENT_SIZE, blob_file_name};
use vault_core::{AttachmentError, Item, KdfParams, SecretString, Uuid};
use vault_sync::{
    AttachmentState, CloudError, CloudHooks, NoopHooks, QUARANTINE_DIR_NAME, QUARANTINE_GRACE,
    SyncError, SyncEvent, SyncedVault,
};

const NOW: u64 = 1_700_000_000_000;
const DEV_A: Uuid = Uuid::from_u128(0xA);
const DEV_B: Uuid = Uuid::from_u128(0xB);
const DAY: Duration = Duration::from_secs(24 * 60 * 60);

fn pw() -> SecretString {
    SecretString::new("correct horse battery staple".to_owned())
}

fn setup() -> (TempDir, PathBuf, SyncedVault, Uuid) {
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
    v.set_backups_dir(Some(dir.path().join("local")));
    let item = v
        .edit(|vault| vault.insert(Item::new("mail", Uuid::nil(), NOW), NOW))
        .unwrap();
    v.save().unwrap();
    (dir, path, v, item)
}

/// The absorbed conflict packages in the package's old `backups/` (where absorption still
/// moves them; not listed as backups since 2026-12-01).
fn absorbed_conflicts(package: &Path) -> Vec<PathBuf> {
    fs::read_dir(package.join("backups"))
        .map(|entries| {
            entries
                .map(|e| e.unwrap().path())
                .filter(|p| {
                    p.file_name()
                        .unwrap()
                        .to_string_lossy()
                        .starts_with("conflict-")
                })
                .collect()
        })
        .unwrap_or_default()
}

fn data(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 31 % 251) as u8).collect()
}

fn three_chunks() -> Vec<u8> {
    data(2 * CHUNK_SIZE + 123)
}

fn add(v: &mut SyncedVault, item: Uuid, bytes: &[u8]) -> Uuid {
    v.add_attachment(item, "file.bin", bytes, bytes.len() as u64, NOW + 1)
        .unwrap()
}

fn read_all(v: &SyncedVault, item: Uuid, id: Uuid) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    v.open_attachment(item, id).unwrap().read_to_end(&mut out)?;
    Ok(out)
}

fn blob(v: &SyncedVault, id: Uuid) -> PathBuf {
    v.attachments_dir().join(blob_file_name(id))
}

fn names(dir: &Path) -> Vec<String> {
    let mut n: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    n.sort();
    n
}

fn tmp_leftovers(dir: &Path) -> Vec<String> {
    names(dir)
        .into_iter()
        .filter(|n| n.contains(".tmp-"))
        .collect()
}

fn mode(p: &Path) -> u32 {
    fs::metadata(p).unwrap().permissions().mode() & 0o777
}

fn age(p: &Path, by: Duration) {
    File::options()
        .write(true)
        .open(p)
        .unwrap()
        .set_modified(SystemTime::now() - by)
        .unwrap();
}

fn ref_ids(v: &SyncedVault, item: Uuid) -> Vec<Uuid> {
    v.vault()
        .unwrap()
        .get(item)
        .unwrap()
        .attachments
        .iter()
        .map(|a| a.id)
        .collect()
}

/// Make the vault dirty with an unrelated edit, so `save` writes.
fn touch(v: &mut SyncedVault, title: &str) {
    v.edit(|vault| vault.insert(Item::new(title, Uuid::nil(), NOW), NOW))
        .unwrap();
}

fn tampered_id(e: &io::Error) -> Option<Uuid> {
    match e.get_ref()?.downcast_ref::<SyncError>()? {
        SyncError::AttachmentTampered(id) => Some(*id),
        _ => None,
    }
}

/// Panics on any read: proves a refusal happened before touching the input.
struct PanicReader;
impl Read for PanicReader {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        panic!("input must not be read");
    }
}

/// The app opens on the main thread and decrypts on a background thread.
#[test]
fn reader_is_send_and_static() {
    fn assert_send_static<T: Read + Send + 'static>() {}
    assert_send_static::<vault_sync::AttachmentReader>();
}

#[test]
fn add_save_reopen_and_stream_identical_bytes() {
    let (dir, path, mut v, item) = setup();
    let empty = add(&mut v, item, &[]);
    let big = three_chunks();
    let three = add(&mut v, item, &big);

    assert!(v.is_dirty());
    // Both refs share `added_at`; core orders them by (added_at, id), so compare as sets.
    let mut both = vec![empty, three];
    both.sort();
    let sorted = |mut ids: Vec<Uuid>| {
        ids.sort();
        ids
    };
    assert_eq!(sorted(ref_ids(&v, item)), both);
    assert_eq!(mode(&v.attachments_dir()), 0o700);
    for id in [empty, three] {
        assert_eq!(mode(&blob(&v, id)), 0o600);
        assert_eq!(v.attachment_state(id), AttachmentState::Present);
    }
    // Blob = plaintext + one 16-byte tag per chunk.
    assert_eq!(fs::metadata(blob(&v, empty)).unwrap().len(), 16);
    assert_eq!(
        fs::metadata(blob(&v, three)).unwrap().len(),
        big.len() as u64 + 3 * 16
    );
    assert!(tmp_leftovers(&v.attachments_dir()).is_empty());

    v.save().unwrap();
    assert!(tmp_leftovers(dir.path()).is_empty());
    assert!(tmp_leftovers(&path).is_empty());

    let mut other = SyncedVault::open(&path, DEV_B, Arc::new(NoopHooks)).unwrap();
    other.unlock(&pw()).unwrap();
    assert_eq!(sorted(ref_ids(&other, item)), both);
    assert_eq!(read_all(&other, item, empty).unwrap(), Vec::<u8>::new());
    assert_eq!(read_all(&other, item, three).unwrap(), big);
    let reader = other.open_attachment(item, three).unwrap();
    assert_eq!((reader.id(), reader.size()), (three, big.len() as u64));

    // Small reads across chunk boundaries see the same bytes.
    let mut reader = other.open_attachment(item, three).unwrap();
    let mut out = Vec::new();
    let mut buf = [0u8; 7_777];
    loop {
        let n = reader.read(&mut buf).unwrap();
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    assert_eq!(out, big);
}

#[test]
fn size_cap_is_refused_before_reading() {
    let (_dir, _path, mut v, item) = setup();
    let err = v
        .add_attachment(item, "huge", PanicReader, MAX_ATTACHMENT_SIZE + 1, NOW)
        .unwrap_err();
    assert!(
        matches!(err, SyncError::Attachment(AttachmentError::TooLarge { .. })),
        "{err:?}"
    );
    assert!(!v.attachments_dir().exists());
    assert!(!v.is_dirty());
}

#[test]
fn unknown_item_is_refused_before_reading() {
    let (_dir, _path, mut v, _item) = setup();
    let err = v
        .add_attachment(Uuid::from_u128(99), "x", PanicReader, 3, NOW)
        .unwrap_err();
    assert!(matches!(err, SyncError::Vault(_)), "{err:?}");
    assert!(!v.attachments_dir().exists());
    assert!(!v.is_dirty());
}

#[test]
fn failed_seal_leaves_no_tmp_blob_or_ref() {
    let (_dir, _path, mut v, item) = setup();
    // Short input: 5 bytes where 10 were promised.
    let err = v
        .add_attachment(item, "short", &b"12345"[..], 10, NOW)
        .unwrap_err();
    assert!(
        matches!(
            err,
            SyncError::Attachment(AttachmentError::SizeMismatch { .. })
        ),
        "{err:?}"
    );
    // Long input fails after a full chunk was written.
    let long = data(CHUNK_SIZE + 1);
    let err = v
        .add_attachment(item, "long", &long[..], CHUNK_SIZE as u64, NOW)
        .unwrap_err();
    assert!(
        matches!(
            err,
            SyncError::Attachment(AttachmentError::SizeMismatch { .. })
        ),
        "{err:?}"
    );
    assert!(names(&v.attachments_dir()).is_empty());
    assert!(ref_ids(&v, item).is_empty());
    assert!(!v.is_dirty());
}

#[test]
fn tampered_blob_is_reported_by_the_reader() {
    let (_dir, _path, mut v, item) = setup();
    let big = three_chunks();
    let id = add(&mut v, item, &big);
    let path = blob(&v, id);
    let original = fs::read(&path).unwrap();

    // A flipped byte in the last chunk: the first two chunks stream, then the error.
    let mut bytes = original.clone();
    let last = bytes.len() - 20;
    bytes[last] ^= 1;
    fs::write(&path, &bytes).unwrap();
    let mut reader = v.open_attachment(item, id).unwrap();
    let mut out = Vec::new();
    let err = reader.read_to_end(&mut out).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    assert_eq!(tampered_id(&err), Some(id));
    assert_eq!(out.len(), 2 * CHUNK_SIZE, "verified prefix only");
    // The error sticks.
    let again = reader.read(&mut [0u8; 16]).unwrap_err();
    assert_eq!(tampered_id(&again), Some(id));

    // First chunk flipped: nothing is handed out.
    let mut bytes = original.clone();
    bytes[0] ^= 1;
    fs::write(&path, &bytes).unwrap();
    let mut out = Vec::new();
    let err = v
        .open_attachment(item, id)
        .unwrap()
        .read_to_end(&mut out)
        .unwrap_err();
    assert_eq!(tampered_id(&err), Some(id));
    assert!(out.is_empty());

    // Truncated by one whole chunk.
    fs::write(&path, &original[..CHUNK_SIZE + 16]).unwrap();
    assert_eq!(tampered_id(&read_all(&v, item, id).unwrap_err()), Some(id));

    // Restored: reads again.
    fs::write(&path, &original).unwrap();
    assert_eq!(read_all(&v, item, id).unwrap(), big);
}

#[test]
fn missing_blob() {
    let (_dir, _path, mut v, item) = setup();
    let id = add(&mut v, item, b"hello");
    fs::remove_file(blob(&v, id)).unwrap();
    assert_eq!(v.attachment_state(id), AttachmentState::Missing);
    let err = v.open_attachment(item, id).unwrap_err();
    assert!(
        matches!(err, SyncError::AttachmentMissing(x) if x == id),
        "{err:?}"
    );
    // The item itself is unaffected.
    assert_eq!(ref_ids(&v, item), vec![id]);
}

#[test]
fn removed_attachment_is_not_found_not_malformed() {
    let (_dir, _path, mut v, item) = setup();
    let id = add(&mut v, item, b"hello");
    v.remove_attachment(item, id, NOW + 1).unwrap();
    let err = v.open_attachment(item, id).unwrap_err();
    assert!(
        matches!(err, SyncError::AttachmentNotFound { item: i, id: x } if i == item && x == id),
        "{err:?}"
    );
    assert_eq!(
        err.to_string(),
        format!("attachment {id} not found on this item")
    );
    // Unknown item: same error.
    let err = v.open_attachment(Uuid::from_u128(9), id).unwrap_err();
    assert!(
        matches!(err, SyncError::AttachmentNotFound { .. }),
        "{err:?}"
    );
}

#[test]
fn unknown_attachment_and_locked_are_errors() {
    let (_dir, _path, mut v, item) = setup();
    let id = add(&mut v, item, b"hello");
    let err = v.open_attachment(item, Uuid::from_u128(5)).unwrap_err();
    assert!(
        matches!(err, SyncError::AttachmentNotFound { item: i, id: x } if i == item && x == Uuid::from_u128(5)),
        "{err:?}"
    );
    v.save().unwrap();
    let _ = v.lock();
    assert!(matches!(
        v.open_attachment(item, id),
        Err(SyncError::Locked)
    ));
    assert!(matches!(
        v.add_attachment(item, "x", PanicReader, 1, NOW),
        Err(SyncError::Locked)
    ));
    assert!(matches!(
        v.remove_attachment(item, id, NOW),
        Err(SyncError::Locked)
    ));
    // State needs no key.
    assert_eq!(v.attachment_state(id), AttachmentState::Present);
}

/// Every blob is evicted and never downloads; the vault file itself is fine.
struct EvictedBlobs;
impl CloudHooks for EvictedBlobs {
    fn is_evicted(&self, path: &Path) -> bool {
        path.parent()
            .and_then(|p| p.file_name())
            .is_some_and(|n| n == "attachments")
    }
    fn ensure_downloaded(&self, path: &Path, _timeout: Duration) -> Result<(), CloudError> {
        if self.is_evicted(path) {
            Err(CloudError::Timeout)
        } else {
            Ok(())
        }
    }
    fn pin(&self, _path: &Path) {}
}

#[test]
fn evicted_blob_is_not_downloaded() {
    let (_dir, path, mut v, item) = setup();
    let id = add(&mut v, item, b"hello");
    v.save().unwrap();
    let mut other = SyncedVault::open(&path, DEV_B, Arc::new(EvictedBlobs)).unwrap();
    other.unlock(&pw()).unwrap();
    assert_eq!(other.attachment_state(id), AttachmentState::NotDownloaded);
    let err = other.open_attachment(item, id).unwrap_err();
    assert!(
        matches!(err, SyncError::AttachmentNotDownloaded(x) if x == id),
        "{err:?}"
    );
}

fn pruned_counts(events: &crossbeam_channel::Receiver<SyncEvent>) -> Vec<usize> {
    events
        .try_iter()
        .filter_map(|e| match e {
            SyncEvent::AttachmentsPruned(n) => Some(n),
            _ => None,
        })
        .collect()
}

/// Where orphan cleanup puts blob `id` (M-02): `attachments/orphaned/<id>.bin`.
fn quarantined(v: &SyncedVault, id: Uuid) -> PathBuf {
    v.attachments_dir()
        .join(QUARANTINE_DIR_NAME)
        .join(blob_file_name(id))
}

/// Ages are simulated with the prune clock offset: they count from max(mtime, ctime), and
/// ctime cannot be set back. Backdated mtimes alone must not make anything old.
#[test]
fn orphan_cleanup_after_save() {
    let (_dir, _path, mut v, item) = setup();
    let events = v.subscribe();
    let kept_ref = add(&mut v, item, b"referenced");
    v.save().unwrap();
    let dir = v.attachments_dir();

    let orphan = dir.join(blob_file_name(Uuid::from_u128(1)));
    let tmp = dir.join(format!(
        ".{}.tmp-0000abcd",
        blob_file_name(Uuid::from_u128(3))
    ));
    let junk = dir.join("notes.txt");
    let upper = dir.join(blob_file_name(Uuid::from_u128(5)).to_uppercase());
    for p in [&orphan, &tmp, &junk, &upper] {
        fs::write(p, b"x").unwrap();
        age(p, 3 * DAY);
    }
    age(&blob(&v, kept_ref), 3 * DAY);

    // Now: everything is fresh by ctime, whatever the mtime says.
    touch(&mut v, "n0");
    v.save().unwrap();
    for p in [&orphan, &tmp] {
        assert!(p.exists(), "{} is fresh by ctime", p.display());
    }

    // Two hours on: the tmp is stale, the orphan still within its grace period.
    v.set_prune_clock_offset_for_tests(Duration::from_secs(2 * 60 * 60));
    touch(&mut v, "n1");
    v.save().unwrap();
    assert!(!tmp.exists());
    assert!(orphan.exists());
    assert!(
        pruned_counts(&events).is_empty(),
        "tmp files are not counted"
    );

    // A day on: the orphan moves into quarantine (M-02); referenced blobs and foreign names
    // stay.
    v.set_prune_clock_offset_for_tests(DAY + Duration::from_secs(60));
    touch(&mut v, "n2");
    v.save().unwrap();
    assert!(!orphan.exists());
    assert!(quarantined(&v, Uuid::from_u128(1)).exists());
    for p in [&junk, &upper, &blob(&v, kept_ref)] {
        assert!(p.exists(), "{} must be kept", p.display());
    }
    assert_eq!(pruned_counts(&events), vec![1]);
}

#[test]
fn prune_skips_clean_saves_and_locked_vaults() {
    let (_dir, _path, mut v, item) = setup();
    add(&mut v, item, b"x");
    v.save().unwrap();
    let orphan = v.attachments_dir().join(blob_file_name(Uuid::from_u128(1)));
    fs::write(&orphan, b"x").unwrap();
    v.set_prune_clock_offset_for_tests(2 * DAY);

    // Clean: nothing written, nothing pruned.
    assert!(!v.is_dirty());
    v.save().unwrap();
    assert!(orphan.exists());

    // Locked: save refuses and the directory is not touched.
    let _ = v.lock();
    assert!(matches!(v.save(), Err(SyncError::Locked)));
    assert!(orphan.exists());

    // Unlocking runs cleanup once (memory and disk agree).
    v.unlock(&pw()).unwrap();
    assert!(!orphan.exists());
    assert!(quarantined(&v, Uuid::from_u128(1)).exists());
}

#[test]
fn orphan_cleanup_runs_once_at_unlock() {
    let (_dir, path, mut v, item) = setup();
    let kept = add(&mut v, item, b"kept");
    v.save().unwrap();
    let orphan = v.attachments_dir().join(blob_file_name(Uuid::from_u128(1)));
    fs::write(&orphan, b"x").unwrap();
    v.set_prune_clock_offset_for_tests(2 * DAY);
    let _ = v.lock();
    assert!(orphan.exists(), "never while locked");

    let events = v.subscribe();
    v.unlock(&pw()).unwrap();
    assert!(!orphan.exists());
    assert!(quarantined(&v, Uuid::from_u128(1)).exists());
    assert!(blob(&v, kept).exists());
    assert_eq!(pruned_counts(&events), vec![1]);

    // Not when the unlocked state may not match disk: here the primary is now a newer format
    // (saving is blocked, its references are unknown).
    fs::write(&orphan, b"x").unwrap();
    let _ = v.lock();
    let file = path.join(vault_sync::VAULT_FILE_NAME);
    let mut newer = fs::read(&file).unwrap();
    newer[4..6].copy_from_slice(&0xFFFFu16.to_be_bytes());
    fs::write(&file, &newer).unwrap();
    v.unlock(&pw()).unwrap();
    assert!(orphan.exists());

    // Nor when the primary is missing: the unlock opens the copy held in memory, but what is
    // on disk (a peer's references) is unknown.
    let _ = v.lock();
    fs::remove_file(&file).unwrap();
    v.unlock(&pw()).unwrap();
    assert!(orphan.exists());
}

/// A peer's blob that lands before the vault file referencing it carries the peer's (old)
/// mtime but a fresh local ctime: it must survive saves until the grace period has run from
/// its arrival.
#[test]
fn freshly_arrived_peer_blob_with_old_mtime_is_kept() {
    let (_dir, _path, mut v, item) = setup();
    add(&mut v, item, b"ours");
    v.save().unwrap();
    let theirs = v
        .attachments_dir()
        .join(blob_file_name(Uuid::from_u128(0xFEED)));
    fs::write(&theirs, b"peer blob").unwrap();
    age(&theirs, 2 * DAY);

    touch(&mut v, "a");
    v.save().unwrap();
    assert!(theirs.exists());
    v.set_prune_clock_offset_for_tests(Duration::from_secs(23 * 60 * 60));
    touch(&mut v, "b");
    v.save().unwrap();
    assert!(theirs.exists(), "still within 24 h of arrival");
}

#[test]
fn dropping_reader_mid_stream_does_not_wedge_later_reads() {
    let (_dir, _path, mut v, item) = setup();
    let big = three_chunks();
    let first = add(&mut v, item, &big);
    let mut reader = v.open_attachment(item, first).unwrap();
    let mut buf = vec![0u8; CHUNK_SIZE];
    reader.read_exact(&mut buf).unwrap();
    assert_eq!(buf, big[..CHUNK_SIZE]);
    drop(reader);

    let second = add(&mut v, item, b"after the drop");
    assert_eq!(read_all(&v, item, second).unwrap(), b"after the drop");
    assert_eq!(read_all(&v, item, first).unwrap(), big);
}

/// Each device adds its own attachment and they save in turn: both references and both blobs
/// survive. A's first save runs while B's blob is still unreferenced on disk (B has not saved
/// yet), which the grace period covers; once both are saved, cleanup far past the grace period
/// keeps them because they are referenced.
#[test]
fn concurrent_adds_on_two_devices_both_survive() {
    let (_dir, path, mut a, item) = setup();
    let mut b = device_b(&path);

    let x = add(&mut a, item, b"from A");
    let y = add(&mut b, item, b"from B");
    a.save().unwrap();
    b.save().unwrap(); // reconciles A's file first
    touch(&mut a, "a");
    a.save().unwrap(); // reconciles B's file first

    a.set_prune_clock_offset_for_tests(2 * DAY);
    b.set_prune_clock_offset_for_tests(2 * DAY);
    touch(&mut b, "b");
    b.save().unwrap();
    touch(&mut a, "a2");
    a.save().unwrap();

    for v in [&a, &b] {
        assert!(has_ref(v, item, x) && has_ref(v, item, y));
        assert_eq!(v.attachment_state(x), AttachmentState::Present);
        assert_eq!(v.attachment_state(y), AttachmentState::Present);
    }
    assert_eq!(read_all(&a, item, y).unwrap(), b"from B");
    assert_eq!(read_all(&b, item, x).unwrap(), b"from A");
}

#[test]
fn removed_attachment_blob_goes_after_the_grace_period() {
    let (_dir, _path, mut v, item) = setup();
    let id = add(&mut v, item, b"bye");
    v.save().unwrap();
    v.remove_attachment(item, id, NOW + 2).unwrap();
    assert!(v.is_dirty());
    assert!(ref_ids(&v, item).is_empty());
    v.save().unwrap();
    assert!(blob(&v, id).exists(), "fresh blob survives the save");
    assert_eq!(v.attachment_state(id), AttachmentState::Present);

    v.set_prune_clock_offset_for_tests(DAY + Duration::from_secs(60));
    touch(&mut v, "later");
    v.save().unwrap();
    assert_eq!(v.attachment_state(id), AttachmentState::Missing);
    assert!(quarantined(&v, id).exists(), "quarantined, not deleted");
}

#[test]
fn deleted_item_keeps_its_blob_while_tombstoned() {
    let (_dir, _path, mut v, item) = setup();
    let id = add(&mut v, item, b"keep");
    v.edit(|vault| vault.delete(item, NOW + 5))
        .unwrap()
        .unwrap();
    v.save().unwrap();
    v.set_prune_clock_offset_for_tests(2 * DAY);
    touch(&mut v, "later");
    v.save().unwrap();
    assert_eq!(v.attachment_state(id), AttachmentState::Present);
}

// --- two devices on one directory, B reacting to watcher events ---

const DEADLINE: Duration = Duration::from_secs(10);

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

fn device_b(path: &Path) -> SyncedVault {
    let mut b = SyncedVault::open(path, DEV_B, Arc::new(NoopHooks)).unwrap();
    b.unlock(&pw()).unwrap();
    b
}

fn modified_at(v: &SyncedVault, item: Uuid) -> u64 {
    v.vault().unwrap().get(item).unwrap().modified_at
}

fn has_ref(v: &SyncedVault, item: Uuid, id: Uuid) -> bool {
    v.vault()
        .and_then(|vault| vault.get(item))
        .is_some_and(|i| i.attachment(id).is_some())
}

#[test]
fn peer_merges_new_attachment_and_opens_it() {
    let (_dir, path, mut a, item) = setup();
    let mut b = device_b(&path);
    b.start_watching().unwrap();

    let big = three_chunks();
    let id = add(&mut a, item, &big);
    a.save().unwrap();
    assert!(wait_until(|| {
        b.poll();
        has_ref(&b, item, id)
    }));
    assert_eq!(read_all(&b, item, id).unwrap(), big);
}

/// A removes a reference before B ever saw it: B merges the removal, and the unreferenced blob
/// is pruned on B's save only once it is older than 24 h.
#[test]
fn peer_prunes_unreferenced_blob_only_after_grace() {
    let (_dir, path, mut a, item) = setup();
    let mut b = device_b(&path);

    let id = add(&mut a, item, b"short-lived");
    a.save().unwrap();
    a.remove_attachment(item, id, NOW + 2).unwrap();
    a.save().unwrap();

    // B merges A's state through its save (dirty, so it reconciles the primary first).
    touch(&mut b, "b1");
    b.save().unwrap();
    assert!(!has_ref(&b, item, id));
    assert_eq!(b.attachment_state(id), AttachmentState::Present);

    b.set_prune_clock_offset_for_tests(DAY + Duration::from_secs(60));
    touch(&mut b, "b2");
    b.save().unwrap();
    assert_eq!(b.attachment_state(id), AttachmentState::Missing);
    assert!(quarantined(&b, id).exists());
}

/// Once B holds a reference, A's removal still wins: core keeps an attachment tombstone, so
/// the merge drops the ref on B and nothing writes it back. The blob is kept while fresh and
/// pruned once older than 24 h, whichever device saves.
#[test]
fn removal_survives_merge_on_both_devices_and_blob_is_pruned() {
    let (_dir, path, mut a, item) = setup();
    let mut b = device_b(&path);
    b.start_watching().unwrap();
    a.start_watching().unwrap();

    let id = add(&mut a, item, b"short-lived");
    a.save().unwrap();
    assert!(wait_until(|| {
        b.poll();
        has_ref(&b, item, id)
    }));

    a.remove_attachment(item, id, NOW + 2).unwrap();
    a.save().unwrap();
    let removed_at = modified_at(&a, item);
    assert!(wait_until(|| {
        b.poll();
        modified_at(&b, item) >= removed_at && !b.is_dirty()
    }));
    assert!(!has_ref(&b, item, id), "removal survives the merge on B");
    // Anything B wrote meanwhile reaches A; A must not see the ref again either.
    for _ in 0..10 {
        a.poll();
        thread::sleep(Duration::from_millis(50));
    }
    assert!(!has_ref(&a, item, id), "removal stays on A");
    let mut c = SyncedVault::open(&path, Uuid::from_u128(0xC), Arc::new(NoopHooks)).unwrap();
    c.unlock(&pw()).unwrap();
    assert!(!has_ref(&c, item, id), "no reference on disk");

    // Fresh: both devices' saves keep the blob.
    touch(&mut b, "b1");
    b.save().unwrap();
    touch(&mut a, "a1");
    a.save().unwrap();
    assert_eq!(a.attachment_state(id), AttachmentState::Present);
    assert_eq!(b.attachment_state(id), AttachmentState::Present);

    // Past the grace period: pruned, seen as Missing by both.
    b.set_prune_clock_offset_for_tests(2 * DAY);
    let events = b.subscribe();
    touch(&mut b, "b2");
    b.save().unwrap();
    assert!(
        events
            .try_iter()
            .any(|e| e == SyncEvent::AttachmentsPruned(1))
    );
    assert_eq!(a.attachment_state(id), AttachmentState::Missing);
    assert_eq!(b.attachment_state(id), AttachmentState::Missing);
    assert!(quarantined(&b, id).exists(), "quarantined, not deleted");
}

/// A conflicted package (03 §6) holding a blob we lack: the merge brings its reference, the
/// blob is copied into our `attachments/`, and then the whole package is deleted (owner
/// decision 2026-12-01): its vault file, its blobs, its `.lock`; nothing goes to `backups/`.
#[test]
fn conflict_package_with_extra_blob_is_merged_and_deleted() {
    let (dir, path, mut a, item) = setup();
    a.start_watching().unwrap();
    let events = a.subscribe();

    // B works on a copy of the package under a name that is not a candidate yet.
    let staging = dir.path().join("staging");
    fs::create_dir(&staging).unwrap();
    let file = vault_sync::VAULT_FILE_NAME;
    fs::copy(path.join(file), staging.join(file)).unwrap();
    let mut b = SyncedVault::open(&staging, DEV_B, Arc::new(NoopHooks)).unwrap();
    b.unlock(&pw()).unwrap();
    let big = three_chunks();
    let id = add(&mut b, item, &big);
    b.save().unwrap();
    drop(b);
    assert_eq!(a.attachment_state(id), AttachmentState::Missing);

    // The provider renames it into place as the loser of a conflict.
    let conflict = dir.path().join("test 2.vault");
    fs::rename(&staging, &conflict).unwrap();
    assert!(wait_until(|| {
        a.poll();
        !conflict.exists()
    }));

    assert!(has_ref(&a, item, id));
    assert_eq!(a.attachment_state(id), AttachmentState::Present);
    assert_eq!(mode(&blob(&a, id)), 0o600);
    assert_eq!(read_all(&a, item, id).unwrap(), big);
    assert!(tmp_leftovers(&a.attachments_dir()).is_empty());
    assert!(fs::symlink_metadata(&conflict).is_err(), "deleted whole");
    assert!(absorbed_conflicts(&path).is_empty());
    assert!(!path.join("backups").exists());
    let seen: Vec<SyncEvent> = events.try_iter().collect();
    assert!(
        seen.iter()
            .any(|e| matches!(e, SyncEvent::ConflictAbsorbed { path, .. } if *path == conflict))
    );
    // Its blob was there all along: nothing to wait for.
    assert!(
        !seen
            .iter()
            .any(|e| matches!(e, SyncEvent::WaitingForBlobs { .. })),
        "{seen:?}"
    );
    // On disk too: a fresh open sees the reference.
    let mut c = SyncedVault::open(&path, Uuid::from_u128(0xC), Arc::new(NoopHooks)).unwrap();
    c.unlock(&pw()).unwrap();
    assert!(has_ref(&c, item, id));
}

/// A sibling package with our vault id that is not a provider's conflict pattern (a copy the
/// user made, "Generic"): its blob is copied into ours and its items merged, but nothing in it
/// is deleted (code review 2026-12-01).
#[test]
fn generic_package_contributes_its_blob_and_is_kept_whole() {
    let (dir, path, mut a, item) = setup();
    a.start_watching().unwrap();
    let events = a.subscribe();
    let staging = dir.path().join("staging");
    fs::create_dir(&staging).unwrap();
    let file = vault_sync::VAULT_FILE_NAME;
    fs::copy(path.join(file), staging.join(file)).unwrap();
    let mut b = SyncedVault::open(&staging, DEV_B, Arc::new(NoopHooks)).unwrap();
    b.unlock(&pw()).unwrap();
    let id = add(&mut b, item, b"user copy blob");
    b.save().unwrap();
    drop(b);
    let copy = dir.path().join("Test copy.vault");
    fs::rename(&staging, &copy).unwrap();
    let before: Vec<(PathBuf, Vec<u8>)> = files_under(&copy)
        .into_iter()
        .map(|p| {
            let b = fs::read(&p).unwrap();
            (p, b)
        })
        .collect();
    assert!(wait_until(|| {
        a.poll();
        events
            .try_iter()
            .any(|e| matches!(e, SyncEvent::ConflictAbsorbed { path, .. } if path == copy))
    }));
    assert!(has_ref(&a, item, id));
    assert_eq!(read_all(&a, item, id).unwrap(), b"user copy blob");
    for (p, bytes) in &before {
        assert_eq!(&fs::read(p).unwrap(), bytes, "{} changed", p.display());
    }
    assert_eq!(files_under(&copy).len(), before.len());
}

/// I-18: a conflicted package whose `attachments/` holds more than 10,000 planted names is
/// absorbed in bounded time (its referenced blob is looked up by name, the folder is not
/// listed) and loses nothing: the blob is copied. Deleting it reads at most 10,000 entries
/// per folder, so past the cap the remnant (without `vault.bin`, no longer a candidate) stays.
#[test]
fn conflict_package_with_many_planted_names_is_absorbed_and_loses_nothing() {
    let (dir, path, mut a, item) = setup();
    a.start_watching().unwrap();
    let staging = dir.path().join("staging");
    fs::create_dir(&staging).unwrap();
    let file = vault_sync::VAULT_FILE_NAME;
    fs::copy(path.join(file), staging.join(file)).unwrap();
    let mut b = SyncedVault::open(&staging, DEV_B, Arc::new(NoopHooks)).unwrap();
    b.unlock(&pw()).unwrap();
    let id = add(&mut b, item, b"peer blob");
    b.save().unwrap();
    drop(b);
    let planted = 10_500;
    for n in 0..planted {
        fs::write(
            staging
                .join("attachments")
                .join(format!("{:032x}.bin", n + 1)),
            b"",
        )
        .unwrap();
    }
    let conflict = dir.path().join("test 2.vault");
    fs::rename(&staging, &conflict).unwrap();
    let probes = vault_sync::conflict_blob_probes_for_tests();
    let mut polls = 0;
    assert!(wait_until(|| {
        polls += 1;
        a.poll();
        !conflict.join(file).exists()
    }));
    // The cost follows the referenced blobs (one here, per pass that examined the package),
    // never the planted names: a listing walk would examine all 10,501 entries.
    let examined = vault_sync::conflict_blob_probes_for_tests() - probes;
    assert!(
        examined >= 1 && examined <= polls,
        "{examined} blobs examined in {polls} polls"
    );
    assert!(has_ref(&a, item, id));
    assert_eq!(read_all(&a, item, id).unwrap(), b"peer blob");
    // Planted names past the listing cap remain; nothing was moved into `backups/`.
    let left = fs::read_dir(conflict.join("attachments")).unwrap().count();
    assert!(left > 0 && left <= planted + 1 - 10_000 + 1, "{left} left");
    assert!(absorbed_conflicts(&path).is_empty());
}

/// Reports one path as evicted and claims every download succeeded.
struct LyingEviction(PathBuf);

impl CloudHooks for LyingEviction {
    fn is_evicted(&self, path: &Path) -> bool {
        path == self.0
    }
    fn ensure_downloaded(&self, _path: &Path, _timeout: Duration) -> Result<(), CloudError> {
        Ok(())
    }
    fn pin(&self, _path: &Path) {}
}

/// A conflicted package references a blob it lacks, and the provider reports that absent
/// path as evicted (then claims it downloaded): the copy fails, the package stays in place
/// with everything in it, and nothing of ours is lost.
#[test]
fn conflict_package_with_a_phantom_evicted_blob_stays_in_place() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("test.vault");
    let staging = dir.path().join("staging");
    let conflict = dir.path().join("test 2.vault");
    let mut a = SyncedVault::create(
        &path,
        &pw(),
        KdfParams::for_tests(),
        DEV_A,
        Arc::new(NoopHooks),
    )
    .unwrap();
    let item = a
        .edit(|vault| vault.insert(Item::new("mail", Uuid::nil(), NOW), NOW))
        .unwrap();
    a.save().unwrap();
    drop(a);
    fs::create_dir(&staging).unwrap();
    let file = vault_sync::VAULT_FILE_NAME;
    fs::copy(path.join(file), staging.join(file)).unwrap();
    let mut b = SyncedVault::open(&staging, DEV_B, Arc::new(NoopHooks)).unwrap();
    b.unlock(&pw()).unwrap();
    let id = add(&mut b, item, b"never arrives");
    b.save().unwrap();
    drop(b);
    fs::remove_file(staging.join("attachments").join(blob_file_name(id))).unwrap();
    let phantom = conflict.join("attachments").join(blob_file_name(id));
    let hooks = Arc::new(LyingEviction(phantom));
    let mut a = SyncedVault::open(&path, DEV_A, hooks).unwrap();
    a.unlock(&pw()).unwrap();
    let ours = fs::read(path.join(file)).unwrap();
    a.start_watching().unwrap();
    let probes = vault_sync::conflict_blob_probes_for_tests();
    fs::rename(&staging, &conflict).unwrap();
    for _ in 0..20 {
        a.poll();
        thread::sleep(Duration::from_millis(50));
    }
    assert!(
        vault_sync::conflict_blob_probes_for_tests() > probes,
        "the phantom blob was examined"
    );
    assert!(conflict.join(file).is_file(), "the package stays in place");
    assert!(conflict.join("attachments").is_dir());
    assert!(absorbed_conflicts(&path).is_empty(), "nothing moved");
    assert_eq!(a.attachment_state(id), AttachmentState::Missing);
    assert_eq!(
        fs::read(path.join(file)).unwrap(),
        ours,
        "our file untouched"
    );
}

/// A blob we already have is not replaced by the conflicted package's copy.
#[test]
fn conflict_package_does_not_replace_existing_blobs() {
    let (dir, path, mut a, item) = setup();
    let id = add(&mut a, item, b"ours");
    a.save().unwrap();
    let ours = fs::read(blob(&a, id)).unwrap();
    let _ = a.lock();

    let conflict = dir
        .path()
        .join("test (Mac's conflicted copy 2026-10-30).vault");
    fs::create_dir_all(conflict.join("attachments")).unwrap();
    let file = vault_sync::VAULT_FILE_NAME;
    fs::copy(path.join(file), conflict.join(file)).unwrap();
    fs::write(
        conflict.join("attachments").join(blob_file_name(id)),
        b"junk",
    )
    .unwrap();

    a.start_watching().unwrap();
    // Seen while locked: deferred, absorbed at unlock.
    assert!(wait_until(|| {
        a.poll();
        a.unlock(&pw()).unwrap();
        !conflict.exists()
    }));
    assert_eq!(fs::read(blob(&a, id)).unwrap(), ours);
}

/// A conflicted package whose items reference a blob that has not arrived inside it yet: it
/// is merged, but only moved once the blob arrives (and is copied). `WaitingForBlobs` is
/// reported once for the deferral, not again on later re-checks, and `ConflictAbsorbed`
/// follows the blob's arrival.
#[test]
fn conflict_package_waits_for_a_late_blob() {
    let (dir, path, mut a, item) = setup();
    a.start_watching().unwrap();
    let events = a.subscribe();
    let mut seen: Vec<SyncEvent> = Vec::new();
    let waiting = |seen: &[SyncEvent]| {
        seen.iter()
            .filter(|e| matches!(e, SyncEvent::WaitingForBlobs { .. }))
            .count()
    };
    let staging = dir.path().join("staging");
    fs::create_dir(&staging).unwrap();
    let file = vault_sync::VAULT_FILE_NAME;
    fs::copy(path.join(file), staging.join(file)).unwrap();
    let mut b = SyncedVault::open(&staging, DEV_B, Arc::new(NoopHooks)).unwrap();
    b.unlock(&pw()).unwrap();
    let id = add(&mut b, item, b"late");
    b.save().unwrap();
    drop(b);
    // The blob is still in transit.
    let in_transit = dir.path().join("in-transit.bin");
    fs::rename(
        staging.join("attachments").join(blob_file_name(id)),
        &in_transit,
    )
    .unwrap();

    let conflict = dir.path().join("test 2.vault");
    fs::rename(&staging, &conflict).unwrap();
    assert!(wait_until(|| {
        a.poll();
        has_ref(&a, item, id)
    }));
    for _ in 0..20 {
        a.poll();
        thread::sleep(Duration::from_millis(50));
    }
    assert!(conflict.exists(), "moved before its blob arrived");
    assert_eq!(a.attachment_state(id), AttachmentState::Missing);
    seen.extend(events.try_iter());
    assert_eq!(
        seen.iter()
            .filter(|e| matches!(e, SyncEvent::WaitingForBlobs { path, .. } if *path == conflict))
            .count(),
        1,
        "{seen:?}"
    );

    // Another file arrives in the package (not the blob): the package is re-checked, the
    // state is unchanged, and nothing is reported again.
    fs::write(conflict.join("attachments").join("unrelated.bin"), b"x").unwrap();
    let rechecked = wait_until(|| a.poll() > 0);
    assert!(rechecked, "no event for the package");
    for _ in 0..20 {
        a.poll();
        thread::sleep(Duration::from_millis(50));
    }
    assert!(conflict.exists());
    seen.extend(events.try_iter());
    assert_eq!(waiting(&seen), 1, "{seen:?}");
    assert!(
        !seen
            .iter()
            .any(|e| matches!(e, SyncEvent::ConflictAbsorbed { .. }))
    );

    fs::rename(
        &in_transit,
        conflict.join("attachments").join(blob_file_name(id)),
    )
    .unwrap();
    assert!(wait_until(|| {
        a.poll();
        !conflict.join(vault_sync::VAULT_FILE_NAME).exists()
    }));
    // Merged and deleted, except the file we do not recognise, which keeps its folders.
    assert_eq!(
        files_under(&conflict),
        [conflict.join("attachments").join("unrelated.bin")]
    );
    assert_eq!(read_all(&a, item, id).unwrap(), b"late");
    seen.extend(events.try_iter());
    let absorbed_at = seen
        .iter()
        .position(|e| matches!(e, SyncEvent::ConflictAbsorbed { .. }))
        .expect("ConflictAbsorbed after the blob arrived");
    let waited_at = seen
        .iter()
        .position(|e| matches!(e, SyncEvent::WaitingForBlobs { .. }))
        .unwrap();
    assert!(waited_at < absorbed_at);
    assert_eq!(waiting(&seen), 1, "{seen:?}");
}

/// A waiting package's merge reports carry what it changed (owner decision 2026-11-30): the
/// first `WaitingForBlobs` reports the new reference; a re-check that merges nothing new
/// stays silent; a replaced `vault.bin` with a new item is reported by a second
/// `WaitingForBlobs`; the final `ConflictAbsorbed` (nothing new left) is unchanged.
#[test]
fn waiting_package_reports_each_change_once() {
    let (dir, path, mut a, item) = setup();
    a.start_watching().unwrap();
    let events = a.subscribe();
    let mut seen: Vec<SyncEvent> = Vec::new();
    let staging = dir.path().join("staging");
    fs::create_dir(&staging).unwrap();
    let file = vault_sync::VAULT_FILE_NAME;
    fs::copy(path.join(file), staging.join(file)).unwrap();
    let mut b = SyncedVault::open(&staging, DEV_B, Arc::new(NoopHooks)).unwrap();
    b.unlock(&pw()).unwrap();
    let id = add(&mut b, item, b"late");
    b.save().unwrap();
    let in_transit = dir.path().join("in-transit.bin");
    fs::rename(
        staging.join("attachments").join(blob_file_name(id)),
        &in_transit,
    )
    .unwrap();
    let conflict = dir.path().join("test 2.vault");
    fs::rename(&staging, &conflict).unwrap();
    let waits = |seen: &[SyncEvent]| -> Vec<vault_core::MergeReport> {
        seen.iter()
            .filter_map(|e| match e {
                SyncEvent::WaitingForBlobs { report, .. } => Some(*report),
                _ => None,
            })
            .collect()
    };
    assert!(wait_until(|| {
        a.poll();
        seen.extend(events.try_iter());
        !waits(&seen).is_empty()
    }));
    let first = waits(&seen)[0];
    assert!(first.changed(), "{first:?}");
    assert_eq!(first.updated, 1, "{first:?}");

    // A re-check with nothing new: silent.
    fs::write(conflict.join("attachments").join("unrelated.bin"), b"x").unwrap();
    assert!(wait_until(|| a.poll() > 0));
    for _ in 0..10 {
        a.poll();
        thread::sleep(Duration::from_millis(50));
    }
    seen.extend(events.try_iter());
    assert_eq!(waits(&seen).len(), 1, "{seen:?}");

    // The provider delivers a newer `vault.bin` for the package, with one more item.
    b.edit(|v| v.insert(Item::new("later on b", Uuid::nil(), NOW + 2), NOW + 2))
        .unwrap();
    let tmp = conflict.join(".vault.bin.tmp");
    fs::write(&tmp, b.vault().unwrap().serialize()).unwrap();
    fs::rename(&tmp, conflict.join(file)).unwrap();
    assert!(
        wait_until(|| {
            a.poll();
            seen.extend(events.try_iter());
            waits(&seen).len() == 2
        }),
        "{seen:?}"
    );
    let second = waits(&seen)[1];
    assert!(second.changed(), "{second:?}");
    assert_eq!(second.added, 1, "{second:?}");
    assert!(conflict.exists());

    fs::rename(
        &in_transit,
        conflict.join("attachments").join(blob_file_name(id)),
    )
    .unwrap();
    assert!(wait_until(|| {
        a.poll();
        !conflict.join(vault_sync::VAULT_FILE_NAME).exists()
    }));
    // Merged and deleted, except the file we do not recognise, which keeps its folders.
    assert_eq!(
        files_under(&conflict),
        [conflict.join("attachments").join("unrelated.bin")]
    );
    seen.extend(events.try_iter());
    let last = seen
        .iter()
        .find_map(|e| match e {
            SyncEvent::ConflictAbsorbed { report, .. } => Some(*report),
            _ => None,
        })
        .expect("absorbed");
    assert!(!last.changed(), "{last:?}");
    assert_eq!(waits(&seen).len(), 2, "{seen:?}");
}

/// A conflicted package without `vault.bin` that only holds blobs (they arrived after the
/// package was absorbed): blobs we lack are copied in; the remnant stays in place.
#[test]
fn blob_only_conflict_package_contributes_its_blobs() {
    let (dir, _path, mut a, item) = setup();
    let id = add(&mut a, item, b"precious");
    a.save().unwrap();
    let blob_bytes = fs::read(blob(&a, id)).unwrap();
    fs::remove_file(blob(&a, id)).unwrap();
    assert_eq!(a.attachment_state(id), AttachmentState::Missing);
    a.start_watching().unwrap();

    let remnant = dir.path().join("test 2.vault");
    let staging = dir.path().join(".staging");
    fs::create_dir_all(staging.join("attachments")).unwrap();
    fs::write(
        staging.join("attachments").join(blob_file_name(id)),
        &blob_bytes,
    )
    .unwrap();
    fs::rename(&staging, &remnant).unwrap();
    assert!(wait_until(|| {
        a.poll();
        a.attachment_state(id) == AttachmentState::Present
    }));
    assert_eq!(read_all(&a, item, id).unwrap(), b"precious");
    assert!(remnant.exists());
}

/// Plant a blob-only remnant `test 2.vault` holding `bytes` under attachment `id`, before
/// watching starts, so the start-up scan queues it and one `poll` processes it.
fn plant_blob_only_remnant(dir: &Path, id: Uuid, bytes: &[u8]) -> PathBuf {
    let remnant = dir.join("test 2.vault");
    let staging = dir.join(".staging-remnant");
    fs::create_dir_all(staging.join("attachments")).unwrap();
    fs::write(staging.join("attachments").join(blob_file_name(id)), bytes).unwrap();
    fs::rename(&staging, &remnant).unwrap();
    remnant
}

/// Our vault references `id` but its blob is gone locally; returns the valid sealed bytes.
fn referenced_but_missing(a: &mut SyncedVault, item: Uuid, plain: &[u8]) -> (Uuid, Vec<u8>) {
    let id = add(a, item, plain);
    a.save().unwrap();
    let valid = fs::read(blob(a, id)).unwrap();
    fs::remove_file(blob(a, id)).unwrap();
    assert_eq!(a.attachment_state(id), AttachmentState::Missing);
    (id, valid)
}

/// Review [6]: a blob-only remnant whose blob is shorter than the sealed size (truncated, or
/// empty) is never published, and a valid copy arriving later is still taken.
#[test]
fn forged_short_blob_is_rejected_and_a_later_valid_one_taken() {
    let (dir, _path, mut a, item) = setup();
    let (id, valid) = referenced_but_missing(&mut a, item, b"precious");
    for forged in [&valid[..valid.len() - 1], &[][..]] {
        let remnant = plant_blob_only_remnant(dir.path(), id, forged);
        a.start_watching().unwrap();
        a.poll();
        assert_eq!(a.attachment_state(id), AttachmentState::Missing);
        assert!(tmp_leftovers(&a.attachments_dir()).is_empty());
        a.stop_watching();
        fs::remove_dir_all(&remnant).unwrap();
    }

    // Exact length, wrong bytes: fails the AEAD check.
    let mut garbage = valid.clone();
    let last = garbage.len() - 1;
    garbage[last] ^= 1;
    let remnant = plant_blob_only_remnant(dir.path(), id, &garbage);
    a.start_watching().unwrap();
    a.poll();
    assert_eq!(a.attachment_state(id), AttachmentState::Missing);
    assert!(tmp_leftovers(&a.attachments_dir()).is_empty());

    // The valid blob arrives in the same remnant: verified and published.
    let src = remnant.join("attachments").join(blob_file_name(id));
    let arriving = dir.path().join(".arriving.bin");
    fs::write(&arriving, &valid).unwrap();
    fs::rename(&arriving, &src).unwrap();
    assert!(wait_until(|| {
        a.poll();
        a.attachment_state(id) == AttachmentState::Present
    }));
    assert_eq!(fs::read(blob(&a, id)).unwrap(), valid);
    assert_eq!(read_all(&a, item, id).unwrap(), b"precious");
    assert!(remnant.exists());
}

/// Review [6]: a blob of exactly the right length sealed under another key (same id and
/// size, as a peer forging it would) does not authenticate and is not published.
#[test]
fn wrong_key_blob_is_rejected() {
    let (dir, _path, mut a, item) = setup();
    let plain = data(CHUNK_SIZE + 5);
    let (id, valid) = referenced_but_missing(&mut a, item, &plain);
    let vault_id = a.vault().unwrap().vault_id();
    let mut forged_ref = vault_core::attachment::new_ref("x", plain.len() as u64, NOW).unwrap();
    forged_ref.id = id;
    let mut forged = Vec::new();
    vault_core::attachment::seal(vault_id, forged_ref, &plain[..], &mut forged).unwrap();
    assert_eq!(forged.len(), valid.len());
    assert_ne!(forged, valid);

    plant_blob_only_remnant(dir.path(), id, &forged);
    a.start_watching().unwrap();
    a.poll();
    assert_eq!(a.attachment_state(id), AttachmentState::Missing);
    assert!(tmp_leftovers(&a.attachments_dir()).is_empty());
}

/// Review [6]: the exact valid blob (several chunks) is verified and published byte for byte.
#[test]
fn exact_valid_blob_is_published() {
    let (dir, _path, mut a, item) = setup();
    let plain = three_chunks();
    let (id, valid) = referenced_but_missing(&mut a, item, &plain);
    plant_blob_only_remnant(dir.path(), id, &valid);
    a.start_watching().unwrap();
    a.poll();
    assert_eq!(a.attachment_state(id), AttachmentState::Present);
    assert_eq!(fs::read(blob(&a, id)).unwrap(), valid);
    assert_eq!(mode(&blob(&a, id)), 0o600);
    assert_eq!(read_all(&a, item, id).unwrap(), plain);
}

/// Plant a conflicted package `test 2.vault` whose item references a new attachment whose blob
/// is still in transit (held outside the package). Returns the package path, the blob's
/// in-transit path and the attachment id.
fn plant_waiting_conflict(
    dir: &Path,
    path: &Path,
    item: Uuid,
    tag: &str,
) -> (PathBuf, PathBuf, Uuid) {
    let staging = dir.join(format!("staging-{tag}"));
    fs::create_dir(&staging).unwrap();
    let file = vault_sync::VAULT_FILE_NAME;
    fs::copy(path.join(file), staging.join(file)).unwrap();
    let mut b = SyncedVault::open(&staging, DEV_B, Arc::new(NoopHooks)).unwrap();
    b.unlock(&pw()).unwrap();
    let id = add(&mut b, item, tag.as_bytes());
    b.save().unwrap();
    drop(b);
    let in_transit = dir.join(format!("in-transit-{tag}.bin"));
    fs::rename(
        staging.join("attachments").join(blob_file_name(id)),
        &in_transit,
    )
    .unwrap();
    let conflict = dir.join("test 2.vault");
    fs::rename(&staging, &conflict).unwrap();
    (conflict, in_transit, id)
}

fn waiting_events(
    events: &crossbeam_channel::Receiver<SyncEvent>,
    seen: &mut Vec<SyncEvent>,
    path: &Path,
) -> usize {
    seen.extend(events.try_iter());
    seen.iter()
        .filter(|e| matches!(e, SyncEvent::WaitingForBlobs { path: p, .. } if p == path))
        .count()
}

/// A waiting package disappears while nothing watches; a new copy with the same name (iCloud
/// reuses " 2") that also waits is reported again once watching restarts.
#[test]
fn same_named_copy_waits_again_after_disappearing_while_unwatched() {
    let (dir, path, mut a, item) = setup();
    a.start_watching().unwrap();
    let events = a.subscribe();
    let mut seen = Vec::new();
    let (conflict, _, first) = plant_waiting_conflict(dir.path(), &path, item, "one");
    assert!(wait_until(|| {
        a.poll();
        waiting_events(&events, &mut seen, &conflict) == 1
    }));
    assert!(has_ref(&a, item, first));

    a.stop_watching();
    fs::remove_dir_all(&conflict).unwrap();
    let (again, transit, second) = plant_waiting_conflict(dir.path(), &path, item, "two");
    assert_eq!(again, conflict);
    a.start_watching().unwrap();
    assert!(
        wait_until(|| {
            a.poll();
            waiting_events(&events, &mut seen, &conflict) == 2
        }),
        "{seen:?}"
    );
    assert!(has_ref(&a, item, second));
    assert!(conflict.exists());

    // The new copy was built from our merged vault, so it references both attachments; once
    // both blobs arrive it is absorbed.
    let blobs = conflict.join("attachments");
    fs::rename(
        dir.path().join("in-transit-one.bin"),
        blobs.join(blob_file_name(first)),
    )
    .unwrap();
    fs::rename(&transit, blobs.join(blob_file_name(second))).unwrap();
    assert!(wait_until(|| {
        a.poll();
        !conflict.exists()
    }));
    seen.extend(events.try_iter());
    assert!(
        seen.iter()
            .any(|e| matches!(e, SyncEvent::ConflictAbsorbed { .. }))
    );
    assert_eq!(waiting_events(&events, &mut seen, &conflict), 2);
}

/// A package still waiting for its blob across `lock` + `unlock` is re-checked at unlock and
/// reported once more (no watcher event needed), then absorbed when the blob arrives.
#[test]
fn still_waiting_package_is_reported_again_after_lock_and_unlock() {
    let (dir, path, mut a, item) = setup();
    a.start_watching().unwrap();
    let events = a.subscribe();
    let mut seen = Vec::new();
    let (conflict, transit, id) = plant_waiting_conflict(dir.path(), &path, item, "late");
    assert!(wait_until(|| {
        a.poll();
        waiting_events(&events, &mut seen, &conflict) == 1
    }));
    drain_polls(&mut a);

    let _ = a.lock();
    a.unlock(&pw()).unwrap();
    assert_eq!(waiting_events(&events, &mut seen, &conflict), 2, "{seen:?}");
    assert!(conflict.exists());
    // Once more only: further re-checks of the unchanged state stay quiet.
    drain_polls(&mut a);
    assert_eq!(waiting_events(&events, &mut seen, &conflict), 2, "{seen:?}");

    fs::rename(
        &transit,
        conflict.join("attachments").join(blob_file_name(id)),
    )
    .unwrap();
    assert!(wait_until(|| {
        a.poll();
        !conflict.exists()
    }));
    assert_eq!(read_all(&a, item, id).unwrap(), b"late");
    seen.extend(events.try_iter());
    assert!(
        seen.iter()
            .any(|e| matches!(e, SyncEvent::ConflictAbsorbed { .. }))
    );
}

/// Poll for a second, so queued watcher events are drained.
fn drain_polls(v: &mut SyncedVault) {
    for _ in 0..20 {
        v.poll();
        thread::sleep(Duration::from_millis(50));
    }
}

/// Every file under `dir`, recursively (directories themselves not listed).
fn files_under(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for entry in fs::read_dir(dir).unwrap() {
        let p = entry.unwrap().path();
        if fs::symlink_metadata(&p).unwrap().is_dir() {
            out.extend(files_under(&p));
        } else {
            out.push(p);
        }
    }
    out
}

/// 03 §1.1 (owner decision 2026-10-29): snapshots copy only the vault file, never blobs.
#[test]
fn backups_contain_no_attachment_blobs() {
    let (_dir, _path, mut v, item) = setup();
    let id = add(&mut v, item, &three_chunks());
    v.save().unwrap();
    let snap = v.backup_now().unwrap();
    let blob_bytes = fs::read(blob(&v, id)).unwrap();
    // Skip the blob header; the ciphertext body is what a copied blob would contain.
    let probe = &blob_bytes[blob_bytes.len() / 2..blob_bytes.len() / 2 + 64];

    let backups = v.backups_vault_dir().unwrap();
    let files = files_under(&backups);
    assert!(files.contains(&snap), "{files:?}");
    assert!(files.len() >= 2, "first-save snapshot missing: {files:?}");
    for f in &files {
        let name = f.file_name().unwrap().to_string_lossy();
        assert_eq!(f.parent().unwrap(), backups, "nested backup entry {f:?}");
        assert!(name.ends_with(".vault.bin"), "{name}");
        assert!(!name.contains(&blob_file_name(id)), "{name}");
        let bytes = fs::read(f).unwrap();
        assert!(bytes.len() < blob_bytes.len(), "{name} is blob-sized");
        assert!(
            !bytes.windows(probe.len()).any(|w| w == probe),
            "{name} holds blob bytes"
        );
    }
    // The snapshot is the vault file at that moment, nothing more.
    assert_eq!(fs::read(&snap).unwrap(), fs::read(v.vault_file()).unwrap());
}

// --- quarantine instead of deletion (security review 2026-11-26, M-02) ---

/// A vault with blob `x` saved and snapshotted, plus the bytes of the vault file from before
/// `x` was added (an older authentic copy, as in a provider's version history).
fn rollback_setup() -> (TempDir, PathBuf, SyncedVault, Uuid, Uuid, Vec<u8>, PathBuf) {
    let (dir, path, mut v, item) = setup();
    let file = path.join(vault_sync::VAULT_FILE_NAME);
    let old = fs::read(&file).unwrap();
    let x = add(&mut v, item, b"added after the old copy");
    v.save().unwrap();
    let newest = v.backup_now().unwrap();
    (dir, path, v, item, x, old, newest)
}

/// Report scenario F1: an older authentic `vault.bin` planted while the app is closed. The
/// unlock adopts it and cleanup runs, but the blob it does not know is quarantined, not
/// deleted; restoring the newest snapshot brings the reference back and the blob with it.
#[test]
fn rolled_back_vault_quarantines_blob_and_restore_brings_it_back() {
    let (_dir, path, v, item, x, old, newest) = rollback_setup();
    let blob_path = blob(&v, x);
    let q = quarantined(&v, x);
    drop(v);
    fs::write(path.join(vault_sync::VAULT_FILE_NAME), &old).unwrap();

    // App restart: a fresh process has verified nothing, so the unlock-time pass runs.
    let mut v = SyncedVault::open(&path, DEV_A, Arc::new(NoopHooks)).unwrap();
    v.set_backups_dir(Some(path.parent().unwrap().join("local")));
    v.set_prune_clock_offset_for_tests(2 * DAY);
    let events = v.subscribe();
    v.unlock(&pw()).unwrap();
    assert!(!has_ref(&v, item, x), "the stale file does not know x");
    assert!(!blob_path.exists());
    assert!(q.exists(), "quarantined, not deleted");
    assert_eq!(pruned_counts(&events), vec![1]);
    assert_eq!(
        fs::metadata(q.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(mode(&q), 0o600);

    v.restore_from(&newest, &pw()).unwrap();
    assert!(has_ref(&v, item, x));
    assert!(blob_path.exists(), "moved back by the restore itself");
    assert!(!q.exists());
    assert_eq!(v.attachment_state(x), AttachmentState::Present);
    assert_eq!(read_all(&v, item, x).unwrap(), b"added after the old copy");
}

/// A merge that brings the reference back restores the blob too; `open_attachment` rescues a
/// referenced quarantined blob, `attachment_state` only reports it.
#[test]
fn reference_coming_back_restores_the_blob_from_quarantine() {
    let (_dir, path, mut v, item, x, old, _newest) = rollback_setup();
    let current = fs::read(path.join(vault_sync::VAULT_FILE_NAME)).unwrap();
    drop(v);
    fs::write(path.join(vault_sync::VAULT_FILE_NAME), &old).unwrap();
    v = SyncedVault::open(&path, DEV_A, Arc::new(NoopHooks)).unwrap();
    v.set_backups_dir(Some(path.parent().unwrap().join("local")));
    v.set_prune_clock_offset_for_tests(2 * DAY);
    v.unlock(&pw()).unwrap();
    assert!(quarantined(&v, x).exists());

    // A peer (or the user) puts the newer file back; the pre-save merge brings the ref back.
    fs::write(path.join(vault_sync::VAULT_FILE_NAME), &current).unwrap();
    touch(&mut v, "edit");
    v.save().unwrap();
    assert!(has_ref(&v, item, x));
    assert!(blob(&v, x).exists());
    assert!(!quarantined(&v, x).exists());

    // Quarantined by hand while referenced: the state query only reports (L-31 follow-up:
    // no authentication on a render path); opening moves it back.
    fs::rename(blob(&v, x), quarantined(&v, x)).unwrap();
    assert_eq!(v.attachment_state(x), AttachmentState::Missing);
    assert!(quarantined(&v, x).exists());
    assert_eq!(read_all(&v, item, x).unwrap(), b"added after the old copy");
    assert_eq!(v.attachment_state(x), AttachmentState::Present);

    // Locked: nothing is moved (references unknown), the blob reads as Missing.
    fs::rename(blob(&v, x), quarantined(&v, x)).unwrap();
    let _ = v.lock();
    assert_eq!(v.attachment_state(x), AttachmentState::Missing);
    assert!(quarantined(&v, x).exists());
}

/// The second grace period: a quarantined blob stays for 30 days, then goes.
#[test]
fn quarantined_blob_is_deleted_after_the_second_grace_period() {
    let (_dir, _path, mut v, item) = setup();
    let id = add(&mut v, item, b"bye");
    v.save().unwrap();
    v.remove_attachment(item, id, NOW + 2).unwrap();
    v.save().unwrap();
    v.set_prune_clock_offset_for_tests(DAY + Duration::from_secs(60));
    touch(&mut v, "a");
    v.save().unwrap();
    let q = quarantined(&v, id);
    assert!(q.exists());

    // The quarantine age counts from the move (ctime), not from the blob's arrival.
    v.set_prune_clock_offset_for_tests(QUARANTINE_GRACE - Duration::from_secs(60 * 60));
    touch(&mut v, "b");
    v.save().unwrap();
    assert!(q.exists(), "within the second grace period");

    v.set_prune_clock_offset_for_tests(QUARANTINE_GRACE + Duration::from_secs(60 * 60));
    touch(&mut v, "c");
    v.save().unwrap();
    assert!(!q.exists(), "deleted after the second grace period");
    assert_eq!(v.attachment_state(id), AttachmentState::Missing);
}

/// The skip rule: a vault file that changed while locked (here: rolled back) is opened, but
/// the unlock-time orphan pass does not run on it. The next unlock over the same,
/// now verified, file prunes as before.
#[test]
fn unlock_skips_orphan_cleanup_when_the_file_changed_while_locked() {
    let (_dir, path, mut v, item, x, old, _newest) = rollback_setup();
    v.set_prune_clock_offset_for_tests(2 * DAY);
    let events = v.subscribe();

    // Unchanged file: the unlock-time pass runs (nothing to prune here).
    let _ = v.lock();
    v.unlock(&pw()).unwrap();
    assert!(blob(&v, x).exists());

    // Changed while locked: adopted, no prune.
    let _ = v.lock();
    fs::write(path.join(vault_sync::VAULT_FILE_NAME), &old).unwrap();
    v.unlock(&pw()).unwrap();
    assert!(!has_ref(&v, item, x), "the changed file is adopted");
    assert!(blob(&v, x).exists(), "no cleanup on first contact");
    assert!(!quarantined(&v, x).exists());
    assert!(pruned_counts(&events).is_empty());

    // Same file again (verified by the last unlock): the pass runs as before.
    let _ = v.lock();
    v.unlock(&pw()).unwrap();
    assert!(!blob(&v, x).exists());
    assert!(quarantined(&v, x).exists());
    assert_eq!(pruned_counts(&events), vec![1]);
}

/// L-06 (security review 2026-11-26): a save that changed no attachment reference does not
/// walk `attachments/`; the next save that changes one does.
#[test]
fn save_without_attachment_change_skips_orphan_cleanup() {
    let (_dir, _path, mut v, item) = setup();
    let events = v.subscribe();
    v.set_prune_clock_offset_for_tests(2 * DAY);
    let first = add(&mut v, item, b"referenced");
    v.save().unwrap(); // references changed: a pass runs (nothing to quarantine yet)
    let orphan = v.attachments_dir().join(blob_file_name(Uuid::from_u128(1)));
    fs::write(&orphan, b"x").unwrap();

    // Past its grace on the test clock, but this save changes no reference.
    touch(&mut v, "unrelated");
    v.save().unwrap();
    assert!(
        orphan.exists(),
        "a save without attachment changes walked attachments/"
    );
    assert!(pruned_counts(&events).is_empty());

    // Removing a reference makes the next save run the pass: the planted orphan goes to
    // quarantine.
    v.remove_attachment(item, first, NOW + 2).unwrap();
    v.save().unwrap();
    assert!(!orphan.exists());
    assert!(quarantined(&v, Uuid::from_u128(1)).exists());
}

/// L-06: with no reference change, the save-time pass still runs once the last one is more
/// than a day old (wall clock).
#[test]
fn orphan_pass_reruns_after_a_day_without_changes() {
    let (_dir, _path, mut v, item) = setup();
    v.set_prune_clock_offset_for_tests(2 * DAY);
    add(&mut v, item, b"referenced");
    v.save().unwrap();
    let orphan = v.attachments_dir().join(blob_file_name(Uuid::from_u128(1)));
    fs::write(&orphan, b"x").unwrap();
    touch(&mut v, "same refs");
    v.save().unwrap();
    assert!(orphan.exists());

    v.age_orphan_pass_for_tests(DAY + Duration::from_secs(60));
    touch(&mut v, "a day later");
    v.save().unwrap();
    assert!(!orphan.exists());
    assert!(quarantined(&v, Uuid::from_u128(1)).exists());
}

/// L-06: every unlock forgets the last pass, so when the unlock-time pass is skipped (file
/// changed while locked) the first save runs one even though the references match.
#[test]
fn unlock_resets_orphan_pass_tracking() {
    let (_dir, path, mut v, item) = setup();
    v.set_prune_clock_offset_for_tests(2 * DAY);
    add(&mut v, item, b"referenced");
    v.save().unwrap();
    let old = fs::read(path.join(vault_sync::VAULT_FILE_NAME)).unwrap();
    touch(&mut v, "newer, same refs");
    v.save().unwrap();
    let orphan = v.attachments_dir().join(blob_file_name(Uuid::from_u128(1)));
    fs::write(&orphan, b"x").unwrap();

    // Changed while locked (same references): the unlock-time pass is skipped.
    let _ = v.lock();
    fs::write(path.join(vault_sync::VAULT_FILE_NAME), &old).unwrap();
    v.unlock(&pw()).unwrap();
    assert!(orphan.exists(), "unlock-time pass skipped");

    touch(&mut v, "after unlock");
    v.save().unwrap();
    assert!(
        !orphan.exists(),
        "the reset makes the first save run the pass"
    );
    assert!(quarantined(&v, Uuid::from_u128(1)).exists());
}
