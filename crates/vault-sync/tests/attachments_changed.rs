//! `SyncEvent::AttachmentsChanged` (owner report 2026-12-02, two Macs on Dropbox): a blob that
//! arrives after the `vault.bin` referencing it, or comes back from quarantine, is reported so
//! the app re-reads attachment states (custom icons, attachment rows). Never a merge or save.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use crossbeam_channel::Receiver;
use tempfile::TempDir;
use vault_core::attachment::blob_file_name;
use vault_core::{Item, KdfParams, SecretString, Uuid};
use vault_sync::{
    AttachmentState, NoopHooks, QUARANTINE_DIR_NAME, SyncEvent, SyncedVault, VAULT_FILE_NAME,
};

const NOW: u64 = 1_700_000_000_000;
const DEV_A: Uuid = Uuid::from_u128(0xA);
const DEV_B: Uuid = Uuid::from_u128(0xB);
const DEADLINE: Duration = Duration::from_secs(15);
/// Long enough for the debouncer (500 ms) to deliver everything written before it.
const SETTLE: Duration = Duration::from_millis(2000);

fn pw() -> SecretString {
    SecretString::new("correct horse battery staple".to_owned())
}

/// Device A's package with one item, and a second device's handle on it (unlocked).
fn setup() -> (TempDir, PathBuf, SyncedVault, Uuid) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("test.vault");
    let mut a = SyncedVault::create(
        &path,
        &pw(),
        KdfParams::for_tests(),
        DEV_A,
        Arc::new(NoopHooks),
    )
    .unwrap();
    a.set_backups_dir(Some(dir.path().join("local-a")));
    let item = a
        .edit(|vault| vault.insert(Item::new("mail", Uuid::nil(), NOW), NOW))
        .unwrap();
    a.save().unwrap();
    (dir, path, a, item)
}

fn device_b(dir: &Path, path: &Path) -> SyncedVault {
    let mut b = SyncedVault::open(path, DEV_B, Arc::new(NoopHooks)).unwrap();
    b.set_backups_dir(Some(dir.join("local-b")));
    b.unlock(&pw()).unwrap();
    b
}

/// A adds an attachment and saves; the blob is then taken away (into `held`), as if the
/// provider had delivered `vault.bin` first. Returns the id and the held blob.
fn add_without_blob(a: &mut SyncedVault, item: Uuid, held: &Path) -> (Uuid, PathBuf) {
    let bytes = b"custom icon bytes";
    let id = a
        .add_attachment(item, "icon.png", &bytes[..], bytes.len() as u64, NOW + 1)
        .unwrap();
    a.save().unwrap();
    fs::create_dir_all(held).unwrap();
    let kept = held.join(blob_file_name(id));
    fs::rename(a.attachments_dir().join(blob_file_name(id)), &kept).unwrap();
    (id, kept)
}

fn count_changed(events: &Receiver<SyncEvent>) -> (usize, Vec<SyncEvent>) {
    let all: Vec<SyncEvent> = events.try_iter().collect();
    let n = all
        .iter()
        .filter(|e| matches!(e, SyncEvent::AttachmentsChanged))
        .count();
    (n, all)
}

/// Poll for `for_` and return every event seen.
fn poll_for(v: &mut SyncedVault, events: &Receiver<SyncEvent>, for_: Duration) -> Vec<SyncEvent> {
    poll_counting(v, events, for_).0
}

/// [`poll_for`], also returning the sum of what `poll` reported as work done.
fn poll_counting(
    v: &mut SyncedVault,
    events: &Receiver<SyncEvent>,
    for_: Duration,
) -> (Vec<SyncEvent>, usize) {
    let start = Instant::now();
    let mut seen = Vec::new();
    let mut drained = 0;
    while start.elapsed() < for_ {
        drained += v.poll();
        seen.extend(events.try_iter());
        thread::sleep(Duration::from_millis(25));
    }
    (seen, drained)
}

/// Poll until an `AttachmentsChanged` arrives (or the deadline), then keep polling for
/// `SETTLE` and return every event seen.
fn poll_until_changed(v: &mut SyncedVault, events: &Receiver<SyncEvent>) -> Vec<SyncEvent> {
    poll_until_changed_counting(v, events).0
}

/// [`poll_until_changed`], also returning the sum of what `poll` reported as work done.
fn poll_until_changed_counting(
    v: &mut SyncedVault,
    events: &Receiver<SyncEvent>,
) -> (Vec<SyncEvent>, usize) {
    let start = Instant::now();
    let mut seen = Vec::new();
    let mut drained = 0;
    while start.elapsed() < DEADLINE && changed(&seen) == 0 {
        drained += v.poll();
        seen.extend(events.try_iter());
        thread::sleep(Duration::from_millis(25));
    }
    let (more, n) = poll_counting(v, events, SETTLE);
    seen.extend(more);
    (seen, drained + n)
}

fn merged(seen: &[SyncEvent]) -> bool {
    seen.iter().any(|e| matches!(e, SyncEvent::Merged(_)))
}

fn changed(seen: &[SyncEvent]) -> usize {
    seen.iter()
        .filter(|e| matches!(e, SyncEvent::AttachmentsChanged))
        .count()
}

/// Watch, then drain whatever the start-up produced.
fn watch_quietly(v: &mut SyncedVault) -> Receiver<SyncEvent> {
    v.start_watching().unwrap();
    let events = v.subscribe();
    poll_for(v, &events, SETTLE);
    events.try_iter().for_each(drop);
    events
}

/// Put `src` into `dir` under `name` the way a provider or our own writer does: a hidden
/// tmp in the same directory, then a rename into place.
fn rename_into(src: &Path, dir: &Path, name: &str) {
    let tmp = dir.join(format!(".{name}.tmp-0011aabb"));
    fs::copy(src, &tmp).unwrap();
    fs::rename(&tmp, dir.join(name)).unwrap();
}

fn primary_stamp(path: &Path) -> (std::time::SystemTime, Vec<u8>) {
    let file = path.join(VAULT_FILE_NAME);
    (
        fs::metadata(&file).unwrap().modified().unwrap(),
        fs::read(&file).unwrap(),
    )
}

/// The owner's case: `vault.bin` first, the blob later (a plain create). The app is told
/// (FSEvents may split create and modify across batches, so "at least once"), the state reads
/// Present afterwards, nothing is merged or written, and `poll` reports no work done (the app
/// treats work as "the vault file was re-read").
#[test]
fn blob_arriving_after_the_vault_is_reported_without_merge_or_poll_work() {
    let (dir, path, mut a, item) = setup();
    let (id, held) = add_without_blob(&mut a, item, &dir.path().join("held"));
    let mut b = device_b(dir.path(), &path);
    assert_eq!(b.attachment_state(id), AttachmentState::Missing);
    let events = watch_quietly(&mut b);
    let before = primary_stamp(&path);

    fs::write(
        b.attachments_dir().join(blob_file_name(id)),
        fs::read(&held).unwrap(),
    )
    .unwrap();
    let (seen, drained) = poll_until_changed_counting(&mut b, &events);

    assert!(changed(&seen) >= 1, "{seen:?}");
    assert_eq!(drained, 0, "a blob event alone is not poll work");
    assert_eq!(b.attachment_state(id), AttachmentState::Present);
    assert!(!merged(&seen), "a blob must never cause a merge: {seen:?}");
    assert!(!b.is_dirty());
    assert_eq!(primary_stamp(&path), before, "vault.bin was rewritten");
}

/// A provider's atomic rename into place counts like a create.
#[test]
fn atomic_rename_into_place_gives_an_event() {
    let (dir, path, mut a, item) = setup();
    let (id, held) = add_without_blob(&mut a, item, &dir.path().join("held"));
    let mut b = device_b(dir.path(), &path);
    let events = watch_quietly(&mut b);

    let before = primary_stamp(&path);
    rename_into(&held, &b.attachments_dir(), &blob_file_name(id));
    let seen = poll_until_changed(&mut b, &events);
    assert!(changed(&seen) >= 1, "{seen:?}");
    assert!(!merged(&seen), "{seen:?}");
    assert!(!b.is_dirty());
    assert_eq!(primary_stamp(&path), before, "vault.bin was rewritten");
    assert_eq!(b.attachment_state(id), AttachmentState::Present);
}

/// Many blobs written at once on disk: reported, never merged. (Exact coalescing is proven
/// without FS timing in `blob_flag_is_coalesced_per_poll`.)
#[test]
fn burst_of_blobs_is_reported_without_merge() {
    let (dir, path, _a, _item) = setup();
    let mut b = device_b(dir.path(), &path);
    let events = watch_quietly(&mut b);
    let attachments = b.attachments_dir();
    fs::create_dir_all(&attachments).unwrap();

    for i in 1..=40u128 {
        fs::write(
            attachments.join(blob_file_name(Uuid::from_u128(i))),
            b"peer blob",
        )
        .unwrap();
    }
    let seen = poll_until_changed(&mut b, &events);
    assert!(changed(&seen) >= 1, "{seen:?}");
    assert!(changed(&seen) < 40, "one event per blob: {seen:?}");
    assert!(!merged(&seen), "{seen:?}");
    assert!(!b.is_dirty());
}

/// Coalescing, deterministically: however many blob events the watcher thread saw before a
/// `poll`, that poll emits one `AttachmentsChanged` and reports no work; the next emits none.
#[test]
fn blob_flag_is_coalesced_per_poll() {
    let (dir, path, _a, _item) = setup();
    let mut b = device_b(dir.path(), &path);
    let events = watch_quietly(&mut b);
    for _ in 0..50 {
        b.simulate_blob_event_for_tests();
    }
    assert_eq!(b.poll(), 0);
    let (n, all) = count_changed(&events);
    assert_eq!(n, 1, "{all:?}");
    assert_eq!(all.len(), 1, "{all:?}");
    assert_eq!(b.poll(), 0);
    assert_eq!(count_changed(&events).0, 0);

    // Locked: the flag is consumed and nothing is emitted.
    let _ = b.lock();
    events.try_iter().for_each(drop);
    b.simulate_blob_event_for_tests();
    assert_eq!(b.poll(), 0);
    assert_eq!(count_changed(&events).0, 0);
}

/// Temp and partial names, quarantine, other packages, non-blob names: no event. A real
/// blob afterwards proves the watcher was listening.
#[test]
fn non_blob_paths_give_no_event() {
    let (dir, path, _a, _item) = setup();
    let mut b = device_b(dir.path(), &path);
    let events = watch_quietly(&mut b);
    let attachments = b.attachments_dir();
    let orphaned = attachments.join(QUARANTINE_DIR_NAME);
    fs::create_dir_all(&orphaned).unwrap();
    let id = blob_file_name(Uuid::from_u128(7));
    let other = dir.path().join("other.vault").join("attachments");
    fs::create_dir_all(&other).unwrap();
    let loose = dir.path().join("loose").join("attachments");
    fs::create_dir_all(&loose).unwrap();

    for p in [
        attachments.join(format!(".{id}.tmp-0011aabb")),
        attachments.join(format!("{id}.part")),
        attachments.join(format!("{id}.download")),
        attachments.join(id.to_uppercase()),
        attachments.join("00000000-0000-0000-0000-000000000007.bin"),
        attachments.join("icon.png"),
        orphaned.join(&id),
        orphaned.join(format!("{id}.2")),
        other.join(&id),
        loose.join(&id),
        path.join(&id),
    ] {
        fs::write(&p, b"x").unwrap();
    }
    let seen = poll_for(&mut b, &events, SETTLE + SETTLE);
    assert_eq!(changed(&seen), 0, "{seen:?}");

    // Another id: on a case-insensitive volume the uppercase name above IS `id`'s file, and
    // events report the stored (uppercase) name.
    fs::write(attachments.join(blob_file_name(Uuid::from_u128(8))), b"x").unwrap();
    let seen = poll_until_changed(&mut b, &events);
    assert!(changed(&seen) >= 1, "{seen:?}");
}

/// Locked: nothing is reported (the unlock re-reads attachment states anyway), and the
/// change does not come out after the unlock either.
#[test]
fn locked_blob_arrival_is_not_reported() {
    let (dir, path, mut a, item) = setup();
    let (id, held) = add_without_blob(&mut a, item, &dir.path().join("held"));
    let mut b = device_b(dir.path(), &path);
    let events = watch_quietly(&mut b);
    let _ = b.lock();
    events.try_iter().for_each(drop);

    rename_into(&held, &b.attachments_dir(), &blob_file_name(id));
    let seen = poll_for(&mut b, &events, SETTLE + SETTLE);
    assert_eq!(changed(&seen), 0, "{seen:?}");
    assert!(
        !seen
            .iter()
            .any(|e| matches!(e, SyncEvent::ChangedWhileLocked)),
        "a blob is not a vault change: {seen:?}"
    );

    b.unlock(&pw()).unwrap();
    assert_eq!(b.attachment_state(id), AttachmentState::Present);
    let seen = poll_for(&mut b, &events, Duration::from_millis(500));
    assert_eq!(changed(&seen), 0, "{seen:?}");
}

fn quarantine(v: &SyncedVault, id: Uuid) -> PathBuf {
    let q = v.attachments_dir().join(QUARANTINE_DIR_NAME);
    fs::create_dir_all(&q).unwrap();
    let to = q.join(blob_file_name(id));
    fs::rename(v.attachments_dir().join(blob_file_name(id)), &to).unwrap();
    to
}

/// A referenced blob sitting in `orphaned/` is moved back at unlock, and the app is told.
#[test]
fn restore_from_quarantine_at_unlock_is_reported() {
    let (dir, path, mut a, item) = setup();
    let id = a
        .add_attachment(item, "icon.png", &b"icon"[..], 4, NOW + 1)
        .unwrap();
    a.save().unwrap();
    let mut b = device_b(dir.path(), &path);
    let _ = b.lock();
    quarantine(&b, id);

    let events = b.subscribe();
    b.unlock(&pw()).unwrap();
    assert_eq!(b.attachment_state(id), AttachmentState::Present);
    let (n, all) = count_changed(&events);
    assert_eq!(n, 1, "{all:?}");
}

/// A merge that brings in a reference whose blob is quarantined here restores it and tells
/// the app (not watching: no watcher event can stand in for it).
#[test]
fn restore_after_a_changing_merge_is_reported() {
    let (dir, path, mut a, item) = setup();
    let mut b = device_b(dir.path(), &path);
    let id = a
        .add_attachment(item, "icon.png", &b"icon"[..], 4, NOW + 1)
        .unwrap();
    a.save().unwrap();
    quarantine(&b, id);

    let events = b.subscribe();
    // A dirty save reconciles the primary first: A's file merges in (state changed).
    b.edit(|vault| vault.insert(Item::new("b", Uuid::nil(), NOW), NOW))
        .unwrap();
    b.save().unwrap();
    assert_eq!(b.attachment_state(id), AttachmentState::Present);
    let (n, all) = count_changed(&events);
    assert!(n >= 1, "{all:?}");
}

/// `open_attachment` rescuing a quarantined blob tells the app too; nothing when there was
/// nothing to restore.
#[test]
fn rescue_on_open_is_reported_once() {
    let (_dir, _path, mut a, item) = setup();
    let id = a
        .add_attachment(item, "icon.png", &b"icon"[..], 4, NOW + 1)
        .unwrap();
    a.save().unwrap();
    quarantine(&a, id);

    let events = a.subscribe();
    drop(a.open_attachment(item, id).unwrap());
    assert_eq!(count_changed(&events).0, 1);
    drop(a.open_attachment(item, id).unwrap());
    assert_eq!(count_changed(&events).0, 0);
}
