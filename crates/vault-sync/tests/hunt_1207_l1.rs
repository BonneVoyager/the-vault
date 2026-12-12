//! Bug hunt 2026-12-07, finding L1: absorbing a whole-package conflict copy copies only the
//! blobs the MERGED items reference (03 §6 step 4), never the blob of an attachment the
//! merge drops through a removal marker (03 §5).

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use tempfile::TempDir;
use vault_core::attachment::blob_file_name;
use vault_core::{Item, ItemIcon, KdfParams, SecretString, Uuid};
use vault_sync::{NoopHooks, SyncEvent, SyncedVault, VAULT_FILE_NAME};

const NOW: u64 = 1_700_000_000_000;
const DEV_A: Uuid = Uuid::from_u128(0xA);
const DEV_B: Uuid = Uuid::from_u128(0xB);
const DEADLINE: Duration = Duration::from_secs(20);
const PAYLOAD: &[u8] = b"attachment bytes for L1";

fn pw() -> SecretString {
    SecretString::new("correct horse battery staple".to_owned())
}

fn blob_path(pkg: &Path, id: Uuid) -> PathBuf {
    pkg.join("attachments").join(blob_file_name(id))
}

/// Our vault with one item, saved and unlocked; `with_attachment` adds X first.
fn ours(with_attachment: bool) -> (TempDir, PathBuf, SyncedVault, Uuid, Option<Uuid>) {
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
    let id = with_attachment.then(|| {
        v.add_attachment(item, "x.bin", PAYLOAD, PAYLOAD.len() as u64, NOW + 1)
            .unwrap()
    });
    v.save().unwrap();
    (dir, path, v, item, id)
}

/// A staging package holding a copy of our `vault.bin` (and, with `blob`, X's blob).
fn stage(dir: &TempDir, path: &Path, blob: Option<Uuid>) -> PathBuf {
    let staging = dir.path().join("staging");
    fs::create_dir_all(staging.join("attachments")).unwrap();
    fs::copy(path.join(VAULT_FILE_NAME), staging.join(VAULT_FILE_NAME)).unwrap();
    if let Some(id) = blob {
        fs::copy(blob_path(path, id), blob_path(&staging, id)).unwrap();
    }
    staging
}

/// Edit the staged copy as device B (its own `SyncedVault`), then close it.
fn edit_staged(staging: &Path, f: impl FnOnce(&mut SyncedVault)) {
    let mut b = SyncedVault::open(staging, DEV_B, Arc::new(NoopHooks)).unwrap();
    b.unlock(&pw()).unwrap();
    f(&mut b);
    b.save().unwrap();
}

/// Move the staged package beside ours as an iCloud numbered copy.
fn arrive(dir: &TempDir, staging: &Path) -> PathBuf {
    let conflict = dir.path().join("test 2.vault");
    fs::rename(staging, &conflict).unwrap();
    conflict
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

fn absorb(v: &mut SyncedVault, conflict: &Path) -> bool {
    v.start_watching().unwrap();
    wait_until(|| {
        v.poll();
        !conflict.exists()
    })
}

fn holds_ref(v: &SyncedVault, item: Uuid, id: Uuid) -> bool {
    v.vault()
        .unwrap()
        .get(item)
        .unwrap()
        .attachments
        .iter()
        .any(|r| r.id == id)
}

/// (1) We removed X (our marker wins); the copy still references X and carries its blob.
/// X's blob must not be published into our `attachments/`.
#[test]
fn removed_here_blob_not_copied_from_package() {
    let (dir, path, mut v, item, x) = ours(true);
    let x = x.unwrap();
    let staging = stage(&dir, &path, Some(x));
    v.remove_attachment(item, x, NOW + 10).unwrap();
    v.save().unwrap();
    // Cleanup moved the orphan away (on this or another device).
    fs::remove_file(blob_path(&path, x)).unwrap();
    let conflict = arrive(&dir, &staging);
    assert!(absorb(&mut v, &conflict), "package not discarded");
    assert!(!holds_ref(&v, item, x), "the removal did not survive");
    assert!(
        !blob_path(&path, x).exists(),
        "a blob no merged item references was published"
    );
    v.stop_watching();
    // On disk too.
    let mut fresh = SyncedVault::open(&path, DEV_A, Arc::new(NoopHooks)).unwrap();
    fresh.unlock(&pw()).unwrap();
    assert!(!holds_ref(&fresh, item, x));
}

/// (2) The copy removed X; we still reference it and hold its blob. The merge drops X and
/// our blob is left alone (an ordinary orphan for later cleanup).
#[test]
fn removed_in_package_our_blob_stays() {
    let (dir, path, mut v, item, x) = ours(true);
    let x = x.unwrap();
    let staging = stage(&dir, &path, None);
    edit_staged(&staging, |b| {
        b.remove_attachment(item, x, NOW + 10).unwrap()
    });
    let ours_before = fs::read(blob_path(&path, x)).unwrap();
    let conflict = arrive(&dir, &staging);
    assert!(absorb(&mut v, &conflict), "package not discarded");
    assert!(!holds_ref(&v, item, x), "the package's removal was lost");
    assert_eq!(fs::read(blob_path(&path, x)).unwrap(), ours_before);
    v.stop_watching();
}

/// (3) The copy added Y, which we lack: the merged items reference Y, so its blob is copied
/// and opens (authenticates) on our side.
#[test]
fn referenced_blob_we_lack_is_copied() {
    let (dir, path, mut v, item, _) = ours(false);
    let staging = stage(&dir, &path, None);
    let mut y = Uuid::nil();
    edit_staged(&staging, |b| {
        y = b
            .add_attachment(item, "y.bin", PAYLOAD, PAYLOAD.len() as u64, NOW + 10)
            .unwrap();
    });
    let conflict = arrive(&dir, &staging);
    assert!(absorb(&mut v, &conflict), "package not discarded");
    assert!(holds_ref(&v, item, y));
    let mut out = Vec::new();
    v.open_attachment(item, y)
        .unwrap()
        .read_to_end(&mut out)
        .unwrap();
    assert_eq!(out, PAYLOAD);
    v.stop_watching();
}

/// (4) As (3) with Y's blob missing from both sides: `WaitingForBlobs`, the package stays.
#[test]
fn referenced_blob_missing_both_sides_waits() {
    let (dir, path, mut v, item, _) = ours(false);
    let staging = stage(&dir, &path, None);
    let mut y = Uuid::nil();
    edit_staged(&staging, |b| {
        y = b
            .add_attachment(item, "y.bin", PAYLOAD, PAYLOAD.len() as u64, NOW + 10)
            .unwrap();
    });
    fs::remove_file(blob_path(&staging, y)).unwrap();
    v.start_watching().unwrap();
    let events = v.subscribe();
    let conflict = arrive(&dir, &staging);
    let mut seen = Vec::new();
    assert!(wait_until(|| {
        v.poll();
        seen.extend(events.try_iter());
        seen.iter()
            .any(|e| matches!(e, SyncEvent::WaitingForBlobs { path, .. } if *path == conflict))
    }));
    for _ in 0..10 {
        v.poll();
        thread::sleep(Duration::from_millis(25));
    }
    seen.extend(events.try_iter());
    assert!(
        conflict.join(VAULT_FILE_NAME).exists(),
        "discarded while waiting"
    );
    assert!(
        !seen
            .iter()
            .any(|e| matches!(e, SyncEvent::ConflictAbsorbed { .. })),
        "{seen:?}"
    );
    assert!(holds_ref(&v, item, y));
    assert!(!blob_path(&path, y).exists());
    v.stop_watching();
}

/// (5) A permanent-delete tombstone of ours wins the whole item over the copy's live item
/// that still holds X: the merged item references nothing, so X's blob is not published.
#[test]
fn our_tombstone_winning_the_item_blob_not_copied() {
    let (dir, path, mut v, item, x) = ours(true);
    let x = x.unwrap();
    let staging = stage(&dir, &path, Some(x));
    v.edit(|u| {
        u.delete(item, NOW + 10).unwrap();
        u.delete_permanently(item, NOW + 11).unwrap();
    })
    .unwrap();
    v.save().unwrap();
    // Cleanup moved the orphan away (on this or another device).
    let _ = fs::remove_file(blob_path(&path, x));
    let conflict = arrive(&dir, &staging);
    assert!(absorb(&mut v, &conflict), "package not discarded");
    assert!(
        v.vault().unwrap().get(item).unwrap().is_deleted(),
        "the tombstone did not win"
    );
    assert!(!holds_ref(&v, item, x), "the tombstoned item holds X");
    assert!(
        !blob_path(&path, x).exists(),
        "a blob no merged item references was published"
    );
    v.stop_watching();
}

/// (6) The copy gave the item an image icon (kind "image", value = the attachment's id) that
/// we lack: the merge keeps the reference, so the blob IS copied and opens on our side.
#[test]
fn icon_image_blob_we_lack_is_copied() {
    let (dir, path, mut v, item, _) = ours(false);
    let staging = stage(&dir, &path, None);
    let mut y = Uuid::nil();
    edit_staged(&staging, |b| {
        y = b
            .add_attachment(item, "icon.png", PAYLOAD, PAYLOAD.len() as u64, NOW + 10)
            .unwrap();
        b.edit(|u| {
            u.update(item, NOW + 11, |it| {
                it.icon = Some(ItemIcon::new("image", y.to_string()));
            })
            .unwrap();
        })
        .unwrap();
    });
    let conflict = arrive(&dir, &staging);
    assert!(absorb(&mut v, &conflict), "package not discarded");
    let icon = v.vault().unwrap().get(item).unwrap().icon.clone().unwrap();
    assert_eq!((icon.kind.as_str(), icon.value), ("image", y.to_string()));
    assert!(holds_ref(&v, item, y));
    assert!(
        blob_path(&path, y).exists(),
        "the icon's blob was not copied"
    );
    let mut out = Vec::new();
    v.open_attachment(item, y)
        .unwrap()
        .read_to_end(&mut out)
        .unwrap();
    assert_eq!(out, PAYLOAD);
    v.stop_watching();
}
