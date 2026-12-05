//! `rotate_key` over an item that holds one attachment id twice (code review of core's I-35
//! fix, 2026-12-05): core refuses to re-seal such an item, so vault-sync repairs it first.
//!
//! Fixture `tests/fixtures/doubled-ref.vault` (password "correct horse battery staple",
//! `KdfParams::for_tests`): one item "doc" with `twice.txt` ("held twice", its reference held
//! twice, the second copy with a later `added_at`) and `once.txt` ("held once"), and their two
//! blobs. Written once by a throwaway generator: `SyncedVault::create` + `add_attachment`,
//! then the item's record re-sealed with the extra copy by vault-core's own test helper
//! `tests/common::reseal_item` (the decoder path a key holder's file takes; no writer of
//! ours produces it).

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use tempfile::TempDir;
use vault_core::{Item, KdfParams, SecretString, Uuid};
use vault_sync::{NoopHooks, ResealControl, RotateOutcome, SyncedVault};

const DEV: Uuid = Uuid::from_u128(0xA);

fn pw() -> SecretString {
    SecretString::new("correct horse battery staple".to_owned())
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

fn fixture() -> (TempDir, PathBuf, SyncedVault) {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/doubled-ref.vault");
    let dir = tempfile::tempdir().unwrap();
    let pkg = dir.path().join("doubled-ref.vault");
    fs::create_dir_all(pkg.join("attachments")).unwrap();
    fs::copy(src.join("vault.bin"), pkg.join("vault.bin")).unwrap();
    for e in fs::read_dir(src.join("attachments")).unwrap() {
        let e = e.unwrap();
        fs::copy(e.path(), pkg.join("attachments").join(e.file_name())).unwrap();
    }
    let mut v = SyncedVault::open(&pkg, DEV, Arc::new(NoopHooks)).unwrap();
    v.set_backups_dir(Some(dir.path().join("local")));
    v.unlock(&pw()).unwrap();
    (dir, pkg, v)
}

/// `(item, attachment id)` of every reference, in `attachment_refs()` order.
fn refs(v: &SyncedVault) -> Vec<(Uuid, Uuid)> {
    v.vault()
        .unwrap()
        .attachment_refs()
        .map(|(i, r)| (i, r.id))
        .collect()
}

fn contents(v: &mut SyncedVault) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = refs(v)
        .into_iter()
        .map(|(item, id)| {
            let mut buf = Vec::new();
            v.open_attachment(item, id)
                .unwrap()
                .read_to_end(&mut buf)
                .unwrap();
            buf
        })
        .collect();
    out.sort();
    out
}

fn blob_files(pkg: &Path) -> usize {
    fs::read_dir(pkg.join("attachments"))
        .unwrap()
        .filter(|e| e.as_ref().unwrap().path().is_file())
        .count()
}

/// Count the before-write hook's calls (one per dirty save attempt that writes).
fn count_writes(v: &mut SyncedVault) -> Arc<AtomicUsize> {
    let n = Arc::new(AtomicUsize::new(0));
    let c = Arc::clone(&n);
    v.set_before_write(Some(Box::new(move |_| {
        c.fetch_add(1, Ordering::SeqCst);
        false
    })));
    n
}

/// The rotation goes through: one reference left per id, each re-sealed once and readable
/// under the new key (also from a fresh process); the old blobs are gone.
#[test]
fn doubled_reference_is_repaired_and_rotated() {
    let (_dir, pkg, mut v) = fixture();
    let before = refs(&v);
    assert_eq!(before.len(), 3);
    assert_eq!(
        before
            .iter()
            .collect::<std::collections::HashSet<_>>()
            .len(),
        2
    );
    let writes = count_writes(&mut v);
    let mut calls = 0;
    let outcome = v
        .rotate_key(&pw(), None, None, now_ms(), &mut |_| {
            calls += 1;
            ResealControl::Continue
        })
        .unwrap();
    assert!(
        matches!(
            outcome,
            RotateOutcome::Rotated {
                resealed: 2,
                old_blobs_left: 0,
                durable: true
            }
        ),
        "{outcome:?}"
    );
    assert_eq!(
        calls, 3,
        "two blobs re-sealed, plus the final progress call"
    );
    assert_eq!(
        writes.load(Ordering::SeqCst),
        2,
        "the repair and the rotation"
    );
    let after = refs(&v);
    assert_eq!(after.len(), 2);
    assert!(after.iter().all(|r| !before.contains(r)), "new ids");
    assert_eq!(v.vault().unwrap().key_epoch(), 1);
    assert_eq!(
        contents(&mut v),
        [b"held once".to_vec(), b"held twice".to_vec()]
    );
    assert_eq!(
        blob_files(&pkg),
        2,
        "each blob re-sealed once, old ones removed"
    );
    drop(v);

    let mut fresh = SyncedVault::open(&pkg, DEV, Arc::new(NoopHooks)).unwrap();
    fresh.unlock(&pw()).unwrap();
    assert_eq!(
        contents(&mut fresh),
        [b"held once".to_vec(), b"held twice".to_vec()]
    );
}

/// Cancelled at the first blob: nothing re-sealed, the repair (already saved) stays, the
/// vault saves and reads as before, and a later rotation goes through.
#[test]
fn cancel_after_the_repair_leaves_a_usable_vault() {
    let (_dir, pkg, mut v) = fixture();
    let outcome = v
        .rotate_key(&pw(), None, None, now_ms(), &mut |_| ResealControl::Cancel)
        .unwrap();
    assert!(matches!(outcome, RotateOutcome::Cancelled), "{outcome:?}");
    assert_eq!(refs(&v).len(), 2, "the repair stays");
    assert_eq!(v.vault().unwrap().key_epoch(), 0);
    assert_eq!(blob_files(&pkg), 2, "no new blob left behind");
    let now = now_ms();
    v.edit(|u| u.insert(Item::new("after", Uuid::nil(), now), now))
        .unwrap();
    v.save().unwrap();
    assert_eq!(
        contents(&mut v),
        [b"held once".to_vec(), b"held twice".to_vec()]
    );
    v.rotate_key(&pw(), None, None, now_ms(), &mut |_| {
        ResealControl::Continue
    })
    .unwrap();
    assert_eq!(v.vault().unwrap().key_epoch(), 1);
}

/// A vault without a doubled reference: the rotation writes once, as before.
#[test]
fn normal_vault_rotation_writes_once() {
    let dir = tempfile::tempdir().unwrap();
    let pkg = dir.path().join("t.vault");
    let mut v = SyncedVault::create(
        &pkg,
        &pw(),
        KdfParams::for_tests(),
        DEV,
        Arc::new(NoopHooks),
    )
    .unwrap();
    v.set_backups_dir(Some(dir.path().join("local")));
    let now = now_ms();
    let item = v
        .edit(|u| u.insert(Item::new("doc", Uuid::nil(), now), now))
        .unwrap();
    v.add_attachment(item, "a.txt", &b"aaa"[..], 3, now)
        .unwrap();
    v.save().unwrap();
    let writes = count_writes(&mut v);
    v.rotate_key(&pw(), None, None, now_ms(), &mut |_| {
        ResealControl::Continue
    })
    .unwrap();
    assert_eq!(writes.load(Ordering::SeqCst), 1);
    assert_eq!(refs(&v).len(), 1);
}
