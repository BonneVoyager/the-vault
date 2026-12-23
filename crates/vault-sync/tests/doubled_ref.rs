//! `rotate_key` over an item that holds one attachment id twice (code review of core's I-35
//! fix, 2026-12-05): core refuses to re-seal such an item, so vault-sync repairs it first.
//!
//! Fixture `tests/fixtures/doubled-ref-5/` (a package directory, copied into a temp dir as
//! `doubled-ref.vault`; its name does not end in `.vault` so `.gitignore`'s `*.vault/`
//! leaves it tracked; password "correct horse battery staple", `KdfParams::for_tests`; at
//! format 5): one item "doc" with `twice.txt` ("held twice", its reference held twice, the
//! second copy with a later `added_at`) and `once.txt` ("held once"), and their two blobs.
//! History: first written at format 4 by a throwaway generator (`SyncedVault::create` +
//! `add_attachment`, then the item's record re-sealed with the extra copy by vault-core's
//! own test helper `tests/common::reseal_item`: the decoder path a key holder's file takes;
//! no writer of ours produces it) into the untracked `doubled-ref.vault/`; then upgraded to
//! 5 by vault-core's former `upgrade_format` (removed 2026-12-23) as a user's vault was,
//! blobs copied byte for byte (generator `regenerate_doubled_ref_5` in vault-core's
//! `tests/fixtures_v5_provenance.rs`, deleted in commit `fbeb437`; it needed the untracked
//! source, and this build cannot regenerate the file). The upgrade kept the doubled reference;
//! [`fixture_holds_the_doubled_reference`] pins that the committed file holds it.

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
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/doubled-ref-5");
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

/// The committed file holds the defect the two tests below need, and keeps it through a
/// save at 5: version 5, item "doc" holds the id of `twice.txt` twice (the second copy with
/// a later `added_at`) and `once.txt` once, both blobs are in the package and decrypt.
#[test]
fn fixture_holds_the_doubled_reference() {
    fn check(v: &mut SyncedVault, pkg: &Path) {
        let vault = v.vault().unwrap();
        assert_eq!(vault.header().format_version, 5);
        let docs: Vec<&Item> = vault.items().filter(|i| i.title == "doc").collect();
        assert_eq!(docs.len(), 1);
        let doc = docs[0];
        let named = |name: &str| -> Vec<(Uuid, u64)> {
            doc.attachments
                .iter()
                .filter(|a| a.name == name)
                .map(|a| (a.id, a.added_at))
                .collect()
        };
        let twice = named("twice.txt");
        let once = named("once.txt");
        assert_eq!(doc.attachments.len(), 3);
        assert_eq!(twice.len(), 2);
        assert_eq!(twice[0].0, twice[1].0, "one id held twice");
        assert!(twice[0].1 < twice[1].1, "the second copy is later");
        assert_eq!(once.len(), 1);
        assert_ne!(once[0].0, twice[0].0);
        let (item, twice, once) = (doc.id, twice[0].0, once[0].0);
        for (id, text) in [(twice, &b"held twice"[..]), (once, &b"held once"[..])] {
            assert!(
                pkg.join("attachments")
                    .join(vault_core::attachment::blob_file_name(id))
                    .is_file()
            );
            let mut buf = Vec::new();
            v.open_attachment(item, id)
                .unwrap()
                .read_to_end(&mut buf)
                .unwrap();
            assert_eq!(buf, text);
        }
        assert_eq!(blob_files(pkg), 2);
    }

    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/doubled-ref-5");
    let bytes = fs::read(src.join("vault.bin")).unwrap();
    assert_eq!(
        &bytes[..6],
        b"RVLT\x00\x05",
        "the committed file is at format 5"
    );
    let (_dir, pkg, mut v) = fixture();
    check(&mut v, &pkg);
    // A save at 5 by our code keeps it.
    let now = now_ms();
    v.edit(|u| u.insert(Item::new("other", Uuid::nil(), now), now))
        .unwrap();
    v.save().unwrap();
    drop(v);
    let mut fresh = SyncedVault::open(&pkg, DEV, Arc::new(NoopHooks)).unwrap();
    fresh.unlock(&pw()).unwrap();
    check(&mut fresh, &pkg);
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
