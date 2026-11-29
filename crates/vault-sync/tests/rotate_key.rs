//! `SyncedVault::rotate_key` (03 §1.2, security review 2026-11-28 L-29): re-seal every
//! attachment, rotate the key in one save, delete the old blobs.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tempfile::TempDir;
use vault_core::attachment::{self, CHUNK_SIZE};
use vault_core::{Item, ItemIcon, KdfParams, LockedVault, SecretString, Uuid, VaultError};
use vault_sync::{
    CloudError, CloudHooks, NoopHooks, QUARANTINE_DIR_NAME, ResealControl, ResealProgress,
    RotateOutcome, SyncError, SyncEvent, SyncedVault, VAULT_FILE_NAME,
    before_next_primary_write_for_tests,
};

const DEV: Uuid = Uuid::from_u128(0xA1);

fn pw() -> SecretString {
    SecretString::new("correct horse battery staple".to_owned())
}

fn pw2() -> SecretString {
    SecretString::new("tr0ub4dor & 3".to_owned())
}

fn wall_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

fn setup_with(hooks: Arc<dyn CloudHooks>) -> (TempDir, PathBuf, SyncedVault) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("test.vault");
    let v = SyncedVault::create(&path, &pw(), KdfParams::for_tests(), DEV, hooks).unwrap();
    (dir, path, v)
}

fn setup() -> (TempDir, PathBuf, SyncedVault) {
    setup_with(Arc::new(NoopHooks))
}

fn item(v: &mut SyncedVault, title: &str) -> Uuid {
    let now = wall_ms();
    v.edit(|vault| vault.insert(Item::new(title, Uuid::nil(), now), now))
        .unwrap()
}

fn attach(v: &mut SyncedVault, item: Uuid, name: &str, data: &[u8]) -> Uuid {
    v.add_attachment(item, name, data, data.len() as u64, wall_ms())
        .unwrap()
}

fn read_att(v: &SyncedVault, item: Uuid, id: Uuid) -> Vec<u8> {
    let mut out = Vec::new();
    v.open_attachment(item, id)
        .unwrap()
        .read_to_end(&mut out)
        .unwrap();
    out
}

fn data(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31) ^ seed)
        .collect()
}

/// Every file under `attachments/` (relative path -> bytes), the primary included.
fn disk(path: &Path) -> BTreeMap<String, Vec<u8>> {
    fn walk(base: &Path, dir: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for e in entries {
            let p = e.unwrap().path();
            if p.is_dir() {
                walk(base, &p, out);
            } else {
                let rel = p.strip_prefix(base).unwrap().to_str().unwrap().to_owned();
                out.insert(rel, fs::read(&p).unwrap());
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(path, &path.join("attachments"), &mut out);
    out.insert(
        VAULT_FILE_NAME.to_owned(),
        fs::read(path.join(VAULT_FILE_NAME)).unwrap(),
    );
    out
}

/// Ids of the blob files directly in `attachments/`.
fn blobs(path: &Path) -> BTreeSet<Uuid> {
    let Ok(entries) = fs::read_dir(path.join("attachments")) else {
        return BTreeSet::new();
    };
    entries
        .filter_map(|e| {
            let name = e.unwrap().file_name().into_string().unwrap();
            let hex = name.strip_suffix(".bin")?;
            (hex.len() == 32).then(|| Uuid::try_parse(hex).unwrap())
        })
        .collect()
}

fn ids(v: &SyncedVault) -> BTreeSet<Uuid> {
    v.vault().unwrap().attachment_ids().collect()
}

fn go(v: &mut SyncedVault, new: Option<&SecretString>) -> Result<RotateOutcome, SyncError> {
    let kdf = new.map(|_| KdfParams::for_tests());
    v.rotate_key(&pw(), new, kdf, wall_ms(), &mut |_| ResealControl::Continue)
}

fn open(path: &Path) -> SyncedVault {
    SyncedVault::open(path, DEV, Arc::new(NoopHooks)).unwrap()
}

#[test]
fn rotation_without_attachments_keeps_or_changes_the_password() {
    let (_dir, path, mut v) = setup();
    item(&mut v, "a");
    let before = fs::read(path.join(VAULT_FILE_NAME)).unwrap();
    let mut seen = Vec::new();
    let out = v
        .rotate_key(&pw(), None, None, wall_ms(), &mut |p| {
            seen.push(p);
            ResealControl::Continue
        })
        .unwrap();
    assert_eq!(
        out,
        RotateOutcome::Rotated {
            resealed: 0,
            old_blobs_left: 0,
            durable: true
        }
    );
    assert_eq!(seen, [ResealProgress::default()]);
    assert_ne!(fs::read(path.join(VAULT_FILE_NAME)).unwrap(), before);
    open(&path).unlock(&pw()).unwrap();

    go(&mut v, Some(&pw2())).unwrap();
    let mut o = open(&path);
    assert!(matches!(
        o.unlock(&pw()),
        Err(SyncError::Vault(VaultError::WrongPassword))
    ));
    o.unlock(&pw2()).unwrap();
    // A mixed new/kdf pair is refused before anything happens.
    assert!(matches!(
        v.rotate_key(&pw2(), Some(&pw()), None, wall_ms(), &mut |_| {
            ResealControl::Continue
        }),
        Err(SyncError::Vault(VaultError::Malformed(_)))
    ));
}

#[test]
fn rotation_reseals_every_attachment_and_removes_the_old_blobs() {
    let (_dir, path, mut v) = setup();
    let a = item(&mut v, "a");
    let trashed = item(&mut v, "trashed");
    let iconic = item(&mut v, "iconic");
    let contents: Vec<(Uuid, &str, Vec<u8>)> = vec![
        (a, "empty.bin", Vec::new()),
        (a, "big.bin", data(CHUNK_SIZE * 2 + 17, 1)),
        (a, "small.txt", b"hello".to_vec()),
        (trashed, "gone.pdf", data(3000, 2)),
        (iconic, "icon.png", data(500, 3)),
    ];
    let mut old_ids = BTreeSet::new();
    let mut icon_id = Uuid::nil();
    for (it, name, bytes) in &contents {
        let id = attach(&mut v, *it, name, bytes);
        old_ids.insert(id);
        if *it == iconic {
            icon_id = id;
        }
    }
    let now = wall_ms();
    v.edit(|vault| {
        vault
            .update(iconic, now, |i| {
                i.icon = Some(ItemIcon::new("image", icon_id.to_string()))
            })
            .unwrap();
        vault.delete(trashed, now).unwrap();
    })
    .unwrap();
    v.save().unwrap();
    // A quarantined copy of an old id must go too.
    let qdir = path.join("attachments").join(QUARANTINE_DIR_NAME);
    fs::create_dir_all(&qdir).unwrap();
    let any_old = *old_ids.iter().next().unwrap();
    let q = qdir.join(format!("{}.1", attachment::blob_file_name(any_old)));
    fs::copy(
        path.join("attachments")
            .join(attachment::blob_file_name(any_old)),
        &q,
    )
    .unwrap();
    let pre_file = fs::read(path.join(VAULT_FILE_NAME)).unwrap();

    let mut seen = Vec::new();
    let out = v
        .rotate_key(
            &pw(),
            Some(&pw2()),
            Some(KdfParams::for_tests()),
            wall_ms(),
            &mut |p| {
                seen.push(p);
                ResealControl::Continue
            },
        )
        .unwrap();
    assert_eq!(
        out,
        RotateOutcome::Rotated {
            resealed: 5,
            old_blobs_left: 0,
            durable: true
        }
    );
    // Progress: monotone, ends at total.
    let bytes_total: u64 = contents.iter().map(|c| c.2.len() as u64).sum();
    assert_eq!(seen.len(), 6);
    assert!(
        seen.windows(2)
            .all(|w| w[0].done < w[1].done && w[0].bytes_done <= w[1].bytes_done)
    );
    let last = seen.last().unwrap();
    assert_eq!(
        (last.done, last.total, last.bytes_done, last.bytes_total),
        (5, 5, bytes_total, bytes_total)
    );

    let new_ids = ids(&v);
    assert_eq!(new_ids.len(), 5);
    assert!(new_ids.is_disjoint(&old_ids));
    assert_eq!(
        blobs(&path),
        new_ids,
        "attachments/ holds exactly the referenced blobs"
    );
    assert!(!q.exists(), "quarantined copy of an old id deleted");
    assert_eq!(fs::read_dir(&qdir).unwrap().count(), 0);

    // Every attachment reads back byte-identical under its new id, from a fresh session with
    // the new password only.
    let mut o = open(&path);
    assert!(o.unlock(&pw()).is_err());
    o.unlock(&pw2()).unwrap();
    let vault = o.vault().unwrap();
    for (it, name, bytes) in &contents {
        let r = vault
            .get(*it)
            .unwrap()
            .attachments
            .iter()
            .find(|r| r.name == *name)
            .unwrap()
            .clone();
        assert!(new_ids.contains(&r.id));
        assert_eq!(&read_att(&o, *it, r.id), bytes, "{name}");
        if *it == iconic {
            let icon = vault.get(iconic).unwrap().icon.clone().unwrap();
            assert_eq!(icon.value, r.id.to_string());
        }
    }
    assert!(
        vault.get(trashed).unwrap().is_deleted(),
        "still in Recently Deleted"
    );

    // The pre-rotation file plus the old password opens no new blob.
    let old_vault = LockedVault::parse(&pre_file)
        .unwrap()
        .unlock(&pw())
        .unwrap();
    for (_, old_ref) in old_vault.attachment_refs() {
        for id in &new_ids {
            let mut forged = old_ref.clone();
            forged.id = *id;
            let blob = fs::File::open(
                path.join("attachments")
                    .join(attachment::blob_file_name(*id)),
            )
            .unwrap();
            assert!(
                attachment::open(old_vault.vault_id(), &forged, blob, std::io::sink()).is_err()
            );
        }
    }
}

fn three(v: &mut SyncedVault) -> (Uuid, Vec<Uuid>) {
    let it = item(v, "files");
    let ids = (0..3)
        .map(|n| attach(v, it, &format!("f{n}"), &data(1000 + n, n as u8)))
        .collect();
    v.save().unwrap();
    (it, ids)
}

fn no_tmp(path: &Path) {
    let tmp: Vec<String> = fs::read_dir(path.join("attachments"))
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.starts_with('.'))
        .collect();
    assert!(tmp.is_empty(), "{tmp:?}");
}

#[test]
fn cancel_at_any_blob_changes_nothing() {
    for at in 0..=3 {
        let (_dir, path, mut v) = setup();
        let (it, old) = three(&mut v);
        let before = disk(&path);
        let out = v
            .rotate_key(&pw(), None, None, wall_ms(), &mut |p| {
                if p.done == at {
                    ResealControl::Cancel
                } else {
                    ResealControl::Continue
                }
            })
            .unwrap();
        assert_eq!(out, RotateOutcome::Cancelled);
        assert_eq!(disk(&path), before, "cancel at {at}");
        no_tmp(&path);
        assert_eq!(ids(&v), old.iter().copied().collect());
        assert!(!v.is_dirty());
        for (n, id) in old.iter().enumerate() {
            assert_eq!(read_att(&v, it, *id), data(1000 + n, n as u8));
        }
    }
}

/// Reports one chosen path as evicted.
#[derive(Default)]
struct Evict(Mutex<Option<PathBuf>>);

impl CloudHooks for Evict {
    fn is_evicted(&self, path: &Path) -> bool {
        self.0.lock().unwrap().as_deref() == Some(path)
    }
    fn ensure_downloaded(&self, path: &Path, _t: Duration) -> Result<(), CloudError> {
        if self.is_evicted(path) {
            Err(CloudError::Timeout)
        } else {
            Ok(())
        }
    }
    fn pin(&self, _path: &Path) {}
}

#[test]
fn unavailable_blobs_refuse_the_rotation_and_write_nothing() {
    let hooks = Arc::new(Evict::default());
    let (_dir, path, mut v) = setup_with(hooks.clone());
    let (it, old) = three(&mut v);
    *hooks.0.lock().unwrap() = Some(
        path.join("attachments")
            .join(attachment::blob_file_name(old[1])),
    );
    fs::remove_file(
        path.join("attachments")
            .join(attachment::blob_file_name(old[2])),
    )
    .unwrap();
    let before = disk(&path);
    match go(&mut v, Some(&pw2())) {
        Err(SyncError::AttachmentsUnavailable(list)) => {
            let got: BTreeSet<_> = list.into_iter().collect();
            assert_eq!(got, BTreeSet::from([(it, old[1]), (it, old[2])]));
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(disk(&path), before);
    open(&path).unlock(&pw()).unwrap();
}

#[test]
fn a_tampered_old_blob_aborts_cleanly() {
    let (_dir, path, mut v) = setup();
    let (_it, old) = three(&mut v);
    let p = path
        .join("attachments")
        .join(attachment::blob_file_name(old[1]));
    let mut bytes = fs::read(&p).unwrap();
    let n = bytes.len();
    bytes[n / 2] ^= 1;
    fs::write(&p, bytes).unwrap();
    let before = disk(&path);
    assert!(matches!(go(&mut v, None), Err(SyncError::AttachmentTampered(id)) if id == old[1]));
    assert_eq!(disk(&path), before);
    no_tmp(&path);
    assert_eq!(ids(&v), old.iter().copied().collect());
}

/// The phase-3 save fails after the switch (the package becomes read-only right before the
/// primary write): memory is put back, the new blobs are gone, saving works afterwards.
#[test]
fn a_failing_save_after_the_switch_restores_memory_and_removes_new_blobs() {
    let (_dir, path, mut v) = setup();
    let (it, old) = three(&mut v);
    let before = disk(&path);
    let p = path.clone();
    before_next_primary_write_for_tests(move || {
        fs::set_permissions(&p, fs::Permissions::from_mode(0o500)).unwrap();
    });
    let r = go(&mut v, Some(&pw2()));
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(r.is_err(), "{r:?}");
    assert_eq!(ids(&v), old.iter().copied().collect());
    assert_eq!(blobs(&path), old.iter().copied().collect());
    assert_eq!(disk(&path), before);
    for (n, id) in old.iter().enumerate() {
        assert_eq!(read_att(&v, it, *id), data(1000 + n, n as u8));
    }
    item(&mut v, "after");
    v.save().unwrap();
    let mut o = open(&path);
    o.unlock(&pw()).unwrap();
    assert_eq!(o.vault().unwrap().items().count(), 2);
}

/// Another device on the same folder sees `KeyRotatedOnDisk`, re-unlocks with the (kept)
/// password and reads the new references.
#[test]
fn a_second_device_re_unlocks_and_reads_the_new_blobs() {
    let (_dir, path, mut a) = setup();
    let (it, _old) = three(&mut a);
    let mut b = SyncedVault::open(&path, Uuid::from_u128(0xB2), Arc::new(NoopHooks)).unwrap();
    b.unlock(&pw()).unwrap();
    go(&mut a, None).unwrap();
    let rx = b.subscribe();
    let now = wall_ms();
    b.edit(|vault| vault.insert(Item::new("from b", Uuid::nil(), now), now))
        .unwrap();
    assert!(matches!(b.save(), Err(SyncError::KeyMismatch)));
    assert!(rx.try_iter().any(|e| e == SyncEvent::KeyRotatedOnDisk));
    b.unlock(&pw()).unwrap();
    assert_eq!(ids(&b), ids(&a));
    for (n, id) in ids(&a).iter().enumerate() {
        let r = b
            .vault()
            .unwrap()
            .get(it)
            .unwrap()
            .attachment(*id)
            .unwrap()
            .clone();
        let expect = data(
            1000 + r.name[1..].parse::<usize>().unwrap(),
            r.name[1..].parse::<u8>().unwrap(),
        );
        assert_eq!(read_att(&b, it, *id), expect, "{n}");
    }
    b.save().unwrap();
}

/// A peer's file that lands (outside the lock, as a sync client delivers it) during the
/// re-seal is merged with the old key before the switch: its edit survives the rotation.
#[test]
fn a_peer_edit_during_the_reseal_is_merged_not_lost() {
    let (_dir, path, mut a) = setup();
    three(&mut a);
    let f0 = fs::read(path.join(VAULT_FILE_NAME)).unwrap();
    let mut b = SyncedVault::open(&path, Uuid::from_u128(0xB2), Arc::new(NoopHooks)).unwrap();
    b.unlock(&pw()).unwrap();
    let now = wall_ms();
    b.edit(|vault| vault.insert(Item::new("peer", Uuid::nil(), now), now))
        .unwrap();
    b.save().unwrap();
    let f1 = fs::read(path.join(VAULT_FILE_NAME)).unwrap();
    fs::write(path.join(VAULT_FILE_NAME), &f0).unwrap();
    let file = path.join(VAULT_FILE_NAME);
    let mut delivered = false;
    a.rotate_key(&pw(), None, None, wall_ms(), &mut |_| {
        if !std::mem::replace(&mut delivered, true) {
            fs::write(&file, &f1).unwrap();
        }
        ResealControl::Continue
    })
    .unwrap();
    let mut o = open(&path);
    o.unlock(&pw()).unwrap();
    assert!(o.vault().unwrap().items().any(|i| i.title == "peer"));
}

/// ... but a peer file that changes the references aborts the rotation (new blobs deleted,
/// key unchanged, the peer's attachment merged in); a retry re-seals it too.
#[test]
fn a_peer_attachment_during_the_reseal_aborts_and_a_retry_succeeds() {
    let (_dir, path, mut a) = setup();
    let (it, _) = three(&mut a);
    let f0 = fs::read(path.join(VAULT_FILE_NAME)).unwrap();
    let mut b = SyncedVault::open(&path, Uuid::from_u128(0xB2), Arc::new(NoopHooks)).unwrap();
    b.unlock(&pw()).unwrap();
    let peer = attach(&mut b, it, "peer.bin", b"from b");
    b.save().unwrap();
    let f1 = fs::read(path.join(VAULT_FILE_NAME)).unwrap();
    fs::write(path.join(VAULT_FILE_NAME), &f0).unwrap();
    let blobs_before = blobs(&path);
    let file = path.join(VAULT_FILE_NAME);
    let mut delivered = false;
    let r = a.rotate_key(&pw(), None, None, wall_ms(), &mut |_| {
        if !std::mem::replace(&mut delivered, true) {
            fs::write(&file, &f1).unwrap();
        }
        ResealControl::Continue
    });
    assert!(
        matches!(r, Err(SyncError::PrimaryChangedDuringSave(_))),
        "{r:?}"
    );
    assert_eq!(blobs(&path), blobs_before, "new blobs deleted");
    assert!(
        ids(&a).contains(&peer),
        "the peer's attachment was merged in"
    );
    open(&path).unlock(&pw()).unwrap();

    assert!(matches!(
        go(&mut a, None).unwrap(),
        RotateOutcome::Rotated {
            resealed: 4,
            old_blobs_left: 0,
            durable: true
        }
    ));
    assert_eq!(blobs(&path), ids(&a));
    let new_peer = a
        .vault()
        .unwrap()
        .get(it)
        .unwrap()
        .attachments
        .iter()
        .find(|r| r.name == "peer.bin")
        .unwrap()
        .id;
    assert_eq!(read_att(&a, it, new_peer), b"from b");
}

// ---- review follow-up ----

/// Our edit X was saved in phase 1; the sync client then delivers a peer file written before
/// X that adds an attachment. The rotation aborts, memory holds X the disk lacks, so the
/// vault stays dirty and the next save writes X.
#[test]
fn an_aborted_rotation_keeps_our_edit_owed_to_a_save() {
    let (_dir, path, mut a) = setup();
    let (it, _) = three(&mut a);
    let f0 = fs::read(path.join(VAULT_FILE_NAME)).unwrap();
    let mut b = SyncedVault::open(&path, Uuid::from_u128(0xB2), Arc::new(NoopHooks)).unwrap();
    b.unlock(&pw()).unwrap();
    attach(&mut b, it, "peer.bin", b"from b");
    b.save().unwrap();
    let f_b = fs::read(path.join(VAULT_FILE_NAME)).unwrap();
    fs::write(path.join(VAULT_FILE_NAME), &f0).unwrap();
    item(&mut a, "X");
    let file = path.join(VAULT_FILE_NAME);
    let mut delivered = false;
    let r = a.rotate_key(&pw(), None, None, wall_ms(), &mut |_| {
        if !std::mem::replace(&mut delivered, true) {
            fs::write(&file, &f_b).unwrap();
        }
        ResealControl::Continue
    });
    assert!(
        matches!(r, Err(SyncError::PrimaryChangedDuringSave(_))),
        "{r:?}"
    );
    assert!(a.is_dirty(), "memory holds X, the disk does not");
    a.save().unwrap();
    let mut o = open(&path);
    o.unlock(&pw()).unwrap();
    let titles: Vec<String> = o
        .vault()
        .unwrap()
        .items()
        .map(|i| i.title.clone())
        .collect();
    assert!(titles.contains(&"X".to_owned()), "{titles:?}");
    assert_eq!(ids(&o).len(), 4);
}

/// `attachments/` swapped for a symlink during the re-seal: the check before the switch
/// refuses, nothing switches, and nothing is deleted through the link.
#[test]
fn a_symlinked_attachments_folder_aborts_before_the_switch() {
    let (dir, path, mut a) = setup();
    let (_it, old) = three(&mut a);
    let file_before = fs::read(path.join(VAULT_FILE_NAME)).unwrap();
    let real = path.join("attachments");
    let moved = dir.path().join("elsewhere");
    let mut swapped = false;
    let r = a.rotate_key(&pw(), None, None, wall_ms(), &mut |_| {
        if !std::mem::replace(&mut swapped, true) {
            fs::rename(&real, &moved).unwrap();
            std::os::unix::fs::symlink(&moved, &real).unwrap();
        }
        ResealControl::Continue
    });
    assert!(matches!(r, Err(SyncError::UnsafePackageDir(_))), "{r:?}");
    assert_eq!(ids(&a), old.iter().copied().collect());
    assert_eq!(fs::read(path.join(VAULT_FILE_NAME)).unwrap(), file_before);
    for id in &old {
        assert!(
            moved.join(attachment::blob_file_name(*id)).exists(),
            "old blob kept"
        );
    }
}

/// `orphaned/` becomes a symlink after the pre-switch check (during the switch save): the
/// quarantine is not touched through it and every old blob is reported as left.
#[test]
fn a_symlinked_quarantine_skips_its_deletes_and_reports_them() {
    let (_dir, path, mut a) = setup();
    let (_it, old) = three(&mut a);
    let outside = tempfile::tempdir().unwrap();
    let decoy = outside.path().join(attachment::blob_file_name(old[0]));
    fs::write(&decoy, b"outside").unwrap();
    let q = path.join("attachments").join(QUARANTINE_DIR_NAME);
    let target = outside.path().to_owned();
    before_next_primary_write_for_tests(move || {
        let _ = fs::remove_dir(&q);
        std::os::unix::fs::symlink(&target, &q).unwrap();
    });
    match go(&mut a, None).unwrap() {
        RotateOutcome::Rotated {
            old_blobs_left,
            durable,
            ..
        } => {
            assert_eq!(old_blobs_left, 3);
            assert!(durable);
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(fs::read(&decoy).unwrap(), b"outside");
}

/// The rotated file was renamed into place but its directory fsync failed: `durable: false`,
/// every old blob kept, the vault reads with its new references.
#[test]
fn a_rotation_not_confirmed_durable_keeps_the_old_blobs() {
    let (_dir, path, mut a) = setup();
    let (it, old) = three(&mut a);
    before_next_primary_write_for_tests(|| vault_sync::fail_next_dir_syncs_for_tests(1));
    let rx = a.subscribe();
    match go(&mut a, None).unwrap() {
        RotateOutcome::Rotated {
            resealed,
            old_blobs_left,
            durable,
        } => assert_eq!((resealed, old_blobs_left, durable), (3, 3, false)),
        other => panic!("{other:?}"),
    }
    assert!(rx.try_iter().any(|e| matches!(e, SyncEvent::Error(_))));
    for id in &old {
        assert!(
            path.join("attachments")
                .join(attachment::blob_file_name(*id))
                .exists()
        );
    }
    let new = ids(&a);
    assert!(new.is_disjoint(&old.iter().copied().collect()));
    let mut o = open(&path);
    o.unlock(&pw()).unwrap();
    assert_eq!(ids(&o), new);
    for id in &new {
        let r = o
            .vault()
            .unwrap()
            .get(it)
            .unwrap()
            .attachment(*id)
            .unwrap()
            .clone();
        let n: usize = r.name[1..].parse().unwrap();
        assert_eq!(read_att(&o, it, *id), data(1000 + n, n as u8));
    }
}

/// One blob referenced by two items: each reference gets its own new blob, the old one goes.
#[test]
fn a_blob_shared_by_two_items_is_resealed_for_each() {
    let (_dir, path, mut a) = setup();
    let first = item(&mut a, "first");
    let second = item(&mut a, "second");
    let shared = attach(&mut a, first, "shared.bin", &data(4000, 9));
    let r = a
        .vault()
        .unwrap()
        .get(first)
        .unwrap()
        .attachment(shared)
        .unwrap()
        .clone();
    let now = wall_ms();
    a.edit(|vault| vault.add_attachment_ref(second, r, now))
        .unwrap()
        .unwrap();
    a.save().unwrap();
    assert!(matches!(
        go(&mut a, None).unwrap(),
        RotateOutcome::Rotated {
            resealed: 2,
            old_blobs_left: 0,
            durable: true
        }
    ));
    let new = ids(&a);
    assert_eq!(new.len(), 2);
    assert!(!new.contains(&shared));
    assert_eq!(blobs(&path), new);
    for it in [first, second] {
        let id = a.vault().unwrap().get(it).unwrap().attachments[0].id;
        assert_eq!(read_att(&a, it, id), data(4000, 9));
    }
}

/// Quarantined copies of an id that was never ours to rotate stay.
#[test]
fn quarantined_copies_of_other_ids_survive() {
    let (_dir, path, mut a) = setup();
    three(&mut a);
    let q = path.join("attachments").join(QUARANTINE_DIR_NAME);
    fs::create_dir_all(&q).unwrap();
    let other = Uuid::new_v4();
    let keep = [
        q.join(attachment::blob_file_name(other)),
        q.join(format!("{}.2", attachment::blob_file_name(other))),
    ];
    for k in &keep {
        fs::write(k, b"someone else's").unwrap();
    }
    go(&mut a, None).unwrap();
    for k in &keep {
        assert!(k.exists(), "{}", k.display());
    }
}
