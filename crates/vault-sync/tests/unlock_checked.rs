//! `unlock_with_kek_checked` (owner decision 2026-12-04, 04 §2 "Authenticated policy
//! entry"): the caller's check sees exactly the vault the Touch ID unlock opened, before
//! anything is merged, written, cleaned up or announced; a refusal leaves the session locked
//! as a failed unlock does.

use std::cell::RefCell;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use crossbeam_channel::Receiver;
use tempfile::TempDir;
use vault_core::{Item, KdfParams, SecretString, SecretVec, UnlockedVault, Uuid};
use vault_sync::{LockOutcome, NoopHooks, SyncError, SyncEvent, SyncedVault, VAULT_FILE_NAME};

const DEV: Uuid = Uuid::from_u128(0xA);
const COPY: &str = "vault (Mac's conflicted copy 2026-12-05).bin";

fn pw() -> SecretString {
    SecretString::new("correct horse battery staple".to_owned())
}

fn kek() -> SecretVec<u8> {
    SecretVec::new(vec![7u8; 32])
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

fn bin(pkg: &Path) -> PathBuf {
    pkg.join(VAULT_FILE_NAME)
}

fn replace(path: &Path, bytes: &[u8]) {
    let tmp = path.with_extension("provider-tmp");
    fs::write(&tmp, bytes).unwrap();
    fs::rename(&tmp, path).unwrap();
}

fn insert(v: &mut SyncedVault, title: &str) {
    let now = now_ms();
    v.edit(|u| u.insert(Item::new(title, Uuid::nil(), now), now))
        .unwrap();
}

fn titles(v: &UnlockedVault) -> Vec<String> {
    let mut t: Vec<String> = v.items().map(|i| i.title.clone()).collect();
    t.sort();
    t
}

/// A vault holding "bank" with a Touch ID slot, saved, locked. Returns the slot id.
fn setup() -> (TempDir, PathBuf, SyncedVault, Uuid) {
    let dir = tempfile::tempdir().unwrap();
    let pkg = dir.path().join("test.vault");
    let mut v = SyncedVault::create(
        &pkg,
        &pw(),
        KdfParams::for_tests(),
        DEV,
        Arc::new(NoopHooks),
    )
    .unwrap();
    v.set_backups_dir(Some(dir.path().join("local")));
    insert(&mut v, "bank");
    let slot = v.edit(|u| u.add_enclave_slot(&kek(), now_ms())).unwrap();
    v.save().unwrap();
    assert!(matches!(v.lock(), LockOutcome::Clean));
    (dir, pkg, v, slot)
}

fn announced(events: &Receiver<SyncEvent>) -> Vec<SyncEvent> {
    events
        .try_iter()
        .filter(|e| {
            matches!(
                e,
                SyncEvent::Merged(_)
                    | SyncEvent::ConflictAbsorbed { .. }
                    | SyncEvent::BackupTaken(_)
                    | SyncEvent::CorruptOnDisk
            )
        })
        .collect()
}

/// A provider's conflicted copy holding "from copy" is queued while locked. A refused check
/// changes nothing (disk bytes, the copy, dirty, no announcing event); the accepted check
/// that follows sees the vault before the copy is merged, and the copy is merged after it.
#[test]
fn refused_check_changes_nothing_and_the_copy_merges_only_after_acceptance() {
    let (_dir, pkg, mut v, slot) = setup();
    let ours = fs::read(bin(&pkg)).unwrap();
    // The copy: this vault plus one item, written by a second handle, then the primary put back.
    let mut b = SyncedVault::open(&pkg, Uuid::from_u128(0xB), Arc::new(NoopHooks)).unwrap();
    b.unlock(&pw()).unwrap();
    insert(&mut b, "from copy");
    b.save().unwrap();
    drop(b);
    fs::copy(bin(&pkg), pkg.join(COPY)).unwrap();
    replace(&bin(&pkg), &ours);
    v.start_watching().unwrap();
    v.poll(); // queues the copy until unlock
    let events = v.subscribe();

    let seen = RefCell::new(Vec::new());
    let e = v
        .unlock_with_kek_checked(slot, &kek(), |opened| {
            seen.borrow_mut().push(titles(opened));
            false
        })
        .unwrap_err();
    assert!(matches!(e, SyncError::UnlockRefused), "{e:?}");
    assert_eq!(*seen.borrow(), [vec!["bank".to_owned()]]);
    assert!(v.vault().is_none() && !v.is_dirty());
    assert_eq!(fs::read(bin(&pkg)).unwrap(), ours);
    assert!(pkg.join(COPY).exists());
    assert!(announced(&events).is_empty());

    v.unlock_with_kek_checked(slot, &kek(), |opened| {
        seen.borrow_mut().push(titles(opened));
        true
    })
    .unwrap();
    assert_eq!(seen.borrow()[1], ["bank"], "checked before the merge");
    assert_eq!(titles(v.vault().unwrap()), ["bank", "from copy"]);
    assert!(
        !pkg.join(COPY).exists(),
        "merged and deleted after the check"
    );
    assert!(
        announced(&events)
            .iter()
            .any(|e| matches!(e, SyncEvent::ConflictAbsorbed { .. }))
    );
}

/// A tampered file with a verified copy: the check gets the verified copy. Refused: the
/// session keeps that copy as its fallback (no `CorruptOnDisk`, the file not rewritten); a
/// later accepted unlock opens it and marks the file for rewrite, as `unlock_with_kek` does.
#[test]
fn fallback_case_checks_the_verified_copy() {
    let (_dir, pkg, mut v, slot) = setup();
    let mut bytes = fs::read(bin(&pkg)).unwrap();
    let n = bytes.len();
    bytes[n - 20] ^= 1;
    replace(&bin(&pkg), &bytes);
    let events = v.subscribe();

    let seen = RefCell::new(Vec::new());
    let e = v
        .unlock_with_kek_checked(slot, &kek(), |opened| {
            seen.borrow_mut().push(titles(opened));
            false
        })
        .unwrap_err();
    assert!(matches!(e, SyncError::UnlockRefused), "{e:?}");
    assert_eq!(*seen.borrow(), [vec!["bank".to_owned()]]);
    assert!(v.vault().is_none() && !v.is_dirty());
    assert_eq!(fs::read(bin(&pkg)).unwrap(), bytes);
    assert!(announced(&events).is_empty());

    v.unlock_with_kek(slot, &kek()).unwrap();
    assert_eq!(titles(v.vault().unwrap()), ["bank"]);
    assert!(
        announced(&events)
            .iter()
            .any(|e| matches!(e, SyncEvent::CorruptOnDisk))
    );
    assert!(
        v.is_dirty(),
        "the tampered file is rewritten on the next save"
    );
    v.save().unwrap();
    assert_ne!(fs::read(bin(&pkg)).unwrap(), bytes);
}

/// While already unlocked, the check sees the on-disk vault the credential opened; a refusal
/// leaves the session as it is.
#[test]
fn already_unlocked_check_refuses_without_change() {
    let (_dir, _pkg, mut v, slot) = setup();
    v.unlock_with_kek(slot, &kek()).unwrap();
    insert(&mut v, "unsaved");
    let e = v
        .unlock_with_kek_checked(slot, &kek(), |_| false)
        .unwrap_err();
    assert!(matches!(e, SyncError::UnlockRefused), "{e:?}");
    assert!(v.is_dirty());
    assert_eq!(titles(v.vault().unwrap()), ["bank", "unsaved"]);
}
