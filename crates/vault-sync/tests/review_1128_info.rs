//! Security review 2026-11-28 informational findings: I-15 (a changed file that the password
//! no longer opens is told apart from a wrong password), I-18 (bounded attachment checks),
//! I-19 (evicted snapshots have their own listing state).

use std::collections::HashSet;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tempfile::TempDir;
use vault_core::format::Slot;
use vault_core::{Item, KdfParams, LockedVault, SecretString, UnlockedVault, Uuid, VaultError};
use vault_sync::{
    BackupState, CloudError, CloudHooks, LockOutcome, NoopHooks, SyncError, SyncedVault,
    VAULT_FILE_NAME,
};

const DEV: Uuid = Uuid::from_u128(0x15);
const DAY_SECS: u64 = 24 * 60 * 60;

fn pw() -> SecretString {
    SecretString::new("correct horse battery staple".to_owned())
}

fn wrong() -> SecretString {
    SecretString::new("not the password".to_owned())
}

fn bin(package: &Path) -> PathBuf {
    package.join(VAULT_FILE_NAME)
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn setup() -> (TempDir, PathBuf, SyncedVault) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("test.vault");
    let mut v = SyncedVault::create(
        &path,
        &pw(),
        KdfParams::for_tests(),
        DEV,
        Arc::new(NoopHooks),
    )
    .unwrap();
    let now = now_secs() * 1000;
    v.edit(|vault| vault.insert(Item::new("mail", Uuid::nil(), now), now))
        .unwrap();
    v.save().unwrap();
    (dir, path, v)
}

// ---- I-15 ----

/// Flip one bit of the first occurrence of `needle` in `bytes`.
fn flip_in(bytes: &mut [u8], needle: &[u8]) {
    let at = bytes
        .windows(needle.len())
        .position(|w| w == needle)
        .expect("field bytes present in the file");
    bytes[at + needle.len() / 2] ^= 0x01;
}

fn edit_header(bytes: &[u8], how: &str) -> Vec<u8> {
    let header = LockedVault::parse(bytes).unwrap().header().clone();
    let Slot::Key(slot) = &header.slots[0] else {
        panic!("first slot is a key slot");
    };
    let mut out = bytes.to_vec();
    match how {
        "salt" => flip_in(&mut out, &header.kdf.salt),
        "nonce" => flip_in(&mut out, &slot.nonce[..]),
        "wrapped" => flip_in(&mut out, &slot.wrapped_key),
        "vault id" => flip_in(&mut out, header.vault_id.as_bytes()),
        "relabel" => {
            let v = u16::from_be_bytes([out[4], out[5]]) - 1;
            out[4..6].copy_from_slice(&v.to_be_bytes());
        }
        _ => unreachable!(),
    }
    out
}

/// After a verified unlock and lock, each header edit: the right password gets
/// `FileChangedSinceVerified`, a wrong one `WrongPassword`; nothing changes; a fresh handle
/// gets `WrongPassword`.
#[test]
fn i15_header_edits_are_reported_as_a_changed_file() {
    for how in ["salt", "nonce", "wrapped", "relabel"] {
        let (_dir, path, mut v) = setup();
        assert!(matches!(v.lock(), LockOutcome::Clean));
        let edited = edit_header(&fs::read(bin(&path)).unwrap(), how);
        fs::write(bin(&path), &edited).unwrap();

        let r = v.unlock(&pw());
        assert!(
            matches!(&r, Err(SyncError::FileChangedSinceVerified(p)) if p == &bin(&path)),
            "{how}: {r:?}"
        );
        assert!(
            r.unwrap_err()
                .to_string()
                .contains("has changed since it was last opened here"),
            "{how}"
        );
        assert!(
            matches!(
                v.unlock(&wrong()),
                Err(SyncError::Vault(VaultError::WrongPassword))
            ),
            "{how}"
        );
        assert!(
            v.vault().is_none() && !v.is_dirty(),
            "{how}: still locked, clean"
        );
        assert_eq!(
            fs::read(bin(&path)).unwrap(),
            edited,
            "{how}: file untouched"
        );
        // Again: still the same answer (nothing was adopted or marked).
        assert!(matches!(
            v.unlock(&pw()),
            Err(SyncError::FileChangedSinceVerified(_))
        ));

        // A fresh handle has verified nothing.
        if let Ok(mut fresh) = SyncedVault::open(&path, DEV, Arc::new(NoopHooks)) {
            let r = fresh.unlock(&pw());
            assert!(
                matches!(r, Err(SyncError::Vault(VaultError::WrongPassword))),
                "{how}: fresh {r:?}"
            );
        }
    }
}

/// A vault-id edit is caught before the password: the file holds "another vault", so this
/// handle opens the copy it verified with saving blocked (as before I-15); a fresh handle,
/// which has no verified copy, gets `WrongPassword`.
#[test]
fn i15_a_vault_id_edit_is_a_foreign_vault_for_a_verified_handle() {
    let (_dir, path, mut v) = setup();
    assert!(matches!(v.lock(), LockOutcome::Clean));
    let edited = edit_header(&fs::read(bin(&path)).unwrap(), "vault id");
    fs::write(bin(&path), &edited).unwrap();
    v.unlock(&pw()).unwrap();
    assert_eq!(
        v.save_blocked(),
        Some(vault_sync::SaveBlocked::ForeignVault)
    );
    assert_eq!(fs::read(bin(&path)).unwrap(), edited);
    let mut fresh = SyncedVault::open(&path, DEV, Arc::new(NoopHooks)).unwrap();
    assert!(matches!(
        fresh.unlock(&pw()),
        Err(SyncError::Vault(VaultError::WrongPassword))
    ));
}

/// A password changed on another device looks the same to this handle: the old password is
/// right for the copy it verified, not for the new file. The new password unlocks.
#[test]
fn i15_a_password_changed_elsewhere_is_also_a_changed_file() {
    let (_dir, path, mut a) = setup();
    let mut b = SyncedVault::open(&path, Uuid::from_u128(0xB), Arc::new(NoopHooks)).unwrap();
    b.unlock(&pw()).unwrap();
    let new = SecretString::new("brand new".to_owned());
    let now = now_secs() * 1000;
    b.edit(|vault| {
        vault
            .change_password(&pw(), &new, KdfParams::for_tests(), now)
            .unwrap()
    })
    .unwrap();
    b.save().unwrap();
    assert!(matches!(a.lock(), LockOutcome::Clean));
    assert!(matches!(
        a.unlock(&pw()),
        Err(SyncError::FileChangedSinceVerified(_))
    ));
    a.unlock(&new).unwrap();
}

// ---- I-19 ----

/// Evicts every path in the set; counts downloads asked for them.
#[derive(Default)]
struct Evict {
    paths: Mutex<HashSet<PathBuf>>,
    downloads: AtomicUsize,
}

impl CloudHooks for Evict {
    fn is_evicted(&self, path: &Path) -> bool {
        self.paths.lock().unwrap().contains(path)
    }
    fn ensure_downloaded(&self, path: &Path, _t: Duration) -> Result<(), CloudError> {
        if self.is_evicted(path) {
            self.downloads.fetch_add(1, Ordering::SeqCst);
            return Err(CloudError::Timeout);
        }
        Ok(())
    }
    fn pin(&self, _path: &Path) {}
}

/// `YYYY-MM-DDTHH-MM-SSZ` for unix seconds.
fn stamp(secs: u64) -> String {
    let z = (secs / DAY_SECS) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    let sod = secs % DAY_SECS;
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}-{:02}-{:02}Z",
        sod / 3600,
        sod % 3600 / 60,
        sod % 60
    )
}

/// Two genuine snapshots on each of four past days (06:00 and 12:00); the two older days'
/// snapshots are evicted. Listing: the evicted ones read `NotDownloaded`, nothing downloaded.
/// Retention: the local days prune as before (12:00 holds, 06:00 goes); evicted ones stay.
#[test]
fn i19_evicted_snapshots_have_their_own_state_and_local_retention_is_unchanged() {
    let hooks = Arc::new(Evict::default());
    let today = now_secs() / DAY_SECS * DAY_SECS;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("test.vault");
    fs::create_dir(&path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    let vault = UnlockedVault::create_with_created_at(
        &pw(),
        KdfParams::for_tests(),
        DEV,
        today - 10 * DAY_SECS,
    );
    fs::write(bin(&path), vault.serialize()).unwrap();
    let mut v = SyncedVault::open(&path, DEV, hooks.clone()).unwrap();
    v.unlock(&pw()).unwrap();
    let mut genuine = Vec::new();
    for days_ago in [5u64, 4, 3, 2] {
        for hour in [6u64, 12] {
            let at = today - days_ago * DAY_SECS + hour * 3600;
            v.edit(|vault| {
                vault.insert(
                    Item::new(format!("{days_ago}-{hour}"), Uuid::nil(), at * 1000),
                    at * 1000,
                )
            })
            .unwrap();
            v.save().unwrap();
            let p = path
                .join("backups")
                .join(format!("test-{}.vault.bin", stamp(at)));
            fs::write(&p, fs::read(bin(&path)).unwrap()).unwrap();
            genuine.push(p);
        }
    }
    let evicted: Vec<PathBuf> = genuine[..4].to_vec();
    hooks.paths.lock().unwrap().extend(evicted.iter().cloned());

    let listed = v.backups().unwrap();
    for p in &genuine {
        let info = listed.iter().find(|b| &b.path == p).unwrap();
        let want = if evicted.contains(p) {
            BackupState::NotDownloaded
        } else {
            BackupState::Validated
        };
        assert_eq!(v.backup_state(info), want, "{}", p.display());
        assert_eq!(info.validated, want == BackupState::Validated);
    }
    assert_eq!(
        hooks.downloads.load(Ordering::SeqCst),
        0,
        "listing downloads nothing"
    );

    let now = now_secs() * 1000;
    v.edit(|vault| vault.insert(Item::new("today", Uuid::nil(), now), now))
        .unwrap();
    v.save().unwrap();
    v.backup_now().unwrap(); // a snapshot, then retention
    let kept: Vec<bool> = genuine.iter().map(|p| p.exists()).collect();
    assert_eq!(kept, [true, true, true, true, false, true, false, true]);
    assert_eq!(
        hooks.downloads.load(Ordering::SeqCst),
        0,
        "retention downloads nothing"
    );

    // An entry that is neither validated nor evicted is Unknown.
    let junk = path
        .join("backups")
        .join("test-2020-01-01T00-00-00Z.vault.bin");
    fs::write(&junk, b"junk").unwrap();
    let info = v
        .backups()
        .unwrap()
        .into_iter()
        .find(|b| b.path == junk)
        .unwrap();
    assert_eq!(v.backup_state(&info), BackupState::Unknown);

    // A restore of an evicted snapshot asks the provider for it like any read.
    let r = v.restore_from(&evicted[0], &pw());
    assert!(r.is_err());
    assert!(hooks.downloads.load(Ordering::SeqCst) >= 1);
}

// ---- I-18 ----

/// `attachment_state` of a blob absent in place never lists `attachments/orphaned/` (counted
/// through the crate's quarantine-listing test hook); the rescue in `open_attachment` does.
#[test]
fn i18_attachment_state_of_a_missing_blob_does_not_list_the_quarantine() {
    let (_dir, path, mut v) = setup();
    let item = v.vault().unwrap().items().next().unwrap().id;
    let id = v
        .add_attachment(item, "a.bin", &b"payload"[..], 7, now_secs() * 1000)
        .unwrap();
    v.save().unwrap();
    let q = path
        .join("attachments")
        .join(vault_sync::QUARANTINE_DIR_NAME);
    fs::create_dir_all(&q).unwrap();
    for n in 0..2_000 {
        fs::write(q.join(format!("{:032x}.bin", n + 1)), b"").unwrap();
    }
    fs::remove_file(
        path.join("attachments")
            .join(vault_core::attachment::blob_file_name(id)),
    )
    .unwrap();
    let before = vault_sync::quarantine_listings_for_tests();
    for _ in 0..10 {
        assert_eq!(v.attachment_state(id), vault_sync::AttachmentState::Missing);
    }
    assert_eq!(vault_sync::quarantine_listings_for_tests(), before);
    // The seam does count: the rescue point lists the quarantine.
    let _ = v.open_attachment(item, id);
    assert!(vault_sync::quarantine_listings_for_tests() > before);
}
