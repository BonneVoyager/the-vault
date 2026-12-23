//! Security review 2026-11-28 informational findings: I-15 (a changed file that the password
//! no longer opens is told apart from a wrong password) and I-18 (bounded attachment checks).
//! I-19 (evicted backups) is gone with the local backups folder (2026-12-01).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use tempfile::TempDir;
use vault_core::format::Slot;
use vault_core::{Item, KdfParams, LockedVault, SecretString, Uuid, VaultError};
use vault_sync::{LockOutcome, NoopHooks, SyncError, SyncedVault, VAULT_FILE_NAME};

const DEV: Uuid = Uuid::from_u128(0x15);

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

/// After a verified unlock and lock, a header edit that looks like a password change (another
/// salt): the right password gets `FileChangedSinceVerified`, a wrong one `WrongPassword`;
/// nothing changes; a fresh handle gets `WrongPassword`. The edits that cannot be a change
/// made elsewhere (same slot ids and KDF) are tampering since L-47
/// (2026-12-04): see `i15_slot_edits_are_tampering_since_l47`.
#[test]
fn i15_header_edits_are_reported_as_a_changed_file() {
    {
        let how = "salt";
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

/// Security review 2026-12-04 L-47 rule 2: a slot nonce or wrapped-key edit under a verified
/// handle. A wrong password still gets `WrongPassword` and changes nothing; the right one
/// opens the verified copy (`CorruptOnDisk`) and the next save rewrites the file. A fresh
/// handle has verified nothing: `WrongPassword`. (The lower version label was a row here
/// until `MIN_FORMAT_VERSION = 5`: see `i15_a_lower_label_is_an_older_format_not_tampering`.)
#[test]
fn i15_slot_edits_are_tampering_since_l47() {
    for how in ["nonce", "wrapped"] {
        let (_dir, path, mut v) = setup();
        assert!(matches!(v.lock(), LockOutcome::Clean));
        let edited = edit_header(&fs::read(bin(&path)).unwrap(), how);
        fs::write(bin(&path), &edited).unwrap();

        if let Ok(mut fresh) = SyncedVault::open(&path, DEV, Arc::new(NoopHooks)) {
            let r = fresh.unlock(&pw());
            assert!(
                matches!(r, Err(SyncError::Vault(VaultError::WrongPassword))),
                "{how}: fresh {r:?}"
            );
        }
        let events = v.subscribe();
        assert!(
            matches!(
                v.unlock(&wrong()),
                Err(SyncError::Vault(VaultError::WrongPassword))
            ),
            "{how}"
        );
        assert!(v.vault().is_none(), "{how}");
        v.unlock(&pw()).unwrap();
        assert!(
            events
                .try_iter()
                .any(|e| matches!(e, vault_sync::SyncEvent::CorruptOnDisk)),
            "{how}"
        );
        assert!(v.is_dirty(), "{how}");
        v.save().unwrap();
        let rewritten = LockedVault::parse(&fs::read(bin(&path)).unwrap()).unwrap();
        rewritten.unlock(&pw()).unwrap();
    }
}

/// Package 7b: the former "relabel" row of `i15_slot_edits_are_tampering_since_l47`. A label
/// one below 5 is a file in a previous format, no longer tampering: a fresh handle cannot
/// open it (`UnsupportedVersion(4)`); the verified handle's wrong password is still wrong,
/// and the right one opens the verified copy with saving blocked (`OlderVersion(4)`), with no
/// `CorruptOnDisk`, nothing marked for a rewrite and the file never written. The old point
/// (the relabel cannot get the vault key rewritten under it) holds more strongly.
#[test]
fn i15_a_lower_label_is_an_older_format_not_tampering() {
    let (_dir, path, mut v) = setup();
    assert!(matches!(v.lock(), LockOutcome::Clean));
    let edited = edit_header(&fs::read(bin(&path)).unwrap(), "relabel");
    fs::write(bin(&path), &edited).unwrap();

    let r = SyncedVault::open(&path, DEV, Arc::new(NoopHooks));
    assert!(
        matches!(r, Err(SyncError::Vault(VaultError::UnsupportedVersion(4)))),
        "{:?}",
        r.map(|_| ())
    );
    let events = v.subscribe();
    assert!(matches!(
        v.unlock(&wrong()),
        Err(SyncError::Vault(VaultError::WrongPassword))
    ));
    assert!(v.vault().is_none());
    v.unlock(&pw()).unwrap();
    let seen: Vec<_> = events.try_iter().collect();
    assert!(
        !seen
            .iter()
            .any(|e| matches!(e, vault_sync::SyncEvent::CorruptOnDisk)),
        "{seen:?}"
    );
    assert!(!v.is_dirty());
    assert_eq!(
        v.save_blocked(),
        Some(vault_sync::SaveBlocked::OlderVersion(4))
    );
    assert!(matches!(
        v.save(),
        Err(SyncError::SaveBlocked(
            vault_sync::SaveBlocked::OlderVersion(4)
        ))
    ));
    assert_eq!(fs::read(bin(&path)).unwrap(), edited);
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
