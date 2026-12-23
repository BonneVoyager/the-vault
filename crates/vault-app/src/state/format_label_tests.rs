//! The file's format label as the unlock card reads it (I-27): Touch ID is offered only for
//! a file known to be at the current format, and the label is re-read when it may have
//! changed. Moved from `upgrade_tests.rs` (removal of formats 1 to 4, package 5).

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use gpui::{AppContext as _, Entity, TestAppContext};
use vault_core::{LockedVault, SecretString, SecretVec, Uuid};
use vault_sync::{DiskFormat, VAULT_FILE_NAME};

use super::*;
use crate::biometric::fake::{Call, FakeBiometrics};

/// The password of core's version 1 fixtures (vault-core/tests/fixtures.rs).
const PASSWORD: &str = "correct horse battery staple";

fn pw() -> SecretString {
    SecretString::new(PASSWORD.into())
}

/// A vault package at `dir/t.vault` holding `bytes`.
fn package(dir: &Path, bytes: &[u8]) -> PathBuf {
    let pkg = dir.join("t.vault");
    std::fs::create_dir_all(&pkg).unwrap();
    std::fs::write(pkg.join(VAULT_FILE_NAME), bytes).unwrap();
    pkg
}

fn version_on_disk(pkg: &Path) -> u16 {
    let bytes = std::fs::read(pkg.join(VAULT_FILE_NAME)).unwrap();
    LockedVault::parse(&bytes).unwrap().header().format_version
}

fn opened(pkg: PathBuf, cx: &mut TestAppContext) -> (Entity<AppState>, Arc<FakeBiometrics>) {
    let bio = FakeBiometrics::new();
    let state = cx.new(|_| AppState::new(Uuid::new_v4(), Vec::new(), false));
    state.update(cx, |s, cx| {
        s.set_biometrics(bio.clone());
        s.open_vault(pkg, cx);
    });
    cx.run_until_parked();
    (state, bio)
}

/// The committed format 5 fixture (`v5-from-v4-basic`, two items, the same password).
const V5_FROM_V4_BASIC: &[u8] =
    include_bytes!("../../../vault-core/tests/fixtures/v5-from-v4-basic.vault");

/// A vault file from the committed format 5 fixture [`V5_FROM_V4_BASIC`] with an enclave
/// slot for a fake KEK (a save keeps the version), the slot, and the unlocked vault that
/// seals a Touch ID entry for it.
fn touch_bytes(current: bool) -> (Vec<u8>, Uuid, vault_core::UnlockedVault) {
    let kek = SecretVec::new(vec![7u8; 32]);
    assert!(current, "only the format 5 fixture since package 5");
    let mut unlocked = LockedVault::parse(V5_FROM_V4_BASIC)
        .unwrap()
        .unlock(&pw())
        .unwrap();
    assert_eq!(unlocked.header().format_version, 5);
    let slot = unlocked.try_add_enclave_slot(&kek, 1_000).unwrap();
    (unlocked.serialize(), slot, unlocked)
}

/// This Mac's Touch ID setup for `slot`: the Keychain item and an entry sealed by `sealer`
/// as a password unlock just now would seal it.
fn arm_touch_id(
    state: &Entity<AppState>,
    bio: &FakeBiometrics,
    slot: Uuid,
    sealer: &vault_core::UnlockedVault,
    cx: &mut TestAppContext,
) {
    let vault_id = state.read_with(cx, |s, _| s.vault_id.unwrap());
    bio.with(|i| {
        i.enrolled.insert(vault_id, (slot, vec![7u8; 32]));
    });
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    state.update(cx, |s, _| {
        let policy = TouchIdPolicy {
            slot_id: slot,
            enrolled_at: now,
            ..Default::default()
        };
        let entry = super::touch_seal::sealed_entry(sealer, policy, now, s.boot_time);
        s.settings.touch_id.insert(vault_id, entry);
        s.refresh_touch();
    });
}

/// A package from [`touch_bytes`], opened locked, with Touch ID set up: everything Touch
/// ID needs.
fn with_touch_id(
    dir: &Path,
    current: bool,
    cx: &mut TestAppContext,
) -> (Entity<AppState>, Arc<FakeBiometrics>, PathBuf) {
    let (bytes, slot, sealer) = touch_bytes(current);
    let pkg = package(dir, &bytes);
    let (state, bio) = opened(pkg.clone(), cx);
    arm_touch_id(&state, &bio, slot, &sealer, cx);
    (state, bio, pkg)
}

fn touch_prompts(bio: &FakeBiometrics) -> usize {
    bio.calls()
        .iter()
        .filter(|c| matches!(c, Call::Unlock(..)))
        .count()
}

/// Locking re-reads the file (the lock screen, then the lock's save): a stale value from
/// before the unlock never decides the offer after it.
#[gpui::test]
fn lock_rereads_the_format_label(cx: &mut TestAppContext) {
    for dirty in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let (state, _bio, _pkg) = with_touch_id(dir.path(), true, cx);
        state.update(cx, |s, cx| s.unlock(pw(), cx));
        cx.run_until_parked();
        state.update(cx, |s, cx| {
            assert!(!s.locked);
            // Stale: what a file labelled 3 read before this session would have left (a
            // previous format since `MIN_FORMAT_VERSION = 5`: no Touch ID for it).
            s.touch.disk_format = Some(DiskFormat::Version(3));
            if dirty {
                s.lock_inline_for_tests = false;
                let id = s.unlocked_vault().unwrap().items().next().unwrap().id;
                let now = crate::text::now_millis();
                s.vault
                    .as_mut()
                    .unwrap()
                    .edit(|v| v.update(id, now, |it| it.title.push('!')))
                    .unwrap()
                    .unwrap();
                s.vault_changed();
            }
            s.lock(cx);
            if dirty {
                // The lock's save holds the vault: stale again until the save is back.
                assert_eq!(s.busy, Some(Busy::Locking));
                s.touch.disk_format = Some(DiskFormat::Version(3));
            }
        });
        cx.run_until_parked();
        state.read_with(cx, |s, _| {
            assert!(s.locked && s.busy.is_none(), "dirty: {dirty}");
            assert_eq!(
                s.touch.disk_format,
                Some(DiskFormat::Version(vault_core::FORMAT_VERSION)),
                "dirty: {dirty}"
            );
            assert_eq!(s.touch_policy(), Ok(()), "dirty: {dirty}");
            // The card is not blocked by a stale label.
            assert_eq!(s.unlock_blocked, None, "dirty: {dirty}");
        });
    }
}

/// Package 7b: a file relabelled 4 while locked (and a committed format 5 file of another
/// vault relabelled 4; until 2026-12-23 the genuine `v4-basic`) reads as
/// `Version(label)`: no Touch ID offer, hint or prompt, no upgrade line, nothing written;
/// once vault-sync reports it, the card blocks with the older-version text. The valid file
/// back and a fresh open: offered again.
#[gpui::test]
fn older_format_label_offers_no_touch_id_and_no_upgrade_line(cx: &mut TestAppContext) {
    const V5_FROM_V4_BASIC: &[u8] =
        include_bytes!("../../../vault-core/tests/fixtures/v5-from-v4-basic.vault");
    for fixture in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let (state, bio, pkg) = with_touch_id(dir.path(), true, cx);
        state.read_with(cx, |s, _| assert_eq!(s.touch_policy(), Ok(())));
        let file = pkg.join(VAULT_FILE_NAME);
        let valid = std::fs::read(&file).unwrap();
        let mut older = if fixture {
            V5_FROM_V4_BASIC.to_vec()
        } else {
            valid.clone()
        };
        older[4..6].copy_from_slice(&4u16.to_be_bytes());
        std::fs::write(&file, &older).unwrap();
        state.update(cx, |s, cx| {
            s.handle_sync_event(vault_sync::SyncEvent::ChangedWhileLocked, cx);
            assert_eq!(s.touch.disk_format, Some(DiskFormat::Version(4)));
            assert_eq!(s.touch_policy(), Err(TouchDenied::NotEnrolled));
            s.touch.auto = TouchAuto::OnAppear;
            s.auto_touch_unlock(false, cx);
            s.touch_unlock(cx);
        });
        cx.run_until_parked();
        assert_eq!(touch_prompts(&bio), 0, "{fixture}: no prompt");
        state.update(cx, |s, cx| {
            s.handle_sync_event(
                vault_sync::SyncEvent::SaveBlocked(vault_sync::SaveBlocked::OlderVersion(4)),
                cx,
            );
            assert_eq!(s.unlock_blocked, Some(UnlockBlocked::OlderVersion));
            s.touch_unlock(cx);
        });
        cx.run_until_parked();
        assert_eq!(touch_prompts(&bio), 0, "{fixture}: blocked card, no prompt");
        assert_eq!(std::fs::read(&file).unwrap(), older, "{fixture}");

        std::fs::write(&file, &valid).unwrap();
        let (state, _bio) = opened(pkg.clone(), cx);
        state.read_with(cx, |s, _| {
            assert_eq!(s.unlock_blocked, None, "{fixture}");
            assert_eq!(
                s.touch.disk_format,
                Some(DiskFormat::Version(vault_core::FORMAT_VERSION))
            );
        });
    }
}

/// Cloud hooks whose `vault.bin` is a placeholder while `evicted` is set.
struct Placeholder(std::sync::atomic::AtomicBool);

impl vault_sync::CloudHooks for Placeholder {
    fn is_evicted(&self, _path: &Path) -> bool {
        self.0.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn ensure_downloaded(
        &self,
        _path: &Path,
        _timeout: std::time::Duration,
    ) -> Result<(), vault_sync::CloudError> {
        Ok(())
    }

    fn pin(&self, _path: &Path) {}
}

/// An unknown label (symlink, FIFO, short file, no magic, missing, evicted): no Touch ID
/// offer, hint or prompt and no upgrade line, without blocking; the tick brings the offer
/// back once the file reads as a current vault again.
#[gpui::test]
fn unknown_format_label_offers_no_touch_id_and_no_line(cx: &mut TestAppContext) {
    use std::sync::atomic::{AtomicBool, Ordering};
    #[derive(Debug, Clone, Copy)]
    enum Case {
        Symlink,
        Fifo,
        Short,
        NoMagic,
        Missing,
        Evicted,
    }
    let cases = [
        Case::Symlink,
        Case::Fifo,
        Case::Short,
        Case::NoMagic,
        Case::Missing,
        Case::Evicted,
    ];
    for case in cases {
        let dir = tempfile::tempdir().unwrap();
        let (bytes, slot, sealer) = touch_bytes(true);
        let pkg = package(dir.path(), &bytes);
        let hooks = Arc::new(Placeholder(AtomicBool::new(false)));
        let bio = FakeBiometrics::new();
        let state = cx.new(|_| AppState::new(Uuid::new_v4(), Vec::new(), false));
        let vault = vault_sync::SyncedVault::open(&pkg, Uuid::new_v4(), hooks.clone()).unwrap();
        state.update(cx, |s, _| {
            s.set_biometrics(bio.clone());
            s.install(vault, true);
        });
        arm_touch_id(&state, &bio, slot, &sealer, cx);
        state.read_with(cx, |s, _| assert_eq!(s.touch_policy(), Ok(()), "{case:?}"));

        let file = pkg.join(VAULT_FILE_NAME);
        let expected = match case {
            Case::Symlink => {
                let real = pkg.join("real.bin");
                std::fs::rename(&file, &real).unwrap();
                std::os::unix::fs::symlink(&real, &file).unwrap();
                DiskFormat::Unavailable
            }
            Case::Fifo => {
                std::fs::remove_file(&file).unwrap();
                let made = std::process::Command::new("mkfifo")
                    .arg(&file)
                    .status()
                    .unwrap();
                assert!(made.success());
                DiskFormat::Unavailable
            }
            Case::Short => {
                std::fs::write(&file, vault_core::MAGIC).unwrap();
                DiskFormat::NotAVault
            }
            Case::NoMagic => {
                let mut b = bytes.clone();
                b[0] ^= 0xff;
                std::fs::write(&file, b).unwrap();
                DiskFormat::NotAVault
            }
            Case::Missing => {
                std::fs::remove_file(&file).unwrap();
                DiskFormat::Unavailable
            }
            Case::Evicted => {
                hooks.0.store(true, Ordering::SeqCst);
                DiskFormat::Unavailable
            }
        };
        state.update(cx, |s, cx| {
            s.handle_sync_event(vault_sync::SyncEvent::ChangedWhileLocked, cx);
            assert_eq!(s.touch.disk_format, Some(expected), "{case:?}");
            assert_eq!(s.touch_policy(), Err(TouchDenied::NotEnrolled), "{case:?}");
            s.touch.auto = TouchAuto::OnAppear;
            s.auto_touch_unlock(false, cx);
            s.touch_unlock(cx);
        });
        cx.run_until_parked();
        assert_eq!(touch_prompts(&bio), 0, "{case:?}: no prompt");

        // The file is back: the next tick restores the offer.
        let _ = std::fs::remove_file(&file);
        std::fs::write(&file, &bytes).unwrap();
        hooks.0.store(false, Ordering::SeqCst);
        state.update(cx, |s, cx| s.poll_sync(cx));
        state.read_with(cx, |s, _| {
            assert!(s.locked, "{case:?}");
            assert_eq!(s.touch_policy(), Ok(()), "{case:?}: offered again");
        });
    }
}

/// A `Replaced` restore from the unlock card: the file is re-read there, so the Touch ID
/// offer follows the restored file. The label is made unknown while the task holds the
/// vault, so only the re-read brings the offer back. Also when the session locked while
/// the restore ran (its `Locked` branch).
#[gpui::test]
fn replaced_restore_from_the_unlock_card_rereads_the_label(cx: &mut TestAppContext) {
    for lock_meanwhile in [false, true] {
        restore_backup(lock_meanwhile, cx);
    }
}

fn restore_backup(lock_meanwhile: bool, cx: &mut TestAppContext) {
    let (dir, local) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (bytes, slot, sealer) = touch_bytes(true);
    let pkg = package(dir.path(), &bytes);
    let bio = FakeBiometrics::new();
    let new_state = |cx: &mut TestAppContext| {
        let state = cx.new(|_| AppState::new(Uuid::new_v4(), Vec::new(), false));
        let (l, p, b) = (local.path().to_owned(), pkg.clone(), bio.clone());
        state.update(cx, |s, cx| {
            s.set_local_dir(l);
            s.set_biometrics(b);
            s.open_vault(p, cx);
        });
        cx.run_until_parked();
        state
    };
    // The owner's session takes a snapshot of the format 5 file.
    let owner = new_state(cx);
    owner.update(cx, |s, cx| s.unlock(pw(), cx));
    cx.run_until_parked();
    let backup = owner.update(cx, |s, cx| {
        assert!(!s.locked);
        s.backup_now(cx);
        s.sync.backups[0].path.clone()
    });
    owner.update(cx, |s, cx| s.close_vault(cx));
    cx.run_until_parked();
    let backup_bytes = std::fs::read(&backup).unwrap();
    let parsed = LockedVault::parse(&backup_bytes).unwrap();
    assert_eq!(parsed.header().format_version, vault_core::FORMAT_VERSION);
    // The password changes elsewhere: the card's attempt fails and offers the backups.
    let mut other =
        vault_sync::SyncedVault::open(&pkg, Uuid::new_v4(), Arc::new(vault_sync::NoopHooks))
            .unwrap();
    other.unlock(&pw()).unwrap();
    let new = SecretString::new("changed elsewhere".into());
    other
        .edit(|v| v.change_password(&pw(), &new, vault_core::KdfParams::for_tests(), 1))
        .unwrap()
        .unwrap();
    other.save().unwrap();
    drop(other);

    let state = new_state(cx);
    arm_touch_id(&state, &bio, slot, &sealer, cx);
    state.read_with(cx, |s, _| {
        assert_eq!(
            s.touch.disk_format,
            Some(DiskFormat::Version(vault_core::FORMAT_VERSION))
        );
        assert_eq!(s.touch_policy(), Ok(()));
    });
    state.update(cx, |s, cx| s.unlock(pw(), cx));
    cx.run_until_parked();
    state.update(cx, |s, cx| {
        assert!(s.locked && s.unlock_restore_offered(), "{:?}", s.error);
        s.open_unlock_restore(cx);
        s.choose_unlock_restore_backup(&backup, cx);
        s.submit_unlock_restore_password(pw(), cx);
    });
    cx.run_until_parked();
    state.update(cx, |s, cx| {
        s.confirm_unlock_restore(cx);
        // Stale while the task holds the vault: the restore's end re-reads.
        assert!(s.vault.is_none() && s.busy.is_some());
        s.touch.disk_format = Some(DiskFormat::Unavailable);
        if lock_meanwhile {
            s.lock(cx);
        }
    });
    cx.run_until_parked();
    assert_eq!(
        std::fs::read(pkg.join(VAULT_FILE_NAME)).unwrap(),
        backup_bytes,
        "the backup is back"
    );
    assert_eq!(version_on_disk(&pkg), vault_core::FORMAT_VERSION);
    state.read_with(cx, |s, _| {
        assert!(s.locked);
        assert_eq!(
            s.touch.disk_format,
            Some(DiskFormat::Version(vault_core::FORMAT_VERSION)),
            "lock_meanwhile: {lock_meanwhile}"
        );
        assert_eq!(s.touch_policy(), Ok(()), "lock_meanwhile: {lock_meanwhile}");
    });
}
