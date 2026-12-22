//! Review W3: Change Password, Re-calibrate and Rotate Key on a session below the current
//! format (a Mac that has used only Touch ID since the update) upgrade first, with the
//! password typed in the form (01 §9). A header at an older version loses to any version 5
//! header, so without the upgrade another Mac's plain upgrade undid the operation.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use gpui::{AppContext as _, Entity, TestAppContext};
use vault_core::{Item, LockedVault, SecretString, Uuid};
use vault_sync::{NoopHooks, SyncedVault, VAULT_FILE_NAME};

use super::security::SecurityForm;
use super::*;
use crate::biometric::fake::{Call, FakeBiometrics};

const V4_EMPTY: &[u8] = include_bytes!("../../../vault-core/tests/fixtures/v4-empty.vault");

fn pw() -> SecretString {
    SecretString::new("correct horse battery staple".to_owned())
}

fn pw2() -> SecretString {
    SecretString::new("a different password".to_owned())
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

/// `<dir>/<side>/t.vault` holding `file`, unlocked with [`pw`] by vault-sync alone.
fn mac(dir: &Path, side: &str, file: &[u8]) -> (PathBuf, SyncedVault) {
    let pkg = dir.join(side).join("t.vault");
    std::fs::create_dir_all(pkg.join("attachments")).unwrap();
    std::fs::write(pkg.join(VAULT_FILE_NAME), file).unwrap();
    let mut v = SyncedVault::open(&pkg, Uuid::new_v4(), Arc::new(NoopHooks)).unwrap();
    v.unlock(&pw()).unwrap();
    (pkg, v)
}

fn add(v: &mut SyncedVault, title: &str) {
    let t = now();
    v.edit(|vault| vault.insert(Item::new(title, Uuid::nil(), t), t))
        .unwrap();
    v.save().unwrap();
}

/// Mac A's session at 4 (as after a Touch ID unlock) in the app, with its own Touch ID
/// setup (policy entry and Keychain item), as in `format5_sync_tests.rs`.
fn app_on(
    a: SyncedVault,
    local: &Path,
    cx: &mut TestAppContext,
) -> (Entity<AppState>, Arc<FakeBiometrics>) {
    let bio = FakeBiometrics::new();
    let state = cx.new(|_| AppState::new(Uuid::new_v4(), Vec::new(), false));
    state.update(cx, |s, _| {
        s.set_biometrics(bio.clone());
        s.set_local_dir(local.to_owned());
        s.install(a, false);
        s.unlocked();
        let (id, tag) = (s.vault_id.unwrap(), s.local_session().unwrap());
        let slot = Uuid::new_v4();
        bio.with(|i| {
            i.enrolled.insert(id, (slot, vec![7u8; 32]));
        });
        let policy = TouchIdPolicy {
            slot_id: slot,
            enrolled_at: 1,
            last_password_unlock_at: 1,
            ..Default::default()
        };
        s.settings.touch_id.insert(id, Tagged::new(tag, policy));
        s.touch.enrolled = true;
    });
    (state, bio)
}

/// `from`'s file replaces `to`'s, renamed in as a provider does.
fn deliver(from: &Path, to: &Path) {
    let tmp = to.join(".delivery.tmp");
    std::fs::copy(from.join(VAULT_FILE_NAME), &tmp).unwrap();
    std::fs::rename(&tmp, to.join(VAULT_FILE_NAME)).unwrap();
}

fn wait_for(
    state: &Entity<AppState>,
    cx: &mut TestAppContext,
    done: impl Fn(&AppState) -> bool,
) -> bool {
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(20) {
        state.update(cx, |s, cx| s.tick(0.0, cx));
        cx.run_until_parked();
        if state.read_with(cx, |s, _| done(s)) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    false
}

fn has(s: &AppState, title: &str) -> bool {
    s.unlocked_vault()
        .is_some_and(|v| v.items().any(|i| i.title == title))
}

fn toast(s: &AppState) -> String {
    s.toast
        .as_ref()
        .map(|t| t.message.to_string())
        .unwrap_or_default()
}

fn version(s: &AppState) -> u16 {
    s.unlocked_vault().unwrap().header().format_version
}

fn file(pkg: &Path) -> Vec<u8> {
    std::fs::read(pkg.join(VAULT_FILE_NAME)).unwrap()
}

/// (format version, key epoch) of the file, and whether `password` opens it.
fn on_disk(pkg: &Path, password: &SecretString) -> (u16, u64, bool) {
    let locked = LockedVault::parse(&file(pkg)).unwrap();
    let h = locked.header();
    (
        h.format_version,
        h.key_epoch,
        locked.unlock(password).is_ok(),
    )
}

#[derive(Clone, Copy, Debug)]
enum Op {
    ChangePassword,
    ChangePasswordAndKey,
    Recalibrate,
    RotateKey,
}

impl Op {
    const ALL: [Op; 4] = [
        Op::ChangePassword,
        Op::ChangePasswordAndKey,
        Op::Recalibrate,
        Op::RotateKey,
    ];

    /// The password that opens the file afterwards.
    fn password(self) -> SecretString {
        match self {
            Op::ChangePassword | Op::ChangePasswordAndKey => pw2(),
            Op::Recalibrate | Op::RotateKey => pw(),
        }
    }

    fn message(self) -> &'static str {
        match self {
            Op::ChangePassword => "Master password changed",
            Op::Recalibrate => "Encryption re-calibrated for this Mac",
            Op::ChangePasswordAndKey | Op::RotateKey => super::rotation::REPLACED,
        }
    }

    fn rotates(self) -> bool {
        matches!(self, Op::ChangePasswordAndKey | Op::RotateKey)
    }

    /// Runs the operation with `current` typed in the form, to its end.
    fn run(self, state: &Entity<AppState>, current: SecretString, cx: &mut TestAppContext) {
        state.update(cx, |s, cx| match self {
            Op::ChangePassword | Op::ChangePasswordAndKey => {
                s.set_security_form(Some(SecurityForm::ChangePassword), cx);
                s.security.replace_key = self.rotates();
                s.change_master_password(current, pw2(), pw2(), cx);
            }
            Op::Recalibrate => {
                s.set_security_form(Some(SecurityForm::Recalibrate), cx);
                // Calibration stops after one probe at the recommended params.
                s.security.calibration_target = Duration::ZERO;
                s.recalibrate_kdf(current, cx);
            }
            Op::RotateKey => {
                s.set_security_form(Some(SecurityForm::RotateKey), cx);
                s.rotate_key(current, cx);
            }
        });
        cx.run_until_parked();
        assert!(wait_for(state, cx, |s| s.busy.is_none()), "{self:?}");
    }
}

/// XA5 and its siblings: B upgrades to 5 under the old password and adds "B1"; A, still
/// at 4, runs the operation. A ends at 5 with the app's post-upgrade state (once) and both
/// texts; when B's file arrives, A's header wins: no lock, no "changed on another Mac", and
/// the file opens with A's password only.
#[gpui::test]
fn an_operation_at_4_upgrades_first_and_outlives_the_other_macs_upgrade(cx: &mut TestAppContext) {
    for op in Op::ALL {
        let dir = tempfile::tempdir().unwrap();
        let (pa, mut a) = mac(dir.path(), "a", V4_EMPTY);
        add(&mut a, "A1");
        let (pb, mut b) = mac(dir.path(), "b", &file(&pa));
        b.edit(|v| v.upgrade_format(&pw(), now())).unwrap().unwrap();
        add(&mut b, "B1");
        std::thread::sleep(Duration::from_millis(20));
        let (state, bio) = app_on(a, &dir.path().join("local"), cx);
        let id = state.read_with(cx, |s, _| s.vault_id.unwrap());
        assert_eq!(state.read_with(cx, |s, _| version(s)), 4);

        op.run(&state, pw(), cx);
        let epoch = state.read_with(cx, |s, _| {
            assert!(s.security.error.is_none(), "{op:?}: {:?}", s.security.error);
            assert_eq!(version(s), vault_core::FORMAT_VERSION, "{op:?}");
            // The upgrade's follow-up, once, and both texts.
            assert!(!s.settings.touch_id.contains_key(&id), "{op:?}: policy");
            assert!(!s.touch.enrolled, "{op:?}");
            let text = toast(s);
            assert!(text.starts_with(&upgraded_message()), "{op:?}: {text}");
            assert!(text.contains(op.message()), "{op:?}: {text}");
            s.unlocked_vault().unwrap().header().key_epoch
        });
        let unenrolls = bio
            .calls()
            .iter()
            .filter(|c| matches!(c, Call::Unenroll(_)))
            .count();
        assert_eq!(unenrolls, 1, "{op:?}: one Keychain removal");
        assert_eq!(epoch > 0, op.rotates(), "{op:?}");
        let saved = on_disk(&pa, &op.password());
        assert_eq!(saved, (vault_core::FORMAT_VERSION, epoch, true), "{op:?}");

        deliver(&pb, &pa);
        if op.rotates() {
            // B's file is under the key A replaced: the usual prompt for the file's password
            // (03 §5, as after a rotation at 5), then A's later key epoch wins the merge.
            assert!(wait_for(&state, cx, |s| s.sync.key_mismatch), "{op:?}");
            state.update(cx, |s, cx| s.resolve_key_mismatch(pw(), cx));
            cx.run_until_parked();
        }
        assert!(
            wait_for(&state, cx, |s| s.locked || has(s, "B1")),
            "{op:?}: B's file never arrived"
        );
        state.update(cx, |s, cx| s.save_now(cx));
        cx.run_until_parked();
        state.read_with(cx, |s, _| {
            assert!(!s.locked, "{op:?}: {}", toast(s));
            assert!(!s.sync.key_mismatch, "{op:?}");
            assert!(!toast(s).contains("another Mac"), "{op:?}: {}", toast(s));
            assert_eq!(version(s), vault_core::FORMAT_VERSION);
            assert_eq!(s.unlocked_vault().unwrap().header().key_epoch, epoch);
        });
        assert!(
            wait_for(&state, cx, |s| s.unlock_notice().is_none()),
            "{op:?}"
        );
        let end = on_disk(&pa, &op.password());
        assert_eq!(end, (vault_core::FORMAT_VERSION, epoch, true), "{op:?}");
        if matches!(op, Op::ChangePassword | Op::ChangePasswordAndKey) {
            assert!(
                !on_disk(&pa, &pw()).2,
                "{op:?}: the old password is refused"
            );
        }
    }
}

/// A wrong current password changes nothing: still at 4, the file as it was, the form's
/// usual error, Touch ID untouched.
#[gpui::test]
fn a_wrong_password_at_4_changes_nothing(cx: &mut TestAppContext) {
    let wrong = || SecretString::new("wrong".to_owned());
    for op in Op::ALL {
        let dir = tempfile::tempdir().unwrap();
        let (pa, a) = mac(dir.path(), "a", V4_EMPTY);
        let before = file(&pa);
        let (state, bio) = app_on(a, &dir.path().join("local"), cx);
        let id = state.read_with(cx, |s, _| s.vault_id.unwrap());
        op.run(&state, wrong(), cx);
        state.read_with(cx, |s, _| {
            assert_eq!(version(s), 4, "{op:?}");
            assert_eq!(
                s.security.error.as_deref(),
                Some("The master password is wrong."),
                "{op:?}"
            );
            assert!(s.settings.touch_id.contains_key(&id) && s.touch.enrolled);
            assert!(!s.locked);
        });
        assert_eq!(file(&pa), before, "{op:?}: file bytes unchanged");
        assert!(bio.calls().is_empty(), "{op:?}: {:?}", bio.calls());
    }
}

/// The save after the upgrade step fails before the file is replaced: as at an unlock
/// (`failed_save_discards_the_upgrade`), the session is re-read from disk (4, old
/// password, nothing owed), the failure is said, and Touch ID stays; a rotation does not run.
#[gpui::test]
fn a_failed_save_after_the_upgrade_step_discards_both(cx: &mut TestAppContext) {
    use std::os::unix::fs::PermissionsExt as _;
    for op in Op::ALL {
        let dir = tempfile::tempdir().unwrap();
        let (pa, a) = mac(dir.path(), "a", V4_EMPTY);
        let (state, bio) = app_on(a, &dir.path().join("local"), cx);
        let ro = pa.clone();
        vault_sync::before_next_primary_write_for_tests(move || {
            std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o500)).unwrap();
        });
        op.run(&state, pw(), cx);
        std::fs::set_permissions(&pa, std::fs::Permissions::from_mode(0o700)).unwrap();
        state.read_with(cx, |s, _| {
            assert!(!s.locked, "{op:?}: re-read from disk");
            assert_eq!(version(s), 4, "{op:?}: upgrade discarded");
            assert!(!s.vault.as_ref().unwrap().is_dirty(), "{op:?}");
            let text = toast(s);
            assert!(
                text.starts_with("Could not upgrade the vault format"),
                "{op:?}: {text}"
            );
            assert!(s.touch.enrolled, "{op:?}");
        });
        assert_eq!(on_disk(&pa, &pw()), (4, 0, true), "{op:?}");
        assert!(
            !bio.calls().iter().any(|c| matches!(c, Call::Unenroll(_))),
            "{op:?}"
        );
    }
}
