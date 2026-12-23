//! Change Password, Re-calibrate and Rotate Key on a session at 5 (package 4f): the parts of
//! `upgrade_first_tests.rs` that stay once formats 1 to 4 are gone. That file's tests run
//! the operations on a session at 4 (review W3, upgrade first); here the session is at 5
//! from the start, so the upgrade step and its follow-up (toast, Keychain removal) are not
//! asserted.

use super::super::security::SecurityForm;
use super::*;

fn has(s: &AppState, title: &str) -> bool {
    s.unlocked_vault()
        .is_some_and(|v| v.items().any(|i| i.title == title))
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

/// Ticks and runs the app until `done` holds; false after the deadline.
fn settle(
    state: &Entity<AppState>,
    cx: &mut TestAppContext,
    done: impl Fn(&AppState) -> bool,
) -> bool {
    let start = Instant::now();
    while start.elapsed() < DEADLINE {
        state.update(cx, |s, cx| s.tick(0.0, cx));
        cx.run_until_parked();
        if state.read_with(cx, |s, _| done(s)) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    false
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
            Op::ChangePasswordAndKey | Op::RotateKey => super::super::rotation::REPLACED,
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
        assert!(settle(state, cx, |s| s.busy.is_none()), "{self:?}");
    }
}

/// The part of `an_operation_at_4_upgrades_first_and_outlives_the_other_macs_upgrade` that
/// stays: B, on the old password and header, adds "B1" and saves; A at 5 runs the operation
/// (its text shown, saved at 5). When B's file arrives, A's header wins: no lock, no
/// "changed on another Mac", and the file opens with A's password only.
#[gpui::test]
fn an_operation_at_5_outlives_a_stale_file_of_the_other_mac(cx: &mut TestAppContext) {
    for op in Op::ALL {
        let dir = tempfile::tempdir().unwrap();
        let (pa, a, pb, mut b) = two_macs_at_5(dir.path());
        add(&mut b, "B1");
        std::thread::sleep(Duration::from_millis(20));
        let (state, _bio) = app_on(a, &dir.path().join("local"), cx);
        assert_eq!(state.read_with(cx, |s, _| version(s)), 5);

        op.run(&state, pw(), cx);
        let epoch = state.read_with(cx, |s, _| {
            assert!(s.security.error.is_none(), "{op:?}: {:?}", s.security.error);
            assert_eq!(version(s), vault_core::FORMAT_VERSION, "{op:?}");
            let text = toast(s);
            assert!(text.contains(op.message()), "{op:?}: {text}");
            s.unlocked_vault().unwrap().header().key_epoch
        });
        assert_eq!(epoch > 0, op.rotates(), "{op:?}");
        let saved = on_disk(&pa, &op.password());
        assert_eq!(saved, (vault_core::FORMAT_VERSION, epoch, true), "{op:?}");

        deliver(&pb, &pa);
        if op.rotates() {
            // B's file is under the key A replaced: the usual prompt for the file's password
            // (03 §5), then A's later key epoch wins the merge.
            assert!(settle(&state, cx, |s| s.sync.key_mismatch), "{op:?}");
            state.update(cx, |s, cx| s.resolve_key_mismatch(pw(), cx));
            cx.run_until_parked();
        }
        assert!(
            settle(&state, cx, |s| s.locked || has(s, "B1")),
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
            settle(&state, cx, |s| s.unlock_notice().is_none()),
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

/// `a_wrong_password_at_4_changes_nothing` at 5: the form's usual error, the file as it
/// was, Touch ID untouched.
#[gpui::test]
fn a_wrong_password_at_5_changes_nothing(cx: &mut TestAppContext) {
    let wrong = || SecretString::new("wrong".to_owned());
    for op in Op::ALL {
        let dir = tempfile::tempdir().unwrap();
        let (pa, a, _pb, _b) = two_macs_at_5(dir.path());
        let before = file(&pa);
        let (state, bio) = app_on(a, &dir.path().join("local"), cx);
        let id = state.read_with(cx, |s, _| s.vault_id.unwrap());
        op.run(&state, wrong(), cx);
        state.read_with(cx, |s, _| {
            assert_eq!(version(s), 5, "{op:?}");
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
