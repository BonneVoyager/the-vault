//! L-39 (security review 2026-11-28): this Mac's per-vault local state belongs to the vault
//! whose `local_state_tag` it carries, not to whatever file shows the same vault id.
//!
//! The impostor is a real second file with the victim's vault id and its own key and
//! password: a copy of the victim's package re-keyed through the public API
//! (`change_password_and_rotate`), so everything readable without a key is the victim's,
//! the tag is not (its key epoch is one higher, which must not matter).

use std::path::{Path, PathBuf};
use std::sync::Arc;

use gpui::{AppContext as _, Entity, TestAppContext};
use vault_core::{Item, KdfParams, SecretString, Uuid};
use vault_sync::{NoopHooks, SyncedVault, VAULT_FILE_NAME};

use super::local::{
    FOREIGN_ROLLBACK, FOREIGN_STRIP, StaleMark, TOUCH_ID_AGAIN, TOUCH_ID_FOREIGN, Tagged,
    USE_FILE_CONFIRM, USE_FILE_CONFIRM_OLDER, USED_THIS_VAULT,
};
use super::*;
use crate::biometric::fake::{Call, FakeBiometrics};
use crate::text;

const PW: &str = "correct horse";
const IMPOSTOR_PW: &str = "the impostor's own password";

fn secret(s: &str) -> SecretString {
    SecretString::new(s.to_owned())
}

/// The victim: a package with one item at `dir/real.vault`.
fn make_real(dir: &Path) -> PathBuf {
    let path = dir.join("real.vault");
    let mut vault = SyncedVault::create(
        &path,
        &secret(PW),
        KdfParams::for_tests(),
        Uuid::new_v4(),
        Arc::new(NoopHooks),
    )
    .unwrap();
    let device = vault.device_id();
    vault
        .edit(|v| v.insert(Item::new("GitHub", device, 1), 1))
        .unwrap();
    vault.save().unwrap();
    path
}

/// A package at `dir/<name>` holding `bytes` as its vault file.
fn package(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
    let pkg = dir.join(name);
    std::fs::create_dir_all(&pkg).unwrap();
    std::fs::write(pkg.join(VAULT_FILE_NAME), bytes).unwrap();
    pkg
}

/// The impostor of the vault at `real` (opened with `pw`): same vault id, another key and
/// the password [`IMPOSTOR_PW`], one item of its own.
fn make_impostor(real: &Path, pw: &str, dir: &Path) -> PathBuf {
    let bytes = std::fs::read(real.join(VAULT_FILE_NAME)).unwrap();
    let path = package(dir, "impostor.vault", &bytes);
    let mut vault = SyncedVault::open(&path, Uuid::new_v4(), Arc::new(NoopHooks)).unwrap();
    vault.unlock(&secret(pw)).unwrap();
    vault
        .edit(|v| {
            v.change_password_and_rotate(
                &secret(pw),
                &secret(IMPOSTOR_PW),
                KdfParams::for_tests(),
                text::now_millis(),
            )
        })
        .unwrap()
        .unwrap();
    let device = vault.device_id();
    vault
        .edit(|v| v.insert(Item::new("Bait", device, 2), 2))
        .unwrap();
    vault.save().unwrap();
    path
}

fn new_state(cx: &mut TestAppContext) -> (Entity<AppState>, Arc<FakeBiometrics>) {
    let bio = FakeBiometrics::new();
    let state = cx.new(|_| AppState::new(Uuid::new_v4(), Vec::new(), false));
    let b = bio.clone();
    state.update(cx, |s, _| s.set_biometrics(b));
    (state, bio)
}

fn open(state: &Entity<AppState>, path: &Path, cx: &mut TestAppContext) {
    let p = path.to_owned();
    state.update(cx, |s, cx| {
        s.close_vault(cx);
        s.open_vault(p, cx);
    });
    cx.run_until_parked();
}

fn unlock(state: &Entity<AppState>, pw: &str, cx: &mut TestAppContext) {
    state.update(cx, |s, cx| s.unlock(secret(pw), cx));
    cx.run_until_parked();
    state.read_with(cx, |s, _| assert!(!s.locked, "{:?}", s.error));
}

fn open_and_unlock(state: &Entity<AppState>, path: &Path, pw: &str, cx: &mut TestAppContext) {
    open(state, path, cx);
    unlock(state, pw, cx);
}

fn relock_and_unlock(state: &Entity<AppState>, pw: &str, cx: &mut TestAppContext) {
    state.update(cx, |s, cx| s.lock(cx));
    unlock(state, pw, cx);
}

/// The settings as settings.json would hold them.
fn settings_json(state: &Entity<AppState>, cx: &mut TestAppContext) -> String {
    state.read_with(cx, |s, _| {
        serde_json::to_string_pretty(&s.settings).unwrap()
    })
}

fn tag_of(state: &Entity<AppState>, cx: &mut TestAppContext) -> LocalTag {
    state.read_with(cx, |s, _| s.local_tag().unwrap())
}

/// The tags of the four per-vault entries of `id`, in store order.
fn entry_tags(
    state: &Entity<AppState>,
    id: Uuid,
    cx: &mut TestAppContext,
) -> [Option<LocalTag>; 4] {
    state.read_with(cx, |s, _| {
        let st = &s.settings;
        [
            st.touch_id.get(&id).and_then(|t| t.tag),
            st.kdf_seen.get(&id).and_then(|t| t.tag),
            st.freshness_seen.get(&id).and_then(|t| t.tag),
            st.stale_vaults.get(&id).and_then(|t| t.tag),
        ]
    })
}

/// The real vault unlocked with Touch ID enrolled (stubbed), policy state with two failed
/// attempts, `kdf_seen`, an anchor and a stale flag. Returns its vault id.
fn enrolled_real(state: &Entity<AppState>, real: &Path, cx: &mut TestAppContext) -> Uuid {
    open_and_unlock(state, real, PW, cx);
    state.update(cx, |s, cx| s.enable_touch_id(cx));
    cx.run_until_parked();
    state.update(cx, |s, _| {
        assert!(s.touch_enabled(), "{:?}", s.toast);
        let (id, owner) = (s.vault_id.unwrap(), s.local_session().unwrap());
        s.owned_policy_mut().unwrap().failed_touch_attempts = 2;
        s.settings
            .stale_vaults
            .insert(id, Tagged::new(owner, StaleMark {}));
        assert!(s.settings.kdf_seen.contains_key(&id));
        assert!(s.settings.freshness_seen.contains_key(&id));
        assert!(s.stale_strip());
        id
    })
}

/// Every route an unlocked impostor session has to the real vault's entries: none of them
/// changes anything (the caller compares settings.json byte for byte afterwards).
fn poke_every_route(state: &Entity<AppState>, cx: &mut TestAppContext) {
    state.update(cx, |s, cx| {
        assert!(s.local_foreign());
        assert!(!s.stale_strip(), "the real vault's flag is not this file's");
        assert!(!s.touch_enabled());
        assert_eq!(s.touch_enable_blocker(), Some(TOUCH_ID_FOREIGN));
        // Enabling is refused before anything happens.
        s.enable_touch_id(cx);
        assert_eq!(s.busy, None);
        // The stale-file routes.
        s.set_stale_flag(true);
        s.set_stale_flag(false);
        s.keep_this_version(cx);
        let file = s.vault.as_ref().unwrap().on_disk_freshness();
        assert!(s.reset_freshness(file));
        // The anchor routes, up and down.
        let far = vault_sync::Freshness {
            max_item_modified_at: Some(text::now_millis()),
            slots_modified_at: Some(text::now_millis()),
            item_count: 99,
        };
        s.raise_freshness_to(Some(far));
        s.raise_freshness();
        s.remember_kdf(
            Some(KdfSeen {
                m_cost_kib: 8,
                t_cost: 1,
                p_cost: 1,
            }),
            cx,
        );
        assert!(!s.recheck_touch_slot());
        s.password_unlocked(true, true);
    });
    // A save of the impostor (raises nothing of the real vault's).
    state.update(cx, |s, cx| {
        let vault = s.vault.as_mut().unwrap();
        let device = vault.device_id();
        vault
            .edit(|v| v.insert(Item::new("More bait", device, 3), 3))
            .unwrap();
        s.vault_changed();
        s.save_now(cx);
    });
    cx.run_until_parked();
}

/// Unlocking the impostor with its own password changes none of the real vault's entries
/// or its Keychain item, through every route; nor do a lock, a second unlock, a save, a
/// backup or a restore of the impostor.
#[gpui::test]
fn impostor_unlock_changes_none_of_the_real_vaults_state(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let real = make_real(dir.path());
    let (state, bio) = new_state(cx);
    let id = enrolled_real(&state, &real, cx);
    let impostor = make_impostor(&real, PW, dir.path());
    state.update(cx, |s, cx| s.close_vault(cx));
    let before = settings_json(&state, cx);
    let keychain = bio.with(|i| i.enrolled.clone());
    let calls = bio.calls().len();

    open_and_unlock(&state, &impostor, IMPOSTOR_PW, cx);
    state.read_with(cx, |s, _| {
        assert_eq!(s.vault_id, Some(id), "the same plaintext id");
        assert_ne!(s.local_tag(), None);
        assert_eq!(s.item_count(), 2, "the copied item and its own");
    });
    poke_every_route(&state, cx);
    relock_and_unlock(&state, IMPOSTOR_PW, cx);
    // A backup of the impostor restored into it: still not the real vault's anchor.
    state.update(cx, |s, cx| {
        s.backup_now(cx);
        s.refresh_backups();
        let backup = s.sync.backups.first().expect("a backup").path.clone();
        s.request_restore(backup, cx);
        s.confirm_restore(cx);
        s.restore_backup(secret(IMPOSTOR_PW), cx);
    });
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        let toast = s.toast.as_ref().unwrap().message.to_string();
        assert!(toast.starts_with("Restored from"), "{toast}");
        assert!(s.local_foreign());
    });

    assert_eq!(settings_json(&state, cx), before, "byte for byte");
    assert_eq!(bio.with(|i| i.enrolled.clone()), keychain);
    assert_eq!(
        bio.calls().len(),
        calls,
        "no Keychain call: {:?}",
        bio.calls()
    );

    // The real vault, next: everything as it was, its strip still up.
    open_and_unlock(&state, &real, PW, cx);
    state.read_with(cx, |s, _| {
        assert!(!s.local_foreign());
        assert!(s.touch_enabled());
        assert!(s.stale_strip());
        assert_eq!(
            s.policy().unwrap().failed_touch_attempts,
            0,
            "reset by its own unlock"
        );
    });
}

/// A failed Touch ID attempt on the impostor does not mark the real enrolment stale, and
/// the real vault's next password unlock keeps its Keychain item. The failure counter is
/// the one stated exception: a non-KEK failure counts towards the 5-attempt rule.
#[gpui::test]
fn failed_touch_id_on_the_impostor_never_removes_the_real_enrolment(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let real = make_real(dir.path());
    let (state, bio) = new_state(cx);
    let id = enrolled_real(&state, &real, cx);
    let impostor = make_impostor(&real, PW, dir.path());
    let before = settings_json(&state, cx);
    let keychain = bio.with(|i| i.enrolled.clone());

    open(&state, &impostor, cx);
    state.update(cx, |s, cx| {
        assert_eq!(
            s.touch_policy(),
            Ok(()),
            "offered: the entry is a hint before unlock"
        );
        s.touch_unlock(cx);
    });
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert!(s.locked);
        // The real KEK opens no slot of this file.
        assert_eq!(s.touch_policy(), Err(TouchDenied::Stale));
        assert!(s.touch.suspect);
        assert!(!s.settings.touch_id[&id].stale);
    });
    assert_eq!(settings_json(&state, cx), before, "nothing written");

    // A plain failed attempt counts.
    state.update(cx, |s, _| s.touch.suspect = false);
    bio.with(|i| {
        i.next_unlock_error = Some(vault_macos::MacError::Other("no match".into()));
    });
    state.update(cx, |s, cx| s.touch_unlock(cx));
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert_eq!(s.settings.touch_id[&id].failed_touch_attempts, 3);
    });
    // Its password unlock neither resets that count nor cleans anything up.
    unlock(&state, IMPOSTOR_PW, cx);
    state.read_with(cx, |s, _| {
        assert_eq!(s.settings.touch_id[&id].failed_touch_attempts, 3);
        assert!(!s.settings.touch_id[&id].stale);
    });
    assert!(!bio.calls().iter().any(|c| matches!(c, Call::Unenroll(_))));
    assert_eq!(bio.with(|i| i.enrolled.clone()), keychain);

    // The real vault's next password unlock keeps its Keychain item and resets the count.
    open_and_unlock(&state, &real, PW, cx);
    assert!(!bio.calls().iter().any(|c| matches!(c, Call::Unenroll(_))));
    assert_eq!(bio.with(|i| i.enrolled.clone()), keychain);
    state.read_with(cx, |s, _| {
        assert!(s.touch_enabled());
        assert_eq!(s.policy().unwrap().failed_touch_attempts, 0);
    });
    // And Touch ID still opens it.
    state.update(cx, |s, cx| {
        s.lock(cx);
        s.touch_unlock(cx);
    });
    cx.run_until_parked();
    state.read_with(cx, |s, _| assert!(!s.locked, "{:?}", s.error));
}

/// A biometry change is the system's word, not the file's: it is remembered for the session
/// and the setup goes after the next password unlock of the vault it belongs to only.
#[gpui::test]
fn biometry_change_seen_on_the_impostor_is_not_acted_on_by_it(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let real = make_real(dir.path());
    let (state, bio) = new_state(cx);
    let id = enrolled_real(&state, &real, cx);
    let impostor = make_impostor(&real, PW, dir.path());
    open(&state, &impostor, cx);
    bio.with(|i| i.next_unlock_error = Some(vault_macos::MacError::BiometryChanged));
    state.update(cx, |s, cx| s.touch_unlock(cx));
    cx.run_until_parked();
    unlock(&state, IMPOSTOR_PW, cx);
    assert!(!bio.calls().contains(&Call::Unenroll(id)));
    state.read_with(cx, |s, _| assert!(!s.settings.touch_id[&id].stale));
}

/// Entries an older build wrote carry no tag: the first unlock adopts them.
#[gpui::test]
fn unclaimed_entries_are_adopted_by_the_first_unlock(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let real = make_real(dir.path());
    let (state, bio) = new_state(cx);
    let id = enrolled_real(&state, &real, cx);
    let tag = tag_of(&state, cx);
    state.update(cx, |s, cx| {
        s.close_vault(cx);
        let st = &mut s.settings;
        st.touch_id.get_mut(&id).unwrap().tag = None;
        st.kdf_seen.get_mut(&id).unwrap().tag = None;
        st.freshness_seen.get_mut(&id).unwrap().tag = None;
        st.stale_vaults.get_mut(&id).unwrap().tag = None;
    });
    assert_eq!(entry_tags(&state, id, cx), [None; 4]);
    open_and_unlock(&state, &real, PW, cx);
    assert_eq!(entry_tags(&state, id, cx), [Some(tag); 4]);
    state.read_with(cx, |s, _| {
        assert!(s.touch_enabled() && s.stale_strip() && !s.local_foreign());
    });
    assert!(!bio.calls().iter().any(|c| matches!(c, Call::Unenroll(_))));
}

/// The migration's residual, pinned: an impostor unlocked FIRST after the update adopts the
/// unclaimed entries; the real vault is then the foreign one and touches none of them.
#[gpui::test]
fn migration_residual_an_impostor_first_claims_unclaimed_entries(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let real = make_real(dir.path());
    let (state, bio) = new_state(cx);
    let id = enrolled_real(&state, &real, cx);
    let impostor = make_impostor(&real, PW, dir.path());
    state.update(cx, |s, cx| {
        s.close_vault(cx);
        let st = &mut s.settings;
        st.touch_id.get_mut(&id).unwrap().tag = None;
        st.kdf_seen.get_mut(&id).unwrap().tag = None;
        st.freshness_seen.get_mut(&id).unwrap().tag = None;
        st.stale_vaults.get_mut(&id).unwrap().tag = None;
    });
    open_and_unlock(&state, &impostor, IMPOSTOR_PW, cx);
    let impostor_tag = tag_of(&state, cx);
    assert_eq!(entry_tags(&state, id, cx), [Some(impostor_tag); 4]);
    open_and_unlock(&state, &real, PW, cx);
    state.read_with(cx, |s, _| {
        assert!(s.local_foreign());
        assert_eq!(s.touch_enable_blocker(), Some(TOUCH_ID_FOREIGN));
    });
    assert_eq!(entry_tags(&state, id, cx), [Some(impostor_tag); 4]);
    assert!(!bio.calls().iter().any(|c| matches!(c, Call::Unenroll(_))));
}

/// This Mac's own rotation moves every entry to the new tag in the same step (the Touch ID
/// entry is removed, as before); the next unlock, and a cold start, find them its own.
/// Diagnostics shows the epoch and never the tag.
#[gpui::test]
fn own_rotation_retags_the_entries(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let real = make_real(dir.path());
    let (state, bio) = new_state(cx);
    let id = enrolled_real(&state, &real, cx);
    let old = tag_of(&state, cx);
    state.update(cx, |s, cx| s.rotate_key(secret(PW), cx));
    cx.run_until_parked();
    let new = tag_of(&state, cx);
    assert_ne!(new, old);
    assert_eq!(
        entry_tags(&state, id, cx),
        [None, Some(new), Some(new), Some(new)],
        "Touch ID entry removed, the rest re-tagged"
    );
    assert!(bio.calls().contains(&Call::Unenroll(id)));
    state.read_with(cx, |s, _| {
        assert_eq!(s.local.unwrap().epoch, 1);
        assert!(s.stale_strip() && !s.local_foreign());
        assert_eq!(s.touch_enable_blocker(), None);
        let text = super::diagnostics::diagnostics_text(
            s,
            std::time::SystemTime::now(),
            &super::diagnostics::Host::default(),
        );
        assert!(text.lines().any(|l| l == "key epoch: 1"), "{text}");
        for t in [new, old] {
            let hex: String = t.0.iter().map(|b| format!("{b:02x}")).collect();
            assert!(!text.contains(&hex[..16]), "{text}");
        }
    });
    relock_and_unlock(&state, PW, cx);
    assert_eq!(entry_tags(&state, id, cx)[1..], [Some(new); 3]);
    open_and_unlock(&state, &real, PW, cx);
    assert_eq!(entry_tags(&state, id, cx)[1..], [Some(new); 3]);
    state.read_with(cx, |s, _| assert!(!s.local_foreign() && s.stale_strip()));
}

/// Another device rotates the key of the file at `real` (opened with `pw`).
fn rotate_elsewhere(real: &Path, pw: &str) {
    let mut other = SyncedVault::open(real, Uuid::new_v4(), Arc::new(NoopHooks)).unwrap();
    other.unlock(&secret(pw)).unwrap();
    other
        .edit(|v| v.rotate_vault_key(&secret(pw), text::now_millis()))
        .unwrap()
        .unwrap();
    other.save().unwrap();
}

/// Rotation elsewhere, in session: this open vault held the old tag; the password unlock
/// that meets the rotated file re-claims its entries under the new tag.
#[gpui::test]
fn rotation_elsewhere_in_session_reclaims(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let real = make_real(dir.path());
    let (state, bio) = new_state(cx);
    let id = enrolled_real(&state, &real, cx);
    let old = tag_of(&state, cx);
    state.update(cx, |s, cx| s.lock(cx));
    rotate_elsewhere(&real, PW);
    unlock(&state, PW, cx);
    let new = tag_of(&state, cx);
    assert_ne!(new, old);
    assert_eq!(entry_tags(&state, id, cx), [Some(new); 4]);
    state.read_with(cx, |s, _| {
        assert!(!s.local_foreign() && s.stale_strip());
        // Its slot went with the old key: stale now, removed by the next password unlock.
        assert!(s.touch_stale());
        assert_eq!(
            s.toast.as_ref().map(|t| t.message.to_string()).as_deref(),
            Some(touch_id::SLOT_GONE)
        );
    });
    relock_and_unlock(&state, PW, cx);
    assert!(bio.calls().contains(&Call::Unenroll(id)));
    state.read_with(cx, |s, _| {
        assert!(!s.settings.touch_id.contains_key(&id));
        assert_eq!(s.touch_enable_blocker(), None);
    });
}

/// The same while unlocked: the save meets the rotated file, and re-entering the password
/// in the key-mismatch prompt re-claims.
#[gpui::test]
fn rotation_elsewhere_resolved_in_the_prompt_reclaims(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let real = make_real(dir.path());
    let (state, _bio) = new_state(cx);
    let id = enrolled_real(&state, &real, cx);
    let old = tag_of(&state, cx);
    rotate_elsewhere(&real, PW);
    state.update(cx, |s, cx| {
        let vault = s.vault.as_mut().unwrap();
        let device = vault.device_id();
        vault
            .edit(|v| v.insert(Item::new("Edit", device, 5), 5))
            .unwrap();
        s.vault_changed();
        s.save_now(cx);
    });
    cx.run_until_parked();
    state.update(cx, |s, cx| s.poll_sync(cx));
    cx.run_until_parked();
    state.update(cx, |s, cx| {
        assert!(s.sync.key_mismatch, "{:?}", s.sync_status);
        s.resolve_key_mismatch(secret(PW), cx);
    });
    cx.run_until_parked();
    let new = tag_of(&state, cx);
    assert_ne!(new, old);
    assert_eq!(entry_tags(&state, id, cx)[1..], [Some(new); 3]);
    state.read_with(cx, |s, _| assert!(!s.local_foreign() && s.stale_strip()));
}

/// I-30's legitimate pre-format-4 case: a session on a version 3 vault (no `key_epoch`,
/// so 0), and another Mac's rotation of the same version 3 file, which upgrades it to 4
/// first and then raises the epoch to 1: the next password unlock still re-claims.
#[gpui::test]
fn rotation_elsewhere_of_a_version_3_file_reclaims(cx: &mut TestAppContext) {
    const V3_BASIC: &[u8] = include_bytes!("../../../vault-core/tests/fixtures/v3-basic.vault");
    const V3_PW: &str = "correct horse battery staple";
    let dir = tempfile::tempdir().unwrap();
    let real = package(dir.path(), "v3.vault", V3_BASIC);
    let elsewhere = package(dir.path(), "elsewhere.vault", V3_BASIC);
    let (state, _bio) = new_state(cx);
    open_and_unlock(&state, &real, V3_PW, cx);
    let id = state.read_with(cx, |s, _| s.vault_id.unwrap());
    let old = tag_of(&state, cx);
    state.read_with(cx, |s, _| assert_eq!(s.local.map(|l| l.epoch), Some(0)));
    assert_eq!(entry_tags(&state, id, cx)[1], Some(old));
    state.update(cx, |s, cx| s.lock(cx));
    rotate_elsewhere(&elsewhere, V3_PW);
    std::fs::copy(elsewhere.join(VAULT_FILE_NAME), real.join(VAULT_FILE_NAME)).unwrap();
    unlock(&state, V3_PW, cx);
    let new = tag_of(&state, cx);
    assert_ne!(new, old);
    state.read_with(cx, |s, _| {
        assert_eq!(s.local.map(|l| l.epoch), Some(1));
        assert!(!s.local_foreign() && s.foreign_strip().is_none());
    });
    assert_eq!(entry_tags(&state, id, cx)[1..3], [Some(new); 2]);
}

/// Runs "Use this vault on this Mac" from the strip with `pw` (accepting the danger
/// confirm when `rollback`).
fn use_this_vault(state: &Entity<AppState>, pw: &str, rollback: bool, cx: &mut TestAppContext) {
    state.update(cx, |s, cx| {
        assert_eq!(s.foreign_strip().map(|f| f.rollback), Some(rollback));
        s.request_use_this_vault(cx);
        assert!(s.settings_open && s.settings_tab == SECURITY_TAB);
        assert_eq!(s.security.form, Some(SecurityForm::UseThisVault));
        // The danger confirm in every case; the older-file sentence only for a rollback.
        assert!(!s.security.use_confirmed);
        let expected = if rollback {
            format!("{USE_FILE_CONFIRM_OLDER} {USE_FILE_CONFIRM}")
        } else {
            USE_FILE_CONFIRM.to_owned()
        };
        assert_eq!(s.use_confirm_message(), expected);
        // The password is not taken before the confirm.
        s.use_this_vault(secret(pw), cx);
        assert_eq!(s.busy, None);
        s.confirm_use_old_file(cx);
        assert!(s.security.use_confirmed);
        s.use_this_vault(secret(pw), cx);
    });
    cx.run_until_parked();
}

/// Rotation elsewhere, cold start: no session held the old tag, so the rotated vault is
/// "another version" (a greater epoch alone never re-claims): the ordinary strip, entries
/// untouched, Touch ID refused, nothing written, however often it is unlocked (there is no
/// time-based takeover; an entry is never aged). "Use this vault on this Mac" makes it the
/// owner; Touch ID can then be enabled.
#[gpui::test]
fn rotation_elsewhere_cold_start_shows_the_strip_until_the_user_acts(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let real = make_real(dir.path());
    let (state, bio) = new_state(cx);
    let id = enrolled_real(&state, &real, cx);
    let old = tag_of(&state, cx);
    state.update(cx, |s, cx| s.close_vault(cx));
    rotate_elsewhere(&real, PW);
    let before = settings_json(&state, cx);
    open_and_unlock(&state, &real, PW, cx);
    let new = tag_of(&state, cx);
    assert_ne!(new, old);
    for _ in 0..3 {
        state.read_with(cx, |s, _| {
            assert!(s.local_foreign());
            assert!(!s.stale_strip());
            let strip = s.foreign_strip().expect("the strip");
            assert!(!strip.rollback, "epoch 1 over the stored 0");
            assert_eq!(strip.message(), FOREIGN_STRIP);
            assert_eq!(s.touch_enable_blocker(), Some(TOUCH_ID_FOREIGN));
        });
        assert_eq!(settings_json(&state, cx), before, "nothing written");
        relock_and_unlock(&state, PW, cx);
    }
    // A cold start again: still the strip.
    open_and_unlock(&state, &real, PW, cx);
    state.read_with(cx, |s, _| assert!(s.foreign_strip().is_some()));
    assert!(!bio.calls().iter().any(|c| matches!(c, Call::Unenroll(_))));

    use_this_vault(&state, PW, false, cx);
    assert!(bio.calls().contains(&Call::Unenroll(id)));
    assert_eq!(
        entry_tags(&state, id, cx),
        [None, Some(new), Some(new), None]
    );
    state.read_with(cx, |s, _| {
        assert!(s.foreign_strip().is_none() && !s.local_foreign());
        assert_eq!(s.settings.kdf_seen[&id].epoch, Some(1));
        assert_eq!(
            s.toast.as_ref().unwrap().message.to_string(),
            format!("{USED_THIS_VAULT} {TOUCH_ID_AGAIN}")
        );
        assert_eq!(s.touch_enable_blocker(), None);
    });
    state.update(cx, |s, cx| s.enable_touch_id(cx));
    cx.run_until_parked();
    state.read_with(cx, |s, _| assert!(s.touch_enabled(), "{:?}", s.toast));
}

/// The rollback the owner's decision is for: the key replaced on this Mac (same password),
/// the old file put back while locked. The unlock shows the rollback strip and writes
/// nothing (anchor and Touch ID entry untouched); the action asks for the danger confirm,
/// then the password, then writes fresh entries for the old file.
#[gpui::test]
fn rollback_past_this_macs_rotation_shows_the_rollback_strip(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let real = make_real(dir.path());
    let (state, bio) = new_state(cx);
    let id = enrolled_real(&state, &real, cx);
    let pre_rotation = std::fs::read(real.join(VAULT_FILE_NAME)).unwrap();
    let old = tag_of(&state, cx);
    state.update(cx, |s, cx| s.rotate_key(secret(PW), cx));
    cx.run_until_parked();
    let rotated = tag_of(&state, cx);
    assert_ne!(rotated, old);
    // Touch ID set up again under the new key.
    state.update(cx, |s, cx| s.enable_touch_id(cx));
    cx.run_until_parked();
    state.read_with(cx, |s, _| assert!(s.touch_enabled(), "{:?}", s.toast));
    state.update(cx, |s, cx| s.lock(cx));
    let before = settings_json(&state, cx);
    let keychain = bio.with(|i| i.enrolled.clone());
    let calls = bio.calls().len();

    std::fs::write(real.join(VAULT_FILE_NAME), &pre_rotation).unwrap();
    unlock(&state, PW, cx);
    assert_eq!(
        tag_of(&state, cx),
        old,
        "the old file, opened by the same password"
    );
    state.read_with(cx, |s, _| {
        let strip = s.foreign_strip().expect("the strip");
        assert!(strip.rollback);
        assert_eq!(strip.message(), FOREIGN_ROLLBACK);
        assert!(!s.touch_enabled());
    });
    assert_eq!(
        settings_json(&state, cx),
        before,
        "anchor and Touch ID entry untouched"
    );
    assert_eq!(bio.with(|i| i.enrolled.clone()), keychain);
    assert_eq!(bio.calls().len(), calls);

    use_this_vault(&state, PW, true, cx);
    assert!(bio.calls()[calls..].contains(&Call::Unenroll(id)));
    assert_eq!(
        entry_tags(&state, id, cx),
        [None, Some(old), Some(old), None]
    );
    state.read_with(cx, |s, _| {
        assert!(s.foreign_strip().is_none());
        assert_eq!(s.settings.freshness_seen[&id].epoch, Some(0));
        assert_eq!(
            s.toast.as_ref().unwrap().message.to_string(),
            format!("{USED_THIS_VAULT} {TOUCH_ID_AGAIN}")
        );
    });
}

/// Restoring this vault's own backup from before a key replacement (owner decision
/// 2026-12-02, "A1"): its content is restamped into the current vault under the rotated key,
/// so the session keeps that key's tag and epoch, no entry is re-claimed and no strip shows.
#[gpui::test]
fn restore_of_a_pre_rotation_backup_keeps_the_rotated_key(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let real = make_real(dir.path());
    let (state, _bio) = new_state(cx);
    let id = enrolled_real(&state, &real, cx);
    let old = tag_of(&state, cx);
    let backup = state.update(cx, |s, _| s.vault.as_mut().unwrap().backup_now().unwrap());
    state.update(cx, |s, cx| s.rotate_key(secret(PW), cx));
    cx.run_until_parked();
    let rotated = state.read_with(cx, |s, _| s.local_session().map(|l| (l.tag, l.epoch)));
    assert_ne!(rotated.map(|(t, _)| t), Some(old));
    let tags = entry_tags(&state, id, cx);
    state.update(cx, |s, cx| {
        s.refresh_backups();
        s.request_restore(backup, cx);
        s.confirm_restore(cx);
        s.restore_backup(secret(PW), cx);
    });
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert!(!s.locked);
        let toast = s.toast.as_ref().unwrap().message.to_string();
        assert!(toast.starts_with("Restored from"), "{toast}");
        assert_eq!(s.local_session().map(|l| (l.tag, l.epoch)), rotated);
        assert!(s.foreign_strip().is_none());
    });
    let after = entry_tags(&state, id, cx);
    assert_eq!(after[..3], tags[..3], "nothing re-claimed");
    // The saved restore wrote a file newer than the anchor: the stale-file flag went.
    assert_eq!(after[3], None);
}

/// A wrong password in the action: the prompt's usual feedback, nothing changed.
#[gpui::test]
fn wrong_password_in_the_action_changes_nothing(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let real = make_real(dir.path());
    let (state, bio) = new_state(cx);
    enrolled_real(&state, &real, cx);
    let impostor = make_impostor(&real, PW, dir.path());
    open_and_unlock(&state, &impostor, IMPOSTOR_PW, cx);
    let before = settings_json(&state, cx);
    let calls = bio.calls().len();
    use_this_vault(&state, "not the password", false, cx);
    state.read_with(cx, |s, _| {
        assert_eq!(
            s.security.error.as_deref(),
            Some("The master password is wrong.")
        );
        assert_eq!(s.security.form, Some(SecurityForm::UseThisVault));
        assert!(s.foreign_strip().is_some());
    });
    assert_eq!(settings_json(&state, cx), before);
    assert_eq!(bio.calls().len(), calls);
}

/// The strip is never up for an owning session, a fresh vault, or while locked, and the
/// action does nothing there.
#[gpui::test]
fn strip_never_shows_for_an_owner_a_fresh_vault_or_while_locked(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let real = make_real(dir.path());
    let (state, _bio) = new_state(cx);
    open_and_unlock(&state, &real, PW, cx);
    state.update(cx, |s, cx| {
        assert!(s.foreign_strip().is_none(), "a fresh vault id on this Mac");
        s.request_use_this_vault(cx);
        assert!(!s.settings_open && s.security.form.is_none());
    });
    relock_and_unlock(&state, PW, cx);
    state.read_with(cx, |s, _| assert!(s.foreign_strip().is_none(), "the owner"));
    let impostor = make_impostor(&real, PW, dir.path());
    open_and_unlock(&state, &impostor, IMPOSTOR_PW, cx);
    state.update(cx, |s, cx| {
        assert!(s.foreign_strip().is_some());
        s.lock(cx);
        assert!(s.foreign_strip().is_none(), "locked");
    });
    state.update(cx, |s, cx| {
        s.create_vault(dir.path().join("new.vault"), secret(PW), cx)
    });
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert!(!s.locked);
        assert!(s.foreign_strip().is_none(), "a created vault");
    });
}

/// vault-core caps a header at 256 key slots: enabling Touch ID on a (planted) file already
/// at the cap is refused through the enrolment error, never a panic.
#[gpui::test]
fn touch_id_on_a_header_at_the_slot_cap_is_refused(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let real = make_real(dir.path());
    {
        let mut v = SyncedVault::open(&real, Uuid::new_v4(), Arc::new(NoopHooks)).unwrap();
        v.unlock(&secret(PW)).unwrap();
        let kek = vault_core::SecretVec::new(vec![9u8; 32]);
        v.edit(|v| while v.try_add_enclave_slot(&kek, 1).is_ok() {})
            .unwrap();
        assert_eq!(
            v.vault().unwrap().slots().count(),
            vault_core::format::MAX_SLOTS
        );
        v.save().unwrap();
    }
    let (state, bio) = new_state(cx);
    open_and_unlock(&state, &real, PW, cx);
    state.update(cx, |s, cx| s.enable_touch_id(cx));
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert!(!s.touch_enabled());
        let toast = s.toast.as_ref().unwrap().message.to_string();
        assert!(toast.starts_with("Could not enable Touch ID: "), "{toast}");
        assert_eq!(
            s.unlocked_vault().unwrap().slots().count(),
            vault_core::format::MAX_SLOTS,
            "nothing added"
        );
    });
    assert!(!bio.calls().iter().any(|c| matches!(c, Call::Enroll(..))));
}

/// This Mac's backups root (owner decision 2026-12-01): an owning session uses
/// `<support>/backups/` (vault-sync adds `<vault id>/`); a session whose id has another
/// file's entries uses `<support>/backups/other/` and never writes, lists or prunes the
/// owner's folder. Unsaved copies an earlier build left in `<support>/unsaved[/other]/<id>/`
/// move into the session's folder when it opens and are listed; the emptied old folders go.
#[gpui::test]
fn backups_root_per_session_and_old_unsaved_copies_move(cx: &mut TestAppContext) {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tempfile::tempdir().unwrap();
    let base = tempfile::tempdir().unwrap();
    let base = base.path().to_owned();
    let (owner_root, foreign_root) = (base.join("backups"), base.join("backups").join("other"));
    let real = make_real(dir.path());
    let (state, _bio) = new_state(cx);
    state.update(cx, |s, _| s.set_local_dir(base.clone()));
    let id = enrolled_real(&state, &real, cx);
    let ours = |s: &AppState| s.vault.as_ref().unwrap().backups_vault_dir();
    state.read_with(cx, |s, _| {
        assert_eq!(s.session_backups_root(), Some(owner_root.clone()));
        assert_eq!(ours(s), Some(owner_root.join(id.to_string())));
    });
    // Copies an earlier build kept for each session, named as vault-sync names them; a
    // name already taken in the new folder stays where it is.
    let old_own = base.join("unsaved").join(id.to_string());
    let old_foreign = base.join("unsaved").join("other").join(id.to_string());
    let bytes = std::fs::read(real.join("vault.bin")).unwrap();
    for d in [&old_own, &old_foreign] {
        std::fs::create_dir_all(d).unwrap();
        std::fs::write(d.join("t-2020-01-01T00-00-00Z-unsaved.vault.bin"), &bytes).unwrap();
    }
    std::os::unix::fs::symlink(
        &real,
        old_own.join("t-2020-01-02T00-00-00Z-unsaved.vault.bin"),
    )
    .unwrap();
    let owner_files = |id: Uuid| {
        let mut names: Vec<_> = std::fs::read_dir(owner_root.join(id.to_string()))
            .map(|d| d.map(|e| e.unwrap().file_name()).collect())
            .unwrap_or_default();
        names.sort();
        names
    };
    let before = owner_files(id);
    let impostor = make_impostor(&real, PW, dir.path());
    open_and_unlock(&state, &impostor, IMPOSTOR_PW, cx);
    state.read_with(cx, |s, _| {
        assert_eq!(s.session_backups_root(), Some(foreign_root.clone()));
        assert_eq!(ours(s), Some(foreign_root.join(id.to_string())));
    });
    assert!(
        foreign_root
            .join(id.to_string())
            .join("t-2020-01-01T00-00-00Z-unsaved.vault.bin")
            .is_file()
    );
    assert!(!old_foreign.exists() && !base.join("unsaved").join("other").exists());
    assert!(
        old_own.exists(),
        "the owner's old copies wait for the owner"
    );
    // The impostor's package refuses saves: its lock keeps the edits in its own folder.
    let mode = |m| std::fs::set_permissions(&impostor, std::fs::Permissions::from_mode(m)).unwrap();
    mode(0o500);
    state.update(cx, |s, cx| {
        let vault = s.vault.as_mut().unwrap();
        let device = vault.device_id();
        vault
            .edit(|v| v.insert(Item::new("Unsaved bait", device, 7), 7))
            .unwrap();
        s.lock(cx);
        let toast = s.toast.as_ref().expect("a lock toast").message.to_string();
        assert!(toast.ends_with(LOCK_KEPT), "{toast}");
    });
    mode(0o700);
    assert_eq!(owner_files(id), before, "the owner's folder untouched");
    let copies = std::fs::read_dir(foreign_root.join(id.to_string()))
        .unwrap()
        .count();
    // The moved copy, the impostor unlock's first snapshot (03 §4: its own key has no
    // snapshot here) and the lock's Unsaved copy.
    assert_eq!(
        copies, 3,
        "the moved copy, the unlock's snapshot and the lock's"
    );
    // The real vault again: back to its own folder, its old copy moved and listed; the
    // link is never followed or moved, so the old folder stays with it alone.
    open_and_unlock(&state, &real, PW, cx);
    state.update(cx, |s, _| {
        assert_eq!(s.session_backups_root(), Some(owner_root.clone()));
        assert_eq!(ours(s), Some(owner_root.join(id.to_string())));
        s.refresh_backups();
        let moved = owner_root
            .join(id.to_string())
            .join("t-2020-01-01T00-00-00Z-unsaved.vault.bin");
        assert!(
            s.sync
                .backups
                .iter()
                .any(|b| b.path == moved && b.kind == vault_sync::BackupKind::Unsaved),
            "{:?}",
            s.sync.backups
        );
    });
    let left: Vec<_> = std::fs::read_dir(&old_own)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(left, ["t-2020-01-02T00-00-00Z-unsaved.vault.bin"]);
    assert!(
        !owner_root
            .join(id.to_string())
            .join("t-2020-01-02T00-00-00Z-unsaved.vault.bin")
            .exists()
    );
}

/// Nothing in the old folder is replaced: a name taken in the new folder stays behind.
#[test]
fn old_unsaved_copy_never_replaces_a_file() {
    let base = tempfile::tempdir().unwrap();
    let id = Uuid::new_v4();
    let (old, root) = (base.path().join("unsaved"), base.path().join("backups"));
    let name = "t-2020-01-01T00-00-00Z-unsaved.vault.bin";
    for (d, body) in [(&old, "old"), (&root, "new")] {
        std::fs::create_dir_all(d.join(id.to_string())).unwrap();
        std::fs::write(d.join(id.to_string()).join(name), body).unwrap();
    }
    super::local_backups::move_old_unsaved(&old, &root, id, &old);
    let read = |d: &std::path::Path| std::fs::read_to_string(d.join(id.to_string()).join(name));
    assert_eq!(read(&root).unwrap(), "new");
    assert_eq!(read(&old).unwrap(), "old", "left in place");
}

/// A vault id with another file's entries but no Touch ID setup: Touch ID is still refused
/// (the session writes no local state), with the text that points at the action.
#[gpui::test]
fn foreign_session_without_a_touch_id_entry_refuses_touch_id(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let real = make_real(dir.path());
    let (state, _bio) = new_state(cx);
    open_and_unlock(&state, &real, PW, cx);
    let impostor = make_impostor(&real, PW, dir.path());
    open_and_unlock(&state, &impostor, IMPOSTOR_PW, cx);
    state.read_with(cx, |s, _| {
        assert!(s.local_foreign() && !s.touch_foreign());
        assert_eq!(s.touch_enable_blocker(), Some(TOUCH_ID_FOREIGN));
        assert_eq!(s.foreign_strip().unwrap().message(), FOREIGN_STRIP);
    });
}

/// A version 3 impostor upgraded by its password unlock never removes the real vault's
/// Touch ID Keychain item (the upgrade's clean-up is for the vault's own setup only).
#[gpui::test]
fn upgrading_an_impostor_never_removes_the_real_touch_id_item(cx: &mut TestAppContext) {
    const V3: &[u8] = include_bytes!("../../../vault-core/tests/fixtures/v3-basic.vault");
    const FIXTURE_PW: &str = "correct horse battery staple";
    let dir = tempfile::tempdir().unwrap();
    // Roles swapped: a re-key moves a file to version 4, so the "real" vault here is the
    // re-keyed copy (password IMPOSTOR_PW) and the version 3 original, same id and the old
    // key, is the other file.
    let impostor = package(dir.path(), "old.vault", V3);
    let real = make_impostor(&impostor, FIXTURE_PW, &dir.path().join("r"));
    let (state, bio) = new_state(cx);
    open_and_unlock(&state, &real, IMPOSTOR_PW, cx);
    state.update(cx, |s, cx| s.enable_touch_id(cx));
    cx.run_until_parked();
    let id = state.read_with(cx, |s, _| {
        assert!(s.touch_enabled());
        s.vault_id.unwrap()
    });
    let keychain = bio.with(|i| i.enrolled.clone());
    let calls = bio.calls().len();
    open_and_unlock(&state, &impostor, FIXTURE_PW, cx);
    state.read_with(cx, |s, _| {
        let v = s.unlocked_vault().unwrap();
        assert_eq!(v.header().format_version, vault_core::FORMAT_VERSION);
        // No "enable Touch ID again" in another file's session.
        assert_eq!(
            s.toast.as_ref().unwrap().message.to_string(),
            upgraded_short()
        );
        assert!(s.settings.touch_id.contains_key(&id));
    });
    assert!(!bio.calls()[calls..].contains(&Call::Unenroll(id)));
    assert_eq!(bio.with(|i| i.enrolled.clone()), keychain);
}

/// The "newer version" card is for format 6 and up now; 5 is this build's own.
#[test]
fn newer_version_starts_at_six() {
    use vault_core::VaultError::UnsupportedVersion;
    // The one place the current version is pinned.
    assert_eq!(vault_core::FORMAT_VERSION, 5);
    assert_eq!(upgraded_short(), "Vault upgraded to format 5.");
    assert!(newer_version(&SyncError::Vault(UnsupportedVersion(6))));
    assert!(newer_version(&SyncError::Vault(UnsupportedVersion(
        u16::MAX
    ))));
    for v in [0, 1, 3, 4, 5] {
        assert!(
            !newer_version(&SyncError::Vault(UnsupportedVersion(v))),
            "{v}"
        );
    }
}

/// Starts "Use this vault on this Mac" (past the confirm) with `pw`, then runs `meanwhile`
/// before the password check comes back.
fn start_action_then(
    state: &Entity<AppState>,
    pw: &str,
    cx: &mut TestAppContext,
    meanwhile: impl FnOnce(&mut AppState, &mut gpui::Context<AppState>),
) {
    state.update(cx, |s, cx| {
        s.request_use_this_vault(cx);
        s.confirm_use_old_file(cx);
        s.use_this_vault(secret(pw), cx);
        assert_eq!(s.busy, Some(Busy::UsingThisVault));
        meanwhile(s, cx);
    });
    cx.run_until_parked();
}

/// A lock while the action's password check runs: the password was right, so the step
/// still finishes in one piece (Keychain item removed and every entry written for this
/// file); the next unlock shows no strip.
#[gpui::test]
fn action_interrupted_by_a_lock_finishes_in_one_step(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let real = make_real(dir.path());
    let (state, bio) = new_state(cx);
    let id = enrolled_real(&state, &real, cx);
    let impostor = make_impostor(&real, PW, dir.path());
    open_and_unlock(&state, &impostor, IMPOSTOR_PW, cx);
    let tag = tag_of(&state, cx);
    start_action_then(&state, IMPOSTOR_PW, cx, |s, cx| s.lock(cx));
    assert!(bio.calls().contains(&Call::Unenroll(id)));
    assert_eq!(
        entry_tags(&state, id, cx),
        [None, Some(tag), Some(tag), None]
    );
    unlock(&state, IMPOSTOR_PW, cx);
    state.read_with(cx, |s, _| assert!(s.foreign_strip().is_none()));
}

/// A vault close while the action's password check runs: the result is dropped before
/// anything is removed or written (the Keychain removal happens in the same main-thread
/// step as the rewrite), so the entries stay foreign, the strip shows at the next unlock and
/// the action can be repeated. Closing is not refused: it is safe.
#[gpui::test]
fn action_interrupted_by_a_close_changes_nothing_and_can_repeat(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let real = make_real(dir.path());
    let (state, bio) = new_state(cx);
    let id = enrolled_real(&state, &real, cx);
    let impostor = make_impostor(&real, PW, dir.path());
    open_and_unlock(&state, &impostor, IMPOSTOR_PW, cx);
    let before = settings_json(&state, cx);
    let calls = bio.calls().len();
    start_action_then(&state, IMPOSTOR_PW, cx, |s, cx| s.close_vault(cx));
    state.read_with(cx, |s, _| assert!(s.vault.is_none() && s.busy.is_none()));
    assert_eq!(settings_json(&state, cx), before, "nothing half-written");
    assert_eq!(bio.calls().len(), calls, "Keychain untouched");
    open_and_unlock(&state, &impostor, IMPOSTOR_PW, cx);
    state.read_with(cx, |s, _| assert!(s.foreign_strip().is_some()));
    use_this_vault(&state, IMPOSTOR_PW, false, cx);
    assert!(bio.calls().contains(&Call::Unenroll(id)));
    state.read_with(cx, |s, _| assert!(s.foreign_strip().is_none()));
}

/// Two files of one id at the SAME key epoch with different keys: here the real vault
/// rotated once on another device (epoch 1) and an impostor made from its earlier copy
/// (epoch 1 too). The ordinary strip and the plain confirm, a claim, then the real vault
/// shows the ordinary strip and is claimed back.
#[gpui::test]
fn impostor_at_an_equal_epoch_gets_the_ordinary_strip_and_the_confirm(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let real = make_real(dir.path());
    let impostor = make_impostor(&real, PW, dir.path());
    rotate_elsewhere(&real, PW);
    let (state, _bio) = new_state(cx);
    open_and_unlock(&state, &real, PW, cx);
    let (id, real_tag) = state.read_with(cx, |s, _| {
        assert_eq!(s.local_session().unwrap().epoch, 1);
        (s.vault_id.unwrap(), s.local_tag().unwrap())
    });
    open_and_unlock(&state, &impostor, IMPOSTOR_PW, cx);
    let impostor_tag = state.read_with(cx, |s, _| {
        assert_eq!(s.local_session().unwrap().epoch, 1);
        assert_eq!(s.foreign_strip().unwrap().message(), FOREIGN_STRIP);
        s.local_tag().unwrap()
    });
    use_this_vault(&state, IMPOSTOR_PW, false, cx);
    assert_eq!(entry_tags(&state, id, cx)[1..3], [Some(impostor_tag); 2]);
    open_and_unlock(&state, &real, PW, cx);
    state.read_with(cx, |s, _| {
        assert_eq!(s.foreign_strip().unwrap().message(), FOREIGN_STRIP);
    });
    use_this_vault(&state, PW, false, cx);
    assert_eq!(entry_tags(&state, id, cx)[1..3], [Some(real_tag); 2]);
}

/// I-30 (security review 2026-12-04): a file of the same id and an EQUAL key epoch under
/// another key, put in place while this session is locked and opened with the same
/// password, is not re-claimed: a key replacement always raises the epoch, so it is another
/// file. Foreign strip, entries untouched, Touch ID refused; "Use this vault on this Mac"
/// still takes it over. Built as two independent rotations of one copy (both epoch 1).
#[gpui::test]
fn equal_epoch_file_swapped_in_session_is_foreign(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let real = make_real(dir.path());
    let bytes = std::fs::read(real.join(VAULT_FILE_NAME)).unwrap();
    let sibling = package(dir.path(), "sibling.vault", &bytes);
    rotate_elsewhere(&sibling, PW);
    std::thread::sleep(std::time::Duration::from_millis(5));
    rotate_elsewhere(&real, PW);
    let (state, bio) = new_state(cx);
    open_and_unlock(&state, &real, PW, cx);
    let id = state.read_with(cx, |s, _| s.vault_id.unwrap());
    let real_tag = tag_of(&state, cx);
    state.update(cx, |s, cx| s.lock(cx));
    std::fs::write(
        real.join(VAULT_FILE_NAME),
        std::fs::read(sibling.join(VAULT_FILE_NAME)).unwrap(),
    )
    .unwrap();
    let before = settings_json(&state, cx);
    unlock(&state, PW, cx);
    let sibling_tag = tag_of(&state, cx);
    assert_ne!(sibling_tag, real_tag);
    assert_eq!(entry_tags(&state, id, cx)[1..3], [Some(real_tag); 2]);
    assert_eq!(settings_json(&state, cx), before, "nothing written");
    state.read_with(cx, |s, _| {
        assert_eq!(s.local.map(|l| l.epoch), Some(1));
        assert!(s.local_foreign());
        assert_eq!(s.foreign_strip().map(|f| f.message()), Some(FOREIGN_STRIP));
        assert_eq!(s.touch_enable_blocker(), Some(TOUCH_ID_FOREIGN));
    });
    assert!(!bio.calls().iter().any(|c| matches!(c, Call::Unenroll(_))));
    use_this_vault(&state, PW, false, cx);
    assert_eq!(entry_tags(&state, id, cx)[1..3], [Some(sibling_tag); 2]);
}

/// The confirm obeys the app's 500 ms guard for in-place destructive confirms.
#[gpui::test]
fn use_this_vault_confirm_obeys_the_guard(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let real = make_real(dir.path());
    let (state, _bio) = new_state(cx);
    open_and_unlock(&state, &real, PW, cx);
    let impostor = make_impostor(&real, PW, dir.path());
    open_and_unlock(&state, &impostor, IMPOSTOR_PW, cx);
    state.update(cx, |s, cx| {
        s.confirm_guard = super::CONFIRM_GUARD;
        s.request_use_this_vault(cx);
        s.confirm_use_old_file(cx);
        assert!(!s.security.use_confirmed, "too soon");
    });
    cx.executor().advance_clock(super::CONFIRM_GUARD);
    state.update(cx, |s, cx| {
        s.confirm_use_old_file(cx);
        assert!(s.security.use_confirmed);
    });
}

/// Re-entering the password after the file's key changed (key-mismatch prompt): the save on
/// that thread takes no snapshot, and a lock made while it ran keeps the unsaved edits only
/// after the new key is judged. The key rotated elsewhere: the owner's folder. vault-sync
/// never adopts a lower key epoch here, so a foreign verdict is planted (another file's
/// entry for this id, as a takeover elsewhere would leave): the edits go to
/// `backups/other/<id>` and the owner's folder is untouched.
#[gpui::test]
fn key_mismatch_reentry_keeps_edits_in_the_judged_folder(cx: &mut TestAppContext) {
    use std::os::unix::fs::PermissionsExt as _;
    for foreign in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let base = tempfile::tempdir().unwrap();
        let base = base.path().to_owned();
        let real = make_real(dir.path());
        let (state, _bio) = new_state(cx);
        state.update(cx, |s, _| s.set_local_dir(base.clone()));
        open_and_unlock(&state, &real, PW, cx);
        let id = state.read_with(cx, |s, _| s.vault_id.unwrap());
        let (owner, other) = (
            base.join("backups").join(id.to_string()),
            base.join("backups/other").join(id.to_string()),
        );
        let files = |d: &Path| {
            let mut names: Vec<_> = std::fs::read_dir(d)
                .map(|d| d.map(|e| e.unwrap().file_name()).collect())
                .unwrap_or_default();
            names.sort();
            names
        };
        rotate_elsewhere(&real, PW);
        state.update(cx, |s, cx| {
            let vault = s.vault.as_mut().unwrap();
            let device = vault.device_id();
            vault
                .edit(|v| v.insert(Item::new("Edit", device, 5), 5))
                .unwrap();
            s.vault_changed();
            s.save_now(cx);
        });
        cx.run_until_parked();
        state.update(cx, |s, cx| s.poll_sync(cx));
        cx.run_until_parked();
        if foreign {
            state.update(cx, |s, _| {
                let stranger = LocalSession {
                    tag: LocalTag([0x5a; 32]),
                    epoch: 0,
                };
                s.settings
                    .stale_vaults
                    .insert(id, Tagged::new(stranger, StaleMark {}));
            });
        }
        let before = files(&owner);
        let mode = |m| std::fs::set_permissions(&real, std::fs::Permissions::from_mode(m)).unwrap();
        // The thread's save fails, so the lock made meanwhile has edits to keep.
        mode(0o500);
        state.update(cx, |s, cx| {
            assert!(s.sync.key_mismatch, "{:?}", s.sync_status);
            s.toast = None;
            s.resolve_key_mismatch(secret(PW), cx);
            s.lock(cx);
        });
        cx.run_until_parked();
        mode(0o700);
        state.read_with(cx, |s, _| {
            assert!(s.locked);
            let toast = s.toast.as_ref().map(|t| t.message.to_string());
            assert!(
                toast.as_deref().is_some_and(|t| t.ends_with(LOCK_KEPT)),
                "{toast:?} (foreign: {foreign})"
            );
            assert_eq!(s.local_foreign(), foreign);
        });
        let kept = |d: &Path| {
            files(d)
                .iter()
                .filter(|n| n.to_string_lossy().contains("-unsaved"))
                .count()
        };
        if foreign {
            assert_eq!(files(&owner), before, "the owner's folder untouched");
            assert_eq!(kept(&other), 1, "{:?}", files(&other));
        } else {
            assert_eq!(kept(&owner), 1, "{:?}", files(&owner));
            assert!(files(&other).is_empty());
        }
    }
}

// I-31 (security review 2026-12-04): with no Touch ID entry of its own for a vault id, a
// session never removes that id's Keychain item (and enclave key).

const V3_BASIC: &[u8] = include_bytes!("../../../vault-core/tests/fixtures/v3-basic.vault");
const V3_PW: &str = "correct horse battery staple";

/// settings.json lost or reset: every per-vault entry of `id` gone.
fn forget_settings_of(state: &Entity<AppState>, id: Uuid, cx: &mut TestAppContext) {
    state.update(cx, |s, _| {
        let st = &mut s.settings;
        st.touch_id.remove(&id);
        st.kdf_seen.remove(&id);
        st.freshness_seen.remove(&id);
        st.stale_vaults.remove(&id);
        st.password_changed.remove(&id);
    });
}

fn unenrolled(bio: &FakeBiometrics) -> bool {
    bio.calls().iter().any(|c| matches!(c, Call::Unenroll(_)))
}

/// The report's path: the real vault enrolled, settings.json reset, then an older-format
/// copy with the same vault id is opened with the password. Its upgrade to format 4 must
/// not remove the real vault's Keychain item.
#[gpui::test]
fn upgrade_without_a_touch_id_entry_keeps_the_keychain_item(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let real = package(dir.path(), "real.vault", V3_BASIC);
    let copy = package(dir.path(), "copy.vault", V3_BASIC);
    let (state, bio) = new_state(cx);
    open_and_unlock(&state, &real, V3_PW, cx);
    state.update(cx, |s, cx| s.enable_touch_id(cx));
    cx.run_until_parked();
    let id = state.read_with(cx, |s, _| {
        assert!(s.touch_enabled(), "{:?}", s.toast);
        s.vault_id.unwrap()
    });
    state.update(cx, |s, cx| s.close_vault(cx));
    forget_settings_of(&state, id, cx);
    open_and_unlock(&state, &copy, V3_PW, cx);
    state.read_with(cx, |s, _| {
        assert_eq!(
            s.unlocked_vault().unwrap().header().format_version,
            vault_core::FORMAT_VERSION,
            "upgraded"
        );
    });
    assert!(!unenrolled(&bio), "{:?}", bio.calls());
    assert!(bio.is_enrolled(id));
}

/// The same with this Mac's key replacement run on another file of that id: the file's
/// enclave slots go with its old key, the real vault's Keychain item stays.
#[gpui::test]
fn key_replacement_without_a_touch_id_entry_keeps_the_keychain_item(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let real = make_real(dir.path());
    let (state, bio) = new_state(cx);
    let id = enrolled_real(&state, &real, cx);
    state.update(cx, |s, cx| s.close_vault(cx));
    forget_settings_of(&state, id, cx);
    let impostor = make_impostor(&real, PW, dir.path());
    open_and_unlock(&state, &impostor, IMPOSTOR_PW, cx);
    let before = tag_of(&state, cx);
    state.update(cx, |s, cx| s.rotate_key(secret(IMPOSTOR_PW), cx));
    cx.run_until_parked();
    assert_ne!(tag_of(&state, cx), before, "the replacement ran");
    assert!(!unenrolled(&bio), "{:?}", bio.calls());
    assert!(bio.is_enrolled(id));
}
