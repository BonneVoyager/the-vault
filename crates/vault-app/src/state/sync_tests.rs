//! Real `SyncedVault`s on a temp dir with the real watcher: device A is the app state,
//! device B a second instance writing the same file. Waits are deadline loops around
//! the app's tick, never bare sleeps for a positive assertion.

use std::fs;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use gpui::{AppContext as _, Entity, TestAppContext};
use vault_core::{
    ExposeSecret as _, Field, FieldKind, Item, KdfParams, MergeReport, SecretString, Uuid,
};
use vault_sync::{NoopHooks, RestoreOutcome, SaveBlocked};

use super::super::FreshnessSeen;
use super::super::backups::{
    RESTORE_CONFIRM, RESTORE_EXHAUSTED, RESTORE_LATER_KEY, RESTORE_REPLACED, restored_message,
};
use super::super::bounded_text::DISK_NAME_MAX;
use super::super::local;
use super::super::save_blocked::{FOLDER_MOVED, OLDER_VERSION_SAVE};
use super::super::session::AUTOSAVE_DEBOUNCE;
use super::*;
use crate::text;

const PW: &str = "correct horse";
const DEADLINE: Duration = Duration::from_secs(20);

fn secret(s: &str) -> SecretString {
    SecretString::new(s.into())
}

/// App state unlocked on a vault with one login (username, password, url), plus a
/// second unlocked instance of the same file.
fn two_devices(dir: &Path, cx: &mut TestAppContext) -> (Entity<AppState>, SyncedVault, Uuid) {
    let path = dir.join("t.vault");
    let mut vault = SyncedVault::create(
        &path,
        &secret(PW),
        KdfParams::for_tests(),
        Uuid::new_v4(),
        Arc::new(NoopHooks),
    )
    .unwrap();
    let device = vault.device_id();
    let id = vault
        .edit(|v| {
            let mut gh = Item::new("GitHub", device, 10);
            gh.fields = vec![
                Field::new("username", FieldKind::Text, secret("chris"), 10),
                Field::new("password", FieldKind::Password, secret("old"), 10),
                Field::new("url", FieldKind::Url, secret("https://github.com"), 10),
            ];
            v.insert(gh, 10)
        })
        .unwrap();
    vault.save().unwrap();
    let state = cx.new(|_| AppState::new(Uuid::new_v4(), Vec::new(), false));
    state.update(cx, |s, _| {
        s.install(vault, false);
        s.unlocked();
        s.selection = Some(id);
    });
    let mut other = SyncedVault::open(&path, Uuid::new_v4(), Arc::new(NoopHooks)).unwrap();
    other.unlock(&secret(PW)).unwrap();
    (state, other, id)
}

/// Ticks the app (poll + events) until `done` holds or the deadline passes.
fn wait_for(
    state: &Entity<AppState>,
    cx: &mut TestAppContext,
    done: impl Fn(&AppState) -> bool,
) -> bool {
    let start = Instant::now();
    while start.elapsed() < DEADLINE {
        state.update(cx, |s, cx| s.tick(0.0, cx));
        if state.read_with(cx, |s, _| done(s)) {
            return true;
        }
        thread::sleep(Duration::from_millis(25));
    }
    false
}

fn set_remote(other: &mut SyncedVault, id: Uuid, name: &str, value: &str) {
    other
        .edit(|v| {
            // By id, found through core's name lookup (names are not identities).
            let field = v.get(id).and_then(|it| it.field(name)).map(|f| f.id);
            v.update(id, 20, |it| {
                if let Some(f) = it.fields.iter_mut().find(|f| Some(f.id) == field) {
                    f.value = secret(value);
                }
            })
        })
        .unwrap()
        .unwrap();
}

#[gpui::test]
fn merged_during_edit_badges_only_touched_remote_fields(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, mut other, id) = two_devices(dir.path(), cx);
    state.update(cx, |s, cx| {
        s.begin_edit(cx);
        // Rows 0..3 are username, password, url. Touch username and password here.
        s.set_edit_value(0, secret("chris2"), cx);
        s.set_edit_value(1, secret("mine"), cx);
    });
    // Elsewhere: password (touched here) and url (untouched here) change.
    set_remote(&mut other, id, "password", "theirs");
    set_remote(&mut other, id, "url", "https://github.com/login");
    other.save().unwrap();

    assert!(wait_for(&state, cx, |s| {
        s.edit_buffer().is_some_and(|b| !b.remote_fields.is_empty())
    }));
    state.read_with(cx, |s, _| {
        let b = s.edit_buffer().unwrap();
        assert_eq!(
            b.remote_fields,
            vec![1],
            "only the touched, remotely changed row"
        );
        assert!(!b.remote_title);
        // The edit buffer is kept; the stored item has the remote values.
        assert_eq!(b.item.fields[1].value.expose_secret(), "mine");
        let stored = s.unlocked_vault().unwrap().get(id).unwrap();
        assert_eq!(
            stored.field("url").unwrap().value.expose_secret(),
            "https://github.com/login"
        );
        assert_eq!(
            s.toast.as_ref().map(|t| t.message.to_string()).as_deref(),
            Some("Vault updated from another device")
        );
    });

    // The user's edit wins on save; the untouched remote change survives.
    state.update(cx, |s, cx| s.save_edit(cx));
    state.read_with(cx, |s, _| {
        let stored = s.unlocked_vault().unwrap().get(id).unwrap();
        assert_eq!(
            stored.field("password").unwrap().value.expose_secret(),
            "mine"
        );
        assert_eq!(
            stored.field("url").unwrap().value.expose_secret(),
            "https://github.com/login"
        );
    });
}

#[gpui::test]
fn synthetic_merge_marks_title_and_new_mode_is_ignored(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _other, id) = two_devices(dir.path(), cx);
    let changed = MergeReport {
        updated: 1,
        ..MergeReport::default()
    };
    state.update(cx, |s, cx| {
        s.begin_edit(cx);
        s.set_edit_title("Mine".into(), cx);
        let vault = s.vault.as_mut().unwrap();
        vault
            .edit(|v| v.update(id, 30, |it| it.title = "Theirs".into()))
            .unwrap()
            .unwrap();
        s.handle_sync_event(SyncEvent::Merged(changed.into()), cx);
        let b = s.edit_buffer().unwrap();
        assert!(b.remote_title);
        assert!(b.remote_fields.is_empty());

        // During New: nothing to compare, nothing marked, no panic.
        s.cancel_edit(cx);
        s.begin_new(crate::templates::Template::Note, String::new(), cx);
        s.handle_sync_event(SyncEvent::Merged(changed.into()), cx);
        assert!(s.edit_buffer().unwrap().remote_fields.is_empty());
    });
}

#[gpui::test]
fn missing_primary_is_written_again_by_autosave(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _other, _) = two_devices(dir.path(), cx);
    let path = dir.path().join("t.vault").join("vault.bin");
    fs::remove_file(&path).unwrap();
    assert!(wait_for(&state, cx, |s| s
        .toast
        .as_ref()
        .is_some_and(|t| t.message.contains("went missing"))));
    cx.executor().advance_clock(AUTOSAVE_DEBOUNCE);
    cx.run_until_parked();
    let bytes = fs::read(&path).expect("vault.bin recreated");
    assert!(vault_core::LockedVault::parse(&bytes).is_ok());
    state.read_with(cx, |s, _| assert!(!s.vault.as_ref().unwrap().is_dirty()));
}

#[gpui::test]
fn corrupt_banner_shows_and_clears_on_next_save(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _other, _) = two_devices(dir.path(), cx);
    let path = dir.path().join("t.vault").join("vault.bin");
    // Rename in, so the watcher never sees a half-written file.
    let tmp = dir.path().join(".garbage.tmp");
    fs::write(&tmp, b"definitely not a vault").unwrap();
    fs::rename(&tmp, &path).unwrap();

    assert!(wait_for(&state, cx, |s| s.sync.corrupt));
    state.read_with(cx, |s, _| assert!(s.sync.has_banner()));
    // The autosave scheduled by the event rewrites the file from memory.
    cx.executor().advance_clock(AUTOSAVE_DEBOUNCE);
    cx.run_until_parked();
    state.update(cx, |s, cx| s.tick(0.0, cx));
    state.read_with(cx, |s, _| {
        assert!(!s.sync.corrupt, "a successful save clears the banner");
        assert!(s.sync.last_saved.is_some());
    });
    let bytes = fs::read(&path).unwrap();
    assert!(vault_core::LockedVault::parse(&bytes).is_ok());
}

/// L-01 through the key-mismatch prompt: a wrong password after another device changed
/// the file's KDF costs names the change, as the unlock card does.
#[gpui::test]
fn key_mismatch_wrong_password_names_changed_kdf(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, mut other, _) = two_devices(dir.path(), cx);
    state.update(cx, |s, _| {
        let seen = super::super::KdfSeen::from(&KdfParams::for_tests());
        let tag = s.local_session().unwrap();
        s.settings
            .kdf_seen
            .insert(s.vault_id.unwrap(), super::super::Tagged::new(tag, seen));
    });
    let kdf = KdfParams {
        t_cost: 2,
        ..KdfParams::for_tests()
    };
    other
        .edit(|v| v.change_password(&secret(PW), &secret(PW), kdf, 40))
        .unwrap()
        .unwrap();
    // The key rotation is what the cached key notices (a password change alone keeps it).
    other
        .edit(|v| v.rotate_vault_key(&secret(PW), crate::text::now_millis()))
        .unwrap()
        .unwrap();
    other.save().unwrap();
    assert!(wait_for(&state, cx, |s| s.sync.key_mismatch));
    state.update(cx, |s, cx| s.resolve_key_mismatch(secret("wrong"), cx));
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert!(s.sync.key_mismatch, "prompt stays up");
        assert_eq!(
            s.sync.key_mismatch_error.as_deref(),
            Some(super::super::security::KDF_CHANGED)
        );
    });
}

#[gpui::test]
fn key_mismatch_prompt_resolves_via_unlock(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, mut other, _) = two_devices(dir.path(), cx);
    other
        .edit(|v| v.rotate_vault_key(&secret(PW), crate::text::now_millis()))
        .unwrap()
        .unwrap();
    other
        .edit(|v| v.insert(Item::new("from b", Uuid::nil(), 40), 40))
        .unwrap();
    other.save().unwrap();

    assert!(wait_for(&state, cx, |s| s.sync.key_mismatch));
    // Saves fail until resolved, and say so.
    state.update(cx, |s, cx| {
        s.toggle_favorite(cx);
        s.save_now(cx);
        assert!(s.sync.save_failing);
        let toast = s.toast.as_ref().unwrap().message.to_string();
        assert!(toast.starts_with("Could not save"), "{toast}");
    });

    state.update(cx, |s, cx| s.resolve_key_mismatch(secret("wrong"), cx));
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert!(s.sync.key_mismatch, "prompt stays up");
        assert_eq!(
            s.sync.key_mismatch_error.as_deref(),
            Some("Wrong password. Try again.")
        );
        assert!(s.vault.is_some() && !s.locked);
    });

    state.update(cx, |s, cx| s.resolve_key_mismatch(secret(PW), cx));
    cx.run_until_parked();
    state.update(cx, |s, cx| s.tick(0.0, cx));
    state.read_with(cx, |s, _| {
        assert!(!s.sync.key_mismatch);
        assert!(s.sync.key_mismatch_error.is_none());
        let titles: Vec<_> = s
            .unlocked_vault()
            .unwrap()
            .items()
            .map(|i| i.title.clone())
            .collect();
        assert!(titles.contains(&"from b".to_owned()), "{titles:?}");
    });
    state.update(cx, |s, cx| s.save_now(cx));
    state.read_with(cx, |s, _| assert!(!s.sync.save_failing));
}

/// Rotates the key from the second device and waits for the app's prompt.
fn rotate_elsewhere(state: &Entity<AppState>, other: &mut SyncedVault, cx: &mut TestAppContext) {
    other
        .edit(|v| v.rotate_vault_key(&secret(PW), crate::text::now_millis()))
        .unwrap()
        .unwrap();
    other.save().unwrap();
    assert!(wait_for(state, cx, |s| s.sync.key_mismatch));
}

#[gpui::test]
fn lock_during_reverify_keeps_the_mismatch_edits_on_disk(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, mut other, id) = two_devices(dir.path(), cx);
    rotate_elsewhere(&state, &mut other, cx);
    state.update(cx, |s, cx| {
        s.toggle_favorite(cx);
        s.save_now(cx);
        assert!(s.sync.save_failing, "saves fail during the mismatch");
        s.resolve_key_mismatch(secret(PW), cx);
        // ⌘L lands while Argon2 runs, with the vault inside the task.
        s.lock(cx);
    });
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert!(s.locked && s.vault.is_some() && s.busy.is_none());
    });
    let mut reopened = SyncedVault::open(
        &dir.path().join("t.vault"),
        Uuid::new_v4(),
        Arc::new(NoopHooks),
    )
    .unwrap();
    reopened.unlock(&secret(PW)).unwrap();
    assert!(
        reopened.vault().unwrap().get(id).unwrap().favorite,
        "edit saved before lock"
    );
}

#[gpui::test]
fn events_stay_queued_while_the_vault_is_in_a_task(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _other, id) = two_devices(dir.path(), cx);
    state.update(cx, |s, cx| {
        s.begin_edit(cx);
        let mut vault = s.vault.take().unwrap();
        vault.backup_now().unwrap(); // emits BackupTaken
        s.busy = Some(Busy::Reverifying);
        s.tick(0.0, cx);
        assert_eq!(s.sync_events.as_ref().unwrap().len(), 1, "left queued");
        assert!(s.is_editing());
        assert_eq!(s.selection, Some(id));
        // Back from the task: the queue drains.
        s.vault = Some(vault);
        s.busy = None;
        s.tick(0.0, cx);
        assert!(s.sync_events.as_ref().unwrap().is_empty());
        assert!(!s.sync.backups.is_empty());
    });
}

/// The package's save lock held by "another process" (03 §2): the save waits out the
/// lock timeout once (10 s in production, shortened here), toasts, and the autosave
/// retries once 2 s later.
#[gpui::test]
fn busy_save_toasts_and_autosave_retries_once(cx: &mut TestAppContext) {
    vault_sync::shorten_lock_timeout_for_tests(Duration::from_millis(200));
    let dir = tempfile::tempdir().unwrap();
    let (state, _other, _) = two_devices(dir.path(), cx);
    let lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.path().join("t.vault").join(".lock"))
        .unwrap();
    lock.lock().unwrap();
    state.update(cx, |s, cx| {
        s.toggle_favorite(cx);
        s.autosave = None;
        s.autosave_pending = false;
        s.save_now(cx);
        assert_eq!(s.toast.as_ref().unwrap().message.as_ref(), SAVE_BUSY);
        assert!(s.sync.save_failing && s.sync.busy_retried);
        assert!(s.autosave_pending, "one retry scheduled");
    });
    lock.unlock().unwrap();
    cx.executor().advance_clock(AUTOSAVE_DEBOUNCE);
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert!(!s.vault.as_ref().unwrap().is_dirty(), "the retry saved");
        assert!(!s.sync.save_failing && !s.sync.busy_retried);
    });

    // A retry that hits the lock again gives up until the next edit.
    let busy = || Err(SyncError::SaveLockTimeout(dir.path().join("t.vault")));
    state.update(cx, |s, cx| {
        s.autosave_finished(busy(), cx);
        assert!(s.sync.busy_retried && s.autosave_pending);
        s.autosave = None;
        s.autosave_pending = false;
        s.autosave_finished(busy(), cx);
        assert!(!s.autosave_pending, "no second retry");
        assert!(!s.sync.busy_retried, "the next edit's save may retry again");
        assert_eq!(s.toast.as_ref().unwrap().message.as_ref(), SAVE_BUSY);
    });
}

/// The file changed under a save (`PrimaryChangedDuringSave`): a path-free toast, the
/// vault stays dirty, and the one scheduled retry saves it.
#[gpui::test]
fn changed_during_save_retries_once_without_the_path(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _other, _) = two_devices(dir.path(), cx);
    let file = dir.path().join("t.vault").join("vault.bin");
    let changed = || Err(SyncError::PrimaryChangedDuringSave(file.clone()));
    state.update(cx, |s, cx| {
        s.toggle_favorite(cx);
        s.autosave = None;
        s.autosave_pending = false;
        // The save fails once with the error, as vault-sync reports it.
        s.autosave_finished(changed(), cx);
        let message = s.toast.as_ref().unwrap().message.to_string();
        assert_eq!(message, SAVE_CHANGED_RETRYING);
        assert!(!message.contains(&dir.path().display().to_string()));
        assert!(s.vault.as_ref().unwrap().is_dirty(), "still dirty");
        assert!(
            s.sync.busy_retried && s.autosave_pending,
            "one retry scheduled"
        );
    });
    // ...then the retry goes through the real autosave path and succeeds.
    cx.executor().advance_clock(AUTOSAVE_DEBOUNCE);
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert!(!s.vault.as_ref().unwrap().is_dirty(), "the retry saved");
        assert!(!s.sync.save_failing && !s.sync.busy_retried);
    });
    // Failing again right after a retry gives up until the next edit.
    state.update(cx, |s, cx| {
        s.autosave_finished(changed(), cx);
        s.autosave = None;
        s.autosave_pending = false;
        s.autosave_finished(changed(), cx);
        assert!(!s.autosave_pending, "no second retry");
        assert_eq!(s.toast.as_ref().unwrap().message.as_ref(), SAVE_CHANGED);
    });
}

/// A save refused because the vault outgrew the read cap (bug hunt 2026-11-06 M1): a
/// clear danger toast and a status line that stays until a save works, no retry by the
/// autosave or the tick, and the vault stays dirty.
#[gpui::test]
fn too_large_save_shows_a_persistent_message_and_is_not_retried(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _other, _) = two_devices(dir.path(), cx);
    let cap = vault_sync::MAX_VAULT_FILE_SIZE;
    let too_large = || {
        Err(SyncError::VaultTooLarge {
            bytes: cap + 5 * 1024 * 1024 + 1,
            cap,
        })
    };
    let busy = || Err(SyncError::SaveLockTimeout(PathBuf::from("v")));
    let expected = "The vault is too large to save (70 MiB, limit 64 MiB). Remove large \
                    notes or field values (also from Recently Deleted); until then, \
                    changes are not saved.";
    state.update(cx, |s, cx| {
        s.toggle_favorite(cx);
        s.autosave = None;
        s.autosave_pending = false;
        s.autosave_finished(too_large(), cx);
        let toast = s.toast.as_ref().unwrap();
        assert!(toast.danger);
        assert_eq!(toast.message.as_ref(), expected);
        assert_eq!(s.sync_status, SyncStatus::Error(expected.into()));
        assert!(s.sync.save_failing);
        let strip = s.save_blocked().expect("the main window's strip");
        assert_eq!(strip.message.as_ref(), expected);
        assert!(strip.offers_trash);
        assert!(!s.autosave_pending && !s.sync.busy_retried, "not retried");
        assert!(s.vault.as_ref().unwrap().is_dirty());
        // The next edit's refusal does not toast again; the status line carries it.
        s.toast = None;
        s.autosave_finished(too_large(), cx);
        assert!(s.toast.is_none(), "no repeated danger toast");
        assert_eq!(s.sync_status, SyncStatus::Error(expected.into()));
        // The tick does not retry it either, and the status line stays.
        s.poll_sync(cx);
        assert!(!s.autosave_pending);
        assert_eq!(s.sync_status, SyncStatus::Error(expected.into()));
        // Once a save works (the user shrank the vault), the message clears.
        s.save_now(cx);
        assert_eq!(s.sync_status, SyncStatus::Idle);
        assert!(!s.sync.save_failing);
        assert!(
            s.save_blocked().is_none(),
            "the strip goes with the success"
        );
        // While saves keep failing, a transient failure leaves the strip and the
        // status line as they are.
        s.toggle_favorite(cx);
        s.autosave_finished(too_large(), cx);
        s.autosave_finished(busy(), cx);
        assert!(s.save_blocked().is_some());
        assert_eq!(s.sync_status, SyncStatus::Error(expected.into()));
    });
    // A lock and unlock re-read the file: the strip and the status line both clear,
    // and a later run of transient failures does not bring the notice back. The
    // real file is small, so the lock's own save would succeed and clear them first;
    // write it behind the state's back so the lock has nothing to save (a truly
    // too-large lock save leaves the same notice up into the unlock).
    state.update(cx, |s, cx| {
        s.vault.as_mut().unwrap().save().unwrap();
        s.lock(cx);
        assert!(s.sync.save_blocked.is_some(), "still up while locked");
    });
    cx.run_until_parked();
    state.update(cx, |s, cx| s.unlock(secret(PW), cx));
    cx.run_until_parked();
    state.update(cx, |s, cx| {
        assert!(!s.locked);
        assert!(s.save_blocked().is_none());
        assert!(s.sync.save_blocked.is_none());
        assert_eq!(s.sync_status, SyncStatus::Idle);
        s.toggle_favorite(cx);
        s.sync.busy_retried = true;
        s.autosave_finished(busy(), cx);
        assert!(s.sync.save_failing && s.save_blocked().is_none());
    });
}

/// The save-blocked notice and the status line always agree: an unrelated sync error
/// toasts but leaves both; a clean merge (vault-sync's own save worked) and closing
/// the vault clear both.
#[gpui::test]
fn replaced_package_folder_raises_the_strip_until_it_is_back(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _other, _) = two_devices(dir.path(), cx);
    let package = dir.path().join("t.vault");
    let away = dir.path().join("away.vault");
    std::fs::rename(&package, &away).unwrap();
    std::fs::create_dir(&package).unwrap();
    state.update(cx, |s, cx| {
        s.toggle_favorite(cx);
        s.save_now(cx);
        let toast = s.toast.as_ref().unwrap().message.to_string();
        assert!(toast.starts_with("Could not save: "), "{toast}");
        s.poll_sync(cx);
        let strip = s.save_blocked().expect("the strip");
        // The folder case (owner decision 2026-12-07 C): its own text, "Open Vault…"
        // before "Show backups", and the status line says the same.
        assert_eq!(strip.message.as_ref(), FOLDER_MOVED);
        assert!(strip.offers_open_vault && strip.offers_backups && !strip.offers_repair);
        assert_eq!(s.sync_status, SyncStatus::Error(FOLDER_MOVED.into()));
        // Repair says why it cannot run, not "Nothing to repair."
        s.repair_vault_package(cx);
        let toast = s.toast.as_ref().unwrap().message.to_string();
        assert!(
            toast.starts_with("Could not repair the vault package: "),
            "{toast}"
        );
        // Still refused: the strip stays across ticks.
        s.poll_sync(cx);
        assert!(s.save_blocked().is_some());
    });
    // The original folder back: vault-sync lifts the refusal silently; the next tick
    // drops the strip and the pending edit saves.
    std::fs::remove_dir(&package).unwrap();
    std::fs::rename(&away, &package).unwrap();
    state.update(cx, |s, cx| {
        s.poll_sync(cx);
        assert!(s.save_blocked().is_none() && s.sync.save_blocked.is_none());
        assert!(!s.sync.save_failing);
        assert_eq!(s.sync_status, SyncStatus::Idle);
    });
    cx.executor()
        .advance_clock(super::super::session::AUTOSAVE_DEBOUNCE * 2);
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert!(!s.vault.as_ref().unwrap().is_dirty(), "saved once allowed");
    });
}

#[gpui::test]
fn save_blocked_strip_and_status_line_clear_together(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _other, _) = two_devices(dir.path(), cx);
    let cap = vault_sync::MAX_VAULT_FILE_SIZE;
    let refuse = |s: &mut AppState, cx: &mut Context<AppState>| {
        s.toggle_favorite(cx);
        s.autosave_finished(
            Err(SyncError::VaultTooLarge {
                bytes: cap + 1,
                cap,
            }),
            cx,
        );
        let message = s.save_blocked().unwrap().message.clone();
        assert_eq!(s.sync_status, SyncStatus::Error(message.clone()));
        message
    };
    state.update(cx, |s, cx| {
        let message = refuse(s, cx);
        s.handle_sync_event(SyncEvent::Error("merge write-back failed".into()), cx);
        assert_eq!(s.save_blocked().unwrap().message, message);
        assert_eq!(s.sync_status, SyncStatus::Error(message));

        // A merge that leaves the vault clean: vault-sync's save worked.
        s.vault.as_mut().unwrap().save().unwrap();
        s.handle_sync_event(SyncEvent::Merged(MergeReport::default().into()), cx);
        assert!(s.save_blocked().is_none() && s.sync.save_blocked.is_none());
        assert_eq!(s.sync_status, SyncStatus::Idle);
        // Without a notice, a sync error reaches the status line as before.
        s.handle_sync_event(SyncEvent::Error("watcher failed".into()), cx);
        assert_eq!(s.sync_status, SyncStatus::Error("watcher failed".into()));
        // A snapshot failure that is not L-05 toasts and reports like `Error`.
        s.toast = None;
        let message = "backup failed: disk full".to_owned();
        s.handle_sync_event(
            SyncEvent::BackupFailed {
                unsafe_dir: false,
                message: message.clone(),
            },
            cx,
        );
        assert_eq!(s.sync_status, SyncStatus::Error(message.clone().into()));
        assert_eq!(
            s.toast.as_ref().map(|t| t.message.to_string()),
            Some(format!("Sync problem: \u{201c}{message}\u{201d}"))
        );

        refuse(s, cx);
        s.close_vault(cx);
        assert!(s.sync.save_blocked.is_none());
        assert_eq!(s.sync_status, SyncStatus::Idle);
    });
}

/// A lock whose unsaved state is over the read cap: no Unsaved copy can be written, and
/// the danger toast says why instead of the generic text.
#[test]
fn lock_toast_names_a_too_large_vault() {
    let cap = vault_sync::MAX_VAULT_FILE_SIZE;
    let bytes = cap + 5 * 1024 * 1024 + 1;
    let outcome = vault_sync::LockOutcome::Unpreserved(SyncError::VaultTooLarge { bytes, cap });
    let save_error = vault_too_large_message(bytes, cap);
    let toast = super::super::lock_toast(Some(&save_error), &outcome).unwrap();
    assert!(toast.danger);
    assert_eq!(
        toast.message.as_ref(),
        format!(
            "{} Unsaved changes were not kept.",
            vault_too_large_message(bytes, cap)
        )
    );
    // Any other unpreserved lock keeps the generic text.
    let other = vault_sync::LockOutcome::Unpreserved(SyncError::Locked);
    let toast = super::super::lock_toast(None, &other).unwrap();
    assert_eq!(toast.message.as_ref(), super::super::LOCK_LOST);
}

/// A `Merged` whose peer is the file as last read (an empty peer would read as a
/// rolled-back file once the anchor is recorded, I-02).
fn merged(s: &AppState, report: MergeReport) -> SyncEvent {
    let peer = s.vault.as_ref().unwrap().on_disk_freshness().unwrap();
    SyncEvent::Merged(vault_sync::MergeEvent { report, peer })
}

#[gpui::test]
fn save_failing_resets_and_conflicts_autosave(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _other, id) = two_devices(dir.path(), cx);
    state.update(cx, |s, cx| {
        s.sync.save_failing = true;
        s.handle_sync_event(SyncEvent::Merged(MergeReport::default().into()), cx);
        assert!(
            !s.sync.save_failing,
            "a clean merge means saving works again"
        );

        s.sync.save_failing = true;
        s.unlocked();
        assert!(!s.sync.save_failing);

        // An absorbed conflict leaves the vault dirty: autosave it.
        s.vault
            .as_mut()
            .unwrap()
            .edit(|v| v.update(id, 50, |it| it.favorite = true))
            .unwrap()
            .unwrap();
        s.autosave_pending = false;
        s.handle_sync_event(
            SyncEvent::ConflictAbsorbed {
                path: dir.path().join("c.vault"),
                report: MergeReport::default(),
            },
            cx,
        );
        assert!(s.autosave_pending);

        // A re-key raises the password prompt; the Merged after re-verifying clears it
        // and says the new key is in use. Later merges report changes as usual.
        s.handle_sync_event(SyncEvent::KeyRotatedOnDisk, cx);
        assert!(s.sync.key_mismatch);
        let changed = MergeReport {
            added: 1,
            ..MergeReport::default()
        };
        s.handle_sync_event(merged(s, changed), cx);
        assert!(!s.sync.key_mismatch);
        assert_eq!(
            s.toast.as_ref().unwrap().message.as_ref(),
            KEY_ROTATED_RESOLVED
        );
        s.handle_sync_event(merged(s, changed), cx);
        assert_eq!(
            s.toast.as_ref().unwrap().message.as_ref(),
            "Vault updated from another device"
        );
    });
    cx.executor().advance_clock(AUTOSAVE_DEBOUNCE);
    cx.run_until_parked();
    state.read_with(cx, |s, _| assert!(!s.vault.as_ref().unwrap().is_dirty()));
}

fn added_one() -> MergeReport {
    MergeReport {
        added: 1,
        ..MergeReport::default()
    }
}

/// Owner decision 2026-12-01: a merged conflicted copy toasts like any merge, with no
/// file name and no word for the copy.
#[gpui::test]
fn waiting_for_blobs_refreshes_and_toasts_vault_updated(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _other, id) = two_devices(dir.path(), cx);
    let path = dir.path().join("t (conflict).vault");
    state.update(cx, |s, cx| {
        // What the merge did to the open vault: dirty, with a change the list must show.
        let favorites = s.counts.favorites;
        s.vault
            .as_mut()
            .unwrap()
            .edit(|v| v.update(id, 50, |it| it.favorite = true))
            .unwrap()
            .unwrap();
        s.autosave_pending = false;
        let event = SyncEvent::WaitingForBlobs {
            path: path.clone(),
            report: added_one(),
        };
        s.handle_sync_event(event, cx);
        assert_eq!(s.counts.favorites, favorites + 1, "listing refreshed");
        assert!(s.autosave_pending);
        let message = s.toast.as_ref().unwrap().message.to_string();
        assert_eq!(message, "Vault updated from another device");
        assert_eq!(message, VAULT_UPDATED);
    });
}

/// Owner decision 2026-11-30: a conflicted copy whose merge changed nothing gets no
/// toast, but every other effect (listing refresh, backups reload, autosave, status
/// label) still happens; a changed merge toasts "Vault updated from another device"
/// (2026-12-01). Both events.
#[gpui::test]
fn unchanged_conflict_merge_refreshes_without_a_toast(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _other, id) = two_devices(dir.path(), cx);
    let path = dir.path().join("t (conflict).vault");
    type Make = fn(PathBuf, MergeReport) -> SyncEvent;
    let events: [(Make, &str, &str); 2] = [
        (
            |path, report| SyncEvent::ConflictAbsorbed { path, report },
            "conflict absorbed",
            VAULT_UPDATED,
        ),
        (
            |path, report| SyncEvent::WaitingForBlobs { path, report },
            "waiting for attachments",
            VAULT_UPDATED,
        ),
    ];
    state.update(cx, |s, cx| {
        let mut favorite = false;
        for (event, label, toast) in events {
            for changed in [false, true] {
                // Each round flips the item's favourite so the listing count moves.
                favorite = !favorite;
                let favorites = s.counts.favorites;
                s.vault
                    .as_mut()
                    .unwrap()
                    .edit(|v| v.update(id, 50, |it| it.favorite = favorite))
                    .unwrap()
                    .unwrap();
                s.autosave_pending = false;
                s.toast = None;
                s.sync.last_event = None;
                s.sync.backups_error = Some("stale".into());
                let report = if changed {
                    added_one()
                } else {
                    MergeReport::default()
                };
                s.handle_sync_event(event(path.clone(), report), cx);
                let expected = if favorite {
                    favorites + 1
                } else {
                    favorites - 1
                };
                assert_eq!(s.counts.favorites, expected, "listing refreshed");
                assert!(s.autosave_pending, "autosave scheduled");
                assert!(s.sync.backups_error.is_none(), "backups reloaded");
                assert_eq!(s.sync.last_event.as_ref().unwrap().0, label);
                let message = s.toast.as_ref().map(|t| t.message.to_string());
                assert_eq!(message.as_deref(), changed.then_some(toast), "{label}");
            }
        }
    });
}

/// L-11: a conflict copy or backup named with a bidi override and an ESC reaches every
/// toast as one sanitised line, never the raw control characters.
#[gpui::test]
fn hostile_disk_names_are_sanitised_in_toasts(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _other, _) = two_devices(dir.path(), cx);
    let hostile = "evil\u{202e}gpj.\u{1b}[2Jvault";
    let clean = "evil\u{fffd}gpj.\u{fffd}[2Jvault";
    let path = dir.path().join(hostile);
    let unsafe_char = |c: char| c.is_control() || ('\u{202a}'..='\u{202e}').contains(&c);
    state.update(cx, |s, cx| {
        s.toast = None;
        s.handle_sync_event(SyncEvent::UnreadableConflict(path.clone()), cx);
        let message = s.toast.as_ref().unwrap().message.to_string();
        assert_eq!(
            message,
            format!(
                "Could not read the conflict copy \u{201c}{clean}\u{201d}. \
                 It was left in place."
            )
        );
        assert!(!message.chars().any(unsafe_char), "{message:?}");
        s.restored(&path, restamped(0, true), cx);
        let message = s.toast.as_ref().unwrap().message.to_string();
        assert_eq!(message, format!("Restored from {clean}"));
    });
    // Long names are cut to the toast cap.
    let long = dir.path().join("y".repeat(200));
    assert_eq!(disk_name(&long), format!("{}…", "y".repeat(DISK_NAME_MAX)));
    assert_eq!(disk_name(Path::new("/")), "unnamed");
}

/// A [`RestoreOutcome::Restamped`] with `trashed` items moved to the trash.
fn restamped(trashed: usize, saved: bool) -> RestoreOutcome {
    RestoreOutcome::Restamped {
        report: vault_core::RestoreReport {
            trashed,
            ..Default::default()
        },
        saved,
        other_key: false,
        clock_ahead: false,
    }
}

#[test]
fn restore_texts_are_the_approved_ones() {
    assert_eq!(
        RESTORE_CONFIRM,
        "Replace the current vault with this backup? Every Mac that syncs this vault goes \
         back to it too. Items not in the backup move to Recently Deleted. The current \
         vault is backed up first."
    );
    assert_eq!(
        RESTORE_REPLACED,
        "This Mac now uses the backup file as it was. Its password is the one that backup \
         was saved with."
    );
    assert_eq!(
        RESTORE_EXHAUSTED,
        "This backup cannot be restored over the current vault. Open it and copy items \
         across instead."
    );
    assert_eq!(restored_message("b.bin", 0), "Restored from b.bin");
    assert_eq!(
        restored_message("b.bin", 1),
        "Restored from b.bin. 1 item not in the backup moved to Recently Deleted."
    );
    assert_eq!(
        restored_message("b.bin", 2),
        "Restored from b.bin. 2 items not in the backup moved to Recently Deleted."
    );
}

/// Sets this vault's stale-file flag and returns its freshness anchor.
fn flag_stale(s: &mut AppState) -> Option<FreshnessSeen> {
    s.set_stale_flag(true);
    assert!(s.stale_strip());
    let id = s.vault_id.unwrap();
    local::owned(&s.settings.freshness_seen, id, s.local_tag()).copied()
}

/// Owner decision 2026-12-02 ("A1"): only `Replaced` (the file went back to the backup
/// as it was) resets the anchor and locks; `Restamped` keeps the session and never
/// lowers the anchor. A saved restamp clears the stale-file flag (the file is newer now);
/// an unsaved one keeps it, is not booked as saved and says "Not saved yet." unless a
/// save error toasted, which wins (the status line keeps the error either way).
#[gpui::test]
fn restore_outcomes_do_only_their_own_bookkeeping(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _other, _) = two_devices(dir.path(), cx);
    let path = dir.path().join("t-x.vault.bin");
    state.update(cx, |s, cx| {
        let anchor = flag_stale(s);
        let saved_at = s.sync.last_saved;
        s.toast = Some(Toast::window("an older toast"));
        s.settings_open = true;
        s.restored(&path, restamped(0, false), cx);
        assert!(!s.locked && s.stale_strip(), "unsaved keeps the flag");
        // Restored in memory: Settings closes too (owner decision 2026-12-22).
        assert!(!s.settings_open, "Settings closes");
        assert_eq!(
            s.toast.as_ref().unwrap().message.as_ref(),
            "Restored from t-x.vault.bin. Not saved yet."
        );
        assert_eq!(s.sync.last_saved, saved_at, "not booked as saved");
        let id = s.vault_id.unwrap();
        let now = local::owned(&s.settings.freshness_seen, id, s.local_tag()).copied();
        assert_eq!(now, anchor, "anchor untouched");

        // The save error vault-sync queued wins the toast; the status line keeps it.
        let (tx, rx) = crossbeam_channel::unbounded();
        s.sync_events = Some(rx);
        tx.send(SyncEvent::Error("disk full".into())).unwrap();
        s.restored(&path, restamped(1, false), cx);
        assert_eq!(
            s.toast.as_ref().unwrap().message.as_ref(),
            "Sync problem: \u{201c}disk full\u{201d}"
        );
        assert!(matches!(&s.sync_status, SyncStatus::Error(e) if e.as_ref() == "disk full"));

        s.restored(&path, restamped(3, true), cx);
        assert!(
            !s.locked && !s.stale_strip(),
            "saved restamp clears the flag"
        );
        assert_eq!(
            s.toast.as_ref().unwrap().message.as_ref(),
            "Restored from t-x.vault.bin. 3 items not in the backup moved to Recently \
             Deleted."
        );
        let raised = local::owned(&s.settings.freshness_seen, id, s.local_tag()).copied();
        let floor = anchor.map_or(0, |a| a.max_item_modified_at);
        assert!(
            raised.is_some_and(|r| r.max_item_modified_at >= floor),
            "not lowered"
        );

        flag_stale(s);
        s.restored(&path, RestoreOutcome::Replaced, cx);
        assert!(s.locked, "replaced locks");
        assert!(
            s.settings.stale_vaults.is_empty(),
            "replaced clears the flag"
        );
        assert_eq!(s.toast.as_ref().unwrap().message.as_ref(), RESTORE_REPLACED);
    });
}

/// A restamped restore: the item added since the backup moves to Recently Deleted, the
/// selection leaves it, the edit is gone, counts and the backups list are current, the
/// session stays unlocked and the toast counts the trashed item.
#[gpui::test]
fn restamped_restore_shows_the_restored_state(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _other, id) = two_devices(dir.path(), cx);
    let backup = state.update(cx, |s, cx| {
        s.backup_now(cx);
        s.sync.backups[0].path.clone()
    });
    let added = state.update(cx, |s, cx| {
        let device = s.vault.as_ref().unwrap().device_id();
        let added = s
            .vault
            .as_mut()
            .unwrap()
            .edit(|v| v.insert(Item::new("Added later", device, 20), 20))
            .unwrap();
        s.vault_changed();
        s.save_now(cx);
        s.select(added, cx);
        assert_eq!(s.counts.deleted, 0);
        // An open edit without changes passes the guard and is left.
        s.begin_edit(cx);
        assert!(s.is_editing());
        added
    });
    let rows = state.read_with(cx, |s, _| s.sync.backups.len());
    state.update(cx, |s, cx| {
        s.request_restore(backup, cx);
        s.confirm_restore(cx);
        s.restore_backup(secret(PW), cx);
    });
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert!(!s.locked);
        assert!(
            !s.settings_open,
            "Settings closes (owner decision 2026-12-22)"
        );
        assert!(!s.is_editing(), "edit buffer discarded");
        assert!(s.sync.restore.is_none());
        let vault = s.unlocked_vault().unwrap();
        assert!(vault.get(added).is_some_and(Item::is_deleted));
        assert!(vault.get(id).is_some_and(|i| !i.is_deleted()));
        assert_ne!(s.selection, Some(added), "trashed item not selected");
        assert!(!s.listing.items.contains(&added));
        assert_eq!(s.counts.deleted, 1, "trash count");
        assert!(s.sync.backups.len() > rows, "pre-restore backup listed");
        assert!(!s.vault.as_ref().unwrap().is_dirty(), "saved");
        let toast = s.toast.as_ref().unwrap().message.to_string();
        assert!(
            toast.ends_with(". 1 item not in the backup moved to Recently Deleted."),
            "{toast}"
        );
    });
}

/// vault-sync refuses a backup made after a key replacement over a file still on the
/// earlier key (finding 77): the prompt says so in the approved words, nothing changes.
#[gpui::test]
fn later_key_restore_refusal_is_explained_in_the_prompt(cx: &mut TestAppContext) {
    assert_eq!(
        RESTORE_LATER_KEY,
        "This backup was saved after the vault key was replaced, and the vault file open \
         here still uses the earlier key. It cannot be restored over this file."
    );
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("t.vault");
    let mut vault = SyncedVault::create(
        &path,
        &secret(PW),
        KdfParams::for_tests(),
        Uuid::new_v4(),
        Arc::new(NoopHooks),
    )
    .unwrap();
    crate::state::test_backups_root(&mut vault);
    let now = text::now_millis();
    vault
        .edit(|v| v.insert(Item::new("Bank", Uuid::nil(), now), now))
        .unwrap();
    vault.save().unwrap();
    let old = fs::read(path.join("vault.bin")).unwrap();
    vault
        .rotate_key(&secret(PW), None, None, text::now_millis(), &mut |_| {
            vault_sync::ResealControl::Continue
        })
        .unwrap();
    let backup = vault.backup_now().unwrap();
    drop(vault);
    let tmp = path.join("vault.bin.replay");
    fs::write(&tmp, &old).unwrap();
    fs::rename(&tmp, path.join("vault.bin")).unwrap();
    let mut replayed = SyncedVault::open(&path, Uuid::new_v4(), Arc::new(NoopHooks)).unwrap();
    crate::state::test_backups_root(&mut replayed);
    replayed.unlock(&secret(PW)).unwrap();
    let state = cx.new(|_| AppState::new(Uuid::new_v4(), Vec::new(), false));
    state.update(cx, |s, cx| {
        s.install_unlocked_for_tests(replayed);
        s.refresh_backups();
        s.request_restore(backup, cx);
        s.confirm_restore(cx);
        s.restore_backup(secret(PW), cx);
    });
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert!(!s.locked);
        let r = s.sync.restore.as_ref().expect("prompt stays up");
        assert_eq!(r.error.as_deref(), Some(RESTORE_LATER_KEY));
        assert!(s.settings_open, "a refused restore keeps Settings open");
    });
    assert_eq!(fs::read(path.join("vault.bin")).unwrap(), old);
}

/// An item already at the greatest stamp: no restore stamp can beat it, and the prompt
/// says so.
#[gpui::test]
fn exhausted_restore_stamp_is_explained_in_the_prompt(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _other, id) = two_devices(dir.path(), cx);
    let backup = state.update(cx, |s, cx| {
        s.backup_now(cx);
        s.sync.backups[0].path.clone()
    });
    state.update(cx, |s, cx| {
        // The backup holds this item live.
        s.vault
            .as_mut()
            .unwrap()
            .edit(|v| v.delete(id, u64::MAX))
            .unwrap()
            .unwrap();
        s.vault_changed();
        s.save_now(cx);
        s.request_restore(backup, cx);
        s.confirm_restore(cx);
        s.restore_backup(secret(PW), cx);
    });
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert!(!s.locked);
        let r = s.sync.restore.as_ref().expect("prompt stays up");
        assert_eq!(r.error.as_deref(), Some(RESTORE_EXHAUSTED));
        assert!(s.settings_open, "a refused restore keeps Settings open");
    });
}

#[gpui::test]
fn restore_rechecks_an_edit_started_after_the_confirm(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _other, _) = two_devices(dir.path(), cx);
    state.update(cx, |s, cx| {
        s.backup_now(cx);
        let backup = s.sync.backups[0].path.clone();
        s.request_restore(backup, cx);
        s.confirm_restore(cx);
        s.begin_edit(cx);
        s.set_edit_title("changed".into(), cx);
        s.restore_backup(secret(PW), cx);
        assert!(s.busy.is_none(), "restore did not start");
        assert!(s.discard_prompt.is_some());
        assert!(!s.settings_open);
    });
}

#[gpui::test]
fn events_are_harmless_locked_on_choose_and_during_new(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let every = |p: &Path| {
        vec![
            SyncEvent::Merged(MergeReport::default().into()),
            SyncEvent::ChangedWhileLocked,
            SyncEvent::ConflictAbsorbed {
                path: p.join("conflict-x.vault"),
                report: MergeReport::default(),
            },
            SyncEvent::CorruptOnDisk,
            SyncEvent::ForeignVault,
            SyncEvent::CloudUnavailable,
            SyncEvent::BackupTaken(p.join("b.vault")),
            SyncEvent::Error("boom".into()),
            SyncEvent::KeyMismatch,
            SyncEvent::KeyRotatedOnDisk,
            SyncEvent::SaveBlocked(SaveBlocked::NewerVersion(99)),
            SyncEvent::SaveBlocked(SaveBlocked::ForeignVault),
            SyncEvent::BackupDeleted(p.join("b.vault")),
            SyncEvent::AttachmentsPruned(1),
            SyncEvent::PrimaryMissing,
            SyncEvent::WaitingForBlobs {
                path: p.join("conflict-y.vault"),
                report: MergeReport::default(),
            },
        ]
    };
    // Choose screen: no vault at all.
    let empty = cx.new(|_| AppState::new(Uuid::new_v4(), Vec::new(), false));
    empty.update(cx, |s, cx| {
        for e in every(dir.path()) {
            s.handle_sync_event(e, cx);
        }
        s.tick(0.0, cx);
    });
    // Locked, then during New.
    let (state, _other, _) = two_devices(dir.path(), cx);
    state.update(cx, |s, cx| {
        s.lock(cx);
        for e in every(dir.path()) {
            s.handle_sync_event(e, cx);
        }
        assert!(!s.sync.key_mismatch, "no prompt while locked");
        s.tick(0.0, cx);
    });
    let dir2 = tempfile::tempdir().unwrap();
    let (state, _other2, _) = two_devices(dir2.path(), cx);
    state.update(cx, |s, cx| {
        s.begin_new(crate::templates::Template::Login, String::new(), cx);
        for e in every(dir.path()) {
            s.handle_sync_event(e, cx);
        }
        assert!(s.is_editing());
        assert!(s.sync.waiting_for_cloud && s.sync.corrupt);
    });
}

#[gpui::test]
fn backup_now_and_restore_replace_the_vault(cx: &mut TestAppContext) {
    const DAY: u64 = 24 * 60 * 60 * 1000;
    let dir = tempfile::tempdir().unwrap();
    let (state, mut other, id) = two_devices(dir.path(), cx);
    // A peer without the trash sweep leaves an item deleted 40 days ago, content and
    // all, in the file the backup snapshots.
    let now = text::now_millis();
    let expired = other
        .edit(|v| {
            let mut item = Item::new("Old", Uuid::nil(), 1);
            item.fields = vec![Field::new("notes", FieldKind::Notes, secret("old"), 1)];
            let gone = v.insert(item, 1);
            v.delete(gone, now - 40 * DAY).unwrap();
            gone
        })
        .unwrap();
    other.save().unwrap();
    state.update(cx, |s, cx| {
        s.backup_now(cx);
        assert!(
            s.toast
                .as_ref()
                .unwrap()
                .message
                .starts_with("Backed up to ")
        );
        assert!(!s.sync.backups.is_empty());
        // Delete the item and save, then restore the backup taken before.
        s.request_delete(cx);
        s.confirm_delete(cx);
        s.save_now(cx);
        assert!(s.selected_item().is_none());
    });
    let backup = state.read_with(cx, |s, _| {
        s.sync
            .backups
            .iter()
            .find(|b| b.kind == vault_sync::BackupKind::Snapshot)
            .unwrap()
            .path
            .clone()
    });

    // Restore while editing with changes goes through the guard first.
    state.update(cx, |s, cx| {
        s.select(id, cx);
        s.begin_new(crate::templates::Template::Note, "draft".into(), cx);
        s.set_edit_title("draft 2".into(), cx);
        s.settings_open = true;
        s.request_restore(backup.clone(), cx);
        assert!(s.discard_prompt.is_some());
        assert!(!s.settings_open, "sheet closes so the guard is visible");
        s.discard_changes(cx);
        assert!(s.settings_open && s.settings_tab == SYNC_TAB);
        assert!(s.sync.restore.is_some());
        s.confirm_restore(cx);
        s.restore_backup(secret("wrong"), cx);
    });
    cx.run_until_parked();
    state.update(cx, |s, cx| {
        let r = s.sync.restore.as_ref().unwrap();
        assert_eq!(r.error.as_deref(), Some("Wrong password. Try again."));
        assert!(s.settings_open, "a wrong password keeps Settings open");
        s.restore_backup(secret(PW), cx);
    });
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert!(s.sync.restore.is_none());
        assert!(
            s.unlocked_vault()
                .unwrap()
                .get(id)
                .is_some_and(|i| !i.is_deleted())
        );
        assert!(s.listing.items.contains(&id));
        assert!(
            s.toast
                .as_ref()
                .unwrap()
                .message
                .starts_with("Restored from ")
        );
    });
    state.read_with(cx, |s, _| {
        // Core restarts the trash window of everything a restore leaves in the trash
        // (`restore_content_from`, "The trash after a restore"): the item the backup
        // held deleted is in Recently Deleted again, and the restore is saved.
        let restored = s.unlocked_vault().unwrap();
        assert!(restored.get(expired).is_some_and(Item::is_deleted));
        assert!(!s.vault.as_ref().unwrap().is_dirty());
    });
}

#[gpui::test]
fn backup_settings_apply_to_the_vault_and_are_sanitized(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _other, _) = two_devices(dir.path(), cx);
    state.update(cx, |s, cx| {
        s.update_settings(cx, |st| {
            st.backup_enabled = false;
            st.retention_multiplier = 2.0;
        });
        let v = s.vault.as_ref().unwrap();
        assert!(!v.backup_enabled());
        assert_eq!(v.retention_multiplier(), 2.0);
        // The live setter sanitizes too.
        s.update_settings(cx, |st| {
            st.retention_multiplier = 3.0;
            st.clipboard_clear_secs = 0;
        });
        assert_eq!(s.settings.retention_multiplier, 1.0);
        assert_eq!(s.settings.clipboard_clear_secs, 30);
        assert_eq!(s.vault.as_ref().unwrap().retention_multiplier(), 1.0);
    });
}

/// Takes a snapshot and returns its path, plus an Unsaved copy of the same vault.
fn backups_with_unsaved(state: &Entity<AppState>, cx: &mut TestAppContext) -> (PathBuf, PathBuf) {
    state.update(cx, |s, cx| s.backup_now(cx));
    let snapshot = state.read_with(cx, |s, _| s.sync.backups[0].path.clone());
    let file = text::file_name(&snapshot);
    let stamp = &file["t-".len().."t-".len() + 20];
    let unsaved = snapshot
        .parent()
        .unwrap()
        .join(format!("t-{stamp}-unsaved.vault.bin"));
    fs::copy(&snapshot, &unsaved).unwrap();
    state.update(cx, |s, _| s.refresh_backups());
    (snapshot, unsaved)
}

fn listed(state: &Entity<AppState>, path: &Path, cx: &mut TestAppContext) -> bool {
    state.read_with(cx, |s, _| s.sync.backups.iter().any(|b| b.path == path))
}

#[gpui::test]
fn delete_backup_removes_the_row_and_the_file(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _other, _) = two_devices(dir.path(), cx);
    let (snapshot, unsaved) = backups_with_unsaved(&state, cx);
    assert!(listed(&state, &unsaved, cx), "Unsaved copy listed");
    for path in [&snapshot, &unsaved] {
        state.update(cx, |s, cx| {
            s.toast = None;
            s.request_delete_backup(path.clone(), cx);
            assert_eq!(s.sync.delete_confirm.as_ref(), Some(path));
            s.confirm_delete_backup(cx);
            // Synchronous, the vault never leaves the state: the list and detail
            // render from it in the same frame (no blink).
            assert!(s.vault.is_some() && s.busy.is_none());
            assert!(s.sync.delete_confirm.is_none());
            assert!(s.toast.is_none(), "no toast on success");
        });
        assert!(!path.exists(), "{} still on disk", path.display());
        assert!(!listed(&state, path, cx));
    }
}

/// I-21: Delete ignores activation for 500 ms after the confirm appears (it sits where
/// the trash button was), and the armed confirm never survives a Settings close or
/// reopen, a lock or a vault switch.
#[gpui::test]
fn backup_delete_confirm_is_guarded_and_never_left_armed(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _other, _) = two_devices(dir.path(), cx);
    let (snapshot, _) = backups_with_unsaved(&state, cx);
    let wait = |d: Duration, cx: &mut TestAppContext| {
        cx.executor().advance_clock(d);
        cx.run_until_parked();
    };
    state.update(cx, |s, cx| {
        s.confirm_guard = super::super::CONFIRM_GUARD;
        s.open_settings(true, cx);
        s.request_delete_backup(snapshot.clone(), cx);
        // The double-click's second click.
        s.confirm_delete_backup(cx);
        assert_eq!(
            s.sync.delete_confirm.as_ref(),
            Some(&snapshot),
            "still asking"
        );
    });
    wait(Duration::from_millis(490), cx);
    state.update(cx, |s, cx| s.confirm_delete_backup(cx));
    assert!(snapshot.exists(), "490 ms: guarded");
    wait(Duration::from_millis(10), cx);
    state.update(cx, |s, cx| {
        // Closing the sheet disarms it; reopening shows the trash button again.
        s.open_settings(false, cx);
        assert!(s.sync.delete_confirm.is_none());
        s.open_settings(true, cx);
        s.confirm_delete_backup(cx);
        // A list reload keeps it while its backup is listed (owner report
        // 2026-12-04; `a_reload_keeps_the_armed_backup_confirm`).
        s.request_delete_backup(snapshot.clone(), cx);
        s.refresh_backups();
        assert_eq!(s.sync.delete_confirm.as_ref(), Some(&snapshot));
        // So does a path that closes the sheet without `open_settings(false)`:
        // the reopen reloads the list.
        s.request_delete_backup(snapshot.clone(), cx);
        s.settings_open = false;
        s.open_settings(true, cx);
        assert!(s.sync.delete_confirm.is_none());
    });
    assert!(snapshot.exists());
    wait(super::super::CONFIRM_GUARD, cx);
    state.update(cx, |s, cx| {
        s.request_delete_backup(snapshot.clone(), cx);
        s.lock(cx);
        assert!(s.sync.delete_confirm.is_none(), "lock");
        s.request_delete_backup(snapshot.clone(), cx);
        s.close_vault(cx);
        assert!(s.sync.delete_confirm.is_none(), "vault switch");
    });
    assert!(snapshot.exists());
}

/// Three listed backups: the snapshot, its Unsaved copy and a second Unsaved copy
/// stamped one second off, in list order.
fn three_backups(state: &Entity<AppState>, cx: &mut TestAppContext) -> Vec<PathBuf> {
    let (snapshot, unsaved) = backups_with_unsaved(state, cx);
    let name = text::file_name(&unsaved).to_owned();
    let at = "t-".len() + 18;
    let digit = if &name[at..at + 1] == "0" { "1" } else { "0" };
    let other =
        unsaved
            .parent()
            .unwrap()
            .join(format!("{}{digit}{}", &name[..at], &name[at + 1..]));
    fs::copy(&snapshot, &other).unwrap();
    state.update(cx, |s, _| s.refresh_backups());
    let list = state.read_with(cx, |s, _| {
        s.sync
            .backups
            .iter()
            .map(|b| b.path.clone())
            .collect::<Vec<_>>()
    });
    assert_eq!(list.len(), 3, "{list:?}");
    list
}

/// Owner report 2026-12-04: deleting several backups in a row. The previous delete's
/// `BackupDeleted` reload lands while the next row's confirm waits out its guard: the
/// confirm stays armed on the SAME backup (by path, not row: rows shift up), turns red
/// at its original time, and Delete removes that backup.
#[gpui::test]
fn a_reload_keeps_the_armed_backup_confirm(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _other, _) = two_devices(dir.path(), cx);
    let list = three_backups(&state, cx);
    let (a, c) = (list[1].clone(), list[2].clone());
    let wait = |d: Duration, cx: &mut TestAppContext| {
        cx.executor().advance_clock(d);
        cx.run_until_parked();
    };
    state.update(cx, |s, cx| {
        s.confirm_guard = super::super::CONFIRM_GUARD;
        s.open_settings(true, cx);
        // Delete row 1, as its own (earlier) confirm did.
        s.vault.as_mut().unwrap().delete_backup(&a).unwrap();
        // Arm row 2 before row 1's reload lands.
        s.request_delete_backup(c.clone(), cx);
    });
    wait(Duration::from_millis(300), cx);
    state.update(cx, |s, cx| {
        s.handle_sync_event(SyncEvent::BackupDeleted(a.clone()), cx);
        assert_eq!(s.sync.backups.len(), 2, "reloaded");
        let row = s.sync.backups.iter().position(|b| b.path == c);
        assert_eq!(row, Some(1), "the armed backup slid up a row");
        assert_eq!(
            s.sync.delete_confirm.as_ref(),
            Some(&c),
            "still armed, same backup"
        );
        s.confirm_delete_backup(cx);
    });
    assert!(
        c.exists(),
        "300 ms: still guarded (the reload did not disarm it)"
    );
    // Red at the original time: 500 ms after the click, not after the reload.
    wait(Duration::from_millis(200), cx);
    state.update(cx, |s, cx| s.confirm_delete_backup(cx));
    assert!(!c.exists(), "Delete removed the armed backup");
    assert!(list[0].exists(), "and nothing else");
}

/// A reload whose list no longer holds the armed backup (deleted elsewhere) disarms
/// it; the restore prompt follows the same rule.
#[gpui::test]
fn a_reload_disarms_a_confirm_whose_backup_went(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _other, _) = two_devices(dir.path(), cx);
    let list = three_backups(&state, cx);
    state.update(cx, |s, cx| {
        s.open_settings(true, cx);
        s.request_delete_backup(list[2].clone(), cx);
        s.handle_sync_event(SyncEvent::BackupTaken(list[0].clone()), cx);
        assert_eq!(s.sync.delete_confirm.as_ref(), Some(&list[2]), "kept");
        fs::remove_file(&list[2]).unwrap();
        s.handle_sync_event(SyncEvent::BackupDeleted(list[2].clone()), cx);
        assert!(s.sync.delete_confirm.is_none(), "its backup went");

        s.request_restore(list[1].clone(), cx);
        s.refresh_backups();
        assert!(s.sync.restore.is_some(), "restore prompt kept by a reload");
        assert_eq!(s.sync.restore.as_ref().unwrap().backup, list[1]);
        fs::remove_file(&list[1]).unwrap();
        s.refresh_backups();
        assert!(s.sync.restore.is_none(), "its backup went");
    });
}

/// I-21: Restore's "Replace…" ignores activation for 500 ms after the prompt appears.
#[gpui::test]
fn restore_replace_is_guarded(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _other, _) = two_devices(dir.path(), cx);
    let (snapshot, _) = backups_with_unsaved(&state, cx);
    let asking = |s: &AppState| s.sync.restore.as_ref().map(|r| r.asking_password);
    state.update(cx, |s, cx| {
        s.confirm_guard = super::super::CONFIRM_GUARD;
        s.request_restore(snapshot.clone(), cx);
        s.confirm_restore(cx);
        assert_eq!(asking(s), Some(false), "the double-click's second click");
    });
    cx.executor().advance_clock(Duration::from_millis(490));
    cx.run_until_parked();
    state.update(cx, |s, cx| {
        s.confirm_restore(cx);
        assert_eq!(asking(s), Some(false), "490 ms: guarded");
    });
    cx.executor().advance_clock(Duration::from_millis(10));
    cx.run_until_parked();
    state.update(cx, |s, cx| {
        s.confirm_restore(cx);
        assert_eq!(asking(s), Some(true));
    });
}

#[gpui::test]
fn cancel_keeps_the_backup(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _other, _) = two_devices(dir.path(), cx);
    let (snapshot, _) = backups_with_unsaved(&state, cx);
    state.update(cx, |s, cx| {
        s.request_delete_backup(snapshot.clone(), cx);
        s.cancel_delete_backup(cx);
        assert!(s.sync.delete_confirm.is_none());
        // Delete without a confirm up does nothing.
        s.confirm_delete_backup(cx);
        assert!(s.busy.is_none());
    });
    cx.run_until_parked();
    assert!(snapshot.exists());
    assert!(listed(&state, &snapshot, cx));
}

#[gpui::test]
fn delete_failure_toasts_without_the_path(cx: &mut TestAppContext) {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tempfile::tempdir().unwrap();
    let (state, _other, _) = two_devices(dir.path(), cx);
    let (snapshot, _) = backups_with_unsaved(&state, cx);
    // A listed backup whose folder refuses the unlink.
    let folder = snapshot.parent().unwrap().to_owned();
    let mode = |m| fs::set_permissions(&folder, fs::Permissions::from_mode(m)).unwrap();
    mode(0o500);
    state.update(cx, |s, cx| {
        s.toast = None;
        s.request_delete_backup(snapshot.clone(), cx);
        s.confirm_delete_backup(cx);
    });
    mode(0o700);
    let message = state.read_with(cx, |s, _| s.toast.as_ref().unwrap().message.to_string());
    assert!(
        message.starts_with("Could not delete backup: "),
        "{message}"
    );
    let dir_text = folder.display().to_string();
    assert!(!message.contains(&dir_text), "path leaked: {message}");
    assert!(snapshot.exists());
    state.read_with(cx, |s, _| assert!(s.vault.is_some() && s.busy.is_none()));
}

/// Delete, like Open and Restore, takes only a row of the list: a path outside it or a
/// file vault-sync did not validate is never offered the confirm or deleted (L-04).
#[gpui::test]
fn delete_refuses_an_unlisted_path(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _other, _) = two_devices(dir.path(), cx);
    let (snapshot, _) = backups_with_unsaved(&state, cx);
    let outside = dir.path().join("t-elsewhere.vault.bin");
    fs::write(&outside, b"x").unwrap();
    let unvalidated = snapshot
        .parent()
        .unwrap()
        .join("t-2020-01-01T00-00-00Z.vault.bin");
    fs::write(&unvalidated, b"not a vault").unwrap();
    state.update(cx, |s, cx| {
        s.refresh_backups();
        for path in [&outside, &unvalidated] {
            s.toast = None;
            s.request_delete_backup(path.clone(), cx);
            assert!(s.sync.delete_confirm.is_none(), "{path:?}");
            s.confirm_delete_backup(cx);
            assert!(s.toast.is_none());
        }
    });
    assert!(outside.exists() && unvalidated.exists());
}

#[gpui::test]
fn delete_while_locked_removes_the_backup(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _other, _) = two_devices(dir.path(), cx);
    let (snapshot, _) = backups_with_unsaved(&state, cx);
    state.update(cx, |s, cx| {
        s.lock(cx);
        s.toast = None;
        s.request_delete_backup(snapshot.clone(), cx);
        s.confirm_delete_backup(cx);
        assert!(s.locked && s.vault.is_some() && s.busy.is_none());
        assert!(s.sync.delete_confirm.is_none());
        assert!(
            s.toast.is_none(),
            "{:?}",
            s.toast.as_ref().map(|t| &t.message)
        );
    });
    assert!(!snapshot.exists());
    assert!(!listed(&state, &snapshot, cx));
}

#[gpui::test]
fn backup_deleted_event_refreshes_the_list(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _other, _) = two_devices(dir.path(), cx);
    let (snapshot, _) = backups_with_unsaved(&state, cx);
    fs::remove_file(&snapshot).unwrap();
    assert!(listed(&state, &snapshot, cx), "stale until the event");
    state.update(cx, |s, cx| {
        s.handle_sync_event(SyncEvent::BackupDeleted(snapshot.clone()), cx)
    });
    assert!(!listed(&state, &snapshot, cx));
}

/// The watcher reports a rotation elsewhere at detection time: the edit stays open, the
/// password prompt comes up, and saving is refused until it is resolved.
#[gpui::test]
fn key_rotated_on_disk_keeps_the_edit_and_prompts(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, mut other, _) = two_devices(dir.path(), cx);
    state.update(cx, |s, cx| {
        s.begin_edit(cx);
        s.toast = None;
    });
    rotate_elsewhere(&state, &mut other, cx);
    state.update(cx, |s, cx| {
        assert!(s.is_editing(), "edit buffer kept");
        assert!(s.sync.has_banner() && s.sync.key_mismatch_error.is_none());
        assert!(
            s.vault.as_mut().unwrap().save().is_err(),
            "cached key refused"
        );
        assert!(s.sync.key_rotated, "rotation wording");
        // A second report changes nothing and does not toast.
        s.handle_sync_event(SyncEvent::KeyRotatedOnDisk, cx);
        assert!(s.sync.key_mismatch && s.toast.is_none());
        s.resolve_key_mismatch(secret(PW), cx);
    });
    cx.run_until_parked();
    state.update(cx, |s, cx| s.tick(0.0, cx));
    state.read_with(cx, |s, _| {
        assert!(!s.sync.key_mismatch && !s.sync.key_rotated);
        assert!(s.is_editing(), "edit survives the re-verify");
        assert_eq!(
            s.toast.as_ref().unwrap().message.as_ref(),
            KEY_ROTATED_RESOLVED
        );
    });
    // A plain mismatch keeps the generic wording.
    state.update(cx, |s, cx| {
        s.handle_sync_event(SyncEvent::KeyMismatch, cx);
        assert!(s.sync.key_mismatch && !s.sync.key_rotated);
    });
}

/// Bug hunt 2026-11-21b L2: a newer version's primary is still on disk after a lock
/// and an unlock, so the strip and status line come back with the unlock; a readable
/// file clears them as before.
#[gpui::test]
fn unlock_keeps_the_strip_while_the_file_still_refuses_saves(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _other, _) = two_devices(dir.path(), cx);
    let file = dir.path().join("t.vault").join(vault_sync::VAULT_FILE_NAME);
    let good = fs::read(&file).unwrap();
    let mut newer = good.clone();
    newer[4..6].copy_from_slice(&(vault_core::FORMAT_VERSION + 1).to_be_bytes());
    let message = save_blocked_message(&SaveBlocked::NewerVersion(0), false);

    for (bytes, blocked) in [(newer, true), (good, false)] {
        fs::write(&file, bytes).unwrap();
        state.update(cx, |s, cx| {
            // As left by the event while unlocked.
            s.raise_save_blocked(SaveBlocked::NewerVersion(99));
            s.lock(cx);
            // Keep the card out of it: only the unlock path is under test.
            s.unlock_blocked = None;
            s.unlock(secret(PW), cx);
        });
        cx.run_until_parked();
        state.read_with(cx, |s, _| {
            assert!(!s.locked, "unlocked");
            let vault_says = s.vault.as_ref().unwrap().save_blocked();
            assert_eq!(vault_says.is_some(), blocked);
            if blocked {
                let notice = s.sync.save_blocked.as_ref().expect("strip kept");
                assert_eq!(notice.message.as_ref(), message);
                assert!(!notice.offers_trash && s.sync.save_failing);
                assert_eq!(s.sync_status, SyncStatus::Error(message.into()));
            } else {
                assert!(s.sync.save_blocked.is_none() && !s.sync.save_failing);
                assert_eq!(s.sync_status, SyncStatus::Idle);
            }
        });
    }
}

/// An unreadable conflict copy toasts its file name (never the path; no name while
/// locked, L-53) and changes nothing else: no strip, status line, danger or unlock
/// block.
#[gpui::test]
fn unreadable_conflict_copy_toasts_its_name_only(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _other, _) = two_devices(dir.path(), cx);
    let copy = dir.path().join("t.vault").join("vault 2.bin");
    // A hostile name: newline, ANSI escape and 200 characters. One line, no escape
    // byte, cut to 60 characters plus the ellipsis.
    let hostile = format!("a\nb\u{1b}[31m{}", "x".repeat(200));
    state.update(cx, |s, cx| {
        s.handle_sync_event(SyncEvent::UnreadableConflict(dir.path().join(&hostile)), cx);
        let message = s.toast.as_ref().unwrap().message.to_string();
        let name = format!("a\u{fffd}b\u{fffd}[31m{}…", "x".repeat(52));
        assert_eq!(
            message,
            format!(
                "Could not read the conflict copy \u{201c}{name}\u{201d}. It was left in place."
            )
        );
        assert!(!message.chars().any(char::is_control));
    });
    for locked in [false, true] {
        state.update(cx, |s, cx| {
            if locked {
                s.lock(cx);
            }
            s.toast = None;
            let status = s.sync_status.clone();
            s.handle_sync_event(SyncEvent::UnreadableConflict(copy.clone()), cx);
            let toast = s.toast.as_ref().unwrap();
            assert_eq!(
                toast.message.as_ref(),
                if locked {
                    "Could not read the conflict copy. It was left in place."
                } else {
                    "Could not read the conflict copy \u{201c}vault 2.bin\u{201d}. It was left in place."
                }
            );
            assert!(!toast.danger);
            assert!(!toast.message.contains(&*dir.path().to_string_lossy()));
            assert_eq!(s.sync_status, status);
            assert!(s.sync.save_blocked.is_none() && !s.sync.save_failing);
            assert_eq!(s.unlock_blocked, None);
            assert_eq!(s.locked, locked);
            assert_eq!(
                s.sync.last_event.map(|(l, _)| l),
                Some("unreadable conflict copy")
            );
        });
    }
}

/// A newer version's file seen while locked blocks the unlock card (05 §2.2, bug hunt
/// 2026-11-21 N2); unlocked it only raises the strip, and a foreign vault never blocks.
#[gpui::test]
fn newer_version_while_locked_blocks_the_unlock(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _other, _) = two_devices(dir.path(), cx);
    state.update(cx, |s, cx| {
        s.handle_sync_event(SyncEvent::SaveBlocked(SaveBlocked::NewerVersion(99)), cx);
        assert_eq!(s.unlock_blocked, None, "unlocked: the strip only");
        assert!(s.sync.save_blocked.is_some());
        s.lock(cx);
        s.handle_sync_event(SyncEvent::SaveBlocked(SaveBlocked::ForeignVault), cx);
        assert_eq!(s.unlock_blocked, None, "a foreign vault does not block");
        s.handle_sync_event(SyncEvent::SaveBlocked(SaveBlocked::NewerVersion(99)), cx);
        assert_eq!(
            s.unlock_blocked,
            Some(super::super::UnlockBlocked::NewerVersion)
        );
    });
}

#[gpui::test]
fn save_blocked_shows_the_reason_once_and_stops_autosave(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _other, _) = two_devices(dir.path(), cx);
    // vault-sync really refuses saves (a replaced package folder): the tick lifts a
    // strip whose refusal vault-sync no longer reports.
    let package = dir.path().join("t.vault");
    std::fs::rename(&package, dir.path().join("away.vault")).unwrap();
    std::fs::create_dir(&package).unwrap();
    state.update(cx, |s, _| {
        assert!(s.vault.as_mut().unwrap().save().is_err())
    });
    for blocked in [SaveBlocked::NewerVersion(99), SaveBlocked::ForeignVault] {
        state.update(cx, |s, cx| {
            s.sync.save_failing = false;
            s.toast = None;
            s.handle_sync_event(SyncEvent::SaveBlocked(blocked), cx);
            // The folder really is replaced: a ForeignVault gets the folder text.
            let folder = blocked == SaveBlocked::ForeignVault;
            assert_eq!(
                s.sync.save_blocked.as_ref().unwrap().offers_open_vault,
                folder
            );
            let message = save_blocked_message(&blocked, folder);
            assert_eq!(s.toast.as_ref().unwrap().message.as_ref(), message);
            assert_eq!(s.sync_status, SyncStatus::Error(message.into()));
            assert!(s.sync.save_failing);
            // Repeats (every refused save emits one) stay quiet.
            s.toast = None;
            s.handle_sync_event(SyncEvent::SaveBlocked(blocked), cx);
            assert!(s.toast.is_none());
            // Dirty, but a failing save is not retried by the tick.
            s.toggle_favorite(cx);
            s.autosave_pending = false;
            s.poll_sync(cx);
            assert!(!s.autosave_pending);
        });
    }
}

/// Package 6: a file labelled with a format this build no longer reads, seen while
/// locked, blocks the unlock card with the older text; unlocked it raises the strip with
/// its own message (shown once, autosave stopped) and never the card.
#[gpui::test]
fn older_version_blocks_saving_and_the_locked_card(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _other, _) = two_devices(dir.path(), cx);
    let blocked = SaveBlocked::OlderVersion(4);
    assert_eq!(save_blocked_message(&blocked, false), OLDER_VERSION_SAVE);
    assert_eq!(save_blocked_message(&blocked, true), OLDER_VERSION_SAVE);
    state.update(cx, |s, cx| {
        s.handle_sync_event(SyncEvent::SaveBlocked(blocked), cx);
        assert_eq!(s.unlock_blocked, None, "unlocked: the strip only");
        let notice = s.sync.save_blocked.as_ref().expect("strip");
        assert_eq!(notice.message.as_ref(), OLDER_VERSION_SAVE);
        assert!(!notice.offers_backups && !notice.offers_open_vault);
        assert_eq!(
            s.toast.as_ref().unwrap().message.as_ref(),
            OLDER_VERSION_SAVE
        );
        assert_eq!(s.sync_status, SyncStatus::Error(OLDER_VERSION_SAVE.into()));
        assert!(s.sync.save_failing);
        s.toast = None;
        s.handle_sync_event(SyncEvent::SaveBlocked(blocked), cx);
        assert!(s.toast.is_none(), "repeats stay quiet");

        s.lock(cx);
        s.handle_sync_event(SyncEvent::SaveBlocked(blocked), cx);
        assert_eq!(
            s.unlock_blocked,
            Some(super::super::UnlockBlocked::OlderVersion)
        );
    });
}
