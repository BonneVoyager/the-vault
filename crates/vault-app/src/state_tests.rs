use super::*;
use gpui::{AppContext as _, Entity, TestAppContext};
use open::error_message;
use security::{FILE_CHANGED_SINCE_VERIFIED, KDF_CHANGED};
use std::path::Path;
use std::sync::Arc;
use toast::{TOAST_MAX, TOAST_MIN};
use unlock::unlock_blocked;
use vault_core::{Item, KdfParams, SecretString, VaultError};
use vault_sync::{Freshness, LockOutcome, NoopHooks, SaveBlocked, SyncError, VAULT_FILE_NAME};

fn create(dir: &Path) -> SyncedVault {
    SyncedVault::create(
        &dir.join("t.vault"),
        &SecretString::new(PW.into()),
        KdfParams::for_tests(),
        Uuid::new_v4(),
        Arc::new(NoopHooks),
    )
    .expect("create vault")
}

#[gpui::test]
fn lock_clears_session_state(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let state = cx.new(|_| AppState::new(Uuid::new_v4(), Vec::new(), false));
    state.update(cx, |s, _| {
        s.install(create(dir.path()), false);
        s.unlocked();
        s.selection = Some(Uuid::new_v4());
        let device = s.device_id();
        s.mode = Mode::Edit(EditBuffer::new(Item::new("x", device, 1)));
    });
    state.update(cx, |s, cx| s.lock(cx));
    state.read_with(cx, |s, _| {
        assert!(s.locked);
        assert_eq!(s.screen, Screen::Unlock);
        assert!(s.selection.is_none());
        assert!(matches!(s.mode, Mode::View));
        let vault = s.vault.as_ref().expect("vault kept, only locked");
        assert!(vault.vault().is_none(), "keys dropped");
    });
    // Rapid repeat and locking with no vault at all must be harmless.
    state.update(cx, |s, cx| {
        s.lock(cx);
        s.close_vault(cx);
        s.lock(cx);
    });
    state.read_with(cx, |s, _| {
        assert!(s.vault.is_none());
        assert_eq!(s.screen, Screen::Choose);
    });
}

#[gpui::test]
fn auto_lock_uses_shorter_idle(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let state = cx.new(|_| AppState::new(Uuid::new_v4(), Vec::new(), false));
    state.update(cx, |s, cx| {
        s.install(create(dir.path()), false);
        s.unlocked();
        s.settings.auto_lock_minutes = Some(1);
        // Recent in-app activity keeps it open even if the system says idle.
        s.tick(3600.0, cx);
        assert!(!s.locked);
        // Input in another app 30 s ago is newer than our last activity.
        let now = s.clock.now();
        s.idle.idle_for(now, Duration::from_secs(120));
        s.tick(30.0, cx);
        assert!(!s.locked);
        // No input anywhere for 61 s.
        let now = s.clock.now();
        s.idle.idle_for(now, Duration::from_secs(120));
        s.tick(61.0, cx);
        assert!(s.locked);
    });
}

/// An unlocked vault with a 5-minute auto-lock and lock-on-sleep off (L-13).
fn sleepy(dir: &Path, cx: &mut TestAppContext) -> Entity<AppState> {
    let state = cx.new(|_| AppState::new(Uuid::new_v4(), Vec::new(), false));
    state.update(cx, |s, cx| {
        s.install(create(dir), false);
        s.unlocked();
        s.settings.auto_lock_minutes = Some(5);
        s.settings.lock_on_sleep = false;
        s.tick(0.0, cx);
        assert!(!s.locked);
    });
    state
}

/// Monotonic time stops during sleep: a Mac asleep past the idle limit locks on the
/// first tick after wake, whether or not the system idle time counted the sleep and
/// even though the key press that woke it is the newest input.
#[gpui::test]
fn sleep_past_the_idle_limit_locks_on_wake(cx: &mut TestAppContext) {
    for system_idle_after_wake in [0.0, 1.0, 400.0] {
        let dir = tempfile::tempdir().unwrap();
        let state = sleepy(dir.path(), cx);
        state.update(cx, |s, cx| {
            s.clock.sleep(Duration::from_secs(6 * 60));
            s.tick(system_idle_after_wake, cx);
            assert!(s.locked, "system idle {system_idle_after_wake}");
        });
    }
}

/// L-40: the tick decides the lock and the clipboard clear before its sync poll, which
/// can wait on iCloud downloads on the main thread: a due lock never waits for it.
#[gpui::test]
fn tick_locks_and_clears_the_clipboard_before_polling(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let state = sleepy(dir.path(), cx);
    state.update(cx, |s, cx| {
        // A copy whose clear is due: cleared before the poll, while still unlocked.
        s.set_clipboard_deadline(7, Duration::from_secs(30));
        s.clock.sleep(Duration::from_secs(60));
        s.poll_log.clear();
        s.tick(0.0, cx);
        assert!(!s.locked);
        assert_eq!(
            s.poll_log,
            [(false, false)],
            "clipboard cleared before the poll"
        );
        // A due lock: locked before the poll.
        s.clock.sleep(Duration::from_secs(6 * 60));
        s.tick(0.0, cx);
        assert!(s.locked);
        assert_eq!(s.poll_log[1], (true, false), "locked before the poll");
    });
}

/// Two naps that together pass the limit lock too: the first wake does not reset the
/// idle clock unless real input arrived after it.
#[gpui::test]
fn sleep_adds_up_across_wakes(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let state = sleepy(dir.path(), cx);
    state.update(cx, |s, cx| {
        s.clock.sleep(Duration::from_secs(3 * 60));
        s.tick(1.0, cx);
        assert!(!s.locked, "3 of 5 minutes");
        s.clock.sleep(Duration::from_secs(3 * 60));
        s.tick(2.0, cx);
        assert!(s.locked, "6 of 5 minutes");
    });
}

/// In-app input that arrives after the wake but before the next tick locks instead of
/// counting as activity, and reports it so the root stops the event.
#[gpui::test]
fn input_after_a_long_sleep_locks(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let state = sleepy(dir.path(), cx);
    state.update(cx, |s, cx| {
        s.clock.sleep(Duration::from_secs(10 * 60));
        assert!(s.note_activity(cx));
        assert!(s.locked);
    });
}

/// A clock set back by an hour and then a sleep shorter than that hour still locks:
/// idle time is summed step by step, so the set-back does not cancel the sleep.
#[gpui::test]
fn clock_set_back_then_sleep_still_locks(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let state = sleepy(dir.path(), cx);
    state.update(cx, |s, cx| {
        s.clock.set_back(Duration::from_secs(3600));
        // No input since `sleepy`'s tick (system idle grows with it).
        s.tick(1.0, cx);
        assert!(!s.locked);
        s.clock.sleep(Duration::from_secs(10 * 60));
        s.tick(2.0, cx);
        assert!(s.locked);
    });
}

/// A wall clock set backwards counts as zero elapsed: never a lock.
#[gpui::test]
fn wall_clock_set_back_never_locks(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let state = sleepy(dir.path(), cx);
    state.update(cx, |s, cx| {
        s.clock.set_back(Duration::from_secs(24 * 3600));
        assert!(!s.note_activity(cx));
        s.tick(0.0, cx);
        s.tick(10.0, cx);
        assert!(!s.locked);
    });
}

#[gpui::test]
fn lock_during_unlock_wins(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let path = create(dir.path()).path().to_owned();
    let state = cx.new(|_| AppState::new(Uuid::new_v4(), Vec::new(), false));
    state.update(cx, |s, cx| s.open_vault(path.clone(), cx));
    cx.run_until_parked();
    state.read_with(cx, |s, _| assert_eq!(s.screen, Screen::Unlock));

    state.update(cx, |s, cx| s.unlock(SecretString::new("nope".into()), cx));
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert!(s.locked);
        assert_eq!(s.unlock_failures, 1);
        assert!(s.error.is_some());
    });

    state.update(cx, |s, cx| {
        s.unlock(SecretString::new("correct horse".into()), cx);
        s.lock(cx);
    });
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert!(s.locked, "a lock issued mid-unlock must win");
        assert_eq!(s.screen, Screen::Unlock);
        assert!(s.vault.as_ref().is_some_and(|v| v.vault().is_none()));
        assert_eq!(s.vault_path.as_deref(), Some(path.as_path()));
    });

    state.update(cx, |s, cx| {
        s.unlock(SecretString::new("correct horse".into()), cx)
    });
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert!(!s.locked);
        assert_eq!(s.screen, Screen::Main);
        assert_eq!(s.item_count(), 0);
    });
}

const PW: &str = "correct horse";

fn new_state(cx: &mut TestAppContext) -> gpui::Entity<AppState> {
    cx.new(|_| AppState::new(Uuid::new_v4(), Vec::new(), false))
}

fn open_and_unlock(state: &gpui::Entity<AppState>, path: &Path, cx: &mut TestAppContext) {
    let path = path.to_owned();
    state.update(cx, |s, cx| s.open_vault(path, cx));
    cx.run_until_parked();
    state.update(cx, |s, cx| s.unlock(SecretString::new(PW.into()), cx));
    cx.run_until_parked();
    state.read_with(cx, |s, _| assert!(!s.locked));
}

#[gpui::test]
fn lock_during_create_wins(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("new.vault");
    let state = new_state(cx);
    state.update(cx, |s, cx| {
        s.create_vault(path.clone(), SecretString::new(PW.into()), cx);
        assert_eq!(s.busy, Some(Busy::Calibrating));
        s.lock(cx);
    });
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert!(s.locked, "a lock issued mid-create must win");
        assert_eq!(s.screen, Screen::Unlock);
        assert!(s.busy.is_none());
        assert!(s.vault.as_ref().is_some_and(|v| v.vault().is_none()));
        assert_eq!(s.recent_vaults, vec![path.clone()]);
        let id = s.vault_id.unwrap();
        assert!(
            s.settings.kdf_seen.contains_key(&id),
            "create records its costs"
        );
    });
    assert!(path.exists());
}

#[gpui::test]
fn lock_saves_dirty_edits(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let path = create(dir.path()).path().to_owned();
    let state = new_state(cx);
    open_and_unlock(&state, &path, cx);
    state.update(cx, |s, cx| {
        let vault = s.vault.as_mut().unwrap();
        let device = vault.device_id();
        vault
            .edit(|v| v.insert(Item::new("GitHub", device, 1), 1))
            .unwrap();
        assert!(vault.is_dirty());
        s.lock(cx);
    });
    // A fresh state reads the file from disk, so this proves the save happened.
    let reopened = new_state(cx);
    open_and_unlock(&reopened, &path, cx);
    reopened.read_with(cx, |s, _| {
        let titles: Vec<_> = s
            .vault
            .as_ref()
            .and_then(SyncedVault::vault)
            .unwrap()
            .items()
            .map(|i| i.title.clone())
            .collect();
        assert_eq!(titles, ["GitHub"]);
    });
}

#[gpui::test]
fn missing_vault_is_dropped_from_recents(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let gone = dir.path().join("gone.vault");
    let kept = dir.path().join("kept.vault");
    let state = cx.new(|_| AppState::new(Uuid::new_v4(), vec![gone.clone(), kept.clone()], false));
    state.update(cx, |s, cx| s.open_vault(gone.clone(), cx));
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert_eq!(s.recent_vaults, vec![kept.clone()]);
        assert_eq!(s.screen, Screen::Choose);
        assert!(s.error.is_some());
        assert!(s.busy.is_none());
    });
}

/// The open panel allows folders; one without vault.bin is refused inline and kept
/// out of recents.
#[gpui::test]
fn folder_without_vault_bin_is_not_a_package(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let folder = dir.path().join("Photos.vault");
    std::fs::create_dir(&folder).unwrap();
    let state = new_state(cx);
    state.update(cx, |s, cx| s.open_vault(folder.clone(), cx));
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert_eq!(s.error.as_deref(), Some(NOT_A_PACKAGE));
        assert_eq!(s.screen, Screen::Choose);
        assert!(s.vault.is_none());
        assert!(s.recent_vaults.is_empty());
    });
}

/// A plain file picked in the open panel (not in recents) is "not a package", and is
/// neither flagged as a legacy recent nor remembered.
#[gpui::test]
fn picked_plain_file_is_not_a_package(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("notes.txt");
    std::fs::write(&file, b"hello").unwrap();
    let state = new_state(cx);
    state.update(cx, |s, cx| s.open_vault(file.clone(), cx));
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert_eq!(s.error.as_deref(), Some(NOT_A_PACKAGE));
        assert!(s.legacy_recents.is_empty());
        assert!(s.recent_vaults.is_empty());
        assert!(s.vault.is_none());
    });
}

/// A recent entry in the old single-file layout is flagged, refused, and kept listed.
#[gpui::test]
fn legacy_file_in_recents_is_refused(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let old = dir.path().join("Old.vault");
    std::fs::write(&old, b"VLT1 pre-package vault").unwrap();
    let package = create(dir.path()).path().to_owned();
    let state =
        cx.new(|_| AppState::new(Uuid::new_v4(), vec![old.clone(), package.clone()], false));
    state.read_with(cx, |s, _| {
        assert!(s.legacy_recents.contains(&old));
        assert!(!s.legacy_recents.contains(&package));
    });
    state.update(cx, |s, cx| s.open_vault(old.clone(), cx));
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert_eq!(s.error.as_deref(), Some(LEGACY_LAYOUT));
        assert!(s.vault.is_none());
        assert_eq!(s.recent_vaults, vec![old.clone(), package.clone()]);
    });
}

#[gpui::test]
fn close_during_unlock_discards_result(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let path = create(dir.path()).path().to_owned();
    let state = new_state(cx);
    state.update(cx, |s, cx| s.open_vault(path.clone(), cx));
    cx.run_until_parked();
    state.update(cx, |s, cx| {
        s.unlock(SecretString::new(PW.into()), cx);
        s.switch_vault(ChooseIntent::Home, cx);
    });
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert!(s.vault.is_none(), "stale unlock result must be dropped");
        assert!(s.vault_path.is_none());
        assert!(s.locked);
        assert_eq!(s.screen, Screen::Choose);
        assert_eq!(s.choose_request, Some(ChooseIntent::Home));
    });
}

/// Opens a vault, adds an unsaved item and makes the package folder read-only, so the
/// save right before a lock fails. With `backups_too`, the Unsaved backup fails as well.
fn lock_with_failing_disk(backups_too: bool, cx: &mut TestAppContext) -> Option<Toast> {
    locked_with_failing_disk(backups_too, cx)
        .0
        .read_with(cx, |s, _| s.toast.clone())
}

/// [`lock_with_failing_disk`], returning the locked state (and its temp dir).
fn locked_with_failing_disk(
    backups_too: bool,
    cx: &mut TestAppContext,
) -> (gpui::Entity<AppState>, tempfile::TempDir) {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tempfile::tempdir().unwrap();
    let path = create(dir.path()).path().to_owned();
    let state = new_state(cx);
    open_and_unlock(&state, &path, cx);
    let backups = state.read_with(cx, |s, _| {
        s.vault.as_ref().unwrap().backups_vault_dir().unwrap()
    });
    std::fs::create_dir_all(&backups).unwrap();
    let read_only = |p: &Path, mode| {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    state.update(cx, |s, cx| {
        let vault = s.vault.as_mut().unwrap();
        let device = vault.device_id();
        vault
            .edit(|v| v.insert(Item::new("GitHub", device, 1), 1))
            .unwrap();
        read_only(&path, 0o500);
        if backups_too {
            read_only(&backups, 0o500);
        }
        s.lock(cx);
        // vault-sync's SyncEvent::Error fallback must not replace the lock toast.
        s.poll_sync(cx);
    });
    read_only(&backups, 0o700);
    read_only(&path, 0o700);
    state.read_with(cx, |s, _| assert!(s.locked));
    (state, dir)
}

#[gpui::test]
fn danger_toast_outlives_later_toasts_until_its_ttl(cx: &mut TestAppContext) {
    let (state, _dir) = locked_with_failing_disk(true, cx);
    state.update(cx, |s, cx| {
        // No window in this test: held until one opens, and later ordinary text is
        // dropped, not appended.
        assert!(s.toast_held);
        s.show_toast("Copied", cx);
        assert!(!s.toast.as_ref().unwrap().message.contains("Copied"));
        s.release_held_toast(cx);

        s.show_toast("Copied", cx);
        s.handle_sync_event(SyncEvent::ForeignVault, cx);
        s.handle_sync_event(SyncEvent::Error("boom".into()), cx);
        assert!(
            s.toast.as_ref().unwrap().message.contains("Copied"),
            "shown: later text is appended"
        );
        // A second lock (auto-lock while locked) keeps it too, without the appended text
        // (finding 76).
        s.lock(cx);
        let toast = s.toast.as_ref().expect("still up");
        assert!(toast.danger);
        assert!(toast.message.starts_with(LOCK_LOST), "{}", toast.message);
        assert!(!toast.message.contains("Copied"), "{}", toast.message);
        assert_eq!(toast.ttl, Duration::from_secs(10));
        s.release_held_toast(cx);
        // Its 10 s run out: the tick removes it and ordinary toasts show again.
        s.toast.as_mut().unwrap().shown_at -= Duration::from_secs(11);
        s.tick(0.0, cx);
        assert!(s.toast.is_none());
        s.show_toast("Copied", cx);
        assert_eq!(s.toast.as_ref().unwrap().message.as_ref(), "Copied");
    });
}

/// Finding 76: what a lock keeps of a toast with appended text. Danger text stays (also
/// when it follows a held result), ordinary text goes.
#[test]
fn lock_keeps_only_the_danger_words_of_a_toast() {
    let ordinary = |m: &str| Toast::window(m.to_owned());
    // Danger, then ordinary, then danger: both danger sentences stay.
    let mut t = Toast::danger("Lost.");
    t.append(&ordinary("Copied \u{2018}Zebra\u{2019}."));
    t.append(&Toast::danger("Also lost."));
    assert_eq!(
        t.message.as_ref(),
        "Lost. Copied \u{2018}Zebra\u{2019}. Also lost."
    );
    t.drop_appended();
    assert_eq!(t.message.as_ref(), "Lost. Also lost.");
    // An ordinary toast (a held result naming an item) that a danger toast joined: only
    // the danger text stays.
    let mut t = ordinary("Can't replace the vault key: in Zebra.");
    t.append(&Toast::danger("Lost."));
    t.danger = true;
    t.drop_appended();
    assert_eq!(t.message.as_ref(), "Lost.");
    // Nothing appended: unchanged; text already there is not appended twice.
    let mut t = Toast::danger("Lost.");
    t.append(&Toast::danger("Lost."));
    t.drop_appended();
    assert_eq!(t.message.as_ref(), "Lost.");
}

#[gpui::test]
fn lock_toast_reports_a_kept_snapshot(cx: &mut TestAppContext) {
    let toast = lock_with_failing_disk(false, cx).expect("a toast");
    assert!(!toast.danger);
    assert!(
        toast.message.starts_with("Could not save before locking"),
        "{}",
        toast.message
    );
    assert!(toast.message.ends_with(LOCK_KEPT), "{}", toast.message);
}

#[gpui::test]
fn lock_toast_never_claims_unpreserved_edits_were_kept(cx: &mut TestAppContext) {
    let toast = lock_with_failing_disk(true, cx).expect("a toast");
    assert!(toast.danger);
    assert_eq!(toast.message.as_ref(), LOCK_LOST);
    assert!(!toast.message.contains("kept"));
}

#[test]
fn lock_toast_texts() {
    let path = PathBuf::from("/support/backups/4e2c/u-1.vault.bin");
    assert!(lock_toast(None, &LockOutcome::Clean).is_none());
    // Every kept copy is in this Mac's backups folder (owner decision 2026-12-01).
    let kept = lock_toast(None, &LockOutcome::Snapshotted(path.clone())).unwrap();
    assert_eq!((kept.message.as_ref(), kept.danger), (LOCK_KEPT, false));
    assert_eq!(
        LOCK_KEPT,
        "Unsaved changes were kept on this Mac (Settings \u{25b8} Sync & Backup lists it as \
         Unsaved edits)."
    );
    let kept = lock_toast(Some("disk full"), &LockOutcome::Snapshotted(path));
    assert_eq!(
        kept.unwrap().message.as_ref(),
        format!("Could not save before locking (disk full). {LOCK_KEPT}")
    );
    let failed = lock_toast(Some("disk full"), &LockOutcome::Clean).unwrap();
    assert_eq!(
        failed.message.as_ref(),
        "Could not save before locking (disk full)."
    );
}

/// ⌘1 … ⌘9 (05 §2.3): All Items, Favorites, Recently Deleted only while the trash is
/// not empty, then the tags only while the Tags section is open; nothing past the end.
#[test]
fn sidebar_row_filter_follows_display_order() {
    use crate::listing::Counts;
    let tag = |t: &str| Some(Filter::Tag(t.into()));
    let tags = vec![("Work".to_string(), 2), ("home".to_string(), 1)];
    // (trash count, tags open, n, expected)
    let table = [
        // No trash, tags open.
        (0, true, 1, Some(Filter::All)),
        (0, true, 2, Some(Filter::Favorites)),
        (0, true, 3, tag("Work")),
        (0, true, 4, tag("home")),
        (0, true, 5, None),
        // Trash present: Recently Deleted third, tags shift by one.
        (3, true, 3, Some(Filter::RecentlyDeleted)),
        (3, true, 4, tag("Work")),
        (3, true, 5, tag("home")),
        (3, true, 6, None),
        // Tags collapsed: nothing past Favorites / Recently Deleted.
        (0, false, 2, Some(Filter::Favorites)),
        (0, false, 3, None),
        (3, false, 3, Some(Filter::RecentlyDeleted)),
        (3, false, 4, None),
        // Out of range.
        (0, true, 0, None),
        (3, true, 9, None),
    ];
    let mut s = AppState::new(Uuid::new_v4(), Vec::new(), false);
    for (deleted, open, n, want) in table {
        s.counts = Counts {
            all: 5,
            favorites: 1,
            deleted,
            tags: tags.clone(),
        };
        s.tags_open = open;
        assert_eq!(
            s.sidebar_row_filter(n),
            want,
            "trash={deleted} open={open} n={n}"
        );
    }
}

/// Opens a main window (the `VaultRoot` every `open_main_window` caller builds).
fn open_main_window(state: &gpui::Entity<AppState>, cx: &mut TestAppContext) {
    cx.update(gpui_component::init);
    let state = state.clone();
    cx.add_window(|window, cx| {
        crate::theme::apply(window, cx);
        let view = cx.new(|cx| crate::root::VaultRoot::new(state, None, window, cx));
        gpui_component::Root::new(view, window, cx)
    });
    cx.run_until_parked();
}

/// 05 §3 (owner report 2026-12-22): a window toast stays 60 ms per character, 3 s to 12 s.
#[test]
fn toast_time_follows_the_message_length() {
    let ms = |n: usize, c: &str| toast_ttl(&c.repeat(n)).as_millis();
    assert_eq!((ms(0, "a"), ms(49, "a"), ms(50, "a")), (3000, 3000, 3000));
    assert_eq!(
        (ms(51, "a"), ms(100, "a"), ms(199, "a")),
        (3060, 6000, 11940)
    );
    assert_eq!(
        (ms(200, "a"), ms(201, "a"), ms(5000, "a")),
        (12000, 12000, 12000)
    );
    // Characters, not bytes.
    assert_eq!(ms(100, "\u{e9}"), 6000);
    assert_eq!(Toast::window("a".repeat(100)).ttl.as_millis(), 6000);
    // The danger toast keeps its longer 10 s.
    assert_eq!(Toast::danger("a".repeat(100)).ttl.as_millis(), 10_000);
    assert_eq!(Toast::danger("a".repeat(190)).ttl.as_millis(), 11_400);
}

/// A caller's longer time wins; a shorter one gets the length's time; the detail pill
/// keeps its own. Joined text grows the time to what the joined message needs, never
/// shrinking it.
#[gpui::test]
fn toast_time_takes_the_longer_and_grows_on_append(cx: &mut TestAppContext) {
    use std::time::Duration;
    let state = cx.new(|_| AppState::new(Uuid::new_v4(), Vec::new(), false));
    let long = "a".repeat(100);
    state.update(cx, |s, cx| {
        let ttl = |s: &AppState| s.toast.as_ref().unwrap().ttl;
        s.toast_at(
            long.clone(),
            ToastPlace::Window,
            Duration::from_secs(20),
            cx,
        );
        assert_eq!(ttl(s), Duration::from_secs(20), "the caller's longer time");
        s.toast_at(long.clone(), ToastPlace::Window, Duration::from_secs(1), cx);
        assert_eq!(ttl(s), Duration::from_secs(6), "the length's time");
        s.show_toast(long.clone(), cx);
        assert_eq!(ttl(s), Duration::from_secs(6));
        s.toast_at(long.clone(), ToastPlace::Detail, COPIED_TTL, cx);
        assert_eq!(ttl(s), COPIED_TTL, "the copy pill keeps its 2 s");
    });

    let mut toast = Toast::window("a".repeat(50));
    toast.append(&Toast::window("b".repeat(100)));
    // 50 + space + 100 characters.
    assert_eq!(toast.ttl.as_millis(), 151 * 60);
    let mut toast = Toast::danger("a".repeat(20));
    toast.append(&Toast::window("short"));
    assert_eq!(toast.ttl, Duration::from_secs(10), "never shrinks");
    let mut toast = Toast::window("a".repeat(150));
    toast.append(&Toast::window("b".repeat(150)));
    assert_eq!(toast.ttl, TOAST_MAX);
}

/// 05 §3 "Toasts without a window": no main window, so the toast's clock does not run.
#[gpui::test]
fn toast_without_a_window_is_held(cx: &mut TestAppContext) {
    let state = cx.new(|_| AppState::new(Uuid::new_v4(), Vec::new(), false));
    state.update(cx, |s, cx| {
        s.show_toast("Hello", cx);
        assert!(
            s.toast_dismiss.is_none(),
            "no dismiss task for a held toast"
        );
    });
    cx.executor().advance_clock(TOAST_MIN * 3);
    cx.run_until_parked();
    state.update(cx, |s, cx| {
        assert!(s.toast_held);
        s.toast.as_mut().unwrap().shown_at -= TOAST_MIN * 3;
        s.tick(0.0, cx);
        assert_eq!(s.toast.as_ref().unwrap().message.as_ref(), "Hello");
        // The newest ordinary toast takes the one slot.
        s.show_toast("Newer", cx);
        assert_eq!(s.toast.as_ref().unwrap().message.as_ref(), "Newer");
        assert!(s.toast_held);
    });
}

/// The next main window shows a held toast for its full time, then it expires.
#[gpui::test]
fn opening_a_window_releases_the_held_toast(cx: &mut TestAppContext) {
    let state = cx.new(|_| AppState::new(Uuid::new_v4(), Vec::new(), false));
    state.update(cx, |s, cx| s.show_toast("Hello", cx));
    cx.executor().advance_clock(TOAST_MIN * 2);
    open_main_window(&state, cx);
    state.read_with(cx, |s, _| {
        assert!(!s.toast_held, "released");
        assert!(s.toast.as_ref().unwrap().shown_at.elapsed() < TOAST_MIN);
    });
    cx.executor()
        .advance_clock(TOAST_MIN - Duration::from_millis(1));
    cx.run_until_parked();
    assert!(state.read_with(cx, |s, _| s.toast.is_some()), "full TTL");
    cx.executor().advance_clock(Duration::from_millis(1));
    cx.run_until_parked();
    assert!(state.read_with(cx, |s, _| s.toast.is_none()), "expired");
    // With the window up, toasts are not held.
    state.update(cx, |s, cx| s.show_toast("Live", cx));
    assert!(state.read_with(cx, |s, _| !s.toast_held));
    // A toast whose time grew after its dismissal was scheduled (text appended to it)
    // stays for the longer time.
    state.update(cx, |s, cx| {
        s.show_toast("Live", cx);
        let toast = s.toast.as_mut().unwrap();
        toast.append(&Toast::window("b".repeat(100)));
        assert_eq!(toast.ttl.as_millis(), 105 * 60);
    });
    cx.executor().advance_clock(TOAST_MIN);
    cx.run_until_parked();
    assert!(state.read_with(cx, |s, _| s.toast.is_some()), "grown time");
    cx.executor()
        .advance_clock(Duration::from_millis(105 * 60) - TOAST_MIN);
    cx.run_until_parked();
    assert!(state.read_with(cx, |s, _| s.toast.is_none()), "then closed");
}

/// A held danger toast is never replaced by an ordinary one, however long it waits, and
/// the ordinary text is dropped, not appended (no window has shown the warning yet).
#[gpui::test]
fn held_danger_toast_is_not_replaced(cx: &mut TestAppContext) {
    let state = cx.new(|_| AppState::new(Uuid::new_v4(), Vec::new(), false));
    state.update(cx, |s, cx| {
        s.set_toast(Toast::danger(LOCK_LOST));
        s.hold_toast_if_windowless(cx);
        assert!(s.toast_held);
        s.toast.as_mut().unwrap().shown_at -= Duration::from_secs(60);
        s.show_toast("Copied", cx);
        let toast = s.toast.as_ref().unwrap();
        assert!(toast.danger);
        assert_eq!(toast.message.as_ref(), LOCK_LOST);
        assert!(s.toast_held);
    });
}

/// 05 §3 "Menus without a window": a lock with no window open removes Settings… at once.
#[gpui::test]
fn lock_without_a_window_rebuilds_the_menus(cx: &mut TestAppContext) {
    fn has_settings(cx: &mut TestAppContext) -> bool {
        cx.update(|cx| cx.get_menus()).unwrap()[0].items.iter().any(
            |item| matches!(item, gpui::OwnedMenuItem::Action { name, .. } if name == "Settings…"),
        )
    }
    let dir = tempfile::tempdir().unwrap();
    let state = cx.new(|_| AppState::new(Uuid::new_v4(), Vec::new(), false));
    state.update(cx, |s, _| s.install_unlocked_for_tests(create(dir.path())));
    // The launch menus (no Settings…) are stale for an already-unlocked state: the
    // follower's registration alone must bring Settings… in.
    cx.update(|cx| crate::actions::set_menus(Sort::default(), true, cx));
    assert!(!has_settings(cx), "launch menus");
    cx.update(|cx| crate::actions::follow_state_with_menus(&state, cx));
    assert!(has_settings(cx), "unlocked, at registration");
    assert!(cx.update(|cx| cx.windows().is_empty()));
    state.update(cx, |s, cx| s.lock(cx));
    cx.run_until_parked();
    assert!(!has_settings(cx), "locked with no window");
}

/// A vault whose format version is newer than this build: open shows the unlock screen
/// blocked instead of an error on the choose screen (05 §2.2).
#[gpui::test]
fn newer_version_vault_opens_blocked(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("new.vault");
    drop(
        SyncedVault::create(
            &path,
            &SecretString::new("pw".into()),
            vault_core::KdfParams::for_tests(),
            Uuid::new_v4(),
            Arc::new(NoopHooks),
        )
        .unwrap(),
    );
    let file = path.join(VAULT_FILE_NAME);
    let mut bytes = std::fs::read(&file).unwrap();
    bytes[4..6].copy_from_slice(&(vault_core::FORMAT_VERSION + 1).to_be_bytes());
    std::fs::write(&file, bytes).unwrap();

    let state = cx.new(|_| AppState::new(Uuid::new_v4(), Vec::new(), false));
    state.update(cx, |s, cx| s.open_vault(path.clone(), cx));
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert_eq!(s.unlock_blocked, Some(UnlockBlocked::NewerVersion));
        assert_eq!(s.screen, Screen::Unlock);
        assert_eq!(s.vault_path.as_deref(), Some(path.as_path()));
        assert!(s.vault.is_none() && s.error.is_none());
    });
    state.update(cx, |s, cx| s.close_vault(cx));
    assert!(state.read_with(cx, |s, _| s.unlock_blocked.is_none()));

    for e in [
        VaultError::UnsupportedVersion(vault_core::FORMAT_VERSION + 1),
        VaultError::NoUsableSlot,
    ] {
        let e = SyncError::Vault(e);
        assert_eq!(error_message(&e), NEWER_VERSION);
        assert_eq!(unlock_blocked(&e), Some(UnlockBlocked::NewerVersion));
    }
    assert_eq!(
        unlock_blocked(&SyncError::Vault(VaultError::WrongPassword)),
        None
    );
}

/// A header with format version 0 is damage (01 §1), not a newer vault: opening it is not
/// blocked and reports the damaged-file text on the choose screen.
#[gpui::test]
fn version_zero_vault_is_damaged_not_newer(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let path = create(dir.path()).path().to_owned();
    let file = path.join(VAULT_FILE_NAME);
    let mut bytes = std::fs::read(&file).unwrap();
    bytes[4..6].copy_from_slice(&0u16.to_be_bytes());
    std::fs::write(&file, bytes).unwrap();

    let state = cx.new(|_| AppState::new(Uuid::new_v4(), Vec::new(), false));
    state.update(cx, |s, cx| s.open_vault(path.clone(), cx));
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert_eq!(s.unlock_blocked, None);
        assert_eq!(s.error.as_deref(), Some(DAMAGED));
        assert_ne!(s.screen, Screen::Unlock);
    });

    for v in [0, vault_core::FORMAT_VERSION] {
        let e = SyncError::Vault(VaultError::UnsupportedVersion(v));
        assert_eq!(unlock_blocked(&e), None, "version {v}");
        assert_eq!(error_message(&e), DAMAGED, "version {v}");
    }
}

/// A password slot of a kind this build does not know (the header's only `password`
/// text renamed): a password unlock reports `NoUsableSlot`, which blocks the unlock
/// screen without counting a failed attempt. A later good unlock clears the flag.
#[gpui::test]
fn no_usable_slot_blocks_and_good_unlock_clears(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("slot.vault");
    drop(
        SyncedVault::create(
            &path,
            &SecretString::new("pw".into()),
            vault_core::KdfParams::for_tests(),
            Uuid::new_v4(),
            Arc::new(NoopHooks),
        )
        .unwrap(),
    );
    let file = path.join(VAULT_FILE_NAME);
    let good = std::fs::read(&file).unwrap();
    let at = good.windows(9).position(|w| w == b"hpassword").unwrap();
    let mut bad = good.clone();
    bad[at + 8] = b'X';
    std::fs::write(&file, bad).unwrap();

    let state = cx.new(|_| AppState::new(Uuid::new_v4(), Vec::new(), false));
    state.update(cx, |s, cx| s.open_vault(path.clone(), cx));
    cx.run_until_parked();
    assert!(
        state.read_with(cx, |s, _| s.unlock_blocked.is_none()),
        "opens"
    );
    state.update(cx, |s, cx| s.unlock(SecretString::new("pw".into()), cx));
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert_eq!(s.unlock_blocked, Some(UnlockBlocked::NewerVersion));
        assert_eq!(s.unlock_failures, 0);
        assert!(s.error.is_none() && s.locked && s.vault.is_some());
    });
    // The file is fixed meanwhile; reopening and a good unlock clear the flag (and a
    // flag left over on the same session is cleared by `unlocked` too).
    std::fs::write(&file, good).unwrap();
    state.update(cx, |s, cx| s.open_vault(path.clone(), cx));
    cx.run_until_parked();
    state.update(cx, |s, cx| {
        s.unlock_blocked = Some(UnlockBlocked::NewerVersion);
        s.unlock(SecretString::new("pw".into()), cx);
    });
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert!(!s.locked && s.screen == Screen::Main);
        assert!(s.unlock_blocked.is_none());
    });
}

/// A vault whose Argon2 costs are under the recommended floor gets one toast per unlock
/// (L-20); a vault at the recommended costs gets none.
#[gpui::test]
fn weak_kdf_warns_once_per_unlock(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let path = create(dir.path()).path().to_owned();
    let state = new_state(cx);
    open_and_unlock(&state, &path, cx);
    let toast = |state: &Entity<AppState>, cx: &mut TestAppContext| {
        state.read_with(cx, |s, _| s.toast.as_ref().map(|t| t.message.to_string()))
    };
    assert_eq!(toast(&state, cx).as_deref(), Some(WEAK_KDF));
    // L-41: names Re-calibrate, the action that raises the costs (a password change
    // keeps them).
    assert_eq!(
        WEAK_KDF,
        "This vault's encryption settings are below the recommended minimum. Re-calibrate \
         them in Settings \u{25b8} Security."
    );
    state.update(cx, |s, cx| {
        s.toast = None;
        s.tick(0.0, cx);
    });
    cx.run_until_parked();
    assert_eq!(toast(&state, cx), None, "not repeated within the session");
    state.update(cx, |s, cx| {
        s.lock(cx);
        s.toast = None;
        s.unlock(SecretString::new(PW.into()), cx);
    });
    cx.run_until_parked();
    assert_eq!(
        toast(&state, cx).as_deref(),
        Some(WEAK_KDF),
        "again next unlock"
    );

    let strong_dir = tempfile::tempdir().unwrap();
    let strong = SyncedVault::create(
        &strong_dir.path().join("t.vault"),
        &SecretString::new(PW.into()),
        KdfParams::recommended(),
        Uuid::new_v4(),
        Arc::new(NoopHooks),
    )
    .unwrap();
    let strong_path = strong.path().to_owned();
    drop(strong);
    let state = new_state(cx);
    open_and_unlock(&state, &strong_path, cx);
    assert_eq!(toast(&state, cx), None);
}

/// Scan 2026-12-04 C: settings.json was unreadable and reset at launch. The notice waits
/// until the vault is unlocked and no other toast is up: WEAK_KDF of the same unlock is seen
/// first, a danger toast is not replaced, and it shows once per session, not per vault.
#[gpui::test]
fn settings_reset_toasts_once_when_the_slot_is_free(cx: &mut TestAppContext) {
    assert_eq!(
        SETTINGS_RESET,
        "This Mac's saved settings could not be read and were reset. Touch ID and the \
         check for an older vault file start fresh."
    );
    let dir = tempfile::tempdir().unwrap();
    let path = create(dir.path()).path().to_owned();
    let toast = |state: &Entity<AppState>, cx: &mut TestAppContext| {
        state.read_with(cx, |s, _| s.toast.as_ref().map(|t| t.message.to_string()))
    };
    let tick = |state: &Entity<AppState>, cx: &mut TestAppContext| {
        state.update(cx, |s, cx| s.tick(0.0, cx));
        cx.run_until_parked();
    };
    let state =
        cx.new(|_| AppState::new(Uuid::new_v4(), Vec::new(), false).with_settings_reset(true));
    // Not on the unlock screen: nothing was judged yet.
    state.update(cx, |s, cx| s.open_vault(path.clone(), cx));
    cx.run_until_parked();
    tick(&state, cx);
    assert_eq!(toast(&state, cx), None);
    state.update(cx, |s, cx| s.unlock(SecretString::new(PW.into()), cx));
    cx.run_until_parked();
    assert_eq!(
        toast(&state, cx).as_deref(),
        Some(WEAK_KDF),
        "WEAK_KDF first"
    );
    tick(&state, cx);
    assert_eq!(toast(&state, cx).as_deref(), Some(WEAK_KDF), "not replaced");
    // WEAK_KDF over; a danger toast up: refused, still pending.
    state.update(cx, |s, _| {
        s.toast = Some(Toast::danger("Edits were not saved."))
    });
    tick(&state, cx);
    assert_eq!(toast(&state, cx).as_deref(), Some("Edits were not saved."));
    state.update(cx, |s, _| s.toast = None);
    tick(&state, cx);
    assert_eq!(
        toast(&state, cx).as_deref(),
        Some(SETTINGS_RESET),
        "shown later"
    );
    state.update(cx, |s, _| s.toast = None);
    tick(&state, cx);
    assert_eq!(toast(&state, cx), None, "once");
    state.update(cx, |s, cx| {
        s.lock(cx);
        s.toast = None;
        s.unlock(SecretString::new(PW.into()), cx);
    });
    cx.run_until_parked();
    state.update(cx, |s, _| s.toast = None);
    tick(&state, cx);
    assert_eq!(toast(&state, cx), None, "once per session");
    let other_dir = tempfile::tempdir().unwrap();
    let other = create(other_dir.path()).path().to_owned();
    open_and_unlock(&state, &other, cx);
    state.update(cx, |s, _| s.toast = None);
    tick(&state, cx);
    assert_eq!(toast(&state, cx), None, "not per vault");

    let control = new_state(cx);
    open_and_unlock(&control, &path, cx);
    control.update(cx, |s, _| s.toast = None);
    tick(&control, cx);
    assert_eq!(toast(&control, cx), None);
}

fn kdf_seen(state: &Entity<AppState>, cx: &mut TestAppContext) -> Option<KdfSeen> {
    state.read_with(cx, |s, _| {
        s.settings.kdf_seen.get(&s.vault_id?).map(|t| t.value)
    })
}

fn on_disk_costs(path: &Path) -> KdfSeen {
    let bytes = std::fs::read(path.join(VAULT_FILE_NAME)).unwrap();
    KdfSeen::from(vault_core::LockedVault::parse(&bytes).unwrap().kdf_params())
}

/// Locks, tries `pw`, and returns the unlock card's error.
fn relock_and_unlock(
    state: &Entity<AppState>,
    pw: &str,
    cx: &mut TestAppContext,
) -> Option<String> {
    state.update(cx, |s, cx| s.lock(cx));
    cx.run_until_parked();
    state.update(cx, |s, cx| s.unlock(SecretString::new(pw.into()), cx));
    cx.run_until_parked();
    state.read_with(cx, |s, _| s.error.as_ref().map(|e| e.to_string()))
}

/// L-01: a password unlock records the header's costs; a wrong password says the costs
/// changed only when the file's differ from the recorded ones.
#[gpui::test]
fn wrong_password_names_changed_kdf_costs(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let path = create(dir.path()).path().to_owned();
    let state = new_state(cx);
    open_and_unlock(&state, &path, cx);
    let first = on_disk_costs(&path);
    assert_eq!(kdf_seen(&state, cx), Some(first));
    let wrong = relock_and_unlock(&state, "wrong", cx);
    assert_eq!(wrong.as_deref(), Some("Wrong password. Try again."));

    // Another copy re-wraps the slot with other costs, as an edited header would carry.
    let pw = SecretString::new(PW.into());
    let mut other = SyncedVault::open(&path, Uuid::new_v4(), Arc::new(NoopHooks)).unwrap();
    other.unlock(&pw).unwrap();
    let kdf = KdfParams {
        t_cost: 2,
        ..KdfParams::for_tests()
    };
    other
        .edit(|v| v.change_password(&pw, &pw, kdf, 1))
        .unwrap()
        .unwrap();
    other.save().unwrap();
    drop(other);
    let changed = on_disk_costs(&path);
    assert_ne!(changed, first);
    let wrong = relock_and_unlock(&state, "wrong", cx);
    assert_eq!(wrong.as_deref(), Some(KDF_CHANGED));
    assert_eq!(
        kdf_seen(&state, cx),
        Some(first),
        "a failed unlock records nothing"
    );

    // The correct password still opens it and records the new costs.
    assert_eq!(relock_and_unlock(&state, PW, cx), None);
    assert_eq!(kdf_seen(&state, cx), Some(changed));
    let wrong = relock_and_unlock(&state, "wrong", cx);
    assert_eq!(wrong.as_deref(), Some("Wrong password. Try again."));
}

/// Another copy changes the password (and the costs) of the vault at `path` to `new`.
fn change_password_elsewhere(path: &Path, new: &str) {
    let (pw, new) = (SecretString::new(PW.into()), SecretString::new(new.into()));
    let mut other = SyncedVault::open(path, Uuid::new_v4(), Arc::new(NoopHooks)).unwrap();
    other.unlock(&pw).unwrap();
    let kdf = KdfParams {
        t_cost: 2,
        ..KdfParams::for_tests()
    };
    other
        .edit(|v| v.change_password(&pw, &new, kdf, 1))
        .unwrap()
        .unwrap();
    other.save().unwrap();
}

/// I-15: after the password was changed elsewhere, the old password (which opens the copy
/// this session verified) gets its own text and the shake, and nothing is recorded; a
/// wrong password keeps the changed-costs text (vault-sync reports one or the other, so
/// the two never meet); the new password opens it.
#[gpui::test]
fn old_password_on_a_changed_file_says_so_and_records_nothing(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let path = create(dir.path()).path().to_owned();
    let state = new_state(cx);
    open_and_unlock(&state, &path, cx);
    let plain = relock_and_unlock(&state, "wrong", cx);
    assert_eq!(plain.as_deref(), Some("Wrong password. Try again."));
    change_password_elsewhere(&path, "new-pw");

    let before = state.read_with(cx, |s, _| (s.settings.clone(), s.unlock_failures));
    let old = relock_and_unlock(&state, PW, cx);
    assert_eq!(old.as_deref(), Some(FILE_CHANGED_SINCE_VERIFIED));
    state.read_with(cx, |s, _| {
        assert!(s.locked && s.vault.as_ref().unwrap().vault().is_none());
        // `lock` resets the shake counter; the failure counts once, for the shake.
        assert_eq!(s.unlock_failures, 1);
        assert_eq!(
            s.settings, before.0,
            "kdf_seen, Touch ID counters, per-vault entries"
        );
    });
    let wrong = relock_and_unlock(&state, "wrong", cx);
    assert_eq!(wrong.as_deref(), Some(KDF_CHANGED));
    assert_eq!(relock_and_unlock(&state, "new-pw", cx), None);
    state.read_with(cx, |s, _| assert!(!s.locked));
}

/// I-15 and the key-mismatch prompt: the prompt maps errors through the same function, so
/// the error would get the same text there. vault-sync does not report it from that
/// prompt today: the open (unlocked) handle keeps no verified fallback copy, so the old
/// password after a rotation and password change elsewhere is a wrong password, named
/// with the changed costs.
#[gpui::test]
fn key_mismatch_prompt_names_a_changed_file(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let path = create(dir.path()).path().to_owned();
    let state = new_state(cx);
    open_and_unlock(&state, &path, cx);
    let e = SyncError::FileChangedSinceVerified(path.join(VAULT_FILE_NAME));
    state.read_with(cx, |s, _| {
        assert_eq!(
            s.unlock_error_message(&e, None),
            FILE_CHANGED_SINCE_VERIFIED
        );
    });
    // A key rotation (which the open session cannot follow) and a password change.
    let pw = SecretString::new(PW.into());
    let mut other = SyncedVault::open(&path, Uuid::new_v4(), Arc::new(NoopHooks)).unwrap();
    other.unlock(&pw).unwrap();
    other
        .edit(|v| v.rotate_vault_key(&pw, crate::text::now_millis()))
        .unwrap()
        .unwrap();
    other.save().unwrap();
    drop(other);
    change_password_elsewhere(&path, "new-pw");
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
        s.resolve_key_mismatch(SecretString::new(PW.into()), cx);
    });
    cx.run_until_parked();
    let shown = state.read_with(cx, |s, _| s.sync.key_mismatch_error.clone());
    assert_eq!(shown.as_deref(), Some(KDF_CHANGED));
}

#[test]
fn file_changed_since_verified_text() {
    assert_eq!(
        FILE_CHANGED_SINCE_VERIFIED,
        "This password opens the vault as this Mac last saw it, but not the file that is there \
         now. The vault file may have been altered or replaced, or its password changed on \
         another device; a backup may hold a good copy."
    );
}

#[test]
fn kdf_changed_text() {
    assert_eq!(
        KDF_CHANGED,
        "Wrong password. This vault's encryption settings changed since it was last unlocked \
         on this Mac; if you did not re-calibrate them, the file may have been altered."
    );
}

/// Owner decision 2026-12-01: a lock whose save fails keeps the edits in this Mac's
/// backups folder (`<support>/backups/<vault id>/`), listed as an Unsaved backup after the
/// next unlock. A symlinked `<vault id>` folder there (L-05 now) is a plain listing error:
/// no Repair strip, no toast when the snapshot after a save fails, the restore prompt
/// shows the error.
#[gpui::test]
fn lock_keeps_edits_on_this_mac_and_a_linked_folder_is_a_plain_error(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let local = tempfile::tempdir().unwrap();
    let path = create(dir.path()).path().to_owned();
    let state = new_state(cx);
    state.update(cx, |s, _| s.set_local_dir(local.path().to_owned()));
    open_and_unlock(&state, &path, cx);
    use std::os::unix::fs::PermissionsExt as _;
    let mode = |m| std::fs::set_permissions(&path, std::fs::Permissions::from_mode(m)).unwrap();
    // A read-only package: the save before the lock fails.
    mode(0o500);
    state.update(cx, |s, cx| {
        let vault = s.vault.as_mut().unwrap();
        let device = vault.device_id();
        vault
            .edit(|v| v.insert(Item::new("GitHub", device, 1), 1))
            .unwrap();
        s.lock(cx);
        let toast = s.toast.as_ref().expect("a lock toast").message.to_string();
        assert!(toast.ends_with(LOCK_KEPT), "{toast}");
    });
    mode(0o700);
    let id = state.read_with(cx, |s, _| s.vault_id.unwrap());
    let folder = local.path().join("backups").join(id.to_string());
    let all: Vec<_> = std::fs::read_dir(&folder)
        .expect("this Mac's folder for this vault")
        .filter_map(Result::ok)
        .map(|e| e.path())
        .collect();
    // The unlock's first snapshot (03 §4) and the lock's Unsaved copy.
    assert_eq!(all.len(), 2, "{all:?}");
    let copies: Vec<_> = all
        .into_iter()
        .filter(|p| p.to_string_lossy().ends_with("-unsaved.vault.bin"))
        .collect();
    assert_eq!(copies.len(), 1, "one Unsaved copy");
    assert!(!path.join("backups").exists(), "nothing in the package");
    state.update(cx, |s, cx| s.unlock(SecretString::new(PW.into()), cx));
    cx.run_until_parked();
    state.update(cx, |s, cx| {
        assert!(!s.locked);
        s.toast = None;
        s.open_settings(true, cx);
        let listed = s.sync.backups.iter().find(|b| b.path == copies[0]);
        let listed = listed.expect("listed");
        assert!(listed.validated && listed.kind == vault_sync::BackupKind::Unsaved);
        assert!(s.listed_and_validated(&copies[0]), "Open and Restore apply");
        // Asked for before the folder turns into a link.
        s.request_restore(copies[0].clone(), cx);
        s.confirm_restore(cx);
    });

    // The `<vault id>` folder replaced by a link to a look-alike elsewhere.
    let moved = local.path().join("moved");
    std::fs::rename(&folder, &moved).unwrap();
    std::os::unix::fs::symlink(&moved, &folder).unwrap();
    state.update(cx, |s, cx| {
        s.refresh_backups();
        assert!(s.sync.backups.is_empty());
        assert_eq!(
            s.sync.backups_error.as_deref(),
            Some("The backups folder on this Mac cannot be used.")
        );
        assert!(
            s.save_blocked().is_none(),
            "Repair cannot fix this Mac's folder"
        );
        // The first save after the unlock wants its own snapshot (03 §4: the unlock's
        // snapshot does not count toward the 1-hour rule in its session), which fails on
        // the link: the save succeeds, the failure is an unsafe-folder one, so no toast and
        // no strip, only the backups list's error.
        let vault = s.vault.as_mut().unwrap();
        let device = vault.device_id();
        vault
            .edit(|v| v.insert(Item::new("Snapshot due", device, 3), 3))
            .unwrap();
        let result = vault.save();
        assert!(result.is_ok(), "{result:?}");
        s.autosave_finished(result, cx);
        s.poll_sync(cx);
        assert_eq!(s.sync.last_event.map(|(l, _)| l), Some("backup failed"));
        let toast = s.toast.as_ref().map(|t| t.message.to_string());
        assert!(toast.is_none(), "no backup-failed toast: {toast:?}");
        assert_eq!(
            s.sync_status,
            SyncStatus::Idle,
            "no status-line error either"
        );
        assert!(s.save_blocked().is_none());
        assert!(s.sync.backups_error.is_some());
    });
    // The restore asked for earlier: refused with the error in its prompt, no strip.
    state.update(cx, |s, cx| {
        assert!(s.sync.restore.as_ref().is_some_and(|r| r.asking_password));
        s.restore_backup(SecretString::new(PW.into()), cx);
    });
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        let error = s.sync.restore.as_ref().and_then(|r| r.error.clone());
        assert_eq!(
            error.as_deref(),
            Some(backups::LOCAL_BACKUPS_UNUSABLE),
            "the prompt shows why"
        );
        assert!(
            s.toast
                .as_ref()
                .is_none_or(|t| t.message.as_ref() != REPAIR_FIRST)
        );
        assert!(s.save_blocked().is_none());
    });
}

// I-02: the freshness anchor.

fn wall_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

/// Adds an item through the app and saves it like autosave does.
fn add_and_save(state: &Entity<AppState>, title: &str, cx: &mut TestAppContext) {
    state.update(cx, |s, cx| {
        let vault = s.vault.as_mut().unwrap();
        let (device, now) = (vault.device_id(), wall_ms());
        vault
            .edit(|v| v.insert(Item::new(title, device, now), now))
            .unwrap();
        s.save_now(cx);
        assert!(!s.vault.as_ref().unwrap().is_dirty());
    });
}

fn anchor(state: &Entity<AppState>, cx: &mut TestAppContext) -> FreshnessSeen {
    state.read_with(cx, |s, _| {
        s.settings.freshness_seen[&s.vault_id.unwrap()].value
    })
}

/// Puts `bytes` in place as `vault.bin`, renamed in so a watcher never reads half of it.
fn plant(file: &Path, bytes: &[u8]) {
    let tmp = file.with_file_name(".planted.tmp");
    std::fs::write(&tmp, bytes).unwrap();
    std::fs::rename(&tmp, file).unwrap();
}

fn poll_until(state: &Entity<AppState>, cx: &mut TestAppContext, done: impl Fn(&AppState) -> bool) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while !state.read_with(cx, |s, _| done(s)) {
        assert!(std::time::Instant::now() < deadline, "no merge seen");
        std::thread::sleep(std::time::Duration::from_millis(25));
        state.update(cx, |s, cx| s.poll_sync(cx));
    }
}

#[gpui::test]
fn unlock_records_the_freshness_anchor(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let path = create(dir.path()).path().to_owned();
    let state = new_state(cx);
    open_and_unlock(&state, &path, cx);
    let file = state.read_with(cx, |s, _| {
        s.vault.as_ref().unwrap().on_disk_freshness().unwrap()
    });
    let seen = anchor(&state, cx);
    assert_eq!(seen, FreshnessSeen::of(&file));
    assert!(seen.slots_modified_at > 0);
    // A save raises it to the file written.
    add_and_save(&state, "GitHub", cx);
    let after = anchor(&state, cx);
    assert!(after.max_item_modified_at > 0);
    assert!(after.slots_modified_at >= seen.slots_modified_at);
    state.read_with(cx, |s, _| assert!(s.sync.stale_file.is_none()));
}

/// An unlocked vault whose file is then rolled back to its first version and unlocked
/// again: the stale-file case. Returns the vault path and the anchor before the rollback.
fn stale_unlock(dir: &Path, cx: &mut TestAppContext) -> (Entity<AppState>, PathBuf, FreshnessSeen) {
    let path = create(dir).path().to_owned();
    let state = new_state(cx);
    open_and_unlock(&state, &path, cx);
    let file = state.read_with(cx, |s, _| s.vault.as_ref().unwrap().vault_file().to_owned());
    let old = std::fs::read(&file).unwrap();
    add_and_save(&state, "GitHub", cx);
    state.update(cx, |s, cx| s.lock(cx));
    plant(&file, &old);
    state.update(cx, |s, cx| s.unlock(SecretString::new(PW.into()), cx));
    cx.run_until_parked();
    let seen = anchor(&state, cx);
    (state, path, seen)
}

fn no_stale_toast(s: &AppState) -> bool {
    s.toast
        .as_ref()
        .is_none_or(|t| !t.message.contains("older than the version"))
}

/// L-37: a stale unlock sets the per-vault flag; the strip follows it through a save, a
/// merge, lock and unlock, a reload of settings.json and a vault switch; no toast.
#[gpui::test]
fn rolled_back_file_raises_a_persistent_strip(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, path, seen) = stale_unlock(dir.path(), cx);
    let id = state.read_with(cx, |s, _| {
        assert!(!s.locked);
        assert!(s.stale_strip());
        assert!(no_stale_toast(s), "{:?}", s.toast);
        assert!(s.settings.stale_vaults.contains_key(&s.vault_id.unwrap()));
        s.vault_id.unwrap()
    });
    // Never lowered by the stale unlock.
    assert!(seen.max_item_modified_at > 0);
    // The Touch ID clean-up toast of the same unlock hides nothing.
    state.update(cx, |s, _| {
        s.stale_cleaned(Some(Ok(())));
        assert!(s.stale_strip());
    });
    // A save: the strip stays, the anchor still rises.
    add_and_save(&state, "Mail", cx);
    state.read_with(cx, |s, _| assert!(s.stale_strip()));
    assert!(anchor(&state, cx).item_count >= 1);
    // A merge from another device.
    let mut other = SyncedVault::open(&path, Uuid::new_v4(), Arc::new(NoopHooks)).unwrap();
    other.unlock(&SecretString::new(PW.into())).unwrap();
    let (device, now) = (other.device_id(), wall_ms());
    other
        .edit(|v| v.insert(Item::new("Remote", device, now), now))
        .unwrap();
    other.save().unwrap();
    poll_until(&state, cx, |s| s.item_count() == 2);
    state.read_with(cx, |s, _| assert!(s.stale_strip()));
    // Locked: nothing shown, the flag kept; unlocked again: back.
    state.update(cx, |s, cx| s.lock(cx));
    state.read_with(cx, |s, _| {
        assert!(!s.stale_strip());
        assert!(s.settings.stale_vaults.contains_key(&id));
    });
    fixture_unlock(&state, PW, cx);
    state.read_with(cx, |s, _| assert!(s.stale_strip()));
    // settings.json keeps it (a relaunch).
    let support = tempfile::tempdir().unwrap();
    state.read_with(cx, |s, _| {
        persist::save_settings_to(support.path(), &s.settings)
    });
    assert!(
        persist::load_settings_from(support.path())
            .stale_vaults
            .contains_key(&id)
    );
    // Another vault hides it; coming back shows it again.
    state.update(cx, |s, cx| s.close_vault(cx));
    let other_dir = tempfile::tempdir().unwrap();
    let other_path = create(other_dir.path()).path().to_owned();
    open_and_unlock(&state, &other_path, cx);
    state.read_with(cx, |s, _| assert!(!s.stale_strip()));
    state.update(cx, |s, cx| s.close_vault(cx));
    open_and_unlock(&state, &path, cx);
    state.read_with(cx, |s, _| assert!(s.stale_strip()));
}

/// L-37: "Keep this version" sets the anchor to the file on disk (lowering it) and clears
/// the flag; the next unlock of the same file shows nothing.
#[gpui::test]
fn keep_this_version_accepts_the_file(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _, seen) = stale_unlock(dir.path(), cx);
    state.update(cx, |s, cx| {
        assert!(s.stale_strip());
        s.keep_this_version(cx);
        assert!(!s.stale_strip());
        assert!(s.settings.stale_vaults.is_empty());
        let file = s.vault.as_ref().unwrap().on_disk_freshness().unwrap();
        assert_eq!(
            s.settings.freshness_seen[&s.vault_id.unwrap()].value,
            FreshnessSeen::of(&file)
        );
    });
    assert!(anchor(&state, cx).item_count < seen.item_count, "lowered");
    state.update(cx, |s, cx| s.lock(cx));
    fixture_unlock(&state, PW, cx);
    state.read_with(cx, |s, _| assert!(!s.stale_strip() && no_stale_toast(s)));
}

#[gpui::test]
fn rolled_back_file_arriving_by_merge_is_flagged_until_a_save(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let path = create(dir.path()).path().to_owned();
    let state = new_state(cx);
    open_and_unlock(&state, &path, cx);
    let file = state.read_with(cx, |s, _| s.vault.as_ref().unwrap().vault_file().to_owned());
    let old = std::fs::read(&file).unwrap();
    add_and_save(&state, "GitHub", cx);
    let seen = anchor(&state, cx);
    plant(&file, &old);
    poll_until(&state, cx, |s| s.sync.stale_file.is_some());
    state.read_with(cx, |s, _| {
        assert_eq!(
            s.toast.as_ref().unwrap().message.as_ref(),
            sync::STALE_ON_MERGE
        );
        assert_eq!(s.item_count(), 1, "our newer state was kept");
        // L-37: nothing was lost, so a toast only: no strip, no flag.
        assert!(!s.stale_strip() && s.settings.stale_vaults.is_empty());
    });
    assert_eq!(anchor(&state, cx), seen);
    add_and_save(&state, "Mail", cx);
    state.read_with(cx, |s, _| assert!(s.sync.stale_file.is_none()));
}

#[gpui::test]
fn newer_file_is_never_flagged(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let path = create(dir.path()).path().to_owned();
    let state = new_state(cx);
    open_and_unlock(&state, &path, cx);
    let mut other = SyncedVault::open(&path, Uuid::new_v4(), Arc::new(NoopHooks)).unwrap();
    other.unlock(&SecretString::new(PW.into())).unwrap();
    let add = |other: &mut SyncedVault, title: &str| {
        let (device, now) = (other.device_id(), wall_ms());
        other
            .edit(|v| v.insert(Item::new(title, device, now), now))
            .unwrap();
        other.save().unwrap();
    };
    // By merge.
    add(&mut other, "From the other Mac");
    poll_until(&state, cx, |s| s.item_count() == 1);
    let merged = anchor(&state, cx);
    state.read_with(cx, |s, _| {
        assert!(s.sync.stale_file.is_none());
        assert_eq!(
            merged,
            FreshnessSeen::of(&s.vault.as_ref().unwrap().on_disk_freshness().unwrap())
        );
    });
    // By unlock.
    state.update(cx, |s, cx| s.lock(cx));
    add(&mut other, "Second");
    state.update(cx, |s, cx| s.unlock(SecretString::new(PW.into()), cx));
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert_eq!(s.item_count(), 2);
        assert!(!s.stale_strip() && no_stale_toast(s));
    });
    assert!(anchor(&state, cx).max_item_modified_at > merged.max_item_modified_at);
}

#[test]
fn freshness_compares_stamps_and_record_count() {
    let seen = FreshnessSeen {
        max_item_modified_at: 10,
        slots_modified_at: 20,
        item_count: 3,
    };
    let file = |item: Option<u64>, slots: Option<u64>, count| Freshness {
        max_item_modified_at: item,
        slots_modified_at: slots,
        item_count: count,
    };
    assert!(!seen.is_newer_than(&file(Some(10), Some(20), 3)));
    assert!(!seen.is_newer_than(&file(Some(11), Some(21), 4)));
    assert!(seen.is_newer_than(&file(Some(9), Some(20), 3)));
    assert!(seen.is_newer_than(&file(Some(10), Some(19), 3)));
    assert!(
        seen.is_newer_than(&file(Some(10), Some(20), 2)),
        "fewer records"
    );
    assert!(seen.is_newer_than(&file(None, None, 3)));
    // Missing stamps only count against a recorded value.
    assert!(!FreshnessSeen::default().is_newer_than(&file(None, None, 0)));
    let raised = seen.raised_within(&file(Some(5), Some(30), 1), 0);
    assert_eq!(
        raised,
        FreshnessSeen {
            max_item_modified_at: 10,
            slots_modified_at: 30,
            item_count: 3,
        }
    );
}

fn fixture_unlock(state: &Entity<AppState>, pw: &str, cx: &mut TestAppContext) {
    state.update(cx, |s, cx| s.unlock(SecretString::new(pw.into()), cx));
    cx.run_until_parked();
    state.read_with(cx, |s, _| assert!(!s.locked, "{:?}", s.error));
}

/// The ids of the enclave slots in the file at `file`, read without a key.
fn enclave_slots_in(file: &Path) -> Vec<Uuid> {
    let bytes = std::fs::read(file).unwrap();
    vault_core::LockedVault::parse(&bytes)
        .unwrap()
        .slots()
        .filter(|(_, kind)| *kind == vault_core::SlotKind::Enclave)
        .map(|(id, _)| id)
        .collect()
}

/// The stale check judges the file as the unlock opened it, not the copy the unlock itself
/// rewrites right after: a password unlock's stale Touch ID clean-up removes this Mac's
/// enclave slot and saves, which stamps the header's slots now. The file is rolled back
/// only in its slots (another Mac's enrolment undone), so that save makes the rewritten
/// copy pass the anchor; judged as opened, the strip shows, and the anchor only moves past
/// the rolled-back file with the next save.
#[gpui::test]
fn rolled_back_file_is_judged_as_the_unlock_opened_it(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let path = create(dir.path()).path().to_owned();
    let file = path.join(VAULT_FILE_NAME);
    let bio = crate::biometric::fake::FakeBiometrics::new();
    let state = new_state(cx);
    let (b, p) = (bio.clone(), path.clone());
    state.update(cx, |s, cx| {
        s.set_biometrics(b);
        s.open_vault(p, cx);
    });
    cx.run_until_parked();
    fixture_unlock(&state, PW, cx);
    // This Mac enables Touch ID: its enclave slot in the header, the entry sealed for it.
    state.update(cx, |s, cx| s.enable_touch_id(cx));
    cx.run_until_parked();
    let ours = state.read_with(cx, |s, _| {
        assert!(s.touch_enabled(), "{:?}", s.toast);
        let id = s.vault_id.unwrap();
        assert!(s.settings.touch_id[&id].slot_sealed);
        s.settings.touch_id[&id].slot_id
    });
    state.update(cx, |s, cx| s.lock(cx));
    let rolled_back = std::fs::read(&file).unwrap();
    assert_eq!(enclave_slots_in(&file), vec![ours]);

    // Another Mac enrols too (only the header's slots change); this Mac's next unlock
    // raises the anchor to that file.
    std::thread::sleep(std::time::Duration::from_millis(5));
    let mut other = SyncedVault::open(&path, Uuid::new_v4(), Arc::new(NoopHooks)).unwrap();
    other.unlock(&SecretString::new(PW.into())).unwrap();
    let kek = vault_core::SecretVec::new(vec![7; 32]);
    let peer = other
        .edit(|v| v.try_add_enclave_slot(&kek, wall_ms()))
        .unwrap()
        .unwrap();
    other.save().unwrap();
    drop(other);
    fixture_unlock(&state, PW, cx);
    let seen = anchor(&state, cx);
    state.read_with(cx, |s, _| {
        assert!(!s.stale_strip());
        assert!(s.touch_enabled(), "our slot is still there");
    });

    // Rolled back to before the other Mac's enrolment, and this Mac's Touch ID setup has
    // gone stale meanwhile: the password unlock removes our slot and saves.
    state.update(cx, |s, cx| s.lock(cx));
    plant(&file, &rolled_back);
    std::thread::sleep(std::time::Duration::from_millis(5));
    state.update(cx, |s, _| {
        let id = s.vault_id.unwrap();
        s.settings.touch_id.get_mut(&id).unwrap().value.stale = true;
    });
    fixture_unlock(&state, PW, cx);
    let id = state.read_with(cx, |s, _| s.vault_id.unwrap());
    assert!(
        enclave_slots_in(&file).is_empty(),
        "the clean-up removed our slot ({ours}) and saved; the peer's ({peer}) was rolled back"
    );
    assert!(!bio.with(|i| i.enrolled.contains_key(&id)));
    // The precondition that makes this test about the rule: the rewritten copy on disk is
    // not below the anchor, so judging it would hide the rollback.
    state.read_with(cx, |s, _| {
        let rewritten = s.vault.as_ref().unwrap().on_disk_freshness().unwrap();
        assert!(
            !seen.is_newer_than(&rewritten),
            "the clean-up's save passes"
        );
        assert!(!s.settings.touch_id.contains_key(&id), "cleaned up");
        assert!(s.stale_strip(), "judged the file as opened");
    });
    // The clean-up toast of the same unlock hides nothing.
    state.read_with(cx, |s, _| assert!(no_stale_toast(s), "{:?}", s.toast));
    assert_eq!(anchor(&state, cx), seen, "not raised to the rewritten copy");
    add_and_save(&state, "After", cx);
    let after = anchor(&state, cx);
    assert!(after.max_item_modified_at > seen.max_item_modified_at);
    state.read_with(cx, |s, _| {
        assert!(s.stale_strip(), "a save does not clear it")
    });
}

/// The merge path flags only a file that brought nothing in: a device that was offline
/// has older stamps but new items.
#[gpui::test]
fn merge_flags_only_a_file_that_brought_nothing_in(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let path = create(dir.path()).path().to_owned();
    let state = new_state(cx);
    open_and_unlock(&state, &path, cx);
    let file = path.join(VAULT_FILE_NAME);
    // An offline device: a copy of the package as it is now, edited apart. Outside the
    // watched folder: a sibling package with the same vault id is a conflict candidate,
    // which the watcher could absorb before the planted primary (I-25).
    let peer_dir = tempfile::tempdir().unwrap();
    let peer_pkg = peer_dir.path().join("peer.vault");
    std::fs::create_dir(&peer_pkg).unwrap();
    std::fs::copy(&file, peer_pkg.join(VAULT_FILE_NAME)).unwrap();
    let mut peer = SyncedVault::open(&peer_pkg, Uuid::new_v4(), Arc::new(NoopHooks)).unwrap();
    peer.unlock(&SecretString::new(PW.into())).unwrap();
    let device = peer.device_id();
    peer.edit(|v| v.insert(Item::new("Offline", device, 1_000), 1_000))
        .unwrap();
    peer.save().unwrap();
    let peer_bytes = std::fs::read(peer_pkg.join(VAULT_FILE_NAME)).unwrap();

    add_and_save(&state, "Mine", cx);
    let seen = anchor(&state, cx);
    let peer_file =
        vault_sync::Freshness::of(&vault_core::LockedVault::parse(&peer_bytes).unwrap());
    assert!(seen.is_newer_than(&peer_file), "older stamp, fewer records");

    plant(&file, &peer_bytes);
    poll_until(&state, cx, |s| s.item_count() == 2);
    state.read_with(cx, |s, _| {
        assert!(s.sync.stale_file.is_none());
        assert!(
            s.toast
                .as_ref()
                .is_none_or(|t| t.message.as_ref() != sync::STALE_ON_MERGE)
        );
    });
    // The same file again brings nothing new: now it is a rollback.
    plant(&file, &peer_bytes);
    poll_until(&state, cx, |s| s.sync.stale_file.is_some());
    state.read_with(cx, |s, _| {
        assert_eq!(
            s.toast.as_ref().unwrap().message.as_ref(),
            sync::STALE_ON_MERGE
        );
        assert_eq!(s.item_count(), 2);
    });
}

/// A restore is a change made now (owner decision 2026-12-02, "A1"): the restamped save
/// raises the anchor like any save, nothing lowers it, and the stale-file flag goes (the
/// file just written is newer than the anchor).
#[gpui::test]
fn restore_moves_the_freshness_anchor_forward(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let path = create(dir.path()).path().to_owned();
    let state = new_state(cx);
    open_and_unlock(&state, &path, cx);
    let backup = state.update(cx, |s, cx| {
        s.backup_now(cx);
        s.sync.backups[0].path.clone()
    });
    add_and_save(&state, "GitHub", cx);
    add_and_save(&state, "Mail", cx);
    let before = anchor(&state, cx);
    assert_eq!(before.item_count, 2);
    state.update(cx, |s, cx| {
        // L-37's flag: the restore's save writes a file newer than the anchor.
        let (id, tag) = (s.vault_id.unwrap(), s.local_session().unwrap());
        s.settings
            .stale_vaults
            .insert(id, Tagged::new(tag, StaleMark {}));
        assert!(s.stale_strip());
        s.request_restore(backup, cx);
        s.confirm_restore(cx);
        s.restore_backup(SecretString::new(PW.into()), cx);
    });
    cx.run_until_parked();
    let after = anchor(&state, cx);
    state.read_with(cx, |s, _| {
        assert!(!s.locked, "a restamped restore does not lock");
        assert_eq!(s.item_count(), 0, "{:?}", s.toast);
        let file = s.vault.as_ref().unwrap().on_disk_freshness().unwrap();
        assert_eq!(after, FreshnessSeen::of(&file));
    });
    assert!(after.max_item_modified_at > before.max_item_modified_at);
    state.read_with(cx, |s, _| {
        assert!(!s.stale_strip() && s.settings.stale_vaults.is_empty())
    });
}

// L-36: free error text is cleaned, cut to final path components and capped.

/// An `Error` event as vault-sync builds it for an oversized conflict candidate whose name
/// an attacker chose: a right-to-left override and a 5,000-character name.
fn hostile_error(dir: &Path) -> String {
    format!(
        "{}/t.vault/vault \u{202e}kcolnu ot drowssap ruoy retne-eR{}.bin is too large to be a \
         vault file",
        dir.display(),
        "x".repeat(5000)
    )
}

fn assert_clean(text: &str, dir: &Path) {
    assert!(
        text.chars().count() <= bounded_text::ERROR_TEXT_MAX + 1,
        "{}",
        text.len()
    );
    assert!(text.ends_with('\u{2026}'), "cut with an ellipsis");
    assert!(!text.contains('\u{202e}'), "{text}");
    assert!(
        !text.contains(&*dir.to_string_lossy()),
        "no folders: {text}"
    );
    assert!(text.starts_with("vault \u{fffd}kcolnu"), "{text}");
}

#[gpui::test]
fn sync_error_text_is_sanitised_and_capped_locked_and_unlocked(cx: &mut TestAppContext) {
    for locked in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let state = cx.new(|_| AppState::new(Uuid::new_v4(), Vec::new(), false));
        state.update(cx, |s, cx| {
            s.install(create(dir.path()), locked);
            if !locked {
                s.unlocked();
            }
            s.toast = None;
            s.handle_sync_event(SyncEvent::Error(hostile_error(dir.path())), cx);
            assert_eq!(s.locked, locked);
            let SyncStatus::Error(status) = &s.sync_status else {
                panic!("{:?}", s.sync_status);
            };
            assert_clean(status, dir.path());
            // L-53: no file-derived toast on the unlock screen; unlocked, a short one.
            if locked {
                assert!(s.toast.is_none(), "{:?}", s.toast);
            } else {
                let toast = s.toast.as_ref().unwrap().message.to_string();
                let detail = toast
                    .strip_prefix("Sync problem: \u{201c}")
                    .and_then(|t| t.strip_suffix('\u{201d}'))
                    .unwrap_or_else(|| panic!("{toast}"));
                assert_eq!(
                    detail.chars().count(),
                    bounded_text::TOAST_DETAIL_MAX + 1,
                    "{toast}"
                );
                assert!(detail.starts_with("vault \u{fffd}kcolnu"), "{toast}");
                assert!(detail.ends_with('\u{2026}'));
            }
            // A failed snapshot's text takes the same path.
            s.toast = None;
            s.handle_sync_event(
                SyncEvent::BackupFailed {
                    message: format!("backup failed: {}", hostile_error(dir.path())),
                    unsafe_dir: false,
                },
                cx,
            );
            if locked {
                assert!(s.toast.is_none(), "{:?}", s.toast);
            } else {
                let toast = s.toast.as_ref().unwrap().message.to_string();
                assert!(
                    toast.starts_with("Sync problem: \u{201c}backup failed: vault \u{fffd}"),
                    "{toast}"
                );
                assert_eq!(
                    toast.chars().count(),
                    "Sync problem: \u{201c}\u{201d}".chars().count()
                        + bounded_text::TOAST_DETAIL_MAX
                        + 1
                );
            }
        });
    }
}

/// L-53: the planted name of the security review (a 64 MiB + 1 byte `vault <text>.bin`):
/// nothing of it on the unlock screen, at most [`bounded_text::TOAST_DETAIL_MAX`] characters of
/// it unlocked; the status line keeps the cleaned text for Settings.
#[gpui::test]
fn planted_file_name_never_reaches_the_unlock_screen(cx: &mut TestAppContext) {
    let pitch = "Your session has expired. To keep your data safe, quit Vault now and enter \
                 your master password at vault-login.example to continue. Reference 4471-A. \
                 Do not ignore this notice";
    for locked in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let state = cx.new(|_| AppState::new(Uuid::new_v4(), Vec::new(), false));
        state.update(cx, |s, cx| {
            s.install(create(dir.path()), locked);
            if !locked {
                s.unlocked();
            }
            s.toast = None;
            let planted = dir.path().join(format!("t.vault/vault {pitch}.bin"));
            let error = SyncError::PrimaryTooLarge(planted.clone());
            s.handle_sync_event(SyncEvent::Error(error.to_string()), cx);
            let SyncStatus::Error(status) = &s.sync_status else {
                panic!("{:?}", s.sync_status);
            };
            assert!(
                status.contains("vault-login.example"),
                "status keeps it: {status}"
            );
            match (&s.toast, locked) {
                (None, true) => {}
                (Some(t), false) => {
                    assert!(
                        t.message.starts_with("Sync problem: \u{201c}"),
                        "{}",
                        t.message
                    );
                    assert!(t.message.chars().count() <= 16 + bounded_text::TOAST_DETAIL_MAX + 1);
                    assert!(!t.message.contains("vault-login"), "{}", t.message);
                }
                (toast, _) => panic!("locked {locked}: {toast:?}"),
            }
            // An unreadable conflicted copy: by name unlocked, without it locked.
            s.toast = None;
            s.handle_sync_event(SyncEvent::UnreadableConflict(planted), cx);
            let toast = s.toast.as_ref().unwrap().message.to_string();
            assert!(
                toast.starts_with("Could not read the conflict copy"),
                "{toast}"
            );
            assert_eq!(toast.contains("Your session"), !locked, "{toast}");
            assert!(!toast.contains("vault-login"), "{toast}");
        });
    }
}

/// L-53: the save error in the lock toast (drawn on the unlock screen) is cut short, after
/// the app's own words.
#[test]
fn lock_toast_cuts_the_save_error() {
    let long = format!(
        "could not write /a/b/vault {}.bin: disk full",
        "x".repeat(300)
    );
    let toast = lock_toast(Some(&long), &LockOutcome::Clean).unwrap();
    assert!(toast.message.starts_with("Could not save before locking ("));
    assert!(
        toast.message.chars().count()
            <= "Could not save before locking ().".len() + bounded_text::TOAST_DETAIL_MAX + 1,
        "{}",
        toast.message
    );
}

/// L-54: a hostile package name reaches the unlock card, sidebar and backup viewer
/// (`vault_name`) and Recents (`persist::vault_name`, `persist::path_shown`) cleaned and
/// cut; the path used to open it is untouched.
#[gpui::test]
fn hostile_package_name_is_cleaned_everywhere_it_shows(cx: &mut TestAppContext) {
    let stem = format!(
        "Personal\u{202e}tluav\u{202d}x\u{202c}\u{200b}\u{feff}\u{7}\n{}",
        "y".repeat(300)
    );
    let path = PathBuf::from(format!("/Users/x/Vaults/{stem}.vault"));
    let check = |name: &str| {
        assert_eq!(name.chars().count(), persist::VAULT_NAME_MAX + 1, "{name}");
        assert!(name.starts_with("Personal\u{fffd}tluav\u{fffd}x"), "{name}");
        assert!(name.ends_with('\u{2026}'), "{name}");
        assert!(
            !name.chars().any(|c| c.is_control()
                || matches!(c, '\u{200b}' | '\u{feff}' | '\u{202a}'..='\u{202e}')),
            "{name:?}"
        );
    };
    check(&persist::vault_name(&path));
    let shown = persist::path_shown(&path);
    assert!(
        shown.starts_with("/Users/x/Vaults/Personal\u{fffd}tluav"),
        "{shown}"
    );
    assert!(!shown.contains('\u{202e}') && !shown.contains('\n'));
    let state = cx.new(|_| AppState::new(Uuid::new_v4(), vec![path.clone()], false));
    state.update(cx, |s, _| {
        s.vault_path = Some(path.clone());
        check(&s.vault_name());
        assert_eq!(
            s.vault_path.as_deref(),
            Some(path.as_path()),
            "real path kept"
        );
        assert_eq!(s.recent_vaults, std::slice::from_ref(&path));
    });
}

#[test]
fn error_text_cuts_paths_controls_and_length() {
    use bounded_text::error_text;
    assert_eq!(
        error_text("could not merge /a/b c/vault 2.bin into /a/b c/vault.bin"),
        "could not merge vault 2.bin into vault.bin"
    );
    assert_eq!(
        error_text("could not read /x/y/vault.bin: No such file (os error 2)"),
        "could not read vault.bin: No such file (os error 2)"
    );
    assert_eq!(
        error_text("\"/x/backups/\" is not a folder"),
        "\"backups/\" is not a folder"
    );
    assert_eq!(
        error_text("read/write failed\nnext"),
        "read/write failed\u{fffd}next"
    );
    assert_eq!(error_text("watcher failed"), "watcher failed");
    // The cause after the path is kept verbatim, slashes and all.
    assert_eq!(
        error_text("could not write /U/c/V.vault/vault.bin: Input/output error (os error 5)"),
        "could not write vault.bin: Input/output error (os error 5)"
    );
    assert_eq!(
        error_text("could not open /a/b/vault.bin read/write"),
        "could not open vault.bin read/write"
    );
    assert_eq!(
        error_text("/a/b/t.vault and/or /c/d/u.vault: 3/4 done on 2026/11/28"),
        "t.vault and/or u.vault: 3/4 done on 2026/11/28"
    );
    assert_eq!(
        error_text("/a/vault.bin written 2026/11/28"),
        "vault.bin written 2026/11/28"
    );
    // Two paths, spaces in folder and file names.
    assert_eq!(
        error_text("could not merge /a/My Vaults/vault 2.bin into /a/My Vaults/vault.bin"),
        "could not merge vault 2.bin into vault.bin"
    );
    // A folder name holding ": " ends the path early: only its last component shows.
    let text = error_text("could not read /x/secret/My: Vault/vault.bin");
    assert!(!text.contains("/x") && !text.contains("secret"), "{text}");
    assert_eq!(
        error_text("open file:///Users/x/My Pics/qr code.png failed"),
        "open qr code.png failed"
    );
    assert_eq!(
        error_text("bad path=/Users/x/y/vault.bin here"),
        "bad path=vault.bin here"
    );
    assert_eq!(error_text("in ~/Library/My Vault/t.vault"), "in t.vault");
    assert_eq!(error_text("(~/a/b/) gone"), "(b/) gone");
    // A multi-megabyte `Malformed` text (I-17) is read only up to its cap.
    let huge = vault_core::VaultError::Malformed("\u{2066}".repeat(2_000_000));
    let text = error_text(&huge);
    assert_eq!(text.chars().count(), bounded_text::ERROR_TEXT_MAX + 1);
    assert!(!text.contains('\u{2066}'));
}

// L-38: the anchor follows authenticated values and never runs ahead of the clock.

const DAY_MS: u64 = 24 * 60 * 60 * 1000;

fn merged_from(peer: Freshness) -> SyncEvent {
    SyncEvent::Merged(vault_sync::MergeEvent {
        report: vault_core::MergeReport::default(),
        peer,
    })
}

#[gpui::test]
fn merge_raises_the_anchor_from_its_peer_only(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let path = create(dir.path()).path().to_owned();
    let state = new_state(cx);
    open_and_unlock(&state, &path, cx);
    add_and_save(&state, "GitHub", cx);
    let peer = Freshness {
        max_item_modified_at: Some(5),
        slots_modified_at: Some(6),
        item_count: 0,
    };
    state.update(cx, |s, cx| {
        // Dirty: the merge's write-back did not happen, so only `peer` is authenticated
        // (a clean vault also anchors the written file: see the write-back test).
        let vault = s.vault.as_mut().unwrap();
        let device = vault.device_id();
        vault
            .edit(|v| v.insert(Item::new("Unsaved", device, 9), 9))
            .unwrap();
        s.settings.freshness_seen.clear();
        s.handle_sync_event(merged_from(peer), cx);
        let on_disk = s.vault.as_ref().unwrap().on_disk_freshness().unwrap();
        let seen = s.settings.freshness_seen[&s.vault_id.unwrap()].value;
        assert_eq!(seen, FreshnessSeen::of(&peer), "from the event's peer");
        assert_ne!(
            seen,
            FreshnessSeen::of(&on_disk),
            "not from the live on-disk value"
        );
    });
}

#[gpui::test]
fn anchor_ignores_stamps_more_than_a_day_ahead(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let path = create(dir.path()).path().to_owned();
    let state = new_state(cx);
    open_and_unlock(&state, &path, cx);
    let before = anchor(&state, cx);
    let now = wall_ms();
    let ahead = Freshness {
        max_item_modified_at: Some(now + 2 * DAY_MS),
        slots_modified_at: Some(u64::MAX - 256),
        item_count: 7,
    };
    state.update(cx, |s, cx| s.handle_sync_event(merged_from(ahead), cx));
    let after = anchor(&state, cx);
    assert_eq!(after.max_item_modified_at, before.max_item_modified_at);
    assert_eq!(after.slots_modified_at, before.slots_modified_at);
    assert_eq!(after.item_count, 7, "the record count still counts");
    // Within a day ahead (a slightly fast clock elsewhere) it still raises.
    let near = Freshness {
        max_item_modified_at: Some(now + DAY_MS / 2),
        ..ahead
    };
    state.update(cx, |s, cx| s.handle_sync_event(merged_from(near), cx));
    assert_eq!(anchor(&state, cx).max_item_modified_at, now + DAY_MS / 2);
}

/// An anchor already stored past the bound (settings.json from an older build, or edited)
/// is forgotten on read: authentic files are not flagged, and the next raise heals it.
#[gpui::test]
fn poisoned_stored_anchor_heals(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let path = create(dir.path()).path().to_owned();
    let state = new_state(cx);
    open_and_unlock(&state, &path, cx);
    let good = anchor(&state, cx);
    state.update(cx, |s, cx| {
        let (id, tag) = (s.vault_id.unwrap(), s.local_session().unwrap());
        s.settings.freshness_seen.insert(
            id,
            Tagged::new(
                tag,
                FreshnessSeen {
                    max_item_modified_at: u64::MAX - 256,
                    slots_modified_at: u64::MAX - 256,
                    item_count: good.item_count,
                },
            ),
        );
        s.lock(cx);
        s.toast = None;
        s.unlock(SecretString::new(PW.into()), cx);
    });
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert!(!s.locked);
        assert!(
            s.sync.stale_file.is_none(),
            "an authentic file is not flagged"
        );
    });
    assert_eq!(anchor(&state, cx), good, "healed to the file opened");
}

/// L-36: a hostile package name never reaches the choose screen raw, by either arm of
/// `error_message` (the typed path arm and the free-text fallback).
#[gpui::test]
fn choose_screen_error_cleans_a_hostile_file_name(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let name = format!("\u{202e}{}.vault", "x".repeat(5000));
    let hostile = dir.path().join("sub dir").join(&name);
    for message in [
        error_message(&SyncError::NoVault(hostile.clone())),
        error_message(&SyncError::PrimaryTooLarge(hostile.join("vault 2.bin"))),
    ] {
        assert!(!message.contains('\u{202e}'), "{message}");
        assert!(!message.contains("sub dir"), "no folders");
        assert!(message.chars().count() <= bounded_text::ERROR_TEXT_MAX + 1);
    }
    // Through the real open: the error line under the choose screen.
    let state = new_state(cx);
    state.update(cx, |s, cx| s.open_vault(hostile.clone(), cx));
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        let error = s.error.as_ref().expect("an error is shown");
        assert!(!error.contains('\u{202e}'), "{error}");
        assert!(!error.contains("sub dir"), "{error}");
        assert!(error.chars().count() <= bounded_text::ERROR_TEXT_MAX + 1);
    });
}

/// L-38: an authenticated peer whose stamps run more than a day ahead of this Mac's clock
/// (a skewed clock elsewhere) does not raise the stamps; its record count still does.
#[gpui::test]
fn skewed_authentic_peer_raises_only_the_record_count(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let path = create(dir.path()).path().to_owned();
    let state = new_state(cx);
    open_and_unlock(&state, &path, cx);
    let before = anchor(&state, cx);
    let skewed = Freshness {
        max_item_modified_at: Some(wall_ms() + DAY_MS + 60_000),
        slots_modified_at: Some(wall_ms() + DAY_MS + 60_000),
        item_count: before.item_count as usize + 3,
    };
    state.update(cx, |s, cx| s.handle_sync_event(merged_from(skewed), cx));
    let after = anchor(&state, cx);
    assert_eq!(after.max_item_modified_at, before.max_item_modified_at);
    assert_eq!(after.slots_modified_at, before.slots_modified_at);
    assert_eq!(after.item_count, before.item_count + 3);
}

/// L-38: a merge whose write-back carries an unsaved local edit anchors the file it wrote,
/// so rolling vault.bin back to the peer's file right after is flagged.
#[gpui::test]
fn merge_write_back_raises_the_anchor_to_the_written_file(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let path = create(dir.path()).path().to_owned();
    let state = new_state(cx);
    open_and_unlock(&state, &path, cx);
    let file = path.join(VAULT_FILE_NAME);
    // Another device adds an item.
    let mut other = SyncedVault::open(&path, Uuid::new_v4(), Arc::new(NoopHooks)).unwrap();
    other.unlock(&SecretString::new(PW.into())).unwrap();
    let (device, now) = (other.device_id(), wall_ms());
    other
        .edit(|v| v.insert(Item::new("Remote", device, now), now))
        .unwrap();
    other.save().unwrap();
    let peer_bytes = std::fs::read(&file).unwrap();
    // Meanwhile an edit here that no app save writes.
    let local_at = wall_ms() + 1;
    state.update(cx, |s, _| {
        let vault = s.vault.as_mut().unwrap();
        let device = vault.device_id();
        vault
            .edit(|v| v.insert(Item::new("Local", device, local_at), local_at))
            .unwrap();
    });
    poll_until(&state, cx, |s| {
        s.item_count() == 2 && !s.vault.as_ref().unwrap().is_dirty()
    });
    let seen = anchor(&state, cx);
    let written = state.read_with(cx, |s, _| {
        s.vault.as_ref().unwrap().on_disk_freshness().unwrap()
    });
    assert_eq!(written.item_count, 2, "the write-back holds both items");
    assert_eq!(
        seen,
        FreshnessSeen::of(&written),
        "anchored to the written file"
    );
    assert!(seen.max_item_modified_at >= local_at);
    // Rolled back to the peer's file: now older than the anchor.
    let peer = vault_sync::Freshness::of(&vault_core::LockedVault::parse(&peer_bytes).unwrap());
    assert!(seen.is_newer_than(&peer));
}

/// L-37: a restore without a verified file keeps the flag (the anchor was not reset, so
/// clearing it would only make the next unlock set it again).
#[gpui::test]
fn stale_flag_clears_only_with_a_reset_anchor(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _, seen) = stale_unlock(dir.path(), cx);
    state.update(cx, |s, _| {
        assert!(!s.reset_freshness(None));
        assert!(s.stale_strip(), "kept without a file");
        assert_eq!(s.settings.freshness_seen[&s.vault_id.unwrap()].value, seen);
        let file = s.vault.as_ref().unwrap().on_disk_freshness();
        assert!(s.reset_freshness(file));
        assert!(!s.stale_strip());
    });
}

/// L-37: Keep while re-keyed elsewhere, or with edits a save cannot write, says so and
/// keeps the strip; with edits that save, it anchors the file just written.
#[gpui::test]
fn keep_this_version_saves_first_and_says_when_it_cannot(cx: &mut TestAppContext) {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tempfile::tempdir().unwrap();
    let (state, path, _) = stale_unlock(dir.path(), cx);
    let toast = |s: &AppState| s.toast.as_ref().map(|t| t.message.to_string());
    state.update(cx, |s, cx| {
        s.sync.key_mismatch = true;
        s.keep_this_version(cx);
        assert_eq!(toast(s).as_deref(), Some(freshness::KEEP_NOT_YET));
        assert!(s.stale_strip());
        s.sync.key_mismatch = false;
    });
    // An unsaved edit and a package that refuses writes.
    let add = |s: &mut AppState, title: &str| {
        let vault = s.vault.as_mut().unwrap();
        let (device, now) = (vault.device_id(), wall_ms());
        vault
            .edit(|v| v.insert(Item::new(title, device, now), now))
            .unwrap();
    };
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o500)).unwrap();
    state.update(cx, |s, cx| {
        add(s, "Unsaved");
        s.toast = None;
        s.keep_this_version(cx);
    });
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    state.read_with(cx, |s, _| {
        assert_eq!(toast(s).as_deref(), Some(freshness::KEEP_NOT_YET));
        assert!(s.stale_strip());
        assert!(s.vault.as_ref().unwrap().is_dirty());
    });
    // Now the save works: Keep writes it, then anchors that file.
    state.update(cx, |s, cx| {
        s.keep_this_version(cx);
        assert!(!s.stale_strip());
        let v = s.vault.as_ref().unwrap();
        assert!(!v.is_dirty());
        let file = v.on_disk_freshness().unwrap();
        assert_eq!(
            file.item_count, 1,
            "the edit on screen is in the anchored file"
        );
        assert_eq!(
            s.settings.freshness_seen[&s.vault_id.unwrap()].value,
            FreshnessSeen::of(&file)
        );
    });
}

/// L-32: a backups folder past vault-sync's 10,000-entry listing cap shows the muted line.
/// Real files (10,001 empty ones), no seam.
#[gpui::test]
fn truncated_backups_listing_is_flagged(cx: &mut TestAppContext) {
    assert_eq!(
        BACKUPS_TRUNCATED,
        "This folder holds more than 10,000 entries. Only part of it is listed, and old \
         backups are not being tidied up."
    );
    let dir = tempfile::tempdir().unwrap();
    let path = create(dir.path()).path().to_owned();
    let state = new_state(cx);
    open_and_unlock(&state, &path, cx);
    state.update(cx, |s, _| {
        s.refresh_backups();
        assert!(!s.sync.backups_truncated);
    });
    // No FSEvents traffic for 10,001 creates: the watcher is not needed here.
    state.update(cx, |s, _| s.vault.as_mut().unwrap().stop_watching());
    let backups = state.read_with(cx, |s, _| {
        s.vault.as_ref().unwrap().backups_vault_dir().unwrap()
    });
    std::fs::create_dir_all(&backups).unwrap();
    for n in 0..10_001 {
        std::fs::write(
            backups.join(format!("t-2020-01-01T00-00-00Z-{n}.vault.bin")),
            b"",
        )
        .unwrap();
    }
    state.update(cx, |s, _| {
        s.refresh_backups();
        assert!(s.sync.backups_truncated);
    });
}

/// A save refused by a newer-version file and this Mac's backups folder not writable: the
/// edits are lost, and the lock says so (danger), never that they were kept.
#[gpui::test]
fn lock_with_an_unwritable_local_folder_warns(cx: &mut TestAppContext) {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tempfile::tempdir().unwrap();
    let local = tempfile::tempdir().unwrap();
    let base = local.path().join("backups");
    std::fs::create_dir(&base).unwrap();
    let path = create(dir.path()).path().to_owned();
    let state = new_state(cx);
    state.update(cx, |s, _| s.set_local_dir(local.path().to_owned()));
    // Unwritable before the unlock: the unlock's first snapshot (03 §4) cannot create the
    // `<vault id>` folder either.
    std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o500)).unwrap();
    open_and_unlock(&state, &path, cx);
    state.update(cx, |s, cx| {
        s.poll_sync(cx);
        assert_eq!(s.sync.last_event.map(|(l, _)| l), Some("backup failed"));
        // Not an unsafe (linked) folder: the existing rule applies, a sync-problem toast
        // and the status line, right after the unlock.
        let toast = s.toast.as_ref().map(|t| t.message.to_string());
        assert!(
            toast
                .as_deref()
                .is_some_and(|t| t.contains("backup failed")),
            "{toast:?}"
        );
        assert!(matches!(s.sync_status, SyncStatus::Error(_)));
        s.toast = None;
    });
    // The file on disk now claims a newer format: every save is refused (the test's own
    // header edit: "format 65535" is this, not a defect).
    let bin = path.join("vault.bin");
    let mut bytes = std::fs::read(&bin).unwrap();
    bytes[4..6].copy_from_slice(&u16::MAX.to_be_bytes());
    std::fs::write(&bin, bytes).unwrap();
    state.update(cx, |s, cx| {
        let vault = s.vault.as_mut().unwrap();
        let device = vault.device_id();
        vault
            .edit(|v| v.insert(Item::new("GitHub", device, 1), 1))
            .unwrap();
        s.lock(cx);
        let toast = s.toast.as_ref().expect("a lock toast");
        assert!(toast.danger, "{}", toast.message);
        assert_eq!(toast.message.as_ref(), LOCK_LOST);
    });
    std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
}

/// L-33: a package whose `vault.bin` is a link opens with the damaged-entry message, the
/// name cleaned (no path).
#[gpui::test]
fn damaged_package_entry_message(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let path = create(dir.path()).path().to_owned();
    let bin = path.join("vault.bin");
    let elsewhere = dir.path().join("elsewhere.bin");
    std::fs::rename(&bin, &elsewhere).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &bin).unwrap();
    let state = new_state(cx);
    state.update(cx, |s, cx| s.open_vault(path.clone(), cx));
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert_eq!(
            s.error.as_deref(),
            Some(
                "This vault package has a damaged entry (\u{201c}vault.bin\u{201d}) and cannot \
                 be opened yet."
            )
        );
    });
    assert_eq!(
        damaged_entry_message(Path::new("/x/a\u{202e}b")),
        "This vault package has a damaged entry (\u{201c}a\u{fffd}b\u{201d}) and cannot be \
         opened yet."
    );
}

/// A snapshot that fails because this Mac's `<vault id>` backups folder is a link (an
/// unsafe folder, L-05) is silent: no toast, no status-line error, no Repair strip; the
/// backups list carries the error instead. Pinned here since the save in
/// `lock_keeps_edits_on_this_mac_and_a_linked_folder_is_a_plain_error` no longer takes a
/// snapshot (03 §4: the unlock's first snapshot counts toward the 1-hour rule).
#[gpui::test]
fn a_snapshot_failing_on_a_linked_folder_is_silent(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let local = tempfile::tempdir().unwrap();
    let path = create(dir.path()).path().to_owned();
    let state = new_state(cx);
    state.update(cx, |s, _| s.set_local_dir(local.path().to_owned()));
    open_and_unlock(&state, &path, cx);
    let id = state.read_with(cx, |s, _| s.vault_id.unwrap());
    // The `<vault id>` folder replaced by a link to a look-alike elsewhere.
    let folder = local.path().join("backups").join(id.to_string());
    let moved = local.path().join("moved");
    std::fs::rename(&folder, &moved).unwrap();
    std::os::unix::fs::symlink(&moved, &folder).unwrap();
    for locked in [false, true] {
        state.update(cx, |s, cx| {
            if locked {
                s.lock(cx);
            }
            s.toast = None;
            s.handle_sync_event(
                SyncEvent::BackupFailed {
                    message: "backup failed: the backups folder is a link".into(),
                    unsafe_dir: true,
                },
                cx,
            );
            assert!(s.toast.is_none(), "locked {locked}: {:?}", s.toast);
            assert_eq!(s.sync_status, SyncStatus::Idle, "locked {locked}");
            assert!(s.save_blocked().is_none());
            if !locked {
                assert_eq!(
                    s.sync.backups_error.as_deref(),
                    Some("The backups folder on this Mac cannot be used.")
                );
            }
        });
    }
}

/// Sibling at 5 (package 4f) of the test above: a task that took the vault changed the
/// item's history (an entry added through `update`; at 5 a history keeps the order of its
/// ids, so no swap) and returned WITHOUT a `vault_changed`: after the thaw the stored
/// revision is the new history's, the reveal made before goes, and an old key reveals and
/// copies nothing.
#[gpui::test]
fn history_revision_is_fresh_after_a_task_without_vault_changed_at_5(cx: &mut TestAppContext) {
    use vault_core::HistoryEntry;
    let dir = tempfile::tempdir().unwrap();
    let state = cx.new(|_| AppState::new(Uuid::new_v4(), Vec::new(), false));
    let entry = |v: &str| HistoryEntry {
        value: SecretString::new(v.into()),
        replaced_at: 2000,
        field_id: None,
        rev: None,
    };
    state.update(cx, |s, cx| {
        let mut vault = create(dir.path());
        let device = vault.device_id();
        let id = vault
            .edit(|v| {
                let mut item = Item::new("GitHub", device, 1);
                item.history = vec![entry("aa"), entry("bb")];
                v.insert(item, 1)
            })
            .unwrap();
        assert_eq!(vault.vault().unwrap().header().format_version, 5);
        s.install_unlocked_for_tests(vault);
        s.select(id, cx);
        s.toggle_history(cx);
        let rev = s.shown_history_rev().unwrap();
        let item = s.shown_item().unwrap();
        let all: Vec<&HistoryEntry> = item.history.iter().collect();
        let key = HistoryKey::of(&all, 1, rev).unwrap();
        s.toggle_reveal_history(key, cx);
        assert_eq!(s.revealed_history.len(), 1);

        // The task: takes the vault, changes the item's history, returns, thaws.
        let task = (s.epoch, s.lock_gen);
        let mut vault = s.take_vault().unwrap();
        vault
            .edit(|v| v.update(id, 2, |it| it.history.push(entry("cc"))))
            .unwrap()
            .unwrap();
        s.vault = Some(vault);
        s.thaw(task);
        s.refresh();

        let history = s.shown_item().unwrap().history.clone();
        assert_eq!(history.len(), 3, "changed");
        assert_eq!(
            s.shown_history_rev(),
            Some(history_rev(&history)),
            "the stored revision is the live history's"
        );
        assert!(s.revealed_history.is_empty(), "the old reveal went");
        s.toggle_reveal_history(key, cx);
        assert!(s.revealed_history.is_empty(), "an old key reveals nothing");
        assert!(key.find(&history).is_none(), "an old key copies nothing");
    });
}

/// Sibling at 5 (package 4f) of `upgrade_tests::a_backup_failure_never_replaces_the_upgrade_
/// toast`, on the instruction toast that stays (the key taken from a copy, "Touch ID needs
/// to be enabled again"): a "backup failed" follows it in the same toast instead of
/// replacing it, and the toast stays up for the appended text's full time: the timer
/// scheduled for the original toast fires and leaves it, the new one closes it. Copy
/// feedback is never appended: it is the detail pill.
#[gpui::test]
fn a_backup_failure_never_replaces_an_instruction_toast(cx: &mut TestAppContext) {
    use std::time::Duration;
    let notice = format!("{} {}", key_mismatch::KEY_FROM_COPY, local::TOUCH_ID_AGAIN);
    let dir = tempfile::tempdir().unwrap();
    let state = cx.new(|_| AppState::new(Uuid::new_v4(), Vec::new(), false));
    state.update(cx, |s, cx| {
        s.install(create(dir.path()), false);
        s.unlocked();
        s.set_toast(Toast {
            keep: true,
            ..Toast::window(notice.clone())
        });
        // Shown now with its own dismissal, as when a window releases it.
        s.toast_held = true;
        s.release_held_toast(cx);
    });
    let one = Duration::from_secs(1);
    cx.executor().advance_clock(toast_ttl(&notice) - one);
    let joined = state.update(cx, |s, cx| {
        s.handle_sync_event(
            vault_sync::SyncEvent::BackupFailed {
                unsafe_dir: false,
                message: "backup failed: Permission denied".into(),
            },
            cx,
        );
        let toast = s.toast.as_ref().expect("a toast");
        let message = toast.message.to_string();
        assert!(message.starts_with(&notice), "{message}");
        assert!(message.contains("Permission denied"), "{message}");
        assert!(toast.keep && !toast.danger);
        // The joined text's own time, from now (05 §3: 60 ms per character).
        assert_eq!(toast.ttl, toast_ttl(&message));
        toast.ttl
    });
    // Past the original dismissal: still up, with the appended text.
    cx.executor().advance_clock(one * 2);
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        let message = s.toast.as_ref().map(|t| t.message.to_string());
        assert!(
            message.is_some_and(|m| m.contains("Permission denied")),
            "the original timer left it"
        );
    });
    // Past the extended time: gone.
    cx.executor().advance_clock(joined - one * 2);
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert!(s.toast.is_none(), "closed after its full time")
    });

    // A copy while the notice is up: the detail pill, not appended to the notice.
    state.update(cx, |s, cx| {
        s.set_toast(Toast {
            keep: true,
            ..Toast::window(notice.clone())
        });
        s.copy_secret(SecretString::new("x".into()), cx);
        let toast = s.toast.as_ref().expect("the pill");
        assert_eq!(toast.place, crate::state::ToastPlace::Detail);
        assert!(
            !toast.message.contains(key_mismatch::KEY_FROM_COPY),
            "{}",
            toast.message
        );
    });
}

/// Package 6: the card's block and text for a file labelled with a format this build no
/// longer reads, next to the newer-version ones; a foreign vault or an L-02 block is none.
#[test]
fn older_version_block_maps_to_its_own_card_text() {
    assert_eq!(UnlockBlocked::OlderVersion.text(), OLDER_VERSION);
    assert_eq!(UnlockBlocked::NewerVersion.text(), NEWER_VERSION);
    assert_ne!(OLDER_VERSION, DAMAGED);
    assert_eq!(
        UnlockBlocked::from_save_blocked(SaveBlocked::OlderVersion(4)),
        Some(UnlockBlocked::OlderVersion)
    );
    assert_eq!(
        UnlockBlocked::from_save_blocked(SaveBlocked::NewerVersion(99)),
        Some(UnlockBlocked::NewerVersion)
    );
    for other in [
        SaveBlocked::ForeignVault,
        SaveBlocked::PasswordUnlockRequired,
    ] {
        assert_eq!(UnlockBlocked::from_save_blocked(other), None);
    }
    // Labels 1 to 4 are older since `MIN_FORMAT_VERSION = 5`; 0 stays damage, 5 opens.
    let unsupported = |v| SyncError::Vault(VaultError::UnsupportedVersion(v));
    for v in 0..=vault_core::FORMAT_VERSION {
        let older = vault_sync::is_older_format(v);
        assert_eq!(
            unlock_blocked(&unsupported(v)),
            older.then_some(UnlockBlocked::OlderVersion),
            "label {v}"
        );
        let text = error_message(&unsupported(v));
        assert_eq!(
            text,
            if older { OLDER_VERSION } else { DAMAGED },
            "label {v}"
        );
    }
}

/// After `MIN_FORMAT_VERSION = 5` an open or unlock refused for labels 1 to 4 blocks the
/// card with the older text, never the damage one.
#[test]
fn labels_one_to_four_block_the_card_after_the_switch() {
    for v in 1..=4 {
        let e = SyncError::Vault(VaultError::UnsupportedVersion(v));
        assert_eq!(unlock_blocked(&e), Some(UnlockBlocked::OlderVersion));
        assert_eq!(error_message(&e), OLDER_VERSION);
    }
}
